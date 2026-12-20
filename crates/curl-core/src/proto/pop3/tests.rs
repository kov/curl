use super::*;

/// What `Eob::write` delivers of `pieces`, written one after another
/// after a `+OK` line, and whether the body ended.
fn body_of(pieces: &[&[u8]]) -> (Vec<u8>, bool) {
    let mut eob = Eob::after_ok();
    let mut out = Vec::new();
    let mut ended = false;
    for piece in pieces {
        ended = eob
            .write(piece, &mut |b| {
                out.extend_from_slice(b);
                Ok(())
            })
            .unwrap();
    }
    (out, ended)
}

#[test]
fn the_body_ends_at_a_line_of_a_single_dot() {
    let (out, ended) = body_of(&[b"Hello\r\nworld\r\n.\r\n"]);
    assert_eq!(out, b"Hello\r\nworld\r\n");
    assert!(ended);
}

#[test]
fn an_empty_body_is_its_dot_alone() {
    let (out, ended) = body_of(&[b".\r\n"]);
    assert_eq!(out, b"\r\n");
    assert!(ended);
}

#[test]
fn a_stuffed_dot_is_taken_out() {
    // test 857's
    let (out, ended) = body_of(&[b"line\r\n..dot\r\n.\r\n"]);
    assert_eq!(out, b"line\r\n.dot\r\n");
    assert!(ended);
}

#[test]
fn the_marker_may_come_a_byte_at_a_time() {
    let whole: &[u8] = b"a\r\nb.\r\n..c\r\n.\r\n";
    let pieces: Vec<&[u8]> = whole.chunks(1).collect();
    let (out, ended) = body_of(&pieces);
    assert_eq!(out, b"a\r\nb.\r\n.c\r\n");
    assert!(ended);
}

#[test]
fn a_body_cut_short_has_not_ended() {
    let (out, ended) = body_of(&[b"a\r\nb\r\n."]);
    assert_eq!(out, b"a\r\nb");
    assert!(!ended);
}

#[test]
fn commands_with_lines_are_c_s() {
    assert!(is_multiline(b"RETR"));
    assert!(is_multiline(b"LIST"));
    assert!(!is_multiline(b"LIST 1"));
    assert!(is_multiline(b"TOP 1 0"));
    assert!(!is_multiline(b"DELE"));
    assert!(!is_multiline(b"stat"));
    assert!(is_multiline(b"UIDL"));
    // Unknown, and one that runs on: taken to have lines.
    assert!(is_multiline(b"FOO"));
    assert!(is_multiline(b"DELEX"));
}

#[test]
fn a_sasl_message_is_the_line_s_text() {
    assert_eq!(server_message(b"+ abc \r\n"), b"abc");
    assert_eq!(server_message(b"+\r\n"), b"");
    assert_eq!(server_message(b"+ \r\n"), b"");
    assert_eq!(server_message(b"+\n"), b"");
}

/// The connection's state as a transfer's login options leave it: what
/// the options prefer, and what SASL does.
fn options(given: &[u8]) -> Result<(AuthTypes, Mechs), ErrorKind> {
    use crate::time::Clock as _;
    let now = crate::time::ManualClock::new().unwrap().now();
    let mut pc = Pop3Conn {
        pp: Pingpong::new(now),
        state: State::Stop,
        sasl: Sasl::new(&SASL, crate::options::AuthMethods::BASIC),
        apop: None,
        offered: AuthTypes::NONE,
        preferred: AuthTypes::ANY,
        tls_offered: false,
        no_socket: true,
        cold: None,
        upgrade: None,
        ready: None,
    };
    parse_options(&mut pc, given).map(|()| (pc.preferred, pc.sasl.preferred()))
}

/// `AUTH=` takes a SASL mechanism, `*` for any, or `+APOP` or a prefix
/// of it; each `AUTH=` after the first adds to the mechanisms; any other
/// option is malformed (`pop3_parse_url_options`).
#[test]
fn the_login_options_choose_how_to_log_in() {
    assert_eq!(options(b""), Ok((AuthTypes::ANY, Mechs::DEFAULT)));
    assert_eq!(options(b"AUTH=*"), Ok((AuthTypes::ANY, Mechs::DEFAULT)));
    assert_eq!(options(b"auth=plain"), Ok((AuthTypes::SASL, Mechs::PLAIN)));
    assert_eq!(
        options(b"AUTH=PLAIN;AUTH=LOGIN;"),
        Ok((AuthTypes::SASL, Mechs::PLAIN.or(Mechs::LOGIN)))
    );
    assert_eq!(options(b"AUTH=+APOP"), Ok((AuthTypes::APOP, Mechs::NONE)));
    assert_eq!(options(b"AUTH=+ap"), Ok((AuthTypes::APOP, Mechs::NONE)));
    for bad in [
        &b"AUTH=+APOPX"[..],
        b"AUTH=",
        b"AUTH=XYZ",
        b"AUTH",
        b"AUT",
        b"FOO=1",
        b"AUTH=PLAIN;FOO",
    ] {
        assert_eq!(options(bad), Err(ErrorKind::UrlMalformat), "{bad:?}");
    }
}

/// The states are named as C's debug build names them.
#[test]
fn the_states_have_c_s_names() {
    let ready = || {
        Pingpong::new(crate::time::Instant::EPOCH)
            .begin_upgrade()
            .unwrap()
    };
    let names = [
        (State::Stop, "STOP"),
        (State::ServerGreet, "SERVERGREET"),
        (State::Capa, "CAPA"),
        (State::StartTls, "STARTTLS"),
        (State::UpgradeTls(ready()), "UPGRADETLS"),
        (State::Auth, "AUTH"),
        (State::Apop, "APOP"),
        (State::User, "USER"),
        (State::Pass, "PASS"),
        (State::Command, "COMMAND"),
    ];
    for (state, name) in names {
        assert_eq!(state.name(), name);
    }
    assert_eq!(AuthTypes::CLEARTEXT.0, 1);
    assert_eq!(AuthTypes::APOP.0, 2);
    assert_eq!(AuthTypes::SASL.0, 4);
    assert_eq!(
        [Pop3Reply::Ok, Pop3Reply::Err, Pop3Reply::More].map(char_of),
        ['+', '-', '*']
    );
}

mod over_the_wire {
    //! Transfers over a fake server: the back and forth, STARTTLS, and
    //! which connections a transfer may reuse.

    use curl_alloc::Lock;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use crate::conn::io::{Conversation, FakeNet, Peer as Net};
    use crate::easy::Easy;
    use crate::error::ErrorKind;
    use crate::handler::{
        DebugHandler, DebugKind, Handler, HeaderHandler, HeaderOrigin, Write, WriteHandler,
    };
    use crate::id::ArenaPolicy;
    use crate::libraries::{Libraries, Library, SharedLibraries};
    use crate::multi::{Env, Multi, NoEvents, TransferCx, drive_to_completion};
    use crate::options::{Options, UseSsl};
    use crate::time::ManualClock;
    use crate::tls::fake::{self, FakeTls, WELCOME};

    const PORT: u16 = 8995;

    /// Collects the body.
    struct Body(Arc<Lock<Vec<u8>>>);

    impl WriteHandler for Body {
        fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
            self.0.lock().unwrap().extend_from_slice(body);
            Write::Took(body.len())
        }
    }

    /// A multi whose server at `PORT` takes `conversations` in turn.
    fn serving(conversations: &[&Conversation]) -> Multi {
        clocked(conversations).0
    }

    /// `serving`'s multi, and the clock it runs on.
    fn clocked(conversations: &[&Conversation]) -> (Multi, ManualClock) {
        let clock = ManualClock::new().unwrap();
        let at = SocketAddr::from(([127, 0, 0, 1], PORT));
        let mut net = FakeNet::new(clock.clone()).with_peer(at, Net::Accepts);
        for c in conversations {
            net = net.with_conversation(at, (*c).clone());
        }
        let env = Env {
            clock: Box::new(clock.clone()),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        (Multi::with_env(env).unwrap(), clock)
    }

    /// The fake TLS library's libraries.
    fn with_tls() -> SharedLibraries {
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::new().unwrap()));
        SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap()
    }

    /// What a transfer's handlers were given: the header lines and the
    /// trace's text.
    #[derive(Clone, Default)]
    struct Seen(Arc<Lock<(Vec<u8>, Vec<u8>)>>);

    impl HeaderHandler for Seen {
        fn header(
            &self,
            _: &mut crate::handler::WriteCx<'_>,
            line: &[u8],
            _: HeaderOrigin,
        ) -> Write {
            self.0.lock().unwrap().0.extend_from_slice(line);
            Write::Took(line.len())
        }
    }

    impl DebugHandler for Seen {
        fn debug(&self, _: &mut TransferCx<'_>, kind: DebugKind, data: &[u8]) {
            if kind == DebugKind::Text {
                self.0.lock().unwrap().1.extend_from_slice(data);
            }
        }
    }

    /// What came of a transfer.
    struct Ran {
        result: Result<(), ErrorKind>,
        body: Vec<u8>,
        headers: Vec<u8>,
        text: String,
        /// How long it took, start to end.
        total: std::time::Duration,
    }

    /// A verbose transfer of `url` over `m`, set as `set` says.
    fn transfer(
        m: &mut Multi,
        libraries: &SharedLibraries,
        url: &str,
        set: impl FnOnce(&mut Options),
    ) -> Ran {
        tracing(m, libraries, url, b"", set)
    }

    /// The same, the `components` named traced too.
    fn tracing(
        m: &mut Multi,
        libraries: &SharedLibraries,
        url: &str,
        components: &[u8],
        set: impl FnOnce(&mut Options),
    ) -> Ran {
        let mut e = Easy::new();
        e.set_libraries(libraries.clone());
        running(m, e, url, components, set)
    }

    /// The same, made of `e`.
    fn running(
        m: &mut Multi,
        mut e: Easy,
        url: &str,
        components: &[u8],
        set: impl FnOnce(&mut Options),
    ) -> Ran {
        let traced = crate::components::Components::new().unwrap();
        traced.configure(components);
        e.set_components(Some(traced));
        let body = Arc::new(Lock::new(Vec::new()));
        let seen = Seen::default();
        let o = e.options_mut();
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.output.verbose = true;
        o.callbacks.write = Some(Handler::write(Body(body.clone())).unwrap());
        o.callbacks.header = Some(Handler::header(seen.clone()).unwrap());
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
        set(o);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        let result = drive_to_completion(m, id, &mut NoEvents).unwrap();
        let removed = m.remove(id, &mut NoEvents).unwrap();
        let total = removed.easy.report().timings().total();
        let body = body.lock().unwrap().clone();
        let (headers, text) = seen.0.lock().unwrap().clone();
        Ran {
            result,
            body,
            headers,
            text: String::from_utf8_lossy(&text).into_owned(),
            total,
        }
    }

    /// Retrieve message 1 as `u:p` over `m`, set as `set` says: what
    /// came of it, and the body.
    fn retrieve(
        m: &mut Multi,
        libraries: &SharedLibraries,
        set: impl FnOnce(&mut Options),
    ) -> (Result<(), ErrorKind>, Vec<u8>) {
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(m, libraries, &url, set);
        (ran.result, ran.body)
    }

    fn plain() -> SharedLibraries {
        SharedLibraries::new(Libraries::NONE).unwrap()
    }

    /// One transfer of `url` against a server answering `replies`, after
    /// its greeting, one to each command: what it was sent, and what came
    /// of it.
    fn against(replies: &[&[u8]], url: &str, set: impl FnOnce(&mut Options)) -> (Vec<u8>, Ran) {
        let talk = Conversation::replies(replies, false).greeting();
        let mut m = serving(&[&talk]);
        let url = url.replace("PORT", &PORT.to_string());
        let ran = transfer(&mut m, &plain(), &url, set);
        (talk.received(), ran)
    }

    const GREETING: &[u8] = b"+OK ready\r\n";
    const CAPA: &[u8] = b"+OK\r\nUSER\r\nSTLS\r\n.\r\n";
    const OK: &[u8] = b"+OK\r\n";
    const MESSAGE: &[u8] = b"+OK 9 octets\r\nhello\r\n..dot\r\n.\r\n";

    /// A server that logs the user in in the clear and gives message 1.
    fn in_the_clear() -> Conversation {
        Conversation::replies(&[GREETING, CAPA, OK, OK, MESSAGE], false).greeting()
    }

    /// The server's time to answer is its own timer, `SERVER_RESPONSE`,
    /// set for what is left of it each time the back and forth is
    /// driven, and still armed as the transfer completes, as C's
    /// `Curl_pp_statemach` sets it and never clears it.
    #[test]
    fn the_server_s_time_to_answer_is_its_own_timer() {
        let talk = in_the_clear();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = tracing(&mut m, &plain(), &url, b"timer,multi", |o| {
            o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(2500);
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        let text = &ran.text;
        // First as the greeting is awaited, with all of the time left.
        let first = text.lines().find(|l| l.contains("[SERVER_RESPONSE]"));
        let set = "[TIMER] [SERVER_RESPONSE] set for 2500000us";
        assert_eq!(first, Some(set), "{text}");
        assert!(
            text.contains("[TIMER] [SERVER_RESPONSE] expires in"),
            "{text}"
        );
        assert!(!text.contains("100_TIMEOUT"), "{text}");
        assert!(text.contains("[COMPLETED] [TIMEOUT] all cleared"), "{text}");
    }

    /// A retrieval is set up to read its body, said as C's `xfer_setup`
    /// says it.
    #[test]
    fn a_retrieval_says_it_is_set_up_to_read() {
        let talk = in_the_clear();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = tracing(&mut m, &plain(), &url, b"multi", |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        let setups: Vec<&str> = ran
            .text
            .lines()
            .filter_map(|l| l.find("xfer_setup").map(|at| &l[at..]))
            .collect();
        assert_eq!(setups, ["xfer_setup: want_recv=1, want_send=0"]);
    }

    /// A message's `LIST` reads no body and sets nothing up: on a fresh
    /// connection, made wanting nothing, it goes from DID to DONE; after
    /// a retrieval over the same connection, whose socket is still
    /// wanted for reading (`want_recv`, which nothing turns off), to
    /// PERFORMING (`multistate_did`).
    #[test]
    fn a_listing_without_a_body_goes_to_done_on_a_fresh_connection() {
        let listed: &[u8] = b"+OK 1 9\r\n";
        let replies = [GREETING, CAPA, OK, OK, listed, MESSAGE, listed];
        let talk = Conversation::replies(&replies, false).greeting();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let list = |o: &mut Options| o.line.make_mut().unwrap().list_only = true;
        let did = |ran: &Ran| -> Vec<String> {
            let at = |l: &str| l.find("[DID] -> ").map(|at| l[at..].to_owned());
            ran.text.lines().filter_map(at).collect()
        };
        let ran = tracing(&mut m, &plain(), &url, b"multi", list);
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(did(&ran), ["[DID] -> [DONE]"], "{}", ran.text);
        let ran = tracing(&mut m, &plain(), &url, b"multi", |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(did(&ran), ["[DID] -> [PERFORMING]"], "{}", ran.text);
        let ran = tracing(&mut m, &plain(), &url, b"multi", list);
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(did(&ran), ["[DID] -> [PERFORMING]"], "{}", ran.text);
        assert_eq!(
            talk.received(),
            b"CAPA\r\nUSER u\r\nPASS p\r\nLIST 1\r\nRETR 1\r\nLIST 1\r\n"
        );
    }

    #[test]
    fn a_message_is_retrieved_after_a_clear_text_login() {
        let talk = in_the_clear();
        let mut m = serving(&[&talk]);
        let (result, body) = retrieve(
            &mut m,
            &SharedLibraries::new(Libraries::NONE).unwrap(),
            |_| {},
        );
        assert_eq!(result, Ok(()));
        assert_eq!(body, b"hello\r\n.dot\r\n");
        assert_eq!(talk.received(), b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
        // The connection says QUIT as it closes.
        drop(m);
        assert_eq!(
            talk.received(),
            b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\nQUIT\r\n"
        );
    }

    /// A server that upgrades to TLS on `STLS`, then logs the user in
    /// and gives message 1 under it; `after` follows its go-ahead in the
    /// same read.
    fn upgrading(after: &[u8]) -> Conversation {
        let mut go_ahead = OK.to_vec();
        go_ahead.extend_from_slice(after);
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let replies = [
            GREETING.to_vec(),
            CAPA.to_vec(),
            go_ahead,
            WELCOME.to_vec(),
            tls(b"+OK\r\nUSER\r\n.\r\n"),
            tls(OK),
            tls(OK),
            tls(MESSAGE),
        ];
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        Conversation::replies(&replies, false).greeting()
    }

    #[test]
    fn stls_upgrades_the_connection_before_the_login() {
        let talk = upgrading(b"");
        let mut m = serving(&[&talk]);
        let (result, body) = retrieve(&mut m, &with_tls(), |o| {
            o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        });
        assert_eq!(result, Ok(()));
        assert_eq!(body, b"hello\r\n.dot\r\n");
        let said = talk.received();
        assert!(
            said.starts_with(b"CAPA\r\nSTLS\r\nFAKETLS HELLO"),
            "{said:?}"
        );
        let user = fake::records(b"USER u\r\n").unwrap();
        assert!(said.windows(user.len()).any(|w| w == user), "{said:?}");
        assert!(
            !said.windows(6).any(|w| w == b"USER u"),
            "the login goes under TLS"
        );
    }

    /// The TLS STLS puts on is said as C says a filter put on top of the
    /// chain, each call of its connect said; once its handshake is made
    /// the connection is timed and said connected again, then its chain,
    /// as C's `Curl_conn_connect` does each time the whole chain
    /// connects, before the capabilities are asked again.
    #[test]
    fn stls_is_timed_and_said_connected() {
        let talk = upgrading(b"");
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = tracing(&mut m, &with_tls(), &url, b"multi,ssl", |o| {
            o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        let next = "[PROTOCONNECTING] -> [DO]";
        crate::multi::state::tls::assert_upgraded_in_place(&ran.text, 0, next);
    }

    /// Bytes after the go-ahead were not sent under TLS: refused before
    /// the upgrade (test 982).
    #[test]
    fn bytes_after_the_stls_go_ahead_are_refused() {
        let talk = upgrading(b"+OK pipelined\r\n");
        let mut m = serving(&[&talk]);
        let (result, _) = retrieve(&mut m, &with_tls(), |o| {
            o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        });
        assert_eq!(result, Err(ErrorKind::WeirdServerReply));
        assert_eq!(talk.received(), b"CAPA\r\nSTLS\r\n");
    }

    /// A connection logged in as one user serves no transfer of another,
    /// and one in the clear none that requires TLS; one logged in as the
    /// same user is reused.
    #[test]
    fn a_connection_is_reused_only_by_the_same_login_and_tls() {
        let first =
            Conversation::replies(&[GREETING, CAPA, OK, OK, MESSAGE, MESSAGE], false).greeting();
        let other_user = in_the_clear();
        let tls = upgrading(b"");
        let mut m = serving(&[&first, &other_user, &tls]);
        let libraries = with_tls();
        assert_eq!(retrieve(&mut m, &libraries, |_| {}).0, Ok(()));
        // The same login: the connection is reused, no login again.
        assert_eq!(retrieve(&mut m, &libraries, |_| {}).0, Ok(()));
        assert_eq!(
            first.received(),
            b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\nRETR 1\r\n"
        );
        // Another user: a connection of its own.
        let url = format!("pop3://v:p@127.0.0.1:{PORT}/1");
        let (result, _) = retrieve(&mut m, &libraries, |o| {
            o.set_url(Some(url.as_bytes())).unwrap();
        });
        assert_eq!(result, Ok(()));
        assert_eq!(
            other_user.received(),
            b"CAPA\r\nUSER v\r\nPASS p\r\nRETR 1\r\n"
        );
        // TLS required: not over either connection in the clear.
        let (result, _) = retrieve(&mut m, &libraries, |o| {
            o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        });
        assert_eq!(result, Ok(()));
        assert!(tls.received().starts_with(b"CAPA\r\nSTLS\r\n"));
        assert_eq!(
            first.received(),
            b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\nRETR 1\r\n"
        );
    }

    /// A connection serves only a transfer that would log in alike: one
    /// asking for the initial response, for other SASL mechanisms, or to
    /// try TLS where the connection did not, has one of its own, each
    /// logging in as it asks, where C reuses the first connection, logged
    /// in as the first transfer asked. Login options, the URL's or the
    /// application's, are a login property, as upstream documents: a
    /// transfer giving them reuses the connection as it logged in, as C's
    /// does.
    #[test]
    fn a_connection_serves_only_a_transfer_logging_in_alike() {
        use crate::options::{AuthMethods, HttpAuth};
        let first =
            Conversation::replies(&[GREETING, CAPA, OK, OK, MESSAGE, MESSAGE, MESSAGE], false)
                .greeting();
        let ir = in_the_clear();
        // Mechanisms other than the defaults log in by SASL's PLAIN.
        let sasl = b"+OK\r\nSASL PLAIN\r\n.\r\n";
        let mechs =
            Conversation::replies(&[GREETING, sasl, b"+ \r\n", OK, MESSAGE], false).greeting();
        let tried = Conversation::replies(&[GREETING, CAPA_USER, OK, OK, MESSAGE, MESSAGE], false)
            .greeting();
        let mut m = serving(&[&first, &ir, &mechs, &tried]);
        let libraries = with_tls();
        // What a connection was sent, up to its `QUIT` if the pool has
        // closed it since.
        let sent = |c: &Conversation| {
            let mut sent = c.received();
            if sent.ends_with(b"QUIT\r\n") {
                sent.truncate(sent.len() - 6);
            }
            sent
        };
        let login = b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n";
        assert_eq!(retrieve(&mut m, &libraries, |_| {}).0, Ok(()));
        assert_eq!(sent(&first), login);
        let ask_ir = |o: &mut Options| o.line.make_mut().unwrap().sasl_ir = true;
        assert_eq!(retrieve(&mut m, &libraries, ask_ir).0, Ok(()));
        assert_eq!(sent(&ir), login, "a connection of its own");
        // The URL's login options, then the application's: the first
        // connection, logged in as it was.
        let asks: [&dyn Fn(&mut Options); 2] = [
            &|o| {
                let url = format!("pop3://u:p;AUTH=PLAIN@127.0.0.1:{PORT}/1");
                o.set_url(Some(url.as_bytes())).unwrap();
            },
            &|o| o.line.make_mut().unwrap().login_options = Some(b"AUTH=LOGIN".to_vec()),
        ];
        let mut reused = login.to_vec();
        for (i, ask) in asks.into_iter().enumerate() {
            assert_eq!(retrieve(&mut m, &libraries, ask).0, Ok(()), "{i}");
            reused.extend_from_slice(b"RETR 1\r\n");
            assert_eq!(sent(&first), reused, "{i}: the first connection");
        }
        let (result, _) = retrieve(&mut m, &libraries, |o| {
            o.http.auth = HttpAuth(AuthMethods::BASIC | AuthMethods::DIGEST);
        });
        assert_eq!(result, Ok(()));
        assert_eq!(
            sent(&mechs),
            b"CAPA\r\nAUTH PLAIN\r\nAHUAcA==\r\nRETR 1\r\n"
        );
        // TLS tried, not offered: in the clear, where the first did not
        // try; a second transfer trying it is served by that connection.
        let try_tls = |o: &mut Options| o.line.make_mut().unwrap().use_ssl = UseSsl::Try;
        assert_eq!(retrieve(&mut m, &libraries, try_tls).0, Ok(()));
        assert_eq!(sent(&tried), login);
        assert_eq!(retrieve(&mut m, &libraries, try_tls).0, Ok(()));
        assert_eq!(
            sent(&tried),
            b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\nRETR 1\r\n"
        );
        assert_eq!(sent(&ir), login, "none reused the initial response's");
        assert_eq!(sent(&first), reused, "none reused the first since");
    }

    /// The capabilities of a server that takes a user and password.
    const CAPA_USER: &[u8] = b"+OK\r\nUSER\r\n.\r\n";
    /// RFC 1939's APOP example: its greeting, and mrose's digest of it.
    const GREET_APOP: &[u8] = b"+OK POP3 server ready <1896.697170952@dbc.mtview.ca.us>\r\n";
    const APOP_URL: &str = "pop3://mrose:tanstaaf@127.0.0.1:PORT/1";
    const URL: &str = "pop3://u:p@127.0.0.1:PORT/1";

    /// The greeting's timestamp logs in by APOP, before clear text.
    #[test]
    fn the_greeting_s_timestamp_logs_in_by_apop() {
        let (sent, ran) = against(&[GREET_APOP, CAPA_USER, OK, MESSAGE], APOP_URL, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(
            sent,
            b"CAPA\r\nAPOP mrose c4c9334bac560ecc979e58001b3e22fb\r\nRETR 1\r\n"
        );
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        // Each line the server says goes to the header handler.
        let mut lines = GREET_APOP.to_vec();
        lines.extend_from_slice(CAPA_USER);
        lines.extend_from_slice(OK);
        lines.extend_from_slice(b"+OK 9 octets\r\n");
        assert_eq!(ran.headers, lines);
        // The debug build says each change of state, once.
        if cfg!(feature = "debug-hooks") {
            let changes: Vec<&str> = ran
                .text
                .lines()
                .filter_map(|l| l.split_once(" state change from ").map(|(_, c)| c))
                .collect();
            assert_eq!(
                changes,
                [
                    "STOP to SERVERGREET",
                    "SERVERGREET to CAPA",
                    "CAPA to APOP",
                    "APOP to STOP",
                    "STOP to COMMAND",
                    "COMMAND to STOP"
                ],
                "{}",
                ran.text
            );
        }
        let (_, ran) = against(&[GREET_APOP, CAPA_USER, b"-ERR no\r\n"], APOP_URL, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
        assert!(
            ran.text.contains("Authentication failed: -"),
            "{}",
            ran.text
        );
    }

    /// A timestamp is the first bracketed word, and only one with an `@`.
    #[test]
    fn a_greeting_s_first_bracket_without_a_mailbox_offers_no_apop() {
        let greet = b"+OK ready <abc> <1896.697170952@dbc.mtview.ca.us>\r\n";
        let (sent, ran) = against(&[greet, CAPA_USER, OK, OK, MESSAGE], APOP_URL, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(sent, b"CAPA\r\nUSER mrose\r\nPASS tanstaaf\r\nRETR 1\r\n");
        let (sent, ran) = against(&[b"-ERR go away\r\n"], URL, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::WeirdServerReply));
        assert!(ran.text.contains("Got unexpected pop3-server response"));
        assert_eq!(sent, b"");
    }

    /// The SASL mechanisms CAPA names, each a word whole, are offered;
    /// a line too short to name a capability is passed over.
    #[test]
    fn the_capabilities_name_the_sasl_mechanisms() {
        let capa = b"+OK\r\nX\r\nSASL  PLAINx\tLOGIN\r\nUSER\r\n.\r\n";
        let replies: [&[u8]; 6] = [
            GREETING,
            capa,
            b"+ VXNlcm5hbWU6\r\n",
            b"+ UGFzc3dvcmQ6\r\n",
            OK,
            MESSAGE,
        ];
        let (sent, ran) = against(&replies, URL, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(sent, b"CAPA\r\nAUTH LOGIN\r\ndQ==\r\ncA==\r\nRETR 1\r\n");
    }

    /// The first response goes with `AUTH` when asked for, acting for
    /// the identity given.
    #[test]
    fn an_initial_response_acts_for_the_identity_given() {
        let capa = b"+OK\r\nSASL PLAIN\r\n.\r\n";
        let (sent, ran) = against(&[GREETING, capa, OK, MESSAGE], URL, |o| {
            o.line.make_mut().unwrap().sasl_ir = true;
            o.login.make_mut().unwrap().authzid =
                Some(crate::options::ForOrigin::new(b"boss".to_vec()));
        });
        assert_eq!(ran.result, Ok(()));
        assert_eq!(sent, b"CAPA\r\nAUTH PLAIN Ym9zcwB1AHA=\r\nRETR 1\r\n");
    }

    /// A message id or a command that does not decode fails the request
    /// in DO, after the login, as C reads them in `pop3_do`; the
    /// connection closes with its QUIT.
    #[test]
    fn what_does_not_decode_fails_after_the_login() {
        let replies: [&[u8]; 5] = [GREETING, CAPA_USER, OK, OK, OK];
        let undecoded: [(&str, Option<&[u8]>); 3] = [
            ("pop3://u:p@127.0.0.1:PORT/%00", None),
            ("pop3://u:p@127.0.0.1:PORT/1%0a", None),
            (URL, Some(b"LIST%00")),
        ];
        for (url, custom) in undecoded {
            let talk = Conversation::replies(&replies, false).greeting();
            let mut m = serving(&[&talk]);
            let url = url.replace("PORT", &PORT.to_string());
            let ran = transfer(&mut m, &plain(), &url, |o| {
                o.http.custom.make_mut().unwrap().method = custom.map(<[u8]>::to_vec);
            });
            assert_eq!(ran.result, Err(ErrorKind::UrlMalformat), "{url}");
            drop(m);
            assert_eq!(
                talk.received(),
                b"CAPA\r\nUSER u\r\nPASS p\r\nQUIT\r\n",
                "{url} {custom:?}"
            );
        }
    }

    /// A mechanism cancelled with nothing to fall back on fails the
    /// login.
    #[test]
    fn a_cancelled_mechanism_with_nothing_after_it_is_denied() {
        let capa = b"+OK\r\nSASL CRAM-MD5\r\n.\r\n";
        let replies: [&[u8]; 4] = [GREETING, capa, b"+ Rubbish\r\n", b"-ERR\r\n"];
        let (sent, ran) = against(&replies, URL, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
        assert_eq!(sent, b"CAPA\r\nAUTH CRAM-MD5\r\n*\r\n");
        assert!(
            ran.text.contains("Authentication cancelled"),
            "{}",
            ran.text
        );
    }

    /// Each change of SASL's state is said after the command that makes
    /// it, a cancel's too, as C changes it after sending
    /// (`Curl_sasl_start`, `Curl_sasl_continue`).
    #[test]
    fn sasl_s_changes_of_state_follow_their_commands() {
        let capa = b"+OK\r\nSASL CRAM-MD5\r\n.\r\n";
        let replies: [&[u8]; 4] = [GREETING, capa, b"+ Rubbish\r\n", b"-ERR\r\n"];
        let said = crate::proto::pingpong::Said::default();
        let (_, ran) = against(&replies, URL, |o| {
            o.callbacks
                .rare
                .set(
                    |r| &mut r.debug,
                    Some(Handler::debug(said.clone()).unwrap()),
                )
                .unwrap();
        });
        assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
        let want: Vec<&str> = [
            "> CAPA",
            "> AUTH CRAM-MD5",
            "SASL STOP to CRAMMD5",
            "> *",
            "SASL CRAMMD5 to CANCEL",
        ]
        .into_iter()
        .filter(|l| cfg!(feature = "debug-hooks") || !l.starts_with("SASL"))
        .collect();
        assert_eq!(said.sasl(), want);
    }

    /// A server that refuses CAPA is taken to log users in in the clear;
    /// one whose CAPA offers no way leaves nothing to log in with.
    #[test]
    fn a_server_without_capa_takes_clear_text() {
        let (sent, ran) = against(&[GREETING, b"-ERR\r\n", OK, OK, MESSAGE], URL, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(sent, b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
        let (sent, ran) = against(&[GREETING, b"+OK\r\n.\r\n"], URL, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
        assert_eq!(sent, b"CAPA\r\n");
        assert!(
            ran.text
                .contains("SASL: no auth mechanism was offered or recognized")
        );
    }

    /// A user or a password refused is access denied.
    #[test]
    fn a_refused_user_or_password_is_denied() {
        let (sent, ran) = against(&[GREETING, CAPA_USER, b"-ERR\r\n"], URL, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
        assert_eq!(sent, b"CAPA\r\nUSER u\r\n");
        assert!(ran.text.contains("Access denied. -"));
        let (sent, ran) = against(&[GREETING, CAPA_USER, OK, b"-ERR\r\n"], URL, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
        assert_eq!(sent, b"CAPA\r\nUSER u\r\nPASS p\r\n");
    }

    /// TLS tried for goes on in the clear where the server has no `STLS`
    /// or refuses it; TLS required fails there.
    #[test]
    fn tls_tried_for_falls_back_and_tls_required_fails() {
        let tried = |o: &mut Options| o.line.make_mut().unwrap().use_ssl = UseSsl::Try;
        let required = |o: &mut Options| o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        let (sent, ran) = against(&[GREETING, CAPA_USER, OK, OK, MESSAGE], URL, tried);
        assert_eq!(ran.result, Ok(()));
        assert_eq!(sent, b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
        let (sent, ran) = against(&[GREETING, b"-ERR\r\n"], URL, required);
        assert_eq!(ran.result, Err(ErrorKind::UseSslFailed));
        assert_eq!(sent, b"CAPA\r\n");
        assert!(ran.text.contains("STLS not supported."));
        let refused: [&[u8]; 6] = [GREETING, CAPA, b"-ERR\r\n", OK, OK, MESSAGE];
        let (sent, ran) = against(&refused, URL, tried);
        assert_eq!(ran.result, Ok(()));
        assert_eq!(sent, b"CAPA\r\nSTLS\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
        let (sent, ran) = against(&refused[..3], URL, required);
        assert_eq!(ran.result, Err(ErrorKind::UseSslFailed));
        assert_eq!(sent, b"CAPA\r\nSTLS\r\n");
        assert!(ran.text.contains("STARTTLS denied"));
    }

    /// No message is a listing; a message's listing, for a list only, is
    /// one line, no body; the application's command replaces either, its
    /// body as the command's.
    #[test]
    fn the_command_is_a_listing_a_retrieval_or_the_application_s() {
        let login: [&[u8]; 4] = [GREETING, CAPA_USER, OK, OK];
        let with = |last: &'static [u8]| {
            let mut r = login.to_vec();
            r.push(last);
            r
        };
        let listing = b"+OK 2 messages\r\n1 10\r\n2 20\r\n.\r\n";
        let (sent, ran) = against(&with(listing), "pop3://u:p@127.0.0.1:PORT/", |_| {});
        assert_eq!(ran.result, Ok(()));
        assert!(sent.ends_with(b"PASS p\r\nLIST\r\n"));
        assert_eq!(ran.body, b"1 10\r\n2 20\r\n");
        let (sent, ran) = against(&with(b"+OK 1 10\r\n"), URL, |o| {
            o.line.make_mut().unwrap().list_only = true;
        });
        assert_eq!(ran.result, Ok(()));
        assert!(sent.ends_with(b"PASS p\r\nLIST 1\r\n"));
        assert_eq!(ran.body, b"");
        let (sent, ran) = against(&with(OK), URL, |o| {
            o.http.custom.make_mut().unwrap().method = Some(b"DELE".to_vec());
        });
        assert_eq!(ran.result, Ok(()));
        assert!(sent.ends_with(b"PASS p\r\nDELE 1\r\n"));
        assert_eq!(ran.body, b"");
        let (sent, ran) = against(&with(MESSAGE), URL, |o| {
            o.http.custom.make_mut().unwrap().method = Some(Vec::new());
        });
        assert_eq!(ran.result, Ok(()));
        assert!(sent.ends_with(b"PASS p\r\nRETR 1\r\n"));
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        let (_, ran) = against(&with(b"-ERR no such message\r\n"), URL, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::WeirdServerReply));
    }

    /// A body that comes a few bytes a read is read on to its end; sends
    /// the connection refuses for a while go once it takes them.
    #[test]
    fn a_slow_server_is_waited_for_both_ways() {
        let replies: [&[u8]; 5] = [GREETING, CAPA_USER, OK, OK, MESSAGE];
        let talk = Conversation::replies(&replies, false)
            .greeting()
            .giving(std::num::NonZeroUsize::new(3).unwrap());
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &plain(), &url, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        let talk = Conversation::replies(&replies, false)
            .greeting()
            .stalling_sends_after(1, 2);
        let mut m = serving(&[&talk]);
        let ran = transfer(&mut m, &plain(), &url, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(talk.received(), b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
    }

    /// One transfer of `URL` against a server answering `replies`, after
    /// its greeting: what it was sent once the multi is gone, its
    /// connection's goodbye included, and what came of it.
    fn against_to_the_end(replies: &[&[u8]], set: impl FnOnce(&mut Options)) -> (Vec<u8>, Ran) {
        let talk = Conversation::replies(replies, false).greeting();
        let mut m = serving(&[&talk]);
        let url = URL.replace("PORT", &PORT.to_string());
        let ran = transfer(&mut m, &plain(), &url, set);
        drop(m);
        (talk.received(), ran)
    }

    /// A server that does not answer the login in time fails the
    /// transfer, cut short in PROTOCONNECTING: its connection is closed
    /// without a `QUIT` (`multistate_protoconnecting`'s premature
    /// `multi_done`), as the C build does.
    #[test]
    fn a_server_that_does_not_answer_times_out() {
        let (sent, ran) = against_to_the_end(&[GREETING], |o| {
            o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(1000);
        });
        assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
        assert_eq!(sent, b"CAPA\r\n");
        assert!(ran.text.contains("server response timeout"), "{}", ran.text);
        assert!(ran.text.contains("closing connection #0"), "{}", ran.text);
    }

    /// The transfer's own time running out while the command waits for
    /// its answer cuts it short: no `QUIT` (`multi_handle_timeout`'s
    /// premature `multi_done`), as the C build does.
    #[test]
    fn a_transfer_out_of_time_says_no_quit() {
        let (sent, ran) = against_to_the_end(&[GREETING, CAPA_USER, OK, OK], |o| {
            o.limits.total = crate::time::TimeLimit::from_millis(1000);
        });
        assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
        assert_eq!(sent, b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
        assert!(ran.text.contains("closing connection #0"), "{}", ran.text);
    }

    /// `pop3s` speaks TLS from the start.
    #[test]
    fn pop3s_speaks_tls_from_the_start() {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let replies = [
            WELCOME.to_vec(),
            tls(GREETING),
            tls(CAPA_USER),
            tls(OK),
            tls(OK),
            tls(MESSAGE),
        ];
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        let talk = Conversation::replies(&replies, false).per_send();
        let mut m = serving(&[&talk]);
        let url = format!("pop3s://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &with_tls(), &url, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        assert!(talk.received().starts_with(b"FAKETLS HELLO"));
    }

    /// A connection upgraded by STLS serves a transfer requiring TLS made
    /// with the same settings, without a login again, and not one whose
    /// TLS would be made otherwise.
    #[test]
    fn an_upgraded_connection_serves_only_the_same_tls_settings() {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let replies = [
            GREETING.to_vec(),
            CAPA.to_vec(),
            OK.to_vec(),
            WELCOME.to_vec(),
            tls(b"+OK\r\nUSER\r\n.\r\n"),
            tls(OK),
            tls(OK),
            tls(MESSAGE),
            tls(MESSAGE),
        ];
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        let upgraded = Conversation::replies(&replies, false).greeting();
        let other = upgrading(b"");
        let mut m = serving(&[&upgraded, &other]);
        let libraries = with_tls();
        let required = |o: &mut Options| o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        assert_eq!(retrieve(&mut m, &libraries, required).0, Ok(()));
        let before = upgraded.received().len();
        assert_eq!(
            retrieve(&mut m, &libraries, required),
            (Ok(()), b"hello\r\n.dot\r\n".to_vec())
        );
        let retr = tls(b"RETR 1\r\n");
        assert_eq!(upgraded.received()[before..], retr[..], "reused, logged in");
        assert_eq!(other.received(), b"");
        let (result, _) = retrieve(&mut m, &libraries, |o| {
            required(o);
            o.tls.verify_peer = false;
        });
        assert_eq!(result, Ok(()));
        assert!(other.received().starts_with(b"CAPA\r\nSTLS\r\n"));
    }

    /// A connection over TLS from the start serves a transfer of its
    /// family that may reuse TLS, and asks for it.
    #[test]
    fn a_pop3s_connection_serves_a_pop3_transfer() {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let replies = [
            WELCOME.to_vec(),
            tls(GREETING),
            tls(CAPA_USER),
            tls(OK),
            tls(OK),
            tls(MESSAGE),
            tls(MESSAGE),
        ];
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        let secure = Conversation::replies(&replies, false).per_send();
        let mut m = serving(&[&secure]);
        let libraries = with_tls();
        let url = format!("pop3s://u:p@127.0.0.1:{PORT}/1");
        assert_eq!(transfer(&mut m, &libraries, &url, |_| {}).result, Ok(()));
        let before = secure.received().len();
        let (result, body) = retrieve(&mut m, &libraries, |o| {
            o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        });
        assert_eq!(result, Ok(()));
        assert_eq!(body, b"hello\r\n.dot\r\n");
        assert_eq!(secure.received()[before..], tls(b"RETR 1\r\n")[..]);
    }

    /// A connection over TLS from the start serves a transfer of its own
    /// scheme that requires TLS, its TLS made with that transfer's
    /// settings (`url_match_ssl_config`), as an FTPS one does (test 407).
    #[test]
    fn a_pop3s_connection_serves_a_pop3s_transfer_requiring_tls() {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let replies = [
            WELCOME.to_vec(),
            tls(GREETING),
            tls(CAPA_USER),
            tls(OK),
            tls(OK),
            tls(MESSAGE),
            tls(MESSAGE),
        ];
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        let secure = Conversation::replies(&replies, false).per_send();
        let mut m = serving(&[&secure]);
        let libraries = with_tls();
        let url = format!("pop3s://u:p@127.0.0.1:{PORT}/1");
        let required = |o: &mut Options| o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        assert_eq!(transfer(&mut m, &libraries, &url, required).result, Ok(()));
        let before = secure.received().len();
        let ran = transfer(&mut m, &libraries, &url, required);
        assert_eq!(ran.result, Ok(()));
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        assert_eq!(secure.received()[before..], tls(b"RETR 1\r\n")[..]);
    }

    /// A connection that logged in as no one serves no transfer with
    /// credentials.
    #[test]
    fn a_connection_without_a_login_serves_none_with_one() {
        let anonymous = Conversation::replies(&[GREETING, CAPA_USER, MESSAGE], false).greeting();
        let named = in_the_clear();
        let mut m = serving(&[&anonymous, &named]);
        let url = format!("pop3://127.0.0.1:{PORT}/1");
        assert_eq!(transfer(&mut m, &plain(), &url, |_| {}).result, Ok(()));
        assert_eq!(anonymous.received(), b"CAPA\r\nRETR 1\r\n");
        assert_eq!(retrieve(&mut m, &plain(), |_| {}).0, Ok(()));
        assert_eq!(named.received(), b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
    }

    /// A `.netrc` entry logs in where the URL names no one, but not one
    /// with a control byte, which POP3 takes in no credentials.
    #[test]
    fn a_netrc_entry_logs_in_without_control_bytes() {
        use crate::options::NetrcMode;
        let path =
            std::env::temp_dir().join(format!("curl-core-pop3-netrc-{}", std::process::id()));
        let file = path.as_os_str().as_encoded_bytes().to_vec();
        let netrc = |o: &mut Options| {
            o.netrc.make_mut().unwrap().mode = NetrcMode::Required;
            o.netrc.make_mut().unwrap().file = Some(file.clone());
        };
        let anonymous = "pop3://127.0.0.1:PORT/1";
        std::fs::write(&path, b"machine 127.0.0.1 login nu password np\n").unwrap();
        let (sent, ran) = against(&[GREETING, CAPA_USER, OK, OK, MESSAGE], anonymous, netrc);
        assert_eq!(ran.result, Ok(()));
        assert_eq!(sent, b"CAPA\r\nUSER nu\r\nPASS np\r\nRETR 1\r\n");
        for entry in [
            &b"machine 127.0.0.1 login nu password \"n\\rp\"\n"[..],
            b"machine 127.0.0.1 login \"n\\ru\" password np\n",
        ] {
            std::fs::write(&path, entry).unwrap();
            let (sent, ran) = against(&[GREETING], anonymous, netrc);
            assert_eq!(ran.result, Err(ErrorKind::ReadError));
            assert_eq!(sent, b"");
            assert!(
                ran.text
                    .contains("control code detected in .netrc credentials"),
                "{}",
                ran.text
            );
        }
        std::fs::remove_file(&path).unwrap();
    }

    /// Without a TLS library, `pop3s` is a protocol the build leaves out.
    #[test]
    fn pop3s_needs_a_tls_library() {
        let (sent, ran) = against(&[GREETING], "pop3s://u:p@127.0.0.1:PORT/1", |_| {});
        assert_eq!(ran.result, Err(ErrorKind::UnsupportedProtocol));
        assert_eq!(sent, b"");
    }

    /// `AUTH`, the mechanism, a space, the initial response and CRLF fit
    /// POP3's line of 255: a response that would not goes after the
    /// server's prompt.
    #[test]
    fn an_initial_response_fits_pop3_s_line() {
        let capa = b"+OK\r\nSASL PLAIN\r\n.\r\n";
        let auth_line = |user_len: usize| {
            let url = format!("pop3://{}:@127.0.0.1:PORT/1", "u".repeat(user_len));
            let (sent, _) = against(&[GREETING, capa, OK, MESSAGE], &url, |o| {
                o.line.make_mut().unwrap().sasl_ir = true;
            });
            let line = sent.split(|&b| b == b'\n').nth(1).unwrap().to_vec();
            String::from_utf8(line).unwrap()
        };
        // Two zero bytes and 178: 180 bytes, 240 encoded, 245 with PLAIN.
        assert_eq!(auth_line(178).len(), "AUTH PLAIN ".len() + 240 + 1);
        // 183 bytes, 244 encoded: 249, over 247.
        assert_eq!(auth_line(181), "AUTH PLAIN\r");
    }

    /// A server that does not answer the command in time fails it too,
    /// in DOING, which is not cut short: the connection is shut down
    /// with a `QUIT` (`multistate_doing`'s `multi_done`, not premature),
    /// as the C build does.
    #[test]
    fn a_server_that_does_not_answer_the_command_times_out() {
        let (sent, ran) = against_to_the_end(&[GREETING, CAPA_USER, OK, OK], |o| {
            o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(1000);
        });
        assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
        assert_eq!(sent, b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\nQUIT\r\n");
        assert!(ran.text.contains("server response timeout"), "{}", ran.text);
        assert!(
            ran.text.contains("shutting down connection #0"),
            "{}",
            ran.text
        );
    }

    /// A server that closes before it answers fails the read, said as C
    /// says it but for the errno, which is 0: C's is the stale 115
    /// (`EINPROGRESS`) its connect left (DIVERGENCE.md).
    #[test]
    fn a_server_that_closes_fails_the_read() {
        let talk = Conversation::replies(&[GREETING], true).greeting();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &plain(), &url, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::RecvError));
        assert!(
            ran.text.contains("response reading failed (errno: 0)"),
            "{}",
            ran.text
        );
    }

    /// A body the server ends by closing, no dot after it, is a partial
    /// file (upstream 84c1f4e748), what came of it delivered, its CRLF
    /// held as the marker's start, as C holds it. The transfer's failure
    /// closes its connection without a `QUIT` (`pop3_done` with a bad
    /// status, the transfer ended prematurely), and the next transfer
    /// makes its own.
    #[test]
    fn a_body_ended_by_closing_is_a_partial_file() {
        let cut = b"+OK here\r\nbody line\r\n";
        let first = Conversation::replies(&[GREETING, CAPA_USER, OK, OK, cut], true).greeting();
        let fresh = in_the_clear();
        let mut m = serving(&[&first, &fresh]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &plain(), &url, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::PartialFile), "{}", ran.text);
        assert_eq!(ran.body, b"body line");
        assert!(
            ran.text
                .contains("POP3 response ended before the end-of-body marker\n"),
            "{}",
            ran.text
        );
        // The end of input said as C's debug build says it (`sendrecv_dl`).
        if cfg!(feature = "debug-hooks") {
            assert!(
                ran.text.contains("sendrecv_dl: we are done\n"),
                "{}",
                ran.text
            );
        }
        assert!(!ran.text.contains("left intact"), "{}", ran.text);
        let next = transfer(&mut m, &plain(), &url, |_| {});
        assert_eq!(next.result, Ok(()), "{}", next.text);
        assert!(!next.text.contains("seems to be dead"), "{}", next.text);
        assert_eq!(first.received(), b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
    }

    /// Retrieve message 1 twice over `m`, the second set as `set` says:
    /// what came of the second.
    fn twice(m: &mut Multi, set: impl FnOnce(&mut Options)) -> Ran {
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let first = transfer(m, &plain(), &url, |_| {});
        assert_eq!(first.result, Ok(()));
        transfer(m, &plain(), &url, set)
    }

    /// A server whose connection breaks once the first transfer is over:
    /// a send after its first four fails.
    fn breaking() -> Conversation {
        Conversation::replies(&[GREETING, CAPA_USER, OK, OK, MESSAGE], false)
            .greeting()
            .breaking_after(4)
    }

    /// A reused connection whose peer is gone fails the command's send:
    /// the request, which nothing came back for, is made again on a fresh
    /// connection, as a retry of a protocol without HTTP's follow is,
    /// nothing said of another request (`multistate_do`,
    /// `Curl_retry_request`, `multi_follow`).
    #[test]
    fn a_command_a_reused_connection_cannot_send_is_retried() {
        let first = breaking();
        let fresh = in_the_clear();
        let mut m = serving(&[&first, &fresh]);
        let ran = twice(&mut m, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        assert_eq!(fresh.received(), b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
        let retried = "Connection died, retrying a fresh connect (retry count: 1)";
        assert!(ran.text.contains(retried), "{}", ran.text);
        assert!(!ran.text.contains("Issue another request"), "{}", ran.text);
    }

    /// No body wanted (`NOBODY`), the request is not made again: C's
    /// `req.no_body` stands until the command is sent.
    #[test]
    fn a_command_wanting_no_body_is_not_retried() {
        let first = breaking();
        let fresh = in_the_clear();
        let mut m = serving(&[&first, &fresh]);
        let ran = twice(&mut m, |o| o.method = crate::options::Method::Head);
        assert_eq!(ran.result, Err(ErrorKind::SendError));
        assert_eq!(fresh.received(), b"");
        assert!(!ran.text.contains("Connection died"), "{}", ran.text);
    }

    /// An upload is not made again (`state.upload`), whatever POP3 makes
    /// of it.
    #[test]
    fn an_upload_a_reused_connection_cannot_send_is_not_retried() {
        let first = breaking();
        let fresh = in_the_clear();
        let mut m = serving(&[&first, &fresh]);
        let ran = twice(&mut m, |o| o.method = crate::options::Method::Upload);
        assert_eq!(ran.result, Err(ErrorKind::SendError));
        assert_eq!(fresh.received(), b"");
        assert!(!ran.text.contains("Connection died"), "{}", ran.text);
    }

    /// A reused connection reset once the command's answer came, before
    /// any of its body: the answer's line was read (`headerbytecount`),
    /// so the request is not made again, and the read's failure stands.
    #[test]
    fn a_reset_after_the_answer_is_not_retried() {
        let replies: [&[u8]; 6] = [GREETING, CAPA_USER, OK, OK, MESSAGE, b"+OK 9 octets\r\n"];
        let first = Conversation::replies(&replies, false)
            .greeting()
            .resetting();
        let fresh = in_the_clear();
        let mut m = serving(&[&first, &fresh]);
        let ran = twice(&mut m, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::RecvError));
        assert_eq!(fresh.received(), b"");
        assert!(!ran.text.contains("Connection died"), "{}", ran.text);
    }

    /// A read that fails, during the login or the body, fails the
    /// transfer, said once: by the socket, as C's socket filter says it,
    /// or else by the protocol, for a layer that failed without saying
    /// why (the fake TLS library's record it cannot read).
    #[test]
    fn a_read_failure_is_said_once() {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let garbage: &[u8] = b"not a record";
        let mut body = tls(b"+OK 9 octets\r\nhel");
        body.extend_from_slice(garbage);
        let secure = [
            WELCOME.to_vec(),
            tls(GREETING),
            tls(CAPA_USER),
            tls(OK),
            tls(OK),
            body,
        ];
        let secure: Vec<&[u8]> = secure.iter().map(Vec::as_slice).collect();
        let mut login = secure[..2].to_vec();
        login.push(garbage);
        let plain_body: [&[u8]; 5] = [GREETING, CAPA_USER, OK, OK, b"+OK 9 octets\r\nhel"];
        let cases = [
            (
                Conversation::replies(&[GREETING], false)
                    .greeting()
                    .resetting(),
                "pop3",
                false,
            ),
            (
                Conversation::replies(&plain_body, false)
                    .greeting()
                    .resetting(),
                "pop3",
                true,
            ),
            (
                Conversation::replies(&login, false).per_send(),
                "pop3s",
                false,
            ),
            (
                Conversation::replies(&secure, false).per_send(),
                "pop3s",
                true,
            ),
        ];
        for (talk, scheme, has_body) in cases {
            let mut m = serving(&[&talk]);
            let url = format!("{scheme}://u:p@127.0.0.1:{PORT}/1");
            let ran = transfer(&mut m, &with_tls(), &url, |_| {});
            assert_eq!(ran.result, Err(ErrorKind::RecvError), "{}", ran.text);
            let body: &[u8] = if has_body { b"hel" } else { b"" };
            assert_eq!(ran.body, body);
            let failures = ran
                .text
                .lines()
                .filter(|l| l.starts_with("Recv failure: "))
                .count();
            assert_eq!(failures, 1, "{scheme}: {}", ran.text);
            // A body's read failing ends its pass of `sendrecv_dl`, as C's
            // debug build says.
            let said = ran.text.contains("sendrecv_dl() -> 56\n");
            let debug = cfg!(feature = "debug-hooks");
            assert_eq!(said, has_body && debug, "{scheme}: {}", ran.text);
        }
    }

    /// A connection upgraded by STLS serves a transfer that does not ask
    /// for TLS, of its family, only if that transfer would make TLS with
    /// the same settings (`url_match_ssl_use`'s
    /// `Curl_ssl_conn_config_match`).
    #[test]
    fn an_upgraded_connection_serves_a_transfer_not_asking_for_tls_alike() {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let replies = [
            GREETING.to_vec(),
            CAPA.to_vec(),
            OK.to_vec(),
            WELCOME.to_vec(),
            tls(b"+OK\r\nUSER\r\n.\r\n"),
            tls(OK),
            tls(OK),
            tls(MESSAGE),
            tls(MESSAGE),
        ];
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        let upgraded = Conversation::replies(&replies, false).greeting();
        let clear = in_the_clear();
        let mut m = serving(&[&upgraded, &clear]);
        let libraries = with_tls();
        let required = |o: &mut Options| o.line.make_mut().unwrap().use_ssl = UseSsl::All;
        assert_eq!(retrieve(&mut m, &libraries, required).0, Ok(()));
        let before = upgraded.received().len();
        assert_eq!(
            retrieve(&mut m, &libraries, |_| {}),
            (Ok(()), b"hello\r\n.dot\r\n".to_vec())
        );
        assert_eq!(upgraded.received()[before..], tls(b"RETR 1\r\n")[..]);
        assert_eq!(clear.received(), b"");
        let (result, _) = retrieve(&mut m, &libraries, |o| o.tls.verify_peer = false);
        assert_eq!(result, Ok(()));
        assert_eq!(clear.received(), b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
    }

    /// A POP3 transfer through an HTTP proxy tunnels: an HTTP proxy
    /// cannot be handed a POP3 request (`Curl_init_proxy`).
    #[test]
    fn pop3_tunnels_through_an_http_proxy() {
        let mut tunnel = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
        tunnel.extend_from_slice(GREETING);
        let replies: [&[u8]; 5] = [&tunnel, CAPA_USER, OK, OK, MESSAGE];
        let talk = Conversation::replies(&replies, false).per_send();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@pop.example:{PORT}/1");
        let ran = transfer(&mut m, &plain(), &url, |o| {
            o.set_proxy_url(Some(format!("127.0.0.1:{PORT}").into_bytes()))
                .unwrap();
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        let sent = talk.received();
        let connect = format!("CONNECT pop.example:{PORT} HTTP/1.1\r\n");
        assert!(sent.starts_with(connect.as_bytes()), "{sent:?}");
        let commands = b"\r\n\r\nCAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n";
        assert!(sent.ends_with(commands), "{sent:?}");
    }

    /// The proxy's answer to `CONNECT` for a POP3 transfer is delivered
    /// but not kept for the headers API, as C collects headers for
    /// HTTP's transfers only (`Curl_headers_init`; the C build's tests
    /// 1320 and 3555 trace no `header_collect`).
    #[test]
    fn a_tunnel_s_answer_is_not_collected() {
        let mut tunnel = b"HTTP/1.1 200 Connection established\r\nVia: tunnel\r\n\r\n".to_vec();
        tunnel.extend_from_slice(GREETING);
        let replies: [&[u8]; 5] = [&tunnel, CAPA_USER, OK, OK, MESSAGE];
        let talk = Conversation::replies(&replies, false).per_send();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@pop.example:{PORT}/1");
        let ran = tracing(&mut m, &plain(), &url, b"write", |o| {
            o.set_proxy_url(Some(format!("127.0.0.1:{PORT}").into_bytes()))
                .unwrap();
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert!(!ran.text.contains("header_collect"), "{}", ran.text);
        // Delivered all the same, as a CONNECT header (type 0x14).
        assert!(
            ran.text.contains("client_write(type=14, len=13) -> 0"),
            "{}",
            ran.text
        );
    }

    /// Each line the server says is written to the application as
    /// information, not a header (`CLIENTWRITE_INFO`, type 2), as the C
    /// build's write trace has it.
    #[test]
    fn the_server_s_lines_are_written_as_information() {
        let talk = in_the_clear();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = tracing(&mut m, &plain(), &url, b"write", |_| {});
        assert_eq!(ran.result, Ok(()));
        for line in [
            "[WRITE] download_write header(type=2, blen=11) -> 0",
            "[WRITE] client_write(type=2, len=11) -> 0",
            "[WRITE] client_write(type=2, len=14) -> 0",
            // The request's end, through the writers' last
            // (`Curl_cw_out_done`).
            "[WRITE] [OUT] done",
        ] {
            assert!(ran.text.lines().any(|l| l == line), "{line}: {}", ran.text);
        }
    }

    /// The server's lines start no response's time: a command answered
    /// with no body marks none, where a body marks it as it comes, as the
    /// C build's `-w %{time_starttransfer}` has it (`cw_download_write`,
    /// with `upload_done` never set). The command without a body goes from
    /// DID to DONE over its fresh connection.
    #[test]
    fn only_a_body_starts_the_response_s_time() {
        let marked = |custom: &[u8], last: &[u8], next: &str| {
            let talk =
                Conversation::replies(&[GREETING, CAPA_USER, OK, OK, last], false).greeting();
            let mut m = serving(&[&talk]);
            let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
            let ran = tracing(&mut m, &plain(), &url, b"multi", |o| {
                o.http.custom.make_mut().unwrap().method = Some(custom.to_vec());
            });
            assert_eq!(ran.result, Ok(()), "{}", ran.text);
            let did = format!("[MULTI] [DID] -> [{next}]");
            assert!(ran.text.contains(&did), "{}", ran.text);
            ran.text.contains("[PGRS-STARTTRANSFER]")
        };
        assert!(!marked(b"DELE", OK, "DONE"));
        assert!(marked(b"RETR", MESSAGE, "PERFORMING"));
    }

    /// The back and forth reads on every pass without polling first: a
    /// server that has said nothing is read, and each read comes to
    /// nothing (`Curl_pp_statemach` without `block`, upstream
    /// 13fce6c1d5), until the time to answer is out.
    #[test]
    fn a_silent_server_is_read_each_pass_for_nothing() {
        let talk = Conversation::replies(&[GREETING], false).greeting().held();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = tracing(&mut m, &plain(), &url, b"tcp", |o| {
            o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(1000);
        });
        assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
        assert!(ran.text.contains("server response timeout"), "{}", ran.text);
        let reads: Vec<&str> = ran
            .text
            .lines()
            .filter(|l| l.starts_with("[TCP] recv("))
            .collect();
        assert!(!reads.is_empty(), "{}", ran.text);
        assert!(
            reads.iter().all(|l| *l == "[TCP] recv(len=900) -> 81, 0"),
            "{reads:#?}"
        );
    }

    /// The server's time to answer wakes the transfer as it runs out,
    /// and runs from the transfer's whole time once the request is being
    /// made, not from the connect's (`Curl_pp_state_timeleft_ms`,
    /// `Curl_timeleft_ms`).
    #[test]
    fn the_time_to_answer_wakes_the_transfer_and_outlives_the_connect_s() {
        let (sent, ran) = against(&[GREETING, CAPA_USER, OK, OK], URL, |o| {
            o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(2500);
            o.limits.connect = crate::time::TimeLimit::from_millis(1000);
        });
        assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
        assert!(sent.ends_with(b"RETR 1\r\nQUIT\r\n"), "{sent:?}");
        assert!(ran.text.contains("server response timeout"), "{}", ran.text);
        let total = ran.total.as_millis();
        assert!((2500..2600).contains(&total), "{total} ms");
    }

    /// A transfer of message 1 as `u:p` added to `m` and not driven, set
    /// as `set` says, its body kept by `writer` and its trace's text in
    /// the `Seen`.
    fn added(
        m: &mut Multi,
        libraries: &SharedLibraries,
        components: &[u8],
        writer: impl WriteHandler + 'static,
        set: impl FnOnce(&mut Options),
    ) -> (crate::multi::TransferId, Seen) {
        let mut e = Easy::new();
        e.set_libraries(libraries.clone());
        let traced = crate::components::Components::new().unwrap();
        traced.configure(components);
        e.set_components(Some(traced));
        let seen = Seen::default();
        let o = e.options_mut();
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.callbacks.write = Some(Handler::write(writer).unwrap());
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
        set(o);
        (m.add(Box::new(e), (), &mut NoEvents).unwrap(), seen)
    }

    /// What the transfers of `m` wait for on their sockets.
    fn waits(m: &mut Multi) -> Vec<crate::conn::io::Events> {
        let mut seen = Vec::new();
        m.sockets(&mut NoEvents, |_, events| seen.push(events))
            .unwrap();
        seen
    }

    /// Takes the body, pausing at its first piece.
    #[derive(Clone, Default)]
    struct PausesOnce {
        got: Arc<Lock<Vec<u8>>>,
        paused: Arc<crate::test_cell::Cell<bool>>,
    }

    impl WriteHandler for PausesOnce {
        fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
            if !self.paused.replace(true) {
                return Write::Pause;
            }
            self.got.lock().unwrap().extend_from_slice(body);
            Write::Took(body.len())
        }
    }

    /// Lines past the end of a reply wait for the next command, which
    /// takes the first of them as its answer: the state machine stops at
    /// the reply that ends its state, and the next step runs on what it
    /// holds without waiting on the socket (`pop3_statemachine`'s loop,
    /// `Curl_pp_moredata`). The phase is said done as its state stops,
    /// the answer refused (`pop3_perform`).
    #[test]
    fn lines_past_a_reply_answer_the_next_command() {
        let (sent, ran) = against(
            &[GREETING, CAPA_USER, OK, b"+OK\r\n-ERR early\r\n"],
            URL,
            |_| {},
        );
        assert_eq!(ran.result, Err(ErrorKind::WeirdServerReply), "{}", ran.text);
        assert!(sent.ends_with(b"PASS p\r\nRETR 1\r\nQUIT\r\n"), "{sent:?}");
        // As C's debug build says it.
        if cfg!(feature = "debug-hooks") {
            let after = ran
                .text
                .split("DO phase starts\n")
                .nth(1)
                .unwrap_or_default();
            assert!(
                after.contains("to STOP\nDO phase is complete\n"),
                "{}",
                ran.text
            );
        }
        assert!(
            !ran.text.contains("server response timeout"),
            "{}",
            ran.text
        );
    }

    /// An answer is read 900 bytes at a time, at most ten reads a pass,
    /// and a read that comes short ends the pass without another
    /// (`Curl_pp_readresp`): the reads the C build traces for a password's
    /// answer after many lines that end no reply.
    #[test]
    fn a_long_answer_is_read_ten_reads_a_pass() {
        let mut pass = Vec::new();
        for i in 0..120 {
            pass.extend_from_slice(format!("X-JUNK-{i:03} {}\r\n", "y".repeat(85)).as_bytes());
        }
        pass.extend_from_slice(OK);
        let replies: [&[u8]; 5] = [GREETING, CAPA_USER, OK, &pass, b"+OK deleted\r\n"];
        let talk = Conversation::replies(&replies, false).greeting();
        let mut m = serving(&[&talk]);
        let (id, seen) = added(&mut m, &plain(), b"tcp", Body(Arc::default()), |o| {
            o.http.custom.make_mut().unwrap().method = Some(b"DELE".to_vec());
        });
        let reads = |seen: &Seen| {
            let text = seen.0.lock().unwrap().1.clone();
            String::from_utf8_lossy(&text)
                .matches("[TCP] recv(")
                .count()
        };
        let mut passes = Vec::new();
        for _ in 0..100 {
            let before = reads(&seen);
            m.perform(&mut NoEvents).unwrap();
            passes.push(reads(&seen) - before);
            if m.info_read().is_some() {
                break;
            }
        }
        assert!(passes.contains(&10), "{passes:?}");
        assert!(passes.iter().all(|&n| n <= 10), "{passes:?}");
        m.remove(id, &mut NoEvents).unwrap();
        let text = seen.0.lock().unwrap().1.clone();
        let reads: Vec<&str> = std::str::from_utf8(&text)
            .unwrap()
            .lines()
            .filter_map(|l| l.strip_prefix("[TCP] recv("))
            .collect();
        let mut want = vec!["len=900) -> 0, 11", "len=900) -> 0, 14", "len=900) -> 0, 5"];
        want.extend(std::iter::repeat_n("len=900) -> 0, 900", 13));
        want.extend(["len=900) -> 0, 65", "len=900) -> 0, 13"]);
        assert_eq!(reads, want);
    }

    /// A body step reads at most eleven times, and is run again at once,
    /// as C's debug build says (`sendrecv_dl`'s `maxloops`).
    #[test]
    fn a_body_step_reads_eleven_times_at_most() {
        let talk = Conversation::replies(&[GREETING, CAPA_USER, OK, OK, OK], false)
            .greeting()
            .endless(std::time::Duration::from_millis(1));
        let mut m = serving(&[&talk]);
        let (_, seen) = added(&mut m, &plain(), b"multi", Body(Arc::default()), |_| {});
        while talk.endless_reads() == 0 {
            m.perform(&mut NoEvents).unwrap();
        }
        for _ in 0..3 {
            let reads = talk.endless_reads();
            m.perform(&mut NoEvents).unwrap();
            assert_eq!(talk.endless_reads() - reads, 11);
            assert_eq!(m.timeout(), Some(std::time::Duration::ZERO));
        }
        let text = String::from_utf8(seen.0.lock().unwrap().1.clone()).unwrap();
        let line = "[MULTI] [PERFORMING] sendrecv_dl() no EAGAIN/pending data, mark as dirty\n";
        // The body's first pass, and the three after it.
        assert_eq!(text.matches(line).count(), 4, "{text}");
    }

    /// A body not yet whole waits to read its socket, and paused, on
    /// nothing (`Curl_pp_pollset`'s body half, `KEEP_RECV`).
    #[test]
    fn a_body_to_come_waits_on_its_socket_unless_paused() {
        use crate::conn::io::Events;
        use crate::deliver::PauseRequest;
        let talk =
            Conversation::replies(&[GREETING, CAPA_USER, OK, OK, b"+OK\r\nhel"], false).greeting();
        let mut m = serving(&[&talk]);
        let (id, _) = added(&mut m, &plain(), b"", Body(Arc::default()), |_| {});
        for _ in 0..20 {
            m.perform(&mut NoEvents).unwrap();
        }
        assert_eq!(talk.received(), b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
        assert_ne!(m.timeout(), Some(std::time::Duration::ZERO));
        assert_eq!(waits(&mut m), [Events::IN]);
        m.pause(id, PauseRequest::RECV, &mut NoEvents).unwrap();
        assert_eq!(waits(&mut m), []);
    }

    /// Body bytes a layer holds, where a poll cannot see them, have the
    /// step itself run the transfer again at once, as C's debug build
    /// says, not only the pollset that finds them after
    /// (`sendrecv_dl`'s `data_pending`, and `multi_adjust_pollset`'s).
    #[test]
    fn body_bytes_a_layer_holds_are_read_without_waiting() {
        use crate::conn::layer::testing::holdback;
        let talk = Conversation::replies(&[GREETING, CAPA_USER, OK, OK, OK], false)
            .greeting()
            .endless(std::time::Duration::from_millis(1));
        let mut m = serving(&[&talk]);
        let (_, seen) = added(&mut m, &plain(), b"multi", Body(Arc::default()), |o| {
            o.layer = Some(holdback);
        });
        while talk.endless_reads() < 3 {
            m.perform(&mut NoEvents).unwrap();
        }
        let text = String::from_utf8(seen.0.lock().unwrap().1.clone()).unwrap();
        let line = "[MULTI] [PERFORMING] sendrecv_dl() no EAGAIN/pending data, mark as dirty\n";
        assert!(text.contains(line), "{text}");
    }

    /// Bytes a layer holds while the login waits for its answers, where
    /// a poll cannot see them, run the transfer again in the next pass, as
    /// C's pollset finds and says them in PROTOCONNECTING, DOING and
    /// DOING_MORE as in PERFORMING (`multi_adjust_pollset`): the transfer
    /// never waits on its socket for them.
    #[test]
    fn answers_a_layer_holds_are_read_without_waiting() {
        use crate::conn::layer::testing::holdback;
        let talk = in_the_clear();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = tracing(&mut m, &plain(), &url, b"multi", |o| {
            o.layer = Some(holdback);
        });
        assert_eq!(ran.result, Ok(()));
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        assert!(
            ran.total < std::time::Duration::from_millis(1),
            "{:?} {}",
            ran.total,
            ran.text
        );
        let line = "[MULTI] [PROTOCONNECTING] pollset[] has POLLIN, but there is still \
                    buffered input -> mark as dirty\n";
        assert!(ran.text.contains(line), "{}", ran.text);
    }

    /// The same in DOING: an answer that comes a pass after its command
    /// is taken in by the layer and held, where a poll cannot see it, as
    /// the request waits for it, and runs the transfer again in the next
    /// pass (`pop3_doing`'s pollset, `multi_adjust_pollset`).
    #[test]
    fn an_answer_a_layer_holds_in_doing_is_read_without_waiting() {
        use crate::conn::layer::testing::holdback;
        let talk = in_the_clear().late_replies();
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = tracing(&mut m, &plain(), &url, b"multi", |o| {
            o.layer = Some(holdback);
        });
        assert_eq!(ran.result, Ok(()));
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        let line = "[MULTI] [DOING] pollset[] has POLLIN, but there is still \
                    buffered input -> mark as dirty\n";
        assert!(ran.text.contains(line), "{}", ran.text);
    }

    /// A body whose writer paused holds the transfer open until it is
    /// delivered (`Curl_cwriter_is_paused`).
    #[test]
    fn a_paused_body_holds_the_transfer_open() {
        use crate::deliver::PauseRequest;
        let talk = in_the_clear();
        let mut m = serving(&[&talk]);
        let writer = PausesOnce::default();
        let (id, _) = added(&mut m, &plain(), b"", writer.clone(), |_| {});
        for _ in 0..20 {
            m.perform(&mut NoEvents).unwrap();
        }
        assert!(writer.paused.get(), "paused");
        assert!(m.info_read().is_none(), "not over while output is held");
        m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()));
        assert_eq!(*writer.got.lock().unwrap(), b"hello\r\n.dot\r\n");
    }

    /// POP3S offers nothing by ALPN: only HTTP's schemes do
    /// (`PROTOPT_ALPN`).
    #[test]
    fn pop3s_offers_no_alpn() {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let replies = [
            WELCOME.to_vec(),
            tls(GREETING),
            tls(CAPA_USER),
            tls(OK),
            tls(OK),
            tls(MESSAGE),
        ];
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        let talk = Conversation::replies(&replies, false).per_send();
        let mut m = serving(&[&talk]);
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::new().unwrap()));
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap();
        let url = format!("pop3s://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &libraries, &url, |_| {});
        assert_eq!(ran.result, Ok(()));
        assert_eq!(backend.log().alpn, Some(crate::tls::Alpn::None));
    }

    /// A redirect from HTTP to another host takes the application's
    /// login there only if it lets it go anywhere; the redirect's own
    /// user goes all the same (`Curl_auth_allowed_to_host`).
    #[test]
    fn the_application_s_login_stays_with_the_first_host() {
        use crate::options::{Follow, Login, Protocols};
        for unrestricted in [false, true] {
            let location = format!("pop3://v@other.test:{PORT}/1");
            let moved = format!(
                "HTTP/1.1 302 Moved\r\nLocation: {location}\r\nConnection: close\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            let http = Conversation::new(moved.as_bytes(), true);
            let capa = b"+OK\r\nSASL PLAIN\r\n.\r\n";
            let pop3 =
                Conversation::replies(&[GREETING, capa, b"+ \r\n", OK, MESSAGE], false).greeting();
            let mut m = serving(&[&http, &pop3]);
            let entry = format!("other.test:{PORT}:127.0.0.1");
            let url = format!("http://127.0.0.1:{PORT}/a");
            let ran = transfer(&mut m, &plain(), &url, |o| {
                o.http.follow = Follow::All;
                o.http.unrestricted_auth = unrestricted;
                o.schemes.make_mut().unwrap().redirect = Protocols::of(&["pop3"]).unwrap();
                o.resolve.set([entry.as_bytes()]).unwrap();
                *o.login.make_mut().unwrap() = Login::from_pair(b"user:secret").unwrap();
            });
            assert_eq!(ran.result, Ok(()), "{}", ran.text);
            assert_eq!(ran.body, b"hello\r\n.dot\r\n");
            let said = pop3.received();
            // PLAIN: the authorization identity, the user and the
            // password, each after a zero byte.
            let (want, refused) = if unrestricted {
                ("AHVzZXIAc2VjcmV0", "AHYA")
            } else {
                ("AHYA", "AHVzZXIAc2VjcmV0")
            };
            let has = |what: &str| said.windows(what.len()).any(|w| w == what.as_bytes());
            assert!(
                has(want),
                "{unrestricted}: {}",
                String::from_utf8_lossy(&said)
            );
            assert!(!has(refused), "{unrestricted}");
        }
    }

    /// Takes what the meter draws.
    #[derive(Clone, Default)]
    struct Drawn(Arc<Lock<Vec<u8>>>);

    impl crate::handler::TextSink for Drawn {
        fn write(&self, text: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(text);
        }
    }

    /// The meter starts over as the request is made
    /// (`pop3_regular_transfer`'s `Curl_pgrsReset`), drawn again at once:
    /// a `RETR` draws C's two lines of nothing, then its three with the
    /// body (`curl -o /dev/null pop3://...` against the C build).
    #[test]
    fn the_meter_starts_over_as_the_request_is_made() {
        // The body comes after the request is made, as from C's server.
        let talk = in_the_clear().late_replies();
        let mut m = serving(&[&talk]);
        let drawn = Drawn::default();
        let (result, _) = retrieve(&mut m, &plain(), |o| {
            o.progress = crate::options::Progress::Meter;
            o.callbacks.stderr = Some(Handler::text(drawn.clone()).unwrap());
        });
        assert_eq!(result, Ok(()));
        let drawn = String::from_utf8(drawn.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = drawn
            .split(['\r', '\n'])
            .filter(|l| !l.is_empty())
            .skip(2)
            .collect();
        let zeros = "  0      0   0      0   0      0      0      0                              0";
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(lines[..2], [zeros; 2]);
        assert!(lines[2..].iter().all(|l| l.starts_with("100")), "{lines:?}");
    }

    /// The `QUIT` the connection says as it closes waits for its answer,
    /// a whole reply, before the socket closes, as C's
    /// `pop3_block_statemach` does in its disconnect; a second at most
    /// with nothing of it coming, as the C build lets a silent server go
    /// after 1.03 s. `quit` is the server's answer, if it gives one: how
    /// long the multi's cleanup took, and how many replies were read.
    fn quit_answered(quit: Option<&[u8]>) -> (std::time::Duration, usize) {
        use crate::time::Clock as _;
        let mut replies = vec![GREETING, CAPA, OK, OK, MESSAGE];
        replies.extend(quit);
        let talk = Conversation::replies(&replies, false).greeting();
        let (mut m, clock) = clocked(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &plain(), &url, |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        let before = clock.now();
        drop(m);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        (clock.now().since(before), talk.answered())
    }

    #[test]
    fn quit_waits_a_second_for_its_answer() {
        assert_eq!(
            quit_answered(Some(b"+OK bye\r\n")),
            (std::time::Duration::ZERO, 6)
        );
        assert_eq!(quit_answered(None), (std::time::Duration::from_secs(1), 5));
    }

    /// A connection closed as its transfer ends waits for its `QUIT`'s
    /// answer with its socket polled for reading, as C's
    /// `pop3_block_statemach` polls it (`Curl_pp_statemach`): the answer
    /// wakes the multi's wait as it comes.
    #[test]
    fn quit_awaiting_its_answer_is_polled_for_it() {
        let replies = [GREETING, CAPA, OK, OK, MESSAGE, b"+OK bye\r\n"];
        let talk = Conversation::replies(&replies, false).greeting().held();
        talk.allow(5);
        let mut m = serving(&[&talk]);
        let url = format!("pop3://u:p@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &plain(), &url, |o| o.limits.reuse.forbid = true);
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        assert_eq!(talk.answered(), 5);
        talk.allow(6);
        let max = std::time::Duration::from_secs(1);
        let ready = m.wait(&mut [], max, crate::multi::WaitMode::Wait, &mut NoEvents);
        assert_eq!(ready, Ok(1));
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(talk.answered(), 6);
    }

    /// `pop3://u:p@127.0.0.<host>:PORT/1`.
    fn message_at(host: u8) -> String {
        format!("pop3://u:p@127.0.0.{host}:{PORT}/1")
    }

    /// A server that logs the user in in the clear, gives message 1, then
    /// answers `QUIT` with `bye`, a reply each.
    fn saying_bye(bye: &[&'static [u8]]) -> Conversation {
        let mut replies = vec![GREETING, CAPA, OK, OK, MESSAGE];
        replies.extend_from_slice(bye);
        Conversation::replies(&replies, false).greeting()
    }

    /// The replies `in_the_clear` gives before the answer to `QUIT`: the
    /// greeting, `CAPA`'s, `USER`'s, `PASS`'s and `RETR`'s.
    const BEFORE_QUIT: usize = 5;

    /// A network shared with the test, which counts its open sockets.
    type Counted = Arc<Lock<FakeNet>>;

    /// A multi over `net`, on `clock`, and the network, counted.
    fn over(net: FakeNet, clock: &ManualClock) -> (Multi, Counted) {
        let net = Arc::new(Lock::new(net));
        let env = Env {
            clock: Box::new(clock.clone()),
            net: Box::new(crate::conn::io::SharedNet(net.clone())),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        (Multi::with_env(env).unwrap(), net)
    }

    /// `clocked`'s multi and clock, and its network, counted.
    fn counted(conversations: &[&Conversation]) -> (Multi, Counted, ManualClock) {
        let clock = ManualClock::new().unwrap();
        let at = SocketAddr::from(([127, 0, 0, 1], PORT));
        let mut net = FakeNet::new(clock.clone()).with_peer(at, Net::Accepts);
        for c in conversations {
            net = net.with_conversation(at, (*c).clone());
        }
        let (m, net) = over(net, &clock);
        (m, net, clock)
    }

    /// The sockets open on `net`.
    fn open(net: &Counted) -> usize {
        net.lock().unwrap().open_sockets()
    }

    /// The `QUIT` the connection says as it closes waits for its answer
    /// before the socket closes, the answer coming only after the `QUIT`
    /// was sent and found nothing: a socket closed with a reply unread, or
    /// before it comes, is reset.
    #[test]
    fn quit_waits_for_its_answer_before_the_socket_closes() {
        let talk = saying_bye(&[b"+OK bye\r\n"]).held();
        talk.allow(BEFORE_QUIT);
        let (mut m, net, _) = counted(&[&talk]);
        let ran = transfer(&mut m, &plain(), &message_at(1), |o| {
            o.limits.reuse.forbid = true;
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(open(&net), 1, "the socket stays open for the answer");
        talk.allow(BEFORE_QUIT + 1);
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(talk.answered(), BEFORE_QUIT + 1);
        assert_eq!(open(&net), 0, "closed once answered");
    }

    /// A `QUIT` whose answer never comes is waited on for a second, even
    /// by a multi's cleanup that gives its shutdowns no time: C waits
    /// inside its disconnect, whatever the cleanup gives the layers after
    /// it, and gives up on a poll of a second that found nothing
    /// (`pop3_block_statemach`, `Curl_pp_statemach` disconnecting); the
    /// connection then finishes its shutdown.
    #[test]
    fn quit_waits_for_an_answer_no_longer_than_a_second_of_silence() {
        use crate::time::Clock as _;
        let talk = in_the_clear();
        let (mut m, net, clock) = counted(&[&talk]);
        let components = crate::components::Components::new().unwrap();
        components.set(
            crate::components::Component::Multi,
            crate::components::Level::Info,
        );
        let internal = Drawn::default();
        m.trace_internally_to(components, Handler::text(internal.clone()).unwrap());
        let ran = transfer(&mut m, &plain(), &message_at(1), |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        let released = clock.now();
        drop(m);
        assert_eq!(open(&net), 0);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        // A second, counted from the `QUIT`.
        assert_eq!(
            clock.now().since(released),
            std::time::Duration::from_secs(1)
        );
        // The cleanup waits for the answer before it ends, and the
        // connection then finishes its shutdown, as C's disconnect blocks
        // inside the pass.
        let said = String::from_utf8(internal.0.lock().unwrap().clone()).unwrap();
        assert!(
            said.contains("[SHUTDOWN] shutdown finished cleanly")
                && !said.contains("force closing"),
            "{said}"
        );
    }

    /// An answer to `QUIT` that goes on without end, line after line, is
    /// read ten reads a pass, as C's `maxloops` lets the others run, and
    /// no more than 64 KB of it in all (`DYN_PINGPPONG_CMD`): then the
    /// connection closes with the rest unread. Here the clock stands
    /// still, so no time limit ends it.
    #[test]
    fn an_endless_answer_to_quit_is_read_no_further_than_64_kb() {
        use crate::proto::pingpong::{MAX_READS, READ_SIZE};
        use crate::time::Clock as _;
        // Lines none of which ends a POP3 reply.
        let talk = saying_bye(&[b"going\r\n"])
            .endless(std::time::Duration::ZERO)
            .endless_lines(b"still going\r\n");
        let (mut m, net, clock) = counted(&[&talk]);
        let ran = transfer(&mut m, &plain(), &message_at(1), |o| {
            o.limits.reuse.forbid = true;
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        let at = clock.now();
        let first = talk.endless_reads();
        assert!(first <= MAX_READS as usize, "{first} reads in one pass");
        assert_eq!(open(&net), 1, "the answer is still read on");
        for _ in 0..100 {
            if open(&net) == 0 {
                break;
            }
            m.perform(&mut NoEvents).unwrap();
        }
        assert_eq!(open(&net), 0, "let go unanswered");
        let reads = talk.endless_reads();
        // 64 KB in reads of at most `READ_SIZE`, the last one past it.
        let least = (64 * 1024usize).div_ceil(READ_SIZE);
        assert!(
            (least..=least + 1).contains(&reads),
            "{reads} reads of the endless answer"
        );
        assert_eq!(clock.now(), at, "no time limit ended it");
    }

    /// A share's last connection, closed as the share goes, waits for the
    /// answer to its `QUIT` no longer than the shutdown's time, however
    /// long the answer keeps coming: here a line each tenth of a second,
    /// which never leaves a second of silence and would take 7 s to reach
    /// 64 KB.
    #[test]
    fn a_share_waits_for_a_trickling_answer_to_quit_no_longer_than_the_shutdown() {
        use crate::share::{Kind, Share};
        use crate::time::Clock as _;
        let talk = saying_bye(&[b"going\r\n"])
            .endless(std::time::Duration::from_millis(100))
            .endless_lines(b"still going\r\n");
        let (mut m, net, clock) = counted(&[&talk]);
        let share = Share::with_net(Box::new(crate::conn::io::SharedNet(net.clone()))).unwrap();
        share.keep(Kind::Connections).unwrap();
        let mut e = Easy::new();
        e.set_libraries(plain());
        e.set_share(Some(share.clone())).unwrap();
        let ran = running(&mut m, e, &message_at(1), b"", |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        drop(m);
        assert_eq!(open(&net), 1, "kept by the share");
        let at = clock.now();
        drop(share);
        assert_eq!(open(&net), 0);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        let reads = talk.endless_reads();
        assert!((1..30).contains(&reads), "{reads} reads of the answer");
        // The 2 s, and the last pass of ten reads that crossed it.
        let spent = clock.now().since(at);
        assert!(
            spent <= std::time::Duration::from_secs(3),
            "waited {spent:?}"
        );
    }

    /// A transfer that needs room under the total limit waits while the
    /// connection it would close for room awaits the answer to its `QUIT`,
    /// and connects once the answer came and that connection closed: the
    /// order on the wire is C's, whose disconnect blocks the multi for the
    /// answer before the new connection is made.
    #[test]
    fn a_transfer_needing_room_waits_for_the_answer_to_quit() {
        let first = saying_bye(&[b"+OK bye\r\n"]).held();
        first.allow(BEFORE_QUIT);
        let second = in_the_clear();
        let clock = ManualClock::new().unwrap();
        let mut net = FakeNet::new(clock.clone());
        for (host, talk) in [(1, &first), (2, &second)] {
            let at = SocketAddr::from(([127, 0, 0, host], PORT));
            net = net
                .with_peer(at, Net::Accepts)
                .with_conversation(at, talk.clone());
        }
        let (mut m, net) = over(net, &clock);
        m.conn_limits_mut().max_total = std::num::NonZeroU32::new(1);
        let ran = transfer(&mut m, &plain(), &message_at(1), |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(open(&net), 1, "the first's connection kept");
        let body = Arc::new(Lock::new(Vec::new()));
        let (b, _) = added(&mut m, &plain(), b"", Body(body.clone()), |o| {
            o.set_url(Some(message_at(2).as_bytes())).unwrap();
        });
        for _ in 0..5 {
            m.perform(&mut NoEvents).unwrap();
        }
        assert!(first.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        assert_eq!(first.answered(), BEFORE_QUIT, "QUIT not answered yet");
        assert_eq!(second.received(), b"", "the second host waits");
        assert_eq!(open(&net), 1);
        first.allow(BEFORE_QUIT + 1);
        let result = drive_to_completion(&mut m, b, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()));
        assert_eq!(*body.lock().unwrap(), b"hello\r\n.dot\r\n");
        assert_eq!(first.answered(), BEFORE_QUIT + 1, "QUIT answered");
        assert!(!second.received().is_empty());
    }

    /// A `QUIT` the socket takes only part of is sent whole before its
    /// answer is read, as C flushes it in its wait (`Curl_pp_statemach`).
    #[test]
    fn quit_sent_in_parts_is_finished_and_answered() {
        let talk = saying_bye(&[b"+OK bye\r\n"]).taking(std::num::NonZeroUsize::new(3).unwrap());
        let mut m = serving(&[&talk]);
        let ran = transfer(&mut m, &plain(), &message_at(1), |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        drop(m);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        // Its answer read too: every reply was.
        assert_eq!(talk.answered(), BEFORE_QUIT + 1);
    }

    /// The answer to `QUIT` is awaited without stalling the multi's other
    /// transfers, where C blocks for it in its disconnect (DIVERGENCE.md):
    /// the connection waits in the multi's shutdown set, its socket open
    /// and waited on.
    #[test]
    fn quit_awaiting_its_answer_stalls_no_other_transfer() {
        let first = saying_bye(&[b"+OK bye\r\n"]).held();
        first.allow(BEFORE_QUIT);
        let second = in_the_clear();
        let (mut m, net, _) = counted(&[&first, &second]);
        let ran = transfer(&mut m, &plain(), &message_at(1), |o| {
            o.limits.reuse.forbid = true;
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert!(first.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        assert_eq!(open(&net), 1, "the first connection awaits");
        let ran = transfer(&mut m, &plain(), &message_at(1), |_| {});
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(ran.body, b"hello\r\n.dot\r\n");
        // The second's connection kept, the first's still waiting.
        assert_eq!(open(&net), 2);
        assert_eq!(first.answered(), BEFORE_QUIT);
        first.allow(BEFORE_QUIT + 1);
        // Its socket is waited on for the answer.
        let max = std::time::Duration::from_secs(1);
        let ready = m.wait(&mut [], max, crate::multi::WaitMode::Wait, &mut NoEvents);
        assert_eq!(ready, Ok(1));
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(open(&net), 1, "the first closed once answered");
        assert_eq!(first.answered(), BEFORE_QUIT + 1);
    }

    /// The answer a `QUIT` awaits is waited on through a silence shorter
    /// than a second, as C's blocking poll of a second waits for it
    /// (`Curl_pp_statemach`): here a pass 0.5 s after the `QUIT` finds
    /// nothing and the connection stays, and the answer, come at 0.8 s,
    /// is read whole before it closes.
    #[test]
    fn quit_s_answer_is_awaited_through_a_silence_under_a_second() {
        let talk = saying_bye(&[b"+OK bye\r\n"]).held();
        talk.allow(BEFORE_QUIT);
        let (mut m, net, clock) = counted(&[&talk]);
        let ran = transfer(&mut m, &plain(), &message_at(1), |o| {
            o.limits.reuse.forbid = true;
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        clock.advance(std::time::Duration::from_millis(500));
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(open(&net), 1, "still awaited after a silent pass");
        clock.advance(std::time::Duration::from_millis(300));
        talk.allow(BEFORE_QUIT + 1);
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(open(&net), 0, "closed once answered");
        assert_eq!(talk.answered(), BEFORE_QUIT + 1);
    }

    /// Each part of the answer a `QUIT` awaits gives it another second, as
    /// each of C's polls that finds some lasts a second again
    /// (`Curl_pp_statemach`): here an answer whose first line, which ends
    /// no reply, comes 0.8 s after the `QUIT`, is still awaited 1.6 s
    /// after it, and read whole once its last line comes.
    #[test]
    fn quit_s_answer_in_parts_restarts_its_second_with_each() {
        let talk = saying_bye(&[b"wait\r\n", b"+OK bye\r\n"])
            .volunteering(1)
            .held();
        talk.allow(BEFORE_QUIT);
        let (mut m, net, clock) = counted(&[&talk]);
        let ran = transfer(&mut m, &plain(), &message_at(1), |o| {
            o.limits.reuse.forbid = true;
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert!(talk.received().ends_with(b"RETR 1\r\nQUIT\r\n"));
        assert_eq!(open(&net), 1, "the connection awaits");
        let step = std::time::Duration::from_millis(800);
        clock.advance(step);
        talk.allow(BEFORE_QUIT + 1);
        m.perform(&mut NoEvents).unwrap();
        clock.advance(step);
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(open(&net), 1, "still awaited after its first part");
        talk.allow(BEFORE_QUIT + 2);
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(open(&net), 0, "closed once answered");
        assert_eq!(talk.answered(), BEFORE_QUIT + 2);
    }

    /// Whether the login asks for TLS is the connection's, taken as the
    /// transfer is routed: TLS asked for by a header callback at the
    /// greeting does not upgrade this connection, whose route asked for
    /// none. C reads `CURLOPT_USE_SSL` as `CAPA` is answered
    /// (`pop3_state_capa_resp`) and sends `STLS`.
    #[test]
    fn tls_asked_for_at_the_greeting_does_not_upgrade_this_connection() {
        let (sent, ran) = against(&[GREETING, CAPA, OK, OK, MESSAGE], URL, |o| {
            crate::proto::sets_midway::on_header(o, b"+OK ready", |o| {
                o.line.make_mut().unwrap().use_ssl = UseSsl::All;
            });
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(sent, b"CAPA\r\nUSER u\r\nPASS p\r\nRETR 1\r\n");
    }

    /// Whether SASL's first response goes with its command is the
    /// connection's, taken as the transfer is routed: asked for by a
    /// header callback at the greeting, it waits for the server's prompt
    /// on this connection. C reads `CURLOPT_SASL_IR` as the login starts
    /// (`Curl_sasl_start`) and sends it with `AUTH`.
    #[test]
    fn an_initial_response_asked_for_at_the_greeting_waits_on_this_connection() {
        let capa = b"+OK\r\nSASL PLAIN\r\n.\r\n";
        let replies: [&[u8]; 5] = [GREETING, capa, b"+ \r\n", OK, MESSAGE];
        let (sent, ran) = against(&replies, URL, |o| {
            crate::proto::sets_midway::on_header(o, b"+OK ready", |o| {
                o.line.make_mut().unwrap().sasl_ir = true;
            });
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(sent, b"CAPA\r\nAUTH PLAIN\r\nAHUAcA==\r\nRETR 1\r\n");
    }

    /// The login options are the connection's from its start, as C's
    /// `conn->options` are from the connection's making
    /// (`url_set_data_creds`): changed by a socket callback, before the
    /// connection is made, they do not change how it logs in.
    #[test]
    fn login_options_changed_once_routed_do_not_change_this_login() {
        let capa = b"+OK\r\nSASL PLAIN LOGIN\r\n.\r\n";
        let replies: [&[u8]; 5] = [GREETING, capa, b"+ \r\n", OK, MESSAGE];
        let (sent, ran) = against(&replies, URL, |o| {
            crate::proto::sets_midway::on_socket(o, |o| {
                o.line.make_mut().unwrap().login_options = Some(b"AUTH=LOGIN".to_vec());
            });
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.text);
        assert_eq!(sent, b"CAPA\r\nAUTH PLAIN\r\nAHUAcA==\r\nRETR 1\r\n");
    }

    /// The SASL mechanisms allowed are the connection's, taken as the
    /// transfer is routed: changed by a socket callback, before the
    /// connection is made, they do not change how it logs in. C reads
    /// `CURLOPT_HTTPAUTH` as its POP3 connect starts (`pop3_connect`,
    /// `Curl_sasl_init`) and logs in with `PLAIN`.
    #[test]
    fn sasl_mechanisms_changed_once_routed_do_not_change_this_login() {
        use crate::options::{AuthMethods, HttpAuth};
        let capa = b"+OK\r\nSASL PLAIN DIGEST-MD5\r\n.\r\n";
        let (sent, _) = against(&[GREETING, capa, b"-ERR\r\n"], URL, |o| {
            crate::proto::sets_midway::on_socket(o, |o| {
                o.http.auth = HttpAuth(AuthMethods::BASIC | AuthMethods::BEARER);
            });
        });
        assert!(
            sent.starts_with(b"CAPA\r\nAUTH DIGEST-MD5\r\n"),
            "{:?}",
            String::from_utf8_lossy(&sent)
        );
    }

    /// GSS-API's delegation is the connection's, taken as the transfer
    /// is routed: asked for by a header callback at the greeting, this
    /// login's context does not delegate. C reads
    /// `CURLOPT_GSSAPI_DELEGATION` as the context is made
    /// (`Curl_gss_init_sec_context`) and delegates.
    #[test]
    fn delegation_asked_for_at_the_greeting_is_not_this_login_s() {
        use crate::gss::testing::{Asked, Scripted};
        let gss = Scripted::leaked();
        gss.then_token(b"t");
        let libraries = SharedLibraries::new(Libraries {
            security: Some(crate::libraries::Security::Gss(gss)),
            ..Libraries::NONE
        })
        .unwrap();
        let capa = b"+OK\r\nSASL GSSAPI\r\n.\r\n";
        let talk =
            Conversation::replies(&[GREETING, capa, b"+ \r\n", b"-ERR\r\n"], false).greeting();
        let mut m = serving(&[&talk]);
        // Asked for alone, as with a password GSSAPI is passed over, by a
        // user that names a realm.
        let url = format!("pop3://u%40realm:p;AUTH=GSSAPI@127.0.0.1:{PORT}/1");
        let ran = transfer(&mut m, &libraries, &url, |o| {
            crate::proto::sets_midway::on_header(o, b"+OK ready", |o| {
                o.login.make_mut().unwrap().delegation.always = true;
            });
        });
        let flags = gss
            .asked()
            .into_iter()
            .find_map(|a| match a {
                Asked::Context { flags, .. } => Some(flags),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no context made: {}", ran.text));
        assert!(!flags.delegate, "{flags:?}");
    }
}
