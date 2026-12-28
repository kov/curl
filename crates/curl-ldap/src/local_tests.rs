use super::*;
use crate::ber::*;

/// A session of the library's own, of OpenLDAP's kind, to `port`.
fn open(port: u16) -> Box<dyn OpenLdapSession> {
    let LocalSession::OpenLdap(session) = LEGACY.open(b"127.0.0.1", port, false).unwrap() else {
        panic!("libldap's session is OpenLDAP's");
    };
    session
}

fn search() -> Search {
    let text = b"ldap://h/dc=x??sub?(objectClass=*)";
    let url = LocalUrl {
        text,
        path: b"/dc=x",
        query: Some(b"?sub?(objectClass=*)"),
    };
    LEGACY.parse_url(&url).unwrap()
}

/// A session of the library's own reaches the host and port it is
/// given, binds and searches there, each call waiting for its answer;
/// the entries of the answer are read as they come with their attributes
/// and values, and the session unbinds as it is dropped.
#[test]
fn a_session_binds_and_searches_on_a_connection_of_its_own() {
    let (port, server) = serve(|op, id| finds_two(op, id, 0));
    let mut session = open(port);
    session.set_network_timeout(Duration::from_secs(10));
    session.set_timeout(Duration::from_millis(9999));
    session.set_max_incoming(256 * 1024);
    session.set_version(Version::V3);
    session.set_no_referrals();
    assert_eq!(session.simple_bind(None, None), Code::SUCCESS);
    let id = session.search(&search()).unwrap();
    let mut found = entry(&mut *session, id);
    assert_eq!(found.dn().unwrap(), b"cn=a,dc=x");
    let a = found.next_attribute().unwrap().unwrap();
    assert_eq!(
        (a.name, a.values),
        (&b"cn"[..], Some(vec![&b"a"[..], b"b"]))
    );
    let a = found.next_attribute().unwrap().unwrap();
    assert_eq!(a.name, b"sn");
    assert!(
        a.values.is_none_or(|v| v.is_empty()),
        "an attribute without values"
    );
    assert!(found.next_attribute().unwrap().is_none());
    assert!(!found.next_entry());
    drop(found);
    let mut found = entry(&mut *session, id);
    assert_eq!(found.dn().unwrap(), b"cn=c,dc=x");
    let a = found.next_attribute().unwrap().unwrap();
    assert_eq!(
        (a.name, a.values),
        (&b"photo"[..], Some(vec![&b"\x00\x01"[..]]))
    );
    assert!(found.next_attribute().unwrap().is_none());
    assert!(!found.next_entry());
    assert!(!found.next_entry(), "and none after");
    drop(found);
    assert_eq!(end(&mut *session, id), (0, Code::SUCCESS));
    drop(session);
    // The bind, the search, the unbind.
    assert_eq!(ops(&server.join().unwrap()), [0x60, 0x63, 0x42]);
}

/// A search cut short by the size limit gives what came and says so.
#[test]
fn a_search_cut_short_gives_what_came() {
    let (port, server) = serve(|op, id| finds_two(op, id, 4));
    let mut session = open(port);
    session.set_version(Version::V3);
    assert_eq!(session.simple_bind(None, None), Code::SUCCESS);
    let id = session.search(&search()).unwrap();
    assert_eq!(end(&mut *session, id), (2, Code::SIZELIMIT_EXCEEDED));
    drop(session);
    server.join().unwrap();
}

/// A bind the server refuses is its code, as is a search it refuses.
#[test]
fn refusals_are_the_server_s_codes() {
    let (port, server) = serve(|op, id| match op {
        0x60 => vec![ldap_message(id, &result_op(0x61, 49, b"no such user"))],
        _ => Vec::new(),
    });
    let mut session = open(port);
    session.set_version(Version::V3);
    assert_eq!(
        session.simple_bind(Some(b"cn=me"), Some(b"pw")),
        Code::INVALID_CREDENTIALS
    );
    assert_eq!(session.diagnostic().as_deref(), Some(&b"no such user"[..]));
    drop(session);
    server.join().unwrap();

    let (port, server) = serve(|op, id| match op {
        0x60 => vec![ldap_message(id, &result_op(0x61, 0, b""))],
        0x63 => vec![ldap_message(id, &result_op(0x65, 32, b""))],
        _ => Vec::new(),
    });
    let mut session = open(port);
    session.set_version(Version::V3);
    assert_eq!(session.simple_bind(None, None), Code::SUCCESS);
    let id = session.search(&search()).unwrap();
    assert_eq!(end(&mut *session, id), (0, Code(32)));
    assert_eq!(session.search_whole(&search()).err(), Some(Code(32)));
    drop(session);
    server.join().unwrap();
}

/// The server's root is searched with its whole answer waited for, and a
/// SASL bind gives the code and the credentials it is answered with, a
/// challenge's among them.
#[test]
fn a_sasl_bind_gives_the_server_s_credentials() {
    let (port, server) = serve(|op, id| match op {
        0x60 => {
            let mut content = ber(0x0a, &[14]);
            content.extend_from_slice(&ber(0x04, b""));
            content.extend_from_slice(&ber(0x04, b""));
            content.extend_from_slice(&ber(0x87, b"<1@x>"));
            vec![ldap_message(id, &ber(0x61, &content))]
        }
        _ => finds_two(op, id, 0),
    });
    let mut session = open(port);
    session.set_version(Version::V3);
    let (code, mut found) = session.search_whole(&search()).unwrap();
    assert_eq!(code, Code::SUCCESS);
    assert!(found.next_entry() && found.next_entry() && !found.next_entry());
    drop(found);
    assert_eq!(
        session.sasl_bind(Mech::Sasl(b"CRAM-MD5"), None),
        (Code::SASL_BIND_IN_PROGRESS, Some(b"<1@x>".to_vec()))
    );
    drop(session);
    let got = server.join().unwrap();
    assert_eq!(ops(&got), [0x63, 0x60, 0x42]);
    assert!(got[1].1.windows(8).any(|w| w == b"CRAM-MD5"), "{got:?}");
}

/// A referral is another message, passed over; an answer that does not
/// come in the time given has timed out, and the search is given up; one
/// broken off fails with the library's code for a server gone.
#[test]
fn an_answer_is_waited_for_as_long_as_it_is_let() {
    let (port, server) = serve(|op, id| match op {
        0x60 => vec![ldap_message(id, &result_op(0x61, 0, b""))],
        0x63 => vec![ldap_message(id, &ber(0x73, &ber(0x04, b"ldap://h/")))],
        _ => Vec::new(),
    });
    let mut session = open(port);
    session.set_version(Version::V3);
    assert_eq!(session.simple_bind(None, None), Code::SUCCESS);
    let id = session.search(&search()).unwrap();
    let answer = session.answer(id, Some(Duration::from_secs(10)));
    assert!(matches!(answer, Answer::Other), "{}", named(&answer));
    drop(answer);
    let answer = session.answer(id, Some(Duration::from_millis(20)));
    assert!(matches!(answer, Answer::TimedOut), "{}", named(&answer));
    drop(answer);
    session.abandon(id);
    drop(session);
    assert_eq!(ops(&server.join().unwrap()), [0x60, 0x63, 0x50, 0x42]);

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || drop(curl_core::test_server::accept(&listener)));
    let mut session = open(port);
    let failed = match session.search(&search()) {
        Err(code) => code,
        Ok(id) => match session.answer(id, Some(Duration::from_secs(10))) {
            Answer::Failed(code) => code,
            other => panic!("{}", named(&other)),
        },
    };
    assert_eq!(LEGACY.own_failure(failed), Some(OwnFailure::ServerDown));
    assert_eq!(
        LEGACY.own_failure(Code::NO_MEMORY),
        Some(OwnFailure::NoMemory)
    );
    assert_eq!(LEGACY.own_failure(Code(-5)), Some(OwnFailure::TimedOut));
    assert_eq!(LEGACY.own_failure(Code::INVALID_CREDENTIALS), None);
    server.join().unwrap();
}

/// A server that declines STARTTLS is told apart from one that takes it
/// and then speaks no TLS, or goes: only the first leaves a connection to
/// go on with.
#[test]
fn starttls_declined_is_told_from_starttls_failed() {
    let (port, server) = serve(|op, id| match op {
        0x77 => vec![ldap_message(id, &result_op(0x78, 52, b""))],
        _ => Vec::new(),
    });
    let mut session = open(port);
    session.set_version(Version::V3);
    assert_eq!(session.start_tls(), StartTls::Declined(Code(52)));
    drop(session);
    server.join().unwrap();

    for after in [
        &b"no TLS record at all, and long enough to be read"[..],
        b"",
    ] {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            use std::io::Write as _;
            let (mut s, _) = curl_core::test_server::accept(&listener);
            let (op, content) = read_message(&mut s).unwrap();
            assert_eq!(op, 0x77);
            s.write_all(&ldap_message(id_of(&content), &result_op(0x78, 0, b"")))
                .unwrap();
            // The hello, its answer, and the end.
            let mut hello = [0; 5];
            std::io::Read::read_exact(&mut s, &mut hello).unwrap();
            s.write_all(after).unwrap();
        });
        let mut session = open(port);
        session.set_version(Version::V3);
        let came = session.start_tls();
        assert!(matches!(came, StartTls::Failed(_)), "{came:?}");
        drop(session);
        server.join().unwrap();
    }
}

/// A server that answers each request with `notices` bytes or so nobody
/// asked for (message 0), then `answer`'s; it stops as the client goes.
fn floods(notices: usize, answer: fn(u8, u8) -> Vec<u8>) -> (u16, std::thread::JoinHandle<()>) {
    use std::io::Write as _;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = curl_core::test_server::accept(&listener);
        let notice = ldap_message(0, &result_op(0x78, 0, &[b'x'; 90]));
        let block = notice.repeat(64);
        while let Some((op, content)) = read_message(&mut s) {
            for _ in 0..notices / block.len() {
                if s.write_all(&block).is_err() {
                    return;
                }
            }
            if s.write_all(&answer(op, id_of(&content))).is_err() {
                return;
            }
        }
    });
    (port, server)
}

/// What a server sends that was not asked for is let go of, up to
/// `MOST_IN_A_CALL` in each call that waits for its answer; one that sends
/// more fails the call, and is told apart from one that went.
#[test]
fn a_server_that_floods_a_call_fails_it() {
    let answer = |op, id| match op {
        0x60 => ldap_message(id, &result_op(0x61, 0, b"")),
        0x63 => ldap_message(id, &result_op(0x65, 0, b"")),
        // STARTTLS refused.
        0x77 => ldap_message(id, &result_op(0x78, 52, b"")),
        _ => Vec::new(),
    };
    type Call = fn(&mut dyn OpenLdapSession) -> Code;
    let calls: [(&str, Call, Code); 5] = [
        ("bind", |s| s.simple_bind(None, None), Code::SUCCESS),
        (
            "sasl",
            |s| s.sasl_bind(Mech::Sasl(b"X"), None).0,
            Code::SUCCESS,
        ),
        (
            "starttls",
            |s| match s.start_tls() {
                StartTls::Declined(code) | StartTls::Failed(code) => code,
                StartTls::Up => Code::SUCCESS,
            },
            Code(52),
        ),
        (
            "whole",
            |s| s.search_whole(&search()).map_or_else(|c| c, |(c, _)| c),
            Code::SUCCESS,
        ),
        (
            "answer",
            |s| {
                let id = s.search(&search()).unwrap();
                match s.answer(id, Some(Duration::from_secs(30))) {
                    Answer::End(code) | Answer::Failed(code) => code,
                    other => panic!("{}", named(&other)),
                }
            },
            Code::SUCCESS,
        ),
    ];
    for (name, call, fine) in calls {
        // Twice under the most in a call, as each call has its own.
        let (port, server) = floods(MOST_IN_A_CALL / 4 * 3, answer);
        let mut session = open(port);
        session.set_version(Version::V3);
        assert_eq!(call(&mut *session), fine, "{name}");
        assert_eq!(call(&mut *session), fine, "{name}, again");
        drop(session);
        server.join().unwrap();

        let (port, server) = floods(MOST_IN_A_CALL * 2, answer);
        let mut session = open(port);
        session.set_version(Version::V3);
        let code = call(&mut *session);
        assert_eq!(
            LEGACY.own_failure(code),
            Some(OwnFailure::Flooded),
            "{name}"
        );
        assert_eq!(
            LEGACY.describe(code),
            b"The server sent too much without answering"
        );
        assert_eq!(session.diagnostic(), None, "{name}");
        drop(session);
        server.join().unwrap();
    }
}

/// Messages held by a layer below, as TLS's holds a record's, are handed to
/// the library one at a time, and what it waits for is found after them.
/// The layer here is the library's own that reads ahead, which macOS's
/// older OpenLDAP does not export (`ber_sockbuf_io_readahead`); the pacing
/// itself is checked on every platform by `common`'s `pace_holds_once`.
#[cfg(target_os = "linux")]
#[test]
fn messages_held_below_come_one_at_a_time() {
    unsafe extern "C" {
        static mut ber_sockbuf_io_readahead: sys::Sockbuf_IO;
    }
    let (port, server) = floods(64 * 110 * 3, |op, id| match op {
        0x60 => ldap_message(id, &result_op(0x61, 0, b"")),
        _ => Vec::new(),
    });
    // SAFETY: a C string.
    let ld = unsafe { sys::ldap_init(c"127.0.0.1".as_ptr(), port.into()) };
    assert!(!ld.is_null());
    let mut session = Session::new(ld).unwrap();
    let sb = session.sockbuf().unwrap();
    // SAFETY: the session's buffer, the library's layer, with the room it
    // chooses.
    let rc = unsafe {
        sys::ber_sockbuf_add_io(
            sb,
            &raw mut ber_sockbuf_io_readahead,
            sys::LBER_SBIOD_LEVEL_PROVIDER + 2,
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0);
    session.set_version(Version::V3);
    for _ in 0..2 {
        assert_eq!(session.simple_bind(None, None), Code::SUCCESS);
    }
    drop(session);
    server.join().unwrap();
}

/// The TLS options `lib/ldap.c` sets are taken, but for a CA file on
/// macOS: Apple's library refuses one whatever it names
/// (`LDAP_OPT_ERROR`), so C's `ldaps:` with the peer verified fails
/// there, as ours does with the library's answer.
#[test]
fn the_tls_options_are_taken() {
    let mut session = open(9);
    let ca = session.set_ca_file(b"/nonexistent/ca.pem");
    if cfg!(target_vendor = "apple") {
        assert_eq!(ca, Err(Code(-1)));
    } else {
        assert_eq!(ca, Ok(()));
    }
    assert_eq!(session.set_require_cert(RequireCert::Demand), Ok(()));
    assert_eq!(session.set_require_cert(RequireCert::Never), Ok(()));
    assert_eq!(session.set_tls_hard(), Ok(()));
    // The context is made of the options: a CA file that is not there
    // fails it.
    if cfg!(not(target_vendor = "apple")) {
        assert_eq!(session.new_tls_context(), Err(Code(-1)));
    }
    let mut session = open(9);
    assert_eq!(session.set_require_cert(RequireCert::Never), Ok(()));
    assert_eq!(session.new_tls_context(), Ok(()));
}

/// The vendor is the headers' and the version the library's; Apple's
/// fork is named as C names it, without asking it.
#[test]
fn the_vendor_and_version_are_the_library_s() {
    let (name, number) = LEGACY.vendor();
    assert!(!name.is_empty());
    assert!(number >= 20000, "{number}");
    let v = version();
    if cfg!(target_vendor = "apple") {
        assert_eq!(v, "AppleLDAP");
        return;
    }
    let (vendor, number) = v.split_once('/').expect(v);
    assert_eq!(vendor, name, "{v}");
    let parts: Vec<u32> = number.split('.').map(|p| p.parse().unwrap()).collect();
    assert_eq!(parts.len(), 3, "{v}");
}
