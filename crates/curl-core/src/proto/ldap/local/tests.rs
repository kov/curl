use curl_alloc::Lock;
use std::net::SocketAddr;
use std::sync::Arc;

use super::*;
use crate::conn::io::{Conversation, FakeNet, Peer as Net};
use crate::easy::Easy;
use crate::handler::{DebugHandler, DebugKind, Write as Writes, WriteHandler};
use crate::id::ArenaPolicy;
use crate::ldap::{Attribute, LdapLibrary, LocalCalls, MsgId, Scope, Search};
use crate::libraries::{Libraries, SharedLibraries};
use crate::multi::{Env, Multi, NoEvents, TransferCx, drive_to_completion};
use crate::options::AuthMethods;
use crate::options::Options;
use crate::time::ManualClock;

const PORT: u16 = 8389;

/// An attribute's type and its values, none where the library reads none.
type Attr = (Vec<u8>, Option<Vec<Vec<u8>>>);

/// An entry the fake library finds: its name, none for none, and its
/// attributes.
type Found = (Option<Vec<u8>>, Vec<Attr>);

/// What the fake library answers, and the calls it was made.
#[derive(Debug)]
struct World {
    open: bool,
    /// The binds' answers, in turn; success past the last.
    binds: Vec<Code>,
    /// Whether the search is sent, else the library's code.
    sent: Result<(), Code>,
    /// The search's code, or the library's for why no answer came.
    search: Result<Code, Code>,
    /// The search's end never comes.
    stalls: bool,
    entries: Vec<Found>,
    /// Messages come before the first entry that are none.
    others: usize,
    /// What STARTTLS comes to.
    start_tls: StartTls,
    /// What a new TLS context comes to.
    tls_context: Result<(), Code>,
    /// What naming a CA file gives.
    ca_file: Result<(), Code>,
    /// The mechanisms the server's root offers, or the code the search for
    /// them fails with.
    mechs: Result<Vec<Vec<u8>>, Code>,
    /// The SASL binds' answers, in turn; success past the last.
    sasl: Vec<(Code, Option<Vec<u8>>)>,
    diagnostic: Option<Vec<u8>>,
    url: Result<Search, UrlError>,
    /// The kind of session the library makes.
    kind: Kind,
    /// The URL's path and query, as the library was handed them.
    url_parts: Option<(Vec<u8>, Option<Vec<u8>>)>,
    calls: Vec<String>,
    /// How long each wait for an answer was let take.
    waits: Vec<Option<Duration>>,
}

impl Default for World {
    fn default() -> World {
        World {
            open: true,
            binds: Vec::new(),
            sent: Ok(()),
            search: Ok(Code::SUCCESS),
            stalls: false,
            entries: Vec::new(),
            others: 0,
            start_tls: StartTls::Up,
            tls_context: Ok(()),
            ca_file: Ok(()),
            mechs: Ok(Vec::new()),
            sasl: Vec::new(),
            diagnostic: None,
            url: Ok(Search {
                dn: Some(b"dc=x".to_vec()),
                scope: Scope::Subtree,
                filter: Some(b"(cn=*)".to_vec()),
                attrs: None,
            }),
            kind: Kind::OpenLdap,
            url_parts: None,
            calls: Vec::new(),
            waits: Vec::new(),
        }
    }
}

/// The library a fake one is: the kind of session it makes.
#[derive(Clone, Copy, Debug)]
enum Kind {
    OpenLdap,
    Windows,
}

#[derive(Debug)]
struct FakeLocal(Arc<Lock<World>>);

impl Local for FakeLocal {
    fn vendor(&self) -> (&'static str, i32) {
        ("Fake", 20428)
    }

    fn parse_url(&self, url: &LocalUrl<'_>) -> Result<Search, UrlError> {
        let mut w = self.0.lock().unwrap();
        w.calls
            .push(format!("parse {}", String::from_utf8_lossy(url.text)));
        w.url_parts = Some((url.path.to_vec(), url.query.map(<[u8]>::to_vec)));
        w.url.clone()
    }

    fn describe(&self, code: Code) -> &'static [u8] {
        match code.0 {
            0 => b"Success",
            4 => b"Size limit exceeded",
            5 => b"Compare False",
            0x31 => b"Invalid credentials",
            _ => b"Other",
        }
    }

    fn own_failure(&self, code: Code) -> Option<OwnFailure> {
        match code.0 {
            -10 => Some(OwnFailure::NoMemory),
            -1 => Some(OwnFailure::ServerDown),
            -5 => Some(OwnFailure::TimedOut),
            -1000 => Some(OwnFailure::Flooded),
            _ => None,
        }
    }

    fn has_sasl(&self) -> bool {
        matches!(self.0.lock().unwrap().kind, Kind::OpenLdap)
    }

    fn open(&self, host: &[u8], port: u16, secured: bool) -> Result<LocalSession, Opened> {
        let mut w = self.0.lock().unwrap();
        let tls = if secured { " secured" } else { "" };
        w.calls.push(format!(
            "open {}:{port}{tls}",
            String::from_utf8_lossy(host)
        ));
        if !w.open {
            return Err(Opened::Refused);
        }
        let session = FakeSession(self.0.clone());
        Ok(match w.kind {
            Kind::OpenLdap => LocalSession::OpenLdap(Box::new(session)),
            Kind::Windows => LocalSession::Windows(Box::new(session)),
        })
    }
}

#[derive(Debug)]
struct FakeSession(Arc<Lock<World>>);

impl FakeSession {
    fn call(&self, call: String) {
        self.0.lock().unwrap().calls.push(call);
    }

    /// The bind `call` made: the next answer, success past the last.
    fn bind_call(&self, call: String) -> Code {
        let mut w = self.0.lock().unwrap();
        w.calls.push(call);
        if w.binds.is_empty() {
            Code::SUCCESS
        } else {
            w.binds.remove(0)
        }
    }
}

/// A login as a call shows it.
fn shown(v: Option<&[u8]>) -> Option<String> {
    v.map(|v| String::from_utf8_lossy(v).into_owned())
}

impl OpenLdapSession for FakeSession {
    fn set_network_timeout(&mut self, timeout: Duration) {
        self.call(format!("connect in {}", timeout.as_millis()));
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.call(format!("answer in {}", timeout.as_millis()));
    }

    fn set_max_incoming(&mut self, max: usize) {
        self.call(format!("max incoming {max}"));
    }

    fn set_ca_file(&mut self, path: &[u8]) -> Result<(), Code> {
        self.call(format!("ca {}", String::from_utf8_lossy(path)));
        self.0.lock().unwrap().ca_file
    }

    fn set_require_cert(&mut self, require: RequireCert) -> Result<(), Code> {
        self.call(format!("require {require:?}"));
        Ok(())
    }

    fn set_tls_hard(&mut self) -> Result<(), Code> {
        self.call("tls hard".into());
        Ok(())
    }

    fn new_tls_context(&mut self) -> Result<(), Code> {
        self.call("tls context".into());
        self.0.lock().unwrap().tls_context
    }

    fn start_tls(&mut self) -> StartTls {
        self.call("starttls".into());
        self.0.lock().unwrap().start_tls
    }

    fn simple_bind(&mut self, user: Option<&[u8]>, password: Option<&[u8]>) -> Code {
        self.bind_call(format!("bind {:?} {:?}", shown(user), shown(password)))
    }

    fn sasl_bind(&mut self, mech: Mech<'_>, cred: Option<&[u8]>) -> (Code, Option<Vec<u8>>) {
        let mech = match mech {
            Mech::Simple => "simple".to_owned(),
            Mech::Null => "null".to_owned(),
            Mech::Sasl(m) => String::from_utf8_lossy(m).into_owned(),
        };
        let mut w = self.0.lock().unwrap();
        w.calls.push(format!("sasl {mech} {:?}", shown(cred)));
        if w.sasl.is_empty() {
            (Code::SUCCESS, None)
        } else {
            w.sasl.remove(0)
        }
    }

    fn diagnostic(&mut self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().diagnostic.clone()
    }

    fn search_whole(&mut self, search: &Search) -> Result<(Code, Box<dyn Entries + '_>), Code> {
        let mut w = self.0.lock().unwrap();
        w.calls.push(format!("mechanisms {:?}", search.scope));
        assert_eq!(search.dn.as_deref(), Some(&b""[..]));
        assert_eq!(
            search.attrs,
            Some(vec![b"supportedSASLMechanisms".to_vec()])
        );
        let mechs = w.mechs.clone()?;
        let entries = vec![(
            None,
            vec![(b"supportedSASLMechanisms".to_vec(), Some(mechs))],
        )];
        Ok((Code::SUCCESS, Box::new(FakeEntries::new(entries))))
    }
}

impl WinLdapSession for FakeSession {
    fn set_ssl(&mut self) {
        self.call("ssl".into());
    }

    fn accept_any_cert(&mut self) {
        self.call("accept any".into());
    }

    fn bind(&mut self, how: WinBind<'_>) -> Code {
        let call = match how {
            WinBind::Simple { user, password } => {
                format!("bind {:?} {:?}", shown(Some(user)), shown(Some(password)))
            }
            WinBind::Sspi {
                method,
                user,
                password,
            } => format!(
                "sspi {method:?} {:?} {:?}",
                shown(Some(user)).unwrap(),
                shown(Some(password)).unwrap()
            ),
            WinBind::CurrentUser => "bind as the process".to_owned(),
        };
        self.bind_call(call)
    }
}

impl LocalCalls for FakeSession {
    fn set_version(&mut self, version: Version) {
        self.call(format!("version {version:?}"));
    }

    fn set_no_referrals(&mut self) {
        self.call("no referrals".into());
    }

    fn search(&mut self, search: &Search) -> Result<MsgId, Code> {
        let mut w = self.0.lock().unwrap();
        w.calls.push(format!("search {search:?}"));
        w.sent.map(|()| MsgId(7))
    }

    fn answer(&mut self, id: MsgId, wait: Option<Duration>) -> Answer<'_> {
        assert_eq!(id, MsgId(7));
        let mut w = self.0.lock().unwrap();
        w.waits.push(wait);
        if w.others > 0 {
            w.others -= 1;
            return Answer::Other;
        }
        if !w.entries.is_empty() {
            let entry = w.entries.remove(0);
            return Answer::Entry(Box::new(FakeEntries::new(vec![entry])));
        }
        if w.stalls {
            return Answer::TimedOut;
        }
        match w.search {
            Ok(code) => Answer::End(code),
            Err(rc) => Answer::Failed(rc),
        }
    }

    fn abandon(&mut self, id: MsgId) {
        self.call(format!("abandon {}", id.0));
    }
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.call("unbind".into());
    }
}

struct FakeEntries {
    entries: Vec<Found>,
    at: Option<usize>,
    attr: usize,
}

impl FakeEntries {
    fn new(entries: Vec<Found>) -> FakeEntries {
        FakeEntries {
            entries,
            at: None,
            attr: 0,
        }
    }
}

impl Entries for FakeEntries {
    fn next_entry(&mut self) -> bool {
        let next = self.at.map_or(0, |i| i + 1);
        self.at = Some(next);
        self.attr = 0;
        next < self.entries.len()
    }

    fn dn(&mut self) -> Result<&[u8], NoName> {
        let at = self.at.unwrap();
        self.entries[at].0.as_deref().ok_or(NoName::Missing)
    }

    fn next_attribute(&mut self) -> Result<Option<Attribute<'_>>, curl_alloc::OutOfMemory> {
        let at = self.at.unwrap();
        let Some((name, values)) = self.entries[at].1.get(self.attr) else {
            return Ok(None);
        };
        self.attr += 1;
        Ok(Some(Attribute {
            name,
            values: values
                .as_ref()
                .map(|v| v.iter().map(Vec::as_slice).collect()),
        }))
    }
}

#[derive(Clone, Default)]
struct Body(Arc<Lock<Vec<u8>>>);

impl WriteHandler for Body {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Writes {
        self.0.lock().unwrap().extend_from_slice(body);
        Writes::Took(body.len())
    }
}

#[derive(Clone, Default)]
struct Text(Arc<Lock<Vec<u8>>>);

impl DebugHandler for Text {
    fn debug(&self, _: &mut TransferCx<'_>, kind: DebugKind, data: &[u8]) {
        if kind == DebugKind::Text {
            self.0.lock().unwrap().extend_from_slice(data);
        }
    }
}

/// What a transfer came to.
struct Ran {
    result: Result<(), ErrorKind>,
    code: Option<i32>,
    waits: Vec<Option<Duration>>,
    body: Vec<u8>,
    said: String,
    calls: Vec<String>,
    url_parts: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

/// Run `url` with the fake library as `world` sets it, the transfer as
/// `set` sets it, over a fake TLS library where `tls` asks for one.
fn run(
    url: &str,
    tls: bool,
    world: impl FnOnce(&mut World),
    set: impl FnOnce(&mut Options),
) -> Ran {
    let talk = if tls {
        Conversation::replies(&[crate::tls::fake::WELCOME], false).per_send()
    } else {
        Conversation::replies(&[], false)
    };
    run_over(url, tls, talk, world, set)
}

/// The same, the transfer's own connection answered with `talk`.
fn run_over(
    url: &str,
    tls: bool,
    talk: Conversation,
    world: impl FnOnce(&mut World),
    set: impl FnOnce(&mut Options),
) -> Ran {
    let mut w = World::default();
    world(&mut w);
    let w = Arc::new(Lock::new(w));
    let ldap: &'static FakeLocal = Box::leak(Box::new(FakeLocal(w.clone())));
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, talk);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let mut e = Easy::new();
    let tls = tls.then(|| {
        let backend: &'static crate::tls::fake::FakeTls =
            Box::leak(Box::new(crate::tls::fake::FakeTls::new().unwrap()));
        crate::libraries::Library::Static(backend as &dyn crate::tls::TlsBackend)
    });
    e.set_libraries(
        SharedLibraries::new(Libraries {
            ldap: Some(LdapLibrary::Local(ldap)),
            tls,
            ..Libraries::NONE
        })
        .unwrap(),
    );
    let body = Body::default();
    let text = Text::default();
    let o = e.options_mut();
    o.set_url(Some(url.replace("PORT", &PORT.to_string()).as_bytes()))
        .unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.output.verbose = true;
    o.callbacks.write = Some(crate::handler::Handler::write(body.clone()).unwrap());
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(text.clone()).unwrap()),
        )
        .unwrap();
    set(o);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let code = m
        .remove(id, &mut NoEvents)
        .unwrap()
        .easy
        .report()
        .response_code();
    drop(m);
    let waits = w.lock().unwrap().waits.clone();
    let calls = w.lock().unwrap().calls.clone();
    let url_parts = w.lock().unwrap().url_parts.clone();
    let body = body.0.lock().unwrap().clone();
    let said = String::from_utf8_lossy(&text.0.lock().unwrap()).into_owned();
    Ran {
        result,
        code,
        waits,
        body,
        said,
        calls,
        url_parts,
    }
}

const URL: &str = "ldap://127.0.0.1:PORT/dc=x??sub?(cn=*)";

/// An attribute as a test gives it.
type AttrRef<'a> = (&'a [u8], Option<&'a [&'a [u8]]>);

fn entry(dn: &[u8], attrs: &[AttrRef<'_>]) -> Found {
    (
        Some(dn.to_vec()),
        attrs
            .iter()
            .map(|(n, v)| {
                (
                    n.to_vec(),
                    v.map(|v| v.iter().map(|b| b.to_vec()).collect()),
                )
            })
            .collect(),
    )
}

/// An anonymous search over a session of the library's own to the host
/// and port the connection reached: version 3, no referrals, a ten
/// second connect, a bind as no one, the URL's search and its entries as
/// `lib/ldap.c` writes LDIF; the session unbinds and the connection is
/// not kept.
#[test]
fn an_anonymous_search_runs_over_a_session_of_the_librarys_own() {
    let ran = run(
        URL,
        false,
        |w| {
            w.entries = vec![
                entry(
                    b"cn=a,dc=x",
                    &[(b"cn", Some(&[b"a"])), (b"sn", Some(&[b"b", b"c"]))],
                ),
                entry(b"cn=d,dc=x", &[(b"cn", Some(&[b"d"]))]),
            ];
        },
        |_| {},
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert_eq!(
        ran.calls,
        [
            "parse ldap://127.0.0.1:8389/dc=x??sub?(cn=*)",
            "open 127.0.0.1:8389",
            "connect in 10000",
            "answer in 10000",
            "version V3",
            "no referrals",
            "max incoming 262144",
            "bind None None",
            "search Search { dn: Some([100, 99, 61, 120]), scope: Subtree, filter: Some([40, 99, 110, 61, 42, 41]), attrs: None }",
            "unbind",
        ]
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.body),
        "DN: cn=a,dc=x\n\tcn: a\n\n\tsn: b\n\tsn: c\n\n\nDN: cn=d,dc=x\n\tcn: d\n\n\n"
    );
    for line in [
        "LDAP local: LDAP Vendor = Fake ; LDAP Version = 20428\n",
        "LDAP local: ldap://127.0.0.1:8389/dc=x??sub?(cn=*)\n",
        "LDAP local: trying to establish cleartext connection\n",
    ] {
        assert!(ran.said.contains(line), "{line}: {}", ran.said);
    }
    // Not kept: C's `connclose`.
    assert!(
        ran.said.contains("shutting down connection #0\n") && !ran.said.contains("left intact"),
        "{}",
        ran.said
    );
}

/// The URL's and the application's login is what the bind is made as.
#[test]
fn the_bind_is_made_as_the_login() {
    let ran = run("ldap://u:p@127.0.0.1:PORT/dc=x", false, |_| {}, |_| {});
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert!(
        ran.calls
            .contains(&r#"bind Some("u") Some("p")"#.to_owned()),
        "{:?}",
        ran.calls
    );
}

/// A bind in the clear a server without version 3 refuses is made again
/// in version 2; one refused for anything else is not, and fails the
/// transfer naming the library's call, its words and what more was said.
#[test]
fn a_bind_is_tried_in_version_2_where_version_3_is_not_spoken() {
    let ran = run(
        URL,
        false,
        |w| w.binds = vec![Code::PROTOCOL_ERROR, Code::PROTOCOL_ERROR],
        |_| {},
    );
    assert_eq!(ran.result, Err(ErrorKind::UnsupportedProtocol));
    assert_eq!(ran.code, Some(2));
    let at = ran.calls.iter().position(|c| c == "version V2").unwrap();
    assert_eq!(ran.calls[at + 1..], ["bind None None", "unbind"]);
    // Taken in version 2, it searches.
    let ran = run(URL, false, |w| w.binds = vec![Code::PROTOCOL_ERROR], |_| {});
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert!(ran.calls.iter().any(|c| c.starts_with("search")));
    // Refused for the login, it is not tried again.
    let ran = run(
        URL,
        false,
        |w| {
            w.binds = vec![Code::INVALID_CREDENTIALS];
            w.diagnostic = Some(b"no such user".to_vec());
        },
        |_| {},
    );
    assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
    assert!(!ran.calls.contains(&"version V2".to_owned()));
    assert!(
        ran.said.contains(
            "LDAP local: bind via ldap_simple_bind_s Invalid credentials: no such user\n"
        ),
        "{}",
        ran.said
    );
}

/// A refused bind's code is the transfer's response code, and the error
/// the code's own where C has one for it, the library's own codes among
/// them; else that of a login refused, or of a bind as no one.
#[test]
fn a_refused_bind_fails_as_its_code_says() {
    let login = "ldap://u:p@127.0.0.1:PORT/dc=x";
    for (url, code, kind) in [
        (URL, 49, ErrorKind::LoginDenied),
        (URL, 50, ErrorKind::RemoteAccessDenied),
        (URL, 53, ErrorKind::LdapCannotBind),
        (login, 53, ErrorKind::LoginDenied),
        (URL, -1, ErrorKind::RecvError),
        (URL, -5, ErrorKind::OperationTimedout),
        (URL, -1000, ErrorKind::TooLarge),
        (URL, -10, ErrorKind::OutOfMemory),
    ] {
        let ran = run(url, false, |w| w.binds = vec![Code(code)], |_| {});
        assert_eq!(
            (ran.result, ran.code),
            (Err(kind), Some(code)),
            "{url} {code}"
        );
        assert!(!ran.calls.iter().any(|c| c.starts_with("search")));
    }
}

/// Over `ldaps:` the session speaks TLS from the start, trusting the
/// connection's CA file and demanding the peer's certificate verify; a
/// bind refused for its version is not tried in version 2.
#[test]
fn an_ldaps_session_speaks_tls_from_the_start() {
    let ran = run(
        "ldaps://127.0.0.1:PORT/dc=x",
        true,
        |w| w.binds = vec![Code::PROTOCOL_ERROR],
        |o| {
            o.tls.options.make_mut().unwrap().ca_file =
                crate::options::CaSetting::Given(b"/ca.pem".to_vec());
        },
    );
    assert_eq!(
        ran.result,
        Err(ErrorKind::UnsupportedProtocol),
        "{}",
        ran.said
    );
    let at = ran.calls.iter().position(|c| c == "no referrals").unwrap();
    assert_eq!(
        ran.calls[at + 1..],
        [
            "max incoming 262144",
            "ca /ca.pem",
            "require Demand",
            "tls hard",
            "tls context",
            "bind None None",
            "unbind"
        ]
    );
    for line in [
        "LDAP local: trying to establish encrypted connection\n",
        "LDAP local: using PEM CA cert: /ca.pem\n",
    ] {
        assert!(ran.said.contains(line), "{line}: {}", ran.said);
    }
}

/// Without peer verification no CA file is set and the certificate is
/// never checked; with it, a certificate type other than PEM, or no CA
/// file, fails before anything is set.
#[test]
fn an_ldaps_session_checks_the_peer_as_the_options_say() {
    let ran = run(
        "ldaps://127.0.0.1:PORT/dc=x",
        true,
        |_| {},
        |o| o.tls.verify_peer = false,
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert!(ran.calls.contains(&"require Never".to_owned()));
    assert!(!ran.calls.iter().any(|c| c.starts_with("ca ")));

    let ran = run(
        "ldaps://127.0.0.1:PORT/dc=x",
        true,
        |_| {},
        |o| {
            let t = o.tls.options.make_mut().unwrap();
            t.cert_type = Some(b"DER".to_vec());
            t.ca_file = crate::options::CaSetting::Given(b"/ca.pem".to_vec());
        },
    );
    assert_eq!(ran.result, Err(ErrorKind::SslCertproblem));
    assert!(
        ran.said
            .contains("LDAP local: ERROR OpenLDAP only supports PEM cert-type\n"),
        "{}",
        ran.said
    );
    assert!(!ran.calls.iter().any(|c| c.starts_with("bind")));

    let ran = run(
        "ldaps://127.0.0.1:PORT/dc=x",
        true,
        |_| {},
        |o| o.tls.options.make_mut().unwrap().ca_file = crate::options::CaSetting::Unset,
    );
    assert_eq!(ran.result, Err(ErrorKind::SslCertproblem));
    assert!(
        ran.said.contains("LDAP local: ERROR PEM CA cert not set\n"),
        "{}",
        ran.said
    );

    // The options hold only in a context made of them.
    let ran = run(
        "ldaps://127.0.0.1:PORT/dc=x",
        true,
        |w| w.tls_context = Err(Code(-1)),
        |o| o.tls.verify_peer = false,
    );
    assert_eq!(ran.result, Err(ErrorKind::SslCertproblem));
    assert!(
        ran.said
            .contains("LDAP local: ERROR creating TLS context: Other\n"),
        "{}",
        ran.said
    );
    assert!(!ran.calls.iter().any(|c| c.starts_with("bind")));
}

/// TLS asked for over `ldap:` upgrades OpenLDAP's session before the
/// bind, the peer checked as the options say; refused, the transfer fails
/// unless TLS was only tried.
#[test]
fn tls_asked_for_over_ldap_upgrades_the_session() {
    let asks = |ssl: UseSsl, verify: bool| {
        move |o: &mut Options| {
            o.line.make_mut().unwrap().use_ssl = ssl;
            o.tls.verify_peer = verify;
        }
    };
    let ran = run(URL, true, |_| {}, asks(UseSsl::All, false));
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    let at = ran.calls.iter().position(|c| c == "require Never").unwrap();
    assert_eq!(
        ran.calls[at + 1..at + 4],
        ["tls context", "starttls", "bind None None"]
    );
    let ran = run(
        URL,
        true,
        |_| {},
        |o| {
            asks(UseSsl::Control, true)(o);
            o.tls.options.make_mut().unwrap().ca_file =
                crate::options::CaSetting::Given(b"/ca.pem".to_vec());
        },
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    let at = ran.calls.iter().position(|c| c == "ca /ca.pem").unwrap();
    assert_eq!(
        ran.calls[at + 1..at + 4],
        ["require Demand", "tls context", "starttls"]
    );

    // Declined, the exchange goes on if TLS is only tried; failed, never.
    let (declined, failed) = (StartTls::Declined, StartTls::Failed);
    for (came, ssl, kind) in [
        (
            declined(Code(52)),
            UseSsl::All,
            Some(ErrorKind::UseSslFailed),
        ),
        (
            declined(Code(52)),
            UseSsl::Control,
            Some(ErrorKind::UseSslFailed),
        ),
        (
            declined(Code(2)),
            UseSsl::All,
            Some(ErrorKind::UnsupportedProtocol),
        ),
        (declined(Code(52)), UseSsl::Try, None),
        (
            failed(Code(-11)),
            UseSsl::Try,
            Some(ErrorKind::UseSslFailed),
        ),
        (
            failed(Code(-11)),
            UseSsl::All,
            Some(ErrorKind::UseSslFailed),
        ),
    ] {
        let ran = run(URL, true, |w| w.start_tls = came, asks(ssl, false));
        let said = ran.said.contains("LDAP local: StartTLS failed: Other\n");
        let bound = ran.calls.iter().any(|c| c.starts_with("bind"));
        assert_eq!(
            (ran.result, said, bound),
            (kind.map_or(Ok(()), Err), kind.is_some(), kind.is_none()),
            "{came:?} {ssl:?}"
        );
    }
}

/// WinLDAP's session is not upgraded: TLS required over `ldap:` is not
/// built in, and tried only, the exchange goes on in the clear.
#[test]
fn tls_asked_for_over_ldap_is_not_built_in_on_windows() {
    for (ssl, refused) in [
        (UseSsl::All, true),
        (UseSsl::Control, true),
        (UseSsl::Try, false),
    ] {
        let ran = run(
            URL,
            false,
            |w| w.kind = Kind::Windows,
            |o| o.line.make_mut().unwrap().use_ssl = ssl,
        );
        assert_eq!(
            ran.said
                .contains("LDAP local: explicit TLS not supported\n"),
            refused
        );
        assert_eq!(ran.calls.iter().any(|c| c.starts_with("bind")), !refused);
        let result = if refused {
            Err(ErrorKind::NotBuiltIn)
        } else {
            Ok(())
        };
        assert_eq!(ran.result, result, "{ssl:?}");
    }
}

/// A mechanism asked for in the login options binds by SASL with it, of
/// those the server's root offers, the exchange taken on with what each
/// bind is answered with.
#[test]
fn a_mechanism_asked_for_binds_by_sasl() {
    let offers = |mechs: &[&[u8]]| mechs.iter().map(|m| m.to_vec()).collect::<Vec<_>>();
    let url = "ldap://u:p@127.0.0.1:PORT/dc=x";
    let plain = |o: &mut Options| {
        o.line.make_mut().unwrap().login_options = Some(b"AUTH=PLAIN".to_vec());
    };
    let sasl = |ran: &Ran| -> Vec<String> {
        let mine = |c: &&String| c.starts_with("sasl") || c.starts_with("bind");
        ran.calls.iter().filter(mine).cloned().collect()
    };
    let ran = run(
        url,
        false,
        |w| w.mechs = Ok(offers(&[b"CRAM-MD5", b"PLAIN"])),
        plain,
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert!(ran.calls.contains(&"mechanisms Base".to_owned()));
    assert_eq!(sasl(&ran), [r#"sasl PLAIN Some("\0u\0p")"#]);
    assert!(ran.calls.iter().any(|c| c.starts_with("search")));

    // A challenge is answered by a bind of its own.
    let challenged = |w: &mut World| {
        w.mechs = Ok(offers(&[b"CRAM-MD5", b"PLAIN"]));
        w.sasl = vec![(Code::SASL_BIND_IN_PROGRESS, Some(b"<1@x>".to_vec()))];
    };
    let cram = |o: &mut Options| {
        o.line.make_mut().unwrap().login_options = Some(b"AUTH=CRAM-MD5".to_vec());
    };
    let ran = run(url, false, challenged, cram);
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    let made = sasl(&ran);
    assert_eq!(made.len(), 2, "{made:?}");
    assert_eq!(made[0], "sasl CRAM-MD5 None");
    assert!(made[1].starts_with(r#"sasl CRAM-MD5 Some("u "#), "{made:?}");

    // Refused, not offered, not asked for with words the server gives.
    let fails = |world: &dyn Fn(&mut World), set: &dyn Fn(&mut Options)| {
        let ran = run(url, false, |w| world(w), |o| set(o));
        assert!(!ran.calls.iter().any(|c| c.starts_with("search")));
        ran.result.unwrap_err()
    };
    let refused = fails(
        &|w| {
            w.mechs = Ok(offers(&[b"PLAIN"]));
            w.sasl = vec![(Code::INVALID_CREDENTIALS, None)];
        },
        &plain,
    );
    assert_eq!(refused, ErrorKind::LoginDenied);
    let absent = fails(&|w| w.mechs = Ok(offers(&[b"LOGIN"])), &plain);
    assert_eq!(absent, ErrorKind::LoginDenied);
    let wordless = fails(
        &|w| {
            challenged(w);
            w.sasl[0].1 = None;
        },
        &cram,
    );
    assert_eq!(wordless, ErrorKind::WeirdServerReply);
    let early = fails(
        &|w| {
            challenged(w);
            w.sasl[0] = (Code::SUCCESS, None);
        },
        &cram,
    );
    assert_eq!(early, ErrorKind::LoginDenied);
    let down = fails(&|w| w.mechs = Err(Code(-1)), &plain);
    assert_eq!(down, ErrorKind::RecvError);
    let bad = fails(&|_| {}, &|o| {
        o.line.make_mut().unwrap().login_options = Some(b"AUTH=NONSUCH".to_vec());
    });
    assert_eq!(bad, ErrorKind::SetoptOptionSyntax);
    // WinLDAP's binds are never SASL's.
    let ran = run(url, false, |w| w.kind = Kind::Windows, plain);
    assert_eq!(sasl(&ran), [r#"bind Some("u") Some("p")"#]);
}

/// A URL the library cannot read fails the transfer, its number named as
/// the library names its codes, before a session is made.
#[test]
fn a_bad_url_is_named_as_the_library_names_codes() {
    let ran = run(URL, false, |w| w.url = Err(UrlError::BAD_URL), |_| {});
    assert_eq!(ran.result, Err(ErrorKind::UrlMalformat));
    assert!(
        ran.said.contains("Bad LDAP URL: Compare False\n"),
        "{}",
        ran.said
    );
    assert!(!ran.calls.iter().any(|c| c.starts_with("open")));
}

/// A session the library cannot make fails the connect.
#[test]
fn a_session_not_made_fails_the_connect() {
    let ran = run(URL, false, |w| w.open = false, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
    assert!(
        ran.said
            .contains("LDAP: cannot setup connect to 127.0.0.1:8389\n"),
        "{}",
        ran.said
    );
}

/// A search the server refuses fails the transfer with its words, as its
/// code says; one cut short by the size limit writes what came and says
/// there were more.
#[test]
fn a_search_ends_as_its_code_says() {
    for (code, kind) in [
        (50, ErrorKind::RemoteAccessDenied),
        (32, ErrorKind::LdapSearchFailed),
    ] {
        let ran = run(URL, false, |w| w.search = Ok(Code(code)), |_| {});
        assert_eq!((ran.result, ran.code), (Err(kind), Some(code)));
        assert!(ran.said.contains("LDAP remote: Other\n"), "{}", ran.said);
        assert_eq!(ran.calls.last().unwrap(), "unbind");
    }

    let ran = run(
        URL,
        false,
        |w| {
            w.search = Ok(Code::SIZELIMIT_EXCEEDED);
            w.entries = vec![entry(b"cn=a", &[]), entry(b"cn=b", &[])];
        },
        |_| {},
    );
    assert_eq!((ran.result, ran.code), (Ok(()), Some(4)), "{}", ran.said);
    assert_eq!(
        String::from_utf8_lossy(&ran.body),
        "DN: cn=a\n\nDN: cn=b\n\n"
    );
    assert!(
        ran.said.contains("There are more than 2 entries\n"),
        "{}",
        ran.said
    );
}

/// Each entry is written as it comes, messages that are none passed over;
/// a search not sent, or whose answer breaks off, fails as the library's
/// code says, and one that takes the transfer's time, or whose entry
/// cannot be written, is given up.
#[test]
fn a_search_s_answer_is_read_as_it_comes() {
    let found = |w: &mut World| w.entries = vec![entry(b"cn=a", &[])];
    let ran = run(
        URL,
        false,
        |w| {
            found(w);
            w.others = 2;
        },
        |_| {},
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert_eq!(ran.body, b"DN: cn=a\n\n");
    assert_eq!(ran.waits, [Some(Duration::from_secs(10)); 4]);

    let ran = run(
        URL,
        false,
        |w| {
            found(w);
            w.search = Err(Code(-1));
        },
        |_| {},
    );
    assert_eq!(ran.result, Err(ErrorKind::RecvError));
    assert_eq!(ran.body, b"DN: cn=a\n\n");
    assert!(ran.said.contains("LDAP remote: Other\n"), "{}", ran.said);
    assert_eq!(ran.calls[ran.calls.len() - 2..][0][..6], *"search");

    let ran = run(URL, false, |w| w.sent = Err(Code(-7)), |_| {});
    assert_eq!(ran.result, Err(ErrorKind::LdapSearchFailed));
    assert!(
        ran.said.contains("LDAP local: ldap_search Other\n"),
        "{}",
        ran.said
    );

    let ran = run(URL, false, |w| w.stalls = true, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
    assert_eq!(ran.calls[ran.calls.len() - 2..], ["abandon 7", "unbind"]);

    // Without a limit it waits for as long as it takes, but for the
    // connect.
    let ran = run(
        URL,
        false,
        |_| {},
        |o| o.limits.total = crate::time::TimeLimit::from_millis(0),
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert_eq!(ran.waits, [None]);
    assert!(ran.calls.contains(&"connect in 10000".to_owned()));
    assert!(!ran.calls.iter().any(|c| c.starts_with("answer in")));

    let ran = run(URL, false, |w| w.entries = vec![(None, Vec::new())], |_| {});
    assert_eq!(ran.result, Err(ErrorKind::FailedInit));
    assert_eq!(ran.calls[ran.calls.len() - 2..], ["abandon 7", "unbind"]);
}

/// LDIF as `lib/ldap.c` writes it: a name or a value not safe as it is
/// in base64, a `;binary` attribute's values in base64 whatever they are,
/// an empty one as nothing, and an attribute the library gives no values
/// for an empty line alone.
#[test]
fn values_not_safe_in_ldif_are_written_in_base64() {
    let ran = run(
        URL,
        false,
        |w| {
            w.entries = vec![entry(
                b"cn=a\nb",
                &[
                    (b"cn", Some(&[b" lead", b"plain"])),
                    (b"photo;binary", Some(&[b"x", b""])),
                    (b"none", None),
                    (b"sn", Some(&[b""])),
                ],
            )];
        },
        |_| {},
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert_eq!(
        String::from_utf8_lossy(&ran.body),
        "DN:: Y249YQpi\n\tcn:: IGxlYWQ=\n\tcn: plain\n\n\tphoto;binary:: eA==\n\tphoto;binary:: \n\n\n\tsn: \n\n\n"
    );
}

/// An attribute type with values that is not safe in LDIF fails the
/// transfer, nothing of it written; one with no values is passed over, as
/// C checks a type only as it writes its values.
#[test]
fn an_unsafe_attribute_type_fails_the_transfer() {
    let ran = run(
        URL,
        false,
        |w| {
            w.entries = vec![entry(
                b"cn=a",
                &[
                    (b"bad\ntype", None),
                    (b"cn", Some(&[b"a"])),
                    (b"bad\nagain", Some(&[b"v"])),
                ],
            )];
        },
        |_| {},
    );
    assert_eq!(ran.result, Err(ErrorKind::WeirdServerReply));
    assert_eq!(
        String::from_utf8_lossy(&ran.body),
        "DN: cn=a\n\n\tcn: a\n\n"
    );
    assert!(
        ran.said
            .contains("LDAP local: attribute type contains illegal bytes\n"),
        "{}",
        ran.said
    );
}

/// An entry the library gives no name fails the transfer.
#[test]
fn an_entry_with_no_name_fails_the_transfer() {
    let ran = run(URL, false, |w| w.entries = vec![(None, Vec::new())], |_| {});
    assert_eq!(ran.result, Err(ErrorKind::FailedInit));
    assert_eq!(ran.calls.last().unwrap(), "unbind");
}

/// The library is handed the URL's text, its path as it is encoded and
/// its query, an empty one kept, as C's own parser reads them.
#[test]
fn the_library_is_handed_the_urls_path_and_query() {
    for (url, path, query) in [
        (
            "ldap://127.0.0.1:PORT/dc=x%2c?cn?sub",
            &b"/dc=x%2C"[..],
            Some(&b"cn?sub"[..]),
        ),
        ("ldap://127.0.0.1:PORT/dc=x?", b"/dc=x", Some(b"")),
        ("ldap://127.0.0.1:PORT/dc=x", b"/dc=x", None),
        ("ldap://127.0.0.1:PORT", b"/", None),
    ] {
        let ran = run(url, false, |_| {}, |_| {});
        assert_eq!(ran.result, Ok(()), "{url}: {}", ran.said);
        assert_eq!(
            ran.url_parts,
            Some((path.to_vec(), query.map(<[u8]>::to_vec))),
            "{url}"
        );
    }
}

/// WinLDAP's way over `ldaps:`: the session made for TLS, TLS turned on,
/// the peer left to the system's store; told not to check the peer, any
/// certificate is accepted, but not where the name alone is to be
/// checked, which C's build cannot do.
#[test]
fn a_windows_ldaps_session_checks_the_peer_as_c_s_does() {
    let windows = |w: &mut World| w.kind = Kind::Windows;
    let ran = run("ldaps://127.0.0.1:PORT/dc=x", true, windows, |_| {});
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert!(
        ran.calls
            .contains(&"open 127.0.0.1:8389 secured".to_owned()),
        "{:?}",
        ran.calls
    );
    // WinLDAP has no connect timeout to set.
    assert_eq!(ran.calls[2], "version V3", "{:?}", ran.calls);
    let at = ran.calls.iter().position(|c| c == "no referrals").unwrap();
    assert_eq!(ran.calls[at + 1], "ssl");
    assert!(ran.calls[at + 2].starts_with("bind"), "{:?}", ran.calls);

    let ran = run("ldaps://127.0.0.1:PORT/dc=x", true, windows, |o| {
        o.tls.verify_peer = false;
        o.tls.verify_host = false;
    });
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    let at = ran.calls.iter().position(|c| c == "ssl").unwrap();
    assert_eq!(ran.calls[at + 1], "accept any");

    let ran = run("ldaps://127.0.0.1:PORT/dc=x", true, windows, |o| {
        o.tls.verify_peer = false;
    });
    assert_eq!(ran.result, Err(ErrorKind::NotBuiltIn));
    assert!(
        ran.said.contains(
            "LDAP local: host verification cannot be enabled when peer verification is \
             disabled for Windows native LDAP\n"
        ),
        "{}",
        ran.said
    );
    assert!(ran.calls.contains(&"ssl".to_owned()));
    assert!(!ran.calls.iter().any(|c| c.starts_with("bind")));

    // In the clear, nothing of it.
    let ran = run(URL, false, windows, |_| {});
    assert!(ran.calls.contains(&"open 127.0.0.1:8389".to_owned()));
    assert!(!ran.calls.contains(&"ssl".to_owned()));
}

/// WinLDAP's binds: simple with a login where Basic is asked for, which
/// it is unless set; by SSPI with the login as Negotiate or Digest where
/// asked; as the process's user without a login, or with no SSPI method
/// asked; and the same bind again in version 2.
#[test]
fn a_windows_bind_is_made_as_ldap_win_bind_makes_it() {
    let windows = |w: &mut World| {
        w.kind = Kind::Windows;
        w.binds = vec![Code::PROTOCOL_ERROR];
    };
    let binds = |url: &str, auth: Option<AuthMethods>| {
        let ran = run(url, false, windows, |o| {
            if let Some(auth) = auth {
                o.http.auth = crate::options::HttpAuth(auth);
            }
        });
        assert_eq!(ran.result, Ok(()), "{}", ran.said);
        let made: Vec<String> = ran
            .calls
            .iter()
            .filter(|c| c.starts_with("bind") || c.starts_with("sspi"))
            .cloned()
            .collect();
        assert_eq!(made.len(), 2, "{made:?}");
        assert_eq!(made[0], made[1]);
        made[0].clone()
    };
    let login = "ldap://u:p@127.0.0.1:PORT/dc=x";
    assert_eq!(binds(login, None), r#"bind Some("u") Some("p")"#);
    assert_eq!(binds(URL, None), "bind as the process");
    assert_eq!(
        binds(login, Some(AuthMethods::NEGOTIATE)),
        r#"sspi Negotiate "u" "p""#
    );
    assert_eq!(
        binds(login, Some(AuthMethods::DIGEST)),
        r#"sspi Digest "u" "p""#
    );
    assert_eq!(
        binds(login, Some(AuthMethods::NEGOTIATE | AuthMethods::DIGEST)),
        r#"sspi Negotiate "u" "p""#
    );
    assert_eq!(
        binds(login, Some(AuthMethods::BEARER)),
        "bind as the process"
    );
    assert_eq!(
        binds(URL, Some(AuthMethods::NEGOTIATE)),
        "bind as the process"
    );

    // Refused, it fails naming C's call.
    let refused = |w: &mut World| {
        w.kind = Kind::Windows;
        w.binds = vec![Code::INVALID_CREDENTIALS];
        w.diagnostic = Some(b"unsaid".to_vec());
    };
    let ran = run(URL, false, refused, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::LoginDenied));
    assert!(
        ran.said
            .contains("LDAP local: bind via ldap_win_bind Invalid credentials\n"),
        "{}",
        ran.said
    );
}

/// TLS a handler asks for once the connection is made is not for this
/// session: whether it is upgraded and the CA file it then trusts are
/// both the connection's (`CURLOPT_USE_SSL` in DIVERGENCE.md).
#[test]
fn tls_asked_for_after_the_connection_was_made_does_not_upgrade_it() {
    struct Asks;
    impl crate::handler::PrereqHandler for Asks {
        fn prereq(
            &self,
            cx: &mut crate::multi::TransferCx<'_>,
            _: Option<&crate::report::Ends>,
        ) -> Result<(), crate::multi::Abort> {
            let id = cx.me();
            let o = cx.options_mut(id).expect("the transfer's own");
            o.line.make_mut().unwrap().use_ssl = UseSsl::All;
            Ok(())
        }
    }
    let ran = run(
        URL,
        true,
        |_| {},
        |o| {
            let hook = crate::handler::Handler::prereq(Asks).unwrap();
            o.sockets.make_mut().unwrap().prereq = Some(hook);
        },
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    assert!(
        !ran.calls.iter().any(|c| c == "starttls"),
        "{:?}",
        ran.calls
    );
}

/// Through an HTTPS proxy an `ldap:` URL's session is a clear one: the
/// connection's TLS is the proxy's, not the server's (`Curl_conn_is_ssl`).
#[test]
fn an_https_proxy_s_tls_is_not_the_ldap_server_s() {
    use crate::tls::fake;
    let answer = fake::records(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
    let talk = Conversation::replies(&[fake::WELCOME, &answer], false).per_send();
    let ran = run_over(
        URL,
        true,
        talk,
        |_| {},
        |o| {
            o.set_proxy_url(Some(format!("https://127.0.0.1:{PORT}").into_bytes()))
                .unwrap();
        },
    );
    assert_eq!(ran.result, Ok(()), "{}", ran.said);
    let said = "LDAP local: trying to establish cleartext connection\n";
    assert!(ran.said.contains(said), "{}", ran.said);
    assert!(
        !ran.calls.iter().any(|c| c == "tls hard"),
        "{:?}",
        ran.calls
    );
}

/// A setting that says which peer to accept, and that libldap cannot be
/// given, fails the transfer before the library connects, upgraded or TLS
/// from the start, though TLS were only tried: the login would go to a
/// peer the setting refuses. Without peer verification only what is asked
/// of the peer's key or its status counts.
#[test]
fn a_tls_setting_the_library_cannot_be_given_fails_before_the_login() {
    use crate::options::{CaSetting, TlsOptions};
    let given = || Some(b"x".to_vec());
    type Set = fn(&mut TlsOptions, Option<Vec<u8>>);
    let settings: [(&str, Set, bool); 6] = [
        ("CURLOPT_PINNEDPUBLICKEY", |t, x| t.pinned_key = x, true),
        (
            "CURLOPT_CAINFO_BLOB",
            |t, x| t.ca_blob = CaSetting::Given(x.unwrap()),
            false,
        ),
        ("CURLOPT_CRLFILE", |t, x| t.crl_file = x, false),
        ("CURLOPT_ISSUERCERT", |t, x| t.issuer_cert = x, false),
        ("CURLOPT_ISSUERCERT", |t, x| t.issuer_cert_blob = x, false),
        (
            "CURLOPT_SSL_VERIFYSTATUS",
            |t, _| t.verify_status = true,
            true,
        ),
    ];
    for (option, set, unverified_too) in settings {
        for (url, ssl) in [
            (URL, UseSsl::Try),
            (URL, UseSsl::All),
            ("ldaps://127.0.0.1:PORT/dc=x", UseSsl::None),
        ] {
            for verified in [true, false] {
                let ran = run(
                    url,
                    true,
                    |_| {},
                    |o| {
                        o.line.make_mut().unwrap().use_ssl = ssl;
                        o.tls.verify_peer = verified;
                        let t = o.tls.options.make_mut().unwrap();
                        t.ca_file = CaSetting::Given(b"/ca.pem".to_vec());
                        set(t, given());
                    },
                );
                let case = format!("{option} {url} {ssl:?} {verified}: {}", ran.said);
                let tls_or_login = |c: &String| c == "starttls" || c.starts_with("bind");
                // The transfer's own connection checks an `ldaps:` peer
                // first, and fails there for what the peer has not.
                if url != URL && ran.calls.is_empty() {
                    assert!(ran.result.is_err(), "{case}");
                    continue;
                }
                if verified || unverified_too {
                    assert_eq!(ran.result, Err(ErrorKind::NotBuiltIn), "{case}");
                    let said =
                        format!("LDAP local: {option} is not supported by the LDAP library\n");
                    assert!(ran.said.contains(&said), "{case}");
                    assert!(!ran.calls.iter().any(tls_or_login), "{case}");
                } else {
                    assert_eq!(ran.result, Ok(()), "{case}");
                }
            }
        }
    }
}

/// A CA file or a TLS context the library refuses fails an upgrade before
/// it is asked for, as it does an `ldaps:` session, though TLS were only
/// tried: the library's own defaults would check the peer instead.
#[test]
fn a_tls_setting_the_library_refuses_fails_the_upgrade() {
    type Refuse = fn(&mut World);
    let refusals: [(Refuse, &str); 2] = [
        (|w| w.ca_file = Err(Code(-1)), "setting PEM CA cert"),
        (|w| w.tls_context = Err(Code(-1)), "creating TLS context"),
    ];
    for (refuse, what) in refusals {
        for ssl in [UseSsl::Try, UseSsl::All] {
            let ran = run(URL, true, refuse, |o| {
                o.line.make_mut().unwrap().use_ssl = ssl;
                o.tls.options.make_mut().unwrap().ca_file =
                    crate::options::CaSetting::Given(b"/ca.pem".to_vec());
            });
            assert_eq!(ran.result, Err(ErrorKind::SslCertproblem), "{}", ran.said);
            let said = format!("LDAP local: ERROR {what}: Other\n");
            assert!(ran.said.contains(&said), "{}", ran.said);
            let went_on = |c: &String| c == "starttls" || c.starts_with("bind");
            assert!(!ran.calls.iter().any(went_on), "{:?}", ran.calls);
        }
    }
}
