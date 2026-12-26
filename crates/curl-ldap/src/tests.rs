use super::*;
use crate::ber::*;
use curl_core::ldap::Scope;
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

/// The version is the vendor's name and its number, as C prints it.
#[test]
fn the_version_is_the_vendor_and_its_number() {
    let v = version();
    let (vendor, number) = v.split_once('/').expect(v);
    assert_eq!(vendor, "OpenLDAP");
    let parts: Vec<u32> = number.split('.').map(|p| p.parse().unwrap()).collect();
    assert_eq!(parts.len(), 3, "{v}");
    assert!(parts[0] >= 2, "{v}");
}

/// A socket with no descriptor is one libldap cannot be given.
#[test]
fn a_socket_without_a_descriptor_makes_no_session() {
    let made = LIBLDAP.session(None, b"ldap", b"ldap://h:389");
    assert_eq!(made.err(), Some(SessionFailed::NoSocket));
}

/// A wire of bytes: what the session sends is kept, what it reads is
/// given from `incoming`.
#[derive(Default)]
struct Bytes {
    sent: Vec<u8>,
    incoming: Vec<u8>,
    reads: usize,
    /// It says it holds input it does not.
    claims: bool,
    /// Its sends would block.
    blocks: bool,
}

impl Wire for Bytes {
    fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        if self.incoming.is_empty() {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.incoming.len());
        buf[..n].copy_from_slice(&self.incoming[..n]);
        self.incoming.drain(..n);
        Ok(n)
    }

    fn send(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.blocks {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        self.sent.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn ready(&mut self) -> bool {
        self.claims || !self.incoming.is_empty()
    }
}

/// The other end of a session's socket reads nothing, and the socket is
/// still open: ours to say something on.
fn untouched(mut ours: UnixStream, mut theirs: UnixStream) {
    ours.write_all(b"!").unwrap();
    drop(ours);
    theirs
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut heard = Vec::new();
    theirs.read_to_end(&mut heard).unwrap();
    assert_eq!(heard, b"!");
}

/// A session says nothing on its socket, nor closes it, which is the
/// connection's: its bind goes out on the wire it is handed, its unbind
/// too, or nowhere when it is dropped without one.
#[test]
fn a_session_leaves_its_socket_alone() {
    for unbound in [true, false] {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut session = LIBLDAP
            .session(Some(ours.as_fd()), b"ldap", b"ldap://h:389")
            .unwrap();
        session.set_version(Version::V3);
        let mut wire = Bytes::default();
        let id = session
            .bind(&mut wire, Some(b"cn=me"), Mech::Simple, Some(b"pw"))
            .unwrap();
        let mut bind = ber(0x02, &[3]);
        bind.extend_from_slice(&ber(0x04, b"cn=me"));
        bind.extend_from_slice(&ber(0x80, b"pw"));
        assert_eq!(wire.sent, ldap_message(id.0 as u8, &ber(0x60, &bind)));
        wire.sent.clear();
        if unbound {
            session.unbind(&mut wire);
            assert_eq!(wire.sent, ldap_message(id.0 as u8 + 1, &ber(0x42, b"")));
        }
        drop(session);
        untouched(ours, theirs);
    }
}

/// A session its layer cannot go on forgets its socket: the library's
/// own layer, still on, neither says its unbind there nor closes it as it
/// is freed; without that it does both.
#[test]
fn a_session_without_its_layer_forgets_its_socket() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let mut made = Libsession::over_socket(Some(ours.as_fd()), b"ldap", b"ldap://h:389").unwrap();
    made.forget_socket();
    drop(made);
    untouched(ours, theirs);
}

/// A session sends and reads through the wire each call is handed: a
/// bind is
/// answered, a search's entries are read with their attributes and its
/// result with the server's words, and its unbind goes out on the wire.
#[test]
fn a_session_over_a_wire_reads_and_writes_through_it() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let mut session = LIBLDAP
        .session(Some(ours.as_fd()), b"ldap", b"ldap://h:389")
        .unwrap();
    session.set_version(Version::V3);
    session.set_no_referrals();
    assert_eq!(session.set_max_incoming(256 * 1024), Ok(()));
    let mut wire = Bytes::default();
    let id = session
        .bind(&mut wire, Some(b"cn=me"), Mech::Simple, Some(b"pw"))
        .unwrap();
    // The bind: version 3, the name and the password, simple.
    let mut bind = ber(0x02, &[3]);
    bind.extend_from_slice(&ber(0x04, b"cn=me"));
    bind.extend_from_slice(&ber(0x80, b"pw"));
    assert_eq!(wire.sent, ldap_message(id.0 as u8, &ber(0x60, &bind)));
    // Nothing yet: the wire is not ready, so it is not read.
    assert!(
        session.result(&mut wire, id).unwrap().is_none(),
        "nothing yet"
    );
    assert_eq!(wire.reads, 0);
    wire.incoming = ldap_message(id.0 as u8, &result_op(0x61, 0, b""));
    let mut msg = session.result(&mut wire, id).unwrap().expect("answered");
    assert_eq!(msg.kind(), Kind::Bind);
    assert_eq!(msg.result().unwrap(), (Code::SUCCESS, None));
    assert_eq!(msg.bind_result().unwrap(), None);
    drop(msg);
    wire.sent.clear();
    let search = Search {
        dn: Some(b"dc=x".to_vec()),
        scope: Scope::Subtree,
        filter: Some(b"(cn=*)".to_vec()),
        attrs: Some(vec![b"cn".to_vec()]),
    };
    let id = session.search(&mut wire, &search).unwrap();
    // The request's base, then its scope: the subtree's, 2.
    let mut base_scope = ber(0x04, b"dc=x");
    base_scope.extend_from_slice(&ber(0x0a, &[2]));
    assert!(
        wire.sent.windows(base_scope.len()).any(|w| w == base_scope),
        "{:02x?}",
        wire.sent
    );
    let n = id.0 as u8;
    wire.incoming = ldap_message(
        n,
        &entry_op(b"cn=a,dc=x", &[(b"cn", &[b"a", b"b"]), (b"sn", &[])]),
    );
    wire.incoming
        .extend_from_slice(&ldap_message(n, &result_op(0x65, 4, b"too many")));
    let mut entry = session.result(&mut wire, id).unwrap().expect("an entry");
    assert_eq!(entry.kind(), Kind::SearchEntry);
    assert_eq!(entry.dn().unwrap(), b"cn=a,dc=x");
    let a = entry.next_attribute().unwrap().unwrap();
    assert_eq!(
        (a.name, a.values),
        (&b"cn"[..], Some(vec![&b"a"[..], b"b"]))
    );
    let a = entry.next_attribute().unwrap().unwrap();
    assert_eq!(a.name, b"sn");
    assert!(
        a.values.is_none_or(|v| v.is_empty()),
        "an attribute without values"
    );
    assert!(entry.next_attribute().unwrap().is_none());
    drop(entry);
    let mut done = session.result(&mut wire, id).unwrap().expect("the result");
    assert_eq!(done.kind(), Kind::SearchResult);
    assert_eq!(
        done.result().unwrap(),
        (Code::SIZELIMIT_EXCEEDED, Some(b"too many".to_vec()))
    );
    drop(done);
    wire.sent.clear();
    session.unbind(&mut wire);
    assert_eq!(wire.sent, ldap_message(n + 1, &ber(0x42, b"")));
    drop(session);
    untouched(ours, theirs);
}

/// After a send over the layers that would block, the unbind is not
/// sent: the TLS below takes nothing but the blocked bytes again; one
/// whose sends went says its unbind (`oldap_disconnect`, upstream
/// 19216baa04).
#[test]
fn an_unbind_after_a_blocked_send_is_not_sent() {
    for blocked in [true, false] {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let mut session = LIBLDAP
            .session(Some(ours.as_fd()), b"ldap", b"ldap://h:389")
            .unwrap();
        session.set_version(Version::V3);
        let mut wire = Bytes {
            blocks: blocked,
            ..Bytes::default()
        };
        // Blocked, the bind is held to be sent again or fails; what it
        // says then does not matter here, only that its send blocked.
        let bound = session.bind(&mut wire, Some(b"cn=me"), Mech::Simple, Some(b"pw"));
        if !blocked {
            bound.expect("a bind whose send went");
        }
        let mut wire = Bytes::default();
        session.unbind(&mut wire);
        if blocked {
            assert_eq!(wire.sent, b"", "nothing after a blocked send");
        } else {
            assert!(
                wire.sent.windows(2).any(|w| w == [0x42, 0x00]),
                "the unbind: {:02x?}",
                wire.sent
            );
        }
    }
}

/// The notices a server sends unasked, message id 0, are let go as each
/// read takes them, so a server cannot grow what libldap keeps of them
/// without end (`oldap_result`): asked for after the search is read,
/// there is none left. The search's own messages are read as before.
#[test]
fn notices_sent_unasked_are_let_go() {
    let (mut session, _ends) = wired();
    let mut wire = Bytes::default();
    let search = Search {
        dn: Some(b"dc=x".to_vec()),
        scope: Scope::Subtree,
        filter: None,
        attrs: None,
    };
    let id = session.search(&mut wire, &search).unwrap();
    let n = id.0 as u8;
    // An extended response naming a notice other than the one of
    // disconnection, which the library acts on itself.
    let mut notice = result_op(0x78, 0, b"").split_off(2);
    notice.extend_from_slice(&ber(0x8a, b"1.3.6.1.4.1.99999.1"));
    let notice = ldap_message(0, &ber(0x78, &notice));
    for _ in 0..3 {
        wire.incoming.extend_from_slice(&notice);
    }
    wire.incoming
        .extend_from_slice(&ldap_message(n, &entry_op(b"cn=a,dc=x", &[])));
    wire.incoming.extend_from_slice(&notice);
    wire.incoming
        .extend_from_slice(&ldap_message(n, &result_op(0x65, 0, b"")));
    let kinds: Vec<Kind> = (0..2)
        .map(|_| session.result(&mut wire, id).unwrap().expect("read").kind())
        .collect();
    assert_eq!(kinds, [Kind::SearchEntry, Kind::SearchResult]);
    assert!(wire.incoming.is_empty(), "all read");
    let left = session
        .result(&mut wire, MsgId(0))
        .unwrap()
        .map(|m| m.kind());
    assert_eq!(left, None, "a notice kept");
}

/// Many notices that come together are read past, one at a time, to the
/// answer behind them; past `PASSED_AT_ONCE` of them the call ends, and the
/// next goes on.
#[test]
fn notices_that_come_together_are_read_past_one_at_a_time() {
    let (mut session, _ends) = wired();
    let mut wire = Bytes::default();
    let notice = ldap_message(0, &result_op(0x78, 0, b"text"));
    let mut bound = |notices: usize| {
        let id = session
            .bind(&mut wire, None, Mech::Simple, Some(b""))
            .unwrap();
        wire.incoming = notice.repeat(notices);
        wire.incoming
            .extend_from_slice(&ldap_message(id.0 as u8, &result_op(0x61, 0, b"")));
        let mut calls = 1;
        while session.result(&mut wire, id).unwrap().is_none() {
            calls += 1;
            assert!(calls < 100, "never answered");
        }
        assert!(wire.incoming.is_empty(), "all read");
        calls
    };
    assert_eq!(bound(0), 1);
    assert_eq!(bound(3), 1);
    assert!(bound(20 * PASSED_AT_ONCE) > 1);
}

/// A session as the connect leaves it, and its socket's two ends, which
/// it polls and must find open.
fn wired() -> (Box<dyn Session>, (UnixStream, UnixStream)) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let mut session = LIBLDAP
        .session(Some(ours.as_fd()), b"ldap", b"ldap://h:389")
        .unwrap();
    session.set_version(Version::V3);
    session.set_no_referrals();
    (session, (ours, theirs))
}

/// An answer larger than the most the session takes is refused; a read
/// of the layer that finds nothing yet is no answer, not the end; a bind
/// answer's credentials are the server's; an abandon is sent.
#[test]
fn a_wired_session_s_limits_and_answers_are_the_library_s() {
    let search = Search {
        dn: Some(b"dc=x".to_vec()),
        scope: Scope::Subtree,
        filter: None,
        attrs: None,
    };
    let big = |n: u8| ldap_message(n, &entry_op(b"cn=a,dc=x", &[(b"cn", &[&[b'a'; 100]])]));
    for (max, taken) in [(64, false), (1024, true)] {
        let (mut session, _ends) = wired();
        assert_eq!(session.set_max_incoming(max), Ok(()));
        let mut wire = Bytes::default();
        let id = session.search(&mut wire, &search).unwrap();
        wire.incoming = big(id.0 as u8);
        let got = session.result(&mut wire, id).map(|m| m.is_some());
        assert_eq!(got.is_ok(), taken, "{max}: {got:?}");
    }
    let (mut session, _ends) = wired();
    let mut wire = Bytes {
        claims: true,
        ..Bytes::default()
    };
    let id = session
        .bind(&mut wire, None, Mech::Simple, Some(b""))
        .unwrap();
    assert!(session.result(&mut wire, id).unwrap().is_none());
    assert!(wire.reads > 0, "the layer was read");
    let mut op = ber(0x0a, &[14]);
    op.extend_from_slice(&ber(0x04, b""));
    op.extend_from_slice(&ber(0x04, b""));
    op.extend_from_slice(&ber(0x87, b"chal"));
    wire.incoming = ldap_message(id.0 as u8, &ber(0x61, &op));
    let mut msg = session.result(&mut wire, id).unwrap().expect("answered");
    assert_eq!(msg.bind_result(), Ok(Some(b"chal".to_vec())));
    drop(msg);
    wire.sent.clear();
    session.abandon(&mut wire, MsgId(5));
    assert_eq!(wire.sent, ldap_message(id.0 as u8 + 1, &ber(0x50, &[5])));
}

/// A search's answer as a server might send it, every kind of message
/// the session reads.
fn answer(n: u8) -> Vec<u8> {
    let mut a = ldap_message(
        n,
        &entry_op(b"cn=a,dc=x", &[(b"cn", &[b"a", b"b"]), (b"sn", &[])]),
    );
    a.extend_from_slice(&ldap_message(
        n,
        &ber(0x73, &ber(0x04, b"ldap://elsewhere/")),
    ));
    a.extend_from_slice(&ldap_message(
        n,
        &entry_op(b"", &[(b"x;binary", &[b"\x00\xff"])]),
    ));
    a.extend_from_slice(&ldap_message(n, &result_op(0x65, 0, b"done")));
    a
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]

    /// Any bytes in answer to a search, a server's or mangled: each
    /// message is read with every accessor, or refused with a code, and
    /// nothing panics, however the reads cut them.
    #[test]
    fn any_answer_is_read_or_refused(
        edits in proptest::collection::vec((proptest::num::usize::ANY, proptest::num::u8::ANY, 0u8..3), 0..6),
        cut in proptest::option::of(proptest::num::usize::ANY),
        chunk in 1usize..64,
    ) {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let mut session = LIBLDAP
            .session(Some(ours.as_fd()), b"ldap", b"ldap://h:389")
            .unwrap();
        session.set_version(Version::V3);
        // As the connect sets it: with referrals chased, the library
        // would connect to whatever host a mangled answer named.
        session.set_no_referrals();
        assert_eq!(session.set_max_incoming(256 * 1024), Ok(()));
        let mut wire = Bytes::default();
        let search = Search { dn: Some(b"dc=x".to_vec()), scope: Scope::Subtree, filter: None, attrs: None };
        let id = session.search(&mut wire, &search).unwrap();
        let mut bytes = answer(id.0 as u8);
        for (at, byte, how) in edits {
            let at = at % (bytes.len() + 1);
            match how {
                0 if at < bytes.len() => bytes[at] = byte,
                1 => bytes.insert(at, byte),
                _ if at < bytes.len() => {
                    bytes.remove(at);
                }
                _ => {}
            }
        }
        if let Some(cut) = cut {
            bytes.truncate(cut % (bytes.len() + 1));
        }
        let mut rest = &bytes[..];
        // Each round hands the library a chunk more, until it has all and
        // gives nothing more, or a result.
        for _ in 0..(bytes.len() / chunk + 16) {
            let (now, later) = rest.split_at(chunk.min(rest.len()));
            wire.incoming.extend_from_slice(now);
            rest = later;
            match session.result(&mut wire, id) {
                Err(_) => break,
                Ok(None) if rest.is_empty() && wire.incoming.is_empty() => break,
                Ok(None) => {}
                Ok(Some(mut msg)) => {
                    let kind = msg.kind();
                    let _ = msg.result();
                    let _ = msg.bind_result();
                    if kind == Kind::SearchEntry && msg.dn().is_ok() {
                        let mut attrs = 0;
                        while let Ok(Some(attr)) = msg.next_attribute() {
                            let seen: usize = attr.values.iter().flatten().map(|b| b.len()).sum();
                            proptest::prop_assert!(seen <= bytes.len());
                            attrs += 1;
                            proptest::prop_assert!(attrs < 64, "the attributes end");
                        }
                    }
                    if kind == Kind::SearchResult {
                        break;
                    }
                }
            }
        }
    }
}
