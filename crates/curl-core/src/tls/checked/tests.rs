use super::*;
use crate::options::{ColdGroup as _, TlsOptions};
use crate::tls::hostcheck::{self, CertName};
use crate::tls::pin::{self, Pin};
use crate::tls::{CaDefaults, Notes, TlsOrigin};

fn identity(verify_peer: bool, verify_host: bool, pinned: Option<&[u8]>) -> TryArc<TlsIdentity> {
    let mut options = TlsOptions::NONE;
    options.pinned_key = pinned.map(<[u8]>::to_vec);
    let id = TlsIdentity::for_tests(
        verify_peer,
        verify_host,
        options,
        CaDefaults::NONE,
        TlsOrigin::First,
    );
    TryArc::try_new(id).unwrap()
}

/// Run `f` with a context for a session to `host` made with `id`.
fn with<R>(id: &TryArc<TlsIdentity>, host: &[u8], f: impl FnOnce(&mut TlsCx<'_>) -> R) -> R {
    let mut notes = Notes::default();
    TlsCx::testing(id, host, &mut notes, |_, cx| f(cx))
}

/// The check of a peer that showed its certificate, whose status no one
/// looked at.
fn checked(
    cx: &mut TlsCx<'_>,
    by: VerifiedBy,
    pin: Pinned,
    name: PeerName,
    residuals: Residuals,
) -> Result<Checked, ErrorKind> {
    let peer = PeerEvidence::leaf(cx, Some(b"a certificate"));
    let status = StatusProof::not_asked(cx);
    Checked::new(cx, by, peer, status, pin, name, residuals)
}

fn not_asked(cx: &TlsCx<'_>) -> Pinned {
    match pin::of(cx) {
        Pin::NotAsked(p) => p,
        Pin::Asked(_) => panic!("nothing pinned"),
    }
}

/// The pin is the identity's: none asks for no key, one asks for the
/// peer's, which must match it.
#[test]
fn the_pin_is_read_from_the_session_s_identity() {
    let id = identity(true, true, None);
    with(&id, b"example.com", |cx| {
        let p = not_asked(cx);
        assert!(!p.matched());
        let name = PeerName::by_handshake(cx);
        let c = checked(cx, VerifiedBy::Library, p, name, Residuals::NONE).unwrap();
        assert!(!c.pinned());
    });
    // The SHA-256 of `spki`, in base64.
    let spki = b"a key";
    let mut sha = crate::hash::Sha256::default();
    crate::hash::Hash::update(&mut sha, spki);
    let mut hash = b"sha256//".to_vec();
    crate::base64::encode(&crate::hash::Hash::finish(sha), &mut hash).unwrap();
    let id = identity(false, false, Some(&hash));
    with(&id, b"example.com", |cx| {
        let Pin::Asked(ask) = pin::of(cx) else {
            panic!("a key pinned")
        };
        let p = ask.check(cx, spki).unwrap();
        let name = PeerName::not_asked(cx);
        let c = checked(cx, VerifiedBy::Library, p, name, Residuals::NONE).unwrap();
        assert!(c.pinned());
        let Pin::Asked(ask) = pin::of(cx) else {
            panic!("a key pinned")
        };
        assert_eq!(
            ask.check(cx, b"another key").unwrap_err(),
            ErrorKind::SslPinnedpubkeynotmatch
        );
    });
}

/// A token made for another session's identity, even an equal one,
/// fails the check closed, said as an internal failure.
#[test]
fn a_token_of_another_session_fails_closed() {
    let other = identity(true, true, None);
    let theirs = with(&other, b"example.com", |cx| {
        (
            not_asked(cx),
            hostcheck::check(cx, CertName::Dns(b"example.com")).unwrap(),
            LibraryAnswer::of(cx, 1, 1),
        )
    });
    let ours = identity(true, true, None);
    let mut notes = Notes::default();
    TlsCx::testing(&ours, b"example.com", &mut notes, |_, cx| {
        let name = PeerName::by_handshake(cx);
        assert_eq!(
            checked(cx, VerifiedBy::Library, theirs.0, name, Residuals::NONE).unwrap_err(),
            ErrorKind::PeerFailedVerification
        );
        let pin = not_asked(cx);
        assert_eq!(
            checked(
                cx,
                VerifiedBy::Library,
                pin,
                theirs.1.into(),
                Residuals::NONE
            )
            .unwrap_err(),
            ErrorKind::PeerFailedVerification
        );
        let LibraryAnswer::Matched(name) = theirs.2 else {
            panic!("1 is the answer for a match")
        };
        let pin = not_asked(cx);
        assert_eq!(
            checked(cx, VerifiedBy::Library, pin, name, Residuals::NONE).unwrap_err(),
            ErrorKind::PeerFailedVerification
        );
    });
    assert!(
        notes
            .0
            .iter()
            .any(|n| n
                == "fail: PeerFailedVerification: internal: a pin checked for another session"),
        "{notes:?}"
    );
    assert!(
        notes
            .0
            .iter()
            .any(|n| n
                == "fail: PeerFailedVerification: internal: a name matched for another session"),
        "{notes:?}"
    );
}

/// A check whose name was not checked fails closed if the name is to be
/// checked, whether the peer is or not, unless the backend's check
/// follows the chain and the chain is not verified; not otherwise. A
/// name curl-core matched, a library's match or a handshake's makes one.
#[test]
fn a_name_not_checked_fails_closed_where_it_is_asked() {
    for (verify_peer, verify_host) in [(true, true), (false, true), (true, false), (false, false)] {
        let id = identity(verify_peer, verify_host, None);
        with(&id, b"example.com", |cx| {
            let case = (verify_peer, verify_host);
            let pin = not_asked(cx);
            let name = PeerName::not_asked(cx);
            let r = checked(cx, VerifiedBy::Library, pin, name, Residuals::NONE);
            assert_eq!(r.is_ok(), !verify_host, "{case:?}");
            let follows = Residuals::NONE.host_check_follows_chain(cx);
            let pin = not_asked(cx);
            let name = PeerName::not_asked(cx);
            let r = checked(cx, VerifiedBy::Library, pin, name, follows);
            assert_eq!(r.is_ok(), !verify_host || !verify_peer, "{case:?}");
            assert!(
                hostcheck::check(cx, CertName::Dns(b"*.com")).is_none(),
                "a wildcard covers no whole domain"
            );
            let pin = not_asked(cx);
            let name = hostcheck::check(cx, CertName::Dns(b"EXAMPLE.com")).unwrap();
            let c = checked(cx, VerifiedBy::Library, pin, name.into(), Residuals::NONE).unwrap();
            assert_eq!(c.named(), NamedBy::Core);
            let LibraryAnswer::Matched(name) = LibraryAnswer::of(cx, true, true) else {
                panic!("the answer for a match")
            };
            let pin = not_asked(cx);
            let c = checked(cx, VerifiedBy::Library, pin, name, Residuals::NONE).unwrap();
            assert_eq!(c.named(), NamedBy::Library);
            let pin = not_asked(cx);
            let name = PeerName::by_handshake(cx);
            let c = checked(cx, VerifiedBy::Library, pin, name, Residuals::NONE).unwrap();
            // A handshake matched the name only where it was asked to.
            let by = if verify_host {
                NamedBy::Handshake
            } else {
                NamedBy::NotAsked
            };
            assert_eq!(c.named(), by, "{case:?}");
        });
    }
}

/// A library's answer is a match only where it is the library's one
/// answer for a match: a refusal, an error or a value no one foresaw is
/// a mismatch, which makes no name to check a session with.
#[test]
fn a_library_s_answer_matches_only_as_its_one_answer_for_a_match() {
    let id = identity(true, true, None);
    with(&id, b"example.com", |cx| {
        let matched = |answer: LibraryAnswer| match answer {
            LibraryAnswer::Matched(name) => {
                assert_eq!(name.by(), NamedBy::Library);
                true
            }
            LibraryAnswer::Mismatch => false,
        };
        // A library that answers 1 for a match, 0 for none and below 0
        // for an error.
        assert!(matched(LibraryAnswer::of(cx, 1, 1)));
        for answer in [0, -1, -2, 2, i32::MIN, i32::MAX] {
            assert!(!matched(LibraryAnswer::of(cx, answer, 1)), "{answer}");
        }
        assert!(matched(LibraryAnswer::of(cx, true, true)));
        assert!(!matched(LibraryAnswer::of(cx, false, true)));
    });
}

/// The name matched is the session's peer's: a DNS name or a common name
/// a host's, a wildcard never an address's; an IP address an address's,
/// byte for byte.
#[test]
fn the_name_matched_is_the_session_s_peer_s() {
    let id = identity(true, true, None);
    let matches = |host: &[u8], name: CertName<'_>| {
        with(&id, host, |cx| hostcheck::check(cx, name).is_some())
    };
    assert!(matches(b"www.example.com", CertName::Dns(b"*.example.com")));
    assert!(!matches(
        b"www.example.org",
        CertName::Dns(b"*.example.com")
    ));
    assert!(matches(
        b"example.com",
        CertName::CommonName(b"example.com")
    ));
    assert!(!matches(b"127.0.0.1", CertName::Dns(b"127.0.0.1")));
    assert!(matches(b"127.0.0.1", CertName::Ip(&[127, 0, 0, 1])));
    assert!(!matches(b"127.0.0.1", CertName::Ip(&[127, 0, 0, 2])));
    assert!(!matches(b"127.0.0.1", CertName::CommonName(b"*.0.0.1")));
    assert!(matches(b"127.0.0.1", CertName::CommonName(b"127.0.0.1")));
    let mut one = [0u8; 16];
    one[15] = 1;
    assert!(matches(b"[::1]", CertName::Ip(&one)));
    assert!(!matches(b"[::1]", CertName::Ip(&[0, 0, 0, 1])));
    assert!(!matches(b"example.com", CertName::Ip(&[127, 0, 0, 1])));
}

/// A name checked only with the chain is a residual where the name is
/// to be checked and the peer is not, and nowhere else.
#[test]
fn residuals_are_kept_where_they_weaken_the_check() {
    for (verify_peer, verify_host) in [(true, true), (false, true), (true, false), (false, false)] {
        let id = identity(verify_peer, verify_host, None);
        with(&id, b"example.com", |cx| {
            let r = Residuals::NONE.host_check_follows_chain(cx);
            assert_eq!(
                r.has(Residual::HostCheckFollowsChain),
                verify_host && !verify_peer
            );
        });
    }
}

/// A check is for the connection whose identity made it, not another
/// whose identity is equal.
#[test]
fn a_check_is_for_its_own_identity() {
    let id = identity(true, true, None);
    let origin = crate::conn::Peer::new(
        crate::proto::http::HTTPS,
        b"example.com".to_vec(),
        443,
        None,
    );
    let mine = SessionPeer::new(&id, &origin, None, &"test", crate::conn::Dial::Stream).unwrap();
    let equal = identity(true, true, None);
    let theirs =
        SessionPeer::new(&equal, &origin, None, &"test", crate::conn::Dial::Stream).unwrap();
    let c = with(&id, b"example.com", |cx| {
        let pin = not_asked(cx);
        let name = PeerName::by_handshake(cx);
        checked(cx, VerifiedBy::Library, pin, name, Residuals::NONE).unwrap()
    });
    assert!(c.is_for(&mine));
    assert!(!c.is_for(&theirs));
}

/// `test-util`, which makes [`Checked::testing`] public, is enabled by no
/// crate's own dependencies: only for tests.
#[test]
fn test_util_is_enabled_only_for_tests() {
    let crates = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut seen = 0;
    for entry in std::fs::read_dir(crates).unwrap() {
        let manifest = entry.unwrap().path().join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        seen += 1;
        let mut section = String::new();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                section = line.to_owned();
                continue;
            }
            if line.starts_with('#') || !line.contains("test-util") {
                continue;
            }
            let own_feature = section == "[features]" && line.starts_with("test-util");
            let dev = section.ends_with("dev-dependencies]");
            assert!(
                own_feature || dev,
                "{}: {section} {line}",
                manifest.display()
            );
        }
    }
    assert!(seen > 20, "the crates' manifests were read: {seen}");
}

/// Two checks are equal only where made for the same identity, the very
/// one and not a copy of it, and saying the same in every part; and one
/// shows what it says, not its identity.
#[test]
fn checks_are_equal_only_where_all_they_say_is() {
    let id = identity(true, true, None);
    let check = |id: &TryArc<TlsIdentity>, pinned, named| Checked {
        identity: id.clone(),
        verified: VerifiedBy::Library,
        pinned,
        named,
        status: false,
    };
    let base = check(&id, false, NamedBy::Library);
    assert_eq!(base, check(&id, false, NamedBy::Library));
    let copy = identity(true, true, None);
    assert_ne!(base, check(&copy, false, NamedBy::Library));
    assert_ne!(base, check(&id, true, NamedBy::Library));
    for other in [NamedBy::Core, NamedBy::Handshake, NamedBy::NotAsked] {
        assert_ne!(base, check(&id, false, other));
    }
    for verified in [VerifiedBy::SecTrust, VerifiedBy::Nobody] {
        let other = Checked {
            verified,
            ..base.clone()
        };
        assert_ne!(base, other);
    }
    let other = Checked {
        status: true,
        ..base.clone()
    };
    assert_ne!(base, other);
    assert_eq!(
        format!("{:?}", check(&id, true, NamedBy::Core)),
        "Checked { verified: Library, pinned: true, named: Core, status: false, .. }"
    );
}

/// A residual kept twice is kept.
#[test]
fn a_residual_kept_twice_is_kept() {
    let r = Residuals::NONE
        .with(Residual::HostCheckFollowsChain)
        .with(Residual::HostCheckFollowsChain);
    assert!(r.has(Residual::HostCheckFollowsChain));
    assert!(!Residuals::NONE.has(Residual::HostCheckFollowsChain));
}

/// A check nobody verified the peer for fails closed where it is to be
/// verified; where it is not, whoever says they did, nobody's word is
/// kept.
#[test]
fn a_peer_nobody_verified_fails_closed_where_it_is_asked() {
    for by in [
        VerifiedBy::Library,
        VerifiedBy::SecTrust,
        VerifiedBy::Nobody,
    ] {
        with(&identity(true, false, None), b"example.com", |cx| {
            let (pin, name) = (not_asked(cx), PeerName::not_asked(cx));
            let r = checked(cx, by, pin, name, Residuals::NONE);
            match by {
                VerifiedBy::Nobody => {
                    assert_eq!(r.unwrap_err(), ErrorKind::PeerFailedVerification);
                }
                _ => assert_eq!(r.unwrap().verified(), by),
            }
        });
        with(&identity(false, false, None), b"example.com", |cx| {
            let (pin, name) = (not_asked(cx), PeerName::not_asked(cx));
            let r = checked(cx, by, pin, name, Residuals::NONE);
            assert_eq!(r.unwrap().verified(), VerifiedBy::Nobody);
        });
    }
}

/// An identity that checks the peer, its name and its certificate's status
/// as told, keeping its sessions.
fn asking(verify_peer: bool, verify_host: bool, verify_status: bool) -> TryArc<TlsIdentity> {
    let mut options = TlsOptions::NONE;
    options.verify_status = verify_status;
    options.session_cache = true;
    let origin = TlsOrigin::First;
    let id = TlsIdentity::for_tests(verify_peer, verify_host, options, CaDefaults::NONE, origin);
    TryArc::try_new(id).unwrap()
}

/// The check of what `peer` and `status` say, of a handshake that matched
/// the name wherever it is asked to.
fn on(
    cx: &mut TlsCx<'_>,
    peer: PeerEvidence,
    status: StatusProof,
    residuals: Residuals,
) -> Result<Checked, ErrorKind> {
    let (pin, name) = (not_asked(cx), PeerName::by_handshake(cx));
    let by = VerifiedBy::Library;
    Checked::new(cx, by, peer, status, pin, name, residuals)
}

/// A peer that showed no certificate fails closed wherever it or its name
/// is to be verified, whatever the library says, but where the backend
/// checks the name only with a chain that is not verified.
#[test]
fn a_peer_that_showed_no_certificate_fails_closed_where_it_is_asked() {
    for (verify_peer, verify_host) in [(true, true), (false, true), (true, false), (false, false)] {
        with(
            &asking(verify_peer, verify_host, false),
            b"a.example",
            |cx| {
                let case = (verify_peer, verify_host);
                let mut run = |residuals| {
                    let peer = PeerEvidence::leaf::<[u8]>(cx, None);
                    let status = StatusProof::not_asked(cx);
                    on(cx, peer, status, residuals).is_ok()
                };
                assert_eq!(
                    run(Residuals::NONE),
                    !verify_peer && !verify_host,
                    "{case:?}"
                );
                let follows = Residuals::NONE.with(Residual::HostCheckFollowsChain);
                assert_eq!(run(follows), !verify_peer, "{case:?}");
            },
        );
    }
}

/// Where the status is to be checked, one that was not looked at fails
/// closed, whether the peer is verified or not; a library's answer is
/// proof only as its one value for good, and SecTrust's trust only if it
/// was told to require a positive answer and the peer stapled one.
#[test]
fn a_status_not_found_good_fails_closed_where_it_is_asked() {
    for verify_peer in [true, false] {
        with(
            &asking(verify_peer, verify_peer, true),
            b"a.example",
            |cx| {
                let mut run = |make: &dyn Fn(&TlsCx<'_>) -> Option<StatusProof>| {
                    let peer = PeerEvidence::leaf(cx, Some(b"a certificate"));
                    let status = make(cx).unwrap_or_else(|| StatusProof::not_asked(cx));
                    on(cx, peer, status, Residuals::NONE).is_ok()
                };
                assert!(!run(&|_| None));
                assert!(run(&|cx| StatusProof::of(cx, 0, 0)));
                for answer in [1, 2, -1] {
                    assert!(!run(&|cx| StatusProof::of(cx, answer, 0)), "{answer}");
                }
                assert!(run(&|cx| StatusProof::by_sectrust(cx, b"staple", true)));
                assert!(!run(&|cx| StatusProof::by_sectrust(cx, b"", true)));
                assert!(!run(&|cx| StatusProof::by_sectrust(cx, b"staple", false)));
            },
        );
    }
    // Nor has a peer a good status that showed no certificate to have one,
    // though it is not to be verified.
    with(&asking(false, false, true), b"a.example", |cx| {
        let peer = PeerEvidence::leaf::<[u8]>(cx, None);
        let status = StatusProof::not_asked(cx);
        on(cx, peer, status, Residuals::NONE).unwrap_err();
    });
}

/// What was seen of another session's peer, or found of its status, fails
/// the check closed.
#[test]
fn evidence_of_another_session_fails_closed() {
    let theirs = with(&asking(true, true, false), b"a.example", |cx| {
        let peer = PeerEvidence::leaf(cx, Some(b"a certificate"));
        (peer, StatusProof::not_asked(cx))
    });
    with(&asking(true, true, false), b"a.example", |cx| {
        let status = StatusProof::not_asked(cx);
        on(cx, theirs.0, status, Residuals::NONE).unwrap_err();
        let peer = PeerEvidence::leaf(cx, Some(b"a certificate"));
        on(cx, peer, theirs.1, Residuals::NONE).unwrap_err();
    });
}

/// A session resumed vouches for its peer by the check its ticket carries,
/// and one curl-core did not give out by nothing: a library's word that it
/// resumed is not enough.
#[test]
fn a_session_resumed_is_checked_as_its_ticket_was() {
    let resume = |cx: &mut TlsCx<'_>| {
        let (peer, status) = (PeerEvidence::resumed(cx), StatusProof::not_asked(cx));
        on(cx, peer, status, Residuals::NONE)
    };
    let id = asking(true, true, false);
    let mut kept = crate::tls::Kept::new();
    TlsCx::testing_kept(&id, b"a.example", &mut kept, |_, cx| {
        assert_eq!(resume(cx).unwrap_err(), ErrorKind::PeerFailedVerification);
        let peer = PeerEvidence::leaf(cx, Some(b"a certificate"));
        let status = StatusProof::not_asked(cx);
        on(cx, peer, status, Residuals::NONE).unwrap();
        let expiry = super::super::Expiry::NotSaid;
        let ticket =
            super::super::TlsTicket::new(b"t".to_vec(), super::super::TLS1_3, None, 0, expiry);
        cx.keep_session(ticket, super::super::PeerUntil::UNSEEN);
        assert!(cx.take_session().is_some());
        resume(cx).unwrap();
        // None was given out since.
        assert!(cx.take_session().is_none());
        resume(cx).unwrap_err();
    });
}
