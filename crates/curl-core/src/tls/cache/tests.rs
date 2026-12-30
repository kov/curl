#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use super::*;
use crate::options::{CaSetting, ColdGroup as _, SslOptions};
use crate::tls::CaDefaults;

const CA: &str = "/home/kov/Projects/curl/build/c/tests/certs/test-ca.cacert";

fn identity(change: impl FnOnce(&mut TlsIdentity)) -> TryArc<TlsIdentity> {
    let ca_defaults = CaDefaults {
        file: Some("/etc/ssl/certs/ca-certificates.crt"),
        path: None,
        system: crate::tls::SystemStore::Asked,
    };
    let first = crate::tls::TlsOrigin::First;
    let mut id = TlsIdentity::for_tests(true, true, TlsOptions::NONE, ca_defaults, first);
    id.options.ca_file = CaSetting::Given(CA.as_bytes().to_vec());
    change(&mut id);
    TryArc::try_new(id).unwrap()
}

fn origin(host: &str, port: u16) -> Peer {
    Peer::new(
        crate::proto::http::HTTPS,
        host.as_bytes().to_vec(),
        port,
        None,
    )
}

fn peer(change: impl FnOnce(&mut TlsIdentity)) -> SessionPeer {
    let o = origin("localhost", 18443);
    SessionPeer::new(&identity(change), &o, None, &"OpenSSL/3.5.9", Dial::Stream).unwrap()
}

fn key(p: &SessionPeer) -> &str {
    std::str::from_utf8(p.key()).unwrap()
}

/// A path as a key holds it, after its name and length: as given, or on
/// Windows made absolute as `_fullpath` makes it, a drive and
/// backslashes given it.
fn keyed(name: &str, path: &str) -> String {
    #[cfg(windows)]
    let path = std::path::absolute(path).unwrap().display().to_string();
    format!("{name}-{}:{path}", path.len())
}

/// The key of a verified peer with a CA file, as C's build traces it
/// against stunnel (`[SSLS] find peer slot for ...`, the step 43
/// captures).
#[test]
fn a_key_is_c_s_for_the_same_settings() {
    let ca = keyed("CA", CA);
    assert_eq!(
        key(&peer(|_| {})),
        format!("https:localhost:18443:KEY-V3:TLSVER-6-0:{ca}:IMPL-13:OpenSSL/3.5.9:G")
    );
    // Unverified: no CA, and the verify bits said.
    let p = peer(|i| {
        i.verify_peer = false;
        i.verify_host = false;
    });
    assert_eq!(
        key(&p),
        "https:localhost:18443:KEY-V3:NO-VRFY-PEER:NO-VRFY-HOST:TLSVER-6-0:IMPL-13:OpenSSL/3.5.9:G"
    );
    // Unverified through a connect-to's peer: it is named.
    let id = identity(|i| i.verify_host = false);
    let o = origin("localhost", 18443);
    let via = origin("127.0.0.1", 9);
    let p = SessionPeer::new(&id, &o, Some(&via), &"OpenSSL/3.5.9", Dial::Stream).unwrap();
    assert_eq!(
        key(&p),
        format!(
            "https:localhost:18443:KEY-V3:NO-VRFY-HOST:CHOST-9:127.0.0.1:CPORT-9:\
             TLSVER-6-0:{ca}:IMPL-13:OpenSSL/3.5.9:G"
        )
    );
    // Verified, the connect-to's peer is not.
    let p = SessionPeer::new(
        &identity(|_| {}),
        &o,
        Some(&via),
        &"OpenSSL/3.5.9",
        Dial::Stream,
    )
    .unwrap();
    assert_eq!(key(&p), key(&peer(|_| {})));
}

/// A session over QUIC is kept apart from one over TCP to the same
/// peer: its key names the transport after the port
/// (`ssl_peer_key_add_transport`).
#[test]
fn a_quic_session_s_key_names_its_transport() {
    let o = origin("localhost", 18443);
    let p = SessionPeer::new(&identity(|_| {}), &o, None, &"OpenSSL/3.5.9", Dial::Quic).unwrap();
    let ca = keyed("CA", CA);
    assert_eq!(
        key(&p),
        format!("https:localhost:18443:KEY-V3:QUIC:TLSVER-6-0:{ca}:IMPL-13:OpenSSL/3.5.9:G")
    );
}

/// A host the URL names in Unicode keys its sessions by its ASCII form,
/// as the same host named in ASCII does: the host as shown, which the
/// peer keeps beside them, is in neither the key nor the name checked.
#[test]
fn a_host_named_in_unicode_keys_its_sessions_as_its_ascii_form() {
    let id = identity(|_| {});
    let unicode = origin("åäö.test", 443)
        .idn(Some(&crate::idn::FakeIdn))
        .unwrap();
    let ascii = origin("xn--4cab6c.test", 443);
    let u = SessionPeer::new(&id, &unicode, None, &"OpenSSL/3.5.9", Dial::Stream).unwrap();
    let a = SessionPeer::new(&id, &ascii, None, &"OpenSSL/3.5.9", Dial::Stream).unwrap();
    assert_eq!(key(&u), key(&a));
    assert_eq!(u.name(), a.name());
    assert_eq!(u.name().0, b"xn--4cab6c.test");
    assert_eq!(u.shown(), "åäö.test".as_bytes());
    assert_eq!(a.shown(), b"xn--4cab6c.test");
}

/// Every setting C's key holds is in it, each text after its length, a
/// blob by its SHA-256, the formats in upper case.
#[test]
fn a_key_holds_every_setting_a_session_must_share() {
    let p = peer(|i| {
        let o = &mut i.options;
        o.verify_status = true;
        o.min_version = crate::options::TlsMinVersion::Tls1_3;
        o.max_version = crate::options::TlsMaxVersion::Tls1_3;
        o.ssl_options = SslOptions::ALLOW_BEAST | SslOptions::NO_REVOKE;
        o.ciphers = Some(b"AES".to_vec());
        o.tls13_ciphers = Some(b"TLS_AES_128_GCM_SHA256".to_vec());
        o.curves = Some(b"X25519".to_vec());
        o.signature_algorithms = Some(b"ed25519".to_vec());
        o.ca_path = CaSetting::Given(b"/ca/dir".to_vec());
        o.crl_file = Some(b"/crl.pem".to_vec());
        o.issuer_cert = Some(b"/issuer.pem".to_vec());
        o.ca_blob = CaSetting::Given(b"abc".to_vec());
        o.cert_blob = Some(b"abc".to_vec());
        o.pinned_key = Some(b"sha256//x".to_vec());
        o.cert = Some(b"/client.pem".to_vec());
        o.key = Some(b"/client.key".to_vec());
        o.cert_type = Some(b"pem".to_vec());
        o.key_type = Some(b"der".to_vec());
        o.engine = Some(b"tpm".to_vec());
    });
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let (ca, ca_path, crl) = (
        keyed("CA", CA),
        keyed("CApath", "/ca/dir"),
        keyed("CRL", "/crl.pem"),
    );
    let issuer = keyed("Issuer", "/issuer.pem");
    let (cert, cert_key) = (keyed("CCERT", "/client.pem"), keyed("KEY", "/client.key"));
    assert_eq!(
        key(&p),
        format!(
            "https:localhost:18443:KEY-V3:VRFY-STATUS:TLSVER-7-7:TLSOPT-3:CIPHER-3:AES:\
             CIPHER13-22:TLS_AES_128_GCM_SHA256:CURVES-6:X25519:SIGALGS-7:ed25519:\
             {ca}:{ca_path}:{crl}:{issuer}:\
             CAInfoBlob-{abc}:CertBlob-{abc}:Pinned-9:sha256//x:{cert}:\
             {cert_key}:CT-3:PEM:KT-3:DER:ENGINE-3:tpm:IMPL-13:OpenSSL/3.5.9:G"
        )
    );
}

/// The system's store, asked for or the build's default with no CA of
/// the transfer's own, is in a verified peer's key; asked for, it is in
/// `TLSOPT` too (`ssl_peer_key_build`'s `NATIVE-CA`).
#[test]
fn the_system_s_store_is_keyed_where_it_is_trusted() {
    let ca = keyed("CA", CA);
    let asked = peer(|i| i.options.ssl_options = SslOptions::NATIVE_CA);
    assert_eq!(
        key(&asked),
        format!(
            "https:localhost:18443:KEY-V3:TLSVER-6-0:TLSOPT-10:{ca}:NATIVE-CA:IMPL-13:OpenSSL/3.5.9:G"
        )
    );
    // The build's default: no CA of its own, nor any option, only the
    // store in the key.
    let default = peer(|i| {
        i.ca_defaults.system = crate::tls::SystemStore::Default;
        i.ca_defaults.file = None;
        i.options.ca_file = CaSetting::Default;
    });
    assert_eq!(
        key(&default),
        "https:localhost:18443:KEY-V3:TLSVER-6-0:NATIVE-CA:IMPL-13:OpenSSL/3.5.9:G"
    );
    // A CA of its own turns the default off.
    let own = peer(|i| i.ca_defaults.system = crate::tls::SystemStore::Default);
    assert!(!key(&own).contains("NATIVE-CA"), "{}", key(&own));
    // An unverified peer keys no trust at all.
    let unverified = peer(|i| {
        i.verify_peer = false;
        i.options.ssl_options = SslOptions::NATIVE_CA;
    });
    assert!(
        !key(&unverified).contains("NATIVE-CA"),
        "{}",
        key(&unverified)
    );
}

/// The certificate the system picks is keyed for the first origin, to
/// which it goes, and not for another, though both carry the option in
/// `TLSOPT` (`ssl_peer_key_build`'s `AUTOC`).
#[test]
fn the_certificate_the_system_picks_is_keyed_for_the_first_origin_alone() {
    let ca = keyed("CA", CA);
    let first = peer(|i| i.options.ssl_options = SslOptions::AUTO_CLIENT_CERT);
    assert_eq!(
        key(&first),
        format!(
            "https:localhost:18443:KEY-V3:TLSVER-6-0:TLSOPT-20:{ca}:AUTOC:IMPL-13:OpenSSL/3.5.9:G"
        )
    );
    let other = peer(|i| {
        i.options.ssl_options = SslOptions::AUTO_CLIENT_CERT;
        i.origin = crate::tls::TlsOrigin::Other;
    });
    assert_eq!(
        key(&other),
        format!("https:localhost:18443:KEY-V3:TLSVER-6-0:TLSOPT-20:{ca}:IMPL-13:OpenSSL/3.5.9:G")
    );
}

/// A relative path is made absolute; one that cannot be is kept as it is
/// and makes the key this directory's alone (`:L`).
#[test]
#[cfg_attr(miri, ignore = "Miri has no realpath")]
fn a_relative_path_is_made_absolute_or_the_key_local() {
    let p = peer(|i| i.options.ca_file = CaSetting::Given(b"no/such/ca.pem".to_vec()));
    // Windows makes a path absolute whether or not it is there.
    #[cfg(unix)]
    {
        assert!(key(&p).contains(":CA-14:no/such/ca.pem:"), "{}", key(&p));
        assert!(key(&p).ends_with(":L"), "{}", key(&p));
    }
    #[cfg(windows)]
    {
        let ca = keyed("CA", "no/such/ca.pem");
        assert!(key(&p).contains(&format!(":{ca}:")), "{}", key(&p));
        assert!(key(&p).ends_with(":G"), "{}", key(&p));
    }
    let p = peer(|i| i.options.ca_file = CaSetting::Given(b"Cargo.toml".to_vec()));
    #[cfg(unix)]
    let abs = std::fs::canonicalize("Cargo.toml").unwrap();
    // `canonicalize` names it in Windows' extended form, `_fullpath` not.
    #[cfg(windows)]
    let abs = std::path::absolute("Cargo.toml").unwrap();
    let abs = abs.to_str().unwrap();
    assert!(
        key(&p).contains(&format!(":CA-{}:{abs}:", abs.len())),
        "{}",
        key(&p)
    );
    assert!(key(&p).ends_with(":G"), "{}", key(&p));
}

/// The default CA, which a verified transfer keeps, is the file in its
/// key; a CA set to nothing is no file.
#[test]
fn the_default_ca_is_keyed_as_the_file_it_resolves_to() {
    let p = peer(|i| i.options.ca_file = CaSetting::Default);
    let ca = keyed("CA", "/etc/ssl/certs/ca-certificates.crt");
    assert!(key(&p).contains(&format!(":{ca}:")), "{}", key(&p));
    let p = peer(|i| i.options.ca_file = CaSetting::Unset);
    assert!(!key(&p).contains(":CA-"), "{}", key(&p));
}

/// Two transfers whose settings differ keep their sessions apart: a key
/// holds what tells their settings apart, so neither takes the other's.
#[test]
fn a_session_serves_only_the_settings_it_was_made_with() {
    let mut cache = SessionCache::new(25);
    let mut lines = Vec::new();
    let mut trace = |l: fmt::Arguments<'_>| lines.push(l.to_string());
    let one = peer(|_| {});
    let other = peer(|i| i.options.ciphers = Some(b"AES".to_vec()));
    cache
        .put(&one, ticket(TLS1_3, 0), 1000, &mut trace)
        .unwrap();
    assert!(cache.take(&other, 1000, &mut trace).is_none());
    assert!(cache.take(&one, 1000, &mut trace).is_some());
}

/// A session is its scheme's: one kept for `https` is not found for
/// another protocol's connection to the same host and port.
#[test]
fn a_session_s_key_tells_schemes_apart() {
    let id = identity(|_| {});
    let key = |scheme: &'static [u8]| {
        let scheme = crate::conn::Scheme::named(scheme).unwrap();
        let o = Peer::new(scheme, b"example.com".to_vec(), 443, None);
        let p = SessionPeer::new(&id, &o, None, &"test", Dial::Stream).unwrap();
        p.key().to_vec()
    };
    assert_eq!(key(b"https"), key(b"https"));
    assert_ne!(key(b"https"), key(b"smtps"));
}

/// unit3304: the key of a client with a certificate and key, made twice
/// the same, carries `KEY-V3` after the port (an exported session is
/// found by it), and is told apart by a key, a key type or a certificate
/// type, but not by the key's password (compared when a session is
/// found, `a_session_serves_only_its_client`) nor by the case of a type.
/// A delimiter inside a CA file or a cipher list makes no field of its
/// own. The settings are C's, short words written out.
#[test]
fn unit3304_client_settings_in_the_key() {
    let base = |o: &mut TlsOptions| {
        o.ca_file = CaSetting::Unset;
        o.ca_path = CaSetting::Unset;
        o.cert = Some(b"client.pem".to_vec());
        o.key = Some(b"client.key".to_vec());
        o.key_password = Some(b"secret".to_vec());
        o.cert_type = Some(b"PEM".to_vec());
        o.key_type = Some(b"PEM".to_vec());
    };
    let make = |change: &dyn Fn(&mut TlsOptions)| {
        let mut id = TlsIdentity::for_tests(
            true,
            true,
            TlsOptions::NONE,
            CaDefaults::NONE,
            crate::tls::TlsOrigin::First,
        );
        base(&mut id.options);
        change(&mut id.options);
        let id = TryArc::try_new(id).unwrap();
        let o = origin("example.com", 443);
        let p = SessionPeer::new(&id, &o, None, &"test", Dial::Stream).unwrap();
        String::from_utf8(p.key().to_vec()).unwrap()
    };
    let same = make(&|_| {});
    assert_eq!(same, make(&|_| {}));
    assert!(same.starts_with("https:example.com:443:KEY-V3:"), "{same}");
    let one = make(&|o| o.ca_file = CaSetting::Given(b"/root:CApath-/certs".to_vec()));
    let two = make(&|o| {
        o.ca_file = CaSetting::Given(b"/root".to_vec());
        o.ca_path = CaSetting::Given(b"/certs".to_vec());
    });
    assert_ne!(one, two);
    let one = make(&|o| o.ciphers = Some(b"DEFAULT:CIPHER13-TLS_AES_128_GCM_SHA256".to_vec()));
    let two = make(&|o| {
        o.ciphers = Some(b"DEFAULT".to_vec());
        o.tls13_ciphers = Some(b"TLS_AES_128_GCM_SHA256".to_vec());
    });
    assert_ne!(one, two);
    assert_eq!(same, make(&|o| o.key_password = None));
    assert_ne!(same, make(&|o| o.key = Some(b"other.key".to_vec())));
    assert_ne!(same, make(&|o| o.key_type = Some(b"DER".to_vec())));
    assert_ne!(same, make(&|o| o.cert_type = Some(b"P12".to_vec())));
    assert_eq!(same, make(&|o| o.cert_type = Some(b"pem".to_vec())));
    assert_eq!(same, make(&|o| o.key_type = Some(b"pem".to_vec())));
}

fn ticket(version: u16, valid_until: i64) -> TlsTicket {
    TlsTicket::new(
        b"der".to_vec(),
        version,
        None,
        0,
        Expiry::from_unix(valid_until),
    )
}

/// What the cache does is traced as C traces it.
#[test]
fn the_cache_traces_as_c_does() {
    let mut cache = SessionCache::new(25);
    let mut lines = Vec::new();
    let mut trace = |l: fmt::Arguments<'_>| lines.push(l.to_string());
    let p = peer(|_| {});
    let k = key(&p).to_owned();
    assert!(cache.take(&p, 1000, &mut trace).is_none());
    cache
        .put(&p, ticket(TLS1_3, 1000 + 7200), 1000, &mut trace)
        .unwrap();
    cache
        .put(&p, ticket(TLS1_3, 1000 + 7200), 1000, &mut trace)
        .unwrap();
    assert!(cache.take(&p, 1000, &mut trace).is_some());
    assert_eq!(
        lines,
        [
            format!("find peer slot for {k} among 25 slots"),
            format!("peer not found for {k}"),
            format!("no cached session for {k}"),
            format!("find peer slot for {k} among 25 slots"),
            format!("peer not found for {k}"),
            format!(
                "added session for {k} [proto=0x304, valid_secs=7200, alpn=(nil), \
                 earlydata=0, quic_tp=no], peer has 1 sessions now"
            ),
            format!("find peer slot for {k} among 25 slots"),
            format!(
                "added session for {k} [proto=0x304, valid_secs=7200, alpn=(nil), \
                 earlydata=0, quic_tp=no], peer has 2 sessions now"
            ),
            format!("find peer slot for {k} among 25 slots"),
            format!(
                "took session for {k} [proto=0x304, alpn=(nil), earlydata=0, quic_tp=no], \
                 1 sessions remain"
            ),
        ]
    );
}

/// A QUIC session's lines say it keeps its transport parameters.
#[test]
fn a_quic_session_is_traced_with_its_transport_parameters() {
    let mut cache = SessionCache::new(25);
    let mut lines = Vec::new();
    let mut trace = |l: fmt::Arguments<'_>| lines.push(l.to_string());
    let p = peer(|_| {});
    let quic = ticket(TLS1_3, 1000 + 7200).with_quic_params(b"tp".to_vec());
    cache.put(&p, quic, 1000, &mut trace).unwrap();
    assert!(cache.take(&p, 1000, &mut trace).is_some());
    let said: Vec<_> = lines.iter().filter(|l| l.contains("quic_tp=")).collect();
    assert_eq!(said.len(), 2, "{lines:?}");
    assert!(said.iter().all(|l| l.contains("quic_tp=yes]")), "{said:?}");
}

/// A peer keeps two TLS 1.3 tickets, the oldest dropped for a third and
/// taken first; one out of date is dropped as it is found.
#[test]
fn a_peer_keeps_its_two_newest_tickets_while_they_are_good() {
    let mut cache = SessionCache::new(25);
    let mut trace = |_: fmt::Arguments<'_>| {};
    let p = peer(|_| {});
    for until in [2000, 3000, 4000] {
        let mut t = ticket(TLS1_3, until);
        t.earlydata_max = usize::try_from(until).unwrap();
        cache.put(&p, t, 1000, &mut trace).unwrap();
    }
    let first = cache.take(&p, 1000, &mut trace).unwrap();
    assert_eq!(first.earlydata_max, 3000, "the oldest of the two kept");
    cache
        .put(&p, ticket(TLS1_3, 5000), 1000, &mut trace)
        .unwrap();
    // At 4500 the one good until 4000 is out of date.
    let next = cache.take(&p, 4500, &mut trace).unwrap();
    assert_eq!(next.valid_until(), 5000);
    assert!(cache.take(&p, 4500, &mut trace).is_none());
}

/// A session without its library's form is not kept, as C's
/// `Curl_ssl_session_create` refuses it: an export finds nothing to pack.
#[test]
fn a_session_without_a_ticket_is_not_kept() {
    let mut cache = SessionCache::new(5);
    let p = peer(|_| {});
    let none = TlsTicket::new(Vec::new(), TLS1_3, None, 0, Expiry::NotSaid);
    assert_eq!(none.ticket(), None);
    cache.put(&p, none, NOW, &mut say_nothing()).unwrap();
    assert!(cache.take(&p, NOW, &mut say_nothing()).is_none());
    let out = exported(&mut cache);
    assert!(out.tickets.is_empty() && out.failed.is_none());
}

/// A session before TLS 1.3 replaces every other, and a TLS 1.3 ticket
/// every one before it.
#[test]
fn versions_do_not_mix() {
    let mut cache = SessionCache::new(25);
    let mut trace = |_: fmt::Arguments<'_>| {};
    let p = peer(|_| {});
    cache.put(&p, ticket(TLS1_3, 0), 1000, &mut trace).unwrap();
    cache.put(&p, ticket(TLS1_3, 0), 1000, &mut trace).unwrap();
    cache.put(&p, ticket(0x303, 0), 1000, &mut trace).unwrap();
    assert_eq!(cache.take(&p, 1000, &mut trace).unwrap().version, 0x303);
    assert!(cache.take(&p, 1000, &mut trace).is_none(), "one left");
    cache.put(&p, ticket(0x303, 0), 1000, &mut trace).unwrap();
    cache.put(&p, ticket(TLS1_3, 0), 1000, &mut trace).unwrap();
    assert_eq!(cache.take(&p, 1000, &mut trace).unwrap().version, TLS1_3);
    assert!(
        cache.take(&p, 1000, &mut trace).is_none(),
        "the 1.2 one gone"
    );
}

/// A session with no lifetime lives a day; none lives more than a week
/// for TLS 1.3, a day before it; one out of date already is not kept.
#[test]
fn lifetimes_are_cut_to_the_most_a_version_is_kept() {
    let mut cache = SessionCache::new(25);
    let mut lines = Vec::new();
    let mut trace = |l: fmt::Arguments<'_>| lines.push(l.to_string());
    let p = peer(|_| {});
    let now = 1_000_000;
    cache.put(&p, ticket(TLS1_3, 0), now, &mut trace).unwrap();
    cache
        .put(&p, ticket(TLS1_3, now + 30 * 86400), now, &mut trace)
        .unwrap();
    cache
        .put(&p, ticket(0x303, now + 30 * 86400), now, &mut trace)
        .unwrap();
    cache
        .put(&p, ticket(TLS1_3, now - 1), now, &mut trace)
        .unwrap();
    let valid: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.split("valid_secs=").nth(1))
        .map(|v| v.split(',').next().unwrap())
        .collect();
    assert_eq!(valid, ["86400", "604800", "86400"]);
    assert_eq!(lines.last().unwrap(), "add, session already expired");
}

/// A session is kept no longer than the certificates that verified its
/// peer are good, whatever its own lifetime, and one past them not at
/// all: their word goes on with it, to a copy and to those it gives
/// (curl/curl#24465, DIVERGENCE.md). One imported comes with no word of
/// them, and is good for what follows from it as long as it was itself,
/// though a certificate good for longer is seen: the one that ends first
/// may be another of the chain's.
#[test]
fn a_session_does_not_outlive_its_peer_s_certificate() {
    let mut cache = SessionCache::new(25);
    let p = peer(|_| {});
    let until = |t| PeerUntil(Until::At(t));
    let given = ticket(TLS1_3, NOW + 500).with_peer_until(until(NOW + 60));
    let mut put = |t: TlsTicket, now| {
        cache.put(&p, t, now, &mut say_nothing()).unwrap();
        cache.take(&p, now + 61, &mut say_nothing()).is_some()
    };
    assert!(!put(given.try_clone().unwrap(), NOW), "past it");
    assert!(put(given.try_clone().unwrap(), NOW - 1), "until it");
    assert!(put(ticket(TLS1_3, NOW + 500), NOW), "no word of one");
    assert!(!put(given, NOW + 61), "kept past it");
    let from_0 = ticket(TLS1_3, NOW + 500).with_peer_until(PeerUntil::UNSEEN.and_cert(b""));
    assert!(!put(from_0, NOW), "a certificate that does not read");

    let mut cache = SessionCache::new(25);
    import_by_key(&mut cache, p.key(), imported(TLS1_3, NOW + 60));
    let from = cache.take(&p, NOW, &mut say_nothing()).unwrap();
    assert!(!from.peer_until().past(NOW + 60) && from.peer_until().past(NOW + 61));

    let seen = PeerUntil::UNSEEN.and_not_after(0x17, b"491231235959Z");
    let sooner = seen.and_not_after(0x17, b"400101000000Z");
    assert_eq!(sooner, until(2_208_988_800));
    assert_eq!(sooner.and_not_after(0x17, b"491231235959Z"), sooner);
    assert_eq!(
        from.peer_until().and_not_after(0x17, b"491231235959Z"),
        from.peer_until()
    );
    assert_eq!(PeerUntil::UNSEEN.or(sooner), sooner, "resumed");
    assert_eq!(seen.or(sooner), seen, "in full");
}

/// With every slot holding sessions, a new peer takes the slot of the
/// one used least recently; an empty slot goes first.
#[test]
fn a_new_peer_takes_the_least_recently_used_slot() {
    let mut cache = SessionCache::new(3);
    let mut trace = |_: fmt::Arguments<'_>| {};
    let at = |port| {
        let o = origin("localhost", port);
        SessionPeer::new(&identity(|_| {}), &o, None, &"OpenSSL/3.5.9", Dial::Stream).unwrap()
    };
    let (a, b, c, d) = (at(1), at(2), at(3), at(4));
    for p in [&a, &b, &c] {
        cache.put(p, ticket(0x303, 0), 1000, &mut trace).unwrap();
    }
    // Taken from and given back: `a` and `c` are used, `b` is not.
    for p in [&a, &c] {
        let t = cache.take(p, 1000, &mut trace).unwrap();
        cache.put(p, t, 1000, &mut trace).unwrap();
    }
    cache.put(&d, ticket(0x303, 0), 1000, &mut trace).unwrap();
    assert!(cache.take(&b, 1000, &mut trace).is_none(), "b's slot went");
    for p in [&a, &c, &d] {
        assert!(cache.take(p, 1000, &mut trace).is_some());
    }
    // All empty now: the first empty slot is reused, no fourth made.
    cache.put(&b, ticket(0x303, 0), 1000, &mut trace).unwrap();
    assert_eq!(cache.peers.len(), 3);
}

/// A library's object is found again for its peer, of its own type
/// alone, replaced by the next kept; a peer holding one is not an idle
/// slot for another peer, only the oldest, as C's `sobj` is kept.
#[test]
fn a_peer_keeps_the_library_s_object() {
    let mut cache = SessionCache::new(1);
    let mut said = Vec::new();
    let at = |port| {
        let o = origin("localhost", port);
        SessionPeer::new(&identity(|_| {}), &o, None, &"Schannel", Dial::Stream).unwrap()
    };
    let (a, b) = (at(1), at(2));
    let mut trace = |line: fmt::Arguments<'_>| said.push(line.to_string());
    assert_eq!(cache.object::<u32>(&a, &mut trace), None);
    cache.put_object(&a, Box::new(7u32), &mut trace).unwrap();
    assert_eq!(cache.object::<u32>(&a, &mut trace), Some(7));
    assert_eq!(cache.object::<u64>(&a, &mut trace), None, "another type");
    cache.put_object(&a, Box::new(8u32), &mut trace).unwrap();
    assert_eq!(cache.object::<u32>(&a, &mut trace), Some(8));
    // A second slot is made for `b` before `a`'s, holding its object,
    // is taken.
    let mut two = SessionCache::new(2);
    two.put_object(&a, Box::new(7u32), &mut trace).unwrap();
    two.put(&b, ticket(0x303, 0), 1000, &mut trace).unwrap();
    assert_eq!(two.object::<u32>(&a, &mut trace), Some(7));
    assert_eq!(two.peers.len(), 2);
    // With the one slot, `b` takes it as the oldest, and the object goes
    // with it.
    cache.put(&b, ticket(0x303, 0), 1000, &mut trace).unwrap();
    assert_eq!(cache.object::<u32>(&a, &mut trace), None);
    assert!(
        said.iter()
            .any(|l| l.starts_with("Found cached session for '"))
    );
    assert!(
        said.iter()
            .any(|l| l.starts_with("No cached session for '"))
    );
}

/// A peer's sessions serve only the client certificate and key password
/// it was added with; one added with a certificate blob serves none, as
/// C names it by its address; a cache of no slot keeps nothing.
#[test]
fn a_session_serves_only_its_client() {
    let mut trace = |_: fmt::Arguments<'_>| {};
    let mut cache = SessionCache::new(25);
    let with = |cert: Option<&str>, password: Option<&str>| {
        let o = origin("localhost", 1);
        let id = identity(|i| {
            i.options.cert = cert.map(|c| c.as_bytes().to_vec());
            i.options.key_password = password.map(|p| p.as_bytes().to_vec());
        });
        let mut p = SessionPeer::new(&id, &o, None, &"X", Dial::Stream).unwrap();
        // The same key for all, so the client alone tells them apart.
        let name = p.key.split_off(p.key_len);
        p.key = b"same".to_vec();
        p.key_len = p.key.len();
        p.key.extend_from_slice(&name);
        p
    };
    let plain = with(None, None);
    let cert = with(Some("/c.pem"), Some("pw"));
    cache
        .put(&cert, ticket(0x303, 0), 1000, &mut trace)
        .unwrap();
    assert!(cache.take(&plain, 1000, &mut trace).is_none());
    assert!(
        cache
            .take(&with(Some("/c.pem"), Some("other")), 1000, &mut trace)
            .is_none()
    );
    assert!(
        cache
            .take(&with(Some("/c.pem"), Some("pw")), 1000, &mut trace)
            .is_some()
    );
    let o = origin("localhost", 1);
    let blob = identity(|i| i.options.cert_blob = Some(b"blob".to_vec()));
    let blob = SessionPeer::new(&blob, &o, None, &"X", Dial::Stream).unwrap();
    cache
        .put(&blob, ticket(0x303, 0), 1000, &mut trace)
        .unwrap();
    assert!(cache.take(&blob, 1000, &mut trace).is_none());
    let mut none = SessionCache::new(0);
    none.put(&plain, ticket(0x303, 0), 1000, &mut trace)
        .unwrap();
    assert!(none.peers.is_empty());
}

/// A peer's sessions are forgotten all at once, as a failed check does.
#[test]
fn every_session_of_a_peer_is_forgotten_at_once() {
    let mut cache = SessionCache::new(25);
    let mut trace = |_: fmt::Arguments<'_>| {};
    let p = peer(|_| {});
    cache.put(&p, ticket(TLS1_3, 0), 1000, &mut trace).unwrap();
    cache.put(&p, ticket(TLS1_3, 0), 1000, &mut trace).unwrap();
    cache.remove_all(&p, &mut trace);
    assert!(cache.take(&p, 1000, &mut trace).is_none());
}

/// C's key for the session in `c_session.txt`, which C's build exported.
const C_KEY: &[u8] = b"https:localhost:28443:KEY-V3:TLSVER-6-0:CA-55:\
/home/kov/Projects/curl/build/c/tests/certs/test-ca.crt:IMPL-13:OpenSSL/3.5.9:G";

/// A line of the file C's `--ssl-sessions` wrote: the salted HMAC of
/// `C_KEY`, and the session.
pub(crate) fn c_made_session() -> (Vec<u8>, Vec<u8>) {
    let line = include_str!("c_session.txt").trim_end();
    let (hmac, session) = line.split_once(':').unwrap();
    let decode = |t: &str| crate::base64::decode(t.as_bytes()).unwrap().unwrap();
    (decode(hmac), decode(session))
}

/// A session of `valid_until`, of `version`, for the import tests.
fn imported(version: u16, valid_until: i64) -> TlsTicket {
    TlsTicket::new(
        b"ticket".to_vec(),
        version,
        None,
        0,
        Expiry::from_unix(valid_until),
    )
}

/// `s`, which has a ticket, as a cache keeps it.
fn kept(s: TlsTicket) -> Kept {
    Kept::of(s).ok().unwrap()
}

fn say_nothing() -> impl FnMut(fmt::Arguments<'_>) {
    |_| {}
}

/// A peer of `key` with default settings, as the cache looks one up.
fn import_by_key(cache: &mut SessionCache, key: &[u8], s: TlsTicket) {
    cache
        .import(SessionFor::Key(key), kept(s), NOW, &mut say_nothing())
        .unwrap();
}

const NOW: i64 = 1000;

fn no_salt(_: &mut [u8]) -> Result<(), ErrorKind> {
    panic!("no salt wanted");
}

fn exported(cache: &mut SessionCache) -> Exported {
    cache.export(NOW, &mut |b: &mut [u8]| {
        b.fill(7);
        Ok(())
    })
}

/// C's salted HMAC of C's key is what this build's HMAC makes: a connection
/// with C's key finds what C exported, and takes it.
#[test]
fn a_connection_finds_what_c_exported_by_its_key() {
    let (hmac, blob) = c_made_session();
    let mut cache = SessionCache::new(5);
    let s = spack::unpack(&blob).unwrap();
    let mut lines = Vec::new();
    let mut trace = |l: fmt::Arguments<'_>| lines.push(l.to_string());
    cache
        .import(SessionFor::SaltedHmac(&hmac), s, NOW, &mut trace)
        .unwrap();
    assert_eq!(
        lines,
        ["successfully imported ticket for peer without key, now with 1 tickets"]
    );
    lines.clear();
    let mut trace = |l: fmt::Arguments<'_>| lines.push(l.to_string());
    let found = cache.find(C_KEY, Auth::NONE, &mut trace).unwrap();
    assert_eq!(found, Some(0));
    let key = std::str::from_utf8(C_KEY).unwrap();
    assert_eq!(
        lines,
        [
            format!("find peer slot for {key} among 5 slots"),
            format!("peer entry 0 key recovered: {key}"),
        ]
    );
    assert_eq!(cache.peers[0].key.as_deref(), Some(C_KEY));
}

/// A key of anything else, or a connection with a client certificate,
/// finds nothing of an imported peer, which stays without a key.
#[test]
fn another_key_finds_nothing_of_an_imported_peer() {
    let (hmac, blob) = c_made_session();
    let mut cache = SessionCache::new(5);
    let s = spack::unpack(&blob).unwrap();
    cache
        .import(SessionFor::SaltedHmac(&hmac), s, NOW, &mut say_nothing())
        .unwrap();
    let other = cache.find(b"https:other:443:G", Auth::NONE, &mut say_nothing());
    assert_eq!(other.unwrap(), None);
    let with_cert = Auth {
        cert: Some(b"client.pem"),
        ..Auth::NONE
    };
    assert_eq!(
        cache.find(C_KEY, with_cert, &mut say_nothing()).unwrap(),
        None
    );
    assert!(cache.peers[0].key.is_none());
}

/// A session imported without a word of when it ends, which C resumes for
/// ever, is trusted for as long as one whose peer gave no lifetime: past
/// that it is neither resumed nor exported.
#[test]
fn an_imported_session_without_an_end_is_not_resumed_for_ever() {
    let key = b"https:one.example:443:G";
    let taken = |after: i64| {
        let mut cache = SessionCache::new(5);
        import_by_key(&mut cache, key, imported(TLS1_3, 0));
        let slot = &mut cache.peers[0];
        slot.remove_expired(NOW + after);
        slot.sessions.len()
    };
    assert_eq!(taken(DEFAULT_LIFETIME), 1);
    assert_eq!(taken(DEFAULT_LIFETIME + 1), 0);
}

/// A peer known only by its salted HMAC holds its slot: the next peer goes
/// beside it, not over it.
#[test]
fn an_imported_peer_is_not_a_free_slot() {
    let mut cache = SessionCache::new(5);
    let both = [3; 64];
    let s = kept(imported(TLS1_3, 0));
    cache
        .import(SessionFor::SaltedHmac(&both), s, NOW, &mut say_nothing())
        .unwrap();
    import_by_key(&mut cache, b"other:G", imported(TLS1_3, 0));
    assert_eq!(cache.peers.len(), 2);
    assert_eq!(cache.peers[0].hmac.unwrap().bytes(), both);
    assert_eq!(cache.peers[0].sessions.len(), 1);
}

/// A salted HMAC of any but 64 bytes is refused; the same one twice is one
/// peer, with two sessions.
#[test]
fn a_salted_hmac_is_64_bytes() {
    let mut cache = SessionCache::new(5);
    for bad in [&[0u8; 63][..], &[0; 65], &[]] {
        let s = kept(imported(TLS1_3, 0));
        let got = cache.import(SessionFor::SaltedHmac(bad), s, NOW, &mut say_nothing());
        assert_eq!(got, Err(ErrorKind::BadFunctionArgument), "{}", bad.len());
    }
    assert!(cache.peers.is_empty());
    for _ in 0..2 {
        let s = kept(imported(TLS1_3, 0));
        cache
            .import(SessionFor::SaltedHmac(&[1; 64]), s, NOW, &mut say_nothing())
            .unwrap();
    }
    assert_eq!(cache.peers.len(), 1);
    assert_eq!(cache.peers[0].sessions.len(), 2);
}

/// An import naming a peer by a salted HMAC of a key the cache knows joins
/// that peer, which takes the salt if it has none, keeps its own if it has.
#[test]
fn a_salted_hmac_of_a_known_key_joins_its_peer() {
    let mut cache = SessionCache::new(5);
    import_by_key(&mut cache, b"known:G", imported(TLS1_3, 0));
    let first = SaltedHmac::of_key([1; 32], b"known:G");
    let s = kept(imported(TLS1_3, 0));
    cache
        .import(
            SessionFor::SaltedHmac(&first.bytes()),
            s,
            NOW,
            &mut say_nothing(),
        )
        .unwrap();
    assert_eq!(cache.peers.len(), 1, "one peer");
    assert_eq!(cache.peers[0].hmac, Some(first), "the salt taken");
    let second = SaltedHmac::of_key([2; 32], b"known:G");
    let s = kept(imported(TLS1_3, 0));
    cache
        .import(
            SessionFor::SaltedHmac(&second.bytes()),
            s,
            NOW,
            &mut say_nothing(),
        )
        .unwrap();
    assert_eq!(cache.peers.len(), 1, "still one");
    assert_eq!(cache.peers[0].hmac, Some(first), "its own kept");
}

/// An import keeps a session as it came, where `put` makes up a lifetime,
/// cuts it, or drops one out of date. What is out of date does not go out.
#[test]
fn an_import_leaves_the_lifetime_alone() {
    let far = NOW + 100 * MOST_13;
    let mut cache = SessionCache::new(5);
    import_by_key(&mut cache, b"far:G", imported(TLS1_3, far));
    assert_eq!(cache.peers[0].sessions[0].valid_until(), far);
    import_by_key(&mut cache, b"none:G", imported(TLS1_3, 0));
    assert_eq!(cache.peers[1].sessions[0].valid_until(), 0);
    import_by_key(&mut cache, b"old:G", imported(TLS1_3, NOW - 1));
    assert_eq!(cache.peers[2].sessions.len(), 1);
    let out = exported(&mut cache);
    assert_eq!(out.tickets.len(), 2, "out of date, dropped");
    assert!(cache.peers[2].sessions.is_empty());
}

/// Past a peer's two sessions the oldest goes; one not of TLS 1.3 replaces
/// all, as a session a connection made does.
#[test]
fn an_import_keeps_what_a_peer_keeps() {
    let mut cache = SessionCache::new(5);
    for at in [1, 2, 3] {
        import_by_key(&mut cache, b"k:G", imported(TLS1_3, NOW + at));
    }
    let until = |c: &SessionCache| {
        c.peers[0]
            .sessions
            .iter()
            .map(|s| s.valid_until())
            .collect::<Vec<_>>()
    };
    assert_eq!(until(&cache), [NOW + 2, NOW + 3]);
    import_by_key(&mut cache, b"k:G", imported(0x303, NOW + 4));
    assert_eq!(until(&cache), [NOW + 4]);
}

/// A cache of no slot keeps nothing, and is no error.
#[test]
fn a_cache_of_no_slot_keeps_nothing() {
    let mut cache = SessionCache::new(0);
    import_by_key(&mut cache, b"k:G", imported(TLS1_3, 0));
    let s = kept(imported(TLS1_3, 0));
    cache
        .import(SessionFor::SaltedHmac(&[0; 64]), s, NOW, &mut say_nothing())
        .unwrap();
    assert!(cache.peers.is_empty());
    assert!(cache.export(NOW, &mut no_salt).tickets.is_empty());
}

/// What goes out: the key, a salt and the HMAC of the key under it, the
/// session packed and its facts; the salt kept for the next export.
#[test]
fn an_export_says_what_an_import_takes() {
    let mut cache = SessionCache::new(5);
    let early = TlsTicket::new(
        b"der".to_vec(),
        TLS1_3,
        Some(Chosen::H2),
        9,
        Expiry::from_unix(NOW + 5),
    );
    import_by_key(&mut cache, b"k:G", early);
    let out = exported(&mut cache);
    assert_eq!((out.peers, out.tickets.len(), out.failed), (1, 1, None));
    let t = out.tickets[0].view();
    assert_eq!(t.key, Some(&b"k:G"[..]));
    assert_eq!(t.salted_hmac[..32], [7; 32]);
    assert_eq!(
        t.salted_hmac[32..],
        *hmac_sha256(&[7; 32], &[b"k:G"]).array()
    );
    assert_eq!(
        (t.valid_until, t.version, t.earlydata_max),
        (NOW + 5, TLS1_3, 9)
    );
    assert_eq!(t.alpn, Some(&b"h2"[..]));
    let packed = t.packed.to_vec();
    let salted = *t.salted_hmac;

    let mut other = SessionCache::new(5);
    let s = spack::unpack(&packed).unwrap();
    other
        .import(SessionFor::SaltedHmac(&salted), s, NOW, &mut say_nothing())
        .unwrap();
    let found = other.find(b"k:G", Auth::NONE, &mut say_nothing()).unwrap();
    assert_eq!(found, Some(0), "found by its key");
    assert_eq!(other.peers[0].sessions[0].ticket(), Some(&b"der"[..]));

    let again = cache.export(NOW, &mut no_salt);
    assert_eq!(
        again.tickets[0].view().salted_hmac,
        &salted,
        "the same salt"
    );
}

/// A peer with a client certificate, a blob as one, a password or a key
/// that holds only here does not go out. A peer imported without a key
/// does, its key none.
#[test]
fn what_is_confidential_or_local_stays() {
    let mut cache = SessionCache::new(9);
    let puts: [&dyn Fn(&mut TlsIdentity); 3] = [
        &|i| i.options.cert = Some(b"/client.pem".to_vec()),
        &|i| i.options.cert_blob = Some(b"blob".to_vec()),
        &|i| i.options.key_password = Some(b"secret".to_vec()),
    ];
    for change in puts {
        let p = peer(|i| change(i));
        cache
            .put(&p, imported(TLS1_3, NOW + 5), NOW, &mut say_nothing())
            .unwrap();
    }
    assert_eq!(cache.peers.len(), 3);
    assert_eq!(exported(&mut cache).tickets.len(), 0);
    import_by_key(&mut cache, b"here:L", imported(TLS1_3, 0));
    import_by_key(&mut cache, b":G", imported(TLS1_3, 0));
    assert_eq!(
        exported(&mut cache).tickets.len(),
        0,
        "`:G` alone is no key"
    );
    let s = kept(imported(TLS1_3, 0));
    cache
        .import(SessionFor::SaltedHmac(&[1; 64]), s, NOW, &mut say_nothing())
        .unwrap();
    import_by_key(&mut cache, b"there:G", imported(TLS1_3, 0));
    let out = exported(&mut cache);
    let keys: Vec<_> = out.tickets.iter().map(|t| t.view().key).collect();
    assert_eq!(keys, [None, Some(&b"there:G"[..])]);
    assert_eq!(out.peers, 2);
}

/// One that will not pack ends the export there, those before it going out:
/// too large is said. A date of 1970 or before is none known, and goes
/// out as 0.
#[test]
fn an_export_stops_at_what_will_not_pack() {
    let mut cache = SessionCache::new(5);
    let before_1970 = TlsTicket::new(vec![1], TLS1_3, None, 0, Expiry::from_unix(-1));
    assert_eq!(before_1970.expiry, Expiry::NotSaid);
    import_by_key(&mut cache, b"a:G", imported(TLS1_3, 0));
    import_by_key(&mut cache, b"b:G", before_1970);
    let out = exported(&mut cache);
    assert_eq!(out.failed, None);
    let dates: Vec<_> = out.tickets.iter().map(|t| t.view().valid_until).collect();
    assert_eq!(dates, [0, 0]);
    assert_eq!(Expiry::from_wire(1 << 63), None, "past 63 bits");
    assert_eq!(Expiry::from_wire(0), Some(Expiry::NotSaid));

    let mut cache = SessionCache::new(5);
    import_by_key(&mut cache, b"a:G", imported(TLS1_3, 0));
    let big = TlsTicket::new(vec![0; 20000], TLS1_3, None, 0, Expiry::NotSaid);
    import_by_key(&mut cache, b"b:G", big);
    let out = exported(&mut cache);
    assert_eq!(out.tickets.len(), 1);
    assert_eq!(out.failed, Some(ExportStop::Packing(ErrorKind::TooLarge)));
}

/// A peer's key is written once, its paths resolved once, as C's dynbuf
/// makes it, and its name is the origin's, kept apart from the key: no
/// offset into the key that a second pass could move. The peer shows
/// its key, not the name.
#[test]
fn a_peer_s_key_is_written_once_and_its_name_is_the_origin_s() {
    let id = identity(|i| i.options.ca_file = CaSetting::Given(b"relative/ca.pem".to_vec()));
    let o = origin("www.example.com", 443);
    let p = SessionPeer::new(&id, &o, None, &"X", Dial::Stream).unwrap();
    assert_eq!(p.name().0, b"www.example.com");
    let mut once = Fill {
        key: Vec::new(),
        out_of_memory: false,
    };
    write_key(&mut once, &id, &o, None, &"X", Dial::Stream);
    assert_eq!(p.key(), once.key.as_slice());
    let key = std::str::from_utf8(p.key()).unwrap();
    assert!(key.ends_with(":G") || key.ends_with(":L"), "{key}");
    assert_eq!(key.matches(":IMPL-").count(), 1, "{key}");
    assert_eq!(format!("{p:?}"), format!("SessionPeer({key})"));
}

/// Whether Apple's SecTrust verified a session's peer is kept with it,
/// unset unless said, so a resumption knows how the peer was checked.
#[test]
fn a_ticket_keeps_whether_sectrust_verified_its_peer() {
    let made = TlsTicket::new(b"s".to_vec(), TLS1_3, None, 0, Expiry::NotSaid);
    assert!(!made.sectrust());
    let marked = made.with_sectrust(true);
    assert!(marked.sectrust());
    assert!(!marked.with_sectrust(false).sectrust());
}

/// A session made under a context handler is kept for transfers whose
/// handler sets contexts up the same way, and its key, naming the setup
/// in this process alone, is local: never exported. C keys none.
#[test]
fn a_session_made_under_a_context_handler_is_keyed_by_it_and_local() {
    let ca = keyed("CA", CA);
    let under = |key: usize| {
        peer(|i| {
            i.context = Some(crate::tls::ContextSetup::keyed_for_tests(
                crate::handler::SetupKey::new(key),
            ))
        })
    };
    assert_eq!(
        key(&under(0xab)),
        format!("https:localhost:18443:KEY-V3:TLSVER-6-0:{ca}:CTX-ab:IMPL-13:OpenSSL/3.5.9:L")
    );
    assert_eq!(key(&under(0xab)), key(&under(0xab)));
    assert_ne!(key(&under(0xab)), key(&under(0xcd)));
    assert!(!key_is_global(under(0xab).key()));
}

/// A context handler with no key keeps no sessions: nothing that could
/// outlive the handler names it, and its key finds none made without it.
#[test]
fn a_session_made_under_a_context_handler_with_no_key_is_not_kept() {
    struct Plain;
    impl crate::handler::TlsContextHandler for Plain {
        fn configure(
            &self,
            _: &mut crate::multi::TransferCx<'_>,
            _: crate::tls::TlsNative<'_>,
        ) -> Result<(), ErrorKind> {
            Ok(())
        }
    }
    let handler = crate::handler::Handler::tls_context(Plain).unwrap();
    let p = peer(|i| i.context = Some(crate::tls::ContextSetup::Own(handler)));
    assert!(!p.caches());
    assert!(!p.keeps());
    assert!(
        key(&p).ends_with(":CTX-OWN:IMPL-13:OpenSSL/3.5.9:L"),
        "{}",
        key(&p)
    );
    assert!(peer(|_| {}).caches());
}

/// A context handler that sets contexts up as its number names.
struct SetsUp(usize);

impl crate::handler::TlsContextHandler for SetsUp {
    fn configure(
        &self,
        _: &mut crate::multi::TransferCx<'_>,
        _: crate::tls::TlsNative<'_>,
    ) -> Result<(), ErrorKind> {
        Ok(())
    }

    fn setup_key(&self) -> Option<crate::handler::SetupKey> {
        Some(crate::handler::SetupKey::new(self.0))
    }
}

/// A peer as a connection makes it: the settings as its options, seen
/// for the first origin or another, and only what those keep.
fn made(settings: &TlsIdentity, first: bool) -> TryArc<TlsIdentity> {
    let mut tls = crate::options::Tls::NONE;
    tls.verify_peer = settings.verify_peer;
    tls.verify_host = settings.verify_host;
    *tls.options.make_mut().unwrap() = settings.options.try_clone().unwrap();
    let view = crate::tls::TlsView::of(&tls, settings.ca_defaults);
    let view = if first {
        view.first(crate::auth::gate::SameOrigin::testing())
    } else {
        view
    };
    view.made().unwrap()
}

/// The settings that differ between two connections and by which a
/// session is not kept apart, each with why. Named, so that another is a
/// decision: a setting that joins them without a line here fails
/// `settings_told_apart_never_share_a_session`.
fn shares_a_session(name: &str, verified: bool) -> Option<&'static str> {
    match name {
        // ECH hides the handshake's server name and changes nothing of
        // who the peer is or how it was checked. C keys none of it.
        "ech mode" | "ech config" | "ech public name" => Some("not who the peer is"),
        // Whom to trust is keyed for a verified peer alone, as C keys it:
        // an unverified one's certificate was checked against none of it.
        "ca_file" | "ca_path" | "ca_blob" | "crl_file" | "issuer_cert" | "issuer_cert_blob"
        | "the system's store"
            if !verified =>
        {
            Some("the certificate was not checked")
        }
        _ => None,
    }
}

/// Two connections whose settings `same` tells apart never share a kept
/// session, but for the settings `shares_a_session` names: a session
/// resumed skips the checks the settings ask for, so one that differs
/// must find none. Every pair of settings, each bit of the options and
/// two values of each text among them, verified or not, for the first
/// origin and another, through the cache itself.
#[test]
fn settings_told_apart_never_share_a_session() {
    use crate::tls::tests::{Change, every_change};
    // Every option by name: one added does not compile until it is
    // changed in `every_change`, or said here to tell none apart.
    let TlsOptions {
        min_version: _,
        max_version: _,
        ssl_options: _,
        verify_status: _,
        ca_file: _,
        ca_path: _,
        ca_blob: _,
        crl_file: _,
        issuer_cert: _,
        issuer_cert_blob: _,
        cert: _,
        cert_blob: _,
        cert_type: _,
        key: _,
        key_blob: _,
        key_type: _,
        key_password: _,
        ciphers: _,
        tls13_ciphers: _,
        curves: _,
        signature_algorithms: _,
        pinned_key: _,
        ech: _,
        // Told apart beside a certificate alone: below.
        engine: _,
        // The handle's: they tell no two connections apart.
        alpn: _,
        ca_cache: _,
        engine_default: _,
        session_cache: _,
        // By the key of what its handler sets up: below. One made under a
        // handler with none is not kept
        // (`a_session_made_under_a_context_handler_with_no_key_is_not_kept`).
        context: _,
    } = TlsOptions::NONE;
    type Set = Box<dyn Fn(&mut TlsIdentity)>;
    let given = |t: &str| Some(t.as_bytes().to_vec());
    let set = |t: &str| CaSetting::Given(t.as_bytes().to_vec());
    let mut settings: Vec<(&str, Set)> = vec![("none", Box::new(|_| {}))];
    for &(name, change) in every_change() {
        let change: Change = change;
        settings.push((name, Box::new(change)));
    }
    for bit in 0..8 {
        settings.push((
            "ssl_options",
            Box::new(move |i| i.options.ssl_options = SslOptions::from_bits(1 << bit)),
        ));
    }
    // A second value of each text, and nothing given where C takes that
    // for something: a key that only says a setting is there is caught.
    type Give = fn(&mut TlsOptions, Option<Vec<u8>>);
    let texts: [(&str, Give); 16] = [
        ("crl_file", |o, t| o.crl_file = t),
        ("issuer_cert", |o, t| o.issuer_cert = t),
        ("issuer_cert_blob", |o, t| o.issuer_cert_blob = t),
        ("cert", |o, t| o.cert = t),
        ("cert_blob", |o, t| o.cert_blob = t),
        ("cert_type", |o, t| o.cert_type = t),
        ("key", |o, t| o.key = t),
        ("key_blob", |o, t| o.key_blob = t),
        ("key_type", |o, t| o.key_type = t),
        ("key_password", |o, t| o.key_password = t),
        ("ciphers", |o, t| o.ciphers = t),
        ("tls13_ciphers", |o, t| o.tls13_ciphers = t),
        ("curves", |o, t| o.curves = t),
        ("signature_algorithms", |o, t| o.signature_algorithms = t),
        ("pinned_key", |o, t| o.pinned_key = t),
        ("engine", |o, t| {
            o.cert = Some(b"id".to_vec());
            o.engine = t;
        }),
    ];
    for (name, give) in texts {
        for value in ["/second", "/third"] {
            settings.push((name, Box::new(move |i| give(&mut i.options, given(value)))));
        }
    }
    for value in ["/second", "/third"] {
        settings.push(("ca_file", Box::new(move |i| i.options.ca_file = set(value))));
        settings.push(("ca_path", Box::new(move |i| i.options.ca_path = set(value))));
        settings.push(("ca_blob", Box::new(move |i| i.options.ca_blob = set(value))));
    }
    for key in [1, 2] {
        settings.push((
            "context",
            Box::new(move |i| {
                let handler = crate::handler::Handler::tls_context(SetsUp(key)).unwrap();
                i.options.context = Some(handler);
            }),
        ));
    }
    settings.push((
        "the system's store",
        Box::new(|i| {
            i.ca_defaults.system = crate::tls::SystemStore::Default;
            i.options.ca_file = CaSetting::Default;
        }),
    ));

    let o = origin("localhost", 18443);
    let kept =
        |id: &TryArc<TlsIdentity>| SessionPeer::new(id, &o, None, &"X", Dial::Stream).unwrap();
    let mut told = 0;
    let mut shared = std::collections::BTreeSet::new();
    for (verify_peer, verify_host) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut ids = Vec::new();
        for (name, change) in &settings {
            for first in [true, false] {
                let id = identity(|i| {
                    i.verify_peer = verify_peer;
                    i.verify_host = verify_host;
                    change(i);
                });
                ids.push((*name, first, made(&id, first)));
            }
        }
        let plain = ids[0].2.clone();
        for (a_name, a_first, a) in &ids {
            let mut cache = SessionCache::new(1);
            cache
                .put(&kept(a), ticket(TLS1_3, 0), 1000, &mut say_nothing())
                .unwrap();
            for (b_name, b_first, b) in &ids {
                if a.view().same(&b.view()) {
                    continue;
                }
                told += 1;
                if cache.find(kept(b).key(), kept(b).auth(), &mut say_nothing()) == Ok(None) {
                    continue;
                }
                // Each of the two may only have changed what is named, or
                // nothing: another origin has none of the client's identity.
                for (name, id) in [(a_name, a), (b_name, b)] {
                    if id.view().same(&plain.view()) {
                        continue;
                    }
                    let why = shares_a_session(name, a.verify_peer || b.verify_peer);
                    assert!(
                        why.is_some(),
                        "{a_name} (first origin: {a_first}) and {b_name} ({b_first}) share a \
                         session, verify_peer {verify_peer}, verify_host {verify_host}"
                    );
                    shared.insert(*name);
                }
            }
        }
    }
    // The pairs were made, and each exception is still one.
    assert!(told > 10_000, "{told}");
    let named = [
        "ca_blob",
        "ca_file",
        "ca_path",
        "crl_file",
        "ech config",
        "ech mode",
        "ech public name",
        "issuer_cert",
        "issuer_cert_blob",
        "the system's store",
    ];
    assert!(shared.iter().copied().eq(named), "{shared:?}");
}

/// A session is resumed only where the check it came from covers all the
/// connection asks for; one no check was made of, only where nothing is
/// asked; one the application imported wherever its peer's status is not.
#[test]
fn a_ticket_covers_what_its_check_was_asked() {
    let checked = |by, host, status| TicketProof::Checked { by, host, status };
    let imported = |sectrust| TicketProof::Imported { sectrust };
    let (library, nobody) = (VerifiedBy::Library, VerifiedBy::Nobody);
    for bits in 0..8 {
        let (peer, host, status) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        let mut options = TlsOptions::NONE;
        options.verify_status = status;
        let origin = crate::tls::TlsOrigin::First;
        let defaults = crate::tls::CaDefaults::NONE;
        let id = TlsIdentity::for_tests(peer, host, options, defaults, origin);
        let case = (peer, host, status);
        assert_eq!(
            TicketProof::None.covers(&id),
            case == (false, false, false),
            "{case:?}"
        );
        assert!(checked(library, true, true).covers(&id), "{case:?}");
        assert!(
            checked(VerifiedBy::SecTrust, true, true).covers(&id),
            "{case:?}"
        );
        assert_eq!(checked(nobody, true, true).covers(&id), !peer, "{case:?}");
        assert_eq!(checked(library, false, true).covers(&id), !host, "{case:?}");
        assert_eq!(
            checked(library, true, false).covers(&id),
            !status,
            "{case:?}"
        );
        for sectrust in [true, false] {
            assert_eq!(imported(sectrust).covers(&id), !status, "{case:?}");
        }
    }
}
