//! The session over the real library against a rustls server in the same
//! thread, the records carried between them by hand: what rustls itself
//! makes of the calls the session makes.

use std::io::{Read as _, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use curl_alloc::TryArc;
use curl_core::conn::io::Recv;
use curl_core::error::ErrorKind;
use curl_core::options::CaSetting;
use curl_core::tls::{
    Alpn, Chosen, ContextHandler, Farewell, Goodbye, Handshake, Kept, On, SharedKeyLog,
    TlsBackend as _, TlsIdentity, TlsIo, TlsPeer, TlsPeerKind, TlsSession as _,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, IsCa, Issuer,
    KeyIdMethod, KeyPair, SerialNumber,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};

use super::{has, identity, lines};
use crate::fake::Wire;
use crate::library::Rustls as _;
use crate::result::Code;
use crate::rustls::{RUSTLS, Real};
use crate::session::Session;

/// A CA, and a server's certificate and key for `names` it signed.
struct Pki {
    ca: String,
    chain: Vec<CertificateDer<'static>>,
    /// The server's certificate, as PEM.
    cert: String,
    key: String,
    /// A client's certificate and key the CA signed, as PEM.
    client: (String, String),
    issuer: Issuer<'static, KeyPair>,
}

impl Pki {
    /// The CA's list of the certificates it revoked, as PEM: none of them,
    /// the next list due as the year `due` starts.
    fn revokes_none(&self, due: i32) -> Vec<u8> {
        CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(due, 1, 1),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer)
        .unwrap()
        .pem()
        .unwrap()
        .into_bytes()
    }
}

fn pki(names: &[&str]) -> Pki {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // Each CA a name of its own: one CA's certificate is not taken for
    // another's.
    static CAS: AtomicUsize = AtomicUsize::new(0);
    let n = CAS.fetch_add(1, Ordering::Relaxed);
    params
        .distinguished_name
        .push(DnType::CommonName, format!("test CA {n}"));
    let ca_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(params, ca_key);
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(names)
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let client_key = KeyPair::generate().unwrap();
    let client = CertificateParams::new(vec!["client".to_owned()])
        .unwrap()
        .signed_by(&client_key, &issuer)
        .unwrap();
    Pki {
        ca: ca.pem(),
        chain: vec![cert.der().clone()],
        cert: cert.pem(),
        key: key.serialize_pem(),
        client: (client.pem(), client_key.serialize_pem()),
        issuer,
    }
}

fn serve(pki: &Pki, alpn: &[&[u8]]) -> ServerConnection {
    serve_asking(pki, alpn, false)
}

/// A server of `pki`'s certificate offering `alpn`, requiring a client's
/// certificate the CA signed if `asks`.
fn serve_asking(pki: &Pki, alpn: &[&[u8]], asks: bool) -> ServerConnection {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::from_pem_slice(pki.key.as_bytes()).unwrap();
    let config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let config = if asks {
        let mut roots = rustls::RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(pki.ca.as_bytes()) {
            roots.add(ca.unwrap()).unwrap();
        }
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
        config.with_client_cert_verifier(verifier)
    } else {
        config.with_no_client_auth()
    };
    let mut config = config.with_single_cert(pki.chain.clone(), key).unwrap();
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    ServerConnection::new(Arc::new(config)).unwrap()
}

/// Carry the records between the client's wire and the server.
fn carry(wire: &Wire, server: &mut ServerConnection) {
    let sent = std::mem::take(&mut *wire.sent.lock().unwrap());
    let mut from = &sent[..];
    while !from.is_empty() {
        server.read_tls(&mut from).unwrap();
        // A server refusing the client says so in an alert, which the
        // client reads.
        if server.process_new_packets().is_err() {
            break;
        }
    }
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).unwrap();
    }
    wire.incoming.lock().unwrap().extend(out);
}

fn session(id: &TryArc<TlsIdentity>, name: &[u8], alpn: Alpn) -> Session<Real> {
    logging(id, name, alpn, None)
}

/// A session logging its secrets to `keylog`, if given.
fn logging(
    id: &TryArc<TlsIdentity>,
    name: &[u8],
    alpn: Alpn,
    keylog: Option<SharedKeyLog>,
) -> Session<Real> {
    let peer = TlsPeer {
        name,
        port: 443,
        kind: TlsPeerKind::Name,
        early_data: false,
        ech_configs: None,
    };
    Session::new(&RUSTLS, id, &peer, alpn, keylog).unwrap()
}

/// Shake hands with `server` until done or failed.
fn shake(
    s: &mut Session<Real>,
    id: &TryArc<TlsIdentity>,
    kept: &mut Kept,
    wire: &Wire,
    server: &mut ServerConnection,
) -> Result<Handshake, ErrorKind> {
    for _ in 0..10 {
        let r = TlsIo::testing(id, b"localhost", kept, wire, |io| {
            s.handshake(io).map(|shaken| shaken.as_handshake())
        });
        carry(wire, server);
        if r != Ok(Handshake::Waiting) {
            return r;
        }
    }
    panic!("the handshake does not end")
}

fn trusting(pki: &Pki) -> TryArc<TlsIdentity> {
    let ca = pki.ca.clone().into_bytes();
    identity(move |id| id.options.ca_blob = CaSetting::Given(ca))
}

/// A handshake with a server the CA vouches for, text both ways, and the
/// goodbye.
#[test]
// Calls into aws-lc, which Miri cannot run.
#[cfg_attr(miri, ignore)]
fn a_session_talks_to_a_rustls_server() {
    let pki = pki(&["localhost"]);
    let mut server = serve(&pki, &[b"h2"]);
    let id = trusting(&pki);
    // The secrets logged, and the chain asked for.
    let path = std::env::temp_dir().join(format!("curl-rustls-real-keys-{}", std::process::id()));
    let log = SharedKeyLog::new().unwrap();
    log.open_named(path.to_str().unwrap().as_bytes());
    let mut s = logging(&id, b"localhost", Alpn::H2Http11, Some(log.clone()));
    let mut kept = Kept::new();
    kept.context = Some(ContextHandler {
        report: Some(Default::default()),
        ..ContextHandler::default()
    });
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Ok(Handshake::Done), "{:#?}", kept.notes.0);
    assert_eq!(s.chosen(), Some(Chosen::H2));
    log.close();
    let keys = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(
        keys.lines()
            .any(|l| l.starts_with("CLIENT_HANDSHAKE_TRAFFIC_SECRET ")),
        "{keys}"
    );
    let report = kept.context.as_ref().unwrap().report.as_ref().unwrap();
    let chain = report.certinfo().expect("the chain reported");
    assert_eq!(chain.certs().len(), 1);
    assert!(
        chain.certs()[0].iter().any(|f| f.starts_with(b"Subject:")),
        "{:?}",
        chain.certs()[0]
    );
    let done = lines(&kept.notes.0, "info: rustls: handshake complete");
    assert_eq!(
        done,
        [
            "info: rustls: handshake complete, TLSv1.3, ciphersuite: TLS13_AES_256_GCM_SHA384, key exchange group: X25519MLKEM768"
        ],
        "{:#?}",
        kept.notes.0
    );
    // The client's text reaches the server.
    let sent = TlsIo::testing(&id, b"localhost", &mut kept, &wire, |io| {
        s.send(io, b"GET / HTTP/1.1\r\n\r\n")
    });
    assert_eq!(sent.unwrap().count(), 18);
    carry(&wire, &mut server);
    let mut got = [0u8; 64];
    let n = server.reader().read(&mut got).unwrap();
    assert_eq!(&got[..n], b"GET / HTTP/1.1\r\n\r\n");
    // The server's reaches the client, perhaps after its tickets.
    server.writer().write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
    carry(&wire, &mut server);
    let mut buf = [0u8; 64];
    let mut text = Vec::new();
    for _ in 0..4 {
        let r = TlsIo::testing(&id, b"localhost", &mut kept, &wire, |io| {
            s.recv(io, &mut buf)
        });
        if let Recv::Data(n) = r.unwrap() {
            text.extend_from_slice(&buf[..n.get()]);
        }
    }
    assert_eq!(text, b"HTTP/1.1 200 OK\r\n");
    // Read whole, nothing of it is left, also by a read that it fills and
    // that cannot tell; read in part, the rest is.
    let mut left = |s: &mut Session<Real>, room: usize| {
        let mut buf = [0u8; 64];
        TlsIo::testing(&id, b"localhost", &mut kept, &wire, |io| {
            let _ = s.recv(io, &mut buf[..room]);
            s.unread(io)
        })
    };
    assert!(!left(&mut s, 64));
    server.writer().write_all(b"more").unwrap();
    carry(&wire, &mut server);
    assert!(left(&mut s, 1));
    assert!(left(&mut s, 1));
    assert!(!left(&mut s, 2));
    // The goodbye: ours goes, the server's comes back.
    let r = TlsIo::testing(&id, b"localhost", &mut kept, &wire, |io| {
        s.shutdown(io, Goodbye::Mutual)
    });
    assert_eq!(r, Ok(Farewell::Waits(On::Recv)));
    carry(&wire, &mut server);
    // The server has the client's close_notify: its text has ended.
    assert_eq!(server.reader().read(&mut got).unwrap(), 0);
    server.send_close_notify();
    carry(&wire, &mut server);
    let mut r = Ok(Farewell::Waits(On::Recv));
    for _ in 0..3 {
        r = TlsIo::testing(&id, b"localhost", &mut kept, &wire, |io| {
            s.shutdown(io, Goodbye::Mutual)
        });
        if r != Ok(Farewell::Waits(On::Recv)) {
            break;
        }
    }
    assert_eq!(r, Ok(Farewell::Done), "{:#?}", kept.notes.0);
}

/// A server the CA did not vouch for, or vouched for under another name,
/// fails the peer's verification, in rustls-ffi's words.
#[test]
#[cfg_attr(miri, ignore)]
fn a_server_not_vouched_for_fails_verification() {
    let theirs = pki(&["localhost"]);
    let ours = pki(&["localhost"]);
    let mut server = serve(&theirs, &[]);
    let id = trusting(&ours);
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Err(ErrorKind::PeerFailedVerification));
    assert!(
        has(
            &kept.notes.0,
            "fail: PeerFailedVerification: rustls_connection_process_new_packets: invalid peer certificate: UnknownIssuer"
        ),
        "{:#?}",
        kept.notes.0
    );
    let pki = pki(&["example.org"]);
    let mut server = serve(&pki, &[]);
    let id = trusting(&pki);
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Err(ErrorKind::PeerFailedVerification));
    assert_eq!(
        lines(&kept.notes.0, "fail: "),
        [
            "fail: PeerFailedVerification: rustls_connection_process_new_packets: invalid peer certificate: NotValidForName"
        ]
    );
    // Unchecked, the same server is spoken to.
    let mut server = serve(&pki, &[]);
    let id = identity(|id| id.verify_peer = false);
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Ok(Handshake::Done), "{:#?}", kept.notes.0);
}

/// A revocation list serves until its next is due: one past that may lack
/// a revocation since, and fails the handshake.
#[test]
#[cfg_attr(miri, ignore)]
fn a_revocation_list_out_of_date_fails_verification() {
    let pki = pki(&["localhost"]);
    for (due, fine) in [(2099, true), (2021, false)] {
        let path =
            std::env::temp_dir().join(format!("curl-rustls-crl-{}-{due}", std::process::id()));
        std::fs::write(&path, pki.revokes_none(due)).unwrap();
        let (ca, crl) = (pki.ca.clone().into_bytes(), path.to_str().unwrap().into());
        let id = identity(move |id| {
            id.options.ca_blob = CaSetting::Given(ca);
            id.options.crl_file = Some(crl);
        });
        let mut server = serve(&pki, &[]);
        let mut s = session(&id, b"localhost", Alpn::None);
        let mut kept = Kept::new();
        let wire = Wire::default();
        let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
        std::fs::remove_file(&path).unwrap();
        let notes = &kept.notes.0;
        if fine {
            assert_eq!(r, Ok(Handshake::Done), "{notes:#?}");
        } else {
            // Not one of rustls-ffi's certificate errors.
            assert_eq!(r, Err(ErrorKind::SslConnectError), "{notes:#?}");
            assert!(
                notes
                    .iter()
                    .any(|n| n.starts_with("fail: ") && n.contains("evocation")),
                "{notes:#?}"
            );
        }
    }
}

/// The peer's key must be the one pinned, by its hash or as a file of it,
/// whether or not the peer is verified, over TLS 1.3 and 1.2: another
/// key fails the handshake as not the one pinned.
#[test]
#[cfg_attr(miri, ignore)]
fn the_pinned_key_must_be_the_peer_s() {
    let pki = pki(&["localhost"]);
    let file = |name: &str, key: &KeyPair| {
        let path = std::env::temp_dir().join(format!("curl-rustls-{name}-{}", std::process::id()));
        std::fs::write(&path, key.public_key_pem()).unwrap();
        path.to_str().unwrap().as_bytes().to_vec()
    };
    let own = file("own-key", &KeyPair::from_pem(&pki.key).unwrap());
    let other = file("other-key", &KeyPair::generate().unwrap());
    let handshake = |pin: &[u8], verify: bool, tls12: bool| {
        let mut server = serve(&pki, &[]);
        let ca = pki.ca.clone().into_bytes();
        let pin = pin.to_vec();
        let id = identity(move |id| {
            id.options.ca_blob = CaSetting::Given(ca);
            id.options.pinned_key = Some(pin);
            id.verify_peer = verify;
            id.verify_host = verify;
            if tls12 {
                id.options.max_version = curl_core::options::TlsMaxVersion::Tls1_2;
            }
        });
        let mut s = session(&id, b"localhost", Alpn::None);
        let mut kept = Kept::new();
        let r = shake(&mut s, &id, &mut kept, &Wire::default(), &mut server);
        (r, kept.notes.0)
    };
    let mut hash = None;
    for (verify, tls12) in [(true, false), (true, true), (false, false), (false, true)] {
        let case = (verify, tls12);
        let (r, said) = handshake(&own, verify, tls12);
        assert_eq!(r, Ok(Handshake::Done), "{case:?}: {said:#?}");
        for wrong in [
            &other[..],
            b"sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ] {
            let (r, said) = handshake(wrong, verify, tls12);
            assert_eq!(r, Err(ErrorKind::SslPinnedpubkeynotmatch), "{case:?}");
            assert_eq!(
                lines(&said, "fail: "),
                ["fail: SslPinnedpubkeynotmatch: SSL: public key does not match pinned public key"],
                "{case:?}"
            );
            let said = lines(&said, "info:  public key hash: ");
            hash = said.first().map(|l| (*l).to_owned()).or(hash);
        }
    }
    let hash = hash.expect("a hash compared is said");
    let pin = hash.strip_prefix("info:  public key hash: ").unwrap();
    let (r, said) = handshake(pin.as_bytes(), false, false);
    assert_eq!(r, Ok(Handshake::Done), "{said:#?}");
    for path in [own, other] {
        std::fs::remove_file(String::from_utf8(path).unwrap()).unwrap();
    }
}

/// Each pair of `CURLOPT_SSL_VERIFYPEER` and `CURLOPT_SSL_VERIFYHOST`
/// against a certificate the CA vouched for under another name: the name
/// is checked with the chain, whatever the host option says, and neither
/// is where the peer is not verified. One naming the host passes under
/// all four.
#[test]
#[cfg_attr(miri, ignore)]
fn the_name_is_checked_with_the_chain() {
    for (verify_peer, verify_host) in [(true, true), (true, false), (false, true), (false, false)] {
        for (names, named) in [("localhost", true), ("example.org", false)] {
            let pki = pki(&[names]);
            let mut server = serve(&pki, &[]);
            let ca = pki.ca.clone().into_bytes();
            let id = identity(move |id| {
                id.options.ca_blob = CaSetting::Given(ca);
                id.verify_peer = verify_peer;
                id.verify_host = verify_host;
            });
            let mut s = session(&id, b"localhost", Alpn::None);
            let mut kept = Kept::new();
            let wire = Wire::default();
            let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
            let case = (verify_peer, verify_host, named);
            if named || !verify_peer {
                assert_eq!(r, Ok(Handshake::Done), "{case:?}: {:#?}", kept.notes.0);
            } else {
                assert_eq!(r, Err(ErrorKind::PeerFailedVerification), "{case:?}");
                assert_eq!(
                    lines(&kept.notes.0, "fail: "),
                    [
                        "fail: PeerFailedVerification: rustls_connection_process_new_packets: invalid peer certificate: NotValidForName"
                    ],
                    "{case:?}"
                );
            }
        }
    }
}

/// What the library makes of what it is handed, alone.
#[test]
#[cfg_attr(miri, ignore)]
fn the_library_parses_as_rustls_ffi_does() {
    let pki = pki(&["localhost"]);
    let suites = RUSTLS.suites().unwrap();
    assert_eq!(suites.len(), 9);
    assert!(suites[0].tls13 && !suites[8].tls13);
    assert!(RUSTLS.roots(pki.ca.as_bytes()).is_ok());
    assert_eq!(
        RUSTLS.roots(b"no PEM here").err(),
        Some(Code::CertificateParseError)
    );
    assert_eq!(
        RUSTLS
            .roots(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
            .err(),
        Some(Code::CertificateParseError)
    );
    assert_eq!(
        RUSTLS.crls(b"no PEM here").err(),
        Some(Code::CertificateRevocationListParseError)
    );
    // A key with a certificate that is not its own does not match.
    let other = self::pki(&["localhost"]);
    let key = RUSTLS
        .certified_key(
            pki.cert.as_bytes(),
            RUSTLS.signing_key(other.key.as_bytes()).unwrap(),
        )
        .unwrap();
    assert_eq!(
        RUSTLS.keys_match(&key).err(),
        Some(Code::InconsistentKeysKeysMismatch)
    );
    let key = RUSTLS
        .certified_key(
            pki.cert.as_bytes(),
            RUSTLS.signing_key(pki.key.as_bytes()).unwrap(),
        )
        .unwrap();
    assert_eq!(RUSTLS.keys_match(&key), Ok(()));
    assert_eq!(
        RUSTLS.signing_key(b"no key").err(),
        Some(Code::PrivateKeyParseError)
    );
    // With no verifier, the configuration does not build.
    let builder = RUSTLS.builder(&suites, &[0x0303, 0x0304]).unwrap();
    assert_eq!(
        RUSTLS.build(builder).err(),
        Some(Code::NoServerCertVerifier)
    );
    // A name that is not one.
    let mut builder = RUSTLS.builder(&suites, &[0x0304]).unwrap();
    RUSTLS.verify_none(&mut builder);
    let config = RUSTLS.build(builder).unwrap();
    assert_eq!(
        RUSTLS.connect(config, b"not a name!").err(),
        Some(Code::InvalidDnsNameError)
    );
}

/// Test 4001's ECHConfigList: one configuration, X25519 with HKDF-SHA256
/// and AES-128-GCM, whose outer name is `otherpublic.test.defo.ie`.
const ECH_4001: &[u8] = b"AEv+DQBHdAAgACCCU49qdxKOUXJPs3wlsM06v/t42sMH5xQOL37MAd3HaAAEAAEAAQAYb3RoZXJwdWJsaWMudGVzdC5kZWZvLmllAAA=";

/// ECH asks for TLS 1.3 alone, takes a list one of whose configurations
/// its suites can use, and refuses one that does not parse, as
/// rustls-ffi's calls do.
#[test]
#[cfg_attr(miri, ignore)]
fn the_library_takes_ech_as_rustls_ffi_does() {
    let suites = RUSTLS.suites().unwrap();
    let list = curl_core::tls::base64_decode(ECH_4001).unwrap().unwrap();
    let mut both = RUSTLS.builder(&suites, &[0x0303, 0x0304]).unwrap();
    assert_eq!(
        RUSTLS.ech(&mut both, &list).err(),
        Some(Code::BuilderIncompatibleTlsVersions)
    );
    assert_eq!(
        RUSTLS.ech_grease(&mut both).err(),
        Some(Code::BuilderIncompatibleTlsVersions)
    );
    let mut builder = RUSTLS.builder(&suites, &[0x0304]).unwrap();
    assert_eq!(
        RUSTLS.ech(&mut builder, b"\x00\x01\x02").err(),
        Some(Code::InvalidEncryptedClientHelloInvalidConfigList)
    );
    assert_eq!(RUSTLS.ech(&mut builder, &list), Ok(()));
    RUSTLS.verify_none(&mut builder);
    let config = RUSTLS.build(builder).unwrap();
    assert!(RUSTLS.connect(config, b"localhost").is_ok());
    let mut builder = RUSTLS.builder(&suites, &[0x0304]).unwrap();
    assert_eq!(RUSTLS.ech_grease(&mut builder), Ok(()));
    RUSTLS.verify_none(&mut builder);
    assert!(RUSTLS.build(builder).is_ok());
}

/// GREASE goes to a server that has no ECH, which takes no notice of it,
/// over TLS 1.3.
#[test]
#[cfg_attr(miri, ignore)]
fn ech_grease_talks_to_a_server_without_ech() {
    use curl_core::options::{Ech, EchMode};
    let pki = pki(&["localhost"]);
    let mut server = serve(&pki, &[]);
    let ca = pki.ca.clone().into_bytes();
    let id = identity(move |id| {
        id.options.ca_blob = CaSetting::Given(ca);
        id.options.ech = Ech {
            mode: EchMode::Grease,
            ..Ech::NONE
        };
    });
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Ok(Handshake::Done), "{:#?}", kept.notes.0);
    assert!(has(
        &kept.notes.0,
        "info: rustls: ECH enabled, forcing TLSv1.3"
    ));
    assert_eq!(
        server.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

/// A server without ECH answers the outer hello, as its public name; the
/// client checks that name's certificate, which a certificate not for it
/// fails (test_23_03), then fails the handshake as a TLS connect for the
/// ECH refused, in rustls-ffi's words.
#[test]
#[cfg_attr(miri, ignore)]
fn a_server_without_ech_refuses_it() {
    use curl_core::options::{Ech, EchMode};
    let pki = pki(&["localhost", "otherpublic.test.defo.ie"]);
    let mut server = serve(&pki, &[]);
    let ca = pki.ca.clone().into_bytes();
    let id = identity(move |id| {
        id.options.ca_blob = CaSetting::Given(ca);
        id.options.ech = Ech {
            mode: EchMode::Hard,
            config: Some(ECH_4001.to_vec()),
            public_name: None,
        };
    });
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Err(ErrorKind::SslConnectError), "{:#?}", kept.notes.0);
    assert_eq!(
        server.server_name(),
        Some("otherpublic.test.defo.ie"),
        "the outer hello names the public name"
    );
    assert_eq!(
        lines(&kept.notes.0, "fail: "),
        ["fail: RecvError: rustls_connection_process_new_packets: peer is incompatible"],
        "{:#?}",
        kept.notes.0
    );
}

/// The version string names the rustls the build links, which is the one
/// the rustls-ffi release it names pins.
#[test]
fn the_version_names_the_rustls_linked() {
    let lock = include_str!("../../../../Cargo.lock");
    let needle = "name = \"rustls\"\nversion = \"";
    let at = lock.find(needle).expect("rustls in the lock");
    let version = &lock[at + needle.len()..];
    let version = &version[..version.find('"').unwrap()];
    assert_eq!(version, crate::RUSTLS_VERSION);
    assert_eq!(
        crate::version().to_string(),
        format!("rustls-ffi/0.15.5/rustls/{version}/aws-lc-rs")
    );
}

/// A server asking for the client's certificate gets the one given, and
/// refuses the handshake without one.
#[test]
#[cfg_attr(miri, ignore)]
fn the_client_s_certificate_is_offered_to_a_server_asking() {
    let pki = pki(&["localhost"]);
    let (cert, key) = (pki.client.0.clone(), pki.client.1.clone());
    let ca = pki.ca.clone().into_bytes();
    let id = identity(move |id| {
        id.options.ca_blob = CaSetting::Given(ca);
        id.options.cert_blob = Some(cert.into_bytes());
        id.options.key_blob = Some(key.into_bytes());
    });
    let mut server = serve_asking(&pki, &[], true);
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Ok(Handshake::Done), "{:#?}", kept.notes.0);
    let presented = server.peer_certificates().expect("the client's chain");
    assert_eq!(presented.len(), 1);
    // Over TLS 1.2 too, whose handshake the library keeps for the
    // client's signature only where it has a certificate to offer.
    let (cert, key) = (pki.client.0.clone(), pki.client.1.clone());
    let ca = pki.ca.clone().into_bytes();
    let tls12 = identity(move |id| {
        id.options.ca_blob = CaSetting::Given(ca);
        id.options.cert_blob = Some(cert.into_bytes());
        id.options.key_blob = Some(key.into_bytes());
        id.options.max_version = curl_core::options::TlsMaxVersion::Tls1_2;
    });
    let mut server = serve_asking(&pki, &[], true);
    let mut s = session(&tls12, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &tls12, &mut kept, &wire, &mut server);
    assert_eq!(r, Ok(Handshake::Done), "{:#?}", kept.notes.0);
    assert!(
        has(
            &kept.notes.0,
            "info: rustls: handshake complete, TLSv1.2, ciphersuite: TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, key exchange group: X25519"
        ),
        "{:#?}",
        kept.notes.0
    );
    assert!(server.peer_certificates().is_some());
    // Without one, the server refuses, and its alert is said.
    let mut server = serve_asking(&pki, &[], true);
    let id = trusting(&pki);
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    for _ in 0..4 {
        let r = TlsIo::testing(&id, b"localhost", &mut kept, &wire, |io| {
            s.handshake(io).map(|shaken| shaken.as_handshake())
        });
        carry(&wire, &mut server);
        if r.is_err() {
            break;
        }
        // The client's last flight is read by the server, which then says
        // it refuses; the client reads that with its first text.
        let mut buf = [0u8; 16];
        let r = TlsIo::testing(&id, b"localhost", &mut kept, &wire, |io| {
            s.recv(io, &mut buf)
        });
        if r.is_err() {
            break;
        }
    }
    assert!(
        lines(&kept.notes.0, "fail: ")
            .iter()
            .any(|f| f.contains("received fatal alert: CertificateRequired")),
        "{:#?}",
        kept.notes.0
    );
}

/// The suites chosen are the ones the library offers.
#[test]
#[cfg_attr(miri, ignore)]
fn the_suites_chosen_are_offered() {
    let pki = pki(&["localhost"]);
    let mut server = serve(&pki, &[]);
    let ca = pki.ca.clone().into_bytes();
    let id = identity(move |id| {
        id.options.ca_blob = CaSetting::Given(ca);
        id.options.tls13_ciphers = Some(b"TLS_AES_128_GCM_SHA256".to_vec());
    });
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Ok(Handshake::Done), "{:#?}", kept.notes.0);
    assert!(
        has(
            &kept.notes.0,
            "info: rustls: handshake complete, TLSv1.3, ciphersuite: TLS13_AES_128_GCM_SHA256, key exchange group: X25519MLKEM768"
        ),
        "{:#?}",
        kept.notes.0
    );
}

/// A socket that fails reaches rustls as `EINVAL`, said as the system
/// says it; the connection's end with no close_notify is an error.
#[test]
#[cfg_attr(miri, ignore)]
fn the_socket_s_failures_and_end_are_said() {
    let pki = pki(&["localhost"]);
    let id = trusting(&pki);
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let refusing = Wire {
        refuses: true,
        ..Wire::default()
    };
    let r = TlsIo::testing(&id, b"localhost", &mut kept, &refusing, |io| {
        s.handshake(io).map(|shaken| shaken.as_handshake())
    });
    assert_eq!(r, Err(ErrorKind::SendError));
    assert_eq!(
        lines(&kept.notes.0, "fail: "),
        ["fail: SendError: writing to socket: Invalid argument"]
    );
    // Shaken hands, then the end of the connection.
    let mut server = serve(&pki, &[]);
    let mut s = session(&id, b"localhost", Alpn::None);
    let mut kept = Kept::new();
    let wire = Wire::default();
    let r = shake(&mut s, &id, &mut kept, &wire, &mut server);
    assert_eq!(r, Ok(Handshake::Done));
    let closed = Wire {
        closed: true,
        ..Wire::default()
    };
    let mut buf = [0u8; 16];
    let mut r = Ok(Recv::WouldBlock);
    for _ in 0..3 {
        r = TlsIo::testing(&id, b"localhost", &mut kept, &closed, |io| {
            s.recv(io, &mut buf)
        });
        if r.is_err() {
            break;
        }
    }
    assert!(r.is_err());
    assert!(
        has(
            &kept.notes.0,
            "fail: RecvError: rustls: peer closed TCP connection without first closing TLS connection"
        ),
        "{:#?}",
        kept.notes.0
    );
}

/// PEM with a block that is no certificate is refused whole, as
/// rustls-ffi's strict loading refuses it.
#[test]
#[cfg_attr(miri, ignore)]
fn a_bundle_with_a_bad_certificate_is_refused() {
    let pki = pki(&["localhost"]);
    // "hello", in base64: PEM, but no certificate.
    let bundle = format!(
        "{}-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
        pki.ca
    );
    assert_eq!(
        RUSTLS.roots(bundle.as_bytes()).err(),
        Some(Code::CertificateParseError)
    );
}

/// The backend names itself as the version string names it.
#[test]
fn the_backend_names_itself_as_the_version_string() {
    let tls = crate::Rustls::new();
    assert_eq!(tls.id().to_string(), crate::version().to_string());
}
