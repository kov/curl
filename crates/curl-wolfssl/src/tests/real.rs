//! The real library, as far as it goes without a peer: what the binding
//! makes it makes and frees.

use curl_alloc::TryArc;

use crate::library::{Ctx as _, Ssl as _, Store as _, Wolfssl as _};
use crate::sys;
use crate::wolfssl::{self, Method, Started, WOLFSSL};

#[test]
// Calls into C, which Miri cannot run.
#[cfg_attr(miri, ignore)]
fn the_library_makes_and_frees_what_the_binding_asks() {
    let started = Started::new().expect("the library");
    assert!(crate::version().to_string().starts_with("wolfSSL/5."));
    let method = TryArc::try_new(Method::new(started).expect("a method")).unwrap();
    let mut ctx = WOLFSSL.ctx(&method).expect("a context");
    assert!(ctx.min_version(0x0303));
    assert!(ctx.max_version(0x0304));
    assert!(!ctx.min_version(0x0399));
    assert!(ctx.cipher_list(Some(c"TLS13-AES128-GCM-SHA256")));
    assert!(!ctx.cipher_list(Some(c"NO-SUCH-CIPHER")));
    assert!(ctx.groups(c"X25519:P-256"));
    assert!(ctx.sni(b"example.com"));
    // A store of its own, counted and given to the context.
    let store = WOLFSSL.new_store().expect("a store");
    let again = store.another().expect("counted");
    ctx.set_store(store);
    assert!(ctx.uses_store(&again));
    assert!(ctx.store().is_some());
    assert!(!ctx.ca_locations(Some(c"/no/such/file.pem"), None));
    let mut ssl = ctx.ssl().expect("a session object");
    assert!(ssl.alpn(b"h2,http/1.1"));
    // A list past the room on the stack is copied all the same.
    let long = [&b"h2,"[..]; 30].concat();
    assert!(ssl.alpn(&long[..long.len() - 1]));
    assert!(ssl.check_domain(c"example.com"));
    ssl.quic_codepoint();
    ssl.bio().expect("a BIO");
    assert_eq!(ssl.peer_key(), crate::library::PeerKey::None);
    assert_eq!(ssl.check_host(b"example.com"), None);
    assert_eq!(ssl.check_ip(c"127.0.0.1"), None);
    assert!(!ssl.pending());
    assert_eq!(
        ssl.resume(b"not a session"),
        crate::library::Resume::Undecoded
    );
    // The context may go before its session object, which holds it.
    drop(ctx);
    drop(ssl);
    drop(again);
    // The suites, TLS 1.3's named as the library names them.
    let names: Vec<_> = (0..)
        .map_while(|i| WOLFSSL.cipher(i))
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect();
    assert!(names.iter().any(|n| n.starts_with("TLS13-")), "{names:?}");
    // Its words for one of its numbers.
    let words = WOLFSSL
        .strerror(sys::ASN_NO_SIGNER_E.cast_unsigned())
        .to_string();
    assert!(!words.is_empty());
    drop(method);
    assert_eq!(wolfssl::held(), 0);
}

/// The library takes an ECHConfigList in base64 or as bytes, gives back
/// what it took, refuses one it cannot parse, and holds a session to TLS
/// 1.3. The list is test 4001's.
#[test]
// Calls into C, which Miri cannot run.
#[cfg_attr(miri, ignore)]
fn the_library_takes_ech_configurations() {
    const B64: &[u8] = b"AEv+DQBHdAAgACCCU49qdxKOUXJPs3wlsM06v/t42sMH5xQOL37MAd3HaAAEAAEAAQAYb3RoZXJwdWJsaWMudGVzdC5kZWZvLmllAAA=";
    let started = Started::new().expect("the library");
    let list = curl_core::tls::base64_decode(B64).unwrap().unwrap();
    let method = TryArc::try_new(Method::new(started).expect("a method")).unwrap();
    let mut ctx = WOLFSSL.ctx(&method).expect("a context");
    let mut ssl = ctx.ssl().expect("a session object");
    assert!(!ssl.ech_configs_base64(b"not base64"));
    assert!(!ssl.set_ech_configs(b"\x00\x01\x02"));
    assert!(ssl.ech_configs_base64(B64));
    assert_eq!(ssl.ech_configs().as_deref(), Some(&list[..]));
    let mut other = ctx.ssl().expect("a session object");
    assert_eq!(other.ech_configs(), None);
    assert!(other.set_ech_configs(&list));
    assert_eq!(other.ech_configs().as_deref(), Some(&list[..]));
    assert!(other.min_version(0x0304));
    assert!(!other.min_version(0x0399));
    drop((ssl, other, ctx, method));
}

#[test]
// Calls into C, which Miri cannot run.
#[cfg_attr(miri, ignore)]
fn the_library_names_itself() {
    let v = wolfssl::version();
    let text = std::str::from_utf8(v).unwrap();
    assert!(text.starts_with("5."), "{text}");
}

/// The backend makes sessions only while it is initialised, as C's
/// global init that failed or was undone leaves no TLS; one given a key
/// log after its `init` makes them over the same BIO method; it names
/// the library as the version string does.
#[test]
// Calls into C, which Miri cannot run.
#[cfg_attr(miri, ignore)]
fn the_backend_makes_sessions_while_initialised() {
    use curl_core::error::ErrorKind;
    use curl_core::tls::{Alpn, SharedKeyLog, TlsBackend, TlsPeer, TlsPeerKind, TlsShared};
    let lib = crate::WolfSsl::new();
    let id = super::plain();
    let peer = TlsPeer {
        name: b"example.com",
        port: 443,
        kind: TlsPeerKind::Name,
        early_data: false,
        ech_configs: None,
    };
    let shared = TlsShared::testing();
    let made = |b: &dyn TlsBackend| b.session(&id, &peer, Alpn::None, &shared).err();
    let mut kept = curl_core::tls::Kept::new();
    let mut quic = |b: &dyn TlsBackend| {
        curl_core::tls::TlsCx::testing_kept(&id, b"example.com", &mut kept, |shared, cx| {
            b.quic_session(&id, &peer, shared, &|_| Ok(()), cx).err()
        })
    };
    assert_eq!(made(&lib), Some(ErrorKind::FailedInit));
    assert_eq!(quic(&lib), Some(ErrorKind::FailedInit));
    assert!(lib.init());
    assert_eq!(made(&lib), None);
    assert_eq!(quic(&lib), None);
    let keyed = lib.with_keylog(SharedKeyLog::new().unwrap());
    assert_eq!(made(&keyed), None);
    assert!(lib.id().to_string().starts_with("wolfSSL/5."));
    lib.cleanup();
    assert_eq!(made(&lib), Some(ErrorKind::FailedInit));
}

/// The library is let go with the last that uses it: a store or a
/// session's context alive past the global cleanup keeps it, and a
/// cleanup with no init to match, or an init again, leaves the count
/// right.
#[test]
// Calls into C, which Miri cannot run.
#[cfg_attr(miri, ignore)]
fn the_library_goes_with_the_last_that_uses_it() {
    let lib = crate::WolfSsl::new();
    lib.cleanup();
    assert_eq!(wolfssl::held(), 0);
    assert!(lib.init());
    assert!(lib.init());
    assert_eq!(wolfssl::held(), 1);
    let method = lib.method.lock().unwrap().clone().unwrap();
    let mut ctx = WOLFSSL.ctx(&method).expect("a context");
    drop(method);
    lib.cleanup();
    lib.cleanup();
    assert_eq!(wolfssl::held(), 1, "the context's");
    let ssl = ctx.ssl().expect("a session object");
    let store = ctx.store().expect("its store");
    drop(ctx);
    drop(ssl);
    assert_eq!(wolfssl::held(), 1, "the store's");
    drop(store);
    assert_eq!(wolfssl::held(), 0);
}

/// The library takes a revocation list whose issuer it trusts, and none
/// it cannot check or read.
#[cfg(have_crl)]
#[test]
// Calls into C, which Miri cannot run.
#[cfg_attr(miri, ignore)]
fn the_library_takes_a_revocation_list_of_an_issuer_it_trusts() {
    // An authority, and its list of nothing revoked, both for a century.
    const CA: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBhDCCASqgAwIBAgIUawej9PV1Ic3cwBEaiw/Uo+CCaVwwCgYIKoZIzj0EAwIw\n\
HzEdMBsGA1UEAwwUY3VybC13b2xmc3NsIHRlc3QgQ0EwIBcNMjYxMjI1MDExNDM2\n\
WhgPMjEyNjEyMDEwMTE0MzZaMB8xHTAbBgNVBAMMFGN1cmwtd29sZnNzbCB0ZXN0\n\
IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwB9uNZW6OsjFEw2fHBgd5gCR\n\
/wtpTxsHgfmj4yOtm2IdWLS9MWHHE2wHaYqWtCPyQeUfOgfOWWtNURTTt0k7taNC\n\
MEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUwMxOQp2MMgzY6e2PzZ+I3q8Z\n\
LQowDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIEHZm+yEBDngrr1I\n\
AA0qAzqfTBnZrj8tOdzwfL0947i2AiEA56wjjaYL3amSnyHmV4QzQ/vVgNAz46Wu\n\
vl2jLjKFdm8=\n\
-----END CERTIFICATE-----\n\n";
    const LIST: &[u8] = b"\
-----BEGIN X509 CRL-----\n\
MIHaMIGBAgEBMAoGCCqGSM49BAMCMB8xHTAbBgNVBAMMFGN1cmwtd29sZnNzbCB0\n\
ZXN0IENBFw0yNjEyMjUwMTE0MzdaGA8yMTI2MTIwMTAxMTQzN1qgLzAtMB8GA1Ud\n\
IwQYMBaAFMDMTkKdjDIM2Ontj82fiN6vGS0KMAoGA1UdFAQDAgEBMAoGCCqGSM49\n\
BAMCA0gAMEUCIA6w9vGEx/TSo2LyoCSyqcFqHLz7thEcenm7Mkthz02jAiEAgjTM\n\
5ghHoImKcy9iR/FQzIRXSQu25+WjEdtq9g/1sCE=\n\
-----END X509 CRL-----\n\n";
    let started = Started::new().expect("the library");
    let method = TryArc::try_new(Method::new(started).expect("a method")).unwrap();
    let mut ctx = WOLFSSL.ctx(&method).expect("a context");
    assert!(ctx.check_crls());
    assert!(!ctx.crl_buffer(LIST), "its issuer is not trusted yet");
    assert!(ctx.ca_buffer(CA));
    assert!(!ctx.crl_buffer(CA), "a certificate is no list");
    assert!(ctx.crl_buffer(LIST));
    drop((ctx, method));
}
