//! What a handshake done says (`Curl_ossl_report_handshake`,
//! `Curl_alpn_set_negotiated`, `infof_certstack`): the protocol the peer
//! chose of the ALPN offer, and each certificate of the chain.

#[cfg(not(boringssl_like))]
use openssl::rsa::Rsa;
use openssl::ssl::AlpnError;

use super::*;

pub(crate) const TESTS: &[(&str, fn())] = &[
    (
        "the_group_and_the_signature_agreed_on_are_said",
        the_group_and_the_signature_agreed_on_are_said,
    ),
    (
        "the_protocol_the_server_accepts_is_said",
        the_protocol_the_server_accepts_is_said,
    ),
    #[cfg(not(boringssl_like))]
    (
        "each_certificate_of_the_chain_is_said_by_its_level",
        each_certificate_of_the_chain_is_said_by_its_level,
    ),
    #[cfg(boringssl_like)]
    (
        "no_certificate_of_the_chain_is_said_by_its_level",
        no_certificate_of_the_chain_is_said_by_its_level,
    ),
];

/// The handshake's line names the group agreed on and the type of the
/// peer's signature, RSA's padding told apart, each as the library names
/// it: LibreSSL's neither, BoringSSL's the group alone.
fn the_group_and_the_signature_agreed_on_are_said() {
    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    for (key, signature) in [(key(), "id-ecPublicKey"), (rsa, "RSASSA-PSS")] {
        let mut own = certs("group", "localhost", &["localhost"]);
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name("localhost")).unwrap();
        cert.set_issuer_name(&name("localhost")).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (own.cert, own.key) = (cert.build(), key);
        let (at, server) = serve(&own);
        let got = get("localhost", at, |o| {
            o.tls.verify_peer = false;
            o.tls.verify_host = false;
            o.tls.options.make_mut().unwrap().curves = Some(b"X25519".to_vec());
        });
        server.join().unwrap();
        assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
        let lines: Vec<&String> = (got.seen.lines.iter())
            .filter(|l| l.starts_with("SSL connection using "))
            .collect();
        let end = if cfg!(libressl) {
            " / [blank] / UNDEF".to_owned()
        } else if cfg!(boringssl) {
            " / X25519 / UNDEF".to_owned()
        } else if cfg!(awslc) {
            format!(" / X25519 / {signature}")
        } else {
            format!(" / x25519 / {signature}")
        };
        assert!(
            matches!(lines[..], [line] if line.ends_with(&end)),
            "{end}: {lines:?}"
        );
    }
}

/// A server choosing `http/1.1` of the offer says so; one that chooses
/// none is said to have not agreed.
fn the_protocol_the_server_accepts_is_said() {
    let certs = certs("alpn", "localhost", &["localhost"]);
    let (at, server) = serve_configured(&certs, false, |a| {
        a.set_alpn_select_callback(|_, offer| {
            openssl::ssl::select_next_proto(b"\x08http/1.1", offer).ok_or(AlpnError::NOACK)
        });
    });
    let got = get_traced("localhost", at, trusting(&certs), true);
    server.join().unwrap();
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(
        said(&got, "ALPN: server accepted http/1.1"),
        "{:#?}",
        got.seen.lines
    );
    assert!(!starts(&got, "ALPN: server did not agree"));
    // The protocol the session answers the transfer's question with.
    assert!(
        said(&got, "[SSL] query ALPN: returning 'http/1.1'"),
        "{:#?}",
        got.seen.lines
    );
    let (at, server) = serve(&certs);
    let got = get_traced("localhost", at, trusting(&certs), true);
    server.join().unwrap();
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(said(
        &got,
        "ALPN: server did not agree on a protocol. Uses default."
    ));
    assert!(said(&got, "[SSL] query ALPN: returning '(nil)'"));
}

fn level_lines(got: &Got) -> Vec<&str> {
    got.seen
        .lines
        .iter()
        .filter(|l| l.starts_with("  Certificate level "))
        .map(String::as_str)
        .collect()
}

/// A verified chain is said whole, the CA that verified it included; an
/// unverified one as the peer sent it. An EC key is said with its group,
/// an RSA key without. Without OpenSSL 3, C names neither the key's type
/// nor its group (LibreSSL's line).
#[cfg(not(boringssl_like))]
fn each_certificate_of_the_chain_is_said_by_its_level() {
    let certs = certs("levels", "localhost", &["localhost"]);
    #[cfg(not(libressl))]
    let (ec, rsa_key) = (
        "Public key type EC/prime256v1 (256/128 Bits/secBits), signed using ecdsa-with-SHA256",
        "Public key type RSA (2048/112 Bits/secBits), signed using sha256WithRSAEncryption",
    );
    #[cfg(libressl)]
    let (ec, rsa_key) = (
        "Public key type ? (256/128 Bits/secBits), signed using ecdsa-with-SHA256",
        "Public key type ? (2048/112 Bits/secBits), signed using sha256WithRSAEncryption",
    );
    let got = verified_get(&certs, trusting(&certs));
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert_eq!(
        level_lines(&got),
        [
            format!("  Certificate level 0: {ec}"),
            format!("  Certificate level 1: {ec}")
        ]
    );
    let got = verified_get(&certs, |o| {
        o.tls.verify_peer = false;
    });
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert_eq!(level_lines(&got), [format!("  Certificate level 0: {ec}")]);
    // A self-signed RSA certificate, trusted as its own CA.
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name("localhost")).unwrap();
    cert.set_issuer_name(&name("localhost")).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(san).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();
    let ca_file = certs_dir().join("levels-rsa.pem");
    std::fs::write(&ca_file, cert.to_pem().unwrap()).unwrap();
    let rsa = Certs {
        ca_file,
        cert: cert.clone(),
        key: key.clone(),
        ca: cert,
        ca_key: key,
    };
    let got = verified_get(&rsa, trusting(&rsa));
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert_eq!(
        level_lines(&got),
        [format!("  Certificate level 0: {rsa_key}")]
    );
}

/// A GET of `localhost` from a server showing `certs`, with the options
/// `set` makes.
/// Over AWS-LC and BoringSSL, C says no chain by its levels
/// (`infof_certstack` is not built), verified or not.
#[cfg(boringssl_like)]
fn no_certificate_of_the_chain_is_said_by_its_level() {
    let certs = certs("levels", "localhost", &["localhost"]);
    for verify in [true, false] {
        let got = verified_get(&certs, |o| {
            trusting(&certs)(o);
            o.tls.verify_peer = verify;
        });
        assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
        assert!(
            starts(&got, "SSL connection using"),
            "{:#?}",
            got.seen.lines
        );
        assert!(level_lines(&got).is_empty(), "{:#?}", got.seen.lines);
    }
}

fn verified_get(certs: &Certs, set: impl FnOnce(&mut Options)) -> Got {
    let (at, server) = serve(certs);
    let got = get("localhost", at, set);
    server.join().unwrap();
    got
}
