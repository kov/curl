//! The names in the peer's certificate (`ossl_verifyhost`,
//! `ossl_infof_cert`): an alternative name of the host's kind as it
//! matches the host, never a common name; and the subject and issuer as
//! the trace shows them, within C's buffer.

use openssl::asn1::Asn1Type;
use openssl::x509::X509NameBuilder;

use super::*;

pub(crate) const TESTS: &[(&str, fn())] = &[
    (
        "an_address_alternative_name_names_the_address_alone",
        an_address_alternative_name_names_the_address_alone,
    ),
    (
        "a_common_name_alone_names_no_host",
        a_common_name_alone_names_no_host,
    ),
    (
        "a_name_too_long_for_c_s_buffer_is_not_shown",
        a_name_too_long_for_c_s_buffer_is_not_shown,
    ),
    (
        "the_name_is_checked_whether_or_not_the_chain_is",
        the_name_is_checked_whether_or_not_the_chain_is,
    ),
    (
        "the_host_is_named_as_given_in_unicode",
        the_host_is_named_as_given_in_unicode,
    ),
];

/// The libraries of the tests, with the test library that converts a few
/// names in Unicode to their ASCII form.
static IDN_LIBRARIES: Libraries = Libraries {
    tls: Some(Library::Static(&curl_openssl::OPENSSL)),
    idn: Some(&curl_core::idn::FakeIdn),
    ..Libraries::NONE
};

/// A certificate the CA of `certs` issued for `subject`, with the
/// alternative names `san` adds, if any; the server shows it.
fn issued(
    certs: &Certs,
    subject: &X509Name,
    san: Option<&dyn Fn(&mut SubjectAlternativeName)>,
) -> Certs {
    let key = key();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&BigNum::from_u32(3).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(subject).unwrap();
    cert.set_issuer_name(certs.ca.subject_name()).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    if let Some(san) = san {
        let mut names = SubjectAlternativeName::new();
        san(&mut names);
        let ext = names
            .build(&cert.x509v3_context(Some(&certs.ca), None))
            .unwrap();
        cert.append_extension(ext).unwrap();
    }
    cert.sign(&certs.ca_key, MessageDigest::sha256()).unwrap();
    Certs {
        ca_file: certs.ca_file.clone(),
        cert: cert.build(),
        key,
        ca: certs.ca.clone(),
        ca_key: certs.ca_key.clone(),
    }
}

/// A name of entries, each a field and its value as the type says.
fn entries(list: &[(&str, &str, Asn1Type)]) -> X509Name {
    let mut n = X509NameBuilder::new().unwrap();
    for (field, value, kind) in list {
        n.append_entry_by_text_with_type(field, value, *kind)
            .unwrap();
    }
    n.build()
}

/// A verified GET of `host` from a server showing `certs`.
fn verified(certs: &Certs, host: &str) -> Got {
    let (at, server) = serve(certs);
    let got = get(host, at, trusting(certs));
    server.join().unwrap();
    got
}

/// A certificate naming the address 127.0.0.1 names it, said so; it names
/// no host name, and its common name is not looked at.
fn an_address_alternative_name_names_the_address_alone() {
    let ca = certs("ipaddress", "unused", &[]);
    let certs = issued(
        &ca,
        &name("localhost"),
        Some(&|s: &mut SubjectAlternativeName| {
            s.ip("127.0.0.1");
        }),
    );
    let got = verified(&certs, "127.0.0.1");
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(
        said(
            &got,
            "  subjectAltName: \"127.0.0.1\" matches cert's IP address!"
        ),
        "{:#?}",
        got.seen.lines
    );
    let got = verified(&certs, "localhost");
    assert_eq!(got.result, Err(ErrorKind::PeerFailedVerification));
    assert_eq!(
        got.failure,
        b"SSL: no alternative certificate subject name matches target hostname 'localhost'"
    );
    let other = issued(
        &ca,
        &name("localhost"),
        Some(&|s: &mut SubjectAlternativeName| {
            s.ip("127.0.0.2");
        }),
    );
    let got = verified(&other, "127.0.0.1");
    assert_eq!(got.result, Err(ErrorKind::PeerFailedVerification));
    assert_eq!(
        got.failure,
        b"SSL: no alternative certificate subject name matches target IPv4 address '127.0.0.1'"
    );
}

/// A certificate without alternative names names no host, whatever its
/// common names say (RFC 9525): the one the host would match, the last of
/// several, one of another string type, one with a zero byte inside, or
/// an empty one. Each fails as one with alternative names none of which
/// matches.
fn a_common_name_alone_names_no_host() {
    let ca = certs("commonname", "unused", &[]);
    // A BMPString is given as its bytes, UTF-16BE.
    let bmp: String = "localhost".chars().flat_map(|c| ['\0', c]).collect();
    for subject in [
        entries(&[("CN", "localhost", Asn1Type::UTF8STRING)]),
        entries(&[("CN", &bmp, Asn1Type::BMPSTRING)]),
        entries(&[
            ("CN", "elsewhere", Asn1Type::UTF8STRING),
            ("CN", "localhost", Asn1Type::PRINTABLESTRING),
        ]),
        entries(&[("CN", "localhost\0.example", Asn1Type::UTF8STRING)]),
        entries(&[("CN", "", Asn1Type::UTF8STRING)]),
    ] {
        let got = verified(&issued(&ca, &subject, None), "localhost");
        assert_eq!(
            got.result,
            Err(ErrorKind::PeerFailedVerification),
            "{:#?}",
            got.seen.lines
        );
        assert_eq!(
            got.failure,
            b"SSL: no alternative certificate subject name matches target hostname 'localhost'"
        );
        assert!(
            said(&got, " subjectAltName does not match hostname localhost"),
            "{:#?}",
            got.seen.lines
        );
    }
}

/// The subject and issuer lines (`x509_name_oneline`) hold a name that,
/// with its zero byte, fits C's 2048 bytes: a subject that does not is
/// shown as `[NONE]`, an issuer that does not fails a verbose transfer
/// (100) and no other; an empty one is shown empty.
fn a_name_too_long_for_c_s_buffer_is_not_shown() {
    let ca = certs("longname", "unused", &[]);
    let localhost = |s: &mut SubjectAlternativeName| {
        s.dns("localhost");
    };
    // `1.2.3.4=` and the value.
    let long = |len: usize| "x".repeat(len - "1.2.3.4=".len());
    let at_most = long(2047);
    let subject = entries(&[("1.2.3.4", &at_most, Asn1Type::UTF8STRING)]);
    let got = verified(&issued(&ca, &subject, Some(&localhost)), "localhost");
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    // Shown, as far as the trace's line holds it (C's `infof` cuts it).
    assert!(
        starts(&got, "  subject: 1.2.3.4=xxxxxxxx"),
        "{:#?}",
        got.seen.lines
    );
    let subject = entries(&[("1.2.3.4", &long(2048), Asn1Type::UTF8STRING)]);
    let got = verified(&issued(&ca, &subject, Some(&localhost)), "localhost");
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(said(&got, "  subject: [NONE]"), "{:#?}", got.seen.lines);
    let got = verified(
        &issued(
            &ca,
            &X509NameBuilder::new().unwrap().build(),
            Some(&localhost),
        ),
        "localhost",
    );
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(said(&got, "  subject:"), "{:#?}", got.seen.lines);
    // An issuer of that length: a CA of its own, written to be trusted.
    let issuer = entries(&[("1.2.3.4", &long(2048), Asn1Type::UTF8STRING)]);
    let mut long_ca = X509::builder().unwrap();
    long_ca.set_version(2).unwrap();
    long_ca
        .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    long_ca.set_subject_name(&issuer).unwrap();
    long_ca.set_issuer_name(&issuer).unwrap();
    long_ca.set_pubkey(&ca.ca_key).unwrap();
    long_ca
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    long_ca
        .set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    long_ca
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    long_ca.sign(&ca.ca_key, MessageDigest::sha256()).unwrap();
    let long_ca = long_ca.build();
    let ca_file = certs_dir().join("longname-issuer-ca.pem");
    std::fs::write(&ca_file, long_ca.to_pem().unwrap()).unwrap();
    let by_long = Certs {
        ca_file,
        ca: long_ca,
        ..issued(&ca, &name("localhost"), Some(&localhost))
    };
    let by_long = issued(&by_long, &name("localhost"), Some(&localhost));
    let got = verified(&by_long, "localhost");
    assert_eq!(
        got.result,
        Err(ErrorKind::TooLarge),
        "{:#?}",
        got.seen.lines
    );
    // A transfer that is not verbose prints no names, and so the issuer
    // does not fail it, as C prints them only when verbose.
    let (at, server) = serve(&by_long);
    let got = get("localhost", at, |o| {
        trusting(&by_long)(o);
        o.output.verbose = false;
    });
    server.join().unwrap();
    assert_eq!(got.result, Ok(()));
}

/// Each pair of `CURLOPT_SSL_VERIFYPEER` and `CURLOPT_SSL_VERIFYHOST`: a
/// certificate naming another host fails wherever the name is checked,
/// the chain checked or not, and passes where it is not; one naming the
/// host passes under all four. Unverified, the chain is one the transfer
/// does not trust.
fn the_name_is_checked_whether_or_not_the_chain_is() {
    let right = certs("pair-right", "localhost", &["localhost"]);
    let wrong = self::certs("pair-wrong", "elsewhere.example", &["elsewhere.example"]);
    let untrusted = self::certs("pair-untrusted", "x", &["x"]);
    for (verify_peer, verify_host) in [(true, true), (true, false), (false, true), (false, false)] {
        for (certs, named) in [(&right, true), (&wrong, false)] {
            let (at, server) = serve(certs);
            let got = get("localhost", at, |o| {
                let trusted = if verify_peer { certs } else { &untrusted };
                trusting(trusted)(o);
                o.tls.verify_peer = verify_peer;
                o.tls.verify_host = verify_host;
            });
            server.join().unwrap();
            let case = (verify_peer, verify_host, named);
            if named || !verify_host {
                assert_eq!(got.result, Ok(()), "{case:?}: {:#?}", got.seen.lines);
                assert_eq!(got.seen.body, BODY, "{case:?}");
            } else {
                assert_eq!(
                    got.result,
                    Err(ErrorKind::PeerFailedVerification),
                    "{case:?}: {:#?}",
                    got.seen.lines
                );
                assert_eq!(
                    got.failure,
                    b"SSL: no alternative certificate subject name matches target hostname 'localhost'",
                    "{case:?}"
                );
            }
        }
    }
}

/// The lines about the host's name name it as the application did, a name
/// in Unicode as given, while the certificate's names are matched against
/// its ASCII form (`user_hostname`, `hostname`), as C's do.
fn the_host_is_named_as_given_in_unicode() {
    let ca = certs("idn", "unused", &[]);
    let get = |certs: &Certs| {
        let (at, server) = serve(certs);
        let mut m = multi(try_box(SystemClock::new()).unwrap());
        let resolve = format!("xn--4cab6c.test:{}:127.0.0.1", at.port());
        let got = get_using(
            &mut m,
            &IDN_LIBRARIES,
            "https",
            "åäö.test",
            at,
            |o| {
                trusting(certs)(o);
                o.resolve.set([resolve.as_bytes()]).unwrap();
            },
            false,
        );
        server.join().unwrap();
        got
    };
    let named = issued(
        &ca,
        &name("xn--4cab6c.test"),
        Some(&|s: &mut SubjectAlternativeName| {
            s.dns("xn--4cab6c.test");
        }),
    );
    let got = get(&named);
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(
        said(
            &got,
            "  subjectAltName: \"åäö.test\" matches cert's \"xn--4cab6c.test\""
        ),
        "{:#?}",
        got.seen.lines
    );
    let other = issued(
        &ca,
        &name("localhost"),
        Some(&|s: &mut SubjectAlternativeName| {
            s.dns("localhost");
        }),
    );
    let got = get(&other);
    assert_eq!(got.result, Err(ErrorKind::PeerFailedVerification));
    assert!(
        said(&got, " subjectAltName does not match hostname åäö.test"),
        "{:#?}",
        got.seen.lines
    );
    assert_eq!(
        got.failure,
        "SSL: no alternative certificate subject name matches target hostname 'åäö.test'"
            .as_bytes()
    );
}
