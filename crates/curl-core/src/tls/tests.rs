use super::pin::{self, Pin};
use super::*;
use crate::auth::gate::SameOrigin;
use crate::options::{
    CaSetting, ColdGroup as _, Ech, EchMode, EchWord, SslOptions, TlsMaxVersion, TlsMinVersion,
};

pub(super) fn identity(change: impl FnOnce(&mut TlsIdentity)) -> TlsIdentity {
    let ca_defaults = CaDefaults {
        file: Some("/default/ca.pem"),
        path: None,
        system: SystemStore::Asked,
    };
    let first = crate::tls::TlsOrigin::First;
    let mut id = TlsIdentity::for_tests(true, true, TlsOptions::NONE, ca_defaults, first);
    change(&mut id);
    id
}

fn text(t: &str) -> Option<Vec<u8>> {
    Some(t.as_bytes().to_vec())
}

/// unit3303: a client's certificate, key, password and types; the same
/// again matches, and another password, key, key type or certificate
/// type each does not, until it is put back.
#[test]
fn unit3303_client_identity() {
    let client = |i: &mut TlsIdentity| {
        i.options.cert = text("client.pem");
        i.options.key = text("client.key");
        i.options.key_password = text("secret");
        i.options.cert_type = text("PEM");
        i.options.key_type = text("PEM");
    };
    let base = identity(client);
    assert_eq!(base, identity(client), "identical");
    type Change = fn(&mut TlsIdentity);
    let changes: [(&str, Change); 4] = [
        ("key_password", |i| i.options.key_password = text("wrong")),
        ("key", |i| i.options.key = text("other.key")),
        ("key_type", |i| i.options.key_type = text("DER")),
        ("cert_type", |i| i.options.cert_type = text("P12")),
    ];
    for (name, change) in changes {
        let mut changed = identity(client);
        change(&mut changed);
        assert_ne!(base, changed, "{name}");
        client(&mut changed);
        assert_eq!(base, changed, "{name} put back");
    }
}

/// A change to each setting `match_ssl_primary_config` compares, by name.
pub(super) fn every_change() -> &'static [(&'static str, Change)] {
    &[
        ("verify_peer", |i| i.verify_peer = false),
        ("verify_host", |i| i.verify_host = false),
        ("min_version", |i| {
            i.options.min_version = TlsMinVersion::Tls1_3
        }),
        ("max_version", |i| {
            i.options.max_version = TlsMaxVersion::Default
        }),
        ("ssl_options", |i| {
            i.options.ssl_options = SslOptions::NO_REVOKE
        }),
        ("verify_status", |i| i.options.verify_status = true),
        ("ca_file", |i| i.options.ca_file = CaSetting::Unset),
        ("ca_path", |i| {
            i.options.ca_path = CaSetting::Given(b"/etc/ssl/certs".to_vec());
        }),
        ("ca_blob", |i| {
            i.options.ca_blob = CaSetting::Given(b"pem".to_vec())
        }),
        ("crl_file", |i| i.options.crl_file = text("crl")),
        ("issuer_cert", |i| i.options.issuer_cert = text("issuer")),
        ("issuer_cert_blob", |i| {
            i.options.issuer_cert_blob = text("i")
        }),
        ("cert", |i| i.options.cert = text("client.crt")),
        ("cert_blob", |i| i.options.cert_blob = text("c")),
        ("cert_type", |i| i.options.cert_type = text("DER")),
        ("key", |i| i.options.key = text("client.key")),
        ("key_blob", |i| i.options.key_blob = text("k")),
        ("key_type", |i| i.options.key_type = text("PEM")),
        ("key_password", |i| i.options.key_password = text("secret")),
        ("ciphers", |i| i.options.ciphers = text("AES128-SHA")),
        ("tls13_ciphers", |i| {
            i.options.tls13_ciphers = text("TLS_AES_128_GCM_SHA256")
        }),
        ("curves", |i| i.options.curves = text("X25519")),
        ("signature_algorithms", |i| {
            i.options.signature_algorithms = text("ed25519");
        }),
        ("pinned_key", |i| {
            i.options.pinned_key = text("sha256//AAAA")
        }),
        ("ech mode", |i| i.options.ech.mode = EchMode::Grease),
        ("ech config", |i| i.options.ech.config = text("AEv+DQ==")),
        ("ech public name", |i| {
            i.options.ech.public_name = text("public.example")
        }),
    ]
}

/// The settings a proxy's TLS never has, which no change to tells two
/// proxies' apart (`Curl_ssl_filter_config_tmp_init` sets them for the
/// origin alone; `Curl_ssl_conn_config_init` turns ECH off).
const NOT_A_PROXY_S: [&str; 5] = [
    "curves",
    "signature_algorithms",
    "ech mode",
    "ech config",
    "ech public name",
];

/// Two identities match only if every setting does, as
/// `match_ssl_primary_config` compares them: a change to any one makes
/// a connection serve no transfer that has the other.
#[test]
fn every_setting_tells_two_identities_apart() {
    let plain = identity(|_| {});
    assert_eq!(plain, identity(|_| {}));
    for (name, change) in every_change() {
        let changed = identity(change);
        assert_ne!(plain, changed, "{name}");
        assert_ne!(changed, plain, "{name}");
        assert_eq!(changed, identity(change), "{name}");
    }
}

/// Two clients whose certificate or key is named alike and comes from
/// different engines are two identities, a proxy's told by the origin's
/// engine, which it uses; with neither, the engine tells none apart.
#[test]
fn the_engine_an_identity_comes_from_tells_it_apart() {
    type Give = fn(&mut TlsOptions);
    let gives: [Give; 4] = [
        |o| o.cert = text("id"),
        |o| o.cert_blob = text("id"),
        |o| o.key = text("id"),
        |o| o.key_blob = text("id"),
    ];
    let from = |give: Option<Give>, engine: Option<&str>| {
        identity(|i| {
            if let Some(give) = give {
                give(&mut i.options);
            }
            i.options.engine = engine.and_then(text);
        })
    };
    for give in gives {
        let one = from(Some(give), Some("one"));
        assert_eq!(one, from(Some(give), Some("one")));
        assert_ne!(one, from(Some(give), Some("two")));
        assert_ne!(one, from(Some(give), None));
        // An HTTPS proxy's client, from the origin's engine.
        let tls = handle(&from(Some(give), None));
        let origins = ["one", "two"].map(|engine| from(None, Some(engine)).options);
        let views = [0, 1].map(|i| TlsView::proxy(&tls, &origins[i], one.ca_defaults));
        assert!(!views[0].same(&views[1]));
        assert!(views[0].same(&views[0].made().expect("memory").view()));
        assert!(!views[1].same(&views[0].made().expect("memory").view()));
    }
    assert_eq!(from(None, Some("one")), from(None, Some("two")));
}

/// The options of a handle that has `id`'s settings.
fn handle(id: &TlsIdentity) -> Tls {
    let mut tls = Tls::NONE;
    tls.verify_peer = id.verify_peer;
    tls.verify_host = id.verify_host;
    *tls.options.make_mut().expect("memory") = id.options.try_clone().expect("memory");
    tls
}

/// A transfer's settings, unmade, compare as the identity made of them
/// does: the one made is equal to them, and every other change tells
/// them apart as it tells two identities apart. Comparing a connection
/// with a transfer and comparing two connections are one comparison.
#[test]
fn a_transfer_s_settings_compare_as_the_identity_made_of_them() {
    let unchanged: (&str, Change) = ("nothing", |_| {});
    let all: Vec<(&str, Change)> = std::iter::once(unchanged)
        .chain(every_change().iter().copied())
        .collect();
    let handles: Vec<(&str, TlsIdentity, Tls)> = all
        .iter()
        .map(|(name, change)| {
            let id = identity(change);
            let tls = handle(&id);
            (*name, id, tls)
        })
        .collect();
    for (name, id, tls) in &handles {
        let view = TlsView::of(tls, id.ca_defaults).first(SameOrigin::testing());
        let made = view.made().expect("memory");
        assert_eq!(*made, *id, "{name}: made as the handle has it");
        assert!(made.view().same(&view), "{name}: made, then seen");
        assert!(view.same(&made.view()), "{name}: seen, then made");
        for (other, other_id, other_tls) in &handles {
            let theirs = TlsView::of(other_tls, other_id.ca_defaults).first(SameOrigin::testing());
            assert_eq!(view.same(&theirs), name == other, "{name} against {other}");
            assert_eq!(
                made.view().same(&theirs),
                name == other,
                "{name} made, {other}"
            );
        }
    }
}

/// An HTTPS proxy's settings compare as the identity made of them: every
/// change to the proxy's options tells two apart, but for the curves,
/// signature algorithms and ECH, which a proxy's TLS never has; and the
/// origin's options, of which it takes only what C keeps on the handle,
/// tell none apart.
#[test]
fn a_proxy_s_settings_compare_as_its_identity_but_for_what_it_never_has() {
    let origin = TlsOptions::NONE;
    let base_id = identity(|_| {});
    let base_tls = handle(&base_id);
    let base = TlsView::proxy(&base_tls, &origin, base_id.ca_defaults);
    assert!(base.same(&base.made().expect("memory").view()));
    for (name, change) in every_change() {
        let id = identity(change);
        let tls = handle(&id);
        let view = TlsView::proxy(&tls, &origin, id.ca_defaults);
        let made = view.made().expect("memory");
        assert!(made.view().same(&view), "{name}: made, then seen");
        assert!(view.same(&made.view()), "{name}: seen, then made");
        let never = NOT_A_PROXY_S.contains(name);
        assert_eq!(view.same(&base), never, "{name}");
        assert_eq!(made.view().same(&base), never, "{name} made");
        // Made without what it never has: a proxy's identity is one
        // with none of them.
        assert_eq!(made.options.curves, None, "{name}");
        assert_eq!(made.options.signature_algorithms, None, "{name}");
        assert_eq!(made.options.ech, Ech::NONE, "{name}");
    }
    type OriginChange = fn(&mut TlsOptions);
    let handle_wide: [(&str, OriginChange); 5] = [
        ("alpn", |o| o.alpn = false),
        ("ca_cache", |o| {
            o.ca_cache = crate::options::CaCache::Forever
        }),
        ("engine", |o| o.engine = text("pkcs11")),
        ("engine_default", |o| o.engine_default = true),
        ("session_cache", |o| o.session_cache = false),
    ];
    for (name, change) in handle_wide {
        let mut theirs = TlsOptions::NONE;
        change(&mut theirs);
        assert_ne!(theirs, origin, "{name} changes the origin's");
        let view = TlsView::proxy(&base_tls, &theirs, base_id.ca_defaults);
        assert!(view.same(&base), "{name}");
        let made = view.made().expect("memory");
        assert!(made.view().same(&base), "{name} made");
        // Taken from the origin's.
        assert_eq!(made.options.alpn, theirs.alpn, "{name}");
        assert_eq!(made.options.ca_cache, theirs.ca_cache, "{name}");
        assert_eq!(made.options.engine, theirs.engine, "{name}");
        assert_eq!(made.options.engine_default, theirs.engine_default, "{name}");
        assert_eq!(made.options.session_cache, theirs.session_cache, "{name}");
    }
}

/// The settings of the client's own identity, which only the first
/// origin is given (`Curl_ssl_filter_config_tmp_init`).
const FIRST_ORIGIN_S: [&str; 11] = [
    "cert",
    "cert_blob",
    "cert_type",
    "key",
    "key_blob",
    "key_type",
    "key_password",
    "pinned_key",
    "ech mode",
    "ech config",
    "ech public name",
];

/// The TLS to an origin not the first compares as the identity made for
/// it, which has none of the client's own identity: a change to one of
/// those tells two such apart no more, and the first origin's, which has
/// them, from neither; the rest of the settings still do. A certificate
/// the system picks is asked for to the first origin alone, the option
/// itself compared whole as C compares `ssl_options`.
#[test]
fn another_origin_s_tls_has_none_of_the_client_s_identity() {
    let base_id = identity(|_| {});
    let base_tls = handle(&base_id);
    // Made without the gate's word, a view is another origin's.
    let base = TlsView::of(&base_tls, base_id.ca_defaults);
    assert!(base.same(&base.made().expect("memory").view()));
    for (name, change) in every_change() {
        let id = identity(change);
        let tls = handle(&id);
        let view = TlsView::of(&tls, id.ca_defaults);
        let first = view.first(SameOrigin::testing());
        let made = view.made().expect("memory");
        assert_eq!(made.origin, TlsOrigin::Other, "{name}");
        assert!(made.view().same(&view), "{name}: made, then seen");
        assert!(view.same(&made.view()), "{name}: seen, then made");
        let left_out = FIRST_ORIGIN_S.contains(name);
        assert_eq!(view.same(&base), left_out, "{name}");
        assert_eq!(made.view().same(&base), left_out, "{name} made");
        assert_eq!(first.same(&view), !left_out, "{name}: the first's");
        // Made without them: what a library is handed has none.
        let o = &made.options;
        assert_eq!(o.cert, None, "{name}");
        assert_eq!(o.cert_blob, None, "{name}");
        assert_eq!(o.cert_type, None, "{name}");
        assert_eq!(o.key, None, "{name}");
        assert_eq!(o.key_blob, None, "{name}");
        assert_eq!(o.key_type, None, "{name}");
        assert_eq!(o.key_password, None, "{name}");
        assert_eq!(o.pinned_key, None, "{name}");
        assert_eq!(o.ech, Ech::NONE, "{name}");
    }
    let auto = identity(|i| i.options.ssl_options = SslOptions::AUTO_CLIENT_CERT);
    let auto_tls = handle(&auto);
    let other = TlsView::of(&auto_tls, auto.ca_defaults);
    let first = other.first(SameOrigin::testing());
    assert!(first.made().expect("memory").auto_client_cert());
    let made = other.made().expect("memory");
    assert!(!made.auto_client_cert(), "not to another origin");
    assert_eq!(made.options.ssl_options, SslOptions::AUTO_CLIENT_CERT);
    assert!(!first.same(&other), "the first's asks for it");
    assert!(!other.same(&base), "the option compared whole");
}

/// The lists and the formats match in any case (`curl_strequal`); the
/// paths, the keys and the password only exactly (`Curl_safecmp`,
/// `Curl_timestrcmp`).
#[test]
fn lists_match_in_any_case_and_paths_exactly() {
    let lists = identity(|i| {
        i.options.ciphers = text("aes128-sha");
        i.options.tls13_ciphers = text("tls_aes_128_gcm_sha256");
        i.options.curves = text("x25519");
        i.options.signature_algorithms = text("ED25519");
        i.options.cert_type = text("der");
        i.options.key_type = text("pem");
    });
    let shouted = identity(|i| {
        i.options.ciphers = text("AES128-SHA");
        i.options.tls13_ciphers = text("TLS_AES_128_GCM_SHA256");
        i.options.curves = text("X25519");
        i.options.signature_algorithms = text("ed25519");
        i.options.cert_type = text("DER");
        i.options.key_type = text("PEM");
    });
    assert_eq!(lists, shouted);
    let paths = |t: &str| {
        identity(|i| {
            i.options.ca_file = CaSetting::Given(t.as_bytes().to_vec());
            i.options.key = text(t);
        })
    };
    assert_ne!(paths("/certs/ca.pem"), paths("/certs/CA.pem"));
    let password = |t: &str| identity(|i| i.options.key_password = text(t));
    assert_ne!(password("secret"), password("SECRET"));
    assert_ne!(password("secret"), password("secre"));
    assert_eq!(password("secret"), password("secret"));
}

/// The CA file and path compare as they apply: a transfer that names
/// the library's default file matches one that keeps the default, as in
/// C, which copies the default into the setting; one that sets none
/// matches neither. Defaults the library does not have resolve to none.
/// Where the library makes the system's store the default, naming a file
/// turns it off, and the two do not match (`native_ca_store`).
#[test]
fn the_ca_default_compares_as_the_file_it_names() {
    for system in [SystemStore::Asked, SystemStore::Default, SystemStore::Own] {
        let with = |change: Change| {
            identity(|i| {
                i.ca_defaults.system = system;
                change(i);
            })
        };
        let by_default = system == SystemStore::Default;
        let kept = with(|_| {});
        let named = with(|i| i.options.ca_file = CaSetting::Given(b"/default/ca.pem".to_vec()));
        let none = with(|i| i.options.ca_file = CaSetting::Unset);
        assert_eq!(kept == named, !by_default, "{system:?}");
        assert_ne!(kept, none);
        assert_ne!(named, none);
        assert_eq!(kept.ca_file(), Some(&b"/default/ca.pem"[..]));
        assert_eq!(none.ca_file(), None);
        // No default path: keeping it is having none.
        let no_path = with(|i| i.options.ca_path = CaSetting::Unset);
        assert_eq!(kept == no_path, !by_default, "{system:?}");
        assert_eq!(kept.ca_path(), None);
        let other_default = with(|i| i.ca_defaults.file = Some("/other/ca.pem"));
        assert_ne!(kept, other_default);
    }
}

/// The system's store is used where asked for, or, by a library that
/// makes it the default, where the transfer names no file, directory or
/// blob of its own, naming none counting as naming one (`custom_cafile`,
/// `custom_cablob`). A library whose own store it is sets no default
/// (C's `!= CURLSSLBACKEND_SCHANNEL`).
#[test]
fn the_native_store_is_the_default_only_where_no_ca_is_named() {
    let of = |system| identity(|i| i.ca_defaults.system = system);
    assert!(of(SystemStore::Default).native_ca_store());
    assert!(!of(SystemStore::Asked).native_ca_store());
    assert!(!of(SystemStore::Own).native_ca_store());
    for system in [SystemStore::Asked, SystemStore::Default, SystemStore::Own] {
        let asked = identity(|i| {
            i.ca_defaults.system = system;
            i.options.ssl_options = SslOptions::NATIVE_CA;
        });
        assert!(asked.native_ca_store(), "{system:?}");
    }
    let named: [Change; 5] = [
        |i| i.options.ca_file = CaSetting::Given(b"/certs/ca.pem".to_vec()),
        |i| i.options.ca_file = CaSetting::Unset,
        |i| i.options.ca_path = CaSetting::Given(b"/certs".to_vec()),
        |i| i.options.ca_blob = CaSetting::Given(b"PEM".to_vec()),
        |i| i.options.ca_blob = CaSetting::Unset,
    ];
    for change in named {
        let id = identity(|i| {
            i.ca_defaults.system = SystemStore::Default;
            change(i);
        });
        assert!(!id.native_ca_store());
    }
}

/// A blob set to nothing holds no certificates, as one never set, so the
/// two match where that is all they differ by; but where the library
/// makes the system's store the default, one uses it and the other does
/// not, and they do not match (`match_ssl_primary_config`'s
/// `native_ca_store`).
#[test]
fn a_blob_set_to_nothing_matches_one_never_set_unless_the_store_differs() {
    for system in [SystemStore::Asked, SystemStore::Default, SystemStore::Own] {
        let never = identity(|i| i.ca_defaults.system = system);
        let nothing = identity(|i| {
            i.ca_defaults.system = system;
            i.options.ca_blob = CaSetting::Unset;
        });
        assert_eq!(nothing.ca_blob(), None);
        assert_eq!(
            never == nothing,
            system != SystemStore::Default,
            "{system:?}"
        );
    }
}

pub(super) type Change = fn(&mut TlsIdentity);

/// Whether ALPN is offered is the handle's, not the connection's: C
/// matches no connection by it.
#[test]
fn alpn_does_not_tell_identities_apart() {
    assert_eq!(identity(|i| i.options.alpn = false), identity(|_| {}));
}

/// A transfer's identity is its options', copied, so a change to the
/// options after does not change a connection made with it.
#[test]
fn an_identity_copies_the_options() {
    let mut tls = Tls::default();
    tls.options.make_mut().unwrap().ca_blob = CaSetting::Given(b"pem".to_vec());
    let id = TlsIdentity::of(&tls, CaDefaults::NONE).unwrap();
    tls.options.make_mut().unwrap().ca_blob = CaSetting::Given(b"other".to_vec());
    tls.verify_peer = false;
    assert_eq!(id.options.ca_blob, CaSetting::Given(b"pem".to_vec()));
    assert!(id.verify_peer);
}

/// A copy of a handle's options (`curl_easy_duphandle`) keeps its TLS
/// settings: the verify bits, the options few transfers set, and each CA
/// setting as it was, named, none or the default.
#[test]
fn a_copy_of_the_options_keeps_the_tls_settings() {
    let mut o = crate::options::Options::default();
    o.tls.verify_peer = false;
    o.tls.verify_host = false;
    let tls = o.tls.options.make_mut().unwrap();
    tls.ca_file = CaSetting::Given(b"/certs/ca.pem".to_vec());
    tls.ca_path = CaSetting::Unset;
    tls.ssl_options = SslOptions::NO_REVOKE;
    tls.key_password = text("secret");
    let copy = o.try_clone().unwrap();
    assert!(!copy.tls.verify_peer);
    assert!(!copy.tls.verify_host);
    assert_eq!(*copy.tls.options, *o.tls.options);
    assert_eq!(
        copy.tls.options.ca_file,
        CaSetting::Given(b"/certs/ca.pem".to_vec())
    );
    assert_eq!(copy.tls.options.ca_path, CaSetting::Unset);
    // One left at the default stays the default.
    let kept = crate::options::Options::default().try_clone().unwrap();
    assert_eq!(kept.tls.options.ca_file, CaSetting::Default);
    assert!(kept.tls.verify_peer && kept.tls.verify_host);
}

/// The bits of `CURLOPT_SSL_OPTIONS` are a set: each one apart from the
/// others and from none, and a set holds what was put in it.
#[test]
fn ssl_options_are_sets() {
    use SslOptions as S;
    let bits = [
        S::ALLOW_BEAST,
        S::NO_REVOKE,
        S::NO_PARTIALCHAIN,
        S::REVOKE_BEST_EFFORT,
        S::NATIVE_CA,
        S::AUTO_CLIENT_CERT,
        S::EARLYDATA,
    ];
    assert!(S::NONE.contains(S::NONE));
    for (i, &a) in bits.iter().enumerate() {
        assert!(a.contains(a), "{i}");
        assert!(a.contains(S::NONE), "{i}");
        assert!(!S::NONE.contains(a), "{i}");
        assert_eq!(a | a, a, "{i}");
        assert_eq!(a | S::NONE, a, "{i}");
        for (j, &b) in bits.iter().enumerate().filter(|&(j, _)| j != i) {
            assert!(!a.contains(b), "{i} {j}");
            let both = a | b;
            assert!(both.contains(a) && both.contains(b), "{i} {j}");
            assert!(!a.contains(both), "{i} {j}");
        }
    }
}

/// The ALPN offer as the handshake puts it on the wire, each name after
/// its length (`Curl_alpn_to_proto_buf`), and as C traces it, the names
/// between commas (`Curl_alpn_to_proto_str`); with ALPN off, none.
#[test]
fn an_alpn_offer_is_put_as_c_puts_it() {
    assert_eq!(Alpn::None.wire(), b"");
    assert_eq!(Alpn::None.offer(), None);
    assert_eq!(Alpn::Http11.wire(), b"\x08http/1.1");
    assert_eq!(Alpn::Http11.offer(), Some("http/1.1"));
    assert_eq!(Alpn::Http10.wire(), b"\x08http/1.0\x08http/1.1");
    assert_eq!(Alpn::Http10.offer(), Some("http/1.0,http/1.1"));
    // QUIC's, as C's ngtcp2 filter offers it: HTTP/3 alone, by both
    // names, and only `h3` taken as its choice.
    assert_eq!(Alpn::H3.wire(), b"\x02h3\x05h3-29");
    assert!(Alpn::H3.offers(Chosen::H3));
    assert!(!Alpn::H3.offers(Chosen::H2));
    assert!(!Alpn::H2Http11.offers(Chosen::H3));
    assert_eq!(Chosen::named(b"h3"), Some(Chosen::H3));
    assert_eq!(Chosen::H3.wire(), b"\x02h3");
}

/// A session is an HTTPS proxy's when its layer is the TLS to an HTTPS
/// proxy or the QUIC to an HTTP/3 one (`Curl_ssl_cf_is_proxy`), and the
/// origin's otherwise: what OpenSSL's verbose lines call its certificate.
#[test]
fn a_session_is_a_proxy_s_as_its_layer_is() {
    let identity = TryArc::try_new(identity(|_| {})).unwrap();
    let origin = Peer::new(
        crate::proto::http::HTTPS,
        b"example.com".to_vec(),
        443,
        None,
    );
    let peer =
        SessionPeer::new(&identity, &origin, None, &"test", crate::conn::Dial::Stream).unwrap();
    let mut notes = Notes::default();
    let mut own = OwnSessions::default();
    for component in Component::ALL {
        let cx = TlsCx::new(&mut notes, component, &peer, &mut own);
        let proxy = matches!(component, Component::SslProxy | Component::H3Proxy);
        assert_eq!(cx.for_proxy(), proxy, "{component:?}");
    }
}

/// The names an offer holds come out one by one, in its order, for the
/// libraries that take them so.
#[test]
fn an_offer_s_names_come_in_its_order() {
    let names = |a: Alpn| a.names().map(<[u8]>::to_vec).collect::<Vec<_>>();
    assert!(names(Alpn::None).is_empty());
    assert_eq!(
        names(Alpn::H2Http11),
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert_eq!(
        names(Alpn::Http10),
        [b"http/1.0".to_vec(), b"http/1.1".to_vec()]
    );
    assert_eq!(names(Alpn::H3), [b"h3".to_vec(), b"h3-29".to_vec()]);
}

/// SNI names a host in lower case without its trailing dot, and no
/// address, nor a name of 64 KiB or more (`Curl_ssl_peer_init`).
#[test]
fn sni_names_a_host_in_lower_case_without_its_dot() {
    assert_eq!(
        sni(b"WWW.Example.COM.", TlsPeerKind::Name).unwrap(),
        Some(b"www.example.com".to_vec())
    );
    assert_eq!(sni(b"127.0.0.1", TlsPeerKind::Ipv4).unwrap(), None);
    assert_eq!(sni(b"::1", TlsPeerKind::Ipv6).unwrap(), None);
    let long = vec![b'a'; usize::from(u16::MAX)];
    assert_eq!(sni(&long, TlsPeerKind::Name).unwrap(), None);
    let fits = vec![b'a'; usize::from(u16::MAX) - 1];
    assert_eq!(sni(&fits, TlsPeerKind::Name).unwrap(), Some(fits.clone()));
}

/// What the peer chose is said as C says it, and refused where it may
/// not be: a protocol asked for alone must be chosen again, and a name
/// with a zero byte is none.
#[test]
fn the_protocol_chosen_is_said_and_refused_as_c_does() {
    let id = TryArc::try_new(identity(|_| {})).unwrap();
    let run = |offer: Alpn, asked: Option<&[u8]>, chosen: &[u8]| {
        let mut notes = Notes::default();
        let r = TlsCx::testing(&id, b"example.com", &mut notes, |_, cx| {
            alpn_negotiated(cx, offer, asked, chosen)
        });
        (r, notes.0)
    };
    let (r, notes) = run(Alpn::H2Http11, None, b"h2");
    assert_eq!(r, Ok(Some(Chosen::H2)));
    assert_eq!(notes, ["info: ALPN: server accepted h2"]);
    let (r, notes) = run(Alpn::H2Http11, None, b"");
    assert_eq!(r, Ok(None));
    assert_eq!(
        notes,
        ["info: ALPN: server did not agree on a protocol. Uses default."]
    );
    let (r, notes) = run(Alpn::H2Http11, None, b"h\0");
    assert_eq!(r, Err(ErrorKind::SslConnectError));
    assert_eq!(
        notes,
        [
            "fail: SslConnectError: ALPN: server selected protocol contains NUL. Refusing to continue."
        ]
    );
    let (r, notes) = run(Alpn::H2Http11, Some(b"h2"), b"h2");
    assert_eq!(r, Ok(Some(Chosen::H2)));
    assert_eq!(notes, ["info: ALPN: server confirmed to use 'h2'"]);
    // A name this build does not speak, of an offer the application
    // made, is accepted, and none to speak.
    let (r, notes) = run(Alpn::None, None, b"spdy/3");
    assert_eq!(r, Ok(None));
    assert_eq!(notes, ["info: ALPN: server accepted spdy/3"]);
    let (r, notes) = run(Alpn::H2Http11, Some(b"h2"), b"http/1.1");
    assert_eq!(r, Err(ErrorKind::SslConnectError));
    assert_eq!(
        notes,
        [
            "fail: SslConnectError: ALPN: asked for 'h2' from previous session, but server selected 'http/1.1'. Refusing to continue."
        ]
    );
    let (r, notes) = run(Alpn::H2Http11, Some(b"h2"), b"");
    assert_eq!(r, Err(ErrorKind::SslConnectError));
    assert_eq!(
        notes,
        [
            "fail: SslConnectError: ALPN: asked for 'h2' from previous session, but server did not confirm it. Refusing to continue."
        ]
    );
}

/// A choice outside the offer is refused, whether the library checked it
/// or not. C takes the library's word, and speaks what was chosen.
#[test]
fn a_protocol_not_offered_is_refused() {
    let id = TryArc::try_new(identity(|_| {})).unwrap();
    let run = |offer: Alpn, chosen: &[u8]| {
        let mut notes = Notes::default();
        let r = TlsCx::testing(&id, b"example.com", &mut notes, |_, cx| {
            alpn_negotiated(cx, offer, None, chosen)
        });
        (r, notes.0)
    };
    for (offer, chosen) in [
        (Alpn::Http11, &b"h2"[..]),
        (Alpn::Http11, b"h3"),
        (Alpn::Http11, b"http/1.0"),
        (Alpn::H2Http11, b"h3"),
        (Alpn::H2Http11, b"spdy/3"),
        (Alpn::H2, b"http/1.1"),
        (Alpn::H3, b"h2"),
    ] {
        let (r, notes) = run(offer, chosen);
        assert_eq!(r, Err(ErrorKind::SslConnectError), "{offer:?}");
        let name = str::from_utf8(chosen).unwrap();
        let why = format!(
            "fail: SslConnectError: ALPN: server selected '{name}', which was not offered. \
             Refusing to continue."
        );
        assert_eq!(notes, [why]);
    }
    assert_eq!(run(Alpn::Http10, b"http/1.1").0, Ok(Some(Chosen::Http11)));
    assert_eq!(run(Alpn::Http10, b"http/1.0").0, Ok(Some(Chosen::Http10)));
    assert_eq!(run(Alpn::H3, b"h3").0, Ok(Some(Chosen::H3)));
    // Offered as C's HTTP/3 offers it, and not spoken.
    assert_eq!(run(Alpn::H3, b"h3-29").0, Ok(None));
}

/// A C string is the bytes and one zero after them, read back up to the
/// first zero, as C reads it.
#[test]
fn a_c_string_ends_in_one_zero() {
    assert_eq!(c_string(b"name"), Ok(b"name\0".to_vec()));
    assert_eq!(c_string(b""), Ok(b"\0".to_vec()));
    let made = c_string(b"na\0me").unwrap();
    assert_eq!(made, b"na\0me\0");
    assert_eq!(as_c(&made).to_bytes(), b"na");
}

/// ECH's configuration and outer name are kept apart from its mode, as
/// `setopt_ech` keeps them: each replaces its own; one given while ECH
/// is off makes it hard, and a mode given after says what it is; `false`
/// turns it off and keeps both, so a connection made with them still
/// serves only a transfer that has them.
#[test]
fn ech_words_change_their_own_setting() {
    let words = |said: &[&str]| {
        let mut ech = Ech::NONE;
        for word in said {
            let word = EchWord::parse(word.as_bytes()).expect("a word");
            ech.apply(word).expect("memory");
        }
        ech
    };
    let ech = |mode, config: Option<&str>, public_name: Option<&str>| Ech {
        mode,
        config: config.and_then(text),
        public_name: public_name.and_then(text),
    };
    assert_eq!(words(&["grease"]), ech(EchMode::Grease, None, None));
    assert_eq!(words(&["true"]), ech(EchMode::Try, None, None));
    assert_eq!(words(&["hard"]), ech(EchMode::Hard, None, None));
    assert_eq!(words(&["ecl:QUJD"]), ech(EchMode::Hard, Some("QUJD"), None));
    assert_eq!(
        words(&["pn:p.example"]),
        ech(EchMode::Hard, None, Some("p.example"))
    );
    // The tool's order: the name, the list, then the mode.
    assert_eq!(
        words(&["pn:p.example", "ecl:QUJD", "true"]),
        ech(EchMode::Try, Some("QUJD"), Some("p.example"))
    );
    // A list after a mode leaves the mode.
    assert_eq!(
        words(&["grease", "ecl:QUJD"]),
        ech(EchMode::Grease, Some("QUJD"), None)
    );
    assert_eq!(
        words(&["ecl:QUJD", "false"]),
        ech(EchMode::Off, Some("QUJD"), None)
    );
    assert_eq!(
        words(&["ecl:QUJD", "ecl:REVG"]),
        ech(EchMode::Hard, Some("REVG"), None)
    );
    assert_eq!(words(&["true", "false"]), Ech::NONE);
}

/// ECH is on in any mode but off, whatever its strings; a list given in
/// base64 decodes as curl decodes it, and a retry list encodes back.
#[test]
fn ech_is_on_but_off_and_its_lists_are_base64() {
    use crate::options::{Ech, EchMode};
    for (mode, on) in [
        (EchMode::Off, false),
        (EchMode::Grease, true),
        (EchMode::Try, true),
        (EchMode::Hard, true),
    ] {
        let ech = Ech {
            mode,
            config: Some(b"QUJD".to_vec()),
            ..Ech::NONE
        };
        assert_eq!(ech.enabled(), on, "{mode:?}");
    }
    assert_eq!(
        base64_decode(b"QUJDRA==").unwrap().as_deref(),
        Some(&b"ABCD"[..])
    );
    assert_eq!(base64_decode(b"QUJ").unwrap(), None);
    assert_eq!(base64_encode(b"ABCD").unwrap(), b"QUJDRA==");
    assert_eq!(base64_encode(b"").unwrap(), b"");
}

/// The words are C's, in lower case, a prefix with something after it.
#[test]
fn ech_words_are_c_s() {
    for word in [
        "", "TRUE", "True", "yes", "ecl:", "pn:", "ECL:QUJD", "PN:x", "grease ",
    ] {
        assert_eq!(EchWord::parse(word.as_bytes()), None, "{word:?}");
    }
    assert_eq!(EchWord::parse(b"false"), Some(EchWord::Mode(EchMode::Off)));
    assert_eq!(EchWord::parse(b"ecl:A"), Some(EchWord::Config(b"A")));
    assert_eq!(EchWord::parse(b"pn:a"), Some(EchWord::PublicName(b"a")));
}

/// ECH is the origin's alone: an HTTPS proxy's TLS never tries it,
/// whatever its own options hold (`Curl_ssl_conn_config_init`).
#[test]
fn an_https_proxy_tries_no_ech() {
    let mut proxy = crate::options::Tls::NONE;
    proxy.options.make_mut().expect("memory").ech = Ech {
        mode: EchMode::Hard,
        config: text("QUJD"),
        public_name: text("p.example"),
    };
    let origin = TlsOptions::NONE;
    let id = TlsIdentity::of_proxy(&proxy, &origin, CaDefaults::NONE).expect("memory");
    assert_eq!(id.options.ech, Ech::NONE);
}

/// ECH asks for the library's support once anything of it is set, as C
/// refuses `CURLOPT_ECH` whatever its value where it is not built in.
#[test]
fn ech_asks_for_the_library_s_support() {
    let mut origin = crate::options::Tls::NONE;
    let proxy = crate::options::Tls::NONE;
    assert!(!TlsSupport::asked_by(&origin, &proxy, false).ech);
    origin.options.make_mut().expect("memory").ech.config = text("QUJD");
    let asked = TlsSupport::asked_by(&origin, &proxy, false);
    assert!(asked.ech);
    assert_eq!(TlsSupport::NONE.lacking(&asked), Some("ECH"));
}

/// The SHA-256 a library tells two blobs of certificates apart by is
/// SHA-256's (FIPS 180-2's first example).
#[test]
fn a_blob_s_sha256_is_sha256() {
    let hex: String = sha256(b"abc").iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

/// A context handler that answers every context with nothing, and says
/// what it does as `key`, if it says.
struct Setup(Option<usize>);

impl TlsContextHandler for Setup {
    fn configure(
        &self,
        _: &mut crate::multi::TransferCx<'_>,
        _: TlsNative<'_>,
    ) -> Result<(), ErrorKind> {
        Ok(())
    }

    fn setup_key(&self) -> Option<SetupKey> {
        self.0.map(SetupKey::new)
    }
}

/// The options of a handle with the context handler `context`.
fn with_context(context: Option<&Handler<dyn TlsContextHandler>>) -> Tls {
    let mut tls = Tls::NONE;
    tls.options.make_mut().expect("memory").context = context.cloned();
    tls
}

/// A connection made under a context handler serves a transfer whose
/// handler has the same key, or, without one, is the same handler; a
/// transfer with none, or another, makes its own. The identity keeps
/// what the handler set up, never the handler to call, and says it was
/// made under one.
#[test]
fn a_context_handler_s_setup_tells_identities_apart() {
    let h = |key| Handler::tls_context(Setup(key)).expect("memory");
    let one = h(Some(1));
    let one_again = h(Some(1));
    let two = h(Some(2));
    let own = h(None);
    let own_other = h(None);
    let none = with_context(None);
    let handles = [
        with_context(Some(&one)),
        with_context(Some(&one_again)),
        with_context(Some(&two)),
        with_context(Some(&own)),
        with_context(Some(&own_other)),
    ];
    let view = |tls| TlsView::of(tls, CaDefaults::NONE).first(SameOrigin::testing());
    // Which of `handles` set contexts up alike: the two keyed 1.
    let alike = |a: usize, b: usize| a == b || matches!((a, b), (0, 1) | (1, 0));
    for (a, tls) in handles.iter().enumerate() {
        assert!(!view(tls).same(&view(&none)), "{a} against none");
        assert!(!view(&none).same(&view(tls)), "none against {a}");
        let made = view(tls).made().expect("memory");
        assert!(made.configured_by_handler(), "{a}");
        assert!(
            made.options.context.is_none(),
            "{a}: no handler kept to call"
        );
        for (b, other) in handles.iter().enumerate() {
            assert_eq!(view(tls).same(&view(other)), alike(a, b), "{a} against {b}");
            assert_eq!(made.view().same(&view(other)), alike(a, b), "{a} made, {b}");
        }
    }
    let made = view(&none).made().expect("memory");
    assert!(!made.configured_by_handler());
    assert!(made.view().same(&view(&none)));
    // An HTTPS proxy's TLS is made under the handle's handler too.
    let proxy = |origin: &Tls| {
        TlsView::proxy(&Tls::NONE, &origin.options, CaDefaults::NONE)
            .made()
            .expect("memory")
    };
    assert!(proxy(&handles[0]).configured_by_handler());
    assert_eq!(*proxy(&handles[0]), *proxy(&handles[1]));
    assert_ne!(*proxy(&handles[0]), *proxy(&handles[2]));
    assert_ne!(*proxy(&handles[0]), *proxy(&none));
}

/// A session's lines name its peer's host as the application named it
/// (`user_hostname`), while it checks the name it sends: a name in
/// Unicode is shown so and checked in ASCII, an IPv6 address shown in
/// brackets and checked without them.
#[test]
fn a_session_shows_its_host_as_named_and_checks_its_ascii_form() {
    let id = TryArc::try_new(TlsIdentity::for_tests(
        true,
        true,
        TlsOptions::NONE,
        CaDefaults::NONE,
        TlsOrigin::First,
    ))
    .unwrap();
    for (host, checked, shown) in [
        ("åäö.test", "xn--4cab6c.test", "åäö.test"),
        ("[::1]", "::1", "[::1]"),
        ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
        ("example.com", "example.com", "example.com"),
    ] {
        let mut kept = Kept::new();
        TlsCx::testing_kept(&id, host.as_bytes(), &mut kept, |_, cx| {
            assert_eq!(cx.peer_name().0, checked.as_bytes(), "{host}");
            assert_eq!(cx.shown_host().to_string(), shown, "{host}");
        });
    }
}

/// A connection's context is handed to the context handler its identity
/// holds, the one it is pooled under, whatever else the transfer has; a
/// connection made under none hands it to none.
#[test]
fn a_context_is_handed_to_the_handler_its_identity_holds() {
    let plain = || {
        TlsIdentity::for_tests(
            true,
            true,
            TlsOptions::NONE,
            CaDefaults::NONE,
            TlsOrigin::First,
        )
    };
    let native = TlsNative::other(std::ptr::NonNull::dangling(), None);
    let under = TryArc::try_new(plain().with_context_for_tests(SetupKey::new(7))).unwrap();
    let mut kept = Kept::new();
    kept.context = Some(ContextHandler::default());
    TlsCx::testing_kept(&under, b"example.com", &mut kept, |_, cx| {
        assert!(cx.configures_context());
        assert_eq!(cx.configure_context(native), Ok(()));
    });
    let held = under.context_setup().map(SetupRef::handler).unwrap();
    let through = kept.context.as_ref().unwrap().through.as_ref();
    assert!(through.is_some_and(|h| Handler::ptr_eq(h, held)));
    let none = TryArc::try_new(plain()).unwrap();
    let mut kept = Kept::new();
    kept.context = Some(ContextHandler::default());
    TlsCx::testing_kept(&none, b"example.com", &mut kept, |_, cx| {
        assert!(!cx.configures_context());
        assert_eq!(cx.configure_context(native), Ok(()));
    });
    assert_eq!(kept.context.as_ref().unwrap().handed, 0);
}

/// A QUIC session quiche can take over, of no library's, whose early
/// data and failed check are what it is made with.
struct Forwarded {
    early: Option<TlsTicket>,
    unverified: Option<ErrorKind>,
}

impl QuicTls for Forwarded {
    fn native(&self) -> TlsNative<'_> {
        TlsNative::other(NonNull::dangling(), Some(NonNull::dangling()))
    }

    fn lend(&mut self) -> LentQuicTls<'_> {
        LentQuicTls::other(NonNull::dangling(), Some(NonNull::dangling()))
    }

    fn early_data(&self) -> Option<&TlsTicket> {
        self.early.as_ref()
    }

    fn early_data_decided(&mut self, _: &mut TlsCx<'_>, _: bool) -> Result<(), ErrorKind> {
        Ok(())
    }

    fn before_recv(&mut self, _: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        Ok(())
    }

    fn drive(
        &mut self,
        _: &mut TlsCx<'_>,
        _: &mut dyn FnMut() -> Option<Vec<u8>>,
        _: &mut dyn FnMut(&mut dyn DriveCall),
    ) {
    }

    fn quiche(&mut self) -> Option<&mut dyn QuicheTls> {
        Some(self)
    }
}

impl QuicheTls for Forwarded {
    fn give_up_session(&mut self) -> NonNull<c_void> {
        NonNull::dangling()
    }

    fn unverified(&mut self, _: &mut TlsCx<'_>) -> Option<ErrorKind> {
        self.unverified
    }
}

/// A QUIC library is given the session's early data, its being one
/// quiche takes over, and its failed check, as the session says them,
/// through the `QuicSession` that holds it.
#[test]
fn a_quic_session_says_what_its_session_says() {
    let ticket = TlsTicket::new(b"ticket".to_vec(), 0x0304, None, 0, Expiry::NotSaid);
    let mut s = QuicSession::new(Box::new(Forwarded {
        early: Some(ticket),
        unverified: Some(ErrorKind::PeerFailedVerification),
    }));
    assert!(s.early_data().is_some());
    assert_eq!(s.kind(), TlsKind::Other);
    let id = TryArc::try_new(identity(|_| {})).unwrap();
    let mut notes = Notes::default();
    let failed = TlsCx::testing(&id, b"example.com", &mut notes, |_, cx| {
        s.quiche().expect("one quiche takes over").unverified(cx)
    });
    assert_eq!(failed, Some(ErrorKind::PeerFailedVerification));
    let mut s = QuicSession::new(Box::new(Forwarded {
        early: None,
        unverified: None,
    }));
    assert!(s.early_data().is_none());
    let id = TryArc::try_new(identity(|_| {})).unwrap();
    let failed = TlsCx::testing(&id, b"example.com", &mut notes, |_, cx| {
        s.quiche().expect("one quiche takes over").unverified(cx)
    });
    assert_eq!(failed, None);
}

/// A session goes to the cache only with the check of its connection's
/// peer: one given before it is held, the latest of them, and kept as the
/// check is made; one whose peer is not found to be checked is kept by
/// nothing, and neither is one its connection's failed check forgets.
#[test]
fn a_session_is_kept_only_once_its_peer_is_checked() {
    let id = || {
        TryArc::try_new(identity(|i| {
            i.options.session_cache = true;
            i.verify_host = false;
        }))
        .unwrap()
    };
    let ticket = |name: &[u8]| TlsTicket::new(name.to_vec(), TLS1_3, None, 0, Expiry::NotSaid);
    let checks = |cx: &mut TlsCx<'_>, by| {
        let Pin::NotAsked(pin) = pin::of(cx) else {
            panic!("nothing pinned")
        };
        let name = PeerName::not_asked(cx);
        let peer = PeerEvidence::leaf(cx, Some(b"a certificate"));
        let status = StatusProof::not_asked(cx);
        Checked::new(cx, by, peer, status, pin, name, Residuals::NONE).map(|_| ())
    };
    let taken = |cx: &mut TlsCx<'_>| {
        let t = cx.take_session()?;
        Some((t.ticket()?.to_vec(), t.sectrust()))
    };
    let run = |f: &dyn Fn(&mut TlsCx<'_>)| {
        TlsCx::testing_kept(&id(), b"example.com", &mut Kept::new(), |_, cx| f(cx));
    };
    let until = PeerUntil::UNSEEN;
    run(&|cx| {
        cx.keep_session(ticket(b"first"), until);
        cx.keep_session(ticket(b"last"), until);
        assert_eq!(taken(cx), None, "not checked yet");
        checks(cx, VerifiedBy::Library).unwrap();
        assert_eq!(taken(cx), Some((b"last".to_vec(), false)), "checked");
        assert_eq!(taken(cx), None, "one held");
        cx.keep_session(ticket(b"after"), until);
        assert_eq!(taken(cx), Some((b"after".to_vec(), false)));
    });
    // Until when the peer is trusted goes with it, held before the check
    // or not.
    run(&|cx| {
        let ends = PeerUntil::UNSEEN.and_not_after(0x17, b"491231235959Z");
        cx.keep_session(ticket(b"held"), ends);
        checks(cx, VerifiedBy::Library).unwrap();
        assert_eq!(cx.take_session().unwrap().peer_until(), ends);
        cx.keep_session(ticket(b"after"), ends);
        assert_eq!(cx.take_session().unwrap().peer_until(), ends);
    });
    // Who verified the peer goes with it.
    run(&|cx| {
        cx.keep_session(ticket(b"held"), until);
        checks(cx, VerifiedBy::SecTrust).unwrap();
        assert_eq!(taken(cx), Some((b"held".to_vec(), true)));
    });
    // A check that fails keeps none, then or after one that passes.
    run(&|cx| {
        cx.keep_session(ticket(b"held"), until);
        assert!(checks(cx, VerifiedBy::Nobody).is_err());
        cx.forget_sessions();
        assert_eq!(taken(cx), None);
        checks(cx, VerifiedBy::Library).unwrap();
        assert_eq!(taken(cx), None, "forgotten");
    });
    // A check of another connection's peer keeps none.
    run(&|cx| {
        cx.peer_checked(&Checked::testing_for(&SessionPeer::testing()));
        cx.keep_session(ticket(b"held"), until);
        assert_eq!(taken(cx), None, "another's check");
        checks(cx, VerifiedBy::Library).unwrap();
        assert_eq!(taken(cx), Some((b"held".to_vec(), false)), "its own");
    });
}

/// A session is given out to resume only if the check it came from covers
/// what the connection asks for, from the cache or given by the connection
/// it serves; one no check was made of is dropped, for a full handshake.
#[test]
fn a_session_no_check_was_made_of_is_not_resumed_as_verified() {
    let ticket = || TlsTicket::new(b"t".to_vec(), TLS1_3, None, 0, Expiry::NotSaid);
    for verified in [true, false] {
        let id = TryArc::try_new(identity(|i| {
            i.options.session_cache = true;
            i.verify_peer = verified;
            i.verify_host = verified;
        }))
        .unwrap();
        TlsCx::testing_kept(&id, b"example.com", &mut Kept::new(), |_, cx| {
            cx.put_session(ticket());
            assert_eq!(cx.take_session().is_some(), !verified, "the cache's");
            assert!(cx.take_session().is_none(), "taken or dropped");
            cx.put_session(ticket().testing_checked());
            assert!(cx.take_session().is_some());
            cx.own.given = Some(ticket());
            assert_eq!(cx.take_given_session().is_some(), !verified, "given");
            cx.own.given = Some(ticket().testing_checked());
            assert!(cx.take_given_session().is_some());
        });
    }
}

/// Whether a handshake is put off for early data is decided in one place:
/// by what its session allows, and by the protocol it was made for, which
/// the transfer must offer; what is held to send has its most.
#[test]
fn early_data_goes_where_the_session_and_the_offer_allow_it() {
    let id = TryArc::try_new(identity(|_| {})).unwrap();
    let decide = |alpn, made_for, most| {
        let ticket = TlsTicket::new(b"t".to_vec(), TLS1_3, made_for, 9, Expiry::NotSaid);
        let mut notes = Notes::default();
        let d = TlsCx::testing(&id, b"example.com", &mut notes, |_, cx| {
            Deferred::decide(cx, alpn, &ticket, NonZeroUsize::new(most))
        });
        (d, notes.0)
    };
    let (d, notes) = decide(Alpn::H2Http11, Some(Chosen::H2), 100);
    let most = |most| {
        Some(Deferred {
            most,
            alpn: Chosen::H2,
        })
    };
    assert_eq!(d, most(100));
    assert_eq!(
        notes,
        [
            "info: SSL session allows 100 bytes of early data, reusing ALPN 'h2'",
            "info: ALPN: deferred handshake for early data using 'h2'."
        ]
    );
    let (d, _) = decide(Alpn::H2Http11, Some(Chosen::H2), 1 << 20);
    assert_eq!(d, most(64 * 1024), "the most held");
    let none = "trace: SSL session does not allow earlydata";
    let other = "trace: SSL session has different ALPN, no early data";
    for (alpn, made_for, allows, why) in [
        (Alpn::H2Http11, Some(Chosen::H2), 0, none),
        (Alpn::Http11, Some(Chosen::H2), 100, other),
        (Alpn::H2Http11, None, 100, other),
    ] {
        assert_eq!(decide(alpn, made_for, allows), (None, vec![why.to_owned()]));
    }
}
