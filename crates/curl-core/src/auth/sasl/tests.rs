use super::*;

const POP: Params = Params {
    service: "pop",
    max_ir: 255 - 8,
    default: Mechs::DEFAULT,
    base64: true,
};

/// A step's context over `creds`, at 127.0.0.1:`port`, drawing `random`.
fn with_cx<R>(
    creds: Option<Secret<'_>>,
    port: u16,
    random: &[u8],
    f: impl FnOnce(&mut Ctx<'_>) -> R,
) -> R {
    let mut draw = |out: &mut [u8]| {
        out.copy_from_slice(&random[..out.len()]);
        Ok(())
    };
    let mut said = |_: Say, _: core::fmt::Arguments<'_>| {};
    let mut cx = Ctx {
        creds,
        sasl_ir: false,
        host: b"127.0.0.1",
        port,
        random: &mut draw,
        security: None,
        delegation: Delegation::default(),
        said: &mut said,
    };
    f(&mut cx)
}

fn b64(text: &[u8]) -> Vec<u8> {
    base64(text).unwrap()
}

/// `start` and `step`, what each asks then sent as a protocol sends it.
trait Sent {
    fn start_sent(&mut self, cx: &mut Ctx<'_>, force_ir: bool) -> Result<Progress, SaslError>;
    fn step_sent(
        &mut self,
        cx: &mut Ctx<'_>,
        code: Code,
        message: &[u8],
    ) -> Result<Progress, SaslError>;
}

impl Sent for Sasl {
    fn start_sent(&mut self, cx: &mut Ctx<'_>, force_ir: bool) -> Result<Progress, SaslError> {
        let progress = self.start(cx, force_ir);
        if let Ok(Progress::Sends(_)) = progress {
            self.sent(cx, true);
        }
        progress
    }

    fn step_sent(
        &mut self,
        cx: &mut Ctx<'_>,
        code: Code,
        message: &[u8],
    ) -> Result<Progress, SaslError> {
        let progress = self.step(cx, code, message);
        if let Ok(Progress::Sends(_)) = progress {
            self.sent(cx, true);
        }
        progress
    }
}

#[test]
fn a_mechanism_s_name_ends_where_a_word_does() {
    assert_eq!(decode_mech(b"PLAIN"), Some((Mechs::PLAIN, 5)));
    assert_eq!(decode_mech(b"plain LOGIN"), Some((Mechs::PLAIN, 5)));
    assert_eq!(decode_mech(b"CRAM-MD5\r\n"), Some((Mechs::CRAM_MD5, 8)));
    // Run on into a longer name: no match.
    assert_eq!(decode_mech(b"PLAINX"), None);
    // C names NTLM no longer: a server's offer of it is no mechanism.
    assert_eq!(decode_mech(b"NTLM"), None);
    assert_eq!(decode_mech(b"LOGIN-1"), None);
    assert_eq!(
        decode_mech(b"SCRAM-SHA-256"),
        Some((Mechs::SCRAM_SHA_256, 13))
    );
    // A lowercase letter does not run on (`ISUPPER` only).
    assert_eq!(decode_mech(b"PLAINx"), Some((Mechs::PLAIN, 5)));
}

/// unit4048: a name that is no mechanism's, and one that only starts as
/// a mechanism's does, give no mechanism and so no length (C sets it to
/// 0); a mechanism's gives its length.
#[test]
fn unit4048_only_a_known_mechanism_has_a_length() {
    assert_eq!(decode_mech(&b"UNKNOWN"[..7]), None);
    assert_eq!(decode_mech(&b"PLAIN-X"[..7]), None);
    assert_eq!(decode_mech(&b"PLAIN"[..5]), Some((Mechs::PLAIN, 5)));
}

#[test]
fn the_url_s_first_auth_replaces_the_defaults() {
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    assert_eq!(sasl.preferred(), Mechs::DEFAULT);
    assert!(sasl.url_auth(b"PLAIN"));
    assert_eq!(sasl.preferred(), Mechs::PLAIN);
    assert!(sasl.url_auth(b"LOGIN"));
    assert_eq!(sasl.preferred(), Mechs::PLAIN.or(Mechs::LOGIN));
    assert!(!sasl.url_auth(b"PLAINX"));
    assert!(!sasl.url_auth(b"NTLM"));
    assert!(!sasl.url_auth(b""));
}

#[test]
fn cram_md5_answers_an_empty_challenge() {
    // test 891's
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::CRAM_MD5);
    with_cx(Some(creds), 110, &[], |cx| {
        let auth = sasl.start_sent(cx, false).unwrap();
        assert_eq!(
            auth,
            Progress::Sends(Send::Auth {
                mech: "CRAM-MD5",
                initial: None
            })
        );
        let next = sasl.step_sent(cx, Code::Continue, b"").unwrap();
        assert_eq!(
            next,
            Progress::Sends(Send::Continue(b64(
                b"user 5c8db03f04cec0f43bcb060023914190"
            )))
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Final, b"").unwrap(),
            Progress::Done(Authenticated(()))
        );
    });
}

#[test]
fn a_challenge_not_in_base64_cancels_and_another_mechanism_follows() {
    // test 879's
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::CRAM_MD5.or(Mechs::PLAIN));
    with_cx(Some(creds), 110, &[], |cx| {
        sasl.start_sent(cx, false).unwrap();
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b"Rubbish").unwrap(),
            Progress::Sends(Send::Cancel)
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Other, b"").unwrap(),
            Progress::Sends(Send::Auth {
                mech: "PLAIN",
                initial: None
            })
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b"").unwrap(),
            Progress::Sends(Send::Continue(b64(b"\0user\0secret")))
        );
    });
}

#[test]
fn digest_md5_answers_as_c_s_debug_build_does() {
    // test 869's, its client nonce from `CURL_ENTROPY=12345678`
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::DIGEST_MD5);
    let chlg = b64(
        b"realm=\"curl\",nonce=\"5300d17a1d695bd411e4cdf96f9548c23ced6175\",algorithm=md5-sess,qop=\"auth\"",
    );
    with_cx(Some(creds), 110, b"4321532163217321", |cx| {
        sasl.start_sent(cx, false).unwrap();
        let resp = sasl.step_sent(cx, Code::Continue, &chlg).unwrap();
        let want = b64(
            b"username=\"user\",realm=\"curl\",nonce=\"5300d17a1d695bd411e4cdf96f9548c23ced6175\",cnonce=\"34333231353332313633323137333231\",nc=\"00000001\",digest-uri=\"pop/127.0.0.1\",response=18315548c7f3a37e716fa8e90dfab9b6,qop=auth",
        );
        assert_eq!(resp, Progress::Sends(Send::Continue(want)));
        // The server's `rspauth` is answered with an empty line.
        let rspauth = b64(b"rspauth=fecb36b7086e0b95d906459efa8cc29e");
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, &rspauth).unwrap(),
            Progress::Sends(Send::Continue(Vec::new()))
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Final, b"").unwrap(),
            Progress::Done(Authenticated(()))
        );
    });
}

#[test]
fn oauthbearer_names_the_port_but_80() {
    let creds = Secret::new(b"user", b"", b"").with_bearer(b"tok");
    with_cx(Some(creds), 110, &[], |cx| {
        assert_eq!(
            oauth_bearer(cx).unwrap(),
            b"n,a=user,\x01host=127.0.0.1\x01port=110\x01auth=Bearer tok\x01\x01"
        );
    });
    with_cx(Some(creds), 80, &[], |cx| {
        assert_eq!(
            oauth_bearer(cx).unwrap(),
            b"n,a=user,\x01host=127.0.0.1\x01auth=Bearer tok\x01\x01"
        );
    });
}

#[test]
fn an_initial_response_too_long_is_left_for_the_continuation() {
    let user = [b'u'; 300];
    let creds = Secret::new(&user, b"p", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::PLAIN);
    with_cx(Some(creds), 110, &[], |cx| {
        cx.sasl_ir = true;
        assert_eq!(
            sasl.start_sent(cx, false).unwrap(),
            Progress::Sends(Send::Auth {
                mech: "PLAIN",
                initial: None
            })
        );
    });
}

#[test]
fn hmac_md5_is_rfc_2104_s() {
    // RFC 2104's second test vector.
    let digest = crate::hash::hmac_md5(b"Jefe", &[b"what do ya want for nothing?"]);
    assert_eq!(
        hex(digest.bytes()).unwrap(),
        b"750c783e6ab0b503eaa86e310a5db738"
    );
}

/// A step's context, as `with_cx`'s, that also keeps what is said.
fn with_said<R>(
    creds: Option<Secret<'_>>,
    f: impl FnOnce(&mut Ctx<'_>) -> R,
) -> (R, Vec<(Say, String)>) {
    let mut lines = Vec::new();
    let mut draw = |out: &mut [u8]| {
        out.fill(7);
        Ok(())
    };
    let mut said = |who: Say, args: core::fmt::Arguments<'_>| lines.push((who, args.to_string()));
    let mut cx = Ctx {
        creds,
        sasl_ir: false,
        host: b"127.0.0.1",
        port: 110,
        random: &mut draw,
        security: None,
        delegation: Delegation::default(),
        said: &mut said,
    };
    let r = f(&mut cx);
    (r, lines)
}

fn auth(mech: &'static str, initial: Option<&[u8]>) -> Progress {
    Progress::Sends(Send::Auth {
        mech,
        initial: initial.map(b64),
    })
}

fn cont(resp: &[u8]) -> Progress {
    Progress::Sends(Send::Continue(b64(resp)))
}

/// The bits are C's `SASL_MECH_*`, NTLM's left unnamed, and any is all
/// of them but EXTERNAL.
#[test]
fn the_mechanisms_are_c_s_bits() {
    let bits = [
        (Mechs::LOGIN, 0),
        (Mechs::PLAIN, 1),
        (Mechs::CRAM_MD5, 2),
        (Mechs::DIGEST_MD5, 3),
        (Mechs::GSSAPI, 4),
        (Mechs::EXTERNAL, 5),
        (Mechs::XOAUTH2, 7),
        (Mechs::OAUTHBEARER, 8),
        (Mechs::SCRAM_SHA_1, 9),
        (Mechs::SCRAM_SHA_256, 10),
    ];
    assert_eq!(TABLE.len(), bits.len());
    for (i, &(m, bit)) in bits.iter().enumerate() {
        assert_eq!(m.0, 1 << bit, "{i}");
        assert_eq!(TABLE[i].1, m);
        assert_eq!(m.or(m), m);
        assert_eq!(Mechs::DEFAULT.has(m), m != Mechs::EXTERNAL);
    }
}

/// Of what both ends allow, the strongest is chosen, in C's order:
/// EXTERNAL without a password, DIGEST-MD5, CRAM-MD5, the bearer's two
/// only with a bearer, PLAIN, LOGIN; none of them is no login by SASL.
#[test]
fn the_strongest_mechanism_both_ends_allow_is_chosen() {
    let all = Mechs::DEFAULT.or(Mechs::EXTERNAL);
    let pick = |creds: Secret<'_>, offered: Mechs| {
        let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
        assert!(sasl.url_auth(b"*"));
        sasl.preferred = all;
        sasl.offers(offered);
        with_cx(Some(creds), 110, &[0; 16], |cx| {
            sasl.start_sent(cx, false).unwrap()
        })
    };
    let pw = Secret::new(b"user", b"secret", b"");
    let nopw = Secret::new(b"user", b"", b"");
    let bearer = Secret::new(b"user", b"secret", b"").with_bearer(b"tok");
    assert_eq!(pick(nopw, all), auth("EXTERNAL", None));
    assert_eq!(pick(pw, all), auth("DIGEST-MD5", None));
    assert_eq!(
        pick(pw, Mechs::EXTERNAL.or(Mechs::PLAIN)),
        auth("PLAIN", None)
    );
    assert_eq!(pick(nopw, Mechs::PLAIN), auth("PLAIN", None));
    assert_eq!(
        pick(pw, all.without(Mechs::DIGEST_MD5)),
        auth("CRAM-MD5", None)
    );
    let no_md5 = all.without(Mechs::DIGEST_MD5).without(Mechs::CRAM_MD5);
    assert_eq!(pick(bearer, no_md5), auth("OAUTHBEARER", None));
    assert_eq!(pick(pw, no_md5), auth("PLAIN", None));
    assert_eq!(
        pick(bearer, no_md5.without(Mechs::OAUTHBEARER)),
        auth("XOAUTH2", None)
    );
    assert_eq!(pick(bearer, Mechs::PLAIN), auth("PLAIN", None));
    assert_eq!(pick(pw, Mechs::LOGIN), auth("LOGIN", None));
    assert_eq!(pick(pw, Mechs::GSSAPI), Progress::Idle);
    assert_eq!(pick(pw, Mechs::NONE), Progress::Idle);
}

/// An initial response goes with the command when the application asks
/// for one or the protocol forces it, each mechanism's own, and the
/// exchange then waits for the final answer.
#[test]
fn an_initial_response_is_each_mechanism_s_first_message() {
    let ir = |creds: Secret<'_>, offered: Mechs, asked: bool, forced: bool| {
        let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
        sasl.preferred = Mechs::DEFAULT.or(Mechs::EXTERNAL);
        sasl.offers(offered);
        with_cx(Some(creds), 110, &[], |cx| {
            cx.sasl_ir = asked;
            let first = sasl.start_sent(cx, forced).unwrap();
            (first, sasl.step_sent(cx, Code::Final, b""))
        })
    };
    let pw = Secret::new(b"user", b"secret", b"");
    let owned = Secret::new(b"user", b"secret", b"").with_authzid(b"boss");
    let bearer = Secret::new(b"user", b"", b"").with_bearer(b"tok");
    let done = || Ok(Progress::Done(Authenticated(())));
    assert_eq!(
        ir(owned, Mechs::PLAIN, true, false),
        (auth("PLAIN", Some(b"boss\0user\0secret")), done())
    );
    assert_eq!(
        ir(pw, Mechs::PLAIN, false, true),
        (auth("PLAIN", Some(b"\0user\0secret")), done())
    );
    assert_eq!(
        ir(pw, Mechs::LOGIN, true, false).0,
        auth("LOGIN", Some(b"user"))
    );
    assert_eq!(
        ir(Secret::new(b"user", b"", b""), Mechs::EXTERNAL, true, false),
        (auth("EXTERNAL", Some(b"user")), done())
    );
    assert_eq!(
        ir(bearer, Mechs::XOAUTH2, true, false),
        (
            auth("XOAUTH2", Some(b"user=user\x01auth=Bearer tok\x01\x01")),
            done()
        )
    );
    let (first, _) = ir(bearer, Mechs::OAUTHBEARER, true, false);
    let msg = b"n,a=user,\x01host=127.0.0.1\x01port=110\x01auth=Bearer tok\x01\x01";
    assert_eq!(first, auth("OAUTHBEARER", Some(msg)));
    // Not asked: none.
    assert_eq!(ir(pw, Mechs::PLAIN, false, false).0, auth("PLAIN", None));
}

/// The mechanism's name and the encoded response together may be the
/// protocol's limit long, and no longer.
#[test]
fn an_initial_response_may_be_the_limit_long() {
    // "PLAIN" and 240 bytes of base64, 180 bytes encoded.
    static TIGHT: Params = Params {
        service: "pop",
        max_ir: 5 + 240,
        default: Mechs::DEFAULT,
        base64: true,
    };
    let start = |user: &[u8]| {
        let creds = Secret::new(user, b"", b"");
        let mut sasl = Sasl::new(&TIGHT, AuthMethods::BASIC);
        sasl.offers(Mechs::PLAIN);
        with_cx(Some(creds), 110, &[], |cx| {
            cx.sasl_ir = true;
            sasl.start_sent(cx, false).unwrap()
        })
    };
    // Two zero bytes and the user: 180 bytes.
    let user = [b'u'; 178];
    let mut whole = vec![0];
    whole.extend_from_slice(&user);
    whole.push(0);
    assert_eq!(start(&user), auth("PLAIN", Some(&whole)));
    // 181 bytes encode to 244.
    assert_eq!(start(&[b'u'; 179]), auth("PLAIN", None));
}

/// A protocol whose limit is none sends any initial response.
#[test]
fn no_limit_takes_any_initial_response() {
    static UNLIMITED: Params = Params {
        service: "imap",
        max_ir: 0,
        default: Mechs::DEFAULT,
        base64: true,
    };
    let creds = Secret::new(b"u", b"p", b"");
    let mut sasl = Sasl::new(&UNLIMITED, AuthMethods::BASIC);
    sasl.offers(Mechs::PLAIN);
    with_cx(Some(creds), 143, &[], |cx| {
        cx.sasl_ir = true;
        assert_eq!(
            sasl.start_sent(cx, false).unwrap(),
            auth("PLAIN", Some(b"\0u\0p"))
        );
    });
}

/// LOGIN sends the user, then the password, each to its own prompt.
#[test]
fn login_answers_the_user_then_the_password() {
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::LOGIN);
    with_cx(Some(creds), 110, &[], |cx| {
        assert_eq!(sasl.start_sent(cx, false).unwrap(), auth("LOGIN", None));
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b"").unwrap(),
            cont(b"user")
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b"").unwrap(),
            cont(b"secret")
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Final, b"").unwrap(),
            Progress::Done(Authenticated(()))
        );
    });
}

/// EXTERNAL answers its prompt with the user.
#[test]
fn external_answers_with_the_user() {
    let creds = Secret::new(b"user", b"", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    assert!(sasl.url_auth(b"EXTERNAL"));
    sasl.offers(Mechs::EXTERNAL);
    with_cx(Some(creds), 110, &[], |cx| {
        assert_eq!(sasl.start_sent(cx, false).unwrap(), auth("EXTERNAL", None));
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b"").unwrap(),
            cont(b"user")
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Final, b"").unwrap(),
            Progress::Done(Authenticated(()))
        );
    });
}

/// XOAUTH2 answers its prompt with its message and is done; OAUTHBEARER
/// may be told of a failure as a continuation, acknowledged with a byte
/// of 1 and then refused.
#[test]
fn the_bearer_s_mechanisms_answer_their_prompts() {
    let bearer = Secret::new(b"user", b"", b"").with_bearer(b"tok");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::XOAUTH2);
    with_cx(Some(bearer), 80, &[], |cx| {
        assert_eq!(sasl.start_sent(cx, false).unwrap(), auth("XOAUTH2", None));
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b"").unwrap(),
            cont(b"user=user\x01auth=Bearer tok\x01\x01")
        );
        assert_eq!(
            sasl.step_sent(cx, Code::Final, b"").unwrap(),
            Progress::Done(Authenticated(()))
        );
    });
    let msg: &[u8] = b"n,a=user,\x01host=127.0.0.1\x01auth=Bearer tok\x01\x01";
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::OAUTHBEARER);
    with_cx(Some(bearer), 80, &[], |cx| {
        assert_eq!(
            sasl.start_sent(cx, false).unwrap(),
            auth("OAUTHBEARER", None)
        );
        assert_eq!(sasl.step_sent(cx, Code::Continue, b"").unwrap(), cont(msg));
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b"eyJzdGF0dXMiOiI0MDEifQ==")
                .unwrap(),
            cont(b"\x01")
        );
        assert_eq!(sasl.step_sent(cx, Code::Other, b""), Err(SaslError::Denied));
    });
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::OAUTHBEARER);
    with_cx(Some(bearer), 80, &[], |cx| {
        sasl.start_sent(cx, false).unwrap();
        sasl.step_sent(cx, Code::Continue, b"").unwrap();
        assert_eq!(
            sasl.step_sent(cx, Code::Final, b"").unwrap(),
            Progress::Done(Authenticated(()))
        );
    });
}

/// A refusal at any step is the login denied.
#[test]
fn a_refusal_denies_the_login() {
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::LOGIN);
    with_cx(Some(creds), 110, &[], |cx| {
        sasl.start_sent(cx, false).unwrap();
        assert_eq!(sasl.step_sent(cx, Code::Other, b""), Err(SaslError::Denied));
    });
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::PLAIN);
    with_cx(Some(creds), 110, &[], |cx| {
        cx.sasl_ir = true;
        sasl.start_sent(cx, false).unwrap();
        assert_eq!(
            sasl.step_sent(cx, Code::Continue, b""),
            Err(SaslError::Denied)
        );
    });
}

/// No preferences, or the offers forgotten, leave nothing to choose.
#[test]
fn nothing_preferred_or_offered_is_no_sasl() {
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::PLAIN);
    sasl.prefer_none();
    with_cx(Some(creds), 110, &[], |cx| {
        assert_eq!(sasl.start_sent(cx, false).unwrap(), Progress::Idle);
    });
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::PLAIN);
    sasl.forget_offers();
    with_cx(Some(creds), 110, &[], |cx| {
        assert_eq!(sasl.start_sent(cx, false).unwrap(), Progress::Idle);
    });
}

/// `AUTH=*` is any mechanism; a name with more after it is none.
#[test]
fn the_url_s_auth_is_any_or_one_name_whole() {
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    assert!(!sasl.url_auth(b"PLAIN x"));
    assert_eq!(sasl.preferred(), Mechs::NONE);
    assert!(sasl.url_auth(b"*"));
    assert_eq!(sasl.preferred(), Mechs::DEFAULT);
}

/// Credentials, or EXTERNAL offered and preferred, are something to log
/// in with.
#[test]
fn credentials_or_external_can_authenticate() {
    let creds = Secret::new(b"user", b"", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::EXTERNAL);
    with_cx(None, 110, &[], |cx| assert!(!sasl.can_authenticate(cx)));
    with_cx(Some(creds), 110, &[], |cx| {
        assert!(sasl.can_authenticate(cx))
    });
    assert!(sasl.url_auth(b"EXTERNAL"));
    with_cx(None, 110, &[], |cx| assert!(sasl.can_authenticate(cx)));
}

/// Each change of state is said once, by the names C's debug build
/// gives them.
#[test]
fn each_change_of_state_is_said_by_c_s_names() {
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::LOGIN);
    let ((), said) = with_said(Some(creds), |cx| {
        sasl.start_sent(cx, false).unwrap();
        sasl.step_sent(cx, Code::Continue, b"").unwrap();
        sasl.step_sent(cx, Code::Continue, b"").unwrap();
        sasl.step_sent(cx, Code::Final, b"").unwrap();
        // Already stopped: nothing changes, nothing is said.
        sasl.set_state(cx, State::Stop);
    });
    let changes: Vec<&str> = said
        .iter()
        .map(|(who, line)| {
            assert_eq!(*who, Say::Debug);
            line.split_once(" state change from ").unwrap().1
        })
        .collect();
    assert_eq!(
        changes,
        [
            "STOP to LOGIN",
            "LOGIN to LOGIN_PASSWD",
            "LOGIN_PASSWD to FINAL",
            "FINAL to STOP"
        ]
    );
    let names = [
        (State::Stop, "STOP"),
        (State::Plain, "PLAIN"),
        (State::Login, "LOGIN"),
        (State::LoginPasswd, "LOGIN_PASSWD"),
        (State::External, "EXTERNAL"),
        (State::CramMd5, "CRAMMD5"),
        (State::DigestMd5, "DIGESTMD5"),
        (State::DigestMd5Resp, "DIGESTMD5_RESP"),
        (State::OAuth2, "OAUTH2"),
        (State::OAuth2Resp, "OAUTH2_RESP"),
        (State::Cancel, "CANCEL"),
        (State::Final, "FINAL"),
    ];
    for (state, name) in names {
        assert_eq!(state.name(), name);
    }
}

/// A step's change of state comes once the protocol has sent its
/// command, as C changes state after `sendauth`, `contauth` and
/// `cancelauth`: the trace says the command first. A mechanism whose
/// first command could not be sent is not started; a later command moves
/// the exchange on all the same.
#[test]
fn a_change_of_state_comes_once_its_command_is_sent() {
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::LOGIN);
    let ((), said) = with_said(Some(Secret::new(b"user", b"secret", b"")), |cx| {
        assert_eq!(sasl.start(cx, false).unwrap(), auth("LOGIN", None));
        assert_eq!(sasl.state, State::Stop);
        sasl.sent(cx, true);
        assert_eq!(sasl.state, State::Login);
        assert_eq!(sasl.step(cx, Code::Continue, b"").unwrap(), cont(b"user"));
        assert_eq!(sasl.state, State::Login);
        sasl.sent(cx, false);
        assert_eq!(sasl.state, State::LoginPasswd);
    });
    let changes: Vec<&str> = said.iter().map(|(_, line)| line.as_str()).collect();
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert!(changes[0].ends_with("from STOP to LOGIN"), "{changes:?}");
    assert!(
        changes[1].ends_with("from LOGIN to LOGIN_PASSWD"),
        "{changes:?}"
    );
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::LOGIN);
    let ((), said) = with_said(Some(Secret::new(b"user", b"secret", b"")), |cx| {
        sasl.start(cx, false).unwrap();
        sasl.sent(cx, false);
        assert_eq!(sasl.state, State::Stop);
    });
    assert!(said.is_empty(), "{said:?}");
}

/// A protocol that takes a step before saying the last one's command went
/// is wrong, and stops loudly.
#[test]
#[should_panic(expected = "the protocol said the last step's command went")]
fn a_step_before_the_last_command_went_panics() {
    let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
    sasl.offers(Mechs::LOGIN);
    with_cx(Some(Secret::new(b"user", b"secret", b"")), 110, &[], |cx| {
        sasl.start(cx, false).unwrap();
        assert!(sasl.step(cx, Code::Continue, b"").is_err());
    });
}

/// Why no mechanism was chosen, said as C says it.
#[test]
fn a_mechanism_not_chosen_is_said_why() {
    let blocked = |creds: Option<Secret<'_>>, offered: Mechs, preferred: Mechs| {
        let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
        sasl.preferred = preferred;
        sasl.offers(offered);
        let ((), said) = with_said(creds, |cx| sasl.blocked(cx));
        said.into_iter()
            .map(|(who, line)| {
                assert_eq!(who, Say::Info);
                line
            })
            .collect::<Vec<_>>()
    };
    let pw = Some(Secret::new(b"user", b"secret", b""));
    assert_eq!(
        blocked(pw, Mechs::NONE, Mechs::DEFAULT),
        ["SASL: no auth mechanism was offered or recognized"]
    );
    assert_eq!(
        blocked(pw, Mechs::PLAIN, Mechs::LOGIN),
        ["SASL: no overlap between offered and configured auth mechanisms"]
    );
    let all = Mechs::DEFAULT.or(Mechs::EXTERNAL);
    assert_eq!(
        blocked(pw, all, all),
        [
            "SASL: no auth mechanism offered could be selected",
            "SASL: auth EXTERNAL not chosen with password",
            "SASL: GSSAPI not builtin",
            "SASL: SCRAM-SHA-256 not builtin",
            "SASL: SCRAM-SHA-1 not builtin",
            "SASL: OAUTHBEARER is missing CURLOPT_XOAUTH2_BEARER",
            "SASL: XOAUTH2 is missing CURLOPT_XOAUTH2_BEARER",
        ]
    );
    let anon = Some(Secret::new(b"", b"", b"").with_bearer(b"tok"));
    let some = Mechs::DIGEST_MD5.or(Mechs::CRAM_MD5).or(Mechs::XOAUTH2);
    assert_eq!(
        blocked(anon, some, some),
        [
            "SASL: no auth mechanism offered could be selected",
            "SASL: DIGEST-MD5 is missing username",
            "SASL: CRAM-MD5 is missing username",
            "SASL: XOAUTH2 is missing username",
        ]
    );
    let nopw = Some(Secret::new(b"user", b"", b""));
    assert_eq!(
        blocked(nopw, Mechs::EXTERNAL.or(Mechs::GSSAPI), all),
        [
            "SASL: no auth mechanism offered could be selected",
            "SASL: GSSAPI not builtin"
        ]
    );
}

/// Hex is lowercase, two digits a byte; the quoted string escapes `"`
/// and `\`, writes control bytes and DEL as `%XX` and bytes past ASCII
/// as they are, and is at most 2047 bytes, as HTTP's Digest quotes.
#[test]
fn hex_and_quoting_are_c_s() {
    assert_eq!(hex(&[0x00, 0xff, 0x1a, 0xa1]).unwrap(), b"00ff1aa1");
    assert_eq!(
        quoted(b"a\"b\\c d\x01\xff\x7f\x80").unwrap(),
        b"a\\\"b\\\\c d%01\xff%7F\x80"
    );
    assert_eq!(quoted(&[b'a'; 2047]).unwrap().len(), 2047);
    assert!(quoted(&[b'a'; 2048]).is_err());
    assert!(quoted(&[b'"'; 1024]).is_err(), "escaped past the limit");
}

/// A challenge's value by its key, quoted or up to a comma, its escapes
/// undone, within C's limits.
#[test]
fn a_challenge_s_values_are_read_as_c_reads_them() {
    let get = |chlg: &[u8], key: &[u8]| digest_value(chlg, key, 1024);
    assert_eq!(get(b"a=1, \tb=two,c=3", b"b").unwrap(), b"two");
    assert_eq!(
        get(b"a=\"x,y\",b=\"q\\\"r\\\\s\"", b"b").unwrap(),
        b"q\"r\\s"
    );
    assert_eq!(get(b"a=\"x,y\",b=2", b"a").unwrap(), b"x,y");
    // An unquoted value keeps a backslash at its end.
    assert_eq!(get(b"k=a\\b\\", b"k").unwrap(), b"ab\\");
    assert_eq!(get(b"a=1", b"b"), None);
    assert_eq!(get(b"a=1;b=2", b"b"), None);
    // A name of 1 to 64 bytes.
    assert_eq!(get(b"=1,b=2", b"b"), None);
    let long = [b'n'; 64];
    let mut chlg = long.to_vec();
    chlg.extend_from_slice(b"=1,b=2");
    assert_eq!(get(&chlg, b"b").unwrap(), b"2");
    let mut chlg = [b'n'; 65].to_vec();
    chlg.extend_from_slice(b"=1,b=2");
    assert_eq!(get(&chlg, b"b"), None);
    // An unquoted value of 1 to 256 bytes.
    assert_eq!(get(b"a=,b=2", b"b"), None);
    let mut chlg = b"a=".to_vec();
    chlg.extend_from_slice(&[b'v'; 256]);
    assert_eq!(get(&chlg, b"a").unwrap(), [b'v'; 256]);
    chlg.push(b'v');
    assert_eq!(get(&chlg, b"a"), None);
    // A quoted one of at most 256, an escape counting both its bytes.
    let quote = |body: &[u8]| {
        let mut c = b"a=\"".to_vec();
        c.extend_from_slice(body);
        c.extend_from_slice(b"\"");
        c
    };
    assert_eq!(get(&quote(&[b'v'; 256]), b"a").unwrap(), [b'v'; 256]);
    assert_eq!(get(&quote(&[b'v'; 257]), b"a"), None);
    let escaped = b"\\v".repeat(128);
    assert_eq!(get(&quote(&escaped), b"a").unwrap(), [b'v'; 128]);
    let escaped = b"\\v".repeat(129);
    assert_eq!(get(&quote(&escaped), b"a"), None);
    // Unterminated, even by an escaped quote.
    assert_eq!(get(b"a=\"xy", b"a"), None);
    assert_eq!(get(b"a=\"x\\\"", b"a"), None);
    // No shorter than the room: too long.
    assert_eq!(digest_value(b"a=1234", b"a", 4), None);
    assert_eq!(digest_value(b"a=123", b"a", 4).unwrap(), b"123");
}

/// DIGEST-MD5 answers only `auth` among the challenge's protections,
/// each a word of 1 to 32 bytes up to a comma: past an empty or a longer
/// one it reads no further, and cancels.
#[test]
fn digest_md5_reads_the_protections_as_c_does() {
    let creds = Secret::new(b"user", b"secret", b"");
    let answer = |qop: &str| {
        let chlg = format!("nonce=\"n\",algorithm=md5-sess,qop=\"{qop}\"");
        with_cx(Some(creds), 110, &[0; 16], |cx| {
            digest_md5(cx, chlg.as_bytes(), "pop").unwrap().is_some()
        })
    };
    assert!(answer("auth-int,auth"));
    assert!(!answer("auth-int"));
    assert!(!answer(",auth"));
    assert!(!answer(&format!("{},auth", "x".repeat(33))));
    assert!(answer(&format!("{},auth", "x".repeat(32))));
}

/// A protocol that carries SASL's messages as they are (LDAP's binds)
/// gets them unencoded both ways: the initial response, a challenge not
/// base64 read as it came, and the answer to it.
#[test]
fn a_raw_protocol_s_messages_are_not_base64() {
    static RAW: Params = Params {
        service: "ldap",
        max_ir: 0,
        default: Mechs::NONE,
        base64: false,
    };
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&RAW, AuthMethods::BASIC);
    sasl.offers(Mechs::PLAIN);
    assert!(sasl.url_auth(b"PLAIN"));
    let initial = with_cx(Some(creds), 389, &[], |cx| {
        sasl.start_sent(cx, true).unwrap()
    });
    assert_eq!(
        initial,
        Progress::Sends(Send::Auth {
            mech: "PLAIN",
            initial: Some(b"\0user\0secret".to_vec()),
        })
    );
    let creds = Secret::new(b"user", b"secret", b"");
    let mut sasl = Sasl::new(&RAW, AuthMethods::BASIC);
    sasl.offers(Mechs::CRAM_MD5);
    assert!(sasl.url_auth(b"CRAM-MD5"));
    assert_eq!(sasl.current(), None);
    with_cx(Some(creds), 389, &[], |cx| {
        sasl.start_sent(cx, false).unwrap();
        assert_eq!(sasl.current(), Some("CRAM-MD5"));
        assert!(sasl.wants_challenge());
        // "!!" is no base64: as it is, it is the challenge.
        let next = sasl.step_sent(cx, Code::Continue, b"!!").unwrap();
        let Progress::Sends(Send::Continue(resp)) = next else {
            panic!("{next:?}")
        };
        assert!(resp.starts_with(b"user "), "{resp:?}");
        assert_eq!(resp.len(), 5 + 32);
        assert!(!sasl.wants_challenge());
    });
}

/// Over SSPI, DIGEST-MD5's response is the package's to the challenge as
/// it came, for `service/host`, as the user (C's Windows build); an
/// empty challenge cancels, said; the package unknown, the credentials
/// refused and a context refused are C's errors, the last said.
#[test]
fn digest_md5_over_sspi_is_the_package_s() {
    use crate::sspi::Initialized;
    use crate::sspi::testing::{Answer, Asked, Scripted};
    let sspi = Scripted::leaked();
    let creds = Secret::new(b"dom\\user", b"secret", b"");
    let run = |chlg: &[u8]| {
        let mut lines = Vec::new();
        let mut draw = |_: &mut [u8]| Ok(());
        let mut said = |_: Say, args: core::fmt::Arguments<'_>| lines.push(args.to_string());
        let mut cx = Ctx {
            creds: Some(creds),
            sasl_ir: false,
            host: b"mail.example",
            port: 110,
            random: &mut draw,
            security: Some(Security::Sspi(sspi)),
            delegation: Delegation::default(),
            said: &mut said,
        };
        let r = digest_md5_sspi(&mut cx, sspi, chlg, "pop");
        (r, lines)
    };
    let made = |status: SecStatus, token: &[u8]| {
        Answer::Initialized(Ok((
            Initialized {
                status,
                confidentiality: false,
                integrity: false,
            },
            token.to_vec(),
        )))
    };
    sspi.then(Answer::MaxToken(Ok(40)))
        .then(Answer::Credentials(Ok(())))
        .then(made(SecStatus::OK, b"resp"));
    assert_eq!(run(b"nonce=\"n\"\0x"), (Ok(Some(b"resp".to_vec())), vec![]));
    assert_eq!(
        sspi.asked(),
        [
            Asked::MaxToken(Package::Digest),
            Asked::Credentials(
                Package::Digest,
                Some([
                    b"user".to_vec(),
                    b"dom".to_vec(),
                    b"secret".to_vec(),
                    Vec::new()
                ])
            ),
            Asked::Initialize {
                target: b"pop/mail.example".to_vec(),
                flags: Req::default(),
                native: false,
                fresh: true,
                input: vec![(b'T', b"nonce=\"n\"\0x".to_vec())],
                output: Output::Room(40),
            },
            Asked::Dropped,
        ]
    );
    assert_eq!(
        run(b""),
        (
            Ok(None),
            vec!["DIGEST-MD5 handshake failure (empty challenge message)".to_string()]
        )
    );
    // A token wanting completion is completed with the credentials'
    // handle, as C completes it, whatever that answers.
    sspi.then(Answer::MaxToken(Ok(40)))
        .then(Answer::Credentials(Ok(())))
        .then(made(SecStatus::COMPLETE_NEEDED, b"resp"))
        .then(Answer::Completed(SecStatus::new(0x8009_0301_u32 as i32)));
    assert_eq!(run(b"c"), (Ok(Some(b"resp".to_vec())), vec![]));
    assert_eq!(
        sspi.asked()[3],
        Asked::Complete(Completing::Credentials, b"resp".to_vec())
    );
    sspi.then(Answer::MaxToken(Err(SecStatus::new(-1))));
    assert_eq!(run(b"c").0, Err(SaslError::NoAuthInfo));
    let refused = SecStatus::new(0x8009_030d_u32 as i32);
    sspi.then(Answer::MaxToken(Ok(40)))
        .then(Answer::Credentials(Err(SspiFailure::Status(refused))));
    assert_eq!(run(b"c"), (Err(SaslError::Denied), vec![]));
    sspi.then(Answer::MaxToken(Ok(40)))
        .then(Answer::Credentials(Ok(())))
        .then(made(refused, b""));
    assert_eq!(
        run(b"c"),
        (
            Err(SaslError::AuthError),
            vec!["schannel: InitializeSecurityContext failed: status 0x8009030d".to_string()]
        )
    );
    assert_eq!(sspi.unused(), 0);
}

mod gssapi;
mod gssapi_gss;

/// A password given passes GSS-API's GSSAPI over, which would log in as
/// whoever holds the Kerberos ticket: the next mechanism both ends allow
/// is chosen. GSSAPI is chosen without a password, or with one when it
/// alone is preferred (`sasl_choose_krb5`; tests 5033 to 5037).
#[test]
fn a_password_passes_gss_api_s_gssapi_over() {
    let gss = Security::Gss(crate::gss::testing::Scripted::leaked());
    let pick = |creds: Secret<'_>, preferred: Mechs| {
        let mut sasl = Sasl::new(&POP, AuthMethods::BASIC);
        assert!(sasl.url_auth(b"*"));
        sasl.preferred = preferred;
        sasl.offers(Mechs::GSSAPI.or(Mechs::PLAIN));
        with_cx(Some(creds), 110, &[0; 16], |cx| {
            cx.security = Some(gss);
            sasl.start_sent(cx, false).unwrap();
            sasl.current
        })
    };
    let pw = Secret::new(b"user@EXAMPLE.COM", b"secret", b"");
    let nopw = Secret::new(b"user@EXAMPLE.COM", b"", b"");
    let both = Mechs::GSSAPI.or(Mechs::PLAIN);
    assert_eq!(pick(pw, Mechs::DEFAULT), Some("PLAIN"));
    assert_eq!(pick(pw, both), Some("PLAIN"));
    assert_eq!(pick(pw, Mechs::GSSAPI), Some("GSSAPI"));
    assert_eq!(pick(nopw, Mechs::DEFAULT), Some("GSSAPI"));
}
