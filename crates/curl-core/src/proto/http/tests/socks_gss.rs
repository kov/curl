//! SOCKS5's GSS-API method through a transfer, over a scripted library:
//! the bytes the proxy is sent, the lines traced and the reasons given in
//! C's order, the first of them the transfer's, and the proxy's error
//! code (`lib/socks_gssapi.c`, `lib/socks.c`).

use super::*;
use crate::conn::ProxyError;
use crate::gss::testing::{Answer, Asked, Scripted, TOO_LONG};
use crate::gss::{Flags, GssCall, GssFailure, GssStatus, Mech, Progress, Step};
use crate::libraries::{Libraries, SharedLibraries};

fn scripted() -> (&'static Scripted, SharedLibraries) {
    let gss = Scripted::leaked();
    let libraries = SharedLibraries::new(Libraries {
        security: Some(crate::libraries::Security::Gss(gss)),
        ..Libraries::NONE
    })
    .unwrap();
    (gss, libraries)
}

/// A GET of `http://origin.example/a` through the SOCKS5 proxy at the
/// test's server, which answers each send with the next of `replies`
/// and closes after the last if `then_close`.
fn through_gss(
    libraries: &SharedLibraries,
    replies: &[&[u8]],
    then_close: bool,
    set: impl FnOnce(&mut Options),
) -> Ran {
    let talk = Conversation::replies(replies, then_close).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(libraries.clone());
    get_with(&mut m, e, "/", talk.clone(), |o| {
        through_socks(o, "socks5h", b"http://origin.example/a");
        set(o);
    })
}

const REQUEST: &[u8] = b"\x05\x01\x00\x03\x0eorigin.example\x00\x50";

fn complete(confidentiality: bool, integrity: bool) -> Step {
    Step {
        progress: Progress::Complete,
        confidentiality,
        integrity,
    }
}

/// The lines after the connection to the proxy, up to the request.
fn gss_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .filter(|l| {
            ["GSS", "SSPI", "Opened SOCKS", "User", "Failed", "Unable"]
                .iter()
                .any(|p| l.contains(p))
        })
        .map(|l| l.trim_end().to_owned())
        .collect()
}

/// The whole exchange: the offer with GSS-API, the tokens framed, the
/// level wrapped, then the request and the transfer, with C's lines.
#[test]
fn a_socks5_proxy_authenticates_by_gss_api() {
    let (gss, libraries) = scripted();
    gss.then_token(b"first")
        .then(Answer::Stepped(complete(true, true), b"last".to_vec()))
        .then(Answer::Initiator(Ok(b"alice@EXAMPLE.TEST".to_vec())))
        .then(Answer::Wrapped(Ok(b"W2".to_vec())))
        .then(Answer::Unwrapped(Ok(b"\x00".to_vec())));
    let ran = through_gss(
        &libraries,
        &[
            b"\x05\x01",
            b"\x01\x01\x00\x02AB",
            b"\x01\x02\x00\x02U0",
            b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50",
            OK,
        ],
        false,
        |_| {},
    );
    assert_eq!(ran.result, Ok(()));
    let mut want =
        b"\x05\x02\x00\x01\x01\x01\x00\x05first\x01\x01\x00\x04last\x01\x02\x00\x02W2".to_vec();
    want.extend_from_slice(REQUEST);
    want.extend_from_slice(
        b"GET /a HTTP/1.1\r\nHost: origin.example\r\nUser-Agent: curl/test\r\nAccept: */*\r\n\r\n",
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.request),
        String::from_utf8_lossy(&want)
    );
    let lines = gss_lines(&ran);
    assert_eq!(
        lines[..3],
        [
            "SOCKS5 server authenticated user alice@EXAMPLE.TEST with GSS-API.",
            "SOCKS5 server supports GSS-API confidentiality data protection.",
            "SOCKS5 access without GSS-API data protection granted.",
        ]
    );
    assert!(
        lines[3].starts_with("Opened SOCKS connection from "),
        "{lines:?}"
    );
    assert_eq!(
        gss.asked()[0],
        Asked::Context {
            service: b"rcmd".to_vec(),
            host: b"127.0.0.1".to_vec(),
            mech: Mech::Kerberos,
            flags: Flags {
                mutual: true,
                ..Flags::default()
            },
        }
    );
    assert_eq!(ran.easy.report().connects(), 1);
}

/// A library that fails: the call and the library's words, C's for the
/// step, then that the method failed, each traced; the first is the
/// transfer's reason, and the proxy's code is GSS-API's.
#[test]
fn a_gss_api_failure_gives_c_s_three_reasons() {
    let (gss, libraries) = scripted();
    gss.then(Answer::Fails(GssFailure::status(
        GssCall::InitSecContext,
        GssStatus::new(9, 8),
    )));
    let ran = through_gss(&libraries, &[b"\x05\x01"], false, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::Proxy));
    assert_eq!(
        ran.easy.report().failure(),
        Some(&b"GSS-API error: gss_init_sec_context failed: major 9.\nminor 8"[..])
    );
    assert_eq!(ran.easy.report().proxy_error(), Some(ProxyError::Gssapi));
    assert_eq!(
        gss_lines(&ran),
        [
            "GSS-API error: gss_init_sec_context failed: major 9.\nminor 8",
            "Failed to initialize GSS-API token.",
            "Unable to negotiate SOCKS5 GSS-API context.",
        ]
    );
    // A text too long for C's buffer is not said at all.
    let (gss, libraries) = scripted();
    gss.import_fails(GssStatus::new(TOO_LONG, 0));
    let ran = through_gss(&libraries, &[b"\x05\x01"], false, |_| {});
    assert_eq!(
        ran.easy.report().failure(),
        Some(&b"Failed to create service name."[..])
    );
    assert_eq!(
        gss_lines(&ran),
        [
            "Failed to create service name.",
            "Unable to negotiate SOCKS5 GSS-API context.",
        ]
    );
}

/// A GSS-API failure ends the handshake where it is, its state not said
/// to change to failed, as C returns it at once (`do_SOCKS5`'s
/// `SOCKS5_ST_GSSAPI_INIT`), not through `socks_failed`; a refusal of the
/// proxy's goes through it. The changes are traced in the debug build.
#[cfg(feature = "debug-hooks")]
#[test]
fn a_gss_api_failure_leaves_the_state_unfailed() {
    let run = |gss_fails: bool| {
        let (gss, libraries) = scripted();
        // The library fails on the proxy's token, as the handshake reads
        // it: a failure at the method's start is refused before any
        // state could be said.
        gss.then_token(b"first")
            .then(Answer::Fails(GssFailure::status(
                GssCall::InitSecContext,
                GssStatus::new(9, 8),
            )));
        // The proxy picks GSS-API, or, for the control, refuses every
        // method offered.
        let replies: [&[u8]; 2] = if gss_fails {
            [b"\x05\x01", b"\x01\x01\x00\x02AB"]
        } else {
            [b"\x05\xff", b""]
        };
        let talk = Conversation::replies(&replies, false).per_send();
        let mut m = serving(Peer::Accepts, &[&talk]);
        let mut e = Easy::new();
        e.set_libraries(libraries);
        let components = crate::components::Components::new().unwrap();
        components.configure(b"socks");
        e.set_components(Some(components));
        let ran = get_with(&mut m, e, "/", talk, |o| {
            through_socks(o, "socks5h", b"http://origin.example/a");
        });
        assert_eq!(ran.result, Err(ErrorKind::Proxy));
        let failed = ran
            .seen
            .text()
            .into_iter()
            .any(|l| l.starts_with("[SOCKS] [") && l.trim_end().ends_with("-> [SOCKS_FAILED]"));
        (failed, ran.seen.text().join(""))
    };
    let (failed, said) = run(true);
    assert!(!failed, "{said}");
    // The positive control: a refusal said through `socks_failed`.
    let (failed, said) = run(false);
    assert!(failed, "{said}");
}

/// The proxy's refusal is the transfer's reason, the method's end after
/// it.
#[test]
fn a_proxy_s_rejection_is_the_reason() {
    let (gss, libraries) = scripted();
    gss.then_token(b"t");
    let ran = through_gss(
        &libraries,
        &[b"\x05\x01", b"\x01\xff\x00\x00"],
        false,
        |_| {},
    );
    assert_eq!(
        ran.easy.report().failure(),
        Some(&b"User was rejected by the SOCKS5 server (1 255)."[..])
    );
    assert_eq!(ran.easy.report().proxy_error(), Some(ProxyError::Gssapi));
    assert_eq!(
        gss_lines(&ran),
        [
            "User was rejected by the SOCKS5 server (1 255).",
            "Unable to negotiate SOCKS5 GSS-API context.",
        ]
    );
}

/// The proxy closing in the middle of a message is said of that message,
/// not as the handshake's other replies are.
#[test]
fn a_proxy_closing_is_said_of_the_message_awaited() {
    for (replies, said) in [
        (
            &[&b"\x05\x01"[..], b"\x01\x01"][..],
            "Failed to receive GSS-API authentication response.",
        ),
        (
            &[&b"\x05\x01"[..], b"\x01\x01\x00\x05DD"][..],
            "Failed to receive GSS-API authentication token.",
        ),
    ] {
        let (gss, libraries) = scripted();
        gss.then_token(b"t");
        let ran = through_gss(&libraries, replies, true, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::Proxy));
        assert_eq!(ran.easy.report().failure(), Some(said.as_bytes()));
        assert_eq!(ran.easy.report().proxy_error(), Some(ProxyError::Gssapi));
    }
    let (gss, libraries) = scripted();
    gss.then(Answer::Stepped(complete(false, false), Vec::new()))
        .then(Answer::Initiator(Ok(b"u".to_vec())));
    let ran = through_gss(&libraries, &[b"\x05\x01", b"\x01\x02\x00"], true, |o| {
        o.proxy.make_mut().unwrap().socks5_gssapi_nec = true;
    });
    assert_eq!(
        ran.easy.report().failure(),
        Some(&b"Failed to receive GSS-API encryption response."[..])
    );
    // NEC's level, unwrapped.
    assert!(
        ran.request
            .ends_with(b"\x05\x02\x00\x01\x01\x02\x00\x01\x00"),
        "{:?}",
        ran.request
    );
}

/// While GSS-API's messages wait on the proxy, the SOCKS filter says the
/// pollset in C's GSS-API state, 8, which C never says: it blocks through
/// them (DIVERGENCE.md, "Waits C makes blocking"). The state's changes
/// into and out of it are C's.
#[test]
fn a_gss_api_wait_is_said_in_its_state() {
    let (gss, libraries) = scripted();
    gss.then_token(b"first")
        .then(Answer::Stepped(complete(true, true), b"last".to_vec()))
        .then(Answer::Initiator(Ok(b"alice@EXAMPLE.TEST".to_vec())))
        .then(Answer::Wrapped(Ok(b"W2".to_vec())))
        .then(Answer::Unwrapped(Ok(b"\x00".to_vec())));
    let replies: [&[u8]; 5] = [
        b"\x05\x01",
        b"\x01\x01\x00\x02AB",
        b"\x01\x02\x00\x02U0",
        b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50",
        OK,
    ];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let components = crate::components::Components::new().unwrap();
    components.configure(b"socks");
    e.set_components(Some(components));
    let ran = get_with(&mut m, e, "/", talk, |o| {
        through_socks(o, "socks5h", b"http://origin.example/a");
    });
    assert_eq!(ran.result, Ok(()));
    let said: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| l.starts_with("[SOCKS] "))
        .collect();
    let at = |line: &str| said.iter().position(|l| l == line);
    let waits = at("[SOCKS] adjust pollset in (8)");
    assert!(waits.is_some(), "{said:#?}");
    if cfg!(feature = "debug-hooks") {
        let into = at("[SOCKS] [SOCKS5_RESP0_RECV] -> [SOCKS5_GSSAPI_INIT]");
        let out = at("[SOCKS] [SOCKS5_GSSAPI_INIT] -> [SOCKS5_REQ1_INIT]");
        assert!(into.is_some() && into < waits && waits < out, "{said:#?}");
    }
}

/// A send that fails mid-message is said of that message, after the
/// socket's own failure, which C's socket filter below the method says
/// first (`cf_socket_send`) and the transfer keeps.
#[test]
fn a_failed_send_is_said_of_its_message() {
    let (gss, libraries) = scripted();
    gss.then_token(b"t");
    let talk = Conversation::replies(&[b"\x05\x01"], false)
        .per_send()
        .breaking_after(1);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(libraries.clone());
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        through_socks(o, "socks5h", b"http://origin.example/a");
    });
    let failure = ran.easy.report().failure().unwrap();
    assert!(failure.starts_with(b"Send failure: "), "{failure:?}");
    let text = ran.seen.text();
    let socket = text.iter().position(|l| l.starts_with("Send failure: "));
    let message = text
        .iter()
        .position(|l| l == "Failed to send GSS-API authentication request.\n");
    assert!(socket.is_some() && socket < message, "{text:#?}");
    assert_eq!(ran.easy.report().proxy_error(), Some(ProxyError::Gssapi));
}

/// Protection granted: the request goes, then the transfer fails with
/// C's words and code, the method's end not said.
#[test]
fn granted_protection_fails_after_the_request() {
    let (gss, libraries) = scripted();
    gss.then(Answer::Stepped(complete(true, true), b"t".to_vec()))
        .then(Answer::Initiator(Ok(b"u".to_vec())))
        .then(Answer::Wrapped(Ok(b"w".to_vec())))
        .then(Answer::Unwrapped(Ok(b"\x02".to_vec())));
    let ran = through_gss(
        &libraries,
        &[b"\x05\x01", b"\x01\x02\x00\x01w", b"\x05\x00"],
        false,
        |_| {},
    );
    assert_eq!(ran.result, Err(ErrorKind::Proxy));
    assert!(ran.request.ends_with(REQUEST), "{:?}", ran.request);
    assert_eq!(
        ran.easy.report().failure(),
        Some(&b"SOCKS5 GSS-API protection not yet implemented."[..])
    );
    assert_eq!(
        ran.easy.report().proxy_error(),
        Some(ProxyError::GssapiProtection)
    );
    let lines = gss_lines(&ran);
    assert_eq!(
        lines.last().map(String::as_str),
        Some("SOCKS5 GSS-API protection not yet implemented.")
    );
    assert!(!lines.iter().any(|l| l.starts_with("Unable")), "{lines:?}");
}

/// Granted protection fails the handshake in the request's state: C
/// fails it after the request's flush, before its state would move to
/// the reply's (`SOCKS5_ST_REQ1_SEND`). The changes are traced in the
/// debug build.
#[cfg(feature = "debug-hooks")]
#[test]
fn granted_protection_fails_before_the_reply_is_awaited() {
    let (gss, libraries) = scripted();
    gss.then(Answer::Stepped(complete(true, true), b"t".to_vec()))
        .then(Answer::Initiator(Ok(b"u".to_vec())))
        .then(Answer::Wrapped(Ok(b"w".to_vec())))
        .then(Answer::Unwrapped(Ok(b"\x02".to_vec())));
    let replies: [&[u8]; 3] = [b"\x05\x01", b"\x01\x02\x00\x01w", b"\x05\x00"];
    let talk = Conversation::replies(&replies, false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let components = crate::components::Components::new().unwrap();
    components.configure(b"socks");
    e.set_components(Some(components));
    let ran = get_with(&mut m, e, "/", talk, |o| {
        through_socks(o, "socks5h", b"http://origin.example/a");
    });
    assert_eq!(ran.result, Err(ErrorKind::Proxy));
    let said: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| l.starts_with("[SOCKS] ["))
        .collect();
    // The positive control: the request's state is said as it is made.
    assert!(
        said.iter().any(|l| l.ends_with("-> [SOCKS5_REQ1_SEND]")),
        "{said:#?}"
    );
    assert!(
        !said.iter().any(|l| l.ends_with("-> [SOCKS5_RESP1_RECV]")),
        "{said:#?}"
    );
}

/// The proxy's service names the context, at the proxy's host; it makes
/// the proxy's credentials, so the user and password method is offered
/// too.
#[test]
fn the_proxy_service_names_the_context() {
    let (gss, libraries) = scripted();
    gss.then_token(b"t");
    let ran = through_gss(
        &libraries,
        &[b"\x05\x01", b"\x01\xff\x00\x00"],
        false,
        |o| {
            o.proxy.make_mut().unwrap().service = Some(b"svc".to_vec());
        },
    );
    assert!(ran.request.starts_with(b"\x05\x03\x00\x01\x02"));
    let Asked::Context { service, host, .. } = &gss.asked()[0] else {
        panic!()
    };
    assert_eq!((&service[..], &host[..]), (&b"svc"[..], &b"127.0.0.1"[..]));
}

/// A proxy that never answers a GSS-API message: once the time to
/// connect is out, the read of it fails, as C's blocking read fails it,
/// and the method with it.
#[test]
fn an_unanswered_message_fails_its_read_when_the_time_is_out() {
    for (replies, said) in [
        (
            &[&b"\x05\x01"[..]][..],
            "Failed to receive GSS-API authentication response.",
        ),
        (
            &[&b"\x05\x01"[..], b"\x01\x01\x00\x05DD"][..],
            "Failed to receive GSS-API authentication token.",
        ),
    ] {
        let (gss, libraries) = scripted();
        gss.then_token(b"t");
        let ran = through_gss(&libraries, replies, false, |_| {});
        assert_eq!(ran.result, Err(ErrorKind::Proxy));
        assert_eq!(ran.easy.report().failure(), Some(said.as_bytes()));
        assert_eq!(ran.easy.report().proxy_error(), Some(ProxyError::Gssapi));
        assert_eq!(
            gss_lines(&ran),
            [said, "Unable to negotiate SOCKS5 GSS-API context."]
        );
        assert!(ran.request.ends_with(b"\x01\x01\x00\x01t"));
    }
}

/// Over SSPI, as C's Windows build: the call and SSPI's words for its
/// status, then the step and the method's end, each traced; a proxy
/// closing is said in SSPI's words; the level granted is "NOT USED".
#[test]
fn sspi_s_failures_are_said_as_c_s_windows_build_says_them() {
    use crate::sspi::testing::{Answer, Scripted};
    use crate::sspi::{Initialized, SecStatus, SspiFailure};
    let sspi = Scripted::leaked();
    let libraries = SharedLibraries::new(Libraries {
        security: Some(crate::libraries::Security::Sspi(sspi)),
        ..Libraries::NONE
    })
    .unwrap();
    let refused = SecStatus::new(0x8009_030e_u32 as i32);
    sspi.then(Answer::Credentials(Err(SspiFailure::Status(refused))));
    let ran = through_gss(&libraries, &[b"\x05\x01"], false, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::Proxy));
    assert_eq!(ran.easy.report().proxy_error(), Some(ProxyError::Gssapi));
    assert_eq!(
        gss_lines(&ran),
        [
            "SSPI error: AcquireCredentialsHandle failed: status 0x8009030e",
            "Failed to acquire credentials.",
            "Unable to negotiate SOCKS5 GSS-API context.",
        ]
    );

    let step = |status| {
        Answer::Initialized(Ok((
            Initialized {
                status,
                confidentiality: false,
                integrity: true,
            },
            b"t".to_vec(),
        )))
    };
    sspi.then(Answer::Credentials(Ok(())))
        .then(step(SecStatus::CONTINUE_NEEDED));
    let ran = through_gss(&libraries, &[b"\x05\x01", b"\x01\x01"], true, |_| {});
    assert_eq!(
        gss_lines(&ran),
        [
            "Failed to receive SSPI authentication response.",
            "Unable to negotiate SOCKS5 GSS-API context.",
        ]
    );

    sspi.then(Answer::Credentials(Ok(())))
        .then(step(SecStatus::OK))
        .then(Answer::User(Ok(b"me".to_vec())));
    let ran = through_gss(
        &libraries,
        &[b"\x05\x01", b"\x01\x02\x00\x01\x00", SOCKS5_GRANTED, OK],
        false,
        |o| o.proxy.make_mut().unwrap().socks5_gssapi_nec = true,
    );
    let text = ran.seen.text();
    assert!(
        text.iter()
            .any(|l| l == "SOCKS5 access without GSS-API data protection granted BUT NOT USED.\n"),
        "{text:?}"
    );
}

/// The application's delegation is the origin's: the SOCKS5 proxy's
/// GSS-API context delegates nothing unless the proxy's own option asks
/// for it. C's delegates as the application's option says (DIVERGENCE.md).
#[test]
fn delegation_to_the_origin_does_not_reach_the_socks_proxy() {
    let always = crate::options::Delegation {
        by_policy: false,
        always: true,
    };
    for proxy_too in [false, true] {
        let (gss, libraries) = scripted();
        gss.then_token(b"t");
        through_gss(&libraries, &[&b"\x05\x01"[..], b"\x01\x01"], true, |o| {
            o.login.make_mut().unwrap().delegation = always;
            if proxy_too {
                o.proxy.make_mut().unwrap().delegation = always;
            }
        });
        let Asked::Context { flags, .. } = &gss.asked()[0] else {
            panic!("a context first");
        };
        assert_eq!(flags.delegate, proxy_too, "{flags:?}");
    }
}
