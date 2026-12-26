//! Requests over HTTP/2, with the fake library and prior knowledge: the
//! head turned into the stream's fields, the response's fields handed on
//! as HTTP/1 lines, the body as it comes, and the stream's end.

use super::*;
use crate::http2::fake::FakeH2;
use crate::libraries::{Libraries, SharedLibraries};
use crate::multi::TransferId;
use crate::options::HttpVersion;

/// What a multi's internal trace wrote.
#[derive(Clone, Default)]
struct Written(Arc<Lock<Vec<u8>>>);

impl crate::handler::TextSink for Written {
    fn write(&self, text: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(text);
    }
}

/// Libraries with the fake HTTP/2 library.
fn with_h2() -> SharedLibraries {
    static FAKE: FakeH2 = FakeH2;
    SharedLibraries::new(Libraries {
        h2: Some(&FAKE),
        ..Libraries::NONE
    })
    .unwrap()
}

/// A verbose GET of `path` by prior knowledge, its server answering
/// each send with the next of `replies`.
fn h2_get(replies: &[&[u8]], path: &str, set: impl FnOnce(&mut Options)) -> (Ran, Conversation) {
    let talk = Conversation::replies(replies, false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, path, talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
        set(o);
    });
    (ran, talk)
}

/// A handle that only connected sends and receives its connection's bytes
/// themselves, though HTTP/2 was asked for. The C build reads what is sent
/// as a request, which it makes a stream of, and gives back no response of
/// it (runtests 1995).
#[test]
fn raw_bytes_go_past_http2() {
    let talk = Conversation::replies(&[b"raw answer"], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.http.version = HttpVersion::Http2Prior;
    o.connect_only = crate::options::ConnectOnly::Yes;
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
    let raw = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    let sent = m.send_raw(id, raw, &mut |_, _| {}).unwrap();
    assert_eq!(sent, Ok(crate::multi::raw::RawIo::Bytes(raw.len())));
    assert_eq!(talk.received(), raw);
    let mut buf = [0; 64];
    let got = m.recv_raw(id, &mut buf, &mut |_, _| {}).unwrap();
    assert_eq!(got, Ok(crate::multi::raw::RawIo::Bytes(10)));
    assert_eq!(&buf[..10], b"raw answer");
}

const RESPONSE: &[u8] = b"S\nH 1 0\n:status: 200\ncontent-length: 5\nx-a: b\n\nD 1 5 1\nhello";

/// A target in absolute form gives the stream's scheme, authority and
/// path as C's build gives them: any scheme, a space kept
/// (`Curl_h1_req_parse_read`'s `CURLU_NON_SUPPORT_SCHEME` and
/// `CURLU_ALLOW_SPACE`).
#[test]
fn an_absolute_target_gives_the_stream_s_fields() {
    let (ran, _) = h2_get(&[RESPONSE], "/", |o| {
        o.http.custom.make_mut().unwrap().target = Some(b"foo://h:81/a b?q".to_vec());
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    let text = ran.seen.text();
    let fields: Vec<&String> = text
        .iter()
        .filter(|l| l.starts_with("[HTTP/2] [1] [:"))
        .collect();
    assert_eq!(
        fields,
        [
            "[HTTP/2] [1] [:method: GET]\n",
            "[HTTP/2] [1] [:scheme: foo]\n",
            "[HTTP/2] [1] [:authority: h:81]\n",
            "[HTTP/2] [1] [:path: /a b?q]\n",
        ]
    );
}

/// An HTTP/2 request through a tunnel is the origin's: the proxy's
/// credentials go in the `CONNECT` alone, never as a field of the stream.
#[test]
fn a_tunnelled_stream_carries_no_proxy_authorization() {
    let (ran, _) = h2_get(&[TUNNEL_UP, RESPONSE], "/", |o| {
        o.set_url(Some(b"http://origin.example/a")).unwrap();
        o.set_proxy_url(Some(format!("127.0.0.1:{PORT}").into_bytes()))
            .unwrap();
        let proxy = o.proxy.make_mut().unwrap();
        proxy.tunnel = true;
        proxy.user = Some(b"u".to_vec());
        proxy.password = Some(crate::hash::Secret::joined(&[b"p"]).unwrap());
        proxy.auth = crate::options::HttpAuth(AuthMethods::BASIC);
    });
    let text = ran.seen.text();
    assert_eq!(ran.result, Ok(()), "{text:?}");
    let request = String::from_utf8_lossy(&ran.request);
    let (connect, stream) = request.split_once("\r\n\r\n").unwrap();
    assert!(connect.contains("Proxy-Authorization: Basic dTpw"));
    assert!(text.contains(&"[HTTP/2] [1] [:path: /a]\n".to_owned()));
    let stream = stream.to_ascii_lowercase();
    assert!(!stream.contains("proxy-authorization"), "{stream}");
    let named = |l: &String| l.to_ascii_lowercase().contains("[proxy-authorization");
    assert!(!text.iter().any(named), "{text:?}");
}

/// A GET by prior knowledge goes as the stream's fields, after the
/// client's SETTINGS; the response's fields come to the header handler
/// and the trace as HTTP/1 lines, `HTTP/2 200 ` first, and its body to
/// the write handler; the stream's end ends the transfer.
#[test]
fn a_get_goes_as_fields_and_its_response_comes_as_lines() {
    let (ran, _) = h2_get(&[RESPONSE], "/x?y", |_| {});
    assert_eq!(ran.result, Ok(()));
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert_eq!(
        sent,
        format!(
            "S MCS=100;IWS=65536;EP=0;\nH 1 1\n:method: GET\n:scheme: http\n:authority: 127.0.0.1:{PORT}\n\
             :path: /x?y\nuser-agent: curl/test\naccept: */*\n\n"
        )
    );
    assert_eq!(
        ran.seen.of("header"),
        [
            &b"HTTP/2 200 \r\n"[..],
            b"content-length: 5\r\n",
            b"x-a: b\r\n",
            b"\r\n",
        ]
    );
    assert_eq!(ran.seen.of("in"), ran.seen.of("header"), "each line traced");
    assert_eq!(ran.seen.body(), b"hello");
    assert_eq!(
        ran.seen.of("out").concat(),
        format!(
            "GET /x?y HTTP/2\r\nHost: 127.0.0.1:{PORT}\r\nUser-Agent: curl/test\r\n\
             Accept: */*\r\n\r\n"
        )
        .as_bytes(),
        "the head is traced as it was made"
    );
    let text = ran.seen.text();
    let opened = text
        .iter()
        .position(|l| l.starts_with("[HTTP/2] [1] OPENED stream"))
        .unwrap();
    assert_eq!(
        text[opened..opened + 8],
        [
            format!("[HTTP/2] [1] OPENED stream for http://127.0.0.1:{PORT}/x?y\n"),
            "[HTTP/2] [1] [:method: GET]\n".to_owned(),
            "[HTTP/2] [1] [:scheme: http]\n".to_owned(),
            format!("[HTTP/2] [1] [:authority: 127.0.0.1:{PORT}]\n"),
            "[HTTP/2] [1] [:path: /x?y]\n".to_owned(),
            "[HTTP/2] [1] [user-agent: curl/test]\n".to_owned(),
            "[HTTP/2] [1] [accept: */*]\n".to_owned(),
            "Request completely sent off\n".to_owned(),
        ]
    );
    let report = ran.easy.report();
    assert_eq!(
        report.response_version(),
        Some(crate::report::ResponseVersion::Http2)
    );
    assert_eq!(report.response_code(), Some(200));
    assert_eq!(report.sizes().download(), 5);
}

/// A stream that fails leaves its connection unmarked, as others may be
/// on it (`streamclose`): closed for its reuse being forbidden, it is
/// said so, `close=0`, as the C build says it.
#[test]
fn a_failed_stream_leaves_its_connection_unmarked() {
    let talk =
        Conversation::replies(&[b"S\nH 1 0\n:status: 404\n\nD 1 5 1\nhello"], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let components = crate::components::Components::new().unwrap();
    components.configure(b"multi");
    e.set_components(Some(components));
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
        o.http.fail_on_error = true;
        o.limits.reuse.forbid = true;
    });
    assert_eq!(ran.result, Err(ErrorKind::HttpReturnedError));
    let text = ran.seen.text();
    let closed = text.iter().find(|l| l.contains("terminating conn"));
    assert!(
        closed.is_some_and(|l| l.contains("forbid=1, close=0, premature=0, conn_multiplex=1")),
        "{text:#?}"
    );
}

/// A POST's body goes in the stream's DATA frames, the last ending it;
/// no `Expect:` and no chunked framing, which HTTP/2 has no use for.
#[test]
fn a_body_goes_as_data_ending_the_stream() {
    let reply: &[u8] = b"S\nH 1 1\n:status: 201\n\n";
    let (ran, _) = h2_get(&[reply], "/up", |o| {
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"abc".to_vec()).unwrap(),
        );
        o.method = Method::Post;
    });
    assert_eq!(ran.result, Ok(()));
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert!(
        sent.contains(":method: POST\n") && sent.ends_with("\n\nD 1 3 1\nabc"),
        "{sent}"
    );
    assert!(sent.contains("content-length: 3\n"), "{sent}");
    assert_eq!(ran.easy.report().response_code(), Some(201));
}

/// A stream the server resets fails the transfer as C says it, with
/// the code's name.
#[test]
fn a_reset_stream_fails_the_transfer() {
    let reply: &[u8] = b"S\nR 1 2\n";
    let (ran, _) = h2_get(&[reply], "/", |_| {});
    assert_eq!(ran.result, Err(ErrorKind::Http2Stream));
    assert!(
        ran.seen
            .text()
            .iter()
            .any(|l| l == "HTTP/2 stream 1 reset by server (error 0x2 INTERNAL_ERROR)\n"),
        "{:?}",
        ran.seen.text()
    );
}

/// A stream that closes before its head is whole fails, as C fails it.
#[test]
fn a_stream_closed_before_its_head_fails() {
    let reply: &[u8] = b"S\nH 1 1\n:status: 100\n\n";
    let (ran, _) = h2_get(&[reply], "/", |_| {});
    assert_eq!(ran.result, Err(ErrorKind::Http2Stream));
    assert!(
        ran.seen.text().iter().any(|l| l
            == "HTTP/2 stream 1 was closed cleanly, but before getting all response header \
                fields, treated as error\n"),
        "{:?}",
        ran.seen.text()
    );
}

/// Trailers come once the stream closes, as trailers.
#[test]
fn trailers_come_as_the_stream_closes() {
    let reply: &[u8] = b"S\nH 1 0\n:status: 200\n\nD 1 2 0\nokH 1 1\nx-t: 1\n\n";
    let (ran, _) = h2_get(&[reply], "/", |_| {});
    assert_eq!(ran.result, Ok(()));
    assert_eq!(ran.seen.body(), b"ok");
    assert_eq!(ran.seen.of("header"), [&b"HTTP/2 200 \r\n"[..], b"\r\n"]);
    assert_eq!(ran.seen.of("trailer"), [b"x-t: 1\r\n"]);
}

/// Trailers are held to C's limits as each arrives: 5000 fields, and a
/// MiB of names and values; one past either fails the stream as memory
/// running out would (`Curl_dynhds_add`, `cf_h2_header_error`). Within
/// them, what is held still meets the response's size limit as it is
/// handed on.
#[test]
fn trailers_past_c_s_limits_fail_the_stream() {
    let reply = |trailers: &[u8]| {
        let mut r = b"S\nH 1 0\n:status: 200\n\nD 1 2 0\nokH 1 1\n".to_vec();
        r.extend_from_slice(trailers);
        r.extend_from_slice(b"\n");
        r
    };
    let many = |n: usize| {
        (0..n)
            .flat_map(|i| format!("x-{i}: 1\n").into_bytes())
            .collect()
    };
    let wide = |n: usize| {
        let mut t = b"x: ".to_vec();
        t.extend(std::iter::repeat_n(b'v', n));
        t.push(b'\n');
        t
    };
    // Two trailers, each within the limit on a response's head alone.
    let two = |n: usize| [wide(n), wide(n)].concat();
    let held = "Error receiving HTTP2 header: 27(Out of memory)\n";
    let large = "Too large, single response header: 1048580 > 307200\n";
    let both = "Too large response headers: 400025 > 307200\n";
    // A MiB less the name's one byte is a value that fills it.
    let fills = 1024 * 1024 - 1;
    for (trailers, said) in [
        (many(5000), None),
        (many(5001), Some(held)),
        (wide(fills), Some(large)),
        (wide(fills + 1), Some(held)),
        (two(100_000), None),
        (two(200_000), Some(both)),
    ] {
        let (ran, _) = h2_get(&[&reply(&trailers)], "/", |_| {});
        let text = ran.seen.text();
        let n = trailers.len();
        match said {
            None => assert_eq!(ran.result, Ok(()), "{n} bytes"),
            Some(said) => {
                assert!(ran.result.is_err(), "{n} bytes");
                assert!(text.iter().any(|l| l == said), "{n} bytes");
            }
        }
        assert_eq!(
            text.iter().any(|l| l == held),
            said == Some(held),
            "{n} bytes"
        );
    }
}

/// A server that closes the connection with the stream open cuts the
/// response short.
#[test]
fn a_connection_closed_under_a_stream_fails_it() {
    let talk = Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\nD 1 2 0\nok"], true).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
    });
    assert_eq!(ran.result, Err(ErrorKind::PartialFile));
}

/// Closed before any of the body came, the stream fails as HTTP/2's
/// error, not a file cut short (`stream_recv`'s `data->req.bytecount ?
/// CURLE_PARTIAL_FILE : CURLE_HTTP2`).
#[test]
fn a_connection_closed_before_the_body_fails_as_http2() {
    let talk = Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\n"], true).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
    });
    assert_eq!(ran.result, Err(ErrorKind::Http2));
}

/// Without an HTTP/2 library, prior knowledge speaks HTTP/1.1, as a C
/// build without nghttp2 has no such option.
#[test]
fn without_a_library_http_1_is_spoken() {
    let ran = run("/", OK, false, |o| o.http.version = HttpVersion::Http2Prior);
    assert_eq!(ran.result, Ok(()));
    assert_eq!(ran.request, request_of("/"));
}

/// An origin whose alternative is in HTTP/2 is reached by it in HTTP/2:
/// one looked up from HTTP/1 switches the request to HTTP/2 alone, ALPN
/// offering `h2` only; one from HTTP/2, looked up first, leaves what the
/// request offers as it was. What the response says comes in HTTP/2, and
/// is kept as an alternative of the origin's HTTP/2 (`url_set_conn_peer`,
/// `http_header_a`).
#[test]
fn an_alternative_in_http_2_is_reached_in_http_2() {
    use crate::libraries::Library;
    use crate::tls::Alpn;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    static FAKE: FakeH2 = FakeH2;
    for (src, offer) in [("h1", Alpn::H2), ("h2", Alpn::H2Http11)] {
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::agreeing().unwrap()));
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            h2: Some(&FAKE as &dyn crate::http2::Http2),
            ..Libraries::NONE
        })
        .unwrap();
        let file =
            std::env::temp_dir().join(format!("curl-core-alt-{src}-h2-{}", std::process::id()));
        let mut entries =
            format!("{src} 127.0.0.1 1 h2 127.0.0.1 {PORT} \"20991231 00:00:00\" 0 0\n");
        if src == "h2" {
            // HTTP/2's is looked up first: HTTP/1's, which leads nowhere,
            // is passed over.
            entries += "h1 127.0.0.1 1 h2 nowhere.example 2 \"20991231 00:00:00\" 0 0\n";
        }
        std::fs::write(&file, entries).unwrap();
        let said = b"S\nH 1 0\n:status: 200\ncontent-length: 5\n\
            alt-svc: h2=\"next.example:443\"; ma=60\n\nD 1 5 1\nhello";
        let response = fake::records(said).unwrap();
        let talk = Conversation::replies(&[WELCOME, &response], false).per_send();
        let mut m = serving(Peer::Accepts, &[&talk]);
        let mut e = Easy::new();
        e.set_libraries(libraries);
        e.add_alt_svc_file(Some(file.as_os_str().as_encoded_bytes()))
            .unwrap();
        let mut ran = get_with(&mut m, e, "/", talk.clone(), |o| {
            o.set_url(Some(b"https://127.0.0.1:1/")).unwrap();
        });
        assert_eq!(ran.result, Ok(()), "{src}: {:?}", ran.seen.text());
        assert_eq!(ran.seen.body(), b"hello");
        assert_eq!(backend.log().alpn, Some(offer), "{src}");
        let text = ran.seen.text();
        let connecting =
            format!("Alt-svc connecting from [{src}]127.0.0.1:1 to [h2]127.0.0.1:{PORT}\n");
        assert!(text.contains(&connecting), "{text:?}");
        assert!(
            text.iter()
                .any(|l| l.starts_with("[HTTP/2] [1] OPENED stream")),
            "{text:?}"
        );
        ran.easy.save_alt_svc().unwrap();
        let kept = std::fs::read_to_string(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(
            kept.contains("\nh2 127.0.0.1 1 h2 next.example 443 "),
            "{kept}"
        );
    }
}

/// Over TLS with an HTTP/2 library, ALPN offers `h2` first, which the
/// fake's peer takes, and the connection speaks HTTP/2; `h2` alone by
/// prior knowledge. Without one, or with HTTP/1 asked for, HTTP/1 is
/// offered, which it takes (`alpn_get_spec`). The HTTPS connect filter's
/// one attempt is named for the first it offers (`cf_hc_get_first_alpn`):
/// C's `1st attempt uses h2` at the default version.
#[test]
fn alpn_offers_h2_where_a_library_speaks_it() {
    use crate::libraries::Library;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    static FAKE: FakeH2 = FakeH2;
    use crate::tls::Alpn;
    for (h2, version, offer) in [
        (true, HttpVersion::Any, Alpn::H2Http11),
        (true, HttpVersion::Http2Tls, Alpn::H2Http11),
        (true, HttpVersion::Http2Prior, Alpn::H2),
        (true, HttpVersion::Http11, Alpn::Http11),
        (true, HttpVersion::Http10, Alpn::Http10),
        (false, HttpVersion::Any, Alpn::Http11),
    ] {
        let h2_spoken = matches!(offer, Alpn::H2Http11 | Alpn::H2);
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::agreeing().unwrap()));
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            h2: h2.then_some(&FAKE as &dyn crate::http2::Http2),
            ..Libraries::NONE
        })
        .unwrap();
        let response = if h2_spoken {
            fake::records(RESPONSE).unwrap()
        } else {
            fake::records(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").unwrap()
        };
        let talk = Conversation::replies(&[WELCOME, &response], false).per_send();
        let mut m = serving(Peer::Accepts, &[&talk]);
        let mut e = Easy::new();
        e.set_libraries(libraries);
        let components = crate::components::Components::new().unwrap();
        components.configure(b"https-connect");
        e.set_components(Some(components));
        let url = format!("https://127.0.0.1:{PORT}/");
        let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
            o.set_url(Some(url.as_bytes())).unwrap();
            o.http.version = version;
            o.output.verbose = true;
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        assert_eq!(ran.seen.body(), b"hello");
        let text = ran.seen.text();
        assert_eq!(backend.log().alpn, Some(offer), "{version:?}");
        let opened = text
            .iter()
            .any(|l| l.starts_with("[HTTP/2] [1] OPENED stream"));
        assert_eq!(opened, h2_spoken, "{text:?}");
        let first = if h2_spoken { "h2" } else { "h1" };
        let line = format!("[HTTPS-CONNECT] 1st attempt uses {first} from wanted versions\n");
        assert!(text.contains(&line), "{version:?} {text:?}");
    }
}

/// The application's `Transfer-Encoding: chunked` is dropped over
/// HTTP/2, which frames the body itself, and C says so once the head is
/// made.
#[test]
fn an_asked_chunked_body_goes_plain() {
    let reply: &[u8] = b"S\nH 1 1\n:status: 200\n\n";
    let (ran, _) = h2_get(&[reply], "/up", |o| {
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"abc".to_vec()).unwrap(),
        );
        o.method = Method::Post;
        o.http.headers =
            crate::options::UserHeaders::new([&b"Transfer-Encoding: chunked"[..]]).unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert!(sent.ends_with("\n\nD 1 3 1\nabc"), "{sent}");
    assert!(!sent.contains("transfer-encoding"), "{sent}");
    let out = String::from_utf8(ran.seen.of("out").concat()).unwrap();
    assert!(!out.contains("Transfer-Encoding"), "{out}");
    assert!(
        ran.seen.text().iter().any(|l| l
            == "suppressing chunked transfer encoding on connection using HTTP version 2 or \
                higher\n"),
        "{:?}",
        ran.seen.text()
    );
}

/// A request handed whole to a proxy asks for no upgrade: the proxy, not
/// the origin, would be the one to switch (test 4444).
#[test]
fn a_forwarded_request_asks_for_no_upgrade() {
    let talk = Conversation::new(OK, false);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/u", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2;
        o.set_url(Some(b"http://origin.example/u")).unwrap();
        o.set_proxy_url(Some(format!("127.0.0.1:{PORT}").into_bytes()))
            .unwrap();
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert!(sent.starts_with("GET http://origin.example/u "), "{sent}");
    for name in ["Upgrade", "HTTP2-Settings", "\r\nConnection:"] {
        assert!(!sent.contains(name), "{sent}");
    }
}

/// `--http2` over clear text asks for an upgrade with the client's
/// settings in base64url, and no `Expect:`; a 101 switches the
/// connection, its head handed on as an interim one, and the response
/// comes on stream 1 in HTTP/2, with what followed the 101 read as
/// HTTP/2 (`Curl_http2_upgrade`).
#[test]
fn a_101_switches_an_upgrade_to_http2() {
    let reply: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n\
                         S\nH 1 0\n:status: 200\ncontent-length: 2\n\nD 1 2 1\nok";
    let talk = Conversation::new(reply, false);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/u", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2;
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert!(
        sent.starts_with(&format!(
            "GET /u HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nUser-Agent: curl/test\r\n\
             Accept: */*\r\nUpgrade: h2c\r\nHTTP2-Settings: TUNTPTEwMDtJV1M9NjU1MzY7RVA9MDs\r\n\
             Connection: Upgrade, HTTP2-Settings\r\n\r\n"
        )),
        "{sent}"
    );
    assert_eq!(
        ran.seen.of("interim"),
        [
            &b"HTTP/1.1 101 Switching Protocols\r\n"[..],
            b"Upgrade: h2c\r\n",
            b"\r\n"
        ]
    );
    assert_eq!(
        ran.seen.of("header"),
        [&b"HTTP/2 200 \r\n"[..], b"content-length: 2\r\n", b"\r\n"]
    );
    assert_eq!(ran.seen.body(), b"ok");
    let text = ran.seen.text();
    assert!(
        text.iter()
            .any(|l| l == "Received 101, Switching to HTTP/2\n"),
        "{text:?}"
    );
    assert_eq!(ran.easy.report().response_code(), Some(200));
}

/// An error response that ends the upgraded stream ends it as any: the
/// request went whole in HTTP/1.1, so the client's side has nothing left
/// to reset (`on_stream_frame`'s END_STREAM).
#[test]
fn an_upgraded_stream_ended_by_an_error_is_not_reset() {
    let reply: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n\
                         S\nH 1 1\n:status: 404\n\n";
    let talk = Conversation::new(reply, false);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let components = crate::components::Components::new().unwrap();
    components.configure(b"http/2");
    e.set_components(Some(components));
    let ran = get_with(&mut m, e, "/u", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2;
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    assert_eq!(ran.easy.report().response_code(), Some(404));
    let text = ran.seen.text();
    assert!(
        text.iter().any(|l| l == "[HTTP/2] [1] CLOSED\n"),
        "{text:?}"
    );
    assert!(!text.iter().any(|l| l.contains("abort upload")), "{text:?}");
    let sent = String::from_utf8_lossy(&ran.request).into_owned();
    assert!(!sent.contains("R 1 "), "{sent}");
}

/// A body of unknown size asks for a 100 over HTTP/1.1, but not with an
/// upgrade (`addexpect`): it goes chunked, unannounced.
#[test]
fn an_upgrade_asks_for_no_100() {
    let talk = Conversation::new(OK, false);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/up", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2;
        o.upload = crate::options::UploadSource::Read {
            handler: Handler::read(super::Stream::new(b"abc")).unwrap(),
            rewind: None,
            size: None,
        };
        o.method = Method::Post;
    });
    assert_eq!(ran.result, Ok(()));
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert!(sent.contains("Upgrade: h2c\r\n"), "{sent}");
    assert!(sent.contains("Transfer-Encoding: chunked\r\n"), "{sent}");
    assert!(!sent.contains("Expect"), "{sent}");
}

/// A server that does not take the upgrade answers in HTTP/1.1, and the
/// connection stays HTTP/1.
#[test]
fn an_upgrade_not_taken_is_answered_in_http_1() {
    let talk = Conversation::new(OK, false);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2;
    });
    assert_eq!(ran.result, Ok(()));
    assert_eq!(ran.seen.body(), b"ok\n");
}

/// An idle HTTP/2 connection with frames to read is not taken for dead
/// as an HTTP/1 one with input waiting is: its session reads them, and
/// the next transfer, a second later, when its health is looked at again,
/// reuses it (`http2_connisalive`).
#[test]
fn an_idle_connection_s_frames_are_read_and_it_is_reused() {
    let mut first = RESPONSE.to_vec();
    for _ in 0..600 {
        first.extend_from_slice(b"P\n");
    }
    let second: &[u8] = b"H 3 0\n:status: 200\n\nD 3 2 1\nok";
    let talk = Conversation::replies(&[&first, second], false).per_send();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    for (path, body) in [("/1", &b"hello"[..]), ("/2", b"ok")] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, path, talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
            // The first read leaves frames behind the response.
            o.limits.buffer_size = crate::options::BufferSize::clamped(1024);
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        assert_eq!(ran.seen.body(), body);
        if path == "/2" {
            let text = ran.seen.text();
            assert!(
                text.iter().any(|l| l.starts_with("Reusing existing")),
                "{text:?}"
            );
        }
        clock.advance(std::time::Duration::from_millis(1000));
    }
}

/// A server's SETTINGS that an idle connection's health check reads are
/// traced on the multi's internal trace, as C's internal handle traces
/// them, and a stream limit other than the one last said is news to the
/// multi, which the transfer reusing the connection hears as its next
/// step starts; the limit read is the one the next SETTINGS are told
/// against (`http2_connisalive`, `on_frame_recv`'s
/// `Curl_multi_connchanged`). The C build says the same against a server
/// sending `MAX_CONCURRENT_STREAMS` 5 on an idle connection, the check
/// made by the prune and again by the reuse.
#[test]
fn a_stream_limit_read_while_idle_is_news_to_the_multi() {
    let mut first = b"S 100\nH 1 0\n:status: 200\ncontent-length: 5\n\nD 1 5 1\nhello".to_vec();
    // The first read leaves the frames behind the response, the limit
    // last, to the health check.
    for _ in 0..600 {
        first.extend_from_slice(b"P\n");
    }
    first.extend_from_slice(b"S 5\n");
    let second: &[u8] = b"S 5\nH 3 0\n:status: 200\n\nD 3 2 1\nok";
    let talk = Conversation::replies(&[&first, second], false).per_send();
    let (mut m, clock) = clocked(&[&talk]);
    let components = crate::components::Components::new().unwrap();
    components.set(
        crate::components::Component::Http2,
        crate::components::Level::Info,
    );
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut states = Vec::new();
    for path in ["/1", "/2"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let c = crate::components::Components::new().unwrap();
        c.configure(b"http/2,multi");
        e.set_components(Some(c));
        let ran = get_with(&mut m, e, path, talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
            o.limits.buffer_size = crate::options::BufferSize::clamped(1024);
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        states = ran
            .seen
            .text()
            .into_iter()
            .map(|l| l.trim_end().to_owned())
            .filter(|l| {
                l.starts_with("[MULTI] [") && (l.contains("] -> [") || l.contains("changed"))
                    || l.contains("MAX_CONCURRENT_STREAMS")
            })
            .collect();
        // Idle long enough to be checked.
        clock.advance(std::time::Duration::from_millis(1000));
    }
    let internal = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
    let said: Vec<&str> = internal
        .lines()
        .filter(|l| l.starts_with("* [HTTP/2] ") && !l.contains("FRAME["))
        .collect();
    assert_eq!(
        said,
        [
            "* [HTTP/2] connisalive, recv pending input -> 0, 237",
            "* [HTTP/2] [0] MAX_CONCURRENT_STREAMS: 5",
            "* [HTTP/2] [0] ENABLE_PUSH: TRUE",
            "* [HTTP/2] [0] notify MAX_CONCURRENT_STREAMS: 5",
            "* [HTTP/2] conn alive -> 1, input_pending=0",
            // Looked at again as it is reused, though the prune just did.
            "* [HTTP/2] conn alive -> 1, input_pending=0",
        ],
        "{internal}"
    );
    // The second transfer's lines, as the C build's but for the limit the
    // server says again, which is no news.
    assert_eq!(
        states,
        [
            "[MULTI] [INIT] -> [SETUP], err=0",
            "[MULTI] [SETUP] -> [CONNECT], err=0",
            "[MULTI] [CONNECT] -> [CONNECTING], err=0",
            "[MULTI] [CONNECTING] multi changed, check CONNECT_PEND queue",
            "[MULTI] [CONNECTING] -> [PROTOCONNECT], err=0",
            "[MULTI] [PROTOCONNECT] -> [DO], err=0",
            "[MULTI] [DO] -> [DID], err=0",
            "[MULTI] [DID] -> [PERFORMING], err=0",
            "[HTTP/2] [0] MAX_CONCURRENT_STREAMS: 5",
            "[MULTI] [PERFORMING] -> [FINISH], err=0",
            "[MULTI] [FINISH] -> [DONE], err=0",
            "[MULTI] [DONE] -> [COMPLETED], err=0",
            "[MULTI] [COMPLETED] -> [MSGSENT], err=0",
        ],
        "{states:#?}"
    );
}

/// A stream limit read while idle in a read that fails leaves the
/// connection dead all the same, and the next transfer makes a new one:
/// a failed read is "immediate error, considered dead"
/// (`http2_connisalive`). The prune a second after the last finds it so
/// and closes it, saying nothing on the transfer (`cpool_prune_dead`),
/// before its search would. So does the C build against an h2c server
/// whose idle connection sends a lower limit and a flood of SETTINGS
/// that nghttp2 fails in the same read.
#[test]
fn a_stream_limit_read_while_idle_in_a_failed_read_is_dead() {
    let mut first = b"S 100\nH 1 0\n:status: 200\ncontent-length: 5\n\nD 1 5 1\nhello".to_vec();
    for _ in 0..600 {
        first.extend_from_slice(b"P\n");
    }
    // The limit, then what the session cannot read.
    first.extend_from_slice(b"S 5\nX\n");
    let talk = Conversation::replies(&[&first], false).per_send();
    let fresh =
        Conversation::replies(&[b"S 100\nH 1 0\n:status: 200\n\nD 1 2 1\nok"], false).per_send();
    let (mut m, clock) = clocked(&[&talk, &fresh]);
    let components = crate::components::Components::new().unwrap();
    components.configure(b"http/2,multi");
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    for (path, body, conversation) in [("/1", &b"hello"[..], &talk), ("/2", b"ok", &fresh)] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, path, conversation.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
            o.limits.buffer_size = crate::options::BufferSize::clamped(1024);
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        assert_eq!(ran.seen.body(), body);
        let text = ran.seen.text();
        assert!(
            !text.iter().any(|l| l.starts_with("Reusing existing")
                || l.ends_with("seems to be dead, terminating\n")),
            "{text:?}"
        );
        clock.advance(std::time::Duration::from_millis(1000));
    }
    assert!(!fresh.received().is_empty(), "a new connection was made");
    // The internal handle says the session's failure, then the prune's
    // close, as C's does.
    let internal = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
    let said: Vec<&str> = internal
        .lines()
        .filter(|l| {
            !l.contains("FRAME[") && !l.contains("MAX_CONCURRENT") && !l.contains("ENABLE_PUSH")
        })
        .skip_while(|l| !l.starts_with("* [HTTP/2] connisalive"))
        .take(5)
        .collect();
    assert_eq!(
        said,
        [
            "* [HTTP/2] connisalive, recv pending input -> 0, 239",
            "* nghttp2 recv error -505: Received bad client magic byte string",
            "* [HTTP/2] conn alive -> 0, input_pending=0",
            "* shutting down connection #0",
            "* [MULTI] shutdown start on connection",
        ],
        "{internal}"
    );
}

/// An idle connection whose server closed it, sending no GOAWAY, is alive
/// to its health check: the end of the stream is nothing for the session
/// to read, which still wants more (`http2_connisalive`'s
/// `should_close_session`). The next transfer reuses it, and fails as the
/// server's close reaches its stream. The C build, against a server that
/// sends its FIN a moment after its response, says the same of its
/// internal handle a second and a half later, reuses the connection, and
/// fails the transfer with `CURLE_HTTP2`, making no new connection.
#[test]
fn an_idle_connection_its_server_closed_is_alive_and_reused() {
    let talk = Conversation::replies(&[RESPONSE], true).per_send();
    let (mut m, clock) = clocked(&[&talk]);
    let components = crate::components::Components::new().unwrap();
    components.set(
        crate::components::Component::Http2,
        crate::components::Level::Info,
    );
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut results = Vec::new();
    for path in ["/1", "/2"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, path, talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
        });
        let reused = ran
            .seen
            .text()
            .iter()
            .any(|l| l.starts_with("Reusing existing"));
        results.push((ran.result, reused));
        // Idle long enough to be checked.
        clock.advance(std::time::Duration::from_millis(1500));
    }
    assert_eq!(
        results,
        [(Ok(()), false), (Err(ErrorKind::Http2), true)],
        "the second reuses the closed connection and fails"
    );
    let internal = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
    let said: Vec<&str> = internal
        .lines()
        .filter(|l| l.starts_with("* [HTTP/2] ") && !l.contains("FRAME["))
        .take(2)
        .collect();
    assert_eq!(
        said,
        [
            "* [HTTP/2] connisalive, recv pending input -> 0, 0",
            "* [HTTP/2] conn alive -> 1, input_pending=0",
        ],
        "{internal}"
    );
}

/// A body the application refuses resets its stream with what C resets
/// it with, PROTOCOL_ERROR (`h2_xfer_write_resp`).
#[test]
fn a_refused_body_resets_its_stream_as_c_does() {
    struct Refuses;
    impl WriteHandler for Refuses {
        fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
            Write::Fail
        }
    }
    let reply: &[u8] = b"S\nH 1 0\n:status: 200\n\nD 1 5 0\nhello";
    let talk = Conversation::replies(&[reply], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let components = crate::components::Components::new().unwrap();
    components.configure(b"http/2");
    e.set_components(Some(components));
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
        o.callbacks.write = Some(Handler::write(Refuses).unwrap());
    });
    assert_eq!(ran.result, Err(ErrorKind::WriteError));
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.contains("R 1 1\n"), "{sent}");
    // Its window is left as it was: the stream is done with.
    let text = ran.seen.text();
    let failed = "error 23 writing 5 bytes of data, RST-ing stream\n";
    let at = text.iter().position(|l| l.contains(failed));
    let after = &text[at.unwrap_or_else(|| panic!("{text:#?}"))..];
    assert!(
        !after.iter().any(|l| l.contains("local window")),
        "{after:#?}"
    );
}

/// A multi with a manual clock, its server answering on `talks`.
fn clocked(talks: &[&Conversation]) -> (Multi, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut net = FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts);
    for talk in talks {
        net = net.with_conversation(at, (*talk).clone());
    }
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), clock)
}

/// An idle HTTP/2 connection is sent a PING by the upkeep once the
/// calling handle's interval has passed since it was given back, 60
/// seconds unless set, and not a millisecond before; the PING starts the
/// interval again (`conn_upkeep`, `cf_h2_keep_alive`).
#[test]
fn an_idle_connection_is_pinged_once_its_upkeep_interval_passed() {
    for interval in [None, Some(5000), Some(0)] {
        let talk = Conversation::replies(&[RESPONSE], false).per_send();
        let (mut m, clock) = clocked(&[&talk]);
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
            if let Some(ms) = interval {
                o.limits.reuse.upkeep = crate::options::UpkeepInterval(Duration::from_millis(ms));
            }
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        let pings = || talk.received().windows(2).filter(|w| w == b"P\n").count();
        let request = talk.received().len();
        let ms = interval.unwrap_or(60_000);
        let upkeep = |m: &mut Multi| m.upkeep_for(&ran.easy, &mut NoEvents).unwrap();
        if ms > 0 {
            clock.advance(Duration::from_millis(ms - 1));
            upkeep(&mut m);
            assert_eq!(talk.received().len(), request, "{ms} ms: early");
            clock.advance(Duration::from_millis(1));
        }
        upkeep(&mut m);
        assert_eq!(&talk.received()[request..], b"P\n", "{ms} ms: due");
        if ms > 0 {
            upkeep(&mut m);
            clock.advance(Duration::from_millis(ms - 1));
            upkeep(&mut m);
            assert_eq!(pings(), 1, "{ms} ms: the interval starts again");
            clock.advance(Duration::from_millis(1));
        }
        upkeep(&mut m);
        assert_eq!(pings(), 2, "{ms} ms: due again");
    }
}

/// The server's SETTINGS, read while the transfer sends, runs it again
/// in the next pass, as they may open a stream held for want of window
/// with no WINDOW_UPDATE (`on_frame_recv`'s SETTINGS marks the reading
/// transfer dirty while it wants to send). The C build waits so in
/// pytest's test_07_15 over HTTP/2: the SETTINGS read in the pass that
/// sends the first 64 KiB, "multi_wait(fds=2, timeout=0) tinternal=0"
/// follows, and the next pass reads more of the body.
#[test]
fn settings_read_while_sending_run_the_transfer_again() {
    use crate::handler::{Read, ReadHandler};
    use std::sync::atomic::{AtomicUsize, Ordering};
    /// Paused while its count is `usize::MAX`; then that many bytes, as
    /// much as each read takes, then the end.
    struct Body(Arc<AtomicUsize>);
    impl ReadHandler for Body {
        fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
            let left = self.0.load(Ordering::Relaxed);
            if left == usize::MAX {
                return Read::Pause;
            }
            let Some(n) = std::num::NonZeroUsize::new(left.min(buf.len())) else {
                return Read::Eof;
            };
            buf[..n.get()].fill(b'x');
            self.0.store(left - n.get(), Ordering::Relaxed);
            Read::Data(n)
        }
    }
    // The stream's window holds 4 bytes of the body, so more than the
    // stream takes stays the request's to send; the second SETTINGS
    // comes only once let.
    let talk = Conversation::replies(&[b"S 100 4\n", b"S 100 4\n"], false)
        .greeting()
        .volunteering(1)
        .held();
    talk.allow(1);
    let (mut m, _clock) = clocked(&[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let left = Arc::new(AtomicUsize::new(usize::MAX));
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/up");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.http.version = HttpVersion::Http2Prior;
    o.method = Method::Upload;
    o.upload = crate::options::UploadSource::Read {
        handler: Handler::read(Body(left.clone())).unwrap(),
        rewind: None,
        size: None,
    };
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..5 {
        m.perform(&mut NoEvents).unwrap();
    }
    // The first SETTINGS read while the body is paused, it comes.
    left.store(200_000, Ordering::Relaxed);
    m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
    for _ in 0..5 {
        m.perform(&mut NoEvents).unwrap();
    }
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.ends_with("D 1 4 0\nxxxx"), "{sent}");
    assert_ne!(
        m.timeout(),
        Some(Duration::ZERO),
        "held, the transfer waits"
    );
    talk.allow(2);
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.timeout(), Some(Duration::ZERO), "{sent}");
}

/// A handle that performed on its own keeps its connections alive through
/// the multi it performed in (`curl_easy_upkeep` after
/// `curl_easy_perform`): the idle HTTP/2 connection is sent its PING.
#[test]
fn a_handle_s_own_multi_keeps_its_connection_alive() {
    let talk = Conversation::replies(&[RESPONSE], false).per_send();
    let (mut m, clock) = clocked(&[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    let request = talk.received().len();
    let mut easy = ran.easy;
    // The multi it ran in becomes its own, as `perform` keeps one.
    let own = crate::easy::Own {
        multi: m,
        events: None,
    };
    easy.private = Some(Box::new(crate::easy::Private(Box::new(own))));
    clock.advance(Duration::from_secs(60));
    easy.upkeep().unwrap();
    assert_eq!(&talk.received()[request..], b"P\n");
}

/// Whether the share's pool, the application's lock on it and the
/// share's own network are held, as a socket closes.
#[derive(Clone)]
struct LocksSeen {
    share: crate::share::Share,
    app: std::sync::Arc<std::sync::atomic::AtomicBool>,
    seen: std::sync::Arc<curl_alloc::Lock<Vec<(bool, bool, bool)>>>,
}

impl crate::handler::SocketCloser for LocksSeen {
    fn close(&self, _: crate::conn::io::SocketKey) {
        let app = self.app.load(std::sync::atomic::Ordering::Relaxed);
        let pool = self.share.pool_is_locked();
        let net = self.share.net_is_locked();
        self.seen.lock().unwrap().push((pool, app, net));
    }
}

impl crate::share::ShareLock for LocksSeen {
    fn lock(&self, _: crate::share::Kind, _: crate::share::Access) {
        self.app.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn unlock(&self, _: crate::share::Kind) {
        self.app.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

/// An idle connection of a share whose keep-alive fails is closed once
/// the share's lock and the application's are let go, by a multi's
/// upkeep and by a handle's own, and out of the share's own network's
/// lock: a closer reaching the share again waits on none of them. C
/// closes it under both (DIVERGENCE.md).
#[test]
fn a_share_s_connection_whose_upkeep_fails_closes_out_of_its_locks() {
    use crate::share::{Kind, Share};
    for in_multi in [true, false] {
        // The request goes; the PING after it finds the peer gone.
        let talk = Conversation::replies(&[RESPONSE], false)
            .per_send()
            .breaking_after(1);
        let (mut m, clock) = clocked(&[&talk]);
        let share = Share::new().unwrap();
        share.keep(Kind::Connections).unwrap();
        let locks = LocksSeen {
            share: share.clone(),
            app: std::sync::Arc::default(),
            seen: std::sync::Arc::default(),
        };
        let watch = || Handler::<dyn crate::share::ShareLock>::new(locks.clone(), |b| b).unwrap();
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        e.set_share_watched(share.clone(), watch()).unwrap();
        let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
            let closer = Handler::socket_closer(locks.clone()).unwrap();
            o.sockets.make_mut().unwrap().close = Some(closer);
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        assert_eq!(share.pool().len(), 1, "kept by the share");
        let mut asking = Easy::new();
        asking.set_share_watched(share.clone(), watch()).unwrap();
        asking.options_mut().limits.reuse.upkeep =
            crate::options::UpkeepInterval(Duration::from_millis(1));
        clock.advance(Duration::from_secs(60));
        if in_multi {
            m.upkeep_for(&asking, &mut NoEvents).unwrap();
        } else {
            // A handle no multi ran reads the system's clock, past a
            // millisecond after the test's started.
            std::thread::sleep(Duration::from_millis(2));
            asking.upkeep().unwrap();
        }
        assert_eq!(share.pool().len(), 0, "in_multi {in_multi}: closed");
        assert_eq!(
            *locks.seen.lock().unwrap(),
            [(false, false, false)],
            "in_multi {in_multi}"
        );
    }
}

/// An idle HTTP/1 connection is sent nothing by the upkeep: it has no
/// keep-alive of its own to send (`Curl_cf_def_conn_keep_alive`).
#[test]
fn an_idle_http1_connection_is_sent_nothing_by_the_upkeep() {
    let talk = Conversation::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false);
    let (mut m, clock) = clocked(&[&talk]);
    let ran = get_with(&mut m, Easy::new(), "/", talk.clone(), |_| {});
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    let request = talk.received();
    clock.advance(Duration::from_secs(60));
    m.upkeep_for(&ran.easy, &mut NoEvents).unwrap();
    assert_eq!(talk.received(), request);
}

/// A connection in use is due its PING an interval after it was found
/// connected, as an idle one is after it was given back; with a stream
/// open, the PING goes with the transfer's next send, which alone can
/// frame the stream's body. A share's connection lent to the multi is
/// asked of the multi by a handle on that share, and goes the same way;
/// a handle on another share asks that one's, which does not have it.
#[test]
fn a_connection_in_use_is_pinged_with_its_transfer_s_next_send() {
    use crate::share::{Kind, Share};
    #[derive(Debug, PartialEq)]
    enum On {
        Multi,
        Share,
        ShareAskedByAnother,
    }
    for on in [On::Multi, On::Share, On::ShareAskedByAnother] {
        let talk = Conversation::replies(&[RESPONSE], false).per_send().held();
        let (mut m, clock) = clocked(&[&talk]);
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        if on != On::Multi {
            let share = Share::new().unwrap();
            share.keep(Kind::Connections).unwrap();
            e.set_share(Some(share)).unwrap();
        }
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.http.version = HttpVersion::Http2Prior;
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
        let request = talk.received();
        assert!(
            request.ends_with(b"U 1 10420224\n"),
            "{on:?}: the request and its window went: {:?}",
            String::from_utf8_lossy(&request)
        );
        let lent = usize::from(on != On::Multi);
        assert_eq!(m.lent_connections(), lent, "{on:?}");
        clock.advance(Duration::from_secs(60));
        match on {
            On::Multi | On::Share => m.upkeep(id, &mut NoEvents).unwrap().unwrap(),
            On::ShareAskedByAnother => {
                let mut other = Easy::new();
                let share = Share::new().unwrap();
                share.keep(Kind::Connections).unwrap();
                other.set_share(Some(share)).unwrap();
                m.upkeep_for(&other, &mut NoEvents).unwrap();
            }
        }
        assert_eq!(
            talk.received(),
            request,
            "{on:?}: not sent beside the transfer"
        );
        talk.allow(1);
        assert_eq!(
            drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
            Ok(())
        );
        let ping: &[u8] = match on {
            On::Multi | On::Share => b"P\n",
            On::ShareAskedByAnother => b"",
        };
        assert_eq!(&talk.received()[request.len()..], ping, "{on:?}");
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A share's connection lent to a multi other than the caller's, or
/// kept alive from a handle with no multi, is asked of the multi that has
/// it, which keeps it alive as it gets to it: judged due when asked, one
/// PING for asks made before it gets to it, the most overdue deciding,
/// and the PING going with its transfer's next send.
#[test]
#[cfg(debug_assertions)] // The pool counts its leases in debug builds only.
fn a_share_s_connection_lent_elsewhere_is_kept_alive_as_asked() {
    use crate::share::{Kind, Share};
    #[derive(Debug, PartialEq)]
    enum Ask {
        /// By another multi, past the interval.
        Due,
        /// By no multi, past the interval.
        DueWithoutMulti,
        /// A millisecond short of it, the holder getting to it later.
        Early,
        /// Past a short interval, then short of a long one.
        DueThenEarly,
        /// By another multi, past the interval, the holder's transfer then
        /// given up before it steps.
        DueThenRemoved,
        /// By another multi, past the interval, a second transfer then
        /// joining the connection and sending its request.
        DueThenJoined,
        /// By another multi, past the interval, the holder's transfer
        /// having its whole response, paused, then given up: it sends
        /// nothing more, and gives the connection back.
        DueThenRemovedQuiet,
    }
    let asks = [
        Ask::Due,
        Ask::DueWithoutMulti,
        Ask::Early,
        Ask::DueThenEarly,
        Ask::DueThenRemoved,
        Ask::DueThenJoined,
        Ask::DueThenRemovedQuiet,
    ];
    for ask in asks {
        let talk = Conversation::replies(&[RESPONSE], false).per_send().held();
        let (mut holder, clock) = clocked(&[&talk]);
        let mut other: Multi = Multi::with_env(Env {
            clock: Box::new(clock.clone()),
            net: Box::new(FakeNet::new(clock.clone())),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        })
        .unwrap();
        let share = Share::new().unwrap();
        share.keep(Kind::Connections).unwrap();
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        e.set_share(Some(share.clone())).unwrap();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.http.version = HttpVersion::Http2Prior;
        if ask == Ask::DueThenRemovedQuiet {
            o.callbacks.write = Some(Handler::write(PausesFirst::default()).unwrap());
            talk.allow(1);
        }
        let id = holder.add(Box::new(e), (), &mut NoEvents).unwrap();
        for _ in 0..3 {
            holder.perform(&mut NoEvents).unwrap();
        }
        assert_eq!(holder.lent_connections(), 1, "{ask:?}");
        let request = talk.received();
        let asking = |ms: u64| {
            let mut e = Easy::new();
            e.set_share(Some(share.clone())).unwrap();
            e.options_mut().limits.reuse.upkeep =
                crate::options::UpkeepInterval(Duration::from_millis(ms));
            e
        };
        match ask {
            Ask::Due | Ask::DueThenRemoved | Ask::DueThenJoined | Ask::DueThenRemovedQuiet => {
                clock.advance(Duration::from_secs(60));
                other.upkeep_for(&asking(60_000), &mut NoEvents).unwrap();
            }
            Ask::DueWithoutMulti => {
                // A handle no multi ran reads the system's clock, past a
                // millisecond after the test's started.
                clock.advance(Duration::from_secs(60));
                asking(1).upkeep().unwrap();
            }
            Ask::Early => {
                clock.advance(Duration::from_millis(59_999));
                other.upkeep_for(&asking(60_000), &mut NoEvents).unwrap();
                clock.advance(Duration::from_secs(10));
            }
            Ask::DueThenEarly => {
                clock.advance(Duration::from_secs(30));
                other.upkeep_for(&asking(5_000), &mut NoEvents).unwrap();
                other.upkeep_for(&asking(60_000), &mut NoEvents).unwrap();
            }
        }
        assert_eq!(talk.received(), request, "{ask:?}: asked, not done");
        if ask == Ask::DueThenJoined {
            // The PING goes with the next send on the connection, the
            // joining transfer's request.
            let mut e = Easy::new();
            e.set_libraries(with_h2());
            e.set_share(Some(share.clone())).unwrap();
            let o = e.options_mut();
            o.set_url(Some(url.as_bytes())).unwrap();
            o.http.version = HttpVersion::Http2Prior;
            let joined = holder.add(Box::new(e), (), &mut NoEvents).unwrap();
            for _ in 0..3 {
                holder.perform(&mut NoEvents).unwrap();
            }
            let sent = String::from_utf8(talk.received()[request.len()..].to_vec()).unwrap();
            assert!(sent.contains("H 3 1\n"), "{ask:?}: {sent:?}");
            assert_eq!(sent.matches("P\n").count(), 1, "{ask:?}: {sent:?}");
            holder.remove(joined, &mut NoEvents).unwrap();
            holder.remove(id, &mut NoEvents).unwrap();
        } else if ask == Ask::DueThenRemoved || ask == Ask::DueThenRemovedQuiet {
            // Its stream reset, the connection is kept alive as it is
            // given back, before its return starts the interval again.
            holder.remove(id, &mut NoEvents).unwrap();
            let sent = String::from_utf8(talk.received()[request.len()..].to_vec()).unwrap();
            assert!(sent.contains("P\n"), "{ask:?}: {sent:?}");
        } else {
            talk.allow(1);
            assert_eq!(
                drive_to_completion(&mut holder, id, &mut NoEvents).unwrap(),
                Ok(())
            );
            let ping: &[u8] = match ask {
                Ask::Early => b"",
                _ => b"P\n",
            };
            assert_eq!(&talk.received()[request.len()..], ping, "{ask:?}");
            holder.remove(id, &mut NoEvents).unwrap();
        }
        let leased = share.pool().leased();
        assert_eq!(leased, 0, "{ask:?}: given back");
    }
}

/// A read that comes to nothing yet, its stream still open, while what
/// it leaves to send cannot go, fails with the send's failure: C's
/// `cf_h2_recv` lets an egress failure replace a `CURLE_AGAIN` (upstream
/// 2b59a7fcda). Here the answer to the server's PING, after the
/// response's first DATA, meets a connection gone.
#[test]
fn a_read_that_got_nothing_yet_fails_as_its_send_fails() {
    let talk = Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naaP\n"], false)
        .per_send()
        .breaking_after(1);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let c = crate::components::Components::new().unwrap();
    c.configure(b"http/2");
    e.set_components(Some(c));
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
    });
    assert_eq!(
        ran.result,
        Err(ErrorKind::SendError),
        "{:?}",
        ran.seen.text()
    );
    assert_eq!(ran.seen.body(), b"aa");
    let text = ran.seen.text();
    assert!(
        text.iter()
            .any(|l| l.starts_with("[HTTP/2] [1] cf_recv(len=16384) -> 55, 0,")),
        "{text:?}"
    );
}

/// An idle connection whose PING cannot be sent is closed by the upkeep
/// (`conn_upkeep`'s `cpool_conn_close`): the next transfer makes another.
#[test]
fn an_idle_connection_whose_ping_fails_is_closed() {
    // The sends of the first transfer, which all go.
    const SENDS: usize = 1;
    for breaks in [false, true] {
        let mut talk = Conversation::replies(&[RESPONSE], false).per_send();
        if breaks {
            talk = talk.breaking_after(SENDS);
        }
        let fresh =
            Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nok"], false).per_send();
        let (mut m, clock) = clocked(&[&talk, &fresh]);
        let mut texts = Vec::new();
        for (path, talk) in [("/1", &talk), ("/2", &fresh)] {
            let mut e = Easy::new();
            e.set_libraries(with_h2());
            let ran = get_with(&mut m, e, path, talk.clone(), |o| {
                o.http.version = HttpVersion::Http2Prior;
            });
            // The first connection has no answer for a second request.
            if path == "/1" || breaks {
                assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
            }
            texts.push(ran.seen.text());
            if path == "/1" {
                clock.advance(Duration::from_secs(60));
                m.upkeep_for(&ran.easy, &mut NoEvents).unwrap();
            }
        }
        let reused = texts[1].iter().any(|l| l.starts_with("Reusing existing"));
        assert_eq!(reused, !breaks, "{:?}", texts[1]);
        assert_eq!(fresh.received().is_empty(), !breaks);
    }
}

/// The interval starts again as each transfer gives its connection back,
/// another still on it (`Curl_cpool_return`): one interval less a
/// millisecond after the first is done, the second's next send carries
/// no PING. A share's connection lent to the multi starts it again as
/// one of its own does.
#[test]
fn the_upkeep_interval_starts_as_one_of_two_transfers_is_done() {
    use crate::share::{Kind, Share};
    for shared in [false, true] {
        let replies: [&[u8]; 4] = [
            b"S\nH 1 0\n:status: 200\n\n",
            b"",
            b"D 1 2 1\naa",
            b"H 3 0\n:status: 200\n\nD 3 1 1\nc",
        ];
        let talk = Conversation::replies(&replies, false).per_send().held();
        talk.allow(2);
        let (mut m, clock) = clocked(&[&talk]);
        let share = Share::new().unwrap();
        share.keep(Kind::Connections).unwrap();
        let mut ids = Vec::new();
        for path in ["/a", "/b"] {
            let mut e = Easy::new();
            e.set_libraries(with_h2());
            if shared {
                e.set_share(Some(share.clone())).unwrap();
            }
            let o = e.options_mut();
            let url = format!("http://127.0.0.1:{PORT}{path}");
            o.set_url(Some(url.as_bytes())).unwrap();
            o.limits.total = crate::time::TimeLimit::from_millis(200_000);
            o.http.version = HttpVersion::Http2Prior;
            ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
            for _ in 0..3 {
                m.perform(&mut NoEvents).unwrap();
            }
        }
        assert_eq!(m.lent_connections(), usize::from(shared));
        clock.advance(Duration::from_secs(30));
        talk.allow(3);
        assert_eq!(
            drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap(),
            Ok(())
        );
        m.remove(ids[0], &mut NoEvents).unwrap();
        clock.advance(Duration::from_millis(59_999));
        m.upkeep(ids[1], &mut NoEvents).unwrap().unwrap();
        talk.allow(4);
        assert_eq!(
            drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap(),
            Ok(())
        );
        let sent = String::from_utf8(talk.received()).unwrap();
        assert!(sent.contains("H 3 1\n"), "shared {shared}: {sent}");
        assert!(!sent.contains("P\n"), "shared {shared}: {sent}");
        m.remove(ids[1], &mut NoEvents).unwrap();
    }
}

/// The interval starts again as a transfer gives its connection back,
/// however long it was found connected before (`Curl_cpool_return`).
#[test]
fn the_upkeep_interval_starts_as_the_connection_is_given_back() {
    let talk = Conversation::replies(&[RESPONSE], false).per_send().held();
    let (mut m, clock) = clocked(&[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.http.version = HttpVersion::Http2Prior;
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..3 {
        m.perform(&mut NoEvents).unwrap();
    }
    clock.advance(Duration::from_secs(30));
    talk.allow(1);
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    let easy = m.remove(id, &mut NoEvents).unwrap().easy;
    let request = talk.received();
    clock.advance(Duration::from_millis(59_999));
    m.upkeep_for(&easy, &mut NoEvents).unwrap();
    assert_eq!(talk.received(), request, "given back 59999 ms ago");
    clock.advance(Duration::from_millis(1));
    m.upkeep_for(&easy, &mut NoEvents).unwrap();
    assert_eq!(&talk.received()[request.len()..], b"P\n");
}

/// An idle HTTP/2 connection is looked at each time it could be reused,
/// as an HTTP/1 one is: a GOAWAY waiting on it is read even within a
/// second of its return, and the connection let go and a new one made
/// (`Curl_cpool_conn_seems_healthy`, which spares only a connection in
/// use a second look within a second).
#[test]
fn an_idle_connection_s_health_is_looked_at_each_time() {
    for (after_ms, reused) in [(0, false), (999, false), (1000, false)] {
        let mut first = RESPONSE.to_vec();
        for _ in 0..600 {
            first.extend_from_slice(b"P\n");
        }
        first.extend_from_slice(b"G 1 0\n");
        let second: &[u8] = b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nok";
        let talk = Conversation::replies(&[&first], false).per_send();
        let fresh = Conversation::replies(&[second], false).per_send();
        let clock = ManualClock::new().unwrap();
        let at = SocketAddr::from(([127, 0, 0, 1], PORT));
        let net = FakeNet::new(clock.clone())
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, talk.clone())
            .with_conversation(at, fresh.clone());
        let env = Env {
            clock: Box::new(clock.clone()),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m = Multi::with_env(env).unwrap();
        for (path, body, talk) in [("/1", &b"hello"[..], &talk), ("/2", b"ok", &fresh)] {
            let mut e = Easy::new();
            e.set_libraries(with_h2());
            let ran = get_with(&mut m, e, path, talk.clone(), |o| {
                o.http.version = HttpVersion::Http2Prior;
                // The first read leaves the frames behind the response.
                o.limits.buffer_size = crate::options::BufferSize::clamped(1024);
            });
            assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
            assert_eq!(ran.seen.body(), body);
            if path == "/2" {
                let text = ran.seen.text();
                let was = text.iter().any(|l| l.starts_with("Reusing existing"));
                assert_eq!(was, reused, "{after_ms} ms: {text:?}");
            }
            clock.advance(std::time::Duration::from_millis(after_ms));
        }
    }
}

/// An HTTP/2 connection that shuts down says GOAWAY first, no stream of
/// the server's served (`cf_h2_shutdown`).
#[test]
fn a_connection_shutting_down_says_goaway() {
    let (ran, talk) = h2_get(&[RESPONSE], "/", |o| o.limits.reuse.forbid = true);
    assert_eq!(ran.result, Ok(()));
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.ends_with("\n\nG 0 0\n"), "{sent}");
}

/// A stream reset with HTTP_1_1_REQUIRED is made again in HTTP/1.1, on a
/// fresh connection whose TLS offers HTTP/1.1 alone, its failure let go
/// (`Curl_h2_http_1_1_error`, "Downgrades to HTTP/1.1").
#[test]
fn http_1_1_required_downgrades_the_request() {
    use crate::libraries::Library;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    static FAKE: FakeH2 = FakeH2;
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::agreeing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        h2: Some(&FAKE),
        ..Libraries::NONE
    })
    .unwrap();
    let refused = fake::records(b"S\nR 1 13\n").unwrap();
    let ok = fake::records(OK).unwrap();
    let first = Conversation::replies(&[WELCOME, &refused], false).per_send();
    let second = Conversation::replies(&[WELCOME, &ok], false).per_send();
    let mut m = serving(Peer::Accepts, &[&first, &second]);
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let url = format!("https://127.0.0.1:{PORT}/");
    let ran = get_with(&mut m, e, "/", second.clone(), |o| {
        o.set_url(Some(url.as_bytes())).unwrap();
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    assert_eq!(ran.seen.body(), b"ok\n");
    assert_eq!(backend.log().alpn, Some(crate::tls::Alpn::Http11));
    assert_eq!(backend.log().sessions, 2);
    let text = ran.seen.text();
    assert!(
        text.iter().any(|l| l == "Downgrades to HTTP/1.1\n"),
        "{text:?}"
    );
    assert_eq!(ran.easy.report().failure(), None, "the failure let go");
}

/// A transfer that speaks HTTP/1.1 only does not reuse a connection
/// that speaks HTTP/2, nor one that wants HTTP/2 alone one that speaks
/// HTTP/1 (`url_match_http_version`).
#[test]
fn a_connection_is_reused_only_by_a_transfer_that_speaks_its_version() {
    let h2 = Conversation::replies(&[RESPONSE], false).per_send();
    let h1 = Conversation::new(OK, false);
    let mut m = serving(Peer::Accepts, &[&h2, &h1]);
    for (version, body) in [
        (HttpVersion::Http2Prior, &b"hello"[..]),
        (HttpVersion::Http11, b"ok\n"),
    ] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, "/", h1.clone(), |o| o.http.version = version);
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        assert_eq!(ran.seen.body(), body);
        assert!(
            !ran.seen.text().iter().any(|l| l.starts_with("Reusing")),
            "{:?}",
            ran.seen.text()
        );
    }
}

/// A stream's failure leaves its HTTP/2 connection to the next
/// transfer.
#[test]
fn a_stream_s_failure_keeps_the_connection() {
    let second: &[u8] = b"H 3 0\n:status: 200\n\nD 3 2 1\nok";
    let talk = Conversation::replies(&[b"S\nR 1 2\n", second], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    for (path, result) in [("/1", Err(ErrorKind::Http2Stream)), ("/2", Ok(()))] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, path, talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
        });
        assert_eq!(ran.result, result, "{:?}", ran.seen.text());
        if path == "/2" {
            assert_eq!(ran.seen.body(), b"ok");
            assert!(
                ran.seen.text().iter().any(|l| l.starts_with("Reusing")),
                "{:?}",
                ran.seen.text()
            );
        }
    }
}

/// A transfer's failure that is not the connection's leaves its HTTP/2
/// connection open: an error status failed on, the next transfer reusing
/// the connection, and a refusal that stops the upload
/// (`streamclose`, which closes no connection that multiplexes; pytest
/// `test_02_15`, `test_07_43`).
#[test]
fn a_transfer_s_failure_keeps_the_multiplexed_connection() {
    let failed: &[u8] = b"S\nH 1 1\n:status: 404\n\n";
    let second: &[u8] = b"H 3 0\n:status: 200\n\nD 3 2 1\nok";
    let talk = Conversation::replies(&[failed, second], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    for (path, result) in [("/1", Err(ErrorKind::HttpReturnedError)), ("/2", Ok(()))] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, path, talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
            o.http.fail_on_error = true;
        });
        assert_eq!(ran.result, result, "{:?}", ran.seen.text());
        let kept = format!("Connection #0 to host 127.0.0.1:{PORT} left intact\n");
        assert_eq!(ran.seen.text().last(), Some(&kept));
    }
    // The upload stopped, its stream reset (`a_refusal_mid_upload_is_the_response`).
    let reply: &[u8] = b"S\nH 1 1\n:status: 413\n\n";
    let (ran, _) = h2_get(&[reply], "/up", |o| {
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap(),
        );
        o.method = Method::Post;
    });
    let text = ran.seen.text();
    assert!(
        text.iter()
            .any(|l| l == "HTTP error before end of send, stop sending\n"),
        "{text:?}"
    );
    let kept = format!("Connection #0 to host 127.0.0.1:{PORT} left intact\n");
    assert_eq!(text.last(), Some(&kept));
    // A redirect heard with much of the body still to go: the rest is
    // not sent, but the stream's end is no connection's, and the body of
    // the redirect is ignored (`http_perhapsrewind`, test `07_44`).
    let reply: &[u8] = b"S\nH 1 1\n:status: 307\nlocation: /b\n\n";
    let (ran, _) = h2_get(&[reply], "/up", |o| {
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap(),
        );
        o.method = Method::Upload;
        o.http.follow = crate::options::Follow::All;
        o.http.max_redirects = crate::options::MaxRedirects::clamped(0);
    });
    assert_eq!(ran.result, Err(ErrorKind::TooManyRedirects));
    let text = ran.seen.text();
    let at = |line: &str| text.iter().position(|l| l == line);
    assert!(
        at("Ignoring the response-body\n").is_some()
            && text
                .iter()
                .any(|l| l.starts_with("close instead of sending")),
        "{text:?}"
    );
    assert!(at(&kept).is_some(), "{text:?}");
}

/// A refusal or a redirect that ends the stream while the body still
/// goes is the response: the body stops by a reset, which does not fail
/// the response already whole (`on_stream_frame`'s END_STREAM, test
/// 07_43).
#[test]
fn a_refusal_mid_upload_is_the_response() {
    for status in [413, 307] {
        let reply = format!("S\nH 1 1\n:status: {status}\n\n");
        let (ran, _) = h2_get(&[reply.as_bytes()], "/up", |o| {
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap(),
            );
            o.method = Method::Post;
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
        assert_eq!(ran.easy.report().response_code(), Some(status));
        let sent = String::from_utf8(ran.request.clone()).unwrap();
        assert!(sent.contains("R 1 5\n"), "the body stopped by a reset");
    }
}

/// An error response stops an upload whose last bytes the stream still
/// holds for want of window, as one with more to read: said so, though
/// nothing is left of the upload to abort (`Curl_req_done_sending`, whose
/// `Curl_xfer_needs_flush` counts them), as the C build says of the second
/// stream in test 2644.
#[test]
fn an_error_response_finds_the_last_bytes_of_an_upload_held() {
    for (len, sends, stops, aborts) in [
        (60_000, 3, false, false),
        (65_540, 4, true, false),
        (200_000, 4, true, true),
    ] {
        // The refusal answers the last of the sends the window lets go.
        let mut replies: Vec<&[u8]> = vec![b"S 100 65535\n"];
        replies.extend(std::iter::repeat_n(&b""[..], sends));
        replies.push(b"H 1 1\n:status: 413\n\n");
        let (ran, _) = h2_get(&replies, "/up", |o| {
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(vec![b'x'; len]).unwrap(),
            );
            o.method = Method::Post;
        });
        assert_eq!(ran.result, Ok(()), "{len}: {:?}", ran.seen.text());
        let text = ran.seen.text();
        let said = |what: &str| text.iter().any(|l| l.starts_with(what));
        assert_eq!(
            said("HTTP error before end of send, stop sending"),
            stops,
            "{len}: {text:?}"
        );
        assert_eq!(said("abort upload"), aborts, "{len}: {text:?}");
    }
}

/// The reset of an upload its response cut short may go in a sibling's
/// step, before the upload's own transfer reads the response's end: the
/// stream closes with that reset, which is no error of the response
/// (`on_stream_close`, upstream's test 2644). `/b` leaves the pass once
/// its window is full, so `/a` reads `/b`'s response and sends its reset.
#[test]
fn a_reset_sent_by_a_sibling_does_not_fail_a_whole_response() {
    let talk = Conversation::replies(
        &[
            b"S 100 65536\nH 1 0\n:status: 200\n\n",
            WINDOW_SENT,
            b"H 3 1\n:status: 307\n\nD 1 1 1\nc",
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    let said = Seen::default();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let c = crate::components::Components::new().unwrap();
        c.configure(b"http/2");
        e.set_components(Some(c));
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.output.verbose = true;
        if path == "/b" {
            o.callbacks
                .rare
                .set(
                    |r| &mut r.debug,
                    Some(Handler::debug(said.clone()).unwrap()),
                )
                .unwrap();
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap(),
            );
            o.method = Method::Post;
        }
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    for id in ids {
        let done = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(done, Ok(()), "{:#?}", said.text());
        m.remove(id, &mut NoEvents).unwrap();
    }
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.contains("R 3 5\n"), "{sent}");
    let text = said.text();
    assert!(
        text.iter().any(|l| l == "[HTTP/2] [3] CLOSED\n"),
        "{text:#?}"
    );
}

/// A refusal whose server resets the stream along with it, in the same
/// read, has the stream reset all the same: the client asks for it as the
/// refusal is read, before the server's reset is (test 14_05).
#[test]
fn a_stream_the_server_reset_with_its_error_is_reset_too() {
    let reply: &[u8] = b"S\nH 1 1\n:status: 413\n\nR 1 0\n";
    let (ran, _) = h2_get(&[reply], "/up", |o| {
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap(),
        );
        o.method = Method::Post;
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    assert_eq!(ran.easy.report().response_code(), Some(413));
    assert!(
        ran.seen
            .text()
            .iter()
            .all(|l| !l.contains("premature DATA_DONE"))
    );
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert_eq!(sent.matches("R 1 5\n").count(), 1, "{sent}");
}

/// A success that ends the stream while the body still goes does not
/// stop the body by a reset, as a refusal does (`on_stream_frame`'s
/// END_STREAM resets only for a status outside 2xx).
#[test]
fn a_success_mid_upload_does_not_reset_the_stream() {
    let reply: &[u8] = b"S\nH 1 1\n:status: 201\n\n";
    let (ran, _) = h2_get(&[reply], "/up", |o| {
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap(),
        );
        o.method = Method::Post;
    });
    assert_eq!(ran.easy.report().response_code(), Some(201));
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert!(!sent.contains("R 1 "), "{sent}");
}

/// A stream a GOAWAY refuses is made again on a new connection, unless
/// the GOAWAY said an error, which the stream then fails with
/// (`on_stream_close`'s `goaway_error`).
#[test]
fn a_stream_refused_by_a_goaway_with_an_error_fails_with_it() {
    let (ran, _) = h2_get(&[b"S\nG 0 2\n"], "/", |_| {});
    assert_eq!(
        ran.result,
        Err(ErrorKind::Http2Stream),
        "{:?}",
        ran.seen.text()
    );
    let text = ran.seen.text();
    assert!(
        !text.iter().any(|l| l.contains("refused by server")),
        "{text:?}"
    );
    assert!(
        text.iter().any(|l| l.contains("INTERNAL_ERROR")),
        "{text:?}"
    );
}

/// Under a receive limit, a stream's reads take no more than the limit
/// allows, each second's bytes delivered in it, and the transfer waits
/// for it (`sendrecv_dl`'s
/// `rate_limited`, test 02_24).
#[test]
fn a_receive_limit_paces_a_stream() {
    use std::num::NonZeroU64;
    let mut reply = b"S\nH 1 0\n:status: 200\n\n".to_vec();
    for i in 0..60 {
        let end = u8::from(i == 59);
        reply.extend_from_slice(format!("D 1 1000 {end}\n").as_bytes());
        reply.extend_from_slice(&[b'x'; 1000]);
    }
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let talk = Conversation::replies(&[&reply], false).per_send();
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let start = clock.now();
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let delivered = DeliveredBy {
        clock: clock.clone(),
        start,
        seen: Arc::default(),
    };
    let ran = get_with(&mut m, e, "/", talk, |o| {
        o.http.version = HttpVersion::Http2Prior;
        o.flow.make_mut().unwrap().max_recv_speed = NonZeroU64::new(20000);
        o.callbacks.write = Some(Handler::write(delivered.clone()).unwrap());
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    // Each second's reads take no more than its allowance: what one read
    // past the limit took would come at once, the rate's wait after it.
    let seen = delivered.seen.lock().unwrap().clone();
    assert_eq!(seen.last().map(|s| s.1), Some(60000));
    for &(at, total) in &seen {
        assert!(total as u64 <= 20000 * (at.as_secs() + 1), "{seen:?}");
    }
    assert!(
        clock.now().since(start) >= std::time::Duration::from_secs(2),
        "{:?}",
        clock.now().since(start)
    );
}

/// How much of the body was delivered by when, from `start`.
#[derive(Clone)]
struct DeliveredBy {
    clock: ManualClock,
    start: crate::time::Instant,
    seen: Arc<Lock<Vec<(std::time::Duration, usize)>>>,
}

impl WriteHandler for DeliveredBy {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
        let mut seen = self.seen.lock().unwrap();
        let total = seen.last().map_or(0, |s| s.1) + body.len();
        seen.push((self.clock.now().since(self.start), total));
        Write::Accepted
    }
}

/// The client's SETTINGS let the server open as many streams as the
/// multi says (`CURLMOPT_MAX_CONCURRENT_STREAMS`).
#[test]
fn the_settings_say_the_multi_s_streams() {
    let talk = Conversation::replies(&[RESPONSE], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    m.conn_limits_mut().max_streams = std::num::NonZeroU32::new(7).unwrap();
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let ran = get_with(&mut m, e, "/", talk, |o| {
        o.http.version = HttpVersion::Http2Prior
    });
    assert_eq!(ran.result, Ok(()));
    assert!(ran.request.starts_with(b"S MCS=7;IWS=65536;EP=0;\n"));
}

/// The settings give each stream the window a step of the transfer's
/// rate limit takes, no less than 8 KiB (`cf_h2_initial_win_size`), and a
/// later request whose window is another says so before it goes
/// (`cf_h2_update_settings`). The C tool sends the same to nghttpd with
/// `--http2-prior-knowledge` and `--limit-rate` changed by `--next`.
#[test]
fn a_rate_limit_sets_the_window_streams_start_with() {
    let limits = |first: u64, second: u64| {
        let ([(a, sa), (b, sb)], sent) = h2_pair_added(
            &[&[b"S 100\nH 1 0\n:status: 200\n\n", WINDOW_SENT, SECOND]],
            true,
            |_| {},
            |i, o| {
                o.http.pipewait = true;
                o.flow.make_mut().unwrap().max_recv_speed =
                    std::num::NonZeroU64::new([first, second][i]);
            },
        );
        assert_eq!((a, b), (Ok(()), Ok(())), "{:?} {:?}", sa.text(), sb.text());
        assert_eq!(sent.len(), 1, "one connection: {sent:?}");
        let settings: Vec<String> = sent[0]
            .lines()
            .filter(|l| l.starts_with("S "))
            .map(str::to_owned)
            .collect();
        settings
    };
    assert_eq!(limits(0, 0), ["S MCS=100;IWS=65536;EP=0;"]);
    assert_eq!(limits(20_000, 20_000), ["S MCS=100;IWS=20000;EP=0;"]);
    assert_eq!(limits(100, 0), ["S MCS=100;IWS=8192;EP=0;", "S IWS=65536;"]);
    assert_eq!(
        limits(1 << 40, 9000),
        ["S MCS=100;IWS=65536;EP=0;", "S IWS=9000;"]
    );
}

/// A session made by an upgrade has told nothing of the window streams
/// start with itself, so its next request says it, though the upgrade's
/// settings did (`Curl_http2_upgrade`, `h2_submit`): the C tool's lines
/// in runtests 1700.
#[test]
fn a_request_after_an_upgrade_says_the_window() {
    let first: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n\
                         S\nH 1 1\n:status: 200\n\n";
    let talk = Conversation::replies(&[first, b"H 3 1\n:status: 200\n\n"], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let ran = get_with(&mut m, e, path, talk.clone(), |o| {
            o.http.version = HttpVersion::Http2;
        });
        assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    }
    let sent = String::from_utf8(talk.received()).unwrap();
    let said = sent
        .find("S IWS=65536;\n")
        .unwrap_or_else(|| panic!("{sent}"));
    assert!(said < sent.find("H 3 1\n").unwrap(), "{sent}");
}

/// The stream asks the weight the application set, as its priority
/// (`h2_submit`).
#[test]
fn a_stream_asks_its_weight() {
    let (ran, _) = h2_get(&[RESPONSE], "/", |o| {
        o.http.stream_weight = std::num::NonZeroU16::new(200);
    });
    assert_eq!(ran.result, Ok(()));
    let sent = String::from_utf8(ran.request.clone()).unwrap();
    assert!(
        sent.contains("\nH 1 1\nweight: 200\n:method: GET\n"),
        "{sent}"
    );
}

/// A transfer's outcome, and what it saw.
type Outcome = (Result<(), ErrorKind>, Seen);

/// Two transfers to one origin, set up on one multi, the second added
/// once the first is under way, `set` making each's options, the second
/// driven to its end first: each's outcome and what it saw, and what the server read on each connection,
/// the connections answering each send with the next of their replies,
/// `talks` in turn.
fn h2_pair(
    talks: &[&[&[u8]]],
    multi: impl FnOnce(&mut Multi),
    set: impl Fn(usize, &mut Options),
) -> ([Outcome; 2], Vec<String>) {
    h2_pair_added(talks, false, multi, set)
}

/// As `h2_pair`, both added before either runs if `together`.
fn h2_pair_added(
    talks: &[&[&[u8]]],
    together: bool,
    multi: impl FnOnce(&mut Multi),
    set: impl Fn(usize, &mut Options),
) -> ([Outcome; 2], Vec<String>) {
    h2_pair_of(talks, together, multi, set, |_| {})
}

/// As `h2_pair_added`, `handle` making each handle's own settings.
fn h2_pair_of(
    talks: &[&[&[u8]]],
    together: bool,
    multi: impl FnOnce(&mut Multi),
    set: impl Fn(usize, &mut Options),
    handle: impl Fn(&mut Easy),
) -> ([Outcome; 2], Vec<String>) {
    let talks: Vec<Conversation> = talks
        .iter()
        .map(|r| Conversation::replies(r, false).per_send())
        .collect();
    let mut m = serving(Peer::Accepts, &talks.iter().collect::<Vec<_>>());
    multi(&mut m);
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for (i, path) in ["/a", "/b"].into_iter().enumerate() {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.user_agent = Some(b"curl/test".to_vec());
        o.http.version = HttpVersion::Http2Prior;
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        o.callbacks.header = Some(Handler::header(s.clone()).unwrap());
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        set(i, o);
        handle(&mut e);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        seen.push(s);
        // The first is under way before the second looks for a
        // connection.
        for _ in 0..3 {
            if !together {
                m.perform(&mut NoEvents).unwrap();
            }
        }
    }
    let b = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    let a = drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap();
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
    let mut seen = seen.into_iter();
    let sent = talks
        .iter()
        .map(|t| String::from_utf8(t.received()).unwrap())
        .collect();
    ([(a, seen.next().unwrap()), (b, seen.next().unwrap())], sent)
}

/// The second of two replies on a connection that answers both
/// transfers' streams, the first's response coming first.
/// Nothing, in reply to the WINDOW_UPDATE a stream's head draws as its
/// window grows to the most (`cf_h2_update_local_win`).
const WINDOW_SENT: &[u8] = b"";

const SECOND: &[u8] = b"H 3 0\n:status: 201\n\nD 3 2 0\nb1D 1 2 1\naaD 3 1 1\nc";

/// Two transfers negotiating as other users share one HTTP/2 connection
/// that no token has bound: the first's library made none, so its
/// request went without, and the second, joining, binds the connection
/// with its own. A challenge the server answers the first with, taken
/// with the second's context, finds the connection bound to other
/// credentials. C refuses the challenge there (`CURLE_FAILED_INIT`,
/// `Curl_input_negotiate`) and the 401 is the first's response; the
/// process goes on.
#[test]
fn a_challenge_on_a_connection_bound_to_others_is_refused() {
    static FAKE: FakeH2 = FakeH2;
    let gss = crate::gss::testing::Scripted::leaked();
    gss.then(crate::gss::testing::Answer::Fails(crate::gss::GssFailure {
        call: crate::gss::GssCall::InitSecContext,
        kind: crate::gss::GssFailureKind::EmptyToken,
    }))
    .then_token(b"two")
    .then_token(b"three");
    let libraries = SharedLibraries::new(Libraries {
        h2: Some(&FAKE),
        security: Some(crate::libraries::Security::Gss(gss)),
        ..Libraries::NONE
    })
    .unwrap();
    let answers: &[u8] = b"H 1 1\n:status: 401\nwww-authenticate: Negotiate Y2g=\n\n\
        H 3 1\n:status: 200\n\n";
    let ([(a, sa), (b, sb)], sent) = h2_pair_of(
        &[&[b"S\n", WINDOW_SENT, answers, b"", b"", b""]],
        false,
        |_| {},
        |i, o| {
            o.http.auth = crate::options::HttpAuth(AuthMethods::NEGOTIATE);
            let login = o.login.make_mut().unwrap();
            login.user = Some(crate::options::ForOrigin::new(if i == 0 {
                b"one".to_vec()
            } else {
                b"two".to_vec()
            }));
            login.password = Some(crate::options::ForOrigin::secret(b"p").unwrap());
        },
        |e| e.set_libraries(libraries.clone()),
    );
    let sent = &sent[0];
    let text = sa.text();
    assert_eq!(
        (a, b),
        (Ok(()), Ok(())),
        "{text:#?}\n{:#?}\n{sent}",
        sb.text()
    );
    // The second's token went, on the one connection, and the first's
    // request with none.
    assert!(sent.contains("authorization: Negotiate dHdv\n"), "{sent}");
    assert_eq!(sent.matches("authorization").count(), 1, "{sent}");
    assert_eq!(sa.of("header")[0], b"HTTP/2 401 \r\n");
    assert!(
        !text.iter().any(|l| l.starts_with("Issue another request")),
        "{text:#?}"
    );
}

/// A second transfer to the origin joins the first's HTTP/2 connection,
/// on a stream of its own: what the session reads for either stream goes
/// to its own transfer, as it is read, whichever transfer read it
/// (`on_data_chunk_recv`).
#[test]
fn two_transfers_share_a_connection() {
    let ([(a, sa), (b, sb)], sent) = h2_pair(
        &[&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT, SECOND]],
        |_| {},
        |_, _| {},
    );
    let sent = &sent[0];
    assert_eq!(
        (a, b),
        (Ok(()), Ok(())),
        "{:#?}\n{:#?}\n{sent}",
        sa.text(),
        sb.text()
    );
    let sent = sent.clone();
    assert!(
        sent.contains("H 1 1\n") && sent.contains("H 3 1\n"),
        "{sent}"
    );
    assert_eq!(sa.body(), b"aa");
    assert_eq!(sb.body(), b"b1c");
    assert_eq!(sb.of("header")[0], b"HTTP/2 201 \r\n");
    let text = sb.text();
    assert!(
        text.iter().any(|l| l == "Multiplexed connection found\n"),
        "{text:?}"
    );
}

/// A transfer joining a connection another's request is on takes it as
/// reused: its request failing to go out on it, the connection gone, is
/// made again on a fresh one, as C's DO retries a send error on a reused
/// connection (`multi_do`'s `CURLE_SEND_ERROR`, `Curl_retry_request`).
#[test]
fn a_joining_request_that_cannot_be_sent_goes_on_a_fresh_connection() {
    // `/a`'s answer, its body yet to come; the connection breaks as `/b`'s
    // request goes.
    let dying = Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT], false)
        .per_send()
        .breaking_after(2);
    let fresh = Conversation::replies(&[b"S\nH 1 0\n:status: 201\n\nD 1 1 1\nb"], false).per_send();
    let mut m = serving(Peer::Accepts, &[&dying, &fresh]);
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        seen.push(s);
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    let b = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    let text = seen[1].text();
    assert_eq!(b, Ok(()), "{text:#?}");
    assert_eq!(seen[1].body(), b"b");
    let retried = "Connection died, retrying a fresh connect (retry count: 1)\n";
    assert!(text.iter().any(|l| l == retried), "{text:#?}");
    assert!(!fresh.received().is_empty(), "a new connection was made");
}

/// A transfer taken out of the multi with its stream still open resets
/// the stream, and the reset goes as it is taken out, not with whichever
/// transfer next steps on the connection (`http2_data_done`): a server
/// would otherwise go on sending what no one reads.
#[test]
fn a_transfer_removed_mid_body_resets_its_stream_at_once() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naaH 3 0\n:status: 200\n\nD 3 2 0\nbb",
            WINDOW_SENT,
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.callbacks.write = Some(Handler::write(Seen::default()).unwrap());
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    let sent = || String::from_utf8(talk.received()).unwrap();
    assert!(sent().contains("H 3 1\n"), "both requests sent: {}", sent());
    assert!(!sent().contains("R 1 "), "{}", sent());
    m.remove(ids[0], &mut NoEvents).unwrap();
    assert!(sent().contains("R 1 5\n"), "{}", sent());
    m.remove(ids[1], &mut NoEvents).unwrap();
}

/// The transfer done first on a connection another is still on says so,
/// and leaves the connection to it; the last says it used it alone
/// (`multi_done_locked`).
#[test]
fn a_transfer_done_on_a_shared_connection_says_it_is_still_in_use() {
    let ([(a, sa), (b, sb)], _) = h2_pair_of(
        &[&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT, SECOND]],
        false,
        |_| {},
        |_, _| {},
        |e| {
            let components = crate::components::Components::new().unwrap();
            components.configure(b"multi");
            e.set_components(Some(components));
        },
    );
    assert_eq!((a, b), (Ok(()), Ok(())));
    let said = |s: &Seen, line: &str| s.text().iter().any(|l| l.ends_with(line));
    let still = "] Connection still in use 1, no more multi_done now!\n";
    // The second leaves the pass once its request is sent
    // (`mstate_process_did`), so the first reads both streams' ends and is
    // done first, the second still on.
    assert!(
        said(&sa, "] multi_done_locked, in use=1\n"),
        "{:#?}",
        sa.text()
    );
    assert!(said(&sa, still), "{:#?}", sa.text());
    assert!(
        said(&sb, "] multi_done_locked, in use=0\n"),
        "{:#?}",
        sb.text()
    );
    assert!(!sb.text().iter().any(|l| l.contains("still in use")));
}

/// Transfers of one multi whose handles share connections
/// (`CURL_LOCK_DATA_CONNECT`) multiplex on one as the multi's own do: the
/// share's connection, found to speak HTTP/2, takes the second transfer
/// on a stream of its own (`url_match_multiplex_needs`, the connection
/// the share's while the multi has it, `attached_multi`). Each transfer
/// uses the share's pool as C locks it: as it joins, searches and is
/// done, and the first as it adds the connection (`Curl_cpool_return`
/// locks for a transfer done with one others are still on).
#[test]
fn transfers_on_a_share_share_its_connection() {
    use crate::share::{Kind, Share, Told};
    let share = Share::new().unwrap();
    share.keep(Kind::Connections).unwrap();
    let told = Told::new(&share);
    let ([(a, sa), (b, sb)], sent) = h2_pair_of(
        &[&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT, SECOND]],
        false,
        |_| {},
        // Not kept once both are done: no connection outlives the
        // multi's network in the share.
        |_, o| o.limits.reuse.forbid = true,
        |e| e.set_share_watched(share.clone(), told.handler()).unwrap(),
    );
    assert_eq!(sent.len(), 1, "one connection: {sent:#?}");
    let sent = &sent[0];
    assert_eq!(
        (a, b),
        (Ok(()), Ok(())),
        "{:#?}\n{:#?}\n{sent}",
        sa.text(),
        sb.text()
    );
    assert!(
        sent.contains("H 1 1\n") && sent.contains("H 3 1\n"),
        "{sent}"
    );
    assert_eq!(sa.body(), b"aa");
    assert_eq!(sb.body(), b"b1c");
    let text = sb.text();
    assert!(
        text.iter().any(|l| l == "Multiplexed connection found\n"),
        "{text:?}"
    );
    assert_eq!(told.uses(), [Kind::Connections; 7]);
    assert_eq!(share.pool().len(), 0, "closed as the last is done");
}

/// A multi dropped with two transfers under way on a share's connection
/// lent to it gives the connection back to the share as the last of them
/// is taken out (`curl_multi_cleanup`): the share's pool leases nothing
/// after, and the connection, forbidden its reuse, is closed.
#[test]
#[cfg(debug_assertions)] // The pool counts its leases in debug builds only.
fn a_multi_dropped_gives_a_share_s_lent_connection_back() {
    use crate::share::{Kind, Share};
    let share = Share::new().unwrap();
    share.keep(Kind::Connections).unwrap();
    // Neither stream ends.
    let talk =
        Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut seen = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.http.version = HttpVersion::Http2Prior;
        o.limits.reuse.forbid = true;
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        e.set_share(Some(share.clone())).unwrap();
        m.add(Box::new(e), (), &mut NoEvents).unwrap();
        seen.push(s);
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    let text = seen[1].text();
    assert!(
        text.iter().any(|l| l == "Multiplexed connection found\n"),
        "{text:?}"
    );
    assert_eq!(share.pool().leased(), 1, "lent, its place leased");
    drop(m);
    assert_eq!(share.pool().leased(), 0);
    assert_eq!(share.pool().len(), 0, "closed, forbidden its reuse");
}

/// A connection with as many streams on it as the server's
/// MAX_CONCURRENT_STREAMS takes no more: the second transfer makes a
/// connection of its own (`url_match_multiplex_limits`), saying so as C
/// says it, with no space before "reached".
#[test]
fn a_connection_at_the_servers_limit_takes_no_more() {
    let ([(a, sa), (b, sb)], sent) = h2_pair(
        &[
            &[b"S 1\nH 1 0\n:status: 200\n\n"],
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nbb"],
        ],
        |_| {},
        |_, _| {},
    );
    // The first's stream never ends: it is on its connection throughout.
    assert_eq!(
        (a, b),
        (Err(ErrorKind::OperationTimedout), Ok(())),
        "{:#?}\n{:#?}\n{sent:#?}",
        sa.text(),
        sb.text()
    );
    assert_eq!(sb.body(), b"bb");
    let text = sb.text();
    assert!(
        text.iter()
            .any(|l| l == "connection #0reached MAX_CONCURRENT_STREAMS(1), skip\n"),
        "{text:?}"
    );
}

/// A multi that does not multiplex has each transfer make its own
/// connection, HTTP/2 or not (`CURLMOPT_PIPELINING` off).
#[test]
fn a_multi_that_does_not_multiplex_shares_no_connection() {
    let ([(a, _), (b, sb)], _) = h2_pair(
        &[
            &[b"S\nH 1 0\n:status: 200\n\n"],
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nbb"],
        ],
        |m| m.conn_limits_mut().multiplex = false,
        |_, _| {},
    );
    // The first's stream never ends: it is on its connection throughout.
    assert_eq!((a, b), (Err(ErrorKind::OperationTimedout), Ok(())));
    assert_eq!(sb.body(), b"bb");
    let text = sb.text();
    assert!(text.iter().any(|l| l.contains("Trying")), "{text:?}");
    assert!(!text.iter().any(|l| l.contains("Multiplexed")), "{text:?}");
}

/// A connection with as many transfers on it as the multi's
/// `CURLMOPT_MAX_CONCURRENT_STREAMS` takes no more, whatever the server's
/// limit.
#[test]
fn a_connection_at_the_multis_limit_takes_no_more() {
    let ([(a, _), (b, sb)], _) = h2_pair(
        &[
            &[b"S\nH 1 0\n:status: 200\n\n"],
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nbb"],
        ],
        |m| m.conn_limits_mut().max_streams = std::num::NonZeroU32::new(1).unwrap(),
        |_, _| {},
    );
    assert_eq!((a, b), (Err(ErrorKind::OperationTimedout), Ok(())));
    assert_eq!(sb.body(), b"bb");
    let text = sb.text();
    assert!(
        text.iter()
            .any(|l| l == "connection #0 reached MAX_CONCURRENT_STREAMS(1), skip\n"),
        "{text:?}"
    );
}

/// With `CURLOPT_PIPEWAIT`, a transfer finding a connection to its origin
/// still being set up waits for it to say whether it multiplexes, and
/// joins it once it does, with C's lines (`url_match_result`): the
/// server sees one connection.
#[test]
fn a_transfer_that_pipewaits_joins_the_connection_being_set_up() {
    let ([(a, sa), (b, sb)], sent) = h2_pair_added(
        &[&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT, SECOND]],
        true,
        |_| {},
        |_, o| o.http.pipewait = true,
    );
    assert_eq!((a, b), (Ok(()), Ok(())), "{:#?}\n{sent:#?}", sb.text());
    assert_eq!((sa.body(), sb.body()), (b"aa".to_vec(), b"b1c".to_vec()));
    let text = sb.text();
    assert_eq!(
        text[..4],
        [
            "Connection #0 is not open enough, cannot reuse\n",
            "Found pending candidate for reuse and CURLOPT_PIPEWAIT is set\n",
            "Waiting on connection to negotiate possible multiplexing.\n",
            "Multiplexed connection found\n",
        ],
        "{text:#?}"
    );
}

/// The multi's state lines of `seen`, and its note that a connection
/// changed.
fn multi_states(seen: &Seen) -> Vec<String> {
    seen.text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| l.starts_with("[MULTI] [") && (l.contains("] -> [") || l.contains("changed")))
        .collect()
}

/// Two transfers by prior knowledge, added together, the second waiting
/// for the first's connection: the multi's lines of both, in order.
/// The server answers the second's request with `second`.
fn h2_pair_traced(second: &[u8]) -> Vec<String> {
    let both = Seen::default();
    // The limit C guesses, so that only the multiplexing is news.
    let ([(a, _), (b, _)], _) = h2_pair_of(
        &[&[b"S 100\nH 1 0\n:status: 200\n\n", WINDOW_SENT, second]],
        true,
        |_| {},
        |_, o| {
            o.http.pipewait = true;
            o.callbacks
                .rare
                .set(
                    |r| &mut r.debug,
                    Some(Handler::debug(both.clone()).unwrap()),
                )
                .unwrap();
        },
        |e| {
            let c = crate::components::Components::new().unwrap();
            c.configure(b"multi");
            e.set_components(Some(c));
        },
    );
    assert_eq!((a, b), (Ok(()), Ok(())), "{:#?}", both.text());
    multi_states(&both)
}

/// A connection found to speak HTTP/2 by prior knowledge, as its setup
/// filter connects it, lets the one waiting out as it is, and is news the
/// multi hears as the transfer's next step starts, in PROTOCONNECT, once
/// (`Curl_http_setup_filters`, `Curl_conn_set_multiplex`,
/// `multi_runsingle`). The C build says the same against nghttpd
/// (`--http2-prior-knowledge -Z`).
#[test]
fn a_connection_found_to_multiplex_is_said_once_as_the_next_step_starts() {
    let states = h2_pair_traced(SECOND);
    let pending = states
        .iter()
        .position(|l| l == "[MULTI] [CONNECT] -> [PENDING], err=0")
        .unwrap();
    assert_eq!(
        states[pending..pending + 5],
        [
            "[MULTI] [CONNECT] -> [PENDING], err=0",
            "[MULTI] [CONNECTING] -> [PROTOCONNECT], err=0",
            "[MULTI] [PENDING] -> [CONNECT], err=0",
            "[MULTI] [PROTOCONNECT] multi changed, check CONNECT_PEND queue",
            "[MULTI] [PROTOCONNECT] -> [DO], err=0",
        ],
        "{states:#?}"
    );
    let said = states
        .iter()
        .filter(|l| l.contains("multi changed"))
        .count();
    assert_eq!(said, 1, "the second's reuse is no news: {states:#?}");
}

/// Three transfers by prior knowledge, added together, the second and
/// the third waiting for the first's connection: the multi's lines of
/// all three, in order, and the connection's ends each transfer says.
fn h2_three_traced() -> (Vec<String>, Vec<Option<crate::report::Ends>>) {
    h2_traced(&["/a", "/b", "/c"])
}

/// Transfers by prior knowledge to `paths`, added together, all but the
/// first waiting for the first's connection: the multi's lines of all,
/// in order, and the connection's ends each transfer says.
fn h2_traced(paths: &[&str]) -> (Vec<String>, Vec<Option<crate::report::Ends>>) {
    let (all, ends) = h2_seen(paths);
    (multi_states(&all), ends)
}

/// As `h2_traced`, with all that is traced.
fn h2_seen(paths: &[&str]) -> (Seen, Vec<Option<crate::report::Ends>>) {
    let talk = Conversation::replies(&[b"S 100\nH 1 0\n:status: 200\n\n"], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let all = Seen::default();
    let ids: Vec<TransferId> = paths
        .iter()
        .map(|path| {
            let mut e = Easy::new();
            e.set_libraries(with_h2());
            let c = crate::components::Components::new().unwrap();
            c.configure(b"multi");
            e.set_components(Some(c));
            let o = e.options_mut();
            let url = format!("http://127.0.0.1:{PORT}{path}");
            o.set_url(Some(url.as_bytes())).unwrap();
            o.output.verbose = true;
            o.limits.total = crate::time::TimeLimit::from_millis(1_000);
            o.http.version = HttpVersion::Http2Prior;
            o.http.pipewait = true;
            o.callbacks
                .rare
                .set(|r| &mut r.debug, Some(Handler::debug(all.clone()).unwrap()))
                .unwrap();
            m.add(Box::new(e), (), &mut NoEvents).unwrap()
        })
        .collect();
    let mut ends = Vec::new();
    for id in ids {
        let _ended = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let removed = m.remove(id, &mut NoEvents).unwrap();
        ends.push(removed.easy.report().primary().cloned());
    }
    (all, ends)
}

/// The first's connection, new, lets one waiting out once it is said
/// connected, and the news that it multiplexes, heard in PROTOCONNECT,
/// the other, before the first goes on, as the C build does against nghttpd
/// (`--http2-prior-knowledge -Z` of three URLs).
#[test]
fn did_over_a_multiplexing_connection_lets_one_more_out() {
    let (states, _) = h2_three_traced();
    let connected = states
        .iter()
        .position(|l| l == "[MULTI] [CONNECTING] -> [PROTOCONNECT], err=0")
        .unwrap();
    assert_eq!(
        states[connected..connected + 5],
        [
            "[MULTI] [CONNECTING] -> [PROTOCONNECT], err=0",
            "[MULTI] [PENDING] -> [CONNECT], err=0",
            "[MULTI] [PROTOCONNECT] multi changed, check CONNECT_PEND queue",
            "[MULTI] [PENDING] -> [CONNECT], err=0",
            "[MULTI] [PROTOCONNECT] -> [DO], err=0",
        ],
        "{states:#?}"
    );
}

/// With a fourth waiting, the first's DID over the connection found to
/// multiplex lets it out, after the connect and its news let out the
/// second and the third (`mstate_process_did`'s `multi_schedule_pending`):
/// the C build's lines against nghttpd (`--http2-prior-knowledge -Z` of
/// four URLs).
#[test]
fn did_over_a_multiplexing_connection_lets_the_fourth_out() {
    let (states, _) = h2_traced(&["/a", "/b", "/c", "/d"]);
    let did = states
        .iter()
        .position(|l| l == "[MULTI] [DO] -> [DID], err=0")
        .unwrap();
    assert_eq!(
        states[did - 4..did + 3],
        [
            "[MULTI] [PENDING] -> [CONNECT], err=0",
            "[MULTI] [PROTOCONNECT] multi changed, check CONNECT_PEND queue",
            "[MULTI] [PENDING] -> [CONNECT], err=0",
            "[MULTI] [PROTOCONNECT] -> [DO], err=0",
            "[MULTI] [DO] -> [DID], err=0",
            "[MULTI] [PENDING] -> [CONNECT], err=0",
            "[MULTI] [DID] -> [PERFORMING], err=0",
        ],
        "{states:#?}"
    );
    let left = states
        .iter()
        .filter(|l| l.as_str() == "[MULTI] [PENDING] -> [CONNECT], err=0")
        .count();
    assert_eq!(left, 3, "{states:#?}");
}

/// One that found its connection lets no other waiting look for its own:
/// only a new one does (`mstate_process_connect`), as the C tool says it
/// of five URLs over one HTTP/2 connection (`-Z`, pytest's test_02_04).
#[test]
fn a_connection_found_lets_no_one_waiting_go() {
    let (all, _) = h2_seen(&["/a", "/b", "/c", "/d", "/e"]);
    let said: Vec<String> = all.text().iter().map(|l| l.trim_end().to_owned()).collect();
    let found = said
        .iter()
        .position(|l| l.starts_with("Reusing existing "))
        .unwrap();
    assert_eq!(
        said[found - 1..found + 2],
        [
            "Multiplexed connection found",
            "Reusing existing http: connection with host 127.0.0.1",
            "[MULTI] [CONNECT] -> [PROTOCONNECT], err=0",
        ],
        "{said:#?}"
    );
}

/// A transfer let out onto a connection another is on is connected at
/// once, from CONNECT straight to PROTOCONNECT, where one reusing a
/// connection no transfer is on goes through CONNECTING
/// (`Curl_connect`'s `attached_xfers > 1`): the C build's lines against
/// nghttpd (`--http2-prior-knowledge -Z` of three URLs). Each says the
/// connection's ends, set as the connection is found
/// (`Curl_conn_ev_data_setup`).
#[test]
fn a_transfer_joining_a_connection_in_use_skips_connecting() {
    let (states, ends) = h2_three_traced();
    assert!(ends[0].is_some(), "{ends:?}");
    assert_eq!(ends[1..], [ends[0].clone(), ends[0].clone()]);
    let first = states
        .iter()
        .position(|l| l == "[MULTI] [DID] -> [PERFORMING], err=0")
        .unwrap();
    assert_eq!(
        states[first + 1..first + 9],
        [
            "[MULTI] [CONNECT] -> [PROTOCONNECT], err=0",
            "[MULTI] [PROTOCONNECT] -> [DO], err=0",
            "[MULTI] [DO] -> [DID], err=0",
            "[MULTI] [DID] -> [PERFORMING], err=0",
            "[MULTI] [CONNECT] -> [PROTOCONNECT], err=0",
            "[MULTI] [PROTOCONNECT] -> [DO], err=0",
            "[MULTI] [DO] -> [DID], err=0",
            "[MULTI] [DID] -> [PERFORMING], err=0",
        ],
        "{states:#?}"
    );
    let connecting = states
        .iter()
        .filter(|l| l.as_str() == "[MULTI] [CONNECT] -> [CONNECTING], err=0")
        .count();
    assert_eq!(connecting, 1, "the first's alone: {states:#?}");
}

/// A GOAWAY that lets both streams on the connection finish is news to
/// the multi, heard as the next step starts (`on_frame_recv`'s
/// `Curl_multi_connchanged`).
#[test]
fn a_goaway_is_said_as_the_next_step_starts() {
    let second = [b"G 3 0\n".as_slice(), SECOND].concat();
    let states = h2_pair_traced(&second);
    let changed: Vec<&String> = states
        .iter()
        .filter(|l| l.contains("multi changed"))
        .collect();
    assert_eq!(changed.len(), 3, "{states:#?}");
    assert_eq!(
        changed[0],
        "[MULTI] [PROTOCONNECT] multi changed, check CONNECT_PEND queue"
    );
}

/// A connection being set up to the transfer's origin is a candidate to
/// wait for before what else the transfer asks is compared: one that
/// would delegate differently is waited for, and not joined once it is
/// up (`url_match_conn` notes it after `url_match_destination`, before
/// `url_match_auth`). The C build waits the same, with the same lines.
#[test]
fn a_candidate_is_waited_for_before_its_auth_is_compared() {
    let ([(a, sa), (b, sb)], _) = h2_pair_added(
        &[
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\naa"],
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nbb"],
        ],
        true,
        |_| {},
        |i, o| {
            if i == 1 {
                o.http.pipewait = true;
                o.login.make_mut().unwrap().delegation.always = true;
            }
        },
    );
    assert_eq!((a, b), (Ok(()), Ok(())));
    assert_eq!((sa.body(), sb.body()), (b"aa".to_vec(), b"bb".to_vec()));
    let text = sb.text();
    assert_eq!(
        text[..2],
        [
            "Connection #0 is not open enough, cannot reuse\n",
            "Found pending candidate for reuse and CURLOPT_PIPEWAIT is set\n",
        ],
        "{text:#?}"
    );
    assert!(text.iter().any(|l| l.contains("Trying")), "{text:#?}");
    assert!(
        !text
            .iter()
            .any(|l| l.contains("Multiplexed connection found")),
        "{text:#?}"
    );
}

/// Without `CURLOPT_PIPEWAIT`, a transfer finding a connection to its
/// origin still being set up says so, and makes its own.
#[test]
fn a_transfer_that_does_not_pipewait_makes_its_own_connection() {
    let ([(a, sa), (b, sb)], _) = h2_pair_added(
        &[
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\naa"],
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nbb"],
        ],
        true,
        |_| {},
        |_, _| {},
    );
    assert_eq!((a, b), (Ok(()), Ok(())));
    assert_eq!((sa.body(), sb.body()), (b"aa".to_vec(), b"bb".to_vec()));
    let text = sb.text();
    assert_eq!(text[0], "Connection #0 is not open enough, cannot reuse\n");
    assert!(text.iter().any(|l| l.contains("Trying")), "{text:#?}");
    assert!(!text.iter().any(|l| l.contains("Waiting")), "{text:#?}");
}

/// The connection passed over is said as the search finds it, before the
/// transfer has a connection of its own, as C's `url_match_conn` says it:
/// the connection it makes is added after, and the tool's ids name none
/// for it (`[1-x]`).
#[test]
fn a_connection_not_open_enough_is_said_before_the_transfer_has_one() {
    let ([(a, _), (b, sb)], _) = h2_pair_of(
        &[
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\naa"],
            &[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nbb"],
        ],
        true,
        |_| {},
        |_, _| {},
        |e| {
            let components = crate::components::Components::new().unwrap();
            components.configure(b"multi");
            e.set_components(Some(components));
        },
    );
    assert_eq!((a, b), (Ok(()), Ok(())));
    let text = sb.text();
    let at = |line: &str| text.iter().position(|l| l.ends_with(line));
    let passed = at("Connection #0 is not open enough, cannot reuse\n");
    let added = at("[CPOOL] added connection 1. The cache now contains 2 members\n");
    assert!(passed.is_some() && passed < added, "{text:#?}");
}

/// A transfer that pipewaits on a connection being made looks again as
/// it is, whatever it speaks: finding that it takes one request at a
/// time, it makes its own (the C build over a network, the first request
/// never answered: two connections).
#[test]
fn a_pipewait_on_a_connection_that_does_not_multiplex_ends_as_it_connects() {
    pipewait_on_http_1(|_| {});
}

/// As a connection of the multi's own, a share's (`CURL_LOCK_DATA_CONNECT`).
#[test]
fn a_pipewait_on_a_share_s_connection_ends_as_it_connects() {
    use crate::share::{Kind, Share};
    let share = Share::new().unwrap();
    share.keep(Kind::Connections).unwrap();
    pipewait_on_http_1(|e| e.set_share(Some(share.clone())).unwrap());
}

/// Two transfers that pipewait, `handle` making each handle's own
/// settings, to an origin whose connections take one request at a time,
/// the first's answer held: the second waits for the first's connection
/// to be made, then makes one of its own.
fn pipewait_on_http_1(handle: impl Fn(&mut Easy)) {
    let first = Conversation::replies(&[OK], false).held();
    let second = Conversation::replies(&[OK], false);
    let mut m = serving(Peer::Accepts, &[&first, &second]);
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.pipewait = true;
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        handle(&mut e);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        seen.push(s);
    }
    for _ in 0..8 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(first.received().ends_with(b"\r\n\r\n"), "the first sent");
    let text = seen[1].text();
    assert_eq!(
        text[..3],
        [
            "Connection #0 is not open enough, cannot reuse\n",
            "Found pending candidate for reuse and CURLOPT_PIPEWAIT is set\n",
            "Waiting on connection to negotiate possible multiplexing.\n",
        ],
        "{text:#?}"
    );
    assert!(text.iter().any(|l| l.contains("Trying")), "{text:#?}");
    assert!(!text.iter().any(|l| l.starts_with("Reusing")), "{text:#?}");
    let b = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    assert_eq!(b, Ok(()), "the first still held");
    first.allow(1);
    let a = drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap();
    assert_eq!(a, Ok(()));
    assert_eq!(seen[1].body(), b"ok\n");
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A connection whose upgrade to HTTP/2 the server answers in HTTP/1.1
/// is known not to multiplex from that answer on: a transfer that
/// pipewaits on it makes its own then, while the first's body still
/// comes (`bits.upgrade_in_progress`).
#[test]
fn a_pipewait_on_a_refused_upgrade_ends_with_its_answer() {
    pipewait_on_refused_upgrade(|_| {});
}

/// As a connection of the multi's own, a share's: found single-use in the
/// share's pool, which is what the second's search reads.
#[test]
fn a_pipewait_on_a_share_s_refused_upgrade_ends_with_its_answer() {
    use crate::share::{Kind, Share};
    let share = Share::new().unwrap();
    share.keep(Kind::Connections).unwrap();
    pipewait_on_refused_upgrade(|e| e.set_share(Some(share.clone())).unwrap());
}

/// Two transfers that pipewait over clear text asking for HTTP/2, `handle`
/// making each handle's own settings, the first's upgrade refused and its
/// body left unfinished.
fn pipewait_on_refused_upgrade(handle: impl Fn(&mut Easy)) {
    let first = Conversation::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", false);
    let second = Conversation::new(OK, false);
    let mut m = serving(Peer::Accepts, &[&first, &second]);
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2;
        o.http.pipewait = true;
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        handle(&mut e);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        seen.push(s);
    }
    let b = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    let text = seen[1].text();
    assert_eq!(b, Ok(()), "{text:#?}");
    assert!(
        String::from_utf8(first.received())
            .unwrap()
            .contains("Upgrade: h2c"),
        "the first asked to upgrade"
    );
    assert_eq!(
        text[2], "Waiting on connection to negotiate possible multiplexing.\n",
        "{text:#?}"
    );
    assert!(text.iter().any(|l| l.contains("Trying")), "{text:#?}");
    assert_eq!(seen[1].body(), b"ok\n");
    assert_eq!(seen[0].body(), b"ab", "the first's body still comes");
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A connection to the origin that takes one request at a time, and none
/// seen that takes more, says the server does not multiplex: a transfer
/// that pipewaits makes its own then, though another is still being set
/// up (`url_match_result`). The first is busy and known by the time the
/// others are added; the second does not pipewait, so it sets up another.
#[test]
fn a_single_use_connection_ends_a_pipewait_over_another_set_up() {
    let first = Conversation::new(OK, false).held();
    let mut m = serving(
        Peer::Accepts,
        &[
            &first,
            &Conversation::new(OK, false),
            &Conversation::new(OK, false),
        ],
    );
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for (path, pipewait) in [("/a", true), ("/b", false), ("/c", true)] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.pipewait = pipewait;
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        seen.push(s);
        if path == "/a" {
            for _ in 0..8 {
                m.perform(&mut NoEvents).unwrap();
            }
            assert!(first.received().ends_with(b"\r\n\r\n"), "the first sent");
        }
    }
    let c = drive_to_completion(&mut m, ids[2], &mut NoEvents).unwrap();
    let text = seen[2].text();
    assert_eq!(c, Ok(()), "{text:#?}");
    let waits = text.iter().filter(|l| l.starts_with("Waiting on")).count();
    assert_eq!(waits, 0, "{text:#?}");
    assert!(
        text.iter()
            .any(|l| l == "Connection #1 is not open enough, cannot reuse\n"),
        "{text:#?}"
    );
    first.allow(1);
    for id in ids {
        drive_to_completion(&mut m, id, &mut NoEvents)
            .unwrap()
            .unwrap();
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// Two transfers on one connection between performs: the multi's checks
/// count each as a lease on it, and both end once the server answers.
#[test]
fn two_transfers_stay_on_a_connection_between_performs() {
    let talk = Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT, SECOND], false)
        .per_send()
        .held();
    talk.allow(2);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        seen.push(s);
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    // Both are on it, the second's request sent, its answer held.
    assert_eq!(m.perform(&mut NoEvents).unwrap(), 2);
    assert!(
        String::from_utf8(talk.received())
            .unwrap()
            .contains("H 3 1\n")
    );
    talk.allow(3);
    for &id in &ids {
        assert_eq!(
            drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
            Ok(())
        );
    }
    assert_eq!(
        (seen[0].body(), seen[1].body()),
        (b"aa".to_vec(), b"b1c".to_vec())
    );
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// The most a transfer's progress handler was told it downloaded.
#[derive(Clone, Default)]
struct MostDownloaded(Arc<Lock<u64>>);

impl crate::handler::ProgressHandler for MostDownloaded {
    fn progress(
        &self,
        _: &mut crate::multi::TransferCx<'_>,
        now: crate::handler::ProgressNow,
    ) -> crate::handler::ProgressVerdict {
        let mut most = self.0.lock().unwrap();
        *most = (*most).max(now.downloaded);
        crate::handler::ProgressVerdict::Continue
    }
}

/// A transfer whose body another's step read is told of it by its
/// progress handler, as each transfer's progress is updated as it runs
/// (`multi_runsingle`'s `Curl_pgrsUpdate`).
#[test]
fn a_body_read_by_a_sibling_is_told_to_its_progress_handler() {
    let most = [MostDownloaded::default(), MostDownloaded::default()];
    let ([(a, _), (b, _)], _) = h2_pair(
        &[&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT, SECOND]],
        |_| {},
        |i, o| {
            o.progress =
                crate::options::Progress::Handler(Handler::progress(most[i].clone()).unwrap());
        },
    );
    assert_eq!((a, b), (Ok(()), Ok(())));
    let seen = |i: usize| *most[i].0.lock().unwrap();
    assert_eq!((seen(0), seen(1)), (2, 3));
}

/// Takes the first piece of the body, and pauses at the next.
#[derive(Clone, Default)]
struct PausesSecond(Arc<Lock<u32>>);

impl WriteHandler for PausesSecond {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        let mut n = self.0.lock().unwrap();
        *n += 1;
        if *n == 1 {
            Write::Accepted
        } else {
            Write::Pause
        }
    }
}

/// A transfer that pauses as a sibling's step delivers its body is still
/// told of what it took by its progress handler, as C updates a paused
/// transfer's progress as it runs (`multi_runsingle`).
#[test]
fn a_transfer_paused_by_a_siblings_delivery_is_told_its_progress() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\n",
            WINDOW_SENT,
            b"H 3 0\n:status: 200\n\nD 1 2 0\naaD 1 2 0\nbbD 3 1 1\nc",
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let most = MostDownloaded::default();
    let mut ids = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        if path == "/a" {
            o.callbacks.write = Some(Handler::write(PausesSecond::default()).unwrap());
            o.progress =
                crate::options::Progress::Handler(Handler::progress(most.clone()).unwrap());
        } else {
            o.callbacks.write = Some(Handler::write(Seen::default()).unwrap());
        }
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    assert_eq!(
        drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap(),
        Ok(())
    );
    for _ in 0..3 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(*most.0.lock().unwrap() >= 2, "{}", *most.0.lock().unwrap());
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A step reads at most a buffer's worth of the connection: the rest
/// waits for the transfer's next run, so that a transfer on a shared
/// connection does not take all its siblings' input in its step. C's
/// `h2_progress_ingress` stops once the receive's length is read too,
/// but reads a whole 16 KiB chunk each time, so that with this 1024-byte
/// buffer the C build reads 16384 bytes at once (DIVERGENCE.md).
#[test]
fn a_step_reads_a_buffer_of_the_connection_at_most() {
    let mut reply = b"S\nH 1 0\n:status: 200\ncontent-length: 3000\n\n".to_vec();
    for last in [0, 0, 1] {
        reply.extend_from_slice(format!("D 1 1000 {last}\n").as_bytes());
        reply.extend_from_slice(&[b'x'; 1000]);
    }
    let talk = Conversation::replies(&[&reply], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let s = Seen::default();
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.limits.buffer_size = crate::options::BufferSize::clamped(1024);
    o.http.version = HttpVersion::Http2Prior;
    o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    // The run that reads the first of the body reads no more than a
    // buffer of the connection.
    let mut first = 0;
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
        first = s.body().len();
        if first > 0 {
            break;
        }
    }
    assert!(first > 0 && first < 1024, "{first} bytes in the first run");
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    assert_eq!(s.body().len(), 3000);
    assert_eq!(m.recv_buf_room(), 1024, "read in the multi's buffer");
    m.remove(id, &mut NoEvents).unwrap();
}

/// Pauses at the first piece of the body, and takes what comes after.
#[derive(Clone, Default)]
struct PausesFirst(Arc<Lock<Vec<u8>>>);

impl WriteHandler for PausesFirst {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, bytes: &[u8]) -> Write {
        let mut got = self.0.lock().unwrap();
        if got.is_empty() {
            got.push(0);
            return Write::Pause;
        }
        got.extend_from_slice(bytes);
        Write::Accepted
    }
}

/// A stream's receive window grows to the most once its head is in, is
/// closed while its transfer's output is paused, so that the server holds
/// back what would only be buffered, and opens again as it is unpaused,
/// the peer told by how much (`cf_h2_update_local_win`,
/// `http2_data_pause`).
#[test]
fn a_paused_streams_window_closes_until_it_is_unpaused() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naa",
            WINDOW_SENT,
            b"D 1 2 1\nbb",
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let w = PausesFirst::default();
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.http.version = HttpVersion::Http2Prior;
    o.callbacks.write = Some(Handler::write(w.clone()).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.ends_with("\n\nU 1 10420224\n"), "{sent}");
    m.pause(id, crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.ends_with("\n\nU 1 10420224\nU 1 10485760\n"), "{sent}");
    assert_eq!(&w.0.lock().unwrap()[1..], b"aabb");
    m.remove(id, &mut NoEvents).unwrap();
}

/// A transfer by prior knowledge to `talk`, tracing the HTTP/2 filter
/// into `seen`, its body to `w`.
fn traced_h2(
    talk: &Conversation,
    seen: &Seen,
    w: impl WriteHandler + 'static,
) -> (crate::multi::Multi, TransferId) {
    traced_h2_by(talk, seen, w, |_| {})
}

/// `traced_h2`, its options then set by `set`.
fn traced_h2_by(
    talk: &Conversation,
    seen: &Seen,
    w: impl WriteHandler + 'static,
    set: impl FnOnce(&mut crate::options::Options),
) -> (crate::multi::Multi, TransferId) {
    let mut m = serving(Peer::Accepts, &[talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let c = crate::components::Components::new().unwrap();
    c.configure(b"http/2");
    e.set_components(Some(c));
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.http.version = HttpVersion::Http2Prior;
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    o.callbacks.write = Some(Handler::write(w).unwrap());
    set(o);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    (m, id)
}

/// The HTTP/2 filter's lines `seen` holds, from the `from`th line on.
fn h2_lines_from(seen: &Seen, from: usize) -> Vec<String> {
    seen.text()[from..]
        .iter()
        .filter(|l| l.starts_with("[HTTP/2] "))
        .map(|l| l.trim_end().to_owned())
        .collect()
}

/// An unpause from outside a step opens the paused stream's window and
/// sends the update before it returns, as C's `curl_easy_pause` does
/// (`http2_data_pause`): the window traced as it grows, the update's
/// frame, then the stream said unpaused. The pause the write handler
/// asked for in a step is said once the window it shuts is, as C says
/// it inside the write, and not as output found paused after it.
#[test]
fn an_unpause_sends_the_window_update_before_it_returns() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naa",
            WINDOW_SENT,
            b"D 1 2 1\nbb",
        ],
        false,
    )
    .per_send();
    let seen = Seen::default();
    let w = PausesFirst::default();
    let (mut m, id) = traced_h2(&talk, &seen, w.clone());
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let lines = h2_lines_from(&seen, 0);
    let shut = lines
        .iter()
        .position(|l| l == "[HTTP/2] [1] local window size now 0")
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(
        lines[shut + 1],
        "[HTTP/2] [1] stream now paused",
        "{lines:#?}"
    );
    assert!(!lines.iter().any(|l| l.contains("output")), "{lines:#?}");
    let from = seen.text().len();
    m.pause(id, crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.ends_with("\n\nU 1 10420224\nU 1 10485760\n"), "{sent}");
    assert_eq!(
        h2_lines_from(&seen, from),
        [
            "[HTTP/2] [1] local window update by 10485760",
            "[HTTP/2] [1] -> FRAME[WINDOW_UPDATE, incr=10485760]",
            "[HTTP/2] [1] stream now unpaused",
        ]
    );
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    assert_eq!(&w.0.lock().unwrap()[1..], b"aabb");
    m.remove(id, &mut NoEvents).unwrap();
}

/// A stream that closed while its output was held has no window to set:
/// unpaused, it is only said so, and the peer is told nothing
/// (`cf_h2_update_local_win`).
#[test]
fn a_closed_streams_window_is_left_alone() {
    let talk = Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\naa"], false).per_send();
    let seen = Seen::default();
    let w = PausesFirst::default();
    let (mut m, id) = traced_h2(&talk, &seen, w.clone());
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let lines = h2_lines_from(&seen, 0);
    let at = |l: &str| lines.iter().position(|x| x == l);
    // Paused while it was open, then closed.
    let paused = at("[HTTP/2] [1] stream now paused");
    assert!(
        paused.is_some() && paused < at("[HTTP/2] [1] CLOSED"),
        "{lines:#?}"
    );
    let sent = String::from_utf8(talk.received()).unwrap();
    let from = seen.text().len();
    m.pause(id, crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    assert_eq!(
        h2_lines_from(&seen, from),
        ["[HTTP/2] [1] stream now unpaused"]
    );
    assert_eq!(String::from_utf8(talk.received()).unwrap(), sent);
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    assert_eq!(&w.0.lock().unwrap()[1..], b"aa");
    m.remove(id, &mut NoEvents).unwrap();
}

/// A pause the write handler asks for in a read does not stop the read:
/// the connection is read on as C's `h2_progress_ingress` reads it,
/// what comes for the paused stream held, its end among it, and given
/// whole once it is unpaused.
#[test]
fn a_pause_in_a_read_reads_on() {
    let talk = Conversation::replies(
        &[b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naaD 1 2 1\nbb"],
        false,
    )
    .per_send()
    .giving(std::num::NonZeroUsize::new(8).unwrap());
    let seen = Seen::default();
    let w = PausesFirst::default();
    let (mut m, id) = traced_h2(&talk, &seen, w.clone());
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let lines = h2_lines_from(&seen, 0);
    let paused = lines
        .iter()
        .position(|l| l == "[HTTP/2] [1] stream now paused")
        .unwrap_or_else(|| panic!("{lines:#?}"));
    let closed = lines
        .iter()
        .position(|l| l == "[HTTP/2] [1] CLOSED")
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert!(paused < closed, "{lines:#?}");
    assert_eq!(&w.0.lock().unwrap()[..], b"\0");
    m.pause(id, crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    assert_eq!(&w.0.lock().unwrap()[1..], b"aabb");
    m.remove(id, &mut NoEvents).unwrap();
}

/// The session reads what is below it a chunk of 16 KiB at a time, as C
/// reads into its input queue's chunks (`h2_progress_ingress`,
/// `Curl_cf_recv_bufq`): the C build's `ingress: read 16384 bytes` from a
/// connection that has more, not the step's whole allowance at once.
#[test]
fn the_session_reads_a_chunk_at_a_time() {
    let body = vec![b'x'; 60_000];
    let mut answer = b"S\nH 1 0\n:status: 200\n\n".to_vec();
    for (i, part) in body.chunks(15_000).enumerate() {
        let last = u8::from(i == 3);
        answer.extend_from_slice(format!("D 1 {} {last}\n", part.len()).as_bytes());
        answer.extend_from_slice(part);
    }
    let talk = Conversation::replies(&[&answer], false).per_send();
    let seen = Seen::default();
    let w = PausesOnceAt(0, Arc::default());
    let (mut m, id) = traced_h2_by(&talk, &seen, w, |o| {
        // The tool's buffer, the step's allowance.
        o.limits.buffer_size = crate::options::BufferSize::clamped(102_400);
    });
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    let reads: Vec<usize> = h2_lines_from(&seen, 0)
        .iter()
        .filter_map(|l| l.strip_prefix("[HTTP/2] [0] ingress: read "))
        .map(|l| l.trim_end_matches(" bytes").parse().unwrap())
        .collect();
    assert!(reads.len() > 3, "{reads:?}");
    let (last, whole) = reads.split_last().unwrap();
    assert!(whole.iter().all(|&n| n == 16384), "{reads:?}");
    assert!(*last <= 16384, "{reads:?}");
    m.remove(id, &mut NoEvents).unwrap();
}

/// A receive pause from outside a step shuts the stream's window before
/// it returns, nothing told the peer, and the unpause opens it again,
/// told at once (`http2_data_pause`).
#[test]
fn a_pause_from_outside_shuts_the_window_at_once() {
    let talk = Conversation::replies(
        &[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT, b"D 1 2 1\nbb"],
        false,
    )
    .per_send();
    let seen = Seen::default();
    let body = Seen::default();
    let (mut m, id) = traced_h2(&talk, &seen, body.clone());
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.ends_with("\n\nU 1 10420224\n"), "{sent}");
    let from = seen.text().len();
    m.pause(id, crate::deliver::PauseRequest::RECV, &mut NoEvents)
        .unwrap();
    assert_eq!(
        h2_lines_from(&seen, from),
        [
            "[HTTP/2] [1] local window size now 0",
            "[HTTP/2] [1] stream now paused",
        ]
    );
    assert_eq!(String::from_utf8(talk.received()).unwrap(), sent);
    let from = seen.text().len();
    m.pause(id, crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.ends_with("\nU 1 10420224\nU 1 10485760\n"), "{sent}");
    assert_eq!(
        h2_lines_from(&seen, from),
        [
            "[HTTP/2] [1] local window update by 10485760",
            "[HTTP/2] [1] -> FRAME[WINDOW_UPDATE, incr=10485760]",
            "[HTTP/2] [1] stream now unpaused",
        ]
    );
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    assert_eq!(body.body(), b"bb");
    m.remove(id, &mut NoEvents).unwrap();
}

/// The weight and the priority a test's transfer asks.
fn ask(o: &mut Options, weight: u16, urgency: u8, incremental: bool) {
    o.http.stream_weight = std::num::NonZeroU16::new(weight);
    o.http.priority = crate::options::Priority {
        urgency: crate::options::Urgency::new(urgency).unwrap(),
        incremental,
    };
}

/// A priority set before the request goes in its head, and in an update of
/// its stream, as C sends both (`h2_submit`); its weight in its head alone.
#[test]
fn a_priority_goes_in_the_head_and_an_update() {
    let talk = Conversation::replies(&[RESPONSE], false).per_send();
    let seen = Seen::default();
    let (mut m, id) = traced_h2_by(&talk, &seen, Seen::default(), |o| ask(o, 200, 1, true));
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.contains("\nH 1 1\nweight: 200\n"), "{sent}");
    assert!(sent.contains("\npriority: u=1, i\n"), "{sent}");
    assert_eq!(sent.matches("P 1 ").count(), 1, "{sent}");
    assert!(sent.contains("P 1 u=1, i\n"), "{sent}");
    let lines = h2_lines_from(&seen, 0);
    let told: Vec<_> = lines.iter().filter(|l| l.contains("PRIORITY")).collect();
    assert_eq!(
        told,
        ["[HTTP/2] [1] sending PRIORITY, 'u=1, i'"],
        "{lines:?}"
    );
    m.remove(id, &mut NoEvents).unwrap();
}

/// What a running transfer asks anew from outside its step is queued for
/// its server at once, and goes as the transfer runs next, which it does
/// without the socket's or a timer's say; asked again, nothing goes
/// (`cf_h2_prio_changed`).
#[test]
fn a_priority_changed_from_outside_is_told_at_the_next_run() {
    let talk =
        Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\n", WINDOW_SENT], false).per_send();
    let seen = Seen::default();
    let (mut m, id) = traced_h2(&talk, &seen, Seen::default());
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let before = String::from_utf8(talk.received()).unwrap();
    assert!(!before.contains("P 1 "), "{before}");
    let from = seen.text().len();
    for _ in 0..2 {
        ask(m.easy_mut(id).unwrap().options_mut(), 32, 6, false);
        m.priority_changed(id, &mut NoEvents);
    }
    assert_eq!(
        h2_lines_from(&seen, from),
        [
            "[HTTP/2] [1] sending PRIORITY, rfc7540 weight=32",
            "[HTTP/2] [1] sending PRIORITY, 'u=6'",
        ]
    );
    assert_eq!(m.timeout(), Some(std::time::Duration::ZERO));
    m.perform(&mut NoEvents).unwrap();
    let sent = String::from_utf8(talk.received()).unwrap();
    assert_eq!(&sent[before.len()..], "P 1 weight 32\n\nP 1 u=6\n\n");
    m.remove(id, &mut NoEvents).unwrap();
}

/// Asks for less urgency at its first write, and takes them all.
#[derive(Debug)]
struct LessUrgent;

impl WriteHandler for LessUrgent {
    fn write(&self, cx: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> crate::handler::Write {
        let me = cx.me();
        ask(cx.options_mut(me).unwrap(), 16, 5, true);
        cx.priority_changed(me);
        crate::handler::Write::Took(body.len())
    }
}

/// A priority the transfer's own handler changes, its connection in use
/// for the write, goes with what the read leaves to send.
#[test]
fn a_priority_changed_in_a_write_is_told_behind_the_read() {
    let talk = Conversation::replies(
        &[b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naa", WINDOW_SENT],
        false,
    )
    .per_send();
    let seen = Seen::default();
    let (mut m, id) = traced_h2(&talk, &seen, LessUrgent);
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let sent = String::from_utf8(talk.received()).unwrap();
    assert_eq!(sent.matches("P 1 u=5, i\n").count(), 1, "{sent}");
    m.remove(id, &mut NoEvents).unwrap();
}

/// A stream paused both ways waits on nothing, though its session holds
/// frames the socket would not take: the pause takes out what HTTP/2's
/// output waits to write, and a pollset that wants nothing is not given
/// to the session to add its own (`multi_adjust_pollset`,
/// `Curl_conn_adjust_pollset`), or a writable socket would run the
/// paused transfer, which does nothing, again and again.
#[test]
fn a_paused_stream_waits_on_nothing_while_its_session_holds_frames() {
    use crate::conn::io::Events;
    // The first send goes; every one after it is refused.
    let talk = Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naa"], false)
        .per_send()
        .stalling_sends_after(1, 1000);
    let seen = Seen::default();
    let (mut m, id) = traced_h2(&talk, &seen, Seen::default());
    let mut waits = Events::NONE;
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
        waits = Events::NONE;
        m.sockets(&mut NoEvents, |_, e| waits = waits | e).unwrap();
        if matches!(
            m.state_of(id),
            crate::multi::state::TransferState::Exchanging(_)
        ) && waits.contains(Events::OUT)
        {
            break;
        }
    }
    assert!(
        matches!(
            m.state_of(id),
            crate::multi::state::TransferState::Exchanging(_)
        ),
        "the request is under way"
    );
    assert!(waits.contains(Events::OUT), "the session holds frames");
    m.pause(id, crate::deliver::PauseRequest::ALL, &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    let mut paused = Events::NONE;
    m.sockets(&mut NoEvents, |_, e| paused = paused | e)
        .unwrap();
    assert_eq!(paused, Events::NONE);
}

/// Unpauses the transfer it is given, once, at its first write.
#[derive(Clone, Default)]
struct Unpauses(Arc<Lock<Option<TransferId>>>);

impl WriteHandler for Unpauses {
    fn write(&self, cx: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        if let Some(id) = self.0.lock().unwrap().take() {
            cx.pause(id, crate::deliver::PauseRequest::CONT).unwrap();
        }
        Write::Accepted
    }
}

/// A stream unpaused by a sibling's handler, while the sibling's step has
/// the connection out, has its window opened as its own transfer next
/// reads, and nothing says it was unpaused: C's `curl_easy_pause` reaches
/// the stream's filter from inside the sibling's write, opens the window,
/// sends the update and says `stream now unpaused` there
/// (`DIVERGENCE.md`). `/b` is paused from outside first, which is said;
/// `/a`'s body, let through after, unpauses it.
#[test]
fn a_stream_unpaused_in_a_siblings_step_opens_its_window_in_its_own() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\n",
            WINDOW_SENT,
            b"H 3 0\n:status: 200\n\n",
            b"D 1 1 1\na",
            // `/b`'s body, once its window reopens.
            b"D 3 1 1\nb",
        ],
        false,
    )
    .per_send()
    .held();
    talk.allow(3);
    let unpauses = Unpauses::default();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    let traced = [Seen::default(), Seen::default()];
    for (path, seen) in ["/a", "/b"].into_iter().zip(&traced) {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let c = crate::components::Components::new().unwrap();
        c.configure(b"http/2");
        e.set_components(Some(c));
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
        let w = if path == "/a" {
            Handler::write(unpauses.clone()).unwrap()
        } else {
            Handler::write(Seen::default()).unwrap()
        };
        o.callbacks.write = Some(w);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    let from = traced[1].text().len();
    m.pause(ids[1], crate::deliver::PauseRequest::RECV, &mut NoEvents)
        .unwrap();
    assert_eq!(
        h2_lines_from(&traced[1], from),
        [
            "[HTTP/2] [3] local window size now 0",
            "[HTTP/2] [3] stream now paused",
        ]
    );
    *unpauses.0.lock().unwrap() = Some(ids[1]);
    talk.allow(5);
    assert_eq!(
        drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap(),
        Ok(())
    );
    assert!(unpauses.0.lock().unwrap().is_none(), "/a wrote nothing");
    let done = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    let sent = String::from_utf8(talk.received()).unwrap();
    assert_eq!(done, Ok(()), "{sent}");
    assert!(sent.ends_with("U 3 10485760\n"), "{sent}");
    let b = h2_lines_from(&traced[1], from);
    assert!(
        b.iter()
            .any(|l| l == "[HTTP/2] [3] local window update by 10485760"),
        "{b:#?}"
    );
    assert!(!b.iter().any(|l| l.contains("unpaused")), "{b:#?}");
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// Pauses once, at its `n`th write, and takes every other.
#[derive(Clone)]
struct PausesOnceAt(u32, Arc<Lock<u32>>);

impl WriteHandler for PausesOnceAt {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        let mut n = self.1.lock().unwrap();
        *n += 1;
        if *n == self.0 {
            Write::Pause
        } else {
            Write::Accepted
        }
    }
}

/// A stream whose window the library fails to set in a sibling's step,
/// as nghttp2 fails out of memory, ends the session, a fatal failure:
/// the sibling's read fails with it, as C's window is set in the read's
/// callback and its shim makes that the read's result
/// (`Curl_ngh2_session_mem_recv`); the stream is not reset, as nothing
/// more goes on the session, and its transfer fails as it next reads.
/// `/b` leaves the pass once its request is sent (`mstate_process_did`), so
/// `/a` reads `/b`'s body, which pauses `/b` in `/a`'s step.
#[test]
fn a_stream_whose_window_cannot_be_set_in_a_siblings_step_ends_the_session() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\n",
            WINDOW_SENT,
            b"H 3 0\n:status: 200\n\nD 3 2 0\naaXW 3\nD 3 2 0\nbbD 1 1 1\nc",
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    let b_seen = Seen::default();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.output.verbose = true;
        let w = if path == "/b" {
            o.callbacks
                .rare
                .set(
                    |r| &mut r.debug,
                    Some(Handler::debug(b_seen.clone()).unwrap()),
                )
                .unwrap();
            Handler::write(PausesOnceAt(2, Arc::default())).unwrap()
        } else {
            Handler::write(Seen::default()).unwrap()
        };
        o.callbacks.write = Some(w);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    assert_eq!(
        drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap(),
        Err(ErrorKind::RecvError)
    );
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(!sent.contains("R 3 "), "{sent} {:#?}", b_seen.text());
    m.pause(ids[1], crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    let done = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    assert_eq!(done, Err(ErrorKind::Http2), "{:#?}", b_seen.text());
    // Said on its own transfer, where it failed: as the write paused it,
    // and as the window is set once the write is done, C's twice.
    let said = "[3] nghttp2_session_set_local_window_size() failed: Out of memory(-901)\n";
    let lines = b_seen.text();
    assert_eq!(lines.iter().filter(|l| *l == said).count(), 2, "{lines:#?}");
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A sibling's window that cannot be set, nghttp2 refusing it without
/// ending the session, fails the sibling's stream, which its next data
/// resets as a write that failed (`h2_xfer_write_resp`); the session goes on and the step's
/// own stream ends well. `/b` leaves the pass once its request is sent
/// (`mstate_process_did`), so `/a` reads `/b`'s head and body.
#[test]
fn a_siblings_window_refused_in_a_step_resets_its_stream() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\n",
            WINDOW_SENT,
            b"XWI 3\nH 3 0\n:status: 200\n\nD 3 2 0\naaD 1 1 1\nc",
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    let said = Seen::default();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(said.clone()).unwrap()),
            )
            .unwrap();
        let w = if path == "/b" {
            Handler::write(PausesOnceAt(2, Arc::default())).unwrap()
        } else {
            Handler::write(Seen::default()).unwrap()
        };
        o.callbacks.write = Some(w);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    assert_eq!(
        drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap(),
        Ok(())
    );
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(sent.contains("R 3 1\n"), "{sent}");
    assert!(!sent.contains("R 1 "), "{sent}");
    // The library's refusal is said with its code.
    let text = said.text().concat();
    assert!(text.contains("failed: Invalid argument(-501)"), "{text}");
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// `/a` then `/b` over one connection by prior knowledge, tracing the
/// HTTP/2 filter, to `talk`, run until both are done or ten passes went:
/// each one's result, in that order, and its lines.
fn two_on_one(talk: &Conversation) -> (Vec<Result<(), ErrorKind>>, Vec<Vec<String>>) {
    let mut m = serving(Peer::Accepts, &[talk]);
    let mut ev = Pushes::answering(Answer::Deny);
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let c = crate::components::Components::new().unwrap();
        c.configure(b"http/2");
        e.set_components(Some(c));
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.output.verbose = true;
        let s = Seen::default();
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        o.callbacks.write = Some(Handler::write(Seen::default()).unwrap());
        seen.push(s);
        ids.push(m.add(Box::new(e), (), &mut ev).unwrap());
        for _ in 0..3 {
            m.perform(&mut ev).unwrap();
        }
    }
    let mut done = Vec::new();
    for _ in 0..10 {
        m.perform(&mut ev).unwrap();
        while let Some(msg) = m.info_read() {
            done.push((msg.id, msg.result));
        }
    }
    done.sort_by_key(|&(id, _)| ids.iter().position(|&i| i == id));
    for id in ids {
        m.remove(id, &mut ev).unwrap();
    }
    let results = done.into_iter().map(|(_, r)| r).collect();
    (results, seen.iter().map(Seen::text).collect())
}

/// Whether `lines` hold `line` whole.
fn said(lines: &[String], line: &str) -> bool {
    lines.iter().any(|l| l == line)
}

/// A read the session fails, here on a promise naming another authority,
/// fails the transfer reading, and each other transfer on the connection
/// fails as it next runs, at once and with C's code and lines: the
/// session, ended, is called no more (`ngh2_shim`), and nothing more is
/// sent, not even the reset the failed read queued. `/b` sends its request and leaves the
/// pass to `/a` (`mstate_process_did`), so `/a` reads the bytes for both
/// streams.
#[test]
fn a_failed_read_fails_every_stream_on_the_connection() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naa",
            WINDOW_SENT,
            b"H 3 0\n:status: 200\n\nD 3 2 0\nbbPP 1 2\n:method: GET\n:scheme: http\n\
              :authority: elsewhere.example\n:path: /p\n\n",
        ],
        false,
    )
    .per_send();
    let (results, texts) = two_on_one(&talk);
    // `/a` reads the promise on its own stream; `/b`'s fails after.
    assert_eq!(
        results,
        [Err(ErrorKind::RecvError), Err(ErrorKind::Http2)],
        "{texts:?}"
    );
    let failed = "nghttp2 recv error -902: The user callback function failed\n";
    assert!(said(&texts[0], failed), "{:?}", texts[0]);
    let read = "[HTTP/2] [1] cf_recv(len=16384) -> 56, 0,";
    assert!(
        texts[0].iter().any(|l| l.starts_with(read)),
        "{:?}",
        texts[0]
    );
    let line = "[HTTP/2] [0] ingress: session is closed\n";
    assert!(said(&texts[1], line), "{:?}", texts[1]);
    // Its stream is not reset, nor said to be: the session it was on
    // has ended.
    assert!(
        !texts[1].iter().any(|l| l.contains("premature DATA_DONE")),
        "{:?}",
        texts[1]
    );
    let read = "[HTTP/2] [3] cf_recv(len=16384) -> 16, 0,";
    assert!(
        texts[1].iter().any(|l| l.starts_with(read)),
        "{:?}",
        texts[1]
    );
    // The reader's reset of its own stream, queued as the read failed,
    // does not go: C's egress after the read sends nothing on a session
    // that ended.
    let sent = String::from_utf8(talk.received()).unwrap();
    assert!(!sent.contains("R 1 1\n"), "{sent}");
    assert!(!sent.contains("R 3 5\n"), "{sent}");
}

/// A connection reset fails the transfer reading with 56, its read's
/// line said and what it leaves to send tried; the other finds the
/// connection's end, its stream cut short, 18, which its send failing on
/// the closed connection does not replace: C's `cf_h2_recv` lets an
/// egress failure stand only for a read that came to nothing yet
/// (upstream 2b59a7fcda); a stream reset once its transfer is done is no
/// easy's.
#[test]
fn a_reset_connection_fails_the_others_as_their_sends_fail() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naa",
            WINDOW_SENT,
            b"H 3 0\n:status: 200\n\nD 3 2 0\nbb",
            // The reset comes once `/b`'s window has gone, so the reading
            // leaves nothing to send.
            WINDOW_SENT,
        ],
        false,
    )
    .per_send()
    .resetting_once();
    let (results, texts) = two_on_one(&talk);
    assert_eq!(results.len(), 2, "{texts:?}");
    let reader = results.iter().position(|r| *r == Err(ErrorKind::RecvError));
    let reader = reader.unwrap_or_else(|| panic!("{results:?} {texts:?}"));
    let other = 1 - reader;
    assert_eq!(results[other], Err(ErrorKind::PartialFile), "{texts:?}");
    let (r, o) = (2 * reader + 1, 2 * other + 1);
    let lines = &texts[reader];
    let failed = "Failed receiving HTTP2 data: 56(Failure when receiving data from the peer)\n";
    assert!(said(lines, failed), "{lines:?}");
    let read = format!("[HTTP/2] [{r}] cf_recv(len=16384) -> 56, 0,");
    assert!(lines.iter().any(|l| l.starts_with(&read)), "{lines:?}");
    let lines = &texts[other];
    for line in [
        format!("[HTTP/2] [{o}] stream_recv(len=16384) -> 18, 0\n"),
        format!("[HTTP/2] [{o}] premature DATA_DONE, RST stream\n"),
        format!("[HTTP/2] [{o}] on_stream_close, no easy set on stream\n"),
    ] {
        assert!(said(lines, &line), "{line:?} in {lines:?}");
    }
    let read = format!("[HTTP/2] [{o}] cf_recv(len=16384) -> 18, 0,");
    assert!(lines.iter().any(|l| l.starts_with(&read)), "{lines:?}");
}

/// A stream paused by a delivery in a sibling's step has its window
/// closed there, nothing told the peer, and reopened as its own transfer
/// runs once unpaused. `/b` leaves the pass once its request is sent, so
/// `/a` reads `/b`'s body, which pauses `/b` in `/a`'s step. The window's
/// closing is traced by `/b`'s own transfer as `/a`'s read delivers to
/// it, before that DATA frame's own line: C's write to a stream updates
/// its window on the stream's handle (`h2_xfer_write_resp`'s
/// `cf_h2_update_local_win`, on `data_s`), inside the session's callback.
#[test]
fn a_stream_paused_in_a_siblings_step_reopens_its_window_in_its_own() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\n",
            WINDOW_SENT,
            b"H 3 0\n:status: 200\n\nD 3 2 0\naaD 3 2 0\nbbD 1 1 1\nc",
            WINDOW_SENT,
            // `/b`'s last DATA, once its window reopens.
            b"D 3 1 1\nd",
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    let traced = [Seen::default(), Seen::default()];
    for (path, seen) in ["/a", "/b"].into_iter().zip(&traced) {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let c = crate::components::Components::new().unwrap();
        c.configure(b"http/2");
        e.set_components(Some(c));
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
        let w = if path == "/b" {
            Handler::write(PausesOnceAt(2, Arc::default())).unwrap()
        } else {
            Handler::write(Seen::default()).unwrap()
        };
        o.callbacks.write = Some(w);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    assert_eq!(
        drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap(),
        Ok(())
    );
    let sent = String::from_utf8(talk.received()).unwrap();
    assert_eq!(sent.matches("U 3 ").count(), 1, "{sent}");
    m.pause(ids[1], crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    let done = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    let sent = String::from_utf8(talk.received()).unwrap();
    assert_eq!(done, Ok(()), "{sent}");
    assert!(sent.ends_with("U 3 10485760\n"), "{sent}");
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
    let b = traced[1].text();
    let datas: Vec<usize> = (0..b.len())
        .filter(|&i| b[i].starts_with("[HTTP/2] [3] DATA, window="))
        .collect();
    assert_eq!(datas.len(), 3, "{b:#?}");
    // Its window opened as the first line of its head was written, which
    // is said after.
    let at = |what: &str| {
        b.iter()
            .position(|l| l.starts_with(what))
            .unwrap_or_else(|| panic!("{what}: {b:#?}"))
    };
    let opened = at("[HTTP/2] [3] local window update by ");
    assert!(opened < at("[HTTP/2] [3] status: HTTP/2 200"), "{b:#?}");
    let shut = b
        .iter()
        .position(|l| l == "[HTTP/2] [3] local window size now 0\n")
        .unwrap_or_else(|| panic!("{b:#?}"));
    assert!(datas[0] < shut && shut < datas[1], "{b:#?}");
    let a = traced[0].text();
    assert!(
        !a.iter().any(|l| l.starts_with("[HTTP/2] [3] local window")),
        "{a:#?}"
    );
}

/// Pauses its own transfer through the API at its `n`th write, and takes
/// every write.
#[derive(Clone)]
struct PausesItselfAt(u32, Arc<Lock<u32>>);

impl WriteHandler for PausesItselfAt {
    fn write(&self, cx: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        let mut n = self.1.lock().unwrap();
        *n += 1;
        if *n == self.0 {
            let me = cx.me();
            cx.pause(me, crate::deliver::PauseRequest::RECV).unwrap();
        }
        Write::Accepted
    }
}

/// A transfer whose handler pauses it through the API while a sibling's
/// step hands it its body is in the middle of a step, as one stepping is:
/// the pause changes its value alone, is judged once the sibling's read
/// is done with it, and holds what comes after until it is lifted. `/b`
/// leaves the pass once its request is sent, so `/a` reads `/b`'s body.
#[test]
fn a_transfer_pausing_itself_in_a_siblings_step_is_paused_after_it() {
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\n",
            WINDOW_SENT,
            b"H 3 0\n:status: 200\n\nD 3 2 0\naaD 3 2 0\nbbD 1 1 1\nc",
            // `/b`'s last DATA, at whatever is sent next.
            b"D 3 1 1\nd",
        ],
        false,
    )
    .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut ids = Vec::new();
    let writes = Arc::<Lock<u32>>::default();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        let w = if path == "/b" {
            Handler::write(PausesItselfAt(2, writes.clone())).unwrap()
        } else {
            Handler::write(Seen::default()).unwrap()
        };
        o.callbacks.write = Some(w);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    assert_eq!(
        drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap(),
        Ok(())
    );
    for _ in 0..3 {
        m.perform(&mut NoEvents).unwrap();
    }
    // Both pieces `/a`'s step read for it, the pause asked for at the
    // second, and no more while it holds.
    assert_eq!(*writes.lock().unwrap(), 2);
    assert_eq!(m.info_read().map(|msg| msg.id), None);
    m.pause(ids[1], crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    let done = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    assert_eq!(
        done,
        Ok(()),
        "{}",
        String::from_utf8_lossy(&talk.received())
    );
    assert_eq!(*writes.lock().unwrap(), 3);
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// What a test's application does with a push.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Take,
    /// Taken, its handle asked to require a `.netrc` file that is not
    /// there.
    TakeRequiringNetrc,
    /// Taken, its handle given a login and asked to follow redirects.
    TakeFollowingWithLogin,
    Deny,
    Fail,
}

/// A push offered: its fields, and the URL its handle was given.
type Offer = (Vec<Vec<u8>>, Option<Vec<u8>>);

/// Each transfer's result, by id.
type Results = Vec<(TransferId, Result<(), ErrorKind>)>;

/// An application that takes pushes, or not, keeping what it was offered
/// and writing what it takes to `seen`.
struct Pushes {
    answer: Answer,
    offers: Vec<Offer>,
    seen: Seen,
}

impl Pushes {
    fn answering(answer: Answer) -> Pushes {
        Pushes {
            answer,
            offers: Vec::new(),
            seen: Seen::default(),
        }
    }
}

impl crate::multi::MultiEvents<crate::multi::NoHost> for Pushes {
    fn on_push(&mut self) -> Option<&mut dyn crate::multi::OnPush<crate::multi::NoHost>> {
        Some(self)
    }
}

impl crate::multi::OnPush<crate::multi::NoHost> for Pushes {
    fn push(
        &mut self,
        cx: &mut crate::multi::EventCx<'_, crate::multi::NoHost>,
        offer: &crate::multi::PushOffer<'_>,
        mut easy: Box<Easy>,
    ) -> crate::multi::Pushed<crate::multi::NoHost> {
        // The parent is reached through the context.
        assert!(cx.info(offer.parent).is_some_and(|r| r.url().is_some()));
        let fields = (0..offer.fields.len())
            .map(|n| offer.fields.get(n).unwrap().to_vec())
            .collect();
        self.offers
            .push((fields, easy.report().url().map(<[u8]>::to_vec)));
        match self.answer {
            Answer::Take | Answer::TakeRequiringNetrc | Answer::TakeFollowingWithLogin => {
                let o = easy.options_mut();
                o.callbacks.write = Some(Handler::write(self.seen.clone()).unwrap());
                if self.answer == Answer::TakeFollowingWithLogin {
                    o.http.follow = crate::options::Follow::All;
                    *o.login.make_mut().unwrap() =
                        crate::options::Login::from_pair(b"u:p").unwrap();
                }
                if self.answer == Answer::TakeRequiringNetrc {
                    let netrc = o.netrc.make_mut().unwrap();
                    netrc.mode = crate::options::NetrcMode::Required;
                    netrc.file = Some(b"/nonexistent/.netrc".to_vec());
                }
                crate::multi::Pushed::Accepted { easy, owner: () }
            }
            Answer::Deny => crate::multi::Pushed::Denied,
            Answer::Fail => crate::multi::Pushed::Failed,
        }
    }
}

/// A response with a promise of `/pushed` on stream 2, at `authority`
/// over `scheme`, the pushed response's body `abc`, then the request's.
fn promising(scheme: &str, authority: &str) -> Vec<u8> {
    format!(
        "S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: {scheme}\n\
         :authority: {authority}\n:path: /pushed\n\nH 2 0\n:status: 200\n\n\
         D 2 3 1\nabcD 1 2 1\nok"
    )
    .into_bytes()
}

/// As `promising`, no response to the promise coming.
fn promising_alone(scheme: &str, authority: &str) -> Vec<u8> {
    format!(
        "S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: {scheme}\n\
         :authority: {authority}\n:path: /pushed\n\nD 1 2 1\nok"
    )
    .into_bytes()
}

/// Run a GET whose response promises `reply`'s push, the application
/// answering it with `ev`: each transfer's result, by id, and what went
/// on the wire.
fn pushed_get(
    reply: &[u8],
    ev: &mut dyn crate::multi::MultiEvents<crate::multi::NoHost>,
) -> (Results, String) {
    pushed_get_with(reply, ev, |_| {})
}

/// As `pushed_get`, the request's handle given to `setup` first.
fn pushed_get_with(
    reply: &[u8],
    ev: &mut dyn crate::multi::MultiEvents<crate::multi::NoHost>,
    setup: impl FnOnce(&mut Easy),
) -> (Results, String) {
    let talk = Conversation::replies(&[reply, WINDOW_SENT], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    setup(&mut e);
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.http.version = HttpVersion::Http2Prior;
    o.callbacks.write = Some(Handler::write(Seen::default()).unwrap());
    let id = m.add(Box::new(e), (), ev).unwrap();
    let mut done = Vec::new();
    for _ in 0..20 {
        m.perform(ev).unwrap();
        while let Some(msg) = m.info_read() {
            done.push((msg.id, msg.result));
        }
    }
    let mut ids: Vec<TransferId> =
        std::iter::successors(m.next_transfer(None), |&t| m.next_transfer(Some(t))).collect();
    ids.retain(|&t| t != id);
    done.sort_by_key(|&(t, _)| t != id);
    for t in std::iter::once(id).chain(ids) {
        m.remove(t, ev).unwrap();
    }
    (done, String::from_utf8(talk.received()).unwrap())
}

/// A response the server promises is offered to the application with the
/// promise's fields and its URL set, and once taken is a transfer of the
/// multi's, on the same connection, its response written where the
/// application said; the client says it takes pushes
/// (`SETTINGS_ENABLE_PUSH`).
#[test]
fn a_pushed_response_becomes_a_transfer_of_its_own() {
    let mut ev = Pushes::answering(Answer::Take);
    let reply = promising("http", &format!("127.0.0.1:{PORT}"));
    let traced = Seen::default();
    let (done, sent) = pushed_get_with(&reply, &mut ev, |e| {
        let c = crate::components::Components::new().unwrap();
        c.configure(b"http/2");
        e.set_components(Some(c));
        let o = e.options_mut();
        o.output.verbose = true;
        o.callbacks.rare.make_mut().unwrap().debug = Some(Handler::debug(traced.clone()).unwrap());
    });
    // Said on the request's trace once it is added, by its number.
    let added = "[HTTP/2] promise easy handle added to multi, mid=2\n";
    let text = traced.text();
    assert_eq!(text.iter().filter(|l| *l == added).count(), 1, "{text:?}");
    assert_eq!(done.len(), 2, "{done:?}\n{sent}");
    assert!(done.iter().all(|(_, r)| r.is_ok()), "{done:?}\n{sent}");
    assert!(sent.starts_with("S MCS=100;IWS=65536;EP=1;\n"), "{sent}");
    assert!(!sent.contains("R 2 "), "{sent}");
    let fields: Vec<&[u8]> = ev.offers[0].0.iter().map(Vec::as_slice).collect();
    assert_eq!(
        fields,
        [
            &b":method:GET"[..],
            b":scheme:http",
            format!(":authority:127.0.0.1:{PORT}").as_bytes(),
            b":path:/pushed",
        ]
    );
    let url = format!("http://127.0.0.1:{PORT}/pushed");
    assert_eq!(ev.offers[0].1.as_deref(), Some(url.as_bytes()));
    assert_eq!(ev.seen.body(), b"abc");
}

/// A pushed transfer sends no request, so it reads no credentials: a
/// `.netrc` file its handle requires and cannot find fails nothing, as
/// C's pushed handle goes to PERFORMING without its connection's setup
/// (`Curl_multi_add_perform`), where the file is read.
#[test]
fn a_pushed_transfer_reads_no_netrc() {
    let mut ev = Pushes::answering(Answer::TakeRequiringNetrc);
    let reply = promising("http", &format!("127.0.0.1:{PORT}"));
    let (done, sent) = pushed_get(&reply, &mut ev);
    assert_eq!(done.len(), 2, "{done:?}\n{sent}");
    assert!(done.iter().all(|(_, r)| r.is_ok()), "{done:?}\n{sent}");
    assert!(!sent.contains("R 2 "), "{sent}");
    assert_eq!(ev.seen.body(), b"abc");
}

/// A pushed response that is an error, ending its stream, leaves nothing
/// to reset, the client sending nothing on it; the transfer ends as any.
#[test]
fn a_pushed_error_ending_its_stream_is_not_reset() {
    let mut ev = Pushes::answering(Answer::Take);
    let reply = format!(
        "S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: http\n\
         :authority: 127.0.0.1:{PORT}\n:path: /pushed\n\nH 2 1\n:status: 404\n\n\
         D 1 2 1\nok"
    );
    let (done, sent) = pushed_get(reply.as_bytes(), &mut ev);
    assert_eq!(done.len(), 2, "{done:?}\n{sent}");
    assert!(done.iter().all(|d| d.1 == Ok(())), "{done:?}");
    assert!(!sent.contains("R 2 "), "{sent}");
}

/// A push on a share's connection (`CURL_LOCK_DATA_CONNECT`) is taken as
/// on the multi's own: the pushed transfer, linked to the parent's share
/// (`h2_duphandle`), runs on the connection lent to the multi. The promise
/// comes in the parent's first read, before its step lends the connection;
/// the connection goes back to the share's pool, idle, with the pushed
/// transfer, the last on it, whose options do not forbid its reuse. The
/// pushed handle's cookies stay off though the parent's and the share's
/// are on, as C's (`cookie_engine` is not copied): its response's cookie
/// is not stored.
#[test]
#[cfg(debug_assertions)] // The pool counts its leases in debug builds only.
fn a_push_on_a_share_s_connection_is_taken() {
    use crate::share::{Kind, Share};
    let share = Share::new().unwrap();
    share.keep(Kind::Connections).unwrap();
    share.keep(Kind::Cookies).unwrap();
    let mut ev = Pushes::answering(Answer::Take);
    let reply = format!(
        "S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: http\n\
         :authority: 127.0.0.1:{PORT}\n:path: /pushed\n\nH 2 0\n:status: 200\n\
         set-cookie: pushed=1\n\nD 2 3 1\nabcD 1 2 1\nok"
    );
    let (done, sent) = pushed_get_with(reply.as_bytes(), &mut ev, |e| {
        e.options_mut().limits.reuse.forbid = true;
        e.set_share(Some(share.clone())).unwrap();
        e.enable_cookies().unwrap();
    });
    assert_eq!(done.len(), 2, "{done:?}\n{sent}");
    assert!(done.iter().all(|(_, r)| r.is_ok()), "{done:?}\n{sent}");
    assert!(!sent.contains("R 2 "), "{sent}");
    assert_eq!(ev.seen.body(), b"abc");
    let stored = share.cookies().as_ref().unwrap().len();
    assert_eq!(stored, 0, "the pushed transfer's cookies are off");
    let (leased, kept) = {
        let pool = share.pool();
        (pool.leased(), pool.len())
    };
    assert_eq!((leased, kept), (0, 1), "given back to the share, idle");
}

/// A push the application refuses is cancelled, and the request goes on;
/// one whose response came whole with its promise too, as it is refused
/// before that is read.
#[test]
fn a_refused_push_cancels_its_stream() {
    let at = format!("127.0.0.1:{PORT}");
    for reply in [promising_alone("http", &at), promising("http", &at)] {
        let mut ev = Pushes::answering(Answer::Deny);
        let (done, sent) = pushed_get(&reply, &mut ev);
        assert_eq!(done.len(), 1, "{done:?}");
        assert_eq!(done[0].1, Ok(()), "{sent}");
        assert!(sent.contains("R 2 8\n"), "{sent}");
        assert_eq!(ev.offers.len(), 1);
    }
}

/// A push the application fails fails its parent (`CURL_PUSH_ERROROUT`).
#[test]
fn a_failed_push_fails_its_parent() {
    let mut ev = Pushes::answering(Answer::Fail);
    let reply = promising("http", &format!("127.0.0.1:{PORT}"));
    let (done, sent) = pushed_get(&reply, &mut ev);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].1, Err(ErrorKind::RecvError), "{sent}");
}

/// Without an application that takes pushes, the client says so, and a
/// push the server sends anyway is cancelled.
#[test]
fn without_a_push_handler_a_push_is_cancelled() {
    let reply = promising_alone("http", &format!("127.0.0.1:{PORT}"));
    let (done, sent) = pushed_get(&reply, &mut NoEvents);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].1, Ok(()), "{sent}");
    assert!(sent.starts_with("S MCS=100;IWS=65536;EP=0;\n"), "{sent}");
    assert!(sent.contains("R 2 8\n"), "{sent}");
}

/// A promise naming another authority than the request's fails the
/// read (RFC 9113 §8.4), unoffered: the session ends with it, so the
/// reset of the request's stream queued as it failed is not sent, as
/// C's shim sends nothing more on it.
#[test]
fn a_promise_for_another_authority_fails_the_read() {
    let mut ev = Pushes::answering(Answer::Take);
    let reply = promising("http", "elsewhere.example");
    let (done, sent) = pushed_get(&reply, &mut ev);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].1, Err(ErrorKind::RecvError), "{sent}");
    assert!(!sent.contains("R 1 1\n"), "{sent}");
    assert!(ev.offers.is_empty());
}

/// A promise is offered with its path as it came: C sets the pushed URL's
/// path from the field as it is (`set_transfer_url`'s
/// `CURLUPART_PATH`), its dots kept.
#[test]
fn a_promise_s_url_keeps_its_path_as_it_came() {
    let mut ev = Pushes::answering(Answer::Take);
    let reply = format!(
        "S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: http\n\
         :authority: 127.0.0.1:{PORT}\n:path: /x/../y\n\nH 2 0\n:status: 200\n\n\
         D 2 3 1\nabcD 1 2 1\nok"
    );
    let (done, sent) = pushed_get(reply.as_bytes(), &mut ev);
    assert_eq!(done.len(), 2, "{done:?}\n{sent}");
    let url = format!("http://127.0.0.1:{PORT}/x/../y");
    assert_eq!(ev.offers[0].1.as_deref(), Some(url.as_bytes()));
}

/// A promise whose authority names no port, from an origin at its
/// scheme's own port, is the request's origin: the pushed URL's port is
/// read as its scheme's (`Curl_url_same_origin`, default ports), and the
/// promise offered.
#[test]
fn a_promise_without_a_port_is_of_an_origin_at_the_default_port() {
    let mut ev = Pushes::answering(Answer::Take);
    let reply: &[u8] = b"S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: http\n\
         :authority: 127.0.0.1\n:path: /pushed\n\nH 2 0\n:status: 200\n\n\
         D 2 3 1\nabcD 1 2 1\nok";
    let talk = Conversation::replies(&[reply, WINDOW_SENT], false).per_send();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], 80));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let o = e.options_mut();
    o.set_url(Some(b"http://127.0.0.1/")).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.http.version = HttpVersion::Http2Prior;
    o.callbacks.write = Some(Handler::write(Seen::default()).unwrap());
    let id = m.add(Box::new(e), (), &mut ev).unwrap();
    for _ in 0..20 {
        m.perform(&mut ev).unwrap();
        while m.info_read().is_some() {}
    }
    let sent = String::from_utf8(talk.received()).unwrap();
    assert_eq!(ev.offers.len(), 1, "{sent}");
    assert_eq!(
        ev.offers[0].1.as_deref(),
        Some(&b"http://127.0.0.1/pushed"[..])
    );
    let ids: Vec<TransferId> =
        std::iter::successors(m.next_transfer(None), |&t| m.next_transfer(Some(t))).collect();
    for t in ids {
        m.remove(t, &mut ev).unwrap();
    }
    let _ = id;
}

/// A promise of another origin than the request's, here by its scheme,
/// is refused unoffered (`set_transfer_url`).
#[test]
fn a_promise_of_another_origin_is_refused_unoffered() {
    let mut ev = Pushes::answering(Answer::Take);
    let reply = promising_alone("https", &format!("127.0.0.1:{PORT}"));
    let (done, sent) = pushed_get(&reply, &mut ev);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].1, Ok(()), "{sent}");
    assert!(sent.contains("R 2 8\n"), "{sent}");
    assert!(ev.offers.is_empty());
}

/// A connection whose server went away after the response is not kept:
/// the read that finds it takes no more requests says so and marks it to
/// close (`h2_process_pending_input`), as the C build does of a server
/// that sends a GOAWAY and keeps the socket open.
#[test]
fn a_connection_gone_away_is_not_kept() {
    let talk =
        Conversation::replies(&[b"S\nH 1 0\n:status: 200\n\nD 1 2 1\nokG 1 0\n"], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let c = crate::components::Components::new().unwrap();
    c.configure(b"all");
    e.set_components(Some(c));
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
    });
    assert_eq!(ran.result, Ok(()));
    assert_eq!(ran.seen.body(), b"ok");
    let text = ran.seen.text();
    let from = text
        .iter()
        .position(|l| l.contains("multi_done_locked"))
        .expect("given back");
    let said: Vec<_> = text[from..from + 3]
        .iter()
        .map(|l| l.trim_end().split_once("] ").map_or(l.as_str(), |(_, r)| r))
        .collect();
    assert_eq!(
        said,
        [
            "[MULTI] [DONE] multi_done_locked, in use=0",
            &format!(
                "[MULTI] [DONE] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, \
                 forbid=0, close=1, premature=0, conn_multiplex=1"
            ),
            "shutting down connection #0",
        ]
    );
    let at = |line: &str| {
        text.iter()
            .position(|l| l.trim_end().ends_with(line))
            .unwrap_or_else(|| panic!("{line}: {text:#?}"))
    };
    assert!(
        at("received GOAWAY, error=0, last_stream=1")
            < at("[MULTI] [PERFORMING] http/2: No new requests allowed")
    );
}

/// A session that failed as it was read is asked to send once more, which
/// fails with the same, and its connection is not kept for its taking no
/// more transfers, unmarked: test 1717's lines on the C build.
#[test]
fn a_failed_session_s_connection_is_not_kept_and_not_marked() {
    let failing = Conversation::replies(&[b"S\nX\n"], false).per_send();
    let fresh = Conversation::replies(&[RESPONSE], false).per_send();
    let mut m = serving(Peer::Accepts, &[&failing, &fresh]);
    let mut get = |talk: &Conversation| {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let c = crate::components::Components::new().unwrap();
        c.configure(b"http/2,multi");
        e.set_components(Some(c));
        get_with(&mut m, e, "/", talk.clone(), |o| {
            o.http.version = HttpVersion::Http2Prior;
        })
    };
    let ran = get(&failing);
    assert_eq!(ran.result, Err(ErrorKind::RecvError));
    let text = ran.seen.text();
    let failed = text
        .iter()
        .position(|l| l.starts_with("nghttp2 recv error -505"))
        .unwrap_or_else(|| panic!("{text:#?}"));
    assert_eq!(
        text[failed + 1],
        "[HTTP/2] nghttp2_session_send error (Received bad client magic byte string)-505\n",
        "{text:#?}"
    );
    let gone = format!(
        "[MULTI] [FAILED] multi_done, conn #0 to 127.0.0.1:{PORT} was shutdown by server, \
         not reusing\n"
    );
    assert!(text.contains(&gone), "{text:#?}");
    // The next transfer makes its own.
    assert_eq!(get(&fresh).result, Ok(()));
}

/// A session that ended itself, its server breaking the protocol, is
/// read no more once its GOAWAY went, whatever its server sends after
/// (`should_close_session`), as the C build does with a response whose
/// headers are too large (test_01_13).
#[test]
fn a_session_that_ended_itself_is_read_no_more() {
    let talk = Conversation::replies(&[b"S\nXE\n", b"H 1 0\n:status: 200\n\nD 1 2 1\nno"], false)
        .per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let c = crate::components::Components::new().unwrap();
    c.configure(b"http/2");
    e.set_components(Some(c));
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.http.version = HttpVersion::Http2Prior;
    });
    assert_eq!(ran.result, Err(ErrorKind::Http2));
    assert_eq!(ran.seen.body(), b"");
    let text = ran.seen.text();
    let after = text
        .iter()
        .position(|l| l.contains("-> FRAME[GOAWAY, error=1"))
        .unwrap_or_else(|| panic!("its goodbye goes: {text:#?}"));
    let read: Vec<_> = text[after..]
        .iter()
        .filter(|l| l.contains("] ingress: "))
        .collect();
    assert_eq!(read.len(), 1, "{text:#?}");
    assert!(
        read[0].ends_with("[0] ingress: session is closed\n"),
        "{read:?}"
    );
}

/// A connection whose server is going away takes no more transfers: a
/// second one looking for a connection while the first's stream is still
/// open on it passes it over and makes its own.
#[test]
fn a_connection_going_away_takes_no_one_new() {
    let first = Conversation::replies(
        &[b"S\nG 1 0\n", b"H 1 0\n:status: 200\n\nD 1 2 1\naa"],
        false,
    )
    .per_send()
    .held();
    let second =
        Conversation::replies(&[b"S\nH 1 0\n:status: 201\n\nD 1 1 1\nb"], false).per_send();
    let mut m = serving(Peer::Accepts, &[&first, &second]);
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for path in ["/a", "/b"] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let s = Seen::default();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        o.http.version = HttpVersion::Http2Prior;
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        seen.push(s);
        if path == "/b" {
            // The first heard its server is going away, its stream open.
            first.allow(1);
            for _ in 0..3 {
                m.perform(&mut NoEvents).unwrap();
            }
            assert!(
                seen[0]
                    .text()
                    .iter()
                    .any(|l| l.starts_with("received GOAWAY")),
                "{:?}",
                seen[0].text()
            );
        }
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
    }
    let b = drive_to_completion(&mut m, ids[1], &mut NoEvents).unwrap();
    first.allow(2);
    let a = drive_to_completion(&mut m, ids[0], &mut NoEvents).unwrap();
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
    assert_eq!((a, b), (Ok(()), Ok(())), "{:#?}", seen[1].text());
    assert_eq!(seen[0].body(), b"aa");
    assert_eq!(seen[1].body(), b"b");
    let text = seen[1].text();
    // Marked to close, it is passed over before its streams are counted
    // (`url_match_connect_config`).
    assert!(
        !text.iter().any(|l| l.contains("MAX_CONCURRENT_STREAMS")),
        "{text:?}"
    );
    assert!(text.iter().any(|l| l.contains("Trying")), "{text:?}");
}

/// An alternative service for the origin itself in HTTP/1.1 has a
/// transfer at the default version try HTTP/1.1 first, as the version
/// preferred, offering it alone though a library speaks HTTP/2
/// (`cf_hc_set_baller1` taking HTTP/2 from the wanted versions); no
/// second attempt follows, HTTP/2 offering HTTP/1.1 itself.
#[test]
fn an_alternative_here_in_http1_offers_http1_alone() {
    use crate::libraries::Library;
    use crate::tls::Alpn;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    static FAKE: FakeH2 = FakeH2;
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::agreeing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        h2: Some(&FAKE as &dyn crate::http2::Http2),
        ..Libraries::NONE
    })
    .unwrap();
    let file = std::env::temp_dir().join(format!("curl-core-alt-here-h1-{}", std::process::id()));
    let entry =
        format!("h2 127.0.0.1 {PORT} http/1.1 127.0.0.1 {PORT} \"20991231 00:00:00\" 0 0\n");
    std::fs::write(&file, entry).unwrap();
    let response = fake::records(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").unwrap();
    let talk = Conversation::replies(&[WELCOME, &response], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(libraries);
    e.add_alt_svc_file(Some(file.as_os_str().as_encoded_bytes()))
        .unwrap();
    std::fs::remove_file(&file).unwrap();
    let components = crate::components::Components::new().unwrap();
    components.configure(b"https-connect");
    e.set_components(Some(components));
    let url = format!("https://127.0.0.1:{PORT}/");
    let ran = get_with(&mut m, e, "/", talk.clone(), |o| {
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    assert_eq!(ran.seen.body(), b"hello");
    assert_eq!(backend.log().alpn, Some(Alpn::Http11));
    let text = ran.seen.text();
    let said = |s: &str| text.iter().any(|l| l.contains(s));
    assert!(
        said("1st attempt uses h1 from preferred version"),
        "{text:#?}"
    );
    assert!(!said("2nd attempt"), "{text:#?}");
}

/// A connection closed under two streams is found closed by whichever
/// transfer reads it, and the other stream's transfer runs in the same
/// pass to learn so: run by its timer alone, the reader does not leave
/// the other waiting for an event its socket gave the reader.
#[test]
fn a_connection_closed_under_two_streams_ends_both_in_one_pass() {
    use crate::multi::SocketEvent;
    use std::num::{NonZeroU16, NonZeroU64};
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let talk = Conversation::replies(
        &[
            b"S\nH 1 0\n:status: 200\n\nD 1 2 0\naaH 3 0\n:status: 200\n\nD 3 2 0\nbb",
            WINDOW_SENT,
        ],
        true,
    )
    .per_send()
    .held();
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    for (path, timed) in [("/a", true), ("/b", false)] {
        let mut e = Easy::new();
        e.set_libraries(with_h2());
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}{path}");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.http.version = HttpVersion::Http2Prior;
        // The first alone has a timer to run it: its speed checked each
        // second.
        if timed {
            o.flow.make_mut().unwrap().low_speed = Some(crate::options::LowSpeed {
                limit: NonZeroU64::new(1).unwrap(),
                time: NonZeroU16::new(30).unwrap(),
            });
        }
        let s = Seen::default();
        o.callbacks.write = Some(Handler::write(s.clone()).unwrap());
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
            .unwrap();
        o.output.verbose = true;
        seen.push(s);
        ids.push(m.add(Box::new(e), (), &mut NoEvents).unwrap());
        for _ in 0..3 {
            m.perform(&mut NoEvents).unwrap();
        }
    }
    let sent = || String::from_utf8(talk.received()).unwrap();
    assert!(sent().contains("H 3 1\n"), "both requests sent: {}", sent());
    talk.allow(1);
    for _ in 0..3 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert_eq!(seen[0].body(), b"aa", "{:#?}", seen[0].text());
    assert_eq!(seen[1].body(), b"bb", "{:#?}", seen[1].text());
    // The rest, and then the close, come; the first's timer runs it.
    talk.allow(2);
    clock.advance(std::time::Duration::from_millis(1000));
    let running = m
        .socket_action(SocketEvent::Timeout, &mut NoEvents)
        .unwrap();
    assert_eq!(running, 0, "{:#?}\n{:#?}", seen[0].text(), seen[1].text());
    for id in ids {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// The multi's lines of a request over clear text asking to upgrade to
/// HTTP/2, or to a WebSocket with `scheme` ws, answered with `reply`,
/// driven `performs` times.
fn refused_upgrade_states(scheme: &str, reply: &[u8], performs: usize) -> Vec<String> {
    let talk = Conversation::new(reply, false);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let c = crate::components::Components::new().unwrap();
    c.configure(b"multi");
    e.set_components(Some(c));
    let s = Seen::default();
    let o = e.options_mut();
    let url = format!("{scheme}://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.output.verbose = true;
    o.http.version = HttpVersion::Http2;
    o.callbacks
        .rare
        .set(|r| &mut r.debug, Some(Handler::debug(s.clone()).unwrap()))
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..performs {
        m.perform(&mut NoEvents).unwrap();
    }
    m.remove(id, &mut NoEvents).unwrap();
    multi_states(&s)
}

/// An upgrade refused is news to the multi (`http_on_response`'s
/// `conn_changed`), heard as the transfer's next step starts: in DONE
/// for a response read whole, as the C build says against an HTTP/1.1
/// server (`--http2`).
#[test]
fn a_refused_upgrade_is_said_as_the_next_step_starts() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let states = refused_upgrade_states("http", reply, 4);
    let done = states
        .iter()
        .position(|l| l == "[MULTI] [PERFORMING] -> [FINISH], err=0")
        .unwrap_or_else(|| panic!("{states:#?}"));
    assert_eq!(
        states[done..done + 3],
        [
            "[MULTI] [PERFORMING] -> [FINISH], err=0",
            "[MULTI] [FINISH] multi changed, check CONNECT_PEND queue",
            "[MULTI] [FINISH] -> [DONE], err=0",
        ],
        "{states:#?}"
    );
}

/// An upgrade refused is news to the multi though the refusal fails the
/// transfer, as a WebSocket's does: said in FAILED, as the C build says
/// in test 2303.
#[test]
fn a_refused_upgrade_that_fails_is_said_in_failed() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let states = refused_upgrade_states("ws", reply, 4);
    let failed = states
        .iter()
        .position(|l| l.starts_with("[MULTI] [PERFORMING] -> [FAILED], err=22"))
        .unwrap_or_else(|| panic!("{states:#?}"));
    assert_eq!(
        states[failed + 1],
        "[MULTI] [FAILED] multi changed, check CONNECT_PEND queue",
        "{states:#?}"
    );
}

/// The note is heard in the same call that made it, the transfer's loop
/// going on while it is set (`multi_runsingle`): a response whose body
/// is still to come says it in PERFORMING, before the call returns.
#[test]
fn a_change_is_heard_in_the_call_that_made_it() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
    let states = refused_upgrade_states("http", reply, 4);
    let changed: Vec<&String> = states.iter().filter(|l| l.contains("changed")).collect();
    assert_eq!(
        changed,
        ["[MULTI] [PERFORMING] multi changed, check CONNECT_PEND queue"],
        "{states:#?}"
    );
    assert_eq!(
        states[states.len() - 2..],
        [
            "[MULTI] [DID] -> [PERFORMING], err=0",
            "[MULTI] [PERFORMING] multi changed, check CONNECT_PEND queue",
        ],
        "{states:#?}"
    );
}

/// A promise heard by an internal transfer, a DoH probe's, is refused
/// unasked, though the application takes pushes: C denies any push on an
/// internal handle (`push_promise`), whose response would reach no one.
#[test]
fn a_push_to_a_doh_probe_is_refused_unasked() {
    use crate::libraries::Library;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    static FAKE: FakeH2 = FakeH2;
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::agreeing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        h2: Some(&FAKE as &dyn crate::http2::Http2),
        ..Libraries::NONE
    })
    .unwrap();
    // The answer naming 127.0.0.1 for a question of A.
    let mut answer = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    answer.extend_from_slice(b"\x03foo\x04test\x00\x00\x01\x00\x01");
    answer.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x37\x00\x04\x7f\x00\x00\x01");
    let n = answer.len();
    let mut said = format!(
        "S\nH 1 0\n:status: 200\ncontent-type: application/dns-message\n\
         content-length: {n}\n\nPP 1 2\n:method: GET\n:scheme: https\n\
         :authority: 127.0.0.1:{PORT}\n:path: /pushed\n\nD 1 {n} 1\n"
    )
    .into_bytes();
    said.extend_from_slice(&answer);
    let response = fake::records(&said).unwrap();
    let doh = Conversation::replies(&[WELCOME, &response], false).per_send();
    let target = Conversation::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false);
    let mut m = serving(Peer::Accepts, &[&doh, &target]);
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let o = e.options_mut();
    let url = format!("http://foo.test:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.ip_version = crate::options::IpVersion::V4;
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    let doh_url = format!("https://127.0.0.1:{PORT}/dns");
    o.doh.make_mut().unwrap().url = Some(doh_url.into_bytes());
    let mut ev = Pushes::answering(Answer::Take);
    let id = m.add(Box::new(e), (), &mut ev).unwrap();
    let mut done = Vec::new();
    for _ in 0..40 {
        m.perform(&mut ev).unwrap();
        while let Some(msg) = m.info_read() {
            done.push((msg.id, msg.result));
        }
    }
    let sent = String::from_utf8_lossy(&fake::read_client(&doh.received()).unwrap()).into_owned();
    assert_eq!(done, [(id, Ok(()))], "{sent}");
    assert!(ev.offers.is_empty(), "the application was asked");
    assert!(sent.contains("R 2 8\n"), "{sent}");
    m.remove(id, &mut ev).unwrap();
}

/// A pushed transfer's first origin is the request's it was promised on
/// (C links the pushed handle's `initial_origin` to its parent's): the
/// login its application gave it does not follow a redirect to another
/// host, as if the push were the first request, its own origin taken.
#[test]
fn a_pushed_transfer_s_login_does_not_follow_it_elsewhere() {
    let mut ev = Pushes::answering(Answer::TakeFollowingWithLogin);
    let reply = format!(
        "S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: http\n\
         :authority: 127.0.0.1:{PORT}\n:path: /pushed\n\nH 2 0\n:status: 302\n\
         location: http://localhost:{PORT}/elsewhere\ncontent-length: 0\n\nD 2 0 1\n\
         D 1 2 1\nok"
    );
    let talk = Conversation::replies(&[reply.as_bytes(), WINDOW_SENT], false).per_send();
    let elsewhere = Conversation::new(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", false);
    let mut m = serving(Peer::Accepts, &[&talk, &elsewhere]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.http.version = HttpVersion::Http2Prior;
    o.callbacks.write = Some(Handler::write(Seen::default()).unwrap());
    let id = m.add(Box::new(e), (), &mut ev).unwrap();
    let mut done = Vec::new();
    for _ in 0..30 {
        m.perform(&mut ev).unwrap();
        while let Some(msg) = m.info_read() {
            done.push((msg.id, msg.result));
        }
    }
    let followed = String::from_utf8_lossy(&elsewhere.received()).into_owned();
    assert!(
        followed.starts_with("GET /elsewhere HTTP/1.1\r\n"),
        "{followed}\n{done:?}"
    );
    assert!(!followed.contains("Authorization:"), "{followed}");
    let ids: Vec<TransferId> =
        std::iter::successors(m.next_transfer(None), |&t| m.next_transfer(Some(t))).collect();
    for t in ids {
        m.remove(t, &mut ev).unwrap();
    }
    let _ = id;
}

/// A pushed stream the server resets saying HTTP/1.1 is required, or
/// refusing it, fails its transfer: it is never made again, in HTTP/1.1 or
/// on a fresh connection, as nothing the application did asked for it
/// (`set.never_retry`).
#[test]
fn a_pushed_transfer_is_never_made_again() {
    for (code, failed) in [(13, ErrorKind::Http2Stream), (7, ErrorKind::RecvError)] {
        never_made_again(code, failed);
    }
}

fn never_made_again(code: u32, failed: ErrorKind) {
    let mut ev = Pushes::answering(Answer::Take);
    let reply = format!(
        "S\nH 1 0\n:status: 200\n\nPP 1 2\n:method: GET\n:scheme: http\n\
         :authority: 127.0.0.1:{PORT}\n:path: /pushed\n\nR 2 {code}\nD 1 2 1\nok"
    );
    let again = Conversation::new(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", false);
    let talk = Conversation::replies(&[reply.as_bytes(), WINDOW_SENT], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk, &again]);
    let mut e = Easy::new();
    e.set_libraries(with_h2());
    let o = e.options_mut();
    let url = format!("http://127.0.0.1:{PORT}/");
    o.set_url(Some(url.as_bytes())).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.http.version = HttpVersion::Http2Prior;
    o.callbacks.write = Some(Handler::write(Seen::default()).unwrap());
    let id = m.add(Box::new(e), (), &mut ev).unwrap();
    let mut done = Vec::new();
    for _ in 0..30 {
        m.perform(&mut ev).unwrap();
        while let Some(msg) = m.info_read() {
            done.push((msg.id, msg.result));
        }
    }
    done.sort_by_key(|&(t, _)| t != id);
    assert_eq!(done.len(), 2, "{done:?}");
    assert_eq!(done[0].1, Ok(()));
    assert_eq!(done[1].1, Err(failed), "{code}: {done:?}");
    assert_eq!(again.received(), b"", "{code}: made again");
    let ids: Vec<TransferId> =
        std::iter::successors(m.next_transfer(None), |&t| m.next_transfer(Some(t))).collect();
    for t in ids {
        m.remove(t, &mut ev).unwrap();
    }
}
