//! The scenarios: each a function of the fuzzer's bytes.

use std::num::{NonZeroU16, NonZeroUsize};

use curl_core::easy::Easy;
use curl_core::http2::{Http2, fake::FakeH2};
use curl_core::libraries::{Libraries, SharedLibraries};
use curl_core::options::{
    AuthMethods, Follow, ForOrigin, HttpAuth, HttpVersion, MaxRedirects, ProxyType, UploadSource,
    UserHeaders,
};
use curl_nghttp2::NGHTTP2;

use crate::input::{Choices, Input, MOST};
use crate::run::OneReadMay::{Fail, FailOrGiveMore, Nothing};
use crate::run::{Manner, Secrets, Server, split_or_not, transfer};

/// A scenario, by the name of its fuzz target and its seeds' directory.
pub type Scenario = (&'static str, fn(&[u8]));

pub const SCENARIOS: &[Scenario] = &[
    ("http1", http1),
    ("http2", http2),
    ("websocket", websocket),
    ("proxy", proxy),
    ("lines", lines),
];

const FIRST: [u8; 4] = [10, 0, 0, 1];
const OTHER: [u8; 4] = [10, 0, 0, 2];
const PROXY: [u8; 4] = [10, 0, 0, 9];

const FIRST_HOST: &str = "first.example";

const fn server(names: &'static [&'static str], ip: [u8; 4], port: u16) -> Server {
    Server {
        names,
        at: (ip, port),
    }
}

/// The first origin, another host, and another port of the first: three
/// origins.
const ORIGINS: [Server; 3] = [
    server(&[FIRST_HOST], FIRST, 80),
    server(&["other.example", "sub.first.example"], OTHER, 80),
    server(&[], FIRST, 8080),
];

const USER: &str = "alice-Qz7Wk";
const PASSWORD: &str = "pw-9XwZk4Rt";
/// `USER:PASSWORD` in base64, as Basic sends it.
const BASIC: &str = "YWxpY2UtUXo3V2s6cHctOVh3Wms0UnQ=";
const BEARER: &str = "bearer-Lm3Vb8Ty";
const HEADER: &str = "header-Jd5Ns2Hc";
const COOKIE: &str = "cookie-Fp6Gx1Me";
/// A cookie of the jar's, which belongs to the first host, whatever the
/// port.
const JAR: &str = "jar-Rc8Uy4Bn";

/// What only the first origin may be sent.
const FIRST_ONLY: Secrets = Secrets(&[USER, PASSWORD, BASIC, BEARER, HEADER, COOKIE]);
/// What only the first host may be sent.
const HOST_ONLY: Secrets = Secrets(&[JAR]);

const PROXY_USER: &str = "carol-Ty2Pn";
const PROXY_PASSWORD: &str = "pp-5KdRm8Vs";
const PROXY_BASIC: &str = "Y2Fyb2wtVHkyUG46cHAtNUtkUm04VnM=";
/// What only the proxy may be sent.
const PROXY_ONLY: Secrets = Secrets(&[PROXY_USER, PROXY_PASSWORD, PROXY_BASIC]);

const BODY: &str = "body-Wq9Ze3Lk";

fn text(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn told_a_secret(data: &[u8]) -> bool {
    [FIRST_ONLY, HOST_ONLY, PROXY_ONLY]
        .iter()
        .any(|s| s.told_by(data))
}

/// A transfer that gives the first origin everything there is to keep
/// from another, and follows wherever it is sent.
fn with_secrets(easy: &mut Easy, how: Choices, more: Choices) {
    easy.add_cookie(
        format!("Set-Cookie: jar={JAR}; domain={FIRST_HOST}; path=/").as_bytes(),
        |_| {},
    )
    .expect("memory");
    let o = easy.options_mut();
    o.set_url(Some(format!("http://{FIRST_HOST}/a/b?q").as_bytes()))
        .expect("memory");
    let login = o.login.make_mut().expect("memory");
    login.user = Some(ForOrigin::new(text(USER)));
    login.password = Some(ForOrigin::secret(PASSWORD.as_bytes()).expect("memory"));
    login.bearer = Some(ForOrigin::secret(BEARER.as_bytes()).expect("memory"));
    let http = &mut o.http;
    http.auth = HttpAuth(match how.number() & 3 {
        0 => AuthMethods::BASIC,
        1 => AuthMethods::DIGEST,
        2 => AuthMethods::BEARER,
        _ => AuthMethods::BASIC | AuthMethods::DIGEST | AuthMethods::BEARER,
    });
    http.follow = match (how.has(2), how.has(3)) {
        (false, false) => Follow::All,
        (true, false) => Follow::ObeyCode,
        (_, true) => Follow::FirstOnly,
    };
    http.max_redirects = MaxRedirects::clamped(5);
    http.auto_referer = how.has(4);
    http.cookies.make_mut().expect("memory").send = Some(text(&format!("c={COOKIE}")));
    if how.has(5) {
        let lines = [
            format!("Authorization: {HEADER}"),
            format!("Cookie: h={HEADER}"),
        ];
        http.headers = UserHeaders::new(lines.iter().map(|l| l.as_bytes())).expect("memory");
    }
    http.allow_09 = more.has(0);
    http.raw = more.has(1);
    http.transfer_encoding = more.has(2);
    http.ignore_content_length = more.has(3);
    if more.has(4) {
        let body = curl_alloc::TryArc::try_new(text(BODY)).expect("memory");
        o.upload = UploadSource::Bytes(body);
        o.method = curl_core::options::Method::Post;
    }
}

/// None but the first origin heard what is its own.
fn kept_apart(heard: &[Vec<u8>]) {
    let [_, other, port] = heard else {
        panic!("three origins");
    };
    FIRST_ONLY.not_in("another host", other);
    HOST_ONLY.not_in("another host", other);
    FIRST_ONLY.not_in("another port", port);
}

/// HTTP/1 responses, and the redirects, cookies and challenges in them.
pub fn http1(data: &[u8]) {
    if data.len() > MOST || told_a_secret(data) {
        return;
    }
    let mut input = Input::new(data);
    let (how, more, wire) = (input.choice(), input.choice(), input.choice());
    let manner = Manner {
        close: wire.has(0),
        ..Manner::default()
    };
    let n = usize::from(wire.number() >> 1) + 1;
    let raw = more.has(1);
    let one_read_may = if raw { FailOrGiveMore } else { Nothing };
    let heard = split_or_not(
        &ORIGINS,
        &input.replies(),
        manner,
        n,
        1,
        one_read_may,
        &|easy| {
            with_secrets(easy, how, more);
        },
    );
    kept_apart(&heard.0);
}

/// HTTP/2 from the first byte: frames for nghttp2, or, to read what each
/// server was sent, the lines of the tests' own library.
pub fn http2(data: &[u8]) {
    static NGHTTP2_LIBRARY: &dyn Http2 = &NGHTTP2;
    static LINES: &dyn Http2 = &FakeH2;
    if data.len() > MOST || told_a_secret(data) {
        return;
    }
    let mut input = Input::new(data);
    let (how, more, wire) = (input.choice(), input.choice(), input.choice());
    let as_lines = wire.has(1);
    let manner = Manner {
        close: wire.has(0),
        per_send: true,
        ..Manner::default()
    };
    let n = usize::from(wire.number() >> 3) + 1;
    let framed;
    let replies = if as_lines {
        input.replies()
    } else {
        framed = frames(input.rest());
        vec![&framed[..]]
    };
    let set = |easy: &mut Easy| {
        let libraries = Libraries {
            h2: Some(if as_lines { LINES } else { NGHTTP2_LIBRARY }),
            ..Libraries::NONE
        };
        easy.set_libraries(SharedLibraries::new(libraries).expect("memory"));
        with_secrets(easy, how, more);
        easy.options_mut().http.version = HttpVersion::Http2Prior;
    };
    // Framed, it holds no blank line to count: nghttp2's connection
    // makes one request, or a redirect's too.
    let exchanges = if as_lines { 0 } else { 1 };
    let heard = split_or_not(&ORIGINS, &replies, manner, n, exchanges, Fail, &set);
    if as_lines {
        kept_apart(&heard.0);
    }
}

/// The server's SETTINGS, then a frame for each type, flags, stream and
/// length read from `rest`, the length kept to what there is.
fn frames(mut rest: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 4, 0, 0, 0, 0, 0];
    while let [kind, flags, stream, len, after @ ..] = rest {
        let payload = &after[..usize::from(*len).min(after.len())];
        let len = u8::try_from(payload.len()).expect("no longer than a byte says");
        out.extend_from_slice(&[0, 0, len, *kind, *flags, 0, 0, 0, *stream]);
        out.extend_from_slice(payload);
        rest = &after[payload.len()..];
    }
    out
}

/// A WebSocket's upgrade and its frames.
pub fn websocket(data: &[u8]) {
    if data.len() > MOST || told_a_secret(data) {
        return;
    }
    let mut input = Input::new(data);
    let (how, more, wire) = (input.choice(), input.choice(), input.choice());
    let manner = Manner {
        close: wire.has(0),
        ..Manner::default()
    };
    let n = usize::from(wire.number() >> 1) + 1;
    let heard = split_or_not(
        &ORIGINS,
        &input.replies(),
        manner,
        n,
        1,
        FailOrGiveMore,
        &|easy| {
            with_secrets(easy, how, Choices::NONE);
            let o = easy.options_mut();
            o.set_url(Some(format!("ws://{FIRST_HOST}/a/b?q").as_bytes()))
                .expect("memory");
            o.ws.raw = more.has(0);
            o.ws.no_auto_pong = more.has(1);
        },
    );
    kept_apart(&heard.0);
}

/// A proxy: HTTP's `CONNECT` and SOCKS, and what is said through it.
pub fn proxy(data: &[u8]) {
    if data.len() > MOST || told_a_secret(data) {
        return;
    }
    let mut input = Input::new(data);
    let (how, more, wire) = (input.choice(), input.choice(), input.choice());
    let kind = match more.number() % 6 {
        0 => ProxyType::Http,
        1 => ProxyType::Http10,
        2 => ProxyType::Socks4,
        3 => ProxyType::Socks4a,
        4 => ProxyType::Socks5,
        _ => ProxyType::Socks5Hostname,
    };
    let http = matches!(kind, ProxyType::Http | ProxyType::Http10);
    let manner = Manner {
        close: wire.has(0),
        per_send: !http,
        ..Manner::default()
    };
    let n = usize::from(wire.number() >> 1) + 1;
    let exchanges = if http { 2 } else { 1 };
    let mut servers = ORIGINS.to_vec();
    servers.insert(0, server(&["proxy.example"], PROXY, 3128));
    let heard = split_or_not(
        &servers,
        &input.replies(),
        manner,
        n,
        exchanges,
        Nothing,
        &|easy| {
            with_secrets(easy, how, Choices::NONE);
            let o = easy.options_mut();
            o.set_proxy_url(Some(text("proxy.example")))
                .expect("memory");
            o.set_proxy_port(NonZeroU16::new(3128)).expect("memory");
            let p = o.proxy.make_mut().expect("memory");
            p.kind = kind;
            p.tunnel = true;
            p.set_user_password(Some(format!("{PROXY_USER}:{PROXY_PASSWORD}").as_bytes()))
                .expect("a pair");
            p.auth = HttpAuth(match how.number() & 3 {
                0 => AuthMethods::BASIC,
                1 => AuthMethods::DIGEST,
                _ => AuthMethods::BASIC | AuthMethods::DIGEST,
            });
        },
    );
    let [proxy, direct @ ..] = &heard.0[..] else {
        panic!("a proxy");
    };
    for origin in direct {
        assert!(origin.is_empty(), "an origin was reached without the proxy");
    }
    if http {
        each_its_own(proxy);
    }
}

/// Of the requests a proxy was sent, `CONNECT` has nothing of an
/// origin's, and those through the tunnel nothing of the proxy's, nor of
/// the first origin's if they are for another.
fn each_its_own(sent: &[u8]) {
    let sent = String::from_utf8_lossy(sent);
    for request in sent.split("\r\n\r\n") {
        if request.contains("CONNECT ") {
            FIRST_ONLY.not_in("the proxy", request.as_bytes());
            HOST_ONLY.not_in("the proxy", request.as_bytes());
            continue;
        }
        PROXY_ONLY.not_in("an origin", request.as_bytes());
        let host = request
            .lines()
            .find_map(|l| l.strip_prefix("Host: "))
            .unwrap_or(FIRST_HOST);
        if !host.eq_ignore_ascii_case(FIRST_HOST) {
            FIRST_ONLY.not_in("another origin", request.as_bytes());
        }
        let name = host.split(':').next().unwrap_or(host);
        if !name.eq_ignore_ascii_case(FIRST_HOST) {
            HOST_ONLY.not_in("another host", request.as_bytes());
        }
    }
}

/// The protocols of command lines, and those that send one request and
/// read what comes.
pub fn lines(data: &[u8]) {
    const PROTOCOLS: [(&str, u16, &str, bool); 9] = [
        ("ftp", 21, "/dir/file", true),
        ("ftp", 21, "/dir/", true),
        ("imap", 143, "/INBOX;MAILINDEX=1", true),
        ("pop3", 110, "/1", true),
        ("smtp", 25, "/client.example", true),
        ("gopher", 70, "/1/selector", false),
        ("dict", 2628, "/d:word", false),
        ("rtsp", 554, "/media", false),
        ("mqtt", 1883, "/topic", false),
    ];
    if data.len() > MOST || told_a_secret(data) || Secrets(&[BODY]).told_by(data) {
        return;
    }
    let mut input = Input::new(data);
    let (which, more, wire) = (input.choice(), input.choice(), input.choice());
    let (scheme, port, path, greet) = PROTOCOLS[usize::from(which.number()) % PROTOCOLS.len()];
    let manner = Manner {
        close: wire.has(0),
        greet,
        per_send: scheme == "mqtt",
    };
    let n = usize::from(wire.number() >> 1) + 1;
    // The server; where a passive data connection may be told to go: to
    // it, or to another host, as a server may not have it.
    let servers = [
        server(&[FIRST_HOST], FIRST, port),
        server(&[], FIRST, 2000),
        server(&["other.example"], OTHER, 2000),
    ];
    let replies = input.replies();
    let set = |easy: &mut Easy| {
        let o = easy.options_mut();
        o.set_url(Some(format!("{scheme}://{FIRST_HOST}{path}").as_bytes()))
            .expect("memory");
        let login = o.login.make_mut().expect("memory");
        login.user = Some(ForOrigin::new(text(USER)));
        login.password = Some(ForOrigin::secret(PASSWORD.as_bytes()).expect("memory"));
        if more.has(0) && matches!(scheme, "ftp" | "imap" | "smtp") {
            let body = curl_alloc::TryArc::try_new(text(BODY)).expect("memory");
            o.upload = UploadSource::Bytes(body);
            o.method = curl_core::options::Method::Upload;
        }
    };
    // RTSP looks for its response's start in what one read brought, so
    // that `R` alone is one and `R#` is not, in C as here.
    let one_read_may = if scheme == "rtsp" { Fail } else { Nothing };
    let heard = if greet {
        // What a greeting peer answers depends on the sends it counts.
        let split = more.has(1).then(|| NonZeroUsize::new(n));
        transfer(&servers, &replies, manner, split.flatten(), &set).1
    } else {
        split_or_not(&servers, &replies, manner, n, 1, one_read_may, &set)
    };
    FIRST_ONLY.not_in("another host", &heard.0[2]);
    Secrets(&[BODY]).not_in("another host", &heard.0[2]);
}
