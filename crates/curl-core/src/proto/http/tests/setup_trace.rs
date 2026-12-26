//! The connection setup filter's trace and the chain C's multi traces
//! from a connect (`cf_setup_connect`, `connected`, `reduced to`, `failed
//! to connect`), with the lines of the setup filters going. Each expected
//! sequence is the C build's for the same setup, its ports the test's.

use super::*;
use crate::components::Components;

/// A handle tracing the chain and the setup filters.
fn tracing_setup() -> Easy {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"multi,setup,http-proxy,haproxy,happy-eyeballs,socks,h1-proxy,tcp,ssl");
    e.set_components(Some(components));
    e
}

/// The lines of a run about the chain: SETUP's, the chain's, the setup
/// filters' going, and its filters asked what ALPN agreed.
fn setup_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| {
            let chain = ["connected [", "reduced to ", "failed to connect "];
            l.starts_with("[SETUP] ")
                || l.ends_with("] query ALPN")
                || l.contains("] query ALPN: returning ")
                || l.starts_with("CONNECT: ")
                || l.starts_with("[HTTP-PROXY] ")
                || l.starts_with("[HAPROXY] ")
                || (l.starts_with("[MULTI] [CONNECTING] ")
                    && chain.iter().any(|c| l[21..].starts_with(c)))
        })
        .collect()
}

fn expect(lines: &str) -> Vec<String> {
    lines
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The setup until its attempt to `first` is under way, then its next
/// call, which finds it connected.
fn raced(to: &str, first: &str) -> String {
    format!(
        "[SETUP] connect [CHAIN][!DNS][!SETUP]
        [SETUP] happy eyeballing to {to} {first}
        [SETUP] connect [CHAIN][!DNS][!SETUP][!HAPPY-EYEBALLS]
        [SETUP] connect [CHAIN][!DNS][!SETUP][!HAPPY-EYEBALLS]"
    )
}

/// A direct connection: the chain over the race, then reduced to the
/// socket's filter.
#[test]
fn a_direct_setup_is_traced_as_c() {
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let mut want = expect(&raced("origin", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(
        "[SETUP] query ALPN
        [SETUP] using HTTP/1.x
        [MULTI] [CONNECTING] connected [CHAIN][DNS][SETUP][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] removing connected setup filter
        [SETUP] destroy
        [MULTI] [CONNECTING] reduced to [CHAIN][TCP]<fd=1000>",
    ));
    assert_eq!(setup_lines(&ran), want);
}

/// A refused connect names the chain it failed with.
#[test]
fn a_refused_setup_names_the_chain_that_failed() {
    let mut m = serving(Peer::Refuses, &[]);
    let talk = Conversation::replies(&[], false);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
    let mut want = expect(&raced("origin", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(
        "[MULTI] [CONNECTING] failed to connect [CHAIN][!DNS][!SETUP][!HAPPY-EYEBALLS]",
    ));
    assert_eq!(setup_lines(&ran), want);
}

/// The PROXY protocol's filter is added once the socket is connected,
/// and goes with the setup filter.
#[test]
fn the_proxy_protocol_s_filter_is_added_and_goes() {
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        o.proxy.make_mut().unwrap().haproxy = true;
    });
    assert_eq!(ran.result, Ok(()));
    let mut want = expect(&raced("origin", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(
        "[SETUP] added HAPROXY filter
        [SETUP] connect [CHAIN][!DNS][!SETUP][!HAPROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] query ALPN
        [SETUP] using HTTP/1.x
        [MULTI] [CONNECTING] connected [CHAIN][DNS][SETUP][HAPROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] removing connected setup filter
        [SETUP] destroy
        [HAPROXY] removing connected setup filter
        [HAPROXY] destroy
        [MULTI] [CONNECTING] reduced to [CHAIN][TCP]<fd=1000>",
    ));
    assert_eq!(setup_lines(&ran), want);
}

/// The tunnel's filters: the HTTP proxy's, its HTTP/1.1 one installed as
/// it first connects; the first goes with the setup, the second stays.
const TUNNEL: &str = "[SETUP] added HTTP proxy tunnel filter
    [SETUP] connect [CHAIN][!DNS][!SETUP][!HTTP-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
    [HTTP-PROXY] CONNECT
    [HAPPY-EYEBALLS] query ALPN
    CONNECT: no ALPN negotiated
    [HTTP-PROXY] installing subfilter for HTTP/1.1
    [SETUP] connect [CHAIN][!DNS][!SETUP][!HTTP-PROXY][!H1-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
    [HTTP-PROXY] CONNECT";

const TUNNEL_UP_TRACE: &str =
    "[SETUP] query ALPN
    [SETUP] using HTTP/1.x
    [MULTI] [CONNECTING] connected [CHAIN][DNS][SETUP][HTTP-PROXY][H1-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
    [SETUP] removing connected setup filter
    [SETUP] destroy
    [HTTP-PROXY] removing connected setup filter
    [HTTP-PROXY] destroy
    [MULTI] [CONNECTING] reduced to [CHAIN][H1-PROXY][TCP]<fd=1000>";

/// Through an HTTP proxy's tunnel, its answer read in the call after the
/// one that sent the `CONNECT`.
#[test]
fn a_tunnel_s_setup_is_traced_as_c() {
    let talk = Conversation::replies(&[TUNNEL_UP, OK], false).late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, tunneled);
    assert_eq!(ran.result, Ok(()));
    let mut want = expect(&raced("proxy", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(TUNNEL));
    want.extend(expect(TUNNEL_UP_TRACE));
    assert_eq!(setup_lines(&ran), want);
}

/// The HTTP/1 tunnel's filter's lines, with the request's and the
/// socket's sends and reads under it and what the tunnel says, up to the
/// connection reduced to its chain.
fn h1_proxy_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .take_while(|l| !l.contains("reduced to "))
        .filter(|l| {
            l.starts_with("[H1-PROXY] ")
                || l.starts_with("[TCP] send(")
                || l.starts_with("[TCP] recv(")
                || l.starts_with("Establishing HTTP proxy tunnel")
                || l.starts_with("CONNECT phase")
                || l.starts_with("CONNECT tunnel")
                || l.starts_with("Proxy auth using")
        })
        .collect()
}

/// The HTTP/1 tunnel's filter traces each call, each state it moves to,
/// and what of the proxy's answer it heeds, as C's does
/// (`cf_h1_proxy_connect`, `h1_tunnel_go_state`, `on_resp_header`): a
/// 407 answered over the same connection, then the tunnel up, its state
/// let go as it is (runtests 1060's sequence, its 407's lines).
#[test]
fn a_tunnel_s_filter_traces_its_states_as_c() {
    let talk = Conversation::replies(&[PROXY_CHALLENGE, TUNNEL_UP, OK], false).late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        tunneled(o);
        let p = o.proxy.make_mut().unwrap();
        p.user = Some(b"u".to_vec());
        p.password = Some(crate::hash::Secret::joined(&[b"p"]).unwrap());
        p.auth = crate::options::HttpAuth(AuthMethods::ANY);
    });
    assert_eq!(ran.result, Ok(()));
    // C reads the answer a byte at a time; the reads are the build's own.
    let mut want = expect(
        "[H1-PROXY] connect
        [H1-PROXY] CONNECT start
        Establishing HTTP proxy tunnel to origin.example:80
        [H1-PROXY] new tunnel state 'connect'
        [H1-PROXY] CONNECT send
        [TCP] send(len=116) -> 0, 116
        [H1-PROXY] new tunnel state 'receive'
        [H1-PROXY] CONNECT receive
        [TCP] recv(len=16384) -> 81, 0
        [H1-PROXY] connect
        [H1-PROXY] CONNECT receive
        [TCP] recv(len=16384) -> 0, 76
        [H1-PROXY] CONNECT HTTP status 407",
    );
    // The header is quoted with its line's end, as C's trace has it.
    want.push(
        "[H1-PROXY] CONNECT: fwd auth header 'Proxy-Authenticate: Basic realm=\"p\"\r\n'".into(),
    );
    want.extend(expect(
        "[H1-PROXY] CONNECT: no content-length or chunked
        [H1-PROXY] new tunnel state 'response'
        [H1-PROXY] CONNECT response
        [H1-PROXY] new tunnel state 'init'
        [H1-PROXY] CONNECT start
        Proxy auth using Basic with user 'u'
        Establishing HTTP proxy tunnel to origin.example:80
        [H1-PROXY] new tunnel state 'connect'
        [H1-PROXY] CONNECT send
        [TCP] send(len=149) -> 0, 149
        [H1-PROXY] new tunnel state 'receive'
        [H1-PROXY] CONNECT receive
        [TCP] recv(len=16384) -> 81, 0
        [H1-PROXY] connect
        [H1-PROXY] CONNECT receive
        [TCP] recv(len=16384) -> 0, 21
        [H1-PROXY] CONNECT HTTP status 200
        [H1-PROXY] new tunnel state 'response'
        [H1-PROXY] CONNECT response
        [H1-PROXY] new tunnel state 'established'
        CONNECT phase completed for HTTP proxy
        CONNECT tunnel established, response 200
        [H1-PROXY] new tunnel state 'failed'",
    ));
    assert_eq!(h1_proxy_lines(&ran), want);
}

/// A tunnel the proxy refuses fails after its answer, and one whose proxy
/// closes mid-answer as the answer is read, each saying so before why
/// (runtests 1059; `H1_CONNECT`'s `out`).
#[test]
fn a_tunnel_s_filter_traces_its_failures_as_c() {
    let refused: &[u8] = b"HTTP/1.1 501 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let cut: &[u8] = b"HTTP/1.1 200 Fi";
    for (reply, tail) in [
        (
            refused,
            "[H1-PROXY] CONNECT HTTP status 501
            [H1-PROXY] CONNECT Connection: close
            [H1-PROXY] new tunnel state 'response'
            [H1-PROXY] CONNECT response
            [H1-PROXY] new tunnel state 'failed'
            CONNECT tunnel failed, response 501",
        ),
        (
            cut,
            "Proxy CONNECT aborted
            [H1-PROXY] error receiving CONNECT response: 56
            [H1-PROXY] new tunnel state 'failed'",
        ),
    ] {
        let talk = Conversation::replies(&[reply], true);
        let mut m = serving(Peer::Accepts, &[&talk]);
        let ran = get_with(&mut m, tracing_setup(), "/", talk, tunneled);
        assert!(ran.result.is_err());
        let lines: Vec<String> = ran
            .seen
            .text()
            .into_iter()
            .map(|l| l.trim_end().to_owned())
            .filter(|l| {
                (l.starts_with("[H1-PROXY] ") && !l.ends_with("connect") && !l.ends_with("receive"))
                    || l.starts_with("CONNECT tunnel")
                    || l.starts_with("Proxy CONNECT")
            })
            .skip_while(|l| !l.starts_with("[H1-PROXY] new tunnel state 'receive'"))
            .skip(1)
            .collect();
        assert_eq!(lines, expect(tail));
    }
}

/// The PROXY line after a tunnel: the tunnel's filters connected while the
/// PROXY protocol's is added (`-p -x … --haproxy-protocol`).
#[test]
fn the_proxy_line_after_a_tunnel_is_traced_as_c() {
    let talk = Conversation::replies(&[TUNNEL_UP, OK], false).late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        tunneled(o);
        o.proxy.make_mut().unwrap().haproxy = true;
    });
    assert_eq!(ran.result, Ok(()));
    let mut want = expect(&raced("proxy", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(TUNNEL));
    want.extend(expect(
        "[SETUP] added HAPROXY filter
        [SETUP] connect [CHAIN][!DNS][!SETUP][!HAPROXY][HTTP-PROXY][H1-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] query ALPN
        [SETUP] using HTTP/1.x
        [MULTI] [CONNECTING] connected [CHAIN][DNS][SETUP][HAPROXY][HTTP-PROXY][H1-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] removing connected setup filter
        [SETUP] destroy
        [HAPROXY] removing connected setup filter
        [HAPROXY] destroy
        [HTTP-PROXY] removing connected setup filter
        [HTTP-PROXY] destroy
        [MULTI] [CONNECTING] reduced to [CHAIN][H1-PROXY][TCP]<fd=1000>",
    ));
    assert_eq!(setup_lines(&ran), want);
}

/// A proxy that closes on its 407 has the setup start over: said, and the
/// chain traced from the setup filter again.
#[test]
fn a_redial_starts_the_chain_over() {
    let challenge: &[u8] = b"HTTP/1.1 407 Who\r\n\
        Proxy-Authenticate: Basic realm=\"p\"\r\nConnection: close\r\n\
        Content-Length: 0\r\n\r\n";
    let first = Conversation::replies(&[challenge], true).late_replies();
    let second = Conversation::replies(&[TUNNEL_UP, OK], false).late_replies();
    let mut m = serving(Peer::Accepts, &[&first, &second]);
    let ran = get_with(&mut m, tracing_setup(), "/", second, |o| {
        tunneled(o);
        o.proxy.make_mut().unwrap().user = Some(b"u".to_vec());
        o.proxy.make_mut().unwrap().password = Some(crate::hash::Secret::joined(&[b"p"]).unwrap());
        o.proxy.make_mut().unwrap().auth = crate::options::HttpAuth(AuthMethods::ANY);
    });
    assert_eq!(ran.result, Ok(()));
    let proxy = format!("127.0.0.1:{PORT}");
    let mut want = expect(&raced("proxy", &proxy));
    want.extend(expect(TUNNEL));
    want.extend(expect(&format!(
        "[SETUP] retrying connect, 1. time
        [HTTP-PROXY] destroy
        [SETUP] connect [CHAIN][!DNS][!SETUP]
        [SETUP] happy eyeballing to proxy {proxy}
        [SETUP] connect [CHAIN][!DNS][!SETUP][!HAPPY-EYEBALLS]
        [SETUP] connect [CHAIN][!DNS][!SETUP][!HAPPY-EYEBALLS]"
    )));
    want.extend(expect(TUNNEL));
    want.extend(expect(TUNNEL_UP_TRACE));
    assert_eq!(setup_lines(&ran), want);
}

/// Through a SOCKS5 proxy that is given the name, each call of its
/// handshake traces the chain.
#[test]
fn a_socks_proxy_s_setup_is_traced_as_c() {
    let replies: [&[u8]; 3] = [b"\x05\x00", SOCKS5_GRANTED, OK];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        through_socks(o, "socks5h", b"http://origin.example/a");
    });
    assert_eq!(ran.result, Ok(()));
    let mut want = expect(&raced("origin", &format!("127.0.0.1:{PORT}")));
    let socks = "[SETUP] connect [CHAIN][!DNS][!SETUP][!SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>";
    want.extend(expect(&format!(
        "[SETUP] added SOCKS filter to origin.example:80
        {socks}
        {socks}
        {socks}
        [SETUP] query ALPN
        [SETUP] using HTTP/1.x
        [MULTI] [CONNECTING] connected [CHAIN][DNS][SETUP][SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] removing connected setup filter
        [SETUP] destroy
        [MULTI] [CONNECTING] reduced to [CHAIN][SOCKS][TCP]<fd=1000>"
    )));
    assert_eq!(setup_lines(&ran), want);
}

/// The SOCKS filter's lines while its handshake runs, and those of the
/// socket below it it sends and reads over, up to the connection opened
/// or failed. C's state lines are its debug build's alone.
fn socks_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .take_while(|l| {
            !l.starts_with("Opened SOCKS connection") && !l.contains("failed to connect")
        })
        .filter(|l| {
            l.starts_with("[SOCKS] ")
                || l.starts_with("[TCP] send(")
                || l.starts_with("[TCP] recv(")
        })
        .collect()
}

/// `lines`, without C's state lines in a build that is not its debug
/// build's.
fn socks_expected(lines: &str) -> Vec<String> {
    expect(lines)
        .into_iter()
        .filter(|l| cfg!(feature = "debug-hooks") || !l.contains("] -> ["))
        .collect()
}

/// A SOCKS5 proxy that logs the user in, given the name: each state the
/// handshake goes through and is entered at, its sends and reads of what
/// each reply still needs, and what it waits for while the proxy is late,
/// as the C build traces them against such a proxy (`socksstate`,
/// `socks_recv`, `socks_cf_adjust_pollset`); its entries to the
/// handshake as `socks5_connect` says them at each call and jump back.
#[test]
fn a_socks5_handshake_s_states_and_reads_are_traced_as_c() {
    let replies: [&[u8]; 4] = [b"\x05\x02", b"\x01\x00", SOCKS5_GRANTED, OK];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        through_socks(o, "socks5h", b"http://origin.example/a");
        o.proxy.make_mut().unwrap().user = Some(b"u".to_vec());
        o.proxy.make_mut().unwrap().password = Some(crate::hash::Secret::joined(&[b"p"]).unwrap());
    });
    assert_eq!(ran.result, Ok(()));
    let want = socks_expected(
        "[SOCKS] socks5_connect, state=0
        [SOCKS] [SOCKS_INIT] -> [SOCKS5_START]
        [SOCKS] SOCKS5: connecting to origin.example:80
        [SOCKS] [SOCKS5_START] -> [SOCKS5_REQ0_SEND]
        [TCP] send(len=4) -> 0, 4
        [SOCKS] [SOCKS5_REQ0_SEND] -> [SOCKS5_RESP0_RECV]
        [TCP] recv(len=2) -> 81, 0
        [SOCKS] adjust pollset in (7)
        [SOCKS] socks5_connect, state=7
        [TCP] recv(len=2) -> 0, 2
        [SOCKS] [SOCKS5_RESP0_RECV] -> [SOCKS5_AUTH_INIT]
        [SOCKS] socks5_connect, state=9
        [SOCKS] [SOCKS5_AUTH_INIT] -> [SOCKS5_AUTH_SEND]
        [TCP] send(len=5) -> 0, 5
        [SOCKS] [SOCKS5_AUTH_SEND] -> [SOCKS5_AUTH_RECV]
        [TCP] recv(len=2) -> 81, 0
        [SOCKS] adjust pollset in (11)
        [SOCKS] socks5_connect, state=11
        [TCP] recv(len=2) -> 0, 2
        [SOCKS] [SOCKS5_AUTH_RECV] -> [SOCKS5_REQ1_INIT]
        [SOCKS] SOCKS5 connect to origin.example:80 (remotely resolved)
        [SOCKS] [SOCKS5_REQ1_INIT] -> [SOCKS5_REQ1_SEND]
        [SOCKS] socks5_connect, state=14
        [TCP] send(len=21) -> 0, 21
        [SOCKS] [SOCKS5_REQ1_SEND] -> [SOCKS5_RESP1_RECV]
        [TCP] recv(len=8) -> 81, 0
        [SOCKS] adjust pollset in (15)
        [SOCKS] socks5_connect, state=15
        [TCP] recv(len=8) -> 0, 8
        [TCP] recv(len=2) -> 0, 2
        [SOCKS] SOCKS5 request granted.
        [SOCKS] [SOCKS5_RESP1_RECV] -> [SOCKS_SUCCESS]",
    );
    assert_eq!(socks_lines(&ran), want);
}

/// A SOCKS4 proxy that refuses: the address resolved here said, the
/// refusal, then the state failed, as the C build traces them
/// (`socks4_check_resp`, `socks_failed`).
#[test]
fn a_socks4_refusal_is_traced_as_c() {
    let refused: &[u8] = b"\x00\x5b\x00\x00\x00\x00\x00\x00";
    let talk = Conversation::replies(&[refused], false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        through_socks(o, "socks4", b"http://localhost:8990/a");
    });
    assert_eq!(ran.result, Err(ErrorKind::Proxy));
    let want = socks_expected(
        "[SOCKS] [SOCKS_INIT] -> [SOCKS4_START]
        [SOCKS] SOCKS4 connecting to localhost:8990
        [SOCKS] [SOCKS4_START] -> [SOCKS4_RESOLVING]
        [SOCKS] SOCKS4 connect to IPv4 127.0.0.1 (locally resolved)
        [SOCKS] [SOCKS4_RESOLVING] -> [SOCKS4_SEND]
        [TCP] send(len=9) -> 0, 9
        [SOCKS] [SOCKS4_SEND] -> [SOCKS4_RECV]
        [TCP] recv(len=8) -> 81, 0
        [SOCKS] adjust pollset in (4)
        [TCP] recv(len=8) -> 0, 8
        [SOCKS] cannot complete SOCKS4 connection to 0.0.0.0:0. (91), request rejected or failed.
        [SOCKS] [SOCKS4_RECV] -> [SOCKS_FAILED]",
    );
    assert_eq!(socks_lines(&ran), want);
}

/// A SOCKS pre-proxy given an address, in front of an HTTP proxy that
/// tunnels: C adds a DNS filter for the address, and the tunnel's filters
/// go above the SOCKS one.
#[test]
fn a_pre_proxy_s_and_a_tunnel_s_setup_is_traced_as_c() {
    let replies: [&[u8]; 4] = [b"\x05\x00", SOCKS5_GRANTED, TUNNEL_UP, OK];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        o.set_url(Some(b"http://origin.example/a")).unwrap();
        o.set_proxy_url(Some(b"http://127.0.0.2:3128".to_vec()))
            .unwrap();
        o.proxy.make_mut().unwrap().tunnel = true;
        o.proxy.make_mut().unwrap().pre_proxy =
            Some(format!("socks5://127.0.0.1:{PORT}").into_bytes());
    });
    assert_eq!(ran.result, Ok(()));
    let mut want = expect(&raced("proxy", &format!("127.0.0.1:{PORT}")));
    // The SOCKS filter is entered as it is added; the DNS filter for the
    // proxy's address, started as the handshake first waits, enters it
    // again (`cf_dns_connect`); the proxy's grant comes at the third.
    let socks = "[SETUP] connect [CHAIN][!DNS][!DNS][!SETUP][!SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>";
    want.extend(expect(&format!(
        "[SETUP] added SOCKS filter to 127.0.0.2:3128
        {socks}
        {socks}
        {socks}
        [SETUP] added HTTP proxy tunnel filter
        [SETUP] connect [CHAIN][!DNS][!DNS][!SETUP][!HTTP-PROXY][SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>
        [HTTP-PROXY] CONNECT
        [SOCKS] query ALPN
        CONNECT: no ALPN negotiated
        [HTTP-PROXY] installing subfilter for HTTP/1.1
        [SETUP] connect [CHAIN][!DNS][!DNS][!SETUP][!HTTP-PROXY][!H1-PROXY][SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>
        [HTTP-PROXY] CONNECT
        [SETUP] query ALPN
        [SETUP] using HTTP/1.x
        [MULTI] [CONNECTING] connected [CHAIN][DNS][DNS][SETUP][HTTP-PROXY][H1-PROXY][SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] removing connected setup filter
        [SETUP] destroy
        [HTTP-PROXY] removing connected setup filter
        [HTTP-PROXY] destroy
        [MULTI] [CONNECTING] reduced to [CHAIN][H1-PROXY][SOCKS][TCP]<fd=1000>"
    )));
    assert_eq!(setup_lines(&ran), want);
}

/// A tunnel through a proxy asked for in HTTP/1.0 installs HTTP/1.0's
/// filter, said so as C's `http_proxy_cf_connect` says it.
#[test]
fn a_tunnel_through_an_http_1_0_proxy_installs_its_filter() {
    let talk = Conversation::replies(&[TUNNEL_UP, OK], false).late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        tunneled(o);
        o.proxy.make_mut().unwrap().kind = crate::options::ProxyType::Http10;
    });
    assert_eq!(ran.result, Ok(()));
    let lines = setup_lines(&ran);
    let at = lines
        .iter()
        .position(|l| l == "CONNECT: no ALPN negotiated")
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(
        lines[at + 1],
        "[HTTP-PROXY] installing subfilter for HTTP/1.0",
        "{lines:#?}"
    );
}

/// A reused connection is not set up: no chain, no setup filter.
#[test]
fn a_reused_connection_traces_no_setup() {
    let (mut m, talk, _) = server(&[OK, OK], false);
    let first = get_with(&mut m, tracing_setup(), "/", talk.clone(), |_| {});
    assert_eq!(first.result, Ok(()));
    let again = get_with(&mut m, tracing_setup(), "/", talk, |_| {});
    assert_eq!(again.result, Ok(()));
    assert_eq!(setup_lines(&again), Vec::<String>::new());
}

/// A tunnel the proxy refuses fails the setup with the chain it had,
/// its tunnel's filters among it.
#[test]
fn a_refused_tunnel_names_the_chain_that_failed() {
    let challenge: &[u8] = b"HTTP/1.1 407 Who\r\n\
        Proxy-Authenticate: Basic realm=\"p\"\r\nConnection: close\r\n\
        Content-Length: 0\r\n\r\n";
    let talk = Conversation::replies(&[challenge], true).late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, tunneled);
    assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
    let mut want = expect(&raced("proxy", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(TUNNEL));
    want.extend(expect(
        "[MULTI] [CONNECTING] failed to connect [CHAIN][!DNS][!SETUP][!HTTP-PROXY][!H1-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>",
    ));
    assert_eq!(setup_lines(&ran), want);
    // The chain that failed, then the connect time of the proxy's
    // connection, as C's says them (`Curl_conn_report_failed`).
    let text = ran.seen.text();
    let at = text
        .iter()
        .position(|l| l.starts_with("[MULTI] [CONNECTING] failed to connect"))
        .expect("the chain is named");
    assert!(
        text[at + 1].starts_with("[MULTI] [CONNECTING] [PGRS-CONNECT] added "),
        "{text:#?}"
    );
    assert_eq!(text[at + 2], "[MULTI] [CONNECTING] connect failed -> 7\n");
}

/// A tunnel whose `CONNECT` cannot be sent fails in the call that added
/// its filter, which the chain it failed with holds.
#[test]
fn a_tunnel_failing_as_it_starts_names_its_filter() {
    let talk = Conversation::replies(&[TUNNEL_UP], false).breaking_after(0);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_setup(), "/", talk, tunneled);
    assert!(ran.result.is_err());
    let mut want = expect(&raced("proxy", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(
        "[SETUP] added HTTP proxy tunnel filter
        [SETUP] connect [CHAIN][!DNS][!SETUP][!HTTP-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>
        [HTTP-PROXY] CONNECT
        [HAPPY-EYEBALLS] query ALPN
        CONNECT: no ALPN negotiated
        [HTTP-PROXY] installing subfilter for HTTP/1.1
        [MULTI] [CONNECTING] failed to connect [CHAIN][!DNS][!SETUP][!HTTP-PROXY][!H1-PROXY][HAPPY-EYEBALLS][TCP]<fd=1000>",
    ));
    assert_eq!(setup_lines(&ran), want);
}

/// A SOCKS5 handshake refused as it starts, the name too long for the
/// proxy to be given, names the chain with its filter.
#[test]
fn a_socks_handshake_refused_as_it_starts_names_its_filter() {
    let talk = Conversation::replies(&[], false);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let name = "a".repeat(256);
    let url = format!("http://{name}/a");
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        through_socks(o, "socks5h", url.as_bytes());
    });
    assert_eq!(ran.result, Err(ErrorKind::Proxy));
    let mut want = expect(&raced("origin", &format!("127.0.0.1:{PORT}")));
    want.extend(expect(&format!(
        "[SETUP] added SOCKS filter to {name}:80
        [SETUP] connect [CHAIN][!DNS][!SETUP][!SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>
        [MULTI] [CONNECTING] failed to connect [CHAIN][!DNS][!SETUP][!SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>"
    )));
    assert_eq!(setup_lines(&ran), want);
}

/// HTTPS: TLS's filter is added last, right below SETUP, and stays once
/// the setup filters go (`[SETUP] added SSL filter for origin`, `reduced
/// to [0][SSL][TCP]`), as the C build traces it with `--http1.1`; the
/// HTTPS connect filter heads the chain, below the name's DNS filter, and
/// goes before SETUP (`https_trace.rs` has its own lines).
#[test]
fn an_https_setup_is_traced_as_c() {
    let (_, libraries) = super::tls::tls();
    let welcome = crate::tls::fake::WELCOME;
    let response = crate::tls::fake::records(OK).unwrap();
    let (mut m, talk, _) = server(&[welcome, &response], false);
    let mut e = tracing_setup();
    e.set_libraries(libraries.clone());
    let ran = get_with(&mut m, e, "/", talk, |o| {
        let url = format!("https://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let want = expect(&format!(
        "[SETUP] connect [CHAIN]...[!SETUP]
        [SETUP] happy eyeballing to origin 127.0.0.1:{PORT}
        [SETUP] connect [CHAIN]...[!SETUP][!HAPPY-EYEBALLS]
        [SETUP] connect [CHAIN]...[!SETUP][!HAPPY-EYEBALLS]
        [SETUP] added SSL filter for origin
        [SETUP] connect [CHAIN]...[!SETUP][!SSL][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] query ALPN
        [SSL] query ALPN: returning '(nil)'
        [SETUP] using HTTP/1.x
        [MULTI] [CONNECTING] connected [CHAIN][DNS][HTTPS-CONNECT][SETUP][SSL][HAPPY-EYEBALLS][TCP]<fd=1000>
        [SETUP] removing connected setup filter
        [SETUP] destroy
        [MULTI] [CONNECTING] reduced to [CHAIN][SSL][TCP]<fd=1000>"
    ));
    assert_eq!(setup_lines(&ran), want);
}

/// Through a SOCKS proxy to an `https` origin, the SOCKS filter's wait is
/// said, then the socket's, its filter still in the HTTPS connect filter's
/// attempt (`cf_socket_adjust_pollset`'s `sub-chain`): C's tool through
/// SOCKS5 says both to `https://`, the SOCKS filter's alone to `http://`.
#[test]
fn a_socks_wait_to_an_https_origin_says_the_socket_s_too() {
    let (_, libraries) = super::tls::tls();
    let welcome = crate::tls::fake::WELCOME;
    let response = crate::tls::fake::records(OK).unwrap();
    let replies: [&[u8]; 4] = [b"\x05\x00", SOCKS5_GRANTED, welcome, &response];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = tracing_setup();
    e.set_libraries(libraries.clone());
    let ran = get_with(&mut m, e, "/", talk, |o| {
        through_socks(o, "socks5h", b"https://origin.example/a");
    });
    assert_eq!(ran.result, Ok(()));
    let said: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| l.contains(" adjust pollset ") || l.contains(" adjust_pollset, "))
        .collect();
    let socks: Vec<usize> = said
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("[SOCKS] adjust pollset "))
        .map(|(i, _)| i)
        .collect();
    assert!(!socks.is_empty(), "{said:#?}");
    for at in socks {
        assert_eq!(
            said.get(at + 1).map(String::as_str),
            Some("[TCP] adjust_pollset, sub-chain, POLLIN fd=1000"),
            "{said:#?}"
        );
    }
}

/// Through a SOCKS proxy to an `https` origin, the destination's DNS
/// filter is above the HTTPS connect filter: it starts once that filter's
/// call ended, the proxy's handshake waiting. The C build's pytest
/// test_40_02.
#[test]
fn a_socks_target_s_lookup_starts_as_the_https_filter_s_call_ends() {
    let (_, libraries) = super::tls::tls();
    let welcome = crate::tls::fake::WELCOME;
    let response = crate::tls::fake::records(OK).unwrap();
    let replies: [&[u8]; 4] = [b"\x05\x00", SOCKS5_GRANTED, welcome, &response];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"dns,https-connect");
    e.set_components(Some(components));
    e.set_libraries(libraries.clone());
    let ran = get_with(&mut m, e, "/", talk, |o| {
        through_socks(o, "socks5", b"https://localhost:8990/a");
    });
    assert_eq!(ran.result, Ok(()));
    let said = lines_of(&ran);
    let starts = said_at(&said, "[DNS] [A+AAAA] cf_dns_start host localhost:8990");
    assert_eq!(said[starts - 1], "[HTTPS-CONNECT] connect -> 0, done=0");
}

/// The lines of a run about the DNS filters' own life and the SOCKS
/// filter's adding.
fn name_lines(ran: &Ran) -> Vec<String> {
    let life = [
        "] created DNS filter for ",
        "] cf_dns_start ",
        "[DNS] connected filter chain below",
        "[DNS] removing connected setup filter",
        "[DNS] destroy",
        "[SETUP] added SOCKS",
    ];
    ran.seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| life.iter().any(|p| l.contains(p)))
        .collect()
}

/// A handle tracing the SOCKS filter, the socket below it, the DNS
/// filters and the setup filter.
fn tracing_socks_names() -> Easy {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"setup,dns,socks,tcp,multi");
    e.set_components(Some(components));
    e
}

/// Where `line` is first said, which it must be.
fn said_at(said: &[String], line: &str) -> usize {
    said.iter()
        .position(|l| l == line)
        .unwrap_or_else(|| panic!("{line:?} in {said:#?}"))
}

/// The text of a run, each line trimmed.
fn lines_of(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .collect()
}

/// Through a SOCKS5 proxy given an address, the destination's name is
/// looked up as the handshake first waits, its offer sent: its DNS filter,
/// above the SOCKS one, starts after the SOCKS filter's first call, then
/// connects the filters below it again, the setup filter saying so; the
/// address is asked of it as the handshake reaches its RESOLVING state
/// (`cf_dns_connect`, `socks5_resolving`). The C build traces the same
/// order against such a proxy.
#[test]
fn a_socks5_target_is_looked_up_as_the_handshake_first_waits() {
    let replies: [&[u8]; 3] = [b"\x05\x00", SOCKS5_GRANTED, OK];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_socks_names(), "/", talk.clone(), |o| {
        through_socks(o, "socks5", b"http://localhost:8990/a");
    });
    assert_eq!(ran.result, Ok(()));
    let said = lines_of(&ran);
    let chain = "[SETUP] connect [CHAIN][!DNS][!DNS][!SETUP][!SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>";
    let added = said_at(&said, "[SETUP] added SOCKS filter to localhost:8990");
    let offered = said_at(&said, "[TCP] send(len=3) -> 0, 3");
    let waits = said_at(&said, "[TCP] recv(len=2) -> 81, 0");
    let starts = said_at(&said, "[DNS] [A+AAAA] cf_dns_start host localhost:8990");
    let granted = said_at(&said, "[TCP] recv(len=2) -> 0, 2");
    let asked = said_at(
        &said,
        "[DNS] get 0th result for localhost:8990, family=10, dns=1",
    );
    assert!(
        added < offered && offered < waits && waits < starts,
        "{said:#?}"
    );
    assert!(starts < granted && granted < asked, "{said:#?}");
    if cfg!(feature = "debug-hooks") {
        let resolving = said_at(&said, "[SOCKS] [SOCKS5_REQ1_INIT] -> [SOCKS5_RESOLVING]");
        assert!(granted < resolving && resolving < asked, "{said:#?}");
    }
    // The setup filter is entered as the SOCKS filter is added, and again
    // as the destination's filter, started, connects it.
    let entered: Vec<usize> = said
        .iter()
        .enumerate()
        .filter(|(_, l)| *l == chain)
        .map(|(n, _)| n)
        .collect();
    assert!(entered.len() >= 2, "{said:#?}");
    assert!(
        entered[0] < offered && starts < entered[1] && entered[1] < granted,
        "{said:#?}"
    );
}

/// A SOCKS5 proxy's destination answered late: its DNS filter, above the
/// setup filter, is asked for the answer each call before the setup
/// filter is entered, the answer reported there, and not asked again as
/// it connects the filters below it just after its start
/// (`cf_dns_connect`). The C build over c-ares says its lines in this
/// order.
#[test]
fn a_late_socks_target_is_asked_before_the_setup_is_entered() {
    let clock = ManualClock::new().unwrap();
    let replies: [&[u8]; 3] = [b"\x05\x00", SOCKS5_GRANTED, OK];
    let talk = Conversation::replies(&replies, false)
        .per_send()
        .late_replies();
    let late = crate::conn::io::Late::new();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], PORT));
    let net = records_as_built(FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts))
        .with_conversation(at, talk.clone())
        .with_late_name("late.test", &[[127, 0, 0, 1].into()], &late);
    let mut m = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let seen = Seen::default();
    let mut e = tracing_socks_names();
    let o = e.options_mut();
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    through_socks(o, "socks5", b"http://late.test:8990/a");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let run = |m: &mut Multi| {
        for _ in 0..20 {
            m.perform(&mut NoEvents).unwrap();
            clock.advance(std::time::Duration::from_millis(1));
        }
    };
    run(&mut m);
    // The proxy's answer to the offer is read as it comes, not once the
    // name is known, as C reads it.
    assert_eq!(talk.answered(), 1);
    late.release();
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said: Vec<String> = seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .collect();
    assert_eq!(result, Ok(()), "{said:#?}");
    let chain = "[SETUP] connect [CHAIN][!DNS][!DNS][!SETUP][!SOCKS][HAPPY-EYEBALLS][TCP]<fd=1000>";
    let start = said_at(&said, "[DNS] [A+AAAA] cf_dns_start host late.test:8990");
    let answered = said_at(&said, "Host late.test:8990 was resolved.");
    // Each call until the answer asks once, right before the setup filter
    // is entered; the start's own ask stands for the call that started it.
    let waiting = &said[start..answered];
    let asks = "[DNS] [A+AAAA] resolve incomplete, responses=-, ongoing=2 for late.test:8990";
    let entries: Vec<usize> = (0..waiting.len())
        .filter(|&n| waiting[n] == chain)
        .collect();
    assert!(entries.len() >= 2, "{said:#?}");
    for &n in &entries {
        assert_eq!(
            waiting[n - 1],
            asks,
            "asked as the setup is entered: {said:#?}"
        );
    }
    let asked = waiting.iter().filter(|l| *l == asks).count();
    assert_eq!(asked, entries.len(), "{said:#?}");
    // The answer marks the name's time as it is reported, on the
    // connection's own chain (`cf_dns_connect`'s `Curl_pgrsTime`).
    let marked = &said[answered - 1];
    assert!(
        marked.starts_with("[MULTI] [CONNECTING] [PGRS-NAMELOOKUP] added "),
        "{said:#?}"
    );
    // The answer is reported, then the setup filter entered, then the
    // address asked for.
    let entered = answered + said_at(&said[answered..], chain);
    let address = said_at(
        &said,
        "[DNS] get 0th result for late.test:8990, family=10, dns=1",
    );
    assert!(answered < entered && entered < address, "{said:#?}");
}

/// A SOCKS proxy's destination that does not resolve fails the handshake
/// as it comes to need the address, its DNS filter letting it go on: the
/// lookup's reason is the transfer's first, the code the proxy's. SOCKS4
/// sends nothing; SOCKS5's offer went before the lookup started, and its
/// answer is read (`cf_dns_vital_query`, `Curl_dns_cf_addr_result`).
#[test]
fn a_socks_target_that_does_not_resolve_fails_the_handshake() {
    for (kind, sent) in [("socks4", &b""[..]), ("socks5", &b"\x05\x01\x00"[..])] {
        let talk = Conversation::replies(&[b"\x05\x00"], false).per_send();
        let mut m = serving(Peer::Accepts, &[&talk]);
        let ran = get_with(&mut m, tracing_socks_names(), "/", talk.clone(), |o| {
            through_socks(o, kind, b"http://nosuch.test/a");
        });
        let said = lines_of(&ran);
        assert_eq!(ran.result, Err(ErrorKind::Proxy), "{kind} {said:#?}");
        let failure = ran.easy.report().failure().unwrap();
        assert!(failure.starts_with(b"Could not resolve ["), "{failure:?}");
        assert_eq!(
            ran.easy.report().proxy_error(),
            Some(crate::conn::ProxyError::ResolveHost),
            "{kind}"
        );
        let why = "error 6 resolving SOCKS destination nosuch.test:80";
        assert_eq!(said.iter().filter(|l| *l == why).count(), 1, "{said:#?}");
        assert!(
            !said.iter().any(|l| l.contains("] error resolving: ")),
            "the filter does not fail: {said:#?}"
        );
        assert_eq!(talk.received(), sent, "{kind}");
    }
}

/// Through a SOCKS4 proxy, which is given an address, the origin's name
/// has a DNS filter of its own, made before the SOCKS filter is added,
/// asking IPv4 alone and never added to the chain itself; it starts at
/// the SOCKS handshake's first call, and goes with the proxy's once the
/// chain is connected. The C build traces the same lines.
#[test]
fn a_socks4_target_s_name_has_a_dns_filter_of_its_own() {
    let talk = Conversation::replies(&[b"\x00\x5a\x00\x00\x00\x00\x00\x00", OK], false).per_send();
    let mut m = serving(Peer::Accepts, &[&talk]);
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"setup,dns");
    e.set_components(Some(components));
    let ran = get_with(&mut m, e, "/", talk, |o| {
        through_socks(o, "socks4", b"http://localhost:8990/a");
    });
    assert_eq!(ran.result, Ok(()));
    let want = expect(&format!(
        "[DNS] [A+AAAA] created DNS filter for 127.0.0.1:{PORT}, transport=3
        [DNS] [A+AAAA] cf_dns_start host 127.0.0.1:{PORT}
        [DNS] [A] created DNS filter for localhost:8990, transport=3
        [SETUP] added SOCKS filter to localhost:8990
        [DNS] [A] cf_dns_start host localhost:8990
        [DNS] connected filter chain below
        [DNS] connected filter chain below
        [DNS] removing connected setup filter
        [DNS] destroy
        [DNS] removing connected setup filter
        [DNS] destroy"
    ));
    assert_eq!(name_lines(&ran), want);
}
