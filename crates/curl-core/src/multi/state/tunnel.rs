//! A transfer's tunnel through an HTTP proxy, set up over its connection
//! to the proxy (`cf-h1-proxy.c`'s `H1_CONNECT`): the `CONNECT` made and
//! sent, the proxy's answer traced, delivered and read for its
//! challenges, and what it leads to: the tunnel, another `CONNECT` over
//! the same connection or a new one, or the transfer's failure.

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use super::{Failure, Handshake, Lent, SetupMut, StepCx, Wake};
use crate::auth::creds::Secret;
use crate::auth::http::{
    self as auth, AuthAct, AuthRequest, Challenges, HeardNote, Offered, Output, PeerAsked, Side,
};
use crate::components::Component;
use crate::conn::h2proxy::Answer as WholeAnswer;
use crate::conn::io::{Events, Recv, Sent};
use crate::conn::layer::LayerQuery;
use crate::conn::{Handshook, NetRoute, Peer, RecvFailed, Tunneled};
use crate::error::ErrorKind;
use crate::handler::{DebugKind, HeaderOrigin};
use crate::multi::Host;
use crate::multi::cx::DriveCx;
use crate::options::ProxyType;
use crate::progress;
use crate::proto::http::negotiate;
use crate::proto::http1::chunked::ChunkError;
use crate::proto::http1::fields;
use crate::proto::http1::framing::Note as HeadNote;
use crate::proto::http1::request::ProxyAuthorization;
use crate::proto::http1::request::decimal;
use crate::proto::http1::response;
use crate::proto::http1::tunnel::{
    Answer, AnswerError, Applied, ConnectRequest, Read, Traced, UdpTarget,
};
use crate::text::Text;
use crate::tls::Chosen;
use crate::trace;

/// The most one read takes.
const READ_SIZE: usize = 16384;

/// How much of the answer one pass reads before it gives the other
/// transfers their turn, and the transfer its timeouts' check, coming
/// back at once (`recv_CONNECT_resp`'s `taken`).
const PASS_BUDGET: usize = 16384;

/// A `CONNECT` under way.
#[derive(Debug)]
pub(crate) struct Tunnel {
    request: Vec<u8>,
    sent: usize,
    answer: Answer,
    /// The proxy's challenges, from its answer.
    challenges: Challenges,
    /// `Proxy-Authorization` went with it, kept until the next request
    /// is made (`using_proxy_auth`).
    authorized: bool,
    /// The proxy closed the connection on an answer it may be asked
    /// again: the next `CONNECT` goes over a new one
    /// (`close_connection`).
    closed: bool,
    /// The answer's head bytes, against C's limit (`allheadercount`).
    head_bytes: u64,
    /// Bytes at the front of the connection's input that progress was
    /// taken for already: the byte a line's end was checked against.
    counted: usize,
    /// Where it is, as the tunnel's filter traces it.
    state: State,
}

/// Where a `CONNECT` is (`h1_tunnel_state`), each change traced by the
/// tunnel's filter (`h1_tunnel_go_state`). Made, it is sent; sent, its
/// answer is read; read, it is the answer; failed, it is over, as it is,
/// traced so, once the tunnel is up and its state let go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Connect,
    Receive,
    Response,
    Failed,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Connect => "connect",
            State::Receive => "receive",
            State::Response => "response",
            State::Failed => "failed",
        }
    }
}

/// A line of the tunnel's filter (`CURL_TRC_CF`).
fn traced<H: Host>(cx: &mut StepCx<'_, H>, args: std::fmt::Arguments<'_>) {
    trace::of(cx, Component::H1Proxy, args);
}

impl Tunnel {
    /// It moves to `to`, traced if it was elsewhere.
    fn go<H: Host>(&mut self, cx: &mut StepCx<'_, H>, to: State) {
        if self.state != to {
            self.state = to;
            let name = to.name();
            traced(cx, format_args!("new tunnel state '{name}'"));
        }
    }
}

/// The tunnel under way in a handshake.
fn tunnel(handshake: &mut Option<Box<Handshake>>) -> &mut Tunnel {
    match handshake.as_deref_mut() {
        Some(Handshake::Connect(t)) => t,
        _ => unreachable!("a tunnel is set up"),
    }
}

impl Tunnel {
    /// What the handshake waits for on its socket.
    pub(super) fn interest(&self) -> Events {
        if self.sent < self.request.len() {
            Events::OUT
        } else {
            Events::IN
        }
    }
}

/// Connected to the proxy: the tunnel's first `CONNECT` is made
/// (`http_proxy_cf_connect`).
pub(super) fn dialed<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    // An HTTP/3 proxy's tunnel is its race's attempt's, made as the race
    // is won (`h3tunnel`).
    assert!(
        !lent.route.proxy_over_quic(),
        "an HTTP/3 proxy's tunnel is made by its race"
    );
    // The filter below the tunnel's is asked (`http_proxy_cf_connect`):
    // an HTTPS proxy's TLS, the SOCKS proxy's, or the one that dialed the
    // proxy.
    let below = if lent.route.proxy_secured() {
        Component::SslProxy
    } else if lent.route.socks().is_some() {
        Component::Socks
    } else {
        Component::HappyEyeballs
    };
    // What the proxy's TLS negotiated names the tunnel's protocol; with
    // none, the proxy type does: HTTP/2 for an HTTPS proxy asked for in
    // it.
    let what = method_name(s.machine.dialing().asks_udp());
    let kind = lent.route.proxy.as_ref().map(|p| p.kind);
    let chosen = super::query_alpn(
        cx,
        s.machine.query(LayerQuery::Alpn),
        below,
        Some(lent.route),
    );
    let h2 = match chosen {
        Some(chosen) => {
            let name = chosen.name();
            trace::info(cx, format_args!("{what}: '{name}' negotiated"));
            chosen == Chosen::H2
        }
        None => {
            trace::info(cx, format_args!("{what}: no ALPN negotiated"));
            kind == Some(ProxyType::Https2)
        }
    };
    if h2 && cx.easy().libraries().h2.is_none() {
        let failed = trace::fail(
            cx,
            ErrorKind::CouldntConnect,
            format_args!("CONNECT: negotiated ALPN 'h2' not supported"),
        );
        return Err(Failure::of(failed));
    }
    // The tunnel's filter is put in (`http_proxy_cf_connect`): HTTP/1.0's
    // for a proxy that chose it or was asked for in it.
    let sub = if h2 {
        "2"
    } else if chosen == Some(Chosen::Http10) || kind == Some(ProxyType::Http10) {
        "1.0"
    } else {
        "1.1"
    };
    trace::of(
        cx,
        Component::HttpProxy,
        format_args!("installing subfilter for HTTP/{sub}"),
    );
    let started = if h2 {
        super::h2tunnel::start(s, lent, cx)
    } else {
        // The filter put in is connected, its first time (`cf_h1_proxy_connect`).
        traced(cx, format_args!("connect"));
        begin(lent, cx, s.machine.dialing().asks_udp())
    };
    match started {
        Ok(tunnel) => {
            s.handshake = Some(tunnel);
            Ok(Wake::Again)
        }
        Err(kind) => Err(Failure::of(kind)),
    }
}

/// What the tunnel's request is called in C's lines: `CONNECT`, or
/// `CONNECT-UDP` for a tunnel QUIC's datagrams go through.
pub(super) fn method_name(udp: bool) -> &'static str {
    if udp { "CONNECT-UDP" } else { "CONNECT" }
}

/// What a proxy's final answer to a tunnel's `CONNECT` in HTTP/2 or HTTP/3
/// comes to, where it does not fail it (C's `proxy_inspect_result`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Inspected {
    /// The tunnel is up.
    Agreed,
    /// The `CONNECT` goes again, for a Negotiate challenge taken.
    AskAgain,
}

/// The proxy's final `answer`, traced and judged, for an HTTP/2 or HTTP/3
/// tunnel's `filter` (`Curl_http_proxy_inspect_tunnel_response`).
pub(super) fn inspect<H: Host>(
    answer: &WholeAnswer,
    filter: Component,
    udp: bool,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Inspected, ErrorKind> {
    let status = answer.status;
    let what = method_name(udp);
    trace::info(cx, format_args!("{what} Response Status {status}"));
    let total = answer.fields.len();
    trace::info(cx, format_args!("Response Headers ({total} total):"));
    for (name, value) in &answer.fields {
        trace::info_with(cx, &[b"  ", name, b": ", value]);
    }
    if status == 407
        && let Some(value) = answer.field(b"proxy-authenticate")
        && taken_in(lent, cx, filter, udp, value)?
    {
        return Ok(Inspected::AskAgain);
    }
    if udp {
        udp_answer(cx, status, answer.field(b"capsule-protocol"))?;
    } else if status / 100 != 2 {
        return Err(ErrorKind::CouldntConnect);
    } else {
        trace::info(
            cx,
            format_args!("CONNECT tunnel established, response {status}"),
        );
    }
    Ok(Inspected::Agreed)
}

/// A 407's `Proxy-Authenticate`, `value`, taken in
/// (`Curl_http_input_auth`), traced as the tunnel's `filter`: whether a
/// Negotiate challenge was taken, so that the `CONNECT` goes again with
/// its answer. No other challenge makes it go again, as none sets C's
/// `newurl`.
fn taken_in<H: Host>(
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    filter: Component,
    udp: bool,
    value: &[u8],
) -> Result<bool, ErrorKind> {
    trace::of_with(
        cx,
        filter,
        &[
            b"[0] ",
            method_name(udp).as_bytes(),
            b": fwd auth header '",
            value,
            b"'",
        ],
    );
    let asked = proxy_asked(lent, cx);
    let mut challenges = Challenges::default();
    let heard = challenges.read(value, &asked).map_err(oom)?;
    for note in heard.notes() {
        let note = match note {
            HeardNote::Problem(method) => HeadNote::AuthProblem(method),
            HeardNote::DuplicateDigest => HeadNote::DuplicateDigest,
            HeardNote::UnusableDigest => HeadNote::UnusableDigest,
        };
        trace::info(cx, format_args!("{note}"));
    }
    cx.report_mut().add_proxy_auth_offered(challenges.offered);
    // Negotiate in use with the proxy takes each challenge into its
    // context (`auth_spnego`).
    let Some(security) = cx.easy().libraries().security else {
        return Ok(false);
    };
    if !cx.easy().auth.proxy_picks_negotiate() {
        return Ok(false);
    }
    let (peer, credentials, _) = proxy(lent.route);
    let request = negotiate::Request {
        security,
        side: Side::Proxy,
        credentials,
        peer,
        // The origin's TLS has no peer yet while the tunnel is set up.
        tls: None,
    };
    let mut taken = false;
    for challenge in auth::negotiate_challenges(value) {
        let (took, closing) = negotiate::challenged(cx, lent.negotiate, &request, challenge);
        closing.hold(lent.negotiate);
        taken |= took;
    }
    Ok(taken)
}

/// A CONNECT-UDP's final answer, `status` with its `capsule-protocol`
/// field's value if it has one, acted on
/// (`Curl_http_proxy_inspect_tunnel_response`): the datagrams go as
/// capsules (RFC 9297), which a proxy may leave unsaid but not ask for
/// another protocol in place of. Traced; the tunnel fails but on a 2xx.
fn udp_answer<H: Host>(
    cx: &mut StepCx<'_, H>,
    status: u16,
    capsules: Option<&[u8]>,
) -> Result<(), ErrorKind> {
    if status / 100 != 2 {
        return Err(trace::fail(
            cx,
            ErrorKind::CouldntConnect,
            format_args!("Failed to establish CONNECT-UDP tunnel, response {status}"),
        ));
    }
    match capsules {
        Some(b"?1") => trace::info(
            cx,
            format_args!("CONNECT-UDP tunnel established, response {status}"),
        ),
        Some(v) => {
            let status = Text::<8>::clipped(format_args!("{status}")).0;
            let why = [
                &b"Failed to establish CONNECT-UDP tunnel, response "[..],
                status.bytes(),
                b", unsupported capsule-protocol value '",
                v,
                b"'",
            ];
            return Err(trace::fail_with(cx, ErrorKind::CouldntConnect, &why));
        }
        None => trace::info(
            cx,
            format_args!(
                "CONNECT-UDP tunnel established, response {status} \
                 but no capsule-protocol header found"
            ),
        ),
    }
    Ok(())
}

/// The proxy and what it is given, as the route has them.
pub(super) fn proxy(route: &NetRoute) -> (&super::Origin, Option<Secret<'_>>, bool) {
    let proxy = route.proxy.as_ref().expect("a tunnel goes through a proxy");
    let secret = proxy.creds.as_deref().map(crate::conn::ProxyCreds::secret);
    (&proxy.peer, secret, proxy.kind == ProxyType::Http10)
}

/// A `CONNECT` begun (`H1_CONNECT`'s `H1_TUNNEL_INIT`): made, to be sent
/// as the tunnel runs next, or failed.
fn begin<H: Host>(
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    udp: bool,
) -> Result<Box<Handshake>, ErrorKind> {
    traced(cx, format_args!("CONNECT start"));
    match start(lent, cx, udp) {
        Ok(handshake) => {
            traced(cx, format_args!("new tunnel state 'connect'"));
            Ok(handshake)
        }
        Err(e) => {
            traced(cx, format_args!("new tunnel state 'failed'"));
            Err(e)
        }
    }
}

/// A `CONNECT` made (`start_CONNECT`), with the proxy's credentials as
/// far as they go.
fn start<H: Host>(
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    udp: bool,
) -> Result<Box<Handshake>, ErrorKind> {
    let ConnectHead {
        head: request,
        authorized,
        ..
    } = connect_head(lent, cx, b"HTTP", udp)?;
    let tunnel = Tunnel {
        request,
        sent: 0,
        answer: Answer::new(),
        challenges: Challenges::default(),
        authorized,
        closed: false,
        head_bytes: 0,
        counted: 0,
        state: State::Connect,
    };
    try_box(Handshake::Connect(tunnel)).map_err(oom)
}

/// The `CONNECT`'s head, as HTTP/1 writes it, and whether it carries
/// `Proxy-Authorization` (`Curl_http_proxy_create_tunnel_request`). For a
/// proxy that speaks HTTP/2, `h2`, the head is what its stream's fields
/// are made of, which leave out the `Host` and `Proxy-Connection` C adds
/// for HTTP/1 alone. A `udp` one is CONNECT-UDP's, for an attempt dialing
/// QUIC through the tunnel.
pub(super) fn connect_head<H: Host>(
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    version: &[u8],
    udp: bool,
) -> Result<ConnectHead, ErrorKind> {
    let target = lent.route.target();
    let mut digits = [0; 20];
    let port = decimal(u64::from(target.port()), &mut digits);
    let mut authority = Vec::new();
    let made = (|| -> Result<(), OutOfMemory> {
        authority.try_extend_from_slice(target.request_host())?;
        authority.try_push(b':')?;
        authority.try_extend_from_slice(port)
    })();
    made.map_err(oom)?;
    let (peer, secret, http10) = proxy(lent.route);
    // A CONNECT-UDP asks the proxy itself, at the path naming the target
    // (`http_proxy_create_CONNECTUDP`); over HTTP/1, with `GET`.
    let h1 = version == b"HTTP";
    let mut proxy_authority = Vec::new();
    let mut path = Vec::new();
    if udp {
        udp_target(peer, target, &mut proxy_authority, &mut path).map_err(oom)?;
    }
    let uri = if udp { &proxy_authority } else { &authority };
    let method: &[u8] = if udp && h1 { b"GET" } else { b"CONNECT" };
    let request = AuthRequest {
        side: Side::Proxy,
        origin: peer,
        pick_follows: false,
        method,
        uri,
        get_or_head: true,
        // Nothing the application set for an origin goes to a proxy.
        trusted: None,
    };
    let random = |bytes: &mut [u8; 12]| curl_os::random::fill(bytes).map_err(|_| ());
    let options = cx.easy().options();
    let custom = options
        .proxy
        .own_headers(&options.http)
        .lines()
        .replaces(b"Proxy-Authorization");
    let mut said = auth::DigestSaid::default();
    let output = cx
        .easy_mut()
        .auth
        .side(Side::Proxy)
        .output(secret, custom, &request, random, &mut said);
    crate::proto::http::digest_said(cx, said, peer, secret);
    let output = output.map_err(crate::proto::http::output_error)?;
    // Negotiate's token is the context's to make, the connection's to
    // be (`Curl_output_negotiate`).
    let output = if output.negotiate {
        negotiate(cx, lent.negotiate, peer, secret)?
    } else {
        output
    };
    cx.report_mut().set_proxy_auth_used(output.used);
    // Named once in use, though Digest sends nothing before its first
    // challenge (`output_auth_headers`).
    if !output.used.is_empty() {
        let user = secret.map_or(&b""[..], |s| s.user());
        let name = output.used.name().as_bytes();
        trace::info_with(
            cx,
            &[b"Proxy auth using ", name, b" with user '", user, b"'"],
        );
    }
    let kind: &[u8] = if udp { b"UDP " } else { b"" };
    trace::info_with(
        cx,
        &[
            b"Establishing ",
            version,
            b" proxy ",
            kind,
            b"tunnel to ",
            &authority,
        ],
    );
    let mut out = Vec::new();
    let options = cx.easy().options();
    let trusted = lent.request.trusted();
    let scheme: &'static [u8] = if lent.route.proxy_secured() {
        b"https"
    } else {
        b"http"
    };
    let connect = ConnectRequest {
        authority: uri,
        udp: udp.then_some(UdpTarget {
            scheme,
            path: &path,
            h2: !h1,
        }),
        http10,
        proxy_authorization: output
            .header
            .as_ref()
            .map(|(m, v)| ProxyAuthorization::new(m.name(), v)),
        user_agent: options.http.user_agent.as_deref(),
        headers: options.proxy.own_headers(&options.http),
        trusted,
    };
    connect.render(&mut out).map_err(oom)?;
    Ok(ConnectHead {
        head: out,
        authorized: output.header.is_some(),
        udp: udp.then_some(UdpAsk {
            scheme,
            authority: proxy_authority,
            path,
        }),
    })
}

/// A tunnel's request, as [`connect_head`] makes it.
pub(super) struct ConnectHead {
    /// The head, as HTTP/1 writes it.
    pub(super) head: Vec<u8>,
    /// It carries `Proxy-Authorization`.
    pub(super) authorized: bool,
    /// A CONNECT-UDP's target, which a proxy that speaks HTTP/2 is given
    /// as the stream's fields.
    pub(super) udp: Option<UdpAsk>,
}

/// Where a CONNECT-UDP asks: the proxy's scheme and authority, and the
/// path naming the target.
pub(super) struct UdpAsk {
    pub(super) scheme: &'static [u8],
    pub(super) authority: Vec<u8>,
    pub(super) path: Vec<u8>,
}

/// A CONNECT-UDP's authority, the proxy's, and its path naming the
/// target, an IPv6 address's colons escaped (RFC 9298's template:
/// `/.well-known/masque/udp/{host}/{port}/`).
fn udp_target(
    proxy: &Peer,
    target: &Peer,
    authority: &mut Vec<u8>,
    path: &mut Vec<u8>,
) -> Result<(), OutOfMemory> {
    let mut digits = [0; 20];
    authority.try_extend_from_slice(proxy.request_host())?;
    authority.try_push(b':')?;
    authority.try_extend_from_slice(decimal(u64::from(proxy.port()), &mut digits))?;
    path.try_extend_from_slice(b"/.well-known/masque/udp/")?;
    for &b in target.name() {
        match b {
            b':' => path.try_extend_from_slice(b"%3A")?,
            b => path.try_push(b)?,
        }
    }
    path.try_push(b'/')?;
    path.try_extend_from_slice(decimal(u64::from(target.port()), &mut digits))?;
    path.try_push(b'/')
}

/// Move the handshake on as far as its socket lets it.
pub(super) fn step<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    match run(s, lent, cx) {
        Ok(Ran::Idle) => Ok(Wake::Idle),
        Ok(Ran::Again) => Ok(Wake::Again),
        Ok(Ran::Through) => {
            s.handshake = None;
            Ok(Wake::Again)
        }
        Err(kind) => {
            // A failure as the answer is read says so; any fails the
            // tunnel, unless it said it failed already (`H1_CONNECT`).
            if let Some(Handshake::Connect(t)) = s.handshake.as_deref_mut()
                && t.state != State::Failed
            {
                if t.state == State::Receive {
                    let code = trace::Code(Err(kind));
                    traced(cx, format_args!("error receiving CONNECT response: {code}"));
                }
                t.go(cx, State::Failed);
            }
            Err(Failure::of(kind))
        }
    }
}

enum Ran {
    /// Nothing more until the socket is ready.
    Idle,
    /// The setup goes on at once: another `CONNECT`, or a new connection.
    Again,
    /// The tunnel is through: the next handshake follows.
    Through,
}

fn run<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Ran, ErrorKind> {
    // The socket's sends and receives are traced as C's socket filter
    // traces them: through an HTTPS proxy's TLS, the TLS session's
    // records.
    let socket = Some(s.machine.dialing().socket_component());
    let t = tunnel(&mut s.handshake);
    match t.state {
        State::Connect => traced(cx, format_args!("CONNECT send")),
        _ => traced(cx, format_args!("CONNECT receive")),
    }
    let mut taken = 0;
    loop {
        let t = tunnel(&mut s.handshake);
        if t.sent < t.request.len() {
            let sent = s
                .machine
                .dialed()
                .stream()
                .send(cx, &t.request[t.sent..], socket);
            let n = match sent {
                Ok(Sent::Bytes(n)) => n.get(),
                Ok(Sent::WouldBlock) => return Ok(Ran::Idle),
                Err(_) => {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::SendError,
                        format_args!("Failed sending CONNECT to proxy"),
                    ));
                }
            };
            let t = tunnel(&mut s.handshake);
            let from = t.sent;
            t.sent += n;
            trace::bytes(cx, DebugKind::HeaderOut, &t.request[from..from + n]);
            if t.sent == t.request.len() {
                t.go(cx, State::Receive);
                traced(cx, format_args!("CONNECT receive"));
            }
            continue;
        }
        if t.answer.done() {
            progress::update(cx, false)?;
            return finish(s, lent, cx);
        }
        // C reads the answer a byte at a time, taking stock of the
        // transfer after each read, the end of the connection's too, and
        // once more as it returns for more or with the answer whole
        // (`recv_CONNECT_resp`, `H1_CONNECT`). Through an HTTPS proxy's
        // TLS, each of those reads is one of the TLS filter's, which says
        // so: they are made a byte at a time too, and what follows the
        // answer stays in the TLS session. For a scheme whose library is
        // handed the socket, what follows the answer is the server's and
        // the library's to read, past any buffer of ours: SSH's banner
        // comes with the proxy's answer.
        // A proxy that keeps sending keeps the socket readable: past the
        // pass's budget the transfer is marked to run again at once, the
        // multi's other transfers and its clock run first
        // (`Curl_multi_mark_dirty`).
        if taken >= PASS_BUDGET {
            cx.rest.dirty.insert(cx.me.index());
            return Ok(Ran::Idle);
        }
        let hands_over = lent.route.target().scheme().hands_socket_over();
        let size = if lent.route.proxy_secured() || hands_over {
            1
        } else {
            READ_SIZE
        };
        let dialed = s.machine.dialed().stream();
        if dialed.received().is_empty() {
            match dialed.recv(cx, size, socket) {
                Ok(Recv::Data(_)) => {}
                Ok(Recv::WouldBlock) => {
                    progress::update(cx, false)?;
                    return Ok(Ran::Idle);
                }
                Ok(Recv::Eof) => {
                    progress::update(cx, false)?;
                    return closed(s, lent, cx);
                }
                Err(RecvFailed::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
                Err(RecvFailed::Os(_)) => return Err(ErrorKind::RecvError),
            }
        }
        let read = t.answer.read(dialed.received());
        let (used, read) = match read {
            Ok(read) => read,
            Err(e) => return Err(refused(cx, e)),
        };
        dialed.consume(used);
        taken += used;
        let looked = used + usize::from(t.answer.looked_ahead());
        let owed = looked
            .checked_sub(t.counted)
            .expect("a byte looked at ahead is read next");
        t.counted = looked - used;
        for _ in 0..owed {
            progress::update(cx, false)?;
        }
        match read {
            Read::Line => line(s, lent, cx)?,
            Read::ChunkStart(size) => trace::of(
                cx,
                Component::Write,
                format_args!("http_chunked, chunk start of {size} bytes"),
            ),
            Read::Dropped(left) => trace::of(
                cx,
                Component::Write,
                format_args!("http_chunked, write 1 body bytes, {left} bytes in chunk remain"),
            ),
            Read::Trailer => trailer(s, lent, cx)?,
            Read::More => {}
            Read::Done => {
                progress::update(cx, false)?;
                return finish(s, lent, cx);
            }
        }
    }
}

/// The proxy closed the connection: the answer ends where it is, after
/// the line it was reading; the end of a 407 is no failure where
/// credentials were sent and methods are left to try, but the connection
/// is not used again (`recv_CONNECT_resp`).
fn closed<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Ran, ErrorKind> {
    let t = tunnel(&mut s.handshake);
    if t.answer.closed() == Read::Line {
        line(s, lent, cx)?;
    }
    let t = tunnel(&mut s.handshake);
    let wanted = !cx.easy().options().proxy.auth.0.is_empty();
    if wanted && t.authorized && cx.easy().auth.proxy_offers(&t.challenges) {
        trace::info(cx, format_args!("Proxy CONNECT connection closed"));
        tunnel(&mut s.handshake).closed = true;
        progress::update(cx, false)?;
        return finish(s, lent, cx);
    }
    Err(trace::fail(
        cx,
        ErrorKind::RecvError,
        format_args!("Proxy CONNECT aborted"),
    ))
}

/// A line of the answer is traced, checked, delivered and taken in
/// (`single_header`).
fn line<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<(), ErrorKind> {
    let t = tunnel(&mut s.handshake);
    let line = t.answer.line();
    trace::bytes(cx, DebugKind::HeaderIn, line);
    if let Err(e) = t.answer.verify() {
        return Err(refused(cx, e));
    }
    let first = t.answer.code().is_none();
    let pipeline = lent.request.pipeline();
    if first {
        pipeline.connect_status(cx, line)?;
    } else {
        pipeline.header(cx, line, HeaderOrigin::Connect)?;
    }
    count(&mut t.head_bytes, line.len(), cx)?;
    let applied = match t.answer.apply() {
        Ok(applied) => applied,
        Err(e) => return Err(refused(cx, e)),
    };
    if first && let Some(code) = t.answer.code() {
        cx.report_mut().set_connect_code(code);
        let what = method_name(s.machine.dialing().asks_udp());
        traced(cx, format_args!("{what} HTTP status {code}"));
    }
    match applied {
        Applied::Nothing => {}
        Applied::Note(note) => trace::info(cx, format_args!("{note}")),
        Applied::Traced(said) => {
            let what = method_name(s.machine.dialing().asks_udp());
            traced(cx, format_args!("{}", said.line(what)));
        }
        Applied::Challenge => {
            let what = method_name(s.machine.dialing().asks_udp());
            let t = tunnel(&mut s.handshake);
            trace::of_with(
                cx,
                Component::H1Proxy,
                &[
                    what.as_bytes(),
                    b": fwd auth header '",
                    t.answer.line(),
                    b"'",
                ],
            );
            let asked = proxy_asked(lent, cx);
            let t = tunnel(&mut s.handshake);
            let value = fields::header_value(t.answer.line()).unwrap_or(&[]);
            let heard = t.challenges.read(value, &asked).map_err(oom)?;
            // The report's as the line is read, for the handler of the next
            // (`Curl_http_input_auth`).
            cx.report_mut().add_proxy_auth_offered(t.challenges.offered);
            for note in heard.notes() {
                let note = match note {
                    HeardNote::Problem(method) => HeadNote::AuthProblem(method),
                    HeardNote::DuplicateDigest => HeadNote::DuplicateDigest,
                    HeardNote::UnusableDigest => HeadNote::UnusableDigest,
                };
                trace::info(cx, format_args!("{note}"));
            }
            challenged(s, lent, cx);
        }
        Applied::End => {
            let problem = cx.easy().auth.problem() || t.challenges.refused();
            let end = t.answer.end_head(problem, cx.easy().options().http.raw);
            if let Some(framed) = end.framed {
                traced(cx, format_args!("{}", framed.line("CONNECT")));
            }
            if let Some(note) = end.note {
                trace::info(cx, format_args!("{note}"));
            }
            if end.unframed {
                traced(cx, format_args!("{}", Traced::Unframed.line("CONNECT")));
            }
        }
    }
    Ok(())
}

/// A trailer of the answer's dropped body is delivered as a line of its
/// head, though not traced as one (`httpchunk_readwrite`, `in_connect`).
fn trailer<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<(), ErrorKind> {
    let t = tunnel(&mut s.handshake);
    let line = t.answer.trailer();
    let written = lent.request.pipeline().connect_trailer(cx, line);
    trace::of_with(cx, Component::Write, &[b"wrote trailer '", line, b"'"]);
    written?;
    count(&mut t.head_bytes, line.len(), cx)
}

/// Count `len` bytes of the answer just delivered against the limits on a
/// response's head (`Curl_bump_headersize`).
fn count<H: Host>(
    head_bytes: &mut u64,
    len: usize,
    cx: &mut StepCx<'_, H>,
) -> Result<(), ErrorKind> {
    let transfer = &mut cx.report_mut().sizes_mut().header;
    response::count_head(len as u64, head_bytes, transfer)
        .map_err(|e| trace::fail(cx, e.kind(), format_args!("{e}")))
}

/// The `Proxy-Authenticate` line just read, Negotiate in use with the
/// proxy: each Negotiate challenge it offers is taken into the context
/// with the proxy (`auth_spnego`), and the request made again if one was.
fn challenged<H: Host>(s: &mut SetupMut<'_>, lent: &mut Lent<'_>, cx: &mut StepCx<'_, H>) {
    let Some(security) = cx.easy().libraries().security else {
        return;
    };
    if !cx.easy().auth.proxy_picks_negotiate() {
        return;
    }
    let (peer, credentials, _) = proxy(lent.route);
    let request = negotiate::Request {
        security,
        side: Side::Proxy,
        credentials,
        peer,
        // The origin's TLS has no peer yet while the tunnel is set up.
        tls: None,
    };
    let Some(Handshake::Connect(t)) = s.handshake.as_deref_mut() else {
        unreachable!("a tunnel is set up");
    };
    let value = fields::header_value(t.answer.line()).unwrap_or(&[]);
    let mut answered = None;
    for challenge in auth::negotiate_challenges(value) {
        let (taken, closing) = negotiate::challenged(cx, lent.negotiate, &request, challenge);
        closing.hold(lent.negotiate);
        let (any, _) = answered.unwrap_or((false, true));
        answered = Some((any || taken, taken));
    }
    if let Some((any, last)) = answered {
        t.challenges.negotiate_line_answered(any, last);
    }
}

/// The token Negotiate with the proxy sends with the `CONNECT`, made by
/// the context in `kept` (`Curl_output_negotiate`); without a GSS-API
/// library, none, as in a build without one.
fn negotiate<H: Host>(
    cx: &mut StepCx<'_, H>,
    kept: &mut Option<Box<negotiate::Negotiate>>,
    peer: &Peer,
    credentials: Option<Secret<'_>>,
) -> Result<Output, ErrorKind> {
    let Some(security) = cx.easy().libraries().security else {
        cx.easy_mut().auth.side(Side::Proxy).finish();
        return Ok(Output {
            header: None,
            used: crate::options::AuthMethods::NONE,
            probe: false,
            negotiate: false,
        });
    };
    let request = negotiate::Request {
        security,
        side: Side::Proxy,
        credentials,
        peer,
        // The origin's TLS has no peer yet while the tunnel is set up.
        tls: None,
    };
    let (made, closing) = negotiate::output(cx, kept, &request);
    closing.hold(kept);
    let (header, done) = made?;
    Ok(cx
        .easy_mut()
        .auth
        .side(Side::Proxy)
        .negotiated(header, done, true))
}

/// What the proxy is asked, for its challenges.
fn proxy_asked<H: Host>(lent: &Lent<'_>, cx: &StepCx<'_, H>) -> PeerAsked {
    let (peer, secret, _) = proxy(lent.route);
    let sspi = cx.easy().libraries().sspi().is_some();
    cx.easy()
        .auth
        .asked(
            (None, peer),
            (secret, peer),
            false,
            true,
            sspi,
            cx.easy().libraries().hashes(),
        )
        .proxy
}

/// The answer ended: the tunnel is up, or another `CONNECT` is made for
/// the proxy's challenge, or it failed (`H1_CONNECT`'s response).
fn finish<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Ran, ErrorKind> {
    let t = tunnel(&mut s.handshake);
    if t.answer.chunks_read() {
        trace::of(
            cx,
            Component::Write,
            format_args!("http_chunk, response complete"),
        );
        trace::info(cx, format_args!("chunk reading DONE"));
    }
    t.go(cx, State::Response);
    traced(cx, format_args!("CONNECT response"));
    let code = t.answer.code().unwrap_or(0);
    // A CONNECT-UDP is answered by switching protocols (RFC 9298).
    let udp = s.machine.dialing().asks_udp();
    let what = method_name(s.machine.dialing().asks_udp());
    if code / 100 == 2 || (udp && code == 101) {
        traced(cx, format_args!("new tunnel state 'established'"));
        trace::info(cx, format_args!("{what} phase completed for HTTP proxy"));
        cx.easy_mut().auth.side(Side::Proxy).finish();
        trace::info(
            cx,
            format_args!("{what} tunnel established, response {code}"),
        );
        // The request follows the `CONNECT`: what reads it starts over
        // (`cf_h1_proxy_connect`'s `Curl_client_reset`).
        crate::upload::trace_reset(cx, false);
        // Its state let go, the tunnel's filter says it failed
        // (`cf_tunnel_free`).
        traced(cx, format_args!("new tunnel state 'failed'"));
        s.machine.proxied(Handshook::Tunnel(Tunneled::H1));
        return Ok(Ran::Through);
    }
    // What the challenges lead to (`Curl_http_auth_act`).
    let asked = {
        let (peer, secret, _) = proxy(lent.route);
        let sspi = cx.easy().libraries().sspi().is_some();
        cx.easy().auth.asked(
            (None, peer),
            (secret, peer),
            false,
            true,
            sspi,
            cx.easy().libraries().hashes(),
        )
    };
    // A Negotiate with the proxy that failed after its token went marks
    // the connection to close, which the next `CONNECT` then goes over a
    // new one for, as C's does on `conn->bits.close`.
    let failed = negotiate::Negotiate::closing(lent.negotiate) == negotiate::Closing::Close;
    let t = tunnel(&mut s.handshake);
    let closes = t.answer.closes() || t.closed || failed;
    let offered = Offered {
        host: Challenges::default(),
        proxy: std::mem::take(&mut t.challenges),
    };
    let act = AuthAct::of(code, &offered, &asked);
    let report = cx.report_mut();
    if let Some(picked) = act.proxy_picked.filter(|p| !p.is_empty()) {
        report.set_proxy_auth_used(picked);
    }
    let route = lent.route;
    let proxy = &route
        .proxy
        .as_ref()
        .expect("a tunnel goes through a proxy")
        .peer;
    let sspi = cx.easy().libraries().sspi();
    cx.easy_mut()
        .auth
        .apply(&act, offered, &route.origin, proxy, sspi)
        .map_err(oom)?;
    if !act.again() {
        tunnel(&mut s.handshake).go(cx, State::Failed);
        return Err(trace::fail(
            cx,
            ErrorKind::CouldntConnect,
            format_args!("{what} tunnel failed, response {code}"),
        ));
    }
    if closes {
        traced(cx, format_args!("CONNECT need to close+open"));
        trace::info(cx, format_args!("Connect me again please"));
        s.handshake = None;
        let redialed = s.machine.redial(&mut DriveCx::new(cx, None));
        if !redialed {
            return Err(ErrorKind::CouldntConnect);
        }
        return Ok(Ran::Again);
    }
    // Over the same connection, this one's state let go.
    traced(cx, format_args!("new tunnel state 'init'"));
    s.handshake = None;
    let tunnel = begin(lent, cx, s.machine.dialing().asks_udp())?;
    s.handshake = Some(tunnel);
    Ok(Ran::Again)
}

/// An answer refused, said as C says it.
fn refused<H: Host>(cx: &mut StepCx<'_, H>, e: AnswerError) -> ErrorKind {
    if let AnswerError::BadChunks(ChunkError::BadEnd(b)) = e {
        trace::of(
            cx,
            Component::Write,
            format_args!("http_chunk error, expected 0x0a, seeing 0x{b}x"),
        );
    }
    let kind = match &e {
        AnswerError::OutOfMemory => return ErrorKind::OutOfMemory,
        AnswerError::TooLarge => ErrorKind::RecvError,
        AnswerError::BadChunks(bad) => bad.kind(),
        _ => ErrorKind::WeirdServerReply,
    };
    match e.said() {
        Some(said) => trace::fail(cx, kind, format_args!("{said}")),
        None => kind,
    }
}

fn oom(_: OutOfMemory) -> ErrorKind {
    ErrorKind::OutOfMemory
}

#[cfg(test)]
mod tests {
    use super::udp_target;
    use crate::conn::Peer;

    fn target(proxy: &[u8], origin: &[u8]) -> (String, String) {
        let http = crate::conn::Scheme::HTTP;
        let peer = |host: &[u8], port| Peer::new(http, host.to_vec(), port, None);
        let (mut authority, mut path) = (Vec::new(), Vec::new());
        udp_target(
            &peer(proxy, 3128),
            &peer(origin, 443),
            &mut authority,
            &mut path,
        )
        .unwrap();
        (
            String::from_utf8(authority).unwrap(),
            String::from_utf8(path).unwrap(),
        )
    }

    /// A CONNECT-UDP asks the proxy, by its authority, at the path naming
    /// the target, an IPv6 address unbracketed and its colons escaped
    /// (RFC 9298's template; `http_proxy_create_CONNECTUDP`).
    #[test]
    fn a_connect_udp_names_its_target_in_its_path() {
        assert_eq!(
            target(b"proxy.example", b"origin.example"),
            (
                "proxy.example:3128".to_owned(),
                "/.well-known/masque/udp/origin.example/443/".to_owned()
            )
        );
        assert_eq!(
            target(b"[::1]", b"[2001:db8::1]"),
            (
                "[::1]:3128".to_owned(),
                "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/".to_owned()
            )
        );
    }
}
