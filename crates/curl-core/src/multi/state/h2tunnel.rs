//! A transfer's tunnel through an HTTPS proxy that agreed to HTTP/2, set
//! up over its connection to the proxy (`cf-h2-proxy.c`'s `H2_CONNECT`):
//! the `CONNECT` sent as a stream of a session with the proxy, the
//! proxy's answer read and traced, and the session, once the proxy
//! agrees, the layer the tunnel's bytes pass through.

use curl_alloc::{OutOfMemory, try_box};

use super::tunnel::Inspected;
use super::{Failure, Handshake, Lent, SetupMut, StepCx, Wake};
use crate::auth::http::Side;
use crate::components::Component;
use crate::conn::h2proxy::{H2Proxy, TunnelState};
use crate::conn::{Handshook, Tunneled};
use crate::error::ErrorKind;
use crate::multi::Host;
use crate::proto::http2::{connect_udp_fields, fields_of};
use crate::text::Text;
use crate::trace;

/// The session made with the proxy and its `CONNECT` sent on it
/// (`cf_h2_proxy_ctx_init`, `submit_CONNECT`), what the connection
/// received and did not use going to it first.
pub(super) fn start<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Box<Handshake>, ErrorKind> {
    let library = cx
        .easy()
        .libraries()
        .h2
        .expect("HTTP/2 is offered to a proxy with a library to speak it");
    let opened = H2Proxy::open(library, cx.max_streams());
    let code = opened.as_ref().err().map_or(0, |e| e.number());
    trace::of(
        cx,
        Component::H2Proxy,
        format_args!("[0] init proxy ctx -> {code}"),
    );
    let mut proxy = opened?;
    proxy.received(s.machine.dialed().stream().rx_mut().take());
    connect(&mut proxy, lent, cx, s.machine.dialing().asks_udp())?;
    let proxy = try_box(proxy).map_err(oom)?;
    try_box(Handshake::H2Connect(proxy)).map_err(oom)
}

/// A `CONNECT` sent on a new stream (`submit_CONNECT`).
fn connect<H: Host>(
    proxy: &mut H2Proxy,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    udp: bool,
) -> Result<(), ErrorKind> {
    let target = lent.route.target();
    let port = Text::<8>::clipped(format_args!(":{}", target.port())).0;
    let parts = [
        &b"[0] CONNECT start for "[..],
        target.request_host(),
        port.bytes(),
    ];
    trace::of_with(cx, Component::H2Proxy, &parts);
    let head = super::tunnel::connect_head(lent, cx, b"HTTP/2", udp)?;
    let fields = match &head.udp {
        Some(udp) => connect_udp_fields(
            &head.head,
            head.authorized,
            udp.scheme,
            &udp.authority,
            &udp.path,
        )?,
        None => fields_of(&head.head, None, b"https")?,
    };
    let pairs = fields.pairs().map_err(oom)?;
    if proxy.submit(&pairs).is_err() {
        return Err(trace::fail(
            cx,
            ErrorKind::SendError,
            format_args!("Failed sending CONNECT to proxy"),
        ));
    }
    proxy.go_state(cx, TunnelState::Connect, udp);
    Ok(())
}

/// The session under way in a handshake.
fn proxy(handshake: &mut Option<Box<Handshake>>) -> &mut H2Proxy {
    match handshake.as_deref_mut() {
        Some(Handshake::H2Connect(p)) => p,
        _ => unreachable!("an HTTP/2 tunnel is set up"),
    }
}

/// Move the handshake on as far as its socket lets it.
pub(super) fn step<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    // Found closed before, the tunnel is not entered, and stays in the
    // state it was in (`H2_CONNECT`).
    if proxy(&mut s.handshake).conn_closed() {
        let why = format_args!("proxy closed connection");
        return Err(Failure::of(trace::fail(cx, ErrorKind::CouldntConnect, why)));
    }
    match run(s, lent, cx) {
        Ok(Ran::Idle) => Ok(Wake::Idle),
        Ok(Ran::Again) => Ok(Wake::Again),
        Ok(Ran::Through) => Ok(Wake::Again),
        Err(kind) => {
            let udp = s.machine.dialing().asks_udp();
            if let Some(Handshake::H2Connect(p)) = s.handshake.as_deref_mut() {
                p.go_state(cx, TunnelState::Failed, udp);
            }
            Err(Failure::of(kind))
        }
    }
}

enum Ran {
    /// Nothing more until the socket is ready.
    Idle,
    /// Another `CONNECT` goes at once.
    Again,
    /// The tunnel is through: the next handshake follows.
    Through,
}

fn run<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Ran, ErrorKind> {
    // Through the proxy's TLS, the socket's sends and receives are the
    // TLS session's records, traced as C's socket filter traces them.
    let traced = lent
        .route
        .proxy_tls()
        .map(|_| s.machine.dialing().socket_component());
    let p = proxy(&mut s.handshake);
    let stream = s.machine.dialed().stream();
    p.ingress(cx, stream.below(traced))
        .and_then(|()| p.egress(cx, stream.below(traced)))
        .map_err(|e| e.kind())?;
    if p.answer().is_none() {
        // A stream closed before its answer leaves the tunnel failed.
        if p.tunnel_closed() {
            return Err(ErrorKind::RecvError);
        }
        return Ok(Ran::Idle);
    }
    inspect(s, lent, cx)
}

/// The proxy's final answer, traced and acted on
/// (`Curl_http_proxy_inspect_tunnel_response`): the tunnel is up, or a
/// `CONNECT` goes again for a Negotiate challenge taken, or it failed.
fn inspect<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Ran, ErrorKind> {
    let udp = s.machine.dialing().asks_udp();
    let p = proxy(&mut s.handshake);
    p.go_state(cx, TunnelState::Response, udp);
    let answer = p.answer().expect("the answer is whole");
    match super::tunnel::inspect(answer, Component::H2Proxy, udp, lent, cx)? {
        Inspected::Agreed => {}
        Inspected::AskAgain => {
            let mut p = take(s);
            p.go_state(cx, TunnelState::Init, udp);
            connect(&mut p, lent, cx, udp)?;
            s.handshake = Some(try_box(Handshake::H2Connect(p)).map_err(oom)?);
            return Ok(Ran::Again);
        }
    }
    let mut p = take(s);
    p.go_state(cx, TunnelState::Established, udp);
    cx.easy_mut().auth.side(Side::Proxy).finish();
    // The request follows the `CONNECT`: what reads it starts over
    // (`cf_h2_proxy_connect`'s `Curl_client_reset`).
    crate::upload::trace_reset(cx, false);
    s.machine
        .dialed()
        .stream()
        .push_over_received(|received| {
            assert!(received.is_empty(), "the session read what came");
            Ok(p as Box<dyn crate::conn::layer::Layer>)
        })
        .map_err(oom)?;
    s.machine.proxied(Handshook::Tunnel(Tunneled::H2));
    Ok(Ran::Through)
}

/// The session, out of the handshake.
fn take(s: &mut SetupMut<'_>) -> Box<H2Proxy> {
    match s.handshake.take().map(|h| *h) {
        Some(Handshake::H2Connect(p)) => p,
        _ => unreachable!("an HTTP/2 tunnel is set up"),
    }
}

fn oom(_: OutOfMemory) -> ErrorKind {
    ErrorKind::OutOfMemory
}
