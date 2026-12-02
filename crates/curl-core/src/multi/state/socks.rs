//! A transfer's way through a SOCKS proxy, made over its connection to
//! the proxy (`lib/socks.c`'s filter): the handshake's requests sent and
//! its replies read, then the connection is the destination's, or the
//! transfer fails with what the proxy refused.

use curl_alloc::try_box;

use super::{Failure, Handshake, Ip, Lent, SetupMut, StepCx, Wake, report_resolved};
use crate::components::Component;
use crate::conn::io::{Events, Recv, Sent};
use crate::conn::socks::{
    Creds, Dest, Failed, GssError, GssMethod, Handshake as Exchange, Resolved, SocksError,
    SocksLine, Status, Took, Version,
};
use crate::conn::{Handshook, RecvFailed, SocksTarget};
use crate::error::ErrorKind;
use crate::gss::Style;
use crate::libraries::Security;
use crate::multi::Host;
use crate::options::Socks5Auth;
use crate::trace;

/// A SOCKS handshake under way.
#[derive(Debug)]
pub(crate) struct Socks(Exchange);

impl Socks {
    /// What the handshake waits for on its socket.
    pub(super) fn interest(&self) -> Events {
        if self.0.to_send().is_empty() {
            Events::IN
        } else {
            Events::OUT
        }
    }

    /// C's state's number, and what it waits for, as C's filter says
    /// them in the pollset.
    pub(crate) fn says(&self) -> (u8, Events) {
        (self.0.state().number(), self.interest())
    }
}

/// The handshake under way.
fn socks(handshake: &mut Option<Box<Handshake>>) -> &mut Exchange {
    match handshake.as_deref_mut() {
        Some(Handshake::Socks(s)) => &mut s.0,
        _ => unreachable!("a SOCKS handshake is under way"),
    }
}

/// Connected to the proxy: the handshake's first request is made, for
/// the destination, its name resolved here if `version` has it so.
pub(super) fn dialed<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    version: Version,
) -> Result<Wake, Failure> {
    if !target_known(s, cx)? {
        s.handshake = try_box(Handshake::SocksTarget(version))
            .map(Some)
            .map_err(|_| Failure::Transfer(ErrorKind::OutOfMemory))?;
        return Ok(Wake::Idle);
    }
    match start(s, lent, cx, version) {
        Ok(handshake) => {
            s.handshake = Some(handshake);
            Ok(Wake::Again)
        }
        Err(kind) => Err(Failure::Transfer(kind)),
    }
}

/// Whether the destination's name is resolved, as far as the handshake
/// needs: said once it is (`Curl_conn_dns_addr_result`).
fn target_known<H: Host>(s: &mut SetupMut<'_>, cx: &mut StepCx<'_, H>) -> Result<bool, Failure> {
    let known = s
        .machine
        .target_known(&mut crate::multi::cx::DriveCx::new(cx, None));
    match known {
        Ok(known) => Ok(known),
        Err(crate::conn::ConnectError::Aborted) => {
            Err(Failure::Transfer(ErrorKind::AbortedByCallback))
        }
        Err(_) => Err(Failure::Transfer(ErrorKind::OutOfMemory)),
    }
}

/// The handshake waits for the destination's name.
pub(super) fn awaited<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    let Some(Handshake::SocksTarget(version)) = s.handshake.as_deref() else {
        unreachable!("the name is waited for");
    };
    let version = *version;
    if !target_known(s, cx)? {
        return Ok(Wake::Idle);
    }
    s.handshake = None;
    dialed(s, lent, cx, version)
}

fn start<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    version: Version,
) -> Result<Box<Handshake>, ErrorKind> {
    let ip = lent.route.ip();
    let found = s.machine.dialed().target().clone();
    let leg = lent.route.socks().expect("through a SOCKS proxy");
    let target = leg.to;
    if version.resolves_locally() && !s.machine.dialed().made().target_filter {
        super::names::target_started(cx, target, version.ip(lent.route.ip()));
    }
    let resolved = match found {
        SocksTarget::None => Resolved::Remote,
        // Whether the cache had it was said as it was looked up.
        SocksTarget::Found(answer) => {
            report_resolved(cx, &answer, target.port());
            Resolved::pick(version, answer.addrs(), ip)
        }
        SocksTarget::Unresolved => Resolved::Failed,
    };
    let creds = leg.creds.map(|c| Creds {
        user: &c.user,
        password: &c.password,
        service: &c.service,
    });
    let dest = Dest {
        name: target.name(),
        port: target.port(),
        resolved,
    };
    // How the proxy may log the user in is the connection's, as its first
    // transfer allowed; whether it must is this transfer's.
    let setup = lent.route.socks_setup();
    let only = lent.route.proxy.as_ref().is_some_and(|p| p.auth_only);
    let auth = match setup {
        Some(setup) => Socks5Auth {
            basic: setup.basic,
            gssapi: setup.gssapi,
            only,
        },
        // SOCKS4's handshake logs no one in.
        None => Socks5Auth::DEFAULT,
    };
    let gss = cx.easy().libraries().security.map(|library| GssMethod {
        library,
        nec: setup.is_some_and(|s| s.nec),
        delegation: lent.route.proxy_delegation(),
    });
    let mut exchange =
        Exchange::made(version, dest, creds, auth, gss).map_err(|_| ErrorKind::OutOfMemory)?;
    if let Err(e) = exchange.start(&mut |line| say(cx, line)) {
        return Err(refused_in(cx, &mut exchange, &e));
    }
    try_box(Handshake::Socks(Socks(exchange))).map_err(|_| ErrorKind::OutOfMemory)
}

/// Move the handshake on as far as its socket lets it.
pub(super) fn step<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    match run(s, lent, cx) {
        Ok(false) => Ok(Wake::Idle),
        Ok(true) => opened(s, lent, cx),
        Err(kind) => Err(Failure::Transfer(kind)),
    }
}

/// Send and read until the socket blocks, or the proxy connected to the
/// destination (`socks_flush`, `socks_recv`).
fn run<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<bool, ErrorKind> {
    // The socket's sends and receives, traced as C's socket filter below
    // the SOCKS filter traces them.
    let traced = Some(s.machine.dialing().socket_component());
    loop {
        let h = socks(&mut s.handshake);
        let dialed = s.machine.dialed().stream();
        if !h.to_send().is_empty() {
            match dialed.send(cx, h.to_send(), traced) {
                Ok(Sent::Bytes(n)) => {
                    h.sent(n.get());
                    h.flushed(&mut |line| say(cx, line));
                }
                Ok(Sent::WouldBlock) => return Ok(false),
                Err(_) if let Some(e) = h.gss_send_failed() => return Err(refused(cx, &e)),
                Err(_) => {
                    let kind = failed(
                        cx,
                        crate::conn::ProxyError::SendConnect,
                        format_args!("Failed to send SOCKS request: {}", ErrorKind::SendError),
                    );
                    h.failed(&mut |line| say(cx, line));
                    return Err(kind);
                }
            }
            continue;
        }
        if h.done() {
            return Ok(true);
        }
        let took = h.take_saying(dialed.received(), &mut |line| say(cx, line));
        let need = match took {
            Ok(Took::Read(n)) => {
                dialed.consume(n);
                if h.gss_starts() {
                    let leg = lent.route.socks().expect("through a SOCKS proxy");
                    h.start_gss(leg.at.name(), &mut |line| say(cx, line))
                        .map_err(|e| refused(cx, &e))?;
                }
                continue;
            }
            Ok(Took::Need(need)) => need,
            Err(e) => return Err(refused_in(cx, h, &e)),
        };
        let received = dialed.received().len();
        // No further than the answer needs, as C reads it (`socks_recv`):
        // what follows is the server's, for a library handed the socket
        // to read past any buffer of ours.
        let size = need.saturating_sub(received).max(1);
        match dialed.recv(cx, size, traced) {
            Ok(Recv::Data(_)) => {}
            Ok(Recv::WouldBlock) => return Ok(false),
            Ok(Recv::Eof) | Err(RecvFailed::Os(_)) if let Some(e) = h.gss_recv_failed(received) => {
                return Err(refused(cx, &e));
            }
            Ok(Recv::Eof) => {
                let kind = failed(
                    cx,
                    crate::conn::ProxyError::RecvConnect,
                    format_args!("Failed to receive SOCKS response, proxy closed connection"),
                );
                h.failed(&mut |line| say(cx, line));
                return Err(kind);
            }
            Err(RecvFailed::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
            Err(RecvFailed::Os(_)) => {
                let kind = failed(
                    cx,
                    crate::conn::ProxyError::RecvConnect,
                    format_args!("Failed to receive SOCKS response: {}", ErrorKind::RecvError),
                );
                h.failed(&mut |line| say(cx, line));
                return Err(kind);
            }
        }
    }
}

/// The time to connect ran out: if a GSS-API message was awaited, the
/// read of it failed, as C's blocking read fails it once no time is left
/// (`Curl_blockread_all`), and the method with it.
pub(super) fn timed_out<H: Host>(
    s: &mut SetupMut<'_>,
    cx: &mut StepCx<'_, H>,
) -> Option<ErrorKind> {
    let received = s.machine.dialed().stream().received().len();
    let e = socks(&mut s.handshake).gss_recv_failed(received)?;
    Some(refused(cx, &e))
}

/// The proxy connected where it was asked, traced as C traces it
/// (`socks_proxy_cf_connect`), and the connection kept for transfers
/// that insist on the user being authenticated if it was: the next
/// handshake follows.
fn opened<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    let authenticated = socks(&mut s.handshake).authenticated();
    if authenticated {
        s.machine.dialed().socks5_authenticated();
    }
    s.machine.proxied(Handshook::Socks);
    let (remote, local) = s.machine.dialed().ends();
    let (lip, lport) = local.map_or((None, 0), |l| (Some(l.ip()), l.port()));
    let proxy = lent.route.proxy.as_ref().expect("dialed through a proxy");
    let to = proxy
        .socks(lent.route.target())
        .expect("through a SOCKS proxy")
        .to;
    let mut line = trace::Line::new();
    let nth = lent.rank.ordinal();
    line.text(format_args!(
        "Opened {nth}SOCKS connection from {} port {lport} to ",
        Ip(lip)
    ));
    line.raw(to.name());
    line.text(format_args!(" port {} (via ", to.port()));
    line.raw(remote.shown_ip().bytes());
    line.text(format_args!(" port {})", remote.port()));
    trace::info_with(cx, &[line.bytes()]);
    s.handshake = None;
    Ok(Wake::Again)
}

/// The handshake failed, as the proxy's error (`CURLE_PROXY`).
fn failed<H: Host>(
    cx: &mut StepCx<'_, H>,
    code: crate::conn::ProxyError,
    said: std::fmt::Arguments<'_>,
) -> ErrorKind {
    cx.report_mut().set_proxy_error(code);
    trace::fail(cx, ErrorKind::Proxy, said)
}

/// A line of C's, traced: the GSS-API method's as information, the
/// state's changes as only C's debug build traces them, the rest as the
/// SOCKS filter's.
fn say<H: Host>(cx: &mut StepCx<'_, H>, line: SocksLine<'_>) {
    match line {
        SocksLine::Gss(_) => trace::info(cx, format_args!("{line}")),
        SocksLine::State(..) => trace::debug_of(cx, Component::Socks, format_args!("{line}")),
        _ => trace::of(cx, Component::Socks, format_args!("{line}")),
    }
}

/// A handshake refused, said as C says it, then its state said to fail
/// where C fails it through `socks_failed`.
fn refused_in<H: Host>(cx: &mut StepCx<'_, H>, h: &mut Exchange, e: &SocksError) -> ErrorKind {
    let kind = refused(cx, e);
    if e.fails_state() {
        h.failed(&mut |line| say(cx, line));
    }
    kind
}

/// A handshake refused, said as C says it.
fn refused<H: Host>(cx: &mut StepCx<'_, H>, e: &SocksError) -> ErrorKind {
    let Some(code) = e.code() else {
        return ErrorKind::OutOfMemory;
    };
    cx.report_mut().set_proxy_error(code);
    if let SocksError::Gss(gss) = e {
        return gss_refused(cx, gss);
    }
    match e.said() {
        Some(said) => trace::fail(cx, ErrorKind::Proxy, format_args!("{said}")),
        None => ErrorKind::Proxy,
    }
}

/// The GSS-API method failed: what the library said of the call that
/// failed (`check_gss_err`, which says nothing of a text too long for its
/// buffer; SSPI's `check_sspi_err`), what C says of the step, and that
/// the method failed, each a reason of its own
/// (`Curl_SOCKS5_gssapi_negotiate`'s caller).
fn gss_refused<H: Host>(cx: &mut StepCx<'_, H>, e: &GssError) -> ErrorKind {
    let security = cx.easy().libraries().security;
    if let Some(Status::Sspi(call, status)) = e.status {
        let Some(Security::Sspi(sspi)) = security else {
            unreachable!("an SSPI status is SSPI's");
        };
        // At most C's `STRERROR_LEN`, on the stack.
        let mut text = crate::text::Text::<256>::new();
        sspi.describe(status, &mut |part| text.push_clipped(part));
        trace::fail_with(
            cx,
            ErrorKind::Proxy,
            &[
                b"SSPI error: ",
                call.name().as_bytes(),
                b" failed: ",
                text.bytes(),
            ],
        );
    }
    if let Some(Status::Gss(call, status)) = e.status {
        let Some(Security::Gss(gss)) = security else {
            unreachable!("a GSS-API status is the library's");
        };
        // At most C's 1024 bytes, on the stack.
        let mut text = crate::text::Text::<1024>::new();
        if gss
            .describe(&status, Style::Socks, &mut |part| text.push_clipped(part))
            .is_ok()
        {
            trace::fail_with(
                cx,
                ErrorKind::Proxy,
                &[
                    b"GSS-API error: ",
                    GssError::call_name(call).as_bytes(),
                    b" failed: ",
                    text.bytes(),
                ],
            );
        }
    }
    // SSPI's build says nothing of a message it could not unwrap.
    let said = !matches!(
        (e.step, security),
        (Failed::Silently, _) | (Failed::Unwrap, Some(Security::Sspi(_)))
    );
    if said {
        match security {
            Some(Security::Sspi(_)) => {
                trace::fail(cx, ErrorKind::Proxy, format_args!("{}", e.step.sspi()));
            }
            _ => {
                trace::fail(cx, ErrorKind::Proxy, format_args!("{}", e.step));
            }
        }
    }
    trace::fail(
        cx,
        ErrorKind::Proxy,
        format_args!("Unable to negotiate SOCKS5 GSS-API context."),
    )
}
