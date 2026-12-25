//! A transfer's way through a SOCKS proxy, made over its connection to
//! the proxy (`lib/socks.c`'s filter): the handshake's requests sent and
//! its replies read, then the connection is the destination's, or the
//! transfer fails with what the proxy refused.

use curl_alloc::try_box;

use std::net::IpAddr;

use super::{Failure, Handshake, Ip, Lent, Lookup, SetupMut, StepCx, Wake, report_resolved};
use crate::components::Component;
use crate::conn::io::{Events, Recv, Sent};
use crate::conn::socks::{
    Creds, Dest, Failed, Families, Family, GssError, GssMethod, Handshake as Exchange, Resolved,
    SocksError, SocksLine, Status, Took, Version,
};

use crate::conn::{
    AF_INET, AF_INET6, Answer, ConnectError, Handshook, ProxyError, RecvFailed, SocksTarget,
    literal,
};
use crate::error::ErrorKind;
use crate::gss::Style;
use crate::libraries::Security;
use crate::multi::Host;
use crate::options::{IpVersion, Socks5Auth};
use crate::report::Timer;
use crate::trace;

/// A SOCKS handshake under way.
#[derive(Debug)]
pub(crate) struct Socks {
    exchange: Exchange,
    /// Whether the destination's DNS filter, above the SOCKS one, was
    /// asked for its answer in this call already.
    asked: Asked,
    /// Just started, the handshake goes on within the call that entered
    /// it, not entered again.
    continues: bool,
}

/// What the destination's DNS filter said as it was asked, before the
/// setup filter below it was entered (`cf_dns_connect`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    NotYet,
    /// Asked: it waits, or answered, which was reported.
    Yes,
    /// Its lookup failed, which was said: the setup fails with it.
    Failed(ErrorKind),
}

impl Socks {
    /// What the handshake waits for on its socket.
    pub(super) fn interest(&self) -> Events {
        if self.exchange.to_send().is_empty() {
            Events::IN
        } else {
            Events::OUT
        }
    }

    /// C's state's number, and what it waits for, as C's filter says
    /// them in the pollset.
    pub(crate) fn says(&self) -> (u8, Events) {
        (self.exchange.state().number(), self.interest())
    }
}

/// The handshake under way.
fn socks(handshake: &mut Option<Box<Handshake>>) -> &mut Exchange {
    match handshake.as_deref_mut() {
        Some(Handshake::Socks(s)) => &mut s.exchange,
        _ => unreachable!("a SOCKS handshake is under way"),
    }
}

/// Connected to the proxy: the handshake's first request is made, for
/// the destination, whose name, if `version` resolves it here, is looked
/// up as the handshake first waits.
pub(super) fn dialed<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    version: Version,
) -> Result<Wake, Failure> {
    match start(lent, cx, version) {
        Ok(handshake) => {
            s.handshake = Some(handshake);
            Ok(Wake::Again)
        }
        Err(kind) => Err(Failure::Transfer(kind)),
    }
}

fn start<H: Host>(
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    version: Version,
) -> Result<Box<Handshake>, ErrorKind> {
    let leg = lent.route.socks().expect("through a SOCKS proxy");
    let target = leg.to;
    let creds = leg.creds.map(|c| Creds {
        user: &c.user,
        password: c.password.bytes(),
        service: &c.service,
    });
    let dest = Dest {
        name: target.name(),
        port: target.port(),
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
    exchange.entered(&mut |line| say(cx, line));
    if let Err(e) = exchange.start(&mut |line| say(cx, line)) {
        return Err(refused_in(cx, &mut exchange, &e, &[]));
    }
    let socks = Socks {
        exchange,
        asked: Asked::NotYet,
        continues: true,
    };
    try_box(Handshake::Socks(socks)).map_err(|_| ErrorKind::OutOfMemory)
}

/// Move the handshake on as far as its socket lets it.
pub(super) fn step<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    if let Some(Handshake::Socks(socks)) = s.handshake.as_deref_mut()
        && !std::mem::replace(&mut socks.continues, false)
    {
        socks.exchange.entered(&mut |line| say(cx, line));
    }
    match run(s, lent, cx) {
        Ok(Ran::Blocked) => Ok(Wake::Idle),
        Ok(Ran::Again) => Ok(Wake::Again),
        Ok(Ran::Done) => opened(s, lent, cx),
        Err(kind) => Err(Failure::Transfer(kind)),
    }
}

/// How far a run of the handshake got.
enum Ran {
    /// It waits, on its socket or for the destination's address.
    Blocked,
    /// It waits, and the destination's lookup started: the setup connects
    /// the filters below that lookup's again (`cf_dns_connect`).
    Again,
    /// The proxy connected to the destination.
    Done,
}

/// Send and read until the socket blocks, or the proxy connected to the
/// destination (`socks_flush`, `socks_recv`).
fn run<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Ran, ErrorKind> {
    // The destination's own DNS filter, above the SOCKS one, is connected
    // first: a lookup under way is asked for its answer, unless it was as
    // the setup was entered.
    match std::mem::replace(asked(&mut s.handshake), Asked::NotYet) {
        Asked::Failed(kind) => return Err(kind),
        Asked::Yes => {}
        Asked::NotYet if s.machine.target_pending() => look(s, lent, cx)?,
        Asked::NotYet => {}
    }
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
                Ok(Sent::WouldBlock) => {
                    return waits(s, lent, cx);
                }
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
            return Ok(Ran::Done);
        }
        if h.awaits_target() {
            let resolved = match s.machine.dialed().target() {
                SocksTarget::Found(answer) => {
                    let answer = answer.clone();
                    let families = Families::of(lent.route.ip(), s.machine.socks_retry());
                    address_of(cx, lent, &answer, families)
                }
                SocksTarget::Failed(kind) => Resolved::Failed(*kind),
                SocksTarget::None | SocksTarget::Unlooked => return waits(s, lent, cx),
            };
            let h = socks(&mut s.handshake);
            if let Err(e) = h.resolved(resolved, &mut |line| say(cx, line)) {
                return Err(refused_in(cx, h, &e, &[]));
            }
            continue;
        }
        let took = h.take_saying(dialed.received(), &mut |line| say(cx, line));
        if let Err(e) = &took
            && retries(s, lent, cx, e)
        {
            return Ok(Ran::Again);
        }
        let h = socks(&mut s.handshake);
        let dialed = s.machine.dialed().stream();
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
            Err(e) => return Err(refused_in(cx, h, &e, dialed.received())),
        };
        let received = dialed.received().len();
        // No further than the answer needs, as C reads it (`socks_recv`):
        // what follows is the server's, for a library handed the socket
        // to read past any buffer of ours.
        let size = need.saturating_sub(received).max(1);
        match dialed.recv(cx, size, traced) {
            Ok(Recv::Data(_)) => {}
            Ok(Recv::WouldBlock) => {
                return waits(s, lent, cx);
            }
            Ok(Recv::Eof) | Err(RecvFailed::Os(_)) if let Some(e) = h.gss_recv_failed(received) => {
                return Err(refused(cx, &e));
            }
            Ok(Recv::Eof) => {
                let kind = failed(
                    cx,
                    crate::conn::ProxyError::RecvConnect,
                    format_args!("Failed to receive SOCKS response, proxy closed connection"),
                );
                uncompleted(cx, h, dialed.received());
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
                uncompleted(cx, h, dialed.received());
                h.failed(&mut |line| say(cx, line));
                return Err(kind);
            }
        }
    }
}

/// The handshake waits, on its socket or for the destination's address:
/// as it first does, the destination's DNS filter, above it, starts once
/// the call of the filters below it ended, and those are connected again
/// (`cf_dns_connect`).
fn waits<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Ran, ErrorKind> {
    if !s.machine.target_unlooked() {
        return Ok(Ran::Blocked);
    }
    let leg = lent.route.socks().expect("through a SOCKS proxy");
    super::https::call_ended(lent.https, cx, Ok(false));
    super::names::target_started(cx, leg.to, leg.version.ip(lent.route.ip()));
    look(s, lent, cx)?;
    // Asked as it started, it is not again as the chain below it is.
    *asked(&mut s.handshake) = Asked::Yes;
    s.machine.reenters = true;
    Ok(Ran::Again)
}

/// Whether the handshake's destination's DNS filter was asked in this
/// call.
fn asked(handshake: &mut Option<Box<Handshake>>) -> &mut Asked {
    match handshake.as_deref_mut() {
        Some(Handshake::Socks(s)) => &mut s.asked,
        _ => unreachable!("a SOCKS handshake is under way"),
    }
}

/// The setup filter is entered: the destination's DNS filter above it,
/// whose lookup goes on, is asked first (`cf_dns_connect`). Whether its
/// lookup failed, which the setup then fails with, its filter not
/// entered.
pub(super) fn ask_first<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> bool {
    if *asked(&mut s.handshake) != Asked::NotYet || !s.machine.target_pending() {
        return false;
    }
    let looked = look(s, lent, cx);
    let now = match looked {
        Ok(()) => Asked::Yes,
        Err(kind) => Asked::Failed(kind),
    };
    *asked(&mut s.handshake) = now;
    matches!(now, Asked::Failed(_))
}

/// The destination's lookup moved on (`cf_dns_connect`): its answer, as
/// it comes, marks the name's time and is reported; its failure is said,
/// and is the handshake's to fail with (`cf_dns_vital_query`), unless the
/// application stopped the transfer or memory ran out.
fn look<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<(), ErrorKind> {
    let options = super::drive_options(cx);
    let looked = s
        .machine
        .target_look(&mut crate::multi::cx::DriveCx::new(cx, None), options);
    let leg = lent.route.socks().expect("through a SOCKS proxy");
    match looked {
        Ok(None) => Ok(()),
        Ok(Some(answer)) => {
            cx.mark(Timer::NameLookup);
            report_resolved(cx, &answer, leg.to.port());
            Ok(())
        }
        Err(ConnectError::Unresolved(why)) => {
            let of = Lookup {
                peer: leg.to,
                ip: leg.version.ip(lent.route.ip()),
                proxy: false,
            };
            let kind = super::resolve_failed(cx, of, why);
            s.machine.target_failed(kind);
            Ok(())
        }
        Err(ConnectError::OutOfMemory) => Err(ErrorKind::OutOfMemory),
        Err(ConnectError::Aborted) => Err(ErrorKind::AbortedByCallback),
        // The last, a probe that found no time left (`doh_probe_run`).
        Err(ConnectError::Refused(kind) | ConnectError::Failed(_, kind)) => {
            s.machine.target_failed(kind);
            Ok(())
        }
    }
}

/// The address the handshake asks for, of the destination's `answer`,
/// each family asked of its DNS filter traced (`Curl_dns_cf_get_ai`):
/// SOCKS4's IPv4; SOCKS5's in the order and of the `families` it asks.
fn address_of<H: Host>(
    cx: &mut StepCx<'_, H>,
    lent: &Lent<'_>,
    answer: &Answer,
    families: Families,
) -> Resolved {
    let leg = lent.route.socks().expect("through a SOCKS proxy");
    let name = leg.to.name();
    let resolved = Resolved::pick(leg.version, answer.addrs(), families, name);
    if leg.version != Version::V5 {
        ask(cx, lent, AF_INET);
        return resolved;
    }
    if families.v6() {
        ask(cx, lent, AF_INET6);
        if let Resolved::Address(IpAddr::V6(_)) = resolved {
            return resolved;
        }
    }
    if families.v4(name) {
        ask(cx, lent, AF_INET);
    }
    resolved
}

/// The destination's DNS filter is asked for its first address of
/// `family`, traced (`Curl_dns_cf_get_ai`).
fn ask<H: Host>(cx: &mut StepCx<'_, H>, lent: &Lent<'_>, family: u8) {
    let leg = lent.route.socks().expect("through a SOCKS proxy");
    let mut line = trace::Line::new();
    line.text(format_args!("get 0th result for "))
        .raw(leg.to.name())
        .text(format_args!(":{}, family={family}, dns=1", leg.to.port()));
    trace::of_with(cx, Component::DnsFilter, &[line.bytes()]);
}

/// The SOCKS5 proxy refused `e`, the address type of the family it was
/// asked for (`CURLPX_REPLY_ADDRESS_TYPE_NOT_SUPPORTED`): if the
/// destination's name, resolved here and no address itself, resolved to
/// the other family too, and the connection insists on neither, the
/// handshake is made again over a new connection to the proxy, asking for
/// the other, once (`socks5_connect`'s `pretry`). Whether it is.
fn retries<H: Host>(
    s: &mut SetupMut<'_>,
    lent: &Lent<'_>,
    cx: &mut StepCx<'_, H>,
    e: &SocksError,
) -> bool {
    let leg = lent.route.socks().expect("through a SOCKS proxy");
    let families = Families::of(lent.route.ip(), s.machine.socks_retry());
    let Some(unretried) = s.machine.socks_unretried() else {
        return false;
    };
    if e.code() != Some(ProxyError::ReplyAddressTypeNotSupported)
        || !leg.version.resolves_locally()
        || literal(leg.to.name()).is_some()
        || families.ip() != IpVersion::Any
    {
        return false;
    }
    let Some(other) = socks(&mut s.handshake).other_family() else {
        return false;
    };
    let family = other.family();
    let (af, v6) = match family {
        Family::V4 => (AF_INET, false),
        Family::V6 => (AF_INET6, true),
    };
    ask(cx, lent, af);
    let found = match s.machine.dialed().target() {
        SocksTarget::Found(answer) => answer.addrs().iter().any(|a| a.is_ipv6() == v6),
        SocksTarget::None | SocksTarget::Unlooked | SocksTarget::Failed(_) => false,
    };
    if !found {
        return false;
    }
    socks(&mut s.handshake).retries(other, &mut |line| say(cx, line));
    s.handshake = None;
    s.machine.redial_socks(
        &mut crate::multi::cx::DriveCx::new(cx, None),
        unretried,
        family,
    );
    say(cx, SocksLine::Reopening);
    true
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

/// A handshake refused, said as C says it, as is its answer to the
/// request not read to the end of the `received`, then its state said to
/// fail where C fails it through `socks_failed`.
fn refused_in<H: Host>(
    cx: &mut StepCx<'_, H>,
    h: &mut Exchange,
    e: &SocksError,
    received: &[u8],
) -> ErrorKind {
    let kind = refused(cx, e);
    uncompleted(cx, h, received);
    if e.fails_state() {
        h.failed(&mut |line| say(cx, line));
    }
    kind
}

/// Reading SOCKS5's answer to the request failed: C says so after what
/// failed, with the code of what was `received` of it, the transfer's
/// reason only if nothing was said before.
fn uncompleted<H: Host>(cx: &mut StepCx<'_, H>, h: &Exchange, received: &[u8]) {
    if let Some(said) = h.uncompleted(received) {
        trace::fail(cx, ErrorKind::Proxy, format_args!("{said}"));
    }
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
