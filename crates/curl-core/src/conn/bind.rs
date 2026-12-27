//! A socket's local end bound before it connects
//! (`cf_socket_bind_local_sa`, `cf_socket_bind_local_resolve` and
//! `cf_socket_bind_local_port` in cf-socket.c): to an interface by its
//! name, else to the address an interface or a host has, and to a port,
//! the ports of a range tried in turn. A host is resolved by a DNS filter
//! of the connection's own, which its attempts share, their sockets open
//! and waiting. Its traces and failures are C's.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use curl_alloc::{OutOfMemory, TryArc, try_box};

use super::asyncs::Holder;
use super::connect::{
    ConnCx, ConnectError, DriveOptions, Found, Looked, Pending, ResolveDelay, SetupNames, Taken,
    family, family_queries, lookup_start, resolve_delay, say_waiting,
};
use super::dns::Answer;
use super::io::{
    AF_INET, AF_INET6, Events, Family, InterfaceAddress, ScopedIp, Socket, SocketOption, ipv6_scope,
};
use super::{Dialing, Peer};
use crate::components::Component;
use crate::conn::layer::LayerCalls as _;
use crate::error::ErrorKind;
use crate::options::LocalBind;
use crate::text::Text;
use crate::time::Instant;
use curl_os::error::ErrorText;

/// Why a socket's local end was not bound.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum BindFailed {
    /// The attempt fails as this says, its reason given.
    Failed(ErrorKind),
    /// What is bound to has no address of the family connected over:
    /// the attempt fails, and the next address is tried
    /// (`CURLE_UNSUPPORTED_PROTOCOL`, made `CURLE_COULDNT_CONNECT`).
    OtherFamily,
    OutOfMemory,
}

impl BindFailed {
    /// What the attempt fails with.
    pub(super) fn kind(&self) -> ErrorKind {
        match self {
            BindFailed::Failed(kind) => *kind,
            BindFailed::OtherFamily => ErrorKind::CouldntConnect,
            BindFailed::OutOfMemory => ErrorKind::OutOfMemory,
        }
    }
}

/// The port a host's name is resolved for, as C resolves it to bind.
const BIND_RESOLVE_PORT: u16 = 80;

/// What a socket is to be bound to, as it was made
/// (`cf_socket_bind_local_sa`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BindTo {
    /// To its port alone, if it has one: nothing is named, or an
    /// interface, by its name, which it is bound to.
    Port,
    /// To an address, in its IPv6 scope, 0 for none.
    Address(IpAddr, u32),
    /// To the address the setup's [`BindName`] stands for.
    Name,
}

/// The DNS filter resolving the host a setup's sockets are bound to, put
/// in below the first hop's as the first of them opens
/// (`Curl_dns_cf_add_addr_resolve`): none until then, and shared by every
/// attempt after. It lets nothing below it connect until the name has an
/// address, or never will (`cf_dns_ready_to_connect`); that it has none
/// is the attempts' failure, not the filter's (`cf_dns_vital_query`).
///
/// Held apart, as few setups have one.
#[derive(Debug, Default)]
pub(crate) struct BindName(Option<Box<Naming>>);

#[derive(Debug)]
struct Naming {
    /// The host, at port 80.
    peer: Peer,
    family: Family,
    stage: NameStage,
}

/// How far the name is.
#[derive(Debug)]
enum NameStage {
    /// The first hop's own name and port, whose filter answers for it:
    /// this has none.
    FirstHop,
    /// The filter is put in, not yet started.
    Asked,
    Going(Pending, ResolveDelay),
    Found(TryArc<Answer>),
    /// It has no address, as the resolve's failure says.
    Failed(ErrorKind),
}

/// What a look at a [`BindName`] came to.
#[derive(Debug)]
pub(crate) enum BindLook {
    /// What is below its filter may connect.
    Open,
    /// It may not yet; a while longer at most, up to then, once the name
    /// has an address.
    Shut(Option<Instant>),
    /// The name resolved just now, found so, and what is below may connect.
    Found(Found),
    /// The resolve failed just now, for its caller to say, and to name
    /// the failure ([`BindName::failed`]).
    Failed(ConnectError),
}

impl BindName {
    /// Whether it has a DNS filter of its own in the chain.
    pub(crate) fn has_filter(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|n| !matches!(n.stage, NameStage::FirstHop))
    }

    /// The peer and families of its filter, put in and not yet started.
    pub(crate) fn unstarted(&self) -> Option<(&Peer, Family)> {
        self.0
            .as_ref()
            .filter(|n| matches!(n.stage, NameStage::Asked))
            .map(|n| (&n.peer, n.family))
    }

    /// The host it resolves, with the port it is resolved for.
    pub(crate) fn peer(&self) -> Option<&Peer> {
        self.0.as_ref().map(|n| &n.peer)
    }

    /// What it resolved to, once it has.
    pub(crate) fn answer(&self) -> Option<&TryArc<Answer>> {
        match &self.0.as_ref()?.stage {
            NameStage::Found(answer) => Some(answer),
            _ => None,
        }
    }

    fn pending(&self) -> Option<&Pending> {
        match &self.0.as_ref()?.stage {
            NameStage::Going(p, _) => Some(p),
            _ => None,
        }
    }

    /// What its library waits on.
    pub(crate) fn wants(&self) -> impl Iterator<Item = (&dyn Socket, Events)> {
        self.pending()
            .map_or(&[][..], Pending::wants)
            .iter()
            .map(|(s, e)| (&**s, *e))
    }

    /// Whether its resolve goes on.
    pub(crate) fn going(&self) -> bool {
        self.pending().is_some()
    }

    /// Whether it goes on over DoH, its probes running.
    pub(crate) fn going_over_doh(&self) -> bool {
        self.pending().is_some_and(Pending::over_doh)
    }

    /// When its resolve wants to be looked at again, `left` the time it
    /// has.
    pub(crate) fn due(&self, now: Instant, left: std::time::Duration) -> Option<Instant> {
        self.pending()?.due(now, left)
    }

    /// Not wanted: its resolve let go of now, where C destroys it.
    pub(crate) fn end(&mut self) {
        if let Some(n) = self.0.as_deref_mut()
            && let NameStage::Going(..) = n.stage
        {
            n.stage = NameStage::Failed(ErrorKind::CouldntResolveHost);
        }
    }

    /// A resolve still going on, let go of as the chain connects.
    pub(super) fn into_pending(self) -> Option<Pending> {
        match self.0?.stage {
            NameStage::Going(p, _) => Some(p),
            _ => None,
        }
    }

    /// The resolve failed as `kind` says.
    pub(crate) fn failed(&mut self, kind: ErrorKind) {
        let n = self.0.as_deref_mut().expect("a name's resolve failed");
        n.stage = NameStage::Failed(kind);
    }

    /// A socket of a setup as `dialing` says is to be bound to `host`: its filter put in, unless an attempt before put it in
    /// or the first hop's is for the same name and port
    /// (`cf_dns_add_resolve`).
    fn ask(
        &mut self,
        cx: &mut dyn ConnCx,
        host: &[u8],
        dialing: Dialing<'_>,
    ) -> Result<(), BindFailed> {
        let route = dialing.route;
        let family = family(route.ip(), cx);
        cx.of_with(
            dialing.socket_component(),
            &[
                b"bind: resolving '",
                host,
                b"' type '",
                family_queries(family).as_bytes(),
                b"'",
            ],
        );
        if self.0.is_some() {
            return Ok(());
        }
        let oom = |OutOfMemory| BindFailed::OutOfMemory;
        let Some(peer) =
            Peer::create(route.origin.scheme(), host, BIND_RESOLVE_PORT).map_err(oom)?
        else {
            return Err(BindFailed::Failed(ErrorKind::UrlMalformat));
        };
        let stage = if peer.same_destination(route.destination()) {
            NameStage::FirstHop
        } else {
            NameStage::Asked
        };
        let naming = Naming {
            peer,
            family,
            stage,
        };
        self.0 = Some(try_box(naming).map_err(oom)?);
        if let Some((peer, family)) = self.unstarted() {
            filter_created(cx, family_queries(family), peer, dialing.transport());
        }
        Ok(())
    }

    /// Looked at, as its filter looks at its resolve in each call of the
    /// chain's connect, which starts it in the first (`cf_dns_connect`).
    pub(crate) fn look(&mut self, cx: &mut dyn ConnCx, setup: DriveOptions) -> BindLook {
        let Some(n) = self.0.as_deref_mut() else {
            return BindLook::Open;
        };
        let holder = Holder::Bind(cx.rank());
        let at = (n.peer.name(), n.peer.port());
        let (taken, mut delay) = match std::mem::replace(&mut n.stage, NameStage::Asked) {
            NameStage::Asked => {
                let taken = match lookup_start(at, n.family, cx, setup, true, holder) {
                    Ok(Looked::Found(answer, found)) => Taken::Done(Ok((answer, found))),
                    Ok(Looked::Pending(p)) => p.take_as_started(at, cx),
                    Err(e) => Taken::Done(Err(e)),
                };
                (taken, ResolveDelay::default())
            }
            NameStage::Going(p, delay) => (p.take(at, cx), delay),
            settled => {
                n.stage = settled;
                return BindLook::Open;
            }
        };
        let mut p = match taken {
            Taken::Done(Ok((answer, found))) => {
                cx.hold(holder);
                n.stage = NameStage::Found(answer);
                return BindLook::Found(found);
            }
            Taken::Done(Err(e)) => return BindLook::Failed(e),
            Taken::Waiting(p) => p,
        };
        let part = match p.partial() {
            Ok(part) => part.filter(|part| !part.addrs.is_empty()),
            Err(OutOfMemory) => return BindLook::Failed(ConnectError::OutOfMemory),
        };
        let look = match part {
            None => BindLook::Shut(None),
            Some(part) => {
                let now = cx.now();
                match delay.left(part.v6_answered, true, now, resolve_delay()) {
                    Some(left) => {
                        say_waiting(n.family, left, cx);
                        BindLook::Shut(Some(now.after(left)))
                    }
                    None => BindLook::Open,
                }
            }
        };
        n.stage = NameStage::Going(p, delay);
        look
    }
}

/// A DNS filter for `peer` asking `queries` is made (`cf_dns_add`,
/// `cf_dns_insert_after`).
pub(crate) fn filter_created(cx: &mut dyn ConnCx, queries: &str, peer: &Peer, transport: u8) {
    let head = Text::<48>::clipped(format_args!("[{queries}] created DNS filter for ")).0;
    let at = Text::<8>::clipped(format_args!(":{}", peer.port())).0;
    let tail = Text::<24>::clipped(format_args!(", transport={transport:x}")).0;
    cx.of_with(
        Component::Dns,
        &[head.bytes(), peer.name(), at.bytes(), tail.bytes()],
    );
}

/// What `socket`, about to connect to `remote`, is to be bound to, as
/// `bind` says, a host's name asked for in `names`: in `scope_id`, the
/// connection's IPv6 scope (0 for none), an interface's address is taken
/// (`cf_socket_bind_local_sa`).
pub(super) fn where_to_bind(
    cx: &mut dyn ConnCx,
    socket: &dyn Socket,
    remote: SocketAddr,
    bind: &LocalBind,
    scope_id: u32,
    dialing: Dialing<'_>,
    names: &mut SetupNames,
) -> Result<BindTo, BindFailed> {
    let Some(parts) = bind
        .interface
        .as_ref()
        .map(crate::options::Interface::parts)
    else {
        return Ok(BindTo::Port);
    };
    let (iface, host) = (parts.interface, parts.host);
    let (iface_in, host_in) = (parts.interface_named, parts.host_named);
    if iface.is_none() && host.is_none() {
        return Ok(BindTo::Port);
    }
    if iface.is_some_and(|name| name.len() >= 255) {
        return Err(BindFailed::Failed(ErrorKind::BadFunctionArgument));
    }
    // An interface bound to by name, unless a host is named too: not
    // allowed to most users, it fails then, and its address is looked
    // for instead. Only Linux has binding by name (`SO_BINDTODEVICE`), so
    // C looks for the address alone elsewhere.
    #[cfg(not(target_os = "linux"))]
    let (by_name, _unused): (Option<io::Error>, _) = (None, socket);
    #[cfg(target_os = "linux")]
    let mut by_name = None;
    #[cfg(target_os = "linux")]
    if let Some(name) = iface {
        match socket.bind_to_device(name) {
            Ok(()) if !host_in => {
                cx.info_with(&[b"socket successfully bound to interface '", name, b"'"]);
                return Ok(BindTo::Port);
            }
            Ok(()) => {}
            // Asked for with the host: the host's address alone would let
            // the connection leave by another interface.
            Err(error) if host_in => return Err(interface_failed(cx, name, &error)),
            Err(error) => by_name = Some(error),
        }
    }
    // Where none is bound to by its name, one named with a host must be
    // there at least.
    #[cfg(not(target_os = "linux"))]
    if let Some(name) = iface.filter(|_| host_in) {
        let v6 = remote.is_ipv6();
        let remote_scope = ipv6_scope(remote.ip());
        if let InterfaceAddress::NotFound(left) =
            cx.net().interface_address(name, v6, remote_scope, scope_id)
        {
            let error = io::Error::from_raw_os_error(left);
            return Err(interface_failed(cx, name, &error));
        }
    }
    if let Some(name) = iface.filter(|_| !host_in) {
        let v6 = remote.is_ipv6();
        let af = if v6 { AF_INET6 } else { AF_INET };
        let remote_scope = ipv6_scope(remote.ip());
        match cx.net().interface_address(name, v6, remote_scope, scope_id) {
            InterfaceAddress::NotFound(left) if iface_in => {
                // Not taken for a host's name. C says the error number
                // the lookup left: on Linux the failed bind by name's,
                // which the lookup leaves as it was. This reason replaces
                // any given before (`state.errorbuf` cleared).
                let error = by_name.unwrap_or_else(|| io::Error::from_raw_os_error(left));
                return Err(interface_failed(cx, name, &error));
            }
            InterfaceAddress::NotFound(_) => {}
            InterfaceAddress::OtherFamily => return Err(BindFailed::OtherFamily),
            InterfaceAddress::Found(ip, scope) => {
                let host = Text::<64>::clipped(format_args!("{ip}{}", Scope(scope))).0;
                let af = Text::<32>::clipped(format_args!(" using address family {af}")).0;
                cx.info_with(&[
                    b"Local Interface ",
                    name,
                    b" is ip ",
                    host.bytes(),
                    af.bytes(),
                ]);
                return Ok(BindTo::Address(ip, scope));
            }
        }
    }
    // Not an interface: a name or an address.
    let host = host.expect("what is no interface's is a host's");
    names.bind.ask(cx, host, dialing)?;
    Ok(BindTo::Name)
}

/// The interface `name` asked for cannot be bound to, for `error`.
fn interface_failed(cx: &mut dyn ConnCx, name: &[u8], error: &io::Error) -> BindFailed {
    cx.socket_failed(error);
    cx.reset_fail();
    let n = error.raw_os_error().unwrap_or(0);
    let n = Text::<32>::clipped(format_args!("' with errno {n}: ")).0;
    cx.fail_with(&[
        b"Could not bind to interface '",
        name,
        n.bytes(),
        ErrorText::of(error).as_bytes(),
    ]);
    BindFailed::Failed(ErrorKind::InterfaceFailed)
}

/// Bind `socket`, about to connect to `remote`, `to` what it is to be
/// bound to, a name's address as `names` have it or, for the first hop's
/// own, `first`, that hop's addresses; to the first port of `bind`'s range
/// that is free, past those `passed` over already. Whether it was
/// bound to an address or a port (`bits.bound`), not merely to an
/// interface by its name, or nothing; `None` while the name is still to
/// resolve.
pub(super) fn bind_local(
    cx: &mut dyn ConnCx,
    socket: &dyn Socket,
    remote: SocketAddr,
    (bind, passed): (&LocalBind, &mut u16),
    to: BindTo,
    (names, first): (&SetupNames, Option<&Answer>),
) -> Result<Option<bool>, BindFailed> {
    let v6 = remote.is_ipv6();
    let (ip, scope) = match to {
        BindTo::Port if bind.port == 0 => return Ok(Some(false)),
        BindTo::Port if v6 => (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        BindTo::Port => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        BindTo::Address(ip, scope) => (ip, scope),
        BindTo::Name => match name_s_address(cx, names, first, v6)? {
            Some(ip) => (ip, 0),
            None => return Ok(None),
        },
    };
    let mut at = match ip {
        IpAddr::V4(_) => SocketAddr::new(ip, 0),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, 0, 0, scope)),
    };
    // The port is left for the connect to choose, if it is to choose
    // one; C ignores whether the system takes this.
    match socket.set(SocketOption::BindAddressNoPort) {
        Ok(()) | Err(_) => {}
    }
    let error = loop {
        let port = bind.port + *passed;
        at.set_port(port);
        let error = match socket.bind(at) {
            Ok(()) => {
                cx.info(format_args!("Local port: {port}"));
                return Ok(Some(true));
            }
            Err(error) => error,
        };
        if error.kind() == io::ErrorKind::OutOfMemory {
            return Err(BindFailed::OutOfMemory);
        }
        if !next_port(bind, passed) {
            break error;
        }
        cx.info(format_args!(
            "Bind to local port {port} failed, trying next"
        ));
    };
    cx.socket_failed(&error);
    let n = error.raw_os_error().unwrap_or(0);
    let n = Text::<48>::clipped(format_args!("bind failed with errno {n}: ")).0;
    cx.fail_with(&[n.bytes(), ErrorText::of(&error).as_bytes()]);
    Err(BindFailed::Failed(ErrorKind::InterfaceFailed))
}

/// Pass over one more port of `bind`'s range, if there is one after the
/// `passed` ones and the one just found busy (`cf_socket_next_port`).
pub(super) fn next_port(bind: &LocalBind, passed: &mut u16) -> bool {
    let next = passed.checked_add(1).filter(|n| *n < bind.port_range);
    match next.filter(|n| bind.port.checked_add(*n).is_some()) {
        Some(n) => {
            *passed = n;
            true
        }
        None => false,
    }
}

/// The address the bind name stands for in the family connected over
/// (`cf_socket_bind_local_resolve`); `None` while it is still to resolve.
fn name_s_address(
    cx: &mut dyn ConnCx,
    names: &SetupNames,
    first: Option<&Answer>,
    v6: bool,
) -> Result<Option<IpAddr>, BindFailed> {
    let naming = names.bind.0.as_deref().expect("asked for as its socket");
    let name = naming.peer.name();
    let answer = match &naming.stage {
        NameStage::FirstHop if names.hop.going() => return Ok(None),
        NameStage::FirstHop => first,
        NameStage::Asked | NameStage::Going(..) => return Ok(None),
        NameStage::Found(answer) => Some(&**answer),
        NameStage::Failed(kind) => {
            let kind = match kind {
                ErrorKind::CouldntResolveHost => ErrorKind::InterfaceFailed,
                ErrorKind::OutOfMemory => return Err(BindFailed::OutOfMemory),
                kind => *kind,
            };
            let why = kind.message().as_bytes();
            cx.fail_with(&[b"Could not resolve bind name '", name, b"': ", why]);
            return Err(BindFailed::Failed(kind));
        }
    };
    let af = if v6 { AF_INET6 } else { AF_INET };
    let rest = Text::<48>::clipped(format_args!(":{}, family={af}, dns=1", naming.peer.port())).0;
    cx.of_with(
        Component::DnsFilter,
        &[b"get 0th result for ", name, rest.bytes()],
    );
    let ip = answer
        .into_iter()
        .flat_map(|a| a.addrs())
        .copied()
        .map(ScopedIp::ip)
        .find(|ip| ip.is_ipv6() == v6);
    let Some(ip) = ip else {
        let family = if v6 { "6" } else { "4" };
        cx.fail_with(&[
            b"bind name '",
            name,
            b"' has no address for ipv",
            family.as_bytes(),
        ]);
        return Err(BindFailed::OtherFamily);
    };
    let to = Text::<64>::clipped(format_args!("' resolved to '{ip}'")).0;
    cx.info_with(&[b"bind: '", name, to.bytes()]);
    Ok(Some(ip))
}

/// An IPv6 scope id as an address's text ends with it, `%N`, none for 0.
struct Scope(u32);

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            0 => Ok(()),
            n => write!(f, "%{n}"),
        }
    }
}
