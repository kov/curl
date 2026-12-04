//! Names resolved to addresses by the system's resolver (`getaddrinfo`),
//! as C's synchronous resolver asks it (`lib/vdns/hostip4.c`,
//! `hostip6.c`): blocking until it answers, its addresses in the order it
//! gives them, each once. On Windows it is Winsock's, which must be
//! started (`net::Winsock`).

#![allow(unsafe_code)]

use std::ffi::CString;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::ptr;

use curl_alloc::{OutOfMemory, TryVec as _};

/// Which addresses to ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Any,
    V4,
    V6,
}

/// Why a name gave no addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No such name (`EAI_NONAME`).
    NotFound,
    /// The name has no addresses of the family asked for (`EAI_NODATA`).
    NoData,
    /// The resolver could not answer now (`EAI_AGAIN`).
    Again,
    OutOfMemory,
    /// Any other way it failed.
    Failed,
}

impl From<OutOfMemory> for Failure {
    fn from(OutOfMemory: OutOfMemory) -> Self {
        Failure::OutOfMemory
    }
}

/// An address a name was found to have: an IPv4 one, or an IPv6 one with
/// the scope (the interface's index) the resolver gave it, if any, as
/// `sin6_scope_id` carries it beside the address. An IPv4 address has no
/// scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScopedIp {
    V4(Ipv4Addr),
    V6(Ipv6Addr, Option<NonZeroU32>),
}

impl ScopedIp {
    /// The address, without its scope.
    pub fn ip(self) -> IpAddr {
        match self {
            ScopedIp::V4(v4) => IpAddr::V4(v4),
            ScopedIp::V6(v6, _) => IpAddr::V6(v6),
        }
    }

    /// The scope the resolver gave an IPv6 address; none for IPv4.
    pub fn scope(self) -> Option<NonZeroU32> {
        match self {
            ScopedIp::V4(_) => None,
            ScopedIp::V6(_, scope) => scope,
        }
    }

    pub fn is_ipv6(self) -> bool {
        matches!(self, ScopedIp::V6(..))
    }

    pub fn is_ipv4(self) -> bool {
        matches!(self, ScopedIp::V4(_))
    }
}

/// An address with no scope, as one not from the system's resolver has.
impl From<IpAddr> for ScopedIp {
    fn from(ip: IpAddr) -> ScopedIp {
        match ip {
            IpAddr::V4(v4) => ScopedIp::V4(v4),
            IpAddr::V6(v6) => ScopedIp::V6(v6, None),
        }
    }
}

/// The addresses of `name`, of `family`, each once: the same address in
/// two scopes is two.
#[cfg(unix)]
pub fn lookup(name: &[u8], family: Family) -> Result<Vec<ScopedIp>, Failure> {
    let mut text = Vec::new();
    text.try_reserve_exact(name.len() + 1)
        .map_err(|_| Failure::OutOfMemory)?;
    text.try_extend_from_slice(name)?;
    text.try_push(0)?;
    // A name with a zero byte in it is no name.
    let text = CString::from_vec_with_nul(text).map_err(|_| Failure::NotFound)?;
    // SAFETY: `addrinfo` is plain data, for which all zeroes is the empty
    // hint `getaddrinfo` expects in the fields not set.
    let mut hints: libc::addrinfo = unsafe { mem::zeroed() };
    hints.ai_family = match family {
        Family::Any => libc::AF_UNSPEC,
        Family::V4 => libc::AF_INET,
        Family::V6 => libc::AF_INET6,
    };
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut first: *mut libc::addrinfo = ptr::null_mut();
    // SAFETY: `text` is a C string and `hints` an addrinfo, both alive
    // through the call; `first` is where it writes the list.
    let rc =
        unsafe { libc::getaddrinfo(text.as_ptr(), ptr::null(), &raw const hints, &raw mut first) };
    if rc != 0 {
        return Err(failure(rc));
    }
    let list = List(first);
    let mut addrs: Vec<ScopedIp> = Vec::new();
    let mut at = list.0;
    while !at.is_null() {
        // SAFETY: a node of the list `getaddrinfo` made, which `list`
        // keeps until it is dropped.
        let node = unsafe { &*at };
        if let Some(ip) = address(node)
            && !addrs.contains(&ip)
        {
            addrs.try_push(ip)?;
        }
        at = node.ai_next;
    }
    Ok(addrs)
}

/// What a failure `getaddrinfo` returned says. Only no such name and no
/// such data are answers (as C's `gai_negative` tells them apart), which
/// the caller keeps; the resolver failing now is not.
#[cfg(unix)]
fn failure(rc: libc::c_int) -> Failure {
    match rc {
        libc::EAI_NONAME => Failure::NotFound,
        libc::EAI_NODATA => Failure::NoData,
        libc::EAI_AGAIN => Failure::Again,
        libc::EAI_MEMORY => Failure::OutOfMemory,
        _ => Failure::Failed,
    }
}

/// The address a node holds, with its scope, if of a family known here.
#[cfg(unix)]
fn address(node: &libc::addrinfo) -> Option<ScopedIp> {
    let len = usize::try_from(node.ai_addrlen).ok()?;
    if node.ai_addr.is_null() {
        return None;
    }
    match node.ai_family {
        libc::AF_INET if len >= mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: an AF_INET address of a sockaddr_in's length, which
            // the list keeps; read unaligned, as nothing promises more.
            let sin = unsafe { ptr::read_unaligned(node.ai_addr.cast::<libc::sockaddr_in>()) };
            Some(ScopedIp::V4(Ipv4Addr::from(u32::from_be(
                sin.sin_addr.s_addr,
            ))))
        }
        libc::AF_INET6 if len >= mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: as above, for AF_INET6 and a sockaddr_in6.
            let sin6 = unsafe { ptr::read_unaligned(node.ai_addr.cast::<libc::sockaddr_in6>()) };
            Some(ScopedIp::V6(
                Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                NonZeroU32::new(sin6.sin6_scope_id),
            ))
        }
        _ => None,
    }
}

/// The list `getaddrinfo` made, freed once.
#[cfg(unix)]
struct List(*mut libc::addrinfo);

#[cfg(unix)]
impl Drop for List {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the list `getaddrinfo` returned, freed only here.
            unsafe { libc::freeaddrinfo(self.0) };
        }
    }
}

#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock as ws;

/// The addresses of `name`, of `family`, as Winsock's `getaddrinfo`
/// gives them, in the ANSI code page C hands it the name in.
#[cfg(windows)]
pub fn lookup(name: &[u8], family: Family) -> Result<Vec<ScopedIp>, Failure> {
    let mut text = Vec::new();
    text.try_reserve_exact(name.len() + 1)
        .map_err(|_| Failure::OutOfMemory)?;
    text.try_extend_from_slice(name)?;
    text.try_push(0)?;
    // A name with a zero byte in it is no name.
    let text = CString::from_vec_with_nul(text).map_err(|_| Failure::NotFound)?;
    // SAFETY: `ADDRINFOA` is plain data, for which all zeroes is the
    // empty hint `getaddrinfo` expects in the fields not set.
    let mut hints: ws::ADDRINFOA = unsafe { mem::zeroed() };
    hints.ai_family = i32::from(match family {
        Family::Any => ws::AF_UNSPEC,
        Family::V4 => ws::AF_INET,
        Family::V6 => ws::AF_INET6,
    });
    hints.ai_socktype = ws::SOCK_STREAM;
    let mut first: *mut ws::ADDRINFOA = ptr::null_mut();
    // SAFETY: `text` is a C string and `hints` an addrinfo, both alive
    // through the call; `first` is where it writes the list.
    let rc = unsafe {
        ws::getaddrinfo(
            text.as_ptr().cast(),
            ptr::null(),
            &raw const hints,
            &raw mut first,
        )
    };
    if rc != 0 {
        return Err(failure(rc));
    }
    let list = List(first);
    let mut addrs: Vec<ScopedIp> = Vec::new();
    let mut at = list.0;
    while !at.is_null() {
        // SAFETY: a node of the list `getaddrinfo` made, which `list`
        // keeps until it is dropped.
        let node = unsafe { &*at };
        if let Some(ip) = address(node)
            && !addrs.contains(&ip)
        {
            addrs.try_push(ip)?;
        }
        at = node.ai_next;
    }
    Ok(addrs)
}

/// What a failure `getaddrinfo` returned says. Winsock's `EAI_NODATA` is
/// its `EAI_NONAME` (`WSAHOST_NOT_FOUND`), so a name is either found or
/// not, as C's `gai_negative` tells them there; the resolver failing now
/// (`WSATRY_AGAIN`) is no answer.
#[cfg(windows)]
fn failure(rc: i32) -> Failure {
    match rc {
        ws::WSAHOST_NOT_FOUND => Failure::NotFound,
        ws::WSATRY_AGAIN => Failure::Again,
        ws::WSA_NOT_ENOUGH_MEMORY => Failure::OutOfMemory,
        _ => Failure::Failed,
    }
}

/// The address a node holds, with its scope, if of a family known here.
#[cfg(windows)]
fn address(node: &ws::ADDRINFOA) -> Option<ScopedIp> {
    if node.ai_addr.is_null() {
        return None;
    }
    let family = u16::try_from(node.ai_family).ok()?;
    if family == ws::AF_INET && node.ai_addrlen >= mem::size_of::<ws::SOCKADDR_IN>() {
        // SAFETY: an AF_INET address of a SOCKADDR_IN's length, which the
        // list keeps; read unaligned, as nothing promises more.
        let sin = unsafe { ptr::read_unaligned(node.ai_addr.cast::<ws::SOCKADDR_IN>()) };
        // SAFETY: every field of the union is a reading of the same four
        // bytes.
        let raw = unsafe { sin.sin_addr.S_un.S_addr };
        Some(ScopedIp::V4(Ipv4Addr::from(u32::from_be(raw))))
    } else if family == ws::AF_INET6 && node.ai_addrlen >= mem::size_of::<ws::SOCKADDR_IN6>() {
        // SAFETY: as above, for AF_INET6 and a SOCKADDR_IN6.
        let sin6 = unsafe { ptr::read_unaligned(node.ai_addr.cast::<ws::SOCKADDR_IN6>()) };
        // SAFETY: as above, the sixteen bytes.
        let bytes = unsafe { sin6.sin6_addr.u.Byte };
        // SAFETY: every field of the union is a reading of the same four
        // bytes of the scope, its plain number among them.
        let scope = unsafe { sin6.Anonymous.sin6_scope_id };
        Some(ScopedIp::V6(Ipv6Addr::from(bytes), NonZeroU32::new(scope)))
    } else {
        None
    }
}

/// The list `getaddrinfo` made, freed once.
#[cfg(windows)]
struct List(*mut ws::ADDRINFOA);

#[cfg(windows)]
impl Drop for List {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the list `getaddrinfo` returned, freed only here.
            unsafe { ws::freeaddrinfo(self.0) };
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// The loopback names resolve, by family as asked; a name that cannot
    /// exist does not, nor one with a zero byte in it.
    #[test]
    fn looks_up_names_as_the_system_knows_them() {
        std::mem::forget(crate::net::Winsock::start().unwrap());
        let v4 = lookup(b"127.0.0.1", Family::Any).unwrap();
        assert_eq!(v4, [ScopedIp::V4(Ipv4Addr::LOCALHOST)]);
        let v6 = lookup(b"::1", Family::V6).unwrap();
        assert_eq!(v6, [ScopedIp::V6(Ipv6Addr::LOCALHOST, None)]);
        assert!(lookup(b"::1", Family::V4).is_err());
        let localhost = lookup(b"localhost", Family::V4).unwrap();
        assert!(localhost.iter().all(|a| a.is_ipv4()), "{localhost:?}");
        assert!(!localhost.is_empty());
        assert_eq!(
            lookup(b"nonexist.invalid", Family::Any),
            Err(Failure::NotFound)
        );
        assert_eq!(lookup(b"bad\0name", Family::Any), Err(Failure::NotFound));
    }

    /// Each of `getaddrinfo`'s failures says what it means.
    #[test]
    fn failures_say_why() {
        for (rc, why) in [
            (ws::WSAHOST_NOT_FOUND, Failure::NotFound),
            (ws::WSATRY_AGAIN, Failure::Again),
            (ws::WSA_NOT_ENOUGH_MEMORY, Failure::OutOfMemory),
            (ws::WSANO_RECOVERY, Failure::Failed),
            (ws::WSANO_DATA, Failure::Failed),
            (ws::WSANOTINITIALISED, Failure::Failed),
        ] {
            assert_eq!(failure(rc), why, "{rc}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The loopback names resolve, by family as asked; a name that cannot
    /// exist does not.
    #[test]
    #[cfg_attr(miri, ignore = "Miri's getaddrinfo takes no family")]
    fn looks_up_names_as_the_system_knows_them() {
        let v4 = lookup(b"127.0.0.1", Family::Any).unwrap();
        assert_eq!(v4, [ScopedIp::V4(Ipv4Addr::LOCALHOST)]);
        let v6 = lookup(b"::1", Family::V6).unwrap();
        assert_eq!(v6, [ScopedIp::V6(Ipv6Addr::LOCALHOST, None)]);
        assert!(lookup(b"::1", Family::V4).is_err());
        let localhost = lookup(b"localhost", Family::V4).unwrap();
        assert!(localhost.iter().all(|a| a.is_ipv4()), "{localhost:?}");
        assert!(!localhost.is_empty());
        let mut seen = localhost.clone();
        seen.dedup();
        assert_eq!(seen, localhost, "each once");
        assert!(lookup(b"nonexist.invalid", Family::Any).is_err());
        assert_eq!(lookup(b"bad\0name", Family::Any), Err(Failure::NotFound));
        assert!(lookup(b"", Family::Any).is_err());
    }

    /// A numeric link-local address in a scope is found in that scope,
    /// as `getaddrinfo` reads it from the text after the `%`; the same
    /// address in another scope is another address.
    #[test]
    #[cfg_attr(miri, ignore = "Miri's getaddrinfo takes no family")]
    fn an_address_keeps_the_scope_it_is_found_in() {
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let one = lookup(b"fe80::1%1", Family::V6).unwrap();
        assert_eq!(one, [ScopedIp::V6(link_local, NonZeroU32::new(1))]);
        assert_eq!(one[0].scope(), NonZeroU32::new(1));
        assert_eq!(one[0].ip(), IpAddr::V6(link_local));
        let none = lookup(b"fe80::1", Family::V6).unwrap();
        assert_eq!(none, [ScopedIp::V6(link_local, None)]);
        assert_ne!(one, none);
    }

    /// An address from elsewhere has no scope, and an IPv4 one never has.
    #[test]
    fn an_address_from_elsewhere_has_no_scope() {
        let v4 = ScopedIp::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            (v4.ip(), v4.scope()),
            (IpAddr::V4(Ipv4Addr::LOCALHOST), None)
        );
        assert!(v4.is_ipv4() && !v4.is_ipv6());
        let v6 = ScopedIp::from(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(v6, ScopedIp::V6(Ipv6Addr::LOCALHOST, None));
        assert!(v6.is_ipv6() && !v6.is_ipv4());
    }

    /// Each of `getaddrinfo`'s failures says what it means.
    #[test]
    fn failures_say_why() {
        for (rc, why) in [
            (libc::EAI_NONAME, Failure::NotFound),
            (libc::EAI_NODATA, Failure::NoData),
            (libc::EAI_AGAIN, Failure::Again),
            (libc::EAI_MEMORY, Failure::OutOfMemory),
            (libc::EAI_FAIL, Failure::Failed),
            (libc::EAI_SYSTEM, Failure::Failed),
        ] {
            assert_eq!(failure(rc), why, "{rc}");
        }
    }

    /// A node's address is read only when it is as long as its family's;
    /// an IPv6 one's scope with it.
    #[test]
    fn a_short_address_is_none() {
        let mut sin = libc::sockaddr_in {
            #[cfg(target_vendor = "apple")]
            sin_len: 0,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::new(192, 0, 2, 1)).to_be(),
            },
            sin_zero: [0; 8],
        };
        let mut sin6 = libc::sockaddr_in6 {
            #[cfg(target_vendor = "apple")]
            sin6_len: 0,
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: Ipv6Addr::LOCALHOST.octets(),
            },
            sin6_scope_id: 0,
        };
        let node = |family, addr: *mut libc::sockaddr, len: usize| libc::addrinfo {
            ai_flags: 0,
            ai_family: family,
            ai_socktype: libc::SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: libc::socklen_t::try_from(len).unwrap(),
            ai_addr: addr,
            ai_canonname: ptr::null_mut(),
            ai_next: ptr::null_mut(),
        };
        let v4 = (&raw mut sin).cast::<libc::sockaddr>();
        let v6 = (&raw mut sin6).cast::<libc::sockaddr>();
        let (len4, len6) = (
            mem::size_of::<libc::sockaddr_in>(),
            mem::size_of::<libc::sockaddr_in6>(),
        );
        assert_eq!(
            address(&node(libc::AF_INET, v4, len4)),
            Some(ScopedIp::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(address(&node(libc::AF_INET, v4, len4 - 1)), None);
        assert_eq!(
            address(&node(libc::AF_INET6, v6, len6)),
            Some(ScopedIp::V6(Ipv6Addr::LOCALHOST, None))
        );
        let mut scoped = libc::sockaddr_in6 {
            sin6_scope_id: 7,
            ..sin6
        };
        let scoped = (&raw mut scoped).cast::<libc::sockaddr>();
        assert_eq!(
            address(&node(libc::AF_INET6, scoped, len6)),
            Some(ScopedIp::V6(Ipv6Addr::LOCALHOST, NonZeroU32::new(7))),
            "the scope is the address's"
        );
        assert_eq!(address(&node(libc::AF_INET6, v6, len6 - 1)), None);
        assert_eq!(address(&node(libc::AF_INET, ptr::null_mut(), len4)), None);
        assert_eq!(address(&node(libc::AF_UNIX, v6, len6)), None);
    }
}
