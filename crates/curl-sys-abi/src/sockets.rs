//! The application's socket functions behind the core's socket handlers
//! (`CURLOPT_OPENSOCKETFUNCTION`, `CURLOPT_SOCKOPTFUNCTION`,
//! `CURLOPT_CLOSESOCKETFUNCTION` and their data, `lib/cf-socket.c`), and
//! its pre-request function, told of the connection a request goes over
//! (`CURLOPT_PREREQFUNCTION`), and its resolver-start function, told as a
//! resolve starts (`CURLOPT_RESOLVER_START_FUNCTION`).
//!
//! The opener and the configurer read the function and data the
//! application set at the moment they call, through the handle, as the
//! other adapters do. The closer is kept by each connection the handle
//! makes and may close its sockets after the handle is gone, so it holds
//! the function and data it was made with, as C copies them onto the
//! connection (url.c's `fclosesocket`).

#![allow(unsafe_code)]

use core::ffi::{c_int, c_uint, c_void};
use core::ptr::NonNull;
use std::io;
use std::net::SocketAddr;

use curl_alloc::{OutOfMemory, try_box};
use curl_core::conn::io::{Remote, Socket, SocketKey, SocketKind};
use curl_core::handler::{
    Configured, Handler, PrereqHandler, ResolveStartHandler, SocketCloser, SocketConfigurer,
    SocketOpener, SocketPurpose, SocketToSet,
};
use curl_core::multi::{Abort, TransferCx};
use curl_core::options::Options;
use curl_core::report::Ends;

use crate::callbacks::Adapter;
use crate::easy::ShimEasy;
use crate::ffi::{
    self, CURL_SOCKET_BAD, CURL_SOCKOPT_ALREADY_CONNECTED, CURL_SOCKOPT_OK, CURLSOCKTYPE_ACCEPT,
    CURLSOCKTYPE_IPCXN, curl_closesocket_callback, curl_opensocket_callback, curl_prereq_callback,
    curl_resolver_start_callback, curl_sockopt_callback,
};

/// The application's socket functions and data, as setopt left them.
#[derive(Clone, Copy)]
pub(crate) struct CSockets {
    pub(crate) open: curl_opensocket_callback,
    pub(crate) open_data: *mut c_void,
    pub(crate) sockopt: curl_sockopt_callback,
    pub(crate) sockopt_data: *mut c_void,
    pub(crate) close: curl_closesocket_callback,
    pub(crate) close_data: *mut c_void,
    pub(crate) prereq: curl_prereq_callback,
    pub(crate) prereq_data: *mut c_void,
    pub(crate) resolver_start: curl_resolver_start_callback,
    pub(crate) resolver_start_data: *mut c_void,
}

impl CSockets {
    /// None set, as a new handle has (`Curl_init_userdefined`).
    pub(crate) const NONE: CSockets = CSockets {
        open: None,
        open_data: core::ptr::null_mut(),
        sockopt: None,
        sockopt_data: core::ptr::null_mut(),
        close: None,
        close_data: core::ptr::null_mut(),
        prereq: None,
        prereq_data: core::ptr::null_mut(),
        resolver_start: None,
        resolver_start_data: core::ptr::null_mut(),
    };
}

/// The handlers for `c` in `options`: an opener and a configurer that
/// call through `easy` while the application has the function set, and
/// a closer holding the function and data now set.
pub(crate) fn sync(
    options: &mut Options,
    easy: NonNull<ShimEasy>,
    c: &CSockets,
) -> Result<(), OutOfMemory> {
    let none = c.open.is_none()
        && c.sockopt.is_none()
        && c.close.is_none()
        && c.prereq.is_none()
        && c.resolver_start.is_none();
    let Some(sockets) = (match options.sockets.made_mut() {
        Some(made) => Some(made),
        None if none => None,
        None => Some(options.sockets.make_mut()?),
    }) else {
        return Ok(());
    };
    let open = match c.open {
        Some(_) => Some(Handler::socket_opener(Adapter(easy))?),
        None => None,
    };
    let configure = match c.sockopt {
        Some(_) => Some(Handler::socket_configurer(Adapter(easy))?),
        None => None,
    };
    let close = match c.close {
        Some(f) => Some(Handler::socket_closer(CCloser {
            f,
            data: c.close_data,
        })?),
        None => None,
    };
    let prereq = match c.prereq {
        Some(_) => Some(Handler::prereq(Adapter(easy))?),
        None => None,
    };
    sockets.open = open;
    sockets.configure = configure;
    sockets.close = close;
    sockets.prereq = prereq;
    sockets.resolve_start = match c.resolver_start {
        Some(_) => Some(Handler::resolve_start(Adapter(easy))?),
        None => None,
    };
    Ok(())
}

/// What C hands an opener (`Curl_sockaddr_ex`): `curl_sockaddr`'s fields,
/// the address with room for any family.
#[repr(C)]
struct SockaddrEx {
    family: c_int,
    socktype: c_int,
    protocol: c_int,
    addrlen: c_uint,
    addr: sys::sockaddr_storage,
}

const _: () = assert!(core::mem::offset_of!(SockaddrEx, addr) == 16);

impl SockaddrEx {
    /// A socket of `kind` to `to`, as C asks the opener for one: a TCP
    /// stream or a UDP socket, close-on-exec where the system has it,
    /// never nonblocking (`cf_socket_open`, `Curl_sock_assign_addr`).
    fn inet(to: SocketAddr, kind: SocketKind) -> SockaddrEx {
        // SAFETY: all-zero bytes are a valid `sockaddr_storage`.
        let mut addr: sys::sockaddr_storage = unsafe { core::mem::zeroed() };
        let (family, len) = sys::write_inet(&mut addr, to);
        let (socktype, protocol) = match kind {
            SocketKind::Stream => (sys::SOCK_STREAM, sys::IPPROTO_TCP),
            SocketKind::Datagram => (sys::SOCK_DGRAM, sys::IPPROTO_UDP),
        };
        SockaddrEx {
            family,
            socktype: socktype | sys::SOCK_CLOEXEC,
            protocol,
            addrlen: c_uint::try_from(len).expect("an address's size fits"),
            addr,
        }
    }

    /// A Unix stream to the socket at `path`, or of the abstract name
    /// `path` if `abstract_name`, as C asks the opener for one
    /// (`Curl_unix2addr`): no protocol, and the address's length its
    /// path's and the terminator's, or the zero before the name and the
    /// name's, after the family.
    fn unix(path: &[u8], abstract_name: bool) -> SockaddrEx {
        // SAFETY: all-zero bytes are a valid `sockaddr_un`.
        let mut un: sys::sockaddr_un = unsafe { core::mem::zeroed() };
        un.sun_family = sys::AF_UNIX as sys::sa_family_t;
        let at = usize::from(abstract_name);
        // The setup refused a name of the room or longer (`UNIX_PATH_ROOM`):
        // a path takes its terminator, an abstract name its leading zero.
        assert!(path.len() < un.sun_path.len(), "a Unix path fits");
        for (to, &b) in un.sun_path[at..].iter_mut().zip(path) {
            *to = b as core::ffi::c_char;
        }
        let len = core::mem::offset_of!(sys::sockaddr_un, sun_path) + path.len() + 1;
        // SAFETY: all-zero bytes are a valid `sockaddr_storage`.
        let mut addr: sys::sockaddr_storage = unsafe { core::mem::zeroed() };
        // SAFETY: a `sockaddr_un` fits in the storage, which is aligned
        // for any address.
        unsafe { (&raw mut addr).cast::<sys::sockaddr_un>().write(un) };
        SockaddrEx {
            family: sys::AF_UNIX,
            socktype: sys::SOCK_STREAM | sys::SOCK_CLOEXEC,
            protocol: 0,
            addrlen: c_uint::try_from(len).expect("an address's size fits"),
            addr,
        }
    }

    /// The address as the opener left it, if it is one of TCP's
    /// families.
    fn read(&self) -> Option<SocketAddr> {
        sys::read_inet(&self.addr)
    }
}

/// The system's socket addresses and numbers, as its headers declare
/// them.
#[cfg(unix)]
mod sys {
    use core::ffi::c_int;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    #[cfg(target_os = "linux")]
    pub(super) use libc::SOCK_CLOEXEC;
    pub(super) use libc::{
        AF_UNIX, IPPROTO_TCP, IPPROTO_UDP, SOCK_DGRAM, SOCK_STREAM, sa_family_t, sockaddr_storage,
        sockaddr_un,
    };

    /// macOS's socket type has no close-on-exec flag, so C asks for none
    /// (`SOCK_CLOEXEC` is not defined) and sets it on the socket after.
    #[cfg(target_vendor = "apple")]
    pub(super) const SOCK_CLOEXEC: c_int = 0;

    /// Write `to` into `addr`; its family and length.
    pub(super) fn write_inet(addr: &mut sockaddr_storage, to: SocketAddr) -> (c_int, usize) {
        match to {
            SocketAddr::V4(v4) => {
                let sin = libc::sockaddr_in {
                    // Its length, as the resolver writes it on macOS.
                    #[cfg(target_vendor = "apple")]
                    sin_len: size_of::<libc::sockaddr_in>() as u8,
                    sin_family: libc::AF_INET as sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(*v4.ip()).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: a `sockaddr_in` fits in the storage, which is
                // aligned for any address.
                unsafe { (&raw mut *addr).cast::<libc::sockaddr_in>().write(sin) };
                (libc::AF_INET, size_of::<libc::sockaddr_in>())
            }
            SocketAddr::V6(v6) => {
                let sin6 = libc::sockaddr_in6 {
                    #[cfg(target_vendor = "apple")]
                    sin6_len: size_of::<libc::sockaddr_in6>() as u8,
                    sin6_family: libc::AF_INET6 as sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo().to_be(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: as above, for a `sockaddr_in6`.
                unsafe { (&raw mut *addr).cast::<libc::sockaddr_in6>().write(sin6) };
                (libc::AF_INET6, size_of::<libc::sockaddr_in6>())
            }
        }
    }

    /// The address in `addr`, if it is one of TCP's families.
    pub(super) fn read_inet(addr: &sockaddr_storage) -> Option<SocketAddr> {
        let p = (&raw const *addr).cast::<u8>();
        match c_int::from(addr.ss_family) {
            libc::AF_INET => {
                // SAFETY: the storage holds a `sockaddr_in` by its family,
                // and is aligned for one.
                let sin = unsafe { p.cast::<libc::sockaddr_in>().read() };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                Some(SocketAddr::V4(SocketAddrV4::new(
                    ip,
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 => {
                // SAFETY: as above, a `sockaddr_in6`.
                let sin6 = unsafe { p.cast::<libc::sockaddr_in6>().read() };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    u32::from_be(sin6.sin6_flowinfo),
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }
}

/// The system's socket addresses and numbers, as Winsock declares them.
/// A socket's type has no close-on-exec flag there, so C asks for none
/// (`SOCK_CLOEXEC` is not defined).
#[cfg(windows)]
mod sys {
    use core::ffi::c_int;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use windows_sys::Win32::Networking::WinSock as ws;

    pub(super) use ws::{ADDRESS_FAMILY as sa_family_t, SOCKADDR_STORAGE as sockaddr_storage};
    pub(super) use ws::{IPPROTO_TCP, IPPROTO_UDP, SOCK_DGRAM, SOCK_STREAM};

    /// `struct sockaddr_un` as Winsock's `afunix.h` declares it.
    pub(super) use ws::SOCKADDR_UN as sockaddr_un;

    pub(super) const AF_UNIX: c_int = ws::AF_UNIX as c_int;
    pub(super) const SOCK_CLOEXEC: c_int = 0;

    /// Write `to` into `addr`; its family and length.
    pub(super) fn write_inet(addr: &mut sockaddr_storage, to: SocketAddr) -> (c_int, usize) {
        match to {
            SocketAddr::V4(v4) => {
                let sin = ws::SOCKADDR_IN {
                    sin_family: ws::AF_INET,
                    sin_port: v4.port().to_be(),
                    sin_addr: ws::IN_ADDR {
                        S_un: ws::IN_ADDR_0 {
                            S_addr: u32::from(*v4.ip()).to_be(),
                        },
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: a `SOCKADDR_IN` fits in the storage, which is
                // aligned for any address.
                unsafe { (&raw mut *addr).cast::<ws::SOCKADDR_IN>().write(sin) };
                (c_int::from(ws::AF_INET), size_of::<ws::SOCKADDR_IN>())
            }
            SocketAddr::V6(v6) => {
                let sin6 = ws::SOCKADDR_IN6 {
                    sin6_family: ws::AF_INET6,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo().to_be(),
                    sin6_addr: ws::IN6_ADDR {
                        u: ws::IN6_ADDR_0 {
                            Byte: v6.ip().octets(),
                        },
                    },
                    Anonymous: ws::SOCKADDR_IN6_0 {
                        sin6_scope_id: v6.scope_id(),
                    },
                };
                // SAFETY: as above, for a `SOCKADDR_IN6`.
                unsafe { (&raw mut *addr).cast::<ws::SOCKADDR_IN6>().write(sin6) };
                (c_int::from(ws::AF_INET6), size_of::<ws::SOCKADDR_IN6>())
            }
        }
    }

    /// The address in `addr`, if it is one of TCP's families.
    pub(super) fn read_inet(addr: &sockaddr_storage) -> Option<SocketAddr> {
        let p = (&raw const *addr).cast::<u8>();
        if addr.ss_family == ws::AF_INET {
            // SAFETY: the storage holds a `SOCKADDR_IN` by its family, and
            // is aligned for one.
            let sin = unsafe { p.cast::<ws::SOCKADDR_IN>().read() };
            // SAFETY: every field of the union reads the same four bytes.
            let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
            Some(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sin.sin_port),
            )))
        } else if addr.ss_family == ws::AF_INET6 {
            // SAFETY: as above, a `SOCKADDR_IN6`.
            let sin6 = unsafe { p.cast::<ws::SOCKADDR_IN6>().read() };
            // SAFETY: as above, the sixteen bytes.
            let ip = unsafe { sin6.sin6_addr.u.Byte };
            // SAFETY: as above, the scope's four.
            let scope = unsafe { sin6.Anonymous.sin6_scope_id };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(ip),
                u16::from_be(sin6.sin6_port),
                u32::from_be(sin6.sin6_flowinfo),
                scope,
            )))
        } else {
            None
        }
    }
}

impl SocketOpener for Adapter {
    /// The descriptor the application's opener returns, owned from then
    /// on, and the address it may have changed; `CURL_SOCKET_BAD` with
    /// the error number it left (`socket_open`).
    fn open(
        &self,
        cx: &mut TransferCx<'_>,
        address: &mut Remote,
        kind: SocketKind,
    ) -> io::Result<Box<dyn Socket>> {
        let c = self.sockets();
        let Some(f) = c.open else {
            // Cleared since the transfer started: the system opens it,
            // as C does once its function is NULL.
            return curl_core::conn::io::open_kind(address, kind, false);
        };
        let mut ex = match address {
            Remote::Inet(to) => SockaddrEx::inet(*to, kind),
            Remote::Unix(to) => SockaddrEx::unix(to.path(), to.is_abstract()),
        };
        let fd = self.call(cx, || {
            // SAFETY: the application's opener takes its data, the
            // purpose and the address, which lives through the call with
            // room for any family.
            unsafe {
                f(
                    c.open_data,
                    CURLSOCKTYPE_IPCXN,
                    (&raw mut ex).cast::<ffi::curl_sockaddr>(),
                )
            }
        });
        if fd == CURL_SOCKET_BAD {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the opener hands the descriptor over, open, as its
        // contract says; nothing else closes it.
        let socket: Box<dyn Socket> = match kind {
            SocketKind::Stream => {
                // SAFETY: as above.
                try_box(unsafe { curl_core::conn::io::adopt(fd) }?)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?
            }
            SocketKind::Datagram => {
                // SAFETY: as above.
                try_box(unsafe { curl_core::conn::io::adopt_udp(fd) }?)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?
            }
        };
        // Ours to close from here on, which the memdump the application
        // opened it in must be told; its own closer tells it itself.
        #[cfg(feature = "debug-hooks")]
        if c.close.is_none() {
            crate::debug::socket_taken(fd);
        }
        // A Unix socket's address is not read back: it is connected to
        // as the options name it.
        if let (Remote::Inet(to), Some(changed)) = (&mut *address, ex.read()) {
            *to = changed;
        }
        Ok(socket)
    }
}

impl SocketConfigurer for Adapter {
    /// What the application's function answers: `CURL_SOCKOPT_OK`, the
    /// socket connected already, or anything else, a failure.
    fn configure(&self, cx: &mut TransferCx<'_>, socket: SocketToSet<'_>) -> Configured {
        let c = self.sockets();
        let Some(f) = c.sockopt else {
            return Configured::Ok;
        };
        let fd = socket.key().get();
        let purpose = match socket.purpose() {
            SocketPurpose::Connect => CURLSOCKTYPE_IPCXN,
            SocketPurpose::Accept => CURLSOCKTYPE_ACCEPT,
        };
        // SAFETY: the application's function takes its data, the socket
        // and the purpose.
        let answer = self.call(cx, || unsafe { f(c.sockopt_data, fd, purpose) });
        match answer {
            CURL_SOCKOPT_OK => Configured::Ok,
            CURL_SOCKOPT_ALREADY_CONNECTED => Configured::AlreadyConnected,
            _ => Configured::Abort,
        }
    }
}

impl PrereqHandler for Adapter {
    /// The ends as C hands them (`info.primary`): each address as text,
    /// cut to what C's buffer holds, a Unix socket's path for its peer
    /// and nothing for its local end; a port of 0 where there is none.
    /// Anything but `CURL_PREREQFUNC_OK` aborts.
    fn prereq(&self, cx: &mut TransferCx<'_>, ends: Option<&Ends>) -> Result<(), Abort> {
        let c = self.sockets();
        let Some(f) = c.prereq else {
            return Ok(());
        };
        let (mut remote, mut local) = (IpText::new(), IpText::new());
        let (mut remote_port, mut local_port) = (0, 0);
        if let Some(ends) = ends {
            match &ends.remote {
                Remote::Inet(to) => {
                    remote.ip(to.ip());
                    remote_port = c_int::from(to.port());
                }
                unix @ Remote::Unix(_) => remote.bytes(unix.unix_path().unwrap_or_default()),
            }
            if let (Remote::Inet(_), Some(from)) = (&ends.remote, ends.local) {
                local.ip(from.ip());
                local_port = c_int::from(from.port());
            }
        }
        let (remote, local) = (remote.as_mut_ptr(), local.as_mut_ptr());
        // SAFETY: the application's function takes its data, the two
        // addresses as C strings, which live through the call, and the
        // ports.
        let answer = self.call(cx, || unsafe {
            f(c.prereq_data, remote, local, remote_port, local_port)
        });
        match answer {
            ffi::CURL_PREREQFUNC_OK => Ok(()),
            _ => Err(Abort),
        }
    }
}

impl ResolveStartHandler for Adapter {
    /// The resolver state handed over is NULL: C's c-ares build hands the
    /// application its c-ares channel, which here is the resolver crate's
    /// own (`DIVERGENCE.md`, "The resolver-start callback is given no
    /// resolver state"). Anything but 0 aborts.
    fn resolve_starts(&self, cx: &mut TransferCx<'_>) -> Result<(), Abort> {
        let c = self.sockets();
        let Some(f) = c.resolver_start else {
            return Ok(());
        };
        let null = core::ptr::null_mut();
        // SAFETY: the application's function takes the resolver's state
        // and a reserved pointer, both NULL here, and its data.
        match self.call(cx, || unsafe { f(null, null, c.resolver_start_data) }) {
            0 => Ok(()),
            _ => Err(Abort),
        }
    }
}

/// An address as C keeps it for its callbacks: text cut to
/// `MAX_IPADR_LEN` with its NUL, on the stack.
struct IpText {
    buf: [u8; IpText::MAX],
    len: usize,
}

impl IpText {
    /// `MAX_IPADR_LEN`: the longest IPv6 text and its NUL.
    const MAX: usize = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255".len() + 1;

    fn new() -> IpText {
        IpText {
            buf: [0; IpText::MAX],
            len: 0,
        }
    }

    fn ip(&mut self, ip: std::net::IpAddr) {
        use std::fmt::Write as _;
        // Within the buffer, as every address's text is.
        write!(self, "{ip}").expect("an address fits");
    }

    /// `bytes`, which the core has cut as C's `msnprintf` cuts them
    /// (`Remote::unix_path`).
    fn bytes(&mut self, bytes: &[u8]) {
        let n = bytes.len();
        assert!(n < IpText::MAX, "an address's text fits C's buffer");
        self.buf[..n].copy_from_slice(bytes);
        self.len = n;
    }

    fn as_mut_ptr(&mut self) -> *mut core::ffi::c_char {
        self.buf[self.len] = 0;
        self.buf.as_mut_ptr().cast()
    }
}

impl std::fmt::Write for IpText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        if end >= IpText::MAX {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

impl Adapter {
    fn sockets(&self) -> CSockets {
        self.easy().sockets()
    }
}

/// The application's closer, as it was when a connection was made.
struct CCloser {
    f: unsafe extern "C" fn(*mut c_void, ffi::curl_socket_t) -> c_int,
    data: *mut c_void,
}

// SAFETY: the function and data are the application's, which C calls
// from whichever thread closes the connection, as here.
unsafe impl Send for CCloser {}
// SAFETY: as for `Send`; the closer holds nothing of its own to share.
unsafe impl Sync for CCloser {}

impl SocketCloser for CCloser {
    /// Its answer is not asked, as C ignores it (`socket_close`).
    fn close(&self, socket: SocketKey) {
        // SAFETY: the application's closer takes its data and the
        // descriptor it now owns.
        unsafe { (self.f)(self.data, socket.get()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pre-request function is handed each address as C keeps it:
    /// the longest IPv6 text whole, a Unix path cut to fit, each ended.
    #[test]
    fn an_address_is_handed_to_the_pre_request_function_as_c_keeps_it() {
        let read = |t: &mut IpText| {
            // SAFETY: the pointer is to the text, which it ends.
            unsafe { core::ffi::CStr::from_ptr(t.as_mut_ptr()) }
                .to_bytes()
                .to_vec()
        };
        let mut t = IpText::new();
        assert_eq!(read(&mut t), b"");
        let longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
        t.ip(longest.parse().unwrap());
        assert_eq!(read(&mut t), b"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
        let mut t = IpText::new();
        t.ip("::ffff:255.255.255.255".parse().unwrap());
        assert_eq!(read(&mut t), b"::ffff:255.255.255.255");
        let mut t = IpText::new();
        t.bytes(&[b'p'; 45]);
        assert_eq!(read(&mut t), [b'p'; 45]);
    }

    /// A text longer than C's buffer is a core that did not cut a Unix
    /// path as C does: it is not handed on cut again here.
    #[test]
    #[should_panic(expected = "an address's text fits C's buffer")]
    fn an_address_too_long_for_c_s_buffer_is_a_bug() {
        IpText::new().bytes(&[b'p'; 46]);
    }

    /// An opener is asked for a TCP stream or, for QUIC, a UDP socket, as
    /// C asks (`Curl_sock_assign_addr` by the transport).
    #[test]
    fn an_opener_is_asked_for_the_socket_the_transport_needs() {
        let to: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let stream = SockaddrEx::inet(to, SocketKind::Stream);
        assert_eq!(
            (stream.family, stream.socktype, stream.protocol),
            (
                curl_core::conn::io::AF_INET,
                sys::SOCK_STREAM | sys::SOCK_CLOEXEC,
                sys::IPPROTO_TCP
            )
        );
        let dgram = SockaddrEx::inet(to, SocketKind::Datagram);
        assert_eq!(
            (dgram.family, dgram.socktype, dgram.protocol),
            (
                curl_core::conn::io::AF_INET,
                sys::SOCK_DGRAM | sys::SOCK_CLOEXEC,
                sys::IPPROTO_UDP
            )
        );
        assert_eq!(dgram.read(), Some(to));
    }

    /// An opener is handed a Unix socket's address as C hands it
    /// (`Curl_unix2addr`): no protocol, the path and its terminator, or a
    /// zero and the abstract name, and the length after the family.
    #[test]
    fn a_unix_address_is_handed_over_as_c_hands_it() {
        let at = core::mem::offset_of!(sys::sockaddr_un, sun_path);
        let path = SockaddrEx::unix(b"/tmp/s46.sock", false);
        assert_eq!(
            (path.family, path.protocol, path.addrlen as usize),
            (sys::AF_UNIX, 0, at + 14)
        );
        assert_eq!(path.socktype, sys::SOCK_STREAM | sys::SOCK_CLOEXEC);
        let abs = SockaddrEx::unix(b"s46abs", true);
        assert_eq!(abs.addrlen as usize, at + 7);
        // SAFETY: the storage holds the `sockaddr_un` written.
        let un = unsafe { (&raw const abs.addr).cast::<sys::sockaddr_un>().read() };
        #[allow(
            clippy::unnecessary_cast,
            reason = "`c_char` is signed on some targets"
        )]
        let name: Vec<u8> = un.sun_path[..8].iter().map(|&c| c as u8).collect();
        assert_eq!(name, b"\0s46abs\0");
        assert_eq!(abs.read(), None, "not read back as TCP's");
    }

    /// An abstract name as long as the setup lets through, one short of
    /// the room, fills it: the zero before it and the name, as C's
    /// `Curl_unix2addr` writes it, never an abort.
    #[test]
    fn the_longest_abstract_name_fills_the_address() {
        // SAFETY: all-zero bytes are a valid `sockaddr_un`.
        let room = unsafe { core::mem::zeroed::<sys::sockaddr_un>() }
            .sun_path
            .len();
        let name = vec![b'n'; room - 1];
        let abs = SockaddrEx::unix(&name, true);
        let at = core::mem::offset_of!(sys::sockaddr_un, sun_path);
        assert_eq!(abs.addrlen as usize, at + room);
        // SAFETY: the storage holds the `sockaddr_un` written.
        let un = unsafe { (&raw const abs.addr).cast::<sys::sockaddr_un>().read() };
        assert_eq!(un.sun_path[0], 0);
        assert!(
            un.sun_path[1..]
                .iter()
                .all(|&c| c == b'n' as core::ffi::c_char)
        );
        // And a path as long, with its terminator.
        let path = SockaddrEx::unix(&name, false);
        assert_eq!(path.addrlen as usize, at + room);
    }
}
