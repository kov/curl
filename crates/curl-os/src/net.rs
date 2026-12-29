//! Nonblocking TCP and UDP sockets (`lib/cf-socket.c`). Opening, setting
//! and connecting are system calls of their own, in C's order; everything
//! after goes through a std `TcpStream`, which already sends with
//! `MSG_NOSIGNAL`, or a std `UdpSocket`, one datagram a call. A receive or
//! send a signal interrupts would block, as C reads `EINTR` there; a
//! connect it interrupts failed.
//!
//! On Windows the same calls are Winsock's, which [`Winsock`] starts, as
//! C makes them under `USE_WINSOCK`: what Linux alone has (binding to a
//! device, the interfaces' list, segmented sends and batched receives,
//! QUIC's options) C does without there, and so does this.
//!
//! On macOS they are the BSD calls C makes there: a socket opened without
//! `SOCK_CLOEXEC` or `SOCK_NONBLOCK`, then told not to raise `SIGPIPE`
//! (`SO_NOSIGPIPE`, which std's sends there rely on in place of
//! `MSG_NOSIGNAL`) and made close-on-exec with `fcntl`; a fast-open
//! connect made with `connectx`; and of what Linux alone has, what C does
//! without there.

#![allow(unsafe_code)]

use std::io::{self, Read as _, Write as _};
use std::mem::ManuallyDrop;
#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, UdpSocket as StdUdpSocket};
use std::num::{NonZeroU32, NonZeroUsize};
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};

#[cfg(unix)]
use crate::socket::BorrowedSocket;

/// How a connect started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connect {
    /// Connected already, as happens on loopback.
    Done,
    /// Under way: the socket polls writable once it is decided, and
    /// [`TcpSocket::take_error`] then says how.
    InProgress,
}

/// What a receive got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recv {
    Data(NonZeroUsize),
    /// The peer closed its side.
    Eof,
    WouldBlock,
}

/// What a send took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Bytes(NonZeroUsize),
    WouldBlock,
}

/// A TCP socket: opened, then connecting or connected.
#[derive(Debug)]
pub struct TcpSocket(TcpStream, FastOpen);

/// Whether a socket's connect is to be made with TCP Fast Open. On
/// macOS it is the connect's to say (`connectx`), so the socket holds it
/// until then; elsewhere the option is set on the socket, and holds
/// nothing.
#[cfg(target_vendor = "apple")]
type FastOpen = std::sync::atomic::AtomicBool;
#[cfg(not(target_vendor = "apple"))]
type FastOpen = ();

/// Receive into `buf`, which must not be empty, on a stream socket a
/// library was lent, as [`TcpSocket::recv`] does on its own.
pub fn recv_on(socket: BorrowedSocket<'_>, buf: &mut [u8]) -> io::Result<Recv> {
    assert!(!buf.is_empty(), "a receive needs room");
    let socket = crate::socket::raw(socket);
    // SAFETY: the socket is open while it is borrowed, and is not closed
    // here, as the stream is never dropped.
    #[cfg(unix)]
    let stream = unsafe { TcpStream::from_raw_fd(socket) };
    // SAFETY: as above.
    #[cfg(windows)]
    let stream = unsafe { std::os::windows::io::FromRawSocket::from_raw_socket(socket) };
    let stream: ManuallyDrop<TcpStream> = ManuallyDrop::new(stream);
    received((&*stream).read(buf))
}

impl TcpSocket {
    fn new(stream: TcpStream) -> TcpSocket {
        #[cfg(target_vendor = "apple")]
        let fast_open = FastOpen::new(false);
        #[cfg(not(target_vendor = "apple"))]
        let fast_open = ();
        TcpSocket(stream, fast_open)
    }
}

/// The protocol a stream socket speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// `IPPROTO_TCP`, as curl opens its sockets.
    Tcp,
    /// Multipath TCP (`IPPROTO_MPTCP`), as the tool's `--mptcp` opens them.
    Mptcp,
}

/// Datagrams go unfragmented over IPv6: `netinet6/in6.h`'s value under
/// `__APPLE_USE_RFC_3542`, which the libc crate does not declare.
#[cfg(target_vendor = "apple")]
const IPV6_DONTFRAG: libc::c_int = 62;

/// An option set on a socket between its opening and its connect
/// (`cf_socket_open`, `do_connect`), each one `setsockopt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOption {
    /// Small sends go out at once, Nagle's algorithm off (`TCP_NODELAY`).
    NoDelay,
    /// The kernel probes an idle connection (`SO_KEEPALIVE`).
    KeepAlive,
    /// Seconds idle before the first probe (`TCP_KEEPIDLE`; macOS's
    /// `TCP_KEEPALIVE`).
    KeepIdle(i32),
    /// Seconds between probes (`TCP_KEEPINTVL`).
    KeepInterval(i32),
    /// Probes unanswered before the connection is dropped (`TCP_KEEPCNT`).
    KeepCount(i32),
    /// The connect is made with TCP Fast Open (`TCP_FASTOPEN_CONNECT`; on
    /// macOS the socket's connect is then a `connectx` with
    /// `CONNECT_DATA_IDEMPOTENT`).
    FastOpenConnect,
    /// The type of service of what it sends: `IP_TOS` over IPv4,
    /// `IPV6_TCLASS` over IPv6, nothing over any other family.
    TypeOfService(i32),
    /// The priority of what it sends, a VLAN's (`SO_PRIORITY`). macOS has
    /// none: nothing is set there, as C sets nothing.
    Priority(i32),
    /// A bind to an address leaves the port for the connect to choose
    /// (`IP_BIND_ADDRESS_NO_PORT`). Linux's alone: nothing is set
    /// elsewhere.
    BindAddressNoPort,
    /// Each datagram received says its ECN bits: `IP_RECVTOS` over IPv4,
    /// `IPV6_RECVTCLASS` over IPv6 (`linux_quic_ecn`).
    ReceiveEcn,
    /// Datagrams go unfragmented, the path's MTU found
    /// (`IP_MTU_DISCOVER`, `IPV6_MTU_DISCOVER`: `PMTUDISC_DO`,
    /// `linux_quic_mtu`; on macOS `IP_DONTFRAG`, `IPV6_DONTFRAG`,
    /// `linux_ip_dontfrag`).
    DiscoverMtu,
    /// Datagrams of one flow may be received joined (`UDP_GRO`,
    /// `linux_quic_gro`). Linux's alone: nothing is set elsewhere.
    ReceiveJoined,
    /// An IPv6 socket reaches IPv4 peers too, by their mapped addresses
    /// (`IPV6_V6ONLY` off), as C sets every IPv6 socket on Windows.
    #[cfg(windows)]
    DualStack,
    /// A connect gives up after its first SYN (`SIO_TCP_INITIAL_RTO`), as
    /// C sets a socket to the loopback address on Windows
    /// (`tcplocalhost`).
    #[cfg(windows)]
    NoSynRetransmissions,
}

#[cfg(unix)]
impl SocketOption {
    /// Its level, name and value, or none for the family.
    fn raw(self, family: libc::c_int) -> Option<(libc::c_int, libc::c_int, libc::c_int)> {
        let tcp = libc::IPPROTO_TCP;
        Some(match self {
            SocketOption::NoDelay => (tcp, libc::TCP_NODELAY, 1),
            SocketOption::KeepAlive => (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
            #[cfg(target_os = "linux")]
            SocketOption::KeepIdle(s) => (tcp, libc::TCP_KEEPIDLE, s),
            // "macOS style" (`tcpkeepalive`).
            #[cfg(target_vendor = "apple")]
            SocketOption::KeepIdle(s) => (tcp, libc::TCP_KEEPALIVE, s),
            SocketOption::KeepInterval(s) => (tcp, libc::TCP_KEEPINTVL, s),
            SocketOption::KeepCount(n) => (tcp, libc::TCP_KEEPCNT, n),
            #[cfg(target_os = "linux")]
            SocketOption::FastOpenConnect => (tcp, libc::TCP_FASTOPEN_CONNECT, 1),
            // An option of the connect there, not of the socket.
            #[cfg(target_vendor = "apple")]
            SocketOption::FastOpenConnect => return None,
            SocketOption::TypeOfService(tos) => match family {
                libc::AF_INET => (libc::IPPROTO_IP, libc::IP_TOS, tos),
                libc::AF_INET6 => (libc::IPPROTO_IPV6, libc::IPV6_TCLASS, tos),
                _ => return None,
            },
            #[cfg(target_os = "linux")]
            SocketOption::Priority(p) => (libc::SOL_SOCKET, libc::SO_PRIORITY, p),
            #[cfg(target_os = "linux")]
            SocketOption::BindAddressNoPort => (libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1),
            #[cfg(target_vendor = "apple")]
            SocketOption::Priority(_) | SocketOption::BindAddressNoPort => return None,
            SocketOption::ReceiveEcn => match family {
                libc::AF_INET => (libc::IPPROTO_IP, libc::IP_RECVTOS, 1),
                libc::AF_INET6 => (libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1),
                _ => return None,
            },
            #[cfg(target_os = "linux")]
            SocketOption::DiscoverMtu => match family {
                libc::AF_INET => (
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    libc::IP_PMTUDISC_DO,
                ),
                libc::AF_INET6 => (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    libc::IPV6_PMTUDISC_DO,
                ),
                _ => return None,
            },
            #[cfg(target_vendor = "apple")]
            SocketOption::DiscoverMtu => match family {
                libc::AF_INET => (libc::IPPROTO_IP, libc::IP_DONTFRAG, 1),
                libc::AF_INET6 => (libc::IPPROTO_IPV6, IPV6_DONTFRAG, 1),
                _ => return None,
            },
            #[cfg(target_os = "linux")]
            SocketOption::ReceiveJoined => (libc::IPPROTO_UDP, libc::UDP_GRO, 1),
            #[cfg(target_vendor = "apple")]
            SocketOption::ReceiveJoined => return None,
        })
    }
}

#[cfg(unix)]
/// Set `option` on the socket `fd`. The type of service is set for the
/// family the socket is bound to; on one of no family it sets nothing,
/// as the tool's `sockopt_callback` does.
pub fn set(fd: BorrowedFd<'_>, option: SocketOption) -> io::Result<()> {
    let family = match option {
        SocketOption::TypeOfService(_) | SocketOption::ReceiveEcn | SocketOption::DiscoverMtu => {
            family(fd)
        }
        _ => libc::AF_UNSPEC,
    };
    let Some((level, name, value)) = option.raw(family) else {
        return Ok(());
    };
    let len = libc::socklen_t::try_from(size_of::<libc::c_int>()).expect("an int's size fits");
    // SAFETY: `value` is an int of the length given and lives through the
    // call; `fd` is an open descriptor for as long as it is borrowed.
    let rc =
        unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (&raw const value).cast(), len) };
    checked(rc)?;
    Ok(())
}

#[cfg(unix)]
/// A system call's result `rc`, an error if it failed: negative, the
/// error in `errno`.
fn checked(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

#[cfg(unix)]
/// The address family of the socket `fd`, `AF_UNSPEC` if it cannot be
/// told (`get_address_family`).
fn family(fd: BorrowedFd<'_>) -> libc::c_int {
    // SAFETY: all-zero bytes are a valid `sockaddr_storage`.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len =
        libc::socklen_t::try_from(size_of::<libc::sockaddr_storage>()).expect("its size fits");
    // SAFETY: `storage` has room for any address, `len` says so, and both
    // live through the call; `fd` is open while borrowed.
    let rc = unsafe {
        libc::getsockname(
            fd.as_raw_fd(),
            (&raw mut storage).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    };
    if rc == 0 {
        libc::c_int::from(storage.ss_family)
    } else {
        libc::AF_UNSPEC
    }
}

#[cfg(unix)]
/// Open a close-on-exec TCP stream socket of `addr`'s family, speaking
/// `protocol`, nonblocking if `nonblocking`: not connected yet.
pub fn open(addr: SocketAddr, protocol: Protocol, nonblocking: bool) -> io::Result<TcpSocket> {
    let family = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let protocol = match protocol {
        Protocol::Tcp => libc::IPPROTO_TCP,
        Protocol::Mptcp => MPTCP,
    };
    let fd = open_fd(family, libc::SOCK_STREAM, protocol, nonblocking)?;
    Ok(TcpSocket::new(TcpStream::from(fd)))
}

/// Multipath TCP's protocol number. macOS's headers have none: the
/// tool's opener names Linux's there (`tool_cb_soc.c`), which the system
/// refuses.
#[cfg(target_os = "linux")]
const MPTCP: libc::c_int = libc::IPPROTO_MPTCP;
#[cfg(target_vendor = "apple")]
const MPTCP: libc::c_int = 262;

#[cfg(target_os = "linux")]
/// A close-on-exec socket of `family`, `kind` and `protocol`, nonblocking
/// if `nonblocking`, as one call makes it (`SOCK_CLOEXEC`,
/// `SOCK_NONBLOCK`).
fn open_fd(
    family: libc::c_int,
    kind: libc::c_int,
    protocol: libc::c_int,
    nonblocking: bool,
) -> io::Result<OwnedFd> {
    let mut kind = kind | libc::SOCK_CLOEXEC;
    if nonblocking {
        kind |= libc::SOCK_NONBLOCK;
    }
    // SAFETY: `socket` takes no pointers; a negative result is an error.
    let fd = checked(unsafe { libc::socket(family, kind, protocol) })?;
    // SAFETY: `fd` was just opened and is owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_vendor = "apple")]
/// A socket of `family`, `kind` and `protocol`, set up as C sets one up
/// on macOS (`socket_open`): told not to raise `SIGPIPE`, then made
/// close-on-exec, then, if `nonblocking`, nonblocking (`curlx_nonblock`).
/// A step failing closes it.
fn open_fd(
    family: libc::c_int,
    kind: libc::c_int,
    protocol: libc::c_int,
    nonblocking: bool,
) -> io::Result<OwnedFd> {
    // SAFETY: `socket` takes no pointers; a negative result is an error.
    let fd = checked(unsafe { libc::socket(family, kind, protocol) })?;
    // SAFETY: `fd` was just opened and is owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    no_sigpipe(fd.as_fd())?;
    close_on_exec(fd.as_fd())?;
    if nonblocking {
        set_fd_nonblocking(fd.as_fd())?;
    }
    Ok(fd)
}

#[cfg(target_vendor = "apple")]
/// Tell the socket `fd` not to raise `SIGPIPE` as it sends to a closed
/// peer (`SO_NOSIGPIPE`, `Curl_sock_nosigpipe`): the error comes back as
/// `EPIPE` instead. macOS has no `MSG_NOSIGNAL` for a send to say so.
fn no_sigpipe(fd: BorrowedFd<'_>) -> io::Result<()> {
    let on: libc::c_int = 1;
    let len = libc::socklen_t::try_from(size_of::<libc::c_int>()).expect("an int's size fits");
    // SAFETY: `on` is an int of the length given and lives through the
    // call; `fd` is open while borrowed.
    checked(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const on).cast(),
            len,
        )
    })?;
    Ok(())
}

#[cfg(target_vendor = "apple")]
/// Make the descriptor `fd` close-on-exec (`F_SETFD`), as C does where a
/// socket cannot be opened so.
fn close_on_exec(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `fcntl` with `F_SETFD` takes an int, no pointer; `fd` is
    // open while borrowed.
    checked(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(())
}

#[cfg(unix)]
/// Open a close-on-exec UDP socket of `addr`'s family, nonblocking if
/// `nonblocking`, as QUIC's are (`SOCK_DGRAM`, `IPPROTO_UDP`): not
/// connected yet.
pub fn open_udp(addr: SocketAddr, nonblocking: bool) -> io::Result<UdpSocket> {
    let family = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let fd = open_fd(family, libc::SOCK_DGRAM, libc::IPPROTO_UDP, nonblocking)?;
    Ok(UdpSocket(StdUdpSocket::from(fd)))
}

#[cfg(unix)]
/// The UDP socket `fd`, which an application opened and gives up: closing
/// the `UdpSocket` closes it. It is set up as a socket curl opens is
/// after its opening, where the system needs it (see [`adopted`]); that
/// failing closes it.
///
/// # Safety
///
/// `fd` is an open datagram socket descriptor that nothing else owns or
/// closes while the `UdpSocket` lives.
pub unsafe fn adopt_udp(fd: RawFd) -> io::Result<UdpSocket> {
    // SAFETY: as the caller guarantees.
    let fd = adopted(unsafe { OwnedFd::from_raw_fd(fd) })?;
    Ok(UdpSocket(StdUdpSocket::from(fd)))
}

#[cfg(target_os = "linux")]
/// A socket the application opened, as curl takes it: as it is, sends
/// saying `MSG_NOSIGNAL` and close-on-exec left to the opener, as C's
/// `socket_open` leaves them (it asks for `SOCK_CLOEXEC` in the type it
/// hands the opener).
fn adopted(fd: OwnedFd) -> io::Result<OwnedFd> {
    Ok(fd)
}

#[cfg(target_vendor = "apple")]
/// A socket the application opened, set up as C's `socket_open` sets up
/// any socket on macOS, the opener's too: told not to raise `SIGPIPE`,
/// then made close-on-exec. A step failing closes it.
fn adopted(fd: OwnedFd) -> io::Result<OwnedFd> {
    no_sigpipe(fd.as_fd())?;
    close_on_exec(fd.as_fd())?;
    Ok(fd)
}

#[cfg(unix)]
/// Open a close-on-exec Unix stream socket (`AF_UNIX`), nonblocking if
/// `nonblocking`: not connected yet. It is held as a TCP socket is, its
/// reads, writes and errors being the same calls; it has no local
/// address of TCP's families.
pub fn open_unix(nonblocking: bool) -> io::Result<TcpSocket> {
    let fd = open_fd(libc::AF_UNIX, libc::SOCK_STREAM, 0, nonblocking)?;
    Ok(TcpSocket::new(TcpStream::from(fd)))
}

#[cfg(unix)]
/// The room a Unix socket's address has for its path, its terminator or,
/// for an abstract name, the zero before it among it (`sun_path`).
pub const UNIX_PATH_ROOM: usize = {
    // SAFETY: all-zero bytes are a valid `sockaddr_un`.
    let un: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    std::mem::size_of_val(&un.sun_path)
};

#[cfg(unix)]
/// The address of the Unix socket at `path`, or of the abstract name
/// `path` if `abstract_name`, as C writes it (`Curl_unix2addr`): the path
/// and its terminator, or a zero and the name, without one after. `None`
/// if it does not fit, or a path holds a zero byte.
fn unix_address(path: &[u8], abstract_name: bool) -> Option<SockAddr> {
    if path.len() >= UNIX_PATH_ROOM || (!abstract_name && path.contains(&0)) {
        return None;
    }
    // SAFETY: all-zero bytes are a valid `sockaddr_un`.
    let mut un: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    un.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let at = usize::from(abstract_name);
    for (to, &b) in un.sun_path[at..].iter_mut().zip(path) {
        *to = b as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1;
    // SAFETY: all-zero bytes are a valid `sockaddr_storage`.
    let mut raw: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    // SAFETY: `sockaddr_storage` is large enough and aligned for any
    // socket address, `sockaddr_un` among them.
    unsafe { (&raw mut raw).cast::<libc::sockaddr_un>().write(un) };
    Some(SockAddr {
        raw,
        len: libc::socklen_t::try_from(len).expect("a Unix socket address length fits"),
    })
}

#[cfg(unix)]
/// The socket `fd`, which an application opened and gives up: closing
/// the `TcpSocket` closes it. It is set up as [`adopt_udp`] sets one up.
///
/// # Safety
///
/// `fd` is an open socket descriptor that nothing else owns or closes
/// while the `TcpSocket` lives.
pub unsafe fn adopt(fd: RawFd) -> io::Result<TcpSocket> {
    // SAFETY: as the caller guarantees.
    let fd = adopted(unsafe { OwnedFd::from_raw_fd(fd) })?;
    Ok(TcpSocket::new(TcpStream::from(fd)))
}

#[cfg(unix)]
/// A socket address as the kernel reads it.
struct SockAddr {
    raw: libc::sockaddr_storage,
    len: libc::socklen_t,
}

#[cfg(unix)]
impl From<SocketAddr> for SockAddr {
    fn from(addr: SocketAddr) -> SockAddr {
        // SAFETY: all-zero bytes are a valid `sockaddr_storage`.
        let mut raw: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match addr {
            SocketAddr::V4(a) => {
                let sin = libc::sockaddr_in {
                    // The kernel takes the length passed beside the
                    // address (`sockargs`); C leaves this zero too.
                    #[cfg(target_vendor = "apple")]
                    sin_len: 0,
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: a.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(a.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: `sockaddr_storage` is large enough and aligned
                // for any socket address, `sockaddr_in` among them.
                unsafe { (&raw mut raw).cast::<libc::sockaddr_in>().write(sin) };
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(a) => {
                let sin6 = libc::sockaddr_in6 {
                    // As above.
                    #[cfg(target_vendor = "apple")]
                    sin6_len: 0,
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: a.port().to_be(),
                    sin6_flowinfo: a.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: a.ip().octets(),
                    },
                    sin6_scope_id: a.scope_id(),
                };
                // SAFETY: as above, for `sockaddr_in6`.
                unsafe { (&raw mut raw).cast::<libc::sockaddr_in6>().write(sin6) };
                size_of::<libc::sockaddr_in6>()
            }
        };
        SockAddr {
            raw,
            len: libc::socklen_t::try_from(len).expect("a socket address length fits"),
        }
    }
}

#[cfg(unix)]
/// Whether the system has a working IPv6 stack: an IPv6 datagram socket
/// opens, and is closed at once (`Curl_probeipv6`). Only running out of
/// memory is an error; any other failure is no IPv6.
pub fn probe_ipv6() -> io::Result<bool> {
    // SAFETY: `socket` takes no pointer.
    let fd = match checked(unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) }) {
        Ok(fd) => fd,
        Err(err) => return probe_failed(err),
    };
    // SAFETY: `fd` was opened just now and nothing else holds it; it is
    // closed as the `OwnedFd` drops.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    Ok(true)
}

#[cfg(unix)]
/// What the probe's socket failing to open with `err` means: running out
/// of memory is an error, anything else no IPv6.
fn probe_failed(err: io::Error) -> io::Result<bool> {
    match err.raw_os_error() {
        Some(libc::ENOMEM) => Err(err),
        _ => Ok(false),
    }
}

#[cfg(unix)]
/// The index of the network interface named `name` (`if_nametoindex`),
/// or `None` if no interface has that name.
pub fn interface_index(name: &[u8]) -> Option<NonZeroU32> {
    // A name with a zero byte names no interface; one that does not fit
    // the kernel's limit, with its terminator, names none either.
    if name.contains(&0) || name.len() >= libc::IF_NAMESIZE {
        return None;
    }
    let mut c_name = [0u8; libc::IF_NAMESIZE];
    c_name[..name.len()].copy_from_slice(name);
    // SAFETY: `c_name` holds `name` and at least one zero after it, so it
    // is a C string, and it lives through the call.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr().cast()) };
    NonZeroU32::new(index)
}

#[cfg(unix)]
/// The machine's host name (`gethostname`), read into `buf`: as much of
/// it as fits with its terminator, up to that terminator; `None` if the
/// system cannot say it.
pub fn host_name(buf: &mut [u8]) -> Option<&[u8]> {
    if buf.is_empty() {
        return None;
    }
    // SAFETY: `buf` is valid for writes of its whole length, which the
    // call is told and writes no further than.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    // A name cut to fit may lack its terminator (`name[namelen - 1]`).
    let last = buf.len() - 1;
    buf[last] = 0;
    let n = buf.iter().position(|&b| b == 0).expect("terminated");
    Some(&buf[..n])
}

#[cfg(unix)]
/// The scope of the first interface that is up, is not loopback, and has
/// a link-local IPv6 address, for a link-local address given without one
/// (cf-socket.c's `get_scope_id`); `None` if there is none, or the list
/// cannot be had.
pub fn link_local_scope() -> Option<NonZeroU32> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is a valid place for the list's head, which is freed
    // below with `freeifaddrs` and nowhere else.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is an entry of the list `getifaddrs` returned, not
        // yet freed.
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        let flags = entry.ifa_flags;
        let up = flags & libc::IFF_UP as libc::c_uint != 0;
        let loopback = flags & libc::IFF_LOOPBACK as libc::c_uint != 0;
        if entry.ifa_addr.is_null() || !up || loopback {
            continue;
        }
        // SAFETY: a non-null `ifa_addr` points at a socket address, which
        // starts with its family.
        let family = unsafe { (*entry.ifa_addr).sa_family };
        if i32::from(family) != libc::AF_INET6 {
            continue;
        }
        // SAFETY: the family says the address is a `sockaddr_in6`, which
        // may be unaligned in the list.
        let sin6 = unsafe { entry.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
        let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        if ip.is_unicast_link_local()
            && let Some(scope) = NonZeroU32::new(sin6.sin6_scope_id)
        {
            found = Some(scope);
            break;
        }
    }
    // SAFETY: `list` is what `getifaddrs` returned, freed once, and no
    // entry of it is used after.
    unsafe { libc::freeifaddrs(list) };
    found
}

#[cfg(unix)]
/// The system's numbers for the address families, as C's traces show
/// them.
pub const AF_INET: i32 = libc::AF_INET;
#[cfg(unix)]
pub const AF_INET6: i32 = libc::AF_INET6;

/// The scope an IPv6 address is in, as an interface's address is matched
/// against the one connected to (`Curl_ipv6_scope`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Scope {
    Global,
    LinkLocal,
    SiteLocal,
    UniqueLocal,
    /// The loopback address.
    NodeLocal,
}

/// The scope of `ip`; an IPv4 address's is global.
pub fn ipv6_scope(ip: IpAddr) -> Ipv6Scope {
    let IpAddr::V6(v6) = ip else {
        return Ipv6Scope::Global;
    };
    let b = v6.octets();
    if b[0] & 0xFE == 0xFC {
        return Ipv6Scope::UniqueLocal;
    }
    match u16::from_be_bytes([b[0], b[1]]) & 0xFFC0 {
        0xFE80 => Ipv6Scope::LinkLocal,
        0xFEC0 => Ipv6Scope::SiteLocal,
        0x0000 if b[1..15].iter().all(|&x| x == 0) && b[15] == 1 => Ipv6Scope::NodeLocal,
        _ => Ipv6Scope::Global,
    }
}

/// What the interface asked for has of the family a socket binds in
/// (`Curl_if2ip`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceAddress {
    /// No interface has the name, or the list cannot be had: with the
    /// error number the system's lookup left behind, which C reports as
    /// it fails (`SOCKERRNO` after `Curl_if2ip`), 0 for none.
    NotFound(i32),
    /// It has no address of the family, or none of the scope wanted.
    OtherFamily,
    /// Its address, and for IPv6 the address's scope id (0 for none).
    Found(IpAddr, u32),
}

#[cfg(unix)]
/// The first address of the family IPv6 if `v6`, else IPv4, of the
/// interface named `name` (`Curl_if2ip`). An IPv6 one is taken only in
/// `remote_scope`, the scope of the address connected to, and, if
/// `scope_id` is not 0, with that scope id.
pub fn interface_address(
    name: &[u8],
    v6: bool,
    remote_scope: Ipv6Scope,
    scope_id: u32,
) -> InterfaceAddress {
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is a valid place for the list's head, which is freed
    // below with `freeifaddrs` and nowhere else.
    if unsafe { libc::getifaddrs(&raw mut list) } < 0 {
        return InterfaceAddress::NotFound(last_errno());
    }
    let mut found = InterfaceAddress::NotFound(0);
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is an entry of the list `getifaddrs` returned, not
        // yet freed.
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        if entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: an entry's name is a C string the list owns.
        let named = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes() == name;
        // SAFETY: a non-null `ifa_addr` points at a socket address, which
        // starts with its family.
        let of = libc::c_int::from(unsafe { (*entry.ifa_addr).sa_family });
        if of != family {
            if named && matches!(found, InterfaceAddress::NotFound(_)) {
                found = InterfaceAddress::OtherFamily;
            }
            continue;
        }
        if !named {
            continue;
        }
        if v6 {
            // SAFETY: the family says the address is a `sockaddr_in6`,
            // which may be unaligned in the list.
            let sin6 = unsafe { entry.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr));
            // Only an address of the scope connected to, and of the scope
            // id asked for, if one is.
            let wrong_scope =
                ipv6_scope(ip) != remote_scope || (scope_id != 0 && sin6.sin6_scope_id != scope_id);
            if wrong_scope {
                if matches!(found, InterfaceAddress::NotFound(_)) {
                    found = InterfaceAddress::OtherFamily;
                }
                continue;
            }
            found = InterfaceAddress::Found(ip, sin6.sin6_scope_id);
        } else {
            // SAFETY: as above, for a `sockaddr_in`.
            let sin = unsafe { entry.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned() };
            let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            found = InterfaceAddress::Found(IpAddr::V4(ip), 0);
        }
        break;
    }
    // SAFETY: `list` is what `getifaddrs` returned, freed once, and no
    // entry of it is used after.
    unsafe { libc::freeifaddrs(list) };
    match found {
        // What the lookup left, read as C reads it once it is done: on
        // macOS `getifaddrs` leaves `ENXIO` behind.
        InterfaceAddress::NotFound(_) => InterfaceAddress::NotFound(last_errno()),
        found => found,
    }
}

/// The calling thread's error number, as the last system call left it.
#[cfg(unix)]
fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

#[cfg(unix)]
/// Bind the local end of the socket `fd` to `addr`, before it connects.
fn bind_fd(fd: BorrowedFd<'_>, addr: SocketAddr) -> io::Result<()> {
    let storage = SockAddr::from(addr);
    // SAFETY: `storage` holds a sockaddr of `addr`'s family, valid for
    // the length given, and lives through the call; the socket is open.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const storage.raw).cast::<libc::sockaddr>(),
            storage.len,
        )
    };
    checked(rc)?;
    Ok(())
}

#[cfg(target_os = "linux")]
/// Bind the socket `fd` to the network interface named `name`, which must
/// not hold a zero byte and be shorter than 255 bytes (`SO_BINDTODEVICE`,
/// which Linux alone has: elsewhere C looks for the interface's address).
fn bind_fd_to_device(fd: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    let mut c_name = [0u8; 256];
    if name.contains(&0) || name.len() >= c_name.len() - 1 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    c_name[..name.len()].copy_from_slice(name);
    // With its terminator, as C gives it.
    let len = libc::socklen_t::try_from(name.len() + 1).expect("a short name's length fits");
    // SAFETY: `c_name` holds the name and a zero after it, `len` bytes
    // of it, and lives through the call; the socket is open.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_name.as_ptr().cast(),
            len,
        )
    };
    checked(rc)?;
    Ok(())
}

#[cfg(unix)]
/// Make the socket `fd` nonblocking, as `curlx_nonblock` does (`F_SETFL`).
fn set_fd_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    // SAFETY: `fcntl` with `F_GETFL` takes no pointer; `fd` is open.
    let flags = checked(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    // SAFETY: as above, with `F_SETFL` and an int.
    checked(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    Ok(())
}

#[cfg(unix)]
/// Start connecting the socket `fd` to `addr`; the socket is nonblocking,
/// so a connect not decided at once goes on in the background. A
/// datagram socket's is decided at once.
fn connect_fd(fd: BorrowedFd<'_>, addr: SocketAddr) -> io::Result<Connect> {
    let mut storage = SockAddr::from(addr);
    // SAFETY: `storage` holds a sockaddr of `addr`'s family, valid for
    // the length given, and lives through the call; the socket is open.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw mut storage.raw).cast::<libc::sockaddr>(),
            storage.len,
        )
    };
    if rc == 0 {
        return Ok(Connect::Done);
    }
    connect_failed(io::Error::last_os_error())
}

#[cfg(target_vendor = "apple")]
/// Start connecting the TCP socket `fd` to `addr` with TCP Fast Open:
/// `connectx` to the address alone, resumed as the socket is read or
/// written, its first data idempotent (`CONNECT_RESUME_ON_READ_WRITE`,
/// `CONNECT_DATA_IDEMPOTENT`), as C's `do_connect` makes it.
fn connectx_fd(fd: BorrowedFd<'_>, addr: SocketAddr) -> io::Result<Connect> {
    let storage = SockAddr::from(addr);
    let endpoints = libc::sa_endpoints_t {
        sae_srcif: 0,
        sae_srcaddr: std::ptr::null(),
        sae_srcaddrlen: 0,
        sae_dstaddr: (&raw const storage.raw).cast::<libc::sockaddr>(),
        sae_dstaddrlen: storage.len,
    };
    // SAFETY: `endpoints` points at `storage`, a sockaddr of `addr`'s
    // family valid for the length given; both live through the call. No
    // data, no association or connection id is asked back; the socket is
    // open.
    let rc = unsafe {
        libc::connectx(
            fd.as_raw_fd(),
            &raw const endpoints,
            libc::SAE_ASSOCID_ANY,
            libc::CONNECT_RESUME_ON_READ_WRITE | libc::CONNECT_DATA_IDEMPOTENT,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc == 0 {
        return Ok(Connect::Done);
    }
    connect_failed(io::Error::last_os_error())
}

impl TcpSocket {
    #[cfg(unix)]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// Bind its local end to `addr`, before it connects.
    pub fn bind(&self, addr: SocketAddr) -> io::Result<()> {
        bind_fd(self.fd(), addr)
    }

    #[cfg(target_os = "linux")]
    /// Bind it to the network interface named `name`, which must not hold
    /// a zero byte and be shorter than 255 bytes (`SO_BINDTODEVICE`).
    pub fn bind_to_device(&self, name: &[u8]) -> io::Result<()> {
        bind_fd_to_device(self.fd(), name)
    }

    /// Set `option` on it, as [`set`] does. On macOS, TCP Fast Open is
    /// held for the connect to ask for.
    pub fn set(&self, option: SocketOption) -> io::Result<()> {
        #[cfg(target_vendor = "apple")]
        if option == SocketOption::FastOpenConnect {
            self.1.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        set(self.fd(), option)
    }

    /// Make it nonblocking, as `curlx_nonblock` does (`F_SETFL`).
    pub fn set_nonblocking(&self) -> io::Result<()> {
        set_fd_nonblocking(self.fd())
    }

    /// Start connecting it to `addr`; the socket is nonblocking, so a
    /// connect not decided at once goes on in the background. On macOS a
    /// connect with TCP Fast Open asked for is a `connectx`, its data
    /// idempotent and sent as the socket is first written to
    /// (`do_connect`).
    pub fn connect(&self, addr: SocketAddr) -> io::Result<Connect> {
        #[cfg(target_vendor = "apple")]
        if self.1.load(std::sync::atomic::Ordering::Relaxed) {
            return connectx_fd(self.fd(), addr);
        }
        connect_fd(self.fd(), addr)
    }

    #[cfg(unix)]
    /// Start connecting it, a Unix socket, to the one at `path`, or of
    /// the abstract name `path` if `abstract_name`: refused with `EINVAL`
    /// if the address cannot hold it (see [`UNIX_PATH_ROOM`]).
    pub fn connect_unix(&self, path: &[u8], abstract_name: bool) -> io::Result<Connect> {
        let Some(mut storage) = unix_address(path, abstract_name) else {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        };
        // SAFETY: `storage` holds a `sockaddr_un`, valid for the length
        // given, and lives through the call; the socket is open.
        let rc = unsafe {
            libc::connect(
                self.fd().as_raw_fd(),
                (&raw mut storage.raw).cast::<libc::sockaddr>(),
                storage.len,
            )
        };
        if rc == 0 {
            return Ok(Connect::Done);
        }
        connect_failed(io::Error::last_os_error())
    }

    /// The error that ended a connect in progress, once the socket polls
    /// writable; `None` if it connected (`SO_ERROR`).
    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        self.0.take_error()
    }

    /// Receive into `buf`, which must not be empty: an empty read would
    /// look like the peer closing.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Recv> {
        assert!(!buf.is_empty(), "a receive needs room");
        received((&self.0).read(buf))
    }

    /// Send from `buf`, which must not be empty.
    pub fn send(&self, buf: &[u8]) -> io::Result<Sent> {
        assert!(!buf.is_empty(), "a send needs bytes");
        sent((&self.0).write(buf))
    }

    /// Send nothing more; the peer reads the end of the stream.
    pub fn shutdown_send(&self) -> io::Result<()> {
        self.0.shutdown(Shutdown::Write)
    }

    #[cfg(unix)]
    /// Listen on it, bound, for `backlog` connections at most waiting
    /// (`listen`).
    pub fn listen(&self, backlog: i32) -> io::Result<()> {
        // SAFETY: `listen` takes no pointers; the socket is open.
        checked(unsafe { libc::listen(self.fd().as_raw_fd(), backlog) })?;
        Ok(())
    }

    #[cfg(unix)]
    /// The connection waiting on it, listening, accepted as a
    /// nonblocking, close-on-exec socket; none if none waits
    /// (`accept4`; on macOS, which has none, `accept`, then `fcntl` for
    /// each, as C does without it).
    pub fn accept(&self) -> io::Result<Option<TcpSocket>> {
        #[cfg(target_os = "linux")]
        // SAFETY: a null address and length ask for no peer address;
        // the socket is open.
        let fd = unsafe {
            libc::accept4(
                self.fd().as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        #[cfg(target_vendor = "apple")]
        // SAFETY: as above.
        let fd = unsafe {
            libc::accept(
                self.fd().as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(e);
        }
        // SAFETY: `fd` was just accepted and is owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        #[cfg(target_vendor = "apple")]
        {
            close_on_exec(fd.as_fd())?;
            set_fd_nonblocking(fd.as_fd())?;
        }
        Ok(Some(TcpSocket::new(TcpStream::from(fd))))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    #[cfg(unix)]
    /// Let go of the descriptor without closing it: the caller closes
    /// it, as an application's own closer does.
    pub fn into_raw(self) -> RawFd {
        self.0.into_raw_fd()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }
}

/// A UDP socket: opened, then connected to its one peer, each receive
/// and send one datagram.
#[derive(Debug)]
pub struct UdpSocket(StdUdpSocket);

impl UdpSocket {
    #[cfg(unix)]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// Bind its local end to `addr`, before it connects.
    pub fn bind(&self, addr: SocketAddr) -> io::Result<()> {
        bind_fd(self.fd(), addr)
    }

    #[cfg(target_os = "linux")]
    /// Bind it to the network interface named `name` (`SO_BINDTODEVICE`).
    pub fn bind_to_device(&self, name: &[u8]) -> io::Result<()> {
        bind_fd_to_device(self.fd(), name)
    }

    /// Set `option` on it, as [`set`] does.
    pub fn set(&self, option: SocketOption) -> io::Result<()> {
        set(self.fd(), option)
    }

    /// Make it nonblocking (`F_SETFL`).
    pub fn set_nonblocking(&self) -> io::Result<()> {
        set_fd_nonblocking(self.fd())
    }

    /// Connect it to `addr`, its one peer: decided at once.
    pub fn connect(&self, addr: SocketAddr) -> io::Result<Connect> {
        connect_fd(self.fd(), addr)
    }

    /// The error the kernel holds for it (`SO_ERROR`).
    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        self.0.take_error()
    }

    #[cfg(unix)]
    /// Receive one datagram into `buf`, which must not be empty: as much
    /// of it as fits. An empty datagram, which no peer of ours sends, is
    /// passed over for the next.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Recv> {
        assert!(!buf.is_empty(), "a receive needs room");
        loop {
            match received(self.0.recv(buf))? {
                Recv::Eof => continue,
                got => return Ok(got),
            }
        }
    }

    /// Send `buf`, which must not be empty, as one datagram.
    pub fn send(&self, buf: &[u8]) -> io::Result<Sent> {
        assert!(!buf.is_empty(), "a send needs bytes");
        sent(self.0.send(buf))
    }

    /// Send `buf` as one datagram to `to`, the socket not connected
    /// (`sendto`): how many bytes went, or the system's error as it is.
    /// A signal interrupting it sends again.
    pub fn send_to(&self, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        loop {
            match self.0.send_to(buf, to) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                got => return got,
            }
        }
    }

    #[cfg(unix)]
    /// Receive one datagram into `buf`, which must not be empty, and
    /// whom it came from (`recvfrom`): as much of it as fits, an empty one
    /// too; none if none waits. A signal interrupting it receives again.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        assert!(!buf.is_empty(), "a receive needs room");
        loop {
            match self.0.recv_from(buf) {
                Ok(got) => return Ok(Some(got)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(unix)]
    /// Send `buf` as datagrams of `segment` bytes each, the last what is
    /// left: one `sendmsg`, the kernel
    /// cutting it (`UDP_SEGMENT`) if it is longer than one (`do_sendmsg`).
    /// How many bytes went, or the system's error as it is: what a
    /// datagram too large, a failed segmentation or a full buffer mean is
    /// the caller's to say. A signal interrupting it sends again.
    ///
    /// macOS cannot cut a send: there `buf` must be one datagram, no
    /// longer than `segment`, and goes without a control message, as C
    /// sends each datagram apart there (`no_gso`).
    pub fn send_segments(&self, buf: NonEmpty<'_>, segment: NonZeroUsize) -> io::Result<usize> {
        let (buf, segment) = (buf.bytes(), segment.get());
        #[cfg(target_vendor = "apple")]
        assert!(buf.len() <= segment, "the system cannot cut a send");
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast(),
            iov_len: buf.len(),
        };
        // Room for one control message of a `u16`, aligned for its header.
        #[cfg(target_os = "linux")]
        let mut control = [0u64; 4];
        // SAFETY: all zeroes is a valid `msghdr`.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        #[cfg(target_os = "linux")]
        if buf.len() > segment {
            let segment = u16::try_from(segment).expect("a datagram's size fits");
            let data = u32::try_from(size_of::<u16>()).expect("fits");
            // SAFETY: a size computation, no pointer.
            let space = unsafe { libc::CMSG_SPACE(data) } as usize;
            assert!(space <= size_of_val(&control), "the room holds the message");
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space;
            // SAFETY: the header has room for a control message, set just
            // above.
            let cm = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            assert!(!cm.is_null(), "the room holds the message");
            // SAFETY: a size computation, no pointer.
            let len = unsafe { libc::CMSG_LEN(data) } as usize;
            // SAFETY: `cm` points into `control`, aligned for a header,
            // with room for its data, and nothing else refers to it.
            let header = unsafe { &mut *cm };
            header.cmsg_level = libc::SOL_UDP;
            header.cmsg_type = libc::UDP_SEGMENT;
            header.cmsg_len = len;
            // SAFETY: as above: its data follows its header.
            let at = unsafe { libc::CMSG_DATA(cm) };
            // SAFETY: the data's room holds a `u16`, unaligned as it may
            // be.
            unsafe { at.cast::<u16>().write_unaligned(segment) };
        }
        loop {
            // SAFETY: the header and what it points at (the bytes, the
            // vector, the control message) live through the call.
            let rc = unsafe { libc::sendmsg(self.0.as_raw_fd(), &raw const msg, 0) };
            match usize::try_from(rc) {
                Ok(n) => return Ok(n),
                Err(_) => {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::EINTR) {
                        return Err(err);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    /// Receive datagrams into `room`, each into a slot of it, as many as
    /// it has slots and `out` holds: one `recvmmsg` (`recvmmsg_packets`).
    /// How many, each told in `out`: its length (an empty one too, which
    /// the caller passes over), the size of each packet the kernel joined
    /// into it, its ECN bits and whom it came from; its bytes are
    /// [`DatagramRoom::datagram`]'s. The system's error as it is, `EAGAIN`
    /// with nothing to read; a signal interrupting it, or a datagram too
    /// large for its slot, receives again, as C does.
    pub fn recv_batch(&self, room: &mut DatagramRoom, out: &mut [Datagram]) -> io::Result<usize> {
        let slot = room.slot;
        let n = out.len().min(room.slots);
        assert!(n > 0, "a receive needs room for a datagram");
        // Room for each message the kernel may write beside a datagram: a
        // basic timestamp of two 64-bit fields, timestamping's three
        // timespecs, the packet's information of four 32-bit fields, the
        // type of service or traffic class, and the joined packets' size
        // (`CMSG_PER_MSG_SIZE`). Short of room, the kernel cuts the
        // messages, the joined size among them.
        let space = |data: usize| {
            let data = u32::try_from(data).expect("fits");
            // SAFETY: a size computation, no pointer.
            unsafe { libc::CMSG_SPACE(data) as usize }
        };
        let int = size_of::<libc::c_int>();
        let per = space(16) + space(48) + space(16) + space(int) + space(int);
        // Aligned for the control messages' headers. Neither this nor the
        // names are cleared, which would cost every receive some 5 KB of
        // zeroes: of either, only what the kernel wrote is read.
        let mut control = MaybeUninit::<[u64; BATCH * 22]>::uninit();
        assert!(
            per * BATCH <= size_of_val(&control),
            "the room holds the messages"
        );
        let mut names = [const { MaybeUninit::<libc::sockaddr_storage>::uninit() }; BATCH];
        // SAFETY: all zeroes is a valid value of each.
        let mut iovs: [libc::iovec; BATCH] = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let mut hdrs: [libc::mmsghdr; BATCH] = unsafe { std::mem::zeroed() };
        let base = room.bytes.as_mut_ptr();
        let control_base = control.as_mut_ptr().cast::<u8>();
        for i in 0..n {
            // SAFETY: slot `i` is within the room's allocation, which
            // holds its `slots` slots, `n` at most.
            iovs[i].iov_base = unsafe { base.add(i * slot) }.cast();
            iovs[i].iov_len = slot;
            let name = names[i].as_mut_ptr();
            // Of no family unless the kernel writes one.
            // SAFETY: a field of the name's own room.
            unsafe { (*name).ss_family = NO_FAMILY };
            let hdr = &mut hdrs[i].msg_hdr;
            hdr.msg_iov = &raw mut iovs[i];
            hdr.msg_iovlen = 1;
            hdr.msg_name = name.cast();
            hdr.msg_namelen = libc::socklen_t::try_from(size_of::<libc::sockaddr_storage>())
                .expect("its size fits");
            // SAFETY: message `i`'s room is within `control`, as checked.
            hdr.msg_control = unsafe { control_base.add(i * per) }.cast();
            hdr.msg_controllen = per;
        }
        let count = loop {
            let wanted = libc::c_uint::try_from(n).expect("at most a batch");
            // SAFETY: `n` headers, each pointing at its slot of the room,
            // which the kernel only writes, its name and its control
            // room, all alive through the call.
            let rc = unsafe {
                libc::recvmmsg(
                    self.0.as_raw_fd(),
                    hdrs.as_mut_ptr(),
                    wanted,
                    0,
                    std::ptr::null_mut(),
                )
            };
            match usize::try_from(rc) {
                Ok(count) => break count,
                Err(_) => {
                    let err = io::Error::last_os_error();
                    if !matches!(err.raw_os_error(), Some(libc::EINTR | libc::EMSGSIZE)) {
                        return Err(err);
                    }
                }
            }
        };
        for (i, told) in out.iter_mut().enumerate().take(count) {
            let len = hdrs[i].msg_len as usize;
            // The kernel wrote the datagram at the start of its slot.
            room.wrote(i, len);
            let name = names[i].as_ptr();
            // SAFETY: a name's family, written above or by the kernel.
            let family = unsafe { (*name).ss_family };
            let (segment, ecn) = control_of(&hdrs[i].msg_hdr, family);
            *told = Datagram {
                len,
                segment,
                ecn,
                // SAFETY: the family is written, and with one of IP's the
                // kernel wrote its address.
                from: unsafe { socket_addr(name) },
            };
        }
        Ok(count)
    }

    #[cfg(target_vendor = "apple")]
    /// Receive one datagram into the first slot of `room` and tell it in
    /// `out[0]`: one `recvmsg`, as C receives on macOS, which has no
    /// `recvmmsg` (`recvmsg_packets`). Always 1: its length (an empty one
    /// too, which the caller passes over), as one packet, the kernel
    /// joining none, its ECN bits and whom it came from; its bytes are
    /// [`DatagramRoom::datagram`]'s. The system's error as it is, `EAGAIN`
    /// with nothing to read; a signal interrupting it, or a datagram too
    /// large for its slot, receives again, as C does.
    pub fn recv_batch(&self, room: &mut DatagramRoom, out: &mut [Datagram]) -> io::Result<usize> {
        let slot = room.slot;
        assert!(!out.is_empty(), "a receive needs room for a datagram");
        let int = u32::try_from(size_of::<libc::c_int>()).expect("fits");
        // SAFETY: a size computation, no pointer.
        let per = unsafe { libc::CMSG_SPACE(int) };
        // Aligned for the control message's header.
        let mut control = [0u64; 4];
        assert!(
            per as usize <= size_of_val(&control),
            "the room holds the message"
        );
        // SAFETY: all zeroes is a valid value of each.
        let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: room.bytes.as_mut_ptr().cast(),
            iov_len: slot,
        };
        let (msg, len) = loop {
            // Set up afresh for each call, as C does: a system may change
            // what it was given.
            // SAFETY: all zeroes is a valid `msghdr`.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            iov.iov_len = slot;
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_name = (&raw mut name).cast();
            msg.msg_namelen = libc::socklen_t::try_from(size_of::<libc::sockaddr_storage>())
                .expect("its size fits");
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = per;
            // SAFETY: the header points at the first slot of the room,
            // which the kernel only writes, the name and the control
            // room, all alive through the call.
            let rc = unsafe { libc::recvmsg(self.0.as_raw_fd(), &raw mut msg, 0) };
            match usize::try_from(rc) {
                Ok(len) => break (msg, len),
                Err(_) => {
                    let err = io::Error::last_os_error();
                    if !matches!(err.raw_os_error(), Some(libc::EINTR | libc::EMSGSIZE)) {
                        return Err(err);
                    }
                }
            }
        };
        // The kernel wrote the datagram at the start of the slot.
        room.wrote(0, len);
        let (_, ecn) = control_of(&msg, name.ss_family);
        out[0] = Datagram {
            len,
            segment: None,
            ecn,
            // SAFETY: the whole name is initialised.
            from: unsafe { socket_addr(&raw const name) },
        };
        Ok(1)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    #[cfg(unix)]
    /// Let go of the descriptor without closing it: the caller closes
    /// it, as an application's own closer does.
    pub fn into_raw(self) -> RawFd {
        self.0.into_raw_fd()
    }
}

#[cfg(unix)]
/// A datagram was too large for the path (`EMSGSIZE`), which a send of
/// segments may fail with.
pub const TOO_LARGE: i32 = libc::EMSGSIZE;

#[cfg(unix)]
/// The kernel could not cut a send of segments (`EIO`).
pub const IO_FAILED: i32 = libc::EIO;

/// The most datagrams one batched receive gets (`MMSG_NUM`, with GRO).
pub const BATCH: usize = 16;

#[cfg(target_os = "linux")]
/// The family of a name the kernel wrote none into.
const NO_FAMILY: libc::sa_family_t = libc::AF_UNSPEC as libc::sa_family_t;

/// The room a batched receive gives each datagram: 64 packets of 1,500
/// bytes the kernel may join into one (`MSG_BUF_SIZE`).
pub const SLOT: usize = 64 * 1500;

/// A datagram a batched receive got.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Datagram {
    /// Its length, at the start of its slot.
    pub len: usize,
    /// The size of each packet the kernel joined into it, if it said
    /// (`UDP_GRO`); see [`Datagram::packet_size`].
    pub segment: Option<NonZeroUsize>,
    /// The ECN bits it came with.
    pub ecn: u8,
    /// Whom it came from, if the kernel said.
    pub from: Option<SocketAddr>,
}

impl Datagram {
    /// The size of each packet in it: the size the kernel joined them
    /// at, or, if it joined none, its own length (`recvmmsg_packets`).
    /// None for an empty datagram, which holds no packet.
    pub fn packet_size(&self) -> Option<NonZeroUsize> {
        self.segment.or(NonZeroUsize::new(self.len))
    }
}

/// Bytes to send, never none: what a send of datagrams takes, so that
/// no send asks the system for a datagram of no bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonEmpty<'a>(&'a [u8]);

impl<'a> NonEmpty<'a> {
    /// `bytes`, if there are some.
    pub fn new(bytes: &'a [u8]) -> Option<NonEmpty<'a>> {
        (!bytes.is_empty()).then_some(NonEmpty(bytes))
    }

    pub fn bytes(self) -> &'a [u8] {
        self.0
    }

    pub fn len(self) -> NonZeroUsize {
        NonZeroUsize::new(self.0.len()).expect("never empty")
    }
}

/// The room a batched receive reads datagrams into: slots of one size,
/// a datagram each, their bytes unwritten until a receive writes them, as
/// the buffer C `malloc`s is (`Curl_multi_xfer_sockbuf_borrow`): a room
/// the allocator zeroes is written whole each time one is made, a megabyte
/// and a half for the few packets of a small response.
///
/// What a receive wrote is read through [`DatagramRoom::datagram`], and
/// nothing else of the room is.
#[derive(Debug)]
pub struct DatagramRoom {
    /// The slots, one after another, in the vector's spare capacity: its
    /// length stays 0, and no byte of it is read but what `written` says.
    bytes: Vec<u8>,
    /// The size of each slot.
    slot: usize,
    /// How many slots there are, at most `BATCH`.
    slots: usize,
    /// How many bytes at the start of each slot were written, by a
    /// receive or as zeroes, since the room was made: never fewer than
    /// before.
    written: [usize; BATCH],
}

impl DatagramRoom {
    /// A room of `slots` slots, at most [`BATCH`], of `slot` bytes each,
    /// unwritten; or fail if the allocation does.
    pub fn try_new(slots: usize, slot: usize) -> Result<DatagramRoom, curl_alloc::OutOfMemory> {
        assert!(slot > 0, "a slot has room");
        assert!((1..=BATCH).contains(&slots), "a room is a batch at most");
        let len = slots.checked_mul(slot).ok_or(curl_alloc::OutOfMemory)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len)?;
        Ok(DatagramRoom {
            bytes,
            slot,
            slots,
            written: [0; BATCH],
        })
    }

    /// How many slots the room has.
    pub fn slots(&self) -> usize {
        self.slots
    }

    /// The first `len` bytes of slot `i`: a datagram a receive wrote
    /// there.
    ///
    /// # Panics
    ///
    /// If the slot was never written that far: only what a receive told
    /// is read.
    pub fn datagram(&self, i: usize, len: usize) -> &[u8] {
        assert!(
            i < self.slots && len <= self.written[i],
            "a datagram is read where a receive wrote it"
        );
        // SAFETY: slot `i` starts `i * slot` bytes into the allocation,
        // which holds `slots` slots.
        let start = unsafe { self.bytes.as_ptr().add(i * self.slot) };
        // SAFETY: the slot's first `written[i]` bytes, `len` of them at
        // least, were initialised by the kernel or zeroed, and nothing
        // writes the room while `self` is borrowed.
        unsafe { std::slice::from_raw_parts(start, len) }
    }

    /// All of slot `i` as bytes, for a receiver that writes a datagram
    /// into bytes and not through [`UdpSocket::recv_batch`]: what of the
    /// slot was never written is zeroed first, once.
    pub fn slot_mut(&mut self, i: usize) -> &mut [u8] {
        assert!(i < self.slots, "the room has the slot");
        let (slot, written) = (self.slot, self.written[i]);
        let room = &mut self.bytes.spare_capacity_mut()[i * slot..(i + 1) * slot];
        for byte in &mut room[written..] {
            byte.write(0);
        }
        self.written[i] = slot;
        // SAFETY: every byte of the slot is initialised, its first
        // `written` since before and the rest just now, and
        // `MaybeUninit<u8>` is laid out as `u8`.
        unsafe { &mut *(std::ptr::from_mut(room) as *mut [u8]) }
    }

    /// The kernel wrote `len` bytes at the start of slot `i`.
    #[cfg(unix)]
    fn wrote(&mut self, i: usize, len: usize) {
        // No more than the slot, whatever length it says.
        self.written[i] = self.written[i].max(len.min(self.slot));
    }
}

/// The control message an IPv4 datagram's type of service comes in:
/// `IP_TOS` on Linux, `IP_RECVTOS` on macOS (`vquic_msghdr_get_ecn`).
#[cfg(target_os = "linux")]
const IPV4_TOS_MESSAGE: libc::c_int = libc::IP_TOS;
#[cfg(target_vendor = "apple")]
const IPV4_TOS_MESSAGE: libc::c_int = libc::IP_RECVTOS;

#[cfg(unix)]
/// The joined packets' size and the ECN bits a received message's control
/// messages say, none and 0 if none does (`vquic_msghdr_get_udp_gro`,
/// which Linux alone has; `vquic_msghdr_get_ecn`).
fn control_of(hdr: &libc::msghdr, family: libc::sa_family_t) -> (Option<NonZeroUsize>, u8) {
    const ECN_MASK: libc::c_int = 0x03;
    // Never joined where the kernel does not join (macOS).
    #[cfg_attr(target_vendor = "apple", allow(unused_mut))]
    let (mut segment, mut ecn) = (None, 0);
    // SAFETY: a header the kernel filled, its control room alive.
    let mut cm = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    while !cm.is_null() {
        // SAFETY: a control message within the room, as the kernel wrote it.
        let header = unsafe { &*cm };
        let (level, kind) = (header.cmsg_level, header.cmsg_type);
        // SAFETY: as above.
        let int = || unsafe { cmsg_data::<libc::c_int>(cm) };
        match (level, kind) {
            #[cfg(target_os = "linux")]
            (libc::SOL_UDP, libc::UDP_GRO) if segment.is_none() => {
                segment = int()
                    .and_then(|size| usize::try_from(size).ok())
                    .and_then(NonZeroUsize::new);
            }
            (libc::IPPROTO_IP, IPV4_TOS_MESSAGE)
                if family == libc::AF_INET as libc::sa_family_t =>
            {
                // SAFETY: as above.
                if let Some(tos) = unsafe { cmsg_data::<u8>(cm) } {
                    ecn = tos & ECN_MASK as u8;
                }
            }
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
                if family == libc::AF_INET6 as libc::sa_family_t =>
            {
                if let Some(class) = int() {
                    ecn = (class & ECN_MASK) as u8;
                }
            }
            _ => {}
        }
        // SAFETY: the next message after `cm`, or NULL at the room's end.
        cm = unsafe { libc::CMSG_NXTHDR(hdr, cm) };
    }
    (segment, ecn)
}

#[cfg(all(test, unix))]
/// `bytes` sent through `socket` as datagrams of `segment` bytes.
fn send_cut(socket: &UdpSocket, bytes: &[u8], segment: usize) -> io::Result<usize> {
    let bytes = NonEmpty::new(bytes).expect("a send has bytes");
    socket.send_segments(
        bytes,
        NonZeroUsize::new(segment).expect("a segment has bytes"),
    )
}

#[cfg(unix)]
/// The data of control message `cm` as a `T`, if its length says it
/// carries one (`CMSG_LEN`): a message cut short carries less than its
/// kind, and is read as carrying nothing.
///
/// # Safety
///
/// `cm` points at a control message within a room the kernel filled,
/// which lives through the call.
unsafe fn cmsg_data<T: Copy>(cm: *const libc::cmsghdr) -> Option<T> {
    let size = u32::try_from(size_of::<T>()).expect("fits");
    // SAFETY: a size computation, no pointer.
    let wanted = unsafe { libc::CMSG_LEN(size) } as usize;
    // SAFETY: the caller's: a control message's header.
    let len = unsafe { (*cm).cmsg_len };
    #[allow(clippy::useless_conversion, reason = "a `socklen_t` on macOS")]
    let carries = usize::try_from(len).is_ok_and(|len| len >= wanted);
    carries.then(|| {
        // SAFETY: its data follows its header.
        let data = unsafe { libc::CMSG_DATA(cm) };
        // SAFETY: its length says it holds a `T`, which may be unaligned
        // there.
        unsafe { data.cast::<T>().read_unaligned() }
    })
}

#[cfg(unix)]
/// The address the kernel wrote into `storage`, if of a family of IP's.
///
/// # Safety
///
/// `storage` points at a storage whose family is written, and, if that is
/// one of IP's, the address of that family with it. Nothing else of it
/// need be.
unsafe fn socket_addr(storage: *const libc::sockaddr_storage) -> Option<SocketAddr> {
    // SAFETY: written, as the caller vouches.
    match libc::c_int::from(unsafe { (*storage).ss_family }) {
        libc::AF_INET => {
            // SAFETY: an IPv4 address, written as the caller vouches, which
            // the storage, aligned for any, holds.
            let sin = unsafe { &*storage.cast::<libc::sockaddr_in>() };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::from((ip, u16::from_be(sin.sin_port))))
        }
        libc::AF_INET6 => {
            // SAFETY: as above, IPv6's.
            let sin6 = unsafe { &*storage.cast::<libc::sockaddr_in6>() };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(unix)]
/// What a connect that did not connect at once means: in progress, or,
/// for any other error, failed (`socket_connect_result`). An `EINTR`
/// fails it, as C takes only `EINPROGRESS` and `EAGAIN` for under way.
fn connect_failed(err: io::Error) -> io::Result<Connect> {
    match err.raw_os_error() {
        Some(libc::EINPROGRESS | libc::EAGAIN) => Ok(Connect::InProgress),
        _ => Err(err),
    }
}

#[cfg(unix)]
/// What a receive's result means: an `EAGAIN` or an `EINTR` would block
/// (`cf_socket_recv`).
fn received(got: io::Result<usize>) -> io::Result<Recv> {
    match got {
        Ok(n) => Ok(NonZeroUsize::new(n).map_or(Recv::Eof, Recv::Data)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) => {
            Ok(Recv::WouldBlock)
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
/// What a send's result means: an `EAGAIN`, an `EINTR` or an
/// `EINPROGRESS` would block (`cf_socket_send`).
fn sent(took: io::Result<usize>) -> io::Result<Sent> {
    match took {
        Ok(n) => {
            let n = NonZeroUsize::new(n).expect("a send of some bytes takes some");
            Ok(Sent::Bytes(n))
        }
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EAGAIN | libc::EINTR | libc::EINPROGRESS)
            ) =>
        {
            Ok(Sent::WouldBlock)
        }
        Err(e) => Err(e),
    }
}

/// Winsock, started for as long as this lives (`WSAStartup` for version
/// 2.2, then `WSACleanup`), as C's `curl_global_init` starts it on
/// Windows. Every socket call before it fails with `WSANOTINITIALISED`.
/// The system counts the starts, so each owner holds one of its own, and
/// sockets work while any is held. On Unix there is nothing to start.
#[derive(Debug)]
pub struct Winsock {
    _started: (),
}

impl Winsock {
    #[cfg(unix)]
    pub fn start() -> io::Result<Winsock> {
        Ok(Winsock { _started: () })
    }

    /// Start Winsock 2.2, or fail with the system's reason
    /// (`WSASYSNOTREADY`, `WSAVERNOTSUPPORTED`, `WSAEPROCLIM`).
    #[cfg(windows)]
    pub fn start() -> io::Result<Winsock> {
        // SAFETY: all zeros is a value of the plain record the call fills.
        let mut data: ws::WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: `data` is the record the call writes, alive through it.
        let rc = unsafe { ws::WSAStartup(0x0202, &raw mut data) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(Winsock { _started: () })
    }
}

#[cfg(windows)]
impl Drop for Winsock {
    fn drop(&mut self) {
        // SAFETY: this start succeeded, and is ended once. A failure
        // leaves nothing to do.
        unsafe { ws::WSACleanup() };
    }
}

#[cfg(windows)]
use std::os::windows::io::{
    AsRawSocket as _, AsSocket as _, FromRawSocket as _, IntoRawSocket as _,
};

#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock as ws;

#[cfg(windows)]
use crate::socket::{BorrowedSocket, OwnedSocket, RawSocket};

/// The error Winsock holds for the last call that failed on this thread.
#[cfg(windows)]
fn last_error() -> io::Error {
    // SAFETY: `WSAGetLastError` only reads the thread's error.
    io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })
}

/// A Winsock call's result `rc`, an error if it failed (`SOCKET_ERROR`).
#[cfg(windows)]
fn checked(rc: i32) -> io::Result<i32> {
    if rc == ws::SOCKET_ERROR {
        return Err(last_error());
    }
    Ok(rc)
}

/// The `SOCKET` `fd` names, as Winsock takes it.
#[cfg(windows)]
fn sock(fd: BorrowedSocket<'_>) -> ws::SOCKET {
    fd.as_raw_socket() as ws::SOCKET
}

/// A new socket, as C opens one (`socket()`): inherited by a child
/// process made to inherit handles, as C's are.
#[cfg(windows)]
fn new_socket(family: i32, kind: i32, protocol: i32) -> io::Result<OwnedSocket> {
    // SAFETY: `socket` takes no pointers; `INVALID_SOCKET` is an error.
    let s = unsafe { ws::socket(family, kind, protocol) };
    if s == ws::INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: `s` was just opened and is owned by nothing else.
    Ok(unsafe { OwnedSocket::from_raw_socket(s as RawSocket) })
}

#[cfg(windows)]
impl SocketOption {
    /// Its level, name and value, or none: for the family, or because C
    /// sets no such option on Windows (`SO_PRIORITY`,
    /// `IP_BIND_ADDRESS_NO_PORT`, `TCP_FASTOPEN_CONNECT` and QUIC's are
    /// Linux's), or because it is no `setsockopt`.
    fn raw(self, family: i32) -> Option<(i32, i32, i32)> {
        let tcp = ws::IPPROTO_TCP;
        let (inet, inet6) = (i32::from(ws::AF_INET), i32::from(ws::AF_INET6));
        Some(match self {
            SocketOption::NoDelay => (tcp, ws::TCP_NODELAY, 1),
            SocketOption::KeepAlive => (ws::SOL_SOCKET, ws::SO_KEEPALIVE, 1),
            // In seconds, as Windows 10 1709 and later take them; C's
            // `SIO_KEEPALIVE_VALS` is for those before.
            SocketOption::KeepIdle(s) => (tcp, ws::TCP_KEEPIDLE, s),
            SocketOption::KeepInterval(s) => (tcp, ws::TCP_KEEPINTVL, s),
            SocketOption::KeepCount(n) => (tcp, ws::TCP_KEEPCNT, n),
            SocketOption::TypeOfService(tos) => match family {
                f if f == inet => (ws::IPPROTO_IP, ws::IP_TOS, tos),
                f if f == inet6 => (ws::IPPROTO_IPV6, ws::IPV6_TCLASS, tos),
                _ => return None,
            },
            SocketOption::DualStack => (ws::IPPROTO_IPV6, ws::IPV6_V6ONLY, 0),
            SocketOption::FastOpenConnect
            | SocketOption::Priority(_)
            | SocketOption::BindAddressNoPort
            | SocketOption::ReceiveEcn
            | SocketOption::DiscoverMtu
            | SocketOption::ReceiveJoined
            | SocketOption::NoSynRetransmissions => return None,
        })
    }
}

/// Set `option` on the socket `fd`. The type of service is set for the
/// family the socket is bound to; on one of no family it sets nothing,
/// as the tool's `sockopt_callback` does. An option C does not set on
/// Windows sets nothing.
#[cfg(windows)]
pub fn set(fd: BorrowedSocket<'_>, option: SocketOption) -> io::Result<()> {
    if option == SocketOption::NoSynRetransmissions {
        return no_syn_retransmissions(fd);
    }
    let family = match option {
        SocketOption::TypeOfService(_) => family(fd),
        _ => i32::from(ws::AF_UNSPEC),
    };
    let Some((level, name, value)) = option.raw(family) else {
        return Ok(());
    };
    let len = i32::try_from(size_of::<i32>()).expect("an int's size fits");
    // SAFETY: `value` is an int of the length given and lives through the
    // call; `fd` is an open socket for as long as it is borrowed.
    let rc = unsafe { ws::setsockopt(sock(fd), level, name, (&raw const value).cast(), len) };
    checked(rc)?;
    Ok(())
}

/// A connect to `fd`'s peer gives up after its first SYN
/// (`SIO_TCP_INITIAL_RTO`), as C's `tcplocalhost` sets it: the default
/// round trip, and no retransmissions, as Windows 10 1709 and later take
/// it.
#[cfg(windows)]
fn no_syn_retransmissions(fd: BorrowedSocket<'_>) -> io::Result<()> {
    /// `TCP_INITIAL_RTO_PARAMETERS`.
    #[repr(C)]
    struct InitialRto {
        rtt: u16,
        max_syn_retransmissions: u8,
    }
    /// `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS`.
    const NO_SYN_RETRANSMISSIONS: u8 = 0xFE;
    let rto = InitialRto {
        rtt: 0,
        max_syn_retransmissions: NO_SYN_RETRANSMISSIONS,
    };
    let mut bytes = 0u32;
    let len = u32::try_from(size_of::<InitialRto>()).expect("fits");
    // SAFETY: `rto` is the parameters of the length given, `bytes` where
    // the call writes how much it returned, both alive through it; the
    // socket is open, and no overlapped call is made.
    let rc = unsafe {
        ws::WSAIoctl(
            sock(fd),
            ws::SIO_TCP_INITIAL_RTO,
            (&raw const rto).cast(),
            len,
            std::ptr::null_mut(),
            0,
            &raw mut bytes,
            std::ptr::null_mut(),
            None,
        )
    };
    checked(rc)?;
    Ok(())
}

/// The address family of the socket `fd`, `AF_UNSPEC` if it cannot be
/// told (`get_address_family`).
#[cfg(windows)]
fn family(fd: BorrowedSocket<'_>) -> i32 {
    // SAFETY: all-zero bytes are a valid `SOCKADDR_STORAGE`.
    let mut storage: ws::SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
    let mut len = i32::try_from(size_of::<ws::SOCKADDR_STORAGE>()).expect("its size fits");
    // SAFETY: `storage` has room for any address, `len` says so, and both
    // live through the call; `fd` is open while borrowed.
    let rc = unsafe { ws::getsockname(sock(fd), (&raw mut storage).cast(), &raw mut len) };
    if rc == 0 {
        i32::from(storage.ss_family)
    } else {
        i32::from(ws::AF_UNSPEC)
    }
}

/// The family `addr` is of, as Winsock numbers it.
#[cfg(windows)]
fn family_of(addr: SocketAddr) -> i32 {
    i32::from(match addr {
        SocketAddr::V4(_) => ws::AF_INET,
        SocketAddr::V6(_) => ws::AF_INET6,
    })
}

/// Open a TCP stream socket of `addr`'s family, speaking `protocol`,
/// nonblocking if `nonblocking` (`FIONBIO` once opened, as Windows has no
/// `SOCK_NONBLOCK`): not connected yet. Windows has no Multipath TCP:
/// asked for it, this fails as the tool's `tool_socket_open_mptcp_cb`
/// does there.
#[cfg(windows)]
pub fn open(addr: SocketAddr, protocol: Protocol, nonblocking: bool) -> io::Result<TcpSocket> {
    if protocol == Protocol::Mptcp {
        return Err(io::Error::from_raw_os_error(ws::WSAEPROTONOSUPPORT));
    }
    let s = TcpSocket::new(TcpStream::from(new_socket(
        family_of(addr),
        ws::SOCK_STREAM,
        ws::IPPROTO_TCP,
    )?));
    if nonblocking {
        s.set_nonblocking()?;
    }
    Ok(s)
}

/// Open a UDP socket of `addr`'s family, nonblocking if `nonblocking`,
/// as QUIC's are: not connected yet.
#[cfg(windows)]
pub fn open_udp(addr: SocketAddr, nonblocking: bool) -> io::Result<UdpSocket> {
    let s = UdpSocket(StdUdpSocket::from(new_socket(
        family_of(addr),
        ws::SOCK_DGRAM,
        ws::IPPROTO_UDP,
    )?));
    if nonblocking {
        s.set_nonblocking()?;
    }
    Ok(s)
}

/// The UDP socket `fd`, which an application opened and gives up: closing
/// the `UdpSocket` closes it, taken as it is, as C takes it on Windows.
///
/// # Safety
///
/// `fd` is an open datagram socket that nothing else owns or closes
/// while the `UdpSocket` lives.
#[cfg(windows)]
pub unsafe fn adopt_udp(fd: RawSocket) -> io::Result<UdpSocket> {
    // SAFETY: as the caller guarantees.
    Ok(UdpSocket(StdUdpSocket::from(unsafe {
        OwnedSocket::from_raw_socket(fd)
    })))
}

/// The socket `fd`, which an application opened and gives up: closing
/// the `TcpSocket` closes it, taken as it is, as C takes it on Windows.
///
/// # Safety
///
/// `fd` is an open socket that nothing else owns or closes while the
/// `TcpSocket` lives.
#[cfg(windows)]
pub unsafe fn adopt(fd: RawSocket) -> io::Result<TcpSocket> {
    // SAFETY: as the caller guarantees.
    Ok(TcpSocket::new(TcpStream::from(unsafe {
        OwnedSocket::from_raw_socket(fd)
    })))
}

/// Open a Unix stream socket (`AF_UNIX`, which Windows 10 has and C's
/// build uses there, `USE_UNIX_SOCKETS`), nonblocking if `nonblocking`:
/// not connected yet. It is held as a TCP socket is.
#[cfg(windows)]
pub fn open_unix(nonblocking: bool) -> io::Result<TcpSocket> {
    let s = TcpSocket::new(TcpStream::from(new_socket(
        i32::from(ws::AF_UNIX),
        ws::SOCK_STREAM,
        0,
    )?));
    if nonblocking {
        s.set_nonblocking()?;
    }
    Ok(s)
}

/// The room a Unix socket's address has for its path, its terminator or,
/// for an abstract name, the zero before it among it (`sun_path`).
#[cfg(windows)]
pub const UNIX_PATH_ROOM: usize = {
    // SAFETY: all-zero bytes are a valid `SOCKADDR_UN`.
    let un: ws::SOCKADDR_UN = unsafe { std::mem::zeroed() };
    std::mem::size_of_val(&un.sun_path)
};

/// The address of the Unix socket at `path`, or of the abstract name
/// `path` if `abstract_name`, as C writes it (`Curl_unix2addr`): the path
/// and its terminator, or a zero and the name, without one after. `None`
/// if it does not fit, or a path holds a zero byte.
#[cfg(windows)]
fn unix_address(path: &[u8], abstract_name: bool) -> Option<SockAddr> {
    if path.len() >= UNIX_PATH_ROOM || (!abstract_name && path.contains(&0)) {
        return None;
    }
    // SAFETY: all-zero bytes are a valid `SOCKADDR_UN`.
    let mut un: ws::SOCKADDR_UN = unsafe { std::mem::zeroed() };
    un.sun_family = ws::AF_UNIX;
    let at = usize::from(abstract_name);
    for (to, &b) in un.sun_path[at..].iter_mut().zip(path) {
        *to = b as i8;
    }
    let len = std::mem::offset_of!(ws::SOCKADDR_UN, sun_path) + path.len() + 1;
    // SAFETY: all-zero bytes are a valid `SOCKADDR_STORAGE`.
    let mut raw: ws::SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
    // SAFETY: `SOCKADDR_STORAGE` is large enough and aligned for any
    // socket address, `SOCKADDR_UN` among them.
    unsafe { (&raw mut raw).cast::<ws::SOCKADDR_UN>().write(un) };
    Some(SockAddr {
        raw,
        len: i32::try_from(len).expect("a Unix socket address length fits"),
    })
}

/// A socket address as Winsock reads it.
#[cfg(windows)]
struct SockAddr {
    raw: ws::SOCKADDR_STORAGE,
    len: i32,
}

#[cfg(windows)]
impl From<SocketAddr> for SockAddr {
    fn from(addr: SocketAddr) -> SockAddr {
        // SAFETY: all-zero bytes are a valid `SOCKADDR_STORAGE`.
        let mut raw: ws::SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
        let len = match addr {
            SocketAddr::V4(a) => {
                let sin = ws::SOCKADDR_IN {
                    sin_family: ws::AF_INET,
                    sin_port: a.port().to_be(),
                    sin_addr: ws::IN_ADDR {
                        S_un: ws::IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(a.ip().octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: `SOCKADDR_STORAGE` is large enough and aligned
                // for any socket address, `SOCKADDR_IN` among them.
                unsafe { (&raw mut raw).cast::<ws::SOCKADDR_IN>().write(sin) };
                size_of::<ws::SOCKADDR_IN>()
            }
            SocketAddr::V6(a) => {
                let sin6 = ws::SOCKADDR_IN6 {
                    sin6_family: ws::AF_INET6,
                    sin6_port: a.port().to_be(),
                    sin6_flowinfo: a.flowinfo(),
                    sin6_addr: ws::IN6_ADDR {
                        u: ws::IN6_ADDR_0 {
                            Byte: a.ip().octets(),
                        },
                    },
                    Anonymous: ws::SOCKADDR_IN6_0 {
                        sin6_scope_id: a.scope_id(),
                    },
                };
                // SAFETY: as above, for `SOCKADDR_IN6`.
                unsafe { (&raw mut raw).cast::<ws::SOCKADDR_IN6>().write(sin6) };
                size_of::<ws::SOCKADDR_IN6>()
            }
        };
        SockAddr {
            raw,
            len: i32::try_from(len).expect("a socket address length fits"),
        }
    }
}

/// The address Winsock wrote into `storage`, if of a family of IP's.
#[cfg(windows)]
fn socket_addr(storage: &ws::SOCKADDR_STORAGE) -> Option<SocketAddr> {
    if storage.ss_family == ws::AF_INET {
        // SAFETY: an IPv4 address Winsock wrote, which the storage,
        // aligned for any, holds.
        let sin = unsafe { &*(&raw const *storage).cast::<ws::SOCKADDR_IN>() };
        // SAFETY: every field of the union is a reading of the same four
        // bytes.
        let ip = std::net::Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
        Some(SocketAddr::from((ip, u16::from_be(sin.sin_port))))
    } else if storage.ss_family == ws::AF_INET6 {
        // SAFETY: as above, IPv6's.
        let sin6 = unsafe { &*(&raw const *storage).cast::<ws::SOCKADDR_IN6>() };
        // SAFETY: as above, the sixteen bytes.
        let ip = unsafe { sin6.sin6_addr.u.Byte };
        // SAFETY: as above, the scope's four.
        let scope = unsafe { sin6.Anonymous.sin6_scope_id };
        Some(SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::from(ip),
            u16::from_be(sin6.sin6_port),
            sin6.sin6_flowinfo,
            scope,
        )))
    } else {
        None
    }
}

/// Whether the system has a working IPv6 stack: an IPv6 datagram socket
/// opens, and is closed at once (`Curl_probeipv6`). Only running out of
/// memory is an error; any other failure is no IPv6.
#[cfg(windows)]
pub fn probe_ipv6() -> io::Result<bool> {
    match new_socket(i32::from(ws::AF_INET6), ws::SOCK_DGRAM, 0) {
        Ok(s) => {
            drop(s);
            Ok(true)
        }
        Err(err) => probe_failed(err),
    }
}

/// What the probe's socket failing to open with `err` means: running out
/// of memory (`WSA_NOT_ENOUGH_MEMORY`, C's `SOCKENOMEM` there) is an
/// error, anything else no IPv6.
#[cfg(windows)]
fn probe_failed(err: io::Error) -> io::Result<bool> {
    match err.raw_os_error() {
        Some(ws::WSA_NOT_ENOUGH_MEMORY) => Err(err),
        _ => Ok(false),
    }
}

/// The index of the network interface named `name`: none on Windows,
/// where C's build has no `if_nametoindex` (`HAVE_IF_NAMETOINDEX` is
/// probed only off Windows), so a zone id is never a name there.
#[cfg(windows)]
pub fn interface_index(name: &[u8]) -> Option<NonZeroU32> {
    let _ = name;
    None
}

/// The machine's host name (`gethostname`), read into `buf`: as much of
/// it as fits with its terminator, up to that terminator; `None` if the
/// system cannot say it, as when Winsock is not started.
#[cfg(windows)]
pub fn host_name(buf: &mut [u8]) -> Option<&[u8]> {
    if buf.is_empty() {
        return None;
    }
    let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
    // SAFETY: `buf` is valid for writes of the `len` bytes the call is
    // told, and writes no further than.
    let rc = unsafe { ws::gethostname(buf.as_mut_ptr(), len) };
    if rc != 0 {
        return None;
    }
    // A name cut to fit may lack its terminator (`name[namelen - 1]`).
    let last = buf.len() - 1;
    buf[last] = 0;
    let n = buf.iter().position(|&b| b == 0).expect("terminated");
    Some(&buf[..n])
}

/// The scope for a link-local address given without one: none on Windows,
/// where C has no `getifaddrs` to find an interface by (`get_scope_id`).
#[cfg(windows)]
pub fn link_local_scope() -> Option<NonZeroU32> {
    None
}

/// The system's numbers for the address families, as C's traces show
/// them.
#[cfg(windows)]
pub const AF_INET: i32 = ws::AF_INET as i32;
#[cfg(windows)]
pub const AF_INET6: i32 = ws::AF_INET6 as i32;

/// What the interface asked for has: on Windows nothing, as C's
/// `Curl_if2ip` finds no interface without `getifaddrs`, so an interface
/// name given is taken as a host name, as C takes it there.
#[cfg(windows)]
pub fn interface_address(
    name: &[u8],
    v6: bool,
    remote_scope: Ipv6Scope,
    scope_id: u32,
) -> InterfaceAddress {
    let _ = (name, v6, remote_scope, scope_id);
    InterfaceAddress::NotFound(0)
}

/// Bind the local end of the socket `fd` to `addr`, before it connects.
#[cfg(windows)]
fn bind_fd(fd: BorrowedSocket<'_>, addr: SocketAddr) -> io::Result<()> {
    let storage = SockAddr::from(addr);
    // SAFETY: `storage` holds a sockaddr of `addr`'s family, valid for
    // the length given, and lives through the call; the socket is open.
    let rc = unsafe { ws::bind(sock(fd), (&raw const storage.raw).cast(), storage.len) };
    checked(rc)?;
    Ok(())
}

/// Make the socket `fd` nonblocking, as `curlx_nonblock` does on Windows
/// (`ioctlsocket` with `FIONBIO`).
#[cfg(windows)]
fn set_fd_nonblocking(fd: BorrowedSocket<'_>) -> io::Result<()> {
    let mut on = 1u32;
    // SAFETY: `on` is the `u_long` the request reads, alive through the
    // call; the socket is open.
    checked(unsafe { ws::ioctlsocket(sock(fd), ws::FIONBIO, &raw mut on) })?;
    Ok(())
}

/// Start connecting the socket `fd` to `addr` (`connect`), which goes on
/// in the background on a nonblocking socket; a datagram socket's is
/// decided at once.
#[cfg(windows)]
fn connect_fd(fd: BorrowedSocket<'_>, addr: SocketAddr) -> io::Result<Connect> {
    let storage = SockAddr::from(addr);
    connect_to(fd, &storage)
}

#[cfg(windows)]
fn connect_to(fd: BorrowedSocket<'_>, storage: &SockAddr) -> io::Result<Connect> {
    // SAFETY: `storage` holds a socket address, valid for the length
    // given, and lives through the call; the socket is open.
    let rc = unsafe { ws::connect(sock(fd), (&raw const storage.raw).cast(), storage.len) };
    if rc == 0 {
        return Ok(Connect::Done);
    }
    connect_failed(last_error())
}

/// What a connect that did not connect at once means: under way on
/// `WSAEINPROGRESS` or `WSAEWOULDBLOCK`, which a nonblocking connect
/// gives, failed on any other (`socket_connect_result`).
#[cfg(windows)]
fn connect_failed(err: io::Error) -> io::Result<Connect> {
    match err.raw_os_error() {
        Some(ws::WSAEINPROGRESS | ws::WSAEWOULDBLOCK) => Ok(Connect::InProgress),
        _ => Err(err),
    }
}

/// What a receive's result means: `WSAEWOULDBLOCK` would block, and no
/// other, as Winsock has no `EINTR` to read there (`cf_socket_recv`).
#[cfg(windows)]
fn received(got: io::Result<usize>) -> io::Result<Recv> {
    match got {
        Ok(n) => Ok(NonZeroUsize::new(n).map_or(Recv::Eof, Recv::Data)),
        Err(e) if e.raw_os_error() == Some(ws::WSAEWOULDBLOCK) => Ok(Recv::WouldBlock),
        Err(e) => Err(e),
    }
}

/// What a send's result means: `WSAEWOULDBLOCK` would block, and no other
/// (`cf_socket_send`).
#[cfg(windows)]
fn sent(took: io::Result<usize>) -> io::Result<Sent> {
    match took {
        Ok(n) => {
            let n = NonZeroUsize::new(n).expect("a send of some bytes takes some");
            Ok(Sent::Bytes(n))
        }
        Err(e) if e.raw_os_error() == Some(ws::WSAEWOULDBLOCK) => Ok(Sent::WouldBlock),
        Err(e) => Err(e),
    }
}

/// A datagram was too large for the path (`WSAEMSGSIZE`), which a send
/// may fail with.
#[cfg(windows)]
pub const TOO_LARGE: i32 = ws::WSAEMSGSIZE;

/// The datagram `got` filled `buf` with: a datagram larger than `buf`
/// fails with `WSAEMSGSIZE` on Windows, having filled it, where Unix cuts
/// it to fit without a word; both are as much of it as fits.
#[cfg(windows)]
fn cut_to_fit<T>(got: io::Result<T>, filled: impl FnOnce() -> T) -> io::Result<T> {
    match got {
        Err(e) if e.raw_os_error() == Some(ws::WSAEMSGSIZE) => Ok(filled()),
        other => other,
    }
}

#[cfg(windows)]
impl TcpSocket {
    pub fn fd(&self) -> BorrowedSocket<'_> {
        self.0.as_socket()
    }

    /// Start connecting it, a Unix socket, to the one at `path`, or of
    /// the abstract name `path` if `abstract_name`: refused with
    /// `WSAEINVAL` if the address cannot hold it (see [`UNIX_PATH_ROOM`]).
    pub fn connect_unix(&self, path: &[u8], abstract_name: bool) -> io::Result<Connect> {
        let Some(storage) = unix_address(path, abstract_name) else {
            return Err(io::Error::from_raw_os_error(ws::WSAEINVAL));
        };
        connect_to(self.fd(), &storage)
    }

    /// Listen on it, bound, for `backlog` connections at most waiting
    /// (`listen`).
    pub fn listen(&self, backlog: i32) -> io::Result<()> {
        // SAFETY: `listen` takes no pointers; the socket is open.
        checked(unsafe { ws::listen(sock(self.fd()), backlog) })?;
        Ok(())
    }

    /// The connection waiting on it, listening, accepted and made
    /// nonblocking, as C's `cf_tcp_accept_connect` makes it (`accept`,
    /// then `FIONBIO`: Windows has no `accept4`); none if none waits.
    pub fn accept(&self) -> io::Result<Option<TcpSocket>> {
        // SAFETY: a null address and length ask for no peer address; the
        // socket is open.
        let s = unsafe { ws::accept(sock(self.fd()), std::ptr::null_mut(), std::ptr::null_mut()) };
        if s == ws::INVALID_SOCKET {
            let e = last_error();
            if e.raw_os_error() == Some(ws::WSAEWOULDBLOCK) {
                return Ok(None);
            }
            return Err(e);
        }
        // SAFETY: `s` was just accepted and is owned by nothing else.
        let accepted = TcpSocket::new(TcpStream::from(unsafe {
            OwnedSocket::from_raw_socket(s as RawSocket)
        }));
        accepted.set_nonblocking()?;
        Ok(Some(accepted))
    }

    /// Let go of the socket without closing it: the caller closes it, as
    /// an application's own closer does.
    pub fn into_raw(self) -> RawSocket {
        self.0.into_raw_socket()
    }

    /// Size its send buffer to what the system finds ideal for the
    /// connection now (`SIO_IDEAL_SEND_BACKLOG_QUERY`, then `SO_SNDBUF`),
    /// as C's `win_update_sndbuf_size` does after a send, if that is not
    /// `current`, the size set last: the size set, or `None` if it was
    /// already that or could not be asked or set. How often to ask is the
    /// caller's (C asks at most once a second).
    pub fn fit_send_buffer(&self, current: u32) -> Option<u32> {
        /// `SIO_IDEAL_SEND_BACKLOG_QUERY`.
        const IDEAL_SEND_BACKLOG_QUERY: u32 = 0x4004_747B;
        let mut ideal = 0u32;
        let mut len = 0u32;
        let room = u32::try_from(size_of::<u32>()).expect("fits");
        // SAFETY: `ideal` is the `ULONG` the query writes, `len` where it
        // says how much, both alive through the call; nothing is read, and
        // no overlapped call is made.
        let rc = unsafe {
            ws::WSAIoctl(
                sock(self.fd()),
                IDEAL_SEND_BACKLOG_QUERY,
                std::ptr::null(),
                0,
                (&raw mut ideal).cast(),
                room,
                &raw mut len,
                std::ptr::null_mut(),
                None,
            )
        };
        if rc != 0 || ideal == current {
            return None;
        }
        let len = i32::try_from(size_of::<u32>()).expect("fits");
        // SAFETY: `ideal` is a value of the length given, alive through
        // the call; the socket is open.
        let rc = unsafe {
            ws::setsockopt(
                sock(self.fd()),
                ws::SOL_SOCKET,
                ws::SO_SNDBUF,
                (&raw const ideal).cast(),
                len,
            )
        };
        (rc == 0).then_some(ideal)
    }
}

#[cfg(windows)]
impl UdpSocket {
    pub fn fd(&self) -> BorrowedSocket<'_> {
        self.0.as_socket()
    }

    /// Receive one datagram into `buf`, which must not be empty: as much
    /// of it as fits. An empty datagram, which no peer of ours sends, is
    /// passed over for the next.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Recv> {
        assert!(!buf.is_empty(), "a receive needs room");
        let room = buf.len();
        loop {
            match received(cut_to_fit(self.0.recv(buf), || room))? {
                Recv::Eof => continue,
                got => return Ok(got),
            }
        }
    }

    /// Receive one datagram into `buf`, which must not be empty, and
    /// whom it came from (`recvfrom`): as much of it as fits, an empty one
    /// too; none if none waits.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        assert!(!buf.is_empty(), "a receive needs room");
        // SAFETY: all-zero bytes are a valid `SOCKADDR_STORAGE`.
        let mut from: ws::SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
        let mut len = i32::try_from(size_of::<ws::SOCKADDR_STORAGE>()).expect("fits");
        let room = i32::try_from(buf.len()).unwrap_or(i32::MAX);
        // SAFETY: `buf` is writable for the `room` bytes the call is told,
        // `from` has room for any address and `len` says so, all alive
        // through the call; the socket is open.
        let rc = unsafe {
            ws::recvfrom(
                sock(self.fd()),
                buf.as_mut_ptr(),
                room,
                0,
                (&raw mut from).cast(),
                &raw mut len,
            )
        };
        let got = if rc == ws::SOCKET_ERROR {
            Err(last_error())
        } else {
            Ok(usize::try_from(rc).expect("a count"))
        };
        match cut_to_fit(got, || usize::try_from(room).expect("a count")) {
            Ok(n) => {
                let Some(addr) = socket_addr(&from) else {
                    return Err(io::Error::from_raw_os_error(ws::WSAEAFNOSUPPORT));
                };
                Ok(Some((n, addr)))
            }
            Err(e) if e.raw_os_error() == Some(ws::WSAEWOULDBLOCK) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Let go of the socket without closing it: the caller closes it, as
    /// an application's own closer does.
    pub fn into_raw(self) -> RawSocket {
        self.0.into_raw_socket()
    }
}

#[cfg(test)]
mod room_tests {
    use super::*;

    /// A slot taken as bytes is zeroes where nothing was written, keeps
    /// what was, and is read back as far as it was written; the slots
    /// are apart.
    #[test]
    fn a_slot_taken_as_bytes_is_zeroed_once() {
        let mut room = DatagramRoom::try_new(3, 8).unwrap();
        assert_eq!(room.slots(), 3);
        assert_eq!(room.datagram(1, 0), b"");
        let slot = room.slot_mut(1);
        assert_eq!(slot, [0; 8]);
        slot[..3].copy_from_slice(b"abc");
        assert_eq!(room.datagram(1, 3), b"abc");
        assert_eq!(room.datagram(1, 8), b"abc\0\0\0\0\0");
        // Taken again, what it held is still there.
        assert_eq!(room.slot_mut(1), b"abc\0\0\0\0\0");
        room.slot_mut(2).fill(7);
        assert_eq!(room.datagram(1, 8), b"abc\0\0\0\0\0");
        assert_eq!(room.datagram(2, 8), [7; 8]);
    }

    /// What no receive wrote is never read: the room's bytes are
    /// unwritten until then.
    #[test]
    #[should_panic(expected = "a datagram is read where a receive wrote it")]
    fn a_slot_is_not_read_past_what_was_written() {
        let room = DatagramRoom::try_new(2, 8).unwrap();
        room.datagram(0, 1);
    }

    /// A room holds a batch at most, each slot with room.
    #[test]
    #[should_panic(expected = "a room is a batch at most")]
    fn a_room_larger_than_a_batch_is_refused() {
        DatagramRoom::try_new(BATCH + 1, 8).ok();
    }

    /// A room no allocation holds fails as out of memory.
    #[test]
    fn a_room_too_large_fails() {
        assert!(DatagramRoom::try_new(2, usize::MAX).is_err());
        assert!(DatagramRoom::try_new(1, usize::MAX).is_err());
    }
}

#[cfg(all(test, unix))]
mod control_tests {
    use super::*;

    /// What `control_of` reads of one control message of `level` and
    /// `kind` whose length says it carries `said` bytes, `data` following
    /// its header whatever the length says, for a datagram of `family`.
    fn read_one(
        level: libc::c_int,
        kind: libc::c_int,
        said: usize,
        data: &[u8],
        family: libc::c_int,
    ) -> (Option<NonZeroUsize>, u8) {
        let mut room = [0u64; 8];
        let base = room.as_mut_ptr().cast::<u8>();
        // SAFETY: all zeroes is a valid header.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_control = base.cast();
        hdr.msg_controllen = size_of_val(&room) as _;
        // SAFETY: the room is aligned for a header and holds one.
        let cm = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
        assert!(!cm.is_null());
        // SAFETY: a size computation, no pointer.
        let len = unsafe { libc::CMSG_LEN(u32::try_from(said).unwrap()) };
        // SAFETY: the header at the start of the room, which nothing else
        // points to meanwhile.
        let header = unsafe { &mut *cm };
        header.cmsg_level = level;
        header.cmsg_type = kind;
        header.cmsg_len = len as _;
        // SAFETY: the data follows the header within the room.
        let at = unsafe { libc::CMSG_DATA(cm) };
        assert!(at as usize - base as usize + data.len() <= size_of_val(&room));
        // SAFETY: `data`'s few bytes fit after the header, as checked.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), at, data.len()) };
        // The one message is the last.
        let longest = u32::try_from(said.max(data.len())).unwrap();
        // SAFETY: a size computation, no pointer.
        hdr.msg_controllen = unsafe { libc::CMSG_SPACE(longest) } as _;
        control_of(&hdr, family as libc::sa_family_t)
    }

    /// A datagram the kernel joined none into is one packet, its own
    /// length; an empty one holds none.
    #[test]
    fn a_datagram_not_joined_is_one_packet() {
        let d = |len, segment| Datagram {
            len,
            segment: NonZeroUsize::new(segment),
            ..Datagram::default()
        };
        assert_eq!(d(100, 0).packet_size(), NonZeroUsize::new(100));
        assert_eq!(d(250, 100).packet_size(), NonZeroUsize::new(100));
        assert_eq!(d(0, 0).packet_size(), None);
    }

    /// A control message is read only as far as its length says it goes,
    /// as C checks it against `CMSG_LEN` of what its kind carries: one cut
    /// short tells nothing, though bytes follow its header.
    #[test]
    fn a_control_message_is_read_only_as_far_as_its_length() {
        let int = size_of::<libc::c_int>();
        let tclass = 2 as libc::c_int;
        let v4 = libc::AF_INET;
        let v6 = libc::AF_INET6;
        // The type of service: its one byte.
        let tos = (libc::IPPROTO_IP, IPV4_TOS_MESSAGE);
        assert_eq!(read_one(tos.0, tos.1, 1, &[3], v4), (None, 3));
        assert_eq!(read_one(tos.0, tos.1, 0, &[3], v4), (None, 0));
        // The traffic class: an int.
        let class = (libc::IPPROTO_IPV6, libc::IPV6_TCLASS);
        assert_eq!(
            read_one(class.0, class.1, int, &tclass.to_ne_bytes(), v6),
            (None, 2)
        );
        assert_eq!(
            read_one(class.0, class.1, 1, &tclass.to_ne_bytes(), v6),
            (None, 0)
        );
        // The joined packets' size: an int, which Linux alone says.
        #[cfg(target_os = "linux")]
        {
            let size = 1200 as libc::c_int;
            let gro = (libc::SOL_UDP, libc::UDP_GRO);
            assert_eq!(
                read_one(gro.0, gro.1, int, &size.to_ne_bytes(), v4),
                (NonZeroUsize::new(1200), 0)
            );
            assert_eq!(
                read_one(gro.0, gro.1, 2, &size.to_ne_bytes(), v4),
                (None, 0)
            );
            // A size of none is no size told.
            let none = 0 as libc::c_int;
            assert_eq!(
                read_one(gro.0, gro.1, int, &none.to_ne_bytes(), v4),
                (None, 0)
            );
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    use super::*;
    use crate::poll::{Events, PollFd, poll};

    /// Open a nonblocking socket, Nagle's algorithm off, and start
    /// connecting it to `addr`, as curl does by default.
    fn connect(addr: SocketAddr) -> io::Result<(TcpSocket, Connect)> {
        let s = open(addr, Protocol::Tcp, true)?;
        s.set(SocketOption::NoDelay)?;
        let state = s.connect(addr)?;
        Ok((s, state))
    }

    /// A socket bound and listening takes a connection only once one
    /// comes, accepted nonblocking and close-on-exec, its peer named; a
    /// socket that does not listen refuses the connect.
    #[test]
    fn a_listening_socket_accepts_a_connection() {
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let s = open(any, Protocol::Tcp, true).unwrap();
        s.bind(any).unwrap();
        let at = s.local_addr().unwrap();
        // Bound, not listening: nothing can connect to it yet.
        assert!(std::net::TcpStream::connect(at).is_err());
        s.listen(1).unwrap();
        assert!(s.accept().unwrap().is_none(), "none waits yet");
        let peer = std::net::TcpStream::connect(at).unwrap();
        assert_eq!(ready(&s, Events::IN), Events::IN);
        let accepted = s.accept().unwrap().expect("the connection waiting");
        assert_eq!(accepted.peer_addr().unwrap(), peer.local_addr().unwrap());
        let fd = accepted.fd().as_raw_fd();
        // SAFETY: `fcntl` reads the status flags of an open descriptor.
        let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        // SAFETY: and its descriptor flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(status & libc::O_NONBLOCK, 0, "nonblocking");
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "close-on-exec");
    }

    /// The host name is the kernel's, and a buffer too small for it gets
    /// none of it, or a cut that ends inside it, never past its end.
    #[test]
    fn the_host_name_is_the_kernel_s() {
        #[cfg(target_os = "linux")]
        let kernel = std::fs::read("/proc/sys/kernel/hostname").unwrap();
        #[cfg(target_vendor = "apple")]
        let kernel = std::process::Command::new("sysctl")
            .args(["-n", "kern.hostname"])
            .output()
            .unwrap()
            .stdout;
        let kernel = kernel.strip_suffix(b"\n").unwrap_or(&kernel);
        let mut buf = [0xffu8; 1025];
        assert_eq!(host_name(&mut buf), Some(kernel));
        let mut short = [0xffu8; 2];
        match host_name(&mut short) {
            None => {}
            Some(cut) => assert!(cut.len() <= 1 && kernel.starts_with(cut), "{cut:?}"),
        }
        assert_eq!(host_name(&mut []), None);
    }

    /// The int value of option `name` at `level` on `s`.
    fn option(s: BorrowedFd<'_>, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = -1;
        let mut len = libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap();
        // SAFETY: `value` is an int of the length given, and both live
        // through the call; `s` is open.
        let rc = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                level,
                name,
                (&raw mut value).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        value
    }

    /// Wait for `s` to be ready for `events`, for at most five seconds.
    fn ready(s: &TcpSocket, events: Events) -> Events {
        let mut fds = [PollFd::new(s.fd(), events)];
        assert_eq!(
            poll(&mut fds, Duration::from_secs(5)).unwrap(),
            1,
            "ready in time"
        );
        fds[0].revents()
    }

    /// Connected either at once or once it polls writable, with no error;
    /// the listener then has the peer.
    fn connected(listener: &TcpListener) -> (TcpSocket, TcpStream) {
        let (s, state) = connect(listener.local_addr().unwrap()).unwrap();
        if state == Connect::InProgress {
            assert!(ready(&s, Events::OUT).contains(Events::OUT));
        }
        assert!(s.take_error().unwrap().is_none());
        let (peer, from) = listener.accept().unwrap();
        assert_eq!(from, s.local_addr().unwrap());
        assert_eq!(s.peer_addr().unwrap(), listener.local_addr().unwrap());
        (s, peer)
    }

    /// A UDP socket connects at once to its one peer, and each send and
    /// receive is one datagram, as QUIC's sockets are; with nothing to
    /// read, a receive would block, and the socket is nonblocking.
    /// An unconnected UDP socket sends a datagram to an address and reads
    /// one with its sender, as much as fits; none when none waits.
    #[test]
    #[cfg_attr(miri, ignore = "Miri opens TCP sockets only")]
    fn an_unconnected_udp_socket_sends_to_and_receives_from() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = peer.local_addr().unwrap();
        let s = open_udp(at, true).unwrap();
        s.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(s.recv_from(&mut buf).unwrap(), None);
        assert_eq!(s.send_to(b"ping", at).unwrap(), 4);
        let mut got = [0u8; 8];
        let (n, from) = peer.recv_from(&mut got).unwrap();
        assert_eq!(&got[..n], b"ping");
        peer.send_to(b"pong!", from).unwrap();
        let mut fds = [PollFd::new(s.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(s.recv_from(&mut buf).unwrap(), Some((4, at)));
        assert_eq!(&buf, b"pong");
        assert_eq!(s.recv_from(&mut buf).unwrap(), None, "the rest is lost");
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri opens TCP sockets only")]
    fn a_udp_socket_moves_one_datagram_a_call() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = peer.local_addr().unwrap();
        let s = open_udp(at, true).unwrap();
        assert_eq!(
            option(s.fd(), libc::SOL_SOCKET, libc::SO_TYPE),
            libc::SOCK_DGRAM
        );
        assert_eq!(s.connect(at).unwrap(), Connect::Done);
        let mut buf = [0u8; 64];
        assert_eq!(s.recv(&mut buf).unwrap(), Recv::WouldBlock);
        assert_eq!(
            s.send(b"one").unwrap(),
            Sent::Bytes(NonZeroUsize::new(3).unwrap())
        );
        assert_eq!(
            s.send(b"two!").unwrap(),
            Sent::Bytes(NonZeroUsize::new(4).unwrap())
        );
        let (n, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"one"[..], s.local_addr().unwrap()));
        let (n, _) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"two!");
        peer.send_to(b"", from).unwrap();
        peer.send_to(b"back", from).unwrap();
        peer.send_to(b"again", from).unwrap();
        let mut fds = [PollFd::new(s.fd(), Events::IN)];
        // The empty datagram is passed over. macOS's loopback may wake the
        // poll for it alone, the next not yet queued: the receive then
        // would block, and the socket is polled again.
        let got = loop {
            assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
            match s.recv(&mut buf).unwrap() {
                Recv::WouldBlock => continue,
                got => break got,
            }
        };
        assert_eq!(got, Recv::Data(NonZeroUsize::new(4).unwrap()));
        assert_eq!(&buf[..4], b"back");
        // A datagram larger than the room is cut to it, the rest lost.
        // macOS's loopback may queue it only after the first is read.
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        let mut small = [0u8; 2];
        assert_eq!(
            s.recv(&mut small).unwrap(),
            Recv::Data(NonZeroUsize::new(2).unwrap())
        );
        assert_eq!(&small, b"ag");
        assert_eq!(s.recv(&mut buf).unwrap(), Recv::WouldBlock);
        assert!(s.take_error().unwrap().is_none());
    }

    /// QUIC's socket options are set for the socket's family, as C sets
    /// them (`cf_udp_setup_quic`).
    #[test]
    #[cfg_attr(miri, ignore = "Miri opens TCP sockets only")]
    fn quic_s_options_are_set_for_the_family() {
        let v4 = open_udp("127.0.0.1:1".parse().unwrap(), true).unwrap();
        v4.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let v6 = open_udp("[::1]:1".parse().unwrap(), true).unwrap();
        v6.bind("[::1]:0".parse().unwrap()).unwrap();
        for s in [&v4, &v6] {
            for o in [
                SocketOption::ReceiveEcn,
                SocketOption::DiscoverMtu,
                SocketOption::ReceiveJoined,
            ] {
                s.set(o).unwrap();
            }
            #[cfg(target_os = "linux")]
            assert_eq!(option(s.fd(), libc::IPPROTO_UDP, libc::UDP_GRO), 1);
        }
        assert_eq!(option(v4.fd(), libc::IPPROTO_IP, libc::IP_RECVTOS), 1);
        #[cfg(target_os = "linux")]
        assert_eq!(
            option(v4.fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
            libc::IP_PMTUDISC_DO
        );
        #[cfg(target_vendor = "apple")]
        assert_ne!(option(v4.fd(), libc::IPPROTO_IP, libc::IP_DONTFRAG), 0);
        assert_eq!(
            option(v6.fd(), libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS),
            1
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            option(v6.fd(), libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
            libc::IPV6_PMTUDISC_DO
        );
        #[cfg(target_vendor = "apple")]
        assert_ne!(option(v6.fd(), libc::IPPROTO_IPV6, IPV6_DONTFRAG), 0);
    }

    /// Each datagram sent goes alone, as macOS cannot cut a send, and is
    /// received alone, one a call, told its ECN bits and its sender.
    #[test]
    #[cfg(target_vendor = "apple")]
    fn datagrams_are_sent_and_received_one_a_call() {
        let r = open_udp("127.0.0.1:1".parse().unwrap(), true).unwrap();
        r.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        r.set(SocketOption::ReceiveEcn).unwrap();
        let at = r.local_addr().unwrap();
        let s = open_udp(at, true).unwrap();
        s.set(SocketOption::TypeOfService(2)).unwrap();
        assert_eq!(s.connect(at).unwrap(), Connect::Done);
        let from = Some(s.local_addr().unwrap());
        let bytes: Vec<u8> = (0..250u8).collect();
        for chunk in bytes.chunks(100) {
            assert_eq!(send_cut(&s, chunk, 100).unwrap(), chunk.len());
        }
        let mut buf = DatagramRoom::try_new(4, 128).unwrap();
        let mut out = [Datagram::default(); 4];
        let mut fds = [PollFd::new(r.fd(), Events::IN)];
        for (i, len) in [100, 100, 50].into_iter().enumerate() {
            assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
            assert_eq!(r.recv_batch(&mut buf, &mut out).unwrap(), 1);
            let d = Datagram {
                len,
                segment: None,
                ecn: 2,
                from,
            };
            assert_eq!(out[0], d);
            assert_eq!(buf.datagram(0, len), &bytes[i * 100..i * 100 + len]);
        }
        let err = r.recv_batch(&mut buf, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    /// A send longer than one datagram is a caller's mistake on macOS,
    /// which cannot cut it.
    #[test]
    #[cfg(target_vendor = "apple")]
    #[should_panic(expected = "the system cannot cut a send")]
    fn a_send_longer_than_a_segment_is_refused() {
        let s = open_udp("127.0.0.1:1".parse().unwrap(), true).unwrap();
        s.connect("127.0.0.1:9".parse().unwrap()).unwrap();
        send_cut(&s, &[0; 200], 100).ok();
    }

    /// One send of segments is that many datagrams, the last what is
    /// left; a receiver that takes them joined gets them as one, told the
    /// segments' size; each is told its ECN bits and its sender.
    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "Miri opens TCP sockets only")]
    fn segments_sent_are_received_apart_or_joined() {
        let r = open_udp("127.0.0.1:1".parse().unwrap(), true).unwrap();
        r.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        r.set(SocketOption::ReceiveEcn).unwrap();
        let at = r.local_addr().unwrap();
        let s = open_udp(at, true).unwrap();
        s.set(SocketOption::TypeOfService(2)).unwrap();
        assert_eq!(s.connect(at).unwrap(), Connect::Done);
        let from = Some(s.local_addr().unwrap());
        let bytes: Vec<u8> = (0..250u8).collect();
        assert_eq!(send_cut(&s, &bytes, 100).unwrap(), 250);
        let mut buf = DatagramRoom::try_new(4, 128).unwrap();
        let mut out = [Datagram::default(); 4];
        let mut fds = [PollFd::new(r.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        let n = r.recv_batch(&mut buf, &mut out).unwrap();
        assert_eq!(n, 3);
        for (i, len) in [100, 100, 50].into_iter().enumerate() {
            let d = Datagram {
                len,
                segment: None,
                ecn: 2,
                from,
            };
            assert_eq!(out[i], d);
            let sent = &bytes[i * 100..i * 100 + len];
            assert_eq!(buf.datagram(i, len), sent);
        }
        let err = r.recv_batch(&mut buf, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        r.set(SocketOption::ReceiveJoined).unwrap();
        assert_eq!(send_cut(&s, &bytes, 100).unwrap(), 250);
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        let mut big = DatagramRoom::try_new(1, SLOT).unwrap();
        let mut one = [Datagram::default(); 1];
        assert_eq!(r.recv_batch(&mut big, &mut one).unwrap(), 1);
        let joined = Datagram {
            len: 250,
            segment: NonZeroUsize::new(100),
            ecn: 2,
            from,
        };
        assert_eq!(one[0], joined);
        assert_eq!(big.datagram(0, 250), &bytes[..]);
        // One segment's worth goes as it is, with no segmenting asked.
        assert_eq!(send_cut(&s, &bytes[..100], 100).unwrap(), 100);
    }

    /// IPv6 works here, as `connects_over_ipv4_and_ipv6` needs.
    #[test]
    #[cfg_attr(miri, ignore = "Miri opens TCP sockets only")]
    fn the_probe_finds_ipv6() {
        assert!(probe_ipv6().unwrap());
    }

    /// The probe's socket failing to open is no IPv6, whatever the
    /// reason, unless memory ran out (`Curl_probeipv6`, `socket_open`).
    #[test]
    fn a_failed_probe_is_no_ipv6_unless_memory_ran_out() {
        for errno in [libc::EAFNOSUPPORT, libc::EMFILE, libc::EACCES] {
            assert!(!probe_failed(os(errno)).unwrap(), "{errno}");
        }
        let err = probe_failed(os(libc::ENOMEM)).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOMEM));
    }

    /// A system call's failure `errno`, as std reports it.
    fn os(errno: libc::c_int) -> io::Error {
        io::Error::from_raw_os_error(errno)
    }

    /// A signal interrupting a receive or a send would block, as C reads
    /// `EINTR` there, and so does a send's `EINPROGRESS`; a connect it
    /// interrupts failed, as C takes only `EINPROGRESS` and `EAGAIN` for
    /// under way (`cf_socket_recv`, `cf_socket_send`,
    /// `socket_connect_result`).
    #[test]
    fn an_interrupted_call_reads_as_c_reads_it() {
        fn errno<T>(r: io::Result<T>) -> Result<T, Option<i32>> {
            r.map_err(|e| e.raw_os_error())
        }
        assert_eq!(errno(received(Err(os(libc::EINTR)))), Ok(Recv::WouldBlock));
        assert_eq!(errno(received(Err(os(libc::EAGAIN)))), Ok(Recv::WouldBlock));
        assert_eq!(
            errno(received(Err(os(libc::EINPROGRESS)))),
            Err(Some(libc::EINPROGRESS))
        );
        assert_eq!(
            errno(received(Err(os(libc::ECONNRESET)))),
            Err(Some(libc::ECONNRESET))
        );
        assert_eq!(errno(received(Ok(0))), Ok(Recv::Eof));
        assert_eq!(
            errno(received(Ok(3))),
            Ok(Recv::Data(NonZeroUsize::new(3).unwrap()))
        );
        for would_block in [libc::EINTR, libc::EAGAIN, libc::EINPROGRESS] {
            assert_eq!(errno(sent(Err(os(would_block)))), Ok(Sent::WouldBlock));
        }
        assert_eq!(errno(sent(Err(os(libc::EPIPE)))), Err(Some(libc::EPIPE)));
        assert_eq!(
            errno(sent(Ok(2))),
            Ok(Sent::Bytes(NonZeroUsize::new(2).unwrap()))
        );
        for under_way in [libc::EINPROGRESS, libc::EAGAIN] {
            assert_eq!(
                errno(connect_failed(os(under_way))),
                Ok(Connect::InProgress)
            );
        }
        assert_eq!(
            errno(connect_failed(os(libc::EINTR))),
            Err(Some(libc::EINTR))
        );
        assert_eq!(
            errno(connect_failed(os(libc::ECONNREFUSED))),
            Err(Some(libc::ECONNREFUSED))
        );
    }

    /// Each option reaches the kernel's socket as C sets it: Nagle's
    /// algorithm off, keepalive on with its times and count, the type of
    /// service for the socket's family, and the priority.
    #[test]
    #[cfg_attr(miri, ignore = "Miri sets few socket options")]
    fn a_socket_is_set_as_asked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = open(addr, Protocol::Tcp, true).unwrap();
        let tcp = libc::IPPROTO_TCP;
        assert_eq!(
            option(s.fd(), tcp, libc::TCP_NODELAY),
            0,
            "Nagle on until set"
        );
        for o in [
            SocketOption::NoDelay,
            SocketOption::KeepAlive,
            SocketOption::KeepIdle(30),
            SocketOption::KeepInterval(20),
            SocketOption::KeepCount(4),
            SocketOption::Priority(3),
            SocketOption::FastOpenConnect,
        ] {
            s.set(o).unwrap();
        }
        // A flag set reads back as some bit: macOS's are not 1.
        assert_ne!(option(s.fd(), tcp, libc::TCP_NODELAY), 0);
        assert_ne!(option(s.fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        assert_eq!(option(s.fd(), tcp, libc::TCP_KEEPINTVL), 20);
        assert_eq!(option(s.fd(), tcp, libc::TCP_KEEPCNT), 4);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(option(s.fd(), tcp, libc::TCP_KEEPIDLE), 30);
            assert_eq!(option(s.fd(), libc::SOL_SOCKET, libc::SO_PRIORITY), 3);
            assert_eq!(option(s.fd(), tcp, libc::TCP_FASTOPEN_CONNECT), 1);
            // One the kernel refuses is an error, as C's `setsockopt`
            // call sees it: an idle time is at least a second.
            let refused = s.set(SocketOption::KeepIdle(0)).unwrap_err();
            assert_eq!(refused.raw_os_error(), Some(libc::EINVAL));
            assert_eq!(
                option(s.fd(), tcp, libc::TCP_KEEPIDLE),
                30,
                "left as it was"
            );
        }
        // macOS's idle time is `TCP_KEEPALIVE`; it has no priority, and
        // fast open is the connect's to ask for.
        #[cfg(target_vendor = "apple")]
        {
            assert_eq!(option(s.fd(), tcp, libc::TCP_KEEPALIVE), 30);
            assert!(s.1.load(std::sync::atomic::Ordering::Relaxed), "held");
        }
        // The type of service needs the socket's family, which it has once
        // bound: a connect binds it.
        s.connect(addr).unwrap();
        s.set(SocketOption::TypeOfService(32)).unwrap();
        assert_eq!(option(s.fd(), libc::IPPROTO_IP, libc::IP_TOS), 32);
        if let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            let at = v6.local_addr().unwrap();
            let s = open(at, Protocol::Tcp, true).unwrap();
            s.connect(at).unwrap();
            s.set(SocketOption::TypeOfService(32)).unwrap();
            assert_eq!(option(s.fd(), libc::IPPROTO_IPV6, libc::IPV6_TCLASS), 32);
        }
    }

    /// A socket opened blocking, as an application's may be, is made
    /// nonblocking; one opened so is close-on-exec either way.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot read SO_PROTOCOL")]
    fn a_socket_is_made_nonblocking() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let s = open(addr, Protocol::Tcp, false).unwrap();
        let flags = || {
            // SAFETY: `F_GETFL` takes no pointer; the socket is open.
            unsafe { libc::fcntl(s.fd().as_raw_fd(), libc::F_GETFL) }
        };
        assert_eq!(flags() & libc::O_NONBLOCK, 0);
        s.set_nonblocking().unwrap();
        assert_ne!(flags() & libc::O_NONBLOCK, 0);
        // Made so again, it stays so, as `curlx_nonblock` leaves it.
        s.set_nonblocking().unwrap();
        assert_ne!(flags() & libc::O_NONBLOCK, 0, "still nonblocking");
        // SAFETY: `F_GETFD` takes no pointer; the socket is open.
        let fd_flags = unsafe { libc::fcntl(s.fd().as_raw_fd(), libc::F_GETFD) };
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);
        #[cfg(target_os = "linux")]
        assert_eq!(
            option(s.fd(), libc::SOL_SOCKET, libc::SO_PROTOCOL),
            libc::IPPROTO_TCP
        );
        #[cfg(target_vendor = "apple")]
        assert_ne!(option(s.fd(), libc::SOL_SOCKET, libc::SO_NOSIGPIPE), 0);
    }

    /// An application's descriptor is the socket's from then on: it
    /// connects through it, and closing the socket closes it.
    #[test]
    fn an_adopted_descriptor_is_the_socket_s() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // SAFETY: `socket` takes no pointers.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0);
        // SAFETY: `fd` was just opened here and is given up.
        let s = unsafe { adopt(fd) }.unwrap();
        assert_eq!(s.fd().as_raw_fd(), fd);
        // Set up as one curl opens is, on macOS.
        #[cfg(target_vendor = "apple")]
        {
            assert_ne!(option(s.fd(), libc::SOL_SOCKET, libc::SO_NOSIGPIPE), 0);
            // SAFETY: `F_GETFD` takes no pointer; the socket is open.
            let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);
        }
        s.set_nonblocking().unwrap();
        if s.connect(addr).unwrap() == Connect::InProgress {
            assert!(ready(&s, Events::OUT).contains(Events::OUT));
        }
        assert_eq!(s.peer_addr().unwrap(), addr);
        let (mut peer, _) = listener.accept().unwrap();
        drop(s);
        // Not by its number, which another test may be given meanwhile:
        // the peer sees the end.
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0, "closed");
    }

    /// Multipath TCP is the protocol asked for, where the kernel has it.
    #[test]
    #[cfg_attr(miri, ignore = "Miri opens TCP sockets only")]
    fn a_socket_may_speak_multipath_tcp() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        match open(addr, Protocol::Mptcp, true) {
            #[cfg(target_os = "linux")]
            Ok(s) => assert_eq!(
                option(s.fd(), libc::SOL_SOCKET, libc::SO_PROTOCOL),
                libc::IPPROTO_MPTCP
            ),
            // macOS has no Multipath TCP of this kind.
            #[cfg(target_vendor = "apple")]
            Ok(_) => panic!("Linux's protocol number opened a socket"),
            // A kernel without it says so.
            Err(e) => assert!(
                matches!(
                    e.raw_os_error(),
                    Some(libc::EPROTONOSUPPORT | libc::EINVAL | libc::ENOPROTOOPT)
                ),
                "{e}"
            ),
        }
    }

    /// The type of service of a socket of no family yet sets nothing.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot name a socket pair")]
    fn the_type_of_service_needs_a_family() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        set(a.as_fd(), SocketOption::TypeOfService(32)).unwrap();
    }

    /// A socket let go of stays open until its new owner closes it.
    #[test]
    fn a_socket_let_go_of_stays_open() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, _peer) = connected(&listener);
        let fd = s.into_raw();
        // SAFETY: `fd` was let go of above and is owned by nothing else.
        let s = TcpSocket::new(TcpStream::from(unsafe { OwnedFd::from_raw_fd(fd) }));
        assert_eq!(s.fd().as_raw_fd(), fd);
        assert_eq!(s.peer_addr().unwrap(), listener.local_addr().unwrap());
    }

    #[test]
    fn connects_over_ipv4_and_ipv6() {
        connected(&TcpListener::bind("127.0.0.1:0").unwrap());
        if let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            connected(&v6);
        }
    }

    /// A loopback port held by a socket that is bound but never listens:
    /// connects to it are refused, and no other test can take it. macOS
    /// drops a connect to such a port unanswered, so there the port is let
    /// go of, as a port no one has is refused.
    fn refusing_port() -> (Option<OwnedFd>, SocketAddr) {
        // Closed on exec, so a test's child process does not hold it.
        #[cfg(target_os = "linux")]
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        #[cfg(target_vendor = "apple")]
        let kind = libc::SOCK_STREAM;
        // SAFETY: `socket` takes no pointers.
        let fd = checked(unsafe { libc::socket(libc::AF_INET, kind, 0) }).unwrap();
        // SAFETY: `fd` was just opened and is owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        #[cfg(target_vendor = "apple")]
        close_on_exec(fd.as_fd()).unwrap();
        let mut addr = SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0)));
        // SAFETY: `addr` holds an IPv4 address of the length given and
        // lives through the call; `fd` is open.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr.raw).cast(), addr.len) };
        assert_eq!(rc, 0);
        // SAFETY: `addr` has room for any address, its length says so, and
        // both live through the call; `fd` is open.
        let rc = unsafe {
            libc::getsockname(
                fd.as_raw_fd(),
                (&raw mut addr.raw).cast(),
                &raw mut addr.len,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: the socket is IPv4, so the kernel wrote a `sockaddr_in`.
        let sin = unsafe { (&raw const addr.raw).cast::<libc::sockaddr_in>().read() };
        let held = if cfg!(target_vendor = "apple") {
            None
        } else {
            Some(fd)
        };
        (
            held,
            SocketAddr::from(([127, 0, 0, 1], u16::from_be(sin.sin_port))),
        )
    }

    /// A port nobody listens on: refused at once, or once the connect in
    /// progress is decided.
    #[test]
    fn a_refused_connect_reports_why() {
        let (_held, addr) = refusing_port();
        let err = match connect(addr) {
            Err(e) => e,
            Ok((s, state)) => {
                assert_eq!(state, Connect::InProgress, "nothing listens there");
                assert!(!ready(&s, Events::OUT).is_empty());
                s.take_error().unwrap().expect("the connect failed")
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn receives_data_then_the_end_of_the_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, mut peer) = connected(&listener);
        let mut buf = [0u8; 16];
        assert_eq!(
            s.recv(&mut buf).unwrap(),
            Recv::WouldBlock,
            "nothing sent yet"
        );
        peer.write_all(b"hi").unwrap();
        drop(peer);
        assert!(ready(&s, Events::IN).contains(Events::IN));
        assert_eq!(
            s.recv(&mut buf).unwrap(),
            Recv::Data(NonZeroUsize::new(2).unwrap())
        );
        assert_eq!(&buf[..2], b"hi");
        // The end may arrive after the data.
        assert!(ready(&s, Events::IN).contains(Events::IN));
        assert_eq!(s.recv(&mut buf).unwrap(), Recv::Eof);
    }

    #[test]
    fn a_send_into_full_buffers_would_block() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, peer) = connected(&listener);
        let chunk = [7u8; 65536];
        let mut sent = 0usize;
        let blocked = loop {
            match s.send(&chunk).unwrap() {
                Sent::Bytes(n) => sent += n.get(),
                Sent::WouldBlock => break true,
            }
            if sent > 256 << 20 {
                break false;
            }
        };
        assert!(blocked, "the peer reads nothing, so the buffers fill");
        drop(peer);
    }

    #[test]
    fn a_shut_down_side_reads_as_the_end_at_the_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, mut peer) = connected(&listener);
        s.shutdown_send().unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(std::io::Read::read(&mut peer, &mut buf).unwrap(), 0);
    }

    /// Close `peer` with a reset rather than an orderly end.
    fn reset(peer: TcpStream) {
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let len = libc::socklen_t::try_from(size_of::<libc::linger>()).unwrap();
        // SAFETY: `linger` is a valid `SO_LINGER` value of the length given
        // and lives through the call; `peer` is open.
        let rc = unsafe {
            libc::setsockopt(
                peer.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const linger).cast(),
                len,
            )
        };
        assert_eq!(rc, 0);
    }

    #[test]
    fn a_reset_connection_fails_both_ways() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, peer) = connected(&listener);
        reset(peer);
        assert!(ready(&s, Events::IN).contains(Events::IN));
        let mut buf = [0u8; 4];
        let err = s.recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        let err = s.send(b"x").unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ),
            "{err}"
        );
    }

    /// An IPv6 address's scope reaches the kernel's socket address.
    #[test]
    fn the_scope_reaches_the_socket_address() {
        let ip = "fe80::1".parse().unwrap();
        let addr = SockAddr::from(SocketAddr::V6(std::net::SocketAddrV6::new(ip, 80, 0, 7)));
        assert_eq!(addr.len as usize, size_of::<libc::sockaddr_in6>());
        // SAFETY: an IPv6 address was written as a `sockaddr_in6`.
        let sin6 = unsafe { (&raw const addr.raw).cast::<libc::sockaddr_in6>().read() };
        assert_eq!(sin6.sin6_scope_id, 7);
        assert_eq!(u16::from_be(sin6.sin6_port), 80);
    }

    /// Interfaces are found by name; a name no interface has, or no
    /// interface could have, finds none.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call if_nametoindex")]
    fn interfaces_are_found_by_name() {
        assert!(interface_index(LOOPBACK).is_some(), "there is a loopback");
        assert_eq!(interface_index(b"nosuch-if0"), None);
        assert_eq!(interface_index(b""), None);
        assert_eq!(interface_index(b"lo\0"), None);
        assert_eq!(interface_index(b"lo0\0"), None);
        assert_eq!(interface_index(&[b'a'; 64]), None);
        assert_eq!(interface_index(&[b'a'; libc::IF_NAMESIZE]), None);
    }

    /// The link-local fallback never picks the loopback interface.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call getifaddrs")]
    fn the_link_local_scope_is_not_loopback_s() {
        if let Some(scope) = link_local_scope() {
            assert_ne!(Some(scope), interface_index(LOOPBACK));
        }
    }

    /// The loopback interface's name.
    const LOOPBACK: &[u8] = if cfg!(target_vendor = "apple") {
        b"lo0"
    } else {
        b"lo"
    };

    /// Set in the child process `descriptors_run_from_zero_to_the_limit`
    /// runs itself in.
    const CHILD: &str = "CURL_OS_NET_DESCRIPTOR_CHILD";

    /// A socket opened or accepted may be descriptor 0, and opening one
    /// past the descriptor limit is an error, not a crash. Run in a child process, as it
    /// closes stdin and lowers the limit.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn descriptors_run_from_zero_to_the_limit() {
        if std::env::var_os(CHILD).is_some() {
            return in_child();
        }
        let name = "net::tests::descriptors_run_from_zero_to_the_limit";
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}{stderr}");
        assert!(stdout.contains("1 passed"), "the child ran it: {stdout}");
    }

    fn in_child() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let listening = open(any, Protocol::Tcp, true).unwrap();
        listening.bind(any).unwrap();
        listening.listen(1).unwrap();
        let peer = std::net::TcpStream::connect(listening.local_addr().unwrap()).unwrap();
        // SAFETY: nothing in this process reads stdin.
        assert_eq!(unsafe { libc::close(0) }, 0);
        // macOS may queue the connection a moment after the connect.
        let mut fds = [PollFd::new(listening.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        // A connection accepted as descriptor 0 is one, not a failure.
        let accepted = listening.accept().unwrap().expect("the connection waiting");
        assert_eq!(accepted.fd().as_raw_fd(), 0, "the lowest free descriptor");
        assert_eq!(accepted.peer_addr().unwrap(), peer.local_addr().unwrap());
        drop(accepted);
        let (s, _) = connect(addr).unwrap();
        assert_eq!(s.fd().as_raw_fd(), 0, "the lowest free descriptor");
        // SAFETY: `dup` of the open stdout; the copy is closed at once.
        let next = unsafe { libc::dup(1) };
        assert!(next > 0);
        // SAFETY: `next` was just opened here and is used by nothing else.
        assert_eq!(unsafe { libc::close(next) }, 0);
        // SAFETY: a zeroed `rlimit` is valid, and is filled in by the call.
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: `limit` is valid to write and lives through the call.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
        assert_eq!(rc, 0);
        limit.rlim_cur = libc::rlim_t::try_from(next).unwrap();
        // SAFETY: `limit` is valid and lives through the call.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
        assert_eq!(rc, 0);
        let err = connect(addr).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        // No descriptor for the probe's socket is no IPv6, not an error.
        assert!(!probe_ipv6().unwrap());
        drop(s);
    }

    /// The scope given a link-local address is that of an interface that
    /// is up, is not loopback and has one, as the kernel lists them
    /// (`/proc/net/if_inet6`, `/sys/class/net/*/flags`); none without one.
    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "FFI")]
    fn a_link_local_address_takes_an_interface_s_scope() {
        let listed = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        let mut scopes = Vec::new();
        for line in listed.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (addr, index, name) = (f[0], f[1], f[5]);
            let flags = std::fs::read_to_string(format!("/sys/class/net/{name}/flags")).unwrap();
            let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap();
            let up = flags & libc::IFF_UP as u32 != 0;
            let loopback = flags & libc::IFF_LOOPBACK as u32 != 0;
            let link_local = ["fe8", "fe9", "fea", "feb"]
                .iter()
                .any(|p| addr.starts_with(p));
            if link_local && up && !loopback {
                scopes.push(u32::from_str_radix(index, 16).unwrap());
            }
        }
        match link_local_scope() {
            Some(scope) => assert!(scopes.contains(&scope.get()), "{scope} of {scopes:?}"),
            None => assert!(scopes.is_empty(), "none of {scopes:?}"),
        }
    }

    /// An address's scope is C's: the unique-local, link-local and
    /// site-local prefixes, the loopback address, and global for any
    /// other and for IPv4.
    #[test]
    fn an_address_s_scope_is_c_s() {
        let scope = |a: &str| ipv6_scope(a.parse().unwrap());
        assert_eq!(scope("fc00::1"), Ipv6Scope::UniqueLocal);
        assert_eq!(scope("fdff::1"), Ipv6Scope::UniqueLocal);
        assert_eq!(scope("fe80::1"), Ipv6Scope::LinkLocal);
        assert_eq!(scope("febf::1"), Ipv6Scope::LinkLocal);
        assert_eq!(scope("fec0::1"), Ipv6Scope::SiteLocal);
        assert_eq!(scope("::1"), Ipv6Scope::NodeLocal);
        assert_eq!(scope("::2"), Ipv6Scope::Global);
        assert_eq!(scope("::"), Ipv6Scope::Global);
        assert_eq!(scope("2001:db8::1"), Ipv6Scope::Global);
        assert_eq!(scope("127.0.0.1"), Ipv6Scope::Global);
    }

    /// The loopback interface has the loopback addresses, each of its
    /// family; an IPv6 one only of the scope wanted; a name no interface
    /// has, none.
    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "FFI")]
    fn an_interface_s_address_is_of_the_family_and_scope_asked() {
        let lo = interface_address(b"lo", false, Ipv6Scope::Global, 0);
        assert_eq!(lo, InterfaceAddress::Found("127.0.0.1".parse().unwrap(), 0));
        let missing = interface_address(b"no-such-if0", false, Ipv6Scope::Global, 0);
        assert!(
            matches!(missing, InterfaceAddress::NotFound(_)),
            "{missing:?}"
        );
        let has_v6 = std::fs::read_to_string("/proc/net/if_inet6")
            .unwrap_or_default()
            .lines()
            .any(|l| l.ends_with(" lo"));
        if has_v6 {
            let lo6 = interface_address(b"lo", true, Ipv6Scope::NodeLocal, 0);
            assert_eq!(lo6, InterfaceAddress::Found(Ipv6Addr::LOCALHOST.into(), 0));
            let global = interface_address(b"lo", true, Ipv6Scope::Global, 0);
            assert_eq!(global, InterfaceAddress::OtherFamily);
            let scoped = interface_address(b"lo", true, Ipv6Scope::NodeLocal, 77);
            assert_eq!(scoped, InterfaceAddress::OtherFamily);
        }
    }

    /// A socket bound before it connects connects from the address and
    /// port it was bound to; a port in use is refused; an interface no
    /// one has is no device.
    #[test]
    #[cfg_attr(miri, ignore = "FFI")]
    fn a_socket_binds_its_local_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        let s = open(to, Protocol::Tcp, false).unwrap();
        s.set(SocketOption::BindAddressNoPort).unwrap();
        s.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        assert_eq!(s.connect(to).unwrap(), Connect::Done);
        let from = s.local_addr().unwrap();
        assert_eq!(from.ip(), to.ip());
        let taken = open(to, Protocol::Tcp, false).unwrap();
        let refused = taken.bind(from).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EADDRINUSE));
        #[cfg(target_os = "linux")]
        {
            let unknown = taken.bind_to_device(b"no-such-if0").unwrap_err();
            assert_eq!(unknown.raw_os_error(), Some(libc::ENODEV));
            let too_long = taken.bind_to_device(&[b'x'; 255]).unwrap_err();
            assert_eq!(too_long.raw_os_error(), Some(libc::EINVAL));
        }
    }

    /// A Unix socket's address is its path and terminator, or a zero and
    /// the abstract name, after the family, as C sizes it; one that does
    /// not fit is none.
    #[test]
    fn a_unix_address_is_sized_as_c_sizes_it() {
        let at = std::mem::offset_of!(libc::sockaddr_un, sun_path);
        let path = unix_address(b"/tmp/s", false).unwrap();
        assert_eq!(path.len as usize, at + 7);
        let abs = unix_address(b"name", true).unwrap();
        assert_eq!(abs.len as usize, at + 5);
        // SAFETY: the storage holds the `sockaddr_un` written.
        let un = unsafe { (&raw const abs.raw).cast::<libc::sockaddr_un>().read() };
        assert_eq!(i32::from(un.sun_family), libc::AF_UNIX);
        #[allow(
            clippy::unnecessary_cast,
            reason = "`c_char` is signed on some targets"
        )]
        let name: Vec<u8> = un.sun_path[..6].iter().map(|&c| c as u8).collect();
        assert_eq!(name, b"\0name\0");
        assert!(unix_address(&[b'x'; UNIX_PATH_ROOM - 1], false).is_some());
        assert!(unix_address(&[b'x'; UNIX_PATH_ROOM], false).is_none());
        assert!(unix_address(&[b'x'; UNIX_PATH_ROOM], true).is_none());
        assert!(unix_address(b"a\0b", false).is_none());
    }

    /// A Unix socket connects to one listening at a path, and to one of
    /// an abstract name (Linux's alone); to a path nothing listens at, it
    /// fails at once.
    #[test]
    #[cfg_attr(miri, ignore = "FFI")]
    fn a_unix_socket_connects_by_path_and_by_name() {
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::unix::net::SocketAddr as UnixAddr;
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("curl-os-uds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let s = open_unix(false).unwrap();
        let bytes = path.as_os_str().as_encoded_bytes();
        assert_eq!(s.connect_unix(bytes, false).unwrap(), Connect::Done);
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(
            s.send(b"hi").unwrap(),
            Sent::Bytes(NonZeroUsize::new(2).unwrap())
        );
        let mut got = [0; 2];
        std::io::Read::read_exact(&mut &accepted, &mut got).unwrap();
        assert_eq!(&got, b"hi");
        assert!(s.local_addr().is_err(), "no address of TCP's families");
        #[cfg(target_os = "linux")]
        {
            let name = format!("curl-os-uds-{}", std::process::id());
            let abs =
                UnixListener::bind_addr(&UnixAddr::from_abstract_name(&name).unwrap()).unwrap();
            let s = open_unix(false).unwrap();
            assert_eq!(
                s.connect_unix(name.as_bytes(), true).unwrap(),
                Connect::Done
            );
            abs.accept().unwrap();
        }
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        let refused = open_unix(true)
            .unwrap()
            .connect_unix(bytes, false)
            .unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::ENOENT));
        std::fs::remove_dir(&dir).unwrap();
    }

    /// A UDP socket bound to `ip`'s loopback port the kernel picks, set
    /// with `options`, nonblocking as QUIC's are: a blocking batch waits
    /// to fill.
    fn udp_at(ip: IpAddr, options: &[SocketOption]) -> UdpSocket {
        let s = open_udp(SocketAddr::new(ip, 0), true).unwrap();
        s.bind(SocketAddr::new(ip, 0)).unwrap();
        for &o in options {
            s.set(o).unwrap();
        }
        s
    }

    /// Both loopbacks.
    fn loopbacks() -> [IpAddr; 2] {
        [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    }

    /// A batch `to` receives, once it has something to.
    fn batch(to: &UdpSocket, buf: &mut DatagramRoom, out: &mut [Datagram]) -> usize {
        let mut fds = [PollFd::new(to.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        to.recv_batch(buf, out).unwrap()
    }

    /// A sender connected to a receiver with `options`.
    fn udp_pair(ip: IpAddr, options: &[SocketOption]) -> (UdpSocket, UdpSocket) {
        let to = udp_at(ip, options);
        let from = udp_at(ip, &[]);
        from.connect(to.local_addr().unwrap()).unwrap();
        (from, to)
    }

    /// One send of segments arrives as datagrams of the segment's size,
    /// the last what is left, each told with its sender.
    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "Miri cannot send datagrams")]
    fn a_send_of_segments_arrives_cut() {
        for ip in loopbacks() {
            let (from, to) = udp_pair(ip, &[]);
            let bytes: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
            assert_eq!(send_cut(&from, &bytes, 1000).unwrap(), 2500);
            let mut buf = DatagramRoom::try_new(4, SLOT).unwrap();
            let mut out = [Datagram::default(); 4];
            let mut got = Vec::new();
            while got.len() < 3 {
                let n = batch(&to, &mut buf, &mut out);
                got.extend_from_slice(&out[..n]);
            }
            let me = Some(from.local_addr().unwrap());
            let lens: Vec<_> = got.iter().map(|d| (d.len, d.segment, d.from)).collect();
            assert_eq!(
                lens,
                [(1000, None, me), (1000, None, me), (500, None, me)],
                "{ip}"
            );
        }
    }

    /// A receiver that takes packets joined gets them as one datagram, as
    /// large as they are together, told by the size of each.
    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "Miri cannot send datagrams")]
    fn joined_packets_arrive_as_one_datagram() {
        for ip in loopbacks() {
            let (from, to) = udp_pair(ip, &[SocketOption::ReceiveJoined]);
            let bytes = vec![7; 20 * 1400];
            assert_eq!(send_cut(&from, &bytes, 1400).unwrap(), bytes.len());
            let mut buf = DatagramRoom::try_new(1, SLOT).unwrap();
            let mut out = [Datagram::default(); 1];
            assert_eq!(batch(&to, &mut buf, &mut out), 1);
            assert_eq!(
                (out[0].len, out[0].segment),
                (20 * 1400, NonZeroUsize::new(1400)),
                "{ip}"
            );
            assert!(buf.datagram(0, 20 * 1400).iter().all(|&b| b == 7));
        }
    }

    /// Each datagram of a batch is told with its own ECN bits.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot send datagrams")]
    fn each_datagram_has_its_ecn_bits() {
        for ip in loopbacks() {
            let (from, to) = udp_pair(ip, &[SocketOption::ReceiveEcn]);
            for ecn in [1, 2, 0] {
                from.set(SocketOption::TypeOfService(ecn)).unwrap();
                assert_eq!(
                    from.send(&[ecn as u8; 10]).unwrap(),
                    Sent::Bytes(NonZeroUsize::new(10).unwrap())
                );
            }
            let mut buf = DatagramRoom::try_new(4, 2000).unwrap();
            let mut out = [Datagram::default(); 4];
            let mut got = Vec::new();
            while got.len() < 3 {
                let n = batch(&to, &mut buf, &mut out);
                got.extend(out[..n].iter().map(|d| d.ecn));
            }
            assert_eq!(got, [1, 2, 0], "{ip}");
        }
    }

    /// A batch takes no more datagrams than the room has slots for,
    /// though more wait.
    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "Miri cannot send datagrams")]
    fn a_batch_takes_what_its_buffer_holds() {
        let (from, to) = udp_pair(Ipv4Addr::LOCALHOST.into(), &[]);
        for _ in 0..3 {
            from.send(&[1; 100]).unwrap();
        }
        let mut buf = DatagramRoom::try_new(2, 200).unwrap();
        let mut out = [Datagram::default(); 4];
        // Over loopback each is there as its send returns.
        assert_eq!(batch(&to, &mut buf, &mut out), 2);
        assert_eq!(batch(&to, &mut buf, &mut out), 1);
        assert_eq!(buf.datagram(1, 100), [1; 100]);
    }

    /// A datagram larger than any can be fails at once, the system's
    /// error as it is.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot send datagrams")]
    fn a_datagram_too_large_fails_the_send() {
        let (from, _to) = udp_pair(Ipv4Addr::LOCALHOST.into(), &[]);
        let bytes = vec![0; 70_000];
        let failed = send_cut(&from, &bytes, bytes.len()).unwrap_err();
        assert_eq!(failed.raw_os_error(), Some(TOO_LARGE));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    #![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
    use std::time::Duration;

    use super::*;
    use crate::poll::{Events, PollFd, poll};

    /// Winsock, started for the rest of the test binary.
    fn started() {
        std::mem::forget(Winsock::start().unwrap());
    }

    /// Held by a test that starts a program, and by one that closes a
    /// socket for its peer to see: a program started meanwhile inherits
    /// the socket, as C's sockets are inherited (`new_socket`), and the
    /// connection then ends only with the program, by a reset.
    fn no_heirs() -> curl_alloc::LockGuard<'static, ()> {
        static STARTING: curl_alloc::Lock<()> = curl_alloc::Lock::new(());
        STARTING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The int value of option `name` at `level` on `s`.
    fn option(s: BorrowedSocket<'_>, level: i32, name: i32) -> i32 {
        // Zero first: Winsock writes a `BOOLEAN` option's one byte alone.
        let mut value: i32 = 0;
        let mut len = i32::try_from(size_of::<i32>()).unwrap();
        // SAFETY: `value` is an int of the length given, and both live
        // through the call; `s` is open.
        let rc =
            unsafe { ws::getsockopt(sock(s), level, name, (&raw mut value).cast(), &raw mut len) };
        assert_eq!(rc, 0, "{}", last_error());
        value
    }

    /// Wait for `s` to be ready for `events`, for at most five seconds.
    fn ready(s: &TcpSocket, events: Events) -> Events {
        let mut fds = [PollFd::new(s.fd(), events)];
        assert_eq!(
            poll(&mut fds, Duration::from_secs(5)).unwrap(),
            1,
            "ready in time"
        );
        fds[0].revents()
    }

    /// Connected either at once or once it polls writable, with no error;
    /// the listener then has the peer.
    fn connected(listener: &TcpListener) -> (TcpSocket, TcpStream) {
        let addr = listener.local_addr().unwrap();
        let s = open(addr, Protocol::Tcp, true).unwrap();
        s.set(SocketOption::NoDelay).unwrap();
        if s.connect(addr).unwrap() == Connect::InProgress {
            assert!(ready(&s, Events::OUT | Events::PRI).contains(Events::OUT));
        }
        assert!(s.take_error().unwrap().is_none());
        let (peer, from) = listener.accept().unwrap();
        assert_eq!(from, s.local_addr().unwrap());
        assert_eq!(s.peer_addr().unwrap(), addr);
        (s, peer)
    }

    /// Without Winsock started a socket does not open, and with it, it
    /// does: in a process of its own, as std starts Winsock for itself at
    /// its first socket, which would hide a start missing.
    #[test]
    fn sockets_need_winsock_started() {
        if std::env::var_os("CURL_OS_WINSOCK_CHILD").is_some() {
            let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let err = open(any, Protocol::Tcp, true).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(ws::WSANOTINITIALISED));
            let mut buf = [0u8; 256];
            assert_eq!(host_name(&mut buf), None);
            let winsock = Winsock::start().unwrap();
            open(any, Protocol::Tcp, true).unwrap();
            assert!(host_name(&mut buf).is_some());
            drop(winsock);
            let err = open(any, Protocol::Tcp, true).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(ws::WSANOTINITIALISED),
                "cleaned up"
            );
            println!("winsock child: ok");
            return;
        }
        let _alone = no_heirs();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "net::windows_tests::sockets_need_winsock_started",
                "--exact",
                "--nocapture",
            ])
            .env("CURL_OS_WINSOCK_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("winsock child: ok"),
            "the child ran it: {stdout}"
        );
    }

    /// A socket bound and listening takes a connection only once one
    /// comes, accepted nonblocking, its peer named.
    #[test]
    fn a_listening_socket_accepts_a_connection() {
        started();
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let s = open(any, Protocol::Tcp, true).unwrap();
        s.bind(any).unwrap();
        let at = s.local_addr().unwrap();
        s.listen(1).unwrap();
        assert!(s.accept().unwrap().is_none(), "none waits yet");
        let peer = std::net::TcpStream::connect(at).unwrap();
        assert!(ready(&s, Events::IN).contains(Events::IN));
        let accepted = s.accept().unwrap().expect("the connection waiting");
        assert_eq!(accepted.peer_addr().unwrap(), peer.local_addr().unwrap());
        let mut buf = [0u8; 4];
        assert_eq!(
            accepted.recv(&mut buf).unwrap(),
            Recv::WouldBlock,
            "nonblocking"
        );
    }

    #[test]
    fn connects_over_ipv4_and_ipv6() {
        started();
        connected(&TcpListener::bind("127.0.0.1:0").unwrap());
        if let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            connected(&v6);
        }
    }

    /// A port nobody listens on: refused at once, or once the connect in
    /// progress is decided, which Winsock reports as an exception (`PRI`),
    /// not as writable.
    #[test]
    fn a_refused_connect_reports_why() {
        started();
        // Bound and not listening, so no other test's listener has it.
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let held = open(any, Protocol::Tcp, false).unwrap();
        held.bind(any).unwrap();
        let addr = held.local_addr().unwrap();
        let s = open(addr, Protocol::Tcp, true).unwrap();
        s.set(SocketOption::NoSynRetransmissions).unwrap();
        let err = match s.connect(addr) {
            Err(e) => e,
            Ok(state) => {
                assert_eq!(state, Connect::InProgress, "nothing listens there");
                let got = ready(&s, Events::OUT | Events::PRI);
                assert_eq!(got, Events::PRI, "an exception, not writable");
                s.take_error().unwrap().expect("the connect failed")
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn receives_data_then_the_end_of_the_stream() {
        started();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, mut peer) = connected(&listener);
        let mut buf = [0u8; 16];
        assert_eq!(
            s.recv(&mut buf).unwrap(),
            Recv::WouldBlock,
            "nothing sent yet"
        );
        std::io::Write::write_all(&mut peer, b"hi").unwrap();
        drop(peer);
        assert!(ready(&s, Events::IN).contains(Events::IN));
        assert_eq!(
            s.recv(&mut buf).unwrap(),
            Recv::Data(NonZeroUsize::new(2).unwrap())
        );
        assert_eq!(&buf[..2], b"hi");
        assert!(ready(&s, Events::IN).contains(Events::IN));
        assert_eq!(s.recv(&mut buf).unwrap(), Recv::Eof);
    }

    #[test]
    fn a_send_into_full_buffers_would_block() {
        started();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, peer) = connected(&listener);
        let chunk = [7u8; 65536];
        let mut sent = 0usize;
        let blocked = loop {
            match s.send(&chunk).unwrap() {
                Sent::Bytes(n) => sent += n.get(),
                Sent::WouldBlock => break true,
            }
            if sent > 256 << 20 {
                break false;
            }
        };
        assert!(blocked, "the peer reads nothing, so the buffers fill");
        // The ideal buffer is asked once there is a connection to ask of.
        let _ = s.fit_send_buffer(0);
        drop(peer);
    }

    #[test]
    fn a_shut_down_side_reads_as_the_end_at_the_peer() {
        started();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, mut peer) = connected(&listener);
        s.shutdown_send().unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(std::io::Read::read(&mut peer, &mut buf).unwrap(), 0);
    }

    /// A peer that closes with a reset fails the receive.
    #[test]
    fn a_reset_connection_fails_the_receive() {
        started();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (s, peer) = connected(&listener);
        let linger = ws::LINGER {
            l_onoff: 1,
            l_linger: 0,
        };
        let len = i32::try_from(size_of::<ws::LINGER>()).unwrap();
        // SAFETY: `linger` is a valid `SO_LINGER` value of the length
        // given and lives through the call; `peer` is open.
        let rc = unsafe {
            ws::setsockopt(
                peer.as_raw_socket() as ws::SOCKET,
                ws::SOL_SOCKET,
                ws::SO_LINGER,
                (&raw const linger).cast(),
                len,
            )
        };
        assert_eq!(rc, 0);
        drop(peer);
        assert!(ready(&s, Events::IN).contains(Events::IN));
        let err = s.recv(&mut [0u8; 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(err.raw_os_error(), Some(ws::WSAECONNRESET));
    }

    /// The options C sets on Windows reach the socket; those it sets on
    /// Linux alone set nothing, and are no error.
    #[test]
    fn a_socket_is_set_as_asked() {
        started();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = open(addr, Protocol::Tcp, true).unwrap();
        let tcp = ws::IPPROTO_TCP;
        assert_eq!(
            option(s.fd(), tcp, ws::TCP_NODELAY),
            0,
            "Nagle on until set"
        );
        for o in [
            SocketOption::NoDelay,
            SocketOption::KeepAlive,
            SocketOption::KeepIdle(30),
            SocketOption::KeepInterval(20),
            SocketOption::KeepCount(4),
            SocketOption::Priority(3),
            SocketOption::FastOpenConnect,
            SocketOption::BindAddressNoPort,
            SocketOption::NoSynRetransmissions,
        ] {
            s.set(o).unwrap();
        }
        assert_eq!(option(s.fd(), tcp, ws::TCP_NODELAY), 1);
        assert_eq!(option(s.fd(), ws::SOL_SOCKET, ws::SO_KEEPALIVE), 1);
        assert_eq!(option(s.fd(), tcp, ws::TCP_KEEPIDLE), 30);
        assert_eq!(option(s.fd(), tcp, ws::TCP_KEEPINTVL), 20);
        assert_eq!(option(s.fd(), tcp, ws::TCP_KEEPCNT), 4);
        assert_eq!(option(s.fd(), ws::SOL_SOCKET, ws::SO_TYPE), ws::SOCK_STREAM);
        // The type of service needs the socket's family, which it has once
        // bound; with none it sets nothing.
        s.set(SocketOption::TypeOfService(32)).unwrap();
        s.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        s.set(SocketOption::TypeOfService(32)).unwrap();
        let v6 = open("[::1]:1".parse().unwrap(), Protocol::Tcp, true).unwrap();
        assert_eq!(
            option(v6.fd(), ws::IPPROTO_IPV6, ws::IPV6_V6ONLY),
            1,
            "Windows' default"
        );
        v6.set(SocketOption::DualStack).unwrap();
        assert_eq!(option(v6.fd(), ws::IPPROTO_IPV6, ws::IPV6_V6ONLY), 0);
    }

    /// Windows has no Multipath TCP: asked for, the socket does not open.
    #[test]
    fn multipath_tcp_does_not_open() {
        started();
        let err = open("127.0.0.1:1".parse().unwrap(), Protocol::Mptcp, true).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(ws::WSAEPROTONOSUPPORT));
    }

    /// An application's socket is the socket's from then on: it connects
    /// through it, and closing the socket closes it; one let go of stays
    /// open until its new owner closes it.
    #[test]
    fn an_adopted_socket_is_the_socket_s() {
        started();
        let _alone = no_heirs();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let raw = open(addr, Protocol::Tcp, false).unwrap().into_raw();
        // SAFETY: `raw` was let go of just now and is owned by nothing else.
        let s = unsafe { adopt(raw) }.unwrap();
        assert_eq!(crate::socket::raw(s.fd()), raw);
        assert_eq!(
            s.connect(addr).unwrap(),
            Connect::Done,
            "blocking, until made not to"
        );
        s.set_nonblocking().unwrap();
        assert_eq!(s.recv(&mut [0u8; 4]).unwrap(), Recv::WouldBlock);
        let (mut peer, from) = listener.accept().unwrap();
        assert_eq!(from, s.local_addr().unwrap());
        drop(s);
        assert_eq!(
            std::io::Read::read(&mut peer, &mut [0; 1]).unwrap(),
            0,
            "closed"
        );
    }

    /// A UDP socket connects at once to its one peer; each send and
    /// receive is one datagram, one larger than the room cut to it; an
    /// unconnected one sends to an address and reads with the sender.
    #[test]
    fn a_udp_socket_moves_one_datagram_a_call() {
        started();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = peer.local_addr().unwrap();
        let s = open_udp(at, true).unwrap();
        assert_eq!(option(s.fd(), ws::SOL_SOCKET, ws::SO_TYPE), ws::SOCK_DGRAM);
        assert_eq!(s.connect(at).unwrap(), Connect::Done);
        let mut buf = [0u8; 64];
        assert_eq!(s.recv(&mut buf).unwrap(), Recv::WouldBlock);
        assert_eq!(
            s.send(b"one").unwrap(),
            Sent::Bytes(NonZeroUsize::new(3).unwrap())
        );
        let (n, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"one"[..], s.local_addr().unwrap()));
        peer.send_to(b"back", from).unwrap();
        peer.send_to(b"again", from).unwrap();
        let mut fds = [PollFd::new(s.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(
            s.recv(&mut buf).unwrap(),
            Recv::Data(NonZeroUsize::new(4).unwrap())
        );
        let mut small = [0u8; 2];
        let mut fds = [PollFd::new(s.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(
            s.recv(&mut small).unwrap(),
            Recv::Data(NonZeroUsize::new(2).unwrap())
        );
        assert_eq!(&small, b"ag");
        assert_eq!(
            s.recv(&mut buf).unwrap(),
            Recv::WouldBlock,
            "the rest is lost"
        );

        let u = open_udp(at, true).unwrap();
        u.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        assert_eq!(u.recv_from(&mut buf).unwrap(), None);
        assert_eq!(u.send_to(b"ping", at).unwrap(), 4);
        let (n, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        peer.send_to(b"pong!", from).unwrap();
        let mut fds = [PollFd::new(u.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        let mut four = [0u8; 4];
        assert_eq!(u.recv_from(&mut four).unwrap(), Some((4, at)));
        assert_eq!(&four, b"pong");
        assert_eq!(u.recv_from(&mut buf).unwrap(), None, "the rest is lost");
        let big = vec![0u8; 70_000];
        assert_eq!(
            u.send_to(&big, at).unwrap_err().raw_os_error(),
            Some(TOO_LARGE)
        );
    }

    /// A Unix socket connects to one listening at a path; to a path
    /// nothing listens at, it fails at once; one too long does not fit.
    #[test]
    fn a_unix_socket_connects_by_path() {
        started();
        let dir = std::env::temp_dir().join(format!("curl-os-uds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let bytes = path.to_str().unwrap().as_bytes();
        let listener = open_unix(false).unwrap();
        let addr = unix_address(bytes, false).unwrap();
        // SAFETY: `addr` holds a `SOCKADDR_UN` of the length given, alive
        // through the call; the socket is open.
        let rc = unsafe { ws::bind(sock(listener.fd()), (&raw const addr.raw).cast(), addr.len) };
        assert_eq!(rc, 0, "{}", last_error());
        listener.listen(1).unwrap();
        let s = open_unix(false).unwrap();
        assert_eq!(s.connect_unix(bytes, false).unwrap(), Connect::Done);
        let accepted = listener.accept().unwrap().expect("the connection");
        assert_eq!(
            s.send(b"hi").unwrap(),
            Sent::Bytes(NonZeroUsize::new(2).unwrap())
        );
        let mut got = [0; 2];
        let mut fds = [PollFd::new(accepted.fd(), Events::IN)];
        assert_eq!(poll(&mut fds, Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(
            accepted.recv(&mut got).unwrap(),
            Recv::Data(NonZeroUsize::new(2).unwrap())
        );
        assert_eq!(&got, b"hi");
        drop((listener, accepted, s));
        std::fs::remove_file(&path).unwrap();
        let refused = open_unix(true)
            .unwrap()
            .connect_unix(bytes, false)
            .unwrap_err();
        assert!(refused.raw_os_error().is_some(), "{refused}");
        let too_long = open_unix(true)
            .unwrap()
            .connect_unix(&[b'x'; UNIX_PATH_ROOM], false);
        assert_eq!(too_long.unwrap_err().raw_os_error(), Some(ws::WSAEINVAL));
        std::fs::remove_dir(&dir).unwrap();
    }

    /// The host name is the system's, as `hostname` prints it, and a
    /// buffer too small gets none of it or a cut inside it.
    #[test]
    fn the_host_name_is_the_system_s() {
        started();
        let _alone = no_heirs();
        let out = std::process::Command::new("hostname").output().unwrap();
        let printed = String::from_utf8(out.stdout).unwrap();
        let mut buf = [0xffu8; 1025];
        assert_eq!(host_name(&mut buf), Some(printed.trim().as_bytes()));
        let mut short = [0xffu8; 2];
        if let Some(cut) = host_name(&mut short) {
            assert!(
                cut.len() <= 1 && printed.as_bytes().starts_with(cut),
                "{cut:?}"
            );
        }
        assert_eq!(host_name(&mut []), None);
    }

    /// What C's Windows build has none of is none here.
    #[test]
    fn interfaces_are_not_looked_up() {
        assert_eq!(interface_index(b"lo"), None);
        assert_eq!(link_local_scope(), None);
        assert_eq!(
            interface_address(b"Ethernet", false, Ipv6Scope::Global, 0),
            InterfaceAddress::NotFound(0)
        );
    }

    #[test]
    fn the_probe_finds_ipv6() {
        started();
        assert!(probe_ipv6().unwrap());
        assert!(!probe_failed(io::Error::from_raw_os_error(ws::WSAEAFNOSUPPORT)).unwrap());
        let err = probe_failed(io::Error::from_raw_os_error(ws::WSA_NOT_ENOUGH_MEMORY));
        assert!(err.is_err());
    }

    /// Only Winsock's would-block blocks a receive or a send; a connect is
    /// under way on it or on in-progress, as C reads them.
    #[test]
    fn errors_read_as_c_reads_them() {
        let os = io::Error::from_raw_os_error;
        assert!(matches!(
            received(Err(os(ws::WSAEWOULDBLOCK))),
            Ok(Recv::WouldBlock)
        ));
        assert!(received(Err(os(ws::WSAEINTR))).is_err());
        assert!(matches!(
            sent(Err(os(ws::WSAEWOULDBLOCK))),
            Ok(Sent::WouldBlock)
        ));
        assert!(sent(Err(os(ws::WSAEINPROGRESS))).is_err());
        for under_way in [ws::WSAEWOULDBLOCK, ws::WSAEINPROGRESS] {
            assert!(matches!(
                connect_failed(os(under_way)),
                Ok(Connect::InProgress)
            ));
        }
        assert!(connect_failed(os(ws::WSAECONNREFUSED)).is_err());
    }
}
