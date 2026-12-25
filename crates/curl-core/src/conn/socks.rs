//! A SOCKS proxy's handshake (`lib/socks.c`), sans-IO: the requests a
//! SOCKS4, SOCKS4a or SOCKS5 proxy is sent, made in turn, and what its
//! replies say. Whoever holds the connection to the proxy sends what
//! `to_send` gives and hands each reply to `take`, in C's words when it
//! is refused. SOCKS5's GSS-API method (RFC 1961, `lib/socks_gssapi.c`)
//! is states of the same handshake, in `gss`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use curl_alloc::{OutOfMemory, TryVec as _};

use crate::conn::io::ScopedIp;
use crate::error::ErrorKind;
use crate::options::{IpVersion, ProxyType, Socks5Auth};

mod gss;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use gss::SspiCall;
pub(crate) use gss::{Failed, GssError, GssLine, GssMethod, Status};

/// What a SOCKS proxy's handshake failed at (`CURLproxycode`,
/// `CURLINFO_PROXY_ERROR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyError {
    BadAddressType,
    BadVersion,
    Closed,
    Gssapi,
    GssapiPermsg,
    GssapiProtection,
    Identd,
    IdentdDiffer,
    LongHostname,
    LongPasswd,
    LongUser,
    NoAuth,
    RecvAddress,
    RecvAuth,
    RecvConnect,
    RecvReqack,
    ReplyAddressTypeNotSupported,
    ReplyCommandNotSupported,
    ReplyConnectionRefused,
    ReplyGeneralServerFailure,
    ReplyHostUnreachable,
    ReplyNetworkUnreachable,
    ReplyNotAllowed,
    ReplyTtlExpired,
    ReplyUnassigned,
    RequestFailed,
    ResolveHost,
    SendAuth,
    SendConnect,
    SendRequest,
    UnknownFail,
    UnknownMode,
    UserRejected,
}

/// The SOCKS versions, and who resolves the destination's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Version {
    /// SOCKS4, the name resolved here, to an IPv4 address.
    V4,
    /// SOCKS4a, the name sent.
    V4a,
    /// SOCKS5, the name resolved here.
    V5,
    /// SOCKS5, the name sent.
    V5Hostname,
}

impl Version {
    pub(crate) fn of(kind: ProxyType) -> Option<Version> {
        match kind {
            ProxyType::Socks4 => Some(Version::V4),
            ProxyType::Socks4a => Some(Version::V4a),
            ProxyType::Socks5 => Some(Version::V5),
            ProxyType::Socks5Hostname => Some(Version::V5Hostname),
            ProxyType::Http
            | ProxyType::Http10
            | ProxyType::Https
            | ProxyType::Https2
            | ProxyType::Https3 => None,
        }
    }

    /// The destination's name is resolved here, not by the proxy
    /// (`resolve_local`).
    pub(crate) fn resolves_locally(self) -> bool {
        matches!(self, Version::V4 | Version::V5)
    }

    /// It is SOCKS5, which logs the user in.
    pub(crate) fn is_v5(self) -> bool {
        matches!(self, Version::V5 | Version::V5Hostname)
    }

    /// The families the destination's name is resolved in: SOCKS4 has
    /// IPv4 alone.
    pub(crate) fn ip(self, ip: IpVersion) -> IpVersion {
        match self {
            Version::V4 => IpVersion::V4,
            Version::V4a | Version::V5 | Version::V5Hostname => ip,
        }
    }
}

/// The destination, where the proxy is to connect.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Dest<'a> {
    /// The name, an address without brackets or a host (`dest->hostname`).
    pub(crate) name: &'a [u8],
    pub(crate) port: u16,
}

/// What the destination's name, resolved here, gave the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// The address to ask for, of the families the version takes.
    Address(IpAddr),
    /// Resolved, to no address of those families.
    NoAddress,
    /// It did not resolve, for this.
    Failed(ErrorKind),
}

impl Resolved {
    /// The address to ask a proxy of `version`, which resolves here, for
    /// `name`, of those `addrs` (`Curl_conn_dns_get_ai`): SOCKS4's first
    /// IPv4 one; SOCKS5's first of the families `families` asks, in its
    /// order.
    pub(crate) fn pick(
        version: Version,
        addrs: &[ScopedIp],
        families: Families,
        name: &[u8],
    ) -> Resolved {
        assert!(
            version.resolves_locally(),
            "only a name resolved here is picked from"
        );
        let first = |v6: bool| addrs.iter().find(|a| a.is_ipv6() == v6).map(|a| a.ip());
        let picked = match version {
            Version::V5 => {
                let v6 = families.v6().then(|| first(true)).flatten();
                v6.or_else(|| families.v4(name).then(|| first(false)).flatten())
            }
            _ => first(false),
        };
        picked.map_or(Resolved::NoAddress, Resolved::Address)
    }
}

/// An address family a SOCKS5 handshake is retried in, its proxy having
/// refused the other's address type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

impl Family {
    /// The family insisted on.
    pub(crate) fn ip(self) -> IpVersion {
        match self {
            Family::V4 => IpVersion::V4,
            Family::V6 => IpVersion::V6,
        }
    }
}

/// The family a SOCKS5 handshake that asked for an address resolved here
/// may be retried in, and the one it asked for: made only by
/// [`Handshake::other_family`], from the address it asked for, so a retry
/// is only of a handshake that asked for one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OtherFamily {
    refused: Family,
    other: Family,
}

impl OtherFamily {
    /// The family to ask for again.
    pub(crate) fn family(&self) -> Family {
        self.other
    }
}

/// The families a SOCKS5 handshake that resolves here asks its
/// destination's addresses in (`socks5_resolving`): those of the
/// connection's IP version, or the family it was retried in
/// (`sx->ip_version`, `socks5_addr_retried`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Families {
    ip: IpVersion,
    retried: bool,
}

impl Families {
    /// Those of `ip`, unless the handshake was `retried` in a family.
    pub(crate) fn of(ip: IpVersion, retried: Option<Family>) -> Families {
        Families {
            ip: retried.map_or(ip, Family::ip),
            retried: retried.is_some(),
        }
    }

    /// The families asked for, as an IP version says them.
    pub(crate) fn ip(self) -> IpVersion {
        self.ip
    }

    /// IPv6 is asked for first: unless IPv4 is insisted on.
    pub(crate) fn v6(self) -> bool {
        self.ip != IpVersion::V4
    }

    /// IPv4 is asked for, if IPv6 gave nothing: unless IPv6 is insisted
    /// on, where it is only for a `name` that is an IPv4 address, and not
    /// once retried.
    pub(crate) fn v4(self, name: &[u8]) -> bool {
        self.ip != IpVersion::V6 || (!self.retried && ipv4(name).is_some())
    }
}

/// The user and password the proxy is given, and the service it is
/// authenticated as by GSS-API, empty for the default.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Creds<'a> {
    pub(crate) user: &'a [u8],
    pub(crate) password: &'a [u8],
    pub(crate) service: &'a [u8],
}

/// The credentials a handshake keeps.
#[derive(Debug)]
struct Kept {
    user: Vec<u8>,
    password: crate::hash::Secret<Vec<u8>>,
    service: Vec<u8>,
}

/// C's states of the handshake (`socks_state_t`), named and numbered as
/// C's are, for its trace (`socksstate`, `socks_cf_adjust_pollset`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Init,
    Socks4Start,
    Socks4Resolving,
    Socks4Send,
    Socks4Recv,
    Socks5Start,
    Req0Send,
    Resp0Recv,
    GssapiInit,
    AuthInit,
    AuthSend,
    AuthRecv,
    Req1Init,
    Resolving,
    Req1Send,
    Resp1Recv,
    Success,
    Failed,
}

impl State {
    /// C's name (`cf_socks_statename`).
    pub(crate) fn name(self) -> &'static str {
        match self {
            State::Init => "SOCKS_INIT",
            State::Socks4Start => "SOCKS4_START",
            State::Socks4Resolving => "SOCKS4_RESOLVING",
            State::Socks4Send => "SOCKS4_SEND",
            State::Socks4Recv => "SOCKS4_RECV",
            State::Socks5Start => "SOCKS5_START",
            State::Req0Send => "SOCKS5_REQ0_SEND",
            State::Resp0Recv => "SOCKS5_RESP0_RECV",
            State::GssapiInit => "SOCKS5_GSSAPI_INIT",
            State::AuthInit => "SOCKS5_AUTH_INIT",
            State::AuthSend => "SOCKS5_AUTH_SEND",
            State::AuthRecv => "SOCKS5_AUTH_RECV",
            State::Req1Init => "SOCKS5_REQ1_INIT",
            State::Resolving => "SOCKS5_RESOLVING",
            State::Req1Send => "SOCKS5_REQ1_SEND",
            State::Resp1Recv => "SOCKS5_RESP1_RECV",
            State::Success => "SOCKS_SUCCESS",
            State::Failed => "SOCKS_FAILED",
        }
    }

    /// C's number for it, as its pollset line says it.
    pub(crate) fn number(self) -> u8 {
        self as u8
    }
}

/// What C says along the way: its state's changes, which only its debug
/// build traces (`socksstate`); the filter's own lines (`CURL_TRC_CF`);
/// and the GSS-API method's (`infof`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum SocksLine<'a> {
    State(State, State),
    /// The handshake starts, for this name and port.
    Connecting(Version, &'a [u8], u16),
    /// SOCKS5's request names the destination as given.
    Remotely(&'a [u8], u16),
    /// SOCKS4's request gives this address.
    Locally4(Ipv4Addr),
    /// SOCKS5's request gives this address and port.
    Locally5(IpAddr, u16),
    /// The proxy connected to the destination.
    Granted(Version),
    Gss(GssLine<'a>),
    /// SOCKS5's handshake is entered at this state (`socks5_connect`).
    Entered(State),
    /// The SOCKS5 proxy refused the request with this code.
    Replied(u8),
    /// The SOCKS5 proxy refused the address type of this family: the
    /// other is tried.
    Unsupported(Family),
    /// A new connection to the proxy is made, to retry over.
    Reopening,
}

impl fmt::Display for SocksLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let four = |v: &Version| if *v == Version::V4a { "a" } else { "" };
        match self {
            SocksLine::State(from, to) => write!(f, "[{}] -> [{}]", from.name(), to.name()),
            SocksLine::Connecting(v @ (Version::V4 | Version::V4a), name, port) => {
                write!(f, "SOCKS4{} connecting to {}:{port}", four(v), Text(name))
            }
            SocksLine::Connecting(_, name, port) => {
                write!(f, "SOCKS5: connecting to {}:{port}", Text(name))
            }
            SocksLine::Remotely(name, port) => write!(
                f,
                "SOCKS5 connect to {}:{port} (remotely resolved)",
                Text(name)
            ),
            SocksLine::Locally4(ip) => {
                write!(f, "SOCKS4 connect to IPv4 {ip} (locally resolved)")
            }
            SocksLine::Locally5(IpAddr::V4(ip), port) => {
                write!(f, "SOCKS5 connect to {ip}:{port} (locally resolved)")
            }
            SocksLine::Locally5(IpAddr::V6(ip), port) => {
                write!(f, "SOCKS5 connect to [{ip}]:{port} (locally resolved)")
            }
            SocksLine::Granted(v @ (Version::V4 | Version::V4a)) => {
                write!(f, "SOCKS4{} request granted.", four(v))
            }
            SocksLine::Granted(_) => f.write_str("SOCKS5 request granted."),
            SocksLine::Gss(line) => write!(f, "{line}"),
            SocksLine::Entered(state) => {
                write!(f, "socks5_connect, state={}", state.number())
            }
            SocksLine::Replied(code) => write!(f, "proxy replied with code={code}"),
            SocksLine::Unsupported(family) => {
                let name = match family {
                    Family::V4 => "ipv4",
                    Family::V6 => "ipv6",
                };
                write!(f, "proxy does not support {name}, trying the other one")
            }
            SocksLine::Reopening => f.write_str("opening new connection for retry"),
        }
    }
}

/// A handshake under way.
#[derive(Debug)]
pub(crate) struct Handshake {
    version: Version,
    /// Where C's would be.
    state: State,
    /// What is to be sent, and how much of it went.
    out: Vec<u8>,
    sent: usize,
    awaiting: Awaiting,
    /// The destination, for the requests and C's words.
    name: Vec<u8>,
    port: u16,
    /// The address SOCKS5's request asks for, resolved here
    /// (`ipv_used`); none before, or for a name the proxy resolves.
    asked: Option<IpAddr>,
    /// The user and password, unless SOCKS5's basic authentication is
    /// not allowed.
    creds: Option<Kept>,
    auth: Socks5Auth,
    /// The SOCKS5 proxy picked a method that authenticates
    /// (`socks5_authenticated`).
    authenticated: bool,
    /// SOCKS5's GSS-API method, where it is built in.
    gss: Option<GssMethod>,
    /// Its security context, from the method's pick until the protection
    /// is agreed on, kept after that only if some was granted.
    context: Option<gss::MethodContext>,
    /// The protection the context can give, from its last step
    /// (`gss_ret_flags`).
    can: gss::Level,
    /// The protection the proxy granted (`socks5_gssapi_enctype`).
    granted: u8,
    /// What the GSS-API messages to send are, for C's words when sending
    /// them fails.
    framing: gss::Framing,
}

/// The reply the handshake waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Awaiting {
    /// SOCKS4's 8 bytes.
    Granted4,
    /// SOCKS5's method.
    Method,
    /// SOCKS5's answer to the user and password.
    Authenticated,
    /// SOCKS5's answer to the request, of a length its address type gives.
    Connected,
    /// Nothing yet: GSS-API was picked, and its context is to be made.
    GssStart,
    /// An RFC 1961 authentication message: its 4 bytes, then its token.
    GssToken,
    /// An RFC 1961 protection-level message, likewise.
    GssLevel,
    /// Nothing: the destination's address, resolved here, is to be
    /// handed in (`SOCKS4_RESOLVING`, `SOCKS5_RESOLVING`).
    Target,
    /// Nothing: the proxy connected to the destination.
    Done,
}

/// What a reply came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Took {
    /// At least this many bytes are needed before it can be read.
    Need(usize),
    /// It was read, from this many bytes: the next request is to send,
    /// or the handshake is done.
    Read(usize),
}

/// Why a handshake failed, said as C says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SocksError {
    OutOfMemory,
    LongUser4,
    LongHostname4,
    NotIpv4(Vec<u8>),
    Refused4 {
        code: u8,
        port: u16,
        ip: [u8; 4],
    },
    BadVersion4,
    LongHostname5,
    NoMethod,
    BadVersion5Method,
    NoAuthSelected,
    GssapiNotSupported,
    GssapiNotEnabled,
    BasicNotEnabled,
    NoneAcceptable,
    UnknownMode,
    LongUser5,
    LongPassword5,
    UserRejected(u8, u8),
    /// The GSS-API method failed.
    Gss(GssError),
    /// The proxy granted GSS-API protection, which is not implemented.
    GssProtection,
    NotResolved5(Vec<u8>),
    /// The destination's name, resolved here, did not resolve.
    Unresolved {
        kind: ErrorKind,
        name: Vec<u8>,
        port: u16,
    },
    BadIpv6,
    /// The version byte of SOCKS5's answer to the request.
    BadVersion5(u8),
    /// The code SOCKS5's answer to the request refused it with, which C
    /// traces alone (`proxy replied with code`).
    Refused5(u8),
    BadAddressType,
}

impl SocksError {
    /// The code `CURLINFO_PROXY_ERROR` gives for it.
    pub(crate) fn code(&self) -> Option<ProxyError> {
        Some(match self {
            SocksError::OutOfMemory => return None,
            SocksError::LongUser4 | SocksError::LongUser5 => ProxyError::LongUser,
            SocksError::LongHostname4 | SocksError::LongHostname5 => ProxyError::LongHostname,
            SocksError::NotIpv4(_)
            | SocksError::NotResolved5(_)
            | SocksError::Unresolved { .. } => ProxyError::ResolveHost,
            SocksError::Refused4 { code, .. } => match code {
                91 => ProxyError::RequestFailed,
                92 => ProxyError::Identd,
                93 => ProxyError::IdentdDiffer,
                _ => ProxyError::UnknownFail,
            },
            SocksError::BadVersion4
            | SocksError::BadVersion5Method
            | SocksError::BadVersion5(_) => ProxyError::BadVersion,
            SocksError::NoMethod
            | SocksError::NoAuthSelected
            | SocksError::BasicNotEnabled
            | SocksError::NoneAcceptable => ProxyError::NoAuth,
            SocksError::GssapiNotSupported | SocksError::GssapiNotEnabled => {
                ProxyError::GssapiPermsg
            }
            SocksError::UnknownMode => ProxyError::UnknownMode,
            SocksError::LongPassword5 => ProxyError::LongPasswd,
            SocksError::UserRejected(..) => ProxyError::UserRejected,
            SocksError::Gss(_) => ProxyError::Gssapi,
            SocksError::GssProtection => ProxyError::GssapiProtection,
            SocksError::BadIpv6 | SocksError::BadAddressType => ProxyError::BadAddressType,
            SocksError::Refused5(code) => match code {
                1 => ProxyError::ReplyGeneralServerFailure,
                2 => ProxyError::ReplyNotAllowed,
                3 => ProxyError::ReplyNetworkUnreachable,
                4 => ProxyError::ReplyHostUnreachable,
                5 => ProxyError::ReplyConnectionRefused,
                6 => ProxyError::ReplyTtlExpired,
                7 => ProxyError::ReplyCommandNotSupported,
                8 => ProxyError::ReplyAddressTypeNotSupported,
                _ => ProxyError::ReplyUnassigned,
            },
        })
    }

    /// C fails the handshake with it through `socks_failed`, its state
    /// said to change to failed; not the GSS-API method's failure nor the
    /// protection it cannot give, which C returns at once.
    pub(crate) fn fails_state(&self) -> bool {
        !matches!(
            self,
            SocksError::Gss(_) | SocksError::GssProtection | SocksError::OutOfMemory
        )
    }

    /// What C says of it, if anything (`failf`); a GSS-API failure's
    /// lines are its own.
    pub(crate) fn said(&self) -> Option<Said<'_>> {
        match self {
            SocksError::OutOfMemory
            | SocksError::BadIpv6
            | SocksError::Gss(_)
            | SocksError::Refused5(_) => None,
            _ => Some(Said(self)),
        }
    }
}

impl From<OutOfMemory> for SocksError {
    fn from(_: OutOfMemory) -> SocksError {
        SocksError::OutOfMemory
    }
}

/// An error, as C says it.
pub(crate) struct Said<'e>(&'e SocksError);

impl fmt::Display for Said<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            SocksError::LongUser4 => f.write_str("Too long SOCKS proxy username"),
            SocksError::LongHostname4 => f.write_str("SOCKS4: too long hostname"),
            SocksError::NotIpv4(name) => {
                write!(f, "SOCKS4 connection to {} not supported", Text(name))
            }
            SocksError::Refused4 { code, port, ip } => {
                let [a, b, c, d] = ip;
                write!(
                    f,
                    "[SOCKS] cannot complete SOCKS4 connection to {a}.{b}.{c}.{d}:{port}. ({code}), "
                )?;
                f.write_str(match code {
                    91 => "request rejected or failed.",
                    92 => {
                        "request rejected because SOCKS server cannot connect to identd on \
                         the client."
                    }
                    93 => {
                        "request rejected because the client program and identd report \
                         different user-ids."
                    }
                    _ => "Unknown.",
                })
            }
            SocksError::BadVersion4 => {
                f.write_str("SOCKS4 reply has wrong version, version should be 0.")
            }
            SocksError::LongHostname5 => f.write_str(
                "SOCKS5: the destination hostname is too long to be resolved remotely by the \
                 proxy.",
            ),
            SocksError::NoMethod => {
                f.write_str("SOCKS5: no acceptable authentication method is available.")
            }
            SocksError::BadVersion5Method => {
                f.write_str("Received invalid version in initial SOCKS5 response.")
            }
            SocksError::NoAuthSelected => f.write_str("SOCKS5 proxy selected no authentication."),
            SocksError::GssapiNotSupported => {
                f.write_str("SOCKS5 GSSAPI per-message authentication is not supported.")
            }
            SocksError::GssapiNotEnabled => {
                f.write_str("SOCKS5 GSSAPI per-message authentication is not enabled.")
            }
            SocksError::BasicNotEnabled => {
                f.write_str("BASIC authentication proposed but not enabled.")
            }
            SocksError::NoneAcceptable => f.write_str("No authentication method was acceptable."),
            SocksError::UnknownMode => {
                f.write_str("Unknown SOCKS5 mode attempted to be used by server.")
            }
            SocksError::LongUser5 => f.write_str("Excessive username length for proxy auth"),
            SocksError::LongPassword5 => f.write_str("Excessive password length for proxy auth"),
            SocksError::UserRejected(a, b) => {
                write!(f, "User was rejected by the SOCKS5 server ({a} {b}).")
            }
            SocksError::NotResolved5(name) => {
                write!(
                    f,
                    "Failed to resolve \"{}\" for SOCKS5 connect.",
                    Text(name)
                )
            }
            SocksError::Unresolved { kind, name, port } => {
                let code = crate::trace::Code(Err(*kind));
                let name = Text(name);
                write!(f, "error {code} resolving SOCKS destination {name}:{port}")
            }
            SocksError::BadVersion5(version) => write!(
                f,
                "SOCKS5 reply has version {version}, version should be 5."
            ),
            SocksError::BadAddressType => f.write_str("SOCKS5 reply has wrong address type."),
            SocksError::GssProtection => {
                f.write_str("SOCKS5 GSS-API protection not yet implemented.")
            }
            SocksError::OutOfMemory
            | SocksError::BadIpv6
            | SocksError::Gss(_)
            | SocksError::Refused5(_) => Ok(()),
        }
    }
}

/// SOCKS5's answer to the request failed as it was read: said after what
/// failed, with the code the answer came with, 0 if it came with none
/// (`socks5_connect`'s `sx_code`).
pub(crate) struct Uncompleted<'a> {
    name: &'a [u8],
    code: u8,
}

impl fmt::Display for Uncompleted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cannot complete SOCKS5 connection to {}. ({})",
            Text(self.name),
            self.code
        )
    }
}

/// Bytes shown as text, as C's `%s` shows them.
struct Text<'a>(&'a [u8]);

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.0.utf8_chunks() {
            f.write_str(chunk.valid())?;
            if !chunk.invalid().is_empty() {
                f.write_str("\u{FFFD}")?;
            }
        }
        Ok(())
    }
}

/// The longest user, password and host name a request carries: a byte
/// says each length in SOCKS5, and SOCKS4's are held to it.
const MAX_FIELD: usize = 255;

impl Handshake {
    /// A handshake with a proxy of `version` for `dest`, started.
    #[cfg(test)]
    pub(crate) fn new(
        version: Version,
        dest: Dest<'_>,
        creds: Option<Creds<'_>>,
        auth: Socks5Auth,
        gss: Option<GssMethod>,
    ) -> Result<Handshake, SocksError> {
        let mut handshake = Handshake::made(version, dest, creds, auth, gss)?;
        handshake.start(&mut |_| {})?;
        Ok(handshake)
    }

    /// A handshake with a proxy of `version` for `dest`, not started.
    pub(crate) fn made(
        version: Version,
        dest: Dest<'_>,
        creds: Option<Creds<'_>>,
        auth: Socks5Auth,
        gss: Option<GssMethod>,
    ) -> Result<Handshake, OutOfMemory> {
        let mut name = Vec::new();
        name.try_extend_from_slice(dest.name)?;
        let creds = match creds {
            // SOCKS5 gives none unless basic authentication is allowed,
            // and with them goes the service GSS-API names (C unlinks
            // `sx->creds`, which `Curl_SOCKS5_gssapi_negotiate` reads).
            Some(_) if matches!(version, Version::V5 | Version::V5Hostname) && !auth.basic => None,
            Some(c) => {
                let mut kept = Kept {
                    user: Vec::new(),
                    password: crate::hash::Secret::joined(&[c.password])?,
                    service: Vec::new(),
                };
                kept.user.try_extend_from_slice(c.user)?;
                kept.service.try_extend_from_slice(c.service)?;
                Some(kept)
            }
            None => None,
        };
        Ok(Handshake {
            version,
            state: State::Init,
            out: Vec::new(),
            sent: 0,
            awaiting: Awaiting::Done,
            name,
            port: dest.port,
            asked: None,
            creds,
            auth,
            authenticated: false,
            gss,
            context: None,
            can: gss::Level::None,
            granted: 0,
            framing: gss::Framing::None,
        })
    }

    /// Make its first request: SOCKS4's whole (`socks4_connect`),
    /// SOCKS5's offer of methods (`socks5_req0_init`), GSS-API's among
    /// them where `gss` builds it in.
    pub(crate) fn start(&mut self, say: &mut dyn FnMut(SocksLine<'_>)) -> Result<(), SocksError> {
        match self.version {
            Version::V4 | Version::V4a => self.request4(say),
            Version::V5 | Version::V5Hostname => self.offer(say),
        }
    }

    /// Where C's handshake would be.
    pub(crate) fn state(&self) -> State {
        self.state
    }

    /// The handshake is entered, as C's SOCKS5 one says at each entry
    /// (`socks5_connect`).
    pub(crate) fn entered(&self, say: &mut dyn FnMut(SocksLine<'_>)) {
        if self.version.is_v5() {
            say(SocksLine::Entered(self.state));
        }
    }

    /// The family other than the one SOCKS5's request asked for, an
    /// address resolved here: IPv4 if it asked for IPv6, else IPv6. None
    /// if it asked for a name, which is never retried.
    pub(crate) fn other_family(&self) -> Option<OtherFamily> {
        let (refused, other) = match self.asked? {
            IpAddr::V6(_) => (Family::V6, Family::V4),
            IpAddr::V4(_) => (Family::V4, Family::V6),
        };
        Some(OtherFamily { refused, other })
    }

    /// The proxy refused the address type of the family asked for, and
    /// `other` is to be asked for over a new connection: the handshake
    /// goes back to its start (`SOCKS_ST_INIT`), to be made anew.
    pub(crate) fn retries(&mut self, other: OtherFamily, say: &mut dyn FnMut(SocksLine<'_>)) {
        say(SocksLine::Unsupported(other.refused));
        self.go(State::Init, say);
    }

    /// What C says once reading SOCKS5's answer to the request failed,
    /// after what failed it, with `received` what came of it; nothing for
    /// a failure elsewhere (`socks5_connect`'s `SOCKS5_ST_RESP1_RECV`).
    pub(crate) fn uncompleted(&self, received: &[u8]) -> Option<Uncompleted<'_>> {
        if self.state != State::Resp1Recv {
            return None;
        }
        let code = match received {
            [5, code, _, _, _, _, _, _, ..] => *code,
            _ => 0,
        };
        Some(Uncompleted {
            name: &self.name,
            code,
        })
    }

    /// Move to `to`, said if it is another state (`socksstate`).
    fn go(&mut self, to: State, say: &mut dyn FnMut(SocksLine<'_>)) {
        if self.state != to {
            say(SocksLine::State(self.state, to));
            self.state = to;
        }
    }

    /// Move to `to`, and enter the handshake again there, as C's SOCKS5
    /// one does where it jumps back to its start (`goto process_state`).
    fn again(&mut self, to: State, say: &mut dyn FnMut(SocksLine<'_>)) {
        self.go(to, say);
        self.entered(say);
    }

    /// The request went whole: its reply is awaited (`socks_flush`'s
    /// `done`). One whose GSS-API protection was granted goes no
    /// further, which C cannot give.
    pub(crate) fn flushed(&mut self, say: &mut dyn FnMut(SocksLine<'_>)) {
        if !self.to_send().is_empty() {
            return;
        }
        let next = match self.state {
            State::Socks4Send => State::Socks4Recv,
            State::Req0Send => State::Resp0Recv,
            State::AuthSend => State::AuthRecv,
            State::Req1Send if self.granted == 0 => State::Resp1Recv,
            _ => return,
        };
        self.go(next, say);
    }

    /// It failed with what C fails through `socks_failed`.
    pub(crate) fn failed(&mut self, say: &mut dyn FnMut(SocksLine<'_>)) {
        self.go(State::Failed, say);
    }

    /// What is to be sent next.
    pub(crate) fn to_send(&self) -> &[u8] {
        &self.out[self.sent..]
    }

    /// `n` bytes of it went.
    pub(crate) fn sent(&mut self, n: usize) {
        assert!(
            n <= self.out.len() - self.sent,
            "no more is sent than was made"
        );
        self.sent += n;
    }

    /// It waits for the destination's address, resolved here, to go on.
    pub(crate) fn awaits_target(&self) -> bool {
        self.awaiting == Awaiting::Target
    }

    /// The destination's name resolved here to `resolved`: the request is
    /// made with the address, or the handshake fails without one of the
    /// families its version takes (`socks4_resolving`,
    /// `socks5_resolving`).
    pub(crate) fn resolved(
        &mut self,
        resolved: Resolved,
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<(), SocksError> {
        assert!(
            self.awaits_target(),
            "the address is handed as it is waited for"
        );
        match (self.version, resolved) {
            (Version::V4 | Version::V5, Resolved::Failed(kind)) => Err(SocksError::Unresolved {
                kind,
                name: take(&mut self.name),
                port: self.port,
            }),
            (Version::V4, Resolved::Address(IpAddr::V4(v4))) => {
                say(SocksLine::Locally4(v4));
                self.request4_to(v4.octets(), say)
            }
            (Version::V4, _) => Err(SocksError::NotIpv4(take(&mut self.name))),
            (Version::V5, Resolved::Address(ip)) => {
                say(SocksLine::Locally5(ip, self.port));
                self.asked = Some(ip);
                let (v4, v6);
                let (kind, addr): (u8, &[u8]) = match ip {
                    IpAddr::V4(ip) => {
                        v4 = ip.octets();
                        (1, &v4[..])
                    }
                    IpAddr::V6(ip) => {
                        v6 = ip.octets();
                        (4, &v6[..])
                    }
                };
                self.request5_to(kind, addr, say)
            }
            (Version::V5, Resolved::NoAddress) => {
                Err(SocksError::NotResolved5(take(&mut self.name)))
            }
            (Version::V4a | Version::V5Hostname, _) => {
                unreachable!("only a name resolved here is waited for")
            }
        }
    }

    /// The proxy connected to the destination.
    pub(crate) fn done(&self) -> bool {
        self.awaiting == Awaiting::Done
    }

    /// The SOCKS5 proxy picked a method that authenticates.
    pub(crate) fn authenticated(&self) -> bool {
        self.authenticated
    }

    /// Read the reply awaited from what was received, all sent first.
    #[cfg(test)]
    pub(crate) fn take(&mut self, input: &[u8]) -> Result<Took, SocksError> {
        self.take_saying(input, &mut |_| {})
    }

    /// `take`, with what C says on the way handed to `say`.
    pub(crate) fn take_saying(
        &mut self,
        input: &[u8],
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<Took, SocksError> {
        assert!(
            self.to_send().is_empty(),
            "the request went before its reply"
        );
        if self.awaiting == Awaiting::Connected && self.granted != 0 {
            // The request went; what follows would need the protection
            // granted (`SOCKS5_ST_REQ1_SEND`).
            return Err(SocksError::GssProtection);
        }
        match self.awaiting {
            Awaiting::Granted4 => fixed(input, |r| self.granted4(r, say)),
            Awaiting::Method => fixed(input, |r| self.method(r, say)),
            Awaiting::Authenticated => fixed(input, |r| self.authenticated_reply(r, say)),
            Awaiting::Connected => self.connected(input, say),
            Awaiting::GssToken => self.gss_token(input, say),
            Awaiting::GssLevel => self.gss_level(input, say),
            Awaiting::GssStart => unreachable!("the context is made first"),
            Awaiting::Target => unreachable!("the address is handed first"),
            Awaiting::Done => unreachable!("nothing is awaited"),
        }
    }

    fn queue(&mut self, parts: &[&[u8]]) -> Result<(), OutOfMemory> {
        self.out.clear();
        self.sent = 0;
        for part in parts {
            self.out.try_extend_from_slice(part)?;
        }
        Ok(())
    }

    /// SOCKS4's request, the destination's address or, for SOCKS4a, the
    /// invalid one and its name after the user.
    fn request4(&mut self, say: &mut dyn FnMut(SocksLine<'_>)) -> Result<(), SocksError> {
        self.go(State::Socks4Start, say);
        say(SocksLine::Connecting(self.version, &self.name, self.port));
        if self.version == Version::V4a {
            if self.name.len() + 1 > MAX_FIELD {
                return Err(SocksError::LongHostname4);
            }
            return self.request4_to([0, 0, 0, 1], say);
        }
        self.go(State::Socks4Resolving, say);
        self.awaiting = Awaiting::Target;
        Ok(())
    }

    /// SOCKS4's request for `addr`, then the user.
    fn request4_to(
        &mut self,
        addr: [u8; 4],
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<(), SocksError> {
        let [hi, lo] = self.port.to_be_bytes();
        let head = [4, 1, hi, lo];
        let user = self.creds.as_ref().map_or(&[][..], |c| &c.user[..]);
        if user.len() > MAX_FIELD {
            return Err(SocksError::LongUser4);
        }
        let mut out = Vec::new();
        for part in [&head[..], &addr, user, &[0]] {
            out.try_extend_from_slice(part)?;
        }
        if self.version == Version::V4a {
            out.try_extend_from_slice(&self.name)?;
            out.try_push(0)?;
        }
        self.out = out;
        self.sent = 0;
        self.awaiting = Awaiting::Granted4;
        self.go(State::Socks4Send, say);
        Ok(())
    }

    /// SOCKS4's 8 bytes: granted, or why not (`socks4_check_resp`).
    fn granted4(
        &mut self,
        r: &[u8; 8],
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<(), SocksError> {
        if r[0] != 0 {
            return Err(SocksError::BadVersion4);
        }
        if r[1] != 90 {
            return Err(SocksError::Refused4 {
                code: r[1],
                port: u16::from_be_bytes([r[2], r[3]]),
                ip: [r[4], r[5], r[6], r[7]],
            });
        }
        say(SocksLine::Granted(self.version));
        self.go(State::Success, say);
        self.awaiting = Awaiting::Done;
        Ok(())
    }

    /// SOCKS5's offer of methods: none unless only authenticating is
    /// allowed, and the user and password if there are any.
    fn offer(&mut self, say: &mut dyn FnMut(SocksLine<'_>)) -> Result<(), SocksError> {
        self.go(State::Socks5Start, say);
        say(SocksLine::Connecting(self.version, &self.name, self.port));
        if self.version == Version::V5Hostname && self.name.len() > MAX_FIELD {
            return Err(SocksError::LongHostname5);
        }
        let mut methods = [0u8; 3];
        let mut n = 0;
        if !self.auth.only {
            methods[n] = 0;
            n += 1;
        }
        if self.auth.gssapi && self.gss.is_some() {
            methods[n] = 1;
            n += 1;
        }
        if self.creds.is_some() {
            methods[n] = 2;
            n += 1;
        }
        if n == 0 {
            return Err(SocksError::NoMethod);
        }
        let count = [5, n as u8];
        self.queue(&[&count, &methods[..n]])?;
        self.awaiting = Awaiting::Method;
        self.go(State::Req0Send, say);
        Ok(())
    }

    /// SOCKS5's pick of method (`socks5_check_resp0`).
    fn method(
        &mut self,
        r: &[u8; 2],
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<(), SocksError> {
        if r[0] != 5 {
            return Err(SocksError::BadVersion5Method);
        }
        // The state the pick leads to is entered again (`goto
        // process_state`).
        match r[1] {
            0 if self.auth.only => return Err(SocksError::NoAuthSelected),
            0 => {
                self.again(State::Req1Init, say);
                self.request5(say)?;
            }
            1 if self.auth.gssapi && self.gss.is_some() => {
                self.authenticated = true;
                self.again(State::GssapiInit, say);
                self.awaiting = Awaiting::GssStart;
            }
            1 if self.auth.gssapi => {
                self.authenticated = true;
                self.again(State::GssapiInit, say);
                return Err(SocksError::GssapiNotSupported);
            }
            1 => return Err(SocksError::GssapiNotEnabled),
            2 if self.auth.basic => {
                self.authenticated = true;
                self.again(State::AuthInit, say);
                self.login(say)?;
            }
            2 => return Err(SocksError::BasicNotEnabled),
            255 => return Err(SocksError::NoneAcceptable),
            _ => return Err(SocksError::UnknownMode),
        }
        Ok(())
    }

    /// SOCKS5's user and password, each empty for none
    /// (`socks5_auth_init`).
    fn login(&mut self, say: &mut dyn FnMut(SocksLine<'_>)) -> Result<(), SocksError> {
        let (user, password) = match &self.creds {
            Some(c) => (&c.user[..], c.password.bytes()),
            None => (&[][..], &[][..]),
        };
        if user.len() > MAX_FIELD {
            return Err(SocksError::LongUser5);
        }
        if password.len() > MAX_FIELD {
            return Err(SocksError::LongPassword5);
        }
        let mut out = Vec::new();
        for part in [
            &[1, user.len() as u8][..],
            user,
            &[password.len() as u8],
            password,
        ] {
            out.try_extend_from_slice(part)?;
        }
        self.out = out;
        self.sent = 0;
        self.awaiting = Awaiting::Authenticated;
        self.go(State::AuthSend, say);
        Ok(())
    }

    /// SOCKS5's answer to the user and password
    /// (`socks5_check_auth_resp`).
    fn authenticated_reply(
        &mut self,
        r: &[u8; 2],
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<(), SocksError> {
        if r[1] != 0 {
            return Err(SocksError::UserRejected(r[0], r[1]));
        }
        self.request5(say)?;
        Ok(())
    }

    /// SOCKS5's request: the address resolved here, or the name as the
    /// proxy is to resolve it, an address if it is one
    /// (`socks5_req1_init`, `socks5_resolving`).
    fn request5(&mut self, say: &mut dyn FnMut(SocksLine<'_>)) -> Result<(), SocksError> {
        self.go(State::Req1Init, say);
        if self.version.resolves_locally() {
            self.go(State::Resolving, say);
            self.awaiting = Awaiting::Target;
            return Ok(());
        }
        let (v4, v6);
        let (kind, addr): (u8, &[u8]) = if self.name.contains(&b':') {
            let text = std::str::from_utf8(&self.name).map_err(|_| SocksError::BadIpv6)?;
            v6 = text
                .parse::<Ipv6Addr>()
                .map_err(|_| SocksError::BadIpv6)?
                .octets();
            (4, &v6[..])
        } else if let Some(ip) = ipv4(&self.name) {
            v4 = ip;
            (1, &v4[..])
        } else {
            (3, &self.name[..])
        };
        say(SocksLine::Remotely(&self.name, self.port));
        let out = request5_bytes(kind, addr, self.port)?;
        self.request5_out(out, say);
        self.entered(say);
        Ok(())
    }

    /// SOCKS5's request for `addr` of the address type `kind`.
    fn request5_to(
        &mut self,
        kind: u8,
        addr: &[u8],
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<(), SocksError> {
        let out = request5_bytes(kind, addr, self.port)?;
        self.request5_out(out, say);
        Ok(())
    }

    /// SOCKS5's request `out`, to be sent.
    fn request5_out(&mut self, out: Vec<u8>, say: &mut dyn FnMut(SocksLine<'_>)) {
        self.out = out;
        self.sent = 0;
        self.framing = gss::Framing::None;
        self.awaiting = Awaiting::Connected;
        self.go(State::Req1Send, say);
    }

    /// SOCKS5's answer to the request, once all of it is there
    /// (`socks5_recv_resp1`): its version checked, then its length read
    /// from its address type, then, all of it in, its code.
    fn connected(
        &mut self,
        input: &[u8],
        say: &mut dyn FnMut(SocksLine<'_>),
    ) -> Result<Took, SocksError> {
        let r = match head::<8>(input) {
            Ok(r) => r,
            Err(need) => return Ok(need),
        };
        if r[0] != 5 {
            return Err(SocksError::BadVersion5(r[0]));
        }
        let len = connected_len(r)?;
        if input.len() < len {
            return Ok(Took::Need(len));
        }
        if r[1] != 0 {
            say(SocksLine::Replied(r[1]));
            return Err(SocksError::Refused5(r[1]));
        }
        say(SocksLine::Granted(self.version));
        self.go(State::Success, say);
        self.awaiting = Awaiting::Done;
        Ok(Took::Read(len))
    }
}

/// The first `N` bytes of a reply, or the wait for them.
fn head<const N: usize>(input: &[u8]) -> Result<&[u8; N], Took> {
    input.first_chunk().ok_or(Took::Need(N))
}

/// A reply of exactly `N` bytes, read by `parse` once they are in.
fn fixed<const N: usize>(
    input: &[u8],
    parse: impl FnOnce(&[u8; N]) -> Result<(), SocksError>,
) -> Result<Took, SocksError> {
    match head(input) {
        Ok(r) => parse(r).map(|()| Took::Read(N)),
        Err(need) => Ok(need),
    }
}

/// The length of a SOCKS5 answer to a request, from its first 8 bytes.
fn connected_len(r: &[u8; 8]) -> Result<usize, SocksError> {
    Ok(match r[3] {
        1 => 4 + 4 + 2,
        3 => 4 + 1 + usize::from(r[4]) + 2,
        4 => 4 + 16 + 2,
        _ => return Err(SocksError::BadAddressType),
    })
}

/// `name` as the four bytes of the IPv4 address it is, dotted, if it is
/// one (`curlx_inet_pton`).
fn ipv4(name: &[u8]) -> Option<[u8; 4]> {
    let text = std::str::from_utf8(name).ok()?;
    text.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|ip| ip.octets())
}

/// The name, moved into an error that says it.
/// SOCKS5's request for `addr`, of the address type `kind`, at `port`.
fn request5_bytes(kind: u8, addr: &[u8], port: u16) -> Result<Vec<u8>, OutOfMemory> {
    let [hi, lo] = port.to_be_bytes();
    let mut out = Vec::new();
    out.try_extend_from_slice(&[5, 1, 0, kind])?;
    if kind == 3 {
        // Held to a byte's worth when the offer was made.
        out.try_push(addr.len() as u8)?;
    }
    out.try_extend_from_slice(addr)?;
    out.try_extend_from_slice(&[hi, lo])?;
    Ok(out)
}

fn take(name: &mut Vec<u8>) -> Vec<u8> {
    std::mem::take(name)
}
