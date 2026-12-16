//! A transfer's options, in typed groups: what `curl_easy_setopt` sets.
//!
//! Only the options the multi reads exist yet; the rest arrive with the
//! code that reads them.

#[cfg(any(test, feature = "test-util"))]
pub mod script;

use curl_alloc::{OutOfMemory, TryArc, TryVec, try_box};

use std::fmt;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
#[cfg(test)]
use std::ops::ControlFlow;
use std::time::Duration;

use crate::handler::{
    DebugHandler, Handler, HeaderHandler, LentBytes, LineSource, PrereqHandler, ProgressHandler,
    ReadHandler, ResolveStartHandler, Rewind, SocketCloser, SocketConfigurer, SocketOpener,
    TextSink, TlsContextHandler, TrailerHandler, WriteHandler,
};
use crate::mime::MimeSource;
use crate::mime::read::Escape;
use crate::time::TimeLimit;
use crate::url::SharedUrl;

pub use crate::auth::gate::ForOrigin;
pub use crate::proto::http1::request::{UserHeaders, Version as HttpVersion};

/// Every option of a transfer. The default sets nothing and allocates
/// nothing.
#[derive(Debug, Default)]
pub struct Options {
    url: Option<Vec<u8>>,
    shared_url: Option<SharedUrl>,
    default_protocol: Option<Vec<u8>>,
    /// How the URL is read.
    pub url_rules: UrlRules,
    /// What the request asks for.
    pub method: Method,
    /// Where in the resource the transfer starts.
    pub resume: Option<Resume>,
    /// The part of the resource a download asks for, as given
    /// (`CURLOPT_RANGE`): `X-Y`, `X-` or `-Y`, or for HTTP several of
    /// them. A resume point is asked for in its place.
    pub range: Option<Vec<u8>>,
    /// What a file an upload creates may be opened for.
    pub new_file_mode: FileMode,
    /// The remote file's time is read, where the protocol has to ask for
    /// it (`CURLOPT_FILETIME`): HTTP's `Last-Modified`.
    pub filetime: bool,
    /// `curl_easy_perform`'s multi leaves its resolver's threads running
    /// as it goes, rather than waiting for them (`CURLOPT_QUICK_EXIT`).
    pub quick_exit: bool,
    /// What a transfer does once connected (`CURLOPT_CONNECT_ONLY`).
    pub connect_only: ConnectOnly,
    /// How a WebSocket's frames are handled (`CURLOPT_WS_OPTIONS`).
    pub ws: WsOptions,
    /// The remote file is transferred only if its time meets this.
    pub time_condition: Option<TimeCondition>,
    pub limits: Limits,
    /// The limits on how much a transfer delivers and how fast it goes,
    /// which few transfers set.
    pub flow: Cold<Flow>,
    /// Which of a name's addresses a connection may use
    /// (`CURLOPT_IPRESOLVE`).
    pub ip_version: IpVersion,
    /// The addresses a name is found to have, or is given, are put in a
    /// random order before they are kept (`CURLOPT_DNS_SHUFFLE_ADDRESSES`).
    pub dns_shuffle: bool,
    /// The IPv6 scope connections are made in, in place of the URL's
    /// zone (`CURLOPT_ADDRESS_SCOPE`).
    pub address_scope: Option<NonZeroU32>,
    /// What each TCP socket is set to before it connects, and what opens,
    /// sets and closes a transfer's sockets in place of the system; few
    /// transfers change any of it.
    pub sockets: Cold<Sockets>,
    /// The port the first URL is reached on, whatever it says, and any a
    /// relative redirect leads to (`CURLOPT_PORT`).
    pub port: Option<NonZeroU16>,
    /// Addresses given for names ahead of resolving them
    /// (`CURLOPT_RESOLVE`).
    pub resolve: ResolveList,
    /// Peers to connect to in place of the URL's
    /// (`CURLOPT_CONNECT_TO`): `HOST:PORT:CONNECT-TO-HOST:CONNECT-TO-PORT`,
    /// the first that matches the URL's host and port taken, an empty
    /// field matching any and keeping the URL's.
    pub connect_to: Lines,
    pub output: Output,
    pub callbacks: Callbacks,
    pub progress: Progress,
    /// What a transfer sends, if its request has a body.
    pub upload: UploadSource,
    /// Each LF of what it sends not after a CR is sent as CRLF
    /// (`CURLOPT_CRLF`).
    pub crlf: bool,
    /// How a multipart body is made.
    pub mime: Cold<MimeOptions>,
    /// Who the transfer authenticates as.
    pub login: Cold<Login>,
    pub netrc: Cold<Netrc>,
    /// What the line protocols (FTP, IMAP, POP3, SMTP) are told, which
    /// few transfers set.
    pub line: Cold<Line>,
    pub proxy: Cold<Proxy>,
    pub schemes: Cold<Schemes>,
    /// What SCP and SFTP are told.
    pub ssh: Cold<Ssh>,
    /// What TELNET and TFTP are told.
    pub small: Cold<Small>,
    /// Names resolved over DNS over HTTPS.
    pub doh: Cold<Doh>,
    pub dns: Cold<DnsOptions>,
    pub http: Http,
    pub tls: Tls,
    /// What the test protocol `script:` plays.
    #[cfg(any(test, feature = "test-util"))]
    pub script: Option<script::Script>,
    /// The failures a `file:` transfer meets, for the tests of what it
    /// does then.
    #[cfg(test)]
    pub(crate) file_faults: crate::proto::file::Faults,
    /// A layer each connection the transfer makes puts on its stream once
    /// up, for the tests of what the layers are asked.
    #[cfg(test)]
    pub(crate) layer: Option<fn() -> Box<dyn crate::conn::layer::Layer>>,
}

/// The user, password and token the application gives
/// (`CURLOPT_USERNAME`, `CURLOPT_PASSWORD`, `CURLOPT_USERPWD`,
/// `CURLOPT_XOAUTH2_BEARER`), each as given; none is not the same as
/// empty. They go only to the origin the transfer starts at,
/// unless `Http::unrestricted_auth` says otherwise.
#[derive(Debug)]
pub struct Login {
    pub user: Option<ForOrigin<Vec<u8>>>,
    pub password: Option<ForOrigin<Vec<u8>>>,
    /// An OAuth 2.0 token, for Bearer (`CURLOPT_XOAUTH2_BEARER`).
    pub bearer: Option<ForOrigin<Vec<u8>>>,
    /// The service the origin is authenticated as, in place of the
    /// protocol's (`CURLOPT_SERVICE_NAME`): Negotiate's `HTTP` in
    /// `HTTP@host`.
    pub service: Option<ForOrigin<Vec<u8>>>,
    /// Whether a GSS-API context hands the user's credentials on to the
    /// peer (`CURLOPT_GSSAPI_DELEGATION`).
    pub delegation: Delegation,
    /// The identity a SASL login acts for, in place of the user's own
    /// (`CURLOPT_SASL_AUTHZID`).
    pub authzid: Option<ForOrigin<Vec<u8>>>,
}

/// What the line protocols are told (C's `use_ssl`, `STRING_OPTIONS`,
/// `sasl_ir`, `list_only`, `server_response_timeout`, `upload_flags`
/// and SMTP's mail options).
#[derive(Debug)]
pub struct Line {
    /// The mail's sender, given in `MAIL FROM` (`CURLOPT_MAIL_FROM`).
    pub mail_from: Option<Vec<u8>>,
    /// The mail's recipients, each given in a `RCPT TO`, or the
    /// mailboxes a command asks about (`CURLOPT_MAIL_RCPT`).
    pub mail_rcpt: Lines,
    /// A mail goes to the recipients the server takes, if it takes any,
    /// though it refuses others (`CURLOPT_MAIL_RCPT_ALLOWFAILS`).
    pub mail_rcpt_allowfails: bool,
    /// Who the mail is submitted for, given in `MAIL FROM`'s `AUTH=`
    /// once logged in (`CURLOPT_MAIL_AUTH`).
    pub mail_auth: Option<Vec<u8>>,
    /// Whether, and how insistently, a connection that starts in the
    /// clear is upgraded to TLS (`CURLOPT_USE_SSL`).
    pub use_ssl: UseSsl,
    /// The login options, `AUTH=` and the like, in place of the URL's
    /// (`CURLOPT_LOGIN_OPTIONS`).
    pub login_options: Option<Vec<u8>>,
    /// A SASL login sends its first response with its command
    /// (`CURLOPT_SASL_IR`).
    pub sasl_ir: bool,
    /// A listing is asked for by names alone, or a message's by its
    /// number (`CURLOPT_DIRLISTONLY`).
    pub list_only: bool,
    /// How long a server has to answer a command, in place of 60 seconds
    /// (`CURLOPT_SERVER_RESPONSE_TIMEOUT`).
    pub server_response: Option<TimeLimit>,
    /// The flags a message an IMAP upload appends is given
    /// (`CURLOPT_UPLOAD_FLAGS`).
    pub upload_flags: UploadFlags,
    /// The commands sent before the request's own, those sent just before
    /// a transfer's data command, and those sent after it
    /// (`CURLOPT_QUOTE`, `CURLOPT_PREQUOTE`, `CURLOPT_POSTQUOTE`): one
    /// starting with `*` may fail.
    pub quote: Lines,
    pub prequote: Lines,
    pub postquote: Lines,
    /// What FTP alone is told.
    pub ftp: Ftp,
}

/// What FTP is told (C's `ftp_*` settings).
#[derive(Debug)]
pub struct Ftp {
    /// How a path's directories are reached (`CURLOPT_FTP_FILEMETHOD`).
    pub method: FtpMethod,
    /// A passive data connection is asked for with `EPSV` first
    /// (`CURLOPT_FTP_USE_EPSV`, on by default).
    pub use_epsv: bool,
    /// An active one is offered with `EPRT` first (`CURLOPT_FTP_USE_EPRT`,
    /// on by default).
    pub use_eprt: bool,
    /// `PRET` is sent before `PASV` and `EPSV` (`CURLOPT_FTP_USE_PRET`).
    pub use_pret: bool,
    /// The address a `PASV` answer gives is not used: the control
    /// connection's is (`CURLOPT_FTP_SKIP_PASV_IP`, on by default).
    pub skip_pasv_ip: bool,
    /// Where an active data connection is offered, as given
    /// (`CURLOPT_FTPPORT`): none for a passive one.
    pub port: Option<Vec<u8>>,
    /// Directories missing on the server are made (`CURLOPT_FTP_CREATE_MISSING_DIRS`).
    pub create_dirs: CreateDirs,
    /// The account given when the server asks for one (`ACCT`,
    /// `CURLOPT_FTP_ACCOUNT`).
    pub account: Option<ForOrigin<Vec<u8>>>,
    /// The command sent in place of `USER` once that is refused
    /// (`CURLOPT_FTP_ALTERNATIVE_TO_USER`).
    pub alternative_to_user: Option<ForOrigin<Vec<u8>>>,
    /// The command channel goes back to the clear once logged in
    /// (`CCC`, `CURLOPT_FTP_SSL_CCC`).
    pub ssl_ccc: Ccc,
    /// Which `AUTH` is asked first (`CURLOPT_FTPSSLAUTH`).
    pub ssl_auth: SslAuth,
    /// How long the server has to connect back to an active data
    /// connection (`CURLOPT_ACCEPTTIMEOUT_MS`), 60 seconds unless set.
    pub accept_timeout: Option<TimeLimit>,
    /// An upload is appended to the file (`APPE`, `CURLOPT_APPEND`).
    pub append: bool,
    /// The transfer is in ASCII (`TYPE A`, `CURLOPT_TRANSFERTEXT`).
    pub ascii: bool,
    /// The URL's file name is a pattern its matches are transferred for
    /// (`CURLOPT_WILDCARDMATCH`).
    pub wildcard: bool,
    /// Told of each file a wildcard download is about to get
    /// (`CURLOPT_CHUNK_BGN_FUNCTION`).
    pub chunk_begin: Option<Handler<dyn crate::handler::ChunkBeginHandler>>,
    /// Told it is done with each (`CURLOPT_CHUNK_END_FUNCTION`).
    pub chunk_end: Option<Handler<dyn crate::handler::ChunkEndHandler>>,
    /// Matches the names in place of the system's `fnmatch(3)`
    /// (`CURLOPT_FNMATCH_FUNCTION`).
    pub fnmatch: Option<Handler<dyn crate::handler::FnMatchHandler>>,
}

/// How an FTP path's directories are reached (`CURLFTPMETHOD_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FtpMethod {
    /// A `CWD` for each (`CURLFTPMETHOD_MULTICWD`, the default).
    #[default]
    MultiCwd,
    /// None: the commands name the whole path (`CURLFTPMETHOD_NOCWD`).
    NoCwd,
    /// One `CWD` to the whole directory (`CURLFTPMETHOD_SINGLECWD`).
    SingleCwd,
}

/// Whether directories missing on the server are made
/// (`CURLFTP_CREATE_DIR_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CreateDirs {
    #[default]
    No,
    /// With `MKD` as a `CWD` fails (`CURLFTP_CREATE_DIR`).
    Create,
    /// The same, and a `CWD` tried again when `MKD` fails
    /// (`CURLFTP_CREATE_DIR_RETRY`).
    Retry,
}

/// Whether the command channel goes back to the clear (`CURLFTPSSL_CCC_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ccc {
    #[default]
    None,
    /// `CCC`, the server's close of TLS awaited (`CURLFTPSSL_CCC_PASSIVE`).
    Passive,
    /// `CCC`, and the close sent first (`CURLFTPSSL_CCC_ACTIVE`).
    Active,
}

/// Which `AUTH` FTP asks for first (`CURLFTPAUTH_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SslAuth {
    /// `AUTH SSL`, then `AUTH TLS` (`CURLFTPAUTH_DEFAULT`).
    #[default]
    Default,
    /// The same (`CURLFTPAUTH_SSL`).
    Ssl,
    /// `AUTH TLS`, then `AUTH SSL` (`CURLFTPAUTH_TLS`).
    Tls,
}

impl SslAuth {
    /// Whether `AUTH TLS` is asked for first, else `AUTH SSL`: the order
    /// a login sends them in, which `Default` and `Ssl` share.
    pub(crate) fn tls_first(self) -> bool {
        match self {
            SslAuth::Default | SslAuth::Ssl => false,
            SslAuth::Tls => true,
        }
    }
}

impl Ftp {
    const NONE: Ftp = Ftp {
        method: FtpMethod::MultiCwd,
        use_epsv: true,
        use_eprt: true,
        use_pret: false,
        skip_pasv_ip: true,
        port: None,
        create_dirs: CreateDirs::No,
        account: None,
        alternative_to_user: None,
        ssl_ccc: Ccc::None,
        ssl_auth: SslAuth::Default,
        accept_timeout: None,
        append: false,
        ascii: false,
        wildcard: false,
        chunk_begin: None,
        chunk_end: None,
        fnmatch: None,
    };

    fn try_clone(&self) -> Result<Ftp, OutOfMemory> {
        Ok(Ftp {
            method: self.method,
            use_epsv: self.use_epsv,
            use_eprt: self.use_eprt,
            use_pret: self.use_pret,
            skip_pasv_ip: self.skip_pasv_ip,
            port: self.port.as_deref().map(copy).transpose()?,
            create_dirs: self.create_dirs,
            account: self
                .account
                .as_ref()
                .map(ForOrigin::try_clone)
                .transpose()?,
            alternative_to_user: self
                .alternative_to_user
                .as_ref()
                .map(ForOrigin::try_clone)
                .transpose()?,
            ssl_ccc: self.ssl_ccc,
            ssl_auth: self.ssl_auth,
            accept_timeout: self.accept_timeout,
            append: self.append,
            ascii: self.ascii,
            wildcard: self.wildcard,
            chunk_begin: self.chunk_begin.clone(),
            chunk_end: self.chunk_end.clone(),
            fnmatch: self.fnmatch.clone(),
        })
    }
}

/// The flags an uploaded message is stored with, IMAP's `\Seen` and the
/// like (`CURLULFLAG_*`): seen only, unless set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadFlags(u8);

impl UploadFlags {
    pub const NONE: UploadFlags = UploadFlags(0);
    pub const ANSWERED: UploadFlags = UploadFlags(1 << 0);
    pub const DELETED: UploadFlags = UploadFlags(1 << 1);
    pub const DRAFT: UploadFlags = UploadFlags(1 << 2);
    pub const FLAGGED: UploadFlags = UploadFlags(1 << 3);
    pub const SEEN: UploadFlags = UploadFlags(1 << 4);

    /// The flags of `bits`, any others among them kept and never read,
    /// as C keeps them.
    pub const fn from_bits(bits: u8) -> UploadFlags {
        UploadFlags(bits)
    }

    /// Its bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// These and `other`.
    #[must_use]
    pub const fn or(self, other: UploadFlags) -> UploadFlags {
        UploadFlags(self.0 | other.0)
    }

    /// These without `other`.
    #[must_use]
    pub const fn without(self, other: UploadFlags) -> UploadFlags {
        UploadFlags(self.0 & !other.0)
    }

    /// Whether all of `other` is among these.
    pub const fn contains(self, other: UploadFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl Default for UploadFlags {
    fn default() -> UploadFlags {
        UploadFlags::SEEN
    }
}

/// Whether a connection that starts in the clear is upgraded to TLS
/// (`CURLOPT_USE_SSL`), each level asking more than the one before.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum UseSsl {
    /// Never (`CURLUSESSL_NONE`).
    #[default]
    None,
    /// If the server offers it, going on in the clear if not
    /// (`CURLUSESSL_TRY`).
    Try,
    /// Required for the commands, FTP's data aside
    /// (`CURLUSESSL_CONTROL`).
    Control,
    /// Required for everything (`CURLUSESSL_ALL`).
    All,
}

impl UseSsl {
    /// The connection may be upgraded: it is reused only made with the
    /// same TLS settings (`url_match_conn`'s `may_tls`).
    pub(crate) fn may(self) -> bool {
        self > UseSsl::None
    }

    /// The connection must be over TLS: one in the clear is never reused
    /// (`require_tls`).
    pub(crate) fn requires(self) -> bool {
        self >= UseSsl::Control
    }
}

impl ColdGroup for Line {
    const UNSET: &'static Line = &Line::NONE;
    const NONE: Line = Line {
        mail_from: None,
        mail_rcpt: Lines::NONE,
        mail_rcpt_allowfails: false,
        mail_auth: None,
        use_ssl: UseSsl::None,
        login_options: None,
        sasl_ir: false,
        list_only: false,
        server_response: None,
        upload_flags: UploadFlags::SEEN,
        quote: Lines::NONE,
        prequote: Lines::NONE,
        postquote: Lines::NONE,
        ftp: Ftp::NONE,
    };
}

impl Line {
    fn try_clone(&self) -> Result<Line, OutOfMemory> {
        Ok(Line {
            mail_from: self.mail_from.as_deref().map(copy).transpose()?,
            mail_rcpt: self.mail_rcpt.shared(),
            mail_rcpt_allowfails: self.mail_rcpt_allowfails,
            mail_auth: self.mail_auth.as_deref().map(copy).transpose()?,
            use_ssl: self.use_ssl,
            login_options: self.login_options.as_deref().map(copy).transpose()?,
            sasl_ir: self.sasl_ir,
            list_only: self.list_only,
            server_response: self.server_response,
            upload_flags: self.upload_flags,
            quote: self.quote.shared(),
            prequote: self.prequote.shared(),
            postquote: self.postquote.shared(),
            ftp: self.ftp.try_clone()?,
        })
    }
}

/// Whether a GSS-API context delegates the user's credentials to the
/// peer: neither unless set, and both may be asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delegation {
    /// Where the Kerberos policy allows it
    /// (`CURLGSSAPI_DELEGATION_POLICY_FLAG`).
    pub by_policy: bool,
    /// Always (`CURLGSSAPI_DELEGATION_FLAG`).
    pub always: bool,
}

/// Which proxy setting of a handle's is in force, a new one each time the
/// proxy or its port is set to another, so a value kept from one setting
/// matches no later one: only 2^32 changes between two transfers could
/// come round to it, and 32 bits fit where the handle's authentication
/// state had room to spare. A reset starts the options over, and that
/// state with them (`Easy::reset`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProxyGeneration(u32);

impl ProxyGeneration {
    fn next(self) -> ProxyGeneration {
        ProxyGeneration(self.0.wrapping_add(1))
    }
}

/// The proxy transfers go through, and which go direct.
#[derive(Debug)]
pub struct Proxy {
    /// The proxy, as a URL whose scheme may name its type
    /// (`CURLOPT_PROXY`): none to look for one in the environment, an
    /// empty one for none at all. Set through `Options::set_proxy_url`.
    url: Option<Vec<u8>>,
    /// Which setting of the URL and port is in force, moved on by their
    /// setters.
    generation: ProxyGeneration,
    /// Its type where the URL names none (`CURLOPT_PROXYTYPE`).
    pub kind: ProxyType,
    /// The SOCKS proxy it is reached through, as a URL whose scheme may
    /// name its type, SOCKS4 if none (`CURLOPT_PRE_PROXY`): alone, the
    /// proxy; an empty one for none, which also leaves the environment
    /// unread.
    pub pre_proxy: Option<Vec<u8>>,
    /// Its port where the URL names none (`CURLOPT_PROXYPORT`); none for
    /// its scheme's. Set through `Options::set_proxy_port`.
    port: Option<NonZeroU16>,
    /// The hosts reached without it, a comma-separated list
    /// (`CURLOPT_NOPROXY`): none to look in the environment.
    pub no_proxy: Option<Vec<u8>>,
    /// Every transfer tunnels through an HTTP proxy, with `CONNECT`
    /// (`CURLOPT_HTTPPROXYTUNNEL`).
    pub tunnel: bool,
    /// The user an HTTP proxy is given where its URL names none
    /// (`CURLOPT_PROXYUSERNAME`).
    pub user: Option<Vec<u8>>,
    /// Its password, likewise (`CURLOPT_PROXYPASSWORD`).
    pub password: Option<Vec<u8>>,
    /// The methods it may be authenticated with (`CURLOPT_PROXYAUTH`).
    pub auth: HttpAuth,
    /// The answer to `CONNECT` is not delivered, though its headers are
    /// kept (`CURLOPT_SUPPRESS_CONNECT_HEADERS`).
    pub suppress_connect_headers: bool,
    /// An FTP URL a proxy is asked for in HTTP says the transfer's type,
    /// `;type=a` or `;type=i`, unless it says one already
    /// (`CURLOPT_PROXY_TRANSFER_MODE`).
    pub transfer_mode: bool,
    /// How a SOCKS5 proxy may authenticate the user
    /// (`CURLOPT_SOCKS5_AUTH`).
    pub socks5_auth: Socks5Auth,
    /// The service the proxy is authenticated as, in place of the
    /// protocol's (`CURLOPT_PROXY_SERVICE_NAME`,
    /// `CURLOPT_SOCKS5_GSSAPI_SERVICE`): Negotiate's `HTTP`, SOCKS5
    /// GSS-API's `rcmd`.
    pub service: Option<Vec<u8>>,
    /// SOCKS5 GSS-API's protection level is sent unwrapped, as NEC's
    /// reference implementation has it (`CURLOPT_SOCKS5_GSSAPI_NEC`).
    pub socks5_gssapi_nec: bool,
    /// Whether a GSS-API context with the proxy, Negotiate's or SOCKS5's,
    /// hands the user's credentials on to it: none unless set here, as
    /// the origin's (`Login::delegation`) is the origin's alone. The C
    /// ABI has no option for it.
    pub delegation: Delegation,
    /// The header lines an HTTP proxy is sent of its own
    /// (`CURLOPT_PROXYHEADER`).
    pub headers: UserHeaders,
    /// The proxy is sent the application's headers for the origin in
    /// their place (`CURLHEADER_UNIFIED` in `CURLOPT_HEADEROPT`).
    pub unified_headers: bool,
    /// A new connection says first where it comes from, in the PROXY
    /// protocol's line (`CURLOPT_HAPROXYPROTOCOL`).
    pub haproxy: bool,
    /// The address it says, as source and destination both, in place of
    /// the connection's (`CURLOPT_HAPROXY_CLIENT_IP`).
    pub haproxy_client_ip: Option<Vec<u8>>,
    /// How an HTTPS proxy's TLS is set up and the proxy checked
    /// (`CURLOPT_PROXY_SSL_VERIFYPEER`, `CURLOPT_PROXY_CAINFO` and the
    /// rest, C's `set.proxy_ssl`). Of its options, the ones C keeps on the
    /// handle (ALPN, the CA store's cache, the engine, the session cache,
    /// the context handler) are the origin's, which a proxy's identity
    /// takes (`TlsIdentity::of_proxy`).
    pub tls: Tls,
}

/// The methods a SOCKS5 proxy may authenticate with
/// (`CURLOPT_SOCKS5_AUTH`): a user and password, GSS-API, and whether
/// one of them must be, never none. Both, and none allowed, unless set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Socks5Auth {
    pub basic: bool,
    pub gssapi: bool,
    /// The proxy must authenticate the user (`CURLAUTH_ONLY`).
    pub only: bool,
}

impl Socks5Auth {
    pub const DEFAULT: Socks5Auth = Socks5Auth {
        basic: true,
        gssapi: true,
        only: false,
    };
}

impl Default for Socks5Auth {
    fn default() -> Self {
        Socks5Auth::DEFAULT
    }
}

/// Why `user:password` for a proxy is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyUserError {
    OutOfMemory,
    /// A part decodes to a zero byte.
    Malformed,
}

/// The header lines a proxy is sent, as `Proxy::own_headers` chose them:
/// made nowhere else, so that what takes them is given only the proxy's.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxyHeaders<'a>(&'a UserHeaders);

impl<'a> ProxyHeaders<'a> {
    /// The lines.
    pub(crate) fn lines(self) -> &'a UserHeaders {
        self.0
    }

    /// `lines` as a test's proxy's.
    #[cfg(test)]
    pub(crate) fn testing(lines: &'a UserHeaders) -> ProxyHeaders<'a> {
        ProxyHeaders(lines)
    }
}

impl Proxy {
    /// The proxy as a URL (`CURLOPT_PROXY`).
    pub fn url(&self) -> Option<&[u8]> {
        self.url.as_deref()
    }

    /// Its port where the URL names none (`CURLOPT_PROXYPORT`).
    pub fn port(&self) -> Option<NonZeroU16> {
        self.port
    }

    /// Which setting of the URL and port is in force: what a transfer
    /// picked to authenticate with the proxy holds only for the
    /// generation it was picked in.
    pub(crate) fn generation(&self) -> ProxyGeneration {
        self.generation
    }

    fn try_clone(&self) -> Result<Proxy, OutOfMemory> {
        Ok(Proxy {
            url: self.url.as_deref().map(copy).transpose()?,
            generation: self.generation,
            kind: self.kind,
            pre_proxy: self.pre_proxy.as_deref().map(copy).transpose()?,
            port: self.port,
            no_proxy: self.no_proxy.as_deref().map(copy).transpose()?,
            tunnel: self.tunnel,
            user: self.user.as_deref().map(copy).transpose()?,
            password: self.password.as_deref().map(copy).transpose()?,
            auth: self.auth,
            suppress_connect_headers: self.suppress_connect_headers,
            transfer_mode: self.transfer_mode,
            socks5_auth: self.socks5_auth,
            service: self.service.as_deref().map(copy).transpose()?,
            socks5_gssapi_nec: self.socks5_gssapi_nec,
            delegation: self.delegation,
            headers: self.headers.shared(),
            unified_headers: self.unified_headers,
            haproxy: self.haproxy,
            haproxy_client_ip: self.haproxy_client_ip.as_deref().map(copy).transpose()?,
            tls: self.tls.try_clone()?,
        })
    }

    /// The header lines an HTTP proxy is sent of its own, which replace
    /// the library's to it (`Curl_checkProxyheaders`): the origin's where
    /// the two are unified.
    pub(crate) fn own_headers<'a>(&'a self, http: &'a Http) -> ProxyHeaders<'a> {
        if self.unified_headers {
            ProxyHeaders(&http.headers)
        } else {
            ProxyHeaders(&self.headers)
        }
    }

    /// The proxy's own lines where they are kept apart from the origin's,
    /// sent after them in a request the proxy sends on; none where the
    /// two are unified.
    pub(crate) fn apart_headers(&self) -> Option<ProxyHeaders<'_>> {
        (!self.unified_headers).then_some(ProxyHeaders(&self.headers))
    }

    /// The user and password from `user:password`, split at the first
    /// colon and each URL-decoded (`CURLOPT_PROXYUSERPWD`); none clears
    /// both.
    pub fn set_user_password(&mut self, pair: Option<&[u8]>) -> Result<(), ProxyUserError> {
        let decoded = |part: &[u8]| match crate::url::decode_but_zero(part) {
            Ok(Some(decoded)) => Ok(decoded),
            Ok(None) => Err(ProxyUserError::Malformed),
            Err(_) => Err(ProxyUserError::OutOfMemory),
        };
        let (user, password) = match pair {
            None => (None, None),
            Some(pair) => {
                let (user, password) = split_pair(pair);
                (Some(decoded(user)?), password.map(decoded).transpose()?)
            }
        };
        self.user = user;
        self.password = password;
        Ok(())
    }
}

/// What a proxy speaks (`curl_proxytype`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyType {
    #[default]
    Http,
    /// HTTP/1.0 for `CONNECT`.
    Http10,
    /// HTTP over TLS.
    Https,
    /// HTTP/2 over TLS.
    Https2,
    /// HTTP/3.
    Https3,
    Socks4,
    /// SOCKS4 with the name resolved by the proxy.
    Socks4a,
    Socks5,
    /// SOCKS5 with the name resolved by the proxy.
    Socks5Hostname,
}

/// Whether a `.netrc` file gives credentials, and which
/// (`CURLOPT_NETRC`, `CURLOPT_NETRC_FILE`).
#[derive(Debug)]
pub struct Netrc {
    pub mode: NetrcMode,
    /// The file; none for `$NETRC`, or `.netrc` in the home directory.
    pub file: Option<Vec<u8>>,
}

/// How a `.netrc` file is used (`CURL_NETRC_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetrcMode {
    /// Not read.
    #[default]
    Ignored,
    /// Read where the options and the URL leave a user or password out;
    /// a file missing or malformed is passed over.
    Optional,
    /// Read even where the URL has both, its user kept; a file missing
    /// or malformed fails the transfer.
    Required,
}

/// `user:password` split at the first colon; with none, a user alone
/// (`Curl_parse_login_details`).
fn split_pair(pair: &[u8]) -> (&[u8], Option<&[u8]>) {
    match pair.iter().position(|&b| b == b':') {
        Some(at) => (&pair[..at], Some(&pair[at + 1..])),
        None => (pair, None),
    }
}

impl Login {
    /// `user:password`, split at the first colon; with none, a user alone
    /// (`Curl_parse_login_details`).
    pub fn from_pair(pair: &[u8]) -> Result<Login, OutOfMemory> {
        let (user, password) = split_pair(pair);
        Ok(Login {
            user: Some(ForOrigin::new(copy(user)?)),
            password: password.map(copy).transpose()?.map(ForOrigin::new),
            ..Login::NONE
        })
    }

    /// Whether it gives no user, password, token, service or identity to
    /// act for, not even an empty one: nothing a request authenticates
    /// with (`url_set_data_creds`'s first test).
    pub(crate) fn gives_nothing(&self) -> bool {
        let Login {
            user,
            password,
            bearer,
            service,
            delegation: _,
            authzid,
        } = self;
        [user, password, bearer, service, authzid]
            .iter()
            .all(|given| given.is_none())
    }

    fn try_clone(&self) -> Result<Login, OutOfMemory> {
        let copied =
            |v: &Option<ForOrigin<Vec<u8>>>| v.as_ref().map(ForOrigin::try_clone).transpose();
        Ok(Login {
            user: copied(&self.user)?,
            password: copied(&self.password)?,
            bearer: copied(&self.bearer)?,
            service: copied(&self.service)?,
            delegation: self.delegation,
            authzid: copied(&self.authzid)?,
        })
    }
}

impl Options {
    /// The header lists a Rust application gives as sources read again,
    /// each time a request or a `CONNECT` is built, where C walks its
    /// copies; a list given as it is stays as it is.
    pub(crate) fn reread_headers(&mut self) -> Result<(), OutOfMemory> {
        self.http.headers.refill()?;
        if let Some(custom) = self.http.custom.made_mut() {
            custom.aliases_200.refill()?;
        }
        match self.proxy.made_mut() {
            Some(proxy) => proxy.headers.refill(),
            None => Ok(()),
        }
    }

    /// What an upload's line ends become: `CURLOPT_CRLF`, or a text
    /// transfer (`CURLOPT_TRANSFERTEXT`), as `LineEnds::of` says.
    pub(crate) fn line_ends(&self) -> crate::upload::chain::LineEnds {
        crate::upload::chain::LineEnds::of(self.crlf, self.line.ftp.ascii)
    }

    /// How a multipart body's names are quoted.
    pub(crate) fn mime_escape(&self) -> Escape {
        if self.mime.form_escape {
            Escape::Backslash
        } else {
            Escape::Form
        }
    }

    /// The URL to transfer (`CURLOPT_URL`), as given: it is parsed when
    /// the transfer starts.
    pub fn url(&self) -> Option<&[u8]> {
        self.url.as_deref()
    }

    pub fn set_url(&mut self, url: Option<&[u8]>) -> Result<(), OutOfMemory> {
        self.url = url.map(copy).transpose()?;
        Ok(())
    }

    /// Keep `text`, the shared URL's as a transfer started with it, as
    /// the text URL, as `Curl_pretransfer` copies `set.uh`'s into
    /// `STRING_SET_URL`: the shared URL still goes first.
    pub(crate) fn keep_url_text(&mut self, text: Vec<u8>) {
        self.url = Some(text);
    }

    /// The URL to transfer as the application keeps it, read as each
    /// transfer starts (`CURLOPT_CURLU`): it goes before `url`, which
    /// setting it, even to none, clears, and after the multi host's
    /// (`Host::start_url`).
    pub fn shared_url(&self) -> Option<&SharedUrl> {
        self.shared_url.as_ref()
    }

    pub fn set_shared_url(&mut self, url: Option<SharedUrl>) {
        self.url = None;
        self.shared_url = url;
    }

    /// The scheme a URL without one is given (`CURLOPT_DEFAULT_PROTOCOL`),
    /// as given: an unknown one fails the transfer when it starts.
    pub fn default_protocol(&self) -> Option<&[u8]> {
        self.default_protocol.as_deref()
    }

    pub fn set_default_protocol(&mut self, scheme: Option<&[u8]>) -> Result<(), OutOfMemory> {
        self.default_protocol = scheme.map(copy).transpose()?;
        Ok(())
    }

    /// Set the proxy (`CURLOPT_PROXY`). Another one, or none over none,
    /// starts a new proxy generation, as C's `setproxy` calls
    /// `changeproxy` unless the old and the new are the same string.
    /// None over a group never made makes nothing: with none of the
    /// proxy's options set, only Basic is wanted of a proxy, and nothing
    /// picked differs from it.
    pub fn set_proxy_url(&mut self, url: Option<Vec<u8>>) -> Result<(), OutOfMemory> {
        if url.is_none() && self.proxy.made_mut().is_none() {
            return Ok(());
        }
        let proxy = self.proxy.make_mut()?;
        let same = matches!((proxy.url(), url.as_deref()), (Some(old), Some(new)) if old == new);
        if !same {
            proxy.generation = proxy.generation.next();
        }
        proxy.url = url;
        Ok(())
    }

    /// Set the proxy's port where its URL names none
    /// (`CURLOPT_PROXYPORT`). Another one starts a new proxy generation,
    /// as C's `changeproxy` is called for it.
    pub fn set_proxy_port(&mut self, port: Option<NonZeroU16>) -> Result<(), OutOfMemory> {
        if port == self.proxy.port() {
            return Ok(());
        }
        let proxy = self.proxy.make_mut()?;
        proxy.generation = proxy.generation.next();
        proxy.port = port;
        Ok(())
    }

    /// The range the transfer asks for, if any (`setup_range`): the
    /// resume point's, else the application's.
    pub(crate) fn ranged(&self) -> Option<Ranged<'_>> {
        match (self.resume, &self.range) {
            (Some(resume), _) => Some(Ranged::Resume(resume)),
            (None, Some(given)) => Some(Ranged::Given(given)),
            (None, None) => None,
        }
    }

    /// A copy (`curl_easy_duphandle`).
    pub fn try_clone(&self) -> Result<Options, OutOfMemory> {
        Ok(Options {
            url: self.url.as_deref().map(copy).transpose()?,
            shared_url: self.shared_url.clone(),
            default_protocol: self.default_protocol.as_deref().map(copy).transpose()?,
            url_rules: self.url_rules,
            method: self.method,
            resume: self.resume,
            range: self.range.as_deref().map(copy).transpose()?,
            new_file_mode: self.new_file_mode,
            filetime: self.filetime,
            quick_exit: self.quick_exit,
            connect_only: self.connect_only,
            ws: self.ws,
            time_condition: self.time_condition,
            limits: self.limits,
            flow: self.flow.try_clone(|f| Ok(*f))?,
            ip_version: self.ip_version,
            dns_shuffle: self.dns_shuffle,
            address_scope: self.address_scope,
            port: self.port,
            resolve: self.resolve.shared(),
            connect_to: self.connect_to.shared(),
            output: self.output,
            callbacks: self.callbacks.try_clone()?,
            progress: self.progress.clone(),
            upload: self.upload.clone(),
            crlf: self.crlf,
            mime: self.mime.try_clone(|m| Ok(*m))?,
            login: self.login.try_clone(Login::try_clone)?,
            netrc: self.netrc.try_clone(|netrc| {
                Ok(Netrc {
                    mode: netrc.mode,
                    file: netrc.file.as_deref().map(copy).transpose()?,
                })
            })?,
            line: self.line.try_clone(Line::try_clone)?,
            proxy: self.proxy.try_clone(Proxy::try_clone)?,
            schemes: self.schemes.try_clone(|s| Ok(*s))?,
            ssh: self.ssh.try_clone(Ssh::try_clone)?,
            small: self.small.try_clone(Small::try_clone)?,
            doh: self.doh.try_clone(Doh::try_clone)?,
            dns: self.dns.try_clone(DnsOptions::try_clone)?,
            sockets: self.sockets.try_clone(Sockets::try_clone)?,
            http: self.http.try_clone()?,
            tls: self.tls.try_clone()?,
            #[cfg(any(test, feature = "test-util"))]
            script: self.script.clone(),
            #[cfg(test)]
            file_faults: self.file_faults,
            #[cfg(test)]
            layer: self.layer,
        })
    }
}

/// A group of options few transfers set, in memory of its own made the
/// first time one of them is set, as C allocates such options only when
/// they are set: a handle that sets none carries a pointer for the
/// group, not the group, and reads its defaults. A new option of such a
/// kind goes in its group, so the memory every handle pays does not grow
/// with it.
pub struct Cold<T: ColdGroup>(Option<Box<T>>);

/// A group `Cold` holds, with the defaults read while none is set.
pub trait ColdGroup: Sized + 'static {
    /// Nothing set, as the group starts out.
    const NONE: Self;
    /// The same, for reading where the group was never made.
    const UNSET: &'static Self;
}

impl<T: ColdGroup> Cold<T> {
    pub const fn new() -> Self {
        Cold(None)
    }

    /// The group, to change: made with nothing set the first time, which
    /// is what can run out of memory.
    pub fn make_mut(&mut self) -> Result<&mut T, OutOfMemory> {
        if self.0.is_none() {
            self.0 = Some(try_box(T::NONE)?);
        }
        Ok(self.0.as_deref_mut().expect("made above"))
    }

    /// The group, to change, if it was made: one never made holds only
    /// defaults, which need no change to clear.
    pub fn made_mut(&mut self) -> Option<&mut T> {
        self.0.as_deref_mut()
    }

    /// Set the option `field` names to `value`. Clearing one, to `None`,
    /// in a group never made changes nothing and makes nothing, as C
    /// allocates nothing to clear an option: the group's defaults hold
    /// none there already. Setting one makes the group.
    pub fn set<V>(
        &mut self,
        field: impl Fn(&mut T) -> &mut Option<V>,
        value: Option<V>,
    ) -> Result<(), OutOfMemory> {
        if value.is_none() && self.0.is_none() {
            let mut defaults = unset_copy::<T>();
            assert!(
                field(&mut defaults).is_none(),
                "a group's defaults clear it"
            );
            return Ok(());
        }
        *field(self.make_mut()?) = value;
        Ok(())
    }

    /// Set the option `field` names to `value`. Setting one to its
    /// default in a group never made changes nothing and makes nothing:
    /// the group's defaults hold it there already. The C tool sets
    /// several such options to their defaults on every handle
    /// (`CURLOPT_NETRC`, `CURLOPT_COOKIESESSION`, `CURLOPT_DIRLISTONLY`,
    /// `CURLOPT_HTTPPROXYTUNNEL`), which C keeps in its handle at no
    /// cost. Setting any other value makes the group.
    pub fn assign<V: PartialEq>(
        &mut self,
        field: impl Fn(&mut T) -> &mut V,
        value: V,
    ) -> Result<(), OutOfMemory> {
        if self.0.is_none() {
            let mut defaults = unset_copy::<T>();
            if *field(&mut defaults) == value {
                return Ok(());
            }
        }
        *field(self.make_mut()?) = value;
        Ok(())
    }

    /// A copy, made only if this one was, copied by `copy`.
    fn try_clone(
        &self,
        copy: impl FnOnce(&T) -> Result<T, OutOfMemory>,
    ) -> Result<Cold<T>, OutOfMemory> {
        Ok(Cold(match self.0.as_deref() {
            Some(group) => Some(try_box(copy(group)?)?),
            None => None,
        }))
    }
}

/// A group's defaults, to read a field of through the same accessor that
/// changes it, never dropped: a constant owns no memory, so its drop would
/// only walk every field to free nothing, which costs a setopt to a
/// default more than the rest of it.
fn unset_copy<T: ColdGroup>() -> core::mem::ManuallyDrop<T> {
    core::mem::ManuallyDrop::new(T::NONE)
}

impl<T: ColdGroup> Default for Cold<T> {
    fn default() -> Self {
        Cold::new()
    }
}

impl<T: ColdGroup> std::ops::Deref for Cold<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_deref().unwrap_or(T::UNSET)
    }
}

impl<T: ColdGroup + fmt::Debug> fmt::Debug for Cold<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl ColdGroup for Login {
    const UNSET: &'static Login = &Login::NONE;
    const NONE: Login = Login {
        user: None,
        password: None,
        bearer: None,
        service: None,
        delegation: Delegation {
            by_policy: false,
            always: false,
        },
        authzid: None,
    };
}

impl Default for Login {
    fn default() -> Self {
        Login::NONE
    }
}

impl ColdGroup for Proxy {
    const UNSET: &'static Proxy = &Proxy::NONE;
    const NONE: Proxy = Proxy {
        url: None,
        generation: ProxyGeneration(0),
        kind: ProxyType::Http,
        pre_proxy: None,
        port: None,
        no_proxy: None,
        tunnel: false,
        user: None,
        password: None,
        auth: HttpAuth::DEFAULT,
        suppress_connect_headers: false,
        transfer_mode: false,
        socks5_auth: Socks5Auth::DEFAULT,
        service: None,
        socks5_gssapi_nec: false,
        delegation: Delegation {
            by_policy: false,
            always: false,
        },
        headers: UserHeaders::NONE,
        unified_headers: false,
        haproxy: false,
        haproxy_client_ip: None,
        tls: Tls::NONE,
    };
}

impl Default for Proxy {
    fn default() -> Self {
        Proxy::NONE
    }
}

/// How a multipart body is made (`CURLOPT_MIME_OPTIONS`).
#[derive(Clone, Copy, Debug, Default)]
pub struct MimeOptions {
    /// Form field names and file names are quoted with backslashes, as
    /// curl before 7.81 did, not percent-encoded
    /// (`CURLMIMEOPT_FORMESCAPE`).
    pub form_escape: bool,
}

impl ColdGroup for MimeOptions {
    const UNSET: &'static MimeOptions = &MimeOptions::NONE;
    const NONE: MimeOptions = MimeOptions { form_escape: false };
}

/// What each TCP socket a transfer opens is set to before it connects
/// (`tcpnodelay`, `tcpkeepalive`, `do_connect`), and the application's
/// own handling of its sockets, each in place of the system's
/// (`CURLOPT_OPENSOCKETFUNCTION`, `CURLOPT_SOCKOPTFUNCTION`,
/// `CURLOPT_CLOSESOCKETFUNCTION`). The closer is kept by each connection
/// the transfer makes, and closes its sockets whoever closes them.
#[derive(Debug)]
pub struct Sockets {
    /// Small sends go out at once, Nagle's algorithm off
    /// (`CURLOPT_TCP_NODELAY`): on by default, as in C.
    pub nodelay: bool,
    pub keepalive: KeepAlive,
    /// The connect is made with TCP Fast Open (`CURLOPT_TCP_FASTOPEN`).
    pub fastopen: bool,
    /// What each socket's local end is bound to before it connects.
    pub local: LocalBind,
    /// The Unix socket every transfer over the network connects to in
    /// place of its host and any proxy (`CURLOPT_UNIX_SOCKET_PATH`,
    /// `CURLOPT_ABSTRACT_UNIX_SOCKET`).
    pub unix: Option<UnixSocket>,
    pub open: Option<Handler<dyn SocketOpener>>,
    pub configure: Option<Handler<dyn SocketConfigurer>>,
    pub close: Option<Handler<dyn SocketCloser>>,
    /// Told of each request's connection before the request is made;
    /// kept here with the socket hooks, as few transfers set it.
    pub prereq: Option<Handler<dyn PrereqHandler>>,
    /// Told as each resolve for a connection starts; as rare.
    pub resolve_start: Option<Handler<dyn ResolveStartHandler>>,
}

/// A Unix socket by its path, or by its name in the abstract namespace.
#[derive(Debug, PartialEq, Eq)]
pub struct UnixSocket {
    /// An empty one fails the transfer, as no socket has it.
    pub path: Vec<u8>,
    pub abstract_name: bool,
}

impl UnixSocket {
    fn try_clone(&self) -> Result<UnixSocket, OutOfMemory> {
        Ok(UnixSocket {
            path: copy(&self.path)?,
            abstract_name: self.abstract_name,
        })
    }
}

/// The kernel's probes of an idle connection (`CURLOPT_TCP_KEEPALIVE`,
/// `CURLOPT_TCP_KEEPIDLE`, `CURLOPT_TCP_KEEPINTVL`, `CURLOPT_TCP_KEEPCNT`):
/// the times and count are kept while it is off, for when it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAlive {
    pub on: bool,
    /// Idle before the first probe, in whole seconds.
    pub idle: Duration,
    /// Between probes, in whole seconds.
    pub interval: Duration,
    /// Probes unanswered before the connection is dropped.
    pub count: u32,
}

impl KeepAlive {
    /// C's: off, a minute idle and between probes, nine probes.
    pub const DEFAULT: KeepAlive = KeepAlive {
        on: false,
        idle: Duration::from_secs(60),
        interval: Duration::from_secs(60),
        count: 9,
    };
}

/// What a socket's local end is bound to before it connects: an
/// interface, an address or a name, a port, or nothing (`CURLOPT_INTERFACE`,
/// `CURLOPT_LOCALPORT`, `CURLOPT_LOCALPORTRANGE`, `bindlocal`).
#[derive(Debug, PartialEq, Eq)]
pub struct LocalBind {
    pub interface: Option<Interface>,
    /// The port, 0 for any.
    pub port: u16,
    /// How many ports from `port` up are tried, one after the other, as
    /// each bind fails; 0 or 1 tries `port` alone.
    pub port_range: u16,
}

impl LocalBind {
    pub const NONE: LocalBind = LocalBind {
        interface: None,
        port: 0,
        port_range: 0,
    };

    /// Whether anything is bound at all.
    pub(crate) fn binds(&self) -> bool {
        self.interface.is_some() || self.port != 0
    }

    pub(crate) fn try_clone(&self) -> Result<LocalBind, OutOfMemory> {
        Ok(LocalBind {
            interface: self
                .interface
                .as_ref()
                .map(Interface::try_clone)
                .transpose()?,
            port: self.port,
            port_range: self.port_range,
        })
    }
}

impl Sockets {
    fn try_clone(&self) -> Result<Sockets, OutOfMemory> {
        Ok(Sockets {
            nodelay: self.nodelay,
            keepalive: self.keepalive,
            fastopen: self.fastopen,
            local: self.local.try_clone()?,
            unix: self.unix.as_ref().map(UnixSocket::try_clone).transpose()?,
            open: self.open.clone(),
            configure: self.configure.clone(),
            prereq: self.prereq.clone(),
            resolve_start: self.resolve_start.clone(),
            close: self.close.clone(),
        })
    }
}

/// Where a socket is bound, as `CURLOPT_INTERFACE` names it
/// (`Curl_parse_interface`): each name not empty, but for the interface
/// of `ifhost!`, which C lets be.
#[derive(Debug, PartialEq, Eq)]
pub enum Interface {
    /// A plain name: an interface bound to by name, else whose address
    /// is bound to, else a host name or address.
    Device(Vec<u8>),
    /// `if!NAME`: an interface, nothing else.
    Interface(Vec<u8>),
    /// `host!NAME`: a host name or address.
    Host(Vec<u8>),
    /// `ifhost!IFACE!HOST`: bound to the interface, and to the host's
    /// address.
    InterfaceHost { interface: Vec<u8>, host: Vec<u8> },
}

/// What an `Interface` names, as `bindlocal` uses it.
pub(crate) struct InterfaceParts<'a> {
    pub(crate) interface: Option<&'a [u8]>,
    pub(crate) host: Option<&'a [u8]>,
    /// Named with `if!` or `ifhost!`.
    pub(crate) interface_named: bool,
    /// Named with `host!` or `ifhost!`.
    pub(crate) host_named: bool,
}

/// Why a `CURLOPT_INTERFACE` is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceError {
    /// Longer than 512 bytes, or a form whose name is empty.
    Malformed,
    OutOfMemory,
}

impl Interface {
    fn try_clone(&self) -> Result<Interface, OutOfMemory> {
        Ok(match self {
            Interface::Device(name) => Interface::Device(copy(name)?),
            Interface::Interface(name) => Interface::Interface(copy(name)?),
            Interface::Host(name) => Interface::Host(copy(name)?),
            Interface::InterfaceHost { interface, host } => Interface::InterfaceHost {
                interface: copy(interface)?,
                host: copy(host)?,
            },
        })
    }

    /// The interface and the host it names, and whether each was named
    /// as one (`bindlocal`'s `iface_in`, `host_in`): a plain name stands
    /// for both.
    pub(crate) fn parts(&self) -> InterfaceParts<'_> {
        match self {
            Interface::Device(name) => InterfaceParts {
                interface: Some(name),
                host: Some(name),
                interface_named: false,
                host_named: false,
            },
            Interface::Interface(name) => InterfaceParts {
                interface: Some(name),
                host: None,
                interface_named: true,
                host_named: false,
            },
            Interface::Host(name) => InterfaceParts {
                interface: None,
                host: Some(name),
                interface_named: false,
                host_named: true,
            },
            Interface::InterfaceHost { interface, host } => InterfaceParts {
                interface: Some(interface),
                host: Some(host),
                interface_named: true,
                host_named: true,
            },
        }
    }

    /// `input` read as C reads it (`Curl_parse_interface`); none for an
    /// empty one, which unsets it.
    pub fn parse(input: &[u8]) -> Result<Option<Interface>, InterfaceError> {
        if input.is_empty() {
            return Ok(None);
        }
        if input.len() > 512 {
            return Err(InterfaceError::Malformed);
        }
        let named = |name: &[u8]| {
            if name.is_empty() {
                return Err(InterfaceError::Malformed);
            }
            copy(name).map_err(|_| InterfaceError::OutOfMemory)
        };
        let parsed = if let Some(name) = input.strip_prefix(b"if!") {
            Interface::Interface(named(name)?)
        } else if let Some(name) = input.strip_prefix(b"host!") {
            Interface::Host(named(name)?)
        } else if let Some(rest) = input.strip_prefix(b"ifhost!") {
            let at = rest
                .iter()
                .position(|&b| b == b'!')
                .ok_or(InterfaceError::Malformed)?;
            let host = &rest[at + 1..];
            if host.is_empty() {
                return Err(InterfaceError::Malformed);
            }
            Interface::InterfaceHost {
                // An empty interface is C's too.
                interface: copy(&rest[..at]).map_err(|_| InterfaceError::OutOfMemory)?,
                host: named(host)?,
            }
        } else {
            Interface::Device(named(input)?)
        };
        Ok(Some(parsed))
    }
}

impl ColdGroup for Sockets {
    const UNSET: &'static Sockets = &Sockets::NONE;
    const NONE: Sockets = Sockets {
        nodelay: true,
        keepalive: KeepAlive::DEFAULT,
        fastopen: false,
        local: LocalBind::NONE,
        unix: None,
        open: None,
        configure: None,
        close: None,
        prereq: None,
        resolve_start: None,
    };
}

impl ColdGroup for Netrc {
    const UNSET: &'static Netrc = &Netrc::NONE;
    const NONE: Netrc = Netrc {
        mode: NetrcMode::Ignored,
        file: None,
    };
}

impl Default for Netrc {
    fn default() -> Self {
        Netrc::NONE
    }
}

impl ColdGroup for Cookies {
    const UNSET: &'static Cookies = &Cookies::NONE;
    const NONE: Cookies = Cookies {
        send: None,
        files: Lines::NONE,
        save_to: None,
        jar_asked: false,
        new_session: false,
    };
}

impl Default for Cookies {
    fn default() -> Self {
        Cookies::NONE
    }
}

pub(crate) fn copy(s: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut v = Vec::new();
    v.try_extend_from_slice(s)?;
    Ok(v)
}

/// What a URL may hold, beyond what parsing it always allows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UrlRules {
    /// A user name or password in it is an error
    /// (`CURLOPT_DISALLOW_USERNAME_IN_URL`).
    pub disallow_user: bool,
    /// `.` and `..` in its path are kept, not resolved
    /// (`CURLOPT_PATH_AS_IS`).
    pub path_as_is: bool,
}

/// What a request asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Method {
    /// The resource.
    #[default]
    Get,
    /// What is known of the resource, without its body
    /// (`CURLOPT_NOBODY`).
    Head,
    /// To store the body the transfer sends, from `Options::upload`
    /// (`CURLOPT_UPLOAD`).
    Upload,
    /// To send the body from `Options::upload` for the resource to take
    /// (`CURLOPT_POST`, `CURLOPT_POSTFIELDS`); `file:` reads the file.
    Post,
}

impl Method {
    /// The method as a request line names it.
    pub fn name(self) -> &'static [u8] {
        match self {
            Method::Get => b"GET",
            Method::Head => b"HEAD",
            Method::Post => b"POST",
            Method::Upload => b"PUT",
        }
    }
}

/// A condition on the remote file's time (`CURLOPT_TIMECONDITION`,
/// `CURLOPT_TIMEVALUE_LARGE`). A range asked for sets it aside, as does a
/// file whose time is not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeCondition {
    pub when: Condition,
    /// Seconds since 1970-01-01 00:00:00 UTC; at 0, any file meets it.
    pub time: i64,
}

/// What a time condition asks of the file, and the HTTP header it sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    /// Modified after the time (`If-Modified-Since`).
    ModifiedSince,
    /// Not modified after it (`If-Unmodified-Since`).
    UnmodifiedSince,
    /// Sent as `Last-Modified`; checked as `ModifiedSince`, as C does.
    LastModified,
}

impl Condition {
    /// The header a request sends it as.
    pub(crate) fn header(self) -> &'static [u8] {
        match self {
            Condition::ModifiedSince => b"If-Modified-Since",
            Condition::UnmodifiedSince => b"If-Unmodified-Since",
            Condition::LastModified => b"Last-Modified",
        }
    }
}

/// Why a file fails a time condition, as C says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unmet {
    NotNewEnough,
    NotOldEnough,
}

impl fmt::Display for Unmet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unmet::NotNewEnough => "The requested document is not new enough",
            Unmet::NotOldEnough => "The requested document is not old enough",
        })
    }
}

impl TimeCondition {
    /// Whether a file modified at `doc`, 0 for not known, meets it
    /// (`Curl_meets_timecondition`).
    pub(crate) fn met_by(self, doc: i64) -> Result<(), Unmet> {
        if doc == 0 || self.time == 0 {
            return Ok(());
        }
        match self.when {
            Condition::ModifiedSince | Condition::LastModified if doc <= self.time => {
                Err(Unmet::NotNewEnough)
            }
            // A document of the very time asked for is not newer.
            Condition::UnmodifiedSince if doc > self.time => Err(Unmet::NotOldEnough),
            _ => Ok(()),
        }
    }
}

/// Where in the resource a transfer starts (`CURLOPT_RESUME_FROM_LARGE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    /// This many bytes in: a download skips them; an upload skips them of
    /// its body and appends the rest to what is stored.
    At(ResumeOffset),
    /// At the end (C's -1): a download gets the last byte; an upload skips
    /// as much of its body as is stored already and appends the rest.
    AtEnd,
}

impl Resume {
    /// As C's `state.resume_from` holds it: -1 for the end.
    pub(crate) const fn signed(self) -> i64 {
        match self {
            Resume::At(n) => n.signed(),
            Resume::AtEnd => -1,
        }
    }
}

/// How far into a resource a transfer starts: more than nothing, and no
/// more than C's `curl_off_t` can say, which is past the end of any file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeOffset(NonZeroU64);

impl ResumeOffset {
    /// `n` bytes in; none if `n` is zero or past what a `curl_off_t` holds.
    pub const fn new(n: u64) -> Option<ResumeOffset> {
        if n > i64::MAX as u64 {
            return None;
        }
        match NonZeroU64::new(n) {
            Some(n) => Some(ResumeOffset(n)),
            None => None,
        }
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// As C's `state.resume_from` holds it.
    pub(crate) const fn signed(self) -> i64 {
        self.0.get() as i64
    }
}

/// The range a transfer asks for, as C's `state.range` holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ranged<'o> {
    /// From the resume point on: C's `N-`, and for its -1, `-1-`.
    Resume(Resume),
    /// The application's (`CURLOPT_RANGE`).
    Given(&'o [u8]),
}

/// The permission bits of a file a transfer creates, before the umask
/// (`CURLOPT_NEW_FILE_PERMS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileMode(u16);

impl FileMode {
    /// A directory's default: read, write and search for the owner, read
    /// and search for the rest.
    pub const DIRECTORY: FileMode = FileMode(0o755);

    /// `bits`, if they are permission bits alone.
    pub fn new(bits: u16) -> Option<FileMode> {
        (bits <= 0o777).then_some(FileMode(bits))
    }

    pub fn bits(self) -> u16 {
        self.0
    }
}

impl Default for FileMode {
    /// Read and write for the owner, read for the rest.
    fn default() -> FileMode {
        FileMode(0o644)
    }
}

/// Entries giving names their addresses (`CURLOPT_RESOLVE`), each as the
/// application gave it, read into the multi's cache when the next
/// transfer starts: `HOST:PORT:ADDRESS[,ADDRESS]...`, kept for good, or
/// for the cache's timeout with a `+` before; `-HOST:PORT` to forget.
///
/// The entries given are shared, never changed in place: a copy of the
/// list, and the one a transfer reads while its debug handler may set the
/// list again, cost no copy of them; they are the list's own from the
/// moment it is set, as C's frozen list is. It is not `Clone`: a list
/// given to a handle is set on it (`set_from`), a new setting it reads.
#[derive(Debug, Default)]
pub struct ResolveList {
    /// As given; none for an empty list.
    entries: Option<TryArc<Packed>>,
    /// Which setting of the list this is: a transfer reads each once.
    stamp: u64,
}

impl ResolveList {
    /// Give each entry, in order, to `entry`, stopping at its first error,
    /// which is returned.
    pub fn try_each<E>(&self, entry: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        self.entries
            .iter()
            .flat_map(|p| p.lines())
            .try_for_each(entry)
    }

    /// Whether there is a list to read at all, as C's `state.resolve` is
    /// set.
    pub(crate) fn is_set(&self) -> bool {
        self.entries.is_some()
    }

    /// The list as the application sets it again, replacing what it was:
    /// read again by the next transfer, even if it is the same.
    pub fn set<'a>(
        &mut self,
        entries: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), OutOfMemory> {
        let mut packed = Packed::default();
        for entry in entries {
            packed.push(entry)?;
        }
        self.entries = packed.shared()?;
        self.stamp += 1;
        Ok(())
    }

    /// The entries of `list`, shared, as `set` sets them: a list made once
    /// and given to many handles is not copied for each.
    pub fn set_from(&mut self, list: &ResolveList) {
        self.entries = list.entries.clone();
        self.stamp += 1;
    }

    pub(crate) fn stamp(&self) -> u64 {
        self.stamp
    }

    /// The entries as they would be read now.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> Vec<Vec<u8>> {
        let mut entries = Vec::new();
        let read = self.try_each(|e| {
            entries.push(e.to_vec());
            Ok::<(), ()>(())
        });
        assert_eq!(read, Ok(()));
        entries
    }

    /// The list as it is, the same setting: its entries shared, for a
    /// copy of the handle's options and for the transfer that reads them.
    pub(crate) fn shared(&self) -> ResolveList {
        ResolveList {
            entries: self.entries.clone(),
            stamp: self.stamp,
        }
    }
}

/// Lines in one buffer, each after its length.
#[derive(Debug, Default)]
struct Packed(Vec<u8>);

const PACKED_LENGTH: usize = std::mem::size_of::<usize>();

impl Packed {
    fn push(&mut self, line: &[u8]) -> Result<(), OutOfMemory> {
        self.0.try_reserve(PACKED_LENGTH + line.len())?;
        self.0.try_extend_from_slice(&line.len().to_ne_bytes())?;
        self.0.try_extend_from_slice(line)
    }

    /// The lines to share, none if there are none.
    fn shared(self) -> Result<Option<TryArc<Packed>>, OutOfMemory> {
        if self.0.is_empty() {
            return Ok(None);
        }
        TryArc::try_new(self).map(Some)
    }

    fn lines(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = &self.0[..];
        std::iter::from_fn(move || {
            let (length, after) = rest.split_first_chunk::<PACKED_LENGTH>()?;
            let (line, after) = after.split_at(usize::from_ne_bytes(*length));
            rest = after;
            Some(line)
        })
    }
}

/// What a list the application gives is a list of: each item made from
/// its line, and read back as it.
pub(crate) trait Item: Sized {
    fn make(line: &[u8]) -> Result<Self, OutOfMemory>;
    fn line(&self) -> &[u8];
}

impl Item for Vec<u8> {
    fn make(line: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
        copy(line)
    }

    fn line(&self) -> &[u8] {
        self
    }
}

/// The items of a list the application gives: kept as given, or as last
/// read from its source. Shared, never changed in place: a copy of the
/// list, and the list a transfer is given from one made once, cost no
/// copy of them. One pointer, so a handle pays for a source only when it
/// has one, and an empty list given costs nothing.
#[derive(Debug)]
pub(crate) struct Listed<T>(Option<TryArc<Items<T>>>);

#[derive(Debug)]
pub(crate) struct Items<T> {
    items: Vec<T>,
    /// Where they are read from again each time they are used, if they
    /// are not as given.
    source: Option<Handler<dyn LineSource>>,
}

impl<T> Default for Listed<T> {
    fn default() -> Self {
        Listed::NONE
    }
}

impl<T> Listed<T> {
    pub(crate) const NONE: Listed<T> = Listed(None);
}

impl<T: Item> Listed<T> {
    /// The items made from `lines`.
    pub(crate) fn given<'a>(
        lines: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Listed<T>, OutOfMemory> {
        let mut items = Vec::new();
        for line in lines {
            items.try_push(T::make(line)?)?;
        }
        Listed::of(items, None)
    }

    fn of(
        items: Vec<T>,
        source: Option<Handler<dyn LineSource>>,
    ) -> Result<Listed<T>, OutOfMemory> {
        if items.is_empty() && source.is_none() {
            return Ok(Listed::NONE);
        }
        Ok(Listed(Some(TryArc::try_new(Items { items, source })?)))
    }

    pub(crate) fn items(&self) -> &[T] {
        self.0.as_ref().map_or(&[], |i| &i.items)
    }

    pub(crate) fn source(&self) -> Option<&Handler<dyn LineSource>> {
        self.0.as_ref()?.source.as_ref()
    }

    /// What `source` gives, read now and again each time it is used.
    pub(crate) fn from_source(source: Handler<dyn LineSource>) -> Result<Listed<T>, OutOfMemory> {
        let mut items = Vec::new();
        source.try_lines(|line| items.try_push(T::make(line)?))?;
        Listed::of(items, Some(source))
    }

    /// The source's lines read again, in place of those read before; a
    /// list kept as given stays as it is, and so do the items when the
    /// source gives the same lines.
    pub(crate) fn refill(&mut self) -> Result<(), OutOfMemory> {
        let Some(Items {
            items: kept,
            source: Some(source),
        }) = self.0.as_deref()
        else {
            return Ok(());
        };
        // Read once, as C walks its list once: the lines are matched
        // against those kept until one differs, and from there made anew.
        let mut matched = 0;
        let mut read: Option<Vec<T>> = None;
        source.try_lines(|line| {
            if let Some(read) = &mut read {
                return read.try_push(T::make(line)?);
            }
            if kept.get(matched).is_some_and(|k| k.line() == line) {
                matched += 1;
                return Ok(());
            }
            let mut anew = remade(&kept[..matched])?;
            anew.try_push(T::make(line)?)?;
            read = Some(anew);
            Ok(())
        })?;
        let items = match read {
            Some(read) => read,
            // Fewer lines than before, the same as far as they go.
            None if matched < kept.len() => remade(&kept[..matched])?,
            None => return Ok(()),
        };
        *self = Listed::of(items, Some(source.clone()))?;
        Ok(())
    }

    /// `item` after those there, from the same source.
    pub(crate) fn push(&mut self, item: T) -> Result<(), OutOfMemory> {
        let mut items = remade(self.items())?;
        items.try_push(item)?;
        *self = Listed::of(items, self.source().cloned())?;
        Ok(())
    }

    /// The list as it is, its items shared, reading the same source.
    pub(crate) fn shared(&self) -> Listed<T> {
        Listed(self.0.clone())
    }
}

/// Items made again from those given, as they are not changed in place.
fn remade<T: Item>(items: &[T]) -> Result<Vec<T>, OutOfMemory> {
    let mut made = Vec::new();
    made.try_reserve_exact(items.len() + 1)?;
    for item in items {
        made.try_push(T::make(item.line())?)?;
    }
    Ok(made)
}

/// A list of lines, each as the application gave it: fixed, or read
/// from a source again each time it is used.
#[derive(Debug, Default)]
pub struct Lines(Listed<Vec<u8>>);

impl Lines {
    pub const NONE: Lines = Lines(Listed::NONE);

    /// The lines in order: for this module alone, so that a line is read
    /// by its place in a list only by a cursor ([`TakenCursor`],
    /// [`LiveCursor`]); everyone else reads the list whole, in one call.
    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.0.items().iter().map(|e| &e[..])
    }

    /// The lines, copied: for tests to compare, which may abort on a
    /// failed allocation.
    #[cfg(any(test, feature = "test-util"))]
    #[allow(clippy::disallowed_methods)]
    pub fn to_vecs(&self) -> Vec<Vec<u8>> {
        self.iter().map(<[u8]>::to_vec).collect()
    }

    /// Whether it has no line.
    pub fn is_empty(&self) -> bool {
        self.0.items().is_empty()
    }

    /// Whether `f` holds of a line, read in order.
    pub fn any(&self, f: impl FnMut(&[u8]) -> bool) -> bool {
        self.iter().any(f)
    }

    /// The first answer `f` gives, the lines read in order.
    pub fn find_map<'a, T>(&'a self, f: impl FnMut(&'a [u8]) -> Option<T>) -> Option<T> {
        self.iter().find_map(f)
    }

    /// `f` of each line in order, up to the first that fails.
    pub fn try_for_each<'a, E>(
        &'a self,
        f: impl FnMut(&'a [u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.iter().try_for_each(f)
    }

    /// The lines given, in place of those before.
    pub fn set<'a>(
        &mut self,
        lines: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), OutOfMemory> {
        self.0 = Listed::given(lines)?;
        Ok(())
    }

    /// The lines `source` gives, in place of those before: read now, and
    /// again each time they are used.
    pub fn set_source(&mut self, source: Handler<dyn LineSource>) -> Result<(), OutOfMemory> {
        self.0 = Listed::from_source(source)?;
        Ok(())
    }

    /// The source's lines read again, in place of those read before.
    pub(crate) fn refill(&mut self) -> Result<(), OutOfMemory> {
        self.0.refill()
    }

    /// Whether the lines are read from a source again each time they are
    /// used, rather than kept as given.
    pub fn read_again(&self) -> bool {
        self.0.0.as_deref().is_some_and(|i| i.source.is_some())
    }

    /// `line` after those given before.
    pub fn push(&mut self, line: &[u8]) -> Result<(), OutOfMemory> {
        self.0.push(copy(line)?)
    }

    /// The list as it is, its lines shared, not copied: for a copy of the
    /// handle, and for each handle given a list made once.
    pub fn shared(&self) -> Lines {
        Lines(self.0.shared())
    }

    /// The line at `at`: for the cursors alone, whose place no one else
    /// reads.
    fn at(&self, at: usize) -> Option<&[u8]> {
        self.0.items().get(at).map(|e| &e[..])
    }
}

/// A walk of a list of lines across the steps of a request, as C walks an
/// `slist` (the next quote command or recipient), a line at a time from
/// the first. Only the two cursors read a line by its place, so no place
/// in a list outlives the walk that found it: a walk is one of the two, as
/// C's read point is, [`TakenCursor`] or [`LiveCursor`].
///
/// The list as it was where C takes it as a walk starts, shared, and the
/// line the walk is at. What the application sets meanwhile reaches the
/// next walk, not this one.
#[derive(Debug)]
pub(crate) struct TakenCursor {
    list: Lines,
    at: usize,
}

impl TakenCursor {
    /// `list` as it is now, the walk at its first line.
    pub(crate) fn start(list: &Lines) -> TakenCursor {
        TakenCursor {
            list: list.shared(),
            at: 0,
        }
    }

    /// The line the walk is at; none past the list's end.
    pub(crate) fn current(&self) -> Option<&[u8]> {
        self.list.at(self.at)
    }

    /// On to the next line.
    pub(crate) fn advance(&mut self) {
        self.at += 1;
    }

    /// The same walk at the same line, its list shared: what a step holds
    /// while it changes what holds the walk.
    pub(crate) fn shared(&self) -> TakenCursor {
        TakenCursor {
            list: self.list.shared(),
            at: self.at,
        }
    }
}

/// A walk of the list the options hold, read again at each line, as C
/// counts its place from the head of the live option at each step: a list
/// the application changed under the walk is read from there on, and one
/// it shortened or emptied ends the walk.
#[derive(Debug, Default)]
pub(crate) struct LiveCursor {
    at: usize,
}

impl LiveCursor {
    /// A walk at the first line.
    pub(crate) fn start() -> LiveCursor {
        LiveCursor { at: 0 }
    }

    /// The line the walk is at in `list`, the list as the options hold it
    /// now; none past its end.
    pub(crate) fn current<'a>(&self, list: &'a Lines) -> Option<&'a [u8]> {
        list.at(self.at)
    }

    /// On to the next line.
    pub(crate) fn advance(&mut self) {
        self.at += 1;
    }
}

/// Which addresses of a name a connection may use; an address the URL
/// names is used whatever this says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpVersion {
    #[default]
    Any,
    V4,
    V6,
}

/// How long a transfer may take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// The whole transfer (`CURLOPT_TIMEOUT_MS`).
    pub total: Option<TimeLimit>,
    /// Each connection (`CURLOPT_CONNECTTIMEOUT_MS`); five minutes if none.
    pub connect: Option<TimeLimit>,
    /// The most one read from the connection takes.
    pub buffer_size: BufferSize,
    /// The most of a body read at once, and the room a request's head
    /// and body share.
    pub upload_buffer: UploadBufferSize,
    /// Which idle connections the transfer may reuse.
    pub reuse: ReuseLimits,
    pub eyeballs: EyeballsDelay,
}

/// How much a transfer may deliver, and how fast it must and may go;
/// none set unless the application sets them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    /// The most body bytes a transfer may deliver
    /// (`CURLOPT_MAXFILESIZE_LARGE`).
    pub max_filesize: Option<NonZeroU64>,
    /// Fail a transfer slower than this for this long
    /// (`CURLOPT_LOW_SPEED_LIMIT`, `CURLOPT_LOW_SPEED_TIME`).
    pub low_speed: Option<LowSpeed>,
    /// The most bytes a second a transfer receives, counting its body
    /// as it comes, before any content coding is undone
    /// (`CURLOPT_MAX_RECV_SPEED_LARGE`).
    pub max_recv_speed: Option<NonZeroU64>,
    /// The most bytes a second a transfer sends of its body, with any
    /// framing (`CURLOPT_MAX_SEND_SPEED_LARGE`).
    pub max_send_speed: Option<NonZeroU64>,
}

impl ColdGroup for Flow {
    const UNSET: &'static Flow = &Flow::NONE;
    const NONE: Flow = Flow {
        max_filesize: None,
        low_speed: None,
        max_recv_speed: None,
        max_send_speed: None,
    };
}

/// The most bytes one read from the connection takes, and one read of a
/// file (`CURLOPT_BUFFERSIZE`): 16 KiB unless set, never under 1 KiB nor
/// over 10 MiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferSize(u32);

impl BufferSize {
    const MIN: u32 = 1024;
    const MAX: u32 = 10 * 1024 * 1024;

    /// `n` bytes, held between the least and the most, as C's setopt
    /// holds it.
    pub fn clamped(n: u64) -> BufferSize {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        BufferSize(n.clamp(Self::MIN, Self::MAX))
    }

    pub fn get(self) -> usize {
        self.0 as usize
    }
}

/// The most of an upload's body read at once, which an HTTP request's
/// head shares (`CURLOPT_UPLOAD_BUFFERSIZE`): 64 KiB unless set, never
/// under 16 KiB nor over 2 MiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadBufferSize(u32);

impl UploadBufferSize {
    const MIN: u32 = 16384;
    const MAX: u32 = 2 * 1024 * 1024;

    /// `n` bytes, held between the least and the most, as C's setopt
    /// holds it.
    pub fn clamped(n: u64) -> UploadBufferSize {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        UploadBufferSize(n.clamp(Self::MIN, Self::MAX))
    }

    pub fn get(self) -> usize {
        self.0 as usize
    }
}

impl Default for UploadBufferSize {
    /// `UPLOADBUFFER_DEFAULT`.
    fn default() -> Self {
        UploadBufferSize(65536)
    }
}

impl Default for BufferSize {
    /// `CURL_MAX_WRITE_SIZE`.
    fn default() -> Self {
        BufferSize(16384)
    }
}

/// How long a body announced with `Expect: 100-continue` waits for the
/// 100 before it is sent anyway (`CURLOPT_EXPECT_100_TIMEOUT_MS`): a
/// second unless set, never over 65535 milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContinueWait(Duration);

impl ContinueWait {
    const MAX_MS: u64 = 0xffff;

    /// `ms` milliseconds, held to the most, as C's setopt holds it.
    pub fn clamped(ms: u64) -> ContinueWait {
        ContinueWait(Duration::from_millis(ms.min(Self::MAX_MS)))
    }

    pub fn get(self) -> Duration {
        self.0
    }
}

impl Default for ContinueWait {
    fn default() -> Self {
        ContinueWait(Duration::from_secs(1))
    }
}

/// How long a connect attempt runs before the next starts beside it
/// (`CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS`): 200 milliseconds unless set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EyeballsDelay(pub Duration);

impl Default for EyeballsDelay {
    fn default() -> Self {
        EyeballsDelay(Duration::from_millis(200))
    }
}

/// How long a connection may have been idle, and have lived, for a
/// transfer to reuse it, none for no limit as C's 0; and how many an
/// easy handle's own pool keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReuseLimits {
    /// `CURLOPT_MAXAGE_CONN`: 118 seconds unless set.
    pub max_idle: Option<TimeLimit>,
    /// `CURLOPT_MAXLIFETIME_CONN`: a day unless set.
    pub max_age: Option<TimeLimit>,
    /// `CURLOPT_MAXCONNECTS`: 5 unless set. A multi's own limit is the
    /// multi's.
    pub max_connects: NonZeroU32,
    /// `CURLOPT_FORBID_REUSE`: the connection is closed once the
    /// transfer is done with it.
    pub forbid: bool,
    /// `CURLOPT_FRESH_CONNECT`: a new connection, not an idle one.
    pub fresh: bool,
    /// `CURLOPT_DNS_CACHE_TIMEOUT`: how long a name's answer is kept, 60
    /// seconds unless set; none for ever.
    pub dns_max_age: Option<Duration>,
    /// `CURLOPT_UPKEEP_INTERVAL_MS`: how long a connection goes between
    /// the keep-alives `upkeep` sends on it.
    pub upkeep: UpkeepInterval,
}

impl Default for ReuseLimits {
    fn default() -> Self {
        ReuseLimits {
            max_idle: TimeLimit::from_millis(118 * 1000),
            max_age: TimeLimit::from_millis(24 * 3600 * 1000),
            max_connects: NonZeroU32::new(5).expect("not zero"),
            forbid: false,
            fresh: false,
            dns_max_age: Some(Duration::from_secs(60)),
            upkeep: UpkeepInterval::default(),
        }
    }
}

/// How long a connection goes without a keep-alive before `upkeep` sends
/// it one (`CURLOPT_UPKEEP_INTERVAL_MS`): 60 seconds unless set, counted
/// in whole milliseconds; none means each call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpkeepInterval(pub Duration);

impl Default for UpkeepInterval {
    fn default() -> Self {
        UpkeepInterval(Duration::from_secs(60))
    }
}

/// A speed a transfer must keep up, at least once in every `time`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LowSpeed {
    /// Bytes a second, up and down together.
    pub limit: NonZeroU64,
    /// Seconds.
    pub time: NonZeroU16,
}

/// What an HTTP request says, and how its response is read.
#[derive(Debug, Default)]
pub struct Http {
    /// `CURLOPT_USERAGENT`.
    pub user_agent: Option<Vec<u8>>,
    /// The application's header lines (`CURLOPT_HTTPHEADER`).
    pub headers: UserHeaders,
    pub version: HttpVersion,
    /// A response that is no HTTP is read as HTTP/0.9
    /// (`CURLOPT_HTTP09_ALLOWED`).
    pub allow_09: bool,
    /// `Content-Length` is not read (`CURLOPT_IGNORE_CONTENT_LENGTH`).
    pub ignore_content_length: bool,
    /// Transfer codings are passed on as they came, not decoded
    /// (`CURLOPT_HTTP_TRANSFER_DECODING` off).
    pub raw: bool,
    /// Codings other than chunked are asked for and decoded
    /// (`CURLOPT_TRANSFER_ENCODING`).
    pub transfer_encoding: bool,
    /// The content codings asked for, and a response's undone; without,
    /// a coded body is delivered as it came (`CURLOPT_ACCEPT_ENCODING`).
    pub accept_encoding: Option<crate::coding::AcceptEncoding>,
    /// Content codings are passed on as they came, not decoded
    /// (`CURLOPT_HTTP_CONTENT_DECODING` off).
    pub raw_content: bool,
    /// The parts of a request the application writes itself.
    pub custom: Cold<Custom>,
    /// A response code of 400 or more fails the transfer at the end of
    /// its head (`CURLOPT_FAILONERROR`).
    pub fail_on_error: bool,
    /// How long a body announced with `Expect: 100-continue` waits for
    /// the 100.
    pub continue_wait: ContinueWait,
    /// An error response before the body is all sent lets it go on
    /// rather than stop (`CURLOPT_KEEP_SENDING_ON_ERROR`).
    pub keep_sending_on_error: bool,
    /// Which redirects are followed (`CURLOPT_FOLLOWLOCATION`).
    pub follow: Follow,
    pub max_redirects: MaxRedirects,
    /// Which redirects keep a POST a POST (`CURLOPT_POSTREDIR`).
    pub post_redirect: PostRedir,
    /// A followed redirect sends the URL it came from as its referer
    /// (`CURLOPT_AUTOREFERER`).
    pub auto_referer: bool,
    /// A transfer waits for a connection being set up to the same host,
    /// to multiplex over it, rather than make another
    /// (`CURLOPT_PIPEWAIT`). Without HTTP/2, nothing multiplexes, and it
    /// changes nothing, as in C built without it.
    pub pipewait: bool,
    /// The weight an HTTP/2 stream asks of its server, 1 to 256
    /// (`CURLOPT_STREAM_WEIGHT`); none for the protocol's default, 16.
    pub stream_weight: Option<std::num::NonZeroU16>,
    /// What the application said for the first origin goes to any a
    /// redirect leads to (`CURLOPT_UNRESTRICTED_AUTH`).
    pub unrestricted_auth: bool,
    pub auth: HttpAuth,
    pub cookies: Cold<Cookies>,
    /// What a request is signed with.
    pub signing: Cold<Signing>,
    /// Where the HSTS cache is written, and what the application reads
    /// and writes it with.
    pub hsts: Cold<HstsOptions>,
    /// Where the alt-svc cache is written.
    pub alt_svc: Cold<AltSvcOptions>,
}

/// What a transfer does once connected (`CURLOPT_CONNECT_ONLY`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectOnly {
    /// Makes its request.
    #[default]
    No,
    /// Stops there: the connection, always a new one, is kept for the
    /// handle to send and receive on itself (1).
    Yes,
    /// Makes its request, a WebSocket's upgrade, and then the connection
    /// is the handle's (2, `connect_only_ws`).
    WebSocket,
}

/// How a WebSocket's frames are handled (`CURLOPT_WS_OPTIONS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WsOptions {
    /// Frames are not decoded or encoded: the write handler is given the
    /// bytes as they came, and what the application sends goes as it is
    /// (`CURLWS_RAW_MODE`).
    pub raw: bool,
    /// A ping is handed on, not answered (`CURLWS_NOAUTOPONG`).
    pub no_auto_pong: bool,
}

impl WsOptions {
    /// Whether a ping is answered with a pong of its payload.
    pub(crate) fn auto_pong(self) -> bool {
        !self.raw && !self.no_auto_pong
    }
}

impl ConnectOnly {
    /// Whether the connection ends up the handle's (`bits.connect_only`).
    pub fn reserves(self) -> bool {
        self != ConnectOnly::No
    }

    /// Whether the transfer makes its request.
    pub fn requests(self) -> bool {
        self != ConnectOnly::Yes
    }
}

/// Where the alt-svc cache goes. The cache, and the file it last read,
/// are the handle's (`Easy::add_alt_svc_file`).
#[derive(Debug)]
pub struct AltSvcOptions {
    /// Where the cache is written as the handle goes, and what a copy of
    /// the handle reads; without it, the file last read
    /// (`CURLOPT_ALTSVC`).
    pub file: Option<Vec<u8>>,
}

impl ColdGroup for AltSvcOptions {
    const UNSET: &'static AltSvcOptions = &AltSvcOptions::NONE;
    const NONE: AltSvcOptions = AltSvcOptions { file: None };
}

impl AltSvcOptions {
    fn try_clone(&self) -> Result<AltSvcOptions, OutOfMemory> {
        Ok(AltSvcOptions {
            file: self.file.as_deref().map(copy).transpose()?,
        })
    }
}

/// Where the HSTS cache goes and what reads and writes it for the
/// application. The files read are the handle's (`Easy::add_hsts_file`).
#[derive(Debug)]
pub struct HstsOptions {
    /// Where the cache is written as the handle goes; without it, the
    /// file last read (`CURLOPT_HSTS`).
    pub file: Option<Vec<u8>>,
    /// Gives entries as each transfer starts (`CURLOPT_HSTSREADFUNCTION`).
    pub read: Option<Handler<dyn crate::hsts::HstsReader>>,
    /// Is given every entry as the handle goes
    /// (`CURLOPT_HSTSWRITEFUNCTION`).
    pub write: Option<Handler<dyn crate::hsts::HstsWriter>>,
}

impl ColdGroup for HstsOptions {
    const UNSET: &'static HstsOptions = &HstsOptions::NONE;
    const NONE: HstsOptions = HstsOptions {
        file: None,
        read: None,
        write: None,
    };
}

impl HstsOptions {
    fn try_clone(&self) -> Result<HstsOptions, OutOfMemory> {
        Ok(HstsOptions {
            file: self.file.as_deref().map(copy).transpose()?,
            read: self.read.clone(),
            write: self.write.clone(),
        })
    }
}

/// The parts of a request the application writes itself, and of a
/// response it takes, which few do.
#[derive(Debug)]
pub struct Custom {
    /// `CURLOPT_REFERER`.
    pub referer: Option<Vec<u8>>,
    /// The request's method as sent, in place of the one `method` implies,
    /// which still decides the body (`CURLOPT_CUSTOMREQUEST`).
    pub method: Option<Vec<u8>>,
    /// The request line's target, in place of the URL's path and query,
    /// or of the whole URL to a proxy; nothing else reads it
    /// (`CURLOPT_REQUEST_TARGET`).
    pub target: Option<Vec<u8>>,
    /// First lines of a response taken as `HTTP/1.0 200`, each matched
    /// as a prefix in any case (`CURLOPT_HTTP200ALIASES`), beside
    /// `HTTP/` itself.
    pub aliases_200: Lines,
}

impl ColdGroup for Custom {
    const UNSET: &'static Custom = &Custom::NONE;
    const NONE: Custom = Custom {
        referer: None,
        method: None,
        target: None,
        aliases_200: Lines::NONE,
    };
}

impl Custom {
    fn try_clone(&self) -> Result<Custom, OutOfMemory> {
        Ok(Custom {
            referer: self.referer.as_deref().map(copy).transpose()?,
            method: self.method.as_deref().map(copy).transpose()?,
            target: self.target.as_deref().map(copy).transpose()?,
            aliases_200: self.aliases_200.shared(),
        })
    }
}

/// What a request is signed with, by the methods that sign it in place
/// of credentials.
#[derive(Debug)]
pub struct Signing {
    /// What AWS Signature Version 4 signs with,
    /// `provider0[:provider1[:region[:service]]]`, if set
    /// (`CURLOPT_AWS_SIGV4`).
    pub aws_sigv4: Option<Vec<u8>>,
    pub message: MessageSignature,
}

/// What an HTTP message signature (RFC 9421) signs with: set, the
/// algorithm makes it the one method (`CURLOPT_HTTPSIG_ALGORITHM`).
#[derive(Debug)]
pub struct MessageSignature {
    pub algorithm: Option<SignatureAlgorithm>,
    /// The key, in hex (`CURLOPT_HTTPSIG_KEY`).
    pub key: Option<Vec<u8>>,
    /// What the key is known as to the server (`CURLOPT_HTTPSIG_KEYID`).
    pub key_id: Option<Vec<u8>>,
    /// The components signed, separated by blanks: `method`,
    /// `authority`, `path`, `query`, or a header's name with a colon;
    /// unless set, the first three and the query if there is one
    /// (`CURLOPT_HTTPSIG_HEADERS`).
    pub components: Option<Vec<u8>>,
}

/// An HTTP message signature's algorithm (`CURLHTTPSIG_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Ed25519,
    HmacSha256,
}

impl ColdGroup for Signing {
    const UNSET: &'static Signing = &Signing::NONE;
    const NONE: Signing = Signing {
        aws_sigv4: None,
        message: MessageSignature {
            algorithm: None,
            key: None,
            key_id: None,
            components: None,
        },
    };
}

impl Signing {
    fn try_clone(&self) -> Result<Signing, OutOfMemory> {
        Ok(Signing {
            aws_sigv4: self.aws_sigv4.as_deref().map(copy).transpose()?,
            message: self.message.try_clone()?,
        })
    }
}

impl MessageSignature {
    fn try_clone(&self) -> Result<MessageSignature, OutOfMemory> {
        Ok(MessageSignature {
            algorithm: self.algorithm,
            key: self.key.as_deref().map(copy).transpose()?,
            key_id: self.key_id.as_deref().map(copy).transpose()?,
            components: self.components.as_deref().map(copy).transpose()?,
        })
    }
}

/// Where a transfer's cookies come from and go.
#[derive(Debug)]
pub struct Cookies {
    /// Sent as given, after the jar's, to the first origin only unless
    /// `Http::unrestricted_auth` says otherwise, and not beside the
    /// application's own `Cookie:` header (`CURLOPT_COOKIE`).
    pub send: Option<Vec<u8>>,
    /// Files read into the jar as each transfer starts, in the Netscape
    /// format or as `Set-Cookie:` lines; `-` is standard input
    /// (`CURLOPT_COOKIEFILE`). Any, even an empty name, turns the jar on.
    pub files: Lines,
    /// Where `Easy::save_cookies` writes the jar, `-` for standard
    /// output (`CURLOPT_COOKIEJAR`).
    save_to: Option<Vec<u8>>,
    /// Setting `save_to` asked for a jar no one has made yet. C makes it as
    /// the name is set and not after, so a jar that later goes, by leaving
    /// a share or by `CURLOPT_COOKIEFILE` NULL, does not come back.
    jar_asked: bool,
    /// The files' cookies that last the session are passed over
    /// (`CURLOPT_COOKIESESSION`).
    pub new_session: bool,
}

impl Cookies {
    /// Whether the options turn the jar on.
    pub(crate) fn wanted(&self) -> bool {
        !self.files.is_empty() || self.jar_asked
    }

    /// Where `Easy::save_cookies` writes the jar.
    pub fn save_to(&self) -> Option<&[u8]> {
        self.save_to.as_deref()
    }

    /// Name where `Easy::save_cookies` writes the jar, and turn the jar on,
    /// whatever the name (`CURLOPT_COOKIEJAR`).
    pub fn set_save_to(&mut self, name: Option<Vec<u8>>) {
        self.save_to = name;
        self.jar_asked = true;
    }

    /// A jar has been made: what asked for one has its answer.
    pub(crate) fn jar_made(&mut self) {
        self.jar_asked = false;
    }

    fn try_clone(&self) -> Result<Cookies, OutOfMemory> {
        Ok(Cookies {
            send: self.send.as_deref().map(copy).transpose()?,
            files: self.files.shared(),
            save_to: self.save_to.as_deref().map(copy).transpose()?,
            jar_asked: self.jar_asked,
            new_session: self.new_session,
        })
    }
}

/// The methods a request may authenticate with (`CURLOPT_HTTPAUTH`): one
/// is used at once, more are chosen from as a server asks. Basic unless
/// set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpAuth(pub AuthMethods);

impl HttpAuth {
    pub const DEFAULT: HttpAuth = HttpAuth(AuthMethods::BASIC);
}

impl Default for HttpAuth {
    fn default() -> Self {
        HttpAuth::DEFAULT
    }
}

/// HTTP authentication methods, as a set (`CURLAUTH_*`); empty unless
/// set.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthMethods(u8);

impl AuthMethods {
    pub const NONE: AuthMethods = AuthMethods(0);
    pub const BASIC: AuthMethods = AuthMethods(1);
    pub const DIGEST: AuthMethods = AuthMethods(2);
    pub const BEARER: AuthMethods = AuthMethods(4);
    /// AWS Signature Version 4, which no server asks for: used at once
    /// when it is the one method wanted (`CURLOPT_AWS_SIGV4`).
    pub const AWS_SIGV4: AuthMethods = AuthMethods(8);
    /// HTTP message signatures (RFC 9421), which no server asks for:
    /// used at once when it is the one method wanted, never with a proxy
    /// (`CURLOPT_HTTPSIG_ALGORITHM`).
    pub const HTTPSIG: AuthMethods = AuthMethods(0x10);
    /// SPNEGO over GSS-API (`CURLAUTH_NEGOTIATE`). The shim and the tool
    /// pass it on only where the build claims the `SPNEGO` feature, as C
    /// strips it from a mask otherwise.
    pub const NEGOTIATE: AuthMethods = AuthMethods(0x20);
    /// Methods this library does not implement, asked for all the same:
    /// never used, but with one of the others, that one is used only once
    /// a server asks for it, as with `ONLY`.
    pub const OTHER: AuthMethods = AuthMethods(0x40);
    /// Not a method: with one, that one is used only once a server asks
    /// for it (`CURLAUTH_ONLY`).
    pub const ONLY: AuthMethods = AuthMethods(0x80);
    /// Every method there is, chosen from as a server asks
    /// (`CURLAUTH_ANY`).
    pub const ANY: AuthMethods = AuthMethods(1 | 2 | 4 | 8 | 0x20 | 0x40 | 0x80);
    /// Every method, and the bits beside them: `ANY` and the message
    /// signature, which `CURLAUTH_ANY` leaves out.
    const ALL: AuthMethods = AuthMethods(Self::ANY.0 | Self::HTTPSIG.0);

    pub fn contains(self, other: AuthMethods) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The one method this is, if it is exactly one this library
    /// implements; with `ONLY` or `OTHER`, none.
    pub(crate) fn single(self) -> Option<AuthMethods> {
        let known = Self::BASIC.0
            | Self::DIGEST.0
            | Self::BEARER.0
            | Self::AWS_SIGV4.0
            | Self::HTTPSIG.0
            | Self::NEGOTIATE.0;
        (self.0.count_ones() == 1 && self.0 & !known == 0).then_some(self)
    }

    /// The method's name, as an `Authorization` line starts.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::BASIC => "Basic",
            Self::DIGEST => "Digest",
            Self::BEARER => "Bearer",
            Self::AWS_SIGV4 => "AWS_SIGV4",
            Self::HTTPSIG => "HTTPSIG",
            Self::NEGOTIATE => "Negotiate",
            _ => unreachable!("one method: {self:?}"),
        }
    }
}

impl std::ops::BitOr for AuthMethods {
    type Output = AuthMethods;
    fn bitor(self, other: AuthMethods) -> AuthMethods {
        AuthMethods(self.0 | other.0)
    }
}

impl std::ops::BitAnd for AuthMethods {
    type Output = AuthMethods;
    fn bitand(self, other: AuthMethods) -> AuthMethods {
        AuthMethods(self.0 & other.0)
    }
}

impl std::ops::Not for AuthMethods {
    type Output = AuthMethods;
    fn not(self) -> AuthMethods {
        AuthMethods(!self.0 & Self::ALL.0)
    }
}

impl fmt::Debug for AuthMethods {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = [
            (Self::BASIC, "BASIC"),
            (Self::DIGEST, "DIGEST"),
            (Self::BEARER, "BEARER"),
            (Self::AWS_SIGV4, "AWS_SIGV4"),
            (Self::HTTPSIG, "HTTPSIG"),
            (Self::NEGOTIATE, "NEGOTIATE"),
            (Self::OTHER, "OTHER"),
            (Self::ONLY, "ONLY"),
        ];
        let mut set = f.debug_set();
        for (bit, name) in names {
            if self.contains(bit) {
                set.entry(&format_args!("{name}"));
            }
        }
        set.finish()
    }
}

/// Which redirects keep a POST a POST (`CURLOPT_POSTREDIR`): unless set,
/// a 301, 302 or 303 turns it into a GET.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PostRedir {
    pub post301: bool,
    pub post302: bool,
    pub post303: bool,
}

/// How many redirects a transfer follows (`CURLOPT_MAXREDIRS`): 30 unless
/// set, never over 32767, or no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaxRedirects(Option<u16>);

impl MaxRedirects {
    const MAX: u16 = 0x7fff;

    /// Redirects followed however many there are.
    pub const UNLIMITED: MaxRedirects = MaxRedirects(None);

    /// At most `n` redirects, held to the most, as C's setopt holds it.
    pub fn clamped(n: u64) -> MaxRedirects {
        let n = u16::try_from(n).unwrap_or(u16::MAX);
        MaxRedirects(Some(n.min(Self::MAX)))
    }

    /// The limit, `None` where there is none.
    pub fn get(self) -> Option<u16> {
        self.0
    }
}

impl Default for MaxRedirects {
    fn default() -> Self {
        MaxRedirects(Some(30))
    }
}

/// Some of the schemes libcurl knows, built in or not: C's `curl_prot_t`,
/// a mask of `CURLPROTO_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protocols(u64);

impl Protocols {
    /// Every scheme, as a transfer may use unless the application says
    /// otherwise (`CURLPROTO_64ALL`).
    pub const ALL: Protocols = Protocols(u64::MAX);

    /// None.
    pub const NONE: Protocols = Protocols(0);

    /// HTTP, HTTPS, FTP and FTPS: where a redirect may lead unless the
    /// application says otherwise (`CURLPROTO_REDIR`).
    pub const REDIRECT: Protocols = match Protocols::of(&["http", "https", "ftp", "ftps"]) {
        Some(set) => set,
        None => panic!("libcurl knows these schemes"),
    };

    /// The schemes `names`, each lowercase; none if libcurl does not know
    /// one of them.
    pub const fn of(names: &[&str]) -> Option<Protocols> {
        let mut set = 0u64;
        let mut i = 0;
        while i < names.len() {
            match crate::url::known_index(names[i].as_bytes()) {
                Some(bit) => set |= 1 << bit,
                None => return None,
            }
            i += 1;
        }
        Some(Protocols(set))
    }

    /// The scheme `name`, in any case, if this build speaks it; none for
    /// one it leaves out or libcurl does not know (`Curl_getn_scheme`
    /// and its `run`).
    pub fn built(name: &[u8]) -> Option<Protocols> {
        // No scheme libcurl knows is longer.
        let mut lower = [0u8; 7];
        let lower = lower.get_mut(..name.len())?;
        for (to, from) in lower.iter_mut().zip(name) {
            *to = from.to_ascii_lowercase();
        }
        crate::version::Protocol::of_scheme(lower)?;
        crate::url::known_index(lower).map(|bit| Protocols(1 << bit))
    }

    /// The schemes of `protocol`: SOCKS's five for SOCKS.
    pub fn of_protocol(protocol: crate::version::Protocol) -> Protocols {
        crate::url::schemes::KNOWN
            .iter()
            .enumerate()
            .filter(|(_, k)| k.protocol == Some(protocol))
            .fold(Protocols::NONE, |set, (bit, _)| Protocols(set.0 | 1 << bit))
    }

    /// Those in either.
    pub const fn union(self, other: Protocols) -> Protocols {
        Protocols(self.0 | other.0)
    }

    /// Whether there are none.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `scheme`, lowercase, is one of them.
    pub fn contains(self, scheme: &[u8]) -> bool {
        crate::url::known_index(scheme).is_some_and(|bit| self.0 & 1 << bit != 0)
    }
}

/// The schemes a transfer may use, which few applications limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schemes {
    /// Those any URL may have (`CURLOPT_PROTOCOLS_STR`): all unless set.
    pub allowed: Protocols,
    /// Those a followed redirect may lead to, as well
    /// (`CURLOPT_REDIR_PROTOCOLS_STR`): HTTP, HTTPS, FTP and FTPS unless
    /// set.
    pub redirect: Protocols,
}

impl ColdGroup for Schemes {
    const UNSET: &'static Schemes = &Schemes::NONE;
    const NONE: Schemes = Schemes {
        allowed: Protocols::ALL,
        redirect: Protocols::REDIRECT,
    };
}

impl Schemes {
    /// Whether a URL of `scheme`, lowercase, may be used, `redirected`
    /// there or not (`url_set_conn_scheme`). One libcurl does not know is
    /// not theirs to refuse.
    pub(crate) fn permit(&self, scheme: &[u8], redirected: bool) -> bool {
        if crate::url::known_index(scheme).is_none() {
            return true;
        }
        self.allowed.contains(scheme) && (!redirected || self.redirect.contains(scheme))
    }
}

/// What SCP and SFTP are told (C's `ssh_*` settings and strings).
#[derive(Debug)]
pub struct Ssh {
    /// The ways the user may log in (`CURLOPT_SSH_AUTH_TYPES`).
    pub auth_types: SshAuthTypes,
    /// The user's key files: the public one, if not the private one's,
    /// and the private one, if not a default one
    /// (`CURLOPT_SSH_PUBLIC_KEYFILE`, `CURLOPT_SSH_PRIVATE_KEYFILE`).
    pub public_key: Option<Vec<u8>>,
    pub private_key: Option<Vec<u8>>,
    /// The fingerprint the server's key must have, in hex
    /// (`CURLOPT_SSH_HOST_PUBLIC_KEY_MD5`) or in base64
    /// (`CURLOPT_SSH_HOST_PUBLIC_KEY_SHA256`).
    pub host_key_md5: Option<Vec<u8>>,
    pub host_key_sha256: Option<Vec<u8>>,
    /// The known-hosts file the server's key is looked up in
    /// (`CURLOPT_SSH_KNOWNHOSTS`).
    pub known_hosts: Option<Vec<u8>>,
    /// Decides on the server's key, against the known-hosts file's
    /// (`CURLOPT_SSH_KEYFUNCTION`).
    pub key_handler: Option<Handler<dyn crate::handler::SshKeyHandler>>,
    /// Decides on the server's key in place of the known-hosts file
    /// (`CURLOPT_SSH_HOSTKEYFUNCTION`): libssh2's alone.
    pub host_key_handler: Option<Handler<dyn crate::handler::SshHostKeyHandler>>,
    /// zlib compression is offered (`CURLOPT_SSH_COMPRESSION`).
    pub compression: bool,
    /// What a directory SFTP makes may be opened for
    /// (`CURLOPT_NEW_DIRECTORY_PERMS`).
    pub new_directory_mode: FileMode,
}

/// What TELNET, TFTP and RTSP are told, which few transfers set.
#[derive(Debug)]
pub struct Small {
    /// TELNET's options, each `NAME=value` (`CURLOPT_TELNETOPTIONS`).
    pub telnet: Lines,
    /// The block size TFTP asks for (`CURLOPT_TFTP_BLKSIZE`); none for
    /// its default, 512.
    pub tftp_blksize: Option<TftpBlockSize>,
    /// TFTP asks for no options (`CURLOPT_TFTP_NO_OPTIONS`).
    pub tftp_no_options: bool,
    /// What TELNET sends, read each round of its loop, whatever the
    /// method; without one, nothing (C's read function, `fread_func`).
    pub input: Option<Handler<dyn ReadHandler>>,
    /// The request an RTSP transfer makes (`CURLOPT_RTSP_REQUEST`).
    pub rtsp_request: RtspRequest,
    /// What RTSP's request line names, in place of `*`
    /// (`CURLOPT_RTSP_STREAM_URI`).
    pub rtsp_stream_uri: Option<Vec<u8>>,
    /// The `Transport:` an RTSP SETUP sends (`CURLOPT_RTSP_TRANSPORT`).
    pub rtsp_transport: Option<Vec<u8>>,
    /// Takes the RTP packets interleaved on an RTSP connection, whole;
    /// without one, the write handler does (`CURLOPT_INTERLEAVEFUNCTION`).
    pub interleave: Option<Handler<dyn WriteHandler>>,
}

/// The request an RTSP transfer makes (`CURL_RTSPREQ_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RtspRequest {
    #[default]
    Options,
    Describe,
    Announce,
    Setup,
    Play,
    Pause,
    Teardown,
    GetParameter,
    SetParameter,
    Record,
    /// None sent: the RTP packets interleaved on the connection are read
    /// (`CURL_RTSPREQ_RECEIVE`).
    Receive,
}

impl RtspRequest {
    /// Every request, in C's order (`CURL_RTSPREQ_OPTIONS` is 1).
    pub const ALL: [RtspRequest; 11] = [
        RtspRequest::Options,
        RtspRequest::Describe,
        RtspRequest::Announce,
        RtspRequest::Setup,
        RtspRequest::Play,
        RtspRequest::Pause,
        RtspRequest::Teardown,
        RtspRequest::GetParameter,
        RtspRequest::SetParameter,
        RtspRequest::Record,
        RtspRequest::Receive,
    ];
}

/// A TFTP block size, within what TFTP allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TftpBlockSize(u16);

impl TftpBlockSize {
    /// The fewest bytes a block may be (`TFTP_BLKSIZE_MIN`).
    pub const MIN: u16 = 8;
    /// The most (`TFTP_BLKSIZE_MAX`).
    pub const MAX: u16 = 65464;

    /// `n`, brought within the bounds as C's `value_range` brings it: 0
    /// too is the fewest.
    pub fn clamped(n: u64) -> TftpBlockSize {
        let n = n.clamp(u64::from(Self::MIN), u64::from(Self::MAX));
        TftpBlockSize(u16::try_from(n).expect("clamped to u16"))
    }

    pub fn get(self) -> u16 {
        self.0
    }
}

/// Where names are resolved over HTTPS, and how much its server is trusted
/// (`CURLOPT_DOH_URL`, `CURLOPT_DOH_SSL_VERIFY*`): none of the transfer's
/// own TLS settings but those a probe inherits (`Easy::doh_probe`).
#[derive(Debug)]
pub struct Doh {
    /// With none, names go to the resolver.
    pub url: Option<Vec<u8>>,
    pub verify_peer: bool,
    pub verify_host: bool,
    pub verify_status: bool,
}

/// What a resolver library is told to use (`CURLOPT_DNS_SERVERS` and the
/// rest), checked as a resolve starts, as C checks them.
#[derive(Debug)]
pub struct DnsOptions {
    pub servers: Option<Vec<u8>>,
    pub interface: Option<Vec<u8>>,
    pub local_ip4: Option<Vec<u8>>,
    pub local_ip6: Option<Vec<u8>>,
}

impl DnsOptions {
    pub const NONE_SET: DnsOptions = DnsOptions {
        servers: None,
        interface: None,
        local_ip4: None,
        local_ip6: None,
    };

    fn try_clone(&self) -> Result<DnsOptions, OutOfMemory> {
        let dup = |v: &Option<Vec<u8>>| v.as_deref().map(copy).transpose();
        Ok(DnsOptions {
            servers: dup(&self.servers)?,
            interface: dup(&self.interface)?,
            local_ip4: dup(&self.local_ip4)?,
            local_ip6: dup(&self.local_ip6)?,
        })
    }
}

impl Cold<DnsOptions> {
    /// A copy of what is set, for a resolve to read.
    pub(crate) fn try_clone_for_resolve(&self) -> Result<DnsOptions, OutOfMemory> {
        let group: &DnsOptions = self;
        group.try_clone()
    }
}

impl ColdGroup for DnsOptions {
    const UNSET: &'static DnsOptions = &DnsOptions::NONE_SET;
    const NONE: DnsOptions = DnsOptions::NONE_SET;
}

impl ColdGroup for Doh {
    const UNSET: &'static Doh = &Doh::NONE;
    const NONE: Doh = Doh {
        url: None,
        verify_peer: true,
        verify_host: true,
        verify_status: false,
    };
}

impl Doh {
    fn try_clone(&self) -> Result<Doh, OutOfMemory> {
        Ok(Doh {
            url: self.url.as_deref().map(copy).transpose()?,
            verify_peer: self.verify_peer,
            verify_host: self.verify_host,
            verify_status: self.verify_status,
        })
    }
}

impl ColdGroup for Small {
    const UNSET: &'static Small = &Small::NONE;
    const NONE: Small = Small {
        telnet: Lines::NONE,
        tftp_blksize: None,
        tftp_no_options: false,
        input: None,
        rtsp_request: RtspRequest::Options,
        rtsp_stream_uri: None,
        rtsp_transport: None,
        interleave: None,
    };
}

impl Small {
    fn try_clone(&self) -> Result<Small, OutOfMemory> {
        Ok(Small {
            telnet: self.telnet.shared(),
            tftp_blksize: self.tftp_blksize,
            tftp_no_options: self.tftp_no_options,
            input: self.input.clone(),
            rtsp_request: self.rtsp_request,
            rtsp_stream_uri: self.rtsp_stream_uri.as_deref().map(copy).transpose()?,
            rtsp_transport: self.rtsp_transport.as_deref().map(copy).transpose()?,
            interleave: self.interleave.clone(),
        })
    }
}

impl ColdGroup for Ssh {
    const UNSET: &'static Ssh = &Ssh::NONE;
    const NONE: Ssh = Ssh {
        auth_types: SshAuthTypes::ANY,
        public_key: None,
        private_key: None,
        host_key_md5: None,
        host_key_sha256: None,
        known_hosts: None,
        key_handler: None,
        host_key_handler: None,
        compression: false,
        new_directory_mode: FileMode::DIRECTORY,
    };
}

impl Ssh {
    fn try_clone(&self) -> Result<Ssh, OutOfMemory> {
        Ok(Ssh {
            auth_types: self.auth_types,
            public_key: self.public_key.as_deref().map(copy).transpose()?,
            private_key: self.private_key.as_deref().map(copy).transpose()?,
            host_key_md5: self.host_key_md5.as_deref().map(copy).transpose()?,
            host_key_sha256: self.host_key_sha256.as_deref().map(copy).transpose()?,
            known_hosts: self.known_hosts.as_deref().map(copy).transpose()?,
            key_handler: self.key_handler.clone(),
            host_key_handler: self.host_key_handler.clone(),
            compression: self.compression,
            new_directory_mode: self.new_directory_mode,
        })
    }
}

/// The ways an SSH user may log in (`CURLSSH_AUTH_*`), as bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshAuthTypes(u32);

impl SshAuthTypes {
    pub const ANY: SshAuthTypes = SshAuthTypes(u32::MAX);
    pub const PUBLICKEY: SshAuthTypes = SshAuthTypes(0x01);
    pub const PASSWORD: SshAuthTypes = SshAuthTypes(0x02);
    pub const HOST: SshAuthTypes = SshAuthTypes(0x04);
    pub const KEYBOARD: SshAuthTypes = SshAuthTypes(0x08);
    pub const AGENT: SshAuthTypes = SshAuthTypes(0x10);
    pub const GSSAPI: SshAuthTypes = SshAuthTypes(0x20);

    /// The ways `bits` name, any others among them kept unread.
    pub const fn from_bits(bits: u32) -> SshAuthTypes {
        SshAuthTypes(bits)
    }

    /// Whether it lets the user log in by `way`.
    pub fn allows(self, way: SshAuthTypes) -> bool {
        self.0 & way.0 != 0
    }
}

impl core::ops::BitOr for SshAuthTypes {
    type Output = SshAuthTypes;

    fn bitor(self, other: SshAuthTypes) -> SshAuthTypes {
        SshAuthTypes(self.0 | other.0)
    }
}

/// Which redirects a transfer follows, and how its method changes along
/// them (`CURLFOLLOW_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Follow {
    /// None: where a redirect leads is only reported.
    #[default]
    No,
    /// Every redirect.
    All,
    /// Every redirect, the method changing as its code says, a custom
    /// one included.
    ObeyCode,
    /// Every redirect, a custom method sent only to the first URL.
    FirstOnly,
}

impl Http {
    fn try_clone(&self) -> Result<Http, OutOfMemory> {
        Ok(Http {
            user_agent: self.user_agent.as_deref().map(copy).transpose()?,
            headers: self.headers.shared(),
            version: self.version,
            allow_09: self.allow_09,
            ignore_content_length: self.ignore_content_length,
            raw: self.raw,
            transfer_encoding: self.transfer_encoding,
            accept_encoding: match &self.accept_encoding {
                None => None,
                Some(crate::coding::AcceptEncoding::All) => {
                    Some(crate::coding::AcceptEncoding::All)
                }
                Some(crate::coding::AcceptEncoding::Given(v)) => {
                    Some(crate::coding::AcceptEncoding::Given(copy(v)?))
                }
            },
            raw_content: self.raw_content,
            custom: self.custom.try_clone(Custom::try_clone)?,
            fail_on_error: self.fail_on_error,
            continue_wait: self.continue_wait,
            keep_sending_on_error: self.keep_sending_on_error,
            follow: self.follow,
            max_redirects: self.max_redirects,
            post_redirect: self.post_redirect,
            auto_referer: self.auto_referer,
            pipewait: self.pipewait,
            stream_weight: self.stream_weight,
            unrestricted_auth: self.unrestricted_auth,
            auth: self.auth,
            cookies: self.cookies.try_clone(Cookies::try_clone)?,
            signing: self.signing.try_clone(Signing::try_clone)?,
            hsts: self.hsts.try_clone(HstsOptions::try_clone)?,
            alt_svc: self.alt_svc.try_clone(AltSvcOptions::try_clone)?,
        })
    }
}

/// How a transfer's TLS is set up and its peer checked. The verify bits
/// every handle carries; the rest few transfers set, so they are a group
/// of their own.
#[derive(Debug)]
pub struct Tls {
    /// The peer's certificate must verify (`CURLOPT_SSL_VERIFYPEER`).
    pub verify_peer: bool,
    /// The certificate must name the host (`CURLOPT_SSL_VERIFYHOST`).
    pub verify_host: bool,
    /// The peer's chain is reported (`CURLOPT_CERTINFO`): the
    /// transfer's, not the connection's, so not compared for reuse.
    pub certinfo: bool,
    pub options: Cold<TlsOptions>,
}

impl Default for Tls {
    fn default() -> Self {
        Tls::NONE
    }
}

impl Tls {
    /// Nothing set: the peer verified, by name too.
    pub const NONE: Tls = Tls {
        verify_peer: true,
        verify_host: true,
        certinfo: false,
        options: Cold::new(),
    };

    fn try_clone(&self) -> Result<Tls, OutOfMemory> {
        Ok(Tls {
            verify_peer: self.verify_peer,
            verify_host: self.verify_host,
            certinfo: self.certinfo,
            options: self.options.try_clone(TlsOptions::try_clone)?,
        })
    }
}

/// The TLS options few transfers set: what to trust, who to be, which
/// versions and algorithms to allow, and the bits of `CURLOPT_SSL_OPTIONS`
/// (C's `ssl_filter_config`, but for the verify bits, which `Tls` holds).
/// Each text is as the application gave it; none is not set.
#[derive(Debug, PartialEq, Eq)]
pub struct TlsOptions {
    /// The versions allowed (`CURLOPT_SSLVERSION`).
    pub min_version: TlsMinVersion,
    pub max_version: TlsMaxVersion,
    pub ssl_options: SslOptions,
    /// The peer's certificate status must be checked, by OCSP stapling
    /// (`CURLOPT_SSL_VERIFYSTATUS`).
    pub verify_status: bool,
    /// The certificates the peer is checked against
    /// (`CURLOPT_CAINFO`), and the directory of them (`CURLOPT_CAPATH`).
    pub ca_file: CaSetting,
    pub ca_path: CaSetting,
    /// The same, given in memory (`CURLOPT_CAINFO_BLOB`). It has no
    /// default to keep, but setting it, to nothing too, names the
    /// certificates as the file and the directory do (`custom_cablob`).
    pub ca_blob: CaSetting,
    /// The revocation list (`CURLOPT_CRLFILE`).
    pub crl_file: Option<Vec<u8>>,
    /// The certificate the peer's must be issued by (`CURLOPT_ISSUERCERT`,
    /// `CURLOPT_ISSUERCERT_BLOB`).
    pub issuer_cert: Option<Vec<u8>>,
    pub issuer_cert_blob: Option<Vec<u8>>,
    /// The client's certificate and its format (`CURLOPT_SSLCERT`,
    /// `CURLOPT_SSLCERT_BLOB`, `CURLOPT_SSLCERTTYPE`).
    pub cert: Option<Vec<u8>>,
    pub cert_blob: Option<Vec<u8>>,
    pub cert_type: Option<Vec<u8>>,
    /// The client's private key, its format and its password
    /// (`CURLOPT_SSLKEY`, `CURLOPT_SSLKEY_BLOB`, `CURLOPT_SSLKEYTYPE`,
    /// `CURLOPT_KEYPASSWD`).
    pub key: Option<Vec<u8>>,
    pub key_blob: Option<Vec<u8>>,
    pub key_type: Option<Vec<u8>>,
    pub key_password: Option<Vec<u8>>,
    /// The cipher lists, before TLS 1.3 and for it
    /// (`CURLOPT_SSL_CIPHER_LIST`, `CURLOPT_TLS13_CIPHERS`), the curves
    /// (`CURLOPT_SSL_EC_CURVES`) and the signature algorithms
    /// (`CURLOPT_SSL_SIGNATURE_ALGORITHMS`).
    pub ciphers: Option<Vec<u8>>,
    pub tls13_ciphers: Option<Vec<u8>>,
    pub curves: Option<Vec<u8>>,
    pub signature_algorithms: Option<Vec<u8>>,
    /// The public key the peer's must be (`CURLOPT_PINNEDPUBLICKEY`): a
    /// file, or `sha256//` hashes.
    pub pinned_key: Option<Vec<u8>>,
    /// ALPN is offered (`CURLOPT_SSL_ENABLE_ALPN`). C keeps it on the
    /// handle, not in the TLS settings a connection is matched by.
    pub alpn: bool,
    /// How long a store of the certificates to trust, once loaded, serves
    /// the next connections of the multi (`CURLOPT_CA_CACHE_TIMEOUT`).
    /// The handle's, as `alpn`.
    pub ca_cache: CaCache,
    /// The crypto engine, or provider and its properties, the library
    /// uses (`CURLOPT_SSLENGINE`), and whether it is made the default for
    /// every algorithm (`CURLOPT_SSLENGINE_DEFAULT`). The handle's, as
    /// `alpn`.
    pub engine: Option<Vec<u8>>,
    pub engine_default: bool,
    /// The sessions of its connections are kept to resume, and one kept
    /// is resumed (`CURLOPT_SSL_SESSIONID_CACHE`). The connection's, as C
    /// keeps it in the TLS settings, but not compared for reuse.
    pub session_cache: bool,
    /// Told of each context a connection's TLS is made with
    /// (`CURLOPT_SSL_CTX_FUNCTION`). The handle's, as `alpn`.
    pub context: Option<Handler<dyn TlsContextHandler>>,
    /// Encrypted Client Hello (`CURLOPT_ECH`). The origin's alone: an
    /// HTTPS proxy's TLS never tries it.
    pub ech: Ech,
}

/// Encrypted Client Hello as a transfer asks for it (`CURLOPT_ECH`):
/// whether it is tried, and, kept apart from that, the configurations to
/// try it with and the outer name, each as it was last given until given
/// again (C's `ech`, `ech_config` and `ech_public`): turning ECH off keeps
/// both, and a connection made with them serves only a transfer that
/// has the same.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ech {
    pub mode: EchMode,
    /// The ECHConfigList to offer, in base64 as given (`ecl:`), in place
    /// of the origin's HTTPS record's.
    pub config: Option<Vec<u8>>,
    /// The name the outer ClientHello sends in place of the
    /// configuration's public name (`pn:`).
    pub public_name: Option<Vec<u8>>,
}

/// Whether Encrypted Client Hello is tried (`CURLECH_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EchMode {
    /// Not (`false`).
    #[default]
    Off,
    /// A GREASE extension is sent, of no configuration (`grease`).
    Grease,
    /// Tried where a configuration is had, the handshake going on without
    /// it where none is; one tried and refused fails it (`true`).
    Try,
    /// Tried, and the handshake fails where it cannot be (`hard`).
    Hard,
}

/// One of the words `CURLOPT_ECH` takes, read as `setopt_ech` reads it:
/// a mode by its name, `ecl:` and an ECHConfigList, or `pn:` and a name,
/// each prefix as written, in lower case, with something after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchWord<'a> {
    Mode(EchMode),
    Config(&'a [u8]),
    PublicName(&'a [u8]),
}

impl<'a> EchWord<'a> {
    /// The word `word` is, if it is one.
    pub fn parse(word: &'a [u8]) -> Option<EchWord<'a>> {
        Some(match word {
            b"false" => EchWord::Mode(EchMode::Off),
            b"grease" => EchWord::Mode(EchMode::Grease),
            b"true" => EchWord::Mode(EchMode::Try),
            b"hard" => EchWord::Mode(EchMode::Hard),
            [b'e', b'c', b'l', b':', rest @ ..] if !rest.is_empty() => EchWord::Config(rest),
            [b'p', b'n', b':', rest @ ..] if !rest.is_empty() => EchWord::PublicName(rest),
            _ => return None,
        })
    }
}

impl Ech {
    /// Nothing asked: ECH off, with neither a configuration nor a name.
    pub const NONE: Ech = Ech {
        mode: EchMode::Off,
        config: None,
        public_name: None,
    };

    /// Take `word`: a mode replaces the mode alone; a configuration or a
    /// name replaces its own, and makes ECH hard where it was off
    /// (`setopt_ech`).
    pub fn apply(&mut self, word: EchWord<'_>) -> Result<(), OutOfMemory> {
        let kept = match word {
            EchWord::Mode(mode) => {
                self.mode = mode;
                return Ok(());
            }
            EchWord::Config(text) => (&mut self.config, text),
            EchWord::PublicName(text) => (&mut self.public_name, text),
        };
        *kept.0 = Some(copy(kept.1)?);
        if self.mode == EchMode::Off {
            self.mode = EchMode::Hard;
        }
        Ok(())
    }

    /// ECH is tried in some way: any mode but off (`Curl_ssl_ech_enabled`).
    pub fn enabled(&self) -> bool {
        self.mode != EchMode::Off
    }

    /// Its configurations are to come from the origin's HTTPS record:
    /// ECH is tried for real with none given (`Curl_ssl_need_httpsrr`).
    pub fn needs_record(&self) -> bool {
        matches!(self.mode, EchMode::Try | EchMode::Hard) && self.config.is_none()
    }

    fn try_clone(&self) -> Result<Ech, OutOfMemory> {
        let text = |t: &Option<Vec<u8>>| t.as_deref().map(copy).transpose();
        Ok(Ech {
            mode: self.mode,
            config: text(&self.config)?,
            public_name: text(&self.public_name)?,
        })
    }
}

/// How long the certificates loaded to trust are kept for the next
/// connections a multi makes, so that they are not read again
/// (`CURLOPT_CA_CACHE_TIMEOUT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaCache {
    /// Not kept: each connection loads its own (0).
    Off,
    /// Kept this long after they were loaded.
    For(std::time::Duration),
    /// Kept as long as the multi is (-1).
    Forever,
}

impl CaCache {
    /// C's default: a day.
    pub const DEFAULT: CaCache = CaCache::For(std::time::Duration::from_secs(24 * 60 * 60));
}

impl ColdGroup for TlsOptions {
    const UNSET: &'static TlsOptions = &TlsOptions::NONE;
    const NONE: TlsOptions = TlsOptions {
        min_version: TlsMinVersion::Tls1_2,
        max_version: TlsMaxVersion::None,
        ssl_options: SslOptions::NONE,
        verify_status: false,
        ca_file: CaSetting::Default,
        ca_path: CaSetting::Default,
        ca_blob: CaSetting::Default,
        crl_file: None,
        issuer_cert: None,
        issuer_cert_blob: None,
        cert: None,
        cert_blob: None,
        cert_type: None,
        key: None,
        key_blob: None,
        key_type: None,
        key_password: None,
        ciphers: None,
        tls13_ciphers: None,
        curves: None,
        signature_algorithms: None,
        pinned_key: None,
        alpn: true,
        ca_cache: CaCache::DEFAULT,
        engine: None,
        engine_default: false,
        session_cache: true,
        context: None,
        ech: Ech::NONE,
    };
}

impl TlsOptions {
    pub(crate) fn try_clone(&self) -> Result<TlsOptions, OutOfMemory> {
        let text = |t: &Option<Vec<u8>>| t.as_deref().map(copy).transpose();
        // Every field by name, so one added is copied too.
        let TlsOptions {
            min_version,
            max_version,
            ssl_options,
            verify_status,
            ca_file,
            ca_path,
            ca_blob,
            crl_file,
            issuer_cert,
            issuer_cert_blob,
            cert,
            cert_blob,
            cert_type,
            key,
            key_blob,
            key_type,
            key_password,
            ciphers,
            tls13_ciphers,
            curves,
            signature_algorithms,
            pinned_key,
            alpn,
            ca_cache,
            engine,
            engine_default,
            session_cache,
            context,
            ech,
        } = self;
        Ok(TlsOptions {
            min_version: *min_version,
            max_version: *max_version,
            ssl_options: *ssl_options,
            verify_status: *verify_status,
            ca_file: ca_file.try_clone()?,
            ca_path: ca_path.try_clone()?,
            ca_blob: ca_blob.try_clone()?,
            crl_file: text(crl_file)?,
            issuer_cert: text(issuer_cert)?,
            issuer_cert_blob: text(issuer_cert_blob)?,
            cert: text(cert)?,
            cert_blob: text(cert_blob)?,
            cert_type: text(cert_type)?,
            key: text(key)?,
            key_blob: text(key_blob)?,
            key_type: text(key_type)?,
            key_password: text(key_password)?,
            ciphers: text(ciphers)?,
            tls13_ciphers: text(tls13_ciphers)?,
            curves: text(curves)?,
            signature_algorithms: text(signature_algorithms)?,
            pinned_key: text(pinned_key)?,
            alpn: *alpn,
            ca_cache: *ca_cache,
            engine: text(engine)?,
            engine_default: *engine_default,
            session_cache: *session_cache,
            context: context.clone(),
            ech: ech.try_clone()?,
        })
    }
}

impl Default for TlsOptions {
    fn default() -> Self {
        TlsOptions::NONE
    }
}

/// Where certificates to trust are read from: the place the build found,
/// none, or the application's.
#[derive(Debug, Default, PartialEq, Eq)]
pub enum CaSetting {
    /// Not set: the TLS library's default, found as the library was built
    /// (C stores a copy of it in the option at the handle's start), where
    /// it has one.
    #[default]
    Default,
    /// None: the application set it to nothing.
    Unset,
    Given(Vec<u8>),
}

impl CaSetting {
    pub(crate) fn try_clone(&self) -> Result<CaSetting, OutOfMemory> {
        Ok(match self {
            CaSetting::Default => CaSetting::Default,
            CaSetting::Unset => CaSetting::Unset,
            CaSetting::Given(text) => CaSetting::Given(copy(text)?),
        })
    }
}

/// The oldest TLS version a transfer allows (`CURL_SSLVERSION_*`). C
/// keeps `CURL_SSLVERSION_DEFAULT` as TLS 1.2 (`Curl_setopt_SSLVERSION`),
/// so a transfer that asks for 1.2 matches one that asks for nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsMinVersion {
    /// Any TLS 1.x (`CURL_SSLVERSION_TLSv1`).
    Tls1,
    Tls1_0,
    Tls1_1,
    #[default]
    Tls1_2,
    Tls1_3,
}

/// The newest TLS version a transfer allows (`CURL_SSLVERSION_MAX_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsMaxVersion {
    /// None set (`CURL_SSLVERSION_MAX_NONE`).
    #[default]
    None,
    /// The library's newest (`CURL_SSLVERSION_MAX_DEFAULT`).
    Default,
    Tls1_0,
    Tls1_1,
    Tls1_2,
    Tls1_3,
}

/// The bits of `CURLOPT_SSL_OPTIONS`, as C keeps them for a connection's
/// TLS: the low eight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SslOptions(u8);

impl SslOptions {
    pub const NONE: SslOptions = SslOptions(0);
    /// Allow the BEAST flaw's workaround off (`CURLSSLOPT_ALLOW_BEAST`).
    pub const ALLOW_BEAST: SslOptions = SslOptions(1);
    pub const NO_REVOKE: SslOptions = SslOptions(1 << 1);
    pub const NO_PARTIALCHAIN: SslOptions = SslOptions(1 << 2);
    pub const REVOKE_BEST_EFFORT: SslOptions = SslOptions(1 << 3);
    pub const NATIVE_CA: SslOptions = SslOptions(1 << 4);
    pub const AUTO_CLIENT_CERT: SslOptions = SslOptions(1 << 5);
    pub const EARLYDATA: SslOptions = SslOptions(1 << 6);

    /// The options of the bits `bits`, each kept whether or not this
    /// build acts on it.
    pub const fn from_bits(bits: u8) -> SslOptions {
        SslOptions(bits)
    }

    /// The bits, as C numbers them (`CURLSSLOPT_*`).
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Every bit of `other` is set.
    pub fn contains(self, other: SslOptions) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for SslOptions {
    type Output = SslOptions;

    fn bitor(self, other: SslOptions) -> SslOptions {
        SslOptions(self.0 | other.0)
    }
}

/// What a transfer tells the application besides the body.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Header lines go to the write handler too, before the header
    /// handler (`CURLOPT_HEADER`).
    pub include_header: bool,
    /// Trace the transfer (`CURLOPT_VERBOSE`).
    pub verbose: bool,
}

/// Where a transfer's output goes. A copy of the options shares each
/// handler, as C's copies share a callback and its userdata.
#[derive(Debug, Default)]
pub struct Callbacks {
    /// The body; without one, it is dropped.
    pub write: Option<Handler<dyn WriteHandler>>,
    /// Header lines; without one, they go nowhere.
    pub header: Option<Handler<dyn HeaderHandler>>,
    /// Text for the user; without one, the process's standard error.
    pub stderr: Option<Handler<dyn TextSink>>,
    /// Told a transfer's first reason for failing as it is given, as C
    /// copies it into `CURLOPT_ERRORBUFFER`; the report keeps it too.
    pub failure: Option<Handler<dyn TextSink>>,
    /// The handlers few transfers set.
    pub rare: Cold<RareCallbacks>,
}

impl Callbacks {
    /// A copy sharing each handler; the rare ones' group is made only if
    /// this one's was.
    fn try_clone(&self) -> Result<Callbacks, OutOfMemory> {
        Ok(Callbacks {
            write: self.write.clone(),
            header: self.header.clone(),
            stderr: self.stderr.clone(),
            failure: self.failure.clone(),
            rare: self.rare.try_clone(|r| {
                Ok(RareCallbacks {
                    debug: r.debug.clone(),
                    trailer: r.trailer.clone(),
                })
            })?,
        })
    }
}

/// The handlers a transfer seldom has, kept apart so that a handle
/// without them carries a pointer, not their room: the trace's, which
/// the C tool and WebKit set only when they trace, and the trailers',
/// which a chunked upload alone asks for. The write, header, text and
/// failure handlers stay in `Callbacks`: the C tool and WebKit set the
/// error buffer on every handle, the Rust tool its text sink, and
/// nearly every transfer the other two.
#[derive(Debug)]
pub struct RareCallbacks {
    /// The trace of a verbose transfer.
    pub debug: Option<Handler<dyn DebugHandler>>,
    /// The trailers a chunked request body ends with; without one, none.
    pub trailer: Option<Handler<dyn TrailerHandler>>,
}

impl ColdGroup for RareCallbacks {
    const NONE: RareCallbacks = RareCallbacks {
        debug: None,
        trailer: None,
    };
    const UNSET: &'static RareCallbacks = &RareCallbacks::NONE;
}

/// Where the body a transfer sends comes from.
#[derive(Clone, Debug, Default)]
pub enum UploadSource {
    /// Nothing: an empty body.
    #[default]
    None,
    /// These bytes, shared by every copy of the options
    /// (`CURLOPT_COPYPOSTFIELDS`).
    Bytes(TryArc<Vec<u8>>),
    /// Bytes the application lends, read where they are as they are sent.
    Lent(Handler<dyn LentBytes>),
    /// A multipart body, the tree the source gives as each request is
    /// built (`CURLOPT_MIMEPOST`).
    Mime(Handler<dyn MimeSource>),
    /// What a handler reads, `size` bytes if known (`CURLOPT_READFUNCTION`,
    /// `CURLOPT_INFILESIZE_LARGE`). Without a rewind, a request that must be
    /// sent again after reading fails with SendFailRewind.
    Read {
        handler: Handler<dyn ReadHandler>,
        rewind: Option<Handler<dyn Rewind>>,
        size: Option<u64>,
    },
}

/// How a transfer shows its progress.
#[derive(Clone, Debug, Default)]
pub enum Progress {
    /// Not at all (`CURLOPT_NOPROGRESS`, on by default).
    #[default]
    Off,
    /// The meter, drawn on the standard error sink.
    Meter,
    /// A handler, which may ask for the meter too.
    Handler(Handler<dyn ProgressHandler>),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each condition includes its own time: a document modified at that
    /// very time is neither newer nor older (RFC 9110, 13.1.3 and 13.1.4).
    #[test]
    fn a_time_condition_at_its_own_time() {
        let at = |when| TimeCondition { when, time: 100 };
        let since = at(Condition::ModifiedSince);
        assert_eq!(since.met_by(100), Err(Unmet::NotNewEnough));
        assert_eq!(since.met_by(101), Ok(()));
        let unmodified = at(Condition::UnmodifiedSince);
        assert_eq!(unmodified.met_by(100), Ok(()));
        assert_eq!(unmodified.met_by(101), Err(Unmet::NotOldEnough));
        // Not known: met.
        assert_eq!(unmodified.met_by(0), Ok(()));
    }

    /// unit1663's calls, read from its source: an interface option, and
    /// the device, interface and host C's `Curl_parse_interface` reads
    /// from it, or its refusal. C's setopt takes an empty option as
    /// none before it parses, and `Interface::parse` does both, so the
    /// empty row, which C's parser alone refuses, is none here.
    #[test]
    fn unit1663_interfaces() {
        let calls = crate::c_source::calls("tests/unit/unit1663.c", "t1663_parse");
        assert_eq!(calls.len(), 12, "the calls were read");
        for call in calls {
            let [input, dev, iface, host, code] = &call[..] else {
                panic!("{call:?}")
            };
            let input = input.str();
            let got = Interface::parse(input);
            if input.is_empty() {
                assert_eq!(code.word(), "CURLE_BAD_FUNCTION_ARGUMENT");
                assert!(matches!(got, Ok(None)));
                continue;
            }
            match code.word() {
                "CURLE_OK" => {}
                "CURLE_BAD_FUNCTION_ARGUMENT" => {
                    assert_eq!(got.err(), Some(InterfaceError::Malformed), "{input:?}");
                    continue;
                }
                other => panic!("{other}"),
            }
            let parsed = got.unwrap().unwrap();
            let read: [Option<&[u8]>; 3] = match &parsed {
                Interface::Device(d) => [Some(d), None, None],
                Interface::Interface(i) => [None, Some(i), None],
                Interface::Host(h) => [None, None, Some(h)],
                Interface::InterfaceHost { interface, host } => [None, Some(interface), Some(host)],
            };
            assert_eq!(
                read,
                [dev.bytes(), iface.bytes(), host.bytes()],
                "{input:?}"
            );
        }
    }

    /// An offset is what a `curl_off_t` can say, and no more: refused
    /// beyond it, not clamped.
    #[test]
    fn a_resume_offset_fits_a_curl_off_t() {
        assert_eq!(ResumeOffset::new(0), None);
        assert_eq!(ResumeOffset::new(1).unwrap().signed(), 1);
        let most = ResumeOffset::new(i64::MAX as u64).unwrap();
        assert_eq!(most.get(), i64::MAX as u64);
        assert_eq!(most.signed(), i64::MAX);
        assert_eq!(ResumeOffset::new(i64::MAX as u64 + 1), None);
        assert_eq!(ResumeOffset::new(u64::MAX), None);
    }

    /// A protocol's schemes are its rows of the table, each its own bit:
    /// HTTP's one, SOCKS's five, none of another protocol's.
    /// TLS may be added to a connection at any level but none, and is
    /// required from `CURLUSESSL_CONTROL` on.
    #[test]
    fn the_tls_levels_say_may_and_requires_as_c() {
        let levels = [UseSsl::None, UseSsl::Try, UseSsl::Control, UseSsl::All];
        assert_eq!(levels.map(UseSsl::may), [false, true, true, true]);
        assert_eq!(levels.map(UseSsl::requires), [false, false, true, true]);
    }

    #[test]
    fn a_protocol_names_its_schemes() {
        use crate::version::Protocol;
        assert_eq!(
            Protocols::of_protocol(Protocol::Http),
            Protocols::of(&["http"]).unwrap()
        );
        let socks = ["socks", "socks4", "socks4a", "socks5", "socks5h"];
        assert_eq!(
            Protocols::of_protocol(Protocol::Socks),
            Protocols::of(&socks).unwrap()
        );
        assert_eq!(
            Protocols::of_protocol(Protocol::Https).union(Protocols::of_protocol(Protocol::Http)),
            Protocols::of(&["http", "https"]).unwrap()
        );
    }

    /// A resolve list's entries are shared by its copies and by a list
    /// set from it, never copied; set from another, a list is set again,
    /// and set anew, it no longer shares the old entries.
    #[test]
    fn a_resolve_list_shares_its_entries() {
        let mut given = ResolveList::default();
        given.set([&b"a:1:127.0.0.1"[..], b"-b:2", b""]).unwrap();
        assert_eq!(given.entries(), [&b"a:1:127.0.0.1"[..], b"-b:2", b""]);
        let shared = |l: &ResolveList| l.entries.as_ref().map(TryArc::count);
        let copy = given.shared();
        let mut handle = ResolveList::default();
        handle.set_from(&given);
        assert_eq!(shared(&given), Some(3));
        assert_eq!(handle.entries(), given.entries());
        assert_eq!(handle.stamp(), 1);
        handle.set_from(&given);
        assert_eq!(handle.stamp(), 2, "set again");
        handle.set([&b"c:3:::1"[..]]).unwrap();
        assert_eq!(shared(&given), Some(2));
        drop(copy);
        handle.set(std::iter::empty()).unwrap();
        assert!(shared(&handle).is_none() && handle.entries().is_empty());
        assert!(!handle.is_set(), "no list, as C's is NULL");
    }

    /// A copy keeps the lists of addresses and peers given for names.
    #[test]
    fn a_copy_keeps_the_lists_for_names() {
        let mut o = Options::default();
        o.resolve.set([&b"a:1:127.0.0.1"[..]]).unwrap();
        o.connect_to.set([&b"::b:2"[..]]).unwrap();
        let copy = o.try_clone().unwrap();
        assert_eq!(copy.resolve.entries(), [b"a:1:127.0.0.1"]);
        assert_eq!(copy.resolve.stamp(), o.resolve.stamp());
        assert!(copy.connect_to.iter().eq([&b"::b:2"[..]]));
    }

    /// A copy keeps the mail's sender, recipients and submitter.
    #[test]
    fn a_copy_keeps_the_mail_options() {
        let mut o = Options::default();
        let line = o.line.make_mut().unwrap();
        line.mail_from = Some(b"f@a".to_vec());
        line.mail_rcpt.set([&b"r@b"[..], b"s@c"]).unwrap();
        line.mail_rcpt_allowfails = true;
        line.mail_auth = Some(b"u@d".to_vec());
        let copy = o.try_clone().unwrap();
        assert_eq!(copy.line.mail_from.as_deref(), Some(&b"f@a"[..]));
        assert!(copy.line.mail_rcpt.iter().eq([&b"r@b"[..], b"s@c"]));
        assert!(copy.line.mail_rcpt_allowfails);
        assert_eq!(copy.line.mail_auth.as_deref(), Some(&b"u@d"[..]));
    }

    /// The proxy's generation moves on where C's `setproxy` and
    /// `CURLOPT_PROXYPORT` call `changeproxy`: another URL, none over
    /// none, another port; never for the same URL or port again.
    #[test]
    fn the_proxy_s_generation_moves_as_c_s_changeproxy_is_called() {
        let mut o = Options::default();
        let mut last = o.proxy.generation();
        let mut moved = |o: &Options| {
            let now = o.proxy.generation();
            let moved = now != last;
            last = now;
            moved
        };
        o.set_proxy_url(None).unwrap();
        assert!(!moved(&o), "nothing set, nothing made");
        o.set_proxy_url(Some(b"a:1".to_vec())).unwrap();
        assert!(moved(&o));
        o.set_proxy_url(Some(b"a:1".to_vec())).unwrap();
        assert!(!moved(&o), "the same string");
        o.set_proxy_url(Some(b"http://a:1".to_vec())).unwrap();
        assert!(moved(&o), "another string for the same proxy");
        o.set_proxy_url(None).unwrap();
        assert!(moved(&o));
        o.set_proxy_url(None).unwrap();
        assert!(moved(&o), "none over none");
        o.set_proxy_port(NonZeroU16::new(8080)).unwrap();
        assert!(moved(&o));
        o.set_proxy_port(NonZeroU16::new(8080)).unwrap();
        assert!(!moved(&o), "the same port");
        o.set_proxy_port(None).unwrap();
        assert!(moved(&o));
        let copy = o.try_clone().unwrap();
        assert_eq!(copy.proxy.generation(), o.proxy.generation());
    }

    /// A copy keeps the proxy, the login and the cookies' options.
    #[test]
    fn a_copy_keeps_the_proxy_login_and_cookies() {
        let mut o = Options::default();
        o.set_proxy_url(Some(b"http://proxy.example:3128".to_vec()))
            .unwrap();
        o.proxy.make_mut().unwrap().user = Some(b"pu".to_vec());
        o.login.make_mut().unwrap().user = Some(crate::options::ForOrigin::new(b"lu".to_vec()));
        o.login.make_mut().unwrap().bearer = Some(crate::options::ForOrigin::new(b"t".to_vec()));
        o.http.cookies.make_mut().unwrap().send = Some(b"a=1".to_vec());
        o.http.cookies.make_mut().unwrap().new_session = true;
        let copy = o.try_clone().unwrap();
        assert_eq!(copy.proxy.url(), Some(&b"http://proxy.example:3128"[..]));
        assert_eq!(copy.proxy.user.as_deref(), Some(&b"pu"[..]));
        assert_eq!(copy.login.user, Some(ForOrigin::new(b"lu".to_vec())));
        assert_eq!(copy.login.bearer, Some(ForOrigin::new(b"t".to_vec())));
        assert_eq!(copy.http.cookies.send.as_deref(), Some(&b"a=1"[..]));
        assert!(copy.http.cookies.new_session);
    }

    /// `CURLOPT_PROXYUSERPWD`: split at the first colon, each part
    /// URL-decoded, one that decodes to a zero byte refused; none clears
    /// both.
    #[test]
    fn a_proxy_s_user_and_password_are_split_and_decoded() {
        let mut p = Proxy::default();
        p.set_user_password(Some(b"us%3Aer:pa:ss")).unwrap();
        assert_eq!(
            (p.user.as_deref(), p.password.as_deref()),
            (Some(&b"us:er"[..]), Some(&b"pa:ss"[..]))
        );
        assert_eq!(
            p.set_user_password(Some(b"u:p%00")),
            Err(ProxyUserError::Malformed)
        );
        p.set_user_password(None).unwrap();
        assert_eq!((p.user, p.password), (None, None));
    }

    /// A list that may have a source costs a handle one pointer, its
    /// source nothing until it has one: test 751 counts the bytes of a
    /// thousand handles.
    #[test]
    fn a_listed_option_is_as_large_as_its_lines() {
        assert_eq!(size_of::<Lines>(), size_of::<usize>());
        assert_eq!(size_of::<UserHeaders>(), size_of::<usize>());
    }

    /// Room is made once for what is added: an entry's length and its
    /// bytes together, however short it is, and the lines made again with
    /// one more after them, so that neither grows a second time.
    #[test]
    fn room_is_made_once_for_what_is_added() {
        for line in [&b""[..], b"a", b"ab:1:127.0.0.1"] {
            let mut packed = Packed::default();
            packed.push(line).unwrap();
            assert_eq!(packed.0.capacity(), PACKED_LENGTH + line.len(), "{line:?}");
        }
        let lines = [copy(b"a").unwrap(), copy(b"b").unwrap()];
        assert_eq!(remade(&lines).unwrap().capacity(), 3);
    }

    /// How many lists share `lines`' items; none for an empty list.
    fn sharing(lines: &Lines) -> Option<usize> {
        lines.0.0.as_ref().map(TryArc::count)
    }

    /// A list's copies share its lines, never copy them; pushed to, or
    /// set anew, a list no longer shares the old ones, and its copy keeps
    /// them.
    #[test]
    fn a_list_s_copies_share_its_lines() {
        let mut given = Lines::NONE;
        given.set([&b"a"[..], b"b"]).unwrap();
        let mut copy = given.shared();
        assert_eq!(sharing(&given), Some(2));
        assert!(copy.iter().eq(given.iter()));
        copy.push(b"c").unwrap();
        assert_eq!(sharing(&given), Some(1));
        assert!(given.iter().eq([&b"a"[..], b"b"]));
        assert!(copy.iter().eq([&b"a"[..], b"b", b"c"]));
        let held = copy.shared();
        copy.set([&b"d"[..]]).unwrap();
        assert!(held.iter().eq([&b"a"[..], b"b", b"c"]));
        given.set(std::iter::empty()).unwrap();
        assert_eq!(sharing(&given), None, "an empty list costs nothing");
    }

    /// A source giving the lines it is set to give, shared with the test.
    struct Settable(std::sync::Arc<crate::test_cell::Cell<&'static [&'static [u8]]>>);

    impl LineSource for Settable {
        fn lines(&self, line: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) {
            for l in self.0.get() {
                if line(l).is_break() {
                    return;
                }
            }
        }
    }

    /// A source giving the same lines as before leaves a list's lines as
    /// they are, shared still; giving others, or fewer or more, it has
    /// them read anew, from the same source.
    #[test]
    fn a_list_keeps_what_its_source_gives_again() {
        const FIRST: &[&[u8]] = &[b"a", b"b"];
        let given = std::sync::Arc::new(crate::test_cell::Cell::new(FIRST));
        let mut lines = Lines::NONE;
        lines
            .set_source(Handler::lines(Settable(given.clone())).unwrap())
            .unwrap();
        let held = lines.shared();
        lines.refill().unwrap();
        assert_eq!(sharing(&lines), Some(2), "kept as it was");
        const OTHER: &[&[u8]] = &[b"a", b"c"];
        const FEWER: &[&[u8]] = &[b"a"];
        const MORE: &[&[u8]] = &[b"a", b"b", b"c"];
        for now in [OTHER, FEWER, MORE, &[]] {
            given.set(now);
            lines.refill().unwrap();
            assert!(lines.iter().eq(now.iter().copied()), "{now:?}");
            assert!(lines.0.source().is_some(), "{now:?}");
        }
        assert!(held.iter().eq([&b"a"[..], b"b"]));
    }

    /// Methods combine as sets; a set of one method is that method, of
    /// more, or with `ONLY` or `OTHER`, none.
    #[test]
    fn auth_methods_are_sets() {
        use AuthMethods as A;
        assert_eq!(A::BASIC | A::BASIC, A::BASIC);
        assert_eq!(A::ANY | A::DIGEST, A::ANY);
        assert_eq!(A::BASIC.single(), Some(A::BASIC));
        assert_eq!((A::BASIC | A::DIGEST).single(), None);
        assert_eq!(A::ONLY.single(), None);
        assert_eq!((A::DIGEST | A::ONLY).single(), None);
        assert_eq!(A::OTHER.single(), None, "never used");
        assert_eq!((A::BASIC | A::OTHER).single(), None);
        assert!(A::ANY.contains(A::OTHER));
        assert_eq!(format!("{:?}", A::BASIC | A::OTHER), "{BASIC, OTHER}");
        assert_eq!(format!("{:?}", A::DIGEST | A::ONLY), "{DIGEST, ONLY}");
        assert_eq!(format!("{:?}", A::NONE), "{}");
        assert!(A::ANY.contains(A::NEGOTIATE), "as `CURLAUTH_ANY` has it");
        assert_eq!(format!("{:?}", A::NEGOTIATE), "{NEGOTIATE}");
    }

    /// Each method is named as its `Authorization` line starts.
    #[test]
    fn auth_methods_are_named() {
        use AuthMethods as A;
        for (m, name) in [
            (A::BASIC, "Basic"),
            (A::DIGEST, "Digest"),
            (A::BEARER, "Bearer"),
            (A::AWS_SIGV4, "AWS_SIGV4"),
            (A::HTTPSIG, "HTTPSIG"),
        ] {
            assert_eq!(m.single(), Some(m));
            assert_eq!(m.name(), name);
        }
        assert_eq!(A::NEGOTIATE.name(), "Negotiate");
    }

    /// A source giving one line, numbered by how often it was read.
    struct Numbered(crate::test_cell::Cell<u32>);

    impl LineSource for Numbered {
        fn lines(&self, line: &mut dyn FnMut(&[u8]) -> ControlFlow<()>) {
            self.0.set(self.0.get() + 1);
            // One line: there is no next to stop before.
            let _: ControlFlow<()> = line(format!("line {}", self.0.get()).as_bytes());
        }
    }

    fn numbered() -> Handler<dyn LineSource> {
        Handler::lines(Numbered(crate::test_cell::Cell::new(0))).unwrap()
    }

    /// A list given by a source is read as it is set, and again as it is
    /// refilled; setting the resolve list is a new setting each time.
    #[test]
    fn a_source_s_lines_are_read_again_as_refilled() {
        let mut lines = Lines::NONE;
        lines.set_source(numbered()).unwrap();
        assert!(lines.iter().eq([&b"line 1"[..]]));
        lines.refill().unwrap();
        assert!(lines.iter().eq([&b"line 2"[..]]));
        let copy = lines.shared();
        assert!(copy.iter().eq([&b"line 2"[..]]));
        let mut copy = copy;
        copy.refill().unwrap();
        assert!(copy.iter().eq([&b"line 3"[..]]), "the same source");

        let mut list = ResolveList::default();
        assert_eq!(list.stamp(), 0);
        assert!(!list.is_set());
        list.set([&b"a:1:127.0.0.1"[..]]).unwrap();
        assert_eq!(list.stamp(), 1);
        assert!(list.is_set());
        assert_eq!(list.entries(), [b"a:1:127.0.0.1"]);
        assert_eq!(list.stamp(), 1, "the same setting");
        list.set([&b"a:1:127.0.0.1"[..]]).unwrap();
        assert_eq!(list.stamp(), 2, "the same entries set again");
    }

    /// A group's option set makes the group; cleared, it is cleared, and
    /// clearing one in a group never made makes nothing.
    #[test]
    fn a_group_s_option_is_set_and_cleared() {
        let mut login: Cold<Login> = Cold::new();
        login.set(|l| &mut l.user, None).unwrap();
        assert!(login.made_mut().is_none());
        login
            .set(|l| &mut l.user, Some(ForOrigin::new(b"u".to_vec())))
            .unwrap();
        assert_eq!(login.user, Some(ForOrigin::new(b"u".to_vec())));
        login.set(|l| &mut l.user, None).unwrap();
        assert_eq!(login.user, None);
    }

    /// A group's option given its default in a group never made makes
    /// nothing; any other value makes the group and is kept, and the
    /// default given again then is kept too.
    #[test]
    fn a_group_s_option_is_assigned_its_default_without_the_group() {
        let mut line: Cold<Line> = Cold::new();
        line.assign(|l| &mut l.use_ssl, UseSsl::None).unwrap();
        assert!(line.made_mut().is_none(), "the default makes nothing");
        line.assign(|l| &mut l.use_ssl, UseSsl::All).unwrap();
        assert_eq!(line.made_mut().map(|l| l.use_ssl), Some(UseSsl::All));
        line.assign(|l| &mut l.use_ssl, UseSsl::None).unwrap();
        assert_eq!(line.made_mut().map(|l| l.use_ssl), Some(UseSsl::None));
    }

    /// The trace's and the trailers' handlers are a group made by the first
    /// of them set; clearing one in a group never made makes nothing, and a
    /// copy makes the group only if the original has it, sharing its
    /// handlers.
    #[test]
    fn the_rare_handlers_are_a_group_made_when_one_is_set() {
        struct Quiet;
        impl crate::handler::DebugHandler for Quiet {
            fn debug(
                &self,
                _: &mut crate::multi::TransferCx<'_>,
                _: crate::handler::DebugKind,
                _: &[u8],
            ) {
            }
        }
        let mut o = Options::default();
        o.callbacks.rare.set(|r| &mut r.debug, None).unwrap();
        assert!(o.callbacks.rare.made_mut().is_none(), "cleared, not made");
        let mut copy = o.try_clone().unwrap();
        assert!(copy.callbacks.rare.made_mut().is_none(), "nor in a copy");
        let debug = Handler::debug(Quiet).unwrap();
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(debug.clone()))
            .unwrap();
        let copy = o.try_clone().unwrap();
        let shared = copy.callbacks.rare.debug.as_ref().expect("copied");
        assert!(Handler::ptr_eq(shared, &debug));
        assert!(copy.callbacks.rare.trailer.is_none());
    }

    /// The buffers are held under their largest sizes.
    #[test]
    fn buffer_sizes_are_held_to_their_bounds() {
        assert_eq!(BufferSize::clamped(u64::MAX).get(), 10 * 1024 * 1024);
        assert_eq!(BufferSize::clamped(0).get(), 1024);
        assert_eq!(UploadBufferSize::clamped(u64::MAX).get(), 2 * 1024 * 1024);
        assert_eq!(UploadBufferSize::clamped(0).get(), 16384);
    }

    /// The redirect limit and the wait for a 100 are held as C's setopt
    /// holds them, past what the field could hold too.
    #[test]
    fn redirects_and_the_continue_wait_are_held_to_their_bounds() {
        assert_eq!(MaxRedirects::clamped(u64::MAX).get(), Some(0x7fff));
        assert_eq!(MaxRedirects::clamped(0x7fff).get(), Some(0x7fff));
        assert_eq!(MaxRedirects::clamped(5).get(), Some(5));
        assert_eq!(MaxRedirects::UNLIMITED.get(), None);
        assert_eq!(
            ContinueWait::clamped(u64::MAX).get(),
            Duration::from_millis(0xffff)
        );
        assert_eq!(ContinueWait::clamped(500).get(), Duration::from_millis(500));
    }

    /// Flags are added and taken away as bits: a flag added twice is
    /// there once, and taking away one that is not there leaves the rest.
    #[test]
    fn upload_flags_add_and_take_away_as_bits() {
        let seen = UploadFlags::SEEN;
        assert_eq!(seen.or(seen), seen);
        assert_eq!(seen.or(UploadFlags::DRAFT).bits(), 0x14);
        assert_eq!(
            seen.or(UploadFlags::DRAFT).without(seen),
            UploadFlags::DRAFT
        );
        assert_eq!(seen.without(UploadFlags::DRAFT), seen);
        assert_eq!(UploadFlags::default().bits(), 0x10);
        assert!(seen.or(UploadFlags::DELETED).contains(UploadFlags::DELETED));
    }
}
