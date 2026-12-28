//! What an LDAP library does for `ldap:` and `ldaps:`, in either of the
//! two ways C's build drives one. The core links none; a handle's
//! `Libraries` name the one its build has ([`LdapLibrary`]). Each call is
//! one of the library's, made when C makes it, so what goes on the wire
//! is the library's as in C.
//!
//! [`Ldap`] is OpenLDAP's libldap as `lib/openldap.c` drives it: the
//! URL's search, a session over the connection, its binds and searches,
//! and the messages that answer them, none of them waited for. The
//! library's reads and writes go through the connection's layers, never
//! its socket: each call that may touch the wire is handed the [`Wire`]
//! to use, for that call only.
//!
//! [`Local`] is a library as `lib/ldap.c` drives it, where libldap has no
//! `ldap_init_fd` (macOS's LDAP.framework) or the library is another
//! (WinLDAP): a session of the library's own, over a connection it makes
//! itself, each call waited for.

use std::fmt;
use std::io;
use std::time::Duration;

use curl_alloc::OutOfMemory;
use curl_os::socket::BorrowedSocket;

use crate::options::AuthMethods;

mod low_url;
pub use low_url::{LowUrlError, parse_url_low};

/// An LDAP library.
pub trait Ldap: fmt::Debug + Send + Sync {
    /// The search `url` names (`ldap_url_parse`), or the library's
    /// number for what is wrong with it (`LDAP_URL_ERR_*`).
    fn parse_url(&self, url: &[u8]) -> Result<Search, UrlError>;

    /// A session for `scheme`'s connection to `url`
    /// (`ldap_pvt_url_scheme2proto`, `ldap_init_fd`), which reads and
    /// writes through the [`Wire`] each call is handed. The connected
    /// `socket` stays the caller's, the library's to poll alone within
    /// those calls, and never closed by it; none is a socket without a
    /// descriptor, which a library over the system's cannot poll.
    fn session(
        &self,
        socket: Option<BorrowedSocket<'_>>,
        scheme: &[u8],
        url: &[u8],
    ) -> Result<Box<dyn Session>, SessionFailed>;

    /// The library's words for `code` (`ldap_err2string`).
    fn describe(&self, code: Code) -> &'static [u8];
}

/// Why no session was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionFailed {
    /// The connected socket has no descriptor.
    NoSocket,
    /// The session made would not read and write through the [`Wire`].
    NoWire,
    /// The library's code for it.
    Library(Code),
}

/// The library refused a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// The protocol version a session speaks (`LDAP_VERSION*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    V2,
    V3,
}

/// How far below its base a search looks (`LDAP_SCOPE_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// The base entry alone.
    #[default]
    Base,
    /// The entries right below the base.
    OneLevel,
    /// The base and everything below it.
    Subtree,
    /// Everything below the base but the base itself: OpenLDAP's
    /// `children`, which C searches with as the library read it.
    Subordinate,
}

/// A result code, the library's or the server's (`LDAP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code(pub i32);

impl Code {
    pub const SUCCESS: Code = Code(0x00);
    pub const PROTOCOL_ERROR: Code = Code(0x02);
    pub const SIZELIMIT_EXCEEDED: Code = Code(0x04);
    pub const SASL_BIND_IN_PROGRESS: Code = Code(0x0e);
    pub const INVALID_CREDENTIALS: Code = Code(0x31);
    pub const INSUFFICIENT_ACCESS: Code = Code(0x32);
    pub const NO_MEMORY: Code = Code(-10);
    pub const NO_RESULTS_RETURNED: Code = Code(-14);
}

/// What is wrong with a URL, as the library numbers it
/// (`LDAP_URL_ERR_*`, from 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UrlError(pub i32);

impl UrlError {
    /// `LDAP_URL_ERR_MEM`.
    pub const MEM: UrlError = UrlError(1);
    /// `LDAP_URL_ERR_BADURL`.
    pub const BAD_URL: UrlError = UrlError(5);
}

/// The search a URL names: its base, scope, filter and the attributes it
/// asks for, each none where the URL has none (`LDAPURLDesc`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Search {
    pub dn: Option<Vec<u8>>,
    pub scope: Scope,
    pub filter: Option<Vec<u8>>,
    pub attrs: Option<Vec<Vec<u8>>>,
}

/// A message's id, as the call that sent it gave it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsgId(pub i32);

/// The mechanism a bind is made with (`ldap_sasl_bind`'s `mechanism`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mech<'a> {
    /// A simple bind, with a password (`LDAP_SASL_SIMPLE`).
    Simple,
    /// No mechanism, cancelling a SASL bind under way (`LDAP_SASL_NULL`).
    Null,
    /// The SASL mechanism named.
    Sasl(&'a [u8]),
}

/// What a message answers (`ldap_msgtype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bind,
    SearchEntry,
    SearchReference,
    SearchResult,
    Extended,
    Other(i32),
}

/// The connection a session reads and writes through: its layers, as C's
/// `oldap_cfio` calls them.
pub trait Wire {
    /// Read into `buf`: how much, none at the connection's end; a read
    /// that would wait fails as [`io::ErrorKind::WouldBlock`].
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Send from `bytes` what the connection takes now.
    fn send(&mut self, bytes: &[u8]) -> io::Result<usize>;
    /// Whether a read now gives something: bytes held that a poll of the
    /// socket cannot see (`Curl_conn_data_pending`), or its socket ready
    /// (`LBER_SB_OPT_DATA_READY`).
    fn ready(&mut self) -> bool;
}

/// A session's settings and calls, one for one with libldap's. Dropping
/// it frees it (`ldap_unbind_ext`), its unbind going nowhere.
pub trait Session: fmt::Debug + Send {
    /// The protocol version it speaks (`LDAP_OPT_PROTOCOL_VERSION`).
    fn set_version(&mut self, version: Version);
    /// Chase no referrals (`LDAP_OPT_REFERRALS`).
    fn set_no_referrals(&mut self);
    /// The largest message it reads (`LBER_SB_OPT_SET_MAX_INCOMING`).
    fn set_max_incoming(&mut self, max: usize) -> Result<(), Refused>;

    /// Send a bind as `dn`, with `mech` and `cred` (`ldap_sasl_bind`).
    fn bind(
        &mut self,
        wire: &mut dyn Wire,
        dn: Option<&[u8]>,
        mech: Mech<'_>,
        cred: Option<&[u8]>,
    ) -> Result<MsgId, Code>;
    /// Send a search (`ldap_search_ext`).
    fn search(&mut self, wire: &mut dyn Wire, search: &Search) -> Result<MsgId, Code>;
    /// Send STARTTLS (`ldap_start_tls`).
    fn start_tls(&mut self, wire: &mut dyn Wire) -> Result<MsgId, Code>;
    /// The next message answering `id`, if one came, without waiting
    /// (`ldap_result` with `LDAP_MSG_ONE` and no time); the library's
    /// code if it failed.
    fn result<'s>(
        &'s mut self,
        wire: &mut dyn Wire,
        id: MsgId,
    ) -> Result<Option<Box<dyn Message + 's>>, Code>;
    /// Give up on `id` (`ldap_abandon_ext`).
    fn abandon(&mut self, wire: &mut dyn Wire, id: MsgId);
    /// Unbind now, through `wire` (`ldap_unbind_ext`): dropping it after
    /// says nothing more.
    fn unbind(&mut self, wire: &mut dyn Wire);
}

/// A message the server sent, freed when dropped (`ldap_msgfree`).
pub trait Message {
    fn kind(&self) -> Kind;
    /// Its result code and the server's words, if it says any
    /// (`ldap_parse_result`); the library's code if it could not be read.
    fn result(&mut self) -> Result<(Code, Option<Vec<u8>>), Code>;
    /// The credentials a bind's answer carries
    /// (`ldap_parse_sasl_bind_result`).
    fn bind_result(&mut self) -> Result<Option<Vec<u8>>, Code>;
    /// An entry's name (`ldap_get_dn_ber`), which starts the reading of
    /// its attributes.
    fn dn(&mut self) -> Result<&[u8], Code>;
    /// Its next attribute, after [`Message::dn`]: its type, and its values
    /// if it came with any (`ldap_get_attribute_ber`); none past the last
    /// or where the library could not read one.
    fn next_attribute(&mut self) -> Result<Option<Attribute<'_>>, OutOfMemory>;
}

/// An attribute of an entry: its type, and its values, if any.
#[derive(Debug)]
pub struct Attribute<'m> {
    pub name: &'m [u8],
    pub values: Option<Vec<&'m [u8]>>,
}

/// The LDAP library a build has, and the way C drives it.
#[derive(Clone, Copy, Debug)]
pub enum LdapLibrary {
    /// Over the connection's socket (`lib/openldap.c`).
    Fd(&'static dyn Ldap),
    /// Over a connection of its own (`lib/ldap.c`).
    Local(&'static dyn Local),
}

/// An LDAP library as `lib/ldap.c` drives it: it parses the URL, makes a
/// session to the host and port connected to, sets it up, binds and
/// searches, each call waiting for its answer, then hands the entries
/// found over one by one. The connection the transfer made is used for
/// nothing but its address.
pub trait Local: fmt::Debug + Send + Sync {
    /// The library's name and version as its headers give them
    /// (`LDAP_VENDOR_NAME`, `LDAP_VENDOR_VERSION`).
    fn vendor(&self) -> (&'static str, i32);

    /// The search `url` names (`ldap_url_parse`, or C's own
    /// `ldap_url_parse_low` where the library has none), or the library's
    /// number for what is wrong with it.
    fn parse_url(&self, url: &LocalUrl<'_>) -> Result<Search, UrlError>;

    /// The library's words for `code` (`ldap_err2string`).
    fn describe(&self, code: Code) -> &'static [u8];

    /// What `code` says, if it is one of the library's own that C maps to
    /// an error of its own, which each library numbers its own way.
    fn own_failure(&self, code: Code) -> Option<OwnFailure>;

    /// Whether its sessions bind by SASL as the login options ask
    /// (`LDAP_SASL_BIND_IN_PROGRESS`): OpenLDAP's do, WinLDAP's not.
    fn has_sasl(&self) -> bool;

    /// A session to `host`'s `port`, made but not connected
    /// (`ldap_init`); with TLS from the start if `secured` where the
    /// library is told so as the session is made (`ldap_sslinit`).
    fn open(&self, host: &[u8], port: u16, secured: bool) -> Result<LocalSession, Opened>;
}

/// What came of asking the server to go on in TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum StartTls {
    /// The connection speaks TLS.
    Up,
    /// The server answered that it does not, with its code: the
    /// connection goes on as it was.
    Declined(Code),
    /// Anything else, a handshake that failed or a peer that did not
    /// verify among it, with the library's code: the connection is not to
    /// be used.
    Failed(Code),
}

/// What a code of a [`Local`] library's own says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnFailure {
    /// `LDAP_NO_MEMORY`.
    NoMemory,
    /// `LDAP_SERVER_DOWN`.
    ServerDown,
    /// `LDAP_TIMEOUT`.
    TimedOut,
    /// The server sent more than it may without answering.
    Flooded,
}

/// The URL a [`Local`] library is handed: the whole of it as the
/// transfer names it (`state.url`), its path as it is encoded
/// (`state.up.path`) and its query, empty where it ends in `?`
/// (`state.up.query`).
#[derive(Clone, Copy, Debug)]
pub struct LocalUrl<'a> {
    pub text: &'a [u8],
    pub path: &'a [u8],
    pub query: Option<&'a [u8]>,
}

/// A bind as WinLDAP is asked to make it, the way `ldap_win_bind` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WinBind<'a> {
    /// A simple bind as `user` with `password` (`ldap_simple_bind_s`).
    Simple { user: &'a [u8], password: &'a [u8] },
    /// By SSPI with `method`, as `user` (`domain\user` or `domain/user`
    /// naming a domain) with `password` (`ldap_bind_s` with an SSPI
    /// identity).
    Sspi {
        method: SspiMethod,
        user: &'a [u8],
        password: &'a [u8],
    },
    /// By SSPI's Negotiate, as the user the process runs as
    /// (`ldap_bind_s` with no identity).
    CurrentUser,
}

/// The SSPI method a bind with credentials is made with
/// (`LDAP_AUTH_NEGOTIATE`, `LDAP_AUTH_DIGEST`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SspiMethod {
    Negotiate,
    Digest,
}

impl<'a> WinBind<'a> {
    /// The bind `ldap_win_bind` makes as `user` with `password`, none for
    /// none, with the methods `auth` asks for (`CURLOPT_HTTPAUTH`):
    /// simply with both where Basic is asked for, else by SSPI with them
    /// as Negotiate or Digest where asked, or as the user the process
    /// runs as.
    pub fn new(user: Option<&'a [u8]>, password: Option<&'a [u8]>, auth: AuthMethods) -> Self {
        let creds = user.zip(password);
        if let Some((user, password)) = creds.filter(|_| auth.contains(AuthMethods::BASIC)) {
            return WinBind::Simple { user, password };
        }
        let method = if auth.contains(AuthMethods::NEGOTIATE) {
            Some(SspiMethod::Negotiate)
        } else if auth.contains(AuthMethods::DIGEST) {
            Some(SspiMethod::Digest)
        } else {
            None
        };
        match (method, creds) {
            (Some(method), Some((user, password))) => WinBind::Sspi {
                method,
                user,
                password,
            },
            _ => WinBind::CurrentUser,
        }
    }
}

/// Why no session was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    /// The library made none.
    Refused,
    OutOfMemory,
}

/// How hard a session checks the peer's certificate
/// (`LDAP_OPT_X_TLS_REQUIRE_CERT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequireCert {
    /// Not at all (`LDAP_OPT_X_TLS_NEVER`).
    Never,
    /// It must verify (`LDAP_OPT_X_TLS_DEMAND`).
    Demand,
}

/// A [`Local`] library's session, of its library's kind: each kind has
/// the settings and the bind its library has and no other's, so the
/// steps of an `ldaps:` session's set-up and the call a bind is made
/// with are the library's. Dropping it unbinds and frees it, its
/// connection closed (`ldap_unbind_s`).
#[derive(Debug)]
pub enum LocalSession {
    /// OpenLDAP's libldap (macOS's LDAP.framework): TLS by its
    /// `LDAP_OPT_X_TLS` options, binds simple.
    OpenLdap(Box<dyn OpenLdapSession>),
    /// WinLDAP (`USE_WIN32_LDAP`): TLS from the session's start
    /// (`ldap_sslinit`, `LDAP_OPT_SSL`), the peer checked against the
    /// system's store unless a callback accepts any
    /// (`LDAP_OPT_SERVER_CERTIFICATE`); binds as `ldap_win_bind` makes
    /// them.
    Windows(Box<dyn WinLdapSession>),
}

impl LocalSession {
    /// What a session of any kind has.
    pub fn calls(&mut self) -> &mut dyn LocalCalls {
        match self {
            LocalSession::OpenLdap(s) => &mut **s,
            LocalSession::Windows(s) => &mut **s,
        }
    }
}

/// What a [`Local`] library's session of any kind has, its settings and
/// calls one for one with the library's, each waited for.
pub trait LocalCalls: fmt::Debug + Send {
    /// The protocol version it speaks (`LDAP_OPT_PROTOCOL_VERSION`).
    fn set_version(&mut self, version: Version);
    /// Chase no referrals (`LDAP_OPT_REFERRALS`).
    fn set_no_referrals(&mut self);
    /// Send a search (`ldap_search`): its id, or why it was not sent.
    fn search(&mut self, search: &Search) -> Result<MsgId, Code>;
    /// The next message answering the search `id`, waited for as long as
    /// `wait` says, or until it comes (`ldap_result` with
    /// `LDAP_MSG_ONE`).
    fn answer(&mut self, id: MsgId, wait: Option<Duration>) -> Answer<'_>;
    /// Give up on `id` (`ldap_abandon`).
    fn abandon(&mut self, id: MsgId);
}

/// What came of waiting for a search's next message.
pub enum Answer<'s> {
    /// Nothing, in the time given.
    TimedOut,
    /// Nothing more: the library's code for why.
    Failed(Code),
    /// An entry found.
    Entry(Box<dyn Entries + 's>),
    /// The search's end, and how it ended (`ldap_result2error`).
    End(Code),
    /// A message passed over, as a referral.
    Other,
}

/// A session of OpenLDAP's libldap, as `lib/ldap.c` drives it.
pub trait OpenLdapSession: LocalCalls {
    /// How long a connect may take (`LDAP_OPT_NETWORK_TIMEOUT`).
    fn set_network_timeout(&mut self, timeout: Duration);
    /// How long a call may wait for its answer (`LDAP_OPT_TIMEOUT`).
    fn set_timeout(&mut self, timeout: Duration);
    /// The largest message it reads (`LBER_SB_OPT_SET_MAX_INCOMING`), the
    /// library's answer not looked at.
    fn set_max_incoming(&mut self, max: usize);
    /// Trust the certificates in the file `path` names
    /// (`LDAP_OPT_X_TLS_CACERTFILE`).
    fn set_ca_file(&mut self, path: &[u8]) -> Result<(), Code>;
    /// Check the peer's certificate as `require` says
    /// (`LDAP_OPT_X_TLS_REQUIRE_CERT`).
    fn set_require_cert(&mut self, require: RequireCert) -> Result<(), Code>;
    /// Speak TLS from the start (`LDAP_OPT_X_TLS` to
    /// `LDAP_OPT_X_TLS_HARD`).
    fn set_tls_hard(&mut self) -> Result<(), Code>;
    /// Make the session a TLS context of its own from the options set
    /// (`LDAP_OPT_X_TLS_NEWCTX`), which the library's one for the process
    /// would otherwise stand for.
    fn new_tls_context(&mut self) -> Result<(), Code>;
    /// Connect and upgrade the connection to TLS (`ldap_start_tls_s`).
    fn start_tls(&mut self) -> StartTls;
    /// Bind simply as `user` with `password`, none for none, the
    /// connection made first if it is not yet (`ldap_simple_bind_s`): the
    /// library's or the server's code.
    fn simple_bind(&mut self, user: Option<&[u8]>, password: Option<&[u8]>) -> Code;
    /// Bind with `mech` and `cred`, none for none (`ldap_sasl_bind_s`):
    /// the code, and the credentials the server answered with, if any.
    fn sasl_bind(&mut self, mech: Mech<'_>, cred: Option<&[u8]>) -> (Code, Option<Vec<u8>>);
    /// What the library or the server said of the last call that failed
    /// (`LDAP_OPT_DIAGNOSTIC_MESSAGE`).
    fn diagnostic(&mut self) -> Option<Vec<u8>>;
    /// Search, waiting for the whole answer (`ldap_search_s`): the entries
    /// if the search was a success, was cut short or found nothing; the
    /// code otherwise.
    fn search_whole(&mut self, search: &Search) -> Result<(Code, Box<dyn Entries + '_>), Code>;
}

/// A session of WinLDAP, as `lib/ldap.c` drives it with
/// `USE_WIN32_LDAP`. It has no timeouts to set: WinLDAP has no
/// `LDAP_OPT_NETWORK_TIMEOUT`.
pub trait WinLdapSession: LocalCalls {
    /// Speak TLS (`LDAP_OPT_SSL` on), the library's answer not looked at,
    /// as C does not.
    fn set_ssl(&mut self);
    /// Accept whatever certificate the peer shows
    /// (`LDAP_OPT_SERVER_CERTIFICATE`, C's `bypass_cert_verify`), the
    /// library's answer not looked at.
    fn accept_any_cert(&mut self);
    /// Bind as `how` says, the connection made first if it is not yet
    /// (`ldap_win_bind`): the library's or the server's code.
    fn bind(&mut self, how: WinBind<'_>) -> Code;
}

/// The entries a search found, read one at a time, and freed when
/// dropped (`ldap_msgfree`).
pub trait Entries {
    /// Move to the next entry, the first the first time
    /// (`ldap_first_entry`, `ldap_next_entry`): whether there is one.
    fn next_entry(&mut self) -> bool;
    /// The entry's name (`ldap_get_dn`).
    fn dn(&mut self) -> Result<&[u8], NoName>;
    /// The entry's next attribute, the first the first time
    /// (`ldap_first_attribute`, `ldap_next_attribute`): its type, and its
    /// values if the library gives any (`ldap_get_values_len`); none past
    /// the last.
    fn next_attribute(&mut self) -> Result<Option<Attribute<'_>>, OutOfMemory>;
}

/// Why an entry has no name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoName {
    /// The library gave none.
    Missing,
    OutOfMemory,
}
