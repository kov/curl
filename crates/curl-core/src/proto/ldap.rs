//! LDAP and LDAPS through an LDAP library (`lib/openldap.c`): the URL's
//! search, sent once the connection is bound, and each entry the server
//! answers with written as LDIF, as C writes it.
//!
//! The library does the protocol: the connection's state is its session,
//! which reads and writes through the connection's layers
//! ([`crate::ldap::Wire`]), whatever they are. A connection
//! binds as it connects, simply, by SASL where a mechanism is asked for,
//! or not at all; over `ldap:` it may first be upgraded to TLS
//! (STARTTLS).

use curl_alloc::{TryArc, TryVec as _};

use super::login::{LoginCx, Talk};
use super::ready::{ConnReady, Skipped};
use super::{Connect, DoPhase, DoStep, Finish, ProtoStep, Waiting};
use crate::auth::creds::{Credentials, Takes};
use crate::auth::sasl::{self, Mechs, Progress, Sasl, SaslError};
use crate::components::Component;
use crate::conn::io::{Events, Sent};
use crate::conn::layer::LayerCx;
use crate::conn::line::LineConn;
use crate::conn::mux::Carrier;
use crate::conn::{ConnLease, RecvFailed, RouteCold};
use crate::deliver::{self, Pause, Pipeline, Reach};
use crate::error::{AGAIN_NUMBER, ErrorKind, UrlErrorKind, url_error};
use crate::ldap::{
    Code, Kind, Ldap, LdapLibrary, Mech, Message, MsgId, Scope, Search, Session, SessionFailed,
    UrlError, Version, Wire,
};
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::options::UseSsl;
use crate::trace;
use crate::url::{GetOptions, Part, Url};

/// The largest message the library reads (`LBER_SB_OPT_SET_MAX_INCOMING`):
/// it allocates up to this much for one, and with no limit could fail to.
const MAX_INCOMING: usize = 256 * 1024;

/// LDAP's SASL (`saslldap`): a mechanism only where one is asked for, and
/// the messages as they are, in the binds' credentials.
static SASL: sasl::Params = sasl::Params {
    service: "ldap",
    max_ir: 0,
    default: Mechs::NONE,
    base64: false,
};

/// The library's words for each of its URL errors, from
/// `LDAP_URL_SUCCESS` on (`url_errs`).
const URL_ERRORS: [&str; 11] = [
    "success",
    "out of memory",
    "bad parameter",
    "unrecognized scheme",
    "unbalanced delimiter",
    "bad URL",
    "bad host or port",
    "bad or missing attributes",
    "bad or missing scope",
    "bad or missing filter",
    "bad or missing extensions",
];

/// An LDAP transfer: its search, and where reading the answer is.
#[derive(Debug)]
pub(crate) struct Request {
    /// The library its handle has.
    library: &'static dyn Ldap,
    pub(super) base: super::base::RequestBase,
    /// The URL, as the transfer names it (`state.url`).
    url_text: Vec<u8>,
    /// The search it names.
    search: Search,
    /// The URL's login options (`state.up.options`), which the
    /// connection logs in by unless the application gives its own.
    url_options: Option<Vec<u8>>,
    /// The search under way, until its result is read (`lr->msgid`).
    msgid: Option<MsgId>,
    /// The entries read (`lr->nument`).
    entries: u32,
    /// The answer is being read.
    receiving: bool,
}

/// Where a connection's set-up is (`ldapstate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Stop,
    /// STARTTLS sent.
    StartTls,
    /// STARTTLS's handshake under way.
    Tls,
    /// The SASL mechanisms asked for.
    Mechs,
    /// A SASL bind's answer awaited.
    Sasl,
    /// A simple bind's answer awaited.
    Bind,
    /// The same, in protocol version 2.
    BindV2,
}

impl State {
    /// Its name, as C's debug build says it.
    fn name(self) -> &'static str {
        match self {
            State::Stop => "STOP",
            State::StartTls => "STARTTLS",
            State::Tls => "TLS",
            State::Mechs => "MECHS",
            State::Sasl => "SASL",
            State::Bind => "BIND",
            State::BindV2 => "BINDV2",
        }
    }
}

/// A connection's LDAP state (C's `ldapconninfo`): the library's session,
/// where its set-up is, and the message it awaits.
#[derive(Debug)]
pub(crate) struct LdapConn {
    session: Box<dyn Session>,
    state: State,
    /// The message set-up awaits the answer to (`li->msgid`).
    msgid: Option<MsgId>,
    sasl: Sasl,
    /// The proof of its bind, from the bind's end until the connect takes
    /// it.
    ready: Option<ConnReady>,
}

impl LdapConn {
    /// Unbind, through the connection's layers (`oldap_disconnect`): said whether the
    /// connection is dead or not, as C's ignores it.
    pub(crate) fn goodbye(&mut self, cx: &mut dyn LayerCx, below: Carrier<'_>) {
        let mut wire = ConnWire { cx, carrier: below };
        self.session.unbind(&mut wire);
    }
}

/// The connection's layers, as a session reads and writes them, each
/// traced (`oldap_cfio`'s `ldapsb_cfio_read`, `ldapsb_cfio_write` and
/// `ldapsb_cfio_ctrl`).
struct ConnWire<'a, 'c> {
    cx: &'a mut dyn LayerCx,
    carrier: Carrier<'c>,
}

impl ConnWire<'_, '_> {
    fn trace(&mut self, line: core::fmt::Arguments<'_>) {
        if let Some(trace) = self.cx.trace() {
            trace.line(Component::Ldap, line);
        }
    }

    /// What a `call` of `len` bytes came to, by C's number for it.
    fn said(&mut self, call: &str, len: usize, (code, n): (u16, usize)) {
        self.trace(format_args!("cfio, {call}(len={len}) -> {code}, {n}"));
    }
}

impl Wire for ConnWire<'_, '_> {
    fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.carrier.recv_into(self.cx, buf);
        let came = match &read {
            Ok(Some(n)) => (0, *n),
            Ok(None) => (AGAIN_NUMBER, 0),
            Err(RecvFailed::Os(_)) => (ErrorKind::RecvError.number(), 0),
            Err(RecvFailed::OutOfMemory) => (ErrorKind::OutOfMemory.number(), 0),
        };
        self.said("recv", buf.len(), came);
        match read {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Err(std::io::ErrorKind::WouldBlock.into()),
            Err(RecvFailed::Os(e)) => Err(e),
            Err(RecvFailed::OutOfMemory) => Err(std::io::ErrorKind::OutOfMemory.into()),
        }
    }

    fn send(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let sent = self.carrier.send(self.cx, bytes);
        let went = match &sent {
            Ok(Sent::Bytes(n)) => (0, n.get()),
            Ok(Sent::WouldBlock) => (AGAIN_NUMBER, 0),
            Err(_) => (ErrorKind::SendError.number(), 0),
        };
        self.said("send", bytes.len(), went);
        match sent? {
            Sent::Bytes(n) => Ok(n.get()),
            Sent::WouldBlock => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }

    fn ready(&mut self) -> bool {
        use crate::conn::part::Lower as _;
        let pending = self.carrier.reborrow().data_pending();
        let ready = pending || self.carrier.ready_now(Events::IN);
        let said = match (ready, pending) {
            (true, true) => "yes (pending)",
            (true, false) => "yes",
            (false, _) => "no",
        };
        self.trace(format_args!("cfio, data_ready: {said}"));
        ready
    }
}

/// The rare part of the connection's route, which holds what it is set
/// up and logs in with.
fn route_of(lease: &ConnLease) -> Option<TryArc<RouteCold>> {
    lease.conn().net_route().and_then(|r| r.cold.clone())
}

/// The connection's LDAP state, and the connection under it.
fn ldap_of(lease: &mut ConnLease) -> (&mut LdapConn, Carrier<'_>) {
    match lease.get().line_mut() {
        Some((LineConn::Ldap(lc), carrier)) => (lc, carrier),
        _ => unreachable!("an LDAP transfer's connection keeps LDAP's state"),
    }
}

/// Map the codes C maps to their own errors, else `otherwise`
/// (`oldap_map_error`).
fn map_error(code: Code, otherwise: ErrorKind) -> ErrorKind {
    match code {
        Code::NO_MEMORY => ErrorKind::OutOfMemory,
        Code::INVALID_CREDENTIALS => ErrorKind::LoginDenied,
        Code::PROTOCOL_ERROR => ErrorKind::UnsupportedProtocol,
        Code::INSUFFICIENT_ACCESS => ErrorKind::RemoteAccessDenied,
        _ => otherwise,
    }
}

/// Whether LDIF must give `s` in base64 (`oldap_str_needs_base64`): it
/// is not RFC 2849's SAFE-STRING, starting with `:` or `<` or a blank,
/// ending with a blank, or holding a byte that does not print.
pub(crate) fn needs_base64(s: &[u8]) -> bool {
    let blank = |b: u8| b == b' ' || b == b'\t';
    match (s.first(), s.last()) {
        (Some(&first), Some(&last)) => {
            first == b':'
                || first == b'<'
                || blank(first)
                || blank(last)
                || s.iter().any(|&b| !(0x20..0x7f).contains(&b))
        }
        _ => false,
    }
}

/// `bytes` in base64.
fn base64(bytes: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    let mut out = Vec::new();
    crate::base64::encode(bytes, &mut out).map_err(|_| ErrorKind::OutOfMemory)?;
    Ok(out)
}

/// What a protocol's write of one entry came to.
type Wrote = Result<(), ErrorKind>;

/// Why an entry was not written whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ldif {
    /// A write failed.
    Write(ErrorKind),
    /// The entry's name could not be read.
    Name,
    /// An attribute's type is not safe in LDIF, which has no base64 form
    /// for one: it would let the server write lines of its own.
    IllegalType,
    OutOfMemory,
}

/// Write one piece of an entry, as C's `client_write`: `prefix`, its last
/// blank dropped before an empty value or none, `value` if any, then
/// `suffix` if any, each a write of its own, empty or not.
fn piece(
    write: &mut dyn FnMut(&[u8]) -> Wrote,
    prefix: &[u8],
    value: Option<&[u8]>,
    suffix: Option<&[u8]>,
) -> Result<(), Ldif> {
    let mut prefix = prefix;
    if value.is_none_or(<[u8]>::is_empty) && prefix.last() == Some(&b' ') {
        prefix = &prefix[..prefix.len() - 1];
    }
    write(prefix).map_err(Ldif::Write)?;
    if let Some(value) = value {
        write(value).map_err(Ldif::Write)?;
    }
    if let Some(suffix) = suffix {
        write(suffix).map_err(Ldif::Write)?;
    }
    Ok(())
}

/// Write the entry `msg` is as LDIF (RFC 2849) into `write`: its name,
/// then each attribute's values, in base64 where they are binary or not
/// safe as they are, a blank line after each attribute and after the
/// entry (`oldap_recv`'s `LDAP_RES_SEARCH_ENTRY`).
pub(crate) fn ldif(
    msg: &mut dyn Message,
    write: &mut dyn FnMut(&[u8]) -> Wrote,
) -> Result<(), Ldif> {
    let b64 = |bytes: &[u8]| base64(bytes).map_err(|_| Ldif::OutOfMemory);
    let dn = msg.dn().map_err(|_| Ldif::Name)?;
    if needs_base64(dn) {
        // A name with a line break would start lines of its own.
        piece(write, b"DN:: ", Some(&b64(dn)?), Some(b"\n"))?;
    } else {
        piece(write, b"DN: ", Some(dn), Some(b"\n"))?;
    }
    loop {
        let next = msg.next_attribute().map_err(|_| Ldif::OutOfMemory)?;
        let Some(attr) = next else { break };
        if needs_base64(attr.name) {
            return Err(Ldif::IllegalType);
        }
        let Some(values) = attr.values else {
            piece(write, b"\t", Some(attr.name), Some(b":\n"))?;
            continue;
        };
        let binary = attr.name.len() > 7
            && attr.name[attr.name.len() - 7..].eq_ignore_ascii_case(b";binary");
        for value in values {
            piece(write, b"\t", Some(attr.name), Some(b":"))?;
            if binary || needs_base64(value) {
                // An empty value is none at all.
                let encoded = if value.is_empty() {
                    None
                } else {
                    Some(b64(value)?)
                };
                piece(write, b": ", encoded.as_deref(), Some(b"\n"))?;
            } else {
                piece(write, b" ", Some(value), Some(b"\n"))?;
            }
        }
        piece(write, b"\n", None, None)?;
    }
    piece(write, b"\n", None, None)
}

/// What a message read in the answer was.
enum Read {
    /// The search's result: its code and words, or why they could not be
    /// read.
    Result(Result<(Code, Option<Vec<u8>>), Code>),
    /// An entry, written.
    Entry(Wrote),
    Referral,
    Other,
}

impl Request {
    /// A transfer of `url`, `ldaps` if `secured`: its peer, the credentials
    /// its URL and the application give, a `.netrc`'s if asked for, and
    /// the search its URL names, which the library must read
    /// (`oldap_setup_connection`).
    pub(crate) fn new<H: Host>(
        url: &Url,
        to: super::Addressed<'_>,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Request, ErrorKind> {
        let Some(LdapLibrary::Fd(library)) = cx.easy().libraries().ldap else {
            return Err(ErrorKind::UnsupportedProtocol);
        };
        let pipeline = Pipeline::new(Reach::Network);
        let mut base = super::base::RequestBase::new(to, pipeline);
        let takes = Takes::of(Some(base.peer().scheme()));
        let credentials = super::request_credentials(cx, base.gate(), url, takes)?;
        base.credentials = super::with_netrc(credentials, base.peer().name(), takes, cx)?;
        cx.mark_now(crate::report::Timer::PostQueue);
        let url_text = url.get(Part::Url, GetOptions::NONE).map_err(url_error)?;
        let decoded = GetOptions {
            url_decode: true,
            ..GetOptions::NONE
        };
        let url_options = match url.get(Part::Options, decoded) {
            Ok(options) => Some(options),
            Err(UrlErrorKind::NoOptions) => None,
            Err(e) => return Err(url_error(e)),
        };
        // The library reads URLs with credentials or options badly, so
        // C refuses them unread (`oldap_url_parse`).
        let from_url = base
            .credentials
            .as_ref()
            .is_some_and(Credentials::given_in_url);
        let parsed = if from_url || url_options.is_some() {
            Err(UrlError::BAD_URL)
        } else {
            library.parse_url(&url_text)
        };
        let search = match parsed {
            Ok(search) => search,
            Err(e) => {
                let kind = if e == UrlError::MEM {
                    ErrorKind::OutOfMemory
                } else {
                    ErrorKind::UrlMalformat
                };
                let said = usize::try_from(e.0)
                    .ok()
                    .and_then(|i| URL_ERRORS.get(i))
                    .unwrap_or(&"url parsing problem");
                return Err(trace::fail(cx, kind, format_args!("LDAP local: {said}")));
            }
        };
        Ok(Request {
            base,
            library,
            url_text,
            search,
            url_options,
            msgid: None,
            entries: 0,
            receiving: false,
        })
    }

    /// The URL's login options, which its route takes.
    pub(crate) fn take_url_options(&mut self) -> Option<Vec<u8>> {
        self.url_options.take()
    }

    /// Its credentials, which its route takes: a connection binds with
    /// them once (`conn->creds`).
    pub(crate) fn take_login(&mut self) -> Option<Credentials> {
        self.base.credentials.take()
    }

    /// The answer is read once the search is sent (`Curl_xfer_setup_recv`).
    pub(crate) fn exchanges(&self) -> bool {
        true
    }

    /// While the answer is read, its socket; the multi takes it out
    /// while receiving is paused.
    pub(crate) fn interest(&self, _: Pause) -> Events {
        if self.receiving {
            Events::IN
        } else {
            Events::NONE
        }
    }

    /// The set-up over, as `ready` proves.
    fn bound<H: Host>(cx: &mut LoginCx<'_, '_, H>, lc: &mut LdapConn, ready: ConnReady) {
        lc.ready = Some(ready);
        Self::to(cx, lc, State::Stop);
    }

    /// Move the state on, said as C's debug build says it (`oldap_state`).
    fn to<H: Host>(cx: &mut LoginCx<'_, '_, H>, lc: &mut LdapConn, state: State) {
        if lc.state != state && cfg!(feature = "debug-hooks") {
            cx.of(
                Component::Ldap,
                format_args!("state change from {} to {}", lc.state.name(), state.name()),
            );
        }
        lc.state = state;
    }

    /// The connection's LDAP state, made the first time, and its set-up
    /// begun (`oldap_connect`): the session, set to version 3, no
    /// referrals and the largest message; then STARTTLS or the bind.
    fn connect_first<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let library = self.library;
        let route = route_of(lease);
        let setup = RouteCold::of(&route).login_setup();
        let mut sasl = Sasl::new(&SASL, setup.mechs);
        parse_login_options(&mut sasl, RouteCold::of(&route).login_options())?;
        let scheme = self.base.peer().scheme();
        let host = if self.base.peer().ipv6() {
            self.base.peer().shown()
        } else {
            self.base.peer().name()
        };
        // Over TLS the library's scheme is `ldap`, or it might think of
        // making TLS itself.
        let over_tls = lease.get().carrier().over_tls();
        let named = if over_tls { "ldap" } else { scheme.name() };
        let mut hosturl = Vec::new();
        let port = curl_alloc::try_format(format_args!(":{}", self.base.peer().port()))
            .map_err(|_| ErrorKind::OutOfMemory)?;
        let oom = |_| ErrorKind::OutOfMemory;
        hosturl
            .try_extend_from_slice(named.as_bytes())
            .map_err(oom)?;
        hosturl.try_extend_from_slice(b"://").map_err(oom)?;
        hosturl.try_extend_from_slice(host).map_err(oom)?;
        hosturl
            .try_extend_from_slice(port.as_bytes())
            .map_err(oom)?;
        let carrier = lease.get().carrier();
        let Some(socket) = carrier.stream_socket() else {
            return Err(ErrorKind::CouldntConnect);
        };
        let made = library.session(socket.descriptor(), scheme.name().as_bytes(), &hosturl);
        let mut session = match made {
            Err(SessionFailed::NoSocket) => return Err(ErrorKind::CouldntConnect),
            Err(SessionFailed::NoWire) => {
                return Err(cx.fail(
                    ErrorKind::FailedInit,
                    format_args!("error adding provider sockbuf"),
                ));
            }
            Err(SessionFailed::Library(code)) => {
                return Err(cx.fail_with(
                    ErrorKind::CouldntConnect,
                    &[
                        b"LDAP local: Cannot connect to ",
                        &hosturl,
                        b", ",
                        library.describe(code),
                    ],
                ));
            }
            Ok(session) => session,
        };
        // Version 3 first, no referrals chased.
        session.set_version(Version::V3);
        session.set_no_referrals();
        if session.set_max_incoming(MAX_INCOMING).is_err() {
            return Err(cx.fail(
                ErrorKind::FailedInit,
                format_args!("error setting receive limit on openldap's sockbuf"),
            ));
        }
        let lc = LdapConn {
            session,
            state: State::Stop,
            msgid: None,
            sasl,
            ready: None,
        };
        let line = curl_alloc::try_box(LineConn::Ldap(lc)).map_err(|_| ErrorKind::OutOfMemory)?;
        lease.get().put_line(line);
        let use_ssl = RouteCold::of(&route).use_ssl;
        // The connection's TLS is made before the protocol connects: there
        // is none to start.
        if use_ssl != UseSsl::None && !over_tls {
            let started = self.perform_starttls(cx, lease);
            if started.is_ok() || use_ssl != UseSsl::Try {
                return started;
            }
        }
        self.login(cx, lease)
    }

    /// Ask for the SASL mechanisms where one is asked for, else bind
    /// simply: even where version 3 needs no bind, to find a server
    /// without version 3.
    fn login<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let (lc, _) = ldap_of(lease);
        if lc.sasl.preferred() != Mechs::NONE {
            return self.perform_mechs(cx, lease);
        }
        self.perform_bind(cx, lease, State::Bind)
    }

    /// Ask the server's root for the SASL mechanisms it supports
    /// (`oldap_perform_mechs`).
    fn perform_mechs<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let search = mechs_search()?;
        let (lc, carrier) = ldap_of(lease);
        let mut wire = ConnWire {
            cx: &mut *cx,
            carrier,
        };
        let id = lc
            .session
            .search(&mut wire, &search)
            .map_err(|code| map_error(code, ErrorKind::LoginDenied))?;
        lc.msgid = Some(id);
        Self::to(cx, lc, State::Mechs);
        Ok(())
    }

    /// Run `f` on the connection's SASL with what its steps read: the
    /// connection's credentials and what its route says of its login.
    fn with_sasl<H: Host, R>(
        &self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
        f: impl FnOnce(&mut Sasl, &mut sasl::Ctx<'_>) -> R,
    ) -> R {
        let cold = route_of(lease);
        let route = RouteCold::of(&cold);
        let login = route.login.as_ref();
        let (lc, _) = ldap_of(lease);
        let sasl_ir = route.login_setup().sasl_ir;
        let delegation = route.delegation;
        let libraries = cx.libraries();
        let mut random = |out: &mut [u8]| libraries.random(out).map_err(|_| ());
        let mut say = |to: sasl::Say, args: core::fmt::Arguments<'_>| match to {
            sasl::Say::Debug => cx.debug_info(args),
            sasl::Say::Info => cx.info(args),
        };
        let mut sx = sasl::Ctx {
            creds: login.map(Credentials::secret),
            sasl_ir,
            host: self.base.peer().name(),
            port: self.base.peer().port(),
            random: &mut random,
            security: libraries.security,
            delegation,
            said: &mut say,
        };
        f(&mut lc.sasl, &mut sx)
    }

    /// Start the SASL bind with the best mechanism both ends allow, its
    /// initial response always sent (`oldap_perform_sasl`).
    fn perform_sasl<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let progress = self.with_sasl(cx, lease, |sasl, sx| sasl.start(sx, true));
        let mut sends = false;
        let result = match progress {
            Err(e) => Err(sasl_failed(cx, e)),
            Ok(Progress::Sends(send)) => {
                sends = true;
                self.sasl_send(cx, lease, send)
            }
            Ok(Progress::Idle | Progress::Done(_)) => Ok(()),
        };
        let (lc, _) = ldap_of(lease);
        Self::to(cx, lc, State::Sasl);
        result?;
        if !sends {
            self.with_sasl(cx, lease, |sasl, sx| sasl.blocked(sx));
            return Err(ErrorKind::LoginDenied);
        }
        Ok(())
    }

    /// Send what SASL asks, as a bind of its own (`oldap_perform_auth`,
    /// `oldap_continue_auth`, `oldap_cancel_auth`), and tell it whether it
    /// went.
    fn sasl_send<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
        send: sasl::Send,
    ) -> Result<(), ErrorKind> {
        let (lc, carrier) = ldap_of(lease);
        let current = lc.sasl.current().unwrap_or_default();
        let (mech, cred) = match &send {
            sasl::Send::Auth { mech, initial } => (Mech::Sasl(mech.as_bytes()), initial.as_deref()),
            sasl::Send::Continue(resp) => (Mech::Sasl(current.as_bytes()), Some(&resp[..])),
            sasl::Send::Cancel => (Mech::Null, None),
        };
        let mut wire = ConnWire {
            cx: &mut *cx,
            carrier,
        };
        let sent = lc.session.bind(&mut wire, None, mech, cred);
        if let Ok(id) = sent {
            lc.msgid = Some(id);
        }
        let ok = sent.is_ok();
        self.with_sasl(cx, lease, |sasl, sx| sasl.sent(sx, ok));
        sent.map(|_| ())
            .map_err(|code| map_error(code, ErrorKind::LdapCannotBind))
    }

    /// Start TLS over the connection, or move its handshake on
    /// (`Curl_conn_connect`): whether it is done. C stays in STARTTLS
    /// meanwhile and reads the handshake's bytes as LDAP.
    fn upgrade<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<bool, ErrorKind> {
        let upgrade = lease.conn().net_route().and_then(|r| r.upgrade().cloned());
        let Some(identity) = upgrade else {
            return Err(ErrorKind::NotBuiltIn);
        };
        let in_place = crate::multi::state::tls::InPlace::of(lease.conn());
        let mut carrier = lease.get().carrier();
        // Timed, and said established, once done, as C's connect of the
        // chain does.
        let shaken = cx.upgrade(&mut carrier, &identity, self.base.peer(), &in_place)?;
        let (lc, _) = ldap_of(lease);
        Self::to(cx, lc, State::Tls);
        Ok(shaken == crate::tls::Handshake::Done)
    }

    /// Send STARTTLS (`oldap_perform_starttls`).
    fn perform_starttls<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let (lc, carrier) = ldap_of(lease);
        let mut wire = ConnWire {
            cx: &mut *cx,
            carrier,
        };
        let id = lc
            .session
            .start_tls(&mut wire)
            .map_err(|code| map_error(code, ErrorKind::UseSslFailed))?;
        lc.msgid = Some(id);
        Self::to(cx, lc, State::StartTls);
        Ok(())
    }

    /// Send a simple bind as the connection's user, with its password, or
    /// anonymously, and go to `state` (`oldap_perform_bind`).
    fn perform_bind<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
        state: State,
    ) -> Result<(), ErrorKind> {
        let cold = lease.conn().net_route().and_then(|r| r.cold.clone());
        let login = cold.as_deref().and_then(|c| c.login.as_ref());
        // The transfer's credentials (`state.creds`) tell a failed bind.
        let has_login = login.is_some();
        let secret = login.map(Credentials::secret);
        let (dn, password) = match &secret {
            Some(s) => (Some(s.user()), s.password()),
            None => (None, &[][..]),
        };
        // C passes the password as the C string it is.
        let password = c_string(password);
        let (lc, carrier) = ldap_of(lease);
        let mut wire = ConnWire {
            cx: &mut *cx,
            carrier,
        };
        let sent = lc
            .session
            .bind(&mut wire, dn.map(c_string), Mech::Simple, Some(password));
        let id = sent.map_err(|code| {
            let otherwise = if has_login {
                ErrorKind::LoginDenied
            } else {
                ErrorKind::LdapCannotBind
            };
            map_error(code, otherwise)
        })?;
        lc.msgid = Some(id);
        Self::to(cx, lc, state);
        Ok(())
    }

    /// Move the set-up on as the connection lets it now
    /// (`oldap_connecting`): whether it is done.
    fn connecting<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<bool, ErrorKind> {
        let result = self.connecting_step(cx, lease);
        let (lc, carrier) = ldap_of(lease);
        if result.is_err()
            && let Some(id) = lc.msgid.take()
        {
            let mut wire = ConnWire {
                cx: &mut *cx,
                carrier,
            };
            lc.session.abandon(&mut wire, id);
        }
        result
    }

    fn connecting_step<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
    ) -> Result<bool, ErrorKind> {
        let library = self.library;
        let use_ssl = RouteCold::of(&route_of(lease)).use_ssl;
        let (lc, _) = ldap_of(lease);
        let state = lc.state;
        // The answer to the last message: its kind, its code, a bind's
        // credentials and an entry's mechanisms.
        let mut code = Code::SUCCESS;
        let mut kind = Kind::Other(0);
        let mut servercred = None;
        let mut offered = None;
        if state != State::Tls {
            let (lc, carrier) = ldap_of(lease);
            let id = lc.msgid.unwrap_or(MsgId(0));
            let mut wire = ConnWire {
                cx: &mut *cx,
                carrier,
            };
            // What C reads of the message: its kind, its code, a bind's
            // answer, and the mechanisms an entry offers.
            // The connection's own TLS is on: what allows a bind in
            // version 2 where TLS is asked for.
            let tls_on = wire.carrier.over_tls();
            let read = match lc.session.result(&mut wire, id) {
                Ok(None) => None,
                Ok(Some(mut msg)) => {
                    let kind = msg.kind();
                    let parsed = msg.result();
                    let bound = match state {
                        State::Bind | State::BindV2 | State::Sasl => Some(msg.bind_result()),
                        _ => None,
                    };
                    if state == State::Mechs && kind == Kind::SearchEntry {
                        offered = Some(mechanisms(&mut *msg));
                    }
                    Some(Ok((kind, parsed, bound)))
                }
                Err(rc) => Some(Err(rc)),
            };
            let (read_kind, parsed, bound) = match read {
                None => return Ok(false),
                Some(Ok(read)) => read,
                Some(Err(rc)) => {
                    lc.msgid = None;
                    return Err(cx.fail_with(
                        map_error(rc, ErrorKind::CouldntConnect),
                        &[b"LDAP local: connecting ldap_result ", library.describe(rc)],
                    ));
                }
            };
            kind = read_kind;
            if !matches!(kind, Kind::SearchEntry | Kind::SearchReference) {
                lc.msgid = None;
            }
            match parsed {
                Err(rc) => code = rc,
                Ok((c, _)) => {
                    code = c;
                    cx.report_mut().set_reply_code(c.0);
                }
            }
            // A server without version 3 is bound to in version 2.
            if code == Code::PROTOCOL_ERROR
                && state != State::BindV2
                && (tls_on || use_ssl <= UseSsl::Try)
                && lc.sasl.preferred() == Mechs::NONE
            {
                lc.session.set_version(Version::V2);
                self.perform_bind(cx, lease, State::BindV2)?;
                return Ok(false);
            }
            // A simple bind's answer is read only where it succeeded.
            let bound = if state == State::Sasl {
                servercred = bound;
                None
            } else {
                bound.filter(|_| code == Code::SUCCESS)
            };
            if let Some(Err(rc)) = bound {
                return Err(cx.fail_with(
                    map_error(rc, ErrorKind::LdapCannotBind),
                    &[
                        b"LDAP local: bind ldap_parse_sasl_bind_result ",
                        library.describe(rc),
                    ],
                ));
            }
        }
        match state {
            State::StartTls => {
                if code != Code::SUCCESS {
                    if use_ssl != UseSsl::Try {
                        return Err(map_error(code, ErrorKind::UseSslFailed));
                    }
                    self.login(cx, lease)?;
                } else {
                    self.tls(cx, lease, code)?;
                }
            }
            State::Tls => self.tls(cx, lease, code)?,
            State::Bind | State::BindV2 => {
                if code != Code::SUCCESS {
                    return Err(map_error(code, ErrorKind::LdapCannotBind));
                }
                let (lc, _) = ldap_of(lease);
                Self::bound(cx, lc, ConnReady::accepted());
            }
            State::Mechs => self.mechs_answer(cx, lease, kind, code, offered)?,
            State::Sasl => {
                let servercred = servercred.expect("a SASL bind's answer is read");
                self.sasl_answer(cx, lease, code, servercred)?;
            }
            State::Stop => return Err(ErrorKind::CouldntConnect),
        }
        let (lc, _) = ldap_of(lease);
        Ok(lc.state == State::Stop)
    }

    /// The answer to the question for mechanisms: an entry's, which the
    /// server offers, then the search's end, after which SASL starts if
    /// there is anything to log in with (`oldap_state_mechs_resp`).
    fn mechs_answer<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
        kind: Kind,
        code: Code,
        offered: Option<Result<Mechs, Code>>,
    ) -> Result<(), ErrorKind> {
        match kind {
            Kind::SearchEntry => {
                if code != Code::SUCCESS && code != Code::NO_RESULTS_RETURNED {
                    return Err(ErrorKind::LoginDenied);
                }
                let mechs = offered
                    .expect("an entry's mechanisms are read")
                    .map_err(|rc| map_error(rc, ErrorKind::BadContentEncoding))?;
                let (lc, _) = ldap_of(lease);
                lc.sasl.offers(mechs);
                Ok(())
            }
            Kind::SearchResult => match code {
                Code::SIZELIMIT_EXCEEDED | Code::SUCCESS | Code::NO_RESULTS_RETURNED => {
                    if code == Code::SIZELIMIT_EXCEEDED {
                        cx.info(format_args!("Too many authentication mechanisms"));
                    }
                    if self.with_sasl(cx, lease, |sasl, sx| sasl.can_authenticate(sx)) {
                        self.perform_sasl(cx, lease)
                    } else {
                        Err(ErrorKind::LoginDenied)
                    }
                }
                _ => Err(map_error(code, ErrorKind::LoginDenied)),
            },
            _ => Ok(()),
        }
    }

    /// The answer to a SASL bind: the exchange taken on with the server's
    /// credentials (`oldap_state_sasl_resp`).
    fn sasl_answer<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
        code: Code,
        servercred: Result<Option<Vec<u8>>, Code>,
    ) -> Result<(), ErrorKind> {
        let library = self.library;
        let servercred = match servercred {
            Ok(cred) => cred,
            Err(rc) => {
                return Err(cx.fail_with(
                    map_error(rc, ErrorKind::LoginDenied),
                    &[b"LDAP local: sasl ldap_parse_result ", library.describe(rc)],
                ));
            }
        };
        let (lc, _) = ldap_of(lease);
        let said = sasl_code(code);
        // A challenge the server did not give (`oldap_get_message`).
        if said == sasl::Code::Continue && lc.sasl.wants_challenge() && servercred.is_none() {
            return Err(ErrorKind::WeirdServerReply);
        }
        let message = servercred.unwrap_or_default();
        let progress = self.with_sasl(cx, lease, |sasl, sx| sasl.step(sx, said, &message));
        match progress.map_err(|e| sasl_failed(cx, e))? {
            Progress::Done(authenticated) => {
                let (lc, _) = ldap_of(lease);
                Self::bound(cx, lc, ConnReady::authenticated(authenticated));
                Ok(())
            }
            Progress::Idle => Err(cx.fail(
                ErrorKind::LoginDenied,
                format_args!("Authentication cancelled"),
            )),
            Progress::Sends(send) => self.sasl_send(cx, lease, send),
        }
    }

    /// STARTTLS's handshake, moved on; once done, bound if the connection
    /// has credentials, else set up, as version 3 needs no bind
    /// (`OLDAP_TLS`).
    fn tls<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        lease: &mut ConnLease,
        code: Code,
    ) -> Result<(), ErrorKind> {
        let done = self
            .upgrade(cx, lease)
            .map_err(|_| map_error(code, ErrorKind::UseSslFailed))?;
        if !done {
            return Ok(());
        }
        let (lc, _) = ldap_of(lease);
        if lc.sasl.preferred() != Mechs::NONE {
            return self.perform_mechs(cx, lease);
        }
        let logs_in = lease
            .conn()
            .net_route()
            .and_then(|r| r.cold.as_deref())
            .is_some_and(|c| c.login.is_some());
        if logs_in {
            return self.perform_bind(cx, lease, State::Bind);
        }
        let (lc, _) = ldap_of(lease);
        Self::bound(cx, lc, ConnReady::without_login(Skipped::NoCredentials));
        Ok(())
    }

    /// Send the search (`oldap_do`).
    fn perform_search<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        trace::info_with(cx, &[b"LDAP local: ", &self.url_text]);
        let library = self.library;
        let (lc, carrier) = ldap_of(lease);
        let mut wire = ConnWire {
            cx: &mut *cx,
            carrier,
        };
        let sent = lc.session.search(&mut wire, &self.search);
        let id = sent.map_err(|rc| {
            trace::fail_with(
                cx,
                ErrorKind::LdapSearchFailed,
                &[b"LDAP local: ldap_search_ext ", library.describe(rc)],
            )
        })?;
        self.msgid = Some(id);
        self.entries = 0;
        self.receiving = true;
        // The answer is all there is to move (`Curl_xfer_setup_recv`).
        let ways = deliver::Directions {
            recv: true,
            send: false,
        };
        crate::multi::mstate::xfer_setup(cx, ways);
        Ok(())
    }

    /// Read the answer as the connection lets it now: an entry a step, as
    /// C's receive returns after each (`oldap_recv`).
    pub(crate) fn step<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<ProtoStep, ErrorKind> {
        if !self.receiving {
            return Ok(ProtoStep::Done);
        }
        if cx.pause().recv_paused() {
            return Ok(ProtoStep::Blocked);
        }
        let read = self.read(cx, lease);
        if let Err(e) = read {
            let code = e.number();
            trace::debug_info(cx, format_args!("sendrecv_dl() -> {code}"));
        }
        read
    }

    fn read<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<ProtoStep, ErrorKind> {
        let library = self.library;
        let id = self.msgid.unwrap_or(MsgId(0));
        let len = cx.easy().options().limits.buffer_size.get();
        trace::of(
            cx,
            Component::Ldap,
            format_args!("conn->do_recv(len={len})"),
        );
        let (lc, carrier) = ldap_of(lease);
        let mut wire = ConnWire {
            cx: &mut *cx,
            carrier,
        };
        // What C reads of the message, and an entry written.
        let read = match lc.session.result(&mut wire, id) {
            Ok(None) => return Ok(ProtoStep::Blocked),
            Err(rc) => Err(rc),
            Ok(Some(mut msg)) => Ok(match msg.kind() {
                Kind::SearchResult => Read::Result(msg.result()),
                Kind::SearchEntry => {
                    self.entries += 1;
                    Read::Entry(self.write_entry(cx, &mut *msg))
                }
                Kind::SearchReference => Read::Referral,
                _ => Read::Other,
            }),
        };
        let read = match read {
            Ok(read) => read,
            Err(rc) => {
                return Err(trace::fail_with(
                    cx,
                    ErrorKind::RecvError,
                    &[b"LDAP local: search ldap_result ", library.describe(rc)],
                ));
            }
        };
        match read {
            Read::Result(parsed) => {
                self.msgid = None;
                let (code, info) = match parsed {
                    Ok(read) => read,
                    Err(rc) => {
                        return Err(trace::fail_with(
                            cx,
                            ErrorKind::LdapSearchFailed,
                            &[
                                b"LDAP local: search ldap_parse_result ",
                                library.describe(rc),
                            ],
                        ));
                    }
                };
                cx.report_mut().set_reply_code(code.0);
                match code {
                    Code::SIZELIMIT_EXCEEDED => {
                        let n = self.entries;
                        trace::info(cx, format_args!("There are more than {n} entries"));
                    }
                    Code::SUCCESS => {}
                    _ => {
                        return Err(trace::fail_with(
                            cx,
                            ErrorKind::LdapSearchFailed,
                            &[
                                b"LDAP remote: search failed ",
                                library.describe(code),
                                b" ",
                                info.as_deref().unwrap_or_default(),
                            ],
                        ));
                    }
                }
                self.end(cx)
            }
            Read::Entry(wrote) => {
                wrote?;
                Ok(self.reads_on(cx, lease))
            }
            // A referral, which is not followed: what comes next is read
            // when it comes, as after an entry.
            Read::Referral => Ok(self.reads_on(cx, lease)),
            // Any other message ends the answer, as nothing it read.
            Read::Other => self.end(cx),
        }
    }

    /// More of the answer is to come: the socket is waited on, unless
    /// bytes wait where a poll cannot see them (`data_pending`).
    fn reads_on<H: Host>(&self, cx: &mut StepCx<'_, H>, lease: &mut ConnLease) -> ProtoStep {
        if !lease.get().data_pending() {
            return ProtoStep::Blocked;
        }
        crate::multi::mstate::trace(
            cx,
            format_args!("sendrecv_dl() no EAGAIN/pending data, mark as dirty"),
        );
        ProtoStep::AtReadLimit
    }

    /// The answer is all read (`sendrecv_dl`'s end).
    fn end<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<ProtoStep, ErrorKind> {
        trace::debug_info(cx, format_args!("sendrecv_dl: we are done"));
        let ended = self.base.pipeline.end(cx);
        deliver::write_resp(cx, 0, true, ended);
        self.receiving = false;
        ended.map(|()| ProtoStep::Done)
    }

    /// Write an entry as LDIF through the pipeline, a write for each of
    /// C's (`client_write`'s parts).
    fn write_entry<H: Host>(&mut self, cx: &mut StepCx<'_, H>, msg: &mut dyn Message) -> Wrote {
        let pipeline = &mut self.base.pipeline;
        let wrote = ldif(msg, &mut |bytes| pipeline.body(cx, bytes));
        match wrote {
            Ok(()) => Ok(()),
            Err(Ldif::Write(kind)) => Err(kind),
            Err(Ldif::Name) => Err(ErrorKind::RecvError),
            Err(Ldif::OutOfMemory) => Err(ErrorKind::OutOfMemory),
            Err(Ldif::IllegalType) => Err(trace::fail(
                cx,
                ErrorKind::WeirdServerReply,
                format_args!("LDAP local: attribute type contains illegal bytes"),
            )),
        }
    }

    /// The request is over (`oldap_done`): a search still under way is
    /// given up. It ends well whatever the request's result, which stands
    /// as the transfer's, so the request's end is said and the last
    /// progress pass made, as C's are.
    pub(crate) fn done<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Finish {
        self.receiving = false;
        if let Some(id) = self.msgid.take()
            && lease.conn().keeps_line()
        {
            let (lc, carrier) = ldap_of(lease);
            let mut wire = ConnWire {
                cx: &mut *cx,
                carrier,
            };
            lc.session.abandon(&mut wire, id);
        }
        Finish::Done(Ok(()))
    }
}

/// The bytes of `s` up to any NUL, as C's string would stop there.
fn c_string(s: &[u8]) -> &[u8] {
    s.iter().position(|&b| b == 0).map_or(s, |n| &s[..n])
}

/// Read the login options (`oldap_parse_login_options`): `AUTH=` and a
/// SASL mechanism, `*` for any; any other, or a mechanism unknown, is a
/// syntax error.
pub(crate) fn parse_login_options(sasl: &mut Sasl, mut options: &[u8]) -> Result<(), ErrorKind> {
    while !options.is_empty() {
        let key = options;
        let eq = options
            .iter()
            .position(|&b| b == b'=')
            .unwrap_or(options.len());
        let end = options[eq..]
            .iter()
            .position(|&b| b == b';')
            .map_or(options.len(), |p| eq + p);
        let value = &options[(eq + 1).min(end)..end];
        if !(key.len() >= 5 && key[..5].eq_ignore_ascii_case(b"AUTH=")) || !sasl.url_auth(value) {
            return Err(ErrorKind::SetoptOptionSyntax);
        }
        options = &options[end..];
        if let [b';', rest @ ..] = options {
            options = rest;
        }
    }
    Ok(())
}

/// The search of the server's root for the SASL mechanisms it supports
/// (`supportedSASLMechanisms`).
fn mechs_search() -> Result<Search, ErrorKind> {
    let oom = |_| ErrorKind::OutOfMemory;
    let mut attrs = Vec::new();
    let mut attr = Vec::new();
    attr.try_extend_from_slice(b"supportedSASLMechanisms")
        .map_err(oom)?;
    attrs.try_push(attr).map_err(oom)?;
    let mut filter = Vec::new();
    filter
        .try_extend_from_slice(b"(objectclass=*)")
        .map_err(oom)?;
    Ok(Search {
        dn: Some(Vec::new()),
        scope: Scope::Base,
        filter: Some(filter),
        attrs: Some(attrs),
    })
}

/// The SASL mechanism `value` names, if it is one's name whole.
fn mechanism(value: &[u8]) -> Mechs {
    match sasl::decode_mech(value) {
        Some((mech, n)) if n == value.len() => mech,
        _ => Mechs::NONE,
    }
}

/// What `code`, a SASL bind's answer, says of the exchange.
fn sasl_code(code: Code) -> sasl::Code {
    match code {
        Code::SASL_BIND_IN_PROGRESS => sasl::Code::Continue,
        Code::SUCCESS => sasl::Code::Final,
        _ => sasl::Code::Other,
    }
}

/// The SASL mechanisms an entry of the server's root offers, each value
/// one only if it is one's name whole; the library's code if the entry
/// could not be read.
fn mechanisms(msg: &mut dyn Message) -> Result<Mechs, Code> {
    msg.dn()?;
    let mut offered = Mechs::NONE;
    while let Ok(Some(attr)) = msg.next_attribute() {
        for value in attr.values.into_iter().flatten() {
            offered = offered.or(mechanism(value));
        }
    }
    Ok(offered)
}

/// What a failed SASL step comes to.
fn sasl_failed<H: Host>(cx: &mut LoginCx<'_, '_, H>, e: SaslError) -> ErrorKind {
    match e {
        SaslError::Denied => ErrorKind::LoginDenied,
        SaslError::OutOfMemory => ErrorKind::OutOfMemory,
        SaslError::Random => cx.fail(ErrorKind::FailedInit, format_args!("no random bytes")),
        SaslError::NoAuthInfo => cx.fail(
            ErrorKind::AuthError,
            format_args!("SSPI: could not get auth info"),
        ),
        SaslError::AuthError => ErrorKind::AuthError,
    }
}

impl super::Phases for Request {
    /// Make the session and start its set-up, then move it on
    /// (`oldap_connect`, `oldap_connecting`).
    fn connect<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Connect, ErrorKind> {
        if !lease.conn().keeps_line() {
            self.connect_first(&mut cx.login_cx(), lease)?;
            return Ok(Connect::Waiting);
        }
        let stopped = self.connecting(&mut cx.login_cx(), lease)?;
        Ok(Connect::once_logged_in(
            stopped,
            &mut ldap_of(lease).0.ready,
        ))
    }

    fn make<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        asked: DoPhase,
    ) -> Result<DoStep, ErrorKind> {
        match asked {
            DoPhase::Do => {
                self.perform_search(cx, lease)?;
                Ok(DoStep::Did)
            }
            DoPhase::Doing | DoPhase::More => unreachable!("LDAP's DO is done at once"),
        }
    }

    fn waits(&self, phase: Waiting, _: Option<&crate::conn::line::LineConn>) -> Events {
        phase.c_default()
    }
}

pub(crate) mod local;

#[cfg(test)]
mod tests;
