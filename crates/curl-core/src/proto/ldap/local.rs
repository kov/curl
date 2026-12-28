//! LDAP and LDAPS through a library of the kind `lib/ldap.c` drives
//! ([`Local`]): where libldap has no `ldap_init_fd`, as macOS's
//! LDAP.framework has not, or the library is not OpenLDAP's (WinLDAP).
//!
//! The whole exchange is DO's, each call waiting for its answer, as C's
//! `ldap_do` makes it: the library makes a connection of its own to the
//! host and port the transfer's connection reached, binds and searches
//! over it, and each entry found is written as LDIF. The transfer's own
//! connection, which carries nothing, is not kept after.

use std::time::Duration;

use super::{base64, needs_base64};
use crate::auth::creds::{Credentials, Takes};
use crate::auth::sasl::{self, Mechs, Progress, Sasl};
use crate::conn::io::Events;
use crate::conn::{ConnLease, RouteCold};
use crate::deliver::{Directions, Pipeline, Reach};
use crate::error::{ErrorKind, UrlErrorKind, url_error};
use crate::ldap::{
    Answer, Code, Entries, Local, LocalSession, LocalUrl, Mech, NoName, OpenLdapSession, Opened,
    OwnFailure, RequireCert, StartTls, UrlError, Version, WinBind, WinLdapSession,
};
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::multi::timers::TimeLeft;
use crate::options::{CaSetting, TlsOptions, UseSsl};
use crate::proto::login::Talk as _;
use crate::proto::ready::ConnReady;
use crate::proto::{Connect, DoPhase, DoStep, Waiting};
use crate::tls::TlsIdentity;
use crate::trace;
use crate::url::{GetOptions, Part, Url};

/// The first of `tls`'s settings that says which peer to accept and that
/// libldap cannot be given, by its option's name: whatever the peer is
/// checked for, its key; where it is `verified`, what its certificate is
/// checked with beyond a file of authorities. A setting added to
/// `TlsOptions` has to be sorted here.
fn ungivable(tls: &TlsOptions, verified: bool) -> Option<&'static str> {
    let TlsOptions {
        pinned_key,
        ca_blob,
        crl_file,
        issuer_cert,
        issuer_cert_blob,
        verify_status,
        // Given (`ca_file`), or leaving it out trusts fewer peers, not
        // more, or no other.
        ca_file: _,
        ca_path: _,
        ca_cache: _,
        ssl_options: _,
        // How the two speak, not whom to.
        min_version: _,
        max_version: _,
        ciphers: _,
        tls13_ciphers: _,
        curves: _,
        signature_algorithms: _,
        alpn: _,
        session_cache: _,
        engine: _,
        engine_default: _,
        context: _,
        ech: _,
        // Who we are: a server that needs to know refuses us.
        cert: _,
        cert_blob: _,
        cert_type: _,
        key: _,
        key_blob: _,
        key_type: _,
        key_password: _,
    } = tls;
    let set = [
        (pinned_key.is_some(), "CURLOPT_PINNEDPUBLICKEY"),
        (
            verified && matches!(ca_blob, CaSetting::Given(_)),
            "CURLOPT_CAINFO_BLOB",
        ),
        (verified && crl_file.is_some(), "CURLOPT_CRLFILE"),
        (
            verified && (issuer_cert.is_some() || issuer_cert_blob.is_some()),
            "CURLOPT_ISSUERCERT",
        ),
        (*verify_status, "CURLOPT_SSL_VERIFYSTATUS"),
    ];
    set.into_iter().find(|(is, _)| *is).map(|(_, name)| name)
}

/// How long the library's connect may take where the transfer's time has
/// no limit (`ldap_timeout`).
const NETWORK_TIMEOUT: Duration = Duration::from_secs(10);

/// An LDAP transfer over a [`Local`] library.
#[derive(Debug)]
pub(crate) struct Request {
    library: &'static dyn Local,
    pub(in crate::proto) base: crate::proto::base::RequestBase,
    /// The URL, as the transfer names it (`state.url`).
    url_text: Vec<u8>,
    /// The URL's path, as it is encoded (`state.up.path`).
    path: Vec<u8>,
    /// The URL's query, empty where it ends in `?` (`state.up.query`).
    query: Option<Vec<u8>>,
    /// The URL's login options (`state.up.options`), which it logs in by
    /// unless the application gives its own.
    url_options: Option<Vec<u8>>,
}

/// What became of the exchange before the session was let go of: the
/// search's code where it was made, and the entries read.
#[derive(Default)]
struct Ended {
    code: Option<Code>,
    entries: u32,
}

/// What came of a wait for the search's next message, the message let go
/// of.
enum Came {
    /// A message read, or the time up: the search goes on, or is given up.
    Read(Result<(), ErrorKind>),
    /// The library's code for why nothing comes.
    Failed(Code),
    /// The search's end, and how it ended.
    End(Code),
}

impl Request {
    /// A transfer of `url`, `ldaps` if `secured`: its peer and the
    /// credentials its URL and the application give, a `.netrc`'s if asked
    /// for. Nothing is read of the URL until DO, as C has no
    /// `setup_connection` here.
    pub(crate) fn new<H: Host>(
        library: &'static dyn Local,
        url: &Url,
        to: crate::proto::Addressed<'_>,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Request, ErrorKind> {
        let pipeline = Pipeline::new(Reach::Network);
        let mut base = crate::proto::base::RequestBase::new(to, pipeline);
        let takes = Takes::of(Some(base.peer().scheme()));
        let credentials = crate::proto::request_credentials(cx, base.gate(), url, takes)?;
        base.credentials = crate::proto::with_netrc(credentials, base.peer().name(), takes, cx)?;
        let url_text = url.get(Part::Url, GetOptions::NONE).map_err(url_error)?;
        let encoded = GetOptions {
            url_encode: true,
            ..GetOptions::NONE
        };
        let path = url.get(Part::Path, encoded).map_err(url_error)?;
        let with_empty = GetOptions {
            get_empty: true,
            ..GetOptions::NONE
        };
        let query = match url.get(Part::Query, with_empty) {
            Ok(query) => Some(query),
            Err(UrlErrorKind::NoQuery) => None,
            Err(e) => return Err(url_error(e)),
        };
        let decoded = GetOptions {
            url_decode: true,
            ..GetOptions::NONE
        };
        let url_options = match url.get(Part::Options, decoded) {
            Ok(options) => Some(options),
            Err(UrlErrorKind::NoOptions) => None,
            Err(e) => return Err(url_error(e)),
        };
        Ok(Request {
            library,
            base,
            url_text,
            path,
            query,
            url_options,
        })
    }

    /// The whole exchange (`ldap_do`), then what C does at its `quit`
    /// whatever came of it: the entries' count said if there were more,
    /// the session let go of, and the transfer's own connection, with
    /// nothing to carry, closed.
    fn exchange<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let mut ended = Ended::default();
        let mut session = None;
        let result = self.run(cx, lease, &mut session, &mut ended);
        if ended.code == Some(Code::SIZELIMIT_EXCEEDED) {
            let n = ended.entries;
            trace::info(cx, format_args!("There are more than {n} entries"));
        }
        drop(session);
        crate::multi::mstate::xfer_setup(cx, Directions::default());
        lease.get().mark_close();
        result
    }

    fn run<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &ConnLease,
        session: &mut Option<LocalSession>,
        ended: &mut Ended,
    ) -> Result<(), ErrorKind> {
        let library = self.library;
        let (vendor, version) = library.vendor();
        trace::info(
            cx,
            format_args!("LDAP local: LDAP Vendor = {vendor} ; LDAP Version = {version}"),
        );
        trace::info_with(cx, &[b"LDAP local: ", &self.url_text]);
        let limit = time_left(cx)?;
        let mut sasl = None;
        if library.has_sasl() {
            let options = cx.easy().options();
            let mut s = Sasl::new(&super::SASL, options.http.auth.0);
            let login = options.line.login_options.as_deref();
            super::parse_login_options(
                &mut s,
                login.or(self.url_options.as_deref()).unwrap_or_default(),
            )?;
            sasl = (s.preferred() != Mechs::NONE).then_some(s);
        }
        let url = LocalUrl {
            text: &self.url_text,
            path: &self.path,
            query: self.query.as_deref(),
        };
        let search = match library.parse_url(&url) {
            Ok(search) => search,
            // The URL's number named as the library names its codes, as C
            // has it (`ldap_err2string`).
            Err(UrlError(n)) => {
                return Err(trace::fail_with(
                    cx,
                    ErrorKind::UrlMalformat,
                    &[b"Bad LDAP URL: ", library.describe(Code(n))],
                ));
            }
        };
        let conn = lease.conn();
        let Some(remote) = conn.remote() else {
            return Err(ErrorKind::FailedInit);
        };
        let port = remote.inet().map_or(0, |a| a.port());
        let ssl = conn.origin_tls();
        let state = if ssl { "encrypted" } else { "cleartext" };
        trace::info(
            cx,
            format_args!("LDAP local: trying to establish {state} connection"),
        );
        let peer = self.base.peer();
        let made = match library.open(peer.name(), port, ssl) {
            Ok(made) => made,
            Err(Opened::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
            Err(Opened::Refused) => {
                let host = curl_alloc::Lossy(peer.shown());
                return Err(trace::fail(
                    cx,
                    ErrorKind::CouldntConnect,
                    format_args!("LDAP: cannot setup connect to {host}:{port}"),
                ));
            }
        };
        let s = session.insert(made);
        // WinLDAP has no timeouts to set.
        if let LocalSession::OpenLdap(s) = s {
            s.set_network_timeout(limit.unwrap_or(NETWORK_TIMEOUT));
            if let Some(limit) = limit {
                s.set_timeout(limit);
            }
        }
        s.calls().set_version(Version::V3);
        s.calls().set_no_referrals();
        // As the connection was made for it, with the CA file beside it.
        let use_ssl = RouteCold::of(&super::route_of(lease)).use_ssl;
        match s {
            LocalSession::OpenLdap(s) => {
                s.set_max_incoming(super::MAX_INCOMING);
                if ssl {
                    self.secure_openldap(cx, lease, &mut **s)?;
                } else if use_ssl != UseSsl::None {
                    self.start_tls(cx, lease, &mut **s, use_ssl)?;
                }
            }
            LocalSession::Windows(s) if ssl => self.secure_windows(cx, lease, &mut **s)?,
            LocalSession::Windows(_) => {
                if matches!(use_ssl, UseSsl::Control | UseSsl::All) {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::NotBuiltIn,
                        format_args!("LDAP local: explicit TLS not supported"),
                    ));
                }
            }
        }
        match (s, sasl) {
            (LocalSession::OpenLdap(s), Some(sasl)) => self.bind_sasl(cx, &mut **s, sasl)?,
            (s, _) => self.bind(cx, s, ssl)?,
        }
        crate::progress::reset(cx);
        let s = session.as_mut().expect("made above").calls();
        let id = s.search(&search).map_err(|rc| {
            trace::fail_with(
                cx,
                self.mapped(rc, ErrorKind::LdapSearchFailed),
                &[b"LDAP local: ldap_search ", library.describe(rc)],
            )
        })?;
        loop {
            let wait = time_left(cx).inspect_err(|_| s.abandon(id))?;
            let came = match s.answer(id, wait) {
                Answer::Entry(mut entries) => {
                    Came::Read(self.write_entries(cx, &mut *entries, ended))
                }
                Answer::Other => Came::Read(Ok(())),
                Answer::TimedOut => Came::Read(Err(ErrorKind::OperationTimedout)),
                Answer::Failed(rc) => Came::Failed(rc),
                Answer::End(code) => Came::End(code),
            };
            let code = match came {
                Came::Read(Ok(())) => continue,
                Came::Read(Err(kind)) => {
                    s.abandon(id);
                    return Err(kind);
                }
                Came::Failed(rc) => {
                    ended.code = Some(rc);
                    return Err(trace::fail_with(
                        cx,
                        self.mapped(rc, ErrorKind::RecvError),
                        &[b"LDAP remote: ", library.describe(rc)],
                    ));
                }
                Came::End(code) => code,
            };
            ended.code = Some(code);
            cx.report_mut().set_reply_code(code.0);
            if code != Code::SUCCESS && code != Code::SIZELIMIT_EXCEEDED {
                return Err(trace::fail_with(
                    cx,
                    self.mapped(code, ErrorKind::LdapSearchFailed),
                    &[b"LDAP remote: ", library.describe(code)],
                ));
            }
            return Ok(());
        }
    }

    /// Write each of the entries a message holds.
    fn write_entries<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        entries: &mut dyn Entries,
        ended: &mut Ended,
    ) -> Result<(), ErrorKind> {
        let pipeline = &mut self.base.pipeline;
        while entries.next_entry() {
            let wrote = write_entry(entries, &mut |bytes| pipeline.body(cx, bytes));
            match wrote {
                Ok(()) => {}
                Err(Ldif::Write(kind)) => return Err(kind),
                Err(Ldif::NoName) => return Err(ErrorKind::FailedInit),
                Err(Ldif::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
                Err(Ldif::IllegalType) => {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::WeirdServerReply,
                        format_args!("LDAP local: attribute type contains illegal bytes"),
                    ));
                }
            }
            ended.entries += 1;
        }
        Ok(())
    }

    /// Map the codes C maps to their own errors, the library's own among
    /// them, else `otherwise` (`ldap_map_error`).
    fn mapped(&self, code: Code, otherwise: ErrorKind) -> ErrorKind {
        match self.library.own_failure(code) {
            Some(OwnFailure::NoMemory) => ErrorKind::OutOfMemory,
            Some(OwnFailure::ServerDown) => ErrorKind::RecvError,
            Some(OwnFailure::TimedOut) => ErrorKind::OperationTimedout,
            Some(OwnFailure::Flooded) => ErrorKind::TooLarge,
            None => super::map_error(code, otherwise),
        }
    }

    /// Bind with the transfer's login, or as no one (`ldap_do_bind`).
    fn bind<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        s: &mut LocalSession,
        ssl: bool,
    ) -> Result<(), ErrorKind> {
        let secret = self.base.credentials.as_ref().map(|c| c.secret());
        let user = secret.map(|s| s.user());
        let password = secret.map(|s| s.password());
        let auth = cx.easy().options().http.auth.0;
        let bind = |s: &mut LocalSession| match s {
            LocalSession::OpenLdap(s) => s.simple_bind(user, password),
            LocalSession::Windows(s) => s.bind(WinBind::new(user, password, auth)),
        };
        let mut rc = bind(s);
        // A server without version 3 is bound to in version 2.
        if !ssl && rc == Code::PROTOCOL_ERROR {
            s.calls().set_version(Version::V2);
            rc = bind(s);
        }
        cx.report_mut().set_reply_code(rc.0);
        if rc == Code::SUCCESS {
            return Ok(());
        }
        let (call, said): (&[u8], _) = match s {
            LocalSession::OpenLdap(s) => (b"ldap_simple_bind_s", s.diagnostic()),
            LocalSession::Windows(_) => (b"ldap_win_bind", None),
        };
        let otherwise = match secret {
            Some(_) => ErrorKind::LoginDenied,
            None => ErrorKind::LdapCannotBind,
        };
        let colon: &[u8] = if said.is_some() { b": " } else { b"" };
        Err(trace::fail_with(
            cx,
            self.mapped(rc, otherwise),
            &[
                b"LDAP local: bind via ",
                call,
                b" ",
                self.library.describe(rc),
                colon,
                said.as_deref().unwrap_or_default(),
            ],
        ))
    }

    /// Bind by SASL, with the best mechanism the server's root offers and
    /// the login options allow (`ldap_perform_sasl`).
    fn bind_sasl<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        s: &mut dyn OpenLdapSession,
        mut sasl: Sasl,
    ) -> Result<(), ErrorKind> {
        let sasl = &mut sasl;
        match s.search_whole(&super::mechs_search()?) {
            Ok((code, mut entries)) => {
                cx.report_mut().set_reply_code(code.0);
                while entries.next_entry() {
                    while let Some(attr) = entries
                        .next_attribute()
                        .map_err(|_| ErrorKind::OutOfMemory)?
                    {
                        for value in attr.values.into_iter().flatten() {
                            sasl.offers(super::mechanism(value));
                        }
                    }
                }
            }
            Err(rc) => {
                cx.report_mut().set_reply_code(rc.0);
                return Err(self.mapped(rc, ErrorKind::LoginDenied));
            }
        }
        if !self.with_sasl(cx, |sx| sasl.can_authenticate(sx)) {
            return Err(ErrorKind::LoginDenied);
        }
        let mut progress = self.with_sasl(cx, |sx| sasl.start(sx, true));
        if matches!(progress, Ok(Progress::Idle)) {
            self.with_sasl(cx, |sx| sasl.blocked(sx));
        }
        loop {
            let send = match progress.map_err(|e| super::sasl_failed(&mut cx.login_cx(), e))? {
                Progress::Done(_) => return Ok(()),
                Progress::Idle => return Err(ErrorKind::LoginDenied),
                Progress::Sends(send) => send,
            };
            let current = sasl.current().unwrap_or_default().as_bytes();
            let cancels = matches!(send, sasl::Send::Cancel);
            let (code, cred) = match &send {
                sasl::Send::Auth { mech, initial } => {
                    s.sasl_bind(Mech::Sasl(mech.as_bytes()), initial.as_deref())
                }
                sasl::Send::Continue(resp) => s.sasl_bind(Mech::Sasl(current), Some(&resp[..])),
                sasl::Send::Cancel => s.sasl_bind(Mech::Null, None),
            };
            let said = super::sasl_code(code);
            // How a cancel is answered is not looked at.
            let ok = cancels || said != sasl::Code::Other;
            self.with_sasl(cx, |sx| sasl.sent(sx, ok));
            if !cancels {
                cx.report_mut().set_reply_code(code.0);
            }
            if !ok {
                return Err(self.mapped(code, ErrorKind::LoginDenied));
            }
            // A challenge the server did not give
            // (`ldap_sasl_get_message`).
            if said == sasl::Code::Continue && sasl.wants_challenge() && cred.is_none() {
                return Err(ErrorKind::WeirdServerReply);
            }
            let message = cred.unwrap_or_default();
            progress = self.with_sasl(cx, |sx| sasl.step(sx, said, &message));
        }
    }

    /// Run `f` with what SASL's steps read: the transfer's credentials and
    /// what its options say of its login.
    fn with_sasl<H: Host, R>(
        &self,
        cx: &mut StepCx<'_, H>,
        f: impl FnOnce(&mut sasl::Ctx<'_>) -> R,
    ) -> R {
        let options = cx.easy().options();
        let (sasl_ir, delegation) = (options.line.sasl_ir, options.login.delegation);
        let mut cx = cx.login_cx();
        let libraries = cx.libraries();
        let mut random = |out: &mut [u8]| libraries.random(out).map_err(|_| ());
        let mut say = |to: sasl::Say, args: core::fmt::Arguments<'_>| match to {
            sasl::Say::Debug => cx.debug_info(args),
            sasl::Say::Info => cx.info(args),
        };
        f(&mut sasl::Ctx {
            creds: self.base.credentials.as_ref().map(Credentials::secret),
            sasl_ir,
            host: self.base.peer().name(),
            port: self.base.peer().port(),
            random: &mut random,
            security: libraries.security,
            delegation,
            said: &mut say,
        })
    }

    /// Upgrade OpenLDAP's session to TLS, the peer checked as the
    /// connection's TLS settings say; declined by the server, the exchange
    /// goes on in the clear if TLS is only tried (`ldap_do_starttls`). A
    /// handshake that failed, or a peer that did not verify, ends it: the
    /// login does not go to who could not show who it is.
    fn start_tls<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        lease: &ConnLease,
        s: &mut dyn OpenLdapSession,
        use_ssl: UseSsl,
    ) -> Result<(), ErrorKind> {
        let identity = lease
            .conn()
            .net_route()
            .and_then(|route| route.upgrade().map(|t| &**t));
        self.refuse_ungivable(cx, identity)?;
        let tls = &cx.easy().options().tls;
        let require = if identity.map_or(tls.verify_peer, |i| i.verify_peer) {
            if let Some(ca) = identity.and_then(|i| i.ca_file()) {
                self.give_ca_file(cx, s, ca)?;
            }
            RequireCert::Demand
        } else {
            RequireCert::Never
        };
        self.give_require_cert(cx, s, require)?;
        self.give_tls_context(cx, s)?;
        let started = s.start_tls();
        let (StartTls::Declined(rc) | StartTls::Failed(rc)) = started else {
            cx.report_mut().set_reply_code(Code::SUCCESS.0);
            return Ok(());
        };
        cx.report_mut().set_reply_code(rc.0);
        if matches!(started, StartTls::Declined(_)) && use_ssl == UseSsl::Try {
            return Ok(());
        }
        Err(trace::fail_with(
            cx,
            self.mapped(rc, ErrorKind::UseSslFailed),
            &[b"LDAP local: StartTLS failed: ", self.library.describe(rc)],
        ))
    }

    /// Set OpenLDAP's session to speak TLS from the start, checking the
    /// peer as the connection's TLS settings say, by its options
    /// (`ldap_do`'s `ldap_ssl` with `LDAP_OPT_X_TLS`).
    fn secure_openldap<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        lease: &ConnLease,
        s: &mut dyn OpenLdapSession,
    ) -> Result<(), ErrorKind> {
        let library = self.library;
        let identity = lease
            .conn()
            .net_route()
            .and_then(|route| route.start_tls().map(|t| &**t));
        self.refuse_ungivable(cx, identity)?;
        let tls = &cx.easy().options().tls;
        let verify_peer = identity.map_or(tls.verify_peer, |i| i.verify_peer);
        let require = if verify_peer {
            // OpenLDAP's library reads PEM files alone.
            let cert_type = identity.map_or(tls.options.cert_type.as_deref(), |i| {
                i.options.cert_type.as_deref()
            });
            if cert_type.is_some_and(|t| !t.eq_ignore_ascii_case(b"PEM")) {
                return Err(trace::fail(
                    cx,
                    ErrorKind::SslCertproblem,
                    format_args!("LDAP local: ERROR OpenLDAP only supports PEM cert-type"),
                ));
            }
            let Some(ca) = identity.and_then(|i| i.ca_file()) else {
                return Err(trace::fail(
                    cx,
                    ErrorKind::SslCertproblem,
                    format_args!("LDAP local: ERROR PEM CA cert not set"),
                ));
            };
            trace::info_with(cx, &[b"LDAP local: using PEM CA cert: ", ca]);
            self.give_ca_file(cx, s, ca)?;
            RequireCert::Demand
        } else {
            RequireCert::Never
        };
        self.give_require_cert(cx, s, require)?;
        if let Err(rc) = s.set_tls_hard() {
            return Err(trace::fail_with(
                cx,
                ErrorKind::SslCertproblem,
                &[
                    b"LDAP local: ERROR setting SSL/TLS mode: ",
                    library.describe(rc),
                ],
            ));
        }
        self.give_tls_context(cx, s)
    }

    /// Fail if the peer is to be accepted by a setting libldap has no way
    /// to be given: it would connect without it, and be given the login.
    fn refuse_ungivable<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        identity: Option<&TlsIdentity>,
    ) -> Result<(), ErrorKind> {
        let tls = &cx.easy().options().tls;
        let refused = match identity {
            Some(i) => ungivable(&i.options, i.verify_peer),
            None => ungivable(&tls.options, tls.verify_peer),
        };
        match refused {
            None => Ok(()),
            Some(option) => Err(trace::fail(
                cx,
                ErrorKind::NotBuiltIn,
                format_args!("LDAP local: {option} is not supported by the LDAP library"),
            )),
        }
    }

    /// Have the library trust the certificates in the file `ca`.
    fn give_ca_file<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        s: &mut dyn OpenLdapSession,
        ca: &[u8],
    ) -> Result<(), ErrorKind> {
        let given = s.set_ca_file(ca);
        self.given(cx, given, b"LDAP local: ERROR setting PEM CA cert: ")
    }

    fn give_require_cert<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        s: &mut dyn OpenLdapSession,
        require: RequireCert,
    ) -> Result<(), ErrorKind> {
        let given = s.set_require_cert(require);
        let error = b"LDAP local: ERROR setting cert verify mode: ";
        self.given(cx, given, error)
    }

    /// Have the library make a TLS context of the options given it.
    fn give_tls_context<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        s: &mut dyn OpenLdapSession,
    ) -> Result<(), ErrorKind> {
        let given = s.new_tls_context();
        self.given(cx, given, b"LDAP local: ERROR creating TLS context: ")
    }

    /// A TLS setting the library refused fails the transfer, `error` said
    /// before the library's words for why.
    fn given<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        given: Result<(), Code>,
        error: &[u8],
    ) -> Result<(), ErrorKind> {
        given.map_err(|rc| {
            let why = [error, self.library.describe(rc)];
            trace::fail_with(cx, ErrorKind::SslCertproblem, &why)
        })
    }

    /// Set WinLDAP's session to speak TLS, the system's store checking
    /// the peer unless it is not to be checked (`ldap_do`'s `ldap_ssl`
    /// with `USE_WIN32_LDAP`); it cannot check the name alone.
    fn secure_windows<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        lease: &ConnLease,
        s: &mut dyn WinLdapSession,
    ) -> Result<(), ErrorKind> {
        let identity = lease
            .conn()
            .net_route()
            .and_then(|route| route.start_tls().map(|t| &**t));
        s.set_ssl();
        let tls = &cx.easy().options().tls;
        let verify_peer = identity.map_or(tls.verify_peer, |i| i.verify_peer);
        let verify_host = identity.map_or(tls.verify_host, |i| i.verify_host);
        if !verify_peer {
            if verify_host {
                return Err(trace::fail(
                    cx,
                    ErrorKind::NotBuiltIn,
                    format_args!(
                        "LDAP local: host verification cannot be enabled when peer \
                         verification is disabled for Windows native LDAP"
                    ),
                ));
            }
            s.accept_any_cert();
        }
        Ok(())
    }
}

/// Why an entry was not written whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ldif {
    /// A write failed.
    Write(ErrorKind),
    /// The library gave the entry no name.
    NoName,
    /// An attribute's type is not safe in LDIF, which has no base64 form
    /// for one: it would let the server write lines of its own.
    IllegalType,
    OutOfMemory,
}

/// Write the entry `entries` is at as `lib/ldap.c` writes LDIF, a write
/// for each of C's: its name, then each attribute's values, each on a
/// line of its own and in base64 where binary or not safe as they are,
/// and a blank line after each attribute, and after the entry.
pub(crate) fn write_entry(
    entries: &mut dyn Entries,
    write: &mut dyn FnMut(&[u8]) -> Result<(), ErrorKind>,
) -> Result<(), Ldif> {
    let mut w = |bytes: &[u8]| write(bytes).map_err(Ldif::Write);
    let b64 = |bytes: &[u8]| base64(bytes).map_err(|_| Ldif::OutOfMemory);
    let name = entries.dn().map_err(|e| match e {
        NoName::Missing => Ldif::NoName,
        NoName::OutOfMemory => Ldif::OutOfMemory,
    })?;
    if needs_base64(name) {
        // A name with a line break would start lines of its own.
        let encoded = b64(name)?;
        w(b"DN:: ")?;
        w(&encoded)?;
    } else {
        w(b"DN: ")?;
        w(name)?;
    }
    w(b"\n")?;
    loop {
        let next = entries.next_attribute().map_err(|_| Ldif::OutOfMemory)?;
        let Some(attr) = next else { break };
        // Values the library could not read are none, and the attribute
        // only ends its line (`ldap_get_values_len`'s NULL).
        if let Some(values) = attr.values {
            if needs_base64(attr.name) {
                return Err(Ldif::IllegalType);
            }
            let binary = attr.name.len() > 7
                && attr.name[attr.name.len() - 7..].eq_ignore_ascii_case(b";binary");
            for value in values {
                w(b"\t")?;
                w(attr.name)?;
                w(b":")?;
                if binary || needs_base64(value) {
                    // An empty value is no base64 at all.
                    let encoded = if value.is_empty() {
                        Vec::new()
                    } else {
                        b64(value)?
                    };
                    w(b": ")?;
                    if !encoded.is_empty() {
                        w(&encoded)?;
                    }
                } else {
                    w(b" ")?;
                    w(value)?;
                }
                w(b"\n")?;
            }
        }
        w(b"\n")?;
    }
    w(b"\n")
}

/// How long the library may wait: what is left of the transfer's time
/// now, none for no limit; a time that is up fails (`ldap_do_timeout`).
fn time_left<H: Host>(cx: &StepCx<'_, H>) -> Result<Option<Duration>, ErrorKind> {
    match cx.time_left_at(cx.clock_now()) {
        TimeLeft::Unlimited => Ok(None),
        TimeLeft::Remaining(left) => Ok(Some(left)),
        TimeLeft::Expired(_) => Err(ErrorKind::OperationTimedout),
    }
}

impl crate::proto::Phases for Request {
    /// `lib/ldap.c` has no connect of its own; `ldaps:`'s TLS is the
    /// connection's.
    fn connect<H: Host>(
        &mut self,
        _: &mut StepCx<'_, H>,
        _: &mut ConnLease,
    ) -> Result<Connect, ErrorKind> {
        Ok(Connect::Done(ConnReady::no_login()))
    }

    fn make<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        asked: DoPhase,
    ) -> Result<DoStep, ErrorKind> {
        match asked {
            DoPhase::Do => {
                self.exchange(cx, lease)?;
                Ok(DoStep::Did)
            }
            DoPhase::Doing | DoPhase::More => unreachable!("LDAP's DO is done at once"),
        }
    }

    fn waits(&self, phase: Waiting, _: Option<&crate::conn::line::LineConn>) -> Events {
        phase.c_default()
    }
}

#[cfg(test)]
mod tests;
