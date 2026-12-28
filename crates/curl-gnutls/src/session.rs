//! One connection's GnuTLS (`lib/vtls/gtls.c`): its session made at the
//! handshake's first step as C makes it (`gtls_connect_step1`,
//! `Curl_gtls_ctx_init`, `gtls_client_init`), resuming one the cache
//! kept, the handshake (`cf_gtls_handshake`), the peer checked
//! (`gtls_verifyserver`), then the records both ways (`gtls_recv`,
//! `gtls_send`) and the goodbye (`gtls_shutdown`); early data sent in a
//! handshake put off for it (`gtls_send_earlydata`). A QUIC connection's
//! session is made here too, as `Curl_gtls_ctx_init` makes it for QUIC's
//! transport, and driven by the QUIC library (`quic.rs`).

use std::ffi::CStr;
use std::io;
use std::num::NonZeroUsize;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryArc, TryVec as _};
use curl_core::conn::io::Recv;
use curl_core::error::ErrorKind;
use curl_core::options::TlsMaxVersion;
use curl_core::time::Instant;
use curl_core::tls::{
    Alpn, BindingNotes, Chosen, Deferred, Expiry, Farewell, Goodbye, On, RecvFailed, SendFailed,
    ShakeWait, Shaken, SharedKeyLog, Shook, TlsCx, TlsIdentity, TlsIo, TlsNative, TlsPeer, TlsSent,
    TlsSession, TlsShared, TlsTicket, TlsWait, Took,
};

use crate::library::{
    self, AGAIN, Call, Creds as _, Format, Gnutls, IoResult, Rc, Reach, Session as _, as_c,
    c_string, strerror,
};
use crate::sys;
use crate::trust;
use crate::verify;
use curl_core::tls::x509::RevocationLists;
use curl_core::tls::{Checked, Text};

/// What the library says of a session that allows no early data, and of
/// one it cannot tell (gnutls/gnutls#1619).
const EARLY_UNKNOWN: usize = 0xFFFF_FFFF;

/// The most bytes one TLS record carries, and so one send by GnuTLS.
const RECORD_MOST: usize = 16384;

/// How far a session's handshake has come (`connecting_state`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// Nothing made yet: the session is made at the first step.
    Init,
    /// The handshake runs.
    Handshake,
    /// The handshake is done; the peer is to be checked.
    Check,
    /// The peer is checked, as `Checked` says.
    Done(Checked),
}

impl Step {
    fn done(&self) -> bool {
        matches!(self, Step::Done(_))
    }
}

/// Where a handshake put off for early data is (`earlydata_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Early {
    /// None put off, or it waits for its early data.
    None,
    /// Handing it to the library, this much handed.
    Sending(usize),
    /// Handed, the handshake going on.
    Sent,
    /// The handshake is done, the peer taking the early data or not.
    Over { accepted: bool },
}

/// One connection's GnuTLS, through the library `G`.
pub(crate) struct Session<G: Gnutls> {
    pub(crate) lib: &'static G,
    // Dropped in this order: the library's session, which points at its
    // credentials, before them.
    pub(crate) gs: Option<G::Session>,
    creds: Option<TryArc<G::Creds>>,
    /// When the credentials were made (`shared_creds->time`).
    made: Option<Instant>,
    /// The revocation lists loaded with the anchors.
    pub(crate) lists: RevocationLists,
    /// The credentials' anchors are set up (`trust_setup`).
    pub(crate) trust_ready: bool,
    /// How long the last session ticket the peer sent is good for, if it
    /// said (`Call::life`).
    life: Option<Duration>,
    pub(crate) identity: TryArc<TlsIdentity>,
    /// What the library keeps for the multi, until the trust is set up.
    shared: Option<TlsShared>,
    pub(crate) names: Names,
    /// The protocols offered, and the one the session resumed restricts
    /// the offer to (`Curl_alpn_restrict_to`).
    alpn: Alpn,
    restricted: Option<Chosen>,
    step: Step,
    waits: TlsWait,
    /// How much of the last send GnuTLS may hold in a record not sent
    /// whole, or 0: it does not say.
    held: usize,
    /// The goodbye was sent (`sent_shutdown`), and it is over or failed
    /// (the filter's `shutdown`).
    sent_shutdown: bool,
    shut: bool,
    pub(crate) keylog: Option<SharedKeyLog>,
    /// The transfer may send early data.
    early_data: bool,
    /// The session is a QUIC connection's.
    quic: bool,
    /// The session the cache kept that a QUIC session resumes, allowing
    /// the early data the library says, if the transfer may send it
    /// (`cf_ngtcp2_on_session_reuse`'s `earlydata_max`).
    pub(crate) quic_early: Option<TlsTicket>,
    /// The QUIC library said whether early data goes under `quic_early`,
    /// and the offer is made.
    pub(crate) quic_decided: bool,
    /// The handshake is put off for early data (`ssl_connection_deferred`).
    deferred: Option<Deferred>,
    early: Early,
    /// What ALPN agreed (`connssl->negotiated.alpn`).
    negotiated: Option<Chosen>,
}

impl<G: Gnutls> Session<G> {
    /// A session for one connection to `peer`, nothing of the library's
    /// made yet.
    pub(crate) fn new(
        lib: &'static G,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        alpn: Alpn,
        shared: &TlsShared,
        keylog: Option<SharedKeyLog>,
    ) -> Result<Session<G>, ErrorKind> {
        let names = Names::of(peer).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        Ok(Session {
            lib,
            gs: None,
            creds: None,
            made: None,
            lists: RevocationLists::default(),
            trust_ready: false,
            life: None,
            identity: identity.clone(),
            shared: Some(shared.clone()),
            names,
            alpn,
            restricted: None,
            step: Step::Init,
            waits: TlsWait::Nothing,
            held: 0,
            sent_shutdown: false,
            shut: false,
            keylog,
            early_data: peer.early_data,
            quic: false,
            quic_early: None,
            quic_decided: false,
            deferred: None,
            early: Early::None,
            negotiated: None,
        })
    }

    /// A session for one QUIC connection to `peer`, offering HTTP/3,
    /// nothing of the library's made yet.
    pub(crate) fn new_quic(
        lib: &'static G,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        shared: &TlsShared,
        keylog: Option<SharedKeyLog>,
    ) -> Result<Session<G>, ErrorKind> {
        let mut s = Session::new(lib, identity, peer, Alpn::H3, shared, keylog)?;
        s.quic = true;
        Ok(s)
    }

    /// Set the trust up outside a call into the library
    /// (`Curl_gtls_client_trust_setup`).
    pub(crate) fn trust_setup(&mut self, io: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        let gs = self.gs.as_mut().expect("made at the first step");
        let creds = self.creds.as_mut().expect("made with the session");
        let made = self.made.expect("made with the credentials");
        let mut set = |c: &G::Creds| gs.credentials(c);
        self.lists = trust::setup(
            self.lib,
            &self.identity,
            self.shared.as_ref(),
            creds,
            made,
            io,
            &mut set,
        )?;
        self.trust_ready = true;
        // Not needed past the trust: the connection does not keep the
        // multi's state alive, wherever it goes.
        self.shared = None;
        Ok(())
    }

    /// Run `op`, a call into the library on the session, with its
    /// callbacks reaching `io`: what the last read or write below came to
    /// after it.
    fn call<R>(
        &mut self,
        io: &mut TlsIo<'_>,
        op: impl FnOnce(&mut G::Session, &mut Call<'_, '_, G::Creds>) -> R,
    ) -> (R, IoResult) {
        let Session {
            lib,
            gs,
            creds,
            made,
            lists,
            trust_ready,
            life,
            identity,
            shared,
            keylog,
            negotiated,
            ..
        } = self;
        let lib = *lib;
        let gs = gs.as_mut().expect("made at the first step");
        let creds = creds.as_mut().expect("made with the session");
        let made = made.expect("made with the credentials");
        let shared = shared.as_ref();
        let mut setup = |cx: &mut TlsCx<'_>, set: library::SetCreds<'_, G::Creds>| {
            *lists = trust::setup(lib, identity, shared, creds, made, cx, set)?;
            Ok(())
        };
        let keylog = keylog
            .as_deref()
            .filter(|l| curl_core::tls::KeyLog::enabled(l));
        let mut call = Call {
            io: Reach::Stream(io),
            io_result: IoResult::Ok,
            trust: Some(&mut setup),
            trust_ready: *trust_ready,
            life: *life,
            keylog,
            alpn: *negotiated,
            quic_params: None,
        };
        let r = op(gs, &mut call);
        let (ready, result) = (call.trust_ready, call.io_result);
        *trust_ready = ready;
        *life = call.life;
        if ready {
            self.shared = None;
        }
        (r, result)
    }

    /// Make the session (`gtls_connect_step1`).
    fn step1(&mut self, io: &mut TlsIo<'_>) -> Result<(), ErrorKind> {
        let given = io.take_given_session();
        let mut setup = false;
        if let Some(ticket) = given {
            setup = self.apply_session(io, &ticket)?;
            if setup {
                io.trace(format_args!("applied SSL session from control connection"));
            }
        }
        let mut taken = None;
        let o = &self.identity.options;
        if !setup && o.session_cache {
            taken = io.take_session();
            if let Some(ticket) = taken.as_ref() {
                match self.apply_session(io, ticket) {
                    Ok(s) => setup = s,
                    Err(kind) => {
                        io.return_session(taken);
                        return Err(kind);
                    }
                }
            }
        }
        let made = if setup {
            Ok(())
        } else {
            self.client_init(io, 0)
        };
        let made = made.and_then(|()| self.finish_init(io));
        io.return_session(taken);
        made?;
        if self.deferred.is_none()
            && let Some(offer) = self.alpn.offer()
        {
            io.info(format_args!("ALPN: curl offers {offer}"));
        }
        self.gs.as_mut().expect("made above").hook();
        Ok(())
    }

    /// What follows the session's making in `Curl_gtls_ctx_init`: the key
    /// log, and the ALPN offer, which under a QUIC ticket for early data
    /// waits for the QUIC library's word (`quic_early_decided`).
    pub(crate) fn finish_init(&mut self, io: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        let gs = self.gs.as_mut().expect("made by the client's init");
        // Opened unless it is, by whichever library asks first
        // (`Curl_tls_keylog_open`).
        if let Some(log) = self.keylog.as_deref() {
            log.open();
            if log.enabled() {
                gs.log_keys();
            }
        }
        if self.quic_early.is_some() {
            return Ok(());
        }
        self.offer_alpn(io)
    }

    /// The QUIC library said whether early data goes under the ticket it
    /// was handed (`quic_early`), once it took the ticket's transport
    /// parameters: where it does, only the ticket's protocol is offered
    /// (`Curl_alpn_restrict_to` after `sess_reuse_cb`); then the offer is
    /// made.
    pub(crate) fn quic_early_decided(
        &mut self,
        io: &mut TlsCx<'_>,
        early: bool,
    ) -> Result<(), ErrorKind> {
        assert!(!self.quic_decided, "told once");
        let ticket = self
            .quic_early
            .as_ref()
            .expect("told only under a ticket resumed for early data");
        self.quic_decided = true;
        if early {
            let chosen = ticket
                .chosen()
                .expect("early data goes under a ticket made for h3");
            self.restricted = Some(chosen);
        }
        self.offer_alpn(io)
    }

    /// The ALPN offer: what the transfer offers, or the protocol the
    /// session resumed restricts it to (`gnutls_alpn_set_protocols`,
    /// which adds to an offer made before: made once).
    fn offer_alpn(&mut self, io: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        let gs = self.gs.as_mut().expect("made by the client's init");
        // At most the offer's names, the most any offer has.
        let mut names: [&[u8]; 4] = [b""; 4];
        let protocols = match self.restricted {
            Some(c) => {
                names[0] = c.name().as_bytes();
                &names[..1]
            }
            None => {
                let mut n = 0;
                for name in self.alpn.names() {
                    *names.get_mut(n).expect("an offer has few names") = name;
                    n += 1;
                }
                &names[..n]
            }
        };
        if !protocols.is_empty() && gs.alpn(protocols) != 0 {
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!("failed setting ALPN"),
            ));
        }
        Ok(())
    }

    /// Make the session resuming `ticket`, if the transfer offers what it
    /// agreed (`gtls_apply_session`): whether it was made.
    pub(crate) fn apply_session(
        &mut self,
        io: &mut TlsCx<'_>,
        ticket: &TlsTicket,
    ) -> Result<bool, ErrorKind> {
        let offered = match ticket.alpn_name() {
            None => true,
            Some(_) => ticket.chosen().is_some_and(|c| self.alpn.offers(c)),
        };
        let Some(data) = ticket.ticket().filter(|_| offered) else {
            return Ok(false);
        };
        self.client_init(io, ticket.earlydata_max)?;
        let gs = self.gs.as_mut().expect("made above");
        if gs.set_data(data) < 0 {
            io.info(format_args!(
                "SSL session not accepted by GnuTLS, continuing without"
            ));
            return Ok(true);
        }
        let alpn = ticket.alpn_name().unwrap_or(b"-");
        io.info_with(&[b"SSL reusing session with ALPN '", alpn, b"'"]);
        if self.quic {
            // Over QUIC the QUIC library decides on early data, from what
            // the library says the session allows (`cf_ngtcp2_on_session_reuse`).
            if self.early_data && ticket.alpn_name().is_some() {
                let mut kept = TlsTicket::new(
                    Vec::new(),
                    ticket.version,
                    ticket.chosen(),
                    gs.max_early_data(),
                    Expiry::NotSaid,
                );
                let mut params = Vec::new();
                params
                    .try_extend_from_slice(&ticket.quic_params)
                    .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                kept = kept.with_quic_params(params);
                self.quic_early = Some(kept);
            }
            return Ok(true);
        }
        if self.early_data && ticket.chosen().is_some() {
            // `gtls_on_session_reuse`: what the library says the session
            // allows, which it cannot tell from none.
            let most = gs.max_early_data();
            let most = NonZeroUsize::new(most).filter(|&n| n.get() != EARLY_UNKNOWN);
            self.deferred = Deferred::decide(io, self.alpn, ticket, most);
            if let Some(d) = self.deferred {
                self.negotiated = Some(d.alpn);
                self.restricted = Some(d.alpn);
            }
        }
        Ok(true)
    }

    /// Make the library's credentials and session (`gtls_client_init`),
    /// for a session the cache kept allowing `early_max` bytes of early
    /// data, if any.
    pub(crate) fn client_init(
        &mut self,
        io: &mut TlsCx<'_>,
        early_max: usize,
    ) -> Result<(), ErrorKind> {
        let lib = self.lib;
        let creds = lib.creds().map_err(|rc| {
            io.fail(
                ErrorKind::SslConnectError,
                format_args!(
                    "gnutls_certificate_allocate_credentials() failed: {}",
                    strerror(lib, rc)
                ),
            )
        })?;
        let creds = TryArc::try_new(creds).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        self.creds = Some(creds);
        self.made = Some(io.now());
        io.verified(0);
        let mut flags = sys::GNUTLS_CLIENT | sys::GNUTLS_FORCE_CLIENT_CERT;
        // Only where the transfer may send it: told of early data, the
        // library prepares it for any session resumed, even one whose
        // ticket it then finds expired and leaves out, and the handshake
        // fails.
        let early = self.early_data && early_max > 0;
        if early && self.quic {
            // Over QUIC, which ends early data itself.
            flags |= sys::GNUTLS_ENABLE_EARLY_DATA | sys::GNUTLS_NO_END_OF_EARLY_DATA;
        } else if early && early_max != EARLY_UNKNOWN {
            flags |= sys::GNUTLS_ENABLE_EARLY_DATA;
        }
        io.trace(format_args!(
            "gnutls_init(flags={flags:x}), earlydata={early_max}"
        ));
        let gs = lib.session(flags).map_err(|rc| {
            io.fail(
                ErrorKind::SslConnectError,
                format_args!("gnutls_init() failed: {rc}"),
            )
        })?;
        self.gs = Some(gs);
        let gs = self.gs.as_mut().expect("made above");
        if let Some(sni) = self.names.sni()
            && gs.server_name(sni.to_bytes()) < 0
        {
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!("Failed to set SNI"),
            ));
        }
        if gs.default_priority() != 0 {
            return Err(ErrorKind::SslConnectError);
        }
        let o = &self.identity.options;
        let base = if self.quic {
            // QUIC's own, whatever the least version asked
            // (`gnutls_set_ssl_version_min_max`).
            if !matches!(
                o.max_version,
                TlsMaxVersion::None | TlsMaxVersion::Default | TlsMaxVersion::Tls1_3
            ) {
                return Err(io.fail(
                    ErrorKind::SslConnectError,
                    format_args!("QUIC needs at least TLS version 1.3"),
                ));
            }
            crate::priority::QUIC
        } else {
            let Some(base) = crate::priority::versions(o.min_version, o.max_version) else {
                return Err(io.fail(
                    ErrorKind::SslConnectError,
                    format_args!("GnuTLS: cannot set TLS protocol"),
                ));
            };
            base
        };
        // The versions' own, unless the transfer names ciphers.
        let made;
        let priority = match o.ciphers.as_deref() {
            Some(ciphers) => {
                made = crate::priority::string(base, ciphers)?;
                as_c(&made)
            }
            None => base,
        };
        io.info(format_args!(
            "GnuTLS priority: {}",
            Text(priority.to_bytes())
        ));
        if let Err((rc, at)) = gs.priority(priority) {
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!(
                    "Error {rc} setting GnuTLS priority: {}",
                    Text(at.unwrap_or(b"(nil)"))
                ),
            ));
        }
        let identity = self.identity.clone();
        if let Some(cert) = identity.options.cert.as_deref() {
            if !self.trust_ready {
                self.trust_setup(io)?;
            }
            self.client_cert(io, cert)?;
        }
        let gs = self.gs.as_mut().expect("made above");
        let creds = self.creds.as_ref().expect("made above");
        let rc = gs.credentials(creds);
        if rc != 0 {
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!("gnutls_credentials_set() failed: {}", strerror(lib, rc)),
            ));
        }
        if self.identity.options.verify_status {
            let rc = gs.status_request();
            if rc != 0 {
                return Err(io.fail(
                    ErrorKind::SslConnectError,
                    format_args!("gnutls_ocsp_status_request_enable_client() failed: {rc}"),
                ));
            }
        }
        Ok(())
    }

    /// The client's certificate and key, from their files, into the
    /// credentials (`gtls_client_init`): PKCS #12 or, of the certificate's
    /// type, PEM or DER.
    fn client_cert(&mut self, io: &mut TlsCx<'_>, cert: &[u8]) -> Result<(), ErrorKind> {
        let lib = self.lib;
        let o = &self.identity.options;
        let creds = self.creds.as_ref().expect("made with the session");
        let name = c_string(cert)?;
        let password = o.key_password.as_deref().map(c_string).transpose()?;
        let p12 = o
            .cert_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case(b"P12"));
        if p12 {
            let pass = password.as_deref().map_or(c"", as_c);
            let rc = creds.pkcs12_file(as_c(&name), pass);
            if rc != 0 {
                return Err(io.fail(
                    ErrorKind::SslConnectError,
                    format_args!(
                        "error reading X.509 potentially-encrypted key or certificate file: {}",
                        strerror(lib, rc)
                    ),
                ));
            }
            return Ok(());
        }
        let key = o.key.as_deref().map(c_string).transpose()?;
        let format = match o.cert_type.as_deref() {
            Some(t) if t.eq_ignore_ascii_case(b"DER") => Format::Der,
            _ => Format::Pem,
        };
        let rc = creds.key_file(
            as_c(&name),
            key.as_deref().map_or(as_c(&name), as_c),
            format,
            password.as_deref().map(as_c),
        );
        if rc != 0 {
            let encrypted = if password.is_some() {
                "potentially-encrypted "
            } else {
                ""
            };
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!(
                    "error reading X.509 {encrypted}key file: {}",
                    strerror(lib, rc)
                ),
            ));
        }
        Ok(())
    }

    /// Move the handshake on (`cf_gtls_handshake`).
    ///
    /// A warning ends the step, and the next runs at once: what came with
    /// it may be held by the layers below, where the socket tells of none
    /// of it. One alert a step, so a peer that sends them without end
    /// keeps the multi from no other transfer, nor the transfer from its
    /// timeouts.
    fn handshake_step(&mut self, io: &mut TlsIo<'_>) -> Result<Shook, ErrorKind> {
        let (rc, result) = self.call(io, |gs, call| gs.handshake(call));
        if !self.trust_ready {
            // The ClientHello went out without a read: the trust is set
            // up for the certificate to come.
            self.trust_setup(io)?;
        }
        let lib = self.lib;
        let gs = self.gs.as_mut().expect("made at the first step");
        if rc == sys::GNUTLS_E_AGAIN || rc == sys::GNUTLS_E_INTERRUPTED {
            return Ok(Shook::Waits(self.direction().into()));
        }
        if rc < 0 && !lib.is_fatal(rc) {
            let alert = if rc == sys::GNUTLS_E_WARNING_ALERT_RECEIVED {
                gs.alert_name()
            } else {
                None
            };
            let why = alert.unwrap_or_else(|| lib.strerror(rc));
            io.info(format_args!("gnutls_handshake() warning: {}", Text(why)));
            return Ok(Shook::Waits(ShakeWait::Now));
        }
        if rc < 0
            && let Some(kind) = result.failure()
        {
            return Err(kind);
        }
        if rc < 0 {
            let alert = if rc == sys::GNUTLS_E_FATAL_ALERT_RECEIVED {
                gs.alert_name()
            } else {
                None
            };
            let why = alert.unwrap_or_else(|| lib.strerror(rc));
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!("GnuTLS, handshake failed: {}", Text(why)),
            ));
        }
        Ok(Shook::Done)
    }

    /// The handshake's outcome said (`Curl_gtls_report_handshake`).
    fn report_handshake(&mut self, io: &mut TlsCx<'_>) {
        report_handshake(self.gs.as_mut().expect("made at the first step"), io);
    }

    /// The peer checked, and before TLS 1.3 its session kept, which TLS
    /// 1.3 gives later (`gtls_verifyserver`).
    fn verify_server(&mut self, io: &mut TlsCx<'_>) -> Result<Checked, ErrorKind> {
        let gs = self.gs.as_mut().expect("made at the first step");
        let checked = check_peer(self.lib, gs, &self.identity, &self.lists, &self.names, io)?;
        if gs.version() < sys::GNUTLS_TLS1_3 && io.caches_sessions() {
            let data = gs.data()?;
            let (version, early) = (gs.version(), gs.max_early_data());
            let until = library::chain_until(gs.peers());
            let saved = library::Saved {
                data,
                version,
                early_max: early,
                peer_until: until,
            };
            library::keep_ticket(io, saved, self.life, self.negotiated, None);
        }
        Ok(checked)
    }

    /// What the peer chose of the ALPN offer (`Curl_alpn_set_negotiated`).
    fn negotiate(&mut self, io: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        let gs = self.gs.as_mut().expect("made at the first step");
        let chosen = gs.alpn_selected();
        let asked = self.deferred.map(|d| d.alpn.name().as_bytes());
        self.negotiated = curl_core::tls::alpn_negotiated(io, self.alpn, asked, chosen)?;
        Ok(())
    }

    /// Hand `early` to the library as early data, from `sent` on
    /// (`gtls_send_earlydata`): done, or waiting with what went kept.
    fn send_early(
        &mut self,
        io: &mut TlsIo<'_>,
        early: &[u8],
        mut sent: usize,
    ) -> Result<Shook, ErrorKind> {
        while sent < early.len() {
            let rest = &early[sent..];
            let (n, result) = self.call(io, |gs, call| gs.send_early(call, rest));
            io.trace(format_args!(
                "gtls_send_earlydata(len={}) -> {n}",
                rest.len()
            ));
            if n < 0 {
                self.early = Early::Sending(sent);
                if n == sys::GNUTLS_E_AGAIN as isize {
                    return Ok(Shook::Waits(self.direction().into()));
                }
                return Err(result.failure().unwrap_or(ErrorKind::SendError));
            }
            // GnuTLS answers 0 for all it took.
            let n = if n == 0 {
                rest.len()
            } else {
                usize::try_from(n).expect("positive")
            };
            sent += n.min(rest.len());
        }
        io.info(format_args!(
            "SSL sending {} bytes of early data",
            early.len()
        ));
        self.early = Early::Sent;
        Ok(Shook::Done)
    }

    /// The library's direction, as what the session waits for.
    fn direction(&mut self) -> On {
        let gs = self.gs.as_mut().expect("made at the first step");
        if gs.wants_write() { On::Send } else { On::Recv }
    }

    /// The goodbye (`gtls_shutdown`).
    fn goodbye(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Result<Farewell, ErrorKind> {
        let lib = self.lib;
        if !self.sent_shutdown {
            self.sent_shutdown = true;
            if goodbye.sends() {
                let (rc, _) = self.call(io, |gs, call| gs.bye(call));
                if rc == sys::GNUTLS_E_AGAIN || rc == sys::GNUTLS_E_INTERRUPTED {
                    io.trace(format_args!("SSL shutdown, gnutls_bye EAGAIN"));
                    self.sent_shutdown = false;
                    return Ok(Farewell::Waits(self.direction()));
                }
                if rc != 0 {
                    io.trace(format_args!(
                        "SSL shutdown, gnutls_bye error: '{}'({rc})",
                        strerror(lib, rc)
                    ));
                    return Err(ErrorKind::RecvError);
                }
            }
        }
        let mut buf = [0u8; 1024];
        let mut nread = 0;
        for _ in 0..10 {
            (nread, _) = self.call(io, |gs, call| gs.recv(call, &mut buf));
            if nread <= 0 {
                break;
            }
        }
        if nread > 0 {
            Ok(Farewell::Reading)
        } else if nread == 0 {
            Ok(Farewell::Done)
        } else if nread == sys::GNUTLS_E_AGAIN as isize
            || nread == sys::GNUTLS_E_INTERRUPTED as isize
        {
            Ok(Farewell::Waits(self.direction()))
        } else {
            let rc = Rc::try_from(nread).unwrap_or(Rc::MIN);
            io.trace(format_args!(
                "SSL shutdown, error: '{}'({rc})",
                strerror(lib, rc)
            ));
            Err(ErrorKind::RecvError)
        }
    }
}

/// The handshake's outcome said, of the library's session `gs`
/// (`Curl_gtls_report_handshake`).
pub(crate) fn report_handshake<S: library::Session>(gs: &mut S, io: &mut TlsCx<'_>) {
    if !io.verbose() {
        return;
    }
    let suite = gs.suite_name();
    let version = gs.version_name();
    let group = gs.group_name();
    let sign = gs.sign_name();
    io.info(format_args!(
        "SSL connection using {} / {} / {} / {}",
        Text(version.unwrap_or(b"(nil)")),
        Text(suite.unwrap_or(b"(nil)")),
        Text(group.unwrap_or(b"(nil)")),
        Text(sign.unwrap_or(b"(nil)"))
    ));
}

/// The peer of the library's session `gs`, called `names`, checked with
/// `identity`'s settings and the revocation `lists` loaded for them
/// (`Curl_gtls_verifyserver`).
pub(crate) fn check_peer<G: Gnutls>(
    lib: &G,
    gs: &mut G::Session,
    identity: &TlsIdentity,
    lists: &RevocationLists,
    names: &Names,
    io: &mut TlsCx<'_>,
) -> Result<Checked, ErrorKind> {
    let peer = verify::Peer {
        name: names.host(),
        sni: names.sni(),
    };
    let now = io.unix_time();
    verify::verify_server(lib, gs, identity, lists, &peer, now, io)
}

/// The names of a session's peer (`struct ssl_peer`), kept together:
/// the origin's as the URL gives it, without brackets, and the name sent
/// by SNI (`Curl_ssl_peer_init`), if any, each with a zero byte after it.
pub(crate) struct Names {
    /// The host's name, its zero byte, then the SNI's and its zero.
    bytes: Vec<u8>,
    /// Where the host's name ends, which may have a zero byte in it.
    host_len: usize,
    /// The host's name is followed by the SNI's.
    sends_sni: bool,
}

impl Names {
    fn of(peer: &TlsPeer<'_>) -> Result<Names, OutOfMemory> {
        let sni = curl_core::tls::sni_unlowered(peer.name, peer.kind);
        let len = peer.name.len() + 1 + sni.map_or(0, |s| s.len() + 1);
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| OutOfMemory)?;
        bytes.try_extend_from_slice(peer.name)?;
        bytes.try_push(0)?;
        if let Some(sni) = sni {
            let at = bytes.len();
            bytes.try_extend_from_slice(sni)?;
            bytes[at..].make_ascii_lowercase();
            bytes.try_push(0)?;
        }
        Ok(Names {
            bytes,
            host_len: peer.name.len(),
            sends_sni: sni.is_some(),
        })
    }

    /// The origin's name, as the URL gives it.
    pub(crate) fn host(&self) -> &[u8] {
        &self.bytes[..self.host_len]
    }

    /// The name sent by SNI, if any.
    pub(crate) fn sni(&self) -> Option<&CStr> {
        self.sends_sni
            .then(|| as_c(&self.bytes[self.host_len + 1..]))
    }
}

/// An error the session said why it failed for: what the core reads as
/// the read's or the send's failure, its reason given already.
fn said() -> io::Error {
    io::ErrorKind::Other.into()
}

impl<G: Gnutls> TlsSession for Session<G>
where
    G::Session: Send,
{
    fn handshake(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
        if let Step::Done(checked) = &self.step {
            return Ok(Shaken::Done(checked.clone()));
        }
        let done = self.connect(io);
        match &done {
            Ok(Shaken::Waiting(_)) => {}
            Ok(Shaken::Done(_) | Shaken::Deferred(_)) => {
                io.trace(format_args!("gtls_connect_common() -> 0, done=1"));
            }
            Err(kind) => io.trace(format_args!(
                "gtls_connect_common() -> {}, done=0",
                kind.number()
            )),
        }
        if matches!(done, Ok(Shaken::Done(_) | Shaken::Deferred(_)))
            && let Some(log) = &self.keylog
        {
            log.with_name(|name| {
                io.info(format_args!(
                    "SSLKEYLOGFILE set, all TLS secrets are logged to '{}'",
                    Text(name)
                ));
            });
        }
        done
    }

    /// A read that fails says whether GnuTLS ends the session for the
    /// code it answered (`gnutls_error_is_fatal`): a warning alert, for
    /// one, leaves it to be read from again. A renegotiation the server
    /// asks for is refused, and the session over with it.
    fn recv(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> Result<Recv, RecvFailed> {
        let lib = self.lib;
        let len = buf.len();
        let (nread, result) = self.call(io, |gs, call| gs.recv(call, buf));
        let (got, code) = if nread > 0 {
            let n = usize::try_from(nread).expect("positive");
            (Ok(Recv::Data(NonZeroUsize::new(n).expect("positive"))), 0)
        } else if nread == 0 {
            (Ok(Recv::Eof), 0)
        } else if nread == sys::GNUTLS_E_AGAIN as isize
            || nread == sys::GNUTLS_E_INTERRUPTED as isize
        {
            (Ok(Recv::WouldBlock), AGAIN)
        } else if nread == sys::GNUTLS_E_REHANDSHAKE as isize {
            // A renegotiation before TLS 1.3 (TLS 1.3's key update is
            // GnuTLS's own). The session is over whether the server is
            // told why or not, so the alert's failure changes nothing.
            let (_told, _) = self.call(io, |gs, call| gs.refuse_renegotiation(call));
            io.fail(
                ErrorKind::RecvError,
                format_args!("GnuTLS: TLS renegotiation refused"),
            );
            (
                Err(RecvFailed::Fatal(said())),
                ErrorKind::RecvError.number(),
            )
        } else {
            let rc = Rc::try_from(nread).unwrap_or(Rc::MIN);
            io.fail(
                ErrorKind::RecvError,
                format_args!("GnuTLS recv error ({rc}): {}", strerror(lib, rc)),
            );
            let kind = result.failure().unwrap_or(ErrorKind::RecvError);
            let failed = match lib.is_fatal(rc) {
                true => RecvFailed::Fatal(said()),
                false => RecvFailed::Retryable(said()),
            };
            (Err(failed), kind.number())
        };
        io.trace(format_args!("gtls_recv(len={len}) -> {code}, {nread}"));
        got
    }

    /// A send that fails says whether the session may be written to
    /// again: only if GnuTLS does not end it for the code it answered
    /// (`E_INTERRUPTED`, for one) and none of the bytes went before it,
    /// for the caller to give them again; a count past what it was given
    /// leaves the binding out of step with the library, fatally.
    fn send<'b>(&mut self, io: &mut TlsIo<'_>, bytes: &'b [u8]) -> Result<TlsSent<'b>, SendFailed> {
        /// How the loop of sends ended: failed, if it did, with whether
        /// the session may be written to again.
        enum Ended {
            Sent,
            Again,
            Failed(ErrorKind, bool),
        }
        if bytes.len() < self.held {
            let why = format_args!("re-send data shorter than previously");
            io.fail(ErrorKind::BadFunctionArgument, why);
            return Err(SendFailed::Refused(said()));
        }
        self.held = 0;
        let mut written = 0usize;
        let mut ended = Ended::Sent;
        while written < bytes.len() {
            let rest = &bytes[written..];
            let (n, result) = self.call(io, |gs, call| gs.send(call, rest));
            if n >= 0 {
                let n = usize::try_from(n).expect("not negative");
                let Some(took) = Took::of(rest, n) else {
                    io.fail(
                        ErrorKind::SendError,
                        format_args!("gnutls_record_send(len={}) returned {n}", rest.len()),
                    );
                    ended = Ended::Failed(ErrorKind::SendError, false);
                    break;
                };
                written += took.len();
            } else if n == sys::GNUTLS_E_AGAIN as isize {
                self.held = rest.len().min(RECORD_MOST);
                // What was sent is sent; else the send waits.
                if written == 0 {
                    ended = Ended::Again;
                }
                break;
            } else {
                let rc = Rc::try_from(n).unwrap_or(Rc::MIN);
                let usable = written == 0 && !self.lib.is_fatal(rc);
                self.held = rest.len().min(RECORD_MOST);
                let kind = result.failure().unwrap_or(ErrorKind::SendError);
                ended = Ended::Failed(kind, usable);
                break;
            }
        }
        let code = match ended {
            Ended::Sent => 0,
            Ended::Again => AGAIN,
            Ended::Failed(kind, _) => kind.number(),
        };
        io.trace(format_args!(
            "gtls_send(len={}) -> {code}, {written}",
            bytes.len()
        ));
        match ended {
            Ended::Sent => TlsSent::of(bytes, written),
            Ended::Again => Ok(TlsSent::WouldBlock),
            Ended::Failed(_, true) => Err(SendFailed::Retryable(said())),
            Ended::Failed(_, false) => Err(SendFailed::Fatal(said())),
        }
    }

    fn shutdown(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Result<Farewell, ErrorKind> {
        if self.gs.is_none() || self.shut || !self.step.done() {
            return Ok(Farewell::Done);
        }
        self.waits = TlsWait::Nothing;
        let done = self.goodbye(io, goodbye);
        self.shut = matches!(done, Ok(Farewell::Done) | Err(_));
        done
    }

    fn holds(&self) -> usize {
        self.held
    }

    fn waits(&self) -> TlsWait {
        self.waits
    }

    fn pending(&self) -> bool {
        self.gs.as_ref().is_some_and(library::Session::pending)
    }

    /// What the peer chose, which is none before the handshake chose it,
    /// but for one put off: what the session resumed chose, which `defer`
    /// takes as agreed.
    fn chosen(&self) -> Option<Chosen> {
        self.negotiated
    }

    fn handshake_early(&mut self, io: &mut TlsIo<'_>, early: &[u8]) -> Result<Shaken, ErrorKind> {
        assert!(self.deferred.is_some(), "a handshake put off");
        if self.early == Early::None {
            self.early = Early::Sending(0);
        }
        if let Early::Sending(sent) = self.early
            && let Shook::Waits(on) = self.send_early(io, early, sent)?
        {
            return Ok(Shaken::Waiting(on));
        }
        self.handshake(io)
    }

    fn early_accepted(&self) -> bool {
        self.early == (Early::Over { accepted: true })
    }

    /// The `gnutls_session_t`, as C hands it out for both the session
    /// and the context (`gtls_get_internals`).
    fn native(&self) -> Option<TlsNative<'_>> {
        self.native_objects()
    }

    /// None: C's GnuTLS build makes no channel binding
    /// (`get_channel_binding` is NULL).
    fn channel_binding(&self, _: &mut dyn BindingNotes) -> Result<Option<Vec<u8>>, ErrorKind> {
        Ok(None)
    }
}

impl<G: Gnutls> Session<G> {
    /// The handshake put off for early data, until the data is given.
    #[cfg(test)]
    pub(crate) fn deferred(&self) -> Option<Deferred> {
        self.deferred.filter(|_| self.early == Early::None)
    }

    /// The `gnutls_session_t`, once made, as both the session and the
    /// context.
    pub(crate) fn native_objects(&self) -> Option<TlsNative<'_>> {
        Some(self.gs.as_ref()?.native())
    }

    /// The steps of `gtls_connect_common`.
    fn connect(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
        if self.step == Step::Init {
            self.step1(io)?;
            self.step = Step::Handshake;
        }
        if self.step == Step::Handshake {
            // Put off, it waits for its early data.
            if let Some(deferred) = self.deferred
                && self.early == Early::None
            {
                return Ok(Shaken::Deferred(deferred));
            }
            match self.handshake_step(io)? {
                Shook::Waits(on) => return Ok(Shaken::Waiting(on)),
                Shook::Done => self.step = Step::Check,
            }
        }
        self.report_handshake(io);
        let checked = self.verify_server(io)?;
        self.step = Step::Done(checked.clone());
        self.negotiate(io)?;
        if self.early == Early::Sent {
            let gs = self.gs.as_mut().expect("made at the first step");
            self.early = Early::Over {
                accepted: gs.early_data_accepted(),
            };
        }
        Ok(Shaken::Done(checked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curl_core::tls::TlsPeerKind;

    /// The names are made in one allocation, of their size: the host's
    /// as given, then the SNI's lowered, each a C string; an address
    /// sends none.
    #[test]
    fn a_peer_s_names_are_kept_together_in_one_allocation() {
        let peer = |name, kind| TlsPeer {
            name,
            port: 443,
            kind,
            early_data: false,
            ech_configs: None,
        };
        let names = Names::of(&peer(b"Example.COM.", TlsPeerKind::Name)).unwrap();
        assert_eq!(names.host(), b"Example.COM.");
        assert_eq!(names.sni(), Some(c"example.com"));
        assert_eq!(names.bytes, b"Example.COM.\0example.com\0");
        assert_eq!(names.bytes.capacity(), names.bytes.len());
        let names = Names::of(&peer(b"10.0.0.1", TlsPeerKind::Ipv4)).unwrap();
        assert_eq!(names.host(), b"10.0.0.1");
        assert_eq!(names.sni(), None);
        assert_eq!(names.bytes.capacity(), names.bytes.len());
    }
}
