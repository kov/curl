//! The TLS sessions kept to resume (C's `lib/vtls/vtls_scache.c`): the
//! tickets a TLS library was given by a peer, kept per peer and the TLS
//! settings they were made with, for the next connection to that peer
//! with those settings to take one.
//!
//! A multi keeps one, or the share its transfers are given when it keeps
//! `Kind::SslSessions`; a transfer uses its share's in place of its
//! multi's. Each peer is a slot, as many as the cache was made with,
//! found by its key (`Curl_ssl_peer_key_make`) and the client certificate
//! and key password it was made with; a peer keeps two tickets at most.
//! What the cache does is traced as C traces it (`[SSLS]`).
//!
//! A session may also come from outside, packed as `spack` packs it, and
//! go out again (`Curl_ssl_session_import`, `Curl_ssl_session_export`). A
//! peer imported by a salt and the HMAC of its key under that salt has no
//! key until a connection's key hashes to the same.

use std::any::Any;
use std::fmt;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryArc, TryVec as _};

use super::{Checked, Chosen, SetupRef, TlsIdentity, VerifiedBy};
use crate::conn::{Dial, Peer};
use crate::error::ErrorKind;
use crate::hash::{Hash as _, Sha256, hmac_sha256};
use crate::options::{TlsMaxVersion, TlsMinVersion, TlsOptions};

mod spack;

pub(crate) use spack::unpack;

/// TLS 1.3's version on the wire.
pub const TLS1_3: u16 = 0x304;

/// Until when a session's peer is trusted without its certificate being
/// seen: the earliest any of those that verified it expires. A resumed
/// session shows none, and the sessions it gives in turn would each live
/// on past them (curl/curl#24465); so what is known goes from a session
/// to those it gives, and none is resumed past it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerUntil(Until);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Until {
    /// No certificate is known of, or none need be.
    #[default]
    Any,
    /// Seconds since 1970.
    At(i64),
}

impl PeerUntil {
    /// No certificate of the peer's was seen, by a handshake that resumed
    /// or by none yet: what one that is ends it.
    pub const UNSEEN: PeerUntil = PeerUntil(Until::Any);

    /// Nobody verified the peer, nor was asked to: no certificate's end
    /// ends a trust there is none of.
    pub const UNVERIFIED: PeerUntil = PeerUntil(Until::Any);

    /// The same, and no longer than the DER certificate `der` is good.
    /// One whose end cannot be read ends at once: its peer's sessions are
    /// not resumed.
    #[must_use]
    pub fn and_cert(self, der: &[u8]) -> PeerUntil {
        self.and_end(super::x509::expires(der))
    }

    /// The same, the certificate's `notAfter` given as the ASN.1 type's
    /// number and its `text`.
    #[must_use]
    pub fn and_not_after(self, tag: u8, text: &[u8]) -> PeerUntil {
        self.and_end(super::x509::time(tag, text))
    }

    fn and_end(self, end: Option<i64>) -> PeerUntil {
        let end = end.unwrap_or(i64::MIN);
        PeerUntil(Until::At(match self.0 {
            Until::Any => end,
            Until::At(t) => t.min(end),
        }))
    }

    /// The sooner of the two.
    #[must_use]
    pub fn and(self, other: PeerUntil) -> PeerUntil {
        match other.0 {
            Until::Any => self,
            Until::At(t) => self.and_end(Some(t)),
        }
    }

    /// What this handshake saw, or if it saw no certificate, what is known
    /// of the session it resumed.
    #[must_use]
    pub fn or(self, resumed: PeerUntil) -> PeerUntil {
        match self.0 {
            Until::Any => resumed,
            Until::At(_) => self,
        }
    }

    fn unix(self) -> Option<i64> {
        match self.0 {
            Until::Any => None,
            Until::At(t) => Some(t),
        }
    }

    /// It is past at `now`.
    pub(crate) fn past(self, now: i64) -> bool {
        self.unix().is_some_and(|t| t < now)
    }
}

/// What vouches for the peer of a session resumed, which may show no
/// certificate and is not verified again: the check the session came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TicketProof {
    /// Nothing: a session as its library made it, its peer not checked.
    None,
    /// Its connection's check ([`Checked`]).
    Checked {
        /// Who verified the peer, if anyone.
        by: VerifiedBy,
        /// It was asked for the peer's name, and is as good as its backend
        /// makes one of it.
        host: bool,
        /// It found the peer's certificate status good.
        status: bool,
    },
    /// The application imported it, and is taken at its word: its peer was
    /// verified, by SecTrust or by the library.
    Imported { sectrust: bool },
}

impl TicketProof {
    /// A session it is of can be resumed by a connection made with
    /// `identity`: it was checked for all that asks for.
    pub(crate) fn covers(self, identity: &TlsIdentity) -> bool {
        let (peer, name) = match self {
            TicketProof::None => (false, false),
            TicketProof::Checked { by, host, .. } => (by != VerifiedBy::Nobody, host),
            TicketProof::Imported { .. } => (true, true),
        };
        (peer || !identity.verify_peer)
            && (name || !identity.verify_host)
            && (self.status() || !identity.options.verify_status)
    }

    /// The peer's certificate status was found good.
    pub(crate) fn status(self) -> bool {
        matches!(self, TicketProof::Checked { status: true, .. })
    }

    /// The peer was verified by Apple's SecTrust.
    fn sectrust(self) -> bool {
        match self {
            TicketProof::None => false,
            TicketProof::Checked { by, .. } => by == VerifiedBy::SecTrust,
            TicketProof::Imported { sectrust } => sectrust,
        }
    }
}

/// What a session a peer gave can be resumed with: the library's own
/// form of it, and what the cache knows of it (C's `Curl_ssl_session`).
pub struct TlsTicket {
    /// The library's form of the session (OpenSSL's DER), opaque here;
    /// none for what a QUIC connection keeps of a session it resumes to
    /// decide on early data, which is never kept in a cache.
    ticket: Option<Ticket>,
    /// The version it was made for, as on the wire (`ietf_tls_id`).
    pub version: u16,
    /// The protocol ALPN chose on its connection, if any.
    alpn: Option<TicketAlpn>,
    /// The early data it allows, in bytes.
    pub earlydata_max: usize,
    /// A QUIC session's: the transport parameters its connection had,
    /// encoded, which early data on a connection resuming it is sent
    /// under (`quic_tp`); empty for TCP's.
    pub quic_params: Vec<u8>,
    /// When it is no longer good.
    expiry: Expiry,
    /// What vouches for its peer.
    proof: TicketProof,
    /// Until when its peer is trusted on that word.
    peer_until: PeerUntil,
}

/// The protocol ALPN chose on a session's connection: one this build
/// knows, or, in a session imported, any name at all, which no connection
/// offers and which goes out again as it came.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TicketAlpn {
    Known(Chosen),
    Other(Vec<u8>),
}

impl TicketAlpn {
    fn name(&self) -> &[u8] {
        match self {
            TicketAlpn::Known(chosen) => chosen.name().as_bytes(),
            TicketAlpn::Other(name) => name,
        }
    }
}

impl TlsTicket {
    /// A session the library made, good until `expiry`
    /// (`Curl_ssl_session_create`).
    pub fn new(
        data: Vec<u8>,
        version: u16,
        alpn: Option<Chosen>,
        earlydata_max: usize,
        expiry: Expiry,
    ) -> TlsTicket {
        TlsTicket {
            ticket: Ticket::new(data),
            version,
            alpn: alpn.map(TicketAlpn::Known),
            earlydata_max,
            quic_params: Vec::new(),
            expiry,
            proof: TicketProof::None,
            peer_until: PeerUntil::UNSEEN,
        }
    }

    /// The same, a QUIC session's, kept with its connection's transport
    /// parameters `params`, encoded.
    pub fn with_quic_params(self, params: Vec<u8>) -> TlsTicket {
        TlsTicket {
            quic_params: params,
            ..self
        }
    }

    /// The same, imported, its peer verified by Apple's SecTrust or not.
    #[cfg(test)]
    pub(crate) fn with_sectrust(self, sectrust: bool) -> TlsTicket {
        TlsTicket {
            proof: TicketProof::Imported { sectrust },
            ..self
        }
    }

    /// Its peer was verified by Apple's SecTrust (`sectrust_verified`): a
    /// peer that resumes it is trusted as SecTrust trusted it.
    pub fn sectrust(&self) -> bool {
        self.proof.sectrust()
    }

    /// What vouches for its peer.
    pub(crate) fn proof(&self) -> TicketProof {
        self.proof
    }

    /// The same, its peer trusted until `peer_until`.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_peer_until(self, peer_until: PeerUntil) -> TlsTicket {
        TlsTicket { peer_until, ..self }
    }

    /// The same, its peer checked for all there is.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn testing_checked(self) -> TlsTicket {
        TlsTicket {
            proof: TicketProof::Checked {
                by: VerifiedBy::Library,
                host: true,
                status: true,
            },
            ..self
        }
    }

    /// The same, given by a peer the connection it came on `checked`: its
    /// peer trusted until `peer_until` on the word of who verified it.
    pub(crate) fn vouched(self, checked: &Checked, peer_until: PeerUntil) -> TlsTicket {
        TlsTicket {
            proof: checked.proof(),
            peer_until: match checked.verified() {
                VerifiedBy::Library | VerifiedBy::SecTrust => peer_until,
                VerifiedBy::Nobody => PeerUntil::UNVERIFIED,
            },
            ..self
        }
    }

    /// Until when its peer is trusted without a certificate.
    pub fn peer_until(&self) -> PeerUntil {
        self.peer_until
    }

    /// The protocol it was made for, if one this build knows.
    pub fn chosen(&self) -> Option<Chosen> {
        match self.alpn {
            Some(TicketAlpn::Known(chosen)) => Some(chosen),
            Some(TicketAlpn::Other(_)) | None => None,
        }
    }

    /// The name of the protocol it was made for, known here or not.
    pub fn alpn_name(&self) -> Option<&[u8]> {
        self.alpn.as_ref().map(TicketAlpn::name)
    }

    /// The library's form of the session, if it has one: never empty.
    pub fn ticket(&self) -> Option<&[u8]> {
        self.ticket.as_ref().map(|t| &t.0[..])
    }

    /// A copy of it (`Curl_ssl_session_dup`).
    pub(crate) fn try_clone(&self) -> Result<TlsTicket, OutOfMemory> {
        let ticket = match &self.ticket {
            Some(t) => Some(Ticket(copy(&t.0)?)),
            None => None,
        };
        let mut quic_params = Vec::new();
        quic_params.try_extend_from_slice(&self.quic_params)?;
        let alpn = match &self.alpn {
            Some(TicketAlpn::Other(name)) => Some(TicketAlpn::Other(copy(name)?)),
            Some(TicketAlpn::Known(chosen)) => Some(TicketAlpn::Known(*chosen)),
            None => None,
        };
        Ok(TlsTicket {
            ticket,
            version: self.version,
            alpn,
            earlydata_max: self.earlydata_max,
            quic_params,
            expiry: self.expiry,
            proof: self.proof,
            peer_until: self.peer_until,
        })
    }

    /// When it is no longer good, in seconds since 1970; 0 for none
    /// known.
    pub fn valid_until(&self) -> i64 {
        self.expiry.unix()
    }

    /// It is out of date at `now`.
    pub(crate) fn expired(&self, now: i64) -> bool {
        matches!(self.expiry, Expiry::At(t) if t.get() < now)
    }
}

/// A session a cache may keep: one with its library's form. Only
/// [`Kept::of`] makes one, so a peer's sessions, and what is packed from
/// them, never lack a ticket.
#[derive(Debug)]
pub(crate) struct Kept(TlsTicket);

impl Kept {
    /// `s`, if it has its library's form; given back if not.
    pub(crate) fn of(s: TlsTicket) -> Result<Kept, TlsTicket> {
        if s.ticket.is_some() {
            Ok(Kept(s))
        } else {
            Err(s)
        }
    }

    /// The library's form of it.
    pub(crate) fn ticket_bytes(&self) -> &[u8] {
        match &self.0.ticket {
            Some(t) => &t.0,
            None => unreachable!("only `of` makes one, with a ticket"),
        }
    }

    /// Good until `expiry` from now on.
    fn set_expiry(&mut self, expiry: Expiry) {
        self.0.expiry = expiry;
    }

    /// It was imported at `now`, no word of its peer's certificates with
    /// it: its peer is trusted as long as it was good itself, which may be
    /// for the end of one that a resumption does not show.
    fn imported(&mut self, now: i64) {
        self.0.peer_until = PeerUntil(Until::At(match self.0.expiry {
            Expiry::NotSaid => now + DEFAULT_LIFETIME,
            Expiry::At(t) => t.get(),
        }));
    }

    /// The session, to resume.
    pub(crate) fn into_session(self) -> TlsTicket {
        self.0
    }
}

impl std::ops::Deref for Kept {
    type Target = TlsTicket;

    fn deref(&self) -> &TlsTicket {
        &self.0
    }
}

/// A session in its TLS library's form, which is never empty: a library
/// that gives none gives no session (`Curl_ssl_session_create`), and a
/// packed session without one is not read.
pub(crate) struct Ticket(Vec<u8>);

impl Ticket {
    pub(crate) fn new(bytes: Vec<u8>) -> Option<Ticket> {
        (!bytes.is_empty()).then_some(Ticket(bytes))
    }
}

/// When a session is no longer good, by its own word: a second since 1970
/// past 0, as 63 bits hold it, or none said, which is no time at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    /// Its library does not say, nor did its peer: it is kept for a day
    /// at most ([`DEFAULT_LIFETIME`]).
    NotSaid,
    At(std::num::NonZeroI64),
}

impl Expiry {
    /// Good for `life` from `now`, in seconds since 1970.
    pub fn after(now: i64, life: Duration) -> Expiry {
        let secs = i64::try_from(life.as_secs()).unwrap_or(i64::MAX);
        let at = now.saturating_add(secs).max(1);
        Expiry::At(std::num::NonZeroI64::new(at).expect("at least 1"))
    }

    /// 0 or less is none known, as a TLS library says it.
    pub(crate) fn from_unix(secs: i64) -> Expiry {
        match std::num::NonZeroI64::new(secs) {
            Some(t) if secs > 0 => Expiry::At(t),
            _ => Expiry::NotSaid,
        }
    }

    /// As a packed session says it, in 64 bits; past 63 is none.
    pub(crate) fn from_wire(secs: u64) -> Option<Expiry> {
        i64::try_from(secs).ok().map(Expiry::from_unix)
    }

    /// In seconds since 1970, 0 for none known, as it goes out.
    pub(crate) fn unix(self) -> i64 {
        match self {
            Expiry::NotSaid => 0,
            Expiry::At(t) => t.get(),
        }
    }
}

impl fmt::Debug for TlsTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTicket")
            .field("len", &self.ticket().map_or(0, <[u8]>::len))
            .field("version", &self.version)
            .field("alpn", &self.alpn)
            .field("quic_params", &self.quic_params.len())
            .field("expiry", &self.expiry)
            .finish_non_exhaustive()
    }
}

/// The ALPN of a session as C's `%s` shows it: `(nil)` for none.
struct Alpn<'a>(Option<&'a [u8]>);

impl fmt::Display for Alpn<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(name) => Shown(name).fmt(f),
            None => f.write_str("(nil)"),
        }
    }
}

/// Who a connection's TLS sessions are kept for (C's `ssl_peer`'s
/// `scache_key` and the connection's `ssl_filter_config`): the peer's
/// key, and the settings its connection was made with, which a session
/// found must also match.
pub struct SessionPeer {
    /// The key, written once, then the origin's name, as `kind` says it
    /// is, then the host as the application named it, in one allocation.
    key: Vec<u8>,
    /// Where the key ends: the length the one pass wrote.
    key_len: usize,
    /// Where the origin's name ends.
    name_end: usize,
    identity: TryArc<TlsIdentity>,
    /// The connection's TLS keeps the sessions the peer gives; not over a
    /// QUIC library that takes none (`Flavour::keeps_sessions`), which
    /// still resumes one kept already.
    keeps: bool,
    /// What the origin's name is: a name or an address.
    /// The name is as the session sends and checks it (C's
    /// `peer->hostname`), an IPv6 address without its brackets; not a
    /// connect-to's.
    kind: super::TlsPeerKind,
}

impl SessionPeer {
    /// The peer `origin` reached through `via` (a connect-to's), whose
    /// connection's TLS is made with `identity` by the library `tls_id`
    /// names, over a connection dialed as `dial` says: a QUIC session's
    /// ticket never resumes a TCP one's handshake, nor the other way.
    pub(crate) fn new(
        identity: &TryArc<TlsIdentity>,
        origin: &Peer,
        via: Option<&Peer>,
        tls_id: &dyn fmt::Display,
        dial: Dial,
    ) -> Result<SessionPeer, OutOfMemory> {
        let peer = super::TlsPeer::of(origin, false, None);
        let (key, key_len) = peer_key(
            identity,
            origin,
            via,
            tls_id,
            dial,
            peer.name,
            origin.shown(),
        )?;
        Ok(SessionPeer {
            key,
            key_len,
            name_end: key_len + peer.name.len(),
            identity: identity.clone(),
            keeps: true,
            kind: peer.kind,
        })
    }

    /// The same peer, for a connection whose TLS keeps none of the
    /// sessions the peer gives, as C's quiche filter sets no callback for
    /// them: one kept already is still looked up and resumed.
    pub(crate) fn keeping_none(self) -> SessionPeer {
        SessionPeer {
            keeps: false,
            ..self
        }
    }

    /// One for `https://localhost/` with the default settings, for the
    /// tests of what holds one.
    #[cfg(test)]
    pub(crate) fn testing() -> SessionPeer {
        let tls = crate::options::Tls::default();
        let identity = TlsIdentity::of(&tls, super::CaDefaults::NONE).unwrap();
        let origin = Peer::new(crate::proto::http::HTTPS, b"localhost".to_vec(), 443, None);
        SessionPeer::new(&identity, &origin, None, &"FakeTLS/1", Dial::Stream).unwrap()
    }

    /// The key, as the trace shows it.
    pub fn key(&self) -> &[u8] {
        &self.key[..self.key_len]
    }

    /// The identity the connection's TLS was made with.
    pub(crate) fn identity(&self) -> &TryArc<TlsIdentity> {
        &self.identity
    }

    /// The origin's name and what it is (`TlsPeer`'s).
    pub(crate) fn name(&self) -> (&[u8], super::TlsPeerKind) {
        (&self.key[self.key_len..self.name_end], self.kind)
    }

    /// The origin's host as the application named it (`user_hostname`):
    /// a name the URL gives in Unicode as given, an IPv6 address in
    /// brackets. Only for the lines that name the host.
    pub(crate) fn shown(&self) -> &[u8] {
        &self.key[self.name_end..]
    }

    /// The connection's sessions are kept (`CURLOPT_SSL_SESSIONID_CACHE`),
    /// but for one made under a context handler with no key, which nothing
    /// that outlives the handler could name.
    pub(crate) fn caches(&self) -> bool {
        self.identity.options.session_cache
            && !matches!(self.identity.context_setup(), Some(SetupRef::Own(_)))
    }

    /// The sessions the peer gives are kept, where its TLS keeps them.
    pub(crate) fn keeps(&self) -> bool {
        self.keeps && self.caches()
    }

    fn auth(&self) -> Auth<'_> {
        let options = &self.identity.options;
        Auth {
            cert: options.cert.as_deref(),
            blob: options.cert.is_none() && options.cert_blob.is_some(),
            password: options.key_password.as_deref(),
        }
    }
}

impl fmt::Debug for SessionPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionPeer({})", Shown(self.key()))
    }
}

/// The client certificate and key password a lookup is made with
/// (`cf_ssl_scache_match_auth`'s `conn_config`).
#[derive(Clone, Copy)]
struct Auth<'a> {
    cert: Option<&'a [u8]>,
    /// The certificate is a blob, with no file named.
    blob: bool,
    password: Option<&'a [u8]>,
}

impl Auth<'_> {
    /// An import's: no connection, so neither (C's NULL `conn_config`).
    const NONE: Auth<'static> = Auth {
        cert: None,
        blob: false,
        password: None,
    };
}

/// Who a session imported is for (the arguments of
/// `curl_easy_ssls_import`): the peer's key, or a salt and the HMAC of the
/// key under it, as an export gives them, 64 bytes when they are good.
#[derive(Clone, Copy, Debug)]
pub enum SessionFor<'a> {
    Key(&'a [u8]),
    SaltedHmac(&'a [u8]),
}

/// The bytes of a SHA-256, a salt's and an HMAC's.
const SALT_LEN: usize = Sha256::LEN;

/// A peer's key's salt and its HMAC under the salt (`key_salt`,
/// `key_hmac`, `hmac_set`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SaltedHmac {
    salt: [u8; SALT_LEN],
    hmac: [u8; SALT_LEN],
}

impl SaltedHmac {
    fn of_key(salt: [u8; SALT_LEN], key: &[u8]) -> SaltedHmac {
        SaltedHmac {
            salt,
            // Not a secret: an export gives it (`hmac_set`).
            hmac: *hmac_sha256(&salt, &[key]).array(),
        }
    }

    /// What an export gives: the salt, then the HMAC.
    fn bytes(self) -> [u8; 2 * SALT_LEN] {
        let mut both = [0; 2 * SALT_LEN];
        both[..SALT_LEN].copy_from_slice(&self.salt);
        both[SALT_LEN..].copy_from_slice(&self.hmac);
        both
    }

    fn from_bytes(both: &[u8]) -> Option<SaltedHmac> {
        let (salt, hmac) = both.split_first_chunk::<SALT_LEN>()?;
        let hmac = <[u8; SALT_LEN]>::try_from(hmac).ok()?;
        Some(SaltedHmac { salt: *salt, hmac })
    }
}

/// A session as it goes out (the arguments of `curl_ssls_export_cb`).
#[derive(Clone, Copy, Debug)]
pub struct SessionExport<'a> {
    /// The peer's key; none while only its salted HMAC is known.
    pub key: Option<&'a [u8]>,
    /// The salt and the HMAC of the key under it, what an import takes.
    pub salted_hmac: &'a [u8; 2 * SALT_LEN],
    /// The session packed, what an import takes.
    pub packed: &'a [u8],
    /// When it is no longer good, in seconds since 1970.
    pub valid_until: i64,
    /// The TLS version it was made for, as on the wire.
    pub version: u16,
    /// The name of the protocol it was made for.
    pub alpn: Option<&'a [u8]>,
    /// The early data it allows, in bytes.
    pub earlydata_max: usize,
}

/// One session as an export made it, ready to go out.
#[derive(Debug)]
pub(crate) struct ExportedTicket {
    key: Option<Vec<u8>>,
    salted_hmac: [u8; 2 * SALT_LEN],
    packed: Vec<u8>,
    valid_until: i64,
    version: u16,
    alpn: Option<Vec<u8>>,
    earlydata_max: usize,
}

impl ExportedTicket {
    pub(crate) fn view(&self) -> SessionExport<'_> {
        SessionExport {
            key: self.key.as_deref(),
            salted_hmac: &self.salted_hmac,
            packed: &self.packed,
            valid_until: self.valid_until,
            version: self.version,
            alpn: self.alpn.as_deref(),
            earlydata_max: self.earlydata_max,
        }
    }
}

/// What an export of a cache found (`Curl_ssl_session_export`), made under
/// the cache's lock, to go out once it is let go: the sessions up to one
/// that failed, and how it failed.
#[derive(Debug, Default)]
pub(crate) struct Exported {
    pub(crate) tickets: Vec<ExportedTicket>,
    /// The peers with sessions, each counted once.
    pub(crate) peers: usize,
    pub(crate) failed: Option<ExportStop>,
}

/// Why an export stopped short of its last session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExportStop {
    /// A session would not pack (`error packing data`).
    Packing(ErrorKind),
    /// No memory, or no random bytes for a salt.
    Other(ErrorKind),
}

/// The client certificate a peer was added with: a blob is given a name
/// of its own (`cert-%p`), which no lookup's file name equals, so its
/// sessions are never found again, as in C.
#[derive(Debug, PartialEq, Eq)]
enum PeerCert {
    None,
    File(Vec<u8>),
    Blob,
}

/// One slot of the cache (`Curl_ssl_scache_peer`).
#[derive(Debug)]
struct CachePeer {
    /// None while the slot is free, or until a connection's key matches
    /// `hmac`, an imported peer's.
    key: Option<Vec<u8>>,
    /// Made when its sessions first go out, or as they came in.
    hmac: Option<SaltedHmac>,
    cert: PeerCert,
    password: Option<Vec<u8>>,
    /// Oldest first; two at most, so taken from the front in place.
    sessions: Vec<Kept>,
    /// What the TLS library keeps for the peer in place of sessions, of
    /// its own type (`sobj`): Schannel's credential, which resumes the
    /// sessions the system keeps for it. Dropped with the slot.
    object: Option<Box<dyn Any + Send>>,
    /// The higher the more recently a session was taken from it.
    age: u64,
}

impl CachePeer {
    const FREE: CachePeer = CachePeer {
        key: None,
        hmac: None,
        cert: PeerCert::None,
        password: None,
        sessions: Vec::new(),
        object: None,
        age: 0,
    };

    /// Neither a key nor a salted HMAC names it.
    fn is_free(&self) -> bool {
        self.key.is_none() && self.hmac.is_none()
    }

    /// Its sessions may go out (`cf_ssl_cache_peer_update`): it has nothing
    /// confidential, and its key, if known, carries no relative path.
    fn exportable(&self) -> bool {
        self.cert == PeerCert::None
            && self.password.is_none()
            && self.key.as_deref().is_none_or(key_is_global)
    }

    /// Made free (`cf_ssl_scache_clear_peer`).
    fn clear(&mut self) {
        *self = CachePeer::FREE;
    }

    /// A lookup with `auth` may use it.
    fn matches(&self, auth: Auth<'_>) -> bool {
        let cert = match &self.cert {
            PeerCert::None => auth.cert.is_none(),
            PeerCert::File(name) => auth.cert == Some(name.as_slice()),
            PeerCert::Blob => false,
        };
        cert && same_secret(self.password.as_deref(), auth.password)
    }

    fn remove_expired(&mut self, now: i64) {
        // An imported one may be trusted for less time than it is good.
        self.sessions
            .retain(|s| !s.expired(now) && !s.peer_until.past(now));
    }

    /// Add `s` (`cf_scache_peer_add_session`): a session not of TLS 1.3
    /// replaces all others; one of TLS 1.3 goes after those still good,
    /// the oldest dropped past `most`.
    fn add(&mut self, s: Kept, now: i64, most: usize) -> Result<(), OutOfMemory> {
        if s.version != TLS1_3 {
            self.sessions.clear();
        } else {
            self.remove_expired(now);
            self.sessions.retain(|s| s.version == TLS1_3);
        }
        self.sessions.try_push(s)?;
        if self.sessions.len() > most {
            let extra = self.sessions.len() - most;
            self.sessions.drain(..extra);
        }
        Ok(())
    }
}

/// The key holds in any directory (`cf_ssl_peer_key_is_global`).
fn key_is_global(key: &[u8]) -> bool {
    key.len() > 2 && key.ends_with(b":G")
}

/// The same secret, or neither, compared in a time that does not depend
/// on where they first differ (`Curl_timestrcmp`).
fn same_secret(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
        }
        (a, b) => a.is_none() && b.is_none(),
    }
}

/// The sessions kept to resume (`Curl_ssl_scache`).
#[derive(Debug)]
pub struct SessionCache {
    /// The slots in use or used, made as they are first needed: as many
    /// as `slots` at most.
    peers: Vec<CachePeer>,
    slots: usize,
    /// The sessions a peer keeps at most.
    per_peer: usize,
    /// Counts the sessions taken, the age a peer is given when one is.
    age: u64,
}

/// A session given a lifetime of none lives a day
/// (`default_lifetime_secs`); none lives longer than a week for TLS 1.3
/// or a day before (`CURL_SCACHE_MAX_13_LIFETIME_SEC`, `_12_`).
const DEFAULT_LIFETIME: i64 = 24 * 60 * 60;
const MOST_13: i64 = 7 * 24 * 60 * 60;
const MOST_12: i64 = 24 * 60 * 60;

impl SessionCache {
    /// The peers a multi keeps (`CURL_TLS_SESSION_SIZE`), and a share
    /// (`curl_share_setopt`'s 25).
    pub(crate) const PEERS: usize = 25;
    /// The peers `curl_easy_perform`'s own multi keeps (easy.c).
    pub(crate) const PERFORM_PEERS: usize = 3;
    /// The sessions each peer keeps.
    const PER_PEER: usize = 2;

    /// A cache of `slots` peers, which allocates nothing until one is
    /// added (`Curl_ssl_scache_create`).
    pub(crate) const fn new(slots: usize) -> SessionCache {
        SessionCache {
            peers: Vec::new(),
            slots,
            per_peer: SessionCache::PER_PEER,
            age: 1,
        }
    }

    /// The slot of the peer `key`, if it has one that `auth` matches
    /// (`cf_ssl_find_peer_by_key`): one with the key, else one imported
    /// whose salted HMAC is of the key, which so learns its key.
    fn find(
        &mut self,
        key: &[u8],
        auth: Auth<'_>,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) -> Result<Option<usize>, OutOfMemory> {
        let slots = self.slots;
        trace(format_args!(
            "find peer slot for {} among {slots} slots",
            Shown(key)
        ));
        let found = self
            .peers
            .iter()
            .position(|p| p.key.as_deref() == Some(key) && p.matches(auth));
        if found.is_some() {
            return Ok(found);
        }
        let recovered = self.peers.iter().position(|p| {
            p.key.is_none()
                && p.matches(auth)
                && p.hmac.is_some_and(|h| SaltedHmac::of_key(h.salt, key) == h)
        });
        if let Some(i) = recovered {
            trace(format_args!("peer entry {i} key recovered: {}", Shown(key)));
            self.peers[i].key = Some(copy(key)?);
            return Ok(Some(i));
        }
        trace(format_args!("peer not found for {}", Shown(key)));
        Ok(None)
    }

    /// The slot of the peer `wanted` names, by its very salt and HMAC or
    /// by a key that hashes to the HMAC under the salt, which then takes
    /// them if it has none (`cf_ssl_find_peer_by_hmac`).
    fn find_by_hmac(&mut self, wanted: SaltedHmac) -> Option<usize> {
        for (i, peer) in self.peers.iter_mut().enumerate() {
            if !peer.matches(Auth::NONE) {
                continue;
            }
            if peer.hmac == Some(wanted) {
                return Some(i);
            }
            if let Some(key) = &peer.key
                && SaltedHmac::of_key(wanted.salt, key) == wanted
            {
                peer.hmac.get_or_insert(wanted);
                return Some(i);
            }
        }
        None
    }

    /// A slot to add a peer in, made free (`cf_ssl_get_free_peer`): the
    /// first free or holding no session, else one more if there is room,
    /// else the least recently used.
    fn free_slot(&mut self) -> Result<usize, OutOfMemory> {
        let idle = self
            .peers
            .iter()
            .position(|p| p.is_free() || (p.sessions.is_empty() && p.object.is_none()));
        let i = match idle {
            Some(i) => i,
            None if self.peers.len() < self.slots => {
                // Room for every slot at once, as C allocates them.
                if self.peers.capacity() == 0 {
                    self.peers.try_reserve_exact(self.slots)?;
                }
                self.peers.try_push(CachePeer::FREE)?;
                self.peers.len() - 1
            }
            None => {
                let mut oldest = 0;
                for (i, p) in self.peers.iter().enumerate() {
                    if p.age < self.peers[oldest].age {
                        oldest = i;
                    }
                }
                oldest
            }
        };
        self.peers[i].clear();
        Ok(i)
    }

    /// The slot of the peer `key`, found or added (`cf_ssl_add_peer`);
    /// none in a cache of no slot.
    fn add_peer(
        &mut self,
        key: &[u8],
        auth: Auth<'_>,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) -> Result<Option<usize>, OutOfMemory> {
        if let Some(i) = self.find(key, auth, trace)? {
            return Ok(Some(i));
        }
        if self.slots == 0 {
            return Ok(None);
        }
        let i = self.free_slot()?;
        let made = (|| {
            let cert = match (auth.cert, auth.blob) {
                (Some(name), _) => PeerCert::File(copy(name)?),
                (None, true) => PeerCert::Blob,
                (None, false) => PeerCert::None,
            };
            let password = auth.password.map(copy).transpose()?;
            Ok(CachePeer {
                key: Some(copy(key)?),
                hmac: None,
                cert,
                password,
                sessions: Vec::new(),
                object: None,
                age: 0,
            })
        })();
        match made {
            Ok(peer) => {
                self.peers[i] = peer;
                Ok(Some(i))
            }
            Err(OutOfMemory) => Err(OutOfMemory),
        }
    }

    /// Keep `s` for `peer` at `now`, in seconds since 1970
    /// (`cf_scache_add_session`): its lifetime made a default if it has
    /// none, and cut to the most its version is kept. A session out of
    /// date already, or a cache of no slot, keeps nothing.
    pub(crate) fn put(
        &mut self,
        peer: &SessionPeer,
        s: TlsTicket,
        now: i64,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) -> Result<(), OutOfMemory> {
        // One without the library's form is no session, as C's
        // `Curl_ssl_session_create` refuses it.
        let (true, Ok(mut s)) = (self.slots != 0, Kept::of(s)) else {
            return Ok(());
        };
        let until = match s.expiry {
            Expiry::NotSaid => now + DEFAULT_LIFETIME,
            Expiry::At(t) => t.get(),
        };
        let most = if s.version == TLS1_3 {
            MOST_13
        } else {
            MOST_12
        };
        let until = until.min(now + most);
        // Nor past the certificates that verified its peer, which C does
        // not look at.
        let until = s.peer_until.unix().map_or(until, |t| t.min(until));
        s.set_expiry(Expiry::from_unix(until));
        if s.peer_until.past(now) || s.expired(now) {
            trace(format_args!("add, session already expired"));
            return Ok(());
        }
        let key = peer.key();
        let i = match self.add_peer(key, peer.auth(), trace) {
            Ok(Some(i)) => i,
            Ok(None) => return Ok(()),
            Err(OutOfMemory) => {
                trace(format_args!("unable to add scache peer: 27"));
                return Err(OutOfMemory);
            }
        };
        let valid = s.valid_until() - now;
        let per_peer = self.per_peer;
        let slot = &mut self.peers[i];
        if slot.add(s, now, per_peer).is_err() {
            // C's list never fails to take one: the slot is let go
            // rather than left with a session short.
            slot.clear();
            trace(format_args!("unable to add scache peer: 27"));
            return Err(OutOfMemory);
        }
        let n = slot.sessions.len();
        let s = slot.sessions.last().expect("the session just added");
        trace(format_args!(
            "added session for {} [proto=0x{:x}, valid_secs={valid}, alpn={}, \
             earlydata={}, quic_tp={}], peer has {n} sessions now",
            Shown(key),
            s.version,
            Alpn(s.alpn_name()),
            s.earlydata_max,
            yes_no(!s.quic_params.is_empty()),
        ));
        Ok(())
    }

    /// Keep `s`, as it came, for the peer `who` names, at `now`
    /// (`Curl_ssl_session_import`): its lifetime is left as it is. One
    /// out of date is the caller's to leave out, before the cache is
    /// locked. A salted HMAC not 64 bytes long is refused; a cache of no
    /// slot keeps nothing.
    pub(crate) fn import(
        &mut self,
        who: SessionFor<'_>,
        mut s: Kept,
        now: i64,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) -> Result<(), ErrorKind> {
        let oom = |OutOfMemory| ErrorKind::OutOfMemory;
        let slot = match who {
            SessionFor::Key(key) => self.add_peer(key, Auth::NONE, trace).map_err(oom)?,
            SessionFor::SaltedHmac(both) => {
                let wanted = SaltedHmac::from_bytes(both).ok_or(ErrorKind::BadFunctionArgument)?;
                match self.find_by_hmac(wanted) {
                    Some(i) => Some(i),
                    None if self.slots == 0 => None,
                    None => {
                        let i = self.free_slot().map_err(oom)?;
                        self.peers[i].hmac = Some(wanted);
                        Some(i)
                    }
                }
            }
        };
        let Some(i) = slot else {
            return Ok(());
        };
        s.imported(now);
        let per_peer = self.per_peer;
        let peer = &mut self.peers[i];
        if peer.add(s, now, per_peer).is_err() {
            // As in `put`: the slot let go rather than left a session short.
            peer.clear();
            return Err(ErrorKind::OutOfMemory);
        }
        let n = peer.sessions.len();
        match &peer.key {
            Some(key) => trace(format_args!(
                "successfully imported ticket for peer {}, now with {n} tickets",
                Shown(key)
            )),
            None => trace(format_args!(
                "successfully imported ticket for peer without key, now with {n} tickets"
            )),
        }
        Ok(())
    }

    /// The sessions that may go out at `now`, each peer's packed in turn
    /// as far as one packs (`Curl_ssl_session_export`). Those out of date
    /// are dropped, and a peer with sessions and no salted HMAC is given
    /// one, with a salt from `salt`, which it keeps.
    pub(crate) fn export(
        &mut self,
        now: i64,
        salt: &mut dyn FnMut(&mut [u8]) -> Result<(), ErrorKind>,
    ) -> Exported {
        let mut out = Exported::default();
        for peer in &mut self.peers {
            if peer.is_free() || !peer.exportable() {
                continue;
            }
            peer.remove_expired(now);
            if peer.sessions.is_empty() {
                continue;
            }
            out.peers += 1;
            if let Err(stop) = export_peer(peer, salt, &mut out.tickets) {
                out.failed = Some(stop);
                break;
            }
        }
        out
    }

    /// A session to resume for `peer` at `now`, taken from the cache, the
    /// oldest still good (`Curl_ssl_scache_take`).
    pub(crate) fn take(
        &mut self,
        peer: &SessionPeer,
        now: i64,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) -> Option<TlsTicket> {
        let key = peer.key();
        let found = self.find(key, peer.auth(), trace).unwrap_or_default();
        let taken = found.and_then(|i| {
            let slot = &mut self.peers[i];
            slot.remove_expired(now);
            if slot.sessions.is_empty() {
                return None;
            }
            let s = slot.sessions.remove(0);
            self.age += 1;
            slot.age = self.age;
            Some((s, slot.sessions.len()))
        });
        match taken {
            Some((s, left)) => {
                trace(format_args!(
                    "took session for {} [proto=0x{:x}, alpn={}, earlydata={}, quic_tp={}], \
                     {left} sessions remain",
                    Shown(key),
                    s.version,
                    Alpn(s.alpn_name()),
                    s.earlydata_max,
                    yes_no(!s.quic_params.is_empty()),
                ));
                Some(s.into_session())
            }
            None => {
                trace(format_args!("no cached session for {}", Shown(key)));
                None
            }
        }
    }

    /// What the library keeps for `peer` (`Curl_ssl_scache_get_obj`), if
    /// it is of the type `T` that library keeps: a copy of it.
    pub(crate) fn object<T: Any + Clone>(
        &mut self,
        peer: &SessionPeer,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) -> Option<T> {
        let key = peer.key();
        let found = self.find(key, peer.auth(), trace).ok().flatten();
        let object = found.and_then(|i| self.peers[i].object.as_deref());
        trace(format_args!(
            "{} cached session for '{}'",
            if object.is_some() { "Found" } else { "No" },
            Shown(key)
        ));
        object.and_then(|o| o.downcast_ref::<T>()).cloned()
    }

    /// Keep `object` for `peer`, in place of any it had
    /// (`Curl_ssl_scache_add_obj`); in a cache of no slot, nothing is
    /// kept.
    pub(crate) fn put_object(
        &mut self,
        peer: &SessionPeer,
        object: Box<dyn Any + Send>,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) -> Result<(), OutOfMemory> {
        match self.add_peer(peer.key(), peer.auth(), trace) {
            Ok(Some(i)) => {
                self.peers[i].object = Some(object);
                Ok(())
            }
            Ok(None) => {
                trace(format_args!("unable to add scache peer: 0"));
                Ok(())
            }
            Err(OutOfMemory) => {
                trace(format_args!("unable to add scache peer: 27"));
                Err(OutOfMemory)
            }
        }
    }

    /// Forget every session of `peer` (`Curl_ssl_scache_remove_all`).
    pub(crate) fn remove_all(
        &mut self,
        peer: &SessionPeer,
        trace: &mut dyn FnMut(fmt::Arguments<'_>),
    ) {
        if let Ok(Some(i)) = self.find(peer.key(), peer.auth(), trace) {
            self.peers[i].clear();
        }
    }
}

/// Add each session of `peer` to `out`, up to one that does not pack.
fn export_peer(
    peer: &mut CachePeer,
    salt: &mut dyn FnMut(&mut [u8]) -> Result<(), ErrorKind>,
    out: &mut Vec<ExportedTicket>,
) -> Result<(), ExportStop> {
    let hmac = match (peer.hmac, &peer.key) {
        (Some(hmac), _) => hmac,
        (None, Some(key)) => {
            let mut fresh = [0; SALT_LEN];
            salt(&mut fresh).map_err(ExportStop::Other)?;
            let hmac = SaltedHmac::of_key(fresh, key);
            peer.hmac = Some(hmac);
            hmac
        }
        (None, None) => unreachable!("a free peer is not exported"),
    };
    let oom = |OutOfMemory| ExportStop::Other(ErrorKind::OutOfMemory);
    for s in &peer.sessions {
        let packed = spack::pack(s).map_err(ExportStop::Packing)?;
        let ticket = ExportedTicket {
            key: peer.key.as_deref().map(copy).transpose().map_err(oom)?,
            salted_hmac: hmac.bytes(),
            packed,
            valid_until: s.valid_until(),
            version: s.version,
            alpn: s.alpn_name().map(copy).transpose().map_err(oom)?,
            earlydata_max: s.earlydata_max,
        };
        out.try_push(ticket).map_err(oom)?;
    }
    Ok(())
}

/// C's `"yes"` or `"no"` for a flag in a line.
fn yes_no(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

fn copy(bytes: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut v = Vec::new();
    v.try_reserve_exact(bytes.len())?;
    v.try_extend_from_slice(bytes)?;
    Ok(v)
}

/// Bytes as C's `%s` shows them.
pub(super) struct Shown<'a>(pub(super) &'a [u8]);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.0.utf8_chunks() {
            f.write_str(chunk.valid())?;
            for &b in chunk.invalid() {
                write!(f, "{}", char::from(b))?;
            }
        }
        Ok(())
    }
}

/// Where a key is written: counted first, then filled, so the key is one
/// allocation of its length.
trait Sink {
    fn bytes(&mut self, b: &[u8]);
}

/// Counts what would be written.
struct Count(usize);

impl Sink for Count {
    fn bytes(&mut self, b: &[u8]) {
        self.0 += b.len();
    }
}

/// Writes what it is given, as long as memory lasts: once it runs out,
/// nothing more, and the key is not made.
struct Fill {
    key: Vec<u8>,
    out_of_memory: bool,
}

impl Sink for Fill {
    fn bytes(&mut self, b: &[u8]) {
        if !self.out_of_memory && self.key.try_extend_from_slice(b).is_err() {
            self.out_of_memory = true;
        }
    }
}

impl fmt::Write for dyn Sink + '_ {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.bytes(s.as_bytes());
        Ok(())
    }
}

/// C's `CURL_SSLVERSION_*` number of a transfer's oldest version.
fn min_number(v: TlsMinVersion) -> u32 {
    match v {
        TlsMinVersion::Tls1 => 1,
        TlsMinVersion::Tls1_0 => 4,
        TlsMinVersion::Tls1_1 => 5,
        TlsMinVersion::Tls1_2 => 6,
        TlsMinVersion::Tls1_3 => 7,
    }
}

/// C's `CURL_SSLVERSION_MAX_*` number of the newest, shifted down 16.
fn max_number(v: TlsMaxVersion) -> u32 {
    match v {
        TlsMaxVersion::None => 0,
        TlsMaxVersion::Default => 1,
        TlsMaxVersion::Tls1_0 => 4,
        TlsMaxVersion::Tls1_1 => 5,
        TlsMaxVersion::Tls1_2 => 6,
        TlsMaxVersion::Tls1_3 => 7,
    }
}

/// The key a peer's sessions are kept by (`Curl_ssl_peer_key_make`): the
/// origin, then every TLS setting a session must share, each text after
/// its length, and the library; `:G` at the end, or `:L` if a relative
/// path could not be made absolute, so that the key holds only in this
/// directory.
fn peer_key(
    identity: &TlsIdentity,
    origin: &Peer,
    via: Option<&Peer>,
    tls_id: &dyn fmt::Display,
    dial: Dial,
    name: &[u8],
    shown: &[u8],
) -> Result<(Vec<u8>, usize), OutOfMemory> {
    // One pass, as C's dynbuf: the paths in it are resolved once, so the
    // key is what they were then, whatever the directory does after. Room
    // for a key of the usual size and the names is taken at once, so the
    // buffer grows only for a longer one.
    let mut key = Vec::new();
    key.try_reserve(KEY_ROOM + name.len() + shown.len())?;
    let mut fill = Fill {
        key,
        out_of_memory: false,
    };
    write_key(&mut fill, identity, origin, via, tls_id, dial);
    if fill.out_of_memory {
        return Err(OutOfMemory);
    }
    let key_len = fill.key.len();
    fill.key.try_extend_from_slice(name)?;
    fill.key.try_extend_from_slice(shown)?;
    Ok((fill.key, key_len))
}

/// The room taken for a key before it is written: a peer's name and
/// port, its settings and the library's name, and two of its paths at
/// their usual length.
const KEY_ROOM: usize = 256;

fn write_key(
    out: &mut dyn Sink,
    identity: &TlsIdentity,
    origin: &Peer,
    via: Option<&Peer>,
    tls_id: &dyn fmt::Display,
    dial: Dial,
) {
    use fmt::Write as _;
    let w = |out: &mut dyn Sink, args: fmt::Arguments<'_>| {
        out.write_fmt(args).expect("a sink never fails");
    };
    let text = |out: &mut dyn Sink, name: &str, value: &[u8]| {
        w(out, format_args!(":{name}-{}:", value.len()));
        out.bytes(value);
    };
    let mut local = false;
    // A path made absolute if it is not, so that the key holds in another
    // directory; one that cannot be is kept as it is, the key local. On
    // Windows every path is made absolute, its drive and backslashes
    // given (`_fullpath`).
    let mut path = |out: &mut dyn Sink, name: &str, value: Option<&[u8]>| {
        let Some(value) = value.filter(|v| !v.is_empty()) else {
            return;
        };
        if cfg!(windows) || value.first() != Some(&b'/') {
            let real = curl_os::fs::with_c_name(value, |c| {
                curl_os::fs::real_path(c, |abs| text(out, name, abs))
            });
            if real.is_ok() {
                return;
            }
            local = true;
        }
        text(out, name, value);
    };
    let hash = |out: &mut dyn Sink, name: &str, blob: Option<&[u8]>| {
        let Some(blob) = blob.filter(|b| !b.is_empty()) else {
            return;
        };
        let mut sha = Sha256::default();
        sha.update(blob);
        w(out, format_args!(":{name}-"));
        for b in &sha.finish()[..Sha256::LEN] {
            w(out, format_args!("{b:02x}"));
        }
    };
    // Every setting by name, so that one added does not compile until it
    // is keyed here or said why not (`ssl_peer_key_build`).
    let TlsIdentity {
        verify_peer,
        verify_host,
        options,
        // Keyed as what they resolve, below: the CA file and path, and
        // whether the system's store is trusted.
        ca_defaults: _,
        // Keyed as the client's identity it gives or withholds: the
        // certificate the system picks, below; the rest an origin not
        // the first leaves out is out of `options`.
        origin: _,
        // Keyed below, as the context handler's setup.
        context: _,
        // Says only who made it.
        made: _,
    } = identity;
    let TlsOptions {
        min_version,
        max_version,
        ssl_options,
        verify_status,
        // Keyed as they resolve, below.
        ca_file: _,
        ca_path: _,
        ca_blob: _,
        crl_file,
        issuer_cert,
        issuer_cert_blob,
        cert,
        cert_blob,
        cert_type,
        key,
        key_blob,
        key_type,
        // Not keyed, as C keys it not: a session found is matched by it
        // (`SessionPeer::auth`, `cf_ssl_scache_match_auth`).
        key_password: _,
        ciphers,
        tls13_ciphers,
        curves,
        signature_algorithms,
        pinned_key,
        // Keyed below, as where the client's identity comes from.
        engine: _,
        // The handle's, or none of a session's: C keys none of them.
        alpn: _,
        ca_cache: _,
        engine_default: _,
        session_cache: _,
        context: _,
        ech: _,
    } = options;
    w(out, format_args!("{}:", origin.scheme().name()));
    out.bytes(origin.name());
    w(out, format_args!(":{}:KEY-V3", origin.port()));
    // TCP's adds nothing (`ssl_peer_key_add_transport`).
    if dial == Dial::Quic {
        out.bytes(b":QUIC");
    }
    if !*verify_peer {
        out.bytes(b":NO-VRFY-PEER");
    }
    if !*verify_host {
        out.bytes(b":NO-VRFY-HOST");
    }
    if *verify_status {
        out.bytes(b":VRFY-STATUS");
    }
    if (!*verify_peer || !*verify_host)
        && let Some(via) = via.filter(|v| **v != *origin)
    {
        text(out, "CHOST", via.name());
        w(out, format_args!(":CPORT-{}", via.port()));
    }
    // Always: the oldest version is never C's 0.
    w(
        out,
        format_args!(
            ":TLSVER-{}-{}",
            min_number(*min_version),
            max_number(*max_version)
        ),
    );
    let bits = ssl_options.bits();
    if bits != 0 {
        w(out, format_args!(":TLSOPT-{bits:x}"));
    }
    for (name, value) in [
        ("CIPHER", ciphers),
        ("CIPHER13", tls13_ciphers),
        ("CURVES", curves),
        ("SIGALGS", signature_algorithms),
    ] {
        if let Some(value) = value {
            text(out, name, value);
        }
    }
    if *verify_peer {
        path(out, "CA", identity.ca_file());
        path(out, "CApath", identity.ca_path());
        // The system's store as the transfer trusts it, asked for or the
        // build's default: a session verified against it serves no
        // transfer trusting only its own CA.
        if identity.native_ca_store() {
            out.bytes(b":NATIVE-CA");
        }
        path(out, "CRL", crl_file.as_deref());
        path(out, "Issuer", issuer_cert.as_deref());
        hash(out, "CAInfoBlob", identity.ca_blob());
        hash(out, "IssuerBlob", issuer_cert_blob.as_deref());
    }
    hash(out, "CertBlob", cert_blob.as_deref());
    if let Some(pinned) = pinned_key.as_deref().filter(|p| !p.is_empty()) {
        text(out, "Pinned", pinned);
    }
    // The certificate the system picks, given to the first origin alone,
    // whatever `TLSOPT` says: a session it authenticated serves no
    // transfer for which the peer is another origin.
    if identity.auto_client_cert() {
        out.bytes(b":AUTOC");
    }
    path(out, "CCERT", cert.as_deref());
    path(out, "KEY", key.as_deref());
    hash(out, "KEYBlob", key_blob.as_deref());
    for (name, value) in [("CT", cert_type), ("KT", key_type)] {
        if let Some(value) = value.as_deref().filter(|v| !v.is_empty()) {
            w(out, format_args!(":{name}-{}:", value.len()));
            for b in value {
                out.bytes(&[b.to_ascii_uppercase()]);
            }
        }
    }
    if let Some(engine) = identity.view().identity_engine() {
        text(out, "ENGINE", engine);
    }
    // Made under a context handler: kept for transfers whose handler sets
    // contexts up the same way, and, the key naming it in this process
    // alone, never exported. One with no key keeps none (`caches`), and
    // its key finds none. C keys none.
    match identity.context_setup() {
        Some(SetupRef::Keyed(key, _)) => {
            w(out, format_args!(":CTX-{:x}", key.get()));
            local = true;
        }
        Some(SetupRef::Own(_)) => {
            out.bytes(b":CTX-OWN");
            local = true;
        }
        None => {}
    }
    let mut id = Count(0);
    w(&mut id, format_args!("{tls_id}"));
    w(out, format_args!(":IMPL-{}:{tls_id}", id.0));
    out.bytes(if local { b":L" } else { b":G" });
}

#[cfg(test)]
pub(crate) mod tests;
