//! A TLS library for tests, whose wire form a `Conversation` can script
//! and read: a handshake of text lines, then records of ROT13'd bytes.
//!
//! - The client sends `FAKETLS HELLO`, then a blank line: a request's
//!   head, which the peer answers.
//! - The server's flight is `FAKETLS WELCOME` and a blank line, read as
//!   one record of its length.
//! - The client then sends `FAKETLS FINISHED` and a line end, no head,
//!   and the handshake is done.
//! - Each record is `[` four hex digits `]`, then that many bytes with
//!   their letters ROT13'd, so a request's blank line shows through.
//! - Either side says goodbye with `FAKETLS CLOSE` and a blank line.
//!
//! A session allocates nothing past its own box, so what a test counts
//! is the library's. A library made `ticketing` resumes a session the
//! transfer's cache holds, and gives one to keep as its handshake ends,
//! each a ticket of TLS 1.3 good for two hours. A library made `early`
//! gives tickets that allow early data: a session that resumes one, for
//! a transfer that asks, puts its handshake off until its first bytes,
//! which go as records after its hello; the server's flight is
//! `FAKETLS EARLYOK` in place of the welcome where it takes them. A
//! session says its
//! verification of the peer gave its number, counting from 1. A record a send cannot put on the wire whole is
//! kept and sent before anything else: a read that must send first
//! waits to write.

use curl_alloc::Lock;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::ptr::NonNull;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryArc, TryVec as _, try_box};

use super::{
    Alpn, CaDefaults, Checked, Chosen, DriveCall, Expiry, Farewell, Goodbye, On, PeerUntil,
    QuicContextSetup, QuicTls, RecvFailed, SendFailed, ShakeWait, Shaken, Shook, SystemStore,
    TLS1_3, TlsBackend, TlsCx, TlsIdentity, TlsIo, TlsNative, TlsPeer, TlsPeerKind, TlsSent,
    TlsSession, TlsShared, TlsTicket, TlsWait,
};
use crate::conn::io::{Recv, Sent};
use crate::error::ErrorKind;

/// How long its tickets are good for.
const TWO_HOURS: Duration = Duration::from_secs(7200);

/// The client's first flight.
pub const HELLO: &[u8] = b"FAKETLS HELLO\r\n\r\n";
/// The server's answer to it.
pub const WELCOME: &[u8] = b"FAKETLS WELCOME\r\n\r\n";
/// The same, taking the early data sent after the hello.
pub const EARLY_OK: &[u8] = b"FAKETLS EARLYOK\r\n\r\n";
/// The client's last flight, which the handshake ends with.
pub const FINISHED: &[u8] = b"FAKETLS FINISHED\n";
/// Either side's goodbye (close_notify).
pub const CLOSE: &[u8] = b"FAKETLS CLOSE\r\n\r\n";

/// The file of certificates the fake trusts when a transfer names none.
pub const CA_FILE: &str = "/fake/ca-bundle.crt";

/// The most bytes a record carries.
pub const RECORD: usize = 4096;
/// A record's header: `[`, four hex digits, `]`.
const HEADER: usize = 6;
/// The records one call of a goodbye reads past.
pub const GOODBYE_RECORDS: usize = 10;
/// The names a log keeps whole, the rest cut.
const NAME: usize = 64;
/// The receives a log keeps the sizes of.
const ASKED: usize = 32;

/// The fake library: each session it makes notes what it was asked in
/// the log the library shares with the test.
#[derive(Debug)]
pub struct FakeTls {
    log: TryArc<Lock<FakeLog>>,
    /// Each session's handshake waits once for this, as the peer's flight
    /// is read: for the application, the transfer's receiving stopped, as
    /// a verification it finishes later does
    /// (`SSL_ERROR_WANT_RETRY_VERIFY`), or for nothing, as a warning alert
    /// does.
    halts: Option<ShakeWait>,
    /// Each session's peer agrees by ALPN to the first protocol offered.
    agree: bool,
    /// The first session's peer agrees to HTTP/1.1 all the same.
    agree_late: bool,
    /// Each session resumes a ticket kept and gives one to keep.
    tickets: bool,
    /// It gives the ticket on its first read, as TLS 1.3's does, not as
    /// its handshake ends.
    tickets_late: bool,
    /// The early data the tickets given allow.
    early: usize,
    /// Each QUIC session's check of its peer fails.
    quic_unverified: bool,
    /// Each QUIC session resumes a session the transfer may send early
    /// data under: the early data it allows, its protocol and its
    /// connection's transport parameters.
    quic_resumes: Option<(usize, Option<Chosen>, &'static [u8])>,
    /// Each QUIC session resumes a ticket the transfer's cache holds,
    /// and gives one to keep when this says.
    quic_tickets: Option<QuicTickets>,
    /// What each QUIC session's check of its peer says of its
    /// certificate as the handshake ends, an X509 verify result, if it
    /// reports one.
    quic_verify: Option<i64>,
    /// What each session binds a channel with.
    binding: FakeBinding,
    /// What it says it can do.
    support: crate::tls::TlsSupport,
    /// How it says its TLS waits for the origin's record.
    record_wait: crate::tls::RecordWait,
    /// Each session says input may be pending as OpenSSL's filter does
    /// (`input_pending`): from a read that gave bytes until one that
    /// gives none.
    sticky: bool,
    /// Each session says a send took a byte more than it was given, as
    /// a library breaking its contract would.
    oversends: bool,
    /// The calls of each session's goodbye that read data the session
    /// holds already, before it finds the peer's goodbye held too.
    holds: u32,
}

/// When a fake QUIC session gives its ticket to keep: as its handshake
/// ends, or as the connection next reads after it, as a server's
/// `NewSessionTicket` may come in a later packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicTickets {
    AtHandshake,
    After,
}

/// What a fake session binds a channel with, once its handshake is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeBinding {
    /// Nothing, as a library that cannot bind (C's `get_channel_binding`
    /// unset) or a peer with no certificate.
    None,
    /// `tls-server-end-point:` and the session's number, a byte.
    Bound,
    /// The peer's certificate names no digest: nothing, said so.
    NoDigest,
    /// The peer's certificate's signature is not known: the transfer
    /// fails.
    Fails,
}

/// The prefix of a channel binding (RFC 5929's `tls-server-end-point`).
pub const BINDING: &[u8] = b"tls-server-end-point:";

/// The ticket a ticketing fake's handshake gives.
pub const TICKET: &[u8] = b"FAKETLS TICKET";

/// What a fake library's sessions were asked.
#[derive(Clone, Copy, Debug)]
pub struct FakeLog {
    /// Sessions made.
    pub sessions: usize,
    /// The last session's peer: its name (cut at 64 bytes), port and
    /// kind.
    name: [u8; NAME],
    name_len: usize,
    pub port: u16,
    pub kind: Option<TlsPeerKind>,
    /// Whether the last session was to verify its peer.
    pub verify_peer: bool,
    /// The room each receive was given, the first 32.
    asked: [usize; ASKED],
    asked_len: usize,
    /// Handshakes done.
    pub handshakes: usize,
    /// Goodbyes sent, and those that heard the peer's.
    pub closes_sent: usize,
    pub closes_heard: usize,
    /// The multis' states it made, and those dropped since.
    pub states_made: usize,
    pub states_dropped: usize,
    /// The number of the state the last session was handed, counting
    /// from 1 in the order they were made.
    pub state: usize,
    /// Sessions that resumed a ticket, the transfer's cache's or one
    /// given.
    pub resumed: usize,
    /// Of those, the sessions that resumed the ticket given them, their
    /// control connection's.
    pub resumed_given: usize,
    /// What the last session offered by ALPN.
    pub alpn: Option<Alpn>,
    /// What the last QUIC session told of early data under the ticket it
    /// resumed was told (`QuicTls::early_data_decided`), and how many
    /// times sessions were told.
    pub early_decided: Option<bool>,
    pub early_decisions: usize,
    /// The ECH configurations the last session was handed from the
    /// origin's HTTPS record, if any: their first byte and their length.
    pub ech_configs: Option<(u8, usize)>,
    /// How many of the QUIC sessions made were handed ECH configurations.
    pub quic_ech_offered: usize,
    /// Whether the last session was given any of the client's own
    /// identity: a certificate or key, the key's password, a pinned
    /// public key, ECH, or a certificate the system picks.
    pub client_identity: bool,
}

/// Whether `identity` holds any of the client's own identity
/// (`FakeLog::client_identity`).
fn client_identity(identity: &TlsIdentity) -> bool {
    let o = &identity.options;
    // The fake supports no ECH: a transfer asking for it fails
    // (`NotBuiltIn`) before a session is made, so none made has it.
    if o.ech != crate::options::Ech::NONE {
        return true;
    }
    o.cert.is_some()
        || o.cert_blob.is_some()
        || o.cert_type.is_some()
        || o.key.is_some()
        || o.key_blob.is_some()
        || o.key_type.is_some()
        || o.key_password.is_some()
        || o.pinned_key.is_some()
        || identity.auto_client_cert()
}

/// What the fake keeps for a multi: its number, and the log it notes
/// its drop in.
struct FakeState {
    number: usize,
    log: TryArc<Lock<FakeLog>>,
}

impl FakeState {
    fn new(log: &TryArc<Lock<FakeLog>>) -> FakeState {
        let mut l = log.lock().expect("no test panics holding the log");
        l.states_made += 1;
        FakeState {
            number: l.states_made,
            log: log.clone(),
        }
    }
}

impl Drop for FakeState {
    fn drop(&mut self) {
        self.log
            .lock()
            .expect("no test panics holding the log")
            .states_dropped += 1;
    }
}

impl FakeLog {
    /// The last session's peer's name.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    /// The room each receive was given, in order, the first 32.
    pub fn asked(&self) -> &[usize] {
        &self.asked[..self.asked_len]
    }
}

impl FakeTls {
    pub fn new() -> Result<FakeTls, OutOfMemory> {
        let log = FakeLog {
            sessions: 0,
            name: [0; NAME],
            name_len: 0,
            port: 0,
            kind: None,
            verify_peer: false,
            asked: [0; ASKED],
            asked_len: 0,
            handshakes: 0,
            closes_sent: 0,
            closes_heard: 0,
            states_made: 0,
            states_dropped: 0,
            state: 0,
            resumed: 0,
            resumed_given: 0,
            alpn: None,
            early_decided: None,
            early_decisions: 0,
            ech_configs: None,
            quic_ech_offered: 0,
            client_identity: false,
        };
        Ok(FakeTls {
            log: TryArc::try_new(Lock::new(log))?,
            halts: None,
            agree: false,
            agree_late: false,
            tickets: false,
            tickets_late: false,
            early: 0,
            quic_unverified: false,
            quic_resumes: None,
            quic_tickets: None,
            quic_verify: None,
            binding: FakeBinding::None,
            support: SUPPORT,
            record_wait: crate::tls::RecordWait::Plain,
            sticky: false,
            oversends: false,
            holds: 0,
        })
    }

    /// The same, each session holding what the peer sent to its end where
    /// a poll of the socket cannot see it: `calls` calls of its goodbye
    /// read data of it, and the next the peer's goodbye.
    pub fn holding(calls: u32) -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            holds: calls,
            ..FakeTls::new()?
        })
    }

    /// The same, each session saying input may be pending from a read
    /// that gave bytes until one that gives none, as OpenSSL's filter
    /// says (`input_pending`), where the plain fake's say what they hold.
    pub fn sticky_pending() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            sticky: true,
            ..FakeTls::new()?
        })
    }

    /// The same, each session saying a send took a byte more than it was
    /// given.
    pub fn oversending() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            oversends: true,
            ..FakeTls::new()?
        })
    }

    /// The same, saying it can do only what `support` says.
    pub fn supporting(support: crate::tls::TlsSupport) -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            support,
            ..FakeTls::new()?
        })
    }

    /// The same, saying its TLS waits for the origin's record as
    /// `record_wait` words it.
    pub fn waiting_saying(self, record_wait: crate::tls::RecordWait) -> FakeTls {
        FakeTls {
            record_wait,
            ..self
        }
    }

    /// The same, each QUIC session reporting `result` as its check of
    /// the peer's certificate as its handshake ends, which passes.
    pub fn quic_verifying(result: i64) -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            quic_verify: Some(result),
            ..FakeTls::new()?
        })
    }

    /// The same, each QUIC session resuming a ticket kept for its peer,
    /// counted as `resumed`, and giving one to keep as `at` says.
    pub fn quic_ticketing(at: QuicTickets) -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            quic_tickets: Some(at),
            ..FakeTls::new()?
        })
    }

    /// The same, each QUIC session resuming a session that allows `most`
    /// bytes of early data, made for `alpn` with the transport
    /// parameters `params`, which a transfer asking for early data may
    /// send it under.
    pub fn quic_resuming(
        most: usize,
        alpn: Option<Chosen>,
        params: &'static [u8],
    ) -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            quic_resumes: Some((most, alpn, params)),
            ..FakeTls::new()?
        })
    }

    /// The same, each QUIC session's check of its peer failing as an
    /// unknown CA's does.
    pub fn quic_unverified() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            quic_unverified: true,
            ..FakeTls::new()?
        })
    }

    /// The same, ticketing and agreeing, each ticket given allowing
    /// `most` bytes of early data.
    pub fn early(most: usize) -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            tickets: true,
            agree: true,
            early: most,
            ..FakeTls::new()?
        })
    }

    /// The same, each session binding a channel as `binding` says.
    pub fn binding(binding: FakeBinding) -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            binding,
            ..FakeTls::new()?
        })
    }

    /// The same, each session resuming a ticket the transfer's cache
    /// holds for its peer and giving one to keep as its handshake ends.
    pub fn ticketing() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            tickets: true,
            ..FakeTls::new()?
        })
    }

    /// The same, the ticket given on the session's first read, as TLS
    /// 1.3's comes after its handshake.
    pub fn ticketing_late() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            tickets: true,
            tickets_late: true,
            ..FakeTls::new()?
        })
    }

    /// The same, each session's peer agreeing by ALPN to the first
    /// protocol offered, where the plain fake's peers agree to none.
    pub fn agreeing() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            agree: true,
            ..FakeTls::new()?
        })
    }

    /// The same, but for the first session's peer, which agrees to
    /// HTTP/1.1: a server that speaks another protocol on the next
    /// connection.
    pub fn agreeing_late() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            agree_late: true,
            ..FakeTls::agreeing()?
        })
    }

    /// The same, each session pausing the transfer's receiving once, as
    /// the peer's flight is read: the handshake goes on only once the
    /// application unpauses it.
    pub fn pausing() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            halts: Some(ShakeWait::Application),
            ..FakeTls::new()?
        })
    }

    /// The same, each session ending one step of its handshake as the
    /// peer's flight is read, the next to come at once, as GnuTLS's does
    /// at a warning alert.
    pub fn warned() -> Result<FakeTls, OutOfMemory> {
        Ok(FakeTls {
            halts: Some(ShakeWait::Now),
            ..FakeTls::new()?
        })
    }

    /// What its sessions were asked so far.
    pub fn log(&self) -> FakeLog {
        *self.log.lock().expect("no test panics holding the log")
    }
}

/// The hashes it claims: every one, as the reference build's library has.
pub const HASHES: crate::tls::Hashes = crate::tls::Hashes { sha512_256: true };

/// What the fake library can do: everything but Encrypted Client
/// Hello, as OpenSSL's build, so that the core is given whatever a
/// transfer sets.
pub const SUPPORT: crate::tls::TlsSupport = crate::tls::TlsSupport {
    ca_path: true,
    ca_blob: true,
    ca_cache: true,
    cert_info: true,
    pinned_key: true,
    context_handler: true,
    https_proxy: true,
    ciphers: true,
    tls13_ciphers: true,
    curves: true,
    signature_algorithms: true,
    crl_file: true,
    issuer_cert: true,
    issuer_cert_blob: true,
    ech: false,
    cert_status: true,
    engines: true,
};

impl TlsBackend for FakeTls {
    fn id(&self) -> &dyn fmt::Display {
        &"FakeTLS/1.0"
    }

    fn support(&self) -> crate::tls::TlsSupport {
        self.support
    }

    fn hashes(&self) -> crate::tls::Hashes {
        crate::tls::fake::HASHES
    }

    fn record_wait(&self) -> crate::tls::RecordWait {
        self.record_wait
    }

    fn quic_session(
        &self,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        _shared: &TlsShared,
        _setup: QuicContextSetup<'_>,
        cx: &mut TlsCx<'_>,
    ) -> Result<Box<dyn QuicTls>, ErrorKind> {
        let number = {
            let mut log = self.log.lock().expect("no test panics holding the log");
            log.sessions += 1;
            let n = peer.name.len().min(NAME);
            log.name[..n].copy_from_slice(&peer.name[..n]);
            log.name_len = n;
            log.port = peer.port;
            log.kind = Some(peer.kind);
            log.verify_peer = identity.verify_peer;
            log.client_identity = client_identity(identity);
            log.alpn = Some(Alpn::H3);
            log.ech_configs = peer
                .ech_configs
                .map(|c| (c.first().copied().unwrap_or_default(), c.len()));
            log.quic_ech_offered += usize::from(peer.ech_configs.is_some());
            log.sessions
        };
        cx.trace(format_args!("fake QUIC session {number}"));
        // OpenSSL's sends early data under it only for a transfer that
        // asks to.
        let early = match self.quic_resumes {
            Some((most, alpn, params)) if peer.early_data => {
                let mut kept = Vec::new();
                kept.try_extend_from_slice(params)
                    .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                Some(
                    TlsTicket::new(Vec::new(), 0x0304, alpn, most, Expiry::NotSaid)
                        .with_quic_params(kept),
                )
            }
            _ => None,
        };
        if self.quic_tickets.is_some() && cx.caches_sessions() {
            let taken = cx.take_session();
            if taken.as_ref().is_some_and(|t| t.ticket() == Some(TICKET)) {
                self.log
                    .lock()
                    .expect("no test panics holding the log")
                    .resumed += 1;
            }
            cx.return_session(taken);
        }
        try_box(FakeQuicSession {
            log: self.log.clone(),
            number,
            unverified: self.quic_unverified,
            store: false,
            early,
            tickets: self.quic_tickets,
            verify: self.quic_verify,
            handshook: false,
        })
        .map(|b| b as Box<dyn QuicTls>)
        .map_err(|OutOfMemory| ErrorKind::OutOfMemory)
    }

    fn ca_defaults(&self) -> CaDefaults {
        CaDefaults {
            file: Some(CA_FILE),
            path: None,
            system: SystemStore::Asked,
        }
    }

    fn session(
        &self,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        alpn: Alpn,
        shared: &TlsShared,
    ) -> Result<Box<dyn TlsSession>, ErrorKind> {
        let state = shared
            .with(|| FakeState::new(&self.log), |s| s.number)
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?
            .expect("one library per multi in the tests");
        let number = {
            let mut log = self.log.lock().expect("no test panics holding the log");
            log.state = state;
            log.sessions += 1;
            let n = peer.name.len().min(NAME);
            log.name[..n].copy_from_slice(&peer.name[..n]);
            log.name_len = n;
            log.port = peer.port;
            log.kind = Some(peer.kind);
            log.verify_peer = identity.verify_peer;
            log.client_identity = client_identity(identity);
            log.alpn = Some(alpn);
            log.ech_configs = peer
                .ech_configs
                .map(|c| (c.first().copied().unwrap_or_default(), c.len()));
            log.sessions
        };
        let session = FakeSession {
            log: self.log.clone(),
            number,
            made: false,
            halts: self.halts,
            tickets: self.tickets,
            ticket_due: self.tickets_late,
            early: self.early,
            early_data: peer.early_data,
            alpn,
            deferred: None,
            going: false,
            early_taken: 0,
            accepted: false,
            binding: self.binding,
            agreed: match alpn {
                Alpn::None => None,
                Alpn::Http11 => Some(Chosen::Http11),
                Alpn::Http10 => Some(Chosen::Http10),
                Alpn::H2Http11 | Alpn::H2 => Some(Chosen::H2),
                Alpn::H3 => Some(Chosen::H3),
            }
            .map(|chosen| match self.agree_late && number == 1 {
                true => Chosen::Http11,
                false => chosen,
            })
            .filter(|_| self.agree),
            stage: Stage::Hello(0),
            waits: TlsWait::Nothing,
            header: [0; HEADER],
            header_len: 0,
            body: [0; RECORD],
            body_len: 0,
            body_read: 0,
            plain: 0..0,
            sticky: self.sticky,
            oversends: self.oversends,
            holds: self.holds,
            fed: false,
            peer_closed: false,
            out: [0; HEADER + RECORD],
            out_len: 0,
            out_sent: 0,
        };
        Ok(try_box(session).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?)
    }
}

/// How far a session got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Sending its hello, this much sent.
    Hello(usize),
    /// Sending its early data, this much of it put in records.
    Early(usize),
    /// Reading the server's welcome, this much read.
    Welcome(usize),
    /// Sending its finished line, this much sent.
    Finished(usize),
    Open,
    /// Sending its goodbye, this much sent.
    Closing(usize),
    /// Its goodbye sent, waiting for the peer's.
    Closed,
}

struct FakeSession {
    /// A ticket is to be given on the first read.
    ticket_due: bool,
    log: TryArc<Lock<FakeLog>>,
    /// Its number, counting from 1 in the order the library made them:
    /// what it says its verification of the peer gave.
    number: usize,
    /// Its own object is made, at the first step, after the application
    /// set its context up: its `body`, which `native` points at, as its
    /// context is its `out`.
    made: bool,
    /// As the welcome is read, its handshake is to wait once for this,
    /// the transfer's receiving paused where it is the application.
    halts: Option<ShakeWait>,
    /// It resumes a ticket kept and gives one to keep.
    tickets: bool,
    /// The early data the ticket it gives allows.
    early: usize,
    /// The transfer may send early data.
    early_data: bool,
    /// What it offered by ALPN.
    alpn: Alpn,
    /// Its handshake is put off for early data, and goes on once given
    /// it; how much of it the server took is said by its flight.
    deferred: Option<crate::tls::Deferred>,
    going: bool,
    early_taken: usize,
    accepted: bool,
    /// What it binds a channel with.
    binding: FakeBinding,
    /// What its peer agrees to by ALPN, once the handshake is over.
    agreed: Option<Chosen>,
    stage: Stage,
    waits: TlsWait,
    /// The header of the record being read, as far as read.
    header: [u8; HEADER],
    header_len: usize,
    /// The record being read: its length once its header is read, and
    /// how much of it is read; once whole, its bytes not given out yet.
    body: [u8; RECORD],
    body_len: usize,
    body_read: usize,
    plain: std::ops::Range<usize>,
    /// It says input may be pending while `fed` (`input_pending`).
    sticky: bool,
    /// It says a send took a byte more than it was given.
    oversends: bool,
    /// The calls of its goodbye still to read data it holds.
    holds: u32,
    /// Its last read gave bytes.
    fed: bool,
    /// The peer said goodbye.
    peer_closed: bool,
    /// The record being sent, and how much of it went.
    out: [u8; HEADER + RECORD],
    out_len: usize,
    out_sent: usize,
}

impl fmt::Debug for FakeSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeSession")
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

/// What sending a flight came to.
enum Flushed {
    Done,
    Blocked,
}

impl FakeSession {
    fn log(&self) -> curl_alloc::LockGuard<'_, FakeLog> {
        self.log.lock().expect("no test panics holding the log")
    }

    /// Send what is left of `bytes` from `*sent`, once: a send that takes
    /// less is tried again at the next call.
    fn flight(io: &mut TlsIo<'_>, bytes: &[u8], sent: &mut usize) -> io::Result<Flushed> {
        if *sent < bytes.len() {
            match io.send(&bytes[*sent..])? {
                Sent::Bytes(n) => *sent += n.get(),
                Sent::WouldBlock => return Ok(Flushed::Blocked),
            }
        }
        Ok(if *sent == bytes.len() {
            Flushed::Done
        } else {
            Flushed::Blocked
        })
    }

    /// Send the record kept, if one is.
    fn flush(&mut self, io: &mut TlsIo<'_>) -> io::Result<Flushed> {
        let (out, len) = (&self.out, self.out_len);
        let flushed = Self::flight(io, &out[..len], &mut self.out_sent)?;
        if let Flushed::Done = flushed {
            self.out_len = 0;
            self.out_sent = 0;
        }
        Ok(flushed)
    }

    /// Read the next record whole, or the peer's goodbye.
    fn read_record(&mut self, io: &mut TlsIo<'_>) -> io::Result<Option<Recv>> {
        while self.header_len < HEADER {
            match io.recv(&mut self.header[self.header_len..])? {
                Recv::Data(n) => self.header_len += n.get(),
                Recv::WouldBlock => return Ok(Some(Recv::WouldBlock)),
                // An end without a goodbye, between records.
                Recv::Eof if self.header_len == 0 => return Ok(Some(Recv::Eof)),
                Recv::Eof => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        let goodbye = self.header == CLOSE[..HEADER];
        let len = if goodbye {
            CLOSE.len() - HEADER
        } else {
            record_len(&self.header).ok_or(io::ErrorKind::InvalidData)?
        };
        self.body_len = len;
        while self.body_read < len {
            match io.recv(&mut self.body[self.body_read..len])? {
                Recv::Data(n) => self.body_read += n.get(),
                Recv::WouldBlock => return Ok(Some(Recv::WouldBlock)),
                Recv::Eof => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        self.header_len = 0;
        self.body_read = 0;
        if goodbye {
            if self.body[..len] != CLOSE[HEADER..] {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.peer_closed = true;
            self.log().closes_heard += 1;
            return Ok(Some(Recv::Eof));
        }
        rot13(&mut self.body[..len]);
        self.plain = 0..len;
        Ok(None)
    }
}

/// The length a record's header says, if it is one.
fn record_len(header: &[u8; HEADER]) -> Option<usize> {
    if header[0] != b'[' || header[HEADER - 1] != b']' {
        return None;
    }
    let digits = std::str::from_utf8(&header[1..HEADER - 1]).ok()?;
    let len = usize::from_str_radix(digits, 16).ok()?;
    (1..=RECORD).contains(&len).then_some(len)
}

/// Each letter turned 13 places, both ways.
fn rot13(bytes: &mut [u8]) {
    for b in bytes {
        let base = match *b {
            b'a'..=b'z' => b'a',
            b'A'..=b'Z' => b'A',
            _ => continue,
        };
        *b = (*b - base + 13) % 26 + base;
    }
}

impl TlsSession for FakeSession {
    fn handshake(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
        if !self.made {
            if io.configures_context() {
                io.configure_context(TlsNative::other(NonNull::from(&self.out).cast(), None))?;
            }
            // A session given, its control connection's, is resumed
            // before the cache's, as OpenSSL's is.
            let given = io.take_given_session();
            if given.as_ref().is_some_and(|t| t.ticket() == Some(TICKET)) {
                let mut log = self.log();
                log.resumed += 1;
                log.resumed_given += 1;
            } else if self.tickets && io.caches_sessions() {
                let taken = io.take_session();
                if let Some(t) = taken.as_ref().filter(|t| t.ticket() == Some(TICKET)) {
                    self.log().resumed += 1;
                    if let Some(alpn) = t.chosen().filter(|&a| self.alpn.offers(a))
                        && t.earlydata_max > 0
                        && self.early_data
                    {
                        self.deferred = Some(crate::tls::Deferred {
                            most: t.earlydata_max,
                            alpn,
                        });
                    }
                }
                io.return_session(taken);
            }
            self.made = true;
        }
        if let Some(deferred) = self.deferred.filter(|_| !self.going) {
            return Ok(Shaken::Deferred(deferred));
        }
        self.shaken(io, &[])
    }

    fn handshake_early(&mut self, io: &mut TlsIo<'_>, early: &[u8]) -> Result<Shaken, ErrorKind> {
        assert!(self.deferred.is_some(), "a handshake put off");
        self.going = true;
        self.shaken(io, early)
    }

    fn early_accepted(&self) -> bool {
        self.accepted
    }

    /// A ticket it could not keep fails the read before any record is
    /// read, leaving the session as it was; any other failure is fatal.
    fn recv(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> Result<Recv, RecvFailed> {
        if std::mem::take(&mut self.ticket_due) && io.caches_sessions() {
            self.give_ticket(io)
                .map_err(|OutOfMemory| RecvFailed::Retryable(io::ErrorKind::OutOfMemory.into()))?;
        }
        let got = self.recv_open(io, buf);
        self.fed = matches!(got, Ok(Recv::Data(_)));
        got.map_err(RecvFailed::Fatal)
    }

    fn send<'b>(&mut self, io: &mut TlsIo<'_>, bytes: &'b [u8]) -> Result<TlsSent<'b>, SendFailed> {
        let n = self.send_open(io, bytes).map_err(SendFailed::Fatal)?;
        TlsSent::of(bytes, n)
    }

    fn shutdown(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Result<Farewell, ErrorKind> {
        self.goodbye(io, goodbye)
    }

    fn chosen(&self) -> Option<Chosen> {
        let before = matches!(
            self.stage,
            Stage::Hello(_) | Stage::Early(_) | Stage::Welcome(_)
        );
        match self.deferred {
            Some(d) if before => Some(d.alpn),
            _ => self.agreed.filter(|_| !before),
        }
    }

    /// Only once the handshake is over, as before it the peer showed no
    /// certificate.
    fn channel_binding(
        &self,
        notes: &mut dyn crate::tls::BindingNotes,
    ) -> Result<Option<Vec<u8>>, ErrorKind> {
        self.binding_of(notes)
    }

    fn holds(&self) -> usize {
        // What it takes of a send it counts at once.
        0
    }

    fn waits(&self) -> TlsWait {
        self.waits
    }

    fn pending(&self) -> bool {
        !self.plain.is_empty() || (self.sticky && self.fed)
    }

    fn unread(&mut self, _io: &mut TlsIo<'_>) -> bool {
        !self.plain.is_empty()
    }

    fn native(&self) -> Option<TlsNative<'_>> {
        let session = self.made.then(|| NonNull::from(&self.body).cast());
        Some(TlsNative::other(NonNull::from(&self.out).cast(), session))
    }
}

impl FakeSession {
    /// The handshake, as `shake` moves it on: done, its peer taken as
    /// checked, as the fake's peer is never checked.
    fn shaken(&mut self, io: &mut TlsIo<'_>, early: &[u8]) -> Result<Shaken, ErrorKind> {
        Ok(match self.shake(io, early)? {
            Shook::Waits(on) => Shaken::Waiting(on),
            Shook::Done => Shaken::Done(Checked::testing(io)),
        })
    }

    /// The handshake, `early` sent after the hello where it was put off.
    fn shake(&mut self, io: &mut TlsIo<'_>, early: &[u8]) -> Result<Shook, ErrorKind> {
        let failed = |_: io::Error| ErrorKind::SslConnectError;
        loop {
            match self.stage {
                Stage::Hello(mut sent) => {
                    let flushed = Self::flight(io, HELLO, &mut sent).map_err(failed)?;
                    self.stage = Stage::Hello(sent);
                    if let Flushed::Blocked = flushed {
                        return Ok(Shook::Waits(On::Send.into()));
                    }
                    self.stage = match self.deferred {
                        Some(_) => Stage::Early(0),
                        None => Stage::Welcome(0),
                    };
                }
                Stage::Early(taken) => {
                    if let Flushed::Blocked = self.flush(io).map_err(failed)? {
                        return Ok(Shook::Waits(On::Send.into()));
                    }
                    if taken == early.len() {
                        self.early_taken = taken;
                        self.stage = Stage::Welcome(0);
                        continue;
                    }
                    let n = (early.len() - taken).min(RECORD);
                    self.put_record(&early[taken..taken + n]);
                    self.stage = Stage::Early(taken + n);
                }
                Stage::Welcome(read) => {
                    // The flight is read as one record of its length.
                    let mut buf = [0u8; WELCOME.len()];
                    let got = io.recv(&mut buf[read..]).map_err(failed)?;
                    match got {
                        Recv::Data(n) => {
                            let to = read + n.get();
                            let flight = &buf[read..to];
                            let welcome = flight == &WELCOME[read..to];
                            let took = self.deferred.is_some() && flight == &EARLY_OK[read..to];
                            if !welcome && !took {
                                return Err(ErrorKind::SslConnectError);
                            }
                            self.accepted |= took && !welcome;
                            if to == WELCOME.len() {
                                io.verified(self.number as i64);
                            }
                            self.stage = if to == WELCOME.len() {
                                Stage::Finished(0)
                            } else {
                                Stage::Welcome(to)
                            };
                            if to == WELCOME.len()
                                && let Some(on) = self.halts.take()
                            {
                                if on == ShakeWait::Application {
                                    io.pause_recv();
                                }
                                return Ok(Shook::Waits(on));
                            }
                        }
                        Recv::WouldBlock => {
                            return Ok(Shook::Waits(On::Recv.into()));
                        }
                        Recv::Eof => return Err(ErrorKind::SslConnectError),
                    }
                }
                Stage::Finished(mut sent) => {
                    let flushed = Self::flight(io, FINISHED, &mut sent).map_err(failed)?;
                    self.stage = Stage::Finished(sent);
                    if let Flushed::Blocked = flushed {
                        return Ok(Shook::Waits(On::Send.into()));
                    }
                    self.stage = Stage::Open;
                    self.waits = TlsWait::Nothing;
                    self.log().handshakes += 1;
                    if self.tickets && !self.ticket_due && io.caches_sessions() {
                        self.give_ticket(io)
                            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                    }
                    return Ok(Shook::Done);
                }
                Stage::Open | Stage::Closing(_) | Stage::Closed => return Ok(Shook::Done),
            }
        }
    }

    /// Give a ticket to keep, good for two hours from the transfer's time
    /// of day.
    fn give_ticket(&mut self, io: &mut TlsIo<'_>) -> Result<(), OutOfMemory> {
        let mut ticket = Vec::new();
        ticket.try_extend_from_slice(TICKET)?;
        let until = Expiry::after(io.unix_time(), TWO_HOURS);
        let ticket = TlsTicket::new(ticket, TLS1_3, self.agreed, self.early, until);
        io.keep_session(ticket, PeerUntil::UNSEEN);
        Ok(())
    }

    /// A record of `bytes`, at most a record's, kept to send.
    fn put_record(&mut self, bytes: &[u8]) {
        let n = bytes.len();
        assert!((1..=RECORD).contains(&n), "a record's bytes");
        self.out[..HEADER].copy_from_slice(&format_header(n));
        self.out[HEADER..HEADER + n].copy_from_slice(bytes);
        rot13(&mut self.out[HEADER..HEADER + n]);
        self.out_len = HEADER + n;
        self.out_sent = 0;
    }

    fn recv_open(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> io::Result<Recv> {
        {
            let mut log = self.log();
            if log.asked_len < ASKED {
                let i = log.asked_len;
                log.asked[i] = buf.len();
                log.asked_len += 1;
            }
        }
        assert_eq!(self.stage, Stage::Open, "read once the handshake is done");
        loop {
            // What it holds goes first; a record kept to send goes before
            // it reads the peer again.
            if let Some(n) = NonZeroUsize::new(self.plain.len().min(buf.len())) {
                let from = self.plain.start;
                buf[..n.get()].copy_from_slice(&self.body[from..from + n.get()]);
                self.plain.start += n.get();
                self.waits = TlsWait::Nothing;
                return Ok(Recv::Data(n));
            }
            if self.peer_closed {
                return Ok(Recv::Eof);
            }
            if let Flushed::Blocked = self.flush(io)? {
                self.waits = TlsWait::Send;
                return Ok(Recv::WouldBlock);
            }
            if let Some(got) = self.read_record(io)? {
                self.waits = match got {
                    Recv::WouldBlock => TlsWait::Recv,
                    Recv::Data(_) | Recv::Eof => TlsWait::Nothing,
                };
                return Ok(got);
            }
        }
    }

    /// Send from `bytes`: how many went, none if it would have blocked.
    fn send_open(&mut self, io: &mut TlsIo<'_>, bytes: &[u8]) -> io::Result<usize> {
        assert_eq!(self.stage, Stage::Open, "sent once the handshake is done");
        if let Flushed::Blocked = self.flush(io)? {
            self.waits = TlsWait::Send;
            return Ok(0);
        }
        let n = bytes.len().min(RECORD);
        assert!(n > 0, "a send needs bytes");
        self.put_record(&bytes[..n]);
        // Taken whole: what the wire does not take now goes first next.
        self.waits = match self.flush(io)? {
            Flushed::Done => TlsWait::Nothing,
            Flushed::Blocked => TlsWait::Send,
        };
        if self.oversends {
            return Ok(n + 1);
        }
        Ok(n)
    }

    fn goodbye(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Result<Farewell, ErrorKind> {
        self.waits = TlsWait::Nothing;
        let mut records = 0;
        loop {
            match self.stage {
                // No goodbye before the handshake is done.
                Stage::Hello(_) | Stage::Early(_) | Stage::Welcome(_) | Stage::Finished(_) => {
                    return Ok(Farewell::Done);
                }
                // A goodbye is said back to the peer's too, unless only
                // the peer's is waited for.
                Stage::Open if !goodbye.sends() => self.stage = Stage::Closed,
                Stage::Open => self.stage = Stage::Closing(0),
                Stage::Closing(mut sent) => {
                    let flushed =
                        Self::flight(io, CLOSE, &mut sent).map_err(|_| ErrorKind::SendError)?;
                    self.stage = Stage::Closing(sent);
                    if let Flushed::Blocked = flushed {
                        return Ok(Farewell::Waits(On::Send));
                    }
                    self.log().closes_sent += 1;
                    self.stage = Stage::Closed;
                }
                Stage::Closed => {
                    if self.peer_closed {
                        return Ok(Farewell::Done);
                    }
                    if let Some(left) = self.holds.checked_sub(1) {
                        self.holds = left;
                        self.peer_closed = left == 0;
                        return Ok(Farewell::Reading);
                    }
                    if records == GOODBYE_RECORDS {
                        return Ok(Farewell::Reading);
                    }
                    // Records still coming are read past, as a
                    // goodbye's read for the peer's does.
                    records += 1;
                    match self.read_record(io) {
                        Ok(None) => self.plain = 0..0,
                        Ok(Some(Recv::WouldBlock)) => return Ok(Farewell::Waits(On::Recv)),
                        Ok(Some(Recv::Eof | Recv::Data(_))) | Err(_) => {
                            return Ok(Farewell::Done);
                        }
                    }
                }
            }
        }
    }

    fn binding_of(
        &self,
        notes: &mut dyn crate::tls::BindingNotes,
    ) -> Result<Option<Vec<u8>>, ErrorKind> {
        if matches!(
            self.stage,
            Stage::Hello(_) | Stage::Early(_) | Stage::Welcome(_)
        ) {
            return Ok(None);
        }
        match self.binding {
            FakeBinding::None => Ok(None),
            FakeBinding::Bound => {
                let mut bytes = Vec::new();
                bytes
                    .try_extend_from_slice(BINDING)
                    .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                let number = u8::try_from(self.number).expect("a test makes few sessions");
                bytes
                    .try_extend_from_slice(&[number])
                    .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                Ok(Some(bytes))
            }
            FakeBinding::NoDigest => {
                notes.info(format_args!(
                    "certificate exposes no signing digest algorithm, nothing to add to channel binding"
                ));
                Ok(None)
            }
            FakeBinding::Fails => Err(notes.fail(
                ErrorKind::SslInvalidcertstatus,
                format_args!("certificate signature algorithm not recognized"),
            )),
        }
    }
}

/// A record's header for `len` bytes.
fn format_header(len: usize) -> [u8; HEADER] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut h = [b'[', 0, 0, 0, 0, b']'];
    for (i, shift) in [12, 8, 4, 0].into_iter().enumerate() {
        h[1 + i] = HEX[(len >> shift) & 0xf];
    }
    h
}

/// `plain` as the records a peer sends, each as long as it can be.
pub fn records(plain: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut out = Vec::new();
    for chunk in plain.chunks(RECORD) {
        out.try_extend_from_slice(&format_header(chunk.len()))?;
        let at = out.len();
        out.try_extend_from_slice(chunk)?;
        rot13(&mut out[at..]);
    }
    Ok(out)
}

/// What a client sent, as the peer's side reads it: its handshake lines
/// and goodbye as they are, its records' bytes unscrambled.
pub fn read_client(wire: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut out = Vec::new();
    let mut rest = wire;
    while !rest.is_empty() {
        let line = [HELLO, FINISHED, CLOSE]
            .into_iter()
            .find(|line| rest.starts_with(line));
        if let Some(line) = line {
            out.try_extend_from_slice(line)?;
            rest = &rest[line.len()..];
            continue;
        }
        let header: Option<&[u8; HEADER]> = rest.get(..HEADER).and_then(|h| h.try_into().ok());
        let len = header.and_then(record_len);
        match len {
            Some(len) if rest.len() >= HEADER + len => {
                let at = out.len();
                out.try_extend_from_slice(&rest[HEADER..HEADER + len])?;
                rot13(&mut out[at..]);
                rest = &rest[HEADER + len..];
            }
            // Cut short, or not a record: as it is.
            _ => {
                out.try_extend_from_slice(rest)?;
                break;
            }
        }
    }
    Ok(out)
}

/// A QUIC session of the fake's on its own, for the tests of what drives
/// one: its check passes.
pub fn quic_session() -> Result<Box<dyn QuicTls>, OutOfMemory> {
    let session = FakeQuicSession {
        log: FakeTls::new()?.log,
        number: 1,
        unverified: false,
        store: false,
        early: None,
        tickets: None,
        verify: None,
        handshook: false,
    };
    try_box(session).map(|b| b as Box<dyn QuicTls>)
}

/// A QUIC session of the fake's: its handshake is the fake QUIC
/// library's to script; its check passes, or fails as an unknown CA's.
struct FakeQuicSession {
    log: TryArc<Lock<FakeLog>>,
    number: usize,
    unverified: bool,
    /// The trust store is set up (`before_recv`).
    store: bool,
    /// The session it resumes, early data allowed under it.
    early: Option<TlsTicket>,
    /// When it gives a ticket to keep, until it has.
    tickets: Option<QuicTickets>,
    /// The verify result it reports, if any.
    verify: Option<i64>,
    /// Its handshake is done.
    handshook: bool,
}

impl FakeQuicSession {
    /// Give the transfer's cache a ticket, valid two hours from the
    /// transfer's time of day, if it is time to.
    fn keep_ticket(&mut self, cx: &mut TlsCx<'_>, now: QuicTickets) {
        if self.tickets != Some(now) {
            return;
        }
        self.tickets = None;
        let mut ticket = Vec::new();
        if ticket.try_extend_from_slice(TICKET).is_ok() {
            let until = Expiry::after(cx.unix_time(), TWO_HOURS);
            let ticket = TlsTicket::new(ticket, TLS1_3, Some(Chosen::H3), 0, until);
            cx.keep_session(ticket, PeerUntil::UNSEEN);
        }
    }
}

impl QuicTls for FakeQuicSession {
    fn native(&self) -> TlsNative<'_> {
        TlsNative::other(NonNull::dangling(), Some(NonNull::dangling()))
    }

    fn lend(&mut self) -> crate::tls::LentQuicTls<'_> {
        crate::tls::LentQuicTls::other(NonNull::dangling(), Some(NonNull::dangling()))
    }

    fn early_data(&self) -> Option<&TlsTicket> {
        self.early.as_ref()
    }

    fn early_data_decided(&mut self, _cx: &mut TlsCx<'_>, early: bool) -> Result<(), ErrorKind> {
        assert!(self.early.is_some(), "told only under a ticket resumed");
        let mut log = self.log.lock().expect("no test panics holding the log");
        log.early_decided = Some(early);
        log.early_decisions += 1;
        Ok(())
    }

    fn before_recv(&mut self, cx: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        if !self.store {
            self.store = true;
            cx.trace(format_args!("fake QUIC session {} trusts", self.number));
        }
        if self.handshook {
            self.keep_ticket(cx, QuicTickets::After);
        }
        Ok(())
    }

    fn drive(
        &mut self,
        cx: &mut TlsCx<'_>,
        _params: &mut dyn FnMut() -> Option<Vec<u8>>,
        call: &mut dyn FnMut(&mut dyn DriveCall),
    ) {
        let mut drive = FakeDrive { cx, session: self };
        call(&mut drive);
    }
}

/// What a fake QUIC session's drive lends its call.
struct FakeDrive<'d, 'a> {
    cx: &'d mut TlsCx<'a>,
    session: &'d mut FakeQuicSession,
}

impl DriveCall for FakeDrive<'_, '_> {
    fn handshake_done(&mut self) -> Result<Checked, ErrorKind> {
        self.session
            .log
            .lock()
            .expect("no test panics holding the log")
            .handshakes += 1;
        if self.session.unverified {
            let why = format_args!("fake QUIC peer not verified");
            return Err(self.cx.fail(ErrorKind::PeerFailedVerification, why));
        }
        self.cx.info(format_args!("fake QUIC peer verified"));
        if let Some(result) = self.session.verify {
            self.cx.verified(result);
        }
        self.session.handshook = true;
        self.session.keep_ticket(self.cx, QuicTickets::AtHandshake);
        Ok(Checked::testing(self.cx))
    }

    /// The fake HTTP/3 library is scripted with the answer itself.
    fn early_data_accepted(&mut self) -> bool {
        unreachable!("the fake HTTP/3 library does not ask")
    }

    fn with_cx(&mut self, f: &mut dyn FnMut(&mut TlsCx<'_>)) {
        f(self.cx);
    }
}
