//! A fake HTTP/3 library for the core's tests: a connection whose packets
//! out are scripted, whose packets in are kept, and whose events for each
//! packet read are scripted, all through a handle the test keeps.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    clippy::unwrap_used,
    clippy::string_slice
)]

use curl_alloc::Lock;
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use crate::http3::BodyRefused;

use super::{
    ClientSetup, CloseError, CloseKind, ConnEvent, ConnectFailed, Connection, EarlyStart, Event,
    Events, Expiry, Flavour, H3Error, H3Failed, Heard, Http3, Layer, QuicError, StreamEvent,
    StreamId, SubmitFailed,
};
use crate::error::ErrorKind;
use crate::time::Instant;
use crate::tls::{DriveCall, QuicSession, TlsCx};

/// Run `f`, the fake's own bookkeeping, untracked: a library's memory is
/// its own, not the core's to account for, and the torture tests refuse
/// only the core's.
fn own<R>(f: impl FnOnce() -> R) -> R {
    curl_alloc::track::untracked(f)
}

/// What a fake connection tells as it reads a packet, or writes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Told {
    /// The handshake is done; the session checks the peer.
    HandshakeDone,
    MaxBidiStreams(u64),
    Header {
        stream: i64,
        name: Vec<u8>,
        value: Vec<u8>,
    },
    HeadersDone(i64),
    Data(i64, Vec<u8>),
    Closed(i64, u64),
    QuicClosed(i64, u64),
    Blocked(i64),
    Unblocked(i64),
    /// A stream was opened again as its early data was refused, with a
    /// body if so.
    Reopened(i64, bool),
    /// The peer acknowledged this much of the request's body, which it
    /// lets go; more of it to hand is handed as it next writes.
    Acked(usize),
    /// What it tells as it hands the library body bytes.
    BodyRead {
        vecs: usize,
        n: usize,
        eof: bool,
        buffered: usize,
    },
    /// The end of a stream's sending went.
    SendEnded(i64),
    /// The peer ended its sending on a stream: the request's is reset if
    /// it is told so, and the stream closes, as both ends are over.
    PeerEnded(i64),
    /// The HTTP/3 library took this much of a stream's framing.
    Consumed(i64, u64),
    /// HTTP/3 could not be set up, for this reason; the call fails, as
    /// the binding's callback does.
    H3Failed(&'static str),
    /// The HTTP/3 library refused a stream's bytes: the read fails, as
    /// the binding's callback makes it (`cb_recv_stream_data`).
    Refused(i64),
    /// The packet's read fails with this code, the QUIC library's, after
    /// what was told before it: the peer closed the connection, or the
    /// library gave it up.
    ReadFails(i32),
    /// The peer closed the connection: it drains from now on.
    Drains,
    /// Polling what was read, once the call's datagrams are all read,
    /// fails in this layer, as quiche's HTTP/3 poll or its QUIC can.
    PollFails(Layer),
}

/// The script and the record of one connection, shared with the test.
#[derive(Debug, Default)]
pub struct Script {
    /// The packets it writes, in order; none once they are out. An empty
    /// one ends a flight: none is written for it, and the next write
    /// takes up the next flight.
    pub out: VecDeque<Vec<u8>>,
    /// What it tells as it reads each packet, in order; nothing once
    /// they are used.
    pub on_read: VecDeque<Vec<Told>>,
    /// The packets it read, as they came.
    pub read: Vec<(Vec<u8>, u8)>,
    /// A read fails with this code, the QUIC library's.
    pub read_fails: Option<i32>,
    /// Once the scripted packets are written, the next write fails with
    /// this code, the QUIC library's, once.
    pub write_fails: Option<i32>,
    /// Its timer is due in this long, or never.
    pub expiry: Option<Duration>,
    /// A timer that starts as it is first asked about once a request was
    /// submitted and comes due this long after, on the clock, then never
    /// again; and when it is due.
    pub timer: Option<Duration>,
    pub timer_at: Option<Instant>,
    /// What it has to send once its timer ran, as its retransmission.
    pub on_expiry: Vec<Vec<u8>>,
    /// What it has to send as each request is submitted, in turn: the
    /// request's packets, which no egress before can take.
    pub on_submit: VecDeque<Vec<Vec<u8>>>,
    /// Its timer ran this many times.
    pub expired: usize,
    /// Running its timer fails with this code, the QUIC library's: the
    /// connection was idle too long, say.
    pub expiry_fails: Option<i32>,
    pub handshake_done: bool,
    pub draining: bool,
    /// A read or its timer failed, which ends the connection as ngtcp2's
    /// contract does (`ntp2_check_terminal_int`).
    pub ended: bool,
    pub max_payload: usize,
    pub path_max_payload: usize,
    pub send_quantum: usize,
    /// The peer's idle timeout.
    pub idle: Option<Duration>,
    pub keep_alive: Option<Option<Duration>>,
    /// The times the packets it wrote went.
    pub sent_at: Vec<Instant>,
    /// The latest time it was handed, which none after may be before, as
    /// ngtcp2 asserts (`conn_update_timestamp`).
    pub last_ts: Option<Instant>,
    /// The time each packet it read was handed with, and each it wrote.
    pub read_at: Vec<Instant>,
    pub written_at: Vec<Instant>,
    /// A clock moved this much forward as each packet is read or written,
    /// as time passes while the library works.
    pub tick: Option<(crate::time::ManualClock, Duration)>,
    /// The failures it was told, and the close it then says.
    pub failed: Vec<QuicError>,
    pub close: Option<CloseError>,
    /// What the peer closed it with, once it drains.
    pub peer_close: Option<CloseError>,
    /// The requests submitted, their fields as `name: value`.
    pub requests: Vec<Vec<String>>,
    pub windows: Vec<(i64, u64)>,
    pub cancelled: Vec<(i64, u64)>,
    /// The streams whose sending it reset as the peer's ended.
    pub sends_reset: Vec<i64>,
    /// The priorities told of streams, each as its value.
    pub priorities: Vec<(i64, String)>,
    /// What the session's checks said.
    pub checked: Vec<Result<(), ErrorKind>>,
    /// The request's body, on stream 0.
    pub body: FakeBody,
    /// The transport parameters early data was set up with.
    pub early_params: Vec<u8>,
    /// They are refused, in these words.
    pub early_params_refused: Option<&'static str>,
    /// The TLS library would not send early data.
    pub early_tls_refuses: bool,
    /// What starting early data came to.
    pub early: Option<EarlyStart>,
    /// The peer rejects the early data sent.
    pub early_rejected: bool,
    /// The connection may send nothing more now: its congestion window
    /// or the peer's limit on its data is used up.
    pub no_send_room: bool,
    /// Which of C's filters the library is spoken as.
    pub flavour: Flavour,
    /// A request submitted is held back this many times first, as
    /// quiche's flow control holds a stream back.
    pub submit_blocked: usize,
    /// A request submitted is refused with this code, quiche's.
    pub submit_refused: Option<i32>,
    /// A request submitted finds no memory for its stream.
    pub submit_oom: bool,
    /// The library refuses to make the connection at all.
    pub refuse_client: bool,
    /// How many times it was told to close.
    pub closes: usize,
    /// Polling what was read fails next, in this layer.
    pub poll_fails: Option<Layer>,
}

/// A request body as the binding holds it: what was written, handed to
/// the library and acknowledged by the peer; whether it ends after what
/// it holds; and whether the library will read it as it next writes, as
/// nghttp3 does a stream it was told to resume, which it stops at a read
/// that found nothing.
#[derive(Debug, Default)]
pub struct FakeBody {
    pub bytes: Vec<u8>,
    pub handed: usize,
    pub acked: usize,
    pub ended: bool,
    pub reading: bool,
    /// At most this much of it is held, acknowledged bytes let go.
    pub held_max: Option<usize>,
    /// What each write is refused with, if anything.
    pub refused: Option<BodyRefused>,
    /// The body's end is not taken this many times first, as quiche's
    /// flow control may hold it back (`QUICHE_H3_ERR_DONE`).
    pub end_held: usize,
}

impl FakeBody {
    /// What it hands the library as it writes a packet, if it reads it.
    fn hand(&mut self) -> Option<Told> {
        if !self.reading {
            return None;
        }
        let n = self.bytes.len() - self.handed;
        self.handed += n;
        let eof = self.ended;
        if eof || n == 0 {
            self.reading = false;
        }
        Some(Told::BodyRead {
            vecs: n.div_ceil(64 * 1024),
            n,
            eof,
            buffered: self.bytes.len() - self.acked,
        })
    }
}

impl Script {
    /// The library is handed the time `now`: never earlier than before.
    fn at(&mut self, now: Instant) {
        if let Some(last) = self.last_ts {
            assert!(last <= now, "the time went back from {last:?} to {now:?}");
        }
        self.last_ts = Some(now);
    }

    /// The time passes as a packet is read or written at `now`.
    fn packet_at(&mut self, now: Instant, written: bool) {
        let at = if written {
            &mut self.written_at
        } else {
            &mut self.read_at
        };
        own(|| at.push(now));
        if let Some((clock, d)) = &self.tick {
            clock.advance(*d);
        }
    }

    pub fn new() -> Arc<Lock<Script>> {
        Arc::new(Lock::new(Script {
            max_payload: 1200,
            path_max_payload: 1452,
            send_quantum: 12000,
            ..Script::default()
        }))
    }
}

/// The fake library: each connection it makes runs `script`, but for
/// those after the first, which run the scripts of `then` in turn while
/// there are some.
#[derive(Debug)]
pub struct FakeHttp3 {
    pub script: Arc<Lock<Script>>,
    pub then: Lock<VecDeque<Arc<Lock<Script>>>>,
    /// What each `client` was given.
    pub setups: Lock<Vec<ClientSetup>>,
}

impl FakeHttp3 {
    pub fn new(script: Arc<Lock<Script>>) -> FakeHttp3 {
        FakeHttp3 {
            script,
            then: Lock::new(VecDeque::new()),
            setups: Lock::new(Vec::new()),
        }
    }
}

impl Http3 for FakeHttp3 {
    fn client(
        &self,
        setup: &ClientSetup,
        tls: QuicSession,
    ) -> Result<Box<dyn Connection>, ConnectFailed> {
        own(|| self.connection(setup, tls))
    }

    fn version(&self) -> &dyn fmt::Display {
        &"fake-http3/1.0"
    }

    fn flavour(&self) -> Flavour {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flavour
    }
}

impl FakeHttp3 {
    fn connection(
        &self,
        setup: &ClientSetup,
        tls: QuicSession,
    ) -> Result<Box<dyn Connection>, ConnectFailed> {
        let mut setups = self.setups.lock().unwrap_or_else(PoisonError::into_inner);
        let script = match setups.len() {
            0 => None,
            _ => self
                .then
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front(),
        }
        .unwrap_or_else(|| self.script.clone());
        // Without the qlog's directory, which no fake writes to.
        setups.push(ClientSetup {
            local: setup.local,
            remote: setup.remote,
            now: setup.now,
            handshake_timeout: setup.handshake_timeout,
            max_window: setup.max_window,
            stream_window: setup.stream_window,
            qlog: None,
        });
        {
            let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
            s.at(setup.now);
            // A script serving another connection: its handshake starts
            // over.
            s.handshake_done = false;
            if s.refuse_client {
                return Err(ConnectFailed::Refused);
            }
        }
        Ok(Box::new(FakeConnection {
            script,
            tls,
            next_stream: 0,
        }))
    }
}

/// A connection the script drives.
struct FakeConnection {
    script: Arc<Lock<Script>>,
    tls: QuicSession,
    next_stream: i64,
}

impl fmt::Debug for FakeConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FakeConnection")
    }
}

impl FakeConnection {
    /// Tell `told`, inside the session's drive as the libraries do.
    fn tell(&mut self, cx: &mut TlsCx<'_>, told: Vec<Told>, events: Events<'_>) -> Heard {
        let script = self.script.clone();
        let mut heard = Heard::Fine;
        self.tls.drive(cx, &mut || None, &mut |call| {
            for t in &told {
                let stream = |s: i64, event| Event::Stream(StreamId(s), event);
                let event_heard = match t {
                    Told::HandshakeDone => {
                        let checked = call.handshake_done();
                        let passed = checked.as_ref().map(|_| ()).map_err(|kind| *kind);
                        let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
                        own(|| s.checked.push(passed));
                        s.handshake_done = passed.is_ok();
                        drop(s);
                        let early = script.lock().unwrap_or_else(PoisonError::into_inner).early;
                        let rejected = script
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .early_rejected;
                        let event = ConnEvent::HandshakeDone {
                            checked,
                            max_udp_payload: 1452,
                            initial_max_data: 786432,
                            early_data: (early == Some(EarlyStart::Started)).then_some(!rejected),
                        };
                        let h = told_to(call, events, Event::Connection(event));
                        if passed.is_err() { Heard::Failed } else { h }
                    }
                    Told::ReadFails(_) => unreachable!("the read stops before it"),
                    Told::Drains => {
                        script
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .draining = true;
                        Heard::Fine
                    }
                    Told::PollFails(layer) => {
                        let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
                        s.poll_fails = Some(*layer);
                        Heard::Fine
                    }
                    Told::Refused(s) => {
                        told_to(call, events, stream(*s, StreamEvent::ReadFailed));
                        Heard::Failed
                    }
                    Told::H3Failed(why) => {
                        let failed = H3Failed {
                            why,
                            detail: None,
                            out_of_memory: false,
                        };
                        told_to(call, events, Event::Connection(ConnEvent::H3Failed(failed)));
                        Heard::Failed
                    }
                    Told::Acked(n) => {
                        let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
                        let b = &mut s.body;
                        b.acked = (b.acked + n).min(b.handed);
                        if b.handed < b.bytes.len() {
                            b.reading = true;
                        }
                        Heard::Fine
                    }
                    Told::MaxBidiStreams(n) => told_to(
                        call,
                        events,
                        Event::Connection(ConnEvent::MaxBidiStreams(*n)),
                    ),
                    &Told::BodyRead {
                        vecs,
                        n,
                        eof,
                        buffered,
                    } => {
                        let read = StreamEvent::BodyRead {
                            vecs,
                            n,
                            eof,
                            buffered,
                        };
                        told_to(call, events, stream(0, read))
                    }
                    Told::Reopened(s, body) => {
                        let again = StreamEvent::Reopened { body: *body };
                        told_to(call, events, stream(*s, again))
                    }
                    Told::SendEnded(s) => told_to(call, events, stream(*s, StreamEvent::SendEnded)),
                    Told::PeerEnded(s) => {
                        let reset = std::cell::Cell::new(false);
                        let ended = StreamEvent::PeerEnded { reset: &reset };
                        let h = told_to(call, events, stream(*s, ended));
                        if reset.get() {
                            let mut sc = script.lock().unwrap_or_else(PoisonError::into_inner);
                            own(|| sc.sends_reset.push(*s));
                            drop(sc);
                            let reset = StreamEvent::SendReset { answer: Ok(()) };
                            told_to(call, events, stream(*s, reset));
                            let closed = StreamEvent::Closed(H3Error::NO_ERROR);
                            told_to(call, events, stream(*s, closed));
                        }
                        h
                    }
                    Told::Consumed(s, n) => {
                        told_to(call, events, stream(*s, StreamEvent::Consumed(*n)))
                    }
                    Told::Header {
                        stream: s,
                        name,
                        value,
                    } => {
                        let field = StreamEvent::Header {
                            name,
                            value,
                            status: name == b":status",
                        };
                        told_to(call, events, stream(*s, field))
                    }
                    Told::HeadersDone(s) => {
                        told_to(call, events, stream(*s, StreamEvent::HeadersDone))
                    }
                    Told::Data(s, bytes) => {
                        told_to(call, events, stream(*s, StreamEvent::Data(bytes)))
                    }
                    Told::Closed(s, e) => {
                        told_to(call, events, stream(*s, StreamEvent::Closed(H3Error(*e))))
                    }
                    Told::QuicClosed(s, e) => {
                        let closed = StreamEvent::QuicClosed {
                            error: H3Error(*e),
                            answer: Ok(()),
                        };
                        told_to(call, events, stream(*s, closed))
                    }
                    Told::Blocked(s) => told_to(call, events, stream(*s, StreamEvent::Blocked)),
                    Told::Unblocked(s) => told_to(call, events, stream(*s, StreamEvent::Unblocked)),
                };
                if event_heard == Heard::Failed {
                    heard = Heard::Failed;
                    break;
                }
            }
        });
        heard
    }
}

/// Tell `events` of `event`, with the transfer `call` reaches.
fn told_to(call: &mut dyn DriveCall, events: Events<'_>, event: Event<'_>) -> Heard {
    let mut heard = Heard::Fine;
    call.with_cx(&mut |cx| heard = events(cx, &event));
    heard
}

/// The QUIC library's failure `code` in `call`.
pub fn quic_error(call: &'static str, code: i32) -> QuicError {
    QuicError {
        layer: if code == -213 {
            Layer::Crypto
        } else {
            Layer::Quic
        },
        call,
        code,
        text: "ERR_FAKE",
    }
}

impl Connection for FakeConnection {
    fn ingress_done(&mut self, _cx: &mut TlsCx<'_>, _events: Events<'_>) -> Result<(), QuicError> {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        match s.poll_fails.take() {
            Some(layer) => Err(QuicError {
                layer,
                call: "quiche_h3_conn_poll",
                code: -10,
                text: "",
            }),
            None => Ok(()),
        }
    }

    fn read_packets(
        &mut self,
        cx: &mut TlsCx<'_>,
        now: Instant,
        _from: SocketAddr,
        ecn: u8,
        packets: std::slice::Chunks<'_, u8>,
        events: Events<'_>,
    ) -> Result<(), QuicError> {
        for packet in packets {
            let told = {
                let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
                s.at(now);
                own(|| s.read.push((packet.to_vec(), ecn)));
                s.packet_at(now, false);
                if let Some(code) = s.read_fails {
                    s.ended = true;
                    return Err(quic_error("ngtcp2_conn_read_pkt", code));
                }
                s.on_read.pop_front().unwrap_or_default()
            };
            let (told, fails) = match told.iter().position(|t| matches!(t, Told::ReadFails(_))) {
                Some(at) => {
                    let Told::ReadFails(code) = told[at] else {
                        unreachable!("found")
                    };
                    (own(|| told[..at].to_vec()), Some(code))
                }
                None => (told, None),
            };
            match self.tell(cx, told, &mut *events) {
                Heard::Fine => {}
                Heard::Failed => {
                    self.script
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .ended = true;
                    return Err(quic_error("ngtcp2_conn_read_pkt", -502));
                }
            }
            if let Some(code) = fails {
                self.script
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .ended = true;
                return Err(quic_error("ngtcp2_conn_read_pkt", code));
            }
        }
        Ok(())
    }

    fn write_packet(
        &mut self,
        cx: &mut TlsCx<'_>,
        now: Instant,
        buf: &mut [u8],
        events: Events<'_>,
    ) -> Result<Option<std::num::NonZeroUsize>, QuicError> {
        let read = {
            let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
            // quiche holds what it was given as it is given it: it reads
            // no body as it writes a packet.
            if s.flavour == Flavour::Quiche {
                s.body.handed = s.body.bytes.len();
                None
            } else {
                s.body.hand()
            }
        };
        if let Some(told) = read {
            let Told::BodyRead { n, eof, .. } = told else {
                unreachable!("a read")
            };
            let told = own(|| match eof {
                true => vec![told, Told::SendEnded(0)],
                false => vec![told],
            });
            if self.tell(cx, told, events) == Heard::Failed {
                return Err(quic_error("ngtcp2_conn_writev_stream", -502));
            }
            // What it handed goes in a packet of its own: its bytes, or
            // the stream's end.
            if n > 0 || eof {
                let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
                s.at(now);
                let b = &s.body;
                let packet = if n > 0 {
                    &b.bytes[b.handed - n..b.handed]
                } else {
                    &b"FIN"[..]
                };
                let len = packet.len().min(buf.len());
                buf[..len].copy_from_slice(&packet[..len]);
                s.packet_at(now, true);
                return Ok(std::num::NonZeroUsize::new(len));
            }
        }
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        s.at(now);
        if s.out.is_empty()
            && let Some(code) = s.write_fails.take()
        {
            return Err(quic_error("ngtcp2_conn_writev_stream", code));
        }
        let Some(packet) = s.out.pop_front().filter(|p| !p.is_empty()) else {
            return Ok(None);
        };
        assert!(packet.len() <= buf.len(), "a scripted packet fits");
        buf[..packet.len()].copy_from_slice(&packet);
        s.packet_at(now, true);
        Ok(std::num::NonZeroUsize::new(packet.len()))
    }

    fn before_recv(&mut self, cx: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        self.tls.before_recv(cx)
    }

    fn tls(&self) -> &QuicSession {
        &self.tls
    }

    fn early_data_decided(&mut self, cx: &mut TlsCx<'_>, early: bool) -> Result<(), ErrorKind> {
        self.tls.early_data_decided(cx, early)
    }

    fn sent_at(&mut self, now: Instant) {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        s.at(now);
        own(|| s.sent_at.push(now));
    }

    fn max_payload(&self) -> usize {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_payload
    }

    fn path_max_payload(&self) -> usize {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .path_max_payload
    }

    fn send_quantum(&self) -> usize {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send_quantum
    }

    fn expiry(&self, now: Instant) -> Expiry {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(d) = s.timer.filter(|_| !s.requests.is_empty()) {
            let at = *s.timer_at.get_or_insert(now.after(d));
            return match at.since(now) {
                Duration::ZERO => Expiry::Due,
                left => Expiry::In(left),
            };
        }
        match s.expiry {
            None => Expiry::Never,
            Some(Duration::ZERO) => Expiry::Due,
            Some(d) => Expiry::In(d),
        }
    }

    fn handle_expiry(
        &mut self,
        _cx: &mut TlsCx<'_>,
        now: Instant,
        _events: Events<'_>,
    ) -> Result<(), QuicError> {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        s.at(now);
        if let Some(code) = s.expiry_fails {
            s.ended = true;
            return Err(quic_error("ngtcp2_conn_handle_expiry", code));
        }
        s.expired += 1;
        s.expiry = None;
        s.timer = None;
        let resent = std::mem::take(&mut s.on_expiry);
        own(|| s.out.extend(resent));
        Ok(())
    }

    fn handshake_done(&self) -> bool {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .handshake_done
    }

    fn set_early_params(&mut self, params: &[u8]) -> Result<(), &'static str> {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        s.early_params = own(|| params.to_vec());
        match s.early_params_refused {
            Some(why) => Err(why),
            None => Ok(()),
        }
    }

    fn start_early(&mut self) -> Result<EarlyStart, H3Failed> {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        let start = match s.early_tls_refuses {
            true => EarlyStart::Refused,
            false => EarlyStart::Started,
        };
        s.early = Some(start);
        Ok(start)
    }

    fn draining(&self) -> bool {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .draining
    }

    fn ended(&self) -> bool {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ended
    }

    fn restricted(&self) -> bool {
        self.ended()
    }

    fn peer_idle_timeout(&self) -> Option<Duration> {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .idle
    }

    fn set_keep_alive(&mut self, every: Option<Duration>) {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keep_alive = Some(every);
    }

    fn send_room(&self) -> bool {
        !self
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .no_send_room
    }

    fn failed(&mut self, error: QuicError) -> bool {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        own(|| s.failed.push(error));
        if s.close.is_none() {
            s.close = Some(CloseError {
                kind: CloseKind::Transport,
                code: u64::from(error.code.unsigned_abs()),
            });
        }
        // As the binding's: ngtcp2's fatal codes, its dropped connection
        // and its idle close.
        error.code <= -500 || error.code == -232 || error.code == -238
    }

    fn close_error(&self) -> CloseError {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .close
            .unwrap_or(CloseError {
                kind: CloseKind::Transport,
                code: 0,
            })
    }

    fn closed_with(&self) -> Option<CloseError> {
        let s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        s.draining.then_some(s.peer_close).flatten()
    }

    fn write_close(&mut self, now: Instant, buf: &mut [u8]) -> Result<usize, QuicError> {
        {
            let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
            s.at(now);
            s.closes += 1;
        }
        // Told to close with no room for the packet that says so, as
        // quiche's filter closes it, it writes none.
        if buf.is_empty() {
            return Ok(0);
        }
        buf[..5].copy_from_slice(b"CLOSE");
        Ok(5)
    }

    fn submit_request(
        &mut self,
        fields: &[(&[u8], &[u8])],
        body: bool,
    ) -> Result<StreamId, SubmitFailed> {
        {
            let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
            if s.submit_oom {
                return Err(SubmitFailed::OutOfMemory);
            }
            if let Some(code) = s.submit_refused {
                return Err(SubmitFailed::Refused {
                    stream: StreamId(-1),
                    error: quic_error("quiche_h3_send_request", code),
                });
            }
            if s.submit_blocked > 0 {
                s.submit_blocked -= 1;
                return Err(SubmitFailed::Blocked {
                    error: quic_error("quiche_h3_send_request", -13),
                });
            }
        }
        own(|| {
            let lines = fields
                .iter()
                .map(|(n, v)| format!("{}: {}", curl_alloc::Lossy(n), curl_alloc::Lossy(v)))
                .collect();
            let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
            s.requests.push(lines);
            // The library reads a body as it first writes the stream.
            s.body.reading = body;
            if let Some(packets) = s.on_submit.pop_front() {
                s.out.extend(packets);
            }
        });
        let id = self.next_stream;
        self.next_stream += 4;
        Ok(StreamId(id))
    }

    fn write_body(
        &mut self,
        _stream: StreamId,
        bytes: &[u8],
        eos: bool,
    ) -> Result<crate::http3::Took, BodyRefused> {
        let mut s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        let b = &mut s.body;
        if let Some(refused) = b.refused {
            return Err(refused);
        }
        let room = b
            .held_max
            .map_or(usize::MAX, |max| max - (b.bytes.len() - b.acked));
        let n = bytes.len().min(room);
        own(|| b.bytes.extend_from_slice(&bytes[..n]));
        let mut ended = eos && n == bytes.len();
        if ended && b.end_held > 0 {
            b.end_held -= 1;
            ended = false;
        }
        if ended {
            b.ended = true;
        }
        Ok(crate::http3::Took { bytes: n, ended })
    }

    fn body_in_flight(&self, _stream: StreamId) -> usize {
        let s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        s.body.handed - s.body.acked
    }

    fn body_buffered(&self, _stream: StreamId) -> usize {
        let s = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        s.body.bytes.len() - s.body.acked
    }

    fn set_priority(
        &mut self,
        stream: StreamId,
        priority: crate::options::Priority,
    ) -> Result<(), QuicError> {
        own(|| {
            self.script
                .lock()
                .unwrap()
                .priorities
                .push((stream.0, priority.to_string()));
        });
        Ok(())
    }

    fn resume(&mut self, _stream: StreamId) {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .body
            .reading = true;
    }

    fn cancel(&mut self, stream: StreamId, error: H3Error) {
        own(|| {
            self.script
                .lock()
                .unwrap()
                .cancelled
                .push((stream.0, error.0))
        });
    }

    fn extend_stream_window(&mut self, stream: StreamId, n: u64) {
        own(|| {
            self.script
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .windows
                .push((stream.0, n))
        });
    }
}
