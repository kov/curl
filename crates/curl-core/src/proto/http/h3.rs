//! A request over HTTP/3: its stream (`cf-ngtcp2.c`'s `h3_stream_ctx`,
//! and `cf-quiche.c`'s, whose traces its flavour's are).
//!
//! The request is made as for HTTP/1 and its head turned into the
//! stream's fields as it is sent, as for HTTP/2. Each call the request
//! makes on the connection reads what came first or last, sends what the
//! library has to send, and sets the library's timer (`cf_ngtcp2_send`,
//! `cf_ngtcp2_recv`); what the library reads for a stream reaches the
//! stream's transfer as it reads it, as C's callbacks write it: the head
//! a line at a time, `HTTP/3 200 \r\n` first, and the body as it comes.

use super::*;
use crate::conn::layer::LayerCx;
use crate::conn::mux::Routes;
use crate::conn::quic::{LayersIo, Quic, QuicIo, RecvRoom, STREAM_WINDOW_INITIAL, SocketIo, Via};
use crate::error::AGAIN_NUMBER;
use crate::http3::{Flavour, H3Error, Heard, StreamEvent, StreamId};
use crate::options::Priority;
use crate::proto::http2::fields_of;
use crate::proto::http3::H3Conn;
use crate::text::Text;

/// The most a stream's receive window opens to
/// (`H3_STREAM_WINDOW_SIZE_MAX`).
const STREAM_WINDOW_MAX: u64 = 10 * 1024 * 1024;

/// What of the body the library is first given to hold in flight
/// (`H3_STREAM_SEND_BUF_INITIAL`), and the step it is adjusted by as
/// the library keeps more or less (`cf_ngtcp2_send`'s `delta`).
const SEND_IDEAL_INITIAL: usize = 32 * 1024;
const SEND_IDEAL_STEP: usize = 2 * 1024;

/// A request's stream, and what came of it (`h3_stream_ctx`).
#[derive(Debug)]
pub(super) struct H3Stream {
    /// Set up on the connection, as the request first went
    /// (`Curl_cf_ngtcp2_h3_stream_setup`).
    set_up: bool,
    /// Its id, once its head went.
    id: Option<StreamId>,
    /// The body bytes received, and how far the peer may send
    /// (`rx_offset`, `rx_offset_max`).
    rx_offset: u64,
    rx_offset_max: u64,
    /// How much of the body the library should hold in flight
    /// (`tx_in_flight_ideal`).
    send_ideal: usize,
    /// The response's status (`status_code`).
    status: u16,
    /// Writing the response failed (`xfer_result`): nothing more is
    /// written.
    failed: Option<ErrorKind>,
    /// The final head is whole (`resp_hds_complete`).
    head_done: bool,
    /// How the stream ended, once it did (`closed`, `reset`, `error3`).
    ended: Option<Ended>,
    /// Nothing more of the request goes: it has no body, or the body's
    /// end is with the QUIC library (`send_closed`).
    send_closed: bool,
    /// All there is of the body is in the library's hands: the last of
    /// it came with the sender's `eos` (`sendbuf_eos`). An upload cut
    /// short never says so, and its stream ends without an end of
    /// stream (upstream 16ba028563).
    body_eos: bool,
    /// The peer's flow control holds its sending back
    /// (`quic_flow_blocked`).
    flow_blocked: bool,
    /// The priority its server was told (`rfc9218prio`).
    told: Priority,
}

/// How a request's stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    /// It closed: the peer closed it with no error, or the request
    /// stopped it.
    Closed,
    /// The peer reset it with this error.
    Reset(H3Error),
}

/// What of a request's sending its connection weighs as the transfer's
/// pollset is made (`cf_ngtcp2_adjust_pollset`): its stream, how much of
/// its body is to be in flight, and whether the peer holds it back.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamSend {
    pub(crate) stream: StreamId,
    pub(crate) ideal: usize,
    pub(crate) flow_blocked: bool,
}

impl Default for H3Stream {
    fn default() -> Self {
        H3Stream {
            set_up: false,
            id: None,
            rx_offset: 0,
            rx_offset_max: STREAM_WINDOW_INITIAL,
            send_ideal: SEND_IDEAL_INITIAL,
            status: 0,
            failed: None,
            head_done: false,
            ended: None,
            send_closed: false,
            body_eos: false,
            flow_blocked: false,
            told: Priority::default(),
        }
    }
}

impl H3Stream {
    /// All of the body is in the library's hands.
    pub(super) fn body_eos(&self) -> bool {
        self.body_eos
    }

    /// What its connection weighs of its sending, once it is open.
    pub(super) fn sending(&self) -> Option<StreamSend> {
        self.id.map(|stream| StreamSend {
            stream,
            ideal: self.send_ideal,
            flow_blocked: self.flow_blocked,
        })
    }

    /// The id C traces it by: -1 before it opened.
    fn shown_id(&self) -> i64 {
        self.id.map_or(-1, |id| id.0)
    }
}

/// What a request's call on the connection came to, short of a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Called {
    /// What it did is done: the stream ended, or the bytes went.
    Done,
    /// Nothing more for now (`CURLE_AGAIN`).
    Again,
}

/// The number C traces for a call's result.
fn code(r: Result<Called, ErrorKind>) -> u16 {
    match r {
        Ok(Called::Done) => 0,
        Ok(Called::Again) => AGAIN_NUMBER,
        Err(kind) => kind.number(),
    }
}

/// The first of two results that failed for good (`Curl_1st_fatal`).
fn first_fatal(
    a: Result<Called, ErrorKind>,
    b: Result<(), ErrorKind>,
) -> Result<Called, ErrorKind> {
    match (a, b) {
        (Err(_), _) => a,
        (_, Err(kind)) => Err(kind),
        _ => a,
    }
}

/// What a request's calls on its connection reach: the step, the request
/// with its stream, the connection with its session taken out, and who
/// each of the session's streams is for. Its socket is the connection's;
/// what the library tells of a stream goes to the stream's transfer.
struct H3Step<'a, 'c, H: Host> {
    cx: &'a mut StepCx<'c, H>,
    req: &'a mut Request,
    lease: &'a mut ConnLease,
    routes: &'a mut Routes<StreamId, ()>,
    /// The receive windows the library's reading opened, each by as much,
    /// for the step to open on the connection once the call returns: the
    /// connection's, so that its room is not made again for each step.
    extends: &'a mut Vec<(StreamId, u64)>,
    /// A window could not be kept for want of memory.
    oom: bool,
    /// Which of C's filters the connection is spoken as.
    flavour: Flavour,
}

impl<H: Host> LayerCx for H3Step<'_, '_, H> {
    fn now(&self) -> crate::time::Instant {
        self.cx.now()
    }

    fn trace(&mut self) -> Option<&mut dyn crate::conn::layer::Trace> {
        LayerCx::trace(&mut *self.cx)
    }

    fn failures(&mut self) -> Option<&mut dyn crate::conn::layer::Failures> {
        LayerCx::failures(&mut *self.cx)
    }

    fn transfer(&mut self) -> Option<&mut dyn crate::conn::layer::ForTransfer> {
        LayerCx::transfer(&mut *self.cx)
    }

    fn tls_sessions(&mut self) -> Option<&mut dyn crate::conn::layer::TlsSessions> {
        LayerCx::tls_sessions(&mut *self.cx)
    }

    fn early_data(&mut self) -> Option<&mut dyn crate::conn::layer::EarlyData> {
        LayerCx::early_data(&mut *self.cx)
    }

    fn quic_timer(&mut self) -> Option<&mut dyn crate::conn::layer::QuicTimer> {
        LayerCx::quic_timer(&mut *self.cx)
    }

    /// What the library told of a stream, handed to its transfer: the
    /// stepping one's own, a sibling's, or none, as C's callbacks find
    /// the stream's transfer by its user data.
    fn h3_event(&mut self, stream: StreamId, event: &StreamEvent<'_>) -> Heard {
        // The packet's writer says so, whichever transfer the stream is
        // (`read_pkt_to_send`).
        if let StreamEvent::Blocked = *event
            && self.flavour == Flavour::Ngtcp2
        {
            let id = stream.0;
            trace::of(
                &mut *self.cx,
                Component::Http3,
                format_args!("[{id}] block quic flow"),
            );
        }
        let me = self.cx.me;
        let own = self.req.wire.h3().and_then(|s| s.id);
        let mut extend = None;
        let flavour = self.flavour;
        let heard = if own == Some(stream) {
            self.req
                .h3_event(&mut *self.cx, &mut *self.lease, flavour, event, &mut extend)
        } else {
            let to = self.routes.route_of(stream).filter(|&to| to != me);
            let lease = &mut *self.lease;
            let told = to.and_then(|to| {
                let told = self.cx.lend_sibling(to, |scx, sib| {
                    let blocked = sib.h3_stream().flow_blocked;
                    let heard = sib.h3_event(scx, lease, flavour, event, &mut extend);
                    (heard, wakes_sibling(event, blocked))
                });
                if let Some((_, true)) = told {
                    self.cx.wake(to);
                }
                told.map(|(heard, _)| heard)
            });
            told.unwrap_or_else(|| crate::conn::quic::unrouted(&mut *self.cx, stream, event))
        };
        if let Some(n) = extend
            && self.extends.try_push((stream, n)).is_err()
        {
            self.oom = true;
            return Heard::Failed;
        }
        heard
    }

    fn recv_room(&mut self) -> Option<&mut RecvRoom> {
        LayerCx::recv_room(&mut *self.cx)
    }

    fn recv_buf(&mut self) -> Option<&mut crate::conn::buf::XferBuf> {
        LayerCx::recv_buf(&mut *self.cx)
    }
}

/// Whether what the library told of a sibling's stream has the sibling
/// run when its turn next comes: its head complete, its stream closed or
/// reset, or its flow unblocked once it was blocked; C's callbacks mark it
/// dirty for these alone (`cb_h3_end_headers`, `cb_h3_stream_close`,
/// `cb_extend_max_stream_data`). Its body, written to it as it is read,
/// does not.
fn wakes_sibling(event: &StreamEvent<'_>, was_blocked: bool) -> bool {
    match event {
        StreamEvent::HeadersDone | StreamEvent::Closed(_) => true,
        StreamEvent::Unblocked | StreamEvent::Reopened { .. } => was_blocked,
        _ => false,
    }
}

/// The connection's transport says where its datagrams go: on its own
/// socket, or through the layers of the stream it is layered over.
impl<H: Host> QuicIo for H3Step<'_, '_, H> {
    fn via(&mut self) -> Via<'_> {
        if self.lease.conn().datagram_socket().is_some() {
            Via::Socket(self)
        } else {
            Via::Layers(self)
        }
    }
}

impl<H: Host> SocketIo for H3Step<'_, '_, H> {
    fn socket(&self) -> &dyn crate::conn::io::Socket {
        self.lease
            .conn()
            .datagram_socket()
            .expect("asked of a QUIC connection over its own socket")
    }
}

impl<H: Host> LayersIo for H3Step<'_, '_, H> {
    fn send_below(&mut self, datagram: &[u8]) -> Result<crate::conn::io::Sent, ErrorKind> {
        let sent = self
            .lease
            .get()
            .carrier()
            .layers()
            .send(&mut *self.cx, datagram);
        sent.map_err(|_| self.below_failed(ErrorKind::SendError))
    }

    fn recv_below(&mut self, buf: &mut [u8]) -> Result<crate::conn::io::Recv, ErrorKind> {
        let got = self.lease.get().carrier().layers().recv(&mut *self.cx, buf);
        got.map_err(|_| self.below_failed(ErrorKind::RecvError))
    }

    fn flush_below(&mut self) -> Result<(), ErrorKind> {
        let flushed = self.lease.get().carrier().layers().flush(&mut *self.cx);
        flushed
            .map(|_| ())
            .map_err(|_| self.below_failed(ErrorKind::SendError))
    }
}

impl<H: Host> H3Step<'_, '_, H> {
    /// A layer's own failure, if one failed of its own; else `kind`.
    fn below_failed(&self, kind: ErrorKind) -> ErrorKind {
        match self.lease.query(crate::conn::layer::LayerQuery::Failure) {
            Some(crate::conn::layer::LayerAnswer::Failure(own)) => own,
            _ => kind,
        }
    }

    /// The receive windows the library's reading opened, opened on the
    /// connection now that its call returned (`cf_ngtcp2_upd_rx_win`'s
    /// `ngtcp2_conn_extend_max_stream_offset`).
    fn open_windows(&mut self, quic: &mut Quic) -> Result<(), ErrorKind> {
        for (stream, n) in self.extends.drain(..) {
            quic.extend_stream_window(stream, n);
        }
        if std::mem::take(&mut self.oom) {
            return Err(ErrorKind::OutOfMemory);
        }
        Ok(())
    }

    fn stream(&mut self) -> &mut H3Stream {
        self.req.h3_stream()
    }
}

impl Request {
    fn h3_stream(&mut self) -> &mut H3Stream {
        match &mut self.wire {
            Wire::H3(s) => s,
            _ => unreachable!("a request over HTTP/3"),
        }
    }

    /// Run `f` with the connection's session taken off it and a step over
    /// the rest, and put the session back after.
    fn with_h3<H: Host, R>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        f: impl FnOnce(&mut H3Step<'_, '_, H>, &mut Quic) -> R,
    ) -> R {
        let speaks = "an HTTP/3 connection";
        crate::lent::Lent::with(
            lease,
            |l| l.get().session_home().expect(speaks),
            |lease, session| {
                let crate::conn::mux::Session::H3(h3) = session else {
                    panic!("an HTTP/3 connection");
                };
                self.with_h3_out(cx, lease, h3, f)
            },
        )
        .expect("its session is driven by one step at a time")
    }

    /// `with_h3`, its session out of the connection.
    fn with_h3_out<H: Host, R>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        h3: &mut H3Conn,
        f: impl FnOnce(&mut H3Step<'_, '_, H>, &mut Quic) -> R,
    ) -> R {
        let H3Conn {
            quic,
            routes,
            extends,
        } = h3;
        let mut step = H3Step {
            cx,
            req: self,
            lease,
            routes,
            extends,
            oom: false,
            flavour: quic.flavour(),
        };
        let failures = quic.failures();
        let r = f(&mut step, quic);
        if quic.failures() != failures {
            // The connection's failure is every stream's on it: each other
            // transfer runs now to meet it, not at its own socket's event
            // or timer, which may never come once the connection closed.
            let me = step.cx.me;
            for to in step.routes.others(me) {
                step.cx.wake(to);
            }
        }
        // What a failed call opened is not opened later, by another step.
        step.extends.clear();
        r
    }

    /// What the server sent is read and what the connection holds sent,
    /// its timer set again, while the transfer moves nothing: ngtcp2's,
    /// not once the connection is shutting down
    /// (`cf_ngtcp2_cmn_maintenance`).
    pub(super) fn h3_maintain<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        self.with_h3(cx, lease, |step, quic| {
            if step.flavour != Flavour::Ngtcp2 || quic.shutdown_started() {
                return Ok(());
            }
            let r = quic
                .ingress(step)
                .and_then(|()| step.open_windows(quic))
                .and_then(|()| quic.egress(step))
                .and_then(|()| quic.set_expiry(step));
            let code = r.map_or_else(ErrorKind::number, |()| 0);
            trace::of(
                &mut *step.cx,
                Component::Http3,
                format_args!("maintenance() -> {code}"),
            );
            r
        })
    }

    /// The transfer's priority changed outside its step: its server is
    /// told.
    pub(super) fn h3_tell_priority<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) {
        self.with_h3(cx, lease, |step, quic| tell_priority(step, quic));
    }

    /// Send what of the request is in `out[sent..end]`, the last of it if
    /// `eos` (`cf_ngtcp2_send`): what came is read first; the head opens
    /// the stream with its fields. Whether it failed, and how much was
    /// taken, failing or not.
    pub(super) fn h3_send<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        end: usize,
        eos: bool,
    ) -> (Result<(), ErrorKind>, usize) {
        let start = self.sent;
        let len = end - start;
        let (r, n) = self.with_h3(cx, lease, |step, quic| {
            let mut n = 0;
            if let Err(kind) = quic.verified() {
                send_said(step, len, eos, kind.number(), n);
                return (Err(kind), n);
            }
            let r = 'out: {
                if let Err(kind) = quic.ingress(step).and_then(|()| step.open_windows(quic)) {
                    break 'out Err(kind);
                }
                let s = step.stream();
                let id = s.shown_id();
                if s.id.is_none() {
                    if quic.shutdown_started() {
                        trace::of(
                            &mut *step.cx,
                            Component::Http3,
                            format_args!("cannot open stream on closed connection"),
                        );
                        break 'out Err(ErrorKind::SendError);
                    }
                    match open(step, quic, start..end, eos) {
                        Ok(Some(taken)) => n = taken,
                        Ok(None) => break 'out Ok(Called::Again),
                        Err(kind) => {
                            let code = kind.number();
                            trace::of(
                                &mut *step.cx,
                                Component::Http3,
                                format_args!("failed to open stream -> {code}"),
                            );
                            break 'out Err(kind);
                        }
                    }
                } else if let Some(kind) = s.failed {
                    trace::of(
                        &mut *step.cx,
                        Component::Http3,
                        format_args!("[{id}] xfer write failed"),
                    );
                    close(step, quic);
                    break 'out Err(kind);
                } else if s.ended.is_some() {
                    if s.head_done {
                        // The server is done with the request: what is left
                        // of its body is dropped, as no transport failed.
                        trace::of(
                            &mut *step.cx,
                            Component::Http3,
                            format_args!("[{id}] discarding dataon closed stream with response"),
                        );
                        n = len;
                        break 'out Ok(Called::Done);
                    }
                    trace::of(
                        &mut *step.cx,
                        Component::Http3,
                        format_args!("[{id}] send_body(len={len}) -> stream closed"),
                    );
                    break 'out Err(ErrorKind::Http3);
                } else if quic.shutdown_started() {
                    trace::of(
                        &mut *step.cx,
                        Component::Http3,
                        format_args!("cannot send on closed connection"),
                    );
                    break 'out Err(ErrorKind::SendError);
                } else {
                    let Some(stream) = s.id else {
                        unreachable!("the stream opened above")
                    };
                    if quic.body_in_flight(stream) >= s.send_ideal {
                        // As much is in flight as is meant to be: no
                        // more until some is acknowledged.
                        break 'out Ok(Called::Again);
                    }
                    // Nothing of the body follows its end (C's
                    // "adding upload data after EOS").
                    assert!(len == 0 || !s.body_eos, "upload data after the body's end");
                    let took = match add_body(step, quic, stream, start..end, eos, false) {
                        Ok(took) => took,
                        Err(kind) => break 'out Err(kind),
                    };
                    let ends = step.stream().body_eos;
                    if took == 0 && !(eos && ends) {
                        break 'out Ok(Called::Again);
                    }
                    n = took;
                    quic.resume(stream);
                }
                // What went before the handshake is early data.
                quic.sent(n);
                let sent = quic.egress(step).map(|()| Called::Done);
                if n > 0 && step.flavour == Flavour::Ngtcp2 {
                    adjust_ideal(step, quic, len, n);
                }
                sent
            };
            let r = first_fatal(r, quic.set_expiry(step));
            let r = match quic.verified() {
                Err(kind) => Err(kind),
                Ok(()) => r,
            };
            send_said(step, len, eos, code(r), n);
            (r, n)
        });
        (r.map(drop), n)
    }

    /// `read_some` over HTTP/3: one look at the connection, which hands
    /// on what it reads for each stream as it reads it, as C's
    /// `sendrecv_dl` reads until the filter says to wait (`cf_ngtcp2_recv`
    /// returns no bytes but at the stream's end).
    pub(super) fn h3_read_some<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Read, ErrorKind> {
        loop {
            if matches!(self.stage, Stage::Done) || cx.pause().recv_paused() {
                return Ok(Read::Waits);
            }
            // Under a receive limit spent, the engine waits for it
            // (`sendrecv_dl`'s `rate_limited`).
            if matches!(cx.rate_allowance(Way::Recv), Some(..=0)) {
                return Ok(Read::Waits);
            }
            let max = cx.easy().options().limits.buffer_size.get();
            let max = match cx.rate_allowance(Way::Recv) {
                Some(allowed) => max.min(usize::try_from(allowed).unwrap_or(usize::MAX)),
                None => max,
            };
            match self.h3_recv(cx, lease, max)? {
                Called::Done => self.stream_ended(cx)?,
                Called::Again => return Ok(Read::Waits),
            }
        }
    }

    /// One call to receive (`cf_ngtcp2_recv`): what is known of the
    /// stream first, without touching the connection; then what came,
    /// handed on as it is read; then the stream again. `Done` once the
    /// stream ended whole.
    fn h3_recv<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        buflen: usize,
    ) -> Result<Called, ErrorKind> {
        self.with_h3(cx, lease, |step, quic| {
            if let Err(kind) = quic.verified() {
                let id = step.stream().shown_id();
                let code = kind.number();
                trace::of(
                    &mut *step.cx,
                    Component::Http3,
                    format_args!("[{id}] cf_recv(buflen={buflen}) -> {code}, 0"),
                );
                return Err(kind);
            }
            let r = 'out: {
                if quic.shutdown_started() {
                    break 'out Err(ErrorKind::RecvError);
                }
                rx_window(step, quic);
                for first in [true, false] {
                    let s = step.stream();
                    let id = s.shown_id();
                    if let Some(kind) = s.failed {
                        trace::of(
                            &mut *step.cx,
                            Component::Http3,
                            format_args!("[{id}] xfer write failed"),
                        );
                        close(step, quic);
                        break 'out Err(kind);
                    }
                    if s.ended.is_some() {
                        break 'out step.req.recv_closed_stream(step.cx, step.lease);
                    }
                    // ngtcp2's filter fails any ingress as a receive error;
                    // quiche's with the ingress's own failure, an HTTP/3
                    // poll's as HTTP/3's (`cf_quiche_recv`).
                    if first
                        && let Err(kind) = quic.ingress(step).and_then(|()| step.open_windows(quic))
                    {
                        if step.flavour == Flavour::Quiche {
                            trace::of(
                                &mut *step.cx,
                                Component::Http3,
                                format_args!("cf_recv, error on ingress"),
                            );
                            break 'out Err(kind);
                        }
                        break 'out Err(ErrorKind::RecvError);
                    }
                }
                if step.flavour == Flavour::Quiche && quic.draining() {
                    break 'out Err(trace::fail(
                        &mut *step.cx,
                        ErrorKind::Http3,
                        format_args!("QUIC connection is draining"),
                    ));
                }
                Ok(Called::Again)
            };
            // What the application changed inside this step, where the
            // connection could not be reached.
            tell_priority(step, quic);
            let r = first_fatal(r, quic.egress(step));
            let r = first_fatal(r, quic.set_expiry(step));
            let r = match quic.verified() {
                Err(kind) => Err(kind),
                Ok(()) => r,
            };
            let id = step.stream().shown_id();
            let code = code(r);
            match step.flavour {
                Flavour::Ngtcp2 => trace::of(
                    &mut *step.cx,
                    Component::Http3,
                    format_args!("[{id}] cf_recv(buflen={buflen}) -> {code}, 0"),
                ),
                // What the call read, none: the body went to the transfer
                // as it was read (`cf_quiche_recv`).
                Flavour::Quiche => trace::of(
                    &mut *step.cx,
                    Component::Http3,
                    format_args!("[{id}] cf_recv(len={buflen}) -> {code}, 0, total=0"),
                ),
            }
            r
        })
    }

    /// The stream closed (`recv_closed_stream`): a reset fails the
    /// response, but for a rejected request, which is made again on
    /// another connection, and one after a whole head of a response with
    /// no body wanted; a stream that closed before its head ended fails
    /// it too.
    fn recv_closed_stream<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Called, ErrorKind> {
        let no_body = self.method == Method::Head;
        let bytecount = self.base.pipeline.bytecount();
        let s = self.h3_stream();
        let id = s.shown_id();
        if let Some(Ended::Reset(error)) = s.ended {
            let (code, name) = (error.0, error.name());
            if error == H3Error::REQUEST_REJECTED {
                trace::info(
                    cx,
                    format_args!(
                        "HTTP/3 stream {id} refused by server, try again on a new connection"
                    ),
                );
                lease.get().mark_close();
                self.refused = true;
                return Err(ErrorKind::RecvError);
            }
            if s.head_done && no_body {
                trace::of(
                    cx,
                    Component::Http3,
                    format_args!(
                        "[{id}] error after response headers, but we did not want a body \
                         anyway, ignore error 0x{code:x} {name}"
                    ),
                );
                return Ok(Called::Done);
            }
            let kind = if bytecount > 0 {
                ErrorKind::PartialFile
            } else {
                ErrorKind::Http3
            };
            return Err(trace::fail(
                cx,
                kind,
                format_args!("HTTP/3 stream {id} reset by server (error 0x{code:x} {name})"),
            ));
        }
        if !s.head_done {
            return Err(trace::fail(
                cx,
                ErrorKind::Http3,
                format_args!(
                    "HTTP/3 stream {id} was closed cleanly, but before getting all response \
                     header fields, treated as error"
                ),
            ));
        }
        Ok(Called::Done)
    }

    /// What the library told of the request's stream, handed on as C's
    /// callbacks write it to the transfer (`cb_h3_recv_header`,
    /// `cb_h3_end_headers`, `cb_h3_recv_data`, `cb_h3_stream_close`):
    /// a receive window its reading opened is left in `extend` for the
    /// step to open.
    #[inline]
    fn h3_event<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        flavour: Flavour,
        event: &StreamEvent<'_>,
        extend: &mut Option<u64>,
    ) -> Heard {
        match *event {
            StreamEvent::Data(bytes) => self.h3_data(cx, lease, flavour, bytes, extend),
            _ => self.h3_other(cx, lease, flavour, event),
        }
    }

    /// Body bytes of the request's stream (`cb_h3_recv_data`), the event
    /// each packet of a body brings: written to the transfer, and the
    /// receive window opened by as much as it can take.
    #[inline]
    fn h3_data<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        flavour: Flavour,
        bytes: &[u8],
        extend: &mut Option<u64>,
    ) -> Heard {
        let id = self.h3_stream().shown_id();
        let h3 = Component::Http3;
        if self.h3_stream().failed.is_none() {
            let written = self.input(cx, lease, bytes);
            deliver::write_resp(cx, bytes.len(), false, written);
            if let Err(kind) = written {
                self.h3_stream().failed = Some(kind);
                let (code, len) = (kind.number(), bytes.len());
                trace::of(
                    cx,
                    h3,
                    format_args!("[{id}] error {code} writing {len} bytes of data"),
                );
            }
        }
        let s = self.h3_stream();
        s.rx_offset += bytes.len() as u64;
        s.rx_offset_max = s.rx_offset_max.max(s.rx_offset);
        let (len, win) = (bytes.len(), s.rx_offset_max - s.rx_offset);
        if trace::traces(cx, h3) {
            data_traced(cx, flavour, id, len, win);
        }
        // quiche opens its windows itself.
        if flavour == Flavour::Ngtcp2 {
            *extend = self.rx_extend(cx);
        }
        Heard::Fine
    }

    /// Every other event of the request's stream, out of the line a body
    /// takes.
    #[inline(never)]
    fn h3_other<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        flavour: Flavour,
        event: &StreamEvent<'_>,
    ) -> Heard {
        let ngtcp2 = flavour == Flavour::Ngtcp2;
        let s = self.h3_stream();
        let id = s.shown_id();
        let h3 = Component::Http3;
        match *event {
            StreamEvent::Header {
                value,
                status: true,
                ..
            } => {
                // A status after the final head, which quiche hands on
                // from a trailers' block, is the peer's malformed
                // response (RFC 9114, 4.3), as nghttp3 refuses it.
                if s.head_done {
                    return Heard::Failed;
                }
                let Some(code) = decode_status(value) else {
                    return Heard::Failed;
                };
                s.status = code;
                let mut line = Vec::new();
                let made = line
                    .try_extend_from_slice(b"HTTP/3 ")
                    .and_then(|()| line.try_extend_from_slice(value))
                    .and_then(|()| line.try_extend_from_slice(b" \r\n"));
                if made.is_ok() {
                    self.h3_head_line(cx, lease, &line);
                }
                let id = Text::<24>::clipped(format_args!("[{id}] ")).0;
                trace::of_with(cx, h3, &[id.bytes(), b"status: ", &line]);
                match made {
                    Ok(()) => Heard::Fine,
                    Err(OutOfMemory) => Heard::Failed,
                }
            }
            StreamEvent::Header { name, value, .. } => {
                // A field after the final response's head is a trailer.
                let trailer = s.head_done;
                let id = Text::<24>::clipped(format_args!("[{id}] ")).0;
                let what: &[u8] = if trailer { b"trailer: " } else { b"header: " };
                trace::of_with(cx, h3, &[id.bytes(), what, name, b": ", value]);
                let mut line = Vec::new();
                let made = line
                    .try_reserve_exact(name.len() + b": \r\n".len() + value.len())
                    .map_err(|_| OutOfMemory)
                    .and_then(|()| line.try_extend_from_slice(name))
                    .and_then(|()| line.try_extend_from_slice(b": "))
                    .and_then(|()| line.try_extend_from_slice(value))
                    .and_then(|()| line.try_extend_from_slice(b"\r\n"));
                match made {
                    Ok(()) if trailer => {
                        self.h3_trailer_line(cx, flavour, &line);
                        Heard::Fine
                    }
                    Ok(()) => {
                        self.h3_head_line(cx, lease, &line);
                        Heard::Fine
                    }
                    Err(OutOfMemory) => Heard::Failed,
                }
            }
            StreamEvent::HeadersDone => {
                // quiche's filter says the head came before it ends it.
                if !ngtcp2 {
                    trace::of(cx, h3, format_args!("[{id}] <- [HEADERS]"));
                }
                // The trailers' block, quiche's, ends no head
                // (`resp_hds_complete`).
                if self.h3_stream().head_done {
                    return Heard::Fine;
                }
                self.h3_head_line(cx, lease, b"\r\n");
                let s = self.h3_stream();
                let status = s.status;
                if ngtcp2 {
                    trace::of(cx, h3, format_args!("[{id}] end_headers, status={status}"));
                }
                if status / 100 != 1 {
                    s.head_done = true;
                }
                Heard::Fine
            }
            StreamEvent::Data(_) => unreachable!("body bytes are `h3_data`'s"),
            StreamEvent::Consumed(n) => {
                s.rx_offset += n;
                s.rx_offset_max += n;
                Heard::Fine
            }
            StreamEvent::ReadFailed => {
                // C's `closed` holds for a reset stream too.
                let reset = u8::from(matches!(s.ended, Some(Ended::Reset(_))));
                let closed = u8::from(s.ended.is_some());
                trace::of(
                    cx,
                    h3,
                    format_args!("[{id}] error on known stream, reset={reset}, closed={closed}"),
                );
                Heard::Fine
            }
            StreamEvent::Closed(error) => {
                if error == H3Error::NO_ERROR {
                    s.ended = Some(Ended::Closed);
                    trace::of(cx, h3, format_args!("[{id}] CLOSED"));
                } else {
                    s.ended = Some(Ended::Reset(error));
                    let code = error.0;
                    if ngtcp2 {
                        trace::of(cx, h3, format_args!("[{id}] RESET: error {code}"));
                    } else {
                        trace::of(cx, h3, format_args!("[{id}] RESET"));
                    }
                }
                Heard::Fine
            }
            StreamEvent::QuicClosed { error, answer } => {
                let rv = crate::http3::returned(answer);
                let error = error.0;
                trace::of(
                    cx,
                    h3,
                    format_args!("[{id}] quic close(app_error={error}) -> {rv}"),
                );
                Heard::Fine
            }
            StreamEvent::QuicReset { answer } | StreamEvent::H3Reset { answer } => {
                let rv = crate::http3::returned(answer);
                trace::of(cx, h3, format_args!("[{id}] reset -> {rv}"));
                Heard::Fine
            }
            StreamEvent::Blocked => {
                s.flow_blocked = true;
                Heard::Fine
            }
            StreamEvent::Unblocked => {
                if s.flow_blocked {
                    if ngtcp2 {
                        trace::of(cx, h3, format_args!("[{id}] unblock quic flow"));
                    } else {
                        trace::of(cx, h3, format_args!("[{id}] unblock"));
                    }
                    s.flow_blocked = false;
                }
                Heard::Fine
            }
            StreamEvent::Reopened { body } => {
                trace::of(
                    cx,
                    h3,
                    format_args!("[{id}] early data refused, request sent again"),
                );
                s.send_closed = !body;
                s.flow_blocked = false;
                Heard::Fine
            }
            StreamEvent::SendEnded => {
                s.send_closed = true;
                Heard::Fine
            }
            StreamEvent::PeerEnded { reset } => {
                reset.set(!s.send_closed && s.status >= 300);
                Heard::Fine
            }
            StreamEvent::SendReset { answer } => {
                let rv = crate::http3::returned(answer);
                trace::of(
                    cx,
                    h3,
                    format_args!("[{id}] end of response, reset unfinished upload -> {rv}"),
                );
                Heard::Fine
            }
            StreamEvent::BodyRead {
                vecs,
                n,
                eof,
                buffered,
            } => {
                // As C's `cb_h3_read_req_body` says it, with whether all of
                // the body is in its buffer.
                if n == 0 && !eof {
                    trace::of(cx, h3, format_args!("[{id}] read req body -> AGAIN"));
                } else {
                    let all = u8::from(s.body_eos);
                    let end = if eof { " EOF" } else { "" };
                    trace::of(
                        cx,
                        h3,
                        format_args!(
                            "[{id}] read req body -> {vecs} vecs{end} with {n} \
                             (buffered={buffered}, buf-eos{all})"
                        ),
                    );
                }
                Heard::Fine
            }
        }
    }

    /// Hand on a line of the head (`h3_xfer_write_resp_hd`): once writing
    /// failed, nothing more is.
    fn h3_head_line<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        line: &[u8],
    ) {
        if self.h3_stream().failed.is_some() {
            return;
        }
        if let Err(kind) = self.head_input(cx, lease, line, true) {
            let s = self.h3_stream();
            s.failed = Some(kind);
            let (id, code, len) = (s.shown_id(), kind.number(), line.len());
            trace::of(
                cx,
                Component::Http3,
                format_args!("[{id}] error {code} writing {len} bytes of headers"),
            );
        }
    }

    /// Hand a trailer on as one, never taken in as a field of the head:
    /// a `Set-Cookie` or a `Location` there does nothing
    /// (`cf_h3_write_field`, `cf_quiche_write_trailer`). A failure fails
    /// the stream, as a field of the head's does.
    fn h3_trailer_line<H: Host>(&mut self, cx: &mut StepCx<'_, H>, flavour: Flavour, line: &[u8]) {
        if self.h3_stream().failed.is_some() {
            return;
        }
        trace::bytes(cx, DebugKind::HeaderIn, line);
        let handed = self.base.pipeline.header(cx, line, HeaderOrigin::Trailer);
        if let Err(kind) = handed {
            let quiche = flavour == Flavour::Quiche;
            let s = self.h3_stream();
            s.failed = Some(kind);
            // Said by quiche's filter alone (`cf_quiche_write_trailer`);
            // ngtcp2's fails the stream untraced (`cf_h3_write_field`).
            if quiche {
                let (id, code, len) = (s.shown_id(), kind.number(), line.len());
                trace::of(
                    cx,
                    Component::Http3,
                    format_args!("[{id}] error {code} writing {len} bytes of trailer"),
                );
            }
        }
    }

    /// How much more of the body the peer may send, as the transfer can
    /// take it, said as it is decided: by as much as the receive window
    /// falls short of the most, or of what a receive limit allows, which
    /// starts once bytes came (`cf_ngtcp2_upd_rx_win`).
    fn rx_extend<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Option<u64> {
        let allowed = cx.rate_allowance(Way::Recv);
        let s = self.h3_stream();
        let id = s.shown_id();
        let wanted = match allowed {
            None => STREAM_WINDOW_MAX,
            Some(_) if s.rx_offset == 0 => return None,
            Some(avail @ ..=0) => {
                trace::of(
                    cx,
                    Component::Http3,
                    format_args!("[{id}] dl rate limit exhausted ({avail} tokens)"),
                );
                return None;
            }
            Some(avail) => (avail as u64).min(STREAM_WINDOW_MAX),
        };
        let window = s.rx_offset_max - s.rx_offset;
        if wanted <= window {
            return None;
        }
        let delta = (wanted - window).min(u64::MAX - s.rx_offset_max);
        if delta == 0 {
            return None;
        }
        s.rx_offset_max += delta;
        if trace::traces(cx, Component::Http3) {
            extended_traced(cx, id, delta);
        }
        Some(delta)
    }

    /// The request is over (`Curl_cf_ngtcp2_h3_stream_done`): a stream
    /// still open is cancelled, and with none left open the connection is
    /// no longer kept alive.
    pub(super) fn h3_done<H: Host>(&mut self, cx: &mut StepCx<'_, H>, lease: &mut ConnLease) {
        if !self.h3_stream().set_up || lease.conn().h3().is_none() {
            return;
        }
        self.with_h3(cx, lease, |step, quic| {
            let s = step.stream();
            let id = s.shown_id();
            trace::of(
                &mut *step.cx,
                Component::Http3,
                format_args!("[{id}] easy handle is done"),
            );
            close(step, quic);
            if let Some(stream) = step.stream().id {
                step.routes.unroute(stream);
            }
            if step.routes.len() == 0 {
                quic.keep_alive(&mut *step.cx, 0);
            }
        });
    }
}

/// A stream's body bytes as the filter C speaks the connection as says
/// them (`cb_h3_recv_data`, `cf_quiche`'s `[DATA]`): made out of the line
/// each packet's body passes, which checks the trace first.
#[inline(never)]
fn data_traced<H: Host>(cx: &mut StepCx<'_, H>, flavour: Flavour, id: i64, len: usize, win: u64) {
    let h3 = Component::Http3;
    match flavour {
        Flavour::Ngtcp2 => trace::of(cx, h3, format_args!("[{id}] DATA len={len}, rx win={win}")),
        Flavour::Quiche => trace::of(cx, h3, format_args!("[{id}] <- [DATA]")),
    }
}

/// A stream's receive window opened by `delta` (`cf_ngtcp2_upd_rx_win`),
/// made out of line as `data_traced` is.
#[inline(never)]
fn extended_traced<H: Host>(cx: &mut StepCx<'_, H>, id: i64, delta: u64) {
    trace::of(
        cx,
        Component::Http3,
        format_args!("[{id}] rx window, extend by {delta} bytes"),
    );
}

/// The stream's receive window opened as the transfer can take more, on
/// the connection at once: no call of the library's is under way.
fn rx_window<H: Host>(step: &mut H3Step<'_, '_, H>, quic: &mut Quic) {
    if step.flavour == Flavour::Ngtcp2
        && let Some(n) = step.req.rx_extend(step.cx)
        && let Some(stream) = step.stream().id
    {
        quic.extend_stream_window(stream, n);
    }
}

/// Stop the stream, if it is open, both ways, nothing more heard of it
/// (`Curl_cf_ngtcp2_h3_stream_close`).
fn close<H: Host>(step: &mut H3Step<'_, '_, H>, quic: &mut Quic) {
    let s = step.stream();
    if s.ended.is_some() {
        return;
    }
    s.ended = Some(Ended::Closed);
    if let Some(stream) = s.id {
        quic.cancel(step, stream);
    }
}

/// Open the request's stream with the head in `out[range]`, its fields
/// as HTTP/2's are (`h3_stream_open`): the first stream open on the
/// connection keeps it alive; the stream's receive window opens to its
/// most. How much of the request it took: its head; none if the peer's
/// flow control holds it back for now.
fn open<H: Host>(
    step: &mut H3Step<'_, '_, H>,
    quic: &mut Quic,
    range: std::ops::Range<usize>,
    eos: bool,
) -> Result<Option<usize>, ErrorKind> {
    let head = match step.req.outgoing {
        Sending::Head { left, .. } => left.get(),
        _ => 0,
    };
    let start = range.start;
    // Set up on the connection once, by the first piece of a head that
    // goes in more (`Curl_cf_ngtcp2_h3_stream_setup`): the first of its
    // streams has it kept alive.
    if !step.stream().set_up {
        step.stream().set_up = true;
        if step.routes.len() == 0 {
            quic.keep_alive(&mut *step.cx, 1);
        }
    }
    // A piece of a head longer than the buffer is taken as it comes, and
    // the stream opens once all of it has (`Curl_h1_req_parse_read`'s need
    // for more): its fields are read from the head's start, which the
    // buffer holds until all of it went.
    if range.end < start + head {
        return Ok(Some(range.len()));
    }
    let custom = step.req.custom_method(step.cx);
    let scheme = step.req.base.peer().scheme().name().as_bytes();
    let fields = fields_of(&step.req.out[..start + head], custom.as_deref(), scheme)?;
    let pairs = fields.pairs().map_err(|_| ErrorKind::OutOfMemory)?;
    if let Some(body) = &step.req.body {
        assert!(!body.is_chunked(), "HTTP/3 frames the body itself");
    }
    // The body's bytes that came with the head; with the send's `eos`
    // and none, the head ends the stream (`h3_stream_open`'s
    // `sendbuf_eos`, `h3_open_stream`'s `send_closed`). Without it the
    // stream has a body, of no bytes if none comes: the end of a request
    // with none, behind a head that went in pieces, goes on its own.
    let rest = start + head..range.end;
    let body = !(eos && rest.is_empty());
    let url = step.cx.easy().report().url().map(copied).transpose()?;
    let url = url.as_deref().unwrap_or_default();
    let Some(stream) = quic.submit(step, &pairs, body, url)? else {
        // C's stream id before the stream opened, unsigned
        // (`h3_open_stream`). The request is made again as the transfer
        // next sends; no stream of it waits on the peer's flow control
        // to be told when it may.
        let id = u64::MAX;
        trace::of(
            &mut *step.cx,
            Component::Http3,
            format_args!("[{id}] blocked"),
        );
        return Ok(None);
    };
    let me = step.cx.me;
    step.routes
        .route(stream, me, ())
        .map_err(|_| ErrorKind::OutOfMemory)?;
    // Its head said it.
    let told = step.cx.easy().options().http.priority;
    let s = step.stream();
    s.id = Some(stream);
    s.told = told;
    s.send_closed = !body;
    s.body_eos = !body;
    // The body's bytes that came with the head are taken with it: into
    // ngtcp2's buffer as the stream opens, to quiche once it is said
    // opened (`h3_stream_open`, `h3_open_stream`).
    let mut taken = 0;
    if body && !rest.is_empty() && step.flavour == Flavour::Ngtcp2 {
        taken = add_body(step, quic, stream, rest.clone(), eos, true)?;
    }
    rx_window(step, quic);
    if step.cx.verbose() {
        let id = curl_alloc::try_format(format_args!("{}", stream.0))
            .map_err(|_| ErrorKind::OutOfMemory)?;
        trace::info_with(
            step.cx,
            &[b"[HTTP/3] [", id.as_bytes(), b"] OPENED stream for ", url],
        );
        for (name, value) in &pairs {
            let parts: [&[u8]; 7] = [
                b"[HTTP/3] [",
                id.as_bytes(),
                b"] [",
                name,
                b": ",
                value,
                b"]",
            ];
            trace::info_with(step.cx, &parts);
        }
    }
    if body && !rest.is_empty() && step.flavour == Flavour::Quiche {
        taken = add_body(step, quic, stream, rest, eos, true)?;
    }
    Ok(Some(head + taken))
}

/// Tell the server the priority the stream's transfer asks now, where it
/// is not what it was told, and run the transfer again to send that
/// (`cf_ngtcp2_prio_changed`, `cf_quiche_prio_changed`). A failure is said,
/// and dropped, as C's option drops it.
fn tell_priority<H: Host>(step: &mut H3Step<'_, '_, H>, quic: &mut Quic) {
    let priority = step.cx.easy().options().http.priority;
    let s = step.stream();
    let Some(stream) = s.id else {
        return;
    };
    if std::mem::replace(&mut s.told, priority) == priority {
        return;
    }
    let told = quic.set_priority(stream, priority);
    let id = stream.0;
    let h3 = Component::Http3;
    let cx = &mut *step.cx;
    match (told, step.flavour) {
        (Ok(()), Flavour::Ngtcp2) => {
            trace::of(cx, h3, format_args!("[{id}] PRIORITY_UPDATE '{priority}'"));
        }
        (Ok(()), Flavour::Quiche) => {
            let (urgency, inc) = (priority.urgency.get(), u8::from(priority.incremental));
            trace::of(
                cx,
                h3,
                format_args!("[{id}] PRIORITY_UPDATE urgency={urgency}, inc={inc}"),
            );
        }
        (Err(e), Flavour::Ngtcp2) => {
            let (code, text) = (e.code, e.text);
            trace::of(
                cx,
                h3,
                format_args!("h3sid[{id}] failed to set priority -> {code} ({text})"),
            );
            return;
        }
        (Err(e), Flavour::Quiche) => {
            let code = e.code;
            trace::of(
                cx,
                h3,
                format_args!("[{id}] PRIORITY_UPDATE failed: {code}"),
            );
            return;
        }
    }
    cx.mark_dirty();
}

/// A send said as C's filter ends it: ngtcp2's with the send's `eos`
/// (`cf_ngtcp2_send`), quiche's without (`cf_quiche_send`).
fn send_said<H: Host>(step: &mut H3Step<'_, '_, H>, len: usize, eos: bool, code: u16, n: usize) {
    let id = step.stream().shown_id();
    if step.flavour == Flavour::Ngtcp2 {
        let eos = u8::from(eos);
        trace::of(
            &mut *step.cx,
            Component::Http3,
            format_args!("[{id}] cf_send(len={len}, eos={eos}) -> {code}, {n}"),
        );
    } else {
        trace::of(
            &mut *step.cx,
            Component::Http3,
            format_args!("[{id}] cf_send(len={len}) -> {code}, {n}"),
        );
    }
}

/// Hand the library `out[range]` of the body, with `eos` the last of it,
/// traced as C's filter traces it: ngtcp2's buffer takes it
/// (`cf_ngtcp2_send`, or `h3_stream_open` as the stream `opening`), and
/// quiche takes it at once, none taken its flow control's
/// (`cf_quiche_send_body`). How many it took; taken whole with `eos`,
/// the body ends.
fn add_body<H: Host>(
    step: &mut H3Step<'_, '_, H>,
    quic: &mut Quic,
    stream: StreamId,
    range: std::ops::Range<usize>,
    eos: bool,
    opening: bool,
) -> Result<usize, ErrorKind> {
    let id = stream.0;
    let len = range.len();
    let (took, ends) = match quic.write_body(stream, &step.req.out[range], eos) {
        Ok(took) => (took.bytes, took.ended),
        Err(refused) => {
            refused_traced(&mut *step.cx, id, len, refused);
            return Err(refused.kind());
        }
    };
    match step.flavour {
        Flavour::Ngtcp2 => {
            let code = if took == 0 && len > 0 {
                AGAIN_NUMBER
            } else {
                0
            };
            let eos = u8::from(eos);
            if opening {
                trace::of(
                    &mut *step.cx,
                    Component::Http3,
                    format_args!(
                        "[{id}] stream open, adding to sendbuf(len={len}, eos={eos}) -> \
                         {code}, {took}"
                    ),
                );
            } else {
                trace::of(
                    &mut *step.cx,
                    Component::Http3,
                    format_args!(
                        "[{id}] cf_send, add to sendbuf(len={len}, eos={eos}) -> {code}, {took}"
                    ),
                );
            }
            if ends {
                step.stream().body_eos = true;
            }
        }
        Flavour::Quiche if took == 0 && !ends => {
            trace::of(
                &mut *step.cx,
                Component::Http3,
                format_args!("[{id}] send_body(len={len}) -> window exhausted"),
            );
            step.stream().flow_blocked = true;
        }
        Flavour::Quiche => {
            let s = step.stream();
            if ends {
                s.body_eos = true;
                s.send_closed = true;
            }
            let eos = u8::from(s.send_closed);
            trace::of(
                &mut *step.cx,
                Component::Http3,
                format_args!("[{id}] send body(len={len}, eos={eos}) -> {took}"),
            );
        }
    }
    Ok(took)
}

/// The library keeps more or less of the body in flight than it is given
/// room for: the room follows it (`cf_ngtcp2_send`'s `tx_in_flight_ideal`).
fn adjust_ideal<H: Host>(step: &mut H3Step<'_, '_, H>, quic: &Quic, len: usize, added: usize) {
    // A stream not open yet, a head's first pieces taken, has nothing in
    // flight.
    let in_flight = step
        .stream()
        .id
        .map_or(0, |stream| quic.body_in_flight(stream));
    let s = step.stream();
    let (id, ideal) = (s.shown_id(), s.send_ideal);
    let said = if in_flight > ideal + SEND_IDEAL_STEP {
        s.send_ideal += SEND_IDEAL_STEP;
        "increase"
    } else if in_flight + SEND_IDEAL_STEP < ideal {
        s.send_ideal -= SEND_IDEAL_STEP;
        "reduce"
    } else {
        return;
    };
    let ideal = s.send_ideal;
    trace::of(
        &mut *step.cx,
        Component::Http3,
        format_args!(
            "[{id}] cf_send({len}), added {added}, inflight={in_flight}, {said} tx_win={ideal}"
        ),
    );
}

/// A body's bytes refused, said as C's quiche filter says it
/// (`cf_quiche_send_body`).
fn refused_traced<H: Host>(
    cx: &mut StepCx<'_, H>,
    id: impl std::fmt::Display,
    len: usize,
    refused: crate::http3::BodyRefused,
) {
    use crate::http3::BodyRefused;
    let h3 = Component::Http3;
    match refused {
        BodyRefused::StreamState => trace::of(
            cx,
            h3,
            format_args!("[{id}] send_body(len={len}) -> invalid stream state"),
        ),
        BodyRefused::FinalSize => trace::of(
            cx,
            h3,
            format_args!("[{id}] send_body(len={len}) -> exceeds size"),
        ),
        BodyRefused::Other(code) => trace::of(
            cx,
            h3,
            format_args!("[{id}] send_body(len={len}) -> quiche err {code}"),
        ),
        BodyRefused::OutOfMemory => {}
    }
}
