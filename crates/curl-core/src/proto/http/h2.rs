//! A request over HTTP/2: its stream (`lib/http2.c`'s `h2_stream_ctx`).
//!
//! The request is made as for HTTP/1 and its head turned into the
//! stream's fields as it is sent, as C turns the head it rendered
//! (`h2_submit`); the body goes into the stream's send buffer, which the
//! session frames as the peer's window allows. What the session reads
//! for the stream is handed on as it is read, as C's callbacks write it
//! to the transfer: the head a line at a time, `HTTP/2 200 \r\n` first,
//! the body as it comes, and the trailers once the stream closes.

use curl_alloc::try_box;

use super::*;
use crate::bufq::ChunkQueue;
use crate::components::Component;
use crate::conn::RecvFailed;
use crate::conn::layer::LayerCalls as _;
use crate::conn::layer::LayerCx;
use crate::deliver::RecvPause;
use crate::error::AGAIN_NUMBER;
use crate::http2::{
    BodyRead, DEFAULT_WEIGHT, Event, Frame, FrameError, FrameKind, H2Error, Heard, Setting,
    StreamId,
};
use crate::multi::PushFields;
use crate::multi::push::Full;
use crate::multi::state::{Offered, Origin, start_pushed};
use crate::options::Priority;
use crate::proto::http2::{
    CHUNK, EgressFailed, GoAway, H2Conn, InRead, STREAM_WINDOW_MAX, WindowFailed, fields_of,
    first_window, settings, trace_frame, trace_settings,
};
use crate::text::Text;
use crate::tls::Chosen;
use crate::url::ParseOptions;

/// The most a request's fields may add up to before C warns of them
/// (`MAX_ACC`).
const MAX_FIELDS: usize = 60000;

/// The response's trailers as lines, and how many, held to C's limits
/// (`resp_trailers`, a `dynhds` of at most `MAX_HTTP_RESP_HEADER_COUNT`
/// fields and `DYN_HTTP_REQUEST` bytes of names and values).
#[derive(Debug, Default)]
struct Trailers {
    lines: Vec<u8>,
    count: usize,
}

impl Trailers {
    const MAX_COUNT: usize = 5000;
    const MAX_BYTES: usize = 1024 * 1024;
    /// What a line adds beside its name and value: `: ` and CRLF.
    const FRAMING: usize = 4;

    /// Keep a trailer, unless it is past the limits, which C's
    /// `Curl_dynhds_add` says as it says memory ran out.
    fn add(&mut self, name: &[u8], value: &[u8]) -> Result<(), OutOfMemory> {
        let held = self.lines.len() - Self::FRAMING * self.count;
        let room = Self::MAX_BYTES - held;
        if self.count >= Self::MAX_COUNT || room < name.len() || room - name.len() < value.len() {
            return Err(OutOfMemory);
        }
        let start = self.lines.len();
        let added = [name, b": ", value, b"\r\n"]
            .iter()
            .try_for_each(|part| self.lines.try_extend_from_slice(part));
        if added.is_err() {
            // Nothing of a line half kept stays.
            self.lines.truncate(start);
            return Err(OutOfMemory);
        }
        self.count += 1;
        Ok(())
    }
}

/// A request's stream, and what came of it (`h2_stream_ctx`).
#[derive(Debug)]
pub(super) struct H2Stream {
    /// Its id, once its head went.
    id: Option<StreamId>,
    /// Body bytes for the session to frame (`sendbuf`), as many as its
    /// chunks have room for.
    sendbuf: ChunkQueue,
    /// All of the body is in the buffer (`body_eos`).
    body_eos: bool,
    /// Whether the stream ended, and how (`closed`, `error`, `reset`).
    end: StreamEnd,
    /// The server reset it (`reset_by_server`): told as its RST_STREAM
    /// came, before the session closes the stream.
    reset_by_server: bool,
    /// The response's status, while its head is read.
    status: Option<u16>,
    /// The final head ended (`resp_hds_complete`, `bodystarted`): what
    /// follows is body, and a header block after it the trailers.
    body_started: bool,
    /// The trailers, as lines (`resp_trailers`).
    trailers: Trailers,
    /// Writing the response failed (`xfer_result`): nothing more is
    /// written.
    failed: Option<ErrorKind>,
    /// What the session holds to send waits for the connection.
    out_pending: bool,
    /// The fields of a PUSH_PROMISE on it, until the promise is whole
    /// (`push_headers`).
    promise: PushFields,
    /// Its transfer's receiving is paused, as last told or as its output
    /// was found when last written to (`write_paused`): its window stays
    /// shut.
    write_paused: bool,
    /// What the server was told of its order (`prio`).
    told: Told,
}

/// What of a stream's order its server knows: its weight (RFC 7540) and
/// its priority (RFC 9218), the protocol's defaults until told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Told {
    weight: u16,
    priority: Priority,
}

impl Default for H2Stream {
    fn default() -> H2Stream {
        H2Stream {
            id: None,
            sendbuf: crate::proto::http2::send_buffer(),
            body_eos: false,
            end: StreamEnd::Open,
            reset_by_server: false,
            status: None,
            body_started: false,
            trailers: Trailers::default(),
            failed: None,
            out_pending: false,
            promise: PushFields::default(),
            write_paused: false,
            told: Told {
                weight: DEFAULT_WEIGHT,
                priority: Priority::default(),
            },
        }
    }
}

/// The order the transfer asks of its server now.
fn wanted_order<H: Host>(cx: &StepCx<'_, H>) -> Told {
    let http = &cx.easy().options().http;
    Told {
        weight: http
            .stream_weight
            .map_or(DEFAULT_WEIGHT, std::num::NonZeroU16::get),
        priority: http.priority,
    }
}

/// The library's `call` that tells the stream's order failed, said.
fn untold<H: Host>(cx: &mut StepCx<'_, H>, call: &str, e: FrameError) -> ErrorKind {
    let (text, code) = (e.text, e.code);
    trace::of(cx, H2, format_args!("{call}() failed: {text}({code})"));
    ErrorKind::SendError
}

/// What a send of a request's body came to, short of a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Body {
    /// The stream's buffer took some of it, or there was none to take.
    Taken,
    /// The stream's buffer had room for none of it (`CURLE_AGAIN`).
    Full,
}

/// A line of the HTTP/2 filter's (`CURL_TRC_CF` of `cf-h2`).
const H2: Component = Component::Http2;

impl H2Stream {
    /// Its id, once its head went.
    pub(super) fn id(&self) -> Option<StreamId> {
        self.id
    }

    /// Whether the session's output waits for the connection.
    pub(super) fn out_pending(&self) -> bool {
        self.out_pending
    }

    /// All of the body is in its buffer.
    pub(super) fn body_eos(&self) -> bool {
        self.body_eos
    }

    /// The session takes what of the body the buffer holds, as much as
    /// `room` has (`req_body_read_callback`), traced by its transfer on
    /// `cx`: an empty buffer is C's `CURLE_AGAIN`.
    fn body_read(&mut self, cx: &mut dyn LayerCx, room: &mut [u8]) -> BodyRead {
        let len = room.len();
        let n = self.sendbuf.read(room);
        let id = self.id.map_or(0, |s| s.0);
        let eos = u8::from(self.body_eos);
        let code = if n == 0 { AGAIN_NUMBER } else { 0 };
        cx.of(
            H2,
            format_args!("[{id}] req_body_read(len={len}) eos={eos} -> {n}, {code}"),
        );
        match (n, self.sendbuf.is_empty() && self.body_eos) {
            (_, true) => BodyRead::Last(n),
            (0, false) => BodyRead::Later,
            (n, false) => BodyRead::Bytes(n),
        }
    }

    /// Whether bytes handed to it wait to go: its session's output for
    /// the connection, or its body for window (`CF_QUERY_NEED_FLUSH`).
    pub(super) fn needs_flush(&self) -> bool {
        self.out_pending || !self.sendbuf.is_empty()
    }

    /// What of `bytes` the body's buffer has room for, put into it
    /// (`Curl_bufq_write` into `sendbuf`): how much.
    fn buffer(&mut self, bytes: &[u8]) -> Result<usize, OutOfMemory> {
        self.sendbuf.fill(bytes)
    }

    /// The session closed the stream with `error` (`on_stream_close`):
    /// what it ended with. One that ended before, no side having reset
    /// it, had its response whole: the reset that closes it now is ours,
    /// of the upload that response cut short, and is no error.
    fn closed_with(&mut self, error: H2Error) -> H2Error {
        let whole = matches!(self.end, StreamEnd::Ended { reset: false, .. });
        let error = if whole && !self.reset_by_server {
            H2Error::NO_ERROR
        } else {
            error
        };
        self.end = self.end.closed_with(error);
        error
    }

    fn closed(&self) -> bool {
        self.end != StreamEnd::Open
    }

    fn reset(&self) -> bool {
        matches!(self.end, StreamEnd::Ended { reset: true, .. })
    }

    /// The error it ended with; none while it is open.
    fn error(&self) -> H2Error {
        match self.end {
            StreamEnd::Open => H2Error::NO_ERROR,
            StreamEnd::Ended { error, .. } => error,
        }
    }
}

/// Whether a stream has ended, and how: one fact, where C keeps `closed`,
/// `error` and `reset` beside each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamEnd {
    Open,
    /// It ended with `error`; `reset` if a reset ended it, by either side,
    /// which a later close does not undo.
    Ended {
        error: H2Error,
        reset: bool,
    },
}

impl StreamEnd {
    /// The session closed it with `error`, a reset where that is not
    /// `NO_ERROR` (`on_stream_close`).
    fn closed_with(self, error: H2Error) -> StreamEnd {
        let was = matches!(self, StreamEnd::Ended { reset: true, .. });
        StreamEnd::Ended {
            error,
            reset: was || error != H2Error::NO_ERROR,
        }
    }

    /// Ended as the request decides, its error and reset left as they
    /// were (`stream->closed = TRUE`).
    fn ended(self) -> StreamEnd {
        match self {
            StreamEnd::Open => StreamEnd::Ended {
                error: H2Error::NO_ERROR,
                reset: false,
            },
            ended => ended,
        }
    }

    /// Ended by a reset of ours, its error left as it was
    /// (`cf_h2_header_error`).
    fn reset_by_us(self) -> StreamEnd {
        match self {
            StreamEnd::Open => StreamEnd::Ended {
                error: H2Error::NO_ERROR,
                reset: true,
            },
            StreamEnd::Ended { error, .. } => StreamEnd::Ended { error, reset: true },
        }
    }
}

/// The receive window a transfer's stream asks for: none while its
/// output is failed or paused, what a rate limit allows under one, the
/// most otherwise (`cf_h2_get_desired_local_win`, `cf_h2_update_local_win`).
/// A paused way's allowance is none, as C's blocked limit's is.
fn wanted_window<H: Host>(cx: &mut StepCx<'_, H>, failed: bool) -> i32 {
    if failed {
        return 0;
    }
    match cx.rate_allowance(Way::Recv) {
        Some(..=0) => 0,
        Some(avail) => i32::try_from(avail).map_or(STREAM_WINDOW_MAX, |a| a.min(STREAM_WINDOW_MAX)),
        None => STREAM_WINDOW_MAX,
    }
}

/// A window the session could not set fails the transfer as C's does.
fn window_failed<H: Host>(
    cx: &mut StepCx<'_, H>,
    stream: StreamId,
    wanted: i32,
    failed: WindowFailed,
) -> ErrorKind {
    let id = stream.0;
    let kind = ErrorKind::Http2;
    match failed {
        WindowFailed::Set { grows: true, e } => {
            let (code, text) = (e.code, e.text);
            let why = format_args!(
                "[{id}] nghttp2 set_local_window_size({wanted}) failed: {text}({code})"
            );
            trace::fail(cx, kind, why)
        }
        WindowFailed::Set { grows: false, e } => {
            let (code, text) = (e.code, e.text);
            let why = format_args!(
                "[{id}] nghttp2_session_set_local_window_size() failed: {text}({code})"
            );
            trace::fail(cx, kind, why)
        }
        WindowFailed::Consume(e) => {
            let (code, text) = (e.code, e.text);
            let why = format_args!("[{id}] nghttp2_session_consume() failed: {text}({code})");
            trace::fail(cx, kind, why)
        }
    }
}

/// What the session sends with, for a request's step: the stepping
/// stream's body, and a sibling's, read from its own buffer as C reads
/// the stream's (`req_body_read_callback`); the streams closed as it
/// sends, told so.
struct Egressing<'a, 'c, H: Host> {
    cx: &'a mut StepCx<'c, H>,
    stream: &'a mut H2Stream,
}

impl<H: Host> crate::proto::http2::Egress for Egressing<'_, '_, H> {
    fn layer_cx(&mut self) -> &mut dyn LayerCx {
        &mut *self.cx
    }

    fn body(
        &mut self,
        s: StreamId,
        to: Option<crate::multi::TransferId>,
        room: &mut [u8],
    ) -> BodyRead {
        if Some(s) == self.stream.id {
            return self.stream.body_read(&mut *self.cx, room);
        }
        let me = self.cx.me;
        // Its transfer is not marked to run: C's `req_body_read_callback`
        // marks none.
        match to {
            Some(to) if to != me => self
                .cx
                .lend_sibling(to, |bcx, req| match req.wire.h2_mut() {
                    Some(sib) if sib.id == Some(s) => sib.body_read(bcx, room),
                    _ => BodyRead::Failed,
                })
                .unwrap_or(BodyRead::Failed),
            _ => BodyRead::Failed,
        }
    }

    /// A stream closed as the session sent is told so, and its transfer
    /// traces it (`on_stream_close`).
    fn event(&mut self, event: Event<'_>, to: Option<crate::multi::TransferId>) -> Heard {
        let Event::Closed { stream, error } = event else {
            return Heard::Fine;
        };
        let me = self.cx.me;
        // The stepping transfer's own stream, once its request is done, is
        // no transfer's, as C has unset its user data by then.
        if Some(stream) == self.stream.id {
            let error = self.stream.closed_with(error);
            if to == Some(me) {
                trace_closed(&mut *self.cx, stream, error);
                return Heard::Fine;
            }
        }
        match to.filter(|&to| to != me) {
            Some(to) => {
                self.cx.with_sibling(to, |bcx, req| {
                    let sib = req.wire.h2_mut().filter(|sib| sib.id == Some(stream));
                    let error = sib.map_or(error, |sib| sib.closed_with(error));
                    trace_closed(bcx, stream, error);
                });
            }
            None => no_easy(&mut *self.cx, stream),
        }
        Heard::Fine
    }
}

/// A stream closed, traced by its transfer (`on_stream_close`): with its
/// error code, a reset.
fn trace_closed<H: Host>(cx: &mut StepCx<'_, H>, stream: StreamId, error: H2Error) {
    let id = stream.0;
    if error == H2Error::NO_ERROR {
        trace::of(cx, H2, format_args!("[{id}] CLOSED"));
    } else {
        let text = error_text(cx, error);
        trace::of(cx, H2, format_args!("[{id}] RESET: {text} (err {error})"));
    }
}

/// Reset `stream` with `error` from what hears its session's read, which
/// goes with what the session sends next.
fn reset(reading: &mut InRead<'_>, stream: StreamId, error: H2Error) {
    // Only a fatal failure matters, which is the read's.
    let _reset = reading.streams.reset(stream, error);
}

/// `len` bytes came for a stream nobody reads: consumed as they come
/// (`on_data_chunk_recv`).
fn unread<H: Host>(cx: &mut StepCx<'_, H>, reading: &mut InRead<'_>, stream: StreamId, len: usize) {
    let id = stream.0;
    trace::of(cx, H2, format_args!("[{id}] Data for unknown"));
    let _consumed = reading.streams.consume(stream, len);
}

/// A stream closed that is no transfer's (`on_stream_close`).
fn no_easy<H: Host>(cx: &mut StepCx<'_, H>, stream: StreamId) {
    let id = stream.0;
    trace::of(
        cx,
        H2,
        format_args!("[{id}] on_stream_close, no easy set on stream"),
    );
}

/// Run `f` with the connection's session taken off it, the lease free
/// beside it, and put back after.
fn with_session<R>(lease: &mut ConnLease, f: impl FnOnce(&mut H2Conn, &mut ConnLease) -> R) -> R {
    let speaks = "an HTTP/2 connection";
    crate::lent::Lent::with(
        lease,
        |l| l.get().session_home().expect(speaks),
        |lease, session| match session {
            crate::conn::mux::Session::H2(h2) => f(h2, lease),
            crate::conn::mux::Session::H3(_) => panic!("an HTTP/2 connection"),
        },
    )
    .expect("its session is driven by one step at a time")
}

/// A field of a stream's head or trailers, as it came (`on_header`).
fn field_line<H: Host>(
    cx: &mut StepCx<'_, H>,
    stream: StreamId,
    what: &str,
    name: &[u8],
    value: &[u8],
) {
    if !trace::traces(cx, H2) {
        return;
    }
    let mut id = [0u8; 12];
    let n = {
        use std::io::Write as _;
        let mut at = &mut id[..];
        // An i32 fits in 11 bytes.
        write!(at, "{}", stream.0).expect("room for a stream id");
        12 - at.len()
    };
    let parts: [&[u8]; 8] = [
        b"[",
        &id[..n],
        b"] ",
        what.as_bytes(),
        b": ",
        name,
        b": ",
        value,
    ];
    trace::of_with(cx, H2, &parts);
}

/// The settings the transfer has its connection's session start with.
fn wanted_settings<H: Host>(cx: &mut StepCx<'_, H>) -> [Setting; 3] {
    let window = first_window(cx.recv_per_step());
    settings(cx.max_streams(), cx.wants_push(), window)
}

/// The connection's HTTP/2 session made and its filter connected, the
/// library there to make it (`http2_cfilter_insert_after`).
pub(crate) fn open_session<H: Host>(
    cx: &mut StepCx<'_, H>,
    lease: &mut ConnLease,
) -> Result<(), ErrorKind> {
    let library = cx.easy().libraries().h2.expect("a library for HTTP/2");
    let (conn, _) = H2Conn::open(library, &wanted_settings(cx), None)?;
    lease
        .get()
        .put_h2(try_box(conn).map_err(|_| ErrorKind::OutOfMemory)?);
    h2_connect(cx, lease, false)
}

/// The session is made: what it starts with is framed, to go with the
/// first request, and the filter is connected (`cf_h2_ctx_open`,
/// `cf_h2_connect`).
fn h2_connect<H: Host>(
    cx: &mut StepCx<'_, H>,
    lease: &mut ConnLease,
    upgraded: bool,
) -> Result<(), ErrorKind> {
    if upgraded {
        trace::of(cx, H2, format_args!("created session via Upgrade"));
    }
    let via = if upgraded { " (via h1 upgrade)" } else { "" };
    trace::of(cx, H2, format_args!("[0] created h2 session{via}"));
    let framed = with_session(lease, |h2, _| h2.frame_first(&mut *cx));
    let made = match framed {
        Ok(()) => Ok(()),
        Err(EgressFailed::Session(e)) => {
            let (text, code) = (e.text, e.code);
            trace::of(
                cx,
                H2,
                format_args!("nghttp2_session_send error ({text}){code}"),
            );
            Err(ErrorKind::SendError)
        }
        Err(EgressFailed::Send) => Err(ErrorKind::SendError),
        Err(EgressFailed::OutOfMemory) => Err(ErrorKind::OutOfMemory),
    };
    let (code, done) = match &made {
        Ok(()) => (0, 1),
        Err(e) => (e.number(), 0),
    };
    trace::of(cx, H2, format_args!("cf_connect() -> {code}, {done}, "));
    made
}

/// The text of an HTTP/2 error code, as the library has it.
fn error_text<H: Host>(cx: &StepCx<'_, H>, code: H2Error) -> &'static str {
    cx.easy()
        .libraries()
        .h2
        .map_or("unknown", |library| library.error_text(code))
}

/// A `:status` read as C reads it (`Curl_http_decode_status`): three
/// digits, the first not 0.
pub(crate) fn decode_status(value: &[u8]) -> Option<u16> {
    match value {
        [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9'] => {
            Some(u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0'))
        }
        _ => None,
    }
}

/// What the stream had come to when asked (`stream_recv`).
enum StreamRecv {
    /// It closed and is whole: the response is over.
    Closed,
    /// Nothing yet.
    Again,
}

impl Request {
    /// What a new connection speaks, decided once its setup filter's
    /// chain below is connected (`Curl_http_setup_filters`, run by
    /// `cf_setup_add_protocol_filters`): HTTP/3 if QUIC agreed on it,
    /// HTTP/2 if TLS did, or if the application knows the origin speaks it
    /// and nothing is between, HTTP/1 otherwise. For HTTP/2 the filter
    /// goes in below the setup filter, which connects its chain again:
    /// `entered` says so before the session is made and connected
    /// (`Curl_http2_switch_at`). Says whether HTTP/2's went in.
    pub(crate) fn setup_filters<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        entered: impl FnOnce(&mut StepCx<'_, H>, &ConnLease),
    ) -> Result<bool, ErrorKind> {
        let setup = Component::Setup;
        let alpn = crate::multi::state::query_alpn(
            cx,
            lease.query(crate::conn::layer::LayerQuery::Alpn),
            setup,
            lease.conn().net_route(),
        );
        if alpn == Some(Chosen::H3) {
            // Its session came with its handshake.
            trace::of(cx, setup, format_args!("using HTTP/3 (via ALPN)"));
            return Ok(false);
        }
        let library = cx.easy().libraries().h2;
        let clean = if library.is_some() && alpn == Some(Chosen::H2) {
            false
        } else if self.may_switch(cx, lease) {
            true
        } else {
            // RTSP keeps a state of its own on the connection, put there
            // as its first request goes.
            if self.rtsp.is_none() {
                lease.get().speaks_http1();
            }
            trace::of(cx, setup, format_args!("using HTTP/1.x"));
            return Ok(false);
        };
        trace::of(cx, setup, format_args!("adding HTTP/2 filter"));
        let over = if clean { "over clean TCP" } else { "via ALPN" };
        trace::of(cx, setup, format_args!("using HTTP/2 ({over})"));
        entered(cx, lease);
        open_session(cx, lease)?;
        if clean {
            // No ALPN said so, but the connection speaks it now.
            lease.get().saw_version(ResponseVersion::Http2);
        }
        Ok(true)
    }

    /// HTTP/2 by prior knowledge, where a library speaks it and no proxy
    /// forwards the request (`Curl_http2_may_switch_at`).
    fn may_switch<H: Host>(&self, cx: &mut StepCx<'_, H>, lease: &ConnLease) -> bool {
        if cx.easy().libraries().h2.is_none() || !(self.neg.prior && self.neg.wanted.h2) {
            return false;
        }
        if lease.conn().forwarding().is_some() {
            trace::info(
                cx,
                format_args!("Ignoring HTTP/2 prior knowledge due to proxy"),
            );
            return false;
        }
        true
    }

    /// The settings a request asks to go on in HTTP/2 with, over a
    /// connection in clear text, where the application wants HTTP/2 by
    /// an upgrade and a library speaks it (`H1_HD_UPGRADE`,
    /// `populate_binsettings`); never of a proxy that forwards the
    /// request, which would be the one to upgrade.
    pub(super) fn upgrade_settings<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        lease: &ConnLease,
        h2: bool,
    ) -> Result<Option<Vec<u8>>, ErrorKind> {
        let library = cx.easy().libraries().h2;
        let Some(library) = library.filter(|_| {
            let upgrade = cx.easy().options().http.version == HttpVersion::Http2;
            !h2 && upgrade
                && self.neg.wanted.h2
                && !lease.conn().over_tls()
                && lease.conn().forwarding().is_none()
        }) else {
            return Ok(None);
        };
        let mut payload = [0u8; 80];
        match library.settings_payload(&wanted_settings(cx), &mut payload) {
            Ok(n) if n > 0 => copied(&payload[..n]).map(Some),
            _ => Err(trace::fail(
                cx,
                ErrorKind::FailedInit,
                format_args!("nghttp2 unexpectedly failed on pack_settings_payload"),
            )),
        }
    }

    /// A 101 took up the request's upgrade: the connection speaks HTTP/2
    /// from here, the request's response coming on stream 1, the next
    /// head a new one (`Curl_http2_upgrade`).
    pub(super) fn upgraded<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        trace::info(cx, format_args!("Received 101, Switching to HTTP/2"));
        trace::of(cx, H2, format_args!("upgrading connection to HTTP/2"));
        let Some(super::Upgrade::H2c(settings)) = self.upgrade.take() else {
            unreachable!("an upgrade to HTTP/2 asked for");
        };
        let library = cx.easy().libraries().h2.expect("asked with a library");
        let head = self.method == Method::Head;
        let (mut conn, stream) = H2Conn::open(library, &[], Some((&settings, head)))?;
        if let Some(stream) = stream {
            conn.route(stream, cx.me)
                .map_err(|_| ErrorKind::OutOfMemory)?;
        }
        lease
            .get()
            .put_h2(try_box(conn).map_err(|_| ErrorKind::OutOfMemory)?);
        self.wire = Wire::H2(H2Stream {
            id: stream,
            ..H2Stream::default()
        });
        self.version = SentIn::Http2;
        self.head
            .as_mut()
            .expect("made at DO")
            .restart(response::HttpVersion::Http2);
        self.stage = Stage::Head;
        self.interim = false;
        Ok(())
    }

    /// Feed the session what came behind a 101, which is HTTP/2 already,
    /// once the session sent what it starts with (`Curl_http2_upgrade`).
    pub(super) fn upgraded_input<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        rest: &[u8],
    ) -> Result<(), ErrorKind> {
        let n = rest.len();
        if n > 0 {
            trace::info(
                cx,
                format_args!(
                    "Copied HTTP/2 data in stream buffer to connection buffer after upgrade: \
                     len={n}"
                ),
            );
        }
        // Held for the session to read as the stream is next read, as C
        // holds it in its input buffer.
        with_session(lease, |h2, _| h2.hold(rest)).map_err(|_| ErrorKind::OutOfMemory)?;
        h2_connect(cx, lease, true)
    }

    /// Send what of the request is in `out[sent..end]`, the last of it if
    /// `eos` (`cf_h2_send`): the head opens the stream with its fields,
    /// the body goes into the stream's buffer as far as there is room.
    /// Whether it failed, and how much was taken, failing or not.
    pub(super) fn h2_send<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        end: usize,
        eos: bool,
    ) -> (Result<(), ErrorKind>, usize) {
        let len = end - self.sent;
        let mut n = 0;
        let sent = self.h2_send_on(cx, lease, end, eos, &mut n);
        // What the send came to, and the windows and buffers it left
        // (`cf_h2_send`'s last line), asked of the session only when it
        // is traced, as C's `CURL_TRC_CF` asks.
        if !trace::traces(cx, H2) {
            return (sent.map(drop), n);
        }
        let stream = self.stream();
        let id = stream.id.map_or(-1, |s| s.0);
        let body_eos = u8::from(stream.body_eos);
        let held = stream.sendbuf.len();
        let code = match sent {
            Ok(Body::Taken) => 0,
            Ok(Body::Full) => AGAIN_NUMBER,
            Err(e) => e.number(),
        };
        let (sw, cw, out) = lease.conn().h2().map_or((-1, -1, 0), |h2| {
            let (sw, cw) = h2.send_windows(StreamId(id));
            (sw, cw, h2.out_len())
        });
        trace::of(
            cx,
            H2,
            format_args!(
                "[{id}] cf_send(len={len}) -> {code}, {n}, eos={body_eos}, h2 windows {sw}-{cw} \
                 (stream-conn), buffers {held}-{out} (stream-conn)"
            ),
        );
        (sent.map(drop), n)
    }

    /// `h2_send`, short of its last line: `n` is what was taken, and
    /// whether the stream's buffer had room for none of the body.
    fn h2_send_on<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        end: usize,
        eos: bool,
        n: &mut usize,
    ) -> Result<Body, ErrorKind> {
        let head = match self.outgoing {
            Sending::Head { left, .. } => left.get(),
            _ => 0,
        };
        let start = self.sent;
        let mut full = Body::Taken;
        if self.stream().id.is_none() && end < start + head {
            // A piece of a head longer than the buffer is taken as it
            // comes, and the stream opens once all of it has
            // (`Curl_h1_req_parse_read`'s need for more).
            *n = end - start;
            let taken = *n;
            trace::of(cx, H2, format_args!("[-1] submit -> 0, {taken}"));
        } else if self.stream().id.is_none() {
            // The head goes whole, before any of the body (`h2_submit`),
            // its pieces before this one among it: the buffer holds the
            // head from its start until all of it went.
            let custom = self.custom_method(cx);
            let scheme = self.base.peer().scheme().name().as_bytes();
            let fields = fields_of(&self.out[..start + head], custom.as_deref(), scheme)?;
            let pairs = fields.pairs().map_err(|_| ErrorKind::OutOfMemory)?;
            let body = self.body.is_some();
            let weight = wanted_order(cx).weight;
            let me = cx.me;
            let window = first_window(cx.recv_per_step());
            if with_session(lease, |h2, _| h2.start_streams_at(window)).is_err() {
                // The library's reason is traced nowhere (`h2_submit`).
                let failed = ErrorKind::SendError;
                let code = failed.number();
                trace::of(cx, H2, format_args!("[-1] submit -> {code}, 0"));
                return Err(failed);
            }
            let id = with_session(lease, |h2, _| {
                let id = h2.session().submit_request(&pairs, body, weight);
                let id = match id {
                    Ok(id) => id,
                    Err(e) => return Ok(Err(e)),
                };
                h2.route(id, me).map_err(|_| ErrorKind::OutOfMemory)?;
                Ok::<_, ErrorKind>(Ok(id))
            })?;
            let id = match id {
                Ok(id) => id,
                Err(e) => {
                    let (text, code) = (e.text, e.code);
                    trace::of(
                        cx,
                        H2,
                        format_args!("send: nghttp2_submit_request error ({text}){code}"),
                    );
                    let failed = ErrorKind::SendError.number();
                    trace::of(cx, H2, format_args!("[-1] submit -> {failed}, 0"));
                    return Err(ErrorKind::SendError);
                }
            };
            let stream = self.stream();
            stream.id = Some(id);
            stream.told.weight = weight;
            if cx.verbose() {
                let url = cx.easy().report().url().map(copied).transpose()?;
                let url = url.as_deref().unwrap_or_default();
                let id = curl_alloc::try_format(format_args!("{}", id.0))
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                trace::info_with(
                    cx,
                    &[b"[HTTP/2] [", id.as_bytes(), b"] OPENED stream for ", url],
                );
                let mut acc = 0;
                for (name, value) in &pairs {
                    acc += name.len() + value.len();
                    let parts: [&[u8]; 7] = [
                        b"[HTTP/2] [",
                        id.as_bytes(),
                        b"] [",
                        name,
                        b": ",
                        value,
                        b"]",
                    ];
                    trace::info_with(cx, &parts);
                }
                if acc > MAX_FIELDS {
                    trace::info(
                        cx,
                        format_args!(
                            "[HTTP/2] Warning: The cumulative length of all headers exceeds \
                             {MAX_FIELDS} bytes and that could cause the stream to be rejected."
                        ),
                    );
                }
            }
            *n = head;
            let body_len = end - start - head;
            let told = self.h2_tell_priority(cx, lease);
            let body = told.and_then(|()| {
                if body_len > 0 || eos {
                    self.h2_body(cx, lease, start + head..end, eos)
                } else {
                    Ok(0)
                }
            });
            let code = body.as_ref().err().map_or(0, |e| e.number());
            if let Ok(k) = body {
                *n += k;
            }
            let id = id.0;
            let taken = *n;
            trace::of(cx, H2, format_args!("[{id}] submit -> {code}, {taken}"));
            body?;
        } else {
            let body_len = end - start;
            if body_len > 0 || eos {
                let body = self.h2_body(cx, lease, start..end, eos);
                let id = self.stream().id.map_or(-1, |s| s.0);
                // A buffer with no room for any of it takes none, which C's
                // `Curl_bufq_write` says is `CURLE_AGAIN`.
                let (code, k) = match &body {
                    Ok(0) if body_len > 0 => {
                        full = Body::Full;
                        (AGAIN_NUMBER, 0)
                    }
                    Ok(k) => (0, *k),
                    Err(e) => (e.number(), 0),
                };
                let e = u8::from(eos);
                trace::of(
                    cx,
                    H2,
                    format_args!("[{id}] cf_body_send(len={body_len}) -> {code}, {k}, eos={e}"),
                );
                *n = body?;
            }
        }
        self.h2_egress(cx, lease)?;
        let stream = self.stream();
        if stream.closed() && !stream.body_started {
            let id = stream.id.map_or(0, |id| id.0);
            trace::info(cx, format_args!("stream {id} closed"));
            return Err(ErrorKind::SendError);
        }
        Ok(full)
    }

    /// Put `out[range]` of the body into the stream's buffer, as much as
    /// there is room for (`cf_h2_body_send`).
    fn h2_body<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        range: std::ops::Range<usize>,
        eos: bool,
    ) -> Result<usize, ErrorKind> {
        let Request { out, wire, .. } = self;
        let stream = wire.h2_mut().expect("a request over HTTP/2");
        let id = stream.id.expect("its head went");
        let len = range.len();
        if stream.closed() {
            if stream.body_started {
                // The server is done with the request: what is left of its
                // body is dropped, as no transport failed.
                let id = id.0;
                trace::of(
                    cx,
                    H2,
                    format_args!("[{id}] discarding dataon closed stream with response"),
                );
                stream.body_eos |= eos;
                return Ok(len);
            }
            trace::info(cx, format_args!("stream {} closed", id.0));
            return Err(ErrorKind::SendError);
        }
        let n = stream
            .buffer(&out[range])
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        if n == 0 && len > 0 {
            // A buffer with no room for any of it, which C's
            // `Curl_bufq_write` says is `CURLE_AGAIN`: `cf_h2_body_send`
            // returns before it resumes the stream.
            return Ok(0);
        }
        if eos && n == len {
            stream.body_eos = true;
        }
        if eos || !stream.sendbuf.is_empty() {
            // Only a fatal failure fails the send: one not deferred is.
            match with_session(lease, |h2, _| h2.session().resume(id)) {
                Err(e) if e.fatal => return Err(ErrorKind::SendError),
                _ => {}
            }
        }
        Ok(n)
    }

    /// Tell the server the weight and the priority the stream's transfer
    /// asks now, where they are not what it was told, and run the transfer
    /// again to send that (`cf_h2_prio_changed`).
    pub(super) fn h2_tell_priority<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let wanted = wanted_order(cx);
        let stream = self.stream();
        let Some(id) = stream.id else {
            return Ok(());
        };
        let was = std::mem::replace(&mut stream.told, wanted);
        // A session that ended has no one to tell (`Curl_ngh2_valid`).
        if was == wanted || lease.conn().h2().is_none_or(H2Conn::broken) {
            return Ok(());
        }
        let n = id.0;
        if was.weight != wanted.weight {
            let weight = wanted.weight;
            with_session(lease, |h2, _| h2.session().submit_weight(id, weight))
                .map_err(|e| untold(cx, "submit_priority", e))?;
            trace::of(
                cx,
                H2,
                format_args!("[{n}] sending PRIORITY, rfc7540 weight={weight}"),
            );
        }
        if was.priority != wanted.priority {
            let priority = wanted.priority;
            with_session(lease, |h2, _| h2.session().submit_priority(id, priority))
                .map_err(|e| untold(cx, "submit_priority_update", e))?;
            trace::of(cx, H2, format_args!("[{n}] sending PRIORITY, '{priority}'"));
        }
        cx.mark_dirty();
        Ok(())
    }

    /// Have the session frame what it holds, and send what the
    /// connection takes (`h2_progress_egress`).
    pub(super) fn h2_egress<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        // What a share's upkeep asked of its connection, lent to this
        // multi, is done now, its PING going with this send
        // (`Pool::upkeep`), under the share's pool's own lock.
        if let crate::conn::Home::Share(share) = lease.home() {
            let share = share.clone();
            let ask = share.pool().take_ask(lease.id());
            if let Some(ask) = ask {
                ask.keep_alive(lease.get(), cx.now());
            }
        }
        // What the application changed of its order inside this step, where
        // the connection could not be reached. A failure ends the session,
        // which the egress finds, or is of this alone and C's option drops
        // it (`Curl_conn_ev_prio_changed`).
        let _told = self.h2_tell_priority(cx, lease);
        let stream = self.wire.h2_mut().expect("a request over HTTP/2");
        let sent = with_session(lease, |h2, lease| {
            let mut with = Egressing {
                cx: &mut *cx,
                stream,
            };
            h2.egress(&mut with, &mut lease.get().carrier())
        });
        match sent {
            Ok(all) => {
                self.stream().out_pending = !all;
                Ok(())
            }
            Err(EgressFailed::Session(e)) => {
                let (text, code) = (e.text, e.code);
                trace::of(
                    cx,
                    H2,
                    format_args!("nghttp2_session_send error ({text}){code}"),
                );
                Err(ErrorKind::SendError)
            }
            Err(EgressFailed::Send) => Err(ErrorKind::SendError),
            Err(EgressFailed::OutOfMemory) => Err(ErrorKind::OutOfMemory),
        }
    }

    /// The application's method, if the request line names it.
    pub(super) fn custom_method<H: Host>(&self, cx: &StepCx<'_, H>) -> Option<Vec<u8>> {
        let custom = cx.easy().options().http.custom.method.as_deref();
        custom.filter(|_| self.custom).and_then(|m| copied(m).ok())
    }

    /// The stream was reset with HTTP/1.1 required
    /// (`Curl_h2_http_1_1_error`).
    pub(crate) fn h1_required(&self) -> bool {
        self.wire
            .h2()
            .is_some_and(|s| s.reset() && s.error() == H2Error::HTTP_1_1_REQUIRED)
    }

    fn stream(&mut self) -> &mut H2Stream {
        self.wire.h2_mut().expect("a request over HTTP/2")
    }

    /// `read_some` over a session's stream.
    pub(super) fn stream_read_some<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Read, ErrorKind> {
        match self.wire {
            Wire::H1 => unreachable!("a request over a session's stream"),
            Wire::H2(_) => self.h2_read_some(cx, lease),
            Wire::H3(_) => self.h3_read_some(cx, lease),
        }
    }

    /// `read_some` over HTTP/2, as one call of C's `cf_h2_recv`: what the
    /// stream has come to; if nothing yet, what the connection has, read
    /// and handed on as the session reads it until the stream is over, a
    /// read would block or the step has read its most, a buffer's worth of
    /// the connection, whichever streams it carried, so that each transfer
    /// on it reads in its own steps (`h2_progress_ingress`'s
    /// `data_max_bytes`); then what the stream came to, and what the
    /// reading left to send goes, all traced as C traces it.
    pub(super) fn h2_read_some<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Read, ErrorKind> {
        if matches!(self.stage, Stage::Done) || cx.pause().recv_paused() {
            return Ok(Read::Waits);
        }
        // Under a receive limit, no more than it allows; once spent, the
        // engine waits for it (`sendrecv_dl`'s `rate_limited`).
        let max = cx.easy().options().limits.buffer_size.get();
        let max = match cx.rate_allowance(Way::Recv) {
            Some(..=0) => return Ok(Read::Waits),
            Some(allowed) => max.min(usize::try_from(allowed).unwrap_or(usize::MAX)),
            None => max,
        };
        let mut stopped = false;
        let mut came = self.stream_recv(cx, lease, max);
        if let Ok(StreamRecv::Again) = came {
            // A connection that failed under the read fails it at once,
            // what the reading left to send still going after.
            came = match self.h2_ingress(cx, lease, max) {
                Ok(spent) => {
                    stopped = spent;
                    self.stream_recv(cx, lease, max)
                }
                Err(e) => Err(e),
            };
        }
        // What the stream came to is read before what the reading left to
        // send goes, as C's `cf_h2_recv` asks the stream before its
        // egress: a reset the client sends then does not undo a response
        // already whole. A failure to send replaces only nothing yet: an
        // earlier failure stands, and so does a stream that closed whole.
        let came = match (self.h2_egress(cx, lease), came) {
            (Err(e), Ok(StreamRecv::Again)) => Err(e),
            (_, came) => came,
        };
        let code = match &came {
            Ok(StreamRecv::Closed) => 0,
            Ok(StreamRecv::Again) => AGAIN_NUMBER,
            Err(e) => e.number(),
        };
        // The windows asked of the session only when the line is traced,
        // as C's `CURL_TRC_CF` asks for them.
        if let Some(id) = self.stream().id
            && trace::traces(cx, H2)
            && let Some(h2) = lease.conn().h2()
        {
            let (used, size) = h2.stream_windows(id);
            let conn = h2.local_window();
            let huge = crate::proto::http2::CONNECTION_WINDOW;
            let id = id.0;
            trace::of(
                cx,
                H2,
                format_args!(
                    "[{id}] cf_recv(len={max}) -> {code}, 0, window={used}/{size}, \
                     connection {conn}/{huge}"
                ),
            );
        }
        match came? {
            StreamRecv::Closed => {
                self.stream_ended(cx)?;
                Ok(Read::Waits)
            }
            StreamRecv::Again => Ok(if stopped || lease.get().data_pending() {
                Read::Stopped
            } else {
                Read::Waits
            }),
        }
    }

    /// Read from the connection and have the session read it, up to
    /// `max` bytes, until the stream is over, a read would block or the
    /// peer closed (`h2_progress_ingress`): whether it stopped at its
    /// most. A pause the reading brings on does not stop it, as C's does
    /// not: what comes after is held for the transfer, and the window
    /// the pause shut keeps what more the peer sends small.
    fn h2_ingress<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        max: usize,
    ) -> Result<bool, ErrorKind> {
        // A session that is over has nothing more for any stream.
        if lease.conn().h2().is_some_and(H2Conn::over) {
            trace::of(cx, H2, format_args!("[0] ingress: session is closed"));
            return Err(ErrorKind::Http2);
        }
        let held = with_session(lease, |h2, _| h2.take_held());
        if !held.is_empty() {
            let n = held.len();
            trace::of(
                cx,
                H2,
                format_args!("Process {n} bytes in connection buffer"),
            );
            self.h2_feed(cx, lease, &held)?;
        }
        let mut left = max;
        let mut spent = false;
        loop {
            let closed = lease.conn().h2().is_none_or(H2Conn::closed);
            if closed {
                break;
            }
            // Bounded by bytes, never by a count of reads, as C's
            // `data_max_bytes`: a connection busy with many streams' small
            // frames is read until it would block or a buffer's worth
            // came, however many reads that takes, what came for the
            // siblings handed to them as it is read. This is the step's
            // one receive: C's `cf_h2_recv` says nothing read, the body
            // written by the session's callbacks, so `sendrecv_dl` does
            // not call it again.
            if self.stream().closed() || left == 0 {
                spent = left == 0;
                break;
            }
            let said = cx.easy().report().reasons();
            // Each read fills at most one chunk of the session's input, as
            // C reads into its `inbufq` (`Curl_cf_recv_bufq`): the layers
            // below are asked for 16 KiB at a time, the step's last read
            // for what is left of its allowance (DIVERGENCE.md). What came
            // is read in the multi's buffer and fed from there.
            let (got, fed) = crate::conn::buf::lending(cx, lease, |cx, lease| {
                let got = lease.get().recv(cx, left.min(CHUNK));
                let fed = if let Ok(Recv::Data(n)) = got {
                    let n = n.get();
                    trace::of(cx, H2, format_args!("[0] ingress: read {n} bytes"));
                    let mut rx = std::mem::take(lease.get().rx_mut());
                    let fed = self.h2_feed(cx, lease, rx.filled());
                    let all = rx.filled().len();
                    rx.consume(all);
                    *lease.get().rx_mut() = rx;
                    Some(fed)
                } else {
                    None
                };
                (got, fed)
            })
            .map_err(|_| ErrorKind::OutOfMemory)?;
            match got {
                Ok(Recv::WouldBlock) => break,
                Ok(Recv::Eof) => {
                    // The peer closed the connection: the streams end
                    // with it, whole or not.
                    trace::of(cx, H2, format_args!("[0] ingress: connection closed"));
                    with_session(lease, |h2, _| h2.set_closed());
                    lease.get().mark_close();
                    self.wake_others(cx, lease);
                }
                Ok(Recv::Data(n)) => {
                    left = left.saturating_sub(n.get());
                    fed.expect("what came was fed")?;
                    // The session reads all it is given.
                    trace::of(cx, H2, format_args!("[0] ingress: nw-in buffered 0"));
                }
                Err(e) => {
                    // The connection failed under every stream on it.
                    lease.get().mark_close();
                    self.wake_others(cx, lease);
                    let kind = match e {
                        RecvFailed::OutOfMemory => return Err(ErrorKind::OutOfMemory),
                        RecvFailed::Os(_) if cx.easy().report().reasons() > said => {
                            ErrorKind::RecvError
                        }
                        RecvFailed::Os(e) => {
                            let why = curl_os::error::ErrorText::of(&e);
                            trace::fail_with(
                                cx,
                                ErrorKind::RecvError,
                                &[b"Recv failure: ", why.as_bytes()],
                            )
                        }
                    };
                    let code = kind.number();
                    let text = kind.message();
                    return Err(trace::fail(
                        cx,
                        kind,
                        format_args!("Failed receiving HTTP2 data: {code}({text})"),
                    ));
                }
            }
        }
        if let Some(h2) = lease.conn().h2().filter(|h2| h2.closed()) {
            let how = if h2.goaway().is_some() {
                "with GOAWAY"
            } else {
                "abruptly"
            };
            trace::of(cx, H2, format_args!("server closed {how}"));
        }
        trace::of(cx, H2, format_args!("[0] ingress: done"));
        Ok(spent)
    }

    /// The stream is over and whole: the response ends as a connection's
    /// end ends HTTP/1's (`sendrecv_dl`'s "we are done").
    pub(super) fn stream_ended<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
    ) -> Result<(), ErrorKind> {
        trace::debug_info(cx, format_args!("sendrecv_dl: we are done"));
        if self.sending() {
            self.upload_done(cx, true);
        }
        let ended = self.end(cx);
        deliver::write_resp(cx, 0, true, ended);
        ended?;
        self.stage = Stage::Done;
        Ok(())
    }

    /// What the stream has come to (`stream_recv`): a failure writing the
    /// response; its close, handled; or its end with the connection's or
    /// by a reset, a failure. Asked for `len` bytes, which a failure says.
    fn stream_recv<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        len: usize,
    ) -> Result<StreamRecv, ErrorKind> {
        let came = self.stream_came(cx, lease);
        if let Err(e) = &came {
            let id = self.stream().id.map_or(-1, |id| id.0);
            let code = e.number();
            trace::of(
                cx,
                H2,
                format_args!("[{id}] stream_recv(len={len}) -> {code}, 0"),
            );
        }
        came
    }

    /// `stream_recv`, short of its line for a failure.
    fn stream_came<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<StreamRecv, ErrorKind> {
        // The window as the transfer asks now: its rate limit may allow
        // more, or it may have been unpaused while the connection was out
        // with another transfer's step (`stream_recv`'s
        // `cf_h2_update_local_win`).
        if self.stream().failed.is_none()
            && let Some(id) = self.stream().id
            && lease.conn().h2().is_some()
            && let Some(wanted) = self.wanted_window(cx)
            && let Err(e) = with_session(lease, |h2, _| h2.window_to(&mut *cx, id, wanted))
        {
            let kind = window_failed(cx, id, wanted, e);
            self.stream().failed = Some(kind);
        }
        let stream = self.stream();
        let id = stream.id.map_or(-1, |id| id.0);
        if let Some(e) = stream.failed {
            trace::of(cx, H2, format_args!("[{id}] xfer write failed"));
            return Err(e);
        }
        if stream.closed() {
            trace::of(cx, H2, format_args!("[{id}] returning CLOSE"));
            self.stream_closed(cx, lease)?;
            return Ok(StreamRecv::Closed);
        }
        let h2 = lease.conn().h2().expect("an HTTP/2 connection");
        let gone = h2.closed() || h2.goaway().is_some_and(|g| g.last.0 < id);
        if stream.reset() || gone {
            trace::of(cx, H2, format_args!("[{id}] returning ERR"));
            return Err(if self.base.pipeline.bytecount() > 0 {
                ErrorKind::PartialFile
            } else {
                ErrorKind::Http2
            });
        }
        Ok(StreamRecv::Again)
    }

    /// The receive window the stream asks for, if it is open: a closed
    /// one has none to set, nothing more coming on it
    /// (`cf_h2_update_local_win`).
    /// C's shuts it while `write_paused` too, which only says what the
    /// transfer's pause says, and C's rate limit is blocked while that
    /// does: the pause itself is asked here, so that a pause no stream
    /// was told of (its transfer's run out with a step) cannot leave the
    /// window shut.
    fn wanted_window<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Option<i32> {
        let s = self.stream();
        if s.closed() {
            return None;
        }
        let failed = s.failed.is_some();
        Some(wanted_window(cx, failed))
    }

    /// What a write to the stream's transfer did to its pause: one that
    /// paused or unpaused it (the write handler's pause, or the handler
    /// pausing its own transfer) tells the stream, as C's write tells the
    /// connection inside it (`Curl_xfer_pause_recv`, `http2_data_pause`).
    /// The window that asks for is set, and the change said, once the write
    /// returns: C sets it inside the write.
    fn paused_by_write<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        stream: StreamId,
        was: Pause,
        reading: &mut InRead<'_>,
    ) {
        let now = cx.pause();
        let held = now.recv == RecvPause::Held && was.recv != RecvPause::Held;
        if now.recv_paused() == was.recv_paused() && !held {
            return;
        }
        let paused = now.recv_paused();
        self.stream().write_paused = paused;
        // A failure is said, and drops only the line after it: the pause
        // does not fail for it (`Curl_xfer_pause_recv`).
        if let Some(wanted) = self.wanted_window(cx)
            && let Err(e) = reading.window_to(cx, stream, wanted)
        {
            window_failed(cx, stream, wanted, e);
            return;
        }
        let (id, un) = (stream.0, if paused { "" } else { "un" });
        trace::of(cx, H2, format_args!("[{id}] stream now {un}paused"));
    }

    /// The stream's receive window set as its transfer asks, once what
    /// came is written: a failure is the stream's, found as it is next
    /// read (`cf_h2_update_local_win`, `xfer_result`).
    fn window_updated<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        stream: StreamId,
        reading: &mut InRead<'_>,
    ) {
        if self.stream().failed.is_some() {
            return;
        }
        if let Some(wanted) = self.wanted_window(cx)
            && let Err(e) = reading.window_to(cx, stream, wanted)
        {
            self.stream().failed = Some(window_failed(cx, stream, wanted, e));
        }
    }

    /// The transfer's receiving was paused or unpaused from outside its
    /// step: a stream it has knows it from here, whether or not its
    /// connection can be reached now, so that what its writes say of its
    /// output's pause is what C's say (`write_paused`). Whether the
    /// request has one.
    pub(crate) fn h2_paused(&mut self, paused: bool) -> bool {
        match self.wire.h2_mut() {
            Some(s) if s.id.is_some() => {
                s.write_paused = paused;
                true
            }
            _ => false,
        }
    }

    /// The transfer's receiving was paused or unpaused from outside its
    /// step, as `h2_paused` told its stream, the connection free to reach
    /// (`http2_data_pause`): the stream's window is set as that asks, and
    /// the update for it goes at once, before the pause returns.
    /// Unpaused, the transfer runs again, which its caller sees to.
    pub(crate) fn h2_data_pause<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        paused: bool,
    ) {
        let Some(id) = self.wire.h2().and_then(|s| s.id) else {
            return;
        };
        // A session that ended has no windows to set (`Curl_ngh2_valid`).
        if lease.conn().h2().is_none_or(H2Conn::broken) {
            return;
        }
        if let Some(wanted) = self.wanted_window(cx)
            && let Err(e) = with_session(lease, |h2, _| h2.window_to(&mut *cx, id, wanted))
        {
            // Said, but the pause does not fail for it: its caller drops
            // what C's returns (`Curl_xfer_pause_recv`).
            window_failed(cx, id, wanted, e);
            return;
        }
        // What the egress came to is the stream's next read's to find.
        let _egress = self.h2_egress(cx, lease);
        let (n, un) = (id.0, if paused { "" } else { "un" });
        trace::of(cx, H2, format_args!("[{n}] stream now {un}paused"));
    }

    /// The stream closed (`http2_handle_stream_close`): a reset fails the
    /// response, but for a refused stream, which is made again on another
    /// connection, and one after a whole head of a response with no body
    /// wanted; a stream that closed before its head ended fails it too;
    /// the trailers are handed on.
    fn stream_closed<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let no_body = self.method == Method::Head;
        let bytecount = self.base.pipeline.bytecount();
        let stream = self.stream();
        let id = stream.id.map_or(0, |id| id.0);
        if stream.reset() {
            let error = stream.error();
            if error == H2Error::REFUSED_STREAM {
                trace::info(
                    cx,
                    format_args!(
                        "HTTP/2 stream {id} refused by server, try again on a new connection"
                    ),
                );
                lease.get().mark_close();
                self.refused = true;
                return Err(ErrorKind::RecvError);
            }
            if stream.body_started && no_body {
                let text = error_text(cx, error);
                trace::of(
                    cx,
                    H2,
                    format_args!(
                        "[{id}] error after response headers, but we did not want a body \
                         anyway, ignore: {text} (err {error})"
                    ),
                );
                return Ok(());
            }
            let by = if stream.reset_by_server {
                "server"
            } else {
                "curl"
            };
            let text = error_text(cx, error);
            let kind = if error != H2Error::NO_ERROR {
                ErrorKind::Http2Stream
            } else if bytecount > 0 {
                ErrorKind::PartialFile
            } else {
                ErrorKind::Http2
            };
            return Err(trace::fail(
                cx,
                kind,
                format_args!("HTTP/2 stream {id} reset by {by} (error 0x{error:x} {text})"),
            ));
        }
        if !stream.body_started {
            return Err(trace::fail(
                cx,
                ErrorKind::Http2Stream,
                format_args!(
                    "HTTP/2 stream {id} was closed cleanly, but before getting all response \
                     header fields, treated as error"
                ),
            ));
        }
        let trailers = std::mem::take(&mut stream.trailers);
        let mut handed = Ok(());
        for line in trailers.lines.split_inclusive(|&b| b == b'\n') {
            trace::bytes(cx, DebugKind::HeaderIn, line);
            handed = self.base.pipeline.header(cx, line, HeaderOrigin::Trailer);
            if handed.is_err() {
                break;
            }
        }
        let code = handed.as_ref().err().map_or(0, |e| e.number());
        trace::of(cx, H2, format_args!("handle_stream_close -> {code}, 0"));
        handed
    }

    /// Feed the session what the connection read; what it reads for a
    /// stream is handed on to its transfer as it reads it.
    fn h2_feed<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        bytes: &[u8],
    ) -> Result<(), ErrorKind> {
        let me = cx.me;
        let own = self.stream().id;
        let mut limit_changed = false;
        let mut settings = false;
        let mut goaway = false;
        let fed = with_session(lease, |h2, lease| {
            h2.recv(bytes, &mut |reading, event, to| {
                // A frame is traced by the transfer reading, whichever
                // stream it is on (`on_frame_recv`).
                trace_frame(&mut *cx, &event);
                if let Event::Settings {
                    max_concurrent,
                    enable_push,
                } = event
                {
                    let said = &mut *reading.max_said;
                    limit_changed |= trace_settings(&mut *cx, said, max_concurrent, enable_push);
                    settings = true;
                }
                goaway |= matches!(event, Event::GoAway { .. });
                let stream = crate::proto::http2::stream_of(&event);
                if let Event::Received(f) = event
                    && let Some(s) = stream
                    && Some(s) != own
                    && to.is_none()
                {
                    let id = f.stream.0;
                    trace::of(cx, H2, format_args!("[{id}] No Curl_easy associated"));
                    return Heard::Fine;
                }
                // What is read for a sibling's stream is handed to it at
                // once, as C's callbacks write to that stream's transfer.
                if let Some(s) = stream
                    && Some(s) != own
                    && let Some(to) = to
                    && to != me
                {
                    let consumed = match event {
                        Event::Data { stream, bytes } => Some((stream, bytes.len())),
                        _ => None,
                    };
                    let lent = cx.lend_sibling(to, |bcx, req| {
                        let woken = req.h2_woken_by(&event);
                        (req.h2_event(bcx, lease, event, reading), woken)
                    });
                    return match lent {
                        Some((heard, woken)) => {
                            if woken {
                                cx.wake(to);
                            }
                            heard
                        }
                        None => {
                            if let Some((stream, len)) = consumed {
                                unread(cx, reading, stream, len);
                            }
                            Heard::Fine
                        }
                    };
                }
                self.h2_event(cx, lease, event, reading)
            })
        });
        // The multi looks again at a server's new limit on streams, or
        // its GOAWAY (`Curl_multi_connchanged`).
        if limit_changed || goaway {
            cx.conn_changed();
        }
        // The peer's settings may grow the window of a stream held for
        // want of it with no WINDOW_UPDATE: the transfer reading them, if
        // it sends, runs again in the next pass (`on_frame_recv`'s
        // SETTINGS).
        if settings && self.sending() && !cx.pause().send_paused() {
            cx.mark_dirty();
        }
        if goaway {
            // Each stream on it learns so; no new request goes on it, as
            // it takes no more transfers than it has (`cf_h2_query`).
            self.wake_others(cx, lease);
        }
        if fed.is_err() {
            // The read failed for the session, not for this stream: what
            // it took of the bytes is gone with it, so the session is
            // read no more, and each other stream on it fails as its
            // transfer runs, at once (`DIVERGENCE.md`). It takes no more
            // transfers, for which its connection is not kept
            // (`H2Conn::max_concurrent`): nothing else marks it.
            with_session(lease, |h2, _| h2.set_broken());
            self.wake_others(cx, lease);
        }
        if let Err(e) = fed {
            let n = e.code;
            let text = e.text;
            return Err(trace::fail(
                cx,
                ErrorKind::RecvError,
                format_args!("nghttp2 recv error {n}: {text}"),
            ));
        }
        // Its peer going away, or its stream ids used up: the connection
        // is not to be used again (`h2_process_pending_input`).
        if !with_session(lease, |h2, _| h2.takes_requests()) {
            crate::multi::mstate::trace(cx, format_args!("http/2: No new requests allowed"));
            lease.get().mark_close();
        }
        Ok(())
    }

    /// Whether `event`, read for this transfer's stream by a sibling's
    /// read, has this transfer run again, as C marks it
    /// (`Curl_multi_mark_dirty`): a field of its response's head
    /// (`on_header`), the end of a head or of the stream, a reset
    /// (`on_stream_frame`), its stream's close (`on_stream_close`), a
    /// promise (`on_stream_frame`'s PUSH_PROMISE), and room opened for a
    /// body it is sending with none of it buffered (`on_stream_frame`'s
    /// WINDOW_UPDATE). Its body's bytes, its trailers, a promise's fields
    /// and room opened for a body it holds, which the session is told to
    /// resume instead, do not: C writes or keeps them where the transfer
    /// finds them when it next runs. A frame as read, told only to trace
    /// it, does not either: the event the frame makes after it (a head's
    /// or a stream's end, a reset) is the one that does.
    fn h2_woken_by(&self, event: &Event<'_>) -> bool {
        let sending = self.sending();
        let Some(s) = self.wire.h2() else {
            return true;
        };
        match event {
            Event::Header { .. } => !s.body_started,
            Event::HeadersDone { end_stream, .. } => *end_stream || !s.body_started,
            Event::Data { .. } | Event::PushField { .. } | Event::Received(_) => false,
            Event::WindowUpdate { .. } => sending && s.sendbuf.is_empty(),
            Event::DataEnd { .. }
            | Event::Closed { .. }
            | Event::Reset { .. }
            | Event::Promised { .. }
            | Event::Settings { .. }
            | Event::GoAway { .. }
            | Event::Sent(_) => true,
        }
    }

    /// What the session read, handed on (`on_header`, `on_frame_recv`,
    /// `on_data_chunk_recv`, `on_stream_close`).
    fn h2_event<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        event: Event<'_>,
        reading: &mut InRead<'_>,
    ) -> Heard {
        let id = self.stream().id;
        let ours = |s: StreamId| Some(s) == id;
        match event {
            Event::Header {
                stream,
                name,
                value,
            } if ours(stream) => {
                let s = self.stream();
                if s.body_started {
                    field_line(cx, stream, "trailer", name, value);
                    let s = self.stream();
                    // A trailer, kept until the stream closes; one past
                    // C's limits fails the stream as memory would.
                    return match s.trailers.add(name, value) {
                        Ok(()) => Heard::Fine,
                        Err(OutOfMemory) => self.header_error(cx, ErrorKind::OutOfMemory, reading),
                    };
                }
                // Made in the connection's room, kept from field to field.
                let line = &mut *reading.line;
                line.clear();
                let made = if name == b":status" {
                    let Some(code) = decode_status(value) else {
                        return self.header_error(cx, ErrorKind::UnsupportedProtocol, reading);
                    };
                    self.stream().status = Some(code);
                    line.try_extend_from_slice(b"HTTP/2 ")
                        .and_then(|()| line.try_extend_from_slice(value))
                        .and_then(|()| line.try_extend_from_slice(b" \r\n"))
                } else {
                    line.try_extend_from_slice(name)
                        .and_then(|()| line.try_extend_from_slice(b": "))
                        .and_then(|()| line.try_extend_from_slice(value))
                        .and_then(|()| line.try_extend_from_slice(b"\r\n"))
                };
                if made.is_err() {
                    return self.header_error(cx, ErrorKind::OutOfMemory, reading);
                }
                let line = std::mem::take(line);
                self.h2_head_line(cx, lease, stream, &line, reading);
                *reading.line = line;
                // Traced once written (`on_header`).
                match self.stream().status.filter(|_| name == b":status") {
                    Some(code) => {
                        let id = stream.0;
                        trace::of(cx, H2, format_args!("[{id}] status: HTTP/2 {code:03}"));
                    }
                    None => field_line(cx, stream, "header", name, value),
                }
                Heard::Fine
            }
            Event::HeadersDone { stream, end_stream } if ours(stream) => {
                let s = self.stream();
                if !s.body_started {
                    let Some(status) = s.status else {
                        return Heard::Failed;
                    };
                    if status / 100 != 1 {
                        s.body_started = true;
                    } else {
                        s.status = None;
                    }
                    self.h2_head_line(cx, lease, stream, b"\r\n", reading);
                }
                if end_stream {
                    self.stream_end(cx, stream, reading);
                }
                Heard::Fine
            }
            Event::Data { stream, bytes } if ours(stream) => {
                let was = cx.pause();
                if self.stream().failed.is_none() {
                    let written = self.input(cx, lease, bytes);
                    deliver::write_resp(cx, bytes.len(), false, written);
                    self.stream().failed = written.err();
                }
                self.paused_by_write(cx, stream, was, reading);
                // What the write came to (`h2_xfer_write_resp`): output
                // held that its pause did not say, or no longer held.
                let id = stream.0;
                let held = cx.pause().recv == RecvPause::Held;
                let s = self.stream();
                if let Some(e) = s.failed {
                    let (code, len) = (e.number(), bytes.len());
                    trace::of(
                        cx,
                        H2,
                        format_args!(
                            "[{id}] error {code} writing {len} bytes of data, RST-ing stream"
                        ),
                    );
                    // The code C gives a write that failed.
                    reset(reading, stream, H2Error::PROTOCOL_ERROR);
                } else if held != s.write_paused {
                    s.write_paused = held;
                    let un = if held { "" } else { "un" };
                    trace::of(cx, H2, format_args!("[{id}] stream output {un}paused"));
                }
                self.window_updated(cx, stream, reading);
                // Only a fatal failure matters, which is the read's.
                let _consumed = reading.streams.consume(stream, bytes.len());
                Heard::Fine
            }
            // Nobody reads it: consumed as it comes.
            Event::Data { stream, bytes } => {
                unread(cx, reading, stream, bytes.len());
                Heard::Fine
            }
            // The frame whole, for the stream's transfer (`on_stream_frame`).
            Event::Received(Frame {
                stream,
                kind: FrameKind::Data { window, .. },
                ..
            }) if ours(stream) => {
                if trace::traces(cx, H2) {
                    let id = stream.0;
                    let (used, size) = window.get();
                    trace::of(cx, H2, format_args!("[{id}] DATA, window={used}/{size}"));
                }
                // DATA before the head is over is illegal.
                if !self.stream().body_started {
                    reset(reading, stream, H2Error::PROTOCOL_ERROR);
                }
                Heard::Fine
            }
            Event::DataEnd { stream } if ours(stream) => {
                self.stream_end(cx, stream, reading);
                Heard::Fine
            }
            Event::WindowUpdate {
                stream: Some(stream),
            } if ours(stream) => {
                let s = self.stream();
                if !s.sendbuf.is_empty() {
                    let _resumed = reading.streams.resume(stream);
                }
                Heard::Fine
            }
            Event::PushField {
                stream,
                name,
                value,
            } if ours(stream) => self.push_field(cx, stream, name, value, reading),
            Event::Promised { stream, promised } if ours(stream) => {
                self.h2_promised(cx, lease, promised, reading)
            }
            Event::Reset { stream, error } if ours(stream) => {
                if error != H2Error::NO_ERROR {
                    self.stream().reset_by_server = true;
                }
                Heard::Fine
            }
            Event::Closed { stream, error } if ours(stream) => {
                let error = self.stream().closed_with(error);
                // A stream a GOAWAY refused fails with the GOAWAY's error,
                // if it had one.
                let failed = match reading.goaway.filter(|g| g.error != H2Error::NO_ERROR) {
                    Some(g) if error == H2Error::REFUSED_STREAM => g.error,
                    _ => error,
                };
                if let StreamEnd::Ended { error, .. } = &mut self.stream().end {
                    *error = failed;
                }
                trace_closed(cx, stream, error);
                Heard::Fine
            }
            Event::Closed { stream, .. } => {
                no_easy(cx, stream);
                Heard::Fine
            }
            Event::GoAway { last_stream, error } => {
                *reading.goaway = Some(GoAway {
                    last: last_stream,
                    error,
                });
                let last = last_stream.0;
                trace::info(
                    cx,
                    format_args!("received GOAWAY, error={error}, last_stream={last}"),
                );
                Heard::Fine
            }
            _ => Heard::Fine,
        }
    }

    /// Step every other transfer with a stream on the connection: what
    /// they share changed, a GOAWAY or the connection's end.
    fn wake_others<H: Host>(&self, cx: &mut StepCx<'_, H>, lease: &ConnLease) {
        let me = cx.me;
        if let Some(h2) = lease.conn().h2() {
            for to in h2.others(me) {
                cx.wake(to);
            }
        }
    }

    /// A field of a PUSH_PROMISE on the stream, kept for the promise
    /// (`on_header`): one naming an authority other than the request's
    /// resets the stream and fails the read, as RFC 9113 makes it a
    /// stream error; past the most there may be, the read fails too.
    fn push_field<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        stream: StreamId,
        name: &[u8],
        value: &[u8],
        reading: &mut InRead<'_>,
    ) -> Heard {
        if name == b":authority" {
            match self.serves_authority(value) {
                Ok(true) => {}
                Ok(false) => {
                    reset(reading, stream, H2Error::PROTOCOL_ERROR);
                    return Heard::Failed;
                }
                Err(OutOfMemory) => return Heard::Failed,
            }
        }
        match self.stream().promise.push(name, value) {
            Ok(()) => Heard::Fine,
            Err(full) => {
                if full == Full::TooMany {
                    trace::fail(
                        cx,
                        ErrorKind::RecvError,
                        format_args!("Too many PUSH_PROMISE headers"),
                    );
                }
                self.stream().promise = PushFields::default();
                Heard::Failed
            }
        }
    }

    /// Whether a promise's `:authority` is the request's origin's: its
    /// host and port, or its host alone at its scheme's port.
    fn serves_authority(&self, value: &[u8]) -> Result<bool, OutOfMemory> {
        let peer = self.base.peer();
        let name = peer.name();
        // Built as C's `"%s:%d"` builds it: the name's bytes as they are.
        let port = Text::<8>::clipped(format_args!(":{}", peer.port())).0;
        let mut check = Vec::new();
        check.try_extend_from_slice(name)?;
        check.try_extend_from_slice(port.bytes())?;
        let default = if peer.scheme().over_tls() { 443 } else { 80 };
        Ok(check.eq_ignore_ascii_case(value)
            || (peer.port() == default && name.eq_ignore_ascii_case(value)))
    }

    /// The server promised a response on `promised` (`push_promise`):
    /// offered to the application, it is a new transfer's once taken;
    /// refused, the stream is cancelled, and the application may fail the
    /// request with it.
    fn h2_promised<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        promised: StreamId,
        reading: &mut InRead<'_>,
    ) -> Heard {
        let fields = std::mem::take(&mut self.stream().promise);
        let p = promised.0;
        trace::of(cx, H2, format_args!("[{p}] PUSH_PROMISE received"));
        // Room to route the stream is made before the offer: nothing can
        // fail between the application taking the push and its transfer
        // starting but that start, refused unasked, as C refuses a push
        // whose handle it cannot make (`h2_duphandle`).
        let offered = if cx.internal() {
            // Never offered on the multi's own transfers, whose responses
            // reach no application (`push_promise`).
            Offered::Denied
        } else if cx.wants_push() {
            match reading.reserve_route() {
                Ok(()) => self.offer(cx, lease, promised, &fields),
                Err(_) => Offered::Denied,
            }
        } else {
            trace::of(cx, H2, format_args!("Got PUSH_PROMISE, ignore it"));
            Offered::Denied
        };
        match offered {
            // Its transfer's from here, as C sets its user data.
            Offered::Added(to) => {
                let mid = cx.mid(to);
                trace::of(
                    cx,
                    H2,
                    format_args!("promise easy handle added to multi, mid={mid}"),
                );
                reading
                    .route(promised, to)
                    .expect("room made before the offer");
            }
            Offered::Denied => reset(reading, promised, H2Error::CANCEL),
            Offered::Failed => {
                if let Some(id) = self.stream().id {
                    let id = id.0;
                    trace::of(cx, H2, format_args!("[{id}] fail in PUSH_PROMISE received"));
                }
                let s = self.stream();
                s.failed = s.failed.or(Some(ErrorKind::RecvError));
                reset(reading, promised, H2Error::CANCEL);
            }
        }
        Heard::Fine
    }

    /// Make the pushed transfer's handle and offer it: one whose URL is
    /// not the request's origin's is refused unasked (`set_transfer_url`).
    fn offer<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        promised: StreamId,
        fields: &PushFields,
    ) -> Offered {
        let Ok(Some(url)) = self.pushed_url(fields) else {
            return Offered::Denied;
        };
        // The pushed transfer's first origin is the request's.
        let first = self.base.first().clone();
        let Ok(mut easy) = cx.easy().pushed().and_then(try_box) else {
            return Offered::Denied;
        };
        if easy.report_mut().set_url(&url).is_err() {
            return Offered::Denied;
        }
        cx.offer_push(fields, easy, |pcx, run| {
            let request = Request::pushed(&url, pcx, promised, &first)?;
            let request = try_box(request).map_err(|_| ErrorKind::OutOfMemory)?;
            let origin = lease.conn().origin().cloned();
            let key = pcx
                .pushed_lease(lease)
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            let proto = crate::proto::ProtoState::Http(request.into());
            start_pushed(run, pcx, &url, (key, origin), proto, first)
        })
    }

    /// The URL a promise names by its scheme, authority and path, if it is
    /// one and of the request's origin (`set_transfer_url`,
    /// `Curl_url_same_origin`).
    fn pushed_url(&self, fields: &PushFields) -> Result<Option<Url>, OutOfMemory> {
        let (Some(scheme), Some(authority)) =
            (fields.by_name(b":scheme"), fields.by_name(b":authority"))
        else {
            return Ok(None);
        };
        let path = fields.by_name(b":path").unwrap_or(b"/");
        let mut text = Vec::new();
        text.try_extend_from_slice(scheme)?;
        text.try_extend_from_slice(b"://")?;
        text.try_extend_from_slice(authority)?;
        text.try_extend_from_slice(path)?;
        let opts = ParseOptions {
            path_as_is: true,
            ..no_user()
        };
        let Ok(url) = Url::parse(&text, opts) else {
            return Ok(None);
        };
        let port = GetOptions {
            default_port: true,
            ..GetOptions::NONE
        };
        let same = url
            .get(Part::Scheme, GetOptions::NONE)
            .is_ok_and(|s| s.eq_ignore_ascii_case(self.base.peer().scheme().name().as_bytes()))
            && url
                .get(Part::Host, GetOptions::NONE)
                .is_ok_and(|h| h.eq_ignore_ascii_case(self.base.peer().shown()))
            && url.get(Part::Port, port).is_ok_and(|p| {
                std::str::from_utf8(&p).ok().and_then(|p| p.parse().ok())
                    == Some(self.base.peer().port())
            });
        Ok(same.then_some(url))
    }

    /// The request a server imagines for a response it pushes on
    /// `promised`, as the pushed transfer's own: a GET of `url` gone in
    /// HTTP/2, the response's head to come (`http2_data_setup`, with the
    /// size to come unknown). It sends nothing, so it reads no
    /// credentials, as C's pushed handle goes to PERFORMING without the
    /// connect that reads them (`Curl_multi_add_perform`).
    pub(crate) fn pushed<H: Host>(
        url: &Url,
        cx: &mut StepCx<'_, H>,
        promised: StreamId,
        first: &Origin,
    ) -> Result<Request, ErrorKind> {
        let scheme = url.get(Part::Scheme, GetOptions::NONE).map_err(url_error)?;
        let secured = scheme.eq_ignore_ascii_case(b"https");
        let inherited = Inherited::new(cx.easy().options().http.version);
        // A run of its own, as C's pushed handle is, whose first origin is
        // the request's it was promised on.
        let mut inherited_first = crate::auth::gate::FirstOrigin::inherited(first.clone());
        let before = Before {
            method: Method::Get,
            http: &inherited,
        };
        let of = if secured { HTTPS } else { HTTP };
        let peer = super::super::base::peer_of(url, of.name().as_bytes(), cx)?;
        let peer = curl_alloc::TryArc::try_new(peer).map_err(|_| ErrorKind::OutOfMemory)?;
        let origins = inherited_first.lend(&peer, false);
        let to = super::super::Addressed { peer, origins };
        let mut request = Request::uncredentialed(url, to, before)?;
        let options = cx.easy().options();
        let (want, proxy_want) = (options.http.auth.0, options.proxy.auth.0);
        let generation = options.proxy.generation();
        cx.easy_mut().auth.start(want, proxy_want, generation);
        let sspi = cx.easy().libraries().sspi().is_some();
        let peer = request.base.peer();
        let auth = cx.easy().auth.asked(
            (None, peer),
            (None, peer),
            false,
            true,
            sspi,
            cx.easy().libraries().hashes(),
        );
        let options = cx.easy().options();
        let http = &options.http;
        let exchange = Exchange {
            sent: response::HttpVersion::Http2,
            reused: true,
            allow_09: http.allow_09,
            rtsp: false,
            asked: Asked {
                head: false,
                ignore_length: http.ignore_content_length,
                max_filesize: options.flow.max_filesize,
                decode_codings: http.transfer_encoding,
                raw_codings: http.raw,
                fail_on_error: http.fail_on_error,
                resume_from: None,
                follow: http.follow != Follow::No,
                auth,
                http_proxy: false,
                time_condition: None,
                forwarded: false,
                websocket: false,
                rtsp: false,
            },
        };
        request.head = Some(HeadParser::new(exchange));
        request.version = SentIn::Http2;
        request.wire = Wire::H2(H2Stream {
            id: Some(promised),
            ..H2Stream::default()
        });
        request.stage = Stage::Head;
        Ok(request)
    }

    /// A frame ended the stream (`on_stream_frame`'s END_STREAM): one
    /// that ends a response that was no success, a redirect among them,
    /// before the request's body all went stops the body by a reset.
    fn stream_end<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        stream: StreamId,
        reading: &mut InRead<'_>,
    ) {
        let s = self.stream();
        let status = s.status.unwrap_or(0);
        if !s.closed() && !(200..300).contains(&status) && !reading.streams.local_closed(stream) {
            s.end = s.end.ended();
            let id = stream.0;
            let status = s.status.map_or(-1, i32::from);
            trace::of(
                cx,
                H2,
                format_args!(
                    "[{id}] EOS frame with unfinished upload and HTTP status {status}, abort \
                     upload by RST"
                ),
            );
            reset(reading, stream, H2Error::STREAM_CLOSED);
        }
    }

    /// A field could not be read (`cf_h2_header_error`): the stream is
    /// reset, and the read fails.
    fn header_error<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        kind: ErrorKind,
        reading: &mut InRead<'_>,
    ) -> Heard {
        let code = kind.number();
        let text = kind.message();
        trace::fail(
            cx,
            kind,
            format_args!("Error receiving HTTP2 header: {code}({text})"),
        );
        let s = self.stream();
        if let Some(id) = s.id {
            reset(reading, id, H2Error::STREAM_CLOSED);
        }
        s.end = s.end.reset_by_us();
        Heard::Failed
    }

    /// Hand on a line of the head, and set the stream's receive window as
    /// its transfer asks after (`h2_xfer_write_resp_hd`): once writing
    /// failed, nothing more is.
    fn h2_head_line<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        stream: StreamId,
        line: &[u8],
        reading: &mut InRead<'_>,
    ) {
        if self.stream().failed.is_some() {
            return;
        }
        let was = cx.pause();
        let written = self.head_input(cx, lease, line, true);
        self.paused_by_write(cx, stream, was, reading);
        self.stream().failed = written.err();
        self.window_updated(cx, stream, reading);
        if let Some(e) = self.stream().failed {
            let (id, code, len) = (stream.0, e.number(), line.len());
            trace::of(
                cx,
                H2,
                format_args!("[{id}] error {code} writing {len} bytes of headers"),
            );
        }
    }

    /// The request is over (`http2_data_done`): a stream still open is
    /// reset, and that goes out.
    pub(super) fn h2_done<H: Host>(&mut self, cx: &mut StepCx<'_, H>, lease: &mut ConnLease) {
        let stream = self.stream();
        let id = stream.id;
        let open = !stream.closed();
        stream.end = stream.end.ended();
        if lease.conn().h2().is_none() {
            return;
        }
        let Some(id) = id else {
            return;
        };
        // The stream is no transfer's from here.
        with_session(lease, |h2, _| h2.unroute(id));
        // A session that ended sends nothing more, and says nothing of
        // its streams: they go with the connection (`Curl_ngh2_valid`).
        if !open || lease.conn().h2().is_some_and(H2Conn::broken) {
            return;
        }
        let shown = id.0;
        trace::of(
            cx,
            H2,
            format_args!("[{shown}] premature DATA_DONE, RST stream"),
        );
        let _reset = with_session(lease, |h2, _| {
            h2.session().reset(id, H2Error::STREAM_CLOSED)
        });
        // What goes is what can now; a failure is the connection's.
        if self.h2_egress(cx, lease).is_err() {
            lease.get().mark_close();
        }
    }
}

/// A promise's URL is parsed with no user allowed, as C's
/// `Curl_url_set_authority` refuses one. Its `:authority` is refused
/// unless it is the origin's host and port, or its host alone, before
/// the URL is built (`serves_authority`), so no user reaches the parse:
/// deleting the field changes nothing observable.
#[mutants::skip]
fn no_user() -> ParseOptions {
    ParseOptions {
        disallow_user: true,
        ..ParseOptions::NONE
    }
}

#[cfg(test)]
mod tests;
