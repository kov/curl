//! HTTP/2 on a connection (`lib/http2.c`): the session a library keeps
//! for it, beside its layers, the bytes it wants sent waiting for the
//! connection to take them, and the request's head turned into fields
//! (`Curl_h1_req_parse_read`, `Curl_http_req_to_h2`).
//!
//! A request's stream lives with the request (`proto::http`), the session
//! with the connection, which knows each open stream's transfer: what it
//! reads for another transfer's stream is delivered to that one.

use curl_alloc::{OutOfMemory, TryVec as _};

use crate::bufq::{ChunkQueue, Passed};
use crate::components::Component;
use crate::conn::io::{Events, Recv, Sent};
use crate::conn::layer::LayerCalls as _;
use crate::conn::layer::{Alive, Handshake, LayerCx, Lower as _, Part as ConnPart};
use crate::conn::mux::{Carrier, Routes};
use crate::error::ErrorKind;
use crate::error::UrlErrorKind;
use crate::http2::{
    BodyRead, Event, Frame, FrameError, FrameKind, H2Error, Heard, Http2, Latched, Session,
    Setting, StreamId, Streams, Took,
};
use crate::multi::TransferId;
use crate::url::{GetOptions, ParseOptions, Part, Url};

/// A stream's receive window, as the client opens it
/// (`H2_STREAM_WINDOW_SIZE_INITIAL`).
pub(crate) const STREAM_WINDOW: u32 = 64 * 1024;

/// A stream's receive window once its transfer takes what it is sent,
/// and no rate limit holds it (`H2_STREAM_WINDOW_SIZE_MAX`).
pub(crate) const STREAM_WINDOW_MAX: i32 = 10 * 1024 * 1024;

/// The connection's receive window: as large as it goes, the streams'
/// own windows doing the flow control (`HTTP2_HUGE_WINDOW_SIZE`).
pub(crate) const CONNECTION_WINDOW: i32 = 100 * STREAM_WINDOW_MAX;

/// The size of the chunks the session's output and a request's body are
/// buffered in (`H2_CHUNK_SIZE`).
pub(crate) const CHUNK: usize = 16 * 1024;

/// The session's output is one chunk (`H2_NW_SEND_CHUNKS`): the
/// connection is sent a chunk at a time, whatever the frames' sizes.
const OUT_CHUNKS: usize = 1;

/// A request's body is held for the session to frame in four chunks
/// (`H2_STREAM_SEND_CHUNKS`), 64 KiB.
const SEND_CHUNKS: usize = 4;

/// The buffer a request's body waits in for the session to frame it
/// (`h2_stream_ctx`'s `sendbuf`): its chunks take no more than they have
/// room for, so that a body is read only as fast as it goes.
pub(crate) fn send_buffer() -> ChunkQueue {
    ChunkQueue::new(CHUNK, SEND_CHUNKS)
}

/// What a connection that speaks HTTP/2 keeps (`cf_h2_ctx`).
pub(crate) struct H2Conn {
    /// The library the session is of, for its texts.
    library: &'static dyn Http2,
    session: Latched,
    /// What the session gave to send and the connection has not taken
    /// yet (`outbufq`), a chunk sent whole once it is full.
    out: ChunkQueue,
    /// The peer said GOAWAY: streams past `last` are not served.
    goaway: Option<GoAway>,
    /// The peer closed the connection.
    closed: bool,
    /// A read of the session failed, whichever transfer read: what it
    /// took of the bytes it was given is lost, so it is never read again
    /// and every stream on it fails as its transfer next reads.
    broken: bool,
    /// The client said GOAWAY, as the connection shuts down.
    sent_goaway: bool,
    /// Each open stream's transfer, with the receive window last asked
    /// for it (`local_window_size`).
    routes: Routes<StreamId, i32>,
    /// The receive window streams start with, as the settings the session
    /// submitted say it; none for one made by an upgrade, whose settings
    /// the request sent (`initial_win_size`).
    first_window: Option<u32>,
    /// The peer's limit on streams open at once, as last traced: C's
    /// guess until the peer says, 100 (`max_concurrent_streams`).
    max_said: u32,
    /// What came behind the 101 of an upgrade, for the session to read
    /// first (`inbufq`).
    held: Vec<u8>,
    /// Where each response field is made into the line it is handed on
    /// as, its room kept for the next (C's `ctx->scratch`).
    line: Vec<u8>,
    /// Its goodbye is done (`cf->shutdown`).
    shut: bool,
}

/// What hears each event a read of the session gives (`H2Conn::recv`):
/// the connection reading, the event, and the transfer its stream is
/// routed to.
pub(crate) type Hearer<'a> =
    dyn FnMut(&mut InRead<'_>, Event<'_>, Option<TransferId>) -> Heard + 'a;

/// An HTTP/2 connection whose session reads, as what hears the read
/// reaches it: C's callbacks call into the session reading.
pub(crate) struct InRead<'a> {
    pub(crate) streams: &'a mut dyn Streams,
    routes: &'a mut Routes<StreamId, i32>,
    /// The peer said GOAWAY, in this read or before.
    pub(crate) goaway: &'a mut Option<GoAway>,
    /// The peer's limit on streams as last traced, which its settings are
    /// traced against.
    pub(crate) max_said: &'a mut u32,
    /// Room for a field's line.
    pub(crate) line: &'a mut Vec<u8>,
}

impl InRead<'_> {
    /// As `H2Conn::window_to`.
    pub(crate) fn window_to(
        &mut self,
        cx: &mut dyn LayerCx,
        stream: StreamId,
        wanted: i32,
    ) -> Result<(), WindowFailed> {
        window_to(self.streams, self.routes, cx, stream, wanted)
    }

    /// Make room for `route`, which then cannot fail.
    pub(crate) fn reserve_route(&mut self) -> Result<(), OutOfMemory> {
        self.routes.reserve()
    }

    /// As `H2Conn::route`.
    pub(crate) fn route(&mut self, stream: StreamId, to: TransferId) -> Result<(), OutOfMemory> {
        self.routes.route(stream, to, STREAM_WINDOW as i32)
    }
}

/// `H2Conn::window_to`, of a session and its routes.
fn window_to(
    streams: &mut dyn Streams,
    routes: &mut Routes<StreamId, i32>,
    cx: &mut dyn LayerCx,
    stream: StreamId,
    wanted: i32,
) -> Result<(), WindowFailed> {
    let Some(window) = routes.kept_mut(stream) else {
        return Ok(());
    };
    if *window == wanted {
        return Ok(());
    }
    let now = streams.stream_window(stream);
    let grows = wanted > now;
    streams
        .set_stream_window(stream, wanted)
        .map_err(|e| WindowFailed::Set { grows, e })?;
    if grows {
        streams.consume(stream, 0).map_err(WindowFailed::Consume)?;
    }
    *window = wanted;
    let id = stream.0;
    if grows {
        let by = wanted - now;
        cx.of(
            Component::Http2,
            format_args!("[{id}] local window update by {by}"),
        );
    } else {
        cx.of(
            Component::Http2,
            format_args!("[{id}] local window size now {wanted}"),
        );
    }
    Ok(())
}

/// What C takes the peer's limit on streams open at once to be until its
/// settings say (`DEFAULT_MAX_CONCURRENT_STREAMS`).
const MAX_SAID_FIRST: u32 = 100;

/// A frame the session read or sent, traced by the transfer it read or
/// sent for (`on_frame_recv`, `on_frame_send`); anything else, nothing.
pub(crate) fn trace_frame(cx: &mut dyn LayerCx, event: &Event<'_>) {
    match event {
        Event::Received(f) => cx.of(Component::Http2, format_args!("[{}] <- {f}", f.stream.0)),
        Event::Sent(f) => cx.of(Component::Http2, format_args!("[{}] -> {f}", f.stream.0)),
        _ => {}
    }
}

/// The stream an event read is of, a frame told whole by the stream its
/// header names; none for the connection's own.
pub(crate) fn stream_of(event: &Event<'_>) -> Option<StreamId> {
    match event {
        Event::Received(f) => Some(f.stream).filter(|s| s.0 != 0),
        _ => event.stream(),
    }
}

/// The peer's settings, traced as they come (`on_frame_recv`'s SETTINGS):
/// its limit on streams, whether it allows push, and, if the limit is not
/// the one last said, `said`, that it changed, which it returns.
#[must_use]
pub(crate) fn trace_settings(
    cx: &mut dyn LayerCx,
    said: &mut u32,
    max_concurrent: u32,
    enable_push: bool,
) -> bool {
    let h2 = Component::Http2;
    cx.of(
        h2,
        format_args!("[0] MAX_CONCURRENT_STREAMS: {max_concurrent}"),
    );
    let push = if enable_push { "TRUE" } else { "false" };
    cx.of(h2, format_args!("[0] ENABLE_PUSH: {push}"));
    let changed = std::mem::replace(said, max_concurrent) != max_concurrent;
    if changed {
        cx.of(
            h2,
            format_args!("[0] notify MAX_CONCURRENT_STREAMS: {max_concurrent}"),
        );
    }
    changed
}

/// A frame the session sent, traced; a GOAWAY the client did not ask
/// for is the library's own, on a failure of the connection
/// (`on_frame_send`).
fn sent(cx: &mut dyn LayerCx, library: &dyn Http2, frame: &Frame<'_>, sent_goaway: bool) {
    cx.of(
        Component::Http2,
        format_args!("[{}] -> {frame}", frame.stream.0),
    );
    if let FrameKind::GoAway { error, .. } = frame.kind
        && !sent_goaway
    {
        let text = library.error_text(error);
        // Said, as C's `failf` says it; the failure is the read's.
        let _said = cx.fails(
            ErrorKind::Http2,
            format_args!("nghttp2 shuts down connection with error {error}: {text}"),
        );
    }
}

/// Which call setting a stream's window failed, and how.
#[derive(Clone, Copy, Debug)]
pub(crate) enum WindowFailed {
    /// Setting its size, growing it or not.
    Set { grows: bool, e: FrameError },
    /// Looking again at what was consumed, once it grew.
    Consume(FrameError),
}

impl std::fmt::Debug for H2Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2Conn")
            .field("pending", &self.out.len())
            .field("goaway", &self.goaway)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// What a GOAWAY said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GoAway {
    pub(crate) last: StreamId,
    pub(crate) error: H2Error,
}

/// The session could not be set up (`cf_h2_ctx_open`'s failures).
fn failed(_: FrameError) -> ErrorKind {
    ErrorKind::Http2
}

/// What sending on the session needs of its caller: the connection's
/// context to send in, each stream's body as the session frames it, and
/// what the session tells of streams as it sends (`h2_progress_egress`).
pub(crate) trait Egress {
    fn layer_cx(&mut self) -> &mut dyn LayerCx;
    /// Read `stream`'s body into `room`; `to` is the transfer the
    /// stream is routed to, if any.
    fn body(&mut self, stream: StreamId, to: Option<TransferId>, room: &mut [u8]) -> BodyRead;
    /// Hear what the session tells of a stream as it sends, `to` the
    /// transfer the stream is routed to, if any; the frames it sends are
    /// traced, not told.
    fn event(&mut self, event: Event<'_>, to: Option<TransferId>) -> Heard;
}

/// Sending with no body to frame and nothing to hear, as a goodbye.
struct Bare<'a>(&'a mut dyn LayerCx);

impl Egress for Bare<'_> {
    fn layer_cx(&mut self) -> &mut dyn LayerCx {
        self.0
    }

    fn body(&mut self, _: StreamId, _: Option<TransferId>, _: &mut [u8]) -> BodyRead {
        BodyRead::Failed
    }

    fn event(&mut self, _: Event<'_>, _: Option<TransferId>) -> Heard {
        Heard::Fine
    }
}

/// Why sending failed.
#[derive(Debug)]
pub(crate) enum EgressFailed {
    /// The session failed (`nghttp2_session_send`).
    Session(FrameError),
    /// The connection did, and said why.
    Send,
    OutOfMemory,
}

impl From<OutOfMemory> for EgressFailed {
    fn from(_: OutOfMemory) -> EgressFailed {
        EgressFailed::OutOfMemory
    }
}

impl H2Conn {
    /// A session over a connection: its SETTINGS queued, and its receive
    /// window opened (`cf_h2_ctx_open`); nothing sent yet. With
    /// `upgrade`, the connection was upgraded from HTTP/1.1, the request
    /// having sent these settings, which the session takes as sent.
    pub(crate) fn open(
        library: &'static dyn Http2,
        settings: &[Setting],
        upgrade: Option<(&[u8], bool)>,
    ) -> Result<(H2Conn, Option<StreamId>), ErrorKind> {
        let mut session = Latched::new(
            library
                .client()
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?,
        );
        let stream = match upgrade {
            Some((payload, head)) => Some(session.upgrade(payload, head).map_err(failed)?),
            None => {
                session.submit_settings(settings).map_err(failed)?;
                None
            }
        };
        session
            .set_local_window(CONNECTION_WINDOW)
            .map_err(failed)?;
        Ok((
            H2Conn {
                library,
                session,
                out: ChunkQueue::new(CHUNK, OUT_CHUNKS),
                goaway: None,
                closed: false,
                broken: false,
                sent_goaway: false,
                routes: Routes::new(),
                first_window: settings.iter().find_map(|s| match s {
                    Setting::InitialWindowSize(n) => Some(*n),
                    _ => None,
                }),
                max_said: MAX_SAID_FIRST,
                held: Vec::new(),
                line: Vec::new(),
                shut: false,
            },
            stream,
        ))
    }

    pub(crate) fn session(&mut self) -> &mut dyn Session {
        &mut self.session
    }

    /// The next stream's receive window is to start at `window`: the peer
    /// is told, unless it was last (`cf_h2_update_settings`).
    pub(crate) fn start_streams_at(&mut self, window: u32) -> Result<(), FrameError> {
        if self.first_window != Some(window) {
            self.session
                .submit_settings(&[Setting::InitialWindowSize(window)])?;
            self.first_window = Some(window);
        }
        Ok(())
    }

    /// How many transfers it takes at once, with `attached` on it
    /// (`cf_h2_query`'s `CF_QUERY_MAX_CONCURRENT`): the peer's limit, or,
    /// once its peer is gone or its session failed, those on it. One whose
    /// peer is going away is marked to close instead, as it is read.
    pub(crate) fn max_concurrent(&self, attached: u32) -> u32 {
        if self.closed() || self.broken() {
            return attached;
        }
        self.session.max_concurrent()
    }

    pub(crate) fn version(&self) -> crate::report::ResponseVersion {
        crate::report::ResponseVersion::Http2
    }

    /// Stream `stream` is transfer `to`'s, from its opening on.
    pub(crate) fn route(&mut self, stream: StreamId, to: TransferId) -> Result<(), OutOfMemory> {
        self.routes.route(stream, to, STREAM_WINDOW as i32)
    }

    /// Stream `stream` is no transfer's any more: its request is over.
    pub(crate) fn unroute(&mut self, stream: StreamId) {
        self.routes.unroute(stream);
    }

    /// The transfer stream `stream` is for, while its request runs.
    pub(crate) fn route_of(&self, stream: StreamId) -> Option<TransferId> {
        self.routes.route_of(stream)
    }

    /// The transfers of the streams open, but `but`'s.
    pub(crate) fn others(&self, but: TransferId) -> impl Iterator<Item = TransferId> + '_ {
        self.routes.others(but)
    }

    /// Feed the session what the connection read, `events` hearing each
    /// event with the transfer its stream is routed to, if any.
    pub(crate) fn recv(
        &mut self,
        bytes: &[u8],
        events: &mut Hearer<'_>,
    ) -> Result<usize, FrameError> {
        assert!(!self.broken, "a session whose read failed is read again");
        let H2Conn {
            session,
            routes,
            goaway,
            max_said,
            line,
            ..
        } = self;
        session.recv(bytes, &mut |streams, event| {
            let to = stream_of(&event).and_then(|s| routes.route_of(s));
            let mut reading = InRead {
                streams,
                routes,
                goaway,
                max_said,
                line,
            };
            events(&mut reading, event, to)
        })
    }

    /// The stream's receive window as the trace says it: what came on it
    /// not given back yet, and its size; -1 for both once it is closed.
    pub(crate) fn stream_windows(&self, stream: StreamId) -> (i32, i32) {
        (
            self.session.stream_recv_length(stream),
            self.session.stream_window(stream),
        )
    }

    /// The connection's receive window as it stands.
    pub(crate) fn local_window(&self) -> i32 {
        self.session.local_window()
    }

    /// What the peer lets the client send, on `stream` and on the
    /// connection.
    pub(crate) fn send_windows(&self, stream: StreamId) -> (i32, i32) {
        (
            self.session.stream_remote_window(stream),
            self.session.remote_window(),
        )
    }

    /// Hold what came behind a 101, for the session to read first.
    pub(crate) fn hold(&mut self, bytes: &[u8]) -> Result<(), OutOfMemory> {
        self.held.try_extend_from_slice(bytes)
    }

    /// What is held for the session to read first, taken.
    pub(crate) fn take_held(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.held)
    }

    /// The session's output not sent yet (`Curl_bufq_len(&ctx->outbufq)`).
    pub(crate) fn out_len(&self) -> usize {
        self.out.len()
    }

    /// What a transfer waits for, given what it `wanted` and its stream:
    /// a window the peer shut, the connection's or the stream's, waits to
    /// read the peer's update instead of to write, as nothing can go
    /// until it comes; the session's own frames and its output still wait
    /// to write (`cf_h2_adjust_pollset`).
    pub(crate) fn adjust_pollset(&self, wanted: Events, stream: Option<StreamId>) -> Events {
        let want_recv = wanted.contains(Events::IN);
        let want_send = wanted.contains(Events::OUT);
        if !want_recv && !want_send {
            return wanted;
        }
        let c_exhaust = want_send && self.session.remote_window() == 0;
        let s_exhaust =
            want_send && stream.is_some_and(|s| self.session.stream_remote_window(s) == 0);
        let mut events = Events::NONE;
        if want_recv || c_exhaust || s_exhaust {
            events = events | Events::IN;
        }
        if (!s_exhaust && want_send)
            || (!c_exhaust && self.session.wants().write)
            || !self.out.is_empty()
        {
            events = events | Events::OUT;
        }
        events
    }

    /// Ask for `stream`'s receive window to be `wanted`, as its transfer
    /// can take: none while its output is paused, so that the server
    /// holds back what it would only buffer (`cf_h2_update_local_win`).
    /// Growing it, nghttp2 tells the peer by how much; bytes consumed
    /// before a shrink are then looked at again, so that a window grown
    /// back is acknowledged.
    /// Traced on `cx`, the stream's transfer's, as C traces it.
    pub(crate) fn window_to(
        &mut self,
        cx: &mut dyn LayerCx,
        stream: StreamId,
        wanted: i32,
    ) -> Result<(), WindowFailed> {
        window_to(&mut self.session, &mut self.routes, cx, stream, wanted)
    }

    pub(crate) fn goaway(&self) -> Option<GoAway> {
        self.goaway
    }

    /// Whether another stream may be opened on it
    /// (`Curl_ngh2_session_check_request_allowed`).
    pub(crate) fn takes_requests(&self) -> bool {
        self.session.takes_requests()
    }

    /// The peer closed the connection.
    pub(crate) fn closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn set_closed(&mut self) {
        self.closed = true;
    }

    /// A read of the session failed, or a call into it ended it: it is
    /// read no more.
    pub(crate) fn broken(&self) -> bool {
        self.broken || self.session.ended().is_some()
    }

    /// Nothing more comes of reading it (`should_close_session`): its
    /// session failed, or wants neither to read nor to write, as once the
    /// GOAWAY it sent of itself, for a peer breaking the protocol, is out.
    pub(crate) fn over(&self) -> bool {
        let wants = self.session.wants();
        self.broken() || (!wants.read && !wants.write)
    }

    pub(crate) fn set_broken(&mut self) {
        self.broken = true;
    }

    /// Ask the session for what it wants sent, reading bodies and telling
    /// what it says of streams through `with`, and send what the
    /// connection takes (`h2_progress_egress`): whether all of it went.
    ///
    /// The session's frames go into its output, which is sent on a
    /// chunk at a time, as it fills, while the session frames; what is
    /// left of the last chunk goes once it frames no more (`nw_out_flush`).
    /// The connection is sent chunks, not frames, as C sends it.
    pub(crate) fn egress(
        &mut self,
        with: &mut dyn Egress,
        io: &mut Carrier<'_>,
    ) -> Result<bool, EgressFailed> {
        let blocked = self.frame(with, Some(&mut *io))?;
        self.flush(with.layer_cx(), io)?;
        Ok(self.out.is_empty() && !blocked)
    }

    /// Have the session frame what it wants sent into its output, until
    /// it has no more or the connection blocks, reading bodies and
    /// telling what it says of streams through `with`
    /// (`nghttp2_session_send`, its send callback `send_callback`). Each
    /// full chunk goes to `io` as the next frame needs its room; without
    /// `io`, the connection not set up yet, the output only fills. Whether
    /// the session holds what the output had no room for.
    fn frame(
        &mut self,
        with: &mut dyn Egress,
        mut io: Option<&mut Carrier<'_>>,
    ) -> Result<bool, EgressFailed> {
        let H2Conn {
            session,
            out,
            routes,
            sent_goaway,
            library,
            ..
        } = self;
        let sent_goaway = *sent_goaway;
        let mut blocked = false;
        let mut failed = None;
        let with = std::cell::RefCell::new(&mut *with);
        // Asked to send only while it wants to and the connection takes
        // what it gives, as C asks it (`h2_progress_egress`).
        while !blocked && session.wants().write {
            let sent = session.send(
                &mut |bytes| {
                    let mut with = with.borrow_mut();
                    let cx = with.layer_cx();
                    let put = match io.as_deref_mut() {
                        Some(io) => out.write_pass(bytes, Some(&mut |b| to_conn(cx, io, b))),
                        None => out.write_pass(bytes, None),
                    };
                    match put {
                        Ok(n) => std::num::NonZeroUsize::new(n).map_or_else(
                            || {
                                blocked = true;
                                Took::Blocked
                            },
                            Took::Bytes,
                        ),
                        Err(e) => {
                            if let EgressFailed::Send = e {
                                // Said, as C's `failf` says it; the failure is
                                // the send's.
                                let _said = cx.fails(
                                    ErrorKind::SendError,
                                    format_args!("Failed sending HTTP2 data"),
                                );
                            }
                            failed = Some(e);
                            Took::Failed
                        }
                    }
                },
                &mut |stream, room| {
                    with.borrow_mut()
                        .body(stream, routes.route_of(stream), room)
                },
                &mut |event| {
                    let mut with = with.borrow_mut();
                    if let Event::Sent(frame) = &event {
                        sent(with.layer_cx(), *library, frame, sent_goaway);
                        return Heard::Fine;
                    }
                    let to = event.stream().and_then(|s| routes.route_of(s));
                    with.event(event, to)
                },
            );
            match (sent, failed.take()) {
                (Err(e), Some(EgressFailed::Send)) => {
                    // The session fails with its callback, as C traces it
                    // (`h2_progress_egress`).
                    let (text, code) = (e.text, e.code);
                    with.borrow_mut().layer_cx().of(
                        Component::Http2,
                        format_args!("nghttp2_session_send error ({text}){code}"),
                    );
                    return Err(EgressFailed::Send);
                }
                (_, Some(failed)) => return Err(failed),
                (Err(e), None) => return Err(EgressFailed::Session(e)),
                (Ok(()), None) => {}
            }
        }
        // One that ended before, as a read failed it, fails every egress
        // after (`Curl_ngh2_is_fatal`).
        match self.session.ended() {
            Some(e) => Err(EgressFailed::Session(e)),
            None => Ok(blocked),
        }
    }

    /// Have the session frame what it starts with, its SETTINGS, kept to
    /// go with the first request (`cf_h2_connect`'s egress, which C does
    /// not flush while the filter connects).
    pub(crate) fn frame_first(&mut self, cx: &mut dyn LayerCx) -> Result<(), EgressFailed> {
        self.frame(&mut Bare(cx), None).map(drop)
    }

    /// Send what the session's output holds, as far as the connection
    /// takes it (`nw_out_flush`).
    fn flush(&mut self, cx: &mut dyn LayerCx, io: &mut Carrier<'_>) -> Result<(), EgressFailed> {
        if self.out.is_empty() {
            return Ok(());
        }
        if self.out.pass(&mut |b| to_conn(cx, io, b))? == 0 {
            let held = self.out.len();
            cx.of(
                Component::Http2,
                format_args!("flush nw send buffer({held}) -> EAGAIN"),
            );
        }
        Ok(())
    }
}

/// Send `bytes` of the session's output to the connection `io`
/// (`nw_out_writer`).
fn to_conn(cx: &mut dyn LayerCx, io: &mut Carrier<'_>, bytes: &[u8]) -> Passed<EgressFailed> {
    match io.send(cx, bytes) {
        Ok(Sent::Bytes(n)) => Passed::Bytes(n),
        Ok(Sent::WouldBlock) => Passed::Blocked,
        Err(_) => Passed::Failed(EgressFailed::Send),
    }
}

impl H2Conn {
    /// `is_alive`'s answer, its read said as C says it
    /// (`http2_connisalive`).
    fn connisalive(&mut self, cx: &mut dyn LayerCx, mut below: Carrier<'_>) -> Alive {
        if self.broken() {
            return Alive::Dead;
        }
        let below_alive = below.reborrow().alive(cx);
        if below_alive
            != (Alive::Alive {
                input_pending: true,
            })
        {
            return below_alive;
        }
        // Read in the multi's buffer, if the work has one: the session
        // reads all of it.
        crate::conn::buf::lending(cx, &mut below, |cx, below| self.read_alive(cx, below))
            .unwrap_or(Alive::Dead)
    }

    /// What an idle connection has to read, read once by the session:
    /// whether it is alive after.
    fn read_alive(&mut self, cx: &mut dyn LayerCx, below: &mut Carrier<'_>) -> Alive {
        use crate::http2::{Event, Heard};
        let read = below.recv(cx, 16 * 1024);
        let (code, n) = match &read {
            Ok(Recv::Data(n)) => (0, n.get()),
            Ok(Recv::Eof) => (0, 0),
            Ok(Recv::WouldBlock) => (crate::error::AGAIN_NUMBER, 0),
            Err(crate::conn::RecvFailed::OutOfMemory) => (ErrorKind::OutOfMemory.number(), 0),
            Err(crate::conn::RecvFailed::Os(_)) => (ErrorKind::RecvError.number(), 0),
        };
        cx.of(
            Component::Http2,
            format_args!("connisalive, recv pending input -> {code}, {n}"),
        );
        let alive = match read {
            Ok(Recv::WouldBlock) => true,
            // The peer's close is nothing for the session to read: alive
            // while it wants more (`should_close_session`), as C's
            // buffered read takes the end of the stream for no error.
            Ok(Recv::Eof) => {
                let wants = self.session.wants();
                wants.read || wants.write
            }
            Err(_) => false,
            Ok(Recv::Data(_)) => {
                let mut rx = std::mem::take(below.rx_mut());
                let mut goaway = false;
                let said = &mut self.max_said;
                let mut limit_changed = false;
                let read = self.session.recv(rx.filled(), &mut |_, event| {
                    trace_frame(&mut *cx, &event);
                    match event {
                        Event::GoAway { .. } => goaway = true,
                        Event::Settings {
                            max_concurrent,
                            enable_push,
                        } => {
                            limit_changed |=
                                trace_settings(&mut *cx, said, max_concurrent, enable_push);
                        }
                        _ => {}
                    }
                    Heard::Fine
                });
                let all = rx.filled().len();
                rx.consume(all);
                *below.rx_mut() = rx;
                self.broken = read.is_err();
                // Said on the handle that looks, C's internal one
                // (`h2_process_pending_input`'s `failf`).
                if let Err(e) = &read {
                    let (n, text) = (e.code, e.text);
                    cx.info(format_args!("nghttp2 recv error {n}: {text}"));
                }
                let wants = self.session.wants();
                let alive = read.is_ok() && !goaway && (wants.read || wants.write);
                if alive && limit_changed {
                    return Alive::Changed;
                }
                alive
            }
        };
        if alive {
            Alive::Alive {
                input_pending: false,
            }
        } else {
            Alive::Dead
        }
    }
}

impl<'a> ConnPart<Carrier<'a>> for H2Conn {
    /// What came behind a 101 and the session has not read yet is input
    /// pending, as what is below holds (`cf_h2_data_pending`'s
    /// `inbufq`).
    fn data_pending(&self, below: Carrier<'a>) -> bool {
        !self.held.is_empty() || below.data_pending()
    }

    /// What an idle connection has to read, read by the session, which a
    /// frame for no stream leaves alive: whether it still is, its session
    /// neither failed, told to go away nor done (`http2_connisalive`,
    /// `should_close_session`), and whether the server's settings changed
    /// its limit on streams, which the multi hears as C's internal handle
    /// tells its multi (`on_frame_recv`'s `Curl_multi_connchanged`); said
    /// as C's filter says it (`cf_h2_is_alive`).
    fn is_alive(&mut self, cx: &mut dyn LayerCx, below: Carrier<'a>) -> Alive {
        let alive = self.connisalive(cx, below);
        let up = u8::from(alive != Alive::Dead);
        cx.of(
            Component::Http2,
            format_args!("conn alive -> {up}, input_pending=0"),
        );
        alive
    }

    /// PING the peer (`cf_h2_keep_alive`, `http2_send_ping`). With no
    /// stream open the frame is sent at once, as far as the connection
    /// takes it now; with streams open it goes with the next send of
    /// their transfers, which alone can give the session their bodies.
    fn keep_alive(
        &mut self,
        cx: &mut dyn LayerCx,
        mut below: Carrier<'a>,
    ) -> Result<(), ErrorKind> {
        self.session.ping().map_err(|_| ErrorKind::Http2)?;
        if self.routes.len() > 0 {
            return Ok(());
        }
        match self.egress(&mut Bare(cx), &mut below) {
            Ok(_) => Ok(()),
            Err(EgressFailed::OutOfMemory) => Err(ErrorKind::OutOfMemory),
            Err(EgressFailed::Session(_) | EgressFailed::Send) => Err(ErrorKind::SendError),
        }
    }

    /// Say goodbye as the connection shuts down and move the session on
    /// until it is done (`cf_h2_shutdown`): GOAWAY once, then, each
    /// pass, what the session wants sent and one receive of what it wants
    /// read, until it wants neither and its output is gone, or the peer
    /// closed; a peer that closed hears nothing. Its end is said once,
    /// as C's connection says it of its filter
    /// (`Curl_cshutdn_try_once_idx`).
    fn shutdown(
        &mut self,
        cx: &mut dyn LayerCx,
        mut below: Carrier<'a>,
    ) -> Result<Handshake, ErrorKind> {
        if self.shut {
            return Ok(Handshake::Done);
        }
        let passed = self.shutdown_pass(cx, &mut below);
        self.shut = passed != Ok(false);
        match passed {
            Ok(true) => {
                cx.of(Component::Http2, format_args!("shut down successfully"));
                Ok(Handshake::Done)
            }
            Ok(false) => {
                cx.of(Component::Http2, format_args!("shut down not done yet"));
                Ok(Handshake::Waiting)
            }
            Err(kind) => {
                let code = kind.number();
                cx.of(
                    Component::Http2,
                    format_args!("shut down failed with {code}"),
                );
                Err(kind)
            }
        }
    }
}

impl H2Conn {
    /// One pass of the shutdown: whether it is done.
    fn shutdown_pass(
        &mut self,
        cx: &mut dyn LayerCx,
        below: &mut Carrier<'_>,
    ) -> Result<bool, ErrorKind> {
        if self.closed || self.broken() {
            return Ok(true);
        }
        if !self.sent_goaway {
            self.sent_goaway = true;
            if let Err(e) = self.session.goaway(H2Error::NO_ERROR, b"shutdown\0") {
                return Err(cx.fails(
                    ErrorKind::SendError,
                    format_args!("nghttp2_submit_goaway() failed: {}({})", e.text, e.code),
                ));
            }
        }
        if self.session.wants().write || !self.out.is_empty() {
            match self.egress(&mut Bare(cx), below) {
                Ok(_) => {}
                Err(EgressFailed::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
                Err(EgressFailed::Session(_) | EgressFailed::Send) => {
                    return Err(ErrorKind::SendError);
                }
            }
        }
        if self.session.wants().read {
            self.shutdown_ingress(cx, below)?;
        }
        let wants = self.session.wants();
        Ok(self.closed || (!wants.read && !wants.write && self.out.is_empty()))
    }

    /// Read what the peer sent as the connection shuts down: what came
    /// behind an upgrade first, then one receive, however short, for the
    /// session to read; the next is the next pass's (`h2_progress_ingress`
    /// once GOAWAY is sent, upstream d0031b97b2).
    fn shutdown_ingress(
        &mut self,
        cx: &mut dyn LayerCx,
        below: &mut Carrier<'_>,
    ) -> Result<(), ErrorKind> {
        if self.over() {
            cx.of(
                Component::Http2,
                format_args!("[0] ingress: session is closed"),
            );
            return Err(ErrorKind::Http2);
        }
        let held = self.take_held();
        if !held.is_empty() {
            let n = held.len();
            cx.of(
                Component::Http2,
                format_args!("Process {n} bytes in connection buffer"),
            );
            self.feed_bare(cx, &held)?;
        }
        if !self.closed {
            let (got, fed) = crate::conn::buf::lending(cx, below, |cx, below| {
                let got = below.recv(cx, CHUNK);
                let fed = match got {
                    Ok(Recv::Data(n)) => {
                        let n = n.get();
                        cx.of(
                            Component::Http2,
                            format_args!("[0] ingress: read {n} bytes"),
                        );
                        let mut rx = std::mem::take(below.rx_mut());
                        let fed = self.feed_bare(cx, rx.filled());
                        let all = rx.filled().len();
                        rx.consume(all);
                        *below.rx_mut() = rx;
                        fed
                    }
                    _ => Ok(()),
                };
                (got, fed)
            })
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            match got {
                Ok(Recv::WouldBlock) => {}
                Ok(Recv::Eof) => {
                    cx.of(
                        Component::Http2,
                        format_args!("[0] ingress: connection closed"),
                    );
                    self.closed = true;
                }
                Ok(Recv::Data(_)) => {
                    fed?;
                    // The session reads all it is given.
                    cx.of(
                        Component::Http2,
                        format_args!("[0] ingress: nw-in buffered 0"),
                    );
                }
                Err(e) => {
                    let kind = match e {
                        crate::conn::RecvFailed::OutOfMemory => ErrorKind::OutOfMemory,
                        crate::conn::RecvFailed::Os(_) => ErrorKind::RecvError,
                    };
                    let code = kind.number();
                    let text = kind.message();
                    return Err(cx.fails(
                        kind,
                        format_args!("Failed receiving HTTP2 data: {code}({text})"),
                    ));
                }
            }
        }
        if self.closed {
            let how = if self.goaway.is_some() {
                "with GOAWAY"
            } else {
                "abruptly"
            };
            // The connection closes already: C's `connclose` changes
            // nothing here.
            cx.of(Component::Http2, format_args!("server closed {how}"));
        }
        cx.of(Component::Http2, format_args!("[0] ingress: done"));
        Ok(())
    }

    /// Have the session read `bytes` with no transfer to hear it: its
    /// frames traced, a GOAWAY kept, a change of its settings traced. A
    /// failed read breaks the session (`h2_process_pending_input`).
    fn feed_bare(&mut self, cx: &mut dyn LayerCx, bytes: &[u8]) -> Result<(), ErrorKind> {
        use crate::http2::{Event, Heard};
        let said = &mut self.max_said;
        let mut goaway = None;
        let read = self.session.recv(bytes, &mut |_, event| {
            trace_frame(&mut *cx, &event);
            match event {
                Event::GoAway { last_stream, error } => {
                    goaway = Some(GoAway {
                        last: last_stream,
                        error,
                    });
                }
                Event::Settings {
                    max_concurrent,
                    enable_push,
                } => {
                    // No transfer waits for room on a connection that
                    // closes: a changed limit tells no one.
                    let _changed = trace_settings(&mut *cx, said, max_concurrent, enable_push);
                }
                _ => {}
            }
            Heard::Fine
        });
        if let Some(g) = goaway {
            self.goaway = Some(g);
        }
        if let Err(e) = read {
            self.broken = true;
            let n = e.code;
            let text = e.text;
            return Err(cx.fails(
                ErrorKind::RecvError,
                format_args!("nghttp2 recv error {n}: {text}"),
            ));
        }
        Ok(())
    }

    /// What the session waits on while it shuts down, before the layers
    /// below shut down theirs: to read while it wants to, to write while
    /// it wants to or has output left (`cf_h2_adjust_pollset` with
    /// `sent_goaway`); nothing once done.
    pub(crate) fn shutdown_wants(&self) -> Events {
        if !self.sent_goaway || self.shut {
            return Events::NONE;
        }
        let wants = self.session.wants();
        let mut events = Events::NONE;
        if wants.read {
            events = events | Events::IN;
        }
        if wants.write || !self.out.is_empty() {
            events = events | Events::OUT;
        }
        events
    }

    /// The shutdown wants to read and what is below already holds input
    /// a poll of the socket cannot see: the next pass is to run at once
    /// (`h2_progress_ingress`'s `Curl_multi_mark_dirty` with
    /// `sent_goaway`).
    pub(crate) fn shutdown_reads_held(&self, below: Carrier<'_>) -> bool {
        use crate::conn::layer::Lower as _;
        !self.shut && self.sent_goaway && self.session.wants().read && below.data_pending()
    }
}

/// The receive window a transfer's stream starts with, as the settings
/// say it: what a step of its rate limit takes, if that is less than
/// C's, and at least 8 KiB, as servers may be unhappy with less
/// (`cf_h2_initial_win_size`).
pub(crate) fn first_window(per_step: Option<std::num::NonZeroU64>) -> u32 {
    let step = per_step.and_then(|n| u32::try_from(n.get()).ok());
    step.map_or(STREAM_WINDOW, |n| n.clamp(8192, STREAM_WINDOW))
}

/// The settings a client sends (`populate_settings`), letting the server
/// open `max_streams` at once, and push responses if the application
/// takes them, each stream's receive window `window` at first.
pub(crate) fn settings(max_streams: u32, push: bool, window: u32) -> [Setting; 3] {
    [
        Setting::MaxConcurrentStreams(max_streams),
        Setting::InitialWindowSize(window),
        Setting::EnablePush(push),
    ]
}

/// A field: its name and its value.
pub(crate) type Field<'a> = (&'a [u8], &'a [u8]);

/// A request's fields, made of its HTTP/1 head: its bytes, and each
/// field as ranges of them, the pseudo-headers first.
#[derive(Debug, Default)]
pub(crate) struct Fields {
    bytes: Vec<u8>,
    ranges: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
}

impl Fields {
    /// Room for `fields` fields of `bytes` bytes in all, made at once.
    fn with_room(bytes: usize, fields: usize) -> Result<Fields, OutOfMemory> {
        let mut made = Fields::default();
        made.bytes.try_reserve_exact(bytes)?;
        made.ranges.try_reserve_exact(fields)?;
        Ok(made)
    }

    /// Each field, as the session takes them.
    pub(crate) fn pairs(&self) -> Result<Vec<Field<'_>>, OutOfMemory> {
        let mut pairs = Vec::new();
        pairs.try_reserve_exact(self.ranges.len())?;
        for (n, v) in &self.ranges {
            pairs.try_push((&self.bytes[n.clone()], &self.bytes[v.clone()]))?;
        }
        Ok(pairs)
    }

    fn add(&mut self, name: &[u8], value: &[u8], lowercase: bool) -> Result<(), OutOfMemory> {
        let start = self.bytes.len();
        self.bytes.try_extend_from_slice(name)?;
        if lowercase {
            self.bytes[start..].make_ascii_lowercase();
        }
        let mid = self.bytes.len();
        self.bytes.try_extend_from_slice(value)?;
        let end = self.bytes.len();
        self.ranges.try_push((start..mid, mid..end))?;
        Ok(())
    }
}

/// The length of the pseudo-headers' names a request's fields start with.
const PSEUDO_NAMES: usize = ":method:scheme:authority:path".len();

/// The fields that do not go in HTTP/2 (`H2_NON_FIELD`).
const NOT_FIELDS: &[&[u8]] = &[
    b"Host",
    b"Upgrade",
    b"Connection",
    b"Keep-Alive",
    b"Proxy-Connection",
    b"Transfer-Encoding",
];

/// The fields of the request whose HTTP/1 head is `head`, its method the
/// application's `custom` if the request line starts with it, its scheme
/// `scheme` (`Curl_h1_req_parse_read`, `Curl_http_req_to_h2`): `:method`,
/// `:scheme`, `:authority` from `Host:`, and `:path`, then each header
/// but those HTTP/2 has no use for, its name in lowercase, `TE` only as
/// `trailers`. A head C's parser refuses is a malformed URL's.
pub(crate) fn fields_of(
    head: &[u8],
    custom: Option<&[u8]>,
    scheme: &[u8],
) -> Result<Fields, ErrorKind> {
    let oom = |OutOfMemory| ErrorKind::OutOfMemory;
    let mut lines = head.split_inclusive(|&b| b == b'\n').map(trim_line);
    let request = lines.next().ok_or(ErrorKind::UrlMalformat)?;
    // "METHOD TARGET VERSION", the method the application's if it starts
    // the line, the target running to the last space.
    let method_len = match custom.filter(|m| !m.is_empty() && request.starts_with(m)) {
        Some(m) => m.len(),
        None => match request.iter().position(|&b| b == b' ') {
            Some(0) | None => return Err(ErrorKind::UrlMalformat),
            Some(n) => n,
        },
    };
    let method = &request[..method_len];
    let last_space = request
        .iter()
        .rposition(|&b| b == b' ')
        .filter(|&i| i > method_len)
        .ok_or(ErrorKind::UrlMalformat)?;
    let target = request
        .get(method_len + 1..last_space)
        .filter(|t| !t.is_empty())
        .ok_or(ErrorKind::UrlMalformat)?;
    let mut headers: Vec<(&[u8], &[u8])> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let colon = match line.iter().position(|&b| b == b':') {
            Some(0) | None => return Err(ErrorKind::BadFunctionArgument),
            Some(c) => c,
        };
        let value = &line[colon + 1..];
        let blanks = value
            .iter()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count();
        headers
            .try_push((&line[..colon], &value[blanks..]))
            .map_err(oom)?;
    }
    // Every value is of the head but the scheme, so the head, the scheme
    // and the four pseudo-headers' names hold them all, made at once; a
    // proxy's target read back as a URL may come to more, and grows.
    let mut fields = Fields::with_room(head.len() + PSEUDO_NAMES + scheme.len(), headers.len() + 4)
        .map_err(oom)?;
    fields.add(b":method", method, false).map_err(oom)?;
    let connect = method == b"CONNECT";
    // The target in absolute form, as a request to a proxy sends it,
    // gives the scheme, authority and path (`start_req`).
    let url: Option<TargetUrl> = match target {
        b"*" => None,
        _ if connect || target[0] == b'/' => None,
        _ if target.len() >= MOST_TARGET => return Err(ErrorKind::UrlMalformat),
        _ if !crate::url::is_absolute(target) => None,
        _ => Some(TargetUrl::of(target)?),
    };
    if !connect {
        let scheme = url
            .as_ref()
            .and_then(|u| u.scheme.as_deref())
            .unwrap_or(scheme);
        fields.add(b":scheme", scheme, false).map_err(oom)?;
    }
    let host = || {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(b"Host"))
            .map(|(_, v)| *v)
    };
    let authority = match &url {
        _ if connect => Some(target),
        Some(TargetUrl {
            authority: Some(a), ..
        }) => Some(&a[..]),
        _ => host(),
    };
    if let Some(authority) = authority {
        fields.add(b":authority", authority, false).map_err(oom)?;
    }
    if !connect {
        let path = url.as_ref().map_or(target, |u| &u.path[..]);
        fields.add(b":path", path, false).map_err(oom)?;
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case(b"TE") {
            if has_token(value, b"trailers") {
                fields.add(name, b"trailers", true).map_err(oom)?;
            }
        } else if !NOT_FIELDS.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            fields.add(name, value, true).map_err(oom)?;
        }
    }
    Ok(fields)
}

/// The fields of a CONNECT-UDP to a proxy that speaks HTTP/2 (RFC 9298's
/// extended `CONNECT`; `http_proxy_create_CONNECTUDP`,
/// `Curl_http_req_to_h2`): the proxy's `scheme` and `authority` and the
/// `path` naming the target and the protocol asked for, pseudo-headers
/// all; then what `head` holds after its request line, the proxy's
/// authorization first if `authorized`, then the capsules it is to
/// carry, then the rest.
pub(crate) fn connect_udp_fields(
    head: &[u8],
    authorized: bool,
    scheme: &[u8],
    authority: &[u8],
    path: &[u8],
) -> Result<Fields, ErrorKind> {
    let oom = |OutOfMemory| ErrorKind::OutOfMemory;
    let mut fields = Fields::default();
    fields.add(b":method", b"CONNECT", false).map_err(oom)?;
    fields.add(b":scheme", scheme, false).map_err(oom)?;
    fields.add(b":authority", authority, false).map_err(oom)?;
    fields.add(b":path", path, false).map_err(oom)?;
    fields
        .add(b":protocol", b"connect-udp", false)
        .map_err(oom)?;
    let mut lines = head
        .split_inclusive(|&b| b == b'\n')
        .map(trim_line)
        .skip(1)
        .take_while(|l| !l.is_empty());
    if authorized && let Some(line) = lines.next() {
        add_line(&mut fields, line)?;
    }
    fields.add(b"capsule-protocol", b"?1", false).map_err(oom)?;
    for line in lines {
        add_line(&mut fields, line)?;
    }
    Ok(fields)
}

/// A header `line` of an HTTP/1 head added as a field, but those HTTP/2
/// has no use for, `TE` only as `trailers`.
fn add_line(fields: &mut Fields, line: &[u8]) -> Result<(), ErrorKind> {
    let oom = |OutOfMemory| ErrorKind::OutOfMemory;
    let colon = match line.iter().position(|&b| b == b':') {
        Some(0) | None => return Err(ErrorKind::BadFunctionArgument),
        Some(c) => c,
    };
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    let blanks = value
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    let value = &value[blanks..];
    if name.eq_ignore_ascii_case(b"TE") {
        if has_token(value, b"trailers") {
            fields.add(name, b"trailers", true).map_err(oom)?;
        }
    } else if !NOT_FIELDS.iter().any(|n| n.eq_ignore_ascii_case(name)) {
        fields.add(name, value, true).map_err(oom)?;
    }
    Ok(())
}

/// The longest target taken as a URL (`H1_MAX_URL_LEN`).
const MOST_TARGET: usize = 8 * 1024;

/// What a request's target in absolute form names (`Curl_http_req_make2`):
/// its scheme, its host with any port not the scheme's own, and its path
/// with any query.
struct TargetUrl {
    scheme: Option<Vec<u8>>,
    authority: Option<Vec<u8>>,
    path: Vec<u8>,
}

impl TargetUrl {
    fn of(target: &[u8]) -> Result<TargetUrl, ErrorKind> {
        let failed = |e| match e {
            UrlErrorKind::OutOfMemory => ErrorKind::OutOfMemory,
            _ => ErrorKind::UrlMalformat,
        };
        let opts = ParseOptions {
            non_support_scheme: true,
            path_as_is: true,
            allow_space: true,
            ..ParseOptions::NONE
        };
        let url = Url::parse(target, opts).map_err(failed)?;
        let part = |what, opts| match url.get(what, opts) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(
                UrlErrorKind::NoScheme
                | UrlErrorKind::NoHost
                | UrlErrorKind::NoPort
                | UrlErrorKind::NoQuery,
            ) => Ok(None),
            Err(e) => Err(failed(e)),
        };
        let scheme = part(Part::Scheme, GetOptions::NONE)?;
        let no_default = GetOptions {
            no_default_port: true,
            ..GetOptions::NONE
        };
        let authority = match part(Part::Host, GetOptions::NONE)? {
            Some(mut host) => {
                if let Some(port) = part(Part::Port, no_default)? {
                    host.try_push(b':')
                        .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                    host.try_extend_from_slice(&port)
                        .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                }
                Some(host)
            }
            None => None,
        };
        let mut path = part(Part::Path, GetOptions::NONE)?.unwrap_or_default();
        if let Some(query) = part(Part::Query, GetOptions::NONE)? {
            path.try_push(b'?')
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            path.try_extend_from_slice(&query)
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        }
        Ok(TargetUrl {
            scheme,
            authority,
            path,
        })
    }
}

/// A line without its CRLF or LF.
fn trim_line(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Whether a field's value lists `token` (`http_TE_has_token`).
fn has_token(value: &[u8], token: &[u8]) -> bool {
    value.split(|&b| b == b',').any(|item| {
        let item = item
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .map_or(&[][..], |s| &item[s..]);
        let end = item
            .iter()
            .position(|&b| matches!(b, b' ' | b'\t' | b'\r' | b';'))
            .unwrap_or(item.len());
        item[..end].eq_ignore_ascii_case(token)
    })
}

#[cfg(test)]
mod tests;
