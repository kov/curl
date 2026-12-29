//! The layers a connection's bytes pass through between the socket and
//! the protocol (C's connection filters, `cfilters.h`), as a pull chain: a
//! read asks the top layer for at most the caller's length, and each layer
//! reads from the one below it as it needs, down to the socket. A layer
//! that works on the bytes (TLS) is boxed on the stream; those that only
//! pass them once connected (SOCKS, an HTTP proxy's tunnel) are kinds kept
//! inline, so a stream over TCP, a SOCKS proxy or a tunnel allocates
//! nothing for its layers.

use std::cell::Cell;
use std::fmt;
use std::io;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use super::io::{Events, Recv, Sent, Socket, SocketPoll, poll_together};
use super::knobs::{Knobbed, SocketKnobs, drawn};
pub(crate) use super::part::{Lower, Part};
use crate::components::Component;
use crate::error::{AGAIN_NUMBER, ErrorKind};
use crate::time::Instant;

/// What a layer's handshake came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handshake {
    Done,
    /// It waits for the socket.
    Waiting,
}

/// What one pass of a goodbye came to: a session's, a layer's, or the
/// layers' together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Parting {
    Done,
    /// It waits for what its pollset says.
    Waiting,
    /// It read all that one pass reads, and there may be more where a
    /// poll of the socket cannot see it: the next pass is to run at once.
    Again,
}

/// Whether a connection seems usable, as its layers and its socket say
/// (`Curl_conn_is_alive`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::enum_variant_names, reason = "`Alive::Alive` reads as C's")]
pub(crate) enum Alive {
    Dead,
    /// Usable; with input waiting, which an idle HTTP/1 connection must
    /// not have.
    Alive {
        input_pending: bool,
    },
    /// Usable, nothing waiting, and what its session read of the peer
    /// changed how many transfers it takes, which its multi hears (a
    /// server's new limit on streams, `Curl_multi_connchanged`).
    Changed,
}

/// A question asked of a connection's layers, from the top (C's
/// `cf->cft->query`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LayerQuery {
    /// The origin's TLS library's own objects (`CF_QUERY_SSL_INFO`,
    /// `CF_QUERY_SSL_CTX_INFO`).
    TlsNative,
    /// The protocol the origin's TLS session agreed by ALPN
    /// (`CF_QUERY_ALPN_NEGOTIATED`).
    Alpn,
    /// What the origin's TLS session waits for on the socket (its
    /// `io_need`).
    TlsWaits,
    /// What an HTTPS proxy's TLS session waits for, likewise.
    ProxyTlsWaits,
    /// The origin's TLS handshake is put off for early data
    /// (`ssl_connection_deferred`).
    TlsDeferred,
    /// What a layer's send or receive failed with, where it names the
    /// transfer's error: a handshake put off failing as it goes on.
    Failure,
    /// The filter of the tunnel through a proxy, when a layer is it:
    /// `H2-PROXY`'s, a stream of an HTTP/2 session.
    Tunnel,
    /// The layer keeps its connection up while its transfer moves
    /// nothing, when asked to (`CF_TYPE_MAINTENANCE`).
    Maintained,
}

/// What a layer answers a `LayerQuery`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LayerAnswer<'a> {
    /// The origin's TLS session's objects, as it publishes them.
    TlsNative(&'a crate::tls::Watch),
    /// What the peer chose, if it chose, and the TLS filter that says
    /// so: the origin's or an HTTPS proxy's.
    Alpn(Option<crate::tls::Chosen>, Component),
    TlsWaits(crate::tls::TlsWait),
    TlsDeferred,
    Failure(ErrorKind),
    Tunnel(Component),
    Maintained,
}

/// Whether a layer, and with it its connection, can serve another
/// request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reuse {
    Fit,
    /// It can serve none, whatever its socket says.
    Spent,
}

/// What a layer reaches while it works: the time, and each capability of
/// what the work is for, which the context lends or not. An argument,
/// never stored. Every context says what it lends, with no default: a
/// context over another's lends that one's, or says why not; a pool's
/// section, which works for no transfer, lends nothing (`Silent`). What
/// a layer calls on it (`LayerCalls`) asks the capability it needs, and
/// is nothing, or the answer of work for no transfer, where none is lent.
pub(crate) trait LayerCx {
    fn now(&self) -> Instant;

    /// The trace the work's lines go to: the transfer's, or the internal
    /// handle's; none where nothing traces the work.
    fn trace(&mut self) -> Option<&mut dyn Trace>;

    /// What keeps the work's failures: the transfer's error and its
    /// socket's error number, or a handle's; none where nothing does.
    fn failures(&mut self) -> Option<&mut dyn Failures>;

    /// The transfer the work is for, in what the TLS filter asks of it:
    /// its debug handler, its report, its TLS context handler, its pause
    /// and the time of day. None for work done for no transfer.
    fn transfer(&mut self) -> Option<&mut dyn ForTransfer>;

    /// The cache of TLS sessions the work keeps its connection's in: its
    /// share's or its multi's (`cf_ssl_scache_get`). None for work done
    /// for no transfer.
    fn tls_sessions(&mut self) -> Option<&mut dyn TlsSessions>;

    /// What takes the word that a handshake put off for early data is
    /// done (`Curl_pgrsEarlyData`): the stepping transfer's report.
    fn early_data(&mut self) -> Option<&mut dyn EarlyData>;

    /// The timer a QUIC connection's library is called again by
    /// (`Curl_expire_set(EXPIRE_QUIC)`): the transfer's.
    fn quic_timer(&mut self) -> Option<&mut dyn QuicTimer>;

    /// What a QUIC connection's HTTP/3 library told of one of its
    /// streams, as it reads or writes for the work (C's callbacks reach
    /// the stream's transfer), handed to who hears it: a stream's
    /// transfer, or a tunnel's. Work with no streams hears it as nothing.
    /// One call per event, the hearer's own: a packet's data is one.
    fn h3_event(
        &mut self,
        stream: crate::http3::StreamId,
        event: &crate::http3::StreamEvent<'_>,
    ) -> crate::http3::Heard;

    /// The multi's room a QUIC connection on a socket receives in, which
    /// the call lends (`Curl_multi_xfer_sockbuf_borrow`); none where the
    /// work has no multi's room to lend, and the receive makes one for
    /// the call, as C's does with no multi.
    fn recv_room(&mut self) -> Option<&mut crate::conn::quic::RecvRoom>;

    /// The multi's buffer a stream's bytes are received in, which the
    /// call lends (`Curl_multi_xfer_buf_borrow`); none where the work
    /// has no multi's buffer to lend, and the connection receives in its
    /// own.
    fn recv_buf(&mut self) -> Option<&mut super::buf::XferBuf>;
}

/// A trace's lines (`CURL_TRC_CF`, `infof`).
pub(crate) trait Trace {
    /// A line of `component`'s, if it is traced.
    fn line(&mut self, component: Component, line: fmt::Arguments<'_>);

    /// `line` made of `parts`, which need not be text: bytes of the
    /// peer's or the application's, traced as they are, as C's `%s`
    /// writes them.
    fn line_with(&mut self, component: Component, parts: &[&[u8]]);

    /// A line of the verbose output (`infof`).
    fn info_line(&mut self, line: fmt::Arguments<'_>);

    /// `info_line` made of `parts`, which need not be text.
    fn info_line_with(&mut self, parts: &[&[u8]]);

    /// Its info lines are said (`Curl_trc_is_verbose`).
    fn says_info(&self) -> bool;

    /// `component`'s lines may be traced (`Curl_trc_cf_is_verbose`): a
    /// line whose parts cost to make need not be made when not.
    fn traces(&self, _component: Component) -> bool {
        true
    }
}

/// What keeps a failure: the reason, kept if it is the first and said
/// (`failf`), and the error number of a call on the socket that failed.
pub(crate) trait Failures {
    /// Fail with `kind` for the reason `why`; `kind` back.
    fn keep(&mut self, kind: ErrorKind, why: fmt::Arguments<'_>) -> ErrorKind;

    /// `keep` with a reason made of `parts`, which need not be text:
    /// bytes of the peer's, the application's or the system's.
    fn keep_with(&mut self, kind: ErrorKind, parts: &[&[u8]]) -> ErrorKind;

    /// A connect, send or receive on the socket failed with `e`: its
    /// number is kept (`state.os_errno`).
    fn keep_errno(&mut self, e: &io::Error);
}

/// What the TLS filter asks of the transfer it works for.
pub(crate) trait ForTransfer {
    /// Bytes for the debug handler (`Curl_debug`), if it is verbose.
    fn debug_bytes(&mut self, kind: crate::handler::DebugKind, bytes: &[u8]);

    /// It traces to a debug handler (C's `data->set.fdebug` and
    /// `verbose`).
    fn has_debug_handler(&self) -> bool;

    /// Its report, if it asked for its peer's chain (`CURLOPT_CERTINFO`).
    fn certinfo_report(&mut self) -> Option<&mut crate::report::TransferReport>;

    /// What the TLS library made of the certificate of the peer the TLS
    /// filter `filter` talks to, the origin (`SSL`) or an HTTPS proxy
    /// (`SSL-PROXY`), for its report (`set.ssl.certverifyresult`,
    /// `set.proxy_ssl.certverifyresult`).
    fn peer_verified(&mut self, filter: Component, result: i64);

    /// Hand the context in `native` to `handler`, the TLS context handler
    /// the connection is set up with (`CURLOPT_SSL_CTX_FUNCTION`), as the
    /// transfer's; its error, if it gives one.
    fn hand_tls_context(
        &mut self,
        handler: &crate::handler::Handler<dyn crate::handler::TlsContextHandler>,
        native: crate::tls::TlsNative<'_>,
    ) -> Result<(), ErrorKind>;

    /// It stops receiving until the application unpauses it
    /// (`Curl_xfer_pause_recv`).
    fn stop_recv(&mut self);

    /// It runs again as soon as the multi next runs, though nothing it
    /// waits on moves: the work gave the others their turn
    /// (`Curl_multi_mark_dirty`).
    fn mark_dirty(&mut self);

    /// The time of day, in seconds since 1970 (`time(NULL)`).
    fn seconds_since_1970(&self) -> i64;
}

/// A cache of TLS sessions, and what a use of it says.
pub(crate) trait TlsSessions {
    /// Run `f` on the cache, with what says its lines and failure: the
    /// share's under its lock, the application told around it
    /// (`Curl_ssl_scache_lock`), or the multi's.
    fn with_cache(
        &mut self,
        f: &mut dyn FnMut(&mut crate::tls::SessionCache, &mut dyn SessionSays),
    );
}

/// What a use of a cache of TLS sessions says: the cache's lines and the
/// failure to keep a session.
pub(crate) trait SessionSays {
    fn say_line(&mut self, component: Component, line: fmt::Arguments<'_>);

    fn say_failure(&mut self, kind: ErrorKind, why: fmt::Arguments<'_>) -> ErrorKind;
}

/// A context's own lines and failure say what a use of a cache says.
impl<T: LayerCx + ?Sized> SessionSays for T {
    fn say_line(&mut self, component: Component, line: fmt::Arguments<'_>) {
        self.of(component, line);
    }

    fn say_failure(&mut self, kind: ErrorKind, why: fmt::Arguments<'_>) -> ErrorKind {
        self.fails(kind, why)
    }
}

/// What takes the word that a handshake put off for early data is done.
pub(crate) trait EarlyData {
    /// `sent` bytes went early, negative if the peer refused them: the
    /// transfer keeps the count, whichever hop's handshake it was
    /// (`Curl_pgrsEarlyData`).
    fn early_sent(&mut self, sent: i64);

    /// The origin's handshake, put off for early data, is done: the
    /// transfer times its TLS as done now (`TIMER_APPCONNECT`).
    fn connected_late(&mut self);
}

/// The timer a QUIC connection's library is called again by.
pub(crate) trait QuicTimer {
    /// Call it again after `wait` from now, in whole milliseconds.
    fn due_in(&mut self, wait: Duration);

    /// `due_in`, unless it is to be called sooner already
    /// (`Curl_expire_latest`).
    fn due_no_later(&mut self, wait: Duration);
}

/// What a layer calls on its context, each through the capability it
/// needs: nothing, or the answer of work done for no transfer, where the
/// context lends none.
pub(crate) trait LayerCalls: LayerCx {
    /// Trace a line of `component`'s, if it is.
    fn of(&mut self, component: Component, line: fmt::Arguments<'_>) {
        if let Some(trace) = self.trace() {
            trace.line(component, line);
        }
    }

    /// `component`'s lines may be traced.
    fn traces(&mut self, component: Component) -> bool {
        self.trace().is_some_and(|trace| trace.traces(component))
    }

    /// `of` with a line made of `parts`, which need not be text.
    fn of_with(&mut self, component: Component, parts: &[&[u8]]) {
        if let Some(trace) = self.trace() {
            trace.line_with(component, parts);
        }
    }

    /// A line of the transfer's verbose output (`infof`).
    fn info(&mut self, line: fmt::Arguments<'_>) {
        if let Some(trace) = self.trace() {
            trace.info_line(line);
        }
    }

    /// `info` with a line made of `parts`, which need not be text.
    fn info_with(&mut self, parts: &[&[u8]]) {
        if let Some(trace) = self.trace() {
            trace.info_line_with(parts);
        }
    }

    /// The transfer is verbose (`Curl_trc_is_verbose`): its `info` lines
    /// are said.
    fn verbose(&mut self) -> bool {
        self.trace().is_some_and(|trace| trace.says_info())
    }

    /// A call on the socket failed with `e`: the transfer keeps its
    /// number (`state.os_errno`).
    fn socket_failed(&mut self, e: &io::Error) {
        if let Some(failures) = self.failures() {
            failures.keep_errno(e);
        }
    }

    /// The transfer fails with `kind`, for the reason `why` (`failf`):
    /// kept if it is the first given, and traced.
    fn fails(&mut self, kind: ErrorKind, why: fmt::Arguments<'_>) -> ErrorKind {
        match self.failures() {
            Some(failures) => failures.keep(kind, why),
            None => kind,
        }
    }

    /// `fails` with a reason made of `parts`, which need not be text.
    fn fails_with(&mut self, kind: ErrorKind, parts: &[&[u8]]) -> ErrorKind {
        match self.failures() {
            Some(failures) => failures.keep_with(kind, parts),
            None => kind,
        }
    }

    /// Bytes for the transfer's debug handler (`Curl_debug`), if it is
    /// verbose.
    fn bytes(&mut self, kind: crate::handler::DebugKind, bytes: &[u8]) {
        if let Some(transfer) = self.transfer() {
            transfer.debug_bytes(kind, bytes);
        }
    }

    /// The transfer traces to a debug handler.
    fn debugs(&mut self) -> bool {
        self.transfer().is_some_and(|t| t.has_debug_handler())
    }

    /// The report of the transfer, if it asked for its peer's chain.
    fn certinfo_report(&mut self) -> Option<&mut crate::report::TransferReport> {
        self.transfer()?.certinfo_report()
    }

    /// What the TLS library made of the certificate of the peer the TLS
    /// filter `filter` talks to, for the transfer's report.
    fn tls_verified(&mut self, filter: Component, result: i64) {
        if let Some(transfer) = self.transfer() {
            transfer.peer_verified(filter, result);
        }
    }

    /// The transfer stops receiving until the application unpauses it.
    fn pause_recv(&mut self) {
        if let Some(transfer) = self.transfer() {
            transfer.stop_recv();
        }
    }

    /// The time of day, in seconds since 1970; none, 0, for work done
    /// for no transfer.
    fn unix_time(&mut self) -> i64 {
        self.transfer().map_or(0, |t| t.seconds_since_1970())
    }

    /// The work has a cache of TLS sessions.
    fn has_tls_sessions(&mut self) -> bool {
        self.tls_sessions().is_some()
    }

    /// Run `f` on the cache of TLS sessions, if there is one.
    fn with_tls_sessions(
        &mut self,
        f: &mut dyn FnMut(&mut crate::tls::SessionCache, &mut dyn SessionSays),
    ) {
        if let Some(sessions) = self.tls_sessions() {
            sessions.with_cache(f);
        }
    }

    /// The origin's TLS handshake, put off for early data, is done
    /// (`ssl_cf_connect_deferred`): `sent` bytes went early, negative if
    /// the peer refused them.
    fn early_done(&mut self, sent: i64) {
        if let Some(early) = self.early_data() {
            early.early_sent(sent);
            early.connected_late();
        }
    }

    /// The same of an HTTP/3 proxy's handshake: the count is kept, the
    /// transfer's TLS not timed by it (`CF_TYPE_PROXY`).
    fn proxy_early_done(&mut self, sent: i64) {
        if let Some(early) = self.early_data() {
            early.early_sent(sent);
        }
    }

    /// A QUIC connection's library wants to be called again after `wait`
    /// from now (`Curl_expire_set(EXPIRE_QUIC)`).
    fn quic_due(&mut self, wait: Duration) {
        if let Some(timer) = self.quic_timer() {
            timer.due_in(wait);
        }
    }

    /// The same, unless the library is to be called sooner already
    /// (`Curl_expire_latest(EXPIRE_QUIC)`).
    fn quic_due_no_later(&mut self, wait: Duration) {
        if let Some(timer) = self.quic_timer() {
            timer.due_no_later(wait);
        }
    }
}

impl<T: LayerCx + ?Sized> LayerCalls for T {}

/// The context of work done for no transfer: it traces nothing, as C's
/// internal handle is not traced, and lends nothing.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Silent(pub(crate) Instant);

impl LayerCx for Silent {
    fn now(&self) -> Instant {
        self.0
    }

    fn trace(&mut self) -> Option<&mut dyn Trace> {
        None
    }

    fn failures(&mut self) -> Option<&mut dyn Failures> {
        None
    }

    fn transfer(&mut self) -> Option<&mut dyn ForTransfer> {
        None
    }

    fn tls_sessions(&mut self) -> Option<&mut dyn TlsSessions> {
        None
    }

    fn early_data(&mut self) -> Option<&mut dyn EarlyData> {
        None
    }

    fn quic_timer(&mut self) -> Option<&mut dyn QuicTimer> {
        None
    }

    fn h3_event(
        &mut self,
        _stream: crate::http3::StreamId,
        _event: &crate::http3::StreamEvent<'_>,
    ) -> crate::http3::Heard {
        crate::http3::Heard::Fine
    }

    fn recv_room(&mut self) -> Option<&mut crate::conn::quic::RecvRoom> {
        None
    }

    fn recv_buf(&mut self) -> Option<&mut crate::conn::buf::XferBuf> {
        None
    }
}

/// A layer that works on a connection's bytes (C's `Curl_cftype`): what
/// every piece of a connection answers of its life (`Part`), over the
/// layers below it, and the bytes both ways. Its `destroy` is `Drop`; its
/// `cntrl` codes are methods of their own.
pub(crate) trait Layer: for<'a> Part<Below<'a>> + Send + fmt::Debug {
    /// Read into `buf`, which is not empty, at most its length, from
    /// what it holds or from below.
    fn recv(&mut self, cx: &mut dyn LayerCx, below: Below<'_>, buf: &mut [u8]) -> io::Result<Recv>;

    /// Send from `bytes`, which is not empty, through the layers below.
    fn send(&mut self, cx: &mut dyn LayerCx, below: Below<'_>, bytes: &[u8]) -> io::Result<Sent>;

    /// Whether it can serve another request, as it stands. Each layer
    /// says so for itself, and none by leaving it out: a connection is
    /// kept only if every layer of it is fit.
    fn reuse(&self) -> Reuse;

    /// The end of what goes, sent with no bytes (C's `xfer_send` of none
    /// with its `eos`): whether it went, or is to be sent again, as a
    /// send that took none of some is (C's AGAIN). Passed on below, where
    /// the socket takes a send of none. A layer that makes no empty write
    /// of its own leaves it there; one that sends what it holds sends it
    /// on as any send of its would.
    fn send_end(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> io::Result<bool> {
        below.send_end(cx)
    }

    /// Send what it holds that was taken to send, and what the layers
    /// below hold, as far as they take it (`CF_CTRL_FLUSH`): whether all
    /// of it went.
    fn flush(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> io::Result<bool> {
        below.flush(cx)
    }

    /// Keep the connection up while its transfer moves nothing: a paused
    /// or rate-limited one's (`CF_CTRL_MAINTENANCE`). Only a layer that
    /// answers `LayerQuery::Maintained` does anything; each passes the
    /// call on below, the first failure ending it.
    fn maintain(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> Result<(), ErrorKind> {
        below.maintain(cx)
    }

    /// The channel binding of the origin's TLS, if this layer is it:
    /// what its session binds with, or why it cannot (`Curl_conn_is_ssl`,
    /// which passes over an HTTPS proxy's, then `get_channel_binding`).
    fn channel_binding(
        &self,
        _notes: &mut dyn crate::tls::BindingNotes,
    ) -> Option<Result<Option<Vec<u8>>, ErrorKind>> {
        None
    }

    /// The latest session of the origin's TLS, if this layer is it and
    /// keeps a copy (`Curl_ssl_get_cf_session`).
    fn latest_session(&self) -> Option<&crate::tls::TlsTicket> {
        None
    }

    /// Move the goodbye of the origin's TLS on, as `goodbye` says, if this
    /// layer is it, its session called with no filter's trace around it
    /// (`vtls_shutdown_blocking`); none from any other layer.
    fn clear_tls(
        &mut self,
        _cx: &mut dyn LayerCx,
        _below: Below<'_>,
        _goodbye: crate::tls::Goodbye,
    ) -> Option<Result<Parting, ErrorKind>> {
        None
    }
}

/// What a socket's filter keeps of its socket (`cf_socket_ctx`), which
/// its stream holds: the filter it is, which says what it does; what the
/// debug build's knobs make it do; whether it received a byte
/// (`got_first_byte`); and, on Windows, the size its send buffer was
/// last set to and when that was last asked (`sndbuf_size`,
/// `last_sndbuf_query_at`).
#[derive(Debug)]
pub(crate) struct SocketKept {
    filter: Component,
    pub(crate) knobs: SocketKnobs,
    pub(crate) heard: Cell<bool>,
    #[cfg(windows)]
    send_buffer: Cell<(Option<Instant>, u32)>,
}

impl SocketKept {
    /// What the filter `filter` keeps of a socket it has just made, the
    /// debug build's knobs set as `knobs`.
    pub(crate) fn new(filter: Component, knobs: SocketKnobs) -> SocketKept {
        SocketKept {
            filter,
            knobs,
            heard: Cell::new(false),
            #[cfg(windows)]
            send_buffer: Cell::new((None, 0)),
        }
    }

    /// Whether its socket is UDP's, which the knobs leave alone but for
    /// the sends they block (`Curl_cft_udp`).
    fn udp(&self) -> bool {
        self.filter == Component::Udp
    }

    /// After a send that went, the send buffer sized to what the system
    /// finds ideal, asked at most once a second, as C's
    /// `win_update_sndbuf_size` does after each.
    #[cfg(windows)]
    fn fit_send_buffer(&self, socket: &dyn Socket, now: Instant) {
        let (asked, size) = self.send_buffer.get();
        if asked.is_some_and(|at| now.ms_since(at) <= 1000) {
            return;
        }
        let size = socket.fit_send_buffer(size).unwrap_or(size);
        self.send_buffer.set((Some(now), size));
    }
}

/// The layers below one, then the socket: the stack split at the layer
/// being called, so a layer reads and writes the ones below without
/// aliasing itself.
pub(crate) struct Below<'a> {
    /// Bottom first.
    layers: &'a mut [Box<dyn Layer>],
    socket: &'a dyn Socket,
    /// The socket's filter, when the socket's sends and receives are
    /// traced, and their failures said, as they reach it (`cf_socket_send`,
    /// `cf_socket_recv`); none when the caller says what it needs itself.
    traced: Option<Component>,
    /// What the socket's filter keeps of it, where its stream keeps that:
    /// whether it received a byte, and Windows' send buffer.
    kept: Option<&'a SocketKept>,
}

impl<'a> Below<'a> {
    /// The layers `layers`, bottom first, over `socket`, for a test.
    #[cfg(test)]
    pub(crate) fn new(layers: &'a mut [Box<dyn Layer>], socket: &'a dyn Socket) -> Below<'a> {
        Below {
            layers,
            socket,
            traced: None,
            kept: None,
        }
    }
}

impl<'a> Below<'a> {
    /// No layers, straight over `socket`: a QUIC connection's datagrams
    /// dialed to its peer; the socket's sends and receives traced as
    /// `traced`, if given.
    pub(crate) fn bare(socket: &'a dyn Socket, traced: Option<Component>) -> Below<'a> {
        Below {
            layers: &mut [],
            socket,
            traced,
            kept: None,
        }
    }
}

impl Below<'_> {
    /// The same layers and socket, for one call that leaves them to the
    /// caller after.
    /// The socket under the layers: what a QUIC connection sends and
    /// reads its datagrams through, the bottom layer's own.
    pub(crate) fn socket(&self) -> &dyn Socket {
        self.socket
    }

    /// What the topmost of these layers that failed of its own failed
    /// with, if one did: a call through them that failed fails with it,
    /// as C passes on a lower filter's result.
    pub(crate) fn failure(&self) -> Option<ErrorKind> {
        self.layers
            .iter()
            .rev()
            .find_map(|layer| match layer.query(LayerQuery::Failure) {
                Some(LayerAnswer::Failure(kind)) => Some(kind),
                _ => None,
            })
    }

    pub(crate) fn reborrow(&mut self) -> Below<'_> {
        Below {
            layers: &mut *self.layers,
            socket: self.socket,
            traced: self.traced,
            kept: self.kept,
        }
    }

    pub(crate) fn recv(self, cx: &mut dyn LayerCx, buf: &mut [u8]) -> io::Result<Recv> {
        match self.layers.split_last_mut() {
            Some((top, layers)) => top.recv(cx, Below { layers, ..self }, buf),
            None => {
                // The debug build's knobs first, said in the filter's name
                // (`cf_socket_recv`): a receive blocked is said alone.
                let mut buf = buf;
                if let Some(kept) = self.kept {
                    let len = buf.len();
                    match kept.knobs.recv(len, kept.udp(), drawn) {
                        Knobbed::Block => {
                            let line = format_args!("recv(len={len}) SIMULATE EWOULDBLOCK");
                            cx.of(kept.filter, line);
                            return Ok(Recv::WouldBlock);
                        }
                        Knobbed::Cut(max) => {
                            cx.of(
                                kept.filter,
                                format_args!("recv(len={len}) SIMULATE max read of {max} bytes"),
                            );
                            buf = &mut buf[..max];
                        }
                        Knobbed::AsAsked => {}
                    }
                }
                let got = self.socket.recv(buf);
                if let Err(e) = &got {
                    cx.socket_failed(e);
                }
                if let (Ok(Recv::Data(_)), Some(kept)) = (&got, self.kept) {
                    kept.heard.set(true);
                }
                if let Some(component) = self.traced {
                    let (code, n) = match &got {
                        Ok(Recv::Data(n)) => (0, n.get()),
                        Ok(Recv::Eof) => (0, 0),
                        Ok(Recv::WouldBlock) => (AGAIN_NUMBER, 0),
                        Err(e) => {
                            let why = curl_os::error::ErrorText::of(e);
                            let kind = ErrorKind::RecvError;
                            cx.fails_with(kind, &[b"Recv failure: ", why.as_bytes()]);
                            (kind.number(), 0)
                        }
                    };
                    let len = buf.len();
                    cx.of(component, format_args!("recv(len={len}) -> {code}, {n}"));
                }
                got
            }
        }
    }

    pub(crate) fn send(self, cx: &mut dyn LayerCx, bytes: &[u8]) -> io::Result<Sent> {
        match self.layers.split_last_mut() {
            Some((top, layers)) => top.send(cx, Below { layers, ..self }, bytes),
            None => {
                // The debug build's knobs first, said in the filter's name
                // (`cf_socket_send`): a send blocked is said alone, and a
                // send cut short is said at the length it was asked.
                let len = bytes.len();
                let mut bytes = bytes;
                if let Some(kept) = self.kept {
                    match kept.knobs.send(len, kept.udp(), drawn) {
                        Knobbed::Block => {
                            let line = format_args!("send(len={len}) SIMULATE EWOULDBLOCK");
                            cx.of(kept.filter, line);
                            return Ok(Sent::WouldBlock);
                        }
                        Knobbed::Cut(n) => {
                            cx.of(
                                kept.filter,
                                format_args!("send(len={len}) SIMULATE partial write of {n} bytes"),
                            );
                            bytes = &bytes[..n];
                        }
                        Knobbed::AsAsked => {}
                    }
                }
                let sent = self.socket.send(bytes);
                if let Err(e) = &sent {
                    cx.socket_failed(e);
                }
                #[cfg(windows)]
                if let (Ok(Sent::Bytes(_)), Some(kept)) = (&sent, self.kept) {
                    kept.fit_send_buffer(self.socket, cx.now());
                }
                if let Some(component) = self.traced {
                    let (code, n) = match &sent {
                        Ok(Sent::Bytes(n)) => (0, n.get()),
                        Ok(Sent::WouldBlock) => (AGAIN_NUMBER, 0),
                        Err(e) => {
                            let why = curl_os::error::ErrorText::of(e);
                            let kind = ErrorKind::SendError;
                            cx.fails_with(kind, &[b"Send failure: ", why.as_bytes()]);
                            (kind.number(), 0)
                        }
                    };
                    cx.of(component, format_args!("send(len={len}) -> {code}, {n}"));
                }
                sent
            }
        }
    }

    /// The end of what goes, with no bytes, through the layers: the
    /// socket's send of none moves nothing, and is said as C's says it
    /// (`cf_socket_send`).
    pub(crate) fn send_end(self, cx: &mut dyn LayerCx) -> io::Result<bool> {
        match self.layers.split_last_mut() {
            Some((top, layers)) => top.send_end(cx, Below { layers, ..self }),
            None => {
                if let Some(component) = self.traced {
                    cx.of(component, format_args!("send(len=0) -> 0, 0"));
                }
                Ok(true)
            }
        }
    }

    /// Send what the layers hold to send (`Curl_conn_flush`): whether
    /// all of it went. The socket holds nothing.
    pub(crate) fn flush(self, cx: &mut dyn LayerCx) -> io::Result<bool> {
        match self.layers.split_last_mut() {
            Some((top, layers)) => top.flush(cx, Below { layers, ..self }),
            None => Ok(true),
        }
    }

    /// Each layer's upkeep, from the top (`Curl_conn_do_maintenance`):
    /// the socket has none.
    pub(crate) fn maintain(self, cx: &mut dyn LayerCx) -> Result<(), ErrorKind> {
        match self.layers.split_last_mut() {
            Some((top, layers)) => top.maintain(cx, Below { layers, ..self }),
            None => Ok(()),
        }
    }

    /// The socket holds nothing a poll cannot see.
    pub(crate) fn data_pending(self) -> bool {
        match self.layers.split_last_mut() {
            Some((top, layers)) => top.data_pending(Below { layers, ..self }),
            None => false,
        }
    }

    /// The socket polled at once for anything to read, priority and
    /// urgent data among it (`cf_socket_conn_is_alive`).
    pub(crate) fn alive(self, cx: &mut dyn LayerCx) -> Alive {
        match self.layers.split_last_mut() {
            Some((top, layers)) => top.is_alive(cx, Below { layers, ..self }),
            None => {
                let asked = Events::RDNORM | Events::IN | Events::RDBAND | Events::PRI;
                let mut watch = [SocketPoll::new(self.socket, asked)];
                let polled = poll_together(&mut watch, &mut [], Duration::ZERO);
                let revents = polled.map(|_| watch[0].revents());
                if let Some(component) = self.traced {
                    let line = match &revents {
                        Err(_) => "poll error, assume dead",
                        Ok(r) if r.is_empty() => "poll timeout, assume alive",
                        Ok(r) if r.intersects(dead_events()) => "err/hup/etc events, assume dead",
                        Ok(_) => "valid events, looks alive",
                    };
                    cx.of(component, format_args!("is_alive: {line}"));
                }
                alive_of(revents)
            }
        }
    }
}

impl Lower for Below<'_> {
    fn data_pending(self) -> bool {
        Below::data_pending(self)
    }

    fn alive(self, cx: &mut dyn LayerCx) -> Alive {
        Below::alive(self, cx)
    }
}

/// What says a socket polled for input is gone.
fn dead_events() -> Events {
    Events::ERR | Events::HUP | Events::PRI | Events::NVAL
}

/// What a poll of the socket for input says of the connection: a failed
/// poll, an error, a hang-up, urgent data or a bad descriptor is dead;
/// nothing at all is alive; anything else is input pending
/// (`cf_socket_conn_is_alive`).
fn alive_of(revents: io::Result<Events>) -> Alive {
    let dead = dead_events();
    match revents {
        Err(_) => Alive::Dead,
        Ok(r) if r.is_empty() => Alive::Alive {
            input_pending: false,
        },
        Ok(r) if r.intersects(dead) => Alive::Dead,
        Ok(_) => Alive::Alive {
            input_pending: true,
        },
    }
}

/// A stream's layers that work on its bytes, bottom first. Empty, it
/// allocates nothing; it is held by one pointer, as the first layer,
/// TLS's, is rare.
#[derive(Debug, Default)]
pub(crate) struct LayerStack {
    #[expect(clippy::box_collection, reason = "one pointer in every connection")]
    layers: Option<Box<Vec<Box<dyn Layer>>>>,
}

impl LayerStack {
    /// The stack over `socket`, from its top; the socket's sends and
    /// receives traced as `traced`, if given.
    pub(crate) fn over<'a>(
        &'a mut self,
        socket: &'a dyn Socket,
        traced: Option<Component>,
        kept: Option<&'a SocketKept>,
    ) -> Below<'a> {
        Below {
            layers: self
                .layers
                .as_deref_mut()
                .map_or(&mut [], Vec::as_mut_slice),
            socket,
            traced,
            kept,
        }
    }

    /// Whether it has no layer.
    pub(crate) fn is_empty(&self) -> bool {
        self.layers.as_deref().is_none_or(Vec::is_empty)
    }

    /// Put `layer` on top.
    pub(crate) fn push(&mut self, layer: Box<dyn Layer>) -> Result<(), OutOfMemory> {
        let layers = match &mut self.layers {
            Some(layers) => layers,
            None => self.layers.insert(try_box(Vec::new())?),
        };
        layers.try_push(layer)
    }

    /// Move the top layer's handshake on over the layers below it and
    /// `socket`, as the setup adds and connects one filter at a time;
    /// with no layer, there is none to make.
    pub(crate) fn connect(
        &mut self,
        socket: &dyn Socket,
        cx: &mut dyn LayerCx,
        traced: Option<Component>,
        kept: Option<&SocketKept>,
    ) -> Result<Handshake, ErrorKind> {
        let below = self.over(socket, traced, kept);
        match below.layers.split_last_mut() {
            Some((top, layers)) => top.connect(cx, Below { layers, ..below }),
            None => Ok(Handshake::Done),
        }
    }

    /// What the transfer is to wait for, given what it wants, each layer
    /// adjusting it from the top down (`Curl_conn_cf_adjust_pollset`).
    pub(crate) fn adjust_pollset(&self, wanted: Events) -> Events {
        self.layers
            .iter()
            .flat_map(|l| l.iter())
            .rev()
            .fold(wanted, |wanted, layer| layer.adjust_pollset(wanted))
    }

    /// Whether its layers can serve another request: one that cannot
    /// spends the connection.
    pub(crate) fn reuse(&self) -> Reuse {
        let mut layers = self.layers.iter().flat_map(|l| l.iter());
        match layers.any(|layer| layer.reuse() == Reuse::Spent) {
            true => Reuse::Spent,
            false => Reuse::Fit,
        }
    }

    /// The answer of the topmost layer that answers `q`.
    pub(crate) fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>> {
        self.layers
            .iter()
            .flat_map(|l| l.iter())
            .rev()
            .find_map(|layer| layer.query(q))
    }

    /// The channel binding of the origin's TLS, if a layer is it.
    pub(crate) fn channel_binding(
        &self,
        notes: &mut dyn crate::tls::BindingNotes,
    ) -> Option<Result<Option<Vec<u8>>, ErrorKind>> {
        self.layers
            .iter()
            .flat_map(|l| l.iter())
            .rev()
            .find_map(|layer| layer.channel_binding(notes))
    }

    /// The latest session of the origin's TLS, if a layer is it and keeps
    /// a copy.
    pub(crate) fn latest_session(&self) -> Option<&crate::tls::TlsTicket> {
        self.layers
            .iter()
            .flat_map(|l| l.iter())
            .rev()
            .find_map(|layer| layer.latest_session())
    }

    /// Move the goodbye of the origin's TLS on over `socket`, as
    /// `goodbye` says, and take its layer off once it is over or failed,
    /// the bytes above it then going to the socket in clear
    /// (`Curl_ssl_cfilter_remove`); with no such layer, there is nothing
    /// to clear.
    pub(crate) fn clear_tls(
        &mut self,
        socket: &dyn Socket,
        cx: &mut dyn LayerCx,
        traced: Option<Component>,
        kept: Option<&SocketKept>,
        goodbye: crate::tls::Goodbye,
    ) -> Result<Parting, ErrorKind> {
        let Some(layers) = self.layers.as_deref_mut() else {
            return Ok(Parting::Done);
        };
        for at in (0..layers.len()).rev() {
            let (below, top) = layers.split_at_mut(at);
            let below = Below {
                layers: below,
                socket,
                traced,
                kept,
            };
            let Some(r) = top[0].clear_tls(cx, below, goodbye) else {
                continue;
            };
            if matches!(r, Ok(Parting::Done) | Err(_)) {
                drop(layers.remove(at));
            }
            return r;
        }
        Ok(Parting::Done)
    }

    /// Shut its layers down over `socket` from the top, past the `shut`
    /// done already, counting each that finishes: a layer starts once the
    /// one above is done (`Curl_cshutdn_try_once_idx`). The socket's sends
    /// and receives are traced as `traced`, as those of a transfer are.
    /// The filters of `chain` between them that only pass the bytes have
    /// nothing to do, and are said to be done with the layer above.
    pub(crate) fn shutdown(
        &mut self,
        socket: &dyn Socket,
        kept: Option<&SocketKept>,
        traced: Component,
        cx: &mut dyn LayerCx,
        chain: Option<&super::chain::Chain>,
        shut: &mut ShutLayers,
    ) -> Result<Parting, ErrorKind> {
        let layers = self
            .layers
            .as_deref_mut()
            .map_or(&mut [][..], Vec::as_mut_slice);
        let passed = |cx: &mut dyn LayerCx, left: usize| {
            for filter in chain.iter().flat_map(|c| c.passing_over(left)) {
                cx.of(filter, format_args!("shut down successfully"));
            }
        };
        if !std::mem::replace(&mut shut.begun, true) {
            passed(cx, layers.len());
        }
        while shut.done < layers.len() {
            let (below, top) = layers.split_at_mut(layers.len() - 1 - shut.done);
            let below = Below {
                layers: below,
                socket,
                traced: Some(traced),
                kept,
            };
            // Each layer's end said in its name (`Curl_cshutdn_try_once_idx`).
            let filter = top[0].filter();
            let said = |cx: &mut dyn LayerCx, line: fmt::Arguments<'_>| {
                if let Some(filter) = filter {
                    cx.of(filter, line);
                }
            };
            match top[0].shutdown(cx, below) {
                Ok(waits @ (Parting::Waiting | Parting::Again)) => {
                    said(cx, format_args!("shut down not done yet"));
                    return Ok(waits);
                }
                Ok(Parting::Done) => said(cx, format_args!("shut down successfully")),
                Err(kind) => {
                    let code = kind.number();
                    said(cx, format_args!("shut down failed with {code}"));
                    return Err(kind);
                }
            }
            shut.done += 1;
            passed(cx, layers.len() - shut.done);
        }
        Ok(Parting::Done)
    }

    /// What the layers not shut down yet wait on, `shut` from the top
    /// being done: each says, from the top, with what the session above
    /// wants, `above`, to start from; a layer shut down says nothing
    /// (`Curl_conn_cf_adjust_pollset`).
    pub(crate) fn shutdown_pollset(&self, shut: usize, above: Events) -> Events {
        self.layers
            .iter()
            .flat_map(|l| l.iter())
            .rev()
            .skip(shut)
            .fold(above, |wanted, layer| layer.adjust_pollset(wanted))
    }

    /// Say, as `shutdown_pollset` asks them, what the layers not shut
    /// down yet put in for socket `fd`, as C's filters trace it.
    pub(crate) fn say_shutdown_pollset(
        &self,
        shut: usize,
        fd: super::io::RawSocket,
        cx: &mut dyn LayerCx,
    ) {
        for layer in self.layers.iter().flat_map(|l| l.iter()).rev().skip(shut) {
            if let (Some(events), Some(filter)) = (layer.pollset_said(), layer.filter()) {
                let way = if events.contains(Events::OUT) {
                    "POLLOUT"
                } else {
                    "POLLIN"
                };
                cx.of(filter, format_args!("adjust_pollset, {way} fd={fd}"));
            }
        }
    }
}

/// How a connection's `Lingering` layer shuts down.
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linger {
    /// It waits this many tries, then is done.
    Passes(u32),
    /// It waits until its peer sends something or closes.
    UntilPeer,
}

/// A layer whose shutdown waits, as TLS's does for the peer's
/// close_notify: what arms a closing connection before TLS can. It passes
/// the bytes, and while it shuts down waits to read and sends nothing.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
pub(crate) struct Lingering {
    how: Linger,
    shutting: bool,
}

#[cfg(any(test, feature = "test-util"))]
impl Lingering {
    pub(crate) fn boxed(how: Linger) -> Result<Box<dyn Layer>, OutOfMemory> {
        Ok(try_box(Lingering {
            how,
            shutting: false,
        })?)
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Part<Below<'_>> for Lingering {
    fn adjust_pollset(&self, wanted: Events) -> Events {
        if self.shutting {
            wanted | Events::IN
        } else {
            wanted
        }
    }

    fn shutdown(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> Result<Parting, ErrorKind> {
        self.shutting = true;
        match &mut self.how {
            Linger::Passes(0) => Ok(Parting::Done),
            Linger::Passes(n) => {
                *n -= 1;
                Ok(Parting::Waiting)
            }
            Linger::UntilPeer => match below.recv(cx, &mut [0u8; 64]) {
                Ok(Recv::WouldBlock) => Ok(Parting::Waiting),
                Ok(Recv::Data(_) | Recv::Eof) => Ok(Parting::Done),
                Err(_) => Err(ErrorKind::RecvError),
            },
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Layer for Lingering {
    fn reuse(&self) -> Reuse {
        Reuse::Fit
    }

    fn recv(&mut self, cx: &mut dyn LayerCx, below: Below<'_>, buf: &mut [u8]) -> io::Result<Recv> {
        below.recv(cx, buf)
    }

    /// Nothing more goes once it shuts down, as nothing goes over TLS
    /// after its close_notify.
    fn send(&mut self, cx: &mut dyn LayerCx, below: Below<'_>, bytes: &[u8]) -> io::Result<Sent> {
        if self.shutting {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        below.send(cx, bytes)
    }
}

/// How far the shutdown of a stream's layers got.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ShutLayers {
    /// Its layers already shut down, counted from the top: the shutdown
    /// goes down the stack, a layer's starting once the one above is done
    /// (`Curl_cshutdn_try_once_idx`).
    pub(crate) done: usize,
    /// It was tried: what passes the bytes above all the layers is done.
    begun: bool,
}

/// Layers for the tests of what the stack asks of its layers.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Passes the bytes, and asks to write whenever the transfer waits,
    /// as TLS does with bytes to flush.
    #[derive(Debug)]
    pub(crate) struct WantsOut;

    pub(crate) fn wants_out() -> Box<dyn Layer> {
        try_box(WantsOut).unwrap()
    }

    impl Part<Below<'_>> for WantsOut {
        fn adjust_pollset(&self, wanted: Events) -> Events {
            wanted | Events::OUT
        }
    }

    impl Layer for WantsOut {
        fn reuse(&self) -> Reuse {
            Reuse::Fit
        }

        fn recv(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            buf: &mut [u8],
        ) -> io::Result<Recv> {
            below.recv(cx, buf)
        }

        fn send(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            bytes: &[u8],
        ) -> io::Result<Sent> {
            below.send(cx, bytes)
        }
    }

    /// Passes the bytes, counts the times it is asked what to wait for,
    /// and asks to read then, as unit2606's filter does.
    #[derive(Debug)]
    pub(crate) struct Asked(pub(crate) std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl Part<Below<'_>> for Asked {
        fn adjust_pollset(&self, wanted: Events) -> Events {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            wanted | Events::IN
        }
    }

    impl Layer for Asked {
        fn reuse(&self) -> Reuse {
            Reuse::Fit
        }

        fn recv(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            buf: &mut [u8],
        ) -> io::Result<Recv> {
            below.recv(cx, buf)
        }

        fn send(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            bytes: &[u8],
        ) -> io::Result<Sent> {
            below.send(cx, bytes)
        }
    }

    /// Passes the bytes, and says it failed with `0` and can serve no
    /// request again, as a handshake put off for early data that failed
    /// says.
    #[derive(Debug)]
    pub(crate) struct Failed(pub(crate) ErrorKind);

    impl Part<Below<'_>> for Failed {
        fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>> {
            match q {
                LayerQuery::Failure => Some(LayerAnswer::Failure(self.0)),
                _ => None,
            }
        }
    }

    impl Layer for Failed {
        fn reuse(&self) -> Reuse {
            Reuse::Spent
        }

        fn recv(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            buf: &mut [u8],
        ) -> io::Result<Recv> {
            below.recv(cx, buf)
        }

        fn send(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            bytes: &[u8],
        ) -> io::Result<Sent> {
            below.send(cx, bytes)
        }
    }

    /// Makes the letters it passes upper case, both ways.
    #[derive(Debug)]
    pub(crate) struct Upper;

    pub(crate) fn upper() -> Box<dyn Layer> {
        try_box(Upper).unwrap()
    }

    impl Part<Below<'_>> for Upper {}

    impl Layer for Upper {
        fn reuse(&self) -> Reuse {
            Reuse::Fit
        }

        fn recv(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            buf: &mut [u8],
        ) -> io::Result<Recv> {
            let got = below.recv(cx, buf)?;
            if let Recv::Data(n) = got {
                buf[..n.get()].make_ascii_uppercase();
            }
            Ok(got)
        }

        fn send(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            bytes: &[u8],
        ) -> io::Result<Sent> {
            let mut upper = [0u8; 4096];
            let n = bytes.len().min(upper.len());
            upper[..n].copy_from_slice(&bytes[..n]);
            upper[..n].make_ascii_uppercase();
            below.send(cx, &upper[..n])
        }
    }

    /// Reads what is below, and gives it only at the next read: the read
    /// that took it would block, as TLS's may with a record half read.
    #[derive(Debug, Default)]
    pub(crate) struct Holdback {
        held: Vec<u8>,
    }

    pub(crate) fn holdback() -> Box<dyn Layer> {
        try_box(Holdback::default()).unwrap()
    }

    impl Part<Below<'_>> for Holdback {
        fn data_pending(&self, below: Below<'_>) -> bool {
            !self.held.is_empty() || below.data_pending()
        }
    }

    impl Layer for Holdback {
        fn reuse(&self) -> Reuse {
            Reuse::Fit
        }

        fn recv(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            buf: &mut [u8],
        ) -> io::Result<Recv> {
            if let Some(n) = std::num::NonZeroUsize::new(self.held.len().min(buf.len())) {
                buf[..n.get()].copy_from_slice(&self.held[..n.get()]);
                self.held.drain(..n.get());
                return Ok(Recv::Data(n));
            }
            let got = below.recv(cx, buf)?;
            match got {
                Recv::Data(n) => {
                    self.held.try_extend_from_slice(&buf[..n.get()]).unwrap();
                    Ok(Recv::WouldBlock)
                }
                Recv::Eof | Recv::WouldBlock => Ok(got),
            }
        }

        fn send(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            bytes: &[u8],
        ) -> io::Result<Sent> {
            below.send(cx, bytes)
        }
    }

    /// A layer that says it always has more to give, as TLS does under a
    /// peer that sends faster than it is read.
    #[derive(Debug)]
    struct Brimming;

    pub(crate) fn brimming() -> Box<dyn Layer> {
        try_box(Brimming).unwrap()
    }

    impl Part<Below<'_>> for Brimming {
        fn data_pending(&self, _: Below<'_>) -> bool {
            true
        }
    }

    impl Layer for Brimming {
        fn reuse(&self) -> Reuse {
            Reuse::Fit
        }

        fn recv(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            buf: &mut [u8],
        ) -> io::Result<Recv> {
            below.recv(cx, buf)
        }

        fn send(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            bytes: &[u8],
        ) -> io::Result<Sent> {
            below.send(cx, bytes)
        }
    }

    /// A `Holdback` holding `bytes` already.
    pub(crate) fn holding(bytes: &[u8]) -> Box<dyn Layer> {
        try_box(Holdback {
            held: bytes.to_vec(),
        })
        .unwrap()
    }

    /// Passes the bytes, and says the connection is dead.
    #[derive(Debug)]
    pub(crate) struct Dying;

    pub(crate) fn dying() -> Box<dyn Layer> {
        try_box(Dying).unwrap()
    }

    impl Part<Below<'_>> for Dying {
        fn is_alive(&mut self, _: &mut dyn LayerCx, _: Below<'_>) -> Alive {
            Alive::Dead
        }
    }

    impl Layer for Dying {
        fn reuse(&self) -> Reuse {
            Reuse::Fit
        }

        fn recv(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            buf: &mut [u8],
        ) -> io::Result<Recv> {
            below.recv(cx, buf)
        }

        fn send(
            &mut self,
            cx: &mut dyn LayerCx,
            below: Below<'_>,
            bytes: &[u8],
        ) -> io::Result<Sent> {
            below.send(cx, bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{holdback, holding, upper};
    use super::*;
    use crate::conn::io::{Conversation, FakeNet, Peer};
    use crate::time::{Clock as _, ManualClock};

    /// A socket of the fake network's to a peer that does as `peer` says,
    /// holding `talk` if it accepts.
    fn socket(peer: Peer, talk: &Conversation) -> (Box<dyn Socket>, Silent) {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock.clone())
            .with_peer(at, peer)
            .with_conversation(at, talk.clone());
        (crate::conn::io::dial(&mut net, at), Silent(clock.now()))
    }

    /// The socket at the bottom is polled as `cf_socket_conn_is_alive`
    /// polls it: nothing is alive; something to read alone is input
    /// pending; an error or a hang-up is dead, whatever else is there.
    #[test]
    fn the_socket_says_whether_the_connection_is_alive() {
        let talk = Conversation::replies(&[b"x"], false).per_send();
        let (s, mut cx) = socket(Peer::Accepts, &talk);
        let below = || Below {
            layers: &mut [],
            socket: &*s,
            traced: None,
            kept: None,
        };
        assert_eq!(
            below().alive(&mut cx),
            Alive::Alive {
                input_pending: false
            }
        );
        below().send(&mut cx, b"hello").unwrap();
        assert_eq!(
            below().alive(&mut cx),
            Alive::Alive {
                input_pending: true
            }
        );
        let (refused, mut cx) = socket(Peer::Refuses, &talk);
        let below = || Below {
            layers: &mut [],
            socket: &*refused,
            traced: None,
            kept: None,
        };
        assert!(matches!(below().alive(&mut cx), Alive::Alive { .. }));
        assert_eq!(below().alive(&mut cx), Alive::Dead, "its refusal came");
    }

    /// A socket that is ready for `0` now, and polls as nothing else.
    #[derive(Debug)]
    struct Ready(Events);

    impl Socket for Ready {
        fn key(&self) -> crate::conn::io::SocketKey {
            crate::conn::io::SocketKey::new(3)
        }
        fn readiness(&self) -> crate::conn::io::Readiness<'_> {
            crate::conn::io::Readiness::Known {
                now: self.0,
                later: None,
            }
        }
        fn take_error(&self) -> io::Result<Option<io::Error>> {
            unreachable!()
        }
        fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
            unreachable!()
        }
        fn set(&self, _: crate::conn::io::SocketOption) -> io::Result<()> {
            unreachable!()
        }
        fn set_nonblocking(&self) -> io::Result<()> {
            unreachable!()
        }
        fn bind(&self, _: std::net::SocketAddr) -> io::Result<()> {
            unreachable!()
        }
        #[cfg(target_os = "linux")]
        fn bind_to_device(&self, _: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn connect(&self, _: &crate::conn::io::Remote) -> io::Result<crate::conn::io::Connect> {
            unreachable!()
        }
        fn recv(&self, _: &mut [u8]) -> io::Result<Recv> {
            unreachable!()
        }
        fn send(&self, _: &[u8]) -> io::Result<Sent> {
            unreachable!()
        }
        fn release(self: Box<Self>) -> crate::conn::io::SocketKey {
            unreachable!()
        }
    }

    /// The health check asks for urgent and priority data as well as
    /// normal data, as C's does: urgent data, as TCP's out-of-band byte,
    /// is dead; priority band data alone, or normal data said both ways,
    /// is input pending (`cf_socket_conn_is_alive`).
    #[test]
    fn urgent_data_is_dead_and_any_other_input_pending() {
        let alive = |ready: Events| {
            let s = Ready(ready);
            let below = Below {
                layers: &mut [],
                socket: &s,
                traced: None,
                kept: None,
            };
            below.alive(&mut Silent(ManualClock::new().unwrap().now()))
        };
        let pending = Alive::Alive {
            input_pending: true,
        };
        assert_eq!(alive(Events::PRI), Alive::Dead);
        assert_eq!(alive(Events::IN | Events::PRI), Alive::Dead);
        assert_eq!(alive(Events::RDBAND), pending);
        assert_eq!(alive(Events::IN | Events::RDNORM), pending);
        assert_eq!(alive(Events::RDNORM), pending);
        assert_eq!(alive(Events::IN | Events::HUP), Alive::Dead);
        assert_eq!(alive(Events::NVAL), Alive::Dead);
        // Ready only to send is asked nothing of.
        assert_eq!(
            alive(Events::OUT),
            Alive::Alive {
                input_pending: false
            }
        );
        assert_eq!(alive_of(Err(io::ErrorKind::Other.into())), Alive::Dead);
    }

    /// A real socket with bytes to read is input pending: the kernel says
    /// `IN` and `RDNORM` together once both are asked.
    #[test]
    fn a_real_socket_with_bytes_to_read_is_input_pending() {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let socket = curl_os::net::open(at, curl_os::net::Protocol::Tcp, true).unwrap();
        socket.connect(at).unwrap();
        let (mut peer, _) = crate::test_server::accept(&listener);
        let below = || Below {
            layers: &mut [],
            socket: &socket,
            traced: None,
            kept: None,
        };
        let mut cx = Silent(ManualClock::new().unwrap().now());
        assert_eq!(
            below().alive(&mut cx),
            Alive::Alive {
                input_pending: false
            }
        );
        peer.write_all(b"x").unwrap();
        // Linux's loopback delivers before the write returns; macOS's may
        // deliver a moment later. The poll itself is at once.
        let pending = Alive::Alive {
            input_pending: true,
        };
        let mut seen = below().alive(&mut cx);
        for _ in 0..100 {
            if seen == pending {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            seen = below().alive(&mut cx);
        }
        assert_eq!(seen, pending);
    }

    /// A layer that keeps the defaults passes the question below: the
    /// pollset as it is wanted, and data pending as the layers below hold
    /// it.
    #[test]
    fn a_layer_s_defaults_ask_below() {
        let talk = Conversation::replies(&[], false);
        let (s, _) = socket(Peer::Accepts, &talk);
        assert_eq!(upper().adjust_pollset(Events::IN), Events::IN);
        let mut holds = [holding(b"x"), upper()];
        let below = Below {
            layers: &mut holds,
            socket: &*s,
            traced: None,
            kept: None,
        };
        assert!(below.data_pending());
        let mut empty = [holdback(), upper()];
        let below = Below {
            layers: &mut empty,
            socket: &*s,
            traced: None,
            kept: None,
        };
        assert!(!below.data_pending());
    }

    /// A context noting the lines said in a filter's name.
    #[derive(Default)]
    struct Lines(Vec<String>);

    impl LayerCx for Lines {
        fn now(&self) -> Instant {
            ManualClock::new().unwrap().now()
        }

        fn trace(&mut self) -> Option<&mut dyn Trace> {
            Some(self)
        }

        fn failures(&mut self) -> Option<&mut dyn Failures> {
            None
        }

        fn transfer(&mut self) -> Option<&mut dyn ForTransfer> {
            None
        }

        fn tls_sessions(&mut self) -> Option<&mut dyn TlsSessions> {
            None
        }

        fn early_data(&mut self) -> Option<&mut dyn EarlyData> {
            None
        }

        fn quic_timer(&mut self) -> Option<&mut dyn QuicTimer> {
            None
        }

        fn h3_event(
            &mut self,
            _stream: crate::http3::StreamId,
            _event: &crate::http3::StreamEvent<'_>,
        ) -> crate::http3::Heard {
            crate::http3::Heard::Fine
        }

        fn recv_room(&mut self) -> Option<&mut crate::conn::quic::RecvRoom> {
            None
        }

        fn recv_buf(&mut self) -> Option<&mut crate::conn::buf::XferBuf> {
            None
        }
    }

    impl Trace for Lines {
        fn line(&mut self, component: Component, line: fmt::Arguments<'_>) {
            self.0.push(format!("[{}] {line}", component.name()));
        }
        fn line_with(&mut self, _: Component, _: &[&[u8]]) {
            unreachable!("the socket's lines are text")
        }
        fn info_line(&mut self, _: fmt::Arguments<'_>) {}
        fn info_line_with(&mut self, _: &[&[u8]]) {}
        fn says_info(&self) -> bool {
            false
        }
        fn traces(&self, _: Component) -> bool {
            true
        }
    }

    /// The knobs `given` sets, the rest none.
    fn knobs(given: crate::conn::knobs::GivenKnobs<'_>) -> SocketKnobs {
        SocketKnobs::from_given(given)
    }

    /// A socket's receive the debug build's RBLOCK blocks answers it
    /// would block without reading, said alone in the filter's name, and
    /// is not a byte heard; over UDP the knob leaves it be.
    #[test]
    fn rblock_blocks_a_receive_before_the_socket() {
        let given = crate::conn::knobs::GivenKnobs {
            rblock: Some(b"100"),
            ..Default::default()
        };
        let talk = Conversation::new(b"0123456789", false).greeting();
        let (s, _) = socket(Peer::Accepts, &talk);
        let kept = SocketKept::new(Component::Tcp, knobs(given));
        let mut cx = Lines::default();
        let below = Below {
            layers: &mut [],
            socket: &*s,
            traced: Some(Component::Tcp),
            kept: Some(&kept),
        };
        let mut buf = [0u8; 16];
        assert_eq!(below.recv(&mut cx, &mut buf).unwrap(), Recv::WouldBlock);
        assert_eq!(cx.0, ["[TCP] recv(len=16) SIMULATE EWOULDBLOCK"]);
        assert_eq!(talk.reads().0, 0, "the socket was not read");
        assert!(!kept.heard.get());
        let udp = SocketKept::new(Component::Udp, knobs(given));
        let below = Below {
            layers: &mut [],
            socket: &*s,
            traced: None,
            kept: Some(&udp),
        };
        assert!(matches!(below.recv(&mut cx, &mut buf), Ok(Recv::Data(_))));
    }

    /// RMAX holds a receive to its size, said first, then the receive
    /// said at that size, as C says it.
    #[test]
    fn rmax_holds_a_receive_to_its_size() {
        let given = crate::conn::knobs::GivenKnobs {
            rmax: Some(b"4"),
            ..Default::default()
        };
        let talk = Conversation::new(b"0123456789", false).greeting();
        let (s, _) = socket(Peer::Accepts, &talk);
        let kept = SocketKept::new(Component::Tcp, knobs(given));
        let mut cx = Lines::default();
        let below = Below {
            layers: &mut [],
            socket: &*s,
            traced: Some(Component::Tcp),
            kept: Some(&kept),
        };
        let mut buf = [0u8; 16];
        let got = below.recv(&mut cx, &mut buf).unwrap();
        assert_eq!(got, Recv::Data(std::num::NonZeroUsize::new(4).unwrap()));
        assert_eq!(&buf[..4], b"0123");
        assert_eq!(
            cx.0,
            [
                "[TCP] recv(len=16) SIMULATE max read of 4 bytes",
                "[TCP] recv(len=4) -> 0, 4",
            ]
        );
        assert_eq!(talk.reads(), (1, 4));
    }

    /// WPARTIAL cuts a send to its share, said first, then the send said
    /// at the length it was asked; WBLOCK blocks a send before the
    /// socket, said alone, UDP's too.
    #[test]
    fn wpartial_and_wblock_shape_a_send() {
        let given = crate::conn::knobs::GivenKnobs {
            wpartial: Some(b"50"),
            ..Default::default()
        };
        let talk = Conversation::new(b"", false);
        let (s, _) = socket(Peer::Accepts, &talk);
        let kept = SocketKept::new(Component::Unix, knobs(given));
        let mut cx = Lines::default();
        let below = Below {
            layers: &mut [],
            socket: &*s,
            traced: Some(Component::Unix),
            kept: Some(&kept),
        };
        let sent = below.send(&mut cx, b"0123456789abcdefghij").unwrap();
        assert_eq!(sent, Sent::Bytes(std::num::NonZeroUsize::new(10).unwrap()));
        assert_eq!(talk.received(), b"0123456789");
        assert_eq!(
            cx.0,
            [
                "[UNIX] send(len=20) SIMULATE partial write of 10 bytes",
                "[UNIX] send(len=20) -> 0, 10",
            ]
        );
        let given = crate::conn::knobs::GivenKnobs {
            wblock: Some(b"100"),
            ..Default::default()
        };
        for filter in [Component::Tcp, Component::Udp] {
            let kept = SocketKept::new(filter, knobs(given));
            let mut cx = Lines::default();
            let below = Below {
                layers: &mut [],
                socket: &*s,
                traced: Some(filter),
                kept: Some(&kept),
            };
            assert_eq!(below.send(&mut cx, b"abc").unwrap(), Sent::WouldBlock);
            let name = filter.name();
            assert_eq!(cx.0, [format!("[{name}] send(len=3) SIMULATE EWOULDBLOCK")]);
        }
        assert_eq!(talk.received(), b"0123456789", "nothing more went");
    }
}
