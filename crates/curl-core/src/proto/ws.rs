//! WebSocket over HTTP/1.1 (`lib/ws.c`): what a connection that switched
//! to it keeps (`struct websocket`), its frames encoded and sent, and
//! received and decoded, for a transfer that delivers them to its write
//! handler or for the application to send and receive itself once its
//! transfer only connected (`CURLOPT_CONNECT_ONLY` 2).
//!
//! It does no I/O of its own: what it sends goes through a [`Wire`],
//! what it receives comes in through its buffers, and what it says
//! through a [`Said`].

pub(crate) mod frame;
pub(crate) mod sendbuf;
#[cfg(test)]
mod tests;

use std::fmt;

use curl_alloc::OutOfMemory;

use crate::bufq::ChunkQueue;
use crate::error::ErrorKind;
use crate::lent::Lent;
use crate::ws::{
    Asked, AskedFrame, Frame, FrameKind, FrameLen, FrameType, SendFlags, Sent, Started,
};
use frame::{ControlLen, Decoder, Encoder, MAX_CONTROL, Passed, Take};
use sendbuf::{Mark, SendBuf};

/// The size of a WebSocket buffer's chunks (`WS_CHUNK_SIZE`), and how
/// many make one full (`WS_CHUNK_COUNT`).
pub(crate) const CHUNK_SIZE: usize = 65535;
const CHUNK_COUNT: usize = 2;

/// What a WebSocket says as it works: its own trace's lines
/// (`CURL_TRC_WS`), a verbose transfer's (`infof`), and why it failed
/// (`failf`).
pub(crate) trait Said {
    /// Whether `ws` says anything, asked before a line that costs more
    /// to put together than the asking.
    fn says_ws(&self) -> bool {
        true
    }
    fn ws(&mut self, args: fmt::Arguments<'_>);
    fn info(&mut self, args: fmt::Arguments<'_>);
    /// `kind`, its reason kept and traced.
    fn fail(&mut self, kind: ErrorKind, args: fmt::Arguments<'_>) -> ErrorKind;
}

/// Why a WebSocket step stopped short: nothing more for now
/// (`CURLE_AGAIN`), or a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Again,
    Failed(ErrorKind),
}

impl From<ErrorKind> for Stop {
    fn from(kind: ErrorKind) -> Stop {
        Stop::Failed(kind)
    }
}

/// What a WebSocket's frames go out on, and what masks them.
pub(crate) trait Wire: Said {
    /// Random bytes into `out` (`Curl_rand`).
    fn random(&mut self, out: &mut [u8]) -> Result<(), ErrorKind>;

    /// Send what the connection takes of `bytes` now: how much, none
    /// for now (`Curl_xfer_send`, or `Curl_senddata` once the transfer
    /// only connected).
    fn send(&mut self, bytes: &[u8]) -> Result<usize, ErrorKind>;

    /// Send all of `bytes`, waiting for the connection to take it, as a
    /// callback that sends is not expected to cope with a part sent
    /// (`ws_send_raw_blocking`).
    fn send_all(&mut self, bytes: &[u8]) -> Result<(), ErrorKind>;

    /// Receive into `buf` what the connection has now (`Curl_easy_recv`):
    /// how much, none at its end; `None` if nothing came yet.
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ErrorKind>;
}

/// The control frame waiting to go, a pong of the payload it answers
/// (`ws_cntrl_frame`): C keeps only the last.
#[derive(Clone, Copy, Debug)]
struct Pong {
    payload: [u8; MAX_CONTROL],
    len: u8,
}

/// What the debug test build changes of a WebSocket, from its
/// environment: the size of its buffers' chunks (`CURL_WS_CHUNK_SIZE`),
/// read as the connection switches; a send that blocks after so many
/// bytes (`CURL_WS_CHUNK_EAGAIN`), read at each flush, and the frames
/// left unmasked (`CURL_WS_FORCE_ZERO_MASK`), read as each frame starts,
/// as C reads them.
#[derive(Clone, Copy, Debug)]
struct Debugging {
    chunk: usize,
    /// A send's limit a unit test sets in place of the environment's.
    #[cfg(test)]
    chunk_eagain: Option<usize>,
    /// Frames left unmasked, as a unit test says in place of the
    /// environment.
    #[cfg(test)]
    zero_mask: Option<bool>,
}

impl Debugging {
    fn from_env() -> Debugging {
        let mut d = Debugging {
            chunk: CHUNK_SIZE,
            #[cfg(test)]
            chunk_eagain: None,
            #[cfg(test)]
            zero_mask: None,
        };
        if cfg!(feature = "debug-hooks")
            && let Some(n) = debug_number(b"CURL_WS_CHUNK_SIZE")
        {
            d.chunk = n;
        }
        d
    }

    /// Whether the debug test build leaves the frame starting now
    /// unmasked, as the environment says now (`CURL_WS_FORCE_ZERO_MASK`,
    /// read by each `ws_enc_add_frame`).
    fn zero_mask(&self) -> bool {
        #[cfg(test)]
        if let Some(zero) = self.zero_mask {
            return zero;
        }
        cfg!(feature = "debug-hooks") && curl_os::env::is_set(b"CURL_WS_FORCE_ZERO_MASK")
    }

    /// How many bytes the debug test build lets a send take before it
    /// blocks, none if it does not, as the environment says now
    /// (`CURL_WS_CHUNK_EAGAIN`, read by each `ws_flush`).
    fn chunk_eagain(&self) -> usize {
        #[cfg(test)]
        if let Some(n) = self.chunk_eagain {
            return n;
        }
        if cfg!(feature = "debug-hooks") {
            debug_number(b"CURL_WS_CHUNK_EAGAIN").unwrap_or(0)
        } else {
            0
        }
    }
}

/// The debug test build's size the environment variable `name` gives,
/// if it gives one.
fn debug_number(name: &[u8]) -> Option<usize> {
    let mut buf = [0u8; 32];
    let given = match curl_os::env::var_into(name, &mut buf) {
        curl_os::env::Var::Unset => return None,
        curl_os::env::Var::Value(given) => given,
        // C reads the number the whole value starts with; the one its
        // first 32 bytes start with differs only where zeros lead it
        // past them.
        curl_os::env::Var::TooLong { cut } => cut,
    };
    curl_number(given, DEBUG_MAX)
}

/// The most the debug test build's sizes may be, a MiB (C's
/// `curlx_str_number` limit for them).
const DEBUG_MAX: usize = 1024 * 1024;

/// The decimal number `text` starts with, if it does and is no more than
/// `max` (`curlx_str_number`).
fn curl_number(text: &[u8], max: usize) -> Option<usize> {
    let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let mut n: usize = 0;
    for &d in &text[..digits] {
        n = n.checked_mul(10)?.checked_add(usize::from(d - b'0'))?;
        if n > max {
            return None;
        }
    }
    Some(n)
}

/// A WebSocket on its connection (`struct websocket`).
#[derive(Debug)]
pub(crate) struct WsConn {
    /// Out while the transfer's writer decodes with it, its handler
    /// called meanwhile.
    pub(crate) dec: Lent<Decoder>,
    pub(crate) enc: Encoder,
    /// What came from the server and is not decoded yet, for the
    /// application's receives (`recvbuf`).
    pub(crate) recvbuf: ChunkQueue,
    /// What is encoded and not yet sent (`sendbuf`).
    sendbuf: SendBuf,
    /// Of what is in `sendbuf`, the application's payload, not yet said
    /// to have gone (`sendbuf_payload`).
    sendbuf_payload: usize,
    /// Where the data frame's bytes queued so far end in `sendbuf`
    /// (`data_end`): control frames may sit before or after them.
    data_end: Mark,
    /// The application's send started a frame and has not been told it
    /// went (`send_unreported`).
    send_unreported: bool,
    /// Where the last automatic control frame queued ends in `sendbuf`
    /// (`control_end`).
    control_end: Mark,
    /// The frame the bytes last received are of (`recvframe`).
    meta: Option<Frame>,
    pending: Option<Pong>,
    ping: Pings,
    /// The transfer's upload is sent as frames through its reader
    /// (`using_reader`), which sends what is encoded.
    pub(crate) using_reader: bool,
    /// Why a receive could not decode what came: every later one fails
    /// the same, as what follows starts inside a frame (`recv_result`).
    undecodable: Option<ErrorKind>,
    debugging: Debugging,
}

impl WsConn {
    /// A WebSocket, as a connection switches to it (`Curl_ws_accept`).
    pub(crate) fn new(said: &mut dyn Said) -> Result<Box<WsConn>, OutOfMemory> {
        let debugging = Debugging::from_env();
        let chunk = debugging.chunk;
        said.ws(format_args!("WS, using chunk size {chunk}"));
        curl_alloc::try_box(WsConn {
            dec: Lent::new(Decoder::new()),
            enc: Encoder::default(),
            recvbuf: ChunkQueue::new(chunk, CHUNK_COUNT),
            sendbuf: SendBuf::new(chunk, CHUNK_COUNT),
            sendbuf_payload: 0,
            data_end: Mark::default(),
            send_unreported: false,
            control_end: Mark::default(),
            meta: None,
            pending: None,
            ping: Pings::default(),
            using_reader: false,
            undecodable: None,
            debugging,
        })
    }

    /// The server's CLOSE was read whole and nothing waits to be sent
    /// either way, a pong or the encoder's own: what the transfer
    /// receives is over (`ws_cw_write`'s "stop receiving").
    pub(crate) fn closed_quiet(&self) -> bool {
        self.dec.get().is_some_and(|dec| dec.seen_close)
            && self.pending.is_none()
            && self.sendbuf.is_empty()
    }

    /// The frame the bytes last received are of, if any came.
    pub(crate) fn meta(&self) -> crate::ws::Meta {
        match self.meta {
            Some(frame) => crate::ws::Meta::Frame(frame),
            None => crate::ws::Meta::Nothing,
        }
    }

    /// The bytes last received are `len` of `frame`, from `offset` of
    /// its `total` (`update_meta`).
    pub(crate) fn set_meta(&mut self, frame: FrameType, offset: u64, total: u64, len: usize) {
        self.meta = Some(Frame {
            kind: frame,
            offset,
            bytes_left: total - offset - len as u64,
            len,
        });
    }

    /// Whether a control frame waits to go.
    #[cfg(test)]
    pub(crate) fn pending(&self) -> bool {
        self.pending.is_some()
    }

    /// The payload of the pong waiting to go, if one is.
    #[cfg(test)]
    pub(crate) fn pong(&self) -> Option<&[u8]> {
        self.pending
            .as_ref()
            .map(|p| &p.payload[..usize::from(p.len)])
    }

    /// Answer a ping with a pong of `payload`, in place of any waiting
    /// (`ws_enc_add_cntrl`).
    #[cfg(test)]
    pub(crate) fn add_pong(&mut self, payload: &[u8]) {
        self.pending = Some(Pong::of(payload));
    }

    /// Take `bytes` of a ping's payload, from `offset` of its `len`, and
    /// answer it once it is whole; the length answered, if it is
    /// (`ws_auto_pong`), or a ping too long or one too many refused, the
    /// latter for every later receive too.
    pub(crate) fn ping_piece(
        &mut self,
        bytes: &[u8],
        offset: u64,
        len: u64,
    ) -> Result<Option<u64>, PingRefused> {
        let answered = self.ping.piece(&mut self.pending, bytes, offset, len);
        if let Err(refused @ PingRefused::TooMany) = answered {
            self.undecodable = Some(refused.kind());
        }
        answered
    }

    /// The transfer was given more to decode: its pings count anew.
    pub(crate) fn chunk_starts(&mut self) {
        self.ping.answered = 0;
    }

    /// Start a frame, `len` bytes long, its head into the send buffer:
    /// after the control frame waiting, if one is (`ws_enc_write_head`).
    /// The frame waits while the pong does, the send buffer flushed for
    /// it, waiting for the connection if `blocking`.
    pub(crate) fn write_head(
        &mut self,
        wire: &mut dyn Wire,
        flags: SendFlags,
        len: u64,
        blocking: bool,
    ) -> Result<(), Stop> {
        self.pending_first(wire, blocking)?;
        self.add_frame(wire, flags, len)?;
        self.data_end = self.sendbuf.end();
        Ok(())
    }

    /// The control frame waiting, if one is, into the send buffer ahead
    /// of a frame to start, the buffer flushed first if that is all that
    /// keeps it out (`ws_enc_write_head`).
    fn pending_first(&mut self, wire: &mut dyn Wire, blocking: bool) -> Result<(), Stop> {
        if self.pending.is_none() {
            return Ok(());
        }
        match self.add_pending(wire) {
            Err(Stop::Again) if self.enc.remain == 0 => {
                self.flush(wire, blocking)?;
                self.add_pending(wire)
            }
            added => added,
        }
    }

    /// The head of the frame `frame` asks for, whose payload is `these`
    /// long if it says no more; a refusal comes where a head's own failure
    /// would (`ws_enc_write_head`).
    fn head_asked(
        &mut self,
        wire: &mut dyn Wire,
        frame: AskedFrame<'_>,
        these: usize,
        blocking: bool,
    ) -> Result<(), Stop> {
        match frame {
            AskedFrame::Frame(FrameLen::These, flags) => {
                self.write_head(wire, flags, these as u64, blocking)
            }
            AskedFrame::Frame(FrameLen::Total(total), flags) => {
                self.write_head(wire, flags, total, blocking)
            }
            AskedFrame::None { why: no, .. } | AskedFrame::NoBytes { why: no, .. } => {
                self.pending_first(wire, blocking)?;
                Err(Stop::Failed(wire.fail(no.kind, format_args!("{}", no.why))))
            }
        }
    }

    fn add_frame(
        &mut self,
        wire: &mut dyn Wire,
        flags: SendFlags,
        len: u64,
    ) -> Result<(), ErrorKind> {
        let zero_mask = self.debugging.zero_mask();
        self.enc
            .add_frame(wire, flags, len, &mut self.sendbuf, zero_mask)
    }

    /// The control frame waiting, encoded into the send buffer unless a
    /// frame's payload is under way there or the buffer is full
    /// (`ws_enc_add_pending`).
    fn add_pending(&mut self, wire: &mut dyn Wire) -> Result<(), Stop> {
        let Some(pong) = self.pending else {
            return Ok(());
        };
        if self.enc.remain > 0 || self.sendbuf.is_full() {
            return Err(Stop::Again);
        }
        let pong_flags = SendFlags {
            kind: Some(FrameKind::Pong),
            more: false,
        };
        let payload = &pong.payload[..usize::from(pong.len)];
        if let Err(kind) = self.add_frame(wire, pong_flags, payload.len() as u64) {
            let code = kind.number();
            wire.ws(format_args!("ws_enc_cntrl(), error adding head: {code}"));
            return Err(Stop::Failed(kind));
        }
        // The head is in: its payload follows it whole, past the buffer's
        // limit if need be, or the encoder would be left inside the pong,
        // the application's next send taken for its payload.
        let written = self.enc.write_control_payload(payload, &mut self.sendbuf);
        if let Err(stop) = written {
            let code = match stop {
                Stop::Again => crate::error::AGAIN_NUMBER,
                Stop::Failed(kind) => kind.number(),
            };
            wire.ws(format_args!("ws_enc_cntrl(), error adding payload: {code}"));
            return Err(stop);
        }
        self.control_end = self.sendbuf.end();
        self.pending = None;
        Ok(())
    }

    /// Send what is encoded, as far as the connection takes it, the
    /// control frame waiting added first if there is room; waiting for
    /// the connection if `blocking` (`ws_flush`).
    /// A control frame that waited for room goes once the buffer is
    /// emptied.
    pub(crate) fn flush(&mut self, wire: &mut dyn Wire, blocking: bool) -> Result<(), Stop> {
        loop {
            if self.sendbuf.len() < self.sendbuf.chunk_size() {
                match self.add_pending(wire) {
                    Ok(()) | Err(Stop::Again) => {}
                    Err(stop) => return Err(stop),
                }
            }
            if self.sendbuf.is_empty() {
                return Ok(());
            }
            self.send_held(wire, blocking)?;
            if self.pending.is_none() || self.enc.remain > 0 {
                return Ok(());
            }
        }
    }

    /// Send what the send buffer holds, as far as the connection takes
    /// it.
    fn send_held(&mut self, wire: &mut dyn Wire, blocking: bool) -> Result<(), Stop> {
        // The debug test build blocks a send after so many bytes.
        let chunk_eagain = self.debugging.chunk_eagain();
        let mut eagain_next = false;
        while !self.sendbuf.is_empty() {
            if eagain_next {
                return Err(Stop::Again);
            }
            let mut out = self.sendbuf.peek();
            if chunk_eagain > 0 && out.len() > chunk_eagain {
                out = &out[..chunk_eagain];
                eagain_next = true;
            }
            let sent = if blocking {
                wire.send_all(out).map(|()| out.len())
            } else {
                wire.send(out)
            };
            match sent {
                Ok(0) => {
                    let left = self.sendbuf.len();
                    wire.ws(format_args!("flush EAGAIN, {left} bytes remain in buffer"));
                    return Err(Stop::Again);
                }
                Ok(n) => {
                    wire.ws(format_args!("flushed {n} bytes"));
                    self.sendbuf.skip(n);
                }
                Err(kind) => {
                    let code = kind.number();
                    let why = format_args!("[WS] flush, write error {code}");
                    return Err(Stop::Failed(wire.fail(kind, why)));
                }
            }
        }
        Ok(())
    }

    /// Encode and send the application's `buffer` as a frame `len` long,
    /// or as more of the frame under way, as `flags` say
    /// (`ws_enc_send`): how much of it went, the rest to be given again;
    /// waiting for the connection inside a callback.
    #[cfg(test)]
    pub(crate) fn send(
        &mut self,
        wire: &mut dyn Wire,
        buffer: &[u8],
        len: FrameLen,
        flags: SendFlags,
        in_callback: bool,
    ) -> Result<usize, Stop> {
        self.send_counting(wire, buffer, &asked_of(len, flags), in_callback, &mut 0)
    }

    /// `send`, as `asked`, `sent` counting what went even as it stops.
    fn send_counting(
        &mut self,
        wire: &mut dyn Wire,
        mut buffer: &[u8],
        asked: &Asked<'_>,
        in_callback: bool,
        sent: &mut usize,
    ) -> Result<usize, Stop> {
        let ongoing = self.enc.remain > 0
            || self.sendbuf_payload > 0
            || self.sendbuf.holds_before(self.data_end)
            || self.send_unreported;
        if ongoing {
            // A frame is under way, its payload in the buffer or to come,
            // or sent and not yet said to have gone.
            let buffered = self.sendbuf_payload;
            if buffer.len() < buffered {
                let why = format_args!(
                    "[WS] curl_ws_send() called with smaller 'buflen' than bytes already \
                     buffered in previous call, {} vs {buffered}",
                    buffer.len()
                );
                return Err(Stop::Failed(wire.fail(ErrorKind::BadFunctionArgument, why)));
            }
            let room = self.enc.remain.saturating_add(buffered as u64);
            if buffer.len() as u64 > room {
                let why = format_args!(
                    "[WS] unaligned frame size (sending {} instead of {room})",
                    buffer.len()
                );
                return Err(Stop::Failed(wire.fail(ErrorKind::BadFunctionArgument, why)));
            }
        } else {
            // More payload than the frame is said to have is refused
            // before anything is sent, as more of a frame is, and before
            // the flags or the length are refused.
            let total = match asked.frame {
                AskedFrame::Frame(FrameLen::Total(total), _) => Some(i128::from(total)),
                AskedFrame::None { offset, .. } => offset.map(i128::from),
                AskedFrame::Frame(FrameLen::These, _) | AskedFrame::NoBytes { .. } => None,
            };
            if let Some(total) = total
                && buffer.len() as i128 > total
            {
                let why = format_args!(
                    "[WS] unaligned frame size (sending {} instead of {total})",
                    buffer.len()
                );
                return Err(Stop::Failed(wire.fail(ErrorKind::BadFunctionArgument, why)));
            }
            self.flush(wire, in_callback)?;
            if let Err(stop) = self.head_asked(wire, asked.frame, buffer.len(), in_callback) {
                let code = match stop {
                    Stop::Again => crate::error::AGAIN_NUMBER,
                    Stop::Failed(kind) => kind.number(),
                };
                wire.ws(format_args!(
                    "curl_ws_send(), error writing frame head {code}"
                ));
                return Err(stop);
            }
            self.send_unreported = true;
        }
        while !self.sendbuf.is_empty()
            || self.sendbuf_payload > 0
            || buffer.len() > self.sendbuf_payload
        {
            if buffer.len() > self.sendbuf_payload {
                let before = self.sendbuf.len();
                let more = &buffer[self.sendbuf_payload..];
                match self.enc.write_payload(wire, more, &mut self.sendbuf) {
                    Ok(_) | Err(Stop::Again) => {}
                    Err(stop) => return Err(stop),
                }
                self.sendbuf_payload += self.sendbuf.len() - before;
                self.data_end = self.sendbuf.end();
                if self.sendbuf_payload == 0 {
                    return Err(Stop::Again);
                }
            }
            match self.flush(wire, in_callback) {
                Ok(()) if self.sendbuf_payload > 0 => {
                    *sent += self.sendbuf_payload;
                    buffer = &buffer[self.sendbuf_payload..];
                    self.sendbuf_payload = 0;
                }
                Ok(()) => {
                    self.send_unreported = false;
                    return Ok(*sent);
                }
                Err(Stop::Again) if self.sendbuf_payload > self.payload_unsent() => {
                    // Blocked with some of the payload gone, whoever sent
                    // it: that much went.
                    let flushed = self.sendbuf_payload - self.payload_unsent();
                    *sent += flushed;
                    self.sendbuf_payload -= flushed;
                    self.send_unreported = false;
                    return Ok(*sent);
                }
                Err(Stop::Again) => {
                    // Blocked before any of the payload went: a send of
                    // none is no answer, so it is to be given again.
                    let encoded = self.sendbuf_payload;
                    let all = buffer.len();
                    wire.ws(format_args!(
                        "EAGAIN flushing sendbuf, payload_encoded: {encoded}/{all}"
                    ));
                    return Err(Stop::Again);
                }
                Err(stop) => return Err(stop),
            }
        }
        self.send_unreported = false;
        Ok(*sent)
    }

    /// Of the application's payload in the send buffer, what is not sent
    /// yet: the data frame's, the last queued, ending at its end
    /// (`ws_payload_unsent`).
    fn payload_unsent(&self) -> usize {
        self.sendbuf
            .held_before(self.data_end)
            .min(self.sendbuf_payload)
    }

    /// Send the application's `buffer` as it is, what is encoded first
    /// (`ws_send_raw`): all of it inside a callback, which waits for the
    /// connection, else what goes now.
    pub(crate) fn send_raw(
        &mut self,
        wire: &mut dyn Wire,
        buffer: &[u8],
        in_callback: bool,
    ) -> Result<usize, Stop> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.flush(wire, in_callback)?;
        let sent = if in_callback {
            wire.send_all(buffer).map(|()| Some(buffer.len()))
        } else {
            wire.send(buffer).map(|n| (n > 0).then_some(n))
        };
        let (code, n) = match sent {
            Ok(Some(n)) => (0, n),
            Ok(None) => (crate::error::AGAIN_NUMBER, 0),
            Err(kind) => (kind.number(), 0),
        };
        let len = buffer.len();
        wire.ws(format_args!("ws_send_raw(len={len}) -> {code}, {n}"));
        match sent {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Err(Stop::Again),
            Err(kind) => Err(Stop::Failed(kind)),
        }
    }

    /// Start a frame `len` long whose payload the application gives
    /// after (`curl_ws_start_frame`): refused while one is under way; to
    /// be asked again while a pong waits for the connection to take what
    /// is ahead of it. Inside a callback, the connection is waited for.
    pub(crate) fn start_frame(
        &mut self,
        wire: &mut dyn Wire,
        frame: AskedFrame<'_>,
        in_callback: bool,
    ) -> Result<(), Stop> {
        if self.enc.remain > 0 {
            let why = format_args!("[WS] previous frame not finished");
            return Err(Stop::Failed(wire.fail(ErrorKind::SendError, why)));
        }
        let headed = self.head_asked(wire, frame, 0, in_callback);
        if let Err(stop) = headed {
            let code = match stop {
                Stop::Again => crate::error::AGAIN_NUMBER,
                Stop::Failed(kind) => kind.number(),
            };
            wire.ws(format_args!(
                "curl_start_frame(), error adding frame head {code}"
            ));
        }
        headed
    }

    /// What is encoded and not sent, for the upload's reader to take.
    pub(crate) fn sendbuf_mut(&mut self) -> &mut SendBuf {
        &mut self.sendbuf
    }

    /// Encode what it takes of `payload` as more of the frame under way,
    /// into the send buffer (`ws_enc_write_payload`): how much.
    pub(crate) fn encode_payload(
        &mut self,
        said: &mut dyn Said,
        payload: &[u8],
    ) -> Result<usize, Stop> {
        self.enc.write_payload(said, payload, &mut self.sendbuf)
    }

    /// After a receive, the pong waiting, or the rest of one queued and
    /// not all sent, is sent as far as the connection takes it, unless a
    /// frame's payload is under way (`curl_ws_recv`'s flush): the
    /// application may not send again for a while.
    pub(crate) fn flush_controls(
        &mut self,
        wire: &mut dyn Wire,
        in_callback: bool,
    ) -> Result<(), Stop> {
        let owed = self.pending.is_some() || self.sendbuf.holds_before(self.control_end);
        if self.enc.remain > 0 || !owed {
            return Ok(());
        }
        self.flush(wire, in_callback)
    }

    /// Receive into `buf` what payload has come of the next frame, more
    /// read from the wire while none is held (`curl_ws_recv`): the frame
    /// they are of, and how many.
    pub(crate) fn recv(
        &mut self,
        wire: &mut dyn Wire,
        buf: &mut [u8],
        auto_pong: bool,
    ) -> Result<Frame, Stop> {
        if let Some(kind) = self.undecodable {
            let why = format_args!("[WS] failing receive due to earlier error");
            return Err(Stop::Failed(wire.fail(kind, why)));
        }
        self.chunk_starts();
        let WsConn {
            dec,
            recvbuf,
            pending,
            ping,
            undecodable,
            ..
        } = self;
        let mut collect = Collect {
            said: wire,
            buf,
            at: 0,
            first: None,
            written: false,
            auto_pong,
            pending,
            ping,
        };
        loop {
            if recvbuf.is_empty() {
                let n = slurp(recvbuf, &mut *collect.said)?;
                if n == 0 {
                    collect
                        .said
                        .info(format_args!("[WS] connection expectedly closed?"));
                    return Err(Stop::Failed(ErrorKind::GotNothing));
                }
                let held = recvbuf.len();
                collect.said.ws(format_args!(
                    "curl_ws_recv, added {held} bytes from network"
                ));
            }
            // Out, it is the transfer's writer's, which is decoding: none
            // to receive with, as no WebSocket is.
            let Some(dec) = dec.get_mut() else {
                let why = format_args!("[WS] connection is not setup for websocket");
                return Err(Stop::Failed(
                    collect.said.fail(ErrorKind::BadFunctionArgument, why),
                ));
            };
            match dec.pass(recvbuf, &mut collect) {
                Ok(Passed::Again) | Err(Stop::Again) if !collect.written => {
                    dec.info(collect.said, "need more input");
                }
                Ok(Passed::Again) | Err(Stop::Again) => break,
                Err(Stop::Failed(kind)) => {
                    *undecodable = Some(kind);
                    return Err(Stop::Failed(kind));
                }
                Ok(Passed::Frame) if collect.written => break,
                Ok(Passed::Frame) => {}
            }
        }
        let (frame, offset, total) = collect.first.expect("a frame was written");
        let n = collect.at;
        self.set_meta(frame, offset, total, n);
        Ok(self.meta.expect("set just above"))
    }
}

/// Receive from `wire` into `q`, while each read fills the room its last
/// chunk has (`Curl_bufq_slurp`), and until it is full: how much, none at
/// the stream's end; a first read that has nothing for now is waited on.
/// C's reads on past the queue's limit, a soft one, for as long as its
/// peer sends faster than it reads (curl/curl#24380).
fn slurp(q: &mut ChunkQueue, wire: &mut dyn Wire) -> Result<usize, Stop> {
    let mut total = 0;
    let mut buf = Vec::new();
    loop {
        let room = q.tail_room();
        buf.clear();
        buf.try_reserve_exact(room)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        #[expect(clippy::disallowed_methods, reason = "reserved just above")]
        buf.resize(room, 0);
        match wire.recv(&mut buf) {
            Ok(Some(0)) => return Ok(total),
            Ok(Some(n)) => {
                q.write(&buf[..n]).map_err(|_| ErrorKind::OutOfMemory)?;
                total += n;
                if n < room || q.is_full() {
                    return Ok(total);
                }
            }
            Ok(None) if total == 0 => return Err(Stop::Again),
            Ok(None) => return Ok(total),
            Err(kind) => return Err(Stop::Failed(kind)),
        }
    }
}

/// The bits C's `flags` has for `flags`, and the `fragsize` for `len`,
/// as its traces print them (`CURLWS_*`).
fn c_args(len: FrameLen, flags: SendFlags) -> (u64, u32) {
    let kind = match flags.kind {
        None => 0,
        Some(FrameKind::Text) => 1,
        Some(FrameKind::Binary) => 2,
        Some(FrameKind::Close) => 8,
        Some(FrameKind::Ping) => 0x10,
        Some(FrameKind::Pong) => 0x40,
    };
    let more = if flags.more { 4 } else { 0 };
    match len {
        FrameLen::These => (0, kind | more),
        FrameLen::Total(total) => (total, kind | more | OFFSET),
    }
}

/// The bit of C's `flags` that says the frame's whole length is given
/// (`CURLWS_OFFSET`).
const OFFSET: u32 = 0x20;

/// What a send's result comes to for the application: how much went, or
/// none for now.
fn sent_of(sent: Result<usize, Stop>) -> Result<Sent, ErrorKind> {
    match sent {
        Ok(n) => Ok(Sent::Bytes(n)),
        Err(Stop::Again) => Ok(Sent::WouldBlock),
        Err(Stop::Failed(kind)) => Err(kind),
    }
}

/// `sent_of`, of a send that stopped with `counted` gone.
fn counted_of(sent: Result<usize, Stop>, counted: usize) -> Result<Sent, ErrorKind> {
    match sent {
        Err(Stop::Again) if counted > 0 => Ok(Sent::BytesThenWouldBlock(counted)),
        sent => sent_of(sent),
    }
}

/// What the trace says a typed send or frame's start was asked.
pub(crate) fn asked_of(len: FrameLen, flags: SendFlags) -> Asked<'static> {
    let (length, bits) = c_args(len, flags);
    Asked {
        length: i64::try_from(length).unwrap_or(i64::MAX),
        flags: bits,
        frame: AskedFrame::Frame(len, flags),
    }
}

/// [`asked_of`], for a frame's start, which is `len` long with no more said.
pub(crate) fn start_asked_of(flags: SendFlags, len: u64) -> Asked<'static> {
    let (_, bits) = c_args(FrameLen::These, flags);
    Asked {
        length: i64::try_from(len).unwrap_or(i64::MAX),
        flags: bits,
        frame: AskedFrame::Frame(FrameLen::Total(len), flags),
    }
}

/// C's line on entering `curl_ws_send`, `n` bytes given.
pub(crate) fn send_enters(
    n: usize,
    asked: &Asked<'_>,
    raw: bool,
    say: impl FnOnce(fmt::Arguments<'_>),
) {
    let n = match asked.frame {
        AskedFrame::NoBytes { claimed, .. } => claimed,
        AskedFrame::Frame(..) | AskedFrame::None { .. } => n,
    };
    let (length, bits, raw_n) = (asked.length, asked.flags, u8::from(raw));
    say(format_args!(
        "curl_ws_send(len={n}, fragsize={length}, flags={bits:x}), raw={raw_n}"
    ));
}

/// C's line on entering `curl_ws_start_frame`, which has no closing
/// parenthesis.
pub(crate) fn start_enters(asked: &Asked<'_>, say: impl FnOnce(fmt::Arguments<'_>)) {
    let (length, bits) = (asked.length, asked.flags);
    say(format_args!(
        "curl_ws_start_frame(flags={bits:x}, frame_len={length}"
    ));
}

/// The application sends `bytes` (`curl_ws_send`), having said so in the
/// trace: as a frame or as more of the frame under way, as `asked` says; as
/// they are, if frames are `raw`. Inside a callback, the sends wait for the
/// connection.
pub(crate) fn api_send(
    ws: &mut WsConn,
    wire: &mut dyn Wire,
    raw: bool,
    bytes: &[u8],
    asked: &Asked<'_>,
    in_callback: bool,
) -> Result<Sent, ErrorKind> {
    let (fragsize, bits) = (asked.length, asked.flags);
    let (n, raw_n) = (bytes.len(), u8::from(raw));
    if raw {
        // What waits to go goes first.
        match ws.flush(wire, false) {
            Ok(()) => {}
            Err(Stop::Again) => return Ok(Sent::WouldBlock),
            Err(Stop::Failed(kind)) => return Err(kind),
        }
        let as_they_are = SendFlags {
            kind: None,
            more: false,
        };
        match asked.frame {
            AskedFrame::None { why: no, .. } | AskedFrame::NoBytes { why: no, .. } => {
                return Err(wire.fail(no.kind, format_args!("{}", no.why)));
            }
            AskedFrame::Frame(FrameLen::These, flags) if flags == as_they_are => {}
            AskedFrame::Frame(..) => {
                let why = format_args!("[WS] fragsize and flags must be zero in raw mode");
                return Err(wire.fail(ErrorKind::BadFunctionArgument, why));
            }
        }
        return sent_of(ws.send_raw(wire, bytes, in_callback));
    }
    let mut counted = 0;
    let sent = ws.send_counting(wire, bytes, asked, in_callback, &mut counted);
    let (code, went) = match sent {
        Ok(went) => (0, went),
        Err(Stop::Again) => (crate::error::AGAIN_NUMBER, counted),
        Err(Stop::Failed(kind)) => (kind.number(), 0),
    };
    wire.ws(format_args!(
        "curl_ws_send(len={n}, fragsize={fragsize}, flags={bits:x}, raw={raw_n}) -> {code}, {went}"
    ));
    counted_of(sent, counted)
}

/// The application starts the frame `asked` says, its payload to follow in
/// its sends, having said so in the trace (`curl_ws_start_frame`). Inside
/// a callback, the connection is waited for.
pub(crate) fn api_start_frame(
    ws: &mut WsConn,
    wire: &mut dyn Wire,
    asked: &Asked<'_>,
    in_callback: bool,
) -> Result<Started, ErrorKind> {
    match ws.start_frame(wire, asked.frame, in_callback) {
        Ok(()) => Ok(Started::Frame),
        Err(Stop::Again) => Ok(Started::WouldBlock),
        Err(Stop::Failed(kind)) => Err(kind),
    }
}

/// The application receives into `buf` what has come of the next frame
/// (`curl_ws_recv`), answering pings unless frames are `raw` or it
/// answers them itself; the pong waiting, or the rest of one, is sent
/// after, whether a frame came or none yet, unless the upload sends it.
/// With none come, a pong that fails to go fails the receive; after a
/// frame, it is no receive's failure.
pub(crate) fn api_recv(
    ws: &mut WsConn,
    wire: &mut dyn Wire,
    buf: &mut [u8],
    raw: bool,
    auto_pong: bool,
    in_callback: bool,
) -> Result<crate::ws::Received, ErrorKind> {
    let len = buf.len();
    let got = match ws.recv(wire, buf, auto_pong) {
        Ok(frame) => {
            let (n, at, left) = (frame.len, frame.offset, frame.bytes_left);
            wire.ws(format_args!(
                "curl_ws_recv(len={len}) -> {n} bytes (frame at {at}, {left} left)"
            ));
            crate::ws::Received::Frame(frame)
        }
        Err(Stop::Again) => crate::ws::Received::WouldBlock,
        Err(Stop::Failed(kind)) => return Err(kind),
    };
    if !raw && !ws.using_reader {
        let flushed = ws.flush_controls(wire, in_callback);
        if let (crate::ws::Received::WouldBlock, Err(Stop::Failed(kind))) = (got, flushed) {
            return Err(kind);
        }
    }
    Ok(got)
}

/// What takes the payload a receive gets into the application's buffer
/// (`ws_collect`, `ws_client_collect`).
struct Collect<'a> {
    said: &'a mut dyn Wire,
    buf: &'a mut [u8],
    at: usize,
    /// The frame the bytes are of, where they start and its length.
    first: Option<(FrameType, u64, u64)>,
    /// Bytes of a frame were taken, or a frame of none: the receive is
    /// over.
    written: bool,
    auto_pong: bool,
    pending: &'a mut Option<Pong>,
    ping: &'a mut Pings,
}

impl Said for Collect<'_> {
    fn says_ws(&self) -> bool {
        self.said.says_ws()
    }

    fn ws(&mut self, args: fmt::Arguments<'_>) {
        self.said.ws(args);
    }

    fn info(&mut self, args: fmt::Arguments<'_>) {
        self.said.info(args);
    }

    fn fail(&mut self, kind: ErrorKind, args: fmt::Arguments<'_>) -> ErrorKind {
        self.said.fail(kind, args)
    }
}

impl Take for Collect<'_> {
    fn take(
        &mut self,
        bytes: &[u8],
        frame: FrameType,
        offset: u64,
        len: u64,
    ) -> Result<usize, Stop> {
        if self.at == 0 {
            self.first = Some((frame, offset, len));
        }
        if self.auto_pong && frame.kind == FrameKind::Ping {
            // A ping is never the application's: its payload, as it
            // comes, is its pong's (`ws_client_collect`).
            match self.ping.piece(self.pending, bytes, offset, len) {
                Ok(Some(len)) => self
                    .said
                    .ws(format_args!("auto PONG to [PING payload={len}]")),
                Ok(None) => {}
                Err(refused) => return Err(Stop::Failed(refused.said(self))),
            }
            return Ok(bytes.len());
        }
        self.written = true;
        let n = bytes.len().min(self.buf.len() - self.at);
        if n == 0 {
            return if bytes.is_empty() {
                Ok(0)
            } else {
                Err(Stop::Again)
            };
        }
        self.buf[self.at..self.at + n].copy_from_slice(&bytes[..n]);
        self.at += n;
        Ok(n)
    }

    fn paused(&self) -> bool {
        false
    }
}

/// The pings received, as they are answered.
#[derive(Debug)]
struct Pings {
    /// The payload of the one being received, for its pong (`ping`).
    payload: [u8; MAX_CONTROL],
    /// How many were answered in what the transfer was last given to
    /// decode, or in the receive under way (`ping_abuse_count`).
    answered: u8,
}

impl Default for Pings {
    fn default() -> Pings {
        Pings {
            payload: [0; MAX_CONTROL],
            answered: 0,
        }
    }
}

/// The ping that is one too many in one go: a server sending so many has
/// us busy with nothing else.
const TOO_MANY_PINGS: u8 = 128;

/// Why a ping is not answered but refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PingRefused {
    /// It is longer than a control frame may be, or a piece goes past its
    /// end; C says nothing of it.
    TooLong,
    /// It is the `TOO_MANY_PINGS`th.
    TooMany,
}

impl PingRefused {
    fn kind(self) -> ErrorKind {
        match self {
            PingRefused::TooLong => ErrorKind::BadFunctionArgument,
            PingRefused::TooMany => ErrorKind::WeirdServerReply,
        }
    }

    /// The failure, said as C says it.
    pub(crate) fn said(self, said: &mut dyn Said) -> ErrorKind {
        match self {
            PingRefused::TooLong => self.kind(),
            PingRefused::TooMany => said.fail(
                self.kind(),
                format_args!("received {TOO_MANY_PINGS} PING frames in one chunk, aborting"),
            ),
        }
    }
}

impl Pings {
    /// Keep `bytes`, from `offset` of a ping's payload of `len`, and once
    /// the payload is whole, make the pong of it the one waiting in
    /// `pending`: the length answered, if it is (`ws_auto_pong`). A ping
    /// longer than a control frame may be, or a piece past its end, is
    /// refused as C refuses it, and so is one too many.
    fn piece(
        &mut self,
        pending: &mut Option<Pong>,
        bytes: &[u8],
        offset: u64,
        len: u64,
    ) -> Result<Option<u64>, PingRefused> {
        let total = ControlLen::new(len).ok_or(PingRefused::TooLong)?.get();
        let end = usize::try_from(offset)
            .ok()
            .and_then(|at| Some((at, at.checked_add(bytes.len())?)))
            .filter(|&(_, end)| end <= total);
        let Some((at, end)) = end else {
            return Err(PingRefused::TooLong);
        };
        self.payload[at..end].copy_from_slice(bytes);
        if end < total {
            return Ok(None);
        }
        if self.answered + 1 >= TOO_MANY_PINGS {
            return Err(PingRefused::TooMany);
        }
        self.answered += 1;
        *pending = Some(Pong::of(&self.payload[..total]));
        Ok(Some(len))
    }
}

impl Pong {
    /// A pong of `payload`, a ping's, which is short.
    fn of(payload: &[u8]) -> Pong {
        assert!(payload.len() <= MAX_CONTROL, "a ping's payload is short");
        let mut pong = Pong {
            payload: [0; MAX_CONTROL],
            len: payload.len() as u8,
        };
        pong.payload[..payload.len()].copy_from_slice(payload);
        pong
    }
}
