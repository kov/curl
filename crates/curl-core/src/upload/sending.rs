//! A body a line protocol sends after its command (IMAP's `APPEND`,
//! SMTP's `DATA`): read through its chain as the send limit allows, and
//! sent over the connection as C's request buffer sends it (`xfer_send`,
//! `Curl_req_flush`), what the connection does not take kept for the
//! next send.

use super::chain::{Body, WireSize};
use super::{Readout, client_read, sent};
use crate::conn::ConnLease;
use crate::conn::io::Sent;
use crate::error::ErrorKind;
use crate::multi::Host;
use crate::multi::mstate::MState;
use crate::multi::state::StepCx;
use crate::progress::rate::Way;
use crate::proto::ProtoStep;
use crate::report::Timer;
use crate::trace;

/// A body as it goes out: what was read of it and not sent.
#[derive(Debug)]
pub(crate) struct Sending {
    body: Body,
    buf: Vec<u8>,
    /// The bytes of `buf` read and not sent, from `at` to `len`.
    at: usize,
    len: usize,
    /// The source said its end (`eos_read`).
    eos: bool,
    /// The send that ends the body has gone (`eos_sent`).
    eos_sent: bool,
    /// The body's bytes sent (`writebytecount`).
    sent: u64,
    /// The body was first read: the send limit runs from then
    /// (`reader_started`).
    read_started: bool,
    /// The first piece was read ahead of the pass that sends it
    /// ([`read_first`](Self::read_first)).
    read_ahead: bool,
}

impl Sending {
    /// `body`, to be read `room` bytes at a time (the upload buffer).
    pub(crate) fn new(body: Body, room: usize) -> Result<Box<Sending>, ErrorKind> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(room)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        crate::proto::http::zeros(&mut buf, room).map_err(|_| ErrorKind::OutOfMemory)?;
        curl_alloc::try_box(Sending {
            body,
            buf,
            at: 0,
            len: 0,
            eos: false,
            eos_sent: false,
            sent: 0,
            read_started: false,
            read_ahead: false,
        })
        .map_err(|_| ErrorKind::OutOfMemory)
    }

    /// The body.
    pub(crate) fn body(&self) -> &Body {
        &self.body
    }

    /// Send the body on, as the connection takes it: `Done` once it is
    /// all sent, the end said ("upload completely sent off").
    pub(crate) fn send<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<ProtoStep, ErrorKind> {
        self.send_to(cx, &mut Lease(lease))
    }

    /// Send the body on to `out`, as [`send`](Self::send) sends it over
    /// the transfer's connection: FTP's goes over its data connection,
    /// which the send of its end shuts down. The body is read at most
    /// once a pass, before anything is sent, into the room a send that fell
    /// short left past its rest, as C's `Curl_req_send_more` reads once
    /// before it flushes: what is read after a send, its end among them,
    /// waits for the next pass.
    pub(crate) fn send_to<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        out: &mut dyn Outlet<H>,
    ) -> Result<ProtoStep, ErrorKind> {
        // A piece read before this pass was its read.
        let read_first = std::mem::take(&mut self.read_ahead);
        let room = self.len < self.buf.len() && !self.eos && !cx.pause().send_paused();
        if self.at < self.len && room && !read_first {
            self.fill(cx)?;
        }
        // The rest a full buffer holds goes alone.
        let mut read = self.at < self.len;
        loop {
            if self.at < self.len || (self.eos && !self.eos_sent) {
                // The read took no more than the send limit allows: a send
                // of it is never cut by the limit (`xfer_send`).
                // The debug build's knob may (`CURL_SMALLREQSEND`).
                let rest = self.len - self.at;
                let len = out.body_send(rest);
                let piece = &self.buf[self.at..self.at + len];
                let eos = self.eos && len == rest;
                if eos {
                    trace::debug_info(cx, format_args!("sending last upload chunk of {len} bytes"));
                }
                // The end said with nothing left to send goes as the
                // outlet takes it (`xfer_send` of no bytes): whether it
                // went, and AGAIN until it does.
                let (n, failed, ended) = if len == 0 {
                    match out.put_end(cx) {
                        Ok(went) => (0, None, went),
                        Err(_) => (0, Some(ErrorKind::SendError), false),
                    }
                } else {
                    match out.put(cx, piece, eos) {
                        Ok(Sent::Bytes(n)) => (n.get(), None, eos && n.get() == len),
                        Ok(_) => (0, None, false),
                        Err(_) => (0, Some(ErrorKind::SendError), false),
                    }
                };
                if len == 0 && !ended && failed.is_none() {
                    let again = crate::error::AGAIN_NUMBER;
                    trace::debug_info(
                        cx,
                        format_args!("Curl_xfer_send(len=0, eos=1) -> {again}, 0"),
                    );
                } else {
                    trace::xfer_sent(cx, len, eos, n, failed);
                }
                if let Some(kind) = failed {
                    return Err(kind);
                }
                if ended {
                    self.eos_sent = true;
                } else if len == 0 {
                    // The end not taken yet is the send's AGAIN (`req_flush`).
                    return Ok(ProtoStep::Blocked);
                }
                sent(cx, &piece[..n]);
                self.at += n;
                self.sent += n as u64;
                if n < rest {
                    // Nothing sent is the send's AGAIN, returned unsaid; a
                    // short send leaves the rest said waiting (`req_flush`).
                    if n > 0 {
                        let left = rest - n;
                        trace::debug_info(cx, format_args!("Curl_req_flush(len={left}) -> EAGAIN"));
                    }
                    return Ok(ProtoStep::Blocked);
                }
                continue;
            }
            if self.eos {
                // All of it sent (`req_set_upload_done`).
                if cx.mstate() >= MState::Did {
                    cx.mark(Timer::PostTransfer);
                }
                let n = self.sent;
                if n > 0 {
                    trace::info(cx, format_args!("upload completely sent off: {n} bytes"));
                } else {
                    // A body of unknown size counts as one with bytes, as
                    // C's `Curl_creader_total_length` of -1 does.
                    let said = if self.body.size() == Some(WireSize::EMPTY) {
                        "Request completely sent off"
                    } else {
                        "We are completely uploaded and fine"
                    };
                    trace::info(cx, format_args!("{said}"));
                }
                return Ok(ProtoStep::Done);
            }
            if read || cx.pause().send_paused() {
                return Ok(ProtoStep::Blocked);
            }
            read = true;
            if !self.fill(cx)? {
                return Ok(ProtoStep::Blocked);
            }
        }
    }

    /// Read the body's first piece now, as [`send_to`](Self::send_to)
    /// would first read it, for it to send: an SFTP upload has it read
    /// before it empties the file it writes. A read that fails is the
    /// error; one paused, or held back by the send limit, has read
    /// nothing, and `send_to` reads again.
    pub(crate) fn read_first<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        if self.read_started || cx.pause().send_paused() {
            return Ok(());
        }
        self.read_ahead = true;
        self.fill(cx).map(|_| ())
    }

    /// Read the next piece of the body into the buffer, past what is
    /// unsent there: whether it gave bytes or its end; nothing is a pause
    /// by its handler, or the send limit holding it back.
    fn fill<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<bool, ErrorKind> {
        if !self.read_started {
            self.read_started = true;
            cx.rate_start(Way::Send, None);
        }
        if self.at == self.len {
            (self.at, self.len) = (0, 0);
        }
        let free = self.len;
        let len = self.buf.len() - free;
        // Under a send limit, no more than it allows, and nothing once
        // it is spent (`Curl_client_read`).
        let room = match cx.rate_allowance(Way::Send) {
            Some(..=0) => {
                let nothing = Ok(Readout { n: 0, eos: false });
                client_read(cx, len, &nothing);
                return Ok(false);
            }
            Some(allowed) => len.min(usize::try_from(allowed).unwrap_or(usize::MAX)),
            None => len,
        };
        let got = self
            .body
            .read(cx, &mut self.buf[free..free + room], true, |_| {
                Ok(Vec::new())
            });
        client_read(cx, room, &got);
        let got = got?;
        self.len += got.n;
        self.eos = got.eos;
        // Nothing and no end: paused by its handler.
        Ok(got.n > 0 || got.eos)
    }
}

/// Where a body goes, and what is done there once it is all sent.
pub(crate) trait Outlet<H: Host> {
    /// Send from `bytes` what the connection takes now, the last of the
    /// body if `eos`.
    fn put(&mut self, cx: &mut StepCx<'_, H>, bytes: &[u8], eos: bool) -> std::io::Result<Sent>;

    /// Put the body's end to it with no bytes left: whether it went. C
    /// sends such an end through the connection's filters (`xfer_send` of
    /// no bytes), and one of them may take more than one call to take
    /// it; by default it sends nothing and goes at once.
    fn put_end(&mut self, _: &mut StepCx<'_, H>) -> std::io::Result<bool> {
        Ok(true)
    }

    /// How much of the `len` bytes of the body that wait one send has:
    /// all, but where the debug build's knobs make it less.
    fn body_send(&mut self, len: usize) -> usize {
        len
    }
}

/// The transfer's own connection, which a body is not shut down on.
struct Lease<'l>(&'l mut ConnLease);

impl<H: Host> Outlet<H> for Lease<'_> {
    fn put(&mut self, cx: &mut StepCx<'_, H>, bytes: &[u8], _: bool) -> std::io::Result<Sent> {
        self.0.get().send(cx, bytes)
    }

    fn body_send(&mut self, len: usize) -> usize {
        self.0.get().knobs().body(len)
    }
}
