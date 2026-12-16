//! `script:`, the test protocol that delivers its transfer's
//! `Options::script` as a real protocol's client writes would.

use curl_alloc::TryVec;

use crate::coding::{Decoder, Sink};
use crate::deliver::{Pipeline, Reach};
use crate::error::ErrorKind;
use crate::handler::HeaderOrigin;
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::options::Options;
use crate::options::script::Piece;
use crate::report::Timer;
use crate::upload::{self, Upload};

use super::ProtoStep;

/// The most a send piece reads at once.
const SEND_BUFFER: usize = 16384;

/// How far into its script a transfer is.
#[derive(Debug)]
pub(crate) struct Player {
    next: usize,
    pipeline: Pipeline,
    /// The body to send, from the first piece that sends.
    upload: Option<Upload>,
    send_buffer: Vec<u8>,
    /// The whole body is sent.
    uploaded: bool,
}

impl Default for Player {
    fn default() -> Player {
        Player {
            next: 0,
            pipeline: Pipeline::new(Reach::Network).keeping_headers(),
            upload: None,
            send_buffer: Vec::new(),
            uploaded: false,
        }
    }
}

/// Each byte it is given, so many times.
#[derive(Debug)]
struct Expand(usize);

impl Decoder for Expand {
    fn decode(&mut self, input: &[u8], out: &mut dyn Sink) -> Result<(), ErrorKind> {
        let mut made = Vec::new();
        made.try_reserve(input.len() * self.0)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        for &b in input {
            for _ in 0..self.0 {
                made.try_push(b).expect("reserved");
            }
        }
        out.write(&made)
    }
}

/// Whether a script sends anything: its request has a body.
pub(crate) fn wants_send(options: &Options) -> bool {
    let Some(script) = &options.script else {
        return false;
    };
    (0..)
        .map_while(|i| script.get(i))
        .any(|p| matches!(p, Piece::Send(_) | Piece::SendAll))
}

/// A script's phases are its first pieces: each `ProtoConnecting` keeps
/// the connect waiting a step, each `Doing` and `DoingMore` the request's
/// making in that phase; the first other piece, or none, ends them.
impl super::Phases for Player {
    fn connect<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        _: &mut crate::conn::ConnLease,
    ) -> Result<super::Connect, ErrorKind> {
        if !matches!(self.at(cx), Some(Piece::ProtoConnecting)) {
            return Ok(super::Connect::Done(super::ready::ConnReady::no_login()));
        }
        self.next += 1;
        Ok(super::Connect::Waiting)
    }

    fn make<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        _: &mut crate::conn::ConnLease,
        _: super::DoPhase,
    ) -> Result<super::DoStep, ErrorKind> {
        let made = match self.at(cx) {
            Some(Piece::Doing) => super::DoStep::Doing,
            Some(Piece::DoingMore) => super::DoStep::More,
            _ => return Ok(super::DoStep::Did),
        };
        self.next += 1;
        Ok(made)
    }

    fn waits(
        &self,
        phase: super::Waiting,
        _: Option<&crate::conn::line::LineConn>,
    ) -> crate::conn::io::Events {
        phase.c_default()
    }
}

impl Player {
    /// The piece the script is at, if any.
    fn at<'c, H: Host>(&self, cx: &'c StepCx<'_, H>) -> Option<&'c Piece> {
        cx.easy().options().script.as_ref()?.get(self.next)
    }

    /// The script has body left to send.
    pub(crate) fn sending(&self, options: &Options) -> bool {
        !self.uploaded && wants_send(options)
    }

    pub(crate) fn holds_output(&self) -> bool {
        self.pipeline.holds_output()
    }

    pub(crate) fn pipeline_mut(&mut self) -> &mut Pipeline {
        &mut self.pipeline
    }

    /// Replay what is held, then play the rest of the script, each piece
    /// while its direction is not paused; done at its end, once nothing is
    /// held.
    pub(crate) fn step<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<ProtoStep, ErrorKind> {
        self.pipeline.flush(cx)?;
        loop {
            // Read again for every piece: a handler may change the options.
            let Some(script) = cx.easy().options().script.clone() else {
                return Ok(ProtoStep::Done);
            };
            let piece = script.get(self.next);
            let sends = matches!(piece, Some(Piece::Send(_) | Piece::SendAll));
            // A paused direction moves nothing more.
            if (sends && cx.pause().send_paused()) || (!sends && cx.pause().recv_paused()) {
                return Ok(ProtoStep::Blocked);
            }
            let Some(piece) = piece else {
                // The flush above delivered it all, or the pause stopped us.
                assert!(!self.pipeline.holds_output(), "done with output held");
                return Ok(ProtoStep::Done);
            };
            match piece {
                Piece::Send(n) => {
                    if self.send(cx, *n)?.is_none() {
                        return Ok(ProtoStep::Blocked);
                    }
                }
                Piece::SendAll => loop {
                    match self.send(cx, SEND_BUFFER)? {
                        None => return Ok(ProtoStep::Blocked),
                        Some(true) => break,
                        Some(false) => {}
                    }
                },
                Piece::Rewind => self.upload(cx)?.rewind(cx)?,
                Piece::Resume(from) => self.upload(cx)?.resume_from(cx, *from)?,
                Piece::Status(line) => self.pipeline.status(cx, line, false)?,
                Piece::Header(line) => self.pipeline.header(cx, line, HeaderOrigin::Header)?,
                Piece::Connect(line) => self.pipeline.header(cx, line, HeaderOrigin::Connect)?,
                Piece::Body(bytes) => self.pipeline.body(cx, bytes)?,
                Piece::Size(size) => self.pipeline.announce_size(cx, Some(*size)),
                Piece::Expand(n) => {
                    let decoder =
                        curl_alloc::try_box(Expand(*n)).map_err(|_| ErrorKind::OutOfMemory)?;
                    let room = self.pipeline.content_room();
                    room.expect("a script stacks few codings").add(decoder)?;
                }
                Piece::Yield => {
                    self.next += 1;
                    return Ok(ProtoStep::Blocked);
                }
                Piece::ProtoConnecting | Piece::Doing | Piece::DoingMore => {
                    panic!("a script's phases come before its exchange")
                }
                Piece::Goodbye(_) | Piece::GoodbyeAwaits(_) => panic!("a goodbye is `tcp:`'s"),
            }
            self.next += 1;
        }
    }

    /// The body, from its start the first time.
    fn upload<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<&mut Upload, ErrorKind> {
        if self.upload.is_none() {
            let upload = Upload::open(cx)?;
            upload::announce_size(cx, upload.size());
            self.upload = Some(upload);
        }
        Ok(self.upload.as_mut().expect("just made"))
    }

    /// Read up to `n` bytes of the body and send them; whether the body is
    /// complete, or `None` if the read paused, the piece to be played
    /// again.
    fn send<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        n: usize,
    ) -> Result<Option<bool>, ErrorKind> {
        if self.send_buffer.is_empty() {
            self.send_buffer
                .try_extend_from_slice(&[0; SEND_BUFFER])
                .map_err(|_| ErrorKind::OutOfMemory)?;
        }
        let pausable = self.pipeline.pausable();
        self.upload(cx)?;
        let upload = self.upload.as_mut().expect("just made");
        let buf = &mut self.send_buffer[..n.clamp(1, SEND_BUFFER)];
        let got = upload.read(cx, buf, pausable)?;
        if got.n == 0 && !got.eos {
            return Ok(None);
        }
        upload::sent(cx, &buf[..got.n]);
        if got.eos && !self.uploaded {
            // The request is sent (`req_set_upload_done`).
            self.uploaded = true;
            cx.mark(Timer::PostTransfer);
        }
        Ok(Some(got.eos))
    }
}
