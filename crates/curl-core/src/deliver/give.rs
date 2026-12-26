//! The one place the application's write, header and interleave handlers
//! are called ([`give`]): whatever is given to them stops at a pause, is
//! cut to what the handler may be given and is held to the size limit.

use super::MAX_WRITE;
use super::held::OutKind;
use super::pause::RecvPause;
use super::{out_type, write_trace};
use crate::components::Component;
use crate::error::ErrorKind;
use crate::handler::{HeaderOrigin, Write};
use crate::multi::state::StepCx;
use crate::multi::{Host, TransferCx};
use crate::proto::ftp::Matching;
use crate::trace;

/// What a write or header handler is given: the transfer as its handlers
/// see it ([`TransferCx`], which this derefs to). Only [`give`]
/// makes one, so only it, which holds output under a pause, cuts it and
/// checks the size limit, calls those handlers. No one else can make one:
///
/// ```compile_fail,E0423
/// fn make(cx: curl_core::multi::TransferCx<'_>) -> curl_core::handler::WriteCx<'_> {
///     curl_core::handler::WriteCx(cx)
/// }
/// ```
pub struct WriteCx<'a>(TransferCx<'a>);

impl<'a> WriteCx<'a> {
    fn new(calls: &'a mut dyn crate::multi::cx::TransferCalls) -> WriteCx<'a> {
        WriteCx(TransferCx::new(calls))
    }
}

impl<'a> core::ops::Deref for WriteCx<'a> {
    type Target = TransferCx<'a>;

    fn deref(&self) -> &TransferCx<'a> {
        &self.0
    }
}

impl core::ops::DerefMut for WriteCx<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// How much of an entry the handlers took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Took {
    All,
    /// This much, fewer bytes than it holds or, of an empty body, its
    /// write not taken: a pause stopped it.
    Part(usize),
}

/// The application paused receiving, from a handler or outside one, and
/// output is about to go to it: none goes until it unpauses, what there
/// is held as when a handler asks for a pause (the documented
/// `CURLPAUSE_RECV`), a protocol without a network's too, though no
/// handler of its output may ask for a pause. Asked only with output to
/// hold, so that what is held is never nothing.
fn app_paused<H: Host>(cx: &mut StepCx<'_, H>) -> bool {
    if cx.pause().recv == RecvPause::Stopped {
        cx.pause_mut().recv = RecvPause::Held;
        return true;
    }
    false
}

/// Whether `len` more bytes stay within the size the transfer may
/// receive (`CURLOPT_MAXFILESIZE_LARGE`), what the handlers took so far
/// counted.
fn room_for<H: Host>(cx: &mut StepCx<'_, H>, len: usize) -> Result<(), ErrorKind> {
    let easy = cx.easy();
    // Body bytes delivered, included header lines among them (C's
    // `progress.deliver`).
    let so_far = easy.report().sizes().delivered();
    if let Some(max) = easy.options().flow.max_filesize
        && len as u64 > max.get().saturating_sub(so_far)
    {
        return Err(trace::fail(
            cx,
            ErrorKind::FilesizeExceeded,
            format_args!("Would have exceeded max file size"),
        ));
    }
    Ok(())
}

/// Give `bytes` to the handler for `kind`, in pieces of at most what it
/// may be given, until the output is paused; how much it took. A piece a
/// handler paused on is not taken: it is given again, whole, when the
/// transfer goes on (`cw_out_ptr_flush`), an empty body's write as well.
pub(super) fn give<H: Host>(
    cx: &mut StepCx<'_, H>,
    mut kind: OutKind,
    bytes: &[u8],
    pausable: bool,
    mut listing: Option<&mut Matching>,
) -> Result<Took, ErrorKind> {
    if kind == OutKind::Body && bytes.is_empty() {
        return Ok(Took::All);
    }
    let whole = match kind {
        OutKind::Body | OutKind::RtpRest => false,
        // The interleave handler's; without one, the write handler's, cut.
        OutKind::Rtp => cx.easy().options().small.interleave.is_some(),
        OutKind::EmptyBody
        | OutKind::Header(_)
        | OutKind::Status(_)
        | OutKind::ConnectTrailer
        | OutKind::Info => true,
    };
    let most = if whole { bytes.len() } else { MAX_WRITE };
    let mut given = 0;
    loop {
        if app_paused(cx) {
            return Ok(Took::Part(given));
        }
        let piece = &bytes[given..][..most.min(bytes.len() - given)];
        if !give_piece(cx, kind, piece, pausable, listing.as_deref_mut())? {
            return Ok(Took::Part(given));
        }
        given += piece.len();
        kind = kind.rest();
        if given == bytes.len() {
            return Ok(Took::All);
        }
    }
}

/// Give one piece to the handler for `kind`, the handler read again for
/// each: whether it was taken, as it is where there is none.
fn give_piece<H: Host>(
    cx: &mut StepCx<'_, H>,
    kind: OutKind,
    piece: &[u8],
    pausable: bool,
    listing: Option<&mut Matching>,
) -> Result<bool, ErrorKind> {
    let easy = cx.easy();
    let options = easy.options();
    let reasons = easy.report().reasons();
    let w = match kind {
        OutKind::Body | OutKind::Rtp | OutKind::RtpRest => {
            let handler = match (kind, &options.small.interleave) {
                (OutKind::Rtp, Some(interleave)) => Some(interleave.clone()),
                _ => options.callbacks.write.clone(),
            };
            if handler.is_none() && listing.is_none() && !kind.is_rtp() {
                return Ok(true);
            }
            room_for(cx, piece.len())?;
            match (listing, handler) {
                (Some(listing), _) if kind == OutKind::Body => {
                    listing.take(cx, piece);
                    Write::Accepted
                }
                (_, Some(handler)) => handler.write(&mut WriteCx::new(cx), piece),
                (_, None) => Write::Accepted,
            }
        }
        OutKind::EmptyBody => {
            let Some(handler) = options.callbacks.write.clone() else {
                return Ok(true);
            };
            handler.write(&mut WriteCx::new(cx), &[])
        }
        OutKind::Header(_) | OutKind::Status(_) | OutKind::ConnectTrailer | OutKind::Info => {
            // A line protocol's lines are told as a head's.
            let origin = kind.origin().unwrap_or(HeaderOrigin::Header);
            let Some(handler) = options.callbacks.header.clone() else {
                return Ok(true);
            };
            handler.header(&mut WriteCx::new(cx), piece, origin)
        }
    };
    wrote(cx, kind, piece.len(), w);
    let taken = verdict(cx, kind, w, piece.len(), reasons, pausable)?;
    if taken && kind.counts() {
        cx.report_mut().sizes_mut().delivered += piece.len() as u64;
    }
    Ok(taken)
}

/// What a handler's answer comes to as C's callback returns it, traced
/// after each call (`cw_out_cb_write`): the bytes it took, or
/// `CURL_WRITEFUNC_PAUSE` or `CURL_WRITEFUNC_ERROR`. RTP goes past the
/// writer C says it in. The check is
/// inlined where the handler is called, and only a line traced is made.
#[inline]
fn wrote<H: Host>(cx: &mut StepCx<'_, H>, kind: OutKind, len: usize, w: Write) {
    if !kind.is_rtp() && trace::traces(cx, Component::Write) {
        wrote_traced(cx, kind, len, w);
    }
}

#[inline(never)]
fn wrote_traced<H: Host>(cx: &mut StepCx<'_, H>, kind: OutKind, len: usize, w: Write) {
    let what = match kind {
        OutKind::Body | OutKind::EmptyBody | OutKind::Rtp | OutKind::RtpRest => "body",
        OutKind::Header(_) | OutKind::Status(_) | OutKind::ConnectTrailer | OutKind::Info => {
            "header"
        }
    };
    let otype = out_type(kind);
    let took: u64 = match w {
        Write::Accepted => len as u64,
        Write::Took(took) => took as u64,
        Write::Pause => 0x1000_0001,
        Write::Fail => 0xffff_ffff,
    };
    write_trace(
        cx,
        format_args!("[OUT] wrote {len} {what} bytes, type={otype:x} -> {took}"),
    );
}

/// Whether the handler took what it was given; a pause holds the output
/// from here on. A handler that failed with a reason of its own, given
/// since the transfer had `reasons`, is not given another. A handler of
/// RTP takes it or fails: it may not ask for a pause
/// (`rtp_client_write`).
fn verdict<H: Host>(
    cx: &mut StepCx<'_, H>,
    kind: OutKind,
    w: Write,
    len: usize,
    reasons: u32,
    pausable: bool,
) -> Result<bool, ErrorKind> {
    match w {
        Write::Accepted => Ok(true),
        Write::Took(took) if took == len => Ok(true),
        w if kind.is_rtp() => Err(trace::fail(
            cx,
            ErrorKind::WriteError,
            match w {
                Write::Pause => format_args!("Cannot pause RTP"),
                _ => format_args!("Failed writing RTP data"),
            },
        )),
        Write::Took(took) => Err(trace::fail(
            cx,
            ErrorKind::WriteError,
            format_args!("Failure writing output to destination, passed {len} returned {took}"),
        )),
        Write::Pause if !pausable => Err(trace::fail(
            cx,
            ErrorKind::WriteError,
            format_args!("Write callback asked for PAUSE when not supported"),
        )),
        Write::Pause => {
            cx.pause_mut().recv = RecvPause::Held;
            write_trace(cx, format_args!("[OUT] PAUSE requested by client"));
            Ok(false)
        }
        Write::Fail if cx.easy().report().reasons() != reasons => Err(ErrorKind::WriteError),
        Write::Fail => Err(trace::fail(
            cx,
            ErrorKind::WriteError,
            format_args!("client returned ERROR on write of {len} bytes"),
        )),
    }
}
