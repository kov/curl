//! What a request reads of its body: the source, then the stages C stacks
//! above its client reader (`Curl_creader_add`), each with its own buffer.

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use crate::components::Component;
use crate::error::ErrorKind;
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::proto::http1::chunked::ChunkEncoder;
use crate::trace;

use super::{Readout, Upload};

/// The trailers a chunked body ends with, each line with its CRLF.
pub(crate) type Trailers<H> = fn(&mut StepCx<'_, H>) -> Result<Vec<u8>, ErrorKind>;

/// A request's body: its source and the stages above it.
#[derive(Debug)]
pub(crate) struct Body {
    upload: Upload,
    chain: Chain,
}

/// The stages between the source and the request, one slot for each of
/// C's reader phases, read from the last: each frames what the one below
/// it gives into its own buffer.
#[derive(Debug, Default)]
struct Chain {
    /// `CURL_CR_TRANSFER_ENCODE`: HTTP/1's chunks (`cr_chunked`).
    chunks: Option<ChunkEncoder>,
    /// `CURL_CR_CONTENT_ENCODE`, first in its phase: a mail's dots
    /// escaped and its end marked (`cr-smtp-eob`), reading from the
    /// conversion below it; boxed, as the conversion is.
    mail: Option<Box<MailEnd>>,
    /// `CURL_CR_CONTENT_ENCODE`: each lone LF sent as CRLF, or the body
    /// as netascii (`cr-lineconv`); boxed, as few bodies are converted and every
    /// transfer's state holds its body inline.
    lines: Option<Box<LineConv>>,
    /// `CURL_CR_CONTENT_ENCODE`: a WebSocket's frames, what is read sent
    /// as binary ones, the frames the application starts itself as it
    /// starts them (`ws-encode`).
    ws: Option<WsFrames>,
}

/// What a WebSocket's upload has read (`cr_ws_ctx`): the source is done,
/// and so is the body, all of it sent as frames.
#[derive(Clone, Copy, Debug, Default)]
struct WsFrames {
    read_eos: bool,
    eos: bool,
}

impl WsFrames {
    /// Read into `dest` what is encoded, the source read and encoded
    /// first if nothing is (`cr_ws_read`). The connection is lent to the
    /// step, its encoder and send buffer the frames'.
    fn read<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        upload: &mut Upload,
        dest: &mut [u8],
        pausable: bool,
    ) -> Result<Readout, ErrorKind> {
        use crate::proto::http::ws::{lent, ws_of};
        if self.eos {
            return Ok(Readout { n: 0, eos: true });
        }
        let mut len = dest.len();
        if ws_of(cx).sendbuf_mut().is_empty() {
            if self.read_eos {
                self.eos = true;
                return Ok(Readout { n: 0, eos: true });
            }
            let remain = ws_of(cx).enc.remain;
            if remain > 0 {
                trace::of(
                    cx,
                    Component::Ws,
                    format_args!("current frame, {remain} remaining"),
                );
                len = usize::try_from(remain).map_or(len, |r| r.min(len));
            }
            let got = upload.read(cx, &mut dest[..len], pausable)?;
            self.read_eos = got.eos;
            if !ws_of(cx).sendbuf_mut().is_empty() {
                // The application started a frame as it was read: what
                // it said of its end is for that frame's payload.
                self.read_eos = false;
                upload.clear_eos();
            } else if got.n == 0 {
                self.eos = self.read_eos;
                return self.traced(cx, len, Ok(0));
            }
            let encoded = cx
                .with_ws_conn(|cx, conn| {
                    let (ws, mut wire) = lent(cx, conn);
                    if ws.enc.remain == 0 && ws.sendbuf_mut().is_empty() {
                        let binary = crate::ws::SendFlags {
                            kind: Some(crate::ws::FrameKind::Binary),
                            more: false,
                        };
                        ws.write_head(&mut wire, binary, got.n as u64, false)?;
                    }
                    ws.encode_payload(&mut wire, &dest[..got.n])
                })
                .expect("a WebSocket's upload is read with its connection lent");
            let n = match encoded {
                Ok(n) => n,
                Err(crate::proto::ws::Stop::Again) => 0,
                Err(crate::proto::ws::Stop::Failed(kind)) => {
                    return self.traced(cx, len, Err(kind));
                }
            };
            let read = got.n;
            trace::of(
                cx,
                Component::Read,
                format_args!("cr_ws_read, added {read} payload, len={n}"),
            );
            if n < read {
                // The frame the application started as it was read is
                // shorter than what it gave with it: the rest is in no
                // frame, and must not be passed over.
                let kind = trace::fail(
                    cx,
                    ErrorKind::ReadError,
                    format_args!(
                        "[WS] read function returned {read} bytes for a frame with {n} left"
                    ),
                );
                return self.traced(cx, len, Err(kind));
            }
        }
        let n = ws_of(cx).sendbuf_mut().read(&mut dest[..len]);
        if self.read_eos && ws_of(cx).sendbuf_mut().is_empty() {
            self.eos = true;
        }
        self.traced(cx, len, Ok(n))
    }

    /// What a read of `len` came to, traced (`cr_ws_read`'s last line).
    fn traced<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        len: usize,
        got: Result<usize, ErrorKind>,
    ) -> Result<Readout, ErrorKind> {
        let (code, n) = match got {
            Ok(n) => (trace::Code(Ok(())), n),
            Err(e) => (trace::Code(Err(e)), 0),
        };
        let eos = u8::from(got.is_ok() && self.eos);
        trace::of(
            cx,
            Component::Read,
            format_args!("cr_ws_read(len={len}) -> {code}, nread={n}, eos={eos}"),
        );
        got.map(|n| Readout { n, eos: self.eos })
    }
}

/// A stage's read of the one below it.
type Stage<'s, H> = dyn FnMut(&mut StepCx<'_, H>, &mut [u8]) -> Result<Readout, ErrorKind> + 's;

/// What ends an SMTP mail body: CRLF, a dot, CRLF (`SMTP_EOB`).
const MAIL_END: &[u8; 5] = b"\r\n.\r\n";

/// What the bytes of a mail's body so far end with (`n_eob`), as far as
/// the next one's meaning takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LineAt {
    /// Within a line.
    Within,
    /// A CR, which an LF after it ends the line with.
    Cr,
    /// The start of a line: the body's, or after a CRLF.
    Start,
    /// After an LF with no CR before it: the start of a line to a server
    /// that takes one for a line's end, and no line's end where the body
    /// is to end after a CRLF.
    AfterBareLf,
    /// The dot that starts a line, to be doubled.
    Dot,
}

impl LineAt {
    fn after(self, b: u8) -> LineAt {
        match (self, b) {
            (LineAt::Cr, b'\n') => LineAt::Start,
            (_, b'\n') => LineAt::AfterBareLf,
            (_, b'\r') => LineAt::Cr,
            (LineAt::Start | LineAt::AfterBareLf, b'.') => LineAt::Dot,
            _ => LineAt::Within,
        }
    }
}

/// A mail body as SMTP's `DATA` sends it (`cr_eob_read`): a dot that
/// starts a line doubled, after a bare LF as after a CRLF, so that a
/// server that takes either for a line's end finds the body's end only
/// where it is; and the body ended with a line of a single dot, after a
/// CRLF of its own unless the body ends with one. What it gives that it
/// changed waits in its buffer for the reads after; a read with nothing
/// to change goes on as it is.
///
/// A server that takes only a CRLF for a line's end leaves the dot added
/// after a bare LF in the mail: whether any does is watched for
/// (`BACKLOG.md`, "A mail's dot after a bare line feed").
#[derive(Debug)]
pub(crate) struct MailEnd {
    /// What was changed and not yet given, from `at` on.
    buf: Vec<u8>,
    at: usize,
    /// Where in a line the bytes so far end: the body's first starts one.
    line: LineAt,
    /// The source ended (`read_eos`).
    read_eos: bool,
    /// The end's line was added (`processed_eos`).
    ended: bool,
    /// The end was given (`eos`).
    eos: bool,
    /// How many dots the mail's size, where the application gave one, may
    /// still grow by before C's offset cannot hold it (`infilesize`, one
    /// more for each dot added, short of `CURL_OFF_T_MAX`).
    growth: Option<u64>,
}

impl Default for MailEnd {
    fn default() -> MailEnd {
        MailEnd {
            buf: Vec::new(),
            at: 0,
            line: LineAt::Start,
            read_eos: false,
            ended: false,
            eos: false,
            growth: None,
        }
    }
}

impl MailEnd {
    /// The end of a mail of `size`, if the application gave one.
    fn of_size(size: Option<u64>) -> MailEnd {
        let max = u64::try_from(i64::MAX).expect("positive");
        MailEnd {
            growth: size.filter(|&n| n > 0).map(|n| max.saturating_sub(n)),
            ..MailEnd::default()
        }
    }

    /// Read into `dest`, which is not empty, from `below` changed.
    fn read<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        below: &mut Stage<'_, H>,
        dest: &mut [u8],
    ) -> Result<Readout, ErrorKind> {
        let len = dest.len();
        if !self.read_eos && self.held().is_empty() {
            let got = below(cx, dest);
            let (code, n, eos) = match &got {
                Ok(got) => (trace::Code(Ok(())), got.n, got.eos),
                Err(e) => (trace::Code(Err(*e)), 0, false),
            };
            let eos = u8::from(eos);
            trace::of(
                cx,
                Component::Smtp,
                format_args!("cr_eob_read, next_read(len={len}) -> {code}, {n} eos={eos}"),
            );
            let got = got?;
            self.read_eos = got.eos;
            let read = &dest[..got.n];
            if !read.is_empty() {
                if self.passes(read) {
                    // Within a line, and no line's end in it:
                    // given as it came, its end said with the next read.
                    return Ok(Readout {
                        n: got.n,
                        eos: false,
                    });
                }
                self.stuff(read)?;
            }
        }
        if self.read_eos && !self.ended {
            trace::of(
                cx,
                Component::Smtp,
                format_args!("auto-ending mail body with '\\r\\n.\\r\\n'"),
            );
            self.end().map_err(|_| ErrorKind::OutOfMemory)?;
        }
        let n = self.give(dest);
        if self.read_eos && self.held().is_empty() {
            trace::of(
                cx,
                Component::Smtp,
                format_args!("mail body complete, returning EOS"),
            );
            self.eos = true;
        }
        let eos = u8::from(self.eos);
        trace::debug_info(cx, format_args!("cr_eob_read({len}) -> 0, {n}, {eos}"));
        Ok(Readout { n, eos: self.eos })
    }

    /// What it holds to give.
    fn held(&self) -> &[u8] {
        &self.buf[self.at..]
    }

    /// Whether `read` goes on unchanged: it goes on within a line, and
    /// nothing in it may end one.
    fn passes(&self, read: &[u8]) -> bool {
        self.line == LineAt::Within && !read.iter().any(|b| matches!(b, b'\r' | b'\n'))
    }

    /// Take `read` into the buffer, a dot added before what follows a
    /// line's starting dot; a dot the mail's size cannot count fails it
    /// as too large.
    fn stuff(&mut self, read: &[u8]) -> Result<(), ErrorKind> {
        self.compact();
        // A dot at most for each in the read, and one more before its
        // first byte where the last read ended on a line's starting dot.
        let carried = usize::from(self.line == LineAt::Dot);
        let dots = read.iter().filter(|&&b| b == b'.').count() + carried;
        self.buf
            .try_reserve(read.len() + dots)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        for &b in read {
            if self.line == LineAt::Dot {
                if let Some(growth) = self.growth {
                    self.growth = Some(growth.checked_sub(1).ok_or(ErrorKind::TooLarge)?);
                }
                self.buf.try_push(b'.').expect("reserved");
            }
            self.line = self.line.after(b);
            self.buf.try_push(b).expect("reserved");
        }
        Ok(())
    }

    /// Add the line that ends the body: the rest of the end after a CRLF
    /// or an empty body, the line's dot doubled first after a line that
    /// starts with one, or the whole end.
    fn end(&mut self) -> Result<(), OutOfMemory> {
        self.compact();
        let end: &[u8] = match self.line {
            LineAt::Start => &MAIL_END[2..],
            LineAt::Dot => b".\r\n.\r\n",
            LineAt::Within | LineAt::Cr | LineAt::AfterBareLf => MAIL_END,
        };
        self.buf.try_extend_from_slice(end)?;
        self.ended = true;
        Ok(())
    }

    /// Give what it holds into `dest`, as much as fits.
    fn give(&mut self, dest: &mut [u8]) -> usize {
        let held = self.held();
        let n = held.len().min(dest.len());
        dest[..n].copy_from_slice(&held[..n]);
        self.at += n;
        n
    }

    /// The buffer emptied of what was given.
    fn compact(&mut self) {
        if self.at == self.buf.len() {
            self.buf.clear();
            self.at = 0;
        }
    }
}

/// The line ends of a body converted, each LF not after a CR sent as CRLF,
/// or for netascii each LF as CRLF and each CR as CR NUL (`cr_lc_read`).
/// Whatever it gives that holds a converted byte waits in its buffer for
/// the reads after; a read with nothing to convert goes on as it is.
#[derive(Debug, Default)]
pub(crate) struct LineConv {
    /// The body goes in netascii (RFC 764), where a CR ends no line but
    /// before an LF, and any other is CR NUL.
    netascii: bool,
    /// What was converted and not yet given, from `at` on.
    buf: Vec<u8>,
    at: usize,
    /// The source ended.
    read_eos: bool,
    /// The end was given.
    eos: bool,
    /// The last byte read was a CR, which the next LF ends a line with.
    prev_cr: bool,
}

impl LineConv {
    /// Whether `b` may need another byte beside it.
    fn converts(&self, b: u8) -> bool {
        b == b'\n' || (self.netascii && b == b'\r')
    }

    /// Read into `dest`, which is not empty, from `upload` converted.
    fn read<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        upload: &mut Upload,
        dest: &mut [u8],
        pausable: bool,
    ) -> Result<Readout, ErrorKind> {
        if self.eos {
            return Ok(Readout { n: 0, eos: true });
        }
        let len = dest.len();
        if self.at == self.buf.len() {
            if self.read_eos {
                self.eos = true;
                return Ok(Readout { n: 0, eos: true });
            }
            let got = upload.read(cx, dest, pausable)?;
            self.read_eos = got.eos;
            let read = &dest[..got.n];
            if !read.iter().any(|&b| self.converts(b)) {
                // Nothing to convert: given as it came.
                if let Some(&last) = read.last() {
                    self.prev_cr = last == b'\r';
                }
                self.eos = self.read_eos;
                return Ok(self.traced(cx, len, got.n));
            }
            self.convert(read).map_err(|_| ErrorKind::OutOfMemory)?;
        }
        let n = (self.buf.len() - self.at).min(len);
        dest[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        self.eos = self.read_eos && self.at == self.buf.len();
        Ok(self.traced(cx, len, n))
    }

    /// `read`, converted into the buffer, which is empty.
    fn convert(&mut self, read: &[u8]) -> Result<(), OutOfMemory> {
        self.buf.clear();
        self.at = 0;
        let added = read.iter().filter(|&&b| self.converts(b)).count();
        self.buf
            .try_reserve(read.len() + added)
            .map_err(|_| OutOfMemory)?;
        for &b in read {
            // In netascii an LF is a line's end whatever is before it: a
            // CRLF becomes CR NUL CR LF.
            if b == b'\n' && (self.netascii || !self.prev_cr) {
                self.buf.try_push(b'\r').expect("reserved");
            }
            self.prev_cr = b == b'\r';
            self.buf.try_push(b).expect("reserved");
            if b == b'\r' && self.netascii {
                self.buf.try_push(0).expect("reserved");
            }
        }
        Ok(())
    }

    /// A read that gave `n` into room for `len`, traced.
    fn traced<H: Host>(&self, cx: &mut StepCx<'_, H>, len: usize, n: usize) -> Readout {
        let eos = u8::from(self.eos);
        trace::of(
            cx,
            Component::Read,
            format_args!("cr_lc_read(len={len}) -> 0, nread={n}, eos={eos}"),
        );
        Readout { n, eos: self.eos }
    }
}

/// What a request does to an upload's line ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineEnds {
    Kept,
    /// LF made CRLF: under `CURLOPT_CRLF`, or for a text transfer where
    /// LF is the system's line end, everywhere but Windows, which keeps
    /// text's CRLF as it is (`CURL_PREFER_LF_LINEENDS`).
    Converted,
    /// Sent as netascii, TFTP's text: LF made CRLF and CR made CR NUL, so
    /// that what the server makes of it is what was read.
    Netascii,
}

impl LineEnds {
    /// Under `crlf`, or for a text transfer, `ascii`.
    pub(crate) fn of(crlf: bool, ascii: bool) -> LineEnds {
        match crlf || (ascii && !cfg!(windows)) {
            true => LineEnds::Converted,
            false => LineEnds::Kept,
        }
    }

    /// TFTP's, under `crlf` or in the netascii mode, `ascii`: that mode's
    /// own conversion wherever one is made.
    pub(crate) fn tftp(crlf: bool, ascii: bool) -> LineEnds {
        match LineEnds::of(crlf, ascii) {
            LineEnds::Converted if ascii => LineEnds::Netascii,
            ends => ends,
        }
    }
}

/// An upload's size as it goes on the wire: what a head says of the body
/// (a `Content-Length`, RTSP's, SCP's offer of the file). Only the body as
/// sent gives one ([`Body::size`]), so no size of the source can be said
/// of a body a conversion makes longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WireSize(u64);

impl WireSize {
    /// No body's: what a request with none says, as a probe does.
    pub(crate) const EMPTY: WireSize = WireSize(0);

    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

impl Body {
    /// `upload` read as it is.
    pub(crate) fn new(upload: Upload) -> Body {
        Body {
            upload,
            chain: Chain::default(),
        }
    }

    /// `upload` as a request sends it, its line ends as `ends` says,
    /// converted only if it is not known to be empty
    /// (`do_init_reader_stack`, the conversion stage `cr_lc_add`).
    pub(crate) fn sent(upload: Upload, ends: LineEnds) -> Result<Body, OutOfMemory> {
        let mut body = Body::new(upload);
        if ends != LineEnds::Kept && body.upload.size() != Some(0) {
            body.chain.lines = Some(try_box(LineConv {
                netascii: ends == LineEnds::Netascii,
                ..LineConv::default()
            })?);
        }
        Ok(body)
    }

    /// Whether its line ends are converted.
    pub(crate) fn converts_lines(&self) -> bool {
        self.chain.lines.is_some()
    }

    /// Sent chunked: the chunk stage added (`Curl_httpchunk_add_reader`).
    pub(crate) fn chunked(&mut self) -> Result<(), OutOfMemory> {
        self.chain.chunks = Some(ChunkEncoder::new()?);
        Ok(())
    }

    /// Whether it goes chunked.
    pub(crate) fn is_chunked(&self) -> bool {
        self.chain.chunks.is_some()
    }

    /// Sent as a mail's body to SMTP's `DATA`: its dots escaped and its
    /// end marked, above any conversion (`cr_eob_add`); `size` is the
    /// mail's as the application gave it, if it did.
    pub(crate) fn end_as_mail(&mut self, size: Option<u64>) -> Result<(), OutOfMemory> {
        self.chain.mail = Some(try_box(MailEnd::of_size(size))?);
        Ok(())
    }

    /// Sent as a WebSocket's frames (`ws-encode`).
    pub(crate) fn encode_websocket(&mut self) {
        self.chain.ws = Some(WsFrames::default());
    }

    /// Its size as sent, where known (`Curl_creader_total_length`): a
    /// conversion, a mail's escaping or a WebSocket's frames make it
    /// unknown.
    pub(crate) fn size(&self) -> Option<WireSize> {
        if self.chain.lines.is_some() || self.chain.mail.is_some() || self.chain.ws.is_some() {
            return None;
        }
        self.upload.size().map(WireSize)
    }

    /// The source.
    pub(crate) fn upload(&self) -> &Upload {
        &self.upload
    }

    pub(crate) fn upload_mut(&mut self) -> &mut Upload {
        &mut self.upload
    }

    /// Read into `dest`, which is not empty, through the stages
    /// (`Curl_client_read`); the chunk stage asks `trailers` for its
    /// trailers when the source ends.
    pub(crate) fn read<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        dest: &mut [u8],
        pausable: bool,
        trailers: Trailers<H>,
    ) -> Result<Readout, ErrorKind> {
        let Chain {
            chunks,
            mail,
            lines,
            ws,
        } = &mut self.chain;
        let upload = &mut self.upload;
        if let Some(ws) = ws {
            return ws.read(cx, upload, dest, pausable);
        }
        let mut source = |cx: &mut StepCx<'_, H>, dest: &mut [u8]| match lines {
            Some(lines) => lines.read(cx, upload, dest, pausable),
            None => upload.read(cx, dest, pausable),
        };
        let mut below = |cx: &mut StepCx<'_, H>, dest: &mut [u8]| match mail {
            Some(mail) => mail.read(cx, &mut source, dest),
            None => source(cx, dest),
        };
        let Some(chunks) = chunks else {
            return below(cx, dest);
        };
        if let Some(room) = chunks.wants(dest.len()) {
            let got = below(cx, room)?;
            let read = Component::Read;
            if got.n > 0 {
                let n = got.n;
                trace::of(
                    cx,
                    read,
                    format_args!("http_chunk, made chunk of {n} bytes -> 0"),
                );
            }
            let end = if got.eos {
                // The application's trailers, if it gives any
                // (`add_last_chunk`).
                let asks = cx.easy().options().callbacks.rare.trailer.is_some();
                let block = trailers(cx);
                match (&block, asks) {
                    (Ok(_), false) => {
                        trace::of(
                            cx,
                            read,
                            format_args!("http_chunk, added last, empty chunk"),
                        );
                    }
                    (_, _) => {
                        let code = trace::Code(block.as_ref().map(|_| ()).map_err(|&e| e));
                        trace::of(
                            cx,
                            read,
                            format_args!(
                                "http_chunk, added last chunk with trailers from client -> {code}"
                            ),
                        );
                    }
                }
                Some(block?)
            } else {
                None
            };
            chunks
                .got(got.n, end.as_deref())
                .map_err(|_| ErrorKind::OutOfMemory)?;
        }
        let (n, eos) = chunks.take(dest);
        Ok(Readout { n, eos })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `body` read through a mail's end in pieces of `cut` bytes, each
    /// given back into room for `room`.
    fn ended(body: &[u8], cut: usize, room: usize) -> Vec<u8> {
        let mut stage = MailEnd::default();
        let mut out = Vec::new();
        let mut dest = vec![0; room];
        let mut drain = |stage: &mut MailEnd, out: &mut Vec<u8>| {
            while !stage.held().is_empty() {
                let n = stage.give(&mut dest);
                out.extend_from_slice(&dest[..n]);
            }
        };
        for piece in body.chunks(cut) {
            if stage.passes(piece) {
                out.extend_from_slice(piece);
                continue;
            }
            stage.stuff(piece).unwrap();
            drain(&mut stage, &mut out);
        }
        stage.end().unwrap();
        drain(&mut stage, &mut out);
        out
    }

    /// What RFC 5321 makes of `body` (section 4.5.2), a bare LF taken to
    /// end a line too: each dot that starts a line doubled, then a line of
    /// a single dot, after a CRLF unless the body is empty or ends with
    /// one.
    fn stuffed(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut line_start = true;
        for &b in body {
            if b == b'.' && line_start {
                out.push(b'.');
            }
            out.push(b);
            line_start = b == b'\n';
        }
        if !body.is_empty() && !body.ends_with(b"\r\n") {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b".\r\n");
        out
    }

    #[test]
    fn a_mail_s_end_is_the_line_its_body_calls_for() {
        for (body, want) in [
            (&b""[..], &b".\r\n"[..]),
            (b"a", b"a\r\n.\r\n"),
            (b"a\r\n", b"a\r\n.\r\n"),
            (b"a\r", b"a\r\r\n.\r\n"),
            (b"a\n", b"a\n\r\n.\r\n"),
            (b".", b"..\r\n.\r\n"),
            (b"a\r\n.", b"a\r\n..\r\n.\r\n"),
            (b".a\r\n", b"..a\r\n.\r\n"),
            (b"\r\n.\r\n", b"\r\n..\r\n.\r\n"),
            (b"a\n.b", b"a\n..b\r\n.\r\n"),
            (b"a\n.", b"a\n..\r\n.\r\n"),
            (b"a\n.\nb", b"a\n..\nb\r\n.\r\n"),
            (b"a\n.\r\nb", b"a\n..\r\nb\r\n.\r\n"),
            (b"a\r.b", b"a\r.b\r\n.\r\n"),
            (b"a\r\n..b", b"a\r\n...b\r\n.\r\n"),
        ] {
            assert_eq!(ended(body, body.len().max(1), 64), want, "{body:?}");
        }
    }

    /// What a read stuffs is reserved at once, so its pushes, which
    /// expect the room, never grow the buffer.
    #[test]
    fn a_read_s_room_is_reserved_before_it_is_stuffed() {
        let mut stage = MailEnd::default();
        let read = b"a\r\n.b\r\n.c";
        stage.stuff(read).unwrap();
        assert_eq!(stage.held(), b"a\r\n..b\r\n..c");
        assert_eq!(stage.buf.capacity(), read.len() + 2);
    }

    /// A dot added to a mail whose size the application gave grows it by
    /// one, and one that would grow it past the largest offset fails it
    /// as too large, nothing of the read taken; a mail of no size given
    /// grows without limit (`cr_eob_read`).
    #[test]
    fn a_mail_s_size_cannot_grow_past_the_largest_offset() {
        let max = u64::try_from(i64::MAX).unwrap();
        let mut stage = MailEnd::of_size(Some(max - 1));
        stage.stuff(b".a\r\n").unwrap();
        assert_eq!(stage.stuff(b".b\r\n"), Err(ErrorKind::TooLarge));
        let mut stage = MailEnd::of_size(Some(max));
        stage.stuff(b"no dot\r\n").unwrap();
        assert_eq!(stage.stuff(b".a"), Err(ErrorKind::TooLarge));
        for size in [None, Some(0)] {
            let mut stage = MailEnd::of_size(size);
            stage.stuff(b".a\r\n.b\r\n").unwrap();
            assert_eq!(stage.held(), b"..a\r\n..b\r\n");
        }
    }

    /// What was given is let go of before more is taken: the buffer
    /// holds only what is still to give.
    #[test]
    fn what_was_given_is_let_go_of() {
        let mut stage = MailEnd::default();
        let mut dest = [0; 64];
        stage.stuff(b"first.\r\n").unwrap();
        assert_eq!(stage.give(&mut dest), 8);
        stage.stuff(b"second.").unwrap();
        assert_eq!(stage.buf, b"second.");
        assert_eq!(stage.held(), b"second.");
    }

    /// However the body comes and however little room each read has, its
    /// dots are escaped and it ends the same.
    #[test]
    fn a_mail_s_dots_are_escaped_however_its_reads_cut_it() {
        let bodies: [&[u8]; 8] = [
            b"unix\n.\n.dot\n\n..\nend\n.",
            b"line\r\n.dot\r\n..two\r\nend.\r\n.",
            b".\r\n.\r\n.\r\n",
            b"\r\r\n.\n.\r.\r\n.x",
            b"no line ends at all",
            b"\r\n\r\n\r\n",
            b"x\r\n.",
            b"x\r\n.\r",
        ];
        for body in bodies {
            let want = stuffed(body);
            for cut in 1..=body.len() {
                for room in [1, 2, 3, 7, 64] {
                    assert_eq!(ended(body, cut, room), want, "{body:?} {cut} {room}");
                }
            }
        }
    }
}
