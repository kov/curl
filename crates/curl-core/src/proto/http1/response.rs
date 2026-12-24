//! A response's head as it arrives (`lib/http.c`'s `http_parse_headers`
//! and `http_rw_hd`): lines assembled over any split of the input, folded
//! lines joined, the status line read, and the bytes counted against the
//! limits, one line at a time.

use std::fmt;

use curl_alloc::{OutOfMemory, TryVec as _};

use super::fields::{self, BadLine, MAX_HEADERS};
use super::framing::{
    Asked, CodingTale, ConnNegotiate, Framing, FramingError, Meta, Notes, Unsent,
};
use crate::error::ErrorKind;
use crate::options::AuthMethods;
use crate::proto::http::FinalHead;

/// The most one assembled line may be, the byte C's buffer keeps for
/// itself taken off (`CURL_MAX_HTTP_HEADER`).
const MAX_LINE: usize = 100 * 1024 - 1;

/// The room the first line is given, which a head's usual lines fit, so
/// that the line grows only for a longer one, not for each line longer
/// than those before it.
const FIRST_LINE_ROOM: usize = 256;

pub(crate) use crate::report::ResponseVersion as HttpVersion;

/// What the status line said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) version: HttpVersion,
    /// Any three digits.
    pub(crate) code: u16,
}

/// What the request and its connection tell the parser.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Exchange {
    /// The version the request was sent in.
    pub(crate) sent: HttpVersion,
    /// The connection carried a response before this one.
    pub(crate) reused: bool,
    /// A response that is no HTTP may be HTTP/0.9 (`CURLOPT_HTTP09_ALLOWED`).
    pub(crate) allow_09: bool,
    /// The response is RTSP's, whose status line says `RTSP/1.0`
    /// (`checkrtspprefix`).
    pub(crate) rtsp: bool,
    /// What the request asks of the body's framing.
    pub(crate) asked: Asked,
}

/// One line of the head, to be delivered whole, then `then` to be raised:
/// the line counts against the limits only once the handlers have it.
#[derive(Debug)]
pub(crate) struct Line<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) kind: LineKind,
    /// What C says of the line before it delivers it.
    pub(crate) notes: Notes,
    /// A failure C reports before it delivers the line, and raises after
    /// (`http_on_response`, which writes the head's last line on its way
    /// out).
    pub(crate) early: Result<(), HeadError>,
    /// A failure C finds after it delivered the line.
    pub(crate) then: Result<(), HeadError>,
    /// The codings a `Transfer-Encoding` line was read for.
    pub(crate) codings: Option<CodingTale<'a>>,
    /// The methods the response's challenges have offered with this line,
    /// the origin's then the proxy's.
    pub(crate) offered: (AuthMethods, AuthMethods),
    /// A header line's head is a final response's, as its status line
    /// said: none for any other line.
    pub(crate) final_head: Option<FinalHead>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineKind {
    /// The status line, read.
    Status(Status),
    /// A header line, verified.
    Header,
    /// The blank line ending a response's head; an interim one (1xx) is
    /// followed by another response.
    End { interim: bool },
}

/// What a feed produced.
#[derive(Debug)]
pub(crate) enum HeadEvent<'a> {
    Line(Line<'a>),
    /// No HTTP: these bytes and all that follow are an HTTP/0.9 body.
    Http09(&'a [u8]),
}

/// Why a head is refused, each as C says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HeadError {
    /// A line longer than C's line buffer, which C fails silently.
    LineTooLong,
    InvalidStatusLine,
    /// An RTSP status line that is not `RTSP/1.0` and a code, which C
    /// fails silently.
    BadRtspStatus,
    Http09NotAllowed,
    BadSubversion,
    UnknownVersion,
    VersionMismatch {
        sent: u8,
        got: u8,
    },
    BadLine(BadLine),
    TooLarge {
        bytes: u64,
        max: u64,
    },
    BadCode,
    /// A line taken for the end of the head, starting with CR or LF, that
    /// is not exactly CR LF or LF.
    BadTerminator,
    /// A 101 answering a request not sent as HTTP/1.1.
    SwitchedNotHttp11,
    /// A line of a head after the final head ended: a framed protocol's
    /// peer sent a status or a field where only body or trailers go.
    AfterHead,
    /// What a header says of the body is refused.
    Framing(FramingError),
    OutOfMemory,
}

impl HeadError {
    pub(crate) fn kind(&self) -> ErrorKind {
        match self {
            HeadError::LineTooLong => ErrorKind::TooLarge,
            HeadError::InvalidStatusLine
            | HeadError::BadRtspStatus
            | HeadError::VersionMismatch { .. }
            | HeadError::SwitchedNotHttp11
            | HeadError::BadTerminator
            | HeadError::AfterHead
            | HeadError::BadLine(_) => ErrorKind::WeirdServerReply,
            HeadError::Http09NotAllowed
            | HeadError::BadSubversion
            | HeadError::UnknownVersion
            | HeadError::BadCode => ErrorKind::UnsupportedProtocol,
            HeadError::TooLarge { .. } => ErrorKind::RecvError,
            HeadError::Framing(FramingError::BadLength | FramingError::MultipleLocations) => {
                ErrorKind::WeirdServerReply
            }
            HeadError::Framing(FramingError::Returned(_) | FramingError::RefusedWebSocket(_)) => {
                ErrorKind::HttpReturnedError
            }
            HeadError::Framing(FramingError::FileTooLarge) => ErrorKind::FilesizeExceeded,
            HeadError::Framing(FramingError::CannotResume | FramingError::SizeNotOffset) => {
                ErrorKind::RangeError
            }
            HeadError::Framing(
                FramingError::Unsolicited(_)
                | FramingError::ListedAfterChunked(_)
                | FramingError::TooManyCodings
                | FramingError::ChunkedNotLast,
            ) => ErrorKind::BadContentEncoding,
            HeadError::Framing(FramingError::OutOfMemory) | HeadError::OutOfMemory => {
                ErrorKind::OutOfMemory
            }
        }
    }

    /// Whether C says why (`failf`); the others fail with no text.
    pub(crate) fn says(&self) -> bool {
        !matches!(
            self,
            HeadError::LineTooLong
                | HeadError::BadRtspStatus
                | HeadError::OutOfMemory
                | HeadError::Framing(FramingError::OutOfMemory)
        )
    }
}

impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            HeadError::LineTooLong | HeadError::BadRtspStatus | HeadError::OutOfMemory => Ok(()),
            HeadError::Framing(ref e) => e.fmt(f),
            HeadError::InvalidStatusLine => f.write_str("Invalid status line"),
            HeadError::BadTerminator => f.write_str("Invalid header termination"),
            HeadError::Http09NotAllowed => f.write_str("Received HTTP/0.9 when not allowed"),
            HeadError::BadSubversion => f.write_str("Unsupported HTTP/1 subversion in response"),
            HeadError::UnknownVersion => f.write_str("Unsupported HTTP version in response"),
            HeadError::VersionMismatch { sent, got } => {
                write!(f, "Version mismatch (from HTTP/{sent} to HTTP/{got})")
            }
            HeadError::BadLine(bad) => bad.fmt(f),
            HeadError::TooLarge { bytes, max } => {
                write!(f, "Too large response headers: {bytes} > {max}")
            }
            HeadError::BadCode => f.write_str("Unsupported response code in HTTP response"),
            HeadError::SwitchedNotHttp11 => {
                f.write_str("server sent 101 response while not talking HTTP/1.1")
            }
            HeadError::AfterHead => f.write_str("Response head line after the final head"),
        }
    }
}

impl From<OutOfMemory> for HeadError {
    fn from(_: OutOfMemory) -> HeadError {
        HeadError::OutOfMemory
    }
}

/// Where the parser is in a request's responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Reading a head.
    Head,
    /// The final head ended, or the response is HTTP/0.9: what follows is
    /// body.
    Done,
}

/// A request's response heads, fed the bytes as they arrive.
#[derive(Debug)]
pub(crate) struct HeadParser {
    /// The line being assembled, or the one last given out from here, or
    /// refused (`headerb`). A line that comes whole is given out of the
    /// input, and never is here.
    line: Vec<u8>,
    /// `line` was given out, and goes at the next feed.
    given: bool,
    /// A complete header line waits to see whether the next byte folds
    /// onto it.
    maybe_folded: bool,
    /// The blanks a fold leaves are to be passed over, then one space put.
    unfolding: bool,
    /// First lines taken as `HTTP/1.0 200`, beside `HTTP/`.
    aliases: Vec<Vec<u8>>,
    heads: Heads,
}

/// What a request's response heads said, read line by line.
#[derive(Debug)]
struct Heads {
    exchange: Exchange,
    phase: Phase,
    /// Lines of the current head given out (C's `headerline`): 1 is the
    /// status line.
    lines: u32,
    /// The current head's status, once read.
    status: Option<Status>,
    /// A status line was read for this request, an interim one included.
    version_seen: bool,
    /// One of them said HTTP/1.0.
    http10: bool,
    /// The version the last response said.
    last_version: Option<HttpVersion>,
    /// Head bytes of this request's responses (C's `allheadercount`).
    request_bytes: u64,
    /// Of those, the interim heads' up to the last that ended (C's
    /// `deductheadercount`, which a final head resets to no effect: its
    /// own bytes count).
    interim_bytes: u64,
    /// What the heads said so far.
    meta: Meta,
    /// The body's framing, once the final head ended.
    framing: Option<Framing>,
    /// The last header line was refused for what it said.
    refused: bool,
}

impl HeadParser {
    pub(crate) fn new(exchange: Exchange) -> HeadParser {
        HeadParser {
            line: Vec::new(),
            given: false,
            maybe_folded: false,
            unfolding: false,
            aliases: Vec::new(),
            heads: Heads {
                exchange,
                phase: Phase::Head,
                lines: 0,
                status: None,
                version_seen: false,
                http10: false,
                last_version: None,
                request_bytes: 0,
                interim_bytes: 0,
                meta: Meta::default(),
                framing: None,
                refused: false,
            },
        }
    }

    /// As `new`, a first line starting with one of `aliases` also taken
    /// as `HTTP/1.0 200` (`CURLOPT_HTTP200ALIASES`).
    pub(crate) fn with_aliases(
        exchange: Exchange,
        aliases: &crate::options::Lines,
    ) -> Result<HeadParser, OutOfMemory> {
        let mut parser = HeadParser::new(exchange);
        aliases.try_for_each(|alias| {
            let mut owned = Vec::new();
            owned.try_extend_from_slice(alias)?;
            parser.aliases.try_push(owned)
        })?;
        Ok(parser)
    }

    /// What the heads said so far.
    pub(crate) fn meta(&self) -> &Meta {
        &self.heads.meta
    }

    /// The connection is not used again for what this head says: it asks
    /// so (`Connection: close`, a body read until the connection closes),
    /// or its body is abandoned, left on the connection unread.
    pub(crate) fn closes(&self) -> bool {
        self.heads.meta.close() || self.heads.framing == Some(Framing::Abandoned)
    }

    pub(crate) fn meta_mut(&mut self) -> &mut Meta {
        &mut self.heads.meta
    }

    /// The request went without its body, a probe for a challenge
    /// (`req.authneg`).
    pub(crate) fn probe(&self) -> bool {
        self.heads.exchange.asked.auth.probe()
    }

    /// The final head's status, once it ended.
    pub(crate) fn status(&self) -> Option<Status> {
        self.heads
            .status
            .filter(|_| self.heads.phase == Phase::Done)
    }

    /// A response to the request said HTTP/1.0.
    pub(crate) fn saw_http10(&self) -> bool {
        self.heads.http10
    }

    /// The version the last response said, if one came.
    pub(crate) fn last_version(&self) -> Option<HttpVersion> {
        self.heads.last_version
    }

    /// How the body is framed, once the final head ended.
    pub(crate) fn framing(&self) -> Option<Framing> {
        self.heads.framing
    }

    /// Whether the final head has ended: what follows is body.
    #[cfg_attr(not(test), expect(dead_code, reason = "the driver reads framing"))]
    pub(crate) fn is_done(&self) -> bool {
        self.heads.phase == Phase::Done
    }

    /// Head bytes of this request's responses, each line counted once
    /// delivered.
    pub(crate) fn request_bytes(&self) -> u64 {
        self.heads.request_bytes
    }

    /// Bytes read and not given out: a line not ended, or one held to see
    /// whether the next continues it (`state.headerb` at the end).
    pub(crate) fn held(&self) -> &[u8] {
        if self.given { &[] } else { &self.line }
    }

    /// Count `len` bytes just delivered as part of this response's head
    /// against the limits: `held` at the end, or a trailer.
    pub(crate) fn count_delivered(
        &mut self,
        len: u64,
        transfer_bytes: &mut u64,
    ) -> Result<(), HeadError> {
        self.heads.count(len, transfer_bytes)
    }

    /// Whether the server sent nothing that counts: no head but interim
    /// ones, and no `body` bytes (`Curl_http_done`'s "Empty reply from
    /// server").
    pub(crate) fn got_nothing(&self, body: u64) -> bool {
        body + self.heads.request_bytes - self.heads.interim_bytes == 0
    }

    /// Read from `input`; `transfer_bytes` counts head bytes over every
    /// request of the transfer (C's `info.header_size`). Gives how much of
    /// `input` was used and what it made, if anything: feed the rest
    /// again until the head is done. `conn` is where the connection's
    /// Negotiate is.
    pub(crate) fn feed<'s>(
        &'s mut self,
        mut input: &'s [u8],
        transfer_bytes: &mut u64,
        sending: Unsent,
        conn: ConnNegotiate,
    ) -> Result<(usize, Option<HeadEvent<'s>>), HeadError> {
        if self.given {
            self.given = false;
            self.line.clear();
        }
        if self.heads.phase == Phase::Done {
            return Ok((0, None));
        }
        let mut used = 0;
        if self.maybe_folded && !input.is_empty() {
            self.maybe_folded = false;
            if is_blank(input[0]) {
                self.unfold();
            } else {
                // The waiting line was whole.
                return self
                    .line_out(transfer_bytes, sending, conn)
                    .map(|e| (0, Some(e)));
            }
        }
        while !input.is_empty() {
            if self.unfolding {
                let blanks = input.iter().take_while(|&&b| is_blank(b)).count();
                input = &input[blanks..];
                used += blanks;
                if input.is_empty() {
                    break;
                }
                self.push(b" ")?;
                self.unfolding = false;
            }
            let Some(newline) = crate::url::find_byte(input, b'\n') else {
                self.push(input)?;
                used += input.len();
                if self.heads.lines == 0 && self.looks(&self.line) == Looks::No {
                    return self.not_http().map(|e| (used, Some(e)));
                }
                break;
            };
            // A line after the first that comes whole, with the byte that
            // says it is not continued, need not be kept.
            let (line, after) = input.split_at(newline + 1);
            if self.heads.lines > 0
                && self.line.is_empty()
                && line.len() <= MAX_LINE
                && (is_newline(line[0]) || after.first().is_some_and(|&b| !is_blank(b)))
            {
                return self
                    .whole_out(line, transfer_bytes, sending, conn)
                    .map(|e| (used + line.len(), Some(e)));
            }
            self.push(line)?;
            input = after;
            used += newline + 1;
            if self.heads.lines == 0 {
                if self.looks(&self.line) == Looks::No {
                    return self.not_http().map(|e| (used, Some(e)));
                }
            } else if !self.line.is_empty() && !is_newline(self.line[0]) {
                match input.first() {
                    Some(&b) if is_blank(b) => {
                        self.unfold();
                        continue;
                    }
                    Some(_) => {}
                    None => {
                        self.maybe_folded = true;
                        return Ok((used, None));
                    }
                }
            }
            return self
                .line_out(transfer_bytes, sending, conn)
                .map(|e| (used, Some(e)));
        }
        Ok((used, None))
    }

    /// Read one whole line, as HTTP/2 and HTTP/3 hand them on
    /// (`Curl_http_write_resp_hd`, which goes to `http_rw_hd`): the
    /// status line `HTTP/2 200 \r\n`, each field `name: value\r\n` and
    /// the blank line, with no folding, no line held back, no limit on a
    /// line's length and no HTTP/0.9.
    pub(crate) fn line<'s>(
        &'s mut self,
        line: &'s [u8],
        transfer_bytes: &mut u64,
        sending: Unsent,
        conn: ConnNegotiate,
    ) -> Result<HeadEvent<'s>, HeadError> {
        // The peer's framing decides when a line comes: one after the
        // final head is its error, not ours.
        if self.heads.phase != Phase::Head {
            return Err(HeadError::AfterHead);
        }
        self.line.clear();
        self.whole_out(line, transfer_bytes, sending, conn)
    }

    /// Read a new head, in `sent`, as a request upgraded on a 101 is
    /// answered again (`Curl_http2_upgrade`'s `header` and `headerline`):
    /// what the 101's head said goes, what was counted stays.
    pub(crate) fn restart(&mut self, sent: HttpVersion) {
        self.heads.exchange.sent = sent;
        self.heads.phase = Phase::Head;
        self.line.clear();
        self.given = false;
        self.heads.lines = 0;
        self.heads.status = None;
        self.heads.meta = Meta::default();
        self.heads.framing = None;
        self.heads.refused = false;
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), HeadError> {
        if self.line.len() + bytes.len() > MAX_LINE {
            // C's buffer is freed as it overflows (`curlx_dyn_addn`), so
            // none of the line is given out as the request ends.
            self.line = Vec::new();
            return Err(HeadError::LineTooLong);
        }
        self.first_room(bytes.len())?;
        Ok(self.line.try_extend_from_slice(bytes)?)
    }

    /// The line's room made, the first time it is needed, for `len`
    /// bytes or `FIRST_LINE_ROOM`, whichever is more.
    fn first_room(&mut self, len: usize) -> Result<(), OutOfMemory> {
        if self.line.capacity() == 0 {
            self.line.try_reserve_exact(len.max(FIRST_LINE_ROOM))?;
        }
        Ok(())
    }

    /// The next line continues this one: its line end and trailing
    /// blanks go, and one space joins them (`Curl_http_to_fold`).
    fn unfold(&mut self) {
        if self.line.last() == Some(&b'\n') {
            self.line.pop();
        }
        if self.line.last() == Some(&b'\r') {
            self.line.pop();
        }
        while self.line.last().is_some_and(|&b| is_blank(b)) {
            self.line.pop();
        }
        self.unfolding = true;
    }

    /// Whether the start of a first line can be a status line: it
    /// starts as `HTTP/` or an alias does, or for RTSP as `RTSP/`, as far
    /// as either goes, in any case (`checkhttpprefix`, `checkrtspprefix`).
    /// Under five bytes, it may yet not be.
    fn looks(&self, line: &[u8]) -> Looks {
        let starts = |prefix: &[u8]| {
            let n = line.len().min(prefix.len());
            line[..n].eq_ignore_ascii_case(&prefix[..n])
        };
        let looks = if self.heads.exchange.rtsp {
            starts(b"RTSP/")
        } else {
            starts(b"HTTP/") || self.aliases.iter().any(|a| starts(a))
        };
        if !looks {
            Looks::No
        } else if line.len() >= 5 {
            Looks::Yes
        } else {
            Looks::Maybe
        }
    }

    /// The first line is no HTTP: HTTP/0.9, where that can be.
    fn not_http(&mut self) -> Result<HeadEvent<'_>, HeadError> {
        if self.heads.version_seen || self.heads.exchange.reused {
            return Err(HeadError::InvalidStatusLine);
        }
        if !self.heads.exchange.allow_09 {
            return Err(HeadError::Http09NotAllowed);
        }
        self.heads.phase = Phase::Done;
        self.given = true;
        Ok(HeadEvent::Http09(&self.line))
    }

    /// Give out the complete line in `line`.
    fn line_out(
        &mut self,
        transfer_bytes: &mut u64,
        sending: Unsent,
        conn: ConnNegotiate,
    ) -> Result<HeadEvent<'_>, HeadError> {
        self.given = true;
        self.heads.read(&self.line, transfer_bytes, sending, conn)
    }

    /// Give out `line`, complete, where it lies in the input. One refused
    /// is kept, for `failed_codings`.
    fn whole_out<'s>(
        &'s mut self,
        line: &'s [u8],
        transfer_bytes: &mut u64,
        sending: Unsent,
        conn: ConnNegotiate,
    ) -> Result<HeadEvent<'s>, HeadError> {
        debug_assert!(self.line.is_empty(), "a line is given out in order");
        let read = self.heads.read(line, transfer_bytes, sending, conn);
        if read.is_err() {
            self.given = true;
            self.line.try_extend_from_slice(line)?;
        }
        read
    }

    /// The codings of the header line a feed refused, if it was a
    /// `Transfer-Encoding` list that was read.
    pub(crate) fn failed_codings(&self) -> Option<CodingTale<'_>> {
        let tale = self
            .heads
            .meta
            .coding_tale(&self.line, &self.heads.exchange.asked);
        tale.filter(|_| self.heads.refused)
    }

    /// Lines of the final head given out, its status line among them.
    pub(crate) fn lines(&self) -> u32 {
        self.heads.lines
    }
}

impl Heads {
    /// Read `line`, complete (`http_rw_hd`).
    fn read<'s>(
        &'s mut self,
        line: &'s [u8],
        transfer_bytes: &mut u64,
        sending: Unsent,
        conn: ConnNegotiate,
    ) -> Result<HeadEvent<'s>, HeadError> {
        let mut note = Notes::default();
        // An error said before the line is delivered, and raised after.
        let mut first = Ok(());
        let mut bad_code = false;
        let mut switched_late = false;
        // A line starting with CR or LF ends the head only as exactly
        // CR LF or LF: anything after the CR is refused before the line
        // goes anywhere (`http_rw_hd`).
        if is_newline(line[0]) && line != b"\n" && line != b"\r\n" {
            return Err(HeadError::BadTerminator);
        }
        let kind = if is_newline(line[0]) && self.status.is_none() {
            // A head ending before any status line, a blank first line
            // an alias that is empty took for one: its code is C's none,
            // 0, which no response has (`http_on_response`).
            self.phase = Phase::Done;
            bad_code = true;
            LineKind::End { interim: false }
        } else if is_newline(line[0]) {
            let status = self.status.expect("checked above");
            // Below 100 is no response C knows (`http_on_response`).
            bad_code = status.code < 100;
            // A 101 nothing was asked to upgrade to is the final response,
            // its body all that follows until the connection closes, with
            // nothing its headers say of it read; to a request not sent as
            // HTTP/1.1 it is refused once its head is delivered
            // (`http_on_101_upgrade`).
            let switched = status.code == 101;
            let interim = (100..200).contains(&status.code) && !switched;
            if switched {
                self.phase = Phase::Done;
                if self.exchange.sent == HttpVersion::Http11 {
                    self.framing = Some(Framing::UntilClose);
                } else {
                    switched_late = true;
                }
            } else if interim {
                self.lines = 0;
                self.status = None;
            } else {
                self.phase = Phase::Done;
                if !bad_code {
                    let (said, framing) =
                        self.meta
                            .decide(status, &self.exchange.asked, sending, conn);
                    note = said;
                    match framing {
                        Ok(framing) => self.framing = Some(framing),
                        Err(e) => first = Err(HeadError::Framing(e)),
                    }
                }
            }
            LineKind::End { interim }
        } else {
            self.lines += 1;
            let kind = if self.lines == 1 {
                let status = if self.exchange.rtsp {
                    read_rtsp_status(line)?
                } else {
                    read_status(line)?
                };
                if status.version.major() != self.exchange.sent.major() {
                    return Err(HeadError::VersionMismatch {
                        sent: self.exchange.sent.major(),
                        got: status.version.major(),
                    });
                }
                self.status = Some(status);
                self.version_seen = true;
                self.http10 |= status.version == HttpVersion::Http10;
                self.last_version = Some(status.version);
                note = Notes::one(self.meta.on_status(status));
                LineKind::Status(status)
            } else {
                LineKind::Header
            };
            fields::verify_line(line, self.lines).map_err(HeadError::BadLine)?;
            if kind == LineKind::Header {
                let status = self.status.expect("headers follow their status line");
                let following = self.meta.follow().is_some();
                let heard = self.meta.on_header(
                    line,
                    status,
                    FinalHead::of(status.code),
                    &self.exchange.asked,
                );
                self.refused = heard.is_err();
                note = Notes::one(heard.map_err(HeadError::Framing)?);
                // A location to follow (`http_header_l`).
                if !following && self.meta.follow().is_some() {
                    let auth = &self.exchange.asked.auth;
                    let negotiate = auth.host.picked() == AuthMethods::NEGOTIATE
                        || auth.proxy.picked() == AuthMethods::NEGOTIATE;
                    self.meta
                        .perhaps_rewind(sending, negotiate, conn, &mut note);
                }
            }
            kind
        };
        let counted = self.count(line.len() as u64, transfer_bytes);
        // A 1xx's head, a 101's among them, is no answer of the request's
        // (`deductheadercount`).
        let switched = self.status.is_some_and(|s| s.code == 101);
        if kind == (LineKind::End { interim: true })
            || (kind == (LineKind::End { interim: false }) && switched)
        {
            self.interim_bytes = self.request_bytes;
        }
        // Below 200, C writes the line before it looks at the code.
        let then = counted
            .and_then(|()| (!bad_code).then_some(()).ok_or(HeadError::BadCode))
            .and_then(|()| {
                (!switched_late)
                    .then_some(())
                    .ok_or(HeadError::SwitchedNotHttp11)
            });
        let codings = match kind {
            LineKind::Header => self.meta.coding_tale(line, &self.exchange.asked),
            _ => None,
        };
        // Made from the status its line read, as the framing's was.
        let final_head = match kind {
            LineKind::Header => self.status.and_then(|s| FinalHead::of(s.code)),
            LineKind::Status(_) | LineKind::End { .. } => None,
        };
        Ok(HeadEvent::Line(Line {
            bytes: line,
            kind,
            notes: note,
            early: first,
            then,
            codings,
            offered: self.meta.offered(),
            final_head,
        }))
    }

    fn count(&mut self, len: u64, transfer_bytes: &mut u64) -> Result<(), HeadError> {
        count_head(len, &mut self.request_bytes, transfer_bytes)
    }
}

/// Count a delivered head line, or trailer, against the limits
/// (`Curl_bump_headersize`): 300 KiB for a request's heads, twenty times
/// that for the transfer's.
pub(crate) fn count_head(
    len: u64,
    request_bytes: &mut u64,
    transfer_bytes: &mut u64,
) -> Result<(), HeadError> {
    let max = MAX_HEADERS as u64;
    if len >= max {
        return Err(HeadError::TooLarge {
            bytes: *request_bytes + len,
            max,
        });
    }
    *transfer_bytes += len;
    *request_bytes += len;
    if *request_bytes > max {
        Err(HeadError::TooLarge {
            bytes: *request_bytes,
            max,
        })
    } else if *transfer_bytes > max * 20 {
        Err(HeadError::TooLarge {
            bytes: *transfer_bytes,
            max: max * 20,
        })
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Looks {
    No,
    Maybe,
    Yes,
}

/// Read a status line: `HTTP/1.0` or `HTTP/1.1` and three digits,
/// whatever follows them, or `HTTP/2` or `HTTP/3`, three digits and a
/// blank; blanks may lead. Any other line that got this far starts with
/// `HTTP/` in some case, which makes it a 200 in HTTP/1.0 (C's
/// `HTTP200ALIASES` check, which always knows `HTTP/`).
fn read_status(line: &[u8]) -> Result<Status, HeadError> {
    const ALIAS: Status = Status {
        version: HttpVersion::Http10,
        code: 200,
    };
    let start = line.iter().take_while(|&&b| is_blank(b)).count();
    let p = &line[start..];
    let digits = |d: &[u8]| -> Option<u16> {
        let d = d.get(..3)?;
        d.iter().all(u8::is_ascii_digit).then(|| {
            d.iter()
                .fold(0, |code, &digit| code * 10 + u16::from(digit - b'0'))
        })
    };
    let Some(after) = p.strip_prefix(b"HTTP/") else {
        return Ok(ALIAS);
    };
    match after.first() {
        Some(b'1') => {
            let version = match after.get(1..4) {
                Some([b'.', b'0', b]) if is_blank(*b) => HttpVersion::Http10,
                Some([b'.', b'1', b]) if is_blank(*b) => HttpVersion::Http11,
                _ => return Err(HeadError::BadSubversion),
            };
            let code = digits(&after[4..]).ok_or(HeadError::BadSubversion)?;
            Ok(Status { version, code })
        }
        Some(&major @ (b'2' | b'3')) => {
            let version = if major == b'2' {
                HttpVersion::Http2
            } else {
                HttpVersion::Http3
            };
            if !after.get(1).is_some_and(|&b| is_blank(b)) {
                return Ok(ALIAS);
            }
            match digits(&after[2..]) {
                Some(code) if after.get(5).is_some_and(|&b| is_blank(b)) => {
                    Ok(Status { version, code })
                }
                _ => Ok(ALIAS),
            }
        }
        _ => Err(HeadError::UnknownVersion),
    }
}

/// Read an RTSP status line: a word of at most 32 bytes up to the first
/// space, which trimmed of blanks says `RTSP/1.0`, then one space and a
/// number of at most 999. RTSP is taken as HTTP/1.1.
fn read_rtsp_status(line: &[u8]) -> Result<Status, HeadError> {
    // C reads the line as a string: a zero byte ends it.
    let line = &line[..line.iter().position(|&b| b == 0).unwrap_or(line.len())];
    let word_end = line.iter().position(|&b| b == b' ').unwrap_or(line.len());
    let word = &line[..word_end];
    // An empty word is no `RTSP/1.0` either, below.
    if word.len() > 32 || word_end == line.len() {
        return Err(HeadError::BadRtspStatus);
    }
    let digits = line[word_end + 1..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let number = &line[word_end + 1..word_end + 1 + digits];
    let code = number.iter().try_fold(0u16, |n, &d| {
        let n = n * 10 + u16::from(d - b'0');
        (n <= 999).then_some(n)
    });
    let trimmed = {
        let start = word
            .iter()
            .position(|&b| !is_blank(b))
            .unwrap_or(word.len());
        let stop = word
            .iter()
            .rposition(|&b| !is_blank(b))
            .map_or(start, |p| p + 1);
        &word[start..stop]
    };
    match code {
        Some(code) if digits > 0 && trimmed == b"RTSP/1.0" => Ok(Status {
            version: HttpVersion::Http11,
            code,
        }),
        _ => Err(HeadError::BadRtspStatus),
    }
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_newline(b: u8) -> bool {
    b == b'\r' || b == b'\n'
}

#[cfg(test)]
mod tests;
