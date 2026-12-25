//! What a response's head says about its body and its connection, applied
//! as each line arrives with C's gates (`http_statusline`,
//! `http_header_c`, `http_header_t`, `Curl_build_unencoding_stack`), and
//! the body's framing folded from it at the head's end (`http_on_response`,
//! `http_size`).

use crate::coding::Named;
use std::fmt;
use std::num::NonZeroU64;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryVec as _};

use super::fields;
use super::response::{HttpVersion, Status};
use crate::auth::http::{AuthAct, AuthAsked, Heard, HeardNote, Offered, Side};
use crate::date::{self, BadDate};
use crate::options::{AuthMethods, Resume, TimeCondition, Unmet};
use crate::proto::http::FinalHead;

/// The most transfer codings a response may stack (`MAX_ENCODE_STACK`).
const MAX_CODINGS: u8 = 5;

/// What the request asks of the response's framing.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Asked {
    /// No body is wanted (`CURLOPT_NOBODY`, a HEAD).
    pub(crate) head: bool,
    /// `Content-Length` is not read (`CURLOPT_IGNORE_CONTENT_LENGTH`).
    pub(crate) ignore_length: bool,
    pub(crate) max_filesize: Option<NonZeroU64>,
    /// Transfer codings other than chunked are decoded
    /// (`CURLOPT_TRANSFER_ENCODING`).
    pub(crate) decode_codings: bool,
    /// Transfer codings are passed on undecoded
    /// (`CURLOPT_HTTP_TRANSFER_DECODING` off).
    pub(crate) raw_codings: bool,
    /// A code of 400 or more fails the response (`CURLOPT_FAILONERROR`).
    pub(crate) fail_on_error: bool,
    /// Where a GET resumes: a 416 does not fail it, and the response
    /// must start there. C's -1, the end, is where none starts, and a
    /// document of unknown size is whole at it.
    pub(crate) resume_from: Option<Resume>,
    /// A redirect's `Location:` is followed (`CURLOPT_FOLLOWLOCATION`).
    pub(crate) follow: bool,
    /// What the request knows of authenticating, for a 401 to act on.
    pub(crate) auth: AuthAsked,
    /// The connection goes through an HTTP proxy, whose
    /// `Proxy-Connection` then says whether it stays open.
    pub(crate) http_proxy: bool,
    /// What the document's time must meet, unless the request asks for a
    /// range (`state.range`).
    pub(crate) time_condition: Option<TimeCondition>,
    /// The request went to an HTTP proxy that sends it on, whose 407
    /// alone is the proxy's to read (`origin_is_proxy`): through a
    /// tunnel, or to a host reached without one, it is the origin's.
    pub(crate) forwarded: bool,
    /// The request asks for a WebSocket, which only a 101 answers.
    pub(crate) websocket: bool,
    /// The request is RTSP's, whose body without a size is none, not one
    /// read to the close (RFC 2326, section 4.4).
    pub(crate) rtsp: bool,
}

/// How the body after a final head ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    /// There is none to read.
    None,
    Length(u64),
    Chunked,
    /// When the connection closes.
    UntilClose,
    /// None is read: the transfer ends at the head, and whatever follows
    /// it goes with the connection.
    Abandoned,
}

/// Something C says of a head as it reads it (`infof`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Note {
    Http10Close,
    Http10KeepAlive,
    ProxyKeepAlive,
    ProxyClose,
    LengthOverflow,
    AssumeClose,
    AlreadyDownloaded,
    SizeWhileIgnoring,
    IgnoringBody,
    /// A challenge asked again for the method the request used, or
    /// could not be read.
    AuthProblem(AuthMethods),
    /// A second Digest challenge, not read.
    DuplicateDigest,
    /// A Digest challenge whose algorithm the build lacks, passed over.
    UnusableDigest,
    /// What a challenge line has C say, given out one by one by
    /// `Notes::iter`.
    Heard(Heard),
    /// The body is to be read again from the application.
    NeedRewind,
    /// The connection closes rather than carry the rest of the body,
    /// this much or an unknown amount, for a request answered already;
    /// Negotiate in use with neither peer started, said so.
    CloseInstead(Left, Ongoing),
    /// The connection closes as the origin's or the forwarding proxy's
    /// Negotiate challenge was taken: authenticating goes wrong.
    ClosedNegotiating,
    /// The document fails the time condition.
    Unmet(Unmet),
    /// And the transfer ends as if the server had said 304: given out
    /// after `Unmet` by `Notes::iter`.
    Simulate304,
}

impl Note {
    /// Said as the final head's body is made ready for, once what the
    /// head says of the request is acted on (`http_firstwrite`,
    /// `http_size`).
    pub(crate) fn of_body(self) -> bool {
        matches!(
            self,
            Note::AlreadyDownloaded
                | Note::SizeWhileIgnoring
                | Note::IgnoringBody
                | Note::Unmet(_)
                | Note::Simulate304
        )
    }
}

/// What C says of a line before it delivers it: at most four notes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Notes([Option<Note>; 4]);

impl Notes {
    pub(crate) fn one(note: Option<Note>) -> Notes {
        Notes([note, None, None, None])
    }

    pub(crate) fn push(&mut self, note: Note) {
        let free = self.0.iter_mut().find(|n| n.is_none());
        *free.expect("at most four notes to a line") = Some(note);
    }

    /// How many of the four slots are taken.
    #[cfg(test)]
    pub(crate) fn taken(&self) -> usize {
        self.0.iter().flatten().count()
    }

    /// Whether there are none, as for most lines: the slots fill from
    /// the first.
    pub(crate) fn is_empty(&self) -> bool {
        self.0[0].is_none()
    }

    /// The notes, a challenge line's one by one, and what an unmet time
    /// condition comes to after it.
    pub(crate) fn iter(&self) -> impl Iterator<Item = Note> + '_ {
        self.0.iter().flatten().flat_map(|&note| {
            let (one, then, heard) = match note {
                Note::Heard(heard) => (None, None, Some(heard)),
                Note::Unmet(_) => (Some(note), Some(Note::Simulate304), None),
                note => (Some(note), None, None),
            };
            let heard = heard.into_iter().flat_map(Heard::notes).map(|n| match n {
                HeardNote::Problem(method) => Note::AuthProblem(method),
                HeardNote::DuplicateDigest => Note::DuplicateDigest,
                HeardNote::UnusableDigest => Note::UnusableDigest,
            });
            one.into_iter().chain(then).chain(heard)
        })
    }
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Note::Http10Close => "HTTP 1.0, assume close after body",
            Note::Http10KeepAlive => "HTTP/1.0 connection set to keep alive",
            Note::ProxyKeepAlive => "HTTP/1.0 proxy connection set to keep alive",
            Note::ProxyClose => "HTTP/1.1 proxy connection set close",
            Note::LengthOverflow => "Overflow Content-Length: value",
            Note::AssumeClose => "no chunk, no close, no size. Assume close to signal end",
            Note::AlreadyDownloaded => "The entire document is already downloaded",
            Note::SizeWhileIgnoring => "setting size while ignoring",
            Note::IgnoringBody => "Ignoring the response-body",
            Note::AuthProblem(method) => {
                return write!(f, "{} authentication problem, ignoring.", method.name());
            }
            Note::DuplicateDigest => "Ignoring duplicate digest auth header.",
            Note::UnusableDigest => "Ignoring unusable Digest algorithm.",
            Note::NeedRewind => "Need to rewind upload for next request",
            Note::CloseInstead(left, ongoing) => {
                if *ongoing == Ongoing::Negotiate {
                    f.write_str("NEGOTIATE send, ")?;
                }
                return match left {
                    Left::Bytes(n) => write!(f, "close instead of sending {n} more bytes"),
                    Left::Unknown | Left::Nothing => {
                        f.write_str("close instead of sending unknown amount of more bytes")
                    }
                };
            }
            Note::ClosedNegotiating => "Connection closure while negotiating auth (HTTP 1.0?)",
            Note::Unmet(unmet) => return write!(f, "{unmet}"),
            Note::Simulate304 => "Simulate an HTTP 304 response",
            Note::Heard(_) => unreachable!("given out one by one by `Notes::iter`"),
        })
    }
}

/// Why what a head says is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FramingError {
    BadLength,
    FileTooLarge,
    /// A transfer coding the request did not ask to decode.
    Unsolicited(Vec<u8>),
    ListedAfterChunked(Vec<u8>),
    TooManyCodings,
    ChunkedNotLast,
    /// A second `Location` that says something else.
    MultipleLocations,
    /// The response's code is an error the request asked to fail on.
    Returned(u16),
    /// A final response to a request for a WebSocket.
    RefusedWebSocket(u16),
    /// The response to a resumed GET starts elsewhere than asked.
    CannotResume,
    /// A 416 to a resumed GET says the document's size, and it is not
    /// where the GET resumes.
    SizeNotOffset,
    OutOfMemory,
}

/// What a `Content-Range` says, as far as it is read: from its first
/// digit or `*`, whatever is before (`bytes `, `bytes: `, nothing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContentRange {
    /// `N-...`: a range starting at `N`, none if `N` is too large.
    Starts(Option<u64>),
    /// `*/size`: no range satisfied, of a document of `size` bytes; none
    /// if no size, too large a one, or more than the line's end after it.
    Unsatisfied(Option<u64>),
    /// Anything else.
    Other,
}

impl ContentRange {
    pub(crate) fn read(v: &[u8]) -> ContentRange {
        // A number as C reads it, a signed 64-bit one.
        let number = |digits: &[u8]| {
            std::str::from_utf8(digits)
                .ok()
                .and_then(|d| d.parse::<i64>().ok())
                .and_then(|n| u64::try_from(n).ok())
        };
        let at = v
            .iter()
            .position(|&b| b.is_ascii_digit() || b == b'*')
            .unwrap_or(v.len());
        let v = &v[at..];
        let digits = v.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            return ContentRange::Starts(number(&v[..digits]));
        }
        let Some(total) = v.strip_prefix(b"*/") else {
            return ContentRange::Other;
        };
        let digits = total.iter().take_while(|b| b.is_ascii_digit()).count();
        let ends = matches!(
            skip_blanks(&total[digits..]).first(),
            None | Some(b'\r' | b'\n')
        );
        ContentRange::Unsatisfied(number(&total[..digits]).filter(|_| ends))
    }
}

impl FramingError {
    /// The reason of one that names a coding the peer sent, in three
    /// parts, the coding's bytes as they are between the others, as C's
    /// `failf` with `%s` writes them; `None` for one that names none.
    pub(crate) fn naming(&self) -> Option<[&[u8]; 3]> {
        match self {
            FramingError::Unsolicited(n) => {
                Some([b"Unsolicited Transfer-Encoding (", n, b") found"])
            }
            FramingError::ListedAfterChunked(n) => {
                Some([b"A Transfer-Encoding (", n, b") was listed after chunked"])
            }
            _ => None,
        }
    }
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Shown lossily here, where text is needed; the failure is said
        // with the coding's bytes (`naming`).
        let name = |n| curl_alloc::Lossy(n);
        match self {
            FramingError::BadLength => f.write_str("Invalid Content-Length: value"),
            FramingError::FileTooLarge => f.write_str("Maximum file size exceeded"),
            FramingError::Unsolicited(n) => {
                write!(f, "Unsolicited Transfer-Encoding ({}) found", name(n))
            }
            FramingError::ListedAfterChunked(n) => write!(
                f,
                "A Transfer-Encoding ({}) was listed after chunked",
                name(n)
            ),
            FramingError::TooManyCodings => write!(
                f,
                "Reject response exceeding limit of {MAX_CODINGS} transfer encodings"
            ),
            FramingError::ChunkedNotLast => {
                f.write_str("Reject response due to 'chunked' not being the last Transfer-Encoding")
            }
            FramingError::MultipleLocations => f.write_str("Multiple Location headers"),
            FramingError::Returned(code) => {
                write!(f, "The requested URL returned error: {code}")
            }
            FramingError::RefusedWebSocket(code) => {
                write!(f, "Refused WebSocket upgrade: {code}")
            }
            FramingError::CannotResume => {
                f.write_str("HTTP server does not seem to support byte ranges. Cannot resume.")
            }
            FramingError::SizeNotOffset => {
                f.write_str("Cannot resume: remote file size differs from offset")
            }
            FramingError::OutOfMemory => Ok(()),
        }
    }
}

impl From<OutOfMemory> for FramingError {
    fn from(_: OutOfMemory) -> FramingError {
        FramingError::OutOfMemory
    }
}

/// Whether a final response with `code` fails the request, once what it
/// led to in authenticating is known (`http_should_fail`).
fn should_fail(code: u16, asked: &Asked, auth: &AuthAct) -> bool {
    asked.fail_on_error
        && code >= 400
        && !(asked.resume_from.is_some() && code == 416)
        && auth.fails(code, &asked.auth)
}

/// What a request's response heads said so far.
#[derive(Debug, Default)]
pub(crate) struct Meta {
    /// The current response may carry no body (1xx, 204, 304).
    bodyless: bool,
    /// The body's size, from `Content-Length` or the status.
    size: Option<u64>,
    chunked: bool,
    /// Transfer decoders stacked, chunked among them.
    codings: u8,
    /// `chunked` and `codings` before the last `Transfer-Encoding` line,
    /// for its trace to be told again.
    codings_before: (bool, u8),
    /// The last header line was a `Transfer-Encoding` list, read.
    walked: bool,
    /// The transfer codings other than chunked, in the order listed.
    transfer: [Option<Named>; MAX_CODINGS as usize],
    /// A transfer coding other than chunked makes `Content-Length` void.
    length_void: bool,
    /// The connection closes after the response.
    close: bool,
    /// The response came on a stream of a connection that multiplexes,
    /// HTTP/2's or HTTP/3's, which no stream's end closes.
    multiplexed: bool,
    /// Where the response points (`req.location`).
    location: Option<Vec<u8>>,
    /// The location came with a redirect and is to be followed
    /// (`req.newurl`).
    follow: bool,
    /// The response announced trailers.
    trailer: bool,
    /// `Content-Range` starts at the offset the GET resumes at.
    content_range: bool,
    /// `Content-Range` with no start, on a success: the whole document
    /// comes, and the resume is off (`resume_from = 0`).
    whole: bool,
    /// The body is read and dropped: a 416 to a resumed GET
    /// (`ignorebody`).
    ignore_body: bool,
    /// What a 401's and a 407's challenges offered.
    challenges: Offered,
    /// What the final head led to in authenticating.
    auth: AuthAct,
    /// A 417 refused the library's own `Expect: 100-continue`: the
    /// request is made again without it.
    expect_refused: bool,
    /// The body is read again for the next request, and what is left of
    /// it now is sent to be dropped (`Curl_creader_will_rewind`).
    rewinds: bool,
    /// The document's `Last-Modified`, read for a time condition; 0 for
    /// none or one that cannot be read (`timeofdoc`).
    doc_time: i64,
    /// The document failed the time condition, and the transfer ends at
    /// the head.
    unmet: bool,
}

/// What of the request's body is still to go as its response is read:
/// what `http_perhapsrewind` weighs when the response asks for another
/// request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Unsent {
    /// The body comes from the application, which reads it again to send
    /// it again (`Curl_creader_needs_rewind`).
    pub(crate) rereads: bool,
    pub(crate) left: Left,
    /// Not all of it went, and the head announced it by the library's own
    /// `Expect: 100-continue`: a 417 has the request made again without
    /// that header, which one the application gave would go with again.
    pub(crate) expects: bool,
}

/// What is left of a body to send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Left {
    /// All of it went, or there is none.
    #[default]
    Nothing,
    Bytes(u64),
    /// Its size is not known.
    Unknown,
}

/// Less than this left to send goes, to keep the connection
/// (`little_upload_remains`).
const LITTLE_LEFT: u64 = 2000;

/// The authenticating in progress a closing connection is said to cut
/// short (`ongoing_auth`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Ongoing {
    #[default]
    None,
    Negotiate,
}

/// Where the connection's Negotiate is as a response is read, for what
/// the response leads to (`http_perhapsrewind`,
/// `http_check_auth_closure`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ConnNegotiate {
    /// It started, with either peer (`!= CURL_NEGO_AUTH_NONE`).
    pub(crate) started: bool,
    /// The origin's challenge was taken, the request to go again on the
    /// connection (`CURL_NEGO_AUTH_RECV`).
    pub(crate) taken: bool,
    /// The proxy's challenge was, likewise.
    pub(crate) proxy_taken: bool,
}

impl Meta {
    /// The stream is not to be trusted again (`streamclose`): the
    /// connection closes after the response, unless it multiplexes.
    fn stream_close(&mut self) {
        if !self.multiplexed {
            self.close = true;
        }
    }

    /// The response asks for another request (`http_perhapsrewind`), by
    /// a location to follow or at its end for credentials: a body the
    /// application gives is to be read again, and the connection closes
    /// rather than carry the rest of it for nothing, unless it closes
    /// anyway, little is left, or Negotiate, the method `negotiate` says
    /// is picked, started on the connection.
    pub(crate) fn perhaps_rewind(
        &mut self,
        sending: Unsent,
        negotiate: bool,
        conn: ConnNegotiate,
        note: &mut Notes,
    ) {
        if sending.rereads {
            note.push(Note::NeedRewind);
            self.rewinds = true;
        }
        if self.close {
            return;
        }
        let abort = match sending.left {
            Left::Nothing => false,
            Left::Bytes(n) => n >= LITTLE_LEFT,
            Left::Unknown => true,
        };
        // Negotiate goes on with what it started, on this connection.
        if abort && !(negotiate && conn.started) {
            let ongoing = if negotiate {
                Ongoing::Negotiate
            } else {
                Ongoing::None
            };
            note.push(Note::CloseInstead(sending.left, ongoing));
            self.stream_close();
        }
    }

    /// The body is to be read again for the next request, which a 417
    /// to an `Expect: 100-continue` asks once some of it went
    /// (`http_perhapsrewind`).
    pub(crate) fn rewind(&mut self) {
        self.rewinds = true;
    }

    /// The body is read again for the next request.
    pub(crate) fn rewinds(&self) -> bool {
        self.rewinds
    }

    /// A status line was read.
    pub(crate) fn on_status(&mut self, status: Status) -> Option<Note> {
        self.multiplexed = status.version.major() > 1;
        self.bodyless = (100..200).contains(&status.code);
        if matches!(status.code, 204 | 304) {
            self.size = Some(0);
            self.bodyless = true;
        }
        // HTTP/1.0 closes unless it says otherwise.
        (status.version == HttpVersion::Http10).then(|| {
            self.close = true;
            Note::Http10Close
        })
    }

    /// A header `line` of the response whose status is `status` arrived:
    /// only the names starting with its first letter are looked for, as
    /// C's `http_header` switches on it.
    pub(crate) fn on_header(
        &mut self,
        line: &[u8],
        status: Status,
        final_head: Option<FinalHead>,
        asked: &Asked,
    ) -> Result<Option<Note>, FramingError> {
        self.walked = false;
        let challenge = match line.first().map(u8::to_ascii_lowercase) {
            Some(b'c') => return self.header_c(line, status, asked),
            Some(b'l') => return self.header_l(line, status, asked),
            Some(b'p') => {
                if value_of(line, b"Proxy-Connection:").is_some() {
                    return Ok(final_head
                        .and_then(|fin| self.proxy_connection(line, fin, status.version, asked)));
                }
                (status.code == 407
                    && asked.forwarded
                    && value_of(line, b"Proxy-Authenticate:").is_some())
                .then_some((&mut self.challenges.proxy, &asked.auth.proxy))
            }
            Some(b't') => return self.header_t(line, asked),
            Some(b'w') => (status.code == 401 && value_of(line, b"WWW-Authenticate:").is_some())
                .then_some((&mut self.challenges.host, &asked.auth.host)),
            _ => None,
        };
        let Some((challenges, asked)) = challenge else {
            return Ok(None);
        };
        let v = fields::header_value(line).unwrap_or(&[]);
        let heard = challenges.read(v, asked)?;
        Ok((!heard.is_empty()).then_some(Note::Heard(heard)))
    }

    /// A header whose name starts with C (`http_header_c`).
    fn header_c(
        &mut self,
        line: &[u8],
        status: Status,
        asked: &Asked,
    ) -> Result<Option<Note>, FramingError> {
        if !self.bodyless
            && !asked.ignore_length
            && !self.length_void
            && let Some(v) = value_of(line, b"Content-Length:")
        {
            return self.length(v, asked);
        }
        let h1 = matches!(status.version, HttpVersion::Http10 | HttpVersion::Http11);
        if h1 && says(line, b"Connection:", b"close") {
            self.close = true;
            return Ok(None);
        }
        if status.version == HttpVersion::Http10 && says(line, b"Connection:", b"keep-alive") {
            self.close = false;
            return Ok(Some(Note::Http10KeepAlive));
        }
        if !self.bodyless
            && let Some(v) = value_of(line, b"Content-Range:")
        {
            self.range(v, status, asked)?;
        }
        Ok(None)
    }

    /// A header whose name starts with L (`http_header_l`).
    fn header_l(
        &mut self,
        line: &[u8],
        status: Status,
        asked: &Asked,
    ) -> Result<Option<Note>, FramingError> {
        if !self.bodyless
            && asked.time_condition.is_some()
            && let Some(v) = value_of(line, b"Last-Modified:")
        {
            self.doc_time = date::parse(v).unwrap_or(0);
            return Ok(None);
        }
        // A 1xx's is no answer's location: only a final response's is
        // kept (`http_header_l`).
        if status.code >= 200 && value_of(line, b"Location:").is_some() {
            // An empty one, or the same again, is passed over.
            let v = fields::header_value(line).unwrap_or(&[]);
            if v.is_empty() || self.location.as_deref() == Some(v) {
                return Ok(None);
            }
            if self.location.is_some() {
                return Err(FramingError::MultipleLocations);
            }
            self.location = Some(copy(v)?);
            self.follow = asked.follow && (300..400).contains(&status.code);
        }
        Ok(None)
    }

    /// A final response's `Proxy-Connection:` line, which C reads for
    /// nothing more (`http_header_p`); a 1xx's says nothing of the
    /// connection.
    fn proxy_connection(
        &mut self,
        line: &[u8],
        _: FinalHead,
        version: HttpVersion,
        asked: &Asked,
    ) -> Option<Note> {
        if !asked.http_proxy {
            return None;
        }
        match version {
            HttpVersion::Http10 if says(line, b"Proxy-Connection:", b"keep-alive") => {
                self.close = false;
                Some(Note::ProxyKeepAlive)
            }
            HttpVersion::Http11 if says(line, b"Proxy-Connection:", b"close") => {
                self.close = true;
                Some(Note::ProxyClose)
            }
            _ => None,
        }
    }

    /// A header whose name starts with T (`http_header_t`).
    fn header_t(&mut self, line: &[u8], asked: &Asked) -> Result<Option<Note>, FramingError> {
        // A HEAD's or a 304's codings would be the body's it does not have
        // (RFC 9112, section 6.1); a 304 is bodyless.
        if !self.bodyless
            && !asked.head
            && let Some(v) = value_of(line, b"Transfer-Encoding:")
        {
            self.codings_before = (self.chunked, self.codings);
            self.walked = true;
            self.codings(v, asked)?;
            if !self.chunked {
                // Only the close ends a body coded otherwise.
                self.close = true;
                self.length_void = true;
            }
            return Ok(None);
        }
        if value_of(line, b"Trailer:").is_some() {
            self.trailer = true;
        }
        Ok(None)
    }

    /// `Content-Range`, as `ContentRange::read` reads it: a range starting
    /// where a resumed GET resumes is the one asked for; a 416 to a
    /// resumed GET says the document's size, which must be where the GET
    /// resumes, a file of another size not being the one resumed; and
    /// another range of a success says nothing of where it starts.
    fn range(&mut self, v: &[u8], status: Status, asked: &Asked) -> Result<(), FramingError> {
        match (ContentRange::read(v), status.code, asked.resume_from) {
            (ContentRange::Starts(start), _, Some(Resume::At(from))) => {
                if start == Some(from.get()) {
                    self.content_range = true;
                }
            }
            (ContentRange::Starts(_), _, _) => {}
            (ContentRange::Unsatisfied(Some(size)), 416, Some(resume)) => {
                // Resuming at the end is resuming at no size.
                if !matches!(resume, Resume::At(from) if from.get() == size) {
                    return Err(FramingError::SizeNotOffset);
                }
            }
            (ContentRange::Unsatisfied(None), 416, Some(_)) => {}
            (ContentRange::Unsatisfied(_) | ContentRange::Other, code, _) if code < 300 => {
                self.whole = true;
            }
            (ContentRange::Unsatisfied(_) | ContentRange::Other, _, _) => {}
        }
        Ok(())
    }

    /// `Content-Length`: a number, or a list of the same number, or the
    /// same number again.
    fn length(&mut self, mut v: &[u8], asked: &Asked) -> Result<Option<Note>, FramingError> {
        loop {
            v = skip_blanks(v);
            let digits = v.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 {
                return Err(FramingError::BadLength);
            }
            let Some(n) = std::str::from_utf8(&v[..digits])
                .ok()
                .and_then(|d| d.parse::<i64>().ok())
            else {
                // Too large to be a size.
                if asked.max_filesize.is_some() {
                    return Err(FramingError::FileTooLarge);
                }
                self.stream_close();
                return Ok(Some(Note::LengthOverflow));
            };
            let n = n as u64;
            if self.size.is_some_and(|s| s != n) {
                return Err(FramingError::BadLength);
            }
            self.size = Some(n);
            v = skip_blanks(&v[digits..]);
            match v.first() {
                Some(b',') => v = &v[1..],
                Some(b'\r' | b'\n') => return Ok(None),
                _ => return Err(FramingError::BadLength),
            }
        }
    }

    /// `Transfer-Encoding`'s codings, stacked as decoders.
    fn codings(&mut self, list: &[u8], asked: &Asked) -> Result<(), FramingError> {
        let mut count = (self.chunked, self.codings);
        let transfer = &mut self.transfer;
        let walked = walk_codings(list, asked, &mut count, |step| {
            if let CodingStep::Added(Some(named)) = step {
                let slot = transfer.iter_mut().find(|t| t.is_none());
                *slot.expect("no more than the most codings") = Some(named);
            }
        });
        (self.chunked, self.codings) = count;
        walked
    }

    /// What the header `line` just read did with its codings, if it was a
    /// `Transfer-Encoding` list that was read.
    pub(crate) fn coding_tale<'a>(
        &self,
        line: &'a [u8],
        asked: &'a Asked,
    ) -> Option<CodingTale<'a>> {
        let list = value_of(line, b"Transfer-Encoding:").filter(|_| self.walked)?;
        Some(CodingTale {
            list,
            asked,
            before: self.codings_before,
        })
    }

    /// The final head ended: how its body is framed, as the request asked,
    /// over a connection whose Negotiate is where `conn` says.
    pub(crate) fn decide(
        &mut self,
        status: Status,
        asked: &Asked,
        sending: Unsent,
        conn: ConnNegotiate,
    ) -> (Notes, Result<Framing, FramingError>) {
        let mut note = Notes::default();
        if self.size.is_none()
            && !self.chunked
            && !self.close
            && status.version == HttpVersion::Http11
            && !asked.rtsp
            && !asked.head
        {
            // RFC 2616, section 4.4, point 5.
            self.close = true;
            note.push(Note::AssumeClose);
        }
        // A connection closing while the request is to go again on it
        // for Negotiate cuts the handshake short (`http_check_auth_closure`).
        if self.close {
            let refused = match status.code {
                401 if conn.taken => Some(&mut self.challenges.host),
                407 if conn.proxy_taken => Some(&mut self.challenges.proxy),
                _ => None,
            };
            if let Some(challenges) = refused {
                note.push(Note::ClosedNegotiating);
                challenges.refuse();
            }
        }
        // Any final response to a request for a WebSocket is a refusal
        // (`http_on_response`).
        if asked.websocket {
            return (note, Err(FramingError::RefusedWebSocket(status.code)));
        }
        self.auth = AuthAct::of(status.code, &self.challenges, &asked.auth);
        if should_fail(status.code, asked, &self.auth) {
            return (note, Err(FramingError::Returned(status.code)));
        }
        // `Curl_http_auth_act`, with the methods it just picked.
        if self.auth.reload {
            let picked = |picked: Option<AuthMethods>, before: AuthMethods| {
                picked.unwrap_or(before) == AuthMethods::NEGOTIATE
            };
            let negotiate = picked(self.auth.picked, asked.auth.host.picked())
                || picked(self.auth.proxy_picked, asked.auth.proxy.picked());
            self.perhaps_rewind(sending, negotiate, conn, &mut note);
        }
        // The server may still read the body announced, so the request
        // goes again on another connection (`http_handle_send_error`).
        if status.code == 417 && sending.expects {
            self.expect_refused = true;
            self.stream_close();
        }
        if self.length_void || self.chunked {
            self.size = None;
        }
        // `http_firstwrite`: a response to follow, or to make again with
        // credentials or without `Expect`, is read no further than its
        // head on a connection that closes, and its body is dropped on
        // one kept.
        let again = self.follow || self.auth.again() || self.expect_refused;
        let resume_from = asked.resume_from.filter(|_| !self.whole);
        self.ignore_body = again || (resume_from.is_some() && status.code == 416);
        // The transfer ends at the head, whatever body follows it.
        let mut abandoned = again && self.close;
        if abandoned {
            // Nothing more is asked of it.
        } else if let Some(from) = resume_from
            && !self.content_range
            && !self.ignore_body
        {
            // C compares its size, -1 for one not known, with its offset.
            // A 206's is a part's, and says nothing of the document's.
            let whole = status.code != 206
                && match from {
                    Resume::At(from) => self.size == Some(from.get()),
                    Resume::AtEnd => self.size.is_none(),
                };
            if !whole {
                return (note, Err(FramingError::CannotResume));
            }
            // What is stored is the whole document; abandoned, the
            // connection goes with it (`Response::closes`).
            note.push(Note::AlreadyDownloaded);
            abandoned = true;
        } else {
            if again {
                note.push(Note::IgnoringBody);
            }
            // A document the condition rules out is not read, and the
            // connection goes with what is left of it.
            if let Some(Err(unmet)) = asked.time_condition.map(|c| c.met_by(self.doc_time)) {
                note.push(Note::Unmet(unmet));
                self.unmet = true;
                abandoned = true;
            }
        }
        // `http_size`, of a body read or not: the limit is of what the
        // application is given.
        if let Some(size) = self.size {
            if self.ignore_body {
                note.push(Note::SizeWhileIgnoring);
            } else if asked.max_filesize.is_some_and(|max| size > max.get()) {
                return (note, Err(FramingError::FileTooLarge));
            }
        }
        if abandoned {
            return (note, Ok(Framing::Abandoned));
        }
        let framing = if asked.head {
            Framing::None
        } else if self.chunked {
            Framing::Chunked
        } else {
            match self.size {
                Some(0) => Framing::None,
                Some(n) => Framing::Length(n),
                None => Framing::UntilClose,
            }
        };
        (note, Ok(framing))
    }

    /// The connection closes after the response.
    /// The current response may carry no body (1xx, 204, 304).
    pub(crate) fn bodyless(&self) -> bool {
        self.bodyless
    }

    /// The transfer codings to undo after chunked, in the order listed.
    pub(crate) fn transfer_codings(&self) -> impl Iterator<Item = Named> + '_ {
        self.transfer.iter().map_while(|t| *t)
    }

    pub(crate) fn close(&self) -> bool {
        self.close
    }

    /// The response announced trailers.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "only a multiplexed response waits for them")
    )]
    pub(crate) fn trailer(&self) -> bool {
        self.trailer
    }

    /// Where the response points, as the server gave it.
    pub(crate) fn location(&self) -> Option<&[u8]> {
        self.location.as_deref()
    }

    /// Where the response redirects to, if it is followed.
    pub(crate) fn follow(&self) -> Option<&[u8]> {
        self.location.as_deref().filter(|_| self.follow)
    }

    /// The Negotiate challenges on a line from the origin, or from the
    /// forwarding proxy, answered in order: whether any was taken into
    /// the context, and whether the last was.
    pub(crate) fn negotiate_answered(&mut self, side: Side, any: bool, last: bool) {
        self.challenges.of(side).negotiate_line_answered(any, last);
    }

    /// The methods the challenges read so far offer, the origin's then
    /// the proxy's.
    pub(crate) fn offered(&self) -> (AuthMethods, AuthMethods) {
        (self.challenges.host.offered, self.challenges.proxy.offered)
    }

    /// The 401's and 407's challenges, taken for the handle to keep.
    pub(crate) fn take_challenges(&mut self) -> Offered {
        std::mem::take(&mut self.challenges)
    }

    /// What the final head led to in authenticating.
    pub(crate) fn auth(&self) -> &AuthAct {
        &self.auth
    }

    /// A 417 has the request made again without `Expect`.
    pub(crate) fn expect_refused(&self) -> bool {
        self.expect_refused
    }

    /// The body is read and dropped.
    pub(crate) fn ignore_body(&self) -> bool {
        self.ignore_body
    }

    /// The document failed the time condition: the transfer reports 304.
    pub(crate) fn unmet(&self) -> bool {
        self.unmet
    }

    /// The body's size as the head gives it.
    pub(crate) fn size(&self) -> Option<u64> {
        self.size
    }
}

/// The media type a `Content-Type:` line gives, its blanks trimmed
/// (`Curl_copy_header_value`); none for another line or an empty value,
/// which C ignores.
pub(crate) fn content_type(line: &[u8]) -> Option<&[u8]> {
    value_of(line, b"Content-Type:")?;
    fields::header_value(line).filter(|v| !v.is_empty())
}

/// The longest wait `Retry-After` is taken to ask for: six hours.
const MAX_RETRY_AFTER: u64 = 6 * 3600;

/// How long a `Retry-After:` line asks to wait, the calendar time being
/// `now` (`http_header_r`): until its date, or its leading number of
/// seconds, at most six hours; zero for a date passed or anything else.
/// A date is tried first, as a number may start one.
pub(crate) fn retry_after(line: &[u8], now: i64) -> Option<Duration> {
    let v = skip_blanks(value_of(line, b"Retry-After:")?);
    let secs = match date::parse(v) {
        Ok(at) => u64::try_from(at.saturating_sub(now)).unwrap_or(0),
        Err(BadDate) => {
            let digits = v.iter().take_while(|b| b.is_ascii_digit()).count();
            std::str::from_utf8(&v[..digits])
                .ok()
                .and_then(|d| d.parse::<i64>().ok())
                .map_or(0, |n| n as u64)
        }
    };
    Some(Duration::from_secs(secs.min(MAX_RETRY_AFTER)))
}

/// The rest of `line` after its name `name`, which includes the colon
/// (C's `HD_VAL`).
pub(crate) fn value_of<'l>(line: &'l [u8], name: &[u8]) -> Option<&'l [u8]> {
    (line.len() >= name.len() && line[..name.len()].eq_ignore_ascii_case(name))
        .then(|| &line[name.len()..])
}

/// Whether `line` is the header `name` and lists `token` (C's
/// `HD_IS_AND_SAYS`).
fn says(line: &[u8], name: &[u8], token: &[u8]) -> bool {
    line.len() > name.len() + token.len()
        && value_of(line, name).is_some()
        && fields::header_says(line, name, token)
}

fn skip_blanks(v: &[u8]) -> &[u8] {
    let n = v.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    &v[n..]
}

/// What reading one name of a `Transfer-Encoding` list did, as C traces
/// it (`Curl_build_unencoding_stack`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodingStep<'a> {
    /// A name is looked for.
    Looking(&'a [u8]),
    /// It is not to be undone.
    Ignored(&'a [u8]),
    /// A second `chunked`, ignored.
    Duplicate,
    /// A decoder is stacked for it: chunked's, or a coding's.
    Added(Option<Named>),
}

/// A `Transfer-Encoding` list as it was read, to tell again what reading
/// each name did.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CodingTale<'a> {
    list: &'a [u8],
    asked: &'a Asked,
    before: (bool, u8),
}

impl<'a> CodingTale<'a> {
    pub(crate) fn retell(&self, step: impl FnMut(CodingStep<'a>)) {
        let mut count = self.before;
        // What it found wrong was raised when it was read.
        let _ = walk_codings(self.list, self.asked, &mut count, step);
    }

    /// Whether the list was read whole and no list so far had `chunked`.
    pub(crate) fn leaves_unchunked(&self) -> bool {
        let mut stacked = self.before;
        let walked = walk_codings(self.list, self.asked, &mut stacked, |_| {});
        walked.is_ok() && !stacked.0
    }
}

/// Read a `Transfer-Encoding` list after `count`'s codings, chunked
/// first, telling `step` what is done with each name.
fn walk_codings<'a>(
    list: &'a [u8],
    asked: &Asked,
    count: &mut (bool, u8),
    mut step: impl FnMut(CodingStep<'a>),
) -> Result<(), FramingError> {
    let (chunked, codings) = count;
    let mut chunked_here = false;
    for name in coding_names(list) {
        step(CodingStep::Looking(name));
        let is_chunked = name.eq_ignore_ascii_case(b"chunked");
        if !asked.decode_codings && !is_chunked {
            step(CodingStep::Ignored(name));
            if asked.raw_codings {
                return Ok(());
            }
            if chunked_here {
                return Err(FramingError::ListedAfterChunked(copy(name)?));
            }
            if name.eq_ignore_ascii_case(b"identity") {
                continue;
            }
            return Err(FramingError::Unsolicited(copy(name)?));
        }
        if *codings >= MAX_CODINGS {
            return Err(FramingError::TooManyCodings);
        }
        if !is_chunked && *chunked {
            return Err(FramingError::ChunkedNotLast);
        }
        if is_chunked && *chunked {
            step(CodingStep::Duplicate);
        } else {
            step(CodingStep::Added((!is_chunked).then(|| Named::of(name))));
            *codings += 1;
            *chunked |= is_chunked;
        }
        chunked_here |= is_chunked;
    }
    Ok(())
}

/// The names in a list of codings: between commas, leading blanks gone,
/// up to the last byte above a space.
pub(crate) fn coding_names(list: &[u8]) -> impl Iterator<Item = &[u8]> {
    let list = list
        .iter()
        .position(|&b| b == 0)
        .map_or(list, |end| &list[..end]);
    list.split(|&b| b == b',').filter_map(|part| {
        let part = skip_blanks(part);
        let len = part.iter().rposition(|&b| b > b' ').map_or(0, |p| p + 1);
        (len > 0).then(|| &part[..len])
    })
}

fn copy(name: &[u8]) -> Result<Vec<u8>, FramingError> {
    let mut out = Vec::new();
    out.try_extend_from_slice(name)?;
    Ok(out)
}

/// Any request's asking, and any body left to send, for the properties of
/// what reads a response.
#[cfg(test)]
pub(crate) mod arbitrary {
    use proptest::prelude::*;

    use super::{Asked, Left, NonZeroU64, Unsent};
    use crate::auth::http::arbitrary::auth_asked;
    use crate::options::{Condition, Resume, TimeCondition};

    /// A count, small or of any size C's `curl_off_t` holds.
    fn count() -> impl Strategy<Value = u64> {
        prop_oneof![0..4000u64, 0..=i64::MAX as u64]
    }

    fn time_condition() -> impl Strategy<Value = TimeCondition> {
        (
            prop_oneof![
                Just(Condition::ModifiedSince),
                Just(Condition::UnmodifiedSince),
                Just(Condition::LastModified),
            ],
            prop_oneof![Just(0i64), 0..2_000_000_000i64, any::<i64>()],
        )
            .prop_map(|(when, time)| TimeCondition { when, time })
    }

    pub(crate) fn asked() -> impl Strategy<Value = Asked> {
        (
            any::<[bool; 8]>(),
            proptest::option::of(count().prop_filter_map("not zero", NonZeroU64::new)),
            proptest::option::of(prop_oneof![
                count()
                    .prop_filter_map("not zero", crate::options::ResumeOffset::new)
                    .prop_map(Resume::At),
                Just(Resume::AtEnd),
            ]),
            auth_asked(),
            proptest::option::of(time_condition()),
        )
            .prop_map(
                |(b, max_filesize, resume_from, auth, time_condition)| Asked {
                    head: b[0],
                    ignore_length: b[1],
                    max_filesize,
                    decode_codings: b[2],
                    raw_codings: b[3],
                    fail_on_error: b[4],
                    resume_from,
                    follow: b[5],
                    auth,
                    http_proxy: b[6],
                    forwarded: b[7],
                    websocket: false,
                    rtsp: false,
                    time_condition,
                },
            )
    }

    pub(crate) fn sending() -> impl Strategy<Value = Unsent> {
        (
            any::<bool>(),
            prop_oneof![
                Just(Left::Nothing),
                Just(Left::Unknown),
                count().prop_map(Left::Bytes),
            ],
            any::<bool>(),
        )
            .prop_map(|(rereads, left, expects)| Unsent {
                rereads,
                left,
                expects,
            })
    }
}
