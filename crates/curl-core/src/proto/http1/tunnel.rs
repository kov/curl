//! A tunnel through an HTTP proxy (`lib/cf-h1-proxy.c`): the `CONNECT`
//! request (`http_proxy_create_CONNECT`), and the proxy's answer read a
//! byte at a time, so that nothing past it is taken from the tunnel
//! (`recv_CONNECT_resp`, `single_header`, `on_resp_header`).
//!
//! It does no I/O and says nothing: the answer's lines are given out one
//! by one, for the transfer to trace and deliver, then applied.

use std::fmt;

use curl_alloc::{OutOfMemory, TryVec as _};

use super::chunked::{ChunkDecoder, ChunkError, ChunkEvent};
use super::fields::{self, BadLine};
use super::framing::value_of;
use super::request::{OwnProxyAuth, ProxyAuthorization};
use crate::auth::gate::OriginTrusted;
use crate::options::ProxyHeaders;

/// The longest line of an answer (`DYN_PROXY_CONNECT_HEADERS`).
const MAX_LINE: usize = 16384;

/// What a `CONNECT` request says.
#[derive(Debug)]
pub(crate) struct ConnectRequest<'a> {
    /// The host and port the tunnel goes to, an IPv6 address in brackets.
    pub(crate) authority: &'a [u8],
    /// Sent as HTTP/1.0 (`CURLPROXY_HTTP_1_0`).
    pub(crate) http10: bool,
    pub(crate) proxy_authorization: Option<ProxyAuthorization<'a>>,
    /// None, or an empty one, sends none.
    pub(crate) user_agent: Option<&'a [u8]>,
    /// The application's lines for the proxy, which replace the
    /// library's Host, User-Agent and Proxy-Connection and follow them.
    pub(crate) headers: ProxyHeaders<'a>,
    /// Those of them that authorize, from the tunnel's route.
    pub(crate) own_authorization: Option<&'a OwnProxyAuth>,
    /// Its Authorization and Cookie may go (`Curl_auth_allowed_to_host`).
    pub(crate) trusted: Option<OriginTrusted>,
    /// A CONNECT-UDP's, which asks the proxy at `authority` to upgrade
    /// (RFC 9298), not a `CONNECT`.
    pub(crate) udp: Option<UdpTarget<'a>>,
}

/// Where a CONNECT-UDP asks the proxy to send datagrams: the proxy's
/// scheme, and the path naming the target (`http_proxy_create_CONNECTUDP`).
/// To a proxy that speaks HTTP/2, `h2`, the head is only what goes with
/// the stream's fields: the proxy's authorization and the application's
/// lines.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UdpTarget<'a> {
    pub(crate) scheme: &'a [u8],
    pub(crate) path: &'a [u8],
    pub(crate) h2: bool,
}

impl ConnectRequest<'_> {
    /// The request's head, as C's `Curl_h1_req_write_head` writes it.
    pub(crate) fn render(&self, out: &mut Vec<u8>) -> Result<(), OutOfMemory> {
        let version: &[u8] = if self.http10 { b"1.0" } else { b"1.1" };
        let mut line = |parts: &[&[u8]]| -> Result<(), OutOfMemory> {
            for part in parts {
                out.try_extend_from_slice(part)?;
            }
            out.try_extend_from_slice(b"\r\n")
        };
        let theirs = |name: &[u8]| self.headers.lines().replaces(name);
        let h1 = !self.udp.is_some_and(|u| u.h2);
        match self.udp {
            Some(udp) => line(&[
                b"GET ",
                udp.scheme,
                b"://",
                self.authority,
                udp.path,
                b" HTTP/",
                version,
            ])?,
            None => line(&[b"CONNECT ", self.authority, b" HTTP/", version])?,
        }
        let user_agent = self
            .user_agent
            .filter(|ua| h1 && !ua.is_empty() && !theirs(b"User-Agent"));
        if h1 && !theirs(b"Host") {
            line(&[b"Host: ", self.authority])?;
        }
        if self.udp.is_some() {
            // A CONNECT-UDP's (`http_proxy_create_CONNECTUDP`): the upgrade
            // asked for, then the authorization, the capsules and the
            // agent. Over HTTP/2 or HTTP/3 the protocol and the capsules
            // are the fields' own, put there as the head becomes them.
            if h1 {
                if !theirs(b"Proxy-Connection") {
                    line(&[b"Proxy-Connection: Keep-Alive"])?;
                }
                line(&[b"Connection: Upgrade"])?;
                line(&[b"Upgrade: connect-udp"])?;
            }
            if let Some(authorization) = self.proxy_authorization {
                line(&authorization.line())?;
            }
            if h1 {
                line(&[b"Capsule-Protocol: ?1"])?;
            }
            if let Some(ua) = user_agent {
                line(&[b"User-Agent: ", ua])?;
            }
        } else {
            if let Some(authorization) = self.proxy_authorization {
                line(&authorization.line())?;
            }
            if let Some(ua) = user_agent {
                line(&[b"User-Agent: ", ua])?;
            }
            if h1 && !theirs(b"Proxy-Connection") {
                line(&[b"Proxy-Connection: Keep-Alive"])?;
            }
        }
        let lines = self.headers.lines();
        for (name, value) in lines.for_connect(self.own_authorization, self.trusted) {
            line(&[name, b": ", value])?;
        }
        line(&[])
    }
}

/// The proxy's answer to a `CONNECT`, as it is read.
#[derive(Debug)]
pub(crate) struct Answer {
    /// The line being read, or the last one given out.
    line: Vec<u8>,
    /// The line in `line` is whole, given out and not applied yet.
    whole: bool,
    /// The line in `line` was applied, and goes as the next is read.
    applied: bool,
    /// Lines given out, the status line first (`headerlines`).
    lines: u32,
    code: Option<u16>,
    /// What frames the body (`cl`, `has_transfer_encoding`,
    /// `chunked_encoding`).
    framing: Framing,
    /// The proxy closes the connection after the answer
    /// (`close_connection`).
    close: bool,
    /// A line ended; the next byte says whether it goes on (`maybe_folded`).
    folded: bool,
    /// The line or trailer given out was found whole by the byte after it,
    /// which was looked at and left for the next read.
    looked_ahead: bool,
    /// The line goes on: the blanks leading its next part are skipped
    /// (`leading_unfold`).
    unfold: bool,
    body: Body,
    /// A dropped chunked body was read to its end.
    chunks_read: bool,
}

/// What frames an answer's body: its `Content-Length`, unless a
/// `Transfer-Encoding` is said, which then frames it alone, whatever the
/// length says before or after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length(u64),
    /// Chunked if the last encoding said ends in `chunked`; else the body
    /// ends as the connection closes.
    Encoded {
        chunked: bool,
    },
}

/// Where the answer is (C's `keepon`).
#[derive(Debug)]
enum Body {
    /// Its head is read.
    Head,
    /// The head ended, its blank line given out and not applied yet.
    HeadEnded,
    /// A body of `0` more bytes is read and dropped.
    Ignore(u64),
    /// A chunked body is read and dropped, but for its trailers.
    Chunked(ChunkDecoder),
    Done,
}

/// What reading the answer came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Read {
    /// A line is whole, to be traced and delivered, then applied.
    Line,
    /// A dropped chunk of this many bytes starts.
    ChunkStart(u64),
    /// A byte of a dropped chunk, which has this many left after it.
    Dropped(u64),
    /// A trailer of the dropped body is whole (`trailer`), to be delivered.
    Trailer,
    /// The input is used up.
    More,
    /// The answer ended.
    Done,
}

/// What a line said.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Applied {
    Nothing,
    /// A 407's `Proxy-Authenticate:`, to be read for the proxy.
    Challenge,
    /// Something to say (`infof`).
    Note(Note),
    /// Something the tunnel's filter traces (`CURL_TRC_CF`).
    Traced(Traced),
    /// The head ended: `end_head` decides what of the body is read.
    End,
}

/// What the tunnel's filter traces of the answer (`CURL_TRC_CF` in
/// `on_resp_header` and `single_header`), each line after `CONNECT` or
/// `CONNECT-UDP`, the request's name, where it starts with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Traced {
    /// The proxy closes the connection: `Connection: close`.
    ConnectionClose,
    /// The same, said by `Proxy-Connection: close`.
    ProxyConnectionClose,
    /// The body is chunked.
    Chunked,
    /// The body ends as the connection closes, encoded but not chunked.
    CloseDelimited,
    /// A 407's body has no length, so it is not read.
    Unframed,
}

impl Traced {
    /// The line, after `what`, the request's name.
    pub(crate) fn line(self, what: &str) -> TracedLine<'_> {
        TracedLine(self, what)
    }
}

/// A [`Traced`] line, as C writes it.
pub(crate) struct TracedLine<'a>(Traced, &'a str);

impl fmt::Display for TracedLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = self.1;
        match self.0 {
            Traced::ConnectionClose => write!(f, "{what} Connection: close"),
            Traced::ProxyConnectionClose => write!(f, "{what} Proxy-Connection: close"),
            // C names it `CONNECT` whatever was asked.
            Traced::Chunked => f.write_str("CONNECT response chunked"),
            Traced::CloseDelimited => f.write_str("CONNECT response close-delimited"),
            Traced::Unframed => f.write_str("CONNECT: no content-length or chunked"),
        }
    }
}

/// What the end of the head comes to (`single_header`): how its body is
/// framed, traced first, then what is said of a 407's body, read and
/// dropped or, with no length, left to the connection's end.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HeadEnd {
    pub(crate) framed: Option<Traced>,
    pub(crate) note: Option<Note>,
    pub(crate) unframed: bool,
}

/// What reading an answer says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Note {
    IgnoringLength(u16),
    IgnoringEncoding(u16),
    /// A 407's body of so many bytes is dropped.
    IgnoreBytes(u64),
    IgnoreChunked,
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Note::IgnoringLength(code) => {
                write!(f, "Ignoring Content-Length in CONNECT {code:03} response")
            }
            Note::IgnoringEncoding(code) => {
                write!(
                    f,
                    "Ignoring Transfer-Encoding in CONNECT {code:03} response"
                )
            }
            Note::IgnoreBytes(n) => write!(f, "Ignore {n} bytes of response-body"),
            Note::IgnoreChunked => f.write_str("Ignore chunked response-body"),
        }
    }
}

/// Why an answer is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AnswerError {
    OutOfMemory,
    /// A line longer than C's buffer: "CONNECT response too large".
    TooLarge,
    BadLine(BadLine),
    /// The first line is no `HTTP/1.x NNN`.
    BadStatus,
    /// The head ended at its first line.
    NoHead,
    LengthIn1xx(u16),
    EncodingIn1xx(u16),
    BadLength,
    /// The dropped body's chunks are malformed.
    BadChunks(ChunkError),
}

impl AnswerError {
    /// What C says of it, if anything (`failf`).
    pub(crate) fn said(self) -> Option<Said> {
        match self {
            AnswerError::OutOfMemory | AnswerError::NoHead => None,
            // The decoder's reason alone: no writer sums it up here.
            AnswerError::BadChunks(ref bad) if bad.reason().is_none() => None,
            _ => Some(Said(self)),
        }
    }
}

/// An error, as C says it.
pub(crate) struct Said(AnswerError);

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            AnswerError::TooLarge => f.write_str("CONNECT response too large"),
            AnswerError::BadLine(bad) => bad.fmt(f),
            AnswerError::BadChunks(bad) => match bad.reason() {
                Some(reason) => reason.fmt(f),
                None => Ok(()),
            },
            AnswerError::BadStatus => f.write_str("Invalid response header"),
            AnswerError::LengthIn1xx(code) => {
                write!(f, "Invalid Content-Length: in {code:03} response")
            }
            AnswerError::EncodingIn1xx(code) => {
                write!(f, "Invalid Transfer-Encoding: in {code:03} response")
            }
            AnswerError::BadLength => f.write_str("Unsupported Content-Length value"),
            AnswerError::OutOfMemory | AnswerError::NoHead => Ok(()),
        }
    }
}

impl From<OutOfMemory> for AnswerError {
    fn from(_: OutOfMemory) -> AnswerError {
        AnswerError::OutOfMemory
    }
}

impl Answer {
    pub(crate) fn new() -> Answer {
        Answer {
            line: Vec::new(),
            whole: false,
            applied: false,
            lines: 0,
            code: None,
            framing: Framing::Length(0),
            close: false,
            folded: false,
            looked_ahead: false,
            unfold: false,
            body: Body::Head,
            chunks_read: false,
        }
    }

    /// The status the proxy answered with, once its line is applied.
    pub(crate) fn code(&self) -> Option<u16> {
        self.code
    }

    /// The proxy closes the connection after it.
    pub(crate) fn closes(&self) -> bool {
        self.close
    }

    /// The line given out, until the next is read.
    pub(crate) fn line(&self) -> &[u8] {
        assert!(self.whole || self.applied, "a line is given out");
        &self.line
    }

    /// The trailer just read, until the next read.
    pub(crate) fn trailer(&self) -> &[u8] {
        let Body::Chunked(decoder) = &self.body else {
            unreachable!("a trailer ends a chunked body");
        };
        decoder.trailer()
    }

    /// Read from `input`: how much was used, and what that came to.
    pub(crate) fn read(&mut self, input: &[u8]) -> Result<(usize, Read), AnswerError> {
        assert!(!self.whole, "the line given out is applied first");
        if self.applied {
            self.applied = false;
            self.line.clear();
        }
        self.looked_ahead = false;
        let mut used = 0;
        while used < input.len() {
            match &mut self.body {
                Body::Head => {}
                Body::HeadEnded => unreachable!("applied first"),
                Body::Done => return Ok((used, Read::Done)),
                Body::Ignore(left) => {
                    let rest = &input[used..];
                    let n = rest.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                    *left -= n as u64;
                    used += n;
                    if *left == 0 {
                        self.body = Body::Done;
                        return Ok((used, Read::Done));
                    }
                    continue;
                }
                Body::Chunked(decoder) => {
                    // A byte at a time, as C reads the answer: each is taken
                    // stock of before what it makes is said. An LF that ends
                    // a trailer alone is looked at, and left for the next read.
                    let (n, event) = decoder
                        .feed(&input[used..used + 1])
                        .map_err(AnswerError::BadChunks)?;
                    used += n;
                    self.looked_ahead = n == 0;
                    let read = match event {
                        None => continue,
                        Some(ChunkEvent::Start(size)) => Read::ChunkStart(size),
                        Some(ChunkEvent::Data { left, .. }) => Read::Dropped(left),
                        Some(ChunkEvent::Trailer(_)) => Read::Trailer,
                        Some(ChunkEvent::Done) => {
                            self.body = Body::Done;
                            self.chunks_read = true;
                            Read::Done
                        }
                    };
                    return Ok((used, read));
                }
            }
            let byte = input[used];
            if self.folded {
                self.folded = false;
                if byte == b' ' || byte == b'\t' {
                    self.fold();
                    self.unfold = true;
                } else {
                    // The line is whole; the byte waits for the next.
                    self.whole = true;
                    self.looked_ahead = true;
                    return Ok((used, Read::Line));
                }
            }
            used += 1;
            if self.unfold {
                if byte == b' ' || byte == b'\t' {
                    continue;
                }
                self.push(b' ')?;
                self.unfold = false;
            }
            self.push(byte)?;
            if byte != b'\n' {
                continue;
            }
            if matches!(self.line[0], b'\r' | b'\n') {
                // The blank line ends the head at once.
                self.whole = true;
                return Ok((used, Read::Line));
            }
            self.folded = true;
        }
        Ok((used, Read::More))
    }

    /// Whether the last read looked at the byte after the line it gave
    /// out, as C reads it before it takes the line in.
    pub(crate) fn looked_ahead(&self) -> bool {
        self.looked_ahead
    }

    /// The connection closed: a line read whole is given out, else the
    /// answer ends where it is.
    pub(crate) fn closed(&mut self) -> Read {
        if self.folded {
            self.folded = false;
            self.whole = true;
            return Read::Line;
        }
        Read::Done
    }

    fn push(&mut self, byte: u8) -> Result<(), AnswerError> {
        if self.line.len() >= MAX_LINE - 1 {
            return Err(AnswerError::TooLarge);
        }
        self.line.try_push(byte)?;
        Ok(())
    }

    /// The line goes on: its end and trailing blanks go (`Curl_http_to_fold`).
    fn fold(&mut self) {
        if self.line.last() == Some(&b'\n') {
            self.line.pop();
        }
        if self.line.last() == Some(&b'\r') {
            self.line.pop();
        }
        while self.line.last().is_some_and(|b| matches!(b, b' ' | b'\t')) {
            self.line.pop();
        }
    }

    /// Whether the line given out may be delivered: C checks it as a
    /// response's line before any, whose number is not yet counted
    /// (`Curl_verify_header`).
    pub(crate) fn verify(&self) -> Result<(), AnswerError> {
        assert!(self.whole, "a line is given out");
        fields::verify_line(&self.line, 0).map_err(AnswerError::BadLine)
    }

    /// The line given out, delivered, is taken in (`single_header`): the
    /// status line, a header, or the blank line ending the head.
    pub(crate) fn apply(&mut self) -> Result<Applied, AnswerError> {
        assert!(self.whole, "a line is given out");
        self.whole = false;
        self.applied = true;
        self.lines += 1;
        let applied = if matches!(self.line[0], b'\r' | b'\n') {
            if self.lines == 1 {
                return Err(AnswerError::NoHead);
            }
            self.body = Body::HeadEnded;
            Applied::End
        } else if self.lines == 1 {
            self.code = Some(status(&self.line).ok_or(AnswerError::BadStatus)?);
            Applied::Nothing
        } else {
            self.header()?
        };
        Ok(applied)
    }

    /// What a header says (`on_resp_header`).
    fn header(&mut self) -> Result<Applied, AnswerError> {
        let code = self.code.expect("the status line came first");
        let line = &self.line[..];
        if code == 407 && value_of(line, b"Proxy-authenticate:").is_some() {
            return Ok(Applied::Challenge);
        }
        if let Some(rest) = value_of(line, b"Content-Length:") {
            if code < 300 {
                if code < 200 {
                    return Err(AnswerError::LengthIn1xx(code));
                }
                return Ok(Applied::Note(Note::IgnoringLength(code)));
            }
            if let Framing::Length(_) = self.framing {
                self.framing = Framing::Length(number(rest).ok_or(AnswerError::BadLength)?);
            }
        } else if fields::header_says(line, b"Connection:", b"close") {
            self.close = true;
            return Ok(Applied::Traced(Traced::ConnectionClose));
        } else if value_of(line, b"Transfer-Encoding:").is_some() {
            if code < 300 {
                if code < 200 {
                    return Err(AnswerError::EncodingIn1xx(code));
                }
                return Ok(Applied::Note(Note::IgnoringEncoding(code)));
            }
            self.framing = Framing::Encoded {
                chunked: fields::header_says(line, b"Transfer-Encoding:", b"chunked"),
            };
        } else if fields::header_says(line, b"Proxy-Connection:", b"close") {
            self.close = true;
            return Ok(Applied::Traced(Traced::ProxyConnectionClose));
        }
        Ok(Applied::Nothing)
    }

    /// The head ended: a 407's body is read and dropped, to keep the
    /// connection, unless authenticating went wrong; one with no length
    /// leaves the connection to end it, and is not read. A body encoded
    /// but not chunked ends as the connection closes, so the connection
    /// is not asked again over, whatever the code (`single_header`). A
    /// chunked body's trailers are given out unless `raw`.
    pub(crate) fn end_head(&mut self, auth_problem: bool, raw: bool) -> HeadEnd {
        assert!(matches!(self.body, Body::HeadEnded), "the head ended");
        self.body = Body::Done;
        let mut end = HeadEnd::default();
        match self.framing {
            Framing::Encoded { chunked: true } => end.framed = Some(Traced::Chunked),
            Framing::Encoded { chunked: false } => {
                end.framed = Some(Traced::CloseDelimited);
                self.close = true;
            }
            Framing::Length(_) => {}
        }
        if self.code != Some(407) || auth_problem {
            return end;
        }
        match self.framing {
            Framing::Encoded { chunked: true } => {
                self.body = Body::Chunked(ChunkDecoder::new(raw, 0));
                end.note = Some(Note::IgnoreChunked);
            }
            Framing::Length(length) if length > 0 => {
                self.body = Body::Ignore(length);
                end.note = Some(Note::IgnoreBytes(length));
            }
            Framing::Length(_) | Framing::Encoded { chunked: false } => end.unframed = true,
        }
        end
    }

    /// Whether the head ended and nothing of a body is left to read.
    pub(crate) fn done(&self) -> bool {
        matches!(self.body, Body::Done)
    }

    /// A dropped chunked body was read to its end.
    pub(crate) fn chunks_read(&self) -> bool {
        self.chunks_read
    }
}

/// `HTTP/1.0 NNN` or `HTTP/1.1 NNN`, not followed by a digit
/// (`on_resp_status`).
fn status(line: &[u8]) -> Option<u16> {
    let digit = |i: usize| {
        line.get(i)
            .filter(|b| b.is_ascii_digit())
            .map(|b| u16::from(b - b'0'))
    };
    if !line.starts_with(b"HTTP/1.")
        || !matches!(line.get(7), Some(b'0' | b'1'))
        || line.get(8) != Some(&b' ')
    {
        return None;
    }
    let code = digit(9)? * 100 + digit(10)? * 10 + digit(11)?;
    digit(12).is_none().then_some(code)
}

/// A number after blanks (`curlx_str_numblanks`): what follows it is not
/// looked at.
fn number(v: &[u8]) -> Option<u64> {
    let v = &v[v.iter().take_while(|&&b| b == b' ' || b == b'\t').count()..];
    let digits = v.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let mut n: u64 = 0;
    for &b in &v[..digits] {
        n = n.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    // C's `curl_off_t`.
    (n <= i64::MAX as u64).then_some(n)
}

#[cfg(test)]
mod tests;
