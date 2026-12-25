//! The request head of HTTP/1 (`lib/http.c`'s `Curl_http`): what is sent,
//! in which order, and which of the application's headers go with it.

use curl_alloc::{OutOfMemory, TryVec as _};

use crate::auth::gate::{CredentialGate, Leave, OriginTrusted, SameOrigin};
use crate::coding::{Coding, Decoders};
use crate::date::HttpDate;
use crate::error::ErrorKind;
use crate::options::{Item, Listed, ProxyHeaders, Ranged, Resume};
use crate::text::Text;
use std::fmt::Write as _;

use super::fields;

mod rtsp;
pub(crate) use rtsp::{RtspContent, RtspHead, render_rtsp};

/// The most a request head may be, the terminating byte C's buffer keeps
/// for itself taken off (`DYN_HTTP_REQUEST`).
const MAX_HEAD: usize = 1024 * 1024 - 1;

/// The application's header line `line`, copied and classified.
impl Item for UserHeader {
    fn make(line: &[u8]) -> Result<UserHeader, OutOfMemory> {
        let mut copy = Vec::new();
        copy.try_extend_from_slice(line)?;
        Ok(classify(copy))
    }

    fn line(&self) -> &[u8] {
        &self.line
    }
}

/// The HTTP versions a transfer may speak (`CURLOPT_HTTP_VERSION`, C's
/// `http_neg.wanted`). HTTP/2 needs a library for it: without one, a
/// version that allows HTTP/1 speaks HTTP/1, as a C build without
/// nghttp2 refuses the others.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    /// HTTP/1.1, or HTTP/2 where TLS's ALPN agrees on it
    /// (`CURL_HTTP_VERSION_NONE`).
    #[default]
    Any,
    /// HTTP/1.0, offering HTTP/1.1 too by ALPN.
    Http10,
    Http11,
    /// HTTP/2 by ALPN, or over clear text by an upgrade from HTTP/1.1
    /// (`CURL_HTTP_VERSION_2_0`).
    Http2,
    /// HTTP/2 by ALPN only (`CURL_HTTP_VERSION_2TLS`).
    Http2Tls,
    /// HTTP/2 only, with no upgrade over clear text
    /// (`CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE`).
    Http2Prior,
    /// HTTP/3 only, over QUIC, with no fallback
    /// (`CURL_HTTP_VERSION_3ONLY`).
    Http3Only,
    /// HTTP/3 over QUIC, raced against HTTP/2 or HTTP/1.1 over TCP, which
    /// takes over if it does not connect (`CURL_HTTP_VERSION_3`).
    Http3,
}

/// The version a request goes in (`httpversion_sent`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SentIn {
    Http10,
    Http11,
    Http2,
    Http3,
}

impl SentIn {
    /// It goes as fields on a stream, whose framing is the session's
    /// (`httpversion >= 20`).
    pub(crate) fn framed(self) -> bool {
        matches!(self, SentIn::Http2 | SentIn::Http3)
    }
}

/// The `Authorization` line a method sends: its name, and what follows
/// it. Only the gate's leave makes one, and only where the application
/// sends no Authorization of its own (`output_auth_headers`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Authorization<'a> {
    method: &'static str,
    value: &'a [u8],
}

impl<'a> Authorization<'a> {
    pub(crate) fn new(
        method: &'static str,
        value: &'a [u8],
        _: Leave,
        headers: &UserHeaders,
    ) -> Option<Authorization<'a>> {
        (!headers.replaces(b"Authorization")).then_some(Authorization { method, value })
    }

    /// A line that goes even beside the application's own Authorization.
    pub(crate) fn alongside(method: &'static str, value: &'a [u8], _: Leave) -> Authorization<'a> {
        Authorization { method, value }
    }
}

/// The `Proxy-Authorization` line a method sends to a proxy, which the
/// gate does not hold back: only a request to a proxy has a place for it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxyAuthorization<'a> {
    method: &'static str,
    value: &'a [u8],
}

impl<'a> ProxyAuthorization<'a> {
    pub(crate) fn new(method: &'static str, value: &'a [u8]) -> ProxyAuthorization<'a> {
        ProxyAuthorization { method, value }
    }

    /// The line, without its end.
    pub(crate) fn line(&self) -> [&'a [u8]; 4] {
        [
            b"Proxy-Authorization: ",
            self.method.as_bytes(),
            b" ",
            self.value,
        ]
    }
}

/// What one of the application's header lines asks for, decided once when
/// it is given (`Curl_add_custom_headers`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asks {
    /// `Name: value`: the line goes as it is.
    Value,
    /// `Name;`: the name goes with nothing after it.
    Blank,
    /// No colon, or nothing after it: the line itself goes nowhere, though
    /// its name still replaces a header of the library's.
    Nothing,
}

#[derive(Debug)]
struct UserHeader {
    line: Vec<u8>,
    /// Where the name is in `line`, its blanks trimmed.
    name: (usize, usize),
    asks: Asks,
}

impl UserHeader {
    fn name(&self) -> &[u8] {
        &self.line[self.name.0..self.name.1]
    }

    fn is(&self, name: &[u8]) -> bool {
        self.name().eq_ignore_ascii_case(name)
    }

    /// Whether the line replaces the library's header `name` (C's
    /// `Curl_checkheaders`): it starts with the name, untrimmed, then a
    /// colon or a semicolon.
    fn replaces(&self, name: &[u8]) -> bool {
        self.line.len() > name.len()
            && self.line[..name.len()].eq_ignore_ascii_case(name)
            && matches!(self.line[name.len()], b':' | b';')
    }

    /// The value the line sends, read as it was classified: after the
    /// name's colon to the line's end, its blanks trimmed; empty for
    /// `Name;`; none for a line that sends nothing
    /// (`Curl_dynhds_add_slist`).
    fn sent_value(&self) -> Option<&[u8]> {
        match self.asks {
            Asks::Value => {
                let at = self.line.iter().position(|&b| b == b':')?;
                let rest = &self.line[at + 1..];
                let end = rest
                    .iter()
                    .position(|&b| b == b'\r' || b == b'\n')
                    .unwrap_or(rest.len());
                Some(trim(&rest[..end]))
            }
            Asks::Blank => Some(&[]),
            Asks::Nothing => None,
        }
    }

    /// The value after the name's colon or semicolon, its blanks trimmed,
    /// if there is one (C's `header_has_value`).
    fn value(&self) -> Option<&[u8]> {
        let at = self.line.iter().position(|&b| b == b':' || b == b';')?;
        let rest = &self.line[at + 1..];
        let end = rest
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(rest.len());
        Some(trim(&rest[..end]))
    }
}

/// The headers the application adds (`CURLOPT_HTTPHEADER`), in the order
/// given.
#[derive(Debug, Default)]
pub struct UserHeaders {
    lines: Listed<UserHeader>,
}

impl UserHeaders {
    /// None at all.
    pub const NONE: UserHeaders = UserHeaders {
        lines: Listed::NONE,
    };

    /// The headers of `lines`, each as the application gave it.
    pub fn new<'a>(lines: impl IntoIterator<Item = &'a [u8]>) -> Result<UserHeaders, OutOfMemory> {
        Ok(UserHeaders {
            lines: Listed::given(lines)?,
        })
    }

    /// The lines, as the application gave them.
    pub fn lines(&self) -> impl Iterator<Item = &[u8]> {
        self.lines.items().iter().map(|h| &h.line[..])
    }

    /// The headers as they are, shared, not copied: for a copy of the
    /// handle (`curl_easy_duphandle`), and for each handle given a list
    /// made once.
    pub fn shared(&self) -> UserHeaders {
        UserHeaders {
            lines: self.lines.shared(),
        }
    }

    /// Whether a line replaces the library's header `name`
    /// (`Curl_checkheaders`).
    pub(crate) fn replaces(&self, name: &[u8]) -> bool {
        self.replacing(name).is_some()
    }

    /// The first line that replaces the library's header `name`.
    fn replacing(&self, name: &[u8]) -> Option<&UserHeader> {
        self.lines.items().iter().find(|h| h.replaces(name))
    }

    /// The first line that replaces the library's header `name`, as the
    /// application gave it (`Curl_checkheaders`).
    pub(crate) fn line_replacing(&self, name: &[u8]) -> Option<&[u8]> {
        self.replacing(name).map(|h| &h.line[..])
    }

    /// Whether the application's `Expect` asks for `100-continue`; none
    /// if it gives no `Expect`.
    pub(crate) fn expects_continue(&self) -> Option<bool> {
        let expect = self.replacing(b"Expect")?;
        Some(fields::header_says(
            &expect.line,
            b"Expect:",
            b"100-continue",
        ))
    }

    /// Whether the application's `Transfer-Encoding` asks for the body
    /// chunked; none if it gives no `Transfer-Encoding`
    /// (`http_req_set_TE`).
    pub fn asks_chunked(&self) -> Option<bool> {
        let te = self.replacing(b"Transfer-Encoding")?;
        Some(fields::header_says(
            &te.line,
            b"Transfer-Encoding:",
            b"chunked",
        ))
    }

    /// The Host the application gave, which goes only to the first origin.
    fn host(&self, _: SameOrigin) -> Option<&UserHeader> {
        self.replacing(b"Host")
    }

    /// What the application's Host says, its blanks trimmed.
    pub(crate) fn host_value(&self, same: SameOrigin) -> Option<&[u8]> {
        self.host(same)?.value()
    }

    /// The lines as a `CONNECT` sends them (`dynhds_add_custom`), read
    /// as a request's are (`Curl_dynhds_add_slist`): each name trimmed,
    /// with its value trimmed and cut at the line's end; `Name;` alone
    /// with an empty value. A line that sends nothing, or has no name, is
    /// left out, and so are an Authorization and a Cookie unless
    /// `trusted`. The Proxy-Authorization lines are the route's, `own`,
    /// each where one of these is and any more after the rest, so that a
    /// list changed since the route was made does not change what opens
    /// its tunnel.
    pub(crate) fn for_connect<'a>(
        &'a self,
        own: Option<&'a OwnProxyAuth>,
        trusted: Option<OriginTrusted>,
    ) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        let own = own.map_or(&[][..], |own| own.0.lines.items());
        let here = self.lines.items();
        let places = here.iter().filter(|h| OwnProxyAuth::takes(h)).count();
        let mut next = own.iter();
        let placed = here
            .iter()
            .filter_map(move |h| match OwnProxyAuth::takes(h) {
                true => next.next(),
                false => Some(h),
            });
        let rest = own.get(places..).unwrap_or_default();
        placed.chain(rest).filter_map(move |h| {
            let value = h.sent_value()?;
            let secret = h.is(b"Authorization") || h.is(b"Cookie");
            (!h.name().is_empty() && (trusted.is_some() || !secret)).then_some((h.name(), value))
        })
    }

    /// The lines that may go as the application gave them: its credentials
    /// among them only with the gate's leave.
    fn sendable(&self, trusted: Option<OriginTrusted>) -> impl Iterator<Item = &UserHeader> {
        self.lines
            .items()
            .iter()
            .filter(move |h| trusted.is_some() || !(h.is(b"Authorization") || h.is(b"Cookie")))
    }
}

/// The application's own `Proxy-Authorization` lines, as a route through a
/// tunnel holds them: what the `CONNECT` sends, and what a transfer must
/// give to use the tunnel. One that sends nothing is among them, as it
/// keeps the library's from going.
pub(crate) struct OwnProxyAuth(UserHeaders);

/// Its lines are not said: they are credentials.
impl std::fmt::Debug for OwnProxyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OwnProxyAuth({} lines)", self.0.lines().count())
    }
}

impl OwnProxyAuth {
    const NAME: &'static [u8] = b"Proxy-Authorization";

    fn takes(h: &UserHeader) -> bool {
        h.is(Self::NAME) || h.replaces(Self::NAME)
    }

    /// Those of the proxy's `headers`; none if it has none.
    pub(crate) fn of(headers: ProxyHeaders<'_>) -> Result<Option<OwnProxyAuth>, OutOfMemory> {
        let all = headers.lines().lines.items();
        if !all.iter().any(Self::takes) {
            return Ok(None);
        }
        let own = all.iter().filter(|h| Self::takes(h)).map(|h| &h.line[..]);
        Ok(Some(OwnProxyAuth(UserHeaders::new(own)?)))
    }

    /// They replace the library's (`Curl_checkProxyheaders`).
    pub(crate) fn replaces(&self) -> bool {
        self.0.replaces(Self::NAME)
    }

    /// Whether `other` are the same lines, compared as secrets.
    pub(crate) fn same(&self, other: &OwnProxyAuth) -> bool {
        let (a, b) = (self.0.lines.items(), other.0.lines.items());
        a.len() == b.len()
            && a.iter().zip(b).fold(true, |same, (a, b)| {
                same & crate::auth::creds::same_secret(&a.line, &b.line)
            })
    }
}

fn classify(line: Vec<u8>) -> UserHeader {
    // `Name;` alone, with no colon in the name, asks for a blank header.
    // C splits the line with `curlx_str_until`, which finds nothing in a
    // span of no bytes: a line starting with `;` or `:` is sent by neither
    // rule, though one starting with a blank is.
    let blank = line
        .iter()
        .position(|&b| b == b';')
        .filter(|&at| at > 0 && at + 1 == line.len() && !line[..at].contains(&b':'));
    let (end, asks) = match blank {
        Some(at) => (at, Asks::Blank),
        None => match line.iter().position(|&b| b == b':') {
            Some(0) => (0, Asks::Nothing),
            Some(at) => {
                let rest = &line[at + 1..];
                let to_nl = rest
                    .iter()
                    .position(|&b| b == b'\r' || b == b'\n')
                    .unwrap_or(rest.len());
                let asks = if trim(&rest[..to_nl]).is_empty() {
                    Asks::Nothing
                } else {
                    Asks::Value
                };
                (at, asks)
            }
            None => (line.len(), Asks::Nothing),
        },
    };
    // The name is trimmed, so `Authorization :` is still an Authorization.
    let start = line[..end]
        .iter()
        .position(|&b| !is_blank(b))
        .unwrap_or(end);
    let stop = line[..end]
        .iter()
        .rposition(|&b| !is_blank(b))
        .map_or(start, |p| p + 1);
    // A name of blanks alone, trimmed to nothing, is never sent
    // (`Curl_dynhds_add_slist`).
    let asks = if start == stop { Asks::Nothing } else { asks };
    UserHeader {
        line,
        name: (start, stop),
        asks,
    }
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !is_blank(b))
        .unwrap_or(bytes.len());
    let stop = bytes
        .iter()
        .rposition(|&b| !is_blank(b))
        .map_or(start, |p| p + 1);
    &bytes[start..stop]
}

/// The parts of a request head, in the order they are sent (`http_hd_t`).
/// Rendering walks this list, so the order is the type's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    Request,
    Host,
    ProxyAuthorization,
    Authorization,
    Range,
    UserAgent,
    Accept,
    Te,
    AcceptEncoding,
    Referer,
    Priority,
    ProxyConnection,
    TransferEncoding,
    AltUsed,
    Upgrade,
    Cookie,
    Conditionals,
    Custom,
    Content,
    Connection,
    End,
}

impl Part {
    const ALL: [Part; 21] = [
        Part::Request,
        Part::Host,
        Part::ProxyAuthorization,
        Part::Authorization,
        Part::Range,
        Part::UserAgent,
        Part::Accept,
        Part::Te,
        Part::AcceptEncoding,
        Part::Referer,
        Part::Priority,
        Part::ProxyConnection,
        Part::TransferEncoding,
        Part::AltUsed,
        Part::Upgrade,
        Part::Cookie,
        Part::Conditionals,
        Part::Custom,
        Part::Content,
        Part::Connection,
        Part::End,
    ];
}

/// A request going to a proxy that sends it on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Forwarding<'o> {
    /// The proxy's own lines, sent after the application's for the
    /// origin, where the two are kept apart.
    pub(crate) own_headers: Option<ProxyHeaders<'o>>,
    /// The proxy's authorization.
    pub(crate) authorization: Option<ProxyAuthorization<'o>>,
}

/// What a request says, for one origin.
#[derive(Debug)]
pub(crate) struct RequestHead<'o> {
    pub(crate) method: &'o [u8],
    /// The path and query, as the URL holds them.
    pub(crate) target: &'o [u8],
    pub(crate) version: SentIn,
    /// The origin's host as the URL names it, an IPv6 address in
    /// brackets, and its port unless it is the scheme's.
    pub(crate) host: &'o [u8],
    pub(crate) port: Option<u16>,
    pub(crate) user_agent: Option<&'o [u8]>,
    pub(crate) referer: Option<&'o [u8]>,
    /// Said unless it is the default, which a server takes for granted.
    pub(crate) priority: crate::options::Priority,
    pub(crate) authorization: Option<Authorization<'o>>,
    /// The lines a signature sends in Authorization's place, each ended
    /// by CRLF: AWS SigV4's `Authorization` and the headers it adds.
    pub(crate) signed: Option<&'o [u8]>,
    /// The range the request asks for, or for an upload sends.
    pub(crate) range: Option<RangeLine<'o>>,
    /// The body the request sends, if it has one.
    pub(crate) content: Option<Content<'o>>,
    /// The library says the body is chunked (`http_req_set_TE`); one the
    /// application asks chunked, its own header says.
    pub(crate) chunked: bool,
    /// The body is left out to probe for authentication (`authneg`): the
    /// library's `Content-Length: 0` goes in place of the application's.
    pub(crate) probe: bool,
    /// The codings `Accept-Encoding` asks for, if any.
    pub(crate) accept_encoding: Option<Accepted<'o>>,
    /// `TE: gzip` asks for gzip as a transfer coding, and `Connection`
    /// names it (`http_hd_te`).
    pub(crate) te: bool,
    /// The time condition's header, unless the application sends its own.
    pub(crate) conditional: Option<Conditional>,
    /// What the `Cookie:` line says, if the request has one.
    pub(crate) cookie: Option<&'o [u8]>,
    /// The alternative service the connection goes to, `host:port`
    /// (`Alt-Used:`), unless the application sends its own.
    pub(crate) alt_used: Option<&'o [u8]>,
    /// The request goes to a proxy that sends it on: it asks to keep the
    /// connection to the proxy (`origin_is_proxy`).
    pub(crate) forwarded: Option<Forwarding<'o>>,
    /// What the request asks the connection to switch to.
    pub(crate) upgrade: Option<Upgrade<'o>>,
    pub(crate) headers: &'o UserHeaders,
}

/// What a request asks its connection to switch to, named in
/// `Connection:` as `Upgrade`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Upgrade<'o> {
    /// HTTP/2 over clear text, with these settings in base64url
    /// (`Curl_http2_request_upgrade`): `Upgrade: h2c` and
    /// `HTTP2-Settings:`, which `Connection:` names too.
    H2c(&'o [u8]),
    /// A WebSocket, with this key (`Curl_ws_request`): `Upgrade:
    /// websocket`, `Sec-WebSocket-Version: 13` and `Sec-WebSocket-Key:`,
    /// each unless the application sends its own.
    WebSocket(&'o [u8]),
}

/// The range a request names (`http_range`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum RangeLine<'o> {
    /// A GET or HEAD asks for it: `Range:`.
    Get(Ranged<'o>),
    /// A POST or PUT sends its body as this range of a resource whose
    /// size is the body's, C's -1 if not known: `Content-Range:`.
    Upload {
        range: &'o [u8],
        total: Option<crate::upload::chain::WireSize>,
    },
}

/// A time condition as a request header (`Curl_add_timecondition`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Conditional {
    pub(crate) name: &'static [u8],
    pub(crate) date: HttpDate,
}

/// What an `Accept-Encoding` says.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Accepted<'o> {
    /// The application's words.
    Given(&'o [u8]),
    /// Every coding these undo; `identity` if none.
    All(Decoders),
}

/// What the head says of a body (`http_add_content_hds`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Content<'o> {
    /// Its size, unless it goes chunked or its end is the connection's.
    pub(crate) length: Option<crate::upload::chain::WireSize>,
    /// The library asks for a 100 before it (`addexpect`); one the
    /// application asks for, its own header says.
    pub(crate) expect: bool,
    pub(crate) typed: Typed<'o>,
}

/// How the head types a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Typed<'o> {
    /// Not at all: a PUT's.
    No,
    /// A POST's, as a form unless the application types it.
    Form,
    /// A multipart body's, by its top part's header lines: they take the
    /// application's `Content-Type` in, which its headers then leave out
    /// (`Curl_add_custom_headers`).
    Mime(&'o [Vec<u8>]),
}

/// The request head as it goes on the wire, or only its length, no more
/// than `max` bytes.
struct Out<'b> {
    buf: Option<&'b mut Vec<u8>>,
    len: usize,
    max: usize,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), ErrorKind> {
        if self.len + bytes.len() > self.max {
            return Err(ErrorKind::TooLarge);
        }
        if let Some(buf) = &mut self.buf {
            buf.try_extend_from_slice(bytes)
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        }
        self.len += bytes.len();
        Ok(())
    }

    fn line(&mut self, parts: &[&[u8]]) -> Result<(), ErrorKind> {
        for part in parts {
            self.put(part)?;
        }
        self.put(b"\r\n")
    }
}

/// Write `head` to `out` as HTTP/1 sends it; `TooLarge` past 1 MiB.
pub(crate) fn render_h1(
    head: &RequestHead<'_>,
    gate: &CredentialGate,
    out: &mut Vec<u8>,
) -> Result<(), ErrorKind> {
    // Measured first, so that the head takes one allocation.
    let mut measure = Out {
        buf: None,
        len: out.len(),
        max: MAX_HEAD,
    };
    write_h1(head, gate, &mut measure)?;
    out.try_reserve_exact(measure.len - out.len())
        .map_err(|_| ErrorKind::OutOfMemory)?;
    let len = out.len();
    write_h1(
        head,
        gate,
        &mut Out {
            buf: Some(out),
            len,
            max: MAX_HEAD,
        },
    )
}

fn write_h1(
    head: &RequestHead<'_>,
    gate: &CredentialGate,
    out: &mut Out<'_>,
) -> Result<(), ErrorKind> {
    // A custom Host replaces the library's only for the first origin
    // (`http_set_aptr_host`); `Host:` with nothing after it drops it.
    let custom_host = gate.same_origin().and_then(|o| head.headers.host(o));
    for part in Part::ALL {
        match part {
            Part::Request => {
                let version: &[u8] = match head.version {
                    SentIn::Http10 => b"1.0",
                    SentIn::Http11 => b"1.1",
                    SentIn::Http2 => b"2",
                    SentIn::Http3 => b"3",
                };
                out.line(&[head.method, b" ", head.target, b" HTTP/", version])?;
            }
            Part::Host => match custom_host {
                Some(h) if h.line.eq_ignore_ascii_case(b"Host:") => {}
                Some(h) => out.line(&[b"Host:", &h.line[5..]])?,
                None => {
                    out.put(b"Host: ")?;
                    out.put(head.host)?;
                    if let Some(port) = head.port {
                        let mut digits = [0u8; 6];
                        out.put(port_text(port, &mut digits))?;
                    }
                    out.put(b"\r\n")?;
                }
            },
            Part::ProxyAuthorization => {
                if let Some(authorization) = head.forwarded.and_then(|f| f.authorization) {
                    out.line(&authorization.line())?;
                }
            }
            Part::Authorization => {
                if let Some(Authorization { method, value }) = head.authorization {
                    out.line(&[b"Authorization: ", method.as_bytes(), b" ", value])?;
                }
                if let Some(lines) = head.signed {
                    out.put(lines)?;
                }
            }
            Part::Range => match head.range {
                Some(RangeLine::Get(ranged)) if head.headers.replacing(b"Range").is_none() => {
                    let mut digits = [0u8; 20];
                    let range: [&[u8]; 2] = match ranged {
                        Ranged::Resume(Resume::At(from)) => {
                            [decimal(from.get(), &mut digits), b"-"]
                        }
                        // C prints its -1 as the offset: `-1-`.
                        Ranged::Resume(Resume::AtEnd) => [b"-1-", b""],
                        Ranged::Given(given) => [given, b""],
                    };
                    out.line(&[b"Range: bytes=", range[0], range[1]])?;
                }
                Some(RangeLine::Upload { range, total })
                    if head.headers.replacing(b"Content-Range").is_none() =>
                {
                    let mut digits = [0u8; 20];
                    let total = match total {
                        Some(n) => decimal(n.get(), &mut digits),
                        None => b"-1",
                    };
                    out.line(&[b"Content-Range: bytes ", range, b"/", total])?;
                }
                _ => {}
            },
            Part::UserAgent => {
                if let Some(ua) = head.user_agent.filter(|ua| !ua.is_empty())
                    && head.headers.replacing(b"User-Agent").is_none()
                {
                    out.line(&[b"User-Agent: ", ua])?;
                }
            }
            Part::Accept => {
                if head.headers.replacing(b"Accept").is_none() {
                    out.line(&[b"Accept: */*"])?;
                }
            }
            Part::Referer => {
                if let Some(referer) = head.referer
                    && head.headers.replacing(b"Referer").is_none()
                {
                    out.line(&[b"Referer: ", referer])?;
                }
            }
            Part::Priority => {
                if head.priority != crate::options::Priority::default()
                    && !head.headers.replaces(b"Priority")
                {
                    let value = curl_alloc::try_format(format_args!("{}", head.priority))
                        .map_err(|_| ErrorKind::OutOfMemory)?;
                    out.line(&[b"Priority: ", value.as_bytes()])?;
                }
            }
            Part::Content => {
                if let Some(content) = head.content {
                    if let Some(length) = content.length
                        && (head.probe || head.headers.replacing(b"Content-Length").is_none())
                    {
                        let mut digits = [0u8; 20];
                        out.line(&[b"Content-Length: ", decimal(length.get(), &mut digits)])?;
                    }
                    match content.typed {
                        Typed::No => {}
                        Typed::Form => {
                            if head.headers.replacing(b"Content-Type").is_none() {
                                out.line(&[b"Content-Type: application/x-www-form-urlencoded"])?;
                            }
                        }
                        Typed::Mime(lines) => {
                            for l in lines {
                                out.line(&[l])?;
                            }
                        }
                    }
                    if content.expect {
                        out.line(&[b"Expect: 100-continue"])?;
                    }
                }
            }
            Part::TransferEncoding => {
                if head.chunked {
                    out.line(&[b"Transfer-Encoding: chunked"])?;
                }
            }
            Part::Cookie => {
                if let Some(cookie) = head.cookie {
                    out.line(&[b"Cookie: ", cookie])?;
                }
            }
            Part::Custom => custom(head, gate, out)?,
            Part::Connection => connection(head.headers, head.te, head.upgrade, out)?,
            Part::End => out.put(b"\r\n")?,
            // What no option asks for yet.
            Part::ProxyConnection => {
                if let Some(f) = head.forwarded
                    && !head.headers.replaces(b"Proxy-Connection")
                    && !f
                        .own_headers
                        .is_some_and(|h| h.lines().replaces(b"Proxy-Connection"))
                {
                    out.line(&[b"Proxy-Connection: Keep-Alive"])?;
                }
            }
            Part::AcceptEncoding => {
                if let Some(accepted) = head.accept_encoding
                    && head.headers.replacing(b"Accept-Encoding").is_none()
                {
                    accept_encoding(accepted, out)?;
                }
            }
            Part::Te => {
                if head.te {
                    out.line(&[b"TE: gzip"])?;
                }
            }
            Part::Conditionals => {
                if let Some(c) = head.conditional {
                    let mut date = Text::<40>::new();
                    write!(date, "{}", c.date).expect("a date fits");
                    out.line(&[c.name, b": ", date.bytes()])?;
                }
            }
            Part::AltUsed => {
                if let Some(used) = head.alt_used {
                    out.line(&[b"Alt-Used: ", used])?;
                }
            }
            Part::Upgrade => match head.upgrade {
                Some(Upgrade::H2c(settings)) => {
                    out.line(&[b"Upgrade: h2c"])?;
                    out.line(&[b"HTTP2-Settings: ", settings])?;
                }
                Some(Upgrade::WebSocket(key)) => {
                    let lines: [(&[u8], &[u8]); 3] = [
                        (b"Upgrade", b"websocket"),
                        (b"Sec-WebSocket-Version", b"13"),
                        (b"Sec-WebSocket-Key", key),
                    ];
                    for (name, value) in lines {
                        if !head.headers.replaces(name) {
                            out.line(&[name, b": ", value])?;
                        }
                    }
                }
                None => {}
            },
        }
    }
    Ok(())
}

/// `n` in decimal, in `buf`.
/// `Accept-Encoding:`, the application's words or every coding the
/// handle undoes.
fn accept_encoding(accepted: Accepted<'_>, out: &mut Out<'_>) -> Result<(), ErrorKind> {
    match accepted {
        Accepted::Given(value) => out.line(&[b"Accept-Encoding: ", value]),
        Accepted::All(decoders) => {
            let mut parts: [&[u8]; 1 + 2 * Coding::ALL.len()] = [b""; 1 + 2 * Coding::ALL.len()];
            parts[0] = b"Accept-Encoding: ";
            let mut n = 1;
            for coding in decoders.codings() {
                if n > 1 {
                    parts[n] = b", ";
                    n += 1;
                }
                parts[n] = coding.name().as_bytes();
                n += 1;
            }
            if n == 1 {
                parts[1] = b"identity";
                n = 2;
            }
            out.line(&parts[..n])
        }
    }
}

pub(crate) fn decimal(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[at..];
        }
    }
}

/// `:port` in `buf`.
fn port_text(port: u16, buf: &mut [u8; 6]) -> &[u8] {
    buf[0] = b':';
    let mut n = port;
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.copy_within(at.., 1);
    &buf[..1 + (buf.len() - at)]
}

/// The application's headers, but those the library sends itself or the
/// gate holds back (`Curl_add_custom_headers`).
fn custom(
    head: &RequestHead<'_>,
    gate: &CredentialGate,
    out: &mut Out<'_>,
) -> Result<(), ErrorKind> {
    let proxy = head
        .forwarded
        .and_then(|f| f.own_headers)
        .map(ProxyHeaders::lines)
        .into_iter()
        .flat_map(|h| h.sendable(gate.trusted()));
    for h in head.headers.sendable(gate.trusted()).chain(proxy) {
        // Host goes as its own part or not at all, Connection with the
        // library's.
        if h.asks == Asks::Nothing || h.is(b"Host") || h.is(b"Connection") {
            continue;
        }
        if head.probe && h.is(b"Content-Length") {
            continue;
        }
        // HTTP/2 and 3 send no chunked body.
        if head.version.framed() && h.is(b"Transfer-Encoding") {
            continue;
        }
        if h.is(b"Content-Type")
            && head
                .content
                .is_some_and(|c| matches!(c.typed, Typed::Mime(_)))
        {
            continue;
        }
        match h.asks {
            Asks::Blank => out.line(&[h.name(), b":"])?,
            Asks::Value => out.line(&[&h.line])?,
            Asks::Nothing => unreachable!("skipped above"),
        }
    }
    Ok(())
}

/// The application's Connection headers (`http_add_connection_hd`): the
/// first with a value as the library's, its value trimmed, then the rest as
/// given.
fn connection(
    headers: &UserHeaders,
    te: bool,
    upgrade: Option<Upgrade<'_>>,
    out: &mut Out<'_>,
) -> Result<(), ErrorKind> {
    let h2c = matches!(upgrade, Some(Upgrade::H2c(_)));
    let mut given = headers
        .lines
        .items()
        .iter()
        .filter(|h| h.replaces(b"Connection") && h.value().is_some_and(|v| !v.is_empty()));
    // The application's first, then the library's tokens after it
    // (`http_add_connection_hd`).
    let first = given.next().map(|h| h.value().expect("filtered on it"));
    let tokens = [
        first,
        te.then_some(&b"TE"[..]),
        upgrade.is_some().then_some(&b"Upgrade"[..]),
        h2c.then_some(&b"HTTP2-Settings"[..]),
    ];
    let mut parts: [&[u8]; 8] = [b""; 8];
    let mut n = 0;
    for token in tokens.into_iter().flatten() {
        parts[n] = if n == 0 { b"Connection: " } else { b", " };
        parts[n + 1] = token;
        n += 2;
    }
    if n > 0 {
        out.line(&parts[..n])?;
    }
    for h in given {
        out.line(&[&h.line])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::Peer;
    use crate::conn::Scheme;
    use crate::options::{Priority, Urgency};

    const PORT: u16 = 8990;
    const UA: &[u8] = b"curl/8.99.0-test";

    /// The request a test of `tests/data` expects, with its variables and
    /// line endings as `runtests.pl` gives them.
    fn expected(test: u32) -> Vec<u8> {
        let path = format!("{}/../../tests/data/test{test}", env!("CARGO_MANIFEST_DIR"));
        let file = std::fs::read(path).unwrap();
        let open = find(&file, b"<protocol").expect("a protocol section");
        let body_at = open + find(&file[open..], b">\n").unwrap() + 2;
        let attrs = &file[open..body_at];
        let close = body_at + find(&file[body_at..], b"</protocol>").unwrap();
        let mut text = file[body_at..close].to_vec();
        for (var, value) in [
            (&b"%HOSTIP"[..], &b"127.0.0.1"[..]),
            (b"%HTTPPORT", PORT.to_string().as_bytes()),
            (b"%TESTNUMBER", test.to_string().as_bytes()),
            (b"%VERSION", &UA[5..]),
        ] {
            text = replace(&text, var, value);
        }
        // `crlf="headers"` and `crlf="yes"` alike end every line of a
        // request head with CRLF.
        assert!(find(attrs, b"crlf=").is_some(), "{test}: CRLF lines");
        replace(&text, b"\n", b"\r\n")
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn replace(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(i) = find(&text[at..], from) {
            out.extend_from_slice(&text[at..at + i]);
            out.extend_from_slice(to);
            at += i + from.len();
        }
        out.extend_from_slice(&text[at..]);
        out
    }

    const HTTP: Scheme = Scheme::HTTP;

    fn peer(host: &[u8]) -> Peer {
        Peer::new(HTTP, host.to_vec(), PORT, None)
    }

    /// What `curl` sends for a GET of `target` with `headers`.
    fn render(method: &[u8], target: &[u8], version: SentIn, headers: &[&[u8]]) -> Vec<u8> {
        let headers = UserHeaders::new(headers.iter().copied()).unwrap();
        let head = RequestHead {
            method,
            target,
            version,
            host: b"127.0.0.1",
            port: Some(PORT),
            user_agent: Some(UA),
            referer: None,
            priority: Priority::default(),
            authorization: None,
            signed: None,
            range: None,
            content: None,
            chunked: false,
            probe: false,
            accept_encoding: None,
            te: false,
            conditional: None,
            cookie: None,
            alt_used: None,
            forwarded: None,
            upgrade: None,
            headers: &headers,
        };
        let here = peer(b"127.0.0.1");
        let mut out = Vec::new();
        render_h1(
            &head,
            &CredentialGate::testing(&here, &here, false),
            &mut out,
        )
        .unwrap();
        out
    }

    /// A test's number, method, target, version and `-H` lines.
    type Case = (
        u32,
        &'static [u8],
        &'static [u8],
        SentIn,
        &'static [&'static [u8]],
    );

    /// Byte for byte what the C tool sends in the tests that pin the
    /// request head of a plain transfer.
    #[test]
    fn requests_are_what_the_tests_expect() {
        use SentIn::{Http10, Http11};
        let cases: [Case; 6] = [
            (1, b"GET", b"/1", Http11, &[]),
            (14, b"HEAD", b"/want/14", Http11, &[]),
            (47, b"GET", b"/47", Http10, &[]),
            (461, b"GET", b"/461", Http11, &[b"host:"]),
            (
                1121,
                b"GET",
                b"/1121",
                Http11,
                &[b"Host: host1", b"Host: host2", b"Host: host3"],
            ),
            (1292, b"GET", b"/1292", Http11, &[b"Host;", b"Accept;"]),
        ];
        for (test, method, target, version, headers) in cases {
            let got = render(method, target, version, headers);
            assert_eq!(
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(&expected(test)),
                "test {test}"
            );
        }
    }

    /// The referer goes after `Accept`, unless the application sends its
    /// own; the C tool's request with `-e` (with `;auto` cut by the tool).
    #[test]
    fn the_referer_follows_accept() {
        assert_eq!(
            with_referer(&[b"X-A: 1", b"Accept-Encoding: q"], Priority::default()),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nUser-Agent: ua/1\r\nAccept: */*\r\n\
                 Referer: http://ref.example/x\r\nX-A: 1\r\nAccept-Encoding: q\r\n\r\n"
            )
        );
        assert_eq!(
            with_referer(&[b"Referer: mine"], Priority::default()),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nUser-Agent: ua/1\r\nAccept: */*\r\n\
                 Referer: mine\r\n\r\n"
            )
        );
    }

    /// The priority goes after the referer, but the default, which is not
    /// said, and unless the application sends its own, or none
    /// (`H1_HD_PRIORITY`).
    #[test]
    fn a_priority_follows_the_referer() {
        let ask = |n, incremental| Priority {
            urgency: Urgency::new(n).unwrap(),
            incremental,
        };
        let sent = |headers: &[&[u8]], p| {
            let head = with_referer(headers, p);
            let after = head.split_once("/x\r\n").unwrap().1;
            after.strip_suffix("\r\n").unwrap().to_owned()
        };
        assert_eq!(
            sent(&[b"X-A: 1"], ask(0, false)),
            "Priority: u=0\r\nX-A: 1\r\n"
        );
        assert_eq!(sent(&[], ask(1, true)), "Priority: u=1, i\r\n");
        assert_eq!(sent(&[], ask(3, true)), "Priority: u=3, i\r\n");
        assert_eq!(sent(&[], ask(3, false)), "");
        assert_eq!(
            sent(&[b"priority: mine"], ask(7, false)),
            "priority: mine\r\n"
        );
        assert_eq!(sent(&[b"Priority:"], ask(7, false)), "");
    }

    /// A GET with a referer, `headers` and `priority`.
    fn with_referer(headers: &[&[u8]], priority: Priority) -> String {
        let headers = UserHeaders::new(headers.iter().copied()).unwrap();
        let head = RequestHead {
            method: b"GET",
            target: b"/",
            version: SentIn::Http11,
            host: b"127.0.0.1",
            port: Some(PORT),
            user_agent: Some(b"ua/1"),
            referer: Some(b"http://ref.example/x"),
            priority,
            authorization: None,
            signed: None,
            range: None,
            content: None,
            chunked: false,
            probe: false,
            accept_encoding: None,
            te: false,
            conditional: None,
            cookie: None,
            alt_used: None,
            forwarded: None,
            upgrade: None,

            headers: &headers,
        };
        let here = peer(b"127.0.0.1");
        let mut out = Vec::new();
        render_h1(
            &head,
            &CredentialGate::testing(&here, &here, false),
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Basic credentials go after Host, as test 367 sends them, unless
    /// the application sends an Authorization of its own.
    #[test]
    fn basic_credentials_follow_host() {
        let here = peer(b"h");
        let gate = CredentialGate::testing(&here, &here, false);
        let send = |headers: &[&[u8]]| {
            let headers = UserHeaders::new(headers.iter().copied()).unwrap();
            let trusted = gate.trusted().unwrap();
            let head = RequestHead {
                method: b"GET",
                target: b"/",
                version: SentIn::Http11,
                host: b"h",
                port: None,
                user_agent: Some(b"ua/1"),
                referer: None,
                priority: Priority::default(),
                authorization: Authorization::new(
                    "Basic",
                    b"OmV4YW1wbGU=",
                    Leave::of(trusted),
                    &headers,
                ),
                signed: None,
                range: None,
                content: None,
                chunked: false,
                probe: false,
                accept_encoding: None,
                te: false,
                conditional: None,
                cookie: None,
                alt_used: None,
                forwarded: None,
                upgrade: None,

                headers: &headers,
            };
            let mut out = Vec::new();
            render_h1(&head, &gate, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            send(&[]),
            "GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Basic OmV4YW1wbGU=\r\n\
             User-Agent: ua/1\r\nAccept: */*\r\n\r\n"
        );
        assert_eq!(
            send(&[b"authorization: mine"]),
            "GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: ua/1\r\nAccept: */*\r\n\
             authorization: mine\r\n\r\n"
        );
    }

    /// A header the library sends is replaced by one of the application's
    /// whose line starts with its name and a separator, untrimmed; a
    /// trimmed name only decides what the gate holds back.
    #[test]
    fn the_application_s_headers_replace_and_add() {
        let got = render(
            b"GET",
            b"/",
            SentIn::Http11,
            &[
                b"Accept:",
                b"User-Agent: me",
                b"X-Empty;",
                b"X-Twice: 1",
                b"X-Twice: 2",
                b"No colon",
                b"X-Blank:   ",
                b"Accept-Language :fr",
            ],
        );
        assert_eq!(
            String::from_utf8_lossy(&got),
            "GET / HTTP/1.1\r\n\
             Host: 127.0.0.1:8990\r\n\
             User-Agent: me\r\n\
             X-Empty:\r\n\
             X-Twice: 1\r\n\
             X-Twice: 2\r\n\
             Accept-Language :fr\r\n\
             \r\n"
        );
        let spaced = render(b"GET", b"/", SentIn::Http11, &[b"Accept :x"]);
        assert!(
            find(&spaced, b"Accept: */*\r\n").is_some(),
            "a name and a blank do not replace the library's"
        );
    }

    /// Lines the C tool sends, or not, as `-H` gives them: a value ends at
    /// a CR, a header named as the library's but with no colon replaces
    /// nothing, and a semicolon asks for a blank header only at the end
    /// of a name with no colon.
    #[test]
    fn the_application_s_odd_headers_go_as_in_c() {
        let got = render(
            b"GET",
            b"/",
            SentIn::Http11,
            &[
                b"Connection: close\r",
                b"Accept",
                b"X-A: b\r",
                b"X-B: \r",
                b"X-C: a;",
                b"X;y",
                b"X-D;",
            ],
        );
        assert_eq!(
            String::from_utf8_lossy(&got),
            "GET / HTTP/1.1\r\n\
             Host: 127.0.0.1:8990\r\n\
             User-Agent: curl/8.99.0-test\r\n\
             Accept: */*\r\n\
             X-A: b\r\r\n\
             X-C: a;\r\n\
             X-D:\r\n\
             Connection: close\r\n\
             \r\n"
        );
    }

    /// A line whose name is empty before its `;` or `:` is not sent, as
    /// C's `curlx_str_until` finds no name in it, nor one whose name is
    /// only blanks, trimmed to nothing (upstream b0a551befc). The C tool's
    /// request for `-H ':foo' -H ';' -H '  ;' -H ' :v' -H '\t:t' -H 'X-A;'`.
    #[test]
    fn lines_with_an_empty_name_go_as_in_c() {
        let got = render(
            b"GET",
            b"/",
            SentIn::Http11,
            &[b":foo", b";", b"  ;", b" :v", b"\t:t", b"X-A;"],
        );
        assert_eq!(
            String::from_utf8_lossy(&got),
            "GET / HTTP/1.1\r\n\
             Host: 127.0.0.1:8990\r\n\
             User-Agent: curl/8.99.0-test\r\n\
             Accept: */*\r\n\
             X-A:\r\n\
             \r\n"
        );
    }

    /// The lines come back as given, and a copy has them all.
    #[test]
    fn the_application_s_headers_are_kept_as_given() {
        let lines: [&[u8]; 3] = [b"X-A: 1", b"Accept;", b"No colon"];
        let headers = UserHeaders::new(lines).unwrap();
        assert!(headers.lines().eq(lines));
        assert!(headers.shared().lines().eq(lines));
    }

    /// Origins are the same only with scheme, host and port alike, the
    /// host in any case.
    #[test]
    fn the_same_origin_is_the_same_wholly() {
        let at = |scheme, host: &[u8], port| Peer::new(scheme, host.to_vec(), port, None);
        let other = Scheme::HTTPS;
        let here = at(HTTP, b"Example.COM", 80);
        let same = |p: &Peer| {
            CredentialGate::testing(&here, p, false)
                .same_origin()
                .is_some()
        };
        assert!(same(&at(HTTP, b"example.com", 80)));
        assert!(!same(&at(HTTP, b"example.com", 81)));
        assert!(!same(&at(HTTP, b"example.org", 80)));
        assert!(!same(&at(other, b"example.com", 80)));
    }

    /// The application's Connection headers: the first with a value as
    /// the library's, trimmed, then the others as given, after the rest.
    #[test]
    fn connection_headers_come_last() {
        let got = render(
            b"GET",
            b"/",
            SentIn::Http11,
            &[
                b"Connection;",
                b"Connection:  close  ",
                b"X-A: 1",
                b"Connection: x",
            ],
        );
        assert!(
            got.ends_with(b"X-A: 1\r\nConnection: close\r\nConnection: x\r\n\r\n"),
            "{}",
            String::from_utf8_lossy(&got)
        );
    }

    /// An upgrade to HTTP/2 names its headers in `Connection:`, after the
    /// application's first value and `TE` (`http_add_connection_hd`).
    #[test]
    fn an_upgrade_is_named_in_connection_after_te() {
        let headers = UserHeaders::new([&b"Connection: close"[..]]).unwrap();
        let head = RequestHead {
            method: b"GET",
            target: b"/",
            version: SentIn::Http11,
            host: b"h",
            port: None,
            user_agent: None,
            referer: None,
            priority: Priority::default(),
            authorization: None,
            signed: None,
            range: None,
            content: None,
            chunked: false,
            probe: false,
            accept_encoding: None,
            te: true,
            conditional: None,
            cookie: None,
            alt_used: None,
            forwarded: None,
            upgrade: Some(Upgrade::H2c(b"AAMA")),
            headers: &headers,
        };
        let here = peer(b"h");
        let gate = CredentialGate::testing(&here, &here, false);
        let mut out = Vec::new();
        render_h1(&head, &gate, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "GET / HTTP/1.1\r\nHost: h\r\nAccept: */*\r\nTE: gzip\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMA\r\n\
             Connection: close, TE, Upgrade, HTTP2-Settings\r\n\r\n"
        );
    }

    /// A WebSocket's upgrade sends its three headers, each unless the
    /// application sends its own, and names only `Upgrade` in
    /// `Connection:` (`Curl_ws_request`).
    #[test]
    fn a_websocket_upgrade_sends_its_headers() {
        let headers = UserHeaders::new([&b"Sec-WebSocket-Version: 8"[..]]).unwrap();
        let head = RequestHead {
            method: b"GET",
            target: b"/",
            version: SentIn::Http11,
            host: b"h",
            port: None,
            user_agent: None,
            referer: None,
            priority: Priority::default(),
            authorization: None,
            signed: None,
            range: None,
            content: None,
            chunked: false,
            probe: false,
            accept_encoding: None,
            te: false,
            conditional: None,
            cookie: None,
            alt_used: None,
            forwarded: None,
            upgrade: Some(Upgrade::WebSocket(b"a2V5")),
            headers: &headers,
        };
        let here = peer(b"h");
        let gate = CredentialGate::testing(&here, &here, false);
        let mut out = Vec::new();
        render_h1(&head, &gate, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "GET / HTTP/1.1\r\nHost: h\r\nAccept: */*\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Key: a2V5\r\nSec-WebSocket-Version: 8\r\nConnection: Upgrade\r\n\r\n"
        );
    }

    /// A request a proxy forwards sends the proxy's own lines after the
    /// application's for the origin (test 1528); a Proxy-Connection in
    /// either replaces the library's.
    #[test]
    fn a_forwarded_request_sends_the_proxy_s_lines_after() {
        let headers = UserHeaders::new([&b"X-A: 1"[..]]).unwrap();
        let own = UserHeaders::new([&b"X-B: 2"[..], b"Proxy-Connection: close"]).unwrap();
        let head = |forwarded| RequestHead {
            method: b"GET",
            target: b"http://origin/",
            version: SentIn::Http11,
            host: b"origin",
            port: None,
            user_agent: None,
            referer: None,
            priority: Priority::default(),
            authorization: None,
            signed: None,
            range: None,
            content: None,
            chunked: false,
            probe: false,
            accept_encoding: None,
            te: false,
            conditional: None,
            cookie: None,
            alt_used: None,
            forwarded,
            upgrade: None,
            headers: &headers,
        };
        let here = peer(b"origin");
        let gate = CredentialGate::testing(&here, &here, false);
        let mut out = Vec::new();
        let apart = Forwarding {
            own_headers: Some(ProxyHeaders::testing(&own)),
            authorization: None,
        };
        render_h1(&head(Some(apart)), &gate, &mut out).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out),
            "GET http://origin/ HTTP/1.1\r\nHost: origin\r\nAccept: */*\r\n\
             X-A: 1\r\nX-B: 2\r\nProxy-Connection: close\r\n\r\n"
        );
        out.clear();
        let unified = Forwarding {
            own_headers: None,
            authorization: None,
        };
        render_h1(&head(Some(unified)), &gate, &mut out).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out),
            "GET http://origin/ HTTP/1.1\r\nHost: origin\r\nAccept: */*\r\n\
             Proxy-Connection: Keep-Alive\r\nX-A: 1\r\n\r\n"
        );
    }

    /// Another origin gets the library's Host, and Authorization and
    /// Cookie only when credentials may follow the transfer anywhere.
    #[test]
    fn the_gate_holds_back_what_was_said_for_the_first_origin() {
        let headers = UserHeaders::new([
            &b"Host: elsewhere"[..],
            b"Authorization : Basic eA==",
            b"Cookie: a=b",
            b"X-Other: 1",
        ])
        .unwrap();
        let head = RequestHead {
            method: b"GET",
            target: b"/",
            version: SentIn::Http11,
            host: b"[::1]",
            port: None,
            user_agent: None,
            referer: None,
            priority: Priority::default(),
            authorization: None,
            signed: None,
            range: None,
            content: None,
            chunked: false,
            probe: false,
            accept_encoding: None,
            te: false,
            conditional: None,
            cookie: None,
            alt_used: None,
            forwarded: None,
            upgrade: None,
            headers: &headers,
        };
        let first = peer(b"127.0.0.1");
        let now = Peer::new(HTTP, b"[::1]".to_vec(), 80, None);
        let mut out = Vec::new();
        render_h1(
            &head,
            &CredentialGate::testing(&first, &now, false),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out),
            "GET / HTTP/1.1\r\nHost: [::1]\r\nAccept: */*\r\nX-Other: 1\r\n\r\n"
        );
        out.clear();
        render_h1(
            &head,
            &CredentialGate::testing(&first, &now, true),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out),
            "GET / HTTP/1.1\r\nHost: [::1]\r\nAccept: */*\r\n\
             Authorization : Basic eA==\r\nCookie: a=b\r\nX-Other: 1\r\n\r\n"
        );
        let same = CredentialGate::testing(&first, &peer(b"127.0.0.1"), false);
        out.clear();
        render_h1(&head, &same, &mut out).unwrap();
        assert!(out.starts_with(b"GET / HTTP/1.1\r\nHost: elsewhere\r\n"));
    }

    /// A head fills C's request buffer but for the byte it keeps for
    /// itself; one byte more is too large.
    #[test]
    fn a_head_is_at_most_a_mebibyte_less_a_byte() {
        let sized = |value: usize| {
            let mut line = b"X-Long: ".to_vec();
            line.resize(line.len() + value, b'a');
            let headers = UserHeaders::new([&line[..]]).unwrap();
            let head = RequestHead {
                method: b"GET",
                target: b"/",
                version: SentIn::Http11,
                host: b"h",
                port: None,
                user_agent: None,
                referer: None,
                priority: Priority::default(),
                authorization: None,
                signed: None,
                range: None,
                content: None,
                chunked: false,
                probe: false,
                accept_encoding: None,
                te: false,
                conditional: None,
                cookie: None,
                alt_used: None,
                forwarded: None,
                upgrade: None,

                headers: &headers,
            };
            let here = peer(b"h");
            let mut out = Vec::new();
            render_h1(
                &head,
                &CredentialGate::testing(&here, &here, false),
                &mut out,
            )
            .map(|()| out.len())
        };
        // The request line, Host, Accept, the header's name and both its
        // and the head's line ends: 50 bytes.
        let fits = 1024 * 1024 - 1 - 50;
        assert_eq!(sized(fits), Ok(1024 * 1024 - 1));
        assert_eq!(sized(fits + 1), Err(ErrorKind::TooLarge));
    }
}
