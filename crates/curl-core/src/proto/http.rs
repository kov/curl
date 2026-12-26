//! `http:`, HTTP/1 over a connection: the request head sent at DO, the
//! response read, parsed and delivered, and its end judged (`lib/http.c`'s
//! `Curl_http`, `Curl_http_write_resp` and `Curl_http_done`, and
//! `lib/transfer.c`'s receive loop).

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use crate::coding::{AcceptEncoding, Coding, Decoder, Decoders, Identity, Named, Unrecognized};
use crate::components::Component;
use crate::conn::io::{Events, Recv, Sent};
use crate::conn::{ConnLease, NetRoute, Peer, ProxyCreds, RecvFailed, Scheme};
use crate::date::{HttpDate, OutOfRange};
use crate::deliver::{self, Expect, MAX_CONTENT_CODINGS, Pause, Pipeline, WriteType};
use crate::error::{ErrorKind, UrlErrorKind, url_error};
use crate::handler::{DebugKind, HeaderOrigin, TrailerLines, Trailers};
use crate::libraries::Ed25519;
use crate::mime::read::MakeError;
use crate::multi::Host;
use crate::multi::TransferCx;
use crate::multi::mstate::MState;
use crate::multi::state;
use crate::multi::state::{AfterRequest, StepCx};
use crate::multi::timers::TimerKind;
use crate::options::{Follow, Http, HttpVersion, Method, Ranged, UploadSource};
use crate::progress::rate::Way;
use crate::report::{ResponseVersion, Timer};
use crate::time::Instant;
use crate::trace;
use crate::upload::chain;
use crate::upload::{self, Upload};
use crate::url::{GetOptions, Part, SetOptions, Url};

use super::ProtoStep;
use super::base::RequestBase;
use super::http1::chunked::{ChunkDecoder, ChunkError, ChunkEvent};
use super::http1::fields;
use super::http1::follow::{self, Inherited};
use super::http1::framing::{self, Asked, CodingStep, CodingTale, Framing, Left, Unsent};
use super::http1::request::{
    self, Accepted, Authorization, Conditional, Forwarding, ProxyAuthorization, RangeLine,
    RequestHead, SentIn, Typed,
};
use crate::auth::creds::{Credentials, Secret, Takes};
use crate::auth::digest_sspi::SspiDigestNote;
use crate::auth::gate::{Leave, OriginTrusted};
use crate::auth::http::{
    AuthAct, AuthRequest, DigestSaid, Offered, Output, OutputError, Restarted, Side,
};
use crate::options::AuthMethods;
use std::num::NonZeroUsize;

pub(crate) mod alt_svc;
pub(crate) mod cookies;
mod final_head;
mod h2;
pub(crate) use h2::decode_status;
mod h3;
pub(crate) use h3::StreamSend;

/// What of a request's sending its multiplexed connection weighs as the
/// transfer's pollset is made: its HTTP/2 stream, whose window the peer
/// may have shut (`cf_h2_adjust_pollset`), or its HTTP/3 stream's
/// sending (`cf_ngtcp2_adjust_pollset`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum StreamSending {
    H2(crate::http2::StreamId),
    H3(StreamSend),
}
pub(crate) mod hsts;
pub(crate) mod httpsig;
pub(crate) mod negotiate;
pub(crate) mod rtsp;
pub(crate) mod sigv4;
pub(crate) mod ws;

use super::http1::response::{self, Exchange, HeadError, HeadEvent, HeadParser, LineKind};
pub(crate) use final_head::FinalHead;

/// The most reads one step makes (`sendrecv_dl`: the first and
/// `maxloops`' ten more), so a peer that sends faster than it is read
/// cannot keep the step from returning.
pub(super) const MAX_READS: usize = 11;

/// A body larger than this asks `Expect: 100-continue` on HTTP/1.1.
const EXPECT_100_THRESHOLD: u64 = 1024 * 1024;

/// What a request's body is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyKind {
    /// A POST's, a form by default (`HTTPREQ_POST`).
    Form,
    /// A POST's multipart body (`HTTPREQ_POST_MIME`).
    Mime,
    /// A PUT's.
    Put,
}

/// HTTP, as the connection layer knows it, and HTTP over TLS.
const HTTP: Scheme = Scheme::HTTP;
pub(crate) const HTTPS: Scheme = Scheme::HTTPS;

/// What a request asks its connection to switch to by a 101, until its
/// answer (`upgr101`, `bits.upgrade_in_progress`).
#[derive(Debug)]
enum Upgrade {
    /// HTTP/2 over clear text, with these settings (`UPGR101_H2`).
    H2c(Vec<u8>),
    /// A WebSocket (`UPGR101_WS`).
    WebSocket,
}

/// What a request for a WebSocket (`ws://`, `wss://`) asks besides the
/// switch.
#[derive(Clone, Copy, Debug)]
struct Websocket {
    /// The application uploads (`set.method == HTTPREQ_PUT`): once
    /// switched, what it gives is sent, as frames unless raw.
    uploads: bool,
    /// No 101 has taken up the switch yet: until one does, the transfer
    /// is still connecting, whatever its state, as far as its time limits
    /// go (`state.still_connecting`).
    connecting: bool,
}

/// The HTTP versions a request may speak (`CURL_HTTP_V1x`, `CURL_HTTP_V2x`,
/// `CURL_HTTP_V3x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Versions {
    pub(crate) h1: bool,
    pub(crate) h2: bool,
    pub(crate) h3: bool,
}

impl Versions {
    pub(crate) const ALL: Versions = Versions {
        h1: true,
        h2: true,
        h3: true,
    };

    /// HTTP/3 alone (`CURL_HTTP_V3x`), which C's QUIC connections are
    /// set up for.
    pub(crate) fn h3_only(self) -> bool {
        self.h3 && !self.h1 && !self.h2
    }

    /// Whether a connection that speaks `version` may serve the request.
    pub(crate) fn allows(self, version: crate::report::ResponseVersion) -> bool {
        use crate::report::ResponseVersion::*;
        match version {
            Http10 | Http11 => self.h1,
            Http2 => self.h2,
            Http3 => self.h3,
        }
    }
}

/// What a final response's challenges offered and led to, its code, and
/// the origin the request authenticated with.
struct Challenged<'r> {
    offered: Offered,
    act: AuthAct,
    code: u16,
    origin: &'r Peer,
}

/// Digest's client nonce.
fn random(bytes: &mut [u8; 12]) -> Result<(), ()> {
    curl_os::random::fill(bytes).map_err(|_| ())
}

/// What C says of a request's authentication with its origin once its
/// lines are made (`Curl_http_output_auth`): the signing's `notes`, then
/// the method, if it uses one.
fn say_auth<H: Host>(
    cx: &mut StepCx<'_, H>,
    notes: &[Vec<u8>],
    used: AuthMethods,
    secret: Option<Secret<'_>>,
) {
    for note in notes {
        trace::info_with(cx, &[note]);
    }
    auth_trace(cx, "Server", used, secret);
}

/// That `side` authenticates with `used`, as the user of `secret`, if
/// it uses a method (`output_auth_headers`).
fn auth_trace<H: Host>(
    cx: &mut StepCx<'_, H>,
    side: &str,
    used: AuthMethods,
    secret: Option<Secret<'_>>,
) {
    if !used.is_empty() {
        let user = secret.map_or(&b""[..], |s| s.user());
        let name = used.name().as_bytes();
        trace::info_with(
            cx,
            &[
                side.as_bytes(),
                b" auth using ",
                name,
                b" with user '",
                user,
                b"'",
            ],
        );
    }
}

/// `host`, and `:port` if there is one.
fn with_port(out: &mut Vec<u8>, host: &[u8], port: Option<u16>) -> Result<(), OutOfMemory> {
    out.try_extend_from_slice(host)?;
    if let Some(port) = port {
        let mut digits = [0u8; 20];
        out.try_push(b':')?;
        out.try_extend_from_slice(request::decimal(u64::from(port), &mut digits))?;
    }
    Ok(())
}

fn made(output: Result<Output, OutputError>) -> Result<Output, ErrorKind> {
    output.map_err(output_error)
}

/// The error a request's authentication not made is.
pub(crate) fn output_error(e: OutputError) -> ErrorKind {
    match e {
        OutputError::OutOfMemory => ErrorKind::OutOfMemory,
        OutputError::Random => ErrorKind::FailedInit,
        OutputError::LoginDenied => ErrorKind::LoginDenied,
        OutputError::AuthError => ErrorKind::AuthError,
    }
}

/// What SSPI's Digest said making a request's authentication, traced as
/// C traces it (`lib/vauth/digest_sspi.c`'s `failf` and `infof`).
pub(crate) fn digest_said<H: Host>(
    cx: &mut StepCx<'_, H>,
    said: DigestSaid,
    peer: &Peer,
    credentials: Option<Secret<'_>>,
) {
    // Why the state kept started over (`digest_flush_stale`).
    match said.restarted() {
        Some(Restarted::Peer) => {
            let mut port = [0; 20];
            crate::multi::mstate::trace_with(
                cx,
                &[
                    b"http_digest, reset on peer change to ",
                    peer.name(),
                    b":",
                    request::decimal(u64::from(peer.port()), &mut port),
                ],
            );
        }
        Some(Restarted::Credentials) => crate::multi::mstate::trace_with(
            cx,
            &[
                b"http_digest, reset on creds change to ",
                credentials.map_or(&b"-"[..], |c| c.user()),
            ],
        ),
        None => {}
    }
    for note in said.notes() {
        match note {
            SspiDigestNote::NoAuthInfo => {
                trace::fail(
                    cx,
                    ErrorKind::AuthError,
                    format_args!("SSPI: could not get auth info"),
                );
            }
            SspiDigestNote::MakeSignature(status) => trace::info(
                cx,
                format_args!(
                    "digest_sspi: MakeSignature failed, error 0x{:08x}",
                    status.code().cast_unsigned()
                ),
            ),
            SspiDigestNote::Initialize(status) => {
                let mut text = crate::text::Text::<256>::new();
                if let Some(sspi) = cx
                    .easy()
                    .libraries()
                    .security
                    .and_then(crate::libraries::Security::sspi)
                {
                    sspi.describe(status, &mut |part| text.push_clipped(part));
                }
                trace::info_with(
                    cx,
                    &[
                        b"schannel: InitializeSecurityContext failed: ",
                        text.bytes(),
                    ],
                );
            }
        }
    }
}

/// What a request goes over: the connection's bytes, in HTTP/1, or a
/// stream of the session the connection multiplexes over.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "a stream is the request's own, held inline as the request is boxed"
)]
enum Wire {
    H1,
    H2(h2::H2Stream),
    H3(h3::H3Stream),
}

impl Wire {
    /// What a request goes over on `conn`: a stream of the session it
    /// speaks, whether it is new or reused (`Curl_conn_http_version`).
    fn of(conn: &crate::conn::Conn) -> Wire {
        match conn.session() {
            None => Wire::H1,
            Some(crate::conn::mux::Session::H2(_)) => Wire::H2(h2::H2Stream::default()),
            Some(crate::conn::mux::Session::H3(_)) => Wire::H3(h3::H3Stream::default()),
        }
    }

    fn h2(&self) -> Option<&h2::H2Stream> {
        match self {
            Wire::H2(s) => Some(s),
            _ => None,
        }
    }

    fn h2_mut(&mut self) -> Option<&mut h2::H2Stream> {
        match self {
            Wire::H2(s) => Some(s),
            _ => None,
        }
    }

    fn h3(&self) -> Option<&h3::H3Stream> {
        match self {
            Wire::H3(s) => Some(s),
            _ => None,
        }
    }

    /// It is a session's stream, whose end ends the response.
    fn multiplexed(&self) -> bool {
        !matches!(self, Wire::H1)
    }
}

/// An HTTP request and its response.
#[derive(Debug)]
pub(crate) struct Request {
    pub(super) base: RequestBase,
    /// The path and query the request asks for.
    target: Vec<u8>,
    /// The whole URL, the request's target when a proxy it goes to sends
    /// it on (`http_target`).
    forward_target: Option<Vec<u8>>,
    /// The alternative service the connection goes to, `host:port` with
    /// an IPv6 address bare, which `Alt-Used:` names (`altused`).
    alt_used: Option<Vec<u8>>,
    /// The method, as the requests before it left it.
    method: Method,
    /// The application's custom method is sent in its place.
    custom: bool,
    /// The HTTP version sent, once the connection is known.
    version: SentIn,
    /// An earlier response to the transfer said HTTP/1.0
    /// (`state.http_neg.rcvd_min`).
    after_http10: bool,
    /// The library adds no `Expect: 100-continue`.
    no_expect: bool,
    /// The connection is not used again (`streamclose`).
    closing: bool,
    /// What the request sends and has not yet (`req.sendbuf`): the head,
    /// then the body as read, behind it in one buffer of
    /// `CURLOPT_UPLOAD_BUFFERSIZE` bytes. `out[sent..filled]` is still to go, the
    /// first of it the head's while `outgoing` is `Sending::Head`.
    out: Vec<u8>,
    filled: usize,
    sent: usize,
    /// The size of each of the buffer's chunks, `CURLOPT_UPLOAD_BUFFERSIZE`
    /// as the request was made (`sendbuf.chunk_size`): a send takes no
    /// more than what is left of one, so a longer head goes in pieces.
    chunk: usize,
    /// The body, read at DO and as what is read goes, through its
    /// stages: chunked, framed as it is read.
    body: Option<chain::Body>,
    /// Body bytes sent (`writebytecount`).
    body_sent: u64,
    /// The body has been read from, or would have been but for a wait:
    /// the send limit started over then (`reader_started`).
    read_started: bool,
    /// Where sending the request stands.
    outgoing: Sending,
    /// Made at DO, once the connection says whether it is reused.
    head: Option<HeadParser>,
    stage: Stage,
    /// The current response is interim (1xx).
    interim: bool,
    /// The request's final response gave a `Strict-Transport-Security:`
    /// field: those after the first are passed over (`hsts_header_seen`).
    /// An interim one's are none of its, by `FinalHead`.
    sts_seen: bool,
    /// The name a custom `Host:` header gives the cookies, in place of
    /// the URL's host.
    cookie_host: Option<Vec<u8>>,
    /// What it goes over.
    wire: Wire,
    /// It went on a stream HTTP/2 refused (`state.refused_stream`).
    refused: bool,
    /// What it asks the connection to switch to, which a 101 takes up;
    /// until its answer (`bits.upgrade_in_progress`).
    upgrade: Option<Upgrade>,
    /// It is for a WebSocket.
    websocket: Option<Websocket>,
    /// It is RTSP's.
    rtsp: Option<rtsp::Rtsp>,
    /// Of the bytes the last read got, those past a WebSocket's 101 left
    /// on the connection for the application to receive, its transfer
    /// only connecting.
    unread: usize,
    /// The versions it may speak, its transfer's, which it changes for
    /// the requests after it (`state.http_neg`).
    neg: Negotiation,
}

/// What a transfer's requests may speak, as C negotiates it
/// (`http_negotiation`): the versions wanted and allowed, HTTP/2 by prior
/// knowledge, HTTP/1.0 alone and the version preferred. HTTP/2 by an
/// upgrade over clear text is the application's to ask for, which C
/// copies as the transfer starts (`h2_upgrade`). Set as the transfer
/// starts, from the version the application asks for, and changed as its
/// requests learn more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Negotiation {
    pub(crate) wanted: crate::altsvc::Versions,
    pub(crate) allowed: crate::altsvc::Versions,
    /// HTTP/2 by prior knowledge, while it is wanted
    /// (`h2_prior_knowledge`).
    pub(crate) prior: bool,
    pub(crate) only_10: bool,
    /// What an alternative service for the origin made of it, if one
    /// was used.
    pub(crate) alt_svc: Option<AltSvcSaid>,
}

/// What an alternative service for the origin made of the versions it
/// negotiates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AltSvcSaid {
    /// The origin itself speaks this version too, which the HTTPS connect
    /// filter tries first where it is allowed (`preferred`).
    Prefers(crate::altsvc::Alpn),
    /// The origin was switched to HTTP/3 elsewhere, so its connection
    /// wants QUIC from the start, as C's then does (`transport_wanted`);
    /// HTTP/3 asked for otherwise is the HTTPS connect filter's choice,
    /// over a connection that wants TCP.
    SwitchedToH3,
}

impl Negotiation {
    /// What a transfer asking for `version` may speak
    /// (`Curl_http_neg_init`): with no version asked for, HTTP/3 is
    /// allowed though not wanted.
    pub(crate) fn new(version: HttpVersion) -> Negotiation {
        let set = |h1, h2, h3| crate::altsvc::Versions { h1, h2, h3 };
        let (wanted, allowed) = match version {
            HttpVersion::Http10 | HttpVersion::Http11 => (set(true, false, false), None),
            HttpVersion::Http2 | HttpVersion::Http2Tls => (set(true, true, false), None),
            HttpVersion::Http2Prior => (set(false, true, false), None),
            HttpVersion::Http3 => (set(true, true, true), None),
            HttpVersion::Http3Only => (set(false, false, true), None),
            HttpVersion::Any => (set(true, true, false), Some(set(true, true, true))),
        };
        Negotiation {
            wanted,
            allowed: allowed.unwrap_or(wanted),
            prior: version == HttpVersion::Http2Prior,
            only_10: version == HttpVersion::Http10,
            alt_svc: None,
        }
    }

    /// The preferred version, if it is allowed.
    pub(crate) fn preferred(&self) -> Option<crate::altsvc::Alpn> {
        match self.alt_svc {
            Some(AltSvcSaid::Prefers(p)) if self.allowed.has(p) => Some(p),
            _ => None,
        }
    }

    /// The connection wants QUIC from the start.
    pub(crate) fn wants_quic(&self) -> bool {
        self.alt_svc == Some(AltSvcSaid::SwitchedToH3)
    }

    /// The HTTPS connect filter's first attempt offers HTTP/1.1 alone: HTTP/2
    /// is no longer wanted (`cf_hc_set_baller1`).
    pub(crate) fn h1_first(&mut self) {
        self.wanted.h2 = false;
    }

    /// HTTP/1 alone from now on, as HTTP/1.1 was required.
    pub(crate) fn h1_only(&mut self) {
        let h1 = crate::altsvc::Versions {
            h1: true,
            h2: false,
            h3: false,
        };
        (self.wanted, self.allowed) = (h1, h1);
    }

    /// The versions wanted (`http_neg.wanted`).
    pub(crate) fn versions(&self) -> Versions {
        Versions {
            h1: self.wanted.h1,
            h2: self.wanted.h2,
            h3: self.wanted.h3,
        }
    }

    /// The versions a connection the request reuses or joins may speak
    /// (`http_neg.allowed`).
    pub(crate) fn allowed_versions(&self) -> Versions {
        Versions {
            h1: self.allowed.h1,
            h2: self.allowed.h2,
            h3: self.allowed.h3,
        }
    }

    /// The sets as C's bits say them (`CURL_HTTP_V1x` and the rest).
    pub(crate) fn bits(set: crate::altsvc::Versions) -> u8 {
        u8::from(set.h1) | u8::from(set.h2) << 1 | u8::from(set.h3) << 2
    }
}

#[derive(Debug)]
enum Stage {
    Head,
    Body(Body),
    Done,
}

/// Where sending a request stands: C's `req.sendbuf_hds_len`,
/// `eos_read`, `upload_done` and `upload_aborted`, and its `cr_exp100`
/// reader's state, as one. The buffer the head and the body go from is
/// the request's, beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sending {
    /// Nothing yet: the request is not made (before DO).
    Idle,
    /// The head goes, `left` bytes of it still to, ahead of anything
    /// else in the buffer; `then` is what follows it. `direct` while
    /// none of it has been tried and the request is one C sends at
    /// once, with no body to read and the head within a buffer: a send
    /// that takes none of it is tried again at once, as C puts what is
    /// left in its buffer and flushes it (`Curl_req_send`).
    Head {
        left: NonZeroUsize,
        then: AfterHead,
        direct: bool,
    },
    /// The head has gone, its body announced with `Expect:
    /// 100-continue`: the wait for the 100 starts as the body is next
    /// asked for (`EXP100_SENDING_REQUEST`, the request all sent).
    HeadSent,
    /// The head has gone; the body, announced with `Expect:
    /// 100-continue` and not read yet, waits for a 100 for `wait` from
    /// `since` (`EXP100_AWAITING_CONTINUE`).
    AwaitingContinue {
        since: Instant,
        wait: std::time::Duration,
    },
    /// The body goes, read as what is read of it goes.
    Body(Reading),
    /// All of it went (`upload_done`), or the response ended the request
    /// with its head.
    Done,
    /// Sending stopped short of the body's end (`upload_aborted`).
    Aborted,
}

/// What follows the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterHead {
    /// The body, announced with `Expect: 100-continue`, waits for a 100
    /// once the head has gone (`EXP100_SENDING_REQUEST`); none of it is
    /// read behind the head.
    Continue,
    /// The body, as far as it is read behind the head.
    Body(Reading),
}

/// Why a body announced with `Expect: 100-continue` is held back as its
/// readers are asked (`cr_exp100_read`'s states).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// The head has not all gone.
    Unsent,
    /// The head has gone: the wait starts.
    Starts,
    /// The wait has not run out.
    Waits,
}

/// A body being read and sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reading {
    /// All of it is in the buffer (`eos_read`): nothing more is read.
    eos_read: bool,
    /// The head said `Expect: 100-continue`, and the 100 came, the wait
    /// ran out or an error response let the body go on
    /// (`http_exp100_is_selected`).
    announced: bool,
    /// A send carried the body's end, all of it taken (`eos_sent`).
    eos_sent: bool,
}

impl Sending {
    /// The body as read so far, if it is read now.
    fn reading_mut(&mut self) -> Option<&mut Reading> {
        match self {
            Sending::Head {
                then: AfterHead::Body(reading),
                ..
            }
            | Sending::Body(reading) => Some(reading),
            _ => None,
        }
    }

    /// The head said `Expect: 100-continue`.
    fn announced(&self) -> bool {
        match self {
            Sending::Head {
                then: AfterHead::Continue,
                ..
            }
            | Sending::HeadSent
            | Sending::AwaitingContinue { .. } => true,
            Sending::Head {
                then: AfterHead::Body(reading),
                ..
            }
            | Sending::Body(reading) => reading.announced,
            Sending::Idle | Sending::Done | Sending::Aborted => false,
        }
    }
}

/// How a step's reading ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    /// A read would block, the response is over, receiving paused or
    /// the receive limit spent: the step is not run again before its
    /// socket or its timer says.
    Waits,
    /// The step read its most, or a read would block with bytes held
    /// where a poll cannot see them: more is there, or may be already.
    Stopped,
}

/// How the body ends.
#[derive(Debug)]
enum Body {
    /// At the size the head gave.
    Length,
    /// At the last chunk.
    Chunked(ChunkDecoder),
    /// When the connection closes.
    UntilClose,
    /// When the HTTP/2 stream closes.
    Stream,
    /// When the connection closes, its bytes a WebSocket's frames, the
    /// pipeline's to decode with the connection lent.
    WebSocket,
}

/// HTTP connects as its connection is set up, and makes its request in
/// DO's one step (`Curl_protocol_http`: no `connect_it`, `connecting`,
/// `doing` or `do_more`).
/// An HTTP request lends its own credentials' trust, its pipeline and
/// what it may speak.
impl crate::multi::state::SetupLend for Request {
    fn trusted(&self) -> Option<OriginTrusted> {
        Request::trusted(self)
    }

    fn pipeline(&mut self) -> &mut Pipeline {
        &mut self.base.pipeline
    }

    fn negotiation(&self) -> Option<Negotiation> {
        Some(self.neg)
    }

    fn negotiation_mut(&mut self) -> Option<&mut Negotiation> {
        Some(&mut self.neg)
    }
}

impl super::Phases for Request {
    fn connect<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<super::Connect, ErrorKind> {
        if self.rtsp.is_some() {
            return self.rtsp_connect(cx, lease);
        }
        Ok(super::Connect::Done(super::ready::ConnReady::no_login()))
    }

    fn make<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        asked: super::DoPhase,
    ) -> Result<super::DoStep, ErrorKind> {
        assert_eq!(asked, super::DoPhase::Do, "HTTP's request is made in DO");
        self.do_it(cx, lease).map(|()| super::DoStep::Did)
    }

    fn waits(&self, _: super::Waiting, _: Option<&crate::conn::line::LineConn>) -> Events {
        unreachable!("HTTP waits in no phase before its request")
    }
}

impl Request {
    /// What it may speak, as C negotiates it.
    pub(crate) fn negotiation(&self) -> Negotiation {
        self.neg
    }

    /// HTTP/1.1 was required: it and the requests after it speak HTTP/1
    /// only.
    pub(crate) fn downgrade(&mut self) {
        self.neg.h1_only();
    }

    /// What it may speak, to change.
    pub(crate) fn negotiation_mut(&mut self) -> &mut Negotiation {
        &mut self.neg
    }

    /// Whether the request has found what its connection speaks, short
    /// of an upgrade not yet answered: made at DO, which finds it, and
    /// no upgrade pending (`url_match_fully_connected`).
    pub(crate) fn settled_conn(&self) -> bool {
        self.head.is_some() && self.upgrade.is_none()
    }

    /// It went on a stream HTTP/2 refused, which may be made again: said
    /// once.
    pub(crate) fn take_refused(&mut self) -> bool {
        std::mem::take(&mut self.refused)
    }

    pub(crate) fn refused(&self) -> bool {
        self.refused
    }

    /// Credentials may go to the request's origin.
    pub(crate) fn trusted(&self) -> Option<OriginTrusted> {
        self.base.gate().trusted()
    }

    /// A request for `url`, whose scheme is `http`, or `https` if
    /// `secured`, after the transfer's earlier ones left it `before`.
    /// Boxed as it is made, as its transfer's state holds it: a request is
    /// large, and each move of it a copy.
    pub(crate) fn new<H: Host>(
        url: &Url,
        to: super::Addressed<'_>,
        before: &Inherited,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Box<Request>, ErrorKind> {
        Request::of_scheme(url, to, before, cx)
    }

    /// A request for a WebSocket at `url`, whose scheme is `ws`, or
    /// `wss` if `secured`: a GET, or a HEAD for no body, in HTTP/1.1
    /// alone (`ws_setup_conn`, `Curl_http_method`).
    pub(crate) fn websocket<H: Host>(
        url: &Url,
        to: super::Addressed<'_>,
        before: &Inherited,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Box<Request>, ErrorKind> {
        let mut request = Request::of_scheme(url, to, before, cx)?;
        request.neg.h1_only();
        request.neg.only_10 = false;
        if request.method != Method::Head {
            request.method = Method::Get;
        }
        request.websocket = Some(Websocket {
            uploads: cx.easy().options().method == Method::Upload,
            // One that only connects never asks (`ws_setup_conn`).
            connecting: cx.easy().options().connect_only.requests(),
        });
        Ok(request)
    }

    /// A request of the scheme it is addressed in, with the credentials
    /// the options, the URL and a `.netrc` file give it where it may send
    /// them; boxed, as `new` says.
    pub(super) fn of_scheme<H: Host>(
        url: &Url,
        to: super::Addressed<'_>,
        before: &Inherited,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Box<Request>, ErrorKind> {
        let scheme = to.peer.scheme();
        let target = url.request_target().map_err(url_error)?;
        let base = RequestBase::new(to, Pipeline::for_http(scheme));
        Request::credentialed(url, scheme, base, target, before, cx)
    }

    /// The HTTP request a forwarding proxy is sent for `url`, an FTP URL,
    /// in place of the FTP request whose `base` it takes: its gate was
    /// decided for the URL's origin, which stays the transfer's origin
    /// (`Curl_auth_allowed_to_host`), not for the HTTP peer the request
    /// is addressed as, and its credentials are the ones that gate let it
    /// have, looked for once (`url_set_data_creds`).
    pub(crate) fn forwarding<H: Host>(
        url: &Url,
        base: RequestBase,
        before: &Inherited,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Box<Request>, ErrorKind> {
        let (peer, target) = Request::addressed(url, HTTP, cx)?;
        let peer = curl_alloc::TryArc::try_new(peer).map_err(|_| ErrorKind::OutOfMemory)?;
        let base = base.forwarded(peer, Pipeline::collecting());
        curl_alloc::try_box(Request::fresh(base, target, before))
            .map_err(|_| ErrorKind::OutOfMemory)
    }

    /// A request of `scheme` on `base` for `target`, with the credentials
    /// the options, the URL and a `.netrc` file give it where its gate lets
    /// it send them; boxed, as `new` says.
    fn credentialed<H: Host>(
        url: &Url,
        scheme: Scheme,
        base: RequestBase,
        target: Vec<u8>,
        before: &Inherited,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Box<Request>, ErrorKind> {
        let mut request = curl_alloc::try_box(Request::fresh(base, target, before))
            .map_err(|_| ErrorKind::OutOfMemory)?;
        // HTTP's user and password take control bytes
        // (`PROTOPT_USERPWDCTRL`), RTSP's not.
        let takes = Takes::of(Some(scheme));
        let credentials = super::request_credentials(cx, request.base.gate(), url, takes)?;
        // By the host's name: an IPv6 address without its brackets, a name
        // in Unicode in its ASCII form (`Curl_netrc_scan` of `hostname`).
        let name = request.base.peer().name();
        request.base.credentials = super::with_netrc(credentials, name, takes, cx)?;
        Ok(request)
    }

    /// A request of `scheme` with no credentials, none read.
    fn uncredentialed(
        url: &Url,
        to: super::Addressed<'_>,
        before: &Inherited,
    ) -> Result<Request, ErrorKind> {
        let target = url.request_target().map_err(url_error)?;
        let pipeline = Pipeline::for_http(to.peer.scheme());
        let base = RequestBase::new(to, pipeline);
        Ok(Request::fresh(base, target, before))
    }

    /// Who a request of `scheme` for `url` goes to, and its target.
    fn addressed<H: Host>(
        url: &Url,
        scheme: Scheme,
        cx: &mut StepCx<'_, H>,
    ) -> Result<(Peer, Vec<u8>), ErrorKind> {
        let host = url.get(Part::Host, GetOptions::NONE).map_err(url_error)?;
        let port = url
            .port_or_default()
            .ok_or(url_error(UrlErrorKind::NoPort))?;
        let target = url.request_target().map_err(url_error)?;
        let peer = super::transfer_peer((scheme, host, port), url, cx)?;
        Ok((peer, target))
    }

    /// A request on `base` for `target` not begun, with no credentials:
    /// made in place where it is to live, as it is large.
    #[inline(always)]
    fn fresh(base: RequestBase, target: Vec<u8>, before: &Inherited) -> Request {
        let method = base.method();
        Request {
            base,
            target,
            forward_target: None,
            alt_used: None,
            method,
            custom: !before.ignore_custom,
            no_expect: before.no_expect,
            closing: false,
            version: SentIn::Http11,
            after_http10: before.http10,
            out: Vec::new(),
            filled: 0,
            sent: 0,
            // Set as the request is made, before anything is sent.
            chunk: 0,
            body: None,
            body_sent: 0,
            read_started: false,
            outgoing: Sending::Idle,
            head: None,
            stage: Stage::Head,
            interim: false,
            sts_seen: false,
            cookie_host: None,
            wire: Wire::H1,
            refused: false,
            upgrade: None,
            websocket: None,
            rtsp: None,
            unread: 0,
            neg: before.neg,
        }
    }

    /// Send the request whole to a proxy that sends it on: its target is
    /// `url` without its fragment and credentials, nor its scheme's port,
    /// and with a host it names in Unicode in its ASCII form
    /// (`http_target`).
    pub(crate) fn forward(&mut self, url: &Url, ftp_type: Option<u8>) -> Result<(), ErrorKind> {
        let mut url = url.try_clone().map_err(url_error)?;
        if self.base.peer().converted() {
            let host = Some(self.base.peer().name());
            url.set(Part::Host, host, SetOptions::NONE)
                .map_err(url_error)?;
        }
        url.set(Part::Fragment, None, SetOptions::NONE)
            .map_err(url_error)?;
        let scheme = url.get(Part::Scheme, GetOptions::NONE).map_err(url_error)?;
        if scheme == b"http" {
            // An HTTP URL's user and password are not sent to the proxy.
            for part in [Part::User, Part::Password] {
                url.set(part, None, SetOptions::NONE).map_err(url_error)?;
            }
        } else if let Some(login) = self.base.credentials.as_ref().filter(|c| !c.given_in_url()) {
            // Any other's carries the credentials, those set apart from
            // the URL put into it.
            let encoded = SetOptions {
                parse: crate::url::ParseOptions {
                    url_encode: true,
                    ..crate::url::ParseOptions::NONE
                },
                ..SetOptions::NONE
            };
            let secret = login.secret();
            url.set(Part::User, Some(secret.user()), encoded)
                .and_then(|()| url.set(Part::Password, Some(secret.password()), encoded))
                .map_err(url_error)?;
        }
        let get = GetOptions {
            no_default_port: true,
            ..GetOptions::NONE
        };
        let mut target = url.get(Part::Url, get).map_err(url_error)?;
        if let Some(code) = ftp_type {
            // The type, unless the path says one already.
            let path = url.get(Part::Path, GetOptions::NONE).map_err(url_error)?;
            let len = path.len();
            let present = len >= 7
                && &path[len - 7..len - 1] == b";type="
                && matches!(path[len - 1].to_ascii_uppercase(), b'A' | b'D' | b'I');
            if !present {
                target
                    .try_extend_from_slice(&[b';', b't', b'y', b'p', b'e', b'=', code])
                    .map_err(|_| ErrorKind::OutOfMemory)?;
            }
        }
        self.forward_target = Some(target);
        Ok(())
    }

    /// The connection goes to `via`, an alternative service of the
    /// origin's, which the request names (`H1_HD_ALT_USED`).
    /// An alternative service sends the request to `via`, switching it
    /// to `speaks` where it names another version than the one looked up
    /// (`url_set_conn_peer`).
    pub(crate) fn alt_used(
        &mut self,
        via: &Peer,
        speaks: Option<crate::altsvc::Alpn>,
    ) -> Result<(), OutOfMemory> {
        let only = |h1, h2, h3| crate::altsvc::Versions { h1, h2, h3 };
        match speaks {
            Some(crate::altsvc::Alpn::H1) => {
                let h1 = only(true, false, false);
                (self.neg.wanted, self.neg.allowed) = (h1, h1);
                self.neg.only_10 = false;
            }
            Some(crate::altsvc::Alpn::H2) => {
                let h2 = only(false, true, false);
                (self.neg.wanted, self.neg.allowed) = (h2, h2);
            }
            // Dialed over QUIC, as HTTP/3 alone is.
            Some(crate::altsvc::Alpn::H3) => {
                let h3 = only(false, false, true);
                (self.neg.wanted, self.neg.allowed) = (h3, h3);
                self.neg.alt_svc = Some(AltSvcSaid::SwitchedToH3);
            }
            None => {}
        }
        let mut used = Vec::new();
        let mut digits = [0u8; 20];
        for part in [
            via.name(),
            b":",
            crate::proto::http1::request::decimal(u64::from(via.port()), &mut digits),
        ] {
            used.try_extend_from_slice(part)?;
        }
        self.alt_used = Some(used);
        Ok(())
    }

    /// The credentials it authenticates with.
    pub(crate) fn login(&self) -> Option<&Credentials> {
        self.base.credentials.as_ref()
    }

    /// It goes over TLS: its scheme is `https` or `wss` (C's `PROTOPT_SSL`).
    pub(crate) fn secured(&self) -> bool {
        self.base.peer().scheme().over_tls()
    }

    /// The port its scheme means when a URL names none, which `Host:`
    /// and the signatures leave out.
    fn default_port(&self) -> u16 {
        if self.secured() { 443 } else { 80 }
    }

    /// Where the response's `Location:` points, as the server gave it.
    fn location(&self) -> Option<&[u8]> {
        self.head.as_ref()?.meta().location()
    }

    /// Where the response redirects to, if it is followed, and its code.
    fn follow(&self) -> Option<(&[u8], u16)> {
        let head = self.head.as_ref()?;
        Some((head.meta().follow()?, head.status()?.code))
    }

    /// What the final response's challenges offered and led to; the
    /// challenges are taken out, for the handle to keep.
    fn auth(&mut self) -> Option<Challenged<'_>> {
        let head = self.head.as_mut()?;
        let code = head.status()?.code;
        let act = *head.meta().auth();
        Some(Challenged {
            offered: head.meta_mut().take_challenges(),
            act,
            code,
            origin: self.base.peer(),
        })
    }

    /// What the complete exchange leads to, decided at its end: a 417 to
    /// an `Expect: 100-continue` or a challenge the request can answer
    /// has it made again, as a redirect to `url`, its own; a redirect
    /// followed is followed; a `Location:` not followed is left for the
    /// engine to keep (C's `req.newurl` and `req.location`, which
    /// `http_on_response` and `Curl_http_auth_act` set as the head
    /// ends). The challenges go to the handle and the report: the
    /// origin's kept for the request's origin, the proxy's for `proxy`,
    /// the connection's peer, which is the proxy's when the request goes
    /// to it whole.
    pub(crate) fn exchanged<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        url: &[u8],
        proxy: Option<&Peer>,
        inherited: &mut Inherited,
    ) -> Result<AfterRequest, ErrorKind> {
        // A 417 has the request made again without `Expect`, as a
        // redirect to its own URL.
        if self
            .head
            .as_ref()
            .is_some_and(|h| h.meta().expect_refused())
        {
            inherited.no_expect = true;
            let mut location = Vec::new();
            location
                .try_extend_from_slice(url)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            return Ok(AfterRequest::Follow {
                location,
                code: 417,
                reload: true,
            });
        }
        // A 401 or 407 whose challenge the request can answer has it made
        // again.
        if let Some(Challenged {
            offered,
            act,
            code,
            origin,
        }) = self.auth()
        {
            let report = cx.report_mut();
            if let Some(picked) = act.picked.filter(|p| !p.is_empty()) {
                report.set_auth_used(picked);
            }
            if let Some(picked) = act.proxy_picked.filter(|p| !p.is_empty()) {
                report.set_proxy_auth_used(picked);
            }
            let proxy = proxy.expect("an HTTP request has an origin");
            let sspi = cx.easy().libraries().sspi();
            cx.easy_mut()
                .auth
                .apply(&act, offered, origin, proxy, sspi)
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            if act.again() {
                let mut location = Vec::new();
                location
                    .try_extend_from_slice(url)
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                return Ok(AfterRequest::Follow {
                    location,
                    code,
                    reload: true,
                });
            }
        }
        let copied = |location: &[u8]| {
            let mut copy = Vec::new();
            copy.try_extend_from_slice(location)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            Ok(copy)
        };
        if let Some((location, code)) = self.follow() {
            return Ok(AfterRequest::Follow {
                location: copied(location)?,
                code,
                reload: false,
            });
        }
        Ok(match self.location() {
            Some(location) => AfterRequest::Unfollowed(copied(location)?),
            None => AfterRequest::Complete,
        })
    }

    /// Another request follows this one: a body read by now, if only
    /// after the response came, is to be read again for it.
    pub(crate) fn goes_on<H: Host>(&mut self, cx: &mut StepCx<'_, H>) {
        if let (Some(body), Some(head)) = (&self.body, &mut self.head)
            && body.upload().needs_rewind()
        {
            needs_rewind(cx);
            head.meta_mut().rewind();
        }
    }

    /// The body is to be read again for the next request
    /// (`Curl_creader_set_rewind`).
    pub(crate) fn rewinds_upload(&self) -> bool {
        self.head.as_ref().is_some_and(|h| h.meta().rewinds())
    }

    /// Start the body over, for the next request to send it again.
    pub(crate) fn rewind_upload<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
    ) -> Result<(), ErrorKind> {
        match &mut self.body {
            Some(body) => body.upload_mut().rewind(cx),
            None => Ok(()),
        }
    }

    /// Whether the response so far is nothing at all: no head line and no
    /// body byte (C's `bytecount + headerbytecount`).
    pub(crate) fn received_nothing(&self, ended: bool) -> bool {
        self.base.pipeline.head_bytes() == 0
            && self.base.pipeline.bytecount() == 0
            && self.rtsp.as_ref().is_none_or(|r| r.retryable(ended))
    }

    /// Whether some of the request is still to send, a body waiting for
    /// a 100 included (`Curl_req_want_send`).
    pub(crate) fn sending(&self) -> bool {
        !matches!(
            self.outgoing,
            Sending::Idle | Sending::Done | Sending::Aborted
        )
    }

    /// Whether some of the request is still to reach the network: some of
    /// it to send, or what its HTTP/2 stream holds of it
    /// (`!Curl_req_done_sending`, whose `Curl_xfer_needs_flush` asks the
    /// filters).
    fn unsent(&self) -> bool {
        self.sending() || self.wire.h2().is_some_and(h2::H2Stream::needs_flush)
    }

    /// A WebSocket's switch is still to be taken up: the transfer counts
    /// as connecting (`Curl_is_connecting`).
    pub(crate) fn still_connecting(&self) -> bool {
        self.websocket.is_some_and(|w| w.connecting)
    }

    /// When a body waiting for a 100 is sent anyway.
    pub(crate) fn due(&self) -> Option<Instant> {
        match self.outgoing {
            Sending::AwaitingContinue { since, wait } => Some(since.after(wait)),
            _ => None,
        }
    }

    /// Whether the response is still to come (`CURL_REQ_WANT_RECV`), what
    /// C's pollset reads for whatever the pause says
    /// (`Curl_http_perform_pollset`).
    pub(crate) fn receiving(&self) -> bool {
        !matches!(self.stage, Stage::Done)
    }

    /// What the request waits for on its socket.
    pub(crate) fn interest(&self, pause: Pause) -> Events {
        let mut events = Events::NONE;
        if !matches!(self.stage, Stage::Done) && !pause.recv_paused() {
            events = events | Events::IN;
        }
        // A body waiting for a 100 waits on the clock, not the socket.
        let waiting = matches!(self.outgoing, Sending::AwaitingContinue { .. });
        if self.sending() && !pause.send_paused() && !waiting {
            events = events | Events::OUT;
        }
        // What HTTP/2's session holds waits for the socket; QUIC's
        // connection says its own as the pollset is made.
        if self.wire.h2().is_some_and(h2::H2Stream::out_pending) {
            events = events | Events::OUT;
        }
        events
    }

    /// Whether it has a stream whose server hears of its priority.
    pub(crate) fn tells_priority(&self) -> bool {
        match &self.wire {
            Wire::H1 => false,
            Wire::H2(s) => s.id().is_some(),
            Wire::H3(s) => s.sending().is_some(),
        }
    }

    /// The transfer's priority changed outside its step, the connection
    /// free to reach: its stream's server is told
    /// (`Curl_conn_ev_prio_changed`).
    pub(crate) fn tell_priority<H: Host>(&mut self, cx: &mut StepCx<'_, H>, lease: &mut ConnLease) {
        match self.wire {
            Wire::H1 => {}
            Wire::H2(_) => {
                // Said; the option does not fail for it.
                let _told = self.h2_tell_priority(cx, lease);
            }
            Wire::H3(_) => self.h3_tell_priority(cx, lease),
        }
    }

    /// Keep its HTTP/3 session up while the transfer moves nothing, if
    /// it is over one: the session's part of `Curl_conn_do_maintenance`,
    /// above the connection's layers.
    pub(crate) fn maintain_session<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        match self.wire {
            Wire::H3(_) => self.h3_maintain(cx, lease),
            Wire::H1 | Wire::H2(_) => Ok(()),
        }
    }

    /// What of its sending its multiplexed connection weighs in its
    /// pollset, once its stream is open.
    pub(crate) fn stream_sending(&self) -> Option<StreamSending> {
        match &self.wire {
            Wire::H1 => None,
            Wire::H2(s) => s.id().map(StreamSending::H2),
            Wire::H3(s) => s.sending().map(StreamSending::H3),
        }
    }

    /// The request signed with AWS SigV4, if it has credentials to sign
    /// with.
    fn sign_sigv4(
        &self,
        options: &crate::options::Options,
        method: &[u8],
        credentials: Option<Secret<'_>>,
        now: i64,
    ) -> Option<sigv4::Signing> {
        let credentials = credentials?;
        let (path, query) = match self.target.iter().position(|&b| b == b'?') {
            Some(q) => (&self.target[..q], Some(&self.target[q + 1..])),
            None => (&self.target[..], None),
        };
        let port = self.base.peer().port();
        let request = sigv4::Request {
            params: options.http.signing.aws_sigv4.as_deref(),
            method,
            kind: match self.method {
                Method::Get | Method::Head => sigv4::Kind::GetOrHead,
                Method::Post => sigv4::Kind::Post(match &options.upload {
                    UploadSource::Bytes(bytes) => sigv4::PostFields::Bytes(bytes),
                    UploadSource::Lent(lent) => sigv4::PostFields::Lent(&**lent),
                    UploadSource::None | UploadSource::Read { .. } | UploadSource::Mime(_) => {
                        sigv4::PostFields::None
                    }
                }),
                Method::Upload => sigv4::Kind::Put,
            },
            hostname: self.base.peer().name(),
            host: self.base.peer().request_host(),
            port: (port != self.default_port()).then_some(port),
            path,
            query,
            headers: &options.http.headers,
            empty_upload: matches!(options.upload, UploadSource::Read { size: Some(0), .. }),
            user: credentials.user(),
            password: credentials.password(),
            now,
        };
        Some(sigv4::sign(&request))
    }

    /// The request signed with an HTTP message signature, unless the
    /// application signs it itself (`Curl_output_httpsig`).
    fn sign_httpsig(
        &self,
        options: &crate::options::Options,
        method: &[u8],
        now: i64,
        ed25519: Option<&'static dyn Ed25519>,
    ) -> httpsig::Signing {
        let (path, query) = match self.target.iter().position(|&b| b == b'?') {
            Some(q) => (&self.target[..q], Some(&self.target[q + 1..])),
            None => (&self.target[..], None),
        };
        // `@authority` is what `Host` says: the application's, if it
        // gives one that says anything, else the library's
        // (`httpsig_authority`).
        let port = self.base.peer().port();
        let port = (port != self.default_port()).then_some(port);
        let mut authority = Vec::new();
        let custom = self
            .base
            .gate()
            .same_origin()
            .and_then(|same| options.http.headers.host_value(same));
        let made = match custom {
            Some(value) if !value.is_empty() => authority.try_extend_from_slice(value),
            given => {
                // An empty one leaves the host's name, without an IPv6
                // address's brackets; else what the library's `Host:`
                // says.
                let host = if given.is_some() {
                    self.base.peer().name()
                } else {
                    self.base.peer().request_host()
                };
                with_port(&mut authority, host, port)
            }
        };
        if made.is_err() {
            return httpsig::Signing {
                notes: Vec::new(),
                result: Err(httpsig::SignError::OutOfMemory),
            };
        }
        httpsig::sign(&httpsig::Request {
            signature: &options.http.signing.message,
            method,
            authority: &authority,
            path: if path.is_empty() { b"/" } else { path },
            query,
            headers: &options.http.headers,
            now,
            ed25519,
        })
    }

    /// Negotiate's header for the origin, or for the proxy that forwards
    /// the request, made by the connection's context with it
    /// (`Curl_output_negotiate`); without a GSS-API library, none, as in
    /// a build without one.
    fn negotiate<H: Host>(
        &self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        side: Side,
        get_or_head: bool,
    ) -> Result<Output, ErrorKind> {
        let Some(security) = cx.easy().libraries().security else {
            cx.easy_mut().auth.side(side).finish();
            return Ok(Output {
                header: None,
                used: AuthMethods::NONE,
                probe: false,
                negotiate: false,
            });
        };
        let forwarding = lease
            .conn()
            .forwarding()
            .map(|p| (p.peer.clone(), p.creds.clone()));
        let (credentials, peer) = match (side, &forwarding) {
            (Side::Host, _) => (
                self.base.credentials.as_ref().map(Credentials::secret),
                self.base.peer(),
            ),
            (Side::Proxy, Some((peer, creds))) => {
                (creds.as_deref().map(ProxyCreds::secret), &**peer)
            }
            (Side::Proxy, None) => {
                unreachable!("only a proxy that forwards is negotiated with here")
            }
        };
        let (kept, tls) = lease.get().negotiate_over();
        let request = negotiate::Request {
            security,
            side,
            credentials,
            peer,
            tls,
        };
        let (made, closing) = negotiate::output(cx, kept, &request);
        closing.apply(lease.get());
        let (header, done) = made?;
        Ok(cx
            .easy_mut()
            .auth
            .side(side)
            .negotiated(header, done, get_or_head))
    }

    /// What the request brings to the search for a connection to reuse,
    /// wanting `want` of the origin (`want_nego_http`) and `proxy_want`
    /// of the HTTP proxy on `route`, which negotiates only with
    /// credentials for it (`want_proxy_nego_http`).
    pub(crate) fn reuse_wants(
        &self,
        want: AuthMethods,
        proxy_want: AuthMethods,
        route: &NetRoute,
    ) -> negotiate::Wants<'_> {
        let proxy_creds = route
            .proxy
            .as_ref()
            .is_some_and(|p| p.http() && p.creds.is_some());
        negotiate::Wants {
            negotiate: want.contains(AuthMethods::NEGOTIATE)
                && self.base.gate().trusted().is_some(),
            credentials: self.base.credentials.as_ref().map(Credentials::secret),
            origin: Some(self.base.peer()),
            proxy: proxy_creds && proxy_want.contains(AuthMethods::NEGOTIATE),
        }
    }

    /// The method the request line names: the application's own, unless
    /// a follow dropped it.
    fn method_line<'o>(&self, http: &'o Http) -> &'o [u8] {
        let custom = http.custom.method.as_deref().filter(|_| self.custom);
        custom.unwrap_or(self.method.name())
    }

    /// Render the head and send what the connection takes now (`Curl_http`).
    pub(crate) fn do_it<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        if self.rtsp.is_some() {
            return self.rtsp_do(cx, lease);
        }
        self.send_request(cx, lease).map_err(|kind| match kind {
            ErrorKind::TooLarge => trace::fail(cx, kind, format_args!("HTTP request too large")),
            kind => kind,
        })
    }

    /// `do_it` of a request over HTTP itself, whose failing for its size
    /// is yet to be given its reason.
    fn send_request<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        // The cookies' host is the one the application's `Host:` names
        // as the request is built (`http_set_aptr_host`).
        let options = cx.easy().options();
        self.cookie_host =
            cookies::custom_host(&options.http.headers, self.base.gate().same_origin())
                .map_err(|_| ErrorKind::OutOfMemory)?;
        let reused = lease.conn().reused();
        // Reused or new, the request goes as its session speaks.
        self.wire = Wire::of(lease.conn());
        let http_proxy = lease.conn().http_proxy();
        self.version = version(
            cx.easy().options().http.version,
            self.after_http10,
            lease.conn().seen_version(),
            &self.wire,
        );
        // Over clear text, HTTP/2 is asked for by an upgrade where the
        // application wants it so (`H1_HD_UPGRADE`).
        // A WebSocket's is asked for after it (`Curl_ws_request`).
        self.upgrade = self
            .upgrade_settings(cx, lease, self.wire.multiplexed())?
            .map(Upgrade::H2c);
        if self.websocket.is_some() {
            self.upgrade = Some(Upgrade::WebSocket);
        }
        let h2c = match &self.upgrade {
            Some(Upgrade::H2c(settings)) => {
                Some(crate::base64::encode_url(settings).map_err(|_| ErrorKind::OutOfMemory)?)
            }
            _ => None,
        };
        // The proxy the request goes to whole, and what it is given.
        let forwarding = lease
            .conn()
            .forwarding()
            .map(|p| (p.peer.clone(), p.creds.clone()));
        let forwarded = forwarding.is_some();
        let get_or_head = matches!(self.method, Method::Get | Method::Head);
        let credentials = self.base.credentials.as_ref().map(Credentials::secret);
        // Without one, nothing goes to a proxy: its side is done at once,
        // as for its own peer.
        let (proxy_peer, proxy_secret) = match &forwarding {
            Some((peer, creds)) => (peer, creds.as_deref().map(ProxyCreds::secret)),
            None => (self.base.shared_peer(), None),
        };
        let now = cx.unix_time();
        let ed25519 = cx.easy().libraries().ed25519;
        // The proxy's first, as C's `Curl_http_output_auth` makes them;
        // with no proxy to send the request on, nothing goes to one
        // (`authproxy->done`).
        let proxy_auth = {
            let (auth_state, options) = cx.easy_mut().auth_with_options();
            let http = &options.http;
            let request = AuthRequest {
                side: Side::Proxy,
                origin: proxy_peer,
                pick_follows: false,
                method: self.method_line(http),
                uri: &self.target,
                get_or_head,
                // Nothing the application set for an origin goes to a proxy.
                trusted: None,
            };
            // The proxy's own headers may replace it
            // (`Curl_checkProxyheaders`).
            let proxy_custom = options
                .proxy
                .own_headers(http)
                .lines()
                .replaces(b"Proxy-Authorization");
            let side = auth_state.side(Side::Proxy);
            if forwarded {
                let mut said = DigestSaid::default();
                let output = side.output(proxy_secret, proxy_custom, &request, random, &mut said);
                digest_said(cx, said, proxy_peer, proxy_secret);
                made(output)?
            } else {
                // One the request is tunnelled through is the one the
                // methods are for all the same, a tunnel of another
                // transfer's making included.
                if let Some(proxy) = lease.conn().http_proxy_peer() {
                    side.tie(proxy, false);
                }
                side.finish();
                Output {
                    header: None,
                    used: AuthMethods::NONE,
                    probe: false,
                    negotiate: false,
                }
            }
        };
        // Negotiate's token for the proxy is the connection's context's to
        // make.
        let proxy_auth = if proxy_auth.negotiate {
            self.negotiate(cx, lease, Side::Proxy, get_or_head)?
        } else {
            proxy_auth
        };
        // Said before the origin's is made, as C makes the proxy's first.
        // Named once in use, though Digest sends nothing before its first
        // challenge (`output_auth_headers`).
        auth_trace(cx, "Proxy", proxy_auth.used, proxy_secret);
        let (auth_state, options) = cx.easy_mut().auth_with_options();
        let http = &options.http;
        let request = AuthRequest {
            side: Side::Host,
            origin: self.base.shared_peer(),
            pick_follows: self.base.gate().pick_follows(),
            method: self.method_line(http),
            uri: &self.target,
            get_or_head,
            trusted: self.base.gate().trusted(),
        };
        let custom = http.headers.replaces(b"Authorization");
        let mut said = DigestSaid::default();
        let auth =
            auth_state
                .side(Side::Host)
                .output(credentials, custom, &request, random, &mut said);
        digest_said(cx, said, self.base.peer(), credentials);
        let auth = made(auth)?;
        // Negotiate's likewise.
        let auth = if auth.negotiate {
            self.negotiate(cx, lease, Side::Host, get_or_head)?
        } else {
            auth
        };
        let options = cx.easy().options();
        let method = self.method_line(&options.http);
        // AWS SigV4 is signed now, with what the request will be; it
        // fails a path kept as given (`Curl_output_aws_sigv4`).
        let signing = if auth.used == AuthMethods::AWS_SIGV4 {
            if options.url_rules.path_as_is {
                return Err(trace::fail(
                    cx,
                    ErrorKind::BadFunctionArgument,
                    format_args!("Cannot use sigv4 authentication with path-as-is flag"),
                ));
            }
            (!custom)
                .then(|| self.sign_sigv4(options, method, credentials, now))
                .flatten()
        } else {
            None
        };
        let signed = if auth.used == AuthMethods::HTTPSIG {
            let signing = self.sign_httpsig(options, method, now, ed25519);
            match signing.result {
                Ok(lines) => Some((signing.notes, lines.unwrap_or_default())),
                Err(e) => {
                    // What C traces before it fails, as for SigV4.
                    for note in &signing.notes {
                        trace::info_with(cx, &[note]);
                    }
                    return Err(e.fail(cx));
                }
            }
        } else {
            match signing {
                None => None,
                Some(sigv4::Signing { notes, result }) => match result {
                    Ok(lines) => Some((notes, lines)),
                    Err(e) => {
                        // What C traces before it fails.
                        for note in &notes {
                            trace::info_with(cx, &[note]);
                        }
                        return Err(match e.message() {
                            Some(said) => trace::fail(cx, e.kind(), format_args!("{said}")),
                            None => e.kind(),
                        });
                    }
                },
            }
        };
        let probe = auth.probe || proxy_auth.probe;
        let sspi = cx.easy().libraries().sspi().is_some();
        let auth_asked = cx.easy().auth.asked(
            (credentials, self.base.peer()),
            (proxy_secret, proxy_peer),
            probe,
            get_or_head,
            sspi,
            cx.easy().libraries().hashes(),
        );
        cx.report_mut().set_auth_used(auth.used);
        if forwarded {
            cx.report_mut().set_proxy_auth_used(proxy_auth.used);
        }
        let http = &cx.easy().options().http;
        // The application's own, copied now: the jar's trace below runs
        // the debug callback, which may set `CURLOPT_COOKIE`.
        let application = match http.cookies.send.as_deref() {
            Some(send)
                if !http.headers.replaces(b"Cookie") && self.base.gate().trusted().is_some() =>
            {
                Some(copied_cookie(send)?)
            }
            _ => None,
        };
        // Without a jar or the application's own, there is no line to make
        // (`http_cookies`).
        let cookie = if cx.easy().jar.is_on() || application.is_some() {
            let proxied = cx.report_mut().used_proxy();
            let site = cookie_site(&self.cookie_host, &self.target, self.base.peer(), proxied);
            cookies::request_value(cx, &site, application.as_deref())?
        } else {
            None
        };
        let options = cx.easy().options();
        let http = &options.http;
        let upload_buffer = options.limits.upload_buffer.get();
        let method = self.method_line(http);
        let body = match self.method {
            Method::Get | Method::Head => None,
            Method::Post if matches!(options.upload, UploadSource::Mime(_)) => Some(BodyKind::Mime),
            Method::Post => Some(BodyKind::Form),
            Method::Upload => Some(BodyKind::Put),
        };
        // The application's Transfer-Encoding decides whether the body is
        // chunked; otherwise one of unknown size is, which HTTP/1.0 cannot
        // send (`http_req_set_TE`).
        let asked = http.headers.asks_chunked();
        // A probe goes without its body, saying it has none
        // (`Curl_creader_set_null`). A POST asked chunked is read to its
        // end (`set_reader`).
        // The body as it goes, its line ends converted as the options say.
        // Nor is one known to be empty read, whatever is asked: it has no
        // reader either.
        let mut empty = probe;
        let mut sent = match body.filter(|_| !probe) {
            None => None,
            Some(_) => {
                let mut upload = Upload::new(&options.upload, &http.headers, options.mime_escape())
                    .map_err(MakeError::kind)?;
                empty = upload.is_empty();
                if asked == Some(true) && self.method == Method::Post {
                    upload.read_to_end();
                }
                let sent = chain::Body::sent(upload, options.line_ends())
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                (!empty).then_some(sent)
            }
        };
        // The client's size, and the body's as sent: unknown if its line
        // ends are converted.
        let client_size = match &sent {
            None if empty => Some(0),
            None => None,
            Some(sent) => sent.upload().size(),
        };
        let size = match &sent {
            None => Some(chain::WireSize::EMPTY),
            Some(sent) => sent.size(),
        };
        let size_unknown = sent.is_some() && size.is_none();
        let refused = if body.is_some() && options.resume.is_some() {
            let why = "HTTP upload cannot be resumed";
            Some((ErrorKind::BadFunctionArgument, why))
        } else if asked.is_none() && size_unknown && self.version == SentIn::Http10 {
            let why = "Chunky upload is not supported by HTTP 1.0";
            Some((ErrorKind::UploadFailed, why))
        } else {
            None
        };
        if let Some((kind, why)) = refused {
            // C has said how the request authenticates and set its reader
            // before it refuses it (`Curl_http_output_auth`, `set_reader`,
            // then `http_resume` or `http_req_set_TE`).
            let notes = signed.as_ref().map_or(&[][..], |(notes, _)| &notes[..]);
            say_auth(cx, notes, auth.used, credentials);
            if let Some(sent) = &sent {
                sent.upload().trace_set(cx);
            }
            return Err(trace::fail(cx, kind, format_args!("{why}")));
        }
        // HTTP/2 and 3 frame the body themselves, said once the head is
        // made (`http_req_set_TE`).
        let framed = self.version.framed();
        let suppressed = framed && asked == Some(true);
        let chunked = !framed && asked.unwrap_or(size_unknown);
        // Even a request without a body sends a last chunk if chunked.
        if chunked && sent.is_none() {
            sent = Some(chain::Body::new(Upload::empty()));
        }
        // A tree's head lines are kept for a probe after this request to
        // send again; a probe sends those an earlier request sent, as C
        // sends the headers it made last (`http_add_content_hds`).
        let kept = match &options.upload {
            UploadSource::Mime(source) if body == Some(BodyKind::Mime) => source.sent_head(),
            _ => None,
        };
        let probe_head = match (kept, &sent) {
            (Some(kept), Some(sent)) if !probe => {
                kept.keep(sent.upload().head().unwrap_or(&[]))
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                Vec::new()
            }
            (Some(kept), _) if probe => kept.lines().map_err(|_| ErrorKind::OutOfMemory)?,
            _ => Vec::new(),
        };
        let mut content = body.map(|kind| request::Content {
            length: size.filter(|_| !chunked),
            typed: match kind {
                BodyKind::Form => Typed::Form,
                BodyKind::Put => Typed::No,
                BodyKind::Mime if probe => Typed::Mime(&probe_head),
                BodyKind::Mime => {
                    Typed::Mime(sent.as_ref().and_then(|s| s.upload().head()).unwrap_or(&[]))
                }
            },
            expect: false,
        });
        // `Expect: 100-continue`, asked for, or added on HTTP/1.1 for a
        // body large or of unknown size, holds the body back until a 100
        // comes or the wait runs out (`addexpect`).
        let expects = http.headers.expects_continue();
        let added_expect = content.is_some()
            && self.upgrade.is_none()
            && expects.is_none()
            && !self.no_expect
            && self.version == SentIn::Http11
            // Weighed by the client's size, converted or not
            // (`Curl_creader_client_length`).
            && client_size.is_none_or(|n| n > EXPECT_100_THRESHOLD);
        // An upgrade asks for none (`addexpect`).
        let announced = content.is_some()
            && !auth.probe
            && self.upgrade.is_none()
            && (expects == Some(true) || added_expect);
        if let Some(content) = &mut content {
            content.expect = added_expect;
        }
        // A download asks for its range; an upload, which cannot resume,
        // says which range of the resource its body is (`http_range`).
        let range = match (options.ranged(), body) {
            (None, _) => None,
            (Some(ranged), None) => Some(RangeLine::Get(ranged)),
            (Some(Ranged::Given(range)), Some(_)) => Some(RangeLine::Upload { range, total: size }),
            (Some(Ranged::Resume(_)), Some(_)) => unreachable!("an upload does not resume"),
        };
        // The time condition's header, if the application sends none of
        // its own; a time C's `struct tm` cannot hold fails the request
        // all the same (`Curl_add_timecondition`).
        let conditional = match options.time_condition {
            None => None,
            Some(c) => match HttpDate::of(c.time) {
                Ok(date) => (!http.headers.replaces(c.when.header())).then_some(Conditional {
                    name: c.when.header(),
                    date,
                }),
                Err(OutOfRange) => {
                    let said = format_args!("Invalid TIMEVALUE");
                    return Err(trace::fail(cx, ErrorKind::BadFunctionArgument, said));
                }
            },
        };
        let port = self.base.peer().port();
        let shown_port = (port != self.default_port()).then_some(port);
        let gate = self.base.gate();
        let authorization = match (&self.base.credentials, &auth.header) {
            // Digest goes beside the application's own Authorization, as
            // C's does (`H1_HD_AUTH`).
            (Some(c), Some((AuthMethods::DIGEST, value))) => {
                Some(Authorization::alongside("Digest", value, c.leave()))
            }
            // Negotiate goes with no credentials too, made only for an
            // origin the gate trusts and without the application's own.
            (_, Some((AuthMethods::NEGOTIATE, value))) => {
                let trusted = gate.trusted().expect("Negotiate goes only where trusted");
                Authorization::new("Negotiate", value, Leave::of(trusted), &http.headers)
            }
            (Some(c), Some((method, value))) => {
                Authorization::new(method.name(), value, c.leave(), &http.headers)
            }
            _ => None,
        };
        let proxy_authorization = proxy_auth
            .header
            .as_ref()
            .map(|(method, value)| ProxyAuthorization::new(method.name(), value));
        // A WebSocket's key: 16 random bytes in base64, drawn as its
        // header is made (`Curl_ws_request`).
        let ws_key = match self.upgrade {
            Some(Upgrade::WebSocket) => {
                let mut nonce = [0u8; 16];
                cx.easy()
                    .libraries()
                    .random(&mut nonce)
                    .map_err(|_| ErrorKind::FailedInit)?;
                let mut key = Vec::new();
                crate::base64::encode(&nonce, &mut key).map_err(|_| ErrorKind::OutOfMemory)?;
                Some(key)
            }
            _ => None,
        };
        let upgrade = match (&h2c, &ws_key) {
            (Some(settings), _) => Some(request::Upgrade::H2c(settings)),
            (None, Some(key)) => Some(request::Upgrade::WebSocket(key)),
            (None, None) => None,
        };
        let head = RequestHead {
            method,
            // The application's target replaces only the request line's
            // (`http_target`).
            target: match &http.custom.target {
                Some(target) => target,
                None => self
                    .forward_target
                    .as_deref()
                    .filter(|_| forwarded)
                    .unwrap_or(&self.target),
            },
            version: self.version,
            host: self.base.peer().request_host(),
            port: shown_port,
            user_agent: http.user_agent.as_deref(),
            referer: cx.easy().report().referer(),
            priority: http.priority,
            authorization,
            signed: signed.as_ref().map(|(_, lines)| &lines[..]),
            range,
            content,
            chunked: chunked && asked.is_none(),
            probe,
            accept_encoding: match &http.accept_encoding {
                None => None,
                Some(AcceptEncoding::All) => Some(Accepted::All(cx.easy().decoders())),
                Some(AcceptEncoding::Given(value)) => Some(Accepted::Given(value)),
            },
            // Only with gzip to undo, as C sends it only built with zlib.
            te: http.transfer_encoding
                && cx.easy().decoders().maker(Coding::Gzip).is_some()
                && !http.headers.replaces(b"TE"),
            conditional,
            cookie: cookie.as_deref(),
            alt_used: self
                .alt_used
                .as_deref()
                .filter(|_| !http.headers.replaces(b"Alt-Used")),
            upgrade,
            forwarded: forwarded.then(|| Forwarding {
                own_headers: options.proxy.apart_headers(),
                authorization: proxy_authorization,
            }),
            headers: &http.headers,
        };
        let mut out = Vec::new();
        request::render_h1(&head, gate, &mut out)?;
        let exchange = Exchange {
            sent: match self.version {
                SentIn::Http10 => response::HttpVersion::Http10,
                SentIn::Http11 => response::HttpVersion::Http11,
                SentIn::Http2 => response::HttpVersion::Http2,
                SentIn::Http3 => response::HttpVersion::Http3,
            },
            reused,
            // Not for a WebSocket (`ws_setup_conn`'s `accept_09`).
            allow_09: http.allow_09 && self.websocket.is_none(),
            rtsp: false,
            asked: Asked {
                head: self.method == Method::Head,
                ignore_length: http.ignore_content_length,
                max_filesize: options.flow.max_filesize,
                decode_codings: http.transfer_encoding,
                raw_codings: http.raw,
                fail_on_error: http.fail_on_error,
                resume_from: options.resume.filter(|_| self.method == Method::Get),
                follow: http.follow != Follow::No,
                auth: auth_asked,
                http_proxy,
                time_condition: options
                    .time_condition
                    .filter(|_| options.ranged().is_none()),
                forwarded,
                websocket: self.websocket.is_some(),
                rtsp: false,
            },
        };
        let notes = signed.as_ref().map_or(&[][..], |(notes, _)| &notes[..]);
        say_auth(cx, notes, auth.used, credentials);
        if suppressed {
            trace::info(
                cx,
                format_args!(
                    "suppressing chunked transfer encoding on connection using HTTP version 2 \
                     or higher"
                ),
            );
        }
        let length = content.and_then(|c| c.length);
        // A tree's handlers are rewound before it is read
        // (`Curl_creader_set_mime`).
        if let Some(sent) = &mut sent {
            sent.upload_mut().start(cx)?;
        }
        let head_len = out.len();
        if sent.is_some() {
            // The body goes behind the head, in what is left of one
            // buffer (`Curl_req_send`).
            let room = upload_buffer.saturating_sub(head_len);
            out.try_reserve_exact(room)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            zeros(&mut out, room).map_err(|_| ErrorKind::OutOfMemory)?;
            upload::announce_size(cx, length.map(chain::WireSize::get));
        }
        // Without a body to read, all of it is in the buffer, whatever
        // was announced; with one announced, none of it is read until a
        // 100 comes or the wait runs out.
        // A head longer than the buffer goes into it in pieces, which
        // leave it full: nothing is read behind them, not even the end of
        // no body, until they went (`Curl_req_send`, `Curl_req_send_more`).
        let then = if sent.is_none() || !announced {
            AfterHead::Body(Reading {
                eos_read: sent.is_none() && head_len <= upload_buffer,
                announced,
                eos_sent: false,
            })
        } else {
            AfterHead::Continue
        };
        self.out = out;
        self.filled = head_len;
        self.sent = 0;
        self.chunk = upload_buffer;
        self.body = match sent {
            Some(mut body) => {
                // The request's reader (`http_req_set_reader`).
                body.upload().trace_set(cx);
                *cx.readers_mut() = body.upload().pausing().map(|client| upload::Readers {
                    chunked,
                    exp100: announced,
                    mail: false,
                    lines: body.converts_lines(),
                    client,
                });
                if chunked {
                    body.chunked().map_err(|_| ErrorKind::OutOfMemory)?;
                }
                Some(body)
            }
            None => None,
        };
        self.body_sent = 0;
        // C sends a request with nothing to read for its body (a reader
        // whose length is 0, `Curl_creader_total_length`) at once if its
        // head fits a buffer (`sendbuf.chunk_size`, the upload buffer).
        let nothing_to_read = !chunked
            && self
                .body
                .as_ref()
                .is_none_or(|b| b.size() == Some(chain::WireSize::EMPTY));
        self.outgoing = Sending::Head {
            left: NonZeroUsize::new(head_len).expect("a head is never empty"),
            then,
            direct: nothing_to_read && head_len <= upload_buffer,
        };
        let aliases = &cx.easy().options().http.custom.aliases_200;
        let head =
            HeadParser::with_aliases(exchange, aliases).map_err(|_| ErrorKind::OutOfMemory)?;
        self.head = Some(head);
        // Both ways, whatever the request (`Curl_xfer_setup_sendrecv`).
        crate::multi::mstate::xfer_setup(
            cx,
            crate::deliver::Directions {
                recv: true,
                send: true,
            },
        );
        // A body held for a 100 is not read behind the head, but C asks
        // its readers for it, the 100's wait among them, so its send limit
        // starts now.
        let paused = cx.pause().send_paused();
        match then {
            AfterHead::Body(Reading {
                eos_read: false, ..
            }) if self.filled < self.out.len() && !paused => {
                self.fill(cx, lease)?;
            }
            AfterHead::Continue => self.held_back(cx, Held::Unsent),
            AfterHead::Body(_) => {}
        }
        // The engine takes the request as sent at DID if it went now;
        // the buffer read behind the head is this pass's.
        self.send(cx, lease, false).map(drop)
    }

    /// Read body into the buffer behind what is there: whether anything
    /// came or the body ended (`add_from_client`).
    fn fill<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<bool, ErrorKind> {
        self.start_reading(cx);
        let pausable = self.base.pipeline.pausable();
        let announced = self.outgoing.announced();
        let body = self.body.as_mut();
        let dest = &mut self.out[self.filled..];
        // Under a send limit, no more than it allows, and nothing once it
        // is spent (`Curl_client_read`).
        let dest = match cx.rate_allowance(Way::Send) {
            Some(..=0) => {
                let nothing = Ok(upload::Readout { n: 0, eos: false });
                upload::client_read(cx, dest.len(), &nothing);
                return Ok(false);
            }
            Some(allowed) => {
                let room = dest
                    .len()
                    .min(usize::try_from(allowed).unwrap_or(usize::MAX));
                &mut dest[..room]
            }
            None => dest,
        };
        let len = dest.len();
        // The 100's wait over, its reader passes every read on.
        if announced {
            trace::debug_info(cx, format_args!("cr_exp100_read, pass through"));
        }
        // Once the connection speaks WebSocket, the body is read with it
        // lent: its frames are encoded there, and the read handler may
        // start one. Before its 101 a WebSocket's request may have a body
        // too, the last chunk of one asked chunked. A request without a
        // body reads C's null reader, which ends at once
        // (`Curl_creader_set_null`).
        let got = match (body, lease.get().ws_lend()) {
            (None, _) => Ok(upload::Readout { n: 0, eos: true }),
            (Some(body), Some(conn)) => {
                cx.lending_ws(conn, |cx| body.read(cx, dest, pausable, trailer_block))
            }
            (Some(body), None) => body.read(cx, dest, pausable, trailer_block),
        };
        upload::client_read(cx, len, &got);
        let got = got?;
        self.filled += got.n;
        self.outgoing
            .reading_mut()
            .expect("a body being read")
            .eos_read = got.eos;
        Ok(got.n > 0 || got.eos)
    }

    /// The body is asked for, unless its sending is paused, and held back
    /// for a 100, `held` saying why: C's readers give nothing
    /// (`Curl_client_read`, `cr_exp100_read`).
    fn held_back<H: Host>(&mut self, cx: &mut StepCx<'_, H>, held: Held) {
        if cx.pause().send_paused() {
            return;
        }
        self.start_reading(cx);
        match held {
            Held::Unsent => trace::debug_info(
                cx,
                format_args!("cr_exp100_read, request not full sent yet"),
            ),
            Held::Starts => {
                let ms = cx.easy().options().http.continue_wait.get().as_millis();
                trace::debug_info(
                    cx,
                    format_args!("cr_exp100_read, start AWAITING_CONTINUE, timeout {ms}ms"),
                );
            }
            Held::Waits => trace::debug_info(
                cx,
                format_args!("cr_exp100_read, AWAITING_CONTINUE, not expired"),
            ),
        }
        let nothing = Ok(upload::Readout { n: 0, eos: false });
        upload::client_read(cx, self.out.len() - self.filled, &nothing);
    }

    /// The body is first read, or asked for: the send limit starts over
    /// (`Curl_client_read`'s `reader_started`).
    fn start_reading<H: Host>(&mut self, cx: &mut StepCx<'_, H>) {
        if !self.read_started {
            self.read_started = true;
            cx.rate_start(Way::Send, None);
        }
    }

    /// Send what is left of the request as far as the connection takes
    /// it, reading at most one more buffer of its body if `read` and the
    /// buffer has room as the pass starts: whether the request is sent
    /// (`Curl_req_send_more`,
    /// `req_set_upload_done`).
    fn send<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        mut read: bool,
    ) -> Result<bool, ErrorKind> {
        // A buffer full as the pass starts is only sent: nothing is read
        // behind it once it went, as C reads only before it flushes and
        // only into room there is (`Curl_req_send_more`'s
        // `Curl_bufq_is_full`). Read then, it would be sent at once, a
        // second send of the pass.
        if self.sent < self.filled && self.filled == self.out.len() {
            read = false;
        }
        while self.sending() {
            // With some of the body still waiting, more is read behind it
            // first while there is room (`Curl_req_send_more` fills before
            // it flushes). What went never passes what was read.
            if read
                && self.sent != self.filled
                && self.filled < self.out.len()
                && !cx.pause().send_paused()
                && matches!(
                    self.outgoing,
                    Sending::Body(Reading {
                        eos_read: false,
                        ..
                    })
                )
            {
                read = false;
                self.fill(cx, lease)?;
            }
            if self.sent == self.filled {
                if let Sending::Body(Reading {
                    eos_read: true,
                    eos_sent,
                    ..
                }) = self.outgoing
                {
                    // The stream hears the body's end, which no bytes
                    // carried (`req_flush`'s `xfer_send` of none); so do
                    // the connection's layers, the socket's taking a send
                    // of none, a TLS session's leaving it, a tunnel's
                    // sending on what it holds. One that did not take it
                    // is sent it again, as C's `req_flush` waits until
                    // `eos_sent`.
                    let h1 = matches!(self.wire, Wire::H1) && !eos_sent;
                    let h2 = self.wire.h2().is_some_and(|s| !s.body_eos());
                    let h3 = self.wire.h3().is_some_and(|s| !s.body_eos());
                    if h1 {
                        trace::debug_info(cx, format_args!("sending last upload chunk of 0 bytes"));
                        let went = lease.get().send_end(cx);
                        let code = match &went {
                            Ok(true) => 0,
                            Ok(false) => crate::error::AGAIN_NUMBER,
                            Err(_) => ErrorKind::SendError.number(),
                        };
                        trace::debug_info(
                            cx,
                            format_args!("Curl_xfer_send(len=0, eos=1) -> {code}, 0"),
                        );
                        match went {
                            Ok(true) => {}
                            Ok(false) => return Ok(false),
                            Err(_) => return Err(ErrorKind::SendError),
                        }
                    }
                    if h2 || h3 {
                        trace::debug_info(cx, format_args!("sending last upload chunk of 0 bytes"));
                        let (sent, _) = if h2 {
                            self.h2_send(cx, lease, self.sent, true)
                        } else {
                            self.h3_send(cx, lease, self.sent, true)
                        };
                        // An end the stream did not take is an AGAIN
                        // (`cf_quiche_send_body`'s, upstream eda23d0405).
                        let code = match &sent {
                            Err(e) => e.number(),
                            Ok(_) if self.wire.h3().is_some_and(|s| !s.body_eos()) => {
                                crate::error::AGAIN_NUMBER
                            }
                            Ok(_) => 0,
                        };
                        trace::debug_info(
                            cx,
                            format_args!("Curl_xfer_send(len=0, eos=1) -> {code}, 0"),
                        );
                        sent?;
                        // An end the stream did not take is sent again, as
                        // C's `req_flush` waits until `eos_sent`. HTTP/2's
                        // always takes an end sent with no bytes; quiche's
                        // may not.
                        if self.wire.h3().is_some_and(|s| !s.body_eos()) {
                            return Ok(false);
                        }
                    }
                    break;
                }
                // The buffer is empty: what is read next goes into one
                // chunk of it, however long the head before it was.
                self.sent = 0;
                self.filled = 0;
                self.out.truncate(self.chunk);
                // A body announced with `Expect: 100-continue` waits for
                // the 100, or until the wait runs out (`cr_exp100_read`).
                match self.outgoing {
                    // The body is asked for the first time since the head
                    // went: the wait starts.
                    Sending::HeadSent => {
                        if !read || cx.pause().send_paused() {
                            return Ok(false);
                        }
                        let wait = cx.easy().options().http.continue_wait.get();
                        let since = cx.now();
                        self.outgoing = Sending::AwaitingContinue { since, wait };
                        state::trace_set(cx, TimerKind::Proto, since.after(wait));
                        self.held_back(cx, Held::Starts);
                        return Ok(false);
                    }
                    // In milliseconds, as C counts them.
                    Sending::AwaitingContinue { since, wait }
                        if cx.now().ms_since(since) < crate::time::millis(wait) =>
                    {
                        self.held_back(cx, Held::Waits);
                        return Ok(false);
                    }
                    Sending::AwaitingContinue { .. } => {
                        self.release(cx);
                        trace::info(cx, format_args!("Done waiting for 100-continue"));
                    }
                    Sending::Body(_) => {}
                    Sending::Head { .. } => unreachable!("the head is in the buffer"),
                    Sending::Idle | Sending::Done | Sending::Aborted => {
                        unreachable!("sending")
                    }
                }
                if !read || cx.pause().send_paused() || !self.fill(cx, lease)? {
                    return Ok(false);
                }
                read = false;
                continue;
            }
            // What is left of one chunk of the buffer at a time
            // (`req_send_buffer_flush` peeks each): a head longer than one
            // goes in pieces. No more of the body in one send than a
            // second's worth of the send limit, the head not counted
            // (`xfer_send`). Cut short by it, it ends the pass's sending
            // as a short send does.
            let piece = self.filled.min((self.sent / self.chunk + 1) * self.chunk);
            let head = match self.outgoing {
                Sending::Head { left, .. } => left.get().min(piece - self.sent),
                _ => 0,
            };
            let body = piece - self.sent - head;
            // The debug build's knobs make it less (`CURL_SMALLREQSEND`).
            let knobs = lease.get().knobs();
            let body = knobs.body(body);
            let end = match cx.easy().options().flow.max_send_speed {
                Some(max) => {
                    let most = usize::try_from(max.get()).unwrap_or(usize::MAX);
                    self.sent + head + body.min(most)
                }
                None => self.sent + head + body,
            };
            // All that is left of the request, read to its end
            // (`xfer_send`'s `eos`).
            let len = end - self.sent;
            let eos = end == self.filled
                && matches!(
                    self.outgoing,
                    Sending::Head {
                        then: AfterHead::Body(Reading { eos_read: true, .. }),
                        ..
                    } | Sending::Body(Reading { eos_read: true, .. })
                );
            if eos {
                trace::debug_info(cx, format_args!("sending last upload chunk of {len} bytes"));
            }
            // The socket traces the send, and says why it failed, as it
            // reaches it (`cf_socket_send`); a layer that fails says why
            // or not, as it would, and nothing here adds to it
            // (`Curl_xfer_send`). Over HTTP/2 or 3 the stream takes it
            // (`cf_h2_send`, `cf_ngtcp2_send`). HTTP/3 reads as it sends,
            // and a response read can end the upload during the send
            // (`upload_done`): what went is counted from where the send
            // started and the head as it was, as `xfer_send` counts it.
            let start = self.sent;
            let head_left = match self.outgoing {
                Sending::Head { left, .. } => left.get(),
                _ => 0,
            };
            // A stream's send is held to the knob as the connection's is
            // (`Curl_conn_send`), and does not end the body then.
            let most = knobs.sends(len);
            let (to, last) = (start + most, eos && most == len);
            let streamed = match self.wire {
                Wire::H1 => None,
                Wire::H2(_) => Some(self.h2_send(cx, lease, to, last)),
                Wire::H3(_) => Some(self.h3_send(cx, lease, to, last)),
            };
            // A stream that fails says what it took all the same, as C's
            // `Curl_xfer_send` says its count with its error.
            let (taken, failed) = if let Some((streamed, n)) = streamed {
                (n, streamed.err())
            } else {
                let sent = lease.get().send(cx, &self.out[self.sent..end]);
                match sent {
                    Ok(Sent::Bytes(n)) => (n.get(), None),
                    Ok(_) => (0, None),
                    Err(_) => (0, Some(ErrorKind::SendError)),
                }
            };
            let n = taken;
            trace::xfer_sent(cx, len, eos, n, failed);
            if let Some(kind) = failed {
                return Err(kind);
            }
            // The head's part and the body's are traced apart
            // (`xfer_send`); both count as the request's.
            let head = n.min(head_left);
            if head > 0 {
                trace::bytes(cx, DebugKind::HeaderOut, &self.out[start..start + head]);
            }
            upload::sent(cx, &self.out[start + head..start + n]);
            cx.report_mut().sizes_mut().request += n as u64;
            self.body_sent += (n - head) as u64;
            // The upload ended during the send: nothing of it is left
            // (`req_send_buffer_flush` skips in the buffer it emptied).
            if !self.sending() {
                return Ok(true);
            }
            // A request sent at once that went short is put in C's buffer
            // and flushed, a second send at once (`Curl_req_send`,
            // `Curl_req_send_more`); any later short send waits.
            let direct = match &mut self.outgoing {
                Sending::Head { direct, .. } => std::mem::take(direct),
                _ => false,
            };
            if n == 0 {
                if direct {
                    continue;
                }
                // Nothing went: what is left waits, the send's AGAIN
                // returned as it is, unsaid (`req_flush`).
                return Ok(false);
            }
            self.sent += n;
            if eos
                && n == len
                && let Some(reading) = self.outgoing.reading_mut()
            {
                reading.eos_sent = true;
            }
            if let Sending::Head { left, then, .. } = self.outgoing {
                self.outgoing = match (NonZeroUsize::new(left.get() - head), then) {
                    (Some(left), then) => Sending::Head {
                        left,
                        then,
                        direct: false,
                    },
                    (None, AfterHead::Body(reading)) => Sending::Body(reading),
                    // The head has gone: the wait for a 100 starts when
                    // the body is next asked for, not in this send
                    // (`Curl_req_send_more` reads before it flushes).
                    (None, AfterHead::Continue) => {
                        self.sent = 0;
                        self.filled = 0;
                        self.out.truncate(self.chunk);
                        self.outgoing = Sending::HeadSent;
                        return Ok(false);
                    }
                };
            }
            // Short: no more than `len` goes.
            if direct && n != len {
                continue;
            }
            // A piece of a head longer than the buffer that went whole is
            // followed by the next at once, as C flushes chunk after chunk.
            if n < len || end < piece {
                // A short send, or one cut short by the send limit: the
                // rest waits (`req_send_buffer_flush`, `req_flush`).
                let left = self.filled - self.sent;
                trace::debug_info(cx, format_args!("Curl_req_flush(len={left}) -> EAGAIN"));
                return Ok(false);
            }
        }
        self.upload_done(cx, false);
        Ok(true)
    }

    /// Nothing more of the request goes, unless all of it was handed on
    /// already (`Curl_req_abort_sending`).
    fn abort_sending<H: Host>(&mut self, cx: &mut StepCx<'_, H>) {
        if self.sending() {
            self.upload_done(cx, true);
        }
    }

    /// Nothing more of the request goes, all of it sent or, `aborted`,
    /// not (`req_set_upload_done`).
    fn upload_done<H: Host>(&mut self, cx: &mut StepCx<'_, H>, aborted: bool) {
        // Past DID the request is complete from here; before, DID marks
        // it.
        if cx.mstate() >= MState::Did {
            cx.mark(Timer::PostTransfer);
        }
        // The wait for a 100 is over, whether it came or not
        // (`cr_exp100_done`).
        if self.outgoing.announced() {
            state::trace_timer(cx, TimerKind::Proto, format_args!("cleared"));
        }
        self.outgoing = if aborted {
            Sending::Aborted
        } else {
            Sending::Done
        };
        self.sent = self.filled;
        let n = self.body_sent;
        if aborted {
            if n > 0 {
                trace::info(cx, format_args!("abort upload after having sent {n} bytes"));
            } else {
                trace::info(cx, format_args!("abort upload"));
            }
        } else if n > 0 {
            trace::info(cx, format_args!("upload completely sent off: {n} bytes"));
        } else if !matches!(self.stage, Stage::Done) {
            // A body of unknown size counts as one with bytes, as C's
            // `Curl_creader_total_length` of -1 does.
            let sized = self
                .body
                .as_ref()
                .is_some_and(|b| b.size() != Some(chain::WireSize::EMPTY));
            let said = if sized {
                "We are completely uploaded and fine"
            } else {
                "Request completely sent off"
            };
            trace::info(cx, format_args!("{said}"));
        }
    }

    /// Read until the connection has nothing more now, the response is
    /// over, receiving pauses or the step has read its most, then send
    /// what is left with at most one more buffer of the body
    /// (`Curl_sendrecv`): a response that comes while the body goes is
    /// heard before more of it is sent.
    pub(crate) fn step<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<ProtoStep, ErrorKind> {
        let read = match self.receive(cx, lease) {
            Ok(read) => read,
            Err(e) => {
                // A response cut short in its head, or RTSP's anywhere,
                // is `Curl_sendrecv`'s own finding, after the reads.
                let cut = matches!(self.stage, Stage::Head) || self.rtsp.is_some();
                if !(e == ErrorKind::PartialFile && cut) {
                    let code = e.number();
                    trace::debug_info(cx, format_args!("sendrecv_dl() -> {code}"));
                }
                return Err(e);
            }
        };
        if read == Read::Stopped {
            // The step runs again without waiting on the socket.
            crate::multi::mstate::trace(
                cx,
                format_args!("sendrecv_dl() no EAGAIN/pending data, mark as dirty"),
            );
        }
        // The request is over once its response is and nothing more of it
        // is to send (`KEEP_RECV` and `KEEP_SEND` both off).
        if self.sending() {
            self.send(cx, lease, true)?;
        } else if self.wire.h2().is_some_and(h2::H2Stream::out_pending)
            && lease.conn().h2().is_some()
        {
            self.h2_egress(cx, lease)?;
        }
        Ok(if matches!(self.stage, Stage::Done) && !self.sending() {
            ProtoStep::Done
        } else if read == Read::Stopped {
            ProtoStep::AtReadLimit
        } else {
            ProtoStep::Blocked
        })
    }

    /// Read what the connection has now, at most `MAX_READS` times, until
    /// the response is over or receiving pauses (`sendrecv_dl`). A
    /// session's stream is one receive a step, as C's ends its loop at
    /// once: its stream's receive gives no bytes, the session's callbacks
    /// writing them.
    fn receive<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Read, ErrorKind> {
        let reading = !matches!(self.stage, Stage::Done);
        let read = self.read_some(cx, lease)?;
        // The response ended on a connection that closes: the server may
        // close it now, so nothing more of the request goes. A
        // multiplexed stream will stop here too.
        if reading && matches!(self.stage, Stage::Done) && self.sending() && self.closes() {
            trace::info(
                cx,
                format_args!("we are done reading and this is set to close, stop send"),
            );
            self.upload_done(cx, true);
        }
        Ok(read)
    }

    /// `receive`'s reads.
    fn read_some<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Read, ErrorKind> {
        if self.wire.multiplexed() {
            return self.stream_read_some(cx, lease);
        }
        let mut reads = 0;
        loop {
            if matches!(self.stage, Stage::Done) || cx.pause().recv_paused() {
                return Ok(Read::Waits);
            }
            if reads == MAX_READS {
                // Neither the end nor a read that would block: there may
                // be more to read already.
                return Ok(Read::Stopped);
            }
            let max = self.read_size(cx.easy().options().limits.buffer_size.get());
            if max == 0 {
                // The body is whole: nothing more is read for it. Like a
                // body made whole by what `input` gives it, it ends
                // without `end`, which is the connection's end of the
                // response: C stops reading at `download_done` and writes
                // no `CLIENTWRITE_EOS` for it.
                self.stage = Stage::Done;
                continue;
            }
            // Under a receive limit, no more than it allows; once spent,
            // the engine waits for it (`sendrecv_dl`'s `rate_limited`).
            let max = match cx.rate_allowance(Way::Recv) {
                Some(..=0) => return Ok(Read::Waits),
                Some(allowed) => max.min(usize::try_from(allowed).unwrap_or(usize::MAX)),
                None => max,
            };
            reads += 1;
            let said = cx.easy().report().reasons();
            // The socket traces the receive, and says why it failed, as it
            // reaches it (`cf_socket_recv`). What came is read in the
            // multi's buffer and used there, what a WebSocket's 101 left
            // for the application kept by the connection.
            let (got, fed) = crate::conn::buf::lending(cx, lease, |cx, lease| {
                let got = lease.get().recv(cx, max);
                let fed = matches!(got, Ok(Recv::Data(_))).then(|| {
                    let mut rx = std::mem::take(lease.get().rx_mut());
                    let fed = self.input(cx, lease, rx.filled());
                    let all = rx.filled().len() - std::mem::take(&mut self.unread);
                    rx.consume(all);
                    *lease.get().rx_mut() = rx;
                    (all, fed)
                });
                (got, fed)
            })
            .map_err(|_| ErrorKind::OutOfMemory)?;
            match got {
                // Bytes a layer holds wake no poll: the step runs again
                // (`sendrecv_dl`'s `data_pending`).
                Ok(Recv::WouldBlock) if lease.get().data_pending() => return Ok(Read::Stopped),
                Ok(Recv::WouldBlock) => return Ok(Read::Waits),
                Ok(Recv::Eof) => {
                    // Closed by the server: not reused (`multi_done`).
                    // C marks nothing: what ends in error is closed as
                    // that ends it, and a connection the transfer only
                    // made is kept for the application, which finds its
                    // end as it reads (test 2304). RTSP's response may
                    // end well with the connection, its head held: kept,
                    // to be found dead when next looked for. A WebSocket's
                    // needs no mark: its scheme's are never kept.
                    let websocket = matches!(self.stage, Stage::Body(Body::WebSocket));
                    if !cx.easy().options().connect_only.reserves()
                        && self.rtsp.is_none()
                        && !websocket
                    {
                        lease.get().mark_close();
                    }
                    trace::debug_info(cx, format_args!("sendrecv_dl: we are done"));
                    // The connection's end stops the sending too
                    // (`Curl_req_stop_send_recv`).
                    if self.sending() {
                        self.upload_done(cx, true);
                    }
                    let ended = if websocket {
                        let conn = lease
                            .get()
                            .ws_lend()
                            .expect("a WebSocket's connection speaks it");
                        cx.lending_ws(conn, |cx| self.end(cx))
                    } else if self.rtsp.is_some() {
                        self.rtsp_end(cx)
                    } else {
                        self.end(cx)
                    };
                    deliver::write_resp(cx, 0, true, ended);
                    ended?;
                    if let Some(rtsp) = self.rtsp.as_mut() {
                        rtsp.saw_end();
                    }
                    self.stage = Stage::Done;
                }
                Ok(Recv::Data(_)) => {
                    let (all, fed) = fed.expect("what came was used");
                    deliver::write_resp(cx, all, false, fed);
                    fed?;
                    // Switched to HTTP/2 by a 101: read on in it.
                    if self.wire.multiplexed() {
                        return self.stream_read_some(cx, lease);
                    }
                }
                Err(RecvFailed::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
                // A layer that said why it failed, as TLS does, is not
                // said for again (C's filters each `failf` their own).
                Err(RecvFailed::Os(_)) if cx.easy().report().reasons() > said => {
                    return Err(ErrorKind::RecvError);
                }
                Err(RecvFailed::Os(e)) => {
                    let why = curl_os::error::ErrorText::of(&e);
                    return Err(trace::fail_with(
                        cx,
                        ErrorKind::RecvError,
                        &[b"Recv failure: ", why.as_bytes()],
                    ));
                }
            }
        }
    }

    /// How much the next read may take: the buffer's size, and a body of
    /// a known size no further than its end (`xfer_recv_resp`,
    /// `Curl_xfer_recv`).
    fn read_size(&self, buffer: usize) -> usize {
        match self.stage {
            Stage::Body(Body::Length) => {
                let left = self
                    .head()
                    .meta()
                    .size()
                    .expect("a body by length has one")
                    .saturating_sub(self.base.pipeline.bytecount());
                usize::try_from(left).map_or(buffer, |left| left.min(buffer))
            }
            _ => buffer,
        }
    }

    /// What of the body is still to go, as the response's head weighs it
    /// (`http_perhapsrewind`): its size less what went, unless all went.
    /// Sent `chunked`, its framing makes its size unknown
    /// (`cr_chunked_total_length`). It `expects` what `Unsent` says.
    fn left_to_send(
        body: Option<&chain::Body>,
        sent_all: bool,
        body_sent: u64,
        expects: bool,
    ) -> Unsent {
        let rereads = body.is_some_and(|b| b.upload().needs_rewind());
        let left = match body {
            None => Left::Nothing,
            Some(_) if sent_all => Left::Nothing,
            Some(body) if body.is_chunked() => Left::Unknown,
            Some(body) => match body.size() {
                Some(size) => Left::Bytes(size.get().saturating_sub(body_sent)),
                None => Left::Unknown,
            },
        };
        Unsent {
            rereads,
            left,
            expects,
        }
    }

    fn head(&self) -> &HeadParser {
        self.head.as_ref().expect("made at DO")
    }

    /// Read what came, all of it (`Curl_http_write_resp`).
    fn input<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        mut input: &[u8],
    ) -> Result<(), ErrorKind> {
        if self.rtsp.is_some() {
            return self.rtsp_input(cx, lease, input);
        }
        while !input.is_empty() {
            match self.stage {
                Stage::Head if !self.wire.multiplexed() => {
                    input = self.head_input(cx, lease, input, false)?;
                    // What follows a 101 that switched is HTTP/2's.
                    if self.wire.multiplexed() {
                        return self.upgraded_input(cx, lease, input);
                    }
                }
                Stage::Head => input = self.head_input(cx, lease, input, false)?,
                Stage::Body(Body::WebSocket) => {
                    let conn = lease
                        .get()
                        .ws_lend()
                        .expect("a WebSocket's connection speaks it");
                    cx.lending_ws(conn, |cx| self.base.pipeline.body(cx, input))?;
                    input = &[];
                    if self.base.pipeline.websocket_recv_over() {
                        self.stage = Stage::Done;
                    }
                }
                Stage::Body(Body::Length | Body::UntilClose | Body::Stream) => {
                    self.base.pipeline.body(cx, input)?;
                    input = &[];
                    if matches!(self.stage, Stage::Body(Body::Length))
                        && self.base.pipeline.body_done()
                    {
                        self.stage = Stage::Done;
                    }
                }
                Stage::Body(Body::Chunked(_)) => input = self.chunked_input(cx, input)?,
                // Nothing after the response is read.
                Stage::Done => return Ok(()),
            }
        }
        Ok(())
    }

    /// Feed the head parser once and deliver what it made; what is left of
    /// `input`. A `whole` input is one line, as HTTP/2 hands them on.
    fn head_input<'i, H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        input: &'i [u8],
        whole: bool,
    ) -> Result<&'i [u8], ErrorKind> {
        let Request {
            base,
            head,
            interim,
            sts_seen,
            body,
            outgoing,
            body_sent,
            cookie_host,
            target,
            rtsp,
            method,
            ..
        } = self;
        let (pipeline, credentials, peer) = base.parts_mut();
        let state = |side| lease.conn().negotiate().map(|n| n.state(side));
        let (host, proxy) = (state(Side::Host), state(Side::Proxy));
        let started =
            |state: Option<negotiate::State>| state.is_some_and(|s| s != negotiate::State::None);
        let conn_negotiate = framing::ConnNegotiate {
            started: started(host) || started(proxy),
            taken: host == Some(negotiate::State::Recv),
            proxy_taken: proxy == Some(negotiate::State::Recv),
        };
        let head = head.as_mut().expect("made at DO");
        // The version the response came in, for its `Alt-Svc:`
        // (`httpversion`): only a status line changes it, which comes in
        // a feed before any header line.
        let over = match head.last_version() {
            Some(response::HttpVersion::Http2) => crate::altsvc::Alpn::H2,
            Some(response::HttpVersion::Http3) => crate::altsvc::Alpn::H3,
            _ => crate::altsvc::Alpn::H1,
        };
        // Only a status line changes it, so for a header line it is what
        // it was before.
        let bodyless = head.meta().bodyless();
        let sent_all = matches!(outgoing, Sending::Done | Sending::Aborted);
        // C asks this as the head ends, of a POST or a PUT that is no
        // probe for a challenge (`http_handle_send_error`).
        let expects = outgoing.announced()
            && matches!(method, Method::Post | Method::Upload)
            && !head.probe()
            && !cx.easy().options().http.headers.replaces(b"Expect");
        let unsent = Self::left_to_send(body.as_ref(), sent_all, *body_sent, expects);
        let fed = if whole {
            head.line(input, unsent, conn_negotiate)
                .map(|event| (input.len(), Some(event)))
        } else {
            head.feed(input, unsent, conn_negotiate)
        };
        let (used, event) = match fed {
            Ok(fed) => fed,
            Err(e) => {
                // A list refused is traced as far as it was read.
                if let Some(tale) = head.failed_codings() {
                    trace_codings(cx, tale);
                }
                return Err(head_failed(cx, &e));
            }
        };
        let rest = &input[used..];
        let line = match event {
            None => return Ok(rest),
            Some(HeadEvent::Http09(bytes)) => {
                let no_body = self.method == Method::Head;
                pipeline.expect(Expect {
                    no_body,
                    no_head: true,
                    ..Expect::default()
                });
                // What was taken for a status line is the body's start,
                // unless no body is wanted (`Curl_http_write_resp_hds`).
                if !no_body {
                    pipeline.body(cx, bytes)?;
                }
                self.stage = Stage::Body(Body::UntilClose);
                return Ok(rest);
            }
            Some(HeadEvent::Line(line)) => line,
        };
        let notes = line.notes;
        if !notes.is_empty() {
            for note in notes.iter().filter(|note| !note.of_body()) {
                if note == framing::Note::NeedRewind {
                    needs_rewind(cx);
                }
                trace::info(cx, format_args!("{note}"));
            }
        }
        // A header's first letter, in lower case: the names below are
        // looked for only on a line that starts as they do, as C's
        // `http_header` switches on it.
        let letter = line
            .bytes
            .first()
            .map(u8::to_ascii_lowercase)
            .filter(|_| line.kind == LineKind::Header);
        // A header line's head is the one its status line began.
        let final_head = line.final_head;
        // What its challenges offer is the report's as the line is read,
        // before it is delivered (`Curl_http_input_auth`).
        let (host, proxy) = line.offered;
        let report = cx.report_mut();
        report.add_auth_offered(host);
        report.add_proxy_auth_offered(proxy);
        // The document's time, if asked for; one that cannot be read is
        // the epoch (`http_header_l`).
        if letter == Some(b'l')
            && cx.easy().options().filetime
            && !bodyless
            && let Some(value) = strip_name(line.bytes, b"Last-Modified:")
        {
            let t = crate::date::parse(value).unwrap_or(0);
            cx.report_mut().set_filetime(t);
        }
        // Its codings are stacked to be undone (`http_header_c`).
        if letter == Some(b'c')
            && !bodyless
            && cx.easy().options().http.accept_encoding.is_some()
            && let Some(value) = strip_name(line.bytes, b"Content-Encoding:")
        {
            content_codings(cx, pipeline, value)?;
        }
        // Negotiate's challenges are taken into the connection's context
        // with the origin, or with the proxy that forwards the request, and
        // the origin's persistence read, as the line is handled
        // (`auth_spnego`, `http_header_p`, `http_header_w`).
        let mut negotiated = None;
        let code = cx.report_mut().response_code();
        if matches!(letter, Some(b'w' | b'p'))
            && let Some(security) = cx.easy().libraries().security
        {
            let forwarding = lease
                .conn()
                .forwarding()
                .map(|p| (p.peer.clone(), p.creds.clone()));
            let challenged = if code == Some(401)
                && cx.easy().auth.host_picks_negotiate()
                && strip_name(line.bytes, b"WWW-Authenticate:").is_some()
            {
                Some((
                    Side::Host,
                    credentials.as_ref().map(Credentials::secret),
                    peer,
                ))
            } else if code == Some(407)
                && cx.easy().auth.proxy_picks_negotiate()
                && strip_name(line.bytes, b"Proxy-Authenticate:").is_some()
                && let Some((proxy, creds)) = &forwarding
            {
                Some((
                    Side::Proxy,
                    creds.as_deref().map(ProxyCreds::secret),
                    &**proxy,
                ))
            } else {
                None
            };
            if let Some((side, credentials, peer)) = challenged {
                let value = fields::header_value(line.bytes).unwrap_or(&[]);
                for challenge in crate::auth::http::negotiate_challenges(value) {
                    let (kept, tls) = lease.get().negotiate_over();
                    let request = negotiate::Request {
                        security,
                        side,
                        credentials,
                        peer,
                        tls,
                    };
                    let (taken, closing) = negotiate::challenged(cx, kept, &request, challenge);
                    closing.apply(lease.get());
                    let (any, _) = negotiated.map_or((false, true), |(_, any, last)| (any, last));
                    negotiated = Some((side, any || taken, taken));
                }
            }
            if let Some(fin) = final_head
                && cx.easy().auth.host_picks_negotiate()
                && strip_name(line.bytes, b"Persistent-Auth:").is_some()
            {
                let value = fields::header_value(line.bytes).unwrap_or(&[]);
                negotiate::persistence(cx, fin, lease.get(), value)?;
            }
        }
        // A body too large is refused once the time condition is judged,
        // and a document that fails it is a 304 already (`http_firstwrite`,
        // then `http_size`).
        if matches!(
            line.early,
            Err(HeadError::Framing(framing::FramingError::FileTooLarge))
        ) {
            for note in notes.iter().filter(|note| note.of_body()) {
                trace::info(cx, format_args!("{note}"));
                if note == framing::Note::Simulate304 {
                    simulate_304(cx);
                }
            }
        }
        // A cookie is stored before its line is traced (`http_header`).
        if let Some(fin) = final_head
            && letter == Some(b's')
            && let Some(value) = strip_name(line.bytes, b"Set-Cookie:")
        {
            let proxied = cx.report_mut().used_proxy();
            let site = cookie_site(cookie_host, target, peer, proxied);
            cookies::set_by_server(cx, fin, value, &site)?;
        }
        // As is a host's HSTS, from a response over HTTPS (`http_header_s`).
        if let Some(fin) = final_head
            && letter == Some(b's')
            && let Some(value) = strip_name(line.bytes, b"Strict-Transport-Security:")
        {
            let value = value.strip_suffix(b"\n").unwrap_or(value);
            let value = value.strip_suffix(b"\r").unwrap_or(value);
            let secured = peer.scheme().over_tls();
            hsts::from_field(cx, fin, sts_seen, peer.name(), value, secured)?;
        }
        // And its alternative services (`http_header_a`).
        if let Some(fin) = final_head
            && letter == Some(b'a')
            && let Some(value) = strip_name(line.bytes, b"Alt-Svc:")
        {
            alt_svc::from_field(cx, fin, peer, over, value, peer.scheme().over_tls())?;
        }
        // And what RTSP reads of it (`Curl_rtsp_parseheader`).
        if line.kind == LineKind::Header
            && let Some(rtsp) = rtsp
        {
            Request::rtsp_header(cx, rtsp, peer, line.bytes, final_head)?;
        }
        let early = line.early.map_err(|e| head_failed(cx, &e));
        // What reading its transfer codings did, traced before the line, as
        // C reads them as it handles it (`http_header_t`).
        if let Some(tale) = line.codings {
            trace_transfer_encoding(cx, tale);
        }
        let origin = if *interim {
            HeaderOrigin::Interim
        } else {
            HeaderOrigin::Header
        };
        let kind = line.kind;
        let then = line.then;
        // The line that ends a final head is acted on first.
        let ends = kind == (LineKind::End { interim: false }) && early.is_ok() && then.is_ok();
        if !ends {
            trace::bytes(cx, DebugKind::HeaderIn, line.bytes);
        }
        // The upgrade was not taken: the connection speaks HTTP/1 on, which
        // is news to those waiting on it, whatever comes of the transfer
        // (`http_on_response`'s `conn_changed`).
        let refused = kind == (LineKind::End { interim: false })
            && cx.report_mut().response_code() != Some(101);
        if refused && self.upgrade.take().is_some() {
            cx.conn_changed();
        }
        match kind {
            LineKind::Status(status) => {
                *interim = (100..200).contains(&status.code);
                cx.report_mut().set_response(status.code, status.version);
                pipeline.status(cx, line.bytes, *interim)?;
            }
            LineKind::Header => {
                if let Some(fin) = final_head
                    && letter == Some(b'r')
                    && let Some(wait) = framing::retry_after(line.bytes, cx.unix_time())
                {
                    cx.report_mut().set_retry_after(fin, wait);
                }
                pipeline.header(cx, line.bytes, origin)?;
            }
            LineKind::End { .. } if ends => {
                // What the body comes to is known before the blank line is
                // delivered (`http_size`, then the last header), so the
                // header handler reads it there.
                // The line borrows the parser `body_start` reads: it is one
                // of the two the parser lets end a head
                // (`HeadError::BadTerminator`), named here without it.
                let blank: &'static [u8] = match line.bytes {
                    b"\r\n" => b"\r\n",
                    b"\n" => b"\n",
                    other => unreachable!("a head ends in CR LF or LF, not {other:?}"),
                };
                // A 101 to an upgrade switches the connection, its head
                // written first (`http_on_101_upgrade`): to HTTP/2, which
                // reads on in it, or to a WebSocket, whose frames follow.
                let switching = cx.report_mut().response_code() == Some(101);
                if switching && self.version == SentIn::Http11 {
                    // The upgrade's answer, taken up, is news to those
                    // waiting on the connection (`http_on_101_upgrade`'s
                    // `conn_changed`).
                    if self.upgrade.is_some() {
                        cx.conn_changed();
                    }
                    match self.upgrade {
                        Some(Upgrade::H2c(_)) => {
                            trace::bytes(cx, DebugKind::HeaderIn, blank);
                            self.base.pipeline.header(cx, blank, origin)?;
                            self.upgraded(cx, lease)?;
                            return Ok(rest);
                        }
                        Some(Upgrade::WebSocket) => {
                            trace::bytes(cx, DebugKind::HeaderIn, blank);
                            self.base.pipeline.header(cx, blank, origin)?;
                            self.unread = self.ws_upgraded(cx, lease, rest)?;
                            return Ok(&[]);
                        }
                        None => {}
                    }
                }
                let begun = match self.answered(cx, lease) {
                    Ok(()) => {
                        for note in notes.iter().filter(|note| note.of_body()) {
                            trace::info(cx, format_args!("{note}"));
                        }
                        self.body_start(cx)
                    }
                    failed => failed,
                };
                // Delivered whatever came of it.
                trace::bytes(cx, DebugKind::HeaderIn, blank);
                let written = self.base.pipeline.header(cx, blank, origin);
                begun.and(written)?;
            }
            LineKind::End { .. } => pipeline.header(cx, line.bytes, origin)?,
        }
        early?;
        then.map_err(|e| head_failed(cx, &e))?;
        if let Some((side, any, last)) = negotiated {
            let head = self.head.as_mut().expect("made at DO");
            head.meta_mut().negotiate_answered(side, any, last);
        }
        if kind == (LineKind::End { interim: true }) && cx.report_mut().response_code() == Some(100)
        {
            // The server is ready for the body (`http_exp100_got100`).
            self.release(cx);
        }
        if kind == (LineKind::End { interim: false }) {
            let abandoned = self.head().framing() == Some(Framing::Abandoned);
            if abandoned {
                // The request is over with its head: nothing more of it
                // goes (`http_firstwrite`'s `done`).
                if self.sending() {
                    self.outgoing = Sending::Done;
                }
                return Ok(&[]);
            }
            if matches!(self.stage, Stage::Done) && !rest.is_empty() && self.rtsp.is_none() {
                // Body where none is to come: the accountant judges it;
                // RTSP's filter first takes the RTP out of it.
                self.base.pipeline.body(cx, rest)?;
                return Ok(&[]);
            }
        }
        Ok(rest)
    }

    /// The final head ended: what it says of authentication, of the body
    /// still being sent, and of the time condition is acted on, before its
    /// blank line is delivered (`http_on_response`).
    fn answered<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        let code = cx.report_mut().response_code().unwrap_or(0);
        // A 101 that ended the head is final, but C leaves it before it
        // looks at what the response says of authentication
        // (`http_on_101_upgrade`).
        if code != 101 {
            // The token that went was taken (`http_check_auth_closure`).
            negotiate::responded(lease.get(), code);
        }
        if code >= 300 {
            self.send_error(cx)?;
        }
        // What is left of a body read again for the next request goes, to
        // be dropped (`http_handle_send_error`).
        if self.head().meta().rewinds() && self.unsent() {
            trace::info(cx, format_args!("Keep sending data to get tossed away"));
        }
        // A document the time condition ruled out ends the transfer as a
        // 304 would have (`http_firstwrite`). A 304 itself says the
        // condition was unmet by its code alone, as C's getinfo reads it
        // (`TransferReport::condition_unmet`).
        if self.head().meta().unmet() {
            simulate_304(cx);
        }
        Ok(())
    }

    /// A body held for a 100 goes now (`http_exp100_continue`).
    fn release<H: Host>(&mut self, cx: &mut StepCx<'_, H>) {
        let open = Reading {
            eos_read: false,
            announced: true,
            eos_sent: false,
        };
        match &mut self.outgoing {
            Sending::Head { then, .. } if *then == AfterHead::Continue => {
                *then = AfterHead::Body(open);
            }
            Sending::HeadSent | Sending::AwaitingContinue { .. } => {
                self.outgoing = Sending::Body(open);
            }
            _ => return,
        }
        state::trace_timer(cx, TimerKind::Proto, format_args!("cleared"));
    }

    /// An error response came before the body of a POST or PUT was all
    /// sent: it goes on if the application says so, and stops otherwise,
    /// the connection not used again (`http_handle_send_error`). A probe
    /// for a challenge, which has no body, and a request of another
    /// method send all of their head whatever came. On a connection that
    /// closes already only a 417's refusal is acted on.
    fn send_error<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        let head = self.head();
        let meta = head.meta();
        if !self.unsent()
            || head.probe()
            || (head.closes() && !meta.expect_refused())
            || meta.rewinds()
            || !matches!(self.method, Method::Post | Method::Upload)
        {
            return Ok(());
        }
        if meta.expect_refused() {
            // Made again without `Expect`, its body started over if any
            // went.
            if self.body_sent == 0 && matches!(self.outgoing, Sending::AwaitingContinue { .. }) {
                trace::info(
                    cx,
                    format_args!("Got HTTP failure 417 while waiting for a 100"),
                );
            } else {
                trace::info(cx, format_args!("Got HTTP failure 417 while sending data"));
                if self
                    .body
                    .as_ref()
                    .is_some_and(|b| b.upload().needs_rewind())
                {
                    needs_rewind(cx);
                    trace::info(cx, format_args!("Need to rewind upload for next request"));
                    self.head.as_mut().expect("made at DO").meta_mut().rewind();
                }
            }
            self.abort_sending(cx);
            return Ok(());
        }
        if cx.easy().options().http.keep_sending_on_error {
            trace::info(
                cx,
                format_args!("HTTP error before end of send, keep sending"),
            );
            self.release(cx);
        } else {
            trace::info(
                cx,
                format_args!("HTTP error before end of send, stop sending"),
            );
            self.closing = true;
            self.abort_sending(cx);
        }
        Ok(())
    }

    /// The final head ended: what it expects of the body (`http_size`).
    fn body_start<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        let head = self.head.as_ref().expect("made at DO");
        for named in head.meta().transfer_codings() {
            self.base
                .pipeline
                .add_transfer_decoder(decoder_for(cx, named)?)?;
        }
        if self.rtsp.is_some() {
            return self.rtsp_body_start(cx);
        }
        let framing = head.framing().expect("a final head decides its framing");
        let size = head.meta().size();
        let no_body = self.method == Method::Head;
        if size.is_some() {
            self.base.pipeline.announce_size(cx, size);
        }
        self.base.pipeline.expect(Expect {
            size,
            max: size,
            no_body,
            no_head: false,
            ignore: head.meta().ignore_body(),
        });
        self.stage = match framing {
            // Over HTTP/2 or 3, a body, if any, ends with the stream.
            Framing::Abandoned => Stage::Done,
            _ if self.wire.multiplexed() => Stage::Body(Body::Stream),
            Framing::None => Stage::Done,
            Framing::Length(_) => Stage::Body(Body::Length),
            Framing::Chunked => {
                let raw = cx.easy().options().http.raw;
                Stage::Body(Body::Chunked(ChunkDecoder::new(raw, head.lines())))
            }
            Framing::UntilClose => Stage::Body(Body::UntilClose),
        };
        Ok(())
    }

    /// Decode chunks from `input`; what is left, which is nothing unless
    /// the body ended.
    fn chunked_input<'i, H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        input: &'i [u8],
    ) -> Result<&'i [u8], ErrorKind> {
        let raw = cx.easy().options().http.raw;
        let read = self.chunks(cx, input, raw);
        // As C writes it all at once to the chain the chunked decoder is in
        // (`Curl_client_write`).
        deliver::client_write(cx, WriteType::BODY, input.len(), read);
        read.map(|()| &[][..])
    }

    /// `chunked_input`'s reading of the chunks in `input`.
    fn chunks<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        input: &[u8],
        raw: bool,
    ) -> Result<(), ErrorKind> {
        let Request {
            base: super::base::RequestBase { pipeline, .. },
            stage,
            ..
        } = self;
        let Stage::Body(Body::Chunked(decoder)) = stage else {
            unreachable!("reading chunks");
        };
        // Traced as it came, chunk lines, trailers and what follows the
        // last chunk with it, as C traces it before decoding; raw, it is
        // passed on as it came too, and the decoder only finds the end.
        pipeline.trace_raw(cx, input);
        // A write past the decoder that fails is its failure too
        // (`CHUNKE_PASSTHRU_ERROR`).
        let refused = |cx: &mut StepCx<'_, H>, e| {
            let why = format_args!("Failed reading the chunked-encoded stream");
            trace::fail(cx, e, why)
        };
        if raw {
            pipeline.decoded(cx, input).map_err(|e| refused(cx, e))?;
        }
        let mut piece = input;
        while !piece.is_empty() {
            let (used, event) = match decoder.feed(piece) {
                Ok(fed) => fed,
                Err(e) => {
                    if let ChunkError::BadEnd(b) = e {
                        write_trace(
                            cx,
                            format_args!("http_chunk error, expected 0x0a, seeing 0x{b}x"),
                        );
                    }
                    return Err(chunks_failed(cx, &e));
                }
            };
            match event {
                Some(ChunkEvent::Start(size)) => write_trace(
                    cx,
                    format_args!("http_chunked, chunk start of {size} bytes"),
                ),
                Some(ChunkEvent::Data { data, left }) => {
                    if !raw {
                        pipeline.decoded(cx, data).map_err(|e| refused(cx, e))?;
                    }
                    write_trace(
                        cx,
                        format_args!(
                            "http_chunked, write {} body bytes, {left} bytes in chunk remain",
                            data.len()
                        ),
                    );
                }
                Some(ChunkEvent::Trailer(line)) => {
                    let written = pipeline.header(cx, line, HeaderOrigin::Trailer);
                    if trace::traces(cx, Component::Write) {
                        write_trace_with(cx, &[b"wrote trailer '", line, b"'"]);
                    }
                    written.map_err(|e| refused(cx, e))?;
                }
                Some(ChunkEvent::Done) => {
                    write_trace(cx, format_args!("http_chunk, response complete"));
                    let left = piece.len() - used;
                    if left > 0 {
                        trace::info(cx, format_args!("Leftovers after chunking: {left} bytes"));
                    }
                    *stage = Stage::Done;
                    return Ok(());
                }
                None => {}
            }
            piece = &piece[used..];
        }
        Ok(())
    }

    /// Hand on held output, the WebSocket's connection lent if its frames
    /// are delivered.
    pub(crate) fn flush_output<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        if self.base.pipeline.decodes_websocket() {
            let conn = lease
                .get()
                .ws_lend()
                .expect("a WebSocket's connection speaks it");
            return cx.lending_ws(conn, |cx| self.base.pipeline.flush(cx));
        }
        self.base.pipeline.flush(cx)
    }

    /// The connection closed: the response must be whole
    /// (`CLIENTWRITE_EOS`, then `Curl_sendrecv`'s check).
    fn end<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        match &self.stage {
            Stage::Head => {
                let no_body = self.method == Method::Head;
                match self.head().meta().size() {
                    Some(size) if size > 0 && !no_body => Err(trace::fail(
                        cx,
                        ErrorKind::PartialFile,
                        format_args!("transfer closed with {size} bytes remaining to read"),
                    )),
                    _ => Ok(()),
                }
            }
            // With the WebSocket's connection lent.
            Stage::Body(Body::Length | Body::UntilClose | Body::Stream | Body::WebSocket) => {
                self.base.pipeline.end(cx)
            }
            Stage::Body(Body::Chunked(decoder)) => match decoder.finish() {
                Ok(()) => Ok(()),
                Err(e) => Err(chunks_failed(cx, &e)),
            },
            Stage::Done => Ok(()),
        }
    }

    /// The connection is not used again (C's `conn->bits.close`): the
    /// response's head says so (`Connection: close`, a body read until
    /// the connection closes), its body showed more than it should, or
    /// the request decided it (`streamclose`).
    fn closes(&self) -> bool {
        self.head().closes() || self.base.pipeline.body_closes() || self.closing
    }

    /// The request went out whole: on HTTP/1, all of the body its head
    /// announced, by `Content-Length` or chunked to its last chunk. One
    /// that stopped short leaves the server waiting for the rest, which
    /// it would read the next request as, so its connection is not used
    /// again. A stream ends on its own, its connection whole.
    /// Asked only as the request ends: until then a body still going is
    /// not one cut short.
    /// A net, which no path needs today: each that stops a body short
    /// closes the connection itself.
    fn framed_whole(&self) -> bool {
        !matches!(self.wire, Wire::H1) || matches!(self.outgoing, Sending::Done)
    }

    /// The connection hears the transfer is done with it
    /// (`Curl_conn_ev_data_done`): a stream still open goes
    /// (`http2_data_done`, `Curl_cf_ngtcp2_h3_stream_done`).
    pub(crate) fn data_done<H: Host>(&mut self, cx: &mut StepCx<'_, H>, lease: &mut ConnLease) {
        match self.wire {
            Wire::H1 => {}
            Wire::H2(_) => self.h2_done(cx, lease),
            Wire::H3(_) => self.h3_done(cx, lease),
        }
    }

    /// The request is over (`Curl_http_done`): a line still held is
    /// delivered, whatever came of it; a reply with nothing in it is an
    /// error, unless the request is to be made again; the connection is
    /// kept only if the response allows.
    pub(crate) fn done<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        result: Result<(), ErrorKind>,
        premature: bool,
        next: &AfterRequest,
        inherited: &mut Inherited,
    ) -> Result<(), ErrorKind> {
        // A receive reads no response to check (`rtsp_done`).
        let premature = premature || self.rtsp.as_ref().is_some_and(rtsp::Rtsp::receives);
        // What it learned of the versions is the transfer's.
        inherited.neg = self.neg;
        let Some(head) = self.head.as_ref() else {
            // The request was never made.
            return result;
        };
        // Whatever comes of the request, the next says HTTP/1.0 if a
        // response to it did.
        if head.saw_http10() {
            inherited.http10 = true;
        }
        let held = head.held();
        if !held.is_empty() {
            let mut line = Vec::new();
            line.try_extend_from_slice(held)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            trace::bytes(cx, DebugKind::HeaderIn, &line);
            let origin = if self.interim {
                HeaderOrigin::Interim
            } else {
                HeaderOrigin::Header
            };
            // C ignores what comes of it.
            let _ignored = self.base.pipeline.header(cx, &line, origin);
        }
        let head = self.head.as_ref().expect("made at DO");
        if let Some(seen) = head.last_version() {
            lease.get().saw_version(seen);
        }
        // Asked by the response, the connection closes, whatever it
        // multiplexes; any other reason is the stream's (`streamclose`).
        if self.head().meta().close() {
            lease.get().mark_close();
        }
        if self.closes() || !self.framed_whole() {
            lease.get().stream_close();
        }
        result?;
        // Of a request made again in HTTP/1.1 C says so too, here nothing
        // is (DIVERGENCE.md, "Bodies C cannot send again").
        if !premature
            && !matches!(next, AfterRequest::Retry(_))
            && !cx.easy().options().connect_only.reserves()
            && self.base.pipeline.got_nothing()
        {
            lease.get().stream_close();
            return Err(trace::fail(
                cx,
                ErrorKind::GotNothing,
                format_args!("Empty reply from server"),
            ));
        }
        self.rtsp_done(cx, lease)
    }
}

/// The next request is one a `code` redirect leads to, "Issue another
/// request" said (`Curl_http_follow`): a custom method asked only of the
/// first URL is dropped, and the method switches to GET where the code
/// and `CURLOPT_POSTREDIR` say (`follow_switch_get`). Whether it switched.
pub(crate) fn redirected<H: Host>(
    cx: &mut StepCx<'_, H>,
    code: u16,
    method: &mut Method,
    inherited: &mut Inherited,
) -> bool {
    let http = &cx.easy().options().http;
    let custom = http.custom.method.is_some();
    if http.follow == Follow::FirstOnly && custom && !inherited.ignore_custom {
        inherited.ignore_custom = true;
        trace::info(
            cx,
            format_args!("Drop custom request method for next request"),
        );
    }
    let http = &cx.easy().options().http;
    let switched = follow::switches_to_get(code, *method, http.post_redirect);
    if switched {
        switch_to_get(cx, code, method, inherited);
    }
    switched
}

/// The next request asks for a GET (`http_switch_to_get`): traced and the
/// custom method dropped only if the redirect's code is obeyed.
fn switch_to_get<H: Host>(
    cx: &mut StepCx<'_, H>,
    code: u16,
    method: &mut Method,
    inherited: &mut Inherited,
) {
    let http = &cx.easy().options().http;
    let custom = http.custom.method.as_deref();
    // Formatted before it is traced, as the debug handler may set the
    // custom method, and the next request uses what it sets.
    let said = if (custom.is_some() || *method != Method::Get) && http.follow == Follow::ObeyCode {
        inherited.ignore_custom = true;
        Some(trace::line(format_args!(
            "Switch to GET because of {code} response"
        )))
    } else if let Some(custom) = custom
        && http.follow != Follow::FirstOnly
    {
        Some(trace::line_with(&[
            b"Stick to ",
            custom,
            b" instead of GET",
        ]))
    } else {
        None
    };
    if let Some(said) = said {
        trace::info_line(cx, &said);
    }
    // A HEAD stays bodyless, as `CURLOPT_NOBODY` keeps it.
    if *method != Method::Head {
        *method = Method::Get;
    }
}

/// `n` zero bytes after what `out` holds.
pub(crate) fn zeros(out: &mut Vec<u8>, mut n: usize) -> Result<(), OutOfMemory> {
    const ZEROS: [u8; 4096] = [0; 4096];
    while n > 0 {
        let k = n.min(ZEROS.len());
        out.try_extend_from_slice(&ZEROS[..k])?;
        n -= k;
    }
    Ok(())
}

/// The trailers a chunked body ends with, each line with its CRLF: the
/// trailer handler's lines that read `Name: value` (`add_last_chunk`).
fn trailer_block<H: Host>(cx: &mut StepCx<'_, H>) -> Result<Vec<u8>, ErrorKind> {
    let mut block = Vec::new();
    let Some(handler) = cx.easy().options().callbacks.rare.trailer.clone() else {
        return Ok(block);
    };
    let mut lines = TrailerLines::default();
    if handler.trailers(&mut TransferCx::new(cx), &mut lines) == Trailers::Abort {
        return Err(trace::fail(
            cx,
            ErrorKind::AbortedByCallback,
            format_args!("operation aborted by trailing headers callback"),
        ));
    }
    for line in lines.lines().map_err(|_| ErrorKind::OutOfMemory)? {
        let colon = line.iter().position(|&b| b == b':');
        if colon.is_none_or(|at| line.get(at + 1) != Some(&b' ')) {
            trace::info(
                cx,
                format_args!("Malformatted trailing header, skipping trailer"),
            );
            continue;
        }
        block
            .try_extend_from_slice(line)
            .and_then(|()| block.try_extend_from_slice(b"\r\n"))
            .map_err(|_| ErrorKind::OutOfMemory)?;
    }
    Ok(block)
}

/// The body was read, and must be rewound for another request to send
/// it (`Curl_creader_needs_rewind`).
fn needs_rewind<H: Host>(cx: &mut StepCx<'_, H>) {
    trace::of(
        cx,
        Component::Read,
        format_args!("client reader needs rewind before next request"),
    );
}

/// A copy of `bytes`; out of memory fails the transfer.
/// Where a request goes, as its cookies see it.
fn cookie_site<'a>(
    custom_host: &'a Option<Vec<u8>>,
    target: &'a [u8],
    peer: &'a Peer,
    proxied: bool,
) -> cookies::Site<'a> {
    cookies::Site {
        host: custom_host.as_deref().unwrap_or(peer.name()),
        path: target.split(|&b| b == b'?').next().unwrap_or_default(),
        secured: peer.scheme().over_tls(),
        proxied,
    }
}

/// What follows `name` in a header line that starts with it, in any
/// case.
/// Stack a decoder for each of a `Content-Encoding`'s codings, in the
/// order given, to be undone last first (`Curl_build_unencoding_stack`):
/// none if they are not to be undone, and one that fails the body for a
/// coding nothing undoes.
fn content_codings<H: Host>(
    cx: &mut StepCx<'_, H>,
    pipeline: &mut Pipeline,
    list: &[u8],
) -> Result<(), ErrorKind> {
    for name in framing::coding_names(list) {
        write_trace_with(cx, &[b"looking for content decoder: ", name]);
        if cx.easy().options().http.raw_content {
            write_trace_with(cx, &[b"decoder not requested, ignored: ", name]);
            return Ok(());
        }
        let Some(room) = pipeline.content_room() else {
            return Err(trace::fail(
                cx,
                ErrorKind::BadContentEncoding,
                format_args!(
                    "Reject response exceeding limit of {MAX_CONTENT_CODINGS} content encodings"
                ),
            ));
        };
        let named = Named::of(name);
        let decoder = decoder_for(cx, named)?;
        let decoders = cx.easy().decoders();
        write_trace(
            cx,
            format_args!(
                "added content decoder {} -> 0",
                decoder_name(Some(named), &decoders)
            ),
        );
        room.add(decoder)?;
    }
    Ok(())
}

/// What reading a `Transfer-Encoding` list did with each name
/// (`Curl_build_unencoding_stack`).
fn trace_codings<H: Host>(cx: &mut StepCx<'_, H>, tale: CodingTale<'_>) {
    if !trace::traces(cx, Component::Write) {
        return;
    }
    let decoders = cx.easy().decoders();
    tale.retell(|step| match step {
        CodingStep::Looking(name) => {
            write_trace_with(cx, &[b"looking for transfer decoder: ", name]);
        }
        CodingStep::Ignored(name) => {
            write_trace_with(cx, &[b"decoder not requested, ignored: ", name]);
        }
        CodingStep::Duplicate => {
            write_trace(cx, format_args!("ignoring duplicate 'chunked' decoder"));
        }
        CodingStep::Added(named) => write_trace(
            cx,
            format_args!(
                "added transfer decoder {} -> 0",
                decoder_name(named, &decoders)
            ),
        ),
    });
}

/// What reading a `Transfer-Encoding` list did, and that only the close
/// ends the body if none so far is `chunked` (`http_header_t`).
fn trace_transfer_encoding<H: Host>(cx: &mut StepCx<'_, H>, tale: CodingTale<'_>) {
    trace_codings(cx, tale);
    if tale.leaves_unchunked() {
        let line = format_args!("HTTP/1.1 transfer-encoding without chunks");
        crate::multi::mstate::trace(cx, line);
    }
}

/// The name of the decoder C stacks for a coding, chunked for none: its
/// writer's, the error writer's for one the handle cannot undo.
fn decoder_name(named: Option<Named>, decoders: &Decoders) -> &'static str {
    match named {
        None => "chunked",
        Some(Named::Identity) => "identity",
        Some(Named::Coding(coding)) if decoders.maker(coding).is_some() => coding.name(),
        Some(Named::Coding(_) | Named::Unknown) => "ce-error",
    }
}

/// A decoder for a coding a response names: one passing the body by for
/// `identity`, one failing it for a coding the handle cannot undo.
fn decoder_for<H: Host>(cx: &StepCx<'_, H>, named: Named) -> Result<Box<dyn Decoder>, ErrorKind> {
    let oom = |_| ErrorKind::OutOfMemory;
    Ok(match named {
        Named::Identity => try_box(Identity).map_err(oom)?,
        Named::Coding(coding) => match cx.easy().decoders().maker(coding) {
            Some(make) => make()?,
            None => try_box(Unrecognized).map_err(oom)?,
        },
        Named::Unknown => try_box(Unrecognized).map_err(oom)?,
    })
}

fn strip_name<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    (line.len() >= name.len() && line[..name.len()].eq_ignore_ascii_case(name))
        .then(|| &line[name.len()..])
}

fn copied(bytes: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    let mut copy = Vec::new();
    copy.try_extend_from_slice(bytes)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    Ok(copy)
}

/// The document fails the time condition: the transfer reports what a 304
/// would have.
fn simulate_304<H: Host>(cx: &mut StepCx<'_, H>) {
    cx.report_mut().set_condition_unmet();
    if let Some(version) = cx.report_mut().response_version() {
        cx.report_mut().set_response(304, version);
    }
}

/// Why the head is refused, said as C says it.
fn head_failed<H: Host>(cx: &mut StepCx<'_, H>, e: &HeadError) -> ErrorKind {
    if !e.says() {
        return e.kind();
    }
    if let HeadError::Framing(framing) = e
        && let Some(parts) = framing.naming()
    {
        return trace::fail_with(cx, e.kind(), &parts);
    }
    trace::fail(cx, e.kind(), format_args!("{e}"))
}

/// The version a request goes in, `wanted` the application's: its
/// session's, on a stream; else HTTP/1.0 after a response in it to the
/// transfer, or on a connection whose last response was in it
/// (`http_may_use_1_1`).
fn version(
    wanted: HttpVersion,
    after_http10: bool,
    seen: Option<ResponseVersion>,
    wire: &Wire,
) -> SentIn {
    if let Wire::H2(_) = wire {
        SentIn::Http2
    } else if let Wire::H3(_) = wire {
        SentIn::Http3
    } else if after_http10 || seen == Some(ResponseVersion::Http10) || wanted == HttpVersion::Http10
    {
        SentIn::Http10
    } else {
        SentIn::Http11
    }
}

/// Why the chunks are refused: the reason, then the chunked writer's
/// summary (`cw_chunked_write`).
fn chunks_failed<H: Host>(cx: &mut StepCx<'_, H>, e: &ChunkError) -> ErrorKind {
    if *e == ChunkError::OutOfMemory {
        return e.kind();
    }
    if let Some(reason) = e.reason() {
        trace::fail(cx, e.kind(), format_args!("{reason}"));
    }
    trace::fail(cx, e.kind(), format_args!("{e}"))
}

#[cfg(test)]
mod suite;
#[cfg(test)]
mod tests;

/// A line of the write trace (`CURL_TRC_WRITE`).
fn write_trace<H: Host>(cx: &mut StepCx<'_, H>, args: std::fmt::Arguments<'_>) {
    trace::of(cx, Component::Write, args);
}

/// `write_trace` with a line made of `parts`, which need not be text.
fn write_trace_with<H: Host>(cx: &mut StepCx<'_, H>, parts: &[&[u8]]) {
    trace::of_with(cx, Component::Write, parts);
}

/// A copy of the application's `CURLOPT_COOKIE`, for one request.
fn copied_cookie(send: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    let mut copy = Vec::new();
    copy.try_extend_from_slice(send)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    Ok(copy)
}
