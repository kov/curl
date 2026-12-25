//! A transfer's states and the steps between them (`multi_runsingle`).
//!
//! The variants hold what is valid in them: a connection lease exists from
//! the moment a transfer has a connection until `Done` gives it back, and
//! only `Done` gives it back.

use std::fmt;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryArc, TryVec};

use crate::conn::chain::{Chain, Head, SetupPoint};
use crate::conn::io::{Closer, Events, Remote, ResolveFailure, SocketKey};
use crate::conn::layer::{LayerAnswer, LayerCx, LayerQuery};
use crate::conn::line::LineConn;
use crate::conn::pool;
use crate::conn::proxy::{self, Refused};
use crate::conn::shutdown::ConnSettings;
use crate::conn::{
    Acquired, Addresses, Answer, Asked, BadEntry, BadVia, Conn, ConnLease, ConnSlot, ConnectError,
    ConnectMachine, Connected, Dial, DriveOptions, Drove, Finish, Found, Full, Home, Limit,
    ListEntry, Made, NetRoute, Peer, Pool, PoolNote, PreProxy, Progress, ProxyCreds, ProxyRoute,
    Released, ReuseRules, Route, Unresolved, WaitReason, parse_entry, queries,
};
use crate::deliver::{Directions, Pause, PauseRequest, Pipeline, RecvPause};
use crate::easy::Easy;
use crate::error::{ErrorKind, UrlErrorKind, url_error};
use crate::options::{Flow, Method, Options, ProxyType, ResolveList};
use crate::progress::rate::{RateLimits, Verdict, Way};
use crate::progress::{self, Speedometer};
use crate::share::Kind;

mod connecting;
pub(crate) use connecting::*;
mod cx;
pub(crate) use cx::*;
mod h2tunnel;
mod h3tunnel;
use h3tunnel::Tunnels;
mod haproxy;
mod https;
mod leg;
pub(crate) use leg::*;
mod names;
pub(crate) use names::{async_gone, async_kept, async_shut};
mod quictunnel;
pub(crate) mod side;
pub(crate) use side::{Shaken, SideSetup};
mod socks;
pub(crate) mod tls;
mod tunnel;
use crate::components::Component;
use crate::conn::asyncs::Holder;
use crate::proto::http::negotiate::Wants as AuthWants;
use crate::proto::http1::follow;
use crate::proto::http1::follow::Inherited;
use crate::proto::{Before, Connect, DoPhase, DoStep, ProtoState, ProtoStep, Unconnected, Waiting};
use crate::report::{Ends, Starts, Timer, TransferReport};
use crate::text::Text;
use crate::time::{Instant, TimeLimit};
use crate::tls::{TlsNative, TlsWait, Watch};
use crate::trace::{self, Ip};
use crate::upload::{self, Readers};
use crate::url::{self, GetOptions, ParseOptions, Part, SetOptions, Url};
use crate::version::Protocol;

use super::cx::{DriveCx, EngineRest, EventCx, TransferCalls, TransferCx};
use super::mstate::{self, MState};
use super::pending::PendingQueue;
use super::sched::RowSet;
use super::sockets::{Pollset, Wants};
use super::timers::{Deadlines, Phase, TimeLeft, TimeLimits, TimerKind, wait_ms};
use super::{Census, Host, Life, PushFields, PushOffer, Pushed, Rows, Slots, TransferId};
use tls::TlsSide;

/// The longest host name a URL may name (`MAX_URL_LEN`).
const MAX_HOST: usize = 0xffff;

/// What came of a push offered to the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offered {
    /// Taken: this transfer has it.
    Added(TransferId),
    /// Refused (`CURL_PUSH_DENY`), or taken but not added.
    Denied,
    /// Refused, the parent to fail (`CURL_PUSH_ERROROUT`).
    Failed,
}

/// A transfer from `add` to `remove`.
#[derive(Debug)]
pub(crate) struct Run {
    pub(crate) state: TransferState,
    pub(crate) deadlines: Deadlines,
    /// The URL the request under way asked for, read back whole,
    /// credentials and all, without the application's port (C's
    /// `state.url`): a retry asks for it again.
    url: Vec<u8>,
    /// Requests made again on a fresh connection, their reused one having
    /// died (`state.retrycount`).
    retries: u8,
    /// Where the first request went (`state.initial_origin`): what the
    /// application said for it goes nowhere else.
    first: crate::auth::gate::FirstOrigin,
    /// Who asked for it: a transfer a server pushed is never retried
    /// (`set.never_retry`).
    asked: AskedBy,
    /// The method, which a redirect may have turned into a GET
    /// (`state.httpreq`).
    method: Method,
    /// What the requests followed so far change for the next.
    course: Course,
    /// What HTTP's next request takes from the ones before it, kept for
    /// HTTP and not read here.
    http: Inherited,
    /// It has run its first step, and is neither done nor gone
    /// (`state.really_alive`).
    pub(crate) alive: bool,
    /// Its URL is a pattern, as its options said as its last request
    /// started (`state.wildcardmatch`).
    wildcard_match: bool,
    /// The wildcard download, from its first request on: kept here
    /// between its requests, and lent to each (`data->wildcard`).
    wildcard: Option<Box<crate::proto::ftp::Wildcard>>,
}

impl Run {
    /// Take the transfer out of the multi before it completed
    /// (`TransferState::abandon`).
    pub(crate) fn abandon<H: Host>(self, cx: &mut StepCx<'_, H>, how: super::Removal) {
        let Run {
            state, mut http, ..
        } = self;
        state.abandon(cx, &mut http, how);
    }

    pub(crate) fn new() -> Run {
        Run {
            state: TransferState::Init,
            deadlines: Deadlines::new(),
            url: Vec::new(),
            retries: 0,
            first: crate::auth::gate::FirstOrigin::fresh(),
            asked: AskedBy::Application,
            method: Method::Get,
            course: Course::START,
            http: Inherited::new(crate::options::HttpVersion::Any),
            alive: false,
            wildcard_match: false,
            wildcard: None,
        }
    }
}

/// Who asked for a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AskedBy {
    /// The application, adding it.
    Application,
    /// A server, by a push the application took: nothing it did asked
    /// for it, so it is never made again (`set.never_retry`).
    Push,
}

/// The protocol is connected: the request is made in the next pass,
/// which checks the time left first (`mstate_process_protoconnect`).
fn enter_do(x: Attached) -> (TransferState, Wake) {
    (TransferState::Do(x), Wake::Again)
}

/// The request is made: about to send, or sent already with no body.
fn enter_did(x: Attached) -> (TransferState, Wake) {
    (TransferState::Did(x), Wake::Again)
}

/// The application's pre-request handler told of the connection a
/// request is about to be made over: an abort fails the transfer
/// (`mstate_process_do`'s `fprereq`). A new connection that logs in as it
/// is set up is told of before the login, so that no password goes to an
/// address the application refuses; C tells of it after
/// (curl/curl#24378, DIVERGENCE.md).
fn prereq<H: Host>(cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
    let ends = cx.easy().report().primary().cloned();
    prereq_of(cx, ends.as_ref())
}

/// The same, of a connection between `ends`, which is not up yet.
fn prereq_of<H: Host>(cx: &mut StepCx<'_, H>, ends: Option<&Ends>) -> Result<(), ErrorKind> {
    let options = cx.easy().options();
    let Some(handler) = options.sockets.prereq.clone() else {
        return Ok(());
    };
    match handler.prereq(&mut TransferCx::new(cx), ends) {
        Ok(()) => Ok(()),
        Err(super::Abort) => {
            let why = format_args!("operation aborted by pre-request callback");
            Err(trace::fail(cx, ErrorKind::AbortedByCallback, why))
        }
    }
}

/// What the requests followed so far change for the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Course {
    /// `Options::port` no longer applies: a redirect led to an absolute
    /// URL (`state.allow_port` cleared).
    port_dropped: bool,
    /// A `Location:` was followed, so each request from here on is
    /// limited to the redirect protocols (`state.this_is_a_follow`).
    followed: bool,
}

impl Course {
    const START: Course = Course {
        port_dropped: false,
        followed: false,
    };

    fn allows_port(self) -> bool {
        !self.port_dropped
    }

    fn drop_port(&mut self) {
        self.port_dropped = true;
    }

    fn followed(self) -> bool {
        self.followed
    }

    fn follow(&mut self) {
        self.followed = true;
    }
}

/// The most times a request is made again on a fresh connection
/// (`CONN_MAX_RETRIES`).
const MAX_RETRIES: u8 = 5;

/// What follows a request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AfterRequest {
    /// The transfer is over.
    Complete,
    /// The transfer is over without a request made: the wildcard
    /// download it is had no more to get. Its end is no DONE
    /// (`mstate_process_do`'s skip to COMPLETED).
    Nothing,
    /// The same URL is asked for again on a fresh connection, the reused
    /// one having died (C's `FOLLOW_RETRY`). Its protocol's end is told
    /// what the request came to: a request not sent leaves the protocol no
    /// answer to await.
    Retry(Result<(), ErrorKind>),
    /// The response's `Location:`, as the server gave it, is followed
    /// (C's `FOLLOW_REDIR`); `code` is the response's. A `reload` asks
    /// for the same URL again, to answer a challenge or drop `Expect:`:
    /// counted as a redirect, as C counts it, but no redirect for what
    /// the next request may reach (`this_is_a_follow`).
    Follow {
        location: Vec<u8>,
        code: u16,
        reload: bool,
    },
    /// The transfer is over; where the response's `Location:`, as the
    /// server gave it, would have led is kept for the application (C's
    /// `FOLLOW_FAKE`).
    Unfollowed(Vec<u8>),
}

#[derive(Debug)]
pub(crate) enum TransferState {
    /// Added, not yet run.
    Init,
    /// Waiting for room for a connection under the multi's limits (C's
    /// PENDING): not run until a connection is given back or its time
    /// is up. The plan it looks again with is in the multi's queue of
    /// those waiting, which holds one for each transfer in this state.
    Pending,
    /// Let to look for a connection again (C's CONNECT, from PENDING).
    Setup,
    /// Holding a connection being set up (C's CONNECTING).
    Connecting(Connecting),
    /// Holding a connection set up as far as FTP's filter, which logs in
    /// over it before it is up (C's CONNECTING, `cf_ftp_connect`).
    LoggingIn(LoggingIn),
    /// Holding a connection, the protocol to connect over it (C's
    /// PROTOCONNECT).
    ProtoConnect(Attached),
    /// The protocol's connect under way, waiting for what it waits for
    /// (PROTOCONNECTING).
    ProtoConnecting(Attached),
    /// Making its request (DO).
    Do(Attached),
    /// Making its request, a piece of it made already
    /// (`DoStep::Piece`): all one call of C's `mstate_process_do`, so no pass
    /// of its loop starts between pieces, nor does DO begin again.
    DoResumed(Attached),
    /// The first half of its request under way, waiting (DOING).
    Doing(Attached),
    /// The second half of its request under way, waiting (DOING_MORE).
    DoingMore(Attached),
    /// The request is made (DID).
    Did(Attached),
    /// The request and response under way (PERFORMING).
    Exchanging(Attached),
    /// Exchanging, but over a speed limit: nothing moves, and nothing is
    /// waited for on the sockets, until the limit's timer says
    /// (RATELIMITING).
    RateLimiting(Attached),
    /// The exchange is over, what it gave the application yet to be all
    /// handed on, which waits while receiving is paused (FINISH).
    Finish(Finishing),
    /// To be made again, for the reason given, if it can be (RETRY).
    Retry(Attached, RetryCause),
    /// The request is over, its end to run at the next step, which gives
    /// the connection back: well (DONE), with another to follow (FOLLOW),
    /// or failed (FAILED).
    Done(Done),
    /// Failed without a connection (FAILED).
    Failed(ErrorKind),
    /// Over; its message is read or not. Terminal until removed.
    Completed(Completed),
}

/// What a request needs to set up its connection.
#[derive(Debug)]
pub(crate) struct Plan {
    proto: ProtoState,
    /// What the connection must be, decided once for the leg. Its origin
    /// is the proxy, for one the request goes to whole.
    route: NetRoute,
    /// How the first attempt dials it, which its setup takes over.
    dial: Dial,
}

/// Who the request is for (C's `conn->origin`), shared with the
/// connection's route.
pub(crate) type Origin = TryArc<Peer>;

/// A request holding its connection.
#[derive(Debug)]
pub(crate) struct Attached {
    lease: ConnLease,
    proto: ProtoState,
    /// The host connected to; none without a network.
    origin: Option<Origin>,
    /// Whether the application's pre-request handler heard of it.
    prereq: Prereq,
}

/// Whether the application's pre-request handler heard of the connection a
/// request is about to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Prereq {
    /// It is told as the request is made.
    Owed,
    /// It was, before a login was sent over the connection.
    Told,
}

/// A request whose exchange is over, and what follows it once its output
/// is handed on.
#[derive(Debug)]
pub(crate) struct Finishing {
    x: Attached,
    reached: Reached,
    next: AfterRequest,
}

/// Why a request is to be made again (what C's RETRY is entered with).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryCause {
    /// Its exchange ended with nothing received.
    Empty,
    /// A receive failed, perhaps over a reused connection that closed as
    /// it was reused.
    Received,
    /// Its request could not be sent over a reused connection.
    Sent,
    /// Its stream said HTTP/1.1 is required.
    Http11,
}

impl RetryCause {
    /// The exchange that came to this was over.
    fn ended(self) -> bool {
        self == RetryCause::Empty
    }

    /// What its protocol's end is told of the request.
    fn end(self) -> Result<(), ErrorKind> {
        match self {
            RetryCause::Sent => Err(ErrorKind::SendError),
            RetryCause::Empty | RetryCause::Received | RetryCause::Http11 => Ok(()),
        }
    }

    /// What the state it was found in came to, as C says it entering
    /// RETRY: DO's failure is not said.
    fn result(self) -> Result<(), ErrorKind> {
        match self {
            RetryCause::Empty | RetryCause::Sent => Ok(()),
            RetryCause::Received => Err(ErrorKind::RecvError),
            RetryCause::Http11 => Err(ErrorKind::Http2Stream),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Done {
    lease: ConnLease,
    /// The protocol, to say its last of the request; none if it never
    /// connected over the connection.
    proto: Option<ProtoState>,
    /// What the end of one that never did comes to.
    unconnected: Unconnected,
    result: Result<(), ErrorKind>,
    reached: Reached,
    /// The host connected to, if any, as a connection kept names it.
    origin: Option<Origin>,
    next: AfterRequest,
    /// The race its setup ran, if it failed racing: its attempt out of
    /// the lease goes with the lease's.
    race: Option<Box<Race>>,
    /// The resolves its setup went on beside, if it failed with any going
    /// on: let go of with the setup's attempts.
    names: crate::conn::SetupNames,
    /// The resolve of the origin's HTTPS record, if its setup failed with
    /// one going on: let go of as its record is told the transfer is done
    /// (`Curl_async_shutdown`).
    record: Option<Box<connecting::RecordLookup>>,
    /// How far its end is.
    ending: Ending,
}

/// How far a request's end (`multi_done`) is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    /// Not begun.
    Ahead,
    /// Begun, its protocol's `done` awaiting the last answer, which C
    /// reads blocking (`imap_block_statemach`): the transfer waits in
    /// the state its end began in for what the protocol waits for.
    /// Whether the end was a premature one as asked goes with it.
    Waiting { premature: bool },
    /// Begun, and the protocol's wait given up, the transfer failed or
    /// taken out of the multi meanwhile: its connection, left within an
    /// answer, closes, the end premature.
    Cut,
}

impl Done {
    /// The end of a request whose connection was never made, its setup
    /// `c` failed with `result` or given up: what is left of the setup
    /// goes with the request's end.
    fn unmade(c: Connecting, result: Result<(), ErrorKind>) -> Done {
        Done {
            record: c.record_lookup,
            unconnected: match c.lease.holding().and_then(ConnSlot::line) {
                Some(LineConn::Ftp(pc)) => Unconnected::FtpLogin(pc.state()),
                _ => c.proto.unconnected(),
            },
            lease: c.lease,
            proto: None,
            result,
            reached: Reached::Short,
            origin: Some(c.route.origin),
            next: AfterRequest::Complete,
            race: c.race,
            names: c.names,
            ending: Ending::Ahead,
        }
    }

    /// What its protocol's end is told it came to.
    fn told(&self) -> Result<(), ErrorKind> {
        match self.next {
            AfterRequest::Retry(told) => self.result.and(told),
            _ => self.result,
        }
    }

    /// The request's result once its protocol's DONE came to `done`: the
    /// request's own failure stands over DONE's (`multi_done`'s callers:
    /// `if(!result) result = rc`), and one that goes on lets DONE's go.
    fn done_with(&self, done: Result<(), ErrorKind>) -> Result<(), ErrorKind> {
        if self.goes_on() {
            return Ok(());
        }
        self.result.and(done)
    }

    /// Another request follows this one, whatever its end comes to
    /// (`(void)multi_done`).
    fn goes_on(&self) -> bool {
        self.result.is_ok()
            && matches!(
                self.next,
                AfterRequest::Retry(_) | AfterRequest::Follow { .. }
            )
    }

    /// Its protocol's last answer is awaited.
    fn waits(&self) -> bool {
        matches!(self.ending, Ending::Waiting { .. })
    }

    /// The next request is to send the body again: a retry always rewinds
    /// it (`Curl_retry_request`), a request the response asks for as the
    /// protocol decided (`Curl_creader_will_rewind`).
    fn rewinding(&self) -> bool {
        matches!(self.next, AfterRequest::Retry(_))
            || self.proto.as_ref().is_some_and(ProtoState::rewinds_upload)
    }
}

#[derive(Debug)]
/// Whether its message is read is the multi's to know (`Tally`).
pub(crate) struct Completed {
    pub(crate) outcome: Result<(), ErrorKind>,
}

/// Whether to step a transfer again in the same pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wake {
    Again,
    Idle,
}

impl TransferState {
    /// Whether the transfer holds a connection lease.
    pub(crate) fn holds_lease(&self) -> bool {
        self.lease().is_some()
    }

    /// The connection's setup, while the transfer holds one being set up,
    /// FTP's login over it among it.
    fn setup(&self) -> Option<&Connecting> {
        match self {
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                Some(c)
            }
            _ => None,
        }
    }

    /// The same, to change.
    pub(super) fn setup_mut(&mut self) -> Option<&mut Connecting> {
        match self {
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                Some(c)
            }
            _ => None,
        }
    }

    /// The lease the transfer holds, if it holds one.
    pub(crate) fn lease(&self) -> Option<&ConnLease> {
        match self {
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                Some(&c.lease)
            }
            TransferState::Done(d) => Some(&d.lease),
            _ => self.attached().map(|a| &a.lease),
        }
    }

    /// The TLS library's objects of the origin's connection the transfer
    /// holds, while it holds one: through its request's end, its last
    /// progress pass among it, until `release` lets the connection go, as
    /// C's `multi_done` detaches it only then.
    /// A key's connection is reached through `pool`; without it, or
    /// while another transfer's step has it out, it has none.
    /// A setup headed by the HTTPS connect filter has none until it is
    /// up, as C's filter has no chain below it until then.
    pub(crate) fn tls_native<'a>(&'a self, pool: Option<&'a Pool>) -> Option<TlsNative<'a>> {
        self.tls_watch(pool)?.get()
    }

    /// The watch of those objects, as `tls_native` reaches them.
    pub(crate) fn tls_watch<'a>(&'a self, pool: Option<&'a Pool>) -> Option<&'a Watch> {
        if let Some(c) = self.setup() {
            if c.https.is_some() {
                return None;
            }
            return native_of(c.query(LayerQuery::TlsNative));
        }
        let lease = self.lease()?;
        let slot = match pool {
            Some(pool) => pool.slot_of(lease)?,
            // Without the pool, a key in its place cannot be reached.
            None => lease.holding()?,
        };
        native_of(slot.query(LayerQuery::TlsNative))
    }

    /// The connection the transfer holds, wherever it is, if it is not
    /// out with another transfer's step.
    fn slot<'a>(&'a self, pool: &'a Pool) -> Option<&'a ConnSlot> {
        pool.slot_of(self.lease()?)
    }

    /// What the origin's TLS session waits for on the socket, if it
    /// waits.
    fn tls_waits(&self, pool: &Pool) -> Option<TlsWait> {
        self.waits(LayerQuery::TlsWaits, pool)
    }

    /// What an HTTPS proxy's TLS session waits for on the socket, if it
    /// waits, and whether the tunnel through it is made, whose filter,
    /// connected, asks it again (`cf_h1_proxy_adjust_pollset`).
    fn proxy_tls_waits(&self, pool: &Pool) -> Option<(TlsWait, bool)> {
        let waits = self.waits(LayerQuery::ProxyTlsWaits, pool)?;
        let tunneled = match self {
            TransferState::Connecting(c) => {
                matches!(c.lead().map(ConnectMachine::reached), Some(SetupPoint::Dialed(m, _)) if m.tunnel.is_some())
            }
            // It logs in through it, made.
            TransferState::LoggingIn(l) => {
                l.setup.route.proxy.as_ref().is_some_and(|p| p.tunnels())
            }
            state => state
                .slot(pool)
                .and_then(ConnSlot::open)
                .is_some_and(Conn::tunnels),
        };
        Some((waits, tunneled))
    }

    /// Whether the transfer's connection goes through a tunnel that is a
    /// stream of an HTTP/2 session with its proxy, made or being made
    /// (`[H2-PROXY]`).
    fn tunnels_h2(&self, pool: &Pool) -> bool {
        let answer = match self {
            TransferState::Done(_) => None,
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                if matches!(
                    c.lead_handshake(),
                    Some(connecting::Handshake::H2Connect(_))
                ) {
                    return true;
                }
                c.query(LayerQuery::Tunnel)
            }
            state => state
                .slot(pool)
                .and_then(|slot| slot.query(LayerQuery::Tunnel)),
        };
        answer == Some(LayerAnswer::Tunnel(Component::H2Proxy))
    }

    /// What the TLS session `q` asks of waits for, if it waits.
    fn waits(&self, q: LayerQuery, pool: &Pool) -> Option<TlsWait> {
        let answer = match self {
            TransferState::Done(_) => None,
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                c.query(q)
            }
            state => state.slot(pool)?.query(q),
        };
        match answer? {
            LayerAnswer::TlsWaits(TlsWait::Nothing) => None,
            LayerAnswer::TlsWaits(waits) => Some(waits),
            LayerAnswer::TlsNative(_)
            | LayerAnswer::Alpn(..)
            | LayerAnswer::TlsDeferred
            | LayerAnswer::Tunnel(_)
            | LayerAnswer::Failure(_)
            | LayerAnswer::Spent
            | LayerAnswer::Maintained => {
                unreachable!("an answer of another question")
            }
        }
    }

    /// The lease the transfer holds, if it holds one.
    fn lease_mut(&mut self) -> Option<&mut ConnLease> {
        match self {
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                Some(&mut c.lease)
            }
            TransferState::Done(d) => Some(&mut d.lease),
            _ => self.attached_mut().map(|a| &mut a.lease),
        }
    }

    /// Its HTTP request out of its box, for the step of another transfer
    /// on its connection to hand it what the connection brought
    /// (`StepCx::lend_sibling`); none if it holds no connection or speaks
    /// no HTTP over it. Lent, it reads as out of its slot (`Seat`).
    pub(super) fn lend_http(&mut self) -> Option<Box<crate::proto::http::Request>> {
        match self.attached_mut() {
            Some(Attached {
                proto: ProtoState::Http(request),
                ..
            }) => Some(request.lend()),
            _ => None,
        }
    }

    /// The state, out to be worked on or ended: `Init` stands in its
    /// place, which nothing reads, until the next is put there.
    fn take(&mut self) -> TransferState {
        std::mem::replace(self, TransferState::Init)
    }

    /// The request `lend_http` took, back where it was.
    pub(super) fn give_back_http(&mut self, request: Box<crate::proto::http::Request>) {
        match self.attached_mut() {
            Some(Attached {
                proto: ProtoState::Http(lent),
                ..
            }) => lent.give_back(request),
            _ => unreachable!("a request lent goes back to the state it was lent from"),
        }
    }

    /// Whether its HTTP request is lent to a sibling's step.
    pub(super) fn lent(&self) -> bool {
        matches!(
            self.attached(),
            Some(Attached {
                proto: ProtoState::Http(request),
                ..
            }) if request.is_lent()
        )
    }

    fn attached(&self) -> Option<&Attached> {
        match self {
            TransferState::ProtoConnect(x)
            | TransferState::ProtoConnecting(x)
            | TransferState::Do(x)
            | TransferState::DoResumed(x)
            | TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Did(x)
            | TransferState::Exchanging(x)
            | TransferState::RateLimiting(x)
            | TransferState::Finish(Finishing { x, .. })
            | TransferState::Retry(x, _) => Some(x),
            _ => None,
        }
    }

    fn attached_mut(&mut self) -> Option<&mut Attached> {
        match self {
            TransferState::ProtoConnect(x)
            | TransferState::ProtoConnecting(x)
            | TransferState::Do(x)
            | TransferState::DoResumed(x)
            | TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Did(x)
            | TransferState::Exchanging(x)
            | TransferState::RateLimiting(x)
            | TransferState::Finish(Finishing { x, .. })
            | TransferState::Retry(x, _) => Some(x),
            _ => None,
        }
    }

    /// Tell the request its transfer's receiving was paused or unpaused
    /// (`Curl_conn_ev_data_pause`): an HTTP/2 stream's window is set for
    /// it at once, the connection out of its place meanwhile, unless
    /// another transfer's step has it out; then the stream's next read
    /// sets it.
    pub(crate) fn data_pause<H: Host>(&mut self, cx: &mut StepCx<'_, H>, paused: bool) {
        let Some(Attached {
            proto: ProtoState::Http(req),
            lease,
            ..
        }) = self.attached_mut()
        else {
            return;
        };
        if !req.h2_paused(paused) || cx.rest.caches.pool.slot_of(lease).is_none() {
            return;
        }
        cx.rest.caches.pool.check_out(lease);
        req.h2_data_pause(cx, lease, paused);
        cx.rest.caches.pool.check_in(lease);
    }

    /// Tell the request's server the priority its transfer asks now
    /// (`Curl_conn_ev_prio_changed`), at once, unless another transfer's
    /// step has the connection out; then the stream tells it as the
    /// transfer next runs, which this sees to.
    pub(crate) fn tell_priority<H: Host>(&mut self, cx: &mut StepCx<'_, H>) {
        let Some(Attached {
            proto: ProtoState::Http(req),
            lease,
            ..
        }) = self.attached_mut()
        else {
            return;
        };
        if !req.tells_priority() {
            return;
        }
        if cx.rest.caches.pool.slot_of(lease).is_none() {
            cx.mark_dirty();
            return;
        }
        cx.rest.caches.pool.check_out(lease);
        req.tell_priority(cx, lease);
        cx.rest.caches.pool.check_in(lease);
    }

    /// Whether the request under way holds output for the application.
    #[cfg(debug_assertions)]
    pub(crate) fn holds_output(&self) -> bool {
        self.attached().is_some_and(|x| x.proto.holds_output())
    }

    /// Whether its request's end waits for its protocol's last answer.
    #[cfg(debug_assertions)]
    pub(crate) fn awaits_end(&self) -> bool {
        matches!(self, TransferState::Done(d) if d.waits())
    }

    pub(crate) fn is_completed(&self) -> bool {
        matches!(self, TransferState::Completed(_))
    }

    /// The ways the transfer's request moves bytes, which its pause is
    /// judged against: none until the request is made, nor once it is
    /// over (`xfer_setup`, `Curl_req_stop_send_recv`).
    pub(crate) fn directions(&self, options: &Options) -> Directions {
        match self {
            TransferState::Did(x)
            | TransferState::Exchanging(x)
            | TransferState::RateLimiting(x) => x.proto.directions(options),
            _ => Directions::default(),
        }
    }

    /// When the protocol wants to look again whatever its socket says,
    /// and the timer that wakes it: HTTP's wait for a 100, or a line
    /// protocol's DONE as it awaits its answer, whose wake C has no timer
    /// for (it blocks), so it is the server's time to answer's.
    pub(crate) fn due(&self) -> Option<(TimerKind, Instant)> {
        match self {
            // As the setup connects, only FTP's login has a time of its
            // own: the shutdown's after `CCC`.
            TransferState::LoggingIn(l) => {
                let proto = &l.setup.proto;
                proto.due().map(|at| (proto.due_timer(), at))
            }
            TransferState::ProtoConnecting(x)
            | TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Did(x)
            | TransferState::Exchanging(x)
            | TransferState::RateLimiting(x) => x.proto.due().map(|at| (x.proto.due_timer(), at)),
            TransferState::Done(d) if d.waits() => d
                .proto
                .as_ref()
                .and_then(ProtoState::due)
                .map(|at| (TimerKind::ServerResponse, at)),
            _ => None,
        }
    }

    /// The transfer fails with `err`, to FAILED, which ends its request
    /// (`multistate_error`). One already failed or completed keeps its
    /// result, as does a request whose end has begun: a protocol's wait
    /// within it is given up.
    pub(crate) fn fail(self, err: ErrorKind) -> TransferState {
        match self {
            TransferState::Init | TransferState::Pending | TransferState::Setup => {
                TransferState::Failed(err)
            }
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                TransferState::Done(Done::unmade(c, Err(err)))
            }
            TransferState::ProtoConnect(x)
            | TransferState::ProtoConnecting(x)
            | TransferState::Do(x)
            | TransferState::DoResumed(x)
            | TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Did(x)
            | TransferState::Exchanging(x)
            | TransferState::RateLimiting(x)
            | TransferState::Finish(Finishing { x, .. })
            | TransferState::Retry(x, _) => TransferState::Done(x.done(Err(err), Reached::Short)),
            TransferState::Done(mut d) => {
                if d.waits() {
                    d.lease.get().mark_close();
                    d.ending = Ending::Cut;
                }
                if d.result.is_ok() {
                    d.result = Err(err);
                }
                TransferState::Done(d)
            }
            s @ (TransferState::Failed(_) | TransferState::Completed(_)) => s,
        }
    }

    /// The transfer's connection, if it is past DO, is in no known state,
    /// whatever its scheme: it closes, unless it multiplexes
    /// (`curl_multi_remove_handle`).
    fn close_past_do(&mut self) {
        let lease = match self {
            TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Did(x)
            | TransferState::Exchanging(x)
            | TransferState::RateLimiting(x)
            | TransferState::Finish(Finishing { x, .. })
            | TransferState::Retry(x, _) => &mut x.lease,
            TransferState::Done(d) => &mut d.lease,
            _ => return,
        };
        lease.get().stream_close();
    }

    /// Where the transfer is in C's states, and what the one before it
    /// came to, when the engine's say: a request whose end has begun
    /// stays in the state it began in.
    pub(crate) fn c_state(&self) -> Option<(MState, Result<(), ErrorKind>)> {
        let state = match self {
            TransferState::Init | TransferState::Completed(_) => return None,
            TransferState::Pending => MState::Pending,
            TransferState::Setup => MState::Connect,
            TransferState::Connecting(_) | TransferState::LoggingIn(_) => MState::Connecting,
            TransferState::ProtoConnect(_) => MState::ProtoConnect,
            TransferState::ProtoConnecting(_) => MState::ProtoConnecting,
            TransferState::Do(_) | TransferState::DoResumed(_) => MState::Do,
            TransferState::Doing(_) => MState::Doing,
            TransferState::DoingMore(_) => MState::DoingMore,
            TransferState::Did(_) => MState::Did,
            TransferState::Exchanging(_) => MState::Performing,
            TransferState::RateLimiting(_) => MState::RateLimiting,
            TransferState::Finish(_) => MState::Finish,
            TransferState::Retry(_, cause) => return Some((MState::Retry, cause.result())),
            TransferState::Done(d) if d.ending != Ending::Ahead => return None,
            TransferState::Done(Done { result: Err(e), .. }) | TransferState::Failed(e) => {
                return Some((MState::Failed, Err(*e)));
            }
            TransferState::Done(d) => match d.next {
                AfterRequest::Follow { .. } | AfterRequest::Unfollowed(_) => MState::Follow,
                AfterRequest::Retry(_) => MState::Retry,
                AfterRequest::Complete | AfterRequest::Nothing => MState::Done,
            },
        };
        Some((state, Ok(())))
    }

    /// Take the transfer out of the multi before it completed: its
    /// request ends as a premature one, as `curl_multi_remove_handle`
    /// ends it, its status the transfer's, which no failure has set.
    pub(crate) fn abandon<H: Host>(
        mut self,
        cx: &mut StepCx<'_, H>,
        http: &mut Inherited,
        how: super::Removal,
    ) {
        // Its connection's TLS objects are the handlers' to reach while it
        // goes, as C's transfer still holds its connection in `multi_done`.
        cx.lent = self.tls_watch(Some(&cx.rest.caches.pool)).cloned();
        // A key's connection is in its place outside a step.
        if let Some(lease) = self.lease_mut() {
            cx.rest.caches.pool.check_out(lease);
        }
        // With the multi, its connection goes for its request's premature
        // end alone.
        if how == super::Removal::Taken {
            self.close_past_do();
        }
        let done = match self {
            // It waits no longer (`curl_multi_remove_handle`, multi.c:860).
            TransferState::Pending => {
                let waited = cx.rest.pending.take(cx.me);
                assert!(
                    waited || how == super::Removal::Cleanup,
                    "a waiting transfer is queued"
                );
                return;
            }
            TransferState::Init
            | TransferState::Setup
            | TransferState::Failed(_)
            | TransferState::Completed(_) => return,
            TransferState::Connecting(c) | TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                Done::unmade(c, Ok(()))
            }
            TransferState::ProtoConnect(x)
            | TransferState::ProtoConnecting(x)
            | TransferState::Do(x)
            | TransferState::DoResumed(x)
            | TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Did(x)
            | TransferState::Exchanging(x)
            | TransferState::RateLimiting(x)
            | TransferState::Finish(Finishing { x, .. })
            | TransferState::Retry(x, _) => x.done(Ok(()), Reached::Short),
            // Taken out as its protocol awaits its last answer: the wait
            // is given up, the end premature, so the connection closes.
            TransferState::Done(mut d) => {
                assert!(
                    d.waits(),
                    "a request's end is run by the step that reaches it"
                );
                d.ending = Ending::Cut;
                d
            }
        };
        // A protocol whose end awaits its last answer even for a request
        // cut short (`smtp_done` after a mail's body, sent or not) has the
        // wait given up at once, as for one taken out as it waited.
        let ended = match multi_done(cx, http, done, true) {
            Err(mut waiting) => {
                waiting.ending = Ending::Cut;
                multi_done(cx, http, waiting, true)
            }
            ended => ended,
        };
        // C drops what `multi_done` says as the handle leaves: an abort
        // the progress handler asks for has nothing left to stop.
        assert!(ended.is_ok(), "an end given up awaits nothing");
    }
}

/// What a request's end left: its protocol, how it ended and what comes
/// next.
struct RequestEnd {
    proto: Option<ProtoState>,
    result: Result<(), ErrorKind>,
    next: AfterRequest,
}

/// The request is over, whole, failed or taken out of the multi
/// (`multi_done`): the protocol says its last, the progress its last,
/// the output and the request end, and the connection goes back. A
/// protocol that awaits its last answer leaves it waiting, given back to
/// be run again as what it waits for comes. `asked` says whether the end
/// is asked for as a premature one, as its beginning did if it goes on.
fn multi_done<H: Host>(
    cx: &mut StepCx<'_, H>,
    http: &mut Inherited,
    mut d: Done,
    asked: bool,
) -> Result<RequestEnd, Done> {
    // A key's connection is in its place outside a step, as a removed
    // transfer's is.
    cx.rest.caches.pool.check_out(&mut d.lease);
    let cut_short = match d.ending {
        Ending::Ahead => asked,
        Ending::Waiting { premature } => premature,
        Ending::Cut => true,
    };
    // Decided by the request's result, not by its protocol's last word.
    let told = d.told();
    let premature = cut_short || is_premature(told);
    let exchanged = d.reached == Reached::Exchanged;
    // What C's `multi_done` comes to itself (its `result`): the
    // protocol's DONE's, else the request's own; then the progress's. The
    // request's end is said only if it is a success, whatever the
    // request's own.
    let mut done = told;
    cx.easy_mut().ended = true;
    match d.ending {
        Ending::Ahead => {
            if d.goes_on()
                && let Some(proto) = d.proto.as_mut()
            {
                proto.goes_on(cx);
            }
            mstate::trace(
                cx,
                // As the request asked, before its result makes it
                // premature.
                format_args!(
                    "multi_done: status: {} prem: {} done: 0",
                    trace::Code(told),
                    u8::from(cut_short)
                ),
            );
            // Any resolve still going on is not wanted
            // (`Curl_resolv_shutdown_all`): a library's closes its
            // sockets there (`Curl_async_ares_shutdown`). One over DoH
            // says its probes are done with after its record's line
            // (`doh_close`): they go as the step ends, not here
            // (DIVERGENCE.md, "Probes C removes inside their master's
            // step").
            let Done {
                lease,
                names: resolves,
                record,
                ..
            } = &mut d;
            let mut asked = false;
            names::asyncs_done(cx, |holder| match holder {
                Holder::Addresses(ConnRank::First) if !std::mem::replace(&mut asked, true) => {
                    let mut over_doh = resolves.hop.going_over_doh();
                    if !over_doh {
                        resolves.hop.end();
                    }
                    if lease.setup().is_some() {
                        over_doh |= lease.setting_up().resolve_not_wanted();
                    }
                    over_doh
                }
                Holder::Bind(ConnRank::First) => {
                    let over_doh = resolves.bind.going_over_doh();
                    if !over_doh {
                        resolves.bind.end();
                    }
                    over_doh
                }
                Holder::Record => record
                    .take()
                    .is_some_and(|r| matches!(*r, connecting::RecordLookup::Doh(_))),
                _ => false,
            });
            if let Some(proto) = d.proto.as_mut() {
                match proto.done(cx, &mut d.lease, told, premature, &d.next, http, exchanged) {
                    // The transfer's own failure stands over DONE's
                    // (`multi_done`'s callers: `if(!result) result = rc`).
                    crate::proto::Finish::Done(result) => {
                        done = result;
                        d.result = d.done_with(result);
                    }
                    crate::proto::Finish::Waiting => {
                        d.ending = Ending::Waiting {
                            premature: cut_short,
                        };
                        return Err(d);
                    }
                }
            } else if let Err(e) = d.result {
                // In FAILED, one whose connection was never made has its
                // protocol's end too.
                match d.unconnected {
                    Unconnected::Says(mail) => mail.say(cx, e),
                    Unconnected::FtpLogin(state) => crate::proto::ftp::login_done(cx, state, e),
                    _ => {}
                }
                if matches!(d.unconnected, Unconnected::Fine | Unconnected::ShowsFine) {
                    done = Ok(());
                }
                if matches!(d.unconnected, Unconnected::Shows | Unconnected::ShowsFine)
                    && let Err(e) = progress::finish(cx, false)
                {
                    done = Err(e);
                }
            }
        }
        Ending::Waiting { .. } => {
            let proto = d.proto.as_mut().expect("only a protocol waits as it ends");
            match proto.finishing(cx, &mut d.lease, exchanged) {
                crate::proto::Finish::Done(result) => {
                    done = result;
                    d.result = d.done_with(result);
                }
                crate::proto::Finish::Waiting => return Err(d),
            }
        }
        Ending::Cut => {}
    }
    // A last progress pass, unless the transfer never connected (C's
    // `mstate > MSTATE_CONNECTING`) or what `multi_done` came to so far
    // is a callback's abort: a failed connect draws no meter and calls
    // no handler. A protocol whose DONE ends well whatever the request's
    // result has the pass made after an abort, as C makes it.
    if d.proto.is_some()
        && done != Err(ErrorKind::AbortedByCallback)
        && let Err(e) = progress::finish(cx, d.reached == Reached::Exchanged)
    {
        done = done.and(Err(e));
        if d.result.is_ok() && !d.goes_on() {
            // Its exchange is over: the connection is not closed for it.
            d.result = Err(e);
        }
    }
    let max_age = cx.easy().options().limits.reuse.dns_max_age;
    let kept = cx.rest.kept(cx.me, Kind::Names);
    let (_, mut names) = cx.rest.net_names(cx.me, kept.as_ref());
    names.section(|dns| dns.prune(max_age));
    // The request is over (`Curl_req_done`), unless its end failed.
    if done.is_ok() {
        upload::trace_reset(cx, d.rewinding());
    }
    if let Some(proto) = d.proto.as_mut() {
        proto.data_done(cx, &mut d.lease);
    }
    // A race given up closes its first attempt, then its second, as C's
    // connect filter destroys its ballers in their order
    // (`cf_hc_ctx_destroy`), each running or failed once dialed. They go
    // with the connection, on no transfer's trace, their sockets
    // announced gone.
    // The name's resolve goes first, as the first attempt's chain's DNS
    // filter would before its sockets (`Curl_resolv_destroy`).
    d.names.end();
    if let Some(race) = d.race.take() {
        let Race { second, failed, .. } = *race;
        let me = cx.me;
        let mut close = |m: ConnectMachine| m.close(&mut cx.rest.announcing(me));
        for m in [
            failed.or_else(|| d.lease.fail_setup()),
            second.into_machine(),
        ]
        .into_iter()
        .flatten()
        {
            close(m);
        }
    }
    let judged = d.proto.is_some();
    // One never up is closed as it is, its mark only said.
    let marked = d.unconnected.marks() || d.result == Err(ErrorKind::OperationTimedout);
    let marked = !judged && marked;
    release(cx, d.lease, premature, (judged, marked), d.origin.as_ref());
    // A resolve the setup still had went with it.
    cx.libraries_closed();
    // The `.netrc` the request read is let go of: the next reads the
    // file again (`Curl_netrc_cleanup`).
    cx.easy_mut().netrc.clear();
    Ok(RequestEnd {
        proto: d.proto,
        result: d.result,
        next: d.next,
    })
}

/// HTTP/3's session said how many transfers connection `number` takes,
/// with `in_use` on it (`cf_ngtcp2_query`).
fn trace_max_concurrent<H: Host>(
    cx: &mut StepCx<'_, H>,
    number: crate::conn::ConnNumber,
    max: u32,
    in_use: u32,
) {
    let n = number.get();
    trace::of(
        cx,
        Component::Http3,
        format_args!("query conn[{n}]: MAX_CONCURRENT -> {max} ({in_use} in use)"),
    );
}

/// The readers kept for the next request are rewound
/// (`Curl_client_start`).
fn client_start<H: Host>(cx: &mut StepCx<'_, H>) {
    trace::of(
        cx,
        Component::Read,
        format_args!("client start, rewind readers"),
    );
}

/// Give the transfer's connection back, and trace its fate
/// (`Curl_cpool_return`, `cpool_conn_close`).
///
/// `judged` says its protocol's DONE ran, which closes a connection its
/// exchange left mid-way; one whose setup failed is closed unmarked, or
/// `marked` to.
fn release<H: Host>(
    cx: &mut StepCx<'_, H>,
    lease: ConnLease,
    premature: bool,
    (judged, marked): (bool, bool),
    origin: Option<&Origin>,
) {
    // The connection's objects go with its lease: the step lends them no
    // more (`Curl_detach_connection`).
    cx.lent = None;
    // A key given back outside its step, as an abandoned transfer's is,
    // has its connection out to say what became of it.
    let mut lease = lease;
    cx.rest.caches.pool.check_out(&mut lease);
    // How many transfers its session takes, as C asks a connection no
    // transfer is on any more that it would keep (`multi_done_locked`):
    // none once its server shut it down. Said only if it was asked.
    let asked = match lease.is_up() {
        true => lease.conn().session().map(|s| {
            use crate::conn::mux::Mux as _;
            let max = s.max_concurrent(0, cx.max_streams());
            (max, s.says_max_concurrent())
        }),
        false => None,
    };
    let finish = Finish {
        premature,
        forbid_reuse: cx.easy().options().limits.reuse.forbid,
        reserve: cx.easy().options().connect_only.reserves(),
        shut_down: asked.is_some_and(|(max, _)| max == 0),
    };
    let number = lease.is_up().then(|| lease.conn().number());
    let now = cx.rest.now;
    let limit = Limit {
        max: cx.rest.tell.limits.max_connects,
        attached: cx.rest.tell.slots.len(),
    };
    // The DNS filters of a setup given up let go of what they hold
    // (`CF_CTRL_DATA_DONE`).
    names::filters_done(cx, None);
    let home = lease.home().clone();
    let closes = match judged {
        true => lease.closes(),
        false => marked || lease.marked_to_close(),
    };
    let multiplex = u8::from(lease.multiplexes());
    let (released, owed) = match home {
        // A share's lease, lent to the multi: the last key gives it back to
        // the share's pool. Each is a use of the share's pool, as C
        // returns any under its lock (`Curl_cpool_return`).
        Home::Share(ref share) => {
            let mut lease = lease;
            // What the share's upkeep asked of the connection, lent here,
            // is done before the return starts its interval again, under
            // the share's pool's own lock.
            let ask = share.pool().take_ask(lease.id());
            if let Some(ask) = ask
                && lease.is_up()
            {
                ask.keep_alive(lease.get(), now);
            }
            cx.rest.caches.pool.check_in(&mut lease);
            let back = cx.rest.caches.pool.release_lent(lease, now);
            // One that a full pool closes goes in the same section, for the
            // application to be told of one lock, as C takes one: the line
            // saying so comes after what closing it said. One that left the
            // pool needs no lock to close.
            cx.rest
                .pool_section(cx.me, &home, |pool, exits, here| match back {
                    pool::LentBack::InUse(n) => (Released::InUse(n), None),
                    pool::LentBack::Last(lease) => {
                        match pool.give_back(here, lease, finish, limit, now) {
                            (released, Some(pool::Owed::Oldest(oldest))) => {
                                pool.close_oldest(here, oldest, exits, now);
                                (released, None)
                            }
                            given => given,
                        }
                    }
                })
        }
        Home::Multi => {
            let mut lease = lease;
            let pool = &mut cx.rest.caches.pool;
            pool.check_in(&mut lease);
            pool.give_back(&home, lease, finish, limit, now)
        }
    };
    let in_use = match released {
        Released::InUse(n) => n.get(),
        _ => 0,
    };
    mstate::trace(cx, format_args!("multi_done_locked, in use={in_use}"));
    if in_use > 0 {
        mstate::trace(
            cx,
            format_args!("Connection still in use {in_use}, no more multi_done now!"),
        );
    }
    let kept_or_shut = matches!(
        released,
        Released::Idle { .. } | Released::Evicted(_) | Released::ShutDown { .. }
    );
    if kept_or_shut && let (Some((max, true)), Some(number)) = (asked, number) {
        trace_max_concurrent(cx, number, max, 0);
    }
    if let Released::ShutDown { number: n, .. } = released {
        let (host, port) = origin.map_or((&b""[..], 0), |o| (o.name(), o.port()));
        let conn = Text::<64>::clipped(format_args!("multi_done, conn {n} to ")).0;
        let rest =
            Text::<64>::clipped(format_args!(":{port} was shutdown by server, not reusing")).0;
        mstate::trace_with(cx, &[conn.bytes(), host, rest.bytes()]);
    }
    if let Released::Closed(n) | Released::Terminated(n) = &released {
        // A connection to no host, a file's, has an empty name; an IPv6
        // address keeps its brackets (`user_hostname`).
        let (host, port) = origin.map_or((&b""[..], 0), |o| (o.shown(), o.port()));
        let conn = Text::<64>::clipped(format_args!("multi_done, terminating conn {n} to ")).0;
        let rest = Text::<96>::clipped(format_args!(
            ":{port}, forbid={}, close={}, premature={}, conn_multiplex={multiplex}",
            u8::from(finish.forbid_reuse),
            u8::from(closes),
            u8::from(finish.premature)
        ))
        .0;
        mstate::trace_with(cx, &[conn.bytes(), host, rest.bytes()]);
    }
    if let Released::Idle {
        full: Some(full), ..
    }
    | Released::Evicted(full) = released
    {
        let Full { conns, max } = full;
        trace::info(
            cx,
            format_args!("Connection pool is full, closing the oldest of {conns}/{max}"),
        );
    }
    // Said first, then closed (`cpool_conn_now_idle`).
    let left = match owed {
        Some(pool::Owed::Oldest(oldest)) => {
            cx.rest.pool_section(cx.me, &home, |pool, exits, here| {
                pool.close_oldest(here, oldest, exits, now);
            });
            None
        }
        Some(pool::Owed::Left(left)) => Some(left),
        None => None,
    };
    match released {
        // Gone as it came back: not the transfer's any more.
        Released::Evicted(_) => cx.report_mut().forget_conn(),
        Released::Idle { number: n, .. } => {
            let origin = origin.expect("a connection kept has a host");
            // Made only to be traced (`infof`'s check first).
            if cx.verbose() {
                let conn = Text::<64>::clipped(format_args!("Connection {n} to host ")).0;
                let rest = Text::<24>::clipped(format_args!(":{} left intact", origin.port())).0;
                trace::info_with(cx, &[conn.bytes(), origin.shown(), rest.bytes()]);
            }
        }
        Released::Closed(n)
        | Released::ShutDown {
            number: n,
            premature: false,
        } => trace::info(cx, format_args!("shutting down connection {n}")),
        Released::Terminated(n)
        | Released::ShutDown {
            number: n,
            premature: true,
        } => trace::info(cx, format_args!("closing connection {n}")),
        Released::InUse(_) => {}
    }
    // Closed once all that is said (`cpool_discard_conn`).
    if let Some(left) = left {
        cx.rest.exits(cx.me, &home, |exits| left.close(exits, now));
    }
    // Room, perhaps, for one waiting (`multi_done`).
    schedule_pending(&mut cx.rest);
}

impl TransferState {
    /// The sockets the transfer waits on, and for what
    /// (`Curl_multi_pollset`): a setup waits to write on each, unless
    /// receiving is paused (`mstate_connecting_pollset`); an exchange
    /// waits for what its protocol says (`Curl_http_perform_pollset`);
    /// one over its speed limit waits on its timer, and to read on a
    /// connection that is kept up meanwhile, as its layers adjust it
    /// (`mstate_ratelimit_pollset`). An exchange is never over a limit,
    /// so C's taking a limited direction out (`multi_adjust_pollset`)
    /// leaves only the pause's: a paused direction comes out of what the
    /// protocol asks, but for reading on a connection kept up. The
    /// connection's layers adjust what an exchange waits for, if it waits
    /// for anything (`Curl_conn_adjust_pollset`).
    pub(crate) fn pollset<'a>(
        &'a self,
        pause: Pause,
        pool: &'a Pool,
    ) -> Result<Pollset<'a>, OutOfMemory> {
        let mut set = Pollset::new();
        match self {
            // FTP's login, as its filter connects, waits as its back and
            // forth does (`cf_ftp_adjust_pollset`).
            TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
                // Its step waits while receiving is paused.
                if !pause.recv_paused()
                    && let Some(slot) = pool.slot_of(&c.lease)
                {
                    let waits = c.proto.waits(Waiting::Connecting, slot.line());
                    let events = slot.adjust_pollset(waits, None);
                    for s in slot.sockets() {
                        set.add(s, events)?;
                    }
                }
            }
            TransferState::Connecting(c) if !pause.recv_paused() => {
                // The race's attempts in their order (`cf_hc_adjust_pollset`):
                // the one out of the lease first if it is the first.
                let leads = https::other_leads(c);
                let lead = c.leader();
                let order = match c.beside() {
                    Some(other) if leads => [Some(other), Some(lead)],
                    other => [Some(lead), other],
                };
                if let Some(connecting::RecordLookup::Library(r)) = c.record_lookup.as_deref() {
                    for (s, events) in r.wants() {
                        set.add(&**s, *events)?;
                    }
                }
                // The names' filters, above the attempts (`Curl_resolv_pollset`).
                for (s, events) in c.names.wants() {
                    set.add(s, events)?;
                }
                for a in order.into_iter().flatten() {
                    attempt_pollset(c, a, &mut set)?;
                }
            }
            TransferState::ProtoConnecting(x)
            | TransferState::Doing(x)
            | TransferState::DoingMore(x) => {
                let phase = match self {
                    TransferState::ProtoConnecting(_) => Waiting::Connecting,
                    TransferState::Doing(_) => Waiting::Doing,
                    _ => Waiting::More,
                };
                if let Some(slot) = pool.slot_of(&x.lease) {
                    let waits = x.proto.waits(phase, slot.line());
                    let events = slot.adjust_pollset(waits, None);
                    for s in slot.sockets() {
                        set.add(s, events)?;
                    }
                    // A second connection, set up beside it, waits for
                    // what its setup does; once up, for nothing while the
                    // commands go on (`cf_ftp_adjust_pollset`).
                    if let Some(side) = x.proto.side_pollset(Events::NONE, waits) {
                        for (s, events) in side {
                            set.add(s, events)?;
                        }
                    }
                }
            }
            TransferState::RateLimiting(x) => {
                if let Some(slot) = pool.slot_of(&x.lease)
                    && slot.wants_maintenance()
                {
                    let events = slot.adjust_pollset(Events::IN, x.proto.stream_sending());
                    for s in slot.sockets() {
                        set.add(s, events)?;
                    }
                }
            }
            TransferState::Done(d) if d.waits() => {
                let proto = d.proto.as_ref().expect("only a protocol waits as it ends");
                if let Some(slot) = pool.slot_of(&d.lease) {
                    let events = slot.adjust_pollset(proto.waits(Waiting::Done, slot.line()), None);
                    for s in slot.sockets() {
                        set.add(s, events)?;
                    }
                }
            }
            TransferState::Exchanging(x) => {
                // A connection another transfer's step has out waits for
                // nothing of this one's until it is back.
                if let Some(slot) = pool.slot_of(&x.lease) {
                    // A paused direction is taken out of what the protocol
                    // asks, but reading on a connection kept up, which HTTP
                    // asks paused or not (`multi_adjust_pollset`).
                    let asked = x.proto.interest(pause, slot.line());
                    let read = if pause.recv_paused() {
                        slot.wants_maintenance()
                            && (asked.contains(Events::IN) || x.proto.reads_through_pause())
                    } else {
                        asked.contains(Events::IN)
                    };
                    let write = asked.contains(Events::OUT) && !pause.send_paused();
                    let interest = match (read, write) {
                        (true, true) => Events::IN | Events::OUT,
                        (true, false) => Events::IN,
                        (false, true) => Events::OUT,
                        (false, false) => Events::NONE,
                    };
                    let side_interest = x.proto.side_interest(pause);
                    let transfer = interest | side_interest;
                    // The protocol's own filter heads the connection's
                    // layers: FTP's waits on the control connection.
                    let filtered = x.proto.filter_interest(interest, transfer, slot.line());
                    let events = slot.adjust_pollset(filtered, x.proto.stream_sending());
                    for s in slot.sockets() {
                        set.add(s, events)?;
                    }
                    // The data a second connection moves (`Curl_xfer_setup_recv`
                    // of `SECONDARYSOCKET`).
                    if let Some(side) = x.proto.side_pollset(side_interest, transfer) {
                        for (s, events) in side {
                            set.add(s, events)?;
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(set)
    }
}

/// What attempt `a` of a setup waits for. A handshake waits for what it
/// sends or reads, and to read too, as the socket's filter, connected but
/// not yet in use, adds (`cf_socket_adjust_pollset`); with none under
/// way, a TCP attempt waits to write, a QUIC one for what its connection
/// waits for.
fn attempt_pollset<'a>(
    c: &'a Connecting,
    a: Attempt,
    set: &mut Pollset<'a>,
) -> Result<(), OutOfMemory> {
    let Some(setup) = c.attempt(a) else {
        return Ok(());
    };
    for (s, events) in setup.resolve_wants() {
        set.add(s, events)?;
    }
    match c.handshake(a) {
        Some(h) => {
            let events = h.interest(setup) | Events::IN;
            for s in setup.sockets() {
                set.add(s, events)?;
            }
        }
        None => {
            for (s, events) in setup.racing_wants() {
                set.add(s, events)?;
            }
        }
    }
    Ok(())
}

/// What a transfer's pollset trace says, read from its run before the
/// trace calls out, so the run stays in its slot meanwhile
/// (`Curl_multi_pollset`).
pub(crate) struct PollsetTrace<T> {
    wants: Wants,
    /// What the protocol's pollset says, if it says it, before the
    /// layers adjust it.
    proto: Option<Events>,
    /// While the setup runs, what its sockets' filters say.
    setup: Option<SetupTrace>,
    /// What a second connection, FTP's data, says: said
    /// by its chain's filters as FTP's adjusts the pollset
    /// (`cf_ftp_adjust_pollset`).
    side: Option<side::SideSays<Vec<SocketKey>>>,
    /// What the origin's TLS session waits for, if it waits.
    tls: Option<TlsWait>,
    /// What an HTTPS proxy's waits for, if it waits, and whether a tunnel
    /// through it is made.
    proxy_tls: Option<(TlsWait, bool)>,
    /// The connection goes through a tunnel that is a stream of an
    /// HTTP/2 session with the proxy.
    h2_proxy: bool,
    timers: T,
    /// Sending and receiving, paused.
    paused: (bool, bool),
}

/// What a setup's sockets' filters say of the pollset.
pub(crate) struct SetupTrace {
    /// The race's attempt beside the lead, QUIC's, connected as its
    /// sockets open: their number, and whether they come first, that
    /// attempt the first, or last.
    other: usize,
    other_leads: bool,
    /// Whether the leading setup's sockets are connected, a handshake
    /// under way over the one dialed.
    dialed: bool,
    /// Whether the filter of the leading setup's socket is in a chain a
    /// parent holds, which C's says of its connected socket
    /// (`cf_socket_adjust_pollset`'s `sub-chain`).
    held_apart: bool,
    /// A SOCKS handshake under way over it: C's state's number, and what
    /// it waits for. C's SOCKS filter, above the connection's socket,
    /// says the pollset in its place (`socks_cf_adjust_pollset`).
    socks: Option<(u8, Events)>,
    /// What their filter traces as.
    component: Component,
    /// The leading setup's happy eyeballs filter is not connected yet:
    /// its attempts race.
    eyeballs: bool,
    /// An HTTPS connect filter heads the setup.
    https: bool,
    /// The sockets its resolves wait on, which the DNS filters above put
    /// in the pollset first (`Curl_resolv_pollset`), not a socket filter:
    /// counted with the others, but not said as theirs.
    resolver: Vec<SocketKey>,
}

impl SetupTrace {
    /// Whether `key` is a socket of the setup's own, not a resolve's.
    fn own(&self, key: SocketKey) -> bool {
        !self.resolver.contains(&key)
    }
}

impl Run {
    /// What the transfer's pollset trace says, its pause `pause`.
    pub(crate) fn pollset_trace(
        &self,
        pause: Pause,
        pool: &Pool,
    ) -> Result<PollsetTrace<impl Iterator<Item = (Instant, TimerKind)> + Clone + use<>>, OutOfMemory>
    {
        let wants = self.state.pollset(pause, pool)?.into_wants();
        let setup = match &self.state {
            // A UDP socket, QUIC's to the first hop, is connected as its
            // attempt starts; QUIC in a tunnel dials its proxy.
            TransferState::Connecting(c) => Some(SetupTrace {
                // The names' filters' sockets, ahead of the attempts', go
                // with the first's turn while it runs beside the lead.
                other: c.other().map_or(0, |m| {
                    let name = match c.beside() {
                        Some(Attempt::First) => c.names.wants().count(),
                        _ => 0,
                    };
                    name + m.racing_wants().count() + m.resolve_wants().count()
                }),
                other_leads: https::other_leads(c),
                dialed: matches!(
                    c.lead().map(ConnectMachine::reached),
                    Some(SetupPoint::Dialed(..))
                ) || c.socket_component() == Component::Udp,
                held_apart: c.chain().socket_held_apart(),
                socks: match c.lead_handshake() {
                    Some(connecting::Handshake::Socks(socks)) => Some(socks.says()),
                    _ => None,
                },
                component: c.socket_component(),
                eyeballs: matches!(
                    c.lead().map(ConnectMachine::reached),
                    Some(SetupPoint::Racing { started: true })
                ),
                https: c.https.is_some(),
                resolver: resolver_sockets(c)?,
            }),
            _ => None,
        };
        let side = match &self.state {
            // One that waits for nothing has no filter asked
            // (`Curl_cfchain_adjust_pollset`).
            TransferState::Exchanging(_) if wants.as_slice().is_empty() => None,
            TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Exchanging(x) => match x.proto.side_says() {
                Some(side::SideSays::Racing(keys, component)) => {
                    let mut all = Vec::new();
                    for key in keys {
                        all.try_push(key)?;
                    }
                    Some(side::SideSays::Racing(all, component))
                }
                Some(side::SideSays::TlsWaits(key, tls)) => {
                    Some(side::SideSays::TlsWaits(key, tls))
                }
                Some(side::SideSays::Socks(state, events)) => {
                    Some(side::SideSays::Socks(state, events))
                }
                Some(side::SideSays::Listening(key)) => Some(side::SideSays::Listening(key)),
                None => None,
            },
            _ => None,
        };
        // A protocol's own pollset, which C asks for in these states only.
        let proto = match &self.state {
            TransferState::ProtoConnecting(x) | TransferState::Doing(x) => x
                .proto
                .pollset_said(false, pool.slot_of(&x.lease).and_then(ConnSlot::line)),
            TransferState::Exchanging(x) => x
                .proto
                .pollset_said(true, pool.slot_of(&x.lease).and_then(ConnSlot::line)),
            _ => None,
        };
        Ok(PollsetTrace {
            wants,
            proto,
            setup,
            side,
            tls: self.state.tls_waits(pool),
            proxy_tls: self.state.proxy_tls_waits(pool),
            h2_proxy: self.state.tunnels_h2(pool),
            timers: self.deadlines.in_order(),
            paused: (pause.send_paused(), pause.recv_paused()),
        })
    }
}

/// The sockets the resolves of setup `c` wait on: the record's library's,
/// and each attempt's.
fn resolver_sockets(c: &Connecting) -> Result<Vec<SocketKey>, OutOfMemory> {
    let mut keys = Vec::new();
    if let Some(connecting::RecordLookup::Library(r)) = c.record_lookup.as_deref() {
        for (s, _) in r.wants() {
            keys.try_push(s.key())?;
        }
    }
    for (s, _) in c.names.wants() {
        keys.try_push(s.key())?;
    }
    for a in [Attempt::First, Attempt::Second] {
        for (s, _) in c
            .attempt(a)
            .into_iter()
            .flat_map(ConnectMachine::resolve_wants)
        {
            keys.try_push(s.key())?;
        }
    }
    Ok(keys)
}

impl PollsetTrace<std::iter::Empty<(Instant, TimerKind)>> {
    /// The pollset of a transfer that waits on nothing and has no timer,
    /// its pause `pause`: one taken out of the multi.
    pub(crate) fn gone(pause: Pause) -> Self {
        PollsetTrace {
            wants: Wants::NONE,
            proto: None,
            setup: None,
            side: None,
            tls: None,
            proxy_tls: None,
            h2_proxy: false,
            timers: std::iter::empty(),
            paused: (pause.send_paused(), pause.recv_paused()),
        }
    }
}

impl<T: Iterator<Item = (Instant, TimerKind)> + Clone> PollsetTrace<T> {
    /// Traced as C traces a pollset as it is made: the socket filter's
    /// part in it while the connection is set up, the set with the number
    /// of timers armed, then each timer in the order they fire.
    pub(crate) fn trace<H: Host>(self, cx: &mut StepCx<'_, H>) {
        // The protocol's part, said as it is made: SSH's, its poll flags
        // in hex (`Curl_ssh_pollset`).
        if let Some(events) = self.proto {
            let flags =
                u8::from(events.contains(Events::IN)) | u8::from(events.contains(Events::OUT)) << 1;
            trace::of(cx, Component::Ssh, format_args!("pollset, flags={flags:x}"));
        }
        let all = self.wants.as_slice();
        // The race's attempt out of the lease, in its turn.
        let (other, leads) = self
            .setup
            .as_ref()
            .map_or((0, true), |s| (s.other, s.other_leads));
        let (first, wants, last) = if leads {
            let (first, wants) = all.split_at(other);
            (first, wants, &[][..])
        } else {
            let (wants, last) = all.split_at(all.len() - other);
            (&[][..], wants, last)
        };
        // The happy eyeballs filter over a racing attempt says how many
        // sockets the pollset has so far (`cf_ip_happy_adjust_pollset`).
        let eyeballs = |cx: &mut StepCx<'_, H>, n: usize| {
            let line = format_args!("adjust_pollset -> 0, {n} socks");
            trace::of(cx, Component::HappyEyeballs, line);
        };
        // The QUIC attempt beside the lead, its eyeballs racing while its
        // handshake is made.
        let own = |key: SocketKey| self.setup.as_ref().is_none_or(|s| s.own(key));
        let udp = |cx: &mut StepCx<'_, H>, sockets: &[(SocketKey, Events)], n: usize| {
            for &(key, _) in sockets.iter().filter(|(k, _)| own(*k)) {
                let fd = key.get();
                let line = format_args!("adjust_pollset, sub-chain, POLLIN fd={fd}");
                trace::of(cx, Component::Udp, line);
            }
            if !sockets.is_empty() {
                eyeballs(cx, n);
            }
        };
        // The connection's own socket, under its TLS, past the resolves'.
        let socket = wants.iter().find(|(k, _)| own(*k));
        udp(cx, first, first.len());
        // A TLS filter puts its socket in for what its session waits for
        // (`Curl_ssl_adjust_pollset`).
        let tls_says = |cx: &mut StepCx<'_, H>, filter, key: SocketKey, waits| {
            let fd = key.get();
            let line = match waits {
                TlsWait::Send => format_args!("adjust_pollset, POLLOUT fd={fd}"),
                TlsWait::Recv | TlsWait::Nothing => format_args!("adjust_pollset, POLLIN fd={fd}"),
            };
            trace::of(cx, filter, line);
        };
        // A SOCKS filter whose handshake runs says what it waits for
        // (`socks_cf_adjust_pollset`).
        let socks_says = |cx: &mut StepCx<'_, H>, state: u8, events: Events| {
            let way = if events.contains(Events::OUT) {
                "out"
            } else {
                "in"
            };
            let line = format_args!("adjust pollset {way} ({state})");
            trace::of(cx, Component::Socks, line);
        };
        // The second chain's, made over its socket, as FTP's filter above
        // the control connection's adjusts the pollset
        // (`cf_ftp_adjust_pollset`).
        if let Some(side::SideSays::TlsWaits(key, tls)) = &self.side {
            cx.as_second(|cx| {
                if let Some(waits) = tls.own {
                    tls_says(cx, Component::Ssl, *key, waits);
                }
                if let Some((waits, asked)) = tls.proxy {
                    for _ in 0..asked {
                        tls_says(cx, Component::SslProxy, *key, waits);
                    }
                }
            });
        }
        if let Some(side::SideSays::Socks(state, events)) = &self.side {
            cx.as_second(|cx| socks_says(cx, *state, *events));
        }
        // The one that listens says its socket (`cf_socket_adjust_pollset`).
        if let Some(side::SideSays::Listening(key)) = &self.side {
            let fd = key.get();
            cx.as_second(|cx| {
                let line = format_args!("adjust_pollset, listening, POLLIN fd={fd}");
                trace::of(cx, Component::TcpAccept, line);
            });
        }
        if let (Some(waits), Some(&(key, _))) = (self.tls, socket) {
            tls_says(cx, Component::Ssl, key, waits);
        }
        // The session with an HTTP/2 proxy says what it asks of the
        // socket, the layers above's wants with its own
        // (`cf_h2_proxy_adjust_pollset`).
        if let (true, Some(&(_, events))) = (self.h2_proxy, socket) {
            let (recv, send) = (events.contains(Events::IN), events.contains(Events::OUT));
            if recv || send {
                let (recv, send) = (u8::from(recv), u8::from(send));
                let line = format_args!("adjust_pollset, want_recv={recv} want_send={send} -> 0");
                trace::of(cx, Component::H2Proxy, line);
            }
        }
        // An HTTPS proxy's, below it, asked twice once an HTTP/1 tunnel
        // through it is made: by the tunnel's filter and on its own.
        if let (Some((waits, tunneled)), Some(&(key, _))) = (self.proxy_tls, socket) {
            for _ in 0..1 + u8::from(tunneled && !self.h2_proxy) {
                tls_says(cx, Component::SslProxy, key, waits);
            }
        }
        if let Some(SetupTrace {
            dialed,
            held_apart,
            socks,
            component,
            eyeballs: racing,
            https,
            ..
        }) = self.setup
        {
            for &(key, _) in wants.iter().filter(|(k, _)| own(*k)) {
                let fd = key.get();
                if !dialed {
                    let line = format_args!("adjust_pollset, !connected, POLLOUT fd={fd}");
                    trace::of(cx, component, line);
                    continue;
                }
                if let Some((state, events)) = socks {
                    socks_says(cx, state, events);
                }
                // Connected, its socket filter adds it from a chain of its
                // own only; merged into the connection's, it leaves the
                // socket to the filters above, and says nothing.
                if held_apart {
                    let line = format_args!("adjust_pollset, sub-chain, POLLIN fd={fd}");
                    trace::of(cx, component, line);
                }
            }
            if racing {
                eyeballs(cx, first.len() + wants.len());
            }
            udp(cx, last, all.len());
            // The HTTPS connect filter, not connected while the setup
            // runs, says how many sockets the pollset has below it
            // (`cf_hc_adjust_pollset`).
            if https {
                let n = all.len();
                let line = format_args!("adjust_pollset -> 0, {n} socks");
                trace::of(cx, Component::HttpsConnect, line);
            }
        }
        // The second chain's socket filter says each attempt's socket, and
        // its happy eyeballs filter how many sockets the pollset has so
        // far, the control connection's first (`ftp_pollset`).
        if let Some(side::SideSays::Racing(keys, component)) = &self.side
            && let Some(last) = all.iter().rposition(|(k, _)| keys.contains(k))
        {
            cx.as_second(|cx| {
                for key in keys {
                    let fd = key.get();
                    let line = format_args!("adjust_pollset, !connected, POLLOUT fd={fd}");
                    trace::of(cx, *component, line);
                }
                eyeballs(cx, last + 1);
            });
        }
        if !trace::traces(cx, Component::Multi) {
            return;
        }
        let n = self.timers.clone().count();
        let fd = |&(key, events): &(SocketKey, Events)| {
            let fd = key.get();
            let r#in = if events.contains(Events::IN) {
                "IN"
            } else {
                ""
            };
            let out = if events.contains(Events::OUT) {
                "OUT"
            } else {
                ""
            };
            FdEvents(fd, r#in, out)
        };
        match all {
            [] => {
                let (send, recv) = (u8::from(self.paused.0), u8::from(self.paused.1));
                mstate::trace(
                    cx,
                    format_args!("pollset[], timeouts={n}, paused {send}/{recv} (r/w)"),
                );
            }
            [one] => mstate::trace(cx, format_args!("pollset[{}], timeouts={n}", fd(one))),
            [one, two] => mstate::trace(
                cx,
                format_args!("pollset[{}, {}], timeouts={n}", fd(one), fd(two)),
            ),
            more => {
                let fds = more.len();
                mstate::trace(cx, format_args!("pollset[fds={fds}], timeouts={n}"));
            }
        }
        let now = cx.rest.clock.now();
        for (at, kind) in self.timers {
            let us = at.since(now).as_micros();
            trace_timer(cx, kind, format_args!("expires in {us}us"));
        }
    }
}

/// A socket in a pollset's trace: its descriptor and what it waits for.
struct FdEvents(crate::conn::io::RawSocket, &'static str, &'static str);

impl fmt::Display for FdEvents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fd={} {}{}", self.0, self.1, self.2)
    }
}

impl Attached {
    fn done(self, result: Result<(), ErrorKind>, reached: Reached) -> Done {
        Done {
            lease: self.lease,
            proto: Some(self.proto),
            unconnected: Unconnected::default(),
            result,
            reached,
            origin: self.origin,
            next: AfterRequest::Complete,
            race: None,
            names: crate::conn::SetupNames::default(),
            record: None,
            ending: Ending::Ahead,
        }
    }

    /// The output held while the application paused receiving, which it
    /// has let go on since, is handed on (`Curl_client_flush` for
    /// `writer.needs_flush`): HTTP's with a WebSocket's connection lent
    /// for its frames.
    fn replay<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        if !cx.pause_mut().take_resumed() {
            return Ok(());
        }
        match &mut self.proto {
            ProtoState::Http(req) => req.flush_output(cx, &mut self.lease),
            proto => proto.pipeline_mut().map_or(Ok(()), |p| p.flush(cx)),
        }
    }

    /// The request is not made: the transfer is over.
    fn nothing(self) -> Done {
        Done {
            next: AfterRequest::Nothing,
            ..self.done(Ok(()), Reached::Short)
        }
    }

    /// The request is over, to be made again on a fresh connection.
    fn retried(self, cause: RetryCause) -> Done {
        Done {
            next: AfterRequest::Retry(cause.end()),
            ..self.done(Ok(()), Reached::Short)
        }
    }

    /// The output is all handed on, its writers told so
    /// (`Curl_xfer_write_done`), if the request made any.
    fn write_done<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        match self.proto.pipeline_mut() {
            Some(pipeline) if pipeline.made() => pipeline.done(cx),
            _ => Ok(()),
        }
    }
}

/// When the running transfer and its request started.
fn starts<H: Host>(cx: &StepCx<'_, H>) -> Starts {
    cx.easy()
        .report()
        .timings()
        .starts()
        .expect("a running transfer has started")
}

/// A connection of the multi's changed since a pass of the transfer's
/// last looked: said, and one waiting looks again (`multi_runsingle`'s
/// `multi_ischanged`, asked as each pass of its loop starts). Asked as a
/// step starts, and within it where C's loop passes again.
pub(super) fn connections_changed<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) {
    if cx.rest.shutdowns.take_changed() {
        mstate::trace(cx, format_args!("multi changed, check CONNECT_PEND queue"));
        schedule_pending_from(run, cx);
    }
}

/// Run one step of `run`, the connection it holds out of its place for
/// the step if it multiplexes, and its TLS objects lent to its handlers
/// meanwhile. A connection found to speak HTTP/2 in the step, the
/// multi's own and let multiplex, becomes one that does (ENGINE.md 4.4).
/// A connection of the multi's that changed since a step last looked is
/// said first, and lets one waiting look again (`multi_runsingle`'s
/// `multi_ischanged`).
pub(crate) fn step<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) -> Wake {
    // A completed transfer's run is over.
    if !run.state.is_completed() {
        connections_changed(run, cx);
    }
    if let Some(lease) = run.state.lease_mut() {
        cx.rest.caches.pool.check_out(lease);
    }
    cx.lent = run.state.tls_watch(Some(&cx.rest.caches.pool)).cloned();
    let wake = step_lent(run, cx);
    cx.lent = None;
    cx.setup_hides_tls = false;
    // A connection found to multiplex is news to the multi, once: one
    // waiting may join it, as it looks again when a step next starts
    // (`Curl_conn_set_multiplex`).
    if let Some(x) = run.state.attached_mut()
        && x.lease.multiplexes()
        && x.lease.get().tell_multiplex()
    {
        cx.rest.shutdowns.conn_changed();
    }
    // A connection of the multi's own found to speak HTTP/2 goes to its
    // place, for others to join as the search lets them
    // (`conn->bits.multiplex`).
    if let Some(x) = run.state.attached_mut() {
        let lease = &mut x.lease;
        if matches!(lease.home(), Home::Multi)
            && !cx.rest.caches.pool.is_attached(lease)
            && lease.multiplexes()
        {
            cx.rest.caches.pool.attach(lease);
            return wake;
        }
        // A share's is lent to the multi, whose transfers alone join it
        // while it does (`attached_multi`): its place in the share's pool
        // says so, unlocked as C sets the connection's field.
        if let Home::Share(share) = lease.home()
            && !cx.rest.caches.pool.is_attached(lease)
            && lease.multiplexes()
        {
            let share = share.clone();
            // Out of room to lend it, it serves its transfer alone.
            if cx.rest.caches.pool.borrow(lease).is_ok() {
                share.pool().lend(lease.id());
                return wake;
            }
        }
    }
    let settled = run.state.attached().is_some_and(|x| x.proto.settled_conn());
    if let Some(lease) = run.state.lease_mut() {
        let pool = &mut cx.rest.caches.pool;
        let attached = pool.is_attached(lease);
        pool.check_in(lease);
        // A share's says what it is in the share's pool, unlocked as C
        // reads `bits.multiplex`; a key, lent or the multi's, says nothing.
        match lease.home() {
            _ if attached => {}
            Home::Multi => pool.settle(&Home::Multi, lease, settled),
            home @ Home::Share(share) => share.pool().settle(home, lease, settled),
        }
    }
    wake
}

fn step_lent<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) -> Wake {
    // Alive from its first step (`mstate_process_init`); a socket callback's
    // abort ends the step there.
    if matches!(run.state, TransferState::Init) && !run.alive {
        run.alive = true;
        if cx.rest.tell.came_alive(&mut *cx.rest.events).is_err() {
            // C says its number for it, `CURLM_ABORTED_BY_CALLBACK`.
            trace::fail(
                cx,
                ErrorKind::AbortedByCallback,
                format_args!("error enabling wakeup listening: 11"),
            );
            return Wake::Idle;
        }
    }
    // The state is taken out only for its work, and otherwise looked at
    // where it is: it is as large as a setup's, whatever it is.
    let wake = match out_of_time(&mut run.state, cx) {
        ControlFlow::Continue(()) => {
            let state = run.state.take();
            let (next, wake) = step_state(run, state, cx);
            run.state = next;
            wake
        }
        ControlFlow::Break(()) => Wake::Again,
    };
    // A piece of DO is within C's one call: no pass of its loop ends.
    let within_do = matches!(run.state, TransferState::DoResumed(_));
    let wake = if within_do {
        wake
    } else {
        // C's switch changes the state before its loop's progress pass,
        // so the change is traced ahead of the meter.
        let before = cx.mstate();
        if let Some((state, result)) = run.state.c_state() {
            mstate::enter_with(cx, state, result);
        }
        // A new connection is made: one waiting may join it, or find room
        // now (`mstate_process_connect`, `mstate_process_connecting`).
        if let TransferState::ProtoConnect(x) = &run.state
            && before != MState::ProtoConnect
            && !x.lease.conn().reused()
        {
            schedule_pending(&mut cx.rest);
        }
        let wake = connect_limit_after_step(&mut run.state, wake, cx);
        progress_after_step(&mut run.state, wake, cx)
    };
    if run.state.is_completed() {
        completed(run, cx);
    } else if let Some((state, result)) = run.state.c_state() {
        mstate::enter_with(cx, state, result);
    }
    wake
}

/// The transfer entered COMPLETED, and goes through it to its last state
/// at once (`mstate_process_completed`): its time is taken, its timers
/// go, and its message is ready. One of the multi's own tells its master
/// first, as the step is over.
fn completed<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) {
    if cx.mstate() != MState::MsgSent {
        mstate::enter(cx, MState::Completed);
        connections_changed(run, cx);
        let now = cx.now();
        cx.report_mut().timings_mut().completed(now);
        timers_cleared(run, cx);
        let internal = cx
            .rest
            .tell
            .slots
            .get(cx.me)
            .is_some_and(|slot| slot.owner.is_internal());
        if !internal {
            mstate::easy_done(cx);
            mstate::enter(cx, MState::MsgSent);
        }
    }
    // Done: no longer alive.
    if std::mem::replace(&mut run.alive, false) {
        cx.rest.tell.went(&mut *cx.rest.events);
    }
}

/// The work of a step for a transfer in `state`, its time checked
/// (`multi_runsingle`'s switch).
fn step_state<H: Host>(
    run: &mut Run,
    state: TransferState,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    match state {
        TransferState::Init => {
            run.deadlines = Deadlines::new();
            let now = cx.rest.now;
            cx.report_mut().restart(now);
            *cx.speedometer_mut() = Speedometer::default();
            cx.mark(Timer::StartOp);
            let next = match pretransfer(run, cx) {
                Ok(url) => {
                    mstate::enter(cx, MState::Setup);
                    let received = Received::of(cx.easy().report());
                    match url {
                        Ok(url) => start_leg(run, cx, url, false, received),
                        Err(refused) => refuse_leg(run, cx, refused, received),
                    }
                }
                Err(kind) => TransferState::Init.fail(kind),
            };
            (next, Wake::Again)
        }
        TransferState::Pending => pending(cx),
        TransferState::Setup => {
            // Let out of PENDING by another transfer (`multi_schedule_pending`).
            mstate::enter(cx, MState::Connect);
            (leg::set_out_again(run, cx), Wake::Again)
        }
        TransferState::Connecting(c) => connecting(run, c, cx),
        TransferState::LoggingIn(l) => connecting::logging_in(run, l, cx),
        // A reused connection's protocol connected as it was made
        // (`mstate_process_protoconnect`, `bits.reuse`).
        TransferState::ProtoConnect(x) if x.lease.conn().reused() => enter_do(x),
        TransferState::ProtoConnect(mut x) => {
            if x.prereq == Prereq::Owed && x.proto.logs_in() {
                if let Err(kind) = prereq(cx) {
                    return (TransferState::ProtoConnect(x).fail(kind), Wake::Again);
                }
                x.prereq = Prereq::Told;
            }
            match x
                .proto
                .connect(cx, &mut x.lease)
                .map_err(|e| layer_failed(&x.lease, e))
            {
                // Nothing is left of it but a step of its own to find so.
                Ok(Connect::Done(_ready)) if x.proto.connecting_is_a_step(&x.lease) => {
                    (TransferState::ProtoConnecting(x), Wake::Again)
                }
                Ok(Connect::Done(_ready)) => enter_do(x),
                Ok(Connect::Waiting) => (TransferState::ProtoConnecting(x), Wake::Again),
                Err(e) => (TransferState::ProtoConnect(x).fail(e), Wake::Again),
            }
        }
        TransferState::ProtoConnecting(mut x) => {
            match x
                .proto
                .connect(cx, &mut x.lease)
                .map_err(|e| layer_failed(&x.lease, e))
            {
                Ok(Connect::Done(_ready)) => enter_do(x),
                Ok(Connect::Waiting) => (TransferState::ProtoConnecting(x), Wake::Idle),
                Err(e) => (TransferState::ProtoConnecting(x).fail(e), Wake::Again),
            }
        }
        // The application hears of the connection first, unless it did
        // before the login, and may stop the request; one that only
        // connects is done once it has (`mstate_process_do`).
        TransferState::Do(x) => match match x.prereq {
            Prereq::Owed => prereq(cx),
            Prereq::Told => Ok(()),
        } {
            Err(kind) => (TransferState::Do(x).fail(kind), Wake::Again),
            Ok(()) if !cx.easy().options().connect_only.requests() => (
                TransferState::Done(x.done(Ok(()), Reached::Short)),
                Wake::Again,
            ),
            Ok(()) => make_request(run, x, cx),
        },
        TransferState::DoResumed(x) => make_request(run, x, cx),
        TransferState::Doing(mut x) => match x
            .proto
            .make(cx, &mut x.lease, DoPhase::Doing)
            .map_err(|e| layer_failed(&x.lease, e))
        {
            Ok(DoStep::Did) => enter_did(x),
            Ok(DoStep::Doing) => (TransferState::Doing(x), Wake::Idle),
            Ok(DoStep::More) => (TransferState::DoingMore(x), Wake::Again),
            Ok(DoStep::Piece | DoStep::Nothing) => unreachable!("only DO's step answers it"),
            Err(e) => (TransferState::Doing(x).fail(e), Wake::Again),
        },
        TransferState::DoingMore(mut x) => match x
            .proto
            .make(cx, &mut x.lease, DoPhase::More)
            .map_err(|e| layer_failed(&x.lease, e))
        {
            Ok(DoStep::Did) => enter_did(x),
            // Back to the first half (DOMORE_GOBACK).
            Ok(DoStep::Doing) => (TransferState::Doing(x), Wake::Again),
            Ok(DoStep::More) => (TransferState::DoingMore(x), Wake::Idle),
            Ok(DoStep::Piece | DoStep::Nothing) => unreachable!("only DO's step answers it"),
            Err(e) => (TransferState::DoingMore(x).fail(e), Wake::Again),
        },
        // Without anything to exchange, the request is over
        // (`mstate_process_did`).
        TransferState::Did(x) => {
            cx.mark(Timer::PreTransfer);
            if !x.proto.wants_send(cx.easy().options()) {
                cx.mark(Timer::PostTransfer);
            }
            // Over a connection that multiplexes, one waiting may join it
            // (`mstate_process_did`).
            if x.lease.multiplexes() {
                schedule_pending(&mut cx.rest);
            }
            if !x.proto.exchanges() {
                (
                    TransferState::Finish(Finishing {
                        x,
                        reached: Reached::Short,
                        next: AfterRequest::Complete,
                    }),
                    Wake::Again,
                )
            } else {
                let wake = yields_to_others(&x, cx);
                (TransferState::Exchanging(x), wake)
            }
        }
        // Over a speed limit: nothing moves until it says
        // (`mstate_process_performing`'s first `mspeed_check`).
        TransferState::Exchanging(x) if over_limit(run, cx) => {
            (TransferState::RateLimiting(x), Wake::Again)
        }
        // The progress and the low-speed check, then the limits again
        // (`mstate_process_ratelimiting`).
        TransferState::RateLimiting(mut x) => match progress::check(cx, false) {
            Err(e) => (TransferState::RateLimiting(x).fail(e), Wake::Again),
            Ok(look_again) => {
                if let Some(wait) = look_again {
                    arm(&mut run.deadlines, cx, TimerKind::SpeedCheck, wait);
                }
                if over_limit(run, cx) {
                    // Still held back: its connection is kept up
                    // meanwhile, a failure ending the transfer.
                    match x.proto.maintain(cx, &mut x.lease) {
                        Ok(()) => (TransferState::RateLimiting(x), Wake::Idle),
                        Err(e) => (TransferState::RateLimiting(x).fail(e), Wake::Again),
                    }
                } else {
                    let wake = yields_to_others(&x, cx);
                    (TransferState::Exchanging(x), wake)
                }
            }
        },
        // What was held goes first (`mstate_process_performing`).
        TransferState::Exchanging(mut x) if StepCx::pause(cx).recv == RecvPause::Resumed => {
            match x.replay(cx) {
                // It may have been paused, or let go, again meanwhile.
                Ok(()) => step_state(run, TransferState::Exchanging(x), cx),
                Err(e) => (TransferState::Exchanging(x).fail(e), Wake::Again),
            }
        }
        // Paused every way the request moves bytes: nothing is read, sent
        // or checked, but its connection is kept up (`Curl_sendrecv`'s
        // `Curl_xfer_is_blocked`).
        TransferState::Exchanging(mut x)
            if StepCx::pause(cx).blocks(x.proto.directions(cx.easy().options())) =>
        {
            let kept = x
                .proto
                .maintain(cx, &mut x.lease)
                .map_err(|e| layer_failed(&x.lease, e));
            match kept {
                Ok(()) => (TransferState::Exchanging(x), Wake::Idle),
                // Its failure is `Curl_sendrecv`'s, a receive's retried as
                // any is (`mstate_process_performing`).
                Err(e) => {
                    sendrecv_failed(cx, e);
                    if e == ErrorKind::RecvError && should_retry(run, &x, false) {
                        (TransferState::Retry(x, RetryCause::Received), Wake::Again)
                    } else {
                        (TransferState::Exchanging(x).fail(e), Wake::Again)
                    }
                }
            }
        }
        TransferState::Exchanging(mut x) => {
            let stepped = x
                .proto
                .step(cx, &mut x.lease)
                .map_err(|e| layer_failed(&x.lease, e));
            if let Err(e) = stepped {
                sendrecv_failed(cx, e);
            }
            match stepped {
                // Received nothing, perhaps over a reused connection that
                // closed as it was reused (`mstate_process_performing`).
                Err(ErrorKind::RecvError) if should_retry(run, &x, false) => {
                    (TransferState::Retry(x, RetryCause::Received), Wake::Again)
                }
                // A stream that said HTTP/1.1 is required.
                Err(ErrorKind::Http2Stream)
                    if x.proto.h1_required() && run.asked != AskedBy::Push =>
                {
                    (TransferState::Retry(x, RetryCause::Http11), Wake::Again)
                }
                Err(e) => (TransferState::Exchanging(x).fail(e), Wake::Again),
                // `Curl_sendrecv` looks at the time limit again, but the
                // step's time is the one checked as it started.
                Ok(stepped) => {
                    // The end of a receive pass (`Curl_sendrecv`). Output
                    // held is FINISH's to hand on.
                    let done = stepped == ProtoStep::Done;
                    match progress::check(cx, done) {
                        Err(e) => {
                            sendrecv_failed(cx, e);
                            (TransferState::Exchanging(x).fail(e), Wake::Again)
                        }
                        Ok(look_again) => {
                            if let Some(wait) = look_again {
                                arm(&mut run.deadlines, cx, TimerKind::SpeedCheck, wait);
                            }
                            if done && should_retry(run, &x, true) {
                                (TransferState::Retry(x, RetryCause::Empty), Wake::Again)
                            } else if done {
                                match x.proto.exchanged(
                                    cx,
                                    &run.url,
                                    x.origin.as_deref(),
                                    &mut run.http,
                                ) {
                                    Ok(next) => (
                                        TransferState::Finish(Finishing {
                                            x,
                                            reached: Reached::Exchanged,
                                            next,
                                        }),
                                        Wake::Again,
                                    ),
                                    Err(e) => (TransferState::Exchanging(x).fail(e), Wake::Again),
                                }
                            } else {
                                if stepped == ProtoStep::AtReadLimit {
                                    // Run again in the next pass, without
                                    // waiting for the socket
                                    // (`Curl_multi_mark_dirty`).
                                    cx.rest.dirty.insert(cx.me.index());
                                }
                                // Over a speed limit now, it waits, its
                                // run in the next pass called off.
                                if over_limit(run, cx) {
                                    (TransferState::RateLimiting(x), Wake::Again)
                                } else {
                                    (TransferState::Exchanging(x), Wake::Idle)
                                }
                            }
                        }
                    }
                }
            }
        }
        // The output held is handed on, as often as the application lets
        // it go on, then the writers are told it was the last
        // (`mstate_process_finish`).
        TransferState::Finish(mut f) => {
            while StepCx::pause(cx).recv == RecvPause::Resumed {
                if let Err(e) = f.x.replay(cx) {
                    return (TransferState::Finish(f).fail(e), Wake::Again);
                }
            }
            if StepCx::pause(cx).recv_paused() {
                mstate::trace(cx, format_args!("writer paused"));
                return (TransferState::Finish(f), Wake::Idle);
            }
            match f.x.write_done(cx) {
                Ok(()) => (
                    TransferState::Done(Done {
                        next: f.next,
                        ..f.x.done(Ok(()), f.reached)
                    }),
                    Wake::Again,
                ),
                Err(e) => (TransferState::Finish(f).fail(e), Wake::Again),
            }
        }
        TransferState::Retry(x, cause) => retry(run, x, cause, cx),
        TransferState::Done(d) => end_request(run, d, cx),
        // Nothing of it is left to end but the handle's own
        // (`multi_done` without a connection).
        TransferState::Failed(e) => {
            let prem = u8::from(cx.mstate_before() < MState::Do);
            let done = u8::from(std::mem::replace(&mut cx.easy_mut().ended, true));
            let status = trace::Code(Err(e));
            mstate::trace(
                cx,
                format_args!("multi_done: status: {status} prem: {prem} done: {done}"),
            );
            cx.easy_mut().netrc.clear();
            (
                TransferState::Completed(Completed { outcome: Err(e) }),
                Wake::Again,
            )
        }
        s @ TransferState::Completed(_) => (s, Wake::Idle),
    }
}

/// Whether an HTTP request entering PERFORMING goes on in the next pass,
/// other transfers running: they have a chance to send theirs first, its
/// response rarely being there yet (`multi_runsingle`).
fn yields_to_others<H: Host>(x: &Attached, cx: &StepCx<'_, H>) -> Wake {
    let http = x
        .proto
        .scheme()
        .is_some_and(crate::conn::Scheme::http_family);
    if http && cx.running() > 1 {
        Wake::Idle
    } else {
        Wake::Again
    }
}

/// The request is made again on a fresh connection, unless it has been
/// too often (`mstate_process_retry`).
fn retry<H: Host>(
    run: &mut Run,
    mut x: Attached,
    cause: RetryCause,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    // The other causes were entered as the request was to be made again:
    // that is not asked twice, as what is asked of may have changed since.
    let again = cause != RetryCause::Http11 || should_retry(run, &x, cause.ended());
    // Said once, whether or not it is what has the request made again.
    x.proto.take_refused();
    let counted = if again {
        retry_request(run, &mut x, cx)
    } else {
        Ok(())
    };
    match (counted, cause) {
        // Made again in HTTP/1.1, its failure let go, whether or not it
        // was to be made again anyway, and counted as such.
        (Ok(()), RetryCause::Http11) => {
            trace::info(cx, format_args!("Downgrades to HTTP/1.1"));
            x.proto.downgrade();
            x.lease.get().stream_close();
            trace::reset_fail(cx);
        }
        (Ok(()), _) => {}
        // The receive's failure stands over the retry's.
        (Err(_), RetryCause::Received) => {
            let state = TransferState::Retry(x, cause);
            return (state.fail(ErrorKind::RecvError), Wake::Again);
        }
        (Err(e), _) => return (TransferState::Retry(x, cause).fail(e), Wake::Again),
    }
    end_request(run, x.retried(cause), cx)
}

/// The request's end (`mstate_process_done`, `mstate_process_follow`,
/// `mstate_process_failed`), and what comes after it: another request, or
/// the transfer's own end.
fn end_request<H: Host>(
    run: &mut Run,
    mut d: Done,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    // The place a response pointed to is noted, not gone to
    // (`FOLLOW_FAKE`).
    if d.result.is_ok()
        && let AfterRequest::Unfollowed(location) = &d.next
    {
        match keep_redirect_url(run, cx, location) {
            Ok(()) => d.next = AfterRequest::Complete,
            Err(e) => d.result = Err(e),
        }
        return (TransferState::Done(d), Wake::Again);
    }
    let premature = match d.result {
        Err(e) if d.ending == Ending::Ahead => failed(&mut d, e, cx),
        _ => false,
    };
    let mut d = match multi_done(cx, &mut run.http, d, premature) {
        Ok(ended) => ended,
        // Its protocol awaits its last answer.
        Err(waiting) => return (TransferState::Done(waiting), Wake::Idle),
    };
    // A wildcard download's request gives it back.
    let wildcard = d.proto.as_mut().and_then(ProtoState::take_wildcard);
    let more = wildcard.as_ref().is_some_and(|w| !w.done());
    if wildcard.is_some() {
        run.wildcard = wildcard;
    }
    // Held output went with the request; a pause the application asked
    // for stays.
    let pause = cx.pause_mut();
    pause.take_resumed();
    if pause.recv == RecvPause::Held {
        pause.recv = RecvPause::Running;
        // Unpaused, the limit starts over (`Curl_req_reset`).
        cx.rate_start(Way::Recv, None);
    }
    let next = match (&d.next, d.result, d.proto.as_mut()) {
        (AfterRequest::Retry(_), Ok(()), Some(proto)) => retry_leg(run, cx, proto),
        (
            AfterRequest::Follow {
                location,
                code,
                reload,
            },
            Ok(()),
            Some(proto),
        ) => {
            if !reload {
                run.course.follow();
            }
            follow_leg(run, cx, proto, location, *code, *reload)
        }
        // The download has more to get: its next request starts from
        // INIT.
        _ if more && d.result.is_ok() => {
            mstate::enter(cx, MState::Init);
            TransferState::Init
        }
        _ => TransferState::Completed(Completed { outcome: d.result }),
    };
    (next, Wake::Again)
}

/// The request `d` failed with `e` in the state before FAILED: the times
/// a jump to the end skipped are taken, and its connection, in no known
/// state, is marked to close, one that timed out not to be trusted at
/// all. FTP's, whose data connection it is that failed once a request is
/// being made, is left to its own end. Whether its end is a premature one
/// (`mstate_process_failed`).
fn failed<H: Host>(d: &mut Done, e: ErrorKind, cx: &mut StepCx<'_, H>) -> bool {
    let from = cx.mstate_before();
    if (MState::Do..MState::Did).contains(&from) {
        cx.mark(Timer::PreTransfer);
        cx.mark(Timer::PostTransfer);
        cx.mark(Timer::StartTransfer);
    }
    let two_channels = matches!(d.proto, Some(ProtoState::Ftp(_)));
    let timed_out = e == ErrorKind::OperationTimedout;
    cx.rest.caches.pool.check_out(&mut d.lease);
    match from >= MState::Do {
        true if two_channels => false,
        _ if timed_out => {
            if d.lease.is_up() {
                d.lease.get().mark_close();
            }
            true
        }
        true => {
            d.lease.get().stream_close();
            false
        }
        false => true,
    }
}

/// DO's call of the protocol, for the whole request or the next piece of
/// it (`mstate_process_do`'s `multi_do`).
fn make_request<H: Host>(
    run: &mut Run,
    mut x: Attached,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    match x
        .proto
        .make(cx, &mut x.lease, DoPhase::Do)
        .map_err(|e| layer_failed(&x.lease, e))
    {
        Ok(DoStep::Piece) => (TransferState::DoResumed(x), Wake::Again),
        Ok(DoStep::Did) => enter_did(x),
        // Ended within DO (`mstate_process_do`'s `multi_done`).
        Ok(DoStep::Nothing) => end_request(run, x.nothing(), cx),
        // On to its rest, in the same pass (`mstate_process_do`).
        Ok(DoStep::Doing) => (TransferState::Doing(x), Wake::Again),
        Ok(DoStep::More) => (TransferState::DoingMore(x), Wake::Again),
        // A reused connection that died may be the request's trouble: it
        // is made again on a fresh one.
        Err(ErrorKind::SendError) if x.lease.conn().reused() && should_retry(run, &x, false) => {
            (TransferState::Retry(x, RetryCause::Sent), Wake::Again)
        }
        Err(e) => (TransferState::Do(x).fail(e), Wake::Again),
    }
}

/// The transfer is complete: every timer it still has armed is cleared,
/// and said to be if there was one (`Curl_expire_clear_all` as it enters
/// COMPLETED). The protocol's own wait is derived from a state that no
/// longer waits, so it is not one: C clears it as the wait ends.
fn timers_cleared<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) {
    run.deadlines.clear(TimerKind::Proto);
    run.deadlines.clear(TimerKind::FtpAccept);
    if run.deadlines.any() {
        run.deadlines.clear_all();
        mstate::trace(cx, format_args!("[TIMEOUT] all cleared"));
    }
}

/// A pass over the transfer's connection failed with `kind`
/// (`Curl_sendrecv`'s `DEBUGF`).
/// What a send or receive that failed with `e` failed with: a layer's
/// own error, where it named one, as a handshake put off for early data
/// fails with the handshake's (`ssl_cf_send`, `ssl_cf_recv`).
fn layer_failed(lease: &ConnLease, e: ErrorKind) -> ErrorKind {
    match (e, lease.query(LayerQuery::Failure)) {
        (ErrorKind::SendError | ErrorKind::RecvError, Some(LayerAnswer::Failure(kind))) => kind,
        _ => e,
    }
}

fn sendrecv_failed<H: Host>(cx: &mut StepCx<'_, H>, kind: ErrorKind) {
    let code = kind.number();
    trace::debug_info(cx, format_args!("Curl_sendrecv() -> {code}"));
}

/// The phase a transfer past DO is timed in: still connecting while its
/// request, `proto`, says so, its connect limit counted from the leg's
/// start (`Curl_is_connecting`); a connect of the request's own going on
/// counts the limit from that connect's start.
fn past_do(proto: &ProtoState) -> Phase {
    if proto.still_connecting() {
        return Phase::Connecting;
    }
    proto
        .second_connecting()
        .map_or(Phase::Transferring, Phase::SecondConnecting)
}

/// The step over, a transfer still waiting for a connect of its
/// request's own (an FTP data connection), whose `CONNECTTIMEOUT` timer
/// has fired, has it armed again for that connect's limit: the timer was
/// armed at the leg's start, the limit counts from the connect's, later,
/// and nothing else need wake the transfer then. C arms it once
/// (DIVERGENCE.md, "Waits C puts off"). A limit already past as the step
/// began is the step's to have judged, and is not armed: a start that
/// outlives its connect would wake the transfer again and again.
pub(crate) fn rearm_connect_limit<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) {
    let (TransferState::Do(x)
    | TransferState::DoResumed(x)
    | TransferState::Doing(x)
    | TransferState::DoingMore(x)
    | TransferState::Did(x)) = &run.state
    else {
        return;
    };
    if x.proto.times_itself() {
        return;
    }
    // One due by now has fired, though a pass over every transfer takes
    // it off only once their steps are over (`perform`).
    let armed = run.deadlines.armed(TimerKind::Connect);
    if armed.is_some_and(|at| at > cx.now()) {
        return;
    }
    let Some(since) = x.proto.second_connecting() else {
        return;
    };
    let limits = cx.time_limits();
    if let Some(at) = run.deadlines.arm_connect_since(since, cx.now(), limits) {
        trace_set(cx, TimerKind::Connect, at);
    }
}

/// The step over and the transfer waiting, the connect limit of one
/// still connecting is judged, on the clock read now: its own connection
/// before DO, a request still connecting after it (a WebSocket's switch
/// awaiting its 101) or a connect of the request's own (an FTP data
/// connection). Judged only once the step has looked at the connection,
/// which may have come up while the application did not run the
/// transfer, and not while the step runs again at once, nor while a
/// connection of the multi's changed, either of which may yet bring it up
/// (`multi_runsingle`'s check after its switch). A protocol that times
/// its own wait for its connection is left to it.
fn connect_limit_after_step<H: Host>(
    state: &mut TransferState,
    wake: Wake,
    cx: &mut StepCx<'_, H>,
) -> Wake {
    if wake == Wake::Again || cx.rest.shutdowns.changed() {
        return wake;
    }
    let (phase, size) = match &*state {
        TransferState::Connecting(_) | TransferState::LoggingIn(_) => {
            (Phase::Connecting, RequestSize::Reported)
        }
        TransferState::ProtoConnecting(x) | TransferState::ProtoConnect(x) => {
            (Phase::Connecting, x.proto.request_size())
        }
        TransferState::Do(x)
        | TransferState::DoResumed(x)
        | TransferState::Doing(x)
        | TransferState::DoingMore(x)
        | TransferState::Did(x)
            if !x.proto.times_itself() =>
        {
            (past_do(&x.proto), x.proto.request_size())
        }
        TransferState::Finish(Finishing { x, .. }) => (past_do(&x.proto), x.proto.request_size()),
        TransferState::Exchanging(x) | TransferState::RateLimiting(x) => {
            (past_do(&x.proto), RequestSize::Reported)
        }
        _ => return wake,
    };
    if phase == Phase::Transferring {
        return wake;
    }
    let now = cx.rest.clock.now();
    if !matches!(cx.time_left_in(now, phase), TimeLeft::Expired(_)) {
        return wake;
    }
    *state = match state.take() {
        setup @ (TransferState::Connecting(_) | TransferState::LoggingIn(_)) => {
            connecting::setup_out_of_time(setup, cx, now)
        }
        next => {
            let kind = connecting::timed_out_at(cx, phase, size, now);
            next.fail(kind)
        }
    };
    Wake::Again
}

/// Whether the transfer's overall time is up, as of the step's start: a
/// connect of its request's still going on has its connect limit judged
/// once the step has looked at it (`Curl_timeleft_total_now_ms`).
fn expired<H: Host>(cx: &StepCx<'_, H>) -> bool {
    matches!(cx.total_left_at(cx.rest.now), TimeLeft::Expired(_))
}

/// What C's check of the time left at the top of each pass of
/// `multi_runsingle`'s loop, ahead of the state's work, looks at for a
/// transfer in a state (`mstate_handle_timeout`).
enum PassCheck {
    /// Nothing: not begun, waiting for room (its timer looks), its
    /// exchange over, or within one call of C's that no pass ends.
    Skipped,
    /// The connect limit too, in CONNECT.
    Connect,
    /// The overall limit, a setup under way failing as its handshake
    /// says it, in CONNECTING.
    Setup,
    /// The overall limit, the time said from the start `phase` counts
    /// from, and with the request's `size`.
    Total { phase: Phase, size: RequestSize },
}

impl PassCheck {
    /// Every state is named, so that a new one cannot be added without
    /// saying how C checks it.
    fn of(state: &TransferState) -> PassCheck {
        match state {
            // PENDING's time is the timer sweep's (`multi_perform`).
            TransferState::Init
            | TransferState::Pending
            | TransferState::Retry(..)
            | TransferState::Done(_)
            | TransferState::Failed(_)
            | TransferState::Completed(_) => PassCheck::Skipped,
            TransferState::Setup => PassCheck::Connect,
            TransferState::Connecting(_) | TransferState::LoggingIn(_) => PassCheck::Setup,
            TransferState::ProtoConnect(x) | TransferState::ProtoConnecting(x) => {
                PassCheck::Total {
                    phase: Phase::Connecting,
                    size: x.proto.request_size(),
                }
            }
            // DO's pieces are one call of C's.
            TransferState::DoResumed(_) => PassCheck::Skipped,
            // TELNET's loop, and FTP's wait for its data connection, are
            // within one call of C's in DO.
            TransferState::Doing(x) | TransferState::DoingMore(x) if x.proto.times_itself() => {
                PassCheck::Skipped
            }
            TransferState::Do(x)
            | TransferState::Doing(x)
            | TransferState::DoingMore(x)
            | TransferState::Did(x)
            | TransferState::Finish(Finishing { x, .. }) => PassCheck::Total {
                phase: past_do(&x.proto),
                size: x.proto.request_size(),
            },
            TransferState::Exchanging(x) | TransferState::RateLimiting(x) => PassCheck::Total {
                phase: past_do(&x.proto),
                size: RequestSize::Reported,
            },
        }
    }
}

/// The transfer's time is checked as the pass starts, before the work of
/// the state it is in, every state from CONNECT to FINISH but those
/// within one call of C's (`multi_runsingle`, `mstate_handle_timeout`):
/// out of it, it fails, and the pass ends with the state it failed to.
fn out_of_time<H: Host>(state: &mut TransferState, cx: &mut StepCx<'_, H>) -> ControlFlow<()> {
    match PassCheck::of(state) {
        PassCheck::Skipped => return ControlFlow::Continue(()),
        PassCheck::Connect => {
            // Let out of PENDING into CONNECT (`move_pending_to_connect`).
            mstate::enter(cx, MState::Connect);
            let received = Received::of(cx.easy().report());
            let Some(kind) = connect_out_of_time(cx, received) else {
                return ControlFlow::Continue(());
            };
            *state = state.take().fail(kind);
        }
        PassCheck::Setup if expired(cx) => {
            let now = cx.rest.now;
            *state = connecting::setup_out_of_time(state.take(), cx, now);
        }
        PassCheck::Total { phase, size } if expired(cx) => {
            let kind = timed_out(cx, phase, size);
            *state = state.take().fail(kind);
        }
        PassCheck::Setup | PassCheck::Total { .. } => return ControlFlow::Continue(()),
    }
    ControlFlow::Break(())
}

/// CONNECT's check of the time left, its connect limit's too, a leg's
/// start counted from now (`mstate_handle_timeout`): out of it, the
/// failure, said with what the request `received` as C's request holds
/// it, and another transfer may be let out of waiting.
fn connect_out_of_time<H: Host>(cx: &mut StepCx<'_, H>, received: Received) -> Option<ErrorKind> {
    let now = cx.rest.now;
    match cx.time_left_in(now, Phase::Connecting) {
        TimeLeft::Expired(_) => {
            let ms = cx.easy().report().timings().since_single_ms(now);
            let kind = connecting::timed_out_after(cx, ms, received);
            // Its failure may make room for another (`multi_runsingle`).
            schedule_pending(&mut cx.rest);
            Some(kind)
        }
        TimeLeft::Remaining(_) | TimeLeft::Unlimited => None,
    }
}

/// A transfer in `state` whose pollset is adjusted for what its
/// connection holds (`multi_adjust_pollset`), from PROTOCONNECT to
/// PERFORMING but in RATELIMITING, which polls nothing, and while FTP's
/// filter logs in as the connection is set up: its connection, its
/// protocol, and the protocol's phase it waits in, none for its exchange.
pub(crate) fn input_polled(
    state: &mut TransferState,
) -> Option<(&mut ConnLease, &ProtoState, Option<Waiting>)> {
    let (x, phase) = match state {
        TransferState::LoggingIn(LoggingIn { setup: c, .. }) => {
            return Some((&mut c.lease, &c.proto, Some(Waiting::Connecting)));
        }
        TransferState::ProtoConnect(x) | TransferState::ProtoConnecting(x) => {
            (x, Some(Waiting::Connecting))
        }
        TransferState::Do(x) | TransferState::DoResumed(x) | TransferState::Doing(x) => {
            (x, Some(Waiting::Doing))
        }
        TransferState::DoingMore(x) => (x, Some(Waiting::More)),
        TransferState::Did(x) | TransferState::Exchanging(x) => (x, None),
        _ => return None,
    };
    Some((&mut x.lease, &x.proto, phase))
}

/// The transfer's pollset is made (`Curl_multi_pollset`), as the multi
/// waits or tells the socket callback: one that is to wait for input, as
/// its protocol says for its exchange or for the state it waits in, while
/// its connection holds some where a poll cannot see it, runs again in
/// the next pass, as C's pollset finds, says and marks it
/// (`multi_adjust_pollset`): in DID and PERFORMING, and from PROTOCONNECT
/// to DOING_MORE, which wait on the protocol's own pollset before the
/// layers adjust it, unless its receiving is paused or over its limit. A step that
/// stopped reading short has marked it already (`ProtoStep::AtReadLimit`);
/// one whose read found nothing can still leave input held, taken in by
/// its sends, as a QUIC connection's are with its packets, or a read that
/// gave the last bytes of a response can leave the TLS session saying
/// more may come (`input_pending`).
pub(crate) fn buffered_input<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) {
    if input_polled(&mut run.state).is_none() {
        return;
    }
    // A connection it shares is out of its place while it is looked at,
    // as for a step.
    if let Some(lease) = run.state.lease_mut() {
        cx.rest.caches.pool.check_out(lease);
    }
    marks_buffered(run, cx);
    if let Some(lease) = run.state.lease_mut() {
        cx.rest.caches.pool.check_in(lease);
    }
}

/// `buffered_input`'s look, its connection out.
fn marks_buffered<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) {
    let Some((lease, proto, phase)) = input_polled(&mut run.state) else {
        return;
    };
    let wants = match phase {
        Some(phase) => proto.waits(phase, lease.conn().line()),
        None => proto.interest(StepCx::pause(cx), lease.conn().line()),
    };
    // Receiving paused is blocked as one out of tokens is
    // (`Curl_rlimit_avail` of a blocked limit).
    let blocked =
        StepCx::pause(cx).recv_paused() || matches!(cx.rate_allowance(Way::Recv), Some(..=0));
    let wants = wants.contains(Events::IN) && !blocked;
    if wants && lease.get().data_pending() {
        mstate::trace(
            cx,
            format_args!(
                "pollset[] has POLLIN, but there is still buffered input -> mark as dirty"
            ),
        );
        cx.rest.dirty.insert(cx.me.index());
    }
}

/// Whether the speed limits make the transfer wait now, its timer armed
/// for the wait and its run in the next pass called off; if not, the
/// timer is armed for when a limit next earns tokens, as the transfer
/// may need them to go on (`mspeed_check`, `EXPIRE_TOOFAST`). C's state
/// changes here, before the timer is armed, and each is traced. A state
/// changed to wait in is passed through at once, which looks again.
fn over_limit<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) -> bool {
    match cx.rate_verdict() {
        Verdict::Wait(wait) => {
            mstate::enter(cx, MState::RateLimiting);
            arm(&mut run.deadlines, cx, TimerKind::TooFast, wait);
            cx.rest.dirty.remove(cx.me.index());
            let ms = wait.as_millis();
            mstate::trace(cx, format_args!("[RLIMIT] waiting {ms}ms"));
            true
        }
        Verdict::Go(next) => {
            if let Some(next) = next {
                arm(&mut run.deadlines, cx, TimerKind::TooFast, next);
                let ms = next.as_millis();
                mstate::trace(cx, format_args!("[RLIMIT] next token update in {ms}ms"));
            }
            if cx.mstate() != MState::Performing {
                mstate::trace(cx, format_args!("[RLIMIT] wait over, continue"));
                mstate::enter(cx, MState::Performing);
            }
            false
        }
    }
}

/// A step that went well, with a connection, ends with a progress pass
/// (the tail of `multi_runsingle`'s loop).
fn progress_after_step<H: Host>(
    state: &mut TransferState,
    wake: Wake,
    cx: &mut StepCx<'_, H>,
) -> Wake {
    let done = match state {
        TransferState::ProtoConnect(_)
        | TransferState::ProtoConnecting(_)
        | TransferState::Do(_)
        | TransferState::DoResumed(_)
        | TransferState::Doing(_)
        | TransferState::DoingMore(_)
        | TransferState::Did(_)
        | TransferState::Exchanging(_)
        | TransferState::RateLimiting(_) => false,
        // Before PROTOCONNECT the time so far is taken, and nothing shown
        // (`Curl_pgrsUpdate_nometer`).
        TransferState::Connecting(_) | TransferState::LoggingIn(_) => {
            let now = cx.rest.clock.now();
            cx.report_mut().timings_mut().completed(now);
            return wake;
        }
        TransferState::Finish(f) => f.reached == Reached::Exchanged,
        TransferState::Retry(_, cause) => cause.ended(),
        // Once begun, the end runs on as C's within `multi_done`, with no
        // pass of its loop's.
        TransferState::Done(d) if d.result.is_ok() && d.ending == Ending::Ahead => {
            d.reached == Reached::Exchanged
        }
        _ => return wake,
    };
    // As of the step's end, which may have taken time (`Curl_pgrs_now`).
    cx.rest.now = cx.rest.clock.now();
    match progress::update(cx, done) {
        Ok(()) => wake,
        Err(e) => {
            *state = state.take().fail(e);
            Wake::Again
        }
    }
}

/// A transfer waiting for a connection runs only to find its time up
/// (`mstate_handle_timeout` from the timer sweep, "PENDING handle
/// timeout"), and then fails as it looks for one again.
fn pending<H: Host>(cx: &mut StepCx<'_, H>) -> (TransferState, Wake) {
    let now = cx.rest.now;
    match cx.time_left_in(now, Phase::Connecting) {
        TimeLeft::Expired(_) => {
            // Out of the queue as it looks again (`move_pending_to_connect`),
            // before its handlers hear of it: a transfer whose run is out
            // of its slot is never one to let out.
            let waited = cx.rest.pending.take(cx.me);
            assert!(waited, "a waiting transfer is queued");
            timed_out(cx, Phase::Connecting, RequestSize::Reported);
            trace::info(cx, format_args!("PENDING handle timeout"));
            (TransferState::Setup, Wake::Again)
        }
        TimeLeft::Remaining(_) | TimeLeft::Unlimited => (TransferState::Pending, Wake::Idle),
    }
}

/// A transfer that never ran, ended by its multi: its report starts and
/// completes at once.
pub(crate) fn complete_unstarted(easy: &mut Easy, now: Instant) {
    let report = easy.report_mut();
    report.restart(now);
    report.timings_mut().completed(now);
}

/// `multi_done` treats these failures as premature whatever the caller
/// said.
fn is_premature(result: Result<(), ErrorKind>) -> bool {
    matches!(
        result,
        Err(ErrorKind::AbortedByCallback | ErrorKind::ReadError | ErrorKind::WriteError)
    )
}

/// Begin the run of a transfer a server pushes, for `url`, its request
/// `proto` waiting for the response on the stream promised, on the
/// connection to `origin` that `lease` is a key to: alive, timed from
/// now, in PERFORMING at once (`Curl_multi_add_perform`,
/// `Curl_init_transfer`).
pub(crate) fn start_pushed<H: Host>(
    run: &mut Run,
    cx: &mut StepCx<'_, H>,
    url: &Url,
    (lease, origin): (ConnLease, Option<Origin>),
    proto: ProtoState,
    first: Origin,
) -> Result<(), ErrorKind> {
    let whole = url.get(Part::Url, GetOptions::NONE).map_err(url_error);
    run.first = crate::auth::gate::FirstOrigin::inherited(first);
    run.asked = AskedBy::Push;
    run.state = TransferState::Exchanging(Attached {
        lease,
        proto,
        origin,
        // No request of its own is made.
        prereq: Prereq::Told,
    });
    run.method = Method::Get;
    run.alive = true;
    // A socket callback's abort is the multi's death, which fails this
    // transfer with the rest; nothing more is for the push to do.
    match cx.rest.tell.came_alive(&mut *cx.rest.events) {
        Ok(()) | Err(super::Abort) => {}
    }
    run.deadlines = Deadlines::new();
    let now = cx.rest.now;
    cx.report_mut().restart(now);
    *cx.speedometer_mut() = Speedometer::default();
    cx.mark(Timer::StartOp);
    // What can fail comes last: one that cannot start is taken out as a
    // transfer timed from its start, as C's stream setup fails after its
    // transfer's (`http2_data_setup` after `Curl_init_transfer`).
    run.url = whole?;
    cx.report_mut()
        .set_url(url)
        .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
    mstate::enter(cx, MState::Performing);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The URL a transfer with `default` as its default protocol fetches.
    fn with_default(default: Option<&str>, url: &str) -> Result<Vec<u8>, ErrorKind> {
        let mut options = Options::default();
        options.set_url(Some(url.as_bytes())).unwrap();
        options
            .set_default_protocol(default.map(str::as_bytes))
            .unwrap();
        let url = parse_url(url.as_bytes(), &options, false).map_err(|e| match e {
            UrlRefused::Rejected(e) => url_error(e),
            UrlRefused::Failed(kind) => kind,
        })?;
        Ok(url.url.get(Part::Url, GetOptions::NONE).unwrap())
    }

    /// A URL without a scheme gets the default one; `file`, under which a
    /// path is no URL, is given before parsing (`parseurlandfillconn`).
    #[test]
    fn a_url_without_a_scheme_takes_the_default() {
        let url = |d, u| with_default(d, u).map(|u| String::from_utf8(u).unwrap());
        assert_eq!(url(None, "example.com/x").unwrap(), "http://example.com/x");
        assert_eq!(
            url(Some("ftp"), "example.com/x").unwrap(),
            "ftp://example.com/x"
        );
        assert_eq!(url(Some("ftp"), "http://h/x").unwrap(), "http://h/x");
        assert_eq!(url(Some("file"), "/dir/f").unwrap(), "file:///dir/f");
        assert_eq!(url(Some("FILE"), "/dir/f").unwrap(), "file:///dir/f");
        assert_eq!(url(Some("file"), "http://h/x").unwrap(), "http://h/x");
        // Test 4040: the first path segment becomes a host `file:` refuses.
        assert_eq!(
            url(Some("file"), "remote.example/etc/passwd"),
            Err(ErrorKind::UrlMalformat)
        );
        // Without `file`, the scheme is looked for once the URL is parsed:
        // one it cannot parse fails as it is.
        assert_eq!(url(Some("ftp"), "/dir/f"), Err(ErrorKind::UrlMalformat));
        // An unknown scheme is refused by the protocol lookup after.
        assert_eq!(
            url(Some("nosuch"), "example.com/x").unwrap(),
            "nosuch://example.com/x"
        );
    }
}
