//! HTTP Negotiate (SPNEGO) with the origin and with an HTTP proxy
//! (`lib/http_negotiate.c` and `lib/vauth/spnego_gssapi.c`): a security
//! context with each the connection keeps, stepped by the library a
//! handle names, its tokens in base64 in `Authorization: Negotiate` and
//! `Proxy-Authorization: Negotiate`. Once a context with the origin
//! starts, the connection is bound to the credentials and the origin it
//! started with, and serves no transfer with others; once one with the
//! proxy starts, it serves only a transfer negotiating with the proxy.

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use crate::auth::creds::{Answered, Secret};
use crate::auth::http::Side;
use crate::conn::{Conn, Peer};
use crate::error::ErrorKind;
use crate::gss::{
    Flags, Gss, GssCall, GssContext, GssFailure, GssFailureKind, GssNote, GssStatus, Mech,
    Progress, StepSink, Style, Target,
};
use crate::libraries::Security;
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::options::Delegation;
use crate::sspi::{
    Completing, Identity, Initialize, Input, Output, Package, Req, SecStatus, Sspi, SspiContext,
    SspiFailure,
};
use crate::trace;

/// What a connection keeps of Negotiate (C's `conn->http_negotiate_state`,
/// `conn->proxy_negotiate_state`, a `negotiatedata` for each, and
/// `conn->creds`, `conn->creds_origin`): made the first time a request
/// negotiates with either peer, dropped with the connection, its contexts
/// deleted then (`nego_conn_dtor`). While a tunnel is set up, before the
/// connection is, the transfer setting it up holds it, and hands it to the
/// connection once that is up.
#[derive(Debug, Default)]
pub(crate) struct Negotiate {
    host: Peering,
    proxy: Peering,
    /// The credentials and the origin the context with the origin started
    /// with: the connection's from then on.
    bound: Option<Bound>,
    /// What a failure with the proxy a tunnel is set up through left of
    /// the connection, before there is one to close: done to it as it
    /// comes up and takes this ([`Negotiate::take_closing`]).
    closing: Closing,
}

/// Where Negotiate with one peer is (`CURL_NEGO_AUTH_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum State {
    /// Not started.
    #[default]
    None,
    /// The peer's challenge was taken into the context: the request goes
    /// again, on this connection.
    Recv,
    /// A token went, its context not yet complete nor wanting more.
    Sent,
    /// A token went: nothing more is sent unless the peer asks.
    Done,
    /// A response other than the peer's refusal (a 401, or a 407)
    /// followed: the connection is authenticated.
    Succ,
}

/// The context with one peer, and what is known of how it goes.
#[derive(Debug, Default)]
struct Peering {
    state: State,
    /// The context, once a step made a token.
    context: Option<Context>,
    /// How far the last step took it (`status`).
    progress: Option<Progress>,
    /// The last token made, to send (`output_token`).
    token: Vec<u8>,
    /// Each request authenticates again (`noauthpersist`): the server said
    /// so in `Persistent-Auth: false`, or, unless it said, the context
    /// took only one round.
    no_persist: bool,
    /// The server said whether it persists (`havenoauthpersist`).
    persist_said: bool,
    /// The last challenge taken had a token (`havenegdata`).
    challenged: bool,
    /// A request went with a token after a challenge that had one
    /// (`havemultiplerequests`).
    rounds: bool,
}

/// A context with one peer, of the library the handle has.
#[derive(Debug)]
enum Context {
    Gss(Box<dyn GssContext>),
    /// SSPI's credentials and context, and the room its tokens take
    /// (`token_max`).
    Sspi {
        context: Box<dyn SspiContext>,
        room: usize,
    },
}

/// What a context with the origin was bound to.
#[derive(Debug)]
struct Bound {
    origin: Peer,
    /// None for a request with no credentials.
    credentials: Option<Answered>,
}

impl Peering {
    /// The context deleted, and everything said of it forgotten
    /// (`Curl_auth_cleanup_spnego`).
    fn clean(&mut self) {
        self.context = None;
        self.progress = None;
        self.token = Vec::new();
        self.no_persist = false;
        self.persist_said = false;
        self.challenged = false;
        self.rounds = false;
    }
}

impl Negotiate {
    /// The context with one peer.
    fn with(&mut self, side: Side) -> &mut Peering {
        match side {
            Side::Host => &mut self.host,
            Side::Proxy => &mut self.proxy,
        }
    }

    /// Started over with one peer: not negotiating, and with the origin
    /// bound to nothing (`http_auth_nego_reset`).
    fn reset(&mut self, side: Side) {
        if side == Side::Host {
            self.bound = None;
        }
        let peering = self.with(side);
        peering.state = State::None;
        peering.clean();
    }

    /// Where Negotiate with one peer is.
    pub(crate) fn state(&self, side: Side) -> State {
        match side {
            Side::Host => self.host.state,
            Side::Proxy => self.proxy.state,
        }
    }

    /// Whether a transfer looking for a connection may have this one, as
    /// far as Negotiate goes (`url_match_auth`'s credentials,
    /// `url_match_auth_nego`).
    pub(crate) fn serves(&self, wants: &Wants<'_>) -> bool {
        // Every field by name, of the connection's and of the transfer's,
        // so that one added does not compile until it is decided here.
        let Negotiate {
            host,
            proxy,
            bound,
            closing,
        } = self;
        // Taken as the connection came up, which a failure then closed.
        assert_eq!(
            *closing,
            Closing::Keep,
            "a pooled connection's closing is taken"
        );
        let Wants {
            negotiate,
            credentials: wanted,
            origin,
            proxy: wants_proxy,
        } = *wants;
        let bound = bound.as_ref();
        let credentials = bound.and_then(|b| b.credentials.as_ref());
        let same = same_credentials(credentials, wanted);
        // Bound to credentials, it serves only a transfer with the same,
        // negotiating or not (`url_match_auth`).
        if credentials.is_some() && !same {
            return false;
        }
        // Negotiating with the proxy, it serves only a transfer
        // negotiating with it, as the same credentials: the route's are
        // the proxy's, compared already.
        if proxy.state != State::None && !wants_proxy {
            return false;
        }
        let same_origin = bound.is_some_and(|b| origin == Some(&b.origin));
        match host.state {
            // Negotiating, it serves only a transfer negotiating as it
            // does.
            State::Recv | State::Sent | State::Done | State::Succ => {
                negotiate && same && same_origin
            }
            // A transfer negotiating is not served by one bound to others.
            State::None => !(negotiate && bound.is_some() && !(same && same_origin)),
        }
    }
}

/// `Curl_creds_same`, for those a connection is bound to.
fn same_credentials(bound: Option<&Answered>, credentials: Option<Secret<'_>>) -> bool {
    match (bound, credentials) {
        (None, None) => true,
        (Some(a), Some(s)) => s.answers_as(a),
        _ => false,
    }
}

/// What a transfer looking for a connection brings to the matching of
/// what Negotiate bound it to: whether it negotiates with the origin,
/// with which credentials, and the origin (`want_nego_http`,
/// `state.creds`, `state.origin`), and whether it negotiates with the
/// HTTP proxy, with credentials for it (`want_proxy_nego_http`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Wants<'w> {
    pub(crate) negotiate: bool,
    pub(crate) credentials: Option<Secret<'w>>,
    /// None for a transfer with no origin to authenticate with.
    pub(crate) origin: Option<&'w Peer>,
    pub(crate) proxy: bool,
}

impl Wants<'static> {
    /// A transfer with no origin to authenticate with.
    pub(crate) const NONE: Wants<'static> = Wants {
        negotiate: false,
        credentials: None,
        origin: None,
        proxy: false,
    };
}

/// What a request negotiates with: the library, the peer and the
/// credentials it has for that peer. How far the credentials are
/// delegated is the side's (`delegation`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request<'r> {
    pub(crate) security: Security,
    /// The origin, or the HTTP proxy.
    pub(crate) side: Side,
    pub(crate) credentials: Option<Secret<'r>>,
    /// The peer the context is with: the origin, or the proxy.
    pub(crate) peer: &'r Peer,
    /// The connection whose origin's TLS, if it has one, both sides'
    /// exchanges are bound to; none while a tunnel is set up, before that
    /// TLS has a peer.
    pub(crate) tls: Option<&'r crate::conn::Stream>,
}

/// What a failed Negotiate leaves of its connection.
#[must_use]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Closing {
    /// Nothing was sent: the connection is as it was.
    #[default]
    Keep,
    /// A token went, or the connection was authenticated before Negotiate
    /// started over: the server may hold the connection itself as
    /// authenticated whatever it answered, so no other request may have
    /// it (`http_auth_nego_fail`).
    Close,
}

impl Closing {
    /// Done to the connection the Negotiate failed on.
    pub(crate) fn apply(self, conn: &mut Conn) {
        if self == Closing::Close {
            conn.mark_close();
        }
    }

    /// Kept in `kept`, the Negotiate of a connection a tunnel is still
    /// being set up for, until the connection is up to close.
    pub(crate) fn hold(self, kept: &mut Option<Box<Negotiate>>) {
        if self == Closing::Close {
            kept.as_deref_mut()
                .expect("a Negotiate that failed was made")
                .closing = Closing::Close;
        }
    }
}

impl Negotiate {
    /// What its failures while the connection is set up left of the
    /// connection so far, kept for it.
    pub(crate) fn closing(kept: &Option<Box<Negotiate>>) -> Closing {
        kept.as_deref().map_or(Closing::Keep, |n| n.closing)
    }

    /// What its failures while the connection was set up left of the
    /// connection, which is now up to take it.
    pub(crate) fn take_closing(&mut self) -> Closing {
        core::mem::take(&mut self.closing)
    }
}

/// A Negotiate that failed: its error, and what it leaves of the
/// connection.
pub(crate) type Failed = (ErrorKind, Closing);

/// What a request sends to negotiate: the header's value, if one goes, and
/// whether authenticating is done.
pub(crate) type Made = Result<(Option<Vec<u8>>, bool), ErrorKind>;

/// The connection's Negotiate, kept in `kept` and made the first time it
/// is needed (`Curl_auth_nego_get`).
fn of(kept: &mut Option<Box<Negotiate>>) -> Result<&mut Negotiate, ErrorKind> {
    if kept.is_none() {
        *kept = Some(try_box(Negotiate::default()).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?);
    }
    Ok(kept.as_deref_mut().expect("made above"))
}

/// What a request sends to negotiate with the peer `request` names
/// (`Curl_output_negotiate`), over the connection whose Negotiate is
/// `kept`: the value of its `Authorization: Negotiate`, or of its
/// `Proxy-Authorization: Negotiate`, if one goes, and whether
/// authenticating is done; and what a failure on the way leaves of the
/// connection, which can close even as the request goes on.
pub(crate) fn output<H: Host>(
    cx: &mut StepCx<'_, H>,
    kept: &mut Option<Box<Negotiate>>,
    request: &Request<'_>,
) -> (Made, Closing) {
    let keep = |e| (Err(e), Closing::Keep);
    let nego = match of(kept) {
        Ok(nego) => nego,
        Err(e) => return keep(e),
    };
    let side = nego.with(request.side);
    match side.state {
        State::Recv if side.challenged => side.rounds = true,
        State::Succ if !side.persist_said => side.no_persist = !side.rounds,
        _ => {}
    }
    let mut header = None;
    if side.no_persist || !matches!(side.state, State::Done | State::Succ) {
        let reauth = side.no_persist && side.state == State::Succ;
        if reauth {
            trace::info(
                cx,
                format_args!(
                    "Curl_output_negotiate, no persistent authentication: cleanup existing context"
                ),
            );
            nego.reset(request.side);
        }
        if nego.with(request.side).context.is_none() {
            match input(cx, nego, request, b"") {
                // The connection was authenticated before the context was
                // cleaned up: it closes, as one a token went on does.
                Err((e, _)) if reauth => {
                    trace::info(
                        cx,
                        format_args!("Negotiate re-authentication failed, closing connection"),
                    );
                    return (Err(e), Closing::Close);
                }
                // Without a context, the request goes unauthenticated, as
                // before curl 7.64.1.
                Err((ErrorKind::AuthError, closing)) => return (Ok((None, true)), closing),
                Err((e, closing)) => return (Err(e), closing),
                Ok(()) => {}
            }
        }
        let side = nego.with(request.side);
        // `Curl_auth_create_spnego_message`.
        if side.token.is_empty() {
            return keep(ErrorKind::RemoteAccessDenied);
        }
        let mut value = Vec::new();
        let made = value
            .try_reserve_exact(side.token.len().div_ceil(3) * 4)
            .map_err(|_| OutOfMemory)
            .and_then(|()| crate::base64::encode(&side.token, &mut value));
        if made.is_err() {
            side.token = Vec::new();
            return keep(ErrorKind::OutOfMemory);
        }
        header = Some(value);
        side.state = match side.progress {
            Some(Progress::Complete | Progress::Continue) => State::Done,
            _ => State::Sent,
        };
    }
    let side = nego.with(request.side);
    let done = matches!(side.state, State::Done | State::Succ);
    side.challenged = false;
    (Ok((header, done)), Closing::Keep)
}

/// A 401's or a 407's `Negotiate` challenge, `challenge` what follows its
/// name, taken into the context with the peer `request` names
/// (`auth_spnego`): whether it was, the connection then waiting for the
/// request to go again, and what a challenge refused leaves of the
/// connection.
pub(crate) fn challenged<H: Host>(
    cx: &mut StepCx<'_, H>,
    kept: &mut Option<Box<Negotiate>>,
    request: &Request<'_>,
    challenge: &[u8],
) -> (bool, Closing) {
    let Ok(nego) = of(kept) else {
        return (false, Closing::Keep);
    };
    match input(cx, nego, request, challenge) {
        Ok(()) => {
            nego.with(request.side).state = State::Recv;
            (true, Closing::Keep)
        }
        Err((_, closing)) => (false, closing),
    }
}

/// `Persistent-Auth: <value>` from the origin, Negotiate in use: whether
/// each request authenticates again, as the server says.
pub(crate) fn persistence<H: Host>(
    cx: &mut StepCx<'_, H>,
    _: super::FinalHead,
    conn: &mut Conn,
    value: &[u8],
) -> Result<(), ErrorKind> {
    let side = &mut of(conn.negotiate_mut())?.host;
    side.no_persist = value.len() >= 5 && value[..5].eq_ignore_ascii_case(b"false");
    side.persist_said = true;
    let said: &[u8] = if side.no_persist { b"1" } else { b"0" };
    trace::info_with(
        cx,
        &[
            b"Negotiate: noauthpersist -> ",
            said,
            b", header part: ",
            value,
        ],
    );
    Ok(())
}

/// A final response came after a token went: other than a 401, the
/// connection is authenticated with the origin, and other than a 407,
/// with the proxy (`http_check_auth_closure`).
pub(crate) fn responded(conn: &mut Conn, code: i32) {
    if let Some(nego) = conn.negotiate_mut().as_deref_mut() {
        for (peering, refused) in [(&mut nego.host, 401), (&mut nego.proxy, 407)] {
            if peering.state == State::Done && code != refused {
                peering.state = State::Succ;
            }
        }
    }
}

/// `Curl_input_negotiate`: a challenge, or none (`b""`) for the first
/// token, taken into the context with the peer `request` names, which is
/// made if there is none; a connection negotiating with the origin bound
/// to the request's credentials and origin. Any failure starts Negotiate
/// with that peer over, and one after a token went closes the connection
/// ([`Closing`]).
fn input<H: Host>(
    cx: &mut StepCx<'_, H>,
    nego: &mut Negotiate,
    request: &Request<'_>,
    challenge: &[u8],
) -> Result<(), Failed> {
    let side = request.side;
    let peering = nego.with(side);
    let state = peering.state;
    peering.challenged = !challenge.is_empty();
    if challenge.is_empty() {
        if state == State::Succ {
            trace::info(cx, format_args!("Negotiate auth restarted"));
            nego.reset(side);
        } else if state != State::None {
            // The server refused the token and offers nothing more.
            return Err(fail(cx, nego, side, state, ErrorKind::LoginDenied));
        }
    }
    let stepped = match request.security {
        Security::Gss(gss) => {
            let binding = match request.tls.and_then(|s| s.channel_binding(&mut Notes(cx))) {
                None => None,
                Some(Ok(binding)) => binding,
                Some(Err(e)) => return Err(fail(cx, nego, side, state, e)),
            };
            step(
                cx,
                nego.with(side),
                request,
                gss,
                challenge,
                binding.as_deref(),
            )
        }
        Security::Sspi(sspi) => sspi_step(cx, nego.with(side), request, sspi, challenge),
    };
    if let Err(e) = stepped {
        return Err(fail(cx, nego, side, state, e));
    }
    // Only the origin's binds the connection.
    if side == Side::Proxy {
        return Ok(());
    }
    match &nego.bound {
        Some(bound) => {
            // Two transfers on one multiplexed connection, joined before
            // either bound it, can each take its Negotiate as their own:
            // the challenge of one is refused, as C refuses it, once the
            // other has bound the connection.
            let same = same_credentials(bound.credentials.as_ref(), request.credentials);
            if bound.origin != *request.peer || !same {
                return Err((ErrorKind::FailedInit, Closing::Keep));
            }
        }
        None => {
            let oom = |OutOfMemory| (ErrorKind::OutOfMemory, Closing::Keep);
            nego.bound = Some(Bound {
                origin: request.peer.try_clone().map_err(oom)?,
                credentials: request
                    .credentials
                    .map(|c| c.answered())
                    .transpose()
                    .map_err(oom)?,
            });
        }
    }
    Ok(())
}

/// Negotiate with `side` failed with `error`, its state `state` before:
/// started over, and once a token went, the connection closes
/// (`http_auth_nego_fail`).
fn fail<H: Host>(
    cx: &mut StepCx<'_, H>,
    nego: &mut Negotiate,
    side: Side,
    state: State,
    error: ErrorKind,
) -> Failed {
    let closing = if state == State::None {
        Closing::Keep
    } else {
        trace::info(
            cx,
            format_args!("Negotiate failed after a token was sent, closing connection"),
        );
        Closing::Close
    };
    nego.reset(side);
    (error, closing)
}

/// The context made if there is none, and stepped with the challenge
/// decoded (`Curl_auth_decode_spnego_message`, `spnego_gssapi.c`'s).
fn step<H: Host>(
    cx: &mut StepCx<'_, H>,
    side: &mut Peering,
    request: &Request<'_>,
    gss: &'static dyn Gss,
    challenge: &[u8],
    binding: Option<&[u8]>,
) -> Result<(), ErrorKind> {
    if side.context.is_some() && side.progress == Some(Progress::Complete) {
        // Done on our side, and refused all the same: nothing better to
        // offer.
        side.clean();
        return Err(ErrorKind::LoginDenied);
    }
    if side.context.is_none() {
        let target = Target::Service {
            service: service(request),
            host: request.peer.name(),
        };
        let flags = Flags {
            mutual: true,
            delegate_by_policy: delegation(cx, request.side).by_policy,
            delegate: delegation(cx, request.side).always,
        };
        match gss.context(target, Mech::Spnego, flags) {
            Ok(context) => side.context = Some(Context::Gss(context)),
            Err(failure) => return Err(failed(cx, gss, failure)),
        }
    }
    let input = decoded(cx, challenge)?;
    let Some(Context::Gss(context)) = side.context.as_mut() else {
        unreachable!("a GSS-API context made above");
    };
    let mut sink = Sink {
        cx,
        token: Vec::new(),
    };
    match context.step(input.as_deref(), binding, &mut sink) {
        Ok(step) => {
            side.progress = Some(step.progress);
            side.token = sink.token;
            Ok(())
        }
        // Started over by the caller, whatever failed: NTLM chosen too.
        Err(failure) => Err(failed(sink.cx, gss, failure)),
    }
}

/// The service the context is with: the one the credentials name, or
/// `HTTP`.
/// How far a context with `side` hands the user's credentials on: the
/// origin's as `CURLOPT_GSSAPI_DELEGATION` says, the proxy's as its own
/// option says, none unless set.
fn delegation<H: Host>(cx: &StepCx<'_, H>, side: Side) -> Delegation {
    let options = cx.easy().options();
    match side {
        Side::Host => options.login.delegation,
        Side::Proxy => options.proxy.delegation,
    }
}

fn service<'r>(request: &Request<'r>) -> &'r [u8] {
    request
        .credentials
        .and_then(|c| c.service())
        .unwrap_or(b"HTTP")
}

/// The peer's token in `challenge`, base64 after `Negotiate `, or none
/// where it sent none; an `=` at its start makes it empty, which is an
/// error, as a token that does not decode is.
fn decoded<H: Host>(
    cx: &mut StepCx<'_, H>,
    challenge: &[u8],
) -> Result<Option<Vec<u8>>, ErrorKind> {
    if challenge.is_empty() {
        return Ok(None);
    }
    let decoded = if challenge[0] == b'=' {
        Vec::new()
    } else {
        crate::base64::decode(challenge)
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?
            .ok_or(ErrorKind::BadContentEncoding)?
    };
    if decoded.is_empty() {
        trace::info(
            cx,
            format_args!("SPNEGO handshake failure (empty challenge message)"),
        );
        return Err(ErrorKind::BadContentEncoding);
    }
    Ok(Some(decoded))
}

/// The context made if there is none, and stepped with the challenge
/// decoded, by SSPI (`Curl_auth_decode_spnego_message`,
/// `spnego_sspi.c`'s): with the credentials given, if they name a user,
/// else the process's user's, never by NTLM. C would bind it to
/// Schannel's channel (`conn->sslContext`), which nothing sets: it is
/// never bound.
fn sspi_step<H: Host>(
    cx: &mut StepCx<'_, H>,
    side: &mut Peering,
    request: &Request<'_>,
    sspi: &'static dyn Sspi,
    challenge: &[u8],
) -> Result<(), ErrorKind> {
    if side.context.is_some() && side.progress == Some(Progress::Complete) {
        side.clean();
        return Err(ErrorKind::LoginDenied);
    }
    if side.context.is_none() {
        let Ok(room) = sspi.max_token(Package::Negotiate) else {
            return Err(trace::fail(
                cx,
                ErrorKind::AuthError,
                format_args!("SSPI: could not get auth info"),
            ));
        };
        let identity = match request.credentials.filter(|c| !c.user().is_empty()) {
            Some(c) => Identity::of(c.user(), c.password()),
            None => Identity::Current,
        };
        // "!ntlm" keeps NTLM out of what SPNEGO may settle on.
        let identity = identity.with_packages(b"!ntlm");
        let context = match sspi.credentials(Package::Negotiate, &identity) {
            Ok(context) => context,
            Err(SspiFailure::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
            // Nothing said of it.
            Err(SspiFailure::Status(_)) => return Err(ErrorKind::AuthError),
        };
        side.context = Some(Context::Sspi { context, room });
    }
    let input = decoded(cx, challenge)?;
    let Some(Context::Sspi { context, room }) = side.context.as_mut() else {
        unreachable!("an SSPI context made above");
    };
    let given = input.as_deref().map(Input::Token);
    let mut target = Vec::new();
    for part in [service(request), b"/", request.peer.name()] {
        target
            .try_extend_from_slice(part)
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
    }
    let delegate = delegation(cx, request.side).always;
    let call = Initialize {
        target: &target,
        flags: Req {
            confidentiality: true,
            delegate,
            mutual_auth: delegate,
            ..Req::default()
        },
        // Without a challenge, a new context in place of the last.
        native: true,
        fresh: input.is_none(),
        input: given.as_slice(),
        output: Output::Room(*room),
    };
    let mut token = Vec::new();
    let mut status = match context.initialize(&call, &mut token) {
        Ok(initialized) => initialized.status,
        Err(SspiFailure::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
        Err(SspiFailure::Status(status)) => status,
    };
    if status.is_error() {
        return Err(sspi_failed(
            cx,
            sspi,
            "InitializeSecurityContext failed: ",
            status,
        ));
    }
    if status.wants_completion() {
        status = context.complete(Completing::Context, &mut token);
        if status.is_error() {
            return Err(sspi_failed(cx, sspi, "CompleteAuthToken failed: ", status));
        }
    }
    side.progress = Some(if status == SecStatus::OK {
        Progress::Complete
    } else if status == SecStatus::CONTINUE_NEEDED {
        Progress::Continue
    } else {
        Progress::Other
    });
    side.token = token;
    Ok(())
}

/// An SSPI call failed with `status`: said as the transfer's error,
/// `prefix` and the status's text, out of memory if that is what it says.
fn sspi_failed<H: Host>(
    cx: &mut StepCx<'_, H>,
    sspi: &'static dyn Sspi,
    prefix: &str,
    status: SecStatus,
) -> ErrorKind {
    let mut text = crate::text::Text::<256>::new();
    sspi.describe(status, &mut |part| text.push_clipped(part));
    trace::fail_with(cx, ErrorKind::AuthError, &[prefix.as_bytes(), text.bytes()]);
    if status == SecStatus::INSUFFICIENT_MEMORY {
        ErrorKind::OutOfMemory
    } else {
        ErrorKind::AuthError
    }
}

/// What a TLS session says of the channel binding it makes, said as the
/// transfer's.
struct Notes<'s, 'c, H: Host>(&'s mut StepCx<'c, H>);

impl<H: Host> crate::tls::BindingNotes for Notes<'_, '_, H> {
    fn info(&mut self, line: std::fmt::Arguments<'_>) {
        trace::info(self.0, line);
    }

    fn fail(&mut self, kind: ErrorKind, why: std::fmt::Arguments<'_>) -> ErrorKind {
        trace::fail(self.0, kind, why)
    }
}

/// What a step makes, its notes traced as they come.
struct Sink<'s, 'c, H: Host> {
    cx: &'s mut StepCx<'c, H>,
    token: Vec<u8>,
}

impl<H: Host> StepSink for Sink<'_, '_, H> {
    fn token(&mut self, token: &[u8]) -> Result<(), OutOfMemory> {
        self.token.try_extend_from_slice(token)
    }

    fn note(&mut self, note: GssNote) {
        match note {
            GssNote::NoDelegationPolicy => {
                trace::info(self.cx, format_args!("{}", GssNote::NO_DELEGATION_POLICY));
            }
        }
    }
}

/// The error a library failure is, said as C says it.
fn failed<H: Host>(
    cx: &mut StepCx<'_, H>,
    gss: &'static dyn Gss,
    failure: GssFailure,
) -> ErrorKind {
    match failure.kind {
        GssFailureKind::OutOfMemory => ErrorKind::OutOfMemory,
        // No token made: nothing said of it.
        GssFailureKind::EmptyToken => ErrorKind::AuthError,
        GssFailureKind::NtlmChosen => {
            trace::info(
                cx,
                format_args!("SPNEGO chose NTLM, but NTLM is not allowed"),
            );
            ErrorKind::AuthError
        }
        GssFailureKind::Status(status) => {
            let prefix = match failure.call {
                GssCall::ImportName => "gss_import_name() failed: ",
                GssCall::AcquireCred => "gss_acquire_cred() failed: ",
                GssCall::IndicateMechs => "gss_indicate_mechs() failed: ",
                GssCall::CreateEmptyOidSet => "gss_create_empty_oid_set() failed: ",
                GssCall::SetNegMechs => "gss_set_neg_mechs() failed: ",
                GssCall::InitSecContext => "gss_init_sec_context() failed: ",
                GssCall::InquireContext => "gss_inquire_context() failed: ",
                GssCall::DisplayName => "gss_display_name() failed: ",
                GssCall::Wrap => "gss_wrap() failed: ",
                GssCall::Unwrap => "gss_unwrap() failed: ",
            };
            logged(cx, gss, prefix, &status);
            ErrorKind::AuthError
        }
    }
}

/// `prefix` and what the library says of `status` (`Curl_gss_log_error`).
fn logged<H: Host>(
    cx: &mut StepCx<'_, H>,
    gss: &'static dyn Gss,
    prefix: &str,
    status: &GssStatus,
) {
    if !cx.verbose() {
        return;
    }
    // At most C's 1024 bytes, on the stack.
    let mut text = crate::text::Text::<1024>::new();
    let fits = gss.describe(status, Style::Log, &mut |part| text.push_clipped(part));
    assert!(fits.is_ok(), "the log's layout is never too long");
    trace::info_with(cx, &[prefix.as_bytes(), text.bytes()]);
}

#[cfg(test)]
mod serves_tests {
    use super::*;

    fn peer(name: &[u8]) -> Peer {
        Peer::new(crate::proto::http::HTTP, name.to_vec(), 80, None)
    }

    fn wants<'w>(negotiate: bool, credentials: Option<Secret<'w>>, origin: &'w Peer) -> Wants<'w> {
        Wants {
            negotiate,
            credentials,
            origin: Some(origin),
            proxy: false,
        }
    }

    /// A connection negotiating with its origin serves only a transfer
    /// negotiating with the same origin as the same credentials
    /// (`url_match_auth_nego`, CVE-2026-1965, CVE-2026-87861); one bound
    /// to credentials and done negotiating serves no transfer with others
    /// (CVE-2015-3143), and one bound to ambient credentials none with
    /// its own (CVE-2026-19931).
    #[test]
    fn a_negotiating_connection_serves_only_a_transfer_negotiating_as_it_does() {
        let (a, b) = (peer(b"a"), peer(b"b"));
        let u = Secret::new(b"u", b"p", b"");
        let v = Secret::new(b"v", b"p", b"");
        let bound = |credentials: Option<Secret<'_>>, state| Negotiate {
            host: Peering {
                state,
                ..Peering::default()
            },
            proxy: Peering::default(),
            bound: Some(Bound {
                origin: peer(b"a"),
                credentials: credentials.map(|c| c.answered().unwrap()),
            }),
            closing: Closing::Keep,
        };
        let nego = bound(Some(u), State::Succ);
        assert!(nego.serves(&wants(true, Some(u), &a)));
        assert!(!nego.serves(&wants(true, Some(u), &b)), "another origin");
        assert!(!nego.serves(&wants(false, Some(u), &a)), "not negotiating");
        assert!(!nego.serves(&wants(true, Some(v), &a)), "other credentials");
        assert!(!nego.serves(&wants(false, None, &a)), "no credentials");
        // Ambient credentials bind it to none.
        let ambient = bound(None, State::Succ);
        assert!(ambient.serves(&wants(true, None, &a)));
        assert!(!ambient.serves(&wants(true, Some(u), &a)), "explicit");
        assert!(
            !ambient.serves(&wants(false, Some(u), &a)),
            "explicit, not negotiating"
        );
        assert!(!ambient.serves(&wants(true, None, &b)), "another origin");
        // Bound, but not negotiating now: a transfer negotiating with
        // another origin is not served; one not negotiating is.
        let idle = bound(None, State::None);
        assert!(!idle.serves(&wants(true, None, &b)), "another origin");
        assert!(idle.serves(&wants(false, None, &b)), "not negotiating");
        // Never negotiated, it serves any.
        let fresh = Negotiate::default();
        assert!(fresh.serves(&wants(true, Some(u), &b)));
    }
}
