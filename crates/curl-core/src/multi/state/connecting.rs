//! A transfer's side of setting up a connection: the attempts, their
//! race and handshakes, and how the setup ends.

use super::*;
use crate::conn::asyncs::Holder;
use crate::conn::{BindLook, LateLook, SetupNames};
use crate::options::IpVersion;

/// Who is asked for an origin's HTTPS record, with the settings it was
/// asked with: the options may be set anew before the answer, which is
/// kept as theirs who gave it.
#[derive(Debug)]
pub(crate) enum RecordLookup {
    Doh(crate::multi::doh::Lookup, crate::conn::Source),
    Library(Box<dyn crate::conn::io::DnsResolve>, crate::conn::Source),
}

impl RecordLookup {
    pub(super) fn source(&self) -> crate::conn::Source {
        match self {
            RecordLookup::Doh(_, source) | RecordLookup::Library(_, source) => *source,
        }
    }
}

/// A request whose connection is being set up.
#[derive(Debug)]
pub(crate) struct Connecting {
    pub(super) lease: ConnLease,
    pub(super) proto: ProtoState,
    /// The plan's route: the host and port the request is for, the peer
    /// connected to in their place and the proxy on the way, as the
    /// failure names them.
    pub(super) route: NetRoute,
    /// The HTTPS connect filter heading the setup, if it has one.
    pub(super) https: Option<https::HttpsConnect>,
    /// The DNS filter asking for the origin's HTTPS record, if one does:
    /// the HTTPS connect filter's, or the origin's TLS's.
    pub(super) record_ask: Option<https::RecordAsk>,
    /// The origin's HTTPS record, once known that it has one.
    pub(super) record: Option<curl_alloc::TryArc<crate::doh::HttpsRecord>>,
    /// Its resolve over DoH, while it goes on: gone with the setup. Boxed,
    /// as few setups ask for the record.
    pub(super) record_lookup: Option<Box<RecordLookup>>,
    /// The names' DNS filters, above the HTTPS connect filter and so above
    /// both attempts of a race (`cf_dns`): the resolve of the first hop's
    /// name, once the first attempt's race began on part of its answer,
    /// and that of the name the sockets are bound to, which every attempt
    /// follows and none holds, let go of as the chain connects or with the
    /// setup.
    pub(super) names: SetupNames,
    /// The race of an HTTP/3 attempt against one over TCP, once its first
    /// started: what the second is made from, and the QUIC attempt out
    /// of the lease while both run.
    pub(super) race: Option<Box<Race>>,
    /// HTTP Negotiate with the proxy a tunnel goes through, before the
    /// connection it belongs to is up: kept across a redial, as C keeps it
    /// on the connection whose filters it makes again, and handed to the
    /// connection as it comes up.
    pub(super) negotiate: Option<Box<crate::proto::http::negotiate::Negotiate>>,
}

/// A request whose connection's chain below FTP's filter is connected,
/// the filter logging in above it before the connection is up
/// (`cf_ftp_connect`, within C's CONNECTING): the setup, its attempts
/// over, and what that chain said as it connected.
#[derive(Debug)]
pub(crate) struct LoggingIn {
    pub(super) setup: Connecting,
    login: Box<Login>,
}

/// What the chain below FTP's filter said as it connected: the connection
/// is up between `ends`, its socket connected at `at`, once the login is
/// over; `preface` if the PROXY protocol's line was sent over it.
#[derive(Debug)]
struct Login {
    ends: Ends,
    at: Instant,
    preface: bool,
}

impl Login {
    /// What is known of the partly made connection, should the login fail.
    fn partly(self) -> (Remote, Option<SocketAddr>, Instant) {
        (self.ends.remote, self.ends.local, self.at)
    }
}

/// A machine and its handshake apart, for as long as a handshake's driver
/// works on the two together: the handshake goes back to the machine as
/// this goes.
pub(super) struct SetupMut<'a> {
    pub(super) machine: &'a mut ConnectMachine,
    pub(super) handshake: Option<Box<Handshake>>,
}

impl<'a> SetupMut<'a> {
    pub(super) fn of(machine: &'a mut ConnectMachine) -> Self {
        let handshake = machine.handshake.take();
        SetupMut { machine, handshake }
    }
}

impl Drop for SetupMut<'_> {
    fn drop(&mut self) {
        self.machine.handshake = self.handshake.take();
    }
}

/// What the transfer lends a handshake's driver: the route it plans, what
/// its request lends the setup, the connection's Negotiate with its proxy,
/// and which of the transfer's connections it is.
pub(super) struct Lent<'a> {
    pub(super) route: &'a NetRoute,
    pub(super) request: &'a mut dyn SetupLend,
    pub(super) negotiate: &'a mut Option<Box<crate::proto::http::negotiate::Negotiate>>,
    pub(super) rank: ConnRank,
    /// What the setup knows of the origin's HTTPS record, which the
    /// origin's TLS takes its ECH configurations from.
    pub(super) record: https::RecordNow<'a>,
    /// The HTTPS connect filter whose call the handshake runs in, if the
    /// setup has one.
    pub(super) https: Option<https::HttpsConnect>,
}

/// Which of a transfer's connections a setup makes: the one it is made
/// over, or the second a protocol makes beside it, FTP's data connection
/// (C's `FIRSTSOCKET` and `SECONDARYSOCKET`), which a few of the lines
/// said of its setup name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnRank {
    First,
    Second,
}

impl ConnRank {
    /// How C's lines name it: the second as `2nd `, the first not at all.
    pub(crate) fn ordinal(self) -> &'static str {
        match self {
            ConnRank::First => "",
            ConnRank::Second => "2nd ",
        }
    }
}

/// What a request lends the handshakes that set its connection up, which
/// every request answers itself: whether the application's credentials
/// may go to the origin, which a tunnel's `CONNECT` takes the custom
/// headers by; the pipeline the proxy's answer to it goes through, as
/// the request's own headers do; and, for HTTP's alone, the versions it
/// may speak, which TLS offers by ALPN and the HTTPS connect filter
/// chooses its attempts by.
pub(crate) trait SetupLend {
    /// Whether credentials may go to the request's origin.
    fn trusted(&self) -> Option<crate::auth::gate::OriginTrusted>;

    /// The pipeline the answer to a tunnel's `CONNECT` is delivered to.
    fn pipeline(&mut self) -> &mut Pipeline;

    /// What it may speak as HTTP; none for a protocol that is not HTTP.
    fn negotiation(&self) -> Option<crate::proto::http::Negotiation>;

    /// The same, to change.
    fn negotiation_mut(&mut self) -> Option<&mut crate::proto::http::Negotiation>;
}

/// How a handshake failed: its attempt alone, which a race outlives, or
/// the transfer, as running out of memory does.
#[derive(Clone, Copy, Debug)]
pub(super) enum Failure {
    Attempt(ErrorKind),
    Transfer(ErrorKind),
}

impl Failure {
    /// A handshake's failure with `kind`: its attempt's, as C's HTTPS
    /// connect filter takes a baller's result, but running out of memory,
    /// which fails the transfer.
    pub(super) fn of(kind: ErrorKind) -> Failure {
        match kind {
            ErrorKind::OutOfMemory => Failure::Transfer(kind),
            kind => Failure::Attempt(kind),
        }
    }
}

impl Connecting {
    /// Attempt `a`'s setup and what the transfer lends it, borrowed
    /// apart.
    fn shaking(&mut self, a: Attempt) -> (SetupMut<'_>, Lent<'_>) {
        let Connecting {
            lease,
            proto,
            route,
            race,
            negotiate,
            record_ask,
            record,
            https,
            ..
        } = self;
        let record = https::RecordNow::of(record_ask.as_ref(), record.as_ref());
        let machine = match (a, race.as_deref_mut()) {
            (Attempt::Second, Some(race)) => race.second.running_mut().expect("the second runs"),
            (Attempt::Second, None) => panic!("a second runs in a race"),
            (Attempt::First, _) => lease.setting_up(),
        };
        (
            SetupMut::of(machine),
            Lent {
                route,
                request: proto,
                negotiate,
                rank: ConnRank::First,
                record,
                https: *https,
            },
        )
    }

    /// The transfer goes on as a driver of attempt `a`'s handshake says.
    fn shook<H: Host>(
        self,
        a: Attempt,
        shook: Result<Wake, Failure>,
        cx: &mut StepCx<'_, H>,
    ) -> (TransferState, Wake) {
        match shook {
            Ok(wake) => (TransferState::Connecting(self), wake),
            Err(Failure::Transfer(kind)) => {
                (TransferState::Connecting(self).fail(kind), Wake::Again)
            }
            Err(Failure::Attempt(kind)) => attempt_failed(self, cx, a, kind),
        }
    }
}

/// The race of an HTTP/3 attempt against an HTTP/2-or-1 one over TCP, as
/// C's HTTPS connect filter runs its two ballers, either first. The first
/// is the lease's setup throughout; the second runs beside it. One of
/// them leads: the transfer reports, traces the chain of and makes the
/// handshakes of the lead's setup. Once one wins, its connection is the
/// lease's and the other goes with the filter; a race given up goes with
/// the request, both its attempts closed as the lease is given back.
#[derive(Debug)]
pub(super) struct Race {
    /// The addresses the first resolved, or the Unix socket it connects
    /// to, which the second races.
    pub(super) answer: Addresses,
    /// The connection's makings, which the second is made with.
    makings: (Closer, ConnSettings, Instant),
    /// The second attempt.
    pub(super) second: RaceSecond,
    /// Which attempt leads: a second over TCP once it starts, else the
    /// first.
    pub(super) lead: Attempt,
    /// When the first started (`ctx->started`), which the second's
    /// timeouts count from.
    pub(super) at: Instant,
    /// The first failed, with this (`ballers[0].result`), which is the
    /// setup's if the second fails too.
    pub(super) first_failed: Option<ErrorKind>,
    /// The first attempt, if it failed once dialed: its connection kept
    /// until the race ends, as C keeps a failed baller's chain. The
    /// lease holds it failed, with no machine.
    pub(super) failed: Option<ConnectMachine>,
    /// The first's peer answered, found once asked (`reply_ms`), which is
    /// not asked again.
    pub(super) replied: bool,
}

/// Where a race's second attempt stands.
#[derive(Debug)]
pub(super) enum RaceSecond {
    /// It has not started.
    Unstarted,
    /// It runs beside the first.
    Running(ConnectMachine),
    /// It failed once dialed: its connection is kept until the race ends,
    /// as C keeps a failed baller's chain.
    Kept(ConnectMachine),
    /// It failed before it dialed, or it won or lost and its machine went.
    Gone,
}

impl RaceSecond {
    pub(super) fn running(&self) -> Option<&ConnectMachine> {
        match self {
            RaceSecond::Running(m) => Some(m),
            RaceSecond::Unstarted | RaceSecond::Kept(_) | RaceSecond::Gone => None,
        }
    }

    fn running_mut(&mut self) -> Option<&mut ConnectMachine> {
        match self {
            RaceSecond::Running(m) => Some(m),
            RaceSecond::Unstarted | RaceSecond::Kept(_) | RaceSecond::Gone => None,
        }
    }

    /// The machine, if it runs, the attempt gone.
    fn take_running(&mut self) -> Option<ConnectMachine> {
        if !matches!(self, RaceSecond::Running(_)) {
            return None;
        }
        match std::mem::replace(self, RaceSecond::Gone) {
            RaceSecond::Running(m) => Some(m),
            _ => unreachable!("it was running"),
        }
    }

    /// Its machine, running or kept, if it has one.
    pub(super) fn into_machine(self) -> Option<ConnectMachine> {
        match self {
            RaceSecond::Running(m) | RaceSecond::Kept(m) => Some(m),
            RaceSecond::Unstarted | RaceSecond::Gone => None,
        }
    }

    /// Its machine, if it failed once dialed.
    pub(super) fn kept(&self) -> Option<&ConnectMachine> {
        match self {
            RaceSecond::Kept(m) => Some(m),
            RaceSecond::Unstarted | RaceSecond::Running(_) | RaceSecond::Gone => None,
        }
    }
}

/// One of a race's attempts: the first, the lease's, or the second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Attempt {
    First,
    Second,
}

impl Attempt {
    /// The attempt beside it.
    pub(super) fn other(self) -> Attempt {
        match self {
            Attempt::First => Attempt::Second,
            Attempt::Second => Attempt::First,
        }
    }
}

/// A handshake over the connection to the first hop: a proxy's, or the
/// origin's TLS.
#[derive(Debug)]
pub(crate) enum Handshake {
    Socks(socks::Socks),
    /// An HTTP proxy's tunnel, with `CONNECT`.
    Connect(tunnel::Tunnel),
    /// An HTTPS proxy's tunnel, with `CONNECT` as a stream of an HTTP/2
    /// session with it, which becomes the tunnel's layer.
    H2Connect(Box<crate::conn::h2proxy::H2Proxy>),
    /// An HTTP/3 proxy's tunnel, with `CONNECT` as a stream of the QUIC
    /// connection the race made to it, which becomes the tunnel's layer.
    /// The origin's QUIC connection through a CONNECT-UDP tunnel, over
    /// the capsule layer, which becomes the connection's HTTP/3 session.
    Quic(Box<crate::conn::quic::Quic>),
    /// The PROXY protocol's line, once the connection is up.
    Haproxy(haproxy::Preface),
    /// The origin's or an HTTPS proxy's TLS, whose state is the layer on
    /// the connection's stream.
    Tls(TlsSide),
    /// The origin's TLS before its session is made, which waits for the
    /// origin's HTTPS record to take its ECH configurations from
    /// (`Curl_ssl_need_httpsrr`).
    EchRecord(crate::tls::Alpn),
}

impl Handshake {
    /// The filter C's chain holds for it.
    pub(super) fn filter(&self) -> Component {
        match self {
            Handshake::Socks(_) => Component::Socks,
            Handshake::Connect(_) => Component::HttpProxy,
            Handshake::H2Connect(_) => Component::H2Proxy,
            Handshake::Quic(_) => Component::Http3,
            Handshake::Haproxy(_) => Component::Haproxy,
            Handshake::Tls(side) => side.filter(),
            Handshake::EchRecord(_) => Component::Ssl,
        }
    }

    /// What it waits for on the connection's socket, which `lease`
    /// holds: TLS's, what its layer says; the others', what they want as
    /// the layers below adjust it, an HTTPS proxy's TLS under a tunnel or
    /// the PROXY line.
    pub(super) fn interest(&self, setup: &ConnectMachine) -> Events {
        match self {
            Handshake::Socks(s) => setup.handshake_pollset(s.interest()),
            Handshake::Connect(t) => setup.handshake_pollset(t.interest()),
            Handshake::H2Connect(p) => setup.handshake_pollset(p.connect_interest()),
            Handshake::Quic(q) => setup.handshake_pollset(q.wants()),
            Handshake::Haproxy(p) => setup.handshake_pollset(p.interest()),
            Handshake::Tls(_) | Handshake::EchRecord(_) => setup.handshake_pollset(Events::NONE),
        }
    }
}

/// How far a request got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reached {
    /// Short of the end of an exchange: not made, cut off, or with nothing
    /// to exchange.
    Short,
    /// Its exchange ran to its end (C's `req.done`): the last progress
    /// pass shows the meter however soon it comes.
    Exchanged,
}

impl Connecting {
    /// The chain as far as the leading setup has got, the filter of the
    /// handshake under way in it, a tunnel's shown installed.
    pub(super) fn chain(&self) -> Chain {
        let head = head_of(self);
        match self.lead() {
            Some(lead) => {
                let under_way = self.handshake(self.leader()).map(Handshake::filter);
                Chain::of(lead.dialing(), head, lead.reached(), under_way, true)
            }
            None => {
                let dialing = crate::conn::Dialing {
                    route: &self.route,
                    dial: crate::conn::Dial::Stream,
                };
                Chain::of(dialing, head, SetupPoint::Resolving, None, true)
            }
        }
    }

    /// What the socket of the leading setup traces as: a race's second's
    /// is TCP's where the first dials QUIC. With the leading second gone,
    /// the first's, which runs on.
    pub(super) fn socket_component(&self) -> Component {
        self.lead()
            .or(self.lease.setup())
            .map_or(Component::Tcp, |m| m.dialing().socket_component())
    }

    /// Whether a race's second leads.
    fn second_leads(&self) -> bool {
        self.leader() == Attempt::Second
    }

    /// The attempt that leads: the first, unless a race's second does.
    pub(super) fn leader(&self) -> Attempt {
        self.race.as_ref().map_or(Attempt::First, |r| r.lead)
    }

    /// The attempt beside the lead, in a race.
    pub(super) fn beside(&self) -> Option<Attempt> {
        self.race.as_ref().map(|r| r.lead.other())
    }

    /// Attempt `a`'s machine, while it runs: the lease's first, or a
    /// race's second.
    pub(super) fn attempt(&self, a: Attempt) -> Option<&ConnectMachine> {
        match a {
            Attempt::First => self.lease.setup(),
            Attempt::Second => self.race.as_ref()?.second.running(),
        }
    }

    /// Attempt `a`'s machine, which runs.
    fn attempt_mut(&mut self, a: Attempt) -> &mut ConnectMachine {
        match a {
            Attempt::First => self.lease.setting_up(),
            Attempt::Second => self
                .race
                .as_mut()
                .and_then(|r| r.second.running_mut())
                .expect("the second runs"),
        }
    }

    /// The handshake under way over attempt `a`, if one is.
    pub(super) fn handshake(&self, a: Attempt) -> Option<&Handshake> {
        self.attempt(a)?.handshake.as_deref()
    }

    /// The leading setup's machine, while it runs: the lease's, or a
    /// race's second's once it leads.
    pub(super) fn lead(&self) -> Option<&ConnectMachine> {
        self.attempt(self.leader())
    }

    /// The leading setup, as it is about to start.
    pub(super) fn lead_mut(&mut self) -> &mut ConnectMachine {
        self.attempt_mut(self.leader())
    }

    /// The leading setup's handshake under way, if one is.
    pub(super) fn lead_handshake(&self) -> Option<&Handshake> {
        self.handshake(self.leader())
    }

    /// The leading setup failed, which a race of two outlives.
    fn lead_failed(&self) -> bool {
        match self.leader() {
            Attempt::Second => self.attempt(Attempt::Second).is_none(),
            Attempt::First => self.lease.setup_failed(),
        }
    }

    /// The setup beside the lead, while the race runs it: the second
    /// beside a leading first, or the first beside a leading second.
    pub(super) fn other(&self) -> Option<&ConnectMachine> {
        self.attempt(self.beside()?)
    }

    /// What the connection's layers answer `q`: the leading setup's, while
    /// it is set up.
    pub(super) fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>> {
        if self.second_leads() {
            return self.lead()?.query(q);
        }
        self.lease.query(q)
    }

    /// Attempt `a` failed or was given up: its machine, to be discarded
    /// or closed, if it ran.
    fn fail_attempt(&mut self, a: Attempt) -> Option<ConnectMachine> {
        match a {
            Attempt::Second => self.race.as_mut()?.second.take_running(),
            Attempt::First => self.lease.fail_setup(),
        }
    }

    /// The attempt that lost to the one that made the connection: the
    /// lease's first, given back as the other's connection took its place
    /// (`displaced`), else the race's second.
    fn loser(&mut self, displaced: Option<ConnectMachine>) -> Option<ConnectMachine> {
        displaced.or_else(|| self.race.as_mut()?.second.take_running())
    }

    /// Move attempt `a`'s setup on by one event: the lease's, or a race's
    /// second's, whose connection, made, the lease takes, giving back the
    /// first's machine in `displaced`.
    fn connect_attempt(
        &mut self,
        a: Attempt,
        cx: &mut dyn crate::conn::ConnCx,
        options: DriveOptions,
        displaced: &mut Option<ConnectMachine>,
        step: impl FnOnce(
            ConnectMachine,
            &mut dyn crate::conn::ConnCx,
            DriveOptions,
            &mut SetupNames,
        ) -> Result<Drove, ConnectError>,
    ) -> Result<Connected, ConnectError> {
        let Some(race) = self.race.as_deref_mut().filter(|_| a == Attempt::Second) else {
            return self.lease.connect(cx, options, &mut self.names, step);
        };
        let machine = race.second.take_running().expect("the second runs");
        match step(machine, cx, options, &mut self.names)? {
            Drove::Connecting(m, progress) => {
                race.second = RaceSecond::Running(m);
                Ok(Connected::Connecting(progress))
            }
            Drove::Established(conn) => {
                let (up, lost) = self.lease.adopt(conn);
                *displaced = lost;
                Ok(up)
            }
        }
    }

    /// Attempt `a`'s handshakes are made: the connection is up, in the
    /// lease, the first's machine given back in `displaced` if a race's
    /// second made it.
    fn handshaken(&mut self, a: Attempt, displaced: &mut Option<ConnectMachine>) -> Connected {
        let Some(race) = self.race.as_deref_mut().filter(|_| a == Attempt::Second) else {
            return self.lease.handshaken();
        };
        let conn = race
            .second
            .take_running()
            .expect("the second runs")
            .handshaken();
        let (up, lost) = self.lease.adopt(conn);
        *displaced = lost;
        up
    }

    /// The connection is up: on to the protocol's connect, `prereq` saying
    /// whether the application's pre-request handler heard of it.
    pub(super) fn attached(self, prereq: Prereq) -> TransferState {
        let Connecting {
            lease,
            proto,
            route,
            https: _,
            record_ask: _,
            record: _,
            record_lookup,
            names,
            race,
            negotiate,
        } = self;
        assert!(
            !names.hop.going() && !names.bind.going(),
            "the names' resolves go as the chain connects"
        );
        assert!(
            record_lookup.is_none(),
            "the record's resolve goes as the chain connects"
        );
        assert!(race.is_none(), "the race is over once its winner is up");
        assert!(
            negotiate.is_none(),
            "a tunnel's Negotiate is the connection's once it is up"
        );
        TransferState::ProtoConnect(Attached {
            prereq,
            lease,
            proto,
            origin: Some(route.origin),
        })
    }
}

/// A step of the connection's setup (`mstate_process_connecting`), its
/// overall time checked as the pass started: not while receiving is
/// paused; its connect limit is judged once the step has looked at the
/// connection, by its race or after the step.
pub(super) fn connecting<H: Host>(
    run: &mut Run,
    c: Connecting,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    let (state, wake) = connecting_step(run, c, cx);
    after_step(run, state, wake, cx)
}

/// A step of FTP's login as the setup filter connects the chain again
/// over FTP's filter, its overall time checked as the pass started: not
/// while receiving is paused; its connect limit, which the login is
/// under as the setup's, is judged after the step.
pub(super) fn logging_in<H: Host>(
    run: &mut Run,
    l: LoggingIn,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    let (state, wake) = login_step(l, cx);
    after_step(run, state, wake, cx)
}

fn login_step<H: Host>(l: LoggingIn, cx: &mut StepCx<'_, H>) -> (TransferState, Wake) {
    if StepCx::pause(cx).recv_paused() {
        return (TransferState::LoggingIn(l), Wake::Idle);
    }
    log_in(l, cx)
}

/// What follows a step of the setup's, or of the login over it, as the
/// transfer waits on.
fn after_step<H: Host>(
    run: &mut Run,
    mut state: TransferState,
    wake: Wake,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    // The setup waits: the record's filter its TLS put in starts as the
    // pollset is made.
    if wake == Wake::Idle
        && let Some(c) = state.setup_mut()
    {
        match https::tls_ask_starts(c, cx) {
            Ok(false) => {}
            Ok(true) => return (state, Wake::Again),
            Err(kind) => return (state.fail(kind), Wake::Again),
        }
    }
    // Each DNS filter of the chain, none connected while the setup runs,
    // arms the name's timer as the pollset is made, once for each resolve
    // the transfer keeps a record of, the newest first, that wants to run
    // again (`cf_dns_adjust_pollset`, `Curl_resolv_pollset`,
    // `Curl_async_pollset`). The timer is one, armed again each time; in
    // C the oldest's wait stands, however soon a newer one's is, and a
    // library's retry is lost. Here, where the last armed is not the
    // soonest, the soonest is armed once more after the walk, traced as
    // any arming is, so it stands (DIVERGENCE.md). Nothing disarms it as
    // a record goes: it fires, or the transfer's timers are cleared.
    if let Some(c) = state.setup_mut() {
        let now = cx.rest.clock.now();
        let left = match cx.time_left_in(now, Phase::Connecting) {
            TimeLeft::Remaining(left) => left,
            TimeLeft::Expired(_) => Duration::ZERO,
            // `CURL_TIMEOUT_RESOLVE_MS`.
            TimeLeft::Unlimited => Duration::from_secs(300),
        };
        // The last armed, and the soonest.
        let mut armed: Option<(Instant, Instant)> = None;
        for _ in 0..c.chain().dns_filters() {
            for n in 0.. {
                let Some((holder, answered)) = cx.easy().asyncs.nth_newest_held(n) else {
                    break;
                };
                if let Some(at) = async_due(c, holder, answered, (now, left), cx) {
                    arm_from(
                        &mut run.deadlines,
                        cx,
                        TimerKind::AsyncName,
                        now,
                        at.since(now),
                    );
                    armed = Some((at, armed.map_or(at, |(_, soonest)| soonest.min(at))));
                }
            }
        }
        if let Some((last, soonest)) = armed
            && soonest < last
        {
            arm_from(
                &mut run.deadlines,
                cx,
                TimerKind::AsyncName,
                now,
                soonest.since(now),
            );
        }
    }
    (state, wake)
}

/// When the resolve whose record is kept for `holder` in setup `c` wants
/// to run again, if it arms the name's timer, `left` the time it has from
/// `now` (`Curl_async_pollset`): a library's while it runs, for when it
/// says within that, and once `answered`, its channel still open until its
/// record goes, at the end of it; the network resolver's until it has
/// answered, at the end of it; DoH's never, its probes waking the multi.
fn async_due<H: Host>(
    c: &Connecting,
    holder: Holder,
    answered: bool,
    (now, left): (Instant, Duration),
    cx: &mut StepCx<'_, H>,
) -> Option<Instant> {
    let running = match holder {
        Holder::Record => match c.record_lookup.as_deref() {
            Some(RecordLookup::Library(r, _)) => Some(Some(now.after(r.due(left).min(left)))),
            Some(RecordLookup::Doh(_, _)) => Some(None),
            None => None,
        },
        // The name's, above the attempts: the setup's once its race
        // began, its lead's before.
        Holder::Addresses(ConnRank::First) if c.names.hop.going() => {
            Some(c.names.hop.due(now, left))
        }
        Holder::Bind(ConnRank::First) if c.names.bind.going() => Some(c.names.bind.due(now, left)),
        Holder::Addresses(ConnRank::First) => c
            .lead()
            .and_then(|m| m.resolving_due(now, &mut DriveCx::new(cx, None)))
            .map(|due| due.map(|at| at.min(now.after(left)))),
        // A SOCKS proxy's target's, beside either attempt's connection.
        Holder::Target => [Attempt::First, Attempt::Second]
            .into_iter()
            .find_map(|a| c.attempt(a)?.resolve_due(now, left))
            .map(Some),
        Holder::Addresses(ConnRank::Second) | Holder::Bind(_) | Holder::Blocking => None,
    };
    match running {
        Some(due) => due,
        None => answered.then(|| now.after(left)),
    }
}

/// The transfer's time ran out at `now` with its setup, `state`, under
/// way, in CONNECTING: it fails as the handshake it is in says it, what is
/// known of a partly made connection kept (`mstate_handle_timeout`,
/// `Curl_cfchain_report_failed`).
pub(super) fn setup_out_of_time<H: Host>(
    state: TransferState,
    cx: &mut StepCx<'_, H>,
    now: Instant,
) -> TransferState {
    match state {
        TransferState::Connecting(mut c) => {
            let kind = setup_timed_out(&mut c, cx, now);
            // TCP up, or the TLS handshake still under way.
            let partly = c.lead().and_then(ConnectMachine::partly_made);
            report_failed(cx, partly);
            TransferState::Connecting(c).fail(kind)
        }
        TransferState::LoggingIn(mut l) => {
            let kind = setup_timed_out(&mut l.setup, cx, now);
            let LoggingIn { setup, login } = l;
            report_failed(cx, Some(login.partly()));
            TransferState::Connecting(setup).fail(kind)
        }
        _ => unreachable!("only a setup is in CONNECTING"),
    }
}

/// The time ran out as a proxy was asked for its tunnel (`H1_CONNECT`).
pub(super) fn tunnel_timed_out<H: Host>(cx: &mut StepCx<'_, H>) -> ErrorKind {
    trace::fail(
        cx,
        ErrorKind::OperationTimedout,
        format_args!("Proxy CONNECT aborted due to timeout"),
    )
}

/// The connect deadline passed at `now` with the setup under way: the
/// failure, as the handshake it is in says it (`mstate_handle_timeout`).
fn setup_timed_out<H: Host>(c: &mut Connecting, cx: &mut StepCx<'_, H>, now: Instant) -> ErrorKind {
    let ms = cx.easy().report().timings().since_single_ms(now);
    let kind = ErrorKind::OperationTimedout;
    // C reads SOCKS5's GSS-API messages blocking, until its own check
    // of the time left fails the read.
    let lead = c.leader();
    let gss_read = match c.lead_handshake() {
        Some(Handshake::Socks(_)) => socks::timed_out(&mut c.shaking(lead).0, cx),
        _ => None,
    };
    match c.lead_handshake() {
        _ if let Some(failed) = gss_read => failed,
        Some(Handshake::Connect(_) | Handshake::H2Connect(_)) => tunnel_timed_out(cx),
        Some(
            Handshake::Socks(_)
            | Handshake::Haproxy(_)
            | Handshake::Tls(_)
            | Handshake::EchRecord(_)
            | Handshake::Quic(_),
        )
        | None => {
            // Named for the name, while it is not resolved yet: the
            // connection's, which its attempts share, or else its bind
            // name (`bits.dns_resolved`).
            let resolving = (c.names.hop.going()
                || c.lead().is_some_and(ConnectMachine::resolving))
                && c.names.bind.answer().is_none();
            let what = if resolving { "Resolving" } else { "Connection" };
            trace::fail(
                cx,
                kind,
                format_args!("{what} timed out after {ms} milliseconds"),
            )
        }
    }
}

fn connecting_step<H: Host>(
    run: &mut Run,
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    if StepCx::pause(cx).recv_paused() {
        return (TransferState::Connecting(c), Wake::Idle);
    }
    cx.setup_hides_tls = c.https.is_some();
    // One call of C's `Curl_conn_connect`: on until the setup waits, is
    // up or fails.
    if let Err(kind) = https::connect_call(&mut c, cx) {
        return filter_failed(c, cx, kind);
    }
    // The chain's first connect reaches the name's DNS filter, which
    // starts (`cf_dns_start`).
    if c.lead().is_some_and(ConnectMachine::unasked) {
        names::started(cx, &c.route);
    }
    // The name's filter, below the record's, heads SETUP and the HTTPS
    // connect filter: what more came of the resolve the setup goes on
    // beside is taken next, until the chain below connects, for whichever
    // attempts run.
    if let Err(kind) = look_at_name(&mut c, run, cx) {
        return filter_failed(c, cx, kind);
    }
    // The bind name's filter, once a socket put it in, is below the
    // name's.
    match look_at_bind(&mut c.names, &c.route, cx) {
        Ok(look) => {
            if let Some(shut) = bind_timers(run, cx, look) {
                chain_connect_ended(cx, Ok(false));
                return (TransferState::Connecting(c), shut);
            }
        }
        Err(kind) => return filter_failed(c, cx, kind),
    }
    chain_below(run, c, cx)
}

/// What the bind name's filter `look`ed at asks of the timers, and how the
/// transfer waits if nothing below it may connect yet.
fn bind_timers<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>, look: BindGate) -> Option<Wake> {
    match look {
        BindGate::Open { resolved } => {
            // As the first hop's name's (`resolved`).
            if resolved && !cx.easy().asyncs.arms() {
                run.deadlines.clear(TimerKind::AsyncName);
            }
            None
        }
        BindGate::Shut { until } => {
            if let Some(at) = until {
                let wait = wait_ms(cx.now(), at);
                arm(&mut run.deadlines, cx, TimerKind::Eyeballs, wait);
            }
            Some(Wake::Idle)
        }
    }
}

/// The call waits, `wake` as its transfer would, unless a socket put the
/// bind name's filter in: that starts in the same call, and with the name
/// resolved at once the chain below it connects again (`cf_dns_connect`'s
/// `sub_chain_connect`).
fn call_waits<H: Host>(
    run: &mut Run,
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
    wake: Wake,
) -> (TransferState, Wake) {
    if c.names.bind.unstarted().is_some() {
        match look_at_bind(&mut c.names, &c.route, cx) {
            Ok(look) => {
                if bind_timers(run, cx, look).is_none() {
                    return chain_below(run, c, cx);
                }
            }
            Err(kind) => return filter_failed(c, cx, kind),
        }
    }
    chain_connect_ended(cx, Ok(false));
    (TransferState::Connecting(c), wake)
}

/// The chain below the names' filters connects, for as long as the call
/// goes on.
fn chain_below<H: Host>(
    run: &mut Run,
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
) -> (TransferState, Wake) {
    // The HTTPS connect filter's own connect.
    https::second_chosen(&mut c, cx);
    let mut c = c;
    if https::other_leads(&c) {
        c = match drive_other(run, c, cx) {
            Other::Racing(c) => c,
            Other::Up(state, wake) => return (state, wake),
        };
    }
    let mut entered = false;
    loop {
        // The attempt the lease held failed, and the race went on: the
        // second starts, the other attempt is waited for, or every one
        // failed.
        if c.lead_failed() {
            if https::second_due(&mut c, &mut run.deadlines, cx) && second_starts(&mut c) {
                // Its own connect is called.
                entered = false;
                continue;
            }
            if !https::other_leads(&c) {
                c = match drive_other(run, c, cx) {
                    Other::Racing(c) => c,
                    Other::Up(state, wake) => return (state, wake),
                };
            }
            let https = c.https;
            if let Some(kind) = https::all_failed(&c) {
                https::call_ended(https, cx, Err(kind));
                chain_connect_ended(cx, Err(kind));
                // Its attempts held apart, the chain ends with the HTTPS
                // connect filter; the first of them that connected at the
                // network level says when (`cf_hc_cntrl`).
                let chain = Chain::of(
                    crate::conn::Dialing {
                        route: &c.route,
                        dial: crate::conn::Dial::Stream,
                    },
                    head_of(&c),
                    SetupPoint::Resolving,
                    None,
                    true,
                );
                mstate::trace(cx, format_args!("failed to connect {}", chain.failed()));
                let partly = c.race.as_ref().and_then(|r| {
                    r.failed
                        .iter()
                        .chain(r.second.kept())
                        .find_map(ConnectMachine::partly_made)
                });
                report_failed(cx, partly);
                mstate::trace(
                    cx,
                    format_args!("connect failed -> {}", trace::Code(Err(kind))),
                );
                return (TransferState::Connecting(c).fail(kind), Wake::Again);
            }
            https::call_ended(https, cx, Ok(false));
            return call_waits(run, c, cx, Wake::Idle);
        }
        if let Some(SetupPoint::Racing { started: false }) = c.lead().map(ConnectMachine::reached) {
            if https::awaiting(&c, cx) {
                https::call_ended(c.https, cx, Ok(false));
                return call_waits(run, c, cx, Wake::Idle);
            }
            https::start(&mut c, &mut run.deadlines, cx);
            if race_starts(&mut c, cx).is_err() {
                return (
                    TransferState::Connecting(c).fail(ErrorKind::OutOfMemory),
                    Wake::Again,
                );
            }
        }
        let lead = c.leader();
        // A DNS filter a handshake added above the setup filter started,
        // and connects the chain below it again.
        if c.attempt(lead).is_some_and(|m| m.reenters) {
            c.attempt_mut(lead).reenters = false;
            entered = false;
        }
        let chain = enter_setup(&mut c, cx, &mut entered, lead);
        let partly = c.lead().and_then(ConnectMachine::partly_made);
        let https = c.https;
        let (next, wake) = connect_once(run, c, cx, lead);
        match next {
            TransferState::Connecting(next) if wake == Wake::Again => c = next,
            // The chain below FTP's filter connected in this call: the
            // setup filter connects it again, FTP's login moving on.
            TransferState::LoggingIn(l) => return log_in(l, cx),
            TransferState::Done(ref d) => {
                let kind = d.result.expect_err("a setup is done with only as it fails");
                https::call_ended(https, cx, Err(kind));
                chain_connect_ended(cx, Err(kind));
                if let Some(chain) = chain {
                    // The HTTPS connect filter holds its attempt's
                    // filters apart from the chain once its call is over.
                    let chain = chain.failed();
                    mstate::trace(cx, format_args!("failed to connect {chain}"));
                }
                // What connected says when, after the chain
                // (`Curl_conn_report_failed`).
                report_failed(cx, partly);
                mstate::trace(
                    cx,
                    format_args!("connect failed -> {}", trace::Code(Err(kind))),
                );
                return (next, wake);
            }
            TransferState::Connecting(mut next) => {
                // The lease's attempt waits: the second may be due, and
                // is driven after it if it is out of the lease.
                if https::second_due(&mut next, &mut run.deadlines, cx) && second_starts(&mut next)
                {
                    c = next;
                    entered = false;
                    continue;
                }
                if !https::other_leads(&next) {
                    next = match drive_other(run, next, cx) {
                        Other::Racing(next) => next,
                        Other::Up(state, wake) => return (state, wake),
                    };
                }
                https::call_ended(https, cx, Ok(false));
                return call_waits(run, next, cx, wake);
            }
            next => return (next, wake),
        }
    }
}

/// The record's filter or the name's, each connected before what is below
/// it, failed the call in `kind` first (`cf_dns_connect`): the call fails as any
/// does, the chain as far as the setup got named, then its socket's
/// connect reported (`Curl_conn_connect`, `Curl_conn_report_failed`).
fn filter_failed<H: Host>(
    c: Connecting,
    cx: &mut StepCx<'_, H>,
    kind: ErrorKind,
) -> (TransferState, Wake) {
    chain_connect_ended(cx, Err(kind));
    let chain = c.chain().on(cx.rank()).failed();
    mstate::trace(cx, format_args!("failed to connect {chain}"));
    report_failed(cx, c.lead().and_then(ConnectMachine::partly_made));
    mstate::trace(
        cx,
        format_args!("connect failed -> {}", trace::Code(Err(kind))),
    );
    (TransferState::Connecting(c).fail(kind), Wake::Again)
}

/// A call of the chain's connect ends, up, under way or failed, as the
/// filter at its top, the name's DNS one, traces it (`Curl_conn_connect`).
fn chain_connect_ended<H: Host>(cx: &mut StepCx<'_, H>, ended: Result<bool, ErrorKind>) {
    connect_ended_at(cx, Component::DnsFilter, ended);
}

/// The same, `top` the filter at the chain's top.
pub(super) fn connect_ended_at<H: Host>(
    cx: &mut StepCx<'_, H>,
    top: Component,
    ended: Result<bool, ErrorKind>,
) {
    let (code, done) = match ended {
        Ok(done) => (trace::Code(Ok(())), u8::from(done)),
        Err(kind) => (trace::Code(Err(kind)), 0),
    };
    trace::of(
        cx,
        top,
        format_args!("Curl_conn_connect(block=0) -> {code}, done={done}"),
    );
    if ended.is_err() {
        trace::of(
            cx,
            top,
            format_args!("Curl_conn_connect(), filter returned {code}"),
        );
    }
}

/// What heads the setup's chain above its setup filter.
fn head_of(c: &Connecting) -> Head {
    Head {
        https: c.https.is_some(),
        record: c.record_ask.is_some_and(|a| a.heads()),
        bind: c.names.bind.has_filter(),
        tls_record: c.record_ask.is_some_and(|a| !a.heads()),
        h2: false,
        ftp: false,
        tls_in_place: None,
    }
}

/// The same, with FTP's filter below the setup filter once it is put in,
/// and the TLS its login put on in place below it.
fn head_with_ftp(c: &mut Connecting) -> Head {
    let head = head_of(c);
    match &c.proto {
        // FTP's filter, put in as the chain below connected, keeps its line.
        ProtoState::Ftp(request) => Head {
            ftp: true,
            tls_in_place: request.tls_in_place(&mut c.lease),
            ..head
        },
        _ => head,
    }
}

/// Attempt `a`'s name resolved, found as `found` says: said, and timed.
fn resolved<H: Host>(
    c: &Connecting,
    run: &mut Run,
    cx: &mut StepCx<'_, H>,
    answer: Option<curl_alloc::TryArc<crate::conn::Answer>>,
    found: Found,
) {
    // The network resolver's timer goes as its answer is taken; a
    // library's channel, still open, goes on arming it until its record
    // goes (`Curl_async_pollset`).
    if !cx.easy().asyncs.arms() {
        run.deadlines.clear(TimerKind::AsyncName);
    }
    // A Unix socket's address is made, not looked up (`resolv_unix`).
    if !c.route.destination().is_unix() {
        let of = Lookup::first(&c.route);
        if let Found::Stale(asked) | Found::Resolved(asked) = found {
            trace_resolved(cx, of, Some(asked), answer.as_deref());
        }
    }
    cx.mark(Timer::NameLookup);
    if let Some(answer) = &answer {
        report_resolved(cx, answer, c.route.destination().port());
    }
}

/// The name's resolve the setup goes on beside, looked at as its filter
/// looks at it in each call of the chain's connect (`cf_dns_connect`):
/// what more came is for the attempts to follow as they are next driven,
/// and once all of it has, it is said. Its failure fails the setup at
/// once, whichever attempt leads and however far, as C's filter fails the
/// connect it is in before its chain's (`cf_dns_connect`'s hard failure).
fn look_at_name<H: Host>(
    c: &mut Connecting,
    run: &mut Run,
    cx: &mut StepCx<'_, H>,
) -> Result<(), ErrorKind> {
    let polled = c
        .names
        .hop
        .poll(c.route.destination(), &mut DriveCx::new(cx, None));
    match polled {
        Ok(LateLook::Waiting) => Ok(()),
        Ok(LateLook::Found(found)) => {
            let answer = c.names.hop.answer().cloned();
            resolved(c, run, cx, answer, found);
            Ok(())
        }
        Ok(LateLook::Failed(e)) => Err(connect_failed(cx, &c.route, &c.route.origin, e)),
        Err(curl_alloc::OutOfMemory) => Err(ErrorKind::OutOfMemory),
    }
}

/// What a look at the bind name's filter in `names` came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindGate {
    /// What is below it may connect: there is none, or its name
    /// `resolved`, just now or before, or never will.
    Open { resolved: bool },
    /// Nothing below it may, until the name resolves, or `until` then
    /// alone.
    Shut { until: Option<Instant> },
}

/// The bind name's filter in `names`, put in as a setup over `route`
/// opened a socket, looked at as each call of the chain's connect reaches
/// it, for the transfer's connection or its second (`cf_dns_connect`): the
/// name's resolve started in the first, what came of it said. One that
/// fails is not the filter's failure (`cf_dns_vital_query`), but the
/// attempts', which are told why, unless the application stopped it.
pub(crate) fn look_at_bind<H: Host>(
    names: &mut SetupNames,
    route: &NetRoute,
    cx: &mut StepCx<'_, H>,
) -> Result<BindGate, ErrorKind> {
    names::bind_started(cx, names);
    let options = drive_options(cx);
    let looked = names.bind.look(&mut DriveCx::new(cx, None), options);
    let (found, failed) = match looked {
        BindLook::Open => return Ok(BindGate::Open { resolved: false }),
        BindLook::Shut(until) => return Ok(BindGate::Shut { until }),
        BindLook::Found(found) => (Some(found), None),
        BindLook::Failed(e) => (None, Some(e)),
    };
    let of = Lookup {
        peer: names.bind.peer().expect("a name was looked up"),
        ip: route.ip(),
        proxy: false,
    };
    if let Some(e) = failed {
        let kind = match e {
            ConnectError::Unresolved(why) => resolve_failed(cx, of, why),
            ConnectError::OutOfMemory => return Err(ErrorKind::OutOfMemory),
            ConnectError::Aborted => return Err(ErrorKind::AbortedByCallback),
            ConnectError::Refused(kind) | ConnectError::Failed(_, kind) => kind,
        };
        names.bind.failed(kind);
        return Ok(BindGate::Open { resolved: true });
    }
    let answer = names.bind.answer().map(|a| &**a);
    if let Some(Found::Stale(asked) | Found::Resolved(asked)) = found {
        trace_resolved(cx, of, Some(asked), answer);
    }
    if cx.rank() == ConnRank::First {
        cx.mark(Timer::NameLookup);
    }
    if let Some(answer) = answer {
        report_resolved(cx, answer, of.peer.port());
    }
    Ok(BindGate::Open { resolved: true })
}

/// SETUP's connect is entered (`cf_setup_connect`), and traces the chain
/// C would have: once the name is resolved, at the first connect of a
/// call, again as it adds a filter, and as it starts over. Returns the
/// chain as the connect goes on to, for its failure to name.
fn enter_setup<H: Host>(
    c: &mut Connecting,
    cx: &mut StepCx<'_, H>,
    entered: &mut bool,
    a: Attempt,
) -> Option<Chain> {
    // A SOCKS proxy's destination's DNS filter sits above the setup
    // filter, and is connected first: a failed lookup fails the call
    // before the setup filter is entered.
    if !*entered && let Some(Handshake::Socks(_)) = c.handshake(a) {
        let (mut s, mut t) = c.shaking(a);
        if socks::ask_first(&mut s, &mut t, cx) {
            *entered = true;
        }
    }
    let head = head_of(c);
    let mut ask = c.record_ask;
    let baller = https::baller(c, a);
    let setup = c.attempt(a)?;
    let under_way = c.handshake(a).map(Handshake::filter);
    let chain = enter_chain(
        setup,
        &c.route,
        (head, baller),
        under_way,
        cx,
        entered,
        Some(&mut ask),
    );
    c.record_ask = ask;
    Some(chain)
}

/// The HTTPS connect filter's attempt `name` is connected again, its
/// chain from SETUP down said as the multi's trace says chains
/// (`cf_hc_baller_connect`).
fn baller_called<H: Host>(cx: &mut StepCx<'_, H>, name: &str, chain: &Chain) {
    if trace::traces(cx, Component::Multi) {
        let view = chain.setup_view();
        trace::of(cx, Component::HttpsConnect, format_args!("{name} {view}"));
    }
}

/// SETUP's connect entered over `chain`: its line, then, while the
/// tunnel through a proxy is to be made, the HTTP-PROXY filter's under it
/// (`cf_setup_connect`, `http_proxy_cf_connect`'s `CONNECT`, `CONNECT-UDP`
/// for a tunnel of datagrams), and the HTTP/1 tunnel's under that, once
/// it is put in (`cf_h1_proxy_connect`).
fn setup_entered<H: Host>(cx: &mut StepCx<'_, H>, chain: Chain, udp: bool) {
    side::setup_connect(cx, &chain);
    if chain.connects(Component::HttpProxy) {
        let what = if udp { "CONNECT-UDP" } else { "CONNECT" };
        trace::of(cx, Component::HttpProxy, format_args!("{what}"));
        if chain.connects(Component::H1Proxy) {
            trace::of(cx, Component::H1Proxy, format_args!("connect"));
        }
    }
}

/// `enter_setup` of the chain `setup` makes over `plan`, under `head`,
/// with the handshake `under_way` started; the HTTPS connect filter's
/// attempt named `baller`, if the filter heads it, said as the call
/// enters it (`cf_hc_baller_connect`). The origin's TLS, added, puts
/// in the filter asking for the origin's record in `ask` where it asks
/// for one there: the transfer's own setup, which a second connection's
/// is not.
pub(super) fn enter_chain<H: Host>(
    setup: &ConnectMachine,
    plan: &NetRoute,
    (mut head, baller): (Head, Option<&'static str>),
    under_way: Option<Component>,
    cx: &mut StepCx<'_, H>,
    entered: &mut bool,
    ask: Option<&mut Option<https::RecordAsk>>,
) -> Chain {
    let reached = setup.reached();
    let rank = cx.rank();
    // The route as the attempt dials it, which a race's second dials
    // otherwise than the first.
    let route = setup.dialing();
    let chain = |head, reached, under_way, installed| {
        Chain::of(route, head, reached, under_way, installed).on(rank)
    };
    let udp = route.asks_udp();
    // Once in a call, as it first enters SETUP.
    let mut baller = baller.filter(|_| !*entered);
    let mut entry = |cx: &mut StepCx<'_, H>, chain: Chain| {
        if let Some(name) = baller.take() {
            baller_called(cx, name, &chain);
        }
        setup_entered(cx, chain, udp);
    };
    match reached {
        SetupPoint::Resolving => return chain(head, reached, None, true),
        // Retrying, the SOCKS filter put the happy eyeballs filter below
        // it itself (`socks_proxy_cf_connect`), and goes on connecting in
        // the same call: SETUP adds none.
        SetupPoint::Racing { started: false } if setup.socks_retry().is_some() => {
            let racing = chain(head, SetupPoint::Racing { started: true }, None, true);
            if !*entered {
                entry(cx, racing);
                *entered = true;
            }
            return racing;
        }
        SetupPoint::Racing { started: false } => {
            // The happy eyeballs filter is added (`cf_setup_add_ip_happy`).
            entry(cx, chain(head, reached, None, true));
            let peer = plan.destination();
            let to = if plan.proxy_over_quic() {
                "HTTP/3 proxy"
            } else if plan.proxy.as_ref().is_some_and(|p| p.tunnels()) {
                "proxy"
            } else {
                "origin"
            };
            let at = port_text(peer.port());
            trace::of_with(
                cx,
                Component::Setup,
                &[
                    b"happy eyeballing to ",
                    to.as_bytes(),
                    b" ",
                    peer.name(),
                    at.bytes(),
                ],
            );
            let racing = chain(head, SetupPoint::Racing { started: true }, None, true);
            entry(cx, racing);
            *entered = true;
            return racing;
        }
        SetupPoint::Racing { started: true } | SetupPoint::Dialed(..) => {}
    }
    if !*entered {
        entry(cx, chain(head, reached, under_way, true));
        *entered = true;
    }
    let (SetupPoint::Dialed(made, _), None) = (reached, under_way) else {
        return chain(head, reached, under_way, true);
    };
    let Some(due) = handshake_due(plan, setup, made) else {
        return chain(head, reached, None, true);
    };
    // The tunnel's filter was added with the HTTPS proxy's TLS below it,
    // and goes on connecting in the same call.
    if let Due::Tunnel = due
        && made.proxy_tls
    {
        return chain(head, reached, Some(Component::HttpProxy), false);
    }
    let filter = match due {
        Due::Socks(_) => {
            let leg = plan.socks().expect("through a SOCKS proxy");
            if leg.version.resolves_locally() && !made.target_filter {
                names::target_created(cx, leg.to, leg.version.ip(plan.ip()));
            }
            // A handshake retried is the same filter's, added once.
            if setup.socks_retry().is_none() {
                let at = port_text(leg.to.port());
                trace::of_with(
                    cx,
                    Component::Setup,
                    &[b"added SOCKS filter to ", leg.to.name(), at.bytes()],
                );
            }
            Component::Socks
        }
        Due::Tunnel => {
            trace::of(
                cx,
                Component::Setup,
                format_args!("added HTTP proxy tunnel filter"),
            );
            Component::HttpProxy
        }
        Due::Preface => {
            trace::of(cx, Component::Setup, format_args!("added HAPROXY filter"));
            Component::Haproxy
        }
        // An HTTPS proxy's TLS below its tunnel is added with it
        // (`cf_setup_add_http_proxy`); one requests go whole to is the
        // origin's filter (`cf_setup_add_origin_filters`), whose line says
        // so though the TLS is the proxy's.
        Due::Tls(TlsSide::Proxy) if plan.proxy.as_ref().is_some_and(|p| p.tunnels()) => {
            trace::of(
                cx,
                Component::Setup,
                format_args!("added SSL filter for HTTP proxy"),
            );
            trace::of(
                cx,
                Component::Setup,
                format_args!("added HTTP proxy tunnel filter"),
            );
            Component::SslProxy
        }
        Due::Tls(side) => {
            // The origin's, where no HTTPS connect filter asked for the
            // record, asks for it itself, its filter put in first
            // (`Curl_cf_ssl_insert_after`).
            let tls = plan
                .start_tls()
                .filter(|_| side == TlsSide::Origin && !head.https);
            if let (Some(tls), Some(ask)) = (tls, ask)
                && ask.is_none()
                && let Some(asked) = https::RecordAsk::with_tls(plan, &tls.options.ech)
            {
                names::tls_record_created(cx, plan);
                *ask = Some(asked);
                head.tls_record = true;
            }
            trace::of(
                cx,
                Component::Setup,
                format_args!("added SSL filter for origin"),
            );
            side.filter()
        }
        // The capsule filter goes in with it, below.
        Due::Quic => {
            trace::of(
                cx,
                Component::Setup,
                format_args!("added QUIC filter for origin"),
            );
            Component::Http3
        }
    };
    // The tunnel's filter installs its HTTP/1.1 one as it first connects.
    entry(cx, chain(head, reached, Some(filter), false));
    chain(head, reached, Some(filter), true)
}

/// One step of attempt `a`'s setup within a call: a handshake's, the
/// next handshake started, or a drive of the connect machine. Only the
/// lead's clears the race's timer as it connects.
fn connect_once<H: Host>(
    run: &mut Run,
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
    a: Attempt,
) -> (TransferState, Wake) {
    if c.handshake(a).is_some() {
        let shook = {
            let (mut s, mut t) = c.shaking(a);
            step_handshake(&mut s, &mut t, cx)
        };
        return c.shook(a, shook, cx);
    }
    if let Some(SetupPoint::Dialed(..)) = c.attempt(a).map(ConnectMachine::reached) {
        return handshake_next(c, cx, a);
    }
    let setup = DriveOptions {
        service_known: https::service_known(&c),
        ..drive_options(cx)
    };
    let mut displaced = None;
    // What is known of the record, for a QUIC attempt the drive makes.
    let record = https::RecordNow::owned(c.record_ask.as_ref(), c.record.as_ref());
    // An HTTP/3 proxy's tunnels are the race's attempts, checked first.
    let mut connected = match tunnels_drive(&mut c, cx, a) {
        Ok(Tunnels::Idle) => c.connect_attempt(
            a,
            &mut DriveCx::new(cx, Some(&mut run.deadlines)).knowing(record),
            setup,
            &mut displaced,
            ConnectMachine::drive,
        ),
        decided => tunnel_decided(&mut c, a, run, cx, &mut displaced, decided),
    };
    // A QUIC connection to the proxy made, its tunnel's `CONNECT` goes
    // in the same check (`cf_h3_proxy_connect`).
    if let Ok(Connected::Connecting(Progress::Tunnel { until })) = connected {
        connected = match tunnels_drive(&mut c, cx, a) {
            Ok(Tunnels::Idle) => {
                // The attempt runs on, its tunnel asked for: the race says
                // what it checked, as C's does once the baller's connect
                // returns.
                if let Some(m) = c.attempt(a) {
                    m.checked(cx);
                }
                Ok(Connected::Connecting(Progress::Waiting { until }))
            }
            decided => tunnel_decided(&mut c, a, run, cx, &mut displaced, decided),
        };
    }
    // The race is over once an attempt connects, a proxy's or not
    // (`cf_ip_happy_connect`).
    if a == c.leader()
        && !matches!(
            connected,
            Ok(Connected::Connecting(
                Progress::Resolved(_)
                    | Progress::Trying { .. }
                    | Progress::Failed
                    | Progress::Waiting { .. }
                    | Progress::Tunnel { .. }
                    | Progress::Resolving { .. }
                    | Progress::AwaitingRecord { .. }
                    | Progress::TimedOut
            ))
        )
    {
        run.deadlines.clear(TimerKind::Eyeballs);
    }
    match connected {
        Ok(Connected::Connecting(Progress::Resolved(found))) => {
            let answer = c.attempt(a).and_then(|m| m.answer().cloned());
            resolved(&c, run, cx, answer, found);
            (TransferState::Connecting(c), Wake::Again)
        }
        // The drive traced the failure.
        Ok(Connected::Connecting(Progress::Failed)) => (TransferState::Connecting(c), Wake::Again),
        // Out of time as the race looked, none of its attempts connected:
        // the attempt fails, its machine let go as any failed attempt's.
        Ok(Connected::Connecting(Progress::TimedOut)) => {
            let kind = race_timed_out(cx, &c.route, &c.route.origin);
            attempt_failed(c, cx, a, kind)
        }
        Ok(Connected::Connecting(Progress::Dialed)) => {
            let machine = c.attempt(a).expect("the attempt that dialed");
            let reached = machine.reached();
            let merged = Chain::of(machine.dialing(), head_of(&c), reached, None, false);
            winner_merged(cx, Component::HappyEyeballs, merged.on(cx.rank()));
            let remote = c.attempt_mut(a).dialed().remote().clone();
            eyeballs_won(cx, &c.route, &remote);
            (TransferState::Connecting(c), Wake::Again)
        }
        // A connect under way is polled at the next call.
        Ok(Connected::Connecting(
            Progress::Trying { until, .. }
            | Progress::Waiting { until }
            | Progress::Tunnel { until },
        )) => {
            waiting(run, cx, until);
            (TransferState::Connecting(c), Wake::Idle)
        }
        // The resolve's own timer is armed as the pollset is made
        // (`after_step`); over DoH, whose probes wake the multi, none.
        Ok(Connected::Connecting(Progress::Resolving { retry, delay })) => {
            if retry.is_none() {
                run.deadlines.clear(TimerKind::AsyncName);
            }
            if let Some(at) = delay {
                let wait = wait_ms(cx.now(), at);
                arm(&mut run.deadlines, cx, TimerKind::Eyeballs, wait);
            }
            (TransferState::Connecting(c), Wake::Idle)
        }
        Ok(Connected::Connecting(Progress::AwaitingRecord { until })) => {
            let wait = wait_ms(cx.now(), until);
            arm(&mut run.deadlines, cx, TimerKind::Eyeballs, wait);
            (TransferState::Connecting(c), Wake::Idle)
        }
        Ok(Connected::Established { remote, local, at }) => {
            let he = Component::HappyEyeballs;
            let won = Chain::connected(c.lease.conn(), head_of(&c), false, Component::H1Proxy);
            winner_merged(cx, he, won.on(cx.rank()).merged_at(he));
            eyeballs_won(cx, &c.route, &remote);
            let lost = c.loser(displaced);
            up(c, cx, Ends { remote, local }, at, false, lost)
        }
        // A reused connection is up: nothing to trace or time
        // (`Curl_conn_connect` returns before `conn_connect_trace`).
        Ok(Connected::AlreadyUp { remote, local }) => {
            if let Some(remote) = remote {
                cx.report_mut().set_primary(Ends { remote, local });
            }
            (c.attached(Prereq::Owed), Wake::Again)
        }
        Err(e) => {
            let kind = connect_failed(cx, &c.route, &c.route.origin, e);
            if a != c.leader() {
                // The drive let the attempt go.
                https::other_failed(&mut c, kind);
                return (TransferState::Connecting(c), Wake::Idle);
            }
            attempt_failed(c, cx, a, kind)
        }
    }
}

/// Attempt `a`'s race's tunnels through an HTTP/3 proxy moved on, if
/// its setup races.
fn tunnels_drive<H: Host>(
    c: &mut Connecting,
    cx: &mut StepCx<'_, H>,
    a: Attempt,
) -> Result<Tunnels, OutOfMemory> {
    let racing = c
        .attempt(a)
        .is_some_and(|m| matches!(m.reached(), SetupPoint::Racing { .. }));
    if !racing {
        return Ok(Tunnels::Idle);
    }
    let (s, mut lent) = c.shaking(a);
    h3tunnel::drive(s.machine, &mut lent, cx)
}

/// A tunnel through an HTTP/3 proxy decided, or a drive of them out of
/// memory: the setup moves on with it.
fn tunnel_decided<H: Host>(
    c: &mut Connecting,
    a: Attempt,
    run: &mut Run,
    cx: &mut StepCx<'_, H>,
    displaced: &mut Option<ConnectMachine>,
    decided: Result<Tunnels, OutOfMemory>,
) -> Result<Connected, ConnectError> {
    let setup = drive_options(cx);
    let mut dcx = DriveCx::new(cx, Some(&mut run.deadlines));
    match decided {
        Ok(Tunnels::Idle) => unreachable!("an undecided drive moves the setup on"),
        Ok(Tunnels::Through(i)) => {
            c.connect_attempt(a, &mut dcx, setup, displaced, |m, cx, o, _| {
                m.tunneled(cx, o, i)
            })
        }
        Ok(Tunnels::Failed(i, kind)) => {
            c.connect_attempt(a, &mut dcx, setup, displaced, |m, cx, _, names| {
                m.tunnel_failed(cx, names, i, kind)
            })
        }
        Err(OutOfMemory) => Err(ConnectError::OutOfMemory),
    }
}

/// What a drive of a setup is told of the transfer's options.
/// None asks for an HTTPS record of the destination: the transfer's own
/// setup, which may, says whether it is known.
pub(crate) fn drive_options<H: Host>(cx: &mut StepCx<'_, H>) -> DriveOptions {
    let options = cx.easy().options();
    DriveOptions {
        wildcard: cx.easy().wildcard_resolve,
        max_age: options.limits.reuse.dns_max_age,
        delay: options.limits.eyeballs.0,
        service_known: true,
        socket: crate::conn::SocketSetup::of(&options.sockets),
        #[cfg(test)]
        layer: options.layer,
        #[cfg(any(test, feature = "test-util"))]
        linger: cx.rest.linger,
    }
}

/// Attempt `a` failed with `kind`, traced: the transfer fails, unless it
/// races another attempt, which goes on (`cf_hc_connect`). The lead's
/// failure is weighed for the race; the other's is let go.
pub(super) fn attempt_failed<H: Host>(
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
    a: Attempt,
    kind: ErrorKind,
) -> (TransferState, Wake) {
    let lead = a == c.leader();
    if lead && (c.race.is_none() || !https::attempt_failed(&mut c, kind)) {
        return (TransferState::Connecting(c).fail(kind), Wake::Again);
    }
    // A handshake's failure leaves its setup running: its connection is
    // kept until the race ends.
    if let Some(mut lost) = c.fail_attempt(a) {
        match (&mut c.race, lost.reached()) {
            (Some(race), SetupPoint::Dialed(..)) => {
                // No one drives it again: what its handshake held goes now.
                lost.handshake = None;
                match a {
                    Attempt::First => {
                        assert!(race.failed.is_none(), "an attempt fails once");
                        race.failed = Some(lost);
                    }
                    Attempt::Second => race.second = RaceSecond::Kept(lost),
                }
            }
            _ => lost.discard(&mut DriveCx::new(cx, None)),
        }
    }
    if lead {
        (TransferState::Connecting(c), Wake::Again)
    } else {
        https::other_failed(&mut c, kind);
        (TransferState::Connecting(c), Wake::Idle)
    }
}

/// The race starts with its first attempt, in the lease, where a second
/// may follow: what the second is made from is kept.
fn race_starts<H: Host>(c: &mut Connecting, cx: &StepCx<'_, H>) -> Result<(), OutOfMemory> {
    if c.race.is_some() || !https::may_race(c, cx) {
        return Ok(());
    }
    let at = cx.now();
    let (Some(answer), Some(makings)) = (
        c.lead().and_then(|m| m.addresses().cloned()),
        c.lead().map(ConnectMachine::makings),
    ) else {
        unreachable!("an attempt starts once what it connects to is known");
    };
    c.race = Some(curl_alloc::try_box(Race {
        answer,
        makings,
        second: RaceSecond::Unstarted,
        lead: Attempt::First,
        at,
        first_failed: None,
        failed: None,
        replied: false,
    })?);
    Ok(())
}

/// The second attempt starts beside the first, racing the addresses the
/// first resolved (`cf_hc_baller_init`): one over TCP leads from now on,
/// one over QUIC runs beside the first over TCP. Whether it leads, to be
/// driven as the lead.
fn second_starts(c: &mut Connecting) -> bool {
    let alpn = https::second_started(c);
    let race = c.race.as_mut().expect("a race of two");
    let route = c.route.clone();
    let dial = match alpn {
        https::Alpn::H3 => Dial::Quic,
        https::Alpn::H2 | https::Alpn::H1 => Dial::Stream,
    };
    let (closer, settings, created) = race.makings.clone();
    let number = c.lease.number();
    let second = ConnectMachine::racing(
        number,
        route,
        dial,
        created,
        closer,
        settings,
        race.answer.clone(),
    );
    assert!(
        matches!(race.second, RaceSecond::Unstarted),
        "one second attempt"
    );
    race.second = RaceSecond::Running(second);
    if alpn == https::Alpn::H3 {
        return false;
    }
    race.lead = Attempt::Second;
    true
}

/// What a drive of the setup beside the lead came to.
enum Other {
    /// The setup goes on.
    Racing(Connecting),
    /// It made the connection, which is up.
    Up(TransferState, Wake),
}

/// The race's attempt beside the lead is driven in its turn as C's
/// filter drives its ballers (`cf_hc_connect`): before the lead if it is
/// the first, after it if the second, as the lead is, on until it waits:
/// its connect, then its handshakes. Its failure is its own; the
/// transfer's step ends here if it made the connection.
fn drive_other<H: Host>(run: &mut Run, mut c: Connecting, cx: &mut StepCx<'_, H>) -> Other {
    let Some(a) = c.beside() else {
        return Other::Racing(c);
    };
    loop {
        let Some(other) = c.attempt(a) else {
            return Other::Racing(c);
        };
        // Its chain is traced as SETUP's connect enters it: while it
        // races, its own; dialed, with the handshake it adds.
        let mut entered = false;
        if let SetupPoint::Dialed(..) = other.reached() {
            enter_setup(&mut c, cx, &mut entered, a);
        } else {
            let chain = Chain::of(other.dialing(), head_of(&c), other.reached(), None, true);
            setup_entered(cx, chain, other.dialing().asks_udp());
        }
        match connect_once(run, c, cx, a) {
            (TransferState::Connecting(next), Wake::Again) => c = next,
            (TransferState::Connecting(next), _) => return Other::Racing(next),
            (state, wake) => return Other::Up(state, wake),
        }
    }
}

/// Connected to the first hop, or a handshake over it made: the next
/// handshake starts, in cf-setup.c's order, which is decided here alone:
/// the SOCKS proxy's, (the HTTP proxy's TLS, with step 43), the HTTP
/// proxy's tunnel, the PROXY protocol's line, the origin's TLS. With
/// none left, the connection is open.
fn handshake_next<H: Host>(
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
    a: Attempt,
) -> (TransferState, Wake) {
    let made = c.attempt_mut(a).dialed().made();
    let setup = c.attempt(a).expect("a handshake is due over a setup");
    if let Some(due) = handshake_due(&c.route, setup, made) {
        let started = {
            let (mut s, mut t) = c.shaking(a);
            start_handshake(&mut s, &mut t, cx, due)
        };
        return c.shook(a, started, cx);
    }
    // The origin's QUIC connection made through the tunnel is the
    // connection's session.
    let h3 = match c.attempt_mut(a).dialed().take_quic() {
        Some(quic) => match curl_alloc::try_box(crate::proto::http3::H3Conn::new(quic)) {
            Ok(h3) => Some(h3),
            Err(OutOfMemory) => {
                return (
                    TransferState::Connecting(c).fail(ErrorKind::OutOfMemory),
                    Wake::Again,
                );
            }
        },
        None => None,
    };
    let preface = c.attempt(a).is_some_and(ConnectMachine::sends_preface);
    let mut displaced = None;
    let up_at = c.handshaken(a, &mut displaced);
    if let Some(h3) = h3 {
        c.lease.get().put_h3(h3);
    }
    let lost = c.loser(displaced);
    match up_at {
        Connected::Established { remote, local, at } => {
            up(c, cx, Ends { remote, local }, at, preface, lost)
        }
        _ => unreachable!("the handshakes make the connection"),
    }
}

/// A handshake still to make over a dialed connection.
#[derive(Clone, Copy)]
pub(super) enum Due {
    Socks(crate::conn::socks::Version),
    Tunnel,
    Preface,
    Tls(TlsSide),
    /// The origin's QUIC connection, through a CONNECT-UDP tunnel.
    Quic,
}

/// The handshake to make next over `setup`, over `route`, which made
/// `made`, in cf-setup.c's order; none once they are all made.
pub(super) fn handshake_due(route: &NetRoute, setup: &ConnectMachine, made: Made) -> Option<Due> {
    if let Some(version) = route.socks().map(|leg| leg.version)
        && !made.socks
    {
        return Some(Due::Socks(version));
    }
    let tunnels = route.proxy.as_ref().is_some_and(|p| p.tunnels());
    let proxy_tls = route.proxy_secured() && !made.proxy_tls;
    if proxy_tls && tunnels {
        return Some(Due::Tls(TlsSide::Proxy));
    }
    if tunnels && made.tunnel.is_none() {
        return Some(Due::Tunnel);
    }
    if setup.sends_preface() && !made.preface {
        return Some(Due::Preface);
    }
    // Requests go whole to the HTTPS proxy: its TLS is the origin's
    // filter, the last but for none.
    if proxy_tls {
        return Some(Due::Tls(TlsSide::Proxy));
    }
    // Through a CONNECT-UDP tunnel, the origin's TLS is its QUIC
    // connection's.
    if setup.dialing().tunnels_udp() {
        return (!made.quic).then_some(Due::Quic);
    }
    if route.secured_from_start() && !made.tls {
        return Some(Due::Tls(TlsSide::Origin));
    }
    None
}

/// The handshake `due` starts over a setup.
pub(super) fn start_handshake<H: Host>(
    s: &mut SetupMut<'_>,
    t: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
    due: Due,
) -> Result<Wake, Failure> {
    match due {
        Due::Socks(version) => socks::dialed(s, t, cx, version),
        Due::Tunnel => tunnel::dialed(s, t, cx),
        Due::Preface => haproxy::start(s, t, cx),
        Due::Tls(side) => tls::start(s, t, cx, side),
        Due::Quic => quictunnel::start(s, t, cx),
    }
}

/// The handshake under way over a setup moves on, by its driver.
pub(super) fn step_handshake<H: Host>(
    s: &mut SetupMut<'_>,
    t: &mut Lent<'_>,
    cx: &mut StepCx<'_, H>,
) -> Result<Wake, Failure> {
    let under_way = match s.handshake.as_deref().expect("a handshake under way") {
        Handshake::Socks(_) => socks::step,
        Handshake::Connect(_) => tunnel::step,
        Handshake::H2Connect(_) => h2tunnel::step,
        Handshake::Quic(_) => quictunnel::step,
        Handshake::Haproxy(_) => haproxy::step,
        &Handshake::Tls(side) => return tls::step(s, t, cx, side),
        &Handshake::EchRecord(alpn) => return tls::record_step(s, t, cx, alpn),
    };
    under_way(s, t, cx)
}

/// The name `route` connects to first, missing from the cache, is not
/// resolved for IPv6 alone without IPv6 (`can_resolve_dns_queries`).
fn no_ipv6<H: Host>(cx: &mut StepCx<'_, H>, of: Lookup<'_>) -> ErrorKind {
    let peer = of.peer;
    let (host, at) = (peer.name(), port_text(peer.port()));
    let queries = queries(peer, of.ip, cx.rest.ipv6_works);
    let kind = if of.proxy {
        ErrorKind::CouldntResolveProxy
    } else {
        ErrorKind::CouldntResolveHost
    };
    let code = trace::Code(Err(kind));
    let dns = Component::Dns;
    trace::of(
        cx,
        dns,
        format_args!("[{queries}] hostip_resolv started -> {code}"),
    );
    let kind = trace::fail_with(cx, kind, &[b"Could not resolve: ", host, at.bytes()]);
    trace::fail_with(cx, kind, &[b"Could not resolve: ", host])
}

/// `:port`, as a line shows it after a name.
fn port_text(port: u16) -> Text<8> {
    Text::clipped(format_args!(":{port}")).0
}

/// The debug build failed the resolve of IPv6 addresses alone of the name
/// `route` connects to first, before the cache was looked in
/// (`hostip_resolv`, `CURL_DBG_RESOLV_FAIL_IPV6`).
fn debug_failed_ipv6<H: Host>(cx: &mut StepCx<'_, H>, of: Lookup<'_>) -> ErrorKind {
    let peer = of.peer;
    let (host, at) = (peer.name(), port_text(peer.port()));
    // The C debug build's line, which the lookup said in a debug build;
    // said here in any other, as only a debug build fails the resolve.
    #[cfg(not(feature = "debug-hooks"))]
    {
        let queries = queries(peer, of.ip, cx.rest.ipv6_works).as_bytes();
        trace::of_with(
            cx,
            Component::Dns,
            &[b"[", queries, b"] hostip_resolv(", host, at.bytes(), b")"],
        );
    }
    trace::info(cx, format_args!("DEBUG fail ipv6 resolve"));
    let (what, kind): (&[u8], _) = if of.proxy {
        (b"proxy", ErrorKind::CouldntResolveProxy)
    } else {
        (b"host", ErrorKind::CouldntResolveHost)
    };
    let kind = trace::fail_with(cx, kind, &[b"Could not resolve ", what, b": ", host]);
    let kind = trace::fail_with(cx, kind, &[b"Could not resolve: ", host, at.bytes()]);
    trace::fail_with(cx, kind, &[b"Could not resolve: ", host])
}

/// A second connection's `setup`, started at `since`, moves on by one
/// event beside `names`, its DNS filters' resolves, as the transfer's own
/// does: through the names the transfer keeps, its share's
/// if it shares them; its race's connect limit counts from `since`.
pub(crate) fn side_drive<H: Host>(
    cx: &mut StepCx<'_, H>,
    setup: ConnectMachine,
    names: &mut SetupNames,
    since: Instant,
) -> Result<Drove, ConnectError> {
    let options = drive_options(cx);
    let mut dcx = DriveCx::new(cx, None).connecting_since(since);
    setup.drive(&mut dcx, options, names)
}

/// What one of a second connection's waits asks of its timer.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum SideTimer {
    /// Nothing: it stays as it is.
    #[default]
    Keep,
    /// To fire then.
    Arm(Instant),
    /// To fire no more.
    Clear,
}

/// What a second connection, which holds no timers, asks of the
/// transfer's: its setup's next attempt and its resolver's next try, as
/// the transfer's own setup arms them, and what is left of its shutdown's
/// time.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SideDue {
    pub(super) eyeballs: SideTimer,
    pub(super) name: SideTimer,
    pub(super) shutdown: Option<Duration>,
}

impl<H: Host> StepCx<'_, H> {
    /// A second connection's shutdown moved on, not done, with `left` of
    /// its time: the transfer's `SHUTDOWN` timer armed for it once the
    /// step is over, unless it fires sooner (`Curl_expire_latest`).
    pub(crate) fn side_shutdown_in(&mut self, left: Duration) {
        let due = &mut self.side_due.shutdown;
        *due = Some(due.map_or(left, |d| d.min(left)));
    }
}

/// A second connection's setup over `route` moved on as `progress` says:
/// what its waits ask of the transfer's timers noted for the step's end.
/// `dialed` names the peer it dialed, if it did, and the chain its
/// winner was merged into.
pub(crate) fn side_progress<H: Host>(
    cx: &mut StepCx<'_, H>,
    route: &NetRoute,
    progress: &Progress,
    dialed: impl FnOnce() -> (Remote, Chain),
) {
    if let Progress::Resolved(_) = progress {
        // A resolve a library answered still arms it while its record is
        // kept, as the transfer's own does.
        cx.side_due.name = SideTimer::Clear;
        side_answered_due(cx);
    }
    let due = &mut cx.side_due;
    match *progress {
        Progress::Resolved(_) => {}
        Progress::Trying { until, .. }
        | Progress::Waiting { until }
        | Progress::Tunnel { until } => {
            if let Some(at) = until {
                due.eyeballs = SideTimer::Arm(at);
            }
        }
        Progress::Resolving { retry, delay } => {
            if let Some(at) = delay {
                due.eyeballs = SideTimer::Arm(at);
            }
            due.name = retry.map_or(SideTimer::Clear, SideTimer::Arm);
        }
        Progress::AwaitingRecord { until } => due.eyeballs = SideTimer::Arm(until),
        Progress::Dialed => {
            let (remote, merged) = dialed();
            side_won(cx, route, &remote, merged);
        }
        // Its failure is the request's to say.
        Progress::Failed | Progress::TimedOut => {}
    }
}

/// What a look at a second connection's bind name's filter asks of the
/// transfer's timers.
pub(crate) fn side_bind<H: Host>(cx: &mut StepCx<'_, H>, gate: BindGate) {
    match gate {
        BindGate::Open { resolved: true } => {
            cx.side_due.name = SideTimer::Clear;
            side_answered_due(cx);
        }
        BindGate::Shut { until: Some(at) } => cx.side_due.eyeballs = SideTimer::Arm(at),
        BindGate::Open { resolved: false } | BindGate::Shut { until: None } => {}
    }
}

/// A second connection's attempt to `remote` connected, merged into the
/// chain `merged`: the race is over, said as the transfer's is; the
/// connection is counted once it is up.
pub(crate) fn side_won<H: Host>(
    cx: &mut StepCx<'_, H>,
    route: &NetRoute,
    remote: &Remote,
    merged: Chain,
) {
    cx.side_due.eyeballs = SideTimer::Clear;
    winner_merged(cx, Component::HappyEyeballs, merged);
    said_won(cx, route, remote);
}

/// What the step's second connection asked of the timers, now that `run`
/// is at hand: armed as the transfer's own setup arms them.
pub(crate) fn side_timers<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>) {
    let SideDue {
        eyeballs,
        name,
        shutdown,
    } = std::mem::take(&mut cx.side_due);
    match eyeballs {
        SideTimer::Keep => {}
        SideTimer::Arm(at) => cx.as_second(|cx| eyeballs_due(run, cx, at)),
        SideTimer::Clear => run.deadlines.clear(TimerKind::Eyeballs),
    }
    match name {
        SideTimer::Keep => {}
        SideTimer::Arm(at) => cx.as_second(|cx| name_retry(run, cx, at)),
        SideTimer::Clear => run.deadlines.clear(TimerKind::AsyncName),
    }
    if let Some(left) = shutdown {
        let now = cx.now();
        if let Some(at) = run.deadlines.arm_no_later(TimerKind::Shutdown, now, left) {
            trace_set(cx, TimerKind::Shutdown, at);
        }
    }
}

/// The name a second connection's `setup` connects to first was found,
/// as `found` says: traced as the transfer's own connection traces it.
pub(crate) fn side_resolved<H: Host>(cx: &mut StepCx<'_, H>, setup: &ConnectMachine, found: Found) {
    side_resolved_at(cx, setup.route(), setup.answer().map(|a| &**a), found);
}

/// The name `route` connects to first, for a second connection, was found
/// as `found` says, to `answer`: traced as the transfer's own, and its
/// addresses reported as its DNS filter reports them (`cf_dns_report`).
pub(crate) fn side_resolved_at<H: Host>(
    cx: &mut StepCx<'_, H>,
    route: &NetRoute,
    answer: Option<&crate::conn::Answer>,
    found: Found,
) {
    if route.destination().is_unix() {
        return;
    }
    let of = Lookup::first(route);
    if let Found::Stale(asked) | Found::Resolved(asked) = found {
        trace_resolved(cx, of, Some(asked), answer);
    }
    if let Some(answer) = answer {
        report_resolved(cx, answer, route.destination().port());
    }
}

/// What a second connection's resolves ask of the name's timer: its
/// `names`', still going on beside its race or its connection, and one its
/// `setup` holds; and what a resolve a library answered still asks while
/// its record is kept (`Curl_resolv_pollset`).
pub(crate) fn side_name_timer<H: Host>(
    cx: &mut StepCx<'_, H>,
    names: &SetupNames,
    setup: Option<&ConnectMachine>,
) {
    let now = cx.rest.clock.now();
    let left = crate::conn::ConnCx::await_resolve_left(&mut DriveCx::new(cx, None), now)
        .unwrap_or_default();
    let held = setup
        .and_then(|s| s.resolve_due(now, left))
        .into_iter()
        .chain(names.hop.due(now, left))
        .chain(names.bind.due(now, left))
        .min();
    side_name_due(cx, held, now, left);
}

/// What a resolve a library answered still asks of the name's timer while
/// its record is kept, for a second connection holding no resolve.
pub(crate) fn side_answered_due<H: Host>(cx: &mut StepCx<'_, H>) {
    let now = cx.rest.clock.now();
    let left = crate::conn::ConnCx::await_resolve_left(&mut DriveCx::new(cx, None), now)
        .unwrap_or_default();
    side_name_due(cx, None, now, left);
}

fn side_name_due<H: Host>(
    cx: &mut StepCx<'_, H>,
    held: Option<Instant>,
    now: Instant,
    left: Duration,
) {
    let answered = cx.easy().asyncs.arms().then(|| now.after(left));
    if let Some(at) = [held, answered].into_iter().flatten().min() {
        cx.side_due.name = SideTimer::Arm(at);
    }
}

/// The name `route` connects to first was resolved, `asked` what
/// answered, to `answer`, which was kept; or, with none, the resolver
/// failed. A shortcut answers at once; the resolver,
/// as the reference build's c-ares does, answers later (`CURLE_AGAIN`),
/// its polls not traced.
fn trace_resolved<H: Host>(
    cx: &mut StepCx<'_, H>,
    of: Lookup<'_>,
    asked: Option<Asked>,
    answer: Option<&crate::conn::Answer>,
) {
    let addrs = answer.map_or(&[][..], |a| a.addrs());
    let peer = of.peer;
    let (name, at, queries) = (
        peer.name(),
        port_text(peer.port()),
        queries(peer, of.ip, cx.rest.ipv6_works),
    );
    let at = at.bytes();
    let code = match asked {
        Some(Asked::Shortcut | Asked::InStart) => 0,
        Some(Asked::Resolver(_) | Asked::Doh) | None => crate::error::AGAIN_NUMBER,
    };
    let dns = Component::Dns;
    // Said with the start, for an answer taken in it or had at once.
    if !matches!(asked, Some(Asked::Doh | Asked::InStart | Asked::Shortcut)) {
        trace::of(
            cx,
            dns,
            format_args!("[{queries}] hostip_resolv started -> {code}"),
        );
    }
    if let Some(Asked::Resolver(Some(q))) = asked {
        crate::conn::say_answered(q, name, at, addrs, &mut |parts| {
            trace::of_with(cx, dns, parts);
        });
    }
    let Some(asked) = asked else {
        return;
    };
    if let Asked::Resolver(_) | Asked::Doh = asked {
        // Shuffled as the entry was made, before the take was done
        // (`dnsc_entry_assign_addr`).
        if answer.is_some_and(|a| a.shuffled()) {
            let n = addrs.len();
            trace::of(cx, dns, format_args!("Shuffling {n} addresses"));
        }
        trace::of_with(
            cx,
            dns,
            &[
                b"[",
                queries.as_bytes(),
                b"] resolve complete for ",
                name,
                at,
            ],
        );
    }
    // Said as it was kept, around the cache's lock.
    if asked == Asked::Shortcut {
        return;
    }
    trace::of_with(
        cx,
        dns,
        &[
            b"cached entry for ",
            name,
            at,
            b" queries=",
            queries.as_bytes(),
        ],
    );
}

/// An attempt waits for its sockets, and until `until` for its next
/// attempt to be due, if one is left: the race's timer is armed for it.
/// With none left the timer stays as it was, armed for an attempt that
/// went before, until it fires or the race is won: C's
/// `cf_ip_ballers_run` only ever arms it.
pub(super) fn waiting<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>, until: Option<Instant>) {
    if let Some(at) = until {
        eyeballs_due(run, cx, at);
    }
}

/// The resolver is tried again at `at`: its timer armed for then, or for
/// the end of the time left to connect if that comes first.
fn name_retry<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>, at: Instant) {
    let mut wait = wait_ms(cx.now(), at);
    let left = cx.time_left_in(cx.now(), Phase::Connecting);
    if let TimeLeft::Remaining(left) = left {
        wait = wait.min(left);
    }
    arm(&mut run.deadlines, cx, TimerKind::AsyncName, wait);
}

/// The race's next attempt is due at `at`: its timer armed for then, or
/// for the end of the time left to connect if that comes first, as C
/// arms it.
fn eyeballs_due<H: Host>(run: &mut Run, cx: &mut StepCx<'_, H>, at: Instant) {
    // The time read again, after the attempts' work (`cf_ip_ballers_run`).
    let now = cx.rest.clock.now();
    let mut wait = wait_ms(now, at);
    if let TimeLeft::Remaining(left) = cx.time_left_in(now, Phase::Connecting) {
        wait = wait.min(left);
    }
    let ms = wait.as_millis();
    let he = Component::HappyEyeballs;
    trace::of(
        cx,
        he,
        format_args!("next HAPPY_EYEBALLS timeout in {ms}ms"),
    );
    let at = run.deadlines.arm_in(TimerKind::Eyeballs, now, wait);
    trace_set(cx, TimerKind::Eyeballs, at);
}

/// The filter of the tunnel `c`'s connection was set up through, if
/// any: H1-PROXY or H2-PROXY.
fn tunnel_of(c: &Connecting) -> Component {
    c.lease
        .query(LayerQuery::Tunnel)
        .map_or(Component::H1Proxy, |a| match a {
            LayerAnswer::Tunnel(filter) => filter,
            _ => unreachable!("an answer of another question"),
        })
}

/// `filter`'s winner is merged into the chain, now `merged`: said from
/// the filter's own chain down, the attempt's below the HTTPS connect
/// filter for the happy eyeballs filter (`Curl_cfchain_trc`'s `merged
/// winner`), only while the multi's trace is on.
pub(crate) fn winner_merged<H: Host>(cx: &mut StepCx<'_, H>, filter: Component, merged: Chain) {
    if !trace::traces(cx, Component::Multi) {
        return;
    }
    if filter == Component::HappyEyeballs {
        let view = merged.setup_view();
        trace::of(cx, filter, format_args!("merged winner {view}"));
    } else {
        trace::of(cx, filter, format_args!("merged winner {merged}"));
    }
}

/// The race's attempt to `remote`, the peer `route` connects to first
/// or the proxy a handshake goes through, connected: the race is over,
/// and counted (`cf_ip_happy_connect`).
fn eyeballs_won<H: Host>(cx: &mut StepCx<'_, H>, route: &NetRoute, remote: &Remote) {
    said_won(cx, route, remote);
    cx.report_mut().count_connect();
}

/// A race's attempt to `remote` connected, said as C says it.
fn said_won<H: Host>(cx: &mut StepCx<'_, H>, route: &NetRoute, remote: &Remote) {
    let he = Component::HappyEyeballs;
    let (name, ip, port) = (route.destination().name(), remote.shown_ip(), remote.port());
    let port = Text::<16>::clipped(format_args!(") port {port}")).0;
    trace::of_with(
        cx,
        he,
        &[b"Connected to ", name, b" (", ip.bytes(), port.bytes()],
    );
    trace_timer(cx, TimerKind::Eyeballs, format_args!("cleared"));
}

/// The QUIC library's timer armed to fire `wait` (`Curl_expire_set(EXPIRE_QUIC)`)
/// from the time read again, as C arms it from the time its filter read.
pub(crate) fn arm_quic<H: Host>(deadlines: &mut Deadlines, cx: &mut StepCx<'_, H>, wait: Duration) {
    let now = cx.rest.clock.now();
    let at = deadlines.arm_in(TimerKind::Quic, now, wait);
    trace_set(cx, TimerKind::Quic, at);
}

/// `arm_quic`, unless the library is to be called sooner already
/// (`Curl_expire_latest`).
pub(crate) fn arm_quic_no_later<H: Host>(
    deadlines: &mut Deadlines,
    cx: &mut StepCx<'_, H>,
    wait: Duration,
) {
    let now = cx.rest.clock.now();
    if let Some(at) = deadlines.arm_no_later(TimerKind::Quic, now, wait) {
        trace_set(cx, TimerKind::Quic, at);
    }
}

/// Arm `kind` to fire `wait` after the step's start, traced as C's
/// `Curl_expire_set` traces it.
pub(super) fn arm<H: Host>(
    deadlines: &mut Deadlines,
    cx: &mut StepCx<'_, H>,
    kind: TimerKind,
    wait: Duration,
) {
    let now = cx.now();
    arm_from(deadlines, cx, kind, now, wait);
}

/// `arm`, `wait` counted from `now`, the reading of the clock it was
/// found by.
fn arm_from<H: Host>(
    deadlines: &mut Deadlines,
    cx: &mut StepCx<'_, H>,
    kind: TimerKind,
    now: Instant,
    wait: Duration,
) {
    let at = deadlines.arm_in(kind, now, wait);
    trace_set(cx, kind, at);
}

/// `kind` was armed to fire at `at`: what is left of its wait as it is
/// traced, read from the clock again as C reads it (`multi_set_timeout`).
pub(crate) fn trace_set<H: Host>(cx: &mut StepCx<'_, H>, kind: TimerKind, at: Instant) {
    if trace::traces(cx, Component::Timer) {
        let left = at.since(cx.rest.clock.now()).as_micros();
        trace_timer(cx, kind, format_args!("set for {left}us"));
    }
}

/// A line of the timer component's about `kind` (`CURL_TRC_TIMER`).
pub(crate) fn trace_timer<H: Host>(
    cx: &mut StepCx<'_, H>,
    kind: TimerKind,
    args: fmt::Arguments<'_>,
) {
    let name = kind.name();
    trace::of(cx, Component::Timer, format_args!("[{name}] {args}"));
}

/// A setup failed with its first hop connected: the transfer keeps the
/// connection's ends and when it connected (`Curl_conn_report_failed`).
fn report_failed<H: Host>(
    cx: &mut StepCx<'_, H>,
    partly: Option<(Remote, Option<SocketAddr>, Instant)>,
) {
    let Some((remote, local, at)) = partly else {
        return;
    };
    cx.report_mut().set_primary(Ends { remote, local });
    let marked = cx.report_mut().timings_mut().mark(Timer::Connect, at);
    mstate::marked(cx, Timer::Connect, marked);
}

/// The chain below the setup filter is connected between `ends`, its
/// socket at `at`; `preface` if the PROXY protocol's line was sent over
/// it. FTP's filter goes in below the setup filter and logs in before the
/// connection is up (`ftp_setup_filters`, `cf_ftp_connect`); any other's
/// is up now.
pub(super) fn up<H: Host>(
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
    ends: Ends,
    at: Instant,
    preface: bool,
    lost: Option<ConnectMachine>,
) -> (TransferState, Wake) {
    if let ProtoState::Ftp(request) = &mut c.proto {
        assert!(lost.is_none(), "an FTP setup races no other attempt");
        // The application hears of the connection before the login, and
        // finds its ends in the report too.
        cx.report_mut().set_primary(ends.clone());
        if let Err(kind) = super::prereq(cx) {
            chain_connect_ended(cx, Err(kind));
            return (TransferState::Connecting(c).fail(kind), Wake::Again);
        }
        if let Err(kind) = request.setup_filters(cx, &mut c.lease) {
            chain_connect_ended(cx, Err(kind));
            return (TransferState::Connecting(c).fail(kind), Wake::Again);
        }
        let Ok(login) = curl_alloc::try_box(Login { ends, at, preface }) else {
            let kind = ErrorKind::OutOfMemory;
            return (TransferState::Connecting(c).fail(kind), Wake::Again);
        };
        // The setup filter connects the chain again, in the same call.
        let l = LoggingIn { setup: c, login };
        return (TransferState::LoggingIn(l), Wake::Again);
    }
    up_now(c, cx, ends, at, preface, lost)
}

/// The setup filter connects the chain again over FTP's filter, which
/// moves the login on (`cf_ftp_connect`): the connection is up once it is
/// over; a failure is the chain's, its socket's connect reported.
fn log_in<H: Host>(mut l: LoggingIn, cx: &mut StepCx<'_, H>) -> (TransferState, Wake) {
    let preface = l.login.preface;
    let c = &mut l.setup;
    let tunnel = tunnel_of(c);
    let head = head_with_ftp(c);
    let chain = Chain::reentered(c.lease.conn(), head, preface, tunnel);
    super::side::setup_connect(cx, &chain);
    let ProtoState::Ftp(request) = &mut c.proto else {
        unreachable!("FTP's login is FTP's");
    };
    match request.log_in(cx, &mut c.lease) {
        Ok(false) => {
            chain_connect_ended(cx, Ok(false));
            (TransferState::LoggingIn(l), Wake::Idle)
        }
        Ok(true) => {
            trace::of(cx, Component::Ftp, format_args!("connected"));
            let LoggingIn { setup, login } = l;
            let Login { ends, at, preface } = *login;
            up_now(setup, cx, ends, at, preface, None)
        }
        Err(kind) => {
            chain_connect_ended(cx, Err(kind));
            let head = head_with_ftp(c);
            let chain = Chain::reentered(c.lease.conn(), head, preface, tunnel);
            mstate::trace(cx, format_args!("failed to connect {}", chain.failed()));
            let LoggingIn { setup, login } = l;
            report_failed(cx, Some(login.partly()));
            mstate::trace(
                cx,
                format_args!("connect failed -> {}", trace::Code(Err(kind))),
            );
            (TransferState::Connecting(setup).fail(kind), Wake::Again)
        }
    }
}

/// The connection is set up (`conn_connect_trace`) between `ends`: timed
/// and traced; `preface` if the PROXY protocol's line was sent over it.
fn up_now<H: Host>(
    mut c: Connecting,
    cx: &mut StepCx<'_, H>,
    ends: Ends,
    at: Instant,
    preface: bool,
    lost: Option<ConnectMachine>,
) -> (TransferState, Wake) {
    // What its tunnel negotiated is the connection's from now on, and a
    // Negotiate that failed after its token went closes it.
    let closing = c.negotiate.as_deref_mut().map(|n| n.take_closing());
    *c.lease.get().negotiate_mut() = c.negotiate.take();
    if let Some(closing) = closing {
        closing.apply(c.lease.get());
    }
    let mut head = head_with_ftp(&mut c);
    // The protocol's own filters go in below the setup filter as the
    // chain below it is connected (`cf_setup_add_protocol_filters`):
    // HTTP's decides what the connection speaks, and HTTP/2's filter,
    // put in, is connected as the setup filter connects its chain again.
    let tunnel = tunnel_of(&c);
    if let ProtoState::Http(request) = &mut c.proto {
        let entered = |cx: &mut StepCx<'_, H>, lease: &ConnLease| {
            let h2 = Head { h2: true, ..head };
            let chain = Chain::reentered(lease.conn(), h2, preface, tunnel);
            super::side::setup_connect(cx, &chain);
        };
        match request.setup_filters(cx, &mut c.lease, entered) {
            Ok(h2) => head.h2 = h2,
            Err(kind) => {
                https::call_ended(c.https, cx, Err(kind));
                chain_connect_ended(cx, Err(kind));
                return (TransferState::Connecting(c).fail(kind), Wake::Again);
            }
        }
    }
    if c.https.is_some() {
        let tunnel = tunnel_of(&c);
        let won = Chain::connected(c.lease.conn(), head, preface, tunnel);
        let hc = Component::HttpsConnect;
        winner_merged(cx, hc, won.on(cx.rank()).merged_at(hc));
    }
    https::call_ended(c.https, cx, Ok(true));
    let route = c.lease.conn().dialing().expect("set up over the network");
    let target = crate::conn::chain::resolves_target(route.route);
    // A name's resolve still going on goes with the chain's DNS filter for
    // it, above both attempts.
    let mut resolves = std::mem::take(&mut c.names);
    // The record's resolve, still going, goes as its filter lets go of
    // its record (`Curl_resolv_destroy`): a library's sockets say they
    // close, as `ares_destroy` closes its channel's, and DoH's probe says
    // it is done (`doh_close`), as the name's does. The probe is taken out
    // of the multi after the step, not here as C's is (DIVERGENCE.md,
    // "Probes C removes inside their master's step").
    let lookup = &mut c.record_lookup;
    let filters = names::Filters::of(head, target);
    names::connected(cx, ConnRank::First, filters, |cx, holder| match holder {
        Holder::Record => match lookup.take().map(|l| *l) {
            Some(RecordLookup::Doh(_, _)) => {
                trace::of(cx, Component::Dns, format_args!("[DoH] probe done"));
            }
            Some(RecordLookup::Library(resolve, _)) => {
                drop(resolve);
                cx.libraries_closed();
            }
            None => {}
        },
        holder => resolves.chain_connected(holder, &mut DriveCx::new(cx, None)),
    });
    assert!(
        !resolves.hop.going() && !resolves.bind.going(),
        "a name's resolve goes with its filter"
    );
    chain_connect_ended(cx, Ok(true));
    // Its TLS is up now, and its socket was when it connected
    // (`Curl_pgrsTime` for `TIMER_APPCONNECT` as the SSL filter connects),
    // unless its handshake is put off for early data, which times it as
    // it ends (`early_done`).
    // A QUIC connection reports its own: connected as its first datagram
    // came, then up as its handshake completed (`Curl_cf_ngtcp2_cmn_cntrl`).
    // Through an HTTP/3 proxy, the proxy's filter reports the connect, as
    // its QUIC connection's first datagram came, a QUIC origin over its
    // tunnel having no socket of its own (`Curl_cf_ngtcp2_cmn_cntrl`'s
    // `CF_TYPE_PROXY`).
    let handshake_at = c.lease.conn().h3().and_then(|h3| h3.handshake_at());
    if let Some(handshake_at) = handshake_at {
        let marked = cx.report_mut().timings_mut().mark(Timer::Connect, at);
        mstate::marked(cx, Timer::Connect, marked);
        let marked = cx
            .report_mut()
            .timings_mut()
            .mark(Timer::AppConnect, handshake_at);
        mstate::marked(cx, Timer::AppConnect, marked);
    } else {
        if c.route.secured_from_start() && c.lease.query(LayerQuery::TlsDeferred).is_none() {
            let now = cx.now();
            let marked = cx.report_mut().timings_mut().mark(Timer::AppConnect, now);
            mstate::marked(cx, Timer::AppConnect, marked);
        } else if let ProtoState::Ftp(request) = &c.proto
            && let Some(made) = request.tls_made()
        {
            // The TLS FTP's login put on in place, timed as it was made.
            let marked = cx.report_mut().timings_mut().mark(Timer::AppConnect, made);
            mstate::marked(cx, Timer::AppConnect, marked);
        }
        let marked = cx.report_mut().timings_mut().mark(Timer::Connect, at);
        mstate::marked(cx, Timer::Connect, marked);
    }
    // The HTTPS connect filter has the winner's chain below it now.
    if cx.setup_hides_tls {
        cx.setup_hides_tls = false;
        cx.lend(native_of(c.lease.query(LayerQuery::TlsNative)));
    }
    // `CURL_CONN_HOST_DISPNAME`.
    say_established(cx, c.route.destination().shown(), &ends.remote, ends.local);
    cx.report_mut().set_primary(ends);
    // The setup filters go once the chain is connected
    // (`Curl_conn_remove_setup_filters`).
    let tunnel = tunnel_of(&c);
    // Over the route the winner dialed, which a race's second dials
    // otherwise than the plan's.
    let connected = Chain::connected(c.lease.conn(), head, preface, tunnel);
    mstate::trace(cx, format_args!("connected {connected}"));
    // The race's loser goes with the HTTPS connect filter, its chain from
    // its setup filter down (`cf_hc_ctx_destroy`).
    let race = c.race.take();
    // A first attempt that failed keeps its setup's filters, its
    // attempts gone as they failed, until then.
    let first_failed = race.as_ref().is_some_and(|r| r.first_failed.is_some());
    assert!(
        race.as_ref().is_none_or(|r| r.second.running().is_none()),
        "the race's loser is given"
    );
    // One that failed once dialed goes with its connection.
    let mut kept = race.and_then(|r| r.failed.or(r.second.into_machine()));
    let mut lost = lost;
    // Each DNS filter lets go of the entry it holds as it goes, the race's
    // above both its attempts.
    let dns = filters.holders(ConnRank::First);
    names::setup_filters_go(cx, &connected, ConnRank::First, dns, |cx, filter| {
        if filter != Component::HttpsConnect {
            return;
        }
        if let Some(lost) = lost.take() {
            trace::of(cx, Component::Setup, format_args!("destroy"));
            lost.lose(&mut DriveCx::new(cx, None));
        } else if let Some(failed) = kept.take() {
            trace::of(cx, Component::Setup, format_args!("destroy"));
            failed.lose(&mut DriveCx::new(cx, None));
        } else if first_failed {
            trace::of(cx, Component::Setup, format_args!("destroy"));
            trace::of(cx, Component::HappyEyeballs, format_args!("destroy"));
        }
    });
    assert!(lost.is_none(), "the HTTPS connect filter goes");
    let reduced = connected.reduced();
    mstate::trace(cx, format_args!("reduced to {reduced}"));
    // FTP's setup told of it before it logged in.
    let prereq = match c.proto {
        ProtoState::Ftp(_) => Prereq::Told,
        _ => Prereq::Owed,
    };
    (c.attached(prereq), Wake::Again)
}

/// The connection to `host` is connected all the way, from `local` to
/// `remote`, said as C says it each time its whole chain is
/// (`conn_connect_trace`).
pub(crate) fn say_established<H: Host>(
    cx: &mut StepCx<'_, H>,
    host: &[u8],
    remote: &Remote,
    local: Option<SocketAddr>,
) {
    let (lip, lport) = local.map_or((None, 0), |l| (Some(l.ip()), l.port()));
    let lip = Ip(lip);
    let mut line = trace::Line::new();
    line.raw(b"Established connection to ").raw(host).raw(b" (");
    line.raw(remote.shown_ip().bytes());
    line.text(format_args!(
        " port {}) from {lip} port {lport} ",
        remote.port()
    ));
    trace::info_with(cx, &[line.bytes()]);
}

/// Why the setup over `route` failed, as C traces it (`cf_tcp_connect`,
/// `is_connected`), of the connection to `origin`: the route's own, or
/// for an FTP data connection the control connection's.
pub(crate) fn connect_failed<H: Host>(
    cx: &mut StepCx<'_, H>,
    route: &NetRoute,
    origin: &Peer,
    e: ConnectError,
) -> ErrorKind {
    let failure = match e {
        ConnectError::OutOfMemory => return ErrorKind::OutOfMemory,
        ConnectError::Aborted => return ErrorKind::AbortedByCallback,
        ConnectError::Refused(kind) => return kind,
        ConnectError::Unresolved(why) => {
            // The first peer's name (`Curl_conn_get_first_peer`).
            let first = route.destination();
            let of = Lookup {
                peer: first,
                ip: route.ip(),
                proxy: route.proxy.is_some(),
            };
            return unresolved(cx, of, why);
        }
        ConnectError::Failed(_, kind) => {
            // The drive traced the failure, and kept its number.
            // No attempt running, and no address left: what the attempts
            // said is let go as the race looks for another
            // (`cf_ip_ballers_run`).
            trace::reset_fail(cx);
            trace::of(
                cx,
                Component::HappyEyeballs,
                format_args!("no more attempts to try"),
            );
            kind
        }
    };
    failed_to_connect(cx, route, origin, failure)
}

/// The race found the transfer's time up with none of its attempts
/// connected: the setup fails, said as C's race says it, then as its
/// filter says any failed connect (`cf_ip_ballers_run`, `is_connected`).
pub(crate) fn race_timed_out<H: Host>(
    cx: &mut StepCx<'_, H>,
    route: &NetRoute,
    origin: &Peer,
) -> ErrorKind {
    // Read from the clock now, as `Curl_pgrs_now` reads it.
    let at = cx.rest.clock.now();
    let ms = cx.easy().report().timings().since_single_ms(at);
    let kind = ErrorKind::OperationTimedout;
    trace::fail(cx, kind, format_args!("Connection timeout after {ms} ms"));
    failed_to_connect(cx, route, origin, kind)
}

/// The setup over `route` failed with `failure`: said as the race's
/// filter says it, naming the connection's `origin`, the peer dialed
/// instead and the proxy (`is_connected`).
fn failed_to_connect<H: Host>(
    cx: &mut StepCx<'_, H>,
    route: &NetRoute,
    origin: &Peer,
    failure: ErrorKind,
) -> ErrorKind {
    // The peer connected to: the first proxy, else what a connect-to
    // names in the origin's place, else the origin
    // (`Curl_conn_get_first_peer`).
    let first = route.destination();
    // The proxy named in a failure: the SOCKS one when there are two
    // (`socks_proxy` before `http_proxy`), which is the first.
    let proxy = route.proxy.as_ref().map(ProxyRoute::first_peer);
    let mut line = trace::Line::new();
    line.raw(b"Failed to connect to ").raw(origin.name());
    line.text(format_args!(":{}", origin.port()));
    // A peer that is neither the origin nor the proxy named is shown.
    match Some(first).filter(|&f| f != origin && Some(f) != proxy) {
        Some(via) if via.is_unix() => {
            line.raw(b" over unix://").raw(via.name());
        }
        Some(via) => {
            line.raw(b" via ").raw(via.name());
            line.text(format_args!(":{}", via.port()));
        }
        None => {}
    }
    line.raw(b" ");
    // The proxy connected through.
    if let Some(proxy) = proxy {
        line.raw(b"over proxy ").raw(proxy.name()).raw(b" ");
    }
    // Read from the clock now, as `Curl_pgrs_now` reads it: a blocking
    // resolve may have waited inside this step.
    let now = cx.rest.clock.now();
    let ms = cx.easy().report().timings().since_single_ms(now);
    // The last attempt's failure says what the setup's is.
    let why = failure.message();
    line.text(format_args!("after {ms} ms: {why}"));
    trace::fail_with(cx, failure, &[line.bytes()])
}

/// A name a setup looks up, as its DNS filter looks it up: the first
/// peer, or a SOCKS proxy's destination resolved here.
#[derive(Clone, Copy)]
pub(super) struct Lookup<'a> {
    pub(super) peer: &'a Peer,
    /// The IP version its queries ask for.
    pub(super) ip: IpVersion,
    /// It is a proxy's name (`for_proxy`), its failure said as one.
    pub(super) proxy: bool,
}

impl<'a> Lookup<'a> {
    /// The name `route` connects to first.
    pub(super) fn first(route: &'a NetRoute) -> Lookup<'a> {
        Lookup {
            peer: route.destination(),
            ip: route.ip(),
            proxy: route.proxy.is_some(),
        }
    }
}

/// The lookup of `of` failed, `why`, as C's resolve says it and then,
/// whatever the reason, the name's filter (`cf_dns_connect`).
pub(super) fn unresolved<H: Host>(
    cx: &mut StepCx<'_, H>,
    of: Lookup<'_>,
    why: Unresolved,
) -> ErrorKind {
    let kind = resolve_failed(cx, of, why);
    let queries = queries(of.peer, of.ip, cx.rest.ipv6_works);
    let code = trace::Code(Err(kind));
    trace::of(
        cx,
        Component::Dns,
        format_args!("[{queries}] error resolving: {code}"),
    );
    kind
}

/// The resolve of `of` failed, `why`, as it and its start say
/// (`Curl_async_failed`, `cf_dns_start`).
pub(super) fn resolve_failed<H: Host>(
    cx: &mut StepCx<'_, H>,
    of: Lookup<'_>,
    why: Unresolved,
) -> ErrorKind {
    let first = of.peer;
    match why {
        Unresolved::GaveUp => unreachable!("said of a blocking resolve, to its caller"),
        Unresolved::NoIpv6 => return no_ipv6(cx, of),
        Unresolved::DebugFailIpv6 => return debug_failed_ipv6(cx, of),
        Unresolved::UnixPathTooLong => {
            // `resolv_unix`, then the name's filter, which says
            // the path alone.
            let path = first.name();
            let kind = ErrorKind::CouldntResolveHost;
            let kind = trace::fail_with(cx, kind, &[b"Unix socket path too long: '", path, b"'"]);
            return trace::fail_with(cx, kind, &[b"Could not resolve: ", path]);
        }
        Unresolved::Onion => {
            let (onion, at) = (first.name(), port_text(first.port()));
            let kind = if of.proxy {
                ErrorKind::CouldntResolveProxy
            } else {
                ErrorKind::CouldntResolveHost
            };
            let why = format_args!("Not resolving .onion address (RFC 7686)");
            let kind = trace::fail(cx, kind, why);
            let kind = trace::fail_with(cx, kind, &[b"Could not resolve: ", onion, at.bytes()]);
            return trace::fail_with(cx, kind, &[b"Could not resolve: ", onion]);
        }
        Unresolved::Negative
        | Unresolved::NegativeMeanwhile
        | Unresolved::Resolver {
            says_its_own: true, ..
        } => {}
        Unresolved::Resolver { queued, .. } => {
            // A setup's resolve that queued its queries said its
            // own lines as they were answered (`says_its_own`).
            assert!(queued.is_none(), "a queued resolve says its own lines");
            trace_resolved(cx, of, None, None);
        }
        Unresolved::NoAddress(found) => {
            if let Found::Stale(asked) | Found::Resolved(asked) = found {
                trace_resolved(cx, of, Some(asked), None);
            }
        }
    }
    // The name looked up is the first peer's: with a proxy, the
    // first proxy's.
    let (host, at) = (first.name(), port_text(first.port()));
    let at = at.bytes();
    let (what, kind) = if of.proxy {
        ("proxy", ErrorKind::CouldntResolveProxy)
    } else {
        ("host", ErrorKind::CouldntResolveHost)
    };
    // A resolve that failed says what it asked for (`Curl_async_failed`);
    // a failure kept from before does not.
    let what = if why == Unresolved::Negative {
        Text::<48>::clipped(format_args!("Could not resolve {what}: "))
    } else {
        let queries = queries(first, of.ip, cx.rest.ipv6_works);
        Text::<48>::clipped(format_args!("Could not resolve [{queries}] for {what}: "))
    };
    let what = what.0;
    let what = what.bytes();
    if why == Unresolved::Negative {
        trace::info(cx, format_args!("Negative DNS entry"));
    }
    let kind = match why {
        // The resolver says so as it answers, with its reason if
        // it gives one, as the reference build's c-ares does
        // (`ares_strerror`), and the lookup again without
        // (`Curl_async_failed`, twice).
        Unresolved::Resolver {
            explained,
            over_doh: false,
            library_status,
            ..
        } => {
            let kind = match explained {
                Some(reason) => {
                    trace::fail_with(cx, kind, &[what, host, b" (", reason.as_bytes(), b")"])
                }
                None => trace::fail_with(cx, kind, &[what, host]),
            };
            if let Some(status) = library_status {
                let queries = queries(first, of.ip, cx.rest.ipv6_works);
                let code = trace::Code(Err(kind));
                trace::of(
                    cx,
                    Component::Dns,
                    format_args!(
                        "[{queries}] ares_take_result, result={code}, ares_result=0, \
                             ares_status={status}, dns=not found"
                    ),
                );
            }
            trace::fail_with(cx, kind, &[what, host])
        }
        _ => trace::fail_with(cx, kind, &[what, host]),
    };
    // Failed inside its start, the resolve's record goes, and the
    // start says it is done (`hostip_resolv_start`'s
    // `Curl_async_destroy`, `hostip_resolv`).
    if let Unresolved::Resolver {
        in_start: Some(holder),
        ..
    } = why
    {
        super::names::async_gone(cx, holder);
        let queries = queries(first, of.ip, cx.rest.ipv6_works);
        let code = trace::Code(Err(kind));
        trace::of(
            cx,
            Component::Dns,
            format_args!("[{queries}] hostip_resolv started -> {code}"),
        );
    }
    // What the resolver said no to is kept as said
    // (`Curl_dnscache_add_negative`).
    if let Unresolved::Resolver {
        why: ResolveFailure::NotFound | ResolveFailure::NoData,
        ..
    } = why
    {
        let queries = queries(first, of.ip, cx.rest.ipv6_works);
        trace::of_with(
            cx,
            Component::Dns,
            &[
                b"cache negative name resolve for ",
                host,
                at,
                b" type=",
                queries.as_bytes(),
            ],
        );
    }
    // Said once, by the resolve, and only that it failed
    // (`Curl_async_failed`).
    if why == Unresolved::NegativeMeanwhile {
        return kind;
    }
    let mut kind = trace::fail_with(cx, kind, &[b"Could not resolve: ", host, at]);
    // A start that failed says so itself (`cf_dns_start`).
    if let Unresolved::Negative
    | Unresolved::Resolver {
        in_start: Some(_), ..
    } = why
    {
        kind = trace::fail_with(cx, kind, &[b"Could not resolve: ", host]);
    }
    kind
}

/// The addresses `answer` a name resolved to, found for port `port`, each
/// family on a line of its own (`cf_dns_report`), under the name it was
/// found for; nothing for an address the URL names.
pub(super) fn report_resolved<H: Host>(cx: &mut StepCx<'_, H>, answer: &Answer, port: u16) {
    if !answer.resolved() {
        return;
    }
    let at = port_text(port);
    trace::info_with(
        cx,
        &[b"Host ", answer.name(), at.bytes(), b" was resolved."],
    );
    trace::info(
        cx,
        format_args!("IPv6: {}", crate::conn::OfFamily(answer.addrs(), true)),
    );
    trace::info(
        cx,
        format_args!("IPv4: {}", crate::conn::OfFamily(answer.addrs(), false)),
    );
}

/// The size a timeout's message gives the request's body (`req.size`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestSize {
    /// The one reported, which the progress shows too.
    Reported,
    /// The protocol's own word for it, none if it has said none.
    Own(Option<u64>),
}

/// The request ran out of time, with what it received of its `size`, and
/// the time since its own start while it was
/// `Connecting`, since the transfer's first request's after
/// (`mstate_handle_timeout`: from `TIMER_STARTSINGLE` while
/// `Curl_is_connecting`, else `TIMER_STARTOP`; `req.size`).
pub(super) fn timed_out<H: Host>(
    cx: &mut StepCx<'_, H>,
    phase: Phase,
    size: RequestSize,
) -> ErrorKind {
    let now = cx.rest.now;
    timed_out_at(cx, phase, size, now)
}

/// The same, found at `now`.
pub(super) fn timed_out_at<H: Host>(
    cx: &mut StepCx<'_, H>,
    phase: Phase,
    size: RequestSize,
    now: Instant,
) -> ErrorKind {
    let timings = cx.easy().report().timings();
    let ms = match phase {
        Phase::Connecting => timings.since_single_ms(now),
        Phase::Transferring | Phase::SecondConnecting(_) => timings.since_op_ms(now),
    };
    let mut received = Received::of(cx.easy().report());
    if let RequestSize::Own(size) = size {
        received.size = size;
    }
    timed_out_after(cx, ms, received)
}

/// What a timeout says of the request's body: the bytes received and,
/// where known, how many there are (`req.bytecount`, `req.size`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Received {
    pub(crate) got: u64,
    pub(crate) size: Option<u64>,
}

impl Received {
    /// As the report has them.
    pub(crate) fn of(report: &crate::report::TransferReport) -> Received {
        let sizes = report.sizes();
        Received {
            got: sizes.download(),
            size: sizes.download_expected(),
        }
    }
}

/// The request ran out of time `ms` after its start, with what it
/// `received` (`mstate_handle_timeout`).
pub(super) fn timed_out_after<H: Host>(
    cx: &mut StepCx<'_, H>,
    ms: u64,
    received: Received,
) -> ErrorKind {
    let Received { got, size } = received;
    let kind = ErrorKind::OperationTimedout;
    match size {
        Some(size) => trace::fail(
            cx,
            kind,
            format_args!(
                "Operation timed out after {ms} milliseconds with {got} out of {size} bytes received"
            ),
        ),
        None => trace::fail(
            cx,
            kind,
            format_args!("Operation timed out after {ms} milliseconds with {got} bytes received"),
        ),
    }
}
