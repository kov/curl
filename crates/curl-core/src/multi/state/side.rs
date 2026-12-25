//! The setup of a connection a protocol makes beside the transfer's own,
//! FTP's data connection (C's `SECONDARYSOCKET`): once its first hop is
//! dialed, the handshakes over it, a SOCKS proxy's, an HTTPS proxy's TLS,
//! an HTTP proxy's tunnel and the PROXY protocol's line, are made by the
//! drivers the transfer's connection is set up by, over what the
//! protocol's request lends them, as C's ftp.c connects the second
//! socket's filters from its own phases.

use crate::conn::chain::SetupPoint;
use crate::conn::io::{Events, Socket};
use crate::conn::layer::{LayerAnswer, LayerQuery};
use crate::conn::{ConnectMachine, SetupNames};
use crate::error::ErrorKind;
use crate::multi::Host;
use crate::multi::cx::DriveCx;
use crate::multi::timers::TimeLeft;
use crate::proto::http::negotiate::Negotiate;
use crate::time::Instant;
use crate::tls::TlsWait;

use super::names::Filters;
use super::{
    Chain, ConnRank, Failure, Head, Lent, SetupLend, SetupMut, StepCx, Wake, connect_ended_at,
    enter_chain, handshake_due, mstate, names, start_handshake, step_handshake,
};
use crate::components::Component;
use crate::conn::NetRoute;
use crate::trace;

/// What a side connection says in the transfer's
/// pollset, as the protocol's filter adjusts it with its chain's
/// (`cf_ftp_adjust_pollset`).
#[derive(Debug)]
pub(crate) enum SideSays<K> {
    /// Its first hop is dialed: each attempt's socket, said by their
    /// filter, which traces as the component given.
    Racing(K, Component),
    /// A TLS session over the socket waits.
    TlsWaits(crate::conn::io::SocketKey, SideTls),
    /// A SOCKS proxy's handshake runs over it: its state, numbered as C's
    /// is, and what it waits for.
    Socks(u8, Events),
    /// It listens on the socket for the server to connect.
    Listening(crate::conn::io::SocketKey),
}

/// What the TLS sessions of a side connection wait for, those that do.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SideTls {
    /// The connection's own.
    pub own: Option<TlsWait>,
    /// An HTTPS proxy's, and how many of the filters above it ask it: its
    /// own chain, and an HTTP/1 tunnel once it is made
    /// (`cf_h1_proxy_adjust_pollset`).
    pub proxy: Option<(TlsWait, u8)>,
}

impl SideTls {
    /// What `query` answers for, `tunneled` once a tunnel through the
    /// proxy is made; none if neither session waits.
    pub(crate) fn of<'a>(
        query: impl Fn(LayerQuery) -> Option<LayerAnswer<'a>>,
        tunneled: bool,
    ) -> Option<SideTls> {
        let waits = |q| match query(q) {
            Some(LayerAnswer::TlsWaits(TlsWait::Nothing)) | None => None,
            Some(LayerAnswer::TlsWaits(waits)) => Some(waits),
            Some(_) => unreachable!("an answer of another question"),
        };
        let h2 = query(LayerQuery::Tunnel) == Some(LayerAnswer::Tunnel(Component::H2Proxy));
        let tls = SideTls {
            own: waits(LayerQuery::TlsWaits),
            proxy: waits(LayerQuery::ProxyTlsWaits).map(|w| (w, 1 + u8::from(tunneled && !h2))),
        };
        (tls.own.is_some() || tls.proxy.is_some()).then_some(tls)
    }
}

/// What a SOCKS proxy's handshake under way over `machine` says of
/// itself.
pub(crate) fn socks_says(machine: &ConnectMachine) -> Option<(u8, Events)> {
    match machine.handshake.as_deref()? {
        super::Handshake::Socks(socks) => Some(socks.says()),
        _ => None,
    }
}

/// What a side connection's setup keeps beside its machine: the Negotiate
/// context with the proxy its tunnel goes through.
#[derive(Debug, Default)]
pub(crate) struct SideSetup {
    negotiate: Option<Box<Negotiate>>,
}

/// How far a side setup's handshakes came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shaken {
    /// One waits on the socket.
    Waiting,
    /// They are all made: the connection is up.
    Up,
    /// The proxy closed the connection as it asked for credentials: its
    /// first hop is dialed again, before the next `CONNECT`.
    Redialed,
}

/// The second chain is set up over `route` (`Curl_conn_setup`), said as
/// the transfer's own is, in place of the one before, whose DNS filters
/// let go of what they hold (`Curl_conn_cf_discard_all`).
pub(crate) fn chain_set_up<H: Host>(cx: &mut StepCx<'_, H>, route: &NetRoute) {
    names::filters_done(cx, Some(ConnRank::Second));
    cx.as_second(|cx| names::chain_set_up(cx, route, false, crate::conn::Dial::Stream));
}

/// A call of the chain's connect (`Curl_conn_connect`) reaches the name's
/// filter first, which starts (`cf_dns_start`).
pub(crate) fn chain_started<H: Host>(cx: &mut StepCx<'_, H>, machine: &ConnectMachine) {
    if machine.unasked() {
        names::started(cx, machine.route());
    }
}

/// The call ends with the connect still under way, said by `top`, the
/// filter at the chain's top.
pub(crate) fn call_waits<H: Host>(cx: &mut StepCx<'_, H>, top: Component) {
    connect_ended_at(cx, top, Ok(false));
}

/// The call ends in `kind`: said by the name's filter, and the chain that
/// failed named (`Curl_conn_connect`).
pub(crate) fn call_failed<H: Host>(cx: &mut StepCx<'_, H>, kind: ErrorKind, chain: Chain) {
    let top = chain.top().unwrap_or(Component::DnsFilter);
    connect_ended_at(cx, top, Err(kind));
    mstate::trace(cx, format_args!("failed to connect {chain}"));
}

/// The call ends with all of `connected` connected, `names` the resolves
/// of its DNS filters still going on, if they are.
pub(crate) fn call_connected<H: Host>(
    cx: &mut StepCx<'_, H>,
    connected: Chain,
    mut names: SetupNames,
) {
    // Its bind name's and its SOCKS proxy's target's filters, if it has
    // them, are below the first hop's; never the record's. An accepted
    // connection has none. A resolve still going on goes with its filter,
    // after its record's line (`cf_dns_connect`'s `Curl_resolv_destroy`).
    if connected.dns_filters() > 0 {
        let filters = Filters::of_second(&connected);
        names::connected(cx, ConnRank::Second, filters, |cx, holder| {
            names.chain_connected(holder, &mut DriveCx::new(cx, None));
        });
    }
    assert!(
        !names.hop.going() && !names.bind.going(),
        "a name's resolve goes with its filter"
    );
    let top = connected.top().unwrap_or(Component::DnsFilter);
    connect_ended_at(cx, top, Ok(true));
}

/// The chain being set up over its first hop adds its TLS, as `chain`
/// shows it: said as its setup filter says it, if it has one.
pub(crate) fn tls_added<H: Host>(cx: &mut StepCx<'_, H>, chain: Chain) {
    if chain.dns_filters() > 0 {
        trace::of(
            cx,
            Component::Setup,
            format_args!("added SSL filter for origin"),
        );
        setup_connect(cx, &chain);
    }
}

/// SETUP's connect is entered as the chain's TLS is made: `chain`.
pub(crate) fn entered_tls<H: Host>(cx: &mut StepCx<'_, H>, chain: Chain) {
    if chain.dns_filters() > 0 {
        setup_connect(cx, &chain);
    }
}

/// SETUP's connect is entered over `chain`, which it says from its own
/// filter down (`cf_setup_connect`'s `Curl_cfchain_trc`), as the
/// transfer's trace of the multi says chains.
pub(crate) fn setup_connect<H: Host>(cx: &mut StepCx<'_, H>, chain: &Chain) {
    if trace::traces(cx, Component::Multi) {
        let view = chain.setup_view();
        trace::of(cx, Component::Setup, format_args!("connect {view}"));
    }
}

/// The chain `connected` is connected: its setup filters go
/// (`Curl_conn_remove_setup_filters`).
pub(crate) fn setup_filters_go<H: Host>(cx: &mut StepCx<'_, H>, connected: Chain) {
    mstate::trace(cx, format_args!("connected {connected}"));
    // None for a connection accepted from the server.
    let filters = connected.dns_filters();
    let dns = Filters::of_second(&connected).holders(ConnRank::Second);
    let dns = dns.take(filters);
    names::setup_filters_go(cx, &connected, ConnRank::Second, dns, |_, _| {});
    let reduced = connected.reduced();
    mstate::trace(cx, format_args!("reduced to {reduced}"));
}

/// `chain`, set up or on its way, is closed for the transfer: its filters
/// above its sockets' go, top first, each that says so said, a DNS filter
/// letting go of the entry it holds (`Curl_conn_cf_discard_all`).
pub(crate) fn filters_discarded<H: Host>(cx: &mut StepCx<'_, H>, chain: &Chain) {
    let dns = Filters::of_second(chain).holders(ConnRank::Second);
    names::filters_discarded(cx, chain, ConnRank::Second, dns);
}

/// What heads a second connection's chain, set up beside `names`.
pub(crate) fn side_head(names: &SetupNames) -> Head {
    Head {
        bind: names.bind.has_filter(),
        ..Head::default()
    }
}

impl SideSetup {
    /// The chain `machine`'s setup beside `names` has come to.
    pub(crate) fn chain(&self, machine: &ConnectMachine, names: &SetupNames) -> Chain {
        let under_way = machine.handshake.as_deref().map(super::Handshake::filter);
        let reached = machine.reached();
        let head = side_head(names);
        Chain::of(machine.dialing(), head, reached, under_way, true).on(ConnRank::Second)
    }

    /// What a handshake over `machine`, on `route`, is lent for `request`.
    fn lent<'a>(&'a mut self, route: &'a NetRoute, request: &'a mut dyn SetupLend) -> Lent<'a> {
        Lent {
            route,
            request,
            negotiate: &mut self.negotiate,
            rank: ConnRank::Second,
            // A second connection's protocol is not HTTP's, and asks for
            // no record.
            record: super::https::RecordNow::Known(None),
            https: None,
        }
    }

    /// SETUP's connect is entered (`cf_setup_connect`): the chain as it
    /// goes on to, said as the transfer's own is, a SOCKS proxy's
    /// destination's DNS filter above it asked first.
    pub(crate) fn enter<H: Host>(
        &mut self,
        machine: &mut ConnectMachine,
        names: &SetupNames,
        request: &mut dyn SetupLend,
        cx: &mut StepCx<'_, H>,
        entered: &mut bool,
    ) -> Chain {
        // A DNS filter a handshake added above the setup filter started,
        // and connects the chain below it again.
        if std::mem::take(&mut machine.reenters) {
            *entered = false;
        }
        if !*entered && let Some(super::Handshake::Socks(_)) = machine.handshake.as_deref() {
            let route = machine.route().clone();
            let mut t = self.lent(&route, request);
            if super::socks::ask_first(&mut SetupMut::of(&mut *machine), &mut t, cx) {
                *entered = true;
            }
        }
        let under_way = machine.handshake.as_deref().map(super::Handshake::filter);
        let plan = machine.route().clone();
        enter_chain(
            machine,
            &plan,
            (side_head(names), None),
            under_way,
            cx,
            entered,
            None,
        )
    }

    /// Move the handshakes over `machine`, dialed, on as far as they go
    /// now, in cf-setup.c's order, beside `names`, for `request`, the connect limit
    /// counted from `limited`. A failure is the transfer's: the setup is
    /// not raced. `entered` and `chain` are the call's, SETUP entered again
    /// as each handshake after the first is due.
    pub(crate) fn shake<H: Host>(
        &mut self,
        (machine, names): (&mut ConnectMachine, &SetupNames),
        request: &mut dyn SetupLend,
        limited: Instant,
        cx: &mut StepCx<'_, H>,
        entered: &mut bool,
        chain: &mut Option<Chain>,
    ) -> Result<Shaken, ErrorKind> {
        let route = machine.route().clone();
        loop {
            *chain = Some(self.enter(machine, names, request, cx, entered));
            let SetupPoint::Dialed(made, _) = machine.reached() else {
                return Ok(Shaken::Redialed);
            };
            let mut s = SetupMut::of(&mut *machine);
            let mut t = self.lent(&route, request);
            // The tunnel looks at the time left on each lap (`H1_CONNECT`,
            // `cf_h2_proxy_connect`), on the clock read now: judged on the
            // pass's time, the check after the pass could find it out first.
            if let Some(super::Handshake::Connect(_) | super::Handshake::H2Connect(_)) =
                s.handshake.as_deref()
                && let TimeLeft::Expired(_) = cx.time_left_connecting_at(limited, cx.clock_now())
            {
                return Err(super::tunnel_timed_out(cx));
            }
            let shook = if s.handshake.is_some() {
                step_handshake(&mut s, &mut t, cx)
            } else {
                match handshake_due(&route, s.machine, made) {
                    Some(due) => start_handshake(&mut s, &mut t, cx, due),
                    None => return Ok(Shaken::Up),
                }
            };
            match shook {
                Ok(Wake::Again) => {}
                Ok(Wake::Idle) => return Ok(Shaken::Waiting),
                Err(Failure::Attempt(kind) | Failure::Transfer(kind)) => return Err(kind),
            }
        }
    }

    /// The sockets of the setup over `machine`, and what each waits for:
    /// a handshake's, what it sends or reads and to read too, as the
    /// transfer's do; with none under way, the attempts' racing.
    pub(crate) fn pollset<'a>(
        &'a self,
        machine: &'a ConnectMachine,
    ) -> impl Iterator<Item = (&'a dyn Socket, Events)> {
        let shaking = machine
            .handshake
            .as_deref()
            .map(|h| h.interest(machine) | Events::IN);
        let shaken = shaking
            .into_iter()
            .flat_map(move |events| machine.sockets().map(move |s| (s, events)));
        let racing = machine.racing_wants().filter(move |_| shaking.is_none());
        // The resolve still going on beside it first, as the name's filter
        // heads the chain (`Curl_resolv_pollset`).
        machine.resolve_wants().chain(shaken).chain(racing)
    }
}
