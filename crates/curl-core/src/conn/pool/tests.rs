use super::*;
use crate::conn::buf::RecvBuf;
use crate::conn::connect::Plain;
use crate::conn::io::{Conversation, Events, FakeNet, Peer, Readiness, Recv, Remote, Sent};
use crate::conn::layer::Silent;
use crate::conn::{DnsCache, DriveOptions, Limit, NetRoute, Scheme};

use crate::time::{Clock as _, ManualClock};
use crate::url::schemes::{Flags, Known};
use curl_alloc::TryArc;

/// No limit: with no transfers, nothing to guess one from.
const UNLIMITED: Limit = Limit {
    max: None,
    attached: 0,
};

const TCP: Scheme = Scheme::own(&crate::conn::TCP_SCHEME);

/// A scheme of the tests' that keeps its connections, not `tcp:`.
static OTHER: Known = Known {
    name: "other",
    flags: Flags {
        conn_reuse: true,
        ..Flags::NONE
    },
    ..ONCE
};

/// A scheme of the tests' that keeps no connection.
static ONCE: Known = Known {
    name: "once",
    protocol: None,
    family: None,
    default_port: 0,
    flags: Flags::NONE,
    built: false,
};

/// Drive the setup of `lease` with C's happy eyeballs delay and nothing
/// kept from before.
fn connect(
    lease: &mut ConnLease,
    net: &mut FakeNet,
    now: Instant,
) -> Result<Connected, ConnectError> {
    let setup = DriveOptions {
        wildcard: false,
        max_age: Some(Duration::from_secs(60)),
        service_known: true,
        delay: Duration::from_millis(200),
        socket: crate::conn::SocketSetup::PLAIN,
        layer: None,
        linger: None,
    };
    let mut cx = Plain {
        net,
        dns: &mut DnsCache::default(),
        now,
    };
    lease.connect(
        &mut cx,
        setup,
        &mut SetupNames::default(),
        ConnectMachine::drive,
    )
}

const RULES: ReuseRules = ReuseRules {
    max_idle: Some(Duration::from_secs(118)),
    max_age: Some(Duration::from_secs(24 * 3600)),
    fresh: false,
};

fn net() -> (FakeNet, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let net = FakeNet::new(clock.clone())
        .with_peer(at(1), Peer::Accepts)
        .with_peer(at(2), Peer::Refuses)
        .with_peer(at(3), Peer::Silent)
        .with_peer(at(4), Peer::Accepts)
        .with_peer("[::ffff:7f00:1]:5".parse().unwrap(), Peer::Accepts);
    (net, clock)
}

fn tcp(port: u16) -> Route {
    to(TCP, b"127.0.0.1", port)
}

fn to(scheme: Scheme, host: &[u8], port: u16) -> Route {
    let peer = crate::conn::Peer::new(scheme, host.to_vec(), port, None);
    Route::Net(NetRoute {
        origin: TryArc::try_new(peer).unwrap(),
        via: None,
        proxy: None,
        tls: None,
        cold: None,
    })
}

/// Drive the setup of `lease` past its name, which must resolve.
fn resolved(lease: &mut ConnLease, net: &mut FakeNet, now: Instant) {
    let got = connect(lease, net, now).unwrap();
    assert!(
        matches!(got, Connected::Connecting(Progress::Resolved(_))),
        "{got:?}"
    );
}

/// A connection for `route`, which must be new; the search says nothing.
fn new(pool: &mut Pool, here: &Home, route: Route, net: &mut FakeNet, now: Instant) -> ConnLease {
    let mut notes = Vec::new();
    let Acquired::New(lease) = pool
        .acquire(
            here,
            route,
            RULES,
            AddLimits::default(),
            net,
            now,
            &mut notes,
        )
        .unwrap()
    else {
        panic!("reused");
    };
    assert_eq!(notes, []);
    lease
}

/// Connect `lease`, whose peer accepts.
fn up(lease: &mut ConnLease, net: &mut FakeNet, now: Instant) {
    resolved(lease, net, now);
    connect(lease, net, now).unwrap();
    let established = connect(lease, net, now).unwrap();
    assert!(matches!(established, Connected::Established { .. }));
}

/// The connection `lease` holds, up, made to speak HTTP/2 over the fake
/// library, as its first request finds it does.
fn speaks_h2(lease: &mut ConnLease) {
    let (h2, _) =
        crate::proto::http2::H2Conn::open(&crate::http2::fake::FakeH2, &[], None).unwrap();
    let Some(ConnSlot::Open(conn)) = lease.conn.as_deref_mut() else {
        panic!("not up");
    };
    conn.put_h2(Box::new(h2));
}

/// The connection `id` names, if it is still in the pool and idle.
fn idle_conn(pool: &Pool, id: ConnId) -> Option<&Conn> {
    pool.conns.get(id)?.idle()
}

fn socket(lease: &ConnLease) -> Option<crate::conn::io::RawSocket> {
    lease.holding()?.sockets().next().map(|s| s.key().get())
}

#[test]
fn local_connections_are_numbered_and_closed_when_released() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let a = new(&mut pool, &Home::Multi, Route::Local, &mut net, now);
    let b = new(&mut pool, &Home::Multi, Route::Local, &mut net, now);
    assert_ne!(a.id(), b.id(), "a local connection is never shared");
    assert_eq!(a.conn().number.to_string(), "#0");
    assert_eq!(b.conn().number.to_string(), "#1");
    assert_eq!(pool.len(), 2);
    let a_id = a.id();
    assert_eq!(
        pool.release(&Home::Multi, a, Finish::default(), UNLIMITED, &mut net, now),
        Released::Closed(ConnNumber(0))
    );
    assert!(idle_conn(&pool, a_id).is_none());
    // A leased connection is its lease's, not the pool's to show.
    assert!(idle_conn(&pool, b.id()).is_none());
    assert_eq!(b.conn().number, ConnNumber(1));
    let premature = Finish {
        premature: true,
        forbid_reuse: false,
        reserve: false,
        shut_down: false,
    };
    assert_eq!(
        pool.release(&Home::Multi, b, premature, UNLIMITED, &mut net, now),
        Released::Terminated(ConnNumber(1))
    );
    assert_eq!(pool.len(), 0);
    // Numbers are never reused.
    let c = new(&mut pool, &Home::Multi, Route::Local, &mut net, now);
    assert_eq!(c.conn().number.to_string(), "#2");
    assert_eq!(
        pool.release(&Home::Multi, c, Finish::default(), UNLIMITED, &mut net, now),
        Released::Closed(ConnNumber(2))
    );
}

/// Past its limit when one goes idle, the pool closes the idle connection
/// longest unused (`cpool_conn_now_idle`): another, or the one released.
/// Without a limit it keeps twice the transfers, and closes only one idle
/// for a second.
#[test]
fn a_full_pool_closes_its_oldest_idle_connection() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    let open = |pool: &mut Pool, net: &mut FakeNet, port| {
        let mut lease = new(pool, &Home::Multi, tcp(port), net, clock.now());
        up(&mut lease, net, clock.now());
        lease
    };
    let ms = Duration::from_millis(1);
    let full = Some(Full { conns: 3, max: 2 });
    let two = Limit {
        max: NonZeroU32::new(2),
        attached: 1,
    };
    let a = open(&mut pool, &mut net, 1);
    let b = open(&mut pool, &mut net, 4);
    let c = open(&mut pool, &mut net, 1);
    // The only idle one is the one released.
    assert_eq!(
        pool.release(
            &Home::Multi,
            a,
            Finish::default(),
            two,
            &mut net,
            clock.now()
        ),
        Released::Evicted(Full { conns: 3, max: 2 })
    );
    clock.advance(ms);
    let b_id = b.id();
    assert_eq!(
        pool.release(
            &Home::Multi,
            b,
            Finish::default(),
            two,
            &mut net,
            clock.now()
        ),
        Released::Idle {
            number: ConnNumber(1),
            full: None
        }
    );
    assert_eq!(
        idle_conn(&pool, b_id).map(|c| c.number),
        Some(ConnNumber(1)),
        "idle, the pool's to show"
    );
    let d = open(&mut pool, &mut net, 1);
    clock.advance(ms);
    assert_eq!(
        pool.release(
            &Home::Multi,
            c,
            Finish::default(),
            two,
            &mut net,
            clock.now()
        ),
        Released::Idle {
            number: ConnNumber(2),
            full
        },
        "#1, idle longer, is closed"
    );
    assert_eq!(pool.len(), 2);
    let guess = Limit {
        max: None,
        attached: 1,
    };
    let e = open(&mut pool, &mut net, 4);
    clock.advance(ms);
    assert_eq!(
        pool.release(
            &Home::Multi,
            d,
            Finish::default(),
            guess,
            &mut net,
            clock.now()
        ),
        Released::Idle {
            number: ConnNumber(3),
            full
        },
    );
    assert_eq!(pool.len(), 3, "none idle for a second");
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        pool.release(
            &Home::Multi,
            e,
            Finish::default(),
            guess,
            &mut net,
            clock.now()
        ),
        Released::Idle {
            number: ConnNumber(4),
            full
        },
    );
    assert_eq!(pool.len(), 2, "#2 is closed");
    // The one left to port 1 is #3.
    let mut notes = Vec::new();
    let got = pool.acquire(
        &Home::Multi,
        tcp(1),
        RULES,
        AddLimits::default(),
        &mut net,
        clock.now(),
        &mut notes,
    );
    let Ok(Acquired::Reused(kept)) = got else {
        panic!("{got:?}");
    };
    assert_eq!(kept.conn().number, ConnNumber(3));
    pool.release(
        &Home::Multi,
        kept,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    pool.close_idle(&mut net, clock.now());
}

/// A new connection is made within the host and total limits, closing
/// the idle one longest unused to make room, first among those to the
/// same destination whatever their scheme (`cpool_check_limits`); with
/// no room, there is none.
#[test]
fn a_new_connection_waits_for_room_within_the_limits() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    let ms = Duration::from_millis(1);
    let limits = |max_host, max_total| AddLimits {
        max_host: NonZeroU32::new(max_host),
        max_total: NonZeroU32::new(max_total),
    };
    let try_new = |pool: &mut Pool, net: &mut FakeNet, route, limits| {
        let mut notes = Vec::new();
        let got = pool.acquire(
            &Home::Multi,
            route,
            RULES,
            limits,
            net,
            clock.now(),
            &mut notes,
        );
        assert_eq!(notes, []);
        got.unwrap()
    };
    let mut a = new(&mut pool, &Home::Multi, tcp(1), &mut net, clock.now());
    up(&mut a, &mut net, clock.now());
    let got = try_new(&mut pool, &mut net, tcp(1), limits(1, 0));
    assert!(
        matches!(got, Acquired::Wait(WaitReason::HostLimit)),
        "{got:?}"
    );
    let mut b = new(&mut pool, &Home::Multi, tcp(4), &mut net, clock.now());
    up(&mut b, &mut net, clock.now());
    let got = try_new(&mut pool, &mut net, tcp(3), limits(1, 2));
    let two = NonZeroU32::new(2).unwrap();
    assert!(
        matches!(got, Acquired::Wait(WaitReason::TotalLimit(n)) if n == two),
        "{got:?}"
    );
    // #0 idle makes room for one more.
    pool.release(
        &Home::Multi,
        a,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    clock.advance(ms);
    let Acquired::New(c) = try_new(&mut pool, &mut net, tcp(3), limits(1, 2)) else {
        panic!("no room made");
    };
    assert_eq!(pool.len(), 2, "#0 closed");
    // To #1's destination by another scheme: one connection to the host.
    pool.release(
        &Home::Multi,
        b,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    let other = Scheme::own(&OTHER);
    let Acquired::New(d) = try_new(
        &mut pool,
        &mut net,
        to(other, b"127.0.0.1", 4),
        limits(1, 0),
    ) else {
        panic!("no room made");
    };
    assert_eq!(pool.len(), 2, "#1 closed");
    pool.release(
        &Home::Multi,
        c,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    pool.release(
        &Home::Multi,
        d,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
}

/// Room is made by closing the connection idle longest, the first of
/// those idle as long (`cpool_get_oldest_idle`).
#[test]
fn room_is_made_by_the_connection_idle_longest() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    let mapped = || to(TCP, b"[::ffff:7f00:1]", 5);
    let routes = [tcp(1), tcp(4), mapped()];
    let leases: Vec<ConnLease> = routes
        .into_iter()
        .map(|r| {
            let mut l = new(&mut pool, &Home::Multi, r, &mut net, clock.now());
            up(&mut l, &mut net, clock.now());
            l
        })
        .collect();
    let [a, b, c] = <[ConnLease; 3]>::try_from(leases).unwrap();
    // #0 and #1 idle as long, #2 less.
    pool.release(
        &Home::Multi,
        a,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    pool.release(
        &Home::Multi,
        b,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    clock.advance(Duration::from_millis(5));
    pool.release(
        &Home::Multi,
        c,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    clock.advance(Duration::from_millis(5));
    let limits = AddLimits {
        max_host: None,
        max_total: NonZeroU32::new(3),
    };
    let mut notes = Vec::new();
    let got = pool.acquire(
        &Home::Multi,
        tcp(3),
        RULES,
        limits,
        &mut net,
        clock.now(),
        &mut notes,
    );
    let Ok(Acquired::New(d)) = got else {
        panic!("no room made: {got:?}");
    };
    pool.release(
        &Home::Multi,
        d,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    let mut kept = |route| {
        let got = pool.acquire(
            &Home::Multi,
            route,
            RULES,
            AddLimits::default(),
            &mut net,
            clock.now(),
            &mut notes,
        );
        let (reused, lease) = match got {
            Ok(Acquired::Reused(lease)) => (true, lease),
            Ok(Acquired::New(lease)) => (false, lease),
            got => panic!("{got:?}"),
        };
        pool.release(
            &Home::Multi,
            lease,
            Finish::default(),
            UNLIMITED,
            &mut net,
            clock.now(),
        );
        reused
    };
    assert_eq!(
        [kept(tcp(1)), kept(tcp(4)), kept(mapped())],
        [false, true, true]
    );
    pool.close_idle(&mut net, clock.now());
}

/// A setup tries its address, waits, and is established in the slot it
/// started in; its socket is the pool's to wait on until then.
#[test]
fn a_tcp_connection_is_set_up_in_its_slot() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    let id = lease.id();
    assert_eq!(socket(&lease), None, "nothing open before the first drive");
    resolved(&mut lease, &mut net, now);
    let tried = connect(&mut lease, &mut net, now).unwrap();
    let to = SocketAddr::from(([127, 0, 0, 1], 1));
    assert!(
        matches!(tried, Connected::Connecting(Progress::Trying { remote, .. }) if remote == Remote::Inet(to))
    );
    assert_eq!(socket(&lease), Some(1000), "the attempt's");
    assert!(idle_conn(&pool, id).is_none(), "leased");
    let up = connect(&mut lease, &mut net, now).unwrap();
    let Connected::Established {
        remote, local, at, ..
    } = up
    else {
        panic!("{up:?}");
    };
    assert_eq!((remote, at), (Remote::Inet(to), now));
    assert_eq!(local, Some(SocketAddr::from(([127, 0, 0, 1], 40000))));
    assert_eq!(lease.conn().number, ConnNumber(0));
    assert!(matches!(
        connect(&mut lease, &mut net, now),
        Ok(Connected::AlreadyUp { .. })
    ));
    assert_eq!(socket(&lease), Some(1000), "kept once up");
    let premature = Finish {
        premature: true,
        forbid_reuse: false,
        reserve: false,
        shut_down: false,
    };
    assert_eq!(
        pool.release(&Home::Multi, lease, premature, UNLIMITED, &mut net, now),
        Released::Terminated(ConnNumber(0))
    );
    assert_eq!(net.open_sockets(), 0, "its socket was closed");
}

/// A refused attempt closes its socket and says from where it tried; a
/// silent one waits.
#[test]
fn refused_and_silent_attempts() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut refused = new(&mut pool, &Home::Multi, tcp(2), &mut net, now);
    resolved(&mut refused, &mut net, now);
    connect(&mut refused, &mut net, now).unwrap();
    let err = connect(&mut refused, &mut net, now).unwrap_err();
    let ConnectError::Failed(Some(error), _) = err else {
        panic!("{err:?}");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(
        net.open_sockets(),
        0,
        "the failed attempt's socket is closed"
    );
    let mut silent = new(&mut pool, &Home::Multi, tcp(3), &mut net, now);
    resolved(&mut silent, &mut net, now);
    connect(&mut silent, &mut net, now).unwrap();
    for _ in 0..3 {
        let waiting = connect(&mut silent, &mut net, now).unwrap();
        assert!(matches!(
            waiting,
            Connected::Connecting(Progress::Waiting { .. })
        ));
    }
    assert_eq!(net.open_sockets(), 1);
    let premature = Finish {
        premature: true,
        forbid_reuse: false,
        reserve: false,
        shut_down: false,
    };
    assert_eq!(
        pool.release(&Home::Multi, refused, premature, UNLIMITED, &mut net, now),
        Released::Terminated(ConnNumber(0))
    );
    assert_eq!(
        pool.release(&Home::Multi, silent, premature, UNLIMITED, &mut net, now),
        Released::Terminated(ConnNumber(1))
    );
    assert_eq!(net.open_sockets(), 0);
}

/// A name with no address, and an address with no peer, fail before any
/// socket is polled.
#[test]
fn unresolved_names_and_immediate_failures() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let named = to(TCP, b"example.com", 80);
    let mut named = new(&mut pool, &Home::Multi, named, &mut net, now);
    let err = connect(&mut named, &mut net, now).unwrap_err();
    assert!(matches!(err, ConnectError::Unresolved(_)), "{err:?}");
    let mut nobody = new(&mut pool, &Home::Multi, tcp(9), &mut net, now);
    resolved(&mut nobody, &mut net, now);
    let err = connect(&mut nobody, &mut net, now).unwrap_err();
    assert!(
        matches!(&err, ConnectError::Failed(Some(e), _) if e.kind() == std::io::ErrorKind::ConnectionRefused),
        "{err:?}"
    );
    let premature = Finish {
        premature: true,
        forbid_reuse: false,
        reserve: false,
        shut_down: false,
    };
    for lease in [named, nobody] {
        assert!(matches!(
            pool.release(&Home::Multi, lease, premature, UNLIMITED, &mut net, now),
            Released::Terminated(_)
        ));
    }
    assert_eq!(pool.len(), 0);
}

/// A connection given back whole is kept idle and reused by an equal
/// route only; one cut short is closed.
#[test]
fn a_finished_connection_is_kept_for_an_equal_route() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut first = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut first, &mut net, now);
    let id = first.id();
    assert_eq!(
        pool.release(
            &Home::Multi,
            first,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now
        ),
        Released::Idle {
            number: ConnNumber(0),
            full: None
        }
    );
    assert_eq!(net.open_sockets(), 1, "kept open");
    // Another port is another route.
    let other = new(&mut pool, &Home::Multi, tcp(4), &mut net, now);
    assert_ne!(other.id(), id);
    let mut notes = Vec::new();
    let again = pool
        .acquire(
            &Home::Multi,
            tcp(1),
            RULES,
            AddLimits::default(),
            &mut net,
            now,
            &mut notes,
        )
        .unwrap();
    let Acquired::Reused(again) = again else {
        panic!("{again:?}");
    };
    assert_eq!((again.id(), notes), (id, vec![]));
    // Leased again: a third transfer cannot have it.
    let third = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    let premature = Finish {
        premature: true,
        forbid_reuse: false,
        reserve: false,
        shut_down: false,
    };
    for lease in [other, third] {
        pool.release(&Home::Multi, lease, premature, UNLIMITED, &mut net, now);
    }
    assert_eq!(
        pool.release(&Home::Multi, again, premature, UNLIMITED, &mut net, now),
        Released::Terminated(ConnNumber(0))
    );
    assert_eq!((pool.len(), net.open_sockets()), (0, 0));
    // A protocol that keeps no connection closes it.
    let once = Scheme::own(&ONCE);
    let route = to(once, b"127.0.0.1", 1);
    let mut lease = new(&mut pool, &Home::Multi, route, &mut net, now);
    up(&mut lease, &mut net, now);
    assert!(matches!(
        pool.release(
            &Home::Multi,
            lease,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now
        ),
        Released::Closed(_)
    ));
}

/// Once the network changes (`Curl_cpool_nw_changed`), no connection
/// made before is reused: an idle one is closed at once, one in use is
/// left to its transfer and closed by the next prune once it is idle,
/// and one made after is reused as any.
#[test]
fn a_network_change_retires_the_connections_made_before() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut idle = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut idle, &mut net, now);
    let mut busy = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut busy, &mut net, now);
    pool.release(
        &Home::Multi,
        idle,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    assert_eq!((pool.len(), net.open_sockets()), (2, 2));
    pool.network_changed(&mut net, now);
    assert_eq!(
        (pool.len(), net.open_sockets()),
        (1, 1),
        "the idle one closed"
    );
    pool.release(
        &Home::Multi,
        busy,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    let acquire = |pool: &mut Pool, net: &mut FakeNet, now| {
        let mut notes = Vec::new();
        pool.acquire(
            &Home::Multi,
            tcp(1),
            RULES,
            AddLimits::default(),
            net,
            now,
            &mut notes,
        )
        .unwrap()
    };
    let Acquired::New(mut fresh) = acquire(&mut pool, &mut net, now) else {
        panic!("the one made before is not reused");
    };
    assert_eq!(pool.len(), 2, "kept idle until the next prune");
    up(&mut fresh, &mut net, now);
    pool.release(
        &Home::Multi,
        fresh,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    clock.advance(Duration::from_secs(1));
    let later = clock.now();
    let Acquired::Reused(fresh) = acquire(&mut pool, &mut net, later) else {
        panic!("the one made after is reused");
    };
    assert_eq!(fresh.conn().number, ConnNumber(2));
    assert_eq!(
        (pool.len(), net.open_sockets()),
        (1, 1),
        "the prune closed the other"
    );
    pool.release(
        &Home::Multi,
        fresh,
        Finish::default(),
        UNLIMITED,
        &mut net,
        later,
    );
    pool.close_idle(&mut net, later);
}

/// A search tries the transfer's last connection before the others, so a
/// transfer sticks to its connection (`Curl_cpool_find`), and an id that
/// no longer names an idle connection finds nothing, the search going on
/// in the table's order. As the C library, two transfers on #0 and #1,
/// the second following a redirect to the same host once the first is
/// done, keeps #1.
#[test]
fn a_search_tries_the_transfer_s_last_connection_first() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut leases = [0, 1].map(|_| {
        let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
        up(&mut lease, &mut net, now);
        lease
    });
    let ids = [leases[0].id(), leases[1].id()];
    let find = |pool: &mut Pool, net: &mut FakeNet, last| {
        let route = tcp(1);
        let wanted = Wanted {
            route: &route,
            auth: Wants::NONE,
            last,
            versions: crate::proto::http::Versions::ALL,
            multiplex: None,
            pipewait: false,
            lending: super::Lending::NONE,
        };
        let mut notes = Vec::new();
        pool.find(&Home::Multi, wanted, RULES, net, now, &mut notes)
            .unwrap()
            .lease()
            .expect("an idle match")
    };
    for lease in leases {
        pool.release(
            &Home::Multi,
            lease,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now,
        );
    }
    leases = [
        find(&mut pool, &mut net, Some(ids[1])),
        find(&mut pool, &mut net, None),
    ];
    assert_eq!([leases[0].id(), leases[1].id()], [ids[1], ids[0]]);
    for lease in leases {
        pool.release(
            &Home::Multi,
            lease,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now,
        );
    }
    // The last one leased elsewhere, or gone: the table's order.
    let held = find(&mut pool, &mut net, Some(ids[1]));
    assert_eq!(held.id(), ids[1]);
    let other = find(&mut pool, &mut net, Some(ids[1]));
    assert_eq!(other.id(), ids[0]);
    for lease in [held, other] {
        pool.release(
            &Home::Multi,
            lease,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now,
        );
    }
    pool.close_idle(&mut net, now);
}

/// What a connection received and its last transfer left is something to
/// read, though nothing waits on its socket: a search closes it.
#[test]
fn a_connection_with_bytes_received_and_left_is_not_reused() {
    let (mut net, clock) = net();
    let now = clock.now();
    for (left, reused) in [(&b""[..], true), (b"x", false)] {
        let mut pool = Pool::new().unwrap();
        let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
        up(&mut lease, &mut net, now);
        *lease.get().rx_mut() = RecvBuf::holding(left.to_vec());
        let done = Finish::default();
        pool.release(&Home::Multi, lease, done, UNLIMITED, &mut net, now);
        let limits = AddLimits::default();
        let mut notes = Vec::new();
        let got = pool
            .acquire(
                &Home::Multi,
                tcp(1),
                RULES,
                limits,
                &mut net,
                now,
                &mut notes,
            )
            .unwrap();
        let (again, lease) = match got {
            Acquired::Reused(lease) => (true, lease),
            Acquired::New(lease) => (false, lease),
            Acquired::Wait(why) => panic!("{why:?}"),
        };
        let done = Finish::default();
        pool.release(&Home::Multi, lease, done, UNLIMITED, &mut net, now);
        assert_eq!(again, reused);
        assert_eq!(notes.contains(&PoolNote::InputPending), !reused);
        pool.close_idle(&mut net, now);
    }
}

/// An idle connection with something to read, or idle or alive too long,
/// is closed when a search meets it; the search goes on to the next.
#[test]
fn a_search_closes_what_it_must_not_reuse() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    let key = |lease: &ConnLease| match &lease.conn().transport {
        Transport::Stream(s) => s.socket().key(),
        Transport::Datagram(_) | Transport::Local => unreachable!(),
    };
    let kept = |pool: &mut Pool, net: &mut FakeNet| {
        let now = clock.now();
        let mut lease = new(pool, &Home::Multi, tcp(1), net, now);
        up(&mut lease, net, now);
        pool.release(&Home::Multi, lease, Finish::default(), UNLIMITED, net, now);
    };
    let search = |pool: &mut Pool, net: &mut FakeNet, rules| {
        let mut notes = Vec::new();
        let got = pool
            .acquire(
                &Home::Multi,
                tcp(1),
                rules,
                AddLimits::default(),
                net,
                clock.now(),
                &mut notes,
            )
            .unwrap();
        (got, notes)
    };
    // Three idle connections, made while each other was leased.
    let now = clock.now();
    let leases = [0, 1, 2].map(|_| {
        let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
        up(&mut lease, &mut net, now);
        lease
    });
    let keys = leases.each_ref().map(key);
    for lease in leases {
        pool.release(
            &Home::Multi,
            lease,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now,
        );
    }
    // The first search prunes, and finds all healthy; the first is taken.
    let (got, notes) = search(&mut pool, &mut net, RULES);
    let Acquired::Reused(lease) = got else {
        panic!("{got:?}");
    };
    assert_eq!((lease.conn().number, notes), (ConnNumber(0), vec![]));
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    // Hung up while idle: found dead by the next search, which does not
    // prune within a second of the last, the input its end makes said
    // first, as C's debug build says it.
    net.hang_up(keys[0]);
    net.hang_up(keys[1]);
    clock.advance(Duration::from_millis(10));
    let (got, notes) = search(&mut pool, &mut net, RULES);
    assert!(matches!(got, Acquired::Reused(_)), "{got:?}");
    assert_eq!(
        notes,
        [
            PoolNote::InputPending,
            PoolNote::Dead(ConnNumber(0)),
            PoolNote::Closed(ConnNumber(0)),
            PoolNote::InputPending,
            PoolNote::Dead(ConnNumber(1)),
            PoolNote::Closed(ConnNumber(1)),
        ]
    );
    let Acquired::Reused(lease) = got else {
        unreachable!()
    };
    assert_eq!(lease.conn().number, ConnNumber(2));
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    // Idle too long, by the transfer's rule.
    clock.advance(Duration::from_millis(500));
    let short = ReuseRules {
        max_idle: Some(Duration::from_millis(400)),
        max_age: None,
        fresh: false,
    };
    let (got, notes) = search(&mut pool, &mut net, short);
    assert!(matches!(got, Acquired::New(_)), "{got:?}");
    assert_eq!(
        notes,
        [
            PoolNote::IdleTooLong {
                idle_ms: 500,
                max_ms: 400
            },
            PoolNote::Dead(ConnNumber(2)),
            PoolNote::Closed(ConnNumber(2)),
        ]
    );
    let Acquired::New(lease) = got else {
        unreachable!()
    };
    pool.release(
        &Home::Multi,
        lease,
        Finish {
            premature: true,
            forbid_reuse: false,
            reserve: false,
            shut_down: false,
        },
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    // Alive too long is passed over without a word but its end.
    kept(&mut pool, &mut net);
    clock.advance(Duration::from_millis(10));
    let young = ReuseRules {
        max_idle: None,
        max_age: Some(Duration::from_millis(5)),
        fresh: false,
    };
    let (got, notes) = search(&mut pool, &mut net, young);
    assert!(matches!(got, Acquired::New(_)), "{got:?}");
    assert_eq!(notes, [PoolNote::Closed(ConnNumber(4))]);
    let Acquired::New(lease) = got else {
        unreachable!()
    };
    pool.release(
        &Home::Multi,
        lease,
        Finish {
            premature: true,
            forbid_reuse: false,
            reserve: false,
            shut_down: false,
        },
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    assert_eq!(net.open_sockets(), 0);
}

/// Idle 400.6 ms from 0.9995 s on the clock is 401 ms as C counts it
/// across the second's turn (`curlx_ptimediff_ms`, unit1323), past a
/// limit of 400.
#[test]
fn unit1323_idle_across_a_second_counts_as_c_does() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    clock.advance(Duration::from_micros(999_500));
    let start = clock.now();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, start);
    up(&mut lease, &mut net, start);
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        start,
    );
    clock.advance(Duration::from_micros(400_600));
    let mut notes = Vec::new();
    let rules = ReuseRules {
        max_idle: Some(Duration::from_millis(400)),
        max_age: None,
        fresh: false,
    };
    let got = pool
        .acquire(
            &Home::Multi,
            tcp(1),
            rules,
            AddLimits::default(),
            &mut net,
            clock.now(),
            &mut notes,
        )
        .unwrap();
    let Acquired::New(lease) = got else {
        panic!("reused");
    };
    pool.release(
        &Home::Multi,
        lease,
        Finish {
            premature: true,
            ..Finish::default()
        },
        UNLIMITED,
        &mut net,
        clock.now(),
    );
    assert_eq!(
        notes[0],
        PoolNote::IdleTooLong {
            idle_ms: 401,
            max_ms: 400
        }
    );
}

/// The limits are counted in whole milliseconds, and a connection at its
/// limit is within it, for the search and for the prune alike.
#[test]
fn a_limit_is_passed_a_whole_millisecond_after_it() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    let start = clock.now();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, start);
    up(&mut lease, &mut net, start);
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        start,
    );
    let ms = Duration::from_millis;
    let search = |pool: &mut Pool, net: &mut FakeNet, rules| {
        let mut notes = Vec::new();
        let got = pool
            .acquire(
                &Home::Multi,
                tcp(1),
                rules,
                AddLimits::default(),
                net,
                clock.now(),
                &mut notes,
            )
            .unwrap();
        let reused = match got {
            Acquired::Reused(lease) => {
                pool.release(
                    &Home::Multi,
                    lease,
                    Finish::default(),
                    UNLIMITED,
                    net,
                    clock.now(),
                );
                true
            }
            Acquired::New(lease) => {
                pool.release(
                    &Home::Multi,
                    lease,
                    Finish {
                        premature: true,
                        forbid_reuse: false,
                        reserve: false,
                        shut_down: false,
                    },
                    UNLIMITED,
                    net,
                    clock.now(),
                );
                false
            }
            Acquired::Wait(_) => unreachable!("no limits"),
        };
        (reused, notes)
    };
    // Idle: 400.5 ms is 400 whole ones, at the limit; 401 is past it. The
    // first search prunes, and its limit keeps the connection too.
    let idle = |max| ReuseRules {
        max_idle: Some(max),
        max_age: None,
        fresh: false,
    };
    clock.advance(Duration::from_micros(400_500));
    assert_eq!(search(&mut pool, &mut net, idle(ms(400))), (true, vec![]));
    clock.advance(ms(401));
    let (reused, notes) = search(&mut pool, &mut net, idle(ms(400)));
    assert!(!reused);
    assert_eq!(
        notes[0],
        PoolNote::IdleTooLong {
            idle_ms: 401,
            max_ms: 400
        }
    );
    // Alive: a new connection, at its limit when the prune is due.
    let born = clock.now();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, born);
    up(&mut lease, &mut net, born);
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        born,
    );
    let age = |max| ReuseRules {
        max_idle: None,
        max_age: Some(max),
        fresh: false,
    };
    clock.advance(Duration::from_micros(1_000_500));
    assert_eq!(
        search(&mut pool, &mut net, age(ms(1000))),
        (true, vec![]),
        "neither the prune nor the search passes it over"
    );
    // A second on, past it: the prune closes it without a word.
    clock.advance(ms(1000));
    assert_eq!(search(&mut pool, &mut net, age(ms(1000))), (false, vec![]));
    assert_eq!(net.open_sockets(), 0);
}

/// The prune closes idle connections not healthy without a word, at most
/// once a second.
#[test]
fn a_search_prunes_once_a_second() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    let now = clock.now();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    let key = match &lease.conn().transport {
        Transport::Stream(s) => s.socket().key(),
        Transport::Datagram(_) | Transport::Local => unreachable!(),
    };
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    net.hang_up(key);
    let mut notes = Vec::new();
    // The search for the first connection pruned; the next prune is a
    // second on.
    let got = pool
        .acquire(
            &Home::Multi,
            tcp(4),
            RULES,
            AddLimits::default(),
            &mut net,
            now,
            &mut notes,
        )
        .unwrap();
    assert_eq!(net.open_sockets(), 1, "not pruned within the second");
    let Acquired::New(other) = got else {
        panic!("{got:?}")
    };
    pool.release(
        &Home::Multi,
        other,
        Finish {
            premature: true,
            forbid_reuse: false,
            reserve: false,
            shut_down: false,
        },
        UNLIMITED,
        &mut net,
        now,
    );
    clock.advance(Duration::from_secs(1));
    let now = clock.now();
    let got = pool
        .acquire(
            &Home::Multi,
            tcp(4),
            RULES,
            AddLimits::default(),
            &mut net,
            now,
            &mut notes,
        )
        .unwrap();
    assert_eq!(notes, [], "pruned: the match never saw it");
    assert_eq!(net.open_sockets(), 0);
    let Acquired::New(lease) = got else {
        panic!("{got:?}")
    };
    pool.release(
        &Home::Multi,
        lease,
        Finish {
            premature: true,
            forbid_reuse: false,
            reserve: false,
            shut_down: false,
        },
        UNLIMITED,
        &mut net,
        now,
    );
}

#[test]
#[should_panic = "dropped, not released"]
fn a_dropped_lease_is_caught() {
    let (mut net, clock) = net();
    let mut pool = Pool::new().unwrap();
    drop(new(
        &mut pool,
        &Home::Multi,
        Route::Local,
        &mut net,
        clock.now(),
    ));
}

/// A lease goes back only to the pool it is from: a share's lease given
/// to a multi's pool, whose ids it may well share, is a bug.
#[test]
#[should_panic = "given back to Multi"]
fn a_lease_goes_back_only_to_its_home() {
    let (mut net, clock) = net();
    let share = crate::share::Share::new().unwrap();
    let home = Home::Share(share.clone());
    let lease = new(
        &mut share.pool(),
        &home,
        Route::Local,
        &mut net,
        clock.now(),
    );
    let mut multi = Pool::new().unwrap();
    // The two tables hand out the same id first.
    let theirs = new(
        &mut multi,
        &Home::Multi,
        Route::Local,
        &mut net,
        clock.now(),
    );
    assert_eq!(lease.id(), theirs.id());
    let now = clock.now();
    multi.release(
        &Home::Multi,
        theirs,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    multi.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
}

/// Nor is a share's lease taken back by another share's pool: shares are
/// told apart by identity, not by being shares.
#[test]
#[should_panic = "given back to Share"]
fn a_share_s_lease_goes_back_only_to_that_share() {
    let (mut net, clock) = net();
    let mine = crate::share::Share::new().unwrap();
    let other = crate::share::Share::new().unwrap();
    let lease = new(
        &mut mine.pool(),
        &Home::Share(mine.clone()),
        Route::Local,
        &mut net,
        clock.now(),
    );
    // A pool of the other share's, outside its lock, which the panic
    // would poison; its table hands out the same id first.
    let there = Home::Share(other);
    let mut pool = Pool::new().unwrap();
    let theirs = new(&mut pool, &there, Route::Local, &mut net, clock.now());
    assert_eq!(lease.id(), theirs.id());
    let now = clock.now();
    pool.release(&there, theirs, Finish::default(), UNLIMITED, &mut net, now);
    pool.release(&there, lease, Finish::default(), UNLIMITED, &mut net, now);
}

/// A connection closed cleanly first reads up to 1 KB of what its peer
/// sent, as C's socket shutdown does: given back to be closed, and idle
/// when the pool closes; one whose transfer was aborted is closed
/// without a read.
#[test]
fn a_clean_close_drains_the_socket_first() {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], 1));
    let talks = [(); 3].map(|()| Conversation::new(b"x", false));
    let mut net = FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts);
    for talk in &talks {
        net = net.with_conversation(at, talk.clone());
    }
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut leases = [(); 3].map(|()| {
        let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
        up(&mut lease, &mut net, now);
        lease
    });
    assert_eq!(talks.each_ref().map(Conversation::reads), [(0, 0); 3]);
    leases[0].get().mark_close();
    let [closed, aborted, idle] = leases;
    let premature = Finish {
        premature: true,
        ..Finish::default()
    };
    let released = [
        pool.release(
            &Home::Multi,
            closed,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now,
        ),
        pool.release(&Home::Multi, aborted, premature, UNLIMITED, &mut net, now),
        pool.release(
            &Home::Multi,
            idle,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now,
        ),
    ];
    assert!(matches!(
        released,
        [
            Released::Closed(_),
            Released::Terminated(_),
            Released::Idle { .. }
        ]
    ));
    let reads = || talks.each_ref().map(Conversation::reads);
    assert_eq!(reads(), [(1, 1024), (0, 0), (0, 0)]);
    pool.close_idle(&mut net, now);
    assert_eq!(reads(), [(1, 1024), (0, 0), (1, 1024)]);
    assert_eq!(net.open_sockets(), 0);
}

/// A connection sends and reads behind what waits; its
/// peer replies to a request's head, then closes.
#[test]
fn a_connection_moves_bytes_both_ways() {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], 1));
    let talk = Conversation::new(b"HTTP/1.1 200 OK\r\n\r\nhi", true);
    let mut net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    let readable = |lease: &ConnLease| match lease
        .holding()
        .unwrap()
        .sockets()
        .next()
        .unwrap()
        .readiness()
    {
        Readiness::Known { now, .. } => now.contains(Events::IN),
        Readiness::Poll(_) => unreachable!("a fake socket"),
    };
    assert!(!readable(&lease), "no request yet");
    let conn = lease.get();
    assert!(
        matches!(conn.recv(&mut Silent(now), 64).unwrap(), Recv::WouldBlock),
        "no request yet"
    );
    let sent = conn
        .send(&mut Silent(now), b"GET / HTTP/1.1\r\n\r\n")
        .unwrap();
    assert!(matches!(sent, Sent::Bytes(n) if n.get() == 18));
    assert_eq!(talk.received(), b"GET / HTTP/1.1\r\n\r\n");
    assert!(readable(&lease), "a reply waits");
    let conn = lease.get();
    assert!(!conn.data_pending());
    assert!(matches!(conn.recv(&mut Silent(now), 10).unwrap(), Recv::Data(n) if n.get() == 10));
    assert!(conn.data_pending(), "bytes received and not used");
    // What was received and not used comes first, the socket not asked.
    assert!(matches!(conn.recv(&mut Silent(now), 64).unwrap(), Recv::Data(n) if n.get() == 10));
    assert_eq!(conn.rx_mut().filled(), b"HTTP/1.1 2");
    conn.rx_mut().consume(10);
    assert!(!conn.data_pending());
    assert!(matches!(conn.recv(&mut Silent(now), 64).unwrap(), Recv::Data(n) if n.get() == 11));
    assert_eq!(conn.rx_mut().filled(), b"00 OK\r\n\r\nhi");
    conn.rx_mut().consume(11);
    assert!(matches!(
        conn.recv(&mut Silent(now), 64).unwrap(),
        Recv::Eof
    ));
    assert_eq!(conn.rx_mut().filled(), b"", "the end adds nothing");
    // The end marks nothing: the protocol that closes there does.
    assert!(!conn.close);
    conn.mark_close();
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
}

/// Without a conversation, a peer says nothing and takes what it is sent.
#[test]
fn a_silent_peer_takes_what_it_is_sent() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    let conn = lease.get();
    let sent = conn
        .send(&mut Silent(now), b"GET / HTTP/1.1\r\n\r\n")
        .unwrap();
    assert!(matches!(sent, Sent::Bytes(n) if n.get() == 18));
    assert!(matches!(
        conn.recv(&mut Silent(now), 64).unwrap(),
        Recv::WouldBlock
    ));
    assert_eq!(conn.rx_mut().filled(), b"");
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    pool.close_idle(&mut net, now);
}

/// A connection serves a route to the same peer however its host is
/// written: an IPv6 address in capitals is the same address.
#[test]
fn a_host_in_capitals_reuses_the_connection() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(
        &mut pool,
        &Home::Multi,
        to(TCP, b"[::ffff:7f00:1]", 5),
        &mut net,
        now,
    );
    up(&mut lease, &mut net, now);
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    let mut notes = Vec::new();
    let route = to(TCP, b"[::FFFF:7F00:1]", 5);
    let got = pool
        .acquire(
            &Home::Multi,
            route,
            RULES,
            AddLimits::default(),
            &mut net,
            now,
            &mut notes,
        )
        .unwrap();
    let Acquired::Reused(lease) = got else {
        panic!("{got:?}");
    };
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    pool.close_idle(&mut net, now);
}

/// A connection given back by a transfer that only connected is reserved
/// for its handle, whatever its protocol (`bits.connect_only`): never
/// found for reuse, never closed to make room or by the limit on idle
/// connections, but counted toward the limits; its socket is told, it
/// moves bytes, and it closes at once when asked, or as the pool goes.
#[test]
fn a_reserved_connection_is_its_handle_s_alone() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let once = Scheme::own(&ONCE);
    let mut lease = new(
        &mut pool,
        &Home::Multi,
        to(once, b"127.0.0.1", 1),
        &mut net,
        now,
    );
    up(&mut lease, &mut net, now);
    let (id, fd) = (lease.id(), socket(&lease));
    let reserve = Finish {
        reserve: true,
        shut_down: false,
        ..Finish::default()
    };
    let one = Limit {
        max: NonZeroU32::new(1),
        attached: 0,
    };
    assert_eq!(
        pool.release(&Home::Multi, lease, reserve, one, &mut net, now),
        Released::Idle {
            number: ConnNumber(0),
            full: None
        }
    );
    assert_eq!(pool.socket(id).map(SocketKey::get), fd);
    assert!(idle_conn(&pool, id).is_none(), "not idle");
    // Not found for an equal route, nor closed for the room a new one
    // needs: one connection to the host is all there may be.
    let mut notes = Vec::new();
    let limits = AddLimits {
        max_host: NonZeroU32::new(1),
        max_total: None,
    };
    let got = pool
        .acquire(
            &Home::Multi,
            to(once, b"127.0.0.1", 1),
            RULES,
            limits,
            &mut net,
            now,
            &mut notes,
        )
        .unwrap();
    assert!(
        matches!(got, Acquired::Wait(WaitReason::HostLimit)),
        "{got:?}"
    );
    // Nor by a connection over the idle limit.
    let mut other = new(&mut pool, &Home::Multi, tcp(4), &mut net, now);
    up(&mut other, &mut net, now);
    let released = pool.release(&Home::Multi, other, Finish::default(), one, &mut net, now);
    assert!(matches!(released, Released::Evicted(_)), "{released:?}");
    assert!(pool.reserved_mut(id).is_some());
    // It moves bytes for its handle.
    let conn = pool.reserved_mut(id).unwrap();
    let sent = conn.send(&mut Silent(now), b"hello").unwrap();
    assert!(matches!(sent, Sent::Bytes(_)), "{sent:?}");
    assert_eq!(pool.close_reserved(id, &mut net, now), Some(ConnNumber(0)));
    assert_eq!(pool.close_reserved(id, &mut net, now), None);
    assert!(pool.socket(id).is_none());
    assert_eq!((pool.len(), net.open_sockets()), (0, 0));
    // One left reserved closes as the pool closes what it keeps.
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    pool.release(&Home::Multi, lease, reserve, UNLIMITED, &mut net, now);
    assert_eq!(net.open_sockets(), 1);
    pool.close_idle(&mut net, now);
    assert_eq!((pool.len(), net.open_sockets()), (0, 0));
}

/// What a connection has pending is asked from its top, as C asks its
/// filters from the first (`Curl_conn_data_pending`): the HTTP/2
/// session's input held behind an upgrade's 101 is pending, though its
/// stream holds nothing (`cf_h2_data_pending`'s `inbufq`).
#[test]
fn input_an_http2_session_holds_is_pending_on_its_connection() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    speaks_h2(&mut lease);
    let Some(ConnSlot::Open(conn)) = lease.conn.as_deref_mut() else {
        panic!("not up");
    };
    assert!(!conn.data_pending(), "nothing is held yet");
    with_h2(conn, |_, h2| h2.hold(b"S\n").unwrap());
    assert!(conn.data_pending());
    with_h2(conn, |_, h2| assert_eq!(h2.take_held(), b"S\n"));
    assert!(!conn.data_pending(), "what was held is taken");
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    pool.close_idle(&mut net, now);
}

/// Run `f` with the connection's HTTP/2 session out of it, as a step
/// drives it.
fn with_h2<R>(
    conn: &mut Conn,
    f: impl FnOnce(&mut Conn, &mut crate::proto::http2::H2Conn) -> R,
) -> R {
    let speaks = "it speaks HTTP/2";
    crate::lent::Lent::with(
        conn,
        |c| c.session_home().expect(speaks),
        |conn, session| match session {
            super::super::mux::Session::H2(h2) => f(conn, h2),
            super::super::mux::Session::H3(_) => panic!("it speaks HTTP/2"),
        },
    )
    .expect("its session is home")
}

/// A connection's session taken out for a step reads as none until it
/// is given back, and cannot be taken again meanwhile; a new one goes
/// only where none was found, and none is found where one is.
#[test]
fn a_session_out_for_a_step_reads_as_none_and_comes_back_alone() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    speaks_h2(&mut lease);
    let Some(ConnSlot::Open(conn)) = lease.conn.as_deref_mut() else {
        panic!("not up");
    };
    assert!(conn.multiplexes());
    with_h2(conn, |conn, _| {
        assert!(!conn.multiplexes() && conn.session().is_none());
        assert!(conn.h2().is_none() && conn.h3().is_none());
        let again = crate::lent::Lent::with(conn, |c| c.session_home().unwrap(), |_, _| ());
        assert!(again.is_none(), "taken once at a time");
        let (other, _) =
            crate::proto::http2::H2Conn::open(&crate::http2::fake::FakeH2, &[], None).unwrap();
        let other = Box::new(other);
        let new = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| conn.put_h2(other)));
        assert!(
            new.is_err(),
            "a new session goes on no connection with one out"
        );
        let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| conn.speaks_http1()));
        assert!(found.is_err(), "one with a session out speaks it");
    });
    assert!(conn.multiplexes() && conn.h2().is_some());
    let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| conn.speaks_http1()));
    assert!(found.is_err(), "one with a session speaks it");
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    pool.close_idle(&mut net, now);
}

/// A share's connection lent to one multi takes that multi's transfers
/// alone: another multi's search sees it and passes it over
/// (`url_match_multi`), and the last of the first's keys given back
/// gives the share its lease back, for its pool to keep it idle.
#[test]
fn a_share_s_connection_lent_to_a_multi_is_that_multi_s() {
    let (mut net, clock) = net();
    let now = clock.now();
    let share = crate::share::Share::new().unwrap();
    let home = Home::Share(share.clone());
    let mut lease = new(&mut share.pool(), &home, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    speaks_h2(&mut lease);
    let in_share = lease.id();
    let (mut mine, theirs) = (Pool::new().unwrap(), Pool::new().unwrap());
    mine.borrow(&mut lease).unwrap();
    share.pool().lend(in_share);
    let route = tcp(1);
    let wanted = Wanted {
        route: &route,
        auth: Wants::NONE,
        last: None,
        versions: crate::proto::http::Versions::ALL,
        multiplex: NonZeroU32::new(100),
        pipewait: false,
        lending: Lending::NONE,
    };
    let search = |multi: &Pool, net: &mut FakeNet| {
        let lent = multi.lending(&share, &wanted, None).unwrap();
        let wanted = Wanted {
            lending: lent.lending(),
            ..wanted
        };
        let mut notes = Vec::new();
        let found = share
            .pool()
            .find(&home, wanted, RULES, net, now, &mut notes)
            .unwrap();
        let notes: Vec<PoolNote> = notes.iter().map(|n: &super::Note| n.said).collect();
        (found, notes)
    };
    let (found, notes) = search(&theirs, &mut net);
    assert!(matches!(found, Found::Nothing), "{found:?}");
    assert_eq!(notes, []);
    let (found, notes) = search(&mine, &mut net);
    let Found::Lent(id) = found else {
        panic!("{found:?}");
    };
    assert_eq!(notes, [PoolNote::Multiplexed]);
    let mut joined = mine.join_lent(&share, id);
    assert_eq!(joined.id(), in_share);
    // Out with its step, then back in its place.
    mine.check_in(&mut joined);
    let LentBack::InUse(n) = mine.release_lent(joined, Instant::EPOCH) else {
        panic!("the first is on it still");
    };
    assert_eq!(n.get(), 1);
    let LentBack::Last(back) = mine.release_lent(lease, Instant::EPOCH) else {
        panic!("the last");
    };
    assert_eq!(back.id(), in_share);
    let released = share
        .pool()
        .release(&home, back, Finish::default(), UNLIMITED, &mut net, now);
    assert!(matches!(released, Released::Idle { .. }), "{released:?}");
    // Idle, it is anyone's again.
    let (found, _) = search(&theirs, &mut net);
    let Found::Lease(lease) = found else {
        panic!("{found:?}");
    };
    share
        .pool()
        .release(&home, lease, Finish::default(), UNLIMITED, &mut net, now);
}

/// Two shares number their connections alike: a multi holding one of
/// each tells them apart by share and number together, so a key goes to
/// its own share's connection and each comes back with its own.
#[test]
fn connections_lent_by_two_shares_are_told_apart() {
    let (mut net, clock) = net();
    let now = clock.now();
    let (one, two) = (
        crate::share::Share::new().unwrap(),
        crate::share::Share::new().unwrap(),
    );
    let (home_one, home_two) = (Home::Share(one.clone()), Home::Share(two.clone()));
    let mut lease_one = new(&mut one.pool(), &home_one, tcp(1), &mut net, now);
    up(&mut lease_one, &mut net, now);
    let mut lease_two = new(&mut two.pool(), &home_two, tcp(4), &mut net, now);
    up(&mut lease_two, &mut net, now);
    assert_eq!(lease_one.id(), lease_two.id(), "numbered alike");
    let (sock_one, sock_two) = (socket(&lease_one), socket(&lease_two));
    assert_ne!(sock_one, sock_two);
    let mut multi = Pool::new().unwrap();
    // The second share's lent first, so a match on the number alone
    // finds it for the first's.
    multi.borrow(&mut lease_two).unwrap();
    two.pool().lend(lease_two.id());
    multi.borrow(&mut lease_one).unwrap();
    one.pool().lend(lease_one.id());
    let mut joined = multi.join_lent(&one, lease_one.id());
    multi.check_in(&mut joined);
    let LentBack::InUse(n) = multi.release_lent(joined, Instant::EPOCH) else {
        panic!("the first share's own lease is on it still");
    };
    assert_eq!(n.get(), 1);
    let LentBack::Last(back_one) = multi.release_lent(lease_one, Instant::EPOCH) else {
        panic!("the first share's last key");
    };
    assert_eq!(socket(&back_one), sock_one);
    let LentBack::Last(back_two) = multi.release_lent(lease_two, Instant::EPOCH) else {
        panic!("the second share's last key");
    };
    assert_eq!(socket(&back_two), sock_two);
    for (share, home, back) in [(&one, &home_one, back_one), (&two, &home_two, back_two)] {
        let released =
            share
                .pool()
                .release(home, back, Finish::default(), UNLIMITED, &mut net, now);
        assert!(matches!(released, Released::Idle { .. }), "{released:?}");
    }
}

/// Whether a connection is marked to close, or has a layer that failed.
#[derive(Clone, Copy, PartialEq)]
enum Ending {
    No,
    Marked,
    LayerFailed,
}

/// Puts a layer that failed on the connection `lease` holds, up.
fn fail_a_layer(lease: &mut ConnLease) {
    let Some(ConnSlot::Open(conn)) = lease.conn.as_deref_mut() else {
        panic!("not up");
    };
    let Transport::Stream(stream) = &mut conn.transport else {
        panic!("not a stream");
    };
    let failed = crate::conn::layer::testing::Failed(crate::error::ErrorKind::SslConnectError);
    stream
        .layers_mut()
        .push(curl_alloc::try_box(failed).unwrap())
        .unwrap();
}

/// A share's connection lent to a multi, ending as `ending` says,
/// searched for by a transfer that speaks `versions`: what the search
/// finds.
fn search_lent(versions: crate::proto::http::Versions, ending: Ending) -> Found {
    let (mut net, clock) = net();
    let now = clock.now();
    let share = crate::share::Share::new().unwrap();
    let home = Home::Share(share.clone());
    let mut lease = new(&mut share.pool(), &home, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    if ending == Ending::LayerFailed {
        fail_a_layer(&mut lease);
    }
    speaks_h2(&mut lease);
    if let Some(ConnSlot::Open(conn)) = lease.conn.as_deref_mut() {
        conn.close = ending == Ending::Marked;
    }
    let mut multi = Pool::new().unwrap();
    multi.borrow(&mut lease).unwrap();
    share.pool().lend(lease.id());
    let route = tcp(1);
    let wanted = Wanted {
        route: &route,
        auth: Wants::NONE,
        last: None,
        versions,
        multiplex: NonZeroU32::new(100),
        pipewait: false,
        lending: Lending::NONE,
    };
    let lent = multi.lending(&share, &wanted, None).unwrap();
    let wanted = Wanted {
        lending: lent.lending(),
        ..wanted
    };
    let found = share
        .pool()
        .find(&home, wanted, RULES, &mut net, now, &mut Vec::new())
        .unwrap();
    let LentBack::Last(back) = multi.release_lent(lease, Instant::EPOCH) else {
        panic!("its one key");
    };
    share
        .pool()
        .release(&home, back, Finish::default(), UNLIMITED, &mut net, now);
    found
}

/// A connection that multiplexes is joined only by a transfer that may
/// speak HTTP/2 to it, and not once it is marked to close
/// (`url_match_multiplex_needs`, `url_match_conn`).
#[test]
fn a_multiplexed_connection_is_joined_only_as_it_may_be() {
    use crate::proto::http::Versions;
    let found = search_lent(Versions::ALL, Ending::No);
    assert!(matches!(found, Found::Lent(_)), "{found:?}");
    let http_1 = Versions {
        h1: true,
        h2: false,
        h3: false,
    };
    let found = search_lent(http_1, Ending::No);
    assert!(!matches!(found, Found::Lent(_)), "{found:?}");
    let found = search_lent(Versions::ALL, Ending::Marked);
    assert!(!matches!(found, Found::Lent(_)), "{found:?}");
    let found = search_lent(Versions::ALL, Ending::LayerFailed);
    assert!(!matches!(found, Found::Lent(_)), "{found:?}");
}

/// A connection one of whose layers failed, as a handshake put off for
/// early data that fails, is closed as it comes back, not kept for
/// another transfer (`ssl_cf_connect_deferred`'s `connclose`); one
/// whose layers are sound is kept.
#[test]
fn a_connection_whose_layer_failed_is_not_kept() {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    // The failed one first: the second, to the same origin, finds none
    // kept and makes its own.
    for (failed, kept) in [(true, false), (false, true)] {
        let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
        up(&mut lease, &mut net, now);
        if failed {
            fail_a_layer(&mut lease);
        }
        assert_eq!(lease.closes(), failed);
        assert_eq!(lease.marked_to_close(), failed);
        let released = pool.release(
            &Home::Multi,
            lease,
            Finish::default(),
            UNLIMITED,
            &mut net,
            now,
        );
        assert_eq!(
            matches!(released, Released::Idle { .. }),
            kept,
            "{released:?}"
        );
        assert_eq!(
            matches!(released, Released::Closed(_)),
            !kept,
            "{released:?}"
        );
    }
    pool.close_idle(&mut net, now);
}

/// What a share's search finds for a transfer that multiplexes and waits
/// for it, with a connection to its origin still being set up, one up
/// to it taking one request at a time, and one that multiplexes lent to
/// another multi, to the transfer's origin (port 1) or another's (4).
fn search_beside_a_lent_one(lent_port: u16) -> Found {
    let (mut net, clock) = net();
    let now = clock.now();
    let share = crate::share::Share::new().unwrap();
    let home = Home::Share(share.clone());
    let pending = new(&mut share.pool(), &home, tcp(1), &mut net, now);
    let mut single = new(&mut share.pool(), &home, tcp(1), &mut net, now);
    up(&mut single, &mut net, now);
    share.pool().settle(&home, &single, true);
    let mut lent = new(&mut share.pool(), &home, tcp(lent_port), &mut net, now);
    up(&mut lent, &mut net, now);
    speaks_h2(&mut lent);
    let mut theirs = Pool::new().unwrap();
    theirs.borrow(&mut lent).unwrap();
    share.pool().lend(lent.id());
    let route = tcp(1);
    let wanted = Wanted {
        route: &route,
        auth: Wants::NONE,
        last: None,
        versions: crate::proto::http::Versions::ALL,
        multiplex: NonZeroU32::new(100),
        pipewait: true,
        lending: Lending::NONE,
    };
    let mine = Pool::new().unwrap();
    let lending = mine.lending(&share, &wanted, None).unwrap();
    let wanted = Wanted {
        lending: lending.lending(),
        ..wanted
    };
    let found = share
        .pool()
        .find(&home, wanted, RULES, &mut net, now, &mut Vec::new())
        .unwrap();
    let LentBack::Last(back) = theirs.release_lent(lent, Instant::EPOCH) else {
        panic!("its one key");
    };
    for lease in [back, single, pending] {
        share
            .pool()
            .release(&home, lease, Finish::default(), UNLIMITED, &mut net, now);
    }
    found
}

/// A connection that multiplexes, lent to another multi, still says the
/// server multiplexes when it goes to the transfer's origin: with one
/// taking a request at a time seen too, the transfer waits for the one
/// being set up, as C's `seen_multiplex_conn` has it wait
/// (`url_match_multiplex_needs`, `url_match_result`). One to another
/// origin says nothing of this one, and none is waited for.
#[test]
fn a_lent_connection_to_the_origin_says_the_server_multiplexes() {
    let found = search_beside_a_lent_one(1);
    assert!(matches!(found, Found::Wait), "{found:?}");
    let found = search_beside_a_lent_one(4);
    assert!(matches!(found, Found::Nothing), "{found:?}");
}

/// unit2606's chain, as the connection's own: up and not shutting down,
/// its layers are asked what to wait for only if the transfer wants
/// anything of it; shutting down, as the connection's shutdown polls it,
/// they are asked with nothing wanted. A connection still being set up
/// (`connected` false) has no counterpart here: its sockets are its
/// attempts' and handshake's, always polled (`attempt_pollset`). The same
/// cases as the FTP data connection's are `unit2606_second_chain`'s.
#[test]
fn unit2606_first_chain() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let cases =
        crate::c_source::table("tests/unit/unit2606.c", "TEST_CASES[] =", |c| panic!("{c}"));
    assert_eq!(cases.len(), 5);
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let Some(ConnSlot::Open(conn)) = lease.conn.as_deref_mut() else {
            panic!("not up");
        };
        let Transport::Stream(stream) = &mut conn.transport else {
            panic!("not a stream");
        };
        let asked = crate::conn::layer::testing::Asked(calls.clone());
        stream
            .layers_mut()
            .push(curl_alloc::try_box(asked).unwrap())
            .unwrap();
    }
    let mut ported = 0;
    for case in &cases {
        let v = case.group();
        let flag = |i: usize| match v[i].word() {
            "TRUE" => true,
            "FALSE" => false,
            other => panic!("{other}"),
        };
        let id = v[0].int();
        let (c0_connected, c0_shutdown, xfer_io) = (flag(1), flag(2), flag(3));
        let want = usize::try_from(v[5].int()).unwrap();
        if !c0_connected {
            assert_eq!(want, 1, "case {id}");
            continue;
        }
        let before = calls.load(Ordering::Relaxed);
        let Some(slot @ ConnSlot::Open(conn)) = lease.conn.as_deref() else {
            panic!("not up");
        };
        let events = if c0_shutdown {
            let Transport::Stream(stream) = &conn.transport else {
                panic!("not a stream");
            };
            stream.shutdown_pollset(0, Events::NONE)
        } else {
            slot.adjust_pollset(if xfer_io { Events::IN } else { Events::NONE }, None)
        };
        assert_eq!(calls.load(Ordering::Relaxed) - before, want, "case {id}");
        if want == 0 {
            assert!(events.is_empty(), "case {id}: {events:?}");
        }
        ported += 1;
    }
    assert_eq!(ported, 3);
    pool.release(
        &Home::Multi,
        lease,
        Finish::default(),
        UNLIMITED,
        &mut net,
        now,
    );
    pool.close_idle(&mut net, now);
}

/// Gives each of its reads in turn, one a receive, and holds input while
/// any is left: the filter of C's unit 2642.
#[derive(Debug)]
struct Pieces {
    left: std::collections::VecDeque<&'static [u8]>,
    reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Sends take nothing while set, as a full socket's.
    send_blocks: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The bytes sends passed on.
    sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Set as it is shut down.
    shut: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl crate::conn::layer::Part<crate::conn::layer::Below<'_>> for Pieces {
    fn shutdown(
        &mut self,
        _: &mut dyn crate::conn::layer::LayerCx,
        _: crate::conn::layer::Below<'_>,
    ) -> Result<crate::conn::layer::Parting, crate::error::ErrorKind> {
        self.shut.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(crate::conn::layer::Parting::Done)
    }

    fn data_pending(&self, _: crate::conn::layer::Below<'_>) -> bool {
        !self.left.is_empty()
    }
}

impl crate::conn::layer::Layer for Pieces {
    fn reuse(&self) -> crate::conn::layer::Reuse {
        crate::conn::layer::Reuse::Fit
    }

    fn recv(
        &mut self,
        _: &mut dyn crate::conn::layer::LayerCx,
        _: crate::conn::layer::Below<'_>,
        buf: &mut [u8],
    ) -> std::io::Result<Recv> {
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(piece) = self.left.pop_front() else {
            return Ok(Recv::WouldBlock);
        };
        // An empty piece is the peer's close.
        if piece.is_empty() {
            return Ok(Recv::Eof);
        }
        buf[..piece.len()].copy_from_slice(piece);
        Ok(Recv::Data(
            std::num::NonZeroUsize::new(piece.len()).unwrap(),
        ))
    }

    fn send(
        &mut self,
        cx: &mut dyn crate::conn::layer::LayerCx,
        below: crate::conn::layer::Below<'_>,
        bytes: &[u8],
    ) -> std::io::Result<Sent> {
        use std::sync::atomic::Ordering;
        if self.send_blocks.load(Ordering::Relaxed) {
            return Ok(Sent::WouldBlock);
        }
        let sent = below.send(cx, bytes)?;
        if let Sent::Bytes(n) = sent {
            self.sent.fetch_add(n.get(), Ordering::Relaxed);
        }
        Ok(sent)
    }
}

/// A set shutting down an HTTP/2 connection whose session still wants
/// to read, an upgrade having opened stream 1, which nothing reads; what
/// is below gives `pieces`, one a receive. With the set, its network and
/// rooms, and the count of receives.
fn h2_shutting(
    pieces: &[&'static [u8]],
) -> (
    crate::conn::shutdown::ShutdownSet,
    FakeNet,
    crate::conn::buf::Rooms,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    Instant,
) {
    h2_shutting_as(pieces, H2Shutting::default())
}

/// How [`h2_shutting_as`] sets its connection up beyond the pieces.
#[derive(Default)]
struct H2Shutting {
    /// What came behind the upgrade, for the session to read first.
    held: &'static [u8],
    /// Sends below take nothing while set.
    send_blocks: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The bytes sends below passed on.
    sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// The session broke before the shutdown.
    broken: bool,
    /// The set's trace, HTTP/2's lines.
    trace: Option<Written>,
    /// Added without running it first.
    unrun: bool,
    /// Whether what is below was shut down.
    shut: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// What the set's trace was given.
#[derive(Clone, Default)]
struct Written(std::sync::Arc<curl_alloc::Lock<Vec<u8>>>);

impl crate::handler::TextSink for Written {
    fn write(&self, text: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(text);
    }
}

impl Written {
    fn lines(&self) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

fn h2_shutting_as(
    pieces: &[&'static [u8]],
    how: H2Shutting,
) -> (
    crate::conn::shutdown::ShutdownSet,
    FakeNet,
    crate::conn::buf::Rooms,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    Instant,
) {
    let (mut net, clock) = net();
    let now = clock.now();
    let mut pool = Pool::new().unwrap();
    let mut lease = new(&mut pool, &Home::Multi, tcp(1), &mut net, now);
    up(&mut lease, &mut net, now);
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let Some(ConnSlot::Open(conn)) = lease.conn.as_deref_mut() else {
        panic!("not up");
    };
    let Transport::Stream(stream) = &mut conn.transport else {
        panic!("not a stream");
    };
    let pieces = Pieces {
        left: pieces.iter().copied().collect(),
        reads: reads.clone(),
        send_blocks: how.send_blocks.clone(),
        sent: how.sent.clone(),
        shut: how.shut.clone(),
    };
    stream
        .layers_mut()
        .push(curl_alloc::try_box(pieces).unwrap())
        .unwrap();
    let (mut h2, _) =
        crate::proto::http2::H2Conn::open(&crate::http2::fake::FakeH2, &[], None).unwrap();
    h2.session().upgrade(b"", false).unwrap();
    h2.hold(how.held).unwrap();
    if how.broken {
        h2.set_broken();
    }
    conn.put_h2(Box::new(h2));
    let (_, slot, _) = lease.into_parts();
    let ConnSlot::Open(conn) = *slot.expect("held above") else {
        unreachable!("open above");
    };
    let shared = crate::time::SharedClock::new(Box::new(clock.clone())).unwrap();
    let mut set = crate::conn::shutdown::ShutdownSet::new(shared);
    if let Some(written) = how.trace {
        let components = crate::components::Components::new().unwrap();
        components.set(
            crate::components::Component::Http2,
            crate::components::Level::Info,
        );
        let sink = crate::handler::Handler::text(written).unwrap();
        set.trace_internally(crate::trace::Internal::to(components, sink));
    }
    let mut room = crate::conn::buf::Rooms::new();
    let shutting = crate::conn::shutdown::Shutting::start(conn, now);
    set.add(shutting, 8, &mut net, &mut room);
    assert!(how.unrun || set.take_dirty(), "a new one runs at once");
    (set, net, room, reads, now)
}

/// An HTTP/2 connection shutting down while its session still wants to
/// read takes one receive a pass, short as it may be, and runs again at
/// once while what is below holds more; the peer's GOAWAY read on the
/// next pass ends it, what is below shut down after (upstream d0031b97b2;
/// `cf_h2_shutdown`).
#[test]
fn unit2642_an_h2_shutdown_reads_once_a_pass_and_runs_again_for_held_input() {
    use std::sync::atomic::Ordering;
    // SETTINGS, then a GOAWAY that serves none of the client's streams.
    let how = H2Shutting::default();
    let shut = how.shut.clone();
    let (mut set, mut net, mut room, reads, now) = h2_shutting_as(&[b"S\n", b"G 0 0\n"], how);
    set.perform(&mut net, now, &mut room);
    assert_eq!(
        reads.load(Ordering::Relaxed),
        1,
        "one receive, however short"
    );
    assert_eq!(set.len(), 1);
    assert!(!shut.load(Ordering::Relaxed), "the session first");
    assert!(set.take_dirty(), "held input runs it again at once");
    set.perform(&mut net, now, &mut room);
    assert_eq!(
        reads.load(Ordering::Relaxed),
        2,
        "the GOAWAY on the next pass"
    );
    assert_eq!(set.len(), 0, "done, and closed");
    assert!(shut.load(Ordering::Relaxed), "what is below shut down");
    assert!(!set.is_dirty());
}

/// What came behind the upgrade is read first as the connection shuts
/// down: the server's settings said, its GOAWAY kept, so that its close
/// next is one with GOAWAY (`cf_h2_shutdown`, `h2_progress_ingress`).
#[test]
fn an_h2_shutdown_reads_what_came_behind_the_upgrade_first() {
    let written = Written::default();
    let how = H2Shutting {
        held: b"S 5\nG 0 0\n",
        trace: Some(written.clone()),
        ..H2Shutting::default()
    };
    let (mut set, mut net, mut room, _, now) = h2_shutting_as(&[b""], how);
    set.perform(&mut net, now, &mut room);
    assert_eq!(set.len(), 0, "done, and closed");
    let lines = written.lines();
    let at = lines
        .iter()
        .position(|l| l.starts_with("* [HTTP/2] Process "))
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(
        lines[at..at + 9],
        [
            "* [HTTP/2] Process 10 bytes in connection buffer",
            "* [HTTP/2] [0] <- FRAME[SETTINGS, len=6]",
            "* [HTTP/2] [0] MAX_CONCURRENT_STREAMS: 5",
            "* [HTTP/2] [0] ENABLE_PUSH: TRUE",
            "* [HTTP/2] [0] notify MAX_CONCURRENT_STREAMS: 5",
            "* [HTTP/2] [0] <- FRAME[GOAWAY, error=0, reason='', last_stream=0]",
            "* [HTTP/2] [0] ingress: connection closed",
            "* [HTTP/2] server closed with GOAWAY",
            "* [HTTP/2] [0] ingress: done",
        ],
        "{lines:#?}"
    );
}

/// A session already broken has no goodbye to say: its shutdown is done
/// at once, nothing sent and nothing read (`cf_h2_shutdown`).
#[test]
fn a_broken_h2_session_shuts_down_at_once() {
    use std::sync::atomic::Ordering;
    let written = Written::default();
    let how = H2Shutting {
        broken: true,
        trace: Some(written.clone()),
        ..H2Shutting::default()
    };
    let (mut set, mut net, mut room, reads, now) = h2_shutting_as(&[b"S\n"], how);
    set.perform(&mut net, now, &mut room);
    assert_eq!(set.len(), 0, "done, and closed");
    assert_eq!(reads.load(Ordering::Relaxed), 0, "nothing read");
    let lines = written.lines();
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("GOAWAY") || l.contains("ingress")),
        "{lines:#?}"
    );
}

/// Before its GOAWAY is submitted, the session's shutdown waits on
/// nothing: the set runs it at once (`cf_h2_adjust_pollset` with no
/// `sent_goaway`).
#[test]
fn an_h2_shutdown_not_begun_waits_on_nothing() {
    let how = H2Shutting {
        unrun: true,
        ..H2Shutting::default()
    };
    let (mut set, mut net, mut room, _, _) = h2_shutting_as(&[b"S\n"], how);
    let polled: Vec<Events> = set.pollsets().map(|(_, e)| e).collect();
    assert_eq!(polled, [], "nothing to wait on yet");
    set.close_all(&mut net, &mut room);
}

/// A GOAWAY the socket would not take waits to be written, the session
/// still reading: the shutdown waits on both ways (`cf_h2_adjust_pollset`,
/// its output held in `outbufq`).
#[test]
fn an_h2_shutdown_waits_to_write_what_it_could_not_send() {
    use std::sync::atomic::Ordering;
    let how = H2Shutting::default();
    how.send_blocks.store(true, Ordering::Relaxed);
    let (blocks, sent) = (how.send_blocks.clone(), how.sent.clone());
    let (mut set, mut net, mut room, _, now) = h2_shutting_as(&[b"S\n"], how);
    set.perform(&mut net, now, &mut room);
    assert_eq!(set.len(), 1, "the GOAWAY waits");
    let polled: Vec<Events> = set.pollsets().map(|(_, e)| e).collect();
    assert_eq!(polled, [Events::IN | Events::OUT], "to read, and to write");
    // Once the socket takes it, what was held goes, though the session
    // has nothing new to write.
    blocks.store(false, Ordering::Relaxed);
    set.perform(&mut net, now, &mut room);
    assert!(sent.load(Ordering::Relaxed) > 0, "the GOAWAY went");
    set.close_all(&mut net, &mut room);
}

/// A session that still wants to read, with nothing held below, waits on
/// the socket, its layers' goodbyes not begun: the connection stays in
/// the set, and is not run again before its socket says.
#[test]
fn an_h2_shutdown_waits_for_the_peer_before_its_layers() {
    use std::sync::atomic::Ordering;
    let (mut set, mut net, mut room, reads, now) = h2_shutting(&[b"S\n"]);
    set.perform(&mut net, now, &mut room);
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    assert_eq!(set.len(), 1, "the session waits");
    assert!(!set.is_dirty(), "on the socket");
    let polled: Vec<Events> = set.pollsets().map(|(_, e)| e).collect();
    assert_eq!(polled, [Events::IN], "to read, as the session wants");
    set.close_all(&mut net, &mut room);
}
