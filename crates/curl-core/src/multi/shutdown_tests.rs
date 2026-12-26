//! Connections shutting down in the multi's set (`lib/cshutdn.c`), armed
//! by a test layer whose shutdown waits, as TLS's close_notify will. The
//! oracle is the reference build's lib758 sequence: a connection entering
//! shutdown keeps its socket registered with no socket callback, its
//! transfer gone from it, and the callback hears REMOVE, from the multi's
//! internal handle, only when the set closes it.

use curl_alloc::Lock;
use std::net::SocketAddr;
use std::sync::Arc;

use super::*;
use crate::conn::io::{Conversation, FakeNet, Peer, PollFd, Resolver, Sock, SocketPoll};
use crate::conn::layer::Linger;
use crate::time::ManualClock;

/// One call of the multi's callbacks: whom a socket was for (None for the
/// multi's own), the socket, what it was told; or the timer's change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Socket(Option<u32>, crate::conn::io::RawSocket, SocketWhat),
    Timer(TimerChange),
}

#[derive(Default)]
struct Rec(Vec<Call>);

impl MultiEvents<NoHost> for Rec {
    fn on_socket(&mut self) -> Option<&mut dyn OnSocket<NoHost>> {
        Some(self)
    }

    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<NoHost>> {
        Some(self)
    }
}

impl OnSocket<NoHost> for Rec {
    fn socket(
        &mut self,
        _: &mut EventCx<'_, NoHost>,
        who: SocketFor,
        s: SocketKey,
        what: SocketWhat,
        _: Option<()>,
    ) -> Result<(), Abort> {
        let who = match who {
            SocketFor::Transfer(id) => Some(id.index()),
            SocketFor::Multi => None,
        };
        self.0.push(Call::Socket(who, s.get(), what));
        Ok(())
    }
}

impl OnTimer<NoHost> for Rec {
    fn timer(&mut self, _: &mut EventCx<'_, NoHost>, change: TimerChange) -> Result<(), Abort> {
        self.0.push(Call::Timer(change));
        Ok(())
    }
}

impl Rec {
    fn sockets(&self) -> Vec<Call> {
        self.0
            .iter()
            .copied()
            .filter(|c| matches!(c, Call::Socket(..)))
            .collect()
    }

    fn timers(&self) -> Vec<TimerChange> {
        self.0
            .iter()
            .filter_map(|c| match c {
                Call::Timer(t) => Some(*t),
                Call::Socket(..) => None,
            })
            .collect()
    }
}

/// The fake network, reachable by the test while a multi holds it, the
/// sockets it closes recorded in order.
#[derive(Clone)]
struct Wire(Arc<Lock<Wired>>);

struct Wired {
    net: FakeNet,
    closed: Vec<crate::conn::io::RawSocket>,
    /// How long each close takes of the clock, if any time.
    close_takes: Option<(ManualClock, Duration)>,
}

impl Wire {
    fn closed(&self) -> Vec<crate::conn::io::RawSocket> {
        self.0.lock().unwrap().closed.clone()
    }

    fn hang_up(&self, fd: crate::conn::io::RawSocket) {
        self.0.lock().unwrap().net.hang_up(SocketKey::new(fd));
    }

    fn open(&self) -> usize {
        self.0.lock().unwrap().net.open_sockets()
    }

    /// From now on each close moves `clock` on by `takes`.
    fn slow_closes(&self, clock: &ManualClock, takes: Duration) {
        self.0.lock().unwrap().close_takes = Some((clock.clone(), takes));
    }
}

impl Net for Wire {
    fn socket_knobs(&mut self) -> crate::conn::knobs::SocketKnobs {
        self.0.lock().unwrap().net.socket_knobs()
    }

    fn poll(
        &mut self,
        sockets: &mut [SocketPoll<'_>],
        fds: &mut [PollFd<'_>],
        timeout: Duration,
    ) -> std::io::Result<u32> {
        self.0.lock().unwrap().net.poll(sockets, fds, timeout)
    }

    fn open(
        &mut self,
        addr: &crate::conn::io::Remote,
        kind: crate::conn::io::SocketKind,
    ) -> std::io::Result<Box<dyn Socket>> {
        self.0.lock().unwrap().net.open(addr, kind)
    }

    fn close(&mut self, socket: Sock) {
        let mut w = self.0.lock().unwrap();
        w.closed.push(socket.key().get());
        w.net.close(socket);
        if let Some((clock, takes)) = &w.close_takes {
            clock.advance(*takes);
        }
    }

    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn Resolver)) {
        self.0.lock().unwrap().net.with_resolver(f);
    }

    fn link_local_scope(&mut self) -> Option<std::num::NonZeroU32> {
        None
    }

    fn interface_address(
        &mut self,
        _: &[u8],
        _: bool,
        _: crate::conn::io::Ipv6Scope,
        _: u32,
    ) -> crate::conn::io::InterfaceAddress {
        crate::conn::io::InterfaceAddress::NotFound(0)
    }
}

/// What each server answers, and keeps the connection open after.
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// A multi over servers at ports 1 and 2 answering `OK` on each of
/// `talks` connections, and at port 3 one that never answers; each
/// connection given a layer whose shutdown waits as `linger` says.
fn lingering(linger: Linger) -> (Multi, Wire, ManualClock) {
    served(linger, 4)
}

fn served(linger: Linger, talks: usize) -> (Multi, Wire, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let mut fake = FakeNet::new(clock.clone());
    for port in 1..=3 {
        let at = SocketAddr::from(([127, 0, 0, 1], port));
        fake = fake.with_peer(at, Peer::Accepts);
        if port < 3 {
            for _ in 0..talks {
                // Answered a poll after the request, as a server does: the
                // transfer waits to read first.
                let talk = Conversation::new(OK, false).late_replies();
                fake = fake.with_conversation(at, talk);
            }
        }
    }
    let wire = Wire(Arc::new(Lock::new(Wired {
        net: fake,
        closed: Vec::new(),
        close_takes: None,
    })));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(wire.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    m.linger_connections(Some(linger));
    (m, wire, clock)
}

/// A transfer to `port` whose connection is closed once it is done
/// (`CURLOPT_FORBID_REUSE`), as one marked to close is.
fn closing(port: u16) -> Box<Easy> {
    let mut e = Easy::new();
    let url = format!("http://127.0.0.1:{port}/");
    e.options_mut().set_url(Some(url.as_bytes())).unwrap();
    e.options_mut().limits.reuse.forbid = true;
    Box::new(e)
}

/// Run `m` by `socket_action`, on the socket `fd` of transfer `id`,
/// until it completes.
fn by_events(
    m: &mut Multi,
    id: TransferId,
    fd: crate::conn::io::RawSocket,
    ev: &mut dyn MultiEvents<NoHost>,
) {
    m.socket_action(SocketEvent::Timeout, ev).unwrap();
    for _ in 0..10 {
        if m.state_of(id).is_completed() {
            return;
        }
        m.socket_action(SocketEvent::Socket(SocketKey::new(fd)), ev)
            .unwrap();
    }
    panic!("the transfer did not complete");
}

/// Run `m` by `perform` until transfer `id` completes.
fn by_perform(m: &mut Multi, id: TransferId, ev: &mut dyn MultiEvents<NoHost>) {
    for _ in 0..10 {
        m.perform(ev).unwrap();
        if m.state_of(id).is_completed() {
            return;
        }
    }
    panic!("the transfer did not complete");
}

/// lib758's sequence: a connection whose shutdown waits leaves its pool
/// for the multi's set, its socket kept registered and owned by the
/// connection, the transfer gone from it and the callback not called;
/// when its peer answers, the set closes it, and the callback hears
/// REMOVE as the multi's (C's internal handle), before the socket closes.
#[test]
fn a_closing_connection_owns_its_socket_until_the_set_closes_it() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    let id = m.add(closing(1), (), &mut ev).unwrap();
    by_events(&mut m, id, 1000, &mut ev);
    let t = Some(id.index());
    assert_eq!(
        ev.sockets(),
        [
            Call::Socket(t, 1000, SocketWhat::Out),
            Call::Socket(t, 1000, SocketWhat::In)
        ],
        "no REMOVE as the transfer leaves it"
    );
    assert_eq!(m.shutdowns.len(), 1, "the set holds it");
    assert_eq!(m.caches.pool.len(), 0, "out of the pool");
    let users: Vec<_> = m.sockets.users(SocketKey::new(1000)).collect();
    assert!(
        matches!(users[..], [SocketOwner::Conn(_)]),
        "owned by the connection: {users:?}"
    );
    assert_eq!(wire.closed(), [], "still open");
    // Waited on by `fdset` and `waitfds` as the set's.
    let mut waited = Vec::new();
    m.sockets(&mut NoEvents, |k, e| waited.push((k.get(), e)))
        .unwrap();
    assert_eq!(waited, [(1000, Events::IN)]);
    // Its peer answers: the set runs on the event, and closes it.
    m.remove(id, &mut ev).unwrap();
    wire.hang_up(1000);
    m.socket_action(SocketEvent::Socket(SocketKey::new(1000)), &mut ev)
        .unwrap();
    assert_eq!(
        ev.sockets()[2..],
        [Call::Socket(None, 1000, SocketWhat::Remove)]
    );
    assert_eq!(wire.closed(), [1000]);
    assert_eq!(m.shutdowns.len(), 0);
}

/// A connection is not shut down for a transfer that ended before its
/// time, as the server might take the end for a success: it is closed at
/// once, and never joins the set (`cpool_discard_conn`).
#[test]
fn an_aborted_transfer_s_connection_closes_at_once() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    // An answer that never comes: the transfer is taken out as it waits.
    let id = m.add(closing(3), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    m.socket_action(SocketEvent::Socket(SocketKey::new(1000)), &mut ev)
        .unwrap();
    assert!(!m.state_of(id).is_completed());
    assert_eq!(
        ev.sockets().last(),
        Some(&Call::Socket(Some(id.index()), 1000, SocketWhat::In)),
        "connected, and waiting"
    );
    m.remove(id, &mut ev).unwrap();
    assert_eq!(m.shutdowns.len(), 0, "never in the set");
    assert_eq!(wire.closed(), [1000]);
    assert_eq!(wire.open(), 0);
}

/// The set's deadline is the multi's own (C's EXPIRE_SHUTDOWN on its
/// internal handle): armed only when the set runs, at the time left of
/// its 2 s, counted from the first try as the pool let it go. A
/// connection joining makes the set run at once, so that an application
/// driving the multi by its events runs it (C marks its internal handle
/// dirty): the C build says a timeout of 0 then, and 2000 once the set
/// ran. The timer callback hears it, and the connection is closed once
/// its time is up.
#[test]
fn the_shutdown_deadline_is_the_multi_s_own_row() {
    let (mut m, wire, clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    let id = m.add(closing(1), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    let released = clock.now();
    assert_eq!(m.shutdowns.len(), 1);
    assert_eq!(m.timeout(), Some(Duration::ZERO), "run at once as it joins");
    assert_eq!(ev.timers().last(), Some(&TimerChange::Set(Duration::ZERO)));
    m.remove(id, &mut ev).unwrap();
    clock.advance(Duration::from_millis(500));
    ev.0.clear();
    m.perform(&mut ev).unwrap();
    assert_eq!(m.timeout(), Some(Duration::from_millis(1500)));
    assert_eq!(ev.timers(), [TimerChange::Set(Duration::from_millis(1500))]);
    // Its deadline wakes the set, as a transfer's timer wakes it.
    clock.advance(Duration::from_millis(1499));
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(wire.closed(), [], "1 ms left");
    assert_eq!(m.timeout(), Some(Duration::from_millis(1)));
    clock.advance(Duration::from_millis(1));
    assert_eq!(clock.now().since(released), Duration::from_secs(2));
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(wire.closed(), [1000], "out of time");
    assert_eq!(m.shutdowns.len(), 0);
}

/// A shutdown that finishes in a later pass closes its connection then;
/// `perform` drives the set each time it runs, before the transfers
/// (`Curl_cshutdn_perform` on the internal handle, whose row is first).
#[test]
fn perform_moves_each_shutdown_on() {
    let (mut m, wire, _clock) = lingering(Linger::Passes(2));
    let mut ev = Rec::default();
    let id = m.add(closing(1), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    // One pass waited as the pool let it go.
    assert_eq!(m.shutdowns.len(), 1);
    m.perform(&mut ev).unwrap();
    assert_eq!(wire.closed(), [], "one more to wait");
    m.perform(&mut ev).unwrap();
    assert_eq!(wire.closed(), [1000]);
    assert_eq!(m.shutdowns.len(), 0);
}

/// A connection shutting down counts toward the multi's limits as an open
/// one does; one that would pass a limit is closed to make room, the
/// oldest to the same host first, then any (`cpool_check_limits`), so the
/// new transfer has its connection without waiting, nor saying it waits.
/// Its socket is the multi's, though the new transfer's setup closes it.
#[test]
fn closing_connections_count_toward_the_limits() {
    for (host, total, port) in [(Some(1), None, 1), (None, Some(1), 2)] {
        let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
        let limits = m.conn_limits_mut();
        limits.max_host = host.and_then(NonZeroU32::new);
        limits.max_total = total.and_then(NonZeroU32::new);
        let mut ev = Rec::default();
        let a = m.add(closing(1), (), &mut ev).unwrap();
        by_events(&mut m, a, 1000, &mut ev);
        assert_eq!(m.shutdowns.len(), 1);
        m.remove(a, &mut ev).unwrap();
        ev.0.clear();
        let lines = Lines::default();
        let mut e = closing(port);
        e.options_mut().output.verbose = true;
        e.options_mut()
            .callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
            )
            .unwrap();
        let b = m.add(e, (), &mut ev).unwrap();
        m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
        assert_eq!(wire.closed(), [1000], "closed to make room");
        assert!(
            !matches!(m.state_of(b), state::TransferState::Pending),
            "not waiting"
        );
        // Nor did it wait on its way: the close left room, so no limit
        // was reached even for a moment.
        let lines = lines.0.lock().unwrap().clone();
        let refusal = match host {
            Some(_) => "No more connections allowed to host\n".to_owned(),
            None => "No connections available, total of 1 reached.\n".to_owned(),
        };
        assert!(!lines.contains(&refusal), "{lines:?}");
        let trying = format!("  Trying 127.0.0.1:{port}...\n");
        assert!(lines.contains(&trying), "{lines:?}");
        assert_eq!(m.shutdowns.len(), 0);
        assert_eq!(
            ev.sockets(),
            [
                Call::Socket(None, 1000, SocketWhat::Remove),
                Call::Socket(Some(b.index()), 1000, SocketWhat::Out),
            ]
        );
    }
}

/// A closing connection to another host does not count toward the limit
/// on one host, and stays.
#[test]
fn a_closing_connection_counts_only_toward_its_own_host() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let mut ev = Rec::default();
    let a = m.add(closing(1), (), &mut ev).unwrap();
    by_perform(&mut m, a, &mut ev);
    let b = m.add(closing(2), (), &mut ev).unwrap();
    m.perform(&mut ev).unwrap();
    assert_eq!(wire.closed(), [], "to another host");
    assert_eq!(m.shutdowns.len(), 1);
    assert!(
        !matches!(m.state_of(b), state::TransferState::Pending),
        "not waiting for room"
    );
}

/// With no limit set, the set keeps at most 128 (a quarter of the pool,
/// if more): past that, the oldest is closed for the newest
/// (`Curl_cshutdn_add`).
#[test]
fn a_full_set_closes_its_oldest() {
    let (mut m, wire, _clock) = served(Linger::UntilPeer, 129);
    let mut ev = NoEvents;
    let mut first = None;
    for n in 0..=128 {
        let id = m.add(closing(1), (), &mut ev).unwrap();
        for _ in 0..10 {
            m.perform(&mut ev).unwrap();
            if m.state_of(id).is_completed() {
                break;
            }
        }
        assert!(m.state_of(id).is_completed());
        m.remove(id, &mut ev).unwrap();
        if n == 0 {
            first = m.shutdowns.pollsets().next().map(|(s, _)| s.key().get());
        }
        let held = (n + 1).min(128);
        assert_eq!(m.shutdowns.len(), held, "after {n}");
    }
    assert_eq!(wire.closed(), [first.unwrap()], "the oldest went");
}

/// The multi's cleanup gives its connections one shutdown pass, then
/// closes them, those idle and those already shutting down, each through
/// the closer of the transfer that made it, though that transfer is gone
/// (`Curl_cpool_destroy`, `Curl_cshutdn_destroy`); the socket callback
/// hears of each as the multi's.
#[test]
fn cleanup_closes_every_connection_through_its_own_closer() {
    struct Told(Arc<Lock<Vec<crate::conn::io::RawSocket>>>);
    impl crate::handler::SocketCloser for Told {
        fn close(&self, socket: SocketKey) {
            self.0.lock().unwrap().push(socket.get());
        }
    }
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let told = Arc::new(Lock::new(Vec::new()));
    let mut ev = Rec::default();
    let mut e = closing(1);
    let closer = crate::handler::Handler::socket_closer(Told(told.clone())).unwrap();
    e.options_mut().sockets.make_mut().unwrap().close = Some(closer);
    let id = m.add(e, (), &mut ev).unwrap();
    by_events(&mut m, id, 1000, &mut ev);
    // Kept idle, this one, until the cleanup.
    let mut idle = closing(2);
    idle.options_mut().limits.reuse.forbid = false;
    let kept = m.add(idle, (), &mut ev).unwrap();
    by_events(&mut m, kept, 1001, &mut ev);
    let gone = m.remove(id, &mut ev).unwrap();
    drop(gone);
    m.remove(kept, &mut ev).unwrap();
    assert_eq!((m.shutdowns.len(), m.caches.pool.len()), (1, 1));
    ev.0.clear();
    m.close_connections(&mut ev);
    assert_eq!(*told.lock().unwrap(), [1000], "through the maker's closer");
    assert_eq!(wire.closed(), [1000, 1001]);
    assert_eq!(wire.open(), 0);
    // The idle one is told as it joins, then both as they close.
    assert_eq!(
        ev.sockets(),
        [
            Call::Socket(None, 1001, SocketWhat::In),
            Call::Socket(None, 1000, SocketWhat::Remove),
            Call::Socket(None, 1001, SocketWhat::Remove),
        ]
    );
    assert_eq!(ev.timers(), [], "the cleanup tells no timer");
}

/// A share's connection whose shutdown waits goes to the multi of the
/// transfer that let it go, as C's does (conncache.c:242): the share's
/// pool holds it no longer, and the multi's set owns it and its socket.
#[test]
fn a_share_s_closing_connection_joins_the_releasing_multi_s_set() {
    use crate::share::{Kind, Share};
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let share = Share::with_net(Box::new(wire.clone())).unwrap();
    share.keep(Kind::Connections).unwrap();
    let mut ev = Rec::default();
    let mut e = closing(1);
    e.set_share(Some(share.clone())).unwrap();
    let id = m.add(e, (), &mut ev).unwrap();
    by_events(&mut m, id, 1000, &mut ev);
    assert_eq!(share.pool().len(), 0, "out of the share's pool");
    assert_eq!(m.shutdowns.len(), 1, "in the multi's set");
    let users: Vec<_> = m.sockets.users(SocketKey::new(1000)).collect();
    assert!(matches!(users[..], [SocketOwner::Conn(_)]), "{users:?}");
    m.remove(id, &mut ev).unwrap();
    drop(share);
    assert_eq!(wire.closed(), [], "the share no longer has it");
    m.close_connections(&mut ev);
    assert_eq!(wire.closed(), [1000]);
}

/// An idle connection a pool evicts for room is discarded as any other:
/// a multi's joins the set when its shutdown waits, but a share's, which
/// no multi owns, is closed after its one try (`cpool_evict_conn`).
#[test]
fn an_evicted_connection_shuts_down_where_its_pool_lets_it() {
    use crate::share::{Kind, Share};
    for shared in [false, true] {
        let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
        m.conn_limits_mut().max_connects = NonZeroU32::new(1);
        let share = Share::with_net(Box::new(wire.clone())).unwrap();
        share.keep(Kind::Connections).unwrap();
        let mut ev = Rec::default();
        for (port, fd) in [(1, 1000), (2, 1001)] {
            let mut e = closing(port);
            e.options_mut().limits.reuse.forbid = false;
            if shared {
                e.set_share(Some(share.clone())).unwrap();
            }
            let id = m.add(e, (), &mut ev).unwrap();
            by_events(&mut m, id, fd, &mut ev);
            m.remove(id, &mut ev).unwrap();
        }
        if shared {
            assert_eq!(wire.closed(), [1000], "closed by the share's pool");
            assert_eq!(m.shutdowns.len(), 0);
        } else {
            assert_eq!(wire.closed(), [], "shutting down in the set");
            assert_eq!(m.shutdowns.len(), 1);
        }
    }
}

/// An idle connection closed to make room is said on the multi's
/// internal trace with the limit it goes for, then that it shuts down, as
/// C's `cpool_check_limits` says both on its internal handle: the C build
/// says the total's of `--parallel` transfers under `max_total_conns` 1
/// (pytest test_02_34).
#[test]
fn an_idle_connection_closed_for_room_says_the_limit() {
    use crate::components::{Component, Components, Level};
    let said = |host: bool, urls: [&str; 2]| {
        let (mut m, _wire, _clock) = lingering(Linger::UntilPeer);
        let one = NonZeroU32::new(1);
        match host {
            true => m.conn_limits_mut().max_host = one,
            false => m.conn_limits_mut().max_total = one,
        }
        let components = Components::new().unwrap();
        components.set(Component::Multi, Level::Info);
        let written = Written::default();
        m.trace_internally_to(
            components,
            crate::handler::Handler::text(written.clone()).unwrap(),
        );
        let mut ev = Rec::default();
        for (url, v4) in urls.into_iter().zip([true, false]) {
            let mut e = closing(1);
            let o = e.options_mut();
            o.set_url(Some(url.as_bytes())).unwrap();
            o.limits.reuse.forbid = false;
            // The second takes no connection the first left.
            o.limits.reuse.fresh = !v4;
            let id = m.add(e, (), &mut ev).unwrap();
            by_perform(&mut m, id, &mut ev);
            m.remove(id, &mut ev).unwrap();
        }
        let lines = written.lines();
        let i = lines.iter().position(|l| l.contains("Shutting down"));
        let i = i.unwrap_or_else(|| panic!("{lines:#?}"));
        lines[i..i + 3].to_vec()
    };
    let shut = [
        "* shutting down connection #0",
        "* [MULTI] shutdown start on connection",
    ];
    let two = ["http://127.0.0.1:1/", "http://127.0.0.1:2/"];
    let total =
        "* [MULTI] Shutting down idle connection #0 to '127.0.0.1:1' due to total limit of 1";
    assert_eq!(said(false, two), [total, shut[0], shut[1]]);
    let same = ["http://127.0.0.1:1/", "http://127.0.0.1:1/"];
    let host =
        "* [MULTI] Shutting down connection #0 to '127.0.0.1:1' due to destination limit of 1";
    assert_eq!(said(true, same), [host, shut[0], shut[1]]);
}

/// Making room under a host's limit closes the oldest closing connection
/// to that host, not an older one to another (`Curl_cshutdn_close_oldest`
/// with the destination).
#[test]
fn room_for_a_host_closes_that_host_s_closing_connection() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let mut ev = Rec::default();
    for (port, fd) in [(1, 1000), (2, 1001)] {
        let id = m.add(closing(port), (), &mut ev).unwrap();
        by_events(&mut m, id, fd, &mut ev);
        m.remove(id, &mut ev).unwrap();
    }
    assert_eq!(m.shutdowns.len(), 2);
    let b = m.add(closing(2), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(wire.closed(), [1001], "the one to port 2");
    assert_eq!(m.shutdowns.len(), 1, "the one to port 1 stays");
    assert!(!matches!(m.state_of(b), state::TransferState::Pending));
}

/// A multi over a server at port 4 holding `talk`, and the fake TLS
/// library a handle speaks to it with.
fn over_tls(talk: &Conversation) -> (Multi, Wire, &'static crate::tls::fake::FakeTls) {
    over_tls_at(talk, ManualClock::new().unwrap())
}

/// `over_tls`, its time `clock`'s.
fn over_tls_at(
    talk: &Conversation,
    clock: ManualClock,
) -> (Multi, Wire, &'static crate::tls::fake::FakeTls) {
    let at = SocketAddr::from(([127, 0, 0, 1], 4));
    let fake = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let wire = Wire(Arc::new(Lock::new(Wired {
        net: fake,
        closed: Vec::new(),
        close_takes: None,
    })));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(wire.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let backend = Box::leak(Box::new(crate::tls::fake::FakeTls::new().unwrap()));
    (Multi::with_env(env).unwrap(), wire, backend)
}

/// An HTTPS transfer to port 4 by the TLS library `tls`, whose
/// connection is closed once it is done.
fn closing_tls(tls: &'static crate::tls::fake::FakeTls) -> Box<Easy> {
    let libraries = crate::libraries::SharedLibraries::new(crate::libraries::Libraries {
        tls: Some(crate::libraries::Library::Static(tls)),
        ..crate::libraries::Libraries::NONE
    })
    .unwrap();
    let mut e = Easy::new();
    e.set_libraries(libraries);
    e.options_mut()
        .set_url(Some(b"https://127.0.0.1:4/"))
        .unwrap();
    e.options_mut().limits.reuse.forbid = true;
    Box::new(e)
}

/// The server's side of an HTTPS exchange that ends in its goodbye.
fn tls_talk() -> Conversation {
    use crate::tls::fake::{CLOSE, WELCOME, records};
    Conversation::replies(&[WELCOME, &records(OK).unwrap(), CLOSE], false)
}

/// A TLS connection closed after its transfer says goodbye first, and
/// is closed as soon as its peer says it back: here at once, in the
/// pool's one try, so it never joins the set.
#[test]
fn a_tls_connection_says_goodbye_as_it_closes() {
    let talk = tls_talk();
    let (mut m, wire, tls) = over_tls(&talk);
    let mut ev = Rec::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    assert!(talk.received().ends_with(crate::tls::fake::CLOSE));
    assert_eq!((tls.log().closes_sent, tls.log().closes_heard), (1, 1));
    assert_eq!(m.shutdowns.len(), 0);
    assert_eq!(wire.closed(), [1000]);
}

/// A goodbye that read all one call reads, more held inside the library,
/// is moved on in the next pass at once: no poll of the socket, which has
/// nothing, says there is more. C's over mbedTLS and Rustls waits for
/// nothing there, until its time is out (DIVERGENCE.md).
#[test]
fn a_tls_goodbye_reads_on_what_its_library_holds() {
    use crate::tls::fake::{FakeTls, WELCOME, records};
    // The peer says nothing more: what the library holds is all there is.
    let talk = Conversation::replies(&[WELCOME, &records(OK).unwrap()], false);
    let (mut m, wire, _) = over_tls(&talk);
    let tls: &'static FakeTls = Box::leak(Box::new(FakeTls::holding(3).unwrap()));
    let mut ev = Rec::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    // The pass that closed it read once.
    for left in [2, 1, 0] {
        assert_eq!(m.shutdowns.len(), 1, "{left} calls of data left");
        assert_eq!(m.timeout(), Some(Duration::ZERO), "{left} calls left");
        m.perform(&mut ev).unwrap();
    }
    assert_eq!(m.shutdowns.len(), 0);
    assert_eq!(wire.closed(), [1000]);
}

/// A peer that never stops sending holds up nothing but its own
/// connection's close, and that no longer than a shutdown may take: each
/// pass reads for one call and returns.
#[test]
fn a_peer_sending_without_end_keeps_a_goodbye_its_time_only() {
    use crate::tls::fake::{FakeTls, WELCOME, records};
    let talk = Conversation::replies(&[WELCOME, &records(OK).unwrap()], false);
    let clock = ManualClock::new().unwrap();
    let (mut m, wire, _) = over_tls_at(&talk, clock.clone());
    let tls: &'static FakeTls = Box::leak(Box::new(FakeTls::holding(u32::MAX).unwrap()));
    let mut ev = Rec::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    clock.advance(Duration::from_millis(1999));
    for _ in 0..50 {
        m.perform(&mut ev).unwrap();
    }
    assert_eq!(m.shutdowns.len(), 1, "within its time");
    clock.advance(Duration::from_millis(2));
    m.perform(&mut ev).unwrap();
    assert_eq!(m.shutdowns.len(), 0, "out of time");
    assert_eq!(wire.closed(), [1000]);
}

/// A goodbye the peer has not said back yet waits in the multi's set,
/// reading for it, until the peer says it.
#[test]
fn a_tls_goodbye_waits_in_the_set_for_the_peer_s() {
    let talk = tls_talk().held();
    talk.allow(2);
    let (mut m, wire, tls) = over_tls(&talk);
    let mut ev = Rec::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    assert_eq!((tls.log().closes_sent, tls.log().closes_heard), (1, 0));
    assert_eq!(m.shutdowns.len(), 1);
    let mut waited = Vec::new();
    m.sockets(&mut NoEvents, |k, e| waited.push((k.get(), e)))
        .unwrap();
    assert_eq!(waited, [(1000, Events::IN)]);
    assert_eq!(wire.closed(), []);
    talk.allow(3);
    m.perform(&mut ev).unwrap();
    assert_eq!(tls.log().closes_heard, 1);
    assert_eq!(m.shutdowns.len(), 0);
    assert_eq!(wire.closed(), [1000]);
}

/// The text written to it.
#[derive(Clone, Default)]
struct Written(Arc<Lock<Vec<u8>>>);

impl crate::handler::TextSink for Written {
    fn write(&self, text: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(text);
    }
}

/// The transfer's text goes among the internal trace's.
impl crate::handler::DebugHandler for Written {
    fn debug(
        &self,
        _: &mut crate::multi::TransferCx<'_>,
        kind: crate::handler::DebugKind,
        data: &[u8],
    ) {
        if kind == crate::handler::DebugKind::Text {
            self.0.lock().unwrap().extend_from_slice(data);
        }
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

/// The multi's internal trace, on as C's debug build makes its internal
/// handle verbose under `CURL_DEBUG`, says the shutdown as C's does: a
/// goodbye left waiting for the peer's joins the set; each perform and
/// each pass of the set is said, and each pollset asked for; once the
/// peer says it back, the connection closes, its socket goes and a
/// transfer waiting for room may look (pytest test_19_04's lines, the
/// TLS library's own apart).
#[test]
fn the_internal_trace_says_a_shutdown_as_c_does() {
    use crate::components::{Component, Components, Level};
    let talk = tls_talk().held();
    talk.allow(2);
    let (mut m, _wire, tls) = over_tls(&talk);
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    components.set(Component::Ssl, Level::Info);
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut ev = Rec::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    // Its pollset asked for, as `curl_multi_fdset` asks.
    m.sockets(&mut ev, |_, _| ()).unwrap();
    talk.allow(3);
    m.perform(&mut ev).unwrap();
    assert_eq!(m.shutdowns.len(), 0);
    assert_eq!(
        written.lines(),
        [
            "* [MULTI] multi_perform(running=1)",
            "* [MULTI] multi_perform(running=1)",
            "* [MULTI] shutdown start on connection",
            "* [SSL] cf_shutdown -> 0, done=0",
            "* [SSL] shut down not done yet",
            "* [MULTI] [SHUTDOWN] shutdown, done=0",
            "* [MULTI] [SHUTDOWN] added #0 to shutdowns, now 1 conns in shutdown",
            // Its chain asked as the socket callback is told of it.
            "* [SSL] adjust_pollset, POLLIN fd=1000",
            // The pollsets, the internal handle's first, then each
            // closing chain's.
            "* [MULTI] pollset[], timeouts=0, paused 0/0 (r/w)",
            "* [SSL] adjust_pollset, POLLIN fd=1000",
            "* [MULTI] multi_perform(running=0)",
            "* [MULTI] [SHUTDOWN] perform on 1 connections",
            "* [SSL] cf_shutdown -> 0, done=1",
            "* [SSL] shut down successfully",
            "* [MULTI] [SHUTDOWN] shutdown, done=1",
            "* [MULTI] [SHUTDOWN] closing connection #0",
            "* [MULTI] Curl_multi_will_close fd=1000",
            "* [MULTI] [SHUTDOWN] trigger multi connchanged",
        ]
    );
}

/// An idle connection found dead by a transfer looking for one is said so,
/// and said to shut down, before anything of its close is (`url_match_conn`
/// before `Curl_conn_terminate`), as C's trace has it (pytest's
/// test_17_02).
#[test]
fn a_dead_connection_closes_once_it_is_said_dead() {
    use crate::components::{Component, Components, Level};
    use crate::conn::io::{FakeNet, Peer, SocketKey};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 4));
    let net = Arc::new(Lock::new(
        FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts),
    ));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(crate::conn::io::SharedNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    for _ in 0..2 {
        let mut e = Easy::new();
        let o = e.options_mut();
        o.set_url(Some(b"tcp://127.0.0.1:4/")).unwrap();
        o.output.verbose = true;
        let debug = crate::handler::Handler::debug(written.clone()).unwrap();
        o.callbacks.rare.set(|r| &mut r.debug, Some(debug)).unwrap();
        m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(m.info_read().map(|msg| msg.result), Some(Ok(())));
        net.lock().unwrap().hang_up(SocketKey::new(1000));
    }
    let lines = written.lines();
    let at = |what: &str| {
        let found = lines.iter().position(|l| l.contains(what));
        found.unwrap_or_else(|| panic!("no {what}: {lines:#?}"))
    };
    let dead = at("Connection 0 seems to be dead, terminating");
    assert_eq!(lines[dead + 1], "shutting down connection #0");
    assert_eq!(at("shutdown start on connection"), dead + 2, "{lines:#?}");
    assert!(at("Curl_multi_will_close fd=1000") > dead, "{lines:#?}");
}

/// A handle's own multi driven by events keeps its callbacks as it
/// goes: a connection still closing then is closed in its cleanup, and
/// the callback says its socket's REMOVE on the internal trace, as C's
/// `curl_easy_perform_ev` says it on the internal handle (test_19_05);
/// the cleanup is said as C's `curl_multi_cleanup` says it, once.
#[test]
fn a_handle_s_own_multi_says_its_cleanup_s_removes() {
    use crate::components::{Component, Components, Level};
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let id = m.add(closing(1), (), &mut NoEvents).unwrap();
    let mut table = super::EventTable::default();
    assert_eq!(
        super::drive_by_events_with(&mut m, id, &mut table),
        Ok(Ok(()))
    );
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(m.shutdowns.len(), 1, "still closing");
    drop(crate::easy::Own {
        multi: m,
        events: Some(table),
    });
    assert_eq!(wire.closed(), [1000]);
    let lines = written.lines();
    let from = lines
        .iter()
        .position(|l| l.contains("[CPOOL]"))
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(
        lines[from..],
        [
            "* [MULTI] [CPOOL] destroy, 0 connections",
            "* [MULTI] [SHUTDOWN] destroy, 1 connections, timeout=0ms",
            "* [MULTI] [SHUTDOWN] shutdown all",
            "* [MULTI] [SHUTDOWN] perform on 1 connections",
            "* [MULTI] [SHUTDOWN] shutdown, done=0",
            "* [MULTI] [SHUTDOWN] shutdown finished, best effort done",
            "* [MULTI] [SHUTDOWN] force closing connection #0",
            "* [MULTI] Curl_multi_will_close fd=1000",
            "* socket cb: socket 1000 REMOVED",
            "* [MULTI] [SHUTDOWN] trigger multi connchanged",
            "* [MULTI] multi_cleanup, closing admin handle, done",
        ],
        "{lines:#?}"
    );
    assert_eq!(
        lines[..2],
        [
            "* call curl_multi_socket_action(socket 1000)",
            "* call curl_multi_socket_action(socket 1000)",
        ]
    );
}

/// Asked to, a multi traces its internal handle's work (as C's debug
/// build does under `CURL_DEBUG`), to standard error.
/// On the internal trace the socket's sends and receives are said under
/// its layer's shutdown, and its close, as C's internal handle says them.
#[test]
fn the_internal_trace_says_the_socket_under_a_shutdown() {
    use crate::components::{Component, Components, Level};
    let talk = tls_talk().held();
    talk.allow(2);
    let (mut m, _wire, tls) = over_tls(&talk);
    let components = Components::new().unwrap();
    components.set(Component::Ssl, Level::Info);
    components.set(Component::Tcp, Level::Info);
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut ev = Rec::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    talk.allow(3);
    m.perform(&mut ev).unwrap();
    let lines = written.lines();
    let at = |what: &str| {
        lines
            .iter()
            .position(|l| l.starts_with(what))
            .unwrap_or_else(|| panic!("no {what}: {lines:?}"))
    };
    assert!(
        at("* [TCP] send(len=") < at("* [SSL] cf_shutdown"),
        "{lines:?}"
    );
    assert!(
        at("* [SSL] shut down successfully") < at("* [TCP] destroy"),
        "{lines:?}"
    );
    assert!(
        at("* [TCP] destroy") < at("* [TCP] cf_socket_close, fd="),
        "{lines:?}"
    );
}

/// A connection checked as it is reused says what its socket answered on
/// the internal trace (`cf_socket_conn_is_alive`, on C's internal handle),
/// and on no transfer's.
#[test]
fn a_reuse_check_says_what_the_socket_answered() {
    use crate::components::{Component, Components, Level};
    let talk = Conversation::replies(&[OK, OK], false);
    let (mut m, _wire, _tls) = over_tls(&talk);
    let components = Components::new().unwrap();
    components.set(Component::Tcp, Level::Info);
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut ev = Rec::default();
    for _ in 0..2 {
        let mut e = Box::new(Easy::new());
        e.options_mut()
            .set_url(Some(b"http://127.0.0.1:4/"))
            .unwrap();
        let id = m.add(e, (), &mut ev).unwrap();
        by_perform(&mut m, id, &mut ev);
    }
    let alive = "* [TCP] is_alive: poll timeout, assume alive";
    assert!(
        written.lines().iter().any(|l| l == alive),
        "{:?}",
        written.lines()
    );
}

/// The reuse check says what the socket answered as C's
/// `cf_socket_conn_is_alive` says it: input pending on a connection the
/// peer closed looks alive, a reset is an error and dead; neither
/// connection is reused.
#[test]
fn a_reuse_check_says_input_and_a_reset_apart() {
    use crate::components::{Component, Components, Level};
    for (first, line) in [
        (
            Conversation::replies(&[OK], true),
            "* [TCP] is_alive: valid events, looks alive",
        ),
        (
            Conversation::replies(&[OK], false).resetting_polled(),
            "* [TCP] is_alive: err/hup/etc events, assume dead",
        ),
    ] {
        let clock = ManualClock::new().unwrap();
        let at = SocketAddr::from(([127, 0, 0, 1], 4));
        let second = Conversation::replies(&[OK], false);
        let fake = FakeNet::new(clock.clone())
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, first.clone())
            .with_conversation(at, second.clone());
        let env = Env {
            clock: Box::new(clock),
            net: Box::new(fake),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m: Multi = Multi::with_env(env).unwrap();
        let components = Components::new().unwrap();
        components.set(Component::Tcp, Level::Info);
        let written = Written::default();
        m.trace_internally_to(
            components,
            crate::handler::Handler::text(written.clone()).unwrap(),
        );
        let mut ev = Rec::default();
        for _ in 0..2 {
            let mut e = Box::new(Easy::new());
            e.options_mut()
                .set_url(Some(b"http://127.0.0.1:4/"))
                .unwrap();
            let id = m.add(e, (), &mut ev).unwrap();
            by_perform(&mut m, id, &mut ev);
        }
        let lines = written.lines();
        assert!(lines.iter().any(|l| l == line), "{lines:?}");
        assert!(
            !lines.iter().any(|l| l.contains("poll timeout")),
            "{lines:?}"
        );
        assert!(!second.received().is_empty(), "a new connection made");
    }
}

#[test]
fn a_multi_traces_internally_when_asked() {
    let (mut m, _wire, _clock) = lingering(Linger::UntilPeer);
    assert!(m.shutdowns.internal().is_none());
    m.trace_internally(crate::components::Components::new().unwrap());
    assert!(m.shutdowns.internal().is_some());
}

/// Work done for no transfer is verbose only while the internal trace is
/// on, and says its `infof` lines there, as C's internal handle does.
#[test]
fn work_for_no_transfer_is_said_only_on_the_internal_trace() {
    use crate::conn::layer::LayerCalls as _;
    use crate::time::Clock;
    let now = ManualClock::new().unwrap().now();
    let mut silent = crate::trace::InternalCx {
        now,
        trace: None,
        room: None,
    };
    assert!(!silent.verbose());
    silent.info(format_args!("lost"));
    let written = Written::default();
    let components = crate::components::Components::new().unwrap();
    components.set(
        crate::components::Component::Http3,
        crate::components::Level::Info,
    );
    let trace = crate::trace::Internal::to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut said = crate::trace::InternalCx {
        now,
        trace: Some(&trace),
        room: None,
    };
    assert!(said.verbose());
    said.info(format_args!("said"));
    said.info_with(&[b"said ", b"in parts"]);
    said.of_with(
        crate::components::Component::Http3,
        &[b"a component's ", b"parts"],
    );
    assert_eq!(
        written.lines(),
        [
            "* said",
            "* said in parts",
            "* [HTTP/3] a component's parts"
        ]
    );
}

/// What a transfer's debug handler reached as it heard one of the socket
/// callback's lines, outside the transfer's step.
#[derive(Clone, Copy, Debug)]
struct Reach {
    /// Its options, to change.
    options: bool,
    /// Its URL, as its options give it.
    url: bool,
    /// Its TLS library's objects.
    native: bool,
    /// It could pause it.
    paused: bool,
}

/// What a transfer's debug handler reaches as it hears the socket
/// callback's lines.
#[derive(Clone, Default)]
struct Reached(Arc<Lock<Vec<Reach>>>);

impl crate::handler::DebugHandler for Reached {
    fn debug(&self, cx: &mut TransferCx<'_>, kind: crate::handler::DebugKind, data: &[u8]) {
        if kind == crate::handler::DebugKind::Text && data.starts_with(b"socket cb:") {
            let me = cx.me();
            let reach = Reach {
                options: cx.options_mut(me).is_some(),
                url: cx.options(me).and_then(crate::options::Options::url)
                    == Some(&b"https://127.0.0.1:4/"[..]),
                native: cx.tls_native(me).is_some(),
                paused: cx.pause(me, crate::deliver::PauseRequest::SEND).is_ok(),
            };
            self.0.lock().unwrap().push(reach);
        }
    }
}

/// A transfer's handlers, called as the event drive's socket callback
/// traces on it, reach its options, to change or to read, and, once its
/// handshake is under way, its TLS library's objects (ALPN off, so that
/// no HTTPS connect filter heads the setup), but cannot pause it, as only
/// its step may.
#[test]
fn a_handler_hearing_the_socket_callback_reaches_its_transfer() {
    // Answered late, so it waits to read with its session up.
    let talk = tls_talk().late_replies();
    let (mut m, _wire, tls) = over_tls(&talk);
    let mut e = closing_tls(tls);
    e.options_mut().tls.options.make_mut().unwrap().alpn = false;
    let reached = Reached::default();
    e.options_mut().output.verbose = true;
    e.options_mut()
        .callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(reached.clone()).unwrap()),
        )
        .unwrap();
    let id = m.add(e, (), &mut NoEvents).unwrap();
    assert_eq!(super::drive_by_events(&mut m, id), Ok(Ok(())));
    let reached = reached.0.lock().unwrap().clone();
    assert!(!reached.is_empty());
    assert!(
        reached.iter().all(|r| r.options && r.url && !r.paused),
        "{reached:?}"
    );
    assert!(reached.iter().any(|r| r.native), "{reached:?}");
}

/// A multi with no internal trace says nothing of a shutdown, its
/// transfer's own lines apart.
#[test]
fn a_multi_without_its_internal_trace_says_no_shutdown() {
    let talk = tls_talk();
    let (mut m, _wire, tls) = over_tls(&talk);
    let mut ev = Rec::default();
    let mut e = closing_tls(tls);
    let written = Written::default();
    e.options_mut().output.verbose = true;
    e.options_mut().callbacks.stderr =
        Some(crate::handler::Handler::text(written.clone()).unwrap());
    let id = m.add(e, (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    let lines = written.lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("shutting down connection #0")),
        "{lines:#?}"
    );
    assert!(!lines.iter().any(|l| l.contains("SHUTDOWN")), "{lines:#?}");
}

/// A transfer taken out before its end says no goodbye: its connection
/// is closed at once (`cpool_discard_conn`), so the server cannot take
/// the end for a complete one.
#[test]
fn an_aborted_tls_transfer_says_no_goodbye() {
    use crate::tls::fake::WELCOME;
    let talk = Conversation::replies(&[WELCOME], false);
    let (mut m, wire, tls) = over_tls(&talk);
    let mut ev = Rec::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    for _ in 0..5 {
        m.perform(&mut ev).unwrap();
    }
    assert!(!m.state_of(id).is_completed());
    assert_eq!(tls.log().handshakes, 1, "its TLS up, its answer awaited");
    m.remove(id, &mut ev).unwrap();
    assert_eq!(tls.log().closes_sent, 0);
    assert!(!talk.received().ends_with(crate::tls::fake::CLOSE));
    assert_eq!(m.shutdowns.len(), 0);
    assert_eq!(wire.closed(), [1000]);
}

/// Room under a limit closes only as many closing connections as the new
/// one needs, the oldest first (`cpool_check_limits`: those over
/// `live + shutdowns - max + 1`): three shutting down under a limit of
/// three, on one host or in all, lose one to a fourth transfer. Under the
/// limit, each joined with none closed.
#[test]
fn room_closes_only_as_many_closing_connections_as_it_needs() {
    for (host, total) in [(Some(3), None), (None, Some(3))] {
        let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
        let limits = m.conn_limits_mut();
        limits.max_host = host.and_then(NonZeroU32::new);
        limits.max_total = total.and_then(NonZeroU32::new);
        let mut ev = Rec::default();
        for fd in 1000..1003 {
            let id = m.add(closing(1), (), &mut ev).unwrap();
            by_events(&mut m, id, fd, &mut ev);
            m.remove(id, &mut ev).unwrap();
        }
        assert_eq!(wire.closed(), [], "each had room");
        assert_eq!(m.shutdowns.len(), 3);
        let id = m.add(closing(1), (), &mut ev).unwrap();
        m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
        assert_eq!(wire.closed(), [1000], "the oldest alone");
        assert_eq!(m.shutdowns.len(), 2);
        assert!(!matches!(m.state_of(id), state::TransferState::Pending));
    }
}

/// Past a limit that the busy connections alone reach, every closing
/// connection goes, though fewer than the count over it, and the new
/// transfer still waits (`cpool_check_limits`).
#[test]
fn busy_connections_past_the_limit_close_every_closing_one() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    let a = m.add(closing(1), (), &mut ev).unwrap();
    by_events(&mut m, a, 1000, &mut ev);
    m.remove(a, &mut ev).unwrap();
    let busy = m.add(closing(3), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(m.shutdowns.len(), 1);
    m.conn_limits_mut().max_total = NonZeroU32::new(1);
    let waiting = m.add(closing(2), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(wire.closed(), [1000]);
    assert_eq!(m.shutdowns.len(), 0);
    // Its close lets the new one look again, to find the limit still
    // reached.
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert!(matches!(m.state_of(waiting), state::TransferState::Pending));
    assert!(!m.state_of(busy).is_completed());
}

/// The set's deadline is the least time left of its connections
/// (`cshutdn_perform`), each counted in whole milliseconds since its
/// connection was made, as C's `start_ms` is: of three released at 1.0,
/// 1.2 and 1.4 ms, made at 0, 0.5 and 1.3 ms, the middle one has spent a
/// millisecond by 1.5 ms, the others none.
#[test]
fn the_set_s_deadline_is_its_least_time_left() {
    let (mut m, _wire, clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    let at = |clock: &ManualClock, us: u64, start: Instant| {
        clock.advance(start.after(Duration::from_micros(us)).since(clock.now()));
    };
    let start = clock.now();
    let a = m.add(closing(1), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    at(&clock, 500, start);
    let b = m.add(closing(2), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    at(&clock, 1000, start);
    by_events(&mut m, a, 1000, &mut ev);
    at(&clock, 1200, start);
    by_events(&mut m, b, 1001, &mut ev);
    at(&clock, 1300, start);
    let c = m.add(closing(1), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    at(&clock, 1400, start);
    by_events(&mut m, c, 1002, &mut ev);
    assert_eq!(m.shutdowns.len(), 3);
    at(&clock, 1500, start);
    m.perform(&mut ev).unwrap();
    assert_eq!(m.timeout(), Some(Duration::from_millis(1999)));
}

/// The multi's socket callback, refusing to watch the socket `fd` for the
/// multi itself.
struct Refusing {
    rec: Rec,
    fd: crate::conn::io::RawSocket,
}

impl MultiEvents<NoHost> for Refusing {
    fn on_socket(&mut self) -> Option<&mut dyn OnSocket<NoHost>> {
        Some(self)
    }
}

impl OnSocket<NoHost> for Refusing {
    fn socket(
        &mut self,
        cx: &mut EventCx<'_, NoHost>,
        who: SocketFor,
        s: SocketKey,
        what: SocketWhat,
        p: Option<()>,
    ) -> Result<(), Abort> {
        let multi = matches!(who, SocketFor::Multi);
        self.rec.socket(cx, who, s, what, p)?;
        if multi && s.get() == self.fd && what != SocketWhat::Remove {
            return Err(Abort);
        }
        Ok(())
    }
}

/// A connection the socket callback refuses to watch as it joins the set
/// is closed at once, and only that one (`Curl_cshutdn_add`, "update
/// events failed"): the idle one joining at the cleanup goes before the
/// one already shutting down, which the cleanup closes after its pass.
#[test]
fn a_connection_the_callback_refuses_is_closed_alone() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let mut ev = Refusing {
        rec: Rec::default(),
        fd: 1001,
    };
    let a = m.add(closing(1), (), &mut ev).unwrap();
    by_events(&mut m, a, 1000, &mut ev);
    let mut idle = closing(2);
    idle.options_mut().limits.reuse.forbid = false;
    let b = m.add(idle, (), &mut ev).unwrap();
    by_events(&mut m, b, 1001, &mut ev);
    m.remove(a, &mut ev).unwrap();
    m.remove(b, &mut ev).unwrap();
    assert_eq!((m.shutdowns.len(), m.caches.pool.len()), (1, 1));
    m.close_connections(&mut ev);
    assert!(
        ev.rec
            .sockets()
            .contains(&Call::Socket(None, 1001, SocketWhat::In)),
        "asked to watch it"
    );
    assert_eq!(wire.closed(), [1001, 1000]);
}

/// An event on a closing connection's socket runs the set once: what is
/// still shutting down then waits for the set's deadline, not at once.
#[test]
fn an_event_runs_the_set_once() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    let id = m.add(closing(1), (), &mut ev).unwrap();
    by_events(&mut m, id, 1000, &mut ev);
    m.remove(id, &mut ev).unwrap();
    m.socket_action(SocketEvent::Socket(SocketKey::new(1000)), &mut ev)
        .unwrap();
    assert_eq!(wire.closed(), [], "its peer said nothing");
    assert_eq!(m.timeout(), Some(Duration::from_secs(2)));
}

/// The trace lines of a transfer, as its debug callback has them.
#[derive(Clone, Default)]
struct Lines(Arc<Lock<Vec<String>>>);

impl crate::handler::DebugHandler for Lines {
    fn debug(&self, _: &mut TransferCx<'_>, kind: crate::handler::DebugKind, data: &[u8]) {
        if kind == crate::handler::DebugKind::Text {
            let line = String::from_utf8_lossy(data).into_owned();
            self.0.lock().unwrap().push(line);
        }
    }
}

/// A closing connection that closes lets a transfer waiting for room try
/// again (`Curl_cshutdn_terminate` calling `Curl_multi_connchanged`), as
/// its limit may no longer hold: one waiting on a busy host looks again,
/// and waits again, when a connection to another host closes.
#[test]
fn a_closed_connection_lets_a_waiting_transfer_look_again() {
    let (mut m, wire, _clock) = lingering(Linger::UntilPeer);
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let mut ev = Rec::default();
    let a = m.add(closing(1), (), &mut ev).unwrap();
    by_events(&mut m, a, 1000, &mut ev);
    m.remove(a, &mut ev).unwrap();
    // A transfer to the host that never answers, and one waiting for it.
    let busy = m.add(closing(3), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    let lines = Lines::default();
    let mut e = closing(3);
    e.options_mut().output.verbose = true;
    e.options_mut()
        .callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let waiting = m.add(e, (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert!(matches!(m.state_of(waiting), state::TransferState::Pending));
    let refused = "No more connections allowed to host\n";
    let refusals = |lines: &Lines| {
        lines
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|l| *l == refused)
            .count()
    };
    assert_eq!(refusals(&lines), 1);
    wire.hang_up(1000);
    m.socket_action(SocketEvent::Socket(SocketKey::new(1000)), &mut ev)
        .unwrap();
    assert_eq!(wire.closed(), [1000]);
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(refusals(&lines), 2, "{:?}", lines.0.lock().unwrap());
    assert!(!m.state_of(busy).is_completed());
}

/// Running the set takes time, as running a transfer does: the timers
/// that came due meanwhile run in the same call (`multi_socket`, its
/// internal handle counted among those run). A transfer whose time runs
/// out as a closing connection closes is done by the call's end.
#[test]
fn the_set_s_run_counts_as_a_run() {
    let (mut m, wire, clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    let a = m.add(closing(1), (), &mut ev).unwrap();
    by_events(&mut m, a, 1000, &mut ev);
    m.remove(a, &mut ev).unwrap();
    let mut e = closing(3);
    e.options_mut().limits.total = crate::time::TimeLimit::from_millis(50);
    let late = m.add(e, (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert!(!m.state_of(late).is_completed());
    wire.slow_closes(&clock, Duration::from_millis(100));
    wire.hang_up(1000);
    m.socket_action(SocketEvent::Socket(SocketKey::new(1000)), &mut ev)
        .unwrap();
    assert_eq!(wire.closed()[0], 1000);
    assert!(m.state_of(late).is_completed(), "run in the same call");
    let done: Vec<_> = std::iter::from_fn(|| m.info_read().map(|msg| msg.result)).collect();
    assert_eq!(done, [Err(ErrorKind::OperationTimedout)]);
}

/// A search of a share's pool may close each of the multi's closing
/// connections under the share's lock: room to hold every one of their
/// sockets until the lock is let go is made first, more than a lease
/// given back closes. Eight shutting down are all closed for a transfer
/// under a total limit of one.
#[test]
fn a_share_s_search_holds_every_closing_socket_it_closes() {
    use crate::share::{Kind, Share};
    let (mut m, wire, _clock) = served(Linger::UntilPeer, 9);
    let share = Share::with_net(Box::new(wire.clone())).unwrap();
    share.keep(Kind::Connections).unwrap();
    let mut ev = Rec::default();
    for fd in 1000..1008 {
        let mut e = closing(1);
        e.set_share(Some(share.clone())).unwrap();
        let id = m.add(e, (), &mut ev).unwrap();
        by_events(&mut m, id, fd, &mut ev);
        m.remove(id, &mut ev).unwrap();
    }
    assert_eq!(m.shutdowns.len(), 8);
    m.conn_limits_mut().max_total = NonZeroU32::new(1);
    let mut e = closing(1);
    e.set_share(Some(share.clone())).unwrap();
    let id = m.add(e, (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(wire.closed(), (1000..1008).collect::<Vec<_>>());
    assert_eq!(m.shutdowns.len(), 0);
    assert!(!matches!(m.state_of(id), state::TransferState::Pending));
}

/// The debug build's cleanup lets its connections shut down for as long
/// as `CURL_GRACEFUL_SHUTDOWN` says (`Curl_cshutdn_destroy`), in waits of
/// at most a second (`cshutdn_wait`), and not at all with none shutting
/// down; read in a child of this binary given it, as the environment is
/// the whole process's. C reads `1500ms` as 1500.
#[cfg(feature = "debug-hooks")]
#[test]
fn the_debug_build_s_cleanup_waits_as_told() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "multi::shutdown_tests::graceful_cleanup_in_a_child",
            "--test-threads=1",
        ])
        .env("CURL_CORE_CHILD", "graceful")
        .env("CURL_GRACEFUL_SHUTDOWN", "1500ms")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The child of `the_debug_build_s_cleanup_waits_as_told`.
#[cfg(feature = "debug-hooks")]
#[test]
fn graceful_cleanup_in_a_child() {
    if std::env::var_os("CURL_CORE_CHILD").is_none_or(|m| m != "graceful") {
        return;
    }
    // None shutting down: nothing to wait for.
    let (mut m, _wire, clock) = lingering(Linger::UntilPeer);
    let start = clock.now();
    m.close_connections(&mut NoEvents);
    assert_eq!(clock.now(), start, "no wait");
    // One whose peer never answers: closed once the time is spent, after
    // waits of 1 s and 0.5 s.
    let (mut m, wire, clock) = lingering(Linger::UntilPeer);
    let mut ev = Rec::default();
    let id = m.add(closing(1), (), &mut ev).unwrap();
    by_events(&mut m, id, 1000, &mut ev);
    m.remove(id, &mut ev).unwrap();
    let start = clock.now();
    m.close_connections(&mut ev);
    assert_eq!(clock.now().since(start), Duration::from_millis(1500));
    assert_eq!(wire.closed(), [1000]);
}

/// `CURL_GRACEFUL_SHUTDOWN` is read as `curlx_str_number` reads it: its
/// leading digits, what follows them ignored, up to `INT_MAX`; with no
/// digit first there is no number.
#[cfg(feature = "debug-hooks")]
#[test]
fn the_graceful_time_is_read_as_c_reads_it() {
    assert_eq!(leading_ms(b"1500"), Some(1500));
    assert_eq!(leading_ms(b"1500ms"), Some(1500));
    assert_eq!(leading_ms(b"007"), Some(7));
    assert_eq!(leading_ms(b"2147483647"), Some(2147483647));
    assert_eq!(leading_ms(b"2147483648"), None);
    assert_eq!(leading_ms(b"99999999999"), None);
    for none in [&b""[..], b"+5", b" 5", b"-1", b"x1"] {
        assert_eq!(
            leading_ms(none),
            None,
            "{:?}",
            String::from_utf8_lossy(none)
        );
    }
}

/// The socket callback, told of each socket, and what the transfer's
/// TLS objects were then.
#[derive(Default)]
struct NativeSeen(Vec<(SocketWhat, bool)>);

impl MultiEvents<NoHost> for NativeSeen {
    fn on_socket(&mut self) -> Option<&mut dyn OnSocket<NoHost>> {
        Some(self)
    }
}

impl OnSocket<NoHost> for NativeSeen {
    fn socket(
        &mut self,
        cx: &mut EventCx<'_, NoHost>,
        who: SocketFor,
        _: SocketKey,
        what: SocketWhat,
        _: Option<()>,
    ) -> Result<(), Abort> {
        if let SocketFor::Transfer(id) = who {
            self.0.push((what, cx.tls_native(id).is_some()));
        }
        Ok(())
    }
}

/// The socket callback reaches a transfer's TLS objects once its
/// handshake is under way (`CURLINFO_TLS_SSL_PTR` from the callback):
/// told the socket is read while the handshake waits for the server, but
/// not told it is written while TCP connects, before there are any, nor
/// that it goes once the transfer is done, its connection kept and no
/// longer the transfer's. With ALPN the HTTPS connect filter heads the
/// setup, and the handshake's objects are out of reach until it is up.
#[test]
fn the_socket_callback_reaches_a_transfer_s_tls_objects() {
    for alpn in [false, true] {
        let talk = tls_talk().late_replies();
        let (mut m, _wire, tls) = over_tls(&talk);
        let mut e = closing_tls(tls);
        e.options_mut().limits.reuse.forbid = false;
        e.options_mut().tls.options.make_mut().unwrap().alpn = alpn;
        let mut ev = NativeSeen::default();
        let id = m.add(e, (), &mut ev).unwrap();
        by_events(&mut m, id, 1000, &mut ev);
        m.remove(id, &mut ev).unwrap();
        assert_eq!(
            ev.0,
            [
                (SocketWhat::Out, false),
                (SocketWhat::In, !alpn),
                (SocketWhat::Remove, false)
            ],
            "alpn={alpn}"
        );
    }
}

/// The socket callback reaches the TLS objects of a transfer past its
/// connect, the connection back in the pool between its steps: told its
/// socket goes as the transfer is paused, and is read again as it goes on
/// (`CURLINFO_TLS_SSL_PTR` from the callback, C's `data->conn` attached
/// throughout).
#[test]
fn the_socket_callback_reaches_the_tls_objects_of_a_transfer_past_its_connect() {
    let talk = tls_talk().late_replies();
    let (mut m, _wire, tls) = over_tls(&talk);
    let mut ev = NativeSeen::default();
    let id = m.add(closing_tls(tls), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    for _ in 0..10 {
        if matches!(m.state_of(id), state::TransferState::Exchanging(_)) {
            break;
        }
        m.socket_action(SocketEvent::Socket(SocketKey::new(1000)), &mut ev)
            .unwrap();
    }
    assert!(matches!(
        m.state_of(id),
        state::TransferState::Exchanging(_)
    ));
    let connecting = ev.0.len();
    m.pause(id, crate::deliver::PauseRequest::RECV, &mut ev)
        .unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    m.pause(id, crate::deliver::PauseRequest::CONT, &mut ev)
        .unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(
        ev.0[connecting..],
        [(SocketWhat::Remove, true), (SocketWhat::In, true)],
        "{:?}",
        ev.0
    );
}

/// A multi whose connections to port 1 talk over `talks`, in turn, each
/// given a layer whose shutdown waits as `linger` says.
fn talking(talks: &[Conversation], linger: Linger) -> (Multi, Wire, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], 1));
    let mut net = FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts);
    for talk in talks {
        net = net.with_conversation(at, talk.clone());
    }
    let wire = Wire(Arc::new(Lock::new(Wired {
        net,
        closed: Vec::new(),
        close_takes: None,
    })));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(wire.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    m.linger_connections(Some(linger));
    (m, wire, clock)
}

/// A `tcp:` transfer whose protocol keeps a goodbye on its connection,
/// closed once it is done; its script's `more` after.
fn saying_goodbye(more: Vec<crate::options::script::Piece>) -> Box<Easy> {
    use crate::options::script::{Piece, Script};
    let mut e = Easy::new();
    e.options_mut()
        .set_url(Some(b"tcp://127.0.0.1:1/"))
        .unwrap();
    e.options_mut().limits.reuse.forbid = true;
    let mut pieces = vec![Piece::Goodbye(b"BYE\r\n".to_vec())];
    pieces.extend(more);
    e.options_mut().script = Some(Script::new(pieces).unwrap());
    Box::new(e)
}

/// A protocol says its goodbye once as its connection shuts down, before
/// its layers do (the test layer sends nothing once it shuts down, as
/// TLS after its close_notify), however many tries their shutdown takes
/// in the set (`cshutdn_run_conn_handler`, `bits.shutdown_handler`).
#[test]
fn a_protocol_says_its_goodbye_once() {
    let talk = Conversation::replies(&[], false);
    let (mut m, wire, _clock) = talking(std::slice::from_ref(&talk), Linger::Passes(2));
    let components = crate::components::Components::new().unwrap();
    components.set(
        crate::components::Component::Multi,
        crate::components::Level::Info,
    );
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut ev = Rec::default();
    let id = m.add(saying_goodbye(vec![]), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    assert_eq!(talk.received(), b"BYE\r\n", "said as the shutdown started");
    assert_eq!(m.shutdowns.len(), 1, "its layer waits");
    for _ in 0..3 {
        m.perform(&mut ev).unwrap();
    }
    assert_eq!(m.shutdowns.len(), 0);
    assert_eq!(wire.closed(), [1000]);
    assert_eq!(talk.received(), b"BYE\r\n", "said once");
    // The test layer sends nothing as it shuts down, so a goodbye asked
    // again shows only in the debug build's line for each ask.
    let asked = written.lines();
    let asked: Vec<_> = asked
        .iter()
        .filter(|l| l.contains("protocol handler"))
        .collect();
    if cfg!(feature = "debug-hooks") {
        assert_eq!(
            asked,
            ["* connection #0, shutdown protocol handler (aborted=0)"]
        );
    } else {
        assert!(asked.is_empty(), "{asked:?}");
    }
}

/// A connection whose transfer ended early is in no state anyone knows:
/// its protocol is told so, and says no goodbye (`dead_connection`), as
/// the connection closes at once.
#[test]
fn a_protocol_says_no_goodbye_on_a_dead_connection() {
    use crate::options::script::Piece;
    let talk = Conversation::replies(&[], false);
    let (mut m, wire, clock) = talking(std::slice::from_ref(&talk), Linger::Passes(2));
    let mut ev = Rec::default();
    let mut e = saying_goodbye(vec![Piece::ProtoConnecting]);
    e.options_mut().limits.connect = crate::time::TimeLimit::from_millis(100);
    let id = m.add(e, (), &mut ev).unwrap();
    for _ in 0..3 {
        m.perform(&mut ev).unwrap();
    }
    clock.advance(Duration::from_millis(100));
    by_perform(&mut m, id, &mut ev);
    assert_eq!(m.shutdowns.len(), 0, "closed at once");
    assert_eq!(wire.closed(), [1000]);
    assert_eq!(talk.received(), b"");
}

/// What a `tcp:` connection says as it shuts down when its goodbye awaits
/// an answer: a request's head to the fake server, which answers it as
/// its next reply.
const BYE: &[u8] = b"BYE\r\n\r\n";

/// A multi over servers at the ports given, each taking its
/// conversations in turn, with no layer of its own on a connection: a
/// connection waits in the set only for its goodbye's answer.
fn answering(peers: &[(u16, &[Conversation])]) -> (Multi, Wire, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let mut net = FakeNet::new(clock.clone());
    for (port, talks) in peers {
        let at = SocketAddr::from(([127, 0, 0, 1], *port));
        net = net.with_peer(at, Peer::Accepts);
        for talk in *talks {
            net = net.with_conversation(at, talk.clone());
        }
    }
    let wire = Wire(Arc::new(Lock::new(Wired {
        net,
        closed: Vec::new(),
        close_takes: None,
    })));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(wire.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), wire, clock)
}

/// A `tcp:` transfer to `port` whose protocol says `BYE` as its
/// connection shuts down and awaits a line in answer, as POP3's `QUIT`
/// does; its connection closed once it is done.
fn awaiting_goodbye(port: u16) -> Box<Easy> {
    use crate::options::script::{Piece, Script};
    let mut e = Easy::new();
    let url = format!("tcp://127.0.0.1:{port}/");
    e.options_mut().set_url(Some(url.as_bytes())).unwrap();
    e.options_mut().limits.reuse.forbid = true;
    let pieces = vec![Piece::GoodbyeAwaits(BYE.to_vec())];
    e.options_mut().script = Some(Script::new(pieces).unwrap());
    Box::new(e)
}

/// The set's cap does not close a connection whose goodbye awaits its
/// answer: C reads that answer before a connection joins its set, so its
/// cap never meets one. Such connections are kept past the cap, up to
/// twice it (`AWAITING_CAP_FACTOR`); past that the oldest is closed after
/// all, once its answer was waited for here as C's disconnect blocks for
/// it: a second of silence on the clock.
#[test]
fn a_full_set_keeps_those_awaiting_an_answer_to_twice_its_cap() {
    let talks: Vec<_> = (0..=256)
        .map(|_| Conversation::replies(&[], false))
        .collect();
    let (mut m, wire, clock) = answering(&[(1, &talks)]);
    let mut ev = NoEvents;
    for n in 0..256 {
        let id = m.add(awaiting_goodbye(1), (), &mut ev).unwrap();
        by_perform(&mut m, id, &mut ev);
        m.remove(id, &mut ev).unwrap();
        assert_eq!(m.shutdowns.len(), n + 1, "after {n}");
    }
    assert_eq!(wire.closed(), [], "each awaits its answer");
    assert_eq!(talks[0].received(), BYE);
    let at = clock.now();
    let id = m.add(awaiting_goodbye(1), (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    assert_eq!(wire.closed(), [1000], "the oldest, after all");
    assert_eq!(clock.now().since(at), Duration::from_secs(1), "waited for");
    assert_eq!(m.shutdowns.len(), 256);
}

/// A connection in the set whose goodbye awaits its answer counts toward
/// the limits, and is not closed to make room: the transfer that needs
/// the room waits for it, as C's blocks for the answer before the new
/// connection is made. Unanswered, it is let go after a second.
#[test]
fn room_held_by_a_goodbye_awaiting_its_answer_is_waited_for() {
    let silent = [Conversation::replies(&[], false)];
    let next = [Conversation::replies(&[], false)];
    let (mut m, wire, clock) = answering(&[(1, &silent), (2, &next)]);
    m.conn_limits_mut().max_total = NonZeroU32::new(1);
    let mut ev = Rec::default();
    let a = m.add(awaiting_goodbye(1), (), &mut ev).unwrap();
    by_perform(&mut m, a, &mut ev);
    m.remove(a, &mut ev).unwrap();
    assert_eq!(m.shutdowns.len(), 1);
    let at = clock.now();
    let b = m.add(awaiting_goodbye(2), (), &mut ev).unwrap();
    for _ in 0..3 {
        m.perform(&mut ev).unwrap();
    }
    assert!(
        matches!(m.state_of(b), state::TransferState::Pending),
        "waiting for room"
    );
    assert_eq!(wire.closed(), [], "kept for its answer");
    for _ in 0..5 {
        if m.state_of(b).is_completed() {
            break;
        }
        m.wait(&mut [], Duration::from_secs(5), WaitMode::Wait, &mut ev)
            .unwrap();
        m.perform(&mut ev).unwrap();
    }
    assert!(m.state_of(b).is_completed());
    assert_eq!(wire.closed(), [1000], "let go unanswered");
    assert_eq!(clock.now().since(at), Duration::from_secs(1));
    assert_eq!(next[0].received(), BYE, "connected, its own goodbye said");
}

/// A share's pool evicting an idle connection closes it after its one
/// try (`cpool_evict_conn`), but a goodbye awaiting its answer is waited
/// for first, as C's disconnect blocks for it: in the multi's set, which
/// closes it once the answer came, its layers given one try more, though
/// the test layer would wait longer.
#[test]
fn a_share_s_evicted_connection_waits_in_the_set_for_its_answer() {
    use crate::share::{Kind, Share};
    let first = Conversation::replies(&[b"bye\r\n"], false).held();
    first.allow(0);
    let second = Conversation::replies(&[], false);
    let (mut m, wire, _clock) = answering(&[(1, std::slice::from_ref(&first)), (2, &[second])]);
    m.linger_connections(Some(Linger::Passes(5)));
    m.conn_limits_mut().max_connects = NonZeroU32::new(1);
    let components = crate::components::Components::new().unwrap();
    components.set(
        crate::components::Component::Multi,
        crate::components::Level::Info,
    );
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let share = Share::with_net(Box::new(wire.clone())).unwrap();
    share.keep(Kind::Connections).unwrap();
    let mut ev = Rec::default();
    for port in [1, 2] {
        let mut e = awaiting_goodbye(port);
        e.options_mut().limits.reuse.forbid = false;
        e.set_share(Some(share.clone())).unwrap();
        let id = m.add(e, (), &mut ev).unwrap();
        by_perform(&mut m, id, &mut ev);
        m.remove(id, &mut ev).unwrap();
    }
    assert_eq!(first.received(), BYE);
    assert_eq!(wire.closed(), [], "awaiting its answer");
    assert_eq!(m.shutdowns.len(), 1, "in the multi's set");
    first.allow(1);
    m.perform(&mut ev).unwrap();
    assert_eq!(first.answered(), 1);
    assert_eq!(wire.closed(), [1000], "closed once answered");
    // Its layers unfinished, the close is a forced one, as C's terminate.
    let lines = written.lines();
    assert!(
        lines.contains(&"* [MULTI] [SHUTDOWN] force closing connection #0".to_owned()),
        "{lines:#?}"
    );
    drop(share);
}

/// A share's idle connection closed as the share goes, with no multi to
/// keep it, has its goodbye's answer read first, waited for here as C's
/// disconnect blocks for it (`Curl_cpool_destroy`).
#[test]
fn a_share_s_last_connection_closes_once_its_goodbye_is_answered() {
    use crate::share::{Kind, Share};
    let talk = Conversation::replies(&[b"bye\r\n"], false).late_replies();
    let (mut m, wire, _clock) = answering(&[(1, std::slice::from_ref(&talk))]);
    let share = Share::with_net(Box::new(wire.clone())).unwrap();
    share.keep(Kind::Connections).unwrap();
    let mut ev = Rec::default();
    let mut e = awaiting_goodbye(1);
    e.options_mut().limits.reuse.forbid = false;
    e.set_share(Some(share.clone())).unwrap();
    let id = m.add(e, (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    m.remove(id, &mut ev).unwrap();
    drop(m);
    assert_eq!(talk.received(), b"", "kept by the share");
    drop(share);
    assert_eq!(talk.received(), BYE);
    assert_eq!(talk.answered(), 1, "read before the close");
    assert_eq!(wire.closed(), [1000]);
}

/// A share's idle connection closed as the share goes is said on the
/// share's own internal trace, as C's share says it on its internal handle
/// (`share->admin`, verbose under `CURL_DEBUG`): the pool's end, the
/// shutdown, each layer's and the socket's own, and the close; nothing a
/// multi would say, as no multi closes it. The C build's tool, at its exit,
/// says the same of its share's HTTP/2 connection, its GOAWAY between.
#[test]
fn a_share_s_internal_trace_says_its_connections_close() {
    use crate::components::{Component, Components, Level};
    use crate::share::{Kind, Share};
    let talk = Conversation::new(OK, false).late_replies();
    let (mut m, wire, _clock) = answering(&[(1, std::slice::from_ref(&talk))]);
    let share = Share::with_net(Box::new(wire.clone())).unwrap();
    share.keep(Kind::Connections).unwrap();
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    components.set(Component::Tcp, Level::Info);
    let written = Written::default();
    share.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut ev = Rec::default();
    let mut e = closing(1);
    e.options_mut().limits.reuse.forbid = false;
    e.set_share(Some(share.clone())).unwrap();
    let id = m.add(e, (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    m.remove(id, &mut ev).unwrap();
    drop(m);
    assert_eq!(written.lines(), Vec::<String>::new(), "nothing yet");
    drop(share);
    assert_eq!(wire.closed(), [1000]);
    assert_eq!(
        written.lines(),
        [
            "* [MULTI] [SHARE] [CPOOL] destroy, 1 connections",
            "* [MULTI] shutdown start on connection",
            "* [TCP] cf_socket_shutdown, fd=1000",
            "* [TCP] shut down successfully",
            "* [MULTI] [SHUTDOWN] shutdown, done=1",
            "* [MULTI] [SHUTDOWN] closing connection #0",
            "* [TCP] destroy",
            "* [TCP] cf_socket_close, fd=1000",
        ]
    );
}

/// A share told to keep connections no more closes those it has, said as
/// when it goes, and told to the lock functions as a use of them
/// (`CURLSHOPT_UNSHARE`, `Curl_cpool_destroy`); asked again it does
/// nothing, and going it has none to say. Each socket closes once the
/// lock functions are done, where C closes it between them
/// (DIVERGENCE.md).
#[test]
fn a_share_that_keeps_connections_no_more_closes_them() {
    use crate::components::{Component, Components, Level};
    use crate::share::{Access, Kind, Share, ShareLock};
    /// The lock functions' calls and the sockets closed, in order.
    #[derive(Clone, Default)]
    struct Seen(std::sync::Arc<curl_alloc::Lock<Vec<String>>>);
    impl Seen {
        fn say(&self, what: String) {
            self.0.lock().unwrap().push(what);
        }
    }
    impl ShareLock for Seen {
        fn lock(&self, kind: Kind, access: Access) {
            self.say(format!("lock {kind:?} {access:?}"));
        }

        fn unlock(&self, kind: Kind) {
            self.say(format!("unlock {kind:?}"));
        }
    }
    impl crate::handler::SocketCloser for Seen {
        fn close(&self, socket: SocketKey) {
            self.say(format!("close {}", socket.get()));
        }
    }
    let talk = Conversation::new(OK, false).late_replies();
    let (mut m, wire, _clock) = answering(&[(1, std::slice::from_ref(&talk))]);
    let share = Share::with_net(Box::new(wire.clone())).unwrap();
    share.keep(Kind::Connections).unwrap();
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    let written = Written::default();
    share.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let seen = Seen::default();
    let mut ev = Rec::default();
    let mut e = closing(1);
    e.options_mut().limits.reuse.forbid = false;
    e.options_mut().sockets.make_mut().unwrap().close =
        Some(crate::handler::Handler::socket_closer(seen.clone()).unwrap());
    e.set_share(Some(share.clone())).unwrap();
    let id = m.add(e, (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    drop(m.remove(id, &mut ev).unwrap());
    drop(m);
    assert_eq!(share.pool().len(), 1);
    share.stop_keeping(Kind::Connections, Some(&seen)).unwrap();
    assert!(!share.keeps(Kind::Connections));
    assert_eq!(share.pool().len(), 0);
    let told = [
        "lock Connections Single",
        "unlock Connections",
        "close 1000",
    ];
    assert_eq!(*seen.0.lock().unwrap(), told);
    let said = written.lines();
    assert_eq!(said[0], "* [MULTI] [SHARE] [CPOOL] destroy, 1 connections");
    assert_eq!(
        said.last().unwrap(),
        "* [MULTI] [SHUTDOWN] closing connection #0"
    );
    share.stop_keeping(Kind::Connections, Some(&seen)).unwrap();
    drop(share);
    assert_eq!(*seen.0.lock().unwrap(), told, "nothing more to close");
    assert_eq!(written.lines(), said, "nor to say");
}

/// The transfer says why its connection closes, and that it does, before
/// the connection is shut down or closed on the internal trace, on its
/// multi's pool and a share's alike (`multi_done_locked`, then
/// `Curl_conn_close`). The C build says it so in pytest test_19_04 and
/// test_05_05.
#[test]
fn a_connection_s_close_is_said_before_it_is_made() {
    use crate::components::{Component, Components, Level};
    use crate::share::{Kind, Share};
    let run = |shared: bool, reply: &'static [u8]| {
        let talk = Conversation::new(reply, true).late_replies();
        let (mut m, wire, _clock) = answering(&[(1, std::slice::from_ref(&talk))]);
        let components = Components::new().unwrap();
        components.set(Component::Multi, Level::Info);
        let written = Written::default();
        m.trace_internally_to(
            components.clone(),
            crate::handler::Handler::text(written.clone()).unwrap(),
        );
        let mut ev = Rec::default();
        let mut e = closing(1);
        e.set_components(Some(components));
        e.options_mut().output.verbose = true;
        let debug = crate::handler::Handler::debug(written.clone()).unwrap();
        let rare = &mut e.options_mut().callbacks.rare;
        rare.set(|r| &mut r.debug, Some(debug)).unwrap();
        if shared {
            let share = Share::with_net(Box::new(wire.clone())).unwrap();
            share.keep(Kind::Connections).unwrap();
            e.set_share(Some(share)).unwrap();
        }
        let id = m.add(e, (), &mut ev).unwrap();
        by_perform(&mut m, id, &mut ev);
        let closes = [
            "terminating conn #0",
            "shutting down connection #0",
            "closing connection #0",
            "shutdown start",
        ];
        let mut lines = written.lines();
        lines.retain(|l| closes.iter().any(|c| l.contains(c)));
        lines
    };
    let why = "multi_done, terminating conn #0 to 127.0.0.1:1, forbid=1, close=";
    for shared in [false, true] {
        let ended = run(shared, OK);
        assert_eq!(ended.len(), 4, "{shared}: {ended:#?}");
        assert!(ended[0].contains(why), "{shared}: {ended:#?}");
        assert_eq!(
            ended[1..],
            [
                "shutting down connection #0",
                "* [MULTI] shutdown start on connection",
                "* [MULTI] [SHUTDOWN] closing connection #0",
            ],
            "{shared}"
        );
        // An answer cut short is no less gracefully closed: its transfer
        // failed, but was not cut off (`mstate_process_failed`).
        let cut = run(shared, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhi");
        assert!(cut[0].contains(why), "{shared}: {cut:#?}");
        assert_eq!(cut[1..], ended[1..], "{shared}");
    }
}

/// A share that keeps no connections says nothing of a pool as it goes:
/// C's has none to destroy (`share_destroy`).
#[test]
fn a_share_of_no_connections_says_no_pool_destroyed() {
    use crate::components::{Component, Components, Level};
    use crate::share::{Kind, Share};
    let share = Share::new().unwrap();
    share.keep(Kind::Names).unwrap();
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    let written = Written::default();
    share.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    drop(share);
    assert_eq!(written.lines(), Vec::<String>::new());
}

/// The filter of a proxy's tunnel, which only passes the bytes, is said
/// to shut down and to go with the connection, as the C build's tool says
/// it of a connection through one (pytest test_10_06's lines).
#[test]
fn a_tunnel_s_filter_is_said_to_shut_down_and_go() {
    use crate::components::{Component, Components, Level};
    let up = b"HTTP/1.1 200 Connection established\r\n\r\n";
    let talk = Conversation::replies(&[up, OK], false);
    let (mut m, _wire, _clock) = answering(&[(1, std::slice::from_ref(&talk))]);
    let components = Components::new().unwrap();
    components.set(Component::H1Proxy, Level::Info);
    components.set(Component::Tcp, Level::Info);
    let written = Written::default();
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(written.clone()).unwrap(),
    );
    let mut ev = Rec::default();
    let mut e = closing(1);
    let options = e.options_mut();
    options
        .set_proxy_url(Some(b"http://127.0.0.1:1".to_vec()))
        .unwrap();
    options.proxy.make_mut().unwrap().tunnel = true;
    let id = m.add(e, (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    assert_eq!(
        written.lines(),
        [
            "* [H1-PROXY] shut down successfully",
            "* [TCP] cf_socket_shutdown, fd=1000",
            "* [TCP] shut down successfully",
            "* [H1-PROXY] destroy",
            "* [TCP] destroy",
            "* [TCP] cf_socket_close, fd=1000",
        ]
    );
}

/// Under the debug build's `CURL_DEBUG`, as the share is made, its
/// internal trace is on once a transfer uses it, with that transfer's
/// components, the process's: the share says on standard error what C's
/// share says on its own verbose handle (`curl_share_init`). Checked in a
/// process of its own, with the variable set.
#[cfg(feature = "debug-hooks")]
#[test]
fn a_share_made_under_curl_debug_traces_internally() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "multi::shutdown_tests::a_share_under_curl_debug_says_its_pool_s_end",
            "--ignored",
            "--nocapture",
        ])
        .env("CURL_DEBUG", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("1 passed"), "the test ran: {stdout}");
    assert!(
        stderr.contains("* [MULTI] [SHARE] [CPOOL] destroy, 1 connections\n"),
        "{stderr}"
    );
}

#[cfg(feature = "debug-hooks")]
#[test]
#[ignore = "run by a_share_made_under_curl_debug_traces_internally, CURL_DEBUG set"]
fn a_share_under_curl_debug_says_its_pool_s_end() {
    use crate::components::{Component, Components, Level};
    use crate::share::{Kind, Share};
    let talk = Conversation::new(OK, false).late_replies();
    let (mut m, wire, _clock) = answering(&[(1, std::slice::from_ref(&talk))]);
    let share = Share::with_net(Box::new(wire.clone())).unwrap();
    share.keep(Kind::Connections).unwrap();
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    let mut ev = Rec::default();
    let mut e = closing(1);
    e.options_mut().limits.reuse.forbid = false;
    e.set_components(Some(components));
    e.set_share(Some(share.clone())).unwrap();
    let id = m.add(e, (), &mut ev).unwrap();
    by_perform(&mut m, id, &mut ev);
    m.remove(id, &mut ev).unwrap();
    drop(m);
    drop(share);
    assert_eq!(wire.closed(), [1000]);
}
