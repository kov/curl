use super::*;
use curl_alloc::TryArc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::conn::io::{Events, FakeNet, Net, PollFd, Waker};
use crate::options::{IpVersion, Options};
use crate::time::{ManualClock, TimeLimit};

/// Logs every timer call, and aborts the one numbered `abort_at` (from 1).
#[derive(Default)]
struct RecordingEvents {
    timer: Vec<TimerChange>,
    abort_at: Option<usize>,
}

impl MultiEvents<NoHost> for RecordingEvents {
    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<NoHost>> {
        Some(self)
    }
}

impl OnTimer<NoHost> for RecordingEvents {
    fn timer(&mut self, _cx: &mut EventCx<'_, NoHost>, change: TimerChange) -> Result<(), Abort> {
        self.timer.push(change);
        if Some(self.timer.len()) == self.abort_at {
            return Err(Abort);
        }
        Ok(())
    }
}

fn multi() -> (Multi, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(FakeNet::new(clock.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), clock)
}

fn easy(url: &str) -> Easy {
    let mut easy = Easy::new();
    easy.options_mut().set_url(Some(url.as_bytes())).unwrap();
    easy
}

fn messages(m: &mut Multi) -> Vec<(u32, Result<(), ErrorKind>, u32)> {
    std::iter::from_fn(|| {
        m.info_read()
            .map(|msg| (msg.id.index(), msg.result, msg.remaining))
    })
    .collect()
}

/// A pass, then the next, which looks at the connects the first started:
/// `cf_tcp_connect` polls a connect under way only when called again.
fn perform_and_connect(m: &mut Multi) {
    m.perform(&mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
}

const SET_NOW: TimerChange = TimerChange::Set(Duration::ZERO);

#[test]
fn completions_are_read_in_id_order() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    let ids: Vec<_> = ["null://a", "stall://b", "null://c", "nope://d"]
        .into_iter()
        .map(|u| m.add(Box::new(easy(u)), (), ev).unwrap())
        .collect();
    let no_url = m.add(Box::new(Easy::new()), (), ev).unwrap();
    let no_host = m.add(Box::new(easy("null://")), (), ev).unwrap();
    assert_eq!(
        m.counts().running,
        6,
        "added transfers count as running before they run"
    );
    assert_eq!(m.perform(ev), Ok(1));
    let got = messages(&mut m);
    assert_eq!(
        got,
        [
            (ids[0].index(), Ok(()), 4),
            (ids[2].index(), Ok(()), 3),
            (ids[3].index(), Err(ErrorKind::UnsupportedProtocol), 2),
            (no_url.index(), Err(ErrorKind::UrlMalformat), 1),
            (no_host.index(), Err(ErrorKind::UrlMalformat), 0),
        ]
    );
    assert!(m.info_read().is_none());
    assert_eq!(
        m.counts(),
        Counts {
            running: 1,
            current: 6,
            added_ever: 6
        }
    );
}

/// Clears its transfer's URL as it hears the line `on` starts.
struct ClearsUrl {
    on: &'static [u8],
    cleared: Arc<AtomicBool>,
}

impl crate::handler::DebugHandler for ClearsUrl {
    fn debug(
        &self,
        cx: &mut crate::multi::TransferCx<'_>,
        kind: crate::handler::DebugKind,
        data: &[u8],
    ) {
        if kind == crate::handler::DebugKind::Text && data.starts_with(self.on) {
            let me = cx.me();
            let options = cx.options_mut(me).expect("the transfer's own");
            options.set_url(None).unwrap();
            self.cleared.store(true, Ordering::Relaxed);
        }
    }
}

/// A debug handler that clears the URL after the transfer found one,
/// before it is parsed or, refused, before it is reported, leaves a
/// transfer with none: it fails as one that never had any. The C ABI's
/// debug function may not change its handle.
#[test]
fn a_url_cleared_as_the_transfer_starts_is_none() {
    for (url, on) in [
        (
            "http://127.0.0.1:1/",
            &b"WARNING: failed to open cookie file"[..],
        ),
        ("http://exa mple/", b"[MULTI] [INIT] -> [SETUP]"),
    ] {
        let (mut m, _clock) = networked();
        let mut e = easy(url);
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        let cleared = Arc::new(AtomicBool::new(false));
        let clears = ClearsUrl {
            on,
            cleared: cleared.clone(),
        };
        let o = e.options_mut();
        o.output.verbose = true;
        let cookies = o.http.cookies.make_mut().unwrap();
        cookies.files.push(b"/nonexistent/cookies").unwrap();
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(clears).unwrap()))
            .unwrap();
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert!(cleared.load(Ordering::Relaxed), "{url}: not cleared");
        assert_eq!(result, Err(ErrorKind::UrlMalformat), "{url}");
    }
}

/// Completions are read lowest row first, not in the order they came:
/// C keeps them as a set of mids and reads its first
/// (`curl_multi_info_read`'s `Curl_uint32_bset_first`).
#[test]
fn a_later_completion_in_a_lower_row_is_read_first() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    let mut slow = easy("stall://a");
    slow.options_mut().limits.total = TimeLimit::from_millis(1000);
    let slow = m.add(Box::new(slow), (), ev).unwrap();
    let fast = m.add(Box::new(easy("null://b")), (), ev).unwrap();
    assert!(slow.index() < fast.index());
    assert_eq!(m.perform(ev), Ok(1), "the fast one is done first");
    clock.advance(Duration::from_millis(1000));
    assert_eq!(m.perform(ev), Ok(0));
    assert_eq!(
        messages(&mut m),
        [
            (slow.index(), Err(ErrorKind::OperationTimedout), 1),
            (fast.index(), Ok(()), 0),
        ]
    );
}

/// A layer's work that marks its transfer dirty, as one that gave the
/// others their turn does, has the multi run it again at once: its
/// timeout is none (`Curl_multi_mark_dirty`).
#[test]
fn a_transfer_its_layer_marks_dirty_is_due_at_once() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(easy("stall://a")), (), ev).unwrap();
    assert_eq!(m.perform(ev), Ok(1));
    assert_ne!(
        m.timeout(),
        Some(Duration::ZERO),
        "a stalled transfer waits"
    );
    m.with_step_cx(id, |cx| {
        crate::conn::layer::LayerCx::transfer(cx)
            .expect("the stepping transfer")
            .mark_dirty();
    });
    assert_eq!(m.timeout(), Some(Duration::ZERO));
}

#[test]
fn removing_twice_finds_nothing_the_second_time() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(easy("null://a")), (), ev).unwrap();
    let removed = m.remove(id, ev).expect("in the multi");
    assert_eq!(removed.easy.options().url(), Some(&b"null://a"[..]));
    assert!(m.remove(id, ev).is_none());
    assert_eq!(
        m.counts(),
        Counts {
            running: 0,
            current: 0,
            added_ever: 1
        }
    );
    // Removed before it ran: no message.
    assert_eq!(m.perform(ev), Ok(0));
    assert!(m.info_read().is_none());
}

#[test]
fn removing_a_running_transfer_gives_its_connection_back() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(easy("stall://a")), (), ev).unwrap();
    m.perform(ev).unwrap();
    assert_eq!(m.caches.pool.len(), 1);
    m.remove(id, ev).unwrap();
    assert_eq!(m.caches.pool.len(), 0);
}

#[test]
fn the_timer_hears_of_add_and_remove() {
    let (mut m, _clock) = multi();
    let mut ev = RecordingEvents::default();
    let id = m.add(Box::new(easy("stall://a")), (), &mut ev).unwrap();
    assert_eq!(ev.timer, [SET_NOW], "inside the add");
    m.perform(&mut ev).unwrap();
    // Its connect limit, the default's, from the leg's start.
    let connect = TimerChange::Set(Duration::from_secs(300));
    assert_eq!(ev.timer, [SET_NOW, connect]);
    let other = m.add(Box::new(easy("stall://b")), (), &mut ev).unwrap();
    m.remove(other, &mut ev).unwrap().status.unwrap();
    assert_eq!(ev.timer[2..], [SET_NOW, connect], "inside the remove");
    m.remove(id, &mut ev).unwrap().status.unwrap();
    assert_eq!(ev.timer[4..], [TimerChange::Clear], "the last one's gone");
}

#[test]
fn a_timer_abort_inside_add_refuses_the_transfer() {
    let (mut m, _clock) = multi();
    let mut ev = RecordingEvents {
        abort_at: Some(1),
        ..RecordingEvents::default()
    };
    let refused = m.add(Box::new(easy("null://a")), (), &mut ev).unwrap_err();
    assert_eq!(refused.kind, MultiErrorKind::AbortedByCallback);
    assert_eq!(refused.easy.options().url(), Some(&b"null://a"[..]));
    assert_eq!(m.counts().current, 0);
    // Dead but empty: the next add starts over.
    let id = m.add(refused.easy, (), &mut ev).unwrap();
    m.perform(&mut ev).unwrap();
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
}

#[test]
fn a_dead_multi_fails_its_transfers_and_takes_no_more() {
    let (mut m, _clock) = multi();
    let mut ev = RecordingEvents {
        abort_at: Some(2),
        ..RecordingEvents::default()
    };
    let id = m.add(Box::new(easy("stall://a")), (), &mut ev).unwrap();
    assert_eq!(m.perform(&mut ev), Err(MultiErrorKind::AbortedByCallback));
    assert_eq!(m.timeout(), Some(Duration::ZERO));
    let refused = m.add(Box::new(easy("null://b")), (), &mut ev).unwrap_err();
    assert_eq!(refused.kind, MultiErrorKind::AbortedByCallback);
    assert_eq!(m.perform(&mut ev), Ok(0));
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::AbortedByCallback), 0)]
    );
    assert_eq!(m.caches.pool.len(), 0, "the connection was given back");
    assert_eq!(ev.timer.len(), 2, "a dead multi tells the timer nothing");
    m.remove(id, &mut ev).unwrap();
    m.add(refused.easy, (), &mut ev).unwrap();
    assert_eq!(ev.timer.len(), 3);
}

/// A transfer its dead multi fails ends as no premature one, its
/// connection unmarked, though its result makes it one
/// (`multi_runsingle` as `multi->dead`): the C build says the same of a
/// response under way as its timer callback fails.
#[test]
fn a_dead_multi_ends_a_request_in_its_course() {
    let (mut m, _clock) = multi();
    let mut ev = RecordingEvents {
        abort_at: Some(2),
        ..RecordingEvents::default()
    };
    let (e, lines) = traced("stall://a");
    m.add(Box::new(tracing(e, b"multi")), (), &mut ev).unwrap();
    assert_eq!(m.perform(&mut ev), Err(MultiErrorKind::AbortedByCallback));
    assert_eq!(m.perform(&mut ev), Ok(0));
    let lines = trace_of(&lines);
    let said = |what: &str| {
        let line = lines.iter().find(|l| l.contains(what));
        line.unwrap_or_else(|| panic!("{what}: {lines:#?}")).clone()
    };
    let done = said("multi_done: ");
    assert!(
        done.contains("[FAILED] multi_done: status: 42 prem: 0"),
        "{done}"
    );
    let closed = said("terminating conn");
    assert!(closed.contains("close=1, premature=1"), "{closed}");
}

#[test]
fn timers_wake_transfers_through_socket_action() {
    let (mut m, clock) = multi();
    let mut ev = RecordingEvents::default();
    let mut e = easy("stall://a");
    e.options_mut().limits.total = TimeLimit::from_millis(1500);
    let id = m.add(Box::new(e), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(
        ev.timer,
        [SET_NOW, TimerChange::Set(Duration::from_millis(1500))]
    );
    assert_eq!(m.timeout(), Some(Duration::from_millis(1500)));
    clock.advance(Duration::from_micros(1_000_001));
    assert_eq!(m.timeout(), Some(Duration::from_millis(500)), "rounded up");
    // Early: nothing is due, but the timer is told again.
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(ev.timer.len(), 3);
    clock.advance(Duration::from_millis(499));
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert!(m.info_read().is_none(), "1 ms early");
    clock.advance(Duration::from_millis(1));
    assert_eq!(m.socket_action(SocketEvent::Timeout, &mut ev), Ok(0));
    assert_eq!(ev.timer.last(), Some(&TimerChange::Clear));
    assert!(m.timers.is_empty());
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
    assert_eq!(m.caches.pool.len(), 0);
}

#[test]
fn a_timer_abort_inside_remove_still_removes() {
    let (mut m, _clock) = multi();
    let mut ev = RecordingEvents {
        abort_at: Some(2),
        ..RecordingEvents::default()
    };
    let id = m.add(Box::new(easy("stall://a")), (), &mut ev).unwrap();
    let removed = m.remove(id, &mut ev).expect("in the multi");
    assert_eq!(removed.status, Err(MultiErrorKind::AbortedByCallback));
    assert_eq!(removed.easy.options().url(), Some(&b"stall://a"[..]));
    assert_eq!(m.counts().current, 0);
    // Dead and empty: the next add starts over.
    m.add(removed.easy, (), &mut ev).unwrap();
}

/// A clock that jumps forward by `lag` right after its next reading, as if
/// running the transfers took that long.
struct LaggingClock {
    inner: ManualClock,
    lag: std::sync::Arc<crate::test_cell::Cell<Duration>>,
}

impl Clock for LaggingClock {
    fn now(&self) -> Instant {
        let t = self.inner.now();
        self.inner.advance(self.lag.take());
        t
    }

    fn unix_time(&self) -> i64 {
        self.inner.unix_time()
    }

    fn identity(&self) -> crate::time::ClockId {
        self.inner.identity()
    }
}

fn lagging_multi() -> (Multi, std::sync::Arc<crate::test_cell::Cell<Duration>>) {
    let lag = std::sync::Arc::new(crate::test_cell::Cell::new(Duration::ZERO));
    let inner = ManualClock::new().unwrap();
    let env = Env {
        clock: Box::new(LaggingClock {
            inner: inner.clone(),
            lag: lag.clone(),
        }),
        net: Box::new(FakeNet::new(inner)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), lag)
}

fn stall_within(ms: u64) -> Easy {
    let mut e = easy("stall://a");
    e.options_mut().limits.total = TimeLimit::from_millis(ms);
    e
}

#[test]
fn socket_action_catches_what_came_due_while_it_ran() {
    let (mut m, lag) = lagging_multi();
    let ev = &mut NoEvents;
    let late = m.add(Box::new(stall_within(10)), (), ev).unwrap();
    m.perform(ev).unwrap();
    // Something to run, which takes long enough for `late` to come due.
    m.add(Box::new(easy("stall://b")), (), ev).unwrap();
    lag.set(Duration::from_millis(10));
    m.socket_action(SocketEvent::Timeout, ev).unwrap();
    assert_eq!(
        messages(&mut m),
        [(late.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
}

#[test]
fn socket_action_runs_nothing_late_when_nothing_ran() {
    let (mut m, lag) = lagging_multi();
    let ev = &mut NoEvents;
    m.add(Box::new(stall_within(10)), (), ev).unwrap();
    m.perform(ev).unwrap();
    lag.set(Duration::from_millis(10));
    m.socket_action(SocketEvent::Timeout, ev).unwrap();
    assert!(
        m.info_read().is_none(),
        "due only after the reading the run used"
    );
}

/// The timer component: each limit armed as a leg starts, with what is
/// left of it, and the first due named as it fires on a socket action
/// (`multi_mark_expired_as_dirty`); a perform fires it silently, as C's
/// does.
#[test]
fn timers_are_traced_as_c_arms_and_fires_them() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    let (mut e, lines) = traced("stall://a");
    e.options_mut().limits.total = TimeLimit::from_millis(1500);
    e.options_mut().limits.connect = TimeLimit::from_millis(1000);
    let components = crate::components::Components::new().unwrap();
    components.configure(b"timer");
    e.set_components(Some(components));
    m.add(Box::new(e), (), ev).unwrap();
    m.perform(ev).unwrap();
    clock.advance(Duration::from_millis(1000));
    m.socket_action(SocketEvent::Timeout, ev).unwrap();
    clock.advance(Duration::from_millis(500));
    m.perform(ev).unwrap();
    let timers: Vec<_> = trace_of(&lines)
        .into_iter()
        .filter(|l| l.starts_with("[TIMER]"))
        .collect();
    assert_eq!(
        timers,
        [
            "[TIMER] [TIMEOUT] set for 1500000us\n",
            "[TIMER] [CONNECTTIMEOUT] set for 1000000us\n",
            "[TIMER] [CONNECTTIMEOUT] has expired\n",
        ]
    );
}

#[test]
fn a_fired_timer_queues_the_next_one() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    let mut e = stall_within(3000);
    e.options_mut().limits.connect = TimeLimit::from_millis(1000);
    m.add(Box::new(e), (), ev).unwrap();
    m.perform(ev).unwrap();
    assert_eq!(m.timeout(), Some(Duration::from_millis(1000)));
    clock.advance(Duration::from_millis(1000));
    // Connected already: the connect limit only wakes the transfer.
    assert_eq!(m.socket_action(SocketEvent::Timeout, ev), Ok(1));
    assert_eq!(m.timeout(), Some(Duration::from_millis(2000)));
}

#[test]
fn transfers_on_later_rows_get_timers() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    for ms in [3000, 2000, 1000] {
        m.add(Box::new(stall_within(ms)), (), ev).unwrap();
    }
    m.perform(ev).unwrap();
    assert_eq!(m.timeout(), Some(Duration::from_millis(1000)));
}

/// C leaves a refused transfer in `running_handles` for good, though its
/// `CURLMINFO_XFERS_RUNNING` drops at the next perform (ENGINE.md 7.8);
/// it does count it as added.
#[test]
fn a_refused_add_counts_nothing_as_running() {
    let (mut m, _clock) = multi();
    let mut ev = RecordingEvents {
        abort_at: Some(1),
        ..RecordingEvents::default()
    };
    m.add(Box::new(easy("null://a")), (), &mut ev).unwrap_err();
    assert_eq!(
        m.counts(),
        Counts {
            running: 0,
            current: 0,
            added_ever: 1
        }
    );
}

#[test]
fn a_transfer_s_easy_is_reached_by_its_id() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(easy("null://a")), (), ev).unwrap();
    assert_eq!(m.easy(id).unwrap().options().url(), Some(&b"null://a"[..]));
    m.easy_mut(id)
        .unwrap()
        .options_mut()
        .set_url(Some(b"null://b"))
        .unwrap();
    assert_eq!(m.easy(id).unwrap().options().url(), Some(&b"null://b"[..]));
    m.remove(id, ev).unwrap();
    assert!(m.easy(id).is_none());
    assert!(m.easy_mut(id).is_none());
}

/// A handle's share changes only while its transfer holds no connection,
/// however the handle is reached (`setopt_share`).
#[test]
fn a_share_is_refused_while_the_transfer_holds_a_connection() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(easy("stall://a")), (), ev).unwrap();
    let share = crate::share::Share::new().unwrap();
    let not_started = m.set_share(id, Some(share.clone()));
    assert_eq!(not_started, Some(Ok(())));
    assert!(m.easy(id).unwrap().share().is_some());
    assert_eq!(m.set_share(id, None), Some(Ok(())));
    m.perform(ev).unwrap();
    assert!(m.holds_connection(id));
    let refused = Some(Err(crate::share::ShareInUse));
    assert_eq!(m.set_share(id, Some(share.clone())), refused);
    let told = crate::share::Told::new(&share);
    let watched = m.set_share_watched(id, share.clone(), told.handler());
    assert_eq!(watched, refused);
    assert_eq!(m.leave_share(id), refused);
    assert!(m.easy(id).unwrap().share().is_none());
    let removed = m.remove(id, ev).unwrap();
    assert_eq!(m.set_share(id, None), None, "gone from the multi");
    assert_eq!(m.leave_share(id), None);
    let mut e = removed.easy;
    assert_eq!(e.set_share(Some(share)), Ok(()), "out of its multi");
}

/// A transfer run to its end holds no connection and takes a share, still
/// in its multi.
#[test]
fn a_share_is_taken_once_the_transfer_holds_no_connection() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(easy("null://a")), (), ev).unwrap();
    while m.info_read().is_none() {
        m.perform(ev).unwrap();
    }
    assert!(m.easy(id).is_some(), "still in its multi");
    assert!(!m.holds_connection(id));
    let share = crate::share::Share::new().unwrap();
    assert_eq!(m.set_share(id, Some(share.clone())), Some(Ok(())));
    assert!(m.easy(id).unwrap().share().is_some());
    let told = crate::share::Told::new(&share);
    let watched = m.set_share_watched(id, share, told.handler());
    assert_eq!(watched, Some(Ok(())));
    assert_eq!(m.leave_share(id), Some(Ok(())));
    assert!(m.easy(id).unwrap().share().is_none());
}

#[test]
fn a_url_without_a_scheme_is_guessed() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    // Guessed as http, a name the resolver, which knows only literal
    // addresses, cannot resolve.
    let id = m.add(Box::new(easy("example.com/a")), (), ev).unwrap();
    m.perform(ev).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::CouldntResolveHost), 0)]
    );
}

/// Logs every notification and timer call; on `EasyDone(trigger)` it
/// removes `remove`, adds `add` and turns `EasyDone` off if `disable`.
#[derive(Default)]
struct NotifyEvents {
    log: Vec<Notification>,
    timer: Vec<TimerChange>,
    trigger: Option<TransferId>,
    remove: Option<TransferId>,
    add: Option<Easy>,
    disable: bool,
    removed: Vec<Easy>,
    added: Vec<TransferId>,
    read_in_timer: bool,
    read: Vec<(TransferId, Result<(), ErrorKind>)>,
}

impl MultiEvents<NoHost> for NotifyEvents {
    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<NoHost>> {
        Some(self)
    }

    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<NoHost>> {
        Some(self)
    }
}

impl OnTimer<NoHost> for NotifyEvents {
    fn timer(&mut self, cx: &mut EventCx<'_, NoHost>, change: TimerChange) -> Result<(), Abort> {
        self.timer.push(change);
        while self.read_in_timer
            && let Some(m) = cx.info_read()
        {
            self.read.push((m.id, m.result));
        }
        Ok(())
    }
}

impl OnNotify<NoHost> for NotifyEvents {
    fn notify(&mut self, cx: &mut NotifyCx<'_, NoHost>, n: Notification) {
        self.log.push(n);
        if self.trigger.is_none_or(|t| n != Notification::EasyDone(t)) {
            return;
        }
        if let Some(b) = self.remove.take() {
            let removed = cx.remove(b, self).expect("in the multi");
            self.removed.push(*removed.easy);
        }
        if let Some(e) = self.add.take() {
            let id = cx.add(Box::new(e), (), self).expect("added");
            self.added.push(id);
        }
        if self.disable {
            cx.set_notify(NotifyKind::EasyDone, false);
        }
    }
}

/// Says why it failed from a notification, and from a timer change.
struct TellsFailure(Option<TransferId>);

impl MultiEvents<NoHost> for TellsFailure {
    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<NoHost>> {
        Some(self)
    }

    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<NoHost>> {
        Some(self)
    }
}

impl OnTimer<NoHost> for TellsFailure {
    fn timer(&mut self, cx: &mut EventCx<'_, NoHost>, _: TimerChange) -> Result<(), Abort> {
        if let Some(id) = self.0.take() {
            cx.tell_failure(id, b"from a timer");
        }
        Ok(())
    }
}

impl OnNotify<NoHost> for TellsFailure {
    fn notify(&mut self, cx: &mut NotifyCx<'_, NoHost>, n: Notification) {
        if let Notification::EasyDone(id) = n {
            cx.tell_failure(id, b"from a notification");
        }
    }
}

/// A multi's callbacks reach the transfer named to say why it failed, as a
/// `curl_easy_setopt` refused in one does.
#[test]
fn a_multi_s_callbacks_tell_a_transfer_s_failure() {
    let (mut m, _clock) = multi();
    m.set_notify(NotifyKind::EasyDone, true);
    let mut done = easy("null://a");
    let (sink, told) = crate::report::tests_told_sink();
    done.options_mut().callbacks.failure = Some(sink);
    let mut ev = TellsFailure(None);
    let id = m.add(Box::new(done), (), &mut ev).unwrap();
    drive_to_completion(&mut m, id, &mut ev).unwrap().unwrap();
    assert_eq!(*told.lock().unwrap(), [b"from a notification".to_vec()]);

    // Adding another transfer changes the timer.
    let (mut m, _clock) = multi();
    let mut first = easy("stall://a");
    let (sink, told) = crate::report::tests_told_sink();
    first.options_mut().callbacks.failure = Some(sink);
    let id = m.add(Box::new(first), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    let mut ev = TellsFailure(Some(id));
    m.add(Box::new(easy("stall://b")), (), &mut ev).unwrap();
    assert_eq!(*told.lock().unwrap(), [b"from a timer".to_vec()]);
}

fn notifying(m: &mut Multi) {
    m.set_notify(NotifyKind::InfoRead, true);
    m.set_notify(NotifyKind::EasyDone, true);
}

/// The order C's notify callback sees for the same transfers.
#[test]
fn notifications_come_in_the_order_things_happened() {
    let (mut m, _clock) = multi();
    notifying(&mut m);
    let mut ev = NotifyEvents::default();
    let a = m.add(Box::new(easy("null://a")), (), &mut ev).unwrap();
    let b = m.add(Box::new(easy("nope://b")), (), &mut ev).unwrap();
    let c = m.add(Box::new(easy("null://c")), (), &mut ev).unwrap();
    ev.trigger = Some(a);
    m.perform(&mut ev).unwrap();
    assert_eq!(
        ev.log,
        [
            Notification::EasyDone(a),
            Notification::InfoRead,
            Notification::EasyDone(b),
            Notification::EasyDone(c),
        ]
    );
    assert_eq!(m.notify.len(), 0, "delivered and gone");
}

/// Room for notifications past what was reserved is had as needed; one
/// that finds none fails the pass's delivery, which delivers none and
/// says the multi ran out of memory. Nothing more is queued until then,
/// and what was queued is delivered at the next (`Curl_mntfy_add`'s and
/// `Curl_mntfy_dispatch_all`'s `failure`).
#[test]
fn a_notification_without_room_fails_the_delivery() {
    let (mut m, _clock) = multi();
    notifying(&mut m);
    let mut ev = NotifyEvents::default();
    let a = m.add(Box::new(easy("stall://a")), (), &mut ev).unwrap();
    // Far more than the room reserved at add.
    for _ in 0..1000 {
        assert!(m.notify.push(Notification::EasyDone(a), true));
    }
    m.perform(&mut ev).unwrap();
    assert_eq!(ev.log, [Notification::EasyDone(a); 1000]);
    ev.log.clear();
    assert!(m.notify.push(Notification::EasyDone(a), true));
    m.notify.fail();
    assert!(
        !m.notify.push(Notification::EasyDone(a), true),
        "nothing queued after"
    );
    assert_eq!(m.perform(&mut ev), Err(MultiErrorKind::OutOfMemory));
    assert_eq!(ev.log, []);
    m.perform(&mut ev).unwrap();
    assert_eq!(ev.log, [Notification::EasyDone(a)]);
}

/// The internal trace's text, as it was written.
#[derive(Clone, Default)]
struct InternalText(std::sync::Arc<curl_alloc::Lock<Vec<u8>>>);

impl crate::handler::TextSink for InternalText {
    fn write(&self, text: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(text);
    }
}

/// Notifications traced as C's debug build traces them (`[NTFY]`): a
/// transfer's EASY_DONE is added on the transfer as it enters DONE, or
/// COMPLETED when it skipped DONE; INFO_READ is added, and each delivery
/// told, on the internal handle; nothing is added or told when the host
/// takes no notifications, as C without a notify callback. The C build's
/// lines for a `file://` transfer that fails and one that succeeds, the
/// notifications enabled and its internal handle verbose:
/// `[COMPLETED] [NTFY] add 1 for xfer 1`, `[NTFY] add 0 for xfer 0`,
/// `[DONE] [NTFY] add 1 for xfer 2`, then `[NTFY] dispatch 1 to xfer 1`,
/// `[NTFY] dispatch 0 to xfer 0`, `[NTFY] dispatch 1 to xfer 2`.
#[test]
fn notifications_are_traced_as_they_are_added_and_delivered() {
    for wanted in [true, false] {
        let (mut m, _clock) = multi();
        notifying(&mut m);
        let internal = InternalText::default();
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        m.trace_internally_to(
            components,
            crate::handler::Handler::text(internal.clone()).unwrap(),
        );
        let (fails, failing) = traced("nope://b");
        let (works, working) = traced("null://a");
        let mut ev = NotifyEvents::default();
        let mut ignoring = NoEvents;
        let ev: &mut dyn MultiEvents<NoHost> = if wanted { &mut ev } else { &mut ignoring };
        let b = m.add(Box::new(tracing(fails, b"multi")), (), ev).unwrap();
        let a = m.add(Box::new(tracing(works, b"multi")), (), ev).unwrap();
        m.perform(ev).unwrap();
        assert_eq!(messages(&mut m).len(), 2);
        let (b, a) = (super::c_mid(&m.slots, b), super::c_mid(&m.slots, a));
        let failing = trace_of(&failing);
        let working = trace_of(&working);
        let inner = String::from_utf8(internal.0.lock().unwrap().clone()).unwrap();
        let inner: Vec<&str> = inner.lines().filter(|l| l.contains("[NTFY]")).collect();
        if !wanted {
            let all = failing.iter().chain(&working);
            assert!(
                !all.clone().any(|l| l.contains("[NTFY]")),
                "{failing:#?} {working:#?}"
            );
            assert!(inner.is_empty(), "{inner:#?}");
            continue;
        }
        let after = |trace: &[String], line: &str| {
            let at = trace
                .iter()
                .position(|l| l == line)
                .unwrap_or_else(|| panic!("{line} in {trace:#?}"));
            trace[at + 1].clone()
        };
        // Said as each goes through COMPLETED, its timers cleared first
        // (`mstate_process_completed`).
        for (trace, mid) in [(&failing, b), (&working, a)] {
            assert_eq!(
                after(trace, "[MULTI] [COMPLETED] [TIMEOUT] all cleared\n"),
                format!("[MULTI] [COMPLETED] [NTFY] add 1 for xfer {mid}\n"),
            );
        }
        assert_eq!(
            inner,
            [
                "* [MULTI] [NTFY] add 0 for xfer 0".to_owned(),
                format!("* [MULTI] [NTFY] dispatch 1 to xfer {b}"),
                "* [MULTI] [NTFY] dispatch 0 to xfer 0".to_owned(),
                format!("* [MULTI] [NTFY] dispatch 1 to xfer {a}"),
            ]
        );
    }
}

#[test]
fn info_read_is_notified_again_once_every_message_is_read() {
    let (mut m, _clock) = multi();
    notifying(&mut m);
    let mut ev = NotifyEvents::default();
    let a = m.add(Box::new(easy("null://a")), (), &mut ev).unwrap();
    ev.trigger = Some(a);
    m.perform(&mut ev).unwrap();
    let b = m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    m.perform(&mut ev).unwrap();
    assert_eq!(messages(&mut m).len(), 2);
    let c = m.add(Box::new(easy("null://c")), (), &mut ev).unwrap();
    m.perform(&mut ev).unwrap();
    assert_eq!(
        ev.log,
        [
            Notification::EasyDone(a),
            Notification::InfoRead,
            Notification::EasyDone(b),
            Notification::EasyDone(c),
            Notification::InfoRead,
        ]
    );
}

#[test]
fn notifications_are_off_until_enabled() {
    let (mut m, _clock) = multi();
    let mut ev = NotifyEvents::default();
    m.add(Box::new(easy("null://a")), (), &mut ev).unwrap();
    m.set_notify(NotifyKind::EasyDone, true);
    m.set_notify(NotifyKind::EasyDone, false);
    m.perform(&mut ev).unwrap();
    assert_eq!(ev.log, []);
    m.set_notify(NotifyKind::InfoRead, true);
    m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    messages(&mut m);
    m.perform(&mut ev).unwrap();
    assert_eq!(ev.log, [Notification::InfoRead]);
}

#[test]
fn a_kind_turned_off_before_delivery_is_dropped() {
    let (mut m, _clock) = multi();
    notifying(&mut m);
    let mut ev = NotifyEvents::default();
    let a = m.add(Box::new(easy("null://a")), (), &mut ev).unwrap();
    m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    ev.trigger = Some(a);
    ev.disable = true;
    m.perform(&mut ev).unwrap();
    assert_eq!(ev.log, [Notification::EasyDone(a), Notification::InfoRead]);
}

/// C drops a removed transfer's notification as stale.
#[test]
fn a_removed_transfer_s_notification_reaches_no_one() {
    let (mut m, _clock) = multi();
    notifying(&mut m);
    let mut ev = NotifyEvents::default();
    let a = m.add(Box::new(easy("null://a")), (), &mut ev).unwrap();
    let b = m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    ev.trigger = Some(a);
    ev.remove = Some(b);
    ev.add = Some(easy("null://c"));
    m.perform(&mut ev).unwrap();
    let c = ev.added[0];
    assert_eq!(ev.log, [Notification::EasyDone(a), Notification::InfoRead]);
    assert_eq!(
        ev.removed[0].options().url(),
        Some(&b"null://b"[..]),
        "the removed transfer's Easy comes back"
    );
    // Added from the callback: the timer heard of it inside the add, and
    // it runs at the next pass.
    assert_eq!(ev.timer.last(), Some(&SET_NOW));
    m.perform(&mut ev).unwrap();
    assert_eq!(ev.log[2..], [Notification::EasyDone(c)]);
}

#[test]
fn the_timer_callback_can_read_messages() {
    let (mut m, _clock) = multi();
    let mut ev = NotifyEvents::default();
    let a = m.add(Box::new(easy("nope://a")), (), &mut ev).unwrap();
    m.perform(&mut ev).unwrap();
    ev.read_in_timer = true;
    m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    assert_eq!(ev.read, [(a, Err(ErrorKind::UnsupportedProtocol))]);
}

#[test]
fn socket_action_delivers_notifications() {
    let (mut m, clock) = multi();
    m.set_notify(NotifyKind::EasyDone, true);
    let mut ev = NotifyEvents::default();
    let id = m.add(Box::new(stall_within(10)), (), &mut ev).unwrap();
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(ev.log, []);
    clock.advance(Duration::from_millis(10));
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    assert_eq!(ev.log, [Notification::EasyDone(id)]);
}

/// Calls every context method from inside the callbacks and records what
/// it saw.
#[derive(Default)]
struct Probe {
    target: Option<TransferId>,
    in_timer: Vec<String>,
    in_notify: Vec<String>,
}

fn probe_options(options: Option<&Options>) -> String {
    format!("{:?}", options.and_then(Options::url).map(<[u8]>::to_vec))
}

impl MultiEvents<NoHost> for Probe {
    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<NoHost>> {
        Some(self)
    }

    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<NoHost>> {
        Some(self)
    }
}

impl OnTimer<NoHost> for Probe {
    fn timer(&mut self, cx: &mut EventCx<'_, NoHost>, _: TimerChange) -> Result<(), Abort> {
        let Some(id) = self.target else { return Ok(()) };
        let c = cx.counts();
        self.in_timer
            .push(format!("counts {} {}", c.running, c.current));
        self.in_timer.push(probe_options(cx.options(id)));
        cx.options_mut(id)
            .unwrap()
            .set_url(Some(b"null://changed"))
            .unwrap();
        let before = cx.rtsp(id).map(|r| r.next_client_cseq());
        cx.rtsp_mut(id).unwrap().unwrap().set_next_client_cseq(9);
        let after = cx.rtsp(id).map(|r| r.next_client_cseq());
        self.in_timer.push(format!("rtsp {before:?} {after:?}"));
        let session = crate::easy::RtspSession::given(b"timer".to_vec());
        cx.set_rtsp_session(id, Some(session)).unwrap().unwrap();
        let told = cx.rtsp_session(id).unwrap().map(|s| s.told().to_vec());
        self.in_timer.push(format!(
            "session {:?}",
            told.as_deref().map(std::str::from_utf8)
        ));
        let dup = cx.duplicate(id).unwrap().unwrap();
        self.in_timer.push(probe_options(Some(dup.options())));
        cx.set_notify(NotifyKind::EasyDone, true);
        cx.conn_limits_mut().max_host = NonZeroU32::new(7);
        Ok(())
    }
}

impl OnNotify<NoHost> for Probe {
    fn notify(&mut self, cx: &mut NotifyCx<'_, NoHost>, n: Notification) {
        let Notification::EasyDone(id) = n else {
            return;
        };
        let c = cx.counts();
        self.in_notify
            .push(format!("counts {} {}", c.running, c.current));
        self.in_notify.push(format!("timeout {:?}", cx.timeout()));
        self.in_notify.push(probe_options(cx.options(id)));
        cx.options_mut(id)
            .unwrap()
            .set_url(Some(b"null://again"))
            .unwrap();
        let before = cx.rtsp(id).map(|r| r.next_server_cseq());
        cx.rtsp_mut(id).unwrap().unwrap().set_next_server_cseq(11);
        let after = cx.rtsp(id).map(|r| r.next_server_cseq());
        self.in_notify.push(format!("rtsp {before:?} {after:?}"));
        let session = crate::easy::RtspSession::given(b"notify".to_vec());
        cx.set_rtsp_session(id, Some(session)).unwrap().unwrap();
        let told = cx.rtsp_session(id).unwrap().map(|s| s.told().to_vec());
        self.in_notify.push(format!(
            "session {:?}",
            told.as_deref().map(std::str::from_utf8)
        ));
        let dup = cx.duplicate(id).unwrap().unwrap();
        self.in_notify.push(probe_options(Some(dup.options())));
        let read = cx.info_read().map(|m| m.id);
        self.in_notify.push(format!("read {}", read == Some(id)));
        cx.conn_limits_mut().max_total = NonZeroU32::new(8);
    }
}

#[test]
fn callbacks_reach_the_multi_through_their_contexts() {
    let (mut m, _clock) = multi();
    let mut ev = Probe::default();
    let first = m.add(Box::new(stall_within(5000)), (), &mut ev).unwrap();
    m.perform(&mut ev).unwrap();
    ev.target = Some(first);
    // The timer hears of the add, and changes the first transfer's URL.
    let id = m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    let url = |o: &str| format!("{:?}", Some(o.as_bytes().to_vec()));
    assert_eq!(
        ev.in_timer,
        [
            "counts 2 2".to_owned(),
            url("stall://a"),
            "rtsp Some(0) Some(9)".to_owned(),
            "session Some(Ok(\"timer\"))".to_owned(),
            url("null://changed")
        ]
    );
    ev.target = None;
    m.perform(&mut ev).unwrap();
    assert_eq!(
        ev.in_notify,
        [
            "counts 1 2".to_owned(),
            "timeout Some(5s)".to_owned(),
            url("null://b"),
            "rtsp Some(0) Some(11)".to_owned(),
            "session Some(Ok(\"notify\"))".to_owned(),
            url("null://again"),
            "read true".to_owned(),
        ]
    );
    assert_eq!(
        m.easy(id).unwrap().options().url(),
        Some(&b"null://again"[..])
    );
    assert_eq!(m.easy(id).unwrap().rtsp().next_server_cseq(), 11);
    assert_eq!(m.easy(first).unwrap().rtsp().next_client_cseq(), 9);
    let told = |t| m.easy(t).unwrap().rtsp_session().map(|s| s.told().to_vec());
    assert_eq!(told(first).as_deref(), Some(&b"timer"[..]));
    assert_eq!(told(id).as_deref(), Some(&b"notify"[..]));
    let limits = m.conn_limits_mut();
    let n = NonZeroU32::new;
    assert_eq!((limits.max_host, limits.max_total), (n(7), n(8)));
}

/// Sets a transfer's URL from the timer and from a notification, as
/// `curl_easy_setopt(CURLOPT_URL)` does from them, and has it reported,
/// then forgets it, as `CURLOPT_CURLU` does; and counts the owners the
/// timer reaches.
#[derive(Default)]
struct ShowsUrl {
    target: Option<TransferId>,
    /// Where, whether the URL set was reported, and whether any was once
    /// forgotten.
    seen: Vec<(&'static str, bool, bool)>,
    owners: Vec<usize>,
}

impl MultiEvents<NoHost> for ShowsUrl {
    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<NoHost>> {
        Some(self)
    }

    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<NoHost>> {
        Some(self)
    }
}

impl OnTimer<NoHost> for ShowsUrl {
    fn timer(&mut self, cx: &mut EventCx<'_, NoHost>, _: TimerChange) -> Result<(), Abort> {
        let Some(id) = self.target else { return Ok(()) };
        self.owners.push(cx.owners().count());
        cx.options_mut(id)
            .unwrap()
            .set_url(Some(b"null://timer"))
            .unwrap();
        cx.show_set_url(id);
        let shown = cx.info(id).unwrap().shows_set_url();
        cx.forget_url(id);
        let report = cx.info(id).unwrap();
        let kept = report.shows_set_url() || report.url().is_some();
        self.seen.push(("timer", shown, kept));
        Ok(())
    }
}

impl OnNotify<NoHost> for ShowsUrl {
    fn notify(&mut self, cx: &mut NotifyCx<'_, NoHost>, n: Notification) {
        let Notification::EasyDone(id) = n else {
            return;
        };
        cx.options_mut(id)
            .unwrap()
            .set_url(Some(b"null://notify"))
            .unwrap();
        cx.show_set_url(id);
        let shown = cx.info(id).unwrap().shows_set_url();
        cx.forget_url(id);
        let report = cx.info(id).unwrap();
        let kept = report.shows_set_url() || report.url().is_some();
        self.seen.push(("notify", shown, kept));
    }
}

/// A multi's callbacks set the URL a transfer reports, and take it away,
/// running or done; the timer reaches every transfer's owner.
#[test]
fn callbacks_show_and_forget_a_transfer_s_url() {
    let (mut m, _clock) = multi();
    m.set_notify(NotifyKind::EasyDone, true);
    let mut ev = ShowsUrl::default();
    let first = m.add(Box::new(stall_within(5000)), (), &mut ev).unwrap();
    m.perform(&mut ev).unwrap();
    assert!(m.easy(first).unwrap().report().url().is_some(), "started");
    ev.target = Some(first);
    // The timer hears of the add.
    m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    ev.target = None;
    m.perform(&mut ev).unwrap();
    assert_eq!(
        (&ev.owners[..], &ev.seen[..]),
        (
            &[2][..],
            &[("timer", true, false), ("notify", true, false)][..]
        )
    );
}

fn multi_with_waker() -> (Multi, ManualClock, TryArc<Waker>) {
    let clock = ManualClock::new().unwrap();
    let waker = TryArc::try_new(Waker::new().unwrap()).unwrap();
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(FakeNet::new(clock.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: Some(waker.clone()),
    };
    (Multi::with_env(env).unwrap(), clock, waker)
}

/// How far `f` moved the clock: how long a wait over `FakeNet` slept.
fn slept(clock: &ManualClock, f: impl FnOnce()) -> Duration {
    let start = clock.now();
    f();
    clock.now().since(start)
}

#[test]
fn wait_with_nothing_to_wait_for_returns_at_once() {
    let (mut m, clock) = multi();
    let max = Duration::from_secs(3);
    let took = slept(&clock, || {
        assert_eq!(m.wait(&mut [], max, WaitMode::Wait, &mut NoEvents), Ok(0));
    });
    assert_eq!(took, Duration::ZERO);
}

#[test]
fn poll_sleeps_out_its_timeout_with_nothing_to_wait_for() {
    let (mut m, clock) = multi();
    let max = Duration::from_secs(3);
    let took = slept(&clock, || {
        assert_eq!(m.wait(&mut [], max, WaitMode::Poll, &mut NoEvents), Ok(0));
    });
    assert_eq!(took, max);
}

#[test]
fn the_multi_s_own_timeout_cuts_a_wait_short() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    m.add(Box::new(stall_within(1500)), (), ev).unwrap();
    let max = Duration::from_secs(10);
    let took = slept(&clock, || {
        m.wait(&mut [], max, WaitMode::Poll, &mut NoEvents).unwrap();
    });
    assert_eq!(took, Duration::ZERO, "a transfer to run: no wait at all");
    m.perform(ev).unwrap();
    let took = slept(&clock, || {
        m.wait(&mut [], max, WaitMode::Poll, &mut NoEvents).unwrap();
    });
    assert_eq!(took, Duration::from_millis(1500));
}

#[test]
fn ready_extra_descriptors_are_reported_in_their_entries() {
    use std::io::Write as _;
    let (mut m, clock) = multi();
    let (mut a, b) = crate::conn::io::stream_pair();
    let (_c, d) = crate::conn::io::stream_pair();
    a.write_all(b"x").unwrap();
    let mut extra = [
        PollFd::new(crate::conn::io::pair_socket(&d), Events::IN),
        PollFd::new(crate::conn::io::pair_socket(&b), Events::IN),
    ];
    let max = Duration::from_secs(3);
    let took = slept(&clock, || {
        assert_eq!(
            m.wait(&mut extra, max, WaitMode::Wait, &mut NoEvents),
            Ok(1)
        );
    });
    assert_eq!(took, Duration::ZERO);
    assert!(extra[0].revents().is_empty());
    assert!(extra[1].revents().contains(Events::IN));
}

/// More descriptors than fit on the stack are waited on all the same:
/// eleven of the application's, and eleven transfers' sockets.
#[test]
fn a_wait_takes_more_than_fit_on_the_stack() {
    use std::io::Write as _;
    let (mut m, _clock) = multi();
    let pairs: Vec<_> = (0..11).map(|_| crate::conn::io::stream_pair()).collect();
    (&pairs[10].0).write_all(b"x").unwrap();
    let mut extra: Vec<PollFd<'_>> = pairs
        .iter()
        .map(|(_, b)| PollFd::new(crate::conn::io::pair_socket(b), Events::IN))
        .collect();
    assert_eq!(
        m.wait(
            &mut extra,
            Duration::from_secs(3),
            WaitMode::Wait,
            &mut NoEvents
        ),
        Ok(1)
    );
    assert!(extra[10].revents().contains(Events::IN));

    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 8999));
    let mut net = FakeNet::new(clock.clone()).with_peer(at, crate::conn::io::Peer::Accepts);
    for _ in 0..11 {
        net = net.with_conversation(at, crate::conn::io::Conversation::replies(&[], false));
    }
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let ev = &mut NoEvents;
    for _ in 0..11 {
        m.add(Box::new(easy("http://127.0.0.1:8999/")), (), ev)
            .unwrap();
    }
    for _ in 0..5 {
        m.perform(ev).unwrap();
    }
    assert_eq!(
        m.wait(&mut [], Duration::ZERO, WaitMode::Wait, &mut NoEvents),
        Ok(0)
    );
    // Polled, none ready: the wait takes its time, where one that lost
    // the sockets would have nothing to wait on and return at once.
    let took = slept(&clock, || {
        assert_eq!(
            m.wait(
                &mut [],
                Duration::from_secs(3),
                WaitMode::Wait,
                &mut NoEvents
            ),
            Ok(0)
        );
    });
    assert!(took > Duration::ZERO, "the transfers' sockets were polled");
}

#[test]
fn a_wake_ends_a_wait_without_counting_and_is_consumed() {
    let (mut m, clock, waker) = multi_with_waker();
    let max = Duration::from_secs(3);
    assert!(m.waker().is_some_and(|w| TryArc::ptr_eq(&w, &waker)));
    waker.wake().unwrap();
    // A wait that would not wait leaves the wake pending.
    assert_eq!(m.wait(&mut [], max, WaitMode::Wait, &mut NoEvents), Ok(0));
    let took = slept(&clock, || {
        assert_eq!(m.wait(&mut [], max, WaitMode::Poll, &mut NoEvents), Ok(0));
    });
    assert_eq!(took, Duration::ZERO, "woken");
    let took = slept(&clock, || {
        assert_eq!(m.wait(&mut [], max, WaitMode::Poll, &mut NoEvents), Ok(0));
    });
    assert_eq!(took, max, "the wake was consumed");
}

/// A network whose every poll fails.
struct BrokenNet;

impl Net for BrokenNet {
    fn socket_knobs(&mut self) -> crate::conn::knobs::SocketKnobs {
        crate::conn::knobs::SocketKnobs::NONE
    }

    fn poll(
        &mut self,
        _: &mut [crate::conn::io::SocketPoll<'_>],
        _: &mut [PollFd<'_>],
        _: Duration,
    ) -> std::io::Result<u32> {
        Err(std::io::Error::from_raw_os_error(9))
    }

    fn open(
        &mut self,
        _: &crate::conn::io::Remote,
        _kind: crate::conn::io::SocketKind,
    ) -> std::io::Result<Box<dyn crate::conn::io::Socket>> {
        Err(std::io::Error::from_raw_os_error(9))
    }

    fn close(&mut self, socket: crate::conn::io::Sock) {
        socket.close_with(drop);
    }

    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn crate::conn::io::Resolver)) {
        f(&mut crate::conn::io::AtOnce(|_: &[u8], _| {
            Err(crate::conn::io::ResolveFailure::Failed)
        }));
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

#[test]
fn a_failed_poll_is_unrecoverable() {
    let env = Env {
        clock: Box::new(ManualClock::new().unwrap()),
        net: Box::new(BrokenNet),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    assert_eq!(
        m.wait(
            &mut [],
            Duration::from_secs(1),
            WaitMode::Poll,
            &mut NoEvents
        ),
        Err(MultiErrorKind::UnrecoverablePoll)
    );
}

#[test]
fn driving_a_transfer_to_completion_leaves_others_messages() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    let sibling = m.add(Box::new(easy("nope://a")), (), ev).unwrap();
    let id = m.add(Box::new(stall_within(2500)), (), ev).unwrap();
    let took = slept(&clock, || {
        assert_eq!(
            drive_to_completion(&mut m, id, ev),
            Ok(Err(ErrorKind::OperationTimedout))
        );
    });
    assert_eq!(
        took,
        Duration::from_millis(2500),
        "the waits slept until the limit"
    );
    assert_eq!(
        messages(&mut m),
        [(sibling.index(), Err(ErrorKind::UnsupportedProtocol), 0)],
        "the driven transfer's message is read, the sibling's is not"
    );
    let done = m.add(Box::new(easy("null://b")), (), ev).unwrap();
    assert_eq!(drive_to_completion(&mut m, done, ev), Ok(Ok(())));
    m.remove(done, ev).unwrap();
    assert_eq!(
        drive_to_completion(&mut m, done, ev),
        Err(MultiErrorKind::BadEasyHandle)
    );
}

/// Takes `victim` out of the multi when it is reported done.
struct RemoveWhenDone {
    victim: TransferId,
    removed: bool,
}

impl MultiEvents<NoHost> for RemoveWhenDone {
    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<NoHost>> {
        Some(self)
    }
}

impl OnNotify<NoHost> for RemoveWhenDone {
    fn notify(&mut self, cx: &mut NotifyCx<'_, NoHost>, n: Notification) {
        if n == Notification::EasyDone(self.victim) {
            self.removed = cx.remove(self.victim, &mut NoEvents).is_some();
        }
    }
}

#[test]
fn driving_a_transfer_a_callback_takes_out_is_an_error() {
    let (mut m, _clock) = multi();
    m.set_notify(NotifyKind::EasyDone, true);
    let id = m
        .add(Box::new(stall_within(1500)), (), &mut NoEvents)
        .unwrap();
    let ev = &mut RemoveWhenDone {
        victim: id,
        removed: false,
    };
    assert_eq!(
        drive_to_completion(&mut m, id, ev),
        Err(MultiErrorKind::BadEasyHandle)
    );
    assert!(ev.removed);
}

fn us(n: u64) -> Duration {
    Duration::from_micros(n)
}

/// The phases of a transfer that times out exchanging: each reached at
/// once, so a microsecond; no response, so no STARTTRANSFER; the total
/// from its first run to its end.
#[test]
fn a_report_times_the_phases_a_transfer_reached() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(stall_within(1000)), (), ev).unwrap();
    clock.advance(Duration::from_millis(5));
    m.perform(ev).unwrap();
    clock.advance(Duration::from_millis(1000));
    m.perform(ev).unwrap();
    let t = *m.easy(id).unwrap().report().timings();
    assert_eq!(t.total(), Duration::from_secs(1), "from the first run");
    assert_eq!(
        [t.namelookup(), t.pretransfer(), t.posttransfer()],
        [us(1); 3]
    );
    assert_eq!(t.starttransfer(), Duration::ZERO, "nothing received");
    assert_eq!(
        [t.connect(), t.appconnect(), t.queue()],
        [Duration::ZERO; 3]
    );
}

/// A URL that parses but grows past C's limit when read back fails its
/// transfer as `URL_MALFORMAT`, saying nothing, as C fails it at the
/// read-back; the report keeps no URL.
#[test]
fn a_url_too_long_to_read_back_fails_its_transfer() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    // `file:/x` reads back as `file:///x`: two bytes longer.
    let mut url = b"file:/".to_vec();
    url.resize(7_999_999, b'a');
    let (e, lines) = traced(std::str::from_utf8(&url).unwrap());
    let id = m.add(Box::new(e), (), ev).unwrap();
    m.perform(ev).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::UrlMalformat), 0)]
    );
    assert!(
        trace_of(&lines).iter().all(|l| !l.contains("URL")),
        "{:?}",
        trace_of(&lines)
    );
    assert_eq!(m.easy(id).unwrap().report().url(), None);
    // An empty query is read back with its `?` (`CURLU_GET_EMPTY`): one
    // byte that takes this URL to the limit.
    let mut url = b"file:/".to_vec();
    url.resize(7_999_997, b'a');
    url.push(b'?');
    let (e, _) = traced(std::str::from_utf8(&url).unwrap());
    let id = m.add(Box::new(e), (), ev).unwrap();
    m.perform(ev).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::UrlMalformat), 0)]
    );
}

/// A URL refused is reported as C's getinfo reads it back: its dots kept
/// where the handle keeps paths as they are, removed otherwise; one the
/// transfer refused to parse, here for its user, read back by getinfo's
/// own parse, which takes the user and drops it (`effective_url`; the C
/// build reports each as below).
#[test]
fn a_refused_url_is_reported_with_its_path_as_the_handle_keeps_it() {
    let (mut m, _clock) = multi();
    let ev = &mut NoEvents;
    for (url, no_user, as_is, want) in [
        ("foo://h/a/../b", false, true, &b"foo://h/a/../b"[..]),
        ("foo://h/a/../b", false, false, b"foo://h/b"),
        (
            "http://u@127.0.0.1:1/a/../b",
            true,
            true,
            b"http://127.0.0.1:1/a/../b",
        ),
        (
            "http://u@127.0.0.1:1/a/../b",
            true,
            false,
            b"http://127.0.0.1:1/b",
        ),
    ] {
        let mut e = easy(url);
        e.options_mut().url_rules.path_as_is = as_is;
        e.options_mut().url_rules.disallow_user = no_user;
        let id = m.add(Box::new(e), (), ev).unwrap();
        m.perform(ev).unwrap();
        let done = messages(&mut m);
        assert!(done.len() == 1 && done[0].1.is_err(), "{url}: {done:?}");
        assert_eq!(
            m.easy(id).unwrap().report().url(),
            Some(want),
            "{url} {as_is}"
        );
        m.remove(id, ev).unwrap();
    }
}

/// A transfer that ends before it got to make its request gets none of
/// the request's times, which it never reached (`mstate_process_completed`
/// from before DO).
#[test]
fn a_transfer_failing_before_its_request_gets_no_request_times() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    let no_url = m.add(Box::new(Easy::new()), (), ev).unwrap();
    let unsupported = m.add(Box::new(easy("nope://a")), (), ev).unwrap();
    clock.advance(Duration::from_millis(5));
    m.perform(ev).unwrap();
    for id in [no_url, unsupported] {
        let t = *m.easy(id).unwrap().report().timings();
        assert_eq!(
            [t.pretransfer(), t.posttransfer(), t.starttransfer()],
            [Duration::ZERO; 3]
        );
        assert_eq!(t.namelookup(), Duration::ZERO);
        assert_eq!(
            t.total(),
            Duration::ZERO,
            "it ended where it began, with no phase to hold"
        );
    }
}

/// One the dead multi ends before it ever ran gets a report all the same.
#[test]
fn a_transfer_a_dead_multi_ends_unstarted_gets_a_report() {
    let (mut m, clock) = multi();
    let mut ev = RecordingEvents {
        abort_at: Some(2),
        ..RecordingEvents::default()
    };
    let id = m.add(Box::new(easy("null://a")), (), &mut ev).unwrap();
    // A later add moves the wake-up, and that timer call aborts.
    clock.advance(Duration::from_millis(1));
    let refused = m.add(Box::new(easy("null://b")), (), &mut ev).unwrap_err();
    assert_eq!(refused.kind, MultiErrorKind::AbortedByCallback);
    m.perform(&mut ev).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::AbortedByCallback), 0)]
    );
    let t = *m.easy(id).unwrap().report().timings();
    assert_eq!(
        [t.pretransfer(), t.posttransfer(), t.starttransfer()],
        [Duration::ZERO; 3],
        "a request never begun"
    );
}

/// Each run of an `Easy` gets a fresh report; a copy and a reset start
/// with none.
#[test]
fn every_run_reports_afresh() {
    let (mut m, clock) = multi();
    let ev = &mut NoEvents;
    let id = m.add(Box::new(stall_within(1000)), (), ev).unwrap();
    m.perform(ev).unwrap();
    clock.advance(Duration::from_millis(1000));
    m.perform(ev).unwrap();
    let mut e = m.remove(id, ev).unwrap().easy;
    assert_eq!(e.report().timings().total(), Duration::from_secs(1));
    assert_eq!(
        e.try_clone().unwrap().report().timings().total(),
        Duration::ZERO
    );
    e.options_mut().limits.total = None;
    e.options_mut().set_url(Some(b"null://a")).unwrap();
    let id = m.add(e, (), ev).unwrap();
    m.perform(ev).unwrap();
    let mut e = m.remove(id, ev).unwrap().easy;
    assert_eq!(
        e.report().timings().total(),
        us(1),
        "the second run's, done in no time, holding its phases"
    );
    assert_eq!(e.report().timings().pretransfer(), us(1));
    e.reset();
    assert_eq!(e.report().timings().pretransfer(), Duration::ZERO);
}

/// What the timer and notify callbacks read of a failed transfer.
#[derive(Default)]
struct Inspect {
    target: Option<TransferId>,
    timer_failure: Option<Vec<u8>>,
    notify_failure: Option<Vec<u8>>,
    owner_seen: bool,
    pause: Option<Result<(), ErrorKind>>,
}

impl MultiEvents<NoHost> for Inspect {
    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<NoHost>> {
        Some(self)
    }

    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<NoHost>> {
        Some(self)
    }
}

impl OnTimer<NoHost> for Inspect {
    fn timer(&mut self, cx: &mut EventCx<'_, NoHost>, _: TimerChange) -> Result<(), Abort> {
        if let Some(id) = self.target
            && let Some(why) = cx.info(id).and_then(|r| r.failure())
        {
            self.timer_failure = Some(why.to_vec());
        }
        Ok(())
    }
}

impl OnNotify<NoHost> for Inspect {
    fn notify(&mut self, cx: &mut NotifyCx<'_, NoHost>, n: Notification) {
        let Notification::EasyDone(id) = n else {
            return;
        };
        if Some(id) != self.target {
            return;
        }
        self.notify_failure = cx.info(id).and_then(|r| r.failure().map(<[u8]>::to_vec));
        self.owner_seen = cx.owner(id).is_some();
        self.pause = Some(cx.pause(id, PauseRequest::CONT, &mut NoEvents));
    }
}

/// The callbacks read a transfer's report and owner by its id, and a
/// completed one has nothing to pause; the multi walks its transfers and
/// counts their unread messages.
#[test]
fn callbacks_read_reports_and_the_multi_counts_messages() {
    let (mut m, _clock) = multi();
    let mut ev = Inspect::default();
    m.set_notify(NotifyKind::EasyDone, true);
    let missing = m
        .add(
            Box::new(easy("file:///nonexistent/curl-core-test")),
            (),
            &mut ev,
        )
        .unwrap();
    let other = m.add(Box::new(easy("null://b")), (), &mut ev).unwrap();
    assert_eq!(m.census().unread, 0);
    let walked: Vec<_> =
        std::iter::successors(m.next_transfer(None), |&id| m.next_transfer(Some(id))).collect();
    assert_eq!(walked, [missing, other]);
    assert!(m.owner(missing).is_some());
    ev.target = Some(missing);
    m.perform(&mut ev).unwrap();
    let why = b"Could not open file /nonexistent/curl-core-test".to_vec();
    assert_eq!(ev.notify_failure.as_ref(), Some(&why));
    assert!(ev.owner_seen);
    assert_eq!(ev.pause, Some(Err(ErrorKind::BadFunctionArgument)));
    assert_eq!(m.census().unread, 2);
    m.info_read().unwrap();
    assert_eq!(m.census().unread, 1);
    // The timer hears of the remove, and reads the transfer left.
    m.remove(other, &mut ev).unwrap();
    assert_eq!(ev.timer_failure, Some(why));
    assert_eq!(m.census().unread, 0);
    assert_eq!(m.next_transfer(Some(missing)), None);
    assert!(m.owner(other).is_none());
}

/// Keeps the trace's text lines.
#[derive(Clone, Default)]
struct TextLines(std::sync::Arc<curl_alloc::Lock<Vec<String>>>);

impl crate::handler::DebugHandler for TextLines {
    fn debug(&self, _: &mut TransferCx<'_>, kind: crate::handler::DebugKind, data: &[u8]) {
        if kind == crate::handler::DebugKind::Text {
            let line = String::from_utf8(data.to_vec()).unwrap();
            self.0.lock().unwrap().push(line);
        }
    }
}

/// The internal trace, its lines among a transfer's.
impl crate::handler::TextSink for TextLines {
    fn write(&self, text: &[u8]) {
        let line = String::from_utf8(text.to_vec()).unwrap();
        self.0.lock().unwrap().push(line);
    }
}

/// Keeps the trace's text lines as their bytes, which need not be text.
#[derive(Clone, Default)]
struct RawLines(std::sync::Arc<curl_alloc::Lock<Vec<Vec<u8>>>>);

impl crate::handler::DebugHandler for RawLines {
    fn debug(&self, _: &mut TransferCx<'_>, kind: crate::handler::DebugKind, data: &[u8]) {
        if kind == crate::handler::DebugKind::Text {
            self.0.lock().unwrap().push(data.to_vec());
        }
    }
}

/// A multi over fake peers: 127.0.0.1 port 1 accepts, 2 refuses, 3 never
/// answers, 4 accepts after 5 ms.
fn networked() -> (Multi, ManualClock) {
    use crate::conn::io::Peer;
    let clock = ManualClock::new().unwrap();
    let at = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let net = FakeNet::new(clock.clone())
        .with_peer(at(1), Peer::Accepts)
        .with_peer(at(2), Peer::Refuses)
        .with_peer(at(3), Peer::Silent)
        .with_peer(at(4), Peer::AcceptsAfter(Duration::from_millis(5)))
        .with_peer(
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1)),
            Peer::Accepts,
        )
        .with_peer(
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 2)),
            Peer::Refuses,
        )
        .with_peer(
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 4)),
            Peer::Silent,
        )
        .with_name("v4.test", &[[127, 0, 0, 1].into()])
        .with_name(
            "many.test",
            &(1..=8).map(|n| [127, 0, 0, n].into()).collect::<Vec<_>>(),
        );
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), clock)
}

/// A resolve the resolver answers later is waited for: the transfer
/// stays in its setup, connecting nowhere, until the answer comes, and is
/// then run again, by `socket_action` as by `perform`, as C's admin handle
/// dispatches the thread queue's answers. A transfer removed while it
/// waits cancels its resolve.
#[test]
fn a_late_answer_is_waited_for() {
    use crate::conn::io::{Late, Peer, SharedNet};
    let clock = ManualClock::new().unwrap();
    let (late, never) = (Late::new(), Late::new());
    let net = FakeNet::new(clock.clone())
        .with_peer(
            std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            Peer::Accepts,
        )
        .with_late_name("late.test", &[[127, 0, 0, 1].into()], &late)
        .with_late_name("never.test", &[[127, 0, 0, 1].into()], &never);
    let shared = std::sync::Arc::new(curl_alloc::Lock::new(net));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(SharedNet(shared.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (e, lines) = traced("tcp://late.test:1/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..3 {
        m.socket_action(SocketEvent::Timeout, &mut NoEvents)
            .unwrap();
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(messages(&mut m).is_empty(), "{:?}", trace_of(&lines));
    assert_eq!(shared.lock().unwrap().resolving(), 1);
    assert!(
        !trace_of(&lines).iter().any(|l| l.contains("was resolved")),
        "{:?}",
        trace_of(&lines)
    );
    late.release();
    // The answer runs the transfer, though no socket or timer of its is
    // due.
    for _ in 0..2 {
        m.socket_action(SocketEvent::Timeout, &mut NoEvents)
            .unwrap();
    }
    assert_eq!(shared.lock().unwrap().resolving(), 0, "the answer taken");
    assert!(
        trace_of(&lines).contains(&"Host late.test:1 was resolved.\n".to_string()),
        "{:?}",
        trace_of(&lines)
    );
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m).last().map(|r| r.1), Some(Ok(())));
    m.remove(id, &mut NoEvents).unwrap();
    // One whose answer never comes is cancelled as it goes.
    let (e, _) = traced("tcp://never.test:1/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(shared.lock().unwrap().resolving(), 1);
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(shared.lock().unwrap().resolving(), 0, "cancelled");
}

/// A transfer whose name never answers, out of time at 1500 ms with the
/// limits `limit` sets: its trace, and whether its resolve was cancelled.
fn never_answered(limit: impl FnOnce(&mut crate::options::Limits)) -> (Vec<String>, bool) {
    use crate::conn::io::{Late, SharedNet};
    let clock = ManualClock::new().unwrap();
    let never = Late::new();
    let net =
        FakeNet::new(clock.clone()).with_late_name("never.test", &[[127, 0, 0, 1].into()], &never);
    let shared = std::sync::Arc::new(curl_alloc::Lock::new(net));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(SharedNet(shared.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (mut e, lines) = traced("tcp://never.test:1/");
    limit(&mut e.options_mut().limits);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.timeout(), Some(Duration::from_millis(1500)));
    clock.advance(Duration::from_millis(1500));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
    let cancelled = shared.lock().unwrap().resolving() == 0;
    (trace_of(&lines), cancelled)
}

/// A resolve that does not answer within the connect limit fails the
/// transfer as resolving: no race runs before it has an address
/// (`cf_dns_ready_to_connect`). It is cancelled.
#[test]
fn a_resolve_that_never_answers_runs_no_race() {
    let (trace, cancelled) = never_answered(|l| l.connect = TimeLimit::from_millis(1500));
    assert_eq!(
        trace,
        [
            "Resolving timed out after 1500 milliseconds\n",
            "closing connection #0\n",
        ]
    );
    assert!(cancelled);
}

/// The overall limit running out as the step starts fails the transfer
/// as resolving, not connecting, its name not answered
/// (`mstate_handle_timeout`'s `dns_resolved`), and the resolve is
/// cancelled.
#[test]
fn a_resolve_that_never_answers_times_out_as_resolving() {
    let (trace, cancelled) = never_answered(|l| l.total = TimeLimit::from_millis(1500));
    assert_eq!(
        trace,
        [
            "Resolving timed out after 1500 milliseconds\n",
            "closing connection #0\n",
        ]
    );
    assert!(cancelled);
}

/// A connection established before the next attempt was due leaves no
/// wait for that attempt behind (`Curl_expire_done`, HAPPY_EYEBALLS).
#[test]
fn an_established_connection_forgets_the_next_attempt() {
    use crate::conn::io::{Conversation, Peer};
    let clock = ManualClock::new().unwrap();
    let v6 = std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 7));
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
    let net = FakeNet::new(clock.clone())
        .with_peer(v6, Peer::AcceptsAfter(Duration::from_millis(5)))
        .with_peer(([127, 0, 0, 1], 7).into(), Peer::Accepts)
        .with_conversation(v6, Conversation::new(head, false));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    m.add(Box::new(easy("http://localhost:7/")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    let next = Some(Duration::from_millis(200));
    assert_eq!(m.timeout(), next, "the next attempt's");
    clock.advance(Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    // The body still to come: only the connect limit, armed at the leg's
    // start, is left.
    let left = Duration::from_secs(300) - Duration::from_millis(5);
    assert_eq!(m.timeout(), Some(left), "the next attempt's forgotten");
}

/// A transfer driven through `socket_action` alone, watching only what
/// the multi tells its timer and socket callbacks, ends as one driven by
/// waits on the multi's own sockets, at the same time
/// (`curl_easy_perform_ev`). A socket announced for the wrong events, or
/// not at all, leaves it waiting until its time runs out.
#[test]
fn events_drive_a_transfer_as_waits_do() {
    use crate::conn::io::{Conversation, Peer};
    let run = |by_events: bool| {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 7));
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        let net = FakeNet::new(clock.clone())
            .with_peer(at, Peer::AcceptsAfter(Duration::from_millis(5)))
            .with_conversation(at, Conversation::new(reply, false));
        let env = Env {
            clock: Box::new(clock.clone()),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m: Multi = Multi::with_env(env).unwrap();
        let mut e = easy("http://127.0.0.1:7/");
        e.options_mut().limits.total = TimeLimit::from_millis(1000);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        let start = clock.now();
        let result = if by_events {
            drive_by_events(&mut m, id)
        } else {
            drive_to_completion(&mut m, id, &mut NoEvents)
        };
        let took = clock.now().since(start);
        let easy = m.remove(id, &mut NoEvents).unwrap().easy;
        let report = easy.report();
        (
            result,
            report.response_code(),
            report.sizes().download(),
            took,
        )
    };
    let waited = run(false);
    assert_eq!(waited, (Ok(Ok(())), Some(200), 3, Duration::from_millis(5)));
    assert_eq!(run(true), waited);
}

/// Transfers on connections of their own read in the multi's one
/// buffer, made to the transfers' read size and given back empty: the
/// connections hold none of their own, and each body comes whole.
#[test]
fn transfers_read_in_the_multis_one_buffer() {
    use crate::conn::io::{Conversation, Peer};
    let clock = ManualClock::new().unwrap();
    let at = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let net = FakeNet::new(clock.clone())
        .with_peer(at(7), Peer::Accepts)
        .with_peer(at(8), Peer::Accepts)
        .with_conversation(
            at(7),
            Conversation::new(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", false),
        )
        .with_conversation(
            at(8),
            Conversation::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ndefgh", false),
        );
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let a = m
        .add(Box::new(easy("http://127.0.0.1:7/")), (), &mut NoEvents)
        .unwrap();
    let b = m
        .add(Box::new(easy("http://127.0.0.1:8/")), (), &mut NoEvents)
        .unwrap();
    for _ in 0..4 {
        m.perform(&mut NoEvents).unwrap();
    }
    let mut done: Vec<_> = messages(&mut m).into_iter().map(|d| (d.0, d.1)).collect();
    done.sort_by_key(|d| d.0);
    assert_eq!(done, [(a.index(), Ok(())), (b.index(), Ok(()))]);
    assert_eq!(m.easy(a).unwrap().report().sizes().download(), 3);
    assert_eq!(m.easy(b).unwrap().report().sizes().download(), 5);
    assert_eq!(m.recv_buf_room(), 16384, "made to the transfers' read size");
    for id in [a, b] {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A network whose peers hang up once the multi waits for them a second
/// time, the first wait being for the connect, and that fails a run
/// polling over and over without waiting.
struct Patient {
    net: FakeNet,
    opened: Vec<crate::conn::io::SocketKey>,
    hurried: u32,
    waited: u32,
}

impl Net for Patient {
    fn socket_knobs(&mut self) -> crate::conn::knobs::SocketKnobs {
        self.net.socket_knobs()
    }

    fn poll(
        &mut self,
        sockets: &mut [crate::conn::io::SocketPoll<'_>],
        fds: &mut [PollFd<'_>],
        timeout: Duration,
    ) -> std::io::Result<u32> {
        if timeout.is_zero() {
            self.hurried += 1;
            assert!(self.hurried < 10, "polled again and again without waiting");
        } else if !sockets.is_empty() {
            self.waited += 1;
            if self.waited > 1 {
                for &key in &self.opened {
                    self.net.hang_up(key);
                }
            }
        }
        // As long as a fake clock goes.
        self.net
            .poll(sockets, fds, timeout.min(Duration::from_secs(3600)))
    }

    fn open(
        &mut self,
        addr: &crate::conn::io::Remote,
        kind: crate::conn::io::SocketKind,
    ) -> std::io::Result<Box<dyn crate::conn::io::Socket>> {
        let socket = self.net.open(addr, kind)?;
        self.opened.push(socket.key());
        Ok(socket)
    }

    fn close(&mut self, socket: crate::conn::io::Sock) {
        self.net.close(socket);
    }

    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn crate::conn::io::Resolver)) {
        self.net.with_resolver(f);
    }

    fn link_local_scope(&mut self) -> Option<std::num::NonZeroU32> {
        self.net.link_local_scope()
    }

    fn interface_address(
        &mut self,
        name: &[u8],
        v6: bool,
        remote_scope: crate::conn::io::Ipv6Scope,
        scope_id: u32,
    ) -> crate::conn::io::InterfaceAddress {
        self.net.interface_address(name, v6, remote_scope, scope_id)
    }
}

/// With nothing due, a transfer driven by events waits for its socket for
/// as long as it takes: after the timer ran out with no new one set, it
/// does not poll without waiting until the socket is ready.
#[test]
fn events_wait_for_a_socket_with_nothing_due() {
    use crate::conn::io::{Conversation, Peer};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 7));
    // A peer that never answers, until it hangs up.
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, Conversation::replies(&[], false));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(Patient {
            net,
            opened: Vec::new(),
            hurried: 0,
            waited: 0,
        }),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let id = m
        .add(Box::new(easy("http://127.0.0.1:7/")), (), &mut NoEvents)
        .unwrap();
    assert_eq!(drive_by_events(&mut m, id), Ok(Err(ErrorKind::GotNothing)));
}

/// Driven by events, a transfer's timers are waited for as the multi
/// sets them: one with no socket to watch sleeps until its time is up,
/// and one whose socket stays silent until its connect timeout, neither
/// woken late (`curl_easy_perform_ev`'s timer callback).
#[test]
fn events_wait_for_the_timer_the_multi_sets() {
    let (mut m, clock) = networked();
    let mut e = easy("stall://a");
    e.options_mut().limits.total = crate::time::TimeLimit::from_millis(1000);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let start = clock.now();
    assert_eq!(
        drive_by_events(&mut m, id),
        Ok(Err(ErrorKind::OperationTimedout))
    );
    assert_eq!(clock.now().since(start), Duration::from_millis(1000));
    let (mut m, clock) = networked();
    let mut e = easy("tcp://127.0.0.1:3/");
    e.options_mut().limits.connect = crate::time::TimeLimit::from_millis(700);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let start = clock.now();
    assert_eq!(
        drive_by_events(&mut m, id),
        Ok(Err(ErrorKind::OperationTimedout))
    );
    assert_eq!(clock.now().since(start), Duration::from_millis(700));
    // A socket ready part way through a wait leaves the rest of it to
    // count down, the timer not set again.
    let (mut m, clock) = networked();
    let mut e = easy("http://127.0.0.1:4/");
    e.options_mut().limits.total = crate::time::TimeLimit::from_millis(1000);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let start = clock.now();
    assert_eq!(
        drive_by_events(&mut m, id),
        Ok(Err(ErrorKind::OperationTimedout))
    );
    assert_eq!(clock.now().since(start), Duration::from_millis(1000));
}

/// A verbose transfer of `url`, and its trace.
fn traced(url: &str) -> (Easy, TextLines) {
    let mut e = easy(url);
    let lines = TextLines::default();
    e.options_mut().output.verbose = true;
    e.options_mut()
        .callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    (e, lines)
}

/// Lines of the trace without the debug build's warning, which carries the
/// ids too when they are on.
fn trace_of(lines: &TextLines) -> Vec<String> {
    lines
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|l| {
            let text = l
                .strip_prefix('[')
                .and_then(|l| l.split_once("] "))
                .map_or(l.as_str(), |(_, text)| text);
            !text.starts_with("!!!") && !text.starts_with("This is a debug build")
        })
        .cloned()
        .collect()
}

/// The debug build says what it is as the multi's first transfer comes,
/// whether or not it runs, and not for the next (`multi_warn_debug` in
/// `curl_multi_add_handle`).
#[cfg(feature = "debug-hooks")]
#[test]
fn the_debug_build_warns_as_the_first_transfer_comes() {
    let (mut m, _clock) = multi();
    let (a, a_lines) = traced("null://a");
    let (b, b_lines) = traced("null://b");
    m.add(Box::new(a), (), &mut NoEvents).unwrap();
    m.add(Box::new(b), (), &mut NoEvents).unwrap();
    let a_lines = a_lines.0.lock().unwrap().clone();
    assert_eq!(
        a_lines[..2],
        [
            "!!! WARNING !!!\n",
            "This is a debug build of libcurl, do not use in production.\n"
        ]
    );
    assert!(
        b_lines
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.contains("WARNING"))
    );
}

/// A host name longer than 65535 bytes is refused before it is looked up,
/// as `Curl_peer_from_url` refuses it (test 399).
#[test]
fn a_host_name_too_long_is_refused() {
    let (mut m, _clock) = networked();
    let long = format!("http://{}/", "a".repeat(0x10000));
    let (e, lines) = traced(&long);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::UrlMalformat), 0)]
    );
    assert_eq!(trace_of(&lines), ["Too long hostname (maximum is 65535)\n"]);
    // One byte shorter goes on to be looked up.
    let (e, _) = traced(&format!("http://{}/", "a".repeat(0xffff)));
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_ne!(
        messages(&mut m)[0],
        (id.index(), Err(ErrorKind::UrlMalformat), 0)
    );
}

/// A connect refused is C's: the attempt's line, then the failure, then
/// the connection closed (test 1 run against a closed port).
#[test]
fn a_refused_connect_fails_as_c_says() {
    let (mut m, _clock) = networked();
    let (e, lines) = traced("tcp://127.0.0.1:2/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    // A connect under way is looked at in the next pass, as
    // `cf_tcp_connect` returns at once on `EINPROGRESS`.
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(messages(&mut m), []);
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::CouldntConnect), 0)]
    );
    let why = "Failed to connect to 127.0.0.1:2 after 0 ms: Could not connect to server";
    assert_eq!(
        trace_of(&lines),
        [
            "  Trying 127.0.0.1:2...\n".to_owned(),
            "connect to 127.0.0.1 port 2 from 127.0.0.1 port 40000 failed: Connection refused\n"
                .to_owned(),
            format!("{why}\n"),
            "closing connection #0\n".to_owned(),
        ]
    );
    let easy = m.easy(id).unwrap();
    assert_eq!(easy.report().failure(), Some(why.as_bytes()));
    // The name was known at once, and no connection made. A time taken
    // at once counts as a microsecond (`Curl_pgrsTimeWas`).
    let t = easy.report().timings();
    assert_eq!(t.namelookup(), Duration::from_micros(1));
    assert_eq!(t.connect(), Duration::ZERO);
}

/// Why a name did not resolve is a failure's reason, so it goes without
/// the ids, however it is known: never to be asked for, from the
/// resolver, or from the cache after (test 1592's line on the C build).
#[test]
fn a_name_s_failure_goes_without_the_ids() {
    let (mut m, _clock) = networked();
    for url in [
        "tcp://red.onion:1/",
        "tcp://nowhere.test:1/",
        "tcp://nowhere.test:1/",
    ] {
        let (mut e, lines) = traced(url);
        let components = crate::components::Components::new().unwrap();
        components.configure(b"lib-ids");
        e.set_components(Some(components));
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        m.remove(id, &mut NoEvents).unwrap();
        let lines = trace_of(&lines);
        let why: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("Could not resolve"))
            .collect();
        assert!(!why.is_empty(), "{lines:?}");
        assert!(
            why.iter().all(|l| l.starts_with("Could not resolve")),
            "{lines:?}"
        );
    }
}

/// With the ids on, each line a transfer traces starts with its number
/// and its connection's, `x` for one it has none of; a failure's reason
/// does not (`trc_infof`, `Curl_failf`).
#[test]
fn the_ids_start_each_line_but_a_failure() {
    let (mut m, _clock) = networked();
    let (mut e, lines) = traced("tcp://127.0.0.1:2/");
    let components = crate::components::Components::new().unwrap();
    components.configure(b"lib-ids");
    e.set_components(Some(components.clone()));
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    let why = "Failed to connect to 127.0.0.1:2 after 0 ms: Could not connect to server";
    assert_eq!(
        trace_of(&lines),
        [
            "[0-0]   Trying 127.0.0.1:2...\n".to_owned(),
            "[0-0] connect to 127.0.0.1 port 2 from 127.0.0.1 port 40000 failed: Connection refused\n"
                .to_owned(),
            format!("{why}\n"),
            "[0-0] closing connection #0\n".to_owned(),
        ]
    );
}

/// An accepted connect is traced, timed, and the request goes on.
#[test]
fn an_accepted_connect_goes_on_to_the_request() {
    let (mut m, clock) = networked();
    let (e, lines) = traced("tcp://127.0.0.1:4/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.counts().running, 1);
    // The wait ends when the peer answers.
    let start = clock.now();
    let ready = m.wait(
        &mut [],
        Duration::from_secs(1),
        WaitMode::Wait,
        &mut NoEvents,
    );
    assert_eq!(ready, Ok(1));
    assert_eq!(clock.now().since(start), Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines),
        [
            "  Trying 127.0.0.1:4...\n",
            "Established connection to 127.0.0.1 (127.0.0.1 port 4) from 127.0.0.1 port 40000 \n",
            "Connection #0 to host 127.0.0.1:4 left intact\n",
        ]
    );
    let t = m.easy(id).unwrap().report().timings();
    assert_eq!(t.namelookup(), Duration::from_micros(1));
    assert_eq!(t.connect(), Duration::from_millis(5));
}

/// A peer that never answers times out at the connect limit, which the
/// multi's timeout and `wait` bring about, polling the socket meanwhile.
/// What the meter wrote.
#[derive(Clone, Default)]
struct MeterText(std::sync::Arc<curl_alloc::Lock<Vec<u8>>>);

impl crate::handler::TextSink for MeterText {
    fn write(&self, text: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(text);
    }
}

/// Counts the progress handler's calls.
#[derive(Clone, Default)]
struct ProgressCalls(std::sync::Arc<AtomicU32>);

impl crate::handler::ProgressHandler for ProgressCalls {
    fn progress(
        &self,
        _: &mut TransferCx<'_>,
        _: crate::handler::ProgressNow,
    ) -> crate::handler::ProgressVerdict {
        self.0.fetch_add(1, Ordering::Relaxed);
        crate::handler::ProgressVerdict::Continue
    }
}

/// A transfer that never connects draws no meter and calls no progress
/// handler, as C's `multi_done` skips `Curl_pgrsDone` at or before
/// CONNECTING and `multi_runsingle` updates the progress only over a
/// connection connected (`curl http://127.0.0.1:1/` against the C build
/// prints no meter). One that connects and then fails draws it.
#[test]
fn a_transfer_that_never_connects_shows_no_progress() {
    use crate::handler::Handler;
    use crate::options::Progress;
    let setups: [(&str, Option<&str>, ErrorKind); 5] = [
        ("http://127.0.0.1:2/", None, ErrorKind::CouldntConnect),
        ("http://example.com/", None, ErrorKind::CouldntResolveHost),
        (
            "http://127.0.0.1:1/",
            Some("127.0.0.1:2"),
            ErrorKind::CouldntConnect,
        ),
        ("http://127.0.0.1:3/", None, ErrorKind::OperationTimedout),
        // Connected, then out of time waiting for the response.
        ("http://127.0.0.1:1/", None, ErrorKind::OperationTimedout),
    ];
    for (url, proxy, err) in setups {
        let connects = url == "http://127.0.0.1:1/" && proxy.is_none();
        let meter = MeterText::default();
        let calls = ProgressCalls::default();
        for with_meter in [true, false] {
            let (mut m, _clock) = networked();
            let mut e = easy(url);
            let o = e.options_mut();
            o.limits.connect = TimeLimit::from_millis(700);
            o.limits.total = TimeLimit::from_millis(1500);
            if let Some(p) = proxy {
                o.set_proxy_url(Some(p.as_bytes().to_vec())).unwrap();
            }
            if with_meter {
                o.progress = Progress::Meter;
                o.callbacks.stderr = Some(Handler::text(meter.clone()).unwrap());
            } else {
                o.progress = Progress::Handler(Handler::progress(calls.clone()).unwrap());
            }
            let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
            assert_eq!(drive_by_events(&mut m, id), Ok(Err(err)), "{url}");
        }
        let drawn = String::from_utf8(meter.0.lock().unwrap().clone()).unwrap();
        let called = calls.0.load(Ordering::Relaxed);
        if connects {
            assert!(drawn.starts_with("  % Total"), "{url}: {drawn:?}");
            assert!(drawn.ends_with('\n'), "{url}: {drawn:?}");
            assert!(called > 0, "{url}");
        } else {
            assert_eq!(drawn, "", "{url} {proxy:?}");
            assert_eq!(called, 0, "{url} {proxy:?}");
        }
    }
}

/// A connect that completed while the application did not run the
/// transfer is taken, though the application comes back past the connect
/// limit: the limit is judged only once the step has polled the attempt
/// (test 590, `multi_runsingle`, `cf_ip_ballers_run`).
#[test]
fn a_connect_made_before_a_late_perform_is_taken_past_the_connect_limit() {
    let (mut m, clock) = networked();
    let (mut e, lines) = traced("tcp://127.0.0.1:4/");
    e.options_mut().limits.connect = TimeLimit::from_millis(200);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    // The peer answers after 5 ms; the application is away for 600.
    clock.advance(Duration::from_millis(600));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Ok(()), 0)],
        "{:#?}",
        trace_of(&lines)
    );
}

/// The overall limit still fails a transfer that comes back past it as it
/// connects, before the step looks at its connection: said as C's check
/// at the step's start says it in CONNECTING.
#[test]
fn the_overall_limit_fails_a_late_perform_before_its_connect_is_looked_at() {
    let (mut m, clock) = networked();
    let (mut e, lines) = traced("tcp://127.0.0.1:4/");
    e.options_mut().limits.connect = TimeLimit::from_millis(10_000);
    e.options_mut().limits.total = TimeLimit::from_millis(200);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_millis(600));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
    assert_eq!(
        trace_of(&lines),
        [
            "  Trying 127.0.0.1:4...\n",
            "Connection timed out after 600 milliseconds\n",
            "closing connection #0\n",
        ]
    );
}

#[test]
fn a_silent_peer_times_out_at_the_connect_limit() {
    let (mut m, clock) = networked();
    let (mut e, lines) = traced("tcp://127.0.0.1:3/");
    e.options_mut().limits.connect = TimeLimit::from_millis(1500);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let start = clock.now();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.timeout(), Some(Duration::from_millis(1500)));
    // The wait polls the connecting socket: nothing is ready, so the
    // fake moves the clock by the whole timeout.
    assert_eq!(
        m.wait(
            &mut [],
            Duration::from_secs(10),
            WaitMode::Wait,
            &mut NoEvents
        )
        .unwrap(),
        0
    );
    assert_eq!(clock.now().since(start), Duration::from_millis(1500));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
    // Timed from its first run to the timeout.
    let total = m.easy(id).unwrap().report().timings().total();
    assert_eq!(total, Duration::from_millis(1500));
    assert_eq!(
        trace_of(&lines),
        [
            "  Trying 127.0.0.1:3...\n",
            "Connection timeout after 1500 ms\n",
            "Failed to connect to 127.0.0.1:3 after 1500 ms: Timeout was reached\n",
            "closing connection #0\n",
        ]
    );
}

/// A connect limit the options lower once the transfer is connecting
/// counts at its next step, as C's `Curl_timeleft_ms` reads the options
/// live: not the limit they gave as it started.
#[test]
fn a_connect_limit_lowered_while_connecting_counts_at_once() {
    let (mut m, clock) = networked();
    let (mut e, _lines) = traced("tcp://127.0.0.1:3/");
    e.options_mut().limits.connect = TimeLimit::from_millis(10_000);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let start = clock.now();
    m.perform(&mut NoEvents).unwrap();
    m.easy_mut(id).unwrap().options_mut().limits.connect = TimeLimit::from_millis(1500);
    assert_eq!(
        m.wait(
            &mut [],
            Duration::from_secs(2),
            WaitMode::Wait,
            &mut NoEvents
        )
        .unwrap(),
        0
    );
    assert_eq!(clock.now().since(start), Duration::from_secs(2));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
}

/// A host with no address, and one whose connect fails before any poll.
#[test]
fn unresolved_and_immediate_failures() {
    let (mut m, _clock) = networked();
    let (named, named_lines) = traced("tcp://example.com:80/");
    let named = m.add(Box::new(named), (), &mut NoEvents).unwrap();
    let (nobody, nobody_lines) = traced("tcp://[::1]:9/");
    let nobody = m.add(Box::new(nobody), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [
            (named.index(), Err(ErrorKind::CouldntResolveHost), 1),
            (nobody.index(), Err(ErrorKind::CouldntConnect), 0)
        ]
    );
    assert_eq!(
        trace_of(&named_lines),
        [
            "Could not resolve [A+AAAA] for host: example.com (Domain name not found)\n",
            "Could not resolve [A+AAAA] for host: example.com\n",
            "Could not resolve: example.com:80\n",
            "closing connection #0\n",
        ]
    );
    assert_eq!(
        trace_of(&nobody_lines),
        [
            "  Trying [::1]:9...\n",
            "Immediate connect fail for ::1: Connection refused\n",
            "connect to ::1 port 9 from :: port 0 failed: Connection refused\n",
            "Failed to connect to ::1:9 after 0 ms: Could not connect to server\n",
            "closing connection #1\n",
        ]
    );
}

/// A transfer through proxies, `proxy` and `pre` the pre-proxy, set up
/// to fail: the error and the failure's first trace lines.
fn through_proxies(
    url: &str,
    proxy: &str,
    pre: Option<&str>,
    tunnel: bool,
    connect_to: Option<&str>,
) -> (Result<(), ErrorKind>, Vec<String>) {
    let (mut m, _clock) = networked();
    let (mut e, lines) = traced(url);
    let o = e.options_mut();
    o.set_proxy_url(Some(proxy.as_bytes().to_vec())).unwrap();
    o.proxy.make_mut().unwrap().pre_proxy = pre.map(|p| p.as_bytes().to_vec());
    o.proxy.make_mut().unwrap().tunnel = tunnel;
    if let Some(to) = connect_to {
        o.connect_to.set([to.as_bytes()]).unwrap();
    }
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..4 {
        m.perform(&mut NoEvents).unwrap();
        m.wait(
            &mut [],
            Duration::from_secs(1),
            WaitMode::Wait,
            &mut NoEvents,
        )
        .unwrap();
    }
    let done = messages(&mut m);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].0, id.index());
    let failure = trace_of(&lines)
        .into_iter()
        .filter(|l| l.starts_with("Could not resolve") || l.starts_with("Failed to connect"))
        .collect();
    (done[0].1, failure)
}

/// A proxy whose name is not found is the name the failure gives, with
/// its port, whatever its kind; the first of two, the pre-proxy, is the
/// one looked up first (`Curl_conn_get_first_peer`, test with the C
/// build's `-x socks5://nonexist.invalid`).
#[test]
fn an_unresolved_proxy_is_named_in_the_failure() {
    let names = |port| {
        [
            "Could not resolve [A+AAAA] for proxy: example.com (Domain name not found)\n"
                .to_string(),
            "Could not resolve [A+AAAA] for proxy: example.com\n".to_string(),
            format!("Could not resolve: example.com:{port}\n"),
        ]
    };
    let url = "http://v4.test:1/";
    for kind in ["socks4", "socks4a", "socks5", "socks5h"] {
        for tunnel in [false, true] {
            let proxy = format!("{kind}://example.com");
            let ran = through_proxies(url, &proxy, None, tunnel, None);
            assert_eq!(
                ran,
                (Err(ErrorKind::CouldntResolveProxy), names(1080).to_vec()),
                "{proxy}"
            );
        }
    }
    for tunnel in [false, true] {
        // An HTTP proxy that names no port is on 1080 too, as documented.
        let ran = through_proxies(url, "http://example.com", None, tunnel, None);
        assert_eq!(
            ran,
            (Err(ErrorKind::CouldntResolveProxy), names(1080).to_vec())
        );
        let pre = Some("socks5://example.com");
        let ran = through_proxies(url, "http://127.0.0.1:2", pre, tunnel, None);
        assert_eq!(
            ran,
            (Err(ErrorKind::CouldntResolveProxy), names(1080).to_vec())
        );
    }
}

/// A connection to a proxy that fails names the origin, then the proxy
/// it went over: the SOCKS one, which is first when there are two; a
/// connect-to's peer is never shown with a proxy, which is connected to
/// in its place (`cf_ip_happy_connect`, against the C build).
#[test]
fn a_failed_connect_names_the_first_proxy() {
    let failed = |what: &str| {
        (
            Err(ErrorKind::CouldntConnect),
            vec![format!(
                "Failed to connect to {what} after 0 ms: Could not connect to server\n"
            )],
        )
    };
    let url = "http://v4.test:1/";
    let pre = Some("socks5://127.0.0.1:2");
    let ran = through_proxies(url, "http://v4.test:3", pre, false, None);
    assert_eq!(ran, failed("v4.test:3 over proxy 127.0.0.1"));
    let ran = through_proxies(url, "http://v4.test:3", pre, true, None);
    assert_eq!(ran, failed("v4.test:1 over proxy 127.0.0.1"));
    let to = Some("::127.0.0.1:1");
    for (proxy, tunnel) in [
        ("http://127.0.0.1:2", true),
        ("socks5://127.0.0.1:2", false),
    ] {
        let ran = through_proxies(url, proxy, None, tunnel, to);
        assert_eq!(ran, failed("v4.test:1 over proxy 127.0.0.1"), "{proxy}");
    }
}

/// Removing a transfer while it connects closes its socket, traced to the
/// transfer as `multi_done` traces it.
#[test]
fn removing_a_connecting_transfer_closes_its_socket() {
    let (mut m, _clock) = networked();
    let (e, lines) = traced("tcp://127.0.0.1:3/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    let mut open = 0;
    m.sockets(&mut NoEvents, |_, _| open += 1).unwrap();
    assert_eq!(open, 1);
    m.remove(id, &mut NoEvents).unwrap();
    let mut open = 0;
    m.sockets(&mut NoEvents, |_, _| open += 1).unwrap();
    assert_eq!(open, 0);
    assert_eq!(m.caches.pool.len(), 0);
    assert_eq!(
        trace_of(&lines),
        ["  Trying 127.0.0.1:3...\n", "closing connection #0\n"]
    );
    // So too when the multi goes with the transfer in it.
    let (e, lines) = traced("tcp://127.0.0.1:3/");
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    drop(m);
    assert_eq!(trace_of(&lines)[2], "closing connection #1\n");
}

/// A setup does not move on while receiving is paused
/// (`mstate_process_connecting`), and does once it is not.
#[test]
fn a_paused_transfer_does_not_connect() {
    let (mut m, clock) = networked();
    let id = m
        .add(Box::new(easy("tcp://127.0.0.1:4/")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    let watched = |m: &mut Multi| {
        let mut watched = Vec::new();
        m.sockets(&mut NoEvents, |k, e| watched.push((k.get(), e)))
            .unwrap();
        watched
    };
    assert_eq!(watched(&mut m), [(1000, Events::OUT)]);
    m.pause(id, PauseRequest::RECV, &mut NoEvents).unwrap();
    // Paused, it waits on nothing (`mstate_connecting_pollset`).
    assert_eq!(watched(&mut m), []);
    clock.advance(Duration::from_millis(10));
    // The peer answered, but the transfer is not told.
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.counts().running, 1);
    m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
    assert_eq!(watched(&mut m), [(1000, Events::OUT)]);
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
}

/// A transfer to the same host and port reuses the connection the last
/// one left, with neither a connect nor its times (`Curl_conn_connect`
/// returns at once); another port gets its own.
#[test]
fn the_next_transfer_reuses_the_connection_left() {
    let (mut m, clock) = networked();
    let (first, _) = traced("tcp://127.0.0.1:4/");
    let first = m.add(Box::new(first), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    m.wait(
        &mut [],
        Duration::from_secs(1),
        WaitMode::Wait,
        &mut NoEvents,
    )
    .unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(first.index(), Ok(()), 0)]);
    clock.advance(Duration::from_millis(7));
    let (second, lines) = traced("tcp://127.0.0.1:4/");
    let second = m.add(Box::new(second), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(second.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines),
        [
            "Reusing existing tcp: connection with host 127.0.0.1\n",
            "Connection #0 to host 127.0.0.1:4 left intact\n",
        ]
    );
    let t = m.easy(second).unwrap().report().timings();
    assert_eq!(
        (t.namelookup(), t.connect()),
        (Duration::ZERO, Duration::ZERO)
    );
    let (third, lines) = traced("tcp://127.0.0.1:1/");
    let third = m.add(Box::new(third), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(third.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines)[0],
        "  Trying 127.0.0.1:1...\n",
        "another port, another connection"
    );
    assert_eq!(
        trace_of(&lines)[2],
        "Connection #1 to host 127.0.0.1:1 left intact\n"
    );
    // Each transfer numbered as it joined the pool, and the connection
    // it used by the pool's number for it.
    let numbers = |id| {
        let r = m.easy(id).unwrap().report();
        (
            r.transfer_number().map(|n| n.get()),
            r.conn_number().map(|n| n.get()),
        )
    };
    assert_eq!(
        [first, second, third].map(numbers),
        [(Some(0), Some(0)), (Some(1), Some(0)), (Some(2), Some(1))]
    );
}

/// A network that counts the sockets it closes.
struct Closes(FakeNet, std::sync::Arc<AtomicU32>);

impl Net for Closes {
    fn socket_knobs(&mut self) -> crate::conn::knobs::SocketKnobs {
        self.0.socket_knobs()
    }

    fn poll(
        &mut self,
        sockets: &mut [crate::conn::io::SocketPoll<'_>],
        fds: &mut [PollFd<'_>],
        timeout: Duration,
    ) -> std::io::Result<u32> {
        self.0.poll(sockets, fds, timeout)
    }

    fn open(
        &mut self,
        addr: &crate::conn::io::Remote,
        kind: crate::conn::io::SocketKind,
    ) -> std::io::Result<Box<dyn crate::conn::io::Socket>> {
        self.0.open(addr, kind)
    }

    fn close(&mut self, socket: crate::conn::io::Sock) {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.close(socket);
    }

    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn crate::conn::io::Resolver)) {
        self.0.with_resolver(f);
    }

    fn link_local_scope(&mut self) -> Option<std::num::NonZeroU32> {
        self.0.link_local_scope()
    }

    fn interface_address(
        &mut self,
        name: &[u8],
        v6: bool,
        remote_scope: crate::conn::io::Ipv6Scope,
        scope_id: u32,
    ) -> crate::conn::io::InterfaceAddress {
        self.0.interface_address(name, v6, remote_scope, scope_id)
    }
}

/// One network behind several owners: a share and the multis whose
/// transfers use its connections.
struct OneNet(std::sync::Arc<curl_alloc::Lock<Closes>>);

impl Net for OneNet {
    fn socket_knobs(&mut self) -> crate::conn::knobs::SocketKnobs {
        self.0.lock().unwrap().socket_knobs()
    }

    fn poll(
        &mut self,
        sockets: &mut [crate::conn::io::SocketPoll<'_>],
        fds: &mut [PollFd<'_>],
        timeout: Duration,
    ) -> std::io::Result<u32> {
        self.0.lock().unwrap().poll(sockets, fds, timeout)
    }

    fn open(
        &mut self,
        addr: &crate::conn::io::Remote,
        kind: crate::conn::io::SocketKind,
    ) -> std::io::Result<Box<dyn crate::conn::io::Socket>> {
        self.0.lock().unwrap().open(addr, kind)
    }

    fn close(&mut self, socket: crate::conn::io::Sock) {
        self.0.lock().unwrap().close(socket);
    }

    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn crate::conn::io::Resolver)) {
        self.0.lock().unwrap().with_resolver(f);
    }

    fn link_local_scope(&mut self) -> Option<std::num::NonZeroU32> {
        self.0.lock().unwrap().link_local_scope()
    }

    fn interface_address(
        &mut self,
        name: &[u8],
        v6: bool,
        remote_scope: crate::conn::io::Ipv6Scope,
        scope_id: u32,
    ) -> crate::conn::io::InterfaceAddress {
        self.0
            .lock()
            .unwrap()
            .interface_address(name, v6, remote_scope, scope_id)
    }
}

/// Handles given one share that keeps connections use one connection,
/// in multis of their own: it outlives the multi that made it, and closes
/// with the share (`curl_share_cleanup`). Each use of the share's pool is
/// one the application is told of, where C locks it (test 1554): as a
/// transfer joins, searches, adds a connection and gives it back.
#[test]
fn a_share_keeps_connections_across_handles() {
    use crate::conn::io::Peer;
    use crate::share::{Kind, Share, Told};
    let clock = ManualClock::new().unwrap();
    let closed = std::sync::Arc::new(AtomicU32::new(0));
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let net = std::sync::Arc::new(curl_alloc::Lock::new(Closes(
        FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts),
        closed.clone(),
    )));
    let env = || Env {
        clock: Box::new(clock.clone()),
        net: Box::new(OneNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let share = Share::with_net(Box::new(OneNet(net.clone()))).unwrap();
    share.keep(Kind::Connections).unwrap();
    let told = Told::new(&share);
    let mut connects = Vec::new();
    let mut uses = Vec::new();
    let mut numbers = Vec::new();
    for _ in 0..2 {
        let mut m: Multi = Multi::with_env(env()).unwrap();
        let mut e = easy("tcp://127.0.0.1:1/");
        e.set_share_watched(share.clone(), told.handler()).unwrap();
        e.perform_in(&mut m, crate::easy::Drive::Waits).unwrap();
        connects.push(e.report().connects());
        uses.push(told.uses());
        numbers.push((
            e.report().transfer_number().map(|n| n.get()),
            e.report().conn_number().map(|n| n.get()),
        ));
        drop(m);
    }
    assert_eq!(connects, [1, 0], "the second reused the first's");
    // Numbered by the share's pool, whatever their multis.
    assert_eq!(numbers, [(Some(0), Some(0)), (Some(1), Some(0))]);
    // Joined, searched, added and given back; then the same but added.
    let c = Kind::Connections;
    assert_eq!(uses, [vec![c; 4], vec![c; 3]], "the second added none");
    assert_eq!(closed.load(Ordering::Relaxed), 0, "kept by the share");
    // A handle whose share keeps no connections uses its multi's.
    let other = Share::new().unwrap();
    let mut e = easy("tcp://127.0.0.1:1/");
    e.set_share_watched(other, told.handler()).unwrap();
    e.perform_in(
        &mut Multi::with_env(env()).unwrap(),
        crate::easy::Drive::Waits,
    )
    .unwrap();
    assert_eq!(e.report().connects(), 1);
    let numbers = (
        e.report().transfer_number().map(|n| n.get()),
        e.report().conn_number().map(|n| n.get()),
    );
    assert_eq!(numbers, (Some(0), Some(0)), "numbered by its multi's");
    assert_eq!(told.uses(), [], "none told of");
    assert_eq!(closed.load(Ordering::Relaxed), 1, "closed with its multi");
    // The watch held a clone of it.
    drop((e, told, share));
    assert_eq!(closed.load(Ordering::Relaxed), 2, "closed with the share");
}

/// Records the sockets it is given to close.
struct Closer(std::sync::Arc<curl_alloc::Lock<Vec<crate::conn::io::RawSocket>>>);

impl crate::handler::SocketCloser for Closer {
    fn close(&self, socket: crate::conn::io::SocketKey) {
        self.0.lock().unwrap().push(socket.get());
    }
}

/// The application's closer closes every socket a connection opens,
/// exactly once: an attempt that lost the race as it loses, and the
/// connection's own when it closes, a share's at the share's cleanup and
/// a multi's at the multi's, though the handle that made it is gone, as C
/// keeps the closer on the connection (url.c:1167). Nothing is left open
/// for the system to close.
#[test]
fn a_connection_closes_its_sockets_through_its_maker_s_closer() {
    use crate::conn::io::Peer;
    use crate::share::{Kind, Share};
    let clock = ManualClock::new().unwrap();
    let closed = std::sync::Arc::new(AtomicU32::new(0));
    let (v6, v4) = ("[::1]:1".parse().unwrap(), "127.0.0.1:1".parse().unwrap());
    let fake = FakeNet::new(clock.clone())
        .with_name("two.test", &[v6, v4].map(|a: std::net::SocketAddr| a.ip()))
        .with_peer(v6, Peer::Silent)
        .with_peer(v4, Peer::Accepts);
    let net = std::sync::Arc::new(curl_alloc::Lock::new(Closes(fake, closed.clone())));
    let env = || Env {
        clock: Box::new(clock.clone()),
        net: Box::new(OneNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let told = std::sync::Arc::new(curl_alloc::Lock::new(Vec::new()));
    let made = || {
        let mut e = easy("tcp://two.test:1/");
        let closer = crate::handler::Handler::socket_closer(Closer(told.clone())).unwrap();
        e.options_mut().sockets.make_mut().unwrap().close = Some(closer);
        e
    };
    let told_now = || std::mem::take(&mut *told.lock().unwrap());
    let share = Share::with_net(Box::new(OneNet(net.clone()))).unwrap();
    share.keep(Kind::Connections).unwrap();
    let mut m: Multi = Multi::with_env(env()).unwrap();
    let mut e = made();
    e.set_share(Some(share.clone())).unwrap();
    e.perform_in(&mut m, crate::easy::Drive::Waits).unwrap();
    assert_eq!(told_now(), [1000], "the attempt that lost");
    drop((m, e));
    assert_eq!(told_now(), [], "the share keeps the connection");
    drop(share);
    assert_eq!(told_now(), [1001], "closed with the share");
    let mut m: Multi = Multi::with_env(env()).unwrap();
    let mut e = made();
    e.perform_in(&mut m, crate::easy::Drive::Waits).unwrap();
    assert_eq!(told_now(), [1000]);
    drop(e);
    drop(m);
    assert_eq!(told_now(), [1001], "closed with the multi");
    assert_eq!(
        closed.load(Ordering::Relaxed),
        4,
        "each through the network"
    );
    assert_eq!(net.lock().unwrap().0.open_sockets(), 0);
}

/// Asks, as it closes a socket, whether the share's pool or the
/// application's lock on it is held.
struct LockChecking {
    share: std::sync::Arc<curl_alloc::Lock<Option<crate::share::Share>>>,
    app: std::sync::Arc<std::sync::atomic::AtomicBool>,
    locked: std::sync::Arc<curl_alloc::Lock<Vec<bool>>>,
}

impl crate::handler::SocketCloser for LockChecking {
    fn close(&self, _: crate::conn::io::SocketKey) {
        // At the share's own cleanup the test holds it no more.
        let share = self.share.lock().unwrap();
        let locked = share
            .as_ref()
            .is_some_and(crate::share::Share::pool_is_locked)
            || self.app.load(Ordering::Relaxed);
        self.locked.lock().unwrap().push(locked);
    }
}

/// The application's lock on a share, said held between its lock and
/// unlock.
struct AppLock(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl crate::share::ShareLock for AppLock {
    fn lock(&self, _: crate::share::Kind, _: crate::share::Access) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn unlock(&self, _: crate::share::Kind) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// The sockets a share's pool section closes are closed once its lock and
/// the application's are let go, so the application's closer never runs
/// under either: one given back that may not be reused, and one a search
/// finds dead. C closes them under both (DIVERGENCE.md).
#[test]
fn a_share_s_sockets_close_out_of_its_lock() {
    use crate::conn::io::{Peer, SocketKey};
    use crate::share::{Kind, Share};
    let clock = ManualClock::new().unwrap();
    let closed = std::sync::Arc::new(AtomicU32::new(0));
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let net = std::sync::Arc::new(curl_alloc::Lock::new(Closes(
        FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts),
        closed.clone(),
    )));
    let env = || Env {
        clock: Box::new(clock.clone()),
        net: Box::new(OneNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let share = Share::with_net(Box::new(OneNet(net.clone()))).unwrap();
    share.keep(Kind::Connections).unwrap();
    let held = std::sync::Arc::new(curl_alloc::Lock::new(Some(share.clone())));
    let locked = std::sync::Arc::new(curl_alloc::Lock::new(Vec::new()));
    let app = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let made = |forbid: bool| {
        let mut e = easy("tcp://127.0.0.1:1/");
        let watch = crate::handler::Handler::<dyn crate::share::ShareLock>::new(
            AppLock(app.clone()),
            |b| b,
        )
        .unwrap();
        e.set_share_watched(share.clone(), watch).unwrap();
        e.options_mut().limits.reuse.forbid = forbid;
        let closer = LockChecking {
            share: held.clone(),
            app: app.clone(),
            locked: locked.clone(),
        };
        let closer = crate::handler::Handler::socket_closer(closer).unwrap();
        e.options_mut().sockets.make_mut().unwrap().close = Some(closer);
        e
    };
    let mut m: Multi = Multi::with_env(env()).unwrap();
    made(true)
        .perform_in(&mut m, crate::easy::Drive::Waits)
        .unwrap();
    assert_eq!(*locked.lock().unwrap(), [false], "given back and closed");
    made(false)
        .perform_in(&mut m, crate::easy::Drive::Waits)
        .unwrap();
    assert_eq!(locked.lock().unwrap().len(), 1, "kept by the share");
    net.lock().unwrap().0.hang_up(SocketKey::new(1000));
    made(false)
        .perform_in(&mut m, crate::easy::Drive::Waits)
        .unwrap();
    assert_eq!(
        *locked.lock().unwrap(),
        [false, false],
        "found dead and closed"
    );
    drop(m);
    held.lock().unwrap().take();
    drop(share);
    assert_eq!(locked.lock().unwrap().len(), 3, "closed with the share");
}

/// Told, as a raw call on a share's connection fails, whether the share's
/// pool is locked.
struct SaysLocked {
    share: crate::share::Share,
    locked: std::sync::Arc<curl_alloc::Lock<Vec<bool>>>,
}

impl crate::handler::TextSink for SaysLocked {
    fn write(&self, _: &[u8]) {
        let locked = self.share.pool_is_locked();
        self.locked.lock().unwrap().push(locked);
    }
}

/// A raw send on a share's connection runs out of the pool's lock, which
/// is told once, to find the connection (`Curl_cpool_get_last_conn`): a
/// record's work on one handle holds up no pool search of another's. The
/// connection is back in its place after, and counted throughout.
#[test]
fn a_raw_send_on_a_share_s_connection_runs_out_of_its_lock() {
    use crate::conn::io::{Conversation, Peer};
    use crate::multi::raw::RawIo;
    use crate::options::ConnectOnly;
    use crate::share::{Kind, Share, Told};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let talk = Conversation::replies(&[], false).breaking_after(1);
    let net = std::sync::Arc::new(curl_alloc::Lock::new(Closes(
        FakeNet::new(clock.clone())
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, talk.clone()),
        std::sync::Arc::new(AtomicU32::new(0)),
    )));
    let share = Share::with_net(Box::new(OneNet(net.clone()))).unwrap();
    share.keep(Kind::Connections).unwrap();
    let told = Told::new(&share);
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(OneNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    m.make_handle_own();
    let mut e = easy("http://127.0.0.1:1/");
    e.options_mut().connect_only = ConnectOnly::Yes;
    e.set_share_watched(share.clone(), told.handler()).unwrap();
    e.perform_in(&mut m, crate::easy::Drive::Waits).unwrap();
    assert_eq!(
        m.send_raw_for(&mut e, b"one", &mut |_, _| {}),
        Ok(RawIo::Bytes(3))
    );
    assert_eq!(talk.received(), b"one");
    let locked = std::sync::Arc::default();
    let sink = crate::handler::Handler::text(SaysLocked {
        share: share.clone(),
        locked: std::sync::Arc::clone(&locked),
    });
    e.options_mut().callbacks.failure = Some(sink.unwrap());
    told.uses();
    assert_eq!(
        m.send_raw_for(&mut e, b"x", &mut |_, _| {}),
        Err(ErrorKind::SendError)
    );
    assert_eq!(told.uses(), [Kind::Connections], "told once, to find it");
    assert_eq!(*locked.lock().unwrap(), [false], "said out of the lock");
    assert!(m.active_socket_for(&mut e).is_some(), "back in its place");
    assert_eq!(share.pool().len(), 1, "counted throughout");
}

/// A connection the handle used, kept by a share, is closed as the
/// handle joins another multi, not only its own (`curl_multi_add_handle`
/// with `data->conn`, upstream caf13df768): gone from the share's pool,
/// its socket closed.
#[test]
fn a_shared_connection_the_handle_used_closes_as_it_joins_any_multi() {
    use crate::conn::io::{Conversation, Peer};
    use crate::multi::raw::RawIo;
    use crate::options::ConnectOnly;
    use crate::share::{Kind, Share};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let talk = Conversation::replies(&[], false);
    let closed = std::sync::Arc::new(AtomicU32::new(0));
    let net = std::sync::Arc::new(curl_alloc::Lock::new(Closes(
        FakeNet::new(clock.clone())
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, talk.clone()),
        closed.clone(),
    )));
    let env = || Env {
        clock: Box::new(clock.clone()),
        net: Box::new(OneNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let share = Share::with_net(Box::new(OneNet(net.clone()))).unwrap();
    share.keep(Kind::Connections).unwrap();
    let mut own: Multi = Multi::with_env(env()).unwrap();
    own.make_handle_own();
    let mut e = easy("http://127.0.0.1:1/");
    e.options_mut().connect_only = ConnectOnly::Yes;
    e.set_share(Some(share.clone())).unwrap();
    e.perform_in(&mut own, crate::easy::Drive::Waits).unwrap();
    assert_eq!(
        own.send_raw_for(&mut e, b"one", &mut |_, _| {}),
        Ok(RawIo::Bytes(3))
    );
    assert!(e.holds_connection());
    let kept = share.pool().len();
    assert_eq!(kept, 1);
    let mut other: Multi = Multi::with_env(env()).unwrap();
    let id = other.add(Box::new(e), (), &mut NoEvents).unwrap();
    // Read out of the pool's lock, which a failing assertion would
    // otherwise poison for the share's drop.
    let kept = share.pool().len();
    assert_eq!(kept, 0, "gone from the share");
    assert_eq!(closed.load(Ordering::Relaxed), 1, "its socket closed");
    other.remove(id, &mut NoEvents).unwrap();
}

/// A connection of a share's pool that a transfer does not give back,
/// for it may not be reused, is closed through the transfer's network
/// once the transfer is done with the pool: at once, not with the share.
#[test]
fn a_share_s_connection_not_kept_is_closed_at_once() {
    use crate::conn::io::Peer;
    use crate::share::{Kind, Share};
    let clock = ManualClock::new().unwrap();
    let closed = std::sync::Arc::new(AtomicU32::new(0));
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let net = std::sync::Arc::new(curl_alloc::Lock::new(Closes(
        FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts),
        closed.clone(),
    )));
    let env = || Env {
        clock: Box::new(clock.clone()),
        net: Box::new(OneNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let share = Share::with_net(Box::new(OneNet(net.clone()))).unwrap();
    share.keep(Kind::Connections).unwrap();
    let mut m: Multi = Multi::with_env(env()).unwrap();
    let mut e = easy("tcp://127.0.0.1:1/");
    e.set_share(Some(share.clone())).unwrap();
    e.options_mut().limits.reuse.forbid = true;
    e.perform_in(&mut m, crate::easy::Drive::Waits).unwrap();
    assert_eq!(closed.load(Ordering::Relaxed), 1, "closed as given back");
}

/// The connections left idle are closed with their multi
/// (`Curl_cpool_destroy`).
#[test]
fn a_multi_closes_its_idle_connections_when_dropped() {
    use crate::conn::io::Peer;
    let clock = ManualClock::new().unwrap();
    let closed = std::sync::Arc::new(AtomicU32::new(0));
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let net = Closes(
        FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts),
        closed.clone(),
    );
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let id = m
        .add(Box::new(easy("tcp://127.0.0.1:1/")), (), &mut NoEvents)
        .unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
    assert_eq!(closed.load(Ordering::Relaxed), 0, "kept");
    drop(m);
    assert_eq!(closed.load(Ordering::Relaxed), 1);
}

/// C names an IPv6 host with its brackets where it shows the URL's host,
/// and without where it names the host itself: "Reusing existing" and
/// the connect failure.
#[test]
fn an_ipv6_host_is_named_as_c_names_it() {
    let (mut m, _clock) = networked();
    let (first, lines) = traced("tcp://[::1]:1/");
    let first = m.add(Box::new(first), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(first.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines),
        [
            "  Trying [::1]:1...\n",
            "Established connection to [::1] (::1 port 1) from ::1 port 40000 \n",
            "Connection #0 to host [::1]:1 left intact\n",
        ]
    );
    let (second, lines) = traced("tcp://[::1]:1/");
    let second = m.add(Box::new(second), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(second.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines),
        [
            "Reusing existing tcp: connection with host ::1\n",
            "Connection #0 to host [::1]:1 left intact\n",
        ]
    );
}

/// `localhost` and the names under it are the loopback addresses, IPv6
/// first, reported as C reports a resolved name; each refused address
/// is traced, and the setup fails once none is left.
#[test]
fn localhost_names_are_the_loopback_addresses() {
    let (mut m, _clock) = networked();
    let (refused, lines) = traced("tcp://localhost:2/");
    let refused = m.add(Box::new(refused), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    m.wait(
        &mut [],
        Duration::from_secs(1),
        WaitMode::Wait,
        &mut NoEvents,
    )
    .unwrap();
    perform_and_connect(&mut m);
    m.wait(
        &mut [],
        Duration::from_secs(1),
        WaitMode::Wait,
        &mut NoEvents,
    )
    .unwrap();
    perform_and_connect(&mut m);
    assert_eq!(
        messages(&mut m),
        [(refused.index(), Err(ErrorKind::CouldntConnect), 0)]
    );
    assert_eq!(
        trace_of(&lines)[..7],
        [
            "Host localhost:2 was resolved.\n",
            "IPv6: ::1\n",
            "IPv4: 127.0.0.1\n",
            "  Trying [::1]:2...\n",
            "connect to ::1 port 2 from ::1 port 40000 failed: Connection refused\n",
            "  Trying 127.0.0.1:2...\n",
            "connect to 127.0.0.1 port 2 from 127.0.0.1 port 40000 failed: Connection refused\n",
        ]
    );
    assert!(trace_of(&lines)[7].starts_with("Failed to connect to localhost:2 after "));
    let (named, lines) = traced("tcp://Foo.LocalHost.:1/");
    let named = m.add(Box::new(named), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(named.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines)[..5],
        [
            "Host Foo.LocalHost.:1 was resolved.\n",
            "IPv6: ::1\n",
            "IPv4: 127.0.0.1\n",
            "  Trying [::1]:1...\n",
            "Established connection to Foo.LocalHost. (::1 port 1) from ::1 port 40000 \n",
        ]
    );
}

/// An address that does not answer gives way to the next once the happy
/// eyeballs delay has passed: the transfer's timer wakes it then, and
/// the attempt that connects wins.
#[test]
fn a_silent_address_gives_way_after_the_eyeballs_delay() {
    let (mut m, clock) = networked();
    let (e, lines) = traced("tcp://localhost:4/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(trace_of(&lines).last().unwrap(), "  Trying [::1]:4...\n");
    assert_eq!(m.timeout(), Some(Duration::from_millis(200)));
    clock.advance(Duration::from_millis(199));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(trace_of(&lines).len(), 4, "not yet");
    clock.advance(Duration::from_millis(1));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(trace_of(&lines)[4], "  Trying 127.0.0.1:4...\n");
    clock.advance(Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines)[5],
        "Established connection to localhost (127.0.0.1 port 4) from 127.0.0.1 port 40001 \n"
    );
}

/// `e` tracing `components`.
fn tracing(mut e: Easy, components: &[u8]) -> Easy {
    let c = crate::components::Components::new().unwrap();
    c.configure(components);
    e.set_components(Some(c));
    e
}

/// The race traced as C's happy eyeballs filter traces it: set up, the
/// next address looked for in each family it asks, each attempt as it
/// starts, the first or the next, the delay armed for the next while an
/// address is left, the winner by its place among those running, and
/// the filter going once the chain is connected. The C build traces the
/// same lines connecting to a silent IPv6 address and a listening IPv4
/// one.
/// TFTP's datagrams are looked up for and race as UDP's, numbered as C
/// numbers it (`TRNSPRT_UDP`), not as TCP or QUIC.
#[test]
fn a_tftp_race_is_traced_as_udp_s() {
    let (mut m, _clock) = networked();
    let (e, lines) = traced("tftp://127.0.0.1:4/f");
    let e = tracing(e, b"happy-eyeballs,dns");
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    let raced = trace_of(&lines);
    let first = |of: &str| raced.iter().find(|l| l.starts_with(of)).map(String::as_str);
    assert_eq!(
        first("[DNS] [A+AAAA] created"),
        Some("[DNS] [A+AAAA] created DNS filter for 127.0.0.1:4, transport=4\n"),
        "{raced:#?}"
    );
    assert_eq!(
        first("[HAPPY-EYEBALLS]"),
        Some("[HAPPY-EYEBALLS] init ip ballers for transport 4\n"),
        "{raced:#?}"
    );
}

#[test]
fn the_race_is_traced_as_c_s_happy_eyeballs() {
    let (mut m, clock) = networked();
    let (e, lines) = traced("tcp://localhost:4/");
    let e = tracing(e, b"happy-eyeballs,timer");
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_millis(200));
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    let raced: Vec<_> = trace_of(&lines)
        .into_iter()
        .filter(|l| {
            l.starts_with("[HAPPY-EYEBALLS]")
                || l.starts_with("[TIMER] [HAPPY")
                || l.contains("Trying")
        })
        .collect();
    assert_eq!(
        raced,
        [
            "[HAPPY-EYEBALLS] init ip ballers for transport 3\n",
            "[HAPPY-EYEBALLS] want to do more\n",
            "[HAPPY-EYEBALLS] check for next AAAA address: found\n",
            "[HAPPY-EYEBALLS] starting first attempt for ipv6 -> 0\n",
            "  Trying [::1]:4...\n",
            "[HAPPY-EYEBALLS] checked connect attempts: 1 ongoing, 0 inconclusive\n",
            "[HAPPY-EYEBALLS] next HAPPY_EYEBALLS timeout in 200ms\n",
            "[TIMER] [HAPPY_EYEBALLS] set for 200000us\n",
            "[HAPPY-EYEBALLS] checked connect attempts: 1 ongoing, 0 inconclusive\n",
            "[HAPPY-EYEBALLS] happy eyeballs timeout expired, start next attempt\n",
            "[HAPPY-EYEBALLS] want to do more\n",
            "[HAPPY-EYEBALLS] check for next A address: found\n",
            "[HAPPY-EYEBALLS] starting next attempt for ipv4 -> 0\n",
            "  Trying 127.0.0.1:4...\n",
            "[HAPPY-EYEBALLS] checked connect attempts: 2 ongoing, 0 inconclusive\n",
            "[HAPPY-EYEBALLS] connect attempt #1 successful\n",
            "[HAPPY-EYEBALLS] Connected to localhost (127.0.0.1) port 4\n",
            "[TIMER] [HAPPY_EYEBALLS] cleared\n",
            "[HAPPY-EYEBALLS] removing connected setup filter\n",
            "[HAPPY-EYEBALLS] destroy\n",
        ]
    );
}

/// The last attempt failing ends the race: it looks for another address
/// in each family, finds none, and says so between the attempt's failure
/// and the transfer's, as C's tool does against a refusing port.
#[test]
fn a_race_with_no_attempt_left_says_so() {
    let (mut m, _clock) = networked();
    let (e, lines) = traced("tcp://127.0.0.1:2/");
    let e = tracing(e, b"happy-eyeballs");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::CouldntConnect), 0)]
    );
    let lines = trace_of(&lines);
    let at = lines
        .iter()
        .position(|l| l == "[HAPPY-EYEBALLS] no more attempts to try\n")
        .unwrap();
    assert!(
        lines[at - 4].starts_with("connect to 127.0.0.1 port 2 from "),
        "{lines:?}"
    );
    assert_eq!(
        lines[at - 3..at],
        [
            "[HAPPY-EYEBALLS] want to do more\n",
            "[HAPPY-EYEBALLS] check for next AAAA address: none\n",
            "[HAPPY-EYEBALLS] check for next A address: none\n",
        ]
    );
    assert!(
        lines[at + 1].starts_with("Failed to connect to 127.0.0.1:2 after "),
        "{lines:?}"
    );
    assert_eq!(
        lines[0],
        "[HAPPY-EYEBALLS] init ip ballers for transport 3\n"
    );
}

/// One transfer of `url` on `m`, tracing the DNS component: its lines
/// and the cache's, but the C debug build's `hostip_resolv` line, which
/// starts each lookup and is checked apart.
fn dns_lines(m: &mut Multi, url: &str, set: impl FnOnce(&mut Options)) -> Vec<String> {
    let (mut e, lines) = traced(url);
    // A connection of its own, the name looked up again.
    e.options_mut().limits.reuse.fresh = true;
    set(e.options_mut());
    let e = tracing(e, b"dns");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    dns_only(trace_of(&lines))
}

/// The DNS component's lines of `lines`, as `dns_lines` keeps them: the
/// cache's, not the race's questions of the answer (`get Nth result`)
/// nor the filters' own life, which tests of their own pin.
fn dns_only(lines: Vec<String>) -> Vec<String> {
    // The debug build says `hostip_resolv(H:P)` as each lookup starts,
    // just before the cache is looked in; each later look for a resolve's
    // answer says the cache's line alone, as C's debug build does.
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&n| lines[n].contains("] hostip_resolv("))
        .collect();
    let lookups = lines.iter().filter(|l| l.contains("cache lookup")).count();
    if cfg!(feature = "debug-hooks") {
        assert_eq!(starts.is_empty(), lookups == 0, "{lines:?}");
        for &at in &starts {
            let next = lines[at + 1..].iter().find(|l| l.starts_with("[DNS]"));
            let looks = next.is_some_and(|l| {
                l.contains("cache lookup") || l.contains("cache entry does not have")
            });
            assert!(looks, "{lines:?}");
        }
    } else {
        assert!(starts.is_empty(), "{lines:?}");
    }
    lines
        .into_iter()
        .filter(|l| {
            (l.starts_with("[DNS]")
                && !l.contains("] hostip_resolv(")
                && !l.contains("] Curl_conn_connect(")
                && !l.starts_with("[DNS] get ")
                && !filter_life(l))
                || l.starts_with("Hostname")
                || l.starts_with("Negative")
        })
        .map(|l| l.trim_end().to_owned())
        .collect()
}

/// A line of a DNS filter's own life: made, added, started, its chain
/// below connected, and gone (`cf-dns.c`, `cfilters.c`).
fn filter_life(line: &str) -> bool {
    [
        "] created DNS filter for ",
        "] cf_dns_start ",
        "[DNS] resolved unix://",
        "[DNS] connected filter chain below",
        "[DNS] removing connected setup filter",
        "[DNS] destroy",
    ]
    .iter()
    .any(|p| line.contains(p))
}

/// A threaded resolve whose A answers with nothing while its AAAA is
/// still out says so as C's does: as the answer is looked for, IPv4's
/// `(none)` as A's item is taken, and A counted among the responses
/// (`async_thrdd_check_done`, `hostip_resolv_take_result`), the DNS
/// filter waiting on for AAAA (`cf_dns_ready_to_connect`); IPv6's
/// addresses once AAAA comes.
#[test]
fn an_a_answered_empty_before_aaaa_is_said_as_it_comes() {
    use crate::conn::io::{Late, Peer, SharedNet};
    let clock = ManualClock::new().unwrap();
    let late = Late::new();
    let net = FakeNet::new(clock.clone())
        .with_peer(
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1)),
            Peer::Accepts,
        )
        .with_late_name(
            "v6only.test",
            &[std::net::Ipv6Addr::LOCALHOST.into()],
            &late,
        )
        .with_v4_first();
    let shared = std::sync::Arc::new(curl_alloc::Lock::new(net));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(SharedNet(shared)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (e, lines) = traced("tcp://v6only.test:1/");
    let e = tracing(e, b"dns");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    late.release();
    m.perform(&mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(
        dns_only(trace_of(&lines)),
        [
            "[DNS] cache lookup v6only.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] queueing query [0/1] AAAA v6only.test:1",
            "[DNS] queueing query [0/1] A v6only.test:1",
            "[DNS] [A+AAAA] hostip_resolv started -> 81",
            "[DNS] cache lookup v6only.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] Host v6only.test:1 resolved IPv4: (none)",
            "[DNS] [A+AAAA] resolve incomplete, responses=A, ongoing=1 for v6only.test:1",
            "[DNS] cache lookup v6only.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] Host v6only.test:1 resolved IPv6: ::1",
            "[DNS] [A+AAAA] resolve complete for v6only.test:1",
            "[DNS] cached entry for v6only.test:1 queries=A+AAAA",
            "[DNS] [1] shutdown async",
            "[DNS] [1] destroy async",
        ]
    );
}

/// A resolver that queues each family as a query of its own and answers
/// later is traced as C's threaded one: each query queued, IPv6's first,
/// then each family's addresses as its answer is taken, IPv4's first; and
/// none for a name that has none (`async_thrdd_query`,
/// `async_thrdd_report_item`). Each resolve's record, numbered by the
/// multi, is let go of as the transfer is done and its handle is
/// (`Curl_resolv_shutdown_all`, `Curl_resolv_destroy_all`).
#[test]
fn a_queued_resolve_is_traced_as_c_s_threaded_resolver() {
    use crate::conn::io::{Late, Peer, SharedNet};
    let clock = ManualClock::new().unwrap();
    let (late, gone) = (Late::new(), Late::new());
    let net = FakeNet::new(clock.clone())
        .with_peer(
            std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            Peer::Accepts,
        )
        .with_late_name("late.test", &[[127, 0, 0, 1].into()], &late)
        .with_late_name("gone.test", &[], &gone);
    let shared = std::sync::Arc::new(curl_alloc::Lock::new(net));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(SharedNet(shared)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    // Each name's answer comes after its first pass.
    let mut run = |url: &str, gate: &Late, v4: bool| {
        let (mut e, lines) = traced(url);
        if v4 {
            e.options_mut().ip_version = IpVersion::V4;
        }
        let e = tracing(e, b"dns");
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        gate.release();
        m.perform(&mut NoEvents).unwrap();
        m.remove(id, &mut NoEvents).unwrap();
        dns_only(trace_of(&lines))
    };
    assert_eq!(
        run("tcp://late.test:1/", &late, false),
        [
            "[DNS] cache lookup late.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] queueing query [0/1] AAAA late.test:1",
            "[DNS] queueing query [0/1] A late.test:1",
            "[DNS] [A+AAAA] hostip_resolv started -> 81",
            "[DNS] cache lookup late.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] [A+AAAA] resolve incomplete, responses=-, ongoing=2 for late.test:1",
            "[DNS] cache lookup late.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] Host late.test:1 resolved IPv4: 127.0.0.1",
            "[DNS] Host late.test:1 resolved IPv6: (none)",
            "[DNS] [A+AAAA] resolve complete for late.test:1",
            "[DNS] cached entry for late.test:1 queries=A+AAAA",
            "[DNS] [1] shutdown async",
            "[DNS] [1] destroy async",
        ]
    );
    assert_eq!(
        run("tcp://gone.test:1/", &gone, true),
        [
            "[DNS] cache lookup gone.test:1 queries=A -> 0 not found",
            "[DNS] queueing query [1/2] A gone.test:1",
            "[DNS] [A] hostip_resolv started -> 81",
            "[DNS] cache lookup gone.test:1 queries=A -> 0 not found",
            "[DNS] [A] resolve incomplete, responses=-, ongoing=1 for gone.test:1",
            "[DNS] cache lookup gone.test:1 queries=A -> 0 not found",
            "[DNS] Host gone.test:1 resolved IPv4: (none)",
            "[DNS] cache negative name resolve for gone.test:1 type=A",
            "[DNS] [A] error resolving: 6",
            "[DNS] [2] shutdown async",
            "[DNS] [2] destroy async",
        ]
    );
}

/// The threaded resolver's answer taken clears the name's timer, said
/// after the answers' lines whether a family's address came or none did,
/// and not while a query is still out (`Curl_async_take_result`'s
/// `Curl_expire_clear`, after `async_thrdd_check_done` says done).
#[test]
fn a_queued_resolve_s_answer_clears_the_name_timer() {
    use crate::conn::io::{Late, Peer, SharedNet};
    let clock = ManualClock::new().unwrap();
    let (late, gone) = (Late::new(), Late::new());
    let net = FakeNet::new(clock.clone())
        .with_peer(
            std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            Peer::Accepts,
        )
        .with_late_name("late.test", &[[127, 0, 0, 1].into()], &late)
        .with_late_name("gone.test", &[], &gone);
    let shared = std::sync::Arc::new(curl_alloc::Lock::new(net));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(SharedNet(shared)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    // Each name's answer comes after its first pass.
    let mut run = |url: &str, gate: &Late| {
        let (e, lines) = traced(url);
        let e = tracing(e, b"dns,timer");
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        gate.release();
        m.perform(&mut NoEvents).unwrap();
        m.remove(id, &mut NoEvents).unwrap();
        trace_of(&lines)
            .into_iter()
            .map(|l| l.trim_end().to_owned())
            .filter(|l| l.contains(" resolved IPv") || l == "[TIMER] [ASYNC_NAME] cleared")
            .collect::<Vec<_>>()
    };
    assert_eq!(
        run("tcp://late.test:1/", &late),
        [
            "[DNS] Host late.test:1 resolved IPv4: 127.0.0.1",
            "[DNS] Host late.test:1 resolved IPv6: (none)",
            "[TIMER] [ASYNC_NAME] cleared",
        ]
    );
    assert_eq!(
        run("tcp://gone.test:1/", &gone),
        [
            "[DNS] Host gone.test:1 resolved IPv4: (none)",
            "[DNS] Host gone.test:1 resolved IPv6: (none)",
            "[TIMER] [ASYNC_NAME] cleared",
        ]
    );
}

/// The DNS component traces the cache as C's does: each lookup, what
/// answered a name it did not have and its keeping, the queries named
/// as the IP version and an address's own family make them.
#[test]
fn the_dns_cache_is_traced_as_c_looks_in_it() {
    let (mut m, _clock) = networked();
    assert_eq!(
        dns_lines(&mut m, "tcp://v4.test:1/", |_| {}),
        [
            "[DNS] cache lookup v4.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] [A+AAAA] hostip_resolv started -> 81",
            "[DNS] [A+AAAA] resolve complete for v4.test:1",
            "[DNS] cached entry for v4.test:1 queries=A+AAAA",
        ]
    );
    assert_eq!(
        dns_lines(&mut m, "tcp://v4.test:1/", |_| {}),
        [
            "[DNS] cache lookup v4.test:1 queries=A+AAAA -> 0 found",
            "Hostname v4.test was found in DNS cache",
        ]
    );
    assert_eq!(
        dns_lines(&mut m, "tcp://127.0.0.1:1/", |o| o.ip_version =
            IpVersion::V6),
        [
            "[DNS] cache lookup 127.0.0.1:1 queries=A+AAAA -> 0 not found",
            "[DNS] [A+AAAA] hostip_resolv started -> 0",
            "[DNS] cached entry for 127.0.0.1:1 queries=A+AAAA",
        ]
    );
    assert_eq!(
        dns_lines(&mut m, "tcp://localhost:1/", |o| o.ip_version =
            IpVersion::V4),
        [
            "[DNS] cache lookup localhost:1 queries=A -> 0 not found",
            "[DNS] [A] hostip_resolv started -> 0",
            "[DNS] cached entry for localhost:1 queries=A",
        ]
    );
}

/// A resolver library's resolve, of 127.0.0.1 or of a name that does not
/// exist (`missing`): with its queries out as it is asked (`out`), answered
/// at its first run, as a DNS server may answer before the start looks;
/// otherwise answered as it is asked, as c-ares answers a name from the
/// hosts file.
#[derive(Clone, Copy, Debug)]
struct FirstLook {
    out: bool,
    missing: bool,
}

#[derive(Debug)]
struct FirstLookResolve {
    asked: FirstLook,
    performed: bool,
    /// It runs out of memory where it would answer.
    oom: bool,
    /// It answers 127.0.0.2 as well.
    twice: bool,
}

impl crate::conn::io::DnsResolve for FirstLookResolve {
    fn perform(&mut self) -> Result<(), curl_alloc::OutOfMemory> {
        self.performed = true;
        Ok(())
    }
    fn wants(&self) -> &[(Box<dyn crate::conn::io::Socket>, Events)] {
        &[]
    }
    fn due(&self, within: Duration) -> Duration {
        within
    }
    fn partial(&self) -> Result<crate::conn::io::Partial, curl_alloc::OutOfMemory> {
        let done = self.ongoing().0 == 0;
        let addrs = match done && !self.asked.missing {
            true => vec![std::net::IpAddr::from([127, 0, 0, 1]).into()],
            false => Vec::new(),
        };
        Ok(crate::conn::io::Partial {
            addrs,
            v6_answered: true,
            v4_answered: done,
        })
    }
    fn ongoing(&self) -> (u32, &'static str) {
        match self.asked.out && !self.performed {
            true => (1, "-"),
            false => (0, "A"),
        }
    }
    fn answer(
        &mut self,
    ) -> Option<Result<Vec<crate::conn::io::ScopedIp>, crate::conn::io::ResolveFailure>> {
        if self.ongoing().0 > 0 {
            None
        } else if self.oom {
            Some(Err(crate::conn::io::ResolveFailure::OutOfMemory))
        } else if self.asked.missing {
            Some(Err(crate::conn::io::ResolveFailure::NotFound))
        } else if self.twice {
            Some(Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 1]).into(),
                std::net::IpAddr::from([127, 0, 0, 2]).into(),
            ]))
        } else {
            Some(Ok(vec![std::net::IpAddr::from([127, 0, 0, 1]).into()]))
        }
    }
    fn record(&mut self) -> Option<crate::doh::RecordAnswer> {
        None
    }
    fn explain(&self) -> Option<&'static str> {
        self.asked.missing.then_some("Domain name not found")
    }
    fn status(&self) -> i32 {
        // `ARES_ENOTFOUND`.
        if self.asked.missing { 4 } else { 0 }
    }
}

impl crate::conn::io::DnsLibrary for FirstLook {
    fn resolve(
        &self,
        _: crate::conn::io::DnsAsk<'_>,
        _: &mut crate::conn::io::DnsSay<'_>,
    ) -> Result<Box<dyn crate::conn::io::DnsResolve>, crate::conn::io::DnsRefused> {
        Ok(Box::new(FirstLookResolve {
            asked: *self,
            performed: false,
            oom: false,
            twice: false,
        }))
    }
}

/// A resolver library whose resolve runs out of memory at the start's
/// first look.
#[derive(Debug)]
struct OomAtFirstLook;

impl crate::conn::io::DnsLibrary for OomAtFirstLook {
    fn resolve(
        &self,
        _: crate::conn::io::DnsAsk<'_>,
        _: &mut crate::conn::io::DnsSay<'_>,
    ) -> Result<Box<dyn crate::conn::io::DnsResolve>, crate::conn::io::DnsRefused> {
        let asked = FirstLook {
            out: true,
            missing: false,
        };
        Ok(Box::new(FirstLookResolve {
            asked,
            performed: false,
            oom: true,
            twice: false,
        }))
    }
}

/// A resolver library that answers two addresses as it is asked, as
/// c-ares answers `localhost.localdomain` from the hosts file.
#[derive(Debug)]
struct TwoAsAsked;

impl crate::conn::io::DnsLibrary for TwoAsAsked {
    fn resolve(
        &self,
        _: crate::conn::io::DnsAsk<'_>,
        _: &mut crate::conn::io::DnsSay<'_>,
    ) -> Result<Box<dyn crate::conn::io::DnsResolve>, crate::conn::io::DnsRefused> {
        let asked = FirstLook {
            out: false,
            missing: false,
        };
        Ok(Box::new(FirstLookResolve {
            asked,
            performed: false,
            oom: false,
            twice: true,
        }))
    }
}

/// A library's answer is shuffled as it is taken, before the take is
/// said: the C build over c-ares traces `localhost.localdomain`, two
/// addresses from the hosts file, with `Shuffling 2 addresses` just
/// before `ares_take_result`.
#[test]
fn a_library_s_answer_is_shuffled_before_its_take_is_said() {
    let (result, lines) = over_library(&TwoAsAsked, "tcp://now.test:1/", |o| o.dns_shuffle = true);
    assert_eq!(result, Ok(()));
    assert_eq!(
        lines,
        [
            "[DNS] cache lookup now.test:1 queries=A -> 0 not found",
            "[DNS] [A] hostip_resolv started -> 81",
            "[DNS] cache lookup now.test:1 queries=A -> 0 not found",
            "[DNS] Shuffling 2 addresses",
            "[DNS] [A] ares_take_result, result=0, ares_result=0, ares_status=0, dns=found",
            "[DNS] [A] resolve complete for now.test:1",
            "[DNS] cached entry for now.test:1 queries=A",
            "[DNS] [1] destroy async",
        ]
    );
}

/// A resolver library that cannot start a resolve, as c-ares's channel
/// cannot be made (`async_ares_init`).
#[derive(Debug)]
struct RefusesToStart;

impl crate::conn::io::DnsLibrary for RefusesToStart {
    fn resolve(
        &self,
        _: crate::conn::io::DnsAsk<'_>,
        _: &mut crate::conn::io::DnsSay<'_>,
    ) -> Result<Box<dyn crate::conn::io::DnsResolve>, crate::conn::io::DnsRefused> {
        Err(crate::conn::io::DnsRefused::Init)
    }
}

/// `library`, as the libraries a handle is given.
fn with_dns(
    library: &'static dyn crate::conn::io::DnsLibrary,
) -> crate::libraries::SharedLibraries {
    crate::libraries::SharedLibraries::new(crate::libraries::Libraries {
        dns: Some(library),
        ..crate::libraries::Libraries::NONE
    })
    .unwrap()
}

/// The trace of a transfer of `url` over IPv4 alone, resolving through
/// `library`, `set` as it is set up: its result, and its DNS lines and
/// failures, as `dns_only` keeps them.
fn over_first_look(
    library: FirstLook,
    url: &str,
    set: impl FnOnce(&mut crate::options::Options),
) -> (Result<(), ErrorKind>, Vec<String>) {
    over_library(Box::leak(Box::new(library)), url, set)
}

/// The same, resolving through any `library`.
fn over_library(
    library: &'static dyn crate::conn::io::DnsLibrary,
    url: &str,
    set: impl FnOnce(&mut crate::options::Options),
) -> (Result<(), ErrorKind>, Vec<String>) {
    let (mut m, _clock) = networked();
    let libraries = with_dns(library);
    let (mut e, lines) = traced(url);
    e.options_mut().ip_version = IpVersion::V4;
    set(e.options_mut());
    e.set_libraries(libraries);
    let e = tracing(e, b"dns");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    let all = trace_of(&lines);
    let failures: Vec<String> = all
        .iter()
        .filter(|l| l.starts_with("Could not"))
        .cloned()
        .collect();
    let mut kept = dns_only(all.clone());
    kept.retain(|l| l.starts_with("[DNS]"));
    let lines = all
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| kept.contains(l) || failures.iter().any(|f| f.trim_end() == l))
        .collect();
    (result, lines)
}

/// A resolver library whose queries are out as its resolve starts, and
/// that has the answer at the start's first look, has it taken inside
/// the start, as C's `hostip_resolv_start` takes it
/// (`hostip_resolv_take_result` on `CURLE_AGAIN`): the take's own line and
/// `resolve complete`, then the resolve's record destroyed at once,
/// numbered all the same (`hostip_async_new`, `Curl_async_destroy`), then
/// `started -> 0` and the answer kept, with no look in the cache between
/// and nothing left to shut down as the transfer is done. Built from C's
/// code: a C build answers so only when a DNS server's answer beats the
/// look, and the order is the same for the HTTPS record, seen so.
#[test]
fn an_answer_a_library_has_at_its_first_look_is_taken_inside_the_start() {
    let library = FirstLook {
        out: true,
        missing: false,
    };
    let (result, lines) = over_first_look(library, "tcp://now.test:1/", |_| {});
    assert_eq!(result, Ok(()));
    assert_eq!(
        lines,
        [
            "[DNS] cache lookup now.test:1 queries=A -> 0 not found",
            "[DNS] [A] ares_take_result, result=0, ares_result=0, ares_status=0, dns=found",
            "[DNS] [A] resolve complete for now.test:1",
            "[DNS] [1] destroy async",
            "[DNS] [A] hostip_resolv started -> 0",
            "[DNS] cached entry for now.test:1 queries=A",
        ]
    );
}

/// A resolver library that answers as its resolve is asked, with no query
/// out, is not looked at inside the start: C's c-ares then returns
/// `CURLE_OK` from `Curl_async_getaddrinfo`, which the start reports as
/// `CURLE_AGAIN`, and the answer is taken at the look after it, the
/// resolve's record kept until the chain below its filter connects. C's
/// tool over c-ares traces `http://localhost4:PORT/`, a name from the
/// hosts file, so.
#[test]
fn an_answer_a_library_had_as_it_was_asked_is_taken_at_the_next_look() {
    let library = FirstLook {
        out: false,
        missing: false,
    };
    let (result, lines) = over_first_look(library, "tcp://now.test:1/", |_| {});
    assert_eq!(result, Ok(()));
    assert_eq!(
        lines,
        [
            "[DNS] cache lookup now.test:1 queries=A -> 0 not found",
            "[DNS] [A] hostip_resolv started -> 81",
            "[DNS] cache lookup now.test:1 queries=A -> 0 not found",
            "[DNS] [A] ares_take_result, result=0, ares_result=0, ares_status=0, dns=found",
            "[DNS] [A] resolve complete for now.test:1",
            "[DNS] cached entry for now.test:1 queries=A",
            "[DNS] [1] destroy async",
        ]
    );
}

/// A resolver library that says a name does not exist at the start's
/// first look fails inside the start, in C's order: the take's words
/// (`Curl_async_take_result`'s and `hostip_resolv_take_result`'s
/// `Curl_async_failed`), the record destroyed, `started -> 6`, the name
/// kept as not existing, `hostip_resolv`'s failure, then the DNS filter's
/// (`cf_dns_start`, `cf_dns_connect`). Built from C's code.
#[test]
fn a_failure_a_library_has_at_its_first_look_is_said_inside_the_start() {
    let library = FirstLook {
        out: true,
        missing: true,
    };
    let (result, lines) = over_first_look(library, "tcp://nx.test:1/", |_| {});
    assert_eq!(result, Err(ErrorKind::CouldntResolveHost));
    assert_eq!(
        lines,
        [
            "[DNS] cache lookup nx.test:1 queries=A -> 0 not found",
            "Could not resolve [A] for host: nx.test (Domain name not found)",
            "[DNS] [A] ares_take_result, result=6, ares_result=0, ares_status=4, dns=not found",
            "Could not resolve [A] for host: nx.test",
            "[DNS] [1] destroy async",
            "[DNS] [A] hostip_resolv started -> 6",
            "[DNS] cache negative name resolve for nx.test:1 type=A",
            "Could not resolve: nx.test:1",
            "Could not resolve: nx.test",
            "[DNS] [A] error resolving: 6",
        ]
    );
}

/// A bind's name a resolver library answers at the start's first look is
/// taken inside the blocking resolve's start, in the setup's order, its
/// record destroyed as the start ends (`Curl_resolv_blocking`'s
/// `hostip_resolv`); a name it says does not exist then fails there as the
/// setup's does, and is kept as not existing (`hostip_resolv`'s
/// `Curl_dnscache_add_negative`). Built from C's code.
#[test]
fn a_bind_s_name_a_library_answers_at_its_first_look_is_taken_inside_the_start() {
    let bind = |name: &[u8]| {
        let mut host = b"host!".to_vec();
        host.extend_from_slice(name);
        move |o: &mut crate::options::Options| {
            o.sockets.make_mut().unwrap().local.interface =
                crate::options::Interface::parse(&host).unwrap();
        }
    };
    let library = FirstLook {
        out: true,
        missing: false,
    };
    // The bind's lines, after the setup's for its address.
    let bind_s = |lines: Vec<String>, name: &str| {
        let at = lines.iter().position(|l| l.contains(name)).unwrap();
        lines[at..].to_vec()
    };
    let (_, lines) = over_first_look(library, "tcp://127.0.0.1:1/", bind(b"now.test"));
    assert_eq!(
        bind_s(lines, "now.test"),
        [
            "[DNS] cache lookup now.test:80 queries=A -> 0 not found",
            "[DNS] [A] ares_take_result, result=0, ares_result=0, ares_status=0, dns=found",
            "[DNS] [A] resolve complete for now.test:80",
            "[DNS] [1] destroy async",
            "[DNS] [A] hostip_resolv started -> 0",
            "[DNS] cached entry for now.test:80 queries=A",
        ]
    );
    let library = FirstLook {
        out: true,
        missing: true,
    };
    let (result, lines) = over_first_look(library, "tcp://127.0.0.1:1/", bind(b"nx.test"));
    assert_eq!(result, Err(ErrorKind::InterfaceFailed));
    let lines = bind_s(lines, "nx.test");
    assert_eq!(
        lines[..8],
        [
            "[DNS] cache lookup nx.test:80 queries=A -> 0 not found",
            "Could not resolve [A] for host: nx.test (Domain name not found)",
            "[DNS] [A] ares_take_result, result=6, ares_result=0, ares_status=4, dns=not found",
            "Could not resolve [A] for host: nx.test",
            "[DNS] [1] destroy async",
            "[DNS] [A] hostip_resolv started -> 6",
            "[DNS] cache negative name resolve for nx.test:80 type=A",
            "Could not resolve: nx.test:80",
        ],
        "{lines:#?}"
    );
}

/// A resolver library that runs out of memory at the start's first look
/// fails the transfer for memory, not as a name not found.
#[test]
fn a_library_out_of_memory_at_its_first_look_fails_the_transfer_so() {
    let (result, _) = over_library(&OomAtFirstLook, "tcp://now.test:1/", |_| {});
    assert_eq!(result, Err(ErrorKind::OutOfMemory));
}

/// A resolver library that cannot start the resolve fails it as C's
/// `hostip_resolv_start` does: the resolve's record, made before it was
/// asked for, goes at once (`hostip_async_new`, `Curl_async_destroy`),
/// then the start's code and `hostip_resolv`'s failure, then the DNS
/// filter's (`cf_dns_start`, `cf_dns_connect`). Built from C's code.
#[test]
fn a_library_that_cannot_start_a_resolve_lets_its_record_go_at_once() {
    let (result, lines) = over_library(&RefusesToStart, "tcp://now.test:1/", |_| {});
    assert_eq!(result, Err(ErrorKind::FailedInit));
    assert_eq!(
        lines,
        [
            "[DNS] cache lookup now.test:1 queries=A -> 0 not found",
            "[DNS] [1] destroy async",
            "[DNS] [A] hostip_resolv started -> 2",
            "Could not resolve: now.test",
            "[DNS] [A] error resolving: 2",
        ]
    );
}

/// A handle holding a record of a resolve, out of any multi: its
/// transfer's name answered by a library at the look after the start, to
/// a peer that refuses, so that the record is kept to the end; traced for
/// `components` through `probe`.
fn holding_a_record(components: &[u8], probe: LoneProbe) -> (Box<Easy>, TransferId) {
    let (mut m, _clock) = networked();
    let library: &'static FirstLook = Box::leak(Box::new(FirstLook {
        out: false,
        missing: false,
    }));
    let mut e = easy("tcp://now.test:2/");
    e.options_mut().output.verbose = true;
    e.options_mut().ip_version = IpVersion::V4;
    e.set_libraries(with_dns(library));
    let e = tracing(e, components);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Err(ErrorKind::CouldntConnect)
    );
    let mut easy = m.remove(id, &mut NoEvents).unwrap().easy;
    easy.options_mut()
        .callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(probe).unwrap()),
        )
        .unwrap();
    (easy, id)
}

/// What a lone handle's debug function saw as a record went: each line,
/// and what it was let do then.
#[derive(Clone, Default)]
struct LoneProbe {
    seen: Arc<curl_alloc::Lock<Vec<String>>>,
    /// Another transfer's id, which the handle is not.
    other: Arc<curl_alloc::Lock<Option<TransferId>>>,
}

impl crate::handler::DebugHandler for LoneProbe {
    fn debug(
        &self,
        cx: &mut crate::multi::TransferCx<'_>,
        kind: crate::handler::DebugKind,
        data: &[u8],
    ) {
        if kind != crate::handler::DebugKind::Text {
            return;
        }
        let me = cx.me();
        let other = self
            .other
            .lock()
            .unwrap()
            .expect("set before the records go");
        let flags = crate::ws::SendFlags {
            kind: Some(crate::ws::FrameKind::Text),
            more: false,
        };
        let line = format!(
            "{} itself={} other={} pause={:?} frame={:?}",
            String::from_utf8_lossy(data).trim_end(),
            cx.options_mut(me).is_some(),
            cx.options_mut(other).is_some(),
            cx.pause(me, PauseRequest::RECV),
            cx.ws_start_frame(flags, 1),
        );
        self.seen.lock().unwrap().push(line);
    }
}

/// A handle out of any multi that lets go of what it kept of its resolves
/// says so through its debug function, as C's `Curl_close` does, only if
/// it is verbose and traces DNS. The function reaches that handle alone,
/// by its own id, and may neither pause it nor send a frame on it, as
/// there is no transfer (`Curl_resolv_destroy_all`).
#[test]
fn a_lone_handle_s_records_go_through_its_debug_function_reaching_it_alone() {
    let probe = LoneProbe::default();
    let (mut easy, id) = holding_a_record(b"dns", probe.clone());
    *probe.other.lock().unwrap() = Some(id);
    assert!(easy.holds_resolves());
    easy.release_resolves();
    assert!(!easy.holds_resolves());
    assert_eq!(
        *probe.seen.lock().unwrap(),
        [
            "[DNS] [1] destroy async itself=true other=false pause=Err(BadFunctionArgument) \
          frame=Err(SendError)"
        ]
    );
    // Not tracing DNS, or not verbose, it says nothing.
    let quiet = LoneProbe::default();
    let (mut easy, id) = holding_a_record(b"tcp", quiet.clone());
    *quiet.other.lock().unwrap() = Some(id);
    assert!(easy.holds_resolves());
    easy.release_resolves();
    assert!(!easy.holds_resolves());
    let silent = LoneProbe::default();
    let (mut easy, id) = holding_a_record(b"dns", silent.clone());
    *silent.other.lock().unwrap() = Some(id);
    easy.options_mut().output.verbose = false;
    easy.release_resolves();
    assert_eq!(*quiet.seen.lock().unwrap(), Vec::<String>::new());
    assert_eq!(*silent.seen.lock().unwrap(), Vec::<String>::new());
}

/// A network whose `late.test` answers both families late, IPv6's first
/// (`first`), or IPv4's, and the multi over it.
fn late_both(first: crate::conn::io::Family, late: &crate::conn::io::Late) -> (Multi, ManualClock) {
    use crate::conn::io::{Peer, SharedNet};
    let clock = ManualClock::new().unwrap();
    let v6 = std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
    let v4 = std::net::IpAddr::from([127, 0, 0, 1]);
    let net = FakeNet::new(clock.clone())
        .with_peer(std::net::SocketAddr::new(v6, 3), Peer::Silent)
        .with_peer(std::net::SocketAddr::new(v4, 3), Peer::Silent)
        .with_peer(std::net::SocketAddr::new(v6, 1), Peer::Accepts)
        .with_peer(std::net::SocketAddr::new(v4, 1), Peer::Accepts)
        .with_late_name("late.test", &[v6, v4], late);
    let net = match first {
        crate::conn::io::Family::V4 => net.with_v4_first(),
        _ => net.with_v6_first(),
    };
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(SharedNet(Arc::new(curl_alloc::Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), clock)
}

/// The DNS lines of a transfer of `url` over `late_both`'s network, asked
/// for `ip`, run `runs` times before the late family answers and once
/// after.
fn late_lines(
    first: crate::conn::io::Family,
    ip: IpVersion,
    url: &str,
    runs: usize,
) -> Vec<String> {
    let late = crate::conn::io::Late::new();
    let (mut m, clock) = late_both(first, &late);
    let (mut e, lines) = traced(url);
    e.options_mut().ip_version = ip;
    let e = tracing(e, b"dns");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..runs {
        m.perform(&mut NoEvents).unwrap();
        clock.advance(Duration::from_millis(1));
    }
    late.release();
    m.perform(&mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    dns_only(trace_of(&lines))
        .into_iter()
        .filter(|l| !l.contains("queueing query") && !l.contains("cache lookup"))
        .collect()
}

/// A threaded resolve whose AAAA answers while A is out says IPv6's
/// addresses once, as they are taken, and counts AAAA among the responses
/// and A as ongoing at each look after (`async_thrdd_report_item`,
/// `hostip_resolv_take_result`); IPv4's once A comes.
#[test]
fn an_aaaa_answered_before_a_is_said_once_and_counted_at_each_look() {
    let lines = late_lines(
        crate::conn::io::Family::V6,
        IpVersion::Any,
        "tcp://late.test:3/",
        3,
    );
    let incomplete = "[DNS] [A+AAAA] resolve incomplete, responses=AAAA, ongoing=1 for late.test:3";
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "[DNS] Host late.test:3 resolved IPv6: ::1")
            .count(),
        1,
        "{lines:#?}"
    );
    assert!(
        lines.iter().filter(|l| l.as_str() == incomplete).count() >= 2,
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("responses=-")),
        "{lines:#?}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "[DNS] Host late.test:3 resolved IPv4: 127.0.0.1")
            .count(),
        1,
        "{lines:#?}"
    );
}

/// A threaded resolve of IPv4 alone counts no AAAA among its responses,
/// whatever its resolver has of IPv6, as AAAA was not asked
/// (`Curl_resolv_has_answers`'s queries undertaken).
#[test]
fn a_family_not_asked_for_is_not_counted_among_the_responses() {
    for (first, ip, queries) in [
        (crate::conn::io::Family::V6, IpVersion::V4, "A"),
        (crate::conn::io::Family::V4, IpVersion::V6, "AAAA"),
    ] {
        let lines = late_lines(first, ip, "tcp://late.test:3/", 2);
        let incomplete =
            format!("[DNS] [{queries}] resolve incomplete, responses=-, ongoing=1 for late.test:3");
        assert!(lines.contains(&incomplete), "{lines:#?}");
        assert!(
            !lines.iter().any(|l| l.contains("incomplete, responses=A")),
            "{lines:#?}"
        );
    }
}

/// Two transfers of one name, both waiting on its resolve: the first
/// takes the answer and keeps it; the second, looking in the cache first
/// as it looks for its own (`Curl_resolv_take_result`), finds it there,
/// says so and tells its record it is not wanted (`Curl_async_shutdown`).
#[test]
fn a_name_resolved_meanwhile_lets_the_second_transfer_s_resolve_go() {
    let late = crate::conn::io::Late::new();
    let (mut m, _clock) = late_both(crate::conn::io::Family::V4, &late);
    let (e, first) = traced("tcp://late.test:1/");
    let one = m
        .add(Box::new(tracing(e, b"dns")), (), &mut NoEvents)
        .unwrap();
    let (e, second) = traced("tcp://late.test:1/");
    let two = m
        .add(Box::new(tracing(e, b"dns")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    late.release();
    m.perform(&mut NoEvents).unwrap();
    m.remove(one, &mut NoEvents).unwrap();
    m.remove(two, &mut NoEvents).unwrap();
    let first = dns_only(trace_of(&first));
    assert!(
        first
            .iter()
            .any(|l| l == "[DNS] cached entry for late.test:1 queries=A+AAAA"),
        "{first:#?}"
    );
    let lines = trace_of(&second);
    let at = lines
        .iter()
        .position(|l| l == "[DNS] cache lookup late.test:1 queries=A+AAAA -> 0 found\n")
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(
        lines[at + 1..at + 3],
        [
            "Hostname 'late.test' was found in DNS cache\n",
            "[DNS] [2] shutdown async\n",
        ],
        "{lines:#?}"
    );
}

/// A threaded resolve's queries are numbered as the transfer's record of
/// it is, not as its resolver numbers it: here the multi's second record,
/// the first having been a library's resolve, but the resolver's first
/// (`hostip_async_new`, `async_thrdd_query`).
#[test]
fn a_queued_resolve_is_numbered_by_its_record() {
    let late = crate::conn::io::Late::new();
    let (mut m, _clock) = late_both(crate::conn::io::Family::V4, &late);
    let library: &'static FirstLook = Box::leak(Box::new(FirstLook {
        out: false,
        missing: false,
    }));
    let mut e = easy("tcp://now.test:1/");
    e.options_mut().ip_version = IpVersion::V4;
    e.set_libraries(with_dns(library));
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    m.remove(id, &mut NoEvents).unwrap();
    let (e, lines) = traced("tcp://late.test:1/");
    let id = m
        .add(Box::new(tracing(e, b"dns")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    late.release();
    m.perform(&mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    let lines = dns_only(trace_of(&lines));
    assert!(
        lines
            .iter()
            .any(|l| l == "[DNS] queueing query [1/2] AAAA late.test:1"),
        "{lines:#?}"
    );
}

/// A name kept with no address of the family wanted is told from the
/// cache to have none (`fetch_entry`), as the C build does of
/// `--resolve name:port:127.0.0.1` with `-6`; an address is reached all
/// the same, its own family asked for too.
#[test]
fn a_name_kept_without_the_family_wanted_has_no_address() {
    let (mut m, _clock) = networked();
    dns_lines(&mut m, "tcp://v4.test:1/", |_| {});
    let v6 = |o: &mut Options| o.ip_version = IpVersion::V6;
    assert_eq!(
        dns_lines(&mut m, "tcp://v4.test:1/", v6),
        [
            "[DNS] cache entry does not have type=AAAA addresses",
            "[DNS] cache lookup v4.test:1 queries=AAAA -> 6 not found",
            "Negative DNS entry",
            "[DNS] [AAAA] error resolving: 6",
        ]
    );
    dns_lines(&mut m, "tcp://127.0.0.1:1/", v6);
    let lines = dns_lines(&mut m, "tcp://127.0.0.1:1/", v6);
    assert!(
        lines.contains(&"Hostname 127.0.0.1 was found in DNS cache".to_owned()),
        "{lines:?}"
    );
}

/// A name the resolver says no to is kept so, and found so the next
/// time; a stale answer is said to be, then resolved again.
#[test]
fn the_dns_cache_traces_what_it_keeps_and_lets_go() {
    let (mut m, clock) = networked();
    assert_eq!(
        dns_lines(&mut m, "tcp://example.com:80/", |_| {}),
        [
            "[DNS] cache lookup example.com:80 queries=A+AAAA -> 0 not found",
            "[DNS] [A+AAAA] hostip_resolv started -> 81",
            "[DNS] cache negative name resolve for example.com:80 type=A+AAAA",
            "[DNS] [A+AAAA] error resolving: 6",
        ]
    );
    assert_eq!(
        dns_lines(&mut m, "tcp://example.com:80/", |_| {}),
        [
            "[DNS] cache entry does not have type=A+AAAA addresses",
            "[DNS] cache lookup example.com:80 queries=A+AAAA -> 6 not found",
            "Negative DNS entry",
            "[DNS] [A+AAAA] error resolving: 6",
        ]
    );
    dns_lines(&mut m, "tcp://v4.test:1/", |_| {});
    clock.advance(Duration::from_secs(61));
    assert_eq!(
        dns_lines(&mut m, "tcp://v4.test:1/", |_| {}),
        [
            "Hostname in DNS cache was stale, zapped",
            "[DNS] cache lookup v4.test:1 queries=A+AAAA -> 0 not found",
            "[DNS] [A+AAAA] hostip_resolv started -> 81",
            "[DNS] [A+AAAA] resolve complete for v4.test:1",
            "[DNS] cached entry for v4.test:1 queries=A+AAAA",
        ]
    );
}

/// The addresses of a `host:port:address[,address]...` table of C's
/// resolve tests: each a string, or one only an IPv6 build has
/// (`IPV6ONLY`, which ours is), up to the `NULL` that ends them.
fn c_addresses(v: &crate::c_source::Value) -> Vec<std::net::IpAddr> {
    use crate::c_source::Value;
    v.group()
        .iter()
        .map_while(|a| match a {
            Value::Call(..) => Some(a.call("IPV6ONLY")[0].str()),
            other => other.bytes(),
        })
        .map(|a| std::str::from_utf8(a).unwrap().parse().unwrap())
        .collect()
}

/// What a multi's cache keeps for `host` and `port` once a transfer
/// set with `entries` has started, read as C's tests read its hash.
fn kept_by_resolve(
    m: &mut Multi,
    entries: &[&[u8]],
    set: impl FnOnce(&mut Options),
    host: &[u8],
    port: u16,
) -> Option<(Vec<std::net::IpAddr>, bool)> {
    let mut e = easy("tcp://127.0.0.1:1/");
    e.options_mut()
        .resolve
        .set(entries.iter().copied())
        .unwrap();
    set(e.options_mut());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    m.caches
        .dns
        .kept(host, port)
        .map(|(addrs, permanent)| (addrs.iter().map(|a| a.ip()).collect(), permanent))
}

/// unit1607: each entry of its table read into a new multi's cache
/// (`Curl_loadhostpairs`) keeps its addresses in the order given, on
/// its port, for good unless it starts with `+`; an entry with a space
/// in it keeps nothing.
#[test]
fn unit1607_resolve_entries() {
    let rows = crate::c_source::table("tests/unit/unit1607.c", "tests[] =", |c| panic!("{c}"));
    assert_eq!(rows.len(), 11);
    for row in &rows {
        let r = row.group();
        let (optval, host) = (r[0].str(), r[1].str());
        let port = u16::try_from(r[2].int()).unwrap();
        let permanent = r[3].word() == "TRUE";
        let want = c_addresses(&r[4]);
        let (mut m, _clock) = networked();
        let got = kept_by_resolve(&mut m, &[optval], |_| {}, host, port);
        let want = (!want.is_empty()).then_some((want, permanent));
        assert_eq!(got, want, "{}", String::from_utf8_lossy(optval));
    }
}

/// unit3271: an entry read for a name and port another entry was read
/// for replaces its addresses, and is kept for good.
#[test]
fn unit3271_resolve_replaces() {
    let rows = crate::c_source::table("tests/unit/unit3271.c", "tests[] =", |c| panic!("{c}"));
    assert_eq!(rows.len(), 2);
    let (mut m, _clock) = networked();
    for row in &rows {
        let r = row.group();
        let (optval, host) = (r[0].str(), r[1].str());
        let port = u16::try_from(r[2].int()).unwrap();
        let got = kept_by_resolve(&mut m, &[optval], |_| {}, host, port);
        assert_eq!(
            got,
            Some((c_addresses(&r[3]), true)),
            "{}",
            String::from_utf8_lossy(optval)
        );
    }
}

/// `CURLOPT_DNS_SHUFFLE_ADDRESSES` puts a resolve entry's addresses in a
/// random order as it is kept, said in the DNS component's trace after
/// the old entry is discarded and before the new is added, as
/// `dnsc_entry_assign_addr` says it; a single address is not shuffled.
#[test]
fn shuffled_resolve_entries_are_kept_in_another_order() {
    let (mut m, _clock) = networked();
    let given: Vec<String> = (1..=8).map(|n| format!("10.0.0.{n}")).collect();
    let entry = format!("a.test:1:{}", given.join(","));
    let given: Vec<std::net::IpAddr> = given.iter().map(|a| a.parse().unwrap()).collect();
    let mut changed = false;
    for _ in 0..10 {
        let (addrs, _) = kept_by_resolve(
            &mut m,
            &[entry.as_bytes()],
            |o| o.dns_shuffle = true,
            b"a.test",
            1,
        )
        .unwrap();
        let mut sorted = addrs.clone();
        sorted.sort();
        assert_eq!(sorted, given);
        if addrs != given {
            changed = true;
            break;
        }
    }
    assert!(changed, "the addresses are not reordered");
    // Not asked for: the order given.
    let (addrs, _) = kept_by_resolve(&mut m, &[entry.as_bytes()], |_| {}, b"a.test", 1).unwrap();
    assert_eq!(addrs, given);
    // The trace, replacing that entry.
    let (mut e, lines) = traced("tcp://127.0.0.1:1/");
    e.options_mut()
        .resolve
        .set([entry.as_bytes(), b"b.test:1:10.0.0.1"])
        .unwrap();
    e.options_mut().dns_shuffle = true;
    let e = tracing(e, b"dns");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(
        trace_of(&lines)[..4],
        [
            "RESOLVE a.test:1 - old addresses discarded\n".to_string(),
            "[DNS] Shuffling 8 addresses\n".to_string(),
            format!("[DNS] added {entry} to cache\n"),
            "[DNS] added b.test:1:10.0.0.1 to cache\n".to_string(),
        ]
    );
}

/// A resolver's answer is shuffled as it is had, before it is said to
/// be complete and kept, as C's resolver backends make the entry
/// (`Curl_dnsc_mk_addr2`); in another order within ten tries.
#[test]
fn shuffled_resolver_answers_are_said_before_they_complete() {
    let (mut m, clock) = networked();
    let given: Vec<crate::conn::io::ScopedIp> = (1..=8)
        .map(|n| std::net::IpAddr::from([127, 0, 0, n]).into())
        .collect();
    let mut changed = false;
    for _ in 0..10 {
        let lines = dns_lines(&mut m, "tcp://many.test:1/", |o| o.dns_shuffle = true);
        let at = lines
            .iter()
            .position(|l| l == "[DNS] Shuffling 8 addresses")
            .unwrap_or_else(|| panic!("{lines:?}"));
        assert_eq!(
            lines[at + 1],
            "[DNS] [A+AAAA] resolve complete for many.test:1"
        );
        let (kept, _) = m.caches.dns.kept(b"many.test", 1).unwrap();
        let mut sorted = kept.to_vec();
        sorted.sort_by_key(|a| a.ip());
        assert_eq!(sorted, given);
        if kept != given {
            changed = true;
            break;
        }
        // Gone stale, so that the next transfer resolves it again.
        clock.advance(Duration::from_secs(61));
    }
    assert!(changed, "the addresses are not reordered");
}

/// `localhost`'s two addresses, had without a resolver, are shuffled
/// as the entry is made, before the resolve is said to have started, as
/// the C build says it (`hostip_resolv_start`); kept in a random order.
#[test]
fn shuffled_shortcut_addresses_are_said_before_the_resolve_starts() {
    let (mut m, _clock) = networked();
    let (mut e, lines) = traced("tcp://localhost:1/");
    e.options_mut().dns_shuffle = true;
    e.options_mut().limits.reuse.fresh = true;
    let e = tracing(e, b"dns");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    let said = trace_of(&lines);
    let at = said
        .iter()
        .position(|l| l == "[DNS] Shuffling 2 addresses\n")
        .unwrap_or_else(|| panic!("{said:?}"));
    assert_eq!(
        said[at - 1],
        "[DNS] cache lookup localhost:1 queries=A+AAAA -> 0 not found\n"
    );
    assert_eq!(said[at + 1], "[DNS] [A+AAAA] hostip_resolv started -> 0\n");
    let (kept, _) = m.caches.dns.kept(b"localhost", 1).unwrap();
    assert_eq!(kept.len(), 2);
}

/// A resolve list is read into the multi's cache when the transfer
/// starts, once for each time it is set: the name then answers from the
/// cache, under the entry's name. Set again, it replaces what it gave.
#[test]
fn a_resolve_list_is_read_once_for_each_setting() {
    let (mut m, _clock) = networked();
    let (mut e, lines) = traced("tcp://Foo.Test:1/");
    e.options_mut()
        .resolve
        .set([&b"foo.test:1:127.0.0.1"[..]])
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines)[..6],
        [
            "[DNS] added foo.test:1:127.0.0.1 to cache\n",
            "Hostname Foo.Test was found in DNS cache\n",
            "Host foo.test:1 was resolved.\n",
            "IPv6: (none)\n",
            "IPv4: 127.0.0.1\n",
            "  Trying 127.0.0.1:1...\n",
        ]
    );
    // The same handle again: the list was read.
    let e = m.remove(id, &mut NoEvents).unwrap().easy;
    lines.0.lock().unwrap().clear();
    let id = m.add(e, (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
    assert!(
        !trace_of(&lines).iter().any(|l| l.starts_with("[DNS]")),
        "not read again: {:?}",
        trace_of(&lines)
    );
    let mut e = m.remove(id, &mut NoEvents).unwrap().easy;
    lines.0.lock().unwrap().clear();
    e.options_mut().set_url(Some(b"tcp://foo.test:1/")).unwrap();
    e.options_mut()
        .resolve
        .set([&b"foo.test:1:[::1]"[..], b"*:1:127.0.0.1"])
        .unwrap();
    let id = m.add(e, (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(
        trace_of(&lines)[..5],
        [
            "RESOLVE foo.test:1 - old addresses discarded\n",
            "[DNS] added foo.test:1:[::1] to cache\n",
            "[DNS] added *:1:127.0.0.1 to cache\n",
            "RESOLVE *:1 using wildcard\n",
            // The connection kept serves the same peer, whatever its
            // addresses now are.
            "Reusing existing tcp: connection with host foo.test\n",
        ]
    );
    // Any other name on the port is the wildcard's.
    let mut e = m.remove(id, &mut NoEvents).unwrap().easy;
    lines.0.lock().unwrap().clear();
    e.options_mut()
        .set_url(Some(b"tcp://other.test:1/"))
        .unwrap();
    let id = m.add(e, (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m).last().unwrap().1, Ok(()));
    assert_eq!(
        trace_of(&lines)[..2],
        [
            "Hostname other.test was found in DNS cache\n",
            "Host *:1 was resolved.\n",
        ]
    );
    m.remove(id, &mut NoEvents).unwrap();
}

/// A resolve list set again with what it gave still kept is read anew:
/// the old addresses are said discarded and kept again as given, a `+`
/// entry from the time it is read again, a name in the case it is given
/// in again, and addresses shuffled again when that is asked for.
#[test]
fn a_resolve_list_set_again_the_same_is_read_anew() {
    let (mut m, clock) = networked();
    let (mut e, lines) = traced("tcp://foo.test:1/");
    e.options_mut().limits.reuse.fresh = true;
    let mut e = Box::new(tracing(e, b"dns"));
    let run = |m: &mut Multi, e: Box<Easy>| {
        lines.0.lock().unwrap().clear();
        let id = m.add(e, (), &mut NoEvents).unwrap();
        perform_and_connect(m);
        assert_eq!(messages(m).last().unwrap().1, Ok(()));
        (m.remove(id, &mut NoEvents).unwrap().easy, trace_of(&lines))
    };
    let has = |said: &[String], line: &str| said.iter().any(|l| l == line);
    let entry = &b"+foo.test:1:127.0.0.1"[..];
    e.options_mut().resolve.set([entry]).unwrap();
    let (mut e, _) = run(&mut m, e);
    clock.advance(Duration::from_secs(50));
    e.options_mut().resolve.set([entry]).unwrap();
    let (e, said) = run(&mut m, e);
    assert_eq!(
        said[..2],
        [
            "RESOLVE foo.test:1 - old addresses discarded\n",
            "[DNS] added foo.test:1:127.0.0.1 to cache (non-permanent)\n",
        ]
    );
    // A minute after the first reading, not after the second.
    clock.advance(Duration::from_secs(50));
    let (mut e, said) = run(&mut m, e);
    assert!(
        has(&said, "Hostname foo.test was found in DNS cache\n"),
        "{said:?}"
    );
    e.options_mut()
        .resolve
        .set([&b"FOO.test:1:127.0.0.1"[..]])
        .unwrap();
    let (mut e, said) = run(&mut m, e);
    assert!(has(&said, "Host FOO.test:1 was resolved.\n"), "{said:?}");
    e.options_mut().dns_shuffle = true;
    let two = &b"foo.test:1:127.0.0.1,[::1]"[..];
    e.options_mut().resolve.set([two]).unwrap();
    let (mut e, said) = run(&mut m, e);
    assert!(has(&said, "[DNS] Shuffling 2 addresses\n"), "{said:?}");
    e.options_mut().resolve.set([two]).unwrap();
    let (_, said) = run(&mut m, e);
    assert!(has(&said, "[DNS] Shuffling 2 addresses\n"), "{said:?}");
    assert!(has(&said, "RESOLVE foo.test:1 - old addresses discarded\n"));
}

/// A resolve list set again the same, unshuffled, keeps the answer it
/// made before, not one made anew in its place: two addresses, which a
/// shuffle asked for would reorder.
#[test]
fn a_resolve_list_set_again_the_same_keeps_its_answer() {
    let (mut m, _clock) = networked();
    let (mut e, _lines) = traced("tcp://foo.test:1/");
    e.options_mut().limits.reuse.fresh = true;
    let mut e = Box::new(e);
    let two = &b"foo.test:1:127.0.0.1,[::1]"[..];
    let mut kept = Vec::new();
    for _ in 0..2 {
        e.options_mut().resolve.set([two]).unwrap();
        let id = m.add(e, (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        assert_eq!(messages(&mut m).last().unwrap().1, Ok(()));
        e = m.remove(id, &mut NoEvents).unwrap().easy;
        let (addrs, _) = m.caches.dns.kept(b"foo.test", 1).unwrap();
        assert_eq!(addrs.len(), 2);
        kept.push(addrs.as_ptr());
    }
    assert_eq!(kept[0], kept[1], "the answer kept, not made anew");
}

/// An answer older than the cache's timeout is not used: one found stale
/// is dropped, and a transfer's end drops those gone stale by then.
#[test]
fn stale_answers_are_dropped() {
    let (mut m, clock) = networked();
    let run = |m: &mut Multi, url: &str| {
        let (e, lines) = traced(url);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        m.wait(
            &mut [],
            Duration::from_secs(1),
            WaitMode::Wait,
            &mut NoEvents,
        )
        .unwrap();
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(messages(m).last().unwrap().1, Ok(()));
        m.remove(id, &mut NoEvents).unwrap();
        trace_of(&lines)
    };
    // Each step waits out the idle connection's time too (118 seconds),
    // so that the name is looked up again.
    let wait = Duration::from_secs(119);
    run(&mut m, "tcp://localhost:1/");
    clock.advance(wait);
    let again = run(&mut m, "tcp://localhost:1/");
    let zapped = "Hostname in DNS cache was stale, zapped\n".to_string();
    assert!(again.contains(&zapped), "{again:?}");
    clock.advance(wait);
    // The end of this transfer drops `localhost:1`'s answer, so the next
    // finds nothing kept.
    run(&mut m, "tcp://127.0.0.1:4/");
    let pruned = run(&mut m, "tcp://localhost:1/");
    assert!(!pruned.contains(&zapped), "{pruned:?}");
    assert!(pruned.contains(&"Host localhost:1 was resolved.\n".to_string()));
}

/// The debug build fails a resolve of IPv6 addresses alone before the
/// cache or the shortcuts are asked (`CURL_DBG_RESOLV_FAIL_IPV6`), as
/// C's `hostip_resolv` does, and a resolve of both families as before.
/// The lines are the C build's.
#[cfg(feature = "debug-hooks")]
#[test]
fn the_debug_build_fails_ipv6_resolves_when_asked() {
    let (mut m, _clock) = networked();
    m.fail_ipv6_resolves();
    let mut run = |url: &str, set: &dyn Fn(&mut Options)| {
        let (mut e, lines) = traced(url);
        set(e.options_mut());
        let e = tracing(e, b"dns");
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        let result = messages(&mut m).last().map(|r| r.1);
        m.remove(id, &mut NoEvents).unwrap();
        (result, trace_of(&lines))
    };
    let (result, lines) = run("tcp://localhost:1/", &|o| o.ip_version = IpVersion::V6);
    assert_eq!(result, Some(Err(ErrorKind::CouldntResolveHost)));
    assert_eq!(
        lines,
        [
            "[DNS] [AAAA] created DNS filter for localhost:1, transport=3\n",
            "[DNS] [AAAA] cf_dns_start host localhost:1\n",
            "[DNS] [AAAA] hostip_resolv(localhost:1)\n",
            "DEBUG fail ipv6 resolve\n",
            "Could not resolve host: localhost\n",
            "Could not resolve: localhost:1\n",
            "Could not resolve: localhost\n",
            "[DNS] [AAAA] error resolving: 6\n",
            "[DNS] Curl_conn_connect(block=0) -> 6, done=0\n",
            "[DNS] Curl_conn_connect(), filter returned 6\n",
            "closing connection #0\n",
        ]
    );
    let (result, _) = run("tcp://localhost:1/", &|_| {});
    assert_eq!(result, Some(Ok(())), "both families resolve");
}

/// The name a socket is bound to is resolved by a DNS filter of the
/// connection's own, in the families it may use: a failure says the
/// resolver's reason and fails the attempts, not the resolve's waiter, and
/// is kept as any name's is; an answer that comes later is waited for, the
/// transfer giving way meanwhile (`cf_socket_bind_local_resolve`).
#[test]
fn a_bind_s_name_is_resolved_beside_the_setup() {
    let (mut m, _clock) = networked();
    let run = |m: &mut Multi, url: &str, host: &[u8]| {
        let (mut e, lines) = traced(url);
        if !host.is_empty() {
            e.options_mut().sockets.make_mut().unwrap().local.interface =
                crate::options::Interface::parse(host).unwrap();
        }
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(m);
        let result = messages(m).last().map(|r| r.1);
        m.remove(id, &mut NoEvents).unwrap();
        (result, trace_of(&lines))
    };
    let (result, lines) = run(&mut m, "tcp://127.0.0.1:1/", b"host!nowhere.test");
    assert_eq!(result, Some(Err(ErrorKind::InterfaceFailed)));
    let at = lines
        .iter()
        .position(|l| l.starts_with("Could not resolve ["))
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert_eq!(
        lines[at..at + 5],
        [
            "Could not resolve [A+AAAA] for host: nowhere.test (Domain name not found)\n",
            "Could not resolve [A+AAAA] for host: nowhere.test\n",
            "Could not resolve: nowhere.test:80\n",
            "Could not resolve bind name 'nowhere.test': Failed binding local connection end\n",
            "connect to 127.0.0.1 port 1 from  port 0 failed: Failed binding local connection end\n",
        ]
    );
    let (result, lines) = run(&mut m, "tcp://nowhere.test:80/", b"");
    assert_eq!(result, Some(Err(ErrorKind::CouldntResolveHost)));
    assert_eq!(lines[0], "Negative DNS entry\n", "kept");

    let clock = ManualClock::new().unwrap();
    let late = crate::conn::io::Late::new();
    let net = FakeNet::new(clock.clone())
        .with_peer(
            std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            crate::conn::io::Peer::Accepts,
        )
        .with_late_name("latehost", &[[127, 0, 0, 7].into()], &late);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (mut e, lines) = traced("tcp://127.0.0.1:1/");
    e.options_mut().sockets.make_mut().unwrap().local.interface =
        crate::options::Interface::parse(b"host!latehost").unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..4 {
        m.perform(&mut NoEvents).unwrap();
    }
    let bound = "bind: 'latehost' resolved to '127.0.0.7'\n";
    let said = trace_of(&lines);
    assert!(said.iter().any(|l| l.starts_with("  Trying ")), "{said:?}");
    assert!(!said.iter().any(|l| l == bound), "{said:?}");
    assert!(messages(&mut m).is_empty(), "it waits");
    late.release();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m).last().map(|r| r.1), Some(Ok(())));
    let said = trace_of(&lines);
    assert!(said.iter().any(|l| l == bound), "{said:?}");
    m.remove(id, &mut NoEvents).unwrap();
}

/// A resolver that gives no reason, as the threaded one gives none, says
/// it could not resolve the name as it answers, and the lookup says so
/// again: the same line twice (`Curl_async_failed`).
#[test]
fn a_failure_without_a_reason_is_said_twice() {
    let clock = ManualClock::new().unwrap();
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(FakeNet::new(clock).without_reasons()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (e, lines) = traced("tcp://nowhere.test:1/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    let result = messages(&mut m).last().map(|r| r.1);
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(result, Some(Err(ErrorKind::CouldntResolveHost)));
    assert_eq!(
        trace_of(&lines),
        [
            "Could not resolve [A+AAAA] for host: nowhere.test\n",
            "Could not resolve [A+AAAA] for host: nowhere.test\n",
            "Could not resolve: nowhere.test:1\n",
            "closing connection #0\n",
        ]
    );
}

/// A name under `.onion` is never resolved, in any case and with the
/// root's dot (`hostip_resolv`, RFC 7686); `.onion` alone is looked up.
#[test]
fn an_onion_name_is_never_resolved() {
    let (mut m, _clock) = networked();
    let mut run = |url: &str| {
        let (e, lines) = traced(url);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        let result = messages(&mut m).last().map(|r| r.1);
        m.remove(id, &mut NoEvents).unwrap();
        (result, trace_of(&lines))
    };
    let failed = Some(Err(ErrorKind::CouldntResolveHost));
    for (url, host) in [
        ("tcp://red.onion:1/", "red.onion"),
        ("tcp://T.ONION.:1/", "T.ONION."),
    ] {
        let (result, lines) = run(url);
        assert_eq!(result, failed);
        assert_eq!(
            lines[..3],
            [
                "Not resolving .onion address (RFC 7686)\n".to_string(),
                format!("Could not resolve: {host}:1\n"),
                format!("Could not resolve: {host}\n"),
            ]
        );
    }
    let (mut m, _clock) = networked();
    let lines = dns_lines(&mut m, "tcp://red.onion:1/", |_| {});
    assert_eq!(
        lines.last().map(String::as_str),
        Some("[DNS] [A+AAAA] error resolving: 6"),
        "{lines:?}"
    );
    let (_, lines) = run("tcp://.onion:1/");
    assert_eq!(
        lines[0],
        "Could not resolve [A+AAAA] for host: .onion (Domain name not found)\n"
    );
    // A proxy's name is the proxy's failure.
    let ran = through_proxies(
        "http://v4.test:1/",
        "http://p.onion:3128",
        None,
        false,
        None,
    );
    assert_eq!(ran.0, Err(ErrorKind::CouldntResolveProxy));
    let names = [
        "Could not resolve: p.onion:3128\n",
        "Could not resolve: p.onion\n",
    ];
    assert_eq!(ran.1, names);
}

/// A name neither the cache nor the shortcuts know is asked of the
/// resolver; that it does not exist is kept, for the family asked, and
/// told from the cache after (`fetch_entry`, `Curl_async_failed`).
#[test]
fn the_resolver_s_answers_are_kept() {
    let (mut m, _clock) = networked();
    let mut run = |url: &str, ip| {
        let (mut e, lines) = traced(url);
        e.options_mut().ip_version = ip;
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        let result = messages(&mut m).last().map(|r| r.1);
        m.remove(id, &mut NoEvents).unwrap();
        (result, trace_of(&lines))
    };
    let failed = Some(Err(ErrorKind::CouldntResolveHost));
    let (result, lines) = run("tcp://nowhere.test:1/", IpVersion::Any);
    assert_eq!(result, failed);
    assert_eq!(
        lines,
        [
            "Could not resolve [A+AAAA] for host: nowhere.test (Domain name not found)\n",
            "Could not resolve [A+AAAA] for host: nowhere.test\n",
            "Could not resolve: nowhere.test:1\n",
            "closing connection #0\n",
        ]
    );
    let (result, lines) = run("tcp://nowhere.test:1/", IpVersion::Any);
    assert_eq!(result, failed);
    assert_eq!(
        lines,
        [
            "Negative DNS entry\n",
            "Could not resolve host: nowhere.test\n",
            "Could not resolve: nowhere.test:1\n",
            "Could not resolve: nowhere.test\n",
            "closing connection #1\n",
        ]
    );
    // No IPv6 address: kept as such, which says nothing of IPv4.
    let (result, lines) = run("tcp://v4.test:1/", IpVersion::V6);
    assert_eq!(result, failed);
    let no_data =
        "Could not resolve [AAAA] for host: v4.test (DNS server returned answer with no data)\n";
    assert_eq!(lines[0], no_data);
    let (result, lines) = run("tcp://v4.test:1/", IpVersion::Any);
    assert_eq!(result, Some(Ok(())));
    assert_eq!(
        lines[..3],
        [
            "Host v4.test:1 was resolved.\n",
            "IPv6: (none)\n",
            "IPv4: 127.0.0.1\n"
        ]
    );
    // An answer for both answers for one.
    let (result, lines) = run("tcp://v4.test:1/", IpVersion::V4);
    assert_eq!(result, Some(Ok(())));
    assert_eq!(lines[0], "Hostname v4.test was found in DNS cache\n");
}

/// A transfer may keep answers for ever (`CURLOPT_DNS_CACHE_TIMEOUT` of
/// -1): neither its lookup nor its end finds them stale.
#[test]
fn answers_may_be_kept_for_ever() {
    let (mut m, clock) = networked();
    let run = |m: &mut Multi, url: &str| {
        let (mut e, lines) = traced(url);
        e.options_mut().limits.reuse.dns_max_age = None;
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        m.wait(
            &mut [],
            Duration::from_secs(1),
            WaitMode::Wait,
            &mut NoEvents,
        )
        .unwrap();
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(messages(m).last().unwrap().1, Ok(()));
        m.remove(id, &mut NoEvents).unwrap();
        trace_of(&lines)
    };
    run(&mut m, "tcp://localhost:1/");
    clock.advance(Duration::from_secs(119));
    // Its end would drop what has gone stale.
    run(&mut m, "tcp://127.0.0.1:4/");
    let again = run(&mut m, "tcp://localhost:1/");
    assert_eq!(again[0], "Hostname localhost was found in DNS cache\n");
}

/// Counts the resolves it hears start, and stops them if `abort`.
struct ResolveStarts {
    told: AtomicU32,
    abort: bool,
}

impl crate::handler::ResolveStartHandler for Arc<ResolveStarts> {
    fn resolve_starts(&self, _: &mut TransferCx<'_>) -> Result<(), Abort> {
        self.told.fetch_add(1, Ordering::Relaxed);
        match self.abort {
            true => Err(Abort),
            false => Ok(()),
        }
    }
}

/// The resolver-start handler hears of each resolve that starts, a name
/// the resolver is asked for or one answered without it, but not of one
/// the cache answers; stopped, the transfer fails as aborted
/// (`CURLOPT_RESOLVER_START_FUNCTION`).
#[test]
fn a_resolve_start_is_announced_unless_the_cache_answers() {
    let (mut m, _clock) = networked();
    let run = |m: &mut Multi, url: &str, hook: &Arc<ResolveStarts>| {
        let (mut e, _lines) = traced(url);
        let handler = crate::handler::Handler::resolve_start(hook.clone()).unwrap();
        e.options_mut().sockets.make_mut().unwrap().resolve_start = Some(handler);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        m.wait(
            &mut [],
            Duration::from_secs(1),
            WaitMode::Wait,
            &mut NoEvents,
        )
        .unwrap();
        m.perform(&mut NoEvents).unwrap();
        let result = messages(m).last().unwrap().1;
        m.remove(id, &mut NoEvents).unwrap();
        result
    };
    let stop = Arc::new(ResolveStarts {
        told: AtomicU32::new(0),
        abort: true,
    });
    assert_eq!(
        run(&mut m, "tcp://v4.test:1/", &stop),
        Err(ErrorKind::AbortedByCallback)
    );
    assert_eq!(stop.told.load(Ordering::Relaxed), 1);
    let go = Arc::new(ResolveStarts {
        told: AtomicU32::new(0),
        abort: false,
    });
    assert_eq!(run(&mut m, "tcp://v4.test:1/", &go), Ok(()));
    assert_eq!(run(&mut m, "tcp://localhost:1/", &go), Ok(()));
    assert_eq!(
        go.told.load(Ordering::Relaxed),
        2,
        "a resolve and a shortcut"
    );
    assert_eq!(run(&mut m, "tcp://v4.test:1/", &go), Ok(()));
    assert_eq!(go.told.load(Ordering::Relaxed), 2, "the cache answers");
}

/// A resolve of `url` over IPv4 on `m`, its start stopped by the
/// application, the handle as `set` sets it: the result, the lines from
/// the stop to the call's end, and the reason the error buffer keeps.
fn stopped_resolve(
    m: &mut Multi,
    url: &str,
    set: impl FnOnce(&mut Easy),
) -> (Result<(), ErrorKind>, Vec<String>, String) {
    let (mut e, lines) = traced(url);
    e.options_mut().ip_version = IpVersion::V4;
    let stop = Arc::new(ResolveStarts {
        told: AtomicU32::new(0),
        abort: true,
    });
    let handler = crate::handler::Handler::resolve_start(stop.clone()).unwrap();
    e.options_mut().sockets.make_mut().unwrap().resolve_start = Some(handler);
    let reason = MeterText::default();
    e.options_mut().callbacks.failure =
        Some(crate::handler::Handler::text(reason.clone()).unwrap());
    set(&mut e);
    let e = tracing(e, b"dns");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let result = drive_to_completion(m, id, &mut NoEvents).unwrap();
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(stop.told.load(Ordering::Relaxed), 1, "{url}");
    let all: Vec<String> = trace_of(&lines)
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .collect();
    let from = all
        .iter()
        .position(|l| l == "[DNS] announcing resolve to application")
        .expect("the start is told");
    let to = all
        .iter()
        .position(|l| l.contains("Curl_conn_connect(block=0)"))
        .expect("the call ends");
    let reason = String::from_utf8(reason.0.lock().unwrap().clone()).unwrap();
    (result, all[from..to].to_vec(), reason)
}

/// A resolve the application stops as it starts fails the transfer as
/// aborted, said as C's `hostip_resolv` and DNS filter say it whichever
/// way the name was to be resolved: the record of a resolve that
/// answers later, made first by a resolver library or the threaded
/// resolver, goes at once; one over DoH or answered at once has none.
/// C's debug build over c-ares traces the same for `example.invalid`
/// and `localhost`, and over DoH, with the callback refusing the second
/// call (the first is the HTTPS record's).
#[test]
fn a_stopped_resolve_fails_as_c_says_it() {
    let said = |name: &str, destroy: bool| {
        let mut want = vec![
            "[DNS] announcing resolve to application".to_owned(),
            "[DNS] application aborted resolve".to_owned(),
        ];
        if destroy {
            want.push("[DNS] [1] destroy async".to_owned());
        }
        want.extend([
            "[DNS] [A] hostip_resolv started -> 42".to_owned(),
            format!("Error 42 resolving {name}:1"),
            format!("Could not resolve: {name}"),
            "[DNS] [A] error resolving: 42".to_owned(),
        ]);
        want
    };
    let aborted = Err(ErrorKind::AbortedByCallback);
    // The system's resolver, which answers as it is asked.
    let (mut m, _clock) = networked();
    let (result, lines, reason) = stopped_resolve(&mut m, "tcp://v4.test:1/", |_| {});
    assert_eq!(result, aborted);
    assert_eq!(lines, said("v4.test", false));
    assert_eq!(reason, "Error 42 resolving v4.test:1");
    // A name answered without a resolver.
    let (result, lines, _) = stopped_resolve(&mut m, "tcp://localhost:1/", |_| {});
    assert_eq!(result, aborted);
    assert_eq!(lines, said("localhost", false));
    // Over DoH: its probes are never added.
    let (result, lines, _) = stopped_resolve(&mut m, "tcp://v4.test:1/", |e| {
        let doh = b"https://127.0.0.1:1/dns".to_vec();
        e.options_mut().doh.make_mut().unwrap().url = Some(doh);
    });
    assert_eq!(result, aborted);
    assert_eq!(lines, said("v4.test", false));
    // A resolver library, never asked: this one would refuse.
    let (result, lines, _) = stopped_resolve(&mut m, "tcp://v4.test:1/", |e| {
        e.set_libraries(with_dns(&RefusesToStart));
    });
    assert_eq!(result, aborted);
    assert_eq!(lines, said("v4.test", true));
    // The threaded resolver.
    let clock = ManualClock::new().unwrap();
    let net = FakeNet::new(clock.clone())
        .with_name("v4.test", &[[127, 0, 0, 1].into()])
        .with_records_asked();
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (result, lines, _) = stopped_resolve(&mut m, "tcp://v4.test:1/", |_| {});
    assert_eq!(result, aborted);
    assert_eq!(lines, said("v4.test", true));
}

/// A network change forgets the names resolved and the connections
/// made, each as it is asked to (`CURLMOPT_NETWORK_CHANGED`).
#[test]
fn a_network_change_forgets_what_it_is_asked_to() {
    let (mut m, _clock) = networked();
    let run = |m: &mut Multi| {
        let (e, lines) = traced("tcp://localhost:1/");
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        m.wait(
            &mut [],
            Duration::from_secs(1),
            WaitMode::Wait,
            &mut NoEvents,
        )
        .unwrap();
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(messages(m).last().unwrap().1, Ok(()));
        m.remove(id, &mut NoEvents).unwrap();
        trace_of(&lines)
    };
    let resolved = "Host localhost:1 was resolved.\n";
    let cached = "Hostname localhost was found in DNS cache\n";
    assert_eq!(run(&mut m)[0], resolved);
    m.network_changed(false, true, &mut NoEvents);
    let lines = run(&mut m);
    assert_eq!(lines[0], cached, "the names are kept, the connection not");
    // The names forgotten alone; the connection, reused as it would be,
    // then forgotten so that the name is looked up.
    m.network_changed(true, false, &mut NoEvents);
    m.network_changed(false, true, &mut NoEvents);
    assert_eq!(run(&mut m)[0], resolved, "the names are forgotten");
}

/// A resolve list's names, and the entries it cannot read, are traced as
/// their bytes, as C's `%s` writes them (`Curl_loadhostpairs`): the
/// application's, which need not be text.
#[test]
fn a_resolve_entry_not_utf8_is_traced_as_its_bytes() {
    let (mut m, _clock) = networked();
    let mut e = easy("tcp://foo.test:1/");
    let lines = RawLines::default();
    e.options_mut().output.verbose = true;
    e.options_mut()
        .callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    e.options_mut()
        .resolve
        .set([&b"caf\xff.test:1:127.0.0.1"[..], b"foo.test:1:127.0.0.1"])
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
    let said = lines.0.lock().unwrap().clone();
    assert!(
        said.contains(&b"[DNS] added caf\xff.test:1:127.0.0.1 to cache\n".to_vec()),
        "{said:?}"
    );
    let mut e = m.remove(id, &mut NoEvents).unwrap().easy;
    lines.0.lock().unwrap().clear();
    e.options_mut()
        .resolve
        .set([&b"caf\xff.test:1:127.0.0.1,ex\xff"[..]])
        .unwrap();
    let id = m.add(e, (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::SetoptOptionSyntax), 0)]
    );
    let said = lines.0.lock().unwrap().clone();
    let wanted: [&[u8]; 2] = [
        b"Resolve IP address 'ex\xff' found is illegal\n",
        b"Could not parse CURLOPT_RESOLVE entry 'caf\xff.test:1:127.0.0.1,ex\xff'\n",
    ];
    for line in wanted {
        assert!(said.contains(&line.to_vec()), "{said:?}");
    }
    m.remove(id, &mut NoEvents).unwrap();
}

/// An entry the list cannot be read with fails the transfer, and the list
/// is read again by the next.
#[test]
fn a_bad_resolve_entry_fails_the_transfer() {
    let (mut m, _clock) = networked();
    let (mut e, lines) = traced("tcp://foo.test:1/");
    e.options_mut()
        .resolve
        .set([&b"foo.test:1:127.0.0.1,example.com"[..]])
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::SetoptOptionSyntax), 0)]
    );
    assert_eq!(
        trace_of(&lines),
        [
            "Resolve IP address 'example.com' found is illegal\n",
            "Could not parse CURLOPT_RESOLVE entry 'foo.test:1:127.0.0.1,example.com'\n",
        ]
    );
    let e = m.remove(id, &mut NoEvents).unwrap().easy;
    lines.0.lock().unwrap().clear();
    let id = m.add(e, (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::SetoptOptionSyntax), 0)]
    );
    m.remove(id, &mut NoEvents).unwrap();
}

/// A transfer that leaves the pool over the multi's limit says so before
/// it keeps its connection, the idle one longest unused closed
/// (`cpool_conn_now_idle`).
#[test]
fn a_full_pool_is_traced_by_the_transfer_filling_it() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_connects = NonZeroU32::new(1);
    let (a, a_lines) = traced("tcp://127.0.0.1:1/");
    let (b, b_lines) = traced("tcp://localhost:1/");
    m.add(Box::new(a), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    m.add(Box::new(b), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(m.counts().running, 0);
    assert_eq!(
        trace_of(&a_lines).last().unwrap(),
        "Connection #0 to host 127.0.0.1:1 left intact\n"
    );
    let b_lines = trace_of(&b_lines);
    assert_eq!(
        b_lines[b_lines.len() - 2..],
        [
            "Connection pool is full, closing the oldest of 2/1\n",
            "Connection #1 to host localhost:1 left intact\n",
        ]
    );
    assert_eq!(m.caches.pool.len(), 1);
}

/// The line is said before the connection is closed, so that what
/// closing it says on the internal trace follows it
/// (`cpool_conn_now_idle`).
#[test]
fn a_full_pool_is_said_before_its_oldest_is_closed() {
    use crate::components::{Component, Components, Level};
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_connects = NonZeroU32::new(1);
    m.add(Box::new(easy("tcp://127.0.0.1:1/")), (), &mut NoEvents)
        .unwrap();
    perform_and_connect(&mut m);
    let (b, lines) = traced("tcp://localhost:1/");
    let components = Components::new().unwrap();
    components.set(Component::Multi, Level::Info);
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(lines.clone()).unwrap(),
    );
    m.add(Box::new(b), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    let lines = trace_of(&lines);
    let at = |what: &str| {
        let found = lines.iter().position(|l| l.contains(what));
        found.unwrap_or_else(|| panic!("no {what:?} in {lines:#?}"))
    };
    let order = [
        at("Connection pool is full, closing the oldest of 2/1"),
        at("shutting down connection #0"),
        at("closing connection #0"),
        at("Connection #1 to host localhost:1 left intact"),
    ];
    assert!(order.is_sorted(), "{lines:#?}");
}

/// A transfer whose connection the full pool closes as it comes back has
/// no connection left to name (`Curl_cpool_return`'s `last_conn_id` of
/// -1); one still setting up names its own.
#[test]
fn a_connection_closed_as_it_comes_back_is_no_one_s() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_connects = NonZeroU32::new(1);
    let a = m
        .add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
        .unwrap();
    perform_and_connect(&mut m);
    let (b, lines) = traced("tcp://127.0.0.1:1/");
    let b = m.add(Box::new(b), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(b.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines).last().unwrap(),
        "Connection pool is full, closing the oldest of 2/1\n"
    );
    assert_eq!(
        m.easy(b).unwrap().report().conn_number().map(|n| n.get()),
        None
    );
    assert_eq!(
        m.easy(a).unwrap().report().conn_number().map(|n| n.get()),
        Some(0)
    );
    m.remove(a, &mut NoEvents).unwrap();
}

/// A transfer that forbids reuse closes its connection when done with it,
/// and one that wants a fresh one does not look for an idle one
/// (`multi_conn_should_close`, `reuse_fresh`).
#[test]
fn a_transfer_can_refuse_to_share_its_connection() {
    let (mut m, _clock) = networked();
    let mut run = |forbid, fresh| {
        let (mut e, lines) = traced("tcp://127.0.0.1:1/");
        e.options_mut().limits.reuse.forbid = forbid;
        e.options_mut().limits.reuse.fresh = fresh;
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        m.remove(id, &mut NoEvents).unwrap();
        trace_of(&lines)
    };
    let closed = run(true, false);
    assert_eq!(closed.last().unwrap(), "shutting down connection #0\n");
    run(false, false);
    let fresh = run(false, true);
    assert_eq!(
        fresh[..2],
        [
            "Hostname 127.0.0.1 was found in DNS cache\n",
            "  Trying 127.0.0.1:1...\n"
        ]
    );
    assert_eq!(
        fresh.last().unwrap(),
        "Connection #2 to host 127.0.0.1:1 left intact\n"
    );
    assert_eq!(m.caches.pool.len(), 2, "#1 kept too");
}

/// A transfer that would pass the host limit waits, running not at all,
/// until a connection is given back; then it looks again, and reuses it
/// (`mstate_process_connect`, `multi_schedule_pending`).
/// A transfer is numbered in the multi's trace as C numbers it: the first
/// is mid 1, after C's internal handle, whether the table keeps its first
/// row for that handle, as the C ABI's does, or not, as the Rust API's.
#[test]
fn transfers_are_numbered_as_c_numbers_them() {
    for reserved in [0, 1] {
        let clock = ManualClock::new().unwrap();
        let env = Env {
            clock: Box::new(clock.clone()),
            net: Box::new(FakeNet::new(clock.clone())),
            arena: ArenaPolicy::new(16, reserved).unwrap(),
            waker: None,
        };
        let mut m: Multi = Multi::with_env(env).unwrap();
        let (mut e, lines) = traced("null://x/");
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        m.add(Box::new(e), (), &mut NoEvents).unwrap();
        assert_eq!(
            trace_of(&lines),
            ["[MULTI] [INIT] added to multi, mid=1, running=1, total=2\n"],
            "{reserved} reserved"
        );
    }
}

/// A transfer let out of PENDING is in CONNECT at once, so the wait that
/// follows collects its pollset, as C's `move_pending_to_connect` puts it
/// in the process set. Removing the transfer holding a host's one
/// connection lets out two that wait: one as its connection goes, one as
/// it leaves the multi (multi.c:867). The C library traces these lines for
/// a transfer let out, when the multi then waits.
#[test]
fn a_transfer_let_out_of_pending_is_in_connect_at_once() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    // The first never connects, holding the host's one connection.
    let (a, _) = traced("tcp://127.0.0.1:3/");
    let a = m.add(Box::new(a), (), &mut NoEvents).unwrap();
    let waiting = [0, 1].map(|_| {
        let (mut e, lines) = traced("tcp://127.0.0.1:3/");
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        m.add(Box::new(e), (), &mut NoEvents).unwrap();
        lines
    });
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 2);
    let before = waiting.each_ref().map(|lines| trace_of(lines).len());
    m.remove(a, &mut NoEvents).unwrap();
    m.wait(&mut [], Duration::ZERO, WaitMode::Poll, &mut NoEvents)
        .unwrap();
    let let_out = [
        "[MULTI] [PENDING] -> [CONNECT], err=0\n",
        "[MULTI] [CONNECT] pollset[], timeouts=1, paused 0/0 (r/w)\n",
    ];
    assert_eq!(trace_of(&waiting[0])[before[0]..], let_out);
    // The wait is traced on the last transfer it collected.
    assert_eq!(
        trace_of(&waiting[1])[before[1]..],
        [
            let_out[0],
            let_out[1],
            "[MULTI] [CONNECT] multi_wait(fds=0, timeout=0) tinternal=0\n",
        ]
    );
}

/// A transfer leaving the multi lets the one waiting out before it is
/// said to leave, as `curl_multi_remove_handle` schedules the pending
/// ones before it traces `removed from multi` (the C build's test 3231).
#[test]
fn a_transfer_leaving_lets_the_one_waiting_out_first() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let (a, lines) = traced("tcp://127.0.0.1:3/");
    let multi_traced = |mut e: Easy| {
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        e
    };
    let a = m.add(Box::new(multi_traced(a)), (), &mut NoEvents).unwrap();
    // Two wait: the first is let out as the connection goes, the second
    // as the transfer leaves the multi.
    for _ in 0..2 {
        let (mut e, _) = traced("tcp://127.0.0.1:3/");
        e.options_mut()
            .callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
            )
            .unwrap();
        m.add(Box::new(multi_traced(e)), (), &mut NoEvents).unwrap();
    }
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 2);
    let before = trace_of(&lines).len();
    m.remove(a, &mut NoEvents).unwrap();
    let said: Vec<String> = trace_of(&lines)[before..]
        .iter()
        .filter(|l| l.contains("-> [CONNECT], err=0") || l.contains("removed from multi"))
        .map(|l| l.split(", mid=").next().unwrap().to_owned())
        .collect();
    assert_eq!(
        said,
        [
            "[MULTI] [PENDING] -> [CONNECT], err=0\n",
            "[MULTI] [PENDING] -> [CONNECT], err=0\n",
            "[MULTI] [COMPLETED] removed from multi",
        ]
    );
}

/// A multi taken down lets none of those waiting out as the others leave,
/// and says none of them removed; the one whose request was under way ends
/// it as a premature one, its connection closed for that alone
/// (`curl_multi_cleanup`, upstream 1eee1b1484).
#[test]
fn a_multi_taken_down_lets_no_one_waiting_out() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    // The first never connects, holding the host's one connection.
    let lines = [(); 3].map(|()| {
        let (mut e, lines) = traced("tcp://127.0.0.1:3/");
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        m.add(Box::new(e), (), &mut NoEvents).unwrap();
        lines
    });
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 2);
    let before = lines.each_ref().map(|l| trace_of(l).len());
    let mut gone = 0;
    m.clean_up(&mut NoEvents, |_| gone += 1);
    assert_eq!(gone, 3);
    for (lines, before) in lines.iter().zip(before) {
        let said = trace_of(lines)[before..].concat();
        assert!(!said.contains("-> [CONNECT]"), "{said}");
        assert!(!said.contains("removed from multi"), "{said}");
    }
}

/// A transfer let out of PENDING scans its `.netrc` again as its CONNECT
/// pass looks for a connection anew, as C's `Curl_connect` does
/// (`url_set_data_creds_netrc`): the C build scans the file a second time
/// for a transfer `--parallel-max-host 1` held back, and says what it
/// found again.
#[test]
fn a_transfer_let_out_of_pending_scans_its_netrc_again() {
    use crate::options::NetrcMode;
    let name = format!("curl-core-pending-netrc-{}", std::process::id());
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, b"machine 127.0.0.1 login u password p\n").unwrap();
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    // The first never connects, holding the host's one connection.
    let (a, _) = traced("http://127.0.0.1:3/");
    let a = m.add(Box::new(a), (), &mut NoEvents).unwrap();
    let (mut e, lines) = traced("http://127.0.0.1:3/");
    let o = e.options_mut();
    o.netrc.make_mut().unwrap().mode = NetrcMode::Optional;
    o.netrc.make_mut().unwrap().file = Some(path.as_os_str().as_encoded_bytes().to_vec());
    m.add(Box::new(tracing(e, b"multi,read")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 1);
    m.remove(a, &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    std::fs::remove_file(&path).unwrap();
    let out = trace_of(&lines);
    let out = out
        .iter()
        .skip_while(|l| *l != "[MULTI] [PENDING] -> [CONNECT], err=0\n")
        .filter(|l| !l.contains("multi changed"));
    assert_eq!(
        out.map(String::as_str).nth(1),
        Some("[READ] client_reset, clear readers\n"),
        "its request starts over (`Curl_req_hard_reset`)"
    );
    let said: Vec<String> = trace_of(&lines)
        .into_iter()
        .filter(|l| {
            l.contains("NETRC") || l.contains("netrc:") || l.contains("-> [CONNECT], err=0")
        })
        .collect();
    let scan = format!(
        "[MULTI] [CONNECT] [NETRC] scanning '{}' for host '127.0.0.1' user ''\n",
        path.display()
    );
    let found = "[MULTI] [CONNECT] netrc: using credentials for 127.0.0.1 as u\n";
    assert_eq!(
        said,
        [
            "[MULTI] [SETUP] -> [CONNECT], err=0\n",
            &scan,
            found,
            "[MULTI] [PENDING] -> [CONNECT], err=0\n",
            &scan,
            found,
        ]
    );
}

#[test]
fn a_transfer_waits_for_room_under_the_host_limit() {
    let (mut m, clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let (a, a_lines) = traced("tcp://127.0.0.1:4/");
    let (b, b_lines) = traced("tcp://127.0.0.1:4/");
    let a = m.add(Box::new(a), (), &mut NoEvents).unwrap();
    let b = m.add(Box::new(b), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        trace_of(&b_lines),
        ["No more connections allowed to host\n"]
    );
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        trace_of(&b_lines).len(),
        1,
        "it does not run while it waits"
    );
    assert_eq!(m.counts().running, 2);
    assert_eq!(m.census().pending, 1, "the one waiting");
    assert_eq!(m.census().working(), 1);
    clock.advance(Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        trace_of(&a_lines).last().unwrap(),
        "Connection #0 to host 127.0.0.1:4 left intact\n"
    );
    assert_eq!(m.census().pending, 0);
    assert_eq!(
        trace_of(&b_lines)[1..],
        [
            "Reusing existing tcp: connection with host 127.0.0.1\n",
            "Connection #0 to host 127.0.0.1:4 left intact\n",
        ]
    );
    assert_eq!(
        messages(&mut m),
        [(a.index(), Ok(()), 1), (b.index(), Ok(()), 0)]
    );
}

/// A waiting transfer reads its IP version as it looks again: changed to
/// IPv4 while it waits, it no longer takes the connection made for any
/// family and makes its own, as the C build does (`allocate_conn` reads
/// `set.ipver` for each look, `url_match_conn` compares it).
#[test]
fn a_waiting_transfer_reads_its_ip_version_as_it_looks_again() {
    let (mut m, clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let (a, _) = traced("tcp://127.0.0.1:4/");
    let (b, b_lines) = traced("tcp://127.0.0.1:4/");
    let a = m.add(Box::new(a), (), &mut NoEvents).unwrap();
    let b = m.add(Box::new(b), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        trace_of(&b_lines),
        ["No more connections allowed to host\n"]
    );
    m.easy_mut(b).unwrap().options_mut().ip_version = IpVersion::V4;
    clock.advance(Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    let b_lines = trace_of(&b_lines);
    assert!(
        !b_lines.iter().any(|l| l.starts_with("Reusing")),
        "{b_lines:?}"
    );
    assert_eq!(
        b_lines.last().unwrap(),
        "Connection #1 to host 127.0.0.1:4 left intact\n"
    );
    assert_eq!(
        messages(&mut m),
        [(a.index(), Ok(()), 1), (b.index(), Ok(()), 0)]
    );
    assert_eq!(m.easy(b).unwrap().report().connects(), 1);
}

/// A waiting transfer that finds room by reusing an idle connection lets
/// no other look: only a connection newly made may take one more or make
/// it room (`mstate_process_connect`'s `multi_schedule_pending`).
#[test]
fn a_transfer_reusing_a_connection_lets_no_one_look() {
    use crate::conn::io::{Conversation, Peer};
    let clock = ManualClock::new().unwrap();
    let at = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    // The first request is answered whole, the second only its head.
    let whole: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let head: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
    let net = FakeNet::new(clock.clone())
        .with_peer(at(1), Peer::Accepts)
        .with_peer(at(3), Peer::Silent)
        .with_peer(at(7), Peer::Accepts)
        .with_conversation(at(7), Conversation::replies(&[whole, head], false));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    m.conn_limits_mut().max_total = NonZeroU32::new(2);
    let mut add = |url: &str| {
        let (e, lines) = traced(url);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        (id, lines)
    };
    // One never connects, one is answered whole; two wait for room.
    let (stuck, _) = add("tcp://127.0.0.1:3/");
    let (first, _) = add("http://127.0.0.1:7/");
    let (next, next_lines) = add("tcp://127.0.0.1:1/");
    let (reuser, reuser_lines) = add("http://127.0.0.1:7/");
    for _ in 0..4 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert_eq!(messages(&mut m), [(first.index(), Ok(()), 0)]);
    let reuser_lines = trace_of(&reuser_lines);
    assert!(
        reuser_lines
            .iter()
            .any(|l| l.starts_with("Reusing existing")),
        "{reuser_lines:?}"
    );
    // It looked as it was added and as the first connected; the first,
    // done, let out the reuser, which holds the connection, its body
    // still to come.
    let total = "No connections available, total of 2 reached.\n";
    assert_eq!(trace_of(&next_lines), [total, total]);
    assert_eq!(m.census().pending, 1);
    for id in [stuck, reuser, next] {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A waiting transfer that finds room lets the next one waiting look
/// too, while it is still connecting, and one that finds none lets no
/// one (`mstate_process_connect`'s `multi_schedule_pending`). The idle
/// connection closed for the room also says the multi changed, which
/// lets the next look on its own (`multi_ischanged`); the look a
/// transfer finding room makes is pinned apart, with nothing closed, by
/// `a_transfer_reusing_a_connection_lets_the_next_look`.
#[test]
fn a_transfer_finding_room_lets_the_next_look() {
    let (mut m, clock) = networked();
    m.conn_limits_mut().max_total = NonZeroU32::new(2);
    let mut add = |url: &str, fresh| {
        let (mut e, lines) = traced(url);
        e.options_mut().limits.reuse.fresh = fresh;
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        (id, lines)
    };
    // One never connects, one is done after 5 ms; two wait for room.
    let (stuck, _) = add("tcp://127.0.0.1:3/", false);
    let (late, _) = add("tcp://127.0.0.1:4/", false);
    let (fresh, _) = add("tcp://127.0.0.1:4/", true);
    let (next, next_lines) = add("tcp://127.0.0.1:1/", false);
    m.perform(&mut NoEvents).unwrap();
    assert_ne!(m.timeout(), Some(Duration::ZERO), "a wait wakes no one");
    clock.advance(Duration::from_millis(5));
    // The idle connection to :4 is closed for the fresh one, which is
    // still connecting when the next looks, and waits again.
    m.perform(&mut NoEvents).unwrap();
    let total = "No connections available, total of 2 reached.\n";
    assert_eq!(trace_of(&next_lines), [total, total]);
    for id in [stuck, late, fresh, next] {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A connection whose setup failed is closed as C closes any: the multi
/// notes the change (`Curl_cshutdn_terminate`'s `Curl_multi_connchanged`),
/// and another transfer still connecting says it as its next pass starts
/// (`multi_runsingle`'s `multi_ischanged`), as C's tool traces each of
/// many parallel transfers failing to resolve (pytest `test_21_03`).
#[test]
fn a_failed_setup_s_close_is_said_as_it_completes() {
    let (mut m, _clock) = networked();
    let traced_multi = |url| {
        let (mut e, lines) = traced(url);
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        (e, lines)
    };
    let (refused, own) = traced_multi("tcp://127.0.0.1:2/");
    let (silent, lines) = traced_multi("tcp://127.0.0.1:3/");
    let a = m.add(Box::new(refused), (), &mut NoEvents).unwrap();
    let b = m.add(Box::new(silent), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(
        messages(&mut m),
        [(a.index(), Err(ErrorKind::CouldntConnect), 0)]
    );
    let changed = |lines: &TextLines| -> Vec<String> {
        let mut said = trace_of(lines);
        said.retain(|l| l.contains("multi changed"));
        said
    };
    assert_eq!(
        changed(&own),
        ["[MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue\n"]
    );
    assert_eq!(changed(&lines), [""; 0]);
    for id in [a, b] {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A look for a waiting transfer that finds none starts the next look
/// from the first row, as `multi_schedule_pending` clears
/// `last_pending_mid` before it looks from the start: of those waiting
/// afterwards, the lowest row is let out, not the next after the one let
/// out last.
#[test]
fn a_wake_finding_no_one_starts_the_next_from_the_first() {
    let (mut m, clock) = networked();
    m.conn_limits_mut().max_total = NonZeroU32::new(1);
    let add = |m: &mut Multi| {
        m.add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
            .unwrap()
    };
    // The first holds the one connection, never connecting.
    let a = add(&mut m);
    let b = add(&mut m);
    let c = add(&mut m);
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 2);
    // Both let out, then a look that finds no one.
    for _ in 0..3 {
        m.wake_pending(clock.now(), &mut NoEvents);
    }
    let d = add(&mut m);
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 3, "all three wait again");
    m.wake_pending(clock.now(), &mut NoEvents);
    let waiting = |m: &Multi, id| matches!(m.state_of(id), TransferState::Pending);
    assert!(!waiting(&m, b), "the first row waiting is let out");
    assert!(waiting(&m, c) && waiting(&m, d));
    for id in [a, b, c, d] {
        m.remove(id, &mut NoEvents).unwrap();
    }
}

/// A waiting transfer removed leaves the queue of those waiting
/// (multi.c:860) before the look its removal makes (multi.c:867), which
/// lets out the other waiting and not the one gone; the other, waiting
/// again, is let out as the one holding the connection goes.
#[test]
fn a_removed_waiting_transfer_is_let_out_no_more() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let add = |m: &mut Multi| {
        m.add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
            .unwrap()
    };
    // The first holds the host's one connection, never connecting.
    let a = add(&mut m);
    let b = add(&mut m);
    let c = add(&mut m);
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 2);
    m.remove(b, &mut NoEvents).unwrap();
    assert!(!m.pending.holds(b), "the one removed waits no more");
    assert!(
        !matches!(m.state_of(c), TransferState::Pending),
        "the other is let out as it goes"
    );
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 1, "and waits again");
    m.remove(a, &mut NoEvents).unwrap();
    assert!(
        !matches!(m.state_of(c), TransferState::Pending),
        "the other is let out"
    );
    m.remove(c, &mut NoEvents).unwrap();
}

/// A dead multi fails a transfer waiting for a connection too, which
/// waits no longer (`mstate_process_completed`): of two waiting, the one
/// the failing holder's connection does not let out.
#[test]
fn a_dead_multi_fails_a_waiting_transfer_out_of_the_queue() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let mut ev = RecordingEvents {
        abort_at: Some(2),
        ..RecordingEvents::default()
    };
    // The first holds the host's one connection, never connecting.
    let ids = [0; 4].map(|_| {
        m.add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut ev)
            .unwrap()
    });
    assert_eq!(m.perform(&mut ev), Err(MultiErrorKind::AbortedByCallback));
    // Two, as the first's end lets one out of the queue.
    for id in &ids[2..] {
        assert!(m.pending.holds(*id), "it waits as the multi dies");
    }
    m.perform(&mut ev).unwrap();
    for id in ids {
        assert!(!m.pending.holds(id), "failed, it waits no more");
    }
    let failed = Err(ErrorKind::AbortedByCallback);
    assert_eq!(
        messages(&mut m),
        [3u32, 2, 1, 0].map(|left| (ids[3 - left as usize].index(), failed, left))
    );
    for id in ids {
        m.remove(id, &mut ev).unwrap();
    }
}

/// Under the total limit, an idle connection to another host is closed
/// to make room.
#[test]
fn an_idle_connection_makes_room_under_the_total_limit() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_total = NonZeroU32::new(1);
    for url in ["tcp://127.0.0.1:1/", "tcp://localhost:1/"] {
        let (e, lines) = traced(url);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        assert_eq!(messages(&mut m), [(id.index(), Ok(()), 0)]);
        assert!(trace_of(&lines).last().unwrap().ends_with("left intact\n"));
        m.remove(id, &mut NoEvents).unwrap();
    }
    assert_eq!(m.caches.pool.len(), 1);
}

/// A waiting transfer's time runs on: once it is up, the timer finds it
/// late and lets it look again, and it fails there (`mstate_handle_timeout`,
/// twice).
#[test]
fn a_waiting_transfer_runs_out_of_time() {
    let (mut m, clock) = networked();
    m.conn_limits_mut().max_total = NonZeroU32::new(1);
    let (a, _) = traced("tcp://127.0.0.1:3/");
    let (mut b, b_lines) = traced("tcp://127.0.0.1:1/");
    b.options_mut().limits.total = TimeLimit::from_millis(100);
    let a = m.add(Box::new(a), (), &mut NoEvents).unwrap();
    let b = m.add(Box::new(b), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_millis(100));
    m.perform(&mut NoEvents).unwrap();
    let late = "Operation timed out after 100 milliseconds with 0 bytes received\n";
    assert_eq!(
        trace_of(&b_lines),
        [
            "No connections available, total of 1 reached.\n",
            late,
            "PENDING handle timeout\n",
            late,
        ]
    );
    assert_eq!(
        messages(&mut m),
        [(b.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
    m.remove(a, &mut NoEvents).unwrap();
}

/// A waiting transfer comes out of the multi, and then the one it waited
/// on, with nothing left of either (test 1557).
#[test]
fn a_waiting_transfer_is_removed_cleanly() {
    let (mut m, _clock) = networked();
    m.conn_limits_mut().max_host = NonZeroU32::new(1);
    let a = m
        .add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
        .unwrap();
    let b = m
        .add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    m.remove(b, &mut NoEvents).unwrap();
    m.remove(a, &mut NoEvents).unwrap();
    assert_eq!(m.counts().running, 0);
    assert_eq!(m.caches.pool.len(), 0);
}

/// With no limit set, the pool keeps twice the transfers in the multi,
/// and closes only a connection idle for a second.
#[test]
fn the_pool_s_limit_is_guessed_from_the_transfers() {
    let (mut m, clock) = networked();
    let mut run = |url: &str| {
        let (e, lines) = traced(url);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        m.remove(id, &mut NoEvents).unwrap();
        clock.advance(Duration::from_secs(1));
        trace_of(&lines)
    };
    run("tcp://127.0.0.1:1/");
    run("tcp://localhost:1/");
    // A third, with one transfer in the multi: one too many.
    let third = run("tcp://[::1]:1/");
    assert_eq!(
        third[third.len() - 2..],
        [
            "Connection pool is full, closing the oldest of 3/2\n",
            "Connection #2 to host [::1]:1 left intact\n",
        ]
    );
    let (e, lines) = traced("tcp://127.0.0.1:1/");
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(
        trace_of(&lines)[0],
        "Hostname 127.0.0.1 was found in DNS cache\n",
        "#0, the oldest, was closed: {:?}",
        trace_of(&lines)
    );
}

/// A connect-to entry sends the connection to its peer, and the
/// connection serves only transfers going through that same peer
/// (`url_match_conn`, `url_match_destination`).
#[test]
fn a_connection_serves_only_the_peer_it_goes_through() {
    let (mut m, _clock) = networked();
    let mut run = |to: &[&[u8]]| {
        let (mut e, lines) = traced("tcp://foo.test:9/");
        e.options_mut().connect_to.set(to.iter().copied()).unwrap();
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        let result = messages(&mut m).last().unwrap().1;
        m.remove(id, &mut NoEvents).unwrap();
        (result, trace_of(&lines))
    };
    let (result, first) = run(&[b"other:9:x:1", b"::127.0.0.1:1"]);
    assert_eq!(result, Ok(()));
    assert_eq!(
        first[..2],
        [
            "  Trying 127.0.0.1:1...\n",
            "Established connection to 127.0.0.1 (127.0.0.1 port 1) from 127.0.0.1 port 40000 \n",
        ]
    );
    let (_, again) = run(&[b"foo.test:9:127.0.0.1:1"]);
    assert_eq!(
        again[0],
        "Reusing existing tcp: connection with host foo.test\n"
    );
    // Another peer, to the same addresses: a connection of its own.
    let (result, other) = run(&[b"::localhost:1"]);
    assert_eq!(result, Ok(()));
    assert_eq!(other[0], "Host localhost:1 was resolved.\n");
    // No peer: the URL's host, which nothing resolves.
    let (result, direct) = run(&[]);
    assert_eq!(result, Err(ErrorKind::CouldntResolveHost));
    assert_eq!(direct[2], "Could not resolve: foo.test:9\n");
    // A failure names both.
    let (result, refused) = run(&[b":9:127.0.0.1:2"]);
    assert_eq!(result, Err(ErrorKind::CouldntConnect));
    assert!(
        refused[2].starts_with("Failed to connect to foo.test:9 via 127.0.0.1:2 after "),
        "{refused:?}"
    );
    let (result, bad) = run(&[b"::localhost:x"]);
    assert_eq!(result, Err(ErrorKind::SetoptOptionSyntax));
    assert_eq!(bad, ["No valid port number in 'localhost:x'\n"]);
}

/// A connect-to entry that matches is said as C parses it
/// (`Curl_peer_from_connect_to`): the peer made, then the entry and what
/// came of it, whether or not it names the origin itself; one that fails
/// says only how, after its error.
#[test]
fn a_matching_connect_to_entry_is_said_as_it_is_parsed() {
    let (mut m, _clock) = networked();
    let mut run = |to: &[&[u8]]| {
        let (mut e, lines) = traced("tcp://foo.test:9/");
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        e.options_mut().connect_to.set(to.iter().copied()).unwrap();
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        m.remove(id, &mut NoEvents).unwrap();
        trace_of(&lines)
            .into_iter()
            .filter(|l| l.contains("connect-to") || l.contains("connect_to") || l.contains(" in '"))
            .collect::<Vec<_>>()
    };
    let made = "[MULTI] [CONNECT] connect-to peer_create2 -> 0\n";
    assert_eq!(
        run(&[b"other:9:x:1", b"::127.0.0.1:1"]),
        [
            made,
            "[MULTI] [CONNECT] parse connect_to peer: 127.0.0.1:1 -> 0\n"
        ]
    );
    assert_eq!(
        run(&[b"foo.test:9:foo.test:9"]),
        [
            made,
            "[MULTI] [CONNECT] parse connect_to peer: foo.test:9 -> 0\n"
        ]
    );
    assert_eq!(run(&[b"other:9:x:1"]), Vec::<String>::new());
    assert_eq!(
        run(&[b"::localhost:x"]),
        [
            "No valid port number in 'localhost:x'\n",
            "[MULTI] [CONNECT] parse connect_to peer: localhost:x -> 49\n",
        ]
    );
}

/// `IpVersion` limits the addresses tried, not those reported, and a
/// connection kept for any family serves only a transfer that takes any.
#[test]
fn an_ip_version_limits_the_addresses_tried() {
    let (mut m, _clock) = networked();
    let (v4, lines) = traced("tcp://localhost:1/");
    let mut v4 = v4;
    v4.options_mut().ip_version = crate::options::IpVersion::V4;
    let v4 = m.add(Box::new(v4), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(v4.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines)[..5],
        [
            "Host localhost:1 was resolved.\n",
            "IPv6: ::1\n",
            "IPv4: 127.0.0.1\n",
            "  Trying 127.0.0.1:1...\n",
            "Established connection to localhost (127.0.0.1 port 1) from 127.0.0.1 port 40000 \n",
        ]
    );
    let (any, lines) = traced("tcp://localhost:1/");
    let any = m.add(Box::new(any), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(any.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines)[0],
        "Reusing existing tcp: connection with host localhost\n"
    );
    let (v6, lines) = traced("tcp://localhost:1/");
    let mut v6 = v6;
    v6.options_mut().ip_version = crate::options::IpVersion::V6;
    let v6 = m.add(Box::new(v6), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(v6.index(), Ok(()), 0)]);
    assert_eq!(
        trace_of(&lines)[0],
        "Hostname localhost was found in DNS cache\n"
    );
    assert_eq!(
        trace_of(&lines)[4],
        "  Trying [::1]:1...\n",
        "not the IPv4 one"
    );
}

/// A setup moves no bytes the pause judges, so a pause never blocks it:
/// the transfer runs again, though it does not connect while receiving
/// is paused (`Curl_xfer_is_blocked` before `xfer_setup`).
#[test]
fn a_pause_never_blocks_a_setup() {
    let (mut m, _clock) = networked();
    let id = m
        .add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_ne!(m.timeout(), Some(Duration::ZERO));
    m.pause(id, PauseRequest::RECV, &mut NoEvents).unwrap();
    assert_eq!(m.timeout(), Some(Duration::ZERO));
}

use crate::conn::io::SharedNet;

/// A transfer's sockets are set as its options say before they connect,
/// in C's order: `TCP_NODELAY` unless told otherwise, as C sets it by
/// default; keepalive's times and count only with it on; TCP Fast Open
/// last, just before the connect (`cf_socket_open`, `do_connect`).
#[test]
fn sockets_are_set_as_the_options_say() {
    use crate::conn::io::{Peer, SocketKey, SocketOption as O};
    use crate::options::KeepAlive;
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 3));
    let net = std::sync::Arc::new(curl_alloc::Lock::new(
        FakeNet::new(clock.clone()).with_peer(at, Peer::Silent),
    ));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(SharedNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let url = "tcp://127.0.0.1:3/";
    m.add(Box::new(easy(url)), (), &mut NoEvents).unwrap();
    let mut delaying = easy(url);
    delaying.options_mut().sockets.make_mut().unwrap().nodelay = false;
    m.add(Box::new(delaying), (), &mut NoEvents).unwrap();
    let mut alive = easy(url);
    let sockets = alive.options_mut().sockets.make_mut().unwrap();
    sockets.keepalive = KeepAlive {
        on: true,
        idle: Duration::from_secs(30),
        ..KeepAlive::DEFAULT
    };
    sockets.fastopen = true;
    m.add(Box::new(alive), (), &mut NoEvents).unwrap();
    let mut idle_off = easy(url);
    idle_off
        .options_mut()
        .sockets
        .make_mut()
        .unwrap()
        .keepalive
        .idle = Duration::from_secs(5);
    m.add(Box::new(idle_off), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    let set = |n| net.lock().unwrap().socket_options(SocketKey::new(n));
    // Windows makes a connect to the loopback address give up at once,
    // once the options are set.
    #[cfg(windows)]
    let lo: &[O] = &[O::NoSynRetransmissions];
    #[cfg(unix)]
    let lo: &[O] = &[];
    assert_eq!(set(1000), [&[O::NoDelay][..], lo].concat());
    assert_eq!(set(1001), lo);
    let alive = [
        O::NoDelay,
        O::KeepAlive,
        O::KeepIdle(30),
        O::KeepInterval(60),
        O::KeepCount(9),
    ];
    assert_eq!(set(1002), [&alive[..], lo, &[O::FastOpenConnect]].concat());
    assert_eq!(
        set(1003),
        [&[O::NoDelay][..], lo].concat(),
        "keepalive's times wait for it"
    );
}

/// Connections are numbered in the order they are made, and one found
/// dead is named by its number as C names it, without the `#`.
#[test]
fn connections_are_numbered_in_their_traces() {
    use crate::conn::io::{Peer, SocketKey};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 4));
    let net = std::sync::Arc::new(curl_alloc::Lock::new(
        FakeNet::new(clock.clone()).with_peer(at, Peer::AcceptsAfter(Duration::from_millis(5))),
    ));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(SharedNet(net.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let url = "tcp://127.0.0.1:4/";
    let (a, _) = traced(url);
    let (b, b_lines) = traced(url);
    m.add(Box::new(a), (), &mut NoEvents).unwrap();
    m.add(Box::new(b), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_millis(5));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.counts().running, 0);
    assert_eq!(
        trace_of(&b_lines)[..2],
        [
            "Hostname 127.0.0.1 was found in DNS cache\n",
            "  Trying 127.0.0.1:4...\n"
        ],
        "the first transfer's answer is kept"
    );
    assert_eq!(
        trace_of(&b_lines)[2..],
        [
            "Established connection to 127.0.0.1 (127.0.0.1 port 4) from 127.0.0.1 port 40001 \n",
            "Connection #1 to host 127.0.0.1:4 left intact\n",
        ]
    );
    // Both hang up while idle; the next search, within the second of the
    // last prune, finds each dead, its end the input C's debug build says
    // an idle connection should not have.
    net.lock().unwrap().hang_up(SocketKey::new(1000));
    net.lock().unwrap().hang_up(SocketKey::new(1001));
    let (c, c_lines) = traced(url);
    m.add(Box::new(c), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    let input = "connection has no transfer but input, not healthy\n";
    let said = trace_of(&c_lines);
    let said: Vec<_> = if cfg!(feature = "debug-hooks") {
        assert_eq!([&said[0], &said[3]], [input, input]);
        said.into_iter()
            .enumerate()
            .filter(|(i, _)| *i != 0 && *i != 3)
            .map(|(_, l)| l)
            .collect()
    } else {
        said
    };
    assert_eq!(
        said[..6],
        [
            "Connection 0 seems to be dead, terminating\n",
            "shutting down connection #0\n",
            "Connection 1 seems to be dead, terminating\n",
            "shutting down connection #1\n",
            "Hostname 127.0.0.1 was found in DNS cache\n",
            "  Trying 127.0.0.1:4...\n",
        ]
    );
}

/// A wake ends a wait on a transfer's socket, with no descriptors of the
/// application's beside it.
#[test]
fn a_wake_ends_a_wait_on_a_transfer_s_socket() {
    use crate::conn::io::Peer;
    let clock = ManualClock::new().unwrap();
    let waker = TryArc::try_new(Waker::new().unwrap()).unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 3));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(FakeNet::new(clock.clone()).with_peer(at, Peer::Silent)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: Some(waker.clone()),
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    m.add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    waker.wake().unwrap();
    let took = slept(&clock, || {
        assert_eq!(
            m.wait(
                &mut [],
                Duration::from_secs(3),
                WaitMode::Wait,
                &mut NoEvents
            ),
            Ok(0)
        );
    });
    assert_eq!(took, Duration::ZERO, "woken");
}

/// A network for the IPv6 scope tests: `::1` port 5 accepts in scopes 9,
/// 10 and the loopback's, `fe80::1` port 6 in scope 3, and the one
/// interface with a link-local address is in scope 3.
#[cfg(unix)]
fn scoped_net() -> (Multi, std::num::NonZeroU32) {
    use crate::conn::io::Peer;
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
    let clock = ManualClock::new().unwrap();
    let lo = curl_os::net::interface_index(crate::LOOPBACK.as_bytes()).expect("a loopback");
    let at = |ip: Ipv6Addr, port, scope| SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope));
    let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let three = std::num::NonZeroU32::new(3).unwrap();
    let net = FakeNet::new(clock.clone())
        .with_peer(at(Ipv6Addr::LOCALHOST, 5, 9), Peer::Accepts)
        .with_peer(at(Ipv6Addr::LOCALHOST, 5, 10), Peer::Accepts)
        .with_peer(at(Ipv6Addr::LOCALHOST, 5, lo.get()), Peer::Accepts)
        .with_peer(at(link_local, 6, 3), Peer::Accepts)
        .with_link_local_scope(three);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), lo)
}

/// Run `e` alone on `m` to its end; its result and trace, without the
/// line saying a name was in the cache, as the address after the first
/// transfer is.
fn run_traced(m: &mut Multi, e: Easy, lines: &TextLines) -> (Result<(), ErrorKind>, Vec<String>) {
    let h = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(m);
    let done = messages(m);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].0, h.index());
    let mut trace = trace_of(lines);
    trace.retain(|l| !l.ends_with("was found in DNS cache\n"));
    (done[0].1, trace)
}

/// The URL's zone is the socket address's scope, a number as it is and a
/// name as its interface's index (`get_scope_id`, `peer_create`).
#[cfg(unix)]
#[test]
fn a_zone_is_the_socket_address_s_scope() {
    let (mut m, lo) = scoped_net();
    let (e, lines) = traced("tcp://[::1%259]:5/");
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()));
    assert_eq!(trace[0], "  Trying [::1]:5 scope_id=9...\n");
    let (e, lines) = traced(&format!("tcp://[::1%25{}]:5/", crate::LOOPBACK));
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()));
    assert_eq!(trace[0], format!("  Trying [::1]:5 scope_id={lo}...\n"));
    // An interface no one has leaves no scope, without an error for an
    // address that is not a link's own.
    let (e, lines) = traced("tcp://[::1%25nosuch0]:5/");
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Err(ErrorKind::CouldntConnect));
    assert_eq!(trace[0], "  Trying [::1]:5...\n");
}

/// A link-local address with no scope takes a local interface's; one
/// with a scope keeps it (`get_scope_id`).
#[cfg(unix)]
#[test]
fn a_link_local_address_without_a_scope_takes_an_interface_s() {
    let (mut m, _) = scoped_net();
    for url in ["tcp://[fe80::1]:6/", "tcp://[fe80::1%250]:6/"] {
        let (e, lines) = traced(url);
        let (result, trace) = run_traced(&mut m, e, &lines);
        assert_eq!(result, Ok(()), "{url}");
        assert_eq!(
            trace[..2],
            [
                "determined scope_id=3 for link-local address from local interface\n",
                "  Trying [fe80::1]:6 scope_id=3...\n",
            ],
            "{url}"
        );
    }
    let (e, lines) = traced("tcp://[fe80::1%254]:6/");
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Err(ErrorKind::CouldntConnect));
    assert_eq!(trace[0], "  Trying [fe80::1]:6 scope_id=4...\n");
}

/// A link-local address without a scope is in the one of the interface the
/// application binds to, before any other's; a scope of its own is kept,
/// and a name that is no interface's leaves it to the first that has a
/// link-local address (`interface_scope_id`).
#[cfg(unix)]
#[test]
fn a_link_local_address_takes_the_scope_of_the_interface_bound_to() {
    let (mut m, lo) = scoped_net();
    let mut run = |url: &str, interface: &str| {
        let (mut e, lines) = traced(url);
        e.options_mut().sockets.make_mut().unwrap().local.interface =
            crate::options::Interface::parse(interface.as_bytes()).unwrap();
        run_traced(&mut m, e, &lines).1
    };
    let name = crate::LOOPBACK;
    for interface in [name.to_owned(), format!("if!{name}")] {
        let trace = run("tcp://[fe80::1]:6/", &interface);
        assert_eq!(
            trace[..2],
            [
                format!("using scope_id={lo} of interface {name} for link-local address\n"),
                format!("  Trying [fe80::1]:6 scope_id={lo}...\n"),
            ],
            "{interface}"
        );
    }
    let trace = run("tcp://[fe80::1%254]:6/", name);
    assert_eq!(trace[0], "  Trying [fe80::1]:6 scope_id=4...\n");
    for interface in ["nosuch0", &format!("host!{name}")] {
        let trace = run("tcp://[fe80::1]:6/", interface);
        assert_eq!(
            trace[0], "determined scope_id=3 for link-local address from local interface\n",
            "{interface}"
        );
    }
}

/// A link-local address in a zone naming no interface is not connected
/// to: the link it is on is not known, and another's host may have the
/// address. Nor is a number too large for a scope (test 2440).
#[cfg(unix)]
#[test]
fn a_link_local_address_in_an_unknown_zone_is_not_connected_to() {
    let (mut m, _) = scoped_net();
    for zone in ["nosuch0", "00", "99999999999"] {
        let (e, lines) = traced(&format!("tcp://[fe80::1%25{zone}]:6/"));
        let (result, trace) = run_traced(&mut m, e, &lines);
        assert_eq!(result, Err(ErrorKind::CouldntConnect), "{zone}");
        let why = format!("IPv6 zone '{zone}' not found for link-local address fe80::1\n");
        assert_eq!(trace[0], why);
        assert!(!trace.iter().any(|l| l.contains("Trying")), "{trace:?}");
    }
}

/// A link-local address the resolver gave a scope is connected to in
/// that scope, not a local interface's; the application's scope takes
/// its place; the addresses are said without it (`get_scope_id`'s
/// `sin6_scope_id`, `Curl_printable_address`).
#[test]
fn a_link_local_address_keeps_the_resolver_s_scope() {
    use crate::conn::io::{Peer, ScopedIp};
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
    let clock = ManualClock::new().unwrap();
    let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let at = |scope| SocketAddr::V6(SocketAddrV6::new(link_local, 6, 0, scope));
    let net = FakeNet::new(clock.clone())
        .with_peer(at(5), Peer::Accepts)
        .with_peer(at(3), Peer::Accepts)
        .with_scoped_name(
            "ll.test",
            &[ScopedIp::V6(link_local, std::num::NonZeroU32::new(5))],
        )
        .with_link_local_scope(std::num::NonZeroU32::new(3).unwrap());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let said = |trace: &[String]| -> Vec<String> {
        trace
            .iter()
            .filter(|l| l.contains("Trying") || l.contains("scope_id") || l.starts_with("IPv6"))
            .cloned()
            .collect()
    };
    let (e, lines) = traced("tcp://ll.test:6/");
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()), "{trace:?}");
    assert_eq!(
        said(&trace),
        ["IPv6: fe80::1\n", "  Trying [fe80::1]:6 scope_id=5...\n"],
        "{trace:?}"
    );
    let (mut e, lines) = traced("tcp://ll.test:6/");
    e.options_mut().address_scope = std::num::NonZeroU32::new(7);
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Err(ErrorKind::CouldntConnect), "{trace:?}");
    assert_eq!(
        said(&trace),
        ["IPv6: fe80::1\n", "  Trying [fe80::1]:6 scope_id=7...\n"],
        "{trace:?}"
    );
}

/// The application's scope takes the place of the URL's zone
/// (`CURLOPT_ADDRESS_SCOPE`).
#[cfg(unix)]
#[test]
fn the_application_s_scope_overrides_the_zone() {
    let (mut m, _) = scoped_net();
    let (mut e, lines) = traced("tcp://[::1%2510]:5/");
    e.options_mut().address_scope = std::num::NonZeroU32::new(9);
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()));
    assert_eq!(trace[0], "  Trying [::1]:5 scope_id=9...\n");
    // A connection in scope 9 serves a URL that names it.
    let (e, lines) = traced("tcp://[::1%259]:5/");
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()));
    assert_eq!(trace[0], "Reusing existing tcp: connection with host ::1\n");
}

/// A connection is made in the scope the application asked for as it was
/// begun, each of its attempts (`conn->scope_id`): it is kept as one in
/// that scope, and one in another reaches another host. The option set
/// under way is for the next transfer.
#[test]
fn a_connection_s_scope_is_the_one_it_was_begun_with() {
    use crate::conn::io::Peer;
    use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
    // To the origin, and to a proxy, which has no scope of its own.
    for proxy in [None, Some(&b"http://two.test:5"[..])] {
        let clock = ManualClock::new().unwrap();
        let ip = |n| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n);
        let at = |n, scope| SocketAddr::V6(SocketAddrV6::new(ip(n), 5, 0, scope));
        let net = FakeNet::new(clock.clone())
            .with_name("two.test", &[IpAddr::V6(ip(1)), IpAddr::V6(ip(2))])
            .with_peer(at(1, 9), Peer::Refuses)
            .with_peer(at(2, 9), Peer::Refuses);
        let mut m: Multi = Multi::with_env(Env {
            clock: Box::new(clock),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        })
        .unwrap();
        let (mut e, lines) = traced("http://two.test:5/");
        e.options_mut().address_scope = std::num::NonZeroU32::new(9);
        let proxy_url = proxy.map(|p| p.to_vec());
        e.options_mut().set_proxy_url(proxy_url).unwrap();
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        let tried = |lines: &TextLines| -> Vec<String> {
            let trace = trace_of(lines);
            let tried = trace.iter().filter(|l| l.starts_with("  Trying"));
            tried.cloned().collect()
        };
        while tried(&lines).is_empty() {
            m.perform(&mut NoEvents).unwrap();
        }
        m.easy_mut(id).unwrap().options_mut().address_scope = std::num::NonZeroU32::new(10);
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Err(ErrorKind::CouldntConnect));
        assert_eq!(
            tried(&lines),
            [
                "  Trying [2001:db8::1]:5 scope_id=9...\n",
                "  Trying [2001:db8::2]:5 scope_id=9...\n"
            ],
            "by {proxy:?}"
        );
    }
}

/// A connection serves a transfer in the same scope, however its zone
/// spells it, and none in another (`Curl_peer_equal`).
#[cfg(unix)]
#[test]
fn connections_are_reused_within_a_scope() {
    let (mut m, lo) = scoped_net();
    let reused = "Reusing existing tcp: connection with host ::1\n";
    let index = format!("tcp://[::1%25{lo}]:5/");
    let steps = [
        ("tcp://[::1%259]:5/", "  Trying [::1]:5 scope_id=9...\n"),
        ("tcp://[::1%2510]:5/", "  Trying [::1]:5 scope_id=10...\n"),
        ("tcp://[::1%25009]:5/", reused),
        (
            &format!("tcp://[::1%25{}]:5/", crate::LOOPBACK),
            &format!("  Trying [::1]:5 scope_id={lo}...\n"),
        ),
        (&index, reused),
    ];
    for (url, first) in steps {
        let (e, lines) = traced(url);
        let (result, trace) = run_traced(&mut m, e, &lines);
        assert_eq!(result, Ok(()), "{url}");
        assert_eq!(trace[0], first, "{url}");
    }
}

/// The states a traced transfer went to, from its multi trace's lines.
fn states_entered(lines: &TextLines) -> Vec<String> {
    lines
        .0
        .lock()
        .unwrap()
        .iter()
        .filter_map(|l| l.split_once("] -> ["))
        .map(|(from, to)| {
            let from = from.rsplit_once('[').map_or(from, |(_, f)| f);
            format!("{from}->{}", to.split(']').next().unwrap())
        })
        .collect()
}

/// A connection refused has its protocol's end all the same, in FAILED: a
/// mail protocol says it was given a failure and marks the connection. None
/// of these has a last progress pass made, as SSH's does. The C build says
/// the same of each.
#[test]
fn a_refused_connection_has_its_protocol_s_end() {
    #[derive(Clone, Default)]
    struct Counts(Arc<crate::test_cell::Cell<usize>>);
    impl crate::handler::ProgressHandler for Counts {
        fn progress(
            &self,
            _: &mut TransferCx<'_>,
            _: crate::handler::ProgressNow,
        ) -> crate::handler::ProgressVerdict {
            self.0.set(self.0.get() + 1);
            crate::handler::ProgressVerdict::Continue
        }
    }
    let ends = [
        ("http", None, 0),
        ("ftp", None, 0),
        ("imap", Some("IMAP done, not finalizing transfer"), 1),
        ("pop3", Some("POP3 done with bad status"), 1),
        ("smtp", Some("SMTP done with bad status"), 1),
    ];
    for (scheme, said, close) in ends {
        let (mut m, _clock) = networked();
        let (e, lines) = traced(&format!("{scheme}://127.0.0.1:2/"));
        let mut e = tracing(e, b"multi");
        let counts = Counts::default();
        e.options_mut().progress = crate::options::Progress::Handler(
            crate::handler::Handler::progress(counts.clone()).unwrap(),
        );
        m.add(Box::new(e), (), &mut NoEvents).unwrap();
        while messages(&mut m).is_empty() {
            m.perform(&mut NoEvents).unwrap();
        }
        assert_eq!(counts.0.get(), 0, "{scheme}");
        let lines = trace_of(&lines);
        let from = lines
            .iter()
            .position(|l| l.contains("multi_done: status: 7 prem: 1"))
            .unwrap_or_else(|| panic!("{scheme}: {lines:#?}"));
        let end: Vec<&str> = lines[from + 1..]
            .iter()
            .filter_map(|l| l.trim_end().strip_prefix("[MULTI] [FAILED] "))
            .filter(|l| !l.contains("will_close"))
            .collect();
        let gone = format!(
            "multi_done, terminating conn #0 to 127.0.0.1:2, forbid=0, close={close}, \
             premature=1, conn_multiplex=0"
        );
        let want: Vec<&str> = said
            .into_iter()
            .chain([
                "multi_done_locked, in use=0",
                &gone,
                "-> [COMPLETED], err=0",
            ])
            .collect();
        assert_eq!(end, want, "{scheme}");
    }
}

/// The time a transfer takes is known while it connects, each pass taking
/// it, though nothing is shown (`Curl_pgrsUpdate_nometer`).
#[test]
fn a_connecting_transfer_s_time_is_taken() {
    let (mut m, clock) = networked();
    let id = m
        .add(Box::new(easy("tcp://127.0.0.1:3/")), (), &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_secs(2));
    m.socket_action(SocketEvent::Timeout, &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    let total = m.easy(id).unwrap().report().timings().total();
    assert!(total >= Duration::from_secs(2), "{total:?}");
}

/// A protocol waits in each of C's phases before its request is made,
/// each run again in the next pass and moved on within one as it says
/// (`mstate_process_protoconnect`, `_protoconnecting`, `_do`, `_doing`,
/// `_doing_more`): a connect that waits, a request's first half in
/// DOING and its second in DOING_MORE, and back to the first.
#[test]
fn a_protocol_waits_in_c_s_phases() {
    use crate::options::script::{Piece, Script};
    let (mut m, _clock) = multi();
    let (mut e, lines) = traced("script://a");
    let components = crate::components::Components::new().unwrap();
    components.configure(b"multi");
    e.set_components(Some(components));
    e.options_mut().script = Some(
        Script::new(vec![
            Piece::ProtoConnecting,
            Piece::ProtoConnecting,
            Piece::Doing,
            Piece::Doing,
            Piece::DoingMore,
            Piece::Doing,
            Piece::DoingMore,
            Piece::DoingMore,
        ])
        .unwrap(),
    );
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let mut passes = 0;
    while messages(&mut m).is_empty() {
        assert!(passes < 10, "the phases end");
        m.perform(&mut NoEvents).unwrap();
        passes += 1;
    }
    let entered = states_entered(&lines);
    let from = entered
        .iter()
        .position(|s| s == "PROTOCONNECT->PROTOCONNECTING")
        .expect("the connect waits");
    assert_eq!(
        entered[from..from + 8],
        [
            "PROTOCONNECT->PROTOCONNECTING",
            "PROTOCONNECTING->DO",
            "DO->DOING",
            "DOING->DOING_MORE",
            "DOING_MORE->DOING",
            "DOING->DOING_MORE",
            "DOING_MORE->DID",
            "DID->PERFORMING",
        ]
    );
    // A pass each: the connect's second wait, DOING's second step, and
    // DOING_MORE's second step; the request made in the fourth.
    assert_eq!(passes, 4, "the passes the waits took");
    assert!(m.easy(id).is_some());
}

/// Notes each call of the progress handler among the trace's lines.
#[derive(Clone)]
struct ProgressNoted(TextLines);

impl crate::handler::ProgressHandler for ProgressNoted {
    fn progress(
        &self,
        _: &mut TransferCx<'_>,
        _: crate::handler::ProgressNow,
    ) -> crate::handler::ProgressVerdict {
        self.0.0.lock().unwrap().push("PROGRESS\n".to_owned());
        crate::handler::ProgressVerdict::Continue
    }
}

/// A step that changes the transfer's state says so before the progress
/// pass that ends it, as C's switch changes state (`multistate`) before
/// its loop's pass: the meter is drawn after the line.
#[test]
fn a_change_of_state_is_said_before_the_progress_pass() {
    use crate::options::script::{Piece, Script};
    let (mut m, _clock) = multi();
    let (mut e, lines) = traced("script://a");
    let components = crate::components::Components::new().unwrap();
    components.configure(b"multi");
    e.set_components(Some(components));
    let o = e.options_mut();
    o.script = Some(Script::new(vec![Piece::ProtoConnecting, Piece::Doing]).unwrap());
    o.progress = crate::options::Progress::Handler(
        crate::handler::Handler::progress(ProgressNoted(lines.clone())).unwrap(),
    );
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let mut passes = 0;
    while messages(&mut m).is_empty() {
        assert!(passes < 10, "the phases end");
        m.perform(&mut NoEvents).unwrap();
        passes += 1;
    }
    let seen = lines.0.lock().unwrap().clone();
    let after = |change: &str| {
        let at = seen
            .iter()
            .position(|l| l.ends_with(&format!("{change}\n")))
            .unwrap_or_else(|| panic!("{change} in {seen:#?}"));
        seen[at + 1].as_str()
    };
    for change in [
        "[CONNECT] -> [PROTOCONNECT], err=0",
        "[PROTOCONNECT] -> [PROTOCONNECTING], err=0",
        "[PROTOCONNECTING] -> [DO], err=0",
        "[DO] -> [DOING], err=0",
        "[DID] -> [PERFORMING], err=0",
        "[PERFORMING] -> [FINISH], err=0",
        "[FINISH] -> [DONE], err=0",
    ] {
        assert_eq!(after(change), "PROGRESS\n", "{change} in {seen:#?}");
    }
}

/// A URL the parser refuses is refused where C's connect parses it, in
/// CONNECT: the transfer goes through SETUP, its connect timer armed, and
/// its request starts over before the refusal, then it is COMPLETED, as
/// the C build traces it (runtests 1145, 1260, 1281).
#[test]
fn a_refused_url_is_refused_as_connect_begins() {
    let (mut m, _clock) = multi();
    let (e, lines) = traced("http://127.0.0.1:80x/");
    let e = tracing(e, b"multi,timer,read");
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    let done = messages(&mut m);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].1, Err(ErrorKind::UrlMalformat));
    let mut trace = trace_of(&lines);
    // The progress's times, which only the debug build says.
    trace.retain(|l| !l.contains("[PGRS-"));
    let from = trace
        .iter()
        .position(|l| l.contains("[INIT] -> "))
        .unwrap_or_else(|| panic!("{trace:#?}"));
    let to = trace
        .iter()
        .position(|l| l.contains("[TIMEOUT] all cleared"))
        .unwrap_or_else(|| panic!("{trace:#?}"));
    assert_eq!(
        trace[from..=to],
        [
            "[MULTI] [INIT] -> [SETUP], err=0\n",
            "[TIMER] [CONNECTTIMEOUT] set for 300000000us\n",
            "[MULTI] [SETUP] -> [CONNECT], err=0\n",
            "[READ] client_reset, clear readers\n",
            "URL rejected: Port number was not a decimal number between 0 and 65535\n",
            "[MULTI] [CONNECT] -> [FAILED], err=3\n",
            "[MULTI] [FAILED] multi_done: status: 3 prem: 1 done: 0\n",
            "[MULTI] [FAILED] -> [COMPLETED], err=0\n",
            "[MULTI] [COMPLETED] [TIMEOUT] all cleared\n",
        ]
    );
}

/// A reused connection's protocol connected as the connection was
/// made: a transfer over it goes straight to DO, where one over a fresh
/// connection waits in PROTOCONNECTING (`mstate_process_protoconnect`'s
/// `bits.reuse`), for its socket to be readable.
#[test]
fn a_reused_connection_skips_the_protocol_connect() {
    use crate::options::script::{Piece, Script};
    let waiting = |e: &mut Easy| {
        e.options_mut().script = Some(Script::new(vec![Piece::ProtoConnecting]).unwrap());
    };
    let (mut m, _clock) = networked();
    let (first, _) = traced("tcp://127.0.0.1:1/");
    let first = m.add(Box::new(first), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(first.index(), Ok(()), 0)]);
    let (mut second, _) = traced("tcp://127.0.0.1:1/");
    waiting(&mut second);
    let second = m.add(Box::new(second), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [(second.index(), Ok(()), 0)]);

    let (mut m, _clock) = networked();
    let (mut fresh, _) = traced("tcp://127.0.0.1:1/");
    waiting(&mut fresh);
    m.add(Box::new(fresh), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    perform_and_connect(&mut m);
    assert_eq!(messages(&mut m), [], "a fresh connection's connect waits");
    // For the server, by C's default (`mstate_protocol_pollset`).
    let mut watched = Vec::new();
    m.sockets(&mut NoEvents, |k, e| watched.push((k.get(), e)))
        .unwrap();
    assert_eq!(watched, [(1000, Events::IN)]);
}

/// A protocol's connect is timed as the connection's is, from the
/// transfer's start on the connect limit, and fails as an operation
/// out of time (`mstate_handle_timeout`, `Curl_is_connecting`).
#[test]
fn a_waiting_protocol_connect_times_out_at_the_connect_limit() {
    use crate::options::script::{Piece, Script};
    let (mut m, clock) = networked();
    let (mut e, lines) = traced("tcp://127.0.0.1:1/");
    e.options_mut().limits.connect = TimeLimit::from_millis(1500);
    e.options_mut().script = Some(Script::new(vec![Piece::ProtoConnecting]).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    // Its connect's timer is still armed, so an application driving by
    // the timer wakes it (`EXPIRE_CONNECTTIMEOUT`, set once in SETUP).
    assert_eq!(m.timeout(), Some(Duration::from_millis(1500)));
    clock.advance(Duration::from_millis(1499));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(messages(&mut m), [], "within its time");
    assert_eq!(m.timeout(), Some(Duration::from_millis(1)));
    clock.advance(Duration::from_millis(1));
    m.socket_action(SocketEvent::Timeout, &mut NoEvents)
        .unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
    let trace = trace_of(&lines);
    assert!(
        trace.contains(
            &"Operation timed out after 1500 milliseconds with 0 bytes received\n".to_owned()
        ),
        "{trace:?}"
    );
}

/// A request whose first or second half waits does so to send
/// (`mstate_do_pollset`, `mstate_domore_pollset`), and is timed on the
/// transfer's limit; out of time past DO, it fails and its connection,
/// in no known state, is closed (`mstate_handle_timeout`'s `mstate >
/// MSTATE_DO`).
#[test]
fn a_request_waiting_to_be_made_times_out_closing_its_connection() {
    use crate::options::script::{Piece, Script};
    for piece in [Piece::Doing, Piece::DoingMore] {
        let (mut m, clock) = networked();
        let (mut e, lines) = traced("tcp://127.0.0.1:1/");
        e.options_mut().limits.total = TimeLimit::from_millis(1000);
        e.options_mut().script = Some(Script::new(vec![piece]).unwrap());
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        let mut watched = Vec::new();
        m.sockets(&mut NoEvents, |k, e| watched.push((k.get(), e)))
            .unwrap();
        assert_eq!(watched, [(1000, Events::OUT)]);
        assert_eq!(m.timeout(), Some(Duration::from_millis(1000)));
        clock.advance(Duration::from_millis(1000));
        m.socket_action(SocketEvent::Timeout, &mut NoEvents)
            .unwrap();
        assert_eq!(
            messages(&mut m),
            [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
        );
        let trace = trace_of(&lines);
        assert!(
            trace.contains(
                &"Operation timed out after 1000 milliseconds with 0 bytes received\n".to_owned()
            ),
            "{trace:?}"
        );
        // Marked for closing as it failed past DO (`streamclose`).
        let done = "multi_done, terminating conn #0 to 127.0.0.1:1, forbid=0, close=1, premature=1";
        let at = trace.iter().position(|l| l.contains(done));
        assert!(at.is_some(), "{trace:?}");
        let next = at.and_then(|i| trace.get(i + 1)).map(String::as_str);
        assert_eq!(next, Some("closing connection #0\n"), "{trace:?}");
    }
}

/// A transfer removed as either half of its request waits leaves its
/// connection marked for closing, as one past DO is in no known state
/// (`curl_multi_remove_handle`'s `streamclose`).
#[test]
fn a_transfer_removed_as_its_request_waits_marks_its_connection() {
    use crate::options::script::{Piece, Script};
    for piece in [Piece::Doing, Piece::DoingMore] {
        let (mut m, _clock) = networked();
        let (mut e, lines) = traced("tcp://127.0.0.1:1/");
        e.options_mut().script = Some(Script::new(vec![piece]).unwrap());
        let components = crate::components::Components::new().unwrap();
        components.configure(b"multi");
        e.set_components(Some(components));
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        perform_and_connect(&mut m);
        m.remove(id, &mut NoEvents).unwrap();
        let trace = trace_of(&lines);
        let done = "multi_done, terminating conn #0 to 127.0.0.1:1, forbid=0, close=1, premature=1";
        assert!(trace.iter().any(|l| l.contains(done)), "{trace:?}");
    }
}

/// A connection closed as its transfer ends is named by its host as the
/// URL has it, an IPv6 address in its brackets (`user_hostname`): the C
/// build's tests 1046 and 1056.
#[test]
fn a_connection_terminated_to_an_ipv6_address_is_named_in_brackets() {
    use crate::options::script::{Piece, Script};
    let (mut m, clock) = networked();
    let (mut e, lines) = traced("tcp://[::1]:1/");
    e.options_mut().limits.total = TimeLimit::from_millis(1000);
    e.options_mut().script = Some(Script::new(vec![Piece::Doing]).unwrap());
    let components = crate::components::Components::new().unwrap();
    components.configure(b"multi");
    e.set_components(Some(components));
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    perform_and_connect(&mut m);
    clock.advance(Duration::from_millis(1000));
    m.socket_action(SocketEvent::Timeout, &mut NoEvents)
        .unwrap();
    let trace = trace_of(&lines);
    let done = "multi_done, terminating conn #0 to [::1]:1, forbid=0, close=1, premature=1";
    assert!(trace.iter().any(|l| l.contains(done)), "{trace:?}");
}

/// A connection is its own allocation, as C's `connectdata` is, held no
/// larger than C's (656 bytes); a transfer's lease holds a pointer to it.
/// A transfer's slot is held by every handle added to a multi, which
/// `a_handle_costs_no_more_than_cs` in the shim holds to C's `Curl_easy`,
/// the budget; 768 is a tripwire that names the field that grows it, not a
/// reason to weaken a type (DESIGN.md). The socket's closer, which
/// a connection keeps from the transfer that made it, is a pointer of
/// them.
#[test]
fn a_connection_s_slot_and_a_transfer_s_stay_their_size() {
    let conn = size_of::<crate::conn::ConnSlot>();
    let slot = size_of::<super::Slot<super::NoHost>>();
    assert!(conn <= 656, "a connection's slot takes {conn} bytes");
    assert!(slot <= 768, "a transfer's slot takes {slot} bytes");
}

/// Turns the PROXY protocol on as the proxy's answer to `CONNECT` comes.
struct HaproxyOnInTheTunnel;

impl crate::handler::HeaderHandler for HaproxyOnInTheTunnel {
    fn header(
        &self,
        cx: &mut crate::handler::WriteCx<'_>,
        _: &[u8],
        origin: crate::handler::HeaderOrigin,
    ) -> crate::handler::Write {
        if origin == crate::handler::HeaderOrigin::Connect {
            let me = cx.me();
            let options = cx.options_mut(me).expect("the transfer's own");
            options.proxy.make_mut().unwrap().haproxy = true;
        }
        crate::handler::Write::Accepted
    }
}

/// Turns the PROXY protocol off as its filter is traced as added.
struct HaproxyOffOnceAdded;

impl crate::handler::DebugHandler for HaproxyOffOnceAdded {
    fn debug(
        &self,
        cx: &mut crate::multi::TransferCx<'_>,
        _: crate::handler::DebugKind,
        data: &[u8],
    ) {
        if data.windows(20).any(|w| w == b"added HAPROXY filter") {
            let me = cx.me();
            let options = cx.options_mut(me).expect("the transfer's own");
            options.proxy.make_mut().unwrap().haproxy = false;
        }
    }
}

/// Through a tunnel to `origin.example`, with `set` done to the handle:
/// what the proxy was sent after the tunnel's `CONNECT`.
fn sent_through_a_tunnel(set: impl FnOnce(&mut Easy)) -> Vec<u8> {
    use crate::conn::io::{Conversation, Peer};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 3128));
    let talk = Conversation::replies(
        &[
            b"HTTP/1.1 200 Fine\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ],
        false,
    )
    .per_send();
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let mut e = Easy::new();
    let o = e.options_mut();
    o.set_url(Some(b"http://origin.example/a")).unwrap();
    o.set_proxy_url(Some(b"127.0.0.1:3128".to_vec())).unwrap();
    let proxy = o.proxy.make_mut().unwrap();
    proxy.tunnel = true;
    set(&mut e);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
    let sent = talk.received();
    assert!(sent.starts_with(b"CONNECT origin.example:80 "));
    let tunnel_end = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    sent[tunnel_end..].to_vec()
}

/// Whether a connection sends the PROXY protocol's line is its route's,
/// decided as the transfer is routed: the option turned on from a
/// callback as the tunnel's answer comes sends no line; turned off as the
/// filter is traced as added, the line still goes. The C build reads the
/// option as the setup reaches that stage (`cf_setup_add_haproxy`) and
/// sends the line in both.
#[test]
fn the_proxy_protocol_is_decided_as_the_transfer_is_routed() {
    let sent = sent_through_a_tunnel(|e| {
        let header = crate::handler::Handler::header(HaproxyOnInTheTunnel).unwrap();
        e.options_mut().callbacks.header = Some(header);
    });
    assert!(
        sent.starts_with(b"GET /a HTTP/1.1\r\n"),
        "{}",
        String::from_utf8_lossy(&sent)
    );
    let sent = sent_through_a_tunnel(|e| {
        let components = crate::components::Components::new().unwrap();
        components.configure(b"setup");
        e.set_components(Some(components));
        let o = e.options_mut();
        o.output.verbose = true;
        o.proxy.make_mut().unwrap().haproxy = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(crate::handler::Handler::debug(HaproxyOffOnceAdded).unwrap()),
            )
            .unwrap();
    });
    let line = sent.split(|&b| b == b'\n').next().unwrap();
    assert!(
        line.starts_with(b"PROXY TCP4 127.0.0.1 127.0.0.1 "),
        "{}",
        String::from_utf8_lossy(&sent)
    );
    assert!(sent.windows(17).any(|w| w == b"GET /a HTTP/1.1\r\n"));
}

/// A network that counts the multi's probes of IPv6, and answers them
/// with `.2`.
struct Probed(
    FakeNet,
    std::sync::Arc<AtomicU32>,
    Result<bool, OutOfMemory>,
);

impl Net for Probed {
    fn socket_knobs(&mut self) -> crate::conn::knobs::SocketKnobs {
        self.0.socket_knobs()
    }

    fn poll(
        &mut self,
        sockets: &mut [crate::conn::io::SocketPoll<'_>],
        fds: &mut [PollFd<'_>],
        timeout: Duration,
    ) -> std::io::Result<u32> {
        self.0.poll(sockets, fds, timeout)
    }

    fn open(
        &mut self,
        addr: &crate::conn::io::Remote,
        kind: crate::conn::io::SocketKind,
    ) -> std::io::Result<Box<dyn crate::conn::io::Socket>> {
        self.0.open(addr, kind)
    }

    fn close(&mut self, socket: crate::conn::io::Sock) {
        self.0.close(socket);
    }

    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn crate::conn::io::Resolver)) {
        self.0.with_resolver(f);
    }

    fn link_local_scope(&mut self) -> Option<std::num::NonZeroU32> {
        self.0.link_local_scope()
    }

    fn interface_address(
        &mut self,
        name: &[u8],
        v6: bool,
        remote_scope: crate::conn::io::Ipv6Scope,
        scope_id: u32,
    ) -> crate::conn::io::InterfaceAddress {
        self.0.interface_address(name, v6, remote_scope, scope_id)
    }

    fn probe_ipv6(&mut self) -> Result<bool, OutOfMemory> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.2
    }
}

/// A multi over a network where `dual` stands for `::1` and `127.0.0.1`,
/// both listening on port 5, whose probe of IPv6 says `ipv6`; and the
/// count of its probes.
fn dual_stack(
    ipv6: Result<bool, OutOfMemory>,
) -> (Result<Multi, OutOfMemory>, std::sync::Arc<AtomicU32>) {
    use crate::conn::io::Peer;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    let clock = ManualClock::new().unwrap();
    let (v6, v4) = (
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    let net = FakeNet::new(clock.clone())
        .with_name("dual", &[v6, v4])
        .with_peer(SocketAddr::new(v6, 5), Peer::Accepts)
        .with_peer(SocketAddr::new(v4, 5), Peer::Accepts);
    let probes = std::sync::Arc::new(AtomicU32::new(0));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(Probed(net, probes.clone(), ipv6)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env), probes)
}

/// The trace's line saying which address is tried first.
fn trying(trace: &[String]) -> &str {
    trace
        .iter()
        .find(|l| l.starts_with("  Trying"))
        .expect("an attempt")
}

/// A multi asks once, as it is made, whether IPv6 works, and its
/// transfers go by that answer (`Curl_probeipv6` in
/// `Curl_multi_handle`); running out of memory then fails the multi.
#[test]
fn a_multi_probes_ipv6_once_as_it_is_made() {
    let (m, probes) = dual_stack(Ok(true));
    let mut m = m.unwrap();
    assert_eq!(probes.load(Ordering::Relaxed), 1);
    let (e, lines) = traced("tcp://dual:5/");
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()));
    assert_eq!(trying(&trace), "  Trying [::1]:5...\n");
    let (e, lines) = traced("tcp://dual:5/");
    assert_eq!(run_traced(&mut m, e, &lines).0, Ok(()));
    assert_eq!(probes.load(Ordering::Relaxed), 1, "asked once");
    let (m, probes) = dual_stack(Err(OutOfMemory));
    assert!(m.is_err());
    assert_eq!(probes.load(Ordering::Relaxed), 1);
}

/// Without IPv6 a name is resolved for IPv4 addresses alone, and not at
/// all for IPv6 alone, which fails as C's does: an address is still its
/// own answer (`Curl_resolv_dns_queries`, `can_resolve_dns_queries`).
#[test]
fn without_ipv6_only_ipv4_is_resolved() {
    let (m, _) = dual_stack(Ok(false));
    let mut m = m.unwrap();
    let (mut e, lines) = traced("tcp://dual:5/");
    let components = crate::components::Components::new().unwrap();
    components.configure(b"dns");
    e.set_components(Some(components));
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()));
    assert_eq!(trying(&trace), "  Trying 127.0.0.1:5...\n");
    let lookup = "[DNS] cache lookup dual:5 queries=A -> 0 not found\n";
    assert!(trace.iter().any(|l| l == lookup), "{trace:?}");
    // The resolve's own lines name the queries it made, A alone
    // (`hostip_resolv`, `Curl_resolv_dns_queries`).
    for said in [
        "[DNS] [A] hostip_resolv started -> 81\n",
        "[DNS] [A] resolve complete for dual:5\n",
    ] {
        assert!(trace.iter().any(|l| l == said), "{said:?} in {trace:?}");
    }
    let (mut e, lines) = traced("tcp://dual:5/");
    e.options_mut().ip_version = IpVersion::V6;
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Err(ErrorKind::CouldntResolveHost));
    assert_eq!(
        trace,
        [
            "Could not resolve: dual:5\n",
            "Could not resolve: dual\n",
            "closing connection #1\n"
        ]
    );
    let (mut e, lines) = traced("tcp://[::1]:5/");
    e.options_mut().ip_version = IpVersion::V6;
    let (result, trace) = run_traced(&mut m, e, &lines);
    assert_eq!(result, Ok(()));
    assert_eq!(trying(&trace), "  Trying [::1]:5...\n");
}

/// `CURL_DBG_MAX_TOTAL_CONNECTIONS` is read as C reads it: its leading
/// digits up to 32 bits, nothing for none or more.
#[test]
fn the_debug_limit_on_connections_is_read_as_c_reads_it() {
    use super::debug_max_total;
    assert_eq!(debug_max_total(b"1"), Some(1));
    assert_eq!(debug_max_total(b"25x"), Some(25));
    assert_eq!(debug_max_total(b"0"), Some(0));
    assert_eq!(debug_max_total(b"4294967295"), Some(u32::MAX));
    assert_eq!(debug_max_total(b"4294967296"), None);
    assert_eq!(debug_max_total(b"x1"), None);
    assert_eq!(debug_max_total(b""), None);
}

/// A clock that counts its readings.
struct CountingClock {
    inner: ManualClock,
    reads: Arc<AtomicU32>,
}

impl Clock for CountingClock {
    fn now(&self) -> Instant {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.now()
    }

    fn unix_time(&self) -> i64 {
        self.inner.unix_time()
    }

    fn identity(&self) -> crate::time::ClockId {
        self.inner.identity()
    }
}

/// A transfer coming and going reads the clock for its trace only when
/// the multi is traced, as `CURL_TRC_M` checks the feature first; the
/// lines come out as before when it is.
#[test]
fn membership_reads_the_clock_only_when_the_multi_is_traced() {
    let reads_for = |verbose: bool, multi: bool| {
        let reads = Arc::new(AtomicU32::new(0));
        let inner = ManualClock::new().unwrap();
        let env = Env {
            clock: Box::new(CountingClock {
                inner: inner.clone(),
                reads: reads.clone(),
            }),
            net: Box::new(FakeNet::new(inner)),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m: Multi = Multi::with_env(env).unwrap();
        let (mut e, lines) = traced("null://x/");
        e.options_mut().output.verbose = verbose;
        if multi {
            let components = crate::components::Components::new().unwrap();
            components.configure(b"multi");
            e.set_components(Some(components));
        }
        let before = reads.load(Ordering::Relaxed);
        let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
        m.remove(id, &mut NoEvents).unwrap();
        (reads.load(Ordering::Relaxed) - before, trace_of(&lines))
    };
    let (quiet, said) = reads_for(false, true);
    assert_eq!(said, Vec::<String>::new());
    assert_eq!(reads_for(true, false), (quiet, Vec::new()));
    let (traced_reads, said) = reads_for(true, true);
    assert_eq!(traced_reads, quiet + 2, "one reading for each line");
    assert_eq!(
        said,
        [
            "[MULTI] [INIT] added to multi, mid=1, running=1, total=2\n",
            "[MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1\n",
        ]
    );
}

/// The debug build's knobs the network gives for a socket reach the
/// transfer's sends and receives through the multi: the request is sent
/// half at a time and the answer read 4 bytes at a time, each said in the
/// socket's filter's name (`cf_socket_ctx_init`, `cf_socket_send`,
/// `cf_socket_recv`).
#[test]
fn the_network_s_socket_knobs_reach_a_transfer() {
    use crate::conn::io::{Conversation, Peer};
    use crate::conn::knobs::{GivenKnobs, SocketKnobs};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let answer: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let talk = Conversation::new(answer, true);
    let knobs = SocketKnobs::from_given(GivenKnobs {
        wpartial: Some(b"50"),
        rmax: Some(b"4"),
        ..GivenKnobs::default()
    });
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone())
        .with_socket_knobs(knobs);
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (mut e, lines) = traced("http://127.0.0.1:1/");
    let components = crate::components::Components::new().unwrap();
    components.configure(b"tcp");
    e.set_components(Some(components));
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    assert_eq!(drive_by_events(&mut m, id), Ok(Ok(())));
    let request = talk.received();
    assert!(request.ends_with(b"\r\n\r\n"), "the whole request went");
    let lines = trace_of(&lines);
    let first = request.len();
    let half = first / 2;
    let said = |line: String| {
        assert!(
            lines.iter().any(|l| l.ends_with(&format!("{line}\n"))),
            "no {line}: {lines:#?}"
        );
    };
    said(format!(
        "[TCP] send(len={first}) SIMULATE partial write of {half} bytes"
    ));
    said(format!("[TCP] send(len={first}) -> 0, {half}"));
    said("[TCP] recv(len=4) -> 0, 4".to_owned());
    assert!(
        lines
            .iter()
            .any(|l| l.contains("SIMULATE max read of 4 bytes")),
        "{lines:#?}"
    );
    assert_eq!(talk.reads().1, 4, "each read had room for 4 bytes");
}

/// A POST of `datatopost=ohthatsfunyesyes` over sockets with `knobs`: the
/// request the server got, and each send of it as the debug build says it.
fn posted(knobs: crate::conn::knobs::GivenKnobs<'_>) -> (Vec<u8>, Vec<String>) {
    use crate::conn::io::{Conversation, Peer};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let answer: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let talk = Conversation::new(answer, true);
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone())
        .with_socket_knobs(crate::conn::knobs::SocketKnobs::from_given(knobs));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (mut e, lines) = traced("http://127.0.0.1:1/");
    let components = crate::components::Components::new().unwrap();
    components.configure(b"tcp");
    e.set_components(Some(components));
    let o = e.options_mut();
    o.method = crate::options::Method::Post;
    o.upload = crate::options::UploadSource::Bytes(
        curl_alloc::TryArc::try_new(b"datatopost=ohthatsfunyesyes".to_vec()).unwrap(),
    );
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    assert_eq!(drive_by_events(&mut m, id), Ok(Ok(())));
    let sends = trace_of(&lines)
        .into_iter()
        .filter_map(|l| {
            let at = l.find("[TCP] send(")?;
            Some(l[at + "[TCP] ".len()..].trim_end().to_owned())
        })
        .collect();
    (talk.received(), sends)
}

/// The debug build's `CURL_SMALLSENDS` holds each send a protocol makes
/// to its size, the last to what is left, and `CURL_SMALLREQSEND` each
/// send's share of a request's body, its head not counted, a rest that
/// is less going whole; the request arrives whole either way
/// (`Curl_conn_send`, `xfer_send`; tests 363 and 1295 on C).
#[test]
fn small_sends_cut_a_request_and_lose_none_of_it() {
    use crate::conn::knobs::GivenKnobs;
    let (whole, sends) = posted(GivenKnobs::default());
    let (all, body) = (whole.len(), 27);
    assert!(whole.ends_with(b"\r\n\r\ndatatopost=ohthatsfunyesyes"));
    assert_eq!(sends, [format!("send(len={all}) -> 0, {all}")]);

    let (got, sends) = posted(GivenKnobs {
        small_sends: Some(b"8"),
        ..GivenKnobs::default()
    });
    assert_eq!(got, whole);
    let mut want = vec!["send(len=8) -> 0, 8".to_owned(); all / 8];
    if all % 8 > 0 {
        want.push(format!("send(len={0}) -> 0, {0}", all % 8));
    }
    assert_eq!(sends, want);

    let (got, sends) = posted(GivenKnobs {
        small_body: Some(b"20"),
        ..GivenKnobs::default()
    });
    assert_eq!(got, whole);
    let first = all - body + 20;
    assert_eq!(
        sends,
        [
            format!("send(len={first}) -> 0, {first}"),
            "send(len=7) -> 0, 7".to_owned()
        ]
    );
}

/// A transfer of `url` over a network whose sockets get `knobs`, peers
/// at 127.0.0.1 and ::1 port 1 answering; what it came to, and its
/// trace with the socket's filter's lines.
fn knobbed(
    knobs: crate::conn::knobs::SocketKnobs,
    url: &str,
) -> (Result<(), ErrorKind>, Vec<String>) {
    use crate::conn::io::{Conversation, Peer};
    let clock = ManualClock::new().unwrap();
    let answer: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut net = FakeNet::new(clock.clone()).with_socket_knobs(knobs);
    for ip in [
        std::net::IpAddr::from([127, 0, 0, 1]),
        std::net::Ipv6Addr::LOCALHOST.into(),
    ] {
        let at = std::net::SocketAddr::new(ip, 1);
        net = net
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::new(answer, true));
    }
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (mut e, lines) = traced(url);
    let components = crate::components::Components::new().unwrap();
    components.configure(b"tcp");
    e.set_components(Some(components));
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let done = drive_by_events(&mut m, id).unwrap();
    (done, trace_of(&lines))
}

/// The debug build's `CURL_DBG_SOCK_FAIL_IPV6` fails an IPv6 socket the
/// library opens, with C's words, and leaves IPv4's be; its
/// `CURL_DBG_SOCK_CONNECT_WAIT_MS` waits once a connect started, said
/// in the socket's filter's name (`socket_open`, `cf_tcp_connect`).
#[test]
fn the_socket_knobs_fail_ipv6_and_wait_on_a_connect() {
    use crate::conn::knobs::{GivenKnobs, SocketKnobs};
    let fail = SocketKnobs::from_given(GivenKnobs {
        fail_ipv6: true,
        ..GivenKnobs::default()
    });
    let (done, lines) = knobbed(fail, "http://[::1]:1/");
    assert_eq!(done, Err(ErrorKind::CouldntConnect));
    assert!(
        lines.contains(&"CURL_DBG_SOCK_FAIL_IPV6: failed to open socket\n".to_owned()),
        "{lines:#?}"
    );
    let (done, _) = knobbed(fail, "http://127.0.0.1:1/");
    assert_eq!(done, Ok(()));
    let (done, lines) = knobbed(SocketKnobs::NONE, "http://[::1]:1/");
    assert_eq!(done, Ok(()), "{lines:#?}");
    let wait = SocketKnobs::from_given(GivenKnobs {
        connect_wait_ms: Some(b"1"),
        ..GivenKnobs::default()
    });
    let (done, lines) = knobbed(wait, "http://127.0.0.1:1/");
    assert_eq!(done, Ok(()));
    let at = |what: &str| {
        lines
            .iter()
            .position(|l| l.ends_with(&format!("{what}\n")))
            .unwrap_or_else(|| panic!("no {what}: {lines:#?}"))
    };
    assert_eq!(
        at("[TCP] debug connect wait 1 ms"),
        at("[TCP] local address 127.0.0.1 port 40000") + 1
    );
}

/// `CURL_DBG_SOCK_FAIL_IPV6` fails only the IPv6 sockets the library
/// opens itself: one the application's opener opens is opened, and the
/// transfer over it done (`socket_open`).
#[test]
fn fail_ipv6_leaves_the_application_s_sockets_be() {
    use crate::conn::io::{Conversation, Peer, Remote, SharedNet, SocketKind};
    use crate::conn::knobs::{GivenKnobs, SocketKnobs};
    use crate::handler::{Handler, SocketOpener};
    struct Opener(Arc<curl_alloc::Lock<FakeNet>>);
    impl SocketOpener for Opener {
        fn open(
            &self,
            _: &mut TransferCx<'_>,
            address: &mut Remote,
            kind: SocketKind,
        ) -> std::io::Result<Box<dyn crate::conn::io::Socket>> {
            self.0.lock().unwrap().open(address, kind)
        }
    }
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1));
    let answer: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let fail = SocketKnobs::from_given(GivenKnobs {
        fail_ipv6: true,
        ..GivenKnobs::default()
    });
    let net = FakeNet::new(clock.clone())
        .with_socket_knobs(fail)
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, Conversation::new(answer, true));
    let shared = Arc::new(curl_alloc::Lock::new(net));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(SharedNet(shared.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let (mut e, lines) = traced("http://[::1]:1/");
    let components = crate::components::Components::new().unwrap();
    components.configure(b"tcp");
    e.set_components(Some(components));
    e.options_mut().sockets.make_mut().unwrap().open =
        Some(Handler::socket_opener(Opener(shared)).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let done = drive_by_events(&mut m, id).unwrap();
    let lines = trace_of(&lines);
    assert_eq!(done, Ok(()), "{lines:#?}");
    assert!(
        !lines.iter().any(|l| l.contains("CURL_DBG_SOCK_FAIL_IPV6")),
        "{lines:#?}"
    );
}

/// A pre-request handler that takes `took` of `clock`'s time.
struct SlowPrereq {
    clock: ManualClock,
    took: Duration,
}

impl crate::handler::PrereqHandler for SlowPrereq {
    fn prereq(
        &self,
        _: &mut TransferCx<'_>,
        _: Option<&crate::report::Ends>,
    ) -> Result<(), crate::multi::Abort> {
        self.clock.advance(self.took);
        Ok(())
    }
}

/// A request made with the transfer's time spent, here in a pre-request
/// handler, fails as out of time as DID's step starts, though the
/// request itself went well: C checks the time left at the top of each
/// pass of `multi_runsingle`'s loop, DID's too (`mstate_handle_timeout`).
/// A `file:` download of an empty file makes the whole request in DO,
/// its loop reading nothing and so checking no limit (`file_read`), and
/// has nothing to exchange: DID's check is the only one it meets.
#[test]
fn a_request_made_past_its_time_limit_times_out_in_did() {
    let dir = std::env::temp_dir().join(format!("curl-core-did-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("empty"), b"").unwrap();
    #[cfg(unix)]
    let url = format!("file://{}/empty", dir.display());
    #[cfg(windows)]
    let url = format!("file:///{}/empty", dir.display()).replace('\\', "/");
    let (mut m, clock) = multi();
    let mut e = easy(&url);
    let o = e.options_mut();
    o.limits.total = TimeLimit::from_millis(1000);
    let slow = SlowPrereq {
        clock: clock.clone(),
        took: Duration::from_millis(1500),
    };
    let hook = crate::handler::Handler::prereq(slow).unwrap();
    o.sockets.make_mut().unwrap().prereq = Some(hook);
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        messages(&mut m),
        [(id.index(), Err(ErrorKind::OperationTimedout), 0)]
    );
}
