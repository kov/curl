//! When each transfer must next run, and what the application is told
//! about it: the expire timers of `lib/multi.c` and the timer tree of
//! `lib/splay.c`.
//!
//! `Deadlines` is the only owner of a transfer's time limits. Its timers
//! decide when the transfer wakes; its two anchors decide whether it is
//! late. `TimerQueue` orders the transfers by their next wake-up and is
//! never asked whether one is late. `TimerAnnounce` decides when the
//! application's timer callback hears of a change.

use std::time::Duration;

use curl_alloc::{OutOfMemory, TryVec};

use crate::id::Key;
use crate::report::Starts;
use crate::time::{Instant, TimeLimit};

/// The longest wait a timer is armed for, or announced: C caps both at
/// `INT_MAX` milliseconds, about 24.8 days.
const MAX_WAIT: Duration = Duration::from_millis(i32::MAX as u64);

/// How long a connection may take when no limit is set
/// (`DEFAULT_CONNECT_TIMEOUT`).
const DEFAULT_CONNECT: Duration = Duration::from_secs(300);

/// A reason for a transfer to wake, each armed at most once at a time
/// (C's `expire_id`). The protocols' own timers join as they arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimerKind {
    /// The whole transfer's limit, armed at each leg's start.
    Total,
    /// The connection's limit, armed at each leg's start when set.
    Connect,
    /// The low-speed check's next look (`EXPIRE_SPEEDCHECK`).
    SpeedCheck,
    /// The next connect attempt is due (`EXPIRE_HAPPY_EYEBALLS`).
    Eyeballs,
    /// HTTP's wait for a 100, which its state says (`ProtoState::due`,
    /// `EXPIRE_100_TIMEOUT`).
    Proto,
    /// A speed limit's wait, or its next tokens (`EXPIRE_TOOFAST`).
    TooFast,
    /// The QUIC library's own wait (`EXPIRE_QUIC`).
    Quic,
    /// FTP's wait for the server to connect to the port it was offered,
    /// which its state says (`ProtoState::due`, `EXPIRE_FTP_ACCEPT`).
    FtpAccept,
    /// The HTTPS connect's wait before a second attempt, armed as its
    /// race starts while the attempts are not all known
    /// (`EXPIRE_ALPN_EYEBALLS`).
    AlpnEyeballs,
    /// The resolver's next try at starting a thread for queries that
    /// wait for one (`EXPIRE_ASYNC_NAME`).
    AsyncName,
    /// A second connection's shutdown is out of time, armed each time it
    /// is moved on and not done, no later than it was (`EXPIRE_SHUTDOWN`,
    /// set by `Curl_cshutdn_cfchain_try_once`).
    Shutdown,
    /// A line protocol's server's time to answer, armed each time its
    /// back and forth is driven (`EXPIRE_SERVER_RESPONSE`, set by
    /// `Curl_pp_statemach`).
    ServerResponse,
}

impl TimerKind {
    /// The kinds there are.
    const COUNT: usize = 12;

    /// The name C's trace gives it (`Curl_trc_timer_name`).
    pub(crate) fn name(self) -> &'static str {
        match self {
            TimerKind::Total => "TIMEOUT",
            TimerKind::Connect => "CONNECTTIMEOUT",
            TimerKind::SpeedCheck => "SPEEDCHECK",
            TimerKind::Eyeballs => "HAPPY_EYEBALLS",
            TimerKind::Proto => "100_TIMEOUT",
            TimerKind::TooFast => "TOOFAST",
            TimerKind::Quic => "QUIC",
            TimerKind::FtpAccept => "FTP_ACCEPT",
            TimerKind::AlpnEyeballs => "ALPN_EYEBALLS",
            TimerKind::AsyncName => "ASYNC_NAME",
            TimerKind::Shutdown => "SHUTDOWN",
            TimerKind::ServerResponse => "SERVER_RESPONSE",
        }
    }

    /// Every kind, in the order C's `expire_id` has them, which breaks a
    /// tie between two timers due at once.
    const ALL: [TimerKind; TimerKind::COUNT] = [
        TimerKind::Total,
        TimerKind::Connect,
        TimerKind::SpeedCheck,
        TimerKind::Eyeballs,
        TimerKind::Proto,
        TimerKind::TooFast,
        TimerKind::Quic,
        TimerKind::FtpAccept,
        TimerKind::AlpnEyeballs,
        TimerKind::AsyncName,
        TimerKind::Shutdown,
        TimerKind::ServerResponse,
    ];

    /// Its place in `ALL`.
    fn ordinal(self) -> usize {
        self as usize
    }
}

/// Where a transfer is, as far as its limits care: still connecting
/// (before C's `MSTATE_DO`) or past it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Connecting,
    Transferring,
    /// Past DO, a connect of the request's still going on since this
    /// instant, as an FTP data connection's: the connect limit counts
    /// from there (C's `connect_start_ms`).
    SecondConnecting(Instant),
}

/// What is left of a transfer's time (`timeleft_now_ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeLeft {
    /// No limit applies.
    Unlimited,
    /// This much, in whole milliseconds, at least one.
    Remaining(Duration),
    /// The limit has passed by this much, in whole milliseconds. As in C,
    /// a limit reached exactly counts as passed by one.
    Expired(Duration),
}

/// Whether a timer armed for `armed` stays, asked to fire `wait` after
/// `now` no later than it does: it is still to come, and what is left of
/// its wait, in whole milliseconds, is less than `wait`'s
/// (`Curl_expire_latest`).
pub(crate) fn keeps_earlier(armed: Option<Instant>, now: Instant, wait: Duration) -> bool {
    armed.is_some_and(|at| at > now && at.since(now).as_millis() < wait.as_millis())
}

/// A transfer's time limits, as its options give them at the moment
/// asked: never kept, so that every check of the transfer's time reads
/// them as C's `Curl_timeleft_ms` does, from the options as they are now.
/// The instants they are judged from are the report's (`Starts`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct TimeLimits {
    pub(crate) total: Option<TimeLimit>,
    pub(crate) connect: Option<TimeLimit>,
}

/// A transfer's armed timers. Its limits are not among them: they are
/// the options', read as each is asked for ([`TimeLimits`]).
#[derive(Debug)]
pub(crate) struct Deadlines {
    /// When each armed timer fires. A timer stays armed until an expiry
    /// pass at or after its instant, even once it is in the past.
    at: [Option<Instant>; TimerKind::COUNT],
    /// The wait the transfer's state gave last, and whether its timer has
    /// fired (`follow`).
    derived: Option<Derived>,
}

/// A wait a transfer's state gives, for as long as it is in that state.
#[derive(Clone, Copy, Debug)]
struct Derived {
    kind: TimerKind,
    /// When the state's wait is over.
    at: Instant,
    /// Its timer has fired: it does not again, as C's, armed once as the
    /// wait starts, does not.
    fired: bool,
}

impl Deadlines {
    /// No timer armed.
    pub(crate) fn new() -> Self {
        Deadlines {
            at: [None; TimerKind::COUNT],
            derived: None,
        }
    }

    /// A new leg starts at `now` (C's SETUP state): both `limits` are armed
    /// from it, the connect limit's default where none is set. The total limit is still judged from the transfer's start,
    /// so it wakes the transfer later than it is due; C does the same.
    /// Returns the timers armed, and when each fires, in the order C
    /// arms them (`mstate_process_setup`).
    pub(crate) fn start_leg(
        &mut self,
        now: Instant,
        limits: TimeLimits,
    ) -> [Option<(TimerKind, Instant)>; 2] {
        let total = limits.total.map(|total| {
            (
                TimerKind::Total,
                self.arm_in(TimerKind::Total, now, total.duration()),
            )
        });
        // Armed with the default without a limit of the application's: a
        // transfer still connecting past DO is woken by it.
        let limit = limits.connect.map_or(DEFAULT_CONNECT, TimeLimit::duration);
        let at = self.arm_in(TimerKind::Connect, now, limit);
        [total, Some((TimerKind::Connect, at))]
    }

    /// Arm the connect limit of a connect that began at `since`, unless it
    /// has passed by `now`. Returns when it fires, if armed.
    pub(crate) fn arm_connect_since(
        &mut self,
        since: Instant,
        now: Instant,
        limits: TimeLimits,
    ) -> Option<Instant> {
        let limit = limits.connect_or_default();
        let at = since.after(limit.min(MAX_WAIT));
        if at <= now {
            return None;
        }
        self.at[TimerKind::Connect.ordinal()] = Some(at);
        Some(at)
    }

    /// Arm `kind` to fire `wait` after `now`, replacing its last arming.
    /// Returns when it fires.
    pub(crate) fn arm_in(&mut self, kind: TimerKind, now: Instant, wait: Duration) -> Instant {
        // C counts in whole milliseconds.
        let ms =
            Duration::from_millis(u64::try_from(wait.min(MAX_WAIT).as_millis()).expect("capped"));
        let at = now.after(ms);
        self.at[kind.ordinal()] = Some(at);
        at
    }

    /// Arm the timer of the wait the transfer's state gives after a step at
    /// `now`, `due`, or clear it if the state gives none. Each wait fires
    /// once: a transfer that stays in the state past its end, paused,
    /// would otherwise be woken again at once, and again.
    pub(crate) fn follow(&mut self, now: Instant, due: Option<(TimerKind, Instant)>) {
        let Some((kind, at)) = due else {
            self.derived = None;
            self.clear(TimerKind::Proto);
            self.clear(TimerKind::FtpAccept);
            return;
        };
        let same = self.derived.filter(|d| (d.kind, d.at) == (kind, at));
        if same.is_some_and(|d| d.fired) {
            return;
        }
        self.derived = Some(Derived {
            kind,
            at,
            fired: false,
        });
        self.arm_at(kind, now, at);
    }

    /// Arm `kind` to fire at `at`, an instant already set, however little
    /// of the wait until it is left at `now`.
    pub(crate) fn arm_at(&mut self, kind: TimerKind, now: Instant, at: Instant) {
        self.at[kind.ordinal()] = Some(at.min(now.after(MAX_WAIT)));
    }

    /// `arm_in`, unless `kind` is armed to fire sooner, still to come, by
    /// a whole millisecond (`Curl_expire_latest`); one already due is
    /// armed again. When it fires, if it was armed.
    pub(crate) fn arm_no_later(
        &mut self,
        kind: TimerKind,
        now: Instant,
        wait: Duration,
    ) -> Option<Instant> {
        if keeps_earlier(self.armed(kind), now, wait) {
            return None;
        }
        Some(self.arm_in(kind, now, wait))
    }

    /// When `kind` fires, if armed.
    pub(crate) fn armed(&self, kind: TimerKind) -> Option<Instant> {
        self.at[kind.ordinal()]
    }

    /// Whether any timer is armed.
    pub(crate) fn any(&self) -> bool {
        self.at.iter().any(Option::is_some)
    }

    /// The timer that fires first, the earliest armed of a tie
    /// (`timeouts.first`).
    pub(crate) fn first(&self) -> Option<TimerKind> {
        TimerKind::ALL
            .into_iter()
            .filter_map(|k| self.armed(k).map(|at| (at, k)))
            .min_by_key(|&(at, _)| at)
            .map(|(_, k)| k)
    }

    /// The armed timers, the first to fire first, a tie in `first`'s
    /// order (`timeouts.first` and its list), with when each fires.
    pub(crate) fn in_order(&self) -> impl Iterator<Item = (Instant, TimerKind)> + Clone + use<> {
        let mut all = TimerKind::ALL.map(|k| self.armed(k).map(|at| (at, k)));
        all.sort_unstable_by_key(|armed| armed.map(|(at, k)| (at, k.ordinal())));
        all.into_iter().flatten()
    }

    pub(crate) fn clear(&mut self, kind: TimerKind) {
        self.at[kind.ordinal()] = None;
    }

    pub(crate) fn clear_all(&mut self) {
        self.at = [None; TimerKind::COUNT];
        self.derived = None;
    }

    /// The earliest armed timer, past or not.
    pub(crate) fn wake_at(&self) -> Option<Instant> {
        TimerKind::ALL
            .into_iter()
            .filter_map(|k| self.armed(k))
            .min()
    }

    /// An expiry pass at `now` found this transfer due: every timer due by
    /// then has fired (`add_next_timeout`). Only for a transfer the queue
    /// just gave out; a transfer run for another reason keeps its past
    /// timers, which still wake it.
    pub(crate) fn expire(&mut self, now: Instant) {
        if let Some(d) = self.derived.as_mut().filter(|d| d.at <= now) {
            d.fired = true;
        }
        for k in TimerKind::ALL {
            if self.armed(k).is_some_and(|at| at <= now) {
                self.clear(k);
            }
        }
    }
}

impl TimeLimits {
    /// How long a connect may take, the default where no limit is set.
    fn connect_or_default(self) -> Duration {
        self.connect.map_or(DEFAULT_CONNECT, TimeLimit::duration)
    }

    /// What is left at `now` of the time of a transfer that started at
    /// `starts` (`timeleft_now_ms`).
    pub(crate) fn time_left(self, starts: Starts, now: Instant, phase: Phase) -> TimeLeft {
        // C's arithmetic, in signed milliseconds where 0 means no limit.
        let left = |limit: Duration, anchor: Instant| -> i64 {
            let limit = i64::try_from(limit.as_millis()).unwrap_or(i64::MAX);
            let since = i64::try_from(now.since(anchor).as_millis()).unwrap_or(i64::MAX);
            match limit.saturating_sub(since) {
                0 => -1,
                l => l,
            }
        };
        let connect = match phase {
            Phase::Connecting => left(self.connect_or_default(), starts.single),
            Phase::SecondConnecting(since) => left(self.connect_or_default(), since),
            Phase::Transferring => 0,
        };
        let total = self.total.map_or(0, |t| left(t.duration(), starts.op));
        let ms = match (connect, total) {
            (0, t) => t,
            (c, 0) => c,
            (c, t) => c.min(t),
        };
        match ms {
            0 => TimeLeft::Unlimited,
            1.. => TimeLeft::Remaining(Duration::from_millis(ms.unsigned_abs())),
            _ => TimeLeft::Expired(Duration::from_millis(ms.unsigned_abs())),
        }
    }
}

/// One transfer waiting in the queue.
#[derive(Debug)]
struct Entry<T> {
    at: Instant,
    /// Insertion order: of transfers due at the same instant, the one
    /// queued first comes out first, as from C's tree.
    seq: u64,
    key: Key<T>,
}

impl<T> Entry<T> {
    fn before(&self, other: &Entry<T>) -> bool {
        (self.at, self.seq) < (other.at, other.seq)
    }
}

/// The transfers with an armed timer, by their next wake-up: a binary
/// min-heap with each transfer's position indexed by its key's row.
#[derive(Debug)]
pub(crate) struct TimerQueue<T> {
    heap: Vec<Entry<T>>,
    /// The heap position of the transfer in each row, if queued.
    position: Vec<Option<usize>>,
    next_seq: u64,
}

impl<T> TimerQueue<T> {
    pub(crate) fn new() -> Self {
        TimerQueue {
            heap: Vec::new(),
            position: Vec::new(),
            next_seq: 0,
        }
    }

    /// Make room for keys with rows below `rows`, so updating them never
    /// allocates. Called when a transfer is added.
    pub(crate) fn reserve(&mut self, rows: u32) -> Result<(), OutOfMemory> {
        let rows = rows as usize;
        if self.position.len() < rows {
            self.position
                .try_reserve(rows - self.position.len())
                .map_err(|_| OutOfMemory)?;
            while self.position.len() < rows {
                self.position.try_push(None)?;
            }
        }
        // At most one entry per row.
        if self.heap.capacity() < rows {
            self.heap
                .try_reserve(rows - self.heap.len())
                .map_err(|_| OutOfMemory)?;
        }
        Ok(())
    }

    /// Queue `key` to wake at `at`, or take it out with `None`. A
    /// transfer whose wake-up is unchanged keeps its place among those
    /// due at the same instant; a changed one goes behind them.
    pub(crate) fn update(&mut self, key: Key<T>, at: Option<Instant>) {
        let row = row_of(key);
        let queued = self.position.get(row).copied().flatten();
        if let Some(i) = queued {
            assert_eq!(self.heap[i].key, key, "a stale key in the timer queue");
            if Some(self.heap[i].at) == at {
                return;
            }
            self.take(i);
        }
        if let Some(at) = at {
            assert!(
                row < self.position.len(),
                "a timer for a key never reserved"
            );
            assert!(
                self.heap.len() < self.heap.capacity(),
                "timer queue capacity is reserved at add"
            );
            let seq = self.next_seq;
            self.next_seq += 1;
            self.heap
                .try_push(Entry { at, seq, key })
                .expect("within the reserved capacity");
            let last = self.heap.len() - 1;
            self.position[row] = Some(last);
            self.sift_up(last);
        }
    }

    /// Take `key` out; whether it was queued.
    pub(crate) fn remove(&mut self, key: Key<T>) -> bool {
        let queued = self.contains(key);
        self.update(key, None);
        queued
    }

    /// When `key` is queued to wake.
    #[cfg(debug_assertions)]
    pub(crate) fn wake_of(&self, key: Key<T>) -> Option<Instant> {
        let i = self.position.get(row_of(key)).copied().flatten()?;
        (self.heap[i].key == key).then_some(self.heap[i].at)
    }

    #[cfg(debug_assertions)]
    pub(crate) fn len(&self) -> usize {
        self.heap.len()
    }

    pub(crate) fn contains(&self, key: Key<T>) -> bool {
        self.position
            .get(row_of(key))
            .copied()
            .flatten()
            .is_some_and(|i| self.heap[i].key == key)
    }

    /// The next transfer to wake, and when.
    pub(crate) fn peek(&self) -> Option<(Instant, Key<T>)> {
        self.heap.first().map(|e| (e.at, e.key))
    }

    /// Take out the next transfer due by `now` (`splaygetbest`).
    pub(crate) fn pop_due(&mut self, now: Instant) -> Option<Key<T>> {
        let first = self.heap.first()?;
        if first.at > now {
            return None;
        }
        let key = first.key;
        self.take(0);
        Some(key)
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    /// Remove the entry at heap position `i`.
    fn take(&mut self, i: usize) {
        let last = self.heap.len() - 1;
        self.heap.swap(i, last);
        let gone = self.heap.pop().expect("not empty");
        self.position[row_of(gone.key)] = None;
        if i < self.heap.len() {
            self.position[row_of(self.heap[i].key)] = Some(i);
            self.sift_down(i);
            self.sift_up(i);
        }
    }

    fn sift_up(&mut self, mut i: usize) {
        while i > 0 {
            let parent = (i - 1) / 2;
            if !self.heap[i].before(&self.heap[parent]) {
                break;
            }
            self.swap(i, parent);
            i = parent;
        }
    }

    fn sift_down(&mut self, mut i: usize) {
        loop {
            let mut best = i;
            for child in [2 * i + 1, 2 * i + 2] {
                if child < self.heap.len() && self.heap[child].before(&self.heap[best]) {
                    best = child;
                }
            }
            if best == i {
                break;
            }
            self.swap(i, best);
            i = best;
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        self.position[row_of(self.heap[a].key)] = Some(a);
        self.position[row_of(self.heap[b].key)] = Some(b);
    }
}

fn row_of<T>(key: Key<T>) -> usize {
    usize::try_from(key.index()).expect("a u32 row fits a usize")
}

/// When the multi must next run: now, because a transfer is dirty; at an
/// instant; or not until something happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Due {
    Now,
    At(Instant),
    Never,
}

/// What the application's timer is told (the timer callback's
/// `timeout_ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerChange {
    /// Run the multi after this long, in whole milliseconds, rounded up;
    /// zero means at once.
    Set(Duration),
    /// No run is due: stop the timer (C's -1).
    Clear,
}

/// The time from `now` to `at` in milliseconds, rounded up, zero if past
/// (`Curl_timeouts_next_ms`).
pub(crate) fn wait_ms(now: Instant, at: Instant) -> Duration {
    let us = at.since(now).as_micros();
    let ms = us.div_ceil(1000);
    Duration::from_millis(u64::try_from(ms).unwrap_or(u64::MAX)).min(MAX_WAIT)
}

/// What the timer callback was last told, so it hears only of changes
/// (`Curl_update_timer`).
#[derive(Debug, Default)]
pub(crate) struct TimerAnnounce {
    /// The instant last announced, until `forget`.
    last_due: Option<Instant>,
    /// Whether the last announcement set the timer.
    set: bool,
}

impl TimerAnnounce {
    /// The change to announce at `now`, if any, recorded as announced.
    pub(crate) fn update(&mut self, now: Instant, due: Due) -> Option<TimerChange> {
        let (at, change) = match due {
            Due::Now => (Some(now), TimerChange::Set(Duration::ZERO)),
            Due::At(at) => (Some(at), TimerChange::Set(wait_ms(now, at))),
            Due::Never => (None, TimerChange::Clear),
        };
        let announce = match change {
            TimerChange::Clear => self.set,
            // Set after none, or set to a different instant: even if the
            // wait is the same, it counts from a different time.
            TimerChange::Set(_) => !self.set || self.last_due != at,
        };
        if !announce {
            return None;
        }
        self.last_due = at;
        self.set = change != TimerChange::Clear;
        Some(change)
    }

    /// The application ran the timer: announce the next instant even if it
    /// is the same (`curl_multi_socket_action` with `CURL_SOCKET_TIMEOUT`).
    pub(crate) fn forget(&mut self) {
        self.last_due = None;
    }
}

#[cfg(test)]
#[rustfmt::skip]
mod c_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{Arena, ArenaPolicy};

    fn at_ms(ms: u64) -> Instant {
        Instant::EPOCH.after(Duration::from_millis(ms))
    }

    fn filled(n: u32) -> (Arena<u32>, Vec<Key<u32>>) {
        let mut arena = Arena::new(ArenaPolicy::new(n.max(16), 0).unwrap()).unwrap();
        let keys = (0..n).map(|i| arena.reserve().unwrap().fill(i)).collect();
        (arena, keys)
    }

    fn queue(keys: &[Key<u32>]) -> TimerQueue<u32> {
        let mut q = TimerQueue::new();
        for &k in keys {
            q.reserve(k.index() + 1).unwrap();
        }
        q
    }

    /// A timer asked to fire no later than it does stays when it is still
    /// to come by less, in whole milliseconds, than the wait asked for;
    /// one due, unarmed, as late or later is armed anew
    /// (`Curl_expire_latest`).
    #[test]
    fn a_timer_kept_no_later_stays_only_when_sooner() {
        let us = |us: u64| Instant::EPOCH.after(Duration::from_micros(us));
        let now = us(10_000);
        let wait = Duration::from_millis(5);
        for (armed, keeps) in [
            (None, false),
            // Due already, or now.
            (Some(us(9_000)), false),
            (Some(now), false),
            // 4.999 ms left is 4 whole: sooner.
            (Some(us(14_999)), true),
            (Some(us(10_001)), true),
            // 5 whole, or more.
            (Some(us(15_000)), false),
            (Some(us(15_999)), false),
            (Some(us(20_000)), false),
        ] {
            assert_eq!(keeps_earlier(armed, now, wait), keeps, "{armed:?}");
            let mut d = Deadlines::new();
            if let Some(at) = armed {
                d.at[TimerKind::Quic.ordinal()] = Some(at);
            }
            let set = d.arm_no_later(TimerKind::Quic, now, wait);
            let fires = if keeps { armed } else { Some(us(15_000)) };
            assert_eq!(set, if keeps { None } else { fires }, "{armed:?}");
            assert_eq!(d.armed(TimerKind::Quic), fires, "{armed:?}");
        }
    }

    /// Unit 1309's first part: each queued transfer is removed once, and
    /// removing it again fails.
    #[test]
    fn unit1309_remove_each_once() {
        const NODES: u32 = 50;
        let (_arena, keys) = filled(NODES);
        let mut q = queue(&keys);
        for (i, &k) in keys.iter().enumerate() {
            q.update(k, Some(at_ms((541 * i as u64) % 1023)));
            assert!(q.contains(k));
        }
        for i in 0..NODES as usize {
            let k = keys[(i + 7) % NODES as usize];
            assert!(q.remove(k), "remove {i}");
            assert!(!q.contains(k));
            assert!(!q.remove(k), "double remove {i}");
        }
        assert!(q.is_empty());
    }

    /// Unit 1309's second and third parts: transfers come out in the order
    /// C's tree gives them, those due together in the order queued.
    #[test]
    fn unit1309_due_order() {
        // Each key 1 to 3 times; payload `key * 10 + copy`.
        let mut wanted = Vec::new();
        for i in 0..50u64 {
            for j in 0..=i % 3 {
                wanted.push(((541 * i) % 1023, (541 * i) % 1023 * 10 + j));
            }
        }
        let (_arena, keys) = filled(u32::try_from(wanted.len()).unwrap());
        let mut q = queue(&keys);
        for (&k, &(at, _)) in keys.iter().zip(&wanted) {
            q.update(k, Some(at_ms(at)));
        }
        let mut got = Vec::new();
        for now in (0..=1100).step_by(100) {
            while let Some(k) = q.pop_due(at_ms(now)) {
                let payload = wanted[k.index() as usize].1;
                got.push((now, payload / 10, payload % 10));
            }
        }
        assert!(q.is_empty());
        assert_eq!(got, c_tests::UNIT1309_DUE_WITH_COPIES);

        let wanted: Vec<u64> = (0..50).map(|i| (541 * i) % 128).collect();
        let (_arena, keys) = filled(50);
        let mut q = queue(&keys);
        for (&k, &at) in keys.iter().zip(&wanted) {
            q.update(k, Some(at_ms(at)));
        }
        let mut got = Vec::new();
        for now in (0..=128).step_by(32) {
            while let Some(k) = q.pop_due(at_ms(now)) {
                got.push((now, u64::from(k.index()), wanted[k.index() as usize]));
            }
        }
        assert_eq!(got, c_tests::UNIT1309_DUE_SHARED);
    }

    /// Unit 1309's last part: the wait to an instant is rounded up to whole
    /// milliseconds, whatever the clock's sub-second part.
    #[test]
    fn unit1309_wait_rounds_up() {
        let us = |s: u64, us: u64| Instant::EPOCH.after(Duration::from_micros(s * 1_000_000 + us));
        assert_eq!(
            wait_ms(us(11, 100_000), us(12, 250_000)),
            Duration::from_millis(1150)
        );
        assert_eq!(
            wait_ms(us(11, 100_000), us(11, 100_001)),
            Duration::from_millis(1)
        );
        assert_eq!(wait_ms(us(12, 0), us(11, 0)), Duration::ZERO);
    }

    /// Every kind keeps its own instant, whatever else is armed: an HTTPS
    /// leg's second attempt survives FTP's wait for the server to connect,
    /// as C's does.
    #[test]
    fn every_kind_keeps_its_own_instant() {
        let mut d = Deadlines::new();
        let now = at_ms(0);
        for (i, kind) in (1u64..).zip(TimerKind::ALL) {
            d.arm_in(kind, now, Duration::from_millis(i));
        }
        let armed: Vec<_> = d.in_order().collect();
        let want: Vec<_> = (1u64..)
            .zip(TimerKind::ALL)
            .map(|(i, kind)| (at_ms(i), kind))
            .collect();
        assert_eq!(armed, want);
    }

    /// FTP's wait for the server to connect and the server's time to
    /// answer are kept apart: the answer's, armed at each step, leaves
    /// the accept's to fire first (test 593).
    #[test]
    fn the_accept_wait_outlives_the_answer_time() {
        let mut d = Deadlines::new();
        let now = at_ms(0);
        d.arm_in(TimerKind::FtpAccept, now, Duration::from_millis(2000));
        d.arm_in(
            TimerKind::ServerResponse,
            now,
            Duration::from_millis(60_000),
        );
        assert_eq!(d.first(), Some(TimerKind::FtpAccept));
        assert_eq!(d.wake_at(), Some(at_ms(2000)));
    }

    /// A connect past DO has its limit's timer from its own start; one
    /// whose limit has passed has none, which would fire at each pass.
    #[test]
    fn a_connect_s_limit_already_past_is_not_armed() {
        let limits = TimeLimits {
            total: None,
            connect: TimeLimit::from_millis(2000),
        };
        let mut d = Deadlines::new();
        let since = at_ms(500);
        let at = d.arm_connect_since(since, at_ms(2499), limits);
        assert_eq!(at, Some(at_ms(2500)));
        assert_eq!(d.armed(TimerKind::Connect), at);
        d.expire(at_ms(2500));
        assert_eq!(d.arm_connect_since(since, at_ms(2500), limits), None);
        assert_eq!(d.wake_at(), None);
    }

    #[test]
    fn an_unchanged_wake_up_keeps_its_place() {
        let (_arena, keys) = filled(3);
        let mut q = queue(&keys);
        for &k in &keys {
            q.update(k, Some(at_ms(5)));
        }
        q.update(keys[0], Some(at_ms(5)));
        assert_eq!(q.peek(), Some((at_ms(5), keys[0])));
        q.update(keys[0], Some(at_ms(6)));
        q.update(keys[0], Some(at_ms(5)));
        let order: Vec<_> = std::iter::from_fn(|| q.pop_due(at_ms(5))).collect();
        assert_eq!(order, [keys[1], keys[2], keys[0]]);
    }

    #[test]
    #[should_panic = "a stale key"]
    fn a_stale_key_is_caught() {
        let (mut arena, keys) = filled(1);
        let mut q = queue(&keys);
        q.update(keys[0], Some(at_ms(1)));
        arena.remove(keys[0]);
        // Churn until the arena hands the row out again.
        let reused = loop {
            let k = arena.reserve().unwrap().fill(9);
            if k.index() == keys[0].index() {
                break k;
            }
            arena.remove(k);
        };
        q.update(reused, None);
    }

    /// Unit 1303: the time left, against both limits and both anchors.
    #[test]
    fn unit1303_time_left() {
        for case in c_tests::UNIT1303 {
            let start = Instant::EPOCH.after(Duration::from_secs(c_tests::UNIT1303_BASE));
            let limits = TimeLimits {
                total: TimeLimit::from_millis(case.timeout_ms),
                connect: TimeLimit::from_millis(case.connect_timeout_ms),
            };
            let starts = Starts {
                op: start,
                single: start,
            };
            let now =
                Instant::EPOCH.after(Duration::from_micros(case.now_s * 1_000_000 + case.now_us));
            let phase = if case.connecting {
                Phase::Connecting
            } else {
                Phase::Transferring
            };
            let got = match limits.time_left(starts, now, phase) {
                TimeLeft::Unlimited => 0,
                TimeLeft::Remaining(d) => i64::try_from(d.as_millis()).unwrap(),
                TimeLeft::Expired(d) => -i64::try_from(d.as_millis()).unwrap(),
            };
            assert_eq!(got, case.result, "{}", case.comment);
        }
    }

    /// Unit 1303's second table: the time left with the connect limit
    /// left out, as a step checks it as it starts
    /// (`Curl_timeleft_total_now_ms`), is the overall limit's alone,
    /// connecting or not. Its rows for a transfer that only connects,
    /// once connected, have no counterpart: such a transfer is over as
    /// it connects, and nothing asks its time after (C's "no limit").
    #[test]
    fn unit1303_time_left_without_the_connect_limit() {
        let mut skipped = 0;
        for case in c_tests::UNIT1303_TOTAL {
            if case.connect_only && !case.connecting {
                skipped += 1;
                continue;
            }
            let start = Instant::EPOCH.after(Duration::from_secs(c_tests::UNIT1303_BASE));
            let limits = TimeLimits {
                total: TimeLimit::from_millis(case.timeout_ms),
                connect: TimeLimit::from_millis(case.connect_timeout_ms),
            };
            let starts = Starts {
                op: start,
                single: start,
            };
            let now =
                Instant::EPOCH.after(Duration::from_micros(case.now_s * 1_000_000 + case.now_us));
            let phase = if case.connecting && !case.total {
                Phase::Connecting
            } else {
                Phase::Transferring
            };
            let got = match limits.time_left(starts, now, phase) {
                TimeLeft::Unlimited => 0,
                TimeLeft::Remaining(d) => i64::try_from(d.as_millis()).unwrap(),
                TimeLeft::Expired(d) => -i64::try_from(d.as_millis()).unwrap(),
            };
            assert_eq!(got, case.result, "{}", case.comment);
        }
        assert_eq!(
            skipped, 2,
            "the rows of a connect-only transfer once connected"
        );
    }

    #[test]
    fn limits_are_armed_per_leg_and_judged_from_their_anchors() {
        let limits = TimeLimits {
            total: TimeLimit::from_millis(10_000),
            connect: TimeLimit::from_millis(3_000),
        };
        let mut d = Deadlines::new();
        assert_eq!(d.wake_at(), None);
        d.start_leg(at_ms(4_000), limits);
        let starts = Starts {
            op: at_ms(0),
            single: at_ms(4_000),
        };
        assert_eq!(d.wake_at(), Some(at_ms(7_000)));
        // The connect limit counts from the leg, the total from the start.
        assert_eq!(
            limits.time_left(starts, at_ms(6_000), Phase::Connecting),
            TimeLeft::Remaining(Duration::from_secs(1))
        );
        assert_eq!(
            limits.time_left(starts, at_ms(6_000), Phase::Transferring),
            TimeLeft::Remaining(Duration::from_secs(4))
        );
        d.expire(at_ms(7_000));
        // The total wakes from the leg, though it is due from the start.
        assert_eq!(d.wake_at(), Some(at_ms(14_000)));
        assert_eq!(
            limits.time_left(starts, at_ms(12_000), Phase::Transferring),
            TimeLeft::Expired(Duration::from_secs(2))
        );
        d.arm_in(
            TimerKind::Connect,
            at_ms(12_000),
            Duration::from_millis(1_000),
        );
        assert_eq!(d.wake_at(), Some(at_ms(13_000)));
        d.clear(TimerKind::Connect);
        assert_eq!(d.wake_at(), Some(at_ms(14_000)));
        d.expire(at_ms(14_000));
        assert_eq!(d.wake_at(), None);
        d.arm_in(
            TimerKind::Total,
            at_ms(12_000),
            Duration::from_secs(100 * 86_400),
        );
        assert_eq!(d.wake_at(), Some(at_ms(12_000 + i32::MAX as u64)), "capped");
        d.clear_all();
        assert_eq!(d.wake_at(), None);
    }

    /// Unit 3230: the timer callback hears only of changes.
    #[test]
    fn unit3230_timer_updates() {
        let now = at_ms(1_000);
        let mut a = TimerAnnounce::default();
        let mut told = Vec::new();
        let mut update = |a: &mut TimerAnnounce, due| {
            let change = a.update(now, due);
            told.extend(change);
            change
        };
        assert_eq!(
            update(&mut a, Due::Never),
            None,
            "callback invoked without a timeout"
        );
        assert!(!a.set);
        assert!(update(&mut a, Due::At(now.after(Duration::from_secs(600)))).is_some());
        assert!(a.set);
        assert!(update(&mut a, Due::At(now.after(Duration::from_secs(1200)))).is_some());
        assert_eq!(
            update(&mut a, Due::At(now.after(Duration::from_secs(1200)))),
            None
        );
        let last = a.last_due;
        a.forget();
        assert!(update(&mut a, Due::At(now.after(Duration::from_secs(1200)))).is_some());
        assert_eq!(a.last_due, last, "timer refresh changed expiry");
        assert!(a.set);
        assert!(update(&mut a, Due::Never).is_some());
        assert!(!a.set);
        assert_eq!(update(&mut a, Due::Never), None);
        assert!(update(&mut a, Due::Now).is_some());
        assert!(a.set);
        assert!(update(&mut a, Due::Never).is_some());
        assert!(!a.set);
        let ms = |c: &TimerChange| match c {
            TimerChange::Set(d) => i64::try_from(d.as_millis()).unwrap(),
            TimerChange::Clear => -1,
        };
        let told: Vec<i64> = told.iter().map(ms).collect();
        assert_eq!(told.len(), 6, "wrong timer callback count");
        assert!(told[0] >= 0 && told[1] > told[0] && told[2] >= 0);
        assert_eq!(&told[3..], [-1, 0, -1]);
    }

    #[test]
    fn a_dirty_transfer_is_announced_at_each_new_instant() {
        let mut a = TimerAnnounce::default();
        assert_eq!(
            a.update(at_ms(1), Due::Now),
            Some(TimerChange::Set(Duration::ZERO))
        );
        assert_eq!(a.update(at_ms(1), Due::Now), None);
        assert_eq!(
            a.update(at_ms(2), Due::Now),
            Some(TimerChange::Set(Duration::ZERO))
        );
    }
}
