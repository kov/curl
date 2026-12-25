//! The timer component's trace (`CURL_TRC_TIMER`): each timer armed,
//! with what is left of its wait as it is armed, and cleared, in the
//! places C arms and clears it. Each expected sequence is the C build's
//! for the same transfer; the clock stands still, so the waits are whole.

use super::*;
use crate::components::Components;

/// A handle tracing `components`.
fn tracing(components: &[u8]) -> Easy {
    let mut e = Easy::new();
    let c = Components::new().unwrap();
    c.configure(components);
    e.set_components(Some(c));
    e
}

/// The lines of the components named a run traced, the times blanked.
fn lines_of(ran: &Ran, names: &[&str]) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| names.iter().any(|n| l.starts_with(n)) || l.starts_with("upload completely"))
        .map(|l| match l.find(" added ").filter(|_| l.ends_with("us")) {
            Some(at) => format!("{} added Nus", &l[..at]),
            None => l,
        })
        .collect()
}

/// The leg's limits are armed between its start and CONNECT, and the
/// race's timer cleared as its attempt connects, before the connect time.
#[test]
fn a_leg_arms_its_limits_and_the_race_clears_its_timer() {
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing(b"timer,multi"), "/", talk, |o| {
        o.limits.connect = crate::time::TimeLimit::from_millis(3000);
    });
    assert_eq!(ran.result, Ok(()));
    let lines = lines_of(&ran, &["[TIMER]", "[MULTI]"]);
    let at = lines
        .iter()
        .position(|l| l.ends_with("[PGRS-STARTSINGLE] set"))
        .unwrap();
    assert_eq!(
        lines[at..at + 4],
        [
            "[MULTI] [SETUP] [PGRS-STARTSINGLE] set",
            "[TIMER] [TIMEOUT] set for 10000000us",
            "[TIMER] [CONNECTTIMEOUT] set for 3000000us",
            "[MULTI] [SETUP] -> [CONNECT], err=0",
        ]
    );
    let at = lines
        .iter()
        .position(|l| l.starts_with("[TIMER] [HAPPY_EYEBALLS]"))
        .unwrap();
    assert_eq!(
        lines[at..at + 2],
        [
            "[TIMER] [HAPPY_EYEBALLS] cleared",
            "[MULTI] [CONNECTING] [PGRS-CONNECT] added Nus",
        ]
    );
    // The wait before the connect is looked at again names each timer
    // armed, the first to fire first, and the one the multi waits for.
    let timers: Vec<_> = lines.iter().filter(|l| l.starts_with("[TIMER]")).collect();
    assert_eq!(
        timers,
        [
            "[TIMER] [TIMEOUT] set for 10000000us",
            "[TIMER] [CONNECTTIMEOUT] set for 3000000us",
            "[TIMER] [CONNECTTIMEOUT] expires in 3000000us",
            "[TIMER] [TIMEOUT] expires in 10000000us",
            "[TIMER] [CONNECTTIMEOUT] gives multi timeout in 3000ms",
            "[TIMER] [HAPPY_EYEBALLS] cleared",
        ]
    );
}

/// A body announced with `Expect: 100-continue` arms the wait once the
/// head has gone; the 100 clears it, and the body's end clears it again
/// (`cr_exp100_done`), after the time the request ended.
#[test]
fn the_wait_for_a_100_is_armed_and_cleared_as_c_does() {
    let continued = [&b"HTTP/1.1 100 Continue\r\n\r\n"[..], OK_EMPTY].concat();
    // The 100 comes after the first read looks for it, as from C's test
    // server.
    let (mut m, talk, _) = server(&[&continued], false);
    let talk = talk.late_replies();
    let ran = get_with(&mut m, tracing(b"timer,multi"), "/p", talk, |o| {
        o.method = Method::Post;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"a=b".to_vec()).unwrap(),
        );
        o.http.headers = UserHeaders::new([&b"Expect: 100-continue"[..]]).unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let lines = lines_of(&ran, &["[TIMER] [100", "[MULTI] [PERFORMING] [PGRS-POS"]);
    assert_eq!(
        lines,
        [
            "[TIMER] [100_TIMEOUT] set for 1000000us",
            "[TIMER] [100_TIMEOUT] expires in 1000000us",
            "[TIMER] [100_TIMEOUT] gives multi timeout in 1000ms",
            "[TIMER] [100_TIMEOUT] cleared",
            "[MULTI] [PERFORMING] [PGRS-POSTRANSFER] added Nus",
            "[TIMER] [100_TIMEOUT] cleared",
            "upload completely sent off: 3 bytes",
        ]
    );
}

/// Without a 100, the wait runs out: cleared before it is said.
#[test]
fn a_wait_for_a_100_that_runs_out_is_cleared() {
    let (mut m, talk, clock) = server(&[OK_EMPTY], false);
    let start = clock.now();
    let ran = get_with(&mut m, tracing(b"timer"), "/p", talk, |o| {
        o.method = Method::Post;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"a=b".to_vec()).unwrap(),
        );
        o.http.headers = UserHeaders::new([&b"Expect: 100-continue"[..]]).unwrap();
        o.http.continue_wait = crate::options::ContinueWait::clamped(300);
    });
    assert_eq!(ran.result, Ok(()));
    assert_eq!(clock.now().since(start), Duration::from_millis(300));
    let text: Vec<_> = ran
        .seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .collect();
    let at = text
        .iter()
        .position(|l| l == "[TIMER] [100_TIMEOUT] set for 300000us")
        .unwrap();
    // The wait is the one the multi waits for.
    assert_eq!(
        text[at + 1..at + 4],
        [
            "[TIMER] [100_TIMEOUT] gives multi timeout in 300ms",
            "[TIMER] [100_TIMEOUT] cleared",
            "Done waiting for 100-continue"
        ]
    );
}

/// The low-speed check is looked at again a second on, and a receive
/// limit's wait armed for what is left of its step, each time C arms
/// them (`Curl_speedcheck`, `mspeed_check`).
#[test]
fn the_speed_timers_are_armed_with_their_waits() {
    let (mut m, _talks, _clock) = endless_clocked(1);
    let seen = Seen::default();
    let (mut e, drops) = endless_get(|o| {
        o.flow.make_mut().unwrap().max_recv_speed = NonZeroU64::new(RECV_RATE);
        o.flow.make_mut().unwrap().low_speed = Some(crate::options::LowSpeed {
            limit: NonZeroU64::new(1).unwrap(),
            time: std::num::NonZeroU16::new(5).unwrap(),
        });
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
    });
    let c = Components::new().unwrap();
    c.configure(b"timer");
    e.set_components(Some(c));
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    until_body(&mut m, &drops);
    // The pass's four reads moved the clock 4 ms past the instant both
    // were armed from: the wait left as each is armed is that much short.
    let timers: Vec<_> = seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[TIMER]"))
        .collect();
    for want in [
        "[TIMER] [SPEEDCHECK] set for 996000us\n",
        "[TIMER] [TOOFAST] set for 996000us\n",
    ] {
        assert!(timers.iter().any(|l| l == want), "{want}: {timers:?}");
    }
    assert_eq!(m.timeout(), Some(Duration::from_millis(996)));
}

/// A receive limit's decisions are traced in the multi's state, each
/// after the state it changes to and the timer it arms: the wait, and,
/// once it is over, when the next tokens come and the way back to
/// PERFORMING (`mspeed_check`'s `[RLIMIT]` lines).
#[test]
fn a_receive_limit_s_waits_are_traced_as_c() {
    let (mut m, _talks, clock) = endless_clocked(1);
    let seen = Seen::default();
    let (mut e, drops) = endless_get(|o| {
        o.flow.make_mut().unwrap().max_recv_speed = NonZeroU64::new(RECV_RATE);
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
    });
    let c = Components::new().unwrap();
    c.configure(b"timer,multi");
    e.set_components(Some(c));
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    until_body(&mut m, &drops);
    clock.advance(m.timeout().unwrap());
    m.perform(&mut NoEvents).unwrap();
    let text: Vec<_> = seen
        .text()
        .into_iter()
        .filter(|l| l.contains("TOOFAST] set") || l.contains("RLIMIT") || l.contains("] -> ["))
        .map(|l| l.trim_end().to_owned())
        .collect();
    let at = text
        .iter()
        .position(|l| l == "[MULTI] [PERFORMING] -> [RATELIMITING], err=0")
        .unwrap_or_else(|| panic!("{text:?}"));
    // The wait is the pass's, from its start; the timer's is what is left
    // of it once the pass's four reads have moved the clock 4 ms on. The
    // state changed to is passed through at once, as C's loop does, and
    // says the wait again (the C build's tests 1610 and 3262).
    assert_eq!(
        text[at..at + 9],
        [
            "[MULTI] [PERFORMING] -> [RATELIMITING], err=0",
            "[TIMER] [TOOFAST] set for 996000us",
            "[MULTI] [RATELIMITING] [RLIMIT] waiting 1000ms",
            "[TIMER] [TOOFAST] set for 996000us",
            "[MULTI] [RATELIMITING] [RLIMIT] waiting 996ms",
            "[TIMER] [TOOFAST] set for 1000000us",
            "[MULTI] [RATELIMITING] [RLIMIT] next token update in 1000ms",
            "[MULTI] [RATELIMITING] [RLIMIT] wait over, continue",
            "[MULTI] [RATELIMITING] -> [PERFORMING], err=0",
        ],
        "{text:?}"
    );
    // A pass that was not waiting has no wait to be over.
    assert!(
        !text
            .iter()
            .any(|l| l.starts_with("[MULTI] [PERFORMING] [RLIMIT] wait over")),
        "{text:?}"
    );
}

/// Under `set`'s limits, a GET of a peer that accepts `delay` after it is
/// asked and answers with `replies`, or endlessly without them, traced:
/// for each time the transfer enters PERFORMING, the time from its first
/// pass to the start of that pass, and the first `TOOFAST` timer armed
/// from there on.
fn first_waits(
    delay: Duration,
    replies: Option<&[&[u8]]>,
    set: impl FnOnce(&mut Options),
) -> Vec<(Duration, String)> {
    let clock = ManualClock::new().unwrap();
    // Not on a whole second: C's first step once ended at the next one.
    clock.advance(Duration::from_millis(5_300));
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let talk = match replies {
        Some(replies) => Conversation::replies(replies, false),
        None => Conversation::new(UNTIL_CLOSE, false).endless(Duration::from_millis(1)),
    };
    let net = FakeNet::new(clock.clone())
        .with_peer(
            at,
            match delay {
                Duration::ZERO => Peer::Accepts,
                delay => Peer::AcceptsAfter(delay),
            },
        )
        .with_conversation(at, talk);
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let seen = Seen::default();
    let (mut e, _drops) = endless_get(|o| {
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
        set(o);
    });
    let c = Components::new().unwrap();
    c.configure(b"timer,multi");
    e.set_components(Some(c));
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let first = clock.now();
    let mut entered = Vec::new();
    m.perform(&mut NoEvents).unwrap();
    // The peer accepts once the clock has gone `delay` on.
    clock.advance(delay);
    for _ in 0..100 {
        if entered.len() == replies.map_or(1, <[_]>::len) {
            break;
        }
        let at = clock.now();
        let before = performing(&seen).len();
        m.perform(&mut NoEvents).unwrap();
        let after = performing(&seen);
        entered.extend(after[before..].iter().map(|&i| (at.since(first), i)));
    }
    let text = lines(&seen);
    entered
        .into_iter()
        .map(|(since, i)| {
            let timer = text[i..]
                .iter()
                .find(|l| l.starts_with("[TIMER] [TOOFAST] set for "))
                .unwrap_or_else(|| panic!("{text:?}"));
            (since, timer.clone())
        })
        .collect()
}

/// The trace's lines, trimmed.
fn lines(seen: &Seen) -> Vec<String> {
    seen.text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .collect()
}

/// Where the trace says the transfer enters PERFORMING from DID.
fn performing(seen: &Seen) -> Vec<usize> {
    lines(seen)
        .iter()
        .enumerate()
        .filter(|(_, l)| *l == "[MULTI] [DID] -> [PERFORMING], err=0")
        .map(|(i, _)| i)
        .collect()
}

/// The `TOOFAST` timer for `wait`, as the trace says it.
fn toofast(wait: Duration) -> String {
    format!("[TIMER] [TOOFAST] set for {}us", wait.as_micros())
}

fn recv_limit(o: &mut Options) {
    o.flow.make_mut().unwrap().max_recv_speed = NonZeroU64::new(RECV_RATE);
}

/// A limit's first step starts with the transfer, before its connection
/// is made (`Curl_pretransfer`). With nothing to wait for while
/// connecting, the first timer as the transfer enters PERFORMING is a
/// whole step, whatever the clock's fraction of a second.
#[test]
fn a_limit_s_first_step_is_a_whole_one() {
    let entered = first_waits(Duration::ZERO, None, recv_limit);
    assert_eq!(entered, [(Duration::ZERO, toofast(Duration::from_secs(1)))]);
}

/// Through a connection that takes 500 ms, the first timer is what is
/// left of the step started before it: C's is 498997us through a proxy
/// that answers `CONNECT` after 500 ms, its clock not standing still.
#[test]
fn a_limit_s_first_step_is_timed_from_before_the_connection() {
    let entered = first_waits(Duration::from_millis(500), None, recv_limit);
    let [(since, timer)] = &entered[..] else {
        panic!("{entered:?}")
    };
    assert!(*since >= Duration::from_millis(500), "{entered:?}");
    assert_eq!(*timer, toofast(Duration::from_secs(1) - *since));
}

/// Through a connection that takes longer than a step, the steps it took
/// are earned whole, and the first timer is what is left of the one it
/// ends in.
#[test]
fn a_connection_longer_than_a_step_ends_in_one() {
    let entered = first_waits(Duration::from_millis(1_500), None, recv_limit);
    let [(since, timer)] = &entered[..] else {
        panic!("{entered:?}")
    };
    assert!(*since >= Duration::from_millis(1_500), "{entered:?}");
    let into_step = since.as_micros() % 1_000_000;
    let left = Duration::from_micros(u64::try_from(1_000_000 - into_step).unwrap());
    assert_eq!(*timer, toofast(left));
}

/// The step the transfer starts holds a rate's tokens, not a burst's: under
/// a limit below the least burst, the response's head is read a rate's
/// worth at most, as C's `recv(len=1000)` under `--limit-rate 1000`.
#[test]
fn a_limit_s_first_step_holds_its_rate() {
    let (mut m, talk, _) = server(&[b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"], false);
    let ran = get_with(&mut m, tracing(b"tcp"), "/", talk, |o| {
        o.flow.make_mut().unwrap().max_recv_speed = NonZeroU64::new(1000);
    });
    assert_eq!(ran.result, Ok(()));
    let text = lines(&ran.seen);
    let first = text
        .iter()
        .find(|l| l.starts_with("[TCP] recv(len=") && !l.ends_with("-> 81, 0"))
        .unwrap_or_else(|| panic!("{text:?}"));
    assert!(first.starts_with("[TCP] recv(len=1000) "), "{text:?}");
}

/// A redirect goes on with the step the transfer started: the send limit
/// of a GET, which no body starts over, still counts from before the
/// first connection as the second request goes (C starts it in
/// `Curl_pretransfer` alone).
#[test]
fn a_redirect_goes_on_with_the_limit_s_step() {
    let send = |o: &mut Options| {
        o.flow.make_mut().unwrap().max_send_speed = NonZeroU64::new(RECV_RATE);
        o.http.follow = Follow::All;
    };
    let moved: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n";
    let done: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
    let entered = first_waits(Duration::from_millis(300), Some(&[moved, done]), send);
    let [(first, _), (second, timer)] = &entered[..] else {
        panic!("{entered:?}")
    };
    assert!(*first >= Duration::from_millis(300), "{entered:?}");
    assert_eq!(*timer, toofast(Duration::from_secs(1) - *second));
}

/// A transfer that completes with a timer still armed, its time limit's or
/// the connect timeout's, which is always armed, says the timers are
/// cleared as it enters COMPLETED, after the times it takes there
/// (`Curl_expire_clear_all`).
#[test]
fn a_timer_left_at_the_end_is_said_to_be_cleared() {
    let cleared = |total| {
        let (mut m, talk, _) = server(&[OK], false);
        let ran = get_with(&mut m, tracing(b"multi"), "/", talk, |o| {
            o.limits.total = total;
        });
        assert_eq!(ran.result, Ok(()));
        let lines = lines_of(&ran, &["[MULTI] [COMPLETED]", "[MULTI] [DONE] ->"]);
        lines
            .into_iter()
            .filter(|l| !l.contains("pollset[") && !l.contains("removed from"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        cleared(crate::time::TimeLimit::from_millis(10_000)),
        [
            "[MULTI] [DONE] -> [COMPLETED], err=0",
            "[MULTI] [COMPLETED] [TIMEOUT] all cleared",
            "[MULTI] [COMPLETED] -> [MSGSENT], err=0",
        ]
    );
    assert_eq!(
        cleared(None),
        [
            "[MULTI] [DONE] -> [COMPLETED], err=0",
            "[MULTI] [COMPLETED] [TIMEOUT] all cleared",
            "[MULTI] [COMPLETED] -> [MSGSENT], err=0",
        ]
    );
}
