//! The multi component's trace (`CURL_TRC_M`): each change of C's state,
//! the times taken, the transfer coming and going, and what `multi_done`
//! does with the connection; and the TCP component's sends and receives.
//! Each expected sequence is the C build's for the same transfer, the
//! times left out.

use super::*;
use crate::components::Components;
use crate::conn::io::Peer;
use std::num::NonZeroUsize;

/// A handle tracing the multi component.
fn tracing_multi() -> Easy {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"multi");
    e.set_components(Some(components));
    e
}

/// The multi component's lines a run traced, the times blanked; but the
/// wait's, which `wait_trace.rs` checks.
fn multi_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[MULTI] "))
        .filter(|l| !l.contains("] pollset[") && !l.contains("] multi_wait("))
        .map(|l| {
            let l = l.trim_end();
            match l.find(" added ").filter(|_| l.ends_with("us")) {
                Some(at) => format!("{} added Nus", &l[..at]),
                None => l.to_owned(),
            }
        })
        .collect()
}

fn expect(lines: &str) -> Vec<String> {
    lines
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The states a request goes through, from the transfer's coming to its
/// going, the times among them.
const WHOLE_START: &str = "[MULTI] [INIT] added to multi, mid=1, running=1, total=2
    [MULTI] [INIT] [PGRS-STARTOP] set
    [MULTI] [INIT] -> [SETUP], err=0
    [MULTI] [SETUP] [PGRS-STARTSINGLE] set
    [MULTI] [SETUP] -> [CONNECT], err=0
    [MULTI] [CONNECT] transfer credentials: -
    [MULTI] [CONNECT] [PGRS-POSTQUEUE] set
    [MULTI] [CONNECT] [CPOOL] added connection 0. The cache now contains 1 members
    [MULTI] [CONNECT] Curl_conn_setup() -> 0
    [MULTI] [CONNECT] -> [CONNECTING], err=0
    [MULTI] [CONNECTING] [PGRS-NAMELOOKUP] added Nus";

/// A transfer the application's progress handler aborts, at a pass before
/// its request, at one after and as its response ended, goes to FAILED
/// from where it was and ends there: before the request it is cut off, its
/// connection unmarked, and after it marked to close.
#[test]
fn a_transfer_aborted_at_a_progress_pass_ends_in_failed() {
    let states = [
        (1, "PROTOCONNECT", 1, 0),
        (3, "DID", 0, 1),
        (6, "FINISH", 0, 1),
    ];
    for (abort_at, state, cut, close) in states {
        let (mut m, talk, _) = server(&[OK], false);
        let aborts = AbortsAt {
            abort_at,
            ..AbortsAt::default()
        };
        let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
            o.progress =
                crate::options::Progress::Handler(Handler::progress(aborts.clone()).unwrap());
        });
        assert_eq!(ran.result, Err(ErrorKind::AbortedByCallback));
        let lines = multi_lines(&ran);
        let left = format!("[MULTI] [{state}] -> [FAILED], err=42");
        let at = lines
            .iter()
            .position(|l| *l == left)
            .unwrap_or_else(|| panic!("{state}: {lines:#?}"));
        let done = format!("[MULTI] [FAILED] multi_done: status: 42 prem: {cut} done: 0");
        let gone = format!(
            "[MULTI] [FAILED] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, \
             forbid=0, close={close}, premature=1, conn_multiplex=0"
        );
        let end = &lines[at + 1..];
        let end = &end[end.iter().position(|l| l.contains("multi_done")).unwrap()..];
        assert_eq!(
            end,
            [
                &done,
                "[MULTI] [FAILED] multi_done_locked, in use=0",
                &gone,
                "[MULTI] [FAILED] -> [COMPLETED], err=0",
                "[MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue",
                "[MULTI] [COMPLETED] [TIMEOUT] all cleared",
                "[MULTI] [COMPLETED] -> [MSGSENT], err=0",
                "[MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1",
            ],
            "{state}"
        );
    }
}

/// The passes of a redirect followed over the same connection, by the
/// state an abort at each fails in: the abort at the last pass of the first
/// request's end is let go, and the connection reused has none before
/// PROTOCONNECT. A program on the C build, aborting at each call in turn,
/// says the same.
#[test]
fn an_abort_at_each_progress_pass_of_a_redirect_ends_it_where_c_does() {
    const GO: &[u8] = b"HTTP/1.1 302 Go\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n";
    let mut ends: Vec<String> = Vec::new();
    for abort_at in 1.. {
        let (mut m, talk, _) = server(&[GO, OK], false);
        let aborts = AbortsAt {
            abort_at,
            ..AbortsAt::default()
        };
        let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
            o.http.follow = Follow::All;
            o.progress =
                crate::options::Progress::Handler(Handler::progress(aborts.clone()).unwrap());
        });
        if aborts.calls.get() < abort_at {
            assert_eq!(ran.result, Ok(()));
            break;
        }
        let end = if ran.result.is_ok() {
            "goes on".to_owned()
        } else {
            let lines = multi_lines(&ran);
            // The last, as the transfer is done, ends it where it is.
            lines
                .iter()
                .find_map(|l| l.strip_suffix(" -> [FAILED], err=42"))
                .unwrap_or("done")
                .replace("[MULTI] ", "")
        };
        if ends.last() != Some(&end) {
            ends.push(end);
        }
    }
    assert_eq!(
        ends,
        [
            "[PROTOCONNECT]",
            "[DO]",
            "[DID]",
            "[PERFORMING]",
            "[FINISH]",
            "[FOLLOW]",
            "goes on",
            "[PROTOCONNECT]",
            "[DO]",
            "[DID]",
            "[PERFORMING]",
            "[FINISH]",
            "[DONE]",
            "done",
        ]
    );
}

/// A request answered whole, from a new connection kept.
#[test]
fn a_request_is_traced_through_c_s_states() {
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let mut want = expect(WHOLE_START);
    want.extend(expect(
        "[MULTI] [CONNECTING] [PGRS-CONNECT] added Nus
        [MULTI] [CONNECTING] connected [CHAIN][DNS][SETUP][HAPPY-EYEBALLS][TCP]<fd=1000>
        [MULTI] [CONNECTING] reduced to [CHAIN][TCP]<fd=1000>
        [MULTI] [CONNECTING] -> [PROTOCONNECT], err=0
        [MULTI] [PROTOCONNECT] -> [DO], err=0
        [MULTI] [DO] xfer_setup: want_recv=1, want_send=1
        [MULTI] [DO] -> [DID], err=0
        [MULTI] [DID] [PGRS-PRETRANSFER] added Nus
        [MULTI] [DID] [PGRS-POSTRANSFER] added Nus
        [MULTI] [DID] -> [PERFORMING], err=0
        [MULTI] [PERFORMING] [PGRS-STARTTRANSFER] added Nus
        [MULTI] [PERFORMING] -> [FINISH], err=0
        [MULTI] [FINISH] -> [DONE], err=0
        [MULTI] [DONE] multi_done: status: 0 prem: 0 done: 0
        [MULTI] [DONE] multi_done_locked, in use=0
        [MULTI] [DONE] -> [COMPLETED], err=0
        [MULTI] [COMPLETED] [TIMEOUT] all cleared
        [MULTI] [COMPLETED] -> [MSGSENT], err=0
        [MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1",
    ));
    assert_eq!(multi_lines(&ran), want);
    // The connect under way is polled at the next call, not stepped
    // again in the one that started it: the transfer waits once in
    // CONNECTING, for its socket to write (`cf_tcp_connect`'s
    // `EINPROGRESS`).
    let said = ran.seen.text();
    let waits: Vec<_> = said
        .iter()
        .filter(|l| l.contains("[CONNECTING] multi_wait(") || l.contains("[CONNECTING] pollset["))
        .collect();
    assert_eq!(waits.len(), 2, "{waits:?}");
    assert!(waits[0].contains("pollset[fd=1000 OUT]"), "{waits:?}");
}

/// A request made with the transfer's time spent, here in the pre-request
/// handler DO tells after its own check, fails as DID's pass starts,
/// before PERFORMING, its connection closed: C's trace with an `fprereq`
/// callback sleeping past the limit.
#[test]
fn a_request_made_out_of_time_fails_as_did_starts() {
    let (mut m, talk, clock) = server(&[OK], false);
    let mut slow = Slow::new(&clock);
    slow.on_prereq = true;
    let slow = Arc::new(slow);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
        o.limits.total = crate::time::TimeLimit::from_millis(1000);
        let hook = Handler::prereq(slow.clone()).unwrap();
        o.sockets.make_mut().unwrap().prereq = Some(hook);
    });
    assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
    let lines = multi_lines(&ran);
    let from = lines
        .iter()
        .position(|l| l.ends_with("-> [DO], err=0"))
        .unwrap();
    assert_eq!(
        lines[from..],
        expect(&format!(
            "[MULTI] [PROTOCONNECT] -> [DO], err=0
            [MULTI] [DO] xfer_setup: want_recv=1, want_send=1
            [MULTI] [DO] -> [DID], err=0
            [MULTI] [DID] -> [FAILED], err=28
            [MULTI] [FAILED] multi_done: status: 28 prem: 1 done: 0
            [MULTI] [FAILED] multi_done_locked, in use=0
            [MULTI] [FAILED] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, forbid=0, close=1, premature=1, conn_multiplex=0
            [MULTI] [FAILED] -> [COMPLETED], err=0
            [MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue
            [MULTI] [COMPLETED] [TIMEOUT] all cleared
            [MULTI] [COMPLETED] -> [MSGSENT], err=0
            [MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1"
        ))
    );
}

/// A redirect followed is done with in PERFORMING, and the next request
/// starts from SETUP over the connection kept.
#[test]
fn a_redirect_starts_over_from_setup() {
    let moved = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 3\r\n\r\nabc";
    let (mut m, talk, _) = server(&[moved, OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
        o.http.follow = Follow::All;
    });
    assert_eq!(ran.result, Ok(()));
    let lines = multi_lines(&ran);
    let from = lines.iter().position(|l| l.contains("multi_done")).unwrap();
    assert_eq!(
        lines[from..],
        expect(
            "[MULTI] [FOLLOW] multi_done: status: 0 prem: 0 done: 0
            [MULTI] [FOLLOW] multi_done_locked, in use=0
            [MULTI] [FOLLOW] [PGRS-REDIRECT] set
            [MULTI] [FOLLOW] -> [SETUP], err=0
            [MULTI] [SETUP] [PGRS-STARTSINGLE] set
            [MULTI] [SETUP] -> [CONNECT], err=0
            [MULTI] [CONNECT] transfer credentials: -
            [MULTI] [CONNECT] [PGRS-POSTQUEUE] set
            [MULTI] [CONNECT] -> [CONNECTING], err=0
            [MULTI] [CONNECTING] -> [PROTOCONNECT], err=0
            [MULTI] [PROTOCONNECT] -> [DO], err=0
            [MULTI] [DO] xfer_setup: want_recv=1, want_send=1
            [MULTI] [DO] -> [DID], err=0
            [MULTI] [DID] [PGRS-PRETRANSFER] added Nus
            [MULTI] [DID] [PGRS-POSTRANSFER] added Nus
            [MULTI] [DID] -> [PERFORMING], err=0
            [MULTI] [PERFORMING] [PGRS-STARTTRANSFER] added Nus
            [MULTI] [PERFORMING] -> [FINISH], err=0
            [MULTI] [FINISH] -> [DONE], err=0
            [MULTI] [DONE] multi_done: status: 0 prem: 0 done: 0
            [MULTI] [DONE] multi_done_locked, in use=0
            [MULTI] [DONE] -> [COMPLETED], err=0
            [MULTI] [COMPLETED] [TIMEOUT] all cleared
            [MULTI] [COMPLETED] -> [MSGSENT], err=0
            [MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1"
        )[..]
    );
}

/// Digest's state starting over is said as the request that finds it kept
/// for another origin is made; with no challenge kept, as the first
/// request is made, there is none to start over, and the request
/// answering one finds it its own (`digest_flush_stale`).
#[test]
fn digest_starts_over_for_another_origin_only() {
    let talk = Conversation::replies(&[DIGEST_CHALLENGE, OK], false);
    let second = Conversation::replies(&[OK], false);
    let mut m = serving(Peer::Accepts, &[&talk, &second]);
    let digest = |o: &mut Options| {
        *o.login.make_mut().unwrap() = crate::options::Login::from_pair(b"u:p").unwrap();
        o.http.auth = crate::options::HttpAuth(AuthMethods::DIGEST);
    };
    let ran = get_with(&mut m, tracing_multi(), "/", talk, digest);
    assert_eq!(ran.result, Ok(()));
    let said = |ran: &Ran| -> Vec<_> {
        multi_lines(ran)
            .into_iter()
            .filter(|l| l.contains("http_digest"))
            .collect()
    };
    assert_eq!(said(&ran), Vec::<String>::new());
    let ran = get_with(&mut m, ran.easy, "/", second, |o| {
        digest(o);
        let entry = format!("other.example:{PORT}:127.0.0.1");
        o.resolve.set([entry.as_bytes()]).unwrap();
        o.set_url(Some(format!("http://other.example:{PORT}/").as_bytes()))
            .unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        said(&ran),
        [format!(
            "[MULTI] [DO] http_digest, reset on peer change to other.example:{PORT}"
        )]
    );
}

/// A redirect away from an origin lets go of the Digest challenge it
/// gave, so the request to the next, with credentials of its own, has none
/// to start over (`Curl_http_follow`'s `Curl_http_auth_cleanup_digest_one`),
/// as the C build's test 1966 says nothing of one.
#[test]
fn a_redirect_elsewhere_lets_go_of_the_digest_challenge() {
    let away = format!(
        "HTTP/1.1 302 Go\r\nLocation: http://other.example:{PORT}/\r\nContent-Length: 0\r\n\r\n"
    );
    let talk = Conversation::replies(&[DIGEST_CHALLENGE, away.as_bytes()], false);
    let second = Conversation::replies(&[OK], false);
    let mut m = serving(Peer::Accepts, &[&talk, &second]);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
        *o.login.make_mut().unwrap() = crate::options::Login::from_pair(b"u:p").unwrap();
        o.http.auth = crate::options::HttpAuth(AuthMethods::DIGEST);
        o.http.follow = Follow::All;
        o.http.unrestricted_auth = true;
        let entry = format!("other.example:{PORT}:127.0.0.1");
        o.resolve.set([entry.as_bytes()]).unwrap();
    });
    assert_eq!(ran.result, Ok(()), "{:?}", ran.seen.text());
    // The challenge answered counts as one, too.
    assert_eq!(ran.easy.report().redirects(), 2);
    let said = |ran: &Ran| multi_lines(ran).iter().any(|l| l.contains("http_digest"));
    assert!(!said(&ran), "{:?}", multi_lines(&ran));
    let uses = ran.seen.text();
    let uses = uses
        .iter()
        .filter(|l| l.starts_with("Server auth using Digest"));
    assert_eq!(uses.count(), 3);
}

/// A forwarding proxy's authentication is made and said before the
/// origin's is made (`Curl_http_output_auth`): the C build's tests 168
/// and 335.
#[test]
fn a_proxy_s_authentication_is_said_before_the_origin_s_is_made() {
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
        tunneled_digest(o);
        o.proxy.make_mut().unwrap().tunnel = false;
        o.set_url(Some(b"http://u:p@origin.example/")).unwrap();
        o.http.auth = crate::options::HttpAuth(AuthMethods::DIGEST);
    });
    assert_eq!(ran.result, Ok(()));
    let said: Vec<_> = ran
        .seen
        .text()
        .into_iter()
        .filter(|l| l.contains("auth using"))
        .collect();
    assert_eq!(
        said,
        [
            "Proxy auth using Digest with user 'u'\n".to_owned(),
            "Server auth using Digest with user 'u'\n".to_owned(),
        ]
    );
}

/// An FTP URL handed to an HTTP proxy is set up as the HTTP request it
/// goes as: FTP's own setup is not said, and its credentials are looked
/// for once. The C build's tests 208 and 299.
#[test]
fn an_ftp_url_forwarded_is_set_up_as_http() {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"multi,ftp");
    e.set_components(Some(components));
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, e, "/", talk, |o| {
        o.set_url(Some(b"ftp://u:p@origin.example/a")).unwrap();
        o.set_proxy_url(Some(format!("127.0.0.1:{PORT}").into_bytes()))
            .unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let text = ran.seen.text();
    let said = |what: &str| text.iter().filter(|l| l.contains(what)).count();
    assert_eq!(said("[FTP]"), 0, "{text:#?}");
    assert_eq!(said("transfer credentials"), 1, "{text:#?}");
}

/// A refused connect is done with in FAILED, its connection
/// terminated, and none of the request's times taken as it completes:
/// it never got to make its request (test 1698).
#[test]
fn a_refused_connect_is_done_with_in_failed() {
    let mut m = serving(Peer::Refuses, &[]);
    let ran = get_with(
        &mut m,
        tracing_multi(),
        "/",
        Conversation::replies(&[], false),
        |_| {},
    );
    assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
    let mut want = expect(WHOLE_START);
    want.extend(expect(&format!(
        "[MULTI] [CONNECTING] Curl_multi_will_close fd=1000
        [MULTI] [CONNECTING] failed to connect [CHAIN][!DNS][!SETUP][!HAPPY-EYEBALLS]
        [MULTI] [CONNECTING] connect failed -> 7
        [MULTI] [CONNECTING] -> [FAILED], err=7
        [MULTI] [FAILED] multi_done: status: 7 prem: 1 done: 0
        [MULTI] [FAILED] multi_done_locked, in use=0
        [MULTI] [FAILED] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, forbid=0, close=0, premature=1, conn_multiplex=0
        [MULTI] [FAILED] -> [COMPLETED], err=0
        [MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue
        [MULTI] [COMPLETED] [TIMEOUT] all cleared
        [MULTI] [COMPLETED] -> [MSGSENT], err=0
        [MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1"
    )));
    assert_eq!(multi_lines(&ran), want);
}

/// A request failed past its request goes to FAILED, its connection marked
/// to close and closed gracefully: it was not cut off.
#[test]
fn a_failed_response_closes_its_connection_in_failed() {
    let missing = b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nabc";
    let (mut m, talk, _) = server(&[missing], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
        o.http.fail_on_error = true;
    });
    assert_eq!(ran.result, Err(ErrorKind::HttpReturnedError));
    let lines = multi_lines(&ran);
    let from = lines.iter().position(|l| l.contains("multi_done")).unwrap();
    assert_eq!(
        lines[from..],
        expect(&format!(
            "[MULTI] [FAILED] multi_done: status: 22 prem: 0 done: 0
            [MULTI] [FAILED] multi_done_locked, in use=0
            [MULTI] [FAILED] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, forbid=0, close=1, premature=0, conn_multiplex=0
            [MULTI] [FAILED] -> [COMPLETED], err=0
            [MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue
            [MULTI] [COMPLETED] [TIMEOUT] all cleared
            [MULTI] [COMPLETED] -> [MSGSENT], err=0
            [MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1"
        ))[..]
    );
}

/// A handle tracing the TCP component.
fn tracing_tcp() -> Easy {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"tcp");
    e.set_components(Some(components));
    e
}

/// Each send and receive on the connection is traced with what it asked
/// for and what it came to (`cf_socket_send`, `cf_socket_recv`).
#[test]
fn sends_and_receives_are_traced_as_c() {
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_tcp(), "/", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let lines: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[TCP] send(") || l.starts_with("[TCP] recv("))
        .map(|l| l.trim_end().to_owned())
        .collect();
    let request = request_of("/").len();
    let reply = OK.len();
    assert_eq!(
        lines,
        [
            format!("[TCP] send(len={request}) -> 0, {request}"),
            // The buffer's size, the library's default.
            format!("[TCP] recv(len=16384) -> 0, {reply}"),
        ]
    );
}

/// The TCP component's lines a run traced.
fn tcp_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[TCP] send"))
        .map(|l| l.trim_end().to_owned())
        .collect()
}

/// A request the socket takes in pieces is sent on from where the last
/// send stopped, each send asking for what is left of it.
#[test]
fn a_request_sent_in_pieces_asks_for_what_is_left() {
    let talk = Conversation::replies(&[OK], false).taking(NonZeroUsize::new(50).unwrap());
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_tcp(), "/", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let request = request_of("/").len();
    let want: Vec<String> = (0..request)
        .step_by(50)
        .map(|sent| {
            let left = request - sent;
            format!("[TCP] send(len={left}) -> 0, {}", left.min(50))
        })
        .collect();
    assert_eq!(tcp_lines(&ran), want);
}

/// The PROXY protocol's line, taken in pieces, is sent on from where the
/// last send stopped (`cf_haproxy_connect`).
#[test]
fn the_proxy_protocol_s_line_sent_in_pieces_asks_for_what_is_left() {
    let talk = Conversation::replies(&[OK], false).taking(NonZeroUsize::new(10).unwrap());
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, tracing_tcp(), "/", talk.clone(), |o| {
        o.proxy.make_mut().unwrap().haproxy = true;
    });
    assert_eq!(ran.result, Ok(()));
    let received = talk.received();
    let line = received.iter().position(|&b| b == b'\n').unwrap() + 1;
    let lines = tcp_lines(&ran);
    let want: Vec<String> = (0..line)
        .step_by(10)
        .map(|sent| {
            let left = line - sent;
            format!("[TCP] send(len={left}) -> 0, {}", left.min(10))
        })
        .collect();
    assert_eq!(lines[..want.len()], want);
}

/// A response that closes its connection has `multi_done` say so, though
/// the request ended well.
#[test]
fn a_response_that_closes_is_traced_as_closing() {
    let closing = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
    let (mut m, talk, _) = server(&[closing], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let want = format!(
        "[MULTI] [DONE] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, forbid=0, close=1, premature=0, conn_multiplex=0"
    );
    assert!(multi_lines(&ran).contains(&want), "{:?}", multi_lines(&ran));
}

/// Each request says, as it starts, the credentials the handle's last
/// request set out with, as C traces its `state.creds` before it takes
/// the new ones: none for the first, the application's for a redirect
/// after it. With a `.netrc` asked for, credentials the file would not
/// change are not said (`url_set_data_creds_netrc`), and an entry found
/// is said to be used.
#[test]
fn a_request_says_the_credentials_the_last_one_set_out_with() {
    let creds = |lines: &[String]| -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.contains("credentials"))
            .cloned()
            .collect()
    };
    let moved = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n";
    let (mut m, talk, _) = server(&[moved, OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
        o.http.follow = Follow::All;
        o.http.unrestricted_auth = true;
        *o.login.make_mut().unwrap() = crate::options::Login::from_pair(b"u:p").unwrap();
        o.login.make_mut().unwrap().authzid = Some(crate::options::ForOrigin::new(b"az".to_vec()));
    });
    assert_eq!(ran.result, Ok(()));
    // The application's credentials stay out of the redirect's URL: only
    // a `.netrc` file's are written into it.
    let issued = ran.seen.text();
    let issued = issued.iter().find(|l| l.contains("Issue another request"));
    assert!(
        issued.is_some_and(|l| l.contains("'http://127.0.0.1:")),
        "{issued:?}"
    );
    assert_eq!(
        creds(&multi_lines(&ran)),
        expect(
            "[MULTI] [CONNECT] transfer credentials: -
            [MULTI] [CONNECT] transfer credentials: user=u, passwd=***, sasl_authzid=az, \
             oauth_bearer=, source=2"
        )
    );

    let path = std::env::temp_dir().join(format!("curl-core-trace-netrc-{}", std::process::id()));
    std::fs::write(&path, b"machine 127.0.0.1 login nu password np\n").unwrap();
    let file = path.as_os_str().as_encoded_bytes().to_vec();
    let netrc = |o: &mut Options, login: bool| {
        o.netrc.make_mut().unwrap().mode = crate::options::NetrcMode::Optional;
        o.netrc.make_mut().unwrap().file = Some(file.clone());
        if login {
            *o.login.make_mut().unwrap() = crate::options::Login::from_pair(b"u:p").unwrap();
        }
    };
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| netrc(o, true));
    assert_eq!(ran.result, Ok(()));
    assert_eq!(creds(&multi_lines(&ran)), Vec::<String>::new());
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| netrc(o, false));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(ran.result, Ok(()));
    let scanned = format!(
        "[MULTI] [CONNECT] [NETRC] scanning '{}' for host '127.0.0.1' user ''",
        path.display()
    );
    assert_eq!(
        creds(&multi_lines(&ran)),
        [
            "[MULTI] [CONNECT] netrc: using credentials for 127.0.0.1 as nu".to_owned(),
            "[MULTI] [CONNECT] transfer credentials: -".to_owned(),
        ]
    );
    assert!(
        multi_lines(&ran).contains(&scanned),
        "{:?}",
        multi_lines(&ran)
    );
}

/// Credentials a `.netrc` file gave are the URL's for a redirect on the
/// same origin (C writes them into `state.uh`): the next request has
/// them from its URL, and a file that is optional is not read again.
#[test]
fn a_netrc_login_is_the_url_s_for_a_redirect() {
    let path = std::env::temp_dir().join(format!("curl-core-follow-netrc-{}", std::process::id()));
    std::fs::write(&path, b"machine 127.0.0.1 login nu password n@p\n").unwrap();
    let file = path.as_os_str().as_encoded_bytes().to_vec();
    let moved = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n";
    let (mut m, talk, _) = server(&[moved, OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, |o| {
        o.http.follow = Follow::All;
        o.netrc.make_mut().unwrap().mode = crate::options::NetrcMode::Optional;
        o.netrc.make_mut().unwrap().file = Some(file.clone());
    });
    std::fs::remove_file(&path).unwrap();
    assert_eq!(ran.result, Ok(()));
    let text = ran.seen.text();
    let count = |needle: &str| text.iter().filter(|l| l.contains(needle)).count();
    assert_eq!(count("[NETRC] scanning"), 1, "{text:?}");
    assert_eq!(count("transfer credentials"), 1, "{text:?}");
    assert_eq!(
        count("Issue another request to this URL: 'http://nu:n%40p@127.0.0.1:"),
        1,
        "{text:?}"
    );
    assert_eq!(
        count("Server auth using Basic with user 'nu'"),
        2,
        "{text:?}"
    );
}

/// A connection closed at once as its transfer ends is news to the
/// multi, as one closed by its set is (`Curl_cshutdn_terminate`): the
/// transfer waiting for room, let out as that one is done, says so as its
/// next step starts, in CONNECT, and says its credentials again as it
/// looks for a connection anew (`Curl_connect`). The C build says the same
/// lines in the same order (`-Z --parallel-max-host 1` of two URLs,
/// HTTP/1.0; the credentials as its test 3231 says them).
#[test]
fn a_connection_closed_at_once_is_said_by_the_next_step() {
    let reply: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let talks = [0, 1].map(|_| Conversation::replies(&[reply], true));
    let mut m = serving(Peer::Accepts, &[&talks[0], &talks[1]]);
    m.conn_limits_mut().max_host = std::num::NonZeroU32::new(1);
    let both = Seen::default();
    let ids = [0, 1].map(|_| {
        let mut e = tracing_multi();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(both.clone()).unwrap()),
            )
            .unwrap();
        m.add(Box::new(e), (), &mut NoEvents).unwrap()
    });
    for id in ids {
        let done = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(done, Ok(()));
    }
    let lines: Vec<String> = both
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| {
            l.contains("] -> [")
                || l.contains("multi changed")
                || l.contains("transfer credentials")
                || l.starts_with("shutting down")
        })
        .collect();
    assert_eq!(
        lines,
        expect(
            "[MULTI] [INIT] -> [SETUP], err=0
            [MULTI] [SETUP] -> [CONNECT], err=0
            [MULTI] [CONNECT] transfer credentials: -
            [MULTI] [CONNECT] -> [CONNECTING], err=0
            [MULTI] [INIT] -> [SETUP], err=0
            [MULTI] [SETUP] -> [CONNECT], err=0
            [MULTI] [CONNECT] transfer credentials: -
            [MULTI] [CONNECT] -> [PENDING], err=0
            [MULTI] [CONNECTING] -> [PROTOCONNECT], err=0
            [MULTI] [PENDING] -> [CONNECT], err=0
            [MULTI] [PROTOCONNECT] -> [DO], err=0
            [MULTI] [DO] -> [DID], err=0
            [MULTI] [DID] -> [PERFORMING], err=0
            [MULTI] [CONNECT] transfer credentials: -
            [MULTI] [CONNECT] -> [PENDING], err=0
            [MULTI] [PERFORMING] -> [FINISH], err=0
            [MULTI] [FINISH] -> [DONE], err=0
            shutting down connection #0
            [MULTI] [PENDING] -> [CONNECT], err=0
            [MULTI] [DONE] -> [COMPLETED], err=0
            [MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue
            [MULTI] [COMPLETED] -> [MSGSENT], err=0
            [MULTI] [CONNECT] transfer credentials: -
            [MULTI] [CONNECT] -> [CONNECTING], err=0
            [MULTI] [CONNECTING] -> [PROTOCONNECT], err=0
            [MULTI] [PROTOCONNECT] -> [DO], err=0
            [MULTI] [DO] -> [DID], err=0
            [MULTI] [DID] -> [PERFORMING], err=0
            [MULTI] [PERFORMING] -> [FINISH], err=0
            [MULTI] [FINISH] -> [DONE], err=0
            shutting down connection #1
            [MULTI] [DONE] -> [COMPLETED], err=0
            [MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue
            [MULTI] [COMPLETED] -> [MSGSENT], err=0"
        ),
        "{lines:#?}"
    );
}

/// A transfer let out of PENDING scans the `.netrc` its handle read on
/// its first pass, as C scans again the copy it keeps in the handle
/// (`store_netrc`, let go of only by `multi_done`): the file rewritten
/// while it waits, it says the login it read then; the file gone, it goes
/// on. The C build does the same (`-Z --parallel-max-host 1
/// --netrc-file`, the server rewriting or removing the file as it
/// answers the first transfer): `as u` for both, `u:p` sent, exit 0.
#[test]
fn a_transfer_let_out_of_pending_scans_the_netrc_it_read() {
    for rewrite in [true, false] {
        let path = std::env::temp_dir().join(format!(
            "curl-core-pending-kept-netrc-{rewrite}-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"machine 127.0.0.1 login u password p\n").unwrap();
        let reply: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let talks = [0, 1].map(|_| Conversation::replies(&[reply], true));
        // The first connects late, so the second waits for it.
        let late = Peer::AcceptsAfter(Duration::from_millis(5));
        let mut m = serving(late, &[&talks[0], &talks[1]]);
        m.conn_limits_mut().max_host = std::num::NonZeroU32::new(1);
        let seen = [0, 1].map(|_| Seen::default());
        let ids = seen.clone().map(|seen| {
            let mut e = tracing_multi();
            let o = e.options_mut();
            let url = format!("http://127.0.0.1:{PORT}/");
            o.set_url(Some(url.as_bytes())).unwrap();
            o.output.verbose = true;
            o.callbacks
                .rare
                .set(|r| &mut r.debug, Some(Handler::debug(seen).unwrap()))
                .unwrap();
            let netrc = o.netrc.make_mut().unwrap();
            netrc.mode = crate::options::NetrcMode::Required;
            netrc.file = Some(path.as_os_str().as_encoded_bytes().to_vec());
            m.add(Box::new(e), (), &mut NoEvents).unwrap()
        });
        m.perform(&mut NoEvents).unwrap();
        assert_eq!(m.census().pending, 1, "rewrite {rewrite}");
        match rewrite {
            true => std::fs::write(&path, b"machine 127.0.0.1 login n password q\n").unwrap(),
            false => std::fs::remove_file(&path).unwrap(),
        }
        let results = ids.map(|id| drive_to_completion(&mut m, id, &mut NoEvents).unwrap());
        if rewrite {
            std::fs::remove_file(&path).unwrap();
        }
        let said: Vec<String> = seen[1]
            .text()
            .into_iter()
            .map(|l| l.trim_end().to_owned())
            .filter(|l| l.contains("netrc"))
            .collect();
        let scan = format!(
            "[MULTI] [CONNECT] [NETRC] scanning '{}' for host '127.0.0.1' user ''",
            path.display()
        );
        let found = "[MULTI] [CONNECT] netrc: using credentials for 127.0.0.1 as u";
        // As it is added, as the first connects and as the first is done.
        let once = [scan.as_str(), found];
        assert_eq!(said, [once; 3].concat(), "rewrite {rewrite}");
        assert_eq!(results, [Ok(()), Ok(())], "rewrite {rewrite}");
        // `u:p`, for both.
        for talk in &talks {
            let sent = String::from_utf8(talk.received()).unwrap();
            assert!(
                sent.contains("\r\nAuthorization: Basic dTpw\r\n"),
                "rewrite {rewrite}: {sent}"
            );
        }
    }
}

/// A transfer let out of PENDING sends what its `.netrc` gives then: an
/// optional file absent on its first pass and there by its second is read
/// then, and its login is the request's, as C's `Curl_connect` takes what
/// it finds. The C build does the same (`-Z --parallel-max-host 1
/// --netrc-optional`, `$HOME/.netrc` written as the server answers the
/// first transfer): `as n` in the second pass, `n:q` sent for `/b`.
#[test]
fn a_transfer_let_out_of_pending_sends_the_netrc_that_came() {
    let path = std::env::temp_dir().join(format!(
        "curl-core-pending-new-netrc-{}",
        std::process::id()
    ));
    if path.exists() {
        std::fs::remove_file(&path).unwrap();
    }
    let reply: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let talks = [0, 1].map(|_| Conversation::replies(&[reply], true));
    // The first connects late, so the second waits for it.
    let late = Peer::AcceptsAfter(Duration::from_millis(5));
    let mut m = serving(late, &[&talks[0], &talks[1]]);
    m.conn_limits_mut().max_host = std::num::NonZeroU32::new(1);
    let seen = [0, 1].map(|_| Seen::default());
    let ids = seen.clone().map(|seen| {
        let mut e = tracing_multi();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.output.verbose = true;
        o.callbacks
            .rare
            .set(|r| &mut r.debug, Some(Handler::debug(seen).unwrap()))
            .unwrap();
        let netrc = o.netrc.make_mut().unwrap();
        netrc.mode = crate::options::NetrcMode::Optional;
        netrc.file = Some(path.as_os_str().as_encoded_bytes().to_vec());
        m.add(Box::new(e), (), &mut NoEvents).unwrap()
    });
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 1);
    std::fs::write(&path, b"machine 127.0.0.1 login n password q\n").unwrap();
    let results = ids.map(|id| drive_to_completion(&mut m, id, &mut NoEvents).unwrap());
    std::fs::remove_file(&path).unwrap();
    assert_eq!(results, [Ok(()), Ok(())]);
    let said: Vec<String> = seen[1]
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| l.contains("netrc"))
        .collect();
    let scan = format!(
        "[MULTI] [CONNECT] [NETRC] scanning '{}' for host '127.0.0.1' user ''",
        path.display()
    );
    // The file not there yet is said as one that could not be read, then
    // as one that gives nothing (`netrc_scan_file`, `url_set_data_creds_netrc`).
    let unread = format!(
        "[MULTI] [CONNECT] [NETRC] could not load '{}'",
        path.display()
    );
    let missing = format!(
        "Could not find host 127.0.0.1 in the {} file; using defaults",
        path.display()
    );
    let found = "[MULTI] [CONNECT] netrc: using credentials for 127.0.0.1 as n";
    // Again as the first connects, and as the first is done.
    assert_eq!(said, [&scan, &unread, &missing, &scan, found, &scan, found]);
    let first = String::from_utf8(talks[0].received()).unwrap();
    assert!(!first.contains("Authorization"), "{first}");
    // `n:q`.
    let second = String::from_utf8(talks[1].received()).unwrap();
    assert!(
        second.contains("\r\nAuthorization: Basic bjpx\r\n"),
        "{second}"
    );
}

/// Drive two transfers a host limit of one connection sends one after the
/// other, both set by `set`, the second changed by `change` as it waits:
/// what each peer of `peers` was sent, one a connection.
fn changed_while_waiting(
    peers: &[&Conversation],
    set: impl Fn(&mut Options),
    change: impl Fn(&mut Options),
) -> Vec<String> {
    let mut m = serving(Peer::AcceptsAfter(Duration::from_millis(5)), peers);
    m.conn_limits_mut().max_host = std::num::NonZeroU32::new(1);
    let ids = [0, 1].map(|_| {
        let mut e = tracing_multi();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        set(o);
        m.add(Box::new(e), (), &mut NoEvents).unwrap()
    });
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 1);
    change(m.easy_mut(ids[1]).unwrap().options_mut());
    for id in ids {
        assert_eq!(
            drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
            Ok(())
        );
    }
    let sent = peers
        .iter()
        .map(|p| String::from_utf8(p.received()).unwrap());
    sent.collect()
}

/// A transfer sends the login the application gave it as it waited for a
/// connection, `.netrc` or not, as C's `Curl_connect` reads it again: the
/// C build sends `u:new` for a `CURLOPT_USERPWD` changed under
/// `CURLMOPT_MAX_HOST_CONNECTIONS` 1.
#[test]
fn a_waiting_transfer_sends_the_login_it_was_given_meanwhile() {
    let reply: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let talks = [0, 1].map(|_| Conversation::replies(&[reply], true));
    let login = |pair: &'static [u8]| {
        move |o: &mut Options| {
            *o.login.make_mut().unwrap() = crate::options::Login::from_pair(pair).unwrap();
        }
    };
    let sent = changed_while_waiting(&[&talks[0], &talks[1]], login(b"u:old"), login(b"u:new"));
    // `u:old` and `u:new`.
    for (sent, basic) in sent.iter().zip(["dTpvbGQ=", "dTpuZXc="]) {
        let want = format!("\r\nAuthorization: Basic {basic}\r\n");
        assert!(sent.contains(&want), "{sent}");
    }
}

/// A transfer goes through the proxy the application gave it as it waited
/// for a connection, as C's `url_create_needle` reads it again: the C
/// build asks the second proxy, on a connection of its own.
#[test]
fn a_waiting_transfer_goes_through_the_proxy_it_was_given_meanwhile() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    // The first answers twice, so that one asked again says so.
    let talks = [0, 1].map(|_| Conversation::replies(&[reply, reply], false));
    let proxy = format!("http://127.0.0.1:{PORT}");
    let sent = changed_while_waiting(
        &[&talks[0], &talks[1]],
        |_| {},
        |o| o.set_proxy_url(Some(proxy.clone().into_bytes())).unwrap(),
    );
    assert!(sent[0].starts_with("GET / HTTP/1.1\r\n"), "{sent:?}");
    let whole = format!("GET http://127.0.0.1:{PORT}/ HTTP/1.1\r\n");
    assert!(sent[1].starts_with(&whole), "{sent:?}");
}

/// The `.netrc` a request read is let go of as it ends (`multi_done`'s
/// `Curl_netrc_cleanup`): the handle's next request reads the file again,
/// and finds what it holds now.
#[test]
fn a_handle_s_next_request_reads_its_netrc_again() {
    let path = std::env::temp_dir().join(format!("curl-core-next-netrc-{}", std::process::id()));
    let file = path.as_os_str().as_encoded_bytes().to_vec();
    let netrc = |o: &mut Options| {
        let netrc = o.netrc.make_mut().unwrap();
        netrc.mode = crate::options::NetrcMode::Required;
        netrc.file = Some(file.clone());
    };
    let found = |ran: &Ran| -> Vec<String> {
        multi_lines(ran)
            .into_iter()
            .filter(|l| l.contains("netrc: using"))
            .collect()
    };
    std::fs::write(&path, b"machine 127.0.0.1 login u password p\n").unwrap();
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, netrc);
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        found(&ran),
        ["[MULTI] [CONNECT] netrc: using credentials for 127.0.0.1 as u"]
    );
    assert!(ran.easy.netrc.is_clear(), "its secrets go with the request");
    std::fs::write(&path, b"machine 127.0.0.1 login n password q\n").unwrap();
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, ran.easy, "/", talk, netrc);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        found(&ran),
        ["[MULTI] [CONNECT] netrc: using credentials for 127.0.0.1 as n"]
    );
    // `n:q`.
    let sent = String::from_utf8(ran.request).unwrap();
    assert!(sent.contains("\r\nAuthorization: Basic bjpx\r\n"), "{sent}");
}

/// A transfer refused before it has a connection has read the `.netrc`
/// all the same: the handle's next transfer reads the file again, and
/// does not send what it held then (test 1994).
#[test]
fn a_transfer_after_a_refused_one_reads_its_netrc_again() {
    use crate::options::Protocols;
    let path = std::env::temp_dir().join(format!("curl-core-late-netrc-{}", std::process::id()));
    let file = path.as_os_str().as_encoded_bytes().to_vec();
    let with = |allowed: Protocols| {
        let file = file.clone();
        move |o: &mut Options| {
            let netrc = o.netrc.make_mut().unwrap();
            netrc.mode = crate::options::NetrcMode::Required;
            netrc.file = Some(file);
            o.schemes.make_mut().unwrap().allowed = allowed;
        }
    };
    std::fs::write(&path, b"default login user password old\n").unwrap();
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_multi(), "/", talk, with(Protocols::NONE));
    assert_eq!(ran.result, Err(ErrorKind::UnsupportedProtocol));
    assert!(ran.easy.netrc.is_clear(), "its secrets go with it");
    std::fs::write(&path, b"default login user password new\n").unwrap();
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, ran.easy, "/", talk, with(Protocols::ALL));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(ran.result, Ok(()));
    // `user:new`.
    let sent = String::from_utf8(ran.request).unwrap();
    assert!(
        sent.contains("\r\nAuthorization: Basic dXNlcjpuZXc=\r\n"),
        "{sent}"
    );
}

/// A transfer taken out while it waits for a connection to come free has
/// read its `.netrc` too, and ends with none: the handle's next reads the
/// file as it is then (`Curl_pretransfer`'s `Curl_netrc_cleanup`).
#[test]
fn a_transfer_taken_out_of_pending_reads_its_netrc_again() {
    let path = std::env::temp_dir().join(format!("curl-core-taken-netrc-{}", std::process::id()));
    std::fs::write(&path, b"machine 127.0.0.1 login u password p\n").unwrap();
    let reply: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let talks = [0, 1].map(|_| Conversation::replies(&[reply], true));
    // The first connects late, so the second waits for it.
    let late = Peer::AcceptsAfter(Duration::from_millis(5));
    let mut m = serving(late, &[&talks[0], &talks[1]]);
    m.conn_limits_mut().max_host = std::num::NonZeroU32::new(1);
    let [first, second] = [0, 1].map(|_| {
        let mut e = Easy::new();
        let o = e.options_mut();
        let url = format!("http://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        let netrc = o.netrc.make_mut().unwrap();
        netrc.mode = crate::options::NetrcMode::Required;
        netrc.file = Some(path.as_os_str().as_encoded_bytes().to_vec());
        m.add(Box::new(e), (), &mut NoEvents).unwrap()
    });
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 1);
    let taken = m.remove(second, &mut NoEvents).unwrap().easy;
    std::fs::write(&path, b"machine 127.0.0.1 login n password q\n").unwrap();
    let ran = drive_to_completion(&mut m, first, &mut NoEvents).unwrap();
    assert_eq!(ran, Ok(()));
    let again = m.add(taken, (), &mut NoEvents).unwrap();
    let ran = drive_to_completion(&mut m, again, &mut NoEvents).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(ran, Ok(()));
    // `n:q`.
    let sent = String::from_utf8(talks[1].received()).unwrap();
    assert!(sent.contains("\r\nAuthorization: Basic bjpx\r\n"), "{sent}");
}

/// A body whose read callback aborts at once.
struct AbortsRead;

impl crate::handler::ReadHandler for AbortsRead {
    fn read(&self, _: &mut crate::multi::TransferCx<'_>, _: &mut [u8]) -> crate::handler::Read {
        crate::handler::Read::Abort
    }
}

/// A host that takes notifications, and does nothing with them.
struct TakesNotifications;

impl crate::multi::MultiEvents<crate::multi::NoHost> for TakesNotifications {
    fn on_notify(&mut self) -> Option<&mut dyn crate::multi::OnNotify<crate::multi::NoHost>> {
        Some(self)
    }
}

impl crate::multi::OnNotify<crate::multi::NoHost> for TakesNotifications {
    fn notify(
        &mut self,
        _: &mut crate::multi::NotifyCx<'_, crate::multi::NoHost>,
        _: crate::multi::Notification,
    ) {
    }
}

/// A request that fails as it is made, in DO, gets the times a jump to
/// the end skipped, traced in FAILED (`mstate_process_failed`); with
/// EASY_DONE asked for, it is said done once it has completed.
#[test]
fn a_request_failing_in_do_gets_the_times_it_skipped() {
    for notified in [false, true] {
        let mut m = serving(Peer::Accepts, &[]);
        m.set_notify(crate::multi::NotifyKind::EasyDone, notified);
        let ran = get_told(
            &mut m,
            tracing_multi(),
            "/",
            Conversation::replies(&[], false),
            |o| {
                o.method = Method::Post;
                o.upload = crate::options::UploadSource::Read {
                    handler: Handler::read(AbortsRead).unwrap(),
                    rewind: None,
                    size: Some(3),
                };
            },
            None,
            &mut TakesNotifications,
        );
        assert_eq!(ran.result, Err(ErrorKind::AbortedByCallback));
        let lines = multi_lines(&ran);
        let from = lines
            .iter()
            .position(|l| l == "[MULTI] [DO] -> [FAILED], err=42")
            .expect("failed in DO");
        let gone = format!(
            "[MULTI] [FAILED] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, \
             forbid=0, close=1, premature=1, conn_multiplex=0"
        );
        let mut expected = vec![
            "[MULTI] [DO] -> [FAILED], err=42",
            "[MULTI] [FAILED] [PGRS-PRETRANSFER] added Nus",
            "[MULTI] [FAILED] [PGRS-POSTRANSFER] added Nus",
            "[MULTI] [FAILED] [PGRS-STARTTRANSFER] added Nus",
            "[MULTI] [FAILED] multi_done: status: 42 prem: 0 done: 0",
            "[MULTI] [FAILED] multi_done_locked, in use=0",
            &gone,
            "[MULTI] [FAILED] -> [COMPLETED], err=0",
            "[MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue",
            "[MULTI] [COMPLETED] [TIMEOUT] all cleared",
            "[MULTI] [COMPLETED] -> [MSGSENT], err=0",
            "[MULTI] [COMPLETED] removed from multi, mid=1, running=0, total=1",
        ];
        if notified {
            expected.insert(10, "[MULTI] [COMPLETED] [NTFY] add 1 for xfer 1");
        }
        assert_eq!(lines[from..], expected);
    }
}
