//! The lines only C's debug build traces under plain verbose
//! (`DEBUGF(infof(...))` in `transfer.c`, `request.c` and `http.c`), each
//! where that build traces it, among the socket's sends and receives.
//! The sequences are the C debug build's for the same requests.

use super::*;
use crate::components::Components;

/// A handle tracing the socket.
fn tracing_tcp() -> Easy {
    let mut e = Easy::new();
    let c = Components::new().unwrap();
    c.configure(b"tcp");
    e.set_components(Some(c));
    e
}

/// The debug build's lines and the socket's sends and receives, with the
/// failures said, in order.
fn lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .of("text")
        .into_iter()
        .filter(|l| {
            crate::trace::debug_only(l)
                || l.starts_with(b"[TCP] send(")
                || l.starts_with(b"[TCP] recv(")
                || l.starts_with(b"Send failure")
                || l.starts_with(b"Failure writing")
        })
        .map(|l| String::from_utf8(l).unwrap().trim_end().to_owned())
        .collect()
}

/// Whether `want` comes in `lines` in order, other lines between.
fn in_order(lines: &[String], want: &[&str]) -> bool {
    let mut at = lines.iter();
    want.iter().all(|w| at.any(|l| l == w))
}

/// A request without a body goes in one send, its last: said before the
/// send, which is said after the socket's trace (`xfer_send`,
/// `Curl_xfer_send`).
#[test]
fn a_get_is_said_as_its_last_send() {
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_tcp(), "/a", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let n = ran.request.len();
    assert_eq!(
        lines(&ran)[..3],
        [
            format!("sending last upload chunk of {n} bytes"),
            format!("[TCP] send(len={n}) -> 0, {n}"),
            format!("Curl_xfer_send(len={n}, eos=1) -> 0, {n}"),
        ]
    );
}

/// A handle tracing the socket and the reads of the request's body.
fn tracing_tcp_read() -> Easy {
    let mut e = Easy::new();
    let c = Components::new().unwrap();
    c.configure(b"tcp,read");
    e.set_components(Some(c));
    e
}

/// `lines`, with the body's reads and what is said of the request's end.
fn send_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .of("text")
        .into_iter()
        .filter(|l| {
            crate::trace::debug_only(l)
                || l.starts_with(b"[TCP] send(")
                || l.starts_with(b"[TCP] recv(")
                || l.starts_with(b"[READ] client_read(")
                || l.starts_with(b"Request completely")
                || l.starts_with(b"we are done reading")
                || l.starts_with(b"abort upload")
        })
        .map(|l| String::from_utf8(l).unwrap().trim_end().to_owned())
        .collect()
}

/// The lengths of the head's pieces handed to the debug callback.
fn head_pieces(ran: &Ran) -> Vec<usize> {
    ran.seen.of("out").iter().map(Vec::len).collect()
}

/// A head longer than the buffer goes in pieces the buffer's size, none
/// of them the request's last; the end of no body is read only in the
/// pass after, which sends it with none of the request's bytes
/// (`Curl_req_send`'s buffered send, `req_send_buffer_flush` a chunk at a
/// time, `Curl_req_send_more`, `req_flush`). The C build traces the same
/// for a GET of a 65536-byte query to a server that answers late: two
/// sends of the head, `eos=0`, the read of its null reader, the send of
/// none and "Request completely sent off".
#[test]
fn a_head_longer_than_the_buffer_goes_in_pieces() {
    let (mut m, talk, _) = server(&[OK], false);
    let talk = talk.late_replies();
    let path = format!("/data.json?{}", "x".repeat(65536));
    let ran = get_with(&mut m, tracing_tcp_read(), &path, talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let rest = ran.request.len() - 65536;
    assert_eq!(head_pieces(&ran), [65536, rest]);
    assert_eq!(
        send_lines(&ran)[..10],
        [
            "[TCP] send(len=65536) -> 0, 65536".to_owned(),
            "Curl_xfer_send(len=65536, eos=0) -> 0, 65536".to_owned(),
            format!("[TCP] send(len={rest}) -> 0, {rest}"),
            format!("Curl_xfer_send(len={rest}, eos=0) -> 0, {rest}"),
            "[TCP] recv(len=16384) -> 81, 0".to_owned(),
            "[READ] client_read(len=65536) -> 0, nread=0, eos=1".to_owned(),
            "sending last upload chunk of 0 bytes".to_owned(),
            "[TCP] send(len=0) -> 0, 0".to_owned(),
            "Curl_xfer_send(len=0, eos=1) -> 0, 0".to_owned(),
            "Request completely sent off".to_owned(),
        ]
    );
}

/// The pieces are the buffer's size as the application set it
/// (`sendbuf.chunk_size`, `CURLOPT_UPLOAD_BUFFERSIZE`).
#[test]
fn a_head_goes_in_pieces_the_size_of_the_buffer_asked_for() {
    let (mut m, talk, _) = server(&[OK], false);
    let talk = talk.late_replies();
    let path = format!("/data.json?{}", "x".repeat(40000));
    let ran = get_with(&mut m, tracing_tcp_read(), &path, talk, |o| {
        o.limits.upload_buffer = crate::options::UploadBufferSize::clamped(16_384);
    });
    assert_eq!(ran.result, Ok(()));
    let rest = ran.request.len() - 2 * 16384;
    assert_eq!(head_pieces(&ran), [16384, 16384, rest]);
    let lines = send_lines(&ran);
    let want = [
        "Curl_xfer_send(len=16384, eos=0) -> 0, 16384".to_owned(),
        "Curl_xfer_send(len=16384, eos=0) -> 0, 16384".to_owned(),
        format!("Curl_xfer_send(len={rest}, eos=0) -> 0, {rest}"),
        "[READ] client_read(len=16384) -> 0, nread=0, eos=1".to_owned(),
        "Curl_xfer_send(len=0, eos=1) -> 0, 0".to_owned(),
    ];
    let want: Vec<_> = want.iter().map(String::as_str).collect();
    assert!(in_order(&lines, &want), "{lines:?}");
}

/// A body behind a head longer than the buffer is read only once the
/// head has gone, in the next pass, and goes as the request's last send.
/// The C build traces the same for a POST of `abc` with a 65536-byte
/// query to a server that answers late: the head in two sends, `eos=0`,
/// then `client_read(len=65536) -> 0, nread=3, eos=1` and the body's
/// three bytes with `eos=1`.
#[test]
fn a_body_behind_a_long_head_is_read_once_the_head_went() {
    let (mut m, talk, _) = server(&[OK], false);
    let talk = talk.late_replies();
    let path = format!("/data.json?{}", "x".repeat(65536));
    let ran = get_with(&mut m, tracing_tcp_read(), &path, talk, |o| {
        o.method = Method::Post;
        o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(b"abc".to_vec()).unwrap());
    });
    assert_eq!(ran.result, Ok(()));
    let rest = ran.request.len() - 65536 - 3;
    let lines = send_lines(&ran);
    let from = lines
        .iter()
        .position(|l| l.starts_with("[TCP] send("))
        .unwrap();
    let want: Vec<String> = [
        "[TCP] send(len=65536) -> 0, 65536".to_owned(),
        "Curl_xfer_send(len=65536, eos=0) -> 0, 65536".to_owned(),
        format!("[TCP] send(len={rest}) -> 0, {rest}"),
        format!("Curl_xfer_send(len={rest}, eos=0) -> 0, {rest}"),
        "[TCP] recv(len=16384) -> 81, 0".to_owned(),
        "[READ] client_read(len=65536) -> 0, nread=3, eos=1".to_owned(),
        "sending last upload chunk of 3 bytes".to_owned(),
        "[TCP] send(len=3) -> 0, 3".to_owned(),
        "Curl_xfer_send(len=3, eos=1) -> 0, 3".to_owned(),
    ]
    .into();
    assert_eq!(lines[from..from + want.len()], want, "{lines:#?}");
}

/// A response that comes before the end of no body was read, on a
/// connection that closes, stops the request's sending there: C's build
/// traces this for pytest's `test_02_36_looong_urls[65536-http/1.1]`,
/// its server answering 414 at once.
#[test]
fn a_response_before_the_end_of_a_long_head_aborts_its_sending() {
    let reply: &[u8] = b"HTTP/1.1 414 Request-URI Too Long\r\nContent-Length: 0\r\n\
                         Connection: close\r\n\r\n";
    let (mut m, talk, _) = server(&[reply], true);
    let path = format!("/data.json?{}", "x".repeat(65536));
    let ran = get_with(&mut m, tracing_tcp_read(), &path, talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let lines = send_lines(&ran);
    assert!(
        in_order(
            &lines,
            &[
                "Curl_xfer_send(len=65536, eos=0) -> 0, 65536",
                "we are done reading and this is set to close, stop send",
                "abort upload",
            ]
        ),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("sending last upload chunk")),
        "{lines:?}"
    );
}

/// A body announced with `Expect: 100-continue` is asked for behind the
/// head, again as the wait starts, and passed through once the 100 has
/// come; its last send is the body's (`cr_exp100_read`).
#[test]
fn a_body_held_for_a_100_is_said_at_each_read() {
    let continued = [&b"HTTP/1.1 100 Continue\r\n\r\n"[..], OK_EMPTY].concat();
    let (mut m, talk, _) = server(&[&continued], false);
    let talk = talk.late_replies();
    let ran = get_with(&mut m, tracing_tcp(), "/p", talk, |o| {
        o.method = Method::Post;
        o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(b"a=b".to_vec()).unwrap());
        o.http.headers = UserHeaders::new([&b"Expect: 100-continue"[..]]).unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let head = ran.request.len() - 3;
    let lines = lines(&ran);
    let want = [
        "cr_exp100_read, request not full sent yet".to_owned(),
        format!("[TCP] send(len={head}) -> 0, {head}"),
        format!("Curl_xfer_send(len={head}, eos=0) -> 0, {head}"),
        "cr_exp100_read, start AWAITING_CONTINUE, timeout 1000ms".to_owned(),
        "cr_exp100_read, pass through".to_owned(),
        "sending last upload chunk of 3 bytes".to_owned(),
        "[TCP] send(len=3) -> 0, 3".to_owned(),
        "Curl_xfer_send(len=3, eos=1) -> 0, 3".to_owned(),
    ];
    let want: Vec<_> = want.iter().map(String::as_str).collect();
    assert!(in_order(&lines, &want), "{lines:?}");
}

/// A pass while the wait for a 100 runs asks for the body again, and is
/// told the wait has not run out: here the low-speed check's, a second
/// into a wait of three (`cr_exp100_read`'s `AWAITING_CONTINUE`).
#[test]
fn a_pass_during_the_wait_for_a_100_is_said() {
    let (mut m, talk, clock) = server(&[OK_EMPTY], false);
    let start = clock.now();
    let ran = get_with(&mut m, tracing_tcp(), "/p", talk, |o| {
        o.method = Method::Post;
        o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(b"a=b".to_vec()).unwrap());
        o.http.headers = UserHeaders::new([&b"Expect: 100-continue"[..]]).unwrap();
        o.http.continue_wait = crate::options::ContinueWait::clamped(3000);
        o.flow.make_mut().unwrap().low_speed = Some(crate::options::LowSpeed {
            limit: NonZeroU64::new(1).unwrap(),
            time: std::num::NonZeroU16::new(10).unwrap(),
        });
    });
    assert_eq!(ran.result, Ok(()));
    assert_eq!(clock.now().since(start), Duration::from_secs(3));
    let lines = lines(&ran);
    let want = [
        "cr_exp100_read, start AWAITING_CONTINUE, timeout 3000ms",
        "cr_exp100_read, AWAITING_CONTINUE, not expired",
        "cr_exp100_read, AWAITING_CONTINUE, not expired",
        "cr_exp100_read, pass through",
    ];
    assert!(in_order(&lines, &want), "{lines:?}");
}

/// The connection's end is said after its receive, and the body's end
/// is then traced as body of no bytes (`xfer_recv_resp`).
#[test]
fn the_connection_s_end_is_said_as_reading_is_done() {
    let (mut m, talk, _) = server(&[UNTIL_CLOSE], true);
    let ran = get_with(&mut m, tracing_tcp(), "/a", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let lines = lines(&ran);
    let at = lines
        .iter()
        .position(|l| l == "sendrecv_dl: we are done")
        .unwrap();
    assert_eq!(lines[at - 1], "[TCP] recv(len=16384) -> 0, 0");
    let after: Vec<_> = ran
        .seen
        .0
        .lock()
        .unwrap()
        .iter()
        .skip_while(|(_, l)| !l.starts_with(b"sendrecv_dl: we are done"))
        .skip(1)
        .take(1)
        .map(|(what, l)| (*what, l.len()))
        .collect();
    assert_eq!(after, [("data", 0)]);
}

/// A write the application refuses fails the reads, and then the pass
/// (`sendrecv_dl`, `Curl_sendrecv`).
#[test]
fn a_refused_write_fails_the_reads_and_the_pass() {
    struct Refuses;
    impl WriteHandler for Refuses {
        fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
            Write::Fail
        }
    }
    let (mut m, talk, _) = server(&[OK], false);
    let ran = get_with(&mut m, tracing_tcp(), "/a", talk, |o| {
        o.callbacks.write = Some(Handler::write(Refuses).unwrap());
    });
    assert_eq!(ran.result, Err(ErrorKind::WriteError));
    let lines = lines(&ran);
    assert_eq!(
        lines[lines.len() - 2..],
        ["sendrecv_dl() -> 23", "Curl_sendrecv() -> 23"],
        "{:?}",
        ran.seen.text()
    );
}

/// A response cut short in its head fails the pass, not the reads:
/// `Curl_sendrecv` finds it after them.
#[test]
fn a_head_cut_short_fails_the_pass_alone() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nFunny-head: swsclose\r\n";
    let ran = run("/", reply, true, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::PartialFile));
    let said: Vec<_> = ran
        .seen
        .of("text")
        .into_iter()
        .filter(|l| crate::trace::debug_only(l))
        .map(|l| String::from_utf8(l).unwrap())
        .collect();
    assert!(
        said.contains(&"Curl_sendrecv() -> 18\n".to_owned()),
        "{said:?}"
    );
    assert!(
        !said.iter().any(|l| l.starts_with("sendrecv_dl()")),
        "{said:?}"
    );
}

/// A body's send that fails is said after the failure and the socket's
/// trace, and fails the pass (`cf_socket_send`, `Curl_xfer_send`,
/// `Curl_sendrecv`).
#[test]
fn a_failed_send_is_said_after_its_failure() {
    let (mut m, talk, _) = server(&[OK], false);
    let talk = talk.breaking_after(1);
    let ran = get_with(&mut m, tracing_tcp(), "/p", talk, |o| {
        o.method = Method::Post;
        o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap());
    });
    assert_eq!(ran.result, Err(ErrorKind::SendError));
    let lines = lines(&ran);
    let at = lines
        .iter()
        .position(|l| l.starts_with("Send failure"))
        .unwrap();
    let len = lines[at + 1]
        .strip_prefix("[TCP] send(len=")
        .and_then(|l| l.strip_suffix(") -> 55, 0"))
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert_eq!(
        lines[at + 2..],
        [
            format!("Curl_xfer_send(len={len}, eos=0) -> 55, 0"),
            "Curl_sendrecv() -> 55".to_owned(),
        ]
    );
}

/// A send that would block leaves what is buffered to the next pass, its
/// AGAIN said as C's debug build says it before taking it for nothing
/// sent, and the flush's AGAIN returned unsaid (`Curl_xfer_try_send`,
/// `req_flush`, upstream eda23d0405).
#[test]
fn a_blocked_send_leaves_the_rest_buffered() {
    let (mut m, talk, _) = server(&[OK], false);
    let talk = talk.stalling_sends(1);
    let ran = get_with(&mut m, tracing_tcp(), "/p", talk, |o| {
        o.method = Method::Post;
        o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(b"a=b".to_vec()).unwrap());
    });
    assert_eq!(ran.result, Ok(()));
    let n = ran.request.len();
    let lines = lines(&ran);
    // The next pass reads first, then sends what is left.
    assert_eq!(
        lines[..5],
        [
            format!("sending last upload chunk of {n} bytes"),
            format!("[TCP] send(len={n}) -> 81, 0"),
            format!("Curl_xfer_send(len={n}, eos=1) -> 81, 0"),
            "[TCP] recv(len=16384) -> 81, 0".to_owned(),
            format!("sending last upload chunk of {n} bytes"),
        ]
    );
}

/// A request with no body whose first send would block is sent again at
/// once, as C puts what it sent at once in its buffer and flushes that;
/// only then does what is left wait (`Curl_req_send`'s direct send,
/// `Curl_req_send_more`, `req_flush`). C's debug build says the same of
/// TLS early data, which takes nothing until the handshake ends.
#[test]
fn a_bodyless_request_blocked_at_once_is_sent_again_before_it_waits() {
    let (mut m, talk, _) = server(&[OK], false);
    let talk = talk.stalling_sends(2);
    let ran = get_with(&mut m, tracing_tcp(), "/p", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let n = ran.request.len();
    let lines = lines(&ran);
    let once = [
        format!("sending last upload chunk of {n} bytes"),
        format!("[TCP] send(len={n}) -> 81, 0"),
        format!("Curl_xfer_send(len={n}, eos=1) -> 81, 0"),
    ];
    assert_eq!(
        lines[..7],
        [
            &once[..],
            &once[..],
            &["[TCP] recv(len=16384) -> 81, 0".to_owned()],
        ]
        .concat(),
        "{lines:#?}"
    );
}

/// A request with no body sent short at once is sent on at once, once:
/// C's buffer flushed after its direct send, then the rest waits
/// (`Curl_req_send`, `req_send_buffer_flush`).
#[test]
fn a_bodyless_request_sent_short_at_once_is_sent_on_once() {
    let (mut m, talk, _) = server(&[OK], false);
    let talk = talk.taking(std::num::NonZeroUsize::new(10).unwrap());
    let ran = get_with(&mut m, tracing_tcp(), "/p", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let n = ran.request.len();
    let lines = lines(&ran);
    assert_eq!(
        lines[..7],
        [
            format!("sending last upload chunk of {n} bytes"),
            format!("[TCP] send(len={n}) -> 0, 10"),
            format!("Curl_xfer_send(len={n}, eos=1) -> 0, 10"),
            format!("sending last upload chunk of {} bytes", n - 10),
            format!("[TCP] send(len={}) -> 0, 10", n - 10),
            format!("Curl_xfer_send(len={}, eos=1) -> 0, 10", n - 10),
            format!("Curl_req_flush(len={}) -> EAGAIN", n - 20),
        ],
        "{lines:#?}"
    );
}

/// What C does not send at once, it buffers and flushes once: a request
/// chunked though it has no body, or one whose head is larger than the
/// upload buffer, blocked at its first send, waits at once: the pass reads
/// next, sending nothing again.
#[test]
fn a_request_c_buffers_blocked_at_once_waits_at_once() {
    let after_first_send = |name: &str, set: &dyn Fn(&mut Options)| {
        let (mut m, talk, _) = server(&[OK], false);
        let talk = talk.stalling_sends(2);
        let ran = get_with(&mut m, tracing_tcp(), "/p", talk, set);
        assert_eq!(ran.result, Ok(()), "{name}");
        let lines = lines(&ran);
        let at = lines
            .iter()
            .position(|l| l.starts_with("Curl_xfer_send("))
            .unwrap_or_else(|| panic!("{name}: {lines:#?}"));
        assert!(
            lines[at].ends_with("-> 81, 0") && lines[at + 1].starts_with("[TCP] recv("),
            "{name}: {lines:#?}"
        );
    };
    after_first_send("chunked", &|o| {
        o.http.headers = UserHeaders::new([&b"Transfer-Encoding: chunked"[..]]).unwrap();
    });
    let big = format!("X-Big: {}", "b".repeat(17_000));
    after_first_send("big", &|o| {
        o.limits.upload_buffer = crate::options::UploadBufferSize::clamped(16_384);
        o.http.headers = UserHeaders::new([big.as_bytes()]).unwrap();
    });
}

/// Any other failure in the head fails the reads, and then the pass:
/// here a line without a colon (`sendrecv_dl`, `Curl_sendrecv`).
#[test]
fn a_bad_head_fails_the_reads_and_the_pass() {
    let ran = run("/", b"HTTP/1.1 200 OK\r\nfoo\r\n\r\n", true, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::WeirdServerReply));
    let said: Vec<_> = ran
        .seen
        .of("text")
        .into_iter()
        .filter(|l| crate::trace::debug_only(l))
        .map(|l| String::from_utf8(l).unwrap())
        .collect();
    assert_eq!(
        said[said.len() - 2..],
        ["sendrecv_dl() -> 8\n", "Curl_sendrecv() -> 8\n"],
        "{said:?}"
    );
}

/// A POST of `body` bytes under a send limit of `rate`, over a socket
/// taking at most `takes` bytes a send, performed `passes` times on a
/// clock that stands still: the TCP sends it traced, and what the peer
/// was sent.
fn limited_post(body: usize, rate: u64, takes: usize, passes: usize) -> (Vec<String>, Vec<u8>) {
    let (mut m, talk, _clock) = server(&[], false);
    let talk = talk.taking(std::num::NonZeroUsize::new(takes).unwrap());
    let seen = Seen::default();
    let mut e = tracing_tcp();
    let o = e.options_mut();
    o.set_url(Some(format!("http://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.method = Method::Post;
    o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(vec![b'x'; body]).unwrap());
    o.flow.make_mut().unwrap().max_send_speed = NonZeroU64::new(rate);
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..passes {
        m.perform(&mut NoEvents).unwrap();
    }
    let sends = seen
        .of("text")
        .into_iter()
        .map(|l| String::from_utf8(l).unwrap().trim_end().to_owned())
        .filter(|l| l.starts_with("[TCP] send("))
        .collect();
    (sends, talk.received())
}

/// A send limit cuts a send to the head and a second's worth of the
/// body behind it, the head not counted, whatever of the head went
/// before; under the limit, what is left goes whole, nothing past it
/// (`xfer_send`'s `max_send_speed`).
#[test]
fn a_send_limit_cuts_the_body_behind_the_head_alone() {
    // The head and 100 bytes of the body, however long the head.
    let (sends, wire) = limited_post(1000, 100, 100_000, 5);
    let head = wire.len() - after_head(&wire);
    assert_eq!(after_head(&wire), 100, "{sends:?}");
    assert_eq!(
        sends[0],
        format!("[TCP] send(len={}) -> 0, {}", head + 100, head + 100)
    );
    // Under the limit, the rest goes in pieces, each asking for all that
    // is left and no more, a pass at a time, until the peer has it all.
    let (sends, wire) = limited_post(900, 1000, 64, 40);
    assert_eq!(after_head(&wire), 900, "{sends:?}");
    assert!(wire.ends_with(&[b'x'; 900]), "{sends:?}");
    let total = wire.len();
    let want: Vec<String> = (0..total)
        .step_by(64)
        .map(|sent| {
            let left = total - sent;
            format!("[TCP] send(len={left}) -> 0, {}", left.min(64))
        })
        .collect();
    assert_eq!(sends, want);
}

/// What a send limit cuts short, and what a send that would block
/// leaves, is said as what is left behind what went (`req_flush`): the
/// body earned over the wait for a 100 goes a second's worth a pass,
/// more read behind what waits while tokens are left, as the C build
/// says on a real clock (22768 left after the first send).
#[test]
fn what_a_send_leaves_is_said_after_what_went() {
    const RATE: usize = 10_000;
    let (mut m, talk, clock) = server(&[], false);
    let seen = Seen::default();
    let mut e = tracing_tcp();
    let o = e.options_mut();
    o.set_url(Some(format!("http://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.method = Method::Post;
    o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(vec![b'x'; 200_000]).unwrap());
    o.http.headers = UserHeaders::new([&b"Expect: 100-continue"[..]]).unwrap();
    o.http.continue_wait = crate::options::ContinueWait::clamped(3000);
    o.flow.make_mut().unwrap().max_send_speed = NonZeroU64::new(RATE as u64);
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    clock.advance(Duration::from_secs(3));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(after_head(&talk.received()), RATE);
    // The next send would block, a second's worth past the first.
    talk.clone().stalling_sends(1);
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(after_head(&talk.received()), RATE);
    for _ in 0..20 {
        m.perform(&mut NoEvents).unwrap();
    }
    let flushes: Vec<String> = seen
        .of("text")
        .into_iter()
        .map(|l| String::from_utf8(l).unwrap())
        .filter(|l| l.starts_with("Curl_req_flush("))
        .collect();
    let sends: Vec<usize> = seen.of("dataout").iter().map(Vec::len).collect();
    assert_eq!(sends, [RATE; 4]);
    // The burst of 32 KiB read, a second's worth sent; the tokens left
    // read behind what waits as the send blocks, which says no flush of
    // its own, and the buffer's last room the pass after; then a second's
    // worth a pass until the tokens are spent.
    let left = |n: usize| format!("Curl_req_flush(len={n}) -> EAGAIN\n");
    assert_eq!(
        flushes,
        [left(22_768), left(45_536), left(35_536), left(25_536)]
    );
}

/// A body read through a handler, `left` bytes of `x`.
struct Feed(crate::test_cell::Cell<usize>);

impl crate::handler::ReadHandler for Feed {
    fn read(&self, _: &mut crate::multi::TransferCx<'_>, buf: &mut [u8]) -> crate::handler::Read {
        let n = self.0.get().min(buf.len());
        buf[..n].fill(b'x');
        self.0.set(self.0.get() - n);
        std::num::NonZeroUsize::new(n).map_or(crate::handler::Read::Eof, crate::handler::Read::Data)
    }
}

/// A request buffer full as a pass starts, part of it sent short before,
/// is flushed and the pass ends: nothing is read behind it to be sent in
/// the same pass, as C reads only into a buffer that is not full
/// (`Curl_req_send_more`, `Curl_bufq_is_full` of a chunk partly read).
/// The first pass sends the head and the first buffer short, then flushes
/// it; the next buffer goes in the next pass.
#[test]
fn a_full_request_buffer_is_flushed_alone_in_its_pass() {
    use crate::conn::io::ScriptedSend::Takes;
    let (mut m, talk, _clock) = server(&[], false);
    let talk = talk.scripted_sends(&[
        Takes(100),
        Takes(1 << 20),
        Takes(1 << 20),
        Takes(1 << 20),
        Takes(1 << 20),
    ]);
    let seen = Seen::default();
    let mut e = tracing_tcp();
    let o = e.options_mut();
    o.set_url(Some(format!("http://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.method = Method::Post;
    o.limits.upload_buffer = crate::options::UploadBufferSize::clamped(16_384);
    o.upload = UploadSource::Read {
        handler: Handler::read(Feed(crate::test_cell::Cell::new(50_000))).unwrap(),
        rewind: None,
        size: Some(50_000),
    };
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let mut sends = Vec::new();
    for _ in 0..6 {
        m.perform(&mut NoEvents).unwrap();
        let all = seen
            .of("text")
            .into_iter()
            .filter(|l| l.starts_with(b"[TCP] send("))
            .count();
        sends.push(all);
    }
    // Each pass's sends, counted as they add up.
    assert_eq!(sends, [0, 2, 3, 4, 5, 5], "{:?}", talk.offered());
    assert_eq!(talk.offered(), [16_384, 16_284, 16_384, 16_384, 974]);
}
