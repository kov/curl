//! The write component's trace (`CURL_TRC_WRITE`): what C's writers say
//! of each piece of a response as it goes through them. Each expected
//! sequence is the C build's for the same response.

use super::*;
use crate::coding::{Coding, Decoder, Decoders, Sink};
use crate::components::Components;
use crate::libraries::{Libraries, SharedLibraries};

/// A handle tracing its writers, and its header lines as `< line`.
fn writing() -> Easy {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"write");
    e.set_components(Some(components));
    e
}

/// What a GET by `e` traced of its response: its header lines, each as
/// `< ` and the line, and the write component's lines.
fn written(e: Easy, reply: &[u8], set: impl FnOnce(&mut Options)) -> (Ran, Vec<String>) {
    let (mut m, talk, _) = server(&[reply], false);
    let ran = get_with(&mut m, e, "/", talk, set);
    let lines = ran
        .seen
        .0
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(what, line)| {
            // A trailer's line ends inside its quotes.
            let line = String::from_utf8_lossy(line).replace("\r\n'", "\\r\\n'");
            match *what {
                "in" => Some(format!("< {line}").trim_end().to_owned()),
                "text" if line.starts_with("[WRITE] ") => Some(line.trim_end().to_owned()),
                _ => None,
            }
        })
        .collect();
    (ran, lines)
}

/// The lines of `lines`, trimmed, blank ones left out.
fn expect(lines: &str) -> Vec<String> {
    lines
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A chunked body: the transfer decoder stacked at the header, each chunk
/// started and written, the trailer written as a header, and the whole
/// input written to the chunked writer at once.
#[test]
fn a_chunked_body_is_traced_through_its_writers_as_c() {
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
        5\r\nhello\r\n7\r\n world\n\r\n0\r\nX-Trailer: yes\r\n\r\n";
    let (ran, lines) = written(writing(), reply, |_| {});
    assert_eq!(ran.result, Ok(()));
    assert_eq!(ran.seen.body(), b"hello world\n");
    let want = expect(
        "< HTTP/1.1 200 OK
        [WRITE] [OUT] wrote 17 header bytes, type=3 -> 17
        [WRITE] download_write header(type=c, blen=17) -> 0
        [WRITE] client_write(type=c, len=17) -> 0
        [WRITE] looking for transfer decoder: chunked
        [WRITE] added transfer decoder chunked -> 0
        < Transfer-Encoding: chunked
        [WRITE] header_collect pushed(type=1, len=28) -> 0
        [WRITE] [OUT] wrote 28 header bytes, type=3 -> 28
        [WRITE] download_write header(type=4, blen=28) -> 0
        [WRITE] client_write(type=4, len=28) -> 0
        <
        [WRITE] header_collect pushed(type=1, len=2) -> 0
        [WRITE] [OUT] wrote 2 header bytes, type=3 -> 2
        [WRITE] download_write header(type=4, blen=2) -> 0
        [WRITE] client_write(type=4, len=2) -> 0
        [WRITE] http_chunked, chunk start of 5 bytes
        [WRITE] [OUT] wrote 5 body bytes, type=1 -> 5
        [WRITE] download_write body(type=1, blen=5) -> 0
        [WRITE] http_chunked, write 5 body bytes, 0 bytes in chunk remain
        [WRITE] http_chunked, chunk start of 7 bytes
        [WRITE] [OUT] wrote 7 body bytes, type=1 -> 7
        [WRITE] download_write body(type=1, blen=7) -> 0
        [WRITE] http_chunked, write 7 body bytes, 0 bytes in chunk remain
        [WRITE] header_collect pushed(type=2, len=16) -> 0
        [WRITE] [OUT] wrote 16 header bytes, type=3 -> 16
        [WRITE] download_write header(type=44, blen=16) -> 0
        [WRITE] wrote trailer 'X-Trailer: yes\\r\\n'
        [WRITE] http_chunk, response complete
        [WRITE] client_write(type=1, len=43) -> 0
        [WRITE] xfer_write_resp(len=90, eos=0) -> 0
        [WRITE] [OUT] done
        [WRITE] client_flush(eos=1) -> 0",
    );
    assert_eq!(lines, want);
}

/// A `Transfer-Encoding` whose codings do not end in chunks leaves the
/// close to end the body, said once each list is read and before its line
/// is delivered (`http_header_t`): the C build's tests 1122 and 1494.
#[test]
fn a_transfer_encoding_without_chunks_is_said() {
    let line = "[MULTI] [PERFORMING] HTTP/1.1 transfer-encoding without chunks\n";
    for (codings, said) in [("identity", 1), ("chunked", 0)] {
        let mut e = Easy::new();
        let components = Components::new().unwrap();
        components.configure(b"write,multi");
        e.set_components(Some(components));
        let reply = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {codings}\r\n\r\n0\r\n\r\n");
        let (mut m, talk, _) = server(&[reply.as_bytes()], true);
        let ran = get_with(&mut m, e, "/", talk, |o| o.http.transfer_encoding = true);
        assert_eq!(ran.result, Ok(()), "{codings}");
        let seen = ran.seen.0.lock().unwrap();
        let at: Vec<_> = (0..seen.len())
            .filter(|&i| seen[i].0 == "text" && seen[i].1 == line.as_bytes())
            .collect();
        assert_eq!(at.len(), said, "{codings}: {seen:?}");
        if let Some(&at) = at.first() {
            assert_eq!(
                (seen[at - 1].0, &seen[at - 1].1[..]),
                (
                    "text",
                    &b"[WRITE] added transfer decoder identity -> 0\n"[..]
                )
            );
            assert_eq!(seen[at + 1].0, "in");
        }
    }
}

/// A header the store refuses fails the write saying why, before the
/// write itself is said (`Curl_headers_push`): what a server speaking no
/// HTTP sent, and one header too many. The C build's tests 1172 and 1479.
#[test]
fn a_header_not_kept_says_why() {
    let (ran, lines) = written(writing(), b"-foo- swsclose\n", |_| {});
    assert_eq!(ran.result, Err(ErrorKind::UnsupportedProtocol));
    let text = ran.seen.text();
    let why = text.iter().position(|l| l == "Invalid response header\n");
    assert_eq!(
        why.and_then(|at| text.get(at + 1)).map(String::as_str),
        Some("[WRITE] header_collect pushed(type=1, len=15) -> 43\n"),
        "{text:?}"
    );
    assert!(
        lines.contains(&"[WRITE] client_write(type=4, len=15) -> 43".to_owned()),
        "{lines:?}"
    );
    let many = format!(
        "HTTP/1.1 200 OK\r\n{}\r\n",
        "a: b\r\n".repeat(crate::report::MAX_HEADERS + 1)
    );
    let (ran, lines) = written(writing(), many.as_bytes(), |_| {});
    assert_eq!(ran.result, Err(ErrorKind::TooLarge));
    assert!(
        ran.seen
            .text()
            .contains(&"Too many response headers, 5000 is max\n".to_owned())
    );
    assert!(
        lines.contains(&"[WRITE] client_write(type=4, len=6) -> 100".to_owned()),
        "{:?}",
        lines.last()
    );
}

/// Trailers are held to C's limit on a response's head bytes, all of them
/// together with the head: the one past it fails the response before it is
/// delivered (`cw_download_limit_hds`).
#[test]
fn trailers_count_together_against_the_head_limit() {
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let trailer = format!("X: {}\r\n", "a".repeat(2995));
    assert_eq!(trailer.len(), 3000);
    let reply = |trailers: usize| format!("{head}0\r\n{}\r\n", trailer.repeat(trailers));
    let (ran, _) = written(Easy::new(), reply(102).as_bytes(), |_| {});
    assert_eq!(ran.result, Ok(()));
    let (ran, _) = written(Easy::new(), reply(110).as_bytes(), |_| {});
    assert_eq!(ran.result, Err(ErrorKind::RecvError));
    assert_eq!(ran.seen.of("trailer").len(), 102);
    let bytes = head.len() + 103 * 3000;
    let text = ran.seen.text();
    let first = format!("Too large response headers: {bytes} > 307200\n");
    let at = text.iter().position(|l| *l == first);
    assert_eq!(
        at.and_then(|at| text.get(at + 1)).map(String::as_str),
        Some("Failed reading the chunked-encoded stream\n"),
        "{text:?}"
    );
    assert_eq!(ran.easy.report().sizes().header(), bytes as u64);
}

/// A trailer is counted in the header size once it is delivered, so one
/// refused is not (`httpchunk_readwrite`).
#[test]
fn a_trailer_refused_is_not_counted() {
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let reply = format!("{head}0\r\nA: b\r\nno-colon\r\n\r\n");
    let (ran, _) = written(Easy::new(), reply.as_bytes(), |_| {});
    assert!(ran.result.is_err(), "{:?}", ran.result);
    let counted = head.len() + "A: b\r\n".len();
    assert_eq!(ran.easy.report().sizes().header(), counted as u64);
}

/// A 407 to `CONNECT` whose body is `body`, chunked, answered with
/// credentials: the transfer over the tunnel, and what it traced from the
/// body's start to the answer's end.
fn tunnel_dropping(body: &[u8], set: impl FnOnce(&mut Options)) -> (Ran, Vec<String>) {
    let (mut m, talk, _) = server(&[&[DROPPED, body].concat(), TUNNEL_UP, OK], false);
    let ran = get_with(&mut m, writing(), "/", talk, |o| {
        tunneled(o);
        let proxy = o.proxy.make_mut().unwrap();
        proxy.user = Some(b"u".to_vec());
        proxy.password = Some(crate::hash::Secret::joined(&[b"p"]).unwrap());
        proxy.auth = crate::options::HttpAuth(AuthMethods::ANY);
        set(o);
    });
    let lines = ran
        .seen
        .text()
        .iter()
        .skip_while(|l| *l != "Ignore chunked response-body\n")
        .skip(1)
        .take_while(|l| !l.starts_with("CONNECT") && !l.starts_with("Proxy auth using"))
        .map(|l| l.replace("\r\n'", "\\r\\n'").trim_end().to_owned())
        .collect();
    (ran, lines)
}

const DROPPED: &[u8] = b"HTTP/1.1 407 Who\r\nProxy-Authenticate: Basic realm=\"p\"\r\n\
    Transfer-Encoding: chunked\r\n\r\n";

/// The chunked body of a 407 to `CONNECT` is dropped a byte at a time,
/// each traced, but its trailers are delivered as lines of the answer's
/// head and counted in the header size (`httpchunk_readwrite`,
/// `in_connect`), unless the application takes chunks undecoded. The
/// lines, and the header sizes less the response's, are the C build's.
#[test]
fn a_connect_answer_s_trailers_are_delivered_as_c() {
    let body = b"2\r\nhi\r\n0\r\nX-Trail: one\r\nX-Two: two\r\n\r\n";
    let count = |ran: &Ran| {
        let rest = DROPPED.len() + TUNNEL_UP.len() + OK.len() - b"ok\n".len();
        ran.easy.report().sizes().header() - rest as u64
    };
    let trailers = |ran: &Ran| {
        let headers = ran.seen.of("header");
        headers.iter().filter(|h| h.starts_with(b"X-T")).count()
    };
    let start = "[WRITE] http_chunked, chunk start of 2 bytes
        [WRITE] http_chunked, write 1 body bytes, 1 bytes in chunk remain
        [WRITE] http_chunked, write 1 body bytes, 0 bytes in chunk remain";
    let end = "[WRITE] http_chunk, response complete
        chunk reading DONE";
    let (ran, lines) = tunnel_dropping(body, |_| {});
    assert_eq!(ran.result, Ok(()));
    let written = "[WRITE] header_collect pushed(type=4, len=14) -> 0
        [WRITE] [OUT] wrote 14 header bytes, type=3 -> 14
        [WRITE] download_write header(type=54, blen=14) -> 0
        [WRITE] client_write(type=54, len=14) -> 0
        [WRITE] wrote trailer 'X-Trail: one\\r\\n'
        [WRITE] header_collect pushed(type=4, len=12) -> 0
        [WRITE] [OUT] wrote 12 header bytes, type=3 -> 12
        [WRITE] download_write header(type=54, blen=12) -> 0
        [WRITE] client_write(type=54, len=12) -> 0
        [WRITE] wrote trailer 'X-Two: two\\r\\n'";
    assert_eq!(lines, expect(&[start, written, end].join("\n")));
    assert_eq!((trailers(&ran), count(&ran)), (2, 26));
    // A trailer is no header line received, to the debug handler.
    assert!(!ran.seen.of("in").contains(&b"X-Two: two\r\n".to_vec()));

    // Not handed on with the rest of the answer's head, but counted.
    let (ran, _) = tunnel_dropping(body, |o| {
        o.proxy.make_mut().unwrap().suppress_connect_headers = true;
    });
    assert_eq!((ran.result, trailers(&ran), count(&ran)), (Ok(()), 0, 26));

    let (ran, lines) = tunnel_dropping(body, |o| o.http.raw = true);
    assert_eq!((ran.result, trailers(&ran), count(&ran)), (Ok(()), 0, 0));
    assert_eq!(lines, expect(&[start, end].join("\n")));
}

/// A dropped body's trailer that cannot be a header, or that takes the
/// answer's head past C's limit, fails the tunnel, as does a body that
/// does not end as it must: results, words and header sizes as the C
/// build's.
#[test]
fn a_connect_answer_s_bad_chunks_fail_the_tunnel_as_c() {
    let failed = |body: &[u8]| {
        let (ran, lines) = tunnel_dropping(body, |_| {});
        let size = ran.easy.report().sizes().header() - DROPPED.len() as u64;
        (ran.result.unwrap_err(), size, lines)
    };
    let (kind, size, lines) = failed(b"0\r\nXTrail\r\n\r\n");
    assert_eq!((kind, size), (ErrorKind::BadFunctionArgument, 0));
    assert_eq!(
        lines[..4],
        expect(
            "Invalid response header
            [WRITE] header_collect pushed(type=4, len=8) -> 43
            [WRITE] client_write(type=54, len=8) -> 43
            [WRITE] wrote trailer 'XTrail\\r\\n'"
        )
    );
    let line = format!("X: {}\r\n", "a".repeat(2995));
    let (kind, size, lines) = failed(format!("0\r\n{}\r\n", line.repeat(110)).as_bytes());
    assert_eq!((kind, size), (ErrorKind::RecvError, 103 * 3000));
    let bytes = DROPPED.len() + 103 * 3000;
    let large = format!("Too large response headers: {bytes} > 307200");
    assert!(lines.contains(&large), "{:?}", lines.last());
    let (kind, _, lines) = failed(b"0\r\n\rZ");
    assert_eq!(kind, ErrorKind::RecvError);
    assert_eq!(
        lines[0],
        "[WRITE] http_chunk error, expected 0x0a, seeing 0x90x"
    );
}

/// Each byte, twice.
#[derive(Debug)]
struct Twice;

impl Decoder for Twice {
    fn decode(&mut self, input: &[u8], out: &mut dyn Sink) -> Result<(), ErrorKind> {
        let doubled: Vec<u8> = input.iter().flat_map(|&b| [b, b]).collect();
        out.write(&doubled)
    }
}

fn twice() -> Result<Box<dyn Decoder>, ErrorKind> {
    Ok(Box::new(Twice))
}

/// Libraries that undo `gzip` twice over.
static GZIP_TWICE: Libraries = Libraries {
    decoders: Decoders::none().with(Coding::Gzip, twice),
    ..Libraries::NONE
};

/// Each coding listed is looked for, and the decoder stacked for it named:
/// its own, `identity`'s, or the error writer's for one not undone; a
/// transfer coding not asked for is ignored.
#[test]
fn each_coding_is_looked_for_and_its_decoder_named_as_c() {
    let undoing = || {
        let mut e = writing();
        e.set_libraries(SharedLibraries::of_static(&GZIP_TWICE));
        e
    };
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let decoders = |lines: Vec<String>| -> Vec<String> {
        lines
            .into_iter()
            .filter(|l| l.contains("decoder"))
            .collect()
    };
    let (ran, lines) = written(undoing(), reply, |o| o.http.transfer_encoding = true);
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        decoders(lines),
        expect(
            "[WRITE] looking for transfer decoder: gzip
            [WRITE] added transfer decoder gzip -> 0
            [WRITE] looking for transfer decoder: chunked
            [WRITE] added transfer decoder chunked -> 0"
        )
    );
    // Not asked for, the list is refused as it is read.
    let (ran, lines) = written(undoing(), reply, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::BadContentEncoding));
    assert_eq!(
        decoders(lines),
        expect(
            "[WRITE] looking for transfer decoder: gzip
            [WRITE] decoder not requested, ignored: gzip"
        )
    );
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
        Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let (ran, lines) = written(writing(), reply, |_| {});
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        decoders(lines),
        expect(
            "[WRITE] looking for transfer decoder: chunked
            [WRITE] added transfer decoder chunked -> 0
            [WRITE] looking for transfer decoder: chunked
            [WRITE] ignoring duplicate 'chunked' decoder"
        )
    );
    let reply =
        b"HTTP/1.1 200 OK\r\nContent-Encoding: foo, identity\r\nContent-Length: 3\r\n\r\nabc";
    let (ran, lines) = written(writing(), reply, |o| {
        o.http.accept_encoding = Some(crate::coding::AcceptEncoding::All);
    });
    assert_eq!(ran.result, Err(ErrorKind::BadContentEncoding));
    assert_eq!(
        decoders(lines),
        expect(
            "[WRITE] looking for content decoder: foo
            [WRITE] added content decoder ce-error -> 0
            [WRITE] looking for content decoder: identity
            [WRITE] added content decoder identity -> 0"
        )
    );
    // A coding the handle has no decoder for is the error writer's, as a
    // coding built without is in C.
    let reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: 3\r\n\r\nabc";
    let (ran, lines) = written(undoing(), reply, |o| {
        o.http.accept_encoding = Some(crate::coding::AcceptEncoding::All);
    });
    assert_eq!(ran.result, Err(ErrorKind::BadContentEncoding));
    assert_eq!(
        decoders(lines),
        expect(
            "[WRITE] looking for content decoder: deflate
            [WRITE] added content decoder ce-error -> 0"
        )
    );
}

/// A chunked body that does not end in LF after its last CR says what it
/// saw instead, as C prints it: the byte in decimal between `0x` and `x`.
#[test]
fn a_bad_end_of_chunks_is_traced_as_c() {
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\rX";
    let (ran, lines) = written(writing(), reply, |_| {});
    assert_eq!(ran.result, Err(ErrorKind::RecvError));
    let tail: Vec<String> = lines
        .into_iter()
        .skip_while(|l| !l.contains("chunk start"))
        .collect();
    assert_eq!(
        tail,
        expect(
            "[WRITE] http_chunked, chunk start of 3 bytes
            [WRITE] [OUT] wrote 3 body bytes, type=1 -> 3
            [WRITE] download_write body(type=1, blen=3) -> 0
            [WRITE] http_chunked, write 3 body bytes, 0 bytes in chunk remain
            [WRITE] http_chunk error, expected 0x0a, seeing 0x88x
            [WRITE] client_write(type=1, len=13) -> 56
            [WRITE] xfer_write_resp(len=60, eos=0) -> 56
            [WRITE] [OUT] done
            [WRITE] client_flush(eos=1) -> 0"
        )
    );
}

/// Pauses twice, then takes the body.
#[derive(Clone, Default)]
struct PausesTwice(Arc<Lock<u32>>);

impl WriteHandler for PausesTwice {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        let mut calls = self.0.lock().unwrap();
        *calls += 1;
        if *calls <= 2 {
            Write::Pause
        } else {
            Write::Accepted
        }
    }
}

/// `reply` read by `writer`, unpaused after each of its calls, counted in
/// `calls`: what the transfer came to, and its lines, with `== unpause`
/// where each was.
fn unpausing(
    reply: &'static [u8],
    writer: impl WriteHandler + 'static,
    calls: &Lock<u32>,
) -> (Result<(), ErrorKind>, Vec<String>) {
    // A body its head does not measure ends with the connection.
    let closes = !reply.windows(3).any(|w| w == b"Len" || w == b"chu");
    let (mut m, _talk, _clock) = server(&[reply], closes);
    let mut e = writing();
    let seen = Seen::default();
    let o = e.options_mut();
    o.set_url(Some(format!("http://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.output.verbose = true;
    o.callbacks.write = Some(Handler::write(writer).unwrap());
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let mut unpaused = 0;
    let mut passes = 0;
    let result = loop {
        passes += 1;
        assert!(passes < 100, "the transfer does not end");
        m.perform(&mut NoEvents).unwrap();
        if let Some(done) = m.info_read() {
            break done.result;
        }
        let made = *calls.lock().unwrap();
        if made > unpaused {
            unpaused = made;
            seen.0
                .lock()
                .unwrap()
                .push(("text", format!("== unpause after {made}").into()));
            if let Err(e) = m.pause(id, PauseRequest::CONT, &mut NoEvents) {
                let failed = format!("== unpause failed: {}", e.number());
                seen.0.lock().unwrap().push(("text", failed.into()));
            }
        }
    };
    let lines = seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .collect();
    (result, lines)
}

/// A body paused is buffered, flushed at the unpause and paused again,
/// then written, each step traced as C traces it.
#[test]
fn a_paused_body_is_traced_as_it_is_held_and_flushed() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let writer = PausesTwice::default();
    let (result, lines) = unpausing(reply, writer.clone(), &writer.0);
    assert_eq!(result, Ok(()));
    let lines: Vec<String> = lines
        .into_iter()
        .filter(|l| l.starts_with("[WRITE] [OUT]") || l.starts_with("=="))
        .collect();
    assert_eq!(
        lines,
        expect(
            "[WRITE] [OUT] wrote 3 body bytes, type=1 -> 268435457
            [WRITE] [OUT] PAUSE requested by client
            [WRITE] [OUT] paused, buffering 3 more bytes (0/67108864)
            == unpause after 1
            [WRITE] [OUT] flush
            [WRITE] [OUT] wrote 3 body bytes, type=1 -> 268435457
            [WRITE] [OUT] PAUSE requested by client
            == unpause after 2
            [WRITE] [OUT] flush
            [WRITE] [OUT] wrote 3 body bytes, type=1 -> 3
            [WRITE] [OUT] done"
        )
    );
}

/// Pauses at the body, and refuses it as it comes again.
#[derive(Clone, Default)]
struct PausesThenRefuses(Arc<Lock<u32>>);

impl WriteHandler for PausesThenRefuses {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        let mut calls = self.0.lock().unwrap();
        *calls += 1;
        match *calls {
            1 => Write::Pause,
            _ => Write::Fail,
        }
    }
}

/// Held output refused at the unpause fails it there, and the transfer
/// where C next writes or flushes: a response already whole has nothing
/// more to write, so its request is done, and fails as it ends
/// (`Curl_cw_out_done`). One with more to come fails at that.
#[test]
fn held_output_refused_fails_the_request_where_c_next_meets_it() {
    let whole = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let writer = PausesThenRefuses::default();
    let (result, lines) = unpausing(whole, writer.clone(), &writer.0);
    assert_eq!(result, Err(ErrorKind::WriteError));
    assert_eq!(*writer.0.lock().unwrap(), 2);
    let after: Vec<String> = lines
        .into_iter()
        .skip_while(|l| !l.starts_with("== unpause failed"))
        .collect();
    assert_eq!(
        after[..3],
        expect(
            "== unpause failed: 23
            [WRITE] [OUT] done
            [WRITE] client_flush(eos=1) -> 23"
        )
    );
}

/// Held output refused, the end of a body that ends with its connection
/// meets it, though it writes no bytes, as C's empty last write does
/// (`cw_out_ptr_flush`; pytest's test_02_27a over HTTP/2).
#[test]
fn held_output_refused_fails_the_body_s_end() {
    let writer = PausesThenRefuses::default();
    let (result, lines) = unpausing(b"HTTP/1.1 200 OK\r\n\r\nabc", writer.clone(), &writer.0);
    assert_eq!(result, Err(ErrorKind::WriteError));
    let after: Vec<String> = lines
        .into_iter()
        .skip_while(|l| !l.starts_with("== unpause failed"))
        .filter(|l| l.starts_with("[WRITE]"))
        .collect();
    assert_eq!(
        after[..2],
        expect(
            "[WRITE] download_write body(type=81, blen=0) -> 23
            [WRITE] client_write(type=81, len=0) -> 23"
        )
    );
}

/// Refuses every write.
struct Refuses;

impl WriteHandler for Refuses {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        Write::Fail
    }
}

/// A chunked body refused fails the chunked decoder, which says so after
/// the write, decoding the chunks or passing them on raw
/// (`cw_chunked_write`; test 457).
#[test]
fn a_chunked_body_refused_fails_its_decoder() {
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let (result, lines) = unpausing(reply, Refuses, &Lock::new(0));
    assert_eq!(result, Err(ErrorKind::WriteError));
    let at = lines
        .iter()
        .position(|l| l == "[WRITE] download_write body(type=1, blen=3) -> 23")
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(
        lines[at + 1],
        "Failed reading the chunked-encoded stream",
        "{lines:#?}"
    );
}

/// Pauses at the blank line ending the head, once.
#[derive(Clone, Default)]
struct PausesAtTheEnd(Arc<Lock<u32>>);

impl HeaderHandler for PausesAtTheEnd {
    fn header(&self, _: &mut crate::handler::WriteCx<'_>, line: &[u8], _: HeaderOrigin) -> Write {
        let mut calls = self.0.lock().unwrap();
        if line == b"\r\n" && *calls == 0 {
            *calls += 1;
            return Write::Pause;
        }
        Write::Accepted
    }
}

/// Paused at its head, a coded body waits at the gate before its decoder,
/// and goes through it at the unpause, each step traced as C traces it.
#[test]
fn a_coded_body_held_at_the_gate_is_traced_as_it_is_held_and_flushed() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc";
    let (mut m, _talk, _clock) = server(&[reply], false);
    let mut e = writing();
    e.set_libraries(SharedLibraries::of_static(&GZIP_TWICE));
    let seen = Seen::default();
    let header = PausesAtTheEnd::default();
    let o = e.options_mut();
    o.set_url(Some(format!("http://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.output.verbose = true;
    o.http.accept_encoding = Some(crate::coding::AcceptEncoding::All);
    o.callbacks.write = Some(Handler::write(seen.clone()).unwrap());
    o.callbacks.header = Some(Handler::header(header.clone()).unwrap());
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let mut unpaused = false;
    let mut passes = 0;
    let result = loop {
        passes += 1;
        assert!(passes < 100, "the transfer does not end");
        m.perform(&mut NoEvents).unwrap();
        if let Some(done) = m.info_read() {
            break done.result;
        }
        if !unpaused && *header.0.lock().unwrap() == 1 {
            unpaused = true;
            seen.0
                .lock()
                .unwrap()
                .push(("text", b"== unpause the head".to_vec()));
            m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
        }
    };
    assert_eq!(result, Ok(()));
    assert_eq!(seen.body(), b"aabbcc");
    let lines: Vec<String> = seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| l.contains("[OUT]") || l.contains("[PAUSE]") || l.starts_with("=="))
        .skip_while(|l| !l.contains("PAUSE requested"))
        .collect();
    assert_eq!(
        lines,
        expect(
            "[WRITE] [OUT] PAUSE requested by client
            [WRITE] [OUT] paused, buffering 2 more bytes (0/67108864)
            [WRITE] [PAUSE] buffer 3 more bytes of type 1, total=3 -> 0
            == unpause the head
            [WRITE] [OUT] wrote 2 header bytes, type=3 -> 2
            [WRITE] [OUT] wrote 6 body bytes, type=1 -> 6
            [WRITE] [PAUSE] flushed 3/3 bytes, type=1 -> 0
            [WRITE] [OUT] done"
        )
    );
}

/// The write lines of a run, as `written` gathers them.
fn write_lines(ran: &Ran) -> Vec<String> {
    ran.seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[WRITE] "))
        .map(|l| l.trim_end().to_owned())
        .collect()
}

/// Each kind of output is typed as C's writers mark it (`CLIENTWRITE_*`,
/// in hex): an interim response's head, a proxy's answer to `CONNECT`,
/// and the end of a body that ends with its connection. The C build
/// traces the same types for the same responses.
#[test]
fn each_kind_of_output_is_typed_as_c_marks_it() {
    let interim = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let (ran, lines) = written(writing(), interim, |_| {});
    assert_eq!(ran.result, Ok(()));
    for want in [
        "[WRITE] download_write header(type=2c, blen=23) -> 0",
        "[WRITE] download_write header(type=24, blen=2) -> 0",
    ] {
        assert!(lines.iter().any(|l| l == want), "{want}: {lines:?}");
    }
    let (mut m, talk, _) = server(&[b"HTTP/1.0 200 OK\r\n\r\nabc"], true);
    let ran = get_with(&mut m, writing(), "/", talk, |_| {});
    assert_eq!(ran.result, Ok(()));
    let lines = write_lines(&ran);
    for want in [
        "[WRITE] download_write body(type=81, blen=0) -> 0",
        "[WRITE] client_write(type=81, len=0) -> 0",
    ] {
        assert!(lines.iter().any(|l| l == want), "{want}: {lines:?}");
    }
    let refused = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    let (mut m, talk, _) = server(&[refused], false);
    let ran = get_with(&mut m, writing(), "/", talk, tunneled);
    assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
    let lines = write_lines(&ran);
    for want in [
        "[WRITE] download_write header(type=1c, blen=24) -> 0",
        "[WRITE] download_write header(type=14, blen=19) -> 0",
        "[WRITE] download_write header(type=14, blen=2) -> 0",
    ] {
        assert!(lines.iter().any(|l| l == want), "{want}: {lines:?}");
    }
}

/// A body past the largest file allowed is not written: what the limit
/// leaves room for is, and the rest fails the transfer without a write.
#[test]
fn a_body_past_the_size_limit_is_not_written() {
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
        5\r\nhello\r\n7\r\n world\n\r\n0\r\n\r\n";
    let (ran, lines) = written(writing(), reply, |o| {
        o.flow.make_mut().unwrap().max_filesize = NonZeroU64::new(5);
    });
    assert_eq!(ran.result, Err(ErrorKind::FilesizeExceeded));
    let bodies: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("[WRITE] download_write body"))
        .collect();
    assert_eq!(bodies, ["[WRITE] download_write body(type=1, blen=5) -> 0"]);
}

/// Accepts the first write, pauses at the second, then accepts again.
#[derive(Clone, Default)]
struct PausesSecond(Arc<Lock<u32>>);

impl WriteHandler for PausesSecond {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        let mut calls = self.0.lock().unwrap();
        *calls += 1;
        if *calls == 2 {
            Write::Pause
        } else {
            Write::Accepted
        }
    }
}

/// A body written in pieces and paused after the first holds what the
/// handler did not take (`cw_out_do_write`).
#[test]
fn a_body_paused_part_way_holds_what_is_left() {
    const SIZE: usize = 40_000;
    let reply = [
        format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n").into_bytes(),
        vec![b'a'; SIZE],
    ]
    .concat();
    let (mut m, _talk, _clock) = server(&[&reply], false);
    let mut e = writing();
    let seen = Seen::default();
    let writer = PausesSecond::default();
    let o = e.options_mut();
    o.set_url(Some(format!("http://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.output.verbose = true;
    o.limits.buffer_size = crate::options::BufferSize::clamped(65536);
    o.callbacks.write = Some(Handler::write(writer.clone()).unwrap());
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let mut passes = 0;
    let result = loop {
        passes += 1;
        assert!(passes < 100, "the transfer does not end");
        m.perform(&mut NoEvents).unwrap();
        if let Some(done) = m.info_read() {
            break done.result;
        }
        m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
    };
    assert_eq!(result, Ok(()));
    let left = SIZE - 16384;
    let want = format!("[WRITE] [OUT] paused, buffering {left} more bytes (0/67108864)");
    let lines: Vec<String> = seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .collect();
    assert!(lines.contains(&want), "{lines:?}");
}

/// HTTP's chain of writers is made before any output, its header
/// collector installed as the connection is set up (`Curl_headers_init`):
/// a reply of nothing, or a connect refused, still says the output's end,
/// as the C build does.
#[test]
fn an_empty_reply_says_the_output_s_end() {
    let end = ["[WRITE] [OUT] done", "[WRITE] client_flush(eos=1) -> 0"];
    let (_, lines) = written(writing(), b"", |_| {});
    assert_eq!(lines, end);
    let (ran, lines) = written(writing(), b"", |o| {
        o.set_url(Some(b"http://127.0.0.1:9/")).unwrap();
    });
    assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
    assert_eq!(lines, end);
}

/// A header line over the limit on a response's head fails it before the
/// application is given the line (`cw_download_limit_hds`): one alone, and
/// the one that takes them over it together.
#[test]
fn a_header_line_over_the_limit_is_not_delivered() {
    use crate::proto::http1::fields::MAX_HEADERS;
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n";
    let line = |name: char, len: usize| format!("{name}: {}\r\n", "a".repeat(len - 5));
    // An HTTP/1 line comes to 100 KiB at most, so three fill the head.
    let left = MAX_HEADERS - head.len() - 3 * 100_000 - 2;
    for (last, over) in [(left, 0), (left + 3, 3)] {
        let reply = [
            head.to_owned(),
            line('A', 100_000),
            line('B', 100_000),
            line('C', 100_000),
            line('D', last),
            "\r\n".to_owned(),
        ];
        let (ran, _) = written(Easy::new(), reply.concat().as_bytes(), |_| {});
        let given = ran.seen.of("header");
        let bytes: usize = given.iter().map(Vec::len).sum();
        let size = ran.easy.report().sizes().header();
        if over == 0 {
            assert_eq!(ran.result, Ok(()));
            assert_eq!((bytes, size), (MAX_HEADERS, MAX_HEADERS as u64));
            continue;
        }
        assert_eq!(ran.result, Err(ErrorKind::RecvError));
        assert_eq!(given.len(), 5, "the last is not given");
        let total = MAX_HEADERS + over - 2;
        assert_eq!(size, total as u64);
        let said = format!("Too large response headers: {total} > 307200\n");
        assert!(ran.seen.text().contains(&said));
    }
}
