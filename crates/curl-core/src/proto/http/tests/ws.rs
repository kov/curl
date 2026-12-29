//! A WebSocket's transfer in callback mode: the 101, then the frames the
//! server sends decoded for the write handler, a ping answered.

use super::*;
use crate::ws::Meta;

/// The 101 test 2301's server sends, with nothing after it.
const SWITCH: &[u8] = b"HTTP/1.1 101 Switching to WebSockets\r\n\
Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n";

/// A verbose transfer of `ws://` from a server replying `frames` after
/// the 101, closing after them, with the options `set` makes.
fn ws(frames: &[u8], set: impl FnOnce(&mut Options)) -> Ran {
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(frames);
    run("/", &reply, true, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        set(o);
    })
}

/// What the client sent after its request's head: its frames.
fn frames_sent(ran: &Ran) -> &[u8] {
    let end = fixture::find(&ran.request, b"\r\n\r\n").expect("a request head") + 4;
    &ran.request[end..]
}

/// A ping in the frames delivered is answered by a masked pong of its
/// payload, the text frame after it given to the write handler.
#[test]
fn a_ping_delivered_is_answered_with_a_pong() {
    let ran = ws(b"\x89\x02hi\x81\x01x", |_| {});
    assert_eq!(ran.result, Ok(()));
    let sent = frames_sent(&ran);
    assert_eq!(sent.len(), 8, "{sent:x?}");
    assert_eq!(&sent[..2], [0x8a, 0x82]);
    let mask = &sent[2..6];
    // Drawn from the system's random bytes: all four zero once in 2^32.
    assert_ne!(mask, [0; 4], "the mask is drawn");
    let payload: Vec<u8> = sent[6..].iter().zip(mask).map(|(b, m)| b ^ m).collect();
    assert_eq!(payload, b"hi");
    assert_eq!(ran.seen.body(), b"x");
    // The pong counts as sent, as C's `Curl_xfer_send` counts it.
    let size = ran.easy.report().sizes().request();
    assert_eq!(size, ran.request.len() as u64);
}

/// The 128th ping answered in one piece of what the server sends fails the
/// transfer; as many go to a handler that answers them itself (upstream's
/// test_20_11).
#[test]
fn a_piece_with_128_pings_fails_the_transfer() {
    let pings = |n: usize| [&b"\x89\x00".repeat(n)[..], b"\x81\x01x"].concat();
    let ran = ws(&pings(127), |_| {});
    assert_eq!(ran.result, Ok(()));
    assert_eq!(ran.seen.body(), b"x");
    let ran = ws(&pings(128), |_| {});
    assert_eq!(ran.result, Err(ErrorKind::WeirdServerReply));
    assert_eq!(ran.seen.body(), b"");
    let text = ran.seen.text();
    let at = text
        .iter()
        .position(|l| l == "received 128 PING frames in one chunk, aborting\n")
        .unwrap_or_else(|| panic!("{text:?}"));
    assert_eq!(text[at + 1], "[WS] decode payload error 8\n");
    let ran = ws(&pings(128), |o| o.ws.no_auto_pong = true);
    assert_eq!(ran.result, Ok(()));
}

/// With CURLWS_NOAUTOPONG, and in raw mode, nothing answers the ping.
#[test]
fn a_ping_goes_unanswered_when_asked() {
    let ran = ws(b"\x89\x02hi\x81\x01x", |o| o.ws.no_auto_pong = true);
    assert_eq!(ran.result, Ok(()));
    assert_eq!(frames_sent(&ran), b"");
    let ran = ws(b"\x89\x02hi\x81\x01x", |o| o.ws.raw = true);
    assert_eq!(ran.result, Ok(()));
    assert_eq!(frames_sent(&ran), b"");
    assert_eq!(ran.seen.body(), b"\x89\x02hi\x81\x01x", "raw, as it came");
}

/// A frame the connection's end cuts short fails the transfer as C's
/// does, once the frames before it were delivered.
#[test]
fn a_frame_cut_short_by_the_end_fails() {
    let ran = ws(b"\x81\x01x\x81\x05ab", |_| {});
    assert_eq!(ran.result, Err(ErrorKind::RecvError));
    assert_eq!(ran.seen.body(), b"xab");
    let failure = ran.easy.report().failure().map(<[u8]>::to_vec);
    assert_eq!(
        failure.as_deref(),
        Some(&b"[WS] decode ended with incomplete frame"[..])
    );
}

/// A server that answers the request's head with the 101, and the
/// upload's `sends`th send after it with a close, then closes.
fn upload_server(sends: usize) -> (Multi, Conversation) {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut replies: Vec<&[u8]> = vec![SWITCH];
    replies.extend(std::iter::repeat_n(&b""[..], sends - 1));
    replies.push(b"\x88\x00");
    let talk = Conversation::replies(&replies, true).per_send();
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), talk)
}

/// The frame `sent` holds first: its first byte and its payload,
/// unmasked.
fn unmasked(sent: &[u8]) -> (u8, Vec<u8>) {
    assert_eq!(sent[1] & 0x80, 0x80, "masked");
    let len = usize::from(sent[1] & 0x7f);
    let mask = &sent[2..6];
    let payload = sent[6..6 + len]
        .iter()
        .zip(mask.iter().cycle())
        .map(|(b, m)| b ^ m)
        .collect();
    (sent[0], payload)
}

/// An upload after the 101 goes as a binary frame of what was read.
#[test]
fn an_upload_goes_as_binary_frames() {
    let (mut m, talk) = upload_server(1);
    let ran = get(&mut m, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.method = Method::Upload;
        o.upload = Stream::new(b"abc").source(false);
    });
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    assert_eq!(unmasked(frames_sent(&ran)), (0x82, b"abc".to_vec()));
}

/// A `Transfer-Encoding: chunked` of the application's own on a
/// WebSocket's request gives it a body of no chunks, sent behind the head
/// before the connection switched, as C sends it; the upload after the
/// 101 goes in frames, and a transfer that only connects does so.
#[test]
fn a_request_asked_chunked_sends_its_last_chunk_and_switches() {
    let chunked = |o: &mut Options| {
        o.http.headers = UserHeaders::new([&b"Transfer-Encoding: chunked"[..]]).unwrap();
    };
    let ran = ws(b"\x81\x02hi\x88\x00", chunked);
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    assert_eq!(ran.seen.body(), b"hi");
    let sent = frames_sent(&ran);
    assert!(sent.starts_with(b"0\r\n\r\n"), "{sent:x?}");

    let (mut m, talk) = upload_server(1);
    let ran = get(&mut m, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.method = Method::Upload;
        o.upload = Stream::new(b"abc").source(false);
        chunked(o);
    });
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    let frame = frames_sent(&ran)
        .strip_prefix(b"0\r\n\r\n")
        .expect("a last chunk");
    assert_eq!(unmasked(frame), (0x82, b"abc".to_vec()));

    let ran = ws(b"", |o| {
        chunked(o);
        o.connect_only = crate::options::ConnectOnly::WebSocket;
    });
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    assert_eq!(frames_sent(&ran), b"0\r\n\r\n");
}

/// A read handler that starts a text frame of what it reads, the
/// frame's length, `.2`, named first (`curl_ws_start_frame`), keeping
/// what `curl_ws_meta` said as it first read.
struct Framing(crate::test_cell::Cell<bool>, MetaSaid, u64);

/// What `curl_ws_meta` said to a handler.
type MetaSaid = Arc<curl_alloc::Lock<Option<Option<crate::ws::Meta>>>>;

impl crate::handler::ReadHandler for Framing {
    fn read(&self, cx: &mut TransferCx<'_>, buf: &mut [u8]) -> crate::handler::Read {
        if self.0.get() {
            return crate::handler::Read::Eof;
        }
        self.0.set(true);
        *self.1.lock().unwrap() = Some(cx.ws_meta());
        let text = crate::ws::SendFlags {
            kind: Some(crate::ws::FrameKind::Text),
            more: false,
        };
        cx.ws_start_frame(text, self.2).unwrap();
        buf[..5].copy_from_slice(b"hello");
        crate::handler::Read::Data(std::num::NonZeroUsize::new(5).unwrap())
    }
}

/// A frame the read handler starts takes what it reads as its payload,
/// sent as the frame it named rather than as binary. Before any frame
/// came, the handler is told of none, as C tells it of its frame made
/// zeroed.
#[test]
fn a_read_handler_starts_its_own_frame() {
    let said = MetaSaid::default();
    let (mut m, talk) = upload_server(1);
    let ran = get(&mut m, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.method = Method::Upload;
        o.upload = UploadSource::Read {
            handler: Handler::read(Framing(crate::test_cell::Cell::new(false), said.clone(), 5))
                .unwrap(),
            rewind: None,
            size: None,
        };
    });
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    assert_eq!(unmasked(frames_sent(&ran)), (0x81, b"hello".to_vec()));
    assert_eq!(*said.lock().unwrap(), Some(Some(Meta::Nothing)));
}

/// A read handler that gives more bytes than the frame it starts is long
/// fails the transfer, saying so, with nothing of it sent. C sends the
/// frame's, loses the rest and ends in success.
#[test]
fn a_read_past_the_frame_it_starts_fails() {
    let (mut m, talk) = upload_server(1);
    let ran = get(&mut m, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.method = Method::Upload;
        let framing = Framing(crate::test_cell::Cell::new(false), MetaSaid::default(), 3);
        o.upload = UploadSource::Read {
            handler: Handler::read(framing).unwrap(),
            rewind: None,
            size: None,
        };
    });
    assert_eq!(
        ran.result,
        Err(ErrorKind::ReadError),
        "{:#?}",
        ran.seen.text()
    );
    assert_eq!(frames_sent(&ran), b"");
    let failure = ran.easy.report().failure().map(<[u8]>::to_vec);
    assert_eq!(
        failure.as_deref(),
        Some(&b"[WS] read function returned 5 bytes for a frame with 3 left"[..])
    );
}

/// A write and what `curl_ws_meta` said of it.
type MetaWrite = (Vec<u8>, Option<crate::ws::Meta>);

/// Each write it is given with what `curl_ws_meta` says of it, after
/// pausing at the first.
#[derive(Clone, Default)]
struct MetaWrites {
    got: Arc<curl_alloc::Lock<Vec<MetaWrite>>>,
    paused: Arc<crate::test_cell::Cell<bool>>,
}

impl crate::handler::WriteHandler for MetaWrites {
    fn write(&self, cx: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> crate::handler::Write {
        if !self.paused.replace(true) {
            return crate::handler::Write::Pause;
        }
        self.got.lock().unwrap().push((body.to_vec(), cx.ws_meta()));
        crate::handler::Write::Accepted
    }
}

/// Frames held while the write handler paused are delivered once it
/// unpauses, each piece with its frame, an empty frame as a write of
/// nothing.
#[test]
fn frames_held_by_a_pause_are_delivered_with_their_meta() {
    use crate::ws::{Frame, FrameKind, FrameType};
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x02ab\x81\x00\x82\x02cd");
    let (mut m, _talk, _) = server(&[&reply], true);
    let mut e = Easy::new();
    let handler = MetaWrites::default();
    let o = e.options_mut();
    o.set_url(Some(format!("ws://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.callbacks.write = Some(Handler::write(handler.clone()).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "over with its frames held");
    let mut result = None;
    for _ in 0..100 {
        m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            result = Some(msg.result);
            break;
        }
    }
    assert_eq!(result, Some(Ok(())));
    let frame = |kind, len| Frame {
        kind: FrameType { kind, more: false },
        offset: 0,
        bytes_left: 0,
        len,
    };
    assert_eq!(
        *handler.got.lock().unwrap(),
        [
            (b"ab".to_vec(), Some(Meta::Frame(frame(FrameKind::Text, 2)))),
            (Vec::new(), Some(Meta::Frame(frame(FrameKind::Text, 0)))),
            (
                b"cd".to_vec(),
                Some(Meta::Frame(frame(FrameKind::Binary, 2)))
            ),
        ]
    );
}

/// The WebSocket's writer says its flush where C flushes its chain of
/// writers: as an unpause replays what a pause held, before the output's
/// own flush, and as the request ends, between the output's end and the
/// chain's (`ws_cw_flush`, from `Curl_cwriter_unpause` and
/// `Curl_cw_out_done`). The passes of the transfer say none. The C build
/// traces it so in pytest `test_20_12_pause_frames_small`, and at the end
/// alone in runtests 2700.
#[test]
fn the_websocket_s_flush_is_said_where_c_flushes_its_writers() {
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x02ab\x81\x00\x82\x02cd");
    let (mut m, _talk, _) = server(&[&reply], true);
    let mut e = Easy::new();
    let c = crate::components::Components::new().unwrap();
    c.configure(b"write");
    e.set_components(Some(c));
    let seen = Seen::default();
    let o = e.options_mut();
    o.set_url(Some(format!("ws://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.output.verbose = true;
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.callbacks.write = Some(Handler::write(MetaWrites::default()).unwrap());
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(seen.clone()).unwrap()),
        )
        .unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    let mut result = None;
    for _ in 0..100 {
        m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            result = Some(msg.result);
            break;
        }
    }
    assert_eq!(result, Some(Ok(())));
    let all = seen.text();
    let flushes: Vec<usize> = (0..all.len())
        .filter(|&i| all[i].trim_end() == "[WRITE] [ws] flush")
        .collect();
    // Once as the unpause replays, once at the end.
    assert_eq!(flushes.len(), 2, "{all:#?}");
    assert_eq!(
        all[flushes[0] + 1].trim_end(),
        "[WRITE] [OUT] flush",
        "{all:#?}"
    );
    assert_eq!(
        all[flushes[1] - 1..=flushes[1] + 1]
            .iter()
            .map(|l| l.trim_end())
            .collect::<Vec<_>>(),
        [
            "[WRITE] [OUT] done",
            "[WRITE] [ws] flush",
            "[WRITE] client_flush(eos=1) -> 0"
        ],
        "{all:#?}"
    );
}

/// Each write it is given, after pausing at the calls `at` names (from
/// 0).
#[derive(Clone)]
struct PausesAt {
    at: &'static [usize],
    calls: Arc<crate::test_cell::Cell<usize>>,
    got: Arc<curl_alloc::Lock<Vec<Vec<u8>>>>,
}

impl crate::handler::WriteHandler for PausesAt {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> crate::handler::Write {
        let n = self.calls.get();
        self.calls.set(n + 1);
        if self.at.contains(&n) {
            return crate::handler::Write::Pause;
        }
        self.got.lock().unwrap().push(body.to_vec());
        crate::handler::Write::Accepted
    }
}

/// An empty frame's write the handler pauses on is held and given again
/// once it unpauses, before the frames after it, and held again if it
/// pauses on it again (`cw_out`'s `CW_OUT_BODY_0LEN`, #24094).
#[test]
fn an_empty_frame_paused_on_is_given_again() {
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x02ab\x81\x00\x82\x02cd");
    let (mut m, _talk, _) = server(&[&reply], true);
    let mut e = Easy::new();
    let handler = PausesAt {
        at: &[1, 2],
        calls: Arc::new(crate::test_cell::Cell::new(0)),
        got: Arc::default(),
    };
    let o = e.options_mut();
    o.set_url(Some(format!("ws://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.callbacks.write = Some(Handler::write(handler.clone()).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "held by the pause");
    assert_eq!(*handler.got.lock().unwrap(), [b"ab".to_vec()]);
    let mut result = None;
    for _ in 0..100 {
        m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            result = Some(msg.result);
            break;
        }
    }
    assert_eq!(result, Some(Ok(())));
    assert_eq!(
        *handler.got.lock().unwrap(),
        [b"ab".to_vec(), Vec::new(), b"cd".to_vec()]
    );
}

/// A frame that fails to decode as held output is replayed fails the
/// transfer (`ws_cw_flush`).
#[test]
fn a_decode_failure_in_a_replay_fails_the_transfer() {
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x02ab\x81\x02cd\xf1\x00");
    let (mut m, _talk, _) = server(&[&reply], true);
    let mut e = Easy::new();
    let handler = MetaWrites::default();
    let o = e.options_mut();
    o.set_url(Some(format!("ws://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.callbacks.write = Some(Handler::write(handler.clone()).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "held by the pause");
    m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
    let mut result = None;
    for _ in 0..100 {
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            result = Some(msg.result);
            break;
        }
    }
    assert_eq!(result, Some(Err(ErrorKind::RecvError)));
    let got: Vec<_> = handler
        .got
        .lock()
        .unwrap()
        .iter()
        .map(|(b, _)| b.clone())
        .collect();
    assert_eq!(got, [b"ab".to_vec(), b"cd".to_vec()]);
}

/// A write's length and what `curl_ws_meta` said of it.
type MetaLen = (usize, Option<crate::ws::Meta>);

/// Each write it is given, by its length, with what `curl_ws_meta` says
/// of it.
#[derive(Clone, Default)]
struct MetaLens(Arc<curl_alloc::Lock<Vec<MetaLen>>>);

impl crate::handler::WriteHandler for MetaLens {
    fn write(&self, cx: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> crate::handler::Write {
        self.0.lock().unwrap().push((body.len(), cx.ws_meta()));
        crate::handler::Write::Accepted
    }
}

/// A frame read in pieces larger than a write is given in writes of no
/// more than `CURL_MAX_WRITE_SIZE`, each with the metadata of what it is
/// given (`ws_cw_dec_next`'s `passlen`; pytest's test_20_16).
#[test]
fn a_large_frame_is_written_with_the_meta_of_each_write() {
    use crate::ws::{Frame, FrameKind, FrameType};
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x82\x7e");
    reply.extend_from_slice(&40_000u16.to_be_bytes());
    reply.extend(std::iter::repeat_n(b'x', 40_000));
    let (mut m, _talk, _) = server(&[&reply], true);
    let mut e = Easy::new();
    let handler = MetaLens::default();
    let o = e.options_mut();
    o.set_url(Some(format!("ws://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.limits.buffer_size = crate::options::BufferSize::clamped(65_536);
    o.callbacks.write = Some(Handler::write(handler.clone()).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
    let write = |offset: u64, len: usize| {
        let frame = Frame {
            kind: FrameType {
                kind: FrameKind::Binary,
                more: false,
            },
            offset,
            bytes_left: 40_000 - offset - len as u64,
            len,
        };
        (len, Some(crate::ws::Meta::Frame(frame)))
    };
    assert_eq!(
        *handler.0.lock().unwrap(),
        [
            write(0, 16_384),
            write(16_384, 16_384),
            write(32_768, 7_232)
        ]
    );
}

/// Without a TLS library wss:// is a scheme the build leaves out, as it
/// is for C built without one; ws:// is not.
#[test]
fn wss_needs_a_tls_library() {
    assert!(Easy::new().libraries().tls.is_none());
    let ran = run("/", SWITCH, true, |o| {
        let url = format!("wss://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
    });
    assert_eq!(ran.result, Err(ErrorKind::UnsupportedProtocol));
    assert_eq!(ran.request, b"");
    // A 101 and the end of the connection: an empty reply (test 2300).
    assert_eq!(ws(b"", |_| {}).result, Err(ErrorKind::GotNothing));
}

/// The server's CLOSE, read whole, ends what the transfer receives,
/// though the server keeps the connection open: said once its payload
/// is all in, however many reads brought it (`ws_cw_write`'s
/// `CURL_REQ_CLEAR_RECV`, upstream ed24670321 and 4e8000279c, test
/// 2312).
#[test]
fn the_server_s_close_ends_the_receiving() {
    let mut e = Easy::new();
    let components = crate::components::Components::new().unwrap();
    components.configure(b"ws,multi");
    e.set_components(Some(components));
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x01x\x88\x02\x03\xe8");
    let talk = Conversation::replies(&[&reply], false).giving(std::num::NonZeroUsize::MIN);
    let mut m = serving(Peer::Accepts, &[&talk]);
    let ran = get_with(&mut m, e, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    });
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    let ws: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[WS] "))
        .map(|l| l.trim_end().to_owned())
        .collect();
    let at = ws
        .iter()
        .position(|l| l == "[WS] seen CLOSE from server, stop receiving")
        .unwrap_or_else(|| panic!("{ws:#?}"));
    assert_eq!(
        ws[at - 1],
        "[WS] decoded passing [CLOSE payload=2/2]",
        "{ws:#?}"
    );
    let said = ws.iter().filter(|l| l.contains("seen CLOSE")).count();
    assert_eq!(said, 1, "{ws:#?}");
    ended_unmarked(&ran);
}

/// A CLOSE ends the transfer though more frames came in one read after
/// it, whole or in part: those are given, and nothing more is awaited.
/// Run on C: it ends at once, the frame after the CLOSE delivered.
#[test]
fn a_close_with_frames_after_it_ends_the_receiving() {
    for (after, body) in [
        (&b"\x81\x03abc"[..], &b"x\x03\xe8abc"[..]),
        (b"\x81\x03ab", b"x\x03\xe8ab"),
        (b"\x81", b"x\x03\xe8"),
    ] {
        let mut reply = SWITCH.to_vec();
        reply.extend_from_slice(b"\x81\x01x\x88\x02\x03\xe8");
        reply.extend_from_slice(after);
        let ran = run("/", &reply, false, |o| {
            let url = format!("ws://127.0.0.1:{PORT}/");
            o.set_url(Some(url.as_bytes())).unwrap();
            o.limits.total = crate::time::TimeLimit::from_millis(10_000);
        });
        assert_eq!(ran.result, Ok(()), "{after:?}");
        assert_eq!(ran.seen.body(), body);
    }
}

/// A CLOSE that comes in one read with the 101 ends the transfer as one
/// that comes later does.
#[test]
fn a_close_with_the_101_ends_the_receiving() {
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x01x\x88\x02\x03\xe8");
    let ran = run("/", &reply, false, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    });
    assert_eq!(ran.result, Ok(()));
    assert_eq!(ran.seen.body(), b"x\x03\xe8");
}

/// The transfer's connection was not kept, for its scheme and not for a
/// mark on it (`PROTOPT_CONN_REUSE`).
fn ended_unmarked(ran: &Ran) {
    let text = ran.seen.text();
    let gone = format!(
        "[MULTI] [DONE] multi_done, terminating conn #0 to 127.0.0.1:{PORT}, \
         forbid=0, close=0, premature=0, conn_multiplex=0\n"
    );
    let at = text.iter().position(|l| *l == gone);
    assert_eq!(
        at.and_then(|at| text.get(at + 1)).map(String::as_str),
        Some("shutting down connection #0\n"),
        "{text:#?}"
    );
}

/// The server closing the connection without a CLOSE ends the transfer,
/// and the connection goes for its scheme alone, as the C build's test
/// 2301 says.
#[test]
fn a_server_closing_leaves_the_connection_unmarked() {
    let mut e = Easy::new();
    let components = crate::components::Components::new().unwrap();
    components.configure(b"multi");
    e.set_components(Some(components));
    let (mut m, talk, _) = server(&[&[SWITCH, b"\x89\x00"].concat()], true);
    let ran = get_with(&mut m, e, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    ended_unmarked(&ran);
}

/// In callback mode the WebSocket traces as it does connect-only, in
/// C's words: the switch, the frames decoded and passed to the writer,
/// the pong answering a ping and its flush.
#[test]
fn callback_mode_traces_its_frames_as_c_does() {
    let mut e = Easy::new();
    let components = crate::components::Components::new().unwrap();
    components.configure(b"ws");
    e.set_components(Some(components));
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x89\x02hi\x81\x01x");
    let (mut m, talk, _) = server(&[&reply], true);
    let ran = get_with(&mut m, e, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let ws: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[WS] "))
        .map(|l| l.trim_end().to_owned())
        .collect();
    // The bytes after the 101 are written before the switch is said
    // done, as C's `Curl_ws_accept` writes them.
    assert_eq!(
        ws,
        [
            "[WS] WS, using chunk size 65535",
            "[WS] Received 101, switch to WebSocket",
            "[WS] decoded head [PING payload=0/2]",
            "[WS] auto PONG to [PING payload=2]",
            "[WS] passed 2 bytes payload, 0 remain",
            "[WS] decoded passing [PING payload=2/2]",
            "[WS] decoded head [TEXT payload=0/1]",
            "[WS] passed 1 bytes payload, 0 remain",
            "[WS] decoded passing [TEXT payload=1/1]",
            "[WS] WS-ENC: sending [PONG payload=0/2]",
            "[WS] flushed 8 bytes",
            "[WS] websocket established, callback mode",
        ]
    );
}

/// A read handler that plays its script: each call starts the frames it
/// names (`curl_ws_start_frame`) and then gives its bytes, or says the
/// end when it has none.
struct Scripted(curl_alloc::Lock<Vec<(Option<u64>, &'static [u8])>>);

impl crate::handler::ReadHandler for Scripted {
    fn read(&self, cx: &mut TransferCx<'_>, buf: &mut [u8]) -> crate::handler::Read {
        let mut script = self.0.lock().unwrap();
        if script.is_empty() {
            return crate::handler::Read::Eof;
        }
        let (start, bytes) = script.remove(0);
        if let Some(len) = start {
            let text = crate::ws::SendFlags {
                kind: Some(crate::ws::FrameKind::Text),
                more: false,
            };
            cx.ws_start_frame(text, len).unwrap();
        }
        match std::num::NonZeroUsize::new(bytes.len()) {
            Some(n) => {
                buf[..bytes.len()].copy_from_slice(bytes);
                crate::handler::Read::Data(n)
            }
            None => crate::handler::Read::Eof,
        }
    }
}

/// A ws:// upload by `script`, its read component traced.
fn upload(script: Vec<(Option<u64>, &'static [u8])>) -> (Ran, Vec<String>) {
    let sends = script.len();
    let (mut m, talk) = upload_server(sends);
    let mut e = Easy::new();
    let components = crate::components::Components::new().unwrap();
    components.configure(b"read");
    e.set_components(Some(components));
    let ran = get_with(&mut m, e, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.method = Method::Upload;
        o.upload = UploadSource::Read {
            handler: Handler::read(Scripted(curl_alloc::Lock::new(script))).unwrap(),
            rewind: None,
            size: None,
        };
    });
    let reads = ran
        .seen
        .text()
        .into_iter()
        .filter(|l| l.starts_with("[READ] cr_ws_read("))
        .map(|l| l.trim_end().to_owned())
        .collect();
    (ran, reads)
}

/// A frame the handler starts takes its payload from the reads after,
/// each no longer than what the frame still owes, until it is whole.
#[test]
fn a_started_frame_takes_the_reads_after_it() {
    let (ran, reads) = upload(vec![(Some(10), b"hello"), (None, b"world")]);
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    assert_eq!(unmasked(frames_sent(&ran)), (0x81, b"helloworld".to_vec()));
    // Each read, with payload still to come, says no end. The server's
    // CLOSE stops the receiving alone (`CURL_REQ_CLEAR_RECV`), so the
    // upload is read once more, to its end.
    assert_eq!(reads.len(), 3, "{reads:#?}");
    assert!(
        reads[..2].iter().all(|l| l.ends_with("eos=0")),
        "{reads:#?}"
    );
    assert!(reads[2].ends_with("nread=0, eos=1"), "{reads:#?}");
    // The second read asks no more than the frame still owes.
    assert!(
        reads[1].starts_with("[READ] cr_ws_read(len=5) "),
        "{reads:#?}"
    );
}

/// The upload's end, read after its last frame went, sends nothing of
/// its own: the upgrade request's end went already. The C build traces
/// `cr_ws_read(...) -> 0, nread=0, eos=1` and no send after it, for
/// pytest's `test_20_04_data_small[multi_perform]`.
#[test]
fn an_upload_s_end_after_its_frames_sends_nothing() {
    let (ran, reads) = upload(vec![(Some(5), b"hello")]);
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    assert!(
        reads.last().unwrap().ends_with("nread=0, eos=1"),
        "{reads:#?}"
    );
    let all: Vec<String> = ran
        .seen
        .of("text")
        .into_iter()
        .map(|l| String::from_utf8(l).unwrap().trim_end().to_owned())
        .collect();
    let end = all
        .iter()
        .rposition(|l| l.starts_with("[READ] cr_ws_read(") && l.ends_with("eos=1"))
        .unwrap();
    assert!(
        !all[end..]
            .iter()
            .any(|l| l.starts_with("sending last upload chunk") || l.starts_with("Curl_xfer_send(")),
        "{all:#?}"
    );
}

/// A handler that starts a frame and says its end in the same call is
/// asked again: the end is the frame's payload's to come
/// (`Curl_creader_clear_eos`).
#[test]
fn a_frame_started_at_the_end_asks_for_its_payload() {
    let (ran, _) = upload(vec![(Some(5), b""), (None, b"hello")]);
    assert_eq!(ran.result, Ok(()), "{:#?}", ran.seen.text());
    assert_eq!(unmasked(frames_sent(&ran)), (0x81, b"hello".to_vec()));
}

/// A transfer of `ws://` whose server's bytes come `n` at a time, its
/// writes and their meta recorded, a first write paused if `pause`.
fn in_pieces(frames: &[u8], n: usize, pause: bool) -> (Ran, Vec<MetaWrite>) {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(frames);
    let talk =
        Conversation::replies(&[&reply], true).giving(std::num::NonZeroUsize::new(n).unwrap());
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
    let handler = MetaWrites::default();
    handler.paused.set(!pause);
    let mut e = Easy::new();
    let o = e.options_mut();
    o.set_url(Some(format!("ws://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.callbacks.write = Some(Handler::write(handler.clone()).unwrap());
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    let mut result = None;
    for _ in 0..10_000 {
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            result = Some(msg.result);
            break;
        }
        m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
    }
    let easy = m.remove(id, &mut NoEvents).unwrap().easy;
    let ran = Ran {
        result: result.expect("the transfer ends"),
        request: talk.received(),
        seen: Seen::default(),
        easy: *easy,
    };
    let got = handler.got.lock().unwrap().clone();
    (ran, got)
}

/// Each write's meta follows on from the last's within its frame: its
/// offset is what came before, what is left what is still to come.
fn follows_on(writes: &[MetaWrite], total: u64) {
    let mut at = 0;
    for (bytes, meta) in writes {
        let Some(Meta::Frame(meta)) = meta else {
            panic!("a frame's meta: {writes:?}");
        };
        assert_eq!(meta.offset, at, "{writes:?}");
        at += bytes.len() as u64;
        assert_eq!(meta.bytes_left, total - at, "{writes:?}");
    }
    assert_eq!(at, total);
}

/// A frame that comes a byte at a time is written as it comes, each
/// piece told where in the frame it is. A ping in pieces is never
/// written, and a pong of its whole payload answers it once it is in
/// (`ws_auto_pong`).
#[test]
fn a_frame_in_pieces_is_written_as_it_comes() {
    use crate::ws::FrameKind;
    let (ran, writes) = in_pieces(b"\x81\x05hello\x89\x02hi", 1, false);
    assert_eq!(ran.result, Ok(()));
    let of = |kind| -> Vec<MetaWrite> {
        writes
            .iter()
            .filter(|(_, m)| matches!(m, Some(Meta::Frame(f)) if f.kind.kind == kind))
            .cloned()
            .collect()
    };
    let text = of(FrameKind::Text);
    assert_eq!(text.len(), 5, "{writes:?}");
    follows_on(&text, 5);
    assert!(of(FrameKind::Ping).is_empty(), "{writes:?}");
    let sent = frames_sent(&ran);
    assert_eq!(&sent[..2], [0x8a, 0x82], "{sent:x?}");
    assert_eq!([sent[6] ^ sent[2], sent[7] ^ sent[3]], *b"hi");
}

/// A frame longer than the stage holds, paused at its first piece,
/// goes on from there once unpaused, each piece's meta its own.
#[test]
fn a_long_frame_paused_goes_on_where_it_stopped() {
    let mut frame = b"\x82\x7f\0\0\0\0\0\x01\x11\x70".to_vec();
    frame.extend(std::iter::repeat_n(b'z', 70_000));
    let (ran, writes) = in_pieces(&frame, 16_384, true);
    assert_eq!(ran.result, Ok(()));
    assert!(writes.len() > 1, "{}", writes.len());
    follows_on(&writes, 70_000);
}

/// A write handler that answers the first frame with a message of three
/// fragments, the last two continued without a type, as C allows.
#[derive(Clone, Default)]
struct Fragments(Arc<crate::test_cell::Cell<bool>>);

impl crate::handler::WriteHandler for Fragments {
    fn write(&self, cx: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> crate::handler::Write {
        use crate::ws::{FrameKind, FrameLen, SendFlags};
        if !self.0.replace(true) {
            let sends = [
                (b"a", Some(FrameKind::Text), true),
                (b"b", None, true),
                (b"c", None, false),
            ];
            for (bytes, kind, more) in sends {
                let flags = SendFlags { kind, more };
                cx.ws_send(bytes, FrameLen::These, flags).unwrap();
            }
        }
        crate::handler::Write::Accepted
    }
}

/// Fragments continued without a type go out as continuations, each
/// said as C says it: the one to come with an info line, the last with
/// the ws component's.
#[test]
fn fragments_without_a_type_continue_the_message() {
    let mut e = Easy::new();
    let components = crate::components::Components::new().unwrap();
    components.configure(b"ws");
    e.set_components(Some(components));
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x01x");
    let (mut m, talk, _) = server(&[&reply], true);
    let ran = get_with(&mut m, e, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.callbacks.write = Some(Handler::write(Fragments::default()).unwrap());
    });
    assert_eq!(ran.result, Ok(()));
    let sent = frames_sent(&ran);
    let heads: Vec<u8> = sent.chunks(7).map(|f| f[0]).collect();
    assert_eq!(heads, [0x01, 0x00, 0x80], "{sent:x?}");
    let text = ran.seen.text();
    let said = |line: &str| text.iter().any(|l| l.trim_end() == line);
    assert!(
        said(
            "[WS] setting CURLWS_CONT flag without message type is supported for \
             compatibility but highly discouraged"
        ),
        "{text:#?}"
    );
    assert!(
        said("[WS] no flags given; interpreting as continuation fragment for compatibility"),
        "{text:#?}"
    );
}

/// The 101 that takes up the upgrade is news to the multi
/// (`http_on_101_upgrade`'s `conn_changed`), heard as the transfer's next
/// step starts: in DONE, as the C build says against a server sending
/// the 101, a frame and its close.
#[test]
fn the_switch_is_said_as_the_next_step_starts() {
    let mut reply = SWITCH.to_vec();
    reply.extend_from_slice(b"\x81\x01x");
    let (mut m, talk, _) = server(&[&reply], true);
    let mut e = Easy::new();
    let c = crate::components::Components::new().unwrap();
    c.configure(b"multi");
    e.set_components(Some(c));
    let ran = get_with(&mut m, e, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let states: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| l.starts_with("[MULTI] [") && (l.contains("] -> [") || l.contains("changed")))
        .collect();
    let done = states
        .iter()
        .position(|l| l == "[MULTI] [PERFORMING] -> [FINISH], err=0")
        .unwrap_or_else(|| panic!("{states:#?}"));
    assert_eq!(
        states[done..],
        [
            "[MULTI] [PERFORMING] -> [FINISH], err=0",
            "[MULTI] [FINISH] multi changed, check CONNECT_PEND queue",
            "[MULTI] [FINISH] -> [DONE], err=0",
            "[MULTI] [DONE] -> [COMPLETED], err=0",
            "[MULTI] [COMPLETED] multi changed, check CONNECT_PEND queue",
            "[MULTI] [COMPLETED] -> [MSGSENT], err=0",
        ],
        "{states:#?}"
    );
}

/// A WebSocket's transfer, from a server that sends `replies` and keeps
/// its connection open, with a connect limit of a second.
fn ws_limited(replies: &[&[u8]]) -> Ran {
    let (mut m, talk, _) = server(replies, false);
    get(&mut m, "/", talk, |o| {
        let url = format!("ws://127.0.0.1:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.connect = crate::time::TimeLimit::from_millis(1000);
    })
}

/// A WebSocket is still connecting until its 101 comes: a server that
/// never answers the request runs out the connect limit, counted from the
/// transfer's start (`state.still_connecting`, upstream f4afa5f739).
#[test]
fn a_websocket_awaiting_its_101_is_still_connecting() {
    let ran = ws_limited(&[]);
    assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
    let said = "Operation timed out after 1000 milliseconds with 0 bytes received";
    assert!(
        ran.seen.text().iter().any(|l| l.starts_with(said)),
        "{:?}",
        ran.seen.text()
    );
}

/// Once the 101 has switched it, the connect limit no longer counts: an
/// open WebSocket runs to its total limit.
#[test]
fn a_switched_websocket_is_past_its_connect_limit() {
    let ran = ws_limited(&[SWITCH]);
    assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
    let said = "Operation timed out after 10000 milliseconds ";
    assert!(
        ran.seen.text().iter().any(|l| l.starts_with(said)),
        "{:?}",
        ran.seen.text()
    );
}
