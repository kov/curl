#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use super::*;
use curl_core::http2::Session as _;

/// An event, owned.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Header(i32, String, String),
    HeadersDone(i32, bool),
    Data(i32, Vec<u8>),
    DataEnd(i32),
    Closed(i32, u32),
    Settings,
    WindowUpdate,
    GoAway(i32, u32),
    Reset(i32, u32),
    PushField(i32, String, String),
    Promised(i32, i32),
    /// A frame read whole, as the trace describes it.
    Frame(String),
    /// A frame sent, as the trace describes it.
    Sent(String),
}

fn own(e: Event<'_>) -> Seen {
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    match e {
        Event::Header {
            stream,
            name,
            value,
        } => Seen::Header(stream.0, s(name), s(value)),
        Event::HeadersDone { stream, end_stream } => Seen::HeadersDone(stream.0, end_stream),
        Event::Data { stream, bytes } => Seen::Data(stream.0, bytes.to_vec()),
        Event::DataEnd { stream } => Seen::DataEnd(stream.0),
        Event::Closed { stream, error } => Seen::Closed(stream.0, error.0),
        Event::Settings { .. } => Seen::Settings,
        Event::WindowUpdate { .. } => Seen::WindowUpdate,
        Event::GoAway { last_stream, error } => Seen::GoAway(last_stream.0, error.0),
        Event::Reset { stream, error } => Seen::Reset(stream.0, error.0),
        Event::PushField {
            stream,
            name,
            value,
        } => Seen::PushField(stream.0, s(name), s(value)),
        Event::Promised { stream, promised } => Seen::Promised(stream.0, promised.0),
        Event::Received(f) => Seen::Frame(f.to_string()),
        Event::Sent(f) => Seen::Sent(f.to_string()),
    }
}

/// Move what `from` wants sent into `to`, reading bodies from `body`;
/// what `to` reads is kept in `seen`.
fn pump(from: &mut Session, to: &mut Session, body: &mut Vec<u8>, seen: &mut Vec<Seen>) {
    let mut wire = Vec::new();
    from.send(
        &mut |b| {
            wire.extend_from_slice(b);
            Took::Bytes(core::num::NonZeroUsize::new(b.len()).unwrap())
        },
        &mut |_, room| {
            let n = body.len().min(room.len());
            room[..n].copy_from_slice(&body[..n]);
            body.drain(..n);
            if body.is_empty() {
                BodyRead::Last(n)
            } else {
                BodyRead::Bytes(n)
            }
        },
        &mut |_| Heard::Fine,
    )
    .unwrap();
    let n = to
        .recv(&wire, &mut |_, e| {
            seen.push(own(e));
            Heard::Fine
        })
        .unwrap();
    assert_eq!(n, wire.len());
}

/// A request goes with its fields and body; the response comes back as
/// fields, data and the end of its stream, which then closes.
#[test]
fn a_request_and_its_response() {
    let mut client = Session::client().unwrap();
    let mut server = Session::server().unwrap();
    client
        .submit_settings(&[Setting::MaxConcurrentStreams(100)])
        .unwrap();
    server.submit_settings(&[]).unwrap();
    let fields: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/upload"),
        (b"user-agent", b"curl/test"),
    ];
    let stream = client.submit_request(&fields, true, 16).unwrap();
    assert_eq!(stream, StreamId(1));
    let mut body = b"hello".to_vec();
    let mut at_server = Vec::new();
    pump(&mut client, &mut server, &mut body, &mut at_server);
    assert!(at_server.contains(&Seen::Header(1, ":path".into(), "/upload".into())));
    assert!(at_server.contains(&Seen::Data(1, b"hello".to_vec())));
    assert!(at_server.contains(&Seen::DataEnd(1)));
    let response: [(&[u8], &[u8]); 2] = [(b":status", b"200"), (b"content-type", b"text/plain")];
    server
        .submit_response(StreamId(1), &response, true)
        .unwrap();
    let mut reply = b"ok\n".to_vec();
    let mut at_client = Vec::new();
    pump(&mut server, &mut client, &mut reply, &mut at_client);
    let stream_events: Vec<&Seen> = at_client
        .iter()
        .filter(|e| !matches!(e, Seen::Settings | Seen::WindowUpdate | Seen::Frame(_)))
        .collect();
    assert_eq!(
        stream_events,
        [
            &Seen::Header(1, ":status".into(), "200".into()),
            &Seen::Header(1, "content-type".into(), "text/plain".into()),
            &Seen::HeadersDone(1, false),
            &Seen::Data(1, b"ok\n".to_vec()),
            &Seen::DataEnd(1),
            &Seen::Closed(1, 0),
        ]
    );
    assert!(at_client.contains(&Seen::Settings));
    // The client consumes what it read, which opens its window.
    client.consume(StreamId(1), 3).unwrap();
    // The server set no limit: unlimited.
    assert_eq!(client.max_concurrent(), u32::MAX);
}

/// Each frame is told whole as it is sent and read, described as C's
/// trace describes it (`Curl_nghttp2_fr_print`): read, before what it
/// means; a DATA frame with its stream's window as it left it, a GOAWAY
/// with its debug data up to its zero byte.
#[test]
fn frames_are_told_as_c_describes_them() {
    let mut client = Session::client().unwrap();
    let mut server = Session::server().unwrap();
    client
        .submit_settings(&[
            Setting::MaxConcurrentStreams(100),
            Setting::InitialWindowSize(65536),
            Setting::EnablePush(false),
        ])
        .unwrap();
    server
        .submit_settings(&[Setting::MaxConcurrentStreams(9)])
        .unwrap();
    let fields: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"x"),
        (b":path", b"/"),
    ];
    client.submit_request(&fields, false, 16).unwrap();
    let mut wire = Vec::new();
    let mut sent = Vec::new();
    client
        .send(
            &mut |b| {
                wire.extend_from_slice(b);
                Took::Bytes(core::num::NonZeroUsize::new(b.len()).unwrap())
            },
            &mut |_, _| BodyRead::Failed,
            &mut |e| {
                sent.push(own(e));
                Heard::Fine
            },
        )
        .unwrap();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0], Seen::Sent("FRAME[SETTINGS, len=18]".into()));
    let Seen::Sent(headers) = &sent[1] else {
        panic!("{sent:?}")
    };
    assert!(headers.starts_with("FRAME[HEADERS, len="), "{headers}");
    assert!(headers.ends_with(", hend=1, eos=1]"), "{headers}");
    let mut at_server = Vec::new();
    server
        .recv(&wire, &mut |_, e| {
            at_server.push(own(e));
            Heard::Fine
        })
        .unwrap();
    let frames: Vec<&Seen> = at_server
        .iter()
        .filter(|e| matches!(e, Seen::Frame(_)))
        .collect();
    assert_eq!(frames[0], &Seen::Frame("FRAME[SETTINGS, len=18]".into()));
    // The fields of a HEADERS frame come before the frame is told whole.
    let at = |want: &Seen| at_server.iter().position(|e| e == want).unwrap();
    let path = at(&Seen::Header(1, ":path".into(), "/".into()));
    let whole = at_server
        .iter()
        .position(|e| matches!(e, Seen::Frame(f) if f.starts_with("FRAME[HEADERS")))
        .unwrap();
    assert!(path < whole, "{at_server:?}");
    let response: [(&[u8], &[u8]); 1] = [(b":status", b"200")];
    server
        .submit_response(StreamId(1), &response, true)
        .unwrap();
    let mut reply = b"ok\n".to_vec();
    let mut wire = Vec::new();
    let mut send = |server: &mut Session| {
        server
            .send(
                &mut |b| {
                    wire.extend_from_slice(b);
                    Took::Bytes(core::num::NonZeroUsize::new(b.len()).unwrap())
                },
                &mut |_, room| {
                    let n = reply.len();
                    room[..n].copy_from_slice(&reply);
                    reply.clear();
                    BodyRead::Last(n)
                },
                &mut |_| Heard::Fine,
            )
            .unwrap();
    };
    send(&mut server);
    // A GOAWAY goes ahead of what is queued: said after.
    server.goaway(H2Error::NO_ERROR, b"shutdown\0").unwrap();
    send(&mut server);
    let mut data_window = None;
    let mut settings = None;
    let mut at_client = Vec::new();
    client
        .recv(&wire, &mut |_, e| {
            match e {
                Event::Received(Frame {
                    kind: FrameKind::Data { window, .. },
                    ..
                }) => data_window = Some(window.get()),
                Event::Settings {
                    max_concurrent,
                    enable_push,
                } => settings = Some((max_concurrent, enable_push)),
                _ => {}
            }
            at_client.push(own(e));
            Heard::Fine
        })
        .unwrap();
    let told: Vec<&Seen> = at_client
        .iter()
        .filter(|e| matches!(e, Seen::Frame(_) | Seen::Settings | Seen::DataEnd(_)))
        .collect();
    assert_eq!(
        told,
        [
            &Seen::Frame("FRAME[SETTINGS, len=6]".into()),
            &Seen::Settings,
            &Seen::Frame("FRAME[SETTINGS, ack=1]".into()),
            &Seen::Frame("FRAME[HEADERS, len=1, hend=1, eos=0]".into()),
            &Seen::Frame("FRAME[DATA, len=3, eos=1, padlen=0]".into()),
            &Seen::DataEnd(1),
            &Seen::Frame("FRAME[GOAWAY, error=0, reason='shutdown', last_stream=0]".into()),
        ],
        "{at_client:?}"
    );
    // What came is not given back yet; the window is as the client set it.
    assert_eq!(data_window, Some((3, 65536)));
    // The server's limit, and push it did not forbid.
    assert_eq!(settings, Some((9, true)));
}

/// A reset stream and a goaway are told, and the peer's settings read.
#[test]
fn resets_goaways_and_garbage() {
    let mut client = Session::client().unwrap();
    let mut server = Session::server().unwrap();
    client.submit_settings(&[]).unwrap();
    // A server's first frame is its SETTINGS.
    server
        .submit_settings(&[Setting::MaxConcurrentStreams(7)])
        .unwrap();
    let fields: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"x"),
        (b":path", b"/"),
    ];
    client.submit_request(&fields, false, 16).unwrap();
    pump(&mut client, &mut server, &mut Vec::new(), &mut Vec::new());
    server.reset(StreamId(1), H2Error::CANCEL).unwrap();
    server.goaway(H2Error::NO_ERROR, b"").unwrap();
    let mut seen = Vec::new();
    pump(&mut server, &mut client, &mut Vec::new(), &mut seen);
    assert!(seen.contains(&Seen::Reset(1, 8)), "{seen:?}");
    assert!(seen.contains(&Seen::Closed(1, 8)), "{seen:?}");
    assert!(
        seen.iter().any(|e| matches!(e, Seen::GoAway(_, 0))),
        "{seen:?}"
    );
    assert_eq!(client.max_concurrent(), 7);
    assert_eq!(http2_error_text(8), "CANCEL");
    assert!(!version().is_empty());
}

/// A reset asked for once the peer's own closed the stream is not sent,
/// nghttp2 dropping it; one asked for while the stream is open is.
#[test]
fn a_reset_of_a_stream_already_closed_is_not_sent() {
    for closed in [true, false] {
        let mut client = Session::client().unwrap();
        let mut server = Session::server().unwrap();
        client.submit_settings(&[]).unwrap();
        server.submit_settings(&[]).unwrap();
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"x"),
            (b":path", b"/"),
        ];
        let stream = client.submit_request(&fields, true, 16).unwrap();
        // The client's body has not ended: more is to come.
        let mut wire = Vec::new();
        let mut flush = |client: &mut Session| {
            wire.clear();
            client
                .send(
                    &mut |b| {
                        wire.extend_from_slice(b);
                        Took::Bytes(core::num::NonZeroUsize::new(b.len()).unwrap())
                    },
                    &mut |_, _| BodyRead::Later,
                    &mut |_| Heard::Fine,
                )
                .unwrap();
            wire.clone()
        };
        let request = flush(&mut client);
        server.recv(&request, &mut |_, _| Heard::Fine).unwrap();
        server
            .submit_response(stream, &[(b":status", b"431")], false)
            .unwrap();
        let mut seen = Vec::new();
        pump(&mut server, &mut client, &mut Vec::new(), &mut seen);
        if closed {
            server.reset(stream, H2Error::NO_ERROR).unwrap();
            pump(&mut server, &mut client, &mut Vec::new(), &mut seen);
        }
        assert_eq!(seen.contains(&Seen::Closed(1, 0)), closed, "{seen:?}");
        client.reset(stream, H2Error::STREAM_CLOSED).unwrap();
        let sent = flush(&mut client);
        let mut at_server = Vec::new();
        server
            .recv(&sent, &mut |_, e| {
                at_server.push(own(e));
                Heard::Fine
            })
            .unwrap();
        // The frame's type is its fourth byte, RST_STREAM's 3.
        let mut rest = &sent[..];
        let mut resets = 0;
        while let [a, b, c, kind, ..] = *rest {
            resets += usize::from(kind == 3);
            let len = u32::from_be_bytes([0, a, b, c]) as usize;
            rest = &rest[9 + len..];
        }
        assert_eq!(resets, usize::from(!closed), "{sent:?}");
    }
}

/// What hears a read reaches the session reading: a promised stream
/// reset as its promise is heard is, its response, whole behind the
/// promise in the same read, no longer heard.
#[test]
fn a_stream_reset_from_inside_a_read_is_heard_no_more() {
    for whole in [true, false] {
        let mut client = Session::client().unwrap();
        let mut server = Session::server().unwrap();
        client
            .submit_settings(&[Setting::EnablePush(true)])
            .unwrap();
        server.submit_settings(&[]).unwrap();
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"x"),
            (b":path", b"/"),
        ];
        let stream = client.submit_request(&fields, false, 16).unwrap();
        pump(&mut client, &mut server, &mut Vec::new(), &mut Vec::new());
        let promised = server.submit_push_promise(stream, &fields).unwrap();
        if whole {
            server
                .submit_response(promised, &[(b":status", b"404")], false)
                .unwrap();
        }
        let mut wire = Vec::new();
        server
            .send(
                &mut |b| {
                    wire.extend_from_slice(b);
                    Took::Bytes(core::num::NonZeroUsize::new(b.len()).unwrap())
                },
                &mut |_, _| BodyRead::Later,
                &mut |_| Heard::Fine,
            )
            .unwrap();
        let mut seen = Vec::new();
        client
            .recv(&wire, &mut |streams, e| {
                if let Event::Promised { promised, .. } = e {
                    assert_eq!(streams.stream_window(promised), 65535);
                    streams.reset(promised, H2Error::CANCEL).unwrap();
                }
                seen.push(own(e));
                Heard::Fine
            })
            .unwrap();
        // What comes for it after is ignored.
        assert!(seen.ends_with(&[Seen::Promised(1, 2)]), "{seen:?}");
        let mut at_server = Vec::new();
        pump(&mut client, &mut server, &mut Vec::new(), &mut at_server);
        assert!(at_server.contains(&Seen::Reset(2, 8)), "{at_server:?}");
    }
}

/// A server's PUSH_PROMISE reaches a client that takes pushes as its
/// fields, on the stream it is beside, then the promise of its stream.
#[test]
fn a_push_promise_is_told_as_its_fields_then_the_promise() {
    let mut client = Session::client().unwrap();
    let mut server = Session::server().unwrap();
    client
        .submit_settings(&[Setting::EnablePush(true)])
        .unwrap();
    server.submit_settings(&[]).unwrap();
    let fields: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"x"),
        (b":path", b"/"),
    ];
    client.submit_request(&fields, false, 16).unwrap();
    pump(&mut client, &mut server, &mut Vec::new(), &mut Vec::new());
    let promise: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"x"),
        (b":path", b"/pushed"),
    ];
    let promised = server.submit_push_promise(StreamId(1), &promise).unwrap();
    assert_eq!(promised, StreamId(2));
    let mut seen = Vec::new();
    pump(&mut server, &mut client, &mut Vec::new(), &mut seen);
    let push: Vec<&Seen> = seen
        .iter()
        .filter(|e| matches!(e, Seen::PushField(..) | Seen::Promised(..)))
        .collect();
    assert_eq!(
        push,
        [
            &Seen::PushField(1, ":method".into(), "GET".into()),
            &Seen::PushField(1, ":scheme".into(), "https".into()),
            &Seen::PushField(1, ":authority".into(), "x".into()),
            &Seen::PushField(1, ":path".into(), "/pushed".into()),
            &Seen::Promised(1, 2),
        ]
    );
}

/// A stream's side of the client's is done once its last frame went, not
/// as it is queued, and stays open while a body is still to come; a stream
/// the session does not know has nothing more to send.
#[test]
fn a_streams_local_side_closes_as_its_last_frame_goes() {
    let mut client = Session::client().unwrap();
    let mut server = Session::server().unwrap();
    client.submit_settings(&[]).unwrap();
    server.submit_settings(&[]).unwrap();
    let fields: [(&[u8], &[u8]); 4] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"x"),
        (b":path", b"/"),
    ];
    let whole = client.submit_request(&fields, false, 16).unwrap();
    let more = client.submit_request(&fields, true, 16).unwrap();
    // More than its window lets go.
    let mut body = vec![b'x'; 100_000];
    pump(&mut client, &mut server, &mut body, &mut Vec::new());
    assert!(client.local_closed(whole));
    assert!(!client.local_closed(more), "its body is still to come");
    assert!(client.local_closed(StreamId(99)));
}

/// A stream's receive window is set as asked and read back; one grown is
/// told to the peer by the update submitted with it, the calls C makes.
#[test]
fn a_streams_window_is_set_and_grown() {
    let mut client = Session::client().unwrap();
    let mut server = Session::server().unwrap();
    client.submit_settings(&[]).unwrap();
    server.submit_settings(&[]).unwrap();
    let fields: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"x"),
        (b":path", b"/"),
    ];
    let stream = client.submit_request(&fields, false, 16).unwrap();
    pump(&mut client, &mut server, &mut Vec::new(), &mut Vec::new());
    assert_eq!(client.stream_window(stream), 65535);
    client.set_stream_window(stream, 0).unwrap();
    assert_eq!(client.stream_window(stream), 0);
    // Growing it sends the peer the WINDOW_UPDATE by itself: no other is
    // asked for. A consume of nothing finds nothing more to send.
    client.set_stream_window(stream, 1 << 20).unwrap();
    assert_eq!(client.stream_window(stream), 1 << 20);
    client.consume(stream, 0).unwrap();
    assert_eq!(client.stream_window(stream), 1 << 20);
    let mut seen = Vec::new();
    pump(&mut client, &mut server, &mut Vec::new(), &mut seen);
    assert!(seen.contains(&Seen::WindowUpdate), "{seen:?}");
}

/// What is lent between calls reaches the callbacks through the pointer
/// the session was given, written through the owner after that pointer
/// was handed out, as each call lends anew; no session is made, so Miri
/// can check the borrows.
#[test]
fn what_is_lent_reaches_the_callbacks_through_the_user_pointer() {
    let mut lent = UserData::new().unwrap();
    let user = lent.user();
    let mut heard = Vec::new();
    for round in 0..2 {
        let mut events = |_: &mut dyn Streams, e: Event<'_>| {
            heard.push((round, own(e)));
            Heard::Fine
        };
        let events: *mut Hears<'_> = &mut events;
        // SAFETY: lent for the calls below only, taken back after.
        lent.get().events =
            Some(unsafe { core::mem::transmute::<*mut Hears<'_>, *mut EventSink>(events) });
        let mut body = |_: StreamId, room: &mut [u8]| {
            room[..2].copy_from_slice(b"ok");
            BodyRead::Last(2)
        };
        let body: *mut (dyn FnMut(StreamId, &mut [u8]) -> BodyRead + '_) = &mut body;
        // SAFETY: as above.
        lent.get().body = Some(unsafe {
            core::mem::transmute::<
                *mut (dyn FnMut(StreamId, &mut [u8]) -> BodyRead + '_),
                *mut BodySource,
            >(body)
        });
        let settings = Event::Settings {
            max_concurrent: 1,
            enable_push: false,
        };
        let session = NonNull::dangling().as_ptr();
        // SAFETY: the user pointer, its events lent, which reach nothing
        // of the session.
        assert_eq!(unsafe { tell(session, user, settings) }, 0);
        let mut buf = [0u8; 8];
        let mut flags = 0u32;
        // SAFETY: the user pointer, its body lent; a buffer of its
        // length and flags to set. The session and source go unread.
        let n = unsafe {
            read_body(
                ptr::null_mut(),
                1,
                buf.as_mut_ptr(),
                buf.len(),
                &mut flags,
                ptr::null_mut(),
                user,
            )
        };
        assert_eq!((n, &buf[..2]), (2, &b"ok"[..]));
        assert_ne!(flags & sys::NGHTTP2_DATA_FLAG_EOF, 0);
        let taken = lent.get();
        taken.events = None;
        taken.body = None;
    }
    assert_eq!(heard, [(0, Seen::Settings), (1, Seen::Settings)]);
}

/// An HTTP/2 error code's text is nghttp2's for it, as C's messages say
/// it (`nghttp2_http2_strerror`).
#[test]
fn an_error_code_s_text_is_nghttp2_s() {
    assert_eq!(NGHTTP2.error_text(H2Error::CANCEL), "CANCEL");
    assert_eq!(
        NGHTTP2.error_text(H2Error::REFUSED_STREAM),
        "REFUSED_STREAM"
    );
    assert_eq!(NGHTTP2.error_text(H2Error(0xff)), "unknown");
}

/// All that `session` wants sent, each frame told sent, the connection
/// taking at most `most` bytes a call and blocking on every `block`th
/// call: what went, and what was told, `None` where it blocked.
fn send_all(session: &mut Session, most: usize, block: usize) -> (Vec<u8>, Vec<Option<Seen>>) {
    let wire = core::cell::RefCell::new(Vec::new());
    let told = core::cell::RefCell::new(Vec::new());
    let mut calls = 0;
    while session.wants().write {
        session
            .send(
                &mut |b| {
                    calls += 1;
                    if calls % block == 0 {
                        told.borrow_mut().push(None);
                        return Took::Blocked;
                    }
                    let n = b.len().min(most);
                    wire.borrow_mut().extend_from_slice(&b[..n]);
                    Took::Bytes(core::num::NonZeroUsize::new(n).unwrap())
                },
                &mut |_, _| BodyRead::Failed,
                &mut |e| {
                    told.borrow_mut().push(Some(own(e)));
                    Heard::Fine
                },
            )
            .unwrap();
    }
    (wire.into_inner(), told.into_inner())
}

/// A frame is told sent once the connection took all of it: what it took
/// part of, or none of, the session gives again first, sending no other
/// frame before it, as C's send callback has nghttp2 do
/// (`nghttp2_session_send`).
#[test]
fn a_frame_is_told_sent_once_the_connection_took_it_whole() {
    let session = || {
        let mut client = Session::client().unwrap();
        client
            .submit_settings(&[Setting::MaxConcurrentStreams(100)])
            .unwrap();
        client.ping().unwrap();
        client
    };
    let (whole, told) = send_all(&mut session(), usize::MAX, usize::MAX);
    assert_eq!(told.len(), 2, "{told:?}");
    let (cut, told) = send_all(&mut session(), 7, 3);
    assert_eq!(cut, whole);
    let order: Vec<&str> = told
        .iter()
        .map(|t| match t {
            None => "blocked",
            Some(Seen::Sent(f)) if f.starts_with("FRAME[SETTINGS") => "settings",
            Some(Seen::Sent(f)) if f.starts_with("FRAME[PING") => "ping",
            Some(other) => panic!("{other:?}"),
        })
        .collect();
    let blocked_before = |frame: &str| {
        order[..order.iter().position(|o| *o == frame).unwrap()]
            .iter()
            .filter(|o| **o == "blocked")
            .count()
    };
    // Seven bytes a call, every third call blocked: each frame is told
    // only after the calls that blocked it.
    assert!(blocked_before("settings") >= 1, "{order:?}");
    assert!(
        blocked_before("ping") > blocked_before("settings"),
        "{order:?}"
    );
    assert_eq!(order.iter().filter(|o| **o != "blocked").count(), 2);
}

/// A stream's new priority goes in a PRIORITY_UPDATE to a server that says
/// it heeds no weights, and nothing goes to one that has not said so. A
/// weight is taken, whether or not the library sends it: 1.68 does not.
#[test]
fn a_priority_goes_to_a_server_that_heeds_no_weights() {
    let fields: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
    ];
    let sent = |client: &mut Session| {
        let mut wire = Vec::new();
        client
            .send(
                &mut |b| {
                    wire.extend_from_slice(b);
                    Took::Bytes(core::num::NonZeroUsize::new(b.len()).unwrap())
                },
                &mut |_, _| BodyRead::Last(0),
                &mut |_| Heard::Fine,
            )
            .unwrap();
        wire
    };
    // SETTINGS_NO_RFC7540_PRIORITIES, 9, is 1, or not said.
    let heeds_none: &[u8] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 1];
    let says_nothing: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
    let update: &[u8] = b"\0\0\x0a\x10\0\0\0\0\0\0\0\0\x01u=1, i";
    for (settings, want) in [(says_nothing, &[][..]), (heeds_none, update)] {
        let mut client = Session::client().unwrap();
        client.submit_settings(&[]).unwrap();
        client.recv(settings, &mut |_, _| Heard::Fine).unwrap();
        let stream = client.submit_request(&fields, false, 16).unwrap();
        sent(&mut client);
        let priority = curl_core::options::Priority {
            urgency: curl_core::options::Urgency::new(1).unwrap(),
            incremental: true,
        };
        client.submit_priority(stream, priority).unwrap();
        assert_eq!(sent(&mut client), want);
        client.submit_weight(stream, 32).unwrap();
    }
}
