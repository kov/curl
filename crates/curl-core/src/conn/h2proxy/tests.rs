use super::*;

/// The proxy's answer is held to C's limit exactly (`Curl_dynhds_add`
/// under `Curl_http_resp_make`): a mebibyte of names and values over all
/// its fields, and no limit on their count; a field that fills what is
/// left is kept, one byte more is not.
#[test]
fn a_proxy_s_answer_is_held_to_c_s_limit_at_its_edges() {
    let max = Answer::MAX_BYTES;
    let mut a = Answer::new(200);
    assert_eq!(a.add(b"a", &vec![b'x'; max / 2 - 1]), Ok(()));
    let left = max - max / 2;
    assert_eq!(a.add(b"b", &vec![b'x'; left]), Err(OutOfMemory));
    assert_eq!(a.add(b"b", &vec![b'x'; left - 1]), Ok(()));
    assert_eq!(a.add(b"c", b""), Err(OutOfMemory));

    // A name alone filling the room is kept; one longer than it is not.
    let mut a = Answer::new(200);
    assert_eq!(a.add(&vec![b'n'; max + 1], b""), Err(OutOfMemory));
    assert_eq!(a.add(&vec![b'n'; max], b""), Ok(()));

    let mut a = Answer::new(200);
    for _ in 0..10_000 {
        assert_eq!(a.add(b"a", b"b"), Ok(()));
    }
}

/// The tunnel's stream closed with an error is one the proxy reset, as
/// C's `proxy_h2_on_stream_close` takes it, even with no RST_STREAM
/// before, as when a GOAWAY refuses it; closed with none, it is not.
#[test]
fn a_tunnel_closed_with_an_error_was_reset() {
    for (error, reset) in [(H2Error::REFUSED_STREAM, true), (H2Error::NO_ERROR, false)] {
        let mut t = Tunnel::new();
        t.stream = Some(StreamId(1));
        let closed = Event::Closed {
            stream: StreamId(1),
            error,
        };
        assert_eq!(t.heard(&closed), Ok(Heard::Fine));
        assert_eq!((t.closed, t.error, t.reset), (true, error, reset));
    }
}

/// The tunnel's DATA as a proxy sends it: `len` bytes counting on from
/// `from`, so bytes out of place show.
fn counting(from: usize, len: usize) -> Vec<u8> {
    (from..from + len).map(|i| (i % 251) as u8).collect()
}

/// What the tunnel holds is stored in about as much again, however long
/// the download: a read that leaves some of a DATA held while the next
/// comes lets go of what it read, as C's buffer frees each chunk read
/// (`recvbuf`). Each DATA here comes with half the one before still held,
/// so what is held never runs dry for the buffer to start over at.
#[test]
fn what_the_tunnel_read_is_let_go_of_while_more_comes() {
    const DATA: usize = 16 * 1024;
    let mut t = Tunnel::new();
    t.stream = Some(StreamId(1));
    let (mut came, mut taken) = (0, 0);
    let mut buf = vec![0; DATA];
    for round in 0..100 {
        let bytes = counting(came, DATA);
        came += DATA;
        let data = Event::Data {
            stream: StreamId(1),
            bytes: &bytes,
        };
        assert_eq!(t.heard(&data), Ok(Heard::Fine));
        let want = if round == 0 { DATA / 2 } else { DATA };
        assert_eq!(t.take(&mut buf[..want]), want);
        assert_eq!(buf[..want], counting(taken, want), "round {round}");
        taken += want;
        assert_eq!(t.held().len(), DATA / 2);
        let held_most = DATA + DATA / 2;
        assert!(
            t.stored() <= 4 * (held_most + DATA),
            "round {round}: {} stored for {} held",
            t.stored(),
            t.held().len()
        );
    }
}

/// The layer under the tunnel: alive, with nothing to read or send.
#[derive(Debug)]
struct Under;

impl Part<Below<'_>> for Under {
    fn is_alive(&mut self, _: &mut dyn LayerCx, _: Below<'_>) -> Alive {
        Alive::Alive {
            input_pending: false,
        }
    }
}

impl Layer for Under {
    fn reuse(&self) -> Reuse {
        Reuse::Fit
    }

    fn recv(&mut self, _: &mut dyn LayerCx, _: Below<'_>, _: &mut [u8]) -> io::Result<Recv> {
        Ok(Recv::WouldBlock)
    }

    fn send(&mut self, _: &mut dyn LayerCx, _: Below<'_>, _: &[u8]) -> io::Result<Sent> {
        Ok(Sent::WouldBlock)
    }
}

/// A tunnel whose proxy closes as its goodbye is said has shut down, its
/// session wanting to read still; one whose proxy says nothing yet waits.
#[test]
fn a_tunnel_s_goodbye_ends_with_its_proxy_s_connection() {
    use crate::conn::quic::tests::Scripted;
    use crate::tls::Notes;

    /// Takes what is sent, and has nothing to read, or ends.
    #[derive(Debug)]
    struct Taking {
        ends: bool,
    }

    impl Part<Below<'_>> for Taking {}

    impl Layer for Taking {
        fn reuse(&self) -> Reuse {
            Reuse::Fit
        }

        fn recv(&mut self, _: &mut dyn LayerCx, _: Below<'_>, _: &mut [u8]) -> io::Result<Recv> {
            Ok(match self.ends {
                true => Recv::Eof,
                false => Recv::WouldBlock,
            })
        }

        fn send(&mut self, _: &mut dyn LayerCx, _: Below<'_>, bytes: &[u8]) -> io::Result<Sent> {
            Ok(Sent::Bytes(bytes.len().try_into().expect("some bytes")))
        }
    }

    for (ends, expected) in [(true, Parting::Done), (false, Parting::Waiting)] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = TunnelState::Established;
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Taking { ends })];
        let stream = p.session.submit_request(&[], true, DEFAULT_WEIGHT);
        p.tunnel.stream = Some(stream.unwrap());
        let shut = p.shutdown(&mut Notes::default(), Below::new(&mut layers, &socket));
        assert_eq!(shut, Ok(expected), "ends {ends}");
        assert!(p.sent_goaway && !p.over());
    }
}

/// The end of what goes, with no bytes, is a send of none into the
/// tunnel, as C's `cf_h2_proxy_send` makes one of `len` 0, ignoring its
/// `eos`: none held for the stream, the session read and what it holds
/// sent on, and traced with the windows and buffers; a tunnel closed
/// fails it. The C build, a GET of a 65536-byte query through h2o's
/// HTTP/2 proxy to a server that answers late, traces "cf_send(),
/// bufq_write 0, 0" and "[1] cf_send(len=0) -> 0, 0, h2 windows ..."
/// after "sending last upload chunk of 0 bytes".
#[test]
fn the_end_of_what_goes_is_a_send_of_none_into_the_tunnel() {
    use crate::conn::quic::tests::Scripted;
    use crate::tls::Notes;
    for closed in [false, true] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = TunnelState::Established;
        p.tunnel.stream = Some(StreamId(1));
        p.tunnel.closed = closed;
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under)];
        let mut notes = Notes::default();
        let went = p.send_end(&mut notes, Below::new(&mut layers, &socket));
        assert_eq!(went.is_ok(), !closed, "closed {closed}");
        if !closed {
            assert!(went.unwrap());
        }
        assert!(p.tunnel.send.is_empty(), "none is held");
        let sends: Vec<&String> = notes.0.iter().filter(|l| l.contains("cf_send")).collect();
        let want = if closed {
            vec!["trace: [1] cf_send(len=0) -> 55, 0, h2 windows "]
        } else {
            vec![
                "trace: cf_send(), bufq_write 0, 0",
                "trace: [1] cf_send(len=0) -> 0, 0, h2 windows ",
            ]
        };
        assert_eq!(sends.len(), want.len(), "closed {closed}: {sends:?}");
        for (said, want) in sends.iter().zip(want) {
            assert!(said.starts_with(want), "closed {closed}: {sends:?}");
        }
    }
}

/// A layer under the tunnel whose connection never runs dry: each read
/// is `size` bytes, or as much as is asked if less, one PING frame of
/// the fake library's, until `most` have been read.
#[derive(Debug)]
struct Flood {
    reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    most: usize,
    size: usize,
}

impl Part<Below<'_>> for Flood {}

impl Layer for Flood {
    fn reuse(&self) -> Reuse {
        Reuse::Fit
    }

    fn recv(&mut self, _: &mut dyn LayerCx, _: Below<'_>, buf: &mut [u8]) -> io::Result<Recv> {
        let reads = 1 + self
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if reads > self.most {
            return Ok(Recv::WouldBlock);
        }
        let n = self.size.min(buf.len());
        let (line, end) = buf[..n].split_at_mut(n - 1);
        line.fill(b' ');
        line[0] = b'P';
        end[0] = b'\n';
        Ok(Recv::Data(std::num::NonZeroUsize::new(n).unwrap()))
    }

    fn send(&mut self, _: &mut dyn LayerCx, _: Below<'_>, _: &[u8]) -> io::Result<Sent> {
        Ok(Sent::WouldBlock)
    }
}

/// A proxy whose frames come as fast as they are read gives the others
/// their turn: one read of the connection takes in 16 KiB before the
/// tunnel is established, however small its reads, the tunnel's window
/// after, and its transfer is marked to run again
/// (`proxy_h2_progress_ingress`).
#[test]
fn a_proxy_s_flood_of_frames_gives_the_others_their_turn() {
    use crate::conn::quic::tests::Scripted;
    for (state, size, reads) in [
        (TunnelState::Connect, CHUNK, 1),
        (TunnelState::Connect, 1024, 16),
        (
            TunnelState::Established,
            CHUNK,
            TUNNEL_WINDOW as usize / CHUNK,
        ),
    ] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = state;
        let socket = Scripted::default();
        let reads_made = std::sync::Arc::default();
        let flood = Flood {
            reads: std::sync::Arc::clone(&reads_made),
            most: 1000,
            size,
        };
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(flood)];
        let mut asked = crate::conn::h3proxy::tests::Asked::new(false);
        assert_eq!(
            p.ingress(&mut asked, Below::new(&mut layers, &socket)),
            Ok(())
        );
        let made = reads_made.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(made, reads, "{state:?} {size}");
        let marked = asked.calls.iter().filter(|c| *c == "mark_dirty").count();
        assert_eq!(marked, 1, "{state:?} {size}");
    }
}

/// An idle tunnel holding data the origin sent has input pending, which
/// a connection about to be reused must not have, whether or not the
/// layers below have any (`proxy_h2_connisalive`, upstream daeacceb47).
#[test]
fn a_tunnel_holding_the_origin_s_data_has_input_pending() {
    use crate::conn::quic::tests::Scripted;
    use crate::tls::Notes;
    for held in [false, true] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = TunnelState::Established;
        p.tunnel.stream = Some(StreamId(1));
        if held {
            let data = Event::Data {
                stream: StreamId(1),
                bytes: b"HTTP/1.1 200 OK\r\n\r\n",
            };
            assert_eq!(p.tunnel.heard(&data), Ok(Heard::Fine));
        }
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under)];
        let mut notes = Notes::default();
        let alive = p.is_alive(&mut notes, Below::new(&mut layers, &socket));
        assert_eq!(
            alive,
            Alive::Alive {
                input_pending: held
            },
            "held {held}"
        );
        // Said as C says it (daeacceb47).
        let said = format!(
            "trace: [0] conn alive -> 1, input_pending={}",
            u8::from(held)
        );
        assert!(notes.0.contains(&said), "{:?}", notes.0);
    }
}

/// An idle tunnel whose stream the proxy ended, closed, reset or refused
/// is dead though its session goes on, as a socket the origin closed is,
/// so that no transfer is sent into it. C's is alive, and the first send
/// over it fails.
#[test]
fn a_tunnel_whose_stream_is_over_is_dead() {
    use crate::conn::quic::tests::Scripted;
    use crate::tls::Notes;
    let stream = StreamId(1);
    let no_error = H2Error::NO_ERROR;
    let cancel = H2Error(8);
    for (event, dead) in [
        (
            Event::WindowUpdate {
                stream: Some(stream),
            },
            false,
        ),
        (Event::DataEnd { stream }, true),
        (
            Event::HeadersDone {
                stream,
                end_stream: true,
            },
            true,
        ),
        (
            Event::HeadersDone {
                stream,
                end_stream: false,
            },
            false,
        ),
        (
            Event::Closed {
                stream,
                error: no_error,
            },
            true,
        ),
        (
            Event::Reset {
                stream,
                error: cancel,
            },
            true,
        ),
    ] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = TunnelState::Established;
        p.tunnel.stream = Some(stream);
        p.tunnel.answer = Some(Answer::new(200));
        assert_eq!(p.tunnel.heard(&event), Ok(Heard::Fine));
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under)];
        let alive = p.is_alive(&mut Notes::default(), Below::new(&mut layers, &socket));
        assert_eq!(alive == Alive::Dead, dead, "{event:?}");
    }
    for (last, dead) in [(0, true), (1, false)] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = TunnelState::Established;
        p.tunnel.stream = Some(stream);
        p.goaway = Some(StreamId(last));
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under)];
        let alive = p.is_alive(&mut Notes::default(), Below::new(&mut layers, &socket));
        assert_eq!(alive == Alive::Dead, dead, "last {last}");
    }
}

/// A read has data pending where the session's input holds bytes, or an
/// established tunnel holds what the origin sent; what a tunnel not yet
/// established holds is the proxy's answer, which no read gives
/// (`cf_h2_proxy_data_pending`).
#[test]
fn a_read_has_data_pending_where_the_tunnel_gives_some() {
    use crate::conn::quic::tests::Scripted;
    for (state, held, input, pending) in [
        (TunnelState::Established, false, false, false),
        (TunnelState::Established, true, false, true),
        (TunnelState::Connect, true, false, false),
        (TunnelState::Connect, false, true, true),
        (TunnelState::Established, false, true, true),
    ] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = state;
        p.tunnel.stream = Some(StreamId(1));
        if held {
            let data = Event::Data {
                stream: StreamId(1),
                bytes: b"HTTP/1.1 200 OK\r\n\r\n",
            };
            assert_eq!(p.tunnel.heard(&data), Ok(Heard::Fine));
        }
        if input {
            p.input.extend_from_slice(b"\0");
        }
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under)];
        assert_eq!(
            p.data_pending(Below::new(&mut layers, &socket)),
            pending,
            "{state:?} held {held} input {input}"
        );
    }
}

/// A tunnel whose session a fatal failure ended is dead, whatever is
/// below, and shuts down at once, saying no goodbye it could not send
/// (`Curl_ngh2_valid` in `cf_h2_proxy_is_alive` and
/// `cf_h2_proxy_shutdown`); before, it is alive, and says GOAWAY.
#[test]
fn a_tunnel_whose_session_ended_is_dead_and_says_no_goodbye() {
    use crate::conn::quic::tests::Scripted;
    use crate::tls::Notes;
    for ended in [false, true] {
        let mut p = H2Proxy::open(&crate::http2::fake::FakeH2, 100).unwrap();
        p.tunnel.state = TunnelState::Established;
        if ended {
            // A frame its reader fails ends the session, as nghttp2's
            // callback failure does.
            let read = p.session.recv(b"S\n", &mut |_, _| Heard::Failed);
            assert!(read.is_err_and(|e| e.fatal), "{read:?}");
        }
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under)];
        let mut notes = Notes::default();
        let alive = p.is_alive(&mut notes, Below::new(&mut layers, &socket));
        let expected = if ended {
            Alive::Dead
        } else {
            Alive::Alive {
                input_pending: false,
            }
        };
        assert_eq!(alive, expected, "ended {ended}");
        let said = format!(
            "trace: [0] conn alive -> {}, input_pending=0",
            u8::from(!ended)
        );
        assert!(notes.0.contains(&said), "{:?}", notes.0);
        let shut = p.shutdown(&mut notes, Below::new(&mut layers, &socket));
        if ended {
            assert_eq!(shut, Ok(Parting::Done));
            assert!(!p.sent_goaway);
        } else {
            assert!(shut.is_ok(), "{shut:?}");
            assert!(p.sent_goaway);
        }
    }
}
