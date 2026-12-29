use super::*;
use crate::conn::layer::Silent;
use crate::conn::quic::tests::{Act, Scripted};
use crate::http3::fake::{FakeHttp3, Script};
use crate::http3::{ClientSetup, Flavour, Http3};
use crate::time::{Clock, ManualClock, SharedClock};
use crate::tls::Notes;
use curl_alloc::Lock;
use std::sync::Arc;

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
    let mut cx = Silent(ManualClock::new().unwrap().now());
    let mut t = Tunnel::new();
    t.life = Life::Open {
        stream: StreamId(0),
        flow_blocked: false,
    };
    let (mut came, mut taken) = (0, 0);
    let mut buf = vec![0; DATA];
    for round in 0..100 {
        let bytes = counting(came, DATA);
        came += DATA;
        let heard = t.heard(&mut cx, StreamId(0), &StreamEvent::Data(&bytes));
        assert_eq!(heard, Heard::Fine);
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

fn data(stream: i64, bytes: &[u8]) -> (StreamId, StreamEvent<'_>) {
    (StreamId(stream), StreamEvent::Data(bytes))
}

fn header<'a>(
    stream: i64,
    name: &'a [u8],
    value: &'a [u8],
    status: bool,
) -> (StreamId, StreamEvent<'a>) {
    let event = StreamEvent::Header {
        name,
        value,
        status,
    };
    (StreamId(stream), event)
}

fn open(stream: i64, flow_blocked: bool) -> Life {
    Life::Open {
        stream: StreamId(stream),
        flow_blocked,
    }
}

fn gone(stream: i64) -> Life {
    Life::Closed {
        stream: StreamId(stream),
        reset: None,
    }
}

fn tunnel_on(stream: i64) -> Tunnel {
    let mut tunnel = Tunnel::new();
    tunnel.life = open(stream, false);
    tunnel
}

/// What `tunnel` makes of `event` on its stream.
fn hear(
    tunnel: &mut Tunnel,
    cx: &mut dyn LayerCx,
    (stream, event): (StreamId, StreamEvent<'_>),
) -> Heard {
    tunnel.heard(cx, stream, &event)
}

/// Whether `tunnel`'s answer is final.
fn answered(tunnel: &Tunnel) -> bool {
    matches!(tunnel.answer, Answering::Final(_))
}

/// The tunnel's stream is blocked by the proxy's flow control from the
/// word it is to the word it is not (`quic_flow_blocked`); another
/// stream's word leaves it be.
#[test]
fn a_tunnel_s_flow_is_blocked_as_its_stream_is() {
    let mut cx = Silent(ManualClock::new().unwrap().now());
    let mut t = tunnel_on(4);
    let told = [
        (4, StreamEvent::Blocked, true),
        (8, StreamEvent::Unblocked, true),
        (4, StreamEvent::Unblocked, false),
        (8, StreamEvent::Blocked, false),
    ];
    for (stream, event, blocked) in told {
        assert_eq!(t.heard(&mut cx, StreamId(stream), &event), Heard::Fine);
        assert_eq!(t.life, open(4, blocked), "after {event:?} of {stream}");
    }
}

/// The stream's id as the traces say it, -1 once it is gone.
#[test]
fn a_tunnel_s_id_is_its_stream_s_or_minus_one() {
    let mut tunnel = Tunnel::new();
    assert_eq!(tunnel.id(), -1);
    tunnel.life = open(4, false);
    assert_eq!(tunnel.id(), 4);
}

/// The tunnel's DATA are held for the layer above, each traced as C
/// traces it, and its receive window opened to what is held allowing
/// for 512 KiB again (`cf_h3_proxy_upd_rx_win`): at once from the
/// initial 32 KiB, then by what the layer above reads.
#[test]
fn a_tunnel_s_window_is_kept_open_to_what_it_holds() {
    let mut notes = Notes::default();
    let mut tunnel = tunnel_on(4);
    assert_eq!(
        hear(&mut tunnel, &mut notes, data(4, &[1; 1000])),
        Heard::Fine
    );
    assert_eq!(
        hear(&mut tunnel, &mut notes, data(4, &[2; 1000])),
        Heard::Fine
    );
    assert_eq!(
        notes.0,
        [
            "trace: [cb_h3_proxy_recv_data] [4] DATA len=1000, total=1000",
            "trace: [4] DATA len=1000, rx win=31768",
            "trace: [4] rx window, extend 31768 (buffered 1000) by 491520 bytes",
            "trace: [cb_h3_proxy_recv_data] [4] DATA len=1000, total=2000",
            "trace: [4] DATA len=1000, rx win=522288",
        ]
    );
    assert_eq!(tunnel.held().len(), 2000);
    assert_eq!(tunnel.held()[..1000], [1; 1000]);
    assert_eq!(tunnel.rx_offset_max, 512 * 1024);
    assert_eq!(tunnel.extend, 491_520);
    // The layer above reads some: the window opens by as much.
    notes.0.clear();
    assert_eq!(tunnel.take(&mut [0; 1500]), 1500);
    tunnel.update_window(&mut notes);
    assert_eq!(
        notes.0,
        ["trace: [4] rx window, extend 522288 (buffered 500) by 1500 bytes"]
    );
    assert_eq!(tunnel.rx_offset_max, 512 * 1024 + 1500);
    assert_eq!(tunnel.extend, 491_520 + 1500);
    // What is read is let go before the next DATA are kept.
    assert_eq!(tunnel.take(&mut [0; 500]), 500);
    hear(&mut tunnel, &mut notes, data(4, &[3; 10]));
    assert_eq!(tunnel.held(), [3; 10]);
    // A stream gone opens nothing.
    notes.0.clear();
    tunnel.life = gone(4);
    let held = tunnel.held().len();
    assert_eq!(tunnel.take(&mut vec![0; held]), held);
    tunnel.update_window(&mut notes);
    assert!(notes.0.is_empty());
}

/// A window is opened no further than the offset's limit, and not at
/// all once it is there.
#[test]
fn a_tunnel_s_window_stops_at_the_largest_offset() {
    let mut notes = Notes::default();
    let mut tunnel = tunnel_on(0);
    tunnel.rx_offset = u64::MAX - 100;
    tunnel.rx_offset_max = u64::MAX - 100;
    tunnel.update_window(&mut notes);
    assert_eq!(
        notes.0,
        ["trace: [0] rx window, extend 0 (buffered 0) by 100 bytes"]
    );
    assert_eq!(tunnel.rx_offset_max, u64::MAX);
    notes.0.clear();
    tunnel.rx_offset = u64::MAX;
    tunnel.update_window(&mut notes);
    assert!(notes.0.is_empty());
    assert_eq!(tunnel.extend, 100);
}

/// The answer read is the stream's own, an interim one's replaced by
/// the next, and the final one's fields are all it has: another
/// stream's, and fields after it, are let be.
#[test]
fn a_tunnel_s_answer_is_its_stream_s_final_one() {
    let mut notes = Notes::default();
    let mut tunnel = tunnel_on(0);
    let done = (StreamId(0), StreamEvent::HeadersDone);
    for event in [
        header(0, b":status", b"103", true),
        header(0, b"link", b"</a>", false),
        (StreamId(0), StreamEvent::HeadersDone),
    ] {
        assert_eq!(hear(&mut tunnel, &mut notes, event), Heard::Fine);
    }
    assert!(!answered(&tunnel), "a 103 is interim");
    for event in [
        header(0, b":status", b"200", true),
        header(4, b"other", b"stream", false),
        header(0, b"via", b"proxy", false),
        done,
        header(0, b"after", b"final", false),
        header(4, b":status", b"500", true),
    ] {
        assert_eq!(hear(&mut tunnel, &mut notes, event), Heard::Fine);
    }
    let Answering::Final(Some(answer)) = &tunnel.answer else {
        panic!("the final answer is read");
    };
    assert_eq!(answer.status, 200);
    assert_eq!(answer.fields, [(b"via".to_vec(), b"proxy".to_vec())]);
    assert_eq!(
        notes.0,
        [
            "trace: [0] header: link: </a>",
            "trace: [0] end_headers, status=103",
            "trace: [0] header: via: proxy",
            "trace: [0] end_headers, status=200",
        ]
    );
}

/// A context that notes each call it is asked, and answers each with
/// `yes` or something of its own.
pub(crate) struct Asked {
    pub(crate) calls: Vec<String>,
    yes: bool,
    report: crate::report::TransferReport,
    room: crate::conn::quic::RecvRoom,
}

impl Asked {
    pub(crate) fn new(yes: bool) -> Asked {
        Asked {
            calls: Vec::new(),
            yes,
            report: crate::report::TransferReport::default(),
            room: crate::lent::Lent::new(None),
        }
    }
}

impl LayerCx for Asked {
    fn now(&self) -> Instant {
        crate::time::Clock::now(&crate::time::ManualClock::new().unwrap())
    }
    fn trace(&mut self) -> Option<&mut dyn crate::conn::layer::Trace> {
        Some(self)
    }
    fn failures(&mut self) -> Option<&mut dyn crate::conn::layer::Failures> {
        Some(self)
    }
    fn transfer(&mut self) -> Option<&mut dyn crate::conn::layer::ForTransfer> {
        Some(self)
    }
    fn tls_sessions(&mut self) -> Option<&mut dyn crate::conn::layer::TlsSessions> {
        if self.yes { Some(self) } else { None }
    }
    fn early_data(&mut self) -> Option<&mut dyn crate::conn::layer::EarlyData> {
        Some(self)
    }
    fn quic_timer(&mut self) -> Option<&mut dyn crate::conn::layer::QuicTimer> {
        Some(self)
    }
    fn h3_event(&mut self, stream: StreamId, _: &StreamEvent<'_>) -> Heard {
        self.calls.push(format!("h3_event {}", stream.0));
        Heard::Failed
    }
    fn recv_room(&mut self) -> Option<&mut crate::conn::quic::RecvRoom> {
        self.yes.then_some(&mut self.room)
    }

    fn recv_buf(&mut self) -> Option<&mut crate::conn::buf::XferBuf> {
        None
    }
}

impl crate::conn::layer::Trace for Asked {
    fn line(&mut self, _: Component, line: std::fmt::Arguments<'_>) {
        self.calls.push(format!("of {line}"));
    }
    fn line_with(&mut self, _: Component, parts: &[&[u8]]) {
        self.calls
            .push(format!("of {}", String::from_utf8_lossy(&parts.concat())));
    }
    fn info_line(&mut self, line: std::fmt::Arguments<'_>) {
        self.calls.push(format!("info {line}"));
    }
    fn info_line_with(&mut self, parts: &[&[u8]]) {
        self.calls
            .push(format!("info {}", String::from_utf8_lossy(&parts.concat())));
    }
    fn says_info(&self) -> bool {
        self.yes
    }
}

impl crate::conn::layer::Failures for Asked {
    fn keep(&mut self, kind: ErrorKind, why: std::fmt::Arguments<'_>) -> ErrorKind {
        self.calls.push(format!("fails {why}"));
        kind
    }
    fn keep_with(&mut self, kind: ErrorKind, parts: &[&[u8]]) -> ErrorKind {
        self.calls.push(format!(
            "fails {}",
            String::from_utf8_lossy(&parts.concat())
        ));
        kind
    }
    fn keep_errno(&mut self, e: &io::Error) {
        self.calls.push(format!("socket_failed {e}"));
    }
}

impl crate::conn::layer::ForTransfer for Asked {
    fn debug_bytes(&mut self, kind: crate::handler::DebugKind, bytes: &[u8]) {
        self.calls.push(format!("bytes {kind:?} {bytes:?}"));
    }
    fn has_debug_handler(&self) -> bool {
        self.yes
    }
    fn certinfo_report(&mut self) -> Option<&mut crate::report::TransferReport> {
        Some(&mut self.report)
    }
    fn peer_verified(&mut self, filter: Component, result: i64) {
        self.calls.push(format!("tls_verified {filter:?} {result}"));
    }
    fn hand_tls_context(
        &mut self,
        _: &crate::handler::Handler<dyn crate::handler::TlsContextHandler>,
        _: crate::tls::TlsNative<'_>,
    ) -> Result<(), ErrorKind> {
        Err(ErrorKind::SslEngineInitfailed)
    }
    fn stop_recv(&mut self) {
        self.calls.push("pause_recv".to_string());
    }
    fn mark_dirty(&mut self) {
        self.calls.push("mark_dirty".to_string());
    }
    fn seconds_since_1970(&self) -> i64 {
        1_700_000_000
    }
}

impl crate::conn::layer::TlsSessions for Asked {
    fn with_cache(
        &mut self,
        _: &mut dyn FnMut(&mut crate::tls::SessionCache, &mut dyn crate::conn::layer::SessionSays),
    ) {
        self.calls.push("tls_sessions".to_string());
    }
}

impl crate::conn::layer::EarlyData for Asked {
    fn early_sent(&mut self, sent: i64) {
        self.calls.push(format!("early_sent {sent}"));
    }

    fn connected_late(&mut self) {
        self.calls.push("connected_late".to_string());
    }
}

impl crate::conn::layer::QuicTimer for Asked {
    fn due_in(&mut self, wait: std::time::Duration) {
        self.calls.push(format!("quic_due {wait:?}"));
    }
    fn due_no_later(&mut self, wait: std::time::Duration) {
        self.calls.push(format!("quic_due_no_later {wait:?}"));
    }
}

/// A call into the proxy's connection says to the transfer all it is
/// told and answers as the transfer does, but for its streams'
/// events, which are the tunnel's.
#[test]
fn a_call_into_the_proxy_s_connection_is_the_transfer_s() {
    use crate::conn::io::{Conversation, FakeNet, Peer};
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let mut net = FakeNet::new(crate::time::ManualClock::new().unwrap())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, Conversation::new(b"", false));
    let socket = crate::conn::io::dial(&mut net, at);
    for yes in [true, false] {
        let mut asked = Asked {
            calls: Vec::new(),
            yes,
            report: crate::report::TransferReport::default(),
            room: crate::lent::Lent::new(None),
        };
        let report: *const crate::report::TransferReport = &asked.report;
        let mut tunnel = tunnel_on(0);
        let mut over = Tunnelled {
            cx: &mut asked,
            socket: &*socket,
            tunnel: &mut tunnel,
        };
        assert_eq!(over.debugs(), yes);
        assert_eq!(over.verbose(), yes);
        assert_eq!(over.has_tls_sessions(), yes);
        assert_eq!(over.unix_time(), 1_700_000_000);
        // The proxy's connection receives in the transfer's room.
        assert_eq!(over.recv_room().is_some(), yes);
        assert!(std::ptr::eq(over.certinfo_report().unwrap(), report));
        let native = crate::tls::TlsNative::other(std::ptr::NonNull::dangling(), None);
        let handler = crate::tls::ContextSetup::keyed_for_tests(crate::handler::SetupKey::new(1));
        let handler = match &handler {
            crate::tls::ContextSetup::Keyed(_, h) | crate::tls::ContextSetup::Own(h) => h.clone(),
        };
        let handed = over
            .transfer()
            .map(|t| t.hand_tls_context(&handler, native));
        assert_eq!(handed, Some(Err(ErrorKind::SslEngineInitfailed)));
        over.info(format_args!("said"));
        over.socket_failed(&io::Error::other("gone"));
        over.bytes(crate::handler::DebugKind::DataIn, b"in");
        over.tls_verified(Component::H3Proxy, 18);
        over.pause_recv();
        over.with_tls_sessions(&mut |_, _| {});
        // What its handshake sent early is counted for the transfer,
        // which it does not time (`CF_TYPE_PROXY`).
        over.proxy_early_done(7);
        over.quic_due(std::time::Duration::from_millis(5));
        assert_eq!(
            over.h3_event(StreamId(0), &StreamEvent::Data(b"tunnelled")),
            Heard::Fine
        );
        let sessions = if yes { &["tls_sessions"][..] } else { &[][..] };
        let calls = [
            &["info said", "socket_failed gone", "bytes DataIn [105, 110]"][..],
            &["tls_verified H3Proxy 18", "pause_recv"][..],
            sessions,
            &[
                "early_sent 7",
                "quic_due 5ms",
                "of [cb_h3_proxy_recv_data] [0] DATA len=9, total=9",
                "of [0] DATA len=9, rx win=32759",
                "of [0] rx window, extend 32759 (buffered 9) by 491520 bytes",
            ][..],
        ]
        .concat();
        assert_eq!(asked.calls, calls);
        assert_eq!(tunnel.held(), b"tunnelled");
    }
}

/// The tunnel over a connection to the proxy made by the fake library
/// running `script`, its handshake not begun, and the clock it reads.
fn proxy(script: &Arc<Lock<Script>>) -> (H3Proxy, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let remote = std::net::SocketAddr::from(([127, 0, 0, 1], 443));
    let setup = ClientSetup {
        local: std::net::SocketAddr::from(([127, 0, 0, 1], 40000)),
        remote,
        now: clock.now(),
        handshake_timeout: std::time::Duration::from_secs(10),
        max_window: 1 << 20,
        stream_window: 1 << 15,
        qlog: None,
    };
    let conn = FakeHttp3::new(script.clone())
        .client(
            &setup,
            crate::tls::QuicSession::new(crate::tls::fake::quic_session().unwrap()),
        )
        .unwrap();
    let identity =
        crate::tls::TlsIdentity::of(&Default::default(), crate::tls::CaDefaults::NONE).unwrap();
    let origin =
        crate::conn::Peer::new(crate::proto::http::HTTPS, b"proxy.test".to_vec(), 443, None);
    let peer =
        crate::tls::SessionPeer::new(&identity, &origin, None, &"test", crate::conn::Dial::Quic)
            .unwrap();
    let shared = SharedClock::new(Box::new(clock.clone())).unwrap();
    let quic = Quic::new(
        conn,
        peer,
        Default::default(),
        remote,
        shared,
        H3P,
        Flavour::Ngtcp2,
    )
    .unwrap();
    (H3Proxy::new(Box::new(quic), false), clock)
}

/// The layer under the tunnel: alive, with nothing to read or send,
/// and data pending if `pending`.
#[derive(Debug)]
struct Under {
    pending: bool,
}

impl Part<Below<'_>> for Under {
    fn data_pending(&self, _: Below<'_>) -> bool {
        self.pending
    }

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

/// Hold a packet the socket will not take: the connection then has
/// something to send.
fn hold_a_packet(p: &mut H3Proxy, script: &Arc<Lock<Script>>) {
    script.lock().unwrap().out.extend([vec![9; 100], vec![]]);
    let socket = Scripted::default();
    socket.sends.lock().unwrap().push_back(Act::Block);
    p.egress(&mut Notes::default(), &socket).unwrap();
}

/// The poll asks to read for a window shut, the connection's or the
/// stream's, and to write while the stream may or packets wait; with
/// no stream it is left as it is (`cf_h3_proxy_adjust_pollset`).
#[test]
fn a_tunnel_s_poll_is_as_its_windows_say() {
    let script = Script::new();
    let (mut p, _) = proxy(&script);
    let (none, r, w, rw) = (
        Events::NONE,
        Events::IN,
        Events::OUT,
        Events::IN | Events::OUT,
    );
    p.tunnel.life = open(0, false);
    for wanted in [none, r, w, rw] {
        assert_eq!(p.adjust_pollset(wanted), wanted);
    }
    // The stream may send no more: a send waits on reading.
    p.tunnel.life = open(0, true);
    assert_eq!(p.adjust_pollset(w), r);
    assert_eq!(p.adjust_pollset(rw), r);
    assert_eq!(p.adjust_pollset(r), r);
    p.tunnel.life = open(0, false);
    // The connection may send no more: a send reads too.
    script.lock().unwrap().no_send_room = true;
    assert_eq!(p.adjust_pollset(w), rw);
    assert_eq!(p.adjust_pollset(r), r);
    script.lock().unwrap().no_send_room = false;
    // Packets wait for the socket: it writes, whatever is wanted.
    hold_a_packet(&mut p, &script);
    assert_eq!(p.quic().wants(), rw);
    assert_eq!(p.adjust_pollset(none), w);
    assert_eq!(p.adjust_pollset(r), rw);
    p.tunnel.life = open(0, true);
    assert_eq!(p.adjust_pollset(w), rw);
    // No stream, none of it.
    p.tunnel.life = gone(0);
    for wanted in [none, r, w, rw] {
        assert_eq!(p.adjust_pollset(wanted), wanted);
    }
}

/// The connection waits to read as the `CONNECT` goes, and to write
/// too while packets wait.
#[test]
fn a_tunnel_s_connect_waits_as_its_connection_does() {
    let script = Script::new();
    let (p, _) = proxy(&script);
    assert_eq!(p.quic().wants(), Events::IN);
    assert!(!p.tunnel_closed());
}

/// Data is pending while the tunnel holds some for the layer above,
/// or the layers below have some.
#[test]
fn a_tunnel_s_data_is_pending_held_or_below() {
    let script = Script::new();
    let (mut p, _) = proxy(&script);
    let socket = Scripted::default();
    for (held, below, pending) in [
        (false, false, false),
        (false, true, true),
        (true, false, true),
        (true, true, true),
    ] {
        p.tunnel.recv = crate::conn::buf::HeldBytes::default();
        if held {
            p.tunnel.recv.push(b"held").unwrap();
        }
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under { pending: below })];
        assert_eq!(
            p.data_pending(Below::new(&mut layers, &socket)),
            pending,
            "held {held}, below {below}"
        );
    }
}

/// The tunnel is alive while its connection may be used, as the
/// peer's idle timeout says, and what is below is.
#[test]
fn a_tunnel_is_alive_while_its_connection_is_usable() {
    let script = Script::new();
    script.lock().unwrap().idle = Some(std::time::Duration::from_secs(30));
    let (mut p, clock) = proxy(&script);
    let socket = Scripted::default();
    let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under { pending: false })];
    let mut notes = Notes::default();
    assert_eq!(
        p.is_alive(&mut notes, Below::new(&mut layers, &socket)),
        Alive::Alive {
            input_pending: false
        }
    );
    clock.advance(std::time::Duration::from_secs(31));
    assert_eq!(
        p.is_alive(&mut notes, Below::new(&mut layers, &socket)),
        Alive::Dead
    );
}

/// An idle tunnel holding data the origin sent has input pending, which
/// a connection about to be reused must not have, whether or not the
/// layers below have any, as the HTTP/2 tunnel's (`proxy_h2_connisalive`).
#[test]
fn a_tunnel_holding_the_origin_s_data_has_input_pending() {
    let script = Script::new();
    let (mut p, _clock) = proxy(&script);
    let socket = Scripted::default();
    let mut notes = Notes::default();
    for held in [false, true] {
        p.tunnel.recv = crate::conn::buf::HeldBytes::default();
        if held {
            p.tunnel.recv.push(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        }
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under { pending: false })];
        assert_eq!(
            p.is_alive(&mut notes, Below::new(&mut layers, &socket)),
            Alive::Alive {
                input_pending: held
            },
            "held {held}"
        );
    }
}

/// An idle tunnel whose stream the proxy ended or closed is dead though
/// its connection goes on, as the HTTP/2 tunnel's; another stream's end
/// is none of its own.
#[test]
fn a_tunnel_whose_stream_is_over_is_dead() {
    let reset = std::cell::Cell::new(false);
    for (stream, event, dead) in [
        (0, StreamEvent::PeerEnded { reset: &reset }, true),
        (4, StreamEvent::PeerEnded { reset: &reset }, false),
        (0, StreamEvent::Closed(H3Error::NO_ERROR), true),
        (4, StreamEvent::Closed(H3Error::NO_ERROR), false),
    ] {
        let script = Script::new();
        let (mut p, _clock) = proxy(&script);
        p.tunnel.life = open(0, false);
        let mut notes = Notes::default();
        p.tunnel.heard(&mut notes, StreamId(stream), &event);
        let socket = Scripted::default();
        let mut layers: [Box<dyn Layer>; 1] = [Box::new(Under { pending: false })];
        let alive = p.is_alive(&mut notes, Below::new(&mut layers, &socket));
        assert_eq!(alive == Alive::Dead, dead, "{stream} {event:?}");
    }
}

/// A tunnel whose `CONNECT` went as early data the proxy refused is no
/// longer held back by the flow control of the stream it had; another
/// stream's opening again is none of its own.
#[test]
fn a_tunnel_opened_again_is_not_blocked() {
    for (stream, blocked) in [(0, false), (4, true)] {
        let script = Script::new();
        let (mut p, _clock) = proxy(&script);
        p.tunnel.life = open(0, true);
        let mut notes = Notes::default();
        let again = StreamEvent::Reopened { body: true };
        p.tunnel.heard(&mut notes, StreamId(stream), &again);
        let Life::Open { flow_blocked, .. } = p.tunnel.life else {
            panic!("the tunnel stays open");
        };
        assert_eq!(flow_blocked, blocked, "{stream}");
    }
}

/// A layer that counts the times it is asked to keep its connection up.
#[derive(Debug, Default)]
struct Kept(Arc<std::sync::atomic::AtomicUsize>);

impl Part<Below<'_>> for Kept {}

impl Layer for Kept {
    fn reuse(&self) -> Reuse {
        Reuse::Fit
    }

    fn recv(&mut self, _: &mut dyn LayerCx, _: Below<'_>, _: &mut [u8]) -> io::Result<Recv> {
        Ok(Recv::WouldBlock)
    }

    fn send(&mut self, _: &mut dyn LayerCx, _: Below<'_>, _: &[u8]) -> io::Result<Sent> {
        Ok(Sent::WouldBlock)
    }

    fn maintain(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> Result<(), ErrorKind> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        below.maintain(cx)
    }
}

/// The proxy's ngtcp2 connection is kept up while its transfer moves
/// nothing: the call reaches it through a layer above that does nothing
/// of its own, sends the packet it held, says so, and goes on to the
/// layer below (`cf_ngtcp2_cmn_maintenance`, `Curl_conn_do_maintenance`).
#[test]
fn a_tunnel_s_connection_is_kept_up_when_asked() {
    let script = Script::new();
    let (mut p, _) = proxy(&script);
    assert_eq!(
        p.query(LayerQuery::Maintained),
        Some(LayerAnswer::Maintained)
    );
    hold_a_packet(&mut p, &script);
    let socket = Scripted::default();
    let below = Kept::default();
    let count = Arc::clone(&below.0);
    let mut layers: [Box<dyn Layer>; 3] = [
        Box::new(below),
        Box::new(p),
        Box::new(Under { pending: false }),
    ];
    let mut notes = Notes::default();
    assert_eq!(
        Below::new(&mut layers, &socket).maintain(&mut notes),
        Ok(())
    );
    assert_eq!(socket.sent.lock().unwrap().len(), 1, "the held packet");
    assert!(
        notes.0.contains(&"trace: maintenance() -> 0".to_owned()),
        "{:?}",
        notes.0
    );
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// The layer is the `H3-PROXY` filter, the tunnel C's chain names,
/// and says what its send or receive failed with.
#[test]
fn a_tunnel_is_the_h3_proxy_filter() {
    let script = Script::new();
    let (mut p, _) = proxy(&script);
    assert_eq!(p.filter(), Some(Component::H3Proxy));
    assert_eq!(
        p.query(LayerQuery::Tunnel),
        Some(LayerAnswer::Tunnel(Component::H3Proxy))
    );
    assert_eq!(p.query(LayerQuery::Failure), None);
    assert_eq!(p.query(LayerQuery::Alpn), None);
    p.failed(ErrorKind::SendError);
    assert_eq!(
        p.query(LayerQuery::Failure),
        Some(LayerAnswer::Failure(ErrorKind::SendError))
    );
    // A tunnel that failed does not close its connection, as C's
    // `connclose` is a deferred handshake's alone.
    assert_eq!(p.reuse(), Reuse::Fit);
}

/// The layer above's bytes go as the stream's body as far as the
/// library takes them, traced as C traces it; none taken is to wait,
/// sending nothing (`cf_h3_proxy_send`'s `CURLE_AGAIN`), and a send
/// the socket fails fails, as does a packet sent alone.
#[test]
fn a_send_into_the_tunnel_is_the_stream_s_body() {
    let script = Script::new();
    let (mut p, _) = proxy(&script);
    p.tunnel.life = open(0, false);
    let socket = Scripted::default();
    let mut layers: [Box<dyn Layer>; 0] = [];
    let mut notes = Notes::default();
    assert_eq!(
        p.send(&mut notes, Below::new(&mut layers, &socket), b"abc")
            .unwrap(),
        Sent::Bytes(NonZeroUsize::new(3).unwrap())
    );
    script.lock().unwrap().body.held_max = Some(3);
    script.lock().unwrap().out.extend([vec![8; 50], vec![]]);
    let sent = socket.sent.lock().unwrap().len();
    assert_eq!(
        p.send(&mut notes, Below::new(&mut layers, &socket), b"def")
            .unwrap(),
        Sent::WouldBlock
    );
    assert_eq!(
        socket.sent.lock().unwrap().len(),
        sent,
        "nothing goes while the send waits"
    );
    let sends: Vec<&String> = notes.0.iter().filter(|l| l.contains("cf_send")).collect();
    assert_eq!(
        sends,
        [
            "trace: [0] cf_send, add to sendbuf(len=3) -> 0, 3",
            "trace: [0] cf_send(len=3) -> 0, 3",
            "trace: [0] cf_send, add to sendbuf(len=3) -> 81, 0",
            "trace: [0] cf_send(len=3) -> 81, 0",
        ]
    );
    // The socket fails the packets the send makes.
    script.lock().unwrap().body.held_max = None;
    socket.sends.lock().unwrap().push_back(Act::Fail(111));
    assert!(
        p.send(&mut notes, Below::new(&mut layers, &socket), b"ghi")
            .is_err()
    );
    // And so does a packet sent as the `CONNECT` goes.
    script.lock().unwrap().out.extend([vec![9; 100], vec![]]);
    socket.sends.lock().unwrap().push_back(Act::Fail(111));
    assert!(p.egress(&mut notes, &socket).is_err());
}

/// The end of what goes, with no bytes, is a send of none into the
/// tunnel: none added to the stream's body, which does not end, and what
/// the connection holds sent on, traced as C's `cf_h3_proxy_send` traces
/// a send of `len` 0 (it ignores `eos`). The C build, a GET of a
/// 65536-byte query through h2o's HTTP/3 proxy to a server that answers
/// late, traces "[0] cf_send, add to sendbuf(len=0) -> 0, 0" and
/// "[0] cf_send(len=0) -> 0, 0" after "sending last upload chunk of 0
/// bytes". None is written to the library, as C's buffer takes it: a
/// library that would refuse a write, as quiche refuses one of none, has
/// no say.
#[test]
fn the_end_of_what_goes_is_a_send_of_none_into_the_tunnel() {
    let script = Script::new();
    let (mut p, _) = proxy(&script);
    p.tunnel.life = open(0, false);
    script.lock().unwrap().body.refused = Some(crate::http3::BodyRefused::StreamState);
    let socket = Scripted::default();
    let mut layers: [Box<dyn Layer>; 0] = [];
    let mut notes = Notes::default();
    assert!(
        p.send_end(&mut notes, Below::new(&mut layers, &socket))
            .unwrap()
    );
    let sends: Vec<&String> = notes.0.iter().filter(|l| l.contains("cf_send")).collect();
    assert_eq!(
        sends,
        [
            "trace: [0] cf_send, add to sendbuf(len=0) -> 0, 0",
            "trace: [0] cf_send(len=0) -> 0, 0",
        ]
    );
    let s = script.lock().unwrap();
    assert!(s.body.bytes.is_empty(), "none is held");
    assert!(!s.body.ended, "the tunnel's stream goes on");
}

/// A QUIC call over another context lends that one's capabilities: an
/// attempt's all of them; a pooled connection's check or goodbye all but
/// the timer, which no one sets, and the streams, none of them a
/// transfer's.
#[test]
fn a_quic_call_over_another_context_lends_its_capabilities() {
    use crate::conn::io::{Conversation, FakeNet, Peer};
    use crate::conn::quic::{Lone, Over};
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let mut net = FakeNet::new(crate::time::ManualClock::new().unwrap())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, Conversation::new(b"", false));
    let socket = crate::conn::io::dial(&mut net, at);
    let asked = || Asked {
        calls: Vec::new(),
        yes: true,
        report: crate::report::TransferReport::default(),
        room: crate::lent::Lent::new(None),
    };
    let each = |cx: &mut dyn LayerCx| {
        cx.info(format_args!("said"));
        cx.socket_failed(&io::Error::other("gone"));
        cx.pause_recv();
        cx.with_tls_sessions(&mut |_, _| {});
        cx.early_done(7);
        cx.quic_due(std::time::Duration::from_millis(5));
        let closed = StreamEvent::QuicClosed {
            error: H3Error(0x100),
            answer: Ok(()),
        };
        let heard = cx.h3_event(StreamId(3), &closed);
        (heard, cx.recv_room().is_some())
    };
    let mut over_asked = asked();
    let mut over = Over {
        cx: &mut over_asked,
        on: &*socket,
    };
    assert_eq!(each(&mut over), (Heard::Failed, true));
    assert_eq!(
        over_asked.calls,
        [
            "info said",
            "socket_failed gone",
            "pause_recv",
            "tls_sessions",
            "early_sent 7",
            "connected_late",
            "quic_due 5ms",
            "h3_event 3",
        ]
    );
    let mut lone_asked = asked();
    let mut lone = Lone {
        cx: &mut lone_asked,
    };
    assert_eq!(each(&mut lone), (Heard::Fine, true));
    assert_eq!(
        lone_asked.calls,
        [
            "info said",
            "socket_failed gone",
            "pause_recv",
            "tls_sessions",
            "early_sent 7",
            "connected_late",
            "of [3] quic close(app_error=256) -> 0",
        ]
    );
}
