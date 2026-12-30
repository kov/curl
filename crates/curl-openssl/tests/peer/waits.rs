//! What the session waits for, and what it does when the socket below
//! would block or fails (`ossl_connect_step2`, `ossl_send`,
//! `Curl_ssl_adjust_pollset`): over a network whose sockets stutter, each
//! send and receive that would go through first saying it would block,
//! or failing as told.

use std::io;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use curl_alloc::TryArc;
use curl_core::conn::io::{
    AtOnce, Connect, InterfaceAddress, Ipv6Scope, Net, PollFd, Readiness, Recv, Remote, Resolver,
    Sent, Sock, Socket, SocketKey, SocketOption, SocketPoll,
};
use curl_core::options::{Method, UploadSource};

use super::*;

pub(crate) const TESTS: &[(&str, fn())] = &[
    // The server is the system's `openssl s_server`, a renegotiation of
    // which is asked for on its standard input.
    #[cfg(target_os = "linux")]
    ("a_renegotiation_is_refused", a_renegotiation_is_refused),
    // The server's ticket count is set through OpenSSL's own call, which
    // the forks' builds of the crate serving it lack.
    #[cfg(ossl3)]
    (
        "a_read_meeting_a_ticket_returns_wanting_more",
        a_read_meeting_a_ticket_returns_wanting_more,
    ),
    (
        "a_socket_that_stutters_has_each_step_wait_and_go_on",
        a_socket_that_stutters_has_each_step_wait_and_go_on,
    ),
    (
        "a_send_the_socket_fails_is_said_as_c_says",
        a_send_the_socket_fails_is_said_as_c_says,
    ),
    (
        "a_receive_failing_without_errno_is_said_as_c_says",
        a_receive_failing_without_errno_is_said_as_c_says,
    ),
    (
        "a_handshake_waiting_for_the_peer_waits_for_it_to_be_readable",
        a_handshake_waiting_for_the_peer_waits_for_it_to_be_readable,
    ),
    (
        "a_read_waiting_for_the_peer_waits_for_it_to_be_readable",
        a_read_waiting_for_the_peer_waits_for_it_to_be_readable,
    ),
];

/// What the sockets of a `Stutter` do.
#[derive(Clone, Default)]
pub(crate) struct Plan {
    /// Every first try of a send or a receive would block.
    pub(crate) stutter: bool,
    /// The send of this number, counting from 1, fails as a system call
    /// fails, `errno` set: a send on an unconnected socket's.
    pub(crate) fail_send: Option<u32>,
    /// Once this many sends went through, each receive fails, as a layer
    /// below fails that says no system error (`errno` 0).
    pub(crate) fail_recv_after: Option<u32>,
    /// Every name resolves to 127.0.0.1, however long.
    pub(crate) any_name: bool,
    /// Receives held as the peer says.
    pub(crate) hold: Option<Arc<Hold>>,
}

/// A receive held for the peer, to give it a gap of its choosing: once
/// the peer arms it (`arm`), the receives that get its next record go
/// through, and the one after them waits until the peer has sent what it
/// sends meanwhile (`await_held`, `sent`), then says it would block. What
/// the peer sent is there for the try after: whatever reads twice in a
/// row finds nothing the first time and the peer's bytes the second.
#[derive(Debug, Default)]
pub(crate) struct Hold {
    // A `Condvar` waits on std's `Mutex` alone.
    #[allow(clippy::disallowed_types)]
    step: std::sync::Mutex<HoldStep>,
    moved: std::sync::Condvar,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HoldStep {
    #[default]
    Idle,
    /// The receives still to get data before the one held.
    Armed(u8),
    Read,
    Held,
    Sent,
}

impl Hold {
    /// The peer's: the record it sends next is what the hold follows.
    /// BoringSSL, and LibreSSL in TLS 1.3, read nothing ahead, and so take
    /// a record in two receives, its head and what follows; the others
    /// take it in one.
    pub(crate) fn arm(&self) {
        let receives = if cfg!(any(boringssl, libressl)) { 2 } else { 1 };
        self.set(HoldStep::Armed(receives));
    }

    /// The peer's: waits for the receive after its data to be held.
    pub(crate) fn await_held(&self) {
        self.wait_for(HoldStep::Held);
    }

    /// The peer's: what it sends while the receive is held is sent.
    pub(crate) fn sent(&self) {
        self.set(HoldStep::Sent);
    }

    fn set(&self, step: HoldStep) {
        *self.step.lock().unwrap() = step;
        self.moved.notify_all();
    }

    fn wait_for(&self, step: HoldStep) {
        let at = self.step.lock().unwrap();
        let (_at, waited) = self
            .moved
            .wait_timeout_while(at, Duration::from_secs(10), |at| *at != step)
            .unwrap();
        assert!(!waited.timed_out(), "the hold never came to {step:?}");
    }

    /// The socket's receive, `recv`, as the hold has it.
    fn recv(&self, recv: impl FnOnce() -> io::Result<Recv>) -> io::Result<Recv> {
        let step = *self.step.lock().unwrap();
        match step {
            HoldStep::Armed(left) => {
                let got = recv();
                if matches!(got, Ok(Recv::Data(_))) {
                    self.set(match left {
                        0 | 1 => HoldStep::Read,
                        _ => HoldStep::Armed(left - 1),
                    });
                }
                got
            }
            HoldStep::Read => {
                self.set(HoldStep::Held);
                self.wait_for(HoldStep::Sent);
                // On the loopback what was sent is there to read as its
                // send returns, or very soon after.
                std::thread::sleep(Duration::from_millis(100));
                Ok(Recv::WouldBlock)
            }
            HoldStep::Idle | HoldStep::Held | HoldStep::Sent => recv(),
        }
    }
}

/// The system's network, its sockets as the plan says.
struct Stutter(SystemNet, Plan);

#[derive(Debug)]
struct StutterSocket {
    inner: Box<dyn Socket>,
    stutter: bool,
    fail_send: Option<u32>,
    fail_recv_after: Option<u32>,
    hold: Option<Arc<Hold>>,
    sends: AtomicU32,
    /// The tries so far, a send's and a receive's: an odd one would block.
    tries: [AtomicU32; 2],
}

impl StutterSocket {
    fn blocks(&self, way: usize) -> bool {
        self.stutter
            && self.tries[way]
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(2)
    }
}

impl Socket for StutterSocket {
    fn key(&self) -> SocketKey {
        self.inner.key()
    }
    fn readiness(&self) -> Readiness<'_> {
        self.inner.readiness()
    }
    fn take_error(&self) -> io::Result<Option<io::Error>> {
        self.inner.take_error()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn set(&self, option: SocketOption) -> io::Result<()> {
        self.inner.set(option)
    }
    fn set_nonblocking(&self) -> io::Result<()> {
        self.inner.set_nonblocking()
    }
    fn bind(&self, addr: SocketAddr) -> io::Result<()> {
        self.inner.bind(addr)
    }
    #[cfg(target_os = "linux")]
    fn bind_to_device(&self, name: &[u8]) -> io::Result<()> {
        self.inner.bind_to_device(name)
    }
    fn connect(&self, addr: &Remote) -> io::Result<Connect> {
        self.inner.connect(addr)
    }
    fn recv(&self, buf: &mut [u8]) -> io::Result<Recv> {
        if self.blocks(1) {
            return Ok(Recv::WouldBlock);
        }
        if let Some(after) = self.fail_recv_after
            && self.sends.load(Ordering::Relaxed) >= after
        {
            return Err(io::Error::other("the layer below failed"));
        }
        match &self.hold {
            Some(hold) => hold.recv(|| self.inner.recv(buf)),
            None => self.inner.recv(buf),
        }
    }
    fn send(&self, buf: &[u8]) -> io::Result<Sent> {
        if self.blocks(0) {
            return Ok(Sent::WouldBlock);
        }
        let n = self.sends.fetch_add(1, Ordering::Relaxed) + 1;
        if self.fail_send == Some(n) {
            let unconnected = std::net::UdpSocket::bind("127.0.0.1:0")?;
            return Err(unconnected.send(buf).expect_err("no address to send to"));
        }
        self.inner.send(buf)
    }
    fn release(self: Box<Self>) -> SocketKey {
        self.inner.release()
    }
}

impl Net for Stutter {
    fn socket_knobs(&mut self) -> curl_core::conn::knobs::SocketKnobs {
        self.0.socket_knobs()
    }

    fn poll(
        &mut self,
        sockets: &mut [SocketPoll<'_>],
        fds: &mut [PollFd<'_>],
        timeout: Duration,
    ) -> io::Result<u32> {
        self.0.poll(sockets, fds, timeout)
    }
    fn open(
        &mut self,
        addr: &Remote,
        kind: curl_core::conn::io::SocketKind,
    ) -> io::Result<Box<dyn Socket>> {
        let inner = self.0.open(addr, kind)?;
        let socket = StutterSocket {
            inner,
            stutter: self.1.stutter,
            fail_send: self.1.fail_send,
            fail_recv_after: self.1.fail_recv_after,
            hold: self.1.hold.clone(),
            sends: AtomicU32::new(0),
            tries: [AtomicU32::new(0), AtomicU32::new(0)],
        };
        Ok(try_box(socket).map_err(|_| io::ErrorKind::OutOfMemory)?)
    }
    fn close(&mut self, socket: Sock) {
        self.0.close(socket)
    }
    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn Resolver)) {
        if self.1.any_name {
            f(&mut AtOnce(|_: &[u8], _| {
                Ok(track::untracked(|| {
                    vec![IpAddr::from([127, 0, 0, 1]).into()]
                }))
            }));
            return;
        }
        self.0.with_resolver(f);
    }
    fn link_local_scope(&mut self) -> Option<NonZeroU32> {
        self.0.link_local_scope()
    }
    fn interface_address(
        &mut self,
        name: &[u8],
        v6: bool,
        remote_scope: Ipv6Scope,
        scope_id: u32,
    ) -> InterfaceAddress {
        self.0.interface_address(name, v6, remote_scope, scope_id)
    }
}

/// A GET of `host` at `at`'s port over a network that does as `plan`
/// says, the TLS layer traced.
pub(crate) fn get_over(
    plan: Plan,
    host: &str,
    at: SocketAddr,
    set: impl FnOnce(&mut Options),
) -> Got {
    get_in(&mut multi_over(plan), "https", host, at, set, true)
}

/// A multi over a network that does as `plan` says.
pub(crate) fn multi_over(plan: Plan) -> Multi {
    let env = Env {
        clock: try_box(SystemClock::new()).unwrap(),
        net: try_box(Stutter(SystemNet::default(), plan)).unwrap(),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    Multi::with_env(env).unwrap()
}

fn count(got: &Got, line: &str) -> usize {
    got.seen.lines.iter().filter(|l| l.as_str() == line).count()
}

/// A TLS 1.2 server that asks for a renegotiation is refused, with the
/// request sent and its response awaited: the server gives up on its
/// handshake, and the transfer fails.
#[cfg(target_os = "linux")]
fn a_renegotiation_is_refused() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::process::{Command, Stdio};

    let certs = certs("renegotiate", "localhost", &["localhost"]);
    let dir = certs_dir();
    let (cert, key) = (dir.join("renegotiate.pem"), dir.join("renegotiate.key"));
    std::fs::write(&cert, certs.cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key, certs.key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    // Its lines are seen as they are written, not once its buffer fills.
    let mut server = track::untracked(|| {
        Command::new("stdbuf")
            .args(["-oL", "openssl", "s_server", "-tls1_2"])
            .args(["-accept", "127.0.0.1:0", "-naccept", "1", "-cert"])
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    });
    let mut told = server.stdin.take().unwrap();
    let mut says = BufReader::new(server.stdout.take().unwrap()).lines();
    let mut line_with = move |start: &str| loop {
        let line = says.next().expect("the server says more").unwrap();
        if let Some(rest) = line.strip_prefix(start) {
            return rest.to_owned();
        }
    };
    let at: SocketAddr = line_with("ACCEPT ").parse().unwrap();
    let asked = std::thread::spawn(move || {
        line_with("GET / HTTP/1.1");
        told.write_all(b"r\n").unwrap();
        // The server's hello request is sent. Refused, it ends the
        // connection; given its handshake, it has the time for it, then
        // responds.
        line_with("SSL_do_handshake -> ");
        std::thread::sleep(Duration::from_millis(500));
        let response = told.write_all(b"HTTP/1.1 200 OK\nContent-Length: 0\n\n");
        std::thread::sleep(Duration::from_millis(200));
        // Gone already, or not.
        server.kill().unwrap();
        server.wait().unwrap();
        response.is_ok()
    });
    let got = get_traced("localhost", at, trusting(&certs), true);
    let responded = asked.join().unwrap();
    assert_eq!(
        got.result,
        Err(ErrorKind::RecvError),
        "responded: {responded}, {:#?}",
        got.seen.lines
    );
    // The forks' trace names no alert's direction the same way.
    #[cfg(ossl3)]
    assert!(
        said(&got, "TLSv1.2 (OUT), TLS alert, no renegotiation (356):"),
        "{:#?}",
        got.seen.lines
    );
}

/// A read that meets a record carrying no data, a TLS 1.3 session ticket,
/// returns wanting to read rather than reading on from the connection
/// (`SSL_MODE_AUTO_RETRY` cleared): a server sending only tickets cannot
/// hold a read. The server's bytes dribbled out, each ticket ends where
/// what was read ends, and the read returns before asking the
/// connection again; reading on, it asked straight away.
#[cfg(ossl3)]
fn a_read_meeting_a_ticket_returns_wanting_more() {
    let certs = certs("tickets", "localhost", &["localhost"]);
    let (at, server) = serve_configured(&certs, true, |a| a.set_num_tickets(8).unwrap());
    let got = get_traced("localhost", at, trusting(&certs), true);
    server.join().unwrap();
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert_eq!(got.seen.body, BODY);
    const TICKET: &str = "TLSv1.3 (IN), TLS handshake, Newsession Ticket (4):";
    let lines = &got.seen.lines;
    let tickets: Vec<usize> = (0..lines.len()).filter(|&i| lines[i] == TICKET).collect();
    assert_eq!(tickets.len(), 8, "{lines:#?}");
    for at in tickets {
        let next = lines[at + 1..].iter().find(|l| l.starts_with("[SSL] "));
        assert!(
            next.is_some_and(|l| l.starts_with("[SSL] ossl_recv(") && l.contains(") -> 81, 0")),
            "after the ticket at {at}, {next:?}: {lines:#?}"
        );
    }
}

/// A socket whose every first try would block: the handshake waits to
/// send (`SSL_ERROR_WANT_WRITE`) and to receive, and a send waits and is
/// given again, until the transfer is done as it would be without.
fn a_socket_that_stutters_has_each_step_wait_and_go_on() {
    let certs = certs("stutter", "localhost", &["localhost"]);
    let (at, server) = serve(&certs);
    let plan = Plan {
        stutter: true,
        ..Plan::default()
    };
    let began = std::time::Instant::now();
    let got = get_over(plan, "localhost", at, trusting(&certs));
    let took = began.elapsed();
    let sent = server.join().unwrap();
    // A send that would block waits for the socket to be writable, which
    // it is at once; waiting for it to be readable instead, the handshake
    // would stall until the multi's wait gives up, a second each time.
    assert!(took < Duration::from_millis(1500), "{took:?}");
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert_eq!(got.seen.body, BODY);
    assert!(sent.starts_with(b"GET / HTTP/1.1\r\n"));
    for line in [
        "[SSL] SSL_connect() -> want send",
        "[SSL] SSL_connect() -> want recv",
    ] {
        assert!(count(&got, line) > 0, "{line} in {:#?}", got.seen.lines);
    }
    // The request's record, its first try blocked.
    assert!(
        got.seen
            .lines
            .iter()
            .any(|l| l.starts_with("[SSL] ossl_bio_cf_out_write(len=") && l.ends_with(" -> 81, 0")),
        "{:#?}",
        got.seen.lines
    );
}

/// A send on an unconnected socket's failure, as C says it: its text and
/// number, the C library's on Unix, curl's own text for Winsock's on
/// Windows. The number is the system's `EDESTADDRREQ`.
#[cfg(not(any(windows, target_os = "macos")))]
const UNCONNECTED: (&str, i32) = ("Destination address required", 89);
#[cfg(target_os = "macos")]
const UNCONNECTED: (&str, i32) = ("Destination address required", 39);
#[cfg(windows)]
const UNCONNECTED: (&str, i32) = ("Socket is not connected", 10057);

/// A send the socket fails, the request's, fails the transfer: the
/// socket's failure said first, then OpenSSL's write said with the error
/// the library queued for the system call (`SSL_ERROR_SYSCALL`). On
/// Windows OpenSSL queues the system's number, which the C library has no
/// text for. LibreSSL makes the failure its own (`SSL_ERROR_SSL`), said
/// with its error, as C says it over LibreSSL when a peer's reset fails
/// the request.
fn a_send_the_socket_fails_is_said_as_c_says() {
    let certs = certs("sendfails", "localhost", &["localhost"]);
    let (at, server) = serve(&certs);
    // The ClientHello, the Finished, then the request.
    #[cfg(not(libressl))]
    let request = 3;
    // LibreSSL writes its change of cipher spec apart, before the Finished.
    #[cfg(libressl)]
    let request = 4;
    let plan = Plan {
        fail_send: Some(request),
        ..Plan::default()
    };
    let got = get_over(plan, "localhost", at, trusting(&certs));
    server.join().unwrap();
    assert_eq!(
        got.result,
        Err(ErrorKind::SendError),
        "{:#?}",
        got.seen.lines
    );
    let (unconnected, _errno) = UNCONNECTED;
    assert_eq!(
        String::from_utf8_lossy(&got.failure),
        format!("Send failure: {unconnected}")
    );
    // OpenSSL's error for a system call's is the system's number with
    // its library's bit (`ERR_SYSTEM_FLAG`).
    #[cfg(all(not(any(libressl, boringssl_like)), not(windows)))]
    let line = format!(
        "OpenSSL SSL_write: OpenSSL/{}: error:{:08X}:system library::{unconnected}, errno \
         {_errno}",
        openssl::version::version().split(' ').nth(1).unwrap(),
        0x8000_0000_u32 | _errno.cast_unsigned()
    );
    #[cfg(all(not(any(libressl, boringssl_like)), windows))]
    let line = format!(
        "OpenSSL SSL_write: OpenSSL/{}: error:{:08X}:system library::Unknown error, errno \
         {_errno}",
        openssl::version::version().split(' ').nth(1).unwrap(),
        0x8000_0000_u32 | _errno.cast_unsigned()
    );
    #[cfg(libressl)]
    let line = format!("SSL_write() error: {}", super::LIBRESSL_FAILED_BELOW);
    // The forks queue no error for the socket's: its text alone.
    #[cfg(boringssl_like)]
    let line = format!("{PACKAGE} SSL_write: {unconnected}, errno {_errno}");
    assert!(said(&got, &line), "{line:?} in {:#?}", got.seen.lines);
}

/// A receive that fails without a system error, as a layer below may
/// (`SOCKERRNO` 0), is said by what OpenSSL's answer was: in the
/// handshake with the peer, after it with `errno 0`. LibreSSL makes the
/// failure its own (`SSL_ERROR_SSL`), said with its error, as C says it
/// over LibreSSL when a reset fails the handshake or the read.
fn a_receive_failing_without_errno_is_said_as_c_says() {
    let certs = certs("recvfails", "localhost", &["localhost"]);
    // After the ClientHello: the handshake's first receive.
    let (at, server) = serve(&certs);
    let plan = Plan {
        fail_recv_after: Some(1),
        ..Plan::default()
    };
    let got = get_over(plan, "localhost", at, trusting(&certs));
    server.join().unwrap();
    assert_eq!(got.result, Err(ErrorKind::SslConnectError));
    assert_eq!(got.failure, b"Recv failure: the layer below failed");
    #[cfg(not(libressl))]
    let line = format!(
        "{PACKAGE} SSL_connect: SSL_ERROR_SYSCALL in connection to localhost:{}",
        at.port()
    );
    #[cfg(libressl)]
    let line = format!("TLS connect error: {}", super::LIBRESSL_FAILED_BELOW);
    assert!(said(&got, &line), "{line:?} in {:#?}", got.seen.lines);
    // After the request: the response's. LibreSSL writes its change of
    // cipher spec apart.
    let (at, server) = serve(&certs);
    let plan = Plan {
        fail_recv_after: Some(if cfg!(libressl) { 4 } else { 3 }),
        ..Plan::default()
    };
    let got = get_over(plan, "localhost", at, trusting(&certs));
    server.join().unwrap();
    assert_eq!(
        got.result,
        Err(ErrorKind::RecvError),
        "{:#?}",
        got.seen.lines
    );
    assert_eq!(got.failure, b"Recv failure: the layer below failed");
    #[cfg(not(libressl))]
    let line = format!("{PACKAGE} SSL_read: SSL_ERROR_SYSCALL, errno 0");
    #[cfg(libressl)]
    let line = format!(
        "LibreSSL SSL_read: LibreSSL/{}: {}, errno 0",
        openssl::version::version().split(' ').nth(1).unwrap(),
        super::LIBRESSL_FAILED_BELOW
    );
    assert!(said(&got, &line), "{line:?} in {:#?}", got.seen.lines);
}

/// A server that answers the ClientHello after `delay`, then serves as
/// `serve` does, with the body sent in three parts `delay` apart.
fn serve_late(certs: &Certs, delay: Duration) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&certs.key).unwrap();
    acceptor.set_certificate(&certs.cert).unwrap();
    let acceptor = acceptor.build();
    let server = std::thread::spawn(move || {
        let (tcp, _) = curl_core::test_server::accept(&listener);
        tcp.set_nodelay(true).unwrap();
        std::thread::sleep(delay);
        let mut tls = acceptor.accept(tcp).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", BODY.len());
        tls.write_all(head.as_bytes()).unwrap();
        for part in BODY.chunks(BODY.len().div_ceil(3)) {
            std::thread::sleep(delay);
            tls.write_all(part).unwrap();
        }
        let _ = tls.shutdown();
    });
    (at, server)
}

/// The handshake waiting for the server's answer waits for the socket to
/// be readable: a server that answers late is tried a few times, not
/// spun on.
fn a_handshake_waiting_for_the_peer_waits_for_it_to_be_readable() {
    let certs = certs("latehello", "localhost", &["localhost"]);
    let (at, server) = serve_late(&certs, Duration::from_millis(300));
    let plan = Plan::default();
    let got = get_over(plan, "localhost", at, trusting(&certs));
    server.join().unwrap();
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    let waits = count(&got, "[SSL] SSL_connect() -> want recv");
    assert!((1..20).contains(&waits), "{waits} waits");
}

/// A read that would block waits for the socket to be readable: the
/// session holds nothing then, and a body that comes late is not spun on.
fn a_read_waiting_for_the_peer_waits_for_it_to_be_readable() {
    let certs = certs("latebody", "localhost", &["localhost"]);
    let (at, server) = serve_late(&certs, Duration::from_millis(100));
    let plan = Plan::default();
    let got = get_over(plan, "localhost", at, |o| {
        trusting(&certs)(o);
        o.method = Method::Post;
        o.upload = UploadSource::Bytes(TryArc::try_new(b"posted".to_vec()).unwrap());
    });
    server.join().unwrap();
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert_eq!(got.seen.body, BODY);
    let waits = got
        .seen
        .lines
        .iter()
        .filter(|l| l.starts_with("[SSL] ossl_recv(") && l.contains(") -> 81, 0"))
        .count();
    assert!((1..40).contains(&waits), "{waits} waits");
}
