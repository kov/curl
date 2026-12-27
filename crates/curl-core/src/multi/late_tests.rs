//! The resolve the race went on beside, still going on as the race is won:
//! kept until the chain below the name's DNS filter connects, which for an
//! `https` origin is after its TLS handshake, its answer still taken and
//! said meanwhile, as C's filter keeps it (`cf_dns_connect`'s
//! `Curl_resolv_destroy`). Each of the three backends: DoH, a resolver
//! library standing for c-ares, and the network's resolver, which says its
//! lines as C's threaded resolver does. C's debug builds over c-ares, the
//! threaded resolver and DoH, with AAAA answered late against an `https`
//! origin whose handshake is slower still, say the same lines.

use curl_alloc::Lock;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use super::*;
use crate::conn::io::{Conversation, FakeNet, Peer, SharedNet};
use crate::time::ManualClock;
use crate::tls::fake;

const ORIGIN: &str = "https://late.test/x";
const DOH: ([u8; 4], u16) = ([127, 0, 0, 1], 53);

/// Keeps the trace's text lines.
#[derive(Clone, Default)]
struct Lines(Arc<Lock<Vec<String>>>);

impl crate::handler::DebugHandler for Lines {
    fn debug(&self, _: &mut TransferCx<'_>, kind: crate::handler::DebugKind, data: &[u8]) {
        if kind == crate::handler::DebugKind::Text {
            let line = String::from_utf8_lossy(data).trim_end().to_owned();
            self.0.lock().unwrap().push(line);
        }
    }
}

/// What answers the name, A at once and AAAA once the test opens `aaaa`.
enum Backend {
    /// A DoH server.
    Doh,
    /// A resolver library, as c-ares; its resolve, made once, is there
    /// while `alive` says so, counts its runs in `runs` and waits on the
    /// socket numbered `fd`, which closes as it goes. The origin's record
    /// is answered at once, none; or, given `record_fd`, never, its
    /// resolve waiting on a socket of its own, numbered there, and the
    /// addresses' then wanting to run again within [`ADDRESSES_DUE`].
    Library {
        alive: Arc<AtomicBool>,
        runs: Arc<AtomicU32>,
        fd: Arc<AtomicU64>,
        record_fd: Option<Arc<AtomicU64>>,
    },
    /// The network's resolver, which says its lines as C's threaded one.
    Resolver,
}

/// A gate the test opens.
#[derive(Clone, Default)]
struct Gate(Arc<AtomicBool>);

impl Gate {
    fn open(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// How soon the addresses' resolve wants to run again beside a record
/// that never answers, as c-ares's retry of its query.
const ADDRESSES_DUE: Duration = Duration::from_millis(30);

/// How long a run of a resolve takes beside such a record.
const RUN_TAKES: Duration = Duration::from_millis(5);

/// A resolve of the library [`Library`] stands for: 127.0.0.1 at once,
/// ::1 too once its gate opens (or, if it `fails`, the resolve failed),
/// waiting on its socket meanwhile, closed as it goes, as c-ares's
/// `ares_destroy` closes its channel's; no record, at once, or never if
/// the record is `late`, waiting on its own socket.
#[derive(Debug)]
struct LibraryResolve {
    record: bool,
    late: bool,
    /// The soonest it wants to run again, if sooner than its time left.
    due: Option<Duration>,
    fails: bool,
    aaaa: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    runs: Arc<AtomicU32>,
    /// Moved on by each run, which takes [`RUN_TAKES`].
    clock: Option<ManualClock>,
    wants: Vec<(Box<dyn crate::conn::io::Socket>, Events)>,
    closed: crate::conn::io::SocketsClosed,
}

impl LibraryResolve {
    fn answered(&self) -> bool {
        self.aaaa.load(Ordering::Relaxed)
    }
    fn addrs(&self) -> Vec<crate::conn::io::ScopedIp> {
        let mut addrs = Vec::new();
        if self.answered() && !self.fails {
            addrs.push(IpAddr::from(Ipv6Addr::LOCALHOST).into());
        }
        addrs.push(IpAddr::from([127, 0, 0, 1]).into());
        addrs
    }
}

impl Drop for LibraryResolve {
    fn drop(&mut self) {
        if !self.record {
            self.alive.store(false, Ordering::Relaxed);
        }
        for (socket, _) in &self.wants {
            self.closed.said(socket.key()).unwrap();
        }
    }
}

impl crate::conn::io::DnsResolve for LibraryResolve {
    fn perform(&mut self) -> Result<(), curl_alloc::OutOfMemory> {
        if !self.record {
            self.runs.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(clock) = &self.clock {
            clock.advance(RUN_TAKES);
        }
        Ok(())
    }
    fn wants(&self) -> &[(Box<dyn crate::conn::io::Socket>, Events)] {
        match self.answered() && !self.late {
            true => &[],
            false => &self.wants,
        }
    }
    fn due(&self, within: Duration) -> Duration {
        self.due.map_or(within, |due| due.min(within))
    }
    fn partial(&self) -> Result<crate::conn::io::Partial, curl_alloc::OutOfMemory> {
        Ok(crate::conn::io::Partial {
            addrs: self.addrs(),
            v6_answered: self.answered() && !self.fails,
            v4_answered: true,
        })
    }
    fn ongoing(&self) -> (u32, &'static str) {
        match (self.record, self.answered()) {
            (true, _) => (u32::from(self.late), "-"),
            (false, false) => (1, "A"),
            (false, true) => (0, "A+AAAA"),
        }
    }
    fn answer(
        &mut self,
    ) -> Option<Result<Vec<crate::conn::io::ScopedIp>, crate::conn::io::ResolveFailure>> {
        if self.fails && !self.record {
            return self
                .answered()
                .then_some(Err(crate::conn::io::ResolveFailure::NotFound));
        }
        self.answered().then(|| Ok(self.addrs()))
    }
    fn record(&mut self) -> Option<crate::doh::RecordAnswer> {
        (!self.late).then_some(crate::doh::RecordAnswer::NoSuchName)
    }
    fn explain(&self) -> Option<&'static str> {
        None
    }
    fn status(&self) -> i32 {
        0
    }
}

/// A resolver library standing for c-ares, its resolves answering AAAA
/// once `aaaa` opens, the addresses' each waiting on the next of
/// `sockets`, and counted in `made`; failing then instead if it `fails`.
/// Given `record_socket`, the record's resolve waits on it, never
/// answered; the addresses' wants to run again within `addresses_due`.
#[derive(Debug)]
struct Library {
    fails: bool,
    aaaa: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    runs: Arc<AtomicU32>,
    made: Arc<AtomicU32>,
    sockets: Lock<Vec<Box<dyn crate::conn::io::Socket>>>,
    record_socket: Lock<Option<Box<dyn crate::conn::io::Socket>>>,
    addresses_due: Option<Duration>,
    /// Moved on by each run of a resolve.
    clock: Option<ManualClock>,
}

impl crate::conn::io::DnsLibrary for Library {
    fn resolve(
        &self,
        ask: crate::conn::io::DnsAsk<'_>,
        _: &mut crate::conn::io::DnsSay<'_>,
    ) -> Result<Box<dyn crate::conn::io::DnsResolve>, crate::conn::io::DnsRefused> {
        let record = ask.family.is_none();
        let mut wants = Vec::new();
        let mut late = false;
        if record && let Some(socket) = self.record_socket.lock().unwrap().take() {
            wants.push((socket, Events::IN));
            late = true;
        }
        if !record {
            self.alive.store(true, Ordering::Relaxed);
            self.made.fetch_add(1, Ordering::Relaxed);
            let mut sockets = self.sockets.lock().unwrap();
            assert!(!sockets.is_empty(), "a socket for each resolve");
            wants.push((sockets.remove(0), Events::IN));
        }
        Ok(Box::new(LibraryResolve {
            record,
            late,
            due: self.addresses_due.filter(|_| !record),
            fails: self.fails,
            aaaa: self.aaaa.clone(),
            alive: self.alive.clone(),
            runs: self.runs.clone(),
            clock: self.clock.clone(),
            wants,
            closed: ask.closed.clone(),
        }))
    }
}

/// A DNS message answering `qtype` for `late.test` with `rdata`, none if
/// it is empty; an HTTPS question's no such name.
fn dns(qtype: u8, rdata: &[u8]) -> Vec<u8> {
    let (flags, ancount) = match (qtype, rdata.is_empty()) {
        (65, _) => (0x83, 0),
        (_, true) => (0x80, 0),
        (_, false) => (0x80, 1),
    };
    let mut m = vec![0, 0, 0x81, flags, 0, 1, 0, ancount, 0, 0, 0, 0];
    m.extend_from_slice(b"\x04late\x04test\x00\x00");
    m.extend_from_slice(&[qtype, 0, 1]);
    if !rdata.is_empty() {
        m.extend_from_slice(b"\xc0\x0c\x00");
        m.extend_from_slice(&[qtype, 0, 1, 0, 0, 0, 0x37, 0, rdata.len() as u8]);
        m.extend_from_slice(rdata);
    }
    let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", m.len()).into_bytes();
    reply.extend_from_slice(&m);
    reply
}

/// The lines of a transfer of [`ORIGIN`] through `backend`, the race won
/// on A's answer and the TLS handshake held: AAAA answered while it is
/// held if `aaaa_meanwhile`, never otherwise. `held` is told how it stands
/// while the handshake is held, and `done` once the transfer is.
fn transfer(
    backend: &Backend,
    aaaa_meanwhile: bool,
    held: impl FnOnce(&mut Multi, &FakeNetCheck),
    done: impl FnOnce(&Multi, &FakeNetCheck),
) -> Vec<String> {
    transfer_ending(backend, aaaa_meanwhile, None, held, done)
}

/// The same, the handshake held for good if `limit`, the connect limit
/// in milliseconds, is given, for the transfer to time out.
fn transfer_ending(
    backend: &Backend,
    aaaa_meanwhile: bool,
    limit: Option<u64>,
    held: impl FnOnce(&mut Multi, &FakeNetCheck),
    done: impl FnOnce(&Multi, &FakeNetCheck),
) -> Vec<String> {
    let clock = ManualClock::new().unwrap();
    let response = fake::records(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
    let origin = Conversation::replies(&[fake::WELCOME, &response], false).held();
    let gate = Gate::default();
    let late = crate::conn::io::Late::new();
    let aaaa_probe = Conversation::new(&dns(28, &Ipv6Addr::LOCALHOST.octets()), false).held();
    let mut net = FakeNet::new(clock.clone())
        .with_peer(SocketAddr::from(([127, 0, 0, 1], 443)), Peer::Accepts)
        .with_conversation(SocketAddr::from(([127, 0, 0, 1], 443)), origin.clone());
    let mut easy = Easy::new();
    let o = easy.options_mut();
    o.set_url(Some(ORIGIN.as_bytes())).unwrap();
    if let Some(ms) = limit {
        o.limits.connect = crate::time::TimeLimit::from_millis(ms);
    }
    let mut library = None;
    match backend {
        Backend::Doh => {
            o.doh.make_mut().unwrap().url = Some(b"http://127.0.0.1:53/dns".to_vec());
            net = net
                .with_peer(DOH.into(), Peer::Accepts)
                .with_conversation(DOH.into(), Conversation::new(&dns(65, &[]), true))
                .with_conversation(DOH.into(), aaaa_probe.clone())
                .with_conversation(
                    DOH.into(),
                    Conversation::new(&dns(1, &[127, 0, 0, 1]), false),
                );
        }
        Backend::Library {
            alive,
            runs,
            fd,
            record_fd,
        } => {
            // Its socket is the library's own, from a network of its own.
            let to = SocketAddr::from(([127, 0, 0, 1], 53));
            let own = Box::leak(Box::new(
                FakeNet::new(clock.clone()).with_peer(to, Peer::Silent),
            ));
            let open = |own: &mut FakeNet| {
                own.open(
                    &crate::conn::io::Remote::Inet(to),
                    crate::conn::io::SocketKind::Datagram,
                )
                .unwrap()
            };
            // Numbered past the connection's, which the transfer's
            // network numbers from the same first number.
            std::mem::forget(open(own));
            let socket = open(own);
            fd.store(socket_number(socket.key()), Ordering::Relaxed);
            let record_socket = record_fd.as_ref().map(|record_fd| {
                let socket = open(own);
                record_fd.store(socket_number(socket.key()), Ordering::Relaxed);
                socket
            });
            let lib: &'static Library = Box::leak(Box::new(Library {
                fails: false,
                aaaa: gate.0.clone(),
                alive: alive.clone(),
                runs: runs.clone(),
                made: Arc::default(),
                sockets: Lock::new(vec![socket]),
                record_socket: Lock::new(record_socket),
                addresses_due: record_fd.as_ref().map(|_| ADDRESSES_DUE),
                clock: record_fd.as_ref().map(|_| clock.clone()),
            }));
            library = Some(lib as &'static dyn crate::conn::io::DnsLibrary);
        }
        Backend::Resolver => {
            net = net
                .with_late_name(
                    "late.test",
                    &[[127, 0, 0, 1].into(), Ipv6Addr::LOCALHOST.into()],
                    &late,
                )
                .with_v4_first();
        }
    }
    let shared = Arc::new(Lock::new(net));
    let mut m = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(SharedNet(shared.clone())),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let tls: &'static fake::FakeTls = Box::leak(Box::new(fake::FakeTls::new().unwrap()));
    easy.set_libraries(
        crate::libraries::SharedLibraries::new(crate::libraries::Libraries {
            tls: Some(crate::libraries::Library::Static(tls)),
            dns: library,
            ..crate::libraries::Libraries::NONE
        })
        .unwrap(),
    );
    let lines = Lines::default();
    let o = easy.options_mut();
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let c = crate::components::Components::new().unwrap();
    c.configure(b"dns,happy-eyeballs,multi,ssl,tcp,timer");
    easy.set_components(Some(c));
    m.add(Box::new(easy), (), &mut NoEvents).unwrap();
    let run = |m: &mut Multi| {
        for _ in 0..60 {
            m.perform(&mut NoEvents).unwrap();
            // Each pass's pollsets traced, as `curl_multi_fdset` traces them.
            m.sockets(&mut NoEvents, |_, _| {}).unwrap();
            clock.advance(Duration::from_millis(1));
        }
    };
    run(&mut m);
    assert!(origin.received().starts_with(fake::HELLO), "the race won");
    if aaaa_meanwhile {
        gate.open();
        late.release();
        aaaa_probe.allow(1);
        run(&mut m);
    }
    let check = FakeNetCheck(shared);
    held(&mut m, &check);
    if limit.is_some() {
        run(&mut m);
        run(&mut m);
        let ended = m.info_read().map(|msg| msg.result);
        assert_eq!(ended, Some(Err(ErrorKind::OperationTimedout)));
    } else {
        // The handshake ends, and the response is held a while: the
        // transfer waits for it in PERFORMING.
        origin.allow(1);
        run(&mut m);
        origin.allow(2);
        run(&mut m);
        assert_eq!(m.info_read().map(|msg| msg.result), Some(Ok(())));
    }
    done(&m, &check);
    lines.0.lock().unwrap().clone()
}

/// What a test reads of the fake network.
struct FakeNetCheck(Arc<Lock<FakeNet>>);

impl FakeNetCheck {
    fn resolving(&self) -> usize {
        self.0.lock().unwrap().resolving()
    }
}

/// Where `want` is first said, at or past `from`.
fn at(said: &[String], from: usize, want: &str) -> usize {
    said[from..]
        .iter()
        .position(|l| l == want)
        .map(|i| from + i)
        .unwrap_or_else(|| panic!("{want} past {from}: {said:#?}"))
}

/// The lines every backend says of a resolve answered once the race is
/// won: looked at again in each pass of the handshake, as C's filter does
/// above it, then its answer kept and said, with no attempt to the
/// address that came, and its record let go of as the chain connects.
fn answered_meanwhile_is_said(said: &[String]) {
    let won = at(said, 0, "[HAPPY-EYEBALLS] connect attempt #0 successful");
    let looked = at(
        said,
        won,
        "[DNS] [A+AAAA] resolve incomplete, responses=A, ongoing=1 for late.test:443",
    );
    let complete = at(
        said,
        looked,
        "[DNS] [A+AAAA] resolve complete for late.test:443",
    );
    let cached = at(
        said,
        complete,
        "[DNS] cached entry for late.test:443 queries=A+AAAA",
    );
    let host = at(said, cached, "Host late.test:443 was resolved.");
    assert_eq!(
        said[host + 1..host + 3],
        ["IPv6: ::1", "IPv4: 127.0.0.1"],
        "{said:#?}"
    );
    let connected = at(said, host, "[DNS] connected filter chain below");
    assert!(
        said[connected + 1].ends_with("] destroy async"),
        "{said:#?}"
    );
    assert_ne!(said[connected + 2], "[DNS] [DoH] probe done", "{said:#?}");
    let attempts = said
        .iter()
        .filter(|l| l.contains(" attempt for ipv"))
        .count();
    assert_eq!(
        attempts, 1,
        "the address that came started nothing: {said:#?}"
    );
}

/// The resolve still going on is looked at in each pass of the handshake,
/// as C's filter does above it: A's answer and AAAA's not.
fn looked_at_through_the_handshake(said: &[String]) -> usize {
    let won = at(said, 0, "[HAPPY-EYEBALLS] connect attempt #0 successful");
    let looked = at(
        said,
        won,
        "[DNS] [A+AAAA] resolve incomplete, responses=A, ongoing=1 for late.test:443",
    );
    assert!(
        !said
            .iter()
            .any(|l| l.starts_with("Host late.test:443 was resolved")),
        "{said:#?}"
    );
    let connected = at(said, looked, "[DNS] connected filter chain below");
    assert!(
        said[connected + 1].ends_with("] destroy async"),
        "{said:#?}"
    );
    connected + 1
}

/// Over DoH, AAAA answered during the handshake is kept and said, its
/// probes done as it is taken.
#[test]
fn over_doh_an_answer_during_the_handshake_is_kept() {
    let said = transfer(&Backend::Doh, true, |_, _| {}, |_, _| {});
    answered_meanwhile_is_said(&said);
    let done = said
        .iter()
        .filter(|l| *l == "[DNS] [DoH] probe done")
        .count();
    assert_eq!(done, 4, "the record's two, the addresses' two: {said:#?}");
}

/// Over DoH, AAAA still unanswered as the chain connects goes with the
/// name's filter, its probe said done right after its record goes, as C's
/// `Curl_resolv_destroy` closes it (`doh_close`).
#[test]
fn over_doh_a_probe_still_out_goes_as_the_chain_connects() {
    let said = transfer(
        &Backend::Doh,
        false,
        |m, _| assert_eq!(m.census().counts.current, 3, "the AAAA probe runs"),
        |m, _| assert_eq!(m.census().counts.current, 1, "the probes went"),
    );
    let destroyed = looked_at_through_the_handshake(&said);
    assert_eq!(said[destroyed + 1], "[DNS] [DoH] probe done", "{said:#?}");
    let done = said
        .iter()
        .filter(|l| *l == "[DNS] [DoH] probe done")
        .count();
    assert_eq!(done, 3, "the record's two, the addresses' one: {said:#?}");
}

/// Through a resolver library, as c-ares, AAAA answered during the
/// handshake is kept and said.
#[test]
fn through_a_library_an_answer_during_the_handshake_is_kept() {
    let fd = Arc::new(AtomicU64::new(0));
    let backend = Backend::Library {
        alive: Arc::default(),
        runs: Arc::default(),
        fd: fd.clone(),
        record_fd: None,
    };
    let said = transfer(&backend, true, |_, _| {}, |_, _| {});
    answered_meanwhile_is_said(&said);
    polled_as_the_resolver_s(&said, fd.load(Ordering::Relaxed));
    let taken = at(
        &said,
        0,
        "[DNS] [A+AAAA] ares_take_result, result=0, ares_result=0, ares_status=0, dns=found",
    );
    assert_eq!(
        said[taken + 1],
        "[DNS] [A+AAAA] resolve complete for late.test:443"
    );
}

/// Through a resolver library, the resolve still going on as the chain
/// connects is run through the handshake and let go of then.
#[test]
fn through_a_library_a_resolve_still_going_on_goes_as_the_chain_connects() {
    let (alive, runs) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU32::new(0)),
    );
    let fd = Arc::new(AtomicU64::new(0));
    let backend = Backend::Library {
        alive: alive.clone(),
        runs: runs.clone(),
        fd: fd.clone(),
        record_fd: None,
    };
    let ran = Arc::new(AtomicU32::new(0));
    let said = transfer(
        &backend,
        false,
        |_, _| {
            assert!(alive.load(Ordering::Relaxed), "kept through the handshake");
            ran.store(runs.load(Ordering::Relaxed), Ordering::Relaxed);
        },
        |_, _| assert!(!alive.load(Ordering::Relaxed), "let go of"),
    );
    let destroyed = looked_at_through_the_handshake(&said);
    assert!(
        runs.load(Ordering::Relaxed) > ran.load(Ordering::Relaxed),
        "run again as the handshake goes on"
    );
    let fd = fd.load(Ordering::Relaxed);
    let closed = format!("[MULTI] [CONNECTING] Curl_multi_will_close fd={fd}");
    assert_eq!(said[destroyed + 1], closed, "{said:#?}");
    polled_as_the_resolver_s(&said, fd);
}

/// Through a resolver library, the origin's record still unanswered as
/// the chain connects goes as its DNS filter lets go of it, above the
/// name's: its socket said closed right after its `destroy async`, in
/// CONNECTING, as `ares_destroy` closes its channel's (`cf_dns_connect`'s
/// `Curl_resolv_destroy`). C's tool over c-ares, the record never
/// answered, says so as the connection completes, not once the transfer
/// performs.
#[test]
fn through_a_library_a_record_still_going_on_goes_as_the_chain_connects() {
    let record_fd = Arc::new(AtomicU64::new(0));
    let backend = Backend::Library {
        alive: Arc::default(),
        runs: Arc::default(),
        fd: Arc::default(),
        record_fd: Some(record_fd.clone()),
    };
    let said = transfer(&backend, false, |_, _| {}, |_, _| {});
    let name = at(&said, 0, "[DNS] [2] destroy async");
    let record = at(&said, name, "[DNS] connected filter chain below");
    assert_eq!(said[record + 1], "[DNS] [1] destroy async", "{said:#?}");
    let fd = record_fd.load(Ordering::Relaxed);
    let closed = format!("[MULTI] [CONNECTING] Curl_multi_will_close fd={fd}");
    assert_eq!(said[record + 2], closed, "{said:#?}");
    let closes = said
        .iter()
        .filter(|l| l.ends_with(&format!("Curl_multi_will_close fd={fd}")))
        .count();
    assert_eq!(closes, 1, "{said:#?}");
}

/// The origin's record, asked of a library, kept by another transfer
/// meanwhile: the resolve is let go of, its socket said closed, and then
/// the record is said (`Curl_resolv_take_result`'s `Curl_async_shutdown`,
/// `cf_dns_report`), as C's tool over c-ares says it of the second of two
/// URLs of one origin.
#[test]
fn through_a_library_a_record_kept_meanwhile_closes_the_resolve_first() {
    let record_fd = Arc::new(AtomicU64::new(0));
    let backend = Backend::Library {
        alive: Arc::default(),
        runs: Arc::default(),
        fd: Arc::default(),
        record_fd: Some(record_fd.clone()),
    };
    let said = transfer(
        &backend,
        false,
        |m, _| {
            let now = m.clock.now();
            let cache = &mut m.caches.dns;
            crate::conn::Names::Own { cache, now }
                .section(|d| {
                    d.put_https(
                        (b"late.test", 443),
                        (None, crate::conn::Source::Library(None)),
                        true,
                    )
                })
                .unwrap();
        },
        |_, _| {},
    );
    let found = at(&said, 0, "Hostname 'late.test' was found in DNS cache");
    let fd = record_fd.load(Ordering::Relaxed);
    assert_eq!(
        said[found + 1..found + 4],
        [
            "[DNS] [1] shutdown async".to_owned(),
            format!("[MULTI] [CONNECTING] Curl_multi_will_close fd={fd}"),
            "HTTPS-RR late.test:443: -".to_owned(),
        ],
        "{said:#?}"
    );
}

/// Each DNS filter of the chain arms the name's timer as the pollset is
/// made, once for each resolve kept that runs, the newest first, each for
/// its own wait (`cf_dns_adjust_pollset`, `Curl_resolv_pollset`,
/// `Curl_async_pollset`). C's tool over c-ares, with the origin's record
/// and AAAA both late (pytest's test_21_09 against its DNS server), says
/// four lines in each pass: the addresses', the record's, then both again,
/// the record's, the oldest, the one that expires, and AAAA's retry is
/// lost. Here a fifth line arms the newer addresses' sooner wait again,
/// and it is the one that expires (DIVERGENCE.md). Each wait counts from
/// when it was asked for, not from the start of the step, whose time the
/// library's runs took some of.
#[test]
fn each_dns_filter_arms_the_name_timer_for_each_resolve_kept() {
    let backend = Backend::Library {
        alive: Arc::default(),
        runs: Arc::default(),
        fd: Arc::default(),
        record_fd: Some(Arc::default()),
    };
    let said = transfer(&backend, false, |_, _| {}, |_, _| {});
    let us = |l: &str, head: &str| -> Option<u128> {
        l.strip_prefix(head)?.strip_suffix("us")?.parse().ok()
    };
    let soon = ADDRESSES_DUE.as_micros();
    // Each pass in CONNECTING: the lines armed since the last, and what
    // the pollset then says expires.
    let mut passes = Vec::new();
    let mut from = 0;
    for (i, l) in said.iter().enumerate() {
        if !l.starts_with("[MULTI] [CONNECTING] pollset[") {
            continue;
        }
        let armed: Vec<u128> = said[from..i]
            .iter()
            .filter_map(|l| us(l, "[TIMER] [ASYNC_NAME] set for "))
            .collect();
        let expires = said[i..]
            .iter()
            .take_while(|l| l.starts_with("[TIMER] ") || *l == &said[i])
            .find_map(|l| us(l, "[TIMER] [ASYNC_NAME] expires in "));
        passes.push((i, armed, expires));
        from = i + 1;
    }
    let won = at(&said, 0, "[HAPPY-EYEBALLS] connect attempt #0 successful");
    let connected = at(&said, won, "[DNS] connected filter chain below");
    let kept: Vec<_> = passes.iter().filter(|p| p.0 < connected).collect();
    assert!(kept.iter().any(|p| p.0 < won), "{said:#?}");
    assert!(kept.iter().any(|p| p.0 > won), "{said:#?}");
    for (_, armed, expires) in kept {
        assert_eq!(armed.len(), 5, "{armed:?} {said:#?}");
        assert_eq!([armed[0], armed[2], armed[4]], [soon; 3], "{armed:?}");
        assert!(armed[1] > soon && armed[3] == armed[1], "{armed:?}");
        assert!(
            expires.is_some_and(|e| e <= soon),
            "the addresses' sooner wait stands: {said:#?}"
        );
    }
}

/// The library's socket `fd` is in the pollset through the handshake, as
/// C's DNS filter puts it in (`Curl_resolv_pollset`), and said as no
/// socket filter's: the TLS filter's line names the connection's.
fn polled_as_the_resolver_s(said: &[String], fd: u64) {
    let won = at(said, 0, "[HAPPY-EYEBALLS] connect attempt #0 successful");
    let shaking = said[won..]
        .iter()
        .position(|l| l.starts_with("[SSL] adjust_pollset, POLLIN fd="))
        .map(|i| won + i)
        .unwrap_or_else(|| panic!("{said:#?}"));
    let set = said[shaking..]
        .iter()
        .find(|l| l.starts_with("[MULTI] [CONNECTING] pollset["))
        .unwrap_or_else(|| panic!("{said:#?}"));
    assert!(set.contains(&format!("fd={fd} IN")), "{said:#?}");
    let own = format!("fd={fd}");
    assert!(
        !said
            .iter()
            .any(|l| l.contains("] adjust_pollset, ") && l.ends_with(&own)),
        "{said:#?}"
    );
}

/// Through the network's resolver, said as C's threaded resolver says it,
/// AAAA answered during the handshake is kept and said, its addresses as
/// they are taken.
#[test]
fn through_the_resolver_an_answer_during_the_handshake_is_kept() {
    let said = transfer(&Backend::Resolver, true, |_, _| {}, |_, _| {});
    answered_meanwhile_is_said(&said);
    let came = at(&said, 0, "[DNS] Host late.test:443 resolved IPv6: ::1");
    assert_eq!(
        said[came + 2],
        "[DNS] [A+AAAA] resolve complete for late.test:443"
    );
}

/// Through the network's resolver, the resolve still going on as the
/// chain connects is kept in the resolver through the handshake and let
/// go of there then.
#[test]
fn through_the_resolver_a_resolve_still_going_on_goes_as_the_chain_connects() {
    let said = transfer(
        &Backend::Resolver,
        false,
        |_, net| assert_eq!(net.resolving(), 1, "kept through the handshake"),
        |_, net| assert_eq!(net.resolving(), 0, "let go of"),
    );
    looked_at_through_the_handshake(&said);
}

/// A connect that runs out during the handshake with the name's resolve
/// still going on times out as "Resolving", as C names it while the DNS
/// filter has not announced the name resolved (`bits.dns_resolved`); once
/// the answer has come, as "Connection". C's tool says the same against
/// an `https` origin holding its first flight, AAAA answered after the
/// limit and before it.
#[test]
fn a_handshake_timed_out_beside_the_resolve_times_out_as_resolving() {
    let said = |aaaa_meanwhile| {
        let lines = transfer_ending(
            &Backend::Resolver,
            aaaa_meanwhile,
            Some(150),
            |_, _| {},
            |_, _| {},
        );
        at(&lines, 0, "[HAPPY-EYEBALLS] connect attempt #0 successful");
        let failed: Vec<String> = lines
            .iter()
            .filter(|l| l.contains(" timed out after "))
            .cloned()
            .collect();
        assert_eq!(failed.len(), 1, "{lines:#?}");
        failed[0].split(" after ").next().unwrap().to_owned()
    };
    assert_eq!(said(false), "Resolving timed out");
    assert_eq!(said(true), "Connection timed out");
}

/// A setup that fails with resolves of a library's still going on lets go
/// of each as its record is told the transfer is done, its socket said
/// closed right after, before the output's end: `ares_destroy` in
/// `Curl_async_ares_shutdown`. C's tool over c-ares says it so where the
/// certificate is not the host's (pytest's test_05_05).
#[test]
fn through_a_library_a_setup_failed_closes_each_resolve_as_it_is_shut_down() {
    let (fd, record_fd) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let backend = Backend::Library {
        alive: Arc::default(),
        runs: Arc::default(),
        fd: fd.clone(),
        record_fd: Some(record_fd.clone()),
    };
    let said = transfer_ending(&backend, false, Some(150), |_, _| {}, |_, _| {});
    let ended = said
        .iter()
        .position(|l| l.contains("multi_done: status: 28"))
        .unwrap_or_else(|| panic!("the transfer timed out: {said:#?}"));
    let closed = |fd: &AtomicU64| {
        let fd = fd.load(Ordering::Relaxed);
        format!("[MULTI] [FAILED] Curl_multi_will_close fd={fd}")
    };
    assert_eq!(
        said[ended + 1..ended + 5],
        [
            "[DNS] [2] shutdown async".to_owned(),
            closed(&fd),
            "[DNS] [1] shutdown async".to_owned(),
            closed(&record_fd),
        ],
        "{said:#?}"
    );
}

/// The same over DoH, AAAA's probe still out beside the connection's
/// handshake: said done with right after the record of its resolve is
/// told the transfer is done (`Curl_async_shutdown`'s `Curl_doh_cleanup`).
#[test]
fn over_doh_a_setup_failed_says_the_probe_still_out_done() {
    let said = transfer_ending(&Backend::Doh, false, Some(150), |_, _| {}, |_, _| {});
    let ended = said
        .iter()
        .position(|l| l.contains("multi_done: status: 28"))
        .unwrap_or_else(|| panic!("the transfer timed out: {said:#?}"));
    let probes: Vec<&str> = said[ended..]
        .iter()
        .map(String::as_str)
        .filter(|l| l.ends_with(" shutdown async") || l.ends_with("probe done"))
        .collect();
    assert_eq!(
        probes[..2],
        ["[DNS] [2] shutdown async", "[DNS] [DoH] probe done"],
        "{said:#?}"
    );
}

/// Whether the name's timer is armed as each of the transfer's pollsets
/// is said in `state`, past line `from`: the timers armed are said right
/// after it.
fn name_timer_in(said: &[String], from: usize, state: &str) -> Vec<bool> {
    let head = format!("[MULTI] [{state}] pollset[");
    let mut armed = Vec::new();
    for (i, l) in said.iter().enumerate().skip(from) {
        if !l.starts_with(&head) {
            continue;
        }
        let name = said[i + 1..]
            .iter()
            .take_while(|l| l.starts_with("[TIMER] "))
            .any(|l| l.starts_with("[TIMER] [ASYNC_NAME] expires in "));
        armed.push(name);
    }
    armed
}

/// Through a resolver library, as c-ares, the resolve answered during the
/// handshake goes on arming the name's timer, for its time left, while its
/// record is kept, and the timer stays armed once the record goes: C's
/// channel, still open, arms it in each pollset (`Curl_async_pollset`),
/// and nothing disarms it. C's debug build over c-ares says
/// `timeouts=1` through the rest of the handshake and in PERFORMING, the
/// name's timer the one armed.
#[test]
fn through_a_library_the_name_timer_stays_armed_once_answered() {
    let backend = Backend::Library {
        alive: Arc::default(),
        runs: Arc::default(),
        fd: Arc::default(),
        record_fd: None,
    };
    let said = transfer(&backend, true, |_, _| {}, |_, _| {});
    let complete = at(
        &said,
        0,
        "[DNS] [A+AAAA] resolve complete for late.test:443",
    );
    let connecting = name_timer_in(&said, complete, "CONNECTING");
    assert!(!connecting.is_empty(), "{said:#?}");
    assert!(connecting.iter().all(|&armed| armed), "{said:#?}");
    let connected = at(&said, complete, "[DNS] connected filter chain below");
    let performing = name_timer_in(&said, connected, "PERFORMING");
    assert!(!performing.is_empty(), "{said:#?}");
    assert!(performing.iter().all(|&armed| armed), "{said:#?}");
}

/// Through the network's resolver, said as C's threaded resolver says it,
/// the resolve still going on beside the handshake arms the name's timer
/// for its time left, and its answer disarms it, said between the
/// answers' lines and the resolve's end: C's threaded build says
/// `timeouts=1` through the handshake with AAAA still out,
/// `[TIMER] [ASYNC_NAME] cleared` as it takes the answer, and
/// `timeouts=0` once it has come (`Curl_async_pollset`,
/// `Curl_expire_clear`).
#[test]
fn through_the_resolver_the_name_timer_is_armed_until_the_answer() {
    let said = transfer(&Backend::Resolver, true, |_, _| {}, |_, _| {});
    let won = at(&said, 0, "[HAPPY-EYEBALLS] connect attempt #0 successful");
    let complete = at(
        &said,
        won,
        "[DNS] [A+AAAA] resolve complete for late.test:443",
    );
    let v6 = at(&said, won, "[DNS] Host late.test:443 resolved IPv6: ::1");
    assert_eq!(
        said[v6 + 1..complete],
        ["[TIMER] [ASYNC_NAME] cleared"],
        "{said:#?}"
    );
    let shaking = name_timer_in(&said[..complete], won, "CONNECTING");
    assert!(!shaking.is_empty(), "{said:#?}");
    assert!(shaking.iter().all(|&armed| armed), "{said:#?}");
    let answered = name_timer_in(&said, complete, "CONNECTING");
    assert!(!answered.is_empty(), "{said:#?}");
    assert!(answered.iter().all(|&armed| !armed), "{said:#?}");
}

/// Over DoH, nothing arms the name's timer: the probes are transfers of
/// their own, which wake the multi (`Curl_resolv_pollset` passes DoH by).
#[test]
fn over_doh_the_name_timer_is_never_armed() {
    let said = transfer(&Backend::Doh, true, |_, _| {}, |_, _| {});
    let armed = name_timer_in(&said, 0, "CONNECTING");
    assert!(!armed.is_empty(), "{said:#?}");
    assert!(armed.iter().all(|&armed| !armed), "{said:#?}");
}

/// What an FTPS download over a resolver library said, and the number
/// of the socket its data connection's resolve waits on.
struct FtpOverLibrary {
    said: Vec<String>,
    data_fd: u64,
    /// How the transfer ended, if it did.
    result: Option<Result<(), ErrorKind>>,
}

/// When the library's AAAA comes for an FTPS download's names.
#[derive(Clone, Copy, PartialEq)]
enum Aaaa {
    Never,
    /// As the data connection races, its first attempt waiting.
    Racing,
    /// During the data connection's TLS handshake.
    Shaking,
    /// As `Racing`, failing.
    FailsRacing,
    /// As `Shaking`, failing.
    FailsShaking,
}

impl Aaaa {
    fn fails(self) -> bool {
        matches!(self, Aaaa::FailsRacing | Aaaa::FailsShaking)
    }
}

/// An FTPS download of `ftps://ftp.example:8021/f` over `--connect-to
/// ::late.test:8021`, both of its connections' names resolved by a
/// resolver library whose AAAA comes once its gate opens, as `aaaa`
/// says; the server holds the data connection's TLS handshake. Its data
/// peer accepts 50 ms after it is dialed. `held` is told, while the handshake is held, what was said,
/// whether in each pass the data connection's resolve ran its socket was
/// waited on and whether the TLS had started, and where in what was said
/// the data connection was dialed and its TLS started.
fn ftp_over_a_library(
    aaaa: Aaaa,
    held: impl FnOnce(&[String], &[(bool, bool)], usize, usize),
) -> FtpOverLibrary {
    let clock = ManualClock::new().unwrap();
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        fake::WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"213 5\r\n"),
        tls(b"150 here\r\n226 done\r\n"),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&control, false).per_send();
    let file = [fake::WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    let (control_at, data_at) = (
        SocketAddr::from(([127, 0, 0, 1], 8021)),
        SocketAddr::from(([127, 0, 0, 1], 8022)),
    );
    let net = FakeNet::new(clock.clone())
        .with_peer(control_at, Peer::Accepts)
        .with_conversation(control_at, control)
        .with_peer(data_at, Peer::AcceptsAfter(Duration::from_millis(50)))
        .with_conversation(data_at, file.clone());
    // The library's sockets, the control connection's resolve's and the
    // data connection's, numbered past the transfer's own.
    let to = SocketAddr::from(([127, 0, 0, 1], 53));
    let own = Box::leak(Box::new(
        FakeNet::new(clock.clone()).with_peer(to, Peer::Silent),
    ));
    let mut open = || {
        own.open(
            &crate::conn::io::Remote::Inet(to),
            crate::conn::io::SocketKind::Datagram,
        )
        .unwrap()
    };
    for _ in 0..8 {
        std::mem::forget(open());
    }
    let sockets = vec![open(), open()];
    let data_resolve = sockets[1].key();
    let gate = Gate::default();
    let made = Arc::new(AtomicU32::new(0));
    let lib: &'static Library = Box::leak(Box::new(Library {
        fails: aaaa.fails(),
        aaaa: gate.0.clone(),
        alive: Arc::default(),
        runs: Arc::default(),
        made: made.clone(),
        sockets: Lock::new(sockets),
        record_socket: Lock::new(None),
        addresses_due: None,
        clock: None,
    }));
    let mut m = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let backend: &'static fake::FakeTls = Box::leak(Box::new(fake::FakeTls::ticketing().unwrap()));
    let mut easy = Easy::new();
    easy.set_libraries(
        crate::libraries::SharedLibraries::new(crate::libraries::Libraries {
            tls: Some(crate::libraries::Library::Static(backend)),
            dns: Some(lib as &'static dyn crate::conn::io::DnsLibrary),
            ..crate::libraries::Libraries::NONE
        })
        .unwrap(),
    );
    let lines = Lines::default();
    let o = easy.options_mut();
    o.set_url(Some(b"ftps://ftp.example:8021/f")).unwrap();
    o.connect_to.set([&b"::late.test:8021"[..]]).unwrap();
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let c = crate::components::Components::new().unwrap();
    c.configure(b"dns,multi,timer");
    easy.set_components(Some(c));
    m.add(Box::new(easy), (), &mut NoEvents).unwrap();
    let mut passes: Vec<(bool, bool)> = Vec::new();
    let shaking_from = std::cell::Cell::new(None);
    let run = |m: &mut Multi, passes: &mut Vec<(bool, bool)>| {
        for _ in 0..300 {
            m.perform(&mut NoEvents).unwrap();
            let mut waited = false;
            m.sockets(&mut NoEvents, |key, events| {
                waited |= key == data_resolve && events.contains(Events::IN);
            })
            .unwrap();
            let dialed = || {
                lines
                    .0
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l == "  Trying 127.0.0.1:8022...")
            };
            if matches!(aaaa, Aaaa::Racing | Aaaa::FailsRacing) && dialed() {
                gate.open();
            }
            if made.load(Ordering::Relaxed) == 2 {
                let shaking = !file.received().is_empty();
                passes.push((waited, shaking));
                if shaking && shaking_from.get().is_none() {
                    shaking_from.set(Some(lines.0.lock().unwrap().len()));
                }
            }
            clock.advance(Duration::from_millis(1));
        }
    };
    run(&mut m, &mut passes);
    let said = lines.0.lock().unwrap().clone();
    let dialed = at(&said, 0, "  Trying 127.0.0.1:8022...");
    if aaaa == Aaaa::FailsRacing {
        return FtpOverLibrary {
            said,
            data_fd: socket_number(data_resolve),
            result: m.info_read().map(|msg| msg.result),
        };
    }
    let shaking = shaking_from.get().expect("its TLS started");
    held(&said, &passes, dialed, shaking);
    if matches!(aaaa, Aaaa::Shaking | Aaaa::FailsShaking) {
        gate.open();
        run(&mut m, &mut passes);
    }
    let result = match aaaa.fails() {
        true => m.info_read().map(|msg| msg.result),
        false => {
            file.allow(2);
            run(&mut m, &mut passes);
            let said = lines.0.lock().unwrap().clone();
            let result = m.info_read().map(|msg| msg.result);
            assert_eq!(result, Some(Ok(())), "{said:#?}");
            result
        }
    };
    FtpOverLibrary {
        said: lines.0.lock().unwrap().clone(),
        data_fd: socket_number(data_resolve),
        result,
    }
}

/// FTP's data connection, its name resolved through `--connect-to` by a
/// resolver library, waits on the library's socket while the name is
/// still resolving, both before the connection is up and through its TLS
/// handshake, and arms the name's timer for it, as C's DNS filter heading
/// the data connection's chain does in its pollset
/// (`Curl_resolv_pollset`); and the answer that comes meanwhile is kept
/// and said.
#[test]
fn ftp_s_data_connection_waits_on_its_late_resolve_s_socket() {
    let ran = ftp_over_a_library(Aaaa::Shaking, |said, passes, dialed, shaking| {
        let armed = |lines: &[String]| {
            lines
                .iter()
                .any(|l| l.starts_with("[TIMER] [ASYNC_NAME] set for "))
        };
        assert!(armed(&said[dialed..shaking]), "racing: {said:#?}");
        assert!(armed(&said[shaking..]), "through its TLS: {said:#?}");
        let before: Vec<bool> = passes.iter().filter(|p| !p.1).map(|p| p.0).collect();
        let tls: Vec<bool> = passes.iter().filter(|p| p.1).map(|p| p.0).collect();
        assert!(!before.is_empty() && !tls.is_empty(), "{said:#?}");
        assert!(
            before.iter().all(|w| *w),
            "before it is up: {before:?} {said:#?}"
        );
        assert!(tls.iter().all(|w| *w), "through its TLS: {tls:?} {said:#?}");
    });
    let said = &ran.said;
    let host = at(said, 0, "Host late.test:8022 was resolved.");
    let connected = at(said, host, "[DNS-1] connected filter chain below");
    assert!(
        said[connected + 1].ends_with("] destroy async"),
        "{said:#?}"
    );
}

/// The data connection's resolve still going on as it races is looked at
/// in each call of its connect, as the name's filter heading its chain
/// looks (`cf_dns_connect`): AAAA answered meanwhile is taken and said
/// before its TLS starts. Answered, the library's record still arms the
/// name's timer through the TLS, until it goes as the chain connects, as
/// C's c-ares channel arms it in each pollset while it is open
/// (`Curl_async_pollset`).
#[test]
fn ftp_s_data_connection_takes_an_answer_as_it_races() {
    let ran = ftp_over_a_library(Aaaa::Racing, |said, _, dialed, shaking| {
        let host = at(said, dialed, "Host late.test:8022 was resolved.");
        assert!(host < shaking, "before its TLS: {said:#?}");
        assert!(
            said[shaking..]
                .iter()
                .any(|l| l.starts_with("[TIMER] [ASYNC_NAME] set for ")),
            "armed through its TLS: {said:#?}"
        );
    });
    let said = &ran.said;
    let connected = at(said, 0, "[DNS-1] connected filter chain below");
    assert!(
        said[connected + 1].ends_with("] destroy async"),
        "{said:#?}"
    );
}

/// The data connection's resolve still going on as all of its chain
/// connects, its TLS too, goes with the name's filter: its library's
/// socket closed right after its record's `destroy async`
/// (`cf_dns_connect`'s `Curl_resolv_destroy`).
#[test]
fn ftp_s_data_connection_lets_go_of_its_late_resolve_as_its_chain_connects() {
    let ran = ftp_over_a_library(Aaaa::Never, |_, _, _, _| {});
    let said = &ran.said;
    assert!(
        !said
            .iter()
            .any(|l| l.starts_with("Host late.test:8022 was resolved")),
        "{said:#?}"
    );
    let connected = at(said, 0, "[DNS-1] connected filter chain below");
    assert!(
        said[connected + 1].ends_with("] destroy async"),
        "{said:#?}"
    );
    let closed = format!(
        "[MULTI] [DOING_MORE] Curl_multi_will_close fd={}",
        ran.data_fd
    );
    assert_eq!(said[connected + 2], closed, "{said:#?}");
}

/// A proxy that closes the connection as it asks for credentials is
/// dialed again (`cf_setup_connect` discards the chain below the name's
/// filter), and the resolve of its name still going on goes on above
/// it: an answer that comes while the second `CONNECT` waits is kept and
/// said, as C's filter, left as it is by the redial, says it.
#[test]
fn a_late_resolve_lives_on_through_a_redial_for_the_proxy_s_407() {
    let clock = ManualClock::new().unwrap();
    let challenge: &[u8] = b"HTTP/1.1 407 Who\r\n\
        Proxy-Authenticate: Basic realm=\"p\"\r\nProxy-Connection: close\r\n\
        Content-Length: 0\r\n\r\n";
    let first = Conversation::replies(&[challenge], true);
    let second = Conversation::replies(
        &[
            b"HTTP/1.1 200 Fine\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ],
        false,
    )
    .held();
    let at_proxy = SocketAddr::from(([127, 0, 0, 1], 8080));
    let late = crate::conn::io::Late::new();
    let net = FakeNet::new(clock.clone())
        .with_peer(at_proxy, Peer::Accepts)
        .with_conversation(at_proxy, first.clone())
        .with_conversation(at_proxy, second.clone())
        .with_late_name(
            "proxy.test",
            &[[127, 0, 0, 1].into(), Ipv6Addr::LOCALHOST.into()],
            &late,
        )
        .with_v4_first();
    let mut m = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let mut easy = Easy::new();
    let lines = Lines::default();
    let o = easy.options_mut();
    o.set_url(Some(b"http://origin.example/a")).unwrap();
    o.set_proxy_url(Some(b"proxy.test:8080".to_vec())).unwrap();
    let proxy = o.proxy.make_mut().unwrap();
    proxy.tunnel = true;
    proxy.user = Some(b"u".to_vec());
    proxy.password = Some(crate::hash::Secret::joined(&[b"p"]).unwrap());
    proxy.auth = crate::options::HttpAuth(crate::options::AuthMethods::ANY);
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let c = crate::components::Components::new().unwrap();
    c.configure(b"dns");
    easy.set_components(Some(c));
    m.add(Box::new(easy), (), &mut NoEvents).unwrap();
    let run = |m: &mut Multi| {
        for _ in 0..100 {
            m.perform(&mut NoEvents).unwrap();
            clock.advance(Duration::from_millis(1));
        }
    };
    run(&mut m);
    assert!(
        String::from_utf8_lossy(&second.received()).starts_with("CONNECT "),
        "dialed again: {:#?}",
        lines.0.lock().unwrap()
    );
    late.release();
    run(&mut m);
    second.allow(2);
    run(&mut m);
    assert_eq!(m.info_read().map(|msg| msg.result), Some(Ok(())));
    let said = lines.0.lock().unwrap().clone();
    let again = at(&said, 0, "Connect me again please");
    let host = at(&said, again, "Host proxy.test:8080 was resolved.");
    assert_eq!(
        said[host + 1..host + 3],
        ["IPv6: ::1", "IPv4: 127.0.0.1"],
        "{said:#?}"
    );
    let connected = at(&said, host, "[DNS] connected filter chain below");
    assert!(
        said[connected + 1].ends_with("] destroy async"),
        "{said:#?}"
    );
}

/// Beside a QUIC first attempt that never answers, a TCP second started
/// at the soft timeout wins: the resolve of the name still going on,
/// which the first holds, goes as the chain connects, its library's
/// socket closed right after its record's `destroy async`, as C's DNS
/// filter above both attempts lets go of it (`cf_dns_connect`).
#[test]
fn a_first_attempt_lost_to_the_second_lets_go_of_its_resolve_with_the_chain() {
    let (said, fd) = lost_to_the_second(b"dns,multi,https-connect", false);
    let second = said
        .iter()
        .position(|l| l.contains("starting h1"))
        .unwrap_or_else(|| panic!("the second started: {said:#?}"));
    let connected = at(&said, second, "[DNS] connected filter chain below");
    assert!(
        said[connected + 1].ends_with("] destroy async"),
        "{said:#?}"
    );
    assert_eq!(
        said[connected + 2],
        format!("[MULTI] [CONNECTING] Curl_multi_will_close fd={fd}"),
        "{said:#?}"
    );
}

/// The race of a QUIC first attempt and the TCP second that leads it, the
/// trace's components on as `config` says: what the transfer traced and
/// the number of the library's socket.
fn lost_to_the_second(config: &[u8], by_events: bool) -> (Vec<String>, u64) {
    let clock = ManualClock::new().unwrap();
    let at_origin = SocketAddr::from(([127, 0, 0, 1], 443));
    let quic_talk = Conversation::replies(&[], false).per_send();
    let response = fake::records(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
    let tcp_talk = Conversation::replies(&[fake::WELCOME, &response], false).per_send();
    let net = FakeNet::new(clock.clone())
        .with_peer(at_origin, Peer::AcceptsAfter(Duration::from_millis(50)))
        .with_datagram_peer(at_origin, Peer::Silent)
        .with_conversation(at_origin, quic_talk)
        .with_conversation(at_origin, tcp_talk.clone());
    // The library's socket, numbered past the transfer's own.
    let to = SocketAddr::from(([127, 0, 0, 1], 53));
    let own = Box::leak(Box::new(
        FakeNet::new(clock.clone()).with_peer(to, Peer::Silent),
    ));
    let mut open = || {
        own.open(
            &crate::conn::io::Remote::Inet(to),
            crate::conn::io::SocketKind::Datagram,
        )
        .unwrap()
    };
    for _ in 0..8 {
        std::mem::forget(open());
    }
    let socket = open();
    let fd = socket_number(socket.key());
    let alive = Arc::new(AtomicBool::new(false));
    let lib: &'static Library = Box::leak(Box::new(Library {
        fails: false,
        aaaa: Arc::default(),
        alive: alive.clone(),
        runs: Arc::default(),
        made: Arc::default(),
        sockets: Lock::new(vec![socket]),
        record_socket: Lock::new(None),
        addresses_due: None,
        clock: None,
    }));
    let script = crate::http3::fake::Script::new();
    script
        .lock()
        .unwrap()
        .out
        .extend([vec![1; 1200], vec![2; 1200], vec![]]);
    let h3: &'static crate::http3::fake::FakeHttp3 =
        Box::leak(Box::new(crate::http3::fake::FakeHttp3::new(script)));
    let tls: &'static fake::FakeTls = Box::leak(Box::new(fake::FakeTls::agreeing().unwrap()));
    let mut m: Multi = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let mut easy = Easy::new();
    easy.set_libraries(
        crate::libraries::SharedLibraries::new(crate::libraries::Libraries {
            tls: Some(crate::libraries::Library::Static(tls)),
            h3: Some(h3),
            dns: Some(lib as &'static dyn crate::conn::io::DnsLibrary),
            ..crate::libraries::Libraries::NONE
        })
        .unwrap(),
    );
    let lines = Lines::default();
    let o = easy.options_mut();
    o.set_url(Some(ORIGIN.as_bytes())).unwrap();
    o.http.version = crate::options::HttpVersion::Http3;
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let c = crate::components::Components::new().unwrap();
    c.configure(config);
    easy.set_components(Some(c));
    let mut ended = None;
    if by_events {
        let id = m.add(Box::new(easy), (), &mut Watching).unwrap();
        ended = Some(crate::multi::drive_by_events(&mut m, id).unwrap());
    } else {
        m.add(Box::new(easy), (), &mut NoEvents).unwrap();
        for _ in 0..3000 {
            m.perform(&mut NoEvents).unwrap();
            if let Some(msg) = m.info_read() {
                ended = Some(msg.result);
                break;
            }
            clock.advance(Duration::from_millis(1));
        }
    }
    let said = lines.0.lock().unwrap().clone();
    assert_eq!(ended, Some(Ok(())), "{said:#?}");
    assert!(!alive.load(Ordering::Relaxed), "let go of");
    (said, fd)
}

/// An application that runs the multi by its events.
struct Watching;

impl crate::multi::MultiEvents<crate::multi::NoHost> for Watching {
    fn on_timer(&mut self) -> Option<&mut dyn crate::multi::OnTimer<crate::multi::NoHost>> {
        Some(self)
    }

    fn on_socket(&mut self) -> Option<&mut dyn crate::multi::OnSocket<crate::multi::NoHost>> {
        Some(self)
    }
}

impl crate::multi::OnTimer<crate::multi::NoHost> for Watching {
    fn timer(
        &mut self,
        _: &mut crate::multi::EventCx<'_, crate::multi::NoHost>,
        _: crate::multi::TimerChange,
    ) -> Result<(), crate::multi::Abort> {
        Ok(())
    }
}

impl crate::multi::OnSocket<crate::multi::NoHost> for Watching {
    fn socket(
        &mut self,
        _: &mut crate::multi::EventCx<'_, crate::multi::NoHost>,
        _: crate::multi::SocketFor,
        _: crate::multi::SocketKey,
        _: crate::multi::SocketWhat,
        _: Option<()>,
    ) -> Result<(), crate::multi::Abort> {
        Ok(())
    }
}

/// An application that notes what its timer is told.
#[derive(Default)]
struct Timed(Vec<Option<Duration>>);

impl crate::multi::MultiEvents<crate::multi::NoHost> for Timed {
    fn on_timer(&mut self) -> Option<&mut dyn crate::multi::OnTimer<crate::multi::NoHost>> {
        Some(self)
    }
}

impl crate::multi::OnTimer<crate::multi::NoHost> for Timed {
    fn timer(
        &mut self,
        _: &mut crate::multi::EventCx<'_, crate::multi::NoHost>,
        t: crate::multi::TimerChange,
    ) -> Result<(), crate::multi::Abort> {
        self.0.push(match t {
            crate::multi::TimerChange::Set(d) => Some(d),
            crate::multi::TimerChange::Clear => None,
        });
        Ok(())
    }
}

/// An upload paused both ways as it waits for a 100 is woken once as the
/// wait ends, and not again until it is unpaused: C arms the wait's timer
/// once, and was told of no other in a second and a half after the pause,
/// where the timer was set at once, and again, for as long as it lasted.
#[test]
fn a_paused_upload_s_wait_for_a_100_wakes_it_once() {
    use crate::multi::{PauseRequest, SocketEvent};
    let clock = ManualClock::new().unwrap();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], 8990));
    let talk = Conversation::replies(&[b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"], false);
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let mut m: Multi = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let mut e = Easy::new();
    let o = e.options_mut();
    o.set_url(Some(b"http://127.0.0.1:8990/p")).unwrap();
    o.method = crate::options::Method::Post;
    o.upload =
        crate::options::UploadSource::Bytes(curl_alloc::TryArc::try_new(b"a=b".to_vec()).unwrap());
    o.http.headers = crate::options::UserHeaders::new([&b"Expect: 100-continue"[..]]).unwrap();
    let mut ev = Timed::default();
    let id = m.add(Box::new(e), (), &mut ev).unwrap();
    for _ in 0..8 {
        m.perform(&mut ev).unwrap();
    }
    assert_eq!(m.timeout(), Some(Duration::from_secs(1)), "it waits");
    m.pause(id, PauseRequest::ALL, &mut ev).unwrap();
    clock.advance(Duration::from_secs(1));
    m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    ev.0.clear();
    for _ in 0..5 {
        m.socket_action(SocketEvent::Timeout, &mut ev).unwrap();
    }
    assert!(!ev.0.contains(&Some(Duration::ZERO)), "{:?}", ev.0);
    assert!(!talk.received().ends_with(b"a=b"), "it is paused");
    m.pause(id, PauseRequest::CONT, &mut ev).unwrap();
    for _ in 0..3 {
        m.perform(&mut ev).unwrap();
    }
    assert!(talk.received().ends_with(b"a=b"), "its wait is over");
}

/// Once the TCP second races the QUIC first, the pollset trace names the
/// first's socket as its UDP filter's and counts the resolve's socket the
/// first holds among the first attempt's, then the second's own on top,
/// as C's happy eyeballs filters say them (`cf_ip_happy_adjust_pollset`).
#[test]
fn the_race_s_pollset_counts_the_first_s_resolve_among_its_sockets() {
    let (said, _) = lost_to_the_second(b"dns,multi,https-connect,udp,happy-eyeballs", true);
    let second = said
        .iter()
        .position(|l| l.contains("starting h1"))
        .unwrap_or_else(|| panic!("the second started: {said:#?}"));
    let udp = at(
        &said,
        second,
        "[UDP] adjust_pollset, sub-chain, POLLIN fd=1000",
    );
    assert_eq!(
        said[udp + 1..udp + 4],
        [
            "[HAPPY-EYEBALLS] adjust_pollset -> 0, 2 socks",
            "[HAPPY-EYEBALLS] adjust_pollset -> 0, 3 socks",
            "[HTTPS-CONNECT] adjust_pollset -> 0, 3 socks",
        ],
        "{said:#?}"
    );
}

/// An HTTP/3 transfer whose alternative service prefers HTTP/1.1 races a
/// TCP first attempt against a QUIC second (C's test_06_21). The first
/// dials and fails its TLS while AAAA is still out; the second races on,
/// and AAAA's answer, coming after, is still taken, said, and raced to:
/// the resolve is the name's filter's, above both attempts, which C's
/// chain keeps whichever of them fails (`cf_dns_connect`), not the failed
/// first's to keep from the second.
#[test]
fn a_first_attempt_failed_once_dialed_leaves_the_resolve_to_the_second() {
    let (said, alive) = first_failed_once_dialed(true);
    let failed = at(&said, 0, "[HTTPS-CONNECT] h1 baller failed, starting h3");
    let complete = at(
        &said,
        failed,
        "[DNS] [A+AAAA] resolve complete for late.test:443",
    );
    let host = at(&said, complete, "Host late.test:443 was resolved.");
    assert_eq!(said[host + 1], "IPv6: ::1", "{said:#?}");
    // The second races the address that came.
    at(
        &said,
        host,
        "[HAPPY-EYEBALLS] starting next attempt for ipv6 -> 0",
    );
    assert!(!alive, "let go of");
}

/// The same race with AAAA never answered: the transfer times out with the
/// name's resolve still going on, and lets go of it as it is done
/// (`Curl_resolv_destroy` as the connection's filters go).
#[test]
fn a_race_failed_with_the_resolve_going_on_lets_go_of_it() {
    let (said, alive) = first_failed_once_dialed(false);
    at(&said, 0, "[HTTPS-CONNECT] h1 baller failed, starting h3");
    assert!(
        said.iter()
            .any(|l| l.starts_with("Connection timeout after ")),
        "{said:#?}"
    );
    assert!(!alive, "let go of");
}

/// `a_first_attempt_failed_once_dialed_leaves_the_resolve_to_the_second`'s
/// transfer, AAAA answering once the first failed if `answers`: what was
/// said, and whether the library's resolve was alive as it ended.
fn first_failed_once_dialed(answers: bool) -> (Vec<String>, bool) {
    let clock = ManualClock::new().unwrap();
    let v4 = SocketAddr::from(([127, 0, 0, 1], 443));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
    // The TCP peer hangs up on the TLS handshake; QUIC's never answer.
    let tcp_talk = Conversation::replies(&[b""], true).greeting();
    let quic_talk = Conversation::replies(&[], false).per_send();
    let quic_v6_talk = Conversation::replies(&[], false).per_send();
    let net = FakeNet::new(clock.clone())
        .with_peer(v4, Peer::Accepts)
        .with_datagram_peer(v4, Peer::Silent)
        .with_datagram_peer(v6, Peer::Silent)
        .with_conversation(v4, tcp_talk)
        .with_conversation(v4, quic_talk)
        .with_conversation(v6, quic_v6_talk);
    // The library's socket, numbered past the transfer's own.
    let to = SocketAddr::from(([127, 0, 0, 1], 53));
    let own = Box::leak(Box::new(
        FakeNet::new(clock.clone()).with_peer(to, Peer::Silent),
    ));
    let mut open = || {
        own.open(
            &crate::conn::io::Remote::Inet(to),
            crate::conn::io::SocketKind::Datagram,
        )
        .unwrap()
    };
    for _ in 0..8 {
        std::mem::forget(open());
    }
    let socket = open();
    let gate = Gate::default();
    let alive = Arc::new(AtomicBool::new(false));
    let lib: &'static Library = Box::leak(Box::new(Library {
        fails: false,
        aaaa: gate.0.clone(),
        alive: alive.clone(),
        runs: Arc::default(),
        made: Arc::default(),
        sockets: Lock::new(vec![socket]),
        record_socket: Lock::new(None),
        addresses_due: None,
        clock: None,
    }));
    let script = crate::http3::fake::Script::new();
    let h3: &'static crate::http3::fake::FakeHttp3 =
        Box::leak(Box::new(crate::http3::fake::FakeHttp3::new(script)));
    let tls: &'static fake::FakeTls = Box::leak(Box::new(fake::FakeTls::agreeing().unwrap()));
    let mut m: Multi = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let mut easy = Easy::new();
    easy.set_libraries(
        crate::libraries::SharedLibraries::new(crate::libraries::Libraries {
            tls: Some(crate::libraries::Library::Static(tls)),
            h3: Some(h3),
            dns: Some(lib as &'static dyn crate::conn::io::DnsLibrary),
            ..crate::libraries::Libraries::NONE
        })
        .unwrap(),
    );
    // HTTP/1.1 is preferred here, ahead of the HTTP/3 the transfer wants.
    let file = std::env::temp_dir().join(format!(
        "curl-core-late-h1-{answers}-{}",
        std::process::id()
    ));
    let entry = "h3 late.test 443 http/1.1 late.test 443 \"20991231 00:00:00\" 0 0\n";
    std::fs::write(&file, entry).unwrap();
    easy.add_alt_svc_file(Some(file.as_os_str().as_encoded_bytes()))
        .unwrap();
    std::fs::remove_file(&file).unwrap();
    let lines = Lines::default();
    let o = easy.options_mut();
    o.set_url(Some(ORIGIN.as_bytes())).unwrap();
    o.http.version = crate::options::HttpVersion::Http3;
    o.limits.connect = crate::time::TimeLimit::from_millis(1000);
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let c = crate::components::Components::new().unwrap();
    c.configure(b"dns,multi,https-connect,happy-eyeballs");
    easy.set_components(Some(c));
    m.add(Box::new(easy), (), &mut NoEvents).unwrap();
    let failed = "[HTTPS-CONNECT] h1 baller failed, starting h3";
    let mut ended = None;
    for _ in 0..3000 {
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            ended = Some(msg.result);
            break;
        }
        // AAAA answers once the first has failed.
        if answers && lines.0.lock().unwrap().iter().any(|l| l == failed) {
            gate.open();
        }
        clock.advance(Duration::from_millis(1));
    }
    let said = lines.0.lock().unwrap().clone();
    assert!(matches!(ended, Some(Err(_))), "{ended:?} {said:#?}");
    (said, alive.load(Ordering::Relaxed))
}

/// FTP's data connection whose name's resolve fails, as it races or
/// through its TLS handshake, fails the transfer at once and closes, as
/// C's DNS filter heading its chain fails its connect (`cf_dns_connect`).
#[test]
fn ftp_s_data_connection_fails_with_its_late_resolve() {
    for aaaa in [Aaaa::FailsRacing, Aaaa::FailsShaking] {
        let ran = ftp_over_a_library(aaaa, |_, _, _, _| {});
        assert!(
            matches!(ran.result, Some(Err(_))),
            "{:?}: {:?} {:#?}",
            aaaa as u8,
            ran.result,
            ran.said
        );
        let at = |line: &str| ran.said.iter().position(|l| l.starts_with(line));
        let call = at("[DNS-1] Curl_conn_connect(), filter returned 6");
        let named = at("[MULTI] [DOING_MORE] failed to connect [CHAIN-1][!DNS][!SETUP]");
        assert!(call.is_some() && call < named, "{:#?}", ran.said);
    }
}

/// A resolve of the library [`Failing`] stands for: 127.0.0.1 at once,
/// AAAA failing once `fail` is set; the record no such name.
#[derive(Debug)]
struct FailingResolve {
    record: bool,
    fail: Arc<AtomicBool>,
}

impl crate::conn::io::DnsResolve for FailingResolve {
    fn perform(&mut self) -> Result<(), curl_alloc::OutOfMemory> {
        Ok(())
    }
    fn wants(&self) -> &[(Box<dyn crate::conn::io::Socket>, Events)] {
        &[]
    }
    fn due(&self, within: Duration) -> Duration {
        within.min(Duration::from_millis(1))
    }
    fn partial(&self) -> Result<crate::conn::io::Partial, curl_alloc::OutOfMemory> {
        Ok(crate::conn::io::Partial {
            addrs: vec![IpAddr::from([127, 0, 0, 1]).into()],
            v6_answered: false,
            v4_answered: true,
        })
    }
    fn ongoing(&self) -> (u32, &'static str) {
        if self.record { (0, "-") } else { (1, "A") }
    }
    fn answer(
        &mut self,
    ) -> Option<Result<Vec<crate::conn::io::ScopedIp>, crate::conn::io::ResolveFailure>> {
        if self.record {
            return Some(Ok(Vec::new()));
        }
        self.fail
            .load(Ordering::Relaxed)
            .then_some(Err(crate::conn::io::ResolveFailure::NotFound))
    }
    fn record(&mut self) -> Option<crate::doh::RecordAnswer> {
        Some(crate::doh::RecordAnswer::NoSuchName)
    }
    fn explain(&self) -> Option<&'static str> {
        None
    }
    fn status(&self) -> i32 {
        0
    }
}

/// A resolver library whose resolves are [`FailingResolve`]s.
#[derive(Debug)]
struct Failing(Arc<AtomicBool>);

impl crate::conn::io::DnsLibrary for Failing {
    fn resolve(
        &self,
        ask: crate::conn::io::DnsAsk<'_>,
        _: &mut crate::conn::io::DnsSay<'_>,
    ) -> Result<Box<dyn crate::conn::io::DnsResolve>, crate::conn::io::DnsRefused> {
        Ok(Box::new(FailingResolve {
            record: ask.family.is_none(),
            fail: self.0.clone(),
        }))
    }
}

/// The name's resolve failing once the connection made on its first
/// answer is dialed, its TLS handshake under way, fails the transfer at
/// once, as C's DNS filter fails the connect it is in before its chain's
/// (`cf_dns_connect`'s hard failure), not at its connect timeout.
#[test]
fn a_resolve_failing_beside_a_dialed_connection_fails_it_at_once() {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], 443));
    // The peer accepts and holds the handshake.
    let talk = Conversation::replies(&[], false).per_send();
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone());
    let fail = Arc::new(AtomicBool::new(false));
    let lib: &'static Failing = Box::leak(Box::new(Failing(fail.clone())));
    let tls: &'static fake::FakeTls = Box::leak(Box::new(fake::FakeTls::agreeing().unwrap()));
    let mut m: Multi = Multi::with_env(Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let mut easy = Easy::new();
    easy.set_libraries(
        crate::libraries::SharedLibraries::new(crate::libraries::Libraries {
            tls: Some(crate::libraries::Library::Static(tls)),
            dns: Some(lib as &'static dyn crate::conn::io::DnsLibrary),
            ..crate::libraries::Libraries::NONE
        })
        .unwrap(),
    );
    let lines = Lines::default();
    let o = easy.options_mut();
    o.set_url(Some(ORIGIN.as_bytes())).unwrap();
    o.limits.connect = crate::time::TimeLimit::from_millis(1000);
    o.output.verbose = true;
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(crate::handler::Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let c = crate::components::Components::new().unwrap();
    c.configure(b"dns,multi");
    easy.set_components(Some(c));
    m.add(Box::new(easy), (), &mut NoEvents).unwrap();
    let mut ended = None;
    for ms in 0..1500 {
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            ended = Some((ms, msg.result));
            break;
        }
        if ms == 100 {
            // Dialed: the TLS's first flight has gone.
            assert!(
                !talk.received().is_empty(),
                "{:#?}",
                lines.0.lock().unwrap()
            );
            fail.store(true, Ordering::Relaxed);
        }
        clock.advance(Duration::from_millis(1));
    }
    let said = lines.0.lock().unwrap().clone();
    let Some((ms, Err(kind))) = ended else {
        panic!("{ended:?} {said:#?}");
    };
    assert!(ms < 110, "failed {ms} ms in, as {kind:?}: {said:#?}");
    // Said as any failed connect is (test 20).
    let at = said
        .iter()
        .position(|l| l == "[DNS] Curl_conn_connect(), filter returned 6")
        .unwrap_or_else(|| panic!("{said:#?}"));
    assert_eq!(
        said[at - 2..at + 2],
        [
            "[DNS] [A+AAAA] error resolving: 6",
            "[DNS] Curl_conn_connect(block=0) -> 6, done=0",
            "[DNS] Curl_conn_connect(), filter returned 6",
            "[MULTI] [CONNECTING] failed to connect [CHAIN][!DNS][!DNS][!HTTPS-CONNECT]",
        ]
    );
    assert!(
        said.iter()
            .any(|l| l == "[MULTI] [CONNECTING] connect failed -> 6"),
        "{said:#?}"
    );
}

/// A socket's number as the trace prints it: a `RawSocket` is an `i32` on
/// Unix and already a `u64` on Windows, where the conversion is a no-op.
#[allow(clippy::useless_conversion)]
fn socket_number(key: crate::conn::io::SocketKey) -> u64 {
    u64::try_from(key.get()).expect("a socket's number is not negative")
}
