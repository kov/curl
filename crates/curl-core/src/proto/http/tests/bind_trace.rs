//! A socket's local end bound before it connects (`cf_socket_open`): to a
//! port of a range, to an interface by its name, to the address an
//! interface or a name has. Each expected sequence is the C build's for
//! the same setup, its descriptors and local ports the fake network's.

use std::net::IpAddr;

use super::*;
use crate::components::Components;
use crate::options::{Interface, LocalBind};

/// A handle tracing the socket.
fn tracing_tcp() -> Easy {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"tcp");
    e.set_components(Some(components));
    e
}

/// The lines of a run about binding and its socket, but the socket's
/// sends, receives and pollset.
fn bind_lines(ran: &Ran) -> Vec<String> {
    let said = [
        "  Trying ",
        "Local port",
        "Bind to local port",
        "Immediate connect fail",
        "bind failed",
        "socket successfully bound",
        "Local Interface",
        "bind: ",
        "bind name",
        "Could not resolve",
        "Could not bind",
        "connect to ",
        "Failed to connect",
        "Established connection",
    ];
    ran.seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| {
            let tcp = l.strip_prefix("[TCP] ").is_some_and(|rest| {
                !["send(", "recv(", "adjust_pollset", "query ALPN"]
                    .iter()
                    .any(|p| rest.starts_with(p))
            });
            tcp || said.iter().any(|p| l.starts_with(p))
        })
        .collect()
}

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            if l.starts_with("Trying ") {
                format!("  {l}")
            } else {
                l.to_owned()
            }
        })
        .collect()
}

/// A GET from a server at 127.0.0.1 on a network `net` makes of the
/// fake one, its sockets bound as `bind` says.
fn bound(net: impl FnOnce(FakeNet) -> FakeNet, bind: LocalBind) -> Ran {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let talk = Conversation::replies(&[OK], false);
    let fake = FakeNet::new(clock.clone()).with_peer(at, Peer::Accepts);
    // Any conversation of `net`'s is an earlier connection's.
    let fake = net(fake).with_conversation(at, talk.clone());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(fake),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    get_with(&mut m, tracing_tcp(), "/", talk, |o| {
        o.sockets.make_mut().unwrap().local = bind;
    })
}

/// What the system says of an interface not there: Linux's device bind
/// fails with `ENODEV`; macOS, with no such bind, says what its
/// interface lookup left (`ENXIO`); Windows, with no such bind and no
/// interface lookup, has no error to tell (`Curl_if2ip`).
#[cfg(target_os = "linux")]
const NO_DEVICE: &str = "19: No such device";
#[cfg(target_vendor = "apple")]
const NO_DEVICE: &str = "6: Device not configured";
#[cfg(windows)]
const NO_DEVICE: &str = "0: No error";

fn interface(given: &str) -> LocalBind {
    LocalBind {
        interface: Interface::parse(given.as_bytes()).unwrap(),
        ..LocalBind::NONE
    }
}

fn ports(port: u16, port_range: u16) -> LocalBind {
    LocalBind {
        port,
        port_range,
        ..LocalBind::NONE
    }
}

/// A port in use is passed over for the next of the range.
#[test]
fn a_port_in_use_gives_way_to_the_next_of_the_range() {
    let ran = bound(|n| n.with_port_in_use(18700), ports(18700, 2));
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        bind_lines(&ran),
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            Bind to local port 18700 failed, trying next
            Local port: 18701
            [TCP] cf_socket_open() -> 0, fd=1000
            [TCP] local address 127.0.0.1 port 18701
            [TCP] not connected yet on fd=1000
            [TCP] connected on fd=1000
            Established connection to 127.0.0.1 (127.0.0.1 port {PORT}) from 127.0.0.1 port 18701"
        ))
    );
}

/// With every port of the range in use the attempt fails, the bind's
/// reason given way to the connect's.
#[test]
fn a_range_all_in_use_fails_to_bind() {
    let in_use = IN_USE.0;
    let ran = bound(
        |n| n.with_port_in_use(18700).with_port_in_use(18701),
        ports(18700, 2),
    );
    assert_eq!(ran.result, Err(ErrorKind::InterfaceFailed));
    assert_eq!(
        bind_lines(&ran),
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            Bind to local port 18700 failed, trying next
            bind failed with errno {in_use}: Address already in use
            [TCP] cf_socket_open() -> 45, fd=-1
            connect to 127.0.0.1 port {PORT} from  port 0 failed: Failed binding local connection end
            [TCP] destroy
            Failed to connect to 127.0.0.1:{PORT} after 0 ms: Failed binding local connection end"
        ))
    );
    let said = format!(
        "Failed to connect to 127.0.0.1:{PORT} after 0 ms: Failed binding local connection end"
    );
    assert_eq!(ran.easy.report().failure(), Some(said.as_bytes()));
}

/// What the system says of an address in use, and its number.
const IN_USE: (i32, &str) = if cfg!(windows) {
    (10048, "Address already in use")
} else if cfg!(target_vendor = "apple") {
    (48, "Address already in use")
} else {
    (98, "Address already in use")
};

/// The lines of an attempt from `port`, which its connect finds in use,
/// at once or `late`.
fn found_busy(port: u16, late: bool) -> String {
    let why = IN_USE.1;
    let at_once = format!("Immediate connect fail for 127.0.0.1: {why}");
    let (from, looked) = if late {
        ("127.0.0.1", "[TCP] not connected yet on fd=1000")
    } else {
        ("0.0.0.0", &*at_once)
    };
    format!(
        "Trying 127.0.0.1:{PORT}...
        Local port: {port}
        [TCP] cf_socket_open() -> 0, fd=1000
        [TCP] local address {from} port {port}
        {looked}
        connect to 127.0.0.1 port {PORT} from {from} port {port} failed: {why}\n"
    )
}

/// A port its connect finds in use, which Windows' bind may take, gives way
/// to the next of the range too: the attempt goes on from it with a new
/// socket, and the failed connect's number is not kept
/// (`cf_tcp_connect`).
#[test]
fn a_port_busy_at_its_connect_gives_way_to_the_next_of_the_range() {
    for late in [false, true] {
        let at = SocketAddr::from(([127, 0, 0, 1], PORT));
        let first = Conversation::replies(&[], false);
        let ran = bound(
            |n| n.with_port_busy(18700, late).with_conversation(at, first),
            ports(18700, 2),
        );
        assert_eq!(ran.result, Ok(()));
        let said: Vec<String> = bind_lines(&ran)
            .into_iter()
            .map(|l| l.replace("fd=1001", "fd=1000"))
            .collect();
        let want = found_busy(18700, late)
            + &format!(
                "Trying 127.0.0.1:{PORT}...
                Local port: 18701
                [TCP] cf_socket_open() -> 0, fd=1000
                [TCP] local address 127.0.0.1 port 18701
                [TCP] not connected yet on fd=1000
                [TCP] connected on fd=1000
                Established connection to 127.0.0.1 (127.0.0.1 port {PORT}) from 127.0.0.1 port 18701"
            );
        assert_eq!(said, lines(&want), "late: {late}");
        assert_eq!(ran.easy.report().os_errno(), None, "late: {late}");
    }
}

/// Busy binds and connects count against the one range, and with none of
/// it left the attempt fails as its last connect did; so does one from a
/// port alone, or from the last there is.
#[test]
fn a_range_all_busy_at_its_connects_fails_to_connect() {
    let tried = |ran: &Ran| {
        let said = bind_lines(ran);
        said.iter().filter(|l| l.starts_with("Local port")).count()
    };
    let failed = |ran: &Ran| {
        assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
        let errno = ran.easy.report().os_errno().map(|e| e.get());
        assert_eq!(errno, Some(IN_USE.0));
    };
    for late in [false, true] {
        let ran = bound(
            |n| {
                n.with_port_busy(18700, late)
                    .with_port_in_use(18701)
                    .with_port_busy(18702, late)
            },
            ports(18700, 3),
        );
        failed(&ran);
        assert_eq!(tried(&ran), 2, "18700 and 18702");
        let ran = bound(|n| n.with_port_busy(18700, late), ports(18700, 1));
        failed(&ran);
        assert_eq!(tried(&ran), 1);
        let ran = bound(|n| n.with_port_busy(65535, late), ports(65535, 9));
        failed(&ran);
        assert_eq!(tried(&ran), 1);
    }
}

/// The attempt waiting for its next port has no socket to wait on, so the
/// multi is to be run again at once (`Curl_multi_mark_dirty`).
#[test]
fn an_attempt_passing_a_port_over_runs_again_at_once() {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_port_busy(18700, false);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let mut e = Easy::new();
    let o = e.options_mut();
    o.set_url(Some(format!("http://127.0.0.1:{PORT}/").as_bytes()))
        .unwrap();
    o.sockets.make_mut().unwrap().local = ports(18700, 2);
    m.add(Box::new(e), (), &mut NoEvents).unwrap();
    m.perform(&mut NoEvents).unwrap();
    let mut sockets = 0;
    m.sockets(&mut NoEvents, |_, _| sockets += 1).unwrap();
    assert_eq!(sockets, 0, "its socket was closed");
    assert_eq!(m.timeout(), Some(std::time::Duration::ZERO));
}

/// A plain name binds to the interface of that name, and to nothing
/// else (`SO_BINDTODEVICE`, which only Linux has).
#[cfg(target_os = "linux")]
#[test]
fn a_name_binds_to_its_interface() {
    let ran = bound(|n| n.with_device("eth9"), interface("eth9"));
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        bind_lines(&ran)[..3],
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            socket successfully bound to interface 'eth9'
            [TCP] cf_socket_open() -> 0, fd=1000"
        ))
    );
}

/// An interface that cannot be bound to by name is bound to by its
/// address.
#[test]
fn an_interface_is_bound_to_by_its_address() {
    let ip = IpAddr::from([127, 0, 0, 5]);
    let ran = bound(|n| n.with_interface("eth9", ip, 0), interface("if!eth9"));
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        bind_lines(&ran)[..5],
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            Local Interface eth9 is ip 127.0.0.5 using address family 2
            Local port: 0
            [TCP] cf_socket_open() -> 0, fd=1000
            [TCP] local address 127.0.0.5 port 40000"
        ))
    );
}

/// An interface the system does not have fails the attempt, with the
/// reason the bind by name gave.
#[test]
fn an_interface_not_there_fails_to_bind() {
    let ran = bound(|n| n, interface("if!nonexist"));
    assert_eq!(ran.result, Err(ErrorKind::InterfaceFailed));
    assert_eq!(
        bind_lines(&ran)[..3],
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            Could not bind to interface 'nonexist' with errno {NO_DEVICE}
            [TCP] cf_socket_open() -> 45, fd=-1"
        ))
    );
}

/// An interface named in bytes that are not text is said as its bytes as
/// it fails to bind, as C's `%s` writes them.
#[test]
fn an_interface_not_utf8_fails_as_its_bytes() {
    let bind = LocalBind {
        interface: Interface::parse(b"if!caf\xffx").unwrap(),
        ..LocalBind::NONE
    };
    let ran = bound(|n| n, bind);
    assert_eq!(ran.result, Err(ErrorKind::InterfaceFailed));
    let wanted = [
        &b"Could not bind to interface 'caf\xffx' with errno "[..],
        NO_DEVICE.as_bytes(),
        b"\n",
    ]
    .concat();
    assert!(
        ran.seen.of("text").contains(&wanted.to_vec()),
        "{:?}",
        ran.seen.of("text")
    );
}

/// A host's address of the other family fails the attempt, as one that
/// could not connect: the next address would be tried.
#[test]
fn a_host_of_the_other_family_cannot_connect() {
    let ran = bound(|n| n, interface("host!::1"));
    assert_eq!(ran.result, Err(ErrorKind::CouldntConnect));
    assert_eq!(
        bind_lines(&ran)[..7],
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            [TCP] bind: resolving '::1' type 'A+AAAA'
            [TCP] cf_socket_open() -> 81, fd=1000
            bind name '::1' has no address for ipv4
            [TCP] cf_socket_open() -> 7, fd=-1
            connect to 127.0.0.1 port {PORT} from  port 0 failed: Could not connect to server
            [TCP] destroy"
        ))
    );
}

/// A host's name is resolved for its address, which is bound to, the
/// socket open meanwhile and opened the rest of the way in the same call
/// once the resolver had the answer at once.
#[test]
fn a_host_s_name_is_bound_to_as_resolved() {
    let ip = IpAddr::from([127, 0, 0, 7]);
    let ran = bound(
        |n| n.with_name("bindhost", &[ip]),
        interface("host!bindhost"),
    );
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        bind_lines(&ran)[..7],
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            [TCP] bind: resolving 'bindhost' type 'A+AAAA'
            [TCP] cf_socket_open() -> 81, fd=1000
            bind: 'bindhost' resolved to '127.0.0.7'
            Local port: 0
            [TCP] cf_socket_open() -> 0, fd=1000
            [TCP] local address 127.0.0.7 port 40000"
        ))
    );
}

/// An interface named with a host is bound to by name, and the host's
/// address bound to as well.
#[test]
fn an_interface_with_a_host_binds_to_both() {
    let ran = bound(
        |n| {
            n.with_device("eth9")
                .with_interface("eth9", IpAddr::from([127, 0, 0, 7]), 0)
        },
        interface("ifhost!eth9!127.0.0.7"),
    );
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        bind_lines(&ran)[..7],
        lines(&format!(
            "Trying 127.0.0.1:{PORT}...
            [TCP] bind: resolving '127.0.0.7' type 'A+AAAA'
            [TCP] cf_socket_open() -> 81, fd=1000
            bind: '127.0.0.7' resolved to '127.0.0.7'
            Local port: 0
            [TCP] cf_socket_open() -> 0, fd=1000
            [TCP] local address 127.0.0.7 port 40000"
        ))
    );
}

/// An interface named with a host that cannot be bound to fails the
/// connection, though the host's address can be: it would leave by
/// whatever interface leads there.
#[test]
fn an_interface_with_a_host_that_cannot_be_bound_to_fails() {
    let ran = bound(|n| n, interface("ifhost!eth9!127.0.0.7"));
    assert_eq!(ran.result, Err(ErrorKind::InterfaceFailed));
    let wanted = format!("Could not bind to interface 'eth9' with errno {NO_DEVICE}");
    assert!(bind_lines(&ran).contains(&wanted), "{:?}", bind_lines(&ran));
}

/// An interface bound to by its name leaves its port to be bound to all
/// the same (`cf_socket_bind_local_port`).
#[cfg(target_os = "linux")]
#[test]
fn a_name_s_interface_is_bound_to_with_a_port() {
    let bind = LocalBind {
        port: 18700,
        ..interface("eth9")
    };
    let ran = bound(|n| n.with_device("eth9"), bind);
    assert_eq!(ran.result, Ok(()));
    assert_eq!(
        bind_lines(&ran)[1..4],
        lines(
            "socket successfully bound to interface 'eth9'
            Local port: 18700
            [TCP] cf_socket_open() -> 0, fd=1000"
        )
    );
}

/// A handle tracing the whole setup.
fn tracing_setup() -> Easy {
    let mut e = Easy::new();
    let components = Components::new().unwrap();
    components.configure(b"tcp,dns,setup,happy-eyeballs,multi,timer");
    e.set_components(Some(components));
    e
}

/// The bind name's DNS filter is put in below the first hop's as the first
/// socket opens, starts in the same call, and lets the chain below it
/// connect again once the name resolved. Both filters say the chain below
/// is connected, and go, as C's do for the same setup.
#[test]
fn a_bind_s_name_has_a_filter_of_its_own() {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let talk = Conversation::replies(&[OK], false);
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone())
        .with_name("bindhost", &[IpAddr::from([127, 0, 0, 7])]);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        o.sockets.make_mut().unwrap().local = interface("host!bindhost");
    });
    assert_eq!(ran.result, Ok(()));
    let text: Vec<String> = ran
        .seen
        .text()
        .into_iter()
        .map(|l| l.trim_end().to_owned())
        // The debug build's alone, and one with the time in it.
        .filter(|l| !l.contains("hostip_resolv(") && !l.contains("[PGRS-"))
        .collect();
    let at = |want: &str| {
        text.iter()
            .position(|l| l.starts_with(want))
            .unwrap_or_else(|| panic!("{want}: {text:#?}"))
    };
    let (from, to) = (at("[TCP] bind: resolving"), at("[TCP] local address"));
    assert_eq!(
        text[from..to],
        lines(&format!(
            "[TCP] bind: resolving 'bindhost' type 'A+AAAA'
            [DNS] [A+AAAA] created DNS filter for bindhost:80, transport=3
            [TCP] cf_socket_open() -> 81, fd=1000
            [HAPPY-EYEBALLS] checked connect attempts: 1 ongoing, 0 inconclusive
            [DNS] get 1th result for 127.0.0.1:{PORT}, family=2, dns=1
            [DNS] get 0th result for 127.0.0.1:{PORT}, family=10, dns=1
            [DNS] get 1th result for 127.0.0.1:{PORT}, family=2, dns=1
            [DNS] get 0th result for 127.0.0.1:{PORT}, family=10, dns=1
            [DNS] [A+AAAA] cf_dns_start host bindhost:80
            [DNS] cache lookup bindhost:80 queries=A+AAAA -> 0 not found
            [DNS] [A+AAAA] hostip_resolv started -> 81
            [DNS] [A+AAAA] resolve complete for bindhost:80
            [DNS] cached entry for bindhost:80 queries=A+AAAA
            Host bindhost:80 was resolved.
            IPv6: (none)
            IPv4: 127.0.0.7
            [SETUP] connect [CHAIN][!DNS][!DNS][!SETUP][!HAPPY-EYEBALLS]
            [HAPPY-EYEBALLS] attempt [CHAIN]...[!TCP]<fd=1000>
            [DNS] get 0th result for bindhost:80, family=2, dns=1
            bind: 'bindhost' resolved to '127.0.0.7'
            Local port: 0
            [TCP] cf_socket_open() -> 0, fd=1000"
        )),
        "{text:#?}"
    );
    let said = |want: &str| text.iter().filter(|l| *l == want).count();
    assert_eq!(said("[DNS] connected filter chain below"), 2);
    assert_eq!(said("[DNS] removing connected setup filter"), 2);
    let up =
        "[MULTI] [CONNECTING] connected [CHAIN][DNS][DNS][SETUP][HAPPY-EYEBALLS][TCP]<fd=1000>";
    assert_eq!(said(up), 1, "{text:#?}");
}

/// A name that is the first hop's own, at its port, is that hop's
/// filter's to answer: no other is put in, and every attempt binds in its
/// own family (`cf_dns_add_resolve`).
#[test]
fn a_bind_to_the_first_hop_s_own_name_asks_nothing_more() {
    let clock = ManualClock::new().unwrap();
    let talk = Conversation::replies(&[OK], false);
    let v6 = IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
    let v4 = IpAddr::from([127, 0, 0, 1]);
    let net = FakeNet::new(clock.clone())
        .with_peer(SocketAddr::new(v6, 80), Peer::Refuses)
        .with_peer(SocketAddr::new(v4, 80), Peer::Accepts)
        .with_conversation(SocketAddr::new(v4, 80), talk.clone())
        .with_name("dual.example", &[v6, v4]);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        o.set_url(Some(b"http://dual.example/")).unwrap();
        o.sockets.make_mut().unwrap().local = interface("host!dual.example");
    });
    assert_eq!(ran.result, Ok(()));
    let text = ran.seen.text();
    let count = |want: &str| text.iter().filter(|l| l.contains(want)).count();
    assert_eq!(count("created DNS filter"), 1, "{text:#?}");
    assert_eq!(count("bind: resolving 'dual.example'"), 2);
    assert_eq!(count("bind: 'dual.example' resolved to '::1'"), 1);
    assert_eq!(count("bind: 'dual.example' resolved to '127.0.0.1'"), 1);
}

/// The attempts share the bind name's filter, each taking the name's
/// address in its own family: one refused over IPv6 gives way to IPv4's,
/// the name asked for once.
#[test]
fn every_attempt_binds_to_the_name_in_its_own_family() {
    let clock = ManualClock::new().unwrap();
    let talk = Conversation::replies(&[OK], false);
    let v6 = IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
    let v4 = IpAddr::from([127, 0, 0, 1]);
    let net = FakeNet::new(clock.clone())
        .with_peer(SocketAddr::new(v6, PORT), Peer::Refuses)
        .with_peer(SocketAddr::new(v4, PORT), Peer::Accepts)
        .with_conversation(SocketAddr::new(v4, PORT), talk.clone())
        .with_name("dual.example", &[v6, v4])
        .with_name("bindhost", &[IpAddr::from([127, 0, 0, 7])]);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        let url = format!("http://dual.example:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.sockets.make_mut().unwrap().local = interface("host!bindhost");
    });
    assert_eq!(ran.result, Ok(()));
    let text = ran.seen.text();
    let count = |want: &str| text.iter().filter(|l| l.contains(want)).count();
    assert_eq!(count("cache lookup bindhost:80"), 1, "{text:#?}");
    assert_eq!(count("bind name 'bindhost' has no address for ipv6"), 1);
    assert_eq!(count("bind: 'bindhost' resolved to '127.0.0.7'"), 1);
}

/// A name still resolving holds back every attempt below its filter, the
/// first's socket open and not waited on: nothing more is tried, and the
/// transfer runs out of time as any connection does.
#[test]
fn a_bind_s_name_still_to_come_holds_the_attempts_back() {
    let clock = ManualClock::new().unwrap();
    let never = crate::conn::io::Late::new();
    let talk = Conversation::replies(&[OK], false);
    let (one, two) = ([127, 0, 0, 1], [127, 0, 0, 2]);
    let net = FakeNet::new(clock.clone())
        .with_peer(SocketAddr::from((one, PORT)), Peer::Accepts)
        .with_peer(SocketAddr::from((two, PORT)), Peer::Accepts)
        .with_name("two.example", &[one.into(), two.into()])
        .with_late_name("bindhost", &[[127, 0, 0, 7].into()], &never);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let ran = get_with(&mut m, tracing_setup(), "/", talk, |o| {
        let url = format!("http://two.example:{PORT}/");
        o.set_url(Some(url.as_bytes())).unwrap();
        o.limits.total = crate::time::TimeLimit::from_millis(1_500);
        o.sockets.make_mut().unwrap().local = interface("host!bindhost");
    });
    assert_eq!(ran.result, Err(ErrorKind::OperationTimedout));
    let text = ran.seen.text();
    let count = |want: &str| text.iter().filter(|l| l.contains(want)).count();
    assert_eq!(count("  Trying "), 1, "{text:#?}");
    assert_eq!(count("cf_socket_open() -> 81"), 1);
    assert_eq!(count("adjust_pollset, !connected"), 0);
    assert_eq!(count("Connection timed out after"), 1);
}

/// The names a share keeps, looked in and kept as a bind's name resolves,
/// its entry held by the name's filter until that goes, after the first
/// hop's (`cf_dns_ctx_destroy`): the uses the application's lock function
/// sees, as C's.
#[test]
fn a_bind_s_name_is_let_go_of_with_its_filter() {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let talk = Conversation::replies(&[OK], false);
    let fake = FakeNet::new(clock.clone())
        .with_peer(at, Peer::Accepts)
        .with_conversation(at, talk.clone())
        .with_name("bindhost", &[IpAddr::from([127, 0, 0, 7])]);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(fake),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let mut e = tracing_tcp();
    let seen = lock_logged(&mut e);
    let ran = get_with(&mut m, e, "/", talk, |o| {
        o.sockets.make_mut().unwrap().local = interface("host!bindhost");
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(seen.clone()).unwrap()),
            )
            .unwrap();
    });
    assert_eq!(ran.result, Ok(()));
    let marks: Vec<String> = seen
        .text()
        .into_iter()
        .filter(|l| l == "LOCK" || l.starts_with("bind: '") || l.starts_with("Established "))
        .map(|l| l.split(" to ").next().unwrap().to_owned())
        .collect();
    assert_eq!(
        marks,
        [
            "LOCK",
            "LOCK",
            "LOCK",
            "LOCK",
            "bind: 'bindhost' resolved",
            "Established connection",
            "LOCK",
            "LOCK",
            "LOCK",
        ],
        "{:?}",
        seen.text()
    );
}
