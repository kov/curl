//! FTP's data connection, its second (C's `SECONDARYSOCKET`): set up to
//! the peer a passive answer names, as the control connection was, or
//! accepted from the server on a socket listening here for an active
//! one; its TLS made over it once connected if the data is protected,
//! and closed as each transfer ends. The transfer's FTP request holds it:
//! a download read to its end shuts it down and closes it in the read
//! that met that end, as C's FTP filter does (`cf_ftp_recv`), and the
//! transfer's DONE closes what is left, whatever ended the transfer: no
//! connection, and no later transfer on it, can reach a data connection its
//! own transfer is done with.

use std::net::IpAddr;

use crate::handler::{Configured, SocketPurpose, SocketToSet};
use crate::multi::TransferCx;
use curl_alloc::TryArc;

use crate::components::Component;
use crate::conn::chain::{Chain, SetupPoint};
use crate::conn::io::{Closer, Events, Net, Remote, Sock, Socket, SocketKey};
use crate::conn::layer::Parting;
use crate::conn::mux::Carrier;
use crate::conn::shutdown::ConnSettings;
use crate::conn::{ConnNumber, Dial, NetRoute, Peer, Stream};
use crate::conn::{ConnectMachine, Drove, LateLook, Progress, SetupNames};
use crate::error::ErrorKind;
use crate::multi::Host;
use crate::multi::cx::DriveCx;
use crate::multi::state::side;
use crate::multi::state::side::{SideSays, SideTls};
use crate::multi::state::{ConnRank, SetupLend, Shaken, SideSetup, StepCx};
use crate::tls::{Handshake, TlsIdentity};
use crate::trace;

/// What the data's TLS is made with and for: the control connection's
/// settings and peers, and its latest session, which the data's resumes
/// first, for the servers that insist the data's session is the control
/// connection's (`ossl_init_session_and_alpns`).
#[derive(Debug)]
pub(crate) struct DataTls {
    pub(crate) identity: TryArc<TlsIdentity>,
    pub(crate) origin: TryArc<Peer>,
    pub(crate) via: Option<TryArc<Peer>>,
    pub(crate) resume: Option<crate::tls::TlsTicket>,
}

/// Whom an active data connection is accepted from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Caller {
    /// The server, at the address the control connection reached: a
    /// connection from any other is a stranger's, which would be given the
    /// upload or have its bytes taken for the download.
    Server(IpAddr),
    /// The control connection says nothing of the server's address: it
    /// goes through a proxy, or over a Unix socket. Any is taken.
    Unknown,
}

impl Caller {
    pub(crate) fn server(ip: IpAddr) -> Caller {
        Caller::Server(ip.to_canonical())
    }

    /// Whether a connection from `from` is taken: one whose address
    /// cannot be told is not the server's.
    fn is(self, from: Option<IpAddr>) -> bool {
        match self {
            Caller::Server(ip) => from.is_some_and(|from| from.to_canonical() == ip),
            Caller::Unknown => true,
        }
    }
}

/// The socket an active data connection is awaited on.
#[derive(Debug)]
struct Awaiting {
    sock: Sock,
    caller: Caller,
    /// The last stranger turned away.
    stranger: Option<IpAddr>,
    /// Since when, and for how long (`cf_tcp_accept`).
    since: crate::time::Instant,
    wait: std::time::Duration,
}

/// How far the data connection's shutdown got.
#[derive(Clone, Copy, Debug)]
struct Shut {
    /// How far its layers' got.
    layers: crate::conn::layer::ShutLayers,
    /// When it started, its time counted from then (`shutdown_start_ms`).
    since: crate::time::Instant,
}

/// The data connection.
#[derive(Debug)]
pub(crate) struct DataConn {
    phase: Option<Phase>,
    /// The name's DNS filter, heading its chain.
    name: DataName,
    /// Its TLS, if the data is protected (`ftp_use_data_ssl`).
    tls: Option<DataTls>,
    /// What its socket's sends and receives are traced as.
    socket: Component,
    /// How far its shutdown got, once it started.
    shut: Option<Shut>,
}

#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "the setup is held inline, as the request boxes the data connection whole: \
              boxed apart, each pass that drives it would box it anew"
)]
enum Phase {
    /// Being set up: its first hop dialed, then the handshakes over it.
    Connecting(ConnectMachine, SideSetup),
    /// Listening for the server to connect.
    Listening(Awaiting),
    /// Connected, its TLS made if `shaken`; until then, the peer it is
    /// said to be connected to once it is made.
    Up {
        stream: Box<Stream>,
        shaken: bool,
        peer: Option<Remote>,
        /// The chain it was connected with, its TLS to go in it.
        chain: Chain,
    },
    /// Accepted from the server, and refused by the application.
    Refused(Sock),
    /// Its setup failed, nothing of it open any more: the filters left,
    /// until the transfer's end takes them down.
    Failed(Chain),
}

/// The name's DNS filter, which heads a data connection's chain set up
/// over `route`: the resolve of its first hop's name, still going on once
/// its race began on part of the answer, which the setup's race follows
/// and never holds, kept until all of the chain below connects, its TLS
/// too (`cf_dns_connect`); and below it that of the name its sockets are
/// bound to, if one is. An accepted connection has neither.
#[derive(Debug, Default)]
struct DataName {
    resolves: SetupNames,
    route: Option<NetRoute>,
}

/// How far a data connection has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reached {
    /// Still connecting.
    Connecting,
    /// Connected to its peer, its TLS still being made
    /// (`Curl_conn_is_ip_connected`).
    Ip,
    /// Connected all the way (`Curl_conn_is_connected`).
    Up,
}

impl DataConn {
    /// The setup of connection `number`'s second over `route`, its
    /// sockets closed with `closer`, started `now`; protected by `tls`
    /// once connected, if given.
    pub(crate) fn start<H: Host>(
        cx: &mut StepCx<'_, H>,
        number: ConnNumber,
        route: NetRoute,
        closer: Closer,
        tls: Option<DataTls>,
    ) -> Result<DataConn, ErrorKind> {
        let now = cx.now();
        crate::multi::state::side::chain_set_up(cx, &route);
        let socket = crate::conn::Dialing {
            route: &route,
            dial: Dial::Stream,
        }
        .socket_component();
        let name = DataName {
            resolves: SetupNames::default(),
            route: Some(route.clone()),
        };
        let machine = ConnectMachine::new(
            number,
            route,
            Dial::Stream,
            now,
            closer,
            ConnSettings::DEFAULT,
        );
        Ok(DataConn {
            phase: Some(Phase::Connecting(machine, SideSetup::default())),
            name,
            tls,
            socket,
            shut: None,
        })
    }

    /// One accepted from `caller` on `sock`, listening for `wait` from
    /// `since`; protected by `tls` once connected, if given. The socket
    /// accepted is closed by the library, never the application's closer
    /// (`cf_socket_close`'s `!ctx->accepted`).
    pub(crate) fn listening<H: Host>(
        cx: &mut StepCx<'_, H>,
        (sock, caller): (Sock, Caller),
        tls: Option<DataTls>,
        since: crate::time::Instant,
        wait: std::time::Duration,
    ) -> DataConn {
        cx.as_second(|cx| {
            let accept = Component::TcpAccept;
            let (fd, ip, port) = listens_at(&sock);
            trace::of(
                cx,
                accept,
                format_args!("set filter for listen socket fd={fd} ip={ip}:{port}"),
            );
        });
        DataConn {
            phase: Some(Phase::Listening(Awaiting {
                sock,
                caller,
                stranger: None,
                since,
                wait,
            })),
            name: DataName::default(),
            tls,
            socket: Component::TcpAccept,
            shut: None,
        }
    }

    /// Whether it listens for the server to connect
    /// (`Curl_conn_is_tcp_listen`).
    pub(crate) fn listens(&self) -> bool {
        matches!(self.phase, Some(Phase::Listening(_)))
    }

    /// Move the connect on as far as it goes now, the handshakes over it
    /// among it, its proxies' for `request` and its TLS
    /// (`Curl_conn_connect` of the second socket), said as the control
    /// connection's route, `control`, names its host, its connect limit counted from
    /// `limited`: how far it came. One that
    /// fails stays as it is, its filters and what it has open, until the
    /// transfer closes it (`close_secondarysocket`).
    pub(crate) fn connect<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        control: &NetRoute,
        request: &mut dyn SetupLend,
        limited: crate::time::Instant,
    ) -> Result<Reached, ErrorKind> {
        cx.as_second(|cx| {
            if let Some(Phase::Connecting(machine, _)) = self.phase.as_ref() {
                side::chain_started(cx, machine);
            }
            let mut entered = false;
            let mut chain = None;
            let made = self.connect_call(cx, control, request, limited, &mut entered, &mut chain);
            // A setup's failure ends the chain's call; a later stage's is
            // its layer's own.
            if let (Err(kind), Some(chain)) = (&made, chain) {
                side::call_failed(cx, *kind, chain);
            }
            made
        })
    }

    fn connect_call<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        control: &NetRoute,
        request: &mut dyn SetupLend,
        limited: crate::time::Instant,
        entered: &mut bool,
        chain: &mut Option<Chain>,
    ) -> Result<Reached, ErrorKind> {
        // The name's filter heads the chain: what more came of the resolve
        // still going on is taken first, once in each call, until the
        // chain below connects (`cf_dns_connect`).
        if let Err(kind) = self.look_at_name(cx, control) {
            *chain = match self.phase.as_ref() {
                Some(Phase::Connecting(machine, setup)) => {
                    Some(setup.chain(machine, &self.name.resolves))
                }
                // Up but for its TLS, which the resolve is looked at in.
                Some(Phase::Up { chain, .. }) => Some(chain.with_tls(false)),
                _ => None,
            };
            return Err(kind);
        }
        if let Some(Phase::Connecting(..)) = self.phase.as_ref()
            && !self.look_at_bind(cx, chain)?
        {
            side::call_waits(cx, Component::DnsFilter);
            return Ok(Reached::Connecting);
        }
        let host = control.destination().shown();
        loop {
            match self
                .phase
                .take()
                .expect("a data connection is set up or up")
            {
                Phase::Connecting(mut machine, mut setup) => {
                    let names = &self.name.resolves;
                    if let SetupPoint::Dialed(..) = machine.reached() {
                        match setup.shake(
                            (&mut machine, names),
                            request,
                            limited,
                            cx,
                            entered,
                            chain,
                        ) {
                            Ok(Shaken::Waiting) => {
                                self.phase = Some(Phase::Connecting(machine, setup));
                                side::call_waits(cx, Component::DnsFilter);
                                return Ok(Reached::Connecting);
                            }
                            Ok(Shaken::Redialed) => {
                                self.phase = Some(Phase::Connecting(machine, setup));
                                continue;
                            }
                            Ok(Shaken::Up) => {
                                let conn = machine.handshaken();
                                *chain = None;
                                self.up(cx, host, conn)?;
                                continue;
                            }
                            Err(kind) => {
                                self.phase = Some(Phase::Connecting(machine, setup));
                                return Err(kind);
                            }
                        }
                    }
                    *chain = Some(setup.enter(&mut machine, names, request, cx, entered));
                    let route = machine.route().clone();
                    match crate::multi::state::side_drive(
                        cx,
                        machine,
                        &mut self.name.resolves,
                        limited,
                    ) {
                        // Its race found the time up: the request fails,
                        // its attempts left for the close.
                        Ok(Drove::Connecting(m, Progress::TimedOut)) => {
                            let kind =
                                crate::multi::state::race_timed_out(cx, &route, &control.origin);
                            self.phase = Some(Phase::Connecting(m, setup));
                            return Err(kind);
                        }
                        Ok(Drove::Connecting(mut m, progress)) => {
                            if let Progress::Resolved(found) = progress {
                                crate::multi::state::side_resolved(cx, &m, found);
                            }
                            let rank = cx.rank();
                            let head = side::side_head(&self.name.resolves);
                            crate::multi::state::side_progress(cx, &route, &progress, || {
                                let merged = Chain::of(m.dialing(), head, m.reached(), None, false);
                                (m.dialed().remote().clone(), merged.on(rank))
                            });
                            self.phase = Some(Phase::Connecting(m, setup));
                            match progress {
                                // Moved on: on again at once, to its
                                // handshakes if it dialed a proxy.
                                Progress::Resolved(_) | Progress::Failed | Progress::Dialed => {}
                                // Its socket put the bind name's filter in,
                                // which starts in the same call.
                                _ if self.name.resolves.bind.unstarted().is_some()
                                    && self.look_at_bind(cx, chain)? =>
                                {
                                    *entered = false;
                                }
                                _ => {
                                    side::call_waits(cx, Component::DnsFilter);
                                    return Ok(Reached::Connecting);
                                }
                            }
                        }
                        Ok(Drove::Established(conn)) => {
                            if let Some(remote) = conn.remote() {
                                let he = Component::HappyEyeballs;
                                let head = side::side_head(&self.name.resolves);
                                let merged = conn.connected_chain(head).map(|c| c.on(cx.rank()));
                                let merged = merged.expect("set up over the network").merged_at(he);
                                crate::multi::state::side_won(cx, &route, remote, merged);
                            }
                            *chain = None;
                            self.up(cx, host, conn)?;
                        }
                        Err(e) => {
                            let left = chain.expect("the setup's call was entered");
                            self.phase = Some(Phase::Failed(left));
                            let origin = &control.origin;
                            return Err(crate::multi::state::connect_failed(cx, &route, origin, e));
                        }
                    }
                }
                Phase::Listening(mut awaiting) => {
                    // Its timer, or the transfer's connect limit or
                    // overall time, wakes it when the wait is over, judged
                    // on the clock read now, as C's `Curl_pgrs_now` reads it.
                    let now = cx.clock_now();
                    let left = cx.time_left_connecting_at(limited, now);
                    let waited = now.ms_since(awaiting.since);
                    if accept_over(left, waited, awaiting.wait) {
                        // The chain that failed is named, and its socket
                        // left for the transfer's end to close, as C's
                        // filter stays in place (`cf_tcp_accept_connect`).
                        let failed = Chain::listening(awaiting.sock.key(), self.tls.is_some());
                        *chain = Some(failed.on(cx.rank()));
                        let stranger = awaiting.stranger;
                        self.phase = Some(Phase::Listening(awaiting));
                        let kind = ErrorKind::FtpAcceptTimeout;
                        let why = "Accept timeout occurred while waiting server connect";
                        return Err(match stranger {
                            None => trace::fail(cx, kind, format_args!("{why}")),
                            Some(ip) => {
                                trace::fail(cx, kind, format_args!("{why}, one from {ip} refused"))
                            }
                        });
                    }
                    let accept = Component::TcpAccept;
                    let (fd, ip, port) = listens_at(&awaiting.sock);
                    trace::of(
                        cx,
                        accept,
                        format_args!("Checking for incoming on fd={fd} ip={ip}:{port}"),
                    );
                    let accepted = match awaiting.sock.socket().accept() {
                        Ok(None) => {
                            trace::of(cx, accept, format_args!("socket_check -> 0"));
                            trace::of(
                                cx,
                                accept,
                                format_args!("nothing heard from the server yet"),
                            );
                            // Its TLS, if it is to have any, is above.
                            let chain = Chain::listening(awaiting.sock.key(), self.tls.is_some());
                            side::call_waits(cx, chain.top().unwrap_or(accept));
                            self.phase = Some(Phase::Listening(awaiting));
                            return Ok(Reached::Connecting);
                        }
                        Ok(Some(accepted)) => accepted,
                        Err(e) if e.kind() == std::io::ErrorKind::OutOfMemory => {
                            self.phase = Some(Phase::Listening(awaiting));
                            return Err(ErrorKind::OutOfMemory);
                        }
                        Err(e) => {
                            let failed = Chain::listening(awaiting.sock.key(), self.tls.is_some());
                            *chain = Some(failed.on(cx.rank()));
                            self.phase = Some(Phase::Listening(awaiting));
                            let why = curl_os::error::ErrorText::of(&e);
                            return Err(trace::fail_with(
                                cx,
                                ErrorKind::FtpAcceptFailed,
                                &[b"Error accept()ing server connect: ", why.as_bytes()],
                            ));
                        }
                    };
                    trace::of(cx, accept, format_args!("socket_check -> 1"));
                    trace::info(
                        cx,
                        format_args!("Ready to accept data connection from server"),
                    );
                    let from = accepted.peer_addr().ok();
                    if !awaiting.caller.is(from.map(|a| a.ip())) {
                        // A stranger's, closed at once: the server's is
                        // waited for still, looked for at the next step,
                        // the time it has left looked at first.
                        close_in(cx, Sock::new(accepted, Closer::System));
                        awaiting.stranger = from.map(|a| a.ip()).or(awaiting.stranger);
                        trace::info(
                            cx,
                            format_args!(
                                "Refused data connection from {}, not the server's address",
                                trace::Ip(from.map(|a| a.ip()))
                            ),
                        );
                        let chain = Chain::listening(awaiting.sock.key(), self.tls.is_some());
                        side::call_waits(cx, chain.top().unwrap_or(accept));
                        self.phase = Some(Phase::Listening(awaiting));
                        return Ok(Reached::Connecting);
                    }
                    trace::info(cx, format_args!("Connection accepted from server"));
                    // The listening socket goes, the accepted one in its
                    // place.
                    close_in(cx, awaiting.sock);
                    let peer = from.map(Remote::Inet);
                    let sock = Sock::new(accepted, Closer::System);
                    if let Some(remote) = peer.as_ref() {
                        let fd = sock.key().get();
                        let mut line = trace::Line::new();
                        line.text(format_args!("accepted_set(sock={fd}, remote="));
                        line.raw(remote.shown_ip().bytes());
                        line.text(format_args!(" port={})", remote.port()));
                        trace::of_with(cx, accept, &[line.bytes()]);
                    }
                    let accepted = Chain::accepted(sock.key());
                    // The application is told of it, and may refuse it: its
                    // filter is connected all the same, under TLS not made.
                    if let Some(c) = cx.easy().options().sockets.configure.clone() {
                        let set = SocketToSet(sock.socket(), SocketPurpose::Accept);
                        if c.configure(&mut TransferCx::new(&mut *cx), set) == Configured::Abort {
                            let refused = match self.tls {
                                Some(_) => accepted.with_tls(false),
                                None => accepted,
                            };
                            *chain = Some(refused.on(cx.rank()));
                            self.phase = Some(Phase::Refused(sock));
                            return Err(ErrorKind::AbortedByCallback);
                        }
                    }
                    let knobs = DriveCx::new(cx, None).socket_knobs();
                    let stream = Stream::new(sock, accept, knobs);
                    self.up_with(cx, host, stream, peer, accepted)?;
                }
                up @ Phase::Up { shaken: true, .. } => {
                    self.phase = Some(up);
                    return Ok(Reached::Up);
                }
                Phase::Up {
                    mut stream,
                    peer,
                    chain: connected,
                    ..
                } => {
                    let shaking = connected.with_tls(false);
                    if !std::mem::replace(entered, true) {
                        side::entered_tls(cx, shaking);
                    }
                    *chain = Some(shaking);
                    let tls = self.tls.as_mut().expect("only protected data shakes hands");
                    let mut close = false;
                    let mut carrier = Carrier::over(&mut stream, self.socket, &mut close);
                    let shook = crate::multi::state::tls::upgrade_resuming(
                        &mut carrier,
                        &tls.identity,
                        &tls.origin,
                        tls.via.as_deref(),
                        tls.resume.take(),
                        cx,
                    );
                    match shook {
                        Ok(Handshake::Done) => {
                            *chain = None;
                            // Said once all of it is connected, its TLS
                            // too (`conn_connect_trace`).
                            let made = connected.with_tls(true);
                            let late = std::mem::take(&mut self.name.resolves);
                            connected_all(cx, host, peer.as_ref(), &stream, made, late);
                            self.phase = Some(Phase::Up {
                                stream,
                                shaken: true,
                                peer: None,
                                chain: made,
                            });
                        }
                        Ok(Handshake::Waiting) => {
                            let top = shaking.top().unwrap_or(Component::Ssl);
                            side::call_waits(cx, top);
                            self.phase = Some(Phase::Up {
                                stream,
                                shaken: false,
                                peer,
                                chain: connected,
                            });
                            return Ok(Reached::Ip);
                        }
                        Err(kind) => {
                            self.phase = Some(Phase::Up {
                                stream,
                                shaken: false,
                                peer,
                                chain: connected,
                            });
                            return Err(kind);
                        }
                    }
                }
                Phase::Refused(_) | Phase::Failed(_) => {
                    unreachable!("a data connection that failed is closed, not driven")
                }
            }
        }
    }

    /// The connection `conn` is up, its proxies' handshakes made, and
    /// counted; its TLS follows if the data is protected.
    fn up<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        host: &[u8],
        conn: crate::conn::Conn,
    ) -> Result<(), ErrorKind> {
        let connected = conn
            .connected_chain(side::side_head(&self.name.resolves))
            .expect("a second connection is over the network")
            .on(ConnRank::Second);
        let (stream, remote) = conn.into_stream();
        // Counted as the transfer's connections are
        // (`cf_ip_happy_connect`'s `numconnects`).
        cx.report_mut().count_connect();
        self.up_with(cx, host, stream, remote, connected)
    }

    /// The connection `stream` to `peer` is up: said as C says it once
    /// all of it is connected, at once unless its TLS is still to be
    /// made (`conn_connect_trace`). The resolve of its name still going
    /// on goes as all of it is connected, and is held until then.
    fn up_with<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        host: &[u8],
        stream: Stream,
        peer: Option<Remote>,
        chain: Chain,
    ) -> Result<(), ErrorKind> {
        let chain = chain.on(ConnRank::Second);
        let shaken = self.tls.is_none();
        if shaken {
            let late = std::mem::take(&mut self.name.resolves);
            connected_all(cx, host, peer.as_ref(), &stream, chain, late);
        } else {
            side::tls_added(cx, chain.with_tls(false));
        }
        let stream = match curl_alloc::try_box_or_back(stream) {
            Ok(stream) => stream,
            Err(stream) => {
                close_in(cx, stream.into_socket());
                return Err(ErrorKind::OutOfMemory);
            }
        };
        let peer = if shaken { None } else { peer };
        self.phase = Some(Phase::Up {
            stream,
            shaken,
            peer,
            chain,
        });
        Ok(())
    }

    /// The resolve of its name still going on, if it is, looked at: beside
    /// its setup, or beside it up, its TLS still being made. Each call asks
    /// the name's timer for it and for a resolve its setup holds, and for a
    /// resolve a library answered whose record is still kept, as C's DNS
    /// filter does in each pollset (`Curl_resolv_pollset`). Its failure
    /// fails the connection at once (`cf_dns_connect`).
    fn look_at_name<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        control: &NetRoute,
    ) -> Result<(), ErrorKind> {
        let setup = match self.phase.as_ref() {
            Some(Phase::Connecting(machine, _)) => Some(machine),
            Some(Phase::Up { shaken: false, .. }) => None,
            _ => return Ok(()),
        };
        let Some(route) = self.name.route.as_ref() else {
            crate::multi::state::side_name_timer(cx, &self.name.resolves, setup);
            return Ok(());
        };
        let polled = self
            .name
            .resolves
            .hop
            .poll(route.destination(), &mut DriveCx::new(cx, None));
        match polled {
            Ok(LateLook::Waiting) => {}
            Ok(LateLook::Found(found)) => {
                let answer = self.name.resolves.hop.answer().map(|a| &**a);
                crate::multi::state::side_resolved_at(cx, route, answer, found);
            }
            Ok(LateLook::Failed(e)) => {
                return Err(crate::multi::state::connect_failed(
                    cx,
                    route,
                    &control.origin,
                    e,
                ));
            }
            Err(curl_alloc::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
        }
        let setup = match self.phase.as_ref() {
            Some(Phase::Connecting(machine, _)) => Some(machine),
            _ => None,
        };
        crate::multi::state::side_name_timer(cx, &self.name.resolves, setup);
        Ok(())
    }

    /// The bind name's filter, once a socket put it in, looked at: whether
    /// what is below it may connect (`cf_dns_connect`). Its wait, and its
    /// resolve's, are asked of the transfer's timers.
    fn look_at_bind<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        chain: &mut Option<Chain>,
    ) -> Result<bool, ErrorKind> {
        let Some(route) = self.name.route.as_ref() else {
            return Ok(true);
        };
        let gate = crate::multi::state::look_at_bind(&mut self.name.resolves, route, cx);
        let gate = match gate {
            Ok(gate) => gate,
            Err(kind) => {
                if let Some(Phase::Connecting(machine, setup)) = self.phase.as_ref() {
                    *chain = Some(setup.chain(machine, &self.name.resolves));
                }
                return Err(kind);
            }
        };
        crate::multi::state::side_bind(cx, gate);
        let open = matches!(gate, crate::multi::state::BindGate::Open { .. });
        if !open {
            let setup = match self.phase.as_ref() {
                Some(Phase::Connecting(machine, _)) => Some(machine),
                _ => None,
            };
            crate::multi::state::side_name_timer(cx, &self.name.resolves, setup);
        }
        Ok(open)
    }

    /// How far it has come, without moving it on.
    pub(crate) fn reached(&self) -> Reached {
        match self.phase.as_ref() {
            Some(
                Phase::Connecting(..) | Phase::Listening(_) | Phase::Refused(_) | Phase::Failed(_),
            )
            | None => Reached::Connecting,
            Some(Phase::Up { shaken: false, .. }) => Reached::Ip,
            Some(Phase::Up { shaken: true, .. }) => Reached::Up,
        }
    }

    /// What its bytes go over, once connected; `close` takes the mark a
    /// protocol would set at its end, which no one reads.
    pub(crate) fn carrier<'a>(&'a mut self, close: &'a mut bool) -> Option<Carrier<'a>> {
        match self.phase.as_mut() {
            Some(Phase::Up { stream, .. }) => Some(Carrier::over(stream, self.socket, close)),
            _ => None,
        }
    }

    /// Its sockets, and what each waits for: a setup's attempts to
    /// connect, or the stream for `wanted` as its layers adjust it, and
    /// for what a handshake under way waits for. Once it is up, its
    /// layers are asked only if the transfer wants anything, `transfer`
    /// being all it wants on its connections: a layer's say for a
    /// transfer wanting nothing would be ready forever
    /// (`Curl_conn_adjust_pollset`).
    pub(crate) fn pollset(
        &self,
        wanted: Events,
        transfer: Events,
    ) -> impl Iterator<Item = (&dyn Socket, Events)> {
        let (racing, up) = match self.phase.as_ref() {
            Some(Phase::Connecting(m, side)) => (Some(side.pollset(m)), None),
            Some(Phase::Listening(Awaiting { sock, .. })) => {
                (None, Some((sock.socket(), Events::IN)))
            }
            Some(Phase::Up { stream, shaken, .. }) => {
                let events = match self.shut {
                    Some(shut) => stream.shutdown_pollset(shut.layers.done, Events::NONE),
                    // A handshake waits for what its layer says.
                    None if !*shaken => stream.adjust_pollset(Events::IN),
                    None if transfer.is_empty() => Events::NONE,
                    None => stream.adjust_pollset(wanted),
                };
                (None, Some((stream.socket(), events)))
            }
            Some(Phase::Refused(_) | Phase::Failed(_)) | None => (None, None),
        };
        // The resolve's sockets first, as its filter heads the chain.
        self.name
            .resolves
            .wants()
            .chain(racing.into_iter().flatten())
            .chain(up)
    }

    /// What it says in the pollset: while its first hop
    /// is dialed, its attempts' sockets, which its socket filter says as
    /// not connected (`cf_socket_adjust_pollset`), and once a proxy's
    /// handshake runs over the hop, what a SOCKS one or its TLS waits for;
    /// once it is up, what its TLS sessions wait for, if they do, in its
    /// handshake, its reads and sends and its shutdown until that is done,
    /// which their filters say (`Curl_ssl_adjust_pollset`); while it listens for the server to
    /// connect, its socket (`cf_socket_adjust_pollset`).
    pub(crate) fn says(&self) -> Option<SideSays<impl Iterator<Item = SocketKey> + '_>> {
        let (tls, socket) = match self.phase.as_ref()? {
            // Its setup makes no TLS of the origin's (`data_setup`): its route
            // has none.
            Phase::Connecting(m, _) => {
                if let Some((state, events)) = side::socks_says(m) {
                    return Some(SideSays::Socks(state, events));
                }
                if let Some(tls) = SideTls::of(|q| m.query(q), false) {
                    let socket = m.sockets().next()?;
                    return Some(SideSays::TlsWaits(socket.key(), tls));
                }
                let component = m.dialing().socket_component();
                let keys = m.racing_wants().map(|(s, _)| s.key());
                return Some(SideSays::Racing(keys, component));
            }
            // Its TLS is the layer on top: shut down first, it says nothing
            // once it is.
            Phase::Up { .. } if self.shut.is_some_and(|shut| shut.layers.done > 0) => return None,
            Phase::Up { stream, .. } => {
                let route = self.name.route.as_ref();
                let proxy = route.and_then(|r| r.proxy.as_ref());
                let tunneled = proxy.is_some_and(|p| p.tunnels());
                (SideTls::of(|q| stream.query(q), tunneled), stream.socket())
            }
            Phase::Listening(Awaiting { sock, .. }) => {
                return Some(SideSays::Listening(sock.key()));
            }
            Phase::Refused(_) | Phase::Failed(_) => return None,
        };
        Some(SideSays::TlsWaits(socket.key(), tls?))
    }

    /// Move the shutdown of its direction the transfer used on, once it
    /// moved all its bytes (`Curl_cshutdn_cfchain_try_once`): whether it
    /// is done. Its time, counted from its first try, is a connection
    /// shutdown's: a try once it is out fails, and one not done arms the
    /// transfer's `SHUTDOWN` timer for what is left of it.
    pub(crate) fn shutdown<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<bool, ErrorKind> {
        let Some(Phase::Up { stream, chain, .. }) = self.phase.as_mut() else {
            return Ok(true);
        };
        let socket = self.socket;
        let now = cx.now();
        let limit = ConnSettings::DEFAULT.shutdown_time();
        let started = self.shut.is_some();
        let shut = self.shut.get_or_insert(Shut {
            layers: crate::conn::layer::ShutLayers::default(),
            since: now,
        });
        let spent =
            std::time::Duration::from_millis(u64::try_from(now.ms_since(shut.since)).unwrap_or(0));
        // Out of time with not a millisecond left, as C's counts it.
        let left = limit.saturating_sub(spent);
        if started && left.is_zero() {
            // Said as information: a goodbye that never comes may be
            // acceptable.
            trace::info(cx, format_args!("shutdown timeout"));
            return Err(ErrorKind::OperationTimedout);
        }
        let came = cx.as_second(|cx| {
            if !started {
                crate::multi::mstate::trace(
                    cx,
                    format_args!("shutdown start on secondary connection"),
                );
            }
            stream.shutdown(cx, socket, Some(chain), &mut shut.layers)
        })?;
        if came == Parting::Done {
            return Ok(true);
        }
        if came == Parting::Again {
            cx.mark_dirty();
        }
        cx.side_shutdown_in(left);
        Ok(false)
    }

    /// Close it at once for the transfer (`Curl_conn_cf_discard_all`),
    /// its sockets' closes said.
    pub(crate) fn discard<H: Host>(mut self, cx: &mut StepCx<'_, H>) {
        self.discard_now(cx);
    }

    /// Whether its shutdown started: a read from it moves that on.
    pub(crate) fn shutting(&self) -> bool {
        self.shut.is_some()
    }

    /// Whether it is closed, its sockets gone.
    pub(crate) fn closed(&self) -> bool {
        self.phase.is_none()
    }

    /// Close it for the transfer once a read met its end and its shutdown
    /// is done (`Curl_cfchain_reset`), its sockets' closes said: the
    /// buffer its reads were in, which the multi lent it, given back to
    /// the reader. What is left of it says it is closed.
    pub(crate) fn close_spent<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> crate::conn::RecvBuf {
        let rx = match self.phase.as_mut() {
            Some(Phase::Up { stream, .. }) => std::mem::take(stream.rx_mut()),
            _ => panic!("a data connection read to its end is up"),
        };
        self.discard_now(cx);
        rx
    }

    fn discard_now<H: Host>(&mut self, cx: &mut StepCx<'_, H>) {
        cx.as_second(|cx| {
            // A chain not connected all the way has its setup's filters
            // still, which go first; one that is, a tunnel's alone.
            let (left, open) = match self.phase.as_ref() {
                Some(Phase::Up {
                    stream,
                    shaken,
                    chain,
                    ..
                }) => {
                    let left = if *shaken { chain.reduced() } else { *chain };
                    (Some(left), Some(stream.socket().key().get()))
                }
                Some(Phase::Listening(Awaiting { sock, .. }) | Phase::Refused(sock)) => {
                    (None, Some(sock.key().get()))
                }
                Some(Phase::Connecting(machine, setup)) => {
                    (Some(setup.chain(machine, &self.name.resolves)), None)
                }
                Some(Phase::Failed(chain)) => (Some(*chain), None),
                None => (None, None),
            };
            if let Some(left) = left {
                side::filters_discarded(cx, &left);
            }
            self.name.resolves.end();
            if let Some(fd) = open {
                trace::of(cx, self.socket, format_args!("destroy"));
                trace::of(cx, self.socket, format_args!("cf_socket_close, fd={fd}"));
            }
            let mut dcx = DriveCx::new(cx, None);
            match self.phase.take() {
                Some(Phase::Connecting(machine, _)) => machine.discard_sockets(&mut dcx),
                phase => {
                    self.phase = phase;
                    self.close_now(&mut dcx);
                }
            }
        });
    }

    /// Close it at once.
    fn close_now(&mut self, net: &mut dyn Net) {
        self.name.resolves.end();
        match self.phase.take() {
            Some(Phase::Connecting(machine, _)) => machine.close(net),
            Some(Phase::Listening(Awaiting { sock, .. }) | Phase::Refused(sock)) => net.close(sock),
            Some(Phase::Up { stream, .. }) => net.close(stream.into_socket()),
            Some(Phase::Failed(_)) | None => {}
        }
    }
}

/// Whether the wait for the server to connect is over, `spent`
/// milliseconds of its `wait` gone and `left` of the transfer's time
/// (`cf_tcp_accept_timeleft`). As C has it, the transfer's time counts
/// whenever it is less than the whole wait, however much of the wait is
/// spent, so a wait of 3 s under a connect limit of 4 s ends at 4 s.
fn accept_over(
    left: crate::multi::timers::TimeLeft,
    spent: i64,
    wait: std::time::Duration,
) -> bool {
    use crate::multi::timers::TimeLeft;
    let wait = crate::time::millis(wait);
    match left {
        TimeLeft::Expired(_) => true,
        TimeLeft::Remaining(left) if crate::time::millis(left) < wait => false,
        TimeLeft::Remaining(_) | TimeLeft::Unlimited => spent >= wait,
    }
}

/// Close `socket` for the transfer, said as it goes.
fn close_in<H: Host>(cx: &mut StepCx<'_, H>, socket: crate::conn::io::Sock) {
    let mut dcx = DriveCx::new(cx, None);
    dcx.close(socket);
}

/// A listening socket as the accept filter's lines name it: its number,
/// and where it listens.
fn listens_at(sock: &Sock) -> (crate::conn::io::RawSocket, trace::Ip, u16) {
    let at = sock.socket().local_addr().ok();
    let port = at.map_or(0, |at| at.port());
    (sock.key().get(), trace::Ip(at.map(|at| at.ip())), port)
}

/// All of the chain is connected: the call ends, the connection is said
/// up, and its setup filters go.
fn connected_all<H: Host>(
    cx: &mut StepCx<'_, H>,
    host: &[u8],
    remote: Option<&Remote>,
    stream: &Stream,
    chain: Chain,
    resolves: SetupNames,
) {
    side::call_connected(cx, chain, resolves);
    established(cx, host, remote, stream);
    side::setup_filters_go(cx, chain);
}

/// The connection is up: said as C says it (`conn_connect_trace`), the
/// control connection's host named.
fn established<H: Host>(
    cx: &mut StepCx<'_, H>,
    host: &[u8],
    remote: Option<&Remote>,
    stream: &Stream,
) {
    let Some(remote) = remote else {
        return;
    };
    let local = stream.local_addr();
    let (lip, lport) = local.map_or((None, 0), |l| (Some(l.ip()), l.port()));
    let lip = trace::Ip(lip);
    let mut line = trace::Line::new();
    line.raw(b"Established 2nd connection to ")
        .raw(host)
        .raw(b" (");
    line.raw(remote.shown_ip().bytes());
    line.text(format_args!(
        " port {}) from {lip} port {lport} ",
        remote.port()
    ));
    trace::info_with(cx, &[line.bytes()]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::io::{Conversation, FakeNet, Peer};
    use crate::conn::layer::testing::Asked;
    use crate::time::ManualClock;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The server is known by its address in either form a socket gives
    /// it, a connection whose address cannot be told is not its, and
    /// through a proxy any is taken.
    #[test]
    fn a_caller_is_the_server_only_at_its_address() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v4 = Caller::server(ip("192.0.2.1"));
        assert!(v4.is(Some(ip("192.0.2.1"))));
        assert!(v4.is(Some(ip("::ffff:192.0.2.1"))));
        assert!(!v4.is(Some(ip("192.0.2.2"))));
        assert!(!v4.is(None));
        let mapped = Caller::server(ip("::ffff:192.0.2.1"));
        assert!(mapped.is(Some(ip("192.0.2.1"))));
        let v6 = Caller::server(ip("2001:db8::1"));
        assert!(v6.is(Some(ip("2001:db8::1"))));
        assert!(!v6.is(Some(ip("2001:db8::2"))));
        assert!(Caller::Unknown.is(Some(ip("192.0.2.2"))));
        assert!(Caller::Unknown.is(None));
    }

    /// unit2606's chain, as the FTP data connection: up and not shutting
    /// down, its layers are asked what to wait for only if the transfer
    /// wants anything of its connections; shutting down, they are asked
    /// whatever the transfer wants. A data connection still being set up
    /// (`connected` false) has no counterpart here: its sockets are its
    /// setup's attempts and handshake, always polled
    /// (`SideSetup::pollset`). The same cases as the connection's own
    /// chain are `unit2606_first_chain`'s.
    #[test]
    fn unit2606_second_chain() {
        let cases =
            crate::c_source::table("tests/unit/unit2606.c", "TEST_CASES[] =", |c| panic!("{c}"));
        assert_eq!(cases.len(), 5);
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock.clone())
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::replies(&[], false));
        let mut ported = 0;
        for case in &cases {
            let v = case.group();
            let flag = |i: usize| match v[i].word() {
                "TRUE" => true,
                "FALSE" => false,
                other => panic!("{other}"),
            };
            let id = v[0].int();
            let (connected, shutdown, xfer_io) = (flag(1), flag(2), flag(3));
            let want = usize::try_from(v[5].int()).unwrap();
            if !connected {
                assert_eq!(want, 1, "case {id}");
                continue;
            }
            let calls = Arc::new(AtomicUsize::new(0));
            let socket = Sock::new(crate::conn::io::dial(&mut net, at), Closer::System);
            let mut stream = Stream::new(
                socket,
                Component::Tcp,
                crate::conn::knobs::SocketKnobs::NONE,
            );
            stream
                .layers_mut()
                .push(curl_alloc::try_box(Asked(calls.clone())).unwrap())
                .unwrap();
            let data = DataConn {
                phase: Some(Phase::Up {
                    stream: Box::new(stream),
                    shaken: true,
                    peer: None,
                    chain: Chain::accepted(crate::conn::io::SocketKey::new(5)),
                }),
                name: DataName::default(),
                tls: None,
                socket: Component::Tcp,
                shut: shutdown.then(|| Shut {
                    layers: crate::conn::layer::ShutLayers::default(),
                    since: crate::time::Clock::now(&clock),
                }),
            };
            // The transfer's own wants, before any chain adds to them.
            let transfer = if xfer_io { Events::IN } else { Events::NONE };
            let added: Vec<Events> = data.pollset(transfer, transfer).map(|(_, e)| e).collect();
            assert_eq!(calls.load(Ordering::Relaxed), want, "case {id}");
            if want == 0 {
                assert!(added.iter().all(|e| e.is_empty()), "case {id}: {added:?}");
            }
            if let Some(Phase::Up { stream, .. }) = data.phase {
                net.close(stream.into_socket());
            }
            ported += 1;
        }
        assert_eq!(ported, 3);
    }
}
