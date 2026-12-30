//! Transfers over a fake server: the login, a file retrieved over a
//! passive data connection, a refused file, the data connection closed
//! with its transfer, an answer awaited in DONE, and a
//! protected data connection resuming its control connection's session.

use curl_alloc::Lock;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::conn::io::{Conversation, FakeNet, Peer as Net};
use crate::easy::Easy;
use crate::error::ErrorKind;
use crate::handler::{DebugHandler, DebugKind, Handler, Write, WriteHandler};
use crate::id::ArenaPolicy;
use crate::libraries::{Libraries, Library, SharedLibraries};
use crate::multi::{Env, Multi, NoEvents, TransferCx, TransferId, drive_to_completion};
use crate::options::{Ccc, Options};
use crate::time::ManualClock;

const PORT: u16 = 8021;
/// The port the server's `EPSV` answer names.
const DATA_PORT: u16 = 8022;

/// Collects the body.
#[derive(Clone, Default)]
struct Body(Arc<Lock<Vec<u8>>>);

impl WriteHandler for Body {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
        self.0.lock().unwrap().extend_from_slice(body);
        Write::Took(body.len())
    }
}

/// Collects the trace's text.
#[derive(Clone, Default)]
struct Text(Arc<Lock<Vec<u8>>>);

impl Text {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl DebugHandler for Text {
    fn debug(&self, _: &mut TransferCx<'_>, kind: DebugKind, data: &[u8]) {
        match kind {
            DebugKind::Text => self.0.lock().unwrap().extend_from_slice(data),
            // The commands sent, as the tool shows them.
            DebugKind::HeaderOut => {
                let mut text = self.0.lock().unwrap();
                text.extend_from_slice(b"> ");
                text.extend_from_slice(data);
            }
            _ => {}
        }
    }
}

/// The fake network, its open sockets counted by the test while a multi
/// holds it.
#[derive(Clone)]
struct Counted(Arc<Lock<FakeNet>>);

impl Counted {
    fn open(&self) -> usize {
        self.0.lock().unwrap().open_sockets()
    }
}

impl crate::conn::io::Net for Counted {
    fn socket_knobs(&mut self) -> crate::conn::knobs::SocketKnobs {
        self.0.lock().unwrap().socket_knobs()
    }

    fn poll(
        &mut self,
        sockets: &mut [crate::conn::io::SocketPoll<'_>],
        fds: &mut [crate::conn::io::PollFd<'_>],
        timeout: std::time::Duration,
    ) -> std::io::Result<u32> {
        self.0.lock().unwrap().poll(sockets, fds, timeout)
    }

    fn open(
        &mut self,
        addr: &crate::conn::io::Remote,
        kind: crate::conn::io::SocketKind,
    ) -> std::io::Result<Box<dyn crate::conn::io::Socket>> {
        self.0.lock().unwrap().open(addr, kind)
    }

    fn close(&mut self, socket: crate::conn::io::Sock) {
        self.0.lock().unwrap().close(socket);
    }

    fn with_resolver(&mut self, f: &mut dyn FnMut(&mut dyn crate::conn::io::Resolver)) {
        self.0.lock().unwrap().with_resolver(f);
    }

    fn link_local_scope(&mut self) -> Option<std::num::NonZeroU32> {
        None
    }

    fn interface_address(
        &mut self,
        _: &[u8],
        _: bool,
        _: crate::conn::io::Ipv6Scope,
        _: u32,
    ) -> crate::conn::io::InterfaceAddress {
        crate::conn::io::InterfaceAddress::NotFound(0)
    }
}

/// A multi whose server at `PORT` takes `control` in turn, and at
/// `DATA_PORT` takes `data` in turn.
fn serving(control: &[&Conversation], data: &[&Conversation]) -> Multi {
    counting(control, data).0
}

/// `serving`'s multi, and its network's count of open sockets.
fn counting(control: &[&Conversation], data: &[&Conversation]) -> (Multi, Counted) {
    let (m, counted, _) = clocked(control, data);
    (m, counted)
}

/// `counting`'s multi and network, and the clock they run on.
fn clocked(control: &[&Conversation], data: &[&Conversation]) -> (Multi, Counted, ManualClock) {
    clocked_with(control, data, |net| net)
}

/// The same, the network given `more`.
fn clocked_with(
    control: &[&Conversation],
    data: &[&Conversation],
    more: impl FnOnce(FakeNet) -> FakeNet,
) -> (Multi, Counted, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let data_at = SocketAddr::from(([127, 0, 0, 1], DATA_PORT));
    let mut net = more(
        FakeNet::new(clock.clone())
            .with_peer(at, Net::Accepts)
            .with_peer(data_at, Net::Accepts),
    );
    for c in control {
        net = net.with_conversation(at, (*c).clone());
    }
    for c in data {
        net = net.with_conversation(data_at, (*c).clone());
    }
    let counted = Counted(Arc::new(Lock::new(net)));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(counted.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), counted, clock)
}

/// A transfer of `url` (`PORT` in it replaced) added to `m`, its body and
/// its trace kept.
fn added(m: &mut Multi, url: &str, set: impl FnOnce(&mut Options)) -> (TransferId, Body, Text) {
    added_with(m, url, None, set)
}

/// The same, the transfer given `libraries` if any.
fn added_with(
    m: &mut Multi,
    url: &str,
    libraries: Option<SharedLibraries>,
    set: impl FnOnce(&mut Options),
) -> (TransferId, Body, Text) {
    let mut e = Easy::new();
    if let Some(libraries) = libraries {
        e.set_libraries(libraries);
    }
    added_easy(m, url, e, set)
}

/// The same, made of `e`.
fn added_easy(
    m: &mut Multi,
    url: &str,
    e: Easy,
    set: impl FnOnce(&mut Options),
) -> (TransferId, Body, Text) {
    added_tracing(m, url, e, b"multi", set)
}

/// The same, `components` traced.
fn added_tracing(
    m: &mut Multi,
    url: &str,
    mut e: Easy,
    components: &[u8],
    set: impl FnOnce(&mut Options),
) -> (TransferId, Body, Text) {
    let url = url.replace("PORT", &PORT.to_string());
    let traced = crate::components::Components::new().unwrap();
    traced.configure(components);
    e.set_components(Some(traced));
    let body = Body::default();
    let text = Text::default();
    let o = e.options_mut();
    o.set_url(Some(url.as_bytes())).unwrap();
    o.limits.total = crate::time::TimeLimit::from_millis(10_000);
    o.output.verbose = true;
    o.callbacks.write = Some(Handler::write(body.clone()).unwrap());
    o.callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(text.clone()).unwrap()),
        )
        .unwrap();
    set(o);
    (m.add(Box::new(e), (), &mut NoEvents).unwrap(), body, text)
}

const URL: &str = "ftp://127.0.0.1:PORT/f";

/// The answers to the login and the setup for a file's data: the
/// greeting, `USER`, `PASS`, `PWD`, `EPSV`, `TYPE` and `SIZE`.
const LOGIN_AND_SETUP: [&[u8]; 7] = [
    b"220 hi\r\n",
    b"331 password?\r\n",
    b"230 in\r\n",
    b"257 \"/\" is it\r\n",
    b"229 Entering Extended Passive Mode (|||8022|)\r\n",
    b"200 binary\r\n",
    b"213 5\r\n",
];

/// A server that answers the login and the setup, then `more`.
fn control(more: &[&[u8]]) -> Conversation {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.extend_from_slice(more);
    Conversation::replies(&replies, false).greeting()
}

/// A data connection that sends `data` and closes.
fn data(data: &[u8]) -> Conversation {
    Conversation::replies(&[data], true).greeting()
}

/// The text `sent` with CRLFs as a text transfer delivers it: with the
/// platform's line ends.
fn as_text(sent: &[u8]) -> Vec<u8> {
    let kept = |b: &u8| cfg!(windows) || *b != b'\r';
    sent.iter().copied().filter(kept).collect()
}

/// What the server was sent.
fn received(talk: &Conversation) -> String {
    String::from_utf8_lossy(&talk.received()).into_owned()
}

const COMMANDS: &str = "USER anonymous\r\nPASS ftp@example.com\r\nPWD\r\nEPSV\r\nTYPE I\r\n\
                        SIZE f\r\nRETR f\r\n";

/// An answer that comes a pass after its command, taken in by a layer
/// and held where a poll cannot see it as the transfer waits in
/// DOING_MORE for the data's to start, runs the transfer again in the
/// next pass, as C's pollset finds it (`ftp_domore_pollset`,
/// `multi_adjust_pollset`).
#[test]
fn an_answer_a_layer_holds_in_doing_more_is_read_without_waiting() {
    use crate::conn::layer::testing::holdback;
    let talk = control(&[b"150 here\r\n226 done\r\n"]).late_replies();
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |o| o.layer = Some(holdback));
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let line = "[MULTI] [DOING_MORE] pollset[] has POLLIN, but there is still buffered input -> \
                mark as dirty\n";
    assert!(text.text().contains(line), "{}", text.text());
}

/// An answer to the login a layer takes in and holds where a poll cannot
/// see it runs the setup again in the next pass, as C's pollset finds it
/// for FTP's filter connecting (`cf_ftp_adjust_pollset`,
/// `multi_adjust_pollset`).
#[test]
fn an_answer_a_layer_holds_in_the_login_is_read_without_waiting() {
    use crate::conn::layer::testing::holdback;
    let talk = control(&[b"150 here\r\n226 done\r\n"]).late_replies();
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |o| o.layer = Some(holdback));
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let line = "[MULTI] [CONNECTING] pollset[] has POLLIN, but there is still buffered input -> \
                mark as dirty\n";
    assert!(text.text().contains(line), "{}", text.text());
}

/// The file's bytes a layer of the data connection takes in and holds
/// where a poll cannot see them, its read giving none, run the transfer
/// again at once, the data chain asked whether it holds input as C's FTP
/// filter asks it (`cf_ftp_data_pending`, `sendrecv_dl`).
#[test]
fn file_bytes_a_data_layer_holds_are_read_without_waiting() {
    use crate::conn::layer::testing::holdback;
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"multi", |o| {
        o.layer = Some(holdback);
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let line = "[MULTI] [PERFORMING] sendrecv_dl() no EAGAIN/pending data, mark as dirty\n";
    assert_eq!(said.matches(line).count(), 1, "{said}");
}

/// The data connection is in the pollset as C's FTP filter puts it there
/// (`cf_ftp_adjust_pollset`): while its first hop is dialed, its socket
/// filter says its socket not connected and its happy eyeballs filter
/// the sockets so far, the control connection's first; once it is up, it
/// waits for nothing while DO_MORE's commands go on over that.
#[test]
fn the_data_connection_waits_beside_the_control_connection_in_doing_more() {
    // Held from the answer to `TYPE` on.
    let talk = control(&[b"150 here\r\n226 done\r\n"]).held();
    talk.allow(5);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added_tracing(
        &mut m,
        URL,
        Easy::new(),
        b"multi,tcp,happy-eyeballs",
        |_| {},
    );
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
        // Each pass's pollset traced, as `curl_multi_fdset` traces it.
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
    }
    assert!(m.info_read().is_none(), "the answer to TYPE is awaited");
    let said = text.text();
    let at = |line: &str| {
        said.find(line)
            .unwrap_or_else(|| panic!("{line:?} in {said}"))
    };
    let dialing = at("[TCP-1] adjust_pollset, !connected, POLLOUT fd=1001\n");
    assert!(
        said[dialing..].starts_with(
            "[TCP-1] adjust_pollset, !connected, POLLOUT fd=1001\n\
             [HAPPY-EYEBALLS-1] adjust_pollset -> 0, 2 socks\n"
        ),
        "{said}"
    );
    let up = at("Established 2nd connection");
    assert!(dialing < up, "{said}");
    let waits: Vec<&str> = said[up..]
        .lines()
        .filter(|l| l.contains("[DOING_MORE] pollset["))
        .collect();
    assert!(!waits.is_empty(), "{said}");
    assert!(
        waits.iter().all(|l| l.contains("pollset[fd=1000 IN]")),
        "{waits:#?}"
    );
    talk.allow(8);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// While a protected data connection's TLS is made in DO_MORE, its TLS
/// filter says what the handshake waits for in each pass's pollset,
/// before the control connection's says its own, as C's FTP filter
/// adjusts the data chain's pollset first (`cf_ftp_adjust_pollset`).
#[test]
fn a_data_connection_s_handshake_is_said_in_the_pollset_in_doing_more() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    // Held from the answer to `TYPE` on.
    let control = Conversation::replies(&replies, false).per_send().held();
    control.allow(8);
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    // Its TLS is not answered.
    let file = Conversation::replies(&file, true).per_send().held();
    let mut m = serving(&[&control], &[&file]);
    let e = {
        let mut e = Easy::new();
        e.set_libraries(with_tls());
        e
    };
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, body, text) = added_tracing(&mut m, url, e, b"multi,ssl", |_| {});
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
        // Each pass's pollset traced, as `curl_multi_fdset` traces it.
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
    }
    assert!(m.info_read().is_none(), "the handshake waits");
    let said = text.text();
    let pollsets: Vec<usize> = said
        .match_indices("[MULTI] [DOING_MORE] pollset[fd=1000 IN, fd=1001 IN]")
        .map(|(at, _)| at)
        .collect();
    assert!(!pollsets.is_empty(), "{said}");
    for at in pollsets {
        let before = &said[..at];
        let data = before
            .rfind("[SSL-1] adjust_pollset, POLLIN fd=1001\n")
            .unwrap_or_else(|| panic!("no data handshake's line before {at} in {said}"));
        let pass = before.rfind("pollset[], timeouts=0").unwrap_or(0);
        assert!(pass < data, "{said}");
        if let Some(control) = before.rfind("[SSL] adjust_pollset, POLLIN fd=1000\n") {
            assert!(data < control, "{said}");
        }
    }
    control.allow(replies.len());
    file.allow(2);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// A protected data connection's handshake that waits for nothing on the
/// socket, the session having paused the transfer's receiving, has its
/// TLS filter say nothing in the pollset, as C's says only a need for
/// input or output (`Curl_ssl_adjust_pollset`'s `io_need`).
#[test]
fn a_data_connection_s_handshake_waiting_for_nothing_says_nothing() {
    use crate::multi::PauseRequest;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send();
    let mut m = serving(&[&control], &[&file]);
    // Each session pauses the transfer's receiving as it reads the
    // peer's flight.
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::pausing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, body, text) = added_tracing(&mut m, url, e, b"multi,ssl", |_| {});
    let mut paused = 0;
    for _ in 0..80 {
        m.perform(&mut NoEvents).unwrap();
        // Each pass's pollset traced, as `curl_multi_fdset` traces it.
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
        if m.info_read().is_some() {
            break;
        }
        if backend.log().handshakes == 1 && !text.text().contains("Established 2nd connection") {
            paused += 1;
        }
        m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(paused > 0, "{said}");
    assert_eq!(backend.log().handshakes, 2, "{said}");
    assert!(!said.contains("[SSL-1] adjust_pollset"), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// A data read that would block waits on the data connection, whatever
/// the control connection's TLS says of input it may hold: OpenSSL's
/// says some may be pending from the last reply read until a read finds
/// none (`input_pending`), and no read of the control connection comes
/// while the file is read. C's FTP filter asks it too
/// (`cf_ftp_data_pending`) and runs the transfer again at once, for as
/// long as the file's bytes are late.
#[test]
fn a_data_read_that_would_block_waits_whatever_the_control_tls_says() {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    // Its handshake is answered, the file late.
    let file = Conversation::replies(&file, true).per_send().held();
    file.allow(1);
    let mut m = serving(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::sticky_pending().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, body, text) = added_tracing(&mut m, url, e, b"multi,ftp", |_| {});
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(m.info_read().is_none(), "the file is late: {said}");
    let blocked = "[FTP] recv(len=16384) -> 81, 0\n";
    assert!(said.contains(blocked), "{said}");
    let again = "[MULTI] [PERFORMING] sendrecv_dl() no EAGAIN/pending data, mark as dirty\n";
    assert!(!said.contains(again), "{said}");
    file.allow(2);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// The data connection goes as the transfer ends, its control connection
/// kept for the next; each is counted as one the transfer made.
#[test]
fn a_file_is_retrieved_over_a_passive_data_connection() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let (mut m, net) = counting(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    assert_eq!(received(&talk), COMMANDS);
    assert_eq!(net.open(), 1, "the control connection alone");
    // Both connections are the transfer's (`CURLINFO_NUM_CONNECTS`).
    let removed = m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(removed.easy.report().connects(), 2);
}

/// That each of `lines` is in `said`, in their order.
fn said_in_order(said: &str, lines: &[&str]) {
    let mut from = 0;
    for line in lines {
        match said[from..].find(line) {
            Some(at) => from += at + line.len(),
            None => panic!("no {line:?} after byte {from} of:\n{said}"),
        }
    }
}

/// The data connection's filters name its socket, as C's build traces
/// them (`trc_infof`'s `sockindex`), from its setup to its shutdown; the
/// features do not, nor do the filters of the control connection.
#[test]
fn the_data_connection_s_filters_name_its_socket() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    said_in_order(
        &said,
        &[
            "created DNS filter for 127.0.0.1:8022, transport=3\n",
            "Connecting to 127.0.0.1 port 8022\n",
            "cf_dns_start host 127.0.0.1:8022\n",
            "[DNS] cache lookup 127.0.0.1:8022",
            "connect [CHAIN-1][!DNS][!SETUP]\n",
            "[SETUP-1] happy eyeballing to origin 127.0.0.1:8022\n",
            "connect [CHAIN-1][!DNS][!SETUP][!HAPPY-EYEBALLS]\n",
            "[HAPPY-EYEBALLS-1] init ip ballers for transport 3\n",
            "[DNS-1] get 0th result for 127.0.0.1:8022",
            "[HAPPY-EYEBALLS-1] attempt [CHAIN-1]...[!TCP]\n",
            "[TCP-1] cf_socket_open() -> 0, fd=",
            "[HAPPY-EYEBALLS-1] attempt [CHAIN-1]...[!TCP]<fd=1001>\n",
            "[TCP-1] connected on fd=",
            "[HAPPY-EYEBALLS-1] merged winner [CHAIN-1][!DNS][!SETUP][HAPPY-EYEBALLS][TCP]<fd=1001>\n",
            "[HAPPY-EYEBALLS-1] Connected to 127.0.0.1 (127.0.0.1) port 8022\n",
            "[TIMER] [HAPPY_EYEBALLS] cleared\n",
            "[DNS-1] connected filter chain below\n",
            "[DNS-1] Curl_conn_connect(block=0) -> 0, done=1\n",
            "Established 2nd connection to 127.0.0.1",
            "connected [CHAIN-1][DNS][SETUP][HAPPY-EYEBALLS][TCP]<fd=1001>\n",
            "[DNS-1] removing connected setup filter\n",
            "[DNS-1] destroy\n",
            "[SETUP-1] removing connected setup filter\n",
            "[SETUP-1] destroy\n",
            "[HAPPY-EYEBALLS-1] removing connected setup filter\n",
            "[HAPPY-EYEBALLS-1] destroy\n",
            "reduced to [CHAIN-1][TCP]<fd=1001>\n",
            "[TCP] send(len=8) -> 0, 8\n",
            "[TCP-1] recv(len=",
            "shutdown start on secondary connection\n",
            "[TCP-1] cf_socket_shutdown, fd=",
            "[TCP-1] shut down successfully\n",
            "[TCP-1] destroy\n",
            "[TCP-1] cf_socket_close, fd=",
        ],
    );
    assert!(!said.contains("[DNS-1] cache lookup"), "{said}");
    assert!(!said.contains("[MULTI-1]"), "{said}");
    // The request's end said through the writers' last, as C's build
    // says it (`Curl_cw_out_done`).
    assert!(said.contains("[WRITE] [OUT] done\n"), "{said}");
    // One DNS filter, which says its chain below connected once
    // (`cf_dns_connect`).
    assert_eq!(
        said.matches("[DNS-1] connected filter chain below\n")
            .count(),
        1,
        "{said}"
    );
}

/// A file the server refuses fails the transfer though DONE, which finds
/// nothing wrong with the connection, goes well: the transfer's failure
/// stands over DONE's result (`multi_done`'s callers keep theirs).
#[test]
fn a_refused_file_fails_though_done_goes_well() {
    let talk = control(&[b"550 no such file\r\n"]);
    let file = Conversation::replies(&[], false);
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(
        result,
        Err(ErrorKind::RemoteFileNotFound),
        "{}",
        text.text()
    );
    assert!(body.0.lock().unwrap().is_empty());
    assert_eq!(received(&talk), COMMANDS);
    assert_eq!(
        m.recv_buf_room(),
        crate::proto::pingpong::READ_SIZE,
        "the replies read in the multi's buffer"
    );
}

/// The replies and the file are read in the multi's buffer, grown to the
/// most a read asked of it: the buffer's size, as the file, its size said,
/// is read to its data connection's end (`CF_TYPE_SAFE_EOS`).
#[test]
fn the_replies_and_the_file_are_read_in_the_multis_buffer() {
    let mut replies = LOGIN_AND_SETUP[..6].to_vec();
    replies.extend_from_slice(&[b"213 2000\r\n", b"150 here\r\n226 done\r\n"]);
    let talk = Conversation::replies(&replies, false).greeting();
    let file = data(&[b'f'; 2000]);
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), [b'f'; 2000]);
    assert_eq!(m.recv_buf_room(), 16384, "the file read in it");
}

/// A transfer let out of PENDING logs in with what its `.netrc` gives
/// then: an optional file absent on its first pass and there by its
/// second gives the login its connection is made with, so it does not
/// take the anonymous one the transfer before it left. Not run on C for
/// FTP; the C build takes the file's login over HTTP in the same case
/// (`-Z --parallel-max-host 1 --netrc-optional`).
#[test]
fn a_transfer_let_out_of_pending_logs_in_as_its_netrc_says_then() {
    let path = std::env::temp_dir().join(format!(
        "curl-core-ftp-pending-netrc-{}",
        std::process::id()
    ));
    if path.exists() {
        std::fs::remove_file(&path).unwrap();
    }
    let talks = [0, 1].map(|_| control(&[b"150 here\r\n226 done\r\n"]));
    let files = [0, 1].map(|_| data(b"hello"));
    let mut m = serving(&[&talks[0], &talks[1]], &[&files[0], &files[1]]);
    m.conn_limits_mut().max_host = std::num::NonZeroU32::new(1);
    let (first, _, _) = added(&mut m, URL, |_| {});
    let (second, body, text) = added(&mut m, URL, |o| {
        let netrc = o.netrc.make_mut().unwrap();
        netrc.mode = crate::options::NetrcMode::Optional;
        netrc.file = Some(path.as_os_str().as_encoded_bytes().to_vec());
    });
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 1);
    std::fs::write(&path, b"machine 127.0.0.1 login n password q\n").unwrap();
    let results = [first, second].map(|id| drive_to_completion(&mut m, id, &mut NoEvents).unwrap());
    std::fs::remove_file(&path).unwrap();
    assert_eq!(results, [Ok(()), Ok(())], "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    assert!(received(&talks[0]).starts_with("USER anonymous\r\n"));
    assert!(
        received(&talks[1]).starts_with("USER n\r\nPASS q\r\n"),
        "{}",
        received(&talks[1])
    );
    assert!(
        text.text()
            .contains("netrc: using credentials for 127.0.0.1 as n"),
        "{}",
        text.text()
    );
}

/// The data connection is the transfer's: a multi that goes with a
/// download under way ends the transfer, whose DONE closes it, and then
/// the control connection; a socket dropped unclosed fails the test.
#[test]
fn the_data_connection_closes_with_its_transfer() {
    let talk = control(&[b"150 here\r\n"]);
    let file = Conversation::replies(&[b"hello"], false)
        .greeting()
        .endless(std::time::Duration::from_millis(1));
    let mut m = serving(&[&talk], &[&file]);
    let (_, body, _) = added(&mut m, URL, |_| {});
    while file.endless_reads() == 0 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(body.0.lock().unwrap().starts_with(b"hello"));
    drop(m);
}

/// What the meter wrote.
#[derive(Clone, Default)]
struct Meter(Arc<Lock<Vec<u8>>>);

impl crate::handler::TextSink for Meter {
    fn write(&self, text: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(text);
    }
}

/// Takes the body as the clock moves on by `took`.
struct SlowWriter {
    clock: ManualClock,
    took: std::time::Duration,
}

impl WriteHandler for SlowWriter {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
        self.clock.advance(self.took);
        Write::Took(body.len())
    }
}

/// A download whose body, read within its time limit, took it past the
/// limit reaches DONE out of time, and fails there. Its exchange went to
/// its end, so the meter's last pass draws a line though the meter took
/// stock less than a second before (C's `req.done`, which
/// `mstate_handle_timeout` leaves set).
#[test]
fn a_download_done_out_of_time_draws_the_meter_s_last_line() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello").held();
    let (mut m, _, clock) = clocked(&[&talk], &[&file]);
    let meter = Meter::default();
    let (id, _, text) = added(&mut m, URL, |o| {
        o.limits.total = crate::time::TimeLimit::from_millis(2000);
        o.progress = crate::options::Progress::Meter;
        o.callbacks.stderr = Some(Handler::text(meter.clone()).unwrap());
        let slow = SlowWriter {
            clock: clock.clone(),
            took: std::time::Duration::from_millis(600),
        };
        o.callbacks.write = Some(Handler::write(slow).unwrap());
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    clock.advance(std::time::Duration::from_millis(1500));
    file.allow(1);
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    let ended = m.info_read().expect("ended");
    let said = text.text();
    assert_eq!(
        (ended.id, ended.result),
        (id, Err(ErrorKind::OperationTimedout)),
        "{said}"
    );
    assert!(said.contains("[PERFORMING] -> [FINISH], err=0"), "{said}");
    let drawn = String::from_utf8(meter.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = drawn
        .split(['\r', '\n'])
        .filter(|l| !l.is_empty())
        .collect();
    // Time Spent, the tenth column, as the time ran out: 2.1 s.
    let spent = lines.last().and_then(|l| l.split_whitespace().nth(9));
    assert_eq!(spent, Some("00:02"), "{lines:#?}");
}

/// Each answer DONE awaits, the server's verdict on the data and the
/// answer to each command after the transfer, is said as C's blocking
/// read of it says it (`getftpresponse`): its start, then what was read
/// of it and its code once it is read, as C's build traces it.
#[test]
fn the_answers_done_awaits_are_said_as_c_s_blocking_read_says_them() {
    let talk = control(&[b"150 here\r\n226 done\r\n", b"200 NOOP ok.\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.line
            .make_mut()
            .unwrap()
            .postquote
            .set([&b"NOOP"[..]])
            .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    said_in_order(
        &said,
        &[
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
            "Remembering we are in directory",
            "[FTP] getftpresponse start\n",
            // Read with the 150, so nothing is read for it: C counts what
            // came since the last answer ended (`nread_resp`).
            "[FTP] getftpresponse -> result=0, nread=0, ftpcode=226\n",
            "[TCP] send(len=6) -> 0, 6\n",
            "[FTP] getftpresponse start\n",
            "[FTP] getftpresponse -> result=0, nread=14, ftpcode=200\n",
            "[FTP] [STOP] done, result=0\n",
        ],
    );
}

/// A 421 for the transfer's verdict fails the read of it, its code told
/// all the same, and no time ran out on it (`getftpresponse`,
/// `ftp_readresp`).
#[test]
fn a_421_done_awaits_is_said_with_its_code() {
    let talk = control(&[b"150 here\r\n421 bye\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{said}");
    said_in_order(
        &said,
        &[
            "[FTP] getftpresponse start\n",
            "We got a 421 - timeout\n",
            "[FTP] getftpresponse -> result=28, nread=0, ftpcode=421\n",
            "control connection looks dead\n",
        ],
    );
}

/// The answer to a command sent after the transfer (`-Q -NOOP`) is
/// awaited in DONE without stalling the multi's other transfers. C reads
/// it blocking in `ftp_done` (`ftp_sendquote`), so a transfer beside it
/// waits for it (DIVERGENCE.md).
#[test]
fn an_answer_awaited_in_done_stalls_no_other_transfer() {
    let first = control(&[b"150 here\r\n226 done\r\n", b"200 noop\r\n"]).held();
    first.allow(LOGIN_AND_SETUP.len() + 1);
    let second = control(&[b"150 here\r\n226 done\r\n"]);
    let (one, two) = (data(b"hello"), data(b"world"));
    let mut m = serving(&[&first, &second], &[&one, &two]);
    let (waiting, _, text) = added(&mut m, URL, |o| {
        o.line
            .make_mut()
            .unwrap()
            .postquote
            .set([&b"NOOP"[..]])
            .unwrap();
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(said.contains("[PERFORMING] -> [FINISH], err=0"), "{said}");
    assert!(received(&first).ends_with("RETR f\r\nNOOP\r\n"), "{said}");
    assert!(m.info_read().is_none(), "the answer is awaited");
    let (beside, body, _) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, beside, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
    assert_eq!(*body.0.lock().unwrap(), b"world");
    assert!(m.info_read().is_none(), "the first still waits");
    first.allow(LOGIN_AND_SETUP.len() + 2);
    let result = drive_to_completion(&mut m, waiting, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
}

/// Clears the transfer's commands after it as the answer to the first
/// comes, as an application's header callback setting
/// `CURLOPT_POSTQUOTE` may.
struct ClearsPostquote;

impl crate::handler::HeaderHandler for ClearsPostquote {
    fn header(
        &self,
        cx: &mut crate::handler::WriteCx<'_>,
        line: &[u8],
        _: crate::handler::HeaderOrigin,
    ) -> Write {
        if line.starts_with(b"200 noop") {
            let me = cx.me();
            let o = cx.options_mut(me).unwrap();
            o.line.make_mut().unwrap().postquote.set([]).unwrap();
        }
        Write::Took(line.len())
    }
}

/// The commands after the transfer are the application's as the request
/// was made: a callback changing them while DONE awaits an answer
/// reaches the next request, and this one sends each it began with.
#[test]
fn commands_after_the_transfer_cleared_by_a_callback_are_still_sent() {
    let talk = control(&[b"150 here\r\n226 done\r\n", b"200 noop\r\n", b"500 no\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.line
            .make_mut()
            .unwrap()
            .postquote
            .set([&b"NOOP"[..], b"*SITE x"])
            .unwrap();
        o.callbacks.header = Some(Handler::header(ClearsPostquote).unwrap());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert!(
        received(&talk).ends_with("RETR f\r\nNOOP\r\nSITE x\r\n"),
        "{}",
        received(&talk)
    );
}

/// Sets the transfer's quote commands to `to` as the answer to the first
/// comes (`200 q1`), as an application's header callback may.
struct SetsQuote(&'static [&'static [u8]]);

impl crate::handler::HeaderHandler for SetsQuote {
    fn header(
        &self,
        cx: &mut crate::handler::WriteCx<'_>,
        line: &[u8],
        _: crate::handler::HeaderOrigin,
    ) -> Write {
        if line == b"200 q1\r\n" {
            let me = cx.me();
            let o = cx.options_mut(me).unwrap();
            let quote = &mut o.line.make_mut().unwrap().quote;
            quote.set(self.0.iter().copied()).unwrap();
        }
        Write::Took(line.len())
    }
}

/// The quote commands are read from the list the options hold at each
/// command, by the walk's place in it, as C reads them (`ftp_state_quote`
/// counting `count1` into the live `data->set.a.quote`, measured on the
/// C build): a list a callback replaced mid-walk is read on from that
/// place, and a shorter or empty one ends the commands.
#[test]
fn quote_commands_set_by_a_callback_mid_walk_are_read_from_the_walk_s_place() {
    let quoting = |to: &'static [&'static [u8]], answers: &[&'static [u8]]| {
        let mut then = answers.to_vec();
        then.extend_from_slice(&LOGIN_AND_SETUP[4..]);
        then.push(b"150 here\r\n226 done\r\n");
        let talk = logged_in(&then);
        let file = data(b"hello");
        let mut m = serving(&[&talk], &[&file]);
        let (id, _, text) = added(&mut m, URL, |o| {
            let quote = &mut o.line.make_mut().unwrap().quote;
            quote
                .set([&b"NOOP q1"[..], b"NOOP q2", b"NOOP q3"])
                .unwrap();
            o.callbacks.header = Some(Handler::header(SetsQuote(to)).unwrap());
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        let sent = received(&talk);
        let start = sent.find("PWD\r\n").unwrap() + 5;
        let end = sent.find("EPSV").unwrap();
        sent[start..end].to_owned()
    };
    let answers: &[&[u8]] = &[b"200 q1\r\n", b"200 n2\r\n", b"200 n3\r\n"];
    assert_eq!(
        quoting(&[b"NOOP n1", b"NOOP n2", b"NOOP n3"], answers),
        "NOOP q1\r\nNOOP n2\r\nNOOP n3\r\n"
    );
    assert_eq!(quoting(&[b"NOOP s1"], &answers[..1]), "NOOP q1\r\n");
    assert_eq!(quoting(&[], &answers[..1]), "NOOP q1\r\n");
}

/// Sets the transfer's commands after it as the transfer's command is
/// answered, as an application's header callback may.
struct SetsPostquote;

impl crate::handler::HeaderHandler for SetsPostquote {
    fn header(
        &self,
        cx: &mut crate::handler::WriteCx<'_>,
        line: &[u8],
        _: crate::handler::HeaderOrigin,
    ) -> Write {
        if line.starts_with(b"150 ") {
            let me = cx.me();
            let o = cx.options_mut(me).unwrap();
            o.line
                .make_mut()
                .unwrap()
                .postquote
                .set([&b"NOOP"[..]])
                .unwrap();
        }
        Write::Took(line.len())
    }
}

/// The commands after the transfer are read as DONE starts sending them
/// (`ftp_done`): a list a callback set during the transfer is sent.
#[test]
fn commands_after_the_transfer_set_during_it_are_sent() {
    let talk = control(&[b"150 here\r\n226 done\r\n", b"200 noop\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.callbacks.header = Some(Handler::header(SetsPostquote).unwrap());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert!(
        received(&talk).ends_with("RETR f\r\nNOOP\r\n"),
        "{}",
        received(&talk)
    );
}

/// DONE reads the control connection once before it first waits for the
/// answer, as the line that ended the last reply is still held
/// (`getftpresponse`), so a server yet to answer shows as a read that
/// would block.
#[test]
fn done_reads_once_before_it_waits() {
    let talk = control(&[b"150 here\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (_, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |_| {});
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(m.info_read().is_none(), "the answer is awaited: {said}");
    said_in_order(
        &said,
        &[
            "[PERFORMING] -> [FINISH], err=0",
            "[FINISH] -> [DONE], err=0",
            "[TCP] recv(len=900) -> 81, 0\n",
        ],
    );
    let after = &said[said.find("[PERFORMING] -> [FINISH], err=0").unwrap()..];
    let reads = after.matches("[TCP] recv(len=900) -> 81, 0\n").count();
    assert_eq!(reads, 1, "{said}");
}

/// The fake TLS library's libraries.
fn with_tls() -> SharedLibraries {
    let backend: &'static crate::tls::fake::FakeTls =
        Box::leak(Box::new(crate::tls::fake::FakeTls::ticketing().unwrap()));
    SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap()
}

/// The control connection's TLS after `AUTH` goes in below FTP's filter
/// as the connection is set up (`Curl_cf_ssl_insert_after`): the setup
/// filter's connect says it, the login goes on once it is made, and the
/// connection is timed and said up once, as the login ends, its chain
/// with FTP's filter over the TLS (`cf_ftp_connect`). Nothing is
/// connected blocking.
#[test]
fn a_connection_upgraded_after_auth_is_up_once_its_login_is() {
    use crate::options::UseSsl;
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        b"220 hi\r\n".to_vec(),
        b"234 go on\r\n".to_vec(),
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let first = Conversation::replies(&replies, false).per_send().greeting();
    let one = data(b"hello");
    let mut m = serving(&[&first], &[&one]);
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (id, body, text) = added_tracing(&mut m, URL, e, b"multi,ssl,ftp,setup,tcp", |o| {
        o.line.make_mut().unwrap().use_ssl = UseSsl::Control;
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let at = |line: &str| {
        said.find(line)
            .unwrap_or_else(|| panic!("{line:?} in {said}"))
    };
    let order = [
        "[FTP] [WAIT220] -> [AUTH]",
        "[SSL] cf_connect() -> 0, done=1\n",
        "[FTP] [AUTH] -> [USER]",
        "[SETUP] connect [CHAIN][!DNS][!SETUP][!FTP][SSL][HAPPY-EYEBALLS][TCP]",
        "[FTP] [PWD] -> [STOP]",
        "[FTP] connected\n",
        "[CONNECTING] [PGRS-APPCONNECT] added",
        "Established connection to",
        "[CONNECTING] connected [CHAIN][DNS][SETUP][FTP][SSL][HAPPY-EYEBALLS][TCP]",
        "[CONNECTING] reduced to [CHAIN][FTP][SSL][TCP]",
        "[PROTOCONNECT] -> [PROTOCONNECTING], err=0",
    ];
    for pair in order.windows(2) {
        assert!(at(pair[0]) < at(pair[1]), "{pair:?} in {said}");
    }
    assert_eq!(
        said.matches("Established connection to").count(),
        1,
        "{said}"
    );
    // `USER` goes once the TLS is made, and is traced as it goes; C sends
    // it under the handshake and never traces it (DIVERGENCE.md).
    let made = at("[SSL] cf_connect() -> 0, done=1\n");
    assert!(made < at("> USER anonymous\r\n"), "{said}");
    assert!(!said.contains("block=1"), "{said}");
    assert!(!said.contains("[PROTOCONNECTING] connected"), "{said}");
    // As it logs in, its socket is connected: the setup's own pollset
    // lines, of a socket still connecting, are not said.
    let login = &said[at("[FTP] [WAIT220] -> [AUTH]")..];
    assert!(
        !login.contains("[TCP] adjust_pollset, !connected"),
        "{said}"
    );
}

/// The control connection's TLS handshake after `AUTH` is taken waits for
/// the server's flight without stalling the multi's other transfers, as
/// C's setup connects it below FTP's filter (`cf_ftp_connect`).
#[test]
fn a_handshake_after_auth_stalls_no_other_transfer() {
    use crate::options::UseSsl;
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        b"220 hi\r\n".to_vec(),
        b"234 go on\r\n".to_vec(),
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let first = Conversation::replies(&replies, false)
        .per_send()
        .greeting()
        .held();
    // The greeting and the answer to `AUTH`, not the server's flight.
    first.allow(2);
    let second = control(&[b"150 here\r\n226 done\r\n"]);
    // The transfer beside it connects for its data first.
    let (one, two) = (data(b"hello"), data(b"world"));
    let mut m = serving(&[&first, &second], &[&two, &one]);
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (waiting, body, text) = added_tracing(&mut m, URL, e, b"multi,setup,ssl,timer", |o| {
        o.line.make_mut().unwrap().use_ssl = UseSsl::Control;
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    let sent = fake::read_client(&first.received()).unwrap();
    assert_eq!(
        sent,
        [b"AUTH SSL\r\n", fake::HELLO].concat(),
        "{}",
        text.text()
    );
    assert!(m.info_read().is_none(), "the handshake waits");
    // The setup connects its chain again over the TLS not yet made, the
    // filters below it connected (`cf_setup_connect`).
    let said = text.text();
    assert!(
        said.contains("[SETUP] connect [CHAIN][!DNS][!SETUP][!FTP][!SSL][HAPPY-EYEBALLS][TCP]"),
        "{said}"
    );
    let (beside, other, _) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, beside, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
    assert_eq!(*other.0.lock().unwrap(), b"world");
    assert!(m.info_read().is_none(), "the first still waits");
    first.allow(replies.len());
    let result = drive_to_completion(&mut m, waiting, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    // FTP's machine runs once it is made, the server's time to answer
    // taken first, as in any of its passes (`Curl_pp_statemach`).
    let said = text.text();
    let made = said.split("[SSL] cf_connect() -> 0, done=1\n").nth(1);
    let next = made.expect("the handshake is made").lines().next();
    assert!(
        next.is_some_and(|l| l.contains("[TIMER] [SERVER_RESPONSE] set for ")),
        "{said}"
    );
}

/// A protected data connection's TLS handshake waits for the server's
/// flight without stalling the multi's other transfers. C makes it
/// blocking (`ftp_initiate_transfer`'s `Curl_conn_connect` with
/// `blocking`), so a transfer beside it waits for it (DIVERGENCE.md).
#[test]
fn a_data_connection_s_handshake_stalls_no_other_transfer() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let control_one = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    let second = control(&[b"150 here\r\n226 done\r\n"]);
    let two = data(b"world");
    let mut m = serving(&[&control_one, &second], &[&file, &two]);
    let url = "ftps://127.0.0.1:PORT/f";
    let (waiting, body, text) = added_with(&mut m, url, Some(with_tls()), |_| {});
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    // Connected, but not said to be until its TLS is made too, as C says
    // it once all of it is (`conn_connect_trace`).
    let said = text.text();
    assert!(said.contains("Connecting to 127.0.0.1"), "{said}");
    assert!(!said.contains("Established 2nd connection"), "{said}");
    assert_eq!(fake::read_client(&file.received()).unwrap(), fake::HELLO);
    assert!(m.info_read().is_none(), "the handshake waits");
    let (beside, other, _) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, beside, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
    assert_eq!(*other.0.lock().unwrap(), b"world");
    assert!(m.info_read().is_none(), "the first still waits");
    file.allow(2);
    let result = drive_to_completion(&mut m, waiting, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let said = text.text();
    assert_eq!(
        said.matches("Established 2nd connection").count(),
        1,
        "{said}"
    );
}

/// A passive data connection to a silent address runs out of the connect
/// limit as its race looks, counted from the data connection's start, not
/// the transfer's (`cf_ip_ballers_run`'s `Curl_timeleft_now_ms` with
/// `connect_start_ms`), said as the race says it.
#[test]
fn a_silent_data_address_runs_out_of_the_connect_limit_from_its_start() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    // Held before the answer to EPSV, so that the data connection starts
    // a second after the transfer.
    let control = Conversation::replies(&replies, false).greeting().held();
    control.allow(4);
    let clock = ManualClock::new().unwrap();
    let net = FakeNet::new(clock.clone())
        .with_peer(SocketAddr::from(([127, 0, 0, 1], PORT)), Net::Accepts)
        .with_peer(SocketAddr::from(([127, 0, 0, 1], DATA_PORT)), Net::Silent)
        .with_conversation(SocketAddr::from(([127, 0, 0, 1], PORT)), control.clone());
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    clock.advance(std::time::Duration::from_millis(1000));
    control.allow(LOGIN_AND_SETUP.len());
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(said.contains("  Trying 127.0.0.1:8022...\n"), "{said}");
    // Past the limit from the transfer's start, within it from the data
    // connection's.
    clock.advance(std::time::Duration::from_millis(1999));
    m.perform(&mut NoEvents).unwrap();
    assert!(m.info_read().is_none(), "within the limit: {}", text.text());
    clock.advance(std::time::Duration::from_millis(1));
    m.perform(&mut NoEvents).unwrap();
    let ended = m.info_read().expect("out of time");
    let said = text.text();
    let timeout = at_in(&said, "Connection timeout after 3000 ms\n");
    let failed = at_in(&said, " after 3000 ms: Timeout was reached\n");
    assert!(timeout < failed, "{said}");
    // A data connection that failed after EPSV has PASV tried, as any
    // does (`ftp_do_more`), and no time is left for its answer.
    let disabled = at_in(&said, "Failed EPSV attempt. Disabling EPSV");
    assert!(failed < disabled, "{said}");
    assert!(disabled < at_in(&said, "server response timeout"), "{said}");
    // What failed is closed then, its attempt still open among it.
    said_in_order(
        &said,
        &[
            "failed to connect [CHAIN-1][!DNS][!SETUP][!HAPPY-EYEBALLS]\n",
            "Failed EPSV attempt. Disabling EPSV\n",
            "[FTP] [STOP] closing DATA connection\n",
            "[DNS-1] destroy\n",
            "[SETUP-1] destroy\n",
            "[HAPPY-EYEBALLS-1] destroy\n",
            "[TCP-1] destroy\n",
            "[TCP-1] cf_socket_close, fd=1001\n",
        ],
    );
    assert_eq!(ended.id, id);
    assert_eq!(ended.result, Err(ErrorKind::OperationTimedout), "{said}");
}

/// A passive data connection to a silent address, begun half a second
/// into the transfer, ends as its connect limit runs out though nothing
/// but the timers wakes the transfer: the limit's timer, armed from the
/// transfer's start, fires before then, and is armed again for what is
/// left. In C it is not, and the transfer waits for its next wake
/// (DIVERGENCE.md, "Waits C puts off"). Woken by the application at no
/// other time, it is run no more often than its timers ask.
#[test]
fn a_silent_data_address_is_woken_at_its_own_connect_limit() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    // Held before the answer to EPSV, so that the data connection starts
    // half a second after the transfer.
    let control = Conversation::replies(&replies, false).greeting().held();
    control.allow(4);
    let clock = ManualClock::new().unwrap();
    let net = FakeNet::new(clock.clone())
        .with_peer(SocketAddr::from(([127, 0, 0, 1], PORT)), Net::Accepts)
        .with_peer(SocketAddr::from(([127, 0, 0, 1], DATA_PORT)), Net::Silent)
        .with_conversation(SocketAddr::from(([127, 0, 0, 1], PORT)), control.clone());
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let start = crate::time::Clock::now(&clock);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    clock.advance(std::time::Duration::from_millis(500));
    control.allow(LOGIN_AND_SETUP.len());
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    // One pass at each wake, as an application makes.
    let mut wakes = 0;
    let ended = loop {
        if let Some(e) = m.info_read() {
            break e;
        }
        wakes += 1;
        assert!(wakes < 10, "woken again and again: {}", text.text());
        clock.advance(m.timeout().expect("a wake"));
        m.perform(&mut NoEvents).unwrap();
    };
    let said = text.text();
    assert_eq!(ended.id, id);
    assert_eq!(ended.result, Err(ErrorKind::OperationTimedout), "{said}");
    let took = crate::time::Clock::now(&clock).since(start);
    assert_eq!(took, std::time::Duration::from_millis(2500), "{said}");
    // Armed as the transfer started, and once more as that fired.
    assert_eq!(
        said.matches("[CONNECTTIMEOUT] set for").count(),
        2,
        "{said}"
    );
    at_in(&said, "[TIMER] [CONNECTTIMEOUT] set for 500000us\n");
}

/// A passive data connection whose TLS is never made after the server
/// said it would move the data runs out of the connect limit, counted
/// from the data connection's start, as C's blocking connect does: a
/// failure, "connect timeout", not a wait for the transfer's whole time
/// (test 1792). A millisecond before the limit, it still waits.
#[test]
fn a_data_connection_s_stalled_handshake_runs_out_of_the_connect_limit() {
    // The connect limit first, then the transfer's, 2 s after the data
    // connection's start both.
    for (connect, total) in [(2000, 5000), (0, 3000)] {
        stalled_data_handshake(connect, total);
    }
}

fn stalled_data_handshake(connect: u64, total: u64) {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    // Held before the answer to EPSV, so that the data connection
    // starts a second after the transfer.
    let control = Conversation::replies(&replies, false).per_send().held();
    control.allow(7);
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    let (mut m, _, clock) = clocked(&[&control], &[&file]);
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (id, _, text) = added_tracing(&mut m, url, e, b"all", |o| {
        o.limits.connect = crate::time::TimeLimit::from_millis(connect);
        o.limits.total = crate::time::TimeLimit::from_millis(total);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    clock.advance(std::time::Duration::from_millis(1000));
    control.allow(replies.len());
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "the handshake waits");
    // Within the limit from the data connection's start, past it from
    // the transfer's.
    clock.advance(std::time::Duration::from_millis(1999));
    m.perform(&mut NoEvents).unwrap();
    assert!(m.info_read().is_none(), "within the limit");
    // The wait wakes the transfer as the limit runs out.
    assert_eq!(m.timeout(), Some(std::time::Duration::from_millis(1)));
    clock.advance(std::time::Duration::from_millis(1));
    m.perform(&mut NoEvents).unwrap();
    let ended = m.info_read().expect("out of time");
    assert_eq!(
        (ended.id, ended.result),
        (id, Err(ErrorKind::OperationTimedout)),
        "{}",
        text.text()
    );
    // Said as the wait C blocks in says it, not as the multi does.
    let said = text.text();
    assert!(!said.contains("Operation timed out"), "{said}");
    // Its setup's filters, there until all of it is connected, go as it is
    // closed (`close_secondarysocket`).
    said_in_order(
        &said,
        &[
            "connect timeout\n",
            "[FTP] [RETR] closing DATA connection\n",
            "[DNS-1] destroy\n",
            "[SETUP-1] destroy\n",
            "[HAPPY-EYEBALLS-1] destroy\n",
            "[TCP-1] destroy\n",
            "[TCP-1] cf_socket_close, fd=1001\n",
        ],
    );
}

/// A server that never finishes the login runs the setup out of its
/// connect limit: the login is FTP's filter's connect, its wait for an
/// answer under the limit, which runs out in the step before the multi
/// judges the connect limit after it (`Curl_pp_statemach`); the transfer
/// fails in CONNECTING, and the connection goes unmarked, closed as a
/// setup that failed
/// (`cf_ftp_connect`, `mstate_handle_timeout`).
#[test]
fn a_login_never_answered_runs_out_of_the_connect_limit() {
    // The greeting comes, the answer to USER does not.
    let replies: [&[u8]; 2] = [b"220 hi\r\n", b"331 password?\r\n"];
    let control = Conversation::replies(&replies, false).greeting().held();
    control.allow(1);
    let (mut m, _, clock) = clocked(&[&control], &[]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,ftp", |o| {
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "the answer to USER is awaited");
    clock.advance(std::time::Duration::from_millis(2000));
    m.perform(&mut NoEvents).unwrap();
    let ended = m.info_read().expect("out of time");
    let said = text.text();
    assert_eq!(
        (ended.id, ended.result),
        (id, Err(ErrorKind::OperationTimedout)),
        "{said}"
    );
    assert!(said.contains("server response timeout"), "{said}");
    assert!(said.contains("[FTP] [WAIT220] -> [USER]"), "{said}");
    assert!(!said.contains("[PROTOCONNECT]"), "{said}");
    // Its protocol's end is said in the state the login was in.
    assert!(
        said.contains("[FTP] FTP ended with bad error code\n[FTP] [USER] done, result=28\n"),
        "{said}"
    );
    assert!(
        said.contains(
            "[FAILED] multi_done, terminating conn #0 to 127.0.0.1:8021, forbid=0, close=1,"
        ),
        "{said}"
    );
}

/// A login the server hangs up on fails the connect, and its connection
/// is ended unmarked, `close=0`, as C's is: its pingpong's read of the
/// end marks nothing ("response reading failed"), and no DONE runs to
/// judge the exchange (`cf_ftp_connect`). Measured against the C build.
#[test]
fn a_login_the_server_hangs_up_on_ends_its_connection_unmarked() {
    let replies: [&[u8]; 1] = [b"220 hi\r\n"];
    let control = Conversation::replies(&replies, true).greeting();
    let (mut m, _, _clock) = clocked(&[&control], &[]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,ftp", |_| {});
    let mut ended = None;
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
        if let Some(msg) = m.info_read() {
            ended = Some((msg.id, msg.result));
            break;
        }
    }
    let said = text.text();
    assert_eq!(ended, Some((id, Err(ErrorKind::RecvError))), "{said}");
    assert!(said.contains("response reading failed"), "{said}");
    assert!(
        said.contains(
            "[FAILED] multi_done, terminating conn #0 to 127.0.0.1:8021, forbid=0, close=1,"
        ),
        "{said}"
    );
}

/// A login whose answer is late wakes the transfer as the server's time to
/// answer runs out, sooner than the connect limit, and fails it there, as
/// C's FTP filter's connect runs the pingpong's state machine, which sets
/// that timer and fails past it (`Curl_pp_statemach`'s
/// `EXPIRE_SERVER_RESPONSE`, "server response timeout").
#[test]
fn a_login_answered_late_wakes_and_fails_as_the_server_s_time_runs_out() {
    let replies: [&[u8]; 2] = [b"220 hi\r\n", b"331 password?\r\n"];
    let control = Conversation::replies(&replies, false).greeting().held();
    control.allow(1);
    let (mut m, _, clock) = clocked(&[&control], &[]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,ftp", |o| {
        o.limits.connect = crate::time::TimeLimit::from_millis(10_000);
        o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(1000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "the answer to USER is awaited");
    assert_eq!(
        m.timeout(),
        Some(std::time::Duration::from_millis(1000)),
        "{}",
        text.text()
    );
    clock.advance(std::time::Duration::from_millis(1000));
    m.perform(&mut NoEvents).unwrap();
    let ended = m.info_read().expect("out of time");
    let said = text.text();
    assert_eq!(
        (ended.id, ended.result),
        (id, Err(ErrorKind::OperationTimedout)),
        "{said}"
    );
    assert!(said.contains("server response timeout"), "{said}");
}

/// The connect limit counts from the data connection's start while the
/// transfer waits for the server to say it moves the data, its data
/// connection's TLS not made: the step that comes back past it finds the
/// server's time to answer, that limit in it, run out before it reads the
/// server's word (`Curl_pp_state_timeleft_ms` with `connect_start_ms`),
/// within a total limit not run out. The C build says "server response
/// timeout" so for test 1792 with its 150 delayed past the limit.
#[test]
fn the_connect_limit_counts_while_the_data_connection_is_unmade() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    // The 150 is held back.
    let control = Conversation::replies(&replies, false).per_send().held();
    control.allow(replies.len() - 1);
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    // Its TLS is not answered.
    let file = Conversation::replies(&file, true).per_send().held();
    let (mut m, _, clock) = clocked(&[&control], &[&file]);
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, _, text) = added_with(&mut m, url, Some(with_tls()), |o| {
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
        o.limits.total = crate::time::TimeLimit::from_millis(5000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "the 150 is awaited");
    clock.advance(std::time::Duration::from_millis(2000));
    control.allow(replies.len());
    for _ in 0..4 {
        m.perform(&mut NoEvents).unwrap();
    }
    let ended = m.info_read().expect("out of time");
    assert_eq!(
        (ended.id, ended.result),
        (id, Err(ErrorKind::OperationTimedout)),
        "{}",
        text.text()
    );
    // Before the 150 is read: at the connect limit, the total's still
    // to run.
    let said = text.text();
    assert!(said.contains("server response timeout"), "{said}");
    assert!(!said.contains("Getting file with size: 5"), "{said}");
    assert!(!said.contains("Operation timed out"), "{said}");
}

/// While a passive data connection's TLS is made after the server said
/// it would move the data, the transfer waits on the data connection
/// alone, as C's blocking connect polls it alone
/// (`ftp_initiate_transfer`): input the control connection's TLS holds
/// unread, here the rest of a long answer read ahead, does not make it
/// run again at every pass.
#[test]
fn a_data_connection_s_handshake_waits_on_it_alone() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    // More than a read of the control connection (`READ_SIZE`) after the
    // 150, so that some stays in its TLS once the 150 is read.
    let mut ahead = b"150 here\r\n".to_vec();
    for _ in 0..40 {
        ahead.extend_from_slice(b"226-the transfer's end, read ahead\r\n");
    }
    ahead.extend_from_slice(b"226 done\r\n");
    let replies = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"213 5\r\n"),
        tls(&ahead),
    ];
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    let mut m = serving(&[&control], &[&file]);
    let e = {
        let mut e = Easy::new();
        e.set_libraries(with_tls());
        e
    };
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, body, text) = added_tracing(&mut m, url, e, b"multi,ftp", |_| {});
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
        // Each pass's pollset traced, as `curl_multi_fdset` traces it.
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
    }
    assert_eq!(fake::read_client(&file.received()).unwrap(), fake::HELLO);
    assert!(m.info_read().is_none(), "the handshake waits");
    let said = text.text();
    let initiated = said
        .find("[FTP] ftp_initiate_transfer()\n")
        .unwrap_or_else(|| panic!("{said}"));
    let since = &said[initiated..];
    assert!(!since.contains("mark as dirty"), "{since}");
    let pollsets: Vec<&str> = since
        .lines()
        .filter(|l| l.contains("[DOING_MORE] pollset["))
        .collect();
    assert!(!pollsets.is_empty(), "{since}");
    assert!(
        pollsets.iter().all(|l| l.matches("fd=").count() == 1),
        "{pollsets:#?}"
    );
    file.allow(2);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// A protected data connection resumes its control connection's latest
/// session, not one the cache holds, as servers that insist the data's
/// session is the control connection's need (`Curl_ssl_get_cf_session`).
#[test]
fn a_protected_data_connection_resumes_its_control_connection_s_session() {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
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
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send();
    let mut m = serving(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let (id, body, text) = added_tracing(&mut m, url, e, b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let log = backend.log();
    assert_eq!(log.handshakes, 2, "{}", text.text());
    assert_eq!((log.resumed, log.resumed_given), (1, 1), "{}", text.text());
    // Its shutdown says what its socket does under its TLS.
    said_in_order(
        &text.text(),
        &[
            "shutdown start on secondary connection\n",
            "[TCP-1] send(len=",
            "[TCP-1] cf_socket_shutdown, fd=",
        ],
    );
    // Its TLS is the second chain's, named so, the chain up as it is made.
    said_in_order(
        &text.text(),
        &[
            "[SETUP-1] added SSL filter for origin\n",
            "connect [CHAIN-1][!DNS][!SETUP][!SSL][HAPPY-EYEBALLS][TCP]<fd=1001>\n",
            "[DNS-1] Curl_conn_connect(block=0) -> 0, done=1\n",
            "Established 2nd connection to 127.0.0.1",
            "connected [CHAIN-1][DNS][SETUP][SSL][HAPPY-EYEBALLS][TCP]<fd=1001>\n",
            "reduced to [CHAIN-1][SSL][TCP]<fd=1001>\n",
        ],
    );
}

/// A protected data connection whose goodbye waits once its peer has
/// ended is not read again: the goodbye is moved on until done, each read
/// of FTP's filter meanwhile answering AGAIN, and the connection is
/// closed only then (`cf_ftp_recv`), as a TLS library that fails a read
/// past the end (mbedTLS) needs.
#[test]
fn a_data_connection_whose_goodbye_waits_is_not_read_again() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
        tls(b"200 binary\r\n"),
        // No size: the file is read to its end.
        tls(b"502 no SIZE\r\n"),
        tls(b"150 here\r\n226 done\r\n"),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&control, false).per_send();
    // The peer ends the file without a goodbye; ours, its third send
    // after the handshake's two, waits once.
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true)
        .per_send()
        .stalling_sends_after(2, 1);
    let mut m = serving(&[&control], &[&file]);
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (id, body, text) = added_tracing(&mut m, url, e, b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    said_in_order(
        &text.text(),
        &[
            "shutdown start on secondary connection\n",
            "shut down not done yet\n",
            "[FTP] recv(len=16384) -> 81, 0\n",
            "[SSL-1] shut down successfully\n",
            "[TCP-1] destroy\n",
            "[FTP] recv(len=16384) -> 0, 0\n",
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
        ],
    );
}

/// A protected control connection kept after its transfer says its TLS
/// goodbye as the multi closes it, and no protocol handler's shutdown is
/// said: C's FTP has none (`Curl_protocol_ftp`'s `disconnect`), and its
/// FTP filter's shutdown, which fails on the multi's own handle there
/// (`ftp_pp_statemachine`'s `CURLE_FAILED_INIT`), closes it without that
/// goodbye (DIVERGENCE.md).
#[test]
fn a_protected_control_connection_says_its_goodbye_as_the_multi_closes() {
    use crate::tls::fake::{self, CLOSE, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
        CLOSE.to_vec(),
    ];
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send();
    let mut m = serving(&[&control], &[&file]);
    // What the multi's own handle says as it closes the connection.
    #[derive(Clone, Default)]
    struct Internal(Arc<curl_alloc::Lock<Vec<u8>>>);
    impl crate::handler::TextSink for Internal {
        fn write(&self, text: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(text);
        }
    }
    let internal = Internal::default();
    let components = crate::components::Components::new().unwrap();
    components.set(
        crate::components::Component::Multi,
        crate::components::Level::Info,
    );
    m.trace_internally_to(
        components,
        crate::handler::Handler::text(internal.clone()).unwrap(),
    );
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, body, text) = added_tracing(&mut m, url, e, b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    assert!(!control.received().ends_with(CLOSE), "kept open");
    drop(m);
    let said = String::from_utf8_lossy(&internal.0.lock().unwrap()).into_owned();
    assert!(control.received().ends_with(CLOSE), "{said}");
    assert!(said.contains("shutdown start on connection"), "{said}");
    assert!(!said.contains("shutdown protocol handler"), "{said}");
}

/// An upload's end, sent through FTP's filter, shuts the data connection
/// down and closes it in the send that carried it, the bytes said sent
/// only then (`cf_ftp_send`); an empty upload's end goes through the
/// filter all the same (`xfer_send` of no bytes), and on to the data
/// connection's socket as a send of none before the shutdown. DONE finds
/// no data connection left to close either way, as C's build traces it:
/// pytest's test_30_05 with an empty file says "[TCP-1] send(len=0) ->
/// 0, 0", then "shutdown start on secondary connection".
#[test]
fn an_upload_s_end_shuts_its_data_connection_down_and_closes_it() {
    let run = |body: &'static [u8]| {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"150 go on\r\n226 stored\r\n",
        ]);
        let file = Conversation::replies(&[], false).greeting();
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
            o.method = crate::options::Method::Upload;
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(body.to_vec()).unwrap(),
            );
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        assert_eq!(file.received(), body, "{said}");
        assert!(!said.contains("closing DATA connection"), "{said}");
        said
    };
    let said = run(b"up");
    said_in_order(
        &said,
        &[
            "[MULTI] [DID] -> [PERFORMING], err=0\n",
            "[TCP-1] send(len=2) -> 0, 2\n",
            "shutdown start on secondary connection\n",
            "[TCP-1] shut down successfully\n",
            "[TCP-1] destroy\n",
            "[TCP-1] cf_socket_close, fd=1001\n",
            "[FTP] send(len=2, eos=1) -> 0, 2\n",
            "upload completely sent off: 2 bytes\n",
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
        ],
    );
    let said = run(b"");
    said_in_order(
        &said,
        &[
            "[MULTI] [DID] -> [PERFORMING], err=0\n",
            "[TCP-1] send(len=0) -> 0, 0\n",
            "shutdown start on secondary connection\n",
            "[TCP-1] shut down successfully\n",
            "[TCP-1] destroy\n",
            "[FTP] send(len=0, eos=1) -> 0, 0\n",
            "Request completely sent off\n",
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
        ],
    );
}

/// An upload's body is read at most once a pass, as C's
/// `Curl_req_send_more` reads once before it flushes: the end a read
/// gives after the last bytes went is read in the next pass, which sends
/// it. The C build traces runtests 541's upload so: the 49 bytes sent,
/// the multi's wait, then "client_read(len=65536) -> 0, nread=0, eos=1"
/// and the data connection's send of none.
#[test]
fn an_upload_s_end_after_its_bytes_is_read_in_the_next_pass() {
    use crate::handler::{Read, ReadHandler};
    /// Gives `up`, then the end in a read of its own.
    struct Up(crate::test_cell::Cell<bool>);
    impl ReadHandler for Up {
        fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
            if self.0.get() {
                return Read::Eof;
            }
            self.0.set(true);
            buf[..2].copy_from_slice(b"up");
            Read::Data(std::num::NonZeroUsize::new(2).unwrap())
        }
    }
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"150 go on\r\n226 stored\r\n",
    ]);
    let file = Conversation::replies(&[], false).greeting();
    let mut m = serving(&[&control], &[&file]);
    let (_, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Read {
            handler: Handler::read(Up(crate::test_cell::Cell::new(false))).unwrap(),
            rewind: None,
            size: None,
        };
    });
    let (mut sent_in, mut end_in) = (None, None);
    for pass in 0..100 {
        m.perform(&mut NoEvents).unwrap();
        let said = text.text();
        if sent_in.is_none() && said.contains("[FTP] send(len=2, eos=0) -> 0, 2\n") {
            sent_in = Some(pass);
        }
        if said.contains("client_read(len=65536) -> 0, nread=0, eos=1\n") {
            end_in = Some(pass);
            break;
        }
    }
    let said = text.text();
    assert!(sent_in.is_some(), "{said}");
    assert_eq!(end_in, sent_in.map(|p| p + 1), "{said}");
    assert_eq!(file.received(), b"up", "{said}");
}

/// The `PERFORMING` pollsets `text` traced.
fn performing_pollsets(text: &Text) -> Vec<String> {
    text.text()
        .lines()
        .filter(|l| l.contains("[MULTI] [PERFORMING] pollset["))
        .map(str::to_owned)
        .collect()
}

/// While the data moves, the data connection alone is waited for: C's
/// FTP filter gives the transfer's wants to its socket and takes the
/// control connection's out (`cf_ftp_adjust_pollset`). Nothing reads
/// that one then, and a server that writes on it, as this one has with
/// its last answer, would have each wait end at once.
#[test]
fn an_upload_waits_for_its_data_connection_alone() {
    use crate::handler::{Read, ReadHandler};
    /// Gives `up`, then the end in a read of its own.
    struct Up(crate::test_cell::Cell<bool>);
    impl ReadHandler for Up {
        fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
            if self.0.get() {
                return Read::Eof;
            }
            self.0.set(true);
            buf[..2].copy_from_slice(b"up");
            Read::Data(std::num::NonZeroUsize::new(2).unwrap())
        }
    }
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"150 go on\r\n226 stored\r\n",
    ]);
    let file = Conversation::replies(&[], false).greeting();
    let mut m = serving(&[&control], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Read {
            handler: Handler::read(Up(crate::test_cell::Cell::new(false))).unwrap(),
            rewind: None,
            size: None,
        };
    });
    for _ in 0..100 {
        m.perform(&mut NoEvents).unwrap();
        // Each pass's pollset traced, as `curl_multi_fdset` traces it.
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
        if !performing_pollsets(&text).is_empty() {
            break;
        }
    }
    let waits = performing_pollsets(&text);
    assert!(!waits.is_empty(), "{}", text.text());
    assert!(
        waits.iter().all(|l| l.contains("pollset[fd=1001 OUT]")),
        "{waits:#?}"
    );
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(file.received(), b"up");
}

/// A download waits for its data connection alone, as C's FTP filter has
/// it (`cf_ftp_adjust_pollset`).
#[test]
fn a_download_waits_for_its_data_connection_alone() {
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    // Its bytes held back until allowed.
    let file = Conversation::replies(&[b"hello"], true).greeting().held();
    let mut m = serving(&[&control], &[&file]);
    let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"multi", |_| {});
    for _ in 0..100 {
        m.perform(&mut NoEvents).unwrap();
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
        if !performing_pollsets(&text).is_empty() {
            break;
        }
    }
    let waits = performing_pollsets(&text);
    assert!(!waits.is_empty(), "{}", text.text());
    assert!(
        waits.iter().all(|l| l.contains("pollset[fd=1001 IN]")),
        "{waits:#?}"
    );
    file.allow(1);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// A paused upload wants nothing of its connections, so FTP's filter is
/// not asked and the control connection is not polled either: C's chain
/// is asked only when the pollset already has a socket
/// (`Curl_cfchain_adjust_pollset`).
#[test]
fn a_paused_upload_polls_neither_of_its_connections() {
    use crate::handler::{Read, ReadHandler};
    /// Pauses at once.
    struct Paused;
    impl ReadHandler for Paused {
        fn read(&self, _: &mut TransferCx<'_>, _: &mut [u8]) -> Read {
            Read::Pause
        }
    }
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"150 go on\r\n226 stored\r\n",
    ]);
    let file = Conversation::replies(&[], false).greeting();
    let mut m = serving(&[&control], &[&file]);
    let (_, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Read {
            handler: Handler::read(Paused).unwrap(),
            rewind: None,
            size: None,
        };
    });
    for _ in 0..100 {
        m.perform(&mut NoEvents).unwrap();
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
        if !performing_pollsets(&text).is_empty() {
            break;
        }
    }
    let waits = performing_pollsets(&text);
    assert!(!waits.is_empty(), "{}", text.text());
    assert!(
        waits
            .iter()
            .all(|l| l.contains("pollset[], timeouts=") && l.contains("paused 1/0 (r/w)")),
        "{waits:#?}"
    );
}

/// An upload that sent no bytes says so as C's `req_set_upload_done`
/// does: "Request completely sent off" for a body known to be empty,
/// "We are completely uploaded and fine" for one whose size was not
/// known (`Curl_creader_total_length` of -1). The C build says the
/// latter in runtests 541's second upload, from a read callback that
/// ends at once, and pytest's test_31_10 and test_32_10 uploading an
/// empty standard input; the former in test_30_05's empty file.
#[test]
fn an_upload_that_sent_nothing_says_so_by_its_size() {
    for (size, said) in [
        (Some(0), "Request completely sent off\n"),
        (None, "We are completely uploaded and fine\n"),
    ] {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"150 go on\r\n226 stored\r\n",
        ]);
        let file = Conversation::replies(&[], false).greeting();
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
            o.method = crate::options::Method::Upload;
            o.upload = crate::options::UploadSource::Read {
                handler: Handler::read(Empty).unwrap(),
                rewind: None,
                size,
            };
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let text = text.text();
        assert_eq!(result, Ok(()), "{text}");
        let other = [
            "Request completely sent off\n",
            "We are completely uploaded and fine\n",
        ]
        .into_iter()
        .find(|l| *l != said)
        .unwrap();
        assert!(text.contains(said), "{size:?}: {text}");
        assert!(!text.contains(other), "{size:?}: {text}");
    }
}

/// A data connection's send that would block, or fails, goes back
/// through FTP's filter untraced: C's `cf_ftp_send` returns its next
/// filter's error before its trace, and only a send that went is said.
#[test]
fn an_upload_s_blocked_or_failed_send_is_not_said_by_ftp_s_filter() {
    use crate::conn::io::ScriptedSend;
    let run = |script: &[ScriptedSend]| {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"150 go on\r\n226 stored\r\n",
        ]);
        let file = Conversation::replies(&[], false)
            .greeting()
            .scripted_sends(script);
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
            o.method = crate::options::Method::Upload;
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(b"up".to_vec()).unwrap(),
            );
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, text.text())
    };
    let (result, said) = run(&[ScriptedSend::Takes(0)]);
    assert_eq!(result, Ok(()), "{said}");
    said_in_order(
        &said,
        &[
            "[TCP-1] send(len=2) -> 81, 0\n",
            "[TCP-1] send(len=2) -> 0, 2\n",
            "[FTP] send(len=2, eos=1) -> 0, 2\n",
        ],
    );
    assert_eq!(said.matches("[FTP] send(").count(), 1, "{said}");
    let (result, said) = run(&[ScriptedSend::Fails]);
    assert_eq!(result, Err(ErrorKind::SendError), "{said}");
    // The positive control: the upload reached the data connection.
    assert!(
        said.contains("[MULTI] [DID] -> [PERFORMING], err=0\n"),
        "{said}"
    );
    assert!(!said.contains("[FTP] send("), "{said}");
}

/// A protected download whose data connection's goodbye cannot be sent
/// fails with that send, in the read that met the file's end, as C's FTP
/// filter returns its data connection's shutdown failure from that read
/// (`cf_ftp_recv`'s `data_shutdown`).
#[test]
fn a_download_s_failed_goodbye_fails_it() {
    use crate::conn::io::ScriptedSend;
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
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
    // The handshake's sends go; the goodbye's fails, as on a connection
    // the peer closed.
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true)
        .per_send()
        .scripted_sends(&[
            ScriptedSend::Takes(fake::RECORD),
            ScriptedSend::Takes(fake::RECORD),
            ScriptedSend::Fails,
        ]);
    let mut m = serving(&[&control], &[&file]);
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (id, body, text) = added_tracing(&mut m, url, e, b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(file.script_left(), 0, "{said}");
    assert_eq!(result, Err(ErrorKind::SendError), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    said_in_order(
        &said,
        &[
            "[FTP] recv(len=",
            "shutdown start on secondary connection\n",
            "[SSL-1] shut down failed with 55\n",
            "[FTP] recv(len=",
        ],
    );
    assert!(said.contains(") -> 55, 0\n"), "{said}");
}

/// A protected upload's data connection whose peer never answers its
/// goodbye gives up on it once a shutdown's time is out, woken by the
/// transfer's `SHUTDOWN` timer, and the upload ends as the server says
/// it went (`Curl_cshutdn_cfchain_try_once`, `cf_ftp_data_send`; checked
/// against the C build with a server that keeps the connection open).
#[test]
fn an_upload_s_goodbye_never_answered_ends_once_its_time_is_out() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"150 go on\r\n226 stored\r\n"),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&control, false).per_send();
    // The peer finishes its handshake, then says nothing and stays open.
    let file = [WELCOME.to_vec()];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, false).per_send();
    let (mut m, _, clock) = clocked(&[&control], &[&file]);
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (id, _, text) = added_tracing(&mut m, url, e, b"all", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"up".to_vec()).unwrap(),
        );
    });
    let start = crate::time::Clock::now(&clock);
    let result = crate::multi::drive_within(&mut m, id, 20, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    let took = crate::time::Clock::now(&clock).since(start);
    assert!(took >= std::time::Duration::from_secs(2), "{took:?} {said}");
    said_in_order(
        &said,
        &[
            "shutdown start on secondary connection\n",
            "[SSL-1] shut down not done yet\n",
            "[FTP] send(len=2, eos=1) -> 81, 0\n",
            "[TIMER] [SHUTDOWN] set for 2000000us\n",
            // What its goodbye waits for, as the multi waits on it.
            "[SSL-1] adjust_pollset, POLLIN fd=1001\n",
            // A second's poll later, set again for what is left.
            "[TIMER] [SHUTDOWN] set for 1000000us\n",
            "shutdown timeout\n",
            "[TCP-1] destroy\n",
            "[FTP] send(len=2, eos=1) -> 0, 2\n",
            "upload completely sent off: 2 bytes\n",
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
            "[WRITE] download_write header(type=2, blen=12) -> 0\n",
            "[FTP] [STOP] done, result=0\n",
        ],
    );
    assert!(!said.contains("Broken server"), "{said}");
}

/// An upload's data connection, its goodbye reading what the peer sent
/// before, held inside the library, reads on at once: the socket has
/// nothing more to wake it, and it is over well within its time.
#[test]
fn an_upload_s_goodbye_reads_on_what_its_library_holds() {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"150 go on\r\n226 stored\r\n"),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&control, false).per_send();
    let file = Conversation::replies(&[WELCOME], false).per_send();
    let (mut m, _, clock) = clocked(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::holding(3).unwrap()));
    let mut e = Easy::new();
    e.set_libraries(
        SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap(),
    );
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, _, text) = added_tracing(&mut m, url, e, b"all", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"up".to_vec()).unwrap(),
        );
    });
    let start = crate::time::Clock::now(&clock);
    let result = crate::multi::drive_within(&mut m, id, 20, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    let took = crate::time::Clock::now(&clock).since(start);
    assert!(took < std::time::Duration::from_secs(1), "{took:?} {said}");
    assert_eq!(said.matches("[SSL-1] shut down not done yet\n").count(), 3);
    assert!(!said.contains("shutdown timeout"), "{said}");
}

/// An upload whose reader gives its end in a read of its own sends that
/// end alone through FTP's filter, which answers AGAIN until the data
/// connection's shutdown is done (`cf_ftp_send`), and the upload is sent
/// only then, as C's `req_flush` waits for `eos_sent`.
#[test]
fn an_upload_s_end_read_alone_waits_for_its_data_connection_s_shutdown() {
    use crate::handler::{Read, ReadHandler};
    use crate::tls::fake::{self, WELCOME};
    /// Gives `up`, then the end in a read of its own.
    struct Up(crate::test_cell::Cell<bool>);
    impl ReadHandler for Up {
        fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
            if self.0.get() {
                return Read::Eof;
            }
            self.0.set(true);
            buf[..2].copy_from_slice(b"up");
            Read::Data(std::num::NonZeroUsize::new(2).unwrap())
        }
    }
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"150 go on\r\n226 stored\r\n"),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&control, false).per_send();
    // The peer finishes its handshake, then says nothing and stays open.
    let file = [WELCOME.to_vec()];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, false).per_send();
    let (mut m, _, clock) = clocked(&[&control], &[&file]);
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (id, _, text) = added_tracing(&mut m, url, e, b"all", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Read {
            handler: Handler::read(Up(crate::test_cell::Cell::new(false))).unwrap(),
            rewind: None,
            size: None,
        };
    });
    let start = crate::time::Clock::now(&clock);
    let result = crate::multi::drive_within(&mut m, id, 20, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    let took = crate::time::Clock::now(&clock).since(start);
    assert!(took >= std::time::Duration::from_secs(2), "{took:?} {said}");
    said_in_order(
        &said,
        &[
            "[FTP] send(len=2, eos=0) -> 0, 2\n",
            "shutdown start on secondary connection\n",
            "[FTP] send(len=0, eos=1) -> 81, 0\n",
            "shutdown timeout\n",
            "[TCP-1] destroy\n",
            "[FTP] send(len=0, eos=1) -> 0, 0\n",
            "upload completely sent off: 2 bytes\n",
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
        ],
    );
    // The debug build says the transfer's sends too (`Curl_xfer_send`).
    if cfg!(feature = "debug-hooks") {
        said_in_order(
            &said,
            &[
                "[FTP] send(len=0, eos=1) -> 81, 0\n",
                "Curl_xfer_send(len=0, eos=1) -> 81, 0\n",
                "[FTP] send(len=0, eos=1) -> 0, 0\n",
                "Curl_xfer_send(len=0, eos=1) -> 0, 0\n",
            ],
        );
    }
}

/// The lines of a trace that say how the data connection's chain is set
/// up, each call of its connect and what it reached, as C's build says
/// them, without the transfer's ids.
fn data_setup_said(said: &str) -> Vec<String> {
    const SAYS: [&str; 8] = [
        "[SETUP-1] connect [CHAIN-1]",
        "[DNS-1] Curl_conn_connect",
        "[SETUP-1] added SSL filter",
        "connected [CHAIN-1]",
        "reduced to [CHAIN-1]",
        "failed to connect",
        "[DNS-1] connected filter",
        "Established 2nd",
    ];
    said.lines()
        .filter(|l| SAYS.iter().any(|n| l.contains(n)))
        .map(|l| l.strip_prefix("[0-0] ").unwrap_or(l).to_string())
        .collect()
}

/// A protected data connection whose handshake takes more than one call
/// says each call as C's build does: the chain as the call enters the
/// setup, once, then the call's end (checked against the C build's trace
/// of a download from a server whose data connection is over TLS).
#[test]
fn a_protected_data_connection_says_each_call_of_its_handshake() {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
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
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    let mut m = serving(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let (id, body, text) = added_tracing(&mut m, url, e, b"all", |_| {});
    for _ in 0..30 {
        m.perform(&mut NoEvents).unwrap();
    }
    file.allow(2);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let lines = data_setup_said(&said);
    let tls_chain = "[SETUP-1] connect [CHAIN-1][!DNS][!SETUP][!SSL][HAPPY-EYEBALLS][TCP]<fd=1001>";
    let waits = "[DNS-1] Curl_conn_connect(block=0) -> 0, done=0";
    // Dialed, then its TLS added as the call that connected it ends.
    assert_eq!(
        lines[..7],
        [
            "[SETUP-1] connect [CHAIN-1][!DNS][!SETUP]",
            "[SETUP-1] connect [CHAIN-1][!DNS][!SETUP][!HAPPY-EYEBALLS]",
            waits,
            "[SETUP-1] connect [CHAIN-1][!DNS][!SETUP][!HAPPY-EYEBALLS]",
            "[SETUP-1] added SSL filter for origin",
            tls_chain,
            waits,
        ],
        "{said}"
    );
    // Each call while the handshake waits says the chain it enters, once.
    let (middle, end) = lines[7..].split_at(lines.len() - 7 - 6);
    assert!(middle.len() >= 4, "{said}");
    for pair in middle.chunks(2) {
        assert_eq!(pair, [tls_chain, waits], "{said}");
    }
    assert_eq!(
        end[..3],
        [
            tls_chain,
            "[DNS-1] connected filter chain below",
            "[DNS-1] Curl_conn_connect(block=0) -> 0, done=1"
        ],
        "{said}"
    );
    assert!(
        end[3].starts_with("Established 2nd connection to 127.0.0.1"),
        "{said}"
    );
    assert_eq!(
        end[4..],
        [
            "[MULTI] [DOING_MORE] connected [CHAIN-1][DNS][SETUP][SSL][HAPPY-EYEBALLS][TCP]<fd=1001>",
            "[MULTI] [DOING_MORE] reduced to [CHAIN-1][SSL][TCP]<fd=1001>",
        ],
        "{said}"
    );
}

/// The data connection's name, resolved through `--connect-to` before its
/// race starts, is said as the transfer's own, its addresses reported as
/// C's DNS filter reports them (`cf_dns_report`): checked against C's
/// build over c-ares, whose download says `Host late.test:PORT was
/// resolved.` and the addresses for its data connection.
#[test]
fn a_data_connection_s_resolved_name_is_reported() {
    let replies: Vec<&[u8]> = LOGIN_AND_SETUP
        .iter()
        .copied()
        .chain([&b"150 here\r\n226 done\r\n"[..]])
        .collect();
    let control = Conversation::replies(&replies, false).greeting();
    let file = data(b"hello");
    let (mut m, _, _) = clocked_with(&[&control], &[&file], |net| {
        net.with_name("late.test", &[[127, 0, 0, 1].into()])
    });
    let to = format!("::late.test:{PORT}");
    let (id, body, text) = added_tracing(
        &mut m,
        "ftp://ftp.example:PORT/f",
        Easy::new(),
        b"multi",
        |o| {
            o.connect_to.set([to.as_bytes()]).unwrap();
        },
    );
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let epsv = at_in(&said, "Connecting to 127.0.0.1 port 8022");
    let after = &said[epsv..];
    let host = at_in(after, "Host late.test:8022 was resolved.\n");
    assert!(
        after[host..]
            .starts_with("Host late.test:8022 was resolved.\nIPv6: (none)\nIPv4: 127.0.0.1\n"),
        "{said}"
    );
}

/// The data connection's name, still resolving as its TCP connects, is
/// kept until all of its chain connects, its TLS too, and what comes of it
/// meanwhile is taken and said, as C's DNS filter above the data
/// connection's TLS keeps it (`cf_dns_connect`'s `Curl_resolv_destroy`).
/// Checked against C's build over c-ares and the threaded resolver, with
/// `--connect-to` naming a host whose AAAA answers during the data
/// connection's TLS handshake.
#[test]
fn a_data_connection_s_late_resolve_lasts_through_its_tls() {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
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
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    let late = crate::conn::io::Late::new();
    let addrs = [[127, 0, 0, 1].into(), std::net::Ipv6Addr::LOCALHOST.into()];
    let (mut m, _, clock) = clocked_with(&[&control], &[&file], |net| {
        net.with_late_name("late.test", &addrs, &late)
            .with_v4_first()
    });
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let mut e = Easy::new();
    e.set_libraries(libraries);
    let to = format!("::late.test:{PORT}");
    let url = "ftps://ftp.example:PORT/f";
    let (id, body, text) = added_tracing(&mut m, url, e, b"all", |o| {
        o.connect_to.set([to.as_bytes()]).unwrap();
    });
    let run = |m: &mut Multi| {
        for _ in 0..300 {
            m.perform(&mut NoEvents).unwrap();
            clock.advance(std::time::Duration::from_millis(1));
        }
    };
    run(&mut m);
    let said = text.text();
    let data_tls = at_in(&said, "[SETUP-1] added SSL filter for origin");
    assert!(
        !said[data_tls..].contains("Host late.test:8022 was resolved."),
        "its AAAA still to come: {said}"
    );
    late.release();
    run(&mut m);
    file.allow(2);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let lines: Vec<&str> = said[data_tls..]
        .lines()
        .map(|l| l.strip_prefix("[0-0] ").unwrap_or(l))
        .collect();
    let line = |want: &str| {
        lines
            .iter()
            .position(|l| *l == want)
            .unwrap_or_else(|| panic!("{want:?} in {said}"))
    };
    let resolved = line("Host late.test:8022 was resolved.");
    assert_eq!(
        lines[resolved + 1..resolved + 3],
        ["IPv6: ::1", "IPv4: 127.0.0.1"],
        "{said}"
    );
    let connected = line("[DNS-1] connected filter chain below");
    assert!(resolved < connected, "{said}");
    assert!(lines[connected + 1].ends_with("] destroy async"), "{said}");
}

/// An FTPS download whose control connection is cleared by `CCC` as
/// `ccc` says, the server answering with `after_ccc` and then, in clear,
/// the rest of the login: the result, what the server was sent as it
/// reads it, the trace, and how long the transfer took.
fn cleared(
    ccc: Ccc,
    after_ccc: &[u8],
) -> (Result<(), ErrorKind>, Vec<u8>, String, std::time::Duration) {
    cleared_with(ccc, after_ccc, |_| {})
}

/// The same, the transfer's options set as `set` says too.
fn cleared_with(
    ccc: Ccc,
    after_ccc: &[u8],
    set: impl FnOnce(&mut Options),
) -> (Result<(), ErrorKind>, Vec<u8>, String, std::time::Duration) {
    let backend = crate::tls::fake::FakeTls::ticketing().unwrap();
    cleared_by(backend, ccc, after_ccc, set)
}

/// The same, over the TLS library `backend`.
fn cleared_by(
    backend: crate::tls::fake::FakeTls,
    ccc: Ccc,
    after_ccc: &[u8],
    set: impl FnOnce(&mut Options),
) -> (Result<(), ErrorKind>, Vec<u8>, String, std::time::Duration) {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        after_ccc.to_vec(),
        b"257 \"/\" is it\r\n".to_vec(),
        b"229 Entering Extended Passive Mode (|||8022|)\r\n".to_vec(),
        b"200 binary\r\n".to_vec(),
        b"213 5\r\n".to_vec(),
        b"150 here\r\n226 done\r\n".to_vec(),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    // Active `CCC`'s close_notify is answered by none of the replies.
    let control = Conversation::replies(&control, false)
        .per_send()
        .unanswered(fake::CLOSE);
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send();
    let (mut m, _, clock) = clocked(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(backend));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, body, text) = added_with(&mut m, url, Some(libraries), |o| {
        o.line.make_mut().unwrap().ftp.ssl_ccc = ccc;
        set(o);
    });
    let start = crate::time::Clock::now(&clock);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let took = crate::time::Clock::now(&clock).since(start);
    if result.is_ok() {
        assert_eq!(*body.0.lock().unwrap(), b"hello", "{}", text.text());
        // The data connection had no session of the control's to resume:
        // its TLS was gone.
        assert_eq!(backend.log().resumed_given, 0, "{}", text.text());
    }
    drop(m);
    let sent = fake::read_client(&control.received()).unwrap();
    (result, sent, text.text(), took)
}

/// The commands after `CCC`, whatever came before it.
fn after_ccc(sent: &[u8]) -> String {
    let at = sent
        .windows(5)
        .position(|w| w == b"CCC\r\n")
        .expect("CCC sent");
    String::from_utf8_lossy(&sent[at..]).into_owned()
}

/// While the server holds back its close_notify, the wait for it after
/// `CCC`, which C makes blocking (`Curl_ssl_cfilter_remove`), leaves the
/// multi's other transfers moving; once it comes the login goes on in
/// clear.
#[test]
fn a_ccc_s_shutdown_stalls_no_other_transfer() {
    use crate::tls::fake::{self, CLOSE, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"200 CCC\r\n"),
        CLOSE.to_vec(),
    ];
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let goodbye_held = replies.len() - 1;
    let first = Conversation::replies(&replies, false)
        .per_send()
        .volunteering(1)
        .held();
    first.allow(goodbye_held);
    let second = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"world");
    let mut m = serving(&[&first, &second], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let url = "ftps://127.0.0.1:PORT/f";
    let (_, _, text) = added_with(&mut m, url, Some(libraries), |o| {
        o.line.make_mut().unwrap().ftp.ssl_ccc = Ccc::Passive;
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    let sent = |first: &Conversation| {
        let plain = fake::read_client(&first.received()).unwrap();
        String::from_utf8_lossy(&plain).into_owned()
    };
    let said = text.text();
    assert!(sent(&first).ends_with("CCC\r\n"), "{said}");
    assert!(m.info_read().is_none(), "the goodbye is awaited: {said}");
    let (beside, body, _) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, beside, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()));
    assert_eq!(*body.0.lock().unwrap(), b"world");
    assert!(sent(&first).ends_with("CCC\r\n"), "the first still waits");
    first.allow(goodbye_held + 1);
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(sent(&first).ends_with("PWD\r\n"), "{}", text.text());
}

/// Passive `CCC` reads the server's close_notify and sends none: the
/// login goes on in clear
/// (`CURLFTPSSL_CCC_PASSIVE`, `Curl_ssl_cfilter_remove`).
#[test]
fn a_passive_ccc_hears_the_server_s_goodbye_and_says_none() {
    use crate::tls::fake::{self, CLOSE};
    let mut ccc = fake::records(b"200 CCC\r\n").unwrap();
    ccc.extend_from_slice(CLOSE);
    let (result, sent, said, _) = cleared(Ccc::Passive, &ccc);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(
        after_ccc(&sent),
        "CCC\r\nPWD\r\nEPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n",
        "{said}"
    );
}

/// Active `CCC` sends its close_notify too, before the login goes on in
/// clear (`CURLFTPSSL_CCC_ACTIVE`).
#[test]
fn an_active_ccc_says_its_goodbye_too() {
    use crate::tls::fake::{self, CLOSE};
    let mut ccc = fake::records(b"200 CCC\r\n").unwrap();
    ccc.extend_from_slice(CLOSE);
    let (result, sent, said, _) = cleared(Ccc::Active, &ccc);
    assert_eq!(result, Ok(()), "{said}");
    let close = String::from_utf8_lossy(CLOSE);
    assert_eq!(
        after_ccc(&sent),
        format!("CCC\r\n{close}PWD\r\nEPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n"),
        "{said}"
    );
}

/// After `CCC`, what the library holds of the server's, its close_notify
/// at the end, is read on at once, with nothing on the socket to wait
/// for: the login goes on in clear.
#[test]
fn a_ccc_reads_on_what_its_library_holds() {
    use crate::tls::fake::{self, FakeTls};
    let ccc = fake::records(b"200 CCC\r\n").unwrap();
    let backend = FakeTls::holding(3).unwrap();
    let (result, sent, said, took) = cleared_by(backend, Ccc::Passive, &ccc, |_| {});
    assert_eq!(result, Ok(()), "{said}");
    assert!(took < std::time::Duration::from_secs(1), "{took:?} {said}");
    assert!(after_ccc(&sent).starts_with("CCC\r\nPWD\r\n"), "{said}");
}

/// A server that never says its close_notify fails the transfer once
/// the shutdown's time is out, the TLS taken off unsaid, as C's
/// blocking shutdown does (`vtls_shutdown_blocking`): the login, under
/// way as the setup connects, wakes for that time and no later.
#[test]
fn a_ccc_the_server_never_closes_fails_in_the_shutdown_s_time() {
    let ccc = crate::tls::fake::records(b"200 CCC\r\n").unwrap();
    let (result, sent, said, took) = cleared(Ccc::Passive, &ccc);
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{said}");
    let time = crate::conn::shutdown::ConnSettings::DEFAULT.shutdown_time();
    assert_eq!(took, time, "{said}");
    // The multi's next timer is the shutdown's, not the connect limit's.
    let ms = time.as_millis();
    assert!(said.contains(&format!("tinternal={ms}\n")), "{said}");
    assert!(said.contains("SSL shutdown timeout"), "{said}");
    assert!(
        said.contains("Failed to clear the command channel (CCC)"),
        "{said}"
    );
    // Nothing more was sent, in TLS or not.
    assert_eq!(after_ccc(&sent), "CCC\r\n", "{said}");
}

/// A debug handler noting, at each call, what it was given and the
/// address of the context of the transfer's TLS objects it reached then,
/// if it reached any (`CURLINFO_TLS_SESSION`).
#[derive(Clone, Default)]
struct ReachedTls(Arc<Lock<Vec<DebugCall>>>);

/// A debug handler's call: what it was given, and the address of the
/// context it reached.
type DebugCall = (DebugKind, Vec<u8>, Option<usize>);

impl DebugHandler for ReachedTls {
    fn debug(&self, cx: &mut TransferCx<'_>, kind: DebugKind, data: &[u8]) {
        let context = cx.tls_native(cx.me()).map(|n| n.context().addr().get());
        self.0.lock().unwrap().push((kind, data.to_vec(), context));
    }
}

impl ReachedTls {
    fn installed(&self) -> impl FnOnce(&mut Options) + use<> {
        let me = self.clone();
        move |o| {
            let debug = Handler::debug(me).unwrap();
            o.callbacks.rare.set(|r| &mut r.debug, Some(debug)).unwrap();
        }
    }

    /// The context reached as the command `command` was sent.
    fn at_command(&self, command: &[u8]) -> Option<usize> {
        let calls = self.0.lock().unwrap();
        let (.., context) = calls
            .iter()
            .find(|(kind, data, _)| *kind == DebugKind::HeaderOut && data.starts_with(command))
            .unwrap_or_else(|| panic!("{} sent", String::from_utf8_lossy(command)));
        *context
    }
}

/// An `ftps://` transfer that asked for `CCC` goes on in clear to its
/// end, where C fails it for want of TLS (`Curl_cfchain_connect`):
/// DIVERGENCE.md. Its connection, kept, is then in the clear, and serves
/// no `ftps://` transfer that did not ask for that: such a one connects
/// anew and never leaves its TLS.
#[test]
fn an_ftps_connection_ccc_cleared_serves_no_transfer_that_keeps_its_tls() {
    use crate::tls::fake::{self, CLOSE, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let login = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
    ];
    let rest: [&[u8]; 5] = [
        b"257 \"/\" is it\r\n",
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ];
    let mut cleared = login.to_vec();
    cleared.push([tls(b"200 CCC\r\n"), CLOSE.to_vec()].concat());
    cleared.extend(rest.iter().map(|r| r.to_vec()));
    let mut kept = login.to_vec();
    kept.extend(rest.iter().map(|r| tls(r)));
    let conversation = |replies: &[Vec<u8>], close| {
        let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
        Conversation::replies(&replies, close).per_send()
    };
    let (cleared, kept) = (conversation(&cleared, false), conversation(&kept, false));
    let files = [b"hello", b"world"].map(|f| conversation(&[WELCOME.to_vec(), tls(f)], true));
    let (mut m, _, _) = clocked(&[&cleared, &kept], &[&files[0], &files[1]]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::new().unwrap()));
    let mut get = |ccc: Ccc| {
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap();
        let url = "ftps://127.0.0.1:PORT/f";
        let (id, body, text) = added_with(&mut m, url, Some(libraries), |o| {
            o.line.make_mut().unwrap().ftp.ssl_ccc = ccc;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        body.0.lock().unwrap().clone()
    };
    assert_eq!(get(Ccc::Passive), b"hello");
    let sent = fake::read_client(&cleared.received()).unwrap();
    assert!(after_ccc(&sent).starts_with("CCC\r\nPWD\r\n"));
    assert_eq!(get(Ccc::None), b"world");
    assert_eq!(
        fake::read_client(&cleared.received()).unwrap(),
        sent,
        "nothing more in clear"
    );
    let sent = fake::read_client(&kept.received()).unwrap();
    let sent = String::from_utf8_lossy(&sent);
    assert!(sent.contains("USER "), "{sent}");
    assert!(!sent.contains("CCC"), "{sent}");
}

/// Once `CCC` took the control connection's TLS off, its objects went
/// with it: a handler reaches none as the login goes on in clear, as C's
/// finds no TLS filter left (`Curl_ssl_cfilter_remove`), though it
/// reached them while the TLS was on.
#[test]
fn the_tls_objects_go_with_the_tls_ccc_took_off() {
    use crate::tls::fake::{self, CLOSE};
    let mut ccc = fake::records(b"200 CCC\r\n").unwrap();
    ccc.extend_from_slice(CLOSE);
    let reached = ReachedTls::default();
    let (result, _, _, _) = cleared_with(Ccc::Passive, &ccc, reached.installed());
    assert_eq!(result, Ok(()));
    assert!(reached.at_command(b"PBSZ").is_some(), "reached under TLS");
    assert!(reached.at_command(b"CCC").is_some(), "reached under TLS");
    assert_eq!(reached.at_command(b"PWD"), None, "gone with the TLS");
    assert_eq!(reached.at_command(b"RETR"), None, "gone with the TLS");
}

/// A protected data connection's TLS objects are not the transfer's: its
/// handlers reach the control connection's alone, as C's look at the
/// connection's first chain (`conn->chain.cf`), the data connection's
/// handshake made, failed and the connection closed in the step, which
/// goes on to say so.
#[test]
fn a_data_connection_s_tls_objects_are_never_the_transfer_s() {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"213 5\r\n"),
        tls(b"150 here\r\n"),
        tls(b"226 done\r\n"),
        tls(b"221 bye\r\n"),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&control, false).per_send();
    // The server's answer to the data connection's hello is not TLS.
    let file = Conversation::replies(&[b"no TLS here\r\n\r\n"], true).per_send();
    let (mut m, _, _) = clocked(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let reached = ReachedTls::default();
    let url = "ftps://127.0.0.1:PORT/f";
    let (id, _, _) = added_with(&mut m, url, Some(libraries), reached.installed());
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let calls = reached.0.lock().unwrap().clone();
    let said = || {
        let lines = calls
            .iter()
            .map(|(_, data, _)| String::from_utf8_lossy(data));
        lines.collect::<String>()
    };
    assert!(result.is_err(), "{}", said());
    // The data connection's session was made, and failed reading its
    // peer's answer: the connection is given up as EPSV's.
    assert_eq!(backend.log().sessions, 2, "{}", said());
    assert!(said().contains("Failed EPSV attempt"), "{}", said());
    // Said in the step that closed the data connection, after it did.
    let control_context = reached.at_command(b"PBSZ").expect("reached under TLS");
    let given_up = calls
        .iter()
        .find(|(_, data, _)| data.starts_with(b"Failed EPSV attempt"))
        .map(|(.., context)| *context);
    assert_eq!(given_up, Some(Some(control_context)), "{}", said());
    assert_eq!(
        reached.at_command(b"PASV"),
        Some(control_context),
        "{}",
        said()
    );
}

/// A server that refuses `CCC` keeps the TLS: the login goes on in it.
#[test]
fn a_ccc_refused_keeps_the_tls() {
    let ccc = crate::tls::fake::records(b"500 no\r\n").unwrap();
    let tls = |plain: &[u8]| crate::tls::fake::records(plain).unwrap();
    let control = [
        crate::tls::fake::WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        ccc,
        tls(b"257 \"/\" is it\r\n"),
    ];
    let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&control, false).per_send();
    let mut m = serving(&[&control], &[]);
    let backend: &'static crate::tls::fake::FakeTls =
        Box::leak(Box::new(crate::tls::fake::FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let (id, _, text) = added_with(&mut m, "ftps://127.0.0.1:PORT/f", Some(libraries), |o| {
        o.line.make_mut().unwrap().ftp.ssl_ccc = Ccc::Passive;
    });
    for _ in 0..20 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(!said.contains("shutdown and remove SSL"), "{said}");
    let raw = control.received();
    // EPSV, after PWD, went as a record: the TLS stayed.
    let epsv = crate::tls::fake::records(b"EPSV\r\n").unwrap();
    assert!(raw.windows(epsv.len()).any(|w| w == epsv), "{said}");
    m.remove(id, &mut NoEvents).unwrap();
}

/// A connection logged in as one user serves no transfer as another: it
/// keeps its credentials for the reuse match (`url_set_conn_login`).
#[test]
fn a_connection_logged_in_serves_no_other_user() {
    let first = control(&[b"150 here\r\n226 done\r\n"]);
    let second = control(&[b"150 here\r\n226 done\r\n"]);
    let (one, two) = (data(b"hello"), data(b"world"));
    let mut m = serving(&[&first, &second], &[&one, &two]);
    for user in ["a", "b"] {
        let url = format!("ftp://{user}:p@127.0.0.1:PORT/f");
        let (id, _, text) = added(&mut m, &url, |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        m.remove(id, &mut NoEvents).unwrap();
    }
    assert!(received(&first).starts_with("USER a\r\n"));
    assert!(received(&second).starts_with("USER b\r\n"));
}

/// FTPS is built only with a TLS library: without one its scheme is
/// unsupported, as C's table has it only with SSL.
#[test]
fn ftps_wants_a_tls_library() {
    let talk = control(&[]);
    let mut m = serving(&[&talk], &[]);
    let (id, _, text) = added(&mut m, "ftps://127.0.0.1:PORT/f", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(
        result,
        Err(ErrorKind::UnsupportedProtocol),
        "{}",
        text.text()
    );
    assert!(talk.received().is_empty());
}

/// While the data comes, the transfer waits on its data connection alone
/// for it to be readable, the socket a download receives on
/// (`cf_ftp_adjust_pollset`).
#[test]
fn a_download_waits_on_its_data_connection() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies[6] = b"502 no SIZE here\r\n";
    replies.push(b"150 here\r\n");
    let talk = Conversation::replies(&replies, false).greeting();
    let file = Conversation::replies(&[b"hello"], false)
        .greeting()
        .endless(std::time::Duration::from_millis(1));
    let (mut m, net) = counting(&[&talk], &[&file]);
    let (_, body, text) = added(&mut m, URL, |_| {});
    for _ in 0..1000 {
        if file.endless_reads() > 0 {
            break;
        }
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(file.endless_reads() > 0, "{}", text.text());
    assert!(body.0.lock().unwrap().starts_with(b"hello"));
    assert_eq!(net.open(), 2, "{}", text.text());
    let mut waits = Vec::new();
    m.sockets(&mut NoEvents, |key, events| waits.push((key, events)))
        .unwrap();
    let data = crate::conn::io::SocketKey::new(1001);
    assert_eq!(
        waits,
        [(data, crate::conn::io::Events::IN)],
        "{}",
        text.text()
    );
}

/// The port of the proxy the transfers go through.
const PROXY_PORT: u16 = 8080;

/// A multi whose proxy at `PROXY_PORT` takes the control connection's
/// talk and then the data connection's.
fn proxied(control: &Conversation, data: &Conversation) -> Multi {
    proxied_at(ManualClock::new().unwrap(), control, data)
}

/// The same, on `clock`.
fn proxied_at(clock: ManualClock, control: &Conversation, data: &Conversation) -> Multi {
    let at = SocketAddr::from(([127, 0, 0, 1], PROXY_PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, control.clone())
        .with_conversation(at, data.clone());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    Multi::with_env(env).unwrap()
}

/// The control connection's talk through a proxy whose last answer to
/// its setup is `setup`, after `before`: each command answered as it is
/// sent, the greeting after the setup's answer.
fn through(before: &[&[u8]], setup: &[u8]) -> Conversation {
    let greeted = [setup, LOGIN_AND_SETUP[0]].concat();
    let mut replies = before.to_vec();
    replies.push(&greeted);
    replies.extend_from_slice(&LOGIN_AND_SETUP[1..]);
    replies.push(b"150 here\r\n226 done\r\n");
    Conversation::replies(&replies, false).per_send()
}

const TUNNELED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// While the data connection's tunnel waits for the proxy's answer, the
/// data connection is waited on for it, as C's second socket's setup
/// filters ask (`cf_setup_adjust_pollset`).
#[test]
fn a_data_connection_s_tunnel_waits_on_its_socket() {
    use crate::conn::io::Events;
    let talk = through(&[], TUNNELED);
    let file = Conversation::replies(&[&[TUNNELED, b"hello"].concat()], true)
        .per_send()
        .held();
    let mut m = proxied(&talk, &file);
    let (id, body, text) = added(&mut m, URL, |o| {
        o.set_proxy_url(Some(format!("http://127.0.0.1:{PROXY_PORT}").into_bytes()))
            .unwrap();
        let proxy = o.proxy.make_mut().unwrap();
        proxy.tunnel = true;
    });
    for _ in 0..30 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(file.received().starts_with(b"CONNECT "), "{said}");
    assert!(waits(&mut m).contains(&(1001, Events::IN)), "{said}");
    file.allow(1);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// A proxy that never answers the data connection's `CONNECT` runs the
/// tunnel out of the connect limit, which it looks at on each of its laps
/// (`H1_CONNECT`), counted from the data connection's start: it says so,
/// and its filters go as the data connection is closed.
#[test]
fn a_data_connection_s_stalled_tunnel_runs_out_of_the_connect_limit() {
    let ms = std::time::Duration::from_millis;
    let talk = through(&[], TUNNELED);
    let file = Conversation::replies(&[TUNNELED], true).per_send().held();
    let clock = ManualClock::new().unwrap();
    let mut m = proxied_at(clock.clone(), &talk, &file);
    let (_, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.set_proxy_url(Some(format!("http://127.0.0.1:{PROXY_PORT}").into_bytes()))
            .unwrap();
        o.proxy.make_mut().unwrap().tunnel = true;
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(file.received().starts_with(b"CONNECT "), "{}", text.text());
    clock.advance(ms(1999));
    m.perform(&mut NoEvents).unwrap();
    assert!(m.info_read().is_none(), "within the limit: {}", text.text());
    clock.advance(ms(1));
    m.perform(&mut NoEvents).unwrap();
    let ended = m.info_read().expect("out of time");
    let said = text.text();
    assert_eq!(ended.result, Err(ErrorKind::OperationTimedout), "{said}");
    assert!(!said.contains("Operation timed out"), "{said}");
    said_in_order(
        &said,
        &[
            "Proxy CONNECT aborted due to timeout\n",
            "[DNS-1] Curl_conn_connect(block=0) -> 28, done=0\n",
            "closing DATA connection\n",
            "[DNS-1] destroy\n",
            "[SETUP-1] destroy\n",
            "[HTTP-PROXY-1] destroy\n",
            "[H1-PROXY-1] destroy\n",
            "[HAPPY-EYEBALLS-1] destroy\n",
            "[TCP-1] destroy\n",
            "[TCP-1] cf_socket_close, fd=1001\n",
        ],
    );
}

/// What `said` says of the data connection's filters from its shutdown
/// on.
fn ends(said: &str) -> Vec<&str> {
    let from = said
        .find("shutdown start on secondary connection\n")
        .unwrap_or_else(|| panic!("no shutdown: {said}"));
    said[from..]
        .lines()
        .filter(|l| l.contains("-1] shut down") || l.contains("-1] destroy"))
        .map(|l| l.strip_prefix("[0-0] ").unwrap_or(l))
        .collect()
}

/// The data connection goes through the HTTP proxy's tunnel as the
/// control connection does, with a `CONNECT` of its own to the port the
/// server named, on the origin's name (`ftp_control_addr_dup`); its
/// lines name the control connection's proxy, as C's second socket's
/// filters say them. Each `CONNECT` carries the application's
/// `Authorization` for the proxy, as an FTP request is no redirect's
/// (`Curl_auth_allowed_to_host`).
#[test]
fn the_data_connection_tunnels_through_the_proxy() {
    let talk = through(&[], TUNNELED);
    let file = Conversation::replies(&[&[TUNNELED, b"hello"].concat()], true).per_send();
    let mut m = proxied(&talk, &file);
    let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.set_proxy_url(Some(format!("http://127.0.0.1:{PROXY_PORT}").into_bytes()))
            .unwrap();
        let proxy = o.proxy.make_mut().unwrap();
        proxy.tunnel = true;
        let line: &[u8] = b"Authorization: Bearer tunnel";
        proxy.headers = crate::options::UserHeaders::new([line]).unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let sent = String::from_utf8_lossy(&talk.received()).into_owned();
    assert!(
        sent.starts_with("CONNECT 127.0.0.1:8021 HTTP/1.1\r\n"),
        "{sent}"
    );
    let asked = String::from_utf8_lossy(&file.received()).into_owned();
    assert!(
        asked.starts_with("CONNECT 127.0.0.1:8022 HTTP/1.1\r\n"),
        "{asked}"
    );
    let authorized = "\r\nAuthorization: Bearer tunnel\r\n";
    assert!(sent.contains(authorized), "the control's: {sent}");
    assert!(asked.contains(authorized), "the data's: {asked}");
    assert!(
        said.contains("Establishing HTTP proxy tunnel to 127.0.0.1:8022\n"),
        "{said}"
    );
    assert!(
        said.contains("Established 2nd connection to 127.0.0.1 (127.0.0.1 port 8080)"),
        "{said}"
    );
    let established = "CONNECT tunnel established, response 200";
    assert_eq!(said.matches(established).count(), 2, "{said}");
    // Its tunnel's filter shuts down and goes with it, as the C build
    // traces test 714.
    assert_eq!(
        ends(&said),
        [
            "[H1-PROXY-1] shut down successfully",
            "[TCP-1] shut down successfully",
            "[H1-PROXY-1] destroy",
            "[TCP-1] destroy",
        ],
        "{said}"
    );
    let removed = m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(removed.easy.report().connects(), 2);
}

/// After a redirect from HTTP to another host's FTP, neither the control
/// connection's `CONNECT` nor the data connection's carries the custom
/// `Authorization` or `Cookie` the first host's did
/// (`Curl_auth_allowed_to_host` in `dynhds_add_custom`), as test 3703.
#[test]
fn tunnels_after_a_redirect_to_another_host_s_ftp_send_no_credentials() {
    let moved: &[u8] =
        b"HTTP/1.1 302 Moved\r\nLocation: ftp://other.example:8021/f\r\nContent-Length: 0\r\n\r\n";
    let http = Conversation::replies(&[TUNNELED, moved], false).per_send();
    let talk = through(&[], TUNNELED);
    let file = Conversation::replies(&[&[TUNNELED, b"hello"].concat()], true).per_send();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PROXY_PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, http.clone())
        .with_conversation(at, talk.clone())
        .with_conversation(at, file.clone());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, body, text) = added(&mut m, "http://first.example/", |o| {
        o.http.follow = crate::options::Follow::All;
        o.set_proxy_url(Some(format!("http://127.0.0.1:{PROXY_PORT}").into_bytes()))
            .unwrap();
        let proxy = o.proxy.make_mut().unwrap();
        proxy.tunnel = true;
        let lines: [&[u8]; 2] = [b"Authorization: Bearer tunnel", b"Cookie: crumb=1"];
        proxy.headers = crate::options::UserHeaders::new(lines).unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let connect = |talk: &Conversation| {
        let text = String::from_utf8_lossy(&talk.received()).into_owned();
        text.split_once("\r\n\r\n").unwrap().0.to_owned()
    };
    let first = connect(&http);
    assert!(first.starts_with("CONNECT first.example:80 "), "{first}");
    let control = connect(&talk);
    assert!(
        control.starts_with("CONNECT other.example:8021 "),
        "{control}"
    );
    let data = connect(&file);
    assert!(data.starts_with("CONNECT other.example:8022 "), "{data}");
    for line in ["\r\nAuthorization: Bearer tunnel", "\r\nCookie: crumb=1"] {
        assert!(first.contains(line), "to the first host: {first}");
        assert!(!control.contains(line), "not the control's: {control}");
        assert!(!data.contains(line), "not the data's: {data}");
    }
}

/// The data connection's name has two addresses, the first silent: the
/// transfer's timer wakes it for the second after the happy eyeballs
/// delay, and that race's end clears it, as the control connection's does
/// (`cf_ip_ballers_run`).
#[test]
fn a_silent_data_address_gives_way_after_the_eyeballs_delay() {
    let talk = through(&[], TUNNELED);
    let file = Conversation::replies(&[&[TUNNELED, b"hello"].concat()], true).per_send();
    let clock = ManualClock::new().unwrap();
    let silent = SocketAddr::from(([127, 0, 0, 2], PROXY_PORT));
    let at = SocketAddr::from(([127, 0, 0, 1], PROXY_PORT));
    let net = FakeNet::new(clock.clone())
        .with_name("pxy.example", &[silent.ip(), at.ip()])
        .with_peer(silent, Net::Silent)
        .with_peer(at, Net::Accepts)
        .with_conversation(at, talk.clone())
        .with_conversation(at, file.clone());
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"timer", |o| {
        o.set_proxy_url(Some(
            format!("http://pxy.example:{PROXY_PORT}").into_bytes(),
        ))
        .unwrap();
        let proxy = o.proxy.make_mut().unwrap();
        proxy.tunnel = true;
    });
    let silent_tried = "  Trying 127.0.0.2:8080...\n";
    let delay = std::time::Duration::from_millis(200);
    // Past the control connection's race, to the data connection's.
    for _ in 0..1000 {
        m.perform(&mut NoEvents).unwrap();
        if text.text().matches(silent_tried).count() == 2 {
            break;
        }
        clock.advance(m.timeout().unwrap_or(delay).min(delay));
    }
    let said = text.text();
    assert_eq!(said.matches(silent_tried).count(), 2, "{said}");
    assert_eq!(m.timeout(), Some(delay), "{said}");
    clock.advance(delay - std::time::Duration::from_millis(1));
    m.perform(&mut NoEvents).unwrap();
    let tried = "  Trying 127.0.0.1:8080...\n";
    assert_eq!(text.text().matches(tried).count(), 1, "not yet");
    clock.advance(std::time::Duration::from_millis(1));
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(text.text().matches(tried).count(), 2, "{}", text.text());
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let armed = "[TIMER] [HAPPY_EYEBALLS] set for 200000us\n";
    let cleared = "[TIMER] [HAPPY_EYEBALLS] cleared\n";
    assert_eq!(said.matches(armed).count(), 2, "{said}");
    assert_eq!(said.matches(cleared).count(), 2, "{said}");
}

/// SOCKS5's answers: no authentication, then the connect to `port`
/// granted.
fn granted(port: u16) -> Vec<u8> {
    let [hi, lo] = port.to_be_bytes();
    vec![5, 0, 0, 1, 127, 0, 0, 1, hi, lo]
}

/// The data connection goes through the SOCKS proxy as the control
/// connection does, said as the second's (`socks_proxy_cf_connect`), the
/// proxy's name found in the cache, where the control connection's left
/// it.
#[test]
fn the_data_connection_goes_through_the_socks_proxy() {
    let talk = through(&[&[5, 0]], &granted(PORT));
    let data = [&granted(DATA_PORT)[..], b"hello"].concat();
    let file = Conversation::replies(&[&[5, 0], &data], true).per_send();
    let mut m = proxied(&talk, &file);
    // The names are a share's, as the tool's are.
    let share = crate::share::Share::new().unwrap();
    share.keep(crate::share::Kind::Names).unwrap();
    let mut e = Easy::new();
    e.set_share(Some(share)).unwrap();
    let (id, body, text) = added_tracing(&mut m, URL, e, b"all", |o| {
        o.set_proxy_url(Some(
            format!("socks5://127.0.0.1:{PROXY_PORT}").into_bytes(),
        ))
        .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    // The proxy's DNS filter and the target's, resolved here, each say
    // their chain below connected (`cf_dns_connect`).
    assert_eq!(
        said.matches("[DNS-1] connected filter chain below\n")
            .count(),
        2,
        "{said}"
    );
    // The target's filter, once started, connects the chain below it
    // again in the same call, as C's trace of test 706 has it.
    let started = format!("[DNS-1] [A+AAAA] cf_dns_start host 127.0.0.1:{DATA_PORT}\n");
    let after = said
        .split(&started)
        .nth(1)
        .expect("the target is looked up");
    let within = after.split("[DNS-1] Curl_conn_connect(").next().unwrap();
    let again = "[SETUP-1] connect [CHAIN-1][!DNS][!DNS][!SETUP][!SOCKS][HAPPY-EYEBALLS][TCP]";
    assert_eq!(within.matches(again).count(), 1, "{said}");
    let asked = file.received();
    assert_eq!(&asked[..3], [5, 1, 0], "{asked:?}");
    assert_eq!(asked[3..6], [5, 1, 0], "{asked:?}");
    assert_eq!(asked[6..], granted(DATA_PORT)[3..], "{asked:?}");
    assert!(
        said.contains("Opened 2nd SOCKS connection from 127.0.0.1 port "),
        "{said}"
    );
    assert!(
        said.contains("Hostname 127.0.0.1 was found in DNS cache"),
        "{said}"
    );
    // The SOCKS filter shuts down, and goes unsaid, as the C build traces
    // test 706.
    assert_eq!(
        ends(&said),
        [
            "[SOCKS-1] shut down successfully",
            "[TCP-1] shut down successfully",
            "[TCP-1] destroy",
        ],
        "{said}"
    );
}

/// The data connection's tunnel through an HTTP proxy, itself through a
/// SOCKS one, is added as the SOCKS handshake is over and the setup entered
/// again over it, as the control connection's is (`cf_setup_connect`); the
/// C build says so in test 715.
#[test]
fn a_data_connection_s_tunnel_is_added_after_its_socks_handshake() {
    let talk = through(&[&[5, 0], &granted(PROXY_PORT)], TUNNELED);
    let file = Conversation::replies(&[&[5, 0], &granted(PROXY_PORT), TUNNELED, b"hello"], true)
        .per_send()
        .volunteering(1);
    let mut m = proxied(&talk, &file);
    let (id, body, text) = added_tracing(
        &mut m,
        URL,
        Easy::new(),
        b"multi,setup,socks,http-proxy",
        |o| {
            let url = format!("http://127.0.0.1:{PROXY_PORT}");
            o.set_proxy_url(Some(url.into_bytes())).unwrap();
            let url = format!("socks5://127.0.0.1:{PROXY_PORT}");
            let proxy = o.proxy.make_mut().unwrap();
            proxy.pre_proxy = Some(url.into_bytes());
            proxy.tunnel = true;
        },
    );
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let lines: Vec<&str> = said.lines().collect();
    let added = "[SETUP-1] added HTTP proxy tunnel filter";
    let at = lines
        .iter()
        .position(|l| *l == added)
        .unwrap_or_else(|| panic!("{said}"));
    assert!(
        lines[at - 1].starts_with("Opened 2nd SOCKS connection"),
        "{said}"
    );
    let entered = "[SETUP-1] connect [CHAIN-1][!DNS][!DNS][!SETUP][!HTTP-PROXY][SOCKS]";
    assert!(lines[at + 1].starts_with(entered), "{said}");
    assert_eq!(lines[at + 2], "[HTTP-PROXY-1] CONNECT", "{said}");
}

/// What the handshakes of the data connection's proxies wait for is said
/// of the second's filters as the pollset is made
/// (`cf_ftp_adjust_pollset`): a SOCKS proxy's state, and an HTTPS proxy's
/// TLS, asked once in its handshake and for the tunnel's answer, and once
/// more by the tunnel's filter for the data. The C build says so in
/// runtests 706, 712 and 1631; there the control connection's, logging in
/// through its tunnel, is asked twice too.
#[test]
fn a_data_connection_s_proxies_say_what_they_wait_for() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let run = |talk: &Conversation, file: &Conversation, proxy: &str| {
        let clock = ManualClock::new().unwrap();
        let mut m = proxied_at(clock.clone(), talk, file);
        let mut e = Easy::new();
        e.set_libraries(with_tls());
        let components = b"multi,socks,ssl-proxy";
        let (id, body, text) = added_tracing(&mut m, URL, e, components, |o| {
            o.set_proxy_url(Some(
                format!("{proxy}://127.0.0.1:{PROXY_PORT}").into_bytes(),
            ))
            .unwrap();
            o.proxy.make_mut().unwrap().tunnel = true;
        });
        // Each of the file's answers comes once the transfer waited for it.
        for answers in 0..6 {
            file.allow(answers);
            for _ in 0..40 {
                m.perform(&mut NoEvents).unwrap();
                m.sockets(&mut NoEvents, |_, _| {}).unwrap();
                clock.advance(std::time::Duration::from_millis(1));
            }
        }
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        assert_eq!(*body.0.lock().unwrap(), b"hello");
        text.text()
    };
    // The lines said before the pollsets in `state`, those of a kind once.
    let said_in = |said: &str, state: &str| {
        let mut runs: Vec<Vec<String>> = Vec::new();
        let mut run = Vec::new();
        for line in said.lines() {
            if line.contains("adjust") {
                run.push(line.to_owned());
            } else if line.contains("] pollset[") {
                let lines = std::mem::take(&mut run);
                if line.contains(state) && !lines.is_empty() && !runs.contains(&lines) {
                    runs.push(lines);
                }
            }
        }
        runs
    };
    let talk = through(&[&[5, 0]], &granted(PORT));
    let file = Conversation::replies(&[&[5, 0], &granted(DATA_PORT), b"hello"], true)
        .per_send()
        .volunteering(1)
        .held();
    let said = run(&talk, &file, "socks5");
    assert_eq!(
        said_in(&said, "[DOING_MORE]"),
        [
            ["[SOCKS-1] adjust pollset in (7)"],
            ["[SOCKS-1] adjust pollset in (15)"],
        ],
        "{said}"
    );
    // The client's hello and its finished message are each a send.
    let mut replies = vec![WELCOME.to_vec(), Vec::new(), tls(TUNNELED)];
    replies[2].extend(tls(LOGIN_AND_SETUP[0]));
    replies.extend(LOGIN_AND_SETUP[1..].iter().map(|r| tls(r)));
    replies.push(tls(b"150 here\r\n226 done\r\n"));
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let talk = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), Vec::new(), tls(TUNNELED), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true)
        .per_send()
        .volunteering(1)
        .held();
    let said = run(&talk, &file, "https");
    let waits = "[SSL-PROXY-1] adjust_pollset, POLLIN fd=1001";
    assert_eq!(said_in(&said, "[DOING_MORE]"), [[waits]], "{said}");
    assert_eq!(said_in(&said, "[PERFORMING]"), [[waits, waits]], "{said}");
    // The control connection's, greeted late, as it logs in.
    let waits = "[SSL-PROXY] adjust_pollset, POLLIN fd=1000";
    assert!(!said.contains(waits), "{said}");
    let talk = Conversation::replies(&replies, false).per_send().held();
    talk.allow(3);
    let clock = ManualClock::new().unwrap();
    let mut m = proxied_at(clock, &talk, &file);
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (_, _, text) = added_tracing(&mut m, URL, e, b"multi,ssl-proxy", |o| {
        o.set_proxy_url(Some(format!("https://127.0.0.1:{PROXY_PORT}").into_bytes()))
            .unwrap();
        o.proxy.make_mut().unwrap().tunnel = true;
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
        m.sockets(&mut NoEvents, |_, _| {}).unwrap();
    }
    let said = text.text();
    assert_eq!(said_in(&said, "[CONNECTING]"), [[waits, waits]], "{said}");
}

/// The data connection's SOCKS proxy refusing its connect fails the
/// transfer, and the data connection's setup is let go of as C's second
/// socket's filters are: its socket closed and said to be, none left open
/// (`Curl_conn_cf_discard_chain`).
#[test]
fn a_data_connection_its_socks_proxy_refuses_is_closed() {
    let talk = through(&[&[5, 0]], &granted(PORT));
    let [hi, lo] = DATA_PORT.to_be_bytes();
    let refused = [5, 5, 0, 1, 127, 0, 0, 1, hi, lo];
    let file = Conversation::replies(&[&[5, 0], &refused], true).per_send();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PROXY_PORT));
    let net = Counted(Arc::new(Lock::new(
        FakeNet::new(clock.clone())
            .with_peer(at, Net::Accepts)
            .with_conversation(at, talk.clone())
            .with_conversation(at, file.clone()),
    )));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, _body, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.set_proxy_url(Some(
            format!("socks5://127.0.0.1:{PROXY_PORT}").into_bytes(),
        ))
        .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert!(result.is_err(), "{said}");
    m.remove(id, &mut NoEvents).unwrap();
    drop(m);
    assert_eq!(net.open(), 0, "{said}");
}

const WILDCARD: &str = "ftp://127.0.0.1:PORT/d/*.txt";

/// A directory's listing, in the Unix form: a file the pattern matches, a
/// directory it matches, a file it does not, and another it does.
const LISTING: &[u8] = b"-rw-r--r--    1 u g       5 Jan 17 11:01 a.txt\r\n\
drwxr-xr-x    2 u g    4096 Jan 17 11:01 dir.txt\r\n\
-rw-r--r--    1 u g       5 Jan 17 11:01 b.dat\r\n\
-rw-r--r--    1 u g       3 Jan 17 11:01 c%.txt\r\n";

/// The server of a wildcard download of `LISTING`'s directory: the
/// login, `CWD`, the listing, then `RETR` for each file got.
fn listing_server(files: usize) -> Conversation {
    let mut replies: Vec<&[u8]> = vec![
        b"220 hi\r\n",
        b"331 password?\r\n",
        b"230 in\r\n",
        b"257 \"/\" is it\r\n",
        b"250 there\r\n",
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 ascii\r\n",
        b"150 here\r\n226 done\r\n",
    ];
    for n in 0..files {
        replies.push(b"229 Entering Extended Passive Mode (|||8022|)\r\n");
        if n == 0 {
            replies.push(b"200 binary\r\n");
        }
        replies.push(b"150 here\r\n226 done\r\n");
    }
    Conversation::replies(&replies, false).greeting()
}

/// The matching files are got, one request each, their paths escaped and decoded back:
/// the directory is reached once, the size each line gives is not asked
/// for, a directory is passed over, and a last request finds nothing more
/// to get. The listing goes to its reader, not the write handler.
#[test]
fn a_wildcard_download_gets_each_file_the_listing_matches() {
    let talk = listing_server(2);
    let (list, a, c) = (data(LISTING), data(b"aaaaa"), data(b"ccc"));
    let mut m = serving(&[&talk], &[&list, &a, &c]);
    let (id, body, text) = added(&mut m, WILDCARD, |o| {
        o.line.make_mut().unwrap().ftp.wildcard = true;
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"aaaaaccc");
    assert_eq!(
        received(&talk),
        "USER anonymous\r\nPASS ftp@example.com\r\nPWD\r\nCWD d\r\nEPSV\r\nTYPE A\r\nLIST\r\n\
         EPSV\r\nTYPE I\r\nRETR a.txt\r\nEPSV\r\nRETR c%.txt\r\n"
    );
    for line in [
        "Wildcard - Parsing started",
        "Wildcard - START of \"a.txt\"",
        "Wildcard - START of \"dir.txt\"",
        "Wildcard - START of \"c%.txt\"",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
}

/// A wildcard download that waits for a connection is one still as it
/// sets out again: it gets its files over the connection it waited for.
#[test]
fn a_wildcard_download_that_waited_gets_its_files() {
    let talk = control(&[
        b"150 here\r\n226 done\r\n",
        b"250 at the top\r\n",
        b"250 there\r\n",
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 ascii\r\n",
        b"150 here\r\n226 done\r\n",
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    let line = b"-rw-r--r--    1 u g       5 Jan 17 11:01 a.txt\r\n";
    let (file, list, a) = (data(b"hello"), data(line), data(b"aaaaa"));
    let mut m = serving(&[&talk], &[&file, &list, &a]);
    m.conn_limits_mut().max_host = std::num::NonZeroU32::new(1);
    let (first, _, _) = added(&mut m, URL, |_| {});
    let (second, body, text) = added(&mut m, WILDCARD, |o| {
        o.line.make_mut().unwrap().ftp.wildcard = true;
    });
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.census().pending, 1);
    let results = [first, second].map(|id| drive_to_completion(&mut m, id, &mut NoEvents).unwrap());
    let said = text.text();
    assert_eq!(results, [Ok(()), Ok(())], "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"aaaaa", "{said}");
}

/// Counts the notifications it is told of, and takes them.
#[derive(Default)]
struct Notified(Vec<crate::multi::Notification>);

impl crate::multi::MultiEvents<crate::multi::NoHost> for Notified {
    fn on_notify(&mut self) -> Option<&mut dyn crate::multi::OnNotify<crate::multi::NoHost>> {
        Some(self)
    }
}

impl crate::multi::OnNotify<crate::multi::NoHost> for Notified {
    fn notify(
        &mut self,
        _: &mut crate::multi::NotifyCx<'_, crate::multi::NoHost>,
        n: crate::multi::Notification,
    ) {
        self.0.push(n);
    }
}

/// A wildcard download says it is done as it enters DONE, for its
/// listing and each file it gets, and once more as its last request
/// finds nothing left (`mstate_process_done`, `mstate_process_completed`):
/// the C build tells EASY_DONE seven times for a directory of five
/// matching files.
#[test]
fn a_wildcard_download_is_done_for_each_file() {
    use crate::multi::{Notification, NotifyKind};
    let talk = listing_server(2);
    let (list, a, c) = (data(LISTING), data(b"aaaaa"), data(b"ccc"));
    let mut m = serving(&[&talk], &[&list, &a, &c]);
    m.set_notify(NotifyKind::EasyDone, true);
    let mut ev = Notified::default();
    let (id, _body, text) = added(&mut m, WILDCARD, |o| {
        o.line.make_mut().unwrap().ftp.wildcard = true;
    });
    let result = drive_to_completion(&mut m, id, &mut ev).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(ev.0, [Notification::EasyDone(id)]);
}

/// A listing that starts with its total, as `ls -l` writes it and Unix
/// servers send it, is read past it, its lines ending in CRLF or a bare
/// line feed: the files it names are got, as C's parser reads it.
#[test]
fn a_wildcard_download_reads_past_the_listing_s_total() {
    let lf: Vec<u8> = LISTING.iter().copied().filter(|&b| b != b'\r').collect();
    for (total, rest) in [(&b"total 12\r\n"[..], LISTING), (b"total 12\n", &lf)] {
        let talk = listing_server(2);
        let listing = [total, rest].concat();
        let (list, a, c) = (data(&listing), data(b"aaaaa"), data(b"ccc"));
        let mut m = serving(&[&talk], &[&list, &a, &c]);
        let (id, body, text) = added(&mut m, WILDCARD, |o| {
            o.line.make_mut().unwrap().ftp.wildcard = true;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        assert_eq!(*body.0.lock().unwrap(), b"aaaaaccc");
        assert!(
            received(&talk).ends_with("RETR a.txt\r\nEPSV\r\nRETR c%.txt\r\n"),
            "{said}"
        );
    }
}

/// The directory a wildcard download's file is in is remembered for its
/// connection though the application is told of the file's end, which
/// lets its path go: with the listing's connection closed, the files'
/// connection goes there once (test 3709).
#[test]
fn a_wildcard_download_remembers_the_directory_of_a_new_connection() {
    #[derive(Clone)]
    struct Ends;
    impl crate::handler::ChunkEndHandler for Ends {
        fn end(&self, _: &mut TransferCx<'_>) {}
    }
    const PASV: &[u8] = b"229 Entering Extended Passive Mode (|||8022|)\r\n";
    let login: [&[u8]; 5] = [
        b"220 hi\r\n",
        b"331 password?\r\n",
        b"230 in\r\n",
        b"257 \"/\" is it\r\n",
        b"250 there\r\n",
    ];
    let got: &[u8] = b"150 here\r\n226 done\r\n";
    let first = [&login[..], &[PASV, b"200 ascii\r\n", got]].concat();
    let first = Conversation::replies(&first, true).greeting();
    let second = [&login[..], &[PASV, b"200 binary\r\n", got, PASV, got]].concat();
    let second = Conversation::replies(&second, false).greeting();
    let (list, a, c) = (data(LISTING), data(b"aaaaa"), data(b"ccc"));
    let mut m = serving(&[&first, &second], &[&list, &a, &c]);
    let (id, body, text) = added(&mut m, WILDCARD, |o| {
        let ftp = &mut o.line.make_mut().unwrap().ftp;
        ftp.wildcard = true;
        ftp.chunk_end = Some(Handler::chunk_end(Ends).unwrap());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"aaaaaccc");
    assert_eq!(
        received(&second),
        "USER anonymous\r\nPASS ftp@example.com\r\nPWD\r\nCWD d\r\nEPSV\r\nTYPE I\r\n\
         RETR a.txt\r\nEPSV\r\nRETR c%.txt\r\n"
    );
}

/// The application's handlers: the names matched by its own, each file
/// told of with how many are left, and of its end; one it passes over is
/// not got, and told the end of still.
#[test]
fn a_wildcard_download_tells_the_application_of_each_file() {
    use crate::handler::{
        ChunkBegin, ChunkBeginHandler, ChunkEndHandler, FileInfo, FnMatchHandler, Matched,
    };
    #[derive(Clone, Default)]
    struct Told(Arc<Lock<Vec<String>>>);
    impl ChunkBeginHandler for Told {
        fn begin(&self, _: &mut TransferCx<'_>, file: &FileInfo<'_>, remains: usize) -> ChunkBegin {
            let name = String::from_utf8_lossy(file.name).into_owned();
            let said = format!("begin {name} {remains} {:?} {:?}", file.size, file.perm);
            self.0.lock().unwrap().push(said);
            if name == "a.txt" {
                ChunkBegin::Skip
            } else {
                ChunkBegin::Get
            }
        }
    }
    impl ChunkEndHandler for Told {
        fn end(&self, _: &mut TransferCx<'_>) {
            self.0.lock().unwrap().push("end".into());
        }
    }
    impl FnMatchHandler for Told {
        fn matches(
            &self,
            _: &mut TransferCx<'_>,
            pattern: &[u8],
            name: &[u8],
        ) -> Result<Matched, curl_alloc::OutOfMemory> {
            assert_eq!(pattern, b"*.txt");
            let said = format!("match {}", String::from_utf8_lossy(name));
            self.0.lock().unwrap().push(said);
            Ok(if name == b"b.dat" {
                Matched::Fail
            } else {
                Matched::Match
            })
        }
    }
    let talk = listing_server(1);
    let (list, c) = (data(LISTING), data(b"ccc"));
    let mut m = serving(&[&talk], &[&list, &c]);
    let told = Told::default();
    let (id, body, text) = added(&mut m, WILDCARD, |o| {
        let ftp = &mut o.line.make_mut().unwrap().ftp;
        ftp.wildcard = true;
        ftp.chunk_begin = Some(Handler::chunk_begin(told.clone()).unwrap());
        ftp.chunk_end = Some(Handler::chunk_end(told.clone()).unwrap());
        ftp.fnmatch = Some(Handler::fnmatch(told.clone()).unwrap());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"ccc");
    assert_eq!(
        *told.0.lock().unwrap(),
        [
            "match a.txt",
            "match dir.txt",
            "match b.dat",
            "match c%.txt",
            "begin a.txt 3 Some(5) Some(420)",
            "end",
            "begin dir.txt 2 Some(4096) Some(493)",
            "end",
            "begin c%.txt 1 Some(3) Some(420)",
            "end",
        ]
    );
    assert!(
        said.contains("Wildcard - \"a.txt\" skipped by user"),
        "{said}"
    );
    assert!(received(&talk).ends_with("LIST\r\nEPSV\r\nTYPE I\r\nRETR c%.txt\r\n"));
}

/// A listing of many files the application passes over each is walked
/// through in a loop, not a call for each (CVE-2020-8285): 50,000 of them
/// on a test thread's stack.
#[test]
fn a_wildcard_download_passes_over_any_number_of_files() {
    use crate::handler::{ChunkBegin, ChunkBeginHandler, FileInfo};
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Clone, Default)]
    struct Passes(Arc<AtomicUsize>);
    impl ChunkBeginHandler for Passes {
        fn begin(&self, _: &mut TransferCx<'_>, _: &FileInfo<'_>, _: usize) -> ChunkBegin {
            self.0.fetch_add(1, Ordering::Relaxed);
            ChunkBegin::Skip
        }
    }
    let passes = Passes::default();
    let mut listing = Vec::new();
    for n in 0..50_000 {
        let line = format!("-rw-r--r--    1 u g       5 Jan 17 11:01 f{n}.txt\r\n");
        listing.extend_from_slice(line.as_bytes());
    }
    let talk = listing_server(0);
    let list = data(&listing);
    let mut m = serving(&[&talk], &[&list]);
    let (id, body, text) = added(&mut m, WILDCARD, |o| {
        let ftp = &mut o.line.make_mut().unwrap().ftp;
        ftp.wildcard = true;
        ftp.chunk_begin = Some(Handler::chunk_begin(passes.clone()).unwrap());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"");
    assert_eq!(
        passes.0.load(Ordering::Relaxed),
        50_000,
        "each file passed over"
    );
}

/// A wildcard download whose files the application all passes over ends
/// as its next request finds nothing left to get: straight from DO to
/// COMPLETED, its connection let go with no DONE, as the C build's trace
/// says (`mstate_process_do`'s skip for `CURLWC_DONE`).
#[test]
fn a_wildcard_download_with_nothing_left_skips_its_done() {
    use crate::handler::{ChunkBegin, ChunkBeginHandler, FileInfo};
    struct Passes;
    impl ChunkBeginHandler for Passes {
        fn begin(&self, _: &mut TransferCx<'_>, _: &FileInfo<'_>, _: usize) -> ChunkBegin {
            ChunkBegin::Skip
        }
    }
    let talk = listing_server(0);
    let list = data(LISTING);
    let mut m = serving(&[&talk], &[&list]);
    let (id, body, text) = added_tracing(&mut m, WILDCARD, Easy::new(), b"multi", |o| {
        let ftp = &mut o.line.make_mut().unwrap().ftp;
        ftp.wildcard = true;
        ftp.chunk_begin = Some(Handler::chunk_begin(Passes).unwrap());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"");
    let states: Vec<&str> = said.lines().filter(|l| l.contains("] -> [")).collect();
    // The C build's states, line for line.
    let want = [
        "INIT] -> [SETUP",
        "SETUP] -> [CONNECT",
        "CONNECT] -> [CONNECTING",
        "CONNECTING] -> [PROTOCONNECT",
        "PROTOCONNECT] -> [PROTOCONNECTING",
        "PROTOCONNECTING] -> [DO",
        "DO] -> [DOING",
        "DOING] -> [DOING_MORE",
        "DOING_MORE] -> [DID",
        "DID] -> [PERFORMING",
        "PERFORMING] -> [FINISH",
        "FINISH] -> [DONE",
        "DONE] -> [INIT",
        "INIT] -> [SETUP",
        "SETUP] -> [CONNECT",
        "CONNECT] -> [CONNECTING",
        "CONNECTING] -> [PROTOCONNECT",
        "PROTOCONNECT] -> [DO",
        "DO] -> [COMPLETED",
        "COMPLETED] -> [MSGSENT",
    ]
    .map(|s| format!("[MULTI] [{s}], err=0"));
    assert_eq!(states, want, "{states:#?}");
}

/// A listing that cannot be read fails the download as its next request
/// starts, after it was read whole; one that names nothing the pattern
/// matches fails it as nothing found.
#[test]
fn a_wildcard_download_fails_on_its_listing() {
    for (listing, failure) in [
        (
            &b"?rw-r--r-- 1 u g 5 Jan 17 11:01 a.txt\r\n"[..],
            ErrorKind::FtpBadFileList,
        ),
        (
            b"-rw-r--r-- 1 u g 5 Jan 17 11:01 a.dat\r\n",
            ErrorKind::RemoteFileNotFound,
        ),
    ] {
        let talk = listing_server(0);
        let list = data(listing);
        let mut m = serving(&[&talk], &[&list]);
        let (id, body, text) = added(&mut m, WILDCARD, |o| {
            o.line.make_mut().unwrap().ftp.wildcard = true;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Err(failure), "{}", text.text());
        assert!(body.0.lock().unwrap().is_empty());
        assert!(received(&talk).ends_with("LIST\r\n"));
    }
}

/// A listing naming more matching files than C keeps fails the download
/// as one that cannot be read, saying so (`ftp_pl_insert_finfo`).
#[test]
fn a_wildcard_download_fails_on_a_listing_of_too_many_files() {
    let most = crate::proto::ftp::list::MAX_FILES;
    let mut listing = Vec::new();
    for n in 0..=most {
        listing
            .extend_from_slice(format!("-rw-r--r-- 1 u g 5 Jan 17 11:01 {n}.txt\r\n").as_bytes());
    }
    let talk = listing_server(0);
    let list = data(&listing);
    let mut m = serving(&[&talk], &[&list]);
    let (id, body, text) = added(&mut m, WILDCARD, |o| {
        o.line.make_mut().unwrap().ftp.wildcard = true;
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::FtpBadFileList), "{said}");
    assert!(body.0.lock().unwrap().is_empty());
    let line = format!("Reached maximum number of dir entries ({most})\n");
    assert_eq!(said.matches(&line).count(), 1, "{said}");
}

/// A text transfer's CRLFs, and its CRs alone, come out as line feeds
/// where the platform's lines end so, the one its body ends with too,
/// though the server then says the transfer failed. A binary one is left
/// as it came.
#[test]
fn a_text_download_has_the_platform_s_line_ends() {
    const SENT: &[u8] = b"a\r\nb\rc\r\r\n\r";
    let downloads = |ascii: bool, verdict: &[u8]| {
        let last = [b"150 go\r\n", verdict].concat();
        // The size of a text transfer is not asked for.
        let size: &[&[u8]] = if ascii { &[] } else { &[b"500 no size\r\n"] };
        let replies = [&LOGIN_AND_SETUP[..6], size, &[&last[..]]].concat();
        let talk = Conversation::replies(&replies, false).greeting();
        let sent = data(SENT);
        let mut m = serving(&[&talk], &[&sent]);
        let (id, body, text) = added(&mut m, URL, |o| {
            o.line.make_mut().unwrap().ftp.ascii = ascii;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let body = body.0.lock().unwrap().clone();
        (result, body, text.text())
    };
    let text = if cfg!(windows) {
        SENT
    } else {
        b"a\nb\nc\n\n\n"
    };
    let done = b"226 done\r\n";
    let (result, body, said) = downloads(true, done);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(body, text);
    let (result, body, said) = downloads(true, b"451 no\r\n");
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    assert_eq!(body, text);
    let (result, body, said) = downloads(false, done);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(body, SENT);
}

/// A URL that ends with its directory is only listed, its listing the
/// body, as without a wildcard; a scheme other than FTP's has none.
#[test]
fn a_wildcard_download_without_a_pattern_lists_its_directory() {
    let talk = listing_server(0);
    let list = data(LISTING);
    let mut m = serving(&[&talk], &[&list]);
    let (id, body, text) = added(&mut m, "ftp://127.0.0.1:PORT/d/", |o| {
        o.line.make_mut().unwrap().ftp.wildcard = true;
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), as_text(LISTING));
    assert!(!said.contains("Wildcard - Parsing started"), "{said}");
}

/// How long after a transfer listens its server connects.
const ACCEPT_AFTER: std::time::Duration = std::time::Duration::from_millis(5);

/// The server's address its active data connections come from.
const ACTIVE_FROM: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
    20,
);

/// A multi whose server at `PORT` takes `control` in turn, and connects
/// to each socket the transfers listen on with the next of `data`.
fn serving_active(control: &[&Conversation], data: &[&Conversation]) -> (Multi, Counted) {
    serving_active_after(control, data, ACCEPT_AFTER)
}

/// The same, each connection made `after` its socket listens.
fn serving_active_after(
    control: &[&Conversation],
    data: &[&Conversation],
    after: std::time::Duration,
) -> (Multi, Counted) {
    serving_active_with(control, data, after, |net| net)
}

/// The same, the network made as `more` makes it.
fn serving_active_with(
    control: &[&Conversation],
    data: &[&Conversation],
    after: std::time::Duration,
    more: impl FnOnce(FakeNet) -> FakeNet,
) -> (Multi, Counted) {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut net = more(FakeNet::new(clock.clone()).with_peer(at, Net::Accepts));
    for c in control {
        net = net.with_conversation(at, (*c).clone());
    }
    for c in data {
        net = net.with_incoming(at.ip(), ACTIVE_FROM, c, after);
    }
    let counted = Counted(Arc::new(Lock::new(net)));
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(counted.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), counted)
}

/// A multi whose server at `PORT` takes `control` and never connects to
/// a socket a transfer listens on, and the clock it runs on.
fn never_connecting(control: &Conversation) -> (Multi, Counted, ManualClock) {
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, control.clone());
    let counted = Counted(Arc::new(Lock::new(net)));
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(counted.clone()),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    (Multi::with_env(env).unwrap(), counted, clock)
}

/// The answers to the login and an active download's setup: the
/// greeting, `USER`, `PASS`, `PWD`, `EPRT`, `TYPE` and `SIZE`.
const ACTIVE_LOGIN_AND_SETUP: [&[u8]; 7] = [
    b"220 hi\r\n",
    b"331 password?\r\n",
    b"230 in\r\n",
    b"257 \"/\" is it\r\n",
    b"200 EPRT ok\r\n",
    b"200 binary\r\n",
    b"213 5\r\n",
];

/// An active download: offered by `EPRT` at the socket it listens on,
/// the server's connection accepted, said as C says it, and its bytes
/// read; the data connection closes as the transfer ends.
#[test]
fn an_active_download_accepts_the_server_s_connection() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let (mut m, counted) = serving_active(&[&control], &[&data]);
    let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    // Its one filter is the accepting one, as C's build says it.
    said_in_order(
        &said,
        &[
            "[TCP-ACCEPT-1] set filter for listen socket fd=",
            "[TCP-ACCEPT-1] Checking for incoming on fd=",
            "[TCP-ACCEPT-1] socket_check -> 1\n",
            "[TCP-ACCEPT-1] accepted_set(sock=",
            "[TCP-ACCEPT-1] Curl_conn_connect(block=0) -> 0, done=1\n",
            "Established 2nd connection to 127.0.0.1",
            "connected [CHAIN-1][TCP-ACCEPT]<fd=1002>\n",
            "reduced to [CHAIN-1][TCP-ACCEPT]<fd=1002>\n",
            "[TCP-ACCEPT-1] recv(len=",
            "[TCP-ACCEPT-1] destroy\n",
        ],
    );
    assert!(
        received(&control).contains("EPRT |1|127.0.0.1|40001|\r\nTYPE I\r\n"),
        "{}",
        received(&control)
    );
    assert!(said.contains("Connection accepted from server"), "{said}");
    // An accepted connection has no DNS filter to say it is connected.
    assert!(!said.contains("[DNS-1]"), "{said}");
    assert!(
        said.contains(
            "Established 2nd connection to 127.0.0.1 (127.0.0.1 port 20) from 127.0.0.1 port 40001"
        ),
        "{said}"
    );
    // Waiting for it, the transfer polls the listening socket beside the
    // control connection, as C's `ftp_domore_pollset` does, the whole
    // time the server has not connected.
    let waits = &said[said
        .find("Data conn was not available immediately\n")
        .unwrap_or_else(|| panic!("{said}"))
        ..said.find("Connection accepted from server").unwrap()];
    let pollsets: Vec<&str> = waits
        .lines()
        .filter(|l| l.contains("[DOING_MORE] pollset["))
        .collect();
    assert!(!pollsets.is_empty(), "{waits}");
    // It is looked for once more in the pass whose answer said the data
    // comes, as C's DO_MORE does with the answer read (`wait_data_conn`).
    let first = waits.split("[DOING_MORE] pollset[").next().unwrap();
    let looks = first
        .matches("[TCP-ACCEPT-1] Checking for incoming")
        .count();
    assert_eq!(looks, 1, "{waits}");
    assert!(
        pollsets
            .iter()
            .all(|l| l.contains("pollset[fd=1000 IN, fd=1001 IN]")),
        "{pollsets:#?}"
    );
    // Its filter says the listening socket ahead of each.
    let listens = "[TCP-ACCEPT-1] adjust_pollset, listening, POLLIN fd=1001\n";
    assert_eq!(waits.matches(listens).count(), pollsets.len(), "{waits}");
    assert_eq!(counted.open(), 1, "only the control connection is left");
}

/// A connection to the socket an active transfer listens on from an
/// address other than the server's is closed at once, given nothing of an
/// upload and nothing read of it for a download, and the server's, which
/// comes after, is the one the data moves on.
#[test]
fn a_stranger_s_data_connection_is_turned_away() {
    let stranger = SocketAddr::from(([10, 0, 0, 9], 20));
    let run = |upload: bool| {
        let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
        if upload {
            // No `SIZE` before a `STOR`.
            replies.pop();
        }
        replies.push(b"150 here\r\n226 done\r\n");
        let control = Conversation::replies(&replies, false).greeting();
        let talk: &[&[u8]] = if upload { &[] } else { &[b"hello"] };
        let data = Conversation::replies(talk, !upload).greeting();
        let theirs = Conversation::replies(&[b"EVIL!"], true).greeting();
        let (mut m, counted) = serving_active_with(&[&control], &[&data], ACCEPT_AFTER, |net| {
            net.with_stranger(ACTIVE_FROM.ip(), stranger, &theirs)
        });
        let (id, body, text) = added(&mut m, URL, |o| {
            o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
            if upload {
                o.method = crate::options::Method::Upload;
                o.upload = crate::options::UploadSource::Bytes(
                    curl_alloc::TryArc::try_new(b"secret".to_vec()).unwrap(),
                );
            }
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        let refused = "Refused data connection from 10.0.0.9, not the server's address\n";
        assert_eq!(said.matches(refused).count(), 1, "{said}");
        assert_eq!(theirs.received(), b"", "{said}");
        assert_eq!(counted.open(), 1, "only the control connection is left");
        (body.0.lock().unwrap().clone(), data.received())
    };
    assert_eq!(run(false), (b"hello".to_vec(), Vec::new()));
    assert_eq!(run(true).1, b"secret");
}

/// Through a proxy the control connection reaches the proxy, whose
/// address says nothing of the server's: whoever connects back is taken.
#[test]
fn through_a_proxy_the_server_s_address_is_not_known() {
    let talk = {
        let greeted = [TUNNELED, ACTIVE_LOGIN_AND_SETUP[0]].concat();
        let mut replies: Vec<&[u8]> = vec![&greeted];
        replies.extend_from_slice(&ACTIVE_LOGIN_AND_SETUP[1..]);
        replies.push(b"150 here\r\n226 done\r\n");
        Conversation::replies(&replies, false).per_send()
    };
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let at = SocketAddr::from(([127, 0, 0, 1], PROXY_PORT));
    let clock = ManualClock::new().unwrap();
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, talk)
        .with_incoming(
            at.ip(),
            SocketAddr::from(([10, 0, 0, 9], 20)),
            &data,
            ACCEPT_AFTER,
        );
    let mut m = Multi::with_env(Env {
        clock: Box::new(clock),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    })
    .unwrap();
    let (id, body, text) = added(&mut m, URL, |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        o.set_proxy_url(Some(format!("http://127.0.0.1:{PROXY_PORT}").into_bytes()))
            .unwrap();
        o.proxy.make_mut().unwrap().tunnel = true;
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// With strangers alone to connect, the wait for the server ends at its
/// time as ever, and says that one was turned away.
#[test]
fn the_accept_timeout_names_the_stranger_turned_away() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let theirs = Conversation::replies(&[b"EVIL!"], true).greeting();
    let (mut m, _) = serving_active_with(&[&control], &[], ACCEPT_AFTER, |net| {
        net.with_stranger(
            ACTIVE_FROM.ip(),
            SocketAddr::from(([10, 0, 0, 9], 20)),
            &theirs,
        )
    });
    let (id, body, text) = added(&mut m, URL, |o| {
        let line = o.line.make_mut().unwrap();
        line.ftp.port = Some(b"-".to_vec());
        line.ftp.accept_timeout = crate::time::TimeLimit::from_millis(1000);
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::FtpAcceptTimeout), "{said}");
    assert!(
        said.contains(
            "Accept timeout occurred while waiting server connect, one from 10.0.0.9 refused\n"
        ),
        "{said}"
    );
    assert_eq!(*body.0.lock().unwrap(), b"");
}

/// An active data connection accepted whose TLS is still being made is
/// not available yet, as C says it (`ftp_state_get_resp`): the command
/// is done with after, the transfer waits for it all, and once it is
/// up, the transfer is set to move the data.
#[test]
fn an_active_protected_data_connection_waits_for_its_tls() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"200 EPRT ok\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"213 5\r\n"),
        tls(b"150 here\r\n226 done\r\n"),
    ];
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    // The server connects at once.
    let at_once = std::time::Duration::ZERO;
    let (mut m, _) = serving_active_after(&[&control], &[&file], at_once);
    let url = "ftps://127.0.0.1:PORT/f";
    let e = {
        let mut e = Easy::new();
        e.set_libraries(with_tls());
        e
    };
    let (id, body, text) = added_tracing(&mut m, url, e, b"multi,ftp,setup", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    // Accepted, its handshake waiting for the server's flight.
    assert_eq!(fake::read_client(&file.received()).unwrap(), fake::HELLO);
    assert!(m.info_read().is_none(), "the handshake waits");
    file.allow(2);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let at = |line: &str| {
        said.find(line)
            .unwrap_or_else(|| panic!("{line:?} in {said}"))
    };
    let accepted = at("Connection accepted from server\n");
    let waits = at("Data conn was not available immediately\n");
    let stop = at("[FTP] [RETR] -> [STOP]\n");
    let up = at("Established 2nd connection");
    let initiated = at("[FTP] ftp_initiate_transfer()\n");
    assert!(accepted < waits && waits < stop && stop < up, "{said}");
    assert!(up < initiated, "{said}");
    assert_eq!(said.matches("ftp_initiate_transfer()").count(), 1, "{said}");
    // Accepted, it has no setup filter to say its chain as it connects:
    // its TLS goes straight on the accepted socket (the C build's trace
    // of an active FTPS download says only
    // `connected [CHAIN-1][SSL][TCP-ACCEPT]<fd=N>`).
    assert!(!said.contains("[SETUP-1] connect "), "{said}");
    assert!(
        said.contains("connected [CHAIN-1][SSL][TCP-ACCEPT]"),
        "{said}"
    );
    said_in_order(
        &said,
        &[
            "connected [CHAIN-1][SSL][TCP-ACCEPT]<fd=1002>\n",
            "reduced to [CHAIN-1][SSL][TCP-ACCEPT]<fd=1002>\n",
        ],
    );
}

/// While a protected data connection is awaited, its wait is named after
/// the TLS over the listening socket, which heads its chain
/// (`Curl_ssl_cfilter_add` after `Curl_conn_tcp_listen_set`), and as its
/// bytes are, what its TLS waits for is said (`Curl_ssl_adjust_pollset`):
/// the C build traces `[SSL-1] Curl_conn_connect(block=0) -> 0, done=0`
/// and `[SSL-1] adjust_pollset, POLLIN` so in pytest's test_31_08.
#[test]
fn a_protected_data_connection_s_tls_says_its_waits() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
        tls(b"220 hi\r\n"),
        tls(b"331 password?\r\n"),
        tls(b"230 in\r\n"),
        tls(b"200 PBSZ\r\n"),
        tls(b"200 PROT\r\n"),
        tls(b"257 \"/\" is it\r\n"),
        tls(b"200 EPRT ok\r\n"),
        tls(b"200 binary\r\n"),
        tls(b"213 5\r\n"),
        tls(b"150 here\r\n226 done\r\n"),
    ];
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let control = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send().held();
    let (mut m, _) = serving_active(&[&control], &[&file]);
    let url = "ftps://127.0.0.1:PORT/f";
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    let (id, body, text) = added_tracing(&mut m, url, e, b"all", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    // Its handshake is let through, its bytes are not yet.
    file.allow(1);
    let mut passes = 0;
    while !text
        .text()
        .contains("[MULTI] [DID] -> [PERFORMING], err=0\n")
    {
        passes += 1;
        assert!(passes < 1000, "never moves data: {}", text.text());
        m.perform(&mut NoEvents).unwrap();
        m.wait(
            &mut [],
            std::time::Duration::from_secs(1),
            crate::multi::WaitMode::Poll,
            &mut NoEvents,
        )
        .unwrap();
    }
    m.perform(&mut NoEvents).unwrap();
    assert!(m.info_read().is_none(), "its bytes are awaited");
    file.allow(2);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    said_in_order(
        &said,
        &[
            "[TCP-ACCEPT-1] nothing heard from the server yet\n",
            "[SSL-1] Curl_conn_connect(block=0) -> 0, done=0\n",
            "Connection accepted from server\n",
            "[MULTI] [DID] -> [PERFORMING], err=0\n",
            "[SSL-1] adjust_pollset, POLLIN fd=1002\n",
        ],
    );
    assert!(!said.contains("[TCP-ACCEPT-1] Curl_conn_connect"), "{said}");
}

/// The address `PORT` offers is resolved as C's blocking resolve does it
/// and traced as it is (`ftp_port_resolve_host`'s
/// `Curl_resolv_blocking`): the control connection's own address its
/// own answer, and a name that stands for none failed first as any
/// resolve is, then as `PORT`'s.
#[test]
fn the_address_port_offers_is_resolved_as_c_resolves_it() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let (mut m, _) = serving_active(&[&control], &[&data]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,dns", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    let looked = at_in(&said, "[DNS] cache lookup 127.0.0.1:0 queries=");
    let after = &said[looked..];
    let started = at_in(after, "] hostip_resolv started -> 0\n");
    let kept = at_in(after, "[DNS] cached entry for 127.0.0.1:0 queries=");
    assert!(started < kept, "{said}");

    let control = Conversation::replies(&ACTIVE_LOGIN_AND_SETUP[..4], false).greeting();
    let (mut m, _) = serving_active(&[&control], &[]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,dns", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"bogus.invalid".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::CouldntResolveHost), "{said}");
    // Asked of the resolver, which found nothing: started, as C says it.
    let looked = at_in(&said, "[DNS] cache lookup bogus.invalid:0 queries=");
    at_in(&said[looked..], "] hostip_resolv started -> 81\n");
    let any = at_in(&said, "Could not resolve [A+AAAA] for host: bogus.invalid");
    let port = at_in(
        &said,
        "failed to resolve the address provided to PORT: bogus.invalid",
    );
    assert!(any < port, "{said}");
}

/// The address `PORT` offers, resolved by a resolver that queues a
/// query for each family as C's threaded one does, is said as that
/// resolver says it, whether found or not: its queries queued, then each
/// family's answer, then the name's timer cleared as the answer is taken
/// (`async_thrdd_query`, `async_thrdd_check_done`,
/// `Curl_async_take_result`).
#[test]
fn the_address_port_offers_is_resolved_as_the_threaded_resolver_says_it() {
    let late = crate::conn::io::Late::new();
    let names = |net: FakeNet| {
        net.with_late_name("port.test", &[[127, 0, 0, 1].into()], &late)
            .with_late_name("gone.test", &[], &late)
            .without_reasons()
    };
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let (mut m, _) = serving_active_with(&[&control], &[&data], ACCEPT_AFTER, names);
    // A transfer before it, so that this one's number is not the first.
    let before = m.add(Box::new(Easy::new()), (), &mut NoEvents).unwrap();
    m.remove(before, &mut NoEvents).unwrap();
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,dns,timer", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"port.test".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    let looked = at_in(&said, "[DNS] cache lookup port.test:0 queries=");
    let after = &said[looked..];
    let queued_v6 = at_in(after, "] AAAA port.test:0\n");
    let queued_v4 = at_in(after, "] A port.test:0\n");
    let started = at_in(after, "] hostip_resolv started -> 81\n");
    let v4 = at_in(after, "[DNS] Host port.test:0 resolved IPv4: 127.0.0.1\n");
    let v6 = at_in(after, "[DNS] Host port.test:0 resolved IPv6: (none)\n");
    let cleared = "[DNS] Host port.test:0 resolved IPv6: (none)\n[TIMER] [ASYNC_NAME] cleared\n";
    assert!(after.contains(cleared), "{said}");
    assert!(
        after[..queued_v6].ends_with("[DNS] queueing query [1/1"),
        "{said}"
    );
    assert!(queued_v6 < queued_v4 && queued_v4 < started, "{said}");
    assert!(started < v4 && v4 < v6, "{said}");

    let control = Conversation::replies(&ACTIVE_LOGIN_AND_SETUP[..4], false).greeting();
    let (mut m, _) = serving_active_with(&[&control], &[], ACCEPT_AFTER, names);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,dns,timer", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"gone.test".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::CouldntResolveHost), "{said}");
    let looked = at_in(&said, "[DNS] cache lookup gone.test:0 queries=");
    let after = &said[looked..];
    let queued = at_in(after, "] A gone.test:0\n");
    let started = at_in(after, "] hostip_resolv started -> 81\n");
    let v4 = at_in(after, "[DNS] Host gone.test:0 resolved IPv4: (none)\n");
    let cleared = "[DNS] Host gone.test:0 resolved IPv6: (none)\n[TIMER] [ASYNC_NAME] cleared\n";
    assert!(after.contains(cleared), "{said}");
    let failed = at_in(after, "Could not resolve [A+AAAA] for host: gone.test\n");
    assert!(queued < started && started < v4 && v4 < failed, "{said}");
}

/// The address `PORT` offers is the resolver's though the transfer wants
/// its names over DoH, and is kept as the resolver's: it serves a transfer
/// that asks the resolver, and none that asks the DoH server.
#[test]
fn the_address_port_offers_is_kept_as_the_resolver_s() {
    let doh = Some(b"http://127.0.0.1:53/dns".to_vec());
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    for (second, served) in [(None, true), (doh.clone(), false)] {
        let control = [(); 2].map(|()| Conversation::replies(&replies, false).greeting());
        let data = [(); 2].map(|()| Conversation::replies(&[b"hello"], true).greeting());
        let names = |net: FakeNet| net.with_name("port.test", &[[127, 0, 0, 1].into()]);
        let (mut m, _) =
            serving_active_with(&control.each_ref(), &data.each_ref(), ACCEPT_AFTER, names);
        let said = [doh.clone(), second].map(|doh| {
            let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"dns", |o| {
                o.limits.reuse.fresh = true;
                o.doh.make_mut().unwrap().url = doh;
                o.line.make_mut().unwrap().ftp.port = Some(b"port.test".to_vec());
            });
            let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
            assert_eq!(result, Ok(()), "{}", text.text());
            text.text()
        });
        let cached = "Hostname port.test was found in DNS cache\n";
        assert!(!said[0].contains(cached), "{}", said[0]);
        assert_eq!(said[1].contains(cached), served, "{}", said[1]);
    }
}

/// The address `PORT` offers is waited for in place, its resolve telling
/// the application of the transfer's progress meanwhile, which may stop it
/// (`Curl_async_await`'s `Curl_pgrsUpdate`): the wait ends after its first
/// turn, not at the transfer's limit. The resolve's record goes as the
/// wait ends, before the transfer is done, rather than with the transfer
/// (`Curl_resolv_blocking`'s `Curl_resolv_destroy`).
#[test]
fn the_wait_for_the_address_port_offers_may_be_stopped() {
    struct Stop(ManualClock, crate::time::Instant);

    impl crate::handler::ProgressHandler for Stop {
        fn progress(
            &self,
            _: &mut TransferCx<'_>,
            _: crate::handler::ProgressNow,
        ) -> crate::handler::ProgressVerdict {
            // Only the wait has the clock move on.
            let now = crate::time::Clock::now(&self.0);
            if now.since(self.1) >= std::time::Duration::from_secs(1) {
                crate::handler::ProgressVerdict::Abort
            } else {
                crate::handler::ProgressVerdict::Continue
            }
        }
    }

    let never = crate::conn::io::Late::new();
    let control = Conversation::replies(&ACTIVE_LOGIN_AND_SETUP[..4], false).greeting();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, control)
        .with_late_name("port.test", &[], &never);
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let start = crate::time::Clock::now(&clock);
    let stop = Stop(clock.clone(), start);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,dns", |o| {
        o.limits.total = crate::time::TimeLimit::from_millis(30_000);
        o.progress =
            crate::options::Progress::Handler(crate::handler::Handler::progress(stop).unwrap());
        o.line.make_mut().unwrap().ftp.port = Some(b"port.test".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert!(result.is_err(), "{said}");
    let took = crate::time::Clock::now(&clock).since(start);
    assert!(took <= std::time::Duration::from_secs(2), "{said}");
    let gone = at_in(&said, "] destroy async\n");
    assert!(gone < at_in(&said, "multi_done: status"), "{said}");
}

/// The server's connection come in and not accepted fails the transfer,
/// saying why; for want of memory, as any want of it does.
#[test]
fn a_connection_that_cannot_be_accepted_fails_the_transfer() {
    use std::io::ErrorKind as Io;
    for (kind, result, says) in [
        (Io::PermissionDenied, ErrorKind::FtpAcceptFailed, true),
        (Io::OutOfMemory, ErrorKind::OutOfMemory, false),
    ] {
        let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
        replies.push(b"150 here\r\n");
        let control = Conversation::replies(&replies, false).greeting();
        let data = Conversation::replies(&[b"hello"], true).greeting();
        let failing = |net: FakeNet| net.with_accepts_failing(kind);
        let (mut m, _) = serving_active_with(&[&control], &[&data], ACCEPT_AFTER, failing);
        let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"", |o| {
            o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        });
        let ended = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(ended, Err(result), "{said}");
        let why = "Error accept()ing server connect: ";
        assert_eq!(said.contains(why), says, "{said}");
    }
}

/// Where `line` is in `said`, which must hold it.
fn at_in(said: &str, line: &str) -> usize {
    said.find(line)
        .unwrap_or_else(|| panic!("{line:?} in {said}"))
}

/// A request for no body asks the type before the size, as sizes differ
/// between them, takes any 2xx to it, saying so of one not 200, and
/// tells the application the size and that ranges go, as header lines
/// it writes as the body (`ftp_state_type`, `client_write_header`).
#[test]
fn a_request_for_no_body_sets_the_type_and_says_the_size() {
    let control = Conversation::replies(
        &[
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            b"250 binary\r\n",
            b"213 5\r\n",
            b"350 restarting\r\n",
        ],
        false,
    )
    .greeting();
    let mut m = serving(&[&control], &[]);
    let (id, body, text) = added(&mut m, URL, |o| o.method = crate::options::Method::Head);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        received(&control).ends_with("PWD\r\nTYPE I\r\nSIZE f\r\nREST 0\r\n"),
        "{}",
        received(&control)
    );
    assert!(
        said.contains("Got a 250 response code instead of the assumed 200"),
        "{said}"
    );
    assert_eq!(
        String::from_utf8_lossy(&body.0.lock().unwrap()),
        "Content-Length: 5\r\nAccept-ranges: bytes\r\n"
    );
}

/// A download on a time condition asks the file's time first and gets
/// the file only if the time meets it, the server's time and the
/// condition's compared as C compares them (`ftp_state_mdtm_resp`).
#[test]
fn a_time_condition_is_met_by_the_server_s_time() {
    // 2020-01-01 00:00:00 UTC.
    const AT: i64 = 1_577_836_800;
    let run = |when, time| {
        let control = Conversation::replies(
            &[
                b"220 hi\r\n",
                b"331 password?\r\n",
                b"230 in\r\n",
                b"257 \"/\" is it\r\n",
                b"213 20200101000000\r\n",
                b"229 Entering Extended Passive Mode (|||8022|)\r\n",
                b"200 binary\r\n",
                b"213 5\r\n",
                b"150 here\r\n226 done\r\n",
            ],
            false,
        )
        .greeting();
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, body, text) = added(&mut m, URL, |o| {
            o.time_condition = Some(crate::options::TimeCondition { when, time });
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        let unmet = m
            .remove(id, &mut NoEvents)
            .unwrap()
            .easy
            .report()
            .condition_unmet();
        let got = body.0.lock().unwrap().clone();
        // A condition at 0 is not compared: any file meets it.
        assert_eq!(
            said.contains("Skipping time comparison"),
            time == 0,
            "{said}"
        );
        (got, unmet)
    };
    use crate::options::Condition::{ModifiedSince, UnmodifiedSince};
    let got = |unmet| (if unmet { vec![] } else { b"hello".to_vec() }, unmet);
    assert_eq!(run(ModifiedSince, AT - 1), got(false));
    assert_eq!(run(ModifiedSince, AT), got(true));
    assert_eq!(run(UnmodifiedSince, AT), got(false));
    assert_eq!(run(UnmodifiedSince, AT - 1), got(true));
    assert_eq!(run(ModifiedSince, 0), got(false));
}

/// An upload sets its type, then stores the file, its bytes sent over
/// the data connection (`ftp_state_type_resp` for `STOR_TYPE`).
#[test]
fn an_upload_sets_its_type_and_stores_the_file() {
    let control = Conversation::replies(
        &[
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"150 go on\r\n226 stored\r\n",
        ],
        false,
    )
    .greeting();
    let file = Conversation::replies(&[], false);
    let mut m = serving(&[&control], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"up".to_vec()).unwrap(),
        );
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert!(
        received(&control).ends_with("EPSV\r\nTYPE I\r\nSTOR f\r\n"),
        "{}",
        received(&control)
    );
    assert_eq!(file.received(), b"up");
}

/// A command before the transfer and a URL to a directory list it after
/// setting ASCII, the commands first (`ftp_state_type_resp` for
/// `RETR_LIST_TYPE`).
#[test]
fn a_directory_with_a_prequote_lists_after_its_type() {
    let control = Conversation::replies(
        &[
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            b"250 there\r\n",
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 ascii\r\n",
            b"200 site\r\n",
            b"150 here\r\n226 done\r\n",
        ],
        false,
    )
    .greeting();
    let list = data(LISTING);
    let mut m = serving(&[&control], &[&list]);
    let (id, body, text) = added(&mut m, "ftp://127.0.0.1:PORT/d/", |o| {
        o.line
            .make_mut()
            .unwrap()
            .prequote
            .set([&b"SITE x"[..]])
            .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert!(
        received(&control).ends_with("EPSV\r\nTYPE A\r\nSITE x\r\nLIST\r\n"),
        "{}",
        received(&control)
    );
    assert_eq!(*body.0.lock().unwrap(), as_text(LISTING));
}

/// The control replies of a login and `PWD`, then these.
fn logged_in(then: &[&'static [u8]]) -> Conversation {
    let mut replies: Vec<&'static [u8]> = vec![
        b"220 hi\r\n",
        b"331 password?\r\n",
        b"230 in\r\n",
        b"257 \"/\" is it\r\n",
    ];
    replies.extend_from_slice(then);
    Conversation::replies(&replies, false).greeting()
}

/// A download resumed asks the size, then `REST` from where it resumes,
/// and fails if the server will not restart there
/// (`ftp_state_rest_resp` for `RETR_REST`).
#[test]
fn a_resumed_download_restarts_where_it_resumes() {
    let run = |rest: &'static [u8]| {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"213 5\r\n",
            rest,
            b"150 here\r\n226 done\r\n",
        ]);
        let file = data(b"llo");
        let mut m = serving(&[&control], &[&file]);
        let (id, body, _) = added(&mut m, URL, |o| {
            o.resume = Some(crate::options::Resume::At(
                crate::options::ResumeOffset::new(2).unwrap(),
            ));
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        (result, received(&control), got)
    };
    let (result, sent, got) = run(b"350 restarting\r\n");
    assert_eq!(result, Ok(()), "{sent}");
    assert!(sent.ends_with("SIZE f\r\nREST 2\r\nRETR f\r\n"), "{sent}");
    assert_eq!(got, b"llo");
    let (result, sent, got) = run(b"502 no\r\n");
    assert_eq!(result, Err(ErrorKind::FtpCouldntUseRest), "{sent}");
    assert!(sent.ends_with("SIZE f\r\nREST 2\r\n"), "{sent}");
    assert_eq!(got, b"");
}

/// A download of a file the server has not got fails at `SIZE`'s 550
/// (`ftp_state_size_resp`).
#[test]
fn a_size_refused_fails_a_resumed_download() {
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"550 no such file\r\n",
    ]);
    let file = data(b"");
    let mut m = serving(&[&control], &[&file]);
    let (id, _, _) = added(&mut m, URL, |o| {
        o.resume = Some(crate::options::Resume::At(
            crate::options::ResumeOffset::new(2).unwrap(),
        ));
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::RemoteFileNotFound));
}

/// An upload resumed at the end asks the stored size: it appends what
/// is past it, or stores the whole body if the server has no size, a
/// 550 to `SIZE` only telling it which to do (`ftp_state_size_resp` for
/// `STOR_SIZE`).
#[test]
fn an_upload_resumed_at_the_end_appends_past_the_stored_size() {
    use crate::progress::tests::{metered_by, resumed_from};
    let run = |size: &'static [u8]| {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            size,
            b"150 go on\r\n226 stored\r\n",
        ]);
        let file = Conversation::replies(&[], false);
        let mut m = serving(&[&control], &[&file]);
        let mut meter = None;
        let (id, _, text) = added(&mut m, URL, |o| {
            meter = Some(metered_by(o));
            o.method = crate::options::Method::Upload;
            o.resume = Some(crate::options::Resume::AtEnd);
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(b"upload".to_vec()).unwrap(),
            );
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        let from = resumed_from(&meter.unwrap());
        (received(&control), file.received(), from)
    };
    let (sent, stored, from) = run(b"213 2\r\n");
    assert!(sent.ends_with("SIZE f\r\nAPPE f\r\n"), "{sent}");
    assert_eq!(stored, b"load");
    // The meter says where it starts, as the size tells.
    assert_eq!(from.as_deref(), Some("2"));
    let (sent, stored, from) = run(b"550 none\r\n");
    assert!(sent.ends_with("SIZE f\r\nSTOR f\r\n"), "{sent}");
    assert_eq!(stored, b"upload");
    assert_eq!(from.as_deref(), Some("-1"));
}

/// `PRET` names the listing's command, `NLST` only for names alone
/// (`ftp_state_prepare_transfer`).
#[test]
fn pret_names_the_listing_s_command() {
    let run = |list_only: bool| {
        let control = logged_in(&[
            b"250 there\r\n",
            b"200 pret\r\n",
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 ascii\r\n",
            b"150 here\r\n226 done\r\n",
        ]);
        let list = data(LISTING);
        let mut m = serving(&[&control], &[&list]);
        let (id, _, text) = added(&mut m, "ftp://127.0.0.1:PORT/d/", |o| {
            let line = o.line.make_mut().unwrap();
            line.ftp.use_pret = true;
            line.list_only = list_only;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        received(&control)
    };
    let sent = run(false);
    assert!(sent.contains("CWD d\r\nPRET LIST\r\nEPSV\r\n"), "{sent}");
    let sent = run(true);
    assert!(sent.contains("CWD d\r\nPRET NLST\r\nEPSV\r\n"), "{sent}");
}

/// An EPSV refused falls back to PASV, its 227's last two numbers the
/// data port, and the connection made there (`ftp_epsv_disable`,
/// `ftp_state_pasv_resp`).
#[test]
fn an_epsv_refused_falls_back_to_pasv() {
    let control = logged_in(&[
        b"500 no EPSV\r\n",
        b"227 Entering Passive Mode (127,0,0,1,31,86)\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    let file = data(b"hello");
    let mut m = serving(&[&control], &[&file]);
    let (id, body, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        said.contains("Failed EPSV attempt. Disabling EPSV"),
        "{said}"
    );
    assert!(
        received(&control).ends_with("PWD\r\nEPSV\r\nPASV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n"),
        "{}",
        received(&control)
    );
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// Over IPv6 only EPSV names a port: its refusal fails the transfer
/// (`ftp_epsv_disable`).
#[test]
fn an_epsv_refused_over_ipv6_fails() {
    let control = logged_in(&[b"500 no EPSV\r\n"]);
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, control.clone());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, _, text) = added(&mut m, "ftp://[::1]:PORT/f", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::WeirdServerReply), "{said}");
    assert!(said.contains("Failed EPSV attempt, exiting"), "{said}");
    assert!(
        received(&control).ends_with("PWD\r\nEPSV\r\n"),
        "{}",
        received(&control)
    );
}

/// A directory listed for its names alone is asked with NLST, LIST
/// otherwise (`ftp_state_list`).
#[test]
fn a_listing_of_names_alone_is_asked_with_nlst() {
    let run = |list_only: bool| {
        let control = logged_in(&[
            b"250 there\r\n",
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 ascii\r\n",
            b"150 here\r\n226 done\r\n",
        ]);
        let list = data(b"a\r\n");
        let mut m = serving(&[&control], &[&list]);
        let (id, _, text) = added(&mut m, "ftp://127.0.0.1:PORT/d/", |o| {
            o.line.make_mut().unwrap().list_only = list_only;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        received(&control)
    };
    assert!(run(false).ends_with("TYPE A\r\nLIST\r\n"), "{}", run(false));
    assert!(run(true).ends_with("TYPE A\r\nNLST\r\n"), "{}", run(true));
}

/// A file bigger than the maximum size fails at its SIZE, one of the
/// maximum's size is got (`ftp_state_retr`).
#[test]
fn a_file_past_the_maximum_size_fails() {
    let run = |max: u64| {
        let control = control(&[b"150 here\r\n226 done\r\n"]);
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, body, _) = added(&mut m, URL, |o| {
            o.flow.make_mut().unwrap().max_filesize = std::num::NonZeroU64::new(max);
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        (result, got)
    };
    assert_eq!(run(5), (Ok(()), b"hello".to_vec()));
    assert_eq!(run(6), (Ok(()), b"hello".to_vec()));
    assert_eq!(run(4), (Err(ErrorKind::FilesizeExceeded), vec![]));
}

/// A range that cannot be read fails the download before its type is
/// set, as a file's does (`Curl_range`'s error returned, test 1449).
#[test]
fn an_unreadable_range_fails_the_download() {
    let control = logged_in(&[b"229 Entering Extended Passive Mode (|||8022|)\r\n"]);
    let file = data(b"");
    let mut m = serving(&[&control], &[&file]);
    let (id, _body, text) = added(&mut m, URL, |o| o.range = Some(b"5-3".to_vec()));
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let sent = received(&control);
    assert_eq!(result, Err(ErrorKind::RangeError), "{}", text.text());
    assert!(!sent.contains("TYPE") && !sent.contains("RETR"), "{sent}");
}

/// Where a download resumes against the file's size: past its end fails,
/// at its end gets nothing, and a range of the last bytes restarts where
/// they start (`ftp_state_retr`).
#[test]
fn a_resume_is_checked_against_the_file_s_size() {
    let run = |set: &dyn Fn(&mut Options), then: &[&'static [u8]], file: &'static [u8]| {
        let mut replies: Vec<&'static [u8]> = vec![
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"213 5\r\n",
        ];
        replies.extend_from_slice(then);
        let control = logged_in(&replies);
        let file = data(file);
        let mut m = serving(&[&control], &[&file]);
        let (id, body, text) = added(&mut m, URL, |o| set(o));
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        (result, received(&control), got, text.text())
    };
    let at = |n: u64| {
        move |o: &mut Options| {
            o.resume = Some(crate::options::Resume::At(
                crate::options::ResumeOffset::new(n).unwrap(),
            ));
        }
    };
    let range = |r: &'static [u8]| move |o: &mut Options| o.range = Some(r.to_vec());

    let (result, sent, got, said) = run(&at(6), &[], b"");
    assert_eq!(result, Err(ErrorKind::BadDownloadResume), "{said}");
    assert!(
        said.contains("Offset (6) was beyond file size (5)"),
        "{said}"
    );
    assert!(sent.ends_with("SIZE f\r\n"), "{sent}");
    assert_eq!(got, b"");

    let (result, sent, got, said) = run(&at(5), &[], b"");
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        said.contains("File already completely downloaded"),
        "{said}"
    );
    assert!(sent.ends_with("SIZE f\r\n"), "{sent}");
    assert_eq!(got, b"");

    let meter = std::cell::RefCell::new(None);
    let (result, sent, got, said) = run(
        &|o| {
            range(b"-3")(o);
            *meter.borrow_mut() = Some(crate::progress::tests::metered_by(o));
        },
        &[b"350 restarting\r\n", b"150 here\r\n226 done\r\n"],
        b"llo",
    );
    assert_eq!(result, Ok(()), "{said}");
    // The meter says where the last bytes start.
    let from = crate::progress::tests::resumed_from(&meter.take().unwrap());
    assert_eq!(from.as_deref(), Some("2"));
    // A range's end not checked, the transfer is aborted, as in test 1057.
    assert!(
        sent.ends_with("SIZE f\r\nREST 2\r\nRETR f\r\nABOR\r\n"),
        "{sent}"
    );
    assert_eq!(got, b"llo");

    let (result, _, _, said) = run(
        &range(b"-3"),
        &[b"350 restarting\r\n", b"150 here\r\n226 done\r\n"],
        b"ll",
    );
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");

    let (result, sent, _, said) = run(&range(b"-6"), &[], b"");
    assert_eq!(result, Err(ErrorKind::BadDownloadResume), "{said}");
    assert!(
        said.contains("Offset (-6) was beyond file size (5)"),
        "{said}"
    );
    // The range's ABOR still said, as C says it.
    assert!(sent.ends_with("SIZE f\r\nABOR\r\n"), "{sent}");

    let (result, sent, _, said) = run(
        &range(b"-5"),
        &[b"350 restarting\r\n", b"150 here\r\n226 done\r\n"],
        b"hello",
    );
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        sent.ends_with("SIZE f\r\nREST 0\r\nRETR f\r\nABOR\r\n"),
        "{sent}"
    );

    let (result, _, _, said) = run(
        &at(2),
        &[b"350 restarting\r\n", b"150 here\r\n226 done\r\n"],
        b"ll",
    );
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
}

/// An upload resumed at an offset appends what is past it with no SIZE
/// asked, and one resumed at the end of nothing stored stores it all
/// (`ftp_state_ul_setup`).
#[test]
fn an_upload_resumed_at_an_offset_appends_past_it() {
    let run = |resume, then: &[&'static [u8]]| {
        let mut replies: Vec<&'static [u8]> = vec![
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
        ];
        replies.extend_from_slice(then);
        let control = logged_in(&replies);
        let file = Conversation::replies(&[], false);
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.method = crate::options::Method::Upload;
            o.resume = Some(resume);
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(b"upload".to_vec()).unwrap(),
            );
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        (received(&control), file.received())
    };
    let two = crate::options::Resume::At(crate::options::ResumeOffset::new(2).unwrap());
    let (sent, stored) = run(two, &[b"150 go on\r\n226 stored\r\n"]);
    assert!(sent.ends_with("TYPE I\r\nAPPE f\r\n"), "{sent}");
    assert_eq!(stored, b"load");
    let (sent, stored) = run(
        crate::options::Resume::AtEnd,
        &[b"213 0\r\n", b"150 go on\r\n226 stored\r\n"],
    );
    assert!(sent.ends_with("TYPE I\r\nSIZE f\r\nSTOR f\r\n"), "{sent}");
    assert_eq!(stored, b"upload");
}

/// An upload's reader is traced as set when the body is first read, once
/// its data connection is up, with the size left past a resume point: C
/// makes it only then (`Curl_client_read`).
#[test]
fn an_upload_s_reader_is_traced_as_its_body_is_first_read() {
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"150 go on\r\n226 stored\r\n",
    ]);
    let file = Conversation::replies(&[], false);
    let mut m = serving(&[&control], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"read,ftp", |o| {
        o.method = crate::options::Method::Upload;
        o.resume = Some(crate::options::Resume::At(
            crate::options::ResumeOffset::new(2).unwrap(),
        ));
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"upload".to_vec()).unwrap(),
        );
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let text = text.text();
    assert_eq!(result, Ok(()), "{text}");
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle}: {text}"))
    };
    let set = at("[READ] add buf reader, len=6 -> 0\n");
    assert!(at("ftp_initiate_transfer()") < set, "{text}");
    assert_eq!(text.matches("add buf reader").count(), 1, "{text}");
}

/// Gives nothing.
struct Empty;

impl crate::handler::ReadHandler for Empty {
    fn read(&self, _: &mut crate::multi::TransferCx<'_>, _: &mut [u8]) -> crate::handler::Read {
        crate::handler::Read::Eof
    }
}

/// An active download offering an address it names resolves it, saying
/// so only if the resolver's cache held it (`ftp_port_resolve_host`,
/// `Curl_resolv_blocking`).
#[test]
fn an_active_download_resolves_the_address_it_offers() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let (mut m, _) = serving_active(&[&control], &[&data]);
    let (id, body, text) = added(&mut m, URL, |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"127.0.0.1".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    // Not cached: the control connection's lookup was for its port.
    assert!(!said.contains("was found in DNS cache"), "{said}");
    assert!(
        received(&control).contains("EPRT |1|127.0.0.1|40001|\r\n"),
        "{}",
        received(&control)
    );
}

/// A transfer given up while it waits for the server to connect closes
/// the listening socket, and the control connection, being premature
/// (`ftp_done`, `close_secondarysocket`).
#[test]
fn a_transfer_given_up_closes_its_listening_socket() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let (mut m, counted) = serving_active(&[&control], &[]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    for _ in 0..30 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(received(&control).ends_with("RETR f\r\n"), "{said}");
    assert_eq!(counted.open(), 2, "the control connection and the listener");
    m.remove(id, &mut NoEvents).unwrap();
    // Given up, the control connection is not kept either.
    for _ in 0..10 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert_eq!(counted.open(), 0, "{said}");
    drop(m);
}

/// The size a download expects: the one SIZE gave, else the one in the
/// 150 or 125 that starts it, none for ASCII or with content lengths
/// ignored, and at most a range's (`ftp_state_get_resp`).
#[test]
fn a_download_expects_the_size_it_was_told() {
    let run = |url: &str, size: &'static [u8], start: &'static [u8], set: &dyn Fn(&mut Options)| {
        // No SIZE is asked for ASCII or with content lengths ignored.
        let mut replies: Vec<&'static [u8]> = vec![
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 type\r\n",
        ];
        if !size.is_empty() {
            replies.push(size);
        }
        replies.push(start);
        let control = logged_in(&replies);
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, url, |o| set(o));
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, text.text())
    };
    let none = |_: &mut Options| {};
    let size_of = |said: &str| {
        said.lines()
            .find_map(|l| l.strip_prefix("Getting file with size: "))
            .map(str::to_owned)
    };
    let told = b"150 Opening BINARY connection for f (5 bytes)\r\n226 done\r\n";
    let told_more = b"150 Opening BINARY connection for f (7 bytes)\r\n226 done\r\n";

    // No SIZE: the 150's.
    let (result, said) = run(URL, b"500 no\r\n", told, &none);
    assert_eq!(
        (result, size_of(&said)),
        (Ok(()), Some("5".into())),
        "{said}"
    );
    let (result, said) = run(URL, b"500 no\r\n", told_more, &none);
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    // Not another reply's, read with the 150 (test 4036).
    let (result, said) = run(
        URL,
        b"500 no\r\n",
        b"150 Opening\r\n226 Transfer complete. 1,234 bytes transferred.\r\n",
        &none,
    );
    assert_eq!(
        (result, size_of(&said)),
        (Ok(()), Some("-1".into())),
        "{said}"
    );
    // The same from a 125.
    let (result, said) = run(
        URL,
        b"500 no\r\n",
        b"125 Opening (5 bytes)\r\n226 done\r\n",
        &none,
    );
    assert_eq!(
        (result, size_of(&said)),
        (Ok(()), Some("5".into())),
        "{said}"
    );
    // SIZE's, whatever the 150 says; but SIZE's 0 or less is no size.
    let (result, said) = run(URL, b"213 5\r\n", told_more, &none);
    assert_eq!(
        (result, size_of(&said)),
        (Ok(()), Some("5".into())),
        "{said}"
    );
    let (result, said) = run(URL, b"213 0\r\n", told, &none);
    assert_eq!(
        (result, size_of(&said)),
        (Ok(()), Some("5".into())),
        "{said}"
    );
    let (_, said) = run(URL, b"213 1\r\n", told, &none);
    assert_eq!(size_of(&said), Some("1".into()), "{said}");
    // ASCII sizes are not the bytes that come.
    let ascii = "ftp://127.0.0.1:PORT/f;type=a";
    let (result, said) = run(ascii, b"", told_more, &none);
    assert_eq!(
        (result, size_of(&said)),
        (Ok(()), Some("-1".into())),
        "{said}"
    );
    // Content lengths ignored: the 150's is not read.
    let ignore = |o: &mut Options| o.http.ignore_content_length = true;
    let (result, said) = run(URL, b"", told_more, &ignore);
    assert_eq!(
        (result, size_of(&said)),
        (Ok(()), Some("-1".into())),
        "{said}"
    );
    // A range's end: at most its size.
    let range = |o: &mut Options| o.range = Some(b"0-1".to_vec());
    let (_, said) = run(URL, b"500 no\r\n", told, &range);
    assert_eq!(size_of(&said), Some("2".into()), "{said}");
    assert!(said.contains("Maxdownload = 2"), "{said}");
    let range = |o: &mut Options| o.range = Some(b"0-9".to_vec());
    let (_, said) = run(URL, b"500 no\r\n", told, &range);
    assert_eq!(size_of(&said), Some("5".into()), "{said}");
    assert!(said.contains("Maxdownload = 10"), "{said}");
    let (_, said) = run(URL, b"500 no\r\n", told, &none);
    assert!(said.contains("Maxdownload = -1"), "{said}");
}

/// A listing reads no size, says none, and a 450 to it is no failure;
/// a 550 fails a file as not found and a listing as not retrieved
/// (`ftp_state_get_resp`).
#[test]
fn a_listing_s_answers_are_read_as_c_reads_them() {
    let run = |url: &str, answer: &'static [u8]| {
        let mut replies: Vec<&'static [u8]> = vec![
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 type\r\n",
        ];
        if url.ends_with("/f") {
            replies.push(b"213 5\r\n");
        } else {
            replies.insert(0, b"250 there\r\n");
        }
        replies.push(answer);
        let control = logged_in(&replies);
        let list = data(b"hello");
        let mut m = serving(&[&control], &[&list]);
        let (id, body, text) = added(&mut m, url, |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        (result, got, text.text())
    };
    let dir = "ftp://127.0.0.1:PORT/d/";
    let (result, got, said) = run(dir, b"150 Here (7 bytes)\r\n226 done\r\n");
    assert_eq!((result, got), (Ok(()), b"hello".to_vec()), "{said}");
    assert!(!said.contains("Getting file with size"), "{said}");
    let (result, got, said) = run(dir, b"450 no files\r\n");
    assert_eq!((result, got), (Ok(()), vec![]), "{said}");
    let (result, _, said) = run(dir, b"550 no\r\n");
    assert_eq!(result, Err(ErrorKind::FtpCouldntRetrFile), "{said}");
    assert!(said.contains("RETR response: 550"), "{said}");
    let (result, _, said) = run(URL, b"550 no\r\n");
    assert_eq!(result, Err(ErrorKind::RemoteFileNotFound), "{said}");
    let (result, _, said) = run(URL, b"450 busy\r\n");
    assert_eq!(result, Err(ErrorKind::FtpCouldntRetrFile), "{said}");
}

/// Why an upload is refused is said before the login's state changes, as
/// the C build traces test 236.
#[test]
fn a_refused_upload_is_said_before_its_state_changes() {
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 type\r\n",
        b"550 denied\r\n",
    ]);
    let file = Conversation::replies(&[], false);
    let mut m = serving(&[&control], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"ftp", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"x".to_vec()).unwrap(),
        );
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::UploadFailed));
    let said = text.text();
    let at = |line: &str| said.find(line).unwrap_or_else(|| panic!("{line}: {said}"));
    assert!(
        at("Failed FTP upload: 550") < at("[STOR] -> [STOP]"),
        "{said}"
    );
}

/// An upload that fails before its file is stored knows the size it was
/// to have, and says none of it went, beside the failure it ends with
/// (`state.infilesize`, set as the transfer starts).
#[test]
fn an_upload_failing_before_its_store_says_nothing_went() {
    let mut replies = LOGIN_AND_SETUP[..4].to_vec();
    replies.push(b"550 no such directory\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let mut m = serving(&[&control], &[]);
    let (id, _, text) = added(&mut m, "ftp://127.0.0.1:PORT/d/f", |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"hello".to_vec()).unwrap(),
        );
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::RemoteAccessDenied), "{said}");
    assert!(
        said.contains("Uploaded unaligned file size (0 out of 5 bytes)"),
        "{said}"
    );
}

/// An upload refused fails with the server's code; one appended to an
/// empty body, or a body converted for ASCII or CRLF, is sent as such
/// (`ftp_state_stor_resp`, `ftp_state_ul_setup`). On Windows ASCII leaves
/// the body as it is, text's line end being CRLF there
/// (`CURL_PREFER_LF_LINEENDS`).
#[test]
fn an_upload_is_sent_as_its_options_say() {
    let run = |url: &str, body: &[u8], answer: &'static [u8], set: &dyn Fn(&mut Options)| {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 type\r\n",
            answer,
        ]);
        let file = Conversation::replies(&[], false);
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, url, |o| {
            o.method = crate::options::Method::Upload;
            o.upload = crate::options::UploadSource::Bytes(
                curl_alloc::TryArc::try_new(body.to_vec()).unwrap(),
            );
            set(o);
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, received(&control), file.received(), text.text())
    };
    let none = |_: &mut Options| {};
    let stored = b"150 go on\r\n226 stored\r\n";
    let (result, _, _, said) = run(URL, b"x", b"553 not allowed\r\n", &none);
    assert_eq!(result, Err(ErrorKind::UploadFailed), "{said}");
    assert!(said.contains("Failed FTP upload: 553"), "{said}");
    let append = |o: &mut Options| o.line.make_mut().unwrap().ftp.append = true;
    let (result, sent, _, said) = run(URL, b"", stored, &append);
    assert_eq!(result, Ok(()), "{said}");
    assert!(sent.ends_with("APPE f\r\n"), "{sent}");
    let (result, _, got, said) = run(URL, b"a\nb", stored, &none);
    assert_eq!((result, got), (Ok(()), b"a\nb".to_vec()), "{said}");
    let crlf = |o: &mut Options| o.crlf = true;
    let (result, _, got, said) = run(URL, b"a\nb", stored, &crlf);
    assert_eq!((result, got), (Ok(()), b"a\r\nb".to_vec()), "{said}");
    let ascii = "ftp://127.0.0.1:PORT/f;type=a";
    let (result, sent, got, said) = run(ascii, b"a\nb", stored, &none);
    let text: &[u8] = if cfg!(windows) { b"a\nb" } else { b"a\r\nb" };
    assert_eq!((result, got), (Ok(()), text.to_vec()), "{said}");
    assert!(sent.ends_with("TYPE A\r\nSTOR f\r\n"), "{sent}");
    let at = |n| crate::options::Resume::At(crate::options::ResumeOffset::new(n).unwrap());
    // A resume point past the end is no upload done but an error, of an
    // empty source too (tests 123 and 3630).
    let past = |o: &mut Options| o.resume = Some(at(7));
    for body in [&b"upload"[..], b""] {
        let (result, sent, got, said) = run(URL, body, b"", &past);
        assert_eq!(result, Err(ErrorKind::BadDownloadResume), "{said}");
        assert_eq!(got, b"");
        assert!(said.contains("Resume point beyond source size"), "{said}");
        assert!(sent.ends_with("TYPE I\r\n"), "{sent}");
    }
    let at_end = |o: &mut Options| o.resume = Some(at(6));
    let (result, sent, got, said) = run(URL, b"upload", b"", &at_end);
    assert_eq!((result, got), (Ok(()), vec![]), "{said}");
    assert!(said.contains("File already completely uploaded"), "{said}");
    assert!(sent.ends_with("TYPE I\r\n"), "{sent}");
}

/// The server's verdict on a download: 226 or 250 is success, 552 a
/// full disk, anything else a file not all moved (`ftp_done`).
#[test]
fn a_transfer_s_verdict_is_read_as_c_reads_it() {
    // The verdict comes with the 150, as the fake server answers each
    // command once.
    let run = |verdict: &[u8]| {
        let reply = [&b"150 here\r\n"[..], verdict].concat();
        let control = control(&[&reply]);
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, URL, |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, text.text())
    };
    assert_eq!(run(b"226 done\r\n").0, Ok(()));
    assert_eq!(run(b"250 done\r\n").0, Ok(()));
    let (result, said) = run(b"552 full\r\n");
    assert_eq!(result, Err(ErrorKind::RemoteDiskFull), "{said}");
    assert!(said.contains("Exceeded storage allocation"), "{said}");
    let (result, said) = run(b"451 aborted\r\n");
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    assert!(said.contains("server did not report OK, got 451"), "{said}");
}

/// A verdict that never comes fails the transfer in the server's time,
/// the control connection said to look dead, as nothing of it came, and
/// closed (`ftp_done`, `getftpresponse`).
#[test]
fn a_verdict_that_never_comes_times_out() {
    let run = || {
        let control = control(&[b"150 here\r\n"]);
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"ftp", |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, text.text())
    };
    let (result, said) = run();
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{said}");
    assert!(said.contains("control connection looks dead"), "{said}");
    // Out of time, C's blocking read returns without saying its end.
    assert!(said.contains("[FTP] getftpresponse start\n"), "{said}");
    assert!(!said.contains("getftpresponse ->"), "{said}");
    assert!(
        said.contains("closing connection #0") || said.contains("shutting down connection #0"),
        "{said}"
    );
}

/// A connection is kept for the next transfer after one that went well,
/// in the directory it was left in, and after a file the server has not
/// got; a failure of the connection's own closes it (`ftp_done`,
/// `ftp_done_path`, `ftp_done_status`).
#[test]
fn a_connection_is_kept_as_c_keeps_it() {
    let run = |first: &[&'static [u8]], second_reuses: bool| {
        let mut replies: Vec<&'static [u8]> = vec![
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            b"250 in d\r\n",
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"213 5\r\n",
        ];
        replies.extend_from_slice(first);
        let again: &[&'static [u8]] = &[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"213 5\r\n",
            b"150 here\r\n226 done\r\n",
        ];
        if second_reuses {
            replies.extend_from_slice(again);
        }
        let one = Conversation::replies(&replies, false).greeting();
        let mut fresh: Vec<&'static [u8]> = vec![
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            b"250 in d\r\n",
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
        ];
        fresh.extend_from_slice(&again[1..]);
        let two = Conversation::replies(&fresh, false).greeting();
        let (a, b) = (data(b"hello"), data(b"hello"));
        let mut m = serving(&[&one, &two], &[&a, &b]);
        let mut results = Vec::new();
        let mut said = String::new();
        for _ in 0..2 {
            let (id, _, text) = added(&mut m, "ftp://127.0.0.1:PORT/d/f", |_| {});
            results.push(drive_to_completion(&mut m, id, &mut NoEvents).unwrap());
            said.push_str(&text.text());
            m.remove(id, &mut NoEvents).unwrap();
        }
        (results, received(&one), received(&two), said)
    };
    // Success: the second goes on the same connection, no CWD again.
    let (results, one, two, said) = run(&[b"150 here\r\n226 done\r\n"], true);
    assert_eq!(results, [Ok(()), Ok(())], "{said}");
    assert!(
        said.contains("Remembering we are in directory \"d/\""),
        "{said}"
    );
    assert!(
        said.contains("Request has same path as previous transfer"),
        "{said}"
    );
    assert!(
        one.ends_with("RETR f\r\nEPSV\r\nSIZE f\r\nRETR f\r\n"),
        "{one}"
    );
    assert_eq!(two, "", "{said}");
    // A file not there: the same.
    let (results, one, two, said) = run(&[b"550 not here\r\n"], true);
    assert_eq!(
        results,
        [Err(ErrorKind::RemoteFileNotFound), Ok(())],
        "{said}"
    );
    assert!(
        one.ends_with("RETR f\r\nEPSV\r\nSIZE f\r\nRETR f\r\n"),
        "{one}"
    );
    assert_eq!(two, "", "{said}");
    // A verdict not read: the connection goes, the next logs in again.
    let (results, _, two, said) = run(&[b"150 here\r\n"], false);
    assert_eq!(
        results,
        [Err(ErrorKind::OperationTimedout), Ok(())],
        "{said}"
    );
    assert!(two.starts_with("USER anonymous\r\n"), "{two}");
    assert!(two.contains("CWD d\r\n"), "{two}");
}

/// A failure that leaves the control connection's state unknown, such as
/// a command before the transfer refused, closes it: the next transfer
/// logs in again (`ftp_done`, "FTP ended with bad error code").
#[test]
fn a_bad_failure_closes_the_control_connection() {
    let one = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"500 no SITE\r\n",
    ]);
    let two = control(&[b"150 here\r\n226 done\r\n"]);
    let (a, b) = (data(b""), data(b"hello"));
    let mut m = serving(&[&one, &two], &[&a, &b]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.line
            .make_mut()
            .unwrap()
            .prequote
            .set([&b"SITE x"[..]])
            .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::QuoteError), "{}", text.text());
    m.remove(id, &mut NoEvents).unwrap();
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert!(
        received(&two).starts_with("USER anonymous\r\n"),
        "{}",
        received(&two)
    );
}

/// The FTP component traces each change of state by C's names for them,
/// none for a state set again, and the transfer's start once
/// (`_ftp_state`, `ftp_initiate_transfer`).
#[test]
fn the_states_are_traced_by_c_s_names() {
    let control = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&control], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"ftp", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    let states: Vec<&str> = said
        .lines()
        .filter_map(|l| l.strip_prefix("[FTP] "))
        .filter(|l| l.contains("] -> ["))
        .collect();
    assert_eq!(
        states,
        [
            "[STOP] -> [WAIT220]",
            "[WAIT220] -> [USER]",
            "[USER] -> [PASS]",
            "[PASS] -> [PWD]",
            "[PWD] -> [STOP]",
            "[STOP] -> [PASV]",
            "[PASV] -> [STOP]",
            "[STOP] -> [RETR_TYPE]",
            "[RETR_TYPE] -> [RETR_SIZE]",
            "[RETR_SIZE] -> [RETR]",
            "[RETR] -> [STOP]",
        ],
        "{said}"
    );
    assert_eq!(said.matches("ftp_initiate_transfer()").count(), 1, "{said}");
}

/// An upload resumed further in than one read reaches skips its body in
/// reads of 4 KiB, and one of no known size fails if it ends first
/// (`ftp_state_ul_setup`).
#[test]
fn an_upload_resumed_far_in_skips_its_body_in_pieces() {
    let body: Vec<u8> = (0..6000u32).map(|i| (i % 251) as u8).collect();
    let run = |from: u64, source: crate::options::UploadSource, then: &[&'static [u8]]| {
        let mut replies: Vec<&'static [u8]> = vec![
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
        ];
        replies.extend_from_slice(then);
        let control = logged_in(&replies);
        let file = Conversation::replies(&[], false);
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.method = crate::options::Method::Upload;
            o.resume = Some(crate::options::Resume::At(
                crate::options::ResumeOffset::new(from).unwrap(),
            ));
            o.upload = source;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, file.received(), text.text())
    };
    let bytes = curl_alloc::TryArc::try_new(body.clone()).unwrap();
    let bytes = crate::options::UploadSource::Bytes(bytes);
    let (result, stored, said) = run(5000, bytes, &[b"150 go on\r\n226 stored\r\n"]);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(stored, body[5000..]);
    let unsized_source = crate::options::UploadSource::Read {
        handler: Handler::read(Empty).unwrap(),
        rewind: None,
        size: None,
    };
    let (result, stored, said) = run(7000, unsized_source, &[]);
    assert_eq!(result, Err(ErrorKind::FtpCouldntUseRest), "{said}");
    assert!(said.contains("Failed to read data"), "{said}");
    assert_eq!(stored, b"");
}

/// The directory the login started in is reported, and still is for a
/// transfer on the same handle that reuses the connection without
/// asking again (`CURLINFO_FTP_ENTRY_PATH`, `most_recent_ftp_entrypath`).
#[test]
fn the_entry_path_is_reported_after_reuse() {
    let control = control(&[
        b"150 here\r\n226 done\r\n",
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    let (a, b) = (data(b"hello"), data(b"hello"));
    let mut m = serving(&[&control], &[&a, &b]);
    let (id, _, text) = added(&mut m, URL, |_| {});
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    let removed = m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(
        removed.easy.report().ftp_entry_path(),
        Some(&b"/"[..]),
        "{}",
        text.text()
    );
    let mut e = removed.easy;
    e.options_mut().output.verbose = true;
    let (id, _, text) = added_easy(&mut m, URL, *e, |_| {});
    assert_eq!(
        drive_to_completion(&mut m, id, &mut NoEvents).unwrap(),
        Ok(())
    );
    let removed = m.remove(id, &mut NoEvents).unwrap();
    assert!(
        received(&control).matches("PWD").count() == 1,
        "{}",
        received(&control)
    );
    assert_eq!(
        removed.easy.report().ftp_entry_path(),
        Some(&b"/"[..]),
        "{}",
        text.text()
    );
}

/// An upload over HTTP answered 303 goes on as a GET (`state.httpreq`):
/// sent to an FTP server, that downloads the file named and is given
/// nothing of the upload. Answered 302, an upload stays one (`state.upload`
/// as each request is made; run on the C build, both).
#[test]
fn an_upload_a_303_turned_into_a_get_downloads_from_ftp() {
    use crate::options::{Follow, Method, UploadSource};
    for (code, downloads) in [("303 See Other", true), ("302 Moved", false)] {
        let moved = format!(
            "HTTP/1.1 {code}\r\nLocation: ftp://127.0.0.1:{PORT}/f\r\nConnection: close\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let http = Conversation::new(moved.as_bytes(), true);
        let mut replies: Vec<&'static [u8]> = vec![
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            b"229 ok (|||8022|)\r\n",
            b"200 binary\r\n",
        ];
        if downloads {
            replies.push(b"213 5\r\n");
        }
        replies.push(b"150 go\r\n");
        let control = Conversation::replies(&replies, false).greeting();
        let mut m = serving(&[&http, &control], &[]);
        let (id, _, text) = added(&mut m, "http://127.0.0.1:PORT/a", |o| {
            o.method = Method::Upload;
            o.upload = UploadSource::Bytes(curl_alloc::TryArc::try_new(b"mine".to_vec()).unwrap());
            o.http.follow = Follow::All;
        });
        let _ended = drive_to_completion(&mut m, id, &mut NoEvents);
        let sent = received(&control);
        assert_eq!(
            sent.contains("RETR f\r\n"),
            downloads,
            "{sent}{}",
            text.text()
        );
        assert_eq!(
            sent.contains("STOR f\r\n"),
            !downloads,
            "{sent}{}",
            text.text()
        );
    }
}

/// The FTP account and the command in place of `USER` are what the
/// application said for the first origin: a server a redirect from HTTP
/// on another host leads to is sent neither, as it is not sent the
/// login, unless the application lets its credentials follow anywhere
/// (`CURLOPT_UNRESTRICTED_AUTH`). C reads both from the options and sends
/// them to any server that asks (DIVERGENCE.md).
#[test]
fn a_redirect_s_ftp_server_is_sent_no_account_or_alternative() {
    use crate::options::{Follow, Login, Protocols};
    let run = |replies: &[&'static [u8]], unrestricted: bool| {
        let moved = format!(
            "HTTP/1.1 302 Moved\r\nLocation: ftp://other.test:{PORT}/f\r\nConnection: close\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let http = Conversation::new(moved.as_bytes(), true);
        let mut all: Vec<&'static [u8]> = vec![b"220 hi\r\n"];
        all.extend_from_slice(replies);
        let control = Conversation::replies(&all, false).greeting();
        let mut m = serving(&[&http, &control], &[]);
        let entry = format!("other.test:{PORT}:127.0.0.1");
        let (id, _, text) = added(&mut m, "http://first.test:PORT/a", |o| {
            o.method = crate::options::Method::Head;
            o.http.follow = Follow::All;
            o.http.unrestricted_auth = unrestricted;
            o.schemes.make_mut().unwrap().redirect = Protocols::of(&["ftp"]).unwrap();
            o.resolve
                .set([
                    format!("first.test:{PORT}:127.0.0.1").as_bytes(),
                    entry.as_bytes(),
                ])
                .unwrap();
            *o.login.make_mut().unwrap() = Login::from_pair(b"user:secret").unwrap();
            let ftp = &mut o.line.make_mut().unwrap().ftp;
            ftp.account = Some(crate::options::ForOrigin::new(b"my acct".to_vec()));
            ftp.alternative_to_user = Some(crate::options::ForOrigin::new(b"SITE login".to_vec()));
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, received(&control), text.text())
    };
    let rest: [&'static [u8]; 4] = [
        b"257 \"/\" is it\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"350 restarting\r\n",
    ];
    let mut asks: Vec<&'static [u8]> =
        vec![b"331 password?\r\n", b"332 account?\r\n", b"230 in\r\n"];
    asks.extend_from_slice(&rest);
    let (result, sent, said) = run(&asks[..2], false);
    assert_eq!(result, Err(ErrorKind::LoginDenied), "{said}");
    assert!(said.contains("ACCT requested but none available"), "{said}");
    assert_eq!(sent, "USER anonymous\r\nPASS ftp@example.com\r\n");
    let (result, sent, said) = run(&[b"530 no\r\n"], false);
    assert_eq!(result, Err(ErrorKind::LoginDenied), "{said}");
    assert!(said.contains("Access denied: 530"), "{said}");
    assert_eq!(sent, "USER anonymous\r\n");
    // Let follow, both go: the login the redirect's URL names, here none.
    let (result, sent, said) = run(&asks, true);
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        sent.starts_with("USER user\r\nPASS secret\r\nACCT my acct\r\n"),
        "{sent}"
    );
    let mut refused: Vec<&'static [u8]> = vec![b"530 no\r\n", b"230 in\r\n"];
    refused.extend_from_slice(&rest);
    let (result, sent, said) = run(&refused, true);
    assert_eq!(result, Ok(()), "{said}");
    assert!(sent.starts_with("USER user\r\nSITE login\r\n"), "{sent}");
}

/// The login's other ways: an account when the server asks for one, and
/// the application's command in place of `USER` when it is refused; a
/// control byte in either refused, as it would end the command
/// (`ftp_state_user_resp`, `ftp_has_ctrl`).
#[test]
fn a_login_takes_an_account_or_an_alternative() {
    let run = |replies: &[&'static [u8]], set: &dyn Fn(&mut crate::options::Ftp)| {
        let mut all: Vec<&'static [u8]> = vec![b"220 hi\r\n"];
        all.extend_from_slice(replies);
        let control = Conversation::replies(&all, false).greeting();
        let mut m = serving(&[&control], &[]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.method = crate::options::Method::Head;
            set(&mut o.line.make_mut().unwrap().ftp);
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, received(&control), text.text())
    };
    let rest: [&'static [u8]; 4] = [
        b"257 \"/\" is it\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"350 restarting\r\n",
    ];
    let account = |a: &'static [u8]| {
        move |f: &mut crate::options::Ftp| {
            f.account = Some(crate::options::ForOrigin::new(a.to_vec()))
        }
    };
    let mut asks: Vec<&'static [u8]> =
        vec![b"331 password?\r\n", b"332 account?\r\n", b"230 in\r\n"];
    asks.extend_from_slice(&rest);
    let (result, sent, said) = run(&asks, &account(b"my acct"));
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        sent.starts_with("USER anonymous\r\nPASS ftp@example.com\r\nACCT my acct\r\nPWD\r\n"),
        "{sent}"
    );
    let (result, _, said) = run(&asks[..2], &|_| {});
    assert_eq!(result, Err(ErrorKind::LoginDenied), "{said}");
    assert!(said.contains("ACCT requested but none available"), "{said}");
    for bad in [&b"a\x01b"[..], b"a\x1fb", b"\x00"] {
        let bad: &'static [u8] = Box::leak(bad.to_vec().into_boxed_slice());
        let (result, sent, said) = run(&asks[..2], &account(bad));
        assert_eq!(result, Err(ErrorKind::BadFunctionArgument), "{said}");
        assert!(said.contains("Control byte in FTP account"), "{said}");
        assert!(!sent.contains("ACCT"), "{sent}");
    }

    let alternative = |a: &'static [u8]| {
        move |f: &mut crate::options::Ftp| {
            f.alternative_to_user = Some(crate::options::ForOrigin::new(a.to_vec()))
        }
    };
    let mut refused: Vec<&'static [u8]> = vec![b"530 no\r\n", b"230 in\r\n"];
    refused.extend_from_slice(&rest);
    let (result, sent, said) = run(&refused, &alternative(b"SITE login"));
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        sent.starts_with("USER anonymous\r\nSITE login\r\nPWD\r\n"),
        "{sent}"
    );
    let (result, sent, said) = run(
        &[b"530 no\r\n", b"530 still no\r\n"],
        &alternative(b"SITE login"),
    );
    assert_eq!(result, Err(ErrorKind::LoginDenied), "{said}");
    assert!(said.contains("Access denied: 530"), "{said}");
    assert!(sent.ends_with("SITE login\r\n"), "{sent}");
    let (result, _, said) = run(&[b"530 no\r\n"], &alternative(b"SITE\x0alogin"));
    assert_eq!(result, Err(ErrorKind::BadFunctionArgument), "{said}");
    assert!(
        said.contains("Control byte in FTP alternative-to-user command"),
        "{said}"
    );
    let (result, _, said) = run(&[b"530 no\r\n"], &|_| {});
    assert_eq!(result, Err(ErrorKind::LoginDenied), "{said}");
}

/// While an active transfer waits for the server to connect, an answer
/// on the control connection ends the wait: a refusal fails the accept,
/// another answer is weird (`ftp_check_ctrl_on_data_wait`).
#[test]
fn an_answer_while_waiting_to_be_connected_ends_the_wait() {
    let run = |answer: &'static [u8]| {
        let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
        replies.push(answer);
        let control = Conversation::replies(&replies, false).greeting();
        let (mut m, _) = serving_active(&[&control], &[]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, text.text())
    };
    // The 150 says go on; what follows it before the server connects
    // ends the wait.
    let (result, said) = run(b"150 here\r\n425 cannot connect\r\n");
    assert_eq!(result, Err(ErrorKind::FtpAcceptFailed), "{said}");
    assert!(
        said.contains("Ctrl conn has data while waiting for data conn"),
        "{said}"
    );
    assert!(said.contains("FTP code: 425"), "{said}");
    let (result, said) = run(b"150 here\r\n399 odd\r\n");
    assert_eq!(result, Err(ErrorKind::WeirdServerReply), "{said}");
    assert!(said.contains("FTP code: 399"), "{said}");
    // The verdict read ahead of the data: the wait goes on, here until
    // the transfer's time is up.
    let (result, said) = run(b"150 here\r\n226 done\r\n");
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{said}");
    assert!(said.contains("Got 226 before data activity"), "{said}");
    assert!(!said.contains("FTP code"), "{said}");
}

/// A reused control connection that fails the request's first command
/// as it is sent had nothing back for it: the request is made again on
/// a fresh connection (`mstate_process_do`, `Curl_retry_request`).
#[test]
fn a_reused_connection_that_died_is_retried_on_a_fresh_one() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    // The seven commands of the first transfer go; the next fails.
    let dying = Conversation::replies(&replies, false)
        .greeting()
        .breaking_after(7);
    let fresh = control(&[b"150 here\r\n226 done\r\n"]);
    let (a, b) = (data(b"hello"), data(b"hello"));
    let mut m = serving(&[&dying, &fresh], &[&a, &b]);
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    m.remove(id, &mut NoEvents).unwrap();
    let (id, body, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    assert!(
        said.contains("Reusing existing ftp: connection with host 127.0.0.1\n"),
        "{said}"
    );
    assert!(
        said.contains("Connection died, retrying a fresh connect (retry count: 1)"),
        "{said}"
    );
    assert_eq!(received(&fresh), COMMANDS);
}

/// A data connection that fails on a reused control connection fails the
/// transfer: the answers that came before it are something received,
/// so it is not made again (`mstate_process_performing`,
/// `Curl_retry_request`).
#[test]
fn a_failed_read_after_answers_came_is_not_retried() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    replies.extend_from_slice(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    let one = Conversation::replies(&replies, false).greeting();
    let fresh = control(&[b"150 here\r\n226 done\r\n"]);
    let reset = Conversation::replies(&[], false).resetting();
    let (a, c) = (data(b"hello"), data(b"hello"));
    let mut m = serving(&[&one, &fresh], &[&a, &reset, &c]);
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    m.remove(id, &mut NoEvents).unwrap();
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::RecvError), "{said}");
    assert!(said.contains("Reusing existing ftp: connection"), "{said}");
    assert!(!said.contains("Connection died"), "{said}");
    assert_eq!(received(&fresh), "", "{said}");
}

/// An upload, or a request for no body, on a reused control connection
/// that fails its first command is not made again: C retries a request
/// outside HTTP's only when it waits for a body (`Curl_retry_request`).
#[test]
fn a_request_with_no_body_to_come_is_not_retried() {
    let run = |set: &dyn Fn(&mut Options)| {
        let mut replies = LOGIN_AND_SETUP.to_vec();
        replies.push(b"150 here\r\n226 done\r\n");
        let dying = Conversation::replies(&replies, false)
            .greeting()
            .breaking_after(7);
        let fresh = control(&[b"150 here\r\n226 done\r\n"]);
        let (a, b) = (data(b"hello"), data(b"hello"));
        let mut m = serving(&[&dying, &fresh], &[&a, &b]);
        let (id, _, text) = added(&mut m, URL, |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        m.remove(id, &mut NoEvents).unwrap();
        let (id, _, text) = added(&mut m, URL, |o| set(o));
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, received(&fresh), text.text())
    };
    let upload = |o: &mut Options| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"x".to_vec()).unwrap(),
        );
    };
    let no_body = |o: &mut Options| o.method = crate::options::Method::Head;
    for set in [&upload as &dyn Fn(&mut Options), &no_body] {
        let (result, fresh, said) = run(set);
        assert_eq!(result, Err(ErrorKind::SendError), "{said}");
        assert!(!said.contains("Connection died"), "{said}");
        assert_eq!(fresh, "", "{said}");
    }
}

/// A multi dropped while a transfer's data connection is open closes it
/// with its control connection.
#[test]
fn a_multi_dropped_mid_transfer_closes_the_data_connection() {
    let talk = control(&[b"150 here\r\n"]);
    let file = Conversation::replies(&[b"hel"], false).greeting();
    let (mut m, net) = counting(&[&talk], &[&file]);
    let (_id, body, text) = added(&mut m, URL, |_| {});
    for _ in 0..30 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert_eq!(*body.0.lock().unwrap(), b"hel", "{}", text.text());
    assert_eq!(net.open(), 2, "{}", text.text());
    drop(m);
    assert_eq!(net.open(), 0, "{}", text.text());
}

/// The directories to the file are entered one `CWD` at a time; one
/// refused is made with `MKD` if asked, once, then entered; with retries
/// asked, a `MKD` refused is let pass once for the `CWD` to be tried
/// again; otherwise a refusal fails the transfer (`ftp_state_cwd`,
/// `ftp_state_mkd_resp`).
#[test]
fn directories_are_entered_and_made_as_c_does() {
    use crate::options::CreateDirs;
    let run = |replies: &[&'static [u8]], create: CreateDirs| {
        let mut all = replies.to_vec();
        all.extend_from_slice(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"213 5\r\n",
            b"150 here\r\n226 done\r\n",
        ]);
        let control = logged_in(&all);
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, "ftp://127.0.0.1:PORT/a/b/f", |o| {
            o.line.make_mut().unwrap().ftp.create_dirs = create;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let sent = received(&control);
        let after_pwd = sent.split_once("PWD\r\n").unwrap().1.to_owned();
        (result, after_pwd, text.text())
    };
    let tail = "EPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n";
    let ok: &[u8] = b"250 ok\r\n";
    let no: &[u8] = b"550 no\r\n";
    let made: &[u8] = b"257 made\r\n";
    // Each in turn.
    let (result, sent, said) = run(&[ok, ok], CreateDirs::No);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(sent, format!("CWD a\r\nCWD b\r\n{tail}"));
    // Refused, not to be made.
    let (result, sent, said) = run(&[ok, no], CreateDirs::No);
    assert_eq!(result, Err(ErrorKind::RemoteAccessDenied), "{said}");
    assert!(
        said.contains("Server denied you to change to the given directory"),
        "{said}"
    );
    assert_eq!(sent, "CWD a\r\nCWD b\r\n");
    // Made, then entered, at the depth it was refused.
    let (result, sent, said) = run(&[ok, no, made, ok], CreateDirs::Create);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(sent, format!("CWD a\r\nCWD b\r\nMKD b\r\nCWD b\r\n{tail}"));
    let (result, sent, said) = run(&[no, made, ok, ok], CreateDirs::Create);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(sent, format!("CWD a\r\nMKD a\r\nCWD a\r\nCWD b\r\n{tail}"));
    // A refused MKD fails, unless retries are asked: then the CWD is
    // tried again, and a second refusal of it fails.
    let (result, sent, said) = run(&[no, no], CreateDirs::Create);
    assert_eq!(result, Err(ErrorKind::RemoteAccessDenied), "{said}");
    assert!(said.contains("Failed to MKD dir: 550"), "{said}");
    assert_eq!(sent, "CWD a\r\nMKD a\r\n");
    let (result, sent, said) = run(&[no, no, ok, ok], CreateDirs::Retry);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(sent, format!("CWD a\r\nMKD a\r\nCWD a\r\nCWD b\r\n{tail}"));
    let (result, sent, said) = run(&[no, no, no], CreateDirs::Retry);
    assert_eq!(result, Err(ErrorKind::RemoteAccessDenied), "{said}");
    assert!(
        said.contains("Server denied you to change to the given directory"),
        "{said}"
    );
    assert_eq!(sent, "CWD a\r\nMKD a\r\nCWD a\r\n");
}

/// `AUTH` refused is asked once more of the other kind, `SSL` first
/// unless `TLS` is asked to be; refused twice, the login goes on in the
/// clear if TLS is only tried, and fails if it is required; an answer
/// with more after it, which was not under TLS, is refused
/// (`ftp_state_auth_resp`).
#[test]
fn a_refused_auth_is_asked_again_then_given_up_as_c_does() {
    use crate::options::{SslAuth, UseSsl};
    use crate::tls::fake::FakeTls;
    let run = |replies: &[&'static [u8]], use_ssl: UseSsl, auth: SslAuth| {
        let control = Conversation::replies(replies, false).greeting();
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap();
        let (id, body, text) = added_with(&mut m, URL, Some(libraries), |o| {
            let line = o.line.make_mut().unwrap();
            line.use_ssl = use_ssl;
            line.ftp.ssl_auth = auth;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        (result, got, received(&control), text.text())
    };
    let mut refused: Vec<&'static [u8]> = vec![b"220 hi\r\n", b"500 no\r\n", b"500 no\r\n"];
    refused.extend_from_slice(&LOGIN_AND_SETUP[1..]);
    refused.push(b"150 here\r\n226 done\r\n");
    // Tried: on in the clear.
    let (result, got, sent, said) = run(&refused, UseSsl::Try, SslAuth::Default);
    assert_eq!((result, got), (Ok(()), b"hello".to_vec()), "{said}");
    assert_eq!(sent, format!("AUTH SSL\r\nAUTH TLS\r\n{COMMANDS}"));
    let (result, _, sent, said) = run(&refused, UseSsl::Try, SslAuth::Ssl);
    assert_eq!(result, Ok(()), "{said}");
    assert!(sent.starts_with("AUTH SSL\r\nAUTH TLS\r\nUSER"), "{sent}");
    let (result, _, sent, said) = run(&refused, UseSsl::Try, SslAuth::Tls);
    assert_eq!(result, Ok(()), "{said}");
    assert!(sent.starts_with("AUTH TLS\r\nAUTH SSL\r\nUSER"), "{sent}");
    // Required: no login in the clear.
    for required in [UseSsl::Control, UseSsl::All] {
        let (result, _, sent, said) = run(&refused, required, SslAuth::Default);
        assert_eq!(result, Err(ErrorKind::UseSslFailed), "{said}");
        assert_eq!(sent, "AUTH SSL\r\nAUTH TLS\r\n");
    }
    // Taken, but with an answer after it in the same read.
    let (result, _, sent, said) = run(
        &[b"220 hi\r\n", b"234 go on\r\n220 more\r\n"],
        UseSsl::Try,
        SslAuth::Default,
    );
    assert_eq!(result, Err(ErrorKind::WeirdServerReply), "{said}");
    assert_eq!(sent, "AUTH SSL\r\n");
}

/// `AUTH` taken with 234 or 334 puts TLS on the control connection and
/// logs in over it, `PBSZ` and `PROT` asked after; a `PROT` refused
/// leaves the data in the clear when TLS is only tried
/// (`ftp_state_auth_resp`, `ftp_state_prot_resp`).
#[test]
fn an_auth_taken_puts_tls_on_the_control_connection() {
    use crate::options::UseSsl;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    for taken in [&b"234 go on\r\n"[..], b"334 go on\r\n"] {
        let control = [
            b"220 hi\r\n".to_vec(),
            taken.to_vec(),
            WELCOME.to_vec(),
            tls(b"331 password?\r\n"),
            tls(b"230 in\r\n"),
            tls(b"200 PBSZ\r\n"),
            tls(b"500 no PROT\r\n"),
            tls(b"257 \"/\" is it\r\n"),
            tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
            tls(b"200 binary\r\n"),
            tls(b"213 5\r\n"),
            tls(b"150 here\r\n226 done\r\n"),
            // The next transfer's on the connection.
            tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
            tls(b"213 5\r\n"),
            tls(b"150 here\r\n226 done\r\n"),
        ];
        let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
        let control = Conversation::replies(&control, false).per_send().greeting();
        let (file, again) = (data(b"hello"), data(b"again"));
        let mut m = serving(&[&control], &[&file, &again]);
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap();
        let (id, body, text) = added_with(&mut m, URL, Some(libraries.clone()), |o| {
            o.line.make_mut().unwrap().use_ssl = UseSsl::Try;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        assert_eq!(*body.0.lock().unwrap(), b"hello", "{said}");
        assert!(control.received().starts_with(b"AUTH SSL\r\n"), "{said}");
        assert_eq!(backend.log().handshakes, 1, "{said}");
        // Reused, it is said to have TLS its scheme does not ask for.
        m.remove(id, &mut NoEvents).unwrap();
        let (id, body, text) = added_with(&mut m, URL, Some(libraries), |o| {
            o.line.make_mut().unwrap().use_ssl = UseSsl::Try;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        assert_eq!(*body.0.lock().unwrap(), b"again", "{said}");
        let line = "Reusing existing ftp: connection (upgraded to SSL) with host 127.0.0.1\n";
        assert!(said.contains(line), "{said}");
    }
}

/// An active download offers its socket with `EPRT`, unless told not
/// to, and with `PORT` once `EPRT` is refused, each byte of the address
/// and of the port's two halves a number; a `PORT` refused fails
/// (`ftp_state_use_port`, `ftp_state_port_resp`).
#[test]
fn an_active_offer_falls_back_from_eprt_to_port() {
    let run = |offer: &[&'static [u8]], eprt: bool, port: &[u8]| {
        let mut replies: Vec<&'static [u8]> = ACTIVE_LOGIN_AND_SETUP[..4].to_vec();
        replies.extend_from_slice(offer);
        replies.extend_from_slice(&[b"200 binary\r\n", b"213 5\r\n", b"150 here\r\n226 done\r\n"]);
        let control = Conversation::replies(&replies, false).greeting();
        // The first socket offered, to be given up, takes one too.
        let unused = Conversation::replies(&[b"hello"], true).greeting();
        let data = Conversation::replies(&[b"hello"], true).greeting();
        let first: &[&Conversation] = if offer.len() > 1 {
            &[&unused, &data]
        } else {
            &[&data]
        };
        let (mut m, _) = serving_active(&[&control], first);
        let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
            let ftp = &mut o.line.make_mut().unwrap().ftp;
            ftp.port = Some(port.to_vec());
            ftp.use_eprt = eprt;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        let sent = received(&control);
        let after_pwd = sent.split_once("PWD\r\n").unwrap().1.to_owned();
        (result, got, after_pwd, text.text())
    };
    let ok: &[u8] = b"200 ok\r\n";
    let no: &[u8] = b"500 no\r\n";
    let (result, got, sent, said) = run(&[no, ok], true, b"-");
    assert_eq!((result, got), (Ok(()), b"hello".to_vec()), "{said}");
    // The filter of the socket offered first goes before the next one's is
    // set (`Curl_conn_tcp_listen_set`).
    said_in_order(
        &said,
        &[
            "disabling EPRT usage\n",
            "[TCP-ACCEPT-1] destroy\n",
            "[TCP-ACCEPT-1] cf_socket_close, fd=1001\n",
            "[TCP-ACCEPT-1] set filter for listen socket fd=1003 ",
        ],
    );
    assert!(
        sent.starts_with("EPRT |1|127.0.0.1|40001|\r\nPORT 127,0,0,1,156,67\r\nTYPE I\r\n"),
        "{sent}"
    );
    let (result, _, sent, said) = run(&[ok], false, b"-");
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        sent.starts_with("PORT 127,0,0,1,156,65\r\nTYPE I\r\n"),
        "{sent}"
    );
    // A range's port, its halves both above 0.
    let (result, _, sent, said) = run(&[ok], false, b"127.0.0.1:2305");
    assert_eq!(result, Ok(()), "{said}");
    assert!(sent.starts_with("PORT 127,0,0,1,9,1\r\n"), "{sent}");
    let (result, _, sent, said) = run(&[no, no], true, b"-");
    assert_eq!(result, Err(ErrorKind::FtpPortFailed), "{said}");
    assert!(said.contains("Failed to do PORT"), "{said}");
    assert!(
        sent.starts_with("EPRT |1|127.0.0.1|40001|\r\nPORT "),
        "{sent}"
    );
}

/// The active socket binds to the first port of its range not in use;
/// with none left it fails (`ftp_port_bind_socket`).
#[test]
fn an_active_socket_binds_the_first_free_port_of_its_range() {
    let run = |in_use: &[u16]| {
        let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
        replies.push(b"150 here\r\n226 done\r\n");
        let control = Conversation::replies(&replies, false).greeting();
        let data = Conversation::replies(&[b"hello"], true).greeting();
        let clock = ManualClock::new().unwrap();
        let at = SocketAddr::from(([127, 0, 0, 1], PORT));
        let mut net = FakeNet::new(clock.clone())
            .with_peer(at, Net::Accepts)
            .with_conversation(at, control.clone())
            .with_incoming(at.ip(), ACTIVE_FROM, &data, ACCEPT_AFTER);
        for &p in in_use {
            net = net.with_port_in_use(p);
        }
        let env = Env {
            clock: Box::new(clock),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m = Multi::with_env(env).unwrap();
        let (id, _, text) = added(&mut m, URL, |o| {
            o.line.make_mut().unwrap().ftp.port = Some(b"127.0.0.1:5000-5002".to_vec());
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, received(&control), text.text())
    };
    let (result, sent, said) = run(&[]);
    assert_eq!(result, Ok(()), "{said}");
    assert!(sent.contains("EPRT |1|127.0.0.1|5000|\r\n"), "{sent}");
    let (result, sent, said) = run(&[5000, 5001]);
    assert_eq!(result, Ok(()), "{said}");
    assert!(sent.contains("EPRT |1|127.0.0.1|5002|\r\n"), "{sent}");
    assert!(said.contains("from 127.0.0.1 port 5002"), "{said}");
    let (result, sent, said) = run(&[5000, 5001, 5002]);
    assert_eq!(result, Err(ErrorKind::FtpPortFailed), "{said}");
    assert!(said.contains("bind() failed, ran out of ports"), "{said}");
    assert!(!sent.contains("EPRT"), "{sent}");
}

/// Over IPv6 the active socket is offered with `EPRT` even when told
/// not to use it, as `PORT` names IPv4 addresses alone
/// (`ftp_state_use_port`).
#[test]
fn an_active_offer_over_ipv6_is_always_eprt() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, PORT));
    let from = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 20));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, control.clone())
        .with_incoming(at.ip(), from, &data, ACCEPT_AFTER)
        // The address offered is looked up bare, which the fake's
        // resolver knows only by name.
        .with_name("::1", &[at.ip()]);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, body, text) = added(&mut m, "ftp://[::1]:PORT/f", |o| {
        let ftp = &mut o.line.make_mut().unwrap().ftp;
        ftp.port = Some(b"-".to_vec());
        ftp.use_eprt = false;
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let sent = received(&control);
    assert!(
        sent.contains("PWD\r\nEPRT |2|::1|40001|\r\nTYPE I\r\n"),
        "{sent}"
    );
}

/// Over IPv6 an `EPRT` refused leaves no command to offer the socket
/// with, `PORT` naming IPv4 addresses alone: the transfer waits for an
/// answer all the same, as C's does, and fails in the server's time to
/// give one (`ftp_state_use_port`).
#[test]
fn an_eprt_refused_over_ipv6_waits_for_an_answer_in_vain() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP[..4].to_vec();
    replies.push(b"500 no EPRT\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, PORT));
    let net = FakeNet::new(clock.clone())
        .with_peer(at, Net::Accepts)
        .with_conversation(at, control.clone())
        .with_name("::1", &[at.ip()]);
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, _, text) = added(&mut m, "ftp://[::1]:PORT/f", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(2000);
    });
    let mut result = None;
    for _ in 0..200 {
        m.wait(
            &mut [],
            std::time::Duration::from_secs(1),
            crate::multi::WaitMode::Poll,
            &mut NoEvents,
        )
        .unwrap();
        m.perform(&mut NoEvents).unwrap();
        if let Some(done) = m.info_read() {
            assert_eq!(done.id, id);
            result = Some(done.result);
            break;
        }
    }
    let said = text.text();
    assert_eq!(result, Some(Err(ErrorKind::OperationTimedout)), "{said}");
    assert!(said.contains("disabling EPRT usage"), "{said}");
    let sent = received(&control);
    assert!(sent.ends_with("PWD\r\nEPRT |2|::1|40001|\r\n"), "{sent}");
}

/// The sockets the multi's transfers wait on, and for what.
fn waits(m: &mut Multi) -> Vec<(crate::conn::io::RawSocket, crate::conn::io::Events)> {
    let mut waits = Vec::new();
    m.sockets(&mut NoEvents, |key, events| waits.push((key.get(), events)))
        .unwrap();
    waits.sort_by_key(|&(key, _)| key);
    waits
}

/// A command of DO_MORE's whose sending blocks waits for the control
/// connection to take more, not for its answer (`ftp_domore_pollset`'s
/// `Curl_pp_pollset`, the wait for the answer being FTP_STOP's alone).
#[test]
fn a_command_sent_half_waits_to_send_the_rest() {
    use crate::conn::io::Events;
    let control_fd = 1000;
    // USER, PASS, PWD and EPSV go; TYPE, sent once the data connection
    // is made, does not.
    let talk = Conversation::replies(&LOGIN_AND_SETUP, false)
        .greeting()
        .stalling_sends_after(4, 1000);
    let file = Conversation::replies(&[b"hello"], true).greeting().held();
    let mut m = serving(&[&talk], &[&file]);
    let (_, _, text) = added(&mut m, URL, |_| {});
    for _ in 0..30 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(received(&talk).ends_with("EPSV\r\n"), "{said}");
    assert!(said.contains("[DO] -> [DOING_MORE], err=0"), "{said}");
    let control: Vec<_> = waits(&mut m)
        .into_iter()
        .filter(|&(fd, _)| fd == control_fd)
        .collect();
    assert_eq!(control, [(control_fd, Events::OUT)], "{said}");
}

/// What the exchange waits for: an upload's data connection to take
/// more, unless its sending is paused; a download's to give more, unless
/// its receiving is; nothing of the control connection beside either
/// (`cf_ftp_adjust_pollset`); and, the data moved, DONE the control connection's verdict, by when the server is to give it
/// (`ftp_pollset`).
#[test]
fn an_exchange_waits_on_what_it_moves() {
    use crate::conn::io::Events;
    use crate::deliver::PauseRequest;
    let (control_fd, data_fd) = (1000, 1001);
    // An upload whose data connection takes nothing yet.
    let talk = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 type\r\n",
        b"150 go on\r\n226 stored\r\n",
    ]);
    let file = Conversation::replies(&[], false).stalling_sends(1000);
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"upload".to_vec()).unwrap(),
        );
    });
    for _ in 0..30 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(received(&talk).ends_with("STOR f\r\n"), "{}", text.text());
    assert_eq!(waits(&mut m), [(data_fd, Events::OUT)], "{}", text.text());
    // A send that took nothing says no flush of its own (`req_flush`).
    #[cfg(feature = "debug-hooks")]
    assert!(
        text.text()
            .contains("Curl_xfer_send(len=6, eos=1) -> 81, 0"),
        "{}",
        text.text()
    );
    assert!(!text.text().contains("Curl_req_flush("), "{}", text.text());
    m.pause(
        id,
        PauseRequest {
            recv: false,
            send: true,
        },
        &mut NoEvents,
    )
    .unwrap();
    assert_eq!(waits(&mut m), [], "{}", text.text());
    drop(m);
    // A download whose data connection gives nothing yet, then its
    // verdict awaited once it has given all.
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    let talk = Conversation::replies(&replies, false).greeting();
    let file = Conversation::replies(&[b"hello"], true).greeting().held();
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |o| {
        o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(3000);
    });
    for _ in 0..30 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(received(&talk).ends_with("RETR f\r\n"), "{}", text.text());
    assert_eq!(waits(&mut m), [(data_fd, Events::IN)], "{}", text.text());
    // Nothing held unread, the read that would block waits for the
    // socket rather than running again at once.
    assert!(!text.text().contains("mark as dirty"), "{}", text.text());
    m.pause(
        id,
        PauseRequest {
            recv: true,
            send: false,
        },
        &mut NoEvents,
    )
    .unwrap();
    assert_eq!(waits(&mut m), [], "{}", text.text());
    m.pause(id, PauseRequest::CONT, &mut NoEvents).unwrap();
    file.allow(1);
    for _ in 0..30 {
        m.wait(
            &mut [],
            std::time::Duration::ZERO,
            crate::multi::WaitMode::Poll,
            &mut NoEvents,
        )
        .unwrap();
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert_eq!(*body.0.lock().unwrap(), b"hello", "{said}");
    assert!(said.contains("[PERFORMING] -> [FINISH], err=0"), "{said}");
    assert_eq!(waits(&mut m), [(control_fd, Events::IN)], "{said}");
    // Looked at again within a second, as C's blocking read polls in
    // intervals of one, not at the server's time to answer.
    let wake = m.timeout().expect("DONE waits for its answer");
    assert_eq!(wake, std::time::Duration::from_secs(1));
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{}", text.text());
}

/// A download is done sending once it is made, an upload once its body
/// is sent; and a request with nothing to move goes from DID straight to
/// DONE (`mstate_process_did`, `mstate_process_did`).
#[test]
fn a_request_moves_on_from_did_as_c_s_does() {
    let download = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&download], &[&file]);
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert!(said.contains("[DID] [PGRS-POSTRANSFER] added"), "{said}");
    assert!(said.contains("[DID] -> [PERFORMING], err=0"), "{said}");
    let upload = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 type\r\n",
        b"150 go on\r\n226 stored\r\n",
    ]);
    let file = Conversation::replies(&[], false);
    let mut m = serving(&[&upload], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.method = crate::options::Method::Upload;
        o.upload = crate::options::UploadSource::Bytes(
            curl_alloc::TryArc::try_new(b"x".to_vec()).unwrap(),
        );
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert!(!said.contains("[DID] [PGRS-POSTRANSFER]"), "{said}");
    assert!(
        said.contains("[PERFORMING] [PGRS-POSTRANSFER] added"),
        "{said}"
    );
    let head = Conversation::replies(
        &[
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            b"200 binary\r\n",
            b"213 5\r\n",
            b"350 ranges\r\n",
        ],
        false,
    )
    .greeting();
    let mut m = serving(&[&head], &[]);
    let (id, _, text) = added(&mut m, URL, |o| o.method = crate::options::Method::Head);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert!(said.contains("[DID] -> [FINISH], err=0"), "{said}");
    assert!(!said.contains("[PERFORMING]"), "{said}");
}

/// A verdict whose first line comes while DONE waits, and whose last
/// never does, is no answer: the control connection is said to look
/// dead and is closed, as when nothing came, the next transfer logging
/// in again. A whole answer that says no code is one read, and leaves
/// the connection to the pool. C counts only whole answers as read
/// (`ftp_done`, `getftpresponse`, `Curl_pp_readresp`).
#[test]
fn a_verdict_cut_short_says_the_connection_looks_dead() {
    let run = |late: &'static [u8]| {
        let mut replies = LOGIN_AND_SETUP.to_vec();
        replies.extend_from_slice(&[b"150 here\r\n", late]);
        let first = Conversation::replies(&replies, false)
            .greeting()
            .volunteering(1)
            .held();
        first.allow(LOGIN_AND_SETUP.len() + 1);
        let fresh = control(&[b"150 here\r\n226 done\r\n"]);
        let (a, b) = (data(b"hello"), data(b"hello"));
        let mut m = serving(&[&first, &fresh], &[&a, &b]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.line.make_mut().unwrap().server_response = crate::time::TimeLimit::from_millis(3000);
        });
        for _ in 0..30 {
            m.perform(&mut NoEvents).unwrap();
        }
        assert!(
            text.text().contains("[PERFORMING] -> [FINISH], err=0"),
            "{}",
            text.text()
        );
        // The late line, once DONE waits for the verdict.
        first.allow(LOGIN_AND_SETUP.len() + 2);
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(first.answered(), replies.len(), "the late line was read");
        m.remove(id, &mut NoEvents).unwrap();
        (result, text.text(), m, fresh)
    };
    let (result, said, mut m, fresh) = run(b"226-partial\r\n");
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{said}");
    assert!(said.contains("control connection looks dead"), "{said}");
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(received(&fresh), COMMANDS);
    let (result, said, _, _) = run(b"000 no code\r\n");
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{said}");
    assert!(!said.contains("looks dead"), "{said}");
    assert!(
        said.contains("Connection #0 to host 127.0.0.1:8021 left intact"),
        "{said}"
    );
}

/// Feeds `left` bytes of `u`, then the end.
struct Feeder {
    left: crate::test_cell::Cell<usize>,
}

impl crate::handler::ReadHandler for Feeder {
    fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> crate::handler::Read {
        let n = self.left.get().min(buf.len());
        buf[..n].fill(b'u');
        self.left.set(self.left.get() - n);
        std::num::NonZeroUsize::new(n).map_or(crate::handler::Read::Eof, crate::handler::Read::Data)
    }
}

/// An upload is checked against the size it was said to have, where its
/// line ends were converted: as many bytes as said, or more, pass. A
/// body that ends short of its size fails as its read, before the check
/// (`ftp_done`'s upload check, `cr_in_read`).
#[test]
fn an_upload_is_checked_against_its_size() {
    let run = |source: crate::options::UploadSource, set: &dyn Fn(&mut Options)| {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 type\r\n",
            b"150 go on\r\n226 stored\r\n",
        ]);
        let file = Conversation::replies(&[], false);
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.method = crate::options::Method::Upload;
            o.upload = source;
            set(o);
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, file.received(), text.text())
    };
    let fed = |n: usize, size: u64| crate::options::UploadSource::Read {
        handler: Handler::read(Feeder {
            left: crate::test_cell::Cell::new(n),
        })
        .unwrap(),
        rewind: None,
        size: Some(size),
    };
    let bytes = |b: &[u8]| {
        crate::options::UploadSource::Bytes(curl_alloc::TryArc::try_new(b.to_vec()).unwrap())
    };
    let none = |_: &mut Options| {};
    let crlf = |o: &mut Options| o.crlf = true;
    let (result, got, said) = run(fed(3, 3), &none);
    assert_eq!((result, got), (Ok(()), b"uuu".to_vec()), "{said}");
    let (result, _, said) = run(fed(3, 5), &none);
    assert_eq!(result, Err(ErrorKind::ReadError), "{said}");
    // Converted: as many as said, or more.
    let (result, got, said) = run(bytes(b"abc"), &crlf);
    assert_eq!((result, got), (Ok(()), b"abc".to_vec()), "{said}");
    let (result, got, said) = run(bytes(b"a\nb"), &crlf);
    assert_eq!((result, got), (Ok(()), b"a\r\nb".to_vec()), "{said}");
}

/// The commands after a transfer go once it went well, each answer
/// awaited: one refused fails the transfer unless it was marked `*` to
/// be let fail; after a failed transfer none goes (`ftp_done`,
/// `ftp_sendquote`).
#[test]
fn the_commands_after_a_transfer_go_as_c_sends_them() {
    let run = |verdict: &'static [u8], answers: &[&'static [u8]], cmds: &[&[u8]]| {
        let mut replies = LOGIN_AND_SETUP.to_vec();
        replies.push(verdict);
        replies.extend_from_slice(answers);
        let control = Conversation::replies(&replies, false).greeting();
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.line
                .make_mut()
                .unwrap()
                .postquote
                .set(cmds.iter().copied())
                .unwrap();
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let sent = received(&control);
        let after = sent.split_once("RETR f\r\n").unwrap().1.to_owned();
        (result, after, text.text())
    };
    let done: &[u8] = b"150 here\r\n226 done\r\n";
    let (result, after, said) = run(done, &[b"200 ok\r\n", b"200 ok\r\n"], &[b"SITE a", b"NOOP"]);
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(after, "SITE a\r\nNOOP\r\n");
    let (result, after, said) = run(
        done,
        &[b"500 no\r\n", b"200 ok\r\n"],
        &[b"*SITE a", b"NOOP"],
    );
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(after, "SITE a\r\nNOOP\r\n");
    let (result, after, said) = run(done, &[b"500 no\r\n", b"200 ok\r\n"], &[b"SITE a", b"NOOP"]);
    assert_eq!(result, Err(ErrorKind::QuoteError), "{said}");
    assert!(said.contains("QUOT string not accepted: SITE a"), "{said}");
    assert_eq!(after, "SITE a\r\n");
    let (result, after, said) = run(b"150 here\r\n451 aborted\r\n", &[], &[b"NOOP"]);
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    assert_eq!(after, "");
}

/// A server that answers ahead of a command after the transfer, while
/// that command is partly sent, is not read until it has gone: the
/// commands go whole and in turn (`getftpresponse`, test 2016).
#[test]
fn a_reply_ahead_of_a_command_partly_sent_waits_for_it_to_go() {
    use crate::conn::io::ScriptedSend::Takes;
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    replies.push(b"200 first\r\n200 early one\r\n200 early two\r\n");
    // The login's and the setup's commands and the first `NOOP` whole,
    // then `SITE` cut short at each send but its last.
    let mut script = [Takes(usize::MAX); 11];
    script[8..].copy_from_slice(&[Takes(3), Takes(3), Takes(0)]);
    let control = Conversation::replies(&replies, false)
        .greeting()
        .scripted_sends(&script);
    let file = data(b"hello");
    let mut m = serving(&[&control], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.line
            .make_mut()
            .unwrap()
            .postquote
            .set([&b"NOOP"[..], b"SITE a longer one", b"NOOP"])
            .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(control.script_left(), 0);
    let sent = received(&control);
    let after = sent.split_once("RETR f\r\n").unwrap().1;
    assert_eq!(after, "NOOP\r\nSITE a longer one\r\nNOOP\r\n");
}

/// A range cut short is aborted with `ABOR`, and as whether that worked
/// is not known the control connection is closed, whatever the verdict
/// (`ftp_done`): the next transfer logs in again.
#[test]
fn a_range_cut_short_closes_its_control_connection() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    replies.push(b"426 aborted\r\n");
    let first = Conversation::replies(&replies, false).greeting();
    let fresh = control(&[b"150 here\r\n226 done\r\n"]);
    let (a, b) = (data(b"hello"), data(b"hello"));
    let mut m = serving(&[&first, &fresh], &[&a, &b]);
    let (id, body, text) = added(&mut m, URL, |o| o.range = Some(b"0-1".to_vec()));
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"he");
    assert!(received(&first).ends_with("RETR f\r\nABOR\r\n"), "{said}");
    assert!(
        said.contains("partial download completed, closing connection"),
        "{said}"
    );
    m.remove(id, &mut NoEvents).unwrap();
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(received(&fresh), COMMANDS);
}

/// A range the server's data ends short of: the read that meets the end
/// shuts the data connection down and closes it, as C's FTP filter does
/// for any end it reads (`cf_ftp_recv`'s `data_shutdown`), and the
/// download fails as partial. C's build says the same against a server
/// that says 100 bytes and sends 5, asked for `0-9`.
#[test]
fn a_range_cut_short_by_the_data_s_end_shuts_it_down_in_the_read() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies[6] = b"213 100\r\n";
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let file = data(b"hello");
    let mut m = serving(&[&control], &[&file]);
    let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"multi,ftp", |o| {
        o.range = Some(b"0-9".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    said_in_order(
        &said,
        &[
            "[FTP] recv(len=10) -> 0, 5\n",
            "shutdown start on secondary connection\n",
            "[FTP] recv(len=5) -> 0, 0\n",
        ],
    );
    assert!(!said.contains("closing DATA connection"), "{said}");
}

/// A range is the download's as it starts: a write handler that clears
/// it on the way does not make the rest of the file read, as C reads its
/// span once (`setup_range`'s `state.use_range`).
#[test]
fn a_range_cleared_by_a_handler_on_the_way_still_ends_the_download() {
    /// Keeps what is written, and clears the transfer's range.
    struct Clearing(Body);
    impl WriteHandler for Clearing {
        fn write(&self, cx: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
            let me = cx.me();
            cx.options_mut(me).unwrap().range = None;
            self.0.0.lock().unwrap().extend_from_slice(body);
            Write::Took(body.len())
        }
    }
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    replies.push(b"426 aborted\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let file = data(b"hello world").giving(std::num::NonZeroUsize::new(1).unwrap());
    let mut m = serving(&[&control], &[&file]);
    let kept = Body::default();
    let (id, _, text) = added(&mut m, URL, |o| {
        o.range = Some(b"0-3".to_vec());
        // A byte a second: the download goes over several steps.
        o.flow.make_mut().unwrap().max_recv_speed = std::num::NonZeroU64::new(1);
        o.limits.total = crate::time::TimeLimit::from_millis(60_000);
        o.callbacks.write = Some(Handler::write(Clearing(kept.clone())).unwrap());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*kept.0.lock().unwrap(), b"hell", "{said}");
    assert!(received(&control).ends_with("RETR f\r\nABOR\r\n"), "{said}");
}

/// The answers to a range cut short, `0-1` of `hello`: the transfer's
/// and its end's to `RETR`, then `abor` to `ABOR`.
fn cut_short(abor: &'static [u8]) -> Conversation {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    replies.push(abor);
    Conversation::replies(&replies, false).greeting()
}

/// A range cut short reads the end of the transfer as its verdict, and
/// closes its control connection without reading the answer to its
/// `ABOR`, saying nothing more: C's disconnect says no `QUIT` and
/// waits for no reply before the socket closes (`ftp_disconnect`).
#[test]
fn a_range_cut_short_closes_without_reading_the_abor_s_answer() {
    let control = cut_short(b"500 no ABOR\r\n").held();
    // The greeting, the login and setup's six and the transfer's.
    let before_abor = LOGIN_AND_SETUP.len() + 1;
    control.allow(before_abor);
    let file = data(b"hello");
    let (mut m, counted) = counting(&[&control], &[&file]);
    let (id, body, text) = added(&mut m, URL, |o| o.range = Some(b"0-1".to_vec()));
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"he");
    control.allow(before_abor + 1);
    m.remove(id, &mut NoEvents).unwrap();
    assert_eq!(counted.open(), 0, "closed at once");
    assert_eq!(received(&control), format!("{COMMANDS}ABOR\r\n"));
    assert_eq!(control.answered(), before_abor, "{said}");
}

/// An entry path that does not start with a slash has the server's
/// system asked: OS/400's is set to name format 1 and the path read
/// again, unless the server refuses the format; another system goes on
/// at once, as does a refused `SYST`. An `ACCT` refused fails the login
/// (`ftp_state_pwd_resp`, `ftp_state_syst_resp`, `FTP_NAMEFMT`,
/// `FTP_ACCT`).
#[test]
fn an_odd_entry_path_asks_the_server_s_system() {
    let run = |replies: &[&'static [u8]], set: &dyn Fn(&mut crate::options::Ftp)| {
        let mut all: Vec<&'static [u8]> = vec![b"220 hi\r\n", b"331 password?\r\n"];
        all.extend_from_slice(replies);
        all.extend_from_slice(&[b"200 binary\r\n", b"213 5\r\n", b"350 restarting\r\n"]);
        let control = Conversation::replies(&all, false).greeting();
        let mut m = serving(&[&control], &[]);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.method = crate::options::Method::Head;
            set(&mut o.line.make_mut().unwrap().ftp);
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let sent = received(&control);
        let login = "USER anonymous\r\nPASS ftp@example.com\r\n";
        let after = sent.strip_prefix(login).unwrap_or(&sent).to_owned();
        (result, after, text.text())
    };
    let none = |_: &mut crate::options::Ftp| {};
    let in_: &[u8] = b"230 in\r\n";
    let odd: &[u8] = b"257 \"QSYS.LIB\" is it\r\n";
    let (result, sent, said) = run(
        &[
            in_,
            odd,
            b"215 OS/400 is the system\r\n",
            b"250 format 1\r\n",
            b"257 \"/QSYS.LIB\" is it\r\n",
        ],
        &none,
    );
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        sent.starts_with("PWD\r\nSYST\r\nSITE NAMEFMT 1\r\nPWD\r\nTYPE I\r\n"),
        "{sent}"
    );
    assert!(said.contains("Entry path is '/QSYS.LIB'"), "{said}");
    // The format refused: on with the path as it was.
    let (result, sent, said) = run(&[in_, odd, b"215 OS/400 V7\r\n", b"500 no\r\n"], &none);
    assert_eq!(result, Ok(()), "{said}");
    assert!(
        sent.starts_with("PWD\r\nSYST\r\nSITE NAMEFMT 1\r\nTYPE I\r\n"),
        "{sent}"
    );
    // Another system, or none said.
    for syst in [&b"215 UNIX Type: L8\r\n"[..], b"500 no\r\n"] {
        let (result, sent, said) = run(&[in_, odd, syst], &none);
        assert_eq!(result, Ok(()), "{said}");
        assert!(sent.starts_with("PWD\r\nSYST\r\nTYPE I\r\n"), "{sent}");
    }
    // An account refused.
    let (result, sent, said) = run(&[b"332 account?\r\n", b"530 no\r\n"], &|f| {
        f.account = Some(crate::options::ForOrigin::new(b"acct".to_vec()))
    });
    assert_eq!(result, Err(ErrorKind::FtpWeirdPassReply), "{said}");
    assert!(said.contains("ACCT rejected by server: 530"), "{said}");
    assert_eq!(sent, "ACCT acct\r\n");
}

/// `PROT` asks for the data's protection, `C` when only the commands
/// are to be protected: refused, it fails a transfer that requires the
/// data protected, implicit FTPS among them, and leaves the data in the
/// clear otherwise (`ftp_state_pbsz_resp`, `ftp_state_prot_resp`).
#[test]
fn a_refused_prot_fails_only_where_the_data_must_be_protected() {
    use crate::options::UseSsl;
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let run = |use_ssl: UseSsl| {
        let tls = |plain: &[u8]| fake::records(plain).unwrap();
        let control = [
            WELCOME.to_vec(),
            tls(b"220 hi\r\n"),
            tls(b"331 password?\r\n"),
            tls(b"230 in\r\n"),
            tls(b"200 PBSZ\r\n"),
            tls(b"500 no PROT\r\n"),
            tls(b"257 \"/\" is it\r\n"),
            tls(b"229 Entering Extended Passive Mode (|||8022|)\r\n"),
            tls(b"200 binary\r\n"),
            tls(b"213 5\r\n"),
            tls(b"150 here\r\n226 done\r\n"),
        ];
        let control: Vec<&[u8]> = control.iter().map(Vec::as_slice).collect();
        let control = Conversation::replies(&control, false).per_send();
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap();
        let (id, body, text) =
            added_with(&mut m, "ftps://127.0.0.1:PORT/f", Some(libraries), |o| {
                o.line.make_mut().unwrap().use_ssl = use_ssl;
            });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        let sent = fake::read_client(&control.received()).unwrap();
        let sent = String::from_utf8_lossy(&sent).into_owned();
        (result, got, sent, text.text())
    };
    // Implicit FTPS, or all required: fails.
    for required in [UseSsl::None, UseSsl::All] {
        let (result, _, sent, said) = run(required);
        assert_eq!(result, Err(ErrorKind::UseSslFailed), "{said}");
        assert!(sent.contains("PROT P\r\n"), "{sent}");
    }
    // The commands alone: on, the data in the clear.
    let (result, got, sent, said) = run(UseSsl::Control);
    assert_eq!((result, got), (Ok(()), b"hello".to_vec()), "{said}");
    assert!(sent.contains("PROT C\r\n"), "{sent}");
}

/// A greeting of 230 is a login already, no `USER` sent, unless TLS is
/// required and not up yet, when `AUTH` is asked first; any greeting but
/// 220 or 230 is weird (`ftp_state_wait_resp`).
#[test]
fn a_greeting_of_230_is_a_login() {
    use crate::options::UseSsl;
    use crate::tls::fake::FakeTls;
    let run = |replies: &[&'static [u8]], use_ssl: UseSsl| {
        let control = Conversation::replies(replies, false).greeting();
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
        let libraries = SharedLibraries::new(Libraries {
            tls: Some(Library::Static(backend)),
            ..Libraries::NONE
        })
        .unwrap();
        let (id, _, text) = added_with(&mut m, URL, Some(libraries), |o| {
            o.line.make_mut().unwrap().use_ssl = use_ssl;
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        (result, received(&control), text.text())
    };
    let mut in_at_once: Vec<&'static [u8]> = vec![b"230 in already\r\n"];
    in_at_once.extend_from_slice(&LOGIN_AND_SETUP[3..]);
    in_at_once.push(b"150 here\r\n226 done\r\n");
    for tried in [UseSsl::None, UseSsl::Try] {
        let (result, sent, said) = run(&in_at_once, tried);
        assert_eq!(result, Ok(()), "{said}");
        assert!(sent.starts_with("PWD\r\nEPSV\r\n"), "{sent}");
    }
    let (result, sent, said) = run(
        &[b"230 in already\r\n", b"500 no\r\n", b"500 no\r\n"],
        UseSsl::All,
    );
    assert_eq!(result, Err(ErrorKind::UseSslFailed), "{said}");
    assert_eq!(sent, "AUTH SSL\r\nAUTH TLS\r\n");
    let (result, sent, said) = run(&[b"221 bye\r\n"], UseSsl::None);
    assert_eq!(result, Err(ErrorKind::WeirdServerReply), "{said}");
    assert!(
        said.contains("Got a 221 ftp-server response when 220 was expected"),
        "{said}"
    );
    assert_eq!(sent, "");
}

/// The file's time `MDTM` gives is told as a `Last-Modified` header only
/// for a request for no body that asks for it; a 550 to `MDTM` goes on;
/// a time of 0 meets any condition, compared with nothing
/// (`ftp_state_mdtm_resp`).
#[test]
fn the_file_s_time_is_told_as_c_tells_it() {
    let run = |mdtm: &'static [u8], head: bool, set: &dyn Fn(&mut Options)| {
        let mut replies: Vec<&'static [u8]> = vec![
            b"220 hi\r\n",
            b"331 password?\r\n",
            b"230 in\r\n",
            b"257 \"/\" is it\r\n",
            mdtm,
        ];
        if head {
            replies.extend_from_slice(&[b"200 binary\r\n", b"213 5\r\n", b"350 ranges\r\n"]);
        } else {
            replies.extend_from_slice(&LOGIN_AND_SETUP[4..]);
            replies.push(b"150 here\r\n226 done\r\n");
        }
        let control = Conversation::replies(&replies, false).greeting();
        let file = data(b"hello");
        let mut m = serving(&[&control], &[&file]);
        let (id, body, text) = added(&mut m, URL, |o| {
            if head {
                o.method = crate::options::Method::Head;
            }
            set(o);
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = String::from_utf8_lossy(&body.0.lock().unwrap()).into_owned();
        let unmet = m
            .remove(id, &mut NoEvents)
            .unwrap()
            .easy
            .report()
            .condition_unmet();
        (result, got, unmet, text.text())
    };
    let time: &[u8] = b"213 20200101000000\r\n";
    let filetime = |o: &mut Options| o.filetime = true;
    let modified = "Last-Modified: Wed, 01 Jan 2020 00:00:00 GMT\r\n";
    let (result, got, _, said) = run(time, true, &filetime);
    assert_eq!(result, Ok(()), "{said}");
    assert!(got.contains(modified), "{got}");
    let (result, got, _, said) = run(time, false, &filetime);
    assert_eq!((result, got), (Ok(()), "hello".to_owned()), "{said}");
    let (result, got, _, said) = run(b"550 no time\r\n", true, &filetime);
    assert_eq!(result, Ok(()), "{said}");
    assert!(!got.contains("Last-Modified"), "{got}");
    assert!(
        said.contains("MDTM failed: file does not exist or permission problem, continuing"),
        "{said}"
    );
    // A file of time 0 is not compared: it meets the condition.
    let since = |o: &mut Options| {
        o.time_condition = Some(crate::options::TimeCondition {
            when: crate::options::Condition::ModifiedSince,
            time: 1_577_836_800,
        });
    };
    let (result, got, unmet, said) = run(b"213 19700101000000\r\n", false, &since);
    assert_eq!(
        (result, got, unmet),
        (Ok(()), "hello".to_owned(), false),
        "{said}"
    );
}

/// A download whose data connection closes before the size it was told
/// fails, saying how many bytes it missed (`Curl_sendrecv`).
#[test]
fn a_download_cut_short_says_what_it_missed() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hel");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    assert!(
        said.contains("transfer closed with 2 bytes remaining to read"),
        "{said}"
    );
}

/// A data connection that fails a read fails the transfer, the failure
/// said once: by the socket's layer where it is traced, else, as for a
/// connection accepted, by FTP (`Curl_xfer_recv`, `cf_socket_recv`).
#[test]
fn a_failed_read_of_the_data_says_why() {
    let run = |active: bool| {
        let reset = Conversation::replies(&[b"he"], false)
            .greeting()
            .resetting();
        let (talk, mut m) = if active {
            let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
            replies.push(b"150 here\r\n226 done\r\n");
            let talk = Conversation::replies(&replies, false).greeting();
            let (m, _) = serving_active(&[&talk], &[&reset]);
            (talk, m)
        } else {
            let talk = control(&[b"150 here\r\n226 done\r\n"]);
            let m = serving(&[&talk], &[&reset]);
            (talk, m)
        };
        let (id, body, text) = added(&mut m, URL, |o| {
            if active {
                o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
            }
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Err(ErrorKind::RecvError), "{said}");
        assert!(received(&talk).contains("RETR f\r\n"), "{said}");
        assert_eq!(*body.0.lock().unwrap(), b"he");
        assert_eq!(said.matches("Recv failure: ").count(), 1, "{said}");
        let done = m.remove(id, &mut NoEvents).unwrap();
        let failure = done.easy.report().failure().map(<[u8]>::to_vec);
        assert!(
            failure
                .as_deref()
                .is_some_and(|f| f.starts_with(b"Recv failure: ")),
            "{said}"
        );
    };
    run(false);
    run(true);
}

/// A port `EPSV` named that cannot be reached is given up for `PASV`'s
/// (`ftp_do_more`, `ftp_epsv_disable`); one `PASV` named that cannot be
/// reached fails the transfer.
#[test]
fn an_epsv_port_unreached_falls_back_to_pasv() {
    let run = |replies: &[&'static [u8]]| {
        let control = logged_in(replies);
        let file = data(b"hello");
        let clock = ManualClock::new().unwrap();
        let at = SocketAddr::from(([127, 0, 0, 1], PORT));
        let mut net = FakeNet::new(clock.clone())
            .with_peer(at, Net::Accepts)
            .with_peer(SocketAddr::from(([127, 0, 0, 1], 9000)), Net::Refuses)
            .with_peer(SocketAddr::from(([127, 0, 0, 1], DATA_PORT)), Net::Accepts)
            .with_conversation(at, control.clone());
        net = net.with_conversation(SocketAddr::from(([127, 0, 0, 1], DATA_PORT)), file);
        let env = Env {
            clock: Box::new(clock),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m = Multi::with_env(env).unwrap();
        let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        (result, received(&control), got, text.text())
    };
    let (result, sent, got, said) = run(&[
        b"229 Entering Extended Passive Mode (|||9000|)\r\n",
        b"227 Entering Passive Mode (127,0,0,1,31,86)\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    assert_eq!((result, got), (Ok(()), b"hello".to_vec()), "{said}");
    assert!(
        sent.ends_with("PWD\r\nEPSV\r\nPASV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n"),
        "{sent}"
    );
    // The data connection's failure said as C's build says it.
    said_in_order(
        &said,
        &[
            "Failed to connect to 127.0.0.1:8021 via 127.0.0.1:9000 after 0 ms: Could not",
            "[DNS-1] Curl_conn_connect(block=0) -> 7, done=0\n",
            "[DNS-1] Curl_conn_connect(), filter returned 7\n",
            "[MULTI] [DOING_MORE] failed to connect [CHAIN-1][!DNS][!SETUP][!HAPPY-EYEBALLS]\n",
            "Failed EPSV attempt. Disabling EPSV",
        ],
    );
    // Closed then: its filters go at once, not only as the next one's do.
    let closed = "closing DATA connection\n\
                  [0-0] [DNS-1] destroy\n\
                  [0-0] [SETUP-1] destroy\n\
                  [0-0] [HAPPY-EYEBALLS-1] destroy\n";
    assert!(said.contains(closed), "{said}");
    let (result, sent, _, said) = run(&[
        b"500 no EPSV\r\n",
        b"227 Entering Passive Mode (127,0,0,1,35,40)\r\n",
    ]);
    assert_eq!(result, Err(ErrorKind::CouldntConnect), "{said}");
    assert!(sent.ends_with("PWD\r\nEPSV\r\nPASV\r\n"), "{sent}");
}

/// The connect limit goes on from the start of the connection `EPSV`
/// named once that one failed: `PASV`'s answer is awaited, and the
/// connection it names made, in what is left of it (`connect_start_ms`,
/// which `ftp_epsv_disable` leaves). The C build ends both three seconds
/// after the first connection's start under `--connect-timeout 3`.
#[test]
fn the_connect_limit_counts_from_the_connection_epsv_named() {
    let ms = std::time::Duration::from_millis;
    for answered in [true, false] {
        let mut replies: Vec<&'static [u8]> =
            vec![b"229 Entering Extended Passive Mode (|||9000|)\r\n"];
        if answered {
            replies.push(b"227 Entering Passive Mode (127,0,0,1,35,41)\r\n");
        }
        let control = logged_in(&replies);
        let clock = ManualClock::new().unwrap();
        let on = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let net = FakeNet::new(clock.clone())
            .with_peer(on(PORT), Net::Accepts)
            .with_peer(on(9000), Net::RefusesAfter(ms(1000)))
            .with_peer(on(9001), Net::Silent)
            .with_conversation(on(PORT), control.clone());
        let env = Env {
            clock: Box::new(clock.clone()),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m = Multi::with_env(env).unwrap();
        let start = crate::time::Clock::now(&clock);
        let (id, _, text) = added(&mut m, URL, |o| {
            o.limits.connect = crate::time::TimeLimit::from_millis(3000);
        });
        let mut ended = None;
        while ended.is_none() && crate::time::Clock::now(&clock).since(start) < ms(20_000) {
            for _ in 0..40 {
                m.perform(&mut NoEvents).unwrap();
            }
            ended = m.info_read().map(|e| (e.id, e.result));
            if ended.is_none() {
                clock.advance(m.timeout().unwrap_or(ms(100)).max(ms(1)));
            }
        }
        let said = text.text();
        assert_eq!(
            ended,
            Some((id, Err(ErrorKind::OperationTimedout))),
            "answered {answered}: {said}"
        );
        assert!(received(&control).ends_with("EPSV\r\nPASV\r\n"), "{said}");
        let took = crate::time::Clock::now(&clock).since(start);
        // C's limit has none left a millisecond late.
        assert!(
            (ms(3000)..=ms(3001)).contains(&took),
            "answered {answered}, {took:?}: {said}"
        );
    }
}

/// The data connection's own lookup of the destination, for a SOCKS
/// proxy that takes only addresses, still going on: each call asks for
/// it, and the connection goes on once it answers (`cf_dns_connect`).
#[test]
fn a_data_connection_s_socks_destination_is_awaited() {
    let talk = through(&[&[5, 0]], &granted(PORT)).held();
    let data = [&granted(DATA_PORT)[..], b"hello"].concat();
    let file = Conversation::replies(&[&[5, 0], &data], true).per_send();
    let clock = ManualClock::new().unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], PROXY_PORT));
    // Kept by its port, the name is looked up for each connection.
    let late = crate::conn::io::Late::new();
    let net = FakeNet::new(clock.clone())
        .with_late_name("late.test", &[[127, 0, 0, 1].into()], &late)
        .with_peer(at, Net::Accepts)
        .with_conversation(at, talk.clone())
        .with_conversation(at, file.clone());
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(Counted(Arc::new(Lock::new(net)))),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let url = "ftp://late.test:PORT/f";
    let (id, body, text) = added_tracing(&mut m, url, Easy::new(), b"all", |o| {
        o.set_proxy_url(Some(
            format!("socks5://127.0.0.1:{PROXY_PORT}").into_bytes(),
        ))
        .unwrap();
    });
    let run = |m: &mut Multi| {
        for _ in 0..40 {
            m.perform(&mut NoEvents).unwrap();
            clock.advance(std::time::Duration::from_millis(1));
        }
    };
    // The control connection's answers; the server's to EPSV is held
    // back until the name is held again.
    late.release();
    talk.allow(5);
    run(&mut m);
    late.hold();
    talk.allow(usize::MAX);
    run(&mut m);
    let said = text.text();
    let asked = "[DNS-1] [A+AAAA] cf_dns_start host late.test:8022\n";
    assert!(said.contains(asked), "{said}");
    assert!(m.info_read().is_none(), "the lookup goes on: {said}");
    assert_eq!(*body.0.lock().unwrap(), b"");
    late.release();
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// The size the answer to `RETR` gives, with no `SIZE` known, is the
/// download's expected size when more than nothing (`Curl_xfer_setup`'s
/// `recv_size > 0`): a size of 0 leaves it unknown.
#[test]
fn the_size_retr_gives_is_the_expected_size() {
    let run = |go: &'static [u8], file: &'static [u8]| {
        let control = logged_in(&[
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"200 binary\r\n",
            b"500 no size\r\n",
            go,
        ]);
        let file = data(file);
        let mut m = serving(&[&control], &[&file]);
        let (id, _, text) = added(&mut m, URL, |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        let done = m.remove(id, &mut NoEvents).unwrap();
        done.easy.report().sizes().download_expected()
    };
    assert_eq!(
        run(b"150 here (5 bytes)\r\n226 done\r\n", b"hello"),
        Some(5)
    );
    assert_eq!(run(b"150 here (0 bytes)\r\n226 done\r\n", b""), None);
}

/// The application is told of the data connection the server made, and
/// refusing it fails the transfer; what else it answers changes nothing
/// (`AcceptServerConnect`'s `CURLSOCKTYPE_ACCEPT`).
#[test]
fn an_accepted_data_connection_may_be_refused() {
    struct Refusing(crate::handler::Configured);
    impl crate::handler::SocketConfigurer for Refusing {
        fn configure(
            &self,
            _: &mut TransferCx<'_>,
            s: crate::handler::SocketToSet<'_>,
        ) -> crate::handler::Configured {
            match s.purpose() {
                crate::handler::SocketPurpose::Accept => self.0,
                crate::handler::SocketPurpose::Connect => crate::handler::Configured::Ok,
            }
        }
    }
    let run = |answer| {
        let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
        replies.push(b"150 here\r\n226 done\r\n");
        let control = Conversation::replies(&replies, false).greeting();
        let data = Conversation::replies(&[b"hello"], true).greeting();
        let (mut m, _) = serving_active(&[&control], &[&data]);
        let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
            o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
            o.sockets.make_mut().unwrap().configure =
                Some(Handler::socket_configurer(Refusing(answer)).unwrap());
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let got = body.0.lock().unwrap().clone();
        (result, got, text.text())
    };
    use crate::handler::Configured;
    let (result, _, said) = run(Configured::Abort);
    assert_eq!(result, Err(ErrorKind::AbortedByCallback), "{said}");
    // Its filter stays, connected, until the transfer closes it.
    said_in_order(
        &said,
        &[
            "[TCP-ACCEPT-1] accepted_set(sock=1002, ",
            "[TCP-ACCEPT-1] Curl_conn_connect(block=0) -> 42, done=0\n",
            "[TCP-ACCEPT-1] Curl_conn_connect(), filter returned 42\n",
            "failed to connect [CHAIN-1][TCP-ACCEPT]<fd=1002>\n",
            "closing DATA connection\n",
            "[TCP-ACCEPT-1] destroy\n",
            "[TCP-ACCEPT-1] cf_socket_close, fd=1002\n",
        ],
    );
    for answer in [Configured::Ok, Configured::AlreadyConnected] {
        let (result, got, said) = run(answer);
        assert_eq!((result, got), (Ok(()), b"hello".to_vec()), "{said}");
    }
}

/// On a reused connection the directory is changed from the entry path:
/// `CWD` to it first, unless the path is absolute, when the root is
/// the way there; a file in the entry path is reached from it
/// (`ftp_state_cwd`).
#[test]
fn a_reused_connection_changes_directory_from_its_entry_path() {
    let file_replies: [&'static [u8]; 3] = [
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ];
    let mut replies: Vec<&'static [u8]> = vec![
        b"220 hi\r\n",
        b"331 password?\r\n",
        b"230 in\r\n",
        b"257 \"/home\" is it\r\n",
        b"250 in a\r\n",
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ];
    // Relative: the entry path, then b.
    replies.extend_from_slice(&[b"250 home\r\n", b"250 in b\r\n"]);
    replies.extend_from_slice(&file_replies);
    // Absolute: from the root, no entry path.
    replies.extend_from_slice(&[b"250 in /\r\n", b"250 in c\r\n"]);
    replies.extend_from_slice(&file_replies);
    // In the entry path: back to it.
    replies.push(b"250 home\r\n");
    replies.extend_from_slice(&file_replies);
    let control = Conversation::replies(&replies, false).greeting();
    let files: Vec<Conversation> = (0..4).map(|_| data(b"hello")).collect();
    let files: Vec<&Conversation> = files.iter().collect();
    let mut m = serving(&[&control], &files);
    let mut sent_before = 0;
    let mut each = Vec::new();
    for url in [
        "ftp://127.0.0.1:PORT/a/f",
        "ftp://127.0.0.1:PORT/b/f",
        "ftp://127.0.0.1:PORT/%2Fc/f",
        "ftp://127.0.0.1:PORT/f",
    ] {
        let (id, body, text) = added(&mut m, url, |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{url}: {said}");
        assert_eq!(*body.0.lock().unwrap(), b"hello", "{url}");
        m.remove(id, &mut NoEvents).unwrap();
        let sent = received(&control);
        each.push(sent[sent_before..].to_owned());
        sent_before = sent.len();
    }
    assert!(each[0].contains("PWD\r\nCWD a\r\nEPSV\r\n"), "{}", each[0]);
    assert_eq!(
        each[1],
        "CWD /home\r\nCWD b\r\nEPSV\r\nSIZE f\r\nRETR f\r\n"
    );
    assert_eq!(each[2], "CWD /\r\nCWD c\r\nEPSV\r\nSIZE f\r\nRETR f\r\n");
    assert_eq!(each[3], "CWD /home\r\nEPSV\r\nSIZE f\r\nRETR f\r\n");
}

/// The answers to `EPSV`, `SIZE` and `RETR` of a file of five bytes.
const FILE_OF_FIVE: [&[u8]; 3] = [
    b"229 Entering Extended Passive Mode (|||8022|)\r\n",
    b"213 5\r\n",
    b"150 here\r\n226 done\r\n",
];

/// Sets a transfer's options.
type Sets<'a> = &'a dyn Fn(&mut Options);

/// Transfers one after another over the connection `talk`, each of a URL
/// with options set on it: what each came to and sent. A connection made
/// for one of them after the first is of a server that says no more than
/// its greeting.
fn in_turn(
    talk: &Conversation,
    transfers: &[(&str, Sets<'_>)],
) -> Vec<(Result<(), ErrorKind>, String)> {
    let next = Conversation::replies(&[b"220 hi\r\n"], true).greeting();
    let files: Vec<Conversation> = transfers.iter().map(|_| data(b"hello")).collect();
    let files: Vec<&Conversation> = files.iter().collect();
    let mut m = serving(&[talk, &next], &files);
    let mut before = 0;
    let mut each = Vec::new();
    for (url, set) in transfers {
        let (id, _, _) = added(&mut m, url, |o| set(o));
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        m.remove(id, &mut NoEvents).unwrap();
        let sent = received(talk);
        each.push((result, sent[before..].to_owned()));
        before = sent.len();
    }
    each
}

/// A directory the server refused to make is not where the connection is:
/// the next transfer to it changes into it again. C remembers it, and gets
/// the file from where the refusal left it (DIVERGENCE.md).
#[test]
fn a_directory_not_made_is_not_remembered() {
    let mut then: Vec<&'static [u8]> = vec![b"550 no d\r\n", b"550 not made\r\n"];
    then.extend_from_slice(&[b"250 home\r\n", b"250 in d\r\n"]);
    then.extend_from_slice(&[FILE_OF_FIVE[0], b"200 binary\r\n"]);
    then.extend_from_slice(&FILE_OF_FIVE[1..]);
    let talk = logged_in(&then);
    let makes = |o: &mut Options| {
        o.line.make_mut().unwrap().ftp.create_dirs = crate::options::CreateDirs::Create;
    };
    let url = "ftp://127.0.0.1:PORT/d/f";
    let each = in_turn(&talk, &[(url, &makes), (url, &makes)]);
    assert_eq!(each[0].0, Err(ErrorKind::RemoteAccessDenied));
    assert!(
        each[0].1.ends_with("PWD\r\nCWD d\r\nMKD d\r\n"),
        "{}",
        each[0].1
    );
    assert_eq!(
        each[1],
        (
            Ok(()),
            "CWD /\r\nCWD d\r\nEPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n".to_owned()
        )
    );
}

/// A type the server refused is asked for again by the next transfer, not
/// taken for set, which would give a file converted. C notes it as sent
/// (DIVERGENCE.md).
#[test]
fn a_type_refused_is_asked_for_again() {
    let mut then: Vec<&'static [u8]> = vec![FILE_OF_FIVE[0], b"500 not now\r\n"];
    then.extend_from_slice(&[FILE_OF_FIVE[0], b"200 binary\r\n"]);
    then.extend_from_slice(&FILE_OF_FIVE[1..]);
    then.extend_from_slice(&FILE_OF_FIVE);
    let talk = logged_in(&then);
    let plain = |_: &mut Options| {};
    let each = in_turn(&talk, &[(URL, &plain), (URL, &plain), (URL, &plain)]);
    assert_eq!(each[0].0, Err(ErrorKind::FtpCouldntSetType));
    assert!(each[0].1.ends_with("EPSV\r\nTYPE I\r\n"), "{}", each[0].1);
    let sent = "EPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n";
    assert_eq!(each[1], (Ok(()), sent.to_owned()));
    let sent = "EPSV\r\nSIZE f\r\nRETR f\r\n";
    assert_eq!(each[2], (Ok(()), sent.to_owned()), "once taken, it is set");
}

/// After a command of the application's that may have changed directory,
/// before the transfer or after it, the next goes back to where the login
/// started before its own commands: it finds what it would on a new
/// connection, the same command given again included. The transfer it was
/// given for goes where it led, as in C, and a command that changes
/// nothing costs none (DIVERGENCE.md).
#[test]
fn a_transfer_starts_from_home_after_a_command_that_may_have_left_it() {
    let first = |then: &[&'static [u8]]| {
        let mut all: Vec<&'static [u8]> = vec![b"250 ok\r\n", FILE_OF_FIVE[0], b"200 binary\r\n"];
        all.extend_from_slice(&FILE_OF_FIVE[1..]);
        all.extend_from_slice(then);
        logged_in(&all)
    };
    let quotes = |cmd: &'static [u8]| {
        move |o: &mut Options| o.line.make_mut().unwrap().quote.set([cmd]).unwrap()
    };
    let plain = |_: &mut Options| {};
    let whole = "EPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n";
    // The type was set after the command, and is known.
    let known = "EPSV\r\nSIZE f\r\nRETR f\r\n";
    let mut home: Vec<&'static [u8]> = vec![b"250 home\r\n"];
    home.extend_from_slice(&FILE_OF_FIVE);
    // Given once: the next transfer is where its URL says.
    let talk = first(&home);
    let each = in_turn(&talk, &[(URL, &quotes(b"CWD d")), (URL, &plain)]);
    let sent = format!("PWD\r\nCWD d\r\n{whole}");
    assert!(each[0].1.ends_with(&sent), "{}", each[0].1);
    assert_eq!(each[1], (Ok(()), format!("CWD /\r\n{known}")));
    // Given to both: each is where it leads from home.
    let mut again = home.clone();
    again.insert(1, b"250 in d\r\n");
    let talk = first(&again);
    let each = in_turn(&talk, &[(URL, &quotes(b"CWD d")), (URL, &quotes(b"CWD d"))]);
    assert_eq!(each[1], (Ok(()), format!("CWD /\r\nCWD d\r\n{known}")));
    // To a directory: from home, as on a new connection.
    let mut into = home.clone();
    into.insert(1, b"250 in e\r\n");
    let talk = first(&into);
    let to_e = "ftp://127.0.0.1:PORT/e/f";
    let each = in_turn(&talk, &[(URL, &quotes(b"CWD d")), (to_e, &plain)]);
    assert_eq!(each[1], (Ok(()), format!("CWD /\r\nCWD e\r\n{known}")));
    // After the transfer.
    let mut then: Vec<&'static [u8]> = vec![FILE_OF_FIVE[0], b"200 binary\r\n"];
    then.extend_from_slice(&FILE_OF_FIVE[1..]);
    then.push(b"250 up\r\n");
    then.extend_from_slice(&home);
    let talk = logged_in(&then);
    let after = |o: &mut Options| {
        let line = o.line.make_mut().unwrap();
        line.postquote.set([&b"CDUP"[..]]).unwrap();
    };
    let each = in_turn(&talk, &[(URL, &after), (URL, &plain)]);
    assert!(each[0].1.ends_with("RETR f\r\nCDUP\r\n"), "{}", each[0].1);
    assert_eq!(each[1], (Ok(()), format!("CWD /\r\n{known}")));
    // A type given is set over.
    let talk = first(&FILE_OF_FIVE);
    let each = in_turn(&talk, &[(URL, &plain_type), (URL, &plain)]);
    assert!(
        each[0].1.contains("PWD\r\nTYPE A\r\nEPSV\r\nTYPE I\r\n"),
        "{}",
        each[0].1
    );
    assert_eq!(
        each[1].1, "EPSV\r\nSIZE f\r\nRETR f\r\n",
        "set by the first"
    );
    let mut both: Vec<&'static [u8]> = vec![b"200 text\r\n", FILE_OF_FIVE[0], b"200 binary\r\n"];
    both.extend_from_slice(&FILE_OF_FIVE[1..]);
    let talk = first(&both);
    let each = in_turn(&talk, &[(URL, &plain_type), (URL, &plain_type)]);
    assert_eq!(each[1], (Ok(()), format!("TYPE A\r\n{whole}")));
    // One that changes nothing.
    let talk = first(&FILE_OF_FIVE);
    let each = in_turn(&talk, &[(URL, &quotes(b"SITE CHMOD 644 f")), (URL, &plain)]);
    assert_eq!(each[1], (Ok(()), known.to_owned()));
    // The way home refused.
    let talk = first(&[b"550 gone\r\n"]);
    let each = in_turn(&talk, &[(URL, &quotes(b"CWD d")), (URL, &plain)]);
    assert_eq!(
        each[1],
        (Err(ErrorKind::RemoteAccessDenied), "CWD /\r\n".to_owned())
    );
}

/// Gives `TYPE A` before the transfer.
fn plain_type(o: &mut Options) {
    let line = o.line.make_mut().unwrap();
    line.quote.set([&b"TYPE A"[..]]).unwrap();
}

/// A connection the application may have logged in anew, or led astray
/// where the login never said where it started, serves no transfer after:
/// the next makes its own.
#[test]
fn a_connection_with_no_way_home_is_not_used_again() {
    let transfer: [&[u8]; 5] = [
        b"250 ok\r\n",
        FILE_OF_FIVE[0],
        b"200 binary\r\n",
        FILE_OF_FIVE[1],
        FILE_OF_FIVE[2],
    ];
    for (pwd, cmd) in [
        (&b"257 \"/\" is it\r\n"[..], &b"REIN"[..]),
        (b"257 \"/\" is it\r\n", b"MODE Z"),
        (b"500 no PWD\r\n", b"CWD d"),
    ] {
        let mut replies: Vec<&'static [u8]> = LOGIN_AND_SETUP[..3].to_vec();
        replies.push(pwd);
        replies.extend_from_slice(&transfer);
        let talk = Conversation::replies(&replies, false).greeting();
        let quotes = |o: &mut Options| o.line.make_mut().unwrap().quote.set([cmd]).unwrap();
        let each = in_turn(&talk, &[(URL, &quotes), (URL, &|_: &mut Options| {})]);
        assert_eq!(each[0].0, Ok(()), "{}", each[0].1);
        assert_eq!(each[1].1, "", "{}", cmd.escape_ascii());
        assert!(each[1].0.is_err(), "the other server says nothing more");
    }
}

/// A custom listing command is the application's like any other: one that
/// changes directory sends the next transfer home first, and one that
/// lists costs it nothing.
#[test]
fn a_custom_request_may_leave_home_too() {
    let dir = "ftp://127.0.0.1:PORT/";
    let custom = |cmd: &'static [u8]| {
        move |o: &mut Options| {
            o.http.custom.make_mut().unwrap().method = Some(cmd.to_vec());
        }
    };
    let plain = |_: &mut Options| {};
    let passive = FILE_OF_FIVE[0];
    let mut replies: Vec<&'static [u8]> =
        vec![passive, b"200 text\r\n", b"250 in d\r\n", b"250 home\r\n"];
    replies.extend_from_slice(&[passive, b"200 binary\r\n"]);
    replies.extend_from_slice(&FILE_OF_FIVE[1..]);
    let talk = logged_in(&replies);
    let each = in_turn(&talk, &[(dir, &custom(b"CWD d")), (URL, &plain)]);
    assert_eq!(
        each[0].0,
        Err(ErrorKind::FtpCouldntRetrFile),
        "{}",
        each[0].1
    );
    assert!(each[0].1.ends_with("TYPE A\r\nCWD d\r\n"), "{}", each[0].1);
    let whole = "EPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n";
    assert_eq!(each[1], (Ok(()), format!("CWD /\r\n{whole}")));
    // A listing.
    let mut replies: Vec<&'static [u8]> =
        vec![passive, b"200 text\r\n", b"150 here\r\n226 done\r\n"];
    replies.extend_from_slice(&[passive, b"200 binary\r\n"]);
    replies.extend_from_slice(&FILE_OF_FIVE[1..]);
    let talk = logged_in(&replies);
    let each = in_turn(&talk, &[(dir, &custom(b"MLSD")), (URL, &plain)]);
    assert!(each[0].1.ends_with("TYPE A\r\nMLSD\r\n"), "{}", each[0].1);
    assert_eq!(each[1], (Ok(()), whole.to_owned()));
}

/// A control connection closes saying nothing, whether it can still be
/// trusted or not: C's disconnect says no `QUIT` (`ftp_disconnect`). Here one
/// given up after a failure that left it in doubt, one kept and closed
/// as the multi goes, and one that looks dead.
#[test]
fn a_control_connection_closes_saying_nothing() {
    // Given up after a failure.
    let one = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"500 no SITE\r\n",
    ]);
    let two = control(&[b"150 here\r\n226 done\r\n"]);
    let (a, b) = (data(b""), data(b"hello"));
    let (mut m, counted) = counting(&[&one, &two], &[&a, &b]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.line
            .make_mut()
            .unwrap()
            .prequote
            .set([&b"SITE x"[..]])
            .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::QuoteError), "{}", text.text());
    m.remove(id, &mut NoEvents).unwrap();
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    m.remove(id, &mut NoEvents).unwrap();
    // Kept, the second, until the multi goes.
    assert_eq!(counted.open(), 1);
    drop(m);
    assert_eq!(counted.open(), 0);
    assert!(received(&one).ends_with("SITE x\r\n"), "{}", received(&one));
    assert_eq!(received(&two), COMMANDS);
    // Looking dead.
    let dead = control(&[b"150 here\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&dead], &[&file]);
    let (id, _, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{}", text.text());
    drop(m);
    assert_eq!(received(&dead), COMMANDS);
}

/// While the server is to connect back, an answer that comes instead
/// ends the wait: a refusal fails the accept, any other answer is weird
/// (`ftp_check_ctrl_on_data_wait`).
#[test]
fn an_answer_instead_of_the_server_s_connection_fails_the_accept() {
    // Read as C reads it blocking, which says so; a 421 fails the read,
    // its code told all the same.
    for (ahead, read, code, failed) in [
        (
            &b"150 here\r\n425 no\r\n"[..],
            "[FTP] getftpresponse -> result=0, nread=0, ftpcode=425\n",
            "FTP code: 425\n",
            ErrorKind::FtpAcceptFailed,
        ),
        (
            b"150 here\r\n350 hm\r\n",
            "[FTP] getftpresponse -> result=0, nread=0, ftpcode=350\n",
            "FTP code: 350\n",
            ErrorKind::WeirdServerReply,
        ),
        (
            b"150 here\r\n421 bye\r\n",
            "[FTP] getftpresponse -> result=28, nread=0, ftpcode=421\n",
            "FTP code: 421\n",
            ErrorKind::FtpAcceptFailed,
        ),
    ] {
        let ahead: &'static [u8] = Box::leak(ahead.to_vec().into_boxed_slice());
        let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
        replies.push(ahead);
        let control = Conversation::replies(&replies, false).greeting();
        let data = Conversation::replies(&[b"hello"], true).greeting();
        let (mut m, _) = serving_active(&[&control], &[&data]);
        let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
            o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        });
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Err(failed), "{said}");
        said_in_order(
            &said,
            &[
                "Ctrl conn has data while waiting for data conn\n",
                "[FTP] getftpresponse start\n",
                read,
                code,
            ],
        );
    }
}

/// The answer that ends the wait for the server to connect, come in
/// pieces: the rest of it is waited for, and it is read as one answer, not
/// its start taken for a refusal held from before (`getftpresponse`'s
/// loop). The lines are the C build's against such a server.
#[test]
fn an_answer_in_pieces_ends_the_wait_once_whole() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n42");
    replies.push(b"5 no\r\n");
    // The last comes unasked, once the test lets it.
    let control = Conversation::replies(&replies, false)
        .greeting()
        .volunteering(1)
        .held();
    control.allow(replies.len() - 1);
    let (mut m, _) = serving_active(&[&control], &[]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    for _ in 0..60 {
        m.perform(&mut NoEvents).unwrap();
    }
    let said = text.text();
    assert!(m.info_read().is_none(), "the rest is waited for: {said}");
    control.allow(replies.len());
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::FtpAcceptFailed), "{said}");
    said_in_order(
        &said,
        &[
            "Ctrl conn has data while waiting for data conn\n",
            "[FTP] getftpresponse start\n",
            "[FTP] getftpresponse -> result=0, nread=6, ftpcode=425\n",
            "FTP code: 425\n",
        ],
    );
    assert_eq!(said.matches("getftpresponse start").count(), 1, "{said}");
    assert!(!said.contains("negative response in cache"), "{said}");
}

/// While the server is to connect back, the wait ends as C's accept
/// filter ends it (`cf_tcp_accept_timeleft`), with 12: at the accept
/// timeout (60 s unless set), or at the connect limit, counted from the
/// data connection's start, whenever that limit has less left than the
/// whole accept timeout, however much of the wait is spent, so that a
/// wait of 3 s under a connect limit of 4 s ends at 4 s. The overall
/// limit ends it first, with 28, as the multi's check before the step
/// finds it. A server that has not answered RETR has its answer awaited
/// after, the connect limit counted from the data connection's start
/// still, as C's `connect_start_ms` stays set: under none, for the
/// server's minute. Each transfer is woken only by its timers; the times
/// are the C build's, measured against such servers.
#[test]
fn the_wait_for_the_server_to_connect_ends_as_c_s_does() {
    use crate::time::TimeLimit;
    let ms = std::time::Duration::from_millis;
    let accept = ErrorKind::FtpAcceptTimeout;
    let timedout = ErrorKind::OperationTimedout;
    // The accept timeout, connect limit and overall limit; when the
    // transfer ends with RETR answered and with it not, and how.
    let cases = [
        ((Some(1000), None, None), (1000, 61_000), accept),
        ((Some(1000), Some(3000), None), (1000, 3000), accept),
        ((None, Some(2000), None), (2000, 2000), accept),
        ((Some(3000), Some(2000), None), (2000, 2000), accept),
        ((Some(3000), Some(4000), None), (4000, 4000), accept),
        ((Some(3000), None, Some(2000)), (2000, 2000), timedout),
        ((Some(3000), Some(5000), Some(4000)), (4000, 4000), timedout),
    ];
    for answered in [true, false] {
        for ((wait, connect, total), (ends_answered, ends_held), failed) in cases {
            let ends = if answered { ends_answered } else { ends_held };
            let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
            if answered {
                replies.push(b"150 here\r\n");
            }
            let control = Conversation::replies(&replies, false).greeting();
            let (mut m, _, clock) = never_connecting(&control);
            let start = crate::time::Clock::now(&clock);
            let (id, _, text) = added(&mut m, URL, |o| {
                let line = o.line.make_mut().unwrap();
                line.ftp.port = Some(b"-".to_vec());
                line.ftp.accept_timeout = wait.and_then(TimeLimit::from_millis);
                o.limits.connect = connect.and_then(TimeLimit::from_millis);
                o.limits.total = total.and_then(TimeLimit::from_millis);
            });
            let case = format!("{wait:?} {connect:?} {total:?}, answered {answered}");
            let mut ended = None;
            while crate::time::Clock::now(&clock).since(start) <= ms(120_000) {
                for _ in 0..40 {
                    m.perform(&mut NoEvents).unwrap();
                }
                ended = m.info_read().map(|e| (e.id, e.result));
                if ended.is_some() {
                    break;
                }
                // Each wake has something to look at: no timer fires
                // again and again at an instant gone.
                let next = m.timeout().unwrap_or_else(|| panic!("{case}: no wake"));
                assert!(next > ms(0), "{case}: woken at once: {}", text.text());
                clock.advance(next);
            }
            let said = text.text();
            let ended = ended.unwrap_or_else(|| panic!("{case}: never ended: {said}"));
            assert_eq!(ended, (id, Err(failed)), "{case}: {said}");
            let took = crate::time::Clock::now(&clock).since(start);
            assert_eq!(took, ms(ends), "{case}: {said}");
            if failed == accept {
                assert!(
                    said.contains("Accept timeout occurred while waiting server connect\n"),
                    "{case}: {said}"
                );
                assert!(!said.contains("Operation timed out"), "{case}: {said}");
            } else {
                // The size `SIZE` said is the request's only once `RETR`
                // is answered.
                let of = if answered { " out of 5" } else { "" };
                let line = format!(
                    "Operation timed out after {ends} milliseconds with 0{of} bytes received\n"
                );
                assert!(said.contains(&line), "{case}: {said}");
            }
        }
    }
}

/// A socket that began to listen half a second into the transfer is
/// woken as the connect limit runs out, counted from then: the server's
/// time to answer, which the command's back and forth arms, is the
/// transfer's time left with that limit in it, as C's is
/// (`Curl_pp_state_timeleft_ms`). The C build ends such a download at the
/// limit counted from the listen, with 12, not at the next poll.
#[test]
fn a_late_listen_is_woken_at_its_own_connect_limit() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    // Held before the answer to PWD, so that the transfer listens half a
    // second after it started.
    let control = Conversation::replies(&replies, false).greeting().held();
    control.allow(3);
    let (mut m, _, clock) = never_connecting(&control);
    let start = crate::time::Clock::now(&clock);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    clock.advance(std::time::Duration::from_millis(500));
    control.allow(replies.len());
    let mut ended = None;
    for _ in 0..10 {
        for _ in 0..40 {
            m.perform(&mut NoEvents).unwrap();
        }
        ended = m.info_read().map(|e| (e.id, e.result));
        if ended.is_some() {
            break;
        }
        clock.advance(m.timeout().expect("a wake"));
    }
    let said = text.text();
    assert_eq!(
        ended,
        Some((id, Err(ErrorKind::FtpAcceptTimeout))),
        "{said}"
    );
    let took = crate::time::Clock::now(&clock).since(start);
    assert_eq!(took, std::time::Duration::from_millis(2500), "{said}");
}

/// A trace that moves the clock on by a millisecond as the accept filter
/// says for the `armed`th time that the server has not connected yet: the
/// time passes within the step, between the accept's last look at it and
/// the multi's after the step.
#[derive(Clone)]
struct Lagging {
    text: Text,
    clock: ManualClock,
    armed: Arc<std::sync::atomic::AtomicU32>,
}

impl DebugHandler for Lagging {
    fn debug(&self, cx: &mut TransferCx<'_>, kind: DebugKind, data: &[u8]) {
        let needle = b"nothing heard from the server yet";
        if kind == DebugKind::Text
            && data.windows(needle.len()).any(|w| w == needle)
            && self.armed.load(std::sync::atomic::Ordering::Relaxed) > 0
            && self
                .armed
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed)
                == 1
        {
            self.clock.advance(std::time::Duration::from_millis(1));
        }
        self.text.debug(cx, kind, data);
    }
}

/// A wait for the server to connect whose connect limit runs out within
/// the step that found a millisecond of it left ends as the multi looks
/// after the step, with 28, the time counted from the listen: the check
/// C makes after its state machine (`mstate_handle_timeout` with
/// `connect_start_ms`). The C build ends so, now and then, when its wake
/// comes as the limit runs out: "Operation timed out after 2001
/// milliseconds with 0 out of 10 bytes received".
#[test]
fn a_connect_limit_spent_within_the_step_ends_the_wait_as_the_multi_looks() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let (mut m, _, clock) = never_connecting(&control);
    let lagging = Lagging {
        text: Text::default(),
        clock: clock.clone(),
        armed: Arc::default(),
    };
    let debug = Handler::debug(lagging.clone()).unwrap();
    let (id, _, _) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
        o.callbacks.rare.set(|r| &mut r.debug, Some(debug)).unwrap();
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    clock.advance(std::time::Duration::from_millis(1999));
    // The pass looks for the server twice.
    lagging.armed.store(2, std::sync::atomic::Ordering::Relaxed);
    m.perform(&mut NoEvents).unwrap();
    let said = lagging.text.text();
    let ended = m.info_read().unwrap_or_else(|| panic!("{said}"));
    assert_eq!(
        (ended.id, ended.result),
        (id, Err(ErrorKind::OperationTimedout)),
        "{said}"
    );
    assert!(
        said.contains("Operation timed out after 2000 milliseconds with 0 out of 5 bytes received"),
        "{said}"
    );
    assert!(!said.contains("Accept timeout"), "{said}");
}

/// A wait for the server to connect that runs out of time fails the
/// accept as C's filter does: its connect call says so and names the
/// chain that failed, which stays in place until the transfer's end
/// closes it, as a failure of the transfer alone the control connection
/// kept (the C build's trace of the same download).
#[test]
fn an_accept_out_of_time_is_closed_at_the_transfer_s_end() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let (mut m, counted, clock) = never_connecting(&control);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |o| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
    });
    for _ in 0..40 {
        m.perform(&mut NoEvents).unwrap();
    }
    assert!(m.info_read().is_none(), "the server is waited for");
    clock.advance(std::time::Duration::from_millis(2000));
    m.perform(&mut NoEvents).unwrap();
    let ended = m.info_read().expect("out of time");
    let said = text.text();
    assert_eq!(
        (ended.id, ended.result),
        (id, Err(ErrorKind::FtpAcceptTimeout)),
        "{said}"
    );
    let intact = format!("Connection #0 to host 127.0.0.1:{PORT} left intact\n");
    said_in_order(
        &said,
        &[
            "Accept timeout occurred while waiting server connect\n",
            "[TCP-ACCEPT-1] Curl_conn_connect(block=0) -> 12, done=0\n",
            "[TCP-ACCEPT-1] Curl_conn_connect(), filter returned 12\n",
            "[DOING_MORE] failed to connect [CHAIN-1][!TCP-ACCEPT]<fd=1001>\n",
            "[FAILED] multi_done: status: 12 prem: 0 done: 0\n",
            "[FTP] [STOP] closing DATA connection\n",
            "[TCP-ACCEPT-1] destroy\n",
            "[TCP-ACCEPT-1] cf_socket_close, fd=1001\n",
            "Received only partial file: 0 bytes\n",
            &intact,
        ],
    );
    assert_eq!(counted.open(), 1, "only the control connection is left");
}

/// The connection kept after a wait for the server to connect ran out
/// of time serves the next transfer, whose data connection has the
/// connect limit to itself: the start of the one given up is the
/// request's, gone with it. C keeps that start on the connection
/// (`connect_start_ms`, cleared only by a connect that completes), so the
/// next transfer on it finds its time spent and fails at once with 28,
/// "server response timeout" (the C build, two URLs on one command line).
#[test]
fn a_connection_kept_after_an_accept_out_of_time_serves_the_next_transfer() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.extend_from_slice(&[
        b"150 here\r\n",
        b"200 EPRT ok\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    let control = Conversation::replies(&replies, false).greeting();
    let never = Conversation::replies(&[], true).greeting();
    let file = Conversation::replies(&[b"hello"], true).greeting();
    let hour = std::time::Duration::from_secs(3600);
    let (mut m, _) = serving_active_with(&[&control], &[], ACCEPT_AFTER, |net| {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        net.with_incoming(ip, ACTIVE_FROM, &never, hour)
            .with_incoming(ip, ACTIVE_FROM, &file, ACCEPT_AFTER)
    });
    let set = |o: &mut Options| {
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
        o.limits.connect = crate::time::TimeLimit::from_millis(2000);
    };
    let (id, _, text) = added(&mut m, URL, set);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::FtpAcceptTimeout), "{}", text.text());
    let (id, body, text) = added(&mut m, URL, set);
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert!(said.contains("Reusing existing ftp: connection"), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
}

/// A range whose data connection closes before its end fails, saying
/// how many bytes it missed (`cw_download_write`'s end of response).
#[test]
fn a_range_cut_short_says_what_it_missed() {
    let control = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    let file = data(b"hel");
    let mut m = serving(&[&control], &[&file]);
    let (id, body, text) = added(&mut m, URL, |o| o.range = Some(b"0-3".to_vec()));
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hel");
    assert!(
        said.contains("end of response with 1 bytes missing"),
        "{said}"
    );
    assert!(!said.contains("Received only partial file"), "{said}");
}

/// A file of a single byte is read: what is left of a size said comes
/// from the bytes that came, and none of the file's is taken for them.
#[test]
fn a_file_of_one_byte_is_read_whole() {
    let replies: [&[u8]; 8] = [
        b"220 hi\r\n",
        b"331 password?\r\n",
        b"230 in\r\n",
        b"257 \"/\" is it\r\n",
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"213 1\r\n",
        b"150 here\r\n226 done\r\n",
    ];
    let talk = Conversation::replies(&replies, false).greeting();
    let file = data(b"x");
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"x");
}

/// A download on a share that keeps names tells the application of each
/// use of them where C locks them: the control connection's name looked
/// up, kept and let go, then the data connection's, then the names pruned
/// at the end (the C build's lock function, called seven times over the
/// same download). A data connection slow to connect lets its name go
/// once, as it connects, not as each call finds it still connecting.
#[test]
fn a_share_s_names_are_told_for_both_connections() {
    use crate::share::{Kind, Told};
    for (slow, data_peer) in [
        (false, Net::Accepts),
        (
            true,
            Net::AcceptsAfter(std::time::Duration::from_millis(50)),
        ),
    ] {
        let share = crate::share::Share::new().unwrap();
        share.keep(Kind::Names).unwrap();
        let told = Told::new(&share);
        let talk = control(&[b"150 here\r\n226 done\r\n"]);
        let file = data(b"hello");
        let clock = ManualClock::new().unwrap();
        let at = SocketAddr::from(([127, 0, 0, 1], PORT));
        let data_at = SocketAddr::from(([127, 0, 0, 1], DATA_PORT));
        let net = FakeNet::new(clock.clone())
            .with_peer(at, Net::Accepts)
            .with_peer(data_at, data_peer)
            .with_conversation(at, talk.clone())
            .with_conversation(data_at, file);
        let env = Env {
            clock: Box::new(clock),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m = Multi::with_env(env).unwrap();
        let mut e = Easy::new();
        e.set_share_watched(share.clone(), told.handler()).unwrap();
        let (id, body, text) = added_easy(&mut m, URL, e, |_| {});
        // The clock still, each pass finds the data connection connecting.
        for _ in 0..10 {
            m.perform(&mut NoEvents).unwrap();
        }
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        assert_eq!(result, Ok(()), "{}", text.text());
        assert_eq!(*body.0.lock().unwrap(), b"hello");
        assert_eq!(told.uses(), [Kind::Names; 7], "slow: {slow}");
    }
}

/// A share's locks of its names, written into the trace `Text` holds as
/// they are taken, a `LOCK` line each, among its lines.
struct LockLog(Text);

impl crate::share::ShareLock for LockLog {
    fn lock(&self, kind: crate::share::Kind, _: crate::share::Access) {
        if kind == crate::share::Kind::Names {
            self.0.0.lock().unwrap().extend_from_slice(b"LOCK\n");
        }
    }

    fn unlock(&self, _: crate::share::Kind) {}
}

/// `e` on a share keeping names, its locks of them logged in `text`.
fn lock_logged(e: &mut Easy, text: &Text) {
    let share = crate::share::Share::new().unwrap();
    share.keep(crate::share::Kind::Names).unwrap();
    let watch = Handler::<dyn crate::share::ShareLock>::new(LockLog(text.clone()), |b| b);
    e.set_share_watched(share, watch.unwrap()).unwrap();
}

/// The lines of `said` that place a share's locks of its names: each lock,
/// and each connection said to be established.
fn lock_marks(said: &str) -> Vec<&str> {
    said.lines()
        .filter(|l| *l == "LOCK" || l.starts_with("Established "))
        .map(|l| l.split(" to ").next().unwrap())
        .collect()
}

/// A setup's DNS filter lets go of its entry of a share's names as it is
/// destroyed, right after the connection is said to be established, as
/// C's lock function is called (`cf_dns_ctx_destroy`): the control
/// connection's name looked up and kept, let go once it is established;
/// the data connection's the same; the names pruned at the end. The
/// sequence is C's, run over the same download.
#[test]
fn a_share_s_names_are_let_go_as_each_connection_is_established() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let text = Text::default();
    let mut e = Easy::new();
    lock_logged(&mut e, &text);
    let (id, body, said) = added_easy(&mut m, URL, e, |o| {
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(text.clone()).unwrap()),
            )
            .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", said.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let said = text.text();
    let established = "Established connection";
    let second = "Established 2nd connection";
    assert_eq!(
        lock_marks(&said),
        [
            "LOCK",
            "LOCK",
            established,
            "LOCK",
            "LOCK",
            "LOCK",
            second,
            "LOCK",
            "LOCK"
        ],
        "{said}"
    );
}

/// The address an active download offers is resolved through a share's
/// names and held until the socket listening for the server is set as
/// the data connection's filter, then let go of, as C's
/// `ftp_state_use_port` lets go of it as it cleans up; the wait for the
/// server is armed after. The sequence is C's over the same download:
/// the control connection's lookup and keeping, its filter's letting go
/// at "Established", the offered address's lookup, keeping and letting
/// go, and the names pruned at the end.
#[test]
fn an_offered_address_is_let_go_of_once_its_socket_listens() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let (mut m, _) = serving_active(&[&control], &[&data]);
    let text = Text::default();
    let mut e = Easy::new();
    lock_logged(&mut e, &text);
    let (id, body, _) = added_tracing(&mut m, URL, e, b"all", |o| {
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(text.clone()).unwrap()),
            )
            .unwrap();
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let listens = "[TCP-ACCEPT-1] set filter for listen socket";
    let marks: Vec<&str> = said
        .lines()
        .filter_map(|l| match l {
            "LOCK" => Some(l),
            _ if l.contains(listens) => Some(listens),
            _ => ["Established connection", "Established 2nd connection"]
                .into_iter()
                .find(|e| l.contains(e)),
        })
        .collect();
    assert_eq!(
        marks,
        [
            "LOCK",
            "LOCK",
            "Established connection",
            "LOCK",
            "LOCK",
            "LOCK",
            listens,
            "LOCK",
            "Established 2nd connection",
            "LOCK",
        ],
        "{said}"
    );
    said_in_order(
        &said,
        &[
            listens,
            "LOCK\n",
            "[TIMER] [FTP_ACCEPT] set for ",
            "Established 2nd connection",
        ],
    );
}

/// Each lookup says its lines where C's says them about the share's lock
/// of its names: the debug build's `hostip_resolv(` before the cache is
/// looked in, what it had after, the start, then the keeping after the
/// entry is put (`hostip_resolv`, `Curl_dnscache_get`,
/// `Curl_dnscache_add`). The sequence is C's for an active download: the
/// control connection's lookup, then the offered address's.
#[cfg(feature = "debug-hooks")]
#[test]
fn a_lookup_s_lines_fall_about_the_share_s_locks_as_c_s() {
    let mut replies = ACTIVE_LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&replies, false).greeting();
    let data = Conversation::replies(&[b"hello"], true).greeting();
    let (mut m, _) = serving_active(&[&control], &[&data]);
    let text = Text::default();
    let mut e = Easy::new();
    lock_logged(&mut e, &text);
    let (id, _, _) = added_tracing(&mut m, URL, e, b"dns", |o| {
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(text.clone()).unwrap()),
            )
            .unwrap();
        o.line.make_mut().unwrap().ftp.port = Some(b"-".to_vec());
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    let lines = [
        "hostip_resolv(",
        "cache lookup",
        "hostip_resolv started",
        "cached entry",
    ];
    let marks: Vec<&str> = said
        .lines()
        .filter_map(|l| match l {
            "LOCK" => Some(l),
            _ => lines.into_iter().find(|m| l.contains(m)),
        })
        .collect();
    let lookup = [
        "hostip_resolv(",
        "LOCK",
        "cache lookup",
        "hostip_resolv started",
        "LOCK",
        "cached entry",
    ];
    let expected = [&lookup[..], &["LOCK"], &lookup[..], &["LOCK", "LOCK"]].concat();
    assert_eq!(marks, expected, "{said}");
}

/// Through a SOCKS5 proxy that is not to resolve the name, each
/// connection has two DNS filters, the proxy's and its target's, each
/// holding its entry until it is destroyed: twelve locks in all, as C's
/// over the same download.
#[test]
fn a_socks_target_s_entry_is_let_go_as_its_filter_goes() {
    let talk = through(&[&[5, 0]], &granted(PORT));
    let data = [&granted(DATA_PORT)[..], b"hello"].concat();
    let file = Conversation::replies(&[&[5, 0], &data], true).per_send();
    let mut m = proxied(&talk, &file);
    let text = Text::default();
    let mut e = Easy::new();
    lock_logged(&mut e, &text);
    let (id, body, _) = added_easy(&mut m, URL, e, |o| {
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(text.clone()).unwrap()),
            )
            .unwrap();
        o.set_proxy_url(Some(
            format!("socks5://127.0.0.1:{PROXY_PORT}").into_bytes(),
        ))
        .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let established = "Established connection";
    let second = "Established 2nd connection";
    assert_eq!(
        lock_marks(&said),
        [
            "LOCK",
            "LOCK",
            "LOCK",
            "LOCK",
            established,
            "LOCK",
            "LOCK",
            "LOCK",
            "LOCK",
            "LOCK",
            second,
            "LOCK",
            "LOCK",
            "LOCK"
        ],
        "{said}"
    );
}

/// A SOCKS5 proxy refusing the control connection's connect fails the
/// setup with both its DNS filters holding their entries, the proxy's and
/// its target's: each is let go of as the transfer is done
/// (`CF_CTRL_DATA_DONE`), beside the names' pruning, as C's are.
#[test]
fn a_refused_socks_connect_lets_go_of_both_filters_entries() {
    let [hi, lo] = PORT.to_be_bytes();
    let refused = [5, 5, 0, 1, 127, 0, 0, 1, hi, lo];
    let talk = Conversation::replies(&[&[5, 0], &refused], true).per_send();
    let unused = data(b"");
    let mut m = proxied(&talk, &unused);
    let text = Text::default();
    let mut e = Easy::new();
    lock_logged(&mut e, &text);
    let (id, _, _) = added_easy(&mut m, URL, e, |o| {
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(text.clone()).unwrap()),
            )
            .unwrap();
        o.set_proxy_url(Some(
            format!("socks5://127.0.0.1:{PROXY_PORT}").into_bytes(),
        ))
        .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert!(result.is_err(), "{said}");
    let marks: Vec<&str> = said
        .lines()
        .filter(|l| *l == "LOCK" || l.contains("multi_done: "))
        .map(|l| l.split("multi_done").next().unwrap())
        .collect();
    let done = "[MULTI] [FAILED] ";
    assert_eq!(
        marks,
        ["LOCK", "LOCK", "LOCK", "LOCK", done, "LOCK", "LOCK", "LOCK"],
        "{said}"
    );
}

/// Over implicit TLS, the connections said to be established once their
/// handshakes are made, each DNS filter lets go of its entry then, as over
/// plain FTP: seven locks, as C's.
#[test]
fn a_protected_connection_s_entry_is_let_go_as_it_is_established() {
    use crate::tls::fake::{self, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let replies = [
        WELCOME.to_vec(),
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
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    let talk = Conversation::replies(&replies, false).per_send();
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send();
    let mut m = serving(&[&talk], &[&file]);
    let text = Text::default();
    let mut e = Easy::new();
    e.set_libraries(with_tls());
    lock_logged(&mut e, &text);
    let (id, body, _) = added_easy(&mut m, "ftps://127.0.0.1:PORT/f", e, |o| {
        o.callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(text.clone()).unwrap()),
            )
            .unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    let established = "Established connection";
    let second = "Established 2nd connection";
    assert_eq!(
        lock_marks(&said),
        [
            "LOCK",
            "LOCK",
            established,
            "LOCK",
            "LOCK",
            "LOCK",
            second,
            "LOCK",
            "LOCK"
        ],
        "{said}"
    );
}

/// The transfer's FTP state is set up as it connects, said without a
/// state, as C's says it now that the state is its FTP filter's, made
/// after (`ftp_setup_connection`).
#[test]
fn the_setup_is_said_without_a_state() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    said_in_order(
        &said,
        &[
            "[MULTI] [CONNECT] [PGRS-POSTQUEUE] set\n",
            "[FTP] setup connection -> 0\n",
            "[MULTI] [CONNECT] [CPOOL] added connection 0.",
        ],
    );
}

/// A download asked for no range is read to its data connection's end,
/// which FTP's filter says reliably (`CF_TYPE_SAFE_EOS`): in the read
/// that met it, the data connection is shut down and closed, all said as
/// FTP's filter's reads, as C's says them (`cf_ftp_recv`), and DONE has
/// no data connection left to close.
#[test]
fn a_download_is_read_to_its_data_connection_s_end() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added_tracing(&mut m, URL, Easy::new(), b"all", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello", "{said}");
    said_in_order(
        &said,
        &[
            "[MULTI] [DID] -> [PERFORMING], err=0\n",
            "[TCP-1] recv(len=16384) -> 0, 5\n",
            "[FTP] recv(len=16384) -> 0, 5\n",
            "[TCP-1] recv(len=16384) -> 0, 0\n",
            "[MULTI] [PERFORMING] shutdown start on secondary connection\n",
            "[TCP-1] destroy\n",
            "[TCP-1] cf_socket_close, fd=1001\n",
            "[FTP] recv(len=16384) -> 0, 0\n",
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
        ],
    );
    // A debug build says the end as it is met.
    #[cfg(feature = "debug-hooks")]
    said_in_order(
        &said,
        &[
            "[FTP] recv(len=16384) -> 0, 0\n",
            "sendrecv_dl: we are done\n",
        ],
    );
    assert!(!said.contains("closing DATA connection"), "{said}");
}

/// A file longer than its size said is read to its end all the same, and
/// all of it written, its size then found wrong: the transfer fails, its
/// connection closed, as C's build fails it against such a server
/// (`Curl_sendrecv`'s "bytes remaining to read", measured 2026-11-27).
#[test]
fn a_file_longer_than_its_size_is_read_to_its_end_and_fails() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = Conversation::replies(&[b"hello world"], true)
        .greeting()
        .giving(std::num::NonZeroUsize::new(3).unwrap());
    let mut m = serving(&[&talk], &[&file]);
    let (id, body, text) = added(&mut m, URL, |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Err(ErrorKind::PartialFile), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"hello world", "{said}");
    assert!(
        said.contains("transfer closed with -6 bytes remaining to read"),
        "{said}"
    );
    // Found once the reads are over, not by one (`Curl_sendrecv`).
    assert!(!said.contains("sendrecv_dl() -> 18"), "{said}");
    assert!(!said.contains("Excess"), "{said}");
}

/// A resumed download's reads ask for no more than is left of its size:
/// what the data connection sends past it is not read (`xfer_recv_resp`'s
/// cap, a range's end not being its data connection's), and the data
/// connection is closed as the transfer is done, unshut
/// (`ftp_done_secondary_socket`).
#[test]
fn a_resumed_file_is_read_no_further_than_its_size() {
    let talk = logged_in(&[
        b"229 Entering Extended Passive Mode (|||8022|)\r\n",
        b"200 binary\r\n",
        b"213 5\r\n",
        b"350 restarting\r\n",
        b"150 here\r\n226 done\r\n",
    ]);
    let file = Conversation::replies(&[b"llo world"], true)
        .greeting()
        .giving(std::num::NonZeroUsize::new(3).unwrap());
    let mut m = serving(&[&talk], &[&file]);
    let e = Easy::new();
    let (id, body, text) = added_tracing(&mut m, URL, e, b"all", |o| {
        o.resume = Some(crate::options::Resume::At(
            crate::options::ResumeOffset::new(2).unwrap(),
        ));
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(*body.0.lock().unwrap(), b"llo", "{said}");
    assert!(said.contains("[FTP] recv(len=3) -> 0, 3\n"), "{said}");
    assert!(!said.contains("shutdown start"), "{said}");
    said_in_order(
        &said,
        &[
            "[MULTI] [PERFORMING] -> [FINISH], err=0\n",
            "[MULTI] [FINISH] -> [DONE], err=0\n",
            "[FTP] [STOP] closing DATA connection\n",
            "[TCP-1] destroy\n",
        ],
    );
}

/// A control connection serves only a transfer logging in with the same
/// account (`Curl_ftp_conns_match`): one with another makes its own, and one
/// with the same takes it.
#[test]
fn a_connection_is_reused_only_with_the_same_account() {
    let run = |second: &'static [u8]| {
        let again: [&[u8]; 3] = [
            b"229 Entering Extended Passive Mode (|||8022|)\r\n",
            b"213 5\r\n",
            b"150 here\r\n226 done\r\n",
        ];
        let mut first: Vec<&[u8]> = LOGIN_AND_SETUP.to_vec();
        first.push(b"150 here\r\n226 done\r\n");
        first.extend_from_slice(&again);
        let one = Conversation::replies(&first, false).greeting();
        let mut fresh: Vec<&[u8]> = LOGIN_AND_SETUP.to_vec();
        fresh.push(b"150 here\r\n226 done\r\n");
        let two = Conversation::replies(&fresh, false).greeting();
        let (f1, f2) = (data(b"hello"), data(b"hello"));
        let mut m = serving(&[&one, &two], &[&f1, &f2]);
        for account in [&b"mine"[..], second] {
            let (id, _, text) = added(&mut m, URL, |o| {
                o.line.make_mut().unwrap().ftp.account =
                    Some(crate::options::ForOrigin::new(account.to_vec()));
            });
            let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
            assert_eq!(result, Ok(()), "{}", text.text());
            m.remove(id, &mut NoEvents).unwrap();
        }
        !two.received().is_empty()
    };
    assert!(!run(b"mine"), "the same account takes the connection");
    assert!(run(b"another"), "another makes its own");
}

/// Whether `CCC` is sent is the connection's, taken as the transfer is
/// routed: asked for by a header callback in the middle of the login, it
/// is not sent on this connection, whose route says none. C reads
/// `CURLOPT_FTP_SSL_CCC` as `PROT` is answered (`ftp_state_prot_resp`)
/// and sends it.
#[test]
fn ccc_asked_for_during_the_login_is_not_sent() {
    use crate::tls::fake::{self, FakeTls, WELCOME};
    let tls = |plain: &[u8]| fake::records(plain).unwrap();
    let control = [
        WELCOME.to_vec(),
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
    let file = [WELCOME.to_vec(), tls(b"hello")];
    let file: Vec<&[u8]> = file.iter().map(Vec::as_slice).collect();
    let file = Conversation::replies(&file, true).per_send();
    let mut m = serving(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let (id, body, text) = added_with(&mut m, "ftps://127.0.0.1:PORT/f", Some(libraries), |o| {
        crate::proto::sets_midway::on_header(o, b"230 ", |o| {
            o.line.make_mut().unwrap().ftp.ssl_ccc = Ccc::Passive;
        });
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(*body.0.lock().unwrap(), b"hello");
    drop(m);
    let sent = fake::read_client(&control.received()).unwrap();
    let sent = String::from_utf8_lossy(&sent);
    assert!(
        sent.contains(
            "USER anonymous\r\nPASS ftp@example.com\r\nPBSZ 0\r\nPROT P\r\nPWD\r\nEPSV\r\n\
             TYPE I\r\nSIZE f\r\nRETR f\r\n"
        ),
        "{sent}"
    );
}

/// How `CCC` takes the TLS off is the connection's too: a passive one,
/// made active by a header callback in the middle of the login, still
/// sends no close_notify. C reads `CURLOPT_FTP_SSL_CCC` again as `CCC` is
/// answered (`ftp_state_ccc_resp`) and sends one.
#[test]
fn ccc_made_active_during_the_login_stays_passive() {
    use crate::tls::fake::{self, CLOSE};
    let mut ccc = fake::records(b"200 CCC\r\n").unwrap();
    ccc.extend_from_slice(CLOSE);
    let (result, sent, said, _) = cleared_with(Ccc::Passive, &ccc, |o| {
        crate::proto::sets_midway::on_header(o, b"230 ", |o| {
            o.line.make_mut().unwrap().ftp.ssl_ccc = Ccc::Active;
        });
    });
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(
        after_ccc(&sent),
        "CCC\r\nPWD\r\nEPSV\r\nTYPE I\r\nSIZE f\r\nRETR f\r\n",
        "{said}"
    );
}

/// The order `AUTH` asks for TLS in is the connection's, taken as the
/// transfer is routed: changed by a header callback at the greeting, it
/// is not this connection's. C reads `CURLOPT_FTPSSLAUTH` as the greeting
/// is answered (`ftp_state_user`, `ftp_state_auth`) and asks `TLS` first.
#[test]
fn the_auth_order_changed_at_the_greeting_is_not_this_connection_s() {
    use crate::options::{SslAuth, UseSsl};
    use crate::tls::fake::FakeTls;
    let mut refused: Vec<&'static [u8]> = vec![b"220 hi\r\n", b"500 no\r\n", b"500 no\r\n"];
    refused.extend_from_slice(&LOGIN_AND_SETUP[1..]);
    refused.push(b"150 here\r\n226 done\r\n");
    let control = Conversation::replies(&refused, false).greeting();
    let file = data(b"hello");
    let mut m = serving(&[&control], &[&file]);
    let backend: &'static FakeTls = Box::leak(Box::new(FakeTls::ticketing().unwrap()));
    let libraries = SharedLibraries::new(Libraries {
        tls: Some(Library::Static(backend)),
        ..Libraries::NONE
    })
    .unwrap();
    let (id, _, text) = added_with(&mut m, URL, Some(libraries), |o| {
        o.line.make_mut().unwrap().use_ssl = UseSsl::Try;
        crate::proto::sets_midway::on_header(o, b"220 ", |o| {
            o.line.make_mut().unwrap().ftp.ssl_auth = SslAuth::Tls;
        });
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    let sent = received(&control);
    assert!(sent.starts_with("AUTH SSL\r\nAUTH TLS\r\nUSER"), "{sent}");
}

/// Whether the login asks for TLS is the connection's, taken as the
/// transfer is routed: TLS tried for by a socket callback, before the
/// connection is made, is not asked of this connection. C reads
/// `CURLOPT_USE_SSL` as its FTP filter is made, after the socket
/// callback (`cf_ftp_ctx_create`), and sends `AUTH`.
#[test]
fn tls_tried_for_once_routed_is_not_asked_of_this_connection() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        crate::proto::sets_midway::on_socket(o, |o| {
            o.line.make_mut().unwrap().use_ssl = crate::options::UseSsl::Try;
        });
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(received(&talk), COMMANDS);
}

/// Whether `EPSV` is asked first is the connection's from its start, as
/// C's `conn->bits.ftp_use_epsv` is from the connection's making
/// (`allocate_conn`): turned off by a socket callback, before the
/// connection is made, it is still asked on this connection.
#[test]
fn epsv_turned_off_once_routed_is_still_asked_on_this_connection() {
    let talk = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let mut m = serving(&[&talk], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        crate::proto::sets_midway::on_socket(o, |o| {
            o.line.make_mut().unwrap().ftp.use_epsv = false;
        });
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    assert_eq!(received(&talk), COMMANDS);
}

/// A server whose answer to a command after the transfer goes on without
/// end, line after line, is read a few times a step, so that the
/// transfer's time limit passes and ends it.
#[test]
fn an_endless_answer_after_the_transfer_ends_at_the_time_limit() {
    let mut replies = LOGIN_AND_SETUP.to_vec();
    replies.push(b"150 here\r\n226 done\r\n");
    replies.push(b"200-going\r\n");
    let control = Conversation::replies(&replies, false)
        .greeting()
        .endless(std::time::Duration::from_millis(1))
        .endless_lines(b"still going\r\n");
    let file = data(b"hello");
    let mut m = serving(&[&control], &[&file]);
    let (id, _, text) = added(&mut m, URL, |o| {
        o.limits.total = crate::time::TimeLimit::from_millis(50);
        let line = o.line.make_mut().unwrap();
        line.postquote.set([&b"NOOP"[..]]).unwrap();
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Err(ErrorKind::OperationTimedout), "{}", text.text());
    assert!(received(&control).ends_with("NOOP\r\n"));
}

/// The pre-request handler, called before the login, finds the ends it is
/// given in the transfer's report too, not those of the request before.
#[test]
fn a_prereq_handler_finds_the_new_connection_in_the_report() {
    /// The ends it was given, and those it found.
    type Pair = (Option<String>, Option<String>);
    #[derive(Clone, Default)]
    struct Seen(Arc<Lock<Vec<Pair>>>);
    impl crate::handler::PrereqHandler for Seen {
        fn prereq(
            &self,
            cx: &mut TransferCx<'_>,
            ends: Option<&crate::report::Ends>,
        ) -> Result<(), crate::multi::Abort> {
            let id = cx.me();
            let told = ends.map(|e| format!("{e:?}"));
            let report = cx.info(id).expect("the transfer's own");
            let found = report.primary().map(|e| format!("{e:?}"));
            self.0.lock().unwrap().push((told, found));
            Ok(())
        }
    }
    let moved = format!(
        "HTTP/1.1 302 Moved\r\nLocation: ftp://127.0.0.1:{PORT}/f\r\nConnection: close\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let http = Conversation::new(moved.as_bytes(), true);
    let control = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let web = SocketAddr::from(([127, 0, 0, 1], 8080));
    let (mut m, _, _) = clocked_with(&[&control], &[&file], |net| {
        net.with_peer(web, Net::Accepts)
            .with_conversation(web, http)
    });
    let seen = Seen::default();
    let hook = Handler::prereq(seen.clone()).unwrap();
    let (id, _, text) = added(&mut m, "http://127.0.0.1:8080/a", |o| {
        o.http.follow = crate::options::Follow::All;
        o.sockets.make_mut().unwrap().prereq = Some(hook);
    });
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    assert_eq!(result, Ok(()), "{}", text.text());
    let seen = seen.0.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .all(|(told, found)| told.is_some() && told == found),
        "{seen:#?}"
    );
    assert_ne!(seen[0].0, seen[1].0, "the servers are at two ports");
}

/// The data connection to a link-local server is made in the scope the
/// control connection is in, the URL's zone (`conn->scope_id`), though
/// the server's answer names none and another interface comes first.
#[test]
fn a_data_connection_is_made_in_the_control_connection_s_scope() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let at = |port| SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 4));
    let clock = ManualClock::new().unwrap();
    let control = control(&[b"150 here\r\n226 done\r\n"]);
    let file = data(b"hello");
    let net = FakeNet::new(clock.clone())
        .with_peer(at(PORT), Net::Accepts)
        .with_peer(at(DATA_PORT), Net::Accepts)
        .with_conversation(at(PORT), control.clone())
        .with_conversation(at(DATA_PORT), file.clone())
        .with_link_local_scope(std::num::NonZeroU32::new(3).unwrap());
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m = Multi::with_env(env).unwrap();
    let (id, body, text) = added(&mut m, "ftp://[fe80::1%254]:PORT/f", |_| {});
    let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
    let said = text.text();
    assert_eq!(result, Ok(()), "{said}");
    assert_eq!(body.0.lock().unwrap()[..], *b"hello");
    let data = format!("Trying [fe80::1]:{DATA_PORT} scope_id=4...");
    assert!(said.contains(&data), "{said}");
}

/// The scope a control connection's socket is in is the server's, unless
/// it goes through a proxy, whose own scope is none of the server's.
#[test]
fn a_proxy_s_scope_is_not_the_server_s() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    for (tunnels, scope) in [(false, std::num::NonZeroU32::new(4)), (true, None)] {
        let origin =
            crate::conn::Peer::new(crate::conn::Scheme::HTTP, b"f.test".to_vec(), PORT, None);
        let control = super::Control {
            route: crate::conn::NetRoute {
                origin: curl_alloc::TryArc::try_new(origin).unwrap(),
                via: None,
                proxy: None,
                tls: None,
                cold: None,
            },
            number: crate::conn::ConnNumber::for_tests(0),
            remote: None,
            remote_addr: Some(SocketAddrV6::new(ip, PORT, 0, 4).into()),
            local: None,
            tunnels,
        };
        assert_eq!(control.scope(), scope, "tunnels {tunnels}");
    }
}

/// The data connection goes where the control connection went when it was
/// the resolver, or a local interface, that gave the server's address its
/// scope: no zone in the URL says it.
#[test]
fn a_data_connection_is_made_in_the_scope_the_control_connection_found() {
    use crate::conn::io::ScopedIp;
    use std::net::{Ipv6Addr, SocketAddrV6};
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let scope = std::num::NonZeroU32::new;
    for (resolved, found) in [(scope(4), 4), (None, 3)] {
        let at = |port| SocketAddr::V6(SocketAddrV6::new(ip, port, 0, found));
        let clock = ManualClock::new().unwrap();
        let control = control(&[b"150 here\r\n226 done\r\n"]);
        let net = FakeNet::new(clock.clone())
            .with_peer(at(PORT), Net::Accepts)
            .with_peer(at(DATA_PORT), Net::Accepts)
            .with_conversation(at(PORT), control)
            .with_conversation(at(DATA_PORT), data(b"hello"))
            .with_scoped_name("ll.test", &[ScopedIp::V6(ip, resolved)])
            .with_link_local_scope(scope(3).unwrap());
        let env = Env {
            clock: Box::new(clock),
            net: Box::new(net),
            arena: ArenaPolicy::new(16, 0).unwrap(),
            waker: None,
        };
        let mut m = Multi::with_env(env).unwrap();
        let (id, body, text) = added(&mut m, "ftp://ll.test:PORT/f", |_| {});
        let result = drive_to_completion(&mut m, id, &mut NoEvents).unwrap();
        let said = text.text();
        assert_eq!(result, Ok(()), "{said}");
        assert_eq!(body.0.lock().unwrap()[..], *b"hello");
        let data = format!("Trying [fe80::1]:{DATA_PORT} scope_id={found}...");
        assert!(said.contains(&data), "{said}");
    }
}
