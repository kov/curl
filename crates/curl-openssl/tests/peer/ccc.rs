//! FTP's `CCC` over OpenSSL (`Curl_ssl_cfilter_remove`): the control
//! connection's TLS shut down, as the server's close_notify asks, and
//! the login going on in clear.

use std::net::TcpStream;

use std::io::{self, Write};

use curl_core::options::{Ccc, Method};

use super::waits::{Hold, Plan, multi_over};
use super::*;

pub(crate) const TESTS: &[(&str, fn())] = &[
    (
        "a_passive_ccc_answers_no_close_notify",
        a_passive_ccc_answers_no_close_notify,
    ),
    (
        "a_passive_ccc_reading_the_close_notify_on_its_second_try_answers_none",
        a_passive_ccc_reading_the_close_notify_on_its_second_try_answers_none,
    ),
    (
        "an_active_ccc_answers_the_server_s_close_notify",
        an_active_ccc_answers_the_server_s_close_notify,
    ),
    (
        "a_ccc_whose_first_read_fails_says_nothing_more",
        a_ccc_whose_first_read_fails_says_nothing_more,
    ),
    (
        "unit2641_a_ccc_whose_close_notify_fails_to_go_reads_nothing_more",
        unit2641_a_ccc_whose_close_notify_fails_to_go_reads_nothing_more,
    ),
];

/// How the server ends its TLS after `CCC`'s answer.
enum End {
    /// Its close_notify; with a hold, sent while the client's receive
    /// after the answer is held.
    CloseNotify(Option<Arc<Hold>>),
    /// Bytes that are no TLS record, in the answer's own write, where its
    /// close_notify would be: the client's first read of the goodbye
    /// fails.
    Garbage,
}

/// The server's TCP stream, its writes held while `held` is some, to go
/// out in one write with what follows them.
#[derive(Debug)]
struct Tap {
    tcp: TcpStream,
    held: Option<Vec<u8>>,
}

impl Read for Tap {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.read(buf)
    }
}

impl Write for Tap {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.held {
            Some(held) => {
                held.extend_from_slice(buf);
                Ok(buf.len())
            }
            None => self.tcp.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// What the server saw after `CCC`: whether the client's close_notify
/// came before its next command, and the commands it then sent in clear.
struct Cleared {
    goodbye: bool,
    commands: String,
}

/// An implicit FTPS server for one connection: the login in TLS, `CCC`
/// answered and its TLS ended as `end` says, then each command read and
/// answered in clear until the client closes.
fn serve_ccc(certs: &Certs, end: End) -> (SocketAddr, JoinHandle<Cleared>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&certs.key).unwrap();
    acceptor.set_certificate(&certs.cert).unwrap();
    let acceptor = acceptor.build();
    let server = std::thread::spawn(move || {
        let (tcp, _) = curl_core::test_server::accept(&listener);
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut tls = acceptor.accept(Tap { tcp, held: None }).unwrap();
        let hold = match &end {
            End::CloseNotify(hold) => hold.clone(),
            End::Garbage => None,
        };
        let line = |r: &mut dyn Read| {
            let mut got = Vec::new();
            let mut b = [0u8; 1];
            while !got.ends_with(b"\r\n") {
                match r.read(&mut b) {
                    Ok(1) => got.push(b[0]),
                    _ => break,
                }
            }
            String::from_utf8_lossy(&got).into_owned()
        };
        tls.write_all(b"220 hi\r\n").unwrap();
        loop {
            let command = line(&mut tls);
            let answer: &[u8] = match command.split(' ').next().unwrap().trim_end() {
                "USER" => b"331 password?\r\n",
                "PASS" => b"230 in\r\n",
                "PBSZ" | "PROT" => b"200 ok\r\n",
                "CCC" => {
                    if let Some(hold) = &hold {
                        hold.arm();
                    }
                    b"200 CCC\r\n"
                }
                _ => panic!("{command:?} before CCC"),
            };
            let last = answer.starts_with(b"200 CCC");
            if last && matches!(end, End::Garbage) {
                tls.get_mut().held = Some(Vec::new());
            }
            tls.write_all(answer).unwrap();
            if last {
                break;
            }
        }
        match end {
            End::CloseNotify(_) => {
                if let Some(hold) = &hold {
                    hold.await_held();
                }
                // Our close_notify, not waiting for the client's.
                tls.shutdown().unwrap();
                if let Some(hold) = &hold {
                    hold.sent();
                }
            }
            End::Garbage => {
                let tap = tls.get_mut();
                let mut out = tap.held.take().expect("the answer held");
                out.extend_from_slice(b"garbage!garbage!");
                tap.tcp.write_all(&out).unwrap();
            }
        }
        let tcp: &mut TcpStream = &mut tls.get_mut().tcp;
        // A close_notify is a record: an alert, or as TLS 1.3 hides it,
        // application data; a command is text.
        let mut first = [0u8; 1];
        tcp.read_exact(&mut first).unwrap();
        let goodbye = first[0] == 0x15 || first[0] == 0x17;
        let mut commands = String::new();
        if goodbye {
            let mut header = [0u8; 4];
            tcp.read_exact(&mut header).unwrap();
            let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
            let mut body = vec![0u8; len];
            tcp.read_exact(&mut body).unwrap();
        } else {
            commands.push(char::from(first[0]));
        }
        loop {
            let command = line(tcp);
            commands.push_str(&command);
            let answer: &[u8] = match command.trim_end() {
                "WD" | "PWD" => b"257 \"/\" is it\r\n",
                "" => break,
                _ => b"200 ok\r\n",
            };
            if tcp.write_all(answer).is_err() {
                break;
            }
        }
        Cleared { goodbye, commands }
    });
    (at, server)
}

/// An implicit FTPS look at `/`, cleared as `ccc` says, over a network
/// that does as `plan` says.
fn look(certs: &Certs, at: SocketAddr, ccc: Ccc, plan: Plan) -> Got {
    let mut m = multi_over(plan);
    let got = get_in(
        &mut m,
        "ftps",
        "localhost",
        at,
        |o| {
            trusting(certs)(o);
            o.method = Method::Head;
            o.line.make_mut().unwrap().ftp.ssl_ccc = ccc;
        },
        true,
    );
    drop(m);
    got
}

/// Passive, the server's close_notify is read and none is sent back:
/// the next command is the first bytes after it.
fn a_passive_ccc_answers_no_close_notify() {
    let certs = certs("ccc-passive", "localhost", &["localhost"]);
    let (at, server) = serve_ccc(&certs, End::CloseNotify(None));
    let got = look(&certs, at, Ccc::Passive, Plan::default());
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(
        said(&got, "[SSL] SSL shutdown received, not sending"),
        "{:#?}",
        got.seen.lines
    );
    let cleared = server.join().unwrap();
    assert!(!cleared.goodbye, "a close_notify came");
    assert!(
        cleared.commands.starts_with("PWD\r\n"),
        "{}",
        cleared.commands
    );
    // The connection closes in clear, saying nothing (`ftp_disconnect`).
    assert!(!cleared.commands.contains("QUIT"), "{}", cleared.commands);
}

/// Passive, the server's close_notify coming between the shutdown's
/// first read, which finds nothing, and its second, which finds it, is
/// not answered either: the documented passive CCC sends no reply, and
/// a close_notify before the next command would be read as its text.
/// C's `ossl_shutdown` answers it there (`SSL_shutdown` on the second
/// read's `SSL_ERROR_ZERO_RETURN`): DIVERGENCE.md.
fn a_passive_ccc_reading_the_close_notify_on_its_second_try_answers_none() {
    let certs = certs("ccc-held", "localhost", &["localhost"]);
    let hold = track::untracked(|| Arc::new(Hold::default()));
    let (at, server) = serve_ccc(&certs, End::CloseNotify(Some(hold.clone())));
    let plan = Plan {
        hold: Some(hold),
        ..Plan::default()
    };
    let got = look(&certs, at, Ccc::Passive, plan);
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    // The gap was the one made: nothing on the first read, the close_notify
    // on the second. LibreSSL's one read asks the connection again when it
    // finds nothing, and so finds it on the first.
    let shutdown: Vec<&str> = track::untracked(|| {
        got.seen
            .lines
            .iter()
            .filter(|l| l.starts_with("[SSL] SSL shutdown"))
            .map(String::as_str)
            .collect()
    });
    let expected: &[&str] = if cfg!(libressl) {
        &[
            "[SSL] SSL shutdown not sent, read -> 0",
            "[SSL] SSL shutdown received, not sending",
        ]
    } else {
        &[
            "[SSL] SSL shutdown not sent, read -> -1",
            "[SSL] SSL shutdown read -> 0",
            "[SSL] SSL shutdown received, not sending",
        ]
    };
    assert_eq!(shutdown, expected, "{:#?}", got.seen.lines);
    let cleared = server.join().unwrap();
    assert!(!cleared.goodbye, "a close_notify came");
    assert!(
        cleared.commands.starts_with("PWD\r\n"),
        "{}",
        cleared.commands
    );
}

/// Active, the client says its close_notify before it goes on in clear.
fn an_active_ccc_answers_the_server_s_close_notify() {
    let certs = certs("ccc-active", "localhost", &["localhost"]);
    let (at, server) = serve_ccc(&certs, End::CloseNotify(None));
    let got = look(&certs, at, Ccc::Active, Plan::default());
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    let cleared = server.join().unwrap();
    assert!(cleared.goodbye, "no close_notify came");
    assert!(
        cleared.commands.starts_with("PWD\r\n"),
        "{}",
        cleared.commands
    );
}

/// Active, the shutdown's first read finding no TLS record fails as
/// OpenSSL forbids any more of its I/O: the goodbye ends there, no
/// close_notify sent nor read for (`ossl_shutdown`), and the login goes
/// on in clear. LibreSSL leaves what follows the record's head unread, to
/// be taken for the start of the first reply in clear, which fails the
/// login, as C's does.
fn a_ccc_whose_first_read_fails_says_nothing_more() {
    let certs = certs("ccc-garbage", "localhost", &["localhost"]);
    let (at, server) = serve_ccc(&certs, End::Garbage);
    let got = look(&certs, at, Ccc::Active, Plan::default());
    let ends = match cfg!(libressl) {
        true => Err(ErrorKind::RecvError),
        false => Ok(()),
    };
    assert_eq!(got.result, ends, "{:#?}", got.seen.lines);
    let shutdown: Vec<&str> = track::untracked(|| {
        got.seen
            .lines
            .iter()
            .filter(|l| l.starts_with("[SSL] SSL shutdown") || *l == "[SSL] send SSL close notify")
            .map(String::as_str)
            .collect()
    });
    let fatal = match cfg!(libressl) {
        true => "[SSL] SSL shutdown, fatal recv before send: SSL_ERROR_SSL (LibreSSL/",
        false => "[SSL] SSL shutdown, fatal recv before send: SSL_ERROR_SSL (OpenSSL/",
    };
    assert!(
        matches!(&shutdown[..], [read, said] if *read == "[SSL] SSL shutdown not sent, read -> -1"
            && said.starts_with(fatal)
            && said.contains("), errno ")),
        "{:#?}",
        got.seen.lines
    );
    let cleared = server.join().unwrap();
    assert!(
        cleared.commands.starts_with("PWD\r\n"),
        "{}",
        cleared.commands
    );
}

/// Active, the close_notify's send failing as a system call fails ends
/// the goodbye: OpenSSL forbids any more I/O, so the server's is not read
/// for (`ossl_shutdown`), and is taken for the first reply in clear. The first read
/// finds nothing, held, so the close_notify is sent; its send is the
/// eighth: the hello, the handshake's end, and the five commands in TLS.
/// LibreSSL's is the ninth, its handshake's end two sends, and its first
/// read finds the server's, so that the first reply is one.
///
/// unit2641, over a connection a CCC clears: the shutdown whose
/// close_notify cannot be sent is over, with no read after.
fn unit2641_a_ccc_whose_close_notify_fails_to_go_reads_nothing_more() {
    let certs = certs("ccc-send-fails", "localhost", &["localhost"]);
    let hold = track::untracked(|| Arc::new(Hold::default()));
    let (at, server) = serve_ccc(&certs, End::CloseNotify(Some(hold.clone())));
    let plan = Plan {
        hold: Some(hold),
        fail_send: Some(if cfg!(libressl) { 9 } else { 8 }),
        ..Plan::default()
    };
    let got = look(&certs, at, Ccc::Active, plan);
    let shutdown: Vec<&str> = track::untracked(|| {
        got.seen
            .lines
            .iter()
            .filter(|l| l.starts_with("[SSL] SSL shutdown") || *l == "[SSL] send SSL close notify")
            .map(String::as_str)
            .collect()
    });
    let first = match cfg!(libressl) {
        true => "[SSL] SSL shutdown not sent, read -> 0",
        false => "[SSL] SSL shutdown not sent, read -> -1",
    };
    let ignored = match cfg!(libressl) {
        true => "[SSL] SSL shutdown, ignore send error: SSL_ERROR_SSL (",
        false => "[SSL] SSL shutdown, ignore send error: SSL_ERROR_SYSCALL (",
    };
    assert!(
        matches!(&shutdown[..], [read, send, ignore]
            if *read == first
            && *send == "[SSL] send SSL close notify"
            && ignore.starts_with(ignored)),
        "{:#?}",
        got.seen.lines
    );
    // The server's close_notify, not read for, is the first reply read
    // in clear.
    let ends = match cfg!(libressl) {
        true => Ok(()),
        false => Err(ErrorKind::WeirdServerReply),
    };
    assert_eq!(got.result, ends, "{:#?}", got.seen.lines);
    drop(server);
}
