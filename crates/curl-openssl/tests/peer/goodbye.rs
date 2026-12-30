//! The goodbye (`ossl_shutdown`): a connection the transfers are done
//! with says close_notify as it closes, whichever side says it first,
//! and one an aborted transfer leaves says nothing.

use openssl::ssl::ShutdownState;

use super::*;

pub(crate) const TESTS: &[(&str, fn())] = &[
    (
        "a_kept_connection_says_goodbye_as_the_multi_goes",
        a_kept_connection_says_goodbye_as_the_multi_goes,
    ),
    (
        "a_goodbye_answers_the_peer_s_own",
        a_goodbye_answers_the_peer_s_own,
    ),
    (
        "an_aborted_transfer_s_connection_says_no_goodbye",
        an_aborted_transfer_s_connection_says_no_goodbye,
    ),
    (
        "a_peer_gone_without_its_close_notify_is_still_said_goodbye_to",
        a_peer_gone_without_its_close_notify_is_still_said_goodbye_to,
    ),
    (
        "a_goodbye_the_socket_would_not_take_is_sent_once_it_does",
        a_goodbye_the_socket_would_not_take_is_sent_once_it_does,
    ),
    (
        "a_goodbye_reads_past_what_the_peer_still_sends",
        a_goodbye_reads_past_what_the_peer_still_sends,
    ),
];

/// A server for one connection answering one GET with `BODY`, the
/// connection kept, then saying goodbye itself if `first`; it reads
/// until the client says goodbye or closes, and whether a close_notify
/// came is what it ends with.
fn serve_goodbye(certs: &Certs, first: bool) -> (SocketAddr, JoinHandle<bool>) {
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
        let mut tls = acceptor.accept(tcp).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return false,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", BODY.len());
        tls.write_all(head.as_bytes()).unwrap();
        tls.write_all(BODY).unwrap();
        if first {
            tls.shutdown().unwrap();
        }
        while matches!(tls.read(&mut buf), Ok(n) if n > 0) {}
        tls.get_shutdown().contains(ShutdownState::RECEIVED)
    });
    (at, server)
}

/// The response leaves the connection open; the multi's going shuts it
/// down (`Curl_cpool_destroy`), and close_notify reaches the server.
fn a_kept_connection_says_goodbye_as_the_multi_goes() {
    let certs = certs("goodbye-kept", "localhost", &["localhost"]);
    let (at, server) = serve_goodbye(&certs, false);
    let got = get("localhost", at, trusting(&certs));
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert_eq!(got.seen.body, BODY);
    assert!(server.join().unwrap(), "no close_notify came");
}

/// Every first try of a send would block, the close_notify's too: it is
/// sent once the socket takes it. C never sends it (curl/curl#24660,
/// DIVERGENCE.md).
fn a_goodbye_the_socket_would_not_take_is_sent_once_it_does() {
    let certs = certs("goodbye-blocked", "localhost", &["localhost"]);
    let (at, server) = serve_goodbye(&certs, false);
    let plan = waits::Plan {
        stutter: true,
        ..waits::Plan::default()
    };
    let got = waits::get_over(plan, "localhost", at, trusting(&certs));
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(server.join().unwrap(), "no close_notify came");
}

/// The server answers the client's close_notify with far more data than
/// one call of a goodbye reads, then its own: the client reads on to that,
/// a call a pass, and closes with nothing left unread, which would reset
/// the connection.
fn a_goodbye_reads_past_what_the_peer_still_sends() {
    let certs = certs("goodbye-late-data", "localhost", &["localhost"]);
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
        let mut tls = acceptor.accept(tcp).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut buf).unwrap();
            assert_ne!(n, 0, "the request is cut short");
            got.extend_from_slice(&buf[..n]);
        }
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", BODY.len());
        tls.write_all(head.as_bytes()).unwrap();
        tls.write_all(BODY).unwrap();
        while matches!(tls.read(&mut buf), Ok(n) if n > 0) {}
        assert!(tls.get_shutdown().contains(ShutdownState::RECEIVED));
        tls.write_all(&[b'x'; 200 * 1024])?;
        tls.shutdown().map_err(std::io::Error::other)?;
        // The connection's end: closed, or reset.
        tls.get_mut().read(&mut buf)
    });
    let mut m = multi(try_box(SystemClock::new()).unwrap());
    let set = |o: &mut Options| {
        trusting(&certs)(o);
        o.limits.reuse.forbid = true;
    };
    let got = get_in(&mut m, "https", "localhost", at, set, false);
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    // Its connection goes on closing in the multi.
    let from = std::time::Instant::now();
    loop {
        m.perform(&mut NoEvents).unwrap();
        let mut open = 0;
        m.sockets(&mut NoEvents, |_, _| open += 1).unwrap();
        if open == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let took = from.elapsed();
    assert_eq!(server.join().unwrap().unwrap(), 0, "closed, not reset");
    assert!(took < std::time::Duration::from_millis(1900), "{took:?}");
}

/// The server's close_notify comes first, with its socket left open:
/// the client still sends its own, as the reference does.
fn a_goodbye_answers_the_peer_s_own() {
    let certs = certs("goodbye-second", "localhost", &["localhost"]);
    let (at, server) = serve_goodbye(&certs, true);
    let got = get("localhost", at, trusting(&certs));
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    assert!(server.join().unwrap(), "no close_notify came");
}

/// Refused the body, the transfer is aborted, and its connection is
/// closed without a goodbye, which would tell the server all went well.
fn an_aborted_transfer_s_connection_says_no_goodbye() {
    struct Refuse;
    impl WriteHandler for Refuse {
        fn write(&self, _: &mut curl_core::handler::WriteCx<'_>, _: &[u8]) -> Write {
            Write::Fail
        }
    }
    let certs = certs("goodbye-aborted", "localhost", &["localhost"]);
    let (at, server) = serve_goodbye(&certs, false);
    let got = get("localhost", at, |o| {
        trusting(&certs)(o);
        o.callbacks.write = Some(Handler::write(Refuse).unwrap());
    });
    assert_eq!(got.result, Err(ErrorKind::WriteError));
    assert!(!server.join().unwrap(), "a close_notify came");
}

/// The server closes its side after the response with no close_notify:
/// the end the client reads is not a goodbye, so as the multi goes the
/// client still says its own, as the reference does, rather than taking
/// the peer for one that said goodbye and closed. To LibreSSL, AWS-LC and
/// BoringSSL that end is an error no more I/O is allowed after, and
/// nothing is said, as C says nothing there (`ossl_shutdown`).
fn a_peer_gone_without_its_close_notify_is_still_said_goodbye_to() {
    let certs = certs("goodbye-gone", "localhost", &["localhost"]);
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
        let mut tls = acceptor.accept(tcp).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return 0,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", BODY.len());
        tls.write_all(head.as_bytes()).unwrap();
        tls.write_all(BODY).unwrap();
        // Its side closed under the session, unsaid; what the client
        // sends after is read as it comes.
        let tcp = tls.get_mut();
        tcp.shutdown(std::net::Shutdown::Write).unwrap();
        let mut after = 0;
        while let Ok(n) = tcp.read(&mut buf) {
            if n == 0 {
                break;
            }
            after += n;
        }
        after
    });
    let got = get("localhost", at, trusting(&certs));
    assert_eq!(got.result, Ok(()), "{:#?}", got.seen.lines);
    let after = server.join().unwrap();
    let said = !cfg!(any(libressl, boringssl_like));
    assert_eq!(after > 0, said, "{after} bytes came");
}
