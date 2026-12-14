//! The application's hands on OpenSSL through the C ABI, as a C program
//! uses them against a TLS server on a loopback socket (lib1587,
//! lib758): the `SSL_CTX` function, the `SSL_CTX` and `SSL` getinfo
//! hands out, and a verify callback that asks to be retried.

#![allow(unsafe_code)]
#![allow(
    clippy::multiple_unsafe_ops_per_block,
    reason = "one contract covers each test's sequence of calls"
)]

use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use core::ptr;
use std::io::{Read, Write as _};
use std::net::TcpListener;
use std::thread::JoinHandle;

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::{X509, X509Name};
use openssl_sys::{SSL, SSL_CTX, X509_STORE_CTX};

use crate::easy::{curl_easy_cleanup, curl_easy_duphandle, curl_easy_init, curl_easy_pause};
use crate::ffi::{
    self, CURL, CURLE_ABORTED_BY_CALLBACK, CURLE_OK, CURLE_SSL_CERTPROBLEM, CURLINFO, CURLM_OK,
    CURLcode, curl_tlssessioninfo,
};
use crate::getinfo::curl_easy_getinfo;
use crate::multi::{
    curl_multi_add_handle, curl_multi_cleanup, curl_multi_info_read, curl_multi_init,
    curl_multi_perform, curl_multi_remove_handle, curl_multi_wait,
};
use crate::setopt::curl_easy_setopt;

unsafe extern "C" {
    fn SSL_CTX_set_cert_verify_callback(
        ctx: *mut SSL_CTX,
        cb: Option<unsafe extern "C" fn(*mut X509_STORE_CTX, *mut c_void) -> c_int>,
        arg: *mut c_void,
    );
}

/// `SSL_set_retry_verify`, a macro of OpenSSL 3.0's.
///
/// # Safety
///
/// `ssl` is an `SSL` under verification.
#[cfg(not(boringssl_like))]
unsafe fn set_retry_verify(ssl: *mut SSL) -> c_int {
    const SSL_CTRL_SET_RETRY_VERIFY: c_int = 136;
    // SAFETY: as the caller guarantees; the command takes no pointer.
    c_int::from(
        unsafe { openssl_sys::SSL_ctrl(ssl, SSL_CTRL_SET_RETRY_VERIFY, 0, ptr::null_mut()) } > 0,
    )
}

/// The forks have no retried verify, as LibreSSL has none: the ask fails.
///
/// # Safety
///
/// As above.
#[cfg(boringssl_like)]
unsafe fn set_retry_verify(_: *mut SSL) -> c_int {
    0
}

/// A server for one connection on loopback, with a certificate of its
/// own, answering one GET with `ok`; it ends when the client does.
fn serve() -> (u16, JoinHandle<()>) {
    serve_n(1)
}

/// The same for `n` connections, one after another.
fn serve_n(n: usize) -> (u16, JoinHandle<()>) {
    let acceptor = acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..n {
            let (tcp, _) = curl_core::test_server::accept(&listener);
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let Ok(mut tls) = acceptor.accept(tcp) else {
                continue;
            };
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            while matches!(tls.read(&mut buf), Ok(n) if n > 0) {}
        }
    });
    (port, server)
}

/// A TLS server's side, with a certificate for `localhost` signed by
/// itself.
fn acceptor() -> SslAcceptor {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "localhost")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    // The host is matched only by an alternative name, never the CN.
    let san = openssl::x509::extension::SubjectAlternativeName::new()
        .dns("localhost")
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(san).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    acceptor.build()
}

/// What the callbacks saw.
struct Seen {
    /// The function's calls, with the handle and context each was given.
    calls: Vec<(*mut CURL, *mut c_void)>,
    /// The `SSL_CTX` and `SSL` getinfo gave inside the function.
    in_function: Vec<(*mut c_void, *mut c_void)>,
    /// The same, in the write callback, with the `SSL`'s own context.
    in_write: Vec<(*mut c_void, *mut c_void, *mut c_void)>,
    /// What the function answers.
    answer: CURLcode,
    /// It installs the verify callback that asks to be retried.
    retry: bool,
    /// The verify callback's calls.
    verifies: c_int,
}

impl Default for Seen {
    fn default() -> Seen {
        Seen {
            calls: Vec::new(),
            in_function: Vec::new(),
            in_write: Vec::new(),
            answer: CURLE_OK,
            retry: false,
            verifies: 0,
        }
    }
}

/// What `CURLINFO_TLS_SESSION` or `CURLINFO_TLS_SSL_PTR` hands out: its
/// result, the backend and the pointer.
fn session_info(c: *mut CURL, info: CURLINFO) -> (CURLcode, c_int, *mut c_void) {
    let mut tsi: *mut curl_tlssessioninfo = ptr::null_mut();
    // SAFETY: a live handle, and a pointer for the struct's address.
    let r = unsafe { curl_easy_getinfo(c, info, &raw mut tsi) };
    // SAFETY: the handle's own struct, alive with it.
    let t = unsafe { *tsi };
    (r, t.backend.0, t.internals)
}

/// The verify callback lib758 installs: it asks to be retried the first
/// time, and passes once the test says the verification is done.
unsafe extern "C" fn retried_verify(store: *mut X509_STORE_CTX, arg: *mut c_void) -> c_int {
    // SAFETY: `arg` is the test's `Seen`, alive through the transfer.
    let seen = unsafe { &mut *arg.cast::<Seen>() };
    seen.verifies += 1;
    if seen.verifies > 1 {
        return 1;
    }
    // SAFETY: the store of the `SSL` being verified, which keeps it at
    // OpenSSL's index.
    let ssl = unsafe {
        openssl_sys::X509_STORE_CTX_get_ex_data(
            store,
            openssl_sys::SSL_get_ex_data_X509_STORE_CTX_idx(),
        )
    };
    // SAFETY: the `SSL` under verification.
    unsafe { set_retry_verify(ssl.cast()) }
}

unsafe extern "C" fn ctx_function(
    curl: *mut CURL,
    ctx: *mut c_void,
    data: *mut c_void,
) -> CURLcode {
    // SAFETY: the test's `Seen`, alive through the transfer.
    let seen = unsafe { &mut *data.cast::<Seen>() };
    seen.calls.push((curl, ctx));
    let (r1, _, session) = session_info(curl, ffi::CURLINFO_TLS_SESSION);
    let (r2, _, ssl) = session_info(curl, ffi::CURLINFO_TLS_SSL_PTR);
    assert_eq!((r1, r2), (CURLE_OK, CURLE_OK));
    seen.in_function.push((session, ssl));
    // It is an `SSL_CTX`, which OpenSSL reads and sets.
    // SAFETY: the `SSL_CTX` the transfer's connection is made with.
    unsafe {
        let options = openssl_sys::SSL_CTX_get_options(ctx.cast());
        openssl_sys::SSL_CTX_set_options(ctx.cast(), options);
    }
    if seen.retry {
        // SAFETY: as above, and a callback of OpenSSL's type given the
        // test's `Seen`.
        unsafe { SSL_CTX_set_cert_verify_callback(ctx.cast(), Some(retried_verify), data) };
    }
    seen.answer
}

unsafe extern "C" fn write_cb(_: *mut c_char, size: usize, n: usize, data: *mut c_void) -> usize {
    // SAFETY: the pair of the test's `Seen` and the handle, alive through
    // the transfer.
    let (seen, curl) = unsafe { *data.cast::<(*mut Seen, *mut CURL)>() };
    // SAFETY: as above.
    let seen = unsafe { &mut *seen };
    let (_, _, ctx) = session_info(curl, ffi::CURLINFO_TLS_SESSION);
    let (_, _, ssl) = session_info(curl, ffi::CURLINFO_TLS_SSL_PTR);
    let own = if ssl.is_null() {
        ptr::null_mut()
    } else {
        // SAFETY: the connection's `SSL`.
        unsafe { openssl_sys::SSL_get_SSL_CTX(ssl.cast()) }.cast()
    };
    seen.in_write.push((ctx, ssl, own));
    size * n
}

/// A handle for `https://localhost:<port>/`, not verifying the peer,
/// with the `SSL_CTX` function given `seen`, and the write callback.
fn handle(port: u16, seen: *mut Seen, pair: *mut (*mut Seen, *mut CURL)) -> *mut CURL {
    let c = curl_easy_init();
    let url = std::ffi::CString::new(format!("https://localhost:{port}/")).unwrap();
    // SAFETY: a live handle, and options of their types.
    unsafe {
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_URL, url.as_ptr()),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYPEER, 0 as c_long),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYHOST, 0 as c_long),
            CURLE_OK
        );
        let f =
            ctx_function as unsafe extern "C" fn(*mut CURL, *mut c_void, *mut c_void) -> CURLcode;
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_SSL_CTX_FUNCTION, f),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_SSL_CTX_DATA, seen.cast::<c_void>()),
            CURLE_OK
        );
        let w = write_cb as unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize;
        assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_WRITEFUNCTION, w), CURLE_OK);
        (*pair).1 = c;
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_WRITEDATA, pair.cast::<c_void>()),
            CURLE_OK
        );
    }
    c
}

/// Before and after a transfer, and with no connection, getinfo names
/// OpenSSL and hands out NULL (`curl_tlssessioninfo`); during it, the
/// function is given the connection's `SSL_CTX`. Without ALPN the
/// transfer reaches it inside the function while its `SSL` is not yet
/// made; with ALPN, the HTTPS connect filter heading the setup, it
/// reaches nothing there, as C's has no chain below it until the
/// connection is up. The write callback reaches the same `SSL_CTX` and
/// the connection's `SSL`, made of it.
#[test]
fn the_ssl_ctx_function_and_getinfo_hand_out_the_connection_s_objects() {
    for alpn in [0 as c_long, 1] {
        let (port, server) = serve();
        let mut seen = Seen::default();
        let mut pair: (*mut Seen, *mut CURL) = (&raw mut seen, ptr::null_mut());
        let c = handle(port, &raw mut seen, &raw mut pair);
        // SAFETY: a live handle, and an option of its type.
        let set = unsafe { curl_easy_setopt(c, ffi::CURLOPT_SSL_ENABLE_ALPN, alpn) };
        assert_eq!(set, CURLE_OK);
        let openssl = ffi::CURLSSLBACKEND_OPENSSL.0;
        for info in [ffi::CURLINFO_TLS_SSL_PTR, ffi::CURLINFO_TLS_SESSION] {
            assert_eq!(session_info(c, info), (CURLE_OK, openssl, ptr::null_mut()));
        }
        // SAFETY: a live handle.
        assert_eq!(unsafe { crate::easy::curl_easy_perform(c) }, CURLE_OK);
        for info in [ffi::CURLINFO_TLS_SSL_PTR, ffi::CURLINFO_TLS_SESSION] {
            assert_eq!(session_info(c, info), (CURLE_OK, openssl, ptr::null_mut()));
        }
        // SAFETY: a live handle, not used again.
        unsafe { curl_easy_cleanup(c) };
        server.join().unwrap();
        let [(curl, ctx)] = seen.calls[..] else {
            panic!("{} calls", seen.calls.len());
        };
        assert_eq!(curl, c);
        assert!(!ctx.is_null());
        let reached = if alpn == 0 { ctx } else { ptr::null_mut() };
        assert_eq!(
            seen.in_function,
            [(reached, ptr::null_mut())],
            "alpn={alpn}"
        );
        assert!(!seen.in_write.is_empty());
        for &(session, ssl, own) in &seen.in_write {
            assert_eq!(session, ctx);
            assert!(!ssl.is_null());
            assert_eq!(own, ctx, "the SSL is made of the context");
        }
    }
}

/// A server on loopback answering each GET with `ok` on connections kept
/// alive, until `stop` is set: the number of connections it accepted.
fn serve_kept(stop: std::sync::Arc<std::sync::atomic::AtomicBool>) -> (u16, JoinHandle<usize>) {
    use std::sync::atomic::Ordering;
    let acceptor = std::sync::Arc::new(acceptor());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut conns = Vec::new();
        while !stop.load(Ordering::SeqCst) {
            let Ok((tcp, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let acceptor = acceptor.clone();
            conns.push(std::thread::spawn(move || {
                let Ok(mut tls) = acceptor.accept(tcp) else {
                    return;
                };
                let mut buf = [0u8; 4096];
                loop {
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    if tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .is_err()
                    {
                        return;
                    }
                }
            }));
        }
        let n = conns.len();
        for c in conns {
            c.join().unwrap();
        }
        n
    });
    (port, server)
}

/// Another `SSL_CTX` function, doing what `ctx_function` does.
unsafe extern "C" fn other_ctx_function(
    curl: *mut CURL,
    ctx: *mut c_void,
    data: *mut c_void,
) -> CURLcode {
    // SAFETY: as the caller guarantees for this one.
    unsafe { ctx_function(curl, ctx, data) }
}

/// The connection a transfer with an `SSL_CTX` function made is reused by
/// a transfer, on another handle sharing the connections, with the same
/// function and other data, which is not called; a transfer with another
/// function, or none, makes its own (DIVERGENCE.md: C reuses it for any).
#[test]
fn a_connection_serves_only_transfers_with_the_same_ssl_ctx_function() {
    use crate::share::{curl_share_cleanup, curl_share_init, curl_share_setopt};
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (port, server) = serve_kept(stop.clone());
    let sh = curl_share_init();
    // SAFETY: a live share and an int, as the option takes.
    let set = unsafe {
        curl_share_setopt(
            sh,
            ffi::CURLSHOPT_SHARE,
            ffi::CURL_LOCK_DATA_CONNECT.0 as c_int,
        )
    };
    assert_eq!(set, ffi::CURLSHE_OK);
    type CtxFn = unsafe extern "C" fn(*mut CURL, *mut c_void, *mut c_void) -> CURLcode;
    let other = other_ctx_function as CtxFn;
    // Each transfer: the function it has instead of `ctx_function`, if
    // another, or none; the connections it made; its function's calls.
    let mut runs = Vec::new();
    for function in [None, None, Some(other as *const c_void), Some(ptr::null())] {
        let mut seen = Seen::default();
        let mut pair: (*mut Seen, *mut CURL) = (&raw mut seen, ptr::null_mut());
        let c = handle(port, &raw mut seen, &raw mut pair);
        let mut connects: c_long = -1;
        // SAFETY: a live handle and share, options of their types, and a
        // long for the count.
        unsafe {
            assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_SHARE, sh), CURLE_OK);
            if let Some(f) = function {
                assert_eq!(
                    curl_easy_setopt(c, ffi::CURLOPT_SSL_CTX_FUNCTION, f),
                    CURLE_OK
                );
            }
            assert_eq!(crate::easy::curl_easy_perform(c), CURLE_OK);
            assert_eq!(
                curl_easy_getinfo(c, ffi::CURLINFO_NUM_CONNECTS, &raw mut connects),
                CURLE_OK
            );
            curl_easy_cleanup(c);
        }
        runs.push((connects, seen.calls.len()));
    }
    // SAFETY: a live share, its handles cleaned up.
    assert_eq!(unsafe { curl_share_cleanup(sh) }, ffi::CURLSHE_OK);
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let accepted = server.join().unwrap();
    assert_eq!(runs, [(1, 1), (0, 0), (1, 1), (1, 0)]);
    assert_eq!(accepted, 3);
}

/// A debug function's calls, by kind.
unsafe extern "C" fn debug_kinds(
    _: *mut CURL,
    kind: ffi::curl_infotype,
    _: *mut c_char,
    _: usize,
    kinds: *mut c_void,
) -> c_int {
    // SAFETY: the test's vector, alive through its handle's calls.
    unsafe { &mut *kinds.cast::<Vec<ffi::curl_infotype>>() }.push(kind);
    0
}

/// A handle that only connected, sending and receiving over TLS itself,
/// has the records traced to its debug function while verbose, not after,
/// and hands out the connection's `SSL` once it holds it. LibreSSL calls
/// the message callback for TLS 1.3's handshake alone, never for its
/// application data: C's build over it traces the handshake and none of
/// the raw call's records.
#[test]
fn a_raw_call_over_tls_traces_its_records() {
    let (port, server) = serve();
    let mut seen = Seen::default();
    let mut pair: (*mut Seen, *mut CURL) = (&raw mut seen, ptr::null_mut());
    let c = handle(port, &raw mut seen, &raw mut pair);
    let mut kinds: Vec<ffi::curl_infotype> = Vec::new();
    let openssl = ffi::CURLSSLBACKEND_OPENSSL.0;
    let request = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    let debug = debug_kinds
        as unsafe extern "C" fn(
            *mut CURL,
            ffi::curl_infotype,
            *mut c_char,
            usize,
            *mut c_void,
        ) -> c_int;
    let mut sent = 0usize;
    // SAFETY: a live handle, options of their types, and buffers and a
    // vector that outlive their calls.
    unsafe {
        curl_easy_setopt(c, ffi::CURLOPT_CONNECT_ONLY, 1 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_VERBOSE, 1 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_DEBUGFUNCTION, debug as *mut c_void);
        curl_easy_setopt(c, ffi::CURLOPT_DEBUGDATA, (&raw mut kinds).cast::<c_void>());
        assert_eq!(crate::easy::curl_easy_perform(c), CURLE_OK);
        #[cfg(libressl)]
        assert!(
            kinds.contains(&ffi::CURLINFO_SSL_DATA_OUT),
            "the handshake: {kinds:?}"
        );
        kinds.clear();
        let r =
            crate::easy::curl_easy_send(c, request.as_ptr().cast(), request.len(), &raw mut sent);
        assert_eq!((r, sent), (CURLE_OK, request.len()));
    }
    #[cfg(not(libressl))]
    assert!(kinds.contains(&ffi::CURLINFO_SSL_DATA_OUT), "{kinds:?}");
    #[cfg(libressl)]
    assert!(kinds.is_empty(), "{kinds:?}");
    let (_, backend, ssl) = session_info(c, ffi::CURLINFO_TLS_SSL_PTR);
    assert_eq!(backend, openssl);
    assert!(!ssl.is_null(), "the connection the handle holds");
    kinds.clear();
    // SAFETY: as above.
    unsafe {
        curl_easy_setopt(c, ffi::CURLOPT_VERBOSE, 0 as c_long);
        let r = crate::easy::curl_easy_send(c, b"x".as_ptr().cast(), 1, &raw mut sent);
        assert_eq!(r, CURLE_OK);
    }
    assert!(kinds.is_empty(), "{kinds:?}");
    // SAFETY: a live handle, not used again.
    unsafe { curl_easy_cleanup(c) };
    server.join().unwrap();
}

/// What an export of sessions found: each one's time it is good until.
unsafe extern "C" fn session_until(
    _: *mut CURL,
    until: *mut c_void,
    _: *const c_char,
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    valid_until: ffi::curl_off_t,
    _: c_int,
    _: *const c_char,
    _: usize,
) -> CURLcode {
    // SAFETY: the test's vector, alive through the export.
    unsafe { &mut *until.cast::<Vec<ffi::curl_off_t>>() }.push(valid_until);
    CURLE_OK
}

/// A TLS 1.3 session that comes as a handle that only connected receives
/// over it is kept good for its time from now, the time of day the raw
/// call's, as any transfer's is (`Curl_ssl_scache_put`'s `time(NULL)`).
/// LibreSSL's TLS 1.3 sends and takes no ticket, and C's build over it
/// keeps no session.
#[test]
fn a_session_a_raw_call_receives_is_good_from_now() {
    let (port, server) = serve();
    let c = curl_easy_init();
    let url = std::ffi::CString::new(format!("https://localhost:{port}/")).unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    let mut sent = 0usize;
    let mut buf = [0u8; 256];
    let mut got = Vec::new();
    // The sessions kept in a share, which an export reads.
    let sh = crate::share::curl_share_init();
    // SAFETY: a live share, and an option of its type.
    let shared = unsafe {
        crate::share::curl_share_setopt(
            sh,
            ffi::CURLSHOPT_SHARE,
            ffi::CURL_LOCK_DATA_SSL_SESSION.0 as c_int,
        )
    };
    assert_eq!(shared, ffi::CURLSHE_OK);
    // SAFETY: a live handle, options of their types, and buffers that
    // outlive their calls.
    unsafe {
        curl_easy_setopt(c, ffi::CURLOPT_SHARE, sh);
        curl_easy_setopt(c, ffi::CURLOPT_URL, url.as_ptr());
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYPEER, 0 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYHOST, 0 as c_long);
        curl_easy_setopt(
            c,
            ffi::CURLOPT_SSLVERSION,
            ffi::CURL_SSLVERSION_TLSv1_3 as c_long,
        );
        curl_easy_setopt(c, ffi::CURLOPT_CONNECT_ONLY, 1 as c_long);
        assert_eq!(crate::easy::curl_easy_perform(c), CURLE_OK);
        let r =
            crate::easy::curl_easy_send(c, request.as_ptr().cast(), request.len(), &raw mut sent);
        assert_eq!((r, sent), (CURLE_OK, request.len()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !got.ends_with(b"ok") {
            let mut n = 0usize;
            let r = crate::easy::curl_easy_recv(c, buf.as_mut_ptr().cast(), buf.len(), &raw mut n);
            match r {
                CURLE_OK => got.extend_from_slice(&buf[..n]),
                ffi::CURLE_AGAIN => std::thread::sleep(std::time::Duration::from_millis(5)),
                other => panic!("receive failed: {other:?}"),
            }
            assert!(std::time::Instant::now() < deadline, "no answer came");
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = ffi::curl_off_t::try_from(now).unwrap();
    let mut until: Vec<ffi::curl_off_t> = Vec::new();
    // SAFETY: a live handle, and a vector that outlives the export.
    let code = unsafe {
        crate::ssls::curl_easy_ssls_export(c, Some(session_until), (&raw mut until).cast())
    };
    assert_eq!(code, CURLE_OK);
    #[cfg(not(libressl))]
    assert!(!until.is_empty(), "the session was kept");
    #[cfg(libressl)]
    assert!(until.is_empty(), "{until:?}");
    for &u in &until {
        assert!(u > now && u <= now + 7 * 24 * 3600, "{u} against {now}");
    }
    // SAFETY: a live handle and share, not used again.
    unsafe {
        curl_easy_cleanup(c);
        crate::share::curl_share_cleanup(sh);
    }
    server.join().unwrap();
}

/// A TLS 1.3 session a transfer receives as it reads its response is
/// kept good for its time from now (`Curl_ssl_scache_put`'s
/// `time(NULL)`). Over LibreSSL none comes, as above.
#[test]
fn a_session_a_transfer_receives_is_good_from_now() {
    let (port, server) = serve();
    let c = curl_easy_init();
    let url = std::ffi::CString::new(format!("https://localhost:{port}/")).unwrap();
    let sh = crate::share::curl_share_init();
    // SAFETY: a live share, and an option of its type.
    let shared = unsafe {
        crate::share::curl_share_setopt(
            sh,
            ffi::CURLSHOPT_SHARE,
            ffi::CURL_LOCK_DATA_SSL_SESSION.0 as c_int,
        )
    };
    assert_eq!(shared, ffi::CURLSHE_OK);
    let sink = discard as unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize;
    // SAFETY: a live handle and share, and options of their types.
    unsafe {
        curl_easy_setopt(c, ffi::CURLOPT_SHARE, sh);
        curl_easy_setopt(c, ffi::CURLOPT_URL, url.as_ptr());
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYPEER, 0 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYHOST, 0 as c_long);
        curl_easy_setopt(
            c,
            ffi::CURLOPT_SSLVERSION,
            ffi::CURL_SSLVERSION_TLSv1_3 as c_long,
        );
        curl_easy_setopt(c, ffi::CURLOPT_WRITEFUNCTION, sink);
        assert_eq!(crate::easy::curl_easy_perform(c), CURLE_OK);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = ffi::curl_off_t::try_from(now).unwrap();
    let mut until: Vec<ffi::curl_off_t> = Vec::new();
    // SAFETY: a live handle, and a vector that outlives the export.
    let code = unsafe {
        crate::ssls::curl_easy_ssls_export(c, Some(session_until), (&raw mut until).cast())
    };
    assert_eq!(code, CURLE_OK);
    #[cfg(not(libressl))]
    assert!(!until.is_empty(), "the session was kept");
    #[cfg(libressl)]
    assert!(until.is_empty(), "{until:?}");
    for &u in &until {
        assert!(u > now && u <= now + 7 * 24 * 3600, "{u} against {now}");
    }
    // SAFETY: a live handle and share, not used again.
    unsafe {
        curl_easy_cleanup(c);
        crate::share::curl_share_cleanup(sh);
    }
    server.join().unwrap();
}

/// What a debug function asking its handle on the session cache's lines
/// was answered.
#[derive(Default)]
struct AskedInCache {
    lines: usize,
    codes: Vec<CURLcode>,
}

/// On each line the session cache traces while a use of it has it out of
/// the multi, call what C guards against the cache being in use
/// (`no_scache_lock`): the WebSocket calls, an export of the sessions
/// and a raw send.
unsafe extern "C" fn debug_asks_in_cache(
    c: *mut CURL,
    kind: ffi::curl_infotype,
    data: *mut c_char,
    size: usize,
    user: *mut c_void,
) -> c_int {
    // SAFETY: the bytes it was given.
    let line = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), size) };
    if kind != ffi::CURLINFO_TEXT || !line.starts_with(b"[SSLS]") {
        return 0;
    }
    // SAFETY: the test's own, for the length of the call.
    let asked = unsafe { &mut *user.cast::<AskedInCache>() };
    asked.lines += 1;
    let (mut n, mut meta) = (0usize, ptr::null());
    let mut buf = [0u8; 8];
    let mut until: Vec<ffi::curl_off_t> = Vec::new();
    // SAFETY: a live handle, the bytes, the buffer and where the results
    // go, each alive through its call.
    let codes = unsafe {
        [
            crate::ws::curl_ws_send(c, b"x".as_ptr().cast(), 1, &raw mut n, 0, 1),
            crate::ws::curl_ws_recv(
                c,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &raw mut n,
                &raw mut meta,
            ),
            crate::ws::curl_ws_start_frame(c, 1, 1),
            crate::ssls::curl_easy_ssls_export(c, Some(session_until), (&raw mut until).cast()),
            crate::easy::curl_easy_send(c, b"x".as_ptr().cast(), 1, &raw mut n),
        ]
    };
    asked.codes.extend_from_slice(&codes);
    0
}

/// The application reaches no session cache out of its multi: on the
/// lines a use of the multi's own cache traces, which a debug function
/// is given while that use has the cache out, every call that would reach
/// it is refused as C refuses it inside a debug function
/// (`CURLE_RECURSIVE_API_CALL`), which C's own build answers the same.
#[test]
fn the_session_cache_out_for_a_use_is_out_of_the_application_s_reach() {
    let (port, server) = serve();
    let c = curl_easy_init();
    let url = std::ffi::CString::new(format!("https://localhost:{port}/")).unwrap();
    let components = curl_core::components::Components::new().unwrap();
    components.configure(b"ssls");
    // SAFETY: a live handle.
    let easy = unsafe { crate::easy::handle(c) }.unwrap();
    let set = easy.with_home(|e| match e {
        crate::easy::HomeRef::Detached(e) => e.set_components(Some(components)),
        _ => unreachable!("in no multi"),
    });
    assert!(set.is_ok());
    let mut asked = AskedInCache::default();
    let debug = debug_asks_in_cache
        as unsafe extern "C" fn(
            *mut CURL,
            ffi::curl_infotype,
            *mut c_char,
            usize,
            *mut c_void,
        ) -> c_int;
    let w = discard as unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize;
    // SAFETY: a live handle, options of their types, and a value that
    // outlives the transfer.
    unsafe {
        curl_easy_setopt(c, ffi::CURLOPT_URL, url.as_ptr());
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYPEER, 0 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYHOST, 0 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_WRITEFUNCTION, w);
        curl_easy_setopt(c, ffi::CURLOPT_VERBOSE, 1 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_DEBUGFUNCTION, debug);
        curl_easy_setopt(c, ffi::CURLOPT_DEBUGDATA, (&raw mut asked).cast::<c_void>());
        assert_eq!(crate::easy::curl_easy_perform(c), CURLE_OK);
        curl_easy_cleanup(c);
    }
    server.join().unwrap();
    assert!(asked.lines > 0, "the cache traced nothing");
    assert_eq!(asked.codes.len(), 5 * asked.lines);
    assert!(
        asked
            .codes
            .iter()
            .all(|&code| code == ffi::CURLE_RECURSIVE_API_CALL),
        "{:?}",
        asked.codes
    );
}

/// A write function that takes everything and keeps none of it.
unsafe extern "C" fn discard(_: *mut c_char, size: usize, n: usize, _: *mut c_void) -> usize {
    size * n
}

/// The function's error code fails the transfer with that code, said as
/// C says it; a code no transfer ends with is an abort (DIVERGENCE.md).
#[test]
fn the_ssl_ctx_function_s_code_fails_the_transfer() {
    for (answer, result) in [
        (CURLE_SSL_CERTPROBLEM, CURLE_SSL_CERTPROBLEM),
        (CURLcode(1000), CURLE_ABORTED_BY_CALLBACK),
    ] {
        let (port, server) = serve();
        let mut seen = Seen {
            answer,
            ..Seen::default()
        };
        let mut pair: (*mut Seen, *mut CURL) = (&raw mut seen, ptr::null_mut());
        let c = handle(port, &raw mut seen, &raw mut pair);
        let mut errbuf = [0 as c_char; ffi::CURL_ERROR_SIZE as usize];
        // SAFETY: a live handle and a buffer of C's size, alive through it.
        unsafe {
            assert_eq!(
                curl_easy_setopt(c, ffi::CURLOPT_ERRORBUFFER, errbuf.as_mut_ptr()),
                CURLE_OK
            );
            assert_eq!(crate::easy::curl_easy_perform(c), result);
            curl_easy_cleanup(c);
        }
        server.join().unwrap();
        // SAFETY: a C string the transfer wrote.
        let why = unsafe { CStr::from_ptr(errbuf.as_ptr()) };
        assert_eq!(why, c"error signaled by SSL ctx callback");
        assert!(seen.in_write.is_empty());
    }
}

/// A copy of the handle calls the function with the copy, not the
/// handle it was copied from: run while that one is still alive, so a
/// copy calling through it fails here rather than reading freed memory.
#[test]
fn a_copy_s_ssl_ctx_function_is_given_the_copy() {
    let (port, server) = serve();
    let mut seen = Seen::default();
    let mut pair: (*mut Seen, *mut CURL) = (&raw mut seen, ptr::null_mut());
    let pair = &raw mut pair;
    let c = handle(port, &raw mut seen, pair);
    // SAFETY: a live handle; the copy's write data is the same pair,
    // given the copy.
    let dup = unsafe { curl_easy_duphandle(c) };
    // SAFETY: the pair, which no callback reaches meanwhile.
    unsafe { (*pair).1 = dup };
    // SAFETY: live handles, each not used again after its cleanup.
    unsafe {
        assert_eq!(crate::easy::curl_easy_perform(dup), CURLE_OK);
        curl_easy_cleanup(c);
        curl_easy_cleanup(dup);
    }
    server.join().unwrap();
    assert_eq!(seen.calls.len(), 1);
    assert_eq!(seen.calls[0].0, dup);
}

/// Whether the function `data_function` was last given NULL data.
static GIVEN_NULL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

unsafe extern "C" fn data_function(_: *mut CURL, _: *mut c_void, data: *mut c_void) -> CURLcode {
    GIVEN_NULL.store(data.is_null(), std::sync::atomic::Ordering::Relaxed);
    CURLE_OK
}

/// A reset handle forgets the function's data with the function: one
/// set after is given NULL, as `Curl_init_userdefined` leaves it.
#[test]
fn a_reset_forgets_the_ssl_ctx_data() {
    let (port, server) = serve();
    let mut seen = Seen::default();
    let mut pair: (*mut Seen, *mut CURL) = (&raw mut seen, ptr::null_mut());
    let c = handle(port, &raw mut seen, &raw mut pair);
    let url = std::ffi::CString::new(format!("https://localhost:{port}/")).unwrap();
    let f = data_function as unsafe extern "C" fn(*mut CURL, *mut c_void, *mut c_void) -> CURLcode;
    // SAFETY: a live handle, and options of their types.
    unsafe {
        crate::easy::curl_easy_reset(c);
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_URL, url.as_ptr()),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYPEER, 0 as c_long),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_SSL_CTX_FUNCTION, f),
            CURLE_OK
        );
        let w = write_cb as unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize;
        assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_WRITEFUNCTION, w), CURLE_OK);
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_WRITEDATA, (&raw mut pair).cast::<c_void>()),
            CURLE_OK
        );
        assert_eq!(crate::easy::curl_easy_perform(c), CURLE_OK);
        curl_easy_cleanup(c);
    }
    server.join().unwrap();
    assert!(GIVEN_NULL.load(std::sync::atomic::Ordering::Relaxed));
    assert!(seen.calls.is_empty(), "the old function was called");
}

/// A verify callback that asks to be retried (lib758) pauses the
/// transfer's receiving: however often the multi runs, the handshake is
/// not moved on and the callback is not called again; once the
/// application unpauses the transfer, the handshake runs the callback
/// again and the transfer ends. LibreSSL has no retried verify: the ask
/// fails, the callback answers a failure the unverified transfer ignores,
/// and the transfer ends without a pause, which leaves the application
/// nothing to unpause, as C's build over it does.
#[test]
fn a_retried_verify_waits_for_the_application_to_unpause() {
    let (port, server) = serve();
    let mut seen = Seen {
        retry: true,
        ..Seen::default()
    };
    let seen = &raw mut seen;
    let mut pair: (*mut Seen, *mut CURL) = (seen, ptr::null_mut());
    let c = handle(port, seen, &raw mut pair);
    let m = curl_multi_init();
    let mut running: c_int = 1;
    // SAFETY: a live multi and handle; `seen` is read between calls, while
    // no callback runs.
    unsafe {
        assert_eq!(curl_multi_add_handle(m, c), CURLM_OK);
        let mut turns = 0;
        // Until the verify callback has run, which the transfer's
        // callbacks note through `seen`.
        loop {
            if (*seen).verifies > 0 {
                break;
            }
            turns += 1;
            assert!(turns < 1000, "the verify callback never ran");
            assert_eq!(curl_multi_perform(m, &raw mut running), CURLM_OK);
            assert_eq!(
                curl_multi_wait(m, ptr::null_mut(), 0, 10, ptr::null_mut()),
                CURLM_OK
            );
        }
        for _ in 0..20 {
            assert_eq!(curl_multi_perform(m, &raw mut running), CURLM_OK);
            assert_eq!(
                curl_multi_wait(m, ptr::null_mut(), 0, 5, ptr::null_mut()),
                CURLM_OK
            );
        }
        assert_eq!((*seen).verifies, 1, "the handshake went on while paused");
        #[cfg(not(any(libressl, boringssl_like)))]
        assert_eq!(running, 1);
        #[cfg(not(any(libressl, boringssl_like)))]
        assert_eq!(curl_easy_pause(c, ffi::CURLPAUSE_CONT), CURLE_OK);
        // A transfer that ended has no connection to unpause.
        #[cfg(any(libressl, boringssl_like))]
        assert_eq!(running, 0);
        #[cfg(any(libressl, boringssl_like))]
        assert_eq!(
            curl_easy_pause(c, ffi::CURLPAUSE_CONT),
            ffi::CURLE_BAD_FUNCTION_ARGUMENT
        );
        let mut turns = 0;
        while running > 0 {
            turns += 1;
            assert!(turns < 1000, "the transfer never ended");
            assert_eq!(curl_multi_perform(m, &raw mut running), CURLM_OK);
            assert_eq!(
                curl_multi_wait(m, ptr::null_mut(), 0, 10, ptr::null_mut()),
                CURLM_OK
            );
        }
        let mut left = 0;
        let msg = curl_multi_info_read(m, &raw mut left);
        assert!(!msg.is_null());
        assert_eq!((*msg).data.result, CURLE_OK);
        assert_eq!(curl_multi_remove_handle(m, c), CURLM_OK);
        curl_easy_cleanup(c);
        assert_eq!(curl_multi_cleanup(m), CURLM_OK);
        server.join().unwrap();
        #[cfg(not(any(libressl, boringssl_like)))]
        assert_eq!((*seen).verifies, 2);
        #[cfg(any(libressl, boringssl_like))]
        assert_eq!((*seen).verifies, 1);
        assert!(!(*seen).in_write.is_empty());
    }
}

/// A DoH server on loopback, a thread for each connection: each request
/// is told on the channel once its body is in, then answered with no
/// name found and the connection closed. With `answer` false, each
/// connection is told as it is accepted, and held open unread.
fn doh_server(answer: bool) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let acceptor = std::sync::Arc::new(acceptor());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (told, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let tcp = tcp.unwrap();
            let (acceptor, told) = (acceptor.clone(), told.clone());
            std::thread::spawn(move || {
                if !answer {
                    let _told = told.send(Vec::new());
                    let mut held = tcp;
                    while matches!(held.read(&mut [0u8; 512]), Ok(n) if n > 0) {}
                    return;
                }
                tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let Ok(mut tls) = acceptor.accept(tcp) else {
                    return;
                };
                let whole = |r: &[u8]| {
                    let Some(end) = r.windows(4).position(|w| w == b"\r\n\r\n") else {
                        return false;
                    };
                    let head = String::from_utf8_lossy(&r[..end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .map_or(0, |n| n.trim().parse::<usize>().unwrap());
                    r.len() >= end + 4 + length
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !whole(&request) {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _told = told.send(request);
                let body = [0, 0, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _sent = tls.write_all(head.as_bytes());
                let _sent = tls.write_all(&body);
            });
        }
    });
    (port, heard)
}

/// The handles other than the master's a debug function was called with,
/// and what asking about the master from each probe's first call said.
struct ProbesSeen {
    master: *mut CURL,
    handles: Vec<usize>,
    master_asked: Vec<CURLcode>,
}

unsafe extern "C" fn probes_seen(
    h: *mut CURL,
    _: ffi::curl_infotype,
    _: *mut c_char,
    _: usize,
    data: *mut c_void,
) -> c_int {
    // SAFETY: the test's `ProbesSeen`, alive through the transfer.
    let seen = unsafe { &mut *data.cast::<ProbesSeen>() };
    if h != seen.master && !seen.handles.contains(&(h as usize)) {
        seen.handles.push(h as usize);
        let mut code: c_long = -1;
        // SAFETY: the master, live through its transfer; getinfo may
        // recurse, as in C.
        seen.master_asked.push(unsafe {
            curl_easy_getinfo(seen.master, ffi::CURLINFO_RESPONSE_CODE, &raw mut code)
        });
    }
    0
}

/// A handle for `http://nx.test/`, its names asked of the DoH server on
/// `port`, linked to `share`, and tracing DoH where it is verbose.
fn doh_handle(port: u16, share: *mut ffi::CURLSH) -> *mut CURL {
    let c = curl_easy_init();
    let doh = std::ffi::CString::new(format!("https://127.0.0.1:{port}/dns")).unwrap();
    // SAFETY: a live handle and share, and options of their types.
    unsafe {
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_URL, c"http://nx.test/".as_ptr()),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_DOH_URL, doh.as_ptr()),
            CURLE_OK
        );
        assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_SHARE, share), CURLE_OK);
    }
    let components = curl_core::components::Components::new().unwrap();
    components.configure(b"doh");
    // SAFETY: a live handle.
    let easy = unsafe { crate::easy::handle(c) }.unwrap();
    let set = easy.with_home(|e| match e {
        crate::easy::HomeRef::Detached(e) => e.set_components(Some(components)),
        _ => unreachable!("in no multi"),
    });
    assert!(set.is_ok());
    c
}

/// What a C stream holds, read from its start; the stream is closed.
fn drain(stream: *mut libc::FILE) -> String {
    let mut said = Vec::new();
    let mut buf = [0u8; 4096];
    // SAFETY: a live stream, closed last and not used again.
    unsafe {
        libc::fflush(stream);
        libc::rewind(stream);
        loop {
            let n = libc::fread(buf.as_mut_ptr().cast(), 1, buf.len(), stream);
            if n == 0 {
                break;
            }
            said.extend_from_slice(&buf[..n]);
        }
        libc::fclose(stream);
    }
    String::from_utf8_lossy(&said).into_owned()
}

/// The server's certificate is checked as the DoH options say, apart
/// from the transfer's own: told not to, the probes post their queries;
/// by default the self-signed certificate stops them. A probe traces
/// through the master's debug function with a handle of its own, or to
/// the master's error stream, and goes with the transfer, its handle
/// cleaned up and the share let go of.
#[test]
fn doh_probes_verify_the_server_as_the_doh_options_say() {
    type DebugFn = unsafe extern "C" fn(
        *mut CURL,
        ffi::curl_infotype,
        *mut c_char,
        usize,
        *mut c_void,
    ) -> c_int;
    let (port, heard) = doh_server(true);
    let share = crate::share::curl_share_init();
    let c = doh_handle(port, share);
    let mut seen = ProbesSeen {
        master: c,
        handles: Vec::new(),
        master_asked: Vec::new(),
    };
    let debug = probes_seen as DebugFn;
    // SAFETY: a live handle, options of their types, and data that
    // outlives the transfer.
    unsafe {
        for o in [
            ffi::CURLOPT_DOH_SSL_VERIFYPEER,
            ffi::CURLOPT_DOH_SSL_VERIFYHOST,
        ] {
            assert_eq!(curl_easy_setopt(c, o, 0 as c_long), CURLE_OK);
        }
        // Not built in where the library has no stapled status (BoringSSL).
        let status = curl_easy_setopt(c, ffi::CURLOPT_DOH_SSL_VERIFYSTATUS, 0 as c_long);
        let cert_status = curl_core::tls::TlsBackend::support(&crate::tlslib::TLS).cert_status;
        let want = if cert_status {
            CURLE_OK
        } else {
            ffi::CURLE_NOT_BUILT_IN
        };
        assert_eq!(status, want);
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_VERBOSE, 1 as c_long),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_DEBUGFUNCTION, debug),
            CURLE_OK
        );
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_DEBUGDATA, (&raw mut seen).cast::<c_void>()),
            CURLE_OK
        );
        assert_eq!(
            crate::easy::curl_easy_perform(c),
            ffi::CURLE_COULDNT_RESOLVE_HOST
        );
        curl_easy_cleanup(c);
    }
    let requests: Vec<Vec<u8>> = heard.try_iter().collect();
    assert_eq!(requests.len(), 2, "one for each query");
    for r in &requests {
        assert!(
            r.starts_with(b"POST /dns "),
            "{}",
            String::from_utf8_lossy(r)
        );
    }
    assert_eq!(seen.handles.len(), 2, "a handle for each probe");
    assert_eq!(seen.master_asked, [CURLE_OK, CURLE_OK], "lent the multi");
    // By default the probes verify, and trace to the error stream.
    let c = doh_handle(port, share);
    // SAFETY: a stream of the C library's, closed by `drain`.
    let stream = unsafe { libc::tmpfile() };
    assert!(!stream.is_null());
    // SAFETY: a live handle, and a stream that outlives it.
    unsafe {
        assert_eq!(
            curl_easy_setopt(c, ffi::CURLOPT_VERBOSE, 1 as c_long),
            CURLE_OK
        );
        assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_STDERR, stream), CURLE_OK);
        assert_eq!(
            crate::easy::curl_easy_perform(c),
            ffi::CURLE_COULDNT_RESOLVE_HOST
        );
        curl_easy_cleanup(c);
    }
    assert_eq!(heard.try_iter().count(), 0, "the certificate is refused");
    let said = drain(stream);
    assert!(said.contains("* [DoH] "), "{said}");
    // SAFETY: a live share, its handles cleaned up.
    let cleaned = unsafe { crate::share::curl_share_cleanup(share) };
    assert_eq!(
        cleaned,
        ffi::CURLSHE_OK,
        "no probe's handle holds the share"
    );
}

/// A multi cleaned up while its transfer's probes are out cleans up
/// their handles too, letting go of the share.
#[test]
fn a_multi_cleaned_up_cleans_up_its_probes_handles() {
    let (port, heard) = doh_server(false);
    cleaned_up_with_probes_out(port, &heard);
}

/// `curl_multi_cleanup` of a multi whose transfer's probes are out, the
/// first connected to the server on `port`, which tells `heard` of it.
fn cleaned_up_with_probes_out(port: u16, heard: &std::sync::mpsc::Receiver<Vec<u8>>) {
    let share = crate::share::curl_share_init();
    let c = doh_handle(port, share);
    let m = curl_multi_init();
    let mut running: c_int = 1;
    // SAFETY: a live multi, handle and share; the handle cleaned up after
    // the multi, as C allows.
    unsafe {
        assert_eq!(curl_multi_add_handle(m, c), CURLM_OK);
        // Until a probe has connected; the other waits to share its
        // connection (`CURLOPT_PIPEWAIT`).
        let mut accepted = 0;
        let mut turns = 0;
        while accepted == 0 {
            turns += 1;
            assert!(turns < 1000, "the probes never connected");
            assert_eq!(curl_multi_perform(m, &raw mut running), CURLM_OK);
            assert_eq!(
                curl_multi_wait(m, ptr::null_mut(), 0, 10, ptr::null_mut()),
                CURLM_OK
            );
            accepted += heard.try_iter().count();
        }
        assert!(running > 0);
        assert_eq!(curl_multi_cleanup(m), CURLM_OK);
        curl_easy_cleanup(c);
        assert_eq!(
            crate::share::curl_share_cleanup(share),
            ffi::CURLSHE_OK,
            "no probe's handle holds the share"
        );
    }
}

/// A probe's handle is freed as its transfer ends and as its multi is
/// cleaned up: nothing the transfer allocated is left after either.
#[cfg(feature = "debug-hooks")]
#[test]
fn a_probe_s_handle_is_freed_when_it_goes() {
    use curl_alloc::track::measure;
    let (port, heard) = doh_server(true);
    let performed = || {
        let share = crate::share::curl_share_init();
        let c = doh_handle(port, share);
        // SAFETY: a live handle and share, each not used again.
        unsafe {
            assert_eq!(
                crate::easy::curl_easy_perform(c),
                ffi::CURLE_COULDNT_RESOLVE_HOST
            );
            curl_easy_cleanup(c);
            assert_eq!(crate::share::curl_share_cleanup(share), ffi::CURLSHE_OK);
        }
    };
    // Once before, for what is made once a process.
    performed();
    let ((), m) = measure(performed);
    assert_eq!(m.bytes, 0, "a transfer's probes leave nothing");
    let (port, heard_out) = doh_server(false);
    cleaned_up_with_probes_out(port, &heard_out);
    let ((), m) = measure(|| cleaned_up_with_probes_out(port, &heard_out));
    assert_eq!(m.bytes, 0, "a multi's probes leave nothing");
    drop(heard);
}

/// `curl_easy_perform`'s own multi keeps the TLS sessions of 3 peers, a
/// `curl_multi_init` multi those of 25 (easy.c's and multi.c's
/// `Curl_multi_handle`), as the session cache's trace says of each
/// lookup: the C build's lines for the same transfers.
#[test]
fn a_perform_s_multi_keeps_fewer_tls_peers_than_a_multi() {
    let (port, server) = serve_n(2);
    let url = std::ffi::CString::new(format!("https://localhost:{port}/")).unwrap();
    let c = curl_easy_init();
    let components = curl_core::components::Components::new().unwrap();
    components.configure(b"ssls");
    // SAFETY: a live handle.
    let easy = unsafe { crate::easy::handle(c) }.unwrap();
    let set = easy.with_home(|e| match e {
        crate::easy::HomeRef::Detached(e) => e.set_components(Some(components)),
        _ => unreachable!("in no multi"),
    });
    assert!(set.is_ok());
    let sink = discard as unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize;
    // SAFETY: a stream of the C library's, closed by `drain`.
    let performed = unsafe { libc::tmpfile() };
    // SAFETY: as above.
    let multied = unsafe { libc::tmpfile() };
    assert!(!performed.is_null() && !multied.is_null());
    // SAFETY: a live handle and multi, options of their types, and
    // streams that outlive the transfers.
    unsafe {
        curl_easy_setopt(c, ffi::CURLOPT_URL, url.as_ptr());
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYPEER, 0 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_SSL_VERIFYHOST, 0 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_WRITEFUNCTION, sink);
        curl_easy_setopt(c, ffi::CURLOPT_VERBOSE, 1 as c_long);
        curl_easy_setopt(c, ffi::CURLOPT_STDERR, performed);
        assert_eq!(crate::easy::curl_easy_perform(c), CURLE_OK);
        curl_easy_setopt(c, ffi::CURLOPT_STDERR, multied);
        let m = curl_multi_init();
        assert_eq!(curl_multi_add_handle(m, c), CURLM_OK);
        let mut running = 1;
        let mut rounds = 0;
        while running > 0 {
            assert_eq!(curl_multi_perform(m, &raw mut running), CURLM_OK);
            assert_eq!(
                curl_multi_wait(m, ptr::null_mut(), 0, 10, ptr::null_mut()),
                CURLM_OK
            );
            rounds += 1;
            assert!(rounds < 1000, "the transfer never ends");
        }
        let mut queued = 0;
        let msg = curl_multi_info_read(m, &raw mut queued);
        assert!(!msg.is_null());
        assert_eq!((*msg).data.result, CURLE_OK);
        assert_eq!(curl_multi_remove_handle(m, c), CURLM_OK);
        assert_eq!(curl_multi_cleanup(m), CURLM_OK);
        curl_easy_cleanup(c);
    }
    server.join().unwrap();
    let lookups = |said: &str, slots: &str| {
        let lines: Vec<&str> = said
            .lines()
            .filter(|l| l.starts_with("* [SSLS] find peer slot for "))
            .collect();
        assert!(!lines.is_empty(), "{said}");
        for l in lines {
            assert!(l.ends_with(slots), "{l}");
        }
    };
    lookups(&drain(performed), " among 3 slots");
    lookups(&drain(multied), " among 25 slots");
}
