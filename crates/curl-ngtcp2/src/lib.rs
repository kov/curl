//! HTTP/3 over QUIC from ngtcp2 and nghttp3, as C's `lib/vquic` uses
//! them (`cf-ngtcp2.c`, `cf-ngtcp2-cmn.c`): a client connection with C's
//! settings, over a TLS session ngtcp2's crypto for the build's TLS
//! library drives (OpenSSL's or LibreSSL's, GnuTLS's or wolfSSL's), its
//! HTTP/3 set up as the 1-RTT keys arrive.
//!
//! The two libraries' callbacks find the connection's state through their
//! user data, an `Inner` reached by one raw pointer, and the transfer and
//! the caller's events through what a call into them lends it. No
//! reference to the state is held across a call into either library,
//! whose callbacks nest (ngtcp2's reading of stream data calls nghttp3,
//! which tells of headers and data).
//!
//! Only reading, writing and the timers lend: the other calls fire none
//! of the callbacks that tell. Submitting a request queues its frames,
//! the body read as packets are written; cancelling a stream queues its
//! reset and its stop (`conn_shutdown_stream_write`, `_read`), closing
//! it only as a later packet's acknowledgement arrives; opening a window,
//! resuming a stream and writing the close set or write and tell nothing;
//! freeing the connection calls ngtcp2's crypto's callbacks alone. A
//! callback that tells outside a call is a broken assumption of these,
//! and stops the process.

// Tests may; the build without them is what these hold.
#![cfg_attr(
    test,
    allow(
        clippy::let_underscore_must_use,
        clippy::mem_forget,
        clippy::string_slice,
        clippy::unwrap_used
    )
)]
#![allow(unsafe_code)]

mod sys;

use core::ffi::{CStr, c_int, c_void};
use core::ptr::{self, NonNull};
use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::OnceLock;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryVec as _, try_box};
use curl_core::error::ErrorKind;
use curl_core::http3::{
    BODY_HELD, BodyRefused, ClientSetup, CloseError, CloseKind, ConnEvent, ConnectFailed,
    EarlyStart, Event, Events, Expiry, H3Error, H3Failed, Heard, Http3, Layer, QuicError,
    StreamEvent, StreamId, SubmitFailed, Took,
};
use curl_core::time::Instant;
use curl_core::tls::{DriveCall, FreshQuicTls, QuicSession, TlsCx, TlsKind, TlsNative};

/// The libraries, as the handles are given them.
pub static NGTCP2: Ngtcp2 = Ngtcp2;

/// The TLS library ngtcp2's crypto is built for, whose objects alone it
/// reads.
#[cfg(any(crypto = "ossl", crypto = "libressl", crypto = "boringssl"))]
const CRYPTO_KIND: TlsKind = TlsKind::OpenSsl;
#[cfg(crypto = "gnutls")]
const CRYPTO_KIND: TlsKind = TlsKind::GnuTls;
#[cfg(crypto = "wolfssl")]
const CRYPTO_KIND: TlsKind = TlsKind::WolfSsl;

/// Why a session of another library is refused, before anything of it
/// is read.
const OTHER_LIBRARY: &str = "ngtcp2's crypto is not for the TLS library of the session";

/// `native`, if its library is the one the crypto is built for: the
/// check every reading of a session's objects stands behind.
fn of_crypto(native: TlsNative<'_>) -> Result<TlsNative<'_>, &'static str> {
    match native.kind() == CRYPTO_KIND {
        true => Ok(native),
        false => Err(OTHER_LIBRARY),
    }
}

/// ngtcp2 and nghttp3, as a library the core speaks HTTP/3 through.
#[derive(Debug)]
pub struct Ngtcp2;

impl Http3 for Ngtcp2 {
    fn client(
        &self,
        setup: &ClientSetup,
        tls: QuicSession,
    ) -> Result<Box<dyn curl_core::http3::Connection>, ConnectFailed> {
        let conn = Connection::client(setup, tls)?;
        Ok(try_box(conn)?)
    }

    fn version(&self) -> &dyn fmt::Display {
        &Versions
    }

    /// LibreSSL's, the forks' and wolfSSL's crypto set the context up for
    /// QUIC before the session is made from it, which copies its QUIC
    /// method (`ngtcp2_crypto_quictls_configure_client_context`,
    /// `ngtcp2_crypto_boringssl_configure_client_context`,
    /// `ngtcp2_crypto_wolfssl_configure_client_context`); GnuTLS's sets
    /// the session up, handed as soon as it is made
    /// (`ngtcp2_crypto_gnutls_configure_client_session`); OpenSSL's needs
    /// nothing (`OPENSSL_QUIC_API2`). Another library's objects are
    /// refused.
    fn setup_tls_context(&self, fresh: FreshQuicTls<'_>) -> Result<(), &'static str> {
        // Its pointers are looked through below, as `fresh`'s maker
        // vouched: just made for this session, used by nothing else.
        let ctx = of_crypto(fresh.native())?;
        #[cfg(crypto = "libressl")]
        // SAFETY: the session's context, just made and not yet shared, as
        // `FreshQuicTls` vouches; an OpenSSL-family `SSL_CTX`, as its kind
        // says (`of_crypto`).
        if unsafe { sys::ngtcp2_crypto_quictls_configure_client_context(ctx.context().as_ptr()) }
            != 0
        {
            return Err("ngtcp2_crypto_quictls_configure_client_context failed");
        }
        #[cfg(crypto = "boringssl")]
        // SAFETY: the session's context, just made and not yet shared, as
        // `FreshQuicTls` vouches; an OpenSSL-family `SSL_CTX`, as its kind
        // says (`of_crypto`).
        if unsafe { sys::ngtcp2_crypto_boringssl_configure_client_context(ctx.context().as_ptr()) }
            != 0
        {
            return Err("ngtcp2_crypto_boringssl_configure_client_context failed");
        }
        #[cfg(crypto = "wolfssl")]
        // SAFETY: the session's context, just made and not yet shared, as
        // `FreshQuicTls` vouches; a `WOLFSSL_CTX`, as its kind says
        // (`of_crypto`).
        if unsafe { sys::ngtcp2_crypto_wolfssl_configure_client_context(ctx.context().as_ptr()) }
            != 0
        {
            return Err("ngtcp2_crypto_wolfssl_configure_client_context failed");
        }
        #[cfg(crypto = "gnutls")]
        {
            let session = ctx
                .session()
                .expect("a GnuTLS QUIC session is set up once it is made");
            // SAFETY: the session, just made, which no call is using, as
            // `FreshQuicTls` vouches; a `gnutls_session_t`, as its kind
            // says (`of_crypto`).
            if unsafe { sys::ngtcp2_crypto_gnutls_configure_client_session(session.as_ptr()) } != 0
            {
                return Err("ngtcp2_crypto_gnutls_configure_client_session failed");
            }
        }
        let _ = ctx;
        Ok(())
    }
}

/// The two libraries' versions, as curl's version says them:
/// `ngtcp2/1.25.0 nghttp3/1.18.0`.
pub fn version() -> impl fmt::Display {
    Versions
}

/// See [`version`].
struct Versions;

impl fmt::Display for Versions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ngtcp2/{} nghttp3/{}",
            ngtcp2_version(),
            nghttp3_version()
        )
    }
}

/// ngtcp2's version (`ngtcp2_version`).
pub fn ngtcp2_version() -> &'static str {
    // SAFETY: with 0, it returns the library's own static description.
    let info = unsafe { sys::ngtcp2_version(0) };
    // SAFETY: as above, never NULL with 0.
    let version = unsafe { (*info).version_str };
    // SAFETY: whose version is a static C string.
    unsafe { CStr::from_ptr(version) }
        .to_str()
        .unwrap_or("unknown")
}

/// nghttp3's version (`nghttp3_version`).
pub fn nghttp3_version() -> &'static str {
    // SAFETY: as above.
    let info = unsafe { sys::nghttp3_version(0) };
    // SAFETY: as above.
    let version = unsafe { (*info).version_str };
    // SAFETY: as above.
    unsafe { CStr::from_ptr(version) }
        .to_str()
        .unwrap_or("unknown")
}

/// The QUIC library's failure `code` in `call`.
fn quic_error(call: &'static str, code: c_int) -> QuicError {
    // SAFETY: it takes any code.
    let text = unsafe { sys::ngtcp2_strerror(code) };
    // SAFETY: and returns a static C string for it.
    let text = unsafe { CStr::from_ptr(text) };
    QuicError {
        layer: if code == sys::NGTCP2_ERR_CRYPTO {
            Layer::Crypto
        } else {
            Layer::Quic
        },
        call,
        code,
        text: text.to_str().unwrap_or("unknown"),
    }
}

/// The HTTP/3 library's failure `code` in `call`.
fn h3_error(call: &'static str, code: c_int) -> QuicError {
    // SAFETY: as above.
    let text = unsafe { sys::nghttp3_strerror(code) };
    // SAFETY: as above.
    let text = unsafe { CStr::from_ptr(text) };
    QuicError {
        layer: Layer::Http3,
        call,
        code,
        text: text.to_str().unwrap_or("unknown"),
    }
}

/// What a library's call that returned `rv` came to: `failure` of the
/// code, unless 0.
fn answer(rv: c_int, failure: impl FnOnce(c_int) -> QuicError) -> Result<(), QuicError> {
    match rv {
        0 => Ok(()),
        code => Err(failure(code)),
    }
}

/// What ngtcp2 says a close is (`ngtcp2_ccerr_type`).
fn close_error(cerr: &sys::ngtcp2_ccerr) -> CloseError {
    let kind = match cerr.r#type {
        sys::NGTCP2_CCERR_TYPE_TRANSPORT => CloseKind::Transport,
        sys::NGTCP2_CCERR_TYPE_APPLICATION => CloseKind::Application,
        sys::NGTCP2_CCERR_TYPE_VERSION_NEGOTIATION => CloseKind::VersionNegotiation,
        sys::NGTCP2_CCERR_TYPE_IDLE_CLOSE => CloseKind::IdleClose,
        sys::NGTCP2_CCERR_TYPE_DROP_CONN => CloseKind::DropConn,
        sys::NGTCP2_CCERR_TYPE_RETRY => CloseKind::Retry,
        other => unreachable!("ngtcp2 has no close of type {other}"),
    };
    CloseError {
        kind,
        code: cerr.error_code,
    }
}

/// `now` on ngtcp2's clock, in nanoseconds.
fn ts(now: Instant) -> u64 {
    u64::try_from(now.since(Instant::EPOCH).as_nanos()).unwrap_or(u64::MAX)
}

/// A duration on ngtcp2's clock.
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// ngtcp2's crypto, set up once in the process (`Curl_vquic_init`): it
/// fetches the ciphers QUIC uses. LibreSSL's needs nothing, and C asks
/// nothing of it (`OPENSSL_QUIC_API2` unset).
fn crypto_init() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        #[cfg(crypto = "ossl")]
        // SAFETY: no arguments; what it fails to fetch it leaves unset,
        // which the library handles.
        unsafe {
            sys::ngtcp2_crypto_ossl_init()
        };
    });
}

/// A socket address as the libraries take it.
#[derive(Clone, Copy)]
struct Addr {
    storage: sys::sockaddr_storage,
    len: sys::socklen_t,
}

/// `a` as the system's `sockaddr_in` has it.
#[cfg(unix)]
fn sockaddr_in(a: std::net::SocketAddrV4) -> sys::sockaddr_in {
    libc::sockaddr_in {
        #[cfg(target_vendor = "apple")]
        sin_len: 0,
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("fits"),
        sin_port: a.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(a.ip().octets()),
        },
        sin_zero: [0; 8],
    }
}

/// `a` as the system's `sockaddr_in6` has it.
#[cfg(unix)]
fn sockaddr_in6(a: std::net::SocketAddrV6) -> sys::sockaddr_in6 {
    libc::sockaddr_in6 {
        #[cfg(target_vendor = "apple")]
        sin6_len: 0,
        sin6_family: libc::sa_family_t::try_from(libc::AF_INET6).expect("fits"),
        sin6_port: a.port().to_be(),
        sin6_flowinfo: a.flowinfo(),
        sin6_addr: libc::in6_addr {
            s6_addr: a.ip().octets(),
        },
        sin6_scope_id: a.scope_id(),
    }
}

/// `a` as Winsock's `SOCKADDR_IN` has it.
#[cfg(windows)]
fn sockaddr_in(a: std::net::SocketAddrV4) -> sys::sockaddr_in {
    use windows_sys::Win32::Networking::WinSock as ws;
    ws::SOCKADDR_IN {
        sin_family: ws::AF_INET,
        sin_port: a.port().to_be(),
        sin_addr: ws::IN_ADDR {
            S_un: ws::IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(a.ip().octets()),
            },
        },
        sin_zero: [0; 8],
    }
}

/// `a` as Winsock's `SOCKADDR_IN6` has it.
#[cfg(windows)]
fn sockaddr_in6(a: std::net::SocketAddrV6) -> sys::sockaddr_in6 {
    use windows_sys::Win32::Networking::WinSock as ws;
    ws::SOCKADDR_IN6 {
        sin6_family: ws::AF_INET6,
        sin6_port: a.port().to_be(),
        sin6_flowinfo: a.flowinfo(),
        sin6_addr: ws::IN6_ADDR {
            u: ws::IN6_ADDR_0 {
                Byte: a.ip().octets(),
            },
        },
        Anonymous: ws::SOCKADDR_IN6_0 {
            sin6_scope_id: a.scope_id(),
        },
    }
}

impl Addr {
    fn new(addr: SocketAddr) -> Addr {
        // SAFETY: all zeroes is a valid `sockaddr_storage`.
        let mut storage: sys::sockaddr_storage = unsafe { core::mem::zeroed() };
        let len = match addr {
            SocketAddr::V4(a) => {
                // SAFETY: a `sockaddr_in` fits in the storage, which is
                // aligned for any address.
                unsafe { ptr::write(ptr::from_mut(&mut storage).cast(), sockaddr_in(a)) };
                core::mem::size_of::<sys::sockaddr_in>()
            }
            SocketAddr::V6(a) => {
                // SAFETY: as above.
                unsafe { ptr::write(ptr::from_mut(&mut storage).cast(), sockaddr_in6(a)) };
                core::mem::size_of::<sys::sockaddr_in6>()
            }
        };
        Addr {
            storage,
            len: sys::socklen_t::try_from(len).expect("an address's length fits"),
        }
    }

    fn ngtcp2(&mut self) -> sys::ngtcp2_addr {
        sys::ngtcp2_addr {
            addr: ptr::from_mut(&mut self.storage).cast(),
            addrlen: self.len,
        }
    }
}

/// The size of a chunk of a request body (`H3_STREAM_CHUNK_SIZE`).
const CHUNK: usize = 64 * 1024;

/// A request body the HTTP/3 library sends from: chunks whose bytes stay
/// where they are until the peer acknowledges them, as the library
/// points at them until then (`sendbuf`).
struct Body {
    stream: i64,
    /// Each at most `CHUNK` long, its room reserved when it is made, so
    /// that what is added never moves what is there.
    chunks: Vec<Vec<u8>>,
    /// The bytes of the first chunk the peer acknowledged.
    acked: usize,
    /// The bytes handed to the library and not yet acknowledged.
    in_flight: usize,
    /// The body ends after what is held.
    ended: bool,
    /// The stream was cancelled: the body waits for the stream to close,
    /// as the library may point at it until then.
    cancelled: bool,
}

impl Body {
    /// The bytes held, acknowledged ones gone.
    fn buffered(&self) -> usize {
        self.chunks.iter().map(Vec::len).sum::<usize>() - self.acked
    }

    /// Take what of `bytes` fits in the chunks there may be.
    fn write(&mut self, mut bytes: &[u8]) -> Result<usize, OutOfMemory> {
        let mut n = 0;
        while !bytes.is_empty() {
            if self.chunks.last().is_none_or(|c| c.len() == CHUNK) {
                if self.chunks.len() == BODY_HELD / CHUNK {
                    break;
                }
                let mut chunk = Vec::new();
                chunk.try_reserve_exact(CHUNK)?;
                self.chunks.try_reserve(1)?;
                self.chunks.try_push(chunk).expect("reserved above");
            }
            let chunk = self.chunks.last_mut().expect("made above");
            let take = bytes.len().min(CHUNK - chunk.len());
            chunk
                .try_extend_from_slice(&bytes[..take])
                .expect("within the room reserved");
            bytes = &bytes[take..];
            n += take;
        }
        Ok(n)
    }

    /// The peer acknowledged `n` bytes: the chunks they emptied go.
    fn ack(&mut self, n: usize) {
        let mut n = n.min(self.in_flight);
        self.in_flight -= n;
        while n > 0 {
            let first = self
                .chunks
                .first()
                .expect("acknowledged bytes are held")
                .len();
            let take = n.min(first - self.acked);
            self.acked += take;
            n -= take;
            if self.acked == CHUNK {
                self.chunks.remove(0);
                self.acked = 0;
            }
        }
    }

    /// None of what was handed reached the peer: all of it is handed again.
    fn rewind(&mut self) {
        assert_eq!(self.acked, 0, "refused bytes are not acknowledged");
        self.in_flight = 0;
    }

    /// The bytes not yet handed, as pieces for the library: how many
    /// pieces and bytes, at most `vecs.len()` pieces.
    fn hand(&mut self, vecs: &mut [sys::nghttp3_vec]) -> (usize, usize) {
        let mut skip = self.acked + self.in_flight;
        let (mut count, mut total) = (0, 0);
        for chunk in &mut self.chunks {
            if count == vecs.len() {
                break;
            }
            if skip >= chunk.len() {
                skip -= chunk.len();
                continue;
            }
            // A pointer, not a slice: the library holds the chunk's earlier
            // bytes, which no reference made here may claim.
            // SAFETY: `skip` is within the chunk's bytes.
            let base = unsafe { chunk.as_mut_ptr().add(skip) };
            let len = chunk.len() - skip;
            skip = 0;
            vecs[count] = sys::nghttp3_vec { base, len };
            count += 1;
            total += len;
        }
        self.in_flight += total;
        (count, total)
    }
}

/// A request sent as early data: what sending it again on a stream of the
/// same id takes, its body aside, which is held until acknowledged
/// ([`Body`]).
struct EarlyRequest {
    stream: i64,
    /// Its fields' names and values, one after the other, and their
    /// lengths.
    bytes: Vec<u8>,
    lens: Vec<(usize, usize)>,
    body: bool,
    /// What its window was opened by.
    window: u64,
    /// The priority told of it since.
    priority: Option<String>,
    /// The HTTP/3 library took it, and it was not cancelled.
    live: bool,
}

impl EarlyRequest {
    /// The request with `fields`, its stream not yet open.
    fn of(fields: &[(&[u8], &[u8])], body: bool) -> Result<EarlyRequest, OutOfMemory> {
        let (mut bytes, mut lens) = (Vec::new(), Vec::new());
        lens.try_reserve_exact(fields.len())?;
        bytes.try_reserve_exact(fields.iter().map(|(n, v)| n.len() + v.len()).sum())?;
        for (name, value) in fields {
            bytes.try_extend_from_slice(name)?;
            bytes.try_extend_from_slice(value)?;
            lens.try_push((name.len(), value.len()))?;
        }
        Ok(EarlyRequest {
            stream: -1,
            bytes,
            lens,
            body,
            window: 0,
            priority: None,
            live: false,
        })
    }

    fn fields(&self) -> impl ExactSizeIterator<Item = (&[u8], &[u8])> {
        let mut left = &self.bytes[..];
        self.lens.iter().map(move |&(name, value)| {
            let (n, rest) = left.split_at(name);
            let (v, rest) = rest.split_at(value);
            left = rest;
            (n, v)
        })
    }
}

/// `fields` as the HTTP/3 library takes them, which copies them.
fn nva_of<'f>(
    fields: impl ExactSizeIterator<Item = (&'f [u8], &'f [u8])>,
) -> Result<Vec<sys::nghttp3_nv>, OutOfMemory> {
    let mut nva = Vec::new();
    nva.try_reserve_exact(fields.len())?;
    for (name, value) in fields {
        nva.try_push(sys::nghttp3_nv {
            name: name.as_ptr(),
            value: value.as_ptr(),
            namelen: name.len(),
            valuelen: value.len(),
            flags: sys::NGHTTP3_NV_FLAG_NONE,
        })?;
    }
    Ok(nva)
}

/// Give the HTTP/3 connection `h3` the request `nva`, whose fields are
/// alive, to send on `stream`, with a body if `body`: its answer.
fn submit(h3: *mut sys::nghttp3_conn, stream: i64, nva: &[sys::nghttp3_nv], body: bool) -> c_int {
    let reader = sys::nghttp3_data_reader {
        read_data: Some(h3_read_req_body),
    };
    let dr = if body {
        ptr::from_ref(&reader)
    } else {
        ptr::null()
    };
    // SAFETY: the HTTP/3 connection, the fields, which it copies, and the
    // reader, which it copies.
    unsafe {
        sys::nghttp3_conn_submit_request(h3, stream, nva.as_ptr(), nva.len(), dr, ptr::null_mut())
    }
}

/// Give the HTTP/3 connection `h3` the request whose fields are `nva` on
/// the stream it had, and the priority told of it since: whether it took
/// the request.
fn submit_again(
    h3: *mut sys::nghttp3_conn,
    request: &EarlyRequest,
    nva: &[sys::nghttp3_nv],
) -> bool {
    if submit(h3, request.stream, nva, request.body) != 0 {
        return false;
    }
    if let Some(value) = &request.priority {
        // Refused, it is dropped, as the option drops it.
        // SAFETY: the HTTP/3 connection, and the value, which it copies.
        unsafe {
            sys::nghttp3_conn_set_client_stream_priority(
                h3,
                request.stream,
                value.as_ptr(),
                value.len(),
            )
        };
    }
    true
}

/// The peer refused the early data that carried `requests`: QUIC forgets
/// every stream of it, HTTP/3 begins again with the peer's own limits, and
/// each request is sent from the start on a stream of the id it had, as a
/// client must (RFC 9001, section 4.6.2). One the peer's limit no longer
/// lets open is told refused, which its transfer makes again elsewhere.
///
/// # Safety
/// As `tell`'s, and from none of the HTTP/3 library's callbacks.
unsafe fn send_again(inner: *mut Inner, requests: Vec<EarlyRequest>) -> Result<(), H3Failed> {
    let quic_failed = |rv| H3Failed {
        why: "error sending refused early data again",
        detail: Some(quic_error("", rv).text),
        out_of_memory: rv == sys::NGTCP2_ERR_NOMEM,
    };
    let no_memory = || quic_failed(sys::NGTCP2_ERR_NOMEM);
    // SAFETY: the state, no reference into it held, as below.
    let conn = unsafe { asking(inner, Ask::Sound) }.map_err(quic_failed)?;
    // SAFETY: the connection, its handshake done. Its streams go, and with
    // them what they point at of the HTTP/3 connection and the bodies.
    let rv = unsafe { sys::ngtcp2_conn_tls_early_data_rejected(conn) };
    // SAFETY: the state, the call returned.
    match unsafe { answered(inner, rv, Ends::Fatal) } {
        0 => {}
        rv => return Err(quic_failed(rv)),
    }
    // The old one stays until there is another: where none can be made the
    // connection ends, and what is asked of it meanwhile finds one.
    let h3 = init_h3(inner)?;
    // SAFETY: the state, no other reference into it held.
    let old = unsafe { core::mem::replace(&mut (*inner).h3, h3) };
    // SAFETY: the HTTP/3 connection that was the state's, freed once, no
    // call of it under way.
    unsafe { sys::nghttp3_conn_del(old) };
    {
        // SAFETY: the state, no other reference into it held.
        let state = unsafe { &mut *inner };
        let live = |s| requests.iter().any(|r| r.live && r.stream == s);
        state.bodies.retain(|b| live(b.stream));
        state.bodies.iter_mut().for_each(Body::rewind);
    }
    for request in &requests {
        let id = request.stream;
        // SAFETY: as above.
        let conn = unsafe { asking(inner, Ask::Sound) }.map_err(quic_failed)?;
        let mut sid = -1;
        // SAFETY: the connection, and an out pointer.
        let rv = unsafe { sys::ngtcp2_conn_open_bidi_stream(conn, &mut sid, ptr::null_mut()) };
        // SAFETY: the state, the call returned.
        let rv = unsafe { answered(inner, rv, Ends::Fatal) };
        let opened = rv == 0;
        assert!(!opened || sid == id, "streams open again in their order");
        if !opened {
            if rv <= sys::NGTCP2_ERR_FATAL {
                return Err(quic_failed(rv));
            }
            // SAFETY: the state, no other reference into it held.
            unsafe { (*inner).unopened = true };
        }
        let nva = nva_of(request.fields()).map_err(|_| no_memory())?;
        if opened && request.live && submit_again(h3, request, &nva) {
            // SAFETY: as above.
            unsafe { extend_stream(inner, id, request.window) };
            let event = StreamEvent::Reopened { body: request.body };
            // SAFETY: inside the call, holding nothing of the state.
            unsafe { tell_stream(inner, id, event) };
            continue;
        }
        if opened {
            // A stream no request is on, opened for the ones after it to
            // have their ids.
            // SAFETY: the connection.
            let rv = unsafe {
                sys::ngtcp2_conn_shutdown_stream(conn, 0, id, H3Error::REQUEST_CANCELLED.0)
            };
            // SAFETY: the state, the call returned.
            unsafe { answered(inner, rv, Ends::Fatal) };
        }
        // SAFETY: the state, no other reference into it held.
        unsafe { (*inner).bodies.retain(|b| b.stream != id) };
        if request.live {
            // SAFETY: inside the call, holding nothing of the state.
            unsafe { tell_stream(inner, id, StreamEvent::Closed(H3Error::REQUEST_REJECTED)) };
        }
    }
    Ok(())
}

/// What the libraries' callbacks reach: the connection's state, and what
/// a call lends.
struct Inner {
    conn: *mut sys::ngtcp2_conn,
    /// Made as the 1-RTT keys arrive.
    h3: *mut sys::nghttp3_conn,
    /// What ngtcp2's crypto finds the connection by, the `SSL`'s
    /// application data while the connection lives.
    conn_ref: sys::ngtcp2_crypto_conn_ref,
    lent: Option<Lent>,
    bodies: Vec<Body>,
    /// What the connection closes with (`last_error`).
    last_error: sys::ngtcp2_ccerr,
    local: Addr,
    /// Early data is sent (`use_earlydata`), and these requests with it,
    /// until the handshake says whether the peer took them.
    early: Option<Vec<EarlyRequest>>,
    /// A request sent as early data could not be opened again: the next
    /// stream would have the id the caller knows it by, so none is opened.
    unopened: bool,
    /// What ngtcp2 still lets be asked of the connection.
    contract: Contract,
    /// The file ngtcp2 writes the connection's qlog to (`qlogfd`), until
    /// a write to it fails. Reached by the qlog callback alone, which
    /// every call into ngtcp2 may fire, its making and freeing included.
    qlog: Option<std::fs::File>,
}

/// What a call into the libraries lends their callbacks.
#[derive(Clone, Copy)]
struct Lent {
    call: *mut (dyn DriveCall + 'static),
    events: *mut EventSink,
}

/// What hears what the connection read.
type EventSink = dyn FnMut(&mut TlsCx<'_>, &Event<'_>) -> Heard;

/// An `Inner` owned through one raw pointer alone (made by `Box::leak`,
/// freed as this goes), the libraries' user data for their lives.
struct UserData(NonNull<Inner>);

impl UserData {
    fn ptr(&self) -> *mut Inner {
        self.0.as_ptr()
    }
}

impl Drop for UserData {
    fn drop(&mut self) {
        // SAFETY: made by `Box::leak` in `Connection::client`, freed once,
        // here, after the libraries that held it are gone.
        drop(unsafe { Box::from_raw(self.0.as_ptr()) });
    }
}

/// The body of `stream`, if it has one.
fn body_of(bodies: &mut [Body], stream: i64) -> Option<&mut Body> {
    bodies.iter_mut().find(|b| b.stream == stream)
}

/// Tell the caller of the call under way of `event` of the stream
/// `stream`.
///
/// # Safety
/// As `tell`'s.
unsafe fn tell_stream(inner: *mut Inner, stream: i64, event: StreamEvent<'_>) -> Heard {
    // SAFETY: as the caller says.
    unsafe { tell(inner, Event::Stream(StreamId(stream), event)) }
}

/// Tell the caller of the call under way of `event`.
///
/// # Safety
/// From a callback of a call that lent `inner` what it reaches, holding
/// no reference into it.
unsafe fn tell(inner: *mut Inner, event: Event<'_>) -> Heard {
    // SAFETY: as the caller says.
    let lent = unsafe { (*inner).lent }.expect("the libraries call back during a call");
    let mut heard = Heard::Fine;
    // SAFETY: lent for the call under way, by the caller of the library,
    // which uses neither until the call returns; the event sink is not
    // reached from inside itself, which cannot call the connection.
    let events = unsafe { &mut *lent.events };
    // SAFETY: as above.
    unsafe { &mut *lent.call }.with_cx(&mut |cx| heard = events(cx, &event));
    heard
}

/// The `len` bytes at `p`, which a library may give as NULL when there
/// are none.
///
/// # Safety
/// Unless `len` is 0, `p` points at `len` bytes alive for `'a`.
unsafe fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: as the caller says.
    unsafe { core::slice::from_raw_parts(p, len) }
}

/// The state behind `user_data`.
fn inner_of(user_data: *mut c_void) -> *mut Inner {
    user_data.cast()
}

/// What ngtcp2 still lets be asked of the connection (`curl_ngtcp2`'s
/// state). A packet being filled from several streams takes no other
/// call until a write ends it; a connection a call failed fatally, or
/// whose closing packet is written, is asked only why it ended, and is
/// closed and freed. A call the contract refuses is not made: it answers
/// the connection's first fatal failure, or `NGTCP2_ERR_INVALID_STATE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contract {
    Sound,
    /// A packet is being filled (`CURL_NGTCP2_COALESCING`).
    Filling,
    /// Only why it ended may be asked (`CURL_NGTCP2_CLOSE_ONLY`), with
    /// the failure that ended it.
    Ending(c_int),
}

/// What a call asks of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ask {
    /// Anything of a sound connection (`ntp2_allow_normal`, and
    /// `ntp2_allow_shutdown`, which only filling would tell apart).
    Sound,
    /// Why it ended: its closing error, the TLS alert, its draining
    /// (`ntp2_allow_terminal`).
    WhyEnded,
    /// A packet written from the streams, which a packet being filled
    /// takes (`Curl_ngtcp2_conn_writev_stream`).
    Write,
}

/// Which failures of a call end the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ends {
    /// Those ngtcp2 calls fatal (`ntp2_check_int`).
    Fatal,
    /// Any: a packet read or a timer handled that fails leaves the
    /// connection to be closed (`ntp2_check_terminal_int`).
    Any,
}

impl Contract {
    /// Whether `ask` may be made now; asked while a packet is filled,
    /// the connection is then ending (`ntp2_allow_*`).
    fn allows(&mut self, ask: Ask) -> bool {
        match (*self, ask) {
            (Contract::Sound, _)
            | (Contract::Filling, Ask::Write)
            | (Contract::Ending(_), Ask::WhyEnded) => true,
            (Contract::Filling, _) => {
                self.end(sys::NGTCP2_ERR_INVALID_STATE);
                false
            }
            (Contract::Ending(_), Ask::Sound | Ask::Write) => false,
        }
    }

    /// What a refused call answers (`ntp2_error`).
    fn refused(self) -> c_int {
        match self {
            Contract::Ending(e) => e,
            _ => sys::NGTCP2_ERR_INVALID_STATE,
        }
    }

    /// The connection ends with `rv`, unless it ended already
    /// (`ntp2_set_close_only`): its first failure is kept.
    fn end(&mut self, rv: c_int) {
        if !matches!(self, Contract::Ending(_)) {
            *self = Contract::Ending(if rv < 0 {
                rv
            } else {
                sys::NGTCP2_ERR_INVALID_STATE
            });
        }
    }

    /// The answer of a call made, `rv`, the contract moved by it: the
    /// first failure that ended the connection, once it is ending
    /// (`ntp2_check_int`, `ntp2_check_terminal_int`).
    fn answered(&mut self, rv: c_int, ends: Ends) -> c_int {
        let ending = match ends {
            Ends::Fatal => rv < sys::NGTCP2_ERR_FATAL,
            Ends::Any => rv < 0,
        };
        if ending {
            self.end(rv);
        }
        match *self {
            Contract::Ending(e) => e,
            _ => rv,
        }
    }

    /// The answer of a packet's write, `rv`, the contract moved by it
    /// (`Curl_ngtcp2_conn_writev_stream`): a write that would go on
    /// filling it leaves it filling; one that fails otherwise ends the
    /// connection, as every write may fill a packet further.
    fn written(&mut self, rv: c_int) -> c_int {
        let goes_on = matches!(
            rv,
            sys::NGTCP2_ERR_WRITE_MORE
                | sys::NGTCP2_ERR_STREAM_DATA_BLOCKED
                | sys::NGTCP2_ERR_STREAM_NOT_FOUND
                | sys::NGTCP2_ERR_STREAM_SHUT_WR
        );
        if rv < 0 && !goes_on {
            self.end(rv);
            return self.refused();
        }
        *self = if goes_on {
            Contract::Filling
        } else {
            Contract::Sound
        };
        rv
    }

    /// The closing packet written, answering `rv`: the connection ends
    /// whatever it answered (`Curl_ngtcp2_conn_write_connection_close`).
    fn closed(&mut self, rv: c_int) {
        self.end(rv);
    }
}

/// The connection, if `ask` may be made of it now; else what the refused
/// call answers.
///
/// # Safety
/// `inner` is the state, no reference into it held.
unsafe fn asking(inner: *mut Inner, ask: Ask) -> Result<*mut sys::ngtcp2_conn, c_int> {
    // SAFETY: as the caller says; held for these lines alone.
    let state = unsafe { &mut *inner };
    if state.contract.allows(ask) {
        Ok(state.conn)
    } else {
        Err(state.contract.refused())
    }
}

/// The answer of a call made, `rv`, the contract moved by it.
///
/// # Safety
/// As for [`asking`]: the call has returned.
unsafe fn answered(inner: *mut Inner, rv: c_int, ends: Ends) -> c_int {
    // SAFETY: as the caller says.
    unsafe { (*inner).contract.answered(rv, ends) }
}

/// A client connection (`ngtcp2_conn` and `nghttp3_conn`).
///
/// Freed in the order the fields are declared, after the connections
/// themselves (`Drop`): the session, then OpenSSL's crypto's state, then
/// the state the callbacks reach. Each goes after everything that points
/// at it, so no library holds a pointer to something freed.
pub struct Connection {
    /// The session ngtcp2's crypto drives, freed after the connection
    /// whose native handle it is, once it no longer leads back to it.
    tls: QuicSession,
    /// OpenSSL's crypto's state for the session; LibreSSL's keeps it in
    /// the session itself.
    #[cfg(crypto = "ossl")]
    ossl_ctx: OsslCtx,
    inner: UserData,
    /// Its library's own object, of the library the crypto is built for,
    /// as checked once at connect (`of_crypto`): read from here on, never
    /// asked of the session again.
    ssl: *mut c_void,
}

/// OpenSSL's crypto's state for a session (`ngtcp2_crypto_ossl_ctx`),
/// none until it is made: freed after the session, whose records may
/// point into its buffers until the session is freed.
#[cfg(crypto = "ossl")]
struct OsslCtx(*mut sys::ngtcp2_crypto_ossl_ctx);

#[cfg(crypto = "ossl")]
impl Drop for OsslCtx {
    fn drop(&mut self) {
        // SAFETY: made by `ngtcp2_crypto_ossl_ctx_new`, or null, which it
        // takes; freed once, after the connection and the session that
        // used it.
        unsafe { sys::ngtcp2_crypto_ossl_ctx_del(self.0) };
    }
}

// SAFETY: the connection is used by one thread at a time, through
// `&mut`; neither library keeps thread-local state.
unsafe impl Send for Connection {}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Connection")
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let inner = self.inner.ptr();
        // The qlog closed first, as C closes it before anything is freed
        // (`Curl_cf_ngtcp2_ctx_cleanup`): what freeing the connection
        // writes of it is not written.
        // SAFETY: the state, between calls.
        drop(unsafe { (*inner).qlog.take() });
        // The session leads to the connection no more, so what freeing it
        // calls back finds none (`ngtcp2_crypto_ossl.h` asks it of a
        // session freed after its connection; the other cryptos' calls
        // back are the handshake's, which freeing makes none of). C frees
        // the session first, leaving the connection's native handle
        // pointing at freed memory while it is freed.
        // SAFETY: the session's object, alive until `tls` goes after this.
        unsafe { detach(self.ssl) };
        // SAFETY: the state, alive until `inner` goes after this; freeing
        // the connection is always allowed.
        let state = unsafe { &mut *inner };
        let (h3, conn) = (state.h3, state.conn);
        if !h3.is_null() {
            // SAFETY: made by `nghttp3_conn_client_new`, freed once.
            unsafe { sys::nghttp3_conn_del(h3) };
        }
        // SAFETY: made by `ngtcp2_conn_client_new`, freed once, while the
        // session and the crypto's state its native handle names live.
        unsafe { sys::ngtcp2_conn_del(conn) };
        state.h3 = ptr::null_mut();
        state.conn = ptr::null_mut();
    }
}

/// Take the connection out of the session's reach: the pointer its
/// library hands ngtcp2's crypto's callbacks, cleared.
///
/// # Safety
///
/// `ssl` is a live object of the library the crypto is built for.
unsafe fn detach(ssl: *mut c_void) {
    // SAFETY: as the caller guarantees; storing null reads nothing.
    unsafe {
        #[cfg(any(crypto = "ossl", crypto = "libressl", crypto = "boringssl"))]
        sys::ssl_set_app_data(ssl, ptr::null_mut());
        #[cfg(crypto = "gnutls")]
        sys::gnutls_session_set_ptr(ssl, ptr::null_mut());
        #[cfg(crypto = "wolfssl")]
        sys::wolfSSL_set_app_data(ssl, ptr::null_mut());
    }
}

/// The callbacks ngtcp2 is given (`ng_callbacks`).
static CALLBACKS: sys::ngtcp2_callbacks = sys::ngtcp2_callbacks {
    client_initial: Some(sys::ngtcp2_crypto_client_initial_cb),
    recv_client_initial: None,
    recv_crypto_data: Some(sys::ngtcp2_crypto_recv_crypto_data_cb),
    handshake_completed: Some(handshake_completed),
    recv_version_negotiation: None,
    encrypt: Some(sys::ngtcp2_crypto_encrypt_cb),
    decrypt: Some(sys::ngtcp2_crypto_decrypt_cb),
    hp_mask: Some(sys::ngtcp2_crypto_hp_mask_cb),
    recv_stream_data: Some(recv_stream_data),
    acked_stream_data_offset: Some(acked_stream_data_offset),
    stream_open: None,
    stream_close: None,
    recv_stateless_reset: None,
    recv_retry: Some(sys::ngtcp2_crypto_recv_retry_cb),
    extend_max_local_streams_bidi: Some(extend_max_local_streams_bidi),
    extend_max_local_streams_uni: None,
    rand: Some(rand),
    get_new_connection_id: None,
    remove_connection_id: None,
    update_key: Some(sys::ngtcp2_crypto_update_key_cb),
    path_validation: None,
    select_preferred_addr: None,
    stream_reset: Some(stream_reset),
    extend_max_remote_streams_bidi: None,
    extend_max_remote_streams_uni: None,
    extend_max_stream_data: Some(extend_max_stream_data),
    dcid_status: None,
    handshake_confirmed: None,
    recv_new_token: None,
    delete_crypto_aead_ctx: Some(sys::ngtcp2_crypto_delete_crypto_aead_ctx_cb),
    delete_crypto_cipher_ctx: Some(sys::ngtcp2_crypto_delete_crypto_cipher_ctx_cb),
    recv_datagram: None,
    ack_datagram: None,
    lost_datagram: None,
    get_path_challenge_data: None,
    stream_stop_sending: Some(stream_stop_sending),
    version_negotiation: None,
    recv_rx_key: Some(recv_rx_key),
    recv_tx_key: None,
    tls_early_data_rejected: None,
    begin_path_validation: None,
    recv_stateless_reset2: None,
    get_new_connection_id2: Some(get_new_connection_id2),
    dcid_status2: None,
    get_path_challenge_data2: Some(sys::ngtcp2_crypto_get_path_challenge_data2_cb),
    recv_stop_sending: None,
    stream_close2: Some(stream_close2),
};

/// The callbacks nghttp3 is given (`ngh3_callbacks`).
static H3_CALLBACKS: sys::nghttp3_callbacks = sys::nghttp3_callbacks {
    acked_stream_data: Some(h3_acked_req_body),
    stream_close: Some(h3_stream_close),
    recv_data: Some(h3_recv_data),
    deferred_consume: Some(h3_deferred_consume),
    begin_headers: None,
    recv_header: Some(h3_recv_header),
    end_headers: Some(h3_end_headers),
    begin_trailers: None,
    recv_trailer: Some(h3_recv_header),
    end_trailers: None,
    stop_sending: Some(h3_stop_sending),
    end_stream: Some(h3_end_stream),
    reset_stream: Some(h3_reset_stream),
    shutdown: None,
    recv_settings: None,
    recv_origin: None,
    end_origin: None,
    rand: None,
    recv_settings2: None,
    stream_close2: None,
};

impl Connection {
    /// A client connection with C's settings (`cf_connect_start`,
    /// `quic_settings`).
    fn client(setup: &ClientSetup, mut tls: QuicSession) -> Result<Connection, ConnectFailed> {
        // A session of another library is refused before any of it is
        // read: its objects are not what the crypto reads. The session is
        // the one written into below, lent by its owner for that alone.
        let ssl = of_crypto(tls.lend().native())
            .map_err(|why| ConnectFailed::Crypto { why })?
            .session()
            .expect("a QUIC session is made with its SSL")
            .as_ptr();
        crypto_init();
        let mut dcid = sys::ngtcp2_cid {
            datalen: sys::NGTCP2_MAX_CIDLEN,
            data: [0; sys::NGTCP2_MAX_CIDLEN],
        };
        let mut scid = dcid;
        curl_os::random::fill(&mut dcid.data).map_err(|_| ConnectFailed::Refused)?;
        curl_os::random::fill(&mut scid.data).map_err(|_| ConnectFailed::Refused)?;

        // SAFETY: all zeroes is a valid value of each; the library sets
        // its defaults over it.
        let mut settings: sys::ngtcp2_settings = unsafe { core::mem::zeroed() };
        // SAFETY: a settings of the version named.
        unsafe {
            sys::ngtcp2_settings_default_versioned(sys::NGTCP2_SETTINGS_VERSION, &mut settings)
        };
        // SAFETY: as above.
        let mut params: sys::ngtcp2_transport_params = unsafe { core::mem::zeroed() };
        // SAFETY: parameters of the version named.
        unsafe {
            sys::ngtcp2_transport_params_default_versioned(
                sys::NGTCP2_TRANSPORT_PARAMS_VERSION,
                &mut params,
            )
        };
        settings.log_printf = None;
        // The qlog, named after the source id (`Curl_qlogdir`), written
        // as the library gives it if the file opened (`qlog_callback`).
        let qlog = setup.qlog.as_ref().and_then(|dir| dir.open(&scid.data));
        if qlog.is_some() {
            settings.qlog_write = Some(qlog_write);
        }
        settings.initial_ts = ts(setup.now);
        settings.handshake_timeout = nanos(setup.handshake_timeout);
        settings.max_window = setup.max_window;
        // Not ngtcp2's tuning of the window: the caller opens it.
        settings.max_stream_window = 0;
        settings.no_pmtud = 0;
        // Ten times ngtcp2's, for Caddy.
        settings.glitch_ratelim_burst = 1000 * 10;
        settings.glitch_ratelim_rate = 33 * 10;
        streams_allowed(&mut params, settings.max_window, setup.stream_window);
        // No idle timeout of ours.
        params.max_idle_timeout = 0;

        let inner = try_box(Inner {
            conn: ptr::null_mut(),
            h3: ptr::null_mut(),
            conn_ref: sys::ngtcp2_crypto_conn_ref {
                get_conn: Some(get_conn),
                user_data: ptr::null_mut(),
            },
            lent: None,
            bodies: Vec::new(),
            // SAFETY: all zeroes is a valid value; set below.
            last_error: unsafe { core::mem::zeroed() },
            local: Addr::new(setup.local),
            early: None,
            unopened: false,
            contract: Contract::Sound,
            qlog,
        })?;
        let inner = UserData(NonNull::from(Box::leak(inner)));
        let p = inner.ptr();
        let mut remote = Addr::new(setup.remote);
        // SAFETY: the state just made, which nothing else reaches yet.
        let local = unsafe { (*p).local.ngtcp2() };
        let path = sys::ngtcp2_path {
            local,
            remote: remote.ngtcp2(),
            user_data: ptr::null_mut(),
        };
        let mut conn = ptr::null_mut();
        // SAFETY: the ids, path, callbacks, settings and parameters, of
        // the versions named, which the library copies; the user data
        // outlives the connection.
        let rc = unsafe {
            sys::ngtcp2_conn_client_new_versioned(
                &mut conn,
                &dcid,
                &scid,
                &path,
                sys::NGTCP2_PROTO_VER_V1,
                sys::NGTCP2_CALLBACKS_VERSION,
                &CALLBACKS,
                sys::NGTCP2_SETTINGS_VERSION,
                &settings,
                sys::NGTCP2_TRANSPORT_PARAMS_VERSION,
                &params,
                ptr::null(),
                p.cast(),
            )
        };
        if rc != 0 {
            return Err(ConnectFailed::Refused);
        }
        // SAFETY: the state, which no callback reaches outside a call.
        let state = unsafe { &mut *p };
        state.conn = conn;
        state.conn_ref.user_data = p.cast();
        // SAFETY: the error, to set to "none".
        unsafe { sys::ngtcp2_ccerr_default(&mut state.last_error) };
        let conn_ref = ptr::from_mut(&mut state.conn_ref);
        let mut made = Connection {
            tls,
            #[cfg(crypto = "ossl")]
            ossl_ctx: OsslCtx(ptr::null_mut()),
            inner,
            ssl,
        };
        // SAFETY: the session's object, of the library the crypto is
        // built for, as the kind its library gave it says (`of_crypto`),
        // alive while `made` is; the pointer its library hands back to the
        // crypto's callbacks is ngtcp2's crypto's, which finds the
        // connection through it until the connection goes (`detach`):
        // OpenSSL's and wolfSSL's application data, and GnuTLS's session
        // pointer, none of which the TLS crates use for a QUIC session.
        unsafe {
            #[cfg(any(crypto = "ossl", crypto = "libressl", crypto = "boringssl"))]
            sys::ssl_set_app_data(ssl, conn_ref.cast());
            #[cfg(crypto = "gnutls")]
            sys::gnutls_session_set_ptr(ssl, conn_ref.cast());
            #[cfg(crypto = "wolfssl")]
            sys::wolfSSL_set_app_data(ssl, conn_ref.cast());
        }
        made.set_native_handle(conn, ssl)?;
        Ok(made)
    }

    /// Hand the connection its crypto's handle on the session's SSL: from
    /// OpenSSL, a crypto context made for it, and the SSL set up for QUIC
    /// by ngtcp2.
    #[cfg(crypto = "ossl")]
    fn set_native_handle(
        &mut self,
        conn: *mut sys::ngtcp2_conn,
        ssl: *mut c_void,
    ) -> Result<(), ConnectFailed> {
        // SAFETY: an out pointer, and the session's SSL.
        if unsafe { sys::ngtcp2_crypto_ossl_ctx_new(&mut self.ossl_ctx.0, ssl) } != 0 {
            return Err(ConnectFailed::Crypto {
                why: "ngtcp2_crypto_ossl_ctx_new failed",
            });
        }
        // SAFETY: the connection, and the crypto context, which outlives
        // it.
        unsafe { sys::ngtcp2_conn_set_tls_native_handle(conn, self.ossl_ctx.0.cast()) };
        // SAFETY: the session's SSL.
        if unsafe { sys::ngtcp2_crypto_ossl_configure_client_session(ssl) } != 0 {
            return Err(ConnectFailed::Crypto {
                why: "ngtcp2_crypto_ossl_configure_client_session failed",
            });
        }
        Ok(())
    }

    /// From LibreSSL, AWS-LC and BoringSSL, the SSL itself, its context
    /// set up for QUIC when it was made (`setup_tls_context`), told to use
    /// QUIC's code point for its transport parameters.
    #[cfg(any(crypto = "libressl", crypto = "boringssl"))]
    fn set_native_handle(
        &mut self,
        conn: *mut sys::ngtcp2_conn,
        ssl: *mut c_void,
    ) -> Result<(), ConnectFailed> {
        // SAFETY: the session's SSL.
        unsafe { sys::SSL_set_quic_use_legacy_codepoint(ssl, 0) };
        // SAFETY: the connection, and the SSL, which outlives it (the
        // session is freed after the connection).
        unsafe { sys::ngtcp2_conn_set_tls_native_handle(conn, ssl) };
        Ok(())
    }

    /// From GnuTLS and wolfSSL, the session's object itself, set up for
    /// QUIC as it or its context was made (`setup_tls_context`); wolfSSL's
    /// session takes QUIC's code point as its crate makes it.
    #[cfg(any(crypto = "gnutls", crypto = "wolfssl"))]
    fn set_native_handle(
        &mut self,
        conn: *mut sys::ngtcp2_conn,
        session: *mut c_void,
    ) -> Result<(), ConnectFailed> {
        // SAFETY: the connection, and the session's object, which lives
        // as long as the connection uses it.
        unsafe { sys::ngtcp2_conn_set_tls_native_handle(conn, session) };
        Ok(())
    }

    /// The connection, if `ask` may be made of it now; else what the
    /// refused call answers.
    fn asked(&self, ask: Ask) -> Result<*mut sys::ngtcp2_conn, c_int> {
        // SAFETY: the state, between calls.
        unsafe { asking(self.inner.ptr(), ask) }
    }

    fn h3(&self) -> *mut sys::nghttp3_conn {
        // SAFETY: the state, which no callback touches between calls.
        unsafe { (*self.inner.ptr()).h3 }
    }

    /// What is kept of the request on `stream`, sent as early data the
    /// peer has not yet answered for.
    fn early_request(&mut self, stream: StreamId) -> Option<&mut EarlyRequest> {
        // SAFETY: the state, between calls.
        let early = unsafe { &mut (*self.inner.ptr()).early };
        early.as_mut()?.iter_mut().find(|r| r.stream == stream.0)
    }

    /// Run `op`, a call into the libraries, inside the session's drive,
    /// with what their callbacks reach lent for it.
    fn call<R>(
        &mut self,
        cx: &mut TlsCx<'_>,
        events: Events<'_>,
        op: impl FnOnce(*mut Inner) -> R,
    ) -> R {
        let inner = self.inner.ptr();
        let mut params = || encode_params(inner);
        let events: *mut (dyn FnMut(&mut TlsCx<'_>, &Event<'_>) -> Heard + '_) = events;
        // SAFETY: the sink is lent for this call alone, taken back below
        // before it goes out of scope; only the lifetime is erased.
        let events = unsafe {
            core::mem::transmute::<
                *mut (dyn FnMut(&mut TlsCx<'_>, &Event<'_>) -> Heard + '_),
                *mut EventSink,
            >(events)
        };
        let mut op = Some(op);
        let mut out = None;
        self.tls.drive(cx, &mut params, &mut |dc| {
            let dc: *mut (dyn DriveCall + '_) = dc;
            // SAFETY: as above: lent for `op` alone.
            let call = unsafe {
                core::mem::transmute::<*mut (dyn DriveCall + '_), *mut (dyn DriveCall + 'static)>(
                    dc,
                )
            };
            // SAFETY: the state; no callback runs outside `op`.
            unsafe { (*inner).lent = Some(Lent { call, events }) };
            out = Some(op.take().expect("the session drives a call once")(inner));
            // SAFETY: as above.
            unsafe { (*inner).lent = None };
        });
        out.expect("the session drives the call")
    }
}

/// The transport parameters a session the peer gives is kept with, for
/// early data on its resumption (`quic_ossl_new_session_cb`).
fn encode_params(inner: *mut Inner) -> Option<Vec<u8>> {
    let mut buf = [0u8; 256];
    // SAFETY: the state, no reference into it held.
    let conn = unsafe { asking(inner, Ask::Sound) }.ok()?;
    // SAFETY: the connection, and the buffer's bytes.
    let n =
        unsafe { sys::ngtcp2_conn_encode_0rtt_transport_params(conn, buf.as_mut_ptr(), buf.len()) };
    if n < 0 {
        let rv = c_int::try_from(n).unwrap_or(sys::NGTCP2_ERR_FATAL);
        // SAFETY: as above, the call returned.
        unsafe { answered(inner, rv, Ends::Fatal) };
        return None;
    }
    let n = usize::try_from(n).ok()?;
    let mut params = Vec::new();
    params.try_extend_from_slice(&buf[..n]).ok()?;
    Some(params)
}

impl curl_core::http3::Connection for Connection {
    fn read_packets(
        &mut self,
        cx: &mut TlsCx<'_>,
        now: Instant,
        from: SocketAddr,
        ecn: u8,
        packets: std::slice::Chunks<'_, u8>,
        events: Events<'_>,
    ) -> Result<(), QuicError> {
        let mut remote = Addr::new(from);
        self.call(cx, events, |inner| {
            // SAFETY: the state's local address, read and copied before the
            // call; no callback writes it.
            let local = unsafe { (*inner).local.ngtcp2() };
            let path = sys::ngtcp2_path {
                local,
                remote: remote.ngtcp2(),
                user_data: ptr::null_mut(),
            };
            let pi = sys::ngtcp2_pkt_info { ecn };
            for packet in packets {
                // SAFETY: the state, no reference into it held.
                let conn = unsafe { asking(inner, Ask::Sound) }
                    .map_err(|rv| quic_error("ngtcp2_conn_read_pkt", rv))?;
                // SAFETY: the connection, path, packet info and packet, which
                // outlive the call.
                let rv = unsafe {
                    sys::ngtcp2_conn_read_pkt_versioned(
                        conn,
                        &path,
                        sys::NGTCP2_PKT_INFO_VERSION,
                        &pi,
                        packet.as_ptr(),
                        packet.len(),
                        ts(now),
                    )
                };
                // SAFETY: as above, the call returned.
                let rv = unsafe { answered(inner, rv, Ends::Any) };
                if rv != 0 {
                    return Err(quic_error("ngtcp2_conn_read_pkt", rv));
                }
            }
            Ok(())
        })
    }

    fn write_packet(
        &mut self,
        cx: &mut TlsCx<'_>,
        now: Instant,
        buf: &mut [u8],
        events: Events<'_>,
    ) -> Result<Option<NonZeroUsize>, QuicError> {
        self.call(cx, events, |inner| write_packet(inner, ts(now), buf))
    }

    fn before_recv(&mut self, cx: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        self.tls.before_recv(cx)
    }

    fn tls(&self) -> &QuicSession {
        &self.tls
    }

    fn early_data_decided(&mut self, cx: &mut TlsCx<'_>, early: bool) -> Result<(), ErrorKind> {
        self.tls.early_data_decided(cx, early)
    }

    fn sent_at(&mut self, now: Instant) {
        if let Ok(conn) = self.asked(Ask::Sound) {
            // SAFETY: the connection.
            unsafe { sys::ngtcp2_conn_update_pkt_tx_time(conn, ts(now)) };
        }
    }

    fn max_payload(&self) -> usize {
        // SAFETY: the connection.
        self.asked(Ask::Sound).map_or(0, |conn| unsafe {
            sys::ngtcp2_conn_get_max_tx_udp_payload_size(conn)
        })
    }

    fn path_max_payload(&self) -> usize {
        // SAFETY: the connection.
        self.asked(Ask::Sound).map_or(0, |conn| unsafe {
            sys::ngtcp2_conn_get_path_max_tx_udp_payload_size(conn)
        })
    }

    fn send_quantum(&self) -> usize {
        // SAFETY: the connection.
        self.asked(Ask::Sound)
            .map_or(0, |conn| unsafe { sys::ngtcp2_conn_get_send_quantum(conn) })
    }

    fn expiry(&self, now: Instant) -> Expiry {
        // SAFETY: the connection.
        let at = self.asked(Ask::Sound).map_or(u64::MAX, |conn| unsafe {
            sys::ngtcp2_conn_get_expiry(conn)
        });
        let now = ts(now);
        if at == u64::MAX {
            Expiry::Never
        } else if at <= now {
            Expiry::Due
        } else {
            Expiry::In(Duration::from_nanos(at - now))
        }
    }

    fn handle_expiry(
        &mut self,
        cx: &mut TlsCx<'_>,
        now: Instant,
        events: Events<'_>,
    ) -> Result<(), QuicError> {
        self.call(cx, events, |inner| {
            // SAFETY: the state, no reference into it held.
            let conn = unsafe { asking(inner, Ask::Sound) }
                .map_err(|rv| quic_error("ngtcp2_conn_handle_expiry", rv))?;
            // SAFETY: the connection.
            let rv = unsafe { sys::ngtcp2_conn_handle_expiry(conn, ts(now)) };
            // SAFETY: as above, the call returned.
            let rv = unsafe { answered(inner, rv, Ends::Any) };
            if rv == 0 {
                Ok(())
            } else {
                Err(quic_error("ngtcp2_conn_handle_expiry", rv))
            }
        })
    }

    fn handshake_done(&self) -> bool {
        // SAFETY: the connection.
        self.asked(Ask::Sound)
            .is_ok_and(|conn| unsafe { sys::ngtcp2_conn_get_handshake_completed(conn) } != 0)
    }

    fn set_early_params(&mut self, params: &[u8]) -> Result<(), &'static str> {
        let conn = self
            .asked(Ask::Sound)
            .map_err(|rv| quic_error("", rv).text)?;
        // SAFETY: the connection, and the bytes, which the library reads
        // during the call.
        let rv = unsafe {
            sys::ngtcp2_conn_decode_and_set_0rtt_transport_params(
                conn,
                params.as_ptr(),
                params.len(),
            )
        };
        // SAFETY: the state, between calls.
        let rv = unsafe { answered(self.inner.ptr(), rv, Ends::Fatal) };
        match rv {
            0 => Ok(()),
            rv => Err(quic_error("", rv).text),
        }
    }

    fn start_early(&mut self) -> Result<EarlyStart, H3Failed> {
        let p = self.inner.ptr();
        // HTTP/3 is set up now, as the 1-RTT keys would; they find it
        // made (`init_h3_conn_cb`).
        let h3 = init_h3(p)?;
        // SAFETY: the state, which no callback reaches outside a call.
        unsafe { (*p).h3 = h3 };
        let ssl = self.ssl;
        // From OpenSSL, the session is told to send early data, which it
        // may refuse; LibreSSL's, over the quictls API, is not asked
        // (`OPENSSL_QUIC_API2` unset), nor GnuTLS's or wolfSSL's, which
        // send it as the ticket allows.
        #[cfg(crypto = "ossl")]
        // SAFETY: the session's SSL, set up for QUIC by ngtcp2's crypto,
        // after which OpenSSL takes the setting.
        if unsafe { sys::SSL_set_quic_tls_early_data_enabled(ssl, 1) } == 0 {
            return Ok(EarlyStart::Refused);
        }
        #[cfg(not(crypto = "ossl"))]
        let _ = ssl;
        // SAFETY: as above.
        unsafe { (*p).early = Some(Vec::new()) };
        Ok(EarlyStart::Started)
    }

    fn draining(&self) -> bool {
        // SAFETY: the connection.
        self.asked(Ask::WhyEnded)
            .is_ok_and(|conn| unsafe { sys::ngtcp2_conn_in_draining_period(conn) } != 0)
    }

    fn ended(&self) -> bool {
        // SAFETY: the state, between calls.
        let contract = unsafe { (*self.inner.ptr()).contract };
        matches!(contract, Contract::Ending(_))
    }

    fn restricted(&self) -> bool {
        // SAFETY: the state, between calls.
        let contract = unsafe { (*self.inner.ptr()).contract };
        contract != Contract::Sound
    }

    fn peer_idle_timeout(&self) -> Option<Duration> {
        let conn = self.asked(Ask::Sound).ok()?;
        // SAFETY: the connection; its peer's parameters, or none yet.
        let rp = unsafe { sys::ngtcp2_conn_get_remote_transport_params(conn) };
        // SAFETY: none, or the connection's, alive until its next call.
        let rp = unsafe { rp.as_ref() }?;
        (rp.max_idle_timeout != 0).then(|| Duration::from_nanos(rp.max_idle_timeout))
    }

    fn set_keep_alive(&mut self, every: Option<Duration>) {
        let timeout = every.map_or(u64::MAX, nanos);
        if let Ok(conn) = self.asked(Ask::Sound) {
            // SAFETY: the connection.
            unsafe { sys::ngtcp2_conn_set_keep_alive_timeout(conn, timeout) };
        }
    }

    fn send_room(&self) -> bool {
        let Ok(conn) = self.asked(Ask::Sound) else {
            return false;
        };
        // SAFETY: the connection.
        let cwnd = unsafe { sys::ngtcp2_conn_get_cwnd_left(conn) };
        // SAFETY: the connection.
        let data = unsafe { sys::ngtcp2_conn_get_max_data_left(conn) };
        cwnd > 0 && data > 0
    }

    fn failed(&mut self, error: QuicError) -> bool {
        // The alert, asked before the error kept is borrowed: none if it
        // may not be asked.
        let alert = match self.asked(Ask::WhyEnded) {
            // SAFETY: the connection.
            Ok(conn) => unsafe { sys::ngtcp2_conn_get_tls_alert(conn) },
            Err(_) => 0,
        };
        let inner = self.inner.ptr();
        // SAFETY: the state, between calls.
        let last = unsafe { &mut (*inner).last_error };
        match error.layer {
            Layer::Quic | Layer::Crypto => {
                if last.error_code == 0 {
                    if error.layer == Layer::Crypto {
                        // SAFETY: the error, and no reason.
                        unsafe { sys::ngtcp2_ccerr_set_tls_alert(last, alert, ptr::null(), 0) };
                    } else {
                        // SAFETY: as above.
                        unsafe { sys::ngtcp2_ccerr_set_liberr(last, error.code, ptr::null(), 0) };
                    }
                }
                error.code <= sys::NGTCP2_ERR_FATAL
                    || error.code == sys::NGTCP2_ERR_DROP_CONN
                    || error.code == sys::NGTCP2_ERR_IDLE_CLOSE
            }
            Layer::Http3 => {
                set_h3_error(last, error.code);
                error.code <= sys::NGHTTP3_ERR_FATAL
                    || error.code == sys::NGHTTP3_ERR_H3_CLOSED_CRITICAL_STREAM
            }
        }
    }

    fn close_error(&self) -> CloseError {
        // SAFETY: the state, between calls.
        let last = unsafe { &(*self.inner.ptr()).last_error };
        close_error(last)
    }

    fn closed_with(&self) -> Option<CloseError> {
        let conn = self.asked(Ask::WhyEnded).ok()?;
        // SAFETY: the connection; what it closed with, or NULL.
        let cerr = unsafe { sys::ngtcp2_conn_get_ccerr(conn) };
        // SAFETY: none, or the connection's, alive until its next call.
        let cerr = unsafe { cerr.as_ref() }?;
        Some(close_error(cerr))
    }

    fn write_close(&mut self, now: Instant, buf: &mut [u8]) -> Result<usize, QuicError> {
        // Closing is always allowed.
        // SAFETY: the state, between calls.
        let conn = unsafe { (*self.inner.ptr()).conn };
        // SAFETY: the state, between calls.
        let last: *const sys::ngtcp2_ccerr = unsafe { &(*self.inner.ptr()).last_error };
        // SAFETY: the connection, the buffer's bytes and the error kept,
        // which no callback of this call touches.
        let n = unsafe {
            sys::ngtcp2_conn_write_connection_close_versioned(
                conn,
                ptr::null_mut(),
                sys::NGTCP2_PKT_INFO_VERSION,
                ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len(),
                last,
                ts(now),
            )
        };
        // SAFETY: the state, the call returned.
        unsafe {
            (*self.inner.ptr())
                .contract
                .closed(c_int::try_from(n).unwrap_or(0))
        };
        usize::try_from(n).map_err(|_| {
            quic_error(
                "ngtcp2_conn_write_connection_close",
                c_int::try_from(n).unwrap_or(sys::NGTCP2_ERR_FATAL),
            )
        })
    }

    fn submit_request(
        &mut self,
        fields: &[(&[u8], &[u8])],
        body: bool,
    ) -> Result<StreamId, SubmitFailed> {
        let h3 = self.h3();
        assert!(!h3.is_null(), "a request goes once the connection is up");
        let p = self.inner.ptr();
        // SAFETY: the state, read and copied.
        if unsafe { (*p).unopened } {
            return Err(SubmitFailed::NoStream);
        }
        let nva = nva_of(fields.iter().copied()).map_err(|_| SubmitFailed::OutOfMemory)?;
        // SAFETY: the state, between calls.
        let early = unsafe { &mut (*p).early };
        let kept = early
            .as_mut()
            .map(|requests| {
                requests.try_reserve(1)?;
                EarlyRequest::of(fields, body)
            })
            .transpose()
            .map_err(|_| SubmitFailed::OutOfMemory)?;
        // SAFETY: the state, between calls.
        let bodies = unsafe { &mut (*self.inner.ptr()).bodies };
        if body {
            bodies
                .try_reserve(1)
                .map_err(|_| SubmitFailed::OutOfMemory)?;
        }
        let mut sid = -1;
        let conn = self.asked(Ask::Sound).map_err(|_| SubmitFailed::NoStream)?;
        // SAFETY: the connection, and an out pointer.
        let rv = unsafe { sys::ngtcp2_conn_open_bidi_stream(conn, &mut sid, ptr::null_mut()) };
        // SAFETY: the state, the call returned.
        if unsafe { answered(self.inner.ptr(), rv, Ends::Fatal) } != 0 {
            return Err(SubmitFailed::NoStream);
        }
        if body {
            let pushed = bodies.try_push(Body {
                stream: sid,
                chunks: Vec::new(),
                acked: 0,
                in_flight: 0,
                ended: false,
                cancelled: false,
            });
            pushed.expect("reserved above");
        }
        let rc = submit(h3, sid, &nva, body);
        // Kept whether the HTTP/3 library took it or not: its stream is
        // open, and counts among the ids to open again.
        if let (Some(mut kept), Some(requests)) = (kept, early.as_mut()) {
            kept.stream = sid;
            kept.live = rc == 0;
            requests.try_push(kept).expect("reserved above");
        }
        let stream = StreamId(sid);
        match rc {
            0 => {}
            sys::NGHTTP3_ERR_CONN_CLOSING => return Err(SubmitFailed::Closing { stream }),
            rc => {
                let error = h3_error("nghttp3_conn_submit_request", rc);
                return Err(SubmitFailed::Refused { stream, error });
            }
        }
        Ok(stream)
    }

    /// The body's end is told with its last bytes (`sendbuf_eos`): the
    /// library is given it once all of them are in flight.
    fn write_body(
        &mut self,
        stream: StreamId,
        bytes: &[u8],
        eos: bool,
    ) -> Result<Took, BodyRefused> {
        // SAFETY: the state, between calls.
        let bodies = unsafe { &mut (*self.inner.ptr()).bodies };
        let body =
            body_of(bodies, stream.0).expect("a body is written to a stream submitted with one");
        let n = body.write(bytes)?;
        let ended = eos && n == bytes.len();
        if ended {
            body.ended = true;
        }
        Ok(Took { bytes: n, ended })
    }

    fn body_in_flight(&self, stream: StreamId) -> usize {
        // SAFETY: the state, between calls.
        let bodies = unsafe { &mut (*self.inner.ptr()).bodies };
        body_of(bodies, stream.0).map_or(0, |b| b.in_flight)
    }

    fn body_buffered(&self, stream: StreamId) -> usize {
        // SAFETY: the state, between calls.
        let bodies = unsafe { &mut (*self.inner.ptr()).bodies };
        body_of(bodies, stream.0).map_or(0, |b| b.buffered())
    }

    fn set_priority(
        &mut self,
        stream: StreamId,
        priority: curl_core::options::Priority,
    ) -> Result<(), QuicError> {
        const CALL: &str = "nghttp3_conn_set_client_stream_priority";
        let value = curl_alloc::try_format(format_args!("{priority}"))
            .map_err(|_| h3_error(CALL, sys::NGHTTP3_ERR_NOMEM))?;
        let h3 = self.h3();
        assert!(!h3.is_null(), "a stream is open once the connection is up");
        // SAFETY: the HTTP/3 connection, and the value, which it copies; a
        // stream it does not know is refused.
        match unsafe {
            sys::nghttp3_conn_set_client_stream_priority(h3, stream.0, value.as_ptr(), value.len())
        } {
            0 => {
                if let Some(request) = self.early_request(stream) {
                    request.priority = Some(value);
                }
                Ok(())
            }
            rc => Err(h3_error(CALL, rc)),
        }
    }

    fn resume(&mut self, stream: StreamId) {
        // SAFETY: the HTTP/3 connection; a stream it does not know is
        // refused, which C ignores.
        unsafe { sys::nghttp3_conn_resume_stream(self.h3(), stream.0) };
    }

    fn cancel(&mut self, stream: StreamId, error: H3Error) {
        // SAFETY: the state, between calls.
        let bodies = unsafe { &mut (*self.inner.ptr()).bodies };
        if let Some(body) = body_of(bodies, stream.0) {
            body.cancelled = true;
        }
        if let Some(request) = self.early_request(stream) {
            request.live = false;
        }
        if let Ok(conn) = self.asked(Ask::Sound) {
            // SAFETY: the connection; a stream gone already is refused,
            // which C ignores.
            let rv = unsafe { sys::ngtcp2_conn_shutdown_stream(conn, 0, stream.0, error.0) };
            // SAFETY: the state, the call returned.
            unsafe { answered(self.inner.ptr(), rv, Ends::Fatal) };
        }
    }

    fn extend_stream_window(&mut self, stream: StreamId, n: u64) {
        if let Some(request) = self.early_request(stream) {
            request.window += n;
        }
        // SAFETY: the state, between calls.
        unsafe { extend_stream(self.inner.ptr(), stream.0, n) };
    }
}

/// More of stream `sid`'s window and the connection's, `n` bytes, if
/// they may be given now (`Curl_ngtcp2_conn_extend_max_stream_offset`,
/// `Curl_ngtcp2_conn_extend_max_offset`).
///
/// # Safety
/// `inner` is the state, no reference into it held.
unsafe fn extend_stream(inner: *mut Inner, sid: i64, n: u64) {
    // SAFETY: as the caller says.
    if let Ok(conn) = unsafe { asking(inner, Ask::Sound) } {
        // SAFETY: the connection.
        let rv = unsafe { sys::ngtcp2_conn_extend_max_stream_offset(conn, sid, n) };
        // SAFETY: as above, the call returned.
        unsafe { answered(inner, rv, Ends::Fatal) };
    }
}

/// More of the connection's window alone, `n` bytes, if it may be given
/// now (`Curl_ngtcp2_conn_extend_max_offset`).
///
/// # Safety
/// As for [`extend_stream`].
unsafe fn extend_conn(inner: *mut Inner, n: u64) {
    // SAFETY: as the caller says.
    if let Ok(conn) = unsafe { asking(inner, Ask::Sound) } {
        // SAFETY: the connection.
        unsafe { sys::ngtcp2_conn_extend_max_offset(conn, n) };
    }
}

/// The next packet to send (`read_pkt_to_send`).
fn write_packet(
    inner: *mut Inner,
    now: u64,
    buf: &mut [u8],
) -> Result<Option<NonZeroUsize>, QuicError> {
    let refused = |rv| quic_error("ngtcp2_conn_writev_stream", rv);
    // Once a packet is being filled from several streams
    // (`NGTCP2_WRITE_STREAM_FLAG_MORE`), no other call may be made on the
    // connection until a write ends it: whether the streams may write is
    // asked once, before, and ngtcp2 refuses a stream that may not.
    // SAFETY: the state's HTTP/3 connection, read before any call.
    let has_h3 = !unsafe { (*inner).h3 }.is_null();
    // SAFETY: the state, no reference into it held.
    let conn = unsafe { asking(inner, Ask::Sound) }.map_err(refused)?;
    // SAFETY: the connection, no packet under way.
    let streams_may_write = has_h3 && unsafe { sys::ngtcp2_conn_get_max_data_left(conn) } > 0;
    loop {
        let mut vecs = [sys::nghttp3_vec {
            base: ptr::null_mut(),
            len: 0,
        }; 16];
        let mut count = 0;
        let mut sid: i64 = -1;
        let mut fin: c_int = 0;
        // SAFETY: the state's HTTP/3 connection, read before any call.
        let h3 = unsafe { (*inner).h3 };
        if streams_may_write {
            // SAFETY: the HTTP/3 connection, out pointers and the pieces.
            let n = unsafe {
                sys::nghttp3_conn_writev_stream(
                    h3,
                    &mut sid,
                    &mut fin,
                    vecs.as_mut_ptr(),
                    vecs.len(),
                )
            };
            count = usize::try_from(n).map_err(|_| {
                h3_error(
                    "nghttp3_conn_writev_stream",
                    c_int::try_from(n).unwrap_or(sys::NGHTTP3_ERR_FATAL),
                )
            })?;
        }
        let mut flags = sys::NGTCP2_WRITE_STREAM_FLAG_MORE;
        if fin != 0 {
            flags |= sys::NGTCP2_WRITE_STREAM_FLAG_FIN;
        }
        let mut ndatalen: sys::ngtcp2_ssize = -1;
        // SAFETY: the state, no reference into it held.
        let conn = unsafe { asking(inner, Ask::Write) }.map_err(refused)?;
        // SAFETY: the connection, the buffer's bytes, and `count` pieces,
        // laid out as ngtcp2's are.
        let n = unsafe {
            sys::ngtcp2_conn_writev_stream_versioned(
                conn,
                ptr::null_mut(),
                sys::NGTCP2_PKT_INFO_VERSION,
                ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut ndatalen,
                flags,
                sid,
                vecs.as_ptr().cast::<sys::ngtcp2_vec>(),
                count,
                now,
            )
        };
        // The contract moved by the write: a failure that does not go on
        // filling the packet ends the connection, and is answered as the
        // failure that ended it.
        let n = if n < 0 {
            let rv = c_int::try_from(n).unwrap_or(sys::NGTCP2_ERR_FATAL);
            // SAFETY: the state, the call returned.
            let rv = unsafe { (*inner).contract.written(rv) };
            rv as sys::ngtcp2_ssize
        } else {
            // SAFETY: as above.
            unsafe { (*inner).contract.written(0) };
            n
        };
        let n = match c_int::try_from(n) {
            Ok(0) => return Ok(None),
            Ok(sys::NGTCP2_ERR_STREAM_DATA_BLOCKED) => {
                // SAFETY: the HTTP/3 connection, which wrote for `sid`.
                unsafe { sys::nghttp3_conn_block_stream(h3, sid) };
                // SAFETY: inside the call, holding nothing of the state.
                unsafe { tell_stream(inner, sid, StreamEvent::Blocked) };
                0
            }
            // A stream gone, or shut for writing: it writes no more.
            Ok(sys::NGTCP2_ERR_STREAM_NOT_FOUND | sys::NGTCP2_ERR_STREAM_SHUT_WR) => {
                // SAFETY: as above.
                unsafe { sys::nghttp3_conn_shutdown_stream_write(h3, sid) };
                0
            }
            Ok(sys::NGTCP2_ERR_WRITE_MORE) => 0,
            Ok(e) if e < 0 => return Err(quic_error("ngtcp2_conn_writev_stream", e)),
            _ => usize::try_from(n).expect("a packet's length"),
        };
        if sid >= 0
            && let Ok(written) = usize::try_from(ndatalen)
        {
            // SAFETY: the HTTP/3 connection, which wrote for `sid`.
            let rv = unsafe { sys::nghttp3_conn_add_write_offset(h3, sid, written) };
            if rv != 0 {
                return Err(h3_error("nghttp3_conn_add_write_offset", rv));
            }
            // The stream's end goes only with the last of its bytes.
            if fin != 0 && written == vecs[..count].iter().map(|v| v.len).sum::<usize>() {
                // SAFETY: inside the call, holding nothing of the state.
                unsafe { tell_stream(inner, sid, StreamEvent::SendEnded) };
            }
        }
        if let Some(n) = NonZeroUsize::new(n) {
            return Ok(Some(n));
        }
    }
}

/// Set what the connection closes with to the HTTP/3 library's failure
/// `code`, if nothing is set (`Curl_cf_ngtcp2_h3_err_set`).
fn set_h3_error(last: &mut sys::ngtcp2_ccerr, code: c_int) {
    if last.error_code == 0 {
        // SAFETY: it takes any code.
        let app = unsafe { sys::nghttp3_err_infer_quic_app_error_code(code) };
        // SAFETY: the error, and no reason.
        unsafe { sys::ngtcp2_ccerr_set_application_error(last, app, ptr::null(), 0) };
    }
}

/// ngtcp2's crypto finds the connection (`get_conn`).
unsafe extern "C" fn get_conn(conn_ref: *mut sys::ngtcp2_crypto_conn_ref) -> *mut sys::ngtcp2_conn {
    // SAFETY: the state's own `conn_ref`, whose user data is the state.
    let inner = inner_of(unsafe { (*conn_ref).user_data });
    // SAFETY: as above.
    unsafe { (*inner).conn }
}

/// The handshake is done: the peer checked inside it, and the caller
/// told (`cb_ngtcp2_handshake_completed`).
unsafe extern "C" fn handshake_completed(
    _conn: *mut sys::ngtcp2_conn,
    user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: lent for the call under way.
    let lent = unsafe { (*inner).lent }.expect("the handshake completes during a call");
    // SAFETY: as above; not inside its own `with_cx`.
    let checked = unsafe { &mut *lent.call }.handshake_done();
    let failed = checked.is_err();
    // SAFETY: the state, no other reference into it held.
    let early = unsafe { (*inner).early.take() };
    // Asked of the TLS library: ngtcp2 knows of a refusal only what its
    // crypto or its caller tells it, and most of its cryptos tell nothing.
    // SAFETY: as for the check.
    let accepted = early.is_some() && unsafe { &mut *lent.call }.early_data_accepted();
    // SAFETY: inside the call, holding nothing of the state.
    let sound = unsafe { asking(inner, Ask::Sound) }.ok();
    // SAFETY: the connection; its peer's parameters, which a completed
    // handshake has; none of a connection that may not be asked.
    let rp = sound.map_or(ptr::null(), |conn| unsafe {
        sys::ngtcp2_conn_get_remote_transport_params(conn)
    });
    // SAFETY: none, or the connection's, alive until its next call.
    let (max_udp_payload, initial_max_data) =
        unsafe { rp.as_ref() }.map_or((0, 0), |rp| (rp.max_udp_payload_size, rp.initial_max_data));
    let event = ConnEvent::HandshakeDone {
        checked,
        max_udp_payload,
        initial_max_data,
        early_data: early.as_ref().map(|_| accepted),
    };
    // SAFETY: inside the call, holding nothing of the state.
    let heard = unsafe { tell(inner, Event::Connection(event)) };
    if failed || heard == Heard::Failed {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if let Some(requests) = early
        && !accepted
    {
        // SAFETY: as above; the handshake ends in ngtcp2's reading of a
        // packet, which has not reached the HTTP/3 library.
        if let Err(failed) = unsafe { send_again(inner, requests) } {
            let event = Event::Connection(ConnEvent::H3Failed(failed));
            // SAFETY: as above.
            unsafe { tell(inner, event) };
            return sys::NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    0
}

/// Stream data arrived: the HTTP/3 library reads it, and the windows open
/// by the framing it took (`cb_recv_stream_data`).
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn recv_stream_data(
    _conn: *mut sys::ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    _offset: u64,
    data: *const u8,
    datalen: usize,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: the state, read and copied.
    let h3 = unsafe { (*inner).h3 };
    if h3.is_null() {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    let fin = c_int::from(flags & sys::NGTCP2_STREAM_DATA_FLAG_FIN != 0);
    // SAFETY: the HTTP/3 connection, and the library's bytes.
    let rc = unsafe { sys::nghttp3_conn_read_stream(h3, stream_id, data, datalen, fin) };
    let Ok(consumed) = u64::try_from(rc) else {
        // The stream's transfer says so, if it has one; the read fails
        // whatever it makes of it.
        // SAFETY: inside the call, holding nothing of the state.
        unsafe { tell_stream(inner, stream_id, StreamEvent::ReadFailed) };
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    };
    if consumed > 0 {
        // SAFETY: inside the call, holding nothing of the state.
        unsafe { extend_stream(inner, stream_id, consumed) };
        // SAFETY: as above.
        unsafe { extend_conn(inner, consumed) };
        // SAFETY: inside the call, holding nothing of the state.
        unsafe { tell_stream(inner, stream_id, StreamEvent::Consumed(consumed)) };
    }
    0
}

/// The peer acknowledged stream data (`cb_acked_stream_data_offset`).
unsafe extern "C" fn acked_stream_data_offset(
    _conn: *mut sys::ngtcp2_conn,
    stream_id: i64,
    _offset: u64,
    datalen: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    // SAFETY: the state, read and copied.
    let h3 = unsafe { (*inner_of(user_data)).h3 };
    // SAFETY: the HTTP/3 connection, which sent it.
    let rv = unsafe { sys::nghttp3_conn_add_ack_offset(h3, stream_id, datalen) };
    if rv != 0 && rv != sys::NGHTTP3_ERR_STREAM_NOT_FOUND {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    0
}

/// The streams the server may open, and the windows of each kind
/// (`quic_settings`): no request stream, as HTTP/3 has the client open
/// them all, and HTTP/3's three of its own (control and QPACK's two),
/// each with a window of its own; the connection's window, and that of
/// each request stream the client opens.
fn streams_allowed(params: &mut sys::ngtcp2_transport_params, max_window: u64, stream_window: u64) {
    params.initial_max_streams_bidi = 0;
    params.initial_max_stream_data_bidi_remote = 0;
    params.initial_max_streams_uni = UNI_STREAMS;
    params.initial_max_stream_data_uni = UNI_STREAM_WINDOW;
    params.initial_max_data = max_window;
    params.initial_max_stream_data_bidi_local = stream_window;
}

/// The one-way streams the server may open at once (`QUIC_UNI_STREAM_MAX`).
const UNI_STREAMS: u64 = 3;
/// Each such stream's window (`QUIC_UNI_STREAM_WIN_SIZE`).
const UNI_STREAM_WINDOW: u64 = 64 * 1024;

/// A stream closed (`cb_stream_close2`). One the server opened one way
/// gives it room for another, its three at once kept.
unsafe extern "C" fn stream_close2(
    conn: *mut sys::ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    rx_app_error_code: u64,
    _tx_app_error_code: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: a number alone.
    let one_way = unsafe { sys::ngtcp2_is_bidi_stream(stream_id) } == 0;
    // SAFETY: the connection calling.
    let theirs_one_way =
        one_way && unsafe { sys::ngtcp2_conn_is_local_stream(conn, stream_id) } == 0;
    if theirs_one_way {
        // SAFETY: the connection calling.
        unsafe { sys::ngtcp2_conn_extend_max_streams_uni(conn, 1) };
    }
    let code = if flags & sys::NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET != 0 {
        rx_app_error_code
    } else {
        sys::NGHTTP3_H3_NO_ERROR
    };
    // SAFETY: the state, read and copied.
    let h3 = unsafe { (*inner).h3 };
    // SAFETY: the HTTP/3 connection.
    let rv = unsafe { sys::nghttp3_conn_close_stream(h3, stream_id, code) };
    {
        // SAFETY: the state, no other reference into it held: the
        // HTTP/3 library has returned.
        let bodies = unsafe { &mut (*inner).bodies };
        if let Some(i) = bodies.iter().position(|b| b.stream == stream_id) {
            bodies.remove(i);
        }
    }
    let event = StreamEvent::QuicClosed {
        error: H3Error(code),
        answer: answer(rv, |rv| h3_error("nghttp3_conn_close_stream", rv)),
    };
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner, stream_id, event) };
    if rv != 0 && rv != sys::NGHTTP3_ERR_STREAM_NOT_FOUND {
        // SAFETY: the state, no other reference into it held.
        set_h3_error(unsafe { &mut (*inner).last_error }, rv);
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    0
}

/// The peer reset a stream (`cb_stream_reset`).
unsafe extern "C" fn stream_reset(
    _conn: *mut sys::ngtcp2_conn,
    stream_id: i64,
    _final_size: u64,
    _app_error_code: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: the state, read and copied.
    let h3 = unsafe { (*inner).h3 };
    // SAFETY: the HTTP/3 connection.
    let rv = unsafe { sys::nghttp3_conn_shutdown_stream_read(h3, stream_id) };
    let answer = answer(rv, |rv| h3_error("nghttp3_conn_shutdown_stream_read", rv));
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner, stream_id, StreamEvent::QuicReset { answer }) };
    if rv != 0 && rv != sys::NGHTTP3_ERR_STREAM_NOT_FOUND {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    0
}

/// The peer asked a stream to stop sending (`cb_stream_stop_sending`).
unsafe extern "C" fn stream_stop_sending(
    _conn: *mut sys::ngtcp2_conn,
    stream_id: i64,
    _app_error_code: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    // SAFETY: the state, read and copied.
    let h3 = unsafe { (*inner_of(user_data)).h3 };
    // SAFETY: the HTTP/3 connection.
    let rv = unsafe { sys::nghttp3_conn_shutdown_stream_read(h3, stream_id) };
    if rv != 0 && rv != sys::NGHTTP3_ERR_STREAM_NOT_FOUND {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    0
}

/// The peer allows more streams (`cb_extend_max_local_streams_bidi`).
unsafe extern "C" fn extend_max_local_streams_bidi(
    _conn: *mut sys::ngtcp2_conn,
    max_streams: u64,
    user_data: *mut c_void,
) -> c_int {
    let event = Event::Connection(ConnEvent::MaxBidiStreams(max_streams));
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell(inner_of(user_data), event) };
    0
}

/// The peer lets a stream send more (`cb_extend_max_stream_data`).
unsafe extern "C" fn extend_max_stream_data(
    _conn: *mut sys::ngtcp2_conn,
    stream_id: i64,
    _max_data: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: the state, read and copied.
    let h3 = unsafe { (*inner).h3 };
    // SAFETY: the HTTP/3 connection.
    let rv = unsafe { sys::nghttp3_conn_unblock_stream(h3, stream_id) };
    if rv != 0 && rv != sys::NGHTTP3_ERR_STREAM_NOT_FOUND {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner, stream_id, StreamEvent::Unblocked) };
    0
}

/// Random bytes, for what is not cryptographic (`cb_rand`): zeroes if
/// the kernel gives none, as C's.
unsafe extern "C" fn rand(dest: *mut u8, destlen: usize, _rand_ctx: *const sys::ngtcp2_rand_ctx) {
    if destlen == 0 {
        return;
    }
    // SAFETY: the library's buffer of `destlen` bytes, not NULL as there
    // are some.
    let out = unsafe { core::slice::from_raw_parts_mut(dest, destlen) };
    if curl_os::random::fill(out).is_err() {
        out.fill(0);
    }
}

/// Write what the library gives of the qlog, whole (`qlog_callback`); a
/// write that fails closes the file, and nothing more is written.
unsafe extern "C" fn qlog_write(
    user_data: *mut c_void,
    _flags: u32,
    data: *const c_void,
    datalen: usize,
) {
    let inner = inner_of(user_data);
    // SAFETY: the state's file alone, which nothing else reaches: no
    // reference into the state covers it, as no other code but
    // `Connection`'s drop, outside any call, touches it.
    let qlog = unsafe { &mut (*inner).qlog };
    let Some(file) = qlog else {
        return;
    };
    // SAFETY: the library's `datalen` bytes, alive for the call.
    let bytes = unsafe { bytes(data.cast(), datalen) };
    if !qlog_record(&*file, bytes) {
        *qlog = None;
    }
}

/// Write all of a qlog record to `out`, a short write followed by the
/// rest and an interrupted one tried again, as C's `qlog_write_all`
/// (upstream 307f08478d): whether it all went; a write that fails or
/// takes nothing is the end.
fn qlog_record(mut out: impl std::io::Write, bytes: &[u8]) -> bool {
    out.write_all(bytes).is_ok()
}

/// A new connection id and its reset token (`cb_get_new_connection_id2`).
unsafe extern "C" fn get_new_connection_id2(
    _conn: *mut sys::ngtcp2_conn,
    cid: *mut sys::ngtcp2_cid,
    token: *mut sys::ngtcp2_stateless_reset_token,
    cidlen: usize,
    _user_data: *mut c_void,
) -> c_int {
    // SAFETY: the library's id to fill, of at most `NGTCP2_MAX_CIDLEN`.
    let cid = unsafe { &mut *cid };
    // SAFETY: the library's token to fill.
    let token = unsafe { &mut *token };
    let Some(data) = cid.data.get_mut(..cidlen) else {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    };
    if curl_os::random::fill(data).is_err() || curl_os::random::fill(&mut token.data).is_err() {
        return sys::NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid.datalen = cidlen;
    0
}

/// Keys arrived: with the 1-RTT ones, HTTP/3 is set up
/// (`cb_recv_rx_key`, `init_ngh3_conn`).
unsafe extern "C" fn recv_rx_key(
    _conn: *mut sys::ngtcp2_conn,
    level: c_int,
    user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: the state, read and copied.
    if level != sys::NGTCP2_ENCRYPTION_LEVEL_1RTT || !unsafe { (*inner).h3 }.is_null() {
        return 0;
    }
    match init_h3(inner) {
        Ok(h3) => {
            // SAFETY: the state, no other reference into it held.
            unsafe { (*inner).h3 = h3 };
            0
        }
        Err(failed) => {
            let event = Event::Connection(ConnEvent::H3Failed(failed));
            // SAFETY: inside the call, holding nothing of the state.
            unsafe { tell(inner, event) };
            sys::NGTCP2_ERR_CALLBACK_FAILURE
        }
    }
}

/// The HTTP/3 connection over `conn`, its control and QPACK streams bound
/// (`init_ngh3_conn`, `Curl_cf_ngtcp2_h3_init_ctrls`); or why not.
fn init_h3(inner: *mut Inner) -> Result<*mut sys::nghttp3_conn, H3Failed> {
    let user_data: *mut c_void = inner.cast();
    let failed = |why, detail| H3Failed {
        why,
        detail,
        out_of_memory: false,
    };
    // SAFETY: the state, no reference into it held.
    let sound = unsafe { asking(inner, Ask::Sound) };
    // SAFETY: the connection; none left of one that may not be asked.
    let left = sound.map_or(0, |conn| unsafe {
        sys::ngtcp2_conn_get_streams_uni_left(conn)
    });
    if left < 3 {
        return Err(failed(
            "QUIC connection lacks 3 uni streams to run HTTP/3",
            None,
        ));
    }
    // SAFETY: all zeroes is a valid value; the library sets its defaults
    // over it.
    let mut settings: sys::nghttp3_settings = unsafe { core::mem::zeroed() };
    // SAFETY: settings of the version named.
    unsafe {
        sys::nghttp3_settings_default_versioned(sys::NGHTTP3_SETTINGS_VERSION, &mut settings)
    };
    let mut h3 = ptr::null_mut();
    // SAFETY: the callbacks and settings, of the versions named, which
    // the library copies; its user data is the QUIC connection's.
    let rc = unsafe {
        sys::nghttp3_conn_client_new_versioned(
            &mut h3,
            sys::NGHTTP3_CALLBACKS_VERSION,
            &H3_CALLBACKS,
            sys::NGHTTP3_SETTINGS_VERSION,
            &settings,
            ptr::null(),
            user_data,
        )
    };
    if rc != 0 {
        return Err(H3Failed {
            why: "error creating nghttp3 connection instance",
            detail: None,
            out_of_memory: true,
        });
    }
    let close = |event| {
        // SAFETY: made above, not yet handed out.
        unsafe { sys::nghttp3_conn_del(h3) };
        Err(event)
    };
    let mut ids = [0i64; 3];
    let whys = [
        "error creating HTTP/3 control stream",
        "error creating HTTP/3 qpack encoding stream",
        "error creating HTTP/3 qpack decoding stream",
    ];
    for (i, why) in whys.into_iter().enumerate() {
        // SAFETY: the state, no reference into it held.
        let rc = match unsafe { asking(inner, Ask::Sound) } {
            Ok(conn) => {
                // SAFETY: the connection, and an out pointer.
                let rc =
                    unsafe { sys::ngtcp2_conn_open_uni_stream(conn, &mut ids[i], ptr::null_mut()) };
                // SAFETY: as above, the call returned.
                unsafe { answered(inner, rc, Ends::Fatal) }
            }
            Err(rc) => rc,
        };
        if rc != 0 {
            return close(failed(why, Some(quic_error("", rc).text)));
        }
        if i == 0 {
            // SAFETY: the HTTP/3 connection.
            let rc = unsafe { sys::nghttp3_conn_bind_control_stream(h3, ids[0]) };
            if rc != 0 {
                // C says it in ngtcp2's words, whatever the code.
                return close(failed(
                    "error binding HTTP/3 control stream",
                    Some(quic_error("", rc).text),
                ));
            }
        }
    }
    // SAFETY: the HTTP/3 connection.
    let rc = unsafe { sys::nghttp3_conn_bind_qpack_streams(h3, ids[1], ids[2]) };
    if rc != 0 {
        return close(failed(
            "error binding HTTP/3 qpack streams",
            Some(quic_error("", rc).text),
        ));
    }
    Ok(h3)
}

/// The peer acknowledged request body (`cb_h3_acked_req_body`).
unsafe extern "C" fn h3_acked_req_body(
    conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    datalen: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let more = {
        // SAFETY: the state, no other reference into it held.
        let bodies = unsafe { &mut (*inner_of(user_data)).bodies };
        let Some(body) = body_of(bodies, stream_id) else {
            return 0;
        };
        body.ack(usize::try_from(datalen).unwrap_or(usize::MAX));
        body.in_flight < body.buffered()
    };
    if more {
        // SAFETY: the HTTP/3 connection.
        let rv = unsafe { sys::nghttp3_conn_resume_stream(conn, stream_id) };
        if rv != 0 && rv != sys::NGHTTP3_ERR_STREAM_NOT_FOUND {
            return sys::NGHTTP3_ERR_CALLBACK_FAILURE;
        }
    }
    0
}

/// A stream closed (`cb_h3_stream_close`).
unsafe extern "C" fn h3_stream_close(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    app_error_code: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let event = StreamEvent::Closed(H3Error(app_error_code));
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner_of(user_data), stream_id, event) };
    0
}

/// Body bytes of a stream (`cb_h3_recv_data`).
unsafe extern "C" fn h3_recv_data(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    data: *const u8,
    datalen: usize,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: the library's bytes, alive for the callback.
    let bytes = unsafe { bytes(data, datalen) };
    // SAFETY: inside the call, holding nothing of the state.
    if unsafe { tell_stream(inner, stream_id, StreamEvent::Data(bytes)) } == Heard::Failed {
        return sys::NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { extend_conn(inner, datalen as u64) };
    0
}

/// The HTTP/3 library took framing it had deferred
/// (`cb_h3_deferred_consume`).
unsafe extern "C" fn h3_deferred_consume(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    consumed: usize,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    let n = consumed as u64;
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { extend_stream(inner, stream_id, n) };
    // SAFETY: as above.
    unsafe { extend_conn(inner, n) };
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner, stream_id, StreamEvent::Consumed(n)) };
    0
}

/// A field of a header block (`cb_h3_recv_header`).
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn h3_recv_header(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    token: i32,
    name: *mut sys::nghttp3_rcbuf,
    value: *mut sys::nghttp3_rcbuf,
    _flags: u8,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    // SAFETY: the library's buffers, alive for the callback.
    let name = unsafe { sys::nghttp3_rcbuf_get_buf(name) };
    // SAFETY: as above.
    let value = unsafe { sys::nghttp3_rcbuf_get_buf(value) };
    // SAFETY: as above: their bytes.
    let name = unsafe { bytes(name.base, name.len) };
    // SAFETY: as above.
    let value = unsafe { bytes(value.base, value.len) };
    let event = StreamEvent::Header {
        name,
        value,
        status: token == sys::NGHTTP3_QPACK_TOKEN__STATUS,
    };
    // SAFETY: inside the call, holding nothing of the state.
    match unsafe { tell_stream(inner_of(user_data), stream_id, event) } {
        Heard::Fine => 0,
        Heard::Failed => sys::NGHTTP3_ERR_CALLBACK_FAILURE,
    }
}

/// A header block ended (`cb_h3_end_headers`).
unsafe extern "C" fn h3_end_headers(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    _fin: c_int,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let event = StreamEvent::HeadersDone;
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner_of(user_data), stream_id, event) };
    0
}

/// The peer asked a stream to stop sending (`cb_h3_stop_sending`).
unsafe extern "C" fn h3_stop_sending(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    app_error_code: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: inside the call, holding nothing of the state.
    let rv = match unsafe { asking(inner, Ask::Sound) } {
        Ok(conn) => {
            // SAFETY: the connection.
            let rv = unsafe {
                sys::ngtcp2_conn_shutdown_stream_read(conn, 0, stream_id, app_error_code)
            };
            // SAFETY: as above, the call returned.
            unsafe { answered(inner, rv, Ends::Fatal) }
        }
        Err(rv) => rv,
    };
    if rv != 0 && rv != sys::NGTCP2_ERR_STREAM_NOT_FOUND {
        return sys::NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    0
}

/// The peer reset a stream's sending (`cb_h3_reset_stream`).
unsafe extern "C" fn h3_reset_stream(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    app_error_code: u64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    // SAFETY: inside the call, holding nothing of the state.
    unsafe {
        reset_sending(inner, stream_id, app_error_code, |answer| {
            StreamEvent::H3Reset { answer }
        })
    }
}

/// The peer ended its sending on a stream (`cb_h3_end_stream`): the
/// request's own, not ended, is reset if the caller says so. ngtcp2
/// before 1.25.0 says the stream closed with the code given here.
unsafe extern "C" fn h3_end_stream(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> c_int {
    let inner = inner_of(user_data);
    let reset = core::cell::Cell::new(false);
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner, stream_id, StreamEvent::PeerEnded { reset: &reset }) };
    if !reset.get() {
        return 0;
    }
    // SAFETY: as above.
    unsafe {
        reset_sending(inner, stream_id, sys::NGHTTP3_H3_NO_ERROR, |answer| {
            StreamEvent::SendReset { answer }
        })
    }
}

/// Reset a stream's sending with `code`, tell the caller of the answer
/// as `event` makes it, and answer the HTTP/3 library.
///
/// # Safety
/// As `tell`'s.
unsafe fn reset_sending(
    inner: *mut Inner,
    stream_id: i64,
    code: u64,
    event: impl FnOnce(Result<(), QuicError>) -> StreamEvent<'static>,
) -> c_int {
    // SAFETY: as the caller says.
    let rv = match unsafe { asking(inner, Ask::Sound) } {
        Ok(conn) => {
            // SAFETY: the connection.
            let rv = unsafe { sys::ngtcp2_conn_shutdown_stream_write(conn, 0, stream_id, code) };
            // SAFETY: as above, the call returned.
            unsafe { answered(inner, rv, Ends::Fatal) }
        }
        Err(rv) => rv,
    };
    let answer = answer(rv, |rv| quic_error("ngtcp2_conn_shutdown_stream_write", rv));
    // SAFETY: as the caller says, holding nothing of the state.
    unsafe { tell_stream(inner, stream_id, event(answer)) };
    if rv != 0 && rv != sys::NGTCP2_ERR_STREAM_NOT_FOUND {
        return sys::NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    0
}

/// The HTTP/3 library reads request body to send
/// (`cb_h3_read_req_body`).
unsafe extern "C" fn h3_read_req_body(
    _conn: *mut sys::nghttp3_conn,
    stream_id: i64,
    vec: *mut sys::nghttp3_vec,
    veccnt: usize,
    pflags: *mut u32,
    user_data: *mut c_void,
    _stream_user_data: *mut c_void,
) -> sys::nghttp3_ssize {
    let inner = inner_of(user_data);
    let (count, n, eof, buffered) = {
        // SAFETY: the state, no other reference into it held.
        let bodies = unsafe { &mut (*inner).bodies };
        let Some(body) = body_of(bodies, stream_id) else {
            return sys::NGHTTP3_ERR_CALLBACK_FAILURE as sys::nghttp3_ssize;
        };
        let vecs: &mut [sys::nghttp3_vec] = if veccnt == 0 {
            &mut []
        } else {
            // SAFETY: the library's `veccnt` pieces to fill, some.
            unsafe { core::slice::from_raw_parts_mut(vec, veccnt) }
        };
        let (count, n) = body.hand(vecs);
        let eof = body.ended && body.in_flight == body.buffered();
        (count, n, eof, body.buffered())
    };
    if eof {
        // SAFETY: the library's flags to set.
        unsafe { *pflags = sys::NGHTTP3_DATA_FLAG_EOF };
    }
    let event = StreamEvent::BodyRead {
        vecs: count,
        n,
        eof,
        buffered,
    };
    // SAFETY: inside the call, holding nothing of the state.
    unsafe { tell_stream(inner, stream_id, event) };
    if !eof && n == 0 {
        return sys::NGHTTP3_ERR_WOULDBLOCK;
    }
    sys::nghttp3_ssize::try_from(count).expect("at most the pieces given")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_macros, clippy::disallowed_methods)]

    use super::*;

    /// The session a connection is made over, watched as it is freed:
    /// what its library and the connection's state say then.
    #[cfg(crypto = "ossl")]
    struct Watched {
        tls: Box<dyn curl_core::tls::QuicTls>,
        /// The connection's state, known once it is made.
        state: std::sync::Arc<std::sync::atomic::AtomicPtr<Inner>>,
        seen: std::sync::Arc<Seen>,
    }

    /// What a watched session's freeing saw.
    #[cfg(crypto = "ossl")]
    #[derive(Default)]
    struct Seen {
        freed: std::sync::atomic::AtomicBool,
        /// Its library still led to the connection.
        leads: std::sync::atomic::AtomicBool,
        /// The connection was still there.
        there: std::sync::atomic::AtomicBool,
    }

    #[cfg(crypto = "ossl")]
    impl curl_core::tls::QuicTls for Watched {
        fn native(&self) -> TlsNative<'_> {
            self.tls.native()
        }

        fn lend(&mut self) -> curl_core::tls::LentQuicTls<'_> {
            self.tls.lend()
        }

        fn early_data(&self) -> Option<&curl_core::tls::TlsTicket> {
            self.tls.early_data()
        }

        fn early_data_decided(&mut self, cx: &mut TlsCx<'_>, early: bool) -> Result<(), ErrorKind> {
            self.tls.early_data_decided(cx, early)
        }

        fn before_recv(&mut self, cx: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
            self.tls.before_recv(cx)
        }

        fn drive(
            &mut self,
            cx: &mut TlsCx<'_>,
            params: &mut dyn FnMut() -> Option<Vec<u8>>,
            call: &mut dyn FnMut(&mut dyn DriveCall),
        ) {
            self.tls.drive(cx, params, call)
        }
    }

    #[cfg(crypto = "ossl")]
    impl Drop for Watched {
        fn drop(&mut self) {
            let ssl = self.tls.lend().native().session().unwrap().as_ptr();
            // SAFETY: the session's live SSL; slot 0 is its application
            // data, which is only read.
            let leads = !unsafe { openssl_sys::SSL_get_ex_data(ssl.cast(), 0) }.is_null();
            let state = self.state.load(std::sync::atomic::Ordering::SeqCst);
            // SAFETY: the connection's state, freed after its session.
            let there = !unsafe { (*state).conn }.is_null();
            use std::sync::atomic::Ordering::SeqCst;
            self.seen.leads.store(leads, SeqCst);
            self.seen.there.store(there, SeqCst);
            self.seen.freed.store(true, SeqCst);
        }
    }

    /// A connection is freed before its session, and the session no
    /// longer leads to it as it is freed: no library holds a pointer to
    /// something freed, where C frees the session first and leaves the
    /// connection's native handle dangling as the connection is freed.
    #[cfg(crypto = "ossl")]
    #[test]
    fn a_session_is_freed_after_its_connection_and_leads_to_none() {
        use curl_core::options::{ColdGroup as _, TlsOptions};
        use curl_core::tls::{
            CaDefaults, Notes, TlsBackend, TlsIdentity, TlsOrigin, TlsPeer, TlsPeerKind,
        };

        let identity = curl_alloc::TryArc::try_new(TlsIdentity::for_tests(
            true,
            true,
            TlsOptions::NONE,
            CaDefaults::NONE,
            TlsOrigin::First,
        ))
        .unwrap();
        let peer = TlsPeer {
            name: b"localhost",
            port: 443,
            kind: TlsPeerKind::Name,
            early_data: false,
            ech_configs: None,
        };
        let seen = std::sync::Arc::new(Seen::default());
        let mut notes = Notes::default();
        TlsCx::testing(&identity, b"localhost", &mut notes, |shared, cx| {
            let tls = curl_openssl::OPENSSL
                .quic_session(
                    &identity,
                    &peer,
                    shared,
                    &|ctx| NGTCP2.setup_tls_context(ctx),
                    cx,
                )
                .unwrap();
            let state = std::sync::Arc::new(std::sync::atomic::AtomicPtr::new(ptr::null_mut()));
            let watched = QuicSession::new(Box::new(Watched {
                tls,
                state: state.clone(),
                seen: seen.clone(),
            }));
            let at = "127.0.0.1:443".parse().unwrap();
            let setup = ClientSetup {
                local: "127.0.0.1:40000".parse().unwrap(),
                remote: at,
                now: curl_core::time::SystemClock::new().now(),
                handshake_timeout: core::time::Duration::from_secs(10),
                max_window: 1024 * 1024,
                stream_window: 32 * 1024,
                qlog: None,
            };
            let conn = Connection::client(&setup, watched).unwrap();
            state.store(conn.inner.ptr(), std::sync::atomic::Ordering::SeqCst);
            // While it lives, the session leads to the connection.
            // SAFETY: the connection's live SSL; slot 0 is only read.
            assert!(!unsafe { openssl_sys::SSL_get_ex_data(conn.ssl.cast(), 0) }.is_null());
            drop(conn);
        });
        use std::sync::atomic::Ordering::SeqCst;
        assert!(seen.freed.load(SeqCst));
        assert!(
            !seen.leads.load(SeqCst),
            "the session still led to its connection"
        );
        assert!(
            !seen.there.load(SeqCst),
            "the connection outlived its session"
        );
    }

    /// A file that answers each write as its script says: interrupted,
    /// taking at most so many bytes, or failing; then taking all.
    struct Scripted {
        got: Vec<u8>,
        script: Vec<Option<std::io::Result<usize>>>,
    }

    impl std::io::Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let step = if self.script.is_empty() {
                None
            } else {
                self.script.remove(0)
            };
            let n = match step {
                None => buf.len(),
                Some(Ok(most)) => most.min(buf.len()),
                Some(Err(e)) => return Err(e),
            };
            self.got.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A qlog record goes whole: an interrupted write is tried again and
    /// a short one followed by the rest; a write that fails, or takes
    /// nothing, ends the qlog (`qlog_write_all`).
    #[test]
    fn a_qlog_record_is_written_whole() {
        use std::io::{Error, ErrorKind};
        let interrupted = || Some(Err(Error::from(ErrorKind::Interrupted)));
        let mut out = Scripted {
            got: Vec::new(),
            script: vec![interrupted(), Some(Ok(1)), interrupted(), Some(Ok(2))],
        };
        assert!(qlog_record(&mut out, b"record"));
        assert_eq!(out.got, b"record");
        for failing in [Some(Ok(0)), Some(Err(Error::from(ErrorKind::WouldBlock)))] {
            let mut out = Scripted {
                got: Vec::new(),
                script: vec![Some(Ok(2)), failing],
            };
            assert!(!qlog_record(&mut out, b"record"));
            assert_eq!(out.got, b"re");
        }
    }

    fn body() -> Body {
        Body {
            stream: 0,
            chunks: Vec::new(),
            acked: 0,
            in_flight: 0,
            ended: false,
            cancelled: false,
        }
    }

    fn empty() -> [sys::nghttp3_vec; 4] {
        [sys::nghttp3_vec {
            base: ptr::null_mut(),
            len: 0,
        }; 4]
    }

    /// What may be asked of the connection moves as C's shim moves it
    /// (`ntp2_allow_*`, `ntp2_check_*`, `Curl_ngtcp2_conn_writev_stream`,
    /// `Curl_ngtcp2_conn_write_connection_close`): a packet being filled
    /// takes only its writes; anything else asked then ends the
    /// connection; an ended one is asked only why, and every refused or
    /// later failing call answers its first failure.
    #[test]
    fn the_contract_refuses_what_ngtcp2_forbids() {
        use Contract::{Ending, Filling, Sound};
        let invalid = sys::NGTCP2_ERR_INVALID_STATE;
        let fatal = sys::NGTCP2_ERR_FATAL - 1;
        let later = sys::NGTCP2_ERR_FATAL - 2;
        let argument = -201;
        for (from, ask, allowed, to) in [
            (Sound, Ask::Sound, true, Sound),
            (Sound, Ask::WhyEnded, true, Sound),
            (Sound, Ask::Write, true, Sound),
            (Filling, Ask::Write, true, Filling),
            (Filling, Ask::Sound, false, Ending(invalid)),
            (Filling, Ask::WhyEnded, false, Ending(invalid)),
            (Ending(fatal), Ask::Sound, false, Ending(fatal)),
            (Ending(fatal), Ask::Write, false, Ending(fatal)),
            (Ending(fatal), Ask::WhyEnded, true, Ending(fatal)),
        ] {
            let mut c = from;
            assert_eq!(c.allows(ask), allowed, "{from:?} {ask:?}");
            assert_eq!(c, to, "{from:?} {ask:?}");
        }
        assert_eq!(
            (Ending(fatal).refused(), Filling.refused()),
            (fatal, invalid)
        );
        for (from, rv, ends, answer, to) in [
            (Sound, 0, Ends::Fatal, 0, Sound),
            (Sound, argument, Ends::Fatal, argument, Sound),
            (Sound, fatal, Ends::Fatal, fatal, Ending(fatal)),
            (Sound, argument, Ends::Any, argument, Ending(argument)),
            (Sound, 0, Ends::Any, 0, Sound),
            (Ending(fatal), later, Ends::Fatal, fatal, Ending(fatal)),
        ] {
            let mut c = from;
            assert_eq!(c.answered(rv, ends), answer, "{from:?} {rv} {ends:?}");
            assert_eq!(c, to, "{from:?} {rv} {ends:?}");
        }
        for (from, rv, answer, to) in [
            (
                Sound,
                sys::NGTCP2_ERR_WRITE_MORE,
                sys::NGTCP2_ERR_WRITE_MORE,
                Filling,
            ),
            (
                Sound,
                sys::NGTCP2_ERR_STREAM_DATA_BLOCKED,
                sys::NGTCP2_ERR_STREAM_DATA_BLOCKED,
                Filling,
            ),
            (
                Filling,
                sys::NGTCP2_ERR_STREAM_NOT_FOUND,
                sys::NGTCP2_ERR_STREAM_NOT_FOUND,
                Filling,
            ),
            (
                Filling,
                sys::NGTCP2_ERR_STREAM_SHUT_WR,
                sys::NGTCP2_ERR_STREAM_SHUT_WR,
                Filling,
            ),
            (Filling, 0, 0, Sound),
            (Filling, 1200, 1200, Sound),
            (Sound, argument, argument, Ending(argument)),
            (Filling, fatal, fatal, Ending(fatal)),
        ] {
            let mut c = from;
            assert_eq!(c.written(rv), answer, "{from:?} {rv}");
            assert_eq!(c, to, "{from:?} {rv}");
        }
        for (from, rv, to) in [
            (Sound, 40, Ending(invalid)),
            (Sound, argument, Ending(argument)),
            (Filling, 40, Ending(invalid)),
            (Ending(fatal), argument, Ending(fatal)),
        ] {
            let mut c = from;
            c.closed(rv);
            assert_eq!(c, to, "{from:?} {rv}");
        }
    }

    /// The server may open no request stream and three one-way streams,
    /// each with its own window; the client's request streams and the
    /// connection have the windows asked for (`quic_settings`).
    #[test]
    fn the_server_may_open_http_3_s_three_streams_alone() {
        // SAFETY: all zeroes, then the library's defaults for its version.
        let mut params: sys::ngtcp2_transport_params = unsafe { core::mem::zeroed() };
        // SAFETY: parameters of the version named.
        unsafe {
            sys::ngtcp2_transport_params_default_versioned(
                sys::NGTCP2_TRANSPORT_PARAMS_VERSION,
                &mut params,
            )
        };
        streams_allowed(&mut params, 1000, 100);
        assert_eq!(
            (
                params.initial_max_streams_bidi,
                params.initial_max_stream_data_bidi_remote
            ),
            (0, 0)
        );
        assert_eq!(
            (
                params.initial_max_streams_uni,
                params.initial_max_stream_data_uni
            ),
            (3, 64 * 1024)
        );
        assert_eq!(
            (
                params.initial_max_data,
                params.initial_max_stream_data_bidi_local
            ),
            (1000, 100)
        );
    }

    /// A close's kind is said as ngtcp2 numbers it, as C's traces print
    /// it, for each of its types; and its code is kept as it is.
    #[test]
    fn a_close_kind_is_said_as_ngtcp2_numbers_it() {
        for kind in 0..=5 {
            let cerr = sys::ngtcp2_ccerr {
                r#type: kind,
                error_code: 0x128,
                frame_type: 0,
                reason: ptr::null(),
                reasonlen: 0,
            };
            let closed = close_error(&cerr);
            assert_eq!(closed.kind.to_string(), kind.to_string());
            assert_eq!(closed.code, 0x128);
        }
    }

    /// A body holds ten chunks at most, as C's buffer does; what is
    /// handed is what was not, piece by chunk, and what was handed stays
    /// where it was as more is written.
    #[test]
    fn a_body_hands_what_it_holds_once_and_keeps_it_in_place() {
        let mut b = body();
        let big = vec![7u8; BODY_HELD + 10];
        assert_eq!(b.write(&big[..CHUNK + 5]).unwrap(), CHUNK + 5);
        let mut vecs = empty();
        assert_eq!(b.hand(&mut vecs), (2, CHUNK + 5));
        let (first, second) = (vecs[0].base, vecs[1].base);
        assert_eq!((vecs[0].len, vecs[1].len), (CHUNK, 5));
        assert_eq!(b.hand(&mut empty()), (0, 0));
        // More fills the second chunk's room first, and moves nothing:
        // what the library was handed still reads.
        assert_eq!(b.write(&big[..BODY_HELD]).unwrap(), BODY_HELD - CHUNK - 5);
        // SAFETY: handed pieces, which the body keeps until acknowledged.
        let last = unsafe { second.add(4) };
        // SAFETY: as above.
        assert_eq!(unsafe { *first }, 7);
        // SAFETY: as above.
        assert_eq!(unsafe { *last }, 7);
        let mut vecs = empty();
        let (n, total) = b.hand(&mut vecs);
        assert_eq!((n, total), (4, 4 * CHUNK - 5));
        assert_eq!(vecs[0].len, CHUNK - 5);
        assert_eq!(b.buffered(), BODY_HELD);
        assert_eq!(b.in_flight, 5 * CHUNK);
    }

    /// The peer's acknowledgement frees whole chunks alone, and never more
    /// than was handed.
    #[test]
    fn an_acknowledged_chunk_goes_and_room_comes_back() {
        let mut b = body();
        let big = vec![1u8; BODY_HELD];
        assert_eq!(b.write(&big).unwrap(), BODY_HELD);
        assert_eq!(b.write(b"x").unwrap(), 0);
        let mut vecs = empty();
        b.hand(&mut vecs);
        b.ack(CHUNK - 1);
        assert_eq!(b.chunks.len(), 10);
        assert_eq!(b.write(b"x").unwrap(), 0);
        b.ack(1);
        assert_eq!(b.chunks.len(), 9);
        assert_eq!(b.buffered(), BODY_HELD - CHUNK);
        assert_eq!(b.write(b"xy").unwrap(), 2);
        // An acknowledgement past what was handed takes only that.
        b.ack(usize::MAX);
        assert_eq!(b.in_flight, 0);
        assert_eq!(b.buffered(), BODY_HELD - CHUNK + 2 - 3 * CHUNK);
    }

    /// What the HTTP/3 connection `h3` has to send on its control stream.
    fn control_bytes(h3: *mut sys::nghttp3_conn, control: i64) -> Vec<u8> {
        let mut got = Vec::new();
        loop {
            let (mut sid, mut fin, mut vecs) = (-1, 0, empty());
            // SAFETY: the connection, out pointers and the pieces.
            let n = unsafe {
                sys::nghttp3_conn_writev_stream(
                    h3,
                    &mut sid,
                    &mut fin,
                    vecs.as_mut_ptr(),
                    vecs.len(),
                )
            };
            let n = usize::try_from(n).unwrap();
            if sid < 0 {
                return got;
            }
            let mut len = 0;
            for v in &vecs[..n] {
                len += v.len;
                if sid == control {
                    // SAFETY: a piece the library holds until it is
                    // acknowledged.
                    got.extend_from_slice(unsafe { core::slice::from_raw_parts(v.base, v.len) });
                }
            }
            // SAFETY: the connection, and what it just handed.
            let rc = unsafe { sys::nghttp3_conn_add_write_offset(h3, sid, len) };
            assert_eq!(rc, 0);
        }
    }

    /// A request sent again after its early data was refused has the
    /// priority told of it since told again, in a PRIORITY_UPDATE naming
    /// its stream (RFC 9218, section 7.2); one never told of has none.
    #[test]
    fn a_priority_changed_is_told_again_with_its_request() {
        const PRIORITY_UPDATE: [u8; 4] = [0x80, 0x0f, 0x07, 0x00];
        let sent = |priority: Option<&str>| {
            // SAFETY: all zeroes is a valid value, the defaults set over it.
            let mut settings: sys::nghttp3_settings = unsafe { core::mem::zeroed() };
            let mut h3 = ptr::null_mut();
            // SAFETY: settings of the version named.
            unsafe {
                sys::nghttp3_settings_default_versioned(
                    sys::NGHTTP3_SETTINGS_VERSION,
                    &mut settings,
                )
            };
            // SAFETY: settings and callbacks, copied, and an out pointer;
            // no callback a write calls reads the user data.
            let rc = unsafe {
                sys::nghttp3_conn_client_new_versioned(
                    &mut h3,
                    sys::NGHTTP3_CALLBACKS_VERSION,
                    &H3_CALLBACKS,
                    sys::NGHTTP3_SETTINGS_VERSION,
                    &settings,
                    ptr::null(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(rc, 0);
            // The three streams a client opens.
            // SAFETY: the connection.
            let rc = unsafe { sys::nghttp3_conn_bind_control_stream(h3, 2) };
            assert_eq!(rc, 0);
            // SAFETY: the connection.
            let rc = unsafe { sys::nghttp3_conn_bind_qpack_streams(h3, 6, 10) };
            assert_eq!(rc, 0);
            let fields: [(&[u8], &[u8]); 4] = [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", b"/"),
            ];
            let mut request = EarlyRequest::of(&fields, false).unwrap();
            request.stream = 4;
            request.live = true;
            request.priority = priority.map(str::to_owned);
            let nva = nva_of(request.fields()).unwrap();
            assert!(submit_again(h3, &request, &nva));
            let got = control_bytes(h3, 2);
            // SAFETY: the connection, freed once.
            unsafe { sys::nghttp3_conn_del(h3) };
            got
        };
        let told = [&PRIORITY_UPDATE[..], &[6, 4], b"u=1,i"].concat();
        let got = sent(Some("u=1,i"));
        assert!(got.ends_with(&told), "{got:x?}");
        let none = sent(None);
        assert!(!none.is_empty(), "its SETTINGS went");
        assert!(!none.windows(4).any(|w| w == PRIORITY_UPDATE), "{none:x?}");
    }
}
