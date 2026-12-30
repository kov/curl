//! The BIO OpenSSL reads and writes a connection through, and its trace
//! of the records (`lib/vtls/openssl.c`'s `ossl_bio_cf_*` and
//! `ossl_trace`): each read and write goes to the layers below the TLS
//! layer, through the `TlsIo` of the one call into the library under
//! way.
//!
//! For the length of each call into the library that may read or write
//! (`call`), the data of the BIO, and the SSL's under an index of this
//! module's own (`slot_index`), point at a `Slot` on the caller's stack: the
//! call's `TlsIo`, the session's flags the callbacks keep, what the last
//! read or write below came to, and the trust store to set up before the
//! peer's first bytes. The pointer is set before the call and cleared
//! after it, the callbacks run only inside that call, on its thread, and
//! nothing else holds the slot while they do.

#![allow(unsafe_code)]

use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use core::ptr::{self, NonNull};

use curl_core::conn::io::{Recv, Sent};
use curl_core::error::ErrorKind;
use curl_core::tls::{KeyLog, OwnIndex, PeerUntil, TlsCx, TlsIo, TlsWay};
use openssl_sys::{BIO, BIO_METHOD, SSL, SSL_SESSION};
// The method's setters, under openssl-sys's names for OpenSSL's, and the
// forks' own from their headers.
#[cfg(boringssl_like)]
use openssl_sys::{
    BIO_meth_set_create, BIO_meth_set_ctrl, BIO_meth_set_destroy, BIO_meth_set_read,
    BIO_meth_set_write,
};
#[cfg(not(boringssl_like))]
use openssl_sys::{
    BIO_meth_set_create__fixed_rust as BIO_meth_set_create,
    BIO_meth_set_ctrl__fixed_rust as BIO_meth_set_ctrl,
    BIO_meth_set_destroy__fixed_rust as BIO_meth_set_destroy,
    BIO_meth_set_read__fixed_rust as BIO_meth_set_read,
    BIO_meth_set_write__fixed_rust as BIO_meth_set_write,
};

use crate::ffi;
use crate::text;

/// What a session's BIO notes across calls (`ssl_connect_data`'s bits).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Flags {
    /// Bytes were given to the library since its last read gave out
    /// nothing (`input_pending`): a read may give some now.
    pub(crate) input_pending: bool,
    /// The connection below ended (`peer_closed`).
    pub(crate) peer_closed: bool,
    /// Until when the peer of the session offered to resume is trusted.
    pub(crate) offered_until: PeerUntil,
    /// The handshake is done as the connection counts it, the protocol
    /// ALPN chose recorded (`connssl->negotiated.alpn`): a session the
    /// library gives before then, inside the handshake as TLS 1.2's, is
    /// kept with none, as C keeps it.
    pub(crate) handshake_done: bool,
    /// The TLS 1.2 secret is logged, which LibreSSL's build logs once
    /// (`keylog_done`).
    #[cfg(libressl)]
    pub(crate) keylog_done: bool,
}

/// What the last read or write below came to (`io_result`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Below {
    Ok,
    /// It would have blocked (`CURLE_AGAIN`).
    Again,
    /// The socket failed, with this error number (0 if it had none).
    Failed(i32),
    /// The trust store could not be set up.
    Store(ErrorKind),
}

/// Sets the trust store up, at the first read, with the call's `TlsCx`.
pub(crate) type StoreSetup<'s> = &'s mut dyn FnMut(&mut TlsCx<'_>) -> Result<(), ErrorKind>;

/// What the callbacks of one call into the library reach of the
/// transfer: over a stream, its `TlsIo`, which the BIO reads and writes
/// through; for QUIC, whose library carries the records and never
/// reaches the BIO, the transfer alone.
pub(crate) enum Reach<'s, 'a> {
    Stream(&'s mut TlsIo<'a>),
    Quic(&'s mut TlsCx<'a>),
}

impl<'a> Reach<'_, 'a> {
    pub(crate) fn cx(&mut self) -> &mut TlsCx<'a> {
        match self {
            Reach::Stream(io) => io,
            Reach::Quic(cx) => cx,
        }
    }

    /// The stream the BIO reads and writes through: a QUIC session's
    /// SSL hands its records to the QUIC library, never to its BIO.
    fn stream(&mut self) -> &mut TlsIo<'a> {
        match self {
            Reach::Stream(io) => io,
            Reach::Quic(_) => unreachable!("a QUIC session's BIO carries no records"),
        }
    }
}

/// What the callbacks of the BIO and of the context reach during one call
/// into the library.
pub(crate) struct Slot<'s, 'a> {
    pub(crate) io: Reach<'s, 'a>,
    pub(crate) flags: &'s mut Flags,
    pub(crate) below: Below,
    /// Sets the trust store up, unless it is.
    pub(crate) store: StoreSetup<'s>,
    /// Where the secrets the library tells of are logged, if anywhere;
    /// LibreSSL tells of none (no keylog callback).
    #[cfg(not(libressl))]
    pub(crate) keylog: Option<&'s KeyLog>,
    /// A QUIC session's: the transport parameters a session the peer
    /// gives is kept with, encoded, if the QUIC library has them.
    pub(crate) quic_params: Option<&'s mut dyn FnMut() -> Option<Vec<u8>>>,
}

/// The BIO method (`ossl_bio_cf_method_create`), one per session, as C
/// makes one per connection.
pub(crate) struct Method(NonNull<BIO_METHOD>);

// SAFETY: the method is a table of function pointers the library only
// reads once made; it is freed once, by its owner.
unsafe impl Send for Method {}

impl Method {
    /// A method of this module's callbacks, or none if the library
    /// could not make one (out of memory).
    pub(crate) fn new() -> Option<Method> {
        // SAFETY: a type of the library's own and a name it keeps a
        // pointer to: a static C string.
        let m = unsafe { openssl_sys::BIO_meth_new(ffi::BIO_TYPE_MEM, c"OpenSSL CF BIO".as_ptr()) };
        let m = Method(NonNull::new(m)?);
        let p = m.0.as_ptr();
        // SAFETY: `p` is a method just made, and each callback has
        // the signature the library calls it with.
        unsafe { BIO_meth_set_write(p, Some(out_write)) };
        // SAFETY: as above.
        unsafe { BIO_meth_set_read(p, Some(in_read)) };
        // SAFETY: as above.
        unsafe { BIO_meth_set_ctrl(p, Some(ctrl)) };
        // SAFETY: as above.
        unsafe { BIO_meth_set_create(p, Some(create)) };
        // SAFETY: as above.
        unsafe { BIO_meth_set_destroy(p, Some(destroy)) };
        Some(m)
    }

    /// A BIO of this method, or none if the library could not make one.
    /// The caller hands it to an `SSL`, which then owns it.
    pub(crate) fn bio(&self) -> Option<NonNull<BIO>> {
        // SAFETY: the method is alive as long as `self`; the BIO made
        // with it is only used while its SSL is, which the session drops
        // before the method.
        NonNull::new(unsafe { openssl_sys::BIO_new(self.0.as_ptr()) })
    }
}

impl Drop for Method {
    fn drop(&mut self) {
        // SAFETY: made by `BIO_meth_new`, freed once, after every BIO
        // made with it (the session frees its SSL first).
        unsafe { openssl_sys::BIO_meth_free(self.0.as_ptr()) };
    }
}

/// The index an SSL keeps the slot of the call under way on it under,
/// which nothing else uses; none if the library has none to give now. The
/// callbacks of a context are called for every SSL made from it, one an
/// application makes of the context it was lent among them, which has
/// nothing there whatever its BIO is.
fn slot_index() -> Option<c_int> {
    static INDEX: OwnIndex = OwnIndex::new();
    INDEX.get(ffi::ssl_ex_new_index)
}

/// Keep `slot`, or null, with `ssl`; whether there was memory for it,
/// which there is once it has kept one.
fn keep_slot(ssl: NonNull<SSL>, slot: *mut c_void) -> bool {
    let Some(index) = slot_index() else {
        return false;
    };
    // SAFETY: the session's SSL, and an index of this module's own.
    unsafe { ffi::SSL_set_ex_data(ssl.as_ptr(), index, slot) == 1 }
}

/// Make room in `ssl` for the slot of each `call` on it; false if there
/// is no memory for it.
pub(crate) fn make_room(ssl: NonNull<SSL>) -> bool {
    keep_slot(ssl, ptr::null_mut())
}

/// Run `op`, a call into the library on `ssl`, with `slot` as what the
/// callbacks of its BIO and of its context reach: set before, cleared
/// after.
///
/// `ssl` must have room for it (`make_room`), and over a stream its read
/// BIO be one of a `Method`'s, its data unset outside `call`; `op` must
/// not reach `slot` itself.
pub(crate) fn call<R>(
    ssl: NonNull<SSL>,
    slot: &mut Slot<'_, '_>,
    op: impl FnOnce(*mut SSL) -> R,
) -> R {
    call_lent(ssl, slot, |_| op(ssl.as_ptr()))
}

/// As `call`, with `op` given the slot, for what it runs to reach the
/// transfer directly (`LentSlot::with_cx`), as the BIO's callbacks reach
/// it: through the one pointer to it both are given.
pub(crate) fn call_lent<R>(
    ssl: NonNull<SSL>,
    slot: &mut Slot<'_, '_>,
    op: impl FnOnce(LentSlot) -> R,
) -> R {
    // A QUIC session's BIO is what its library made it, and carries
    // nothing.
    let bio = match slot.io {
        Reach::Stream(_) => {
            // SAFETY: the session's SSL, alive while the session is; its
            // read BIO is its write BIO, one of a `Method`'s.
            let bio = unsafe { openssl_sys::SSL_get_rbio(ssl.as_ptr()) };
            Some(NonNull::new(bio).expect("a session's SSL has its BIO"))
        }
        Reach::Quic(_) => None,
    };
    let p = NonNull::from(slot);
    // The slot outlives the call; the callbacks read it only during `op`,
    // and nothing else uses it until `op` returns.
    assert!(keep_slot(ssl, p.as_ptr().cast()), "room was made for it");
    if let Some(bio) = bio {
        // SAFETY: the session's BIO, and the slot as above.
        unsafe { openssl_sys::BIO_set_data(bio.as_ptr(), p.as_ptr().cast()) };
    }
    let r = op(LentSlot(p.cast()));
    if let Some(bio) = bio {
        // SAFETY: as above; no callback runs after `op` returns.
        unsafe { openssl_sys::BIO_set_data(bio.as_ptr(), ptr::null_mut()) };
    }
    assert!(keep_slot(ssl, ptr::null_mut()), "room was made for it");
    r
}

/// The slot of a call under way, as `call_lent` lends it to its `op`:
/// reached without asking the library for what the SSL keeps, which a
/// QUIC library's callbacks would ask for each event of each packet.
#[derive(Clone, Copy)]
pub(crate) struct LentSlot(NonNull<Slot<'static, 'static>>);

impl LentSlot {
    /// Run `f` with the transfer the call reaches.
    ///
    /// # Safety
    /// Only during the `call_lent` that lent it, on its thread, and not
    /// from inside one of this module's callbacks: the slot is then live
    /// and unused.
    pub(crate) unsafe fn with_cx<R>(self, f: impl FnOnce(&mut TlsCx<'_>) -> R) -> R {
        // SAFETY: as the caller says: the slot `call_lent` set, used by
        // `f` alone until it returns; its lifetimes, erased as it was
        // lent, are longer than `f`'s use, which stores nothing of it.
        let slot = unsafe { &mut *self.0.as_ptr().cast::<Slot<'_, '_>>() };
        f(slot.io.cx())
    }
}

/// The slot of the call under way, from its BIO's data.
///
/// # Safety
/// Only from a callback of the library during `call`: the data is then a
/// live `Slot` no one else is using.
unsafe fn slot_of<'r>(bio: *mut BIO) -> Option<&'r mut Slot<'r, 'r>> {
    // SAFETY: `bio` is the BIO the library calls back for.
    let data = unsafe { openssl_sys::BIO_get_data(bio) };
    // SAFETY: as the caller says: a `Slot` that `call` set, used by this
    // callback alone until it returns; the lifetimes are the callback's,
    // shorter than the slot's, and nothing is stored in it.
    unsafe { data.cast::<Slot<'r, 'r>>().as_mut() }
}

/// The slot of the call under way on `ssl`; none for an SSL that is not a
/// session's.
///
/// # Safety
/// As `slot_of`: only from a callback of the library on `ssl`.
unsafe fn slot_of_ssl<'r>(ssl: *const SSL) -> Option<&'r mut Slot<'r, 'r>> {
    // SAFETY: the SSL the library calls back for, read.
    let slot = unsafe { ffi::SSL_get_ex_data(ssl, slot_index()?) };
    // SAFETY: as `slot_of`: a `Slot` that `call` kept there, or null.
    unsafe { slot.cast::<Slot<'r, 'r>>().as_mut() }
}

/// Run `f` with the transfer the call under way on `ssl` reaches.
///
/// # Safety
/// Only during `call` on `ssl`, on its thread, and not from inside one of
/// this module's callbacks: the slot is then live and unused.
pub(crate) unsafe fn with_cx<R>(ssl: NonNull<SSL>, f: impl FnOnce(&mut TlsCx<'_>) -> R) -> R {
    // SAFETY: as the caller says.
    let slot = unsafe { slot_of_ssl(ssl.as_ptr()) }.expect("called during a call into the library");
    f(slot.io.cx())
}

/// The library tells of a secret, a line of the key log's
/// (`ossl_keylog_callback`).
#[cfg(not(libressl))]
pub(crate) unsafe extern "C" fn keylog_line(ssl: *const SSL, line: *const c_char) {
    if line.is_null() {
        return;
    }
    // SAFETY: the library calls back during a call on `ssl`.
    let Some(slot) = (unsafe { slot_of_ssl(ssl) }) else {
        return;
    };
    if let Some(log) = slot.keylog {
        // SAFETY: the library hands a C string, alive for the callback.
        log.write_line(unsafe { CStr::from_ptr(line) }.to_bytes());
    }
}

/// Log the TLS 1.2 master secret of `ssl`'s session, once it has one,
/// as C's build logs it where the library calls back with no secrets
/// (`ossl_log_tls12_secret`, LibreSSL's); the library's errors meanwhile
/// left as they were. Whether the session had one, which C then logs no
/// more.
#[cfg(libressl)]
pub(crate) fn log_tls12_secret(ssl: NonNull<SSL>, log: &KeyLog) -> bool {
    /// `SSL3_RANDOM_SIZE` and `SSL_MAX_MASTER_KEY_LENGTH`.
    const RANDOM: usize = 32;
    const MASTER_KEY: usize = 48;
    // SAFETY: the thread's error queue, marked to be restored below.
    unsafe { ffi::ERR_set_mark() };
    // SAFETY: the session's SSL; its session, if any, alive while it is.
    let session = unsafe { openssl_sys::SSL_get_session(ssl.as_ptr()) };
    let mut random = [0u8; RANDOM];
    let mut key = [0u8; MASTER_KEY];
    let mut len = 0;
    if !session.is_null() {
        // SAFETY: the SSL, and a buffer of the length given.
        unsafe { ffi::SSL_get_client_random(ssl.as_ptr(), random.as_mut_ptr(), RANDOM) };
        // SAFETY: the SSL's session, and a buffer of the length given.
        len = unsafe { ffi::SSL_SESSION_get_master_key(session, key.as_mut_ptr(), MASTER_KEY) };
    }
    // SAFETY: the queue, back as it was at the mark.
    unsafe { ffi::ERR_pop_to_mark() };
    // None yet, or a TLS 1.3 session's, which has none.
    if len == 0 {
        return false;
    }
    log.write_secret(b"CLIENT_RANDOM", &random, &key[..len.min(MASTER_KEY)]);
    true
}

/// The peer gave a session to resume (`ossl_new_session_cb`): kept in the
/// transfer's cache as the library's DER of it, once the peer is checked,
/// which TLS 1.2's comes before. The library keeps its
/// own (0: not taken).
pub(crate) unsafe extern "C" fn new_session(ssl: *mut SSL, session: *mut SSL_SESSION) -> c_int {
    // SAFETY: the library calls back during a call on `ssl`.
    let Some(slot) = (unsafe { slot_of_ssl(ssl) }) else {
        return 0;
    };
    if !slot.io.cx().caches_sessions() {
        return 0;
    }
    // A QUIC session's protocol is HTTP/3's whenever it comes, as C keeps
    // it (`quic_ossl_new_session_cb`).
    let alpn_known = slot.flags.handshake_done || slot.quic_params.is_some();
    // SAFETY: the SSL and the session the library calls back with, alive
    // for the callback.
    let ticket = unsafe { crate::ssl::ticket_of(ssl, session, alpn_known, slot.io.cx()) };
    // Out of memory, the session is not kept, as C goes on without it.
    if let Ok(ticket) = ticket {
        // A QUIC session's goes with its connection's transport
        // parameters, if they encode (`quic_ossl_new_session_cb`).
        let ticket = match slot.quic_params.as_mut().and_then(|params| params()) {
            Some(params) => ticket.with_quic_params(params),
            None => ticket,
        };
        let peer_until = match NonNull::new(ssl) {
            Some(ssl) => crate::x509::peer_until(ssl, slot.flags.offered_until),
            None => PeerUntil::UNSEEN,
        };
        slot.io.cx().keep_session(ticket, peer_until);
    }
    0
}

/// The library writes `blen` bytes from `buf` (`ossl_bio_cf_out_write`).
unsafe extern "C" fn out_write(bio: *mut BIO, buf: *const c_char, blen: c_int) -> c_int {
    let Ok(len) = usize::try_from(blen) else {
        return 0;
    };
    // SAFETY: called back during `call`.
    let slot = unsafe { slot_of(bio) }.expect("the BIO writes only during a call");
    // A write of nothing need not point anywhere.
    let bytes = if len == 0 {
        &[][..]
    } else {
        // SAFETY: the library hands `blen` bytes at `buf`, alive and not
        // written to for the callback's length.
        unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), len) }
    };
    let got = if bytes.is_empty() {
        Ok(Sent::WouldBlock)
    } else {
        slot.io.stream().send(bytes)
    };
    let (code, n) = match &got {
        Ok(Sent::Bytes(n)) => (0, n.get()),
        Ok(Sent::WouldBlock) => (AGAIN, 0),
        Err(_) => (ErrorKind::SendError.number(), 0),
    };
    slot.io.cx().trace(format_args!(
        "ossl_bio_cf_out_write(len={blen}) -> {code}, {n}"
    ));
    // SAFETY: `bio` is the library's.
    unsafe { openssl_sys::BIO_clear_retry_flags(bio) };
    match got {
        Ok(Sent::Bytes(n)) => {
            slot.below = Below::Ok;
            c_int::try_from(n.get()).expect("no more than asked")
        }
        Ok(Sent::WouldBlock) => {
            slot.below = Below::Again;
            // SAFETY: as above.
            unsafe { openssl_sys::BIO_set_retry_write(bio) };
            -1
        }
        Err(e) => {
            slot.below = Below::Failed(e.raw_os_error().unwrap_or(0));
            // Where the library reads why, as C's failed send leaves it.
            curl_os::error::set_last_error(&e);
            -1
        }
    }
}

/// `CURLE_AGAIN`, as the trace numbers a read or write that would block.
pub(crate) const AGAIN: u16 = 81;

/// The library reads up to `blen` bytes into `buf` (`ossl_bio_cf_in_read`).
/// Before the peer's first bytes reach it, the trust store is set up, so
/// the ClientHello goes out first.
unsafe extern "C" fn in_read(bio: *mut BIO, buf: *mut c_char, blen: c_int) -> c_int {
    if buf.is_null() {
        return 0;
    }
    let Ok(len) = usize::try_from(blen) else {
        return 0;
    };
    // SAFETY: called back during `call`.
    let slot = unsafe { slot_of(bio) }.expect("the BIO reads only during a call");
    let got = if len == 0 {
        // Nothing asked: nothing read, and not the end.
        Ok(Recv::WouldBlock)
    } else {
        // SAFETY: the library hands `blen` bytes of room at `buf`.
        let room = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), len) };
        slot.io.stream().recv(room)
    };
    let (code, n) = match &got {
        Ok(Recv::Data(n)) => (0, n.get()),
        Ok(Recv::Eof) => (0, 0),
        Ok(Recv::WouldBlock) => (AGAIN, 0),
        Err(_) => (ErrorKind::RecvError.number(), 0),
    };
    slot.io.cx().trace(format_args!(
        "ossl_bio_cf_in_read(len={blen}) -> {code}, {n}"
    ));
    // SAFETY: `bio` is the library's.
    unsafe { openssl_sys::BIO_clear_retry_flags(bio) };
    let mut failed = None;
    let read = match got {
        Ok(Recv::Data(n)) => {
            slot.below = Below::Ok;
            slot.flags.input_pending = true;
            c_int::try_from(n.get()).expect("no more than asked")
        }
        Ok(Recv::Eof) => {
            slot.below = Below::Ok;
            slot.flags.input_pending = true;
            slot.flags.peer_closed = true;
            0
        }
        Ok(Recv::WouldBlock) => {
            slot.below = Below::Again;
            // SAFETY: as above.
            unsafe { openssl_sys::BIO_set_retry_read(bio) };
            -1
        }
        Err(e) => {
            slot.below = Below::Failed(e.raw_os_error().unwrap_or(0));
            failed = Some(e);
            -1
        }
    };
    if let Err(kind) = (slot.store)(slot.io.cx()) {
        // SAFETY: as above.
        unsafe { openssl_sys::BIO_clear_retry_flags(bio) };
        slot.below = Below::Store(kind);
        return -1;
    }
    if let Some(e) = failed {
        // Where the library reads why, as C's failed receive leaves it.
        curl_os::error::set_last_error(&e);
    }
    read
}

/// `BIO_CTRL_GET_CLOSE`, `BIO_CTRL_SET_CLOSE`, `BIO_CTRL_DUP` (`bio.h`).
const BIO_CTRL_GET_CLOSE: c_int = 8;
const BIO_CTRL_SET_CLOSE: c_int = 9;
const BIO_CTRL_DUP: c_int = 12;

/// `ossl_bio_cf_ctrl`.
unsafe extern "C" fn ctrl(bio: *mut BIO, cmd: c_int, num: c_long, _ptr: *mut c_void) -> c_long {
    match cmd {
        // SAFETY: `bio` is the library's.
        BIO_CTRL_GET_CLOSE => c_long::from(unsafe { ffi::BIO_get_shutdown(bio) }),
        BIO_CTRL_SET_CLOSE => {
            // SAFETY: as above. C truncates the number as this does.
            unsafe { ffi::BIO_set_shutdown(bio, num as c_int) };
            1
        }
        openssl_sys::BIO_CTRL_FLUSH | BIO_CTRL_DUP => 1,
        openssl_sys::BIO_CTRL_EOF => {
            // SAFETY: the library asks this only during a call; outside
            // one there is nothing to say.
            match unsafe { slot_of(bio) } {
                Some(slot) => c_long::from(slot.flags.peer_closed),
                None => 0,
            }
        }
        _ => 0,
    }
}

/// `ossl_bio_cf_create`.
unsafe extern "C" fn create(bio: *mut BIO) -> c_int {
    // SAFETY: a BIO the library is making, not yet used.
    unsafe { ffi::BIO_set_shutdown(bio, 1) };
    // SAFETY: as above.
    unsafe { openssl_sys::BIO_set_init(bio, 1) };
    // SAFETY: as above; the data is set only for the length of a call.
    unsafe { openssl_sys::BIO_set_data(bio, ptr::null_mut()) };
    1
}

/// `ossl_bio_cf_destroy`.
unsafe extern "C" fn destroy(bio: *mut BIO) -> c_int {
    c_int::from(!bio.is_null())
}

/// The library's trace of a record it sent or read (`ossl_trace`): its
/// name as a line of text, then its bytes as SSL data, for a transfer
/// with a debug handler.
pub(crate) unsafe extern "C" fn trace(
    direction: c_int,
    version: c_int,
    content_type: c_int,
    buf: *const c_void,
    len: usize,
    ssl: *mut SSL,
    _arg: *mut c_void,
) {
    // SAFETY: the library traces only during a call into it on `ssl`;
    // outside one there is no slot and nothing is traced.
    let Some(slot) = (unsafe { slot_of_ssl(ssl) }) else {
        return;
    };
    if !slot.io.cx().debugs() || !(direction == 0 || direction == 1) {
        return;
    }
    let bytes = if len == 0 || buf.is_null() {
        &[][..]
    } else {
        // SAFETY: the library hands `len` bytes at `buf`, alive for the
        // callback's length.
        unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), len) }
    };
    let way = if direction == 1 {
        TlsWay::Out
    } else {
        TlsWay::In
    };
    if version != 0 && content_type != text::HEADER && content_type != text::INNER_CONTENT_TYPE {
        let major = version >> 8;
        let record = if major == 3 && content_type != 0 {
            text::record_type(content_type)
        } else {
            ""
        };
        let (name, msg_type) = match content_type {
            text::CHANGE_CIPHER_SPEC if !bytes.is_empty() => {
                ("Change cipher spec", c_int::from(bytes[0]))
            }
            text::ALERT if bytes.len() >= 2 => {
                let t = (c_int::from(bytes[0]) << 8) + c_int::from(bytes[1]);
                // SAFETY: a function of no state, for any value.
                let desc = unsafe { ffi::SSL_alert_desc_string_long(t) };
                // SAFETY: the library's static text, never null.
                let desc = unsafe { CStr::from_ptr(desc) };
                (desc.to_str().unwrap_or("unknown"), t)
            }
            text::CHANGE_CIPHER_SPEC | text::ALERT => ("Truncated message", 0),
            _ if !bytes.is_empty() => {
                let t = c_int::from(bytes[0]);
                (text::message_type(major, t), t)
            }
            _ => ("Truncated message", 0),
        };
        let dir = if direction == 1 { "OUT" } else { "IN" };
        let version = text::Version(version);
        // Straight to the debug handler, not as a line of the transfer's
        // verbose output: a DoH probe's says no `[DoH]` (`Curl_debug`).
        slot.io.cx().text(format_args!(
            "{version} ({dir}), {record}, {name} ({msg_type}):\n"
        ));
    }
    slot.io.cx().record(way, bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An SSL an application makes from a context it was lent calls back
    /// as a session's does: neither its BIO's data nor its application
    /// data is taken for a slot.
    #[test]
    fn another_ssl_has_no_slot() {
        crate::sys::ready().unwrap();
        // SAFETY: the library's static method.
        let method = unsafe { openssl_sys::TLS_method() };
        // SAFETY: as above.
        let ctx = unsafe { openssl_sys::SSL_CTX_new(method) };
        // SAFETY: the context just made.
        let ssl = NonNull::new(unsafe { openssl_sys::SSL_new(ctx) }).unwrap();
        let method = Method::new().unwrap();
        let bio = method.bio().unwrap();
        let mut theirs = [ptr::dangling_mut::<c_void>(); 4];
        let data = (&raw mut theirs).cast::<c_void>();
        // SAFETY: the BIO, whose data nothing reads.
        unsafe { openssl_sys::BIO_set_data(bio.as_ptr(), data) };
        crate::ssl::set_bio(ssl, bio);
        // SAFETY: the SSL, and the application data's index.
        unsafe { ffi::SSL_set_ex_data(ssl.as_ptr(), 0, data) };
        // SAFETY: the SSL, on which no call is under way.
        assert!(unsafe { slot_of_ssl(ssl.as_ptr()) }.is_none());
        // SAFETY: made above, freed once, its BIO with it.
        unsafe { openssl_sys::SSL_free(ssl.as_ptr()) };
        // SAFETY: made above, freed once.
        unsafe { openssl_sys::SSL_CTX_free(ctx) };
    }
}
