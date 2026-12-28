//! GnuTLS itself, as `library.rs` asks it: credentials, sessions and
//! certificates the library makes, each freed as it goes, and the
//! callbacks it makes during a call.
//!
//! For the length of each call that may read or write (`with_call`), and
//! of each call into the QUIC library that drives a QUIC session
//! (`drive`), the session's transport pointer points at a `Slot` on the
//! caller's stack, holding the call's `Call`. The pointer is set before
//! the call and cleared after, the callbacks run only inside that call,
//! on its thread, one at a time, and nothing else holds the slot while
//! they do. The session's user pointer is never this crate's: for a
//! QUIC session it is the QUIC library's crypto's, which finds its
//! connection through it.

#![allow(unsafe_code)]

use core::cell::Cell;
use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::ptr::{self, NonNull};
use std::io::Read as _;

use curl_alloc::TryVec as _;
use curl_core::error::ErrorKind;
use curl_core::tls::x509::RevocationLists;
use curl_core::tls::{Checked, DriveCall, TlsCx, TlsKind, TlsNative};

use crate::library::{self, Call, Format, Moved, Rc, Stapled};
use crate::sys;

/// The library, as `library::Gnutls` asks it.
#[derive(Debug)]
pub(crate) struct Real;

/// The library.
pub(crate) static GNUTLS: Real = Real;

/// The text of a C string the library returns, or none.
///
/// # Safety
/// `p` is null or a C string alive as long as `'a`.
unsafe fn c_text<'a>(p: *const c_char) -> Option<&'a [u8]> {
    // SAFETY: as the caller says.
    (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_bytes())
}

/// The library's version, as `gnutls_check_version` says it: `3.8.13`.
pub(crate) fn version() -> &'static [u8] {
    // SAFETY: no requirement, so the library's static version text.
    let v = unsafe { sys::gnutls_check_version(ptr::null()) };
    // SAFETY: the library's static text.
    unsafe { c_text(v) }.unwrap_or_default()
}

/// The library initialised, for as long as this lives. The library counts
/// its inits, so it is let go with the last of these: each object of its
/// that this crate keeps holds one.
#[derive(Debug)]
pub(crate) struct Started(());

impl Started {
    /// The library initialised (`gnutls_global_init`), or why not.
    pub(crate) fn new() -> Result<Started, Rc> {
        // SAFETY: no requirement; thread-safe since 3.3.0; balanced by
        // the drop of what is made.
        let rc = unsafe { sys::gnutls_global_init() };
        if rc != 0 {
            return Err(rc);
        }
        #[cfg(test)]
        HELD.set(HELD.get() + 1);
        Ok(Started(()))
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        #[cfg(test)]
        HELD.set(HELD.get() - 1);
        // SAFETY: balances the one `gnutls_global_init` that made this;
        // the library's objects alive each hold another.
        unsafe { sys::gnutls_global_deinit() };
    }
}

#[cfg(test)]
std::thread_local! {
    /// The guards this thread's test holds.
    static HELD: Cell<usize> = const { Cell::new(0) };
}

/// How many guards this thread's test holds.
#[cfg(test)]
pub(crate) fn held() -> usize {
    HELD.get()
}

impl library::Gnutls for Real {
    type Creds = Creds;
    type Session = Session;
    type Cert = Cert;

    fn creds(&self) -> Result<Creds, Rc> {
        let started = Started::new()?;
        let mut c = ptr::null_mut();
        // SAFETY: a pointer to fill in.
        let rc = unsafe { sys::gnutls_certificate_allocate_credentials(&mut c) };
        match NonNull::new(c) {
            Some(c) if rc == 0 => Ok(Creds(c, started)),
            _ => Err(rc),
        }
    }

    fn session(&self, flags: u32) -> Result<Session, Rc> {
        let started = Started::new()?;
        let mut s = ptr::null_mut();
        // SAFETY: a pointer to fill in, and the flags.
        let rc = unsafe { sys::gnutls_init(&mut s, flags) };
        match NonNull::new(s) {
            Some(s) if rc == 0 => Ok(Session(s, Cell::new(false), started)),
            _ => Err(rc),
        }
    }

    fn cert(&self) -> Result<Cert, Rc> {
        let started = Started::new()?;
        let mut c = ptr::null_mut();
        // SAFETY: a pointer to fill in.
        let rc = unsafe { sys::gnutls_x509_crt_init(&mut c) };
        match NonNull::new(c) {
            Some(c) if rc == 0 => Ok(Cert(c, started)),
            _ => Err(rc),
        }
    }

    fn strerror(&self, rc: Rc) -> &'static [u8] {
        // SAFETY: any number; the answer is the library's static text.
        let t = unsafe { sys::gnutls_strerror(rc) };
        // SAFETY: as above.
        unsafe { c_text(t) }.unwrap_or(b"(null)")
    }

    fn is_fatal(&self, rc: Rc) -> bool {
        // SAFETY: any number.
        unsafe { sys::gnutls_error_is_fatal(rc) != 0 }
    }
}

/// Certificate credentials the library made, freed as they go.
pub(crate) struct Creds(
    NonNull<sys::gnutls_certificate_credentials_st>,
    /// Held for its drop, after the credentials'.
    Started,
);

// SAFETY: the credentials are the library's, changed only while one
// session holds them (`trust::populate` asserts it), and only read by the
// sessions using them after, which GnuTLS allows from any thread (its
// credentials are shared between sessions); they are freed once, by
// their last owner.
unsafe impl Send for Creds {}
// SAFETY: as above: nothing changes them through a shared reference.
unsafe impl Sync for Creds {}

impl Drop for Creds {
    fn drop(&mut self) {
        // SAFETY: made by the library, freed once, after every session
        // pointing at them (each holds them until it is deinitialised).
        unsafe { sys::gnutls_certificate_free_credentials(self.0.as_ptr()) };
    }
}

/// The format's number.
fn format(f: Format) -> c_int {
    match f {
        Format::Der => sys::GNUTLS_X509_FMT_DER,
        Format::Pem => sys::GNUTLS_X509_FMT_PEM,
    }
}

impl library::Creds for Creds {
    fn system_trust(&self) -> Rc {
        // SAFETY: the credentials.
        unsafe { sys::gnutls_certificate_set_x509_system_trust(self.0.as_ptr()) }
    }

    fn trust_mem(&self, pem: &[u8]) -> Rc {
        let Ok(size) = c_uint::try_from(pem.len()) else {
            return sys::GNUTLS_E_SHORT_MEMORY_BUFFER;
        };
        let datum = sys::gnutls_datum_t {
            data: pem.as_ptr().cast_mut(),
            size,
        };
        // SAFETY: the credentials and `size` bytes the library only reads.
        unsafe {
            sys::gnutls_certificate_set_x509_trust_mem(
                self.0.as_ptr(),
                &datum,
                sys::GNUTLS_X509_FMT_PEM,
            )
        }
    }

    fn allow_v1_ca(&self) {
        // SAFETY: the credentials.
        unsafe {
            sys::gnutls_certificate_set_verify_flags(
                self.0.as_ptr(),
                sys::GNUTLS_VERIFY_ALLOW_X509_V1_CA_CRT,
            );
        }
    }

    fn trust_file(&self, file: &CStr) -> Rc {
        // SAFETY: the credentials and a C string.
        unsafe {
            sys::gnutls_certificate_set_x509_trust_file(
                self.0.as_ptr(),
                file.as_ptr(),
                sys::GNUTLS_X509_FMT_PEM,
            )
        }
    }

    fn trust_dir(&self, dir: &CStr) -> Rc {
        // SAFETY: the credentials and a C string.
        unsafe {
            sys::gnutls_certificate_set_x509_trust_dir(
                self.0.as_ptr(),
                dir.as_ptr(),
                sys::GNUTLS_X509_FMT_PEM,
            )
        }
    }

    fn crl_file(&self, file: &CStr) -> Result<(Rc, RevocationLists), Rc> {
        // Read once: what is checked here is what the library was given.
        let mut pem = Vec::new();
        curl_os::fs::open_read(file)
            .and_then(|mut f| f.read_to_end(&mut pem))
            .map_err(|_| sys::GNUTLS_E_FILE_ERROR)?;
        let datum = sys::gnutls_datum_t {
            data: pem.as_ptr().cast_mut(),
            size: c_uint::try_from(pem.len()).map_err(|_| sys::GNUTLS_E_FILE_ERROR)?,
        };
        // SAFETY: the credentials and `size` bytes the library only reads.
        let rc = unsafe {
            sys::gnutls_certificate_set_x509_crl_mem(
                self.0.as_ptr(),
                &datum,
                sys::GNUTLS_X509_FMT_PEM,
            )
        };
        if rc < 0 {
            return Err(rc);
        }
        match RevocationLists::from_pem(&pem) {
            Ok(Some(lists)) => Ok((rc, lists)),
            Ok(None) => Err(sys::GNUTLS_E_ASN1_DER_ERROR),
            Err(curl_alloc::OutOfMemory) => Err(sys::GNUTLS_E_SHORT_MEMORY_BUFFER),
        }
    }

    fn pkcs12_file(&self, file: &CStr, password: &CStr) -> Rc {
        // SAFETY: the credentials and two C strings.
        unsafe {
            sys::gnutls_certificate_set_x509_simple_pkcs12_file(
                self.0.as_ptr(),
                file.as_ptr(),
                sys::GNUTLS_X509_FMT_DER,
                password.as_ptr(),
            )
        }
    }

    fn key_file(&self, cert: &CStr, key: &CStr, f: Format, password: Option<&CStr>) -> Rc {
        let encryptions = sys::GNUTLS_PKCS_PKCS12_3DES
            | sys::GNUTLS_PKCS_PKCS12_ARCFOUR
            | sys::GNUTLS_PKCS_PKCS12_RC2_40
            | sys::GNUTLS_PKCS_PBES2_3DES
            | sys::GNUTLS_PKCS_PBES2_AES_128
            | sys::GNUTLS_PKCS_PBES2_AES_192
            | sys::GNUTLS_PKCS_PBES2_AES_256;
        let pass = password.map_or(ptr::null(), CStr::as_ptr);
        // SAFETY: the credentials, C strings, and a password or null.
        unsafe {
            sys::gnutls_certificate_set_x509_key_file2(
                self.0.as_ptr(),
                cert.as_ptr(),
                key.as_ptr(),
                format(f),
                pass,
                encryptions,
            )
        }
    }
}

/// A session the library made, deinitialised as it goes; and whether it
/// has been used, by a call that talks through it or by a QUIC library
/// set up on it, after which it is not fresh (`fresh_quic`).
pub(crate) struct Session(
    NonNull<sys::gnutls_session_int>,
    Cell<bool>,
    /// Held for its drop, after the session's.
    Started,
);

// SAFETY: a session is used from one thread at a time, which `&mut self`
// ensures, and GnuTLS lets it move between threads.
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: made by `gnutls_init`, deinitialised once; its
        // credentials outlive it (the owner drops them after).
        unsafe { sys::gnutls_deinit(self.0.as_ptr()) };
    }
}

/// What the callbacks of the call under way reach: the `Call`, and the
/// session, to set its transport's error number on.
struct Slot<'c, 's, 'a> {
    call: &'c mut Call<'s, 'a, Creds>,
    session: sys::gnutls_session_t,
}

impl Session {
    fn s(&self) -> sys::gnutls_session_t {
        self.0.as_ptr()
    }

    /// Run `op`, a call on the session, with `call` what its callbacks
    /// reach: set before, cleared after. `op` must not reach `call`
    /// itself.
    fn with_call<R>(
        &mut self,
        call: &mut Call<'_, '_, Creds>,
        op: impl FnOnce(sys::gnutls_session_t) -> R,
    ) -> R {
        let s = self.s();
        let mut slot = Slot { call, session: s };
        let p: *mut Slot<'_, '_, '_> = &mut slot;
        // SAFETY: the session; the slot outlives the call, the callbacks
        // read it only during `op`, and nothing else uses it until `op`
        // returns.
        unsafe { sys::gnutls_transport_set_ptr(s, p.cast()) };
        let r = op(s);
        // SAFETY: the session; no callback runs after `op` returns.
        unsafe { sys::gnutls_transport_set_ptr(s, ptr::null_mut()) };
        r
    }
}

/// What a call into the QUIC library is lent while it drives a session:
/// the slot of the call, and the session, each reached through its
/// pointer for the length of one method, as the session's callbacks
/// reach the slot, never at the same time as they.
struct Driving<'d, 'c, 's, 'a> {
    slot: *mut Slot<'c, 's, 'a>,
    session: *mut Session,
    check: &'d mut dyn FnMut(&mut Session, &mut TlsCx<'_>) -> Result<Checked, ErrorKind>,
}

impl DriveCall for Driving<'_, '_, '_, '_> {
    fn handshake_done(&mut self) -> Result<Checked, ErrorKind> {
        // SAFETY: the slot and the session outlive the QUIC library's
        // call, inside which alone this runs; the QUIC library tells of
        // the handshake's end outside any callback of GnuTLS's, so
        // nothing else reaches either while this does, and `drive`, which
        // the session's pointer came from, uses neither until the call
        // returns.
        let slot = unsafe { &mut *self.slot };
        // SAFETY: as above.
        let session = unsafe { &mut *self.session };
        (self.check)(session, slot.call.io.cx())
    }

    fn early_data_accepted(&mut self) -> bool {
        // SAFETY: as above.
        let session = unsafe { &mut *self.session };
        library::Session::early_data_accepted(session)
    }

    fn with_cx(&mut self, f: &mut dyn FnMut(&mut TlsCx<'_>)) {
        // SAFETY: as above: the QUIC library's callbacks, which alone
        // call this, run one at a time, and none of GnuTLS's callbacks,
        // which reach the slot too, runs while one does.
        let slot = unsafe { &mut *self.slot };
        f(slot.call.io.cx());
    }
}

/// The slot of the call under way, from the pointer the library hands a
/// callback.
///
/// # Safety
/// Only from a callback of the library during `with_call`: the pointer
/// is then null or a live `Slot` no one else is using.
unsafe fn slot_of<'r>(p: *mut c_void) -> Option<&'r mut Slot<'r, 'r, 'r>> {
    // SAFETY: as the caller says; the lifetimes are the callback's,
    // shorter than the slot's, and nothing is stored in it.
    unsafe { p.cast::<Slot<'r, 'r, 'r>>().as_mut() }
}

/// What a push or pull answers the library: a count, or -1 with the
/// transport's error number set.
fn answer(session: sys::gnutls_session_t, moved: Moved) -> isize {
    let errno = match moved {
        Moved::Bytes(n) => return isize::try_from(n.len()).expect("no more than asked"),
        Moved::Again => libc::EAGAIN,
        Moved::Failed => libc::EINVAL,
    };
    // SAFETY: the session of the call under way.
    unsafe { sys::gnutls_transport_set_errno(session, errno) };
    -1
}

/// The library writes `len` bytes from `buf` (`gtls_push`).
unsafe extern "C" fn push(p: *mut c_void, buf: *const c_void, len: usize) -> isize {
    // SAFETY: called back during `with_call`.
    let slot = unsafe { slot_of(p) }.expect("the session writes only during a call");
    let bytes = if len == 0 {
        &[][..]
    } else {
        // SAFETY: the library hands `len` bytes at `buf`, alive and not
        // written to for the callback's length.
        unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), len) }
    };
    let moved = slot.call.push(bytes);
    answer(slot.session, moved)
}

/// The library reads up to `len` bytes into `buf` (`gtls_pull`).
unsafe extern "C" fn pull(p: *mut c_void, buf: *mut c_void, len: usize) -> isize {
    // SAFETY: called back during `with_call`.
    let slot = unsafe { slot_of(p) }.expect("the session reads only during a call");
    let room = if len == 0 || buf.is_null() {
        &mut [][..]
    } else {
        // SAFETY: the library hands `len` bytes of room at `buf`.
        unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), len) }
    };
    let session = slot.session;
    let mut set = |creds: &Creds| {
        // SAFETY: the session of the call under way, pointed at
        // credentials its owner keeps alive as long as it, from inside
        // its pull function, as C points it.
        unsafe {
            sys::gnutls_credentials_set(
                session,
                sys::GNUTLS_CRD_CERTIFICATE,
                creds.0.as_ptr().cast(),
            )
        }
    };
    let moved = slot.call.pull(room, &mut set);
    answer(session, moved)
}

/// The library is about to handle a handshake message, which says how long
/// a session ticket is good for; or handled one (`gtls_handshake_cb`): a
/// session ticket is kept. Only the first is handed the message whole: a
/// TLS 1.3 ticket's has been read up to its extensions by the second.
unsafe extern "C" fn hook(
    session: sys::gnutls_session_t,
    htype: c_uint,
    when: c_uint,
    incoming: c_uint,
    msg: *const sys::gnutls_datum_t,
) -> c_int {
    // SAFETY: the session the library calls back for.
    let p = unsafe { sys::gnutls_transport_get_ptr(session) };
    // SAFETY: called back during `with_call` or `drive`, or with no call:
    // null.
    let Some(slot) = (unsafe { slot_of(p) }) else {
        return 0;
    };
    if when == 0 {
        // SAFETY: the library's datum, or null, alive for the callback.
        let msg = unsafe { msg.as_ref() }.map_or(&[][..], |m| {
            // SAFETY: as above.
            unsafe { datum(m) }
        });
        // SAFETY: the session, inside its callback.
        let version = unsafe { sys::gnutls_protocol_get_version(session) };
        slot.call.handshake_message_due(htype, version, msg);
        return 0;
    }
    if slot.call.handshake_message(htype, incoming != 0) {
        // Out of memory, the session is not kept, as C goes on without.
        // SAFETY: the session, inside its callback.
        if let Ok(data) = unsafe { session_data(session) } {
            // SAFETY: as above.
            let version = unsafe { sys::gnutls_protocol_get_version(session) };
            // SAFETY: as above.
            let early = unsafe { sys::gnutls_record_get_max_early_data_size(session) };
            // SAFETY: as above; its chain read here and let go.
            let until = library::chain_until(unsafe { peers_of(session) });
            slot.call.keep_ticket(library::Saved {
                data,
                version,
                early_max: early,
                peer_until: until,
            });
        }
    }
    0
}

/// The library tells of a secret (`keylog_callback`).
unsafe extern "C" fn keylog(
    session: sys::gnutls_session_t,
    label: *const c_char,
    secret: *const sys::gnutls_datum_t,
) -> c_int {
    // SAFETY: the session the library calls back for.
    let p = unsafe { sys::gnutls_transport_get_ptr(session) };
    // SAFETY: called back during `with_call` or `drive`, or with no call:
    // null.
    let Some(slot) = (unsafe { slot_of(p) }) else {
        return 0;
    };
    let mut client = sys::gnutls_datum_t {
        data: ptr::null_mut(),
        size: 0,
    };
    let mut server = client;
    // SAFETY: the session, and two datums the library points at its own.
    unsafe { sys::gnutls_session_get_random(session, &mut client, &mut server) };
    // SAFETY: the library's bytes, alive for the callback.
    let random = unsafe { datum(&client) };
    // SAFETY: the library hands a C string, alive for the callback.
    let label = unsafe { c_text(label) }.unwrap_or_default();
    // SAFETY: the library's datum, alive for the callback.
    let secret = unsafe { secret.as_ref() }.map_or(&[][..], |d| {
        // SAFETY: as above.
        unsafe { datum(d) }
    });
    if slot.call.keylog_secret(label, random, secret) {
        0
    } else {
        -1
    }
}

/// The bytes of `d`.
///
/// # Safety
/// `d` is the library's, its bytes alive as long as `'a`.
unsafe fn datum<'a>(d: &sys::gnutls_datum_t) -> &'a [u8] {
    match usize::try_from(d.size) {
        Ok(n) if n > 0 && !d.data.is_null() => {
            // SAFETY: as the caller says.
            unsafe { core::slice::from_raw_parts(d.data, n) }
        }
        _ => &[],
    }
}

/// The chain the peer of `session` showed, DER, its own certificate
/// first; none if it showed none (`gnutls_certificate_get_peers`).
///
/// # Safety
/// `session` is a live session, which lives and handles no message as long
/// as `'a`.
unsafe fn peers_of<'a>(
    session: sys::gnutls_session_t,
) -> Option<impl ExactSizeIterator<Item = &'a [u8]> + Clone> {
    let mut n: c_uint = 0;
    // SAFETY: as the caller says; the list is the session's own.
    let list = unsafe { sys::gnutls_certificate_get_peers(session, &mut n) };
    if list.is_null() {
        return None;
    }
    let n = usize::try_from(n).expect("a count");
    // SAFETY: `n` datums at `list`, the session's, as the caller says.
    let list = unsafe { core::slice::from_raw_parts(list, n) };
    // SAFETY: each a datum the session holds, as above.
    Some(list.iter().map(|d| unsafe { datum(d) }))
}

/// The session to resume `session` gives, copied, empty if it has none
/// (`gnutls_session_get_data`, asked its size first).
///
/// # Safety
/// `session` is a live session.
unsafe fn session_data(session: sys::gnutls_session_t) -> Result<Vec<u8>, ErrorKind> {
    let mut len = 0usize;
    // SAFETY: as the caller says; no buffer, so only the size.
    unsafe { sys::gnutls_session_get_data(session, ptr::null_mut(), &mut len) };
    let mut data = Vec::new();
    if len == 0 {
        return Ok(data);
    }
    data.try_reserve_exact(len)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut got = len;
    // SAFETY: room for `len` bytes, as asked.
    let rc = unsafe { sys::gnutls_session_get_data(session, data.as_mut_ptr().cast(), &mut got) };
    if rc < 0 || got > len {
        return Ok(Vec::new());
    }
    // SAFETY: the library wrote `got` bytes from the start, within room.
    unsafe { data.set_len(got) };
    Ok(data)
}

impl library::Session for Session {
    type Creds = Creds;
    type Cert = Cert;

    fn server_name(&mut self, name: &[u8]) -> Rc {
        // SAFETY: the session, and `name.len()` bytes it copies.
        unsafe {
            sys::gnutls_server_name_set(
                self.s(),
                sys::GNUTLS_NAME_DNS,
                name.as_ptr().cast(),
                name.len(),
            )
        }
    }

    fn default_priority(&mut self) -> Rc {
        // SAFETY: the session.
        unsafe { sys::gnutls_set_default_priority(self.s()) }
    }

    fn priority<'p>(&mut self, priority: &'p CStr) -> Result<(), (Rc, Option<&'p [u8]>)> {
        let mut err: *const c_char = ptr::null();
        // SAFETY: the session, a C string, and where it says it failed.
        let rc = unsafe { sys::gnutls_priority_set_direct(self.s(), priority.as_ptr(), &mut err) };
        if rc == 0 {
            return Ok(());
        }
        let bytes = priority.to_bytes();
        let at = (err as usize)
            .checked_sub(priority.as_ptr() as usize)
            .filter(|&at| !err.is_null() && at <= bytes.len());
        Err((rc, at.map(|at| &bytes[at..])))
    }

    fn credentials(&mut self, creds: &Creds) -> Rc {
        // SAFETY: the session and the credentials, which the owner keeps
        // alive until the session is deinitialised or points elsewhere.
        unsafe {
            sys::gnutls_credentials_set(
                self.s(),
                sys::GNUTLS_CRD_CERTIFICATE,
                creds.0.as_ptr().cast(),
            )
        }
    }

    fn status_request(&mut self) -> Rc {
        // SAFETY: the session, and no responders or extensions.
        unsafe {
            sys::gnutls_ocsp_status_request_enable_client(
                self.s(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
            )
        }
    }

    fn set_data(&mut self, data: &[u8]) -> Rc {
        // SAFETY: the session and `data.len()` bytes it copies.
        unsafe { sys::gnutls_session_set_data(self.s(), data.as_ptr().cast(), data.len()) }
    }

    fn data(&mut self) -> Result<Vec<u8>, ErrorKind> {
        // SAFETY: the session.
        unsafe { session_data(self.s()) }
    }

    fn max_early_data(&mut self) -> usize {
        // SAFETY: the session.
        unsafe { sys::gnutls_record_get_max_early_data_size(self.s()) }
    }

    fn alpn(&mut self, protocols: &[&[u8]]) -> Rc {
        let mut datums = [sys::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        }; 4];
        assert!(protocols.len() <= datums.len(), "an ALPN offer is short");
        for (d, p) in datums.iter_mut().zip(protocols) {
            d.data = p.as_ptr().cast_mut();
            d.size = c_uint::try_from(p.len()).expect("a protocol's name is short");
        }
        let n = c_uint::try_from(protocols.len()).expect("short");
        // SAFETY: the session and `n` datums it copies, only read.
        unsafe {
            sys::gnutls_alpn_set_protocols(self.s(), datums.as_ptr(), n, sys::GNUTLS_ALPN_MANDATORY)
        }
    }

    fn log_keys(&mut self) {
        // SAFETY: the session, and a callback of the type it calls.
        unsafe { sys::gnutls_session_set_keylog_function(self.s(), Some(keylog)) };
    }

    fn hook(&mut self) {
        let s = self.s();
        // SAFETY: the session, and a callback of the type it calls.
        unsafe {
            sys::gnutls_handshake_set_hook_function(
                s,
                sys::GNUTLS_HANDSHAKE_ANY,
                sys::GNUTLS_HOOK_BOTH,
                Some(hook),
            );
        }
        // SAFETY: as above.
        unsafe { sys::gnutls_transport_set_push_function(s, Some(push)) };
        // SAFETY: as above.
        unsafe { sys::gnutls_transport_set_pull_function(s, Some(pull)) };
    }

    fn quic_hook(&mut self, tickets: bool) {
        let s = self.s();
        if tickets {
            // SAFETY: the session, and a callback of the type it calls.
            unsafe {
                sys::gnutls_handshake_set_hook_function(
                    s,
                    sys::GNUTLS_HANDSHAKE_ANY,
                    sys::GNUTLS_HOOK_BOTH,
                    Some(hook),
                );
            }
        }
        // Never called, a QUIC session's records being the QUIC
        // library's: set so that a call would stop the process, not write
        // to a descriptor the transport pointer is not.
        // SAFETY: as above.
        unsafe { sys::gnutls_transport_set_push_function(s, Some(push)) };
        // SAFETY: as above.
        unsafe { sys::gnutls_transport_set_pull_function(s, Some(pull)) };
    }

    fn drive(
        &mut self,
        call: &mut Call<'_, '_, Creds>,
        check: &mut dyn FnMut(&mut Session, &mut TlsCx<'_>) -> Result<Checked, ErrorKind>,
        op: &mut dyn FnMut(&mut dyn DriveCall),
    ) {
        self.1.set(true);
        let s = self.s();
        let session: *mut Session = self;
        let mut slot = Slot { call, session: s };
        let p: *mut Slot<'_, '_, '_> = &mut slot;
        // SAFETY: the session; the slot outlives the call, the callbacks
        // and `Driving` reach it only during `op`, one at a time, and
        // nothing else uses it until `op` returns.
        unsafe { sys::gnutls_transport_set_ptr(s, p.cast()) };
        let mut driving = Driving {
            slot: p,
            session,
            check,
        };
        op(&mut driving);
        // SAFETY: the session; no callback runs after `op` returns.
        unsafe { sys::gnutls_transport_set_ptr(s, ptr::null_mut()) };
    }

    fn handshake(&mut self, call: &mut Call<'_, '_, Creds>) -> Rc {
        self.1.set(true);
        // SAFETY: the session, its callbacks reaching `call`.
        self.with_call(call, |s| unsafe { sys::gnutls_handshake(s) })
    }

    fn send(&mut self, call: &mut Call<'_, '_, Creds>, bytes: &[u8]) -> isize {
        self.1.set(true);
        let (from, len) = (bytes.as_ptr(), bytes.len());
        // SAFETY: the session and `len` bytes at `from`, the caller's.
        self.with_call(call, |s| unsafe {
            sys::gnutls_record_send(s, from.cast(), len)
        })
    }

    fn recv(&mut self, call: &mut Call<'_, '_, Creds>, buf: &mut [u8]) -> isize {
        self.1.set(true);
        let (room, len) = (buf.as_mut_ptr(), buf.len());
        // SAFETY: the session and `len` bytes of room at `room`, the
        // caller's, not otherwise used during the call.
        self.with_call(call, |s| unsafe {
            sys::gnutls_record_recv(s, room.cast(), len)
        })
    }

    fn send_early(&mut self, call: &mut Call<'_, '_, Creds>, bytes: &[u8]) -> isize {
        let (from, len) = (bytes.as_ptr(), bytes.len());
        // SAFETY: the session and `len` bytes at `from`, which it copies.
        self.with_call(call, |s| unsafe {
            sys::gnutls_record_send_early_data(s, from.cast(), len)
        })
    }

    fn bye(&mut self, call: &mut Call<'_, '_, Creds>) -> Rc {
        // SAFETY: the session, its callbacks reaching `call`.
        self.with_call(call, |s| unsafe { sys::gnutls_bye(s, sys::GNUTLS_SHUT_WR) })
    }

    fn refuse_renegotiation(&mut self, call: &mut Call<'_, '_, Creds>) -> Rc {
        // SAFETY: the session, its callbacks reaching `call`, and an
        // alert's level and number.
        self.with_call(call, |s| unsafe {
            sys::gnutls_alert_send(s, sys::GNUTLS_AL_WARNING, sys::GNUTLS_A_NO_RENEGOTIATION)
        })
    }

    fn wants_write(&mut self) -> bool {
        // SAFETY: the session.
        unsafe { sys::gnutls_record_get_direction(self.s()) != 0 }
    }

    fn alert_name(&mut self) -> Option<&'static [u8]> {
        // SAFETY: the session.
        let alert = unsafe { sys::gnutls_alert_get(self.s()) };
        // SAFETY: any number; the library's static text or null.
        let name = unsafe { sys::gnutls_alert_get_name(alert) };
        // SAFETY: as above.
        unsafe { c_text(name) }
    }

    fn pending(&self) -> bool {
        // SAFETY: the session.
        unsafe { sys::gnutls_record_check_pending(self.s()) != 0 }
    }

    fn version(&mut self) -> i32 {
        // SAFETY: the session.
        unsafe { sys::gnutls_protocol_get_version(self.s()) }
    }

    fn version_name(&mut self) -> Option<&'static [u8]> {
        let v = self.version();
        // SAFETY: any number; the library's static text or null.
        let name = unsafe { sys::gnutls_protocol_get_name(v) };
        // SAFETY: as above.
        unsafe { c_text(name) }
    }

    fn suite_name(&mut self) -> Option<&'static [u8]> {
        let s = self.s();
        // SAFETY: the session.
        let kx = unsafe { sys::gnutls_kx_get(s) };
        // SAFETY: the session.
        let cipher = unsafe { sys::gnutls_cipher_get(s) };
        // SAFETY: the session.
        let mac = unsafe { sys::gnutls_mac_get(s) };
        // SAFETY: any numbers; the library's static text or null.
        let name = unsafe { sys::gnutls_cipher_suite_get_name(kx, cipher, mac) };
        // SAFETY: as above.
        unsafe { c_text(name) }
    }

    fn group_name(&mut self) -> Option<&'static [u8]> {
        // SAFETY: the session.
        let group = unsafe { sys::gnutls_group_get(self.s()) };
        // SAFETY: any number; the library's static text or null.
        let name = unsafe { sys::gnutls_group_get_name(group) };
        // SAFETY: as above.
        unsafe { c_text(name) }
    }

    fn sign_name(&mut self) -> Option<&'static [u8]> {
        // SAFETY: the session.
        let algorithm = unsafe { sys::gnutls_sign_algorithm_get(self.s()) };
        // SAFETY: any number; the library's static text or null.
        let name = unsafe { sys::gnutls_sign_get_name(algorithm) };
        // SAFETY: as above.
        unsafe { c_text(name) }
    }

    fn alpn_selected(&mut self) -> &[u8] {
        let mut d = sys::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: the session, and a datum it points at its own.
        if unsafe { sys::gnutls_alpn_get_selected_protocol(self.s(), &mut d) } != 0 {
            return &[];
        }
        // SAFETY: the session's bytes, alive while it is borrowed.
        unsafe { datum(&d) }
    }

    fn early_data_accepted(&mut self) -> bool {
        // SAFETY: the session.
        unsafe { sys::gnutls_session_get_flags(self.s()) & sys::GNUTLS_SFLAGS_EARLY_DATA != 0 }
    }

    fn peers(&self) -> Option<impl ExactSizeIterator<Item = &[u8]> + Clone> {
        // SAFETY: the session, borrowed as long as its chain is.
        unsafe { peers_of(self.s()) }
    }

    fn verify_peers(&self) -> Result<u32, Rc> {
        let mut status: c_uint = 0;
        // The chain must be valid for TLS server authentication, which
        // `gnutls_certificate_verify_peers2` does not check: its extended
        // key usage is asked of it (`gtls_verify_cert`).
        let mut purpose = sys::gnutls_typed_vdata_st {
            kind: sys::GNUTLS_DT_KEY_PURPOSE_OID,
            data: sys::GNUTLS_KP_TLS_WWW_SERVER.as_ptr().cast_mut().cast(),
            size: 0,
        };
        // SAFETY: the session, one element read only, its OID a C string
        // that lives for ever, and the status to fill in.
        let rc =
            unsafe { sys::gnutls_certificate_verify_peers(self.s(), &mut purpose, 1, &mut status) };
        if rc < 0 { Err(rc) } else { Ok(status) }
    }

    fn stapled_status(&self, cert: &Cert) -> Stapled {
        let mut raw = sys::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: the session, and a datum it points at its own.
        let rc = unsafe { sys::gnutls_ocsp_status_request_get(self.s(), &mut raw) };
        if rc == sys::GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE {
            return Stapled::None;
        } else if rc < 0 {
            return Stapled::Invalid;
        }
        let mut resp = ptr::null_mut();
        // SAFETY: a pointer to fill in.
        if unsafe { sys::gnutls_ocsp_resp_init(&mut resp) } < 0 || resp.is_null() {
            return Stapled::InitFailed;
        }
        let resp = Ocsp(resp);
        // SAFETY: the response, and the session's datum, which it reads.
        if unsafe { sys::gnutls_ocsp_resp_import(resp.0, &raw) } < 0 {
            return Stapled::Unparsed;
        }
        // SAFETY: the response.
        if unsafe { sys::gnutls_ocsp_resp_get_status(resp.0) } != sys::GNUTLS_OCSP_RESP_SUCCESSFUL {
            return Stapled::NotSuccessful;
        }
        let mut idx: c_uint = 0;
        let rc = loop {
            // SAFETY: the response and the certificate.
            let rc = unsafe { sys::gnutls_ocsp_resp_check_crt(resp.0, idx, cert.0.as_ptr()) };
            if rc == 0 || rc == sys::GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE {
                break rc;
            }
            idx += 1;
        };
        if rc < 0 {
            return Stapled::NotForPeer;
        }
        let mut status: c_uint = 0;
        let (mut issued, mut until): (sys::time_t, sys::time_t) = (-1, -1);
        // SAFETY: the response, and the status and its dates to fill in.
        let rc = unsafe {
            sys::gnutls_ocsp_resp_get_single(
                resp.0,
                idx,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut status,
                &mut issued,
                &mut until,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Stapled::SingleUnparsed;
        }
        #[allow(
            clippy::useless_conversion,
            reason = "`time_t` is 32 bits on some systems"
        )]
        let current = is_current(issued.into(), until.into(), std::time::SystemTime::now());
        if status == sys::GNUTLS_OCSP_CERT_GOOD as c_uint && !(current && self.vouched(&resp, cert))
        {
            return Stapled::Unverified;
        }
        Stapled::Status(status)
    }

    fn native(&self) -> TlsNative<'_> {
        let s = self.0.cast();
        // SAFETY: a `gnutls_session_t` GnuTLS made, the library `GnuTls`
        // names, which the backend's session holds while its connection
        // lives and frees as it drops.
        unsafe { TlsNative::new(TlsKind::GnuTls, s, Some(s)) }
    }

    fn fresh_quic(&self) -> Option<curl_core::tls::FreshQuicTls<'_>> {
        if self.1.replace(true) {
            return None;
        }
        // SAFETY: a `gnutls_session_t`, as `native` says, which no call has
        // talked through and no QUIC library was set up on (`self.1`, set
        // by each); no other connection holds it, and borrowed from
        // `self`, it lives, and no call through `&mut self` runs, while
        // the token does.
        Some(unsafe { curl_core::tls::FreshQuicTls::new(self.native()) })
    }

    fn lend(&mut self) -> curl_core::tls::LentQuicTls<'_> {
        // SAFETY: a `gnutls_session_t`, as `native` says, this session's
        // own, made for its one connection, which nothing else holds;
        // borrowed from `self`, it lives while the loan does.
        unsafe { curl_core::tls::LentQuicTls::new(self.native()) }
    }
}

impl Session {
    /// Whether `resp`, the status the peer stapled for `cert`, its own, is
    /// signed for the certificate's issuer: the one whose key signed the
    /// certificate, among those the peer showed and those trusted. Asked of
    /// this one status, whether or not the peer is verified: what the
    /// library says of statuses is of the whole chain's.
    fn vouched(&self, resp: &Ocsp, cert: &Cert) -> bool {
        use crate::library::{Cert as _, Gnutls as _, Session as _};
        let shown = self.peers().into_iter().flatten().any(|der| {
            Real.cert().is_ok_and(|mut issuer| {
                issuer.import(der, Format::Der) == 0 && signed_for(resp, cert, issuer.0.as_ptr())
            })
        });
        shown
            || self
                .trusted_issuer(cert)
                .is_some_and(|issuer| signed_for(resp, cert, issuer))
    }

    /// The issuer of `cert` among the certificates the session trusts, by
    /// name; the credentials' own, which live as long as the session.
    fn trusted_issuer(&self, cert: &Cert) -> Option<sys::gnutls_x509_crt_t> {
        let mut creds = ptr::null_mut();
        // SAFETY: the session, and a pointer to fill in with the
        // credentials it was given, which it does not own.
        let rc = unsafe {
            sys::gnutls_credentials_get(self.s(), sys::GNUTLS_CRD_CERTIFICATE, &mut creds)
        };
        if rc < 0 || creds.is_null() {
            return None;
        }
        let mut issuer = ptr::null_mut();
        // SAFETY: the certificate credentials, the certificate, and a
        // pointer to fill in with one of the credentials' own, as no flag
        // asks for a copy.
        let rc = unsafe {
            sys::gnutls_certificate_get_issuer(creds.cast(), cert.0.as_ptr(), &mut issuer, 0)
        };
        (rc >= 0 && !issuer.is_null()).then_some(issuer)
    }
}

/// How long a status that does not say when the next comes is believed, as
/// the library has it (`MAX_OCSP_VALIDITY_SECS`).
const OPEN_STATUS_SECS: i64 = 15 * 24 * 60 * 60;

/// How far a clock here may be behind the one a status is dated by, as the
/// OpenSSL backend allows: a status staples as soon as it is issued.
const CLOCK_SKEW_SECS: i64 = 300;

/// Whether a status issued at `issued` and good until `until`, if it says,
/// is in date `now`. Each is in seconds since 1970, and -1 where the
/// status has none.
fn is_current(issued: i64, until: i64, now: std::time::SystemTime) -> bool {
    let Some(now) = now
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
    else {
        return false;
    };
    let until = match until {
        -1 => issued.saturating_add(OPEN_STATUS_SECS),
        until => until,
    };
    issued != -1 && issued <= now.saturating_add(CLOCK_SKEW_SECS) && now <= until
}

/// Whether `issuer`'s key signed `cert`, and `issuer`, or one it lets sign
/// statuses, signed `resp`. When either certificate is valid is not asked:
/// that is the peer's verification's.
///
/// `issuer` is a live certificate, made here or the credentials' own.
fn signed_for(resp: &Ocsp, cert: &Cert, issuer: sys::gnutls_x509_crt_t) -> bool {
    let flags = sys::GNUTLS_VERIFY_ALLOW_X509_V1_CA_CRT
        | sys::GNUTLS_VERIFY_DISABLE_TIME_CHECKS
        | sys::GNUTLS_VERIFY_DISABLE_TRUSTED_TIME_CHECKS;
    let mut status: c_uint = 0;
    // SAFETY: two live certificates, the second as a list of one, and the
    // status to fill in.
    let rc =
        unsafe { sys::gnutls_x509_crt_verify(cert.0.as_ptr(), &issuer, 1, flags, &mut status) };
    if rc < 0 || status != 0 {
        return false;
    }
    let mut why: c_uint = 0;
    // SAFETY: the response, the issuer, and the reasons to fill in.
    let rc = unsafe { sys::gnutls_ocsp_resp_verify_direct(resp.0, issuer, &mut why, 0) };
    rc >= 0 && why == 0
}

/// An OCSP response the library made, deinitialised as it goes.
struct Ocsp(sys::gnutls_ocsp_resp_t);

impl Drop for Ocsp {
    fn drop(&mut self) {
        // SAFETY: made by `gnutls_ocsp_resp_init`, once.
        unsafe { sys::gnutls_ocsp_resp_deinit(self.0) };
    }
}

/// A certificate the library made, deinitialised as it goes.
pub(crate) struct Cert(
    NonNull<sys::gnutls_x509_crt_int>,
    /// Held for its drop, after the certificate's.
    Started,
);

impl Drop for Cert {
    fn drop(&mut self) {
        // SAFETY: made by `gnutls_x509_crt_init`, once.
        unsafe { sys::gnutls_x509_crt_deinit(self.0.as_ptr()) };
    }
}

/// A datum the library allocated, freed as it goes.
struct Owned(sys::gnutls_datum_t);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the library's `free`, a variable it always sets.
        let free = unsafe { sys::gnutls_free }.expect("the library sets its free function");
        // SAFETY: bytes the library allocated, freed once.
        unsafe { free(self.0.data.cast()) };
    }
}

/// The text of a distinguished name the library writes, copied.
fn dn_text(rc: c_int, d: sys::gnutls_datum_t) -> Result<Vec<u8>, Rc> {
    if rc != 0 {
        return Err(rc);
    }
    let owned = Owned(d);
    // SAFETY: the library's bytes, alive until `owned` goes.
    let bytes = unsafe { datum(&owned.0) };
    let mut v = Vec::new();
    v.try_extend_from_slice(bytes)
        .map_err(|_| sys::GNUTLS_E_SHORT_MEMORY_BUFFER)?;
    Ok(v)
}

/// A public key the library made, deinitialised as it goes.
struct Pubkey(sys::gnutls_pubkey_t);

impl Drop for Pubkey {
    fn drop(&mut self) {
        // SAFETY: made by `gnutls_pubkey_init`, once.
        unsafe { sys::gnutls_pubkey_deinit(self.0) };
    }
}

impl library::Cert for Cert {
    fn import(&mut self, data: &[u8], f: Format) -> Rc {
        let Ok(size) = c_uint::try_from(data.len()) else {
            return sys::GNUTLS_E_SHORT_MEMORY_BUFFER;
        };
        let d = sys::gnutls_datum_t {
            data: data.as_ptr().cast_mut(),
            size,
        };
        // SAFETY: the certificate and `size` bytes the library only reads.
        unsafe { sys::gnutls_x509_crt_import(self.0.as_ptr(), &d, format(f)) }
    }

    fn common_name<'b>(&self, buf: &'b mut [u8; 65]) -> Result<&'b [u8], Rc> {
        let mut size = buf.len();
        // SAFETY: the certificate, a C string, and `size` bytes of room.
        let rc = unsafe {
            sys::gnutls_x509_crt_get_dn_by_oid(
                self.0.as_ptr(),
                sys::GNUTLS_OID_X520_COMMON_NAME.as_ptr(),
                0,
                0,
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(CStr::from_bytes_until_nul(buf).map_or(&buf[..], CStr::to_bytes))
    }

    fn expiration(&self) -> i64 {
        // SAFETY: the certificate.
        let t = unsafe { sys::gnutls_x509_crt_get_expiration_time(self.0.as_ptr()) };
        #[allow(
            clippy::useless_conversion,
            reason = "`time_t` is 32 bits on some systems"
        )]
        i64::from(t)
    }

    fn activation(&self) -> i64 {
        // SAFETY: the certificate.
        let t = unsafe { sys::gnutls_x509_crt_get_activation_time(self.0.as_ptr()) };
        #[allow(
            clippy::useless_conversion,
            reason = "`time_t` is 32 bits on some systems"
        )]
        i64::from(t)
    }

    fn matches_host(&self, name: &CStr) -> bool {
        // SAFETY: the certificate and a C string.
        unsafe { sys::gnutls_x509_crt_check_hostname(self.0.as_ptr(), name.as_ptr()) != 0 }
    }

    fn issued_by(&self, issuer: &Cert) -> bool {
        // SAFETY: two certificates.
        let rc = unsafe { sys::gnutls_x509_crt_check_issuer(self.0.as_ptr(), issuer.0.as_ptr()) };
        // C reads the unsigned answer as an int, `rc <= 0` failing.
        c_int::try_from(rc).is_ok_and(|rc| rc > 0)
    }

    fn key_algorithm(&self) -> Option<&'static [u8]> {
        let mut bits: c_uint = 0;
        // SAFETY: the certificate, and the size to fill in.
        let algo = unsafe { sys::gnutls_x509_crt_get_pk_algorithm(self.0.as_ptr(), &mut bits) };
        // SAFETY: any number; the library's static text or null.
        let name = unsafe { sys::gnutls_pk_algorithm_get_name(algo) };
        // SAFETY: as above.
        unsafe { c_text(name) }
    }

    fn version(&self) -> i32 {
        // SAFETY: the certificate.
        unsafe { sys::gnutls_x509_crt_get_version(self.0.as_ptr()) }
    }

    fn subject(&self) -> Result<Vec<u8>, Rc> {
        let mut d = sys::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: the certificate, and a datum it fills with its own
        // allocation.
        let rc = unsafe { sys::gnutls_x509_crt_get_dn2(self.0.as_ptr(), &mut d) };
        dn_text(rc, d)
    }

    fn issuer(&self) -> Result<Vec<u8>, Rc> {
        let mut d = sys::gnutls_datum_t {
            data: ptr::null_mut(),
            size: 0,
        };
        // SAFETY: as above.
        let rc = unsafe { sys::gnutls_x509_crt_get_issuer_dn2(self.0.as_ptr(), &mut d) };
        dn_text(rc, d)
    }

    fn public_key(&self) -> Option<Vec<u8>> {
        let mut k = ptr::null_mut();
        // SAFETY: a pointer to fill in.
        if unsafe { sys::gnutls_pubkey_init(&mut k) } < 0 || k.is_null() {
            return None;
        }
        let key = Pubkey(k);
        // SAFETY: the key and the certificate.
        if unsafe { sys::gnutls_pubkey_import_x509(key.0, self.0.as_ptr(), 0) } < 0 {
            return None;
        }
        let mut len1 = 0usize;
        // SAFETY: the key; no buffer, so only the size.
        let rc = unsafe {
            sys::gnutls_pubkey_export(key.0, sys::GNUTLS_X509_FMT_DER, ptr::null_mut(), &mut len1)
        };
        if rc != sys::GNUTLS_E_SHORT_MEMORY_BUFFER || len1 == 0 {
            return None;
        }
        let mut der: Vec<u8> = Vec::new();
        der.try_reserve_exact(len1).ok()?;
        let mut len2 = len1;
        // SAFETY: room for `len1` bytes, as asked.
        let rc = unsafe {
            sys::gnutls_pubkey_export(
                key.0,
                sys::GNUTLS_X509_FMT_DER,
                der.as_mut_ptr().cast(),
                &mut len2,
            )
        };
        if rc < 0 || len1 != len2 {
            return None;
        }
        // SAFETY: the library wrote `len2` bytes from the start.
        unsafe { der.set_len(len2) };
        Some(der)
    }
}

#[cfg(test)]
mod tests {
    use curl_alloc::TryArc;
    use curl_core::conn::io::Recv;
    use curl_core::error::ErrorKind;
    use curl_core::options::{CaSetting, ColdGroup as _, TlsOptions};
    use curl_core::tls::{
        Alpn, CaDefaults, Kept, Shaken, TlsIdentity, TlsIo, TlsOrigin, TlsPeer, TlsPeerKind,
        TlsSession as _, TlsShared, Wire,
    };
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::sign::Signer;
    use openssl::ssl::{Ssl, SslContext, SslMethod, SslStream, SslVersion};
    use openssl::x509::extension::BasicConstraints;
    use openssl::x509::{X509, X509Name};

    use super::*;
    use crate::library::{Call, Gnutls as _, IoResult, Reach, Session as _};

    /// A session is fresh for a QUIC library's setup once: what vouches
    /// that no handshake has used it is the session's own state, whatever
    /// its caller does.
    #[test]
    fn a_session_is_fresh_for_quic_once() {
        let s = Real.session(sys::GNUTLS_CLIENT).unwrap();
        assert!(s.fresh_quic().is_some());
        assert!(s.fresh_quic().is_none(), "once");
    }

    /// The goodbye is over once said: the library is not to wait for the
    /// peer's, which would hold the close back (curl/curl#24401). A session
    /// with no handshake yet says it in clear text.
    #[test]
    #[cfg_attr(miri, ignore = "calls GnuTLS")]
    fn the_goodbye_waits_for_none_from_the_peer() {
        let id = TlsIdentity::for_tests(
            true,
            true,
            TlsOptions::NONE,
            CaDefaults::NONE,
            TlsOrigin::First,
        );
        let id = TryArc::try_new(id).unwrap();
        let mut s = Real.session(sys::GNUTLS_CLIENT).unwrap();
        assert_eq!(s.default_priority(), 0);
        s.hook();
        let wire = Wire::default();
        let rc = TlsIo::testing(&id, b"example.com", &mut Kept::new(), &wire, |io| {
            s.bye(&mut Call {
                io: Reach::Stream(io),
                io_result: IoResult::Ok,
                trust: None,
                trust_ready: true,
                life: None,
                keylog: None,
                alpn: None,
                quic_params: None,
            })
        });
        assert_eq!(rc, 0);
        // An alert record: a warning, close_notify.
        let sent = wire.sent();
        assert_eq!((sent[0], &sent[3..]), (21, &[0, 2, 1, 0][..]), "{sent:?}");
    }

    /// The server's end of `Wire`: reads what the client sent, from the
    /// `usize`th byte on.
    struct Far<'w>(&'w Wire, usize);

    impl std::io::Read for Far<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let sent = self.0.sent();
            let n = buf.len().min(sent.len() - self.1);
            if n == 0 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            buf[..n].copy_from_slice(&sent[self.1..self.1 + n]);
            self.1 += n;
            Ok(n)
        }
    }

    impl std::io::Write for Far<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.incoming.lock().unwrap().extend(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// An OpenSSL server of `version` alone, with a certificate it signed
    /// itself.
    fn server(version: SslVersion) -> SslContext {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_text("CN", "example.com").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
        ctx.set_min_proto_version(Some(version)).unwrap();
        ctx.set_max_proto_version(Some(version)).unwrap();
        ctx.set_certificate(&cert.build()).unwrap();
        ctx.set_private_key(&key).unwrap();
        ctx.build()
    }

    /// The library hands the hook a ticket's message whole before it
    /// handles it, not after: an OpenSSL server's tickets are kept for the
    /// two hours it says, not the day of one that does not say, nor for
    /// what the bytes left of the message would read as.
    #[test]
    #[cfg_attr(miri, ignore = "calls GnuTLS")]
    fn a_real_ticket_is_kept_as_long_as_its_server_says() {
        for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
            let mut id = TlsIdentity::for_tests(
                false,
                false,
                TlsOptions::NONE,
                CaDefaults::NONE,
                TlsOrigin::First,
            );
            id.options.session_cache = true;
            let id = TryArc::try_new(id).unwrap();
            let peer = TlsPeer {
                name: b"example.com",
                kind: TlsPeerKind::Name,
                port: 443,
                early_data: false,
                ech_configs: None,
            };
            let shared = TlsShared::testing();
            let mut client =
                crate::session::Session::new(&Real, &id, &peer, Alpn::Http11, &shared, None)
                    .unwrap();
            let wire = Wire::default();
            let mut kept = Kept::new();
            let ctx = server(version);
            let mut server = SslStream::new(Ssl::new(&ctx).unwrap(), Far(&wire, 0)).unwrap();
            let (mut near, mut far) = (false, false);
            for _ in 0..10 {
                near = near
                    || TlsIo::testing(&id, b"example.com", &mut kept, &wire, |io| {
                        matches!(client.handshake(io).unwrap(), Shaken::Done(_))
                    });
                far = far || server.accept().is_ok();
            }
            assert!(near && far, "{version:?}: {:#?}", kept.notes.0);
            // TLS 1.3's tickets come after the handshake.
            let mut buf = [0u8; 8];
            let valid = TlsIo::testing(&id, b"example.com", &mut kept, &wire, |io| {
                assert!(matches!(client.recv(io, &mut buf), Ok(Recv::WouldBlock)));
                io.take_session().map(|t| t.valid_until())
            });
            assert_eq!(valid, Some(7200), "{version:?}: {:#?}", kept.notes.0);
        }
    }
    /// A key, and a certificate of it for `name`, signed by `issuer` or by
    /// itself.
    fn issue(
        name: &str,
        serial: u32,
        issuer: Option<&(PKey<Private>, X509)>,
    ) -> (PKey<Private>, X509) {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(issuer.map_or(&subject, |(_, c)| c.subject_name()))
            .unwrap();
        cert.set_pubkey(&key).unwrap();
        // The tests' clock is at 0, the library's is not: good by either.
        cert.set_not_before(&Asn1Time::from_unix(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        if issuer.is_none() {
            let ca = BasicConstraints::new().critical().ca().build().unwrap();
            cert.append_extension(ca).unwrap();
        }
        cert.sign(issuer.map_or(&key, |(k, _)| k), MessageDigest::sha256())
            .unwrap();
        (key, cert.build())
    }

    /// The content of the DER element `der` starts with, as its place in it.
    fn element(der: &[u8]) -> std::ops::Range<usize> {
        let short = usize::from(der[1]);
        let (head, len) = match short.checked_sub(0x80) {
            None => (2, short),
            Some(n) => (
                2 + n,
                der[2..2 + n]
                    .iter()
                    .fold(0, |len, &b| len << 8 | usize::from(b)),
            ),
        };
        head..head + len
    }

    /// `status`, as `ca` signed it, issued in 2020 and good until 2021, and
    /// signed again.
    fn backdated(mut status: Vec<u8>, ca: &PKey<Private>) -> Vec<u8> {
        // The response's status, then its type and the response itself in
        // an octet string.
        let mut at = element(&status).start;
        at += element(&status[at..]).end;
        at += element(&status[at..]).start;
        at += element(&status[at..]).start;
        at += element(&status[at..]).end;
        at += element(&status[at..]).start;
        at += element(&status[at..]).start;
        // What is signed, how, and the signature, after a bit string's
        // count of unused bits.
        let signed = at..at + element(&status[at..]).end;
        let how = signed.end + element(&status[signed.end..]).end;
        let bits = element(&status[how..]);
        let signature = how + bits.start + 1..how + bits.end;
        // When it was made, issued, and is good until: `YYYY...Z` each.
        let times: Vec<usize> = (signed.start..=signed.end - 17)
            .filter(|&i| status[i..].starts_with(&[0x18, 0x0f]) && status[i + 16] == b'Z')
            .collect();
        assert_eq!(times.len(), 3);
        status[times[1] + 2..][..4].copy_from_slice(b"2020");
        status[times[2] + 2..][..4].copy_from_slice(b"2021");
        // A signature's length varies: until one takes the other's place.
        for _ in 0..1000 {
            let mut signer = Signer::new(MessageDigest::sha256(), ca).unwrap();
            let new = signer.sign_oneshot_to_vec(&status[signed.clone()]).unwrap();
            if new.len() == signature.len() {
                status[signature].copy_from_slice(&new);
                return status;
            }
        }
        panic!("no signature of {} bytes", signature.len());
    }

    /// The status the `openssl` command's responder gives of `cert`, which
    /// `ca` issued: good, or `revoked`, and signed by `signer`.
    fn status(
        tag: &str,
        cert: &X509,
        ca: &X509,
        signer: &(PKey<Private>, X509),
        revoked: bool,
    ) -> Vec<u8> {
        let file = |name: &str, bytes: &[u8]| {
            let path = std::env::temp_dir().join(format!(
                "curl-gnutls-status-{}-{tag}-{name}",
                std::process::id()
            ));
            std::fs::write(&path, bytes).unwrap();
            path.into_os_string().into_string().unwrap()
        };
        let cert = file("cert.pem", &cert.to_pem().unwrap());
        let ca = file("ca.pem", &ca.to_pem().unwrap());
        let signer_cert = file("signer.pem", &signer.1.to_pem().unwrap());
        let signer_key = file("signer.key", &signer.0.private_key_to_pem_pkcs8().unwrap());
        let line = if revoked {
            "R\t400101000000Z\t240101000000Z\t02\tunknown\t/CN=example.com\n"
        } else {
            "V\t400101000000Z\t\t02\tunknown\t/CN=example.com\n"
        };
        let index = file("index.txt", line.as_bytes());
        let (req, resp) = (file("req.der", b""), file("resp.der", b""));
        let asks = ["-issuer", &ca, "-cert", &cert, "-no_nonce", "-reqout", &req];
        let answers = [
            "-index",
            &index,
            "-rsigner",
            &signer_cert,
            "-rkey",
            &signer_key,
            "-CA",
            &ca,
            "-reqin",
            &req,
            "-respout",
            &resp,
            "-ndays",
            "5",
        ];
        for args in [&asks[..], &answers[..]] {
            let out = std::process::Command::new("openssl")
                .arg("ocsp")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }
        let status = std::fs::read(&resp).unwrap();
        for f in [cert, ca, signer_cert, signer_key, index, req, resp] {
            std::fs::remove_file(f).unwrap();
        }
        status
    }

    /// A status is in date from when it was issued until the next is due,
    /// or for 15 days where it does not say; from five minutes before, as
    /// a clock here may be slow.
    #[test]
    fn a_status_is_in_date_from_its_issue_until_the_next() {
        let day = 24 * 60 * 60;
        let now: i64 = 1_000 * day;
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(now.unsigned_abs());
        for (issued, until, current) in [
            (now, now, true),
            (now - day, now + day, true),
            (now + 300, now + day, true),
            (now + 301, now + day, false),
            (now - day, now - 1, false),
            (now - 15 * day, -1, true),
            (now - 15 * day - 1, -1, false),
            (-1, now + day, false),
            (-1, -1, false),
        ] {
            assert_eq!(is_current(issued, until, at), current, "{issued} {until}");
        }
        let before = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert!(!is_current(0, now, before), "a clock before 1970");
    }

    /// A stapled status counts only if it verifies, whether or not the peer
    /// is verified: signed for whoever's key signed the peer's certificate,
    /// and in date.
    #[test]
    #[cfg_attr(miri, ignore = "calls GnuTLS")]
    fn a_stapled_status_counts_only_if_it_verifies() {
        let ca = issue("a CA", 1, None);
        let own = issue("example.com", 2, Some(&ca));
        let stranger = issue("a CA", 1, None);
        let of = |tag, signer, revoked| status(tag, &own.1, &ca.1, signer, revoked);
        let good = of("good", &ca, false);
        let revoked = of("revoked", &ca, true);
        let forged = of("forged", &stranger, false);
        let old = backdated(good.clone(), &ca.0);
        const FAILED: &str = "OCSP response verification failed";
        let trusted = std::env::temp_dir().join(format!("curl-gnutls-ca-{}", std::process::id()));
        std::fs::write(&trusted, ca.1.to_pem().unwrap()).unwrap();
        // The status, the CA shown after the peer's certificate, whether
        // the peer is verified, and what is said of the failure.
        for (name, status, shown, verify, why) in [
            ("good", &good, Some(&ca.1), false, None),
            ("good, verified", &good, Some(&ca.1), true, None),
            ("good, CA not shown", &good, None, true, None),
            ("good, issuer unknown", &good, None, false, Some(FAILED)),
            (
                "revoked",
                &revoked,
                Some(&ca.1),
                false,
                Some("peer certificate is revoked"),
            ),
            ("forged", &forged, Some(&ca.1), false, Some(FAILED)),
            (
                "forged, its CA shown",
                &forged,
                Some(&stranger.1),
                false,
                Some(FAILED),
            ),
            (
                "forged, its CA shown, verified",
                &forged,
                Some(&stranger.1),
                true,
                Some(FAILED),
            ),
            ("out of date", &old, Some(&ca.1), false, Some(FAILED)),
        ] {
            let mut id = TlsIdentity::for_tests(
                verify,
                false,
                TlsOptions::NONE,
                CaDefaults::NONE,
                TlsOrigin::First,
            );
            id.options.verify_status = true;
            id.options.ca_file = CaSetting::Given(trusted.to_str().unwrap().as_bytes().to_vec());
            let id = TryArc::try_new(id).unwrap();
            let peer = TlsPeer {
                name: b"example.com",
                kind: TlsPeerKind::Name,
                port: 443,
                early_data: false,
                ech_configs: None,
            };
            let mut client = crate::session::Session::new(
                &Real,
                &id,
                &peer,
                Alpn::Http11,
                &TlsShared::testing(),
                None,
            )
            .unwrap();
            let wire = Wire::default();
            let mut kept = Kept::new();
            let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
            ctx.set_certificate(&own.1).unwrap();
            ctx.set_private_key(&own.0).unwrap();
            if let Some(shown) = shown {
                ctx.add_extra_chain_cert(shown.clone()).unwrap();
            }
            let status = status.clone();
            ctx.set_status_callback(move |ssl| {
                ssl.set_ocsp_status(&status).unwrap();
                Ok(true)
            })
            .unwrap();
            let mut server =
                SslStream::new(Ssl::new(&ctx.build()).unwrap(), Far(&wire, 0)).unwrap();
            let mut came = None;
            for _ in 0..10 {
                came = TlsIo::testing(&id, b"example.com", &mut kept, &wire, |io| {
                    match client.handshake(io) {
                        Ok(Shaken::Done(_)) => Some(Ok(())),
                        Ok(_) => None,
                        Err(e) => Some(Err(e)),
                    }
                });
                if came.is_some() {
                    break;
                }
                let _ = server.accept();
            }
            let notes = format!("{name}: {:#?}", kept.notes.0);
            // Verified, the library may fail the peer for its status first.
            match (why, came.expect("the handshake ends")) {
                (None, came) => assert_eq!(came, Ok(()), "{notes}"),
                (Some(why), came) => {
                    assert_eq!(came, Err(ErrorKind::SslInvalidcertstatus), "{notes}");
                    assert!(kept.notes.0.iter().any(|n| n.ends_with(why)), "{notes}");
                }
            }
        }
        std::fs::remove_file(&trusted).unwrap();
    }

    /// The PEM revocation list of `ca`, naming the certificates of the
    /// serial numbers `revoked`, its next due as `until`, a `UTCTime`.
    fn revocations(ca: &(PKey<Private>, X509), revoked: &[u8], until: &str) -> Vec<u8> {
        let der = |tag: u8, parts: &[&[u8]]| {
            let content = parts.concat();
            let len = u16::try_from(content.len()).unwrap().to_be_bytes();
            [&[tag, 0x82][..], &len, &content].concat()
        };
        let when = |t: &str| [&[0x17, 13][..], t.as_bytes()].concat();
        // ECDSA with SHA-256.
        let how = [0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
        let named: Vec<u8> = revoked
            .iter()
            .flat_map(|&serial| der(0x30, &[&[2, 1, serial], &when("200101000000Z")]))
            .collect();
        let named = if named.is_empty() {
            named
        } else {
            der(0x30, &[&named])
        };
        let tbs = der(
            0x30,
            &[
                &[2, 1, 1],
                &how,
                &ca.1.subject_name().to_der().unwrap(),
                &when("200101000000Z"),
                &when(until),
                &named,
            ],
        );
        let mut signer = Signer::new(MessageDigest::sha256(), &ca.0).unwrap();
        let signature = signer.sign_oneshot_to_vec(&tbs).unwrap();
        let list = der(0x30, &[&tbs, &how, &der(3, &[&[0], &signature])]);
        let text = openssl::base64::encode_block(&list);
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|l| std::str::from_utf8(l).unwrap())
            .collect();
        format!(
            "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
            lines.join("\n")
        )
        .into_bytes()
    }

    /// The peer is checked against the revocation list, one past its next
    /// update failing it: it may lack a certificate revoked since. The
    /// test's time of day is the start of 1970.
    #[test]
    #[cfg_attr(miri, ignore = "calls GnuTLS")]
    fn a_revocation_list_out_of_date_fails_verification() {
        let ca = issue("a CA", 1, None);
        let own = issue("example.com", 2, Some(&ca));
        let other = issue("another CA", 1, None);
        let file = |name: &str| {
            std::env::temp_dir().join(format!("curl-gnutls-crl-{}-{name}", std::process::id()))
        };
        let (trusted, listed) = (file("ca.pem"), file("crl.pem"));
        std::fs::write(&trusted, ca.1.to_pem().unwrap()).unwrap();
        let failed = |why| {
            Some((
                ErrorKind::PeerFailedVerification,
                format!("SSL certificate verification failed: {why}. "),
            ))
        };
        let expired = failed("certificate revocation list has expired");
        for (name, list, why) in [
            ("in date", revocations(&ca, &[], "400101000000Z"), None),
            (
                "revoked",
                revocations(&ca, &[2], "400101000000Z"),
                failed("certificate error, no details available"),
            ),
            (
                "out of date",
                revocations(&ca, &[], "600101000000Z"),
                expired,
            ),
            (
                "another's, out of date",
                revocations(&other, &[], "600101000000Z"),
                None,
            ),
            (
                "no list",
                b"-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n".to_vec(),
                Some((ErrorKind::SslCrlBadfile, "error reading CRL file".into())),
            ),
        ] {
            std::fs::write(&listed, list).unwrap();
            let mut id = TlsIdentity::for_tests(
                true,
                false,
                TlsOptions::NONE,
                CaDefaults::NONE,
                TlsOrigin::First,
            );
            id.options.ca_file = CaSetting::Given(trusted.to_str().unwrap().into());
            id.options.crl_file = Some(listed.to_str().unwrap().into());
            let id = TryArc::try_new(id).unwrap();
            let peer = TlsPeer {
                name: b"example.com",
                kind: TlsPeerKind::Name,
                port: 443,
                early_data: false,
                ech_configs: None,
            };
            let shared = TlsShared::testing();
            let mut client =
                crate::session::Session::new(&Real, &id, &peer, Alpn::Http11, &shared, None)
                    .unwrap();
            let wire = Wire::default();
            let mut kept = Kept::new();
            let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
            ctx.set_certificate(&own.1).unwrap();
            ctx.set_private_key(&own.0).unwrap();
            let mut server =
                SslStream::new(Ssl::new(&ctx.build()).unwrap(), Far(&wire, 0)).unwrap();
            let mut came = None;
            for _ in 0..10 {
                came = TlsIo::testing(&id, b"example.com", &mut kept, &wire, |io| {
                    match client.handshake(io) {
                        Ok(Shaken::Done(_)) => Some(Ok(())),
                        Ok(_) => None,
                        Err(e) => Some(Err(e)),
                    }
                });
                if came.is_some() {
                    break;
                }
                let _ = server.accept();
            }
            let notes = &kept.notes.0;
            let came = came.expect("the handshake ends");
            assert_eq!(
                came.err(),
                why.as_ref().map(|(k, _)| *k),
                "{name}: {notes:#?}"
            );
            if let Some((_, why)) = why {
                assert!(
                    notes
                        .iter()
                        .any(|n| n.starts_with("fail: ") && n.contains(&why)),
                    "{name}: {notes:#?}"
                );
            }
        }
        for f in [trusted, listed] {
            std::fs::remove_file(f).unwrap();
        }
    }
}
