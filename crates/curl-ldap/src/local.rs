//! LDAP from libldap as `lib/ldap.c` drives it: a session of the
//! library's own to the host and port (`ldap_init`), each call waiting
//! for its answer (`ldap_simple_bind_s`, `ldap_sasl_bind_s`), and the
//! messages of the search's answer waited for in turn (`ldap_result`). The way C's build takes where
//! libldap has no `ldap_init_fd`, as macOS's LDAP.framework.

#![allow(unsafe_code)]
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

use core::cell::Cell;
use core::ffi::{CStr, c_char, c_int, c_void};
use core::marker::PhantomData;
use core::ptr;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryVec as _};
use curl_core::ldap::{
    Answer, Attribute, Code, Entries, Local, LocalCalls, LocalSession, LocalUrl, Mech, MsgId,
    NoName, OpenLdapSession, Opened, OwnFailure, RequireCert, Search, StartTls, UrlError, Version,
};

use crate::common::{self, CSearch, Pace, bytes, scope_number, terminated};
use crate::sys;

/// libldap, as `lib/ldap.c` drives it.
#[derive(Debug)]
pub struct Legacy;

/// The library each handle speaks LDAP with, this way.
pub static LEGACY: Legacy = Legacy;

/// The library's version, as `curl -V` names it (`Curl_ldap_version`):
/// its vendor's name and its number; Apple's fork named `AppleLDAP`
/// without asking it, as the asking may go to the network and its number
/// is the same 2.4.28 on every release (upstream 7f351e1163).
pub fn version() -> &'static str {
    static WORDS: common::Words = common::Words::new();
    // SAFETY: a constant C defines.
    if unsafe { sys::curl_ldap_apple } != 0 {
        return "AppleLDAP";
    }
    common::version(&WORDS, "", "LDAP/1")
}

/// The most a server may send in one call of the library's, which ends
/// with the first message it waits for: all it reads meanwhile, it keeps.
/// Far past any answer's, whose messages are held to 256 KiB each, and
/// past the hundreds of thousands of notices a server may send unasked.
/// What a search finds is read a message a call, and has no such end.
const MOST_IN_A_CALL: usize = 8 * 1024 * 1024;

/// The server sent more than `MOST_IN_A_CALL`: no code of the library's.
const FLOODED: Code = Code(-1000);

/// A parameter the library could not be given (`LDAP_PARAM_ERROR`).
const PARAM_ERROR: Code = Code(-9);

impl Local for Legacy {
    fn vendor(&self) -> (&'static str, i32) {
        // SAFETY: a C string C defines, which lives as the program does.
        let name = unsafe { CStr::from_ptr((&raw const sys::curl_ldap_vendor_name).cast()) };
        let name = name.to_str().expect("the library names itself in ASCII");
        // SAFETY: a constant C defines.
        (name, unsafe { sys::curl_ldap_vendor_version })
    }

    fn parse_url(&self, url: &LocalUrl<'_>) -> Result<Search, UrlError> {
        common::parse_url(url.text)
    }

    fn describe(&self, code: Code) -> &'static [u8] {
        if code == FLOODED {
            return b"The server sent too much without answering";
        }
        common::describe(code)
    }

    fn own_failure(&self, code: Code) -> Option<OwnFailure> {
        match code {
            Code::NO_MEMORY => Some(OwnFailure::NoMemory),
            Code(sys::LDAP_SERVER_DOWN) => Some(OwnFailure::ServerDown),
            Code(sys::LDAP_TIMEOUT) => Some(OwnFailure::TimedOut),
            FLOODED => Some(OwnFailure::Flooded),
            _ => None,
        }
    }

    fn has_sasl(&self) -> bool {
        true
    }

    /// The session is told to speak TLS by its options
    /// (`LDAP_OPT_X_TLS`, which the library's headers always have), after
    /// it is made.
    fn open(&self, host: &[u8], port: u16, _secured: bool) -> Result<LocalSession, Opened> {
        let host = match terminated(host) {
            Ok(Some(host)) => host,
            // A name with a NUL reaches no host.
            Ok(None) => return Err(Opened::Refused),
            Err(OutOfMemory) => return Err(Opened::OutOfMemory),
        };
        // SAFETY: a C string; the library copies it.
        let ld = unsafe { sys::ldap_init(host.as_ptr().cast::<c_char>(), c_int::from(port)) };
        if ld.is_null() {
            return Err(Opened::Refused);
        }
        // A session or a box that cannot be made frees the library's.
        let session = Session::new(ld).map_err(|OutOfMemory| Opened::OutOfMemory)?;
        match curl_alloc::try_box(session) {
            Ok(b) => Ok(LocalSession::OpenLdap(b)),
            Err(OutOfMemory) => Err(Opened::OutOfMemory),
        }
    }
}

/// A session the library made (`ldap_init`), unbound as it is dropped.
#[derive(Debug)]
struct Session {
    ld: *mut sys::LDAP,
    /// What its layer counts by; the layer goes as the session is unbound.
    meter: Box<Meter>,
}

// SAFETY: a session is the library's alone and reached only through
// `&mut self`, so by one thread at a time, and so is its meter, which only
// its own calls read; libldap keeps no session in a thread's own storage.
unsafe impl Send for Session {}

/// How much more the server may send in the call under way.
#[derive(Debug)]
struct Meter {
    left: Cell<usize>,
    /// The call under way ran `left` to zero, so the library was told its
    /// connection ended; cleared when the next call starts, as `left` is.
    flooded: Cell<bool>,
    pace: Pace,
}

impl Session {
    /// The session `ld`, what it reads metered; freed if that fails.
    fn new(ld: *mut sys::LDAP) -> Result<Session, OutOfMemory> {
        let meter = curl_alloc::try_box(Meter {
            left: Cell::new(MOST_IN_A_CALL),
            flooded: Cell::new(false),
            pace: Pace::default(),
        });
        let Ok(meter) = meter else {
            // SAFETY: a live session, freed once.
            unsafe { sys::ldap_unbind_s(ld) };
            return Err(OutOfMemory);
        };
        let session = Session { ld, meter };
        session.put(&raw const METERED, sys::LBER_SBIOD_LEVEL_PROVIDER + 1)?;
        session.put(&raw const PACED, sys::LBER_SBIOD_LEVEL_APPLICATION)?;
        Ok(session)
    }

    /// Put `layer`, one of this module's, on the session at `level`.
    fn put(&self, layer: *const sys::Sockbuf_IO, level: c_int) -> Result<(), OutOfMemory> {
        let sb = self.sockbuf().ok_or(OutOfMemory)?;
        let meter = ptr::from_ref::<Meter>(&self.meter).cast_mut();
        // SAFETY: the session's buffer; a layer that lives as the program
        // does; the meter, in a box the session keeps until the layer is
        // gone. The library makes a record of it, or has no memory to.
        let rc =
            unsafe { sys::ber_sockbuf_add_io(sb, layer.cast_mut(), level, meter.cast::<c_void>()) };
        if rc == 0 { Ok(()) } else { Err(OutOfMemory) }
    }

    /// The buffer the session reads and writes through
    /// (`LDAP_OPT_SOCKBUF`), its own from the start to the end.
    fn sockbuf(&self) -> Option<*mut sys::Sockbuf> {
        let mut sb: *mut sys::Sockbuf = ptr::null_mut();
        // SAFETY: a live session, and where the buffer's address goes.
        let rc = unsafe {
            sys::ldap_get_option(
                self.ld,
                sys::LDAP_OPT_SOCKBUF,
                (&raw mut sb).cast::<c_void>(),
            )
        };
        (rc == sys::LDAP_OPT_SUCCESS && !sb.is_null()).then_some(sb)
    }

    /// Run `call`, which waits for the server, letting it send
    /// `MOST_IN_A_CALL`; then let go of the notices it sent unasked.
    fn metered<T>(&mut self, call: impl FnOnce(*mut sys::LDAP) -> T) -> T {
        self.meter.left.set(MOST_IN_A_CALL);
        self.meter.flooded.set(false);
        self.meter.pace.start();
        let came = call(self.ld);
        // None queued is no failure.
        // SAFETY: a live session; a message the call gave is another's,
        // and stays.
        unsafe { sys::ldap_msgdelete(self.ld, sys::LDAP_RES_UNSOLICITED) };
        came
    }

    /// The code `rc` a call gave, or why it failed if the server sent too
    /// much.
    fn code(&self, rc: c_int) -> Code {
        match rc != sys::LDAP_SUCCESS && self.meter.flooded.get() {
            true => FLOODED,
            false => Code(rc),
        }
    }

    /// Set `option` to the number `value` (an `int *`), as C does: the
    /// library's answer.
    fn set_int(&mut self, option: c_int, value: c_int) -> c_int {
        // SAFETY: a live session, and a number the call reads.
        unsafe { sys::ldap_set_option(self.ld, option, (&raw const value).cast::<c_void>()) }
    }

    /// Set `option` to the time `timeout` (a `struct timeval *`); as C,
    /// the library's answer is not looked at: one that has no such timeout
    /// waits as it would.
    fn set_time(&mut self, option: c_int, timeout: Duration) {
        let tv = timeval(timeout);
        // SAFETY: a live session, and a time the call copies.
        unsafe { sys::ldap_set_option(self.ld, option, (&raw const tv).cast::<c_void>()) };
    }

    /// The code of the last call, where its answer says none
    /// (`LDAP_OPT_RESULT_CODE`).
    fn result_code(&mut self) -> Code {
        let mut rc: c_int = sys::LDAP_SUCCESS;
        // SAFETY: a live session, and where the number goes.
        unsafe {
            sys::ldap_get_option(
                self.ld,
                sys::LDAP_OPT_RESULT_CODE,
                (&raw mut rc).cast::<c_void>(),
            )
        };
        self.code(rc)
    }

    /// The message `res`, or NULL, to be read as entries.
    fn found(&mut self, res: *mut sys::LDAPMessage) -> Found<'_> {
        Found {
            ld: self.ld,
            res,
            entry: ptr::null_mut(),
            started: false,
            ber: ptr::null_mut(),
            attrs_started: false,
            dn: ptr::null_mut(),
            attr: ptr::null_mut(),
            vals: ptr::null_mut(),
            session: PhantomData,
        }
    }
}

/// `d` as the library takes a time, in whole microseconds.
fn timeval(d: Duration) -> sys::timeval {
    sys::timeval {
        // A time past the type's is as good as its last.
        tv_sec: d.as_secs().try_into().unwrap_or(core::ffi::c_long::MAX),
        // Below a million.
        tv_usec: d.subsec_micros() as sys::suseconds_t,
    }
}

/// An option's answer as a result.
fn checked(rc: c_int) -> Result<(), Code> {
    if rc == sys::LDAP_OPT_SUCCESS {
        Ok(())
    } else {
        Err(Code(rc))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // C does not look at what the unbind says: the session is freed
        // whatever it is.
        // SAFETY: a live session, freed once, never used after.
        unsafe { sys::ldap_unbind_s(self.ld) };
    }
}

impl OpenLdapSession for Session {
    fn set_network_timeout(&mut self, timeout: Duration) {
        self.set_time(sys::LDAP_OPT_NETWORK_TIMEOUT, timeout);
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.set_time(sys::LDAP_OPT_TIMEOUT, timeout);
    }

    fn set_max_incoming(&mut self, max: usize) {
        let Some(sb) = self.sockbuf() else {
            return;
        };
        let mut max = sys::ber_len_t::try_from(max).expect("a length in memory");
        // SAFETY: the session's buffer, and the option's length.
        unsafe {
            sys::ber_sockbuf_ctrl(
                sb,
                sys::LBER_SB_OPT_SET_MAX_INCOMING,
                (&raw mut max).cast::<c_void>(),
            )
        };
    }

    fn set_ca_file(&mut self, path: &[u8]) -> Result<(), Code> {
        let path = terminated(path)
            .map_err(|OutOfMemory| Code::NO_MEMORY)?
            .ok_or(PARAM_ERROR)?;
        // SAFETY: a live session, and a C string the library copies.
        let rc = unsafe {
            sys::ldap_set_option(
                self.ld,
                sys::LDAP_OPT_X_TLS_CACERTFILE,
                path.as_ptr().cast::<c_void>(),
            )
        };
        checked(rc)
    }

    fn set_require_cert(&mut self, require: RequireCert) -> Result<(), Code> {
        let v = match require {
            RequireCert::Never => sys::LDAP_OPT_X_TLS_NEVER,
            RequireCert::Demand => sys::LDAP_OPT_X_TLS_DEMAND,
        };
        checked(self.set_int(sys::LDAP_OPT_X_TLS_REQUIRE_CERT, v))
    }

    fn set_tls_hard(&mut self) -> Result<(), Code> {
        checked(self.set_int(sys::LDAP_OPT_X_TLS, sys::LDAP_OPT_X_TLS_HARD))
    }

    fn new_tls_context(&mut self) -> Result<(), Code> {
        // 0: a client's context.
        checked(self.set_int(sys::LDAP_OPT_X_TLS_NEWCTX, 0))
    }

    fn start_tls(&mut self) -> StartTls {
        let rc = self.metered(|ld| {
            // SAFETY: a live session, and no controls.
            unsafe { sys::ldap_start_tls_s(ld, ptr::null_mut(), ptr::null_mut()) }
        });
        match self.code(rc) {
            Code::SUCCESS => StartTls::Up,
            // A server's codes are positive; the library's own, of which a
            // handshake's failure is one, are not. One no server may send
            // is no answer.
            code if code.0 > 0 => StartTls::Declined(code),
            code => StartTls::Failed(code),
        }
    }

    fn simple_bind(&mut self, user: Option<&[u8]>, password: Option<&[u8]>) -> Code {
        let z = |s: Option<&[u8]>| match s {
            None => Ok(None),
            Some(s) => match terminated(s) {
                Ok(Some(z)) => Ok(Some(z)),
                Ok(None) => Err(PARAM_ERROR),
                Err(OutOfMemory) => Err(Code::NO_MEMORY),
            },
        };
        let (user, password) = match (z(user), z(password)) {
            (Ok(u), Ok(p)) => (u, p),
            (Err(c), _) | (_, Err(c)) => return c,
        };
        let c = |z: &Option<Vec<u8>>| z.as_ref().map_or(ptr::null(), |z| z.as_ptr().cast());
        let rc = self.metered(|ld| {
            // SAFETY: a live session, and NULL or C strings the call reads.
            unsafe { sys::ldap_simple_bind_s(ld, c(&user), c(&password)) }
        });
        self.code(rc)
    }

    fn sasl_bind(&mut self, mech: Mech<'_>, cred: Option<&[u8]>) -> (Code, Option<Vec<u8>>) {
        let name = match mech {
            Mech::Simple => None,
            Mech::Null => Some(&b""[..]),
            Mech::Sasl(name) => Some(name),
        };
        let name = match name.map(terminated).transpose() {
            Ok(None) => None,
            Ok(Some(Some(name))) => Some(name),
            Ok(Some(None)) => return (PARAM_ERROR, None),
            Err(OutOfMemory) => return (Code::NO_MEMORY, None),
        };
        let mut bv = cred.map(|c| sys::berval {
            bv_len: sys::ber_len_t::try_from(c.len()).expect("a length in memory"),
            bv_val: c.as_ptr().cast_mut().cast::<c_char>(),
        });
        let mut servercred: *mut sys::berval = ptr::null_mut();
        // SAFETY: a live session; no name; NULL or a C string; NULL or a
        // value the library only reads; no controls; where the server's
        // credentials go.
        let rc = self.metered(|ld| unsafe {
            sys::ldap_sasl_bind_s(
                ld,
                ptr::null(),
                name.as_ref().map_or(ptr::null(), |n| n.as_ptr().cast()),
                bv.as_mut().map_or(ptr::null_mut(), ptr::from_mut),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut servercred,
            )
        });
        let rc = self.code(rc);
        if servercred.is_null() {
            return (rc, None);
        }
        // SAFETY: not NULL, a value the library made, freed below.
        let bv = unsafe { &*servercred };
        // SAFETY: as above; its bytes are not used past that.
        let given = unsafe { bytes(bv) };
        let mut copy = Vec::new();
        let copied = given.map(|b| copy.try_extend_from_slice(b));
        // SAFETY: the library's value, freed once, its bytes not used
        // after.
        unsafe { sys::ber_bvfree(servercred) };
        match copied {
            None => (rc, None),
            Some(Ok(())) => (rc, Some(copy)),
            Some(Err(OutOfMemory)) => (Code::NO_MEMORY, None),
        }
    }

    fn diagnostic(&mut self) -> Option<Vec<u8>> {
        // The library was told of an end that was not one.
        if self.meter.flooded.get() {
            return None;
        }
        let mut said: *mut c_char = ptr::null_mut();
        // SAFETY: a live session, and where the string goes.
        unsafe {
            sys::ldap_get_option(
                self.ld,
                sys::LDAP_OPT_DIAGNOSTIC_MESSAGE,
                (&raw mut said).cast::<c_void>(),
            )
        };
        if said.is_null() {
            return None;
        }
        // SAFETY: a C string the library made, freed below. Words that
        // cannot be copied go unsaid.
        let words = unsafe { common::copied(said) }.unwrap_or(None);
        // SAFETY: the library's string, freed once.
        unsafe { sys::ldap_memfree(said.cast::<c_void>()) };
        words
    }

    fn search_whole(&mut self, search: &Search) -> Result<(Code, Box<dyn Entries + '_>), Code> {
        let mut c = CSearch::new(search)?;
        let mut res: *mut sys::LDAPMessage = ptr::null_mut();
        // SAFETY: a live session; NULL or C strings, and NULL or a
        // NULL-terminated list of them, which the library only reads;
        // where the answer goes.
        let rc = self.metered(|ld| unsafe {
            sys::ldap_search_s(
                ld,
                c.dn(),
                scope_number(search.scope),
                c.filter(),
                c.attrs(),
                0,
                &raw mut res,
            )
        });
        let code = self.code(rc);
        let found = self.found(res);
        if !matches!(
            code,
            Code::SUCCESS | Code::SIZELIMIT_EXCEEDED | Code::NO_RESULTS_RETURNED
        ) {
            // What was found, if anything, is freed with `found`.
            return Err(code);
        }
        match curl_alloc::try_box(found) {
            Ok(b) => {
                let b: Box<dyn Entries + '_> = b;
                Ok((code, b))
            }
            Err(OutOfMemory) => Err(Code::NO_MEMORY),
        }
    }
}

impl LocalCalls for Session {
    fn set_version(&mut self, version: Version) {
        let v = match version {
            Version::V2 => sys::LDAP_VERSION2,
            Version::V3 => sys::LDAP_VERSION3,
        };
        // As C, the answer is not looked at: a version not taken shows
        // in the bind's.
        self.set_int(sys::LDAP_OPT_PROTOCOL_VERSION, v);
    }

    fn set_no_referrals(&mut self) {
        // `LDAP_OPT_OFF`, a NULL pointer; as C, the answer is not looked at.
        // SAFETY: a live session; the option takes the pointer's value.
        unsafe { sys::ldap_set_option(self.ld, sys::LDAP_OPT_REFERRALS, ptr::null()) };
    }

    fn search(&mut self, search: &Search) -> Result<MsgId, Code> {
        let mut c = CSearch::new(search)?;
        // SAFETY: a live session; NULL or C strings, and NULL or a
        // NULL-terminated list of them, which the library only reads.
        let id = unsafe {
            sys::ldap_search(
                self.ld,
                c.dn(),
                scope_number(search.scope),
                c.filter(),
                c.attrs(),
                0,
            )
        };
        if id == -1 {
            return Err(self.result_code());
        }
        Ok(MsgId(id))
    }

    fn answer(&mut self, id: MsgId, wait: Option<Duration>) -> Answer<'_> {
        let mut tv = wait.map(timeval);
        let mut res: *mut sys::LDAPMessage = ptr::null_mut();
        // SAFETY: a live session; NULL or how long to wait; where the
        // message goes.
        let kind = self.metered(|ld| unsafe {
            sys::ldap_result(
                ld,
                id.0,
                sys::LDAP_MSG_ONE,
                tv.as_mut().map_or(ptr::null_mut(), ptr::from_mut),
                &raw mut res,
            )
        });
        if kind == 0 {
            return Answer::TimedOut;
        }
        if kind == -1 || res.is_null() {
            return Answer::Failed(self.result_code());
        }
        let ld = self.ld;
        // Freed as this is dropped, whatever it is.
        let found = self.found(res);
        match kind {
            sys::LDAP_RES_SEARCH_ENTRY => match curl_alloc::try_box(found) {
                Ok(b) => Answer::Entry(b),
                Err(OutOfMemory) => Answer::Failed(Code::NO_MEMORY),
            },
            sys::LDAP_RES_SEARCH_RESULT => {
                // SAFETY: a live session, and its message, not freed by
                // the call.
                let code = unsafe { sys::ldap_result2error(ld, res, 0) };
                Answer::End(Code(code))
            }
            _ => Answer::Other,
        }
    }

    fn abandon(&mut self, id: MsgId) {
        // As C, the answer is not looked at: the session is let go of next.
        // SAFETY: a live session.
        unsafe { sys::ldap_abandon(self.ld, id.0) };
    }
}

/// The layer that counts what a session reads, over the socket's and under
/// TLS's, a `Meter` its private pointer. The rest goes to the layer below.
static METERED: sys::Sockbuf_IO = sys::Sockbuf_IO {
    sbi_setup: metered_setup,
    sbi_remove: metered_remove,
    sbi_ctrl: metered_ctrl,
    sbi_read: metered_read,
    sbi_write: metered_write,
    sbi_close: metered_close,
};

/// The layer that hands the library a message at a time (`Pace`), over
/// TLS's, which may hold more of them. The rest goes to the layer below.
static PACED: sys::Sockbuf_IO = sys::Sockbuf_IO {
    sbi_setup: metered_setup,
    sbi_remove: metered_remove,
    sbi_ctrl: paced_ctrl,
    sbi_read: paced_read,
    sbi_write: metered_write,
    sbi_close: metered_close,
};

/// The meter of the session a layer of ours is on, if it is on.
///
/// # Safety
/// `sbiod` is the library's descriptor of such a layer.
unsafe fn meter_of<'a>(sbiod: *mut sys::Sockbuf_IO_Desc) -> Option<&'a Meter> {
    // SAFETY: as the caller says.
    let meter = unsafe { (*sbiod).sbiod_pvt }.cast::<Meter>();
    // SAFETY: null, or the session's meter, which outlives the layer.
    unsafe { meter.as_ref() }
}

unsafe extern "C" fn paced_ctrl(
    sbiod: *mut sys::Sockbuf_IO_Desc,
    opt: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: the library's descriptor of this layer.
    let meter = unsafe { meter_of(sbiod) };
    if opt == sys::LBER_SB_OPT_DATA_READY && meter.is_some_and(|m| m.pace.holds()) {
        return 0;
    }
    // SAFETY: as the library called this layer.
    unsafe { metered_ctrl(sbiod, opt, arg) }
}

unsafe extern "C" fn paced_read(
    sbiod: *mut sys::Sockbuf_IO_Desc,
    buf: *mut c_void,
    len: sys::ber_len_t,
) -> sys::ber_slen_t {
    // SAFETY: the library's descriptor of this layer.
    let meter = unsafe { meter_of(sbiod) };
    // SAFETY: as above.
    let (Some(meter), Some((next, io))) = (meter, unsafe { below(sbiod) }) else {
        return 0;
    };
    // SAFETY: the layer below's own call, and the library's buffer.
    let got = unsafe { (io.sbi_read)(next, buf, len) };
    meter.pace.read(got > 0);
    got
}

unsafe extern "C" fn metered_setup(sbiod: *mut sys::Sockbuf_IO_Desc, arg: *mut c_void) -> c_int {
    // SAFETY: the library's descriptor of the layer being put on.
    unsafe { (*sbiod).sbiod_pvt = arg };
    0
}

unsafe extern "C" fn metered_remove(sbiod: *mut sys::Sockbuf_IO_Desc) -> c_int {
    // SAFETY: the library's descriptor of the layer being taken off.
    unsafe { (*sbiod).sbiod_pvt = ptr::null_mut() };
    0
}

/// Nothing of its own to close: the library closes each layer itself.
unsafe extern "C" fn metered_close(_: *mut sys::Sockbuf_IO_Desc) -> c_int {
    0
}

/// The layer below, and its calls; none before the session connects.
///
/// # Safety
/// `sbiod` is the library's descriptor of a layer on a live buffer.
unsafe fn below<'a>(
    sbiod: *mut sys::Sockbuf_IO_Desc,
) -> Option<(*mut sys::Sockbuf_IO_Desc, &'a sys::Sockbuf_IO)> {
    // SAFETY: as the caller says.
    let next = unsafe { (*sbiod).sbiod_next };
    if next.is_null() {
        return None;
    }
    // SAFETY: a descriptor of the same buffer.
    let io = unsafe { (*next).sbiod_io };
    // SAFETY: its layer's calls, which the library keeps as long.
    Some((next, unsafe { &*io }))
}

unsafe extern "C" fn metered_ctrl(
    sbiod: *mut sys::Sockbuf_IO_Desc,
    opt: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: the library's descriptor of this layer.
    match unsafe { below(sbiod) } {
        // SAFETY: the layer below's own call, as the library makes it.
        Some((next, io)) => unsafe { (io.sbi_ctrl)(next, opt, arg) },
        None => 0,
    }
}

unsafe extern "C" fn metered_read(
    sbiod: *mut sys::Sockbuf_IO_Desc,
    buf: *mut c_void,
    len: sys::ber_len_t,
) -> sys::ber_slen_t {
    // SAFETY: the library's descriptor of this layer.
    let meter = unsafe { meter_of(sbiod) };
    // SAFETY: as above.
    let (Some(meter), Some((next, io))) = (meter, unsafe { below(sbiod) }) else {
        return 0;
    };
    let left = meter.left.get();
    if left == 0 {
        meter.flooded.set(true);
    }
    if meter.flooded.get() {
        // The connection's end, which the library asks nothing more of.
        return 0;
    }
    let len = len.min(sys::ber_len_t::try_from(left).unwrap_or(sys::ber_len_t::MAX));
    // SAFETY: the layer below's own call, and the library's buffer, of at
    // least `len` bytes.
    let got = unsafe { (io.sbi_read)(next, buf, len) };
    if let Ok(n) = usize::try_from(got) {
        meter.left.set(left.saturating_sub(n));
    }
    got
}

unsafe extern "C" fn metered_write(
    sbiod: *mut sys::Sockbuf_IO_Desc,
    buf: *mut c_void,
    len: sys::ber_len_t,
) -> sys::ber_slen_t {
    // SAFETY: the library's descriptor of this layer.
    match unsafe { below(sbiod) } {
        // SAFETY: the layer below's own call, and the library's bytes.
        Some((next, io)) => unsafe { (io.sbi_write)(next, buf, len) },
        None => -1,
    }
}

/// A search's answer, its entries read in turn, each the library's until
/// the next is read, and the whole freed as it is dropped.
struct Found<'s> {
    ld: *mut sys::LDAP,
    /// The answer, NULL for none.
    res: *mut sys::LDAPMessage,
    /// The entry read, NULL before the first and after the last.
    entry: *mut sys::LDAPMessage,
    started: bool,
    /// Where the library is in the entry's attributes.
    ber: *mut sys::BerElement,
    attrs_started: bool,
    /// The entry's name, as last read.
    dn: *mut c_char,
    /// The attribute read, and its values.
    attr: *mut c_char,
    vals: *mut *mut sys::berval,
    session: PhantomData<&'s mut Session>,
}

impl Found<'_> {
    /// Free the attribute read and its values.
    fn free_attribute(&mut self) {
        if !self.vals.is_null() {
            // SAFETY: the library's values, freed once.
            unsafe { sys::ldap_value_free_len(self.vals) };
            self.vals = ptr::null_mut();
        }
        if !self.attr.is_null() {
            // SAFETY: the library's string, freed once.
            unsafe { sys::ldap_memfree(self.attr.cast::<c_void>()) };
            self.attr = ptr::null_mut();
        }
    }

    /// Free what was read of the entry.
    fn free_entry(&mut self) {
        self.free_attribute();
        if !self.dn.is_null() {
            // SAFETY: the library's string, freed once.
            unsafe { sys::ldap_memfree(self.dn.cast::<c_void>()) };
            self.dn = ptr::null_mut();
        }
        if !self.ber.is_null() {
            // SAFETY: the library's place in the attributes, freed once,
            // its buffer the entry's (`ber_free(ber, 0)`, as C).
            unsafe { sys::ber_free(self.ber, 0) };
            self.ber = ptr::null_mut();
        }
        self.attrs_started = false;
    }
}

impl Drop for Found<'_> {
    fn drop(&mut self) {
        self.free_entry();
        if !self.res.is_null() {
            // SAFETY: the library's answer, freed once, no entry of it
            // used after.
            unsafe { sys::ldap_msgfree(self.res) };
        }
    }
}

impl Entries for Found<'_> {
    fn next_entry(&mut self) -> bool {
        self.free_entry();
        if self.res.is_null() {
            return false;
        }
        self.entry = if self.started {
            if self.entry.is_null() {
                return false;
            }
            // SAFETY: a live session, and an entry of its answer.
            unsafe { sys::ldap_next_entry(self.ld, self.entry) }
        } else {
            self.started = true;
            // SAFETY: a live session, and its answer.
            unsafe { sys::ldap_first_entry(self.ld, self.res) }
        };
        !self.entry.is_null()
    }

    fn dn(&mut self) -> Result<&[u8], NoName> {
        assert!(!self.entry.is_null(), "an entry is read");
        if !self.dn.is_null() {
            // SAFETY: the library's string, freed once.
            unsafe { sys::ldap_memfree(self.dn.cast::<c_void>()) };
        }
        // SAFETY: a live session, and an entry of its answer.
        self.dn = unsafe { sys::ldap_get_dn(self.ld, self.entry) };
        if self.dn.is_null() {
            return Err(NoName::Missing);
        }
        // SAFETY: the library's C string, freed only as `self` reads
        // another or is dropped, which `&mut self` keeps from happening
        // while the bytes are borrowed.
        Ok(unsafe { CStr::from_ptr(self.dn) }.to_bytes())
    }

    fn next_attribute(&mut self) -> Result<Option<Attribute<'_>>, OutOfMemory> {
        assert!(!self.entry.is_null(), "an entry is read");
        self.free_attribute();
        self.attr = if self.attrs_started {
            if self.ber.is_null() {
                return Ok(None);
            }
            // SAFETY: a live session, an entry of its answer, and the
            // place the first call left in its attributes.
            unsafe { sys::ldap_next_attribute(self.ld, self.entry, self.ber) }
        } else {
            self.attrs_started = true;
            // SAFETY: a live session, an entry of its answer, and where
            // the place in its attributes goes.
            unsafe { sys::ldap_first_attribute(self.ld, self.entry, &raw mut self.ber) }
        };
        if self.attr.is_null() {
            return Ok(None);
        }
        // SAFETY: a live session, an entry of its answer, and the C
        // string of one of its attributes.
        self.vals = unsafe { sys::ldap_get_values_len(self.ld, self.entry, self.attr) };
        let values = if self.vals.is_null() {
            None
        } else {
            let mut all = Vec::new();
            for i in 0.. {
                // SAFETY: a NULL-terminated list, read up to its NULL: `i`
                // is at most its NULL's place.
                let at = unsafe { self.vals.add(i) };
                // SAFETY: an element of the list, as above.
                let bv = unsafe { at.read() };
                if bv.is_null() {
                    break;
                }
                // SAFETY: not NULL, one of the library's values.
                let bv = unsafe { &*bv };
                // SAFETY: one of the library's values, freed only as
                // `self` reads another attribute or is dropped, which the
                // borrow of `self` keeps from happening.
                let value = unsafe { bytes(bv) }.unwrap_or_default();
                all.try_push(value)?;
            }
            Some(all)
        };
        // SAFETY: the library's C string, freed as the values are.
        let name = unsafe { CStr::from_ptr(self.attr) }.to_bytes();
        Ok(Some(Attribute { name, values }))
    }
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
