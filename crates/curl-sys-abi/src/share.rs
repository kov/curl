//! `CURLSH *`, the share (`lib/curl_share.c`).
//!
//! A `ShimShare` holds the core's `Share`, which knows the kinds of data the
//! application asked to share, and what C keeps beside it: its lock
//! functions.
//! A handle given the share holds a clone of the core's, so the share is
//! in use while more than its own exists. The lock functions are called
//! for `CURL_LOCK_DATA_SHARE` as a handle is linked and unlinked, and,
//! through the watch the core is given with the share, around each use a
//! handle's transfer makes of what is shared, as C calls them.

#![allow(unsafe_code)]

use core::ffi::{c_int, c_void};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU32, Ordering};
use curl_alloc::Lock;

use curl_alloc::try_box;
use curl_core::handler::Handler;
use curl_core::share::{Access, Kind, Share, ShareInUse, ShareLock};

use crate::easy::{HomeRef, ShimEasy};
use crate::ffi::{
    self, CURL, CURLSH, CURLSHE_BAD_OPTION, CURLSHE_IN_USE, CURLSHE_INVALID, CURLSHE_OK,
    CURLSHcode, CURLSHoption, curl_lock_data, curl_lock_function, curl_unlock_function,
};
use crate::setopt::function;

/// C's `CURL_GOOD_SHARE`, which tells a live share.
const MAGIC: u32 = 0x7e11_7a1e;

/// A share as C's functions reach it: from any thread, at once, so what
/// C keeps beside the core's share is behind a lock of its own, held only
/// to read or change it, never across a call to the application.
pub(crate) struct ShimShare {
    magic: AtomicU32,
    core: Share,
    settings: Lock<Settings>,
}

#[derive(Clone, Copy)]
struct Settings {
    lock: curl_lock_function,
    unlock: curl_unlock_function,
    user: *mut c_void,
    /// A handle has been given it (`has_been_shared`).
    linked_once: bool,
    /// The application cleaned it up while a handle its lock function
    /// linked held it: the last handle to let go frees it, as C's count
    /// does.
    cleaned: bool,
}

// SAFETY: `user` is the application's, only handed back to its own lock
// functions, which C calls from whichever thread uses the share; the
// application, which shares the share across threads, makes them fit to
// be.
unsafe impl Send for Settings {}

impl ShimShare {
    /// What C keeps beside the core's share, as it is now.
    fn settings(&self) -> Settings {
        *self.settings.lock().expect("no panic holds it")
    }

    fn change(&self, f: impl FnOnce(&mut Settings)) {
        f(&mut self.settings.lock().expect("no panic holds it"));
    }

    /// Whether a handle holds it.
    fn in_use(&self) -> bool {
        self.core.holders() > 1
    }

    /// Whether the caller, which let go of it, was the last to hold a
    /// share the application already cleaned up, and so frees it; asked
    /// under the settings' lock, so only one caller is told yes.
    fn last_of_cleaned(&self) -> bool {
        let mut set = self.settings.lock().expect("no panic holds it");
        let last = set.cleaned && !self.in_use();
        if last {
            set.cleaned = false;
        }
        last
    }

    /// Lock the share itself for `curl`, where both lock functions are
    /// set and, with no handle, a handle has been given it
    /// (`share_lock_acquire`); whether it was.
    fn lock_share(&self, curl: *mut CURL) -> bool {
        let set = self.settings();
        let (Some(lock), Some(_)) = (set.lock, set.unlock) else {
            return false;
        };
        if curl.is_null() && !set.linked_once {
            return false;
        }
        // SAFETY: the application's lock function, called as C calls it.
        unsafe {
            lock(
                curl,
                ffi::CURL_LOCK_DATA_SHARE,
                ffi::CURL_LOCK_ACCESS_SINGLE,
                set.user,
            );
        }
        true
    }

    fn unlock_share(&self, curl: *mut CURL, locked: bool) {
        if !locked {
            return;
        }
        let set = self.settings();
        if let Some(unlock) = set.unlock {
            // SAFETY: as in `lock_share`.
            unsafe { unlock(curl, ffi::CURL_LOCK_DATA_SHARE, set.user) };
        }
    }
}

/// The share `sh` points to, if it is one.
///
/// # Safety
///
/// `sh` is NULL or a pointer `curl_share_init` returned, not cleaned up.
unsafe fn share<'a>(sh: *mut CURLSH) -> Option<&'a ShimShare> {
    let sh = NonNull::new(sh.cast::<ShimShare>())?;
    // SAFETY: as the caller guarantees.
    let sh = unsafe { sh.as_ref() };
    (sh.magic.load(Ordering::Acquire) == MAGIC).then_some(sh)
}

#[unsafe(no_mangle)]
pub extern "C" fn curl_share_init() -> *mut CURLSH {
    let Ok(core) = Share::new() else {
        return ptr::null_mut();
    };
    let shim = ShimShare {
        magic: AtomicU32::new(MAGIC),
        core,
        settings: Lock::new(Settings {
            lock: None,
            unlock: None,
            user: ptr::null_mut(),
            linked_once: false,
            cleaned: false,
        }),
    };
    match try_box(shim) {
        Ok(shim) => Box::leak(shim) as *mut ShimShare as *mut CURLSH,
        Err(_) => ptr::null_mut(),
    }
}
const _: ffi::proto::curl_share_init = curl_share_init;

/// # Safety
///
/// `sh` is NULL or a live share; the argument is of the option's type.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_share_setopt(
    sh: *mut CURLSH,
    option: CURLSHoption,
    mut args: ...
) -> CURLSHcode {
    // SAFETY: as the caller guarantees.
    let Some(sh) = (unsafe { share(sh) }) else {
        return CURLSHE_INVALID;
    };
    // No option changes while a handle holds it.
    if sh.in_use() {
        return CURLSHE_IN_USE;
    }
    match option {
        ffi::CURLSHOPT_SHARE | ffi::CURLSHOPT_UNSHARE => {
            // SAFETY: the application passes an int, the type of each.
            let data = curl_lock_data(unsafe { args.next_arg::<c_int>() } as _);
            let on = option == ffi::CURLSHOPT_SHARE;
            kind(sh, data, on)
        }
        ffi::CURLSHOPT_LOCKFUNC => {
            // `next_arg` reads only data pointers, not C's function pointer
            // (`VaArgSafe` is sealed): one is passed the same way on every
            // ABI the build covers, as `read_arg` has it for `setopt`.
            // SAFETY: the application passes a lock function or NULL.
            let p = unsafe { args.next_arg::<*mut c_void>() };
            // SAFETY: it is a lock function or NULL.
            let lock = unsafe { function(p) };
            sh.change(|set| set.lock = lock);
            CURLSHE_OK
        }
        ffi::CURLSHOPT_UNLOCKFUNC => {
            // Read as `CURLSHOPT_LOCKFUNC` reads its function.
            // SAFETY: the application passes an unlock function or NULL.
            let p = unsafe { args.next_arg::<*mut c_void>() };
            // SAFETY: it is an unlock function or NULL.
            let unlock = unsafe { function(p) };
            sh.change(|set| set.unlock = unlock);
            CURLSHE_OK
        }
        ffi::CURLSHOPT_USERDATA => {
            // SAFETY: the application passes a pointer.
            let user = unsafe { args.next_arg::<*mut c_void>() };
            sh.change(|set| set.user = user);
            CURLSHE_OK
        }
        _ => CURLSHE_BAD_OPTION,
    }
}
const _: ffi::proto::curl_share_setopt = curl_share_setopt;

/// Start or stop sharing `data`, as this build can.
fn kind(sh: &ShimShare, data: curl_lock_data, on: bool) -> CURLSHcode {
    match data {
        ffi::CURL_LOCK_DATA_DNS
        | ffi::CURL_LOCK_DATA_CONNECT
        | ffi::CURL_LOCK_DATA_COOKIE
        | ffi::CURL_LOCK_DATA_SSL_SESSION
        | ffi::CURL_LOCK_DATA_HSTS => keep(sh, data, on),
        // C has no way to stop sharing the list.
        ffi::CURL_LOCK_DATA_PSL if on => keep(sh, data, on),
        _ => CURLSHE_BAD_OPTION,
    }
}

/// Have the core keep `data`, or stop.
fn keep(sh: &ShimShare, data: curl_lock_data, on: bool) -> CURLSHcode {
    let kind = core_kind(data).expect("one the core keeps");
    let kept = match on {
        true => sh.core.keep(kind),
        false => sh.core.stop_keeping(kind),
    };
    // A handle may have linked on another thread since `in_use` was asked.
    match kept {
        Ok(()) => CURLSHE_OK,
        Err(_) => CURLSHE_IN_USE,
    }
}
/// The kind of data the core keeps for `data`, if it keeps it.
fn core_kind(data: curl_lock_data) -> Option<Kind> {
    match data {
        ffi::CURL_LOCK_DATA_CONNECT => Some(Kind::Connections),
        ffi::CURL_LOCK_DATA_DNS => Some(Kind::Names),
        ffi::CURL_LOCK_DATA_COOKIE => Some(Kind::Cookies),
        ffi::CURL_LOCK_DATA_SSL_SESSION => Some(Kind::SslSessions),
        ffi::CURL_LOCK_DATA_PSL => Some(Kind::Psl),
        ffi::CURL_LOCK_DATA_HSTS => Some(Kind::Hsts),
        _ => None,
    }
}

/// The application's lock functions, called with the handle `curl`
/// around each use its transfer makes of what is shared
/// (`Curl_share_lock`, `Curl_share_unlock`).
struct LockCalls {
    curl: *mut CURL,
    lock: curl_lock_function,
    unlock: curl_unlock_function,
    user: *mut c_void,
}

fn lock_data(kind: Kind) -> curl_lock_data {
    match kind {
        Kind::Connections => ffi::CURL_LOCK_DATA_CONNECT,
        Kind::Names => ffi::CURL_LOCK_DATA_DNS,
        Kind::Cookies => ffi::CURL_LOCK_DATA_COOKIE,
        Kind::SslSessions => ffi::CURL_LOCK_DATA_SSL_SESSION,
        Kind::Psl => ffi::CURL_LOCK_DATA_PSL,
        Kind::Hsts => ffi::CURL_LOCK_DATA_HSTS,
    }
}

// SAFETY: the lock functions and their userdata are the application's,
// made for the share's use from any thread (`CURLSHOPT_LOCKFUNC`); the
// handle is passed back, never reached.
unsafe impl Send for LockCalls {}
// SAFETY: as for `Send`: shared, it is only read.
unsafe impl Sync for LockCalls {}

impl ShareLock for LockCalls {
    fn lock(&self, kind: Kind, access: Access) {
        let access = match access {
            Access::Shared => ffi::CURL_LOCK_ACCESS_SHARED,
            Access::Single => ffi::CURL_LOCK_ACCESS_SINGLE,
        };
        if let Some(lock) = self.lock {
            // SAFETY: the application's lock function, called as C calls
            // it, with the handle it was given for, which outlives its
            // link to the share.
            unsafe { lock(self.curl, lock_data(kind), access, self.user) };
        }
    }

    fn unlock(&self, kind: Kind) {
        if let Some(unlock) = self.unlock {
            // SAFETY: as in `lock`.
            unsafe { unlock(self.curl, lock_data(kind), self.user) };
        }
    }
}

/// # Safety
///
/// `sh` is NULL or a live share, not used again if this succeeds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_share_cleanup(sh: *mut CURLSH) -> CURLSHcode {
    // SAFETY: as the caller guarantees.
    let Some(shim) = (unsafe { share(sh) }) else {
        return CURLSHE_INVALID;
    };
    if shim.in_use() {
        return CURLSHE_IN_USE;
    }
    let locked = shim.lock_share(ptr::null_mut());
    // The lock function may have linked a handle: asked again under the
    // lock, as C decides on the count it takes there (`share_unlink`). The
    // share then stays the handles', the last of which frees it.
    if shim.in_use() {
        shim.change(|set| set.cleaned = true);
        shim.unlock_share(ptr::null_mut(), locked);
        return CURLSHE_OK;
    }
    // SAFETY: the share came from `Box::leak` in `curl_share_init`, no
    // handle holds it, and the caller does not use it again.
    unsafe { destroy(sh.cast::<ShimShare>(), locked) };
    CURLSHE_OK
}
const _: ffi::proto::curl_share_cleanup = curl_share_cleanup;

/// Free the share at `sh`, its connections closed under their lock, the
/// share's own lock let go first if `locked` (`share_destroy`).
///
/// # Safety
///
/// `sh` came from `Box::leak` in `curl_share_init`, no handle holds it,
/// and nothing uses it again.
unsafe fn destroy(sh: *mut ShimShare, locked: bool) {
    // SAFETY: as the caller guarantees.
    let gone = unsafe { Box::from_raw(sh) };
    gone.magic.store(0, Ordering::Release);
    // The lock functions are copied out before it goes.
    let Settings {
        lock, unlock, user, ..
    } = gone.settings();
    let connections = gone.core.keeps(Kind::Connections);
    if locked && let Some(unlock) = unlock {
        // SAFETY: as in `lock_share`.
        unsafe { unlock(ptr::null_mut(), ffi::CURL_LOCK_DATA_SHARE, user) };
    }
    // Its connections close under their lock (`Curl_cpool_destroy`), told
    // with no handle where C gives its share's own (DIVERGENCE.md).
    let locks = LockCalls {
        curl: ptr::null_mut(),
        lock,
        unlock,
        user,
    };
    if connections {
        locks.lock(Kind::Connections, Access::Single);
    }
    drop(gone);
    if connections {
        locks.unlock(Kind::Connections);
    }
}

/// `CURLOPT_SHARE`: refused while the handle holds a connection, as C
/// refuses it with `data->conn` set (`setopt_share`), saying so to a verbose
/// handle, before any of the share's lock functions is called; else as
/// [`set`], which the core refuses the same.
///
/// # Safety
///
/// `sh` is NULL or a pointer `curl_share_init` returned.
pub(crate) unsafe fn set_by_option(easy: &ShimEasy, sh: *mut CURLSH) -> Result<(), Refused> {
    if easy.holds_connection() {
        crate::callbacks::info(easy, b"Cannot change share object while in use\n");
        return Err(Refused::Running);
    }
    // SAFETY: as the caller guarantees.
    unsafe { set(easy, sh) }
}

/// Give the handle `easy` the share `sh`, or none if NULL, in place of the
/// one it has: unlinked from the old under its lock, then
/// linked to the new under its own. A pointer that is no share leaves the
/// handle with none, as in C.
///
/// # Safety
///
/// `sh` is NULL or a pointer `curl_share_init` returned.
pub(crate) unsafe fn set(easy: &ShimEasy, sh: *mut CURLSH) -> Result<(), Refused> {
    unlink(easy)?;
    // SAFETY: as the caller guarantees.
    let Some(new) = (unsafe { share(sh) }) else {
        return Ok(());
    };
    let curl = easy.as_curl();
    let locked = new.lock_share(curl);
    let linked = set_core(easy, Some(new));
    if linked.is_ok() {
        easy.share.set(Some(NonNull::from(new)));
        new.change(|set| set.linked_once = true);
    }
    new.unlock_share(curl, locked);
    linked
}

/// Take the handle `easy` off its share, if it has one
/// (`Curl_share_easy_unlink`).
pub(crate) fn unlink(easy: &ShimEasy) -> Result<(), Refused> {
    let Some(old) = easy.share.get() else {
        return Ok(());
    };
    // SAFETY: a share outlives the handles holding it: cleanup refuses it
    // while they do, or leaves it to the last of them.
    let share = unsafe { old.as_ref() };
    let curl = easy.as_curl();
    let locked = share.lock_share(curl);
    let unlinked = set_core(easy, None);
    if unlinked.is_ok() {
        easy.share.set(None);
        let last = share.last_of_cleaned();
        // Let go before it is freed, as C's `share_unlink` does.
        share.unlock_share(curl, locked);
        if last {
            // SAFETY: the application cleaned it up, this handle was the
            // last to hold it, and nothing reaches it through the handle.
            unsafe { destroy(old.as_ptr(), false) };
        }
        return unlinked;
    }
    share.unlock_share(curl, locked);
    unlinked
}

/// Give the handle's transfer `share`, unless a callback runs on its
/// multi, when the transfer's `Easy` is out of reach and the change is
/// refused, though C allows it before the transfer has a connection.
/// The share's lock functions, if any is set, are told of the uses it
/// makes of what is shared.
fn set_core(easy: &ShimEasy, share: Option<&ShimShare>) -> Result<(), Refused> {
    let watch = match share {
        Some(sh) if sh.settings().lock.is_some() || sh.settings().unlock.is_some() => {
            let set = sh.settings();
            let calls = LockCalls {
                curl: easy.as_curl(),
                lock: set.lock,
                unlock: set.unlock,
                user: set.user,
            };
            Some(Handler::<dyn ShareLock>::new(calls, |b| b).map_err(|_| Refused::OutOfMemory)?)
        }
        _ => None,
    };
    match easy.with_home(|home| match home {
        HomeRef::Detached(e) => {
            let changed = match (share, watch) {
                (Some(sh), Some(watch)) => e.set_share_watched(sh.core.clone(), watch),
                (Some(sh), None) => e.set_share(Some(sh.core.clone())),
                (None, _) => {
                    e.leave_share();
                    Ok(())
                }
            };
            changed.map_err(|ShareInUse| Refused::Running)
        }
        HomeRef::Added(multi, id) => {
            let changed = match (share, watch) {
                (Some(sh), Some(watch)) => multi.set_share_watched(id, sh.core.clone(), watch),
                (Some(sh), None) => multi.set_share(id, Some(sh.core.clone())),
                (None, _) => multi.leave_share(id),
            };
            changed
                .expect("an added handle is in its multi")
                .map_err(|ShareInUse| Refused::Running)
        }
        HomeRef::Frame(..) => Err(Refused::InCallback),
    }) {
        Ok(set) => set,
        Err(_) => Err(Refused::InCallback),
    }
}

/// Why the handle's share was not changed.
#[derive(Debug)]
pub(crate) enum Refused {
    /// The handle holds a connection.
    Running,
    /// Its transfer cannot be reached: a callback runs on its multi. C
    /// takes the change here, so has no line for it (DIVERGENCE.md).
    InCallback,
    OutOfMemory,
}

// C's share functions may be called from several threads at once.
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<ShimShare>();
};

#[cfg(test)]
mod tests {
    use super::*;

    /// A handle linking on another thread, after `in_use` was asked and
    /// before the core's own check, is the share being in use: no abort.
    #[test]
    fn a_handle_linked_in_a_race_is_the_share_in_use() {
        let sh = curl_share_init();
        // SAFETY: a live share, the one just made.
        let shim = unsafe { share(sh) }.unwrap();
        let holder = shim.core.clone();
        for on in [true, false] {
            assert_eq!(kind(shim, ffi::CURL_LOCK_DATA_DNS, on), CURLSHE_IN_USE);
        }
        drop(holder);
        assert_eq!(kind(shim, ffi::CURL_LOCK_DATA_DNS, true), CURLSHE_OK);
        // SAFETY: a live share, held by none, not used again.
        assert_eq!(unsafe { curl_share_cleanup(sh) }, CURLSHE_OK);
    }

    /// What the lock functions of `a_handle_its_lock_function_links_keeps_a_cleaned_share`
    /// reach: the handle to link, the share, and whether cleanup asked.
    struct Linker {
        curl: *mut CURL,
        sh: *mut CURLSH,
        armed: bool,
    }

    unsafe extern "C" fn linking_lock(
        curl: *mut CURL,
        _: curl_lock_data,
        _: ffi::curl_lock_access,
        user: *mut c_void,
    ) {
        // SAFETY: the test's `Linker`, which outlives the share.
        let linker = unsafe { &mut *user.cast::<Linker>() };
        if curl.is_null() && linker.armed {
            linker.armed = false;
            // SAFETY: a live handle and share.
            let set = unsafe {
                crate::setopt::curl_easy_setopt(linker.curl, ffi::CURLOPT_SHARE, linker.sh)
            };
            assert_eq!(set, ffi::CURLE_OK);
        }
    }

    unsafe extern "C" fn linking_unlock(_: *mut CURL, _: curl_lock_data, _: *mut c_void) {}

    /// A handle the lock function links while the share is cleaned up
    /// holds it: the share stays, in use, until that handle lets go, which
    /// frees it, as C's count decides under the lock (`share_unlink`).
    #[test]
    fn a_handle_its_lock_function_links_keeps_a_cleaned_share() {
        let run = || {
            let sh = curl_share_init();
            let curl = crate::easy::curl_easy_init();
            let mut linker = Linker {
                curl,
                sh,
                armed: false,
            };
            // Reached only through this pointer, as the lock function does.
            let at = &raw mut linker;
            let lock: ffi::curl_lock_function = Some(linking_lock);
            let unlock: ffi::curl_unlock_function = Some(linking_unlock);
            let user: *mut c_void = at.cast();
            let none: *mut CURLSH = ptr::null_mut();
            let dns = ffi::CURL_LOCK_DATA_DNS;
            // SAFETY: a live share, its lock functions and their data
            // outliving it.
            let set_lock = unsafe { curl_share_setopt(sh, ffi::CURLSHOPT_LOCKFUNC, lock) };
            assert_eq!(set_lock, CURLSHE_OK);
            // SAFETY: as above.
            let set_unlock = unsafe { curl_share_setopt(sh, ffi::CURLSHOPT_UNLOCKFUNC, unlock) };
            assert_eq!(set_unlock, CURLSHE_OK);
            // SAFETY: as above.
            let set_user = unsafe { curl_share_setopt(sh, ffi::CURLSHOPT_USERDATA, user) };
            assert_eq!(set_user, CURLSHE_OK);
            // Linked once and let go, so cleanup takes the lock.
            for value in [sh, none] {
                // SAFETY: a live handle, and a live share or none.
                let set =
                    unsafe { crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_SHARE, value) };
                assert_eq!(set, ffi::CURLE_OK);
            }
            // SAFETY: the test's own `Linker`, no reference to it held.
            unsafe { (*at).armed = true };
            // SAFETY: a live share; the handle the lock function links
            // holds it after.
            assert_eq!(unsafe { curl_share_cleanup(sh) }, CURLSHE_OK);
            // SAFETY: as above.
            assert!(!unsafe { (*at).armed }, "the lock function was called");
            // Still a share, and the handle's.
            // SAFETY: the share the handle holds.
            let set_dns = unsafe { curl_share_setopt(sh, ffi::CURLSHOPT_SHARE, dns) };
            assert_eq!(set_dns, CURLSHE_IN_USE);
            // SAFETY: a live handle, not used again.
            unsafe { crate::easy::curl_easy_cleanup(curl) };
        };
        run();
        #[cfg(feature = "debug-hooks")]
        {
            let ((), m) = curl_alloc::track::measure(run);
            assert_eq!(m.bytes, 0, "the last handle to let go freed it");
        }
    }
}
