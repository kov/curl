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
use curl_core::share::{Access, Kind, Share, ShareInUse, ShareLock, StillKept};

use crate::easy::{HomeRef, ShimEasy};
use crate::ffi::{
    self, CURL, CURLSH, CURLSHE_BAD_OPTION, CURLSHE_IN_USE, CURLSHE_INVALID, CURLSHE_NOMEM,
    CURLSHE_OK, CURLSHcode, CURLSHoption, curl_lock_data, curl_lock_function, curl_unlock_function,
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

    /// Lock the share itself for `curl`, where both lock functions are
    /// set (`share_lock_acquire`); whether it was.
    fn lock_share(&self, curl: *mut CURL) -> bool {
        let set = self.settings();
        let (Some(lock), Some(_)) = (set.lock, set.unlock) else {
            return false;
        };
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
        true => sh.core.keep(kind).map_err(|_| StillKept::InUse),
        false => stop(sh, kind),
    };
    match kept {
        Ok(()) => CURLSHE_OK,
        // A handle may have linked on another thread since `in_use` was
        // asked.
        Err(StillKept::InUse) => CURLSHE_IN_USE,
        Err(StillKept::OutOfMemory) => CURLSHE_NOMEM,
    }
}

/// Have the core keep `kind` no more. The lock functions are told of the
/// connections closed with a handle that is no transfer's, as C passes
/// its share's own (`share->admin`).
fn stop(sh: &ShimShare, kind: Kind) -> Result<(), StillKept> {
    if kind != Kind::Connections {
        return sh.core.stop_keeping(kind, None);
    }
    let admin = try_box(ShimEasy::internal()).map_err(|_| StillKept::OutOfMemory)?;
    let set = sh.settings();
    let calls = LockCalls {
        curl: ptr::from_ref(&*admin).cast_mut().cast(),
        lock: set.lock,
        unlock: set.unlock,
        user: set.user,
    };
    sh.core.stop_keeping(kind, Some(&calls))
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

/// Free the share `sh`, unless a handle holds it. No lock function is
/// called: neither for the share itself nor for its connections as they
/// close, the share being no share from the start of its destruction
/// (`curl_share_cleanup`, `share_destroy`).
///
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
    // SAFETY: the share came from `Box::leak` in `curl_share_init`, no
    // handle holds it, and the caller does not use it again.
    let gone = unsafe { Box::from_raw(sh.cast::<ShimShare>()) };
    // Refused from here on to whatever reaches it while it goes.
    gone.magic.store(0, Ordering::Release);
    drop(gone);
    CURLSHE_OK
}
const _: ffi::proto::curl_share_cleanup = curl_share_cleanup;

/// `CURLOPT_SHARE`: refused while the handle holds a connection, as C
/// refuses it with `data->conn` set (`setopt_share`), saying so to a verbose
/// handle, before any of the share's lock functions is called; else as
/// [`set`], which the core refuses the same. A handle left without the
/// share's HSTS cache, by a pointer that is no share too, then has its own
/// again if HSTS is on for it, its files read now.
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
    let changed = unsafe { set(easy, sh) };
    if let Err(Refused::Running | Refused::InCallback) = changed {
        return changed;
    }
    let read = easy.with_easy(|e| match e {
        crate::easy::EasyRef::Easy(mut easy) => easy.own_hsts_again(),
        // From a callback, a handle's share is changed only if there was
        // none and there is none: no cache was left with it.
        crate::easy::EasyRef::Frame(..) => Ok(()),
    });
    changed.and(match read {
        Ok(read) => read.map_err(Refused::HstsFile),
        Err(_) => Err(Refused::InCallback),
    })
}

/// Give the handle `easy` the share `sh`, or none if NULL, in place of the
/// one it has: unlinked from the old under its lock, then
/// linked to the new under its own. A pointer that is no share leaves the
/// handle with none, and is refused, as in C (`Curl_share_easy_link`).
///
/// # Safety
///
/// `sh` is NULL or a pointer `curl_share_init` returned.
pub(crate) unsafe fn set(easy: &ShimEasy, sh: *mut CURLSH) -> Result<(), Refused> {
    unlink(easy)?;
    if sh.is_null() {
        return Ok(());
    }
    // SAFETY: as the caller guarantees.
    let Some(new) = (unsafe { share(sh) }) else {
        return Err(Refused::NoShare);
    };
    let curl = easy.as_curl();
    let locked = new.lock_share(curl);
    let linked = set_core(easy, Some(new));
    if linked.is_ok() {
        easy.share.set(Some(NonNull::from(new)));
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
    // while they do.
    let share = unsafe { old.as_ref() };
    let curl = easy.as_curl();
    let locked = share.lock_share(curl);
    let unlinked = set_core(easy, None);
    if unlinked.is_ok() {
        easy.share.set(None);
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
    /// The pointer given is no share (`GOOD_SHARE_HANDLE`).
    NoShare,
    OutOfMemory,
    /// It was changed, and a file read into the handle's own HSTS cache
    /// could not be.
    HstsFile(curl_core::hsts::LoadError),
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

    /// A pointer that is no share, given as `CURLOPT_SHARE`, is refused,
    /// the handle let go of the share it had (`Curl_share_easy_link`).
    #[test]
    fn a_pointer_that_is_no_share_is_refused() {
        use crate::setopt::curl_easy_setopt;
        let sh = curl_share_init();
        let curl = crate::easy::curl_easy_init();
        // Room for a share, its magic not a share's.
        let mut not = core::mem::MaybeUninit::<ShimShare>::zeroed();
        let not: *mut CURLSH = not.as_mut_ptr().cast();
        // SAFETY: a live handle and share.
        let set = unsafe { curl_easy_setopt(curl, ffi::CURLOPT_SHARE, sh) };
        assert_eq!(set, ffi::CURLE_OK);
        // SAFETY: a live handle; the room's magic is read, nothing else.
        let set = unsafe { curl_easy_setopt(curl, ffi::CURLOPT_SHARE, not) };
        assert_eq!(set, ffi::CURLE_BAD_FUNCTION_ARGUMENT);
        // The handle holds the share no more.
        // SAFETY: a live share, held by none, not used again.
        assert_eq!(unsafe { curl_share_cleanup(sh) }, CURLSHE_OK);
        // SAFETY: a live handle, not used again.
        unsafe { crate::easy::curl_easy_cleanup(curl) };
    }
}
