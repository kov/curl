//! `CURLM *`, the multi handle (`lib/multi.c`).
//!
//! A `ShimMulti` holds its core behind the gate: a call borrows the core
//! only when no other call on the multi is under way; one made from inside
//! a callback reaches the multi through the context that callback was
//! lent. The waker is outside the core, for `curl_multi_wakeup` from
//! another thread.

#![allow(unsafe_code)]

use core::cell::{Cell, RefCell, UnsafeCell};
use core::ffi::{c_int, c_long, c_uint, c_ulong, c_void};
use core::num::NonZeroU32;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryArc, TryVec, try_box};
#[cfg(all(test, feature = "openssl-tls"))]
use curl_core::conn::io::Net;
use curl_core::conn::io::{BorrowedSocket, Events, PollFd, SocketKey, Waker};
use curl_core::easy::Easy;
use curl_core::error::MultiErrorKind;
use curl_core::multi::{
    Abort, ConnLimits, EventCx, EventTable, Host, Ids, Message, Multi, MultiEvents, MultiKind,
    Notification, NotifyCx, NotifyKind, OnNotify, OnPush, OnSocket, OnTimer, PushOffer, Pushed,
    SocketEvent, SocketFor, SocketWhat, TimerChange, TransferId, UnknownSocket, WaitMode,
};

use crate::easy::{self, ShimEasy};
use crate::error_codes::{MultiError, easy_code, multi_code};
use crate::ffi::{
    self, CURL, CURL_SOCKET_TIMEOUT, CURL_WAIT_POLLIN, CURL_WAIT_POLLOUT, CURL_WAIT_POLLPRI, CURLM,
    CURLM_BAD_EASY_HANDLE, CURLM_BAD_FUNCTION_ARGUMENT, CURLM_BAD_HANDLE, CURLM_OK,
    CURLM_OUT_OF_MEMORY, CURLM_RECURSIVE_API_CALL, CURLM_UNKNOWN_OPTION, CURLM_WAKEUP_FAILURE,
    CURLMSG_DONE, CURLMcode, CURLMinfo_offt, CURLMoption, CURLMsg, curl_multi_timer_callback,
    curl_notify_callback, curl_off_t, curl_socket_callback, curl_socket_t, curl_waitfd,
};
use crate::gate::{Direct, Frame, MultiCall, MultiEntry, MultiStack, Reach, Recursive};
use crate::setopt::function;

/// C's `CURL_MULTI_HANDLE`, which tells a live multi.
const MAGIC: u32 = 0x000b_ab1e;

/// What the core holds for each transfer: the application's handle.
pub(crate) struct CHost;

impl Host for CHost {
    type Transfer = NonNull<ShimEasy>;
    /// The socket's `socketp` (`curl_multi_assign`).
    type Socket = *mut c_void;

    /// `CURLOPT_CURLU`'s handle, read through its pointer as the transfer
    /// starts, as C reads `set.uh`; the handle holds only the pointer.
    fn start_url(transfer: &NonNull<ShimEasy>) -> Option<curl_core::url::SharedUrl> {
        // SAFETY: a transfer's owner is a live handle while it is added.
        let u = unsafe { transfer.as_ref() }.set.get().curlu;
        // SAFETY: a `CURLOPT_CURLU` that is not NULL is a handle from
        // `curl_url`, which the application keeps live while the transfer
        // it is set for runs, as C requires of `set.uh`.
        let shared = unsafe { crate::url::shared(u) }?;
        Some(curl_core::url::SharedUrl::clone(&shared))
    }
}

/// The application's multi callbacks, as setopt left them.
#[derive(Clone, Copy)]
struct MultiCallbacks {
    socket: curl_socket_callback,
    socket_data: *mut c_void,
    timer: curl_multi_timer_callback,
    timer_data: *mut c_void,
    notify: curl_notify_callback,
    notify_data: *mut c_void,
    push: ffi::curl_push_callback,
    push_data: *mut c_void,
}

pub(crate) struct ShimMulti {
    /// Atomic: `curl_multi_wakeup` reads it from other threads.
    magic: AtomicU32,
    pub(crate) stack: MultiStack,
    core: UnsafeCell<Multi<CHost>>,
    waker: Option<TryArc<Waker>>,
    cb: Cell<MultiCallbacks>,
    /// The handle a notification about the multi itself names, and the
    /// socket callback a socket of the multi's own work, a connection
    /// shutting down (C's `multi->admin`).
    admin: ShimEasy,
    /// What a private multi's callbacks were last told, once
    /// `curl_easy_perform_ev` drove it: they stay set on it until it is
    /// freed, as C's `events_socket` does.
    pub(crate) events: RefCell<Option<EventTable>>,
}

impl ShimMulti {
    /// A multi of `kind` on the system's network, its ids C's: row 0 is
    /// C's admin handle's. Without a waker, which takes a descriptor,
    /// `curl_multi_wakeup` fails, as in C.
    fn new(kind: MultiKind) -> Result<ShimMulti, OutOfMemory> {
        ShimMulti::around(Multi::new(kind, Ids::AsC)?)
    }

    fn around(core: Multi<CHost>) -> Result<ShimMulti, OutOfMemory> {
        let waker = core.waker();
        Ok(ShimMulti {
            magic: AtomicU32::new(MAGIC),
            stack: MultiStack::default(),
            core: UnsafeCell::new(core),
            waker,
            cb: Cell::new(MultiCallbacks {
                socket: None,
                socket_data: ptr::null_mut(),
                timer: None,
                timer_data: ptr::null_mut(),
                notify: None,
                notify_data: ptr::null_mut(),
                push: None,
                push_data: ptr::null_mut(),
            }),
            admin: ShimEasy::internal(),
            events: RefCell::new(None),
        })
    }

    /// The multi `curl_multi_init` makes.
    fn boxed() -> Result<NonNull<ShimMulti>, OutOfMemory> {
        let multi = ShimMulti::new(MultiKind::Application)?;
        Ok(NonNull::from(Box::leak(try_box(multi)?)))
    }

    /// As `curl_multi_init`, over `net`.
    #[cfg(all(test, feature = "openssl-tls"))]
    pub(crate) fn boxed_with(net: Box<dyn Net + Send>) -> Result<NonNull<ShimMulti>, OutOfMemory> {
        let core = Multi::with_net(MultiKind::Application, Ids::AsC, net)?;
        Ok(NonNull::from(Box::leak(try_box(ShimMulti::around(core)?)?)))
    }

    /// The multi `curl_easy_perform` runs a handle in (C's `multi_easy`),
    /// the handle's to own.
    pub(crate) fn private() -> Result<OwnedMulti, OutOfMemory> {
        let multi = ShimMulti::new(MultiKind::HandleOwn)?;
        Ok(OwnedMulti(NonNull::from(Box::leak(try_box(multi)?))))
    }

    /// Free a multi with no transfers in it, through the pointer it was
    /// made with, which its owner gives up.
    fn free(owned: OwnedMulti) {
        let multi = owned.0;
        std::mem::forget(owned);
        // SAFETY: an owner's pointer is the one the multi was made with,
        // live until this, its one free.
        let m = unsafe { multi.as_ref() };
        // SAFETY: nothing runs on a multi being freed, so nothing else
        // borrows its core.
        let core = unsafe { &mut *m.core.get() };
        assert!(core.next_transfer(None).is_none(), "a multi is freed empty");
        // A perform's callbacks hear its cleanup.
        if let Some(table) = m.events.borrow_mut().as_mut() {
            core.close_connections(table);
        }
        m.magic.store(0, Ordering::Relaxed);
        // SAFETY: made by `Box::leak` and given up by its owner, so not
        // used again; the pointer has the box's own provenance.
        drop(unsafe { Box::from_raw(multi.as_ptr()) });
    }

    /// The core of a handle's private multi, which only
    /// `curl_easy_perform` drives and no application call names, lent to
    /// `f` as a call on the multi, counted while it runs: a function `f`
    /// calls with nothing lent (a share's lock function, a socket's close
    /// function) finds the multi busy, and its call is refused, as one
    /// inside any multi call is.
    pub(crate) fn with_private_core<R>(
        &self,
        f: impl FnOnce(&mut Multi<CHost>) -> R,
    ) -> Result<R, Recursive> {
        let entry = self.stack.hold()?;
        let Reach::Direct(direct) = entry.reach else {
            return Err(Recursive);
        };
        // SAFETY: the witness is of `entry`, held while the borrow lasts.
        Ok(f(unsafe { self.core_mut(direct) }))
    }

    /// The core, borrowed, with the gate's witness that nothing runs on
    /// the multi.
    ///
    /// # Safety
    ///
    /// The witness is of the call under way, which holds its entry while
    /// the borrow lasts: no other call is under way, so nothing else
    /// borrows the core until this borrow ends.
    #[expect(clippy::mut_from_ref, reason = "the gate keeps the borrow unique")]
    pub(crate) unsafe fn core_mut(&self, _direct: Direct) -> &mut Multi<CHost> {
        // SAFETY: as the caller guarantees.
        unsafe { &mut *self.core.get() }
    }

    pub(crate) fn as_c(&self) -> *mut CURLM {
        ptr::from_ref(self).cast_mut().cast()
    }
}

/// A multi's owner: the pointer it was made with, whose drop frees it
/// (`ShimMulti::free`). Only the multi's making and the application's
/// pointer to it, given up to `curl_multi_cleanup`, make one, so a
/// reference to the multi is never turned back into its owner.
pub(crate) struct OwnedMulti(NonNull<ShimMulti>);

impl OwnedMulti {
    /// The owner of the multi the application's `m` points to, which it
    /// gives up.
    ///
    /// # Safety
    ///
    /// `m` is a pointer `curl_multi_init` returned, not used again.
    unsafe fn from_c(m: *mut CURLM) -> OwnedMulti {
        OwnedMulti(NonNull::new(m.cast::<ShimMulti>()).expect("a live multi is not NULL"))
    }

    /// The multi, to reach for as long as its owner lives.
    pub(crate) fn as_ptr(&self) -> NonNull<ShimMulti> {
        self.0
    }
}

impl Drop for OwnedMulti {
    fn drop(&mut self) {
        ShimMulti::free(OwnedMulti(self.0));
    }
}

/// The live multi `m` points to.
///
/// # Safety
///
/// `m` is NULL or a pointer `curl_multi_init` returned.
unsafe fn handle<'a>(m: *mut CURLM) -> Option<&'a ShimMulti> {
    let multi = NonNull::new(m.cast::<ShimMulti>())?;
    // SAFETY: as the caller guarantees.
    let multi = unsafe { multi.as_ref() };
    (multi.magic.load(Ordering::Relaxed) == MAGIC).then_some(multi)
}

/// Admit `call` on the multi at `m`, as `CURL_MAPI_ENTER` does.
///
/// # Safety
///
/// As `handle`.
unsafe fn enter<'a>(m: *mut CURLM, call: MultiCall) -> Result<MultiEntry<'a>, CURLMcode> {
    // SAFETY: as the caller guarantees.
    let multi = unsafe { handle(m) }.ok_or(CURLM_BAD_HANDLE)?;
    multi
        .stack
        .enter(call)
        .map_err(|Recursive| CURLM_RECURSIVE_API_CALL)
}

/// The multi the entry admitted a call on.
///
/// # Safety
///
/// `m` is the handle `enter` admitted the call on.
pub(crate) unsafe fn multi<'a>(m: *mut CURLM) -> &'a ShimMulti {
    // SAFETY: as the caller guarantees.
    unsafe { &*m.cast::<ShimMulti>() }
}

/// The application's multi callbacks behind the core's events.
pub(crate) struct ShimEvents<'a> {
    multi: &'a ShimMulti,
}

impl<'a> ShimEvents<'a> {
    pub(crate) fn new(multi: &'a ShimMulti) -> ShimEvents<'a> {
        ShimEvents { multi }
    }
}

impl MultiEvents<CHost> for ShimEvents<'_> {
    /// The handle is in the multi from here, so the add's timer callback
    /// reaches it (a setopt on it, for one); an add the timer refuses
    /// sends it home again.
    fn added(&mut self, id: TransferId, owner: &NonNull<ShimEasy>) {
        // SAFETY: a transfer's owner is its live handle, which the add
        // borrows.
        unsafe { owner.as_ref() }.attach(NonNull::from(self.multi), id);
    }

    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<CHost>> {
        self.multi.cb.get().notify.is_some().then_some(self as _)
    }

    /// A DoH probe has a handle of its own, as C's does: the application's
    /// callbacks name it, with no private data of the master's, and it is
    /// never the application's to add, remove or clean up (`doh_probe_run`).
    fn internal(
        &mut self,
        cx: &mut EventCx<'_, CHost>,
        master: TransferId,
        easy: Box<Easy>,
    ) -> Result<(Box<Easy>, Option<NonNull<ShimEasy>>), OutOfMemory> {
        let &parent = cx.owner(master).expect("the stepping transfer");
        // SAFETY: a transfer's owner is its live handle.
        let child = ShimEasy::doh_probe(unsafe { parent.as_ref() }, easy)?;
        // SAFETY: made above, live until `internal_gone`.
        let shim = unsafe { child.as_ref() };
        let easy = shim.detach().expect("a probe's handle, made above");
        shim.attach_internal(NonNull::from(self.multi));
        Ok((easy, Some(child)))
    }

    fn internal_gone(&mut self, easy: Box<Easy>, host: NonNull<ShimEasy>) {
        // SAFETY: made by `internal`, handed to the application only for
        // the length of its callbacks.
        let child = unsafe { host.as_ref() };
        child.return_home(easy);
        child.release_internal();
        // SAFETY: as above, and not used again.
        unsafe { easy::curl_easy_cleanup(host.as_ptr().cast()) };
    }

    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<CHost>> {
        self.multi.cb.get().timer.is_some().then_some(self as _)
    }

    fn on_push(&mut self) -> Option<&mut dyn OnPush<CHost>> {
        self.multi.cb.get().push.is_some().then_some(self as _)
    }

    /// The handle the application's push function took is closed, as C's
    /// `discard_newhandle` closes it: out of the multi by now if `added`
    /// attached it, so it goes home and the cleanup removes it from
    /// nothing.
    fn unpushed(&mut self, easy: Box<Easy>, owner: NonNull<ShimEasy>) {
        // SAFETY: made by `push` and live until this cleanup: the push
        // function took it, but the library closes it, as C's does.
        let child = unsafe { owner.as_ref() };
        child.return_home(easy);
        // SAFETY: as above, and not used again.
        unsafe { easy::curl_easy_cleanup(owner.as_ptr().cast()) };
    }

    fn on_socket(&mut self) -> Option<&mut dyn OnSocket<CHost>> {
        self.multi.cb.get().socket.is_some().then_some(self as _)
    }
}

impl OnTimer<CHost> for ShimEvents<'_> {
    fn timer(&mut self, cx: &mut EventCx<'_, CHost>, change: TimerChange) -> Result<(), Abort> {
        let cb = self.multi.cb.get();
        let Some(f) = cb.timer else { return Ok(()) };
        let ms = match change {
            // C's timeout is an `int`.
            TimerChange::Set(d) => {
                c_int::try_from(d.as_millis()).map_or(c_long::from(c_int::MAX), c_long::from)
            }
            TimerChange::Clear => -1,
        };
        let frame = Frame::Event(NonNull::from(cx).cast());
        let me = self.multi.as_c();
        // `cx` is not used again until `lend` returns.
        let rc = self.multi.stack.lend(frame, || {
            // SAFETY: the application's timer function takes its data.
            unsafe { f(me, ms, cb.timer_data) }
        });
        if crate::callbacks::aborts(rc) {
            Err(Abort)
        } else {
            Ok(())
        }
    }
}

impl OnNotify<CHost> for ShimEvents<'_> {
    fn notify(&mut self, cx: &mut NotifyCx<'_, CHost>, n: Notification) {
        let cb = self.multi.cb.get();
        let Some(f) = cb.notify else { return };
        let (kind, easy) = match n {
            Notification::InfoRead => (ffi::CURLMNOTIFY_INFO_READ, self.multi.admin.as_c()),
            Notification::EasyDone(id) => (
                ffi::CURLMNOTIFY_EASY_DONE,
                cx.owner(id).map_or(ptr::null_mut(), |e| e.as_ptr().cast()),
            ),
        };
        let frame = Frame::Notify(NonNull::from(cx).cast());
        let me = self.multi.as_c();
        self.multi.stack.lend(frame, || {
            // SAFETY: the application's notify function takes its data.
            unsafe { f(me, kind as c_uint, easy, cb.notify_data) }
        });
    }
}

impl OnPush<CHost> for ShimEvents<'_> {
    /// The application's push function is handed a handle made for the
    /// push and the promise's fields (`push_promise`); its verdict decides
    /// the handle's fate, which the library cleans up unless it is taken.
    fn push(
        &mut self,
        cx: &mut EventCx<'_, CHost>,
        offer: &PushOffer<'_>,
        easy: Box<Easy>,
    ) -> Pushed<CHost> {
        let cb = self.multi.cb.get();
        let Some(f) = cb.push else {
            return Pushed::Denied;
        };
        let Some(&parent) = cx.owner(offer.parent) else {
            return Pushed::Denied;
        };
        let Ok(headers) = crate::push::Headers::of(offer.fields) else {
            return Pushed::Denied;
        };
        // SAFETY: a transfer's owner is its live handle.
        let Ok(child) = ShimEasy::pushed(unsafe { parent.as_ref() }, easy) else {
            return Pushed::Denied;
        };
        let frame = Frame::Event(NonNull::from(cx).cast());
        // `cx` is not used again until `lend` returns.
        let rc = self.multi.stack.lend(frame, || {
            // SAFETY: the application's push function takes the handles,
            // the fields, live for the call, and its data.
            unsafe {
                f(
                    parent.as_ptr().cast(),
                    child.as_ptr().cast(),
                    headers.len(),
                    headers.as_c(),
                    cb.push_data,
                )
            }
        });
        if rc == ffi::CURL_PUSH_OK {
            // SAFETY: made above, live until the multi or a cleanup has it.
            // The application may have added the handle to a multi from
            // its callback: it is the application's there, and the push is
            // refused.
            let Ok(easy) = unsafe { child.as_ref() }.detach() else {
                return Pushed::Failed;
            };
            return Pushed::Accepted { easy, owner: child };
        }
        // SAFETY: made above, and handed to no one.
        unsafe { easy::curl_easy_cleanup(child.as_ptr().cast()) };
        if rc == ffi::CURL_PUSH_ERROROUT {
            Pushed::Failed
        } else {
            Pushed::Denied
        }
    }
}

impl OnSocket<CHost> for ShimEvents<'_> {
    fn socket(
        &mut self,
        cx: &mut EventCx<'_, CHost>,
        who: SocketFor,
        s: SocketKey,
        what: SocketWhat,
        assigned: Option<*mut c_void>,
    ) -> Result<(), Abort> {
        let cb = self.multi.cb.get();
        let Some(f) = cb.socket else { return Ok(()) };
        let what = match what {
            SocketWhat::In => ffi::CURL_POLL_IN,
            SocketWhat::Out => ffi::CURL_POLL_OUT,
            SocketWhat::InOut => ffi::CURL_POLL_INOUT,
            SocketWhat::Remove => ffi::CURL_POLL_REMOVE,
        };
        let easy: *mut CURL = match who {
            SocketFor::Transfer(id) => cx.owner(id).map_or(ptr::null_mut(), |e| e.as_ptr().cast()),
            SocketFor::Multi => self.multi.admin.as_c(),
        };
        let socketp = assigned.unwrap_or(ptr::null_mut());
        let frame = Frame::Event(NonNull::from(cx).cast());
        // `cx` is not used again until `lend` returns.
        let rc = self.multi.stack.lend(frame, || {
            // SAFETY: the application's socket function takes its data.
            unsafe { f(easy, s.get(), what, cb.socket_data, socketp) }
        });
        if crate::callbacks::aborts(rc) {
            Err(Abort)
        } else {
            Ok(())
        }
    }
}

/// The application's callbacks as `curl_multi_cleanup` calls them: the
/// socket callback only.
struct Cleanup<'a>(ShimEvents<'a>);

impl MultiEvents<CHost> for Cleanup<'_> {
    fn internal_gone(&mut self, easy: Box<Easy>, host: NonNull<ShimEasy>) {
        self.0.internal_gone(easy, host);
    }

    fn on_socket(&mut self) -> Option<&mut dyn OnSocket<CHost>> {
        self.0.on_socket()
    }
}

/// What adds and removes transfers: the multi's core, or the context a
/// notification lends; other callbacks cannot reach it.
enum Core<'a> {
    Direct(&'a mut Multi<CHost>),
    Notify(&'a mut NotifyCx<'static, CHost>),
}

impl Core<'_> {
    fn of(multi: &ShimMulti, reach: Reach) -> Result<Core<'_>, Recursive> {
        match reach {
            // SAFETY: the reach is direct: nothing else borrows the core.
            Reach::Direct(direct) => Ok(Core::Direct(unsafe { multi.core_mut(direct) })),
            // SAFETY: the notification lent its context and does not use
            // it until its callback returns.
            Reach::Frame(Frame::Notify(cx)) => Ok(Core::Notify(unsafe { &mut *cx.as_ptr() })),
            Reach::Frame(Frame::Event(_) | Frame::Transfer(_)) => Err(Recursive),
        }
    }

    /// Every socket the transfers wait on, as `Multi::sockets`.
    fn sockets(
        &mut self,
        ev: &mut ShimEvents<'_>,
        f: impl FnMut(SocketKey, Events),
    ) -> Result<(), MultiErrorKind> {
        match self {
            Core::Direct(core) => core.sockets(ev, f),
            Core::Notify(cx) => cx.sockets(ev, f),
        }
    }

    /// Wait for the multi's sockets or `extra`, as `Multi::wait`.
    fn wait(
        &mut self,
        extra: &mut [PollFd<'_>],
        max: Duration,
        mode: WaitMode,
        ev: &mut ShimEvents<'_>,
    ) -> Result<u32, MultiErrorKind> {
        match self {
            Core::Direct(core) => core.wait(extra, max, mode, ev),
            Core::Notify(cx) => cx.wait(extra, max, mode, ev),
        }
    }
}

/// Add the handle `easy` to `multi`, reached as the gate said
/// (`Curl_multi_add_handle`).
pub(crate) fn add(multi: &ShimMulti, reach: Reach, easy: &ShimEasy) -> Result<(), MultiError> {
    if easy.added().is_some() {
        return Err(MultiError::AddedAlready);
    }
    let core = Core::of(multi, reach).map_err(|_| MultiError::RecursiveApiCall)?;
    let mut transfer = easy.detach()?;
    let owner = NonNull::from(easy);
    // Cleared as early as possible (multi.c:516), once the handle is known
    // to be one to add.
    easy.clear_error_buffer();
    // The body is sized as the transfer starts, the application's fields
    // as they are now (`Curl_pretransfer`).
    let set = easy.set.get();
    if crate::callbacks::sync_upload(transfer.options_mut(), owner, &set).is_err() {
        easy.return_home(transfer);
        return Err(MultiErrorKind::OutOfMemory.into());
    }
    let mut ev = ShimEvents::new(multi);
    let added = match core {
        Core::Direct(core) => core.add(transfer, owner, &mut ev),
        Core::Notify(cx) => cx.add(transfer, owner, &mut ev),
    };
    match added {
        Ok(id) => {
            assert_eq!(
                easy.added(),
                Some((NonNull::from(multi), id)),
                "attached as added"
            );
            Ok(())
        }
        Err(e) => {
            easy.return_home(e.easy);
            Err(e.kind.into())
        }
    }
}

/// Take the handle `easy` out of `multi`, reached as the gate said
/// (`Curl_multi_remove_handle`): one in no multi is out already.
pub(crate) fn remove(multi: &ShimMulti, reach: Reach, easy: &ShimEasy) -> Result<(), MultiError> {
    let Some((home, id)) = easy.added() else {
        return Ok(());
    };
    if home != NonNull::from(multi) {
        return Err(MultiErrorKind::BadEasyHandle.into());
    }
    let core = Core::of(multi, reach).map_err(|_| MultiError::RecursiveApiCall)?;
    let mut ev = ShimEvents::new(multi);
    let removed = match core {
        Core::Direct(core) => core.remove(id, &mut ev),
        Core::Notify(cx) => cx.remove(id, &mut ev),
    }
    .expect("an added handle is in its multi");
    easy.return_home(removed.easy);
    removed.status.map_err(MultiError::from)
}

#[unsafe(no_mangle)]
pub extern "C" fn curl_multi_init() -> *mut CURLM {
    match ShimMulti::boxed() {
        Ok(multi) => multi.as_ptr().cast(),
        Err(OutOfMemory) => ptr::null_mut(),
    }
}
const _: ffi::proto::curl_multi_init = curl_multi_init;

/// # Safety
///
/// `m` is NULL or a live multi, not used again on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_cleanup(m: *mut CURLM) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::Cleanup) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    let Reach::Direct(direct) = entry.reach else {
        unreachable!("cleanup does not recurse");
    };
    // SAFETY: cleanup does not recurse, so nothing else runs on the multi.
    let core = unsafe { multi.core_mut(direct) };
    // The handles stay the application's, on their own again; the timer
    // is not told (multi.c's cleanup removes nothing through it), but the
    // socket callback hears of each socket that closes.
    let mut ev = Cleanup(ShimEvents::new(multi));
    while let Some(id) = core.next_transfer(None) {
        let removed = core.remove(id, &mut ev).expect("just found");
        // SAFETY: a transfer's owner is a live handle while it is added.
        unsafe { removed.owner.as_ref() }.return_home(removed.easy);
    }
    // Then its connections, the socket callback told of each socket as
    // the multi's own (`Curl_cpool_destroy`, `Curl_cshutdn_destroy`).
    core.close_connections(&mut ev);
    drop(entry);
    // SAFETY: `m` is the pointer `curl_multi_init` returned (the gate
    // admitted it), which the caller does not use again.
    drop(unsafe { OwnedMulti::from_c(m) });
    CURLM_OK
}
const _: ffi::proto::curl_multi_cleanup = curl_multi_cleanup;

/// # Safety
///
/// `m` is NULL or a live multi; `curl` is NULL or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_add_handle(m: *mut CURLM, curl: *mut CURL) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::AddHandle) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { easy::handle(curl) }) else {
        return CURLM_BAD_EASY_HANDLE;
    };
    // From a callback of a call working on the handle, it stays where it
    // is (DIVERGENCE.md).
    if easy.out_of_reach() {
        return CURLM_RECURSIVE_API_CALL;
    }
    if easy.added().is_none() {
        // The handle's own multi goes (multi.c:521).
        easy.drop_private();
    }
    // SAFETY: admitted on `m`.
    match add(unsafe { multi(m) }, entry.reach, easy) {
        Ok(()) => CURLM_OK,
        Err(kind) => multi_code(kind),
    }
}
const _: ffi::proto::curl_multi_add_handle = curl_multi_add_handle;

/// # Safety
///
/// `m` is NULL or a live multi; `curl` is NULL or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_remove_handle(m: *mut CURLM, curl: *mut CURL) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::RemoveHandle) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { easy::handle(curl) }) else {
        return CURLM_BAD_EASY_HANDLE;
    };
    // SAFETY: admitted on `m`.
    match remove(unsafe { multi(m) }, entry.reach, easy) {
        Ok(()) => CURLM_OK,
        Err(kind) => multi_code(kind),
    }
}
const _: ffi::proto::curl_multi_remove_handle = curl_multi_remove_handle;

/// Write `n` through `out`, if the application gave somewhere to.
///
/// # Safety
///
/// `out` is NULL or valid for a write.
unsafe fn put<T>(out: *mut T, n: T) {
    if !out.is_null() {
        // SAFETY: as the caller guarantees.
        unsafe { out.write(n) };
    }
}

pub(crate) fn running(n: u32) -> c_int {
    c_int::try_from(n).unwrap_or(c_int::MAX)
}

/// # Safety
///
/// `m` is NULL or a live multi; `running_handles` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_perform(
    m: *mut CURLM,
    running_handles: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::Perform) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    let Reach::Direct(direct) = entry.reach else {
        unreachable!("perform does not recurse");
    };
    // SAFETY: admitted on `m`, which nothing else runs on.
    let multi = unsafe { multi(m) };
    // SAFETY: as above.
    let result = unsafe { multi.core_mut(direct) }.perform(&mut ShimEvents::new(multi));
    match result {
        Ok(n) => {
            // SAFETY: as the caller guarantees.
            unsafe { put(running_handles, running(n)) };
            CURLM_OK
        }
        Err(kind) => multi_code(kind),
    }
}
const _: ffi::proto::curl_multi_perform = curl_multi_perform;

/// # Safety
///
/// `m` is NULL or a live multi; `running_handles` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_socket_action(
    m: *mut CURLM,
    s: curl_socket_t,
    _ev_bitmask: c_int,
    running_handles: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::SocketAction) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    let Reach::Direct(direct) = entry.reach else {
        unreachable!("socket_action does not recurse");
    };
    let what = if s == CURL_SOCKET_TIMEOUT {
        SocketEvent::Timeout
    } else {
        SocketEvent::Socket(SocketKey::new(s))
    };
    // SAFETY: admitted on `m`, which nothing else runs on.
    let multi = unsafe { multi(m) };
    // SAFETY: as above.
    let core = unsafe { multi.core_mut(direct) };
    let result = core.socket_action(what, &mut ShimEvents::new(multi));
    // Told even when a callback aborted (`multi_socket`'s `out`).
    // SAFETY: as the caller guarantees.
    unsafe { put(running_handles, running(core.counts().running)) };
    match result {
        Ok(_) => CURLM_OK,
        Err(kind) => multi_code(kind),
    }
}

/// `curl_multi_socket_action` without its event mask, for programs of
/// old.
///
/// # Safety
///
/// As `curl_multi_socket_action`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_socket(
    m: *mut CURLM,
    s: curl_socket_t,
    running_handles: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    unsafe { socket_call(m, MultiCall::Socket, Some(s), running_handles) }
}
const _: ffi::proto::curl_multi_socket = curl_multi_socket;

/// Run every transfer, as `curl_multi_perform` does, telling the socket
/// callback what each waits on (`multi_socket` with `checkall`).
///
/// # Safety
///
/// `m` is NULL or a live multi; `running_handles` is NULL or points at an
/// `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_socket_all(
    m: *mut CURLM,
    running_handles: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    unsafe { socket_call(m, MultiCall::SocketAll, None, running_handles) }
}
const _: ffi::proto::curl_multi_socket_all = curl_multi_socket_all;

/// A socket call on `m` as `call`: for the socket `s`, or for every
/// transfer without one.
///
/// # Safety
///
/// As `curl_multi_socket_all`.
unsafe fn socket_call(
    m: *mut CURLM,
    call: MultiCall,
    s: Option<curl_socket_t>,
    running_handles: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, call) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    let Reach::Direct(direct) = entry.reach else {
        unreachable!("socket calls do not recurse");
    };
    // SAFETY: admitted on `m`, which nothing else runs on.
    let multi = unsafe { multi(m) };
    // SAFETY: as above.
    let core = unsafe { multi.core_mut(direct) };
    let mut events = ShimEvents::new(multi);
    let result = match s {
        Some(CURL_SOCKET_TIMEOUT) => core
            .socket_action(SocketEvent::Timeout, &mut events)
            .map(|_| ()),
        Some(s) => core
            .socket_action(SocketEvent::Socket(SocketKey::new(s)), &mut events)
            .map(|_| ()),
        None => core.perform(&mut events).map(|_| ()),
    };
    // SAFETY: as the caller guarantees.
    unsafe { put(running_handles, running(core.counts().running)) };
    match result {
        Ok(()) => CURLM_OK,
        Err(kind) => multi_code(kind),
    }
}

/// The handles in `m`, in the order they joined it, then NULL, in an
/// array the application frees with `curl_free`; NULL for no memory, or
/// inside a transfer's callback, where they are not reached.
///
/// # Safety
///
/// `m` is NULL or a live multi.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_get_handles(m: *mut CURLM) -> *mut *mut CURL {
    // SAFETY: as the caller guarantees.
    let Ok(entry) = (unsafe { enter(m, MultiCall::GetHandles) }) else {
        return ptr::null_mut();
    };
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    let mut handles: Vec<*mut CURL> = Vec::new();
    let mut gather = |owners: &mut dyn Iterator<Item = &NonNull<ShimEasy>>| {
        for owner in owners {
            if handles.try_push(owner.as_ptr().cast()).is_err() {
                return false;
            }
        }
        true
    };
    let gathered = match entry.reach {
        // SAFETY: the reach is direct.
        Reach::Direct(direct) => gather(&mut unsafe { multi.core_mut(direct) }.owners()),
        // SAFETY: as in `curl_multi_info_read`.
        Reach::Frame(Frame::Event(cx)) => gather(&mut unsafe { &*cx.as_ptr() }.owners()),
        // SAFETY: as above.
        Reach::Frame(Frame::Notify(cx)) => gather(&mut unsafe { &*cx.as_ptr() }.owners()),
        Reach::Frame(Frame::Transfer(_)) => return ptr::null_mut(),
    };
    if !gathered {
        return ptr::null_mut();
    }
    let size = (handles.len() + 1) * core::mem::size_of::<*mut CURL>();
    let a = crate::root::allocator().malloc(size).cast::<*mut CURL>();
    if a.is_null() {
        return a;
    }
    for (i, h) in handles.iter().chain([&ptr::null_mut()]).enumerate() {
        // SAFETY: `a` has room for the handles and the NULL after them.
        let at = unsafe { a.add(i) };
        // SAFETY: as above.
        unsafe { at.write(*h) };
    }
    a
}
const _: ffi::proto::curl_multi_get_handles = curl_multi_get_handles;

/// # Safety
///
/// `m` is NULL or a live multi.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_assign(
    m: *mut CURLM,
    s: curl_socket_t,
    socketp: *mut c_void,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::Assign) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    let key = SocketKey::new(s);
    let value = (!socketp.is_null()).then_some(socketp);
    let assigned = match entry.reach {
        Reach::Direct(direct) => {
            // SAFETY: admitted on `m`, which nothing else runs on.
            let multi = unsafe { multi(m) };
            // SAFETY: as above.
            unsafe { multi.core_mut(direct) }.assign(key, value)
        }
        // SAFETY: the callback lent its context and does not use it until
        // it returns.
        Reach::Frame(Frame::Event(cx)) => unsafe { &mut *cx.as_ptr() }.assign(key, value),
        // SAFETY: as above.
        Reach::Frame(Frame::Notify(cx)) => unsafe { &mut *cx.as_ptr() }.assign(key, value),
        // A transfer's handler reaches only its transfers.
        Reach::Frame(Frame::Transfer(_)) => Err(UnknownSocket),
    };
    match assigned {
        Ok(()) => CURLM_OK,
        Err(UnknownSocket) => ffi::CURLM_BAD_SOCKET,
    }
}
const _: ffi::proto::curl_multi_assign = curl_multi_assign;
const _: ffi::proto::curl_multi_socket_action = curl_multi_socket_action;

/// The message to point the application at, kept in the transfer's
/// handle until the next one.
fn message(m: Option<Message<'_, CHost>>, queued: &mut c_int) -> *mut CURLMsg {
    let Some(m) = m else { return ptr::null_mut() };
    *queued = c_int::try_from(m.remaining).unwrap_or(c_int::MAX);
    // SAFETY: a transfer's owner is a live handle while it is added.
    let easy = unsafe { m.owner.as_ref() };
    let code = match m.result {
        Ok(()) => ffi::CURLE_OK,
        Err(kind) => easy_code(kind),
    };
    let msg = easy.msg.get();
    // SAFETY: the message is the handle's, written only here, and read by
    // the application until the next call.
    unsafe {
        msg.write(CURLMsg {
            msg: CURLMSG_DONE,
            easy_handle: easy.as_c(),
            data: ffi::CURLMsg_data { result: code },
        })
    };
    msg
}

/// # Safety
///
/// `m` is NULL or a live multi; `msgs_in_queue` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_info_read(
    m: *mut CURLM,
    msgs_in_queue: *mut c_int,
) -> *mut CURLMsg {
    let mut queued = 0;
    let msg = (|| {
        // SAFETY: as the caller guarantees.
        let entry = unsafe { enter(m, MultiCall::InfoRead) }.ok()?;
        // SAFETY: admitted on `m`.
        let multi = unsafe { multi(m) };
        let msg = match entry.reach {
            Reach::Direct(direct) => {
                // SAFETY: the reach is direct.
                message(unsafe { multi.core_mut(direct) }.info_read(), &mut queued)
            }
            Reach::Frame(Frame::Event(cx)) => {
                // SAFETY: the callback lent its context and does not use
                // it until it returns.
                message(unsafe { &mut *cx.as_ptr() }.info_read(), &mut queued)
            }
            Reach::Frame(Frame::Notify(cx)) => {
                // SAFETY: as above.
                message(unsafe { &mut *cx.as_ptr() }.info_read(), &mut queued)
            }
            // A transfer's handler reaches only its transfers.
            Reach::Frame(Frame::Transfer(_)) => ptr::null_mut(),
        };
        Some(msg)
    })()
    .unwrap_or(ptr::null_mut());
    // SAFETY: as the caller guarantees.
    unsafe { put(msgs_in_queue, queued) };
    msg
}
const _: ffi::proto::curl_multi_info_read = curl_multi_info_read;

/// # Safety
///
/// `m` is NULL or a live multi; `timeout_ms` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_timeout(m: *mut CURLM, timeout_ms: *mut c_long) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::Timeout) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    let due = match entry.reach {
        Reach::Direct(direct) => {
            // SAFETY: the reach is direct.
            unsafe { multi.core_mut(direct) }.timeout_traced(&mut ShimEvents::new(multi))
        }
        // SAFETY: as in `curl_multi_info_read`.
        Reach::Frame(Frame::Notify(cx)) => unsafe { &*cx.as_ptr() }.timeout(),
        Reach::Frame(Frame::Event(_) | Frame::Transfer(_)) => return CURLM_RECURSIVE_API_CALL,
    };
    // C's timeout is an `int`.
    let ms = due.map_or(-1, |d| {
        c_int::try_from(d.as_millis()).map_or(c_long::from(c_int::MAX), c_long::from)
    });
    // SAFETY: as the caller guarantees.
    unsafe { put(timeout_ms, ms) };
    CURLM_OK
}
const _: ffi::proto::curl_multi_timeout = curl_multi_timeout;

/// # Safety
///
/// `m` is NULL or a live multi; `pvalue` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_get_offt(
    m: *mut CURLM,
    info: CURLMinfo_offt,
    pvalue: *mut curl_off_t,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::GetOfft) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    if pvalue.is_null() {
        return CURLM_BAD_FUNCTION_ARGUMENT;
    }
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    let census = match entry.reach {
        // SAFETY: the reach is direct.
        Reach::Direct(direct) => unsafe { multi.core_mut(direct) }.census(),
        // SAFETY: as in `curl_multi_info_read`.
        Reach::Frame(Frame::Event(cx)) => unsafe { &*cx.as_ptr() }.census(),
        // SAFETY: as above.
        Reach::Frame(Frame::Notify(cx)) => unsafe { &*cx.as_ptr() }.census(),
        // SAFETY: as above.
        Reach::Frame(Frame::Transfer(cx)) => unsafe { &*cx.as_ptr() }.census(),
    };
    let off = |n: u64| curl_off_t::try_from(n).unwrap_or(curl_off_t::MAX);
    let value = match info {
        ffi::CURLMINFO_XFERS_CURRENT => off(census.counts.current.into()),
        ffi::CURLMINFO_XFERS_RUNNING => off(census.working().into()),
        ffi::CURLMINFO_XFERS_PENDING => off(census.pending.into()),
        ffi::CURLMINFO_XFERS_DONE => off(census.unread.into()),
        ffi::CURLMINFO_XFERS_ADDED => off(census.counts.added_ever),
        _ => {
            // SAFETY: checked non-NULL above.
            unsafe { pvalue.write(-1) };
            return CURLM_UNKNOWN_OPTION;
        }
    };
    // SAFETY: as above.
    unsafe { pvalue.write(value) };
    CURLM_OK
}
const _: ffi::proto::curl_multi_get_offt = curl_multi_get_offt;

/// The kind of notification C's number names.
pub(crate) fn notify_kind(n: c_uint) -> Option<NotifyKind> {
    match c_int::try_from(n).ok()? {
        ffi::CURLMNOTIFY_INFO_READ => Some(NotifyKind::InfoRead),
        ffi::CURLMNOTIFY_EASY_DONE => Some(NotifyKind::EasyDone),
        _ => None,
    }
}

/// # Safety
///
/// `m` is NULL or a live multi.
unsafe fn set_notify(m: *mut CURLM, call: MultiCall, n: c_uint, on: bool) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, call) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    let Some(kind) = notify_kind(n) else {
        return CURLM_UNKNOWN_OPTION;
    };
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    match entry.reach {
        // SAFETY: the reach is direct.
        Reach::Direct(direct) => unsafe { multi.core_mut(direct) }.set_notify(kind, on),
        // SAFETY: as in `curl_multi_info_read`.
        Reach::Frame(Frame::Event(cx)) => unsafe { &mut *cx.as_ptr() }.set_notify(kind, on),
        // SAFETY: as above.
        Reach::Frame(Frame::Notify(cx)) => unsafe { &mut *cx.as_ptr() }.set_notify(kind, on),
        Reach::Frame(Frame::Transfer(_)) => return CURLM_RECURSIVE_API_CALL,
    }
    CURLM_OK
}

/// # Safety
///
/// `m` is NULL or a live multi.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_notify_enable(
    m: *mut CURLM,
    notification: c_uint,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    unsafe { set_notify(m, MultiCall::NotifyEnable, notification, true) }
}
const _: ffi::proto::curl_multi_notify_enable = curl_multi_notify_enable;

/// # Safety
///
/// `m` is NULL or a live multi.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_notify_disable(
    m: *mut CURLM,
    notification: c_uint,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    unsafe { set_notify(m, MultiCall::NotifyDisable, notification, false) }
}
const _: ffi::proto::curl_multi_notify_disable = curl_multi_notify_disable;

/// # Safety
///
/// `m` is NULL or a live multi; the argument is of the option's type.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_setopt(
    m: *mut CURLM,
    option: CURLMoption,
    mut args: ...
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::Setopt) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    if matches!(
        option,
        ffi::CURLMOPT_MAXCONNECTS
            | ffi::CURLMOPT_MAX_HOST_CONNECTIONS
            | ffi::CURLMOPT_MAX_TOTAL_CONNECTIONS
            | ffi::CURLMOPT_PIPELINING
            | ffi::CURLMOPT_MAX_CONCURRENT_STREAMS
    ) {
        // SAFETY: the application passes a long, the type of each.
        let n = unsafe { args.next_arg::<c_long>() };
        let limits = match entry.reach {
            // SAFETY: the reach is direct.
            Reach::Direct(direct) => unsafe { multi.core_mut(direct) }.conn_limits_mut(),
            // SAFETY: as in `curl_multi_info_read`.
            Reach::Frame(Frame::Event(cx)) => unsafe { &mut *cx.as_ptr() }.conn_limits_mut(),
            // SAFETY: as above.
            Reach::Frame(Frame::Notify(cx)) => unsafe { &mut *cx.as_ptr() }.conn_limits_mut(),
            Reach::Frame(Frame::Transfer(_)) => return CURLM_RECURSIVE_API_CALL,
        };
        return set_limit(limits, option, n);
    }
    if option == ffi::CURLMOPT_NETWORK_CHANGED {
        // SAFETY: the application passes a long, the option's type.
        let mut bits = unsafe { args.next_arg::<c_long>() };
        // Every bit was once 1, so 1 is all of them.
        if bits & ffi::CURLMNWC_CLEAR_ALL != 0 {
            bits = ffi::CURLMNWC_CLEAR_DNS | ffi::CURLMNWC_CLEAR_CONNS;
        }
        let names = bits & ffi::CURLMNWC_CLEAR_DNS != 0;
        let connections = bits & ffi::CURLMNWC_CLEAR_CONNS != 0;
        let Ok(core) = Core::of(multi, entry.reach) else {
            return CURLM_RECURSIVE_API_CALL;
        };
        let mut ev = ShimEvents::new(multi);
        match core {
            Core::Direct(core) => core.network_changed(names, connections, &mut ev),
            Core::Notify(cx) => cx.network_changed(names, connections, &mut ev),
        }
        return CURLM_OK;
    }
    // Options of HTTP/1 pipelining C has dropped: taken, and nothing done.
    if matches!(
        option,
        ffi::CURLMOPT_MAX_PIPELINE_LENGTH
            | ffi::CURLMOPT_CONTENT_LENGTH_PENALTY_SIZE
            | ffi::CURLMOPT_CHUNK_LENGTH_PENALTY_SIZE
            | ffi::CURLMOPT_PIPELINING_SITE_BL
            | ffi::CURLMOPT_PIPELINING_SERVER_BL
    ) {
        return CURLM_OK;
    }
    if matches!(
        option,
        ffi::CURLMOPT_RESOLVE_THREADS_MAX | ffi::CURLMOPT_QUICK_EXIT
    ) {
        // SAFETY: the application passes a long, the type of each.
        let n = unsafe { args.next_arg::<c_long>() };
        let setting = match resolving(option, n) {
            Ok(Some(setting)) => setting,
            Ok(None) => return CURLM_OK,
            Err(code) => return code,
        };
        macro_rules! apply {
            ($to:expr) => {
                match setting {
                    Resolving::ThreadsMax(max) => $to.set_resolve_threads_max(max),
                    Resolving::QuickExit(quick) => $to.set_quick_exit(quick),
                }
            };
        }
        match entry.reach {
            // SAFETY: the reach is direct.
            Reach::Direct(direct) => apply!(unsafe { multi.core_mut(direct) }),
            // SAFETY: as in `curl_multi_info_read`.
            Reach::Frame(Frame::Event(cx)) => apply!(unsafe { &mut *cx.as_ptr() }),
            // SAFETY: as above.
            Reach::Frame(Frame::Notify(cx)) => apply!(unsafe { &mut *cx.as_ptr() }),
            Reach::Frame(Frame::Transfer(_)) => return CURLM_RECURSIVE_API_CALL,
        }
        return CURLM_OK;
    }
    let mut cb = multi.cb.get();
    // SAFETY: the application passes a pointer, the type of each of these
    // options, and a function of the option's type.
    let p = unsafe { args.next_arg::<*mut c_void>() };
    match option {
        // SAFETY: as above.
        ffi::CURLMOPT_SOCKETFUNCTION => cb.socket = unsafe { function(p) },
        ffi::CURLMOPT_SOCKETDATA => cb.socket_data = p,
        // SAFETY: as above.
        ffi::CURLMOPT_TIMERFUNCTION => cb.timer = unsafe { function(p) },
        ffi::CURLMOPT_TIMERDATA => cb.timer_data = p,
        // SAFETY: as above.
        ffi::CURLMOPT_NOTIFYFUNCTION => cb.notify = unsafe { function(p) },
        ffi::CURLMOPT_NOTIFYDATA => cb.notify_data = p,
        // SAFETY: as above.
        ffi::CURLMOPT_PUSHFUNCTION => cb.push = unsafe { function(p) },
        ffi::CURLMOPT_PUSHDATA => cb.push_data = p,
        // The connection limits and the rest come with connections.
        _ => return CURLM_UNKNOWN_OPTION,
    }
    multi.cb.set(cb);
    CURLM_OK
}
const _: ffi::proto::curl_multi_setopt = curl_multi_setopt;

/// One of the multi's connection limits from its long, as C takes it:
/// 0 for none.
fn set_limit(limits: &mut ConnLimits, option: CURLMoption, n: c_long) -> CURLMcode {
    if option == ffi::CURLMOPT_PIPELINING {
        limits.multiplex = n & ffi::CURLPIPE_MULTIPLEX != 0;
        return CURLM_OK;
    }
    if option == ffi::CURLMOPT_MAX_CONCURRENT_STREAMS {
        // None, or more than an int holds, is C's 100.
        limits.max_streams = u32::try_from(n)
            .ok()
            .filter(|&n| i32::try_from(n).is_ok())
            .and_then(NonZeroU32::new)
            .unwrap_or(NonZeroU32::new(100).expect("not zero"));
        return CURLM_OK;
    }
    if option == ffi::CURLMOPT_MAXCONNECTS {
        // Read unsigned: past `UINT32_MAX`, a negative one among them,
        // changes nothing; 0 is the guess.
        #[allow(
            clippy::useless_conversion,
            reason = "an `unsigned long` is 32 bits on Windows"
        )]
        let n = u32::try_from(n as c_ulong).ok();
        if let Some(n) = n {
            limits.max_connects = NonZeroU32::new(n);
        }
        return CURLM_OK;
    }
    // Negative is refused and taken as 0; past `UINT32_MAX` is it.
    let (n, code) = match u64::try_from(n) {
        Ok(n) => (n, CURLM_OK),
        Err(_) => (0, CURLM_BAD_FUNCTION_ARGUMENT),
    };
    let max = NonZeroU32::new(u32::try_from(n).unwrap_or(u32::MAX));
    if option == ffi::CURLMOPT_MAX_HOST_CONNECTIONS {
        limits.max_host = max;
    } else {
        limits.max_total = max;
    }
    code
}

/// A setting of the multi's resolver.
#[derive(Clone, Copy)]
enum Resolving {
    ThreadsMax(NonZeroU32),
    QuickExit(bool),
}

/// `CURLMOPT_RESOLVE_THREADS_MAX` and `CURLMOPT_QUICK_EXIT` from their
/// long. The most threads is taken only by a build with the threaded
/// resolver, which refuses 0, negative and past `UINT32_MAX`; another
/// build takes any and has no threads to bound.
fn resolving(option: CURLMoption, n: c_long) -> Result<Option<Resolving>, CURLMcode> {
    if option == ffi::CURLMOPT_QUICK_EXIT {
        return Ok(Some(Resolving::QuickExit(n != 0)));
    }
    // Only the threaded resolver answers from a pool of threads.
    if !cfg!(feature = "threaded-resolver") {
        return Ok(None);
    }
    match u32::try_from(n).ok().and_then(NonZeroU32::new) {
        Some(max) => Ok(Some(Resolving::ThreadsMax(max))),
        None => Err(CURLM_BAD_FUNCTION_ARGUMENT),
    }
}

/// What C polls an extra descriptor for.
pub(crate) fn wait_events(events: i16) -> Events {
    let events = c_int::from(events);
    let mut e = Events::NONE;
    if events & CURL_WAIT_POLLIN != 0 {
        e = e | Events::IN;
    }
    if events & CURL_WAIT_POLLPRI != 0 {
        e = e | Events::PRI;
    }
    if events & CURL_WAIT_POLLOUT != 0 {
        e = e | Events::OUT;
    }
    e
}

/// What C reports for an extra descriptor.
pub(crate) fn wait_revents(r: Events) -> i16 {
    let mut mask = 0;
    if r.contains(Events::IN) {
        mask |= CURL_WAIT_POLLIN;
    }
    if r.contains(Events::OUT) {
        mask |= CURL_WAIT_POLLOUT;
    }
    if r.contains(Events::PRI) {
        mask |= CURL_WAIT_POLLPRI;
    }
    mask as i16
}

/// `curl_multi_wait` and `curl_multi_poll` (`multi_wait`).
///
/// # Safety
///
/// `m` is NULL or a live multi; `extra` holds `n` entries; `ret` is NULL
/// or writable.
unsafe fn wait(
    m: *mut CURLM,
    call: MultiCall,
    extra: *mut curl_waitfd,
    n: c_uint,
    timeout_ms: c_int,
    ret: *mut c_int,
    mode: WaitMode,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, call) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    let Ok(timeout) = u64::try_from(timeout_ms) else {
        return CURLM_BAD_FUNCTION_ARGUMENT;
    };
    let extra: &mut [curl_waitfd] = if n == 0 || extra.is_null() {
        &mut []
    } else {
        // SAFETY: the application gave `n` entries.
        unsafe { core::slice::from_raw_parts_mut(extra, n as usize) }
    };
    let polled = extra.iter().map(|e| {
        let events = wait_events(e.events);
        // One listed as none is passed over, as `Curl_poll` skips it; it
        // is no socket to borrow.
        if e.fd == ffi::CURL_SOCKET_BAD {
            return PollFd::absent(events);
        }
        // SAFETY: the application keeps its descriptors open for the
        // call, and this one is not `CURL_SOCKET_BAD`, the value no
        // borrowed socket holds.
        let fd = unsafe { BorrowedSocket::borrow_raw(e.fd) };
        PollFd::new(fd, events)
    });
    // A few on the stack, as C's `a_few_on_stack`, so a loop of waits
    // allocates nothing.
    const ON_STACK: usize = 10;
    let mut few;
    let mut more = Vec::new();
    let fds: &mut [PollFd<'_>] = match polled.clone().next() {
        None => &mut [],
        Some(any) if extra.len() <= ON_STACK => {
            few = [any; ON_STACK];
            for (slot, fd) in few.iter_mut().zip(polled) {
                *slot = fd;
            }
            &mut few[..extra.len()]
        }
        Some(_) => {
            if more.try_reserve_exact(extra.len()).is_err() {
                return CURLM_OUT_OF_MEMORY;
            }
            for fd in polled {
                more.try_push(fd).expect("reserved");
            }
            &mut more
        }
    };
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    // Inside a notification too, as C waits there (`curl_multi_wait`
    // is let in by `allow_ntfy_cb`).
    let Ok(mut core) = Core::of(multi, entry.reach) else {
        return CURLM_RECURSIVE_API_CALL;
    };
    let ready = core.wait(
        fds,
        Duration::from_millis(timeout),
        mode,
        &mut ShimEvents::new(multi),
    );
    for (e, fd) in extra.iter_mut().zip(fds.iter()) {
        e.revents = wait_revents(fd.revents());
    }
    match ready {
        Ok(ready) => {
            // SAFETY: as the caller guarantees.
            unsafe { put(ret, running(ready)) };
            CURLM_OK
        }
        Err(kind) => multi_code(kind),
    }
}

/// # Safety
///
/// As `wait`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_wait(
    m: *mut CURLM,
    extra_fds: *mut curl_waitfd,
    extra_nfds: c_uint,
    timeout_ms: c_int,
    ret: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    unsafe {
        wait(
            m,
            MultiCall::Wait,
            extra_fds,
            extra_nfds,
            timeout_ms,
            ret,
            WaitMode::Wait,
        )
    }
}
const _: ffi::proto::curl_multi_wait = curl_multi_wait;

/// # Safety
///
/// As `wait`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_poll(
    m: *mut CURLM,
    extra_fds: *mut curl_waitfd,
    extra_nfds: c_uint,
    timeout_ms: c_int,
    ret: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    unsafe {
        wait(
            m,
            MultiCall::Poll,
            extra_fds,
            extra_nfds,
            timeout_ms,
            ret,
            WaitMode::Poll,
        )
    }
}
const _: ffi::proto::curl_multi_poll = curl_multi_poll;

/// # Safety
///
/// `m` is NULL or a live multi, which may be in use on another thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_wakeup(m: *mut CURLM) -> CURLMcode {
    // No gate: the waker is outside the core and never changes.
    // SAFETY: as the caller guarantees.
    let Some(multi) = (unsafe { handle(m) }) else {
        return CURLM_BAD_HANDLE;
    };
    match multi.waker.as_deref().map(Waker::wake) {
        Some(Ok(())) => CURLM_OK,
        Some(Err(_)) | None => CURLM_WAKEUP_FAILURE,
    }
}
const _: ffi::proto::curl_multi_wakeup = curl_multi_wakeup;

/// # Safety
///
/// `m` is NULL or a live multi; the sets are NULL or valid; `max_fd` is
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_fdset(
    m: *mut CURLM,
    read_fd_set: *mut ffi::fd_set,
    write_fd_set: *mut ffi::fd_set,
    _exc_fd_set: *mut ffi::fd_set,
    max_fd: *mut c_int,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::Fdset) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    // Inside a notification too, as C walks the sockets there.
    let Ok(mut core) = Core::of(multi, entry.reach) else {
        return CURLM_RECURSIVE_API_CALL;
    };
    let mut highest = -1;
    let walked = core.sockets(&mut ShimEvents::new(multi), |key, events| {
        let fd = key.get();
        // One a set cannot hold is left out (`FDSET_SOCK`).
        if fd_set_holds(fd) {
            for (wanted, set) in [(Events::IN, read_fd_set), (Events::OUT, write_fd_set)] {
                if events.contains(wanted) && !set.is_null() {
                    // SAFETY: `set` is the caller's `fd_set`, which holds
                    // `fd`.
                    unsafe { fd_set_add(set, fd) };
                }
            }
            highest = highest.max(max_fd_of(fd));
        }
    });
    if let Err(kind) = walked {
        return crate::error_codes::multi_code(kind);
    }
    // SAFETY: as the caller guarantees.
    unsafe { put(max_fd, highest) };
    CURLM_OK
}
const _: ffi::proto::curl_multi_fdset = curl_multi_fdset;

/// Whether an `fd_set` holds `fd`: a descriptor below `FD_SETSIZE`.
#[cfg(unix)]
fn fd_set_holds(fd: curl_socket_t) -> bool {
    usize::try_from(fd).is_ok_and(|fd| fd < libc::FD_SETSIZE)
}

/// Whether an `fd_set` holds `fd`: any socket, as Winsock's set lists
/// sockets rather than numbering them (`FDSET_SOCK` is 1).
#[cfg(windows)]
fn fd_set_holds(_fd: curl_socket_t) -> bool {
    true
}

/// Add `fd` to `set` (`FD_SET`).
///
/// # Safety
///
/// `set` points at an `fd_set`, which holds `fd`.
#[cfg(unix)]
unsafe fn fd_set_add(set: *mut ffi::fd_set, fd: curl_socket_t) {
    // SAFETY: as the caller guarantees.
    unsafe { libc::FD_SET(fd, set.cast::<libc::fd_set>()) };
}

/// Add `fd` to `set` as Winsock's `FD_SET` does: unless listed already,
/// after the sockets listed, if the set has room for it among its
/// `FD_SETSIZE`; a set full is left as it is.
///
/// # Safety
///
/// `set` points at an `fd_set`.
#[cfg(windows)]
unsafe fn fd_set_add(set: *mut ffi::fd_set, fd: curl_socket_t) {
    // SAFETY: as the caller guarantees.
    let set = unsafe { &mut *set };
    // A count past the array is the application's garbage: C's macro would
    // read past the set; the listed ones are those within it.
    let n = (set.fd_count as usize).min(set.fd_array.len());
    if set.fd_array[..n].contains(&fd) {
        return;
    }
    if let Some(slot) = set.fd_array.get_mut(n) {
        *slot = fd;
        set.fd_count = c_uint::try_from(n + 1).expect("an fd_set's count fits");
    }
}

/// `fd` as `max_fd` tells it: as an `int`, which a Winsock socket is cast
/// to (`(int)ps.sockets[i]`).
#[cfg(unix)]
fn max_fd_of(fd: curl_socket_t) -> c_int {
    fd
}

/// `fd` as `max_fd` tells it: as an `int`, which a Winsock socket is cast
/// to (`(int)ps.sockets[i]`).
#[cfg(windows)]
fn max_fd_of(fd: curl_socket_t) -> c_int {
    fd as c_int
}

/// # Safety
///
/// `m` is NULL or a live multi; `fd_count` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_waitfds(
    m: *mut CURLM,
    ufds: *mut curl_waitfd,
    size: c_uint,
    fd_count: *mut c_uint,
) -> CURLMcode {
    // SAFETY: as the caller guarantees.
    let entry = match unsafe { enter(m, MultiCall::Waitfds) } {
        Ok(entry) => entry,
        Err(code) => return code,
    };
    if ufds.is_null() && (size > 0 || fd_count.is_null()) {
        return CURLM_BAD_FUNCTION_ARGUMENT;
    }
    // SAFETY: admitted on `m`.
    let multi = unsafe { multi(m) };
    // Inside a notification too, as C walks the sockets there.
    let Ok(mut core) = Core::of(multi, entry.reach) else {
        return CURLM_RECURSIVE_API_CALL;
    };
    let mut wfds = WaitFds {
        // SAFETY: the caller gives `size` entries at `ufds`.
        wfds: (!ufds.is_null())
            .then(|| unsafe { std::slice::from_raw_parts_mut(ufds, size as usize) }),
        n: 0,
    };
    let mut need: c_uint = 0;
    let walked = core.sockets(&mut ShimEvents::new(multi), |key, events| {
        // A pollset reads and writes, nothing else.
        let wanted = wait_revents(events);
        if wanted != 0 {
            need = need.saturating_add(wfds.add(key.get(), wanted));
        }
    });
    if let Err(kind) = walked {
        return crate::error_codes::multi_code(kind);
    }
    // SAFETY: as the caller guarantees.
    unsafe { put(fd_count, need) };
    if !ufds.is_null() && need as usize != wfds.n {
        // Too few entries: the count says how many are needed.
        return CURLM_OUT_OF_MEMORY;
    }
    CURLM_OK
}
const _: ffi::proto::curl_multi_waitfds = curl_multi_waitfds;

/// The application's entries as `curl_multi_waitfds` fills them
/// (`struct Curl_waitfds`).
struct WaitFds<'a> {
    /// The entries, or none when the application asks only for the count.
    wfds: Option<&'a mut [curl_waitfd]>,
    /// How many of them are filled.
    n: usize,
}

impl WaitFds<'_> {
    /// List `fd` waiting for `events`, and say how many entries that needs
    /// (`cwfds_add_sock`). A socket already listed gains the events and
    /// needs none; one that does not fit is left out but still counted.
    /// With no entries, every socket counts, a repeat too.
    fn add(&mut self, fd: curl_socket_t, events: i16) -> c_uint {
        let Some(wfds) = self.wfds.as_deref_mut() else {
            return 1;
        };
        if let Some(entry) = wfds[..self.n].iter_mut().rev().find(|e| e.fd == fd) {
            entry.events |= events;
            return 0;
        }
        if let Some(entry) = wfds.get_mut(self.n) {
            entry.fd = fd;
            entry.events = events;
            self.n += 1;
        }
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket listed twice is one entry with both waits, as C's
    /// `cwfds_add_sock` folds it; one that did not fit is counted again;
    /// with no entries, every listing counts. The numbers are what C's
    /// function gives for the same four listings.
    #[test]
    fn a_socket_listed_twice_is_folded() {
        let (r, w) = (CURL_WAIT_POLLIN as i16, CURL_WAIT_POLLOUT as i16);
        let list = |wfds: Option<&mut [curl_waitfd]>| {
            let mut wfds = WaitFds { wfds, n: 0 };
            let need: c_uint = [(5, r), (6, w), (6, r), (5, w)]
                .into_iter()
                .map(|(fd, events)| wfds.add(fd, events))
                .sum();
            (need, wfds.n)
        };
        let blank = curl_waitfd {
            fd: ffi::CURL_SOCKET_BAD,
            events: 0,
            revents: 0,
        };
        let entries = |e: &[curl_waitfd]| e.iter().map(|e| (e.fd, e.events)).collect::<Vec<_>>();

        let mut room = [blank; 3];
        assert_eq!(list(Some(&mut room)), (2, 2));
        assert_eq!(
            entries(&room),
            [(5, r | w), (6, r | w), (ffi::CURL_SOCKET_BAD, 0)]
        );

        let mut one = [blank; 1];
        assert_eq!(list(Some(&mut one)), (3, 1), "6 never fit, twice");
        assert_eq!(entries(&one), [(5, r | w)]);

        assert_eq!(list(None), (4, 0), "no entries: each listing counts");
    }
}
