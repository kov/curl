//! The one gate every exported call into a handle passes (`lib/api.c`):
//! which calls may run while another call on the same handle is under
//! way, or inside one of its callbacks, and how a call that may reaches
//! the multi the callback runs inside.
//!
//! A multi's core is borrowed for as long as one of its calls runs. A
//! callback the core makes runs inside that borrow: its adapter lends the
//! context the core gave it as the multi's frame, and a call the
//! callback makes into the same multi goes through the frame, never
//! through the core. Without a frame, no call is under way and the core
//! may be borrowed.

#![allow(unsafe_code)]

#[rustfmt::skip]
#[allow(dead_code, reason = "the table lists every call; the shim exports them step by step")]
mod table;

use core::cell::{Cell, OnceCell};
use core::ffi::c_void;
use core::ptr::NonNull;

use curl_alloc::OutOfMemory;
use curl_core::easy::{Easy, RtspSession, RtspState};
use curl_core::multi::{EventCx, NotifyCx, SessionsOut, TransferCx, TransferId};
use curl_core::options::Options;
use curl_core::report::TransferReport;
use curl_core::tls::TlsNative;

use crate::multi::CHost;

pub(crate) use table::{EASY_MAX_DEPTH, EasyCall, MULTI_MAX_DEPTH, MultiCall};

/// What api.c allows an easy call (`Curl_eapi_fn_props`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EasyRules {
    /// The call ends the handle.
    pub(crate) kills: bool,
    /// The call may run while another call on the handle, or on its
    /// multi, is under way.
    pub(crate) recurse: bool,
    /// The call only reads the handle: the one kind of call a callback
    /// that enforces read-only calls (debug, socket, timer) lets in.
    pub(crate) readonly: bool,
    /// The call is refused while the sessions of the handle's cache go out
    /// on this thread.
    pub(crate) no_scache_lock: bool,
}

/// What api.c allows a multi call (`Curl_mapi_fn_props`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MultiRules {
    /// The call ends the handle.
    pub(crate) kills: bool,
    /// The call may run while another call on the multi is under way.
    pub(crate) recurse: bool,
    /// The call may run inside a notify callback, whatever `recurse` says.
    pub(crate) in_notify: bool,
    /// The call is refused while the sessions of the multi's cache go out.
    pub(crate) no_scache_lock: bool,
}

/// The context a running callback's adapter lent: its lifetime is erased,
/// and it is reached only between the adapter's push and pop, while the
/// adapter does not use its own reference. It is lent to the handle's
/// multi, or to the handle itself while its handlers are called outside
/// any transfer (`Home::Alone`).
#[derive(Clone, Copy)]
pub(crate) enum Frame {
    /// A transfer's own callback: write, header, read, progress, debug.
    Transfer(NonNull<TransferCx<'static>>),
    /// The timer (or socket) callback.
    Event(NonNull<EventCx<'static, CHost>>),
    /// A notification.
    Notify(NonNull<NotifyCx<'static, CHost>>),
}

impl Frame {
    /// A transfer's options, through the context lent.
    ///
    /// # Safety
    ///
    /// The frame is the innermost lent, by the handle's multi or by the
    /// handle alone, and the borrow ends before its callback returns.
    pub(crate) unsafe fn options_mut<'a>(self, id: TransferId) -> Option<&'a mut Options> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.options_mut(id)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.options_mut(id)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.options_mut(id)
            }
        }
    }

    /// `Easy::tell_failure`, through the context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn tell_failure(self, id: TransferId, why: &[u8]) {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.tell_failure(id, why);
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.tell_failure(id, why);
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.tell_failure(id, why);
            }
        }
    }

    /// Report the URL a transfer's options give, through the context
    /// lent (`Easy::show_set_url`).
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn show_set_url(self, id: TransferId) {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.show_set_url(id);
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.show_set_url(id);
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.show_set_url(id);
            }
        }
    }

    /// Tell a transfer's server the priority its options ask now, through
    /// the context lent (`TransferCx::priority_changed`); one changed
    /// inside an event callback is told as the transfer next runs. `ev` is
    /// the multi's.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn priority_changed(
        self,
        id: TransferId,
        ev: &mut dyn curl_core::multi::MultiEvents<CHost>,
    ) {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.priority_changed(id);
            }
            Frame::Event(_) => {}
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.priority_changed(id, ev);
            }
        }
    }

    /// Forget the URL a transfer reports, through the context lent
    /// (`Easy::forget_url`).
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn forget_url(self, id: TransferId) {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.forget_url(id);
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.forget_url(id);
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.forget_url(id);
            }
        }
    }

    /// What a transfer's RTSP requests number and read, through the
    /// context lent, to read.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn rtsp(self, id: TransferId) -> Option<RtspState> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.rtsp(id)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.rtsp(id)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.rtsp(id)
            }
        }
    }

    /// What a transfer's RTSP requests number and read, through the
    /// context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn rtsp_mut<'a>(
        self,
        id: TransferId,
    ) -> Option<Result<&'a mut RtspState, OutOfMemory>> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.rtsp_mut(id)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.rtsp_mut(id)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.rtsp_mut(id)
            }
        }
    }

    /// The RTSP session a transfer's requests are of, through the
    /// context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn rtsp_session<'a>(self, id: TransferId) -> Option<Option<&'a RtspSession>> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.rtsp_session(id)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.rtsp_session(id)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.rtsp_session(id)
            }
        }
    }

    /// Make `session` the one a transfer's RTSP requests are of, through
    /// the context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn set_rtsp_session(
        self,
        id: TransferId,
        session: Option<RtspSession>,
    ) -> Option<Result<(), OutOfMemory>> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.set_rtsp_session(id, session)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.set_rtsp_session(id, session)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.set_rtsp_session(id, session)
            }
        }
    }

    /// Do `command` to the jar a transfer uses, through the context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn jar_command(
        self,
        id: TransferId,
        command: curl_core::easy::JarCommand<'_>,
        notes: &mut dyn FnMut(&[u8]),
    ) -> Option<Result<(), curl_core::easy::JarError>> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.jar_command(id, command, notes)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.jar_command(id, command, notes)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.jar_command(id, command, notes)
            }
        }
    }

    /// The cookies of the jar a transfer uses, through the context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn cookie_list(
        self,
        id: TransferId,
    ) -> Option<Result<Vec<Vec<u8>>, OutOfMemory>> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.cookie_list(id)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.cookie_list(id)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &mut *cx.as_ptr() }.cookie_list(id)
            }
        }
    }

    /// What a transfer reports, through the context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn info<'a>(self, id: TransferId) -> Option<&'a TransferReport> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.info(id)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.info(id)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.info(id)
            }
        }
    }

    /// The object `pick` chooses of the TLS library's objects of the
    /// connection a transfer holds, through the context lent.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn tls_internals(
        self,
        id: TransferId,
        pick: fn(TlsNative<'_>) -> Option<NonNull<c_void>>,
    ) -> Option<NonNull<c_void>> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.tls_native(id).and_then(pick)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.tls_native(id).and_then(pick)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.tls_native(id).and_then(pick)
            }
        }
    }

    /// A copy of a transfer's `Easy`, through the context lent, `prepare`
    /// given its options as `Easy::try_clone_with` does.
    ///
    /// # Safety
    ///
    /// As `options_mut`.
    pub(crate) unsafe fn duplicate(
        self,
        id: TransferId,
        prepare: &mut dyn FnMut(&mut Options) -> Result<(), OutOfMemory>,
    ) -> Option<Result<Easy, OutOfMemory>> {
        match self {
            Frame::Transfer(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.duplicate_with(id, prepare)
            }
            Frame::Event(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.duplicate_with(id, prepare)
            }
            Frame::Notify(cx) => {
                // SAFETY: as the caller guarantees, the adapter that lent
                // the context does not use it until its callback returns.
                unsafe { &*cx.as_ptr() }.duplicate_with(id, prepare)
            }
        }
    }
}

/// A call refused by the gate (`CURLE_RECURSIVE_API_CALL`,
/// `CURLM_RECURSIVE_API_CALL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recursive;

/// What a multi's calls in progress leave reachable (C's
/// `multi->callstack`).
#[derive(Default)]
pub(crate) struct MultiStack {
    /// API calls under way on the multi and callbacks running inside them.
    depth: Cell<u8>,
    /// Of those, the API calls alone (`MultiEntry`), which may have the
    /// core borrowed: a callback with nothing lent and no call under it
    /// leaves the core free, though the multi is busy.
    calls: Cell<u8>,
    /// The innermost callback's context.
    frame: Cell<Option<Frame>>,
    /// Callbacks running that let in only read-only easy calls: socket,
    /// timer and debug (`set_readonly`).
    readonly: Cell<u8>,
    /// The depth the innermost notify callback runs at, if one runs: a
    /// call it makes itself comes at that depth, and one from inside a
    /// call or callback under it deeper.
    notify_at: Cell<Option<u8>>,
    /// Whether the sessions of its cache are going out, the application's
    /// function running: the core multi's mark, asked without reaching
    /// the multi, which a callback may hold. Taken once the first export
    /// from its cache has made it.
    sessions_out: OnceCell<SessionsOut>,
}

/// How a call admitted by the gate reaches the multi.
#[derive(Clone, Copy)]
pub(crate) enum Reach {
    /// Nothing runs: the core may be borrowed, with the witness.
    Direct(Direct),
    /// Through the context a callback was lent.
    Frame(Frame),
}

/// The witness that nothing runs on a multi, which only the gate makes:
/// the multi's core is borrowed only with one (`ShimMulti::core_mut`), so
/// no call can take the core without matching how it was let in.
#[derive(Clone, Copy)]
pub(crate) struct Direct(());

/// An admitted multi call; leaving it pops the call. One that reaches
/// the core through a callback's frame holds the frame out of the stack
/// while it lives: a call made from inside it (a callback it runs with
/// nothing lent) finds none, and is refused, never handed the context
/// the call is using.
pub(crate) struct MultiEntry<'a> {
    stack: &'a MultiStack,
    pub(crate) reach: Reach,
}

impl Drop for MultiEntry<'_> {
    fn drop(&mut self) {
        if let Reach::Frame(frame) = self.reach {
            let held = self.stack.frame.replace(Some(frame));
            assert!(
                held.is_none(),
                "a callback lent inside a call returned its frame"
            );
        }
        self.stack.calls.set(self.stack.calls.get() - 1);
        self.stack.depth.set(self.stack.depth.get() - 1);
    }
}

impl MultiStack {
    /// The calls on a multi whose own cache's sessions go out as
    /// `sessions_out` says, from now on.
    pub(crate) fn watch_sessions(&self, sessions_out: &SessionsOut) {
        self.sessions_out.get_or_init(|| sessions_out.clone());
    }

    /// Admit `call`, as `Curl_mapi_enter` does.
    pub(crate) fn enter(&self, call: MultiCall) -> Result<MultiEntry<'_>, Recursive> {
        let rules = call.rules();
        if rules.no_scache_lock && self.sessions_out.get().is_some_and(SessionsOut::here) {
            return Err(Recursive);
        }
        // Only a call the notify callback makes itself, none nested under
        // a call it made (`mapi_in_ntfy_cb`: the notify callback the
        // innermost of the call stack).
        let in_notify = rules.in_notify && self.notify_at.get() == Some(self.depth.get());
        if !in_notify && !rules.recurse && self.depth.get() > 0 {
            return Err(Recursive);
        }
        self.count(self.reach()?)
    }

    /// Admit an easy call that reaches the multi: counted as a call on it
    /// while the entry lives, as an API call is, so that a callback the
    /// call runs with nothing lent (a share's lock function, a socket's
    /// close function) cannot reach the core again: its call is refused,
    /// as one inside any multi call is. The only way an easy call reaches
    /// the core but through a callback's frame.
    pub(crate) fn hold(&self) -> Result<MultiEntry<'_>, Recursive> {
        self.count(self.reach()?)
    }

    /// A call reaching the core as `reach` says, counted on the multi
    /// while its entry lives; refused past C's depth.
    fn count(&self, reach: Reach) -> Result<MultiEntry<'_>, Recursive> {
        if self.depth.get() >= MULTI_MAX_DEPTH {
            return Err(Recursive);
        }
        self.depth.set(self.depth.get() + 1);
        self.calls.set(self.calls.get() + 1);
        if let Reach::Frame(_) = reach {
            self.frame.set(None);
        }
        Ok(MultiEntry { stack: self, reach })
    }

    /// The context the innermost callback running was lent, if one runs.
    pub(crate) fn frame(&self) -> Option<Frame> {
        self.frame.get()
    }

    /// How a call admitted now reaches the core. A call under way without
    /// a callback running is one on another thread, or one whose callback
    /// was lent nothing, which the gate cannot let in. Private: a call
    /// reaches the core only once counted (`enter`, `hold`).
    fn reach(&self) -> Result<Reach, Recursive> {
        match self.frame.get() {
            Some(frame) => Ok(Reach::Frame(frame)),
            None if self.calls.get() == 0 => Ok(Reach::Direct(Direct(()))),
            None => Err(Recursive),
        }
    }

    /// A multi call or callback is under way: easy calls that may not
    /// recurse are refused.
    pub(crate) fn busy(&self) -> bool {
        self.depth.get() > 0
    }

    /// A callback that lets in only read-only easy calls is running.
    pub(crate) fn in_readonly(&self) -> bool {
        self.readonly.get() > 0
    }

    /// Run `f` with `frame` lent, as `Curl_cbapi_enter` pushes a callback:
    /// an event callback lets in only read-only easy calls. Past the depth
    /// limit the callback runs without counting, as in C.
    pub(crate) fn lend<R>(&self, frame: Frame, f: impl FnOnce() -> R) -> R {
        self.lend_as(frame, Callback::Other, f)
    }

    /// Run `f`, a debug callback made with nothing of the handle lent (a
    /// line traced outside a transfer while the handle is in the multi):
    /// it counts as any callback does, so a multi call that may not
    /// recurse is refused, the multi's cleanup among them; it lets in only
    /// read-only easy calls, and, one deeper than a notify callback
    /// under it, none of what only that may make, as C's pushed on the
    /// multi's call stack (`lib/curl_trc.c`, `mapi_in_ntfy_cb`).
    pub(crate) fn debug_unlent<R>(&self, f: impl FnOnce() -> R) -> R {
        self.callback(None, 1, f)
    }

    /// As `lend`, for `callback`: the debug callback, as the event
    /// callbacks, lets in only read-only easy calls.
    pub(crate) fn lend_as<R>(&self, frame: Frame, callback: Callback, f: impl FnOnce() -> R) -> R {
        let readonly = match (frame, callback) {
            (_, Callback::Debug) | (Frame::Event(_), _) => 1,
            (Frame::Transfer(_) | Frame::Notify(_), _) => 0,
        };
        self.callback(Some(frame), readonly, f)
    }

    /// Run `f`, a callback of the application's: the one way any is
    /// called, so none runs uncounted, short of the limit. It is lent
    /// `frame` or, without one, what the callback around it was;
    /// `readonly` is 1 if it lets in only read-only easy calls.
    fn callback<R>(&self, frame: Option<Frame>, readonly: u8, f: impl FnOnce() -> R) -> R {
        let outer_depth = self.depth.get();
        let depth = (outer_depth + 1).min(MULTI_MAX_DEPTH);
        self.depth.set(depth);
        self.readonly.set(self.readonly.get() + readonly);
        let outer_notify = self.notify_at.get();
        if let Some(Frame::Notify(_)) = frame {
            self.notify_at.set(Some(depth));
        }
        let outer = self.frame.get();
        if frame.is_some() {
            self.frame.set(frame);
        }
        // Panics abort, so the restore below always runs.
        let r = f();
        self.frame.set(outer);
        self.notify_at.set(outer_notify);
        self.readonly.set(self.readonly.get() - readonly);
        self.depth.set(outer_depth);
        r
    }
}

/// Which callback a frame is lent to, where the frame does not say.
#[derive(Clone, Copy)]
pub(crate) enum Callback {
    /// The debug callback (`easy_fdebug`), which enforces read-only calls.
    Debug,
    /// Any other.
    Other,
}

/// An easy handle's calls in progress (C's `data->callstack`).
#[derive(Default)]
pub(crate) struct EasyStack {
    depth: Cell<u8>,
}

/// An admitted easy call; leaving it pops the call.
pub(crate) struct EasyEntry<'a> {
    stack: &'a EasyStack,
}

impl Drop for EasyEntry<'_> {
    fn drop(&mut self) {
        self.stack.depth.set(self.stack.depth.get() - 1);
    }
}

impl EasyStack {
    /// Admit `call` on a handle in `multi`, if it is in one, as
    /// `Curl_eapi_enter` does.
    pub(crate) fn enter(
        &self,
        call: EasyCall,
        multi: Option<&MultiStack>,
    ) -> Result<EasyEntry<'_>, Recursive> {
        let rules = call.rules();
        let multi_busy = multi.is_some_and(MultiStack::busy);
        if !rules.recurse && (self.depth.get() > 0 || multi_busy) {
            return Err(Recursive);
        }
        if !rules.readonly && multi.is_some_and(MultiStack::in_readonly) {
            return Err(Recursive);
        }
        if self.depth.get() >= EASY_MAX_DEPTH {
            return Err(Recursive);
        }
        self.depth.set(self.depth.get() + 1);
        Ok(EasyEntry { stack: self })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A few rows, against lib/api.c as read by hand.
    #[test]
    fn reads_api_c() {
        let pause = EasyCall::Pause.rules();
        assert!(pause.recurse && !pause.readonly && !pause.kills);
        assert!(EasyCall::Getinfo.rules().readonly);
        assert!(!EasyCall::Setopt.rules().readonly);
        assert!(EasyCall::Cleanup.rules().kills);
        assert!(!EasyCall::Perform.rules().recurse);
        assert!(EasyCall::Setopt.rules().recurse);
        let add = MultiCall::AddHandle.rules();
        assert!(!add.recurse && add.in_notify);
        assert!(MultiCall::Cleanup.rules().kills);
        assert!(!MultiCall::Perform.rules().in_notify);
        assert!(MultiCall::InfoRead.rules().recurse);
        assert_eq!((EASY_MAX_DEPTH, MULTI_MAX_DEPTH), (7, 15));
    }

    fn transfer_frame() -> Frame {
        Frame::Transfer(NonNull::dangling())
    }

    /// Inside a callback, a call that may not recurse is refused and one
    /// that may reaches the frame; outside, the core.
    #[test]
    fn admits_as_api_c() {
        let m = MultiStack::default();
        let entry = m.enter(MultiCall::Perform).unwrap();
        assert!(matches!(entry.reach, Reach::Direct(_)));
        // A call under way with no callback running: another thread.
        assert_eq!(m.enter(MultiCall::InfoRead).err(), Some(Recursive));
        m.lend(transfer_frame(), || {
            assert_eq!(m.enter(MultiCall::Perform).err(), Some(Recursive));
            let info = m.enter(MultiCall::InfoRead).unwrap();
            assert!(matches!(info.reach, Reach::Frame(Frame::Transfer(_))));
            let e = EasyStack::default();
            assert_eq!(e.enter(EasyCall::Perform, Some(&m)).err(), Some(Recursive));
            assert!(e.enter(EasyCall::Pause, Some(&m)).is_ok());
            // Not on a handle outside the multi.
            assert!(e.enter(EasyCall::Perform, None).is_ok());
        });
        drop(entry);
        assert!(!m.busy());
        let e = EasyStack::default();
        assert!(e.enter(EasyCall::Perform, Some(&m)).is_ok());
    }

    /// The event callbacks refuse a pause; a notification lets the calls
    /// api.c allows it in.
    #[test]
    fn knows_the_callback_kinds() {
        let m = MultiStack::default();
        let _perform = m.enter(MultiCall::Perform).unwrap();
        m.lend(Frame::Event(NonNull::dangling()), || {
            let e = EasyStack::default();
            assert_eq!(e.enter(EasyCall::Pause, Some(&m)).err(), Some(Recursive));
            assert!(e.enter(EasyCall::Getinfo, Some(&m)).is_ok());
            assert_eq!(m.enter(MultiCall::AddHandle).err(), Some(Recursive));
        });
        m.lend(Frame::Notify(NonNull::dangling()), || {
            assert!(m.enter(MultiCall::AddHandle).is_ok());
            assert_eq!(m.enter(MultiCall::Perform).err(), Some(Recursive));
            let e = EasyStack::default();
            assert!(e.enter(EasyCall::Pause, Some(&m)).is_ok());
        });
        assert!(!m.in_readonly());
        // Out of the notification, an add may not recurse again.
        m.lend(transfer_frame(), || {
            assert_eq!(m.enter(MultiCall::AddHandle).err(), Some(Recursive));
        });
    }

    /// The debug callback, and the event callbacks, let in only the calls
    /// that read the handle; a transfer's other callbacks let in a change.
    #[test]
    fn the_debug_callback_lets_in_only_reads() {
        let m = MultiStack::default();
        let _perform = m.enter(MultiCall::Perform).unwrap();
        let e = EasyStack::default();
        let only_reads = |m: &MultiStack| {
            assert!(e.enter(EasyCall::Getinfo, Some(m)).is_ok());
            assert!(e.enter(EasyCall::Header, Some(m)).is_ok());
            assert_eq!(e.enter(EasyCall::Setopt, Some(m)).err(), Some(Recursive));
            assert_eq!(e.enter(EasyCall::Pause, Some(m)).err(), Some(Recursive));
        };
        m.lend_as(transfer_frame(), Callback::Debug, || only_reads(&m));
        m.lend(Frame::Event(NonNull::dangling()), || only_reads(&m));
        m.debug_unlent(|| only_reads(&m));
        m.lend(transfer_frame(), || {
            assert!(e.enter(EasyCall::Setopt, Some(&m)).is_ok());
            assert!(e.enter(EasyCall::Pause, Some(&m)).is_ok());
        });
        assert!(!m.in_readonly());
    }

    /// A call that reached a callback's frame holds it while it runs: a
    /// call from inside it with nothing lent (a socket's close function, a
    /// mime part's free function) is refused, multi or easy, and the frame
    /// is the callback's again once the call ends.
    #[test]
    fn a_call_holds_the_frame_it_reached() {
        let m = MultiStack::default();
        let _perform = m.enter(MultiCall::Perform).unwrap();
        m.lend(Frame::Notify(NonNull::dangling()), || {
            let remove = m.enter(MultiCall::RemoveHandle).unwrap();
            assert!(matches!(remove.reach, Reach::Frame(Frame::Notify(_))));
            assert!(m.frame().is_none());
            assert_eq!(m.enter(MultiCall::Assign).err(), Some(Recursive));
            assert_eq!(m.enter(MultiCall::InfoRead).err(), Some(Recursive));
            assert_eq!(m.hold().err(), Some(Recursive));
            // A callback the call runs lends its own.
            m.lend(transfer_frame(), || {
                assert!(m.enter(MultiCall::InfoRead).is_ok());
            });
            assert!(m.frame().is_none());
            drop(remove);
            assert!(matches!(m.frame(), Some(Frame::Notify(_))));
            assert!(m.hold().is_ok());
        });
    }

    /// What only the notify callback may call is refused from a callback
    /// lent its own frame under a call the notify callback made, as C's
    /// `mapi_in_ntfy_cb` admits it at the notification's own depth alone.
    #[test]
    fn a_callback_nested_under_a_notification_is_not_it() {
        let m = MultiStack::default();
        let _perform = m.enter(MultiCall::Perform).unwrap();
        m.lend(Frame::Notify(NonNull::dangling()), || {
            assert!(m.enter(MultiCall::AddHandle).is_ok());
            let _remove = m.enter(MultiCall::RemoveHandle).unwrap();
            m.lend(transfer_frame(), || {
                assert_eq!(m.enter(MultiCall::AddHandle).err(), Some(Recursive));
            });
        });
    }

    /// A debug line traced with nothing lent under a notify callback's
    /// call is not the notify callback: what only that may call is
    /// refused there, as C's debug callback pushed on the stack makes it.
    #[test]
    fn a_debug_line_under_a_notification_is_not_it() {
        let m = MultiStack::default();
        let _perform = m.enter(MultiCall::Perform).unwrap();
        m.lend(Frame::Notify(NonNull::dangling()), || {
            assert!(m.enter(MultiCall::AddHandle).is_ok());
            m.debug_unlent(|| {
                assert_eq!(m.enter(MultiCall::AddHandle).err(), Some(Recursive));
            });
            assert!(m.enter(MultiCall::AddHandle).is_ok());
        });
    }

    /// A debug line traced with nothing running on the multi makes it
    /// busy, as C's callback on its call stack does: what may not recurse
    /// is refused, cleanup above all, while the core stays free for a
    /// call that may.
    #[test]
    fn a_debug_line_with_nothing_lent_makes_the_multi_busy() {
        let m = MultiStack::default();
        m.debug_unlent(|| {
            assert!(m.busy());
            for call in [
                MultiCall::Cleanup,
                MultiCall::Perform,
                MultiCall::AddHandle,
                MultiCall::Setopt,
            ] {
                assert_eq!(m.enter(call).err(), Some(Recursive), "{call:?}");
            }
            let info = m.enter(MultiCall::InfoRead).unwrap();
            assert!(matches!(info.reach, Reach::Direct(_)));
            // The core is that call's while it runs.
            m.debug_unlent(|| assert_eq!(m.hold().err(), Some(Recursive)));
        });
        assert!(!m.busy());
        assert!(m.enter(MultiCall::Cleanup).is_ok());
    }

    /// A call that may recurse, made from a callback that a call made
    /// from a callback runs, and so on: admitted at each level until C's
    /// depth.
    fn nest(m: &MultiStack, levels: u8) -> Vec<bool> {
        let entry = m.enter(MultiCall::InfoRead);
        let admitted = entry.is_ok();
        if !admitted || levels == 0 {
            return vec![admitted];
        }
        let mut below = m.lend(transfer_frame(), || nest(m, levels - 1));
        below.insert(0, admitted);
        below
    }

    /// Calls nest no deeper than C lets them.
    #[test]
    fn limits_the_depth() {
        let m = MultiStack::default();
        let _perform = m.enter(MultiCall::Perform).unwrap();
        m.lend(transfer_frame(), || {
            // Perform and its callback count 2: each level a call and the
            // callback it runs, the last call refused at the depth.
            let admitted = nest(&m, MULTI_MAX_DEPTH);
            let calls = usize::from(MULTI_MAX_DEPTH - 2).div_ceil(2);
            assert_eq!(
                admitted.iter().filter(|a| **a).count(),
                calls,
                "{admitted:?}"
            );
            assert_eq!(admitted.last(), Some(&false));
            assert!(m.enter(MultiCall::InfoRead).is_ok());
        });
        let e = EasyStack::default();
        let entries: Vec<_> = (0..EASY_MAX_DEPTH)
            .map(|_| e.enter(EasyCall::Getinfo, None).unwrap())
            .collect();
        assert_eq!(e.enter(EasyCall::Getinfo, None).err(), Some(Recursive));
        drop(entries);
        assert!(e.enter(EasyCall::Getinfo, None).is_ok());
    }
}
