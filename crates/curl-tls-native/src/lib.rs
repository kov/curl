//! A TLS library's own objects, tagged with the library that made them,
//! which `curl_core::tls` re-exports, and the place their owner publishes
//! them in for readers that cannot borrow it.
//!
//! A crate of its own for its unsafe claims: that two pointers are a
//! named library's objects (`TlsNative::new`), that they were just made
//! for one QUIC session, which nothing else uses (`FreshQuicTls::new`),
//! and that they are one QUIC session's own, lent by the session that
//! owns them (`LentQuicTls::new`), as a QUIC library built for that
//! library casts them to its own types and sets them up on those claims'
//! word; and that the pointers a [`Published`] keeps may move between
//! threads, as nothing here looks through them. `curl-core` forbids
//! unsafe code, so the claims are made here. There are no unsafe blocks
//! outside the tests.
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

use std::ffi::c_void;
use std::fmt;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

use curl_alloc::{Lock, OutOfMemory, TryArc};

/// Which TLS library a backend is, as far as anything bound beside it
/// tells them apart: the C ABI's backend ids, and the QUIC libraries,
/// whose crypto is built for one library and reads that library's
/// objects alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsKind {
    /// OpenSSL, or one of its forks the crate builds over (LibreSSL,
    /// BoringSSL, AWS-LC): one kind, as one build links one of them.
    OpenSsl,
    GnuTls,
    WolfSsl,
    MbedTls,
    Rustls,
    Schannel,
    /// A library none of the above: one of an application's own, or the
    /// tests' fake. No QUIC library drives its sessions.
    Other,
}

/// A TLS library's own objects for one connection, which an application
/// using that library itself may be handed (`CURLINFO_TLS_SSL_PTR`,
/// `CURLINFO_TLS_SESSION`, `CURLOPT_SSL_CTX_FUNCTION`): the context the
/// session is made from, and the session's own object once it is made.
/// The core passes them on and never looks through them: what they are
/// is the library's to say. They live for `'a`, which is a borrow of what
/// keeps them alive: the session that owns them, the connection or pool
/// holding it, or the handler call they are lent to; so a value naming
/// them does not outlive them. They carry the kind of library that made
/// them, which a QUIC library whose crypto reads them checks before it
/// looks through them: one built for another library refuses them. Safe
/// code only reads the pointers: a QUIC library looks through them only
/// as a [`FreshQuicTls`] or a [`LentQuicTls`].
///
/// One read from a [`Watch`] lives no longer than the borrow of the
/// watch:
///
/// ```compile_fail,E0515
/// use curl_tls_native::{TlsNative, Watch};
/// fn keep<'a>(watch: &'a Watch) -> Option<TlsNative<'static>> {
///     let mine = watch.clone();
///     mine.get()
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsNative<'a> {
    kind: TlsKind,
    context: NonNull<c_void>,
    session: Option<NonNull<c_void>>,
    /// Borrowed from what keeps the objects alive.
    objects: PhantomData<&'a ()>,
}

impl<'a> TlsNative<'a> {
    /// The objects of a library of `kind`, which only that library's
    /// backend makes. Panics on [`TlsKind::Other`], whose objects
    /// [`TlsNative::other`] makes.
    ///
    /// # Safety
    ///
    /// `context`, and `session` when given, are live objects of the
    /// library `kind` names, of the types it hands out for them (for
    /// OpenSSL an `SSL_CTX` and an `SSL`), and they live for `'a`, a
    /// borrow of the session that hands them out: they are freed as it
    /// is dropped, or by one of its calls that change it (`&mut self`),
    /// with nothing called out of that call after they are, so that what
    /// it answers once the call returns is what a [`Published`] keeps.
    pub unsafe fn new(
        kind: TlsKind,
        context: NonNull<c_void>,
        session: Option<NonNull<c_void>>,
    ) -> TlsNative<'a> {
        assert_ne!(kind, TlsKind::Other, "an unnamed library's are other()'s");
        TlsNative {
            kind,
            context,
            session,
            objects: PhantomData,
        }
    }

    /// The objects of a library none of the others names
    /// ([`TlsKind::Other`]): one of an application's own, or the tests'
    /// fake. Nothing that checks the kind looks through them.
    pub fn other(context: NonNull<c_void>, session: Option<NonNull<c_void>>) -> TlsNative<'a> {
        TlsNative {
            kind: TlsKind::Other,
            context,
            session,
            objects: PhantomData,
        }
    }

    /// The kind of library that made them.
    pub fn kind(self) -> TlsKind {
        self.kind
    }

    /// The context the session is made from (OpenSSL's `SSL_CTX`).
    pub fn context(self) -> NonNull<c_void> {
        self.context
    }

    /// The session's own object (OpenSSL's `SSL`), once it is made.
    pub fn session(self) -> Option<NonNull<c_void>> {
        self.session
    }
}

/// What owns a TLS library's objects and answers what they are: a TLS
/// session, or a QUIC connection holding one.
pub trait Natives {
    /// Its objects, once it made them.
    fn natives(&self) -> Option<TlsNative<'_>>;
}

/// The objects as a [`Published`] keeps them: their lifetime is the
/// owner's, which the cell is cleared before.
#[derive(Clone, Copy)]
struct Kept {
    kind: TlsKind,
    context: NonNull<c_void>,
    session: Option<NonNull<c_void>>,
}

// SAFETY: a `Kept` is two addresses and a tag, which nothing in Rust
// looks through: a reader gets them back only as a `TlsNative`, whose
// pointers safe code only reads, and whose unsafe readers (a QUIC
// library, an application through the C ABI) make their own claims. A
// connection holding its session's cell moves between threads with its
// pool, and the cell goes with it.
unsafe impl Send for Kept {}

impl Kept {
    fn of(native: TlsNative<'_>) -> Kept {
        Kept {
            kind: native.kind,
            context: native.context,
            session: native.session,
        }
    }

    fn native<'a>(self) -> TlsNative<'a> {
        TlsNative {
            kind: self.kind,
            context: self.context,
            session: self.session,
            objects: PhantomData,
        }
    }
}

type Cell = TryArc<Lock<Option<Kept>>>;

/// An owner of a TLS library's objects, and the cell it publishes them
/// in for readers that cannot borrow it: a transfer's handlers, called
/// while the connection holding the owner is borrowed by the step that
/// calls them, read them through a [`Watch`]. The cell holds what the
/// owner last answered ([`Natives::natives`]), as it was made and after
/// each change to it (`get_mut`), and is emptied before the owner is
/// dropped, the objects with it: a watch of an owner gone reads none,
/// whatever still holds it.
pub struct Published<S: Natives + ?Sized> {
    cell: Cell,
    /// Dropped after the cell is emptied (`Drop`).
    owner: Box<S>,
}

impl<S: Natives + ?Sized> Published<S> {
    /// `owner`, its objects published as they are now.
    pub fn try_new(owner: Box<S>) -> Result<Published<S>, OutOfMemory> {
        let published = Published {
            cell: TryArc::try_new(Lock::new(None))?,
            owner,
        };
        published.publish();
        Ok(published)
    }

    /// The owner, to change: what it answers once the change is over is
    /// published.
    pub fn get_mut(&mut self) -> Republish<'_, S> {
        Republish(self)
    }

    /// A watch of the cell, for a reader that cannot borrow the owner.
    pub fn watch(&self) -> Watch {
        Watch(self.cell.clone())
    }

    fn publish(&self) {
        let kept = self.owner.natives().map(Kept::of);
        *self.cell.lock().expect("never held across a panic") = kept;
    }
}

impl<S: Natives + ?Sized> Deref for Published<S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.owner
    }
}

impl<S: Natives + ?Sized> Drop for Published<S> {
    fn drop(&mut self) {
        *self.cell.lock().expect("never held across a panic") = None;
    }
}

impl<S: Natives + ?Sized> fmt::Debug for Published<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Published").finish_non_exhaustive()
    }
}

/// A [`Published`] owner, lent to be changed: what it answers is
/// published again once the loan is over.
pub struct Republish<'a, S: Natives + ?Sized>(&'a mut Published<S>);

impl<S: Natives + ?Sized> Deref for Republish<'_, S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.0.owner
    }
}

impl<S: Natives + ?Sized> DerefMut for Republish<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.0.owner
    }
}

impl<S: Natives + ?Sized> Drop for Republish<'_, S> {
    fn drop(&mut self) {
        self.0.publish();
    }
}

/// A reader's hold of a [`Published`] owner's cell: the objects it last
/// published, while it lives; none once it is gone. It keeps the cell,
/// never the objects.
#[derive(Clone)]
pub struct Watch(Cell);

impl Watch {
    /// The objects the owner published, if it made them and still lives:
    /// read again at each call, never kept.
    pub fn get(&self) -> Option<TlsNative<'_>> {
        self.read()
    }

    /// The same, for as long as `holder` is borrowed: for a reader whose
    /// borrow of the owner the call cannot express (a connection in a
    /// share's pool, reached through its lock), where only a call on
    /// another handle closes it.
    pub fn get_while<'h, H: ?Sized>(&self, _holder: &'h H) -> Option<TlsNative<'h>> {
        self.read()
    }

    fn read<'a>(&self) -> Option<TlsNative<'a>> {
        let kept = *self.0.lock().expect("never held across a panic");
        kept.map(Kept::native)
    }
}

impl PartialEq for Watch {
    /// Watches of the one owner.
    fn eq(&self, other: &Watch) -> bool {
        TryArc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Watch {}

impl fmt::Debug for Watch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Watch").field(&self.read()).finish()
    }
}

/// A QUIC session's TLS objects, just made for it and given to the QUIC
/// library to set up before anything else uses them
/// (`cf_ngtcp2_tls_ctx_setup`): the one way a QUIC library is handed
/// objects it may look through. Only a backend making a QUIC session
/// makes one ([`FreshQuicTls::new`]); it is neither copied nor kept past
/// the setup it is lent to.
///
/// Objects handed out to anyone, a [`TlsNative`], make none in safe code:
///
/// ```compile_fail,E0133
/// use curl_tls_native::{FreshQuicTls, TlsNative};
/// fn vouch(native: TlsNative<'static>) -> FreshQuicTls<'static> {
///     FreshQuicTls::new(native)
/// }
/// ```
///
/// and one lent to a setup is not kept by copying it:
///
/// ```compile_fail,E0599
/// use curl_tls_native::FreshQuicTls;
/// fn keep<'a>(fresh: &FreshQuicTls<'a>) -> FreshQuicTls<'a> {
///     fresh.clone()
/// }
/// ```
#[derive(Debug)]
pub struct FreshQuicTls<'a> {
    native: TlsNative<'a>,
    /// Not `Send` or `Sync`, and borrowed for the setup alone.
    setup: PhantomData<&'a mut *mut ()>,
}

impl<'a> FreshQuicTls<'a> {
    /// The objects `native` names, for a QUIC library to set up.
    ///
    /// # Safety
    ///
    /// `native`'s objects are the library's its kind names, of the types
    /// [`TlsNative::new`] says; they were just made for one QUIC session,
    /// nothing else uses them while `'a` lasts (no handshake has started,
    /// no other connection shares them), and they live for `'a`.
    pub unsafe fn new(native: TlsNative<'a>) -> FreshQuicTls<'a> {
        FreshQuicTls {
            native,
            setup: PhantomData,
        }
    }

    /// The objects of a library none of the others names, which no QUIC
    /// library looks through: each refuses [`TlsKind::Other`].
    pub fn other(context: NonNull<c_void>, session: Option<NonNull<c_void>>) -> FreshQuicTls<'a> {
        FreshQuicTls {
            native: TlsNative::other(context, session),
            setup: PhantomData,
        }
    }

    /// The objects, whose pointers the QUIC library may look through as
    /// the library their kind names, while it is lent them.
    pub fn native(&self) -> TlsNative<'a> {
        self.native
    }
}

/// A QUIC session's own TLS objects, its session object among them, lent
/// by the session that owns them to the QUIC library making its
/// connection (`cf_ngtcp2_ctx_init`'s `SSL_set_app_data`,
/// `ngtcp2_conn_set_tls_native_handle`): the one way a QUIC library is
/// handed the session it writes its own pointers into. Only the backend
/// that owns the session makes one ([`LentQuicTls::new`]), borrowed from
/// that session; it is neither copied nor kept past the borrow.
///
/// Objects handed out to anyone, a [`TlsNative`], make none in safe code:
///
/// ```compile_fail,E0133
/// use curl_tls_native::{LentQuicTls, TlsNative};
/// fn vouch(native: TlsNative<'static>) -> LentQuicTls<'static> {
///     LentQuicTls::new(native)
/// }
/// ```
///
/// and one lent is not kept by copying it:
///
/// ```compile_fail,E0599
/// use curl_tls_native::LentQuicTls;
/// fn keep<'a>(lent: &LentQuicTls<'a>) -> LentQuicTls<'a> {
///     lent.clone()
/// }
/// ```
#[derive(Debug)]
pub struct LentQuicTls<'a> {
    native: TlsNative<'a>,
    /// Not `Send` or `Sync`, and borrowed from the session that owns them.
    owner: PhantomData<&'a mut *mut ()>,
}

impl<'a> LentQuicTls<'a> {
    /// The objects `native` names, lent by the session that owns them.
    ///
    /// # Safety
    ///
    /// `native`'s objects are the library's its kind names, of the types
    /// [`TlsNative::new`] says, its session object among them; they are
    /// the lender's own, made for its one QUIC connection, which no other
    /// connection or handle writes; and they live while the lender does.
    pub unsafe fn new(native: TlsNative<'a>) -> LentQuicTls<'a> {
        LentQuicTls {
            native,
            owner: PhantomData,
        }
    }

    /// The objects of a library none of the others names, which no QUIC
    /// library looks through: each refuses [`TlsKind::Other`].
    pub fn other(context: NonNull<c_void>, session: Option<NonNull<c_void>>) -> LentQuicTls<'a> {
        LentQuicTls {
            native: TlsNative::other(context, session),
            owner: PhantomData,
        }
    }

    /// The objects, whose pointers the QUIC library may look through and
    /// write its own into, as the library their kind names.
    pub fn native(&self) -> TlsNative<'a> {
        self.native
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_s_objects_are_of_no_library() {
        let n = TlsNative::other(NonNull::dangling(), None);
        assert_eq!(n.kind(), TlsKind::Other);
        assert_eq!(n.session(), None);
    }

    #[test]
    fn a_token_of_no_library_is_made_in_safe_code() {
        let fresh = FreshQuicTls::other(NonNull::dangling(), None);
        assert_eq!(fresh.native().kind(), TlsKind::Other);
    }

    #[test]
    fn a_lent_session_of_no_library_is_made_in_safe_code() {
        let lent = LentQuicTls::other(NonNull::dangling(), Some(NonNull::dangling()));
        assert_eq!(lent.native().kind(), TlsKind::Other);
    }

    /// An owner whose objects are a field of its own, made on demand.
    struct Owner {
        made: bool,
        object: u8,
    }

    impl Natives for Owner {
        fn natives(&self) -> Option<TlsNative<'_>> {
            self.made
                .then(|| TlsNative::other(NonNull::from(&self.object).cast(), None))
        }
    }

    fn owner(made: bool) -> Published<Owner> {
        Published::try_new(curl_alloc::try_box(Owner { made, object: 0 }).unwrap()).unwrap()
    }

    #[test]
    fn a_watch_reads_what_the_owner_had_made() {
        let published = owner(true);
        let at = NonNull::from(&published.object).cast();
        let native = published.watch().get().map(TlsNative::context);
        assert_eq!(native, Some(at));
    }

    #[test]
    fn a_watch_reads_none_once_its_owner_is_gone() {
        let published = owner(true);
        let watch = published.watch();
        assert!(watch.get().is_some());
        drop(published);
        assert_eq!(watch.get(), None);
        assert_eq!(watch.get_while(&()), None);
    }

    #[test]
    fn a_guard_republishes_what_the_owner_made() {
        let mut published = owner(false);
        let watch = published.watch();
        assert_eq!(watch.get(), None, "nothing made yet");
        {
            let mut lent = published.get_mut();
            lent.made = true;
            assert_eq!(watch.get(), None, "published once the loan is over");
        }
        let at = NonNull::from(&published.object).cast();
        assert_eq!(watch.get().map(TlsNative::context), Some(at));
        published.get_mut().made = false;
        assert_eq!(watch.get(), None, "taken back as the owner says");
    }

    #[test]
    fn watches_of_one_owner_are_equal() {
        let one = owner(true);
        let other = owner(true);
        assert_eq!(one.watch(), one.watch());
        assert_ne!(one.watch(), other.watch());
    }

    #[test]
    #[should_panic(expected = "other()")]
    fn a_claim_of_no_library_is_refused() {
        // SAFETY: refused before anything is made of the pointers, which
        // nothing reads.
        let _ = unsafe { TlsNative::new(TlsKind::Other, NonNull::dangling(), None) };
    }
}
