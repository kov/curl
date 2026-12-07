//! A TLS library's own objects, tagged with the library that made them,
//! which `curl_core::tls` re-exports.
//!
//! A crate of its own for three declarations: claiming that two pointers
//! are a named library's objects is unsafe (`TlsNative::new`), and so are
//! claiming that they were just made for one QUIC session, which nothing
//! else uses (`FreshQuicTls::new`), and that they are one QUIC session's
//! own, lent by the session that owns them (`LentQuicTls::new`), as a QUIC
//! library built for that library casts them to its own types and sets
//! them up on those claims' word. `curl-core` forbids unsafe code, so the claims are made here.
//! There are no unsafe blocks outside the tests.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::marker::PhantomData;
use std::ptr::NonNull;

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
/// is the library's to say, and they live while the connection does,
/// which a transfer reaches only while it holds it. They carry the kind
/// of library that made them, which a QUIC library whose crypto reads
/// them checks before it looks through them: one built for another
/// library refuses them. Safe code only reads the pointers: a QUIC
/// library looks through them only as a [`FreshQuicTls`] or a
/// [`LentQuicTls`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsNative {
    kind: TlsKind,
    context: NonNull<c_void>,
    session: Option<NonNull<c_void>>,
}

impl TlsNative {
    /// The objects of a library of `kind`, which only that library's
    /// backend makes. Panics on [`TlsKind::Other`], whose objects
    /// [`TlsNative::other`] makes.
    ///
    /// # Safety
    ///
    /// `context`, and `session` when given, are live objects of the
    /// library `kind` names, of the types it hands out for them (for
    /// OpenSSL an `SSL_CTX` and an `SSL`), and they live while the
    /// connection that hands them out does.
    pub unsafe fn new(
        kind: TlsKind,
        context: NonNull<c_void>,
        session: Option<NonNull<c_void>>,
    ) -> TlsNative {
        assert_ne!(kind, TlsKind::Other, "an unnamed library's are other()'s");
        TlsNative {
            kind,
            context,
            session,
        }
    }

    /// The objects of a library none of the others names
    /// ([`TlsKind::Other`]): one of an application's own, or the tests'
    /// fake. Nothing that checks the kind looks through them.
    pub fn other(context: NonNull<c_void>, session: Option<NonNull<c_void>>) -> TlsNative {
        TlsNative {
            kind: TlsKind::Other,
            context,
            session,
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
/// fn vouch(native: TlsNative) -> FreshQuicTls<'static> {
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
    native: TlsNative,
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
    pub unsafe fn new(native: TlsNative) -> FreshQuicTls<'a> {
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
    pub fn native(&self) -> TlsNative {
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
/// fn vouch(native: TlsNative) -> LentQuicTls<'static> {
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
    native: TlsNative,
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
    pub unsafe fn new(native: TlsNative) -> LentQuicTls<'a> {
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
    pub fn native(&self) -> TlsNative {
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

    #[test]
    #[should_panic(expected = "other()")]
    fn a_claim_of_no_library_is_refused() {
        // SAFETY: refused before anything is made of the pointers, which
        // nothing reads.
        let _ = unsafe { TlsNative::new(TlsKind::Other, NonNull::dangling(), None) };
    }
}
