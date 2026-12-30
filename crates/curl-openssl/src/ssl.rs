//! OpenSSL as the core's TLS library (`lib/vtls/openssl.c`): a session per
//! connection, its context and SSL made at the first step of the
//! handshake as C makes them (`ossl_connect_step1`, `Curl_ossl_ctx_init`),
//! the handshake (`ossl_connect_step2`), the peer's certificate checked
//! (`ossl_connect_step3`), then the records both ways (`ossl_recv`,
//! `ossl_send`).

#![allow(unsafe_code)]

use core::ffi::{c_int, c_long};
use core::ptr::{self, NonNull};
use std::io;
use std::num::NonZeroUsize;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryArc, TryVec as _, try_box};
use curl_core::conn::io::Recv;
use curl_core::error::ErrorKind;
use curl_core::options::{SslOptions, TlsMaxVersion, TlsMinVersion};
use curl_core::tls::{
    Alpn, CaDefaults, Checked, Chosen, Deferred, DriveCall, Expiry, Farewell, FreshQuicTls,
    Goodbye, Hashes, KeyLog, On, PeerUntil, QuicContextSetup, QuicTls, QuicheTls, RecordWait,
    RecvFailed, SendFailed, Shaken, SharedKeyLog, Shook, SystemStore, TlsBackend, TlsCx,
    TlsIdentity, TlsIo, TlsNative, TlsPeer, TlsPeerKind, TlsSent, TlsSession, TlsShared,
    TlsSupport, TlsTicket, TlsWait,
};
use curl_os::error::ErrorText;
use openssl_sys::{SSL, SSL_SESSION};

use crate::bio::{self, Below, Flags, Method, Slot};
use crate::engine::Crypto;
use crate::ffi;
use crate::sys::PACKAGE;
use crate::text;
use crate::x509::{self, ErrText, Text};

/// The CA bundle and path the build found (`build.rs`).
mod ca {
    include!(concat!(env!("OUT_DIR"), "/ca.rs"));
}

/// OpenSSL, as the core's TLS library, logging the secrets of its
/// connections to a key log if it is given one. Each session it makes
/// holds the key log too, so it lasts as long as the session.
#[derive(Debug)]
pub struct OpenSsl {
    keylog: Option<SharedKeyLog>,
}

/// OpenSSL, logging no secrets.
pub static OPENSSL: OpenSsl = OpenSsl::new();

impl Default for OpenSsl {
    fn default() -> OpenSsl {
        OpenSsl::new()
    }
}

impl OpenSsl {
    /// OpenSSL logging no secrets.
    pub const fn new() -> OpenSsl {
        OpenSsl { keylog: None }
    }

    /// OpenSSL logging the secrets of its connections to `keylog`
    /// (`SSLKEYLOGFILE`) while it is open.
    pub const fn logging_keys_to(keylog: SharedKeyLog) -> OpenSsl {
        OpenSsl {
            keylog: Some(keylog),
        }
    }
}

/// What OpenSSL can do: see `support`.
pub(crate) const SUPPORT: TlsSupport = TlsSupport {
    ca_path: true,
    ca_blob: true,
    ca_cache: true,
    cert_info: true,
    pinned_key: true,
    context_handler: true,
    https_proxy: true,
    ciphers: true,
    // BoringSSL takes no TLS 1.3 suites (`HAVE_SSL_CTX_SET_CIPHERSUITES`
    // unset).
    tls13_ciphers: !cfg!(boringssl),
    curves: true,
    // LibreSSL takes no list (`HAVE_SSL_CTX_SET1_SIGALGS` unset).
    signature_algorithms: !cfg!(libressl),
    crl_file: true,
    issuer_cert: true,
    issuer_cert_blob: true,
    // Encrypted Client Hello where C has it here: over the forks
    // (`HAVE_SSL_SET1_ECH_CONFIG_LIST`), not the OpenSSL or LibreSSL built
    // against, which lack it.
    ech: cfg!(boringssl_like),
    // BoringSSL has no OCSP (`OPENSSL_NO_OCSP`): no stapled status to ask
    // for (`ossl_cert_status_request`).
    cert_status: !cfg!(no_ocsp),
    engines: true,
};

/// The library's name and version, as `version` says it.
struct Id;

impl core::fmt::Display for Id {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", crate::sys::version())
    }
}

impl TlsBackend for OpenSsl {
    fn id(&self) -> &dyn core::fmt::Display {
        &Id
    }

    fn session(
        &self,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        alpn: Alpn,
        shared: &TlsShared,
    ) -> Result<Box<dyn TlsSession>, ErrorKind> {
        // A library this build does not work with is one it does not
        // have: what the shim and the tool name is checked at their init.
        crate::sys::ready().map_err(|_| ErrorKind::SslConnectError)?;
        let session = self.new_session(identity, peer, alpn, shared, false)?;
        Ok(try_box(session).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?)
    }

    /// A QUIC connection's session, its context and SSL made at once
    /// (`Curl_ossl_ctx_init` with QUIC's transport).
    fn quic_session(
        &self,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        shared: &TlsShared,
        setup: QuicContextSetup<'_>,
        cx: &mut TlsCx<'_>,
    ) -> Result<Box<dyn QuicTls>, ErrorKind> {
        crate::sys::ready().map_err(|_| ErrorKind::QuicConnectError)?;
        let mut session = self.new_session(identity, peer, Alpn::H3, shared, true)?;
        session.make(cx, Some(setup))?;
        // The BIO is never read or written: the QUIC library carries the
        // records, and OpenSSL puts one of its own in its place.
        session.attach_bio()?;
        Ok(try_box(QuicSession(session)).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?)
    }

    /// The bundle and directory found at build, and the system's store
    /// as the build's default where it is C's `CURL_CA_NATIVE` (the
    /// `native-ca` feature) or `USE_APPLE_SECTRUST`.
    fn ca_defaults(&self) -> CaDefaults {
        CaDefaults {
            file: ca::CA_BUNDLE,
            path: ca::CA_PATH,
            system: if cfg!(any(
                feature = "native-ca",
                all(target_os = "macos", feature = "apple-sectrust")
            )) {
                SystemStore::Default
            } else {
                SystemStore::Asked
            },
        }
    }

    /// All C's OpenSSL build has (`Curl_ssl_openssl.supports`, with the
    /// OpenSSL 3 it is built on: TLS 1.3's suites and signature
    /// algorithms), the stapled status (`ossl_cert_status_request`) and
    /// engines; not Encrypted Client Hello, which that OpenSSL lacks, and
    /// the forks have.
    /// Over LibreSSL, C's `LIBRESSL_VERSION_NUMBER` build: the same but
    /// for the signature algorithms; the engine option is still taken
    /// (C checks the backend, which is OpenSSL's), and naming one fails
    /// as the connection is made.
    fn support(&self) -> TlsSupport {
        SUPPORT
    }

    /// As C's build over it has them (`USE_OPENSSL_SHA512_256` but over a
    /// LibreSSL before 3.8).
    fn hashes(&self) -> Hashes {
        Hashes {
            sha512_256: !cfg!(no_sha512_256),
        }
    }

    /// As `ossl_connect` says it, for AWS-LC and BoringSSL too.
    fn record_wait(&self) -> RecordWait {
        RecordWait::Plain
    }

    /// The engines of the library, made ready first, which loads its
    /// built-in ones; none for a library this build does not work with.
    fn engines(&self) -> Result<Vec<Vec<u8>>, OutOfMemory> {
        match crate::sys::ready() {
            Ok(()) => crate::engine::ids(),
            Err(_) => Ok(Vec::new()),
        }
    }
}

impl OpenSsl {
    /// A session for one connection to `peer`, over QUIC if `quic`,
    /// nothing of the library's made yet.
    fn new_session(
        &self,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        alpn: Alpn,
        shared: &TlsShared,
        quic: bool,
    ) -> Result<Session, ErrorKind> {
        let mut host = Vec::new();
        host.try_extend_from_slice(peer.name)
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        let ech_record = match peer.ech_configs {
            Some(list) => {
                let mut copy = Vec::new();
                copy.try_extend_from_slice(list)
                    .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                Some(copy)
            }
            None => None,
        };
        Ok(Session {
            objs: Objects::default(),
            identity: identity.clone(),
            trust: TrustStore::Waiting(shared.clone()),
            host,
            port: peer.port,
            kind: peer.kind,
            alpn,
            step: Step::Init,
            flags: Flags::default(),
            waits: TlsWait::Nothing,
            blocked_write: 0,
            agreed: None,
            shut: false,
            notify_held: false,
            keylog: self.keylog.clone(),
            offered: None,
            early_data: peer.early_data,
            deferred: None,
            early: Early::None,
            quic,
            resumed: None,
            quic_early: false,
            ech_record,
        })
    }
}

/// The context, in a module of its own, so that nothing frees or
/// replaces what it was made of while it lives, nor uses it before the
/// client's certificate is loaded.
mod context {
    use core::ptr::NonNull;

    use curl_core::error::ErrorKind;
    use curl_core::options::TlsOptions;
    use curl_core::tls::{TlsCx, TlsKind, TlsNative};
    use openssl_sys::{SSL_CTX, SSL_METHOD};

    use super::{Held, x509};
    use crate::engine::Crypto;

    /// An `SSL_CTX` this crate made, its client's certificate and key
    /// loaded: freed as it goes, and then what it was made of, which it
    /// and they point into.
    pub(crate) struct Ctx {
        ptr: NonNull<SSL_CTX>,
        /// The client key's password as a C string, which the context
        /// points at.
        password: Option<Vec<u8>>,
        /// The engine or provider the context was made with, or its
        /// client's certificate or key came from, and the library context
        /// they are in.
        crypto: Crypto,
    }

    /// A context just made, its client's certificate and key not loaded
    /// yet: only [`Fresh::load_client`] makes it one to use.
    pub(super) struct Fresh(Ctx);

    impl Fresh {
        /// A context of `method`, in `crypto`'s library context if it has
        /// one (`SSL_CTX_new_ex`), or in the library's own; `crypto` back
        /// if it cannot be made, the reason in the thread's error queue.
        pub(super) fn new(crypto: Crypto, method: *const SSL_METHOD) -> Result<Fresh, Crypto> {
            let ptr = match crypto.libctx_ctx(method) {
                Some(ctx) => ctx,
                // SAFETY: the library's method.
                None => unsafe { openssl_sys::SSL_CTX_new(method) },
            };
            match NonNull::new(ptr) {
                Some(ptr) => Ok(Fresh(Ctx {
                    ptr,
                    password: None,
                    crypto,
                })),
                None => Err(crypto),
            }
        }

        pub(super) fn ptr(&self) -> NonNull<SSL_CTX> {
            self.0.ptr
        }

        /// As the QUIC library is handed it to set up.
        pub(super) fn native(&self) -> TlsNative<'_> {
            self.0.native(None)
        }

        /// The client's certificate and key loaded, if `options` name
        /// them, with the engine or provider they come from kept.
        pub(super) fn load_client(
            self,
            options: &TlsOptions,
            io: &mut TlsCx<'_>,
        ) -> Result<Ctx, ErrorKind> {
            let mut ctx = self.0;
            if options.cert.is_some() || options.cert_blob.is_some() || options.cert_type.is_some()
            {
                ctx.password = options
                    .key_password
                    .as_deref()
                    .map(x509::c_string)
                    .transpose()?;
                crate::cert::client_cert(
                    ctx.ptr,
                    options,
                    ctx.password.as_ref(),
                    &mut ctx.crypto,
                    io,
                )?;
            }
            Ok(ctx)
        }
    }

    impl Ctx {
        pub(crate) fn ptr(&self) -> NonNull<SSL_CTX> {
            self.ptr
        }

        /// A provider's library context is in use, by name or loaded for
        /// a PKCS#11 URI (`USING_PROVIDER`).
        pub(super) fn has_libctx(&self) -> bool {
            self.crypto.has_libctx()
        }

        /// The context, and `ssl` once made of it, as the application and
        /// the QUIC library are handed them.
        pub(super) fn native(&self, ssl: Option<&Held>) -> TlsNative<'_> {
            // SAFETY: an `SSL_CTX` and an `SSL` this crate's OpenSSL made,
            // the library `OpenSsl` names (its forks included, one linked
            // by a build). The context is borrowed with this value, which
            // alone frees it, as it goes; the SSL with what holds it, or
            // the QUIC library does, whose connection is dropped before
            // the session.
            unsafe {
                TlsNative::new(
                    TlsKind::OpenSsl,
                    self.ptr.cast(),
                    ssl.map(|s| s.ptr().cast()),
                )
            }
        }
    }

    // SAFETY: OpenSSL lets a context be used from any thread, one thread
    // at a time, which a session's `&mut self` ensures; the session moves
    // between threads only whole.
    unsafe impl Send for Ctx {}

    impl Drop for Ctx {
        fn drop(&mut self) {
            // SAFETY: made by `SSL_CTX_new`, freed once; an SSL made of it
            // holds a reference of its own, given back before
            // (`Drop for Objects`). The password and the library context
            // are its fields, which go after this.
            unsafe { openssl_sys::SSL_CTX_free(self.ptr.as_ptr()) };
        }
    }
}
pub(crate) use context::Ctx;
use context::Fresh;

/// An `SSL` this crate made, and the BIO it owns, freed as it goes.
struct Ssl(NonNull<SSL>);

/// The `SSL` a session holds: its own, or given to the QUIC library,
/// which frees it with its connection, dropped before the session
/// (`QuicTls::give_up_session`).
enum Held {
    Own(Ssl),
    Given(Given),
}

/// An `SSL` the QUIC library frees: never freed here.
struct Given(NonNull<SSL>);

impl Held {
    fn ptr(&self) -> NonNull<SSL> {
        match self {
            Held::Own(ssl) => ssl.0,
            Held::Given(given) => given.0,
        }
    }
}

// SAFETY: OpenSSL lets an SSL be used from any thread, one thread at a
// time, which a session's `&mut self` ensures; the session moves between
// threads only whole.
unsafe impl Send for Ssl {}
// SAFETY: as above: the QUIC library's connection, which uses it too, is
// driven only through the session's own calls.
unsafe impl Send for Given {}

impl Drop for Ssl {
    fn drop(&mut self) {
        // SAFETY: made by `SSL_new`, freed once, with its BIO, whose
        // method the session drops after it.
        unsafe { openssl_sys::SSL_free(self.0.as_ptr()) };
    }
}

/// The library's objects one connection holds, each made after those it
/// needs and freed before them, whatever order they are declared in.
#[derive(Default)]
struct Objects {
    /// The SSL and its BIO. An SSL given to quiche it frees, before the
    /// session is dropped.
    ssl: Option<Held>,
    /// The method of the SSL's BIO, which freeing the BIO calls.
    method: Option<Method>,
    /// The context the SSL is made of, with what that was made of.
    ctx: Option<Ctx>,
}

impl Drop for Objects {
    fn drop(&mut self) {
        drop(self.ssl.take());
        drop(self.method.take());
        drop(self.ctx.take());
    }
}

/// Where a handshake put off for early data is (`earlydata_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Early {
    /// None put off, or it waits for its early data.
    None,
    /// Writing it, this much written.
    Sending(usize),
    /// Written, the handshake going on.
    #[cfg_attr(
        boringssl_like,
        allow(dead_code, reason = "no early data over the forks")
    )]
    Sent,
    /// The handshake is done, the peer taking the early data or not.
    Over { accepted: bool },
}

/// How far a session's handshake has come (`connecting_state`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// Nothing made yet: the context and SSL are made at the first step.
    Init,
    /// The handshake runs.
    Handshake,
    /// The handshake is done; the peer's certificate is to be checked.
    Check,
    /// The peer is checked, as `Checked` says.
    Done(Checked),
}

impl Step {
    fn done(&self) -> bool {
        matches!(self, Step::Done(_))
    }
}

/// One connection's OpenSSL.
struct Session {
    /// The library's objects, freed in the order they need.
    objs: Objects,
    identity: TryArc<TlsIdentity>,
    /// What the library keeps for the multi, until the trust store is
    /// set up: the store it may take, and keep its own in.
    trust: TrustStore,
    /// The origin's name as the URL gives it, without brackets.
    host: Vec<u8>,
    port: u16,
    kind: TlsPeerKind,
    alpn: Alpn,
    step: Step,
    flags: Flags,
    waits: TlsWait,
    /// How long a write the library could not finish was, which it must
    /// be given again, or 0 (`blocked_ssl_write_len`).
    blocked_write: usize,
    /// What ALPN agreed, once the handshake's choice was accepted
    /// (`connssl->negotiated.alpn`), if a protocol this build speaks.
    agreed: Option<Chosen>,
    /// The goodbye is over, or failed (the filter's `shutdown`).
    shut: bool,
    /// Our close_notify is the library's still: the connection below did
    /// not take it. The library counts it as sent all the same
    /// (`SSL_SENT_SHUTDOWN`), and sends it when asked to again.
    notify_held: bool,
    /// Where the secrets are logged, if anywhere.
    keylog: Option<SharedKeyLog>,
    /// The session the handshake offers to resume, which the cache kept
    /// (`reused_session`).
    offered: Option<x509::Offered>,
    /// The transfer may send early data.
    early_data: bool,
    /// The handshake is put off for early data, as the session resumed
    /// allows (`ssl_connection_deferred`).
    deferred: Option<Deferred>,
    early: Early,
    /// A QUIC connection's: the QUIC library carries its records, and
    /// TLS 1.3 is the least it speaks (`TRNSPRT_QUIC`).
    quic: bool,
    /// A QUIC connection's session the cache kept, which it resumes:
    /// kept here for the early data it allows, as TLS 1.3's are taken
    /// from the cache to serve one connection.
    resumed: Option<TlsTicket>,
    /// The QUIC library may send early data under `resumed`, which it
    /// sends itself (`sess_reuse_cb` called).
    quic_early: bool,
    /// The ECHConfigList of the origin's HTTPS record, if it has one.
    #[cfg_attr(
        not(boringssl_like),
        allow(dead_code, reason = "no ECH but over the forks")
    )]
    ech_record: Option<Vec<u8>>,
}

/// The library's major error codes C tells apart.
#[cfg(ossl3)]
pub(crate) fn error_lib(e: ffi::ErrCode) -> c_int {
    // `ERR_GET_LIB`: the library is the 8 bits above the 23 of the
    // reason, unless the error is a system error.
    if e & (1 << 31) != 0 {
        2
    } else {
        ((e >> 23) & 0xff) as c_int
    }
}

/// `ERR_GET_REASON`.
#[cfg(ossl3)]
pub(crate) fn error_reason(e: ffi::ErrCode) -> c_int {
    if e & (1 << 31) != 0 {
        (e & 0x7fff_ffff) as c_int
    } else {
        (e & 0x7f_ffff) as c_int
    }
}

/// LibreSSL's `ERR_GET_LIB`, and BoringSSL's and AWS-LC's, which pack an
/// error as it does: the 8 bits above the 24 of the function and
/// the reason, a system error's library among them (`ERR_LIB_SYS`).
#[cfg(not(ossl3))]
pub(crate) fn error_lib(e: ffi::ErrCode) -> c_int {
    ((e >> 24) & 0xff) as c_int
}

/// LibreSSL's and the forks' `ERR_GET_REASON`: the low 12 bits.
#[cfg(not(ossl3))]
pub(crate) fn error_reason(e: ffi::ErrCode) -> c_int {
    (e & 0xfff) as c_int
}

/// A C string of `bytes`, for a call that takes one.
fn c_string(bytes: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    let mut c = Vec::new();
    c.try_reserve_exact(bytes.len() + 1)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    c.try_extend_from_slice(bytes)
        .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
    c.try_push(0)
        .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
    Ok(c)
}

/// An error the session said why it failed for: what the core reads as
/// the read's or the send's failure, its reason given already.
fn said(errno: i32) -> io::Error {
    if errno != 0 {
        io::Error::from_raw_os_error(errno)
    } else {
        io::ErrorKind::Other.into()
    }
}

/// A failed `SSL_read` that `SSL_get_error` answered `err` leaves the
/// session unusable: after `SSL_ERROR_SYSCALL` or
/// `SSL_ERROR_SSL` no further I/O may be made on it, nor `SSL_shutdown`
/// called (`SSL_get_error(3)`); its other answers, such as
/// `SSL_ERROR_WANT_X509_LOOKUP` or `SSL_ERROR_WANT_CONNECT`, ask for the
/// call to be made again.
fn ends_session(err: c_int) -> bool {
    matches!(
        err,
        openssl_sys::SSL_ERROR_SYSCALL | openssl_sys::SSL_ERROR_SSL
    )
}

/// The verify callback with SecTrust to ask after: every certificate
/// passes, so that the handshake ends and the result is checked then
/// (`ossl_verify_cb_continue`).
extern "C" fn verify_continues(_: c_int, _: *mut openssl_sys::X509_STORE_CTX) -> c_int {
    1
}

/// The bytes of `given` the library is to write, after a write of
/// `blocked` bytes that could not finish, or 0: those again, as the
/// library wants a blocked write made again whole. Fewer given is the
/// caller's bug, and is refused, as C's build without debug checks
/// refuses it (`ossl_send`): a connection's user must not abort the
/// process. The blocked write is kept then, so that a retry made right
/// still goes.
pub(crate) fn to_write(blocked: usize, given: &[u8]) -> Option<&[u8]> {
    match blocked {
        0 => Some(given),
        blocked => given.get(..blocked),
    }
}

/// The error number of the socket's last failure below, if it failed
/// (C reads `errno` there).
fn errno_of(below: Below) -> i32 {
    match below {
        Below::Failed(n) => n,
        Below::Ok | Below::Again | Below::Store(_) => 0,
    }
}

/// The session's trust store, in a module of its own, so that nothing
/// else reaches the multi's state but through the filter.
mod trust_store {
    use curl_alloc::TryArc;
    use curl_core::error::ErrorKind;
    use curl_core::tls::{TlsCx, TlsIdentity, TlsShared};

    use super::Ctx;
    use crate::x509;

    /// Not set up yet, holding the multi's state the store may be taken
    /// from and kept in; or set up, the multi's state let go: the
    /// connection does not keep it alive, wherever it goes
    /// (`x509_store_setup`).
    pub(super) enum TrustStore {
        Waiting(TlsShared),
        Ready,
    }

    impl TrustStore {
        /// Set up the context's store, once: a store set up is not set
        /// up again, and the multi's state goes with the setting up.
        pub(super) fn ensure(
            &mut self,
            ctx: &Ctx,
            identity: &TryArc<TlsIdentity>,
            cx: &mut TlsCx<'_>,
        ) -> Result<(), ErrorKind> {
            if let TrustStore::Waiting(shared) = self {
                x509::setup_store(ctx, identity, for_store(shared, ctx), cx)?;
                *self = TrustStore::Ready;
            }
            Ok(())
        }
    }

    /// The multi's state the store may be taken from and kept in: none
    /// once a provider's library context is in use, as a store loaded
    /// under it cannot outlive it. The client's certificate and key,
    /// which may bring one, are loaded in any `Ctx`.
    fn for_store<'s>(shared: &'s TlsShared, ctx: &Ctx) -> Option<&'s TlsShared> {
        (!ctx.has_libctx()).then_some(shared)
    }
}
use trust_store::TrustStore;

impl Session {
    /// Run `op` on the SSL with the BIO reaching `io` (`bio::call`).
    fn call<R>(&mut self, io: &mut TlsIo<'_>, op: impl FnOnce(*mut SSL) -> R) -> (R, Below) {
        let ssl = self.ssl();
        // Its fields borrowed apart from the flags.
        let ctx = self.objs.ctx.as_ref().expect("made at the first step");
        let identity = &self.identity;
        let trust = &mut self.trust;
        let mut setup = |cx: &mut TlsCx<'_>| trust.ensure(ctx, identity, cx);
        let mut slot = Slot {
            io: bio::Reach::Stream(io),
            flags: &mut self.flags,
            below: Below::Ok,
            store: &mut setup,
            #[cfg(not(libressl))]
            keylog: self.keylog.as_deref(),
            quic_params: None,
        };
        let r = bio::call(ssl, &mut slot, op);
        (r, slot.below)
    }

    fn ssl(&self) -> NonNull<SSL> {
        self.objs
            .ssl
            .as_ref()
            .expect("made at the first step")
            .ptr()
    }

    /// Make the context and the SSL, reading and writing through the
    /// layers below, as C does (`ossl_connect_step1`).
    fn step1(&mut self, io: &mut TlsIo<'_>) -> Result<(), ErrorKind> {
        self.make(io, None)?;
        self.attach_bio()?;
        if let Some(offer) = self.alpn.offer().filter(|_| self.deferred.is_none()) {
            io.info(format_args!("ALPN: curl offers {offer}"));
        }
        Ok(())
    }

    /// Give the SSL a BIO of this crate's, which reads and writes through
    /// the layers below a stream session (`ossl_bio_cf_method_create`).
    fn attach_bio(&mut self) -> Result<(), ErrorKind> {
        let ssl = self.ssl();
        let method = Method::new().ok_or(ErrorKind::OutOfMemory)?;
        let bio = method.bio().ok_or(ErrorKind::OutOfMemory)?;
        self.objs.method = Some(method);
        set_bio(ssl, bio);
        Ok(())
    }

    /// Make the context and the SSL as C does (`Curl_ossl_ctx_init`): for
    /// a stream, or for QUIC, the QUIC library's `setup` given the context
    /// first (`cb_setup`), its failure 2 as C says it.
    fn make(
        &mut self,
        io: &mut TlsCx<'_>,
        setup: Option<QuicContextSetup<'_>>,
    ) -> Result<(), ErrorKind> {
        // SAFETY: asks the library whether it is seeded.
        if unsafe { openssl_sys::RAND_status() } == 0 {
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!("Insufficient randomness"),
            ));
        }
        let identity = self.identity.clone();
        let options = &identity.options;
        let crypto = match options.engine.as_deref() {
            Some(name) => Crypto::select(name, io)?,
            None => Crypto::default(),
        };
        if options.engine_default {
            crypto.set_default(io)?;
        }
        // Not verified until the peer is checked (`!X509_V_OK`).
        io.verified(1);
        // QUIC speaks TLS 1.3 at least, which the transfer may not cap
        // lower (`ossl_init_method`).
        if self.quic
            && !matches!(
                options.max_version,
                TlsMaxVersion::None | TlsMaxVersion::Default | TlsMaxVersion::Tls1_3
            )
        {
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!("QUIC needs at least TLS version 1.3"),
            ));
        }
        let min_version = if self.quic {
            TlsMinVersion::Tls1_3
        } else {
            options.min_version
        };
        let method = if self.quic {
            // SAFETY: the library's static method.
            unsafe { openssl_sys::TLS_method() }
        } else {
            // SAFETY: the library's static client method.
            unsafe { openssl_sys::TLS_client_method() }
        };
        let fresh = match Fresh::new(crypto, method) {
            Ok(fresh) => fresh,
            // The engine is let go once the reason is read.
            Err(_crypto) => {
                // SAFETY: the thread's error queue, looked at.
                let e = ErrText::of(unsafe { ffi::ERR_peek_error() });
                return Err(io.fail(
                    ErrorKind::OutOfMemory,
                    format_args!("SSL: could not create a context: {e}"),
                ));
            }
        };
        let ctx = fresh.ptr();
        if let Some(setup) = setup {
            let native = fresh.native();
            // SAFETY: an `SSL_CTX`, as `native` says, just made for this
            // session, which no handshake has used and no other connection
            // shares; it lives past the setup, which is lent it for the
            // call alone.
            let lent = unsafe { FreshQuicTls::new(native) };
            if let Err(why) = setup(lent) {
                return Err(io.fail(ErrorKind::FailedInit, format_args!("{why}")));
            }
        }
        // QUIC's records are not TLS's, which the trace reads.
        if io.debugs() && !self.quic {
            // SAFETY: the context, and a callback of the library's
            // signature, which reaches only the slot kept with the SSL.
            unsafe { ffi::SSL_CTX_set_msg_callback(ctx.as_ptr(), Some(bio::trace)) };
        }
        let mut ctx_options = openssl_sys::SSL_OP_ALL
            | openssl_sys::SSL_OP_NO_TICKET
            | openssl_sys::SSL_OP_NO_COMPRESSION;
        // A server's renegotiation is refused; the forks never do one
        // unless told to.
        #[cfg(not(boringssl_like))]
        {
            ctx_options |= ffi::SSL_OP_NO_RENEGOTIATION;
        }
        if !options.ssl_options.contains(SslOptions::ALLOW_BEAST) {
            ctx_options &= !openssl_sys::SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS;
        }
        // Any TLS version as the floor allows no SSL version (OpenSSL 3
        // has no SSLv2 to turn off).
        ctx_options |= openssl_sys::SSL_OP_NO_SSLv3;
        let min = match min_version {
            TlsMinVersion::Tls1 | TlsMinVersion::Tls1_0 => 0x301,
            TlsMinVersion::Tls1_1 => 0x302,
            TlsMinVersion::Tls1_2 => 0x303,
            TlsMinVersion::Tls1_3 => 0x304,
        };
        // 0: the newest the library has.
        let max = match options.max_version {
            TlsMaxVersion::Tls1_0 => 0x301,
            TlsMaxVersion::Tls1_1 => 0x302,
            TlsMaxVersion::Tls1_2 => 0x303,
            TlsMaxVersion::Tls1_3 => 0x304,
            TlsMaxVersion::None | TlsMaxVersion::Default => 0,
        };
        let c = ctx.as_ptr();
        // SAFETY: the context.
        let set_min = unsafe { ffi::SSL_CTX_set_min_proto_version(c, min) };
        // SAFETY: as above.
        let set_max = || unsafe { ffi::SSL_CTX_set_max_proto_version(c, max) };
        if set_min == 0 || set_max() == 0 {
            return Err(ErrorKind::SslConnectError);
        }
        // The options, a read ahead, a read buffer of four records and
        // writes retried from another address, as C sets them.
        // SAFETY: the context, and plain values.
        unsafe { openssl_sys::SSL_CTX_set_options(c, ctx_options as _) };
        // SAFETY: as above.
        unsafe { ffi::SSL_CTX_set_read_ahead(c, true) };
        // LibreSSL, BoringSSL and an AWS-LC before 1.61 have no read
        // buffer to size (`HAVE_SSL_CTX_SET_DEFAULT_READ_BUFFER_LEN`).
        #[cfg(read_buffer_len)]
        // SAFETY: as above.
        unsafe {
            ffi::SSL_CTX_set_default_read_buffer_len(c, 0x401e * 4)
        };
        // SAFETY: as above.
        unsafe { ffi::SSL_CTX_set_mode_moving_write_buffer(c) };
        // Not over QUIC, whose every message after the handshake is to be
        // taken in as it comes, each session ticket among them.
        if !self.quic {
            // SAFETY: as above.
            unsafe { ffi::SSL_CTX_clear_mode_auto_retry(c) };
        }
        if let Some(ciphers) = &options.ciphers
            && min_version != TlsMinVersion::Tls1_3
        {
            let c = c_string(ciphers)?;
            // SAFETY: the context and a C string alive for the call.
            if unsafe { openssl_sys::SSL_CTX_set_cipher_list(ctx.as_ptr(), c.as_ptr().cast()) } == 0
            {
                return Err(io.fail(
                    ErrorKind::SslCipher,
                    format_args!("failed setting cipher list: {}", Text(ciphers)),
                ));
            }
            io.info(format_args!("Cipher selection: {}", Text(ciphers)));
        }
        // BoringSSL takes no TLS 1.3 suites (`HAVE_SSL_CTX_SET_CIPHERSUITES`),
        // which its support says.
        #[cfg(not(boringssl))]
        if let Some(ciphers) = &options.tls13_ciphers
            && matches!(
                options.max_version,
                TlsMaxVersion::None | TlsMaxVersion::Default | TlsMaxVersion::Tls1_3
            )
        {
            let c = c_string(ciphers)?;
            // SAFETY: as above.
            if unsafe { openssl_sys::SSL_CTX_set_ciphersuites(ctx.as_ptr(), c.as_ptr().cast()) }
                == 0
            {
                return Err(io.fail(
                    ErrorKind::SslCipher,
                    format_args!("failed setting TLS 1.3 cipher suite: {}", Text(ciphers)),
                ));
            }
            io.info(format_args!("TLS 1.3 cipher selection: {}", Text(ciphers)));
        }
        let made = self.objs.ctx.insert(fresh.load_client(options, io)?);
        // SAFETY: the context. OpenSSL 1.1.1 and later need the client
        // to opt in to authenticating after the handshake; the forks have
        // no such call (`HAVE_SSL_CTX_SET_POST_HANDSHAKE_AUTH`).
        #[cfg(not(boringssl_like))]
        unsafe {
            openssl_sys::SSL_CTX_set_post_handshake_auth(ctx.as_ptr(), 1)
        };
        // LibreSSL takes no list of signature algorithms, which C then
        // leaves unset (`HAVE_SSL_CTX_SET1_SIGALGS`).
        let curves = &options.curves;
        if let Some(list) = curves {
            let c = c_string(list)?;
            // SAFETY: the context, a C string alive for the call.
            if unsafe { ffi::SSL_CTX_set1_curves_list(ctx.as_ptr(), c.as_ptr().cast()) } == 0 {
                return Err(io.fail(
                    ErrorKind::SslCipher,
                    format_args!("failed setting curves list: '{}'", Text(list)),
                ));
            }
        }
        // LibreSSL takes no list of signature algorithms, which C then
        // leaves unset (`HAVE_SSL_CTX_SET1_SIGALGS`).
        #[cfg(not(libressl))]
        if let Some(list) = &options.signature_algorithms {
            let c = c_string(list)?;
            // SAFETY: the context, a C string alive for the call.
            if unsafe { ffi::SSL_CTX_set1_sigalgs_list(ctx.as_ptr(), c.as_ptr().cast()) } == 0 {
                return Err(io.fail(
                    ErrorKind::SslCipher,
                    format_args!("failed setting signature algorithms: '{}'", Text(list)),
                ));
            }
        }
        // A peer to verify fails the handshake if OpenSSL cannot verify it,
        // unless Apple's SecTrust may yet: then a callback lets the
        // handshake end, and the result is checked after. An application's
        // own callback, set later, decides as it wishes
        // (`Curl_ossl_ctx_init`).
        let mode = if identity.verify_peer {
            openssl_sys::SSL_VERIFY_PEER
        } else {
            openssl_sys::SSL_VERIFY_NONE
        };
        // The bindings over BoringSSL declare the callback unsafe, those
        // over OpenSSL not: the cast takes the one the call wants.
        let callback = x509::sectrust(&identity).then_some(verify_continues as _);
        // SAFETY: the context, and a callback of the library's signature
        // that reads nothing, or none.
        unsafe { openssl_sys::SSL_CTX_set_verify(ctx.as_ptr(), mode, callback) };
        // LibreSSL's callback is never called: its TLS 1.2 secrets are
        // logged once the handshake has them (`HAVE_KEYLOG_CALLBACK`).
        #[cfg(not(libressl))]
        if self.keylog.as_deref().is_some_and(KeyLog::enabled) {
            // SAFETY: the context, and a callback of the library's
            // signature, which reaches only the slot kept with the SSL.
            unsafe { openssl_sys::SSL_CTX_set_keylog_callback(c, Some(bio::keylog_line)) };
        }
        // The sessions the peer gives are told of, and kept by the
        // transfer's cache alone, none in the context's
        // (`SSL_SESS_CACHE_NO_INTERNAL`).
        let mode = openssl_sys::SSL_SESS_CACHE_CLIENT | openssl_sys::SSL_SESS_CACHE_NO_INTERNAL;
        // SAFETY: the context, and a plain value.
        unsafe { openssl_sys::SSL_CTX_set_session_cache_mode(c, mode) };
        // SAFETY: the context, and a callback of the library's signature,
        // which reaches only the slot kept with the SSL.
        unsafe { openssl_sys::SSL_CTX_sess_set_new_cb(c, Some(bio::new_session)) };
        // The application's turn at the context (`ssl_fsslctx`), made
        // whole first, its trust store too (C's #11800).
        if io.configures_context() {
            self.trust.ensure(made, &self.identity, io)?;
            io.configure_context(made.native(None))?;
        }
        // The SSL (`ossl_init_ssl`).
        // SAFETY: the context.
        let ssl = unsafe { openssl_sys::SSL_new(ctx.as_ptr()) };
        let Some(ssl) = NonNull::new(ssl) else {
            return Err(io.fail(
                ErrorKind::OutOfMemory,
                format_args!("SSL: could not create a context (handle)"),
            ));
        };
        self.objs.ssl = Some(Held::Own(Ssl(ssl)));
        if !bio::make_room(ssl) {
            return Err(ErrorKind::OutOfMemory);
        }
        // The status cannot be asked for where C has no OCSP (`cert_status`).
        #[cfg(not(no_ocsp))]
        if options.verify_status {
            crate::ocsp::request(ssl);
        }
        // SAFETY: the SSL.
        unsafe { openssl_sys::SSL_set_connect_state(ssl.as_ptr()) };
        let sni = curl_core::tls::sni(&self.host, self.kind)
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        if let Some(mut sni) = sni {
            // Ended where C would see its end; the room is there.
            sni.try_push(0)
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            // SAFETY: the SSL, a C string alive for the call, which the
            // library copies.
            let set = unsafe { ffi::SSL_set_tlsext_host_name(ssl.as_ptr(), sni.as_ptr().cast()) };
            if set == 0 {
                return Err(io.fail(ErrorKind::SslConnectError, format_args!("Failed set SNI")));
            }
        }
        #[cfg(boringssl_like)]
        if options.ech.enabled() {
            self.init_ech(ssl, io)?;
        }
        // FTP's data connection resumes its control connection's session
        // first, as servers may insist it does; else a session the cache
        // kept for the peer is resumed, of which the cache gives none where
        // the peer's status is to be checked (`ossl_init_session_and_alpns`).
        self.offered = None;
        if let Some(given) = io.take_given_session() {
            self.resume(ssl, &given, io);
            if self.offered.is_some() {
                io.trace(format_args!("applied SSL session from control connection"));
            }
        }
        if self.offered.is_none() && io.caches_sessions() {
            let taken = io.take_session();
            if let Some(t) = taken.as_ref().filter(|t| t.ticket().is_some()) {
                self.resume(ssl, t, io);
            }
            if self.quic && self.offered.is_some() {
                // Kept for the early data it allows; a TLS 1.3 session
                // given back would be dropped.
                self.resumed = taken;
            } else {
                io.return_session(taken);
            }
        }
        // Put off, only what the session resumed agreed is offered
        // (`Curl_alpn_restrict_to`).
        let wire = match self.deferred {
            Some(d) => d.alpn.wire(),
            None => self.alpn.wire(),
        };
        if !wire.is_empty() {
            // SAFETY: the SSL, and the list, which the library copies.
            if unsafe { ffi::SSL_set_alpn_protos(ssl.as_ptr(), wire) } != 0 {
                return Err(io.fail(
                    ErrorKind::SslConnectError,
                    format_args!("Error setting ALPN"),
                ));
            }
        }
        Ok(())
    }

    /// Encrypted Client Hello set up on the SSL as `ossl_init_ech` sets
    /// it up over the forks: GREASE; else the transfer's list, from
    /// base64, or the origin's HTTPS record's. What the fork refuses
    /// fails the handshake only where ECH is hard; a list given is tried
    /// though the fork refused it, as C tries it, and an outer name the
    /// forks cannot set fails it once a list is tried. A list tried
    /// holds the handshake to TLS 1.3.
    #[cfg(boringssl_like)]
    fn init_ech(&mut self, ssl: NonNull<SSL>, io: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        use curl_core::options::EchMode;
        let identity = self.identity.clone();
        let ech = &identity.options.ech;
        let hard = ech.mode == EchMode::Hard;
        let set = |list: &[u8]| {
            // SAFETY: the SSL, and the list, which the fork copies.
            unsafe {
                openssl_sys::SSL_set1_ech_config_list(ssl.as_ptr(), list.as_ptr(), list.len())
            }
        };
        let mut trying = false;
        if ech.mode == EchMode::Grease {
            io.info(format_args!("ECH: will GREASE ClientHello"));
            // SAFETY: the SSL.
            unsafe { openssl_sys::SSL_set_enable_ech_grease(ssl.as_ptr(), 1) };
        } else if let Some(b64) = &ech.config {
            if b64.is_empty() {
                io.info(format_args!("ECH: ECHConfig from command line empty"));
                return Err(ErrorKind::SslConnectError);
            }
            let decoded = curl_core::tls::base64_decode(b64);
            let list: &[u8] = match &decoded {
                Ok(Some(list)) => list,
                // What does not decode is tried as no list, as C hands the
                // fork the nothing it decoded.
                not => {
                    io.info(format_args!(
                        "ECH: cannot base64 decode ECHConfig from command line"
                    ));
                    if hard {
                        return Err(match not {
                            Err(OutOfMemory) => ErrorKind::OutOfMemory,
                            _ => ErrorKind::BadContentEncoding,
                        });
                    }
                    &[]
                }
            };
            if set(list) != 1 {
                io.info(format_args!("ECH: SSL_ECH_set1_ech_config_list failed"));
                if hard {
                    return Err(ErrorKind::SslConnectError);
                }
            }
            trying = true;
            io.info(format_args!("ECH: ECHConfig from command line"));
        } else if let Some(list) = self.ech_record.take() {
            io.info(format_args!("ECH: ECHConfig from HTTPS RR"));
            if set(&list) == 1 {
                trying = true;
                io.info(format_args!(
                    "ECH: imported ECHConfigList of length {}",
                    list.len()
                ));
            } else {
                io.info(format_args!("ECH: SSL_set1_ech_config_list failed"));
                if hard {
                    return Err(ErrorKind::SslConnectError);
                }
            }
        } else {
            io.info(format_args!("ECH: requested but no ECHConfig available"));
            if hard {
                return Err(ErrorKind::SslConnectError);
            }
        }
        if trying && ech.public_name.is_some() {
            io.info(format_args!(
                "ECH: setting public_name not supported with BoringSSL"
            ));
            return Err(ErrorKind::SslConnectError);
        }
        // SAFETY: the SSL.
        if trying && unsafe { openssl_sys::SSL_set_min_proto_version(ssl.as_ptr(), 0x0304) } != 1 {
            io.info(format_args!("ECH: cannot force TLSv1.3 [ERROR]"));
            return Err(ErrorKind::SslConnectError);
        }
        Ok(())
    }

    /// The peer's retry configurations traced, for a handshake it refused
    /// ECH in, `reason` the error's (`ossl_trace_ech_retry_configs`):
    /// the outer name by its length, which C reads to its first zero.
    #[cfg(boringssl_like)]
    fn trace_ech_retry(&self, ssl: NonNull<SSL>, io: &mut TlsCx<'_>, reason: c_int) {
        if !self.identity.options.ech.enabled() {
            return;
        }
        let (mut rcs, mut rcl) = (ptr::null(), 0);
        // SAFETY: the SSL, and places for what it answers.
        unsafe {
            openssl_sys::SSL_get0_ech_retry_configs(ssl.as_ptr(), &raw mut rcs, &raw mut rcl)
        };
        let rv = c_int::try_from(rcl).unwrap_or(c_int::MAX);
        if rv == 0 || rcs.is_null() {
            io.info(format_args!("ECH: no retry_configs (rv = {rv})"));
            return;
        }
        // SAFETY: the fork's `rcl` bytes, alive while the SSL is.
        let configs = unsafe { core::slice::from_raw_parts(rcs, rcl) };
        // Untraced out of memory, as C goes on past it.
        let Ok(b64) = curl_core::tls::base64_encode(configs) else {
            return;
        };
        io.info_with(&[b"ECH: retry_configs ", &b64]);
        // SAFETY: the SSL.
        let accepted = unsafe { openssl_sys::SSL_ech_accepted(ssl.as_ptr()) };
        // SAFETY: the SSL.
        let kind = unsafe { openssl_sys::SSL_get_servername_type(ssl.as_ptr()) };
        // SAFETY: the SSL.
        let inner = unsafe { openssl_sys::SSL_get_servername(ssl.as_ptr(), kind) };
        // SAFETY: the fork's name, or null, alive while the SSL is.
        let inner = unsafe { c_text(inner) };
        let (mut outer, mut outer_len) = (ptr::null(), 0);
        // SAFETY: the SSL, and places for what it answers.
        unsafe {
            openssl_sys::SSL_get0_ech_name_override(
                ssl.as_ptr(),
                &raw mut outer,
                &raw mut outer_len,
            );
        };
        let outer = (!outer.is_null()).then(|| {
            // SAFETY: the fork's `outer_len` bytes, alive while the SSL is.
            unsafe { core::slice::from_raw_parts(outer.cast::<u8>(), outer_len) }
        });
        io.info(format_args!(
            "ECH: retry_configs for {} from {}, {reason} {accepted}",
            curl_core::tls::Text(inner.unwrap_or(b"NULL")),
            curl_core::tls::Text(outer.unwrap_or(b"NULL")),
        ));
    }

    /// Move the handshake on (`ossl_connect_step2`).
    fn step2(&mut self, io: &mut TlsIo<'_>) -> Result<Shook, ErrorKind> {
        // SAFETY: the thread's error queue.
        unsafe { openssl_sys::ERR_clear_error() };
        // SAFETY: the session's SSL, its BIO reaching `io`.
        let (err, below) = self.call(io, |ssl| unsafe { openssl_sys::SSL_connect(ssl) });
        // The ClientHello went out without a read: the store is set up
        // for the certificate to come.
        let ctx = self.objs.ctx.as_ref().expect("made at the first step");
        self.trust.ensure(ctx, &self.identity, io)?;
        #[cfg(libressl)]
        if let Some(log) = self.keylog.as_deref().filter(|l| KeyLog::enabled(l))
            && !self.flags.keylog_done
        {
            self.flags.keylog_done = crate::bio::log_tls12_secret(self.ssl(), log);
        }
        if err == 1 {
            self.flags.handshake_done = true;
            self.report_handshake(io);
            if !self.alpn.wire().is_empty() {
                self.negotiated(io)?;
            }
            return Ok(Shook::Done);
        }
        let ssl = self.ssl();
        // SAFETY: the SSL and what its call returned.
        let detail = unsafe { openssl_sys::SSL_get_error(ssl.as_ptr(), err) };
        io.trace(format_args!("SSL_connect() -> err={err}, detail={detail}"));
        match detail {
            openssl_sys::SSL_ERROR_WANT_READ => {
                io.trace(format_args!("SSL_connect() -> want recv"));
                return Ok(Shook::Waits(On::Recv.into()));
            }
            openssl_sys::SSL_ERROR_WANT_WRITE => {
                io.trace(format_args!("SSL_connect() -> want send"));
                return Ok(Shook::Waits(On::Send.into()));
            }
            #[cfg(not(boringssl_like))]
            SSL_ERROR_WANT_ASYNC => {
                io.trace(format_args!("SSL_connect() -> want async"));
                return Ok(Shook::Waits(On::Recv.into()));
            }
            // LibreSSL and the forks have no such answer, which C's build
            // then does not know (`#ifdef SSL_ERROR_WANT_RETRY_VERIFY`).
            #[cfg(ossl3)]
            SSL_ERROR_WANT_RETRY_VERIFY => {
                // A verify callback the application installed waits for
                // its verdict: the transfer's receiving pauses, and the
                // handshake goes on once the application unpauses it.
                io.trace(format_args!("SSL_connect() -> want retry_verify"));
                io.pause_recv();
                return Ok(Shook::Waits(curl_core::tls::ShakeWait::Application));
            }
            _ => {}
        }
        // SAFETY: the thread's error queue: its earliest entry, taken.
        let errdetail = unsafe { openssl_sys::ERR_get_error() };
        let lib = error_lib(errdetail);
        let reason = error_reason(errdetail);
        let kind = if lib == ffi::ERR_LIB_SSL
            && (reason == ffi::SSL_R_CERTIFICATE_VERIFY_FAILED
                || reason == ffi::SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED)
        {
            // SAFETY: the SSL.
            let verified = unsafe { openssl_sys::SSL_get_verify_result(ssl.as_ptr()) };
            if verified != c_long::from(openssl_sys::X509_V_OK) {
                io.verified(verified);
                // SAFETY: a function of no state, for any number.
                let why = unsafe { openssl_sys::X509_verify_cert_error_string(verified) };
                // SAFETY: the library's static text, or null.
                let why = unsafe { c_text(why) }.unwrap_or_default();
                io.fail(
                    ErrorKind::PeerFailedVerification,
                    format_args!("SSL certificate problem: {}", Text(why)),
                )
            } else {
                io.fail(
                    ErrorKind::PeerFailedVerification,
                    format_args!("SSL certificate verification failed"),
                )
            }
        } else if lib == ffi::ERR_LIB_SSL
            && Some(reason) == ffi::SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED
        {
            let e = ErrText::of(errdetail);
            io.fail(
                ErrorKind::SslClientcert,
                format_args!("TLS cert problem: {e}"),
            )
        } else if lib == ffi::ERR_LIB_SSL && Some(reason) == ffi::SSL_R_ECH_REJECTED {
            #[cfg(boringssl_like)]
            self.trace_ech_retry(ssl, io, reason);
            let e = ErrText::of(errdetail);
            io.fail(ErrorKind::EchRequired, format_args!("ECH: rejected, {e}"))
        } else {
            let e = ErrText::of(errdetail);
            io.fail(
                ErrorKind::SslConnectError,
                format_args!("TLS connect error: {e}"),
            )
        };
        if kind == ErrorKind::SslConnectError && errdetail == 0 {
            // OpenSSL said nothing: say what the socket did, or what
            // OpenSSL's answer was.
            let errno = errno_of(below);
            let host = Text(&self.host);
            let port = self.port;
            if errno != 0 && detail == openssl_sys::SSL_ERROR_SYSCALL {
                let why = ErrorText::of_code(errno);
                io.fail(
                    kind,
                    format_args!(
                        "{PACKAGE} SSL_connect: {} in connection to {host}:{port} ",
                        Text(why.as_bytes())
                    ),
                );
            } else {
                io.fail(
                    kind,
                    format_args!(
                        "{PACKAGE} SSL_connect: {} in connection to {host}:{port} ",
                        text::ssl_error(detail)
                    ),
                );
            }
        }
        Err(kind)
    }

    fn report_handshake(&self, io: &mut TlsCx<'_>) {
        // SAFETY: the session's SSL, alive while it is; called once its
        // handshake is done.
        unsafe { report_handshake(self.ssl(), io) };
    }

    /// The name the peer chose of the ALPN offer, empty if none; the
    /// library refuses a choice not offered.
    fn selected(&self) -> &[u8] {
        let mut proto: *const u8 = ptr::null();
        let mut len: u32 = 0;
        // SAFETY: the SSL; the protocol is its own, alive while it is.
        unsafe { openssl_sys::SSL_get0_alpn_selected(self.ssl().as_ptr(), &mut proto, &mut len) };
        match usize::try_from(len) {
            // SAFETY: `len` bytes at `proto`, the SSL's while `self` is
            // borrowed.
            Ok(n) if n > 0 && !proto.is_null() => unsafe { core::slice::from_raw_parts(proto, n) },
            _ => &[],
        }
    }

    /// What the peer chose of the ALPN offer (`Curl_alpn_set_negotiated`),
    /// kept once accepted: for a handshake put off, it must agree to it
    /// again.
    fn negotiated(&mut self, io: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        let asked = self.deferred.map(|d| d.alpn.name().as_bytes());
        self.agreed = curl_core::tls::alpn_negotiated(io, self.alpn, asked, self.selected())?;
        Ok(())
    }
}

/// `Curl_ossl_report_handshake`: the version, cipher, group and the
/// peer's signature type.
///
/// # Safety
/// `ssl` is a session's SSL, its handshake done, alive for the call.
unsafe fn report_handshake(ssl: NonNull<SSL>, io: &mut TlsCx<'_>) {
    let s = ssl.as_ptr();
    // SAFETY: as the caller says; the texts are the library's, static or
    // alive while the SSL is, which outlives this function.
    let nid = unsafe { peer_signature_nid(ssl) };
    // SAFETY: as above.
    let version = unsafe { openssl_sys::SSL_get_version(s) };
    // SAFETY: as above.
    let version = unsafe { c_text(version) };
    // SAFETY: as above.
    let cipher = unsafe { openssl_sys::SSL_get_current_cipher(s) };
    // SAFETY: as above; a null cipher has a null name.
    let cipher = unsafe { openssl_sys::SSL_CIPHER_get_name(cipher) };
    // SAFETY: as above.
    let cipher = unsafe { c_text(cipher) };
    // SAFETY: as above.
    let group = unsafe { group_name(ssl) };
    // SAFETY: a function of no state, for any number.
    let signature = unsafe { openssl_sys::OBJ_nid2sn(nid) };
    // SAFETY: the library's static text, or null.
    let signature = unsafe { c_text(signature) };
    io.info(format_args!(
        "SSL connection using {} / {} / {} / {}",
        Text(version.unwrap_or(b"(null)")),
        Text(cipher.unwrap_or(b"(null)")),
        Text(group.unwrap_or(b"[blank]")),
        Text(signature.unwrap_or(b"(null)"))
    ));
}

impl Session {
    /// Over the forks, no handshake is put off for early data, which C's
    /// build of them sends none of (`HAVE_OPENSSL_EARLYDATA` unset): a
    /// session allows none (`ffi::SSL_SESSION_get_max_early_data`).
    #[cfg(boringssl_like)]
    fn write_early(&mut self, _: &mut TlsIo<'_>, _: &[u8], _: usize) -> Result<Shook, ErrorKind> {
        unreachable!("a handshake is put off for early data only where a session allows it")
    }

    /// Write `early` as early data, from `sent` on
    /// (`ossl_send_earlydata`): done, or waiting with what went kept.
    #[cfg(not(boringssl_like))]
    fn write_early(
        &mut self,
        io: &mut TlsIo<'_>,
        early: &[u8],
        mut sent: usize,
    ) -> Result<Shook, ErrorKind> {
        while sent < early.len() {
            let mut written = 0usize;
            let rest = &early[sent..];
            let (from, len) = (rest.as_ptr(), rest.len());
            // SAFETY: the SSL, `len` bytes at `from`, the caller's, and
            // the count the library writes.
            let (rc, below) = self.call(io, |ssl| unsafe {
                openssl_sys::SSL_write_early_data(ssl, from.cast(), len, &mut written)
            });
            io.trace(format_args!(
                "SSL_write_early_data(len={len}) -> {rc}, {written}"
            ));
            if rc <= 0 {
                self.early = Early::Sending(sent);
                // SAFETY: the SSL and what its call returned.
                let err = unsafe { openssl_sys::SSL_get_error(self.ssl().as_ptr(), rc) };
                let errno = errno_of(below);
                return match err {
                    openssl_sys::SSL_ERROR_WANT_READ => Ok(Shook::Waits(On::Recv.into())),
                    openssl_sys::SSL_ERROR_WANT_WRITE => Ok(Shook::Waits(On::Send.into())),
                    openssl_sys::SSL_ERROR_SYSCALL if below == Below::Again => {
                        Ok(Shook::Waits(On::Send.into()))
                    }
                    openssl_sys::SSL_ERROR_SYSCALL => {
                        // SAFETY: the thread's error queue, its earliest
                        // taken.
                        let e = unsafe { openssl_sys::ERR_get_error() };
                        Err(if e != 0 {
                            let e = ErrText::of(e);
                            io.fail(
                                ErrorKind::SendError,
                                format_args!(
                                    "{PACKAGE} SSL_write:early_data: {}, errno {errno}",
                                    e.versioned()
                                ),
                            )
                        } else if errno != 0 {
                            let why = ErrorText::of_code(errno);
                            io.fail(
                                ErrorKind::SendError,
                                format_args!(
                                    "{PACKAGE} SSL_write:early_data: {}, errno {errno}",
                                    Text(why.as_bytes())
                                ),
                            )
                        } else {
                            io.fail(
                                ErrorKind::SendError,
                                format_args!(
                                    "{PACKAGE} SSL_write:early_data: {}, errno {errno}",
                                    text::ssl_error(err)
                                ),
                            )
                        })
                    }
                    openssl_sys::SSL_ERROR_SSL => {
                        let e = ErrText::last();
                        Err(io.fail(
                            ErrorKind::SendError,
                            format_args!("SSL_write_early_data() error: {e}"),
                        ))
                    }
                    _ => Err(io.fail(
                        ErrorKind::SendError,
                        format_args!(
                            "{PACKAGE} SSL_write_early_data: {}, errno {errno}",
                            text::ssl_error(err)
                        ),
                    )),
                };
            }
            sent += written;
        }
        io.info(format_args!(
            "SSL sending {} bytes of early data",
            early.len()
        ));
        self.early = Early::Sent;
        Ok(Shook::Done)
    }

    /// Resume `ticket` on `ssl`, if the library takes it and, for a peer
    /// to verify, its connection was verified (`ossl_apply_session`).
    fn resume(&mut self, ssl: NonNull<SSL>, ticket: &TlsTicket, io: &mut TlsCx<'_>) {
        // One without the library's form has nothing to resume with, and
        // nothing is said (`ossl_init_session_and_alpns`).
        let Some(data) = ticket.ticket() else {
            return;
        };
        let mut der = data.as_ptr();
        let len = c_long::try_from(data.len()).unwrap_or(c_long::MAX);
        // SAFETY: `len` bytes at `der`, the ticket's; the session made is
        // this function's, freed below.
        let session = unsafe { openssl_sys::d2i_SSL_SESSION(ptr::null_mut(), &mut der, len) };
        if session.is_null() {
            io.info(format_args!(
                "SSL session not accepted by OpenSSL, continuing without"
            ));
            return;
        }
        let s = ssl.as_ptr();
        // SAFETY: the SSL and the session, which it takes a reference to.
        if unsafe { openssl_sys::SSL_set_session(s, session) } == 0 {
            // SAFETY: the thread's error queue, its earliest taken.
            let e = ErrText::of(unsafe { openssl_sys::ERR_get_error() });
            io.info(format_args!(
                "SSL: SSL_set_session not accepted, continuing without: {e}"
            ));
        } else {
            // SAFETY: the SSL, its session just set.
            let verified = unsafe { openssl_sys::SSL_get_verify_result(s) };
            // Unless SecTrust verified the peer it came from.
            if self.identity.verify_peer
                && verified != c_long::from(openssl_sys::X509_V_OK)
                && !(x509::sectrust(&self.identity) && ticket.sectrust())
            {
                // Made unverified: it cannot serve a peer to verify.
                // SAFETY: the SSL; no session, its reference let go.
                unsafe { openssl_sys::SSL_set_session(s, ptr::null_mut()) };
                io.info(format_args!("SSL session not peer verified, not reusing"));
            } else {
                let alpn = ticket.alpn_name().unwrap_or(b"-");
                io.info_with(&[b"SSL reusing session with ALPN '", alpn, b"'"]);
                self.flags.offered_until = ticket.peer_until();
                self.offered = Some(x509::Offered {
                    from_sectrust: ticket.sectrust(),
                });
                io.info(format_args!("SSL verify result: {verified:x}"));
                // SAFETY: the session, alive until freed below.
                let allows = unsafe { ffi::SSL_SESSION_get_max_early_data(session) };
                // SAFETY: the SSL.
                let version = unsafe { openssl_sys::SSL_version(s) };
                if ticket.alpn_name().is_some()
                    && self.early_data
                    && allows > 0
                    && version == openssl_sys::TLS1_3_VERSION
                {
                    // QUIC's early data is the QUIC library's to send.
                    if self.quic {
                        self.quic_early = true;
                    } else {
                        let most = NonZeroUsize::new(ticket.earlydata_max);
                        self.deferred = Deferred::decide(io, self.alpn, ticket, most);
                    }
                }
            }
        }
        // SAFETY: the session made above, the SSL holding its own
        // reference if it took it.
        unsafe { openssl_sys::SSL_SESSION_free(session) };
    }
}

/// The session the library made, as the cache keeps it
/// (`Curl_ossl_add_session`): its DER, the version of its connection, the
/// protocol ALPN chose there if the connection has recorded it
/// (`alpn_known`), the early data it allows, and until when it is good, by
/// the library's timeout from now.
///
/// # Safety
/// `ssl` and `session` are the library's, alive for the call: a callback's.
pub(crate) unsafe fn ticket_of(
    ssl: *mut SSL,
    session: *mut SSL_SESSION,
    alpn_known: bool,
    io: &mut TlsCx<'_>,
) -> Result<TlsTicket, OutOfMemory> {
    // SAFETY: as the caller says; no pointer, so only the length.
    let len = unsafe { openssl_sys::i2d_SSL_SESSION(session, ptr::null_mut()) };
    let len = usize::try_from(len)
        .ok()
        .filter(|&n| n > 0)
        .ok_or(OutOfMemory)?;
    let mut der: Vec<u8> = Vec::new();
    der.try_reserve_exact(len)?;
    let mut at = der.as_mut_ptr();
    // SAFETY: room for the `len` bytes the call said it writes, at `at`.
    let wrote = unsafe { openssl_sys::i2d_SSL_SESSION(session, &mut at) };
    let wrote = usize::try_from(wrote).ok().filter(|&n| n > 0 && n <= len);
    let wrote = wrote.ok_or(OutOfMemory)?;
    // SAFETY: the call wrote `wrote` bytes from the start, within the room.
    unsafe { der.set_len(wrote) };
    // SAFETY: as the caller says.
    let version = unsafe { openssl_sys::SSL_version(ssl) };
    // SAFETY: as the caller says.
    let early = unsafe { ffi::SSL_SESSION_get_max_early_data(session) };
    // SAFETY: as the caller says.
    let timeout = unsafe { openssl_sys::SSL_SESSION_get_timeout(session) };
    let mut proto: *const u8 = ptr::null();
    let mut proto_len: u32 = 0;
    // SAFETY: as the caller says; the protocol is the SSL's.
    unsafe { openssl_sys::SSL_get0_alpn_selected(ssl, &mut proto, &mut proto_len) };
    let alpn = match usize::try_from(proto_len) {
        Ok(n) if alpn_known && n > 0 && !proto.is_null() => {
            // SAFETY: `n` bytes at `proto`, the SSL's for the callback.
            let name = unsafe { core::slice::from_raw_parts(proto, n) };
            Chosen::named(name)
        }
        _ => None,
    };
    #[allow(
        clippy::useless_conversion,
        reason = "a `long` is 32 bits on some targets"
    )]
    let timeout = u64::try_from(i64::from(timeout)).unwrap_or(0);
    Ok(TlsTicket::new(
        der,
        u16::try_from(version).unwrap_or(0),
        alpn,
        usize::try_from(early).unwrap_or(usize::MAX),
        Expiry::after(io.unix_time(), Duration::from_secs(timeout)),
    ))
}

/// Keep the session of the finished handshake of `ssl` again, now that
/// SecTrust has verified its peer. Before TLS 1.3 the library gave it
/// out during the handshake, before ALPN's choice was recorded; kept
/// again, it takes that one's place, which is held until the check that
/// follows is made. TLS 1.3's come after the check.
pub(crate) fn keep_verified_session(ssl: NonNull<SSL>, io: &mut TlsCx<'_>) {
    let ssl = ssl.as_ptr();
    // SAFETY: the session's SSL, its handshake done.
    if unsafe { openssl_sys::SSL_version(ssl) } >= openssl_sys::TLS1_3_VERSION
        || !io.caches_sessions()
    {
        return;
    }
    // SAFETY: as above; its session, if any, alive while it is.
    let session = unsafe { openssl_sys::SSL_get_session(ssl) };
    if session.is_null() {
        return;
    }
    // SAFETY: the SSL and its session, alive for the call.
    let ticket = unsafe { ticket_of(ssl, session, true, io) };
    // Out of memory, the session is not kept, as C goes on without it.
    if let Ok(ticket) = ticket {
        // A handshake that resumed is not kept again here.
        let peer_until = NonNull::new(ssl).map(|ssl| x509::peer_until(ssl, PeerUntil::UNSEEN));
        io.keep_session(ticket, peer_until.unwrap_or_default());
    }
}

/// `SSL_ERROR_WANT_ASYNC`.
#[cfg(not(boringssl_like))]
const SSL_ERROR_WANT_ASYNC: c_int = 9;
/// `SSL_ERROR_WANT_RETRY_VERIFY`, OpenSSL 3.0's.
#[cfg(ossl3)]
const SSL_ERROR_WANT_RETRY_VERIFY: c_int = 12;

/// The text of a C string the library returns, or none.
///
/// # Safety
/// `p` is null or a C string alive while the result is used.
unsafe fn c_text<'a>(p: *const core::ffi::c_char) -> Option<&'a [u8]> {
    // SAFETY: as the caller says.
    (!p.is_null()).then(|| unsafe { core::ffi::CStr::from_ptr(p) }.to_bytes())
}

/// The group the handshake agreed on, by name.
///
/// # Safety
/// `ssl`'s handshake is done; the name lives while it does.
#[cfg(ossl320)]
unsafe fn group_name<'a>(ssl: NonNull<SSL>) -> Option<&'a [u8]> {
    // SAFETY: as the caller says.
    let name = unsafe { ffi::SSL_get0_group_name(ssl.as_ptr()) };
    // SAFETY: the SSL's text, or null, alive as the caller says.
    unsafe { c_text(name) }
}

/// The group the handshake agreed on, by name, as C finds it before 3.2.
///
/// # Safety
/// As above.
#[cfg(all(ossl3, not(ossl320)))]
unsafe fn group_name<'a>(ssl: NonNull<SSL>) -> Option<&'a [u8]> {
    let command = ffi::SSL_CTRL_GET_NEGOTIATED_GROUP;
    // SAFETY: as the caller says (`SSL_get_negotiated_group`).
    let group = unsafe { openssl_sys::SSL_ctrl(ssl.as_ptr(), command, 0, ptr::null_mut()) };
    // SAFETY: a function of no state, for any number.
    let name = unsafe { openssl_sys::OBJ_nid2sn((group & 0xffff) as c_int) };
    // SAFETY: the library's static text, or null.
    unsafe { c_text(name) }
}

/// The forks', by their own names; none where the handshake agreed on
/// none.
///
/// # Safety
/// As above.
#[cfg(boringssl_like)]
unsafe fn group_name<'a>(ssl: NonNull<SSL>) -> Option<&'a [u8]> {
    // SAFETY: as the caller says.
    let group = unsafe { ffi::SSL_get_group_id(ssl.as_ptr()) };
    // SAFETY: a function of no state, for any number.
    let name = unsafe { ffi::SSL_get_group_name(group) };
    // SAFETY: the library's static text, or null.
    unsafe { c_text(name) }
}

/// LibreSSL's: none looked for, as C's build over it looks for none
/// (`Curl_ossl_report_handshake`), and said `[blank]`.
///
/// # Safety
/// None needed: nothing is asked of `ssl`.
#[cfg(libressl)]
unsafe fn group_name<'a>(_ssl: NonNull<SSL>) -> Option<&'a [u8]> {
    None
}

/// The peer's signature type, as an object id: OpenSSL 3's and AWS-LC's,
/// or, from LibreSSL and BoringSSL, as C's builds over them have it, none
/// (`NID_undef`, which reads `UNDEF`).
///
/// # Safety
/// `ssl`'s handshake is done.
unsafe fn peer_signature_nid(ssl: NonNull<SSL>) -> c_int {
    #[cfg(ossl3)]
    {
        let mut nid: c_int = 0;
        // SAFETY: as the caller says; it writes the id if it knows one.
        unsafe { ffi::SSL_get_peer_signature_type_nid(ssl.as_ptr(), &mut nid) };
        nid
    }
    #[cfg(awslc)]
    {
        let mut nid: c_int = 0;
        // SAFETY: as the caller says; it writes the id if it knows one.
        unsafe { ffi::SSL_get_peer_signature_type_nid(ssl.as_ptr(), &mut nid) };
        // SAFETY: as the caller says.
        let algorithm = unsafe { ffi::SSL_get_peer_signature_algorithm(ssl.as_ptr()) };
        // SAFETY: a function of no state, for any number.
        let pss = unsafe { ffi::SSL_is_signature_algorithm_rsa_pss(algorithm) } != 0;
        // AWS-LC says the type of the key, OpenSSL the signature's.
        if algorithm != 0 && pss {
            openssl_sys::NID_rsassaPss
        } else {
            nid
        }
    }
    #[cfg(any(libressl, boringssl))]
    {
        let _ = ssl;
        openssl_sys::NID_undef
    }
}

/// Give `ssl` the BIO it reads and writes through, which it frees with
/// itself (`ossl_connect_step1`): from OpenSSL a reference for each end
/// (`HAVE_SSL_SET0_WBIO`), the second taken here; from LibreSSL, which has
/// no `SSL_set0_wbio`, both ends at once on the one reference.
pub(crate) fn set_bio(ssl: NonNull<SSL>, bio: NonNull<openssl_sys::BIO>) {
    #[cfg(not(libressl))]
    {
        // SAFETY: a BIO just made.
        unsafe { ffi::BIO_up_ref(bio.as_ptr()) };
        // SAFETY: the SSL, and a reference to the BIO it now owns.
        unsafe { ffi::SSL_set0_rbio(ssl.as_ptr(), bio.as_ptr()) };
        // SAFETY: as above, the other reference.
        unsafe { ffi::SSL_set0_wbio(ssl.as_ptr(), bio.as_ptr()) };
    }
    #[cfg(libressl)]
    {
        // SAFETY: the SSL, and the reference to the BIO it now owns, for
        // both its ends (`rbio == wbio` takes one reference).
        unsafe { ffi::SSL_set_bio(ssl.as_ptr(), bio.as_ptr(), bio.as_ptr()) };
    }
}

impl Session {
    /// The handshake as far as it goes (`ossl_connect`), one put off for
    /// early data waiting for `early`, which it then writes first.
    fn connect(&mut self, io: &mut TlsIo<'_>, early: Option<&[u8]>) -> Result<Shaken, ErrorKind> {
        if self.step == Step::Init {
            io.trace(format_args!("ossl_connect, step1"));
            self.step1(io)?;
            self.step = Step::Handshake;
        }
        if self.step == Step::Handshake {
            io.trace(format_args!("ossl_connect, step2"));
            if let Some(deferred) = self.deferred {
                match (self.early, early) {
                    // Put off, it waits for its early data.
                    (Early::None, None) => return Ok(Shaken::Deferred(deferred)),
                    (Early::None, Some(_)) => self.early = Early::Sending(0),
                    _ => {}
                }
            }
            if let Early::Sending(sent) = self.early
                && let Shook::Waits(on) = self.write_early(io, early.unwrap_or_default(), sent)?
            {
                return Ok(Shaken::Waiting(on));
            }
            match self.step2(io)? {
                Shook::Waits(on) => return Ok(Shaken::Waiting(on)),
                Shook::Done => self.step = Step::Check,
            }
        }
        io.trace(format_args!("ossl_connect, step3"));
        let checked = x509::check_peer(
            self.ssl(),
            &self.identity,
            &self.host,
            self.kind,
            self.offered,
            io,
        );
        let checked = match checked {
            Ok(checked) => checked,
            Err(kind) => {
                // The sessions kept for the peer go with it.
                io.forget_sessions();
                return Err(kind);
            }
        };
        // None is sent over the forks (`write_early`).
        #[cfg(not(boringssl_like))]
        if self.early == Early::Sent {
            // SAFETY: the SSL, its handshake done.
            let status = unsafe { ffi::SSL_get_early_data_status(self.ssl().as_ptr()) };
            self.early = Early::Over {
                accepted: status == ffi::SSL_EARLY_DATA_ACCEPTED,
            };
        }
        self.step = Step::Done(checked.clone());
        io.trace(format_args!("ossl_connect, done"));
        Ok(Shaken::Done(checked))
    }

    /// A connect done, or put off, says where the secrets are logged
    /// (`ssl_cf_connect`).
    fn say_keylog(&self, io: &mut TlsIo<'_>, done: &Result<Shaken, ErrorKind>) {
        if matches!(done, Ok(Shaken::Done(_) | Shaken::Deferred(_)))
            && let Some(log) = &self.keylog
        {
            log.with_name(|name| {
                io.info(format_args!(
                    "SSLKEYLOGFILE set, all TLS secrets are logged to '{}'",
                    Text(name)
                ));
                #[cfg(libressl)]
                io.info(format_args!(
                    "Note LibreSSL only supports SSLKEYLOGFILE for TLS <= 1.2"
                ));
            });
        }
    }
}

impl TlsSession for Session {
    fn handshake(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
        if let Step::Done(checked) = &self.step {
            return Ok(Shaken::Done(checked.clone()));
        }
        let done = self.connect(io, None);
        self.say_keylog(io, &done);
        done
    }

    fn recv(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> Result<Recv, RecvFailed> {
        // SAFETY: the thread's error queue.
        unsafe { openssl_sys::ERR_clear_error() };
        self.waits = TlsWait::Nothing;
        let size = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
        let room = buf.as_mut_ptr();
        // SAFETY: the SSL, and `size` bytes of room at `room`, the
        // caller's buffer, not otherwise used during the call.
        let (nread, below) = self.call(io, |ssl| unsafe {
            openssl_sys::SSL_read(ssl, room.cast(), size)
        });
        let got = self.read_result(io, nread, below);
        if matches!(got, Ok(Recv::Eof | Recv::WouldBlock)) {
            // Nothing given out: what the library held is read.
            self.flags.input_pending = false;
        }
        let (code, n) = match &got {
            Ok(Recv::Data(n)) => (0, n.get()),
            Ok(Recv::Eof) => (0, 0),
            Ok(Recv::WouldBlock) => (bio::AGAIN, 0),
            Err(_) => (ErrorKind::RecvError.number(), 0),
        };
        io.trace(format_args!(
            "ossl_recv(len={}) -> {code}, {n} (in_pending={})",
            buf.len(),
            u8::from(self.flags.input_pending)
        ));
        got
    }

    fn send<'b>(&mut self, io: &mut TlsIo<'_>, bytes: &'b [u8]) -> Result<TlsSent<'b>, SendFailed> {
        // SAFETY: the thread's error queue.
        unsafe { openssl_sys::ERR_clear_error() };
        self.waits = TlsWait::Nothing;
        let given = &bytes[..bytes.len().min(c_int::MAX as usize)];
        let Some(mine) = to_write(self.blocked_write, given) else {
            io.fail(
                ErrorKind::BadFunctionArgument,
                format_args!("re-send data shorter than previously"),
            );
            return Err(SendFailed::Refused(said(0)));
        };
        self.blocked_write = 0;
        let len = c_int::try_from(mine.len()).expect("at most c_int::MAX");
        let from = mine.as_ptr();
        // SAFETY: the SSL, and `len` bytes at `from`, the caller's.
        let (n, below) = self.call(io, |ssl| unsafe {
            openssl_sys::SSL_write(ssl, from.cast(), len)
        });
        if n > 0 {
            let count = usize::try_from(n).expect("positive");
            return match TlsSent::of(mine, count) {
                Err(_) => {
                    io.fail(
                        ErrorKind::SendError,
                        format_args!("SSL_write(len={len}) returned {n}"),
                    );
                    Err(SendFailed::Fatal(said(0)))
                }
                sent => sent,
            };
        }
        // SAFETY: the SSL and what its call returned.
        let err = unsafe { openssl_sys::SSL_get_error(self.ssl().as_ptr(), n) };
        let errno = errno_of(below);
        // Any send that fails ends the session, whatever OpenSSL would
        // allow after it: the connection serves no other transfer
        // (`connclose`).
        let failed = SendFailed::Fatal;
        match err {
            openssl_sys::SSL_ERROR_WANT_READ => {
                self.waits = TlsWait::Recv;
                self.blocked_write = mine.len();
                Ok(TlsSent::WouldBlock)
            }
            openssl_sys::SSL_ERROR_WANT_WRITE => {
                self.blocked_write = mine.len();
                Ok(TlsSent::WouldBlock)
            }
            openssl_sys::SSL_ERROR_SYSCALL => {
                if below == Below::Again {
                    self.blocked_write = mine.len();
                    return Ok(TlsSent::WouldBlock);
                }
                // SAFETY: the thread's error queue, its earliest taken.
                let e = unsafe { openssl_sys::ERR_get_error() };
                if e != 0 {
                    let e = ErrText::of(e);
                    io.fail(
                        ErrorKind::SendError,
                        format_args!("{PACKAGE} SSL_write: {}, errno {errno}", e.versioned()),
                    );
                } else if errno != 0 {
                    let why = ErrorText::of_code(errno);
                    io.fail(
                        ErrorKind::SendError,
                        format_args!(
                            "{PACKAGE} SSL_write: {}, errno {errno}",
                            Text(why.as_bytes())
                        ),
                    );
                } else {
                    io.fail(
                        ErrorKind::SendError,
                        format_args!(
                            "{PACKAGE} SSL_write: {}, errno {errno}",
                            text::ssl_error(err)
                        ),
                    );
                }
                Err(failed(said(errno)))
            }
            openssl_sys::SSL_ERROR_SSL => {
                let e = ErrText::last();
                io.fail(ErrorKind::SendError, format_args!("SSL_write() error: {e}"));
                Err(failed(said(errno)))
            }
            _ => {
                io.fail(
                    ErrorKind::SendError,
                    format_args!(
                        "{PACKAGE} SSL_write: {}, errno {errno}",
                        text::ssl_error(err)
                    ),
                );
                Err(failed(said(errno)))
            }
        }
    }

    /// The goodbye (`ossl_shutdown`): only for a handshake that was
    /// done, once; the bytes it holds are given up as it waits or ends.
    fn shutdown(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Result<Farewell, ErrorKind> {
        if !self.step.done() || self.shut {
            return Ok(Farewell::Done);
        }
        self.waits = TlsWait::Nothing;
        let came = self.goodbye(io, goodbye);
        self.shut = came == Farewell::Done;
        if came != Farewell::Reading {
            self.flags.input_pending = false;
        }
        Ok(came)
    }

    fn holds(&self) -> usize {
        self.blocked_write
    }

    fn waits(&self) -> TlsWait {
        self.waits
    }

    fn pending(&self) -> bool {
        self.flags.input_pending
    }

    /// The library reads records ahead, and what it has read may be a
    /// ticket, which is nothing to read: where it holds more than text, a
    /// look at the next byte makes it work through it.
    fn unread(&mut self, io: &mut TlsIo<'_>) -> bool {
        if !self.flags.input_pending {
            return false;
        }
        let ssl = self.ssl().as_ptr();
        // SAFETY: the SSL.
        if unsafe { openssl_sys::SSL_pending(ssl) } > 0 {
            return true;
        }
        // SAFETY: the SSL.
        if !unsafe { ffi::SSL_has_pending(ssl) } {
            return false;
        }
        // SAFETY: the thread's error queue.
        unsafe { openssl_sys::ERR_clear_error() };
        let mut next = [0u8; 1];
        let room = next.as_mut_ptr();
        // SAFETY: the SSL, and a byte of room at `room`, not otherwise used
        // during the call.
        let (n, _) = self.call(io, |ssl| unsafe {
            openssl_sys::SSL_peek(ssl, room.cast(), 1)
        });
        // SAFETY: the SSL and what its call returned.
        let why = unsafe { openssl_sys::SSL_get_error(ssl, n) };
        // Anything but a wait for more to come: text, the peer's goodbye,
        // or a failure the next read would meet.
        why != openssl_sys::SSL_ERROR_WANT_READ
    }

    /// What the peer chose, which is none before the handshake chose it,
    /// but for one put off: what the session resumed chose.
    fn chosen(&self) -> Option<Chosen> {
        self.objs.ssl.as_ref()?;
        match self.deferred {
            Some(d) if !self.step.done() => Some(d.alpn),
            _ => self.agreed,
        }
    }

    fn handshake_early(&mut self, io: &mut TlsIo<'_>, early: &[u8]) -> Result<Shaken, ErrorKind> {
        assert!(self.deferred.is_some(), "a handshake put off");
        if let Step::Done(checked) = &self.step {
            return Ok(Shaken::Done(checked.clone()));
        }
        let done = self.connect(io, Some(early));
        self.say_keylog(io, &done);
        done
    }

    fn early_accepted(&self) -> bool {
        self.early == (Early::Over { accepted: true })
    }

    /// The `SSL_CTX`, and the `SSL` once made, as C hands them out.
    fn native(&self) -> Option<TlsNative<'_>> {
        Some(self.objs.ctx.as_ref()?.native(self.objs.ssl.as_ref()))
    }

    /// The binding of the peer's certificate, none before the session is
    /// made.
    fn channel_binding(
        &self,
        notes: &mut dyn curl_core::tls::BindingNotes,
    ) -> Result<Option<Vec<u8>>, ErrorKind> {
        match self.objs.ssl.as_ref() {
            Some(ssl) => crate::x509::channel_binding(ssl.ptr(), notes),
            None => Ok(None),
        }
    }
}

/// One QUIC connection's OpenSSL: a session whose records the QUIC
/// library carries, driving its handshake through the SSL the session
/// hands it (`cf-ngtcp2`'s `curl_tls_ctx`).
struct QuicSession(Session);

impl QuicTls for QuicSession {
    fn native(&self) -> TlsNative<'_> {
        self.0.native().expect("made as the session is")
    }

    fn lend(&mut self) -> curl_core::tls::LentQuicTls<'_> {
        let native = self.0.native().expect("made as the session is");
        // SAFETY: an `SSL_CTX` and its `SSL`, as `native` says, which this
        // session made for its one QUIC connection and owns in `objs`:
        // no other connection or handle shares them, and they live while
        // the session does, borrowed for the loan.
        unsafe { curl_core::tls::LentQuicTls::new(native) }
    }

    fn early_data(&self) -> Option<&TlsTicket> {
        self.0.resumed.as_ref().filter(|_| self.0.quic_early)
    }

    /// Where early data goes, only the ticket's protocol is offered, the
    /// offer made with the session replaced (`Curl_alpn_restrict_to` after
    /// `sess_reuse_cb`, before `SSL_set_alpn_protos`).
    fn early_data_decided(&mut self, cx: &mut TlsCx<'_>, early: bool) -> Result<(), ErrorKind> {
        if !early {
            return Ok(());
        }
        let wire = self
            .early_data()
            .and_then(TlsTicket::chosen)
            .expect("early data goes under a ticket made for h3")
            .wire();
        // SAFETY: the session's SSL, and the list, which the library
        // copies.
        if unsafe { ffi::SSL_set_alpn_protos(self.0.ssl().as_ptr(), wire) } != 0 {
            return Err(cx.fail(
                ErrorKind::SslConnectError,
                format_args!("Error setting ALPN"),
            ));
        }
        Ok(())
    }

    fn before_recv(&mut self, cx: &mut TlsCx<'_>) -> Result<(), ErrorKind> {
        let s = &mut self.0;
        let ctx = s.objs.ctx.as_ref().expect("made as the session is");
        s.trust.ensure(ctx, &s.identity, cx)
    }

    fn drive(
        &mut self,
        cx: &mut TlsCx<'_>,
        params: &mut dyn FnMut() -> Option<Vec<u8>>,
        call: &mut dyn FnMut(&mut dyn DriveCall),
    ) {
        let s = &mut self.0;
        let ssl = s.ssl();
        let ctx = s.objs.ctx.as_ref().expect("made as the session is");
        let identity = &s.identity;
        let trust = &mut s.trust;
        let mut setup = |cx: &mut TlsCx<'_>| trust.ensure(ctx, identity, cx);
        let mut slot = Slot {
            io: bio::Reach::Quic(cx),
            flags: &mut s.flags,
            below: Below::Ok,
            store: &mut setup,
            #[cfg(not(libressl))]
            keylog: s.keylog.as_deref(),
            quic_params: Some(params),
        };
        let mut check = Check {
            ssl,
            // Given up to quiche, whose filter reports no handshake.
            report: matches!(s.objs.ssl, Some(Held::Own(_))),
            identity,
            host: &s.host,
            kind: s.kind,
            offered: s.offered,
            slot: None,
        };
        bio::call_lent(ssl, &mut slot, |lent| {
            check.slot = Some(lent);
            call(&mut check)
        });
    }

    fn quiche(&mut self) -> Option<&mut dyn QuicheTls> {
        Some(self)
    }
}

impl QuicheTls for QuicSession {
    /// The SSL, never freed here from now on: quiche frees it, its BIO
    /// with it, as its connection drops, before this session and the
    /// BIO's method (`quiche_conn_new_with_tls`).
    fn give_up_session(&mut self) -> NonNull<core::ffi::c_void> {
        let held = self.0.objs.ssl.take().expect("made as the session is");
        let Held::Own(ssl) = held else {
            panic!("a session's SSL is given up once");
        };
        let ssl = std::mem::ManuallyDrop::new(ssl).0;
        self.0.objs.ssl = Some(Held::Given(Given(ssl)));
        ssl.cast()
    }

    /// The chain's check the library made as it shook hands, as quiche's
    /// filter reads it once quiche says TLS failed (`cf_quiche_recv_pkts`).
    fn unverified(&mut self, cx: &mut TlsCx<'_>) -> Option<ErrorKind> {
        // SAFETY: the session's SSL, alive while the QUIC library's
        // connection is.
        let verified = unsafe { openssl_sys::SSL_get_verify_result(self.0.ssl().as_ptr()) };
        if verified == c_long::from(openssl_sys::X509_V_OK) {
            return None;
        }
        // SAFETY: a function of no state, for any number.
        let why = unsafe { openssl_sys::X509_verify_cert_error_string(verified) };
        // SAFETY: the library's static text, or null.
        let why = unsafe { c_text(why) }.unwrap_or_default();
        Some(cx.fail(
            ErrorKind::PeerFailedVerification,
            format_args!("SSL certificate problem: {}", Text(why)),
        ))
    }
}

/// What a QUIC library's callbacks reach during a call: the transfer, and
/// the session's check once its handshake is done, both through the slot
/// of the call under way.
struct Check<'s> {
    ssl: NonNull<SSL>,
    /// Whether the handshake is reported as the peer is checked: not once
    /// the SSL is given up to quiche.
    report: bool,
    identity: &'s TlsIdentity,
    host: &'s [u8],
    kind: TlsPeerKind,
    offered: Option<x509::Offered>,
    /// The slot of the call, reached by the callbacks of each packet
    /// without what the SSL keeps being asked for.
    slot: Option<bio::LentSlot>,
}

impl DriveCall for Check<'_> {
    /// The handshake reported, unless the SSL is quiche's
    /// (`cf_quiche_connect`), then the peer checked as a stream session's
    /// is, the peer's sessions forgotten if it fails
    /// (`cb_ngtcp2_handshake_completed`).
    fn handshake_done(&mut self) -> Result<Checked, ErrorKind> {
        let Check {
            ssl,
            report,
            identity,
            host,
            kind,
            offered,
            slot: _,
        } = *self;
        // SAFETY: the session's SSL, alive while the check is.
        let finished = unsafe { ffi::SSL_is_init_finished(ssl.as_ptr()) };
        assert_eq!(
            finished, 1,
            "the QUIC library says a handshake is done once it is"
        );
        let check = |cx: &mut TlsCx<'_>| {
            if report {
                // SAFETY: the session's SSL, its handshake done.
                unsafe { report_handshake(ssl, cx) };
            }
            match x509::check_peer(ssl, identity, host, kind, offered, cx) {
                Ok(checked) => Ok(checked),
                Err(kind) => {
                    cx.forget_sessions();
                    Err(kind)
                }
            }
        };
        // SAFETY: a `Check` lives only inside `drive`'s call, whose slot
        // is kept with the SSL while it runs, on this thread.
        unsafe { bio::with_cx(ssl, check) }
    }

    /// None is sent over the forks.
    fn early_data_accepted(&mut self) -> bool {
        #[cfg(boringssl_like)]
        return false;
        #[cfg(not(boringssl_like))]
        // SAFETY: the session's SSL, alive while the check is, its
        // handshake done.
        unsafe {
            ffi::SSL_get_early_data_status(self.ssl.as_ptr()) == ffi::SSL_EARLY_DATA_ACCEPTED
        }
    }

    fn with_cx(&mut self, f: &mut dyn FnMut(&mut TlsCx<'_>)) {
        let slot = self.slot.expect("lent as the call starts");
        // SAFETY: as above: inside `drive`'s call, which lent the slot,
        // not inside one of this crate's callbacks, which the QUIC
        // library's never are.
        unsafe { slot.with_cx(f) }
    }
}

/// Trace a goodbye ended by an error after which OpenSSL forbids any more
/// I/O (`ossl_shutdown`): `what` it was, OpenSSL's word for `err`, the
/// earliest error queued, and the system's error below.
fn fatal(io: &mut TlsIo<'_>, what: &str, err: c_int, below: Below) {
    // SAFETY: the thread's error queue, its earliest taken.
    let e = unsafe { openssl_sys::ERR_get_error() };
    let errno = errno_of(below);
    let name = text::ssl_error(err);
    if e != 0 {
        let e = ErrText::of(e);
        io.trace(format_args!(
            "SSL shutdown, {what}: {name} ({}), errno {errno}",
            e.versioned()
        ));
    } else {
        io.trace(format_args!(
            "SSL shutdown, {what}: {name} (no OpenSSL error), errno {errno}"
        ));
    }
}

impl Session {
    /// One try at the goodbye (`ossl_shutdown`): the peer's close_notify
    /// read first if it came, which ends one that sends none, and nothing
    /// sent to a peer that closed after it; then ours, unless `goodbye`
    /// sends none, then the peer's waited for.
    fn goodbye(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Farewell {
        let ssl = self.ssl().as_ptr();
        let mut buf = [0u8; 1024];
        let mut read = |s: &mut Session, io: &mut TlsIo<'_>| s.read_into(io, &mut buf);
        // SAFETY: the SSL.
        let sent =
            || unsafe { openssl_sys::SSL_get_shutdown(ssl) } & openssl_sys::SSL_SENT_SHUTDOWN;
        if sent() == 0 {
            // Not started from our side: the peer may have said goodbye.
            // SAFETY: the thread's error queue.
            unsafe { openssl_sys::ERR_clear_error() };
            let (mut nread, mut below) = (-1, Below::Ok);
            for _ in 0..10 {
                (nread, below) = read(self, io);
                io.trace(format_args!("SSL shutdown not sent, read -> {nread}"));
                if nread <= 0 {
                    break;
                }
            }
            // SAFETY: the SSL and what its call returned.
            let err = unsafe { openssl_sys::SSL_get_error(ssl, nread) };
            if matches!(
                err,
                openssl_sys::SSL_ERROR_SSL | openssl_sys::SSL_ERROR_SYSCALL
            ) {
                // OpenSSL forbids any more I/O after these; a peer's
                // close_notify is `SSL_ERROR_ZERO_RETURN`, below.
                fatal(io, "fatal recv before send", err, below);
                return Farewell::Done;
            }
            if matches!((nread, err), (0, openssl_sys::SSL_ERROR_ZERO_RETURN)) {
                if !goodbye.sends() {
                    io.trace(format_args!("SSL shutdown received, not sending"));
                    return Farewell::Done;
                }
                if !io.peer_alive() {
                    // It closed after its close_notify: it wants none of ours.
                    self.flags.peer_closed = true;
                    io.trace(format_args!("peer closed connection"));
                    return Farewell::Done;
                }
            }
        }
        // One the connection below did not take is sent again: C takes it
        // for sent, and waits for an answer to what never went
        // (curl/curl#24660, DIVERGENCE.md).
        if goodbye.sends() && (sent() == 0 || self.notify_held) {
            // SAFETY: the thread's error queue.
            unsafe { openssl_sys::ERR_clear_error() };
            io.trace(format_args!("send SSL close notify"));
            // SAFETY: the session's SSL, its BIO reaching `io`.
            let (rc, below) = self.call(io, |ssl| unsafe { openssl_sys::SSL_shutdown(ssl) });
            self.notify_held = false;
            if rc == 1 {
                io.trace(format_args!("SSL shutdown finished"));
                return Farewell::Done;
            }
            // Nought is a shutdown still under way, which OpenSSL has no
            // error for.
            if rc < 0 {
                // SAFETY: the SSL and what its call returned.
                match unsafe { openssl_sys::SSL_get_error(ssl, rc) } {
                    openssl_sys::SSL_ERROR_WANT_WRITE => {
                        io.trace(format_args!("SSL shutdown still wants to send"));
                        self.notify_held = true;
                        return Farewell::Waits(On::Send);
                    }
                    openssl_sys::SSL_ERROR_WANT_READ => {}
                    // No more I/O on the session after the others.
                    err => {
                        fatal(io, "ignore send error", err, below);
                        return Farewell::Done;
                    }
                }
            }
        }
        // Ours sent: the peer's is read for.
        let (mut nread, mut below) = (-1, Below::Ok);
        for _ in 0..10 {
            // SAFETY: the thread's error queue.
            unsafe { openssl_sys::ERR_clear_error() };
            (nread, below) = read(self, io);
            io.trace(format_args!("SSL shutdown read -> {nread}"));
            if nread <= 0 {
                break;
            }
        }
        // SAFETY: the SSL and what its call returned.
        match unsafe { openssl_sys::SSL_get_error(ssl, nread) } {
            // The peer's came after the read above found nothing, ours
            // not to be sent. C's `SSL_shutdown` here sends it, the reply
            // a passive CCC is documented not to send: DIVERGENCE.md.
            openssl_sys::SSL_ERROR_ZERO_RETURN if !goodbye.sends() => {
                io.trace(format_args!("SSL shutdown received, not sending"));
                Farewell::Done
            }
            openssl_sys::SSL_ERROR_ZERO_RETURN => {
                // SAFETY: the session's SSL, its BIO reaching `io`.
                let (rc, _) = self.call(io, |ssl| unsafe { openssl_sys::SSL_shutdown(ssl) });
                if rc == 1 {
                    io.trace(format_args!("SSL shutdown finished"));
                } else {
                    io.trace(format_args!("SSL shutdown not received, but closed"));
                }
                Farewell::Done
            }
            // Data, ten reads of it.
            openssl_sys::SSL_ERROR_NONE => {
                io.trace(format_args!("SSL shutdown sent, want receive"));
                Farewell::Reading
            }
            openssl_sys::SSL_ERROR_WANT_READ => {
                io.trace(format_args!("SSL shutdown sent, want receive"));
                Farewell::Waits(On::Recv)
            }
            openssl_sys::SSL_ERROR_WANT_WRITE => {
                io.trace(format_args!("SSL shutdown send blocked"));
                Farewell::Waits(On::Send)
            }
            err => {
                // It closed without its close_notify.
                // SAFETY: the thread's error queue, its earliest taken.
                let e = unsafe { openssl_sys::ERR_get_error() };
                let errno = errno_of(below);
                if e != 0 {
                    let e = ErrText::of(e);
                    io.trace(format_args!(
                        "SSL shutdown, ignore recv error: '{}', errno {errno}",
                        e.versioned()
                    ));
                } else {
                    io.trace(format_args!(
                        "SSL shutdown, ignore recv error: '{}', errno {errno}",
                        text::ssl_error(err)
                    ));
                }
                Farewell::Done
            }
        }
    }

    /// `SSL_read` into `buf`, which is dropped: what it returned, and
    /// what came of the read below.
    fn read_into(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> (c_int, Below) {
        let size = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
        let room = buf.as_mut_ptr();
        // SAFETY: the SSL, and `size` bytes of room at `room`, not
        // otherwise used during the call.
        self.call(io, |ssl| unsafe {
            openssl_sys::SSL_read(ssl, room.cast(), size)
        })
    }

    /// What `SSL_read` returning `nread` comes to (`ossl_recv`).
    fn read_result(
        &mut self,
        io: &mut TlsIo<'_>,
        nread: c_int,
        below: Below,
    ) -> Result<Recv, RecvFailed> {
        if let Some(n) = usize::try_from(nread).ok().and_then(NonZeroUsize::new) {
            return Ok(Recv::Data(n));
        }
        // SAFETY: the SSL and what its call returned.
        let err = unsafe { openssl_sys::SSL_get_error(self.ssl().as_ptr(), nread) };
        let errno = errno_of(below);
        let failed = |e| match ends_session(err) {
            true => RecvFailed::Fatal(e),
            false => RecvFailed::Retryable(e),
        };
        match err {
            openssl_sys::SSL_ERROR_NONE => Ok(Recv::Eof),
            openssl_sys::SSL_ERROR_ZERO_RETURN => {
                io.trace(format_args!("TLS close_notify"));
                Ok(Recv::Eof)
            }
            openssl_sys::SSL_ERROR_WANT_READ => {
                self.waits = TlsWait::Recv;
                Ok(Recv::WouldBlock)
            }
            openssl_sys::SSL_ERROR_WANT_WRITE => {
                self.waits = TlsWait::Send;
                Ok(Recv::WouldBlock)
            }
            _ if below == Below::Again => Ok(Recv::WouldBlock),
            _ => {
                // SAFETY: the thread's error queue, its earliest taken.
                let e = unsafe { openssl_sys::ERR_get_error() };
                if err == openssl_sys::SSL_ERROR_SSL
                    && error_lib(e) == ffi::ERR_LIB_SSL
                    && Some(error_reason(e)) == ffi::SSL_R_UNEXPECTED_EOF_WHILE_READING
                {
                    // The peer closed without its close_notify: the
                    // library's words said, the failure in plain ones.
                    let e = ErrText::of(e);
                    io.info(format_args!("{PACKAGE} SSL_read: {}", e.versioned()));
                    io.fail(
                        ErrorKind::RecvError,
                        format_args!("Unexpected TLS EOF (missing close_notify)"),
                    );
                    return Err(failed(said(errno)));
                }
                if nread < 0 || e != 0 {
                    if e != 0 {
                        let e = ErrText::of(e);
                        io.fail(
                            ErrorKind::RecvError,
                            format_args!("{PACKAGE} SSL_read: {}, errno {errno}", e.versioned()),
                        );
                    } else if errno != 0 && err == openssl_sys::SSL_ERROR_SYSCALL {
                        let why = ErrorText::of_code(errno);
                        io.fail(
                            ErrorKind::RecvError,
                            format_args!(
                                "{PACKAGE} SSL_read: {}, errno {errno}",
                                Text(why.as_bytes())
                            ),
                        );
                    } else {
                        io.fail(
                            ErrorKind::RecvError,
                            format_args!(
                                "{PACKAGE} SSL_read: {}, errno {errno}",
                                text::ssl_error(err)
                            ),
                        );
                    }
                    return Err(failed(said(errno)));
                }
                if err == openssl_sys::SSL_ERROR_SYSCALL {
                    match below {
                        // Said below already.
                        Below::Failed(n) => return Err(failed(said(n))),
                        // The store failed at a read after the handshake,
                        // which set it up: said as it failed.
                        Below::Store(_) => return Err(failed(said(0))),
                        Below::Ok | Below::Again => {}
                    }
                    if self.flags.peer_closed {
                        io.fail(
                            ErrorKind::RecvError,
                            format_args!("Connection closed abruptly"),
                        );
                    } else {
                        io.fail(
                            ErrorKind::RecvError,
                            format_args!(
                                "{PACKAGE} SSL_read: Connection closed abruptly, errno {errno}"
                            ),
                        );
                    }
                    return Err(failed(said(errno)));
                }
                Ok(Recv::Eof)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

    use curl_core::options::{ColdGroup as _, TlsOptions};
    use curl_core::tls::Notes;

    use super::*;

    /// Only OpenSSL's answers after which it forbids further I/O are
    /// fatal to a read: one it asks to be made again leaves the session
    /// open (`SSL_get_error(3)`).
    #[test]
    fn only_a_syscall_or_ssl_error_is_fatal() {
        assert!(ends_session(openssl_sys::SSL_ERROR_SYSCALL));
        assert!(ends_session(openssl_sys::SSL_ERROR_SSL));
        assert!(!ends_session(openssl_sys::SSL_ERROR_WANT_X509_LOOKUP));
        assert!(!ends_session(openssl_sys::SSL_ERROR_WANT_CONNECT));
    }

    /// The build says it has SHA-512/256, for Digest to use, where the
    /// library does.
    #[test]
    #[cfg(ossl3)]
    fn has_the_hashes_of_the_library() {
        let there = openssl::hash::MessageDigest::from_name("SHA512-256").is_some();
        assert!(there, "OpenSSL 3 has it");
        assert_eq!(OPENSSL.hashes().sha512_256, there);
    }

    fn identity(change: impl FnOnce(&mut TlsIdentity)) -> TryArc<TlsIdentity> {
        let mut id = TlsIdentity::for_tests(
            true,
            true,
            TlsOptions::NONE,
            CaDefaults::NONE,
            curl_core::tls::TlsOrigin::First,
        );
        change(&mut id);
        TryArc::try_new(id).unwrap()
    }

    const PEER: TlsPeer<'static> = TlsPeer {
        name: b"localhost",
        port: 443,
        kind: TlsPeerKind::Name,
        early_data: false,
        ech_configs: None,
    };

    /// QUIC's session, made at once from the identity: TLS 1.3 the least
    /// it speaks whatever the transfer's floor (`ossl_init_method`), and
    /// a cap below it refused as C refuses it.
    #[test]
    fn a_quic_session_speaks_tls_1_3_at_least() {
        let floor = identity(|i| i.options.min_version = TlsMinVersion::Tls1_0);
        let mut notes = Notes::default();
        let made = TlsCx::testing(&floor, b"localhost", &mut notes, |shared, cx| {
            OPENSSL.quic_session(&floor, &PEER, shared, &|_| Ok(()), cx)
        });
        let session = made.unwrap();
        let ssl = session.native().session().unwrap().cast::<SSL>();
        // SAFETY: the session's SSL, alive while it is; the command
        // (`SSL_get_min_proto_version`) takes no pointer.
        #[cfg(not(boringssl_like))]
        let min = unsafe {
            openssl_sys::SSL_ctrl(
                ssl.as_ptr(),
                SSL_CTRL_GET_MIN_PROTO_VERSION,
                0,
                ptr::null_mut(),
            )
        };
        // SAFETY: as above; the forks' is a function.
        #[cfg(boringssl_like)]
        let min = unsafe { openssl_sys::SSL_get_min_proto_version(ssl.as_ptr()) };
        assert_eq!(min, 0x304);
        assert!(session.early_data().is_none());
        drop(session);

        let capped = identity(|i| i.options.max_version = TlsMaxVersion::Tls1_2);
        let mut notes = Notes::default();
        let made = TlsCx::testing(&capped, b"localhost", &mut notes, |shared, cx| {
            OPENSSL.quic_session(&capped, &PEER, shared, &|_| Ok(()), cx)
        });
        assert_eq!(made.err(), Some(ErrorKind::SslConnectError));
        assert_eq!(
            notes.0,
            ["fail: SslConnectError: QUIC needs at least TLS version 1.3"]
        );
    }

    /// QUIC's session reads on past a message that is no data
    /// (`SSL_MODE_AUTO_RETRY`, on unless it is cleared, as a stream's
    /// is), so that no session ticket is left unread behind another.
    #[test]
    #[cfg(ossl3)]
    fn a_quic_session_reads_every_ticket() {
        /// `SSL_CTRL_MODE` (`ssl.h`), which gives the mode as it stands.
        const SSL_CTRL_MODE: c_int = 33;
        let id = identity(|_| {});
        let mut notes = Notes::default();
        let made = TlsCx::testing(&id, b"localhost", &mut notes, |shared, cx| {
            OPENSSL.quic_session(&id, &PEER, shared, &|_| Ok(()), cx)
        });
        let session = made.unwrap();
        let ssl = session.native().session().unwrap().cast::<SSL>();
        // SAFETY: the session's SSL, alive while it is; the command
        // (`SSL_get_mode`) takes no pointer.
        let mode =
            unsafe { openssl_sys::SSL_ctrl(ssl.as_ptr(), SSL_CTRL_MODE, 0, ptr::null_mut()) };
        assert_ne!(mode & openssl_sys::SSL_MODE_AUTO_RETRY, 0, "{mode:#x}");
    }

    /// The check a QUIC session's `drive` hands its call is for a
    /// handshake that is done: asked before, the QUIC library is wrong,
    /// and it says so rather than read what the SSL has not made.
    #[test]
    #[should_panic = "the QUIC library says a handshake is done once it is"]
    fn a_quic_session_s_check_needs_its_handshake_done() {
        let id = identity(|_| {});
        let mut notes = Notes::default();
        TlsCx::testing(&id, b"localhost", &mut notes, |shared, cx| {
            let mut session = OPENSSL
                .quic_session(&id, &PEER, shared, &|_| Ok(()), cx)
                .unwrap();
            session.drive(cx, &mut || None, &mut |check| {
                assert!(check.handshake_done().is_err());
            });
        });
    }

    /// `SSL_CTRL_GET_MIN_PROTO_VERSION` (`ssl.h`).
    #[cfg(not(boringssl_like))]
    const SSL_CTRL_GET_MIN_PROTO_VERSION: c_int = 130;
}
