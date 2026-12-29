//! Schannel for the curl rewrite: TLS through Windows' own security
//! package, as `lib/vtls/schannel.c` drives it, with the peer's checks
//! of `lib/vtls/schannel_verify.c`, behind `curl_core::tls::TlsBackend`.
//! On any other system the crate is empty.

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
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

// Windows' alone, but tested everywhere.
#[cfg(any(windows, test))]
mod algs;
#[cfg(windows)]
mod client;
// Windows' alone, but tested everywhere.
#[cfg(any(windows, test))]
mod close;
#[cfg(windows)]
mod crypt;
#[cfg(windows)]
mod session;
#[cfg(windows)]
mod sspi;
#[cfg(windows)]
mod text;
#[cfg(windows)]
mod verify;
// Windows' alone, but tested everywhere.
#[cfg(any(windows, test))]
mod named;
#[cfg(any(windows, test))]
mod plain;
#[cfg(any(windows, test))]
mod versions;

#[cfg(windows)]
pub use backend::{SCHANNEL, Schannel};

#[cfg(windows)]
mod backend {
    use curl_alloc::{OutOfMemory, TryArc, try_box};
    use curl_core::error::ErrorKind;
    use curl_core::tls::{
        Alpn, CaDefaults, Hashes, RecordWait, SystemStore, TlsBackend, TlsIdentity, TlsPeer,
        TlsSession, TlsShared, TlsSupport,
    };

    use crate::session::Session;

    /// Schannel, as the core's TLS library.
    #[derive(Debug)]
    pub struct Schannel;

    /// Schannel.
    pub static SCHANNEL: Schannel = Schannel;

    impl TlsBackend for Schannel {
        /// Its name, as C's `schannel_version` says it.
        fn id(&self) -> &dyn core::fmt::Display {
            &"Schannel"
        }

        fn session(
            &self,
            identity: &TryArc<TlsIdentity>,
            peer: &TlsPeer<'_>,
            alpn: Alpn,
            shared: &TlsShared,
        ) -> Result<Box<dyn TlsSession>, ErrorKind> {
            let session = Session::new(identity, peer, alpn, shared)?;
            Ok(try_box(session).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?)
        }

        /// No bundle, which a build of it does not name, and the
        /// system's store its own, trusted by itself.
        fn ca_defaults(&self) -> CaDefaults {
            CaDefaults {
                file: None,
                path: None,
                system: SystemStore::Own,
            }
        }

        /// What C's Schannel build has (`Curl_ssl_schannel.supports`):
        /// the chain reported, CA blobs and their cache, pinning, HTTPS
        /// proxies and a cipher list; no stapled status
        /// (`cert_status_request` is NULL) nor engines.
        fn support(&self) -> TlsSupport {
            SUPPORT
        }

        /// None: C takes no SHA-512/256 from Schannel.
        fn hashes(&self) -> Hashes {
            Hashes::NONE
        }

        /// It has no ECH: never said.
        fn record_wait(&self) -> RecordWait {
            RecordWait::Plain
        }
    }

    /// What Schannel can do: see `support`.
    pub(crate) const SUPPORT: TlsSupport = TlsSupport {
        ca_path: false,
        ca_blob: true,
        ca_cache: true,
        cert_info: true,
        pinned_key: true,
        context_handler: false,
        https_proxy: true,
        ciphers: true,
        tls13_ciphers: false,
        curves: false,
        signature_algorithms: false,
        crl_file: false,
        issuer_cert: false,
        issuer_cert_blob: false,
        ech: false,
        cert_status: false,
        engines: false,
    };
}
