//! OpenSSL for the curl rewrite, through openssl-sys's declarations: the
//! system's library, as the C build links it, 3.0 or later.
//!
//! TLS (`lib/vtls/openssl.c`), behind `curl_core::tls::TlsBackend`, and
//! Ed25519 for HTTP message signatures (`lib/curl_ed25519.c`), behind
//! `curl_core::libraries::Ed25519`.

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

#[cfg(all(target_os = "macos", feature = "apple-sectrust"))]
mod apple;
mod bio;
mod cache;
mod cert;
mod certinfo;
#[cfg(ossl3)]
mod engine;
#[cfg(not(ossl3))]
#[path = "engine_none.rs"]
mod engine;
mod ffi;
#[cfg(any(windows, test))]
mod native;
#[cfg(not(no_ocsp))]
mod ocsp;
mod sign;
mod ssl;
mod sys;
mod text;
#[cfg(windows)]
mod winstore;
mod x509;

pub use sign::ED25519;
pub use ssl::{OPENSSL, OpenSsl};
pub use sys::{init, version};

#[cfg(test)]
mod tests;
