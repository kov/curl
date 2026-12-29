//! The Rust API of the curl rewrite.
//!
//! This crate is the product. The C ABI in `curl-sys-abi` and the `curl`
//! tool in `curl-tool` are built on it.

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
#![forbid(unsafe_code)]
// Tests may allocate infallibly; the non-test build is still checked.
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

pub mod altsvc;
mod auth;
mod base64;
mod bufq;
#[cfg(any(test, feature = "test-util"))]
pub mod c_source;
pub mod coding;
pub mod components;
pub mod conn;
pub mod cookie;
pub mod date;
mod deliver;
pub mod doh;
pub mod easy;
pub mod error;
pub mod filename;
pub mod gss;
pub mod handler;
mod hash;
pub mod hsts;
pub mod http2;
pub mod http3;
pub mod id;
pub mod idn;
pub mod ldap;
mod lent;
pub mod libraries;
pub mod mime;
pub mod multi;
mod netrc;
pub mod options;
mod progress;
mod proto;
pub mod psl;
pub mod report;
mod save;
pub mod share;
pub mod ssh;
pub mod ssh2;
pub mod sspi;
#[cfg(test)]
mod test_cell;
#[cfg(any(test, feature = "test-util"))]
pub mod test_server;
/// The loopback interface's name, as the tests scope addresses by it:
/// `lo` on Linux, `lo0` on macOS.
#[cfg(all(test, unix))]
const LOOPBACK: &str = if cfg!(target_vendor = "apple") {
    "lo0"
} else {
    "lo"
};
mod text;
pub mod time;
pub mod tls;
mod trace;
#[cfg(test)]
mod untrusted;
mod upload;
pub mod url;
pub mod version;
pub mod ws;
