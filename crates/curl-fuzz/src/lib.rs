//! What fuzzing checks: whole transfers through curl-core's public API,
//! over a fake network whose every server says what the fuzzer makes up.
//!
//! A run that crashes is a finding, and so is one that breaks a promise:
//!
//! - what the application gave for one origin reaches no other
//!   ([`Secrets`]), whatever redirects, cookies or a proxy's answers say;
//! - what a transfer delivers does not depend on how its input was split
//!   into reads;
//! - a transfer ends, in a bounded number of waits.
//!
//! Each scenario is a function of bytes. `fuzz/` runs them under
//! libFuzzer; this crate's own tests run them on the seeds and on every
//! input that once failed, so `cargo test` keeps what fuzzing found.
//! How to run them, and what to do with what they find: `fuzz/README.md`.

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
// Test code: it may allocate as it likes.
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    clippy::disallowed_types
)]
#![cfg(feature = "test-util")]

mod input;
mod run;
pub mod scenarios;

pub use scenarios::{SCENARIOS, Scenario};
