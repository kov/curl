//! Memory tracking in the tool, as the C suite's test 96 checks it for the
//! C tool. Test 96 matches the C tool's source file names in the memdump;
//! this checks the same property for ours: a memdump is written, it shows
//! the tool's allocations, and tests/memanalyze.pl, the analyser
//! runtests.pl uses, finds nothing wrong in it.
//!
//! `--version` itself allocates nothing. The allocation that is always
//! there is the tool reading `CURL_MEMLIMIT`, which happens after the
//! memdump is opened, as C's tool reads it with a tracked `curl_getenv`.

#![allow(
    clippy::let_underscore_must_use,
    clippy::mem_forget,
    clippy::string_slice,
    clippy::unwrap_used
)]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::path::Path;
use std::process::Command;

#[test]
fn test96_memory_tracking_operational() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let memdump = std::env::temp_dir().join(format!("curl-tool-memdump-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_curl"))
        .arg("--version")
        .env("CURL_MEMDEBUG", &memdump)
        .env("CURL_MEMLIMIT", "1000000")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let log = std::fs::read_to_string(&memdump).unwrap_or_default();
    std::fs::remove_file(&memdump).ok();

    // The tool's allocations are there: without them a clean analysis
    // proves nothing.
    let allocations = log
        .lines()
        .filter(|l| l.starts_with("MEM rust:0 malloc("))
        .count();
    assert!(allocations > 0, "no allocations tracked:\n{log}");

    std::fs::write(&memdump, &log).unwrap();
    let analysis = Command::new("perl")
        .arg("-I")
        .arg(root.join("tests"))
        .arg(root.join("tests/memanalyze.pl"))
        .arg(&memdump)
        .output()
        .unwrap();
    std::fs::remove_file(&memdump).ok();
    assert!(analysis.status.success(), "{analysis:?}");
    let report = String::from_utf8_lossy(&analysis.stdout);
    assert!(
        report.is_empty(),
        "memanalyze.pl found problems:\n{report}\n{log}"
    );
}

/// An allocation refused while an IPFS URL is rewritten for its gateway
/// is said to be out of memory, never a malformed URL: at each limit, up
/// to the one the transfer is reached with, the tool fails for memory or
/// reaches the gateway, whose port refuses. (About 70 runs.)
#[test]
fn an_ipfs_rewrite_short_of_memory_says_so() {
    for limit in 0..2000 {
        let out = Command::new(env!("CARGO_BIN_EXE_curl"))
            .args([
                "-q",
                "-sS",
                "--ipfs-gateway",
                "http://127.0.0.1:1/g",
                "ipfs://cid/p",
            ])
            .env("CURL_MEMLIMIT", limit.to_string())
            .output()
            .unwrap();
        match out.status.code() {
            Some(7) => return,
            // Out of memory, reading the command line or after.
            Some(2 | 27) => {}
            other => panic!(
                "limit {limit}: {other:?}\n{}",
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }
    panic!("the transfer never reached");
}
