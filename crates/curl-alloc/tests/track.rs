//! Turning tracking on is process-wide, and past the limit every tracked
//! allocation fails, so this is its own test binary without the libtest
//! harness, and everything after the limit is spent runs untracked.

#![allow(
    clippy::let_underscore_must_use,
    clippy::mem_forget,
    clippy::string_slice,
    clippy::unwrap_used
)]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use curl_alloc::track::{self, Tracker};
use curl_alloc::{TryArc, TryRc};

#[global_allocator]
static ALLOCATOR: Tracker = Tracker;

fn main() {
    for (name, test) in [
        (
            "the_largest_unzeroed_block_leaves_zeroed_ones_out",
            the_largest_unzeroed_block_leaves_zeroed_ones_out as fn(),
        ),
        (
            "blocks_of_one_size_are_counted_made_or_grown",
            blocks_of_one_size_are_counted_made_or_grown,
        ),
        (
            "logs_tracked_blocks_and_fails_past_the_limit",
            logs_tracked_blocks_and_fails_past_the_limit,
        ),
        (
            "one_allocation_is_refused_once",
            one_allocation_is_refused_once,
        ),
    ] {
        // Reported as libtest does, the name before the run, so that a run
        // that aborts still shows which test it was in.
        track::untracked(|| {
            use std::io::Write as _;
            print!("test {name} ... ");
            std::io::stdout().flush().unwrap();
        });
        test();
        track::untracked(|| println!("ok"));
    }
}

/// A block the allocator zeroes is left out of the largest unzeroed
/// block; one made without zeroing, or grown, is counted, outside an
/// exclusion; and an inner measure leaves the outer one's.
fn the_largest_unzeroed_block_leaves_zeroed_ones_out() {
    use curl_alloc::{TryVec as _, try_zeroed};
    const BIG: usize = 1 << 20;
    let (zeroed, largest) = track::largest_unzeroed(|| try_zeroed(BIG).unwrap());
    assert_eq!(zeroed.len(), BIG);
    assert!(largest < BIG, "a zeroed block counted: {largest}");
    let (filled, largest) = track::largest_unzeroed(|| {
        let mut v = Vec::new();
        v.try_resize(BIG, 0u8).unwrap();
        v
    });
    assert_eq!(largest, BIG, "a block filled by hand");
    let ((), largest) = track::largest_unzeroed(|| {
        let mut v = try_zeroed(16).unwrap();
        v.try_reserve_exact(4096 - 16).unwrap();
        let ((), inner) = track::largest_unzeroed(|| drop(Vec::<u8>::with_capacity(100)));
        assert_eq!(inner, 100, "the inner measure's own");
        let ((), excluded) =
            track::largest_unzeroed(|| track::untracked(|| drop(Vec::<u8>::with_capacity(200))));
        assert_eq!(excluded, 0, "an exclusion's");
    });
    assert_eq!(
        largest, 4096,
        "a zeroed block grown, and the inner measure's kept"
    );
    drop((zeroed, filled));
}

/// Blocks of the size counted are, made zeroed or not or grown to it,
/// outside an exclusion; others are not; and an inner count leaves the
/// outer one's as it was.
fn blocks_of_one_size_are_counted_made_or_grown() {
    use curl_alloc::try_zeroed;
    const SIZE: usize = 3000;
    let ((), n) = track::count_sized(SIZE, || {
        drop(try_zeroed(SIZE).unwrap());
        drop(Vec::<u8>::with_capacity(SIZE));
        drop(Vec::<u8>::with_capacity(SIZE + 1));
        let mut v = Vec::<u8>::with_capacity(10);
        v.reserve_exact(SIZE);
        let ((), inner) = track::count_sized(10, || drop(Vec::<u8>::with_capacity(10)));
        assert_eq!(inner, 1, "the inner count's own");
        track::untracked(|| drop(Vec::<u8>::with_capacity(SIZE)));
        // Tracked again inside an exclusion, and excluded after it.
        track::untracked(|| {
            track::tracked(|| drop(Vec::<u8>::with_capacity(SIZE)));
            drop(Vec::<u8>::with_capacity(SIZE));
        });
        drop(v);
    });
    assert_eq!(
        n, 4,
        "zeroed, unzeroed, grown and tracked again, the others left out"
    );
}

/// Blocks made before tracking or inside an exclusion, grown there or not,
/// are not logged;
/// tracked ones are, as tests/memanalyzer.pm reads them; the limit fails
/// fallible allocation without aborting.
fn logs_tracked_blocks_and_fails_past_the_limit() {
    let path = std::env::temp_dir().join(format!("curl-alloc-memdump-{}", std::process::id()));
    let before: Vec<u8> = Vec::with_capacity(100);
    track::start_log(&path).unwrap();
    let mut excluded: Vec<u8> = track::untracked(|| Vec::with_capacity(200));
    // Grown in an exclusion, it stays untracked: its free is not logged.
    track::untracked(|| excluded.reserve_exact(2000));
    let mut tracked: Vec<u8> = Vec::with_capacity(300);
    let tracked_at = tracked.as_ptr();
    tracked.reserve(1000);
    let grown_at = tracked.as_ptr();
    drop((before, excluded, tracked));
    // Held until the buffer fills or the process exits, as C's
    // `membuf` holds them: a file size limit set for a while cuts none
    // short.
    let held = track::untracked(|| std::fs::read(&path).unwrap());
    assert!(held.is_empty(), "written before the buffer filled");
    // Far more lines than the buffer holds: each written out whole as
    // the next does not fit.
    for size in 1000..1400 {
        drop(Vec::<u8>::with_capacity(size));
    }

    track::set_limit(1);
    let mut ok: Vec<u8> = Vec::new();
    assert!(ok.try_reserve(16).is_ok(), "the last allowed allocation");
    let mut refused: Vec<u8> = Vec::new();
    let refused = refused.try_reserve(16).is_err()
        && TryRc::try_new([0u8; 64]).is_err()
        && TryArc::try_new([0u8; 64]).is_err();
    track::flush_log();
    track::untracked(|| check(&path, refused, [tracked_at, grown_at]));
    track::untracked(|| drop(ok));
}

/// Refusing once lets the allocations after the refused one through, and
/// puts back the limit that was set before.
fn one_allocation_is_refused_once() {
    let (got, refused) = track::fail_once_after(1, || {
        let first = TryRc::try_new(1u8).is_ok();
        let second = TryRc::try_new(2u8).is_ok();
        let third = TryRc::try_new(3u8).is_ok();
        [first, second, third]
    });
    assert_eq!((got, refused), ([true, false, true], true));
    let ((), refused) = track::fail_once_after(5, || drop(TryRc::try_new(4u8)));
    assert!(!refused, "within the limit");
    // The limit spent before is back: everything tracked fails.
    assert!(TryRc::try_new(5u8).is_err());
}

/// `refused`: a `Vec`, a `TryRc` and a `TryArc` all failed past the limit.
fn check(path: &std::path::Path, refused: bool, [tracked_at, grown_at]: [*const u8; 2]) {
    assert!(refused, "past the limit");
    let log = std::fs::read_to_string(path).unwrap();
    std::fs::remove_file(path).unwrap();
    let want = [
        format!("MEM rust:0 malloc(300) = {tracked_at:p}"),
        format!("MEM rust:0 realloc({tracked_at:p}, 1000) = {grown_at:p}"),
        format!("MEM rust:0 free({grown_at:p})"),
        "LIMIT rust:0 malloc reached memlimit".to_owned(),
    ];
    for w in &want {
        assert!(log.lines().any(|l| l == w), "{w:?} not in\n{log}");
    }
    for size in 1000..1400 {
        let malloc = format!("MEM rust:0 malloc({size}) = ");
        assert!(
            log.lines().any(|l| l.starts_with(&malloc)),
            "{malloc} not in the log"
        );
    }
    // As tests/memanalyzer.pm: every free names a block the log allocated.
    let mut live = std::collections::HashSet::new();
    for line in log.lines() {
        if let Some((_, block)) = line.split_once(") = ") {
            live.insert(block);
        } else if let Some(block) = line.strip_prefix("MEM rust:0 free(") {
            let block = block.trim_end_matches(')');
            assert!(
                live.remove(block),
                "free of an untracked block: {line}\n{log}"
            );
        }
    }
    for size in ["(100)", "(200)"] {
        assert!(!log.contains(size), "{size} is untracked:\n{log}");
    }
}
