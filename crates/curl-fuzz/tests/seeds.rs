//! The scenarios over their seeds, every input that once failed among
//! them, and over random changes to them: what `cargo test` runs of the
//! fuzzing, without its coverage.

#![allow(
    clippy::let_underscore_must_use,
    clippy::mem_forget,
    clippy::string_slice,
    clippy::unwrap_used
)]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::path::{Path, PathBuf};

use curl_fuzz::SCENARIOS;
use proptest::prelude::*;
use proptest::sample::Index;

fn seeds(name: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(name);
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut seeds: Vec<_> = entries
        .map(|e| e.expect("an entry").path())
        .map(|p| (p.clone(), std::fs::read(p).expect("a seed")))
        .collect();
    seeds.sort();
    assert!(!seeds.is_empty(), "{name} has no seed");
    seeds
}

/// Every scenario passes on each of its seeds.
#[test]
fn every_seed_keeps_the_promises() {
    for (name, run) in SCENARIOS {
        for (path, seed) in seeds(name) {
            // A panic aborts: say first whose it would be.
            println!("{}", path.display());
            run(&seed);
        }
    }
}

/// One change to a seed.
#[derive(Clone, Debug)]
enum Edit {
    Insert(Index, Vec<u8>),
    Remove(Index, usize),
    Replace(Index, u8),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<Index>(), proptest::collection::vec(any::<u8>(), 1..5))
            .prop_map(|(at, bytes)| Edit::Insert(at, bytes)),
        (any::<Index>(), 1..20usize).prop_map(|(at, n)| Edit::Remove(at, n)),
        any::<(Index, u8)>().prop_map(|(at, b)| Edit::Replace(at, b)),
    ]
}

fn edited(seed: &[u8], edits: &[Edit]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for edit in edits {
        match edit {
            Edit::Insert(at, bytes) => {
                let at = at.index(v.len() + 1);
                v.splice(at..at, bytes.iter().copied());
            }
            Edit::Remove(at, n) => {
                let at = at.index(v.len() + 1);
                v.drain(at..(at + n).min(v.len()));
            }
            Edit::Replace(at, b) => {
                if !v.is_empty() {
                    let at = at.index(v.len());
                    v[at] = *b;
                }
            }
        }
    }
    v
}

proptest! {
    // `PROPTEST_CASES` raises the count.
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(100),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_seed_changed_keeps_the_promises(
        which in any::<Index>(),
        seed in any::<Index>(),
        edits in proptest::collection::vec(edit(), 0..6),
    ) {
        let (name, run) = SCENARIOS[which.index(SCENARIOS.len())];
        let seeds = seeds(name);
        run(&edited(&seeds[seed.index(seeds.len())].1, &edits));
    }
}
