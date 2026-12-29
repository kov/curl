//! Runs a scenario on inputs from files: `replay SCENARIO FILE...`. With
//! `CURL_FUZZ_TRACE` set it prints each transfer's trace.

#![allow(
    clippy::let_underscore_must_use,
    clippy::mem_forget,
    clippy::string_slice,
    clippy::unwrap_used
)]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

fn main() {
    let mut args = std::env::args().skip(1);
    let name = args.next().expect("a scenario's name");
    let (_, run) = curl_fuzz::SCENARIOS
        .iter()
        .find(|(n, _)| *n == name)
        .expect("a scenario of that name");
    for file in args {
        println!("{file}");
        run(&std::fs::read(&file).expect("an input"));
    }
}
