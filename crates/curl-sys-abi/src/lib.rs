//! libcurl's C ABI, translated onto `curl-core`.
//!
//! Everything C-shaped stops here: `CURLcode`, `long` options, varargs,
//! raw pointers and NUL-terminated strings are converted to and from the
//! Rust API at this boundary and go no further.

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
#![cfg_attr(all(feature = "nightly", target_arch = "aarch64"), feature(f128))]
// Tests may allocate infallibly; the non-test build is still checked.
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

#[rustfmt::skip]
mod ffi;
#[rustfmt::skip]
#[allow(dead_code, reason = "the shim returns most codes of its own as C constants")]
mod error_codes;
#[cfg(feature = "debug-hooks")]
mod debug;

/// The debug test build tracks the shim's Rust allocations (`DESIGN.md`,
/// "Debug hooks").
#[cfg(feature = "debug-hooks")]
#[global_allocator]
static ALLOCATOR: curl_alloc::track::Tracker = curl_alloc::track::Tracker;
mod callbacks;
mod certinfo;
mod date;
mod easy;
mod easyoption;
mod easyoptions;
mod formdata;
mod gate;
mod getinfo;
// The handles' tests, against OpenSSL's servers and objects.
#[cfg(all(test, feature = "openssl-tls"))]
mod handle_tests;
mod headers;
mod mime;
mod multi;
mod printf;
mod protocols;
mod push;
mod root;
mod setopt;
mod share;
mod sockets;
mod ssls;
mod strerror;
mod strings;
mod tls;
#[cfg(all(test, feature = "openssl-tls"))]
mod tls_tests;
mod tlslib;
mod url;
mod version;
mod ws;

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// unit3214: the public structs are no larger than C allows them,
    /// its limits read from its source, doubled past 64-bit pointers. C
    /// also limits its own `Curl_easy`, `connectdata`, `Curl_multi`,
    /// `curl_mime` and `curl_mimepart`, which the rewrite has no
    /// counterpart of: its handles are opaque behind the shim, and what
    /// they hold is curl-core's.
    #[test]
    fn unit3214_public_struct_sizes() {
        use crate::ffi;
        let scale = (size_of::<*const u8>() / 8).max(1);
        let max = |name: &str| {
            let n = curl_core::c_source::constant("tests/unit/unit3214.c", name);
            usize::try_from(n).unwrap() * scale
        };
        for (name, size, limit) in [
            (
                "curl_httppost",
                size_of::<ffi::curl_httppost>(),
                "MAX_CURL_HTTPPOST",
            ),
            ("curl_slist", size_of::<ffi::curl_slist>(), "MAX_CURL_SLIST"),
            ("curl_khkey", size_of::<ffi::curl_khkey>(), "MAX_CURL_KHKEY"),
            (
                "curl_hstsentry",
                size_of::<ffi::curl_hstsentry>(),
                "MAX_CURL_HSTSENTRY",
            ),
            ("curl_index", size_of::<ffi::curl_index>(), "MAX_CURL_INDEX"),
            (
                "curl_certinfo",
                size_of::<ffi::curl_certinfo>(),
                "MAX_CURL_CERTINFO",
            ),
            (
                "curl_tlssessioninfo",
                size_of::<ffi::curl_tlssessioninfo>(),
                "MAX_CURL_TLSSESSIONINFO",
            ),
            ("curl_blob", size_of::<ffi::curl_blob>(), "MAX_CURL_BLOB"),
            ("CURLMsg", size_of::<ffi::CURLMsg>(), "MAX_CURLMSG"),
            (
                "curl_header",
                size_of::<ffi::curl_header>(),
                "MAX_CURL_HEADER",
            ),
        ] {
            assert!(
                size <= max(limit),
                "struct {name} is {size} bytes, past {limit}"
            );
        }
        // The limits were read: two pointers' worth for a list's link.
        assert_eq!(max("MAX_CURL_SLIST"), 16 * scale);
    }

    fn fnv1a(hash: u64, bytes: &[u8]) -> u64 {
        bytes.iter().fold(hash, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        })
    }

    /// As `input_bytes` in `gen/genlib.py`.
    fn input_bytes(path: &Path) -> Vec<u8> {
        let data = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if path.extension().is_some_and(|e| e == "json") {
            let lines = data.split_inclusive(|&b| b == b'\n');
            return lines
                .filter(|l| !l.starts_with(b" \"c-commit\": "))
                .flatten()
                .copied()
                .collect();
        }
        data
    }

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// Every file a generator in `gen/` wrote must be regenerated when its
    /// inputs change.
    #[test]
    fn generated_is_fresh() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        rust_files(&root.join("crates"), &mut files);
        let mut checked = Vec::new();
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let field = |name: &str| {
                text.lines()
                    .take(4)
                    .find_map(|l| l.strip_prefix(name))
                    .map(str::to_owned)
            };
            let (Some(inputs), Some(recorded)) = (field("// inputs: "), field("// inputs-hash: "))
            else {
                continue;
            };
            let output =
                field("// output-hash: ").expect("generated files record their body's hash");
            let (_, body) = text.split_once("\n\n").expect("a header, then the body");
            assert_eq!(
                u64::from_str_radix(&output, 16).unwrap(),
                fnv1a(0xcbf2_9ce4_8422_2325, body.as_bytes()),
                "{} was edited by hand or reformatted: run gen/all.py",
                file.display()
            );
            let hash = inputs.split(' ').fold(0xcbf2_9ce4_8422_2325, |h, input| {
                fnv1a(h, &input_bytes(&root.join(input)))
            });
            assert_eq!(
                u64::from_str_radix(&recorded, 16).unwrap(),
                hash,
                "{} is stale: run gen/all.py",
                file.display()
            );
            checked.push(file.file_name().unwrap().to_owned());
        }
        // A positive control: the walk must find the generated files.
        assert!(
            checked.iter().any(|f| f == "ffi.rs"),
            "found only {checked:?}"
        );
    }

    /// The files with unsafe code, or that allow it, are the ones
    /// `CLAUDE.md` lists, each way: a module that starts to need it is
    /// named there, one under a crate's own leave too, and one that no
    /// longer does is taken out.
    #[test]
    fn unsafe_is_allowed_only_where_the_list_says() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let guide = std::fs::read_to_string(root.join("CLAUDE.md")).unwrap();
        let (_, list) = guide
            .split_once("each opting in with `#![allow(unsafe_code)]`:\n")
            .expect("the list's introduction");
        let (list, _) = list.split_once("\n**").expect("the next rule");
        // The names in backquotes that start an item, up to its colon; one
        // that starts at `src/` or `tests/` is in the crate named before it.
        let mut listed = std::collections::BTreeSet::new();
        for item in list.split("\n- ") {
            let (names, _) = item.split_once(':').unwrap_or_default();
            let mut krate = "";
            for name in names.split('`').skip(1).step_by(2) {
                if name.starts_with("crates/") {
                    krate = name.split_inclusive('/').take(2).last().unwrap();
                    listed.insert(name.to_owned());
                } else {
                    listed.insert(format!("crates/{krate}{name}"));
                }
            }
        }
        assert!(listed.len() > 50, "the list was read: {listed:?}");
        let mut files = Vec::new();
        rust_files(&root.join("crates"), &mut files);
        // Split, so that this file has no such text of its own.
        let words = [
            concat!("allow(unsafe", "_code)"),
            concat!("unsafe", " {"),
            concat!("unsafe", " fn "),
            concat!("unsafe", " impl"),
            concat!("unsafe", " extern"),
        ];
        let mut allowing = std::collections::BTreeSet::new();
        for file in files {
            // A listed crate's own tests of it, which no build ships.
            if file
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .ends_with("tests")
            {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            let mut code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
            if code.any(|l| words.iter().any(|w| l.contains(w))) {
                let file = file.strip_prefix(&root).unwrap().to_str().unwrap();
                let file = file.replace('\\', "/");
                // The shim is listed whole.
                let shim = "crates/curl-sys-abi";
                allowing.insert(if file.starts_with(shim) {
                    shim.to_owned()
                } else {
                    file
                });
            }
        }
        // C, and so no such line in it.
        listed.remove("crates/curl-sys-abi/csrc/va_fetch.c");
        let unlisted: Vec<_> = allowing.symmetric_difference(&listed).collect();
        assert!(
            unlisted.is_empty(),
            "with unsafe code or in CLAUDE.md's list, and not both: {unlisted:?}"
        );
    }

    /// What a connection, a session or a cached store is told apart by is
    /// compared, or keyed, field by field: no comparison passes over the
    /// rest of a type with `..`, or a field added later would be one no
    /// reuse asks about (HARDENING.md, "A connection describes itself
    /// completely").
    #[test]
    fn what_reuse_compares_names_every_field() {
        const COMPARE: [&str; 6] = ["same", "serves", "suits", "reaches", "is_for", "write_key"];
        // Binds the route whole beside its proxy, and compares the whole.
        const WHOLE: &str = "Route::Net(tcp @ NetRoute { proxy: Some(p), .. })";
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../curl-core/src");
        let mut files = Vec::new();
        rust_files(&root, &mut files);
        let mut seen = 0;
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let Some((_, named)) = line.split_once("fn ") else {
                    continue;
                };
                let name = named.split(['(', '<']).next().unwrap();
                if !COMPARE.contains(&name) || line.trim_start().starts_with("//") {
                    continue;
                }
                seen += 1;
                let indent = line.len() - line.trim_start().len();
                let end = format!("{}}}", " ".repeat(indent));
                let body = lines[i..].iter().take_while(|l| **l != end);
                let body: Vec<&str> = body.map(|l| l.trim()).collect();
                let body = body.join(" ").replace(WHOLE, "");
                assert!(
                    !body.contains(".. }"),
                    "{}:{}: `{name}` passes over fields with `..`",
                    file.display(),
                    i + 1
                );
            }
        }
        assert!(seen > 15, "the comparisons were found: {seen}");
    }

    /// Every sabotage entry's text must still be in the tree, once, or the
    /// sweep plants nothing; and its witness's name must still be in its
    /// package's sources, or the sweep runs a test that is not there
    /// (format in `sabotage/sweep.py`).
    #[test]
    fn sabotage_entries_are_current() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        // The words of each package's sources, read once.
        let mut words: std::collections::HashMap<String, std::collections::HashSet<String>> =
            std::collections::HashMap::new();
        let mut checked = 0;
        for entry in std::fs::read_dir(root.join("sabotage/entries")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "txt") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for block in format!("\n{text}").split("\n=== ").skip(1) {
                let name = block.lines().next().unwrap();
                let file = block
                    .lines()
                    .find_map(|l| l.strip_prefix("file: "))
                    .unwrap_or_else(|| panic!("{}: '{name}' has no file:", path.display()));
                let (_, rest) = block
                    .split_once("\n--- old\n")
                    .unwrap_or_else(|| panic!("{}: '{name}' has no --- old", path.display()));
                let (old, _) = rest
                    .split_once("\n--- new")
                    .unwrap_or_else(|| panic!("{}: '{name}' has no --- new", path.display()));
                let source = std::fs::read_to_string(root.join(file)).unwrap_or_default();
                assert_eq!(
                    source.matches(old.trim_end_matches('\n')).count(),
                    1,
                    "{}: the text '{name}' changes is not in {file} exactly once",
                    path.display()
                );
                let witness = block
                    .lines()
                    .find_map(|l| l.strip_prefix("witness: "))
                    .unwrap_or_else(|| panic!("{}: '{name}' has no witness:", path.display()));
                let (package, test) = witness
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("{}: '{name}' names no test", path.display()));
                let test = test.rsplit("::").next().expect("split gives one part");
                let named = words
                    .entry(package.to_owned())
                    .or_insert_with(|| {
                        let mut files = Vec::new();
                        rust_files(&root.join("crates").join(package), &mut files);
                        assert!(!files.is_empty(), "no package {package}");
                        let mut all = std::collections::HashSet::new();
                        for file in files {
                            let text = std::fs::read_to_string(file).unwrap();
                            all.extend(
                                text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                                    .map(str::to_owned),
                            );
                        }
                        all
                    })
                    .contains(test);
                assert!(
                    named,
                    "{}: '{name}' is witnessed by {test}, which is not in {package}",
                    path.display()
                );
                checked += 1;
            }
        }
        // A positive control: the walk must find the entries.
        assert!(checked >= 60, "found only {checked} entries");
    }

    /// The credential gate's openers are called only where `curl-core`'s
    /// `auth::gate` says. The tokens' fields are private to it, so the
    /// compiler keeps their literals there; what it cannot keep is who
    /// calls the two constructors a sibling module may reach: a fresh
    /// first origin, which opens the gate of the first request, made only
    /// for a new run and a test's request (a pushed stream's run inherits
    /// its parent's); and
    /// credentials' own leave, given only where `auth::creds` takes them
    /// from the URL or a `.netrc`.
    #[test]
    fn the_gate_s_openers_are_called_only_where_they_may_be() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../curl-core/src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        let fences: [(&str, &[&str]); 2] = [
            (
                "FirstOrigin::fresh(",
                &["auth/gate.rs", "multi/state.rs", "proto/imap/tests.rs"],
            ),
            ("OwnLeave::given(", &["auth/gate.rs", "auth/creds.rs"]),
        ];
        let mut seen = vec![0; fences.len()];
        for file in &files {
            let text = std::fs::read_to_string(file).unwrap();
            let name = file.strip_prefix(&src).unwrap().to_string_lossy();
            let name = name.replace('\\', "/");
            for (i, (needle, allowed)) in fences.iter().enumerate() {
                if text.contains(needle) {
                    seen[i] += 1;
                    assert!(
                        allowed.contains(&name.as_str()),
                        "{name} makes `{needle}`, which only {allowed:?} may"
                    );
                }
            }
        }
        // A positive control: each is found where it is called.
        assert!(seen.iter().all(|&n| n > 0), "found {seen:?}");
    }
}
