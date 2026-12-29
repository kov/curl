//! The tool running `file://` transfers: output files, headers, resuming,
//! uploads, skipping, `--write-out` and how results are reported.
//!
//! The expectations are the C tool's: `CURL_TOOL_UNDER_TEST` names
//! another tool to run them on, as
//! `CURL_TOOL_UNDER_TEST=build/c/src/curl LD_LIBRARY_PATH=build/c/lib`.

#![allow(
    clippy::let_underscore_must_use,
    clippy::mem_forget,
    clippy::string_slice,
    clippy::unwrap_used
)]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::process::Command;
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use std::time::SystemTime;

/// The null device, as a name the tool opens.
const NULL: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// A directory of its own for a test, removed after it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("curl-tool-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    /// The `file:` URL of `name`: on Windows its drive after a third
    /// slash, and slashes for its backslashes.
    fn url(&self, name: &str) -> String {
        if cfg!(windows) {
            format!("file:///{}", self.path(name).replace('\\', "/"))
        } else {
            format!("file://{}", self.path(name))
        }
    }

    /// How a `file:` transfer of `name` names it when it fails: on
    /// Windows with the URL's slashes.
    fn shown(&self, name: &str) -> String {
        if cfg!(windows) {
            self.path(name).replace('\\', "/")
        } else {
            self.path(name)
        }
    }

    fn write(&self, name: &str, content: &[u8]) {
        std::fs::write(self.0.join(name), content).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap()
    }

    fn exists(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Run {
    code: i32,
    stdout: Vec<u8>,
    /// What went to standard error, as `messages` reads it.
    stderr: String,
    /// What went to standard error, byte for byte.
    err: Vec<u8>,
}

/// Text the tool wrote through the C library's text mode (standard error,
/// standard output before a body went there, a file C opens as text), its
/// line ends as a test on any platform expects them: on Windows, where
/// text mode writes a carriage return before each line feed, each such
/// pair is read as its line feed. The tests of the mode itself look at
/// the bytes.
fn messages(err: &[u8]) -> String {
    let text = String::from_utf8(err.to_owned()).unwrap();
    if cfg!(windows) {
        text.replace("\r\n", "\n")
    } else {
        text
    }
}

/// Run the tool with `args`, in `dir`, without a configuration file.
fn curl(dir: &Scratch, args: &[&str]) -> Run {
    curl_env(dir, args, &[])
}

fn curl_env(dir: &Scratch, args: &[&str], env: &[(&str, &str)]) -> Run {
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let out = Command::new(tool)
        .arg("-q")
        .args(args)
        .current_dir(&dir.0)
        // The CA locations come from the environment only where a test
        // gives them.
        .env_remove("CURL_CA_BUNDLE")
        .env_remove("SSL_CERT_DIR")
        .env_remove("SSL_CERT_FILE")
        .envs(env.iter().copied())
        .output()
        .unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: out.stdout,
        stderr: messages(&out.stderr),
        err: out.stderr,
    }
}

/// A URL's patterns make a transfer each, whose output name reads them;
/// `--globoff` takes the URL and the name as they are.
#[test]
fn globs_unless_told_not_to() {
    let dir = Scratch::new("glob");
    dir.write("a1", b"one");
    dir.write("a2", b"two");
    dir.write("a[1-2]", b"both");
    let url = dir.url("a[1-2]");
    let run = curl(&dir, &[&url, "-o", &dir.path("out#1")]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(dir.read("out1"), b"one");
    assert_eq!(dir.read("out2"), b"two");
    let run = curl(&dir, &["-g", &url, "-o", &dir.path("out#1")]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(dir.read("out#1"), b"both");
}

/// `--create-dirs` makes the directories an output file is in, those
/// already there gone through; one that cannot be made is said.
#[cfg(unix)]
#[test]
fn creates_the_output_directories() {
    let dir = Scratch::new("dirs");
    dir.write("in", b"data");
    std::fs::create_dir(dir.0.join("d1")).unwrap();
    let run = curl(
        &dir,
        &[
            "--create-dirs",
            &dir.url("in"),
            "-o",
            &dir.path("d1/d2/d3/out"),
        ],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(dir.read("d1/d2/d3/out"), b"data");
    let mode = std::fs::metadata(dir.0.join("d1/d2")).unwrap().mode();
    assert_eq!(mode & 0o777, 0o750 & !umask(&dir));
    let run = curl(&dir, &[&dir.url("in"), "-o", &dir.path("e/out")]);
    assert_eq!(run.code, 23, "without, the file cannot be made");
    // A backslash separates nothing here, and a name with a colon is no
    // drive: each is a directory's name, as C makes it on Unix.
    for (name, made) in [("a\\b/out", "a\\b"), ("x:/out", "x:")] {
        let run = curl(&dir, &["--create-dirs", "-o", name, &dir.url("in")]);
        assert_eq!(run.code, 0, "{name}: {}", run.stderr);
        assert!(dir.0.join(made).is_dir(), "{name}");
    }
    // A directory that cannot be made, in a file, is said and fails.
    let run = curl(
        &dir,
        &["-sS", "--create-dirs", "-o", "in/sub/out", &dir.url("in")],
    );
    assert_eq!(
        (run.code, &run.stderr[..]),
        (
            23,
            "curl: Error creating directory in/sub\n\
             curl: (23) Failed writing received data to disk/application\n"
        )
    );
}

/// On Windows `--create-dirs` takes a backslash for a separator too, and
/// does not make a drive: a path from the root, one relative to the
/// drive's directory and one with both separators make their
/// directories (a drive made fails as one that exists does, so its skip
/// is not seen). A name Windows refuses is said as C says an `errno` it
/// has no words for.
#[cfg(windows)]
#[test]
fn creates_the_output_directories_on_windows() {
    let dir = Scratch::new("dirs");
    dir.write("in", b"data");
    let drive = &dir.path("")[..2];
    for (name, made) in [
        (dir.path("a\\b\\out"), "a/b/out"),
        ("c\\d/out".to_owned(), "c/d/out"),
        (format!("{drive}e\\out"), "e/out"),
        ("f\\\\g//h\\out".to_owned(), "f/g/h/out"),
    ] {
        let run = curl(&dir, &["--create-dirs", "-g", "-o", &name, &dir.url("in")]);
        assert_eq!(run.code, 0, "{name}: {}", run.stderr);
        assert_eq!(dir.read(made), b"data", "{name}");
    }
    let run = curl(
        &dir,
        &[
            "-sS",
            "--create-dirs",
            "-g",
            "-o",
            "x?y/out",
            &dir.url("in"),
        ],
    );
    assert_eq!(
        (run.code, &run.stderr[..]),
        (
            23,
            "curl: Error creating directory x?y\n\
             curl: (23) Failed writing received data to disk/application\n"
        )
    );
}

/// The process's file mode mask, as a shell in `dir` reports it.
#[cfg(unix)]
fn umask(dir: &Scratch) -> u32 {
    let out = Command::new("sh")
        .args(["-c", "umask"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    u32::from_str_radix(String::from_utf8(out.stdout).unwrap().trim(), 8).unwrap()
}

/// `--retry` tries a failure again as many times as asked, saying how long
/// it waits and how many tries are left; `--retry-all-errors` makes any
/// failure one to try again.
#[test]
fn retries_a_failure() {
    let dir = Scratch::new("retry");
    let missing = dir.url("missing");
    let w = "%{num_retries}\n";
    let run = curl(
        &dir,
        &["--retry", "2", "--retry-delay", "0.01", "-w", w, &missing],
    );
    assert_eq!(run.code, 37, "not one to try again: {}", run.stderr);
    assert_eq!(run.stdout, b"0\n");
    let all = [
        "--retry",
        "2",
        "--retry-delay",
        "0.01",
        "--retry-all-errors",
    ];
    let run = curl(&dir, &[&all[..], &["-w", w, &missing]].concat());
    assert_eq!(run.code, 37);
    assert_eq!(run.stdout, b"2\n");
    // Each attempt's failure is said; the warnings are wrapped as C wraps
    // them.
    let failed = format!("curl: (37) Could not open file {}\n", dir.shown("missing"));
    let expected = [
        &failed[..],
        "Warning: Problem (retrying all errors). Retrying in 0.010 seconds. 2 retries \n",
        "Warning: left.\n",
        &failed,
        "Warning: Problem (retrying all errors). Retrying in 0.010 seconds. 1 retry \n",
        "Warning: left.\n",
        &failed,
    ]
    .concat();
    assert_eq!(run.stderr, expected);
}

/// `--retry-max-time` stops the retries once that long has gone by since
/// the first attempt.
#[test]
fn retries_for_as_long_as_allowed() {
    let dir = Scratch::new("retry-max");
    let args = [
        "-s",
        "--retry",
        "50",
        "--retry-all-errors",
        "--retry-delay",
        "0.05",
        "--retry-max-time",
        "0.3",
        "-w",
        "%{num_retries}",
    ];
    let missing = dir.url("missing");
    let run = curl(&dir, &[&args[..], &[&missing]].concat());
    assert_eq!(run.code, 37);
    let retries: u32 = String::from_utf8(run.stdout).unwrap().parse().unwrap();
    assert!((1..20).contains(&retries), "{retries}");
}

/// `--variable` takes a range of standard input's bytes, the next range
/// counted from where the last stopped (test 786).
#[test]
fn a_variable_takes_ranges_of_standard_input() {
    use std::io::Write as _;
    let dir = Scratch::new("var-stdin");
    dir.write("empty", b"");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut child = Command::new(tool)
        .args(["-q", "-s", "--variable", "name[5-15]@-"])
        .args(["--variable", "next[0-2]@-"])
        .args(["--expand-write-out", "{{name}}|{{next}}", &dir.url("empty")])
        .current_dir(&dir.0)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(b"On the first Monday of the month of April\n")
        .unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"e first Mon|day");
}

/// A parallel transfer tried again waits its `--retry-delay` first, as a
/// serial one does.
#[test]
fn a_parallel_retry_waits_its_delay() {
    let dir = Scratch::new("retry-parallel");
    let args = [
        "-s",
        "--parallel",
        "--retry",
        "1",
        "--retry-all-errors",
        "--retry-delay",
        "1",
        "-w",
        "%{num_retries}",
    ];
    let missing = dir.url("missing");
    let start = std::time::Instant::now();
    let run = curl(&dir, &[&args[..], &[&missing]].concat());
    let took = start.elapsed();
    assert_eq!(run.code, 37);
    assert_eq!(run.stdout, b"1");
    assert!(took >= std::time::Duration::from_millis(900), "{took:?}");
}

/// `--url @file` reads URLs from a file, one a line, comments and blank
/// lines left out; each is saved as `-O` names it, and never globbed.
#[test]
fn reads_urls_from_a_file() {
    let dir = Scratch::new("url-file");
    std::fs::create_dir(dir.0.join("src")).unwrap();
    std::fs::create_dir(dir.0.join("out")).unwrap();
    dir.write("src/a", b"A");
    dir.write("src/b{1,2}", b"B");
    let urls = format!(
        "{}\n\n  # not one\n{}\n",
        dir.url("src/a"),
        dir.url("src/b{1,2}")
    );
    dir.write("urls", urls.as_bytes());
    let run = curl(&dir, &["--url", "@urls", "--output-dir", "out"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(dir.read("out/a"), b"A");
    assert_eq!(dir.read("out/b{1,2}"), b"B");
    let run = curl(&dir, &["--url", "@missing"]);
    assert_eq!(run.code, 26);
    assert!(
        run.stderr
            .starts_with("curl: option --url: error encountered when reading a file\n"),
        "{}",
        run.stderr
    );
}

/// `-K` reads options from a file as they are met, one file naming the
/// next; an error in one is reported at each level that read it.
#[test]
fn reads_options_from_files() {
    let dir = Scratch::new("config");
    dir.write("in", b"data");
    // Quoted, a backslash escapes what follows it.
    let inner = format!("output = \"{}\"\n", dir.path("out").replace('\\', "\\\\"));
    dir.write("inner", inner.as_bytes());
    let outer = format!(
        "# a comment\nurl {}\n-K {}\n",
        dir.url("in"),
        dir.path("inner")
    );
    dir.write("outer", outer.as_bytes());
    let run = curl(&dir, &["-K", &dir.path("outer")]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(dir.read("out"), b"data");
    // Comments and blank lines are counted, as C counts them. Short
    // names keep the messages from being wrapped.
    dir.write("bad", b"\n# no\nfail\n--bogus\n");
    dir.write("cfg", b"fail\nconfig=bad\n");
    let run = curl(&dir, &["--config", "cfg", &dir.url("in")]);
    assert_eq!(run.code, 2);
    // The hint after names the manual if the build has it.
    let lines: Vec<&str> = run.stderr.lines().take(3).collect();
    assert_eq!(
        lines,
        [
            "curl: bad:4 config file option '--bogus' is unknown",
            "curl: cfg:2 config file option 'config' found an unknown config option",
            "curl: option --config: found an unknown config option",
        ]
    );
}

#[test]
fn downloads_to_a_file_or_standard_output() {
    let s = Scratch::new("download");
    s.write("f", b"hello\n");
    let r = curl(&s, &["-s", "-o", "out", &s.url("f")]);
    assert_eq!((r.code, &r.stdout[..], &r.stderr[..]), (0, &b""[..], ""));
    assert_eq!(s.read("out"), b"hello\n");
    // Two URLs to standard output, one after the other (test 202).
    let r = curl(&s, &["-s", &s.url("f"), &s.url("f")]);
    assert_eq!(r.stdout, b"hello\nhello\n");
    // `--out-null` writes nothing anywhere.
    let r = curl(&s, &["-s", "--out-null", &s.url("f")]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b""[..]));
}

/// A successful transfer that wrote nothing still leaves its output
/// file, empty (`post_output_handling`); a failed one leaves none.
#[test]
fn an_empty_download_leaves_an_empty_file() {
    let s = Scratch::new("empty");
    s.write("f", b"");
    let r = curl(&s, &["-s", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"");
    let r = curl(&s, &["-s", "-o", "none", &s.url("missing")]);
    assert_eq!(r.code, 37);
    assert!(!s.exists("none"));
}

/// A file a time condition rules out leaves the output file as it was,
/// not even emptied (test 1424 over HTTP).
#[test]
fn an_unmet_time_condition_leaves_the_output_alone() {
    let s = Scratch::new("timecond");
    s.write("f", b"new");
    s.write("out", b"original");
    let r = curl(&s, &["-s", "-z", "1 jan 2100", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"original");
    let r = curl(&s, &["-s", "-z", "1 jan 2000", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"new");
}

/// The result line, with the library's reason, muted by `--silent`
/// unless `--show-error`.
#[test]
fn reports_a_failure() {
    let s = Scratch::new("failure");
    let r = curl(&s, &["--no-progress-meter", &s.url("missing")]);
    assert_eq!(r.code, 37);
    let line = format!("curl: (37) Could not open file {}\n", s.shown("missing"));
    assert_eq!(r.stderr, line);
    let r = curl(&s, &["-s", &s.url("missing")]);
    assert_eq!((r.code, &r.stderr[..]), (37, ""));
    let r = curl(&s, &["-sS", &s.url("missing")]);
    assert!(r.stderr.starts_with("curl: (37) "), "{:?}", r.stderr);
    // `%{onerror}` ends the output of a transfer that succeeded.
    s.write("f", b"x");
    let r = curl(&s, &["-s", "-o", "o", "-w", "a%{onerror}b", &s.url("f")]);
    assert_eq!(r.stdout, b"a");
    let r = curl(&s, &["-s", "-w", "a%{onerror}b", &s.url("missing")]);
    assert_eq!(r.stdout, b"ab");
    // The last transfer's result is the exit status.
    s.write("f", b"x");
    let r = curl(&s, &["-s", &s.url("missing"), &s.url("f")]);
    assert_eq!(r.code, 0);
}

/// `--netrc-file` names a file that must exist when the option is read.
#[test]
fn refuses_a_netrc_file_that_is_not_there() {
    let s = Scratch::new("netrc");
    let r = curl(&s, &["--netrc-file", "missing", &s.url("f")]);
    assert_eq!(r.code, 2);
    assert!(
        r.stderr.starts_with(
            "curl: The file 'missing' provided to --netrc-file does not exist\n\
             curl: option --netrc-file: is badly used here\n"
        ),
        "{}",
        r.stderr
    );
}

/// `--include` writes a file's header lines before its body.
#[test]
fn includes_headers() {
    let s = Scratch::new("include");
    s.write("f", b"hi");
    let r = curl(&s, &["-s", "-i", &s.url("f")]);
    let out = String::from_utf8(r.stdout).unwrap();
    assert!(
        out.starts_with("Content-Length: 2\r\nAccept-ranges: bytes\r\nLast-Modified: "),
        "{out:?}"
    );
    assert!(out.ends_with(" GMT\r\n\r\nhi"), "{out:?}");
}

/// `--continue-at` appends past a point, or past what the output file
/// holds already.
#[test]
fn resumes_into_the_output_file() {
    let s = Scratch::new("resume");
    s.write("f", b"0123456789");
    s.write("out", b"abc");
    let r = curl(&s, &["-s", "-C", "4", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"abc456789");
    // What is there is kept, whatever it holds.
    s.write("out", b"abc");
    let r = curl(&s, &["-s", "-C", "-", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"abc3456789");
    // From 0 is from the start: the file is written over.
    s.write("out", b"abc");
    let r = curl(&s, &["-s", "-C", "0", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"0123456789");
}

/// The meter says first where a transfer that does not start at 0 does:
/// for a range as for a resume point, the last bytes of a file from where
/// they start. An upload to a file, which has passed what it skips before
/// the meter is drawn, says nothing. Each as the C build says it.
#[test]
fn the_meter_says_where_a_file_s_transfer_starts() {
    let s = Scratch::new("meter-resume");
    s.write("f", b"0123456789");
    let (from, to) = (s.url("f"), s.url("up"));
    for (args, said) in [
        (&["-C", "3", &from][..], Some("3")),
        (&["-r", "3-", &from], Some("3")),
        (&["-r", "1-4", &from], Some("1")),
        (&["-r", "-4", &from], Some("6")),
        (&["-r", "0-4", &from], None),
        (&["-C", "50", &from], Some("50")),
        (&["-C", "2", "-T", "f", &to], None),
        (&["-C", "-", "-T", "f", &to], None),
    ] {
        s.write("up", b"abcd");
        let r = curl(&s, &[&["-o", "out"], args].concat());
        let starts = r
            .stderr
            .strip_prefix("** Resuming transfer from byte position ");
        let starts = starts.map(|rest| rest.split_once('\n').unwrap().0);
        assert_eq!(starts, said, "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains("% Total"), "{args:?}: {}", r.stderr);
    }
}

/// An output file that cannot be created fails the transfer, with the
/// reason; one that cannot be opened to resume into fails setting it up,
/// which is still reported as the transfer's result.
#[test]
fn reports_an_output_it_cannot_open() {
    let s = Scratch::new("unwritable");
    s.write("f", b"x");
    let quiet = "--no-progress-meter";
    let r = curl(
        &s,
        &[quiet, "-o", "no/out", "-w", "<%{exitcode}>", &s.url("f")],
    );
    assert_eq!((r.code, &r.stdout[..]), (23, &b"<23>"[..]));
    assert!(
        r.stderr.starts_with(
            "Warning: Failed to open the file no/out: No such file or directory\ncurl: (23) "
        ),
        "{:?}",
        r.stderr
    );
    let args = [quiet, "-C", "4", "-o", "no/out", "-w", "<%{exitcode}>"];
    let r = curl(&s, &[&args[..], &[&s.url("f"), &s.url("f")]].concat());
    assert_eq!((r.code, &r.stdout[..]), (23, &b"<23>"[..]));
    assert!(
        r.stderr
            .starts_with("curl: cannot open 'no/out'\ncurl: (23) "),
        "{:?}",
        r.stderr
    );
}

/// Run the tool with `args`, in `dir`, its standard output going to
/// `stdout`; `None` is a pipe whose reader is gone before the tool starts.
/// Its one user runs on Linux alone.
#[cfg(target_os = "linux")]
fn curl_to(dir: &Scratch, args: &[&str], stdout: Option<&str>) -> Run {
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut cmd = Command::new(tool);
    cmd.arg("-q")
        .args(args)
        .current_dir(&dir.0)
        .stderr(std::process::Stdio::piped());
    match stdout {
        Some(path) => {
            let file = std::fs::File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
                .unwrap();
            cmd.stdout(file);
        }
        None => {
            // Closed here, not after the spawn, where the tool may already
            // have written into the pipe.
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            cmd.stdout(writer);
        }
    }
    let out = cmd.spawn().unwrap().wait_with_output().unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: out.stdout,
        stderr: messages(&out.stderr),
        err: out.stderr,
    }
}

/// Output goes through stdio's buffer, as C's `fwrite` sends it: a write
/// that does not fit the buffer is tried at once, and fails with the count
/// it got, while one that fits fails only when the buffer is written, at
/// the end of the transfer or at once with `--no-buffer`. As the C tool
/// does on a full device and a closed pipe. Linux only: macOS has no
/// `/dev/full`.
#[cfg(target_os = "linux")]
#[test]
fn reports_output_it_cannot_write_when_stdio_would() {
    let s = Scratch::new("stdio");
    // Over two of the device's 4096-byte blocks, under one piece of a
    // `file://` read; and less than a block.
    s.write("big", &[b'x'; 10000]);
    s.write("small", &[b'x'; 3000]);
    let (big, small) = (s.url("big"), s.url("small"));
    let full = Some("/dev/full");
    let short = "curl: (23) Failure writing output to destination, passed 10000 returned 0\n";
    let at_close = "curl: curl: (23) Failed writing body\n";
    let at_flush = "curl: Failed writing body\n";
    let flushed = "curl: (23) client returned ERROR on write of 3000 bytes\n";
    // stdio's buffer: the device's block size, at most `BUFSIZ`.
    let block = std::fs::metadata("/dev/full").unwrap().blksize().min(8192);
    let headed = format!(
        "curl: (23) Failure writing output to destination, passed 10000 returned {}\n",
        block - 93
    );
    let cases: [(&[&str], Option<&str>, &str); 10] = [
        (&["-o", "/dev/full", &big], None, short),
        (&[&big], full, short),
        (&["-N", "-o", "/dev/full", &big], None, short),
        (&["-o", "/dev/full", &small], None, at_close),
        (&[&small], full, at_flush),
        (&[&small], None, at_flush),
        (&["-N", "-o", "/dev/full", &small], None, flushed),
        (&["-N", &small], full, flushed),
        // Header lines shown are written unchecked, into the buffer: the
        // body fills the rest of it, less their 93 bytes, and fails as it
        // is written.
        (&["-i", "-o", "/dev/full", &small], None, at_close),
        (&["-i", &big], full, &headed),
    ];
    for (args, stdout, want) in cases {
        let r = curl_to(&s, &[&["-sS"], args].concat(), stdout);
        assert_eq!((r.code, &r.stderr[..]), (23, want), "{args:?}");
    }
    // The failure at close is the transfer's result.
    let w = s.path("w");
    let r = curl_to(
        &s,
        &["-sS", "-o", "/dev/full", "-w", "%{exitcode}", &small],
        Some(&w),
    );
    assert_eq!((r.code, &r.stderr[..]), (23, at_close));
    assert_eq!(s.read("w"), b"23");
}

/// An output file whose every write goes but whose close fails is a
/// write error: C's tool says so when `fclose` fails (`post_per_transfer`,
/// "Failed writing body").
///
/// It needs a file system that takes writes and fails the close of a file
/// they did not fit, which sshfs does: it sends its writes without
/// waiting for the answers and reports their failure when the file is
/// closed. The test runs only when `CURL_TEST_CLOSE_FAILS_DIR` names a
/// directory on such a mount; it fills the mount, so the mount must be
/// small. As root, then as the user who runs the tests:
///
/// ```text
/// mkdir -p /tmp/small /tmp/late
/// mount -t tmpfs -o size=64k,uid=$(id -u),gid=$(id -g) tmpfs /tmp/small
/// sshfs localhost:/tmp/small /tmp/late    # a key for localhost in ssh's agent
/// CURL_TEST_CLOSE_FAILS_DIR=/tmp/late cargo test -p curl-tool --test transfers close_fails
/// fusermount -u /tmp/late; umount /tmp/small
/// ```
#[test]
fn reports_an_output_whose_close_fails() {
    use std::io::Write as _;
    let Some(dir) = std::env::var_os("CURL_TEST_CLOSE_FAILS_DIR") else {
        eprintln!("CURL_TEST_CLOSE_FAILS_DIR is not set: not run");
        return;
    };
    let dir = PathBuf::from(dir);
    let name = |what: &str| dir.join(format!("curl-tool-{}-{what}", std::process::id()));
    // Fill the mount: a filler whose close fails did not fit.
    let mut fillers = Vec::new();
    loop {
        assert!(
            fillers.len() < 4096,
            "the mount takes over 16 MiB: too large"
        );
        let path = name(&format!("fill{}", fillers.len()));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&[b'f'; 4096]).unwrap();
        fillers.push(path);
        // `sync_all` reports what the close would.
        if f.sync_all().is_err() {
            break;
        }
    }
    let s = Scratch::new("close-fails");
    // Under stdio's buffer, the mount's 4096-byte block: written at the
    // close in one write, which goes, as nothing failed before it. A body
    // written in more than one would fail at its second, sshfs reporting
    // there the failure of the first.
    s.write("small", &[b'x'; 3000]);
    let out = name("out");
    let r = curl(&s, &["-sS", "-o", out.to_str().unwrap(), &s.url("small")]);
    for path in fillers.iter().chain([&out]) {
        std::fs::remove_file(path).unwrap();
    }
    assert_eq!(
        (r.code, &r.stderr[..]),
        (23, "curl: curl: (23) Failed writing body\n")
    );
}

/// `--skip-existing` leaves an output file there alone, and says so when
/// tracing; `--write-out` is still written.
#[test]
fn skips_an_existing_output_file() {
    let s = Scratch::new("skip");
    s.write("f", b"new");
    s.write("out", b"old");
    let r = curl(
        &s,
        &[
            "--trace-ascii",
            "t",
            "--skip-existing",
            "-o",
            "out",
            "-w",
            "[%{exitcode}]",
            &s.url("f"),
        ],
    );
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"old");
    assert_eq!(r.stderr, "Note: skips transfer, \"out\" exists locally\n");
    assert_eq!(r.stdout, b"[0]");
    // Without tracing, nothing is said.
    let r = curl(&s, &["--skip-existing", "-o", "out", &s.url("f")]);
    assert_eq!((r.code, &r.stderr[..]), (0, ""));
    // Its options are set all the same: one refused is its result, which
    // nothing is said of but by `--write-out`.
    let bad = ["--skip-existing", "-o", "out", "--interface", "if!"];
    let r = curl(
        &s,
        &[&bad[..], &["-w", "[%{exitcode}]", &s.url("f")]].concat(),
    );
    assert_eq!(
        (r.code, &r.stderr[..], &r.stdout[..]),
        (43, "", &b"[43]"[..])
    );
    let r = curl(
        &s,
        &[&bad[..], &["-o", "new", &s.url("f"), &s.url("f")]].concat()[1..],
    );
    assert!(r.stderr.contains("(43)"), "{}", r.stderr);
}

/// `--remote-time` gives the output file the source's modification time.
#[cfg(unix)]
#[test]
fn keeps_the_remote_time() {
    let s = Scratch::new("time");
    s.write("f", b"x");
    let then = SystemTime::UNIX_EPOCH + Duration::from_secs(946_728_000);
    std::fs::File::options()
        .write(true)
        .open(s.0.join("f"))
        .unwrap()
        .set_modified(then)
        .unwrap();
    let r = curl(&s, &["-s", "--remote-time", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    let meta = std::fs::metadata(s.0.join("out")).unwrap();
    assert_eq!((meta.mtime(), meta.atime()), (946_728_000, 946_728_000));
    let r = curl(&s, &["-s", "-o", "plain", &s.url("f")]);
    assert_eq!(r.code, 0);
    assert_ne!(
        std::fs::metadata(s.0.join("plain")).unwrap().mtime(),
        946_728_000
    );
}

/// `--remote-time` dates only a file the transfer opened: an output a
/// time condition left alone keeps its time, as its bytes. C's tool
/// gives it the source's time by name all the same.
#[cfg(unix)]
#[test]
fn the_remote_time_dates_only_a_file_the_transfer_opened() {
    let s = Scratch::new("time-unmet");
    s.write("f", b"x");
    s.write("out", b"mine");
    let date = |name: &str, secs: u64| {
        std::fs::File::options()
            .write(true)
            .open(s.0.join(name))
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    };
    date("f", 946_728_000);
    date("out", 1_577_836_800);
    let args = ["-s", "-R", "-z", "1 jan 2100", "-o", "out", &s.url("f")];
    let r = curl(&s, &args);
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"mine");
    let meta = std::fs::metadata(s.0.join("out")).unwrap();
    assert_eq!(meta.mtime(), 1_577_836_800);
    // Met, the file is written and dated.
    let r = curl(
        &s,
        &["-s", "-R", "-z", "1 jan 1990", "-o", "out", &s.url("f")],
    );
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"x");
    assert_eq!(
        std::fs::metadata(s.0.join("out")).unwrap().mtime(),
        946_728_000
    );
}

/// `--upload-file` writes the file to the URL's path; `-C -` appends what
/// the target lacks.
#[test]
fn uploads_a_file() {
    let s = Scratch::new("upload");
    s.write("src", b"0123456789");
    let r = curl(&s, &["-s", "-T", "src", &s.url("dst")]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b""[..]));
    assert_eq!(s.read("dst"), b"0123456789");
    s.write("dst", b"0123");
    let r = curl(
        &s,
        &[
            "-s",
            "-C",
            "-",
            "-T",
            "src",
            &s.url("dst"),
            "-w",
            "%{size_upload}",
        ],
    );
    assert_eq!((r.code, &r.stdout[..]), (0, &b"6"[..]));
    assert_eq!(s.read("dst"), b"0123456789");
    // `-T ""` uploads nothing: a download.
    let r = curl(&s, &["-s", "-T", "", &s.url("src")]);
    assert_eq!(r.stdout, b"0123456789");
}

/// On Windows the command line is read in the ANSI code page, as C's tool
/// reads `main`'s `argv` without `UNICODE`, and so are the files it
/// names: an output named with an accent is the file of that name, not
/// one named by its UTF-8 bytes read in the code page. The Unicode build
/// (`ENABLE_UNICODE`) reads `wmain`'s in UTF-8 and opens names as UTF-8:
/// a name outside the code page is the file of that name too, where the
/// other build reads it as question marks.
#[cfg(windows)]
#[test]
fn names_files_as_the_build_reads_them() {
    let s = Scratch::new("names");
    s.write("src", b"x");
    let r = curl(&s, &["-s", "-o", "caf\u{e9}", &s.url("src")]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(s.exists("caf\u{e9}"));
    assert!(!s.exists("caf\u{c3}\u{a9}"));
    let wide = "\u{6f22}\u{5b57}\u{1f600}";
    let r = curl(&s, &["-s", "-o", wide, &s.url("src")]);
    if cfg!(feature = "unicode") {
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert_eq!(s.read(wide), b"x");
    } else {
        // What becomes of the question marks is C's sanitizing of a name
        // on Windows, not this test's subject.
        assert!(!s.exists(wide));
    }
}

/// On Windows a name in a configuration file is its bytes, as the C
/// tool reads them, opened as the build opens names: the ANSI code page's
/// `é` names `café`; in the Unicode build it is no UTF-8, which C's
/// conversion refuses (`EINVAL`), so the output does not open, and UTF-8's
/// names the file.
#[cfg(windows)]
#[test]
fn reads_a_configuration_s_names_as_the_build_does() {
    let s = Scratch::new("cfg-names");
    s.write("src", b"x");
    s.write("ansi.cfg", b"output = \"k-caf\xe9\"\n");
    s.write("utf8.cfg", "output = \"k-\u{6f22}\"\n".as_bytes());
    let r = curl(&s, &["-sS", "-K", "ansi.cfg", &s.url("src")]);
    if cfg!(feature = "unicode") {
        assert_eq!(r.code, 23, "{}", r.stderr);
        assert!(!s.exists("k-caf\u{e9}"));
    } else {
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert_eq!(s.read("k-caf\u{e9}"), b"x");
    }
    let r = curl(&s, &["-sS", "-K", "utf8.cfg", &s.url("src")]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let want = if cfg!(feature = "unicode") {
        "k-\u{6f22}"
    } else {
        "k-\u{e6}\u{bc}\u{a2}"
    };
    assert_eq!(s.read(want), b"x");
}

/// On Windows the environment is read in the ANSI code page in either
/// build, as C's `curl_getenv` reads it (`GetEnvironmentVariableA`): a
/// `CURL_HOME` with an accent names its directory in the build without
/// Unicode, and in the Unicode build is no UTF-8, so its `.curlrc` is not
/// found, as Microsoft's curl.exe does not find it.
#[cfg(windows)]
#[test]
fn reads_the_environment_in_the_ansi_code_page() {
    let s = Scratch::new("env-names");
    s.write("src", b"x");
    let home = s.0.join("hom\u{e9}");
    std::fs::create_dir(&home).unwrap();
    std::fs::write(home.join(".curlrc"), "write-out = \"rc\\n\"\n").unwrap();
    let empty = s.0.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut cmd = Command::new(tool);
    cmd.args(["-s", &s.url("src")]).current_dir(&s.0);
    for var in ["XDG_CONFIG_HOME", "HOME", "USERPROFILE", "APPDATA"] {
        cmd.env(var, &empty);
    }
    cmd.env("CURL_HOME", &home);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let want: &[u8] = if cfg!(feature = "unicode") {
        b"x"
    } else {
        b"xrc\n"
    };
    assert_eq!(out.stdout, want);
}

/// On Windows a body written to a console goes to it as UTF-16, as C's
/// tool writes it there (`win_console`): its UTF-8 shows as the
/// characters it is, whatever the console's code page.
#[cfg(windows)]
#[test]
fn writes_a_body_to_a_console_as_utf16() {
    let s = Scratch::new("console");
    let text = "caf\u{e9} \u{20ac}1";
    s.write("src", text.as_bytes());
    let screen = curl_os::terminal::ScreenBuffer::new().unwrap();
    let stdout = screen.handle().try_clone_to_owned().unwrap();
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let status = Command::new(tool)
        .args(["-q", "-s", &s.url("src")])
        .stdout(std::process::Stdio::from(stdout))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    let want: Vec<u16> = text.encode_utf16().collect();
    let got = screen.read(want.len()).unwrap();
    assert_eq!(String::from_utf16_lossy(&got), text);
}

/// On Windows a message goes to a console through the C library's text
/// mode, which reads it in the ANSI code page in either build and writes
/// it in the console's own code page, what that lacks becoming its best
/// fit or `?`: in the Unicode build a name from the command line is UTF-8
/// there, and shows as its bytes read in the ANSI code page and fitted to
/// the console's, as C's curl.exe and Microsoft's show it.
#[cfg(windows)]
#[test]
fn writes_a_message_to_a_console_in_the_ansi_code_page() {
    let s = Scratch::new("console-err");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let args = [
        "-q",
        "-sS",
        "--cacert",
        "\u{6f22}\u{5b57}-caf\u{e9}.pem",
        "https://127.0.0.1:1/",
    ];
    let piped = Command::new(&tool)
        .args(args)
        .current_dir(&s.0)
        .output()
        .unwrap();
    let line = piped.stderr.split(|&b| b == b'\r').next().unwrap();
    let name: &[u8] = if cfg!(feature = "unicode") {
        "\u{6f22}\u{5b57}-caf\u{e9}".as_bytes()
    } else {
        b"??-caf\xe9"
    };
    assert!(line.windows(name.len()).any(|w| w == name), "{line:x?}");
    let screen = curl_os::terminal::ScreenBuffer::new().unwrap();
    let stderr = screen.handle().try_clone_to_owned().unwrap();
    let status = Command::new(&tool)
        .args(args)
        .current_dir(&s.0)
        .stderr(std::process::Stdio::from(stderr))
        .status()
        .unwrap();
    assert_eq!(status.code(), piped.status.code());
    let mut wide = vec![0u16; line.len()];
    let n = curl_os::terminal::ansi_to_wide(line, &mut wide);
    let page = curl_os::terminal::console_page();
    let mut paged = vec![0u8; 4 * n];
    let m = curl_os::terminal::wide_to_page(page, &wide[..n], &mut paged);
    let mut want = vec![0u16; m];
    let k = curl_os::terminal::page_to_wide(page, &paged[..m], &mut want);
    want.truncate(k);
    let got = screen.read(want.len()).unwrap();
    assert_eq!(
        String::from_utf16_lossy(&got),
        String::from_utf16_lossy(&want)
    );
}

/// On Windows a `.curlrc` beside the program is read when none is found
/// in the user's directories, the program's directory named in the ANSI
/// code page as C names it (`GetModuleFileName`), here with an accent;
/// in the Unicode build in UTF-8, here with characters outside the code
/// page, which the other build reads as question marks.
#[cfg(windows)]
#[test]
fn reads_the_configuration_beside_the_program() {
    let s = Scratch::new("beside");
    s.write("src", b"x");
    let home = s.0.join("home");
    std::fs::create_dir(&home).unwrap();
    let dir = s.0.join(if cfg!(feature = "unicode") {
        "\u{6f22}\u{5b57}"
    } else {
        "caf\u{e9}"
    });
    std::fs::create_dir(&dir).unwrap();
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    std::fs::copy(&tool, dir.join("curl.exe")).unwrap();
    std::fs::write(dir.join(".curlrc"), "write-out = \"beside\\n\"\n").unwrap();
    let mut cmd = Command::new(dir.join("curl.exe"));
    cmd.args(["-s", &s.url("src")]).current_dir(&s.0);
    for var in [
        "CURL_HOME",
        "XDG_CONFIG_HOME",
        "HOME",
        "USERPROFILE",
        "APPDATA",
    ] {
        cmd.env(var, &home);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(out.stdout, b"xbeside\n");
}

/// An upload of `name` to `url` under `--max-time 1`, its input `abc` at
/// once and `def` 1.5 s later from a writer that then holds it open for
/// 6 s: how long the tool took, its exit code and what it wrote to
/// standard error. `name` is `-` for standard input, `.` for it read
/// without blocking, or a FIFO the writer opens.
#[cfg(unix)]
fn upload_held_open(s: &Scratch, name: &str, url: &str) -> (Duration, Option<i32>, String) {
    use std::io::Write as _;
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let stdin = if matches!(name, "-" | ".") {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    };
    let start = std::time::Instant::now();
    let mut child = Command::new(tool)
        .args(["-q", "-sS", "-m", "1", "-T", name, url])
        .current_dir(&s.0)
        .stdin(stdin)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut input: Box<dyn std::io::Write + Send> = match child.stdin.take() {
        Some(pipe) => Box::new(pipe),
        None => Box::new(
            std::fs::OpenOptions::new()
                .write(true)
                .open(s.path(name))
                .unwrap(),
        ),
    };
    let writer = std::thread::spawn(move || {
        input.write_all(b"abc").unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        // The tool may have gone by then.
        match input.write_all(b"def") {
            Ok(()) => std::thread::sleep(Duration::from_secs(6)),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe),
        }
    });
    let out = child.wait_with_output().unwrap();
    let took = start.elapsed();
    writer.join().unwrap();
    (took, out.status.code(), messages(&out.stderr))
}

/// Under `--max-time`, a read of the upload waits for input no longer
/// than the time left, and once it is spent aborts the transfer, which
/// fails as out of time (exit 28) with what was read before: the late
/// part is never read (`tool_read_cb`, upstream afcfc693e7). Standard
/// input, read blocking or not, and a named file alike; the tool is done
/// as its time is, not when the late part comes or its writer lets go.
/// Windows has no FIFO, and C's tool waits for no input there.
#[cfg(unix)]
#[test]
fn an_upload_ends_once_its_time_is_up() {
    let s = Scratch::new("upload-max-time");
    let made = Command::new("mkfifo").arg(s.path("fifo")).status().unwrap();
    assert!(made.success());
    for name in ["-", ".", "fifo"] {
        let (took, code, err) = upload_held_open(&s, name, &s.url("dst"));
        assert_eq!(s.read("dst"), b"abc", "{name}");
        assert_eq!(code, Some(28), "{name}");
        // C's tool draws its meter for `.` under `-s` (DIVERGENCE.md).
        assert!(
            err.ends_with("curl: (28) Timeout was reached\n"),
            "{name}: {err}"
        );
        // Before the late part comes, 1.5 s in.
        assert!(took < Duration::from_millis(1400), "{name}: {took:?}");
    }
}

/// The same over HTTP, whose upload of unknown size is chunked: the
/// transfer is abandoned with the chunk read before, and the last chunk,
/// which would tell the server the body is whole, is never sent. Windows
/// has no FIFO, and C's tool waits for no input there.
#[cfg(unix)]
#[test]
fn an_upload_out_of_time_is_not_ended_as_whole() {
    use std::io::Read as _;
    let s = Scratch::new("upload-max-time-http");
    let made = Command::new("mkfifo").arg(s.path("fifo")).status().unwrap();
    assert!(made.success());
    for name in ["-", ".", "fifo"] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/dst", listener.local_addr().unwrap());
        // What came on the one connection until the tool closed it, the
        // body asked for once the request's head is in.
        let server = std::thread::spawn(move || {
            use std::io::Write as _;
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = peer.read(&mut buf).unwrap();
                assert_ne!(n, 0, "{}", String::from_utf8_lossy(&got));
                got.extend_from_slice(&buf[..n]);
            }
            peer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
            // What came before a reset is kept.
            if let Err(e) = peer.read_to_end(&mut got) {
                assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
            }
            got
        });
        let (took, code, err) = upload_held_open(&s, name, &url);
        let got = String::from_utf8(server.join().unwrap()).unwrap();
        assert_eq!(code, Some(28), "{name}: {got}");
        // C's tool draws its meter for `.` under `-s` (DIVERGENCE.md).
        assert!(
            err.ends_with("curl: (28) Timeout was reached\n"),
            "{name}: {err}"
        );
        assert!(
            got.contains("Transfer-Encoding: chunked\r\n"),
            "{name}: {got}"
        );
        assert!(got.ends_with("\r\n\r\n3\r\nabc\r\n"), "{name}: {got}");
        assert!(took < Duration::from_millis(1400), "{name}: {took:?}");
    }
}

/// A file that opens but cannot be read fails its upload with a read
/// error; C sends nothing and succeeds. A deliberate difference from C
/// (DIVERGENCE.md), so this test fails on its tool.
#[test]
fn an_upload_that_cannot_be_read_fails() {
    let s = Scratch::new("unreadable");
    std::fs::create_dir(s.0.join("dir")).unwrap();
    let r = curl(&s, &["-s", "-T", "dir", &s.url("dst"), "-w", "%{exitcode}"]);
    assert_eq!((r.code, &r.stdout[..]), (26, &b"26"[..]));
}

/// A file of lines that opens but cannot be read, a directory named by
/// `-K`, `--url @`, `-H @`, `--proxy-header @` or `-F ...;headers=@`,
/// fails as a line too long to read fails there: an error reading a file,
/// or a bad use of `-F`. C reads it as empty and goes on. A deliberate
/// difference from C (DIVERGENCE.md), so this test fails on its tool.
/// Windows opens no directory as a file: C's handling of a file that
/// does not open applies there, the same error for all but `-F`, whose
/// headers file is passed over, as both tools pass it.
#[test]
fn a_file_of_lines_that_cannot_be_read_fails() {
    let s = Scratch::new("unreadable-lines");
    std::fs::create_dir(s.0.join("dir")).unwrap();
    s.write("src", b"x");
    let src = s.url("src");
    for named in [
        ["-K", "dir"],
        ["--url", "@dir"],
        ["-H", "@dir"],
        ["--proxy-header", "@dir"],
    ] {
        let r = curl(&s, &[&named[..], &["-s", "-o", "out", &src]].concat());
        assert_eq!(r.code, 26, "{named:?}");
    }
    let r = curl(&s, &["-F", "a=b;headers=@dir", "-o", "out", &src]);
    if cfg!(windows) {
        assert_eq!(r.code, 0, "{}", r.stderr);
        return;
    }
    assert_eq!(r.code, 2);
    assert!(
        r.stderr.starts_with(
            "curl: Failed to read field headers\ncurl: option -F: is badly used here\n"
        ),
        "{}",
        r.stderr
    );
}

/// Header lines `-i` cannot write fail the transfer though no body write
/// follows to fail: those writes are not checked, and the output they
/// are held in fails to be written when it is closed. Windows has no
/// device whose writes fail.
#[cfg(unix)]
#[test]
fn an_included_header_that_cannot_be_written_fails() {
    let s = Scratch::new("headerfull");
    s.write("empty", b"");
    let w = "[%{exitcode}]";
    let r = curl(
        &s,
        &["-s", "-i", "-o", "/dev/full", &s.url("empty"), "-w", w],
    );
    assert_eq!((r.code, &r.stdout[..]), (23, &b"[23]"[..]));
}

/// An upload that cannot be opened stops everything, with C's hint and
/// its result line.
#[test]
fn reports_an_upload_it_cannot_open() {
    let s = Scratch::new("unopened");
    let r = curl(&s, &["-T", "nosuch", &s.url("dst"), "-w", "<%{exitcode}>"]);
    assert_eq!(r.code, 26);
    // The hint names the manual where the build has one.
    let (hint, result) = r.stderr.split_once('\n').unwrap();
    assert_eq!(hint, "curl: cannot open 'nosuch'");
    assert!(result.starts_with("curl: try 'curl --help' "), "{result:?}");
    assert!(result.contains("\ncurl: (26) "), "{result:?}");
    assert_eq!(r.stdout, b"<26>");
    assert!(!s.exists("dst"));
}

/// Options for a URL that is not there, and an operation without a URL
/// after the transfers before it ran.
#[test]
fn checks_urls_as_it_reaches_them() {
    let s = Scratch::new("urls");
    s.write("f", b"x");
    let r = curl(&s, &["-s", &s.url("f"), "-o", "a", "-o", "b"]);
    assert_eq!(r.code, 0);
    let r = curl(&s, &[&s.url("f"), "-o", "a", "-o", "b"]);
    assert!(
        r.stderr
            .contains("Warning: Got more output options than URLs\n"),
        "{:?}",
        r.stderr
    );
    let r = curl(&s, &["-s", "-o", "first", &s.url("f"), "--next", "-s"]);
    assert_eq!(r.code, 2);
    assert_eq!(s.read("first"), b"x");
    assert!(
        r.stderr.starts_with("curl: (2) no URL specified\n"),
        "{:?}",
        r.stderr
    );
}

/// An operation with more output options than URLs leaves C's walk on
/// its last node, which has none: each operation after it warns and
/// runs nothing, and the run ends with the transfers' result (test 760).
#[test]
fn operations_after_more_outputs_than_urls_run_nothing() {
    let s = Scratch::new("stranded");
    s.write("f", b"x");
    let (f, gone) = (s.url("f"), s.url("gone"));
    let args = [
        "-o", "a", "-o", "b", &gone, "--next", "-o", "c", &f, "--next", &f,
    ];
    let r = curl(&s, &args);
    assert_eq!(r.code, 37);
    assert!(!s.exists("c"), "the operation after is not run");
    let warning = "Warning: Got more output options than URLs\n";
    assert_eq!(r.stderr.matches(warning).count(), 3, "{:?}", r.stderr);
    assert_eq!(r.stdout, b"", "nor the one after it");
}

/// `--trace-ascii` dumps the data to the trace file.
#[test]
fn traces_to_a_file() {
    let s = Scratch::new("trace");
    s.write("f", b"line\r\n");
    let r = curl(&s, &["-s", "--trace-ascii", "t", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0);
    let trace = messages(&s.read("t"));
    // Among libcurl's own lines.
    assert!(
        trace.contains("<= Recv data, 6 bytes (0x6)\n0000: line\n"),
        "{trace:?}"
    );
}

/// A trace option that changes the kind of trace says so; one that keeps
/// it does not.
#[test]
fn warns_of_trace_options_overridden() {
    let s = Scratch::new("overrides");
    s.write("f", b"x");
    let warned = |args: &[&str]| {
        let r = curl(
            &s,
            &[&["--no-progress-meter", "-o", "out"], args, &[&s.url("f")]].concat(),
        );
        assert_eq!(r.code, 0, "{args:?}");
        r.stderr
            .lines()
            .filter(|l| l.starts_with("Warning: "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let to_trace = "Warning: --trace overrides an earlier trace/verbose option";
    let to_ascii = "Warning: --trace-ascii overrides an earlier trace/verbose option";
    let to_verbose = "Warning: -v, --verbose overrides an earlier trace option";
    assert_eq!(warned(&["--trace", "t"]), [""; 0]);
    assert_eq!(warned(&["--trace", "t", "--trace", "t"]), [""; 0]);
    assert_eq!(warned(&["--trace-ascii", "t", "--trace", "t"]), [to_trace]);
    assert_eq!(warned(&["--trace", "t", "--trace-ascii", "t"]), [to_ascii]);
    assert_eq!(warned(&["-v", "--trace", "t"]), [to_trace]);
    assert_eq!(warned(&["--trace", "t", "-v"]), [to_verbose]);
    assert_eq!(warned(&["--trace-ascii", "t", "-v"]), [to_verbose]);
}

/// `--proto-default file` makes a path a URL (test 1146).
#[test]
fn takes_a_path_with_the_default_protocol() {
    let s = Scratch::new("default");
    s.write("f", b"x");
    let r = curl(&s, &["-s", "--proto-default", "file", &s.path("f")]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b"x"[..]));
    let r = curl(&s, &["-s", &s.path("f")]);
    assert_eq!(r.code, 3);
}

/// Binary output to a terminal is refused, unless asked for with
/// `--output -`; the debug build takes `CURL_ISATTY` for a terminal.
#[cfg(feature = "debug-hooks")]
#[test]
fn refuses_binary_output_to_a_terminal() {
    let s = Scratch::new("binary");
    s.write("bin", b"a\0b");
    let tty = [("CURL_ISATTY", "1")];
    let r = curl_env(&s, &[&s.url("bin")], &tty);
    assert_eq!(r.code, 23);
    assert!(
        r.stderr
            .starts_with("Warning: Binary output can mess up your terminal."),
        "{:?}",
        r.stderr
    );
    assert_eq!(r.stdout, b"");
    let r = curl_env(&s, &["-o", "-", &s.url("bin")], &tty);
    assert_eq!((r.code, &r.stdout[..]), (0, &b"a\0b"[..]));
}

/// A transfer to the terminal leaves nothing for one of a later `--next`
/// group, to a file: its headers are saved plain and its meter is drawn.
/// The C build saves them with the terminal's codes and draws none.
#[cfg(feature = "debug-hooks")]
#[test]
fn output_to_a_terminal_leaves_later_transfers_theirs() {
    let s = Scratch::new("tty-next");
    s.write("a", b"a\n");
    s.write("b", b"b\n");
    let out = s.path("out");
    let (a, b) = (s.url("a"), s.url("b"));
    let args = [&a, "--next", "-i", "-o", &out, &b];
    let r = curl_env(&s, &args, &[("CURL_ISATTY", "1")]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b"a\n"[..]));
    let saved = std::fs::read(&out).unwrap();
    assert!(saved.starts_with(b"Content-Length: 2\r\n"), "{saved:?}");
    assert!(saved.ends_with(b"\r\n\r\nb\n"), "{saved:?}");
    assert!(r.stderr.contains("% Total"), "{:?}", r.stderr);
}

/// On Windows standard output is a terminal when it is a character
/// device, as the C library's `isatty` tells it: binary output to `NUL`
/// is refused too, as C's curl.exe refuses it.
#[cfg(windows)]
#[test]
fn refuses_binary_output_to_a_character_device() {
    let s = Scratch::new("binary-nul");
    s.write("bin", b"a\0b");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let nul = std::fs::File::options().write(true).open("NUL").unwrap();
    let out = Command::new(tool)
        .args(["-q", &s.url("bin")])
        .stdout(nul)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(23), "{stderr}");
    assert!(
        stderr.starts_with("Warning: Binary output can mess up your terminal."),
        "{stderr}"
    );
}

/// A refused pattern is shown with a caret under its column; one with no
/// column is shown alone.
#[test]
fn reports_a_bad_pattern() {
    let s = Scratch::new("badglob");
    let r = curl(&s, &["h/[2-]"]);
    assert_eq!(r.code, 3);
    assert_eq!(
        r.stderr,
        "curl: (3) bad range in position 6:\nh/[2-]\n     ^\n"
    );
    let r = curl(&s, &[&format!("h/{}", "{a,b}".repeat(64))]);
    assert_eq!((r.code, &r.stderr[..]), (3, "curl: (3) range overflow\n"));
}

/// `--progress-bar` fills the terminal's width but for the percentage,
/// from 20 columns to 400, and ends its line after the transfer; a
/// transfer that never started draws no bar and ends no line.
#[test]
fn draws_a_progress_bar() {
    let s = Scratch::new("bar");
    s.write("f", &[b'x'; 1000]);
    let bar = |columns: &str| {
        let env = [("COLUMNS", columns)];
        let r = curl_env(&s, &["-#", &s.url("f"), "-o", &s.path("out")], &env);
        assert_eq!(r.code, 0, "{}", r.stderr);
        r.stderr
    };
    let line = |hashes: usize| format!("\r{} 100.0%\n", "#".repeat(hashes));
    assert_eq!(bar("30"), line(23));
    assert_eq!(bar("500"), line(393));
    let r = curl_env(&s, &["-#", &s.url("missing")], &[("COLUMNS", "30")]);
    assert_eq!(r.code, 37);
    let want = format!("curl: (37) Could not open file {}\n", s.shown("missing"));
    assert_eq!(r.stderr, want);
}

/// A configuration file's argument that starts with a single quote, or
/// is followed by more than a comment, is warned of.
#[test]
fn warns_of_a_config_argument_likely_wrong() {
    let s = Scratch::new("cfgwarn");
    s.write("f", b"x");
    s.write("cfg", b"header: 'a b' c\n");
    let r = curl_env(&s, &["-K", "cfg", &s.url("f")], &[("COLUMNS", "500")]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.starts_with(
            "Warning: cfg:1 Option 'header' uses argument with leading single quote. \
             It is probably a mistake. Consider double quotes.\n\
             Warning: cfg:1 Option 'header' uses argument with unquoted whitespace. \
             This may cause side-effects. Consider double quotes.\n"
        ),
        "{}",
        r.stderr
    );
}

/// `--location` and `--follow` override each other, saying so.
#[test]
fn warns_of_redirect_options_overridden() {
    let s = Scratch::new("follow");
    s.write("f", b"x");
    let url = s.url("f");
    let warned = |args: &[&str]| {
        let r = curl(&s, args);
        assert_eq!(r.code, 0, "{}", r.stderr);
        r.stderr.lines().next().unwrap_or_default().to_owned()
    };
    assert_eq!(
        warned(&["--no-progress-meter", "--follow", "-L", &url]),
        "Warning: --location overrides --follow"
    );
    assert_eq!(
        warned(&["--no-progress-meter", "-L", "--follow", &url]),
        "Warning: --follow overrides --location"
    );
    assert_eq!(warned(&["--no-progress-meter", "-L", "-L", &url]), "");
    assert_eq!(
        warned(&["--no-progress-meter", "--follow", "--follow", &url]),
        ""
    );
}

/// A configuration file that does not open, one giving an argument to
/// an option that takes none, and one naming itself until the levels run
/// out, each fail the command line.
#[test]
fn refuses_bad_config_files() {
    let s = Scratch::new("badcfg");
    s.write("f", b"x");
    let url = s.url("f");
    let r = curl(&s, &["-K", "nope", &url]);
    assert_eq!(r.code, 26);
    assert!(
        r.stderr.starts_with(
            "curl: cannot read config from 'nope'\n\
             curl: option -K: error encountered when reading a file\n"
        ),
        "{}",
        r.stderr
    );
    s.write("extra", b"silent x\n");
    let r = curl(&s, &["-K", "extra", &url]);
    assert_eq!(r.code, 2);
    assert!(
        r.stderr
            .starts_with("curl: option -K: had unsupported trailing garbage\n"),
        "{}",
        r.stderr
    );
    s.write("empty", b"silent \"\"\n");
    let r = curl(&s, &["-K", "empty", &url]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b"x"[..]), "{}", r.stderr);
    s.write("self", b"-K self\n");
    let r = curl(&s, &["-K", "self", &url]);
    assert_eq!(r.code, 2);
    let mut want = String::from("curl: Max config file recursion level reached (5)\n");
    for _ in 0..5 {
        want.push_str("curl: self:1 config file option '-K' is badly used here\n");
    }
    want.push_str("curl: option -K: is badly used here\n");
    assert!(r.stderr.starts_with(&want), "{}", r.stderr);
}

/// Help asked for in a configuration file is shown, the topic after it
/// included, and the command line goes on; what else a file asks to be
/// shown is not, whatever follows it (test 748's `-h all`).
#[test]
fn shows_the_help_a_config_file_asks_for_and_goes_on() {
    let s = Scratch::new("helpcfg");
    s.write("f", b"x");
    let url = s.url("f");
    s.write("help", b"-h curl\n");
    let shown = curl(&s, &["-h", "curl"]);
    assert_eq!(shown.code, 0);
    let r = curl(&s, &["-sS", "-K", "help", &url]);
    assert_eq!((r.code, &r.stderr[..]), (0, ""));
    assert_eq!(r.stdout, [&shown.stdout[..], b"x"].concat());
    let r = curl(&s, &["-K", "help"]);
    assert_eq!(r.code, 2);
    assert_eq!(r.stdout, shown.stdout);
    assert!(
        r.stderr.starts_with("curl: (2) no URL specified\n"),
        "{}",
        r.stderr
    );
    s.write("others", b"-V x\n-M x\n");
    let r = curl(&s, &["-K", "others", &url]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b"x"[..]), "{}", r.stderr);
}

/// The default configuration file read is noted when tracing.
#[test]
fn notes_the_default_config_file() {
    let s = Scratch::new("curlrc");
    s.write("f", b"x");
    s.write(".curlrc", b"fail\n");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let out = Command::new(tool)
        .args(["-v", &s.url("f"), "-o", &s.path("out")])
        .current_dir(&s.0)
        .env("CURL_HOME", &s.0)
        .env("COLUMNS", "500")
        .output()
        .unwrap();
    let stderr = messages(&out.stderr);
    let want = format!("Note: Read config file from '{}'\n", s.path(".curlrc"));
    assert!(stderr.starts_with(&want), "{stderr}");
}

/// `-w @-` with nothing on standard input warns, and writes nothing.
#[test]
fn warns_of_an_empty_format_file() {
    let s = Scratch::new("emptyformat");
    s.write("f", b"x");
    let r = curl(&s, &["--no-progress-meter", "-w", "@-", &s.url("f")]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b"x"[..]));
    assert_eq!(r.stderr, "Warning: Failed to read <stdin>\n");
}

/// Without arguments the tool only says how to get help; with some but
/// no URL, it says there is none first.
#[test]
fn says_how_to_get_help_without_a_url() {
    let s = Scratch::new("nourl");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    // No configuration file is found to give one.
    let home = s.path("");
    // The hint names the manual where the build has one.
    for (args, said) in [(&[][..], ""), (&["-q"], "curl: (2) no URL specified\n")] {
        let out = Command::new(&tool)
            .args(args)
            .current_dir(&s.0)
            .env("HOME", &home)
            .env("CURL_HOME", &home)
            .env("XDG_CONFIG_HOME", &home)
            .output()
            .unwrap();
        let stderr = messages(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let hint = stderr
            .strip_prefix(said)
            .unwrap_or_else(|| panic!("{args:?}: {stderr}"));
        assert!(
            hint.starts_with("curl: try 'curl --help' ")
                && hint.ends_with(" for more information\n")
                && hint.matches('\n').count() == 1,
            "{args:?}: {stderr}"
        );
    }
}

/// `%{urlnum}` counts the URLs of the command line from 0.
#[test]
fn numbers_the_urls() {
    let s = Scratch::new("urlnum");
    s.write("f", b"x");
    let url = s.url("f");
    let w = "%{urlnum}\n";
    let r = curl(
        &s,
        &[
            "-s", "-o", NULL, "-w", w, &url, "-o", NULL, &url, "-o", NULL, &url,
        ],
    );
    assert_eq!((r.code, r.stdout), (0, as_text(b"0\n1\n2\n")));
}

/// With `--globoff` an output name is not read for patterns, so a name
/// with `#<name>` in it is taken as it is.
#[test]
fn takes_an_output_name_as_it_is_without_globbing() {
    let s = Scratch::new("globoff-name");
    s.write("f", b"x");
    let r = curl(&s, &["-s", "-g", &s.url("f"), "-o", "out#<a>"]);
    if cfg!(windows) {
        // Nor made fit for Windows, as C's curl.exe does not: Windows
        // refuses `<` and `>` in a name.
        assert_eq!(r.code, 23, "{}", r.stderr);
        assert!(!s.exists("out#_a_"));
    } else {
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert_eq!(s.read("out#<a>"), b"x");
    }
    let r = curl(&s, &["-s", &s.url("f"), "-o", "out2#<a>"]);
    assert_eq!(r.code, 43);
}

/// A transfer whose output cannot be named ends as one that ran and
/// failed (`setup_outfile` fails once the transfer exists): its error is
/// said after the reason, and `--write-out` is written; a pattern refused
/// says its own error. On Windows a name the debug build's
/// `CURL_FN_SANITIZE_BAD` refuses is one, and so is one
/// `CURL_FN_SANITIZE_OOM` runs out of memory for.
#[test]
fn a_transfer_with_no_output_name_ends_as_a_failure() {
    let s = Scratch::new("unnamed");
    s.write("f", b"x");
    let w = ["-w", "[%{exitcode}]"];
    let mut cases = vec![
        (
            vec!["-o", "#1"],
            s.url("{,f}"),
            vec![],
            23,
            "Warning: output glob produces empty string\n\
             curl: (23) Failed writing received data to disk/application\n",
            "[23]",
        ),
        (
            vec!["-O"],
            "http://127.0.0.1:1/a b/".to_owned(),
            vec![],
            3,
            "curl: Failed to extract a filename from the URL to use for storage\n\
             curl: (3) URL using bad/illegal format or missing URL\n",
            "[3]",
        ),
        (
            vec!["-o", "#<x>"],
            s.url("{f}"),
            vec![],
            43,
            "curl: (43) no glob exists with this name in position 4:\n#<x>\n   ^\n",
            "[43]",
        ),
    ];
    let bad = [("CURL_FN_SANITIZE_BAD", "1")];
    let oom = [("CURL_FN_SANITIZE_OOM", "1")];
    let invalid = "curl: (43) A libcurl function was given a bad argument\n";
    let given = format!("Warning: bad output filename\n{invalid}");
    let remote = format!("curl: bad output filename\n{invalid}");
    if cfg!(all(windows, feature = "debug-hooks")) {
        cases.extend([
            (
                vec!["-o", "a"],
                s.url("f"),
                bad.to_vec(),
                43,
                &given[..],
                "[43]",
            ),
            (
                vec!["-O"],
                s.url("f"),
                bad.to_vec(),
                43,
                &remote[..],
                "[43]",
            ),
            (
                vec!["-o", "a"],
                s.url("f"),
                oom.to_vec(),
                27,
                "curl: (27) Out of memory\n",
                "[27]",
            ),
        ]);
    }
    for (args, url, env, code, stderr, stdout) in cases {
        let mut all = vec!["--no-progress-meter"];
        all.extend(&args);
        all.extend(w);
        all.push(&url);
        let r = curl_env(&s, &all, &env);
        assert_eq!(
            (r.code, &r.stderr[..], &r.stdout[..]),
            (code, stderr, stdout.as_bytes()),
            "{args:?} {env:?}"
        );
    }
}

/// `--create-dirs` makes the directories of the `-D` file too.
#[test]
fn creates_the_header_file_directories() {
    let s = Scratch::new("dump-dirs");
    s.write("f", b"x");
    let r = curl(
        &s,
        &[
            "-s",
            "--create-dirs",
            "-D",
            "d/sub/h",
            "-o",
            NULL,
            &s.url("f"),
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(s.exists("d/sub/h"));
}

/// An upload to a URL whose path ends in `/` is saved under the file's
/// name.
#[test]
fn uploads_to_a_directory_under_the_file_s_name() {
    let s = Scratch::new("upload-dir");
    s.write("src", b"data");
    std::fs::create_dir(s.0.join("up")).unwrap();
    let r = curl(&s, &["-s", "-T", "src", &s.url("up/")]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(s.read("up/src"), b"data");
}

/// `-O` takes what the path has after its last slash, and after a
/// backslash after that, trailing ones left out; a path without a name
/// is `curl_response`. A URL without a scheme has one guessed.
#[test]
fn names_a_remote_file_after_the_url() {
    let s = Scratch::new("remote-names");
    for (url, name) in [
        ("http://127.0.0.1:1/a/b//", "b"),
        ("http://127.0.0.1:1/a\\b\\c", "c"),
        ("http://127.0.0.1:1/a/b\\c", "c"),
        ("http://127.0.0.1:1/x\\/z", "z"),
        ("http://127.0.0.1:1/a\\", "a"),
        ("http://127.0.0.1:1/", "curl_response"),
        ("127.0.0.1:1/name", "name"),
    ] {
        let r = curl(
            &s,
            &["-s", "-O", url, "-w", "%{filename_effective}|%{exitcode}"],
        );
        assert_eq!(
            (r.code, String::from_utf8(r.stdout).unwrap()),
            (7, format!("{name}|7")),
            "{url}"
        );
    }
}

/// Data is resumed only from a position past the start.
#[test]
fn data_from_the_start_is_no_resume() {
    let s = Scratch::new("data-resume");
    let r = curl(&s, &["-s", "-d", "x", "-C", "0", "http://127.0.0.1:1/"]);
    assert_eq!(r.code, 7);
    let r = curl(&s, &["-s", "-d", "x", "-C", "5", "http://127.0.0.1:1/"]);
    assert_eq!(r.code, 43);
}

/// `--no-clobber` saves to the first numbered name not taken, trying
/// as many as the debug build's `CURL_MAX_CLOBBER` allows.
#[cfg(feature = "debug-hooks")]
#[test]
fn numbers_a_file_not_to_clobber() {
    let s = Scratch::new("clobber");
    s.write("f", b"new");
    for taken in ["out.txt", "out-1.txt", "out-2.txt"] {
        s.write(taken, b"old");
    }
    let run = |max: &str| {
        curl_env(
            &s,
            &[
                "-s",
                "--no-clobber",
                "-o",
                "out.txt",
                &s.url("f"),
                "-w",
                "%{filename_effective}",
            ],
            &[("CURL_MAX_CLOBBER", max)],
        )
    };
    // With none free, the output keeps the name asked for.
    let r = run("3");
    assert_eq!((r.code, &r.stdout[..]), (23, &b"out.txt"[..]));
    assert!(!s.exists("out-3.txt"));
    let r = run("4");
    assert_eq!((r.code, &r.stdout[..]), (0, &b"out-3.txt"[..]));
    assert_eq!(s.read("out-3.txt"), b"new");
    assert_eq!(s.read("out.txt"), b"old");
    // One past C's limit is not taken: the default holds.
    let r = run("100001");
    assert_eq!((r.code, &r.stdout[..]), (0, &b"out-4.txt"[..]));
}

/// `--stderr` sends what goes to standard error to a file, or to
/// standard output for `-`.
#[test]
fn sends_standard_error_where_told() {
    let s = Scratch::new("stderr");
    let failed = "curl: (37) Could not open file ";
    let r = curl(&s, &["-sS", "--stderr", "err", &s.url("missing")]);
    assert_eq!((r.code, &r.stderr[..]), (37, ""));
    assert!(
        String::from_utf8(s.read("err"))
            .unwrap()
            .starts_with(failed)
    );
    let r = curl(&s, &["-sS", "--stderr", "-", &s.url("missing")]);
    assert_eq!((r.code, &r.stderr[..]), (37, ""));
    assert!(String::from_utf8(r.stdout).unwrap().starts_with(failed));
    assert!(!s.exists("-"));
}

/// The bar of an upload resumed where the file it adds to ends, of a
/// size not known, is full from the start: the whole is what the peer
/// says it is.
#[test]
fn draws_the_bar_of_an_upload_resumed_at_its_end() {
    let s = Scratch::new("bar-resumed");
    s.write("dst", b"0123");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut child = Command::new(tool)
        .args(["-q", "-#", "-T", "-", "-C", "-", &s.url("dst")])
        // No CA path from cargo's environment: a library without CA
        // paths warns of it.
        .env_remove("SSL_CERT_DIR")
        .env("COLUMNS", "30")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"0123456789").unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = messages(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(stderr, format!("\r{} 100.0%\n", "#".repeat(23)));
    assert_eq!(s.read("dst"), b"0123456789");
}

/// `--version` names the tool, its release date and what it was built
/// with.
#[test]
fn says_its_version() {
    let dir = Scratch::new("version");
    let run = curl(&dir, &["--version"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let out = String::from_utf8(run.stdout).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].starts_with("curl "), "{out}");
    assert!(lines[1].starts_with("Release-Date: "), "{out}");
    assert!(lines.iter().any(|l| l.starts_with("Protocols: ")), "{out}");
    assert!(lines.iter().any(|l| l.starts_with("Features: ")), "{out}");
}

/// A server that takes connections and never answers, for as long as
/// the test runs: a transfer to it runs until stopped.
fn silent_server() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for peer in listener.incoming() {
            held.push(peer);
        }
    });
    addr
}

/// `--parallel` runs the transfers in the order given, each ending as it
/// would one at a time, and exits with the first failure, though more
/// were left to add after it (`parallel_transfers`; test 3150).
#[test]
fn parallel_transfers_keep_the_first_failure() {
    let s = Scratch::new("parallel");
    s.write("a", b"A");
    s.write("b", b"B");
    let w = "%{urlnum} %{exitcode}\n";
    let (missing, a, b) = (s.url("missing"), s.url("a"), s.url("b"));
    let args = ["-s", "-Z", "--parallel-max", "1", "-w", w, &missing, &a, &b];
    let r = curl(&s, &args);
    assert_eq!(r.stdout, b"0 37\nA1 0\nB2 0\n");
    assert_eq!(r.code, 37);
}

/// The debug build's `--test-event` without `--parallel` drives each
/// transfer by its events, its result the transfer's.
#[cfg(feature = "debug-hooks")]
#[test]
fn test_event_runs_each_transfer_to_its_result() {
    let s = Scratch::new("testevent");
    s.write("a", b"A");
    let w = "%{urlnum} %{exitcode}\n";
    let (a, missing) = (s.url("a"), s.url("missing"));
    let r = curl(&s, &["-s", "--test-event", "-w", w, &a, &missing]);
    assert_eq!(r.stdout, b"A0 0\n1 37\n");
    assert_eq!(r.code, 37);
}

/// The debug build's `--test-event` with `--parallel` wants libuv, which
/// this build has not: C's tool says so, runs none of the transfers it
/// added and ends each as if it succeeded, its output file made empty,
/// and `--silent` mutes the message (`parallel_transfers`).
#[cfg(feature = "debug-hooks")]
#[test]
fn parallel_test_event_runs_nothing() {
    let s = Scratch::new("paralleltestevent");
    s.write("a", b"A");
    let w = "%{urlnum} %{http_code} %{exitcode}\n";
    let a = s.url("a");
    let args = ["-Z", "--test-event", "-w", w, "-o", "out", &a, &a];
    let r = curl(&s, &args);
    assert_eq!(r.stdout, b"0 000 0\n1 000 0\n");
    assert_eq!(
        r.stderr,
        "curl: Testing --parallel event-based requires libuv\n"
    );
    assert_eq!(r.code, 0);
    assert_eq!(s.read("out"), b"");
    let r = curl(&s, &["-s", "-Z", "--test-event", &a]);
    assert_eq!((r.code, &r.stdout[..], &r.stderr[..]), (0, &b""[..], ""));
}

/// With `--fail-early`, the first failure stops the transfers running,
/// each reporting why.
#[test]
fn parallel_fail_early_stops_the_others() {
    let s = Scratch::new("parallelearly");
    let silent = format!("http://{}/", silent_server());
    let w = "%{urlnum} %{exitcode}\n";
    let missing = s.url("missing");
    let args = [
        "-sS",
        "-Z",
        "--fail-early",
        "-o",
        "o1",
        "-o",
        "o2",
        "-w",
        w,
        &missing,
        &silent,
    ];
    let r = curl(&s, &args);
    assert_eq!(r.code, 37);
    assert_eq!(r.stdout, as_text(b"0 37\n1 42\n"));
    let expected = format!(
        "curl: (37) Could not open file {}\n\
         curl: (42) Transfer aborted due to critical error in another transfer\n",
        s.shown("missing")
    );
    assert_eq!(r.stderr, expected);
}

/// A transfer tried again is added again once its wait is over, its
/// retries counted.
#[test]
fn parallel_transfers_are_tried_again() {
    let s = Scratch::new("parallelretry");
    let w = "%{num_retries} %{exitcode}\n";
    let missing = s.url("missing");
    let args = [
        "-s",
        "-Z",
        "--retry",
        "1",
        "--retry-all-errors",
        "--retry-delay",
        "1",
        "-w",
        w,
        &missing,
    ];
    let r = curl(&s, &args);
    assert_eq!((r.code, &r.stdout[..]), (37, &b"1 37\n"[..]));
}

/// A transfer waiting to be tried again as another ends the run counts
/// the retry it was waiting for (`per->num_retries`).
#[test]
fn parallel_fail_early_counts_the_retries_of_one_waiting() {
    let s = Scratch::new("parallelearlyretry");
    let w = "%{urlnum} %{num_retries} %{exitcode}\n";
    let (retried, bad) = (s.url("missing"), s.url("missing2"));
    let args = [
        "-s",
        "-Z",
        "--retry",
        "1",
        "--retry-all-errors",
        "--retry-delay",
        "5",
        "-w",
        w,
        &retried,
        "--next",
        "--fail-early",
        "-s",
        "-w",
        w,
        &bad,
    ];
    let r = curl(&s, &args);
    // Standard output is a download's too, and so binary on Windows.
    assert_eq!(r.stdout, b"1 0 37\n0 1 37\n", "{}", r.stderr);
}

/// A transfer skipped for its output file ends after the others, with
/// the run's result (`run_all_transfers`'s cleanup).
#[test]
fn parallel_skipped_transfers_end_last() {
    let s = Scratch::new("parallelskip");
    s.write("there", b"x");
    s.write("a", b"A");
    let w = "%{urlnum} %{exitcode}\n";
    let (a, missing) = (s.url("a"), s.url("missing"));
    let args = [
        "-sS",
        "-Z",
        "--skip-existing",
        "-w",
        w,
        "-o",
        "there",
        &a,
        "-o",
        "out",
        &missing,
    ];
    let r = curl(&s, &args);
    assert_eq!(r.code, 37);
    assert_eq!(r.stdout, as_text(b"1 37\n0 37\n"));
    // Its end says no failure of its own.
    let line = format!("curl: (37) Could not open file {}\n", s.shown("missing"));
    assert_eq!(r.stderr, line);
}

/// Parallel transfers report in the order of their ids in the multi, as
/// C's `curl_multi_init` hands them out: from a table of 128 rows whose
/// row 0 is the multi's own handle. Three at a time, transfers 127, 128
/// and 129 take rows 127, 1 and 2, so 127 reports last (test 3314). The
/// bodies go to standard output, which makes it binary: the lines end in
/// `\n` on Windows too, as C's do.
#[test]
fn parallel_transfers_report_in_c_s_id_order() {
    let s = Scratch::new("parallelorder");
    s.write("empty", b"");
    let urls = format!("{}?[1-130]", s.url("empty"));
    let args = [
        "-s",
        "-Z",
        "--parallel-max",
        "3",
        "-w",
        "%{url.query}\n",
        &urls,
    ];
    let r = curl(&s, &args);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let mut order: Vec<u32> = (1..=130).collect();
    order[126..129].copy_from_slice(&[128, 129, 127]);
    let want: String = order.iter().map(|n| format!("{n}\n")).collect();
    assert_eq!(r.stdout, want.as_bytes());
}

/// The parallel meter: its header, then lines, the last ending in a
/// newline; none when silenced. Its "Live" column leaves out a transfer
/// waiting for a connection the host limit allows none of yet.
#[test]
fn parallel_meter_is_drawn_unless_silenced() {
    let s = Scratch::new("parallelmeter");
    s.write("a", b"hello\n");
    let a = s.url("a");
    let header = "DL% UL%  Dled  Uled  Xfers  Live Total     Current  Left    Speed\n";
    let r = curl(&s, &["-Z", "-o", "o", &a]);
    assert!(r.stderr.starts_with(header), "{:?}", r.stderr);
    let last = r.stderr.rsplit('\r').next().unwrap();
    assert!(
        last.starts_with("100 --      6     0     1     0  "),
        "{last:?}"
    );
    assert!(last.ends_with("    \n"), "{last:?}");
    for quiet in ["-s", "--no-progress-meter"] {
        let r = curl(&s, &[quiet, "-Z", "-o", "o", &a]);
        assert_eq!(r.stderr, "", "{quiet}");
    }
    let silent = format!("http://{}/", silent_server());
    let r = curl(
        &s,
        &[
            "-Z",
            "--parallel-max-host",
            "1",
            "--parallel-immediate",
            "--max-time",
            "1",
            "-o",
            "o1",
            "-o",
            "o2",
            &silent,
            &silent,
        ],
    );
    assert_eq!(r.code, 28);
    let first = r.stderr.split('\r').nth(1).unwrap();
    assert!(
        first.starts_with("--  --      0     0     2     1 "),
        "{:?}",
        r.stderr
    );
}

/// After a failure with `--fail-early`, nothing more is added: the
/// transfer made next ends with the run's result, saying it.
#[test]
fn parallel_fail_early_adds_nothing_more() {
    let s = Scratch::new("parallelnomore");
    s.write("a", b"A");
    let (missing, a) = (s.url("missing"), s.url("a"));
    let w = "%{urlnum} %{exitcode}\n";
    let args = [
        "-sS",
        "-Z",
        "--fail-early",
        "--parallel-max",
        "1",
        "-w",
        w,
        "-o",
        "o1",
        "-o",
        "o2",
        &missing,
        &a,
    ];
    let r = curl(&s, &args);
    assert_eq!((r.code, r.stdout), (37, as_text(b"0 37\n1 37\n")));
    let expected = format!(
        "curl: (37) Could not open file {}\ncurl: (37) Could not read a file:// file\n",
        s.shown("missing")
    );
    assert_eq!(r.stderr, expected);
    assert!(!s.exists("o2"));
}

/// Of the transfers ending together, the last to fail gives the result,
/// and one that succeeds after it does not clear it (`check_finished`).
#[test]
fn parallel_transfers_ending_together() {
    let s = Scratch::new("paralleltogether");
    s.write("a", b"A");
    let (missing, a) = (s.url("missing"), s.url("a"));
    let r = curl(&s, &["-s", "-Z", "-o", "o1", "-o", "o2", &missing, &a]);
    assert_eq!(r.code, 37);
    let r = curl(&s, &["-s", "-Z", &missing, "--next", "-C", "100", &a]);
    assert_eq!(r.code, 36);
}

/// A transfer that fails as it is made, after its handle exists, ends
/// with its failure.
#[test]
fn parallel_transfer_failing_as_it_is_made() {
    let s = Scratch::new("parallelmade");
    s.write("a", b"hello");
    let w = "%{urlnum} %{exitcode}\n";
    let r = curl(
        &s,
        &[
            "-sS",
            "-Z",
            "-C",
            "10",
            "-o",
            "nodir/x",
            "-w",
            w,
            &s.url("a"),
        ],
    );
    assert_eq!((r.code, r.stdout), (23, as_text(b"0 23\n")));
    assert_eq!(
        r.stderr,
        "curl: cannot open 'nodir/x'\ncurl: (23) Failed writing received data to disk/application\n"
    );
}

/// The words for a failed read of what is sent, as a transfer that cannot
/// be set up for it ends.
const UNREAD: &str = "curl: (26) Failed to open/read local data from file/application\n";

/// A transfer that cannot be made, or made ready, ends at once with its
/// failure said and its write-out written. What is left of its operation
/// is passed over if it could not be made; the others go on, each with its
/// number on the command line. The first failure is the run's (test 3151).
#[test]
fn parallel_setup_failures_drop_only_that_transfer() {
    let s = Scratch::new("paralleldrop");
    s.write("a", b"A");
    s.write("b", b"B");
    let w = "%{urlnum} %{exitcode}\n";
    let (a, b, x) = (s.url("a"), s.url("b"), s.url("x"));
    let common = ["-sS", "-Z", "--parallel-max", "1"];
    // A form that cannot be made: its operation's second URL goes too.
    let form = ["-w", w, "-F", "f=@none", &a, &a, "--next", "-w", w, &b];
    let r = curl(&s, &[&common[..], &form].concat());
    assert_eq!((r.code, &r.stderr[..]), (26, UNREAD));
    assert_eq!(r.stdout, b"0 26\nB2 0\n");
    // A pattern refused, before there is a transfer to end.
    let bad = format!("{a}{{");
    let glob = ["-w", w, &bad, &a, "--next", "-w", w, &b];
    let r = curl(&s, &[&common[..], &glob].concat());
    assert_eq!((r.code, &r.stdout[..]), (3, &b"B2 0\n"[..]));
    // An upload that does not open: its operation's next URL goes on.
    let unopened = format!(
        "curl: cannot open 'none'\n\
         curl: try 'curl --help' or 'curl --manual' for more information\n{UNREAD}"
    );
    let upload = ["-w", w, "-T", "none", &x, &a, "--next", "-w", w, &b];
    let r = curl(&s, &[&common[..], &upload].concat());
    assert_eq!((r.code, r.stderr), (26, unopened.clone()));
    assert_eq!(r.stdout, b"0 26\nA1 0\nB2 0\n");
    // One made while others run.
    let later = [
        "-w", w, &a, "--next", "-w", w, "-F", "f=@none", &x, "--next", "-w", w, &b,
    ];
    let r = curl(&s, &[&common[..], &later].concat());
    assert_eq!((r.code, &r.stderr[..]), (26, UNREAD));
    let out = String::from_utf8(r.stdout).unwrap();
    for ran in ["A", "0 0\n", "1 26\n", "B2 0\n"] {
        assert!(out.contains(ran), "{out:?}");
    }
}

/// A set-up failure that ends the run (`--fail-early`, or a fatal one)
/// while the first are added lets go of those made, unrun and unsaid
/// (`discard_per_transfer`); a fatal one after another failure does not.
#[test]
fn parallel_setup_failures_that_end_the_run() {
    let s = Scratch::new("parallelsetupend");
    s.write("a", b"A");
    s.write("b", b"B");
    let w = "%{urlnum} %{exitcode}\n";
    let (a, b, x) = (s.url("a"), s.url("b"), s.url("x"));
    for sent in [["-F", "f=@none"], ["-T", "none"]] {
        let mut args = vec!["-sS", "-Z", "--fail-early", "-w", w, &a, "--next", "-w", w];
        args.extend(sent);
        args.extend([&x, "--next", "-w", w, &b]);
        let r = curl(&s, &args);
        assert_eq!((r.code, &r.stdout[..]), (26, &b"1 26\n"[..]), "{sent:?}");
        assert!(r.stderr.ends_with(UNREAD), "{:?}", r.stderr);
    }
    let r = curl(&s, &["-sS", "-Z", "-w", w, &a, "--next", "-s"]);
    assert_eq!((r.code, &r.stdout[..]), (2, &b""[..]));
    let bad = format!("{a}{{");
    let r = curl(
        &s,
        &[
            "-sS", "-Z", "-w", w, &bad, "--next", "-w", w, &b, "--next", "-s",
        ],
    );
    assert_eq!((r.code, &r.stdout[..]), (3, &b"B1 0\n"[..]));
}

/// `--socks5-basic` and `--socks5-gssapi` set the SOCKS5 methods to those
/// asked for, and nothing when neither is left on (test 3310, 3311).
#[test]
fn sets_the_socks5_methods_asked_for() {
    let s = Scratch::new("socks5");
    s.write("f", b"x");
    let set = |args: &[&str]| {
        let r = curl(
            &s,
            &[&["-s", "-o", "out", "--libcurl", "-"], args, &[&s.url("f")]].concat(),
        );
        assert_eq!(r.code, 0, "{args:?}");
        let program = messages(&r.stdout);
        let at = program.find("CURLOPT_SOCKS5_AUTH, ");
        at.map(|at| {
            let line = &program[at..];
            line[..line.find(";\n").unwrap()]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
    };
    let basic = "CURLOPT_SOCKS5_AUTH, (long)CURLAUTH_BASIC)";
    let gssapi = "CURLOPT_SOCKS5_AUTH, (long)CURLAUTH_GSSNEGOTIATE)";
    let both = "CURLOPT_SOCKS5_AUTH, (long)CURLAUTH_BASIC | (long)CURLAUTH_GSSNEGOTIATE)";
    assert_eq!(set(&["--socks5-basic"]).as_deref(), Some(basic));
    assert_eq!(set(&["--socks5-gssapi"]).as_deref(), Some(gssapi));
    assert_eq!(
        set(&["--socks5-gssapi", "--socks5-basic"]).as_deref(),
        Some(both)
    );
    assert_eq!(set(&["--socks5-basic", "--no-socks5-basic"]), None);
    assert_eq!(set(&["--no-socks5-gssapi"]), None);
    assert_eq!(set(&[]), None);
}

/// Which of OpenSSL's forks the tool's library is, as its version names
/// it: a build over one is OpenSSL's but for what the fork lacks, which
/// `tls_library.rs` checks.
#[cfg(feature = "openssl")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fork {
    /// OpenSSL itself.
    None,
    LibreSsl,
    AwsLc,
    BoringSsl,
}

#[cfg(feature = "openssl")]
fn fork(s: &Scratch) -> Fork {
    let version = messages(&curl(s, &["-V"]).stdout);
    let names = |name: &str| version.split_whitespace().any(|w| w.starts_with(name));
    if names("LibreSSL/") {
        Fork::LibreSsl
    } else if names("AWS-LC/") {
        Fork::AwsLc
    } else if names("BoringSSL") {
        Fork::BoringSsl
    } else {
        Fork::None
    }
}

/// `--engine list` lists the TLS library's engines, OpenSSL's built-in
/// `dynamic` among them, and transfers nothing. Schannel's and the
/// forks', which have none (`OPENSSL_NO_ENGINE`), `tls_library.rs`
/// checks.
#[cfg(feature = "openssl")]
#[test]
fn lists_the_engines() {
    let s = Scratch::new("engines");
    s.write("f", b"x");
    let r = curl(&s, &["--engine", "list", "-o", "out", &s.url("f")]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    // In text mode, as C's `puts` writes it.
    let out = messages(&r.stdout);
    assert!(out.starts_with("Build-time engines:\n"), "{out}");
    let engine = if fork(&s) == Fork::None {
        "  dynamic"
    } else {
        "  <none>"
    };
    assert!(out.lines().any(|l| l == engine), "{out}");
    assert!(!s.exists("out"));
}

/// `--cert-status` asks for the stapled status, and `--engine` names the
/// engine, each as its own `--libcurl` line, where the TLS library has
/// them, as OpenSSL does; BoringSSL has no stapled status
/// (`OPENSSL_NO_OCSP`), and with Schannel neither is set, as
/// `tls_library.rs` checks.
#[cfg(feature = "openssl")]
#[test]
fn asks_for_the_status_and_the_engine() {
    let s = Scratch::new("cert-status");
    s.write("f", b"x");
    let program = |args: &[&str]| {
        let r = curl(
            &s,
            &[&["-s", "-o", "out", "--libcurl", "-"], args, &[&s.url("f")]].concat(),
        );
        assert_eq!(r.code, 0, "{args:?}");
        String::from_utf8(r.stdout).unwrap()
    };
    let status = "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYSTATUS, 1L);";
    let engine = "curl_easy_setopt(curl, CURLOPT_SSLENGINE, \"default\");";
    let both = program(&["--cert-status", "--engine", "default"]);
    let staples = fork(&s) != Fork::BoringSsl;
    assert_eq!(both.contains(status), staples, "{both}");
    assert!(both.contains(engine), "{both}");
    let neither = program(&["--cert-status", "--no-cert-status"]);
    assert!(
        !neither.contains("VERIFYSTATUS") && !neither.contains("SSLENGINE"),
        "{neither}"
    );
}

/// `--ssl-allow-beast`, `--ssl-no-revoke`, `--ssl-revoke-best-effort`
/// and `--ssl-auto-client-cert` each set their `CURLOPT_SSL_OPTIONS` bit,
/// and none of them leaves the option unset.
#[test]
fn sets_the_ssl_options_bits_asked_for() {
    let s = Scratch::new("ssl-options");
    s.write("f", b"x");
    let set = |args: &[&str]| {
        let r = curl(
            &s,
            &[&["-s", "-o", "out", "--libcurl", "-"], args, &[&s.url("f")]].concat(),
        );
        assert_eq!(r.code, 0, "{args:?}");
        let program = messages(&r.stdout);
        let at = program.find("CURLOPT_SSL_OPTIONS, ");
        at.map(|at| {
            let line = &program[at..];
            line[..line.find(";\n").unwrap()]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
    };
    for (flag, bit) in [
        ("--ssl-allow-beast", "CURLSSLOPT_ALLOW_BEAST"),
        ("--ssl-no-revoke", "CURLSSLOPT_NO_REVOKE"),
        ("--ssl-revoke-best-effort", "CURLSSLOPT_REVOKE_BEST_EFFORT"),
        ("--ssl-auto-client-cert", "CURLSSLOPT_AUTO_CLIENT_CERT"),
    ] {
        let want = format!("CURLOPT_SSL_OPTIONS, (long){bit})");
        assert_eq!(set(&[flag]).as_deref(), Some(want.as_str()));
    }
    assert_eq!(
        set(&[
            "--ssl-auto-client-cert",
            "--ssl-revoke-best-effort",
            "--ssl-no-revoke",
            "--ssl-allow-beast"
        ])
        .as_deref(),
        Some(
            "CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_ALLOW_BEAST | (long)CURLSSLOPT_NO_REVOKE | \
             (long)CURLSSLOPT_REVOKE_BEST_EFFORT | (long)CURLSSLOPT_AUTO_CLIENT_CERT)"
        )
    );
    assert_eq!(set(&["--ssl-no-revoke", "--no-ssl-no-revoke"]), None);
}

/// An upload of standard input, `-T -` or `-T .`, is warned of when more
/// than one way to authenticate may need it sent again; a file's is not.
/// On Windows `-T .` reads standard input through a thread, and a read
/// before the thread found its end pauses, which a `file:` upload cannot:
/// C's tool fails so now and then too (4 times in 120 under load).
#[test]
fn warns_of_more_than_one_auth_with_standard_input() {
    let s = Scratch::new("stdin-auth");
    s.write("f", b"x");
    let warning = "Warning: Using --anyauth or --proxy-anyauth with upload from stdin \
                   involves a \nWarning: big risk of it not working. Use a temporary file \
                   or a fixed auth type \nWarning: instead\n";
    let dst = s.url("dst");
    let paused = "curl: (26) Read callback asked for PAUSE when not supported\n";
    let warned = |args: &[&str]| {
        let r = curl(&s, &[&["--no-progress-meter"], args, &[&dst]].concat());
        let dot = args.last() == Some(&".");
        let stderr = match r.stderr.strip_suffix(paused) {
            Some(said) if cfg!(windows) && dot && r.code == 26 => said,
            _ => {
                assert_eq!(r.code, 0, "{args:?}: {}", r.stderr);
                &r.stderr[..]
            }
        };
        assert!(stderr.is_empty() || stderr == warning, "{}", r.stderr);
        stderr == warning
    };
    assert!(warned(&["--anyauth", "-T", "-"]));
    assert!(warned(&["--anyauth", "-T", "."]));
    assert!(warned(&["--basic", "--digest", "-T", "-"]));
    assert!(warned(&["--proxy-anyauth", "-T", "."]));
    assert!(!warned(&["--digest", "-T", "-"]));
    assert!(!warned(&["--anyauth", "-T", "f"]));
}

/// `--ntlm` is refused, as by a C build without NTLM; `--no-ntlm` is not:
/// it takes NTLM's bit out of the methods `--anyauth` asked for, as
/// `--libcurl` writes them, until the next `--anyauth` (`togglebit`).
#[test]
fn refuses_ntlm_but_takes_it_away() {
    let s = Scratch::new("ntlm");
    s.write("f", b"x");
    let r = curl(&s, &["-o", "out", "--ntlm", &s.url("f")]);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.starts_with(
            "curl: option --ntlm: the installed libcurl version does not support this\n"
        ),
        "{}",
        r.stderr
    );
    assert!(!s.exists("out"));
    let auth = |args: &[&str]| {
        let r = curl(
            &s,
            &[&["-s", "-o", "out", "--libcurl", "-"], args, &[&s.url("f")]].concat(),
        );
        assert_eq!(r.code, 0, "{args:?}: {}", r.stderr);
        let program = messages(&r.stdout);
        program.split(";\n").find_map(|call| {
            let call = call.split_whitespace().collect::<Vec<_>>().join(" ");
            call.strip_prefix("curl_easy_setopt(curl, CURLOPT_HTTPAUTH, ")
                .map(|m| m.strip_suffix(')').unwrap().to_owned())
        })
    };
    let any = Some("(long)CURLAUTH_ANY".to_owned());
    assert_eq!(auth(&["--no-ntlm"]), None);
    assert_eq!(
        auth(&["--basic", "--no-ntlm"]),
        Some("(long)CURLAUTH_BASIC".to_owned())
    );
    assert_eq!(
        auth(&["--anyauth", "--no-ntlm"]),
        Some(
            "(long)CURLAUTH_BASIC | (long)CURLAUTH_DIGEST | (long)CURLAUTH_GSSNEGOTIATE | \
             (long)CURLAUTH_ONLY | (long)CURLAUTH_NONE | 2147483360UL"
                .to_owned()
        )
    );
    assert_eq!(auth(&["--no-ntlm", "--anyauth"]), any);
    assert_eq!(auth(&["--anyauth", "--no-ntlm", "--anyauth"]), any);
}

/// The TLS options as C's tool sets them, seen in what `--libcurl`
/// writes (`ssl_ca_setopts`, `ssl_setopts`, `tlsversion`): the CA
/// locations as given, else from the environment unless the peer goes
/// unverified (`cacertpaths`); the oldest version 1.2 unless given, or
/// the newest if that is older; the `CURLSSLOPT_*` bits by name. A blank
/// value and a version range that cannot be met are refused. With
/// OpenSSL: Schannel's CA locations `tls_library.rs` checks.
#[cfg(feature = "openssl")]
#[test]
fn sets_the_tls_options_as_c_does() {
    let s = Scratch::new("tls");
    s.write("f", b"x");
    let ca = s.path("f");
    let dir = s.path("");
    let dir = dir.trim_end_matches(['/', '\\']);
    let set = |args: &[&str], env: &[(&str, &str)]| -> Result<Vec<String>, String> {
        let r = curl_env(
            &s,
            &[
                &["--no-progress-meter", "-o", "out", "--libcurl", "-"],
                args,
                &[&s.url("f")],
            ]
            .concat(),
            env,
        );
        if r.code != 0 {
            return Err(format!("{}: {}", r.code, r.stderr.lines().next().unwrap()));
        }
        let program = messages(&r.stdout);
        Ok(program
            .split(";\n")
            .map(|call| call.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter_map(|call| {
                let call = call.strip_prefix("curl_easy_setopt(curl, ")?;
                let name = &call[..call.find(',')?];
                ["SSL", "CA", "TLS"]
                    .iter()
                    .any(|n| name.contains(n))
                    .then(|| call.strip_suffix(')').unwrap().to_owned())
            })
            .collect())
    };
    let tls12 = "CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2";
    let fork = fork(&s);
    let version = |v: &str| format!("CURLOPT_SSLVERSION, (long){v}");
    let range = |min: &str, max: &str| {
        format!("CURLOPT_SSLVERSION, (long)(CURL_SSLVERSION_{min} | CURL_SSLVERSION_MAX_{max})")
    };
    // A C string: its backslashes escaped.
    let quoted = |f: &str| f.replace('\\', "\\\\");
    let cainfo = |f: &str| format!("CURLOPT_CAINFO, \"{}\"", quoted(f));
    let capath = |d: &str| {
        [
            format!("CURLOPT_CAPATH, \"{}\"", quoted(d)),
            format!("CURLOPT_PROXY_CAPATH, \"{}\"", quoted(d)),
        ]
    };
    let unverified = [
        "CURLOPT_SSL_VERIFYPEER, 0L".to_owned(),
        "CURLOPT_SSL_VERIFYHOST, 0L".to_owned(),
    ];
    let bundle = ("CURL_CA_BUNDLE", "/bundle");
    let given_ca = ["--cacert", ca.as_str()];
    let given_dir = ["--capath", dir];
    // The arguments, the environment, and the calls written.
    type Case<'a> = (&'a [&'a str], Vec<(&'a str, &'a str)>, Vec<String>);
    let cases: Vec<Case<'_>> = vec![
        (&[], vec![], vec![tls12.to_owned()]),
        (
            &["-k"],
            vec![],
            [&unverified[..], &[tls12.to_owned()]].concat(),
        ),
        (&given_ca, vec![], vec![cainfo(&ca), tls12.to_owned()]),
        (&given_ca, vec![bundle], vec![cainfo(&ca), tls12.to_owned()]),
        (
            &given_dir,
            vec![bundle],
            [&capath(dir)[..], &[tls12.to_owned()]].concat(),
        ),
        (&[], vec![bundle], vec![cainfo("/bundle"), tls12.to_owned()]),
        (
            &["-k"],
            vec![bundle],
            [&unverified[..], &[tls12.to_owned()]].concat(),
        ),
        (
            &[],
            vec![("SSL_CERT_DIR", "/d"), ("SSL_CERT_FILE", "/f")],
            [&[cainfo("/f")][..], &capath("/d"), &[tls12.to_owned()]].concat(),
        ),
        (
            &[],
            vec![bundle, ("SSL_CERT_DIR", "/d")],
            vec![cainfo("/bundle"), tls12.to_owned()],
        ),
        (
            &[],
            vec![("CURL_CA_BUNDLE", ""), ("SSL_CERT_FILE", "/f")],
            vec![cainfo("/f"), tls12.to_owned()],
        ),
        (
            &["--proxy-insecure"],
            vec![],
            vec![
                "CURLOPT_PROXY_SSL_VERIFYPEER, 0L".to_owned(),
                "CURLOPT_PROXY_SSL_VERIFYHOST, 0L".to_owned(),
                tls12.to_owned(),
            ],
        ),
        (
            &["--tlsv1"],
            vec![],
            vec![version("CURL_SSLVERSION_TLSv1_0")],
        ),
        (
            &["--tlsv1.0"],
            vec![],
            vec![version("CURL_SSLVERSION_TLSv1_0")],
        ),
        (
            &["--tlsv1.1"],
            vec![],
            vec![version("CURL_SSLVERSION_TLSv1_1")],
        ),
        (&["--tlsv1.2"], vec![], vec![tls12.to_owned()]),
        (
            &["--tlsv1.3"],
            vec![],
            vec![version("CURL_SSLVERSION_TLSv1_3")],
        ),
        (&["--tls-max", "default"], vec![], vec![tls12.to_owned()]),
        // `default` sets no newest version, so none is below an oldest set.
        (
            &["--tlsv1.2", "--tls-max", "default"],
            vec![],
            vec![tls12.to_owned()],
        ),
        (
            &["--tls-max", "1.0"],
            vec![],
            vec![range("TLSv1_0", "TLSv1_0")],
        ),
        (
            &["--tls-max", "1.1"],
            vec![],
            vec![range("TLSv1_1", "TLSv1_1")],
        ),
        (
            &["--tls-max", "1.2"],
            vec![],
            vec![range("TLSv1_2", "TLSv1_2")],
        ),
        (
            &["--tls-max", "1.3"],
            vec![],
            vec![range("TLSv1_2", "TLSv1_3")],
        ),
        (
            &["--tlsv1.1", "--tls-max", "1.2"],
            vec![],
            vec![range("TLSv1_1", "TLSv1_2")],
        ),
        (
            &["--tls-max", "1.2", "--tlsv1.1"],
            vec![],
            vec![range("TLSv1_1", "TLSv1_2")],
        ),
        (
            &["--tlsv1.2", "--tls-max", "1.2"],
            vec![],
            vec![range("TLSv1_2", "TLSv1_2")],
        ),
        (
            &["--tls-max", "1.2", "--tlsv1.2"],
            vec![],
            vec![range("TLSv1_2", "TLSv1_2")],
        ),
        (
            &["--ssl-allow-beast", "--ca-native"],
            vec![],
            vec![
                tls12.to_owned(),
                "CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_ALLOW_BEAST | (long)CURLSSLOPT_NATIVE_CA"
                    .to_owned(),
            ],
        ),
        (
            &["--ca-native"],
            vec![],
            vec![
                tls12.to_owned(),
                "CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA".to_owned(),
            ],
        ),
        (
            &["--no-alpn"],
            vec![],
            vec![tls12.to_owned(), "CURLOPT_SSL_ENABLE_ALPN, 0L".to_owned()],
        ),
        (
            &[
                "--ciphers",
                "A",
                "--tls13-ciphers",
                "B",
                "--curves",
                "C",
                "--sigalgs",
                "D",
            ],
            vec![],
            [
                "CURLOPT_SSL_EC_CURVES, \"C\"",
                // Not written over LibreSSL, which takes no signature
                // algorithms (`HAVE_SSL_CTX_SET1_SIGALGS`).
                "CURLOPT_SSL_SIGNATURE_ALGORITHMS, \"D\"",
                tls12,
                "CURLOPT_SSL_CIPHER_LIST, \"A\"",
                // Nor over BoringSSL, which takes no TLS 1.3 suites
                // (`HAVE_SSL_CTX_SET_CIPHERSUITES`).
                "CURLOPT_TLS13_CIPHERS, \"B\"",
            ]
            .into_iter()
            .filter(|call| {
                let lacks = match fork {
                    Fork::LibreSsl => "CURLOPT_SSL_SIGNATURE_ALGORITHMS",
                    Fork::BoringSsl => "CURLOPT_TLS13_CIPHERS",
                    Fork::None | Fork::AwsLc => return true,
                };
                !call.starts_with(lacks)
            })
            .map(str::to_owned)
            .collect(),
        ),
    ];
    for (args, env, want) in cases {
        assert_eq!(set(args, &env), Ok(want), "{args:?} {env:?}");
    }
    let blank =
        |o: &str| format!("2: curl: option --{o}: blank argument where content is expected");
    let bad = |o: &str| format!("2: curl: option --{o}: is badly used here");
    for (args, want) in [
        (&["--ciphers", ""][..], blank("ciphers")),
        (&["--tls13-ciphers", ""], blank("tls13-ciphers")),
        (&["--curves", ""], blank("curves")),
        (&["--sigalgs", ""], blank("sigalgs")),
        (&["--capath", ""], blank("capath")),
        (&["--tls-max", "1.4"], bad("tls-max")),
        (
            &["--tls-max", "1.2", "--tlsv1.3"],
            "2: curl: Minimum TLS version set higher than max".to_owned(),
        ),
        (
            &["--tlsv1.3", "--tls-max", "1.2"],
            "2: curl: --tls-max set lower than minimum accepted version".to_owned(),
        ),
    ] {
        assert_eq!(set(args, &[]), Err(want), "{args:?}");
    }
}

/// `SSLKEYLOGFILE` is opened as the tool starts, as C's global init opens
/// it with OpenSSL (`ossl_init`) and wolfSSL (`wssl_init`): the file is
/// made though no transfer
/// uses TLS. GnuTLS opens it as a session is made (`Curl_gtls_ctx_init`),
/// and Rustls as a connection's configuration is built
/// (`init_config_builder_keylog`): a transfer without TLS makes none.
/// mbedTLS never opens it.
#[test]
fn the_key_log_is_opened_at_start_as_the_library_opens_it() {
    let dir = Scratch::new("keylog");
    std::fs::write(dir.path("in"), b"x").unwrap();
    let log = dir.path("keys");
    let run = curl_env(&dir, &["-s", &dir.url("in")], &[("SSLKEYLOGFILE", &log)]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, b"x");
    if cfg!(any(
        feature = "gnutls",
        feature = "mbedtls",
        feature = "rustls"
    )) {
        assert!(!std::path::Path::new(&log).exists(), "not made");
    } else {
        assert_eq!(std::fs::read(&log).unwrap(), b"", "made, and empty");
    }
}

/// GnuTLS opens `SSLKEYLOGFILE` as each session is made
/// (`Curl_gtls_ctx_init`): a transfer whose handshake starts makes the
/// file, though the peer goes away before it answers.
#[cfg(feature = "gnutls")]
#[test]
fn the_key_log_is_opened_as_a_tls_session_is_made() {
    let dir = Scratch::new("keylog-session");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = std::thread::spawn(move || drop(curl_core::test_server::accept(&listener)));
    let log = dir.path("keys");
    let url = format!("https://127.0.0.1:{port}/");
    let run = curl_env(&dir, &["-s", "-k", &url], &[("SSLKEYLOGFILE", &log)]);
    peer.join().unwrap();
    assert_ne!(run.code, 0, "the peer went away");
    assert!(std::path::Path::new(&log).exists(), "made");
}

/// `--hsts` reads the cache's file, an http URL to a host it keeps going
/// as https, and the tool writes it back as it ends; `--alt-svc` reads
/// and writes its file too.
#[test]
fn hsts_and_alt_svc_files_are_read_and_written() {
    let dir = Scratch::new("caches");
    dir.write("hsts", b"localhost \"20991231 00:00:00\"\n");
    let run = curl(
        &dir,
        &["--hsts", &dir.path("hsts"), "-v", "http://localhost:1/"],
    );
    let switched = "Switched from HTTP to HTTPS due to HSTS => https://localhost:1/";
    assert!(run.stderr.contains(switched), "{}", run.stderr);
    let hsts = String::from_utf8(dir.read("hsts")).unwrap();
    assert!(
        hsts.starts_with("# Your HSTS cache.") && hsts.contains("\nlocalhost \""),
        "{hsts}"
    );
    dir.write(
        "alt",
        b"h1 a.example 443 h1 b.example 443 \"20991231 00:00:00\" 0 0\n",
    );
    curl(
        &dir,
        &["--alt-svc", &dir.path("alt"), "http://127.0.0.1:1/"],
    );
    // Written in text mode, as C writes it.
    let alt = messages(&dir.read("alt"));
    assert!(alt.starts_with("# Your alt-svc cache."), "{alt}");
    assert!(
        alt.contains("\nh1 a.example 443 h1 b.example 443 \"20991231 00:00:00\" 0 0\n"),
        "{alt}"
    );
}

/// The tool run over two URLs, the first's server setting HSTS for
/// localhost, with the cache file `hsts`: what it said.
#[cfg(feature = "debug-hooks")]
fn hsts_over_two_urls(dir: &Scratch, hsts: &str) -> String {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut peer, _) = curl_core::test_server::accept(&listener);
        let mut got = Vec::new();
        let mut buf = [0; 1024];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match peer.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let reply = b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=100000\r\n\
                      Content-Length: 0\r\n\r\n";
        peer.write_all(reply).unwrap();
    });
    let first = format!("http://localhost:{port}/");
    let run = curl_env(
        dir,
        &["-v", "--hsts", hsts, &first, "http://localhost:1/"],
        &[("CURL_HSTS_HTTP", "1")],
    );
    server.join().unwrap();
    run.stderr
}

/// HSTS one URL's response sets holds for the next URL of the same
/// command line, the transfers sharing one cache (CVE-2023-23914), even
/// where the cache's file can be neither read nor written, and the file,
/// where it can, is written with it (CVE-2023-23915). The debug build
/// takes the header over plain HTTP (`CURL_HSTS_HTTP`).
#[cfg(feature = "debug-hooks")]
#[test]
fn hsts_one_url_sets_holds_for_the_next() {
    let dir = Scratch::new("hsts-shared");
    let switched = "Switched from HTTP to HTTPS due to HSTS => https://localhost:1/";
    let said = hsts_over_two_urls(&dir, &dir.path("hsts"));
    assert!(said.contains(switched), "{said}");
    let saved = String::from_utf8(dir.read("hsts")).unwrap();
    assert!(saved.contains("\nlocalhost \""), "{saved}");
    // Only the shared cache can carry it from one URL to the next.
    let said = hsts_over_two_urls(&dir, &dir.path("missing/hsts"));
    assert!(said.contains(switched), "{said}");
}

/// A POP3 server that offers `STLS` and refuses it, agreeing to all else
/// for as long as
/// the test runs: what each connection was sent, a line each, in the
/// order the connections came.
#[cfg(feature = "debug-hooks")]
fn pop3_server_refusing_tls() -> (
    std::net::SocketAddr,
    std::sync::Arc<curl_alloc::Lock<Vec<Vec<String>>>>,
) {
    use std::io::{BufRead as _, BufReader, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let heard = std::sync::Arc::new(curl_alloc::Lock::new(Vec::new()));
    let all = heard.clone();
    std::thread::spawn(move || {
        for peer in listener.incoming() {
            let mut peer = peer.unwrap();
            let at = {
                let mut all = all.lock().unwrap();
                all.push(Vec::new());
                all.len() - 1
            };
            let all = all.clone();
            std::thread::spawn(move || {
                peer.write_all(b"+OK hi\r\n").unwrap();
                let lines = BufReader::new(peer.try_clone().unwrap()).lines();
                for line in lines.map_while(Result::ok) {
                    let answer: &[u8] = match line.as_str() {
                        "STLS" => b"-ERR no\r\n",
                        "CAPA" => b"+OK\r\nSTLS\r\n.\r\n",
                        "LIST" => b"+OK\r\n.\r\n",
                        _ => b"+OK\r\n",
                    };
                    all.lock().unwrap()[at].push(line);
                    if peer.write_all(answer).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, heard)
}

/// The debug build's `CURL_DBG_NO_USE_SSL_ON_FIRST` takes the first URL
/// in the clear though TLS is required (`config2setopts`), and the next
/// asks for TLS on a connection of its own (pytest's test_31_13).
#[cfg(feature = "debug-hooks")]
#[test]
fn the_first_url_goes_in_the_clear_if_asked() {
    let s = Scratch::new("nosslfirst");
    let (addr, heard) = pop3_server_refusing_tls();
    let url = format!("pop3://{addr}/");
    let w = "%{urlnum} %{exitcode}\n";
    let args = [
        "-s",
        "--ssl-reqd",
        "-w",
        w,
        "-o",
        "out",
        "-o",
        "out",
        &url,
        &url,
    ];
    let r = curl_env(&s, &args, &[("CURL_DBG_NO_USE_SSL_ON_FIRST", "1")]);
    assert_eq!(r.stdout, as_text(b"0 0\n1 64\n"), "{}", r.stderr);
    let heard = heard.lock().unwrap();
    assert_eq!(heard.len(), 2, "{heard:?}");
    assert!(!heard[0].iter().any(|l| l == "STLS"), "{heard:?}");
    assert!(heard[1].iter().any(|l| l == "STLS"), "{heard:?}");
}

/// `--ssl-sessions` as C's tool answers a file of its own (test 777's and
/// more): comments and blanks passed over and not counted, each bad line
/// warned of and the transfer run all the same, the file rewritten with
/// what is good. Each text and code as the C build's.
#[test]
fn a_session_file_s_bad_lines_are_warned_of() {
    let s = Scratch::new("ssl-sessions");
    s.write("src", b"x");
    let src = s.url("src");
    let salted = "A".repeat(86) + "==";
    let good = "AQQAAVQCAwQDAAAAAAAAAAA=";
    let text = format!(
        "# comment\n\n  \nnocolon\ndGhpcyBpcyBhIGZ1bm55IHRlc3Q=:c2Vjb25kIHNlcXVlbmNl\n\
         bad base64:also!bad\n{salted}:!\nYWJj:{good}\n{salted}:{good}\r\n"
    );
    s.write("sessions", text.as_bytes());
    let r = curl(
        &s,
        &["--no-progress-meter", "--ssl-sessions", "sessions", &src],
    );
    assert_eq!(r.code, 0);
    let err = &r.stderr;
    for said in [
        "Warning: unrecognized line 1 in SSL session file sessions\n",
        "Warning: import of session from line 2 rejected(26)\n",
        "Warning: invalid shmax base64 encoding in line 3\n",
        "Warning: invalid sdata base64 encoding in line 4: !\n",
        "Warning: import of session from line 5 rejected(43)\n",
    ] {
        assert!(err.contains(said), "no {said:?} in {err}");
    }
    let kept = messages(&std::fs::read(s.0.join("sessions")).unwrap());
    assert_eq!(
        kept,
        format!(
            "# Your SSL session cache. https://curl.se/docs/ssl-sessions.html\n\
             # This file was generated by libcurl! Edit at your own risk.\n\
             {salted}:{good}\n"
        )
    );
}

/// A session whose date does not fit 63 bits is refused as it is read,
/// warned of, and the transfer runs, as C's. A line too long ends the run
/// before any transfer. A blank name is refused, and a file that cannot be
/// made is warned of. No file yet is no failure.
#[test]
fn a_session_file_s_failures_end_as_c_s_do() {
    let s = Scratch::new("ssl-sessions-end");
    s.write("src", b"x");
    let src = s.url("src");
    let salted = "A".repeat(86) + "==";
    s.write("neg", format!("{salted}:AQQAAU4D//////////8=\n").as_bytes());
    let r = curl(&s, &["--no-progress-meter", "--ssl-sessions", "neg", &src]);
    assert_eq!((r.code, &r.stdout[..]), (0, &b"x"[..]));
    let said = "Warning: import of session from line 1 rejected(26)\n";
    assert!(r.stderr.contains(said), "{}", r.stderr);
    s.write("long", &[b'a'; 70000]);
    let r = curl(&s, &["--no-progress-meter", "--ssl-sessions", "long", &src]);
    assert_eq!((r.code, &r.stdout[..]), (2, &b""[..]));
    let r = curl(&s, &["--no-progress-meter", "--ssl-sessions", "", &src]);
    assert_eq!(r.code, 2);
    let r = curl(
        &s,
        &[
            "--no-progress-meter",
            "--ssl-sessions",
            "absent/dir/x",
            &src,
        ],
    );
    assert_eq!(r.code, 0);
    let err = &r.stderr;
    assert!(
        err.contains("Warning: Warning: Failed to create SSL session file absent/dir/x"),
        "{err}"
    );
    let r = curl(&s, &["--no-progress-meter", "--ssl-sessions", "new", &src]);
    assert_eq!(r.code, 0);
    assert_eq!(std::fs::read(s.0.join("new")).unwrap(), b"");
}

/// The session file is written whole beside the one it replaces: a
/// write that fails, however little there is to write, is said and fails
/// the save, and the sessions kept before are still there. Here a file
/// size limit fails the writes past its first block.
#[cfg(unix)]
#[test]
fn a_session_file_not_written_whole_is_left_as_it_was() {
    fn base64(bytes: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
            for i in 0..4 {
                let six = (n >> (18 - 6 * i)) & 63;
                out.push(if i <= c.len() {
                    char::from(A[six as usize])
                } else {
                    '='
                });
            }
        }
        out
    }
    let s = Scratch::new("ssl-sessions-buffer");
    s.write("src", b"x");
    let src = s.url("src");
    // Each a peer of its own, its ticket of 300 bytes: a line of 514.
    let lines = |n: u8| -> String {
        (0..n)
            .map(|i| {
                let salted = base64(&[[i].as_slice(), &[0; 63]].concat());
                let mut packed = vec![1, 4, 1, 44];
                packed.extend([b'T'; 300]);
                packed.extend([2, 3, 4, 3, 0, 0, 0, 0, 0, 0, 0, 0]);
                format!("{salted}:{}\n", base64(&packed))
            })
            .collect()
    };
    let limited = |args: &[&str]| -> Run {
        let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
            .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
        // `ulimit -f 1` is 512 or 1024 bytes, as the shell counts; past it
        // a write fails, the signal ignored.
        let out = Command::new("sh")
            .arg("-c")
            .arg("ulimit -f 1 && trap '' XFSZ && exec \"$0\" \"$@\"")
            .arg(tool)
            .arg("-q")
            .args(args)
            .current_dir(&s.0)
            .output()
            .unwrap();
        Run {
            code: out.status.code().unwrap(),
            stdout: out.stdout,
            stderr: messages(&out.stderr),
            err: out.stderr,
        }
    };
    // 1671 and 10409 bytes with the head.
    for (name, n) in [("few", 3), ("many", 20)] {
        let held = lines(n);
        s.write(name, held.as_bytes());
        let r = limited(&["--no-progress-meter", "--ssl-sessions", name, &src]);
        assert_eq!(r.code, 23, "{}", r.stderr);
        let said = format!("Warning: Failed writing SSL session file {name}, left as it was\n");
        assert_eq!(r.stderr, said);
        assert_eq!(s.read(name), held.as_bytes(), "{name}");
    }
    // Nothing is left beside them.
    assert_eq!(std::fs::read_dir(&s.0).unwrap().count(), 3);
}

/// A session file the tool makes is its owner's alone, whatever the
/// umask lets others have; one that is there keeps its mode.
#[cfg(unix)]
#[test]
fn a_session_file_is_made_for_its_owner_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let s = Scratch::new("ssl-sessions-mode");
    s.write("src", b"x");
    let src = s.url("src");
    let mode = || {
        let meta = std::fs::metadata(s.0.join("sessions")).unwrap();
        meta.permissions().mode() & 0o777
    };
    let args = ["--no-progress-meter", "--ssl-sessions", "sessions", &src];
    assert_eq!(curl(&s, &args).code, 0);
    assert_eq!(mode(), 0o600);
    let shared = std::fs::Permissions::from_mode(0o640);
    std::fs::set_permissions(s.0.join("sessions"), shared).unwrap();
    assert_eq!(curl(&s, &args).code, 0);
    assert_eq!(mode(), 0o640);
}

/// A close C does not look at (its `fclose` unchecked) fails unsaid, and
/// the run's result stays what it was: `--libcurl`'s program,
/// `--dump-header`'s file and the files `%output{}` names, as the C build
/// does with `close(2)` failing. The output file's close, which C checks,
/// fails the transfer under the same fault.
#[cfg(feature = "debug-hooks")]
#[test]
fn closes_c_does_not_look_at_fail_unsaid() {
    let s = Scratch::new("close-unsaid");
    s.write("src", b"x");
    let src = s.url("src");
    let fail = [("CURL_DBG_CLOSE_FAIL", "1")];
    let r = curl_env(&s, &["-sS", "-o", "out", &src], &fail);
    let said = "curl: curl: (23) Failed writing body\n";
    assert_eq!((r.code, &r.stderr[..]), (23, said));
    let cases: [(&[&str], &str); 4] = [
        (&["--libcurl", "prog"], "prog"),
        (&["-D", "heads"], "heads"),
        (&["-w", "%output{wo}w"], "wo"),
        (&["-w", "%output{wo}w%output{>>wo}o%{stdout}"], "wo"),
    ];
    for (args, file) in cases {
        let r = curl_env(&s, &[&["-sS"], args, &[&src]].concat(), &fail);
        assert_eq!(
            (r.code, &r.stderr[..], &r.stdout[..]),
            (0, "", &b"x"[..]),
            "{args:?}"
        );
        assert!(s.exists(file), "{args:?}");
    }
    assert!(s.read("prog").starts_with(b"/***"));
    assert_eq!(s.read("wo"), b"wo");
}

/// `text` as the C library writes it to a stream or file in text mode: on
/// Windows each line feed after a carriage return.
fn as_text(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in text {
        if b == b'\n' && cfg!(windows) {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

/// Standard output is text, as the C library starts it, until a body
/// goes there, which makes it binary for the rest of the run;
/// `--use-ascii` keeps it text, the body with it.
#[test]
fn standard_output_is_text_until_a_body_goes_there() {
    let s = Scratch::new("stdout-text");
    s.write("src", b"a\nb\r\n");
    let src = s.url("src");
    let r = curl(&s, &["-s", "-o", "out", "-w", "x\\n", &src]);
    assert_eq!(r.stdout, as_text(b"x\n"));
    let r = curl(&s, &["-s", "-w", "x\\n", &src]);
    assert_eq!(r.stdout, b"a\nb\r\nx\n");
    let r = curl(&s, &["-s", "-B", "-w", "x\\n", &src]);
    assert_eq!(r.stdout, as_text(b"a\nb\r\nx\n"));
    // The mode is the descriptor's, at each write of what the stream
    // holds: the first transfer's write-out, held, goes out after the
    // second transfer's body has made it binary.
    let r = curl(
        &s,
        &["-s", "-w", "x\\n", "-o", "out", &src, "--next", "-s", &src],
    );
    assert_eq!(r.stdout, b"x\na\nb\r\n");
}

/// Standard error is text, made binary by `-D %` for the headers and
/// whatever follows them there.
#[test]
fn standard_error_is_text_until_headers_go_there() {
    let s = Scratch::new("stderr-text");
    s.write("src", b"body");
    let src = s.url("src");
    let r = curl(&s, &["-s", "-o", "out", "-w", "%{stderr}x\\ny\\n", &src]);
    assert_eq!(r.err, as_text(b"x\ny\n"));
    let r = curl(
        &s,
        &["-s", "-o", "out", "-D", "%", "-w", "%{stderr}x\\n", &src],
    );
    assert!(r.err.ends_with(b"\r\n\r\nx\n"), "{:?}", r.err);
}

/// The files C opens as text are written as text: `--write-out`'s
/// `%output{}`, added to or not, a trace and `--libcurl`'s source; those
/// it opens as binary, as `-D`'s, as they are.
#[test]
fn text_files_are_written_as_text() {
    let s = Scratch::new("text-files");
    s.write("src", b"body");
    let src = s.url("src");
    let r = curl(&s, &["-s", "-o", "out", "-w", "%output{wo}x\\n", &src]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(s.read("wo"), as_text(b"x\n"));
    s.write("wo", b"was\n");
    curl(&s, &["-s", "-o", "out", "-w", "%output{>>wo}y\\n", &src]);
    assert_eq!(s.read("wo"), [&b"was\n"[..], &as_text(b"y\n")].concat());
    let r = curl(&s, &["-s", "-o", "out", "--trace-ascii", "tr", &src]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let trace = s.read("tr");
    let lines = trace.iter().filter(|&&b| b == b'\n').count();
    let ends = trace.windows(2).filter(|w| w == b"\r\n").count();
    assert!(lines > 2, "{trace:?}");
    assert_eq!(ends, if cfg!(windows) { lines } else { 0 }, "{trace:?}");
    curl(&s, &["-s", "-o", "out", "--libcurl", "src.c", &src]);
    let source = s.read("src.c");
    assert!(source.starts_with(b"/***"), "{source:?}");
    let lines = source.iter().filter(|&&b| b == b'\n').count();
    let ends = source.windows(2).filter(|w| w == b"\r\n").count();
    assert_eq!(ends, if cfg!(windows) { lines } else { 0 });
    curl(&s, &["-s", "-o", "out", "-D", "hd", &src]);
    let headers = s.read("hd");
    assert!(headers.ends_with(b"\r\n\r\n"), "{headers:?}");
    assert!(!headers.windows(2).any(|w| w == b"\r\r"), "{headers:?}");
}

/// On Windows the CA bundle found along the search path (`SearchPath`)
/// is named as the build names files: in a directory named outside
/// ASCII, the ANSI code page's bytes, or in the Unicode build the UTF-8 of
/// `SearchPathW`'s answer, as `--libcurl` shows them. Schannel, which
/// trusts the system's store, has none looked for (`tls_library.rs`).
#[cfg(all(windows, feature = "openssl-tls"))]
#[test]
fn finds_a_ca_bundle_in_a_directory_named_as_the_build_does() {
    let s = Scratch::new(if cfg!(feature = "unicode") {
        "ca-\u{6f22}\u{5b57}"
    } else {
        "ca-caf\u{e9}"
    });
    s.write("src", b"x");
    s.write("curl-ca-bundle.crt", b"");
    let r = curl(&s, &["-s", "--libcurl", "-", &s.url("src")]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let path = s.path("curl-ca-bundle.crt");
    let bytes: Vec<u8> = if cfg!(feature = "unicode") {
        path.into_bytes()
    } else {
        path.chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap())
            .collect()
    };
    // As `--libcurl` escapes a string (`c_escape`).
    let mut want = String::new();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\\' => want.push_str("\\\\"),
            0x20..=0x7e => want.push(char::from(b)),
            _ if bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit) => {
                want.push_str(&format!("\\{b:03o}"));
            }
            _ => want.push_str(&format!("\\x{b:02x}")),
        }
    }
    let text = String::from_utf8(r.stdout).unwrap();
    assert!(
        text.contains(&format!("CURLOPT_CAINFO, \"{want}\")")),
        "{want}\n{text}"
    );
}

/// On Windows, with no CA bundle or directory given or named by the
/// environment, the tool trusts a `curl-ca-bundle.crt` the system finds
/// along its search path (`SearchPath`), here in the current directory;
/// one named wins, and none is looked for when the peer goes unverified.
/// Schannel, which trusts the system's store, has none looked for
/// (`tls_library.rs`).
#[cfg(all(windows, feature = "openssl-tls"))]
#[test]
fn finds_a_ca_bundle_along_the_search_path() {
    let s = Scratch::new("ca-search");
    s.write("src", b"x");
    s.write("curl-ca-bundle.crt", b"");
    let src = s.url("src");
    let source = |args: &[&str], env: &[(&str, &str)]| {
        let all: Vec<&str> = args
            .iter()
            .copied()
            .chain(["--libcurl", "-", &src])
            .collect();
        let r = curl_env(&s, &all, env);
        assert_eq!(r.code, 0, "{}", r.stderr);
        String::from_utf8(r.stdout).unwrap()
    };
    let found = s.path("curl-ca-bundle.crt").replace('\\', "\\\\");
    let text = source(&["-s"], &[]);
    assert!(
        text.contains(&format!("CURLOPT_CAINFO, \"{found}\")")),
        "{text}"
    );
    let text = source(&["-s"], &[("CURL_CA_BUNDLE", "named")]);
    assert!(text.contains("CURLOPT_CAINFO, \"named\")"), "{text}");
    let text = source(&["-s"], &[("SSL_CERT_DIR", "dir")]);
    assert!(text.contains("CURLOPT_CAPATH, \"dir\")"), "{text}");
    assert!(!text.contains("CURLOPT_CAINFO"), "{text}");
    s.write("given.crt", b"");
    let text = source(&["-s", "--cacert", "given.crt"], &[]);
    assert!(text.contains("CURLOPT_CAINFO, \"given.crt\")"), "{text}");
    let text = source(&["-s", "-k"], &[]);
    assert!(!text.contains("CURLOPT_CAINFO"), "{text}");
}

/// A configuration file is read as text: on Windows a carriage return
/// before a line feed is left out, and a Ctrl-Z ends it.
#[cfg(windows)]
#[test]
fn a_configuration_file_is_read_as_text() {
    let s = Scratch::new("config-text");
    s.write("src", b"body");
    s.write("cfg", b"-o out\r\n-w \"%{stderr}x\"\r\n\x1a-o other\r\n");
    let r = curl(&s, &["-s", "-K", "cfg", &s.url("src")]);
    assert_eq!((r.code, r.stderr.as_str()), (0, "x"));
    assert_eq!(s.read("out"), b"body");
    assert!(!s.exists("other"));
}

/// A file grown since its size was taken, here `CURL_UPLOAD_SIZE` saying
/// it held less, is sent over TELNET, whose reads ask for a whole buffer,
/// only up to that size, the rest warned of, as C's read callback cuts it
/// (`tool_read_cb`; test 447's case, measured with the C build).
#[cfg(feature = "debug-hooks")]
#[test]
fn a_grown_upload_is_cut_at_its_size_and_warned_of() {
    use std::io::Read as _;
    let dir = Scratch::new("grown-upload");
    dir.write("up", &b"hello".repeat(100));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let sink = std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut got = Vec::new();
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = peer.read(&mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        got
    });
    let url = format!("telnet://127.0.0.1:{port}");
    let run = curl_env(
        &dir,
        &["--no-progress-meter", "-T", "up", &url],
        &[("CURL_UPLOAD_SIZE", "498"), ("COLUMNS", "79")],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    // Wrapped at 79 columns, as the C build writes it.
    assert_eq!(
        run.stderr,
        "Warning: File size larger in the end than when started. Dropping at least 2 \n\
         Warning: bytes\n"
    );
    assert_eq!(sink.join().unwrap().len(), 498);
}
