//! The curl command-line tool.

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
// One statement in `main` is unsafe, allowed where it stands.
#![deny(unsafe_code)]
// Tests may allocate infallibly; the non-test build is still checked.
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

use std::process::ExitCode;

use crate::tlslib::version_info as version;
use curl_alloc::OutOfMemory;
use curl_core::error::ErrorKind;

mod arena;
mod bar;
mod config;
mod easysrc;
mod form;
mod glob;
mod help;
mod hugehelp;
mod ipfs;
#[rustfmt::skip]
mod manual;
mod msgs;
mod operate;
mod options;
mod output;
mod sanitize;
mod slurp;
mod sockopt;
mod stderr;
mod stdio;
mod stdout;
mod tlslib;
mod trace;
#[cfg(test)]
mod untrusted;
mod vars;
mod write_out;
mod xattr;

use msgs::Messages;
use options::{CommandLine, Parsed, Request, Trace, exit_code};

/// The debug test build tracks the tool's allocations (`DESIGN.md`, "Debug
/// hooks").
#[cfg(feature = "debug-hooks")]
#[global_allocator]
static ALLOCATOR: curl_alloc::track::Tracker = curl_alloc::track::Tracker;

/// Turn allocation tracking on as `src/tool_main.c` does: `CURL_MEMDEBUG`
/// names the memdump, `CURL_MEMLIMIT` the number of allocations allowed.
#[cfg(feature = "debug-hooks")]
fn memory_tracking_init() {
    use curl_alloc::track;
    // Read before tracking starts, so std's infallible copies are not
    // counted, as C reads them before its memory debugging starts.
    #[allow(clippy::disallowed_methods)]
    let (memdebug, memlimit_value) = (
        std::env::var_os("CURL_MEMDEBUG"),
        std::env::var_os("CURL_MEMLIMIT"),
    );
    if let Some(path) = memdebug {
        // A memdump that cannot be created leaves the test to fail on its
        // absence, as in C.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a log that cannot be opened is not kept, as in C"
        )]
        let _ = track::start_log(std::path::Path::new(&path));
    }
    if let Some(limit) = memlimit_value
        .as_deref()
        .map(std::ffi::OsStr::as_encoded_bytes)
        .and_then(memlimit)
    {
        track::set_limit(limit);
    }
}

/// The leading decimal number of `value`, as `curlx_str_number` reads it
/// with a maximum of `LONG_MAX`.
#[cfg(any(feature = "debug-hooks", test))]
fn memlimit(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    let n = std::str::from_utf8(&bytes[..digits])
        .ok()?
        .parse::<u64>()
        .ok()?;
    (n <= i64::MAX.unsigned_abs()).then_some(n)
}

fn main() -> ExitCode {
    let argv = command_line();
    #[cfg(feature = "debug-hooks")]
    memory_tracking_init();
    // C's `curl_global_init`: OpenSSL's configuration is read now, and
    // the key log opened; GnuTLS is initialised.
    let tls_ready = tlslib::init();
    let mut msgs = Messages::new();
    if !tls_ready {
        msgs.error(&[b"error initializing curl library"]);
        return ExitCode::from(exit_code(ErrorKind::FailedInit));
    }
    // And Winsock, held for the process (`CURL_GLOBAL_WIN32`); nothing
    // to start on Unix.
    let Ok(_winsock) = curl_os::net::Winsock::start() else {
        msgs.error(&[b"error initializing curl library"]);
        return ExitCode::from(exit_code(ErrorKind::FailedInit));
    };
    let Ok(linked) = operate::Linked::new() else {
        msgs.error(&[b"out of memory"]);
        return ExitCode::from(exit_code(ErrorKind::OutOfMemory));
    };
    if tlslib::KEYLOG_AT_INIT {
        linked.open_key_log();
    }
    // C takes the environment's locale but for numbers (`operate`).
    // SAFETY: no other thread runs yet: the TLS libraries' initialisation,
    // Winsock's and the key log's opening above start none, and the
    // transfers' threads (the parallel drive, the threaded resolver) start
    // in `operate`, after.
    #[allow(unsafe_code)]
    unsafe {
        curl_os::locale::from_environment_but_numbers();
    }
    let curlrc = if config::reads_curlrc(&argv) {
        let found = config::find_curlrc(
            |var| curl_os::env::var(var.as_bytes()),
            config::user_database_home,
            config::readable,
        );
        // Then beside the program, on Windows.
        #[cfg(windows)]
        let found = match found {
            Ok(None) => config::beside_program(config::readable),
            found => found,
        };
        match found {
            Ok(found) => found,
            Err(OutOfMemory) => {
                msgs.error(&[b"out of memory"]);
                return ExitCode::from(exit_code(ErrorKind::OutOfMemory));
            }
        }
    } else {
        None
    };
    let curlrc_name = curlrc.as_deref();
    // Windows has no writable `argv` (`HAVE_WRITABLE_ARGV`): nothing is
    // wiped there.
    #[cfg(unix)]
    let mut wipe = |index, offset| {
        assert!(
            curl_os::args::wipe(index, offset),
            "argument {index} has {offset} bytes to keep"
        );
    };
    #[cfg(windows)]
    let mut wipe = |_, _| {};
    options::parse(
        &argv,
        curlrc_name,
        &mut msgs,
        &mut wipe,
        |parsed, msgs| match parsed {
            Ok(Parsed::Run(mut line)) => run(&mut line, argv.len(), curlrc_name, msgs, &linked),
            Ok(Parsed::Request(request)) => show(request, msgs),
            Err(e) => ExitCode::from(exit_code(e.kind())),
        },
    )
}

/// Run what `line` asks for, with the libraries `linked`; `argc` words
/// were given, and `curlrc` is the default configuration file, if one
/// was read.
fn run(
    line: &mut CommandLine<'_>,
    argc: usize,
    curlrc: Option<&[u8]>,
    msgs: &mut Messages,
    linked: &operate::Linked,
) -> ExitCode {
    // With no arguments, only a configuration file could name a URL.
    let first_url = line.operations[0].nodes.first().and_then(|n| n.url);
    if argc < 2 && first_url.is_none() {
        msgs.help(&[]);
        return ExitCode::from(exit_code(ErrorKind::FailedInit));
    }
    msgs.tracing = line.global.trace != Trace::None;
    // The debug build's `CURL_DEBUG` has the last word on the library's
    // components, as C applies it after each `curl_global_trace`.
    #[cfg(feature = "debug-hooks")]
    {
        let given = curl_os::env::var(b"CURL_DEBUG");
        let applied = given.and_then(|config| {
            if let Some(config) = config {
                line.global.components()?.configure(&config);
            }
            Ok(())
        });
        if applied.is_err() {
            msgs.error(&[b"out of memory"]);
            return ExitCode::from(exit_code(ErrorKind::OutOfMemory));
        }
    }
    // Noted once the verbosity is known.
    if line.read_curlrc
        && let Some(name) = curlrc
    {
        msgs.note(&[b"Read config file from '", name, b"'"]);
    }
    match operate::run(line, *msgs, linked) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => ExitCode::from(exit_code(e)),
    }
}

/// An operating system error's message, as `curlx_strerror` gives it:
/// without the number std adds, and made without allocating.
pub(crate) fn os_message(e: &std::io::Error) -> curl_os::error::ErrorText {
    curl_os::error::ErrorText::of(e)
}

/// Show what the command line asked for instead of transfers.
fn show(request: Request<'_>, msgs: &Messages) -> ExitCode {
    match request {
        Request::Version => version_info(),
        Request::Manual => hugehelp::show_all(),
        Request::Help(topic) => help::show(topic, msgs.columns()),
        // Nothing is embedded: a build without an embedded CA bundle prints
        // nothing.
        Request::CaEmbed => {}
        Request::Engines => list_engines(),
    }
    ExitCode::SUCCESS
}

/// `--engine list` (`tool_list_engines`): the TLS library's crypto
/// engines, `<none>` if it has none or they cannot be listed. A failure
/// to write stops the rest, as `puts` and `printf` would only fail again.
fn list_engines() {
    use std::io::Write as _;
    let ids = tlslib::engines().unwrap_or_default();
    let mut out = stdout::Printed;
    let none: &[&[u8]] = &[b"<none>"];
    let shown = ids.iter().map(Vec::as_slice);
    let written = out.write_all(b"Build-time engines:\n").and_then(|()| {
        let mut each = |id: &[u8]| {
            out.write_all(b"  ")?;
            out.write_all(id)?;
            out.write_all(b"\n")
        };
        if ids.is_empty() {
            none.iter().try_for_each(|id| each(id))
        } else {
            shown.into_iter().try_for_each(each)
        }
    });
    // C does not look at what its writes return.
    if written.is_ok() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failed write is not looked at, as in C"
        )]
        let _ = out.flush();
    }
}

/// The command line, as the operating system gave it.
///
/// It is read before allocation tracking starts: like C's `argv`, it is the
/// process's input rather than memory curl allocates, and the C debug
/// build's memdump never shows it.
fn command_line() -> Vec<Vec<u8>> {
    curl_os::args::command_line()
}

/// What `curl_version` says of the library the tool runs: it and the
/// libraries it links, in C's order.
pub(crate) struct CurlVersion;

impl std::fmt::Display for CurlVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use curl_core::version::Library;
        let ssl = tlslib::version();
        let zlib = Library("zlib", curl_zlib::version());
        let brotli = Library("brotli", curl_brotli::version());
        let zstd = Library("zstd", curl_zstd::version());
        let ares = Library("c-ares", curl_backends::dns::version());
        let idn = curl_idn2::Shown;
        let psl = Library("libpsl", curl_psl::version());
        let ssh = Library(curl_backends::ssh::NAME, curl_backends::ssh::version());
        let h2 = Library("nghttp2", curl_nghttp2::version());
        // A build without QUIC names no QUIC library.
        let h3 = tlslib::quic();
        // Kerberos is SSPI's on Windows, which names no library.
        #[cfg(not(windows))]
        let gss = Some(Library(curl_gssapi::NAME, curl_gssapi::version()));
        #[cfg(windows)]
        let gss: Option<Library<&str>> = None;
        // Named by the library itself (`Curl_ldap_version`).
        let ldap = curl_ldap::version();
        // A build with the threaded resolver does not use c-ares.
        let ares = (!cfg!(feature = "threaded-resolver")).then_some(ares);
        let libraries: [Option<&dyn std::fmt::Display>; 12] = [
            Some(&ssl),
            Some(&zlib),
            Some(&brotli),
            Some(&zstd),
            ares.as_ref().map(|a| a as &dyn std::fmt::Display),
            Some(&idn),
            Some(&psl),
            Some(&ssh),
            Some(&h2),
            h3.as_ref().map(|h| h as &dyn std::fmt::Display),
            gss.as_ref().map(|g| g as &dyn std::fmt::Display),
            ldap.as_ref().map(|l| l as &dyn std::fmt::Display),
        ];
        let mut linked: [&dyn std::fmt::Display; 12] = [&""; 12];
        let mut n = 0;
        for library in libraries.into_iter().flatten() {
            linked[n] = library;
            n += 1;
        }
        let shown = &linked[..n];
        version().components(shown).fmt(f)
    }
}

/// `curl --version`, written as C's `printf` calls are: a reader gone
/// (`curl -V | head -1`) ends the output, not the tool, and the exit is 0.
fn version_info() {
    let v = version();
    if v.features
        .iter()
        .any(|f| f.name().eq_ignore_ascii_case("debug"))
    {
        // Nowhere to say a failure, as in C.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failed write has nowhere to be reported"
        )]
        let _ = curl_os::fs::write_stderr(
            b"WARNING: this libcurl is Debug-enabled, do not use in production\n\n",
        );
    }
    use std::io::Write as _;
    let mut out = stdout::Printed;
    // As C's, whose `printf` results go unchecked: a write that fails ends
    // the listing and nothing else.
    if write_version(&mut out, v).is_ok() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failed write is not looked at, as in C"
        )]
        let _ = out.flush();
    }
}

/// The lines of `curl --version` after the warning, onto `out`.
fn write_version(
    out: &mut impl std::io::Write,
    v: &curl_core::version::VersionInfo,
) -> std::io::Result<()> {
    writeln!(out, "curl {} ({}) {CurlVersion}", v.version, v.host)?;
    writeln!(out, "Release-Date: {}", v.timestamp)?;
    if !v.protocols.is_empty() {
        // IPFS and IPNS are served over HTTP: they are listed when it is,
        // in alphabetical order among the rest.
        let http = v.protocols.iter().position(|p| p.name() == "http");
        let insert_after = http.map(|h| {
            h + v.protocols[h + 1..]
                .iter()
                .take_while(|p| p.name() < "ipfs")
                .count()
        });
        write!(out, "Protocols:")?;
        for (i, p) in v.protocols.iter().enumerate() {
            write!(out, " {}", p.name())?;
            if Some(i) == insert_after {
                write!(out, " ipfs ipns")?;
            }
        }
        writeln!(out)?;
    }
    if !v.features.is_empty() {
        write!(out, "Features:")?;
        for f in v.features {
            write!(out, " {}", f.name())?;
        }
        writeln!(out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The message is the system's text alone, made without allocating,
    /// as `curlx_strerror` writes it into a buffer on the stack: an
    /// allocation the tool could not refuse would abort the torture run
    /// (test 1683).
    #[cfg(feature = "debug-hooks")]
    #[test]
    fn gives_an_os_error_s_message_without_allocating() {
        // ENOENT, 2 on every Unix.
        let e = std::io::Error::from_raw_os_error(2);
        let (message, cost) = curl_alloc::track::measure(|| os_message(&e));
        assert_eq!(message.as_bytes(), b"No such file or directory");
        assert_eq!(cost.allocations, 0, "the message allocated");
    }

    /// As `curlx_str_number`: leading digits, at most `LONG_MAX`.
    #[test]
    fn reads_memlimit_like_c() {
        let read = |s: &str| memlimit(s.as_bytes());
        assert_eq!(read("140"), Some(140));
        assert_eq!(read("0"), Some(0));
        assert_eq!(read("12abc"), Some(12));
        assert_eq!(read(""), None);
        assert_eq!(read("-3"), None);
        assert_eq!(read("9223372036854775807"), Some(9223372036854775807));
        assert_eq!(read("9223372036854775808"), None);
    }

    /// The GSS-API library after a space: none on Windows, where Kerberos
    /// is SSPI's.
    #[cfg(any(
        feature = "openssl-tls",
        feature = "gnutls",
        feature = "mbedtls",
        feature = "wolfssl",
        feature = "rustls"
    ))]
    fn gss_shown() -> String {
        #[cfg(not(windows))]
        return format!(" {}/{}", curl_gssapi::NAME, curl_gssapi::version());
        #[cfg(windows)]
        return String::new();
    }

    /// The LDAP library after a space, as the version string has it:
    /// none where the build has none.
    #[cfg(any(
        feature = "openssl-tls",
        feature = "gnutls",
        feature = "mbedtls",
        feature = "wolfssl",
        feature = "rustls"
    ))]
    fn ldap_shown() -> String {
        let ldap = curl_ldap::version();
        ldap.map_or_else(String::new, |v| format!(" {v}"))
    }

    /// The QUIC libraries as C's build over them names them: ngtcp2 and
    /// nghttp3, or quiche.
    #[cfg(feature = "openssl")]
    fn quic_shown() -> String {
        format!(
            "ngtcp2/{} nghttp3/{}",
            curl_backends::curl_ngtcp2::ngtcp2_version(),
            curl_backends::curl_ngtcp2::nghttp3_version()
        )
    }
    #[cfg(feature = "quiche")]
    fn quic_shown() -> String {
        format!("quiche/{}", curl_backends::curl_quiche::quiche_version())
    }

    /// `curl -V` lists the libraries after libcurl as C's does: in its
    /// order, each named as it names it, without those not linked.
    #[cfg(feature = "openssl-tls")]
    #[test]
    fn names_the_libraries_as_c() {
        let want = format!(
            "libcurl/{} {} zlib/{} brotli/{} zstd/{}{} {} libpsl/{} {}/{} nghttp2/{} {}{}{}",
            version().version,
            curl_backends::curl_openssl::version(),
            curl_zlib::version(),
            curl_brotli::version(),
            curl_zstd::version(),
            if cfg!(feature = "threaded-resolver") {
                String::new()
            } else {
                format!(" c-ares/{}", curl_backends::dns::version())
            },
            curl_idn2::Shown,
            curl_psl::version(),
            curl_backends::ssh::NAME,
            curl_backends::ssh::version(),
            curl_nghttp2::version(),
            quic_shown(),
            gss_shown(),
            ldap_shown()
        );
        assert_eq!(CurlVersion.to_string(), want);
    }

    /// With GnuTLS, mbedTLS or wolfSSL, `curl -V` names it after libcurl,
    /// and the QUIC libraries after nghttp2 where the build has them, as
    /// C's GnuTLS and wolfSSL builds over ngtcp2's crypto for them, and
    /// its mbedTLS build.
    #[cfg(any(
        feature = "gnutls",
        feature = "mbedtls",
        feature = "wolfssl",
        feature = "rustls"
    ))]
    #[test]
    fn names_the_libraries_as_c_s_gnutls_mbedtls_and_wolfssl_builds() {
        let quic = crate::tlslib::quic().map_or_else(String::new, |q| format!(" {q}"));
        assert_eq!(
            quic.is_empty(),
            !cfg!(any(feature = "gnutls", feature = "wolfssl"))
        );
        let want = format!(
            "libcurl/{} {} zlib/{} brotli/{} zstd/{}{} {} libpsl/{} {}/{} nghttp2/{}{}{}{}",
            version().version,
            crate::tlslib::version(),
            curl_zlib::version(),
            curl_brotli::version(),
            curl_zstd::version(),
            if cfg!(feature = "threaded-resolver") {
                String::new()
            } else {
                format!(" c-ares/{}", curl_backends::dns::version())
            },
            curl_idn2::Shown,
            curl_psl::version(),
            curl_backends::ssh::NAME,
            curl_backends::ssh::version(),
            curl_nghttp2::version(),
            quic,
            gss_shown(),
            ldap_shown()
        );
        let said = CurlVersion.to_string();
        assert_eq!(said, want);
        let named = if cfg!(feature = "gnutls") {
            " GnuTLS/3."
        } else if cfg!(feature = "wolfssl") {
            " wolfSSL/5."
        } else if cfg!(feature = "rustls") {
            " rustls-ffi/0.15.5/rustls/0.23."
        } else {
            " mbedTLS/3."
        };
        assert!(said.contains(named), "{said}");
    }
}
