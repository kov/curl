//! Report the build's compile-time toggles, one `name: ON|OFF` per line.
//!
//! The test suites read this to decide which tests apply. The names are
//! those of `src/curlinfo.c`. A capability reads ON only once it is
//! implemented.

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

use curl_core::ldap::LdapLibrary;

/// The tool's TLS library, which says what it can do; the rest of it is
/// the tool's.
#[allow(dead_code)]
#[path = "../tlslib.rs"]
mod tlslib;

/// The toggles fixed whatever the build; `resolv-threaded` follows the
/// library's resolver (`toggles`).
const TOGGLES: &[(&str, bool)] = &[
    ("bindlocal", true),
    ("cookies", true),
    ("basic-auth", true),
    ("bearer-auth", true),
    ("digest", true),
    ("negotiate-auth", true),
    ("aws", true),
    ("httpsig", true),
    ("DoH", true),
    ("HTTP-auth", true),
    ("Mime", true),
    ("netrc", true),
    ("parsedate", true),
    ("proxy", true),
    ("shuffle-dns", true),
    // Asked of the library: see `toggles`.
    ("resolv-threaded", false),
    // The type-checking macros of the C headers, which ship unchanged.
    ("typecheck", true),
    // Error codes have their full messages.
    ("verbose-strings", true),
    // Asked of the platform: see `toggles`.
    ("wakeup", true),
    ("headers-api", true),
    ("xattr", true),
    ("form-api", true),
    // `time_t` and `curl_off_t` are 64 bits wide.
    ("large-time", true),
    ("large-size", true),
    // The rewrite's own, whatever the TLS library: C's build takes them
    // from its TLS library or the system, and over Rustls has neither
    // (`DIVERGENCE.md`, "Hashes C takes from its TLS library").
    ("md5", true),
    ("sha256", true),
    // Asked of the TLS library: see `toggles`.
    ("sha512-256", true),
    ("win32-ca-searchpath", false),
    ("win32-ca-search-safe", false),
    ("--libcurl", true),
    ("override-dns", false),
    ("ssl-sessions", true),
    ("cert-status", true),
    ("crlfile", true),
    // Asked of the platform: see `toggles`.
    ("getrlimit", true),
    // Asked of the LDAP library: see `toggles`.
    ("openldap", true),
    ("winldap", true),
];

/// Each toggle, `httpsig` ON where the library signs messages,
/// `sha512-256` where the build's TLS library has the hash, `cert-status`
/// ON where the TLS library checks a stapled status and `crlfile` where it
/// reads a revocation list, `openldap` or `winldap` as the LDAP library is
/// driven, `resolv-threaded` ON when the library resolves with the
/// threaded resolver, and `override-dns` where a debug build's c-ares takes
/// `CURL_DNS_SERVER`. On Windows `wakeup` and `getrlimit` are OFF, as C's
/// build there has no wakeup socket pair (`ENABLE_WAKEUP`, not under
/// Winsock) and no `getrlimit`.
fn toggles() -> impl Iterator<Item = (&'static str, bool)> {
    let threaded = cfg!(feature = "threaded-resolver");
    let signs = curl_core::version::version()
        .features
        .contains(&curl_core::version::Feature::Httpsig);
    TOGGLES.iter().map(move |&(name, on)| match name {
        "resolv-threaded" => (name, threaded),
        "override-dns" => (name, !threaded && cfg!(feature = "debug-hooks")),
        "wakeup" | "getrlimit" => (name, on && cfg!(unix)),
        // A build without an Ed25519 library (Schannel's) signs nothing,
        // as C's build with it.
        "httpsig" => (name, on && signs),
        // Schannel checks no stapled status, as C's build with it.
        "cert-status" => (name, on && tlslib::support().cert_status),
        "crlfile" => (name, on && tlslib::support().crl_file),
        // OpenLDAP is libldap over the connection's own socket
        // (`lib/openldap.c`), not the older one of macOS (`lib/ldap.c`).
        "openldap" => (
            name,
            on && matches!(curl_ldap::library(), Some(LdapLibrary::Fd(_))),
        ),
        "winldap" => (
            name,
            on && cfg!(windows) && matches!(curl_ldap::library(), Some(LdapLibrary::Local(_))),
        ),
        // C has SHA-512/256 only where its TLS library has it.
        "sha512-256" => (name, on && tlslib::hashes().sha512_256),
        _ => (name, on),
    })
}

fn main() {
    for (name, on) in toggles() {
        println!("{name}: {}", if on { "ON" } else { "OFF" });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The threaded resolver is reported as C's curlinfo reports it, which
    /// the test suites read to run its tests.
    #[test]
    fn the_threaded_resolver_is_reported_as_the_library_has_it() {
        let threaded = toggles().find(|&(n, _)| n == "resolv-threaded");
        assert_eq!(
            threaded,
            Some(("resolv-threaded", cfg!(feature = "threaded-resolver")))
        );
    }

    /// What the platform decides is reported as C's build there reports
    /// it: a wakeup socket pair and `getrlimit` on Unix, neither on
    /// Windows.
    #[test]
    fn the_platform_s_toggles_are_reported_as_c_s_build_there() {
        let on = |name| toggles().find(|&(n, _)| n == name).map(|(_, on)| on);
        assert_eq!(on("wakeup"), Some(cfg!(unix)));
        assert_eq!(on("getrlimit"), Some(cfg!(unix)));
    }

    /// A revocation list and the LDAP library are reported as C's build
    /// with the same libraries reports them: the test suites skip the
    /// tests of `--crlfile` and of LDAP where they read OFF. wolfSSL has
    /// revocation lists where it is built with them (`HAVE_CRL`), as the
    /// one tested with is.
    #[test]
    fn revocation_lists_and_the_ldap_library_are_reported_as_the_build_has_them() {
        let on = |name| toggles().find(|&(n, _)| n == name).map(|(_, on)| on);
        assert_eq!(
            on("crlfile"),
            Some(cfg!(any(
                feature = "openssl-tls",
                feature = "gnutls",
                feature = "mbedtls",
                feature = "wolfssl",
                feature = "rustls"
            )))
        );
        assert_eq!(on("winldap"), Some(cfg!(windows)));
        if curl_ldap::library().is_none() || cfg!(any(windows, target_os = "macos")) {
            assert_eq!(on("openldap"), Some(false));
        } else {
            assert_eq!(on("openldap"), Some(true));
        }
    }

    /// Message signatures are reported as the build has them: with
    /// OpenSSL's Ed25519, GnuTLS's nettle or wolfSSL's wolfCrypt, not with
    /// Schannel, which has none, as C's builds with each.
    #[test]
    fn message_signatures_are_reported_as_the_tls_library_has_them() {
        let on = toggles().find(|&(n, _)| n == "httpsig").map(|(_, on)| on);
        assert_eq!(
            on,
            Some(cfg!(any(
                feature = "openssl-tls",
                feature = "gnutls",
                feature = "wolfssl"
            )))
        );
    }

    /// Every toggle C's curlinfo prints is printed, in its order: one it
    /// adds and this leaves out reads as OFF to the test suites, which
    /// then skip the tests needing it on this build alone.
    #[test]
    fn the_toggles_are_c_s_in_c_s_order() {
        let source = include_str!("../../../../src/curlinfo.c");
        let c: Vec<&str> = source
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.strip_suffix(": \"")?.into())
            .collect();
        assert!(c.len() > 30, "{c:?}");
        let ours: Vec<&str> = toggles().map(|(n, _)| n).collect();
        assert_eq!(ours, c);
    }

    /// MD5 and SHA-256 are reported present in every build, Rustls's
    /// among them, whose C build has neither: the rewrite computes both
    /// itself, so the test suites run what needs them. SHA-512/256 is
    /// reported as the build's TLS library has it, as C's build with the
    /// same takes it.
    #[test]
    fn the_hashes_are_reported_as_the_build_has_them() {
        let on = |name| toggles().find(|&(n, _)| n == name).map(|(_, on)| on);
        assert_eq!(on("md5"), Some(true));
        assert_eq!(on("sha256"), Some(true));
        assert_eq!(
            on("sha512-256"),
            Some(cfg!(any(
                feature = "openssl-tls",
                feature = "gnutls",
                feature = "wolfssl"
            )))
        );
    }
}
