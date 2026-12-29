//! What the library crates' build scripts share: where a C library is,
//! from pkg-config, and whether it has a function, as the C build's
//! CMake finds and checks them. Build scripts only: aborting on a failed
//! allocation is fine here.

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
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// Whether the target's C is MSVC's, which finds vcpkg's libraries
/// through its own environment and asks pkg-config nothing.
fn msvc() -> bool {
    std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "msvc")
}

/// pkg-config's words for `package` under `flag`, or none where it does
/// not know the package, is not installed, or the target is MSVC's.
pub fn pkg_config(package: &str, flag: &str) -> Option<Vec<String>> {
    if msvc() {
        return None;
    }
    let out = Command::new("pkg-config")
        .args([flag, package])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).expect("pkg-config's output is text");
    Some(text.split_whitespace().map(str::to_owned).collect())
}

/// Links `lib`, from where pkg-config's `package` says it is when that
/// is outside the linker's own paths (Homebrew's on macOS), as CMake's
/// find modules take it.
pub fn link(lib: &str, package: &str) {
    println!("cargo::rerun-if-env-changed=PKG_CONFIG_PATH");
    println!("cargo::rerun-if-env-changed=PKG_CONFIG_LIBDIR");
    println!("cargo::rustc-link-lib={lib}");
    for dir in library_dirs(package) {
        println!("cargo::rustc-link-search=native={}", dir.display());
    }
}

/// The directories pkg-config's `package` names for its libraries.
pub fn library_dirs(package: &str) -> Vec<PathBuf> {
    pkg_config(package, "--libs-only-L")
        .unwrap_or_default()
        .iter()
        .filter_map(|w| w.strip_prefix("-L"))
        .map(PathBuf::from)
        .collect()
}

/// The directories pkg-config's `package` names for its headers.
pub fn include_dirs(package: &str) -> Vec<PathBuf> {
    pkg_config(package, "--cflags-only-I")
        .unwrap_or_default()
        .iter()
        .filter_map(|w| w.strip_prefix("-I"))
        .map(PathBuf::from)
        .collect()
}

/// What the build's LDAP library, libldap and liblber from where
/// pkg-config finds them (the system's otherwise, as macOS's), can do,
/// as CMake's `check_function_exists` decides it. The LDAP crate links
/// it, and the core lists the LDAP protocols, by this one answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LdapLibrary {
    /// It links, with `ldap_init`: C's build has LDAP.
    pub links: bool,
    /// It has `ldap_init_fd`: C's build takes `lib/openldap.c`
    /// (`USE_OPENLDAP`), `lib/ldap.c` otherwise.
    pub init_fd: bool,
}

/// The build's LDAP library, as [`LdapLibrary`] says.
pub fn ldap() -> LdapLibrary {
    println!("cargo::rerun-if-env-changed=PKG_CONFIG_PATH");
    println!("cargo::rerun-if-env-changed=PKG_CONFIG_LIBDIR");
    let mut libs: Vec<String> = ["ldap", "lber"]
        .iter()
        .flat_map(|package| library_dirs(package))
        .map(|dir| format!("-L{}", dir.display()))
        .collect();
    libs.extend(["-lldap".to_owned(), "-llber".to_owned()]);
    let links = function_exists("ldap_init", "ldap_init", &libs);
    LdapLibrary {
        links,
        init_fd: links && function_exists("ldap_init_fd", "ldap_init_fd", &libs),
    }
}

/// Whether a program calling `function` links with `libs` (linker
/// words: `-L`, `-l`, `-framework`), as CMake's `check_function_exists`
/// decides it. `name` names the program in the build's output directory.
pub fn function_exists(name: &str, function: &str, libs: &[String]) -> bool {
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let src = out.join(format!("{name}.c"));
    // CMake's CheckFunctionExists.c: declared with no prototype, so any
    // signature links.
    std::fs::write(
        &src,
        format!("char {function}(void);\nint main(void) {{ return (int){function}(); }}\n"),
    )
    .expect("the build's output directory is writable");
    let compiler = cc::Build::new()
        .cargo_metadata(false)
        .cargo_warnings(false)
        .get_compiler();
    let mut cmd = compiler.to_command();
    if compiler.is_like_msvc() {
        cmd.arg(&src)
            .arg(format!("/Fe{}", out.join(name).display()))
            .arg(format!("/Fo{}", out.join(format!("{name}.obj")).display()))
            .arg("/link")
            .args(libs);
    } else {
        cmd.arg(&src).arg("-o").arg(out.join(name)).args(libs);
    }
    cmd.output().is_ok_and(|o| o.status.success())
}

/// The bundles CMake looks for, in its order.
const BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/usr/share/ssl/certs/ca-bundle.crt",
    "/usr/local/share/certs/ca-root-nss.crt",
    "/etc/ssl/cert.pem",
];

/// The directory CMake looks in for certificates stored one per file.
const CA_PATH: &str = "/etc/ssl/certs";

/// The environment variables that set the build's default CA bundle and
/// path. CMake is given its settings by hand, under names that a shell may
/// hold for another use: the tool reads `CURL_CA_BUNDLE` as it runs. Taken
/// from the builder's environment under such a name, one would become the
/// default of everyone who uses the build.
const BUILD_BUNDLE: &str = "CURL_BUILD_CA_BUNDLE";
const BUILD_PATH: &str = "CURL_BUILD_CA_PATH";

/// Decide where the TLS library looks for certificates to trust when a
/// transfer names none, as CMake decides it for the C build
/// (CMakeLists.txt's `CURL_CA_BUNDLE` and `CURL_CA_PATH`, here
/// [`BUILD_BUNDLE`] and [`BUILD_PATH`] in the environment, the same for
/// every library that takes a bundle), and write it to `ca.rs` in the
/// build's output directory, for the crate to include: `CA_BUNDLE` and
/// `CA_PATH`.
pub fn write_ca_defaults() {
    let (bundle, path) = ca_defaults();
    let out = Path::new(&std::env::var("OUT_DIR").expect("cargo names it")).join("ca.rs");
    let text = format!(
        "/// The file of certificates to trust when a transfer names none.\n\
         pub(crate) const CA_BUNDLE: Option<&str> = {bundle:?};\n\
         /// The directory of them, likewise.\n\
         pub(crate) const CA_PATH: Option<&str> = {path:?};\n"
    );
    std::fs::write(out, text).expect("the output directory is writable");
}

/// What one of CMake's two settings says: none, find it, or this.
enum Setting {
    None,
    Auto,
    Set(String),
}

/// The build's CA bundle and path as `var`, its environment, sets them.
fn settings(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> (Setting, Setting) {
    (
        setting_of(BUILD_BUNDLE, var(BUILD_BUNDLE)),
        setting_of(BUILD_PATH, var(BUILD_PATH)),
    )
}

/// What to tell a builder whose environment `var` has a setting under
/// CMake's name for it and not under ours, `name`: that it sets nothing.
fn passed_over(name: &str, var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<String> {
    let cmake = name.replace("_BUILD_", "_");
    (var(name).is_none() && var(&cmake).is_some()).then(|| {
        format!("{cmake} is not read by the build: set {name} to choose the default it names")
    })
}

/// The setting `name` with `value`: one that is not text cannot be
/// written to the source, and fails the build like the empty one.
fn setting_of(name: &str, value: Option<std::ffi::OsString>) -> Setting {
    let Some(value) = value else {
        return Setting::Auto;
    };
    match value.to_str() {
        Some("auto") => Setting::Auto,
        Some("none") => Setting::None,
        None | Some("") => panic!("Invalid value of {name}. Use 'none', 'auto' or a path."),
        Some(path) => Setting::Set(path.into()),
    }
}

/// Whether CMake looks for a bundle or path on this machine, `var` the
/// build script's environment: not where it builds for another machine
/// or for Windows, where `/etc` is a directory of the current drive that
/// any user may make, nor where the system's store is the default trust
/// store (`NOT CMAKE_CROSSCOMPILING AND NOT WIN32 AND NOT
/// USE_APPLE_SECTRUST AND NOT CURL_CA_NATIVE`).
fn searches(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    var("TARGET") == var("HOST")
        && var("CARGO_CFG_WINDOWS").is_none()
        && var("CARGO_FEATURE_APPLE_SECTRUST").is_none()
        && var("CARGO_FEATURE_NATIVE_CA").is_none()
}

/// The CA bundle and path as CMake decides them: each from the
/// environment if set there, else found on this machine where CMake
/// looks (`searches`); a bundle or path set explicitly stops the other
/// being looked for.
pub fn ca_defaults() -> (Option<String>, Option<String>) {
    let searches = searches(|name| std::env::var_os(name));
    for name in [BUILD_BUNDLE, BUILD_PATH] {
        println!("cargo::rerun-if-env-changed={name}");
        if let Some(why) = passed_over(name, |name| std::env::var_os(name)) {
            println!("cargo::warning={why}");
        }
    }
    let first_bundle = || BUNDLES.iter().find(|b| Path::new(b).exists());
    defaults(
        settings(|name| std::env::var_os(name)),
        searches,
        || first_bundle().map(|b| b.to_string()),
        || hashed_certificates(CA_PATH),
    )
}

/// The CA bundle and path from their settings, `bundle` and `path`:
/// what is left to be found is, if the build `searches`, by `find` and
/// `has_path`, unless the other is set.
fn defaults(
    (bundle, path): (Setting, Setting),
    searches: bool,
    find: impl FnOnce() -> Option<String>,
    has_path: impl FnOnce() -> bool,
) -> (Option<String>, Option<String>) {
    let find_bundle = matches!(bundle, Setting::Auto) && searches;
    let find_path = matches!(path, Setting::Auto) && searches;
    let mut bundle = match bundle {
        Setting::Set(b) => Some(b),
        Setting::None | Setting::Auto => None,
    };
    let mut path = match path {
        Setting::Set(p) => Some(p),
        Setting::None | Setting::Auto => None,
    };
    let skip = (bundle.is_some() && find_path) || (path.is_some() && find_bundle);
    if !skip {
        if find_bundle {
            bundle = find();
        }
        if find_path && has_path() {
            path = Some(CA_PATH.into());
        }
    }
    (bundle, path)
}

/// Whether `dir` holds a certificate named as OpenSSL's hashed lookup
/// names them: eight hex digits, then `.0`.
fn hashed_certificates(dir: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        name.len() == 10
            && name.ends_with(".0")
            && name.as_bytes()[..8]
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The machine is searched for certificates only in a build for
    /// itself, and never in one for Windows, native or not.
    #[test]
    fn certificates_are_looked_for_where_cmake_looks() {
        let of = |vars: &[(&str, &str)]| {
            searches(|name| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, value)| value.into())
            })
        };
        let linux = ("HOST", "x86_64-unknown-linux-gnu");
        let windows = ("HOST", "x86_64-pc-windows-msvc");
        assert!(of(&[linux, ("TARGET", linux.1)]));
        assert!(!of(&[linux, ("TARGET", "aarch64-unknown-linux-gnu")]));
        assert!(!of(&[
            windows,
            ("TARGET", windows.1),
            ("CARGO_CFG_WINDOWS", "")
        ]));
        for feature in ["CARGO_FEATURE_APPLE_SECTRUST", "CARGO_FEATURE_NATIVE_CA"] {
            assert!(!of(&[linux, ("TARGET", linux.1), (feature, "1")]));
        }
    }

    /// Each is found only where it is left to be and the build searches,
    /// and neither where the other is set.
    #[test]
    fn what_is_set_stops_the_search_for_the_other() {
        let of = |bundle: &str, path: &str, searches| {
            let setting = |s: &str| setting_of("X", Some(s.into()));
            let (bundle, path) = defaults(
                (setting(bundle), setting(path)),
                searches,
                || Some("found".into()),
                || true,
            );
            format!(
                "{} {}",
                bundle.unwrap_or("-".into()),
                path.unwrap_or("-".into())
            )
        };
        for (bundle, path, searches, both) in [
            ("auto", "auto", true, "found /etc/ssl/certs"),
            ("auto", "auto", false, "- -"),
            ("/b", "auto", true, "/b -"),
            ("auto", "/p", true, "- /p"),
            ("/b", "/p", true, "/b /p"),
            ("/b", "auto", false, "/b -"),
            ("none", "auto", true, "- /etc/ssl/certs"),
            ("auto", "none", true, "found -"),
            ("none", "none", true, "- -"),
        ] {
            assert_eq!(
                of(bundle, path, searches),
                both,
                "{bundle} {path} {searches}"
            );
        }
    }

    /// What the builder's shell holds for the tool sets no default of the
    /// build's: it is told of, where nothing else is set, and passed over.
    #[test]
    fn the_tool_s_variable_sets_no_default() {
        let old = |name: &str| {
            ["CURL_CA_BUNDLE", "CURL_CA_PATH"]
                .contains(&name)
                .then(|| "/shell".into())
        };
        assert!(matches!(settings(old), (Setting::Auto, Setting::Auto)));
        let told = passed_over(BUILD_BUNDLE, old).unwrap();
        assert!(told.starts_with("CURL_CA_BUNDLE is not read"), "{told}");
        let told = passed_over(BUILD_PATH, old).unwrap();
        assert!(told.starts_with("CURL_CA_PATH is not read"), "{told}");
        let both = |name: &str| match name {
            "CURL_BUILD_CA_BUNDLE" => Some("/bundle".into()),
            "CURL_BUILD_CA_PATH" => Some("/path".into()),
            _ => old(name),
        };
        let (bundle, path) = settings(both);
        assert!(matches!(bundle, Setting::Set(b) if b == "/bundle"));
        assert!(matches!(path, Setting::Set(p) if p == "/path"));
        assert_eq!(passed_over(BUILD_BUNDLE, both), None);
        assert_eq!(passed_over(BUILD_BUNDLE, |_| None), None);
    }

    #[test]
    fn a_setting_is_none_auto_or_a_path() {
        let of = |value: &str| setting_of("X", Some(value.into()));
        assert!(matches!(setting_of("X", None), Setting::Auto));
        assert!(matches!(of("auto"), Setting::Auto));
        assert!(matches!(of("none"), Setting::None));
        assert!(matches!(of("/a/b"), Setting::Set(p) if p == "/a/b"));
    }

    /// A path that is not text is refused, not passed over for one found.
    #[cfg(unix)]
    #[test]
    #[should_panic(expected = "Invalid value of X")]
    fn a_setting_that_is_not_text_fails_the_build() {
        use std::os::unix::ffi::OsStringExt as _;
        setting_of("X", Some(std::ffi::OsString::from_vec(b"/a\xff".to_vec())));
    }
}
