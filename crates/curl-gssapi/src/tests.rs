#[cfg(not(gss_gnu))]
mod ccache;
#[cfg(not(gss_gnu))]
mod peek;

use curl_alloc::OutOfMemory;
use curl_core::gss::{
    Flags, Gss, GssCall, GssContext, GssFailure, GssFailureKind, GssNote, GssStatus, Mech,
    StepSink, Style, Target,
};
#[cfg(not(gss_gnu))]
use curl_core::gss::{Progress, Step};

use crate::{GSSAPI, sys};
#[cfg(not(gss_gnu))]
use crate::{KRB5_OID, NTLMSSP_OID, SPNEGO_OID};
#[cfg(not(gss_gnu))]
use ccache::{Kdcless, Key};

/// `GSS_S_FAILURE` and `GSS_S_NO_CONTEXT`, as `<gssapi/gssapi.h>` has
/// them: the tests do not take the crate's own.
const FAILURE: u32 = 0x000d_0000;
const NO_CONTEXT: u32 = 0x0008_0000;

/// What a step put out.
#[derive(Default)]
struct Collected {
    token: Option<Vec<u8>>,
    notes: Vec<GssNote>,
}

impl StepSink for Collected {
    fn token(&mut self, token: &[u8]) -> Result<(), OutOfMemory> {
        assert!(self.token.is_none(), "one token a step");
        self.token = Some(token.to_vec());
        Ok(())
    }

    fn note(&mut self, note: GssNote) {
        self.notes.push(note);
    }
}

const HTTP_AT_LOCALHOST: Target<'static> = Target::Service {
    service: b"HTTP",
    host: b"127.0.0.1",
};

const MUTUAL: Flags = Flags {
    mutual: true,
    delegate_by_policy: false,
    delegate: false,
};

fn described(status: &GssStatus, style: Style) -> Vec<u8> {
    let mut text = Vec::new();
    GSSAPI
        .describe(status, style, &mut |part| text.extend_from_slice(part))
        .unwrap();
    text
}

/// Runs the test `name` of this binary in a child with `env` set, the
/// environment being the whole process's, and asserts it passed.
fn in_child(name: &str, env: &[(&str, &str)]) {
    child_output(name, env);
}

/// As `in_child`, giving back what the child printed.
fn child_output(name: &str, env: &[(&str, &str)]) -> String {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env("CURL_GSSAPI_CHILD", name)
        .env_remove("CURL_STUB_GSS_CREDS");
    for (k, v) in env {
        command.env(k, v);
    }
    let out = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

#[cfg(not(gss_gnu))]
/// `env` as `in_child` takes it.
fn pairs(env: &[(String, String)]) -> Vec<(&str, &str)> {
    env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

#[cfg(not(gss_gnu))]
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// What `out` is handed, as one buffer.
fn handed(
    call: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>) -> Result<(), GssFailure>,
) -> Result<Vec<u8>, GssFailure> {
    let mut bytes = Vec::new();
    call(&mut |b| {
        bytes.extend_from_slice(b);
        Ok(())
    })?;
    Ok(bytes)
}

/// How `context`'s wrap, unwrap and initiator fail, in that order.
fn later_calls(context: &mut dyn GssContext) -> [GssFailure; 3] {
    [
        handed(|out| context.wrap(b"m", out)).unwrap_err(),
        handed(|out| context.unwrap(b"m", out)).unwrap_err(),
        handed(|out| context.initiator(out)).unwrap_err(),
    ]
}

/// The failures `later_calls` sees of a context the library has none for.
fn no_context() -> [GssFailure; 3] {
    let status = GssStatus::new(NO_CONTEXT, 0);
    [GssCall::Wrap, GssCall::Unwrap, GssCall::InquireContext]
        .map(|call| GssFailure::status(call, status))
}

/// Whether this process is the child running `name`.
fn is_child(name: &str) -> bool {
    std::env::var("CURL_GSSAPI_CHILD").is_ok_and(|n| n == name)
}

/// Without credentials, SPNEGO fails at acquiring them, and the library
/// says why in both of C's layouts.
#[cfg(not(gss_gnu))]
#[test]
fn without_credentials_spnego_fails_to_acquire_them() {
    let dir = std::env::temp_dir().join(format!("curl-gssapi-{}", std::process::id()));
    let cache = format!("FILE:{}/none", dir.display());
    in_child(
        "tests::without_credentials_in_a_child",
        &[
            ("KRB5CCNAME", &cache),
            ("KRB5_CONFIG", "/dev/null"),
            // The library's messages in English, as asserted.
            ("LC_ALL", "C"),
        ],
    );
}

#[cfg(not(gss_gnu))]
#[test]
fn without_credentials_in_a_child() {
    if !is_child("tests::without_credentials_in_a_child") {
        return;
    }
    let mut context = GSSAPI
        .context(HTTP_AT_LOCALHOST, Mech::Spnego, MUTUAL)
        .unwrap();
    // Before a step, and after one that made no context, the calls on a
    // context fail as the library's for no context.
    assert_eq!(later_calls(&mut *context), no_context());
    let mut sink = Collected::default();
    let failure = context.step(None, None, &mut sink).unwrap_err();
    assert_eq!(failure.call, GssCall::AcquireCred);
    assert_eq!(later_calls(&mut *context), no_context());
    // Kerberos acquires nothing first: its step is what fails.
    let mut kerberos = GSSAPI
        .context(HTTP_AT_LOCALHOST, Mech::Kerberos, MUTUAL)
        .unwrap();
    let mut kerberos_sink = Collected::default();
    let kerberos_failure = kerberos.step(None, None, &mut kerberos_sink).unwrap_err();
    assert_eq!(kerberos_failure.call, GssCall::InitSecContext);
    assert!(
        matches!(kerberos_failure.kind, GssFailureKind::Status(_)),
        "{kerberos_failure:?}"
    );
    assert!(kerberos_sink.token.is_none());
    assert_eq!(later_calls(&mut *kerberos), no_context());
    let GssFailureKind::Status(status) = failure.kind else {
        panic!("{failure:?}");
    };
    assert!(sink.token.is_none());
    // The major code's message is the library's own, the same on any
    // machine; the minor code's, after it, speaks of the configuration.
    // C's trace (test 2077): "gss_acquire_cred() failed: No credentials
    // were supplied, ... inaccessible. No Kerberos credentials available
    // (default cache: KCM:). ".
    const MAJOR: &[u8] = b"No credentials were supplied, or the credentials were \
        unavailable or inaccessible";
    let log = described(&status, Style::Log);
    let minor = log.strip_prefix(MAJOR).and_then(|l| l.strip_prefix(b". "));
    let minor = minor.unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(&log)));
    assert!(
        minor.len() > 2 && minor.ends_with(b". "),
        "{}",
        String::from_utf8_lossy(&log)
    );
    // SOCKS5's layout: the major code's first message, ".\n", the minor
    // code's first message, without its period.
    let socks = described(&status, Style::Socks);
    let mut expected = MAJOR.to_vec();
    expected.extend_from_slice(b".\n");
    expected.extend_from_slice(&minor[..minor.len() - 2]);
    assert_eq!(
        String::from_utf8_lossy(&socks),
        String::from_utf8_lossy(&expected)
    );
}

/// The stub's own minor codes mean nothing to MIT krb5: a failed stub
/// step says nothing after its prefix, as test 2057's C trace has it
/// ("gss_init_sec_context() failed: "). GNU GSS, asked of a mechanism's
/// code with no mechanism named, says so.
#[test]
fn a_stub_status_has_no_text() {
    let status = GssStatus::new(FAILURE, 6);
    #[cfg(not(gss_gnu))]
    assert_eq!(described(&status, Style::Log), b"");
    #[cfg(gss_gnu)]
    assert_eq!(
        String::from_utf8_lossy(&described(&status, Style::Log)),
        "Message context invalid. "
    );
}

/// The binding's declarations are the header's: its codes, flags and
/// the layout of what it passes, as `csrc/layout.c` reads them from the
/// header C includes.
#[cfg(gss_layout)]
#[test]
fn the_declarations_are_the_header_s() {
    assert_eq!(sys::header_values(), sys::declared_values());
}

/// Delegation by policy is asked of the library where it has the flag;
/// GNU GSS has none, and the context says so instead.
#[test]
fn delegation_by_policy_is_asked_where_the_library_can() {
    let policy = Flags {
        delegate_by_policy: true,
        ..Flags::default()
    };
    let (flags, unsupported) = crate::req_flags(policy);
    #[cfg(not(gss_gnu))]
    assert_eq!(
        (flags, unsupported),
        (sys::GSS_C_REPLAY_FLAG | sys::GSS_C_DELEG_POLICY_FLAG, false)
    );
    #[cfg(gss_gnu)]
    assert_eq!((flags, unsupported), (sys::GSS_C_REPLAY_FLAG, true));
    let all = Flags {
        mutual: true,
        delegate_by_policy: false,
        delegate: true,
    };
    assert_eq!(
        crate::req_flags(all),
        (
            sys::GSS_C_REPLAY_FLAG | sys::GSS_C_MUTUAL_FLAG | sys::GSS_C_DELEG_FLAG,
            false
        )
    );
}

/// `curl -V` names GNU GSS as C does: `libgss/` and the header's
/// `GSS_VERSION`.
#[cfg(gss_gnu)]
#[test]
fn the_version_is_the_header_s() {
    assert_eq!(crate::NAME, "libgss");
    assert_eq!(Some(crate::version()), sys::header_version().to_str().ok());
}

/// GNU GSS without tickets: each mechanism's first step fails for want
/// of credentials, SPNEGO's too, as the library takes a mechanism it
/// does not have for Kerberos; what the library says of it, in both of
/// C's layouts; and delegation by policy noted at each step, before it.
#[cfg(gss_gnu)]
#[test]
fn gnu_without_tickets() {
    // Shishi's home of its own, its configuration empty.
    let home = std::env::temp_dir().join(format!("curl-gssapi-gnu-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("shishi.conf"), "").unwrap();
    let home_text = home.display().to_string();
    in_child(
        "tests::gnu_without_tickets_in_a_child",
        &[
            ("HOME", &home_text),
            ("SHISHI_HOME", &home_text),
            ("SHISHI_CONFIG", "/dev/null"),
            ("LC_ALL", "C"),
        ],
    );
    std::fs::remove_dir_all(&home).unwrap();
}

#[cfg(gss_gnu)]
#[test]
fn gnu_without_tickets_in_a_child() {
    if !is_child("tests::gnu_without_tickets_in_a_child") {
        return;
    }
    let policy = Flags {
        delegate_by_policy: true,
        ..MUTUAL
    };
    /// `GSS_S_NO_CRED`.
    const NO_CRED: u32 = 7 << 16;
    const MAJOR: &str = "No credentials were supplied, or the credentials were \
        unavailable or inaccessible";
    const MINOR: &str = "Principal in credential cache does not match desired name";
    for mech in [Mech::Spnego, Mech::Kerberos] {
        for flags in [MUTUAL, policy] {
            let mut context = GSSAPI.context(HTTP_AT_LOCALHOST, mech, flags).unwrap();
            assert_eq!(later_calls(&mut *context), no_context());
            let mut sink = Collected::default();
            let failure = context.step(None, None, &mut sink).unwrap_err();
            assert_eq!(failure.call, GssCall::InitSecContext, "{mech:?}");
            let GssFailureKind::Status(status) = failure.kind else {
                panic!("{failure:?}");
            };
            assert_eq!(status.codes().0, NO_CRED);
            assert!(sink.token.is_none());
            let noted: &[GssNote] = if flags.delegate_by_policy {
                &[GssNote::NoDelegationPolicy]
            } else {
                &[]
            };
            assert_eq!(sink.notes, noted, "{flags:?}");
            assert_eq!(
                String::from_utf8_lossy(&described(&status, Style::Log)),
                format!("{MAJOR}. {MINOR}. ")
            );
            assert_eq!(
                String::from_utf8_lossy(&described(&status, Style::Socks)),
                format!("{MAJOR}.\n{MINOR}")
            );
            assert_eq!(later_calls(&mut *context), no_context());
        }
    }
}

/// The version `curl -V` names is the library's as pkg-config has it, or
/// else `krb5-config` (macOS), as C's CMake build finds it.
#[cfg(not(gss_gnu))]
#[test]
fn the_version_is_pkg_config_s() {
    let out = std::process::Command::new("pkg-config")
        .args(["--modversion", "mit-krb5-gssapi"])
        .output()
        .unwrap();
    if out.status.success() {
        assert_eq!(
            crate::version(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
        return;
    }
    let out = std::process::Command::new("krb5-config")
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        format!("Kerberos 5 release {}", crate::version()),
        text.trim()
    );
}

#[cfg(gss_set_neg_mechs)]
/// The mechanisms the library has, and a copy without one of them.
#[test]
fn a_set_of_mechanisms_leaves_one_out() {
    let all = sys::OidSet::mechanisms().unwrap();
    let has = |set: &sys::OidSet, oid: &[u8]| set.oids().any(|member| member == oid);
    assert!(has(&all, KRB5_OID) && has(&all, SPNEGO_OID));
    let without = all.without(KRB5_OID).unwrap();
    assert!(!has(&without, KRB5_OID) && has(&without, SPNEGO_OID));
    assert_eq!(without.oids().count(), all.oids().count() - 1);
}

/// With a cached ticket and a KDC that answers nothing, the library's
/// own contexts: what each step gives back, and what is done with a
/// context the step made.
#[cfg(not(gss_gnu))]
#[test]
fn the_library_s_contexts_from_a_cached_ticket() {
    let kdcless = Kdcless::new("contexts", Key::Aes256);
    let mut env = kdcless.env();
    env.push((
        "CURL_GSSAPI_CACHE".into(),
        kdcless.cache().display().to_string(),
    ));
    in_child("tests::cached_ticket_in_a_child", &pairs(&env));
}

#[cfg(not(gss_gnu))]
#[test]
fn cached_ticket_in_a_child() {
    if !is_child("tests::cached_ticket_in_a_child") {
        return;
    }
    // Credentials for Kerberos alone have no mechanisms of SPNEGO's to
    // narrow: refused, where C goes on with them.
    #[cfg(gss_set_neg_mechs)]
    {
        let all = sys::OidSet::mechanisms().unwrap();
        let mut kerberos = sys::OidSet::mechanisms().unwrap();
        for oid in all.oids().filter(|&oid| oid != KRB5_OID) {
            kerberos = kerberos.without(oid).unwrap();
        }
        let cred = sys::Cred::acquire_for(Some(&kerberos)).unwrap();
        let refused = crate::without_ntlm(cred).map(|_| ()).unwrap_err();
        assert_eq!(refused.call, GssCall::SetNegMechs, "{refused:?}");
        let cred = sys::Cred::acquire().unwrap();
        assert!(crate::without_ntlm(cred).is_ok());
    }
    let both = |progress| Step {
        progress,
        confidentiality: true,
        integrity: true,
    };
    // Kerberos without mutual authentication is done with its first
    // token: the ticket, in the mechanism's framing.
    let mut context = GSSAPI
        .context(HTTP_AT_LOCALHOST, Mech::Kerberos, Flags::default())
        .unwrap();
    let mut sink = Collected::default();
    let step = context.step(None, None, &mut sink).unwrap();
    assert_eq!(step, both(Progress::Complete));
    let token = sink.token.unwrap();
    assert!(token[0] == 0x60 && contains(&token, KRB5_OID), "{token:x?}");
    assert!(sink.notes.is_empty());
    // Integrity only: the message goes in the clear.
    let wrapped = handed(|out| context.wrap(b"a message", out)).unwrap();
    assert!(contains(&wrapped, b"a message"), "{wrapped:x?}");
    let initiator = handed(|out| context.initiator(out)).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&initiator),
        String::from_utf8_lossy(ccache::CLIENT)
    );
    let failure = handed(|out| context.unwrap(b"not a token", out)).unwrap_err();
    assert_eq!(failure.call, GssCall::Unwrap);
    let GssFailureKind::Status(status) = failure.kind else {
        panic!("{failure:?}");
    };
    assert_ne!(status.codes().0, NO_CONTEXT);
    // Mutual authentication waits for the peer's answer, whatever is
    // asked of delegation.
    for flags in [
        MUTUAL,
        Flags {
            delegate_by_policy: true,
            ..MUTUAL
        },
        Flags {
            delegate: true,
            ..MUTUAL
        },
    ] {
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Kerberos, flags)
            .unwrap();
        let mut sink = Collected::default();
        let step = context.step(None, None, &mut sink).unwrap();
        assert_eq!(step.progress, Progress::Continue, "{flags:?}");
        assert!(!sink.token.unwrap().is_empty());
    }
    // The context's mechanism, as the library says it.
    let name = sys::Name::import(b"HTTP@127.0.0.1", sys::NameKind::HostBased).unwrap();
    let mut ctx = sys::Ctx::new();
    let init = ctx.init(None, &name, KRB5_OID, sys::GSS_C_REPLAY_FLAG, None, None);
    assert_eq!(init.major, sys::GSS_S_COMPLETE);
    let made = ctx.made().expect("a first step makes the context");
    assert_eq!(made.mech_is(KRB5_OID), Ok(true));
    assert_eq!(made.mech_is(NTLMSSP_OID), Ok(false));
    // SPNEGO sends Kerberos's token in its own, and not NTLM's.
    let mut context = GSSAPI
        .context(HTTP_AT_LOCALHOST, Mech::Spnego, MUTUAL)
        .unwrap();
    let mut sink = Collected::default();
    let step = context.step(None, None, &mut sink).unwrap();
    assert_eq!(step.progress, Progress::Continue);
    let token = sink.token.unwrap();
    assert!(
        token[0] == 0x60 && contains(&token, SPNEGO_OID) && contains(&token, KRB5_OID),
        "{token:x?}"
    );
    assert!(sink.notes.is_empty());
    // Its credentials are acquired once: with the cache gone, the next
    // step still gets as far as the library's reading of the answer.
    std::fs::remove_file(std::env::var("CURL_GSSAPI_CACHE").unwrap()).unwrap();
    let mut sink = Collected::default();
    let failure = context
        .step(Some(b"not a token"), None, &mut sink)
        .unwrap_err();
    assert_eq!(failure.call, GssCall::InitSecContext, "{failure:?}");
}

/// The TLS channel's binding goes in the authenticator, where C puts
/// it, unless it is empty, which C passes as no binding at all.
#[cfg(not(gss_gnu))]
#[test]
fn the_binding_goes_in_the_authenticator() {
    let kdcless = Kdcless::new("binding", Key::Rc4);
    in_child("tests::binding_in_a_child", &pairs(&kdcless.env()));
}

#[cfg(not(gss_gnu))]
#[test]
fn binding_in_a_child() {
    if !is_child("tests::binding_in_a_child") {
        return;
    }
    let binding: &[u8] = b"tls-server-end-point:\x01\x02\x03";
    for (given, sent) in [
        (None, None),
        (Some(&b""[..]), None),
        (Some(binding), Some(binding)),
    ] {
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Kerberos, MUTUAL)
            .unwrap();
        let mut sink = Collected::default();
        context.step(None, given, &mut sink).unwrap();
        let checksum = peek::authenticator_checksum(&sink.token.unwrap(), Key::Rc4.bytes());
        // Its length, then the bindings' hash, then the flags.
        assert_eq!(checksum[..4], 16u32.to_le_bytes());
        assert_eq!(checksum[4..20], peek::bindings_hash(sent), "{given:?}");
        let flags = u32::from_le_bytes(checksum[20..24].try_into().unwrap());
        let asked = sys::GSS_C_MUTUAL_FLAG | sys::GSS_C_REPLAY_FLAG;
        assert_eq!(flags & asked, asked, "{flags:#x}");
    }
}

/// The longest text each of C's layouts holds: the minor code's message
/// names the cache, whose name sets its length.
#[cfg(not(gss_gnu))]
#[test]
fn a_long_status_text_is_cut_where_c_cuts_it() {
    let base = std::env::temp_dir().join(format!("curl-gssapi-long-{}", std::process::id()));
    let base = base.display().to_string();
    // A cache name of `len` bytes, its parts short enough to be names.
    let name_of = |len: usize| {
        let mut path = format!("{base}/");
        let fill = len - path.len();
        for i in 0..fill {
            path.push(if i % 100 == 99 && i + 1 < fill {
                '/'
            } else {
                'a'
            });
        }
        path
    };
    let probe = |path: &str| {
        let cache = format!("FILE:{path}");
        let out = child_output(
            "tests::long_status_in_a_child",
            &[
                ("KRB5CCNAME", &cache),
                ("KRB5_CONFIG", "/dev/null"),
                ("LC_ALL", "C"),
            ],
        );
        let field = |key: &str| {
            // After the harness's "test ... ", on the same line.
            let line = out.lines().find_map(|l| l.split_once(key)).unwrap().1;
            (line != "too long").then(|| unhex(line))
        };
        (field("log=").unwrap(), field("socks="))
    };
    let short = name_of(base.len() + 2);
    let (log, _) = probe(&short);
    // The major code's message, then the minor code's, each with ". ".
    let major = log.windows(2).position(|w| w == b". ").unwrap();
    let minor = &log[major + 2..log.len() - 2];
    assert!(
        contains(minor, short.as_bytes()),
        "{}",
        String::from_utf8_lossy(&log)
    );
    // The probe for the two messages' lengths adding up to `sum`.
    let at = |sum: usize| {
        let path = name_of(short.len() + sum - major - minor.len());
        let expected_minor = String::from_utf8_lossy(minor).replace(&short, &path);
        assert_eq!(major + expected_minor.len(), sum);
        let (log, socks) = probe(&path);
        let mut whole = log[..major].to_vec();
        whole.extend_from_slice(b".\n");
        whole.extend_from_slice(expected_minor.as_bytes());
        (log, socks, whole, expected_minor)
    };
    // `Curl_gss_log_error` adds a message while it and its ". " leave
    // room for one more byte than the NUL.
    let (log, socks, whole, minor) = at(1018);
    let mut expected = log[..major + 2].to_vec();
    expected.extend_from_slice(minor.as_bytes());
    expected.extend_from_slice(b". ");
    assert_eq!(log, expected);
    assert_eq!(socks.as_ref(), Some(&whole));
    let (log, _, _, _) = at(1019);
    assert_eq!(log.len(), major + 2);
    // `check_gss_err` holds 1023 bytes and its NUL, or says nothing.
    let (_, socks, whole, _) = at(1021);
    assert_eq!(whole.len(), 1023);
    assert_eq!(socks, Some(whole));
    let (_, socks, _, _) = at(1022);
    assert_eq!(socks, None);
}

#[cfg(not(gss_gnu))]
#[test]
fn long_status_in_a_child() {
    if !is_child("tests::long_status_in_a_child") {
        return;
    }
    let mut context = GSSAPI
        .context(HTTP_AT_LOCALHOST, Mech::Spnego, MUTUAL)
        .unwrap();
    let failure = context
        .step(None, None, &mut Collected::default())
        .unwrap_err();
    let GssFailureKind::Status(status) = failure.kind else {
        panic!("{failure:?}");
    };
    println!("log={}", hex(&described(&status, Style::Log)));
    let mut socks = Vec::new();
    match GSSAPI.describe(&status, Style::Socks, &mut |part| {
        socks.extend_from_slice(part)
    }) {
        Ok(()) => println!("socks={}", hex(&socks)),
        Err(_) => println!("socks=too long"),
    }
}

#[cfg(not(gss_gnu))]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(not(gss_gnu))]
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[cfg(feature = "debug-hooks")]
mod stub {
    use super::*;

    /// Test 2056's expected token, decoded: what C's stub sends for
    /// `"KRB5_Alice"` (quotes and all, as runtests sets it) and
    /// `HTTP@127.0.0.1`.
    fn expected_2056() -> Vec<u8> {
        let test = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/data/test2056"
        ))
        .unwrap();
        let start = test.find("%b64[").unwrap() + 5;
        let end = test[start..].find("]b64%").unwrap() + start;
        test.as_bytes()[start..end].to_vec()
    }

    use curl_core::gss::Progress;

    fn step(
        context: &mut dyn curl_core::gss::GssContext,
        input: Option<&[u8]>,
    ) -> Result<(Progress, Vec<u8>), curl_core::gss::GssFailure> {
        let mut sink = Collected::default();
        let step = context.step(input, None, &mut sink)?;
        assert!(sink.notes.is_empty());
        // The stub claims neither protection, as C's gives back only the
        // flags asked for, and those only when done.
        assert!(!step.confidentiality && !step.integrity, "{step:?}");
        Ok((step.progress, sink.token.unwrap()))
    }

    fn stub_failure(minor: u32) -> GssFailureKind {
        GssFailureKind::Status(GssStatus::new(FAILURE, minor))
    }

    #[test]
    fn the_stub_s_first_token_is_c_s() {
        in_child(
            "tests::stub::first_token_in_a_child",
            &[("CURL_STUB_GSS_CREDS", "\"KRB5_Alice\"")],
        );
    }

    #[test]
    fn first_token_in_a_child() {
        if !is_child("tests::stub::first_token_in_a_child") {
            return;
        }
        let expected = expected_2056();
        assert_eq!(expected.len(), 187);
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Spnego, MUTUAL)
            .unwrap();
        let (progress, token) = step(&mut *context, None).unwrap();
        assert_eq!(progress, Progress::Continue);
        assert_eq!(
            String::from_utf8_lossy(&token),
            String::from_utf8_lossy(&expected)
        );
        // A second first step is refused; the peer's "done" completes it,
        // with nothing more to send, which SPNEGO refuses.
        let failure = step(&mut *context, None).unwrap_err();
        assert_eq!(failure.kind, stub_failure(crate::stub::INVALID_CTX));
        let failure = step(&mut *context, Some(b"D")).unwrap_err();
        assert_eq!(failure.kind, GssFailureKind::EmptyToken);
    }

    /// NTLM alone: SPNEGO narrows it away, and no mechanism is left
    /// (test 2057's path).
    #[test]
    fn the_stub_leaves_ntlm_out_of_spnego() {
        in_child(
            "tests::stub::ntlm_in_a_child",
            &[("CURL_STUB_GSS_CREDS", "\"NTLM_Alice\"")],
        );
    }

    #[test]
    fn ntlm_in_a_child() {
        if !is_child("tests::stub::ntlm_in_a_child") {
            return;
        }
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Spnego, MUTUAL)
            .unwrap();
        let failure = step(&mut *context, None).unwrap_err();
        #[cfg(gss_set_neg_mechs)]
        {
            assert_eq!(failure.call, GssCall::InitSecContext);
            assert_eq!(failure.kind, stub_failure(crate::stub::NO_MECH));
        }
        // Without narrowing, SPNEGO settles on NTLM, which is refused.
        #[cfg(not(gss_set_neg_mechs))]
        assert_eq!(
            failure,
            GssFailure {
                call: GssCall::InquireContext,
                kind: GssFailureKind::NtlmChosen,
            }
        );
        // By Kerberos, with no credentials narrowing it, NTLM goes, and
        // continues to its third message, then is done.
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Kerberos, MUTUAL)
            .unwrap();
        let (_, token) = step(&mut *context, None).unwrap();
        assert!(token.starts_with(b"\"NTLM_Alice\":HTTP@127.0.0.1:2:"));
        let (_, token) = step(&mut *context, Some(b"C")).unwrap();
        assert!(token.starts_with(b"\"NTLM_Alice\":HTTP@127.0.0.1:3:"));
        let (progress, token) = step(&mut *context, Some(b"D")).unwrap();
        assert_eq!((progress, &token[..]), (Progress::Complete, &b""[..]));
    }

    /// Kerberos refused, NTLM next; Kerberos alone has nothing next.
    #[test]
    fn the_stub_continues_from_kerberos_to_ntlm() {
        in_child(
            "tests::stub::continue_in_a_child",
            &[("CURL_STUB_GSS_CREDS", "KRB5_NTLM")],
        );
    }

    #[test]
    fn continue_in_a_child() {
        if !is_child("tests::stub::continue_in_a_child") {
            return;
        }
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Kerberos, MUTUAL)
            .unwrap();
        let (progress, token) = step(&mut *context, None).unwrap();
        assert_eq!(progress, Progress::Continue);
        assert!(token.starts_with(b"KRB5_NTLM:HTTP@127.0.0.1:1:AAA"));
        let (_, token) = step(&mut *context, Some(b"C")).unwrap();
        assert!(token.starts_with(b"KRB5_NTLM:HTTP@127.0.0.1:2:AAA"));
        // Only 'D' and 'C' are answers.
        let failure = step(&mut *context, Some(b"X")).unwrap_err();
        assert_eq!(failure.kind, stub_failure(crate::stub::SERVER_ERR));
        // Done after NTLM's first message is an error.
        let failure = step(&mut *context, Some(b"D")).unwrap_err();
        assert_eq!(failure.kind, stub_failure(crate::stub::SERVER_ERR));
        // Under SPNEGO, NTLM is left out where the library can leave it
        // out: Kerberos refused ends it. Elsewhere SPNEGO goes on to
        // NTLM, which is refused.
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Spnego, MUTUAL)
            .unwrap();
        step(&mut *context, None).unwrap();
        let failure = step(&mut *context, Some(b"C")).unwrap_err();
        #[cfg(gss_set_neg_mechs)]
        assert_eq!(failure.kind, stub_failure(crate::stub::SERVER_ERR));
        #[cfg(not(gss_set_neg_mechs))]
        assert_eq!(failure.kind, GssFailureKind::NtlmChosen);
    }

    /// Credentials of C's whole room, or naming a target too long for
    /// the token, fail; the token is cut where C's is.
    #[test]
    fn the_stub_s_bounds_are_c_s() {
        let long = "K".repeat(250);
        in_child(
            "tests::stub::too_long_in_a_child",
            &[("CURL_STUB_GSS_CREDS", &long)],
        );
        // 190 bytes of credentials and a 9-byte target fit the room (190 +
        // 14 + 5 < 250), but not the 187-byte token: it is cut at 186, and
        // its last byte is the padding.
        let cut = format!("KRB5{}", "x".repeat(186));
        in_child(
            "tests::stub::cut_in_a_child",
            &[("CURL_STUB_GSS_CREDS", &cut)],
        );
    }

    #[test]
    fn too_long_in_a_child() {
        if !is_child("tests::stub::too_long_in_a_child") {
            return;
        }
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Kerberos, MUTUAL)
            .unwrap();
        let failure = step(&mut *context, None).unwrap_err();
        assert_eq!(failure.kind, stub_failure(crate::stub::INVALID_CREDS));
    }

    #[test]
    fn cut_in_a_child() {
        if !is_child("tests::stub::cut_in_a_child") {
            return;
        }
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Kerberos, MUTUAL)
            .unwrap();
        let (_, token) = step(&mut *context, None).unwrap();
        assert_eq!(token.len(), 187);
        assert_eq!(&token[..186], format!("KRB5{}", "x".repeat(182)).as_bytes());
        assert_eq!(token[186], b'A');
        // The credentials, the target and 5 bytes must leave room for the
        // NUL: 190 + 54 + 5 does, 190 + 55 + 5 does not.
        for (host, fits) in [(49, true), (50, false)] {
            let host = vec![b'h'; host];
            let target = Target::Service {
                service: b"HTTP",
                host: &host,
            };
            let mut context = GSSAPI.context(target, Mech::Kerberos, MUTUAL).unwrap();
            let stepped = step(&mut *context, None);
            if fits {
                assert_eq!(stepped.unwrap().1.len(), 187);
            } else {
                let failure = stepped.unwrap_err();
                assert_eq!(failure.kind, stub_failure(crate::stub::NO_MEMORY));
            }
        }
    }

    /// A stub's context wraps nothing, as C's stub has no `gss_wrap`.
    #[test]
    fn the_stub_wraps_nothing() {
        in_child(
            "tests::stub::wrap_in_a_child",
            &[("CURL_STUB_GSS_CREDS", "KRB5")],
        );
    }

    #[test]
    fn wrap_in_a_child() {
        if !is_child("tests::stub::wrap_in_a_child") {
            return;
        }
        let mut context = GSSAPI
            .context(HTTP_AT_LOCALHOST, Mech::Kerberos, MUTUAL)
            .unwrap();
        step(&mut *context, None).unwrap();
        let failure = context.wrap(b"\x00", &mut |_| Ok(())).unwrap_err();
        assert_eq!(failure.call, GssCall::Wrap);
        assert_eq!(failure.kind, stub_failure(crate::stub::INVALID_CTX));
    }
}
