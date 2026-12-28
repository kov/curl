//! The cookie jar as HTTP uses it: read from its files as a transfer
//! starts (`Curl_cookie_loadfiles`), given what servers set
//! (`http_header_s`), and asked what a request sends (`http_cookies`).
//!
//! The jar is the handle's own, or its share's if that keeps the cookies,
//! as C's `data->cookies` is either. A share's is used one operation at a
//! time under its lock, as C locks `CURL_LOCK_DATA_COOKIE` around each, so
//! that handles sharing the jar take turns with it whichever threads run
//! them; what an operation says is traced once the lock is let go.

use curl_alloc::{OutOfMemory, TryVec as _};

use crate::auth::gate::SameOrigin;
use crate::cookie::{Jar, LoadError, Loading, Source, SuffixCheck};
use crate::easy::{Easy, JarUse};
use crate::error::ErrorKind;
use crate::handler::Handler;
use crate::hsts::AllRead;
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::options::LiveCursor;
use crate::proto::http1::request::UserHeaders;
use crate::share::{Access, Kind, ShareLock, watched};
use crate::trace;

/// Where a request goes, as its cookies see it.
pub(super) struct Site<'a> {
    /// The custom `Host:` header's name, where one is sent, else the
    /// URL's host.
    pub(super) host: &'a [u8],
    /// The URL's path, without its query.
    pub(super) path: &'a [u8],
    /// The request goes over TLS.
    pub(super) secured: bool,
    /// The transfer went through a proxy, however it was set.
    pub(super) proxied: bool,
}

impl Site<'_> {
    /// Whether secure cookies go and may be set: over a secure
    /// connection, or to this host when no proxy carries them
    /// (`Curl_secure_context`).
    fn secure(&self) -> bool {
        self.secured
            || (!self.proxied
                && (self.host.eq_ignore_ascii_case(b"localhost")
                    || self.host == b"127.0.0.1"
                    || self.host == b"::1"))
    }
}

/// The name a custom `Host:` header gives, where one is sent, for the
/// cookies (`req.cookiehost`): without a port, and an IPv6 address out of
/// its brackets. An empty one gives none.
pub(super) fn custom_host(
    headers: &UserHeaders,
    same: Option<SameOrigin>,
) -> Result<Option<Vec<u8>>, OutOfMemory> {
    let Some(value) = same.and_then(|same| headers.host_value(same)) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Ok(None);
    }
    let mut host = Vec::new();
    match value.split_first() {
        Some((b'[', inner)) => {
            // C moves all but the last byte over the bracket, so that
            // without a closing one the last byte is there twice.
            host.try_extend_from_slice(inner)?;
            host.try_push(value[value.len() - 1])?;
            if let Some(at) = host.iter().position(|&b| b == b']') {
                host.truncate(at);
            }
        }
        _ => {
            let end = value.iter().position(|&b| b == b':').unwrap_or(value.len());
            host.try_extend_from_slice(&value[..end])?;
        }
    }
    Ok(Some(host))
}

/// Turn the jar on if the options want it, read the cookie files into it
/// and start it, as each transfer starts (`Curl_cookie_loadfiles`,
/// `Curl_cookie_run`).
pub(crate) fn load<H: Host>(cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
    let easy = cx.easy_mut();
    if easy.options().http.cookies.wanted() {
        easy.enable_cookies().map_err(|_| ErrorKind::OutOfMemory)?;
    }
    // Files named are read as one use of the share's cookies, told
    // around the whole walk, warnings and all, as C locks them once
    // around it.
    let told = match easy.options().http.cookies.files.is_empty() {
        false => tell_jar_used(easy),
        true => None,
    };
    let read = read_files(cx);
    if let Some(watch) = told {
        watch.unlock(Kind::Cookies);
    }
    // One that could not be read leaves the jar not started.
    read?;
    // Started, a use of the share's cookies whether or not the handle's
    // jar is on.
    let easy = cx.easy_mut();
    if jar_section(easy, Jar::start).is_none() {
        easy.watch_shared_jar();
    }
    Ok(())
}

/// Read the cookie files the options name into the jar, each as it is
/// reached and what its lines say traced before the next is opened;
/// those that cannot be opened are warned of. They are walked live, the
/// list staying in the options while a file is traced: the debug handler
/// may add one, and C, walking the list it appends to, reads that one
/// too. One that cannot be read stops the walk. A file the jar has read is
/// not read again, by any handle that shares it: a cookie a server deleted
/// since stays deleted. One that could not be opened is tried again.
/// Whether the session's cookies are passed over is asked once, for all.
fn read_files<H: Host>(cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
    let new_session = cx.easy().options().http.cookies.new_session;
    let mut walk = LiveCursor::start();
    loop {
        let name = {
            let files = &cx.easy().options().http.cookies.files;
            let Some(name) = walk.current(files) else {
                return Ok(());
            };
            walk.advance();
            // An empty name reads nothing, and turns the jar on all the
            // same.
            if name.is_empty() || jar_has_read(cx.easy(), name, new_session) {
                continue;
            }
            // Its name is not in the options once a line is traced, if the
            // debug handler changes them.
            let mut named = Vec::new();
            named.try_extend_from_slice(name).map_err(oom)?;
            named
        };
        let easy = cx.easy_mut();
        let files = easy.options().http.cookies.files.shared();
        on_jar(easy, |jar| jar.will_read(&files, new_session))
            .unwrap_or(Ok(()))
            .map_err(oom)?;
        match read_named(&name).map_err(load_failed)? {
            Named::Text(text) => {
                let file = Loading {
                    name: &name,
                    new_session,
                    trusted: false,
                };
                load_text(cx, file, &text)?;
            }
            Named::NotOpened(said, none) => {
                if let Some(all) = none {
                    on_jar(easy, |jar| jar.all_read(&name, all));
                }
                trace::info_line(cx, &said);
            }
        }
    }
}

/// Run `f` on the jar the handle uses, untold: the walk of the files is
/// told. None if its jar is off.
fn on_jar<R>(easy: &mut Easy, f: impl FnOnce(&mut Jar) -> R) -> Option<R> {
    match easy.shared(Kind::Cookies) {
        Some(share) => share.cookies().as_mut().map(f),
        None => easy.own_jar().map(f),
    }
}

/// Whether the jar the handle uses has read the cookie file `name`, looked
/// at untold: the walk of the files is told.
fn jar_has_read(easy: &Easy, name: &[u8], new_session: bool) -> bool {
    let read = |jar: &Jar| jar.has_read(name, new_session);
    match &easy.jar {
        JarUse::Own(jar) => read(jar),
        JarUse::Shared { .. } => easy
            .shared(Kind::Cookies)
            .is_some_and(|share| share.cookies().as_ref().is_some_and(read)),
        JarUse::Off => false,
    }
}

/// Read the `text` of the cookie file `file` into the jar, counted with
/// the request's cookies, and trace what its lines say (`cookie_load`). The
/// share's jar is used untold: the walk of the files is told.
fn load_text<H: Host>(
    cx: &mut StepCx<'_, H>,
    file: Loading<'_>,
    text: &[u8],
) -> Result<(), ErrorKind> {
    let now = cx.unix_time();
    let mut held = Held::new(cx);
    let (easy, suffixes) = cx.easy_and_suffixes();
    let list = suffixes.as_ref().map(|s| s as &dyn SuffixCheck);
    let mut set = easy.set_cookies;
    let read = |jar: &mut Jar| {
        jar.load_file(file, text, list, now, &mut set, |said| {
            said.lines(|parts| held.hold(parts));
        })
    };
    let loaded = on_jar(easy, read);
    easy.set_cookies = set;
    let told = suffixes.as_ref().map_or(Ok(()), |s| s.tell());
    drop(suffixes);
    held.trace(cx)?;
    told.map_err(oom)?;
    // The jar is off only if the debug handler turned it off while an
    // earlier file was traced: there is nothing to read into.
    loaded.unwrap_or(Ok(())).map_err(load_failed)
}

/// Tell the application its share's cookies are in use, if the share
/// keeps them: what is to be told when the use ends.
fn tell_jar_used(easy: &Easy) -> Option<Handler<dyn ShareLock>> {
    easy.shared(Kind::Cookies)?;
    let watch = easy.share_watch.clone()?;
    watch.lock(Kind::Cookies, Access::Single);
    Some(watch)
}

/// Run `f` on the jar the handle uses, if its jar is on: its share's, if
/// that keeps the cookies, as one use of it, else its own.
fn jar_section<R>(easy: &mut Easy, f: impl FnOnce(&mut Jar) -> R) -> Option<R> {
    jar_section_then(easy, f, || {})
}

/// As `jar_section`, `then` run with the jar let go but its use not yet
/// told over.
fn jar_section_then<R>(
    easy: &mut Easy,
    f: impl FnOnce(&mut Jar) -> R,
    then: impl FnOnce(),
) -> Option<R> {
    if !easy.jar.is_on() {
        return None;
    }
    let Some(share) = easy.shared(Kind::Cookies) else {
        let r = easy.own_jar().map(f);
        then();
        return r;
    };
    watched(easy.share_watch(), share, Kind::Cookies, || {
        let r = share.cookies().as_mut().map(f);
        then();
        r
    })
}

/// Trace lines said while the jar was in use, traced once it is not; held
/// only for a verbose transfer.
struct Held {
    verbose: bool,
    lines: Vec<Vec<u8>>,
    /// A line could not be held, for want of memory.
    failed: bool,
}

impl Held {
    fn new<H: Host>(cx: &StepCx<'_, H>) -> Held {
        Held {
            verbose: cx.verbose(),
            lines: Vec::new(),
            failed: false,
        }
    }

    fn hold(&mut self, parts: &[&[u8]]) {
        if !self.verbose || self.failed {
            return;
        }
        let mut line = Vec::new();
        let made = parts
            .iter()
            .try_for_each(|part| line.try_extend_from_slice(part));
        self.failed = made.and_then(|()| self.lines.try_push(line)).is_err();
    }

    /// Trace the lines held.
    fn trace<H: Host>(self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        for line in &self.lines {
            trace::info_with(cx, &[line]);
        }
        match self.failed {
            true => Err(ErrorKind::OutOfMemory),
            false => Ok(()),
        }
    }
}

/// A cookie file, as it was opened.
enum Opened {
    File(std::fs::File),
    /// It does not open: with what shows so, that there is none.
    Not(Option<AllRead>),
    Directory,
}

/// Open the cookie file `name`, `-` standard input (`cookie_load`).
fn open(name: &[u8]) -> Result<Opened, OutOfMemory> {
    let file = if name == b"-" {
        curl_os::fs::stdin()
    } else {
        let mut path = Vec::new();
        path.try_extend_from_slice(name)?;
        path.try_push(0)?;
        match std::ffi::CStr::from_bytes_with_nul(&path) {
            Ok(path) => curl_os::fs::open_read(path),
            Err(_) => Err(std::io::ErrorKind::InvalidInput.into()),
        }
    };
    let file = match file {
        Ok(file) => file,
        Err(e) => return Ok(Opened::Not(AllRead::of_none(&e))),
    };
    if file.metadata().is_ok_and(|m| m.is_dir()) {
        return Ok(Opened::Directory);
    }
    Ok(Opened::File(file))
}

/// A cookie file not read, as the transfer fails for it.
fn load_failed(e: LoadError) -> ErrorKind {
    match e {
        LoadError::OutOfMemory => ErrorKind::OutOfMemory,
        LoadError::Read => ErrorKind::ReadError,
        LoadError::TooLarge => ErrorKind::TooLarge,
    }
}

/// What a cookie file's name gave.
#[expect(
    clippy::large_enum_variant,
    reason = "taken apart where it is returned to, never kept"
)]
pub(crate) enum Named {
    Text(Vec<u8>),
    /// It is a directory or does not open: the warning C traces, and what
    /// shows that there is none, if so.
    NotOpened(trace::Line, Option<AllRead>),
}

/// The text of the cookie file `name`, if it opens (`cookie_load`). The
/// name is not empty.
pub(crate) fn read_named(name: &[u8]) -> Result<Named, LoadError> {
    Ok(match open(name)? {
        Opened::File(mut file) => Named::Text(read_all(&mut file)?),
        Opened::Not(none) => Named::NotOpened(
            trace::line_with(&[b"WARNING: failed to open cookie file \"", name, b"\""]),
            none,
        ),
        Opened::Directory => Named::NotOpened(
            trace::line_with(&[
                b"WARNING: cookie filename points to a directory: \"",
                name,
                b"\"",
            ]),
            None,
        ),
    })
}

/// The whole of `file`; a read that fails fails the transfer, as C's
/// `Curl_get_line` fails it.
fn read_all(file: &mut impl std::io::Read) -> Result<Vec<u8>, LoadError> {
    let mut text = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(text),
            Ok(n) => text.try_extend_from_slice(&chunk[..n])?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(LoadError::Read),
        }
    }
}

/// Give the jar a cookie a server sets in its `Set-Cookie:` field,
/// `value` being all after the colon, counted with the others stored
/// since the request started.
pub(super) fn set_by_server<H: Host>(
    cx: &mut StepCx<'_, H>,
    _: super::FinalHead,
    value: &[u8],
    site: &Site<'_>,
) -> Result<(), ErrorKind> {
    if !cx.easy().jar.is_on() {
        return Ok(());
    }
    let source = Source::Server {
        host: site.host,
        path: site.path,
        secure: site.secure(),
    };
    let now = cx.unix_time();
    let mut held = Held::new(cx);
    let mut set = cx.easy().set_cookies;
    let (easy, suffixes) = cx.easy_and_suffixes();
    let list = suffixes.as_ref().map(|s| s as &dyn SuffixCheck);
    let mut told = Ok(());
    let stored = jar_section_then(
        easy,
        |jar| {
            let said = jar.set_by(value, source, list, now, &mut set)?;
            if let Some(said) = said {
                said.lines(|parts| held.hold(parts));
            }
            Ok(())
        },
        || told = suffixes.as_ref().map_or(Ok(()), |s| s.tell()),
    );
    easy.set_cookies = set;
    drop(suffixes);
    held.trace(cx)?;
    told.map_err(oom)?;
    stored.expect("on, checked above").map_err(oom)
}

/// What the request's `Cookie:` line says, if it has one (`http_cookies`):
/// the jar's cookies for the site, longest path first, then the
/// application's own, `application`, read before any callback ran.
pub(super) fn request_value<H: Host>(
    cx: &mut StepCx<'_, H>,
    site: &Site<'_>,
    application: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, ErrorKind> {
    let mut value = Vec::new();
    let mut count = 0;
    // The application's own go whatever the jar has: its cookies are given
    // what is left of the line.
    let reserved = application.map_or(0, |send| send.len() + 2);
    let now = cx.unix_time();
    let mut held = Held::new(cx);
    let made = jar_section(cx.easy_mut(), |jar| {
        jar_cookies(jar, site, now, reserved, &mut held, &mut value, &mut count)
    });
    held.trace(cx)?;
    made.transpose()?;
    if let Some(send) = application {
        if count > 0 {
            value.try_extend_from_slice(b"; ").map_err(oom)?;
        }
        value.try_extend_from_slice(send).map_err(oom)?;
        count += 1;
    }
    Ok((count > 0).then_some(value))
}

fn jar_cookies(
    jar: &mut Jar,
    site: &Site<'_>,
    now: i64,
    reserved: usize,
    held: &mut Held,
    value: &mut Vec<u8>,
    count: &mut usize,
) -> Result<(), ErrorKind> {
    jar.sweep(now);
    let matching = jar
        .matching(site.host, site.path, site.secure(), reserved)
        .map_err(oom)?;
    if let Some(limited) = &matching.limited {
        limited.line(|parts| held.hold(parts));
    }
    for co in &matching.cookies {
        if *count > 0 {
            value.try_extend_from_slice(b"; ").map_err(oom)?;
        }
        value.try_extend_from_slice(co.name()).map_err(oom)?;
        value.try_push(b'=').map_err(oom)?;
        value.try_extend_from_slice(co.value()).map_err(oom)?;
        *count += 1;
    }
    Ok(())
}

fn oom(_: OutOfMemory) -> ErrorKind {
    ErrorKind::OutOfMemory
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_host_is_secure() {
        for (host, secure) in [
            (&b"localhost"[..], true),
            (b"LocalHost", true),
            (b"127.0.0.1", true),
            (b"::1", true),
            (b"example.com", false),
            (b"127.0.0.2", false),
            (b"::2", false),
            (b"localhost.example", false),
        ] {
            let site = Site {
                host,
                path: b"/",
                secured: false,
                proxied: false,
            };
            assert_eq!(site.secure(), secure, "{}", host.escape_ascii());
            // Through a proxy only TLS makes it secure.
            let proxied = Site {
                proxied: true,
                ..site
            };
            assert!(!proxied.secure(), "{}", host.escape_ascii());
            assert!(
                Site {
                    secured: true,
                    ..proxied
                }
                .secure()
            );
            let site = Site {
                secured: true,
                ..site
            };
            assert!(site.secure(), "{}", host.escape_ascii());
            let site = Site {
                secured: false,
                ..site
            };
            assert_eq!(site.secure(), secure, "{}", host.escape_ascii());
        }
    }

    fn held() -> Held {
        Held {
            verbose: true,
            lines: Vec::new(),
            failed: false,
        }
    }

    /// The jar's part of the `Cookie:` value `file` gives a request to
    /// example.com, `reserved` bytes of the line being the application's,
    /// and what was said.
    fn cookie_line(file: &[u8], reserved: usize) -> (String, Vec<String>) {
        let mut jar = Jar::default();
        jar.load(file, false, false, None, 0, &mut 0, |_| {})
            .unwrap();
        let site = Site {
            host: b"example.com",
            path: b"/",
            secured: false,
            proxied: false,
        };
        let mut held = held();
        let (mut value, mut count) = (Vec::new(), 0);
        jar_cookies(
            &mut jar, &site, 0, reserved, &mut held, &mut value, &mut count,
        )
        .unwrap();
        let said = held
            .lines
            .iter()
            .map(|l| String::from_utf8(l.clone()).unwrap())
            .collect();
        (String::from_utf8(value).unwrap(), said)
    }

    fn cookie(name: &str, value_len: usize) -> String {
        format!(
            "example.com\tFALSE\t/\tFALSE\t0\t{name}\t{}\n",
            "v".repeat(value_len)
        )
    }

    #[test]
    fn the_line_holds_8190_bytes_with_its_name() {
        // "Cookie: " and `a=` and the value, short of 8190.
        let (value, said) = cookie_line(cookie("a", 8179).as_bytes(), 0);
        assert_eq!((value.len(), said.len()), (8181, 0));
        let refused = ["Restricted outgoing cookies due to header size, 'a' not sent"];
        let (value, said) = cookie_line(cookie("a", 8180).as_bytes(), 0);
        assert_eq!(
            (value.as_str(), &said[..]),
            ("", &refused.map(String::from)[..])
        );
        // The application's own come out of the jar's.
        let (value, said) = cookie_line(cookie("a", 8079).as_bytes(), 100);
        assert_eq!((value.len(), said.len()), (8081, 0));
        for (len, reserved) in [(8080, 100), (1, 8190), (1, usize::MAX)] {
            let (value, said) = cookie_line(cookie("a", len).as_bytes(), reserved);
            assert_eq!(
                (value.as_str(), &said[..]),
                ("", &refused.map(String::from)[..])
            );
        }
    }

    #[test]
    fn each_cookie_after_the_first_counts_its_separator() {
        // Kept longest name first, each fitting with all before it but
        // its own separator: 8 for "Cookie: ", 5 for `ccc=v`, 2 + 103 for
        // `; bb=` and its value, and 2 + 2 + 8067 for `; a=` and its value
        // make 8189.
        let three = |a: usize| [cookie("ccc", 1), cookie("bb", 100), cookie("a", a)].concat();
        let (value, said) = cookie_line(three(8067).as_bytes(), 0);
        assert!(said.is_empty());
        assert_eq!(
            value,
            format!("ccc=v; bb={}; a={}", "v".repeat(100), "v".repeat(8067))
        );
        let (value, said) = cookie_line(three(8068).as_bytes(), 0);
        assert_eq!(value, format!("ccc=v; bb={}", "v".repeat(100)));
        assert_eq!(
            said,
            ["Restricted outgoing cookies due to header size, 'a' not sent"]
        );
    }

    #[test]
    fn lines_are_held_only_for_a_verbose_transfer_and_until_one_fails() {
        let mut quiet = Held {
            verbose: false,
            ..held()
        };
        quiet.hold(&[b"a"]);
        assert!(quiet.lines.is_empty());
        // Those after one that could not be held are not held either, so
        // that what is traced is all that was said up to the failure.
        let mut failed = Held {
            failed: true,
            ..held()
        };
        failed.hold(&[b"a"]);
        assert!(failed.lines.is_empty());
        let mut held = held();
        held.hold(&[b"a", b"b"]);
        assert_eq!(held.lines, [b"ab".to_vec()]);
    }

    /// A reader giving `pieces` in turn, then the end.
    struct Pieces(Vec<std::io::Result<Vec<u8>>>);

    impl std::io::Read for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let piece = self.0.remove(0)?;
            buf[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }

    #[test]
    fn a_read_is_retried_when_interrupted_and_fails_otherwise() {
        let interrupted = || Err(std::io::ErrorKind::Interrupted.into());
        let mut reader = Pieces(vec![Ok(b"ab".to_vec()), interrupted(), Ok(b"c".to_vec())]);
        assert_eq!(read_all(&mut reader), Ok(b"abc".to_vec()));
        let mut reader = Pieces(vec![
            Ok(b"ab".to_vec()),
            Err(std::io::ErrorKind::Other.into()),
            Ok(b"c".to_vec()),
        ]);
        assert_eq!(read_all(&mut reader), Err(LoadError::Read));
    }

    #[test]
    fn a_cookie_file_is_read_whole_if_it_is_one() {
        let dir = std::env::temp_dir().join(format!("curl-cookie-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("jar");
        let text = "x".repeat(10_000);
        std::fs::write(&file, &text).unwrap();
        let name = |p: &std::path::Path| p.as_os_str().as_encoded_bytes().to_vec();
        let read = |p: &std::path::Path| match read_named(&name(p)).unwrap() {
            Named::Text(text) => Ok(text),
            Named::NotOpened(line, _) => {
                Err(String::from_utf8(line.ended().bytes().to_vec()).unwrap())
            }
        };
        assert_eq!(read(&file), Ok(text.into_bytes()));
        let dir_name = dir.display();
        // A directory opens on Unix, and is told by its status; on Windows
        // it does not open, as C's `fopen` does not open it there.
        #[cfg(unix)]
        let said = format!("WARNING: cookie filename points to a directory: \"{dir_name}\"\n");
        #[cfg(windows)]
        let said = format!("WARNING: failed to open cookie file \"{dir_name}\"\n");
        assert_eq!(read(&dir), Err(said));
        let missing = dir.join("missing");
        let said = format!(
            "WARNING: failed to open cookie file \"{}\"\n",
            missing.display()
        );
        assert_eq!(read(&missing), Err(said));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
