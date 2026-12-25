//! `file:` transfers on a scratch directory, against what C's do: each
//! expectation of headers, sizes, calls and results was read off the C
//! build running the same transfer.

use curl_alloc::Lock;
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use curl_alloc::TryArc;

use crate::conn::io::FakeNet;
use crate::easy::Easy;
use crate::error::ErrorKind;
use crate::handler::{
    Handler, HeaderHandler, HeaderOrigin, ProgressHandler, ProgressNow, ProgressVerdict, Read,
    ReadHandler, TextSink, Write, WriteHandler,
};
use crate::id::ArenaPolicy;
use crate::multi::{Env, Multi, NoEvents, TransferCx};
use crate::options::{FileMode, Method, Options, Progress, Resume, UploadSource};
use crate::report::{HeaderError, Origins, Request};
use crate::text::Text;
use crate::time::ManualClock;

use super::{dos_path, from_file_time, last_modified};

/// A directory of its own for a test, removed after it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("curl-core-file-{}-{name}", std::process::id()));
        // Left over from a run that did not finish.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Scratch(dir)
    }

    /// The URL of `name` in it: on Windows its drive after a slash, and
    /// slashes for its backslashes.
    fn url(&self, name: &str) -> Vec<u8> {
        #[cfg(unix)]
        let dir = self.0.display().to_string();
        #[cfg(windows)]
        let dir = format!("/{}", self.0.display()).replace('\\', "/");
        format!("file://{dir}/{name}").into_bytes()
    }

    /// `name` holding `content`, modified at `mtime` seconds after the
    /// epoch.
    fn file(&self, name: &str, content: &[u8], mtime: u64) {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime))
            .unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

/// 2000-01-01 12:00:00 UTC, a Saturday.
const Y2K_NOON: u64 = 946_728_000;

/// What a transfer's handlers saw, in order.
#[derive(Clone, Default)]
struct Seen(Arc<Lock<Vec<Event>>>);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Header(Vec<u8>),
    Body(Vec<u8>),
    Progress(ProgressNow),
}

impl WriteHandler for Seen {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
        self.0.lock().unwrap().push(Event::Body(body.to_vec()));
        Write::Accepted
    }
}

impl HeaderHandler for Seen {
    fn header(&self, _: &mut crate::handler::WriteCx<'_>, line: &[u8], o: HeaderOrigin) -> Write {
        assert_eq!(o, HeaderOrigin::Header);
        self.0.lock().unwrap().push(Event::Header(line.to_vec()));
        Write::Accepted
    }
}

impl ProgressHandler for Seen {
    fn progress(&self, _: &mut TransferCx<'_>, now: ProgressNow) -> ProgressVerdict {
        self.0.lock().unwrap().push(Event::Progress(now));
        ProgressVerdict::Continue
    }
}

impl Seen {
    fn events(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }

    fn headers(&self) -> Vec<Vec<u8>> {
        self.filter(|e| match e {
            Event::Header(h) => Some(h.clone()),
            _ => None,
        })
    }

    fn body(&self) -> Vec<u8> {
        self.filter(|e| match e {
            Event::Body(b) => Some(b.clone()),
            _ => None,
        })
        .concat()
    }

    fn progress(&self) -> Vec<ProgressNow> {
        self.filter(|e| match e {
            Event::Progress(p) => Some(*p),
            _ => None,
        })
    }

    fn filter<T>(&self, f: impl Fn(&Event) -> Option<T>) -> Vec<T> {
        self.0.lock().unwrap().iter().filter_map(f).collect()
    }
}

/// An easy handle for `url`, its output and progress seen.
fn easy(url: &[u8]) -> (Easy, Seen) {
    let mut e = Easy::new();
    e.options_mut().set_url(Some(url)).unwrap();
    let seen = Seen::default();
    let cb = &mut e.options_mut().callbacks;
    cb.write = Some(Handler::write(seen.clone()).unwrap());
    cb.header = Some(Handler::header(seen.clone()).unwrap());
    e.options_mut().progress = Progress::Handler(Handler::progress(seen.clone()).unwrap());
    (e, seen)
}

/// Run `e` to its end in a multi of its own; its result and the handle.
fn run(e: Easy) -> (Result<(), ErrorKind>, Easy) {
    run_on(e, ManualClock::new().unwrap())
}

/// `run`, on `clock`, which the test's handlers may move.
fn run_on(e: Easy, clock: ManualClock) -> (Result<(), ErrorKind>, Easy) {
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(FakeNet::new(clock)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    assert_eq!(m.perform(&mut NoEvents).unwrap(), 0, "over in one pass");
    let result = m.info_read().expect("a message").result;
    (result, *m.remove(id, &mut NoEvents).unwrap().easy)
}

fn down(total: Option<u64>, now: u64) -> ProgressNow {
    ProgressNow {
        download_total: total,
        downloaded: now,
        upload_total: None,
        uploaded: 0,
    }
}

fn up(now: u64) -> ProgressNow {
    ProgressNow {
        uploaded: now,
        ..down(None, 0)
    }
}

const SMALL_HEADERS: [&[u8]; 4] = [
    b"Content-Length: 5\r\n",
    b"Accept-ranges: bytes\r\n",
    b"Last-Modified: Sat, 01 Jan 2000 12:00:00 GMT\r\n",
    b"\r\n",
];

/// A file's headers, then its body; progress twice before the request,
/// after the body's write and at its end, then after DO, after DID and in
/// DONE. The headers are not kept for the headers API.
#[test]
fn a_file_is_its_headers_then_its_body() {
    let s = Scratch::new("small");
    s.file("small", b"hello", Y2K_NOON);
    let (e, seen) = easy(&s.url("small"));
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    let mut want: Vec<Event> = vec![Event::Progress(down(None, 0)); 2];
    want.extend(SMALL_HEADERS.map(|h| Event::Header(h.to_vec())));
    want.push(Event::Body(b"hello".to_vec()));
    want.extend(vec![Event::Progress(down(Some(5), 5)); 6]);
    assert_eq!(seen.events(), want);
    let report = e.report();
    assert_eq!(report.filetime(), Some(Y2K_NOON as i64));
    assert_eq!(report.sizes().download_expected(), Some(5));
    assert_eq!(report.sizes().download(), 5);
    let stored = report
        .headers()
        .get(b"Content-Length", 0, Origins::ALL, Request::Last);
    assert_eq!(stored.err(), Some(HeaderError::NoHeaders));
}

/// With the headers included, the write handler gets them before the
/// body.
#[test]
fn included_headers_are_written_before_the_body() {
    let s = Scratch::new("include");
    s.file("f", b"hello", Y2K_NOON);
    let (mut e, seen) = easy(&s.url("f"));
    e.options_mut().output.include_header = true;
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(
        seen.body(),
        [&SMALL_HEADERS.concat()[..], b"hello"].concat()
    );
}

/// A file larger than the buffer is read in pieces one byte short of it,
/// progress checked after each.
#[test]
fn a_large_file_is_read_in_pieces() {
    let s = Scratch::new("big");
    s.file("big", &[7; 40000], Y2K_NOON);
    let (e, seen) = easy(&s.url("big"));
    assert_eq!(run(e).0, Ok(()));
    let writes: Vec<usize> = seen
        .events()
        .iter()
        .filter_map(|e| match e {
            Event::Body(b) => Some(b.len()),
            _ => None,
        })
        .collect();
    assert_eq!(writes, [16383, 16383, 7234]);
    let total = Some(40000);
    let mut want = vec![down(None, 0); 2];
    want.extend([down(total, 16383), down(total, 32766)]);
    want.extend(vec![down(total, 40000); 6]);
    assert_eq!(seen.progress(), want);
}

/// A file is read as far as it was when the transfer looked at it, though
/// it grows during the transfer.
#[test]
fn a_file_is_read_as_far_as_its_size() {
    struct Grower {
        path: PathBuf,
        seen: Seen,
    }
    impl WriteHandler for Grower {
        fn write(&self, cx: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
            if self.seen.body().is_empty() {
                use std::io::Write as _;
                let mut f = std::fs::File::options()
                    .append(true)
                    .open(&self.path)
                    .unwrap();
                f.write_all(b"0123456789").unwrap();
            }
            self.seen.write(cx, body)
        }
    }
    let s = Scratch::new("grow");
    s.file("f", &[0; 20000], Y2K_NOON);
    let (mut e, seen) = easy(&s.url("f"));
    let grower = Grower {
        path: s.0.join("f"),
        seen: seen.clone(),
    };
    e.options_mut().callbacks.write = Some(Handler::write(grower).unwrap());
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(seen.body(), [0; 20000]);
}

/// A file cut shorter than it was when the transfer looked at it, before
/// or while it is read, ends the transfer as a partial file (lib1558).
#[test]
fn a_file_cut_short_is_a_partial_file() {
    struct Cutter {
        path: PathBuf,
        seen: Seen,
    }
    impl Cutter {
        fn cut(&self) {
            std::fs::File::options()
                .write(true)
                .open(&self.path)
                .unwrap()
                .set_len(100)
                .unwrap();
        }
    }
    impl HeaderHandler for Cutter {
        fn header(
            &self,
            cx: &mut crate::handler::WriteCx<'_>,
            line: &[u8],
            o: HeaderOrigin,
        ) -> Write {
            self.cut();
            self.seen.header(cx, line, o)
        }
    }
    impl WriteHandler for Cutter {
        fn write(&self, cx: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
            self.cut();
            self.seen.write(cx, body)
        }
    }
    let s = Scratch::new("cut");
    for in_body in [false, true] {
        s.file("f", &[0; 20000], Y2K_NOON);
        let (mut e, seen) = easy(&s.url("f"));
        let cutter = Cutter {
            path: s.0.join("f"),
            seen: seen.clone(),
        };
        let cb = &mut e.options_mut().callbacks;
        if in_body {
            cb.write = Some(Handler::write(cutter).unwrap());
        } else {
            cb.header = Some(Handler::header(cutter).unwrap());
        }
        assert_eq!(
            run(e).0,
            Err(ErrorKind::PartialFile),
            "in the body: {in_body}"
        );
        assert!(seen.body().len() < 20000, "in the body: {in_body}");
    }
}

/// A file cut short once all it had was read has not ended early: a
/// range past its end, read whole, or one read up to its last byte, is
/// done though the file is shorter now (`file_check_eof`, which asks
/// only while more is expected than was delivered).
#[test]
fn a_file_cut_short_after_all_it_had_was_read_is_done() {
    struct Cutter {
        path: PathBuf,
        seen: Seen,
        cut_at: usize,
    }
    impl WriteHandler for Cutter {
        fn write(&self, cx: &mut crate::handler::WriteCx<'_>, body: &[u8]) -> Write {
            let written = self.seen.write(cx, body);
            if self.seen.body().len() >= self.cut_at {
                std::fs::File::options()
                    .write(true)
                    .open(&self.path)
                    .unwrap()
                    .set_len(50)
                    .unwrap();
            }
            written
        }
    }
    let s = Scratch::new("cut-after");
    // The last starts past the file's first bytes, which count against
    // its size and not against what was read.
    for (range, cut_at, len) in [
        (&b"0-99999"[..], 20000, 20000),
        (b"0-99", 100, 100),
        (b"100-99999", 19900, 19900),
    ] {
        s.file("f", &[0; 20000], Y2K_NOON);
        let (mut e, seen) = easy(&s.url("f"));
        e.options_mut().range = Some(range.to_vec());
        e.options_mut().callbacks.write = Some(
            Handler::write(Cutter {
                path: s.0.join("f"),
                seen: seen.clone(),
                cut_at,
            })
            .unwrap(),
        );
        assert_eq!(run(e).0, Ok(()), "{range:?}");
        assert_eq!(seen.body().len(), len, "{range:?}");
    }
}

/// A file the system sizes past what it reads, as sysfs does at a page,
/// has not been cut short: it ends where its reads end, its size
/// unchanged (`file_check_eof`'s "virtual files").
#[cfg(target_os = "linux")]
#[test]
fn a_file_sized_past_what_it_reads_is_done() {
    let path = "/sys/devices/system/cpu/online";
    let size = std::fs::metadata(path).unwrap().len();
    let content = std::fs::read(path).unwrap();
    assert!(
        content.len() < usize::try_from(size).unwrap(),
        "sized past it"
    );
    let (e, seen) = easy(format!("file://{path}").as_bytes());
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(seen.body(), content);
}

/// Progress handled by counting the calls, aborting at the first that
/// sees the body.
#[derive(Clone, Default)]
struct AbortsOnBody(Arc<Lock<Vec<u64>>>);

impl ProgressHandler for AbortsOnBody {
    fn progress(&self, _: &mut TransferCx<'_>, now: ProgressNow) -> ProgressVerdict {
        self.0.lock().unwrap().push(now.downloaded);
        if now.downloaded > 0 {
            ProgressVerdict::Abort
        } else {
            ProgressVerdict::Continue
        }
    }
}

/// A transfer the progress handler aborts still has its last progress
/// pass as it is done, the file's DONE ending well whatever the result
/// (`file_done`, `multi_done`'s `Curl_pgrsDone`): the C build calls the
/// handler once more with what the aborting call saw.
#[test]
fn an_aborted_read_has_its_last_progress_pass() {
    let s = Scratch::new("aborted");
    s.file("f", &[b'x'; 300], Y2K_NOON);
    let (mut e, _) = easy(&s.url("f"));
    let counted = AbortsOnBody::default();
    e.options_mut().progress = Progress::Handler(Handler::progress(counted.clone()).unwrap());
    assert_eq!(run(e).0, Err(ErrorKind::AbortedByCallback));
    let seen = counted.0.lock().unwrap().clone();
    assert_eq!(seen[seen.len() - 2..], [300, 300], "{seen:?}");
}

/// An empty file has its headers and nothing more: progress at the end of
/// the read, not after a write.
#[test]
fn an_empty_file_is_its_headers() {
    let s = Scratch::new("empty");
    s.file("empty", b"", Y2K_NOON);
    let (e, seen) = easy(&s.url("empty"));
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(seen.headers()[0], b"Content-Length: 0\r\n");
    assert_eq!(seen.body(), b"");
    // Its size is known: nothing.
    let mut want = vec![down(None, 0); 2];
    want.extend(vec![down(Some(0), 0); 5]);
    assert_eq!(seen.progress(), want);
}

/// A directory is its names, a line each, but those starting with a dot,
/// without a size; progress only at the end of the listing.
#[test]
fn a_directory_is_its_names() {
    let s = Scratch::new("dir");
    std::fs::create_dir(s.0.join("d")).unwrap();
    for name in ["a", ".hidden", "bb"] {
        std::fs::write(s.0.join("d").join(name), b"").unwrap();
    }
    let (e, seen) = easy(&s.url("d/"));
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    let headers = seen.headers();
    assert_eq!(headers.len(), 2);
    assert!(headers[0].starts_with(b"Last-Modified: "), "{headers:?}");
    assert_eq!(headers[1], b"\r\n");
    let body = seen.body();
    let mut names: Vec<&[u8]> = body.split_inclusive(|&b| b == b'\n').collect();
    names.sort();
    assert_eq!(names, [&b"a\n"[..], b"bb\n"]);
    let mut want = vec![down(None, 0); 2];
    want.extend(vec![down(None, 5); 5]);
    assert_eq!(seen.progress(), want);
    assert_eq!(e.report().sizes().download_expected(), None);
}

/// A file whose read fails is a read error, though its headers went out:
/// `/proc/self/mem` opens, and its first read, at address 0, fails. C
/// takes the failed read for the end of the file and succeeds with an
/// empty body (DIVERGENCE.md).
#[cfg(target_os = "linux")]
#[test]
fn a_file_that_cannot_be_read_fails() {
    let (e, seen) = easy(b"file:///proc/self/mem");
    assert_eq!(run(e).0, Err(ErrorKind::ReadError));
    assert_eq!(seen.headers().last().unwrap(), b"\r\n");
    assert_eq!(seen.body(), b"");
}

/// A read failing partway through the file fails the transfer after what
/// was read; C ends there and reports success for the truncated body
/// (DIVERGENCE.md).
#[test]
fn a_read_failing_partway_fails() {
    let s = Scratch::new("readfail");
    s.file("f", &[7; 40000], Y2K_NOON);
    let (mut e, seen) = easy(&s.url("f"));
    e.options_mut().file_faults.read_fails_at = Some(1);
    assert_eq!(run(e).0, Err(ErrorKind::ReadError));
    assert_eq!(seen.body(), [7; 16383]);
}

/// A directory's read failing partway through the listing fails the
/// transfer after the names read; C ends there and reports success for
/// the truncated listing (DIVERGENCE.md).
#[test]
fn a_listing_failing_partway_fails() {
    let s = Scratch::new("listfail");
    std::fs::create_dir(s.0.join("d")).unwrap();
    for name in ["a", "b", "c"] {
        std::fs::write(s.0.join("d").join(name), b"").unwrap();
    }
    let (mut e, seen) = easy(&s.url("d/"));
    e.options_mut().file_faults.read_fails_at = Some(1);
    assert_eq!(run(e).0, Err(ErrorKind::ReadError));
    assert_eq!(seen.body().len(), 2, "one name and its newline");
}

fn unstated(s: &Scratch, setup: impl FnOnce(&mut Easy)) -> (Result<(), ErrorKind>, Seen, Easy) {
    let (mut e, seen) = easy(&s.url("f"));
    e.options_mut().file_faults.stat_fails = true;
    setup(&mut e);
    let (r, e) = run(e);
    (r, seen, e)
}

/// A file that cannot be stat'ed is read all the same, as C reads it
/// (`file_do`): no headers, no size, no file time, and a time condition
/// that would rule it out not checked.
#[test]
fn a_file_that_cannot_be_stated_is_read_without_its_size() {
    use crate::options::{Condition, TimeCondition};
    let s = Scratch::new("unstated");
    s.file("f", b"hello", Y2K_NOON);
    let (r, seen, e) = unstated(&s, |_| {});
    assert_eq!(r, Ok(()));
    assert!(seen.headers().is_empty());
    assert_eq!(seen.body(), b"hello");
    assert_eq!(e.report().sizes().download_expected(), None);
    assert_eq!(e.report().filetime(), None);
    let mut want = vec![down(None, 0); 2];
    want.extend(vec![down(None, 5); 6]);
    assert_eq!(seen.progress(), want);
    let (r, seen, e) = unstated(&s, |e| {
        e.options_mut().time_condition = Some(TimeCondition {
            when: Condition::ModifiedSince,
            time: Y2K_NOON as i64,
        });
    });
    assert_eq!(r, Ok(()));
    assert_eq!(seen.body(), b"hello");
    assert!(!e.report().condition_unmet());
}

/// Without its size, a file cannot be resumed: from its end is a read
/// error, from anywhere else past the size C takes for unknown, -1.
#[test]
fn a_file_that_cannot_be_stated_cannot_be_resumed() {
    let s = Scratch::new("unstatedresume");
    s.file("f", b"hello", Y2K_NOON);
    let (r, seen, _) = unstated(&s, |e| e.options_mut().resume = Some(Resume::AtEnd));
    assert_eq!(r, Err(ErrorKind::ReadError));
    assert_eq!(seen.body(), b"");
    let (r, seen, _) = unstated(&s, |e| e.options_mut().resume = Some(at(1)));
    assert_eq!(r, Err(ErrorKind::BadDownloadResume));
    assert_eq!(seen.body(), b"");
}

/// A head request on a file that cannot be stat'ed has no headers to end
/// at: C reads the body, and its first bytes, after no head, are a weird
/// reply; an empty file is fine.
#[test]
fn a_head_request_on_a_file_that_cannot_be_stated_reads_its_body() {
    let s = Scratch::new("unstatedhead");
    s.file("f", b"hello", Y2K_NOON);
    let head = |e: &mut Easy| e.options_mut().method = Method::Head;
    let (r, seen, _) = unstated(&s, head);
    assert_eq!(r, Err(ErrorKind::WeirdServerReply));
    assert!(
        seen.events()
            .iter()
            .all(|e| matches!(e, Event::Progress(_)))
    );
    s.file("f", b"", Y2K_NOON);
    let (r, seen, _) = unstated(&s, head);
    assert_eq!(r, Ok(()));
    assert!(seen.headers().is_empty());
}

/// A file that cannot be opened ends the transfer before a connection,
/// without progress, and before its request: none of the request's
/// times is taken (`mstate_process_completed` from before DO).
#[test]
fn a_missing_file_cannot_be_read() {
    let s = Scratch::new("missing");
    let (e, seen) = easy(&s.url("missing"));
    let (r, e) = run(e);
    assert_eq!(r, Err(ErrorKind::FileCouldntReadFile));
    assert_eq!(seen.events(), []);
    let t = e.report().timings();
    assert_eq!(t.namelookup(), Duration::ZERO, "never connected");
    assert_eq!(t.pretransfer(), Duration::ZERO);
    assert_eq!(t.starttransfer(), Duration::ZERO);
}

/// A zero byte in the path is a malformed URL; other control bytes are
/// part of the name.
#[test]
fn a_zero_byte_in_the_path_is_malformed() {
    let s = Scratch::new("zero");
    let (e, _) = easy(&s.url("a%00b"));
    assert_eq!(run(e).0, Err(ErrorKind::UrlMalformat));
    // Another control byte is a name's on Unix; Windows has no such name.
    #[cfg(unix)]
    {
        s.file("a\x01b", b"x", Y2K_NOON);
        let (e, seen) = easy(&s.url("a%01b"));
        assert_eq!(run(e).0, Ok(()));
        assert_eq!(seen.body(), b"x");
    }
}

/// A head request is the headers, and the size, alone.
#[test]
fn a_head_request_is_the_headers() {
    let s = Scratch::new("head");
    s.file("f", b"hello", Y2K_NOON);
    let (mut e, seen) = easy(&s.url("f"));
    e.options_mut().method = Method::Head;
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    assert_eq!(seen.headers(), SMALL_HEADERS);
    assert_eq!(seen.body(), b"");
    let mut want = vec![down(None, 0); 2];
    want.extend(vec![down(Some(5), 0); 4]);
    assert_eq!(seen.progress(), want);
    assert_eq!(e.report().sizes().download_expected(), Some(5));
}

fn resumed(s: &Scratch, name: &str, resume: Resume) -> (Result<(), ErrorKind>, Seen, Easy) {
    let (mut e, seen) = easy(&s.url(name));
    e.options_mut().resume = Some(resume);
    let (r, e) = run(e);
    (r, seen, e)
}

fn at(n: u64) -> Resume {
    Resume::At(crate::options::ResumeOffset::new(n).unwrap())
}

/// A resumed download skips into the file, its headers still the whole
/// file's: to its end is nothing; past it, after the headers, no resume.
#[test]
fn a_download_resumes_into_the_file() {
    let s = Scratch::new("resume");
    s.file("f", b"hello", Y2K_NOON);
    let (r, seen, e) = resumed(&s, "f", at(2));
    assert_eq!(r, Ok(()));
    assert_eq!(seen.headers(), SMALL_HEADERS);
    assert_eq!(seen.body(), b"llo");
    assert_eq!(e.report().sizes().download_expected(), Some(3));
    let (r, seen, e) = resumed(&s, "f", at(5));
    assert_eq!(r, Ok(()));
    assert_eq!(seen.body(), b"");
    // What is left is known: nothing.
    assert_eq!(e.report().sizes().download_expected(), Some(0));
    let (r, seen, e) = resumed(&s, "f", at(9));
    assert_eq!(r, Err(ErrorKind::BadDownloadResume));
    assert_eq!(seen.headers(), SMALL_HEADERS);
    // Twice before the request, and once as it is done with.
    let mut want = vec![down(None, 0); 2];
    want.push(down(Some(5), 0));
    assert_eq!(seen.progress(), want);
    // Ended in DO: DID's time is taken at the end.
    assert_eq!(e.report().timings().pretransfer(), Duration::from_micros(1));
}

/// Resuming at the end is the last byte, as C's -1 is the range "-1-";
/// an empty file has no last byte, and fails.
#[test]
fn a_download_resumed_at_the_end_is_the_last_byte() {
    let s = Scratch::new("end");
    s.file("f", b"hello", Y2K_NOON);
    let (r, seen, e) = resumed(&s, "f", Resume::AtEnd);
    assert_eq!(r, Ok(()));
    assert_eq!(seen.body(), b"o");
    assert_eq!(e.report().sizes().download_expected(), Some(1));
    s.file("empty", b"", Y2K_NOON);
    let (r, seen, _) = resumed(&s, "empty", Resume::AtEnd);
    assert_eq!(r, Err(ErrorKind::BadDownloadResume));
    assert_eq!(seen.body(), b"");
}

/// The last bytes of a file are no more than it has: as many is the
/// whole file, one more fails before any byte (test 1020).
#[test]
fn a_range_of_more_last_bytes_than_the_file_has_fails() {
    let s = Scratch::new("lastn");
    s.file("f", b"hello", Y2K_NOON);
    let ranged = |range: &[u8]| {
        let (mut e, seen) = easy(&s.url("f"));
        e.options_mut().range = Some(range.to_vec());
        let (r, _) = run(e);
        (r, seen.body())
    };
    assert_eq!(ranged(b"-5"), (Ok(()), b"hello".to_vec()));
    assert_eq!(
        ranged(b"-6"),
        (Err(ErrorKind::BadDownloadResume), Vec::new())
    );
    assert_eq!(
        ranged(b"-7"),
        (Err(ErrorKind::BadDownloadResume), Vec::new())
    );
}

/// A directory cannot be resumed into.
#[test]
fn a_directory_cannot_be_resumed() {
    let s = Scratch::new("dirresume");
    std::fs::create_dir(s.0.join("d")).unwrap();
    for resume in [at(3), Resume::AtEnd] {
        let (r, seen, _) = resumed(&s, "d/", resume);
        assert_eq!(r, Err(ErrorKind::BadDownloadResume), "{resume:?}");
        assert_eq!(seen.body(), b"");
    }
}

/// A write handler cannot pause a file: there is no input to stop.
#[test]
fn a_pausing_write_fails() {
    struct Pauser;
    impl WriteHandler for Pauser {
        fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
            Write::Pause
        }
    }
    let s = Scratch::new("pause");
    s.file("f", b"hello", Y2K_NOON);
    let (mut e, _) = easy(&s.url("f"));
    e.options_mut().callbacks.write = Some(Handler::write(Pauser).unwrap());
    assert_eq!(run(e).0, Err(ErrorKind::WriteError));
}

/// An application that pauses receiving from its write handler, which
/// takes what it was given, is given no more of a file until it lets it go
/// on: the rest is held, the transfer waiting in FINISH (test 3452).
#[test]
fn a_file_is_held_while_the_application_pauses() {
    #[derive(Clone, Default)]
    struct PausesOnce(Arc<Lock<Vec<usize>>>);
    impl WriteHandler for PausesOnce {
        fn write(&self, cx: &mut crate::handler::WriteCx<'_>, b: &[u8]) -> Write {
            let mut took = self.0.lock().unwrap();
            took.push(b.len());
            if took.len() == 1 {
                let me = cx.me();
                cx.pause(me, crate::deliver::PauseRequest::RECV).unwrap();
            }
            Write::Accepted
        }
    }
    let s = Scratch::new("held");
    s.file("f", &[b'A'; 40000], Y2K_NOON);
    let (mut e, _) = easy(&s.url("f"));
    let writes = PausesOnce::default();
    e.options_mut().callbacks.write = Some(Handler::write(writes.clone()).unwrap());
    let clock = ManualClock::new().unwrap();
    let env = Env {
        clock: Box::new(clock.clone()),
        net: Box::new(FakeNet::new(clock)),
        arena: ArenaPolicy::new(16, 0).unwrap(),
        waker: None,
    };
    let mut m: Multi = Multi::with_env(env).unwrap();
    let id = m.add(Box::new(e), (), &mut NoEvents).unwrap();
    for _ in 0..3 {
        m.perform(&mut NoEvents).unwrap();
        assert!(m.info_read().is_none(), "held open");
        assert_eq!(*writes.0.lock().unwrap(), [16383], "given no more");
    }
    m.pause(id, crate::deliver::PauseRequest::CONT, &mut NoEvents)
        .unwrap();
    m.perform(&mut NoEvents).unwrap();
    assert_eq!(m.info_read().expect("over").result, Ok(()));
    assert_eq!(writes.0.lock().unwrap().iter().sum::<usize>(), 40000);
}

/// Reads `left` bytes of `u`, as much as each read has room for.
struct Feeder {
    left: crate::test_cell::Cell<usize>,
}

impl ReadHandler for Feeder {
    fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
        let n = self.left.get().min(buf.len());
        buf[..n].fill(b'u');
        self.left.set(self.left.get() - n);
        NonZeroUsize::new(n).map_or(Read::Eof, Read::Data)
    }
}

fn upload(url: &[u8], source: UploadSource) -> (Easy, Seen) {
    let (mut e, seen) = easy(url);
    e.options_mut().method = Method::Upload;
    e.options_mut().upload = source;
    (e, seen)
}

fn fed(n: usize) -> UploadSource {
    UploadSource::Read {
        handler: Handler::read(Feeder {
            left: crate::test_cell::Cell::new(n),
        })
        .unwrap(),
        rewind: None,
        size: None,
    }
}

fn bytes(b: &[u8]) -> UploadSource {
    UploadSource::Bytes(TryArc::try_new(b.to_vec()).unwrap())
}

/// The text lines `e` traces, `components` on.
#[derive(Clone, Default)]
struct Lines(Arc<Lock<Vec<String>>>);

impl crate::handler::DebugHandler for Lines {
    fn debug(&self, _: &mut TransferCx<'_>, kind: crate::handler::DebugKind, data: &[u8]) {
        if kind == crate::handler::DebugKind::Text {
            let line = String::from_utf8(data.to_vec()).unwrap();
            self.0.lock().unwrap().push(line.trim_end().to_owned());
        }
    }
}

fn traced(e: &mut Easy, components: &[u8]) -> Lines {
    let lines = Lines::default();
    e.options_mut().output.verbose = true;
    e.options_mut()
        .callbacks
        .rare
        .set(
            |r| &mut r.debug,
            Some(Handler::debug(lines.clone()).unwrap()),
        )
        .unwrap();
    let c = crate::components::Components::new().unwrap();
    c.configure(components);
    e.set_components(Some(c));
    lines
}

/// An upload gives the application no output, so no end of it is said
/// (`Curl_cw_out_done` finds no writer), as the C build says none.
#[test]
fn an_upload_says_no_end_of_its_output() {
    let s = Scratch::new("upload-write");
    let (mut e, _) = upload(&s.url("new"), bytes(b"short"));
    let lines = traced(&mut e, b"write,multi");
    assert_eq!(run(e).0, Ok(()));
    let lines = lines.0.lock().unwrap();
    assert!(lines.iter().any(|l| l.contains("[FINISH] -> [DONE]")));
    assert!(!lines.iter().any(|l| l.contains("[WRITE]")), "{lines:?}");
}

/// An upload's body is read through C's readers, set as it is first read,
/// and not read again past its end (`file_upload`, `Curl_client_read`).
#[test]
fn an_upload_is_read_as_c_reads_it() {
    let s = Scratch::new("upload-read");
    let (mut e, _) = upload(&s.url("new"), bytes(b"short"));
    let lines = traced(&mut e, b"read");
    let (r, _) = run(e);
    assert_eq!(r, Ok(()));
    let lines: Vec<_> = lines
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("[READ] "))
        .cloned()
        .collect();
    assert_eq!(
        lines,
        [
            "[READ] client_reset, clear readers",
            "[READ] client_reset, clear readers",
            "[READ] add buf reader, len=5 -> 0",
            "[READ] cr_buf_read(len=65536) -> 0, nread=5, eos=1",
            "[READ] client_read(len=65536) -> 0, nread=5, eos=1",
            "[READ] client_reset, clear readers",
        ]
    );
}

/// An upload whose file fails to close fails as a write error, after the
/// body is written and the last progress pass (`file_upload`); a download
/// whose file fails to close is not one.
#[test]
fn an_upload_s_failed_close_fails_it() {
    let s = Scratch::new("closefail");
    let (mut e, _) = upload(&s.url("new"), bytes(b"body"));
    e.options_mut().file_faults.close_fails = true;
    let (r, e) = run(e);
    assert_eq!(r, Err(ErrorKind::WriteError));
    assert_eq!(s.read("new"), b"body");
    assert_eq!(e.report().sizes().upload(), 4);
    s.file("f", b"down", Y2K_NOON);
    let (mut e, seen) = easy(&s.url("f"));
    e.options_mut().file_faults.close_fails = true;
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(seen.body(), b"down");
}

/// An upload writes the body to the file, created or emptied, in pieces of
/// the upload buffer; progress after each piece written and at the end.
#[test]
fn an_upload_writes_the_file() {
    let s = Scratch::new("upload");
    let (mut e, seen) = upload(&s.url("new"), fed(70000));
    e.options_mut().new_file_mode = FileMode::new(0o600).unwrap();
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    assert_eq!(s.read("new"), [b'u'; 70000]);
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(s.0.join("new"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let mut want = vec![up(0); 2];
    want.push(up(65536));
    want.extend(vec![up(70000); 6]);
    assert_eq!(seen.progress(), want);
    assert_eq!(e.report().sizes().upload(), 70000);
    assert_eq!(e.report().sizes().upload_expected(), None);
    // An existing file is emptied first.
    let (e, _) = upload(&s.url("new"), bytes(b"short"));
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    assert_eq!(s.read("new"), b"short");
    assert_eq!(e.report().sizes().upload_expected(), Some(5));
}

/// Reads `left` bytes of `u` as `Feeder` does, each read taking `took` of
/// `clock`'s time.
struct SlowFeeder {
    left: crate::test_cell::Cell<usize>,
    clock: ManualClock,
    took: Duration,
}

impl ReadHandler for SlowFeeder {
    fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
        self.clock.advance(self.took);
        let n = self.left.get().min(buf.len());
        buf[..n].fill(b'u');
        self.left.set(self.left.get() - n);
        NonZeroUsize::new(n).map_or(Read::Eof, Read::Data)
    }
}

fn slowly_fed(n: usize, clock: &ManualClock, took: Duration) -> UploadSource {
    UploadSource::Read {
        handler: Handler::read(SlowFeeder {
            left: crate::test_cell::Cell::new(n),
            clock: clock.clone(),
            took,
        })
        .unwrap(),
        rewind: None,
        size: None,
    }
}

/// An upload whose reads take it past its time limit fails as out of time
/// once the piece read is written: the file's own loop looks at the limit
/// after each (`file_upload`).
#[test]
fn an_upload_past_its_time_limit_is_written_then_times_out() {
    let s = Scratch::new("uptime");
    let clock = ManualClock::new().unwrap();
    let (mut e, _) = upload(
        &s.url("f"),
        slowly_fed(70000, &clock, Duration::from_millis(1000)),
    );
    e.options_mut().limits.total = crate::time::TimeLimit::from_millis(2000);
    let lines = traced(&mut e, b"");
    let (r, _) = run_on(e, clock);
    assert_eq!(r, Err(ErrorKind::OperationTimedout));
    assert_eq!(s.read("f"), [b'u'; 70000]);
    let lines = lines.0.lock().unwrap();
    assert!(
        lines.iter().any(|l| l == "File transfer timed out"),
        "{lines:?}"
    );
}

/// A write handler that takes `took` of `clock`'s time for each piece.
struct SlowWriter {
    clock: ManualClock,
    took: Duration,
}

impl WriteHandler for SlowWriter {
    fn write(&self, _: &mut crate::handler::WriteCx<'_>, _: &[u8]) -> Write {
        self.clock.advance(self.took);
        Write::Accepted
    }
}

/// The meter's lines in what it drew, titles and all.
fn meter_lines(drawn: &Stderr) -> Vec<String> {
    let drawn = String::from_utf8(drawn.0.lock().unwrap().clone()).unwrap();
    drawn
        .split(['\r', '\n'])
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A download's times and speed are the time its pieces took, its
/// request made when the last was read, as C reads the clock after each
/// piece (`Curl_pgrsCheck`) and again for DID; its meter is drawn again
/// as each second passes.
#[test]
fn a_download_is_timed_piece_by_piece() {
    let s = Scratch::new("downtime");
    s.file("big", &[7; 40000], Y2K_NOON);
    let clock = ManualClock::new().unwrap();
    let (mut e, _) = easy(&s.url("big"));
    let took = Duration::from_secs(1);
    let slow = SlowWriter {
        clock: clock.clone(),
        took,
    };
    e.options_mut().callbacks.write = Some(Handler::write(slow).unwrap());
    let stderr = Stderr::default();
    e.options_mut().progress = Progress::Meter;
    e.options_mut().callbacks.stderr = Some(Handler::text(stderr.clone()).unwrap());
    let (r, e) = run_on(e, clock);
    assert_eq!(r, Ok(()));
    let t = e.report().timings();
    let three = Duration::from_secs(3);
    assert_eq!(
        (t.pretransfer(), t.posttransfer(), t.total()),
        (three, three, three)
    );
    assert_eq!(e.report().speeds().download(), 13333);
    assert_eq!(
        meter_lines(&stderr)[2..],
        ["100  40000 100  40000   0      0  13333      0   00:03   00:03          13333",]
    );
}

/// A download that took it past its time limit fails as out of time once
/// the piece it was writing is written: the file's own loop looks at the
/// limit after each (`file_read`).
#[test]
fn a_download_past_its_time_limit_names_no_size() {
    let s = Scratch::new("downlimit");
    s.file("f", b"hello", Y2K_NOON);
    let clock = ManualClock::new().unwrap();
    let (mut e, _) = easy(&s.url("f"));
    let slow = SlowWriter {
        clock: clock.clone(),
        took: Duration::from_secs(3),
    };
    e.options_mut().callbacks.write = Some(Handler::write(slow).unwrap());
    e.options_mut().limits.total = crate::time::TimeLimit::from_millis(2000);
    let lines = traced(&mut e, b"");
    let (r, e) = run_on(e, clock);
    assert_eq!(r, Err(ErrorKind::OperationTimedout));
    assert_eq!(e.report().sizes().download_expected(), Some(5));
    let lines = lines.0.lock().unwrap();
    assert!(
        lines.iter().any(|l| l == "File transfer timed out"),
        "{lines:?}"
    );
}

/// A download whose time runs out after its last piece, as the
/// application is told of its end, fails as the multi looks at it, which
/// says what was received and not of how much: the size is only the
/// progress's (`mstate_handle_timeout`, `req.size` never set).
#[test]
fn a_download_out_of_time_at_its_end_names_no_size() {
    /// Takes three seconds of the clock's time in its `slow`th call.
    struct SlowProgress {
        clock: ManualClock,
        slow: usize,
        calls: Arc<crate::test_cell::Cell<usize>>,
    }
    impl ProgressHandler for SlowProgress {
        fn progress(&self, _: &mut TransferCx<'_>, _: ProgressNow) -> ProgressVerdict {
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() == self.slow {
                self.clock.advance(Duration::from_secs(3));
            }
            ProgressVerdict::Continue
        }
    }
    let s = Scratch::new("endlimit");
    s.file("f", b"hello", Y2K_NOON);
    let mut said = Vec::new();
    for slow in 1.. {
        let clock = ManualClock::new().unwrap();
        let calls = Arc::new(crate::test_cell::Cell::new(0));
        let (mut e, _) = easy(&s.url("f"));
        let handler = SlowProgress {
            clock: clock.clone(),
            slow,
            calls: calls.clone(),
        };
        e.options_mut().progress = Progress::Handler(Handler::progress(handler).unwrap());
        e.options_mut().limits.total = crate::time::TimeLimit::from_millis(2000);
        let lines = traced(&mut e, b"");
        let (_, e) = run_on(e, clock);
        if calls.get() < slow {
            break;
        }
        if e.report().sizes().download_expected() == Some(5) {
            let lines = lines.0.lock().unwrap();
            said.extend(
                lines
                    .iter()
                    .filter(|l| l.contains("timed out after"))
                    .cloned(),
            );
        }
    }
    assert!(!said.is_empty(), "no call was the last");
    let want = "Operation timed out after 3000 milliseconds with 5 bytes received";
    assert!(said.iter().all(|l| l == want), "{said:?}");
}

/// An upload's times and speed are the time its pieces took, its request
/// made when the body ended; its meter is drawn again as each second
/// passes.
#[test]
fn an_upload_is_timed_piece_by_piece() {
    let s = Scratch::new("uptimed");
    let clock = ManualClock::new().unwrap();
    let (mut e, _) = upload(
        &s.url("f"),
        slowly_fed(70000, &clock, Duration::from_secs(1)),
    );
    let stderr = Stderr::default();
    e.options_mut().progress = Progress::Meter;
    e.options_mut().callbacks.stderr = Some(Handler::text(stderr.clone()).unwrap());
    let (r, e) = run_on(e, clock);
    assert_eq!(r, Ok(()));
    assert_eq!(s.read("f"), [b'u'; 70000]);
    let t = e.report().timings();
    let three = Duration::from_secs(3);
    assert_eq!(
        (t.pretransfer(), t.posttransfer(), t.total()),
        (three, three, three)
    );
    assert_eq!(e.report().speeds().upload(), 23333);
    assert_eq!(
        meter_lines(&stderr)[2..],
        ["100  70000   0      0   0  70000      0  23333           00:03          23333",]
    );
}

/// A send limit does not cut an upload to a file short: the file gets the
/// whole body, as C's `file_upload` writes it since upstream d999cc6c6b.
#[test]
fn a_send_limit_does_not_cut_an_upload_short() {
    let s = Scratch::new("uplimit");
    let (mut e, _) = upload(&s.url("f"), fed(70000));
    e.options_mut().flow.make_mut().unwrap().max_send_speed = std::num::NonZeroU64::new(1000);
    let (r, _) = run(e);
    assert_eq!(r, Ok(()));
    assert_eq!(s.read("f"), [b'u'; 70000]);
}

/// An upload's line ends are converted as it is written (`--crlf`, or a
/// text transfer, `-B`, but on Windows, whose text keeps its CRLF): each
/// LF not after a CR becomes CRLF; the size announced is the body's
/// before (`file_upload` announces `infilesize`).
#[test]
fn an_upload_s_line_ends_are_converted() {
    let crlf = |o: &mut Options| o.crlf = true;
    let text = |o: &mut Options| o.line.make_mut().unwrap().ftp.ascii = true;
    let crlf: fn(&mut Options) = crlf;
    for (name, set, converts) in [("crlf", crlf, true), ("text", text, !cfg!(windows))] {
        let s = Scratch::new(&format!("up{name}"));
        let (mut e, _) = upload(&s.url("f"), bytes(b"a\nb\r\n\nc"));
        set(e.options_mut());
        let (r, e) = run(e);
        assert_eq!(r, Ok(()), "{name}");
        let (want, sent): (&[u8], _) = if converts {
            (b"a\r\nb\r\n\r\nc", 9)
        } else {
            (b"a\nb\r\n\nc", 7)
        };
        assert_eq!(s.read("f"), want, "{name}");
        assert_eq!(e.report().sizes().upload(), sent, "{name}");
        assert_eq!(e.report().sizes().upload_expected(), Some(7), "{name}");
    }
}

/// A resumed upload appends what of the body is past the resume point; at
/// the end, past what the file holds already.
#[test]
fn an_upload_resumes_by_appending() {
    let s = Scratch::new("upresume");
    s.file("f", b"0123456789", Y2K_NOON);
    let (mut e, _) = upload(&s.url("f"), bytes(b"abcdefghijXYZ"));
    e.options_mut().resume = Some(at(10));
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    assert_eq!(s.read("f"), b"0123456789XYZ");
    assert_eq!(e.report().sizes().upload(), 3);
    let (mut e, _) = upload(&s.url("f"), bytes(b"abcdefghijklmnop"));
    e.options_mut().resume = Some(Resume::AtEnd);
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    assert_eq!(s.read("f"), b"0123456789XYZnop");
    assert_eq!(e.report().sizes().upload(), 3);
    // A resume point past a piece skips all of it, and the next one too.
    let (mut e, _) = upload(&s.url("g"), fed(70000));
    e.options_mut().resume = Some(at(69990));
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(s.read("g"), [b'u'; 10]);
}

/// An upload whose body fails before its first read gives anything
/// leaves the file it was to write as it was; one that does not exist is
/// made, empty, as C makes it. C empties the file first (curl/curl#24298,
/// DIVERGENCE.md). An empty body empties it.
#[test]
fn an_upload_failing_before_its_first_byte_leaves_the_file() {
    struct Failing(Read);
    impl ReadHandler for Failing {
        fn read(&self, _: &mut TransferCx<'_>, _: &mut [u8]) -> Read {
            self.0
        }
    }
    let failing = |read| UploadSource::Read {
        handler: Handler::read(Failing(read)).unwrap(),
        rewind: None,
        size: None,
    };
    let s = Scratch::new("upkeep");
    for (read, kind) in [
        (Read::Fail, ErrorKind::ReadError),
        (Read::Abort, ErrorKind::AbortedByCallback),
        (Read::Pause, ErrorKind::ReadError),
    ] {
        s.file("f", b"precious", Y2K_NOON);
        let (e, _) = upload(&s.url("f"), failing(read));
        assert_eq!(run(e).0, Err(kind), "{read:?}");
        assert_eq!(s.read("f"), b"precious", "{read:?}");
    }
    let (e, _) = upload(&s.url("new"), failing(Read::Fail));
    assert_eq!(run(e).0, Err(ErrorKind::ReadError));
    assert_eq!(s.read("new"), b"");
    let (e, _) = upload(&s.url("f"), bytes(b""));
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(s.read("f"), b"");
    // So it does one empty already, whose time that sets, as `O_TRUNC`
    // sets it.
    s.file("f", b"", Y2K_NOON);
    let modified = |name| {
        std::fs::metadata(s.0.join(name))
            .unwrap()
            .modified()
            .unwrap()
    };
    let old = modified("f");
    let (e, _) = upload(&s.url("f"), bytes(b""));
    assert_eq!(run(e).0, Ok(()));
    assert!(modified("f") > old);
    // A device, which cannot be cut, is written as it is.
    #[cfg(unix)]
    {
        let (e, _) = upload(b"file:///dev/null", bytes(b"x"));
        assert_eq!(run(e).0, Ok(()));
    }
    // A file that cannot be opened fails before the body is read, as in
    // C.
    struct Counted(Arc<crate::test_cell::Cell<usize>>);
    impl ReadHandler for Counted {
        fn read(&self, _: &mut TransferCx<'_>, _: &mut [u8]) -> Read {
            self.0.set(self.0.get() + 1);
            Read::Eof
        }
    }
    let reads = Arc::new(crate::test_cell::Cell::new(0));
    let counted = UploadSource::Read {
        handler: Handler::read(Counted(reads.clone())).unwrap(),
        rewind: None,
        size: None,
    };
    let (e, _) = upload(&s.url("missing/f"), counted);
    assert_eq!(run(e).0, Err(ErrorKind::WriteError));
    assert_eq!(reads.get(), 0);
}

/// An upload to a path that cannot be written is a write error; to the
/// root, which names nothing, a read error, as C has it.
#[test]
fn an_upload_needs_a_file_to_write() {
    let s = Scratch::new("upfail");
    let (e, _) = upload(&s.url("missing/f"), bytes(b"x"));
    assert_eq!(run(e).0, Err(ErrorKind::WriteError));
    let (e, _) = upload(b"file:///", bytes(b"x"));
    assert_eq!(run(e).0, Err(ErrorKind::FileCouldntReadFile));
    // A slash after the first is something: the root again, which cannot
    // be written as a file.
    let (e, _) = upload(b"file:////", bytes(b"x"));
    assert_eq!(run(e).0, Err(ErrorKind::WriteError));
}

/// The URL rules reach the parser: a user name refused, a path kept as
/// it is.
#[test]
fn the_url_rules_apply_to_a_file_url() {
    let s = Scratch::new("rules");
    s.file("f", b"x", Y2K_NOON);
    // A file URL has no room for a user: another scheme shows the rule.
    let (e, _) = easy(b"script://user@a");
    assert_eq!(run(e).0, Ok(()));
    let (mut e, _) = easy(b"script://user@a");
    e.options_mut().url_rules.disallow_user = true;
    assert_eq!(run(e).0, Err(ErrorKind::LoginDenied));
    // Through a directory that is not there: resolved, the path is the
    // file; as it is, it is not found, but on Windows, whose system
    // resolves it, as C's `open` there finds it.
    let dotted = s.url("missing/../f");
    let (e, seen) = easy(&dotted);
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(seen.body(), b"x");
    let (mut e, _) = easy(&dotted);
    e.options_mut().url_rules.path_as_is = true;
    #[cfg(unix)]
    assert_eq!(run(e).0, Err(ErrorKind::FileCouldntReadFile));
    #[cfg(windows)]
    assert_eq!(run(e).0, Ok(()));
}

/// A read handler cannot pause an upload to a file.
#[test]
fn a_pausing_read_fails() {
    struct Pauser;
    impl ReadHandler for Pauser {
        fn read(&self, _: &mut TransferCx<'_>, _: &mut [u8]) -> Read {
            Read::Pause
        }
    }
    let s = Scratch::new("readpause");
    let source = UploadSource::Read {
        handler: Handler::read(Pauser).unwrap(),
        rewind: None,
        size: None,
    };
    let (e, _) = upload(&s.url("f"), source);
    assert_eq!(run(e).0, Err(ErrorKind::ReadError));
    // Nor can a part's handler pause a tree's.
    let mut tree = crate::mime::Mime::new(
        crate::mime::Boundary::draw(|| Ok::<_, std::convert::Infallible>(0)).unwrap(),
    );
    tree.add(crate::mime::Part {
        name: Some(b"p".to_vec()),
        content: crate::mime::Content::Read {
            handler: Handler::read(Pauser).unwrap(),
            rewind: None,
            size: None,
        },
        ..crate::mime::Part::default()
    })
    .unwrap();
    let tree = crate::mime::Fixed::new(TryArc::try_new(tree).unwrap());
    let (e, _) = upload(
        &s.url("t"),
        UploadSource::Mime(Handler::mime(tree).unwrap()),
    );
    assert_eq!(run(e).0, Err(ErrorKind::ReadError));
}

fn modified(t: i64) -> Result<String, ErrorKind> {
    let mut out = Text::<80>::new();
    last_modified(t, &mut out)?;
    Ok(String::from_utf8(out.bytes().to_vec()).unwrap())
}

/// The modification time, in UTC, before and after the epoch.
#[test]
fn the_modification_time_is_a_date() {
    let line = |s: &str| Ok(format!("Last-Modified: {s} GMT\r\n"));
    assert_eq!(modified(0), line("Thu, 01 Jan 1970 00:00:00"));
    assert_eq!(modified(Y2K_NOON as i64), line("Sat, 01 Jan 2000 12:00:00"));
    assert_eq!(modified(951_825_599), line("Tue, 29 Feb 2000 11:59:59"));
    assert_eq!(modified(-1), line("Wed, 31 Dec 1969 23:59:59"));
    assert_eq!(modified(-62_135_596_800), line("Mon, 01 Jan    1 00:00:00"));
    assert_eq!(
        modified(253_402_300_800),
        line("Sat, 01 Jan 10000 00:00:00")
    );
    // A year past C's `int` years.
    assert_eq!(modified(i64::MAX), Err(ErrorKind::BadFunctionArgument));
    // The last year `struct tm` holds, and the first it does not.
    assert_eq!(
        modified(67_768_036_160_140_800),
        line("Wed, 01 Jan 2147485547 00:00:00")
    );
    assert_eq!(
        modified(67_768_036_191_676_800),
        Err(ErrorKind::BadFunctionArgument)
    );
}

/// The leap years of the Gregorian calendar: every fourth, but not every
/// hundredth, but every four hundredth.
#[test]
fn the_calendar_has_its_leap_years() {
    let line = |s: &str| Ok(format!("Last-Modified: {s} GMT\r\n"));
    for (t, date) in [
        (-2_203_977_600, "Wed, 28 Feb 1900 00:00:00"),
        (-2_203_891_200, "Thu, 01 Mar 1900 00:00:00"),
        (4_107_542_399, "Sun, 28 Feb 2100 23:59:59"),
        (4_107_542_400, "Mon, 01 Mar 2100 00:00:00"),
        (13_574_606_400, "Tue, 29 Feb 2400 12:00:00"),
        (13_569_465_599, "Fri, 31 Dec 2399 23:59:59"),
        (-11_670_998_400, "Tue, 29 Feb 1600 00:00:00"),
        (-11_644_473_600, "Mon, 01 Jan 1601 00:00:00"),
        (253_402_300_799, "Fri, 31 Dec 9999 23:59:59"),
        (-86_400, "Wed, 31 Dec 1969 00:00:00"),
    ] {
        assert_eq!(modified(t), line(date), "{t}");
    }
}

/// Text for the user, kept.
#[derive(Clone, Default)]
struct Stderr(Arc<Lock<Vec<u8>>>);

impl TextSink for Stderr {
    fn write(&self, text: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(text);
    }
}

/// The meter of a file's transfer, over within a second, is drawn once,
/// as it ends, and its line ended: nothing is drawn before PERFORMING,
/// which a file's transfer passes over, as C's `curl -o O file://...`
/// prints.
#[test]
fn a_file_draws_its_meter_once() {
    let s = Scratch::new("meter");
    s.file("f", b"hello", Y2K_NOON);
    let (mut e, _) = easy(&s.url("f"));
    let stderr = Stderr::default();
    e.options_mut().progress = Progress::Meter;
    e.options_mut().callbacks.stderr = Some(Handler::text(stderr.clone()).unwrap());
    let (result, _) = run(e);
    assert_eq!(result, Ok(()));
    let drawn = String::from_utf8(stderr.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        drawn,
        "  % Total    % Received % Xferd  Average Speed  Time    Time    Time   Current\n                                 Dload  Upload  Total   Spent   Left   Speed\n\r100      5 100      5   0      0  4.76M      0                          4.76M\n"
    );
}

/// A file the time condition rules out is not read, nor are its headers
/// made, unless a range is asked for.
#[test]
fn a_file_the_time_condition_rules_out_is_not_read() {
    use crate::options::{Condition, TimeCondition};
    let s = Scratch::new("timecond");
    s.file("f", b"hello", Y2K_NOON);
    let fetch = |time: i64, resume: Option<Resume>| {
        let (mut e, seen) = easy(&s.url("f"));
        e.options_mut().time_condition = Some(TimeCondition {
            when: Condition::ModifiedSince,
            time,
        });
        e.options_mut().resume = resume;
        let (r, e) = run(e);
        assert_eq!(r, Ok(()));
        (seen, e.report().condition_unmet())
    };
    let (seen, unmet) = fetch(Y2K_NOON as i64, None);
    assert!(seen.headers().is_empty());
    assert_eq!(seen.body(), b"");
    assert!(unmet);
    let (seen, unmet) = fetch(Y2K_NOON as i64 - 1, None);
    assert_eq!(seen.headers(), SMALL_HEADERS);
    assert_eq!(seen.body(), b"hello");
    assert!(!unmet);
    let (seen, unmet) = fetch(Y2K_NOON as i64, Some(at(2)));
    assert_eq!(seen.body(), b"llo");
    assert!(!unmet);
}

/// A range is read as `Curl_range` reads it: `X-`, `-Y` and `X-Y`, a
/// number past an offset's none, what follows the second number left
/// unread; `-0`, a start past the end and one with no dash after it are
/// errors. A resume point is the range `N-`, C's -1 `-1-`.
#[test]
fn a_range_is_read_as_c_reads_it() {
    use super::{Span, span};
    use crate::options::Ranged;
    let of = |r: &[u8]| span(Some(Ranged::Given(r))).map(|s| s.map(|s| (s.resume, s.max)));
    assert_eq!(of(b"3-"), Ok(Some((3, None))));
    assert_eq!(of(b"-"), Ok(Some((0, None))));
    assert_eq!(of(b"-9"), Ok(Some((-9, Some(9)))));
    assert_eq!(of(b"1-4"), Ok(Some((1, Some(4)))));
    assert_eq!(of(b"2-3,5-6"), Ok(Some((2, Some(2)))));
    assert_eq!(of(b"3-a"), Ok(Some((3, None))));
    assert_eq!(of(b"-5-"), Ok(Some((-5, Some(5)))));
    assert_eq!(of(b"4-4"), Ok(Some((4, Some(1)))));
    assert_eq!(of(b"1-9223372036854775807"), Ok(Some((1, Some(i64::MAX)))));
    assert_eq!(of(b"1-99999999999999999999"), Ok(Some((1, None))));
    assert_eq!(of(b"-99999999999999999999"), Ok(Some((0, None))));
    for bad in [
        &b"-0"[..],
        b"5-2",
        b"abc",
        b"",
        b"3",
        b"99999999999999999999-",
        b"0-9223372036854775807",
    ] {
        assert_eq!(of(bad), Err(ErrorKind::RangeError), "{bad:?}");
    }
    assert_eq!(span(None), Ok(None));
    let resumed = |r| span(Some(Ranged::Resume(r))).unwrap().unwrap();
    assert_eq!(
        resumed(at(7)),
        Span {
            resume: 7,
            max: None,
            from: 7,
            to: 0
        }
    );
    assert_eq!(
        resumed(Resume::AtEnd),
        Span {
            resume: -1,
            max: Some(1),
            from: 0,
            to: 1
        }
    );
}

fn ranged(s: &Scratch, name: &str, range: &[u8]) -> (Result<(), ErrorKind>, Seen, Easy) {
    let (mut e, seen) = easy(&s.url(name));
    e.options_mut().range = Some(range.to_vec());
    let (r, e) = run(e);
    (r, seen, e)
}

/// A download delivers the range asked for, its size announced as the
/// range's or, if smaller, what the file has of it; the last bytes past the
/// start, a start past the end and a bad range fail after the headers.
#[test]
fn a_download_delivers_its_range() {
    let s = Scratch::new("range");
    s.file("f", b"1234567890\n", Y2K_NOON);
    for (range, body, size) in [
        (&b"1-4"[..], &b"2345"[..], Some(4)),
        (b"-3", b"90\n", Some(3)),
        (b"8-", b"90\n", Some(3)),
        (b"0-99", b"1234567890\n", Some(11)),
        (b"2-99", b"34567890\n", Some(9)),
        (b"-1", b"\n", Some(1)),
    ] {
        let (r, seen, e) = ranged(&s, "f", range);
        assert_eq!(r, Ok(()), "{range:?}");
        assert_eq!(seen.body(), body, "{range:?}");
        assert_eq!(e.report().sizes().download_expected(), size, "{range:?}");
    }
    for (range, error) in [
        (&b"-100"[..], ErrorKind::BadDownloadResume),
        (b"20-30", ErrorKind::BadDownloadResume),
        (b"-0", ErrorKind::RangeError),
        (b"5-2", ErrorKind::RangeError),
    ] {
        let (r, seen, _) = ranged(&s, "f", range);
        assert_eq!(r, Err(error), "{range:?}");
        assert_eq!(seen.headers().len(), 4, "{range:?}");
        assert_eq!(seen.body(), b"", "{range:?}");
    }
    // A head request is the headers, the range not read.
    let (mut e, seen) = easy(&s.url("f"));
    e.options_mut().range = Some(b"-0".to_vec());
    e.options_mut().method = Method::Head;
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(seen.headers().len(), 4);
}

/// A directory's listing is cut at the range's size; any start in it
/// fails.
#[test]
fn a_directory_listing_is_cut_at_its_range() {
    let s = Scratch::new("dirrange");
    std::fs::create_dir(s.0.join("d")).unwrap();
    std::fs::write(s.0.join("d/abcdef"), b"").unwrap();
    let (r, seen, _) = ranged(&s, "d/", b"0-3");
    assert_eq!(r, Ok(()));
    assert_eq!(seen.body(), b"abcd");
    let (r, _, _) = ranged(&s, "d/", b"1-3");
    assert_eq!(r, Err(ErrorKind::BadDownloadResume));
}

/// A file that cannot be stat'ed delivers no more than a range from its
/// start; the last bytes need its size, and any other start fails.
#[test]
fn a_file_that_cannot_be_stated_delivers_a_range_from_its_start() {
    let s = Scratch::new("unstatedrange");
    s.file("f", b"hello", Y2K_NOON);
    let range = |r: &'static [u8]| move |e: &mut Easy| e.options_mut().range = Some(r.to_vec());
    let (r, seen, _) = unstated(&s, range(b"0-2"));
    assert_eq!((r, seen.body()), (Ok(()), b"hel".to_vec()));
    let (r, seen, _) = unstated(&s, range(b"-2"));
    assert_eq!((r, seen.body()), (Err(ErrorKind::ReadError), Vec::new()));
    let (r, _, _) = unstated(&s, range(b"1-2"));
    assert_eq!(r, Err(ErrorKind::BadDownloadResume));
}

/// With a range asked for, a time condition is not checked.
#[test]
fn a_range_reads_past_a_time_condition() {
    use crate::options::{Condition, TimeCondition};
    let s = Scratch::new("rangecond");
    s.file("f", b"hello", Y2K_NOON);
    let (mut e, seen) = easy(&s.url("f"));
    e.options_mut().range = Some(b"1-".to_vec());
    e.options_mut().time_condition = Some(TimeCondition {
        when: Condition::ModifiedSince,
        time: Y2K_NOON as i64 + 1,
    });
    let (r, e) = run(e);
    assert_eq!(r, Ok(()));
    assert_eq!(seen.body(), b"ello");
    assert!(!e.report().condition_unmet());
}

/// The debug build traces the range as C's does (`Curl_range`'s
/// `DEBUGF`), the lines taken from the C build for a file of 5 bytes.
#[cfg(feature = "debug-hooks")]
#[test]
fn the_debug_build_traces_the_range() {
    #[derive(Clone, Default)]
    struct Lines(Arc<Lock<Vec<String>>>);
    impl crate::handler::DebugHandler for Lines {
        fn debug(&self, _: &mut TransferCx<'_>, kind: crate::handler::DebugKind, data: &[u8]) {
            if kind == crate::handler::DebugKind::Text {
                let line = String::from_utf8_lossy(data).into_owned();
                self.0.lock().unwrap().push(line);
            }
        }
    }
    let s = Scratch::new("rangetrace");
    s.file("f", b"hello", Y2K_NOON);
    for (range, want) in [
        (
            &b"1-2"[..],
            [
                "RANGE from 1 getting 2 bytes",
                "range-download from 1 to 2, totally 2 bytes",
            ],
        ),
        (
            b"0-1",
            [
                "RANGE from 0 getting 2 bytes",
                "range-download from 0 to 1, totally 2 bytes",
            ],
        ),
        (
            b"-2",
            [
                "RANGE the last 2 bytes",
                "range-download from 0 to 2, totally 2 bytes",
            ],
        ),
        (
            b"3-",
            [
                "RANGE 3 to end of file",
                "range-download from 3 to 0, totally -1 bytes",
            ],
        ),
    ] {
        let (mut e, _) = easy(&s.url("f"));
        let lines = Lines::default();
        e.options_mut().range = Some(range.to_vec());
        e.options_mut().output.verbose = true;
        e.options_mut()
            .callbacks
            .rare
            .set(
                |r| &mut r.debug,
                Some(Handler::debug(lines.clone()).unwrap()),
            )
            .unwrap();
        assert_eq!(run(e).0, Ok(()));
        let got: Vec<String> = lines
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.to_ascii_lowercase().starts_with("range"))
            .map(|l| l.trim_end().to_string())
            .collect();
        assert_eq!(got, want, "{range:?}");
    }
}

/// A handler is given no more room than is left of the upload's size, so
/// the file is written no further than it.
#[test]
fn an_upload_is_written_no_further_than_its_size() {
    struct OneThenAll(crate::test_cell::Cell<usize>);
    impl ReadHandler for OneThenAll {
        fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
            let data = b"abcdefghij";
            let at = self.0.get();
            let n = if at == 0 {
                1
            } else {
                buf.len().min(data.len() - at)
            };
            buf[..n].copy_from_slice(&data[at..at + n]);
            self.0.set(at + n);
            NonZeroUsize::new(n).map_or(Read::Eof, Read::Data)
        }
    }
    let s = Scratch::new("upsize");
    let source = UploadSource::Read {
        handler: Handler::read(OneThenAll(crate::test_cell::Cell::new(0))).unwrap(),
        rewind: None,
        size: Some(5),
    };
    let (e, _) = upload(&s.url("f"), source);
    assert_eq!(run(e).0, Ok(()));
    assert_eq!(s.read("f"), b"abcde");
}

/// A file moves nothing over a socket, said as C's `xfer_setup` says it
/// once the file is open, and the request says the credentials it set
/// out from, none for the first (`Curl_xfer_setup_nop`,
/// `url_set_data_creds_netrc`).
#[test]
fn a_file_says_it_is_set_up_to_move_nothing() {
    let s = Scratch::new("setup");
    s.file("small", b"hello", Y2K_NOON);
    let (mut e, _) = easy(&s.url("small"));
    let lines = traced(&mut e, b"multi");
    let (r, _) = run(e);
    assert_eq!(r, Ok(()));
    let lines = lines.0.lock().unwrap().clone();
    let at = |needle: &str| lines.iter().position(|l| l.starts_with(needle));
    let creds = at("[MULTI] [CONNECT] transfer credentials: -").expect("said");
    let queued = at("[MULTI] [CONNECT] [PGRS-POSTQUEUE] set").expect("marked");
    let setup = at("[MULTI] [CONNECT] xfer_setup: want_recv=0, want_send=0").expect("said");
    let named = at("[MULTI] [CONNECT] [PGRS-NAMELOOKUP]").expect("marked");
    assert!(
        creds < queued && queued < setup && setup < named,
        "{lines:?}"
    );
}

/// A URL's path is made a Windows one as C makes it there: the slash
/// before a drive dropped, `|` for `:`, slashes made backslashes.
#[test]
fn a_path_is_made_a_windows_one_as_c_makes_it() {
    let dos = |p: &[u8]| {
        let mut p = p.to_vec();
        dos_path(&mut p);
        p
    };
    assert_eq!(dos(b"/c:/dir/f"), br"c:\dir\f");
    assert_eq!(dos(b"/D|/f"), br"D:\f");
    assert_eq!(dos(b"/dir/f"), br"\dir\f");
    assert_eq!(dos(b"//srv/share"), br"\\srv\share");
    assert_eq!(dos(b"/c"), br"\c");
}

/// A Windows file time is seconds since 1970, rounded down, as the C
/// library's `st_mtime` has it.
#[test]
fn a_file_time_is_seconds_since_1970() {
    let epoch = 116_444_736_000_000_000u64;
    assert_eq!(from_file_time(epoch), 0);
    assert_eq!(from_file_time(epoch + 9_999_999), 0);
    assert_eq!(from_file_time(epoch + 10_000_000), 1);
    assert_eq!(from_file_time(epoch - 1), -1);
    assert_eq!(from_file_time(0), -11_644_473_600);
}

/// A file that does not open leaves the transfer out of the queue
/// already, before it says so (`Curl_connect`'s `TIMER_POSTQUEUE`), once,
/// as one that does.
#[test]
fn a_file_that_does_not_open_is_out_of_the_queue() {
    #[derive(Clone, Default)]
    struct Said(Arc<Lock<Vec<u8>>>);
    impl crate::handler::DebugHandler for Said {
        fn debug(&self, _: &mut TransferCx<'_>, _: crate::handler::DebugKind, data: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(data);
        }
    }
    let s = Scratch::new("queue");
    s.file("f", b"hello", Y2K_NOON);
    for (name, result) in [("none", Err(ErrorKind::FileCouldntReadFile)), ("f", Ok(()))] {
        let (mut e, _) = easy(&s.url(name));
        let traced = crate::components::Components::new().unwrap();
        traced.configure(b"multi");
        e.set_components(Some(traced));
        let said = Said::default();
        let debug = Handler::debug(said.clone()).unwrap();
        let o = e.options_mut();
        o.output.verbose = true;
        let rare = &mut o.callbacks.rare;
        rare.set(|r| &mut r.debug, Some(debug)).unwrap();
        assert_eq!(run(e).0, result);
        let said = String::from_utf8(said.0.lock().unwrap().clone()).unwrap();
        let left: Vec<_> = said.match_indices("[PGRS-POSTQUEUE] set").collect();
        assert_eq!(left.len(), 1, "{said}");
        let failed = said.find("Could not open file").unwrap_or(said.len());
        assert!(left[0].0 < failed, "{said}");
    }
}

/// unit1694: `Curl_range`'s table, read from the C test. A row with no
/// range in force (`use_range` off or no string) is a transfer with none.
/// Where C leaves `maxdownload` as it was (-8) the span has no most; where
/// C fails, leaving both, the range is an error.
#[test]
fn unit1694_reads_each_range_as_c() {
    use super::span;
    use crate::options::Ranged;
    let rows = crate::c_source::table("tests/unit/unit1694.c", "tests[] =", |c| panic!("{c}"));
    assert!(rows.len() > 120, "{}", rows.len());
    for row in &rows {
        let [used, range, result, resume, max] = row.group() else {
            panic!("{row:?}");
        };
        let given = range.bytes().filter(|_| used.word() == "TRUE");
        let got = span(given.map(Ranged::Given)).map(|s| s.map(|s| (s.resume, s.max)));
        let want = match result.word() {
            "CURLE_RANGE_ERROR" => Err(ErrorKind::RangeError),
            "CURLE_OK" if given.is_none() => Ok(None),
            "CURLE_OK" => {
                let resume = i64::try_from(resume.int()).unwrap();
                let max = i64::try_from(max.int()).unwrap();
                Ok(Some((resume, (max != -8).then_some(max))))
            }
            other => panic!("{other}"),
        };
        assert_eq!(
            got,
            want,
            "{used:?} {}",
            given.unwrap_or_default().escape_ascii()
        );
    }
}
