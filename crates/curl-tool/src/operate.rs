//! Running what the command line asks for: each URL's transfer, one after
//! another (`src/tool_operate.c`, its serial path), or all at once
//! (`parallel`).

mod nonblocking;
mod parallel;
mod ssl_sessions;

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::fs::File;
#[cfg(unix)]
use std::io::IsTerminal as _;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use curl_alloc::{OutOfMemory, TryArc, TryVec as _, try_box, try_format};
use curl_core::components::Component;
use curl_core::easy::Easy;
use curl_core::error::{ErrorKind, UrlErrorKind};
use curl_core::handler::{
    Handler, HeaderOrigin, Read, ReadHandler, Rewind, RewindFailed, SeekFailed, TextSink,
};
use curl_core::libraries::{Library, SharedLibraries};
use curl_core::multi::TransferCx;
use curl_core::options::{self, ForOrigin, Method, Progress, UploadSource};
use curl_core::report::{OsErrno, Request as HeaderRequest};
use curl_core::share::{Kind, Share};
use curl_core::time::TimeLimit;
use curl_core::tls::{SharedKeyLog, SystemStore};
use curl_core::url::{GetOptions, ParseOptions, Part, SetOptions, Url};
use curl_core::version::Protocol;
use curl_os::fs;
use curl_os::text::Mode;

use crate::bar::Bar;
use crate::easysrc::{self, Setopt, Source};
use crate::glob::{self, Glob};
use crate::msgs::Messages;
use crate::options::{
    self as tool, CommandLine, Fail, Global, HttpVersion, Httpsig, IpVersion, Node, Operation,
    Output, Resume, Upload, exit_code,
};
use crate::os_message;
use crate::output;
use crate::sanitize::{self, Allow, Unfit};
use crate::stdout::Stdout;
use crate::trace::Tracer;
use crate::write_out::{self, Facts};

/// How running the command line ended: the last transfer's result,
/// unless a run was cut short.
pub(crate) type Ending = Result<(), ErrorKind>;

/// What became of one URL.
enum Step {
    /// Its transfer ran, or was skipped, with this result.
    Ran(Result<(), ErrorKind>),
    /// It could not be set up: nothing more runs (C's failed
    /// `create_transfer`).
    Failed(ErrorKind),
    /// Its upload could not be opened: nothing more runs, and the result
    /// is the last failure's (C's failed `pre_transfer`).
    Unopened(ErrorKind),
    /// Its `--etag-save` file could not be opened: the rest of its
    /// operation is passed over.
    Abandoned,
}

/// Ask for the missing passwords, then run every operation's transfers
/// in turn (`get_args`, `serial_transfers`).
/// The resume point `n` bytes in, none at the start. `n` is a number `-C`
/// took, which it bounds, a file's size or a count of bytes written to
/// one, all within what a `curl_off_t` holds.
fn resume_at(n: u64) -> Option<options::Resume> {
    (n != 0).then(|| {
        let at = options::ResumeOffset::new(n).expect("an offset within a file");
        options::Resume::At(at)
    })
}

pub(crate) fn run(line: &mut CommandLine<'_>, msgs: Messages, linked: &Linked) -> Ending {
    if ask_passwords(&mut line.operations).is_err() {
        return Err(ErrorKind::OutOfMemory);
    }
    let line = &*line;
    let Ok(stdout) = Stdout::new() else {
        return Err(ErrorKind::OutOfMemory);
    };
    let tracer = match Tracer::new(&line.global, &stdout) {
        Ok(tracer) => tracer,
        Err(OutOfMemory) => return Err(ErrorKind::OutOfMemory),
    };
    // The transfers share their connections, resolved names, cookies, TLS
    // sessions, public suffix list and HSTS cache, as C's tool gives each
    // handle its share.
    let share = match Share::new() {
        Ok(share) => share,
        Err(OutOfMemory) => return Err(ErrorKind::OutOfMemory),
    };
    // In parallel the multi keeps the connections (`share_setup`).
    for kind in [
        Kind::Connections,
        Kind::Names,
        Kind::Cookies,
        Kind::SslSessions,
        Kind::Psl,
        Kind::Hsts,
    ] {
        if kind != Kind::Connections || !line.global.parallel {
            share.keep(kind).expect("held by none yet");
        }
    }
    // The program `--libcurl` writes, made as the transfers are.
    let program = match line.global.libcurl.map(|_| Source::new()).transpose() {
        Ok(program) => program.map(RefCell::new),
        Err(OutOfMemory) => return Err(ErrorKind::OutOfMemory),
    };
    let Ok(server_named) = output::ServerNamed::new() else {
        return Err(ErrorKind::OutOfMemory);
    };
    let run = Shared {
        libcurl: program.as_ref(),
        global: &line.global,
        stdout: &stdout,
        tracer: tracer.as_ref(),
        msgs,
        share: &share,
        linked,
        claims: Claims::of_build(),
        server_named,
        started: Cell::new(None),
        stdin_relay: nonblocking::Relay::default(),
        stdin: OnceCell::new(),
        library_text: OnceCell::new(),
    };
    let loaded = match line.global.ssl_sessions {
        Some(name) => ssl_sessions::load(&run, name),
        None => Ok(()),
    };
    let ending = loaded.and_then(|()| {
        let ran = if line.global.parallel {
            parallel::run_all(line, &run)
        } else {
            run_all(line, &run)
        };
        // Saved whatever they ended with, which stays the result if a
        // failure.
        let saved = match line.global.ssl_sessions {
            Some(name) => ssl_sessions::save(&run, name),
            None => Ok(()),
        };
        ran.and(saved)
    });
    if let (Some(program), Some(name)) = (program, line.global.libcurl)
        && program.into_inner().finish(name, &stdout, &msgs).is_err()
    {
        return Err(ErrorKind::OutOfMemory);
    }
    // What is left is written at exit; a failure then goes unreported, as
    // it does in C.
    drop(stdout.flush());
    ending
}

/// The longest `user:password` a password asked for may make, less one
/// (`MAX_USERPWDLENGTH`, its terminating zero counted).
const MAX_LOGIN: usize = 100 * 1024;

/// The tool's read buffer (`BUFFER_SIZE`).
const TOOL_BUFFER: u64 = 102_400;

/// What a typed password is read into, its last byte the line's end
/// (`checkpasswd`'s buffer).
const PASSWORD_ROOM: usize = 2048;

/// The longest prompt, as C's buffer of 256 cuts it.
const MAX_PROMPT: usize = 255;

/// Ask for the password of each `-u` (unless `--oauth2-bearer`) and `-U`
/// given without one, every operation's in turn, before anything is
/// transferred (`get_args`).
fn ask_passwords(operations: &mut [Operation<'_>]) -> Result<(), OutOfMemory> {
    // Several operations number theirs in the prompt.
    let numbered = operations.len() > 1;
    for (i, op) in operations.iter_mut().enumerate() {
        let number = numbered.then_some(i + 1);
        if op.bearer.is_none() {
            ask_password(&mut op.user, b"host", number)?;
        }
        ask_password(&mut op.proxy_user, b"proxy", number)?;
    }
    Ok(())
}

/// Complete `login` with a password read from the terminal, or from
/// standard input without one, when it has none: no `:`, and not only
/// `;options` (`checkpasswd`). The prompt names the user without its
/// options, which stay where they were: `user;options:password`.
fn ask_password(
    login: &mut Option<Cow<'_, [u8]>>,
    kind: &[u8],
    number: Option<usize>,
) -> Result<(), OutOfMemory> {
    let Some(given) = login.as_deref() else {
        return Ok(());
    };
    if given.contains(&b':') || given.first() == Some(&b';') {
        return Ok(());
    }
    let user = given.split(|&b| b == b';').next().unwrap_or_default();
    let mut prompt = Vec::new();
    prompt.try_extend_from_slice(b"Enter ")?;
    prompt.try_extend_from_slice(kind)?;
    prompt.try_extend_from_slice(b" password for user '")?;
    prompt.try_extend_from_slice(user)?;
    prompt.try_extend_from_slice(b"'")?;
    if let Some(number) = number {
        prompt.try_extend_from_slice(try_format(format_args!(" on URL #{number}"))?.as_bytes())?;
    }
    prompt.try_extend_from_slice(b":")?;
    prompt.truncate(MAX_PROMPT);
    let mut typed = curl_os::terminal::Unechoed::open();
    // Unbuffered, and a failure has nowhere to be reported, as C's
    // `fputs` to `stderr`.
    let mut stderr = crate::stderr::Stderr;
    drop(stderr.write_all(&prompt));
    let mut buf = [0; PASSWORD_ROOM];
    let n = typed.read(&mut buf);
    // A zero byte ends the password as it ends C's string.
    let password = buf[..n].split(|&b| b == 0).next().unwrap_or_default();
    // What was typed was not echoed, so the line is ended here; C ends it
    // whether or not echo could be turned off.
    drop(stderr.write_all(b"\n"));
    // Echo is turned back on here on Unix; Windows has nothing to undo.
    #[cfg_attr(windows, allow(clippy::drop_non_drop))]
    drop(typed);
    let len = given.len() + 1 + password.len();
    if len >= MAX_LOGIN {
        return Err(OutOfMemory);
    }
    let mut whole = Vec::new();
    whole.try_reserve_exact(len)?;
    whole.try_extend_from_slice(given)?;
    whole.try_push(b':')?;
    whole.try_extend_from_slice(password)?;
    *login = Some(Cow::Owned(whole));
    Ok(())
}

fn run_all(line: &CommandLine<'_>, run: &Shared<'_, '_>) -> Ending {
    let mut transfers = Transfers::new(&line.operations, run.msgs);
    // The result of the last transfer that ran.
    let mut last = Ok(());
    // Whether any transfer was made (`serial_transfers`'s `added`).
    let mut made = false;
    loop {
        match transfers.advance() {
            Ok(true) => {}
            Ok(false) if made => return last,
            Ok(false) => {
                run.msgs.error(&[b"no transfer performed"]);
                return Err(ErrorKind::ReadError);
            }
            Err(e) => return Err(e),
        }
        rate_wait(run.global.ms_per_transfer, run.started.get(), run.msgs);
        let step = transfer(run, transfers.item());
        made |= !matches!(step, Step::Abandoned);
        match step {
            Step::Abandoned => transfers.abandon(),
            Step::Ran(result) => {
                last = result;
                if ends_run(result, run.global.fail_early) {
                    return result;
                }
            }
            Step::Failed(e) => return Err(e),
            Step::Unopened(e) => return last.and(Err(e)),
        }
    }
}

/// Which text is in use: one the command line gives, or the one a
/// pattern made last.
#[derive(Clone, Copy)]
enum Pick<'l> {
    Given(&'l [u8]),
    Held,
}

/// The transfers the command line asks for, made one at a time as C's
/// `create_transfer` makes them (its `struct State`): each operation's
/// nodes in turn, and for each node one transfer for each file its upload
/// pattern names, times each URL its URL pattern makes, the URL's changing
/// first (`create_single`). Each has the node's number.
struct Transfers<'a, 'l> {
    ops: &'a [Operation<'l>],
    msgs: Messages,
    /// What a name reads for a URL without patterns.
    literal: Glob,
    /// The operation walked, and its node, none before its first.
    op: usize,
    node: Option<usize>,
    /// How many nodes the operations before have: a node's number is its
    /// place on the command line, whether those before it were walked or
    /// passed over (`outnum`).
    before: u64,
    /// The transfer ready is its operation's first.
    first: bool,
    /// A transfer is ready.
    ready: bool,
    /// An operation had more output options than URLs: C's walk stays on
    /// its last node, which has no URL, so each operation after it warns
    /// and makes nothing (`create_single`'s `state->urlnode`).
    stranded: bool,
    walk: Option<Walk<'l>>,
}

/// Where the walk of one node is.
struct Walk<'l> {
    given: Given<'l>,
    file: Option<&'l [u8]>,
    /// The upload pattern (`setup_input_file`).
    uploads: Option<Glob>,
    upload_once: bool,
    upload_held: Vec<u8>,
    upload: Option<Pick<'l>>,
    /// The URL pattern for the upload in use, once made for it
    /// (`setup_url_pattern`).
    urls: Option<Option<Glob>>,
    url_once: bool,
    url_held: Vec<u8>,
    url: Pick<'l>,
}

/// One transfer to make.
struct Item<'a, 'g, 'l> {
    op: &'a Operation<'l>,
    node: &'a Node<'l>,
    given: Given<'g>,
    upload: Option<&'g [u8]>,
    names: Option<Names<'g>>,
    /// The operation's first.
    first: bool,
}

impl<'a, 'l> Transfers<'a, 'l> {
    fn new(ops: &'a [Operation<'l>], msgs: Messages) -> Self {
        Transfers {
            ops,
            msgs,
            literal: Glob::literal(),
            op: 0,
            node: None,
            before: 0,
            first: true,
            ready: false,
            stranded: false,
            walk: None,
        }
    }

    /// Whether an operation is left whose transfers are not all made
    /// (C's `global->current`).
    fn more(&self) -> bool {
        self.op < self.ops.len()
    }

    /// Go to the operation after the one walked, whatever is left of it.
    fn next_operation(&mut self) {
        self.before += self.ops[self.op].nodes.len() as u64;
        self.op += 1;
        self.node = None;
        self.walk = None;
        self.ready = false;
    }

    /// Make the next transfer ready: `false` once there is none, or why
    /// it cannot be made.
    fn advance(&mut self) -> Result<bool, ErrorKind> {
        let msgs = self.msgs;
        if std::mem::take(&mut self.ready) {
            self.first = false;
        }
        loop {
            let Some(op) = self.ops.get(self.op) else {
                return Ok(false);
            };
            if let Some(walk) = &mut self.walk {
                if let Some(urls) = &mut walk.urls {
                    match next_text(urls, &mut walk.url_once, &mut walk.url_held)? {
                        Some(true) => walk.url = Pick::Held,
                        Some(false) => walk.url = Pick::Given(walk.given.text),
                        None => {
                            walk.urls = None;
                            continue;
                        }
                    }
                    self.ready = true;
                    return Ok(true);
                }
                match next_text(
                    &mut walk.uploads,
                    &mut walk.upload_once,
                    &mut walk.upload_held,
                )? {
                    Some(true) => walk.upload = Some(Pick::Held),
                    Some(false) => walk.upload = walk.file.map(Pick::Given),
                    None => {
                        self.walk = None;
                        continue;
                    }
                }
                // Made again for each upload; a URL read from a file is
                // not globbed (`noglob`).
                let node = &op.nodes[self.node.expect("walking a node")];
                walk.urls = Some(expand(op, walk.given.text, node.literal, msgs)?);
                walk.url_once = true;
                continue;
            }
            if self.node.is_none() {
                if op.nodes.first().and_then(|n| n.url).is_none() {
                    msgs.help(&[b"(2) no URL specified"]);
                    return Err(ErrorKind::FailedInit);
                }
                if self.stranded {
                    msgs.warn(&[b"Got more output options than URLs"]);
                    self.next_operation();
                    continue;
                }
                self.first = true;
            }
            let at = self.node.map_or(0, |n| n + 1);
            let next = op.nodes.get(at).map(|node| (node, node.url));
            let Some((node, Some(url))) = next else {
                if next.is_some() {
                    msgs.warn(&[b"Got more output options than URLs"]);
                    self.stranded = true;
                }
                self.next_operation();
                continue;
            };
            self.node = Some(at);
            let given = Given {
                text: url,
                num: self.before + at as u64,
            };
            let file = match node.upload {
                Upload::File(file) => Some(file),
                Upload::Unset | Upload::Nothing => None,
            };
            let uploads = match file {
                Some(file) => expand(op, file, false, msgs)?,
                None => None,
            };
            self.walk = Some(Walk {
                given,
                file,
                uploads,
                upload_once: true,
                upload_held: Vec::new(),
                upload: None,
                urls: None,
                url_once: true,
                url_held: Vec::new(),
                url: Pick::Given(url),
            });
        }
    }

    /// Pass over what is left of the operation walked, a transfer of
    /// which could not be made (C's `create_transfer`).
    fn abandon(&mut self) {
        self.next_operation();
    }

    /// The transfer `advance` made ready.
    fn item(&self) -> Item<'a, '_, 'l> {
        let op: &'a Operation<'l> = &self.ops[self.op];
        let node = &op.nodes[self.node.expect("an item is ready")];
        let walk = self.walk.as_ref().expect("an item is ready");
        let text = match walk.url {
            Pick::Given(text) => text,
            Pick::Held => &walk.url_held[..],
        };
        let upload = walk.upload.map(|pick| match pick {
            Pick::Given(file) => file,
            Pick::Held => &walk.upload_held[..],
        });
        let urls = walk.urls.as_ref().expect("an item is ready");
        // Names read the patterns while one is in use (`glob_inuse`).
        let names = (!op.globoff && (!node.literal || walk.file.is_some())).then(|| Names {
            url: urls.as_ref().unwrap_or(&self.literal),
            upload: walk.uploads.as_ref(),
        });
        Item {
            op,
            node,
            given: Given {
                text,
                num: walk.given.num,
            },
            upload,
            names,
            first: self.first,
        }
    }
}

/// `text`'s pattern, unless globbing is off, the text is `literal` or
/// it has none; a bad one said.
fn expand(
    op: &Operation<'_>,
    text: &[u8],
    literal: bool,
    msgs: Messages,
) -> Result<Option<Glob>, ErrorKind> {
    if op.globoff || literal || !glob::has_patterns(text) {
        return Ok(None);
    }
    match Glob::parse(text) {
        Ok((parsed, _)) => Ok(Some(parsed)),
        Err(e) => {
            e.show(text, &msgs);
            Err(e.kind)
        }
    }
}

/// The next text of `glob` into `held` (`Some(true)`), or without a
/// pattern the text given, once (`Some(false)`); `None` when done.
fn next_text(
    glob: &mut Option<Glob>,
    once: &mut bool,
    held: &mut Vec<u8>,
) -> Result<Option<bool>, ErrorKind> {
    match glob {
        Some(glob) => match glob.next_url() {
            Ok(Some(next)) => {
                *held = next;
                Ok(Some(true))
            }
            Ok(None) => Ok(None),
            Err(OutOfMemory) => Err(ErrorKind::OutOfMemory),
        },
        None => Ok(std::mem::take(once).then_some(false)),
    }
}

/// Whether a transfer that ended with `result` ends the run: a fatal
/// error, or any with `--fail-early` (`serial_transfers`).
fn ends_run(result: Result<(), ErrorKind>, fail_early: bool) -> bool {
    result.is_err_and(fatal) || (result.is_err() && fail_early)
}

/// Wait for what is left of `every` milliseconds, `--rate`'s, since the
/// last transfer `started`, if one did, saying so (`serial_transfers`).
fn rate_wait(every: u64, started: Option<Instant>, msgs: Messages) {
    let Some(started) = started else {
        return;
    };
    let took = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if let Some(wait) = rate_left(every, took) {
        if let Ok(note) = try_format(format_args!(
            "Transfer took {took} ms, waits {wait}ms as set by --rate"
        )) {
            msgs.note(&[note.as_bytes()]);
        }
        std::thread::sleep(Duration::from_millis(wait));
    }
}

/// How many milliseconds are left to wait of `every` between transfer
/// starts, `took` having passed since the last; none for no `--rate`.
fn rate_left(every: u64, took: u64) -> Option<u64> {
    (every != 0 && took < every).then(|| every - took)
}

/// Make each directory `path`, a file's name, is in that is not there
/// yet, with permissions `rwxr-x---` (`create_dir_hierarchy`). One that
/// exists, or that may not be looked at, is gone through.
fn create_dirs(path: &[u8], msgs: &Messages) -> Result<(), ErrorKind> {
    for dir in dirs_of(path) {
        let Err(e) = fs::with_c_name(dir, |c| fs::make_dir(c, 0o750)) else {
            continue;
        };
        let errno = curl_os::error::c_errno(&e);
        if errno == Some(libc::EACCES) || errno == Some(libc::EEXIST) {
            continue;
        }
        msgs.error(&dir_error(errno, dir));
        return Err(ErrorKind::WriteError);
    }
    Ok(())
}

/// The directories `path`, a file's name, is in, outermost first, each
/// as much of `path` as names it, as `create_dir_hierarchy` makes them.
/// On Windows a backslash separates too, and a drive (`X:` before a
/// separator) is not one.
fn dirs_of(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let separator = |b: &u8| *b == b'/' || windows_separator(*b);
    let mut at = 0;
    std::iter::from_fn(move || {
        loop {
            let seps = path[at..].iter().take_while(|b| separator(b)).count();
            let name = path[at + seps..]
                .iter()
                .take_while(|b| !separator(b))
                .count();
            // The last part is the file.
            if at + seps + name == path.len() {
                return None;
            }
            let drive = is_drive(path, at, name);
            at += seps + name;
            if !drive {
                return Some(&path[..at]);
            }
        }
    })
}

/// Whether `b` separates directories on Windows only: a backslash there.
/// Its mutants change nothing on Unix, where cargo-mutants runs;
/// on Windows `creates_the_output_directories_on_windows` checks it.
#[mutants::skip]
fn windows_separator(b: u8) -> bool {
    cfg!(windows) && b == b'\\'
}

/// Whether the part of `path` at `at`, `name` bytes after its
/// separators, is a Windows drive (`X:`, the path's first part), which
/// `create_dir_hierarchy` does not make; on Unix none is. Its mutants
/// change nothing on Unix, where cargo-mutants runs, nor on
/// Windows, which refuses to make a drive as it refuses to make one
/// that exists.
#[mutants::skip]
fn is_drive(path: &[u8], at: usize, name: usize) -> bool {
    cfg!(windows) && at == 0 && name == 2 && path.get(1) == Some(&b':')
}

/// What is said of `dir` that could not be made, for C's `errno`
/// (`show_dir_errno`).
fn dir_error(errno: Option<i32>, dir: &[u8]) -> [&[u8]; 3] {
    match errno {
        Some(libc::ENAMETOOLONG) => [b"The directory name ", dir, b" is too long"],
        Some(libc::EROFS) => [dir, b" resides on a read-only file system", b""],
        Some(libc::ENOSPC) => [
            b"No space left on the file system that would contain the directory ",
            dir,
            b"",
        ],
        #[cfg(unix)]
        Some(libc::EDQUOT) => [
            b"Cannot create directory ",
            dir,
            b" because you exceeded your quota",
        ],
        _ => [b"Error creating directory ", dir, b""],
    }
}

/// `dir/name`.
fn joined(dir: &[u8], name: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut path = Vec::new();
    path.try_reserve_exact(dir.len() + 1 + name.len())?;
    path.try_extend_from_slice(dir)?;
    path.try_push(b'/')?;
    path.try_extend_from_slice(name)?;
    Ok(path)
}

/// The `If-None-Match:` header for the ETag in file `name`, its bytes
/// without line ends and zero bytes, or `""` for a file that does not
/// open, cannot be read or is empty (`etag_compare`). One that does not
/// open is said. A file of line ends alone gives the header no value,
/// which is not sent: C's `file2string` has a string for it, empty.
fn etag_header(name: &[u8], msgs: &Messages) -> Result<Vec<u8>, OutOfMemory> {
    let read = match fs::with_c_name(name, fs::open_read) {
        Ok(mut file) => {
            crate::slurp::read_from(&mut file, crate::slurp::As::Binary, Mode::TEXT).ok()
        }
        Err(e) => {
            let why = crate::os_message(&e);
            msgs.warn(&[b"Failed to open ", name, b": ", why.as_bytes()]);
            None
        }
    };
    let mut header = Vec::new();
    header.try_extend_from_slice(b"If-None-Match: ")?;
    match read.filter(|bytes| !bytes.is_empty()) {
        Some(bytes) => bytes
            .split(|&b| matches!(b, b'\r' | b'\n' | 0))
            .try_for_each(|part| header.try_extend_from_slice(part))?,
        None => header.try_extend_from_slice(b"\"\"")?,
    }
    Ok(header)
}

/// Errors after which nothing more is tried (`is_fatal_error`).
fn fatal(e: ErrorKind) -> bool {
    matches!(
        e,
        ErrorKind::FailedInit
            | ErrorKind::OutOfMemory
            | ErrorKind::UnknownOption
            | ErrorKind::BadFunctionArgument
    )
}

/// A URL as the command line gives it, and its number there.
#[derive(Clone, Copy)]
struct Given<'a> {
    text: &'a [u8],
    num: u64,
}

/// The patterns an output name reads: the URL's, or a literal one for a
/// URL without, and the upload file's.
#[derive(Clone, Copy)]
struct Names<'a> {
    url: &'a Glob,
    upload: Option<&'a Glob>,
}

/// What every transfer of the run shares.
struct Shared<'a, 'l> {
    /// The program `--libcurl` writes, if asked for.
    libcurl: Option<&'a RefCell<Source>>,
    global: &'a Global<'l>,
    stdout: &'a Stdout,
    tracer: Option<&'a Tracer>,
    msgs: Messages,
    share: &'a Share,
    linked: &'a Linked,
    claims: Claims,
    /// The files the run's transfers write under a name a server gave.
    server_named: output::ServerNamed,
    /// When the last transfer, or its last attempt, started, for
    /// `--rate`.
    started: Cell<Option<Instant>>,
    /// Standard input's relay for `-T .`, set up once for the run.
    stdin_relay: nonblocking::Relay,
    /// Standard input as every transfer without an upload reads it, one
    /// descriptor for the run as C's transfers all read descriptor 0
    /// (`per->infd`); none if it is closed.
    stdin: OnceCell<Option<StdinFile>>,
    /// Where the library's text goes, made for the first transfer and
    /// given to every one after, as C's tool gives each the one
    /// `tool_stderr`.
    library_text: OnceCell<Handler<dyn TextSink>>,
}

/// Where the library's text goes, the run's one sink: made for the first
/// transfer, a copy of it for each after.
fn library_text(run: &Shared) -> Result<Handler<dyn TextSink>, OutOfMemory> {
    if let Some(text) = run.library_text.get() {
        return Ok(text.clone());
    }
    let text = Handler::text(crate::stderr::LibraryText)?;
    if run.library_text.set(text.clone()).is_err() {
        unreachable!("none was set just now");
    }
    Ok(text)
}

/// Standard input, read through one descriptor the transfers share.
type StdinFile = TryArc<curl_alloc::Lock<std::fs::File>>;

/// What the library claims to have of what the options need, which C's
/// tool learns from `curl_version_info`: an option the library lacks is
/// set all the same, refused, and its refusal passed over, so it does
/// nothing and `--libcurl` leaves it out.
#[derive(Clone, Copy, Debug)]
struct Claims {
    /// `SPNEGO`: Negotiate's bit is kept in a mask of methods.
    spnego: bool,
    /// `Kerberos`, by GSS-API or SSPI: `CURLOPT_GSSAPI_DELEGATION` and
    /// `CURLOPT_SOCKS5_GSSAPI_NEC` are known.
    gssapi: bool,
}

impl Claims {
    fn of_build() -> Claims {
        let v = curl_core::version::version();
        Claims {
            spnego: v.claims("SPNEGO"),
            gssapi: v.claims("Kerberos"),
        }
    }

    /// The methods the library keeps of `methods`, as `httpauth` strips
    /// Negotiate's bit from a build without SPNEGO.
    fn auth(self, methods: options::AuthMethods) -> options::AuthMethods {
        if self.spnego {
            methods
        } else {
            methods & !options::AuthMethods::NEGOTIATE
        }
    }
}

/// Set up, run and finish one URL's transfer (`create_single`,
/// `pre_transfer`, the perform and `post_per_transfer`).
fn transfer(run: &Shared<'_, '_>, item: Item<'_, '_, '_>) -> Step {
    match create(run, item) {
        Made::Ready(per, easy) => per.run_serial(run, easy),
        Made::Unfinished(per, easy, ended) => {
            Step::Failed(per.end(run, &easy, ended).expect_err("a failure stays one"))
        }
        Made::Failed(e) => Step::Failed(e),
        Made::Abandoned => Step::Abandoned,
    }
}

/// A transfer made from the command line, set up and not yet ended (C's
/// `per_transfer`).
struct PerTransfer<'a, 'l> {
    op: &'a Operation<'l>,
    /// Its URL as set, and its number on the command line.
    url: Vec<u8>,
    num: u64,
    out: output::Output,
    bar: Option<Bar>,
    /// The file it uploads, opened for each attempt.
    upload: Option<Vec<u8>>,
    /// Standard input, for `-T .`.
    stdin: Option<nonblocking::Stdin>,
    method: tool::Method,
    /// Its output file exists (`--skip-existing`): it does not run.
    skip: bool,
    /// Its output goes to a terminal: no meter is drawn for it.
    terminal: bool,
    retrying: Retrying,
    /// What the attempt's reads of its upload found.
    reads: TryArc<nonblocking::Reads>,
}

/// What came of making a transfer.
enum Made<'a, 'l> {
    Ready(PerTransfer<'a, 'l>, Handle),
    /// It failed once its handle existed, and ends so.
    Unfinished(PerTransfer<'a, 'l>, Handle, Ended),
    /// It failed before: there is nothing to end (C's failed
    /// `create_transfer`).
    Failed(ErrorKind),
    /// Its `--etag-save` file could not be opened, and that was said.
    Abandoned,
}

/// Why an attempt could not start (`pre_transfer`).
enum Pre {
    Failed(ErrorKind),
    /// The file to upload could not be opened.
    Unopened,
}

/// A transfer that failed as it was made, to end as `ended` says, with
/// `given` for its URL.
fn unfinished<'a, 'l>(
    op: &'a Operation<'l>,
    out: &output::Output,
    method: tool::Method,
    easy: Handle,
    given: Given<'_>,
    ended: Ended,
) -> Made<'a, 'l> {
    let made =
        copy(given.text).and_then(|url| Ok((url, TryArc::try_new(nonblocking::Reads::default())?)));
    match made {
        Ok((url, reads)) => Made::Unfinished(
            PerTransfer {
                op,
                url,
                num: given.num,
                out: out.clone(),
                bar: None,
                upload: None,
                stdin: None,
                method,
                skip: false,
                terminal: false,
                retrying: Retrying::new(op, None),
                reads,
            },
            easy,
            ended,
        ),
        Err(OutOfMemory) => Made::Failed(ErrorKind::OutOfMemory),
    }
}

impl PerTransfer<'_, '_> {
    /// An attempt whose read of its upload found `--max-time` spent fails
    /// as out of time, told by the kind's own text, whatever the transfer
    /// said (`post_per_transfer`'s `readtimedout`); any other is as it
    /// ended, told as `told`.
    fn read_timeout<'w>(
        &self,
        result: Result<(), ErrorKind>,
        told: Told<'w>,
    ) -> (Result<(), ErrorKind>, Told<'w>) {
        if self.reads.timed_out.swap(false, Ordering::Relaxed) {
            (Err(ErrorKind::OperationTimedout), Told::Kind)
        } else {
            (result, told)
        }
    }

    /// What is done once it is over, whatever its result
    /// (`post_per_transfer`); the result as it ends up.
    fn end(&self, run: &Shared<'_, '_>, easy: &Easy, ended: Ended) -> Result<(), ErrorKind> {
        let given = Given {
            text: &self.url,
            num: self.num,
        };
        let bar = self.bar.as_ref();
        let ended = End {
            how: ended,
            retries: self.retrying.retries,
        };
        finish(self.op, run, given, easy, &self.out, bar, ended)
    }

    /// Open what it uploads, for an attempt (`pre_transfer`). The first
    /// attempt starts the `--retry-max-time` clock: not the transfer's
    /// making, which in parallel may be long before a slot is free.
    fn pre_transfer(&mut self, run: &Shared<'_, '_>, easy: &mut Easy) -> Result<(), Pre> {
        if self.retrying.retries == 0 {
            self.retrying.start = Instant::now();
            self.retrying.stdin_from = match self.upload.as_deref() {
                // A thread reads it on Windows, ahead of the upload.
                Some(b".") if cfg!(windows) => None,
                Some(b"-" | b".") => stdin_position(),
                _ => None,
            };
        } else if let Some(from) = self.retrying.stdin_from {
            // Now, not before the wait: another transfer of the run may
            // have read of it since.
            curl_os::fs::stdin()
                .and_then(|mut f| f.seek(SeekFrom::Start(from)))
                .map_err(|_| Pre::Failed(ErrorKind::SendFailRewind))?;
        }
        // Every read of the upload waits no longer than `--max-time` from
        // the attempt's start, and none is made past it (`tool_read_cb`).
        let timeout = Some(self.op.timeout_ms)
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis);
        let limit = nonblocking::ReadLimit::starting_now(timeout, &self.reads);
        let Some(file) = self.upload.as_deref() else {
            // Without one, the read callback reads standard input, as
            // TELNET sends it (`per->infd`).
            return match standard_input(run, limit).map_err(Pre::Failed)? {
                Some(input) => input_setopts(easy, run, input).map_err(Pre::Failed),
                None => Ok(()),
            };
        };
        if let Some(stdin) = &self.stdin {
            let oom = |_| Pre::Failed(ErrorKind::OutOfMemory);
            let rewind = UploadFile {
                file: stdin.file(),
                limit: None,
                size: None,
                reads: None,
                msgs: run.msgs,
            };
            let source = UploadSource::Read {
                handler: stdin.reader(limit, self.reads.clone()).map_err(oom)?,
                rewind: Some(Handler::rewind(rewind).map_err(oom)?),
                size: None,
            };
            return upload_setopts(easy, run, source).map_err(Pre::Failed);
        }
        match open_upload(file, limit, Some(&self.reads), run.msgs) {
            Ok(source) => upload_setopts(easy, run, source).map_err(Pre::Failed),
            Err(Unopened::OutOfMemory) => Err(Pre::Failed(ErrorKind::OutOfMemory)),
            Err(Unopened::Io) => {
                run.msgs.help(&[b"cannot open '", file, b"'"]);
                Err(Pre::Unopened)
            }
        }
    }

    /// Run it to its end, attempt after attempt (the perform and
    /// `post_per_transfer` of `serial_transfers`).
    fn run_serial(mut self, run: &Shared<'_, '_>, mut easy: Handle) -> Step {
        let msgs = run.msgs;
        let ended = if self.skip {
            run.started.set(Some(Instant::now()));
            Ended::Skipped(Ok(()))
        } else {
            loop {
                run.started.set(Some(Instant::now()));
                // Opened for each attempt, from its start.
                match self.pre_transfer(run, &mut easy) {
                    Ok(()) => {}
                    Err(Pre::Failed(e)) => return self.fail(run, &easy, e),
                    Err(Pre::Unopened) => {
                        let ended = Ended::Ran(Err(ErrorKind::ReadError));
                        let result = self.end(run, &easy, ended);
                        return Step::Unopened(result.expect_err("a failure stays one"));
                    }
                }
                if let Some(source) = run.libcurl
                    && source.borrow_mut().perform().is_err()
                {
                    return self.fail(run, &easy, ErrorKind::OutOfMemory);
                }
                // The debug build forbids reuse when asked.
                #[cfg(feature = "debug-hooks")]
                if curl_os::env::is_set(b"CURL_FORBID_REUSE") {
                    Setopt::new(&mut easy, None)
                        .unwritten("C's debug build sets it with `curl_easy_setopt`", |o| {
                            o.limits.reuse.forbid = true;
                            Ok(())
                        })
                        .expect("setting a flag cannot fail");
                }
                // The debug build runs a copy, which needs the share set
                // again, and lets the original go as `curl_easy_cleanup`
                // does.
                #[cfg(feature = "debug-hooks")]
                if run.global.test_duphandle {
                    let Ok(dup) = easy.try_clone() else {
                        return self.fail(run, &easy, ErrorKind::OutOfMemory);
                    };
                    let_go(&mut std::mem::replace(&mut *easy, dup));
                    easy.set_share(Some(run.share.clone()))
                        .expect("a handle made now holds no connection");
                }
                #[cfg(feature = "debug-hooks")]
                let result = if run.global.test_event {
                    easy.perform_ev()
                } else {
                    easy.perform()
                };
                #[cfg(not(feature = "debug-hooks"))]
                let result = easy.perform();
                let result = result.map_err(|e| e.kind());
                let (result, told) = self.read_timeout(result, Told::Not);
                let result = settle(self.op, run, &self.url, &easy, &self.out, result, told);
                let attempt = Attempt {
                    result,
                    upload: Sent::of(&self.upload, &self.reads),
                    method: self.method,
                };
                match self
                    .retrying
                    .check(self.op, msgs, &mut easy, &self.out, attempt)
                {
                    Again::After(wait) => std::thread::sleep(wait),
                    Again::No(result) => break Ended::Settled(result),
                }
            }
        };
        Step::Ran(self.end(run, &easy, ended))
    }

    /// It failed to start for a reason of the tool's.
    fn fail(mut self, run: &Shared<'_, '_>, easy: &Easy, e: ErrorKind) -> Step {
        self.bar = None;
        let result = self.end(run, easy, Ended::Ran(Err(e)));
        Step::Failed(result.expect_err("a failure stays one"))
    }
}

/// Set up one URL's transfer (`create_single`).
fn create<'a, 'l>(run: &Shared<'_, '_>, item: Item<'a, '_, 'l>) -> Made<'a, 'l> {
    let Item {
        op,
        node,
        given,
        upload,
        names,
        first,
    } = item;
    let msgs = run.msgs;
    let url = given.text;
    // The ETag to compare and where to save the new one
    // (`setup_etag_files`), before anything else.
    let etag = match op.etag_compare.map(|name| etag_header(name, &msgs)) {
        Some(Ok(header)) => Some(header),
        Some(Err(OutOfMemory)) => {
            msgs.error(&[b"Failed to allocate memory for custom etag header"]);
            return Made::Failed(ErrorKind::OutOfMemory);
        }
        None => None,
    };
    let etag_save = match op.etag_save {
        Some(name) => {
            if op.create_dirs
                && let Err(e) = create_dirs(name, &msgs)
            {
                return Made::Failed(e);
            }
            let Some(save) = output::EtagSave::open(name, run.stdout, &run.server_named, &msgs)
            else {
                return Made::Abandoned;
            };
            Some(save)
        }
        None => None,
    };
    // The data of `--data` makes a POST, an upload a PUT, and no other
    // method may be chosen with either (`single_transfer`,
    // `create_single`).
    // With `--get` the data goes in the URL's query instead, asked for
    // with a GET, or a HEAD after `--head`.
    let mut method = op.method;
    let (post, fields) = match op.post.as_deref() {
        Some(fields) if op.get => (None, Some(fields)),
        post => (post, None),
    };
    let wanted = match (post, fields) {
        (Some(_), _) => Some(tool::Method::Post),
        (None, Some(_)) if op.no_body => Some(tool::Method::Head),
        (None, Some(_)) => Some(tool::Method::Get),
        (None, None) => None,
    };
    if wanted.is_some_and(|wanted| method.choose(wanted, &msgs).is_err()) {
        return Made::Failed(ErrorKind::FailedInit);
    }
    // What `--url-query` gives follows it.
    let query = [fields, op.url_query.as_deref()];
    if upload.is_some() && method.choose(tool::Method::Put, &msgs).is_err() {
        return Made::Failed(ErrorKind::FailedInit);
    }
    // Where the output goes (`setup_outfile`): a file the URL names, for
    // `--remote-name`, is never standard output.
    let output = match node.output {
        Output::Unset if node.remote => Output::Remote,
        output => output,
    };
    let output_is_remote = output == Output::Remote;
    let to_stdout = matches!(output, Output::Unset | Output::Stdout | Output::File(b"-"));
    // A name given reads the URL's patterns (`glob_match_url`). A name
    // that cannot be had fails the transfer once it exists, below; until
    // then it has no output.
    let mut unnamed = None;
    let globbed;
    let output = match (output, names) {
        (Output::File(name), Some(names)) if !to_stdout => match given_name(name, names, &msgs) {
            Ok(name) => {
                globbed = name;
                Output::File(&globbed)
            }
            Err(ended) => {
                unnamed = Some(ended);
                Output::Null
            }
        },
        (output, _) => output,
    };
    let remote_name;
    let output = match output {
        Output::Remote => match remote_file_name(url, &msgs) {
            Ok(name) => {
                remote_name = name;
                Output::File(&remote_name)
            }
            Err(e) => {
                unnamed = Some(Ended::Ran(Err(e)));
                Output::Null
            }
        },
        output => output,
    };
    // A file goes in the output directory.
    let in_dir;
    let output = match (output, op.output_dir) {
        (Output::File(name), Some(dir)) if !to_stdout => {
            in_dir = match joined(dir, name) {
                Ok(path) => path,
                Err(OutOfMemory) => return Made::Failed(ErrorKind::OutOfMemory),
            };
            Output::File(&in_dir)
        }
        (output, _) => output,
    };
    let made = match output {
        Output::Null => output::Output::null(&run.server_named, msgs),
        _ if to_stdout => output::Output::stdout(run.stdout, &run.server_named, msgs),
        Output::File(name) => output::Output::file(name, &run.server_named, msgs),
        Output::Unset | Output::Stdout | Output::Remote => unreachable!("standard output"),
    };
    let Ok(out) = made else {
        return Made::Failed(ErrorKind::OutOfMemory);
    };
    // A body to standard output, or none, makes standard output binary
    // unless `--use-ascii` asks for text, from now on for the rest of the
    // run (`CURL_BINMODE`).
    if unnamed.is_none() {
        binary_stdout(op, to_stdout, output);
    }
    let Ok(mut easy) = Handle::new() else {
        return Made::Failed(ErrorKind::OutOfMemory);
    };
    easy.set_share(Some(run.share.clone()))
        .expect("a handle made now holds no connection");
    easy.set_libraries(run.linked.for_handle(run.claims));
    easy.set_components(run.global.components.clone());
    // From here the transfer exists: a failure to set it up is its
    // result, and is finished as one (`run_all_transfers`'s cleanup).
    let orig = given;
    let failed = |easy, e| unfinished(op, &out, method, easy, orig, Ended::Ran(Err(e)));
    // `setup_headerfile`.
    if let Some(name) = op.dump_header {
        if op.create_dirs
            && name != b"-"
            && name != b"%"
            && let Err(e) = create_dirs(name, &msgs)
        {
            return failed(easy, e);
        }
        match out.dump_to(name, first, run.stdout, &run.server_named) {
            Ok(()) => {}
            Err(output::DumpFailed::OutOfMemory) => return failed(easy, ErrorKind::OutOfMemory),
            Err(output::DumpFailed::Open) => return failed(easy, ErrorKind::WriteError),
        }
    }
    if let Some(ended) = unnamed {
        return unfinished(op, &out, method, easy, orig, ended);
    }
    // Where the transfer starts (`setup_outfile`, `setup_transfer_upload`).
    let mut resume_from = match op.resume {
        Some(Resume::At(n)) => Some(n),
        Some(Resume::FromOutput) | None => None,
    };
    let mut skip = false;
    if let Output::File(name) = output
        && !to_stdout
    {
        if op.create_dirs
            && let Err(e) = create_dirs(name, &msgs)
        {
            return failed(easy, e);
        }
        // Looked up for each option that asks, as C's `setup_outfile`
        // does: not at all for neither.
        let stat = || fs::with_c_name(name, fs::stat);
        if op.skip_existing && stat().is_ok() {
            msgs.note(&[b"skips transfer, \"", name, b"\" exists locally"]);
            skip = true;
        }
        if op.resume == Some(Resume::FromOutput) {
            resume_from = stat().ok().map(|m| m.len());
        }
        if let Some(from) = resume_from.filter(|n| *n > 0)
            && !out.stream().open_to_append(from)
        {
            let e = ErrorKind::WriteError;
            let ended = match skip {
                true => Ended::Skipped(Err(e)),
                false => Ended::Ran(Err(e)),
            };
            return unfinished(op, &out, method, easy, orig, ended);
        }
    }
    // One to be skipped is set up all the same, and only its result tells
    // if that fails (`post_per_transfer` on `per->skip`).
    let unmade = |easy, e, ended: fn(ErrorKind) -> Ended| {
        let ended = match skip {
            true => Ended::Skipped(Err(e)),
            false => ended(e),
        };
        unfinished(op, &out, method, easy, orig, ended)
    };
    let failed = |easy, e| unmade(easy, e, |e| Ended::Ran(Err(e)));
    // A failure the tool has said already (C's `synthetic_error`).
    let said = |easy, e| unmade(easy, e, Ended::Said);
    // An upload of standard input is warned of with more than one way to
    // authenticate, which may need it sent again (`check_stdin_upload`).
    if upload.is_some_and(|file| file == b"-" || file == b".")
        && (op.proxy_anyauth || op.auth_mask().count_ones() > 1)
    {
        msgs.warn(&[
            b"Using --anyauth or --proxy-anyauth with upload from stdin involves a big risk \
              of it not working. Use a temporary file or a fixed auth type instead",
        ]);
    }
    // Standard input is uploaded as it is (`CURL_BINMODE`).
    if upload.is_some_and(|file| file == b"-" || file == b".") {
        fs::set_binary(fs::Std::In);
    }
    // `-T .` reads it without waiting.
    let stdin = match upload.filter(|&file| file == b".") {
        Some(_) => match nonblocking::Stdin::open(&msgs, &run.stdin_relay) {
            Ok(stdin) => Some(stdin),
            Err(nonblocking::Unopened::OutOfMemory) => {
                return failed(easy, ErrorKind::OutOfMemory);
            }
            Err(nonblocking::Unopened::Io) => {
                msgs.help(&[b"cannot open '.'"]);
                return said(easy, ErrorKind::ReadError);
            }
        },
        None => None,
    };
    // An upload to a path without a name gives it the file's; standard
    // input names none (`setup_transfer_upload`, `stdin_upload`).
    let named;
    let given = match upload.filter(|&file| file != b"-" && file != b".") {
        Some(file) => match with_file_name(url, file) {
            Ok(Some(url)) => {
                named = url;
                Given {
                    text: &named,
                    ..given
                }
            }
            Ok(None) => given,
            Err(e) => return failed(easy, e),
        },
        None => given,
    };
    let url = given.text;
    let resume = if upload.is_some() && op.resume == Some(Resume::FromOutput) {
        Some(options::Resume::AtEnd)
    } else {
        resume_from.and_then(resume_at)
    };
    // Output to a terminal: no progress meter, and no binary output.
    let terminal = to_stdout && output_expected(url, upload.is_some()) && stdout_is_terminal();
    // The query `--get` and `--url-query` make is added once the output
    // and the upload are named (`append2query`).
    let queried;
    let queried_with = query.iter().any(Option::is_some);
    let given = match queried_with.then(|| with_query(url, &query)) {
        Some(Ok(url)) => {
            queried = url;
            Given {
                text: &queried,
                ..given
            }
        }
        Some(Err(QueryFailed::Parse(e))) => {
            if let Ok(line) = try_format(format_args!(
                "({}) Could not parse the URL, failed to set query",
                exit_code(e)
            )) {
                msgs.error(&[line.as_bytes()]);
            }
            return said(easy, e);
        }
        Some(Err(QueryFailed::Set(e))) => return failed(easy, e),
        None => given,
    };
    let url = given.text;
    // Only a URL taken for HTTP's is given HTTP's options; one for IPFS
    // goes to its gateway, or nowhere, said once (`synthetic_error`).
    let (proto, parsed) = match url_proto(url, op.default_protocol.map(|d| d.protocol)) {
        Ok(found) => found,
        Err(OutOfMemory) => return failed(easy, ErrorKind::OutOfMemory),
    };
    let rewritten;
    let given = match (proto, parsed) {
        (UrlProto::Ipfs(kind), Some(mut parsed)) => {
            match crate::ipfs::rewrite(&mut parsed, kind, op.ipfs_gateway) {
                Ok(url) => {
                    rewritten = url;
                    Given {
                        text: &rewritten,
                        ..given
                    }
                }
                Err(e) => {
                    let e = e.said(&msgs);
                    return unfinished(op, &out, method, easy, given, Ended::Said(e));
                }
            }
        }
        _ => given,
    };
    let url = given.text;
    {
        let mut stream = out.stream();
        stream.show_headers = op.show_headers;
        stream.terminal = terminal;
        stream.styled = run.global.styles(terminal);
        stream.binary_ok = node.output == Output::File(b"-");
        stream.no_buffer = op.no_buffer;
        stream.clobber = op.clobber;
        stream.etag_save = etag_save;
        // `--remote-header-name` names only a file `--remote-name` names
        // (`setup_header_cb`).
        if op.remote_header_name && output_is_remote {
            match output::FromHeader::new(op.output_dir, op.retry > 0) {
                Ok(from) => stream.name_from_header = Some(from),
                Err(OutOfMemory) => {
                    drop(stream);
                    return failed(easy, ErrorKind::OutOfMemory);
                }
            }
        }
    }
    // A resumed transfer's bar shows the whole (`progressbarinit`); an
    // upload resumed at the end of what the peer holds learns it there.
    let bar = if run.global.progress_bar {
        let start = match resume {
            Some(options::Resume::AtEnd) => None,
            _ => Some(resume_from.unwrap_or(0)),
        };
        match Bar::new(start) {
            Ok(bar) => Some(bar),
            Err(OutOfMemory) => return failed(easy, ErrorKind::OutOfMemory),
        }
    } else {
        None
    };
    let config = Config {
        url,
        proto,
        etag: etag.as_deref(),
        resume,
        upload: upload.is_some(),
        post,
        method,
        terminal,
        bar: bar.as_ref(),
        stdin: stdin.as_ref(),
        urlnum: given.num,
    };
    let set = {
        let mut source = run.libcurl.map(RefCell::borrow_mut);
        let mut set = Setopt::new(&mut easy, source.as_deref_mut());
        setopts(&mut set, op, run, &out, &config)
    };
    match set {
        Ok(()) => {}
        Err(SetFailed::Failed(e)) => return failed(easy, e),
        Err(SetFailed::Because(e, why)) => {
            if !skip && let Ok(code) = try_format(format_args!("curl: ({}) ", exit_code(e))) {
                msgs.error_line(&[code.as_bytes(), why.as_bytes(), b"\n"]);
            }
            return said(easy, e);
        }
        Err(SetFailed::Said(e)) => return said(easy, e),
    }
    let url = match copy(given.text) {
        Ok(url) => url,
        Err(OutOfMemory) => return failed(easy, ErrorKind::OutOfMemory),
    };
    let upload = match upload.map(copy).transpose() {
        Ok(upload) => upload,
        Err(OutOfMemory) => return failed(easy, ErrorKind::OutOfMemory),
    };
    let Ok(reads) = TryArc::try_new(nonblocking::Reads::default()) else {
        return failed(easy, ErrorKind::OutOfMemory);
    };
    let per = PerTransfer {
        op,
        url,
        num: given.num,
        out,
        bar,
        upload,
        stdin,
        method,
        skip,
        terminal,
        retrying: Retrying::new(op, resume_from),
        reads,
    };
    Made::Ready(per, easy)
}

/// A transfer's handle, which saves the cookie jar when it is done with,
/// as C's `curl_easy_cleanup` does (`Curl_flush_cookies`). Boxed from
/// the start, as a multi holds it: the box goes into the multi and comes
/// back, and the handle is never copied. Empty only while its box is out,
/// in a multi or a perform.
struct Handle(Option<Box<Easy>>);

impl Handle {
    /// A new handle, in memory of its own.
    fn new() -> Result<Handle, OutOfMemory> {
        Ok(Handle(Some(try_box(Easy::new())?)))
    }

    /// The handle a multi gave back.
    fn back(easy: Box<Easy>) -> Handle {
        Handle(Some(easy))
    }

    /// Its box, to go into a multi: the handle is let go of only once it
    /// is back.
    fn take(&mut self) -> Box<Easy> {
        self.0.take().expect("a handle's box goes out once")
    }

    /// Its box, back from a multi that did not take it.
    fn put_back(&mut self, easy: Box<Easy>) {
        assert!(self.0.is_none(), "a handle's box comes back once");
        self.0 = Some(easy);
    }

    /// Run its transfer to its end, as `Easy::perform` does, the box going
    /// to the perform's multi and back.
    fn perform(&mut self) -> Result<(), curl_core::error::Error> {
        let (easy, result) = self.take().perform_boxed();
        self.put_back(easy);
        result
    }

    /// `perform`, driven by events as `Easy::perform_ev` drives it.
    #[cfg(feature = "debug-hooks")]
    fn perform_ev(&mut self) -> Result<(), curl_core::error::Error> {
        let (easy, result) = self.take().perform_ev_boxed();
        self.put_back(easy);
        result
    }
}

impl Deref for Handle {
    type Target = Easy;

    fn deref(&self) -> &Easy {
        self.0
            .as_deref()
            .expect("a handle is used only with its box")
    }
}

impl DerefMut for Handle {
    fn deref_mut(&mut self) -> &mut Easy {
        self.0
            .as_deref_mut()
            .expect("a handle is used only with its box")
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(easy) = &mut self.0 {
            let_go(easy);
        }
    }
}

/// What C's `curl_easy_cleanup` writes of a handle let go of.
fn let_go(easy: &mut Easy) {
    // A failure goes unsaid: C's cleanup stops tracing before it saves
    // the jar, so its warning is never seen.
    let _unsaid = easy.save_cookies();
    // Then the alt-svc and HSTS caches, as C's cleanup writes them,
    // whose failures go unsaid too.
    let _unsaid = easy.save_alt_svc();
    let _unsaid = easy.save_hsts();
}

/// The longest wait between attempts, unless the server asks for more
/// (`RETRY_SLEEP_MAX`).
const RETRY_WAIT_MAX: u64 = 600_000;

/// The longest `--cookie` strings may be together, and a zero byte
/// (`MAX_REQUEST_COOKIE`).
const MAX_REQUEST_COOKIE: usize = 8200;

/// What `--retry` keeps across one transfer's attempts (C's
/// `per_transfer`'s `retry_*`).
struct Retrying {
    /// When the first attempt started; until then, when the transfer was
    /// made.
    start: Instant,
    /// Attempts made again so far.
    retries: u64,
    /// The last wait, in milliseconds; 0 before the first.
    wait_ms: u64,
    /// Where the output file was resumed from, if it was.
    resumed_at: u64,
    /// The bytes downloaded and kept by the attempts resumed after them
    /// (`dlretry`), counted in each later attempt's progress.
    kept: u64,
    /// Where standard input stood as the first attempt began, if it is
    /// uploaded and can be read from there again.
    stdin_from: Option<u64>,
}

/// One attempt, as it ended.
struct Attempt<'a> {
    result: Result<(), ErrorKind>,
    upload: Option<Sent<'a>>,
    method: tool::Method,
}

/// What an attempt uploaded.
struct Sent<'a> {
    /// The name it was opened by, `-` or `.` for standard input.
    name: &'a [u8],
    reads: &'a nonblocking::Reads,
}

impl<'a> Sent<'a> {
    /// What a transfer uploading `name`, if any, told `reads` of.
    fn of(name: &'a Option<Vec<u8>>, reads: &'a nonblocking::Reads) -> Option<Sent<'a>> {
        let name = name.as_deref()?;
        Some(Sent { name, reads })
    }

    /// Whether another attempt can send the same: nothing of it was read,
    /// or it is a file, opened again by its name, or standard input from
    /// one, which goes back to `stdin_from`. What a pipe gave is gone.
    fn again(&self, stdin_from: Option<u64>) -> bool {
        if !self.reads.any.swap(false, Ordering::Relaxed) {
            return true;
        }
        match self.name {
            b"-" | b"." => stdin_from.is_some(),
            name => fs::with_c_name(name, fs::stat).is_ok_and(|s| s.starts_over()),
        }
    }
}

/// Where standard input stands, if it can be read from there again. Its
/// kind is asked first: Windows' C library seeks a pipe with success.
fn stdin_position() -> Option<u64> {
    let mut file = curl_os::fs::stdin().ok()?;
    let status = fs::status_of(&file).ok()?;
    status.starts_over().then(|| file.stream_position().ok())?
}

/// Whether to try again.
enum Again {
    /// After this long.
    After(Duration),
    /// No: the transfer ends with this result.
    No(Result<(), ErrorKind>),
}

/// The wait after `last`, with no wait given: a second first, then twice
/// the last, up to ten minutes.
fn backoff(last: u64) -> u64 {
    match last {
        0 => 1000,
        ms => ms.saturating_mul(2),
    }
    .min(RETRY_WAIT_MAX)
}

/// Why an attempt is tried again (C's `retryreason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    AllErrors,
    Timeout,
    ConnRefused,
    Http,
    Ftp,
}

impl Reason {
    fn text(self) -> &'static [u8] {
        match self {
            Reason::AllErrors => b"(retrying all errors)",
            Reason::Timeout => b": timeout",
            Reason::ConnRefused => b": connection refused",
            Reason::Http => b": HTTP error",
            Reason::Ftp => b": FTP error",
        }
    }
}

/// Why an attempt that ended with `result`, its last response `code` over
/// `protocol`, would be tried again, if it would (`retrycheck`): a failure
/// that may pass, a connection refused (the last socket error, `os_errno`,
/// says why connecting failed) with `--retry-connrefused`, an HTTP response saying
/// so, an FTP failure with a 4xx answer, or with `--retry-all-errors` any
/// failure.
fn reason(
    op: &Operation<'_>,
    result: Result<(), ErrorKind>,
    protocol: Option<Protocol>,
    code: Option<i32>,
    os_errno: Option<OsErrno>,
) -> Option<Reason> {
    let passing = matches!(
        result,
        Err(ErrorKind::OperationTimedout
            | ErrorKind::CouldntResolveHost
            | ErrorKind::CouldntResolveProxy
            | ErrorKind::FtpAcceptTimeout)
    );
    let failed_http = op.fail != Fail::Off && result == Err(ErrorKind::HttpReturnedError);
    let reason = if passing {
        Some(Reason::Timeout)
    } else if op.retry_connrefused && result == Err(ErrorKind::CouldntConnect) {
        (os_errno.map(OsErrno::kind) == Some(std::io::ErrorKind::ConnectionRefused))
            .then_some(Reason::ConnRefused)
    } else if result.is_ok() || failed_http {
        (output::is_http(protocol) && code.is_some_and(output::may_pass)).then_some(Reason::Http)
    } else {
        // Typically a server that takes only so many users, and not one
        // more: every 4xx passes.
        (matches!(protocol, Some(Protocol::Ftp | Protocol::Ftps))
            && code.is_some_and(|c| c / 100 == 4))
        .then_some(Reason::Ftp)
    };
    match reason {
        None if result.is_err() && op.retry_all_errors => Some(Reason::AllErrors),
        reason => reason,
    }
}

impl Retrying {
    fn new(op: &Operation<'_>, resumed_at: Option<u64>) -> Retrying {
        Retrying {
            start: Instant::now(),
            retries: 0,
            wait_ms: op.retry_delay_ms,
            resumed_at: resumed_at.unwrap_or(0),
            kept: 0,
            stdin_from: None,
        }
    }

    /// Whether to try `attempt` again, and after how long; the output
    /// readied for it (`post_per_transfer`'s part, `retrycheck`).
    fn check(
        &mut self,
        op: &Operation<'_>,
        msgs: Messages,
        easy: &mut Easy,
        out: &output::Output,
        attempt: Attempt<'_>,
    ) -> Again {
        let result = attempt.result;
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let max = op.retry_max_time_ms;
        if self.retries >= op.retry || (max > 0 && elapsed >= max) {
            return Again::No(result);
        }
        let report = easy.report();
        let Some(reason) = reason(
            op,
            result,
            report.protocol(),
            report.response_code(),
            report.os_errno(),
        ) else {
            return Again::No(result);
        };
        // `retry_sleep`: what the server asks for, or the wait given, or
        // one doubled each time from a second.
        let mut wait = 0;
        if reason == Reason::Http
            && let Some(after) = easy.report().retry_after().filter(|d| !d.is_zero())
        {
            wait = after
                .as_secs()
                .saturating_mul(1000)
                .min(u64::from(u32::MAX));
            if max > 0 && elapsed.saturating_add(wait) > max {
                msgs.warn(&[
                    b"The Retry-After: time would make this command line exceed \
                              the maximum allowed time for retries.",
                ]);
                return Again::No(result);
            }
        }
        if wait == 0 && op.retry_delay_ms == 0 {
            self.wait_ms = backoff(self.wait_ms);
        }
        if wait == 0 {
            wait = self.wait_ms;
        }
        // C sends what is left to read, and takes the answer to that for
        // the upload's (DIVERGENCE.md).
        if attempt
            .upload
            .as_ref()
            .is_some_and(|sent| !sent.again(self.stdin_from))
        {
            msgs.error(&[b"The upload cannot be read again from its start, so it is not retried"]);
            return Again::No(result.and(Err(ErrorKind::SendFailRewind)));
        }
        let left = op.retry - self.retries;
        let (secs, ms) = (wait / 1000, wait % 1000);
        let told = if ms == 0 {
            try_format(format_args!("{secs}"))
        } else {
            try_format(format_args!("{secs}.{ms:03}"))
        };
        let counts = try_format(format_args!(
            " second{}. {left} retr{} left.",
            if wait == 1000 { "" } else { "s" },
            if left > 1 { "ies" } else { "y" }
        ));
        if let (Ok(told), Ok(counts)) = (told, counts) {
            msgs.warn(&[
                b"Problem ",
                reason.text(),
                b". Retrying in ",
                told.as_bytes(),
                counts.as_bytes(),
            ]);
        }
        let mut stream = out.stream();
        // The next attempt's response says its own ETag.
        if let Some(save) = stream.etag_save.as_mut() {
            save.forget();
        }
        // What came of a GET that can be resumed is kept, and the next
        // attempt asks for the rest.
        if self.resumable(op, &stream, &attempt) && answered_resumably(easy, self.resumed_at) {
            let written = stream.written();
            if let Ok(n) = try_format(format_args!("{written}")) {
                msgs.note(&[b"Keeping ", n.as_bytes(), b" bytes"]);
            }
            if stream.flush().is_err() {
                msgs.error(&[b"Failed to flush output file stream"]);
                return Again::No(Err(ErrorKind::WriteError));
            }
            let Some(at) = stream.keep() else {
                if let Ok(why) = try_format(format_args!(
                    "Exceeded maximum supported file size ({} + {})",
                    stream.start(),
                    stream.written()
                )) {
                    msgs.error(&[why.as_bytes()]);
                }
                return Again::No(Err(ErrorKind::WriteError));
            };
            self.resumed_at = at;
            self.kept = self.kept.saturating_add(written);
            let resume = resume_at(at);
            Setopt::new(easy, None)
                .unwritten("`retrycheck` sets it itself", |o| {
                    o.resume = resume;
                    Ok(())
                })
                .expect("setting a resume point cannot fail");
        } else if !stream.throw_away() {
            return Again::No(Err(ErrorKind::WriteError));
        }
        self.retries += 1;
        stream.last_attempt(self.retries >= op.retry);
        Again::After(Duration::from_millis(wait))
    }

    /// Whether what `attempt` wrote may be kept and resumed from
    /// (`is_outfile_auto_resumable`): a GET resuming its output file, which
    /// it wrote to and wrote all it was given of, as it came. Under
    /// `--compressed` the bytes written are decoded ones, which a range
    /// cannot count.
    fn resumable(
        &self,
        op: &Operation<'_>,
        stream: &output::Stream,
        attempt: &Attempt<'_>,
    ) -> bool {
        op.resume == Some(Resume::FromOutput)
            && stream.start() == self.resumed_at
            && stream.written() > 0
            && stream.is_open_file()
            && !stream.failed()
            && !op.compressed
            && op.custom_request.is_none()
            && attempt.upload.is_none()
            && matches!(attempt.method, tool::Method::Unset | tool::Method::Get)
            && !matches!(
                attempt.result,
                Err(ErrorKind::WriteError | ErrorKind::RangeError)
            )
    }
}

/// The response of `easy`'s attempt says the next may ask for the rest: a
/// GET answered with a range asked for, or with a whole that says ranges
/// may be (`retrycheck`).
fn answered_resumably(easy: &Easy, resumed_at: u64) -> bool {
    let report = easy.report();
    if !output::is_http(report.protocol()) || easy.effective_method() != b"GET" {
        return false;
    }
    match report.response_code() {
        Some(206) => resumed_at > 0,
        Some(200) => report
            .headers()
            .get(
                b"Accept-Ranges",
                0,
                HeaderOrigin::Header.into(),
                HeaderRequest::Last,
            )
            .is_ok_and(|h| h.value == b"bytes"),
        _ => false,
    }
}

/// How a transfer ended.
#[derive(Clone, Copy)]
enum Ended {
    /// With this result, from the library.
    Ran(Result<(), ErrorKind>),
    /// With this result, settled.
    Settled(Result<(), ErrorKind>),
    /// Not to be started: its output file exists (`--skip-existing`). Only
    /// its `--write-out` is written, with the result given: success, or
    /// the run's when it ends parallel transfers.
    Skipped(Result<(), ErrorKind>),
    /// Not set up, for a reason the tool has said itself: it is not said
    /// again (C's `synthetic_error`).
    Said(ErrorKind),
}

/// The same, and how many times the transfer was tried again
/// (`per->num_retries`).
struct End {
    how: Ended,
    retries: u64,
}

/// What one transfer is set up with, beyond its operation's options.
struct Config<'a> {
    url: &'a [u8],
    /// The `If-None-Match:` header `--etag-compare` makes, after the
    /// others.
    etag: Option<&'a [u8]>,
    /// What the URL is taken for: HTTP's options are set for HTTP's.
    proto: UrlProto,
    resume: Option<options::Resume>,
    upload: bool,
    /// What `--data` gives, unless `--get` put it in the query.
    post: Option<&'a [u8]>,
    /// The HTTP method the options chose for it.
    method: tool::Method,
    /// Standard output is a terminal, and the output goes there.
    terminal: bool,
    /// `--progress-bar`'s.
    bar: Option<&'a Bar>,
    /// Standard input, for `-T .`.
    stdin: Option<&'a nonblocking::Stdin>,
    /// Which of the URLs given it is, from 0 (`per->urlnum`).
    urlnum: u64,
}

/// The `--cookie` strings as one (`cookie_setopts`): `;` between them,
/// and a blank unless the next starts with one.
fn joined_cookies(cookies: &[&[u8]], msgs: &Messages) -> Result<Option<Vec<u8>>, ErrorKind> {
    let Some((first, rest)) = cookies.split_first() else {
        return Ok(None);
    };
    let mut send = copy(first).map_err(oom)?;
    for cookie in rest {
        send.try_extend_from_slice(b";").map_err(oom)?;
        if !cookie.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            send.try_extend_from_slice(b" ").map_err(oom)?;
        }
        send.try_extend_from_slice(cookie).map_err(oom)?;
    }
    // C builds it in a buffer of 8200 bytes, its zero byte counted.
    if send.len() >= MAX_REQUEST_COOKIE {
        msgs.warn(&[b"skipped provided cookie, the cookie header would go over 8200 bytes"]);
        return Err(ErrorKind::TooLarge);
    }
    Ok(Some(send))
}

fn oom(_: OutOfMemory) -> ErrorKind {
    ErrorKind::OutOfMemory
}

/// What an option C's tool sets does here: nothing, as the library has
/// no such option, or the tool's own callbacks stand in for C's.
fn nothing(_: &mut options::Options) -> Result<(), ErrorKind> {
    Ok(())
}

/// `n` as the `long` C's tool passes.
fn long(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Why a transfer could not be set up.
#[derive(Debug)]
enum SetFailed {
    /// With this result, said as the transfer ends.
    Failed(ErrorKind),
    /// With this result, for this reason, the library's own, said as the
    /// transfer ends.
    Because(ErrorKind, &'static str),
    /// With this result, said already.
    Said(ErrorKind),
}

impl From<ErrorKind> for SetFailed {
    fn from(e: ErrorKind) -> Self {
        SetFailed::Failed(e)
    }
}

/// Set up the transfer of `config.url` as `config2setopts` sets it, in
/// its order: each option through `s`, which writes the call for
/// `--libcurl`. A failure stops it there, the calls before it written.
fn setopts(
    s: &mut Setopt<'_>,
    op: &Operation<'_>,
    run: &Shared<'_, '_>,
    out: &output::Output,
    config: &Config<'_>,
) -> Result<(), SetFailed> {
    use easysrc::Pointer::{Function, Object};
    s.unwritten("`config2setopts` sets it itself", |o| {
        o.quick_exit = quick_exit();
        Ok(())
    })?;
    // `gen_trace_setopts`.
    if let Some(tracer) = run.tracer {
        s.ptr("CURLOPT_DEBUGFUNCTION", Function, |o| {
            o.callbacks
                .rare
                .set(
                    |r| &mut r.debug,
                    Some(tracer.handler(config.terminal).map_err(oom)?),
                )
                .map_err(oom)?;
            Ok(())
        })?;
        s.ptr("CURLOPT_DEBUGDATA", Object, nothing)?;
        s.long("CURLOPT_VERBOSE", 1, |o| {
            o.output.verbose = true;
            Ok(())
        })?;
    }
    // `buffersize`.
    let size = buffer_size(op.limit_rate);
    s.long("CURLOPT_BUFFERSIZE", long(size), |o| {
        o.limits.buffer_size = options::BufferSize::clamped(size);
        Ok(())
    })?;
    s.str("CURLOPT_URL", Some(config.url), |o| {
        o.set_url(Some(config.url)).map_err(oom)
    })?;
    // Output to a terminal has no meter (`single_transfer`).
    let quiet = run.global.no_progress || run.msgs.silent || config.terminal;
    s.long("CURLOPT_NOPROGRESS", i64::from(quiet), |o| {
        o.progress = if quiet {
            Progress::Off
        } else {
            Progress::Meter
        };
        Ok(())
    })?;
    // `gen_cb_setopts`.
    s.ptr("CURLOPT_WRITEDATA", Object, nothing)?;
    s.ptr("CURLOPT_INTERLEAVEDATA", Object, nothing)?;
    s.ptr("CURLOPT_WRITEFUNCTION", Function, |o| {
        let body = out.body_handler().map_err(oom)?;
        o.callbacks.write = Some(match config.stdin {
            Some(stdin) => stdin.writer(body).map_err(oom)?,
            None => body,
        });
        Ok(())
    })?;
    // What is uploaded is opened for each attempt (`pre_transfer`).
    s.ptr("CURLOPT_READDATA", Object, nothing)?;
    s.ptr("CURLOPT_READFUNCTION", Function, nothing)?;
    s.ptr("CURLOPT_SEEKDATA", Object, nothing)?;
    s.ptr("CURLOPT_SEEKFUNCTION", Function, nothing)?;
    if let Some(bar) = config.bar.filter(|_| !quiet) {
        s.ptr("CURLOPT_XFERINFOFUNCTION", Function, |o| {
            o.progress = Progress::Handler(match config.stdin {
                Some(stdin) => stdin.bar(bar).map_err(oom)?,
                None => bar.handler().map_err(oom)?,
            });
            Ok(())
        })?;
        s.ptr("CURLOPT_XFERINFODATA", Object, nothing)?;
    } else if let Some(stdin) = config.stdin {
        // The progress handler lets a paused upload go on, and has the
        // library draw the meter unless there is none. C's draws it under
        // `--silent` too (DIVERGENCE.md).
        s.long("CURLOPT_NOPROGRESS", 0, nothing)?;
        s.ptr("CURLOPT_XFERINFOFUNCTION", Function, |o| {
            o.progress = Progress::Handler(stdin.waker(quiet).map_err(oom)?);
            Ok(())
        })?;
        s.ptr("CURLOPT_XFERINFODATA", Object, nothing)?;
    }
    s.ptr("CURLOPT_HEADERFUNCTION", Function, |o| {
        o.callbacks.header = Some(out.header_handler().map_err(oom)?);
        Ok(())
    })?;
    s.ptr("CURLOPT_HEADERDATA", Object, nothing)?;
    proxy_setopts(s, op, run.claims)?;
    credentials_and_headers(s, op, config.etag, run.claims)?;
    transfer_setopts(s, op, run, config)?;
    // `http_setopts` sets the HSTS file for any URL, before it looks at
    // the protocol.
    if let Some(file) = op.hsts {
        s.str_handle("CURLOPT_HSTS", Some(file), |e| {
            e.add_hsts_file(Some(file)).map_err(oom)
        })?;
    }
    if let UrlProto::Http { tls } = config.proto {
        http_setopts(s, op, tls, &run.msgs)?;
    }
    if config.proto == UrlProto::Ftp {
        ftp_setopts(s, op)?;
    }
    ssh_setopts(s, op)?;
    if crate::options::has_tls() {
        ssl_ca_setopts(s, op, &run.msgs)?;
        ssl_setopts(s, op, &run.msgs)?;
        // A debug build's first URL goes without TLS, if asked
        // (`CURL_DBG_NO_USE_SSL_ON_FIRST`), as a test needs a connection
        // in the clear beside one over TLS.
        let first = config.urlnum == 0;
        if cfg!(feature = "debug-hooks")
            && first
            && curl_os::env::is_set(b"CURL_DBG_NO_USE_SSL_ON_FIRST")
        {
            s.enumerated("CURLOPT_USE_SSL", easysrc::USE_SSL, 0, |o| {
                o.line.make_mut().map_err(oom)?.use_ssl = options::UseSsl::None;
                Ok(())
            })?;
        }
    }
    // `dns_and_network_setopts`. An interface the library refuses for its
    // syntax fails the transfer as it is set, in the library's words
    // (`setstropt_interface`, and `curl_easy_setopt`'s failf).
    let interface = match op.interface.map(options::Interface::parse) {
        None => None,
        Some(Ok(parsed)) => parsed,
        Some(Err(options::InterfaceError::OutOfMemory)) => {
            return Err(SetFailed::Failed(ErrorKind::OutOfMemory));
        }
        Some(Err(options::InterfaceError::Malformed)) => {
            return Err(SetFailed::Because(
                ErrorKind::BadFunctionArgument,
                "setopt 0x274e got bad argument",
            ));
        }
    };
    s.str("CURLOPT_INTERFACE", op.interface, |o| {
        // Nothing set makes nothing: the group stays cold.
        if interface.is_some() {
            o.sockets.make_mut().map_err(oom)?.local.interface = interface;
        }
        Ok(())
    })?;
    if !op.telnet_options.is_empty() {
        s.slist("CURLOPT_TELNETOPTIONS", &op.telnet_options, |o| {
            let small = o.small.make_mut().map_err(oom)?;
            small
                .telnet
                .set(op.telnet_options.iter().copied())
                .map_err(oom)
        })?;
    }
    s.long(
        "CURLOPT_CONNECTTIMEOUT_MS",
        long(op.connect_timeout_ms),
        |o| {
            o.limits.connect = TimeLimit::from_millis(op.connect_timeout_ms);
            Ok(())
        },
    )?;
    s.str("CURLOPT_DNS_SERVERS", op.tls.dns_servers, |o| {
        let v = op.tls.dns_servers.map(copy).transpose().map_err(oom)?;
        o.dns.set(|d| &mut d.servers, v).map_err(oom)
    })?;
    s.str("CURLOPT_DNS_INTERFACE", op.tls.dns_interface, |o| {
        let v = op.tls.dns_interface.map(copy).transpose().map_err(oom)?;
        o.dns.set(|d| &mut d.interface, v).map_err(oom)
    })?;
    s.str("CURLOPT_DNS_LOCAL_IP4", op.tls.dns_ipv4, |o| {
        let v = op.tls.dns_ipv4.map(copy).transpose().map_err(oom)?;
        o.dns.set(|d| &mut d.local_ip4, v).map_err(oom)
    })?;
    s.str("CURLOPT_DNS_LOCAL_IP6", op.tls.dns_ipv6, |o| {
        let v = op.tls.dns_ipv6.map(copy).transpose().map_err(oom)?;
        o.dns.set(|d| &mut d.local_ip6, v).map_err(oom)
    })?;
    s.str("CURLOPT_DOH_URL", op.tls.doh_url, |o| {
        let url = op.tls.doh_url.map(copy).transpose().map_err(oom)?;
        o.doh.set(|d| &mut d.url, url).map_err(oom)
    })?;
    let create = if op.ftp_create_dirs { 2 } else { 0 };
    s.long("CURLOPT_FTP_CREATE_MISSING_DIRS", create, |o| {
        if op.ftp_create_dirs {
            o.line.make_mut().map_err(oom)?.ftp.create_dirs = options::CreateDirs::Retry;
        }
        Ok(())
    })?;
    s.offt("CURLOPT_MAXFILESIZE_LARGE", long(op.max_filesize), |o| {
        o.flow
            .set(|g| &mut g.max_filesize, NonZeroU64::new(op.max_filesize))
            .map_err(oom)?;
        Ok(())
    })?;
    let (ip_version, resolve) = match op.ip_version {
        None => (options::IpVersion::Any, 0),
        Some(IpVersion::V4) => (options::IpVersion::V4, 1),
        Some(IpVersion::V6) => (options::IpVersion::V6, 2),
    };
    s.long("CURLOPT_IPRESOLVE", resolve, |o| {
        o.ip_version = ip_version;
        Ok(())
    })?;
    if op.socks5_gssapi_nec && run.claims.gssapi {
        s.long("CURLOPT_SOCKS5_GSSAPI_NEC", 1, |o| {
            o.proxy.make_mut().map_err(oom)?.socks5_gssapi_nec = true;
            Ok(())
        })?;
    }
    // Set only if one is asked for, as C's mask is set only if not 0.
    if op.socks5_basic || op.socks5_gssapi {
        let auth = options::Socks5Auth {
            basic: op.socks5_basic,
            gssapi: op.socks5_gssapi,
            only: false,
        };
        let mask = easysrc::socks5_mask(auth);
        s.bitmask("CURLOPT_SOCKS5_AUTH", easysrc::AUTH, mask, |o| {
            o.proxy.make_mut().map_err(oom)?.socks5_auth = auth;
            Ok(())
        })?;
    }
    s.str("CURLOPT_SERVICE_NAME", op.service_name, |o| {
        if let Some(name) = op.service_name {
            o.login.make_mut().map_err(oom)?.service =
                Some(ForOrigin::new(copy(name).map_err(oom)?));
        }
        Ok(())
    })?;
    s.long(
        "CURLOPT_IGNORE_CONTENT_LENGTH",
        i64::from(op.ignore_content_length),
        |o| {
            o.http.ignore_content_length = op.ignore_content_length;
            Ok(())
        },
    )?;
    if let Some(ports) = op.local_ports {
        let first = ports.first.get();
        s.long("CURLOPT_LOCALPORT", i64::from(first), |o| {
            o.sockets.make_mut().map_err(oom)?.local.port = first;
            Ok(())
        })?;
        s.long("CURLOPT_LOCALPORTRANGE", i64::from(ports.range), |o| {
            o.sockets.make_mut().map_err(oom)?.local.port_range = ports.range;
            Ok(())
        })?;
    }
    if op.raw {
        s.long("CURLOPT_HTTP_CONTENT_DECODING", 0, |o| {
            o.http.raw_content = true;
            Ok(())
        })?;
        s.long("CURLOPT_HTTP_TRANSFER_DECODING", 0, |o| {
            o.http.raw = true;
            Ok(())
        })?;
    }
    // `tcp_setopts`.
    if op.nagle {
        s.long("CURLOPT_TCP_NODELAY", 0, |o| {
            o.sockets.make_mut().map_err(oom)?.nodelay = false;
            Ok(())
        })?;
    }
    if op.tcp_fastopen {
        s.long("CURLOPT_TCP_FASTOPEN", 1, |o| {
            o.sockets.make_mut().map_err(oom)?.fastopen = true;
            Ok(())
        })?;
    }
    if op.mptcp {
        s.ptr("CURLOPT_OPENSOCKETFUNCTION", Function, |o| {
            let opener = Handler::socket_opener(crate::sockopt::Mptcp).map_err(oom)?;
            o.sockets.make_mut().map_err(oom)?.open = Some(opener);
            Ok(())
        })?;
    }
    if op.no_keepalive {
        s.long("CURLOPT_TCP_KEEPALIVE", 0, nothing)?;
    } else {
        s.long("CURLOPT_TCP_KEEPALIVE", 1, |o| {
            o.sockets.make_mut().map_err(oom)?.keepalive.on = true;
            Ok(())
        })?;
        let time = op.keepalive_time;
        if time != 0 {
            let secs = Duration::from_secs(time);
            s.long("CURLOPT_TCP_KEEPIDLE", long(time), |o| {
                o.sockets.make_mut().map_err(oom)?.keepalive.idle = secs;
                Ok(())
            })?;
            s.long("CURLOPT_TCP_KEEPINTVL", long(time), |o| {
                o.sockets.make_mut().map_err(oom)?.keepalive.interval = secs;
                Ok(())
            })?;
        }
        let count = op.keepalive_cnt;
        if count != 0 {
            s.long("CURLOPT_TCP_KEEPCNT", long(count), |o| {
                let count = u32::try_from(count).unwrap_or(u32::MAX);
                o.sockets.make_mut().map_err(oom)?.keepalive.count = count;
                Ok(())
            })?;
        }
    }
    if op.tftp_blksize != 0 {
        s.long("CURLOPT_TFTP_BLKSIZE", long(op.tftp_blksize), |o| {
            let size = options::TftpBlockSize::clamped(op.tftp_blksize);
            o.small.make_mut().map_err(oom)?.tftp_blksize = Some(size);
            Ok(())
        })?;
    }
    // `mail_and_sasl_setopts`.
    s.str("CURLOPT_MAIL_FROM", op.mail_from, |o| {
        if let Some(from) = op.mail_from {
            o.line.make_mut().map_err(oom)?.mail_from = Some(copy(from).map_err(oom)?);
        }
        Ok(())
    })?;
    if !op.mail_rcpt.is_empty() {
        s.slist("CURLOPT_MAIL_RCPT", &op.mail_rcpt, |o| {
            let line = o.line.make_mut().map_err(oom)?;
            line.mail_rcpt
                .set(op.mail_rcpt.iter().copied())
                .map_err(oom)
        })?;
    }
    s.long(
        "CURLOPT_MAIL_RCPT_ALLOWFAILS",
        i64::from(op.mail_rcpt_allowfails),
        |o| {
            if op.mail_rcpt_allowfails {
                o.line.make_mut().map_err(oom)?.mail_rcpt_allowfails = true;
            }
            Ok(())
        },
    )?;
    mail_auth_and_sasl(s, op)?;
    if op.create_file_mode != 0 {
        s.long(
            "CURLOPT_NEW_FILE_PERMS",
            i64::from(op.create_file_mode),
            |o| {
                o.new_file_mode =
                    options::FileMode::new(op.create_file_mode).expect("read as at most 0o777");
                Ok(())
            },
        )?;
    }
    // `misc_setopts`: the library's text goes where the tool's does.
    s.ptr("CURLOPT_STDERR", Object, |o| {
        o.callbacks.stderr = Some(library_text(run).map_err(oom)?);
        Ok(())
    })?;
    if !op.resolve.is_empty() {
        s.slist("CURLOPT_RESOLVE", &op.resolve, |o| {
            o.resolve.set_from(op.resolve_list().map_err(oom)?);
            Ok(())
        })?;
    }
    if !op.connect_to.is_empty() {
        s.slist("CURLOPT_CONNECT_TO", &op.connect_to, |o| {
            o.connect_to = op.connect_to_list().map_err(oom)?.shared();
            Ok(())
        })?;
    }
    gss_delegation(s, op, run.claims)?;
    if let Some(set) = op.protocols {
        let list = set.list().map_err(oom)?;
        s.str("CURLOPT_PROTOCOLS_STR", Some(&list), |o| {
            o.schemes.make_mut().map_err(oom)?.allowed = set.schemes();
            Ok(())
        })?;
    }
    if let Some(set) = op.redirect_protocols {
        let list = set.list().map_err(oom)?;
        s.str("CURLOPT_REDIR_PROTOCOLS_STR", Some(&list), |o| {
            o.schemes.make_mut().map_err(oom)?.redirect = set.schemes();
            Ok(())
        })?;
    }
    // Set twice, as config2setopts.c sets it, and these too.
    gss_delegation(s, op, run.claims)?;
    mail_auth_and_sasl(s, op)?;
    if let Some(path) = op.unix_socket {
        let name = if op.abstract_unix_socket {
            "CURLOPT_ABSTRACT_UNIX_SOCKET"
        } else {
            "CURLOPT_UNIX_SOCKET_PATH"
        };
        s.str(name, Some(path), |o| {
            o.sockets.make_mut().map_err(oom)?.unix = Some(options::UnixSocket {
                path: copy(path).map_err(oom)?,
                abstract_name: op.abstract_unix_socket,
            });
            Ok(())
        })?;
    }
    let default = op.default_protocol;
    s.str(
        "CURLOPT_DEFAULT_PROTOCOL",
        default.map(|d| d.given),
        |o| match default {
            Some(d) => o.set_default_protocol(Some(d.given)).map_err(oom),
            None => Ok(()),
        },
    )?;
    s.long(
        "CURLOPT_TFTP_NO_OPTIONS",
        i64::from(op.tftp_no_options),
        |o| {
            if op.tftp_no_options {
                o.small.make_mut().map_err(oom)?.tftp_no_options = true;
            }
            Ok(())
        },
    )?;
    // A delay of C's default is not set.
    if let Some(ms) = op.happy_eyeballs_ms.filter(|&ms| ms != 200) {
        s.long("CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS", long(ms), |o| {
            o.limits.eyeballs = options::EyeballsDelay(Duration::from_millis(ms));
            Ok(())
        })?;
    }
    s.long(
        "CURLOPT_DISALLOW_USERNAME_IN_URL",
        i64::from(op.disallow_username),
        |o| {
            o.url_rules.disallow_user = op.disallow_username;
            Ok(())
        },
    )?;
    if op.ip_tos > 0 || op.vlan_priority > 0 {
        let marking = crate::sockopt::Marking {
            type_of_service: op.ip_tos,
            priority: op.vlan_priority,
            msgs: run.msgs,
        };
        s.ptr("CURLOPT_SOCKOPTFUNCTION", Function, |o| {
            let configurer = Handler::socket_configurer(marking).map_err(oom)?;
            o.sockets.make_mut().map_err(oom)?.configure = Some(configurer);
            Ok(())
        })?;
        s.ptr("CURLOPT_SOCKOPTDATA", Object, nothing)?;
    }
    let flags = op.upload_flags;
    s.long("CURLOPT_UPLOAD_FLAGS", i64::from(flags.bits()), |o| {
        if flags != o.line.upload_flags {
            o.line.make_mut().map_err(oom)?.upload_flags = flags;
        }
        Ok(())
    })?;
    Ok(())
}

/// Where the certificates to trust are (`ssl_ca_setopts`): as given, or
/// as the environment says (`cacertpaths`) unless the peer goes
/// unverified, or the TLS library trusts the system's store by itself
/// (Schannel: `win32_using_schannel`). A CA path given that the library
/// cannot take fails the transfer, which would trust other certificates,
/// as a path that holds none does; the environment's, which is not this
/// command's, is passed over with a warning.
fn ssl_ca_setopts(
    s: &mut Setopt<'_>,
    op: &Operation<'_>,
    msgs: &Messages,
) -> Result<(), ErrorKind> {
    let tls = &op.tls;
    let takes_path = s.tls_has(|t| t.ca_path);
    for (given, name) in [
        (tls.capath.is_some(), &b"--capath"[..]),
        (tls.proxy.capath.is_some(), b"--proxy-capath"),
    ] {
        if given && !takes_path {
            with_library(|library| {
                msgs.error(&[name, b" is not supported by libcurl with ", library]);
            });
            return Err(ErrorKind::SslCacertBadfile);
        }
    }
    let (mut cacert, mut capath) = (
        tls.cacert.as_deref().map(Cow::Borrowed),
        tls.capath.as_deref().map(Cow::Borrowed),
    );
    if crate::tlslib::ca_defaults().system != SystemStore::Own
        && cacert.is_none()
        && capath.is_none()
        && (!tls.insecure || (tls.doh_url.is_some() && !tls.doh_insecure))
    {
        let var = |name: &[u8]| {
            curl_os::env::var(name)
                .map(|v| v.filter(|v| !v.is_empty()).map(Cow::Owned))
                .map_err(oom)
        };
        cacert = var(b"CURL_CA_BUNDLE")?;
        if cacert.is_none() {
            capath = var(b"SSL_CERT_DIR")?;
            cacert = var(b"SSL_CERT_FILE")?;
        }
        // On Windows, with neither named, a bundle the system finds along
        // its search path (`win32_setup_certs`, `FindWin32CACert`).
        #[cfg(windows)]
        if cacert.is_none() && capath.is_none() {
            let found = fs::search_path(c"curl-ca-bundle.crt", |path| {
                let mut owned = Vec::new();
                owned.try_extend_from_slice(path).map(|()| owned)
            });
            cacert = found.transpose().map_err(oom)?.map(Cow::Owned);
        }
    }
    if let Some(file) = cacert.as_deref() {
        s.str("CURLOPT_CAINFO", Some(file), |o| {
            o.tls.options.make_mut().map_err(oom)?.ca_file =
                options::CaSetting::Given(copy(easysrc::c_string(file)).map_err(oom)?);
            Ok(())
        })?;
    }
    if let Some(file) = tls.proxy.cacert {
        s.str("CURLOPT_PROXY_CAINFO", Some(file), |o| {
            proxy_tls(o)?.ca_file =
                options::CaSetting::Given(copy(easysrc::c_string(file)).map_err(oom)?);
            Ok(())
        })?;
    }
    if let Some(path) = capath.as_deref()
        && takes_path
    {
        s.str("CURLOPT_CAPATH", Some(path), |o| {
            o.tls.options.make_mut().map_err(oom)?.ca_path =
                options::CaSetting::Given(copy(easysrc::c_string(path)).map_err(oom)?);
            Ok(())
        })?;
    }
    // The proxy's is `--capath`'s unless it has its own (C's #1257).
    if let Some(path) = tls.proxy.capath.or(capath.as_deref()) {
        if takes_path {
            s.str("CURLOPT_PROXY_CAPATH", Some(path), |o| {
                proxy_tls(o)?.ca_path =
                    options::CaSetting::Given(copy(easysrc::c_string(path)).map_err(oom)?);
                Ok(())
            })?;
        } else {
            warn_ignored(msgs, "setting the CA path for the proxy");
        }
    }
    Ok(())
}

/// What C's tool warns of some of the options the TLS library lacks:
/// `ignoring <what>, not supported by libcurl with Schannel`.
fn warn_ignored(msgs: &Messages, what: &str) {
    with_library(|library| {
        msgs.warn(&[
            b"ignoring ",
            what.as_bytes(),
            b", not supported by libcurl with ",
            library,
        ]);
    });
}

/// Give `say` the TLS library's name, up to its first space, as
/// `ssl_backend` cuts it. A line that cannot be made is not said.
fn with_library(say: impl FnOnce(&[u8])) {
    if let Ok(library) = try_format(format_args!("{}", crate::tlslib::version())) {
        say(library.split(' ').next().unwrap_or_default().as_bytes());
    }
}

/// An HTTPS proxy's TLS options, to change.
fn proxy_tls(o: &mut options::Options) -> Result<&mut options::TlsOptions, ErrorKind> {
    let proxy = o.proxy.make_mut().map_err(oom)?;
    proxy.tls.options.make_mut().map_err(oom)
}

/// The TLS options (`ssl_setopts`). One that narrows whom the transfer
/// trusts, or how the peer may prove itself (a revocation list, a pinned
/// key, a stapled status, the signature algorithms), is set whether the
/// TLS library has it or not: the transfer then fails, as it could not
/// check what it was asked to. The others are passed over where the
/// library lacks them, some with a warning (`warn_ignored`).
fn ssl_setopts(s: &mut Setopt<'_>, op: &Operation<'_>, msgs: &Messages) -> Result<(), ErrorKind> {
    let tls = &op.tls;
    let proxy = &tls.proxy;
    string_setopt(s, "CURLOPT_CRLFILE", tls.crlfile, |t| &mut t.crl_file)?;
    // The proxy's is `--crlfile`'s unless it has its own.
    let crl = proxy.crlfile.or(tls.crlfile);
    proxy_string_setopt(s, "CURLOPT_PROXY_CRLFILE", crl, |t| &mut t.crl_file)?;
    string_setopt(s, "CURLOPT_PINNEDPUBLICKEY", tls.pinned_key, |t| {
        &mut t.pinned_key
    })?;
    proxy_string_setopt(s, "CURLOPT_PROXY_PINNEDPUBLICKEY", proxy.pinned_key, |t| {
        &mut t.pinned_key
    })?;
    if s.tls_has(|t| t.curves) {
        string_setopt(s, "CURLOPT_SSL_EC_CURVES", tls.curves, |t| &mut t.curves)?;
    }
    string_setopt(s, "CURLOPT_SSL_SIGNATURE_ALGORITHMS", tls.sigalgs, |t| {
        &mut t.signature_algorithms
    })?;
    if op.write_out.is_some() && s.tls_has(|t| t.cert_info) {
        // For `%{certs}` and `%{num_certs}`, whatever the format says.
        s.long("CURLOPT_CERTINFO", 1, |o| {
            o.tls.certinfo = true;
            Ok(())
        })?;
    }
    string_setopt(s, "CURLOPT_SSLCERT", tls.cert.as_deref(), |t| &mut t.cert)?;
    proxy_string_setopt(s, "CURLOPT_PROXY_SSLCERT", proxy.cert.as_deref(), |t| {
        &mut t.cert
    })?;
    string_setopt(s, "CURLOPT_SSLCERTTYPE", tls.cert_type, |t| {
        &mut t.cert_type
    })?;
    proxy_string_setopt(s, "CURLOPT_PROXY_SSLCERTTYPE", proxy.cert_type, |t| {
        &mut t.cert_type
    })?;
    string_setopt(s, "CURLOPT_SSLKEY", tls.key, |t| &mut t.key)?;
    proxy_string_setopt(s, "CURLOPT_PROXY_SSLKEY", proxy.key, |t| &mut t.key)?;
    string_setopt(s, "CURLOPT_SSLKEYTYPE", tls.key_type, |t| &mut t.key_type)?;
    proxy_string_setopt(s, "CURLOPT_PROXY_SSLKEYTYPE", proxy.key_type, |t| {
        &mut t.key_type
    })?;
    // Set for every transfer, so a program does not keep `--insecure`
    // from an earlier one.
    let verify = i64::from(!tls.insecure);
    s.long_force("CURLOPT_SSL_VERIFYPEER", verify, |o| {
        o.tls.verify_peer = !tls.insecure;
        Ok(())
    })?;
    s.long_force("CURLOPT_SSL_VERIFYHOST", verify, |o| {
        o.tls.verify_host = !tls.insecure;
        Ok(())
    })?;
    if tls.doh_insecure {
        s.long("CURLOPT_DOH_SSL_VERIFYPEER", 0, |o| {
            o.doh.make_mut().map_err(oom)?.verify_peer = false;
            Ok(())
        })?;
        s.long("CURLOPT_DOH_SSL_VERIFYHOST", 0, |o| {
            o.doh.make_mut().map_err(oom)?.verify_host = false;
            Ok(())
        })?;
    }
    if tls.proxy_insecure {
        s.long("CURLOPT_PROXY_SSL_VERIFYPEER", 0, |o| {
            o.proxy.make_mut().map_err(oom)?.tls.verify_peer = false;
            Ok(())
        })?;
        s.long("CURLOPT_PROXY_SSL_VERIFYHOST", 0, |o| {
            o.proxy.make_mut().map_err(oom)?.tls.verify_host = false;
            Ok(())
        })?;
    }
    if tls.cert_status {
        s.long("CURLOPT_SSL_VERIFYSTATUS", 1, |o| {
            o.tls.options.make_mut().map_err(oom)?.verify_status = true;
            Ok(())
        })?;
    }
    if tls.doh_cert_status {
        s.long("CURLOPT_DOH_SSL_VERIFYSTATUS", 1, |o| {
            o.doh.make_mut().map_err(oom)?.verify_status = true;
            Ok(())
        })?;
    }
    let (min, max) = tls_versions(tls.version, tls.version_max);
    let value = min.1 | max.1;
    s.sslversion("CURLOPT_SSLVERSION", value, |o| {
        let t = o.tls.options.make_mut().map_err(oom)?;
        t.min_version = min.0;
        t.max_version = max.0;
        Ok(())
    })?;
    if op.proxy.is_some() {
        // Any TLS 1.x with `--proxy-tlsv1`, else the default, TLS 1.2.
        let (min, value) = if proxy.tlsv1 {
            (options::TlsMinVersion::Tls1, 1)
        } else {
            (options::TlsMinVersion::Tls1_2, 0)
        };
        s.sslversion("CURLOPT_PROXY_SSLVERSION", value, |o| {
            if value != 0 || o.proxy.made_mut().is_some() {
                let t = proxy_tls(o)?;
                t.min_version = min;
                t.max_version = options::TlsMaxVersion::None;
            }
            Ok(())
        })?;
    }
    let mut mask = options::SslOptions::NONE;
    let mut bits = 0;
    for (on, bit, name) in [
        (tls.allow_beast, options::SslOptions::ALLOW_BEAST, 1),
        (tls.earlydata, options::SslOptions::EARLYDATA, 1 << 6),
        (tls.no_revoke, options::SslOptions::NO_REVOKE, 1 << 1),
        (
            tls.revoke_best_effort,
            options::SslOptions::REVOKE_BEST_EFFORT,
            1 << 3,
        ),
        (tls.native_ca, options::SslOptions::NATIVE_CA, 1 << 4),
        (
            tls.auto_client_cert,
            options::SslOptions::AUTO_CLIENT_CERT,
            1 << 5,
        ),
    ] {
        if on {
            mask = mask | bit;
            bits |= name;
        }
    }
    if bits != 0 {
        s.bitmask("CURLOPT_SSL_OPTIONS", easysrc::SSL_OPTIONS, bits, |o| {
            o.tls.options.make_mut().map_err(oom)?.ssl_options = mask;
            Ok(())
        })?;
    }
    let mut mask = options::SslOptions::NONE;
    let mut bits = 0;
    for (on, bit, name) in [
        (proxy.allow_beast, options::SslOptions::ALLOW_BEAST, 1),
        (
            proxy.auto_client_cert,
            options::SslOptions::AUTO_CLIENT_CERT,
            1 << 5,
        ),
        (proxy.native_ca, options::SslOptions::NATIVE_CA, 1 << 4),
    ] {
        if on {
            mask = mask | bit;
            bits |= name;
        }
    }
    if bits != 0 {
        s.bitmask(
            "CURLOPT_PROXY_SSL_OPTIONS",
            easysrc::SSL_OPTIONS,
            bits,
            |o| {
                proxy_tls(o)?.ssl_options = mask;
                Ok(())
            },
        )?;
    }
    if s.tls_has(|t| t.ciphers) {
        string_setopt(s, "CURLOPT_SSL_CIPHER_LIST", tls.ciphers, |t| {
            &mut t.ciphers
        })?;
        proxy_string_setopt(s, "CURLOPT_PROXY_SSL_CIPHER_LIST", proxy.ciphers, |t| {
            &mut t.ciphers
        })?;
    } else {
        if tls.ciphers.is_some() {
            warn_ignored(msgs, "--ciphers");
        }
        if proxy.ciphers.is_some() {
            warn_ignored(msgs, "--proxy-ciphers");
        }
    }
    if s.tls_has(|t| t.tls13_ciphers) {
        string_setopt(s, "CURLOPT_TLS13_CIPHERS", tls.tls13_ciphers, |t| {
            &mut t.tls13_ciphers
        })?;
        proxy_string_setopt(s, "CURLOPT_PROXY_TLS13_CIPHERS", proxy.tls13_ciphers, |t| {
            &mut t.tls13_ciphers
        })?;
    } else {
        if tls.tls13_ciphers.is_some() {
            warn_ignored(msgs, "--tls13-ciphers");
        }
        if proxy.tls13_ciphers.is_some() {
            warn_ignored(msgs, "--proxy-tls13-ciphers");
        }
    }
    if tls.no_sessionid {
        s.long("CURLOPT_SSL_SESSIONID_CACHE", 0, |o| {
            o.tls.options.make_mut().map_err(oom)?.session_cache = false;
            Ok(())
        })?;
    }
    // `pn:`, then `ecl:`, then the mode, each only if given and only
    // where the library has ECH (`feature_ech`): `ecl:` alone makes ECH
    // hard, and a mode after it says what it is.
    if s.tls_has(|t| t.ech) {
        let ech_config = tls.ech_config.as_deref();
        for word in [tls.ech_public, ech_config, tls.ech].into_iter().flatten() {
            s.str("CURLOPT_ECH", Some(word), |o| {
                let word = options::EchWord::parse(easysrc::c_string(word))
                    .ok_or(ErrorKind::BadFunctionArgument)?;
                o.tls
                    .options
                    .make_mut()
                    .map_err(oom)?
                    .ech
                    .apply(word)
                    .map_err(oom)
            })?;
        }
    }
    if s.tls_has(|t| t.engines) {
        string_setopt(s, "CURLOPT_SSLENGINE", tls.engine, |t| &mut t.engine)?;
    }
    let use_ssl = if op.ssl_reqd {
        Some((options::UseSsl::All, 3))
    } else if op.ssl {
        Some((options::UseSsl::Try, 1))
    } else if op.ssl_control {
        Some((options::UseSsl::Control, 2))
    } else {
        None
    };
    if let Some((level, value)) = use_ssl {
        s.enumerated("CURLOPT_USE_SSL", easysrc::USE_SSL, value, |o| {
            o.line.make_mut().map_err(oom)?.use_ssl = level;
            Ok(())
        })?;
    }
    if tls.no_alpn {
        s.long("CURLOPT_SSL_ENABLE_ALPN", 0, |o| {
            o.tls.options.make_mut().map_err(oom)?.alpn = false;
            Ok(())
        })?;
    }
    Ok(())
}

/// A TLS string option, set if given.
fn string_setopt(
    s: &mut Setopt<'_>,
    name: &'static str,
    value: Option<&[u8]>,
    field: fn(&mut options::TlsOptions) -> &mut Option<Vec<u8>>,
) -> Result<(), ErrorKind> {
    let Some(value) = value else {
        return Ok(());
    };
    s.str(name, Some(value), |o| {
        *field(o.tls.options.make_mut().map_err(oom)?) =
            Some(copy(easysrc::c_string(value)).map_err(oom)?);
        Ok(())
    })
}

/// An HTTPS proxy's TLS string option, set if given.
fn proxy_string_setopt(
    s: &mut Setopt<'_>,
    name: &'static str,
    value: Option<&[u8]>,
    field: fn(&mut options::TlsOptions) -> &mut Option<Vec<u8>>,
) -> Result<(), ErrorKind> {
    let Some(value) = value else {
        return Ok(());
    };
    s.str(name, Some(value), |o| {
        *field(proxy_tls(o)?) = Some(copy(easysrc::c_string(value)).map_err(oom)?);
        Ok(())
    })
}

/// The versions the command line allows (`tlsversion`), with the
/// `CURLOPT_SSLVERSION` bits of each: the oldest 1.2 unless given, or
/// the newest if that is older.
fn tls_versions(
    min: u8,
    max: u8,
) -> ((options::TlsMinVersion, i64), (options::TlsMaxVersion, i64)) {
    use options::{TlsMaxVersion as Max, TlsMinVersion as Min};
    let min = if min == 0 && max != 0 && max < 3 {
        max
    } else {
        min
    };
    let min = match min {
        1 => (Min::Tls1_0, easysrc::CURL_SSLVERSION_TLSv1_0),
        2 => (Min::Tls1_1, easysrc::CURL_SSLVERSION_TLSv1_1),
        0 | 3 => (Min::Tls1_2, easysrc::CURL_SSLVERSION_TLSv1_2),
        _ => (Min::Tls1_3, easysrc::CURL_SSLVERSION_TLSv1_3),
    };
    let max = match max {
        0 => (Max::None, easysrc::CURL_SSLVERSION_MAX_NONE),
        1 => (Max::Tls1_0, easysrc::CURL_SSLVERSION_MAX_TLSv1_0),
        2 => (Max::Tls1_1, easysrc::CURL_SSLVERSION_MAX_TLSv1_1),
        3 => (Max::Tls1_2, easysrc::CURL_SSLVERSION_MAX_TLSv1_2),
        _ => (Max::Tls1_3, easysrc::CURL_SSLVERSION_MAX_TLSv1_3),
    };
    (min, max)
}

/// `--delegation`, if not none, where the library has the option.
fn gss_delegation(s: &mut Setopt<'_>, op: &Operation<'_>, claims: Claims) -> Result<(), ErrorKind> {
    let d = op.delegation;
    if d == options::Delegation::default() || !claims.gssapi {
        return Ok(());
    }
    let value = i64::from(d.by_policy) | i64::from(d.always) << 1;
    s.long("CURLOPT_GSSAPI_DELEGATION", value, |o| {
        o.login.make_mut().map_err(oom)?.delegation = d;
        Ok(())
    })
}

/// The mail's submitter and SASL's identity and initial response, which
/// config2setopts.c sets in `mail_and_sasl_setopts` and again in
/// `misc_setopts`.
fn mail_auth_and_sasl(s: &mut Setopt<'_>, op: &Operation<'_>) -> Result<(), ErrorKind> {
    s.str("CURLOPT_MAIL_AUTH", op.mail_auth, |o| {
        if let Some(auth) = op.mail_auth {
            o.line.make_mut().map_err(oom)?.mail_auth = Some(copy(auth).map_err(oom)?);
        }
        Ok(())
    })?;
    s.str("CURLOPT_SASL_AUTHZID", op.sasl_authzid, |o| {
        if let Some(authzid) = op.sasl_authzid {
            o.login.make_mut().map_err(oom)?.authzid =
                Some(ForOrigin::new(copy(authzid).map_err(oom)?));
        }
        Ok(())
    })?;
    s.long("CURLOPT_SASL_IR", i64::from(op.sasl_ir), |o| {
        if op.sasl_ir {
            o.line.make_mut().map_err(oom)?.sasl_ir = true;
        }
        Ok(())
    })
}

/// The proxy options (`proxy_setopts`), made only where one is given.
fn proxy_setopts(s: &mut Setopt<'_>, op: &Operation<'_>, claims: Claims) -> Result<(), ErrorKind> {
    if let Some(proxy) = op.proxy {
        s.str("CURLOPT_PROXY", Some(proxy), |o| {
            o.set_proxy_url(Some(copy(proxy).map_err(oom)?))
                .map_err(oom)?;
            Ok(())
        })?;
        s.enumerated(
            "CURLOPT_PROXYTYPE",
            easysrc::PROXY_TYPES,
            easysrc::proxy_type(op.proxy_kind),
            |o| {
                o.proxy.make_mut().map_err(oom)?.kind = op.proxy_kind;
                Ok(())
            },
        )?;
    }
    let user = op.proxy_user.as_deref();
    s.str("CURLOPT_PROXYUSERPWD", user, |o| {
        let Some(pair) = user else {
            return Ok(());
        };
        let set = match o.proxy.make_mut() {
            Ok(proxy) => proxy.set_user_password(Some(pair)),
            Err(OutOfMemory) => Err(options::ProxyUserError::OutOfMemory),
        };
        set.map_err(|e| match e {
            options::ProxyUserError::OutOfMemory => ErrorKind::OutOfMemory,
            options::ProxyUserError::Malformed => ErrorKind::UrlMalformat,
        })
    })?;
    s.long("CURLOPT_HTTPPROXYTUNNEL", i64::from(op.proxytunnel), |o| {
        if op.proxytunnel {
            o.proxy.make_mut().map_err(oom)?.tunnel = true;
        }
        Ok(())
    })?;
    if let Some(pre) = op.preproxy {
        s.str("CURLOPT_PRE_PROXY", Some(pre), |o| {
            o.proxy.make_mut().map_err(oom)?.pre_proxy = Some(copy(pre).map_err(oom)?);
            Ok(())
        })?;
    }
    // One method, in C's order.
    let proxy_auth = if op.proxy_anyauth {
        Some(options::AuthMethods::ANY)
    } else if op.proxy_negotiate {
        Some(options::AuthMethods::NEGOTIATE)
    } else if op.proxy_digest {
        Some(options::AuthMethods::DIGEST)
    } else if op.proxy_basic {
        Some(options::AuthMethods::BASIC)
    } else {
        None
    };
    if let Some(methods) = proxy_auth {
        s.bitmask(
            "CURLOPT_PROXYAUTH",
            easysrc::AUTH,
            easysrc::auth_mask(methods),
            |o| {
                o.proxy.make_mut().map_err(oom)?.auth = options::HttpAuth(claims.auth(methods));
                Ok(())
            },
        )?;
    }
    s.str("CURLOPT_NOPROXY", op.noproxy, |o| {
        if let Some(no) = op.noproxy {
            o.proxy.make_mut().map_err(oom)?.no_proxy = Some(copy(no).map_err(oom)?);
        }
        Ok(())
    })?;
    s.long(
        "CURLOPT_SUPPRESS_CONNECT_HEADERS",
        i64::from(op.suppress_connect_headers),
        |o| {
            if op.suppress_connect_headers {
                o.proxy.make_mut().map_err(oom)?.suppress_connect_headers = true;
            }
            Ok(())
        },
    )?;
    s.str("CURLOPT_PROXY_SERVICE_NAME", op.proxy_service_name, |o| {
        if let Some(name) = op.proxy_service_name {
            o.proxy.make_mut().map_err(oom)?.service = Some(copy(name).map_err(oom)?);
        }
        Ok(())
    })?;
    if op.haproxy_protocol {
        s.long("CURLOPT_HAPROXYPROTOCOL", 1, |o| {
            o.proxy.make_mut().map_err(oom)?.haproxy = true;
            Ok(())
        })?;
    }
    if let Some(ip) = op.haproxy_clientip {
        // As C's library takes it: an address turns the protocol on.
        s.str("CURLOPT_HAPROXY_CLIENT_IP", Some(ip), |o| {
            let p = o.proxy.make_mut().map_err(oom)?;
            p.haproxy = true;
            p.haproxy_client_ip = Some(options::ClientIp::parse(ip));
            Ok(())
        })?;
    }
    proxy_string_setopt(
        s,
        "CURLOPT_PROXY_KEYPASSWD",
        op.tls.proxy.key_password,
        |t| &mut t.key_password,
    )?;
    Ok(())
}

/// Who the transfer is, and its headers (`credentials_and_headers_setopts`).
fn credentials_and_headers(
    s: &mut Setopt<'_>,
    op: &Operation<'_>,
    etag: Option<&[u8]>,
    claims: Claims,
) -> Result<(), ErrorKind> {
    s.str("CURLOPT_XOAUTH2_BEARER", op.bearer, |o| {
        if let Some(token) = op.bearer {
            o.login.make_mut().map_err(oom)?.bearer = Some(ForOrigin::secret(token).map_err(oom)?);
        }
        Ok(())
    })?;
    let (netrc, value) = if op.netrc_optional {
        (options::NetrcMode::Optional, 1)
    } else if op.netrc || op.netrc_file.is_some() {
        (options::NetrcMode::Required, 2)
    } else {
        (options::NetrcMode::Ignored, 0)
    };
    s.enumerated("CURLOPT_NETRC", easysrc::NETRC, value, |o| {
        if netrc != options::NetrcMode::Ignored {
            o.netrc.make_mut().map_err(oom)?.mode = netrc;
        }
        Ok(())
    })?;
    s.str("CURLOPT_NETRC_FILE", op.netrc_file, |o| {
        if let Some(file) = op.netrc_file {
            o.netrc.make_mut().map_err(oom)?.file = Some(copy(file).map_err(oom)?);
        }
        Ok(())
    })?;
    s.str("CURLOPT_LOGIN_OPTIONS", op.login_options, |o| {
        if let Some(given) = op.login_options {
            o.line.make_mut().map_err(oom)?.login_options = Some(copy(given).map_err(oom)?);
        }
        Ok(())
    })?;
    // A user given without a password has had one asked for.
    let user = op.user.as_deref();
    s.str("CURLOPT_USERPWD", user, |o| {
        if let Some(pair) = user {
            let given = options::Login::from_pair(pair).map_err(oom)?;
            let login = o.login.make_mut().map_err(oom)?;
            login.user = given.user;
            login.password = given.password;
        }
        Ok(())
    })?;
    if !op.auth.is_empty() {
        s.bitmask("CURLOPT_HTTPAUTH", easysrc::AUTH, op.auth_mask(), |o| {
            o.http.auth = options::HttpAuth(claims.auth(op.auth));
            Ok(())
        })?;
    }
    // `--json` types the request and accepts JSON, unless the headers
    // say otherwise (`get_args`).
    let json = [
        (&b"Content-Type"[..], &b"Content-Type: application/json"[..]),
        (b"Accept", b"Accept: application/json"),
    ]
    .map(|(name, line)| (op.json && !in_list(&op.headers, name)).then_some(line));
    fn lines<'l>(
        given: &'l [&'l [u8]],
        json: [Option<&'l [u8]>; 2],
        more: Option<&'l [u8]>,
    ) -> impl Iterator<Item = &'l [u8]> {
        let lines = given.iter().copied().chain(json.into_iter().flatten());
        lines.chain(more)
    }
    // The operation's lines alone are one list, made once and shared by
    // its transfers; one with an ETag to compare has a list of its own.
    let own;
    let list = match etag {
        None => op
            .header_list(|| options::UserHeaders::new(lines(&op.headers, json, None)))
            .map_err(oom)?,
        Some(etag) => {
            own = options::UserHeaders::new(lines(&op.headers, json, Some(etag))).map_err(oom)?;
            &own
        }
    };
    s.slist_of("CURLOPT_HTTPHEADER", list.lines(), |o| {
        o.http.headers = list.shared();
        Ok(())
    })?;
    s.str("CURLOPT_REFERER", op.referer, |o| {
        let value = op.referer.map(copy).transpose().map_err(oom)?;
        o.http.custom.set(|g| &mut g.referer, value).map_err(oom)?;
        Ok(())
    })?;
    let default_agent;
    let agent = match op.user_agent {
        Some(agent) => agent,
        None => {
            // `curl/` and the version, made at once.
            let version = curl_core::version::version().version.as_bytes();
            let mut made = Vec::new();
            made.try_reserve_exact(b"curl/".len() + version.len())
                .map_err(OutOfMemory::from)
                .and_then(|()| made.try_extend_from_slice(b"curl/"))
                .and_then(|()| made.try_extend_from_slice(version))
                .map_err(oom)?;
            default_agent = made;
            &default_agent[..]
        }
    };
    s.str("CURLOPT_USERAGENT", Some(agent), |o| {
        o.http.user_agent = Some(copy(agent).map_err(oom)?);
        Ok(())
    })?;
    string_setopt(s, "CURLOPT_KEYPASSWD", op.tls.key_password, |t| {
        &mut t.key_password
    })
}

/// What is transferred, and how (`transfer_setopts`).
fn transfer_setopts(
    s: &mut Setopt<'_>,
    op: &Operation<'_>,
    run: &Shared<'_, '_>,
    config: &Config<'_>,
) -> Result<(), SetFailed> {
    s.long("CURLOPT_NOBODY", i64::from(op.no_body), |o| {
        if op.no_body {
            o.method = Method::Head;
        }
        Ok(())
    })?;
    let fail = op.fail == Fail::WithoutBody;
    s.long("CURLOPT_FAILONERROR", i64::from(fail), |o| {
        o.http.fail_on_error = fail;
        Ok(())
    })?;
    s.str("CURLOPT_REQUEST_TARGET", op.request_target, |o| {
        let value = op.request_target.map(copy).transpose().map_err(oom)?;
        o.http.custom.set(|g| &mut g.target, value).map_err(oom)?;
        Ok(())
    })?;
    s.long("CURLOPT_UPLOAD", i64::from(config.upload), |o| {
        if config.upload {
            o.method = Method::Upload;
        }
        Ok(())
    })?;
    s.long("CURLOPT_DIRLISTONLY", i64::from(op.list_only), |o| {
        if op.list_only {
            o.line.make_mut().map_err(oom)?.list_only = true;
        }
        Ok(())
    })?;
    s.long("CURLOPT_APPEND", i64::from(op.append), |o| {
        if op.append {
            o.line.make_mut().map_err(oom)?.ftp.append = true;
        }
        Ok(())
    })?;
    s.long("CURLOPT_TRANSFERTEXT", i64::from(op.use_ascii), |o| {
        if op.use_ascii {
            o.line.make_mut().map_err(oom)?.ftp.ascii = true;
        }
        Ok(())
    })?;
    s.str("CURLOPT_RANGE", op.range.as_deref(), |o| {
        o.range = op.range.as_deref().map(copy).transpose().map_err(oom)?;
        Ok(())
    })?;
    s.ptr("CURLOPT_ERRORBUFFER", easysrc::Pointer::Object, nothing)?;
    s.long("CURLOPT_TIMEOUT_MS", long(op.timeout_ms), |o| {
        o.limits.total = TimeLimit::from_millis(op.timeout_ms);
        Ok(())
    })?;
    // `setopt_post`, after `check_post_resume`: data is not resumed, and
    // C says so itself.
    let resumed = match op.resume {
        Some(Resume::FromOutput) => true,
        Some(Resume::At(n)) => n > 0,
        None => false,
    };
    if matches!(config.method, tool::Method::Post | tool::Method::Mime) && resumed {
        run.msgs.error(&[b"(43) HTTP upload cannot be resumed"]);
        return Err(SetFailed::Said(ErrorKind::BadFunctionArgument));
    }
    if let Some(post) = config.post {
        s.postfields(post, |o| {
            o.method = Method::Post;
            let body = copy(post).map_err(oom)?;
            o.upload = options::UploadSource::Bytes(TryArc::try_new(body).map_err(oom)?);
            Ok(())
        })?;
        s.offt(
            "CURLOPT_POSTFIELDSIZE_LARGE",
            long(post.len() as u64),
            nothing,
        )?;
    } else if let (Some(form), tool::Method::Mime) = (&op.form, config.method) {
        // The tree is made for this transfer as it is set, so a file it
        // cannot read fails it after the options before it are written
        // (`tool2curlmime`).
        let tree = TryArc::try_new(form.mime(&run.msgs)?).map_err(oom)?;
        s.mimepost(form, |o| {
            o.method = Method::Post;
            let tree = curl_core::mime::Fixed::new(tree);
            o.upload = options::UploadSource::Mime(Handler::mime(tree).map_err(oom)?);
            Ok(())
        })?;
    }
    if op.form_escape {
        s.long("CURLOPT_MIME_OPTIONS", 1, |o| {
            o.mime.make_mut().map_err(oom)?.form_escape = true;
            Ok(())
        })?;
    }
    s.long("CURLOPT_LOW_SPEED_LIMIT", long(op.low_speed_limit), nothing)?;
    s.long("CURLOPT_LOW_SPEED_TIME", long(op.low_speed_time), |o| {
        o.flow
            .set(
                |g| &mut g.low_speed,
                low_speed(op.low_speed_limit, op.low_speed_time),
            )
            .map_err(oom)?;
        Ok(())
    })?;
    s.offt("CURLOPT_MAX_SEND_SPEED_LARGE", long(op.limit_rate), |o| {
        o.flow
            .set(|g| &mut g.max_send_speed, NonZeroU64::new(op.limit_rate))
            .map_err(oom)?;
        Ok(())
    })?;
    s.offt("CURLOPT_MAX_RECV_SPEED_LARGE", long(op.limit_rate), |o| {
        o.flow
            .set(|g| &mut g.max_recv_speed, NonZeroU64::new(op.limit_rate))
            .map_err(oom)?;
        Ok(())
    })?;
    // An upload resumed where the peer's file ends is -1.
    let resume_from = match config.resume {
        None => 0,
        Some(options::Resume::At(n)) => long(n.get()),
        Some(options::Resume::AtEnd) => -1,
    };
    s.offt("CURLOPT_RESUME_FROM_LARGE", resume_from, |o| {
        o.resume = config.resume;
        Ok(())
    })?;
    if op.path_as_is {
        s.long("CURLOPT_PATH_AS_IS", 1, |o| {
            o.url_rules.path_as_is = true;
            Ok(())
        })?;
    }
    if op.no_body || op.remote_time {
        s.long("CURLOPT_FILETIME", 1, |o| {
            o.filetime = true;
            Ok(())
        })?;
    }
    s.long("CURLOPT_CRLF", i64::from(op.crlf), |o| {
        o.crlf = op.crlf;
        Ok(())
    })?;
    // Each list with the option it sets.
    type Quotes = fn(&mut options::Line) -> &mut options::Lines;
    let quotes: [(&str, _, Quotes); 3] = [
        ("CURLOPT_QUOTE", &op.quote, |l| &mut l.quote),
        ("CURLOPT_POSTQUOTE", &op.postquote, |l| &mut l.postquote),
        ("CURLOPT_PREQUOTE", &op.prequote, |l| &mut l.prequote),
    ];
    for (name, list, to) in quotes {
        s.slist(name, list, |o| {
            if list.is_empty() {
                return Ok(());
            }
            let line = o.line.make_mut().map_err(oom)?;
            to(line).set(list.iter().copied()).map_err(oom)
        })?;
    }
    let (set, condition, time) = match op.time_cond {
        None => (None, 0, 0),
        Some(tool::TimeCond::Unreadable) => (None, 0, -1),
        Some(tool::TimeCond::Set(c)) => (
            Some(c),
            match c.when {
                options::Condition::ModifiedSince => 1,
                options::Condition::UnmodifiedSince => 2,
                options::Condition::LastModified => 3,
            },
            c.time,
        ),
    };
    s.enumerated(
        "CURLOPT_TIMECONDITION",
        easysrc::TIME_CONDITIONS,
        condition,
        |o| {
            o.time_condition = set;
            Ok(())
        },
    )?;
    s.offt("CURLOPT_TIMEVALUE_LARGE", time, nothing)?;
    s.str("CURLOPT_CUSTOMREQUEST", op.custom_request, |o| {
        let value = op.custom_request.map(copy).transpose().map_err(oom)?;
        o.http.custom.set(|g| &mut g.method, value).map_err(oom)?;
        Ok(())
    })?;
    // `customrequest_helper`.
    if let Some(custom) = op.custom_request {
        let implied = config.method.implied();
        if custom.eq_ignore_ascii_case(implied) {
            run.msgs.note(&[
                b"Unnecessary use of -X or --request, ",
                implied,
                b" is already inferred.",
            ]);
        } else if custom.eq_ignore_ascii_case(b"head") {
            run.msgs.warn(&[
                b"Setting custom HTTP method to HEAD with -X/--request may not work the way \
                  you want. Consider using -I/--head instead.",
            ]);
        }
    }
    Ok(())
}

/// The speed `--speed-limit` and `--speed-time` ask a transfer to keep
/// up, if both are set. A time longer than the library keeps, some 18
/// hours, is taken as that.
fn low_speed(limit: u64, time: u64) -> Option<options::LowSpeed> {
    Some(options::LowSpeed {
        limit: NonZeroU64::new(limit)?,
        time: NonZeroU16::new(u16::try_from(time).unwrap_or(u16::MAX))?,
    })
}

/// Reads of 100 KiB, or of a receive rate `limit_rate` under that, so a
/// limited transfer reads no more than it may at once (`buffersize`).
fn buffer_size(limit_rate: u64) -> u64 {
    match limit_rate {
        rate @ 1..TOOL_BUFFER => rate,
        _ => TOOL_BUFFER,
    }
}

/// The options only a URL the tool takes for HTTP's is given
/// (`http_setopts`, `cookie_setopts`).
/// What only FTP takes (`ftp_setopts`).
/// The SSH options, for any URL if the library speaks SCP or SFTP
/// (`ssh_setopts`): the key files (the private key `--key`, as TLS's),
/// the host key's fingerprints, compression, and unless `--insecure` the
/// known-hosts file, the user's if none is given.
fn ssh_setopts(s: &mut Setopt<'_>, op: &Operation<'_>) -> Result<(), ErrorKind> {
    let ssh = curl_core::version::version()
        .protocols
        .iter()
        .any(|p| matches!(p, Protocol::Scp | Protocol::Sftp));
    if !ssh {
        return Ok(());
    }
    let string = |s: &mut Setopt<'_>,
                  name: &'static str,
                  value: Option<&[u8]>,
                  field: fn(&mut options::Ssh) -> &mut Option<Vec<u8>>|
     -> Result<(), ErrorKind> {
        let Some(value) = value else {
            return Ok(());
        };
        s.str(name, Some(value), |o| {
            let value = copy(easysrc::c_string(value)).map_err(oom)?;
            *field(o.ssh.make_mut().map_err(oom)?) = Some(value);
            Ok(())
        })
    };
    string(s, "CURLOPT_SSH_PRIVATE_KEYFILE", op.tls.key, |g| {
        &mut g.private_key
    })?;
    string(s, "CURLOPT_SSH_PUBLIC_KEYFILE", op.pubkey, |g| {
        &mut g.public_key
    })?;
    string(s, "CURLOPT_SSH_HOST_PUBLIC_KEY_MD5", op.hostpubmd5, |g| {
        &mut g.host_key_md5
    })?;
    string(
        s,
        "CURLOPT_SSH_HOST_PUBLIC_KEY_SHA256",
        op.hostpubsha256,
        |g| &mut g.host_key_sha256,
    )?;
    if op.ssh_compression {
        s.long("CURLOPT_SSH_COMPRESSION", 1, |o| {
            o.ssh.make_mut().map_err(oom)?.compression = true;
            Ok(())
        })?;
    }
    if op.tls.insecure {
        return Ok(());
    }
    // Worked out by the first transfer that needs it and kept for the
    // next, as C keeps any it sets; each sets the one kept, copied once,
    // as the option is.
    if op.knownhosts.is_none() && op.knownhosts_default.borrow().is_none() {
        let path = crate::config::find_known_hosts(
            |var| curl_os::env::var(var.as_bytes()),
            crate::config::user_database_home,
            crate::config::readable,
        )
        .map_err(oom)?;
        let checked = [op.hostpubmd5.is_some(), op.hostpubsha256.is_some()];
        let home = curl_os::env::var(b"HOME").map_err(oom)?;
        let found = known_hosts_default(path, checked, home.as_deref()).map_err(oom)?;
        if found.is_some() {
            *op.knownhosts_default.borrow_mut() = found;
        }
    }
    let kept = op.knownhosts_default.borrow();
    let known = op.knownhosts.or(kept.as_deref());
    string(s, "CURLOPT_SSH_KNOWNHOSTS", known, |g| &mut g.known_hosts)
}

/// The known-hosts file when none is given: the user's one `found`, else
/// one under `home` that might do when the host is checked by neither
/// fingerprint (`checked`: MD5, SHA-256), else none (`ssh_setopts`). Its
/// parts are joined with `DIR_CHAR`, a backslash on Windows.
fn known_hosts_default(
    found: Option<Vec<u8>>,
    checked: [bool; 2],
    home: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, OutOfMemory> {
    if found.is_some() || checked.contains(&true) {
        return Ok(found);
    }
    let mut path = Vec::new();
    let sep = crate::config::DIR_CHAR;
    for part in [home.unwrap_or_default(), sep, b".ssh", sep, b"known_hosts"] {
        path.try_extend_from_slice(part)?;
    }
    Ok(Some(path))
}

fn ftp_setopts(s: &mut Setopt<'_>, op: &Operation<'_>) -> Result<(), ErrorKind> {
    s.str("CURLOPT_FTPPORT", op.ftp_port, |o| {
        if let Some(port) = op.ftp_port {
            o.line.make_mut().map_err(oom)?.ftp.port = Some(copy(port).map_err(oom)?);
        }
        Ok(())
    })?;
    if op.disable_epsv {
        s.long("CURLOPT_FTP_USE_EPSV", 0, |o| {
            o.line.make_mut().map_err(oom)?.ftp.use_epsv = false;
            Ok(())
        })?;
    }
    if op.disable_eprt {
        s.long("CURLOPT_FTP_USE_EPRT", 0, |o| {
            o.line.make_mut().map_err(oom)?.ftp.use_eprt = false;
            Ok(())
        })?;
    }
    if op.ftp_ssl_ccc {
        // Said as the mode it sets.
        let (ccc, said) = match op.ftp_ssl_ccc_mode {
            2 => (options::Ccc::Active, 2),
            _ => (options::Ccc::Passive, 1),
        };
        s.enumerated("CURLOPT_FTP_SSL_CCC", easysrc::FTP_SSL_CCC, said, |o| {
            o.line.make_mut().map_err(oom)?.ftp.ssl_ccc = ccc;
            Ok(())
        })?;
    }
    s.str("CURLOPT_FTP_ACCOUNT", op.ftp_account, |o| {
        if let Some(account) = op.ftp_account {
            o.line.make_mut().map_err(oom)?.ftp.account =
                Some(ForOrigin::new(copy(account).map_err(oom)?));
        }
        Ok(())
    })?;
    let skip = !op.ftp_no_skip_ip;
    s.long("CURLOPT_FTP_SKIP_PASV_IP", i64::from(skip), |o| {
        if !skip {
            o.line.make_mut().map_err(oom)?.ftp.skip_pasv_ip = false;
        }
        Ok(())
    })?;
    s.long("CURLOPT_FTP_FILEMETHOD", op.ftp_method, |o| {
        let method = match op.ftp_method {
            2 => options::FtpMethod::NoCwd,
            3 => options::FtpMethod::SingleCwd,
            _ => options::FtpMethod::MultiCwd,
        };
        if method != options::FtpMethod::MultiCwd {
            o.line.make_mut().map_err(oom)?.ftp.method = method;
        }
        Ok(())
    })?;
    s.str(
        "CURLOPT_FTP_ALTERNATIVE_TO_USER",
        op.ftp_alternative_to_user,
        |o| {
            if let Some(alt) = op.ftp_alternative_to_user {
                o.line.make_mut().map_err(oom)?.ftp.alternative_to_user =
                    Some(ForOrigin::new(copy(alt).map_err(oom)?));
            }
            Ok(())
        },
    )?;
    if op.ftp_pret {
        s.long("CURLOPT_FTP_USE_PRET", 1, |o| {
            o.line.make_mut().map_err(oom)?.ftp.use_pret = true;
            Ok(())
        })?;
    }
    Ok(())
}

fn http_setopts(
    s: &mut Setopt<'_>,
    op: &Operation<'_>,
    tls: bool,
    msgs: &Messages,
) -> Result<(), ErrorKind> {
    let follow = match op.follow {
        options::Follow::No => 0,
        options::Follow::All => 1,
        options::Follow::ObeyCode => 2,
        options::Follow::FirstOnly => 3,
    };
    s.long("CURLOPT_FOLLOWLOCATION", follow, |o| {
        o.http.follow = op.follow;
        Ok(())
    })?;
    s.long(
        "CURLOPT_UNRESTRICTED_AUTH",
        i64::from(op.unrestricted_auth),
        |o| {
            o.http.unrestricted_auth = op.unrestricted_auth;
            Ok(())
        },
    )?;
    // As `CURLOPT_AWS_SIGV4` takes it, after the methods: given, it is
    // the one method; not, it is none of them.
    s.str("CURLOPT_AWS_SIGV4", op.aws_sigv4, |o| {
        let http = &mut o.http;
        http.signing
            .set(
                |g| &mut g.aws_sigv4,
                op.aws_sigv4.map(copy).transpose().map_err(oom)?,
            )
            .map_err(oom)?;
        http.auth.0 = match op.aws_sigv4 {
            Some(_) => options::AuthMethods::AWS_SIGV4,
            None => http.auth.0 & !options::AuthMethods::AWS_SIGV4,
        };
        Ok(())
    })?;
    message_signature(s, op.httpsig, msgs)?;
    s.long("CURLOPT_AUTOREFERER", i64::from(op.auto_referer), |o| {
        o.http.auto_referer = op.auto_referer;
        Ok(())
    })?;
    if !op.proxy_headers.is_empty() {
        s.slist("CURLOPT_PROXYHEADER", &op.proxy_headers, |o| {
            o.proxy.make_mut().map_err(oom)?.headers =
                op.proxy_header_list().map_err(oom)?.shared();
            Ok(())
        })?;
    }
    // As `CURLOPT_MAXREDIRS` takes it: -1 no limit, at most 32767.
    let max_redirs = op.max_redirs.unwrap_or(50);
    s.long("CURLOPT_MAXREDIRS", max_redirs, |o| {
        o.http.max_redirects = match max_redirs {
            -1 => options::MaxRedirects::UNLIMITED,
            n => options::MaxRedirects::clamped(u64::try_from(n).unwrap_or(0)),
        };
        Ok(())
    })?;
    if let Some(version) = op.http_version {
        let (version, value) = match version {
            HttpVersion::Http10 => (options::HttpVersion::Http10, easysrc::CURL_HTTP_VERSION_1_0),
            HttpVersion::Http11 => (options::HttpVersion::Http11, easysrc::CURL_HTTP_VERSION_1_1),
            HttpVersion::Http2 => (options::HttpVersion::Http2, easysrc::CURL_HTTP_VERSION_2_0),
            HttpVersion::Http2Prior => (
                options::HttpVersion::Http2Prior,
                easysrc::CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE,
            ),
            HttpVersion::Http3 => (options::HttpVersion::Http3, easysrc::CURL_HTTP_VERSION_3),
            HttpVersion::Http3Only => (
                options::HttpVersion::Http3Only,
                easysrc::CURL_HTTP_VERSION_3ONLY,
            ),
        };
        s.enumerated("CURLOPT_HTTP_VERSION", easysrc::HTTP_VERSIONS, value, |o| {
            o.http.version = version;
            Ok(())
        })?;
    }
    let redir = op.post_redirect;
    let mask =
        i64::from(redir.post301) | i64::from(redir.post302) << 1 | i64::from(redir.post303) << 2;
    s.long("CURLOPT_POSTREDIR", mask, |o| {
        o.http.post_redirect = redir;
        Ok(())
    })?;
    if op.compressed {
        s.str("CURLOPT_ACCEPT_ENCODING", Some(b""), |o| {
            o.http.accept_encoding = Some(curl_core::coding::AcceptEncoding::All);
            Ok(())
        })?;
    }
    if op.tr_encoding {
        s.long("CURLOPT_TRANSFER_ENCODING", 1, |o| {
            o.http.transfer_encoding = true;
            Ok(())
        })?;
    }
    s.long("CURLOPT_HTTP09_ALLOWED", i64::from(op.http09), |o| {
        o.http.allow_09 = op.http09;
        Ok(())
    })?;
    if let Some(file) = op.alt_svc {
        s.str_handle("CURLOPT_ALTSVC", Some(file), |e| {
            e.add_alt_svc_file(Some(file)).map_err(|e| match e {
                curl_core::hsts::LoadError::OutOfMemory => ErrorKind::OutOfMemory,
                curl_core::hsts::LoadError::Read => ErrorKind::ReadError,
                curl_core::hsts::LoadError::TooLarge => ErrorKind::TooLarge,
            })
        })?;
    }
    if op.expect100_timeout_ms > 0 {
        let ms = op.expect100_timeout_ms;
        s.long("CURLOPT_EXPECT_100_TIMEOUT_MS", long(ms), |o| {
            o.http.continue_wait = options::ContinueWait::clamped(ms);
            Ok(())
        })?;
    }
    // `cookie_setopts`. The cookie options are made only where one is
    // given, as C's library keeps none it is not given.
    if let Some(send) = joined_cookies(&op.cookies, msgs)? {
        s.str("CURLOPT_COOKIE", Some(&send), |o| {
            o.http.cookies.make_mut().map_err(oom)?.send = Some(copy(&send).map_err(oom)?);
            Ok(())
        })?;
    }
    for &file in &op.cookie_files {
        s.str("CURLOPT_COOKIEFILE", Some(file), |o| {
            o.http
                .cookies
                .make_mut()
                .map_err(oom)?
                .files
                .push(file)
                .map_err(oom)
        })?;
    }
    s.str("CURLOPT_COOKIEJAR", op.cookie_jar, |o| {
        if let Some(jar) = op.cookie_jar {
            let jar = copy(jar).map_err(oom)?;
            o.http
                .cookies
                .make_mut()
                .map_err(oom)?
                .set_save_to(Some(jar));
        }
        Ok(())
    })?;
    s.long("CURLOPT_COOKIESESSION", i64::from(op.cookie_session), |o| {
        if op.cookie_session {
            o.http.cookies.make_mut().map_err(oom)?.new_session = true;
        }
        Ok(())
    })?;
    // The headers for the origin are kept from a proxy that tunnels, as
    // the library does unless told otherwise.
    if (op.proxy.is_some() || !op.proxy_headers.is_empty()) && (tls || op.proxytunnel) {
        s.long("CURLOPT_HEADEROPT", 1, nothing)?;
    }
    Ok(())
}

/// What an HTTP message signature signs with, if any of it is given, as
/// `httpsig_setopts` sets it after the other HTTP options: the key and
/// its name required, the algorithm Ed25519 unless given, and the key
/// read from a file for `@` and its name. What is wrong is said here.
fn message_signature(
    s: &mut Setopt<'_>,
    given: Httpsig<'_>,
    msgs: &Messages,
) -> Result<(), ErrorKind> {
    use options::SignatureAlgorithm as A;
    if given == Httpsig::default() {
        return Ok(());
    }
    let Some(key) = given.key else {
        msgs.error(&[b"--httpsig-key is required"]);
        return Err(ErrorKind::FailedInit);
    };
    let Some(key_id) = given.key_id else {
        msgs.error(&[b"--httpsig-keyid is required"]);
        return Err(ErrorKind::FailedInit);
    };
    let (algorithm, value) = match given.algorithm {
        None => (A::Ed25519, 1),
        Some(name) if name.eq_ignore_ascii_case(b"ed25519") => (A::Ed25519, 1),
        Some(name) if name.eq_ignore_ascii_case(b"hmac-sha256") => (A::HmacSha256, 2),
        Some(name) => {
            msgs.error(&[b"--httpsig-algo: unsupported algorithm '", name, b"'"]);
            return Err(ErrorKind::FailedInit);
        }
    };
    s.long("CURLOPT_HTTPSIG_ALGORITHM", value, |o| {
        o.http.auth.0 = options::AuthMethods::HTTPSIG;
        o.http.signing.make_mut().map_err(oom)?.message.algorithm = Some(algorithm);
        Ok(())
    })?;
    s.str("CURLOPT_HTTPSIG_HEADERS", given.components, |o| {
        o.http.signing.make_mut().map_err(oom)?.message.components =
            given.components.map(copy).transpose().map_err(oom)?;
        Ok(())
    })?;
    s.str("CURLOPT_HTTPSIG_KEYID", Some(key_id), |o| {
        o.http.signing.make_mut().map_err(oom)?.message.key_id = Some(copy(key_id).map_err(oom)?);
        Ok(())
    })?;
    let key = match key.split_first() {
        Some((b'@', file)) => {
            // C opens `-` as a file of that name.
            let path: &[u8] = if file == b"-" { b"./-" } else { file };
            match crate::slurp::read(path, crate::slurp::As::Text, Mode::TEXT) {
                Ok(hex) if hex.is_empty() => {
                    msgs.error(&[b"httpsig: key file '", file, b"' is empty"]);
                    return Err(ErrorKind::BadFunctionArgument);
                }
                Ok(hex) => hex,
                Err(crate::slurp::ReadFailed::Open) => {
                    msgs.error(&[b"httpsig: cannot open key file '", file, b"'"]);
                    return Err(ErrorKind::ReadError);
                }
                Err(crate::slurp::ReadFailed::Read) => {
                    msgs.error(&[b"httpsig: cannot read key file '", file, b"'"]);
                    return Err(ErrorKind::ReadError);
                }
                Err(crate::slurp::ReadFailed::OutOfMemory) => {
                    return Err(ErrorKind::OutOfMemory);
                }
            }
        }
        Some(_) => copy(key).map_err(oom)?,
        None => {
            msgs.error(&[b"httpsig: key is empty"]);
            return Err(ErrorKind::BadFunctionArgument);
        }
    };
    s.str("CURLOPT_HTTPSIG_KEY", Some(&key), |o| {
        o.http.signing.make_mut().map_err(oom)?.message.key = Some(copy(&key).map_err(oom)?);
        Ok(())
    })
}

/// `bytes`, owned.
fn copy(bytes: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut owned = Vec::new();
    owned.try_extend_from_slice(bytes)?;
    Ok(owned)
}

/// What is done after a transfer, run or skipped, whatever its result
/// (`post_per_transfer`): its result reported, its output finished, its
/// `--write-out` written. Gives the result as it ends up.
fn finish(
    op: &Operation<'_>,
    run: &Shared<'_, '_>,
    url: Given<'_>,
    easy: &Easy,
    out: &output::Output,
    bar: Option<&Bar>,
    End { how, retries }: End,
) -> Result<(), ErrorKind> {
    let msgs = run.msgs;
    let mut skipped = Ok(());
    let result = match how {
        Ended::Ran(result) => {
            let result = settle(op, run, url.text, easy, out, result, Told::Not);
            Some(result)
        }
        Ended::Said(e) => {
            let result = settle(op, run, url.text, easy, out, Err(e), Told::Already);
            Some(result)
        }
        Ended::Settled(result) => Some(result),
        Ended::Skipped(result) => {
            skipped = result;
            None
        }
    };
    // The output is closed once there is no retrying (`post_close_output`).
    let result = match result {
        Some(result) => {
            // The bar's line ends once the transfer does.
            if bar.is_some_and(Bar::shown) {
                // Nowhere to report a failed write, as in C.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a failed write has nowhere to be reported"
                )]
                let _ = std::io::Write::write_all(&mut crate::stderr::Stderr, b"\n");
            }
            let mut stream = out.stream();
            let mut result = result;
            // A successful transfer that wrote nothing still leaves its
            // output file, empty, unless a time condition kept the file
            // from coming or the server answered 304: then the file is not
            // even replaced. Made once no attempt is to follow, so that one
            // retried empties no file a later attempt may not name.
            // The body of a response that was to be tried again goes to it
            // too, however the transfer ended.
            let made = result.is_ok() && !easy.report().condition_unmet();
            let held = stream.holds_body();
            if (made || held) && !stream.create_at_end() {
                result = result.and(Err(ErrorKind::WriteError));
            }
            if held && result.is_ok() {
                store_origin(op, run, url.text, easy, &stream);
            }
            let opened = stream.is_open_file();
            // The time is set through the file this transfer opened, before
            // it closes; C sets it by name after a close that succeeded
            // (`post_close_output`).
            let dated = match easy.report().filetime() {
                Some(t) if result.is_ok() && op.remote_time => stream.date(t).map(|r| (t, r)),
                _ => None,
            };
            let closed = stream.close();
            if closed.is_err() && result.is_ok() {
                let kind = ErrorKind::WriteError;
                // C's text, with its prefix twice.
                if let Ok(why) = try_format(format_args!(
                    "curl: ({}) Failed writing body",
                    exit_code(kind)
                )) {
                    msgs.error(&[why.as_bytes()]);
                }
                result = Err(kind);
            }
            // A file this transfer opened goes if it failed, unless its
            // name names another file by now or another transfer of the
            // run took it back.
            if opened
                && result.is_err()
                && op.remove_on_error
                && stream.removable()
                && let Some(name) = stream.file_name()
            {
                remove_partial(name, msgs);
            }
            if result.is_ok()
                && let Some((t, Err(e))) = dated
                && let Some(name) = stream.file_name()
            {
                file_time_failed(name, t, &e, msgs);
            }
            // The ETag is written once the transfer has succeeded and its
            // output closed (`post_etag_save`).
            if result.is_ok()
                && let Ok(closed) = &closed
                && let Some(save) = stream.etag_save.as_mut()
                && save.commit(closed, easy.report().redirects()).is_err()
            {
                msgs.error(&[b"Failed writing etag"]);
                result = Err(ErrorKind::WriteError);
            }
            result
        }
        None => skipped,
    };
    if let Some(format) = &op.write_out {
        let stream = out.stream();
        let facts = Facts {
            result,
            url: url.text,
            urlnum: url.num,
            num_headers: stream.num_headers(),
            num_retries: retries,
            filename: stream.file_name(),
            method: easy.effective_method(),
            report: easy.report(),
            server_named: Some(&run.server_named),
            path_as_is: op.path_as_is,
            default_protocol: op.default_protocol.map(|d| d.given),
        };
        write_out::write(format.bytes(), &facts, run.stdout);
    }
    // The header dump's file closes after the write-out, its close not
    // looked at, as C's is not (`post_per_transfer`).
    crate::stdio::Closed::ignored_as_c(out.stream().close_dump());
    result
}

/// How a failure's reason is told.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Told<'w> {
    /// Not yet: the transfer's reason is.
    Not,
    /// By the tool, already (C's `synthetic_error`).
    Already,
    /// As this, in place of the transfer's (C's tool writing the error
    /// buffer).
    As(&'w [u8]),
    /// By the kind's own text, the transfer's reason cleared (C's tool
    /// emptying the error buffer).
    Kind,
}

/// What follows a failed verification's error line (`CURL_CA_CERT_ERRORMSG`).
const CA_CERT_ERROR: &[u8] = b"More details here: https://curl.se/docs/sslcerts.html\n\n\
curl failed to verify the legitimacy of the server and therefore could not\n\
establish a secure connection to it. To learn more about this situation and\n\
how to fix it, please visit the webpage mentioned above.\n";

/// What one attempt's `result` comes to (`post_check_result`,
/// `post_output_handling`): its failure said, a failing response with
/// `--fail-with-body` made one, where the file of `url` came from stored
/// with it, an output file that got nothing created, and standard output
/// flushed.
fn settle(
    op: &Operation<'_>,
    run: &Shared<'_, '_>,
    url: &[u8],
    easy: &Easy,
    out: &output::Output,
    mut result: Result<(), ErrorKind>,
    told: Told<'_>,
) -> Result<(), ErrorKind> {
    let msgs = run.msgs;
    // The transfer's reason, or the kind's, unless the tool said its own.
    if let Err(e) = result
        && told != Told::Already
        && let Ok(code) = try_format(format_args!("curl: ({}) ", exit_code(e)))
    {
        let why = match told {
            Told::As(why) => Some(why),
            Told::Kind => None,
            Told::Not | Told::Already => easy.report().failure(),
        };
        match why {
            Some(why) => msgs.error_line(&[code.as_bytes(), why, b"\n"]),
            None => {
                if let Ok(why) = try_format(format_args!("{e}\n")) {
                    msgs.error_line(&[code.as_bytes(), why.as_bytes()]);
                }
            }
        }
        if e == ErrorKind::PeerFailedVerification {
            msgs.error_line(&[CA_CERT_ERROR]);
        }
    }
    // `--fail-with-body` fails an error response once its body is
    // written, unless a failure was reported already.
    let reported = result.is_err() && (!msgs.silent || msgs.show_error);
    if !reported
        && op.fail == Fail::WithBody
        && let Some(status) = easy.report().response_code().filter(|&s| s >= 400)
    {
        let kind = ErrorKind::HttpReturnedError;
        if let Ok(line) = try_format(format_args!(
            "curl: ({}) The requested URL returned error: {status}\n",
            exit_code(kind)
        )) {
            msgs.error_line(&[line.as_bytes()]);
        }
        result = Err(kind);
    }
    let mut stream = out.stream();
    if result.is_ok() {
        store_origin(op, run, url, easy, &stream);
    }
    // Standard output is flushed here; a file, when it is closed.
    if stream.to_stdout() && stream.flush().is_err() && result.is_ok() {
        msgs.error(&[b"Failed writing body"]);
        result = Err(ErrorKind::WriteError);
    }
    result
}

/// `--xattr`, for a file the transfer opened: where the file of `url` came
/// from, stored with it. A failure is warned of.
fn store_origin(
    op: &Operation<'_>,
    run: &Shared<'_, '_>,
    url: &[u8],
    easy: &Easy,
    stream: &output::Stream,
) {
    let name = stream.file_name().unwrap_or_default();
    if op.xattr
        && let Some(file) = stream.open_file()
        && let Err(e) = crate::xattr::write(file, name, url, easy.report(), run.stdout)
    {
        run.msgs.warn(&[
            b"Error setting extended attributes on '",
            name,
            b"': ",
            os_message(&e).as_bytes(),
        ]);
    }
}

/// Remove the output file `name` a failed transfer wrote
/// (`--remove-on-error`), if it is a regular file: said in a note, or
/// warned of if it is not removed.
fn remove_partial(name: &[u8], msgs: Messages) {
    if !fs::with_c_name(name, fs::stat).is_ok_and(|m| m.is_file()) {
        msgs.warn(&[b"Skipping removal; not a regular file: ", name]);
    } else if fs::with_c_name(name, fs::remove).is_ok() {
        msgs.note(&[b"Removed output file: ", name]);
    } else {
        msgs.warn(&[b"Failed removing: ", name]);
    }
}

/// Warn that `name` could not be given the modification and access time
/// `t`, seconds after the epoch, for `e` (`setfiletime`): a failure is
/// only warned about.
fn file_time_failed(name: &[u8], t: i64, e: &std::io::Error, msgs: Messages) {
    let reason = os_message(e);
    if let Ok(number) = try_format(format_args!("{t}")) {
        msgs.warn(&[
            b"Failed to set filetime ",
            number.as_bytes(),
            b" on '",
            name,
            b"': ",
            reason.as_bytes(),
        ]);
    }
}

/// Whether the transfer has output to show (`output_expected`): any
/// download, and an upload over HTTP.
fn output_expected(url: &[u8], upload: bool) -> bool {
    let prefixed = |p: &[u8]| url.len() >= p.len() && url[..p.len()].eq_ignore_ascii_case(p);
    !upload || prefixed(b"http://") || prefixed(b"https://")
}

/// Whether the resolver's threads are left running as the tool exits,
/// rather than waited for: always, but in the debug test build only when
/// `CURL_QUICK_EXIT` is set (`config2setopts`, `parallel_transfers`).
pub(crate) fn quick_exit() -> bool {
    if cfg!(feature = "debug-hooks") {
        return curl_os::env::is_set(b"CURL_QUICK_EXIT");
    }
    true
}

/// Whether standard output is a terminal, as `isatty` tells it: on
/// Windows any character device, `NUL` among them, and no pipe. The debug
/// test build takes `CURL_ISATTY` to say it is (`stream_isatty`).
fn stdout_is_terminal() -> bool {
    #[cfg(feature = "debug-hooks")]
    if curl_os::env::is_set(b"CURL_ISATTY") {
        return true;
    }
    #[cfg(unix)]
    return std::io::stdout().is_terminal();
    #[cfg(windows)]
    return curl_os::terminal::is_character_device(std::os::windows::io::AsHandle::as_handle(
        &std::io::stdout(),
    ));
}

/// `url` with the name of `file`, the file it uploads, added to its path,
/// if the path ends without a name of its own and there is no query
/// (`add_file_name_to_url`): the name is what `file` has after its last
/// slash or backslash, URL-encoded.
fn with_file_name(url: &[u8], file: &[u8]) -> Result<Option<Vec<u8>>, ErrorKind> {
    let parse = ParseOptions {
        guess_scheme: true,
        non_support_scheme: true,
        ..ParseOptions::NONE
    };
    let mut url = Url::parse(url, parse).map_err(url_error)?;
    let path = url.get(Part::Path, GetOptions::NONE).map_err(url_error)?;
    match url.get(Part::Query, GetOptions::NONE) {
        Ok(_) => return Ok(None),
        Err(UrlErrorKind::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
        Err(_) => {}
    }
    let slash = path.iter().rposition(|&b| b == b'/');
    if slash.is_some_and(|at| at + 1 < path.len()) {
        return Ok(None);
    }
    let after = file.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
    let name = match file[after..].iter().rposition(|&b| b == b'\\') {
        Some(at) => &file[after + at + 1..],
        None => &file[after..],
    };
    let oom = |OutOfMemory| ErrorKind::OutOfMemory;
    let name = curl_core::url::escape(name).map_err(oom)?;
    let mut new_path = Vec::new();
    new_path.try_extend_from_slice(&path).map_err(oom)?;
    if slash.is_none() {
        new_path.try_push(b'/').map_err(oom)?;
    }
    new_path.try_extend_from_slice(&name).map_err(oom)?;
    url.set(Part::Path, Some(&new_path), SetOptions::NONE)
        .map_err(url_error)?;
    let shown = GetOptions {
        default_scheme: true,
        no_guess_scheme: true,
        ..GetOptions::NONE
    };
    url.get(Part::Url, shown).map(Some).map_err(url_error)
}

/// Make standard output binary for a body written to it, or none,
/// unless `--use-ascii` asks for text (`CURL_BINMODE`). Its mutants change
/// nothing on Unix, where cargo-mutants runs and the mode is
/// nothing; on Windows the text-mode tests check it.
#[mutants::skip]
fn binary_stdout(op: &Operation<'_>, to_stdout: bool, output: Output<'_>) {
    if (to_stdout || output == Output::Null) && !op.use_ascii {
        fs::set_binary(fs::Std::Out);
    }
}

/// The file `-o`'s `name` names (`glob_match_url`): with the URL's and
/// the upload's patterns read, and on Windows made fit, a path and a
/// device left as they are. How the transfer ends if it cannot be had.
fn given_name(name: &[u8], names: Names<'_>, msgs: &Messages) -> Result<Vec<u8>, Ended> {
    let made = match names.url.output_name(name, names.upload) {
        Ok(made) => made,
        Err(e) => {
            if e.show(name, msgs) {
                return Err(Ended::Said(e.kind));
            }
            msgs.warn(&[b"bad output glob"]);
            return Err(Ended::Ran(Err(e.kind)));
        }
    };
    let name = match sanitize::for_windows(made, Allow::EVERYTHING) {
        Ok(name) => name,
        Err(Unfit::OutOfMemory) => return Err(Ended::Ran(Err(ErrorKind::OutOfMemory))),
        Err(Unfit::InvalidPath) => {
            msgs.warn(&[b"bad output filename"]);
            return Err(Ended::Ran(Err(ErrorKind::BadFunctionArgument)));
        }
    };
    if name.is_empty() {
        msgs.warn(&[b"output glob produces empty string"]);
        return Err(Ended::Ran(Err(ErrorKind::WriteError)));
    }
    Ok(name)
}

/// The file `--remote-name` saves `url` to ([`url_file_name`]), on Windows
/// made fit, no path and no device in it. Why it cannot be had.
fn remote_file_name(url: &[u8], msgs: &Messages) -> Result<Vec<u8>, ErrorKind> {
    let named = match url_file_name(url, msgs) {
        Ok(name) => name,
        Err(e) => {
            msgs.error(&[b"Failed to extract a filename from the URL to use for storage"]);
            return Err(e);
        }
    };
    match sanitize::for_windows(named, Allow::NOTHING) {
        Ok(name) => Ok(name),
        Err(Unfit::OutOfMemory) => Err(ErrorKind::OutOfMemory),
        Err(Unfit::InvalidPath) => {
            msgs.error(&[b"bad output filename"]);
            Err(ErrorKind::BadFunctionArgument)
        }
    }
}

/// The file name `--remote-name` saves `url` to: what its path has after
/// its last separator, trailing separators left out, or `curl_response`
/// if it has none (`get_url_file_name`).
fn url_file_name(url: &[u8], msgs: &Messages) -> Result<Vec<u8>, ErrorKind> {
    let parse = ParseOptions {
        guess_scheme: true,
        ..ParseOptions::NONE
    };
    let url = Url::parse(url, parse).map_err(url_error)?;
    let path = url.get(Part::Path, GetOptions::NONE).map_err(url_error)?;
    let separator = |b: &u8| matches!(b, b'/' | b'\\');
    let trailing = path.iter().rev().take_while(|b| separator(b)).count();
    let path = &path[..path.len() - trailing];
    // A backslash counts only after the last slash.
    let slash = path.iter().rposition(|&b| b == b'/');
    let tail = slash.map_or(path, |at| &path[at + 1..]);
    let name = match tail.iter().rposition(|&b| b == b'\\') {
        Some(at) => &tail[at + 1..],
        None if slash.is_some() => tail,
        None => {
            msgs.warn(&[b"No remote filename, uses \"curl_response\""]);
            b"curl_response"
        }
    };
    let mut copy = Vec::new();
    copy.try_extend_from_slice(name)
        .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
    Ok(copy)
}

/// What the tool takes a URL's protocol for (`url_proto_and_rewrite`'s
/// token).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UrlProto {
    /// HTTP, or with `tls` HTTPS.
    Http { tls: bool },
    /// FTP or FTPS.
    Ftp,
    /// IPFS or IPNS, which go to a gateway.
    Ipfs(crate::ipfs::Kind),
    /// Another, or none it knows.
    Other,
}

/// What a URL whose scheme could not be had for `e` is taken to be: one
/// of no protocol the tool knows, unless memory ran out.
fn no_proto(e: UrlErrorKind) -> Result<(UrlProto, Option<Url>), OutOfMemory> {
    match e {
        UrlErrorKind::OutOfMemory => Err(OutOfMemory),
        _ => Ok((UrlProto::Other, None)),
    }
}

/// The protocol of `url`'s scheme, guessed from its host if it names
/// none, or `default`'s (`--proto-default`) then; a URL that does not
/// parse has none (`url_proto_and_rewrite`). An IPFS one comes with the
/// URL parsed, to be rewritten.
fn url_proto(
    url: &[u8],
    default: Option<Protocol>,
) -> Result<(UrlProto, Option<Url>), OutOfMemory> {
    let parse = ParseOptions {
        guess_scheme: true,
        non_support_scheme: true,
        ..ParseOptions::NONE
    };
    let url = match Url::parse(url, parse) {
        Ok(url) => url,
        Err(e) => return no_proto(e),
    };
    // With a default, a scheme only guessed counts as none.
    let scheme = match (url.scheme_name(default.is_some()), default) {
        (Ok(scheme), _) => scheme,
        (Err(UrlErrorKind::NoScheme), Some(default)) => default.name().as_bytes(),
        (Err(e), _) => return no_proto(e),
    };
    if let Some(kind) = crate::ipfs::Kind::of_scheme(scheme) {
        return Ok((UrlProto::Ipfs(kind), Some(url)));
    }
    let proto = if scheme.eq_ignore_ascii_case(b"http") {
        UrlProto::Http { tls: false }
    } else if scheme.eq_ignore_ascii_case(b"https") {
        UrlProto::Http { tls: true }
    } else if scheme.eq_ignore_ascii_case(b"ftp") || scheme.eq_ignore_ascii_case(b"ftps") {
        UrlProto::Ftp
    } else {
        UrlProto::Other
    };
    Ok((proto, None))
}

/// Why the query of `--get` or `--url-query` could not be added to a
/// URL.
#[derive(Debug, PartialEq, Eq)]
enum QueryFailed {
    /// The URL does not parse: the tool says so itself.
    Parse(ErrorKind),
    /// The query could not be set, or the URL read back.
    Set(ErrorKind),
}

/// `url` with each of `queries` given added to its query in turn, after a
/// `&` if it has one by then, the scheme left out if it was only guessed
/// (`append2query`).
fn with_query(url: &[u8], queries: &[Option<&[u8]>]) -> Result<Vec<u8>, QueryFailed> {
    let parse = ParseOptions {
        guess_scheme: true,
        ..ParseOptions::NONE
    };
    let mut url = Url::parse(url, parse).map_err(|e| QueryFailed::Parse(url_error(e)))?;
    let append = SetOptions {
        append_query: true,
        ..SetOptions::NONE
    };
    let shown = GetOptions {
        no_guess_scheme: true,
        ..GetOptions::NONE
    };
    queries
        .iter()
        .flatten()
        .try_for_each(|query| url.set(Part::Query, Some(query), append))
        .and_then(|()| url.get(Part::Url, shown))
        .map_err(|e| QueryFailed::Set(url_error(e)))
}

/// A URL's error as the tool's (`urlerr_cvt`).
fn url_error(e: UrlErrorKind) -> ErrorKind {
    match e {
        UrlErrorKind::OutOfMemory => ErrorKind::OutOfMemory,
        UrlErrorKind::UnsupportedScheme => ErrorKind::UnsupportedProtocol,
        UrlErrorKind::LacksIdn => ErrorKind::NotBuiltIn,
        UrlErrorKind::BadHandle => ErrorKind::BadFunctionArgument,
        _ => ErrorKind::UrlMalformat,
    }
}

enum Unopened {
    Io,
    OutOfMemory,
}

/// Upload `source`, its size said if known (`pre_transfer`).
/// Standard input, read as the read callback reads it without an upload:
/// waiting no longer than `limit`, never started over. None if it is
/// closed: C's reads of it fail, which reads as its end. The run's one
/// descriptor, opened by the first transfer that reads it: one each would
/// hold a descriptor per parallel transfer, which C's do not, and run out
/// of them where the limit is low (macOS's 256).
fn standard_input(
    run: &Shared<'_, '_>,
    limit: Option<nonblocking::ReadLimit>,
) -> Result<Option<Handler<dyn ReadHandler>>, ErrorKind> {
    let file = match run.stdin.get() {
        Some(file) => file.clone(),
        None => {
            let file = match curl_os::fs::stdin() {
                Ok(file) => Some(
                    TryArc::try_new(curl_alloc::Lock::new(file))
                        .map_err(|_| ErrorKind::OutOfMemory)?,
                ),
                Err(_) => None,
            };
            run.stdin.get_or_init(|| file).clone()
        }
    };
    let Some(file) = file else {
        return Ok(None);
    };
    let input = UploadFile {
        file,
        limit,
        size: None,
        reads: None,
        msgs: run.msgs,
    };
    let input = Handler::read(input).map_err(|_| ErrorKind::OutOfMemory)?;
    Ok(Some(input))
}

/// What TELNET sends: what the read callback reads (C's tool sets it for
/// every transfer).
fn input_setopts(
    easy: &mut Easy,
    run: &Shared<'_, '_>,
    input: Handler<dyn ReadHandler>,
) -> Result<(), ErrorKind> {
    let mut program = run.libcurl.map(RefCell::borrow_mut);
    let mut s = Setopt::new(easy, program.as_deref_mut());
    s.unwritten("the read callback reads it", |o| {
        o.small.make_mut().map_err(oom)?.input = Some(input);
        Ok(())
    })
}

fn upload_setopts(
    easy: &mut Easy,
    run: &Shared<'_, '_>,
    source: UploadSource,
) -> Result<(), ErrorKind> {
    let size = match &source {
        UploadSource::Read { size, .. } => *size,
        _ => None,
    };
    // The read callback reads the upload, for TELNET too.
    if let UploadSource::Read { handler, .. } = &source {
        input_setopts(easy, run, handler.clone())?;
    }
    let mut program = run.libcurl.map(RefCell::borrow_mut);
    let mut s = Setopt::new(easy, program.as_deref_mut());
    // C sets no size it does not know.
    match size {
        Some(size) => s.offt("CURLOPT_INFILESIZE_LARGE", long(size), |o| {
            o.upload = source;
            Ok(())
        }),
        None => s.unwritten("the read callback reads it", |o| {
            o.upload = source;
            Ok(())
        }),
    }
}

/// The file to upload, opened, with its size if it is a regular file;
/// standard input for `-`, of a size not known, and started over only if
/// it is a file. Its reads are bounded by `limit`, tell `reads`, and are cut
/// at the size, which `msgs` warns of.
fn open_upload(
    name: &[u8],
    limit: Option<nonblocking::ReadLimit>,
    reads: Option<&TryArc<nonblocking::Reads>>,
    msgs: Messages,
) -> Result<UploadSource, Unopened> {
    let (file, size) = if name == b"-" {
        (curl_os::fs::stdin().map_err(|_| Unopened::Io)?, None)
    } else {
        let file = fs::with_c_name(name, fs::open_read).map_err(|_| Unopened::Io)?;
        let meta = file.metadata().map_err(|_| Unopened::Io)?;
        #[cfg_attr(not(feature = "debug-hooks"), expect(unused_mut))]
        let mut size = meta.is_file().then_some(meta.len());
        // The debug test build takes the size from `CURL_UPLOAD_SIZE`,
        // as if the file had grown since (`pre_transfer`).
        #[cfg(feature = "debug-hooks")]
        // C reads the number the whole value starts with; the one its
        // first 32 bytes start with differs only where zeros lead it past
        // them.
        if let curl_os::env::Var::Value(given) | curl_os::env::Var::TooLong { cut: given } =
            curl_os::env::var_into(b"CURL_UPLOAD_SIZE", &mut [0u8; 32])
            && let Some(n) = crate::memlimit(given)
        {
            size = Some(n);
        }
        (file, size)
    };
    let file = curl_alloc::TryArc::try_new(curl_alloc::Lock::new(file))
        .map_err(|_| Unopened::OutOfMemory)?;
    let upload = UploadFile {
        file: file.clone(),
        limit,
        size,
        reads: reads.cloned(),
        msgs,
    };
    let handler = Handler::read(upload).map_err(|_| Unopened::OutOfMemory)?;
    let rewind = UploadFile {
        file,
        limit: None,
        size: None,
        reads: None,
        msgs,
    };
    let rewind = Handler::rewind(rewind).map_err(|_| Unopened::OutOfMemory)?;
    Ok(UploadSource::Read {
        handler,
        rewind: Some(rewind),
        size,
    })
}

/// Reads the file to upload (`tool_read_cb`), and starts it over
/// (`tool_seek_cb`).
struct UploadFile {
    file: curl_alloc::TryArc<curl_alloc::Lock<File>>,
    /// `--max-time`, for its reads.
    limit: Option<nonblocking::ReadLimit>,
    /// The size measured as the upload was set up, which no read goes
    /// past (`per->uploadfilesize`); none if not known.
    size: Option<u64>,
    /// Told that something was read, for an upload that may be tried again.
    reads: Option<TryArc<nonblocking::Reads>>,
    /// Where a read cut at the size is warned of.
    msgs: Messages,
}

impl ReadHandler for UploadFile {
    fn read(&self, _: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
        // C compares the size with what it sent, a count it never raises
        // (`per->uploadedsofar`): an empty file ends at once, and each
        // read is held to the whole size on its own.
        if self.size == Some(0) {
            return Read::Eof;
        }
        if let Some(limit) = &self.limit
            && limit.wait(&self.file) != nonblocking::Waited::Ready
        {
            return Read::Abort;
        }
        // C takes a failed read for the end of the file; here it fails
        // the transfer rather than send part of the file as all of it
        // (DIVERGENCE.md).
        loop {
            match self.file.lock().expect("no panic holds it").read(buf) {
                Ok(n) => {
                    let Some(n) = NonZeroUsize::new(self.within_size(n)) else {
                        return Read::Eof;
                    };
                    if let Some(reads) = &self.reads {
                        reads.any.store(true, Ordering::Relaxed);
                    }
                    return Read::Data(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Read::Fail,
            }
        }
    }
}

impl UploadFile {
    /// `n` bytes read, cut to the size measured and the cut warned of, as
    /// C's read callback does with a file grown since (`tool_read_cb`).
    fn within_size(&self, n: usize) -> usize {
        let Some(size) = self.size else {
            return n;
        };
        let read = u64::try_from(n).expect("a read's count fits");
        if read <= size {
            return n;
        }
        let delta = read - size;
        if let Ok(text) = curl_alloc::try_format(format_args!(
            "File size larger in the end than when started. Dropping at least {delta} bytes"
        )) {
            self.msgs.warn(&[text.as_bytes()]);
        }
        usize::try_from(size).expect("less than a read's count")
    }
}

impl Rewind for UploadFile {
    /// A seek to the start, said as C's library says its tool's seek
    /// function, which answers 2 for a file that cannot
    /// (`CURL_SEEKFUNC_CANTSEEK`).
    fn rewind(&self, cx: &mut TransferCx<'_>) -> Result<(), RewindFailed> {
        let sought = {
            let mut file = self.file.lock().expect("no panic holds it");
            file.seek(SeekFrom::Start(0))
        };
        let answer = if sought.is_ok() { 0 } else { 2 };
        let line = format_args!("cr_in, rewind via set.seek_func -> {answer}");
        cx.trace(Component::Read, line);
        match sought {
            Ok(_) => Ok(()),
            Err(_) => {
                cx.fail(b"seek callback returned error 2");
                Err(RewindFailed)
            }
        }
    }

    /// A file that cannot seek, such as a pipe, lets the library read up
    /// to the point instead (`CURL_SEEKFUNC_CANTSEEK`).
    fn seek(&self, _: &mut TransferCx<'_>, offset: u64) -> Result<(), SeekFailed> {
        let mut file = self.file.lock().expect("no panic holds it");
        match file.seek(SeekFrom::Start(offset)) {
            Ok(_) => Ok(()),
            Err(_) => Err(SeekFailed::CantSeek),
        }
    }
}

/// Whether a header line names `name`, followed by a colon or a
/// semicolon (`inlist`).
fn in_list(headers: &[&[u8]], name: &[u8]) -> bool {
    headers.iter().any(|h| {
        h.len() > name.len()
            && h[..name.len()].eq_ignore_ascii_case(name)
            && matches!(h[name.len()], b':' | b';')
    })
}

/// What the libraries this build is linked with do for the tool's
/// handles, as C's: the content codings they undo, the signatures they
/// make, the TLS they speak and, where the build claims Kerberos
/// (`USE_KERBEROS5`), the GSS-API or the SSPI they authenticate with;
/// before then, as in a C build without either, SOCKS5 offers no GSS-API.
/// `main` makes it as C's global init makes its state, and holds it for
/// the run.
pub(crate) struct Linked {
    /// The file TLS secrets are logged to (`SSLKEYLOGFILE`), which
    /// OpenSSL's sessions hold.
    keylog: SharedKeyLog,
    with_gss: SharedLibraries,
    without_gss: SharedLibraries,
}

impl Linked {
    pub(crate) fn new() -> Result<Linked, OutOfMemory> {
        let keylog = SharedKeyLog::new()?;
        // The debug build's random numbers are `CURL_ENTROPY`'s, if it is
        // set, one sequence for the run (`randit`).
        #[cfg(feature = "debug-hooks")]
        let entropy = curl_os::env::var(b"CURL_ENTROPY")?
            .map(|given| curl_core::libraries::ForcedEntropy::seeded(&given))
            .transpose()?;
        let random =
            || -> Result<Option<Library<dyn curl_core::libraries::Random>>, OutOfMemory> {
                #[cfg(feature = "debug-hooks")]
                if let Some(entropy) = &entropy {
                    return Ok(Some(Library::Owned(curl_alloc::try_box(entropy.clone())?)));
                }
                Ok(None)
            };
        let with = |security| -> Result<SharedLibraries, OutOfMemory> {
            let tls = crate::tlslib::tls(&keylog)?;
            SharedLibraries::new(curl_backends::libraries(
                Library::Owned(tls),
                security,
                random()?,
            ))
        };
        Ok(Linked {
            with_gss: with(Some(curl_backends::SECURITY))?,
            without_gss: with(None)?,
            keylog,
        })
    }

    /// Open the key log, as C's global init opens it.
    pub(crate) fn open_key_log(&self) {
        self.keylog.open();
    }

    /// The libraries a handle is given, as `claims` has the build.
    fn for_handle(&self, claims: Claims) -> SharedLibraries {
        match claims.gssapi {
            true => self.with_gss.clone(),
            false => self.without_gss.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    /// A transfer has GSS-API only where the build claims it, as C has it
    /// only where built with it: before the claim, SOCKS5 offers no
    /// GSS-API.
    #[test]
    fn a_transfer_has_gss_api_where_claimed() {
        let claims = |gssapi| super::Claims {
            spnego: false,
            gssapi,
        };
        let linked = super::Linked::new().unwrap();
        assert!(linked.for_handle(claims(true)).security.is_some());
        assert!(linked.for_handle(claims(false)).security.is_none());
        assert!(linked.for_handle(claims(false)).tls.is_some());
    }

    use super::*;

    /// Tool unit test 1720's table, read from its source: a file's
    /// name and the directories made for it, each followed by `|`,
    /// `(null)` where none is; its Windows rows on Windows.
    #[test]
    fn tool1720_dirs_of() {
        let rows = curl_core::c_source::table("tests/tunit/tool1720.c", "check[]", |c| {
            assert_eq!(c, "defined(_WIN32) || defined(MSDOS)");
            cfg!(windows)
        });
        assert!(rows.len() >= 10, "the rows were read");
        for pair in rows.chunks(2) {
            let [path, want] = pair else {
                panic!("{pair:?}")
            };
            let mut got = Vec::new();
            for dir in dirs_of(path.str()) {
                got.extend_from_slice(dir);
                got.push(b'|');
            }
            if got.is_empty() {
                got.extend_from_slice(b"(null)");
            }
            assert_eq!(got, want.str(), "{}", path.str().escape_ascii());
        }
    }

    /// A fatal error ends the run, and with `--fail-early` any failure.
    #[test]
    fn ends_the_run_as_c_does() {
        let failed = Err(ErrorKind::CouldntConnect);
        assert!(!ends_run(Ok(()), true));
        assert!(!ends_run(failed, false));
        assert!(ends_run(failed, true));
        assert!(ends_run(Err(ErrorKind::OutOfMemory), false));
    }

    /// `--rate`'s wait: what is left of its time, if any.
    #[test]
    fn waits_what_is_left_of_the_rate() {
        assert_eq!(rate_left(0, 0), None);
        assert_eq!(rate_left(1000, 300), Some(700));
        assert_eq!(rate_left(1000, 999), Some(1));
        assert_eq!(rate_left(1000, 1000), None);
        assert_eq!(rate_left(1000, 5000), None);
    }

    /// An option the TLS library lacks is said to be ignored, the library
    /// named without its version.
    #[test]
    fn warns_of_an_option_the_library_lacks() {
        let said = crate::msgs::captured(|msgs| warn_ignored(&msgs, "--ciphers"));
        let said = said.replace("\nWarning: ", " ");
        let library = crate::tlslib::version().to_string();
        let library = library.split(' ').next().unwrap();
        let expected =
            format!("Warning: ignoring --ciphers, not supported by libcurl with {library}\n");
        assert_eq!(said, expected);
    }

    /// `--rate` waits what is left of its time, noted when tracing.
    #[test]
    fn waits_for_the_rate_and_says_so() {
        let start = Instant::now();
        let said = crate::msgs::captured(|mut msgs| {
            msgs.tracing = true;
            rate_wait(300, Some(start), msgs);
        });
        assert!(start.elapsed() >= Duration::from_millis(300));
        assert!(said.starts_with("Note: Transfer took "), "{said}");
        assert!(said.ends_with("ms as set by --rate\n"), "{said}");
        let first = Instant::now();
        let said = crate::msgs::captured(|mut msgs| {
            msgs.tracing = true;
            rate_wait(300, None, msgs);
        });
        assert!(first.elapsed() < Duration::from_millis(300));
        assert_eq!(said, "");
    }

    /// `--speed-limit` and `--speed-time` both, or no check; a time past
    /// what the library keeps is the longest it does.
    #[test]
    fn asks_for_a_low_speed_with_both() {
        let low = |limit, time| low_speed(limit, time).map(|l| (l.limit.get(), l.time.get()));
        assert_eq!(low(100, 30), Some((100, 30)));
        assert_eq!(low(0, 30), None);
        assert_eq!(low(1, 0), None);
        assert_eq!(low(1, 70_000), Some((1, u16::MAX)));
    }

    /// `retrycheck`'s reasons: failures that may pass, the HTTP codes that
    /// say so (with `--fail`, as its failure too), and with
    /// The versions the command line allows (`tlsversion`): the oldest
    /// 1.2 unless given, or the newest if that is older.
    #[test]
    fn allows_the_tls_versions_c_allows() {
        use options::{TlsMaxVersion as Max, TlsMinVersion as Min};
        for (min, max, want) in [
            (0, 0, ((Min::Tls1_2, 6), (Max::None, 0))),
            (0, 2, ((Min::Tls1_1, 5), (Max::Tls1_1, 5 << 16))),
            (0, 3, ((Min::Tls1_2, 6), (Max::Tls1_2, 6 << 16))),
            (0, 4, ((Min::Tls1_2, 6), (Max::Tls1_3, 7 << 16))),
            (1, 0, ((Min::Tls1_0, 4), (Max::None, 0))),
            (2, 3, ((Min::Tls1_1, 5), (Max::Tls1_2, 6 << 16))),
            (4, 0, ((Min::Tls1_3, 7), (Max::None, 0))),
        ] {
            assert_eq!(tls_versions(min, max), want, "{min} {max}");
        }
    }

    /// `--retry-all-errors` any failure.
    #[test]
    fn retries_for_c_reasons() {
        let mut op = Operation::default();
        let http = Some(Protocol::Http);
        let timed_out = Err(ErrorKind::OperationTimedout);
        assert_eq!(
            reason(&op, timed_out, None, None, None),
            Some(Reason::Timeout)
        );
        let resolve = Err(ErrorKind::CouldntResolveHost);
        assert_eq!(
            reason(&op, resolve, None, None, None),
            Some(Reason::Timeout)
        );
        for code in [408, 429, 500, 502, 503, 504, 522, 524] {
            assert_eq!(
                reason(&op, Ok(()), http, Some(code), None),
                Some(Reason::Http)
            );
        }
        for code in [200, 404, 501, 505, 523] {
            assert_eq!(reason(&op, Ok(()), http, Some(code), None), None, "{code}");
        }
        assert_eq!(reason(&op, Ok(()), None, Some(503), None), None);
        let failed = Err(ErrorKind::HttpReturnedError);
        assert_eq!(reason(&op, failed, http, Some(503), None), None);
        op.fail = Fail::WithoutBody;
        assert_eq!(
            reason(&op, failed, http, Some(503), None),
            Some(Reason::Http)
        );
        // A failed FTP transfer whose last answer was a 4xx; not a 5xx,
        // nor one that went well, nor HTTP's.
        let ftp = Some(Protocol::Ftp);
        let denied = Err(ErrorKind::LoginDenied);
        assert_eq!(reason(&op, denied, ftp, Some(430), None), Some(Reason::Ftp));
        let ftps = Some(Protocol::Ftps);
        assert_eq!(
            reason(&op, denied, ftps, Some(421), None),
            Some(Reason::Ftp)
        );
        assert_eq!(reason(&op, denied, ftp, Some(530), None), None);
        assert_eq!(reason(&op, Ok(()), ftp, Some(450), None), None);
        assert_eq!(reason(&op, denied, http, Some(430), None), None);
        let refused = Err(ErrorKind::CouldntConnect);
        assert_eq!(reason(&op, refused, http, None, None), None);
        // Refused, with `--retry-connrefused`; and not otherwise.
        // As the system numbers them: Winsock, macOS, or Linux.
        let numbered = |winsock, apple, linux| {
            OsErrno::new(if cfg!(windows) {
                winsock
            } else if cfg!(target_vendor = "apple") {
                apple
            } else {
                linux
            })
        };
        let why = numbered(10061, 61, 111);
        assert_eq!(reason(&op, refused, http, None, why), None);
        op.retry_connrefused = true;
        assert_eq!(
            reason(&op, refused, http, None, why),
            Some(Reason::ConnRefused)
        );
        let timed_out_connect = numbered(10060, 60, 110);
        assert_eq!(reason(&op, refused, http, None, timed_out_connect), None);
        assert_eq!(
            reason(&op, Ok(()), http, Some(503), why),
            Some(Reason::Http)
        );
        op.retry_all_errors = true;
        assert_eq!(
            reason(&op, refused, http, None, None),
            Some(Reason::AllErrors)
        );
        assert_eq!(reason(&op, Ok(()), http, Some(404), None), None);
    }

    /// No wait given: a second, then doubled, up to ten minutes.
    #[test]
    fn backs_off_as_c_does() {
        let waits: Vec<u64> = std::iter::successors(Some(0), |&w| Some(backoff(w)))
            .skip(1)
            .take(12)
            .collect();
        assert_eq!(
            waits,
            [
                1000, 2000, 4000, 8000, 16000, 32000, 64000, 128000, 256000, 512000, 600000, 600000
            ]
        );
    }

    /// C's `is_fatal_error`.
    #[test]
    fn stops_at_fatal_errors() {
        for e in [
            ErrorKind::FailedInit,
            ErrorKind::OutOfMemory,
            ErrorKind::BadFunctionArgument,
        ] {
            assert!(fatal(e), "{e:?}");
        }
        assert!(!fatal(ErrorKind::WriteError));
        assert!(!fatal(ErrorKind::FileCouldntReadFile));
    }

    #[test]
    fn expects_output_of_downloads_and_http_uploads() {
        assert!(output_expected(b"file:///f", false));
        assert!(!output_expected(b"file:///f", true));
        assert!(output_expected(b"HTTP://h/f", true));
        assert!(output_expected(b"https://h/f", true));
        assert!(!output_expected(b"http:/", true));
        assert!(!output_expected(b"https:/", true));
    }

    /// `add_file_name_to_url`: a path that ends in `/`, or has none, takes
    /// the file's name, encoded; a query keeps the URL as it is.
    #[test]
    fn adds_a_file_name_to_a_bare_path() {
        let named = |url: &str, file: &str| {
            with_file_name(url.as_bytes(), file.as_bytes())
                .map(|u| u.map(|u| String::from_utf8(u).unwrap()))
        };
        let some = |s: &str| Ok(Some(s.to_string()));
        assert_eq!(named("file:///dir/", "a/b c"), some("file:///dir/b%20c"));
        assert_eq!(named("file:///dir/f", "a"), Ok(None));
        assert_eq!(named("file:///dir/?q", "a"), Ok(None));
        assert_eq!(named("http://host", "x\\y"), some("http://host/y"));
        // Without a scheme one is guessed, and not shown; one not supported
        // is still read.
        assert_eq!(named("host/dir/", "f"), some("host/dir/f"));
        assert_eq!(named("nosuch://host/f", "a"), Ok(None));
        assert_eq!(named("http://[bad/", "a"), Err(ErrorKind::UrlMalformat));
    }

    /// `url_proto_and_rewrite`'s token: the scheme's, guessed if the URL
    /// names none, `--proto-default`'s then, none if it does not parse.
    #[test]
    fn takes_a_url_s_protocol_as_c_does() {
        let proto = |url: &str, default| url_proto(url.as_bytes(), default).unwrap().0;
        let http = |url: &str, default| matches!(proto(url, default), UrlProto::Http { .. });
        assert_eq!(proto("http://h/", None), UrlProto::Http { tls: false });
        assert_eq!(proto("HTTPS://h/", None), UrlProto::Http { tls: true });
        assert!(http("h/p", None), "guessed");
        assert!(!http("ftp.h/p", None), "guessed FTP");
        assert!(http("ftp.h/p", Some(Protocol::Http)), "the default");
        assert!(!http("h/p", Some(Protocol::File)), "the default");
        assert!(http("http://h/", Some(Protocol::File)), "given");
        assert!(!http("file:///f", None));
        assert!(!http("ipfs://cid", None));
        let ipfs =
            |url: &str, default| proto(url, default) == UrlProto::Ipfs(crate::ipfs::Kind::Ipfs);
        assert!(ipfs("IPFS://cid", None));
        assert!(ipfs("ipfs://cid", Some(Protocol::Http)), "given");
        assert!(!ipfs("cid", None));
        assert!(!http("http://[bad/", None), "does not parse");
        // Memory running out is said, as C's `CURLUE_OUT_OF_MEMORY` is.
        assert!(matches!(
            no_proto(UrlErrorKind::OutOfMemory),
            Err(OutOfMemory)
        ));
        assert!(matches!(
            no_proto(UrlErrorKind::MalformedInput),
            Ok((UrlProto::Other, None))
        ));
    }

    /// `buffersize`: 100 KiB, or a receive rate under that, as the core
    /// takes it.
    #[test]
    fn reads_no_more_than_the_rate_at_once() {
        for (rate, size) in [
            (0, 102_400),
            (1, 1024),
            (5000, 5000),
            (102_399, 102_399),
            (102_400, 102_400),
            (1 << 40, 102_400),
        ] {
            let set = options::BufferSize::clamped(buffer_size(rate));
            assert_eq!(set.get(), size, "{rate}");
        }
    }

    /// What `--libcurl` writes for the transfer `args` set up, as
    /// `config2setopts` sets it, and the options it was set up with.
    fn set_up(args: &[&str]) -> Option<(String, String)> {
        set_up_url(args, "http://h/")
    }

    /// What `--libcurl` writes for `args` and `url`, as `set_up`.
    fn set_up_url(args: &[&str], url: &str) -> Option<(String, String)> {
        set_up_with(args, url, Claims::of_build(), |_| {})
    }

    /// What `--libcurl` writes for `args` and `url`, as `set_up`, with
    /// the library claiming `claims` and the parsed options changed by
    /// `change`.
    fn set_up_with(
        args: &[&str],
        url: &str,
        claims: Claims,
        change: impl FnOnce(&mut Operation<'_>),
    ) -> Option<(String, String)> {
        let argv: Vec<Vec<u8>> = std::iter::once("curl")
            .chain(args.iter().copied())
            .chain(std::iter::once(url))
            .map(|a| a.as_bytes().to_vec())
            .collect();
        let mut msgs = Messages::new();
        msgs.silent = true;
        let mut line = match tool::parse_args(&argv, &mut msgs, &mut |_, _| {}) {
            Ok(tool::Parsed::Run(line)) => line,
            _ => return None,
        };
        change(line.operations.last_mut()?);
        let line = line;
        let op = line.operations.last()?;
        let stdout = Stdout::new().unwrap();
        let tracer = Tracer::new(&line.global, &stdout).unwrap();
        let share = Share::new().unwrap();
        let program = RefCell::new(Source::new().unwrap());
        let linked = Linked::new().unwrap();
        let run = Shared {
            libcurl: Some(&program),
            global: &line.global,
            stdout: &stdout,
            tracer: tracer.as_ref(),
            msgs,
            share: &share,
            linked: &linked,
            claims,
            server_named: output::ServerNamed::new().unwrap(),
            started: Cell::new(None),
            stdin_relay: nonblocking::Relay::default(),
            stdin: OnceCell::new(),
            library_text: OnceCell::new(),
        };
        let out = output::Output::null(&run.server_named, msgs).unwrap();
        let post = op.post.as_deref().filter(|_| !op.get);
        let upload = op.nodes.first().and_then(|n| match n.upload {
            Upload::File(file) => Some(file),
            _ => None,
        });
        let config = Config {
            url: url.as_bytes(),
            etag: None,
            proto: url_proto(url.as_bytes(), None).unwrap().0,
            resume: match op.resume {
                Some(Resume::At(n)) => resume_at(n),
                Some(Resume::FromOutput) if upload.is_some() => Some(options::Resume::AtEnd),
                _ => None,
            },
            upload: upload.is_some(),
            post,
            method: op.method,
            terminal: false,
            bar: None,
            stdin: None,
            urlnum: 0,
        };
        let mut easy = Easy::new();
        {
            let mut source = program.borrow_mut();
            let mut s = Setopt::new(&mut easy, Some(&mut source));
            setopts(&mut s, op, &run, &out, &config).ok()?;
        }
        if let Some(file) = upload {
            upload_setopts(
                &mut easy,
                &run,
                open_upload(file, None, None, run.msgs).ok()?,
            )
            .ok()?;
        }
        // As the run would: the options written as comments go before it.
        program.borrow_mut().perform().unwrap();
        let mut text = Vec::new();
        program.into_inner().finish_into(&mut text);
        Some((
            String::from_utf8(text).unwrap(),
            format!("{:?}", easy.options()),
        ))
    }

    /// The GSS-API options go where config2setopts.c sets them, as C's
    /// program from the same command line has them (delegation twice);
    /// those the library lacks are refused there and left out, and a
    /// mask loses Negotiate in the library alone.
    #[test]
    fn writes_gss_options_as_c() {
        let args = [
            "--delegation",
            "always",
            "--socks5-gssapi-nec",
            "--socks5-gssapi",
            "--service-name",
            "foo",
            "--proxy-service-name",
            "bar",
            "-x",
            "socks5://127.0.0.1:1",
        ];
        let url = "http://127.0.0.1:1/";
        let gss = |(text, _): &(String, String)| -> Vec<String> {
            text.lines()
                .filter(|l| l.contains("AUTH") || l.contains("GSS") || l.contains("SERVICE"))
                .map(str::to_owned)
                .collect()
        };
        let line = |l: &str| format!("  curl_easy_setopt(curl, {l});");
        // As C's tool with `--negotiate` and `--proxy-negotiate`, which
        // only a library claiming SPNEGO lets it take.
        let negotiate = |op: &mut Operation<'_>| {
            op.auth = op.auth | options::AuthMethods::NEGOTIATE;
            op.proxy_negotiate = true;
        };
        let claimed = Claims {
            spnego: true,
            gssapi: true,
        };
        let set = set_up_with(&args, url, claimed, negotiate).unwrap();
        assert_eq!(
            gss(&set),
            [
                line("CURLOPT_PROXYAUTH, (long)CURLAUTH_GSSNEGOTIATE"),
                line("CURLOPT_PROXY_SERVICE_NAME, \"bar\""),
                line("CURLOPT_HTTPAUTH, (long)CURLAUTH_GSSNEGOTIATE"),
                line("CURLOPT_SOCKS5_GSSAPI_NEC, 1L"),
                line("CURLOPT_SOCKS5_AUTH, (long)CURLAUTH_GSSNEGOTIATE"),
                line("CURLOPT_SERVICE_NAME, \"foo\""),
                line("CURLOPT_GSSAPI_DELEGATION, 2L"),
                line("CURLOPT_GSSAPI_DELEGATION, 2L"),
            ]
        );
        for field in [
            // The origin's is said only as set; its value is the line above.
            "service: Some(ForOrigin(..))".to_owned(),
            format!("service: Some({:?})", b"bar".to_vec()),
            "socks5_gssapi_nec: true".to_owned(),
            "always: true".to_owned(),
            "NEGOTIATE".to_owned(),
        ] {
            assert!(set.1.contains(&field), "{field}: {}", set.1);
        }
        let lacking = Claims {
            spnego: false,
            gssapi: false,
        };
        let set = set_up_with(&args, url, lacking, |_| {}).unwrap();
        assert_eq!(
            gss(&set),
            [
                line("CURLOPT_PROXY_SERVICE_NAME, \"bar\""),
                line("CURLOPT_SOCKS5_AUTH, (long)CURLAUTH_GSSNEGOTIATE"),
                line("CURLOPT_SERVICE_NAME, \"foo\""),
            ]
        );
        for field in ["socks5_gssapi_nec: true", "always: true"] {
            assert!(!set.1.contains(field), "{field}: {}", set.1);
        }
        // `--anyauth`'s mask is C's whole, though the library keeps
        // Negotiate only where it claims SPNEGO.
        for (claims, kept) in [(claimed, true), (lacking, false)] {
            let set = set_up_with(&["--anyauth"], url, claims, |_| {}).unwrap();
            assert_eq!(gss(&set), [line("CURLOPT_HTTPAUTH, (long)CURLAUTH_ANY")]);
            assert_eq!(set.1.contains("NEGOTIATE"), kept, "{}", set.1);
        }
        // `--delegation policy` is 1; none sets nothing.
        let set = set_up_with(&["--delegation", "POLICY"], url, claimed, |_| {}).unwrap();
        assert_eq!(gss(&set), vec![line("CURLOPT_GSSAPI_DELEGATION, 1L"); 2]);
        let set = set_up_with(&["--delegation", "none"], url, claimed, |_| {}).unwrap();
        assert_eq!(gss(&set), Vec::<String>::new());
    }

    /// What `--libcurl` writes for options set only in some cases, as
    /// `config2setopts.c` and `pre_transfer` set them.
    #[test]
    fn writes_what_c_writes() {
        let dir = std::env::temp_dir().join(format!("curl-tool-setopts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("up");
        std::fs::write(&file, b"0123456789").unwrap();
        let file = file.to_str().unwrap();
        let line = |l: &str| format!("  curl_easy_setopt(curl, {l});\n");
        let headeropt = line("CURLOPT_HEADEROPT, 1L");
        let filetime = line("CURLOPT_FILETIME, 1L");
        let eyeballs = "HAPPY_EYEBALLS";
        for (args, has, lacks) in [
            (
                &["--connect-to", "a:1:b:2"][..],
                vec![
                    line("CURLOPT_CONNECT_TO, slist1"),
                    "  slist1 = curl_slist_append(slist1, \"a:1:b:2\");\n".to_owned(),
                ],
                vec![],
            ),
            (
                &["--happy-eyeballs-timeout-ms", "300"],
                vec![line("CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS, 300L")],
                vec![],
            ),
            // C's default is not set.
            (
                &["--happy-eyeballs-timeout-ms", "200"],
                vec![],
                vec![eyeballs.to_owned()],
            ),
            // `tcp_setopts`: keepalive on, Nagle off by default.
            (
                &[],
                vec![line("CURLOPT_TCP_KEEPALIVE, 1L")],
                vec!["TCP_NODELAY".to_owned(), "KEEPIDLE".to_owned()],
            ),
            (&["--no-keepalive"], vec![], vec!["KEEPALIVE".to_owned()]),
            (
                &["--no-tcp-nodelay"],
                vec![line("CURLOPT_TCP_NODELAY, 0L")],
                vec![],
            ),
            (
                &["--keepalive-time", "30", "--keepalive-cnt", "4"],
                vec![
                    line("CURLOPT_TCP_KEEPIDLE, 30L"),
                    line("CURLOPT_TCP_KEEPINTVL, 30L"),
                    line("CURLOPT_TCP_KEEPCNT, 4L"),
                ],
                vec![],
            ),
            (
                &["--keepalive-time", "30", "--no-keepalive"],
                vec![],
                vec!["KEEPIDLE".to_owned()],
            ),
            (
                &["--tcp-fastopen"],
                vec![line("CURLOPT_TCP_FASTOPEN, 1L")],
                vec![],
            ),
            (&["--crlf"], vec![line("CURLOPT_CRLF, 1L")], vec![]),
            (
                &["--upload-flags", "-seen,answered"],
                vec![line("CURLOPT_UPLOAD_FLAGS, 1L")],
                vec![],
            ),
            (
                &["--upload-flags", "-seen"],
                vec![line("CURLOPT_UPLOAD_FLAGS, 0L")],
                vec![],
            ),
            (&[], vec![], vec!["UPLOAD_FLAGS".to_owned()]),
            (&[], vec![], vec!["CRLF".to_owned()]),
            (
                &["--mptcp"],
                vec!["  CURLOPT_OPENSOCKETFUNCTION was set to a function pointer\n".to_owned()],
                vec![],
            ),
            (
                &["--ip-tos", "32"],
                vec![
                    "  CURLOPT_SOCKOPTFUNCTION was set to a function pointer\n".to_owned(),
                    "  CURLOPT_SOCKOPTDATA was set to an object pointer\n".to_owned(),
                ],
                vec![],
            ),
            (&["--ip-tos", "0"], vec![], vec!["SOCKOPT".to_owned()]),
            (&["-I"], vec![filetime.clone()], vec![]),
            (&["-R"], vec![filetime.clone()], vec![]),
            (&[], vec![], vec![filetime.clone(), headeropt.clone()]),
            // The origin's headers are kept from a tunnel's proxy.
            (&["-x", "http://p:3", "-p"], vec![headeropt.clone()], vec![]),
            (
                &["--proxy-header", "P: q", "-p"],
                vec![headeropt.clone()],
                vec![],
            ),
            (&["-x", "http://p:3"], vec![], vec![headeropt.clone()]),
            (&["-p"], vec![], vec![headeropt.clone()]),
            (
                &["-T", file, "-C", "-"],
                vec![
                    line("CURLOPT_UPLOAD, 1L"),
                    line("CURLOPT_RESUME_FROM_LARGE, (curl_off_t)-1"),
                    line("CURLOPT_INFILESIZE_LARGE, (curl_off_t)10"),
                ],
                vec![],
            ),
        ] {
            let (text, _) = set_up(args).unwrap();
            for want in has {
                assert!(text.contains(&want), "{args:?} lacks {want}\n{text}");
            }
            for unwanted in lacks {
                assert!(!text.contains(&unwanted), "{args:?} has {unwanted}\n{text}");
            }
        }
        // The flags set are the handle's, not only the program's.
        let (_, options) = set_up(&["--upload-flags", "answered"]).unwrap();
        assert!(
            options.contains("upload_flags: UploadFlags(17)"),
            "{options}"
        );
        // The mail's options, the submitter and SASL's set twice, as C's
        // tool writes them; and set on the handle.
        let mail = [
            "--mail-from",
            "f@x",
            "--mail-rcpt",
            "r1@x",
            "--mail-rcpt",
            "r2@x",
            "--mail-rcpt-allowfails",
            "--mail-auth",
            "au@x",
            "--sasl-ir",
        ];
        let (text, options) = set_up_url(&mail, "smtp://h/").unwrap();
        let twice = [
            line("CURLOPT_MAIL_AUTH, \"au@x\""),
            line("CURLOPT_SASL_IR, 1L"),
        ]
        .concat();
        let want = [
            line("CURLOPT_MAIL_FROM, \"f@x\""),
            line("CURLOPT_MAIL_RCPT, slist1"),
            line("CURLOPT_MAIL_RCPT_ALLOWFAILS, 1L"),
            twice.clone(),
        ]
        .concat();
        assert!(text.contains(&want), "{text}");
        assert_eq!(text.matches(&twice).count(), 2, "{text}");
        assert!(
            text.contains("slist1 = curl_slist_append(slist1, \"r1@x\");\n"),
            "{text}"
        );
        for set in [
            "mail_from: Some([102, 64, 120])",
            "mail_rcpt_allowfails: true",
            "mail_auth: Some([97, 117, 64, 120])",
            "[114, 49, 64, 120], [114, 50, 64, 120]",
        ] {
            assert!(options.contains(set), "{set}: {options}");
        }
        let (text, _) = set_up_url(&[], "smtp://h/").unwrap();
        assert!(!text.contains("MAIL"), "{text}");
        // For HTTPS, a proxy keeps them without being told to tunnel.
        let (text, _) = set_up_url(&["-x", "http://p:3"], "https://h/").unwrap();
        assert!(text.contains(&headeropt), "{text}");
        let (text, _) = set_up_url(&[], "https://h/").unwrap();
        assert!(!text.contains(&headeropt), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The socket options reach the transfer as their lines say:
    /// keepalive on unless told otherwise, with the times and count
    /// given.
    #[test]
    fn sets_the_socket_options_it_writes() {
        let (_, on) = set_up(&["--keepalive-time", "7", "--keepalive-cnt", "3"]).unwrap();
        assert!(
            on.contains("keepalive: KeepAlive { on: true, idle: 7s, interval: 7s, count: 3 }"),
            "{on}"
        );
        let (_, off) = set_up(&["--no-keepalive", "--no-tcp-nodelay", "--tcp-fastopen"]).unwrap();
        assert!(
            off.contains("nodelay: false, keepalive: KeepAlive { on: false"),
            "{off}"
        );
        assert!(off.contains("fastopen: true"), "{off}");
    }

    /// A known-hosts file given, which must exist: a device on Unix, this
    /// crate's manifest on Windows, which has no device file.
    const KNOWN: &str = if cfg!(windows) {
        "Cargo.toml"
    } else {
        "/dev/null"
    };

    /// For an SSH URL the key files, fingerprints, compression and
    /// known-hosts file are set as C's `ssh_setopts` sets them; with
    /// `--insecure`, no known-hosts file.
    #[test]
    fn sets_the_ssh_options_as_c() {
        let args = [
            "--key",
            "k",
            "--pubkey",
            "p",
            "--hostpubsha256",
            "s",
            "--compressed-ssh",
            "--knownhosts",
            KNOWN,
        ];
        let (text, _) = set_up_url(&args, "sftp://h/").unwrap();
        for line in [
            "curl_easy_setopt(curl, CURLOPT_SSH_PRIVATE_KEYFILE, \"k\");",
            "curl_easy_setopt(curl, CURLOPT_SSH_PUBLIC_KEYFILE, \"p\");",
            "curl_easy_setopt(curl, CURLOPT_SSH_HOST_PUBLIC_KEY_SHA256, \"s\");",
            "curl_easy_setopt(curl, CURLOPT_SSH_COMPRESSION, 1L);",
            &format!("curl_easy_setopt(curl, CURLOPT_SSH_KNOWNHOSTS, \"{KNOWN}\");"),
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
        let (text, _) = set_up_url(&["-k", "--knownhosts", KNOWN], "sftp://h/").unwrap();
        assert!(!text.contains("CURLOPT_SSH_KNOWNHOSTS"), "{text}");
        // `--hostpubmd5` takes 32 characters, no more nor fewer.
        let md5 = "0123456789abcdef0123456789abcdef";
        let (text, _) = set_up_url(&["--hostpubmd5", md5], "sftp://h/").unwrap();
        assert!(text.contains(&format!("CURLOPT_SSH_HOST_PUBLIC_KEY_MD5, \"{md5}\"")));
        assert!(set_up_url(&["--hostpubmd5", &md5[1..]], "sftp://h/").is_none());
    }

    /// The known-hosts file an earlier SSH transfer worked out is the one
    /// the next is given, not looked for again; one given wins.
    #[test]
    fn the_known_hosts_default_is_worked_out_once() {
        let kept = |op: &mut Operation<'_>| {
            *op.knownhosts_default.borrow_mut() = Some(b"/kept/known_hosts".to_vec());
        };
        let (text, _) = set_up_with(&[], "sftp://h/", Claims::of_build(), kept).unwrap();
        let line = "curl_easy_setopt(curl, CURLOPT_SSH_KNOWNHOSTS, \"/kept/known_hosts\");";
        assert!(text.contains(line), "{text}");
        let args = ["--knownhosts", KNOWN];
        let (text, _) = set_up_with(&args, "sftp://h/", Claims::of_build(), kept).unwrap();
        assert!(
            text.contains(&format!("CURLOPT_SSH_KNOWNHOSTS, \"{KNOWN}\"")),
            "{text}"
        );
        // Nothing kept: it is worked out, one under the home directory
        // if no other is found.
        let (text, _) = set_up_with(&[], "sftp://h/", Claims::of_build(), |_| {}).unwrap();
        assert!(text.contains("CURLOPT_SSH_KNOWNHOSTS, \""), "{text}");
    }

    /// With no known-hosts file given or found, one under `$HOME` is set
    /// unless a fingerprint checks the host.
    #[test]
    fn the_known_hosts_default_is_c_s() {
        let found = Some(b"/f/.ssh/known_hosts".to_vec());
        assert_eq!(
            known_hosts_default(found.clone(), [false; 2], None).unwrap(),
            found
        );
        assert_eq!(
            known_hosts_default(found.clone(), [true; 2], None).unwrap(),
            found
        );
        for checked in [[true, false], [false, true], [true, true]] {
            let default = known_hosts_default(None, checked, Some(b"/h"));
            assert_eq!(default.unwrap(), None, "{checked:?}");
        }
        // Joined with C's `DIR_CHAR`.
        let under = if cfg!(windows) {
            &b"\\.ssh\\known_hosts"[..]
        } else {
            b"/.ssh/known_hosts"
        };
        assert_eq!(
            known_hosts_default(None, [false; 2], Some(b"/h"))
                .unwrap()
                .as_deref(),
            Some(&[&b"/h"[..], under].concat()[..])
        );
        assert_eq!(
            known_hosts_default(None, [false; 2], None)
                .unwrap()
                .as_deref(),
            Some(under)
        );
    }

    /// The peer and its name are verified unless `--insecure` says not
    /// to, as the lines for them say.
    #[test]
    fn verifies_the_peer_unless_insecure() {
        let verify = "tls: Tls { verify_peer: true, verify_host: true,";
        let (_, on) = set_up(&[]).unwrap();
        assert!(on.contains(verify), "{on}");
        let (_, off) = set_up(&["-k"]).unwrap();
        assert!(
            off.contains("tls: Tls { verify_peer: false, verify_host: false,"),
            "{off}"
        );
        let (_, on) = set_up(&["-k", "--no-insecure"]).unwrap();
        assert!(on.contains(verify), "{on}");
    }

    /// `--no-sessionid` keeps no TLS sessions to resume; `--sessionid`
    /// after it keeps them again. C writes no `--libcurl` line for it, as
    /// 0 is what its table takes for the default.
    #[test]
    fn keeps_tls_sessions_unless_told_not_to() {
        let (text, on) = set_up(&[]).unwrap();
        assert!(on.contains("session_cache: true"), "{on}");
        let (off_text, off) = set_up(&["--no-sessionid"]).unwrap();
        assert!(off.contains("session_cache: false"), "{off}");
        assert_eq!(off_text, text);
        let (_, on) = set_up(&["--no-sessionid", "--sessionid"]).unwrap();
        assert!(on.contains("session_cache: true"), "{on}");
    }

    /// `--proto-default` is handed on in the case it was given, which the
    /// library says as it applies it (runtests 1725).
    #[test]
    fn hands_the_default_protocol_on_as_given() {
        let (text, options) = set_up(&["--proto-default", "SCP"]).unwrap();
        let bytes = format!("default_protocol: Some({:?})", b"SCP");
        assert!(options.contains(&bytes), "{options}");
        assert!(text.contains("\"SCP\""), "{text}");
    }

    /// Each option that changes what a transfer is set up with changes
    /// what `--libcurl` writes: an option is not set without its line.
    /// Options the C writes nothing for, as their value is the default,
    /// are listed.
    #[test]
    fn writes_each_option_it_sets() {
        // `CURLOPT_HTTP_CONTENT_DECODING` and `_TRANSFER_DECODING` are
        // set to 0, their default in C's eyes, and not written.
        // `--doh-insecure` sets its options to 0, which `--libcurl` takes
        // for a default and does not write, as C's does.
        let unwritten = ["raw", "doh-insecure"];
        let (base_text, base_options) = set_up(&[]).unwrap();
        let mut tried = 0;
        let mut changed = 0;
        for (name, kind) in tool::every_option() {
            // Those that read a file, run nothing, or point the test's own
            // standard error elsewhere.
            if [
                "config",
                "url",
                "next",
                "help",
                "version",
                "manual",
                "dump-ca-embed",
                "stderr",
            ]
            .contains(&name)
            {
                continue;
            }
            let flag = format!("--{name}");
            let values: &[&str] = if kind == tool::ArgKind::None || kind == tool::ArgKind::Bool {
                &[]
            } else {
                &["1", "a=b", "a:b", "x.y", "http://p/", "1 Jan 2020"]
            };
            let set = if values.is_empty() {
                set_up(&[&flag])
            } else {
                values.iter().find_map(|v| set_up(&[&flag, v]))
            };
            let Some((text, options)) = set else {
                continue;
            };
            tried += 1;
            if options != base_options {
                changed += 1;
                if !unwritten.contains(&name) {
                    assert_ne!(text, base_text, "--{name} sets an option it does not write");
                }
            }
        }
        // The needle: options were tried, and most change the transfer.
        assert!(tried > 100, "{tried} options tried");
        assert!(changed > 60, "{changed} options changed the transfer");
    }

    /// `append2query`: the query added after any there, as given, and a
    /// guessed scheme left out for `--proto-default` to choose (2008).
    #[test]
    fn adds_the_query_as_c_does() {
        let queried = |url: &str, query: &str| {
            with_query(url.as_bytes(), &[None, Some(query.as_bytes())])
                .map(|u| String::from_utf8(u).unwrap())
        };
        let ok = |s: &str| Ok(s.to_string());
        assert_eq!(queried("ftp.test", "hello"), ok("ftp.test/?hello"));
        assert_eq!(queried("http://h/p", "a=b&c=d"), ok("http://h/p?a=b&c=d"));
        let both = with_query(b"h/?a", &[Some(b"b"), Some(b"c")]);
        assert_eq!(both, Ok(b"h/?a&b&c".to_vec()));
        // Not encoded: the library refuses the space later, as C's does.
        assert_eq!(queried("http://h/p?x#f", "a b"), ok("http://h/p?x&a b#f"));
        assert_eq!(
            queried("http://[bad/", "a"),
            Err(QueryFailed::Parse(ErrorKind::UrlMalformat))
        );
        assert_eq!(
            queried("nosuch://h/", "a"),
            Err(QueryFailed::Parse(ErrorKind::UnsupportedProtocol))
        );
    }

    /// `--remove-on-error` removes a file named long without allocating,
    /// as C does: std copied a name of 384 bytes or more with an
    /// allocation that cannot fail, which aborted a torture run.
    /// (tests/long_names.rs runs the others; no `file:` transfer fails
    /// after its output is opened.)
    #[cfg(feature = "debug-hooks")]
    #[test]
    fn removes_a_partial_file_named_long_without_allocating() {
        let dir = std::env::temp_dir().join(format!("curl-tool-remove-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), b"partial").unwrap();
        let mut name = dir.as_os_str().as_encoded_bytes().to_vec();
        name.push(b'/');
        while name.len() < 400 {
            name.extend_from_slice(b"./");
        }
        name.push(b'f');
        let mut msgs = Messages::new();
        msgs.silent = true;
        // On Windows the name is converted to UTF-16, made absolute and
        // marked long in memory the tracker does not count, as C's build
        // converts it with the system's `malloc`: none is refused.
        let ((), refused) =
            curl_alloc::track::fail_once_after_here(0, || remove_partial(&name, msgs));
        assert!(!refused, "removing the file was refused an allocation");
        let removed = !dir.join("f").exists();
        std::fs::write(dir.join("f"), b"partial").unwrap();
        let ((), n) = curl_alloc::track::count_allocations(|| remove_partial(&name, msgs));
        let removed_again = !dir.join("f").exists();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(removed && removed_again);
        assert_eq!(n, 0, "removing the file allocated {n}");
    }

    /// An operation's resolve list is made once, in one block for its
    /// entries, room for each made as it is added, and one to share it,
    /// however short an entry is; every transfer after shares it.
    #[cfg(feature = "debug-hooks")]
    #[test]
    fn an_operation_s_resolve_list_is_made_once() {
        for entry in [&b""[..], b"a", b"ab", b"a:1:127.0.0.1"] {
            let op = Operation {
                resolve: vec![entry],
                ..Operation::default()
            };
            let (made, n) = curl_alloc::track::count_allocations(|| op.resolve_list().is_ok());
            assert!(made);
            assert_eq!(n, 2, "{entry:?}");
            let (_, n) = curl_alloc::track::count_allocations(|| op.resolve_list().is_ok());
            assert_eq!(n, 0, "made once");
        }
    }

    /// An operation's connect-to and proxy header lists hold the lines it
    /// was given, made once for all its transfers.
    #[test]
    fn an_operation_s_lists_hold_what_it_was_given() {
        let op = Operation {
            connect_to: vec![b"a:1:b:2"],
            proxy_headers: vec![b"X-P: 1"],
            ..Operation::default()
        };
        let to = op.connect_to_list().unwrap();
        assert_eq!(to.to_vecs(), [b"a:1:b:2"]);
        assert!(std::ptr::eq(op.connect_to_list().unwrap(), to), "made once");
        let headers = op.proxy_header_list().unwrap();
        assert!(headers.lines().eq([&b"X-P: 1"[..]]));
        assert!(std::ptr::eq(op.proxy_header_list().unwrap(), headers));
    }

    /// `show_dir_errno`'s texts.
    #[test]
    fn says_why_a_directory_was_not_made_as_c_does() {
        let said = |errno| dir_error(Some(errno), b"d/e").concat();
        for (errno, text) in [
            (
                libc::ENAMETOOLONG,
                &b"The directory name d/e is too long"[..],
            ),
            (libc::EROFS, b"d/e resides on a read-only file system"),
            (
                libc::ENOSPC,
                b"No space left on the file system that would contain the directory d/e",
            ),
            #[cfg(unix)]
            (
                libc::EDQUOT,
                b"Cannot create directory d/e because you exceeded your quota",
            ),
            (libc::ENOTDIR, b"Error creating directory d/e"),
        ] {
            assert_eq!(said(errno), text, "{errno}");
        }
        assert_eq!(
            dir_error(None, b"d").concat(),
            b"Error creating directory d"
        );
    }

    /// `is_outfile_auto_resumable`: a GET resuming its output file, open,
    /// from where the attempt started, that wrote something, all of it.
    #[test]
    fn resumes_only_what_c_resumes() {
        // Removed however the test ends, so a failing run leaves nothing.
        struct Removed(std::path::PathBuf);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let path = Removed(
            std::env::temp_dir().join(format!("curl-tool-resumable-{}", std::process::id())),
        );
        let path = &path.0;
        std::fs::write(path, b"held").unwrap();
        let out = output::Output::file(
            path.as_os_str().as_encoded_bytes(),
            &output::ServerNamed::new().unwrap(),
            Messages::new(),
        )
        .unwrap();
        assert!(out.stream().open_to_append(4));
        let mut op = Operation {
            resume: Some(Resume::FromOutput),
            ..Operation::default()
        };
        let retrying = Retrying {
            start: Instant::now(),
            retries: 0,
            wait_ms: 0,
            resumed_at: 4,
            kept: 0,
            stdin_from: None,
        };
        let reads = nonblocking::Reads::default();
        let get = || Attempt {
            result: Err(ErrorKind::PartialFile),
            upload: None,
            method: tool::Method::Unset,
        };
        let resumable =
            |op: &Operation<'_>, r: &Retrying, a: &Attempt| r.resumable(op, &out.stream(), a);
        // Nothing written yet.
        assert!(!resumable(&op, &retrying, &get()));
        assert_eq!(
            out.stream().body(b"more"),
            curl_core::handler::Write::Accepted
        );
        assert!(resumable(&op, &retrying, &get()));
        assert!(resumable(
            &op,
            &retrying,
            &Attempt {
                method: tool::Method::Get,
                ..get()
            }
        ));
        for (why, attempt) in [
            (
                "an upload",
                Attempt {
                    upload: Some(Sent {
                        name: b"-",
                        reads: &reads,
                    }),
                    ..get()
                },
            ),
            (
                "a HEAD",
                Attempt {
                    method: tool::Method::Head,
                    ..get()
                },
            ),
            (
                "a write error",
                Attempt {
                    result: Err(ErrorKind::WriteError),
                    ..get()
                },
            ),
            (
                "a range error",
                Attempt {
                    result: Err(ErrorKind::RangeError),
                    ..get()
                },
            ),
        ] {
            assert!(!resumable(&op, &retrying, &attempt), "{why}");
        }
        let elsewhere = Retrying {
            resumed_at: 0,
            ..retrying
        };
        assert!(!resumable(&op, &elsewhere, &get()), "from elsewhere");
        op.custom_request = Some(b"GET");
        assert!(!resumable(&op, &retrying, &get()), "-X");
        op.custom_request = None;
        op.compressed = true;
        assert!(!resumable(&op, &retrying, &get()), "--compressed");
        op.compressed = false;
        op.resume = Some(Resume::At(4));
        assert!(!resumable(&op, &retrying, &get()), "-C 4");
        op.resume = Some(Resume::FromOutput);
        // Standard output is no file to resume; here a file of its own,
        // so the harness's output gets none of it.
        let out_file = Removed(path.with_extension("out"));
        let stdout = Stdout::to(std::fs::File::create(&out_file.0).unwrap());
        let to_stdout = output::Output::stdout(
            &stdout,
            &output::ServerNamed::new().unwrap(),
            Messages::new(),
        )
        .unwrap();
        assert_eq!(
            to_stdout.stream().body(b"x"),
            curl_core::handler::Write::Accepted
        );
        let from_0 = Retrying {
            resumed_at: 0,
            ..retrying
        };
        assert!(
            !from_0.resumable(&op, &to_stdout.stream(), &get()),
            "stdout"
        );
        drop(out);
    }

    /// `inlist`: the name, then a colon or a semicolon.
    #[test]
    fn finds_a_header_as_c_does() {
        let headers: [&[u8]; 3] = [b"Abcdef:x", b"content-type;", b"Accept"];
        assert!(in_list(&headers, b"Content-Type"));
        assert!(!in_list(&headers, b"Accept"));
        assert!(!in_list(&headers, b"Abcdef:"));
        assert!(!in_list(&[b"Accepts: x"], b"Accept"));
        assert!(!in_list(&[b"Abcdef:x"], b"Accept"));
        assert!(in_list(&[b"accept:"], b"Accept"));
    }

    /// `urlerr_cvt`.
    #[test]
    fn maps_url_errors_as_c() {
        for (e, want) in [
            (UrlErrorKind::OutOfMemory, ErrorKind::OutOfMemory),
            (
                UrlErrorKind::UnsupportedScheme,
                ErrorKind::UnsupportedProtocol,
            ),
            (UrlErrorKind::LacksIdn, ErrorKind::NotBuiltIn),
            (UrlErrorKind::BadHandle, ErrorKind::BadFunctionArgument),
            (UrlErrorKind::MalformedInput, ErrorKind::UrlMalformat),
        ] {
            assert_eq!(url_error(e), want, "{e:?}");
        }
    }

    /// Every transfer without an upload reads standard input through the
    /// run's one descriptor, as C's all read descriptor 0: one each would
    /// hold a descriptor per parallel transfer, which ran out of them on
    /// macOS (`test_02_07_download_reuse`, 200 in parallel).
    #[test]
    fn transfers_read_standard_input_through_one_descriptor() {
        let argv: Vec<Vec<u8>> = vec![b"curl".to_vec(), b"http://h/".to_vec()];
        let mut msgs = Messages::new();
        msgs.silent = true;
        let Ok(tool::Parsed::Run(line)) = tool::parse_args(&argv, &mut msgs, &mut |_, _| {}) else {
            panic!("the command line parses");
        };
        let stdout = Stdout::new().unwrap();
        let share = Share::new().unwrap();
        let linked = Linked::new().unwrap();
        let run = Shared {
            libcurl: None,
            global: &line.global,
            stdout: &stdout,
            tracer: None,
            msgs,
            share: &share,
            linked: &linked,
            claims: Claims::of_build(),
            server_named: output::ServerNamed::new().unwrap(),
            started: Cell::new(None),
            stdin_relay: nonblocking::Relay::default(),
            stdin: OnceCell::new(),
            library_text: OnceCell::new(),
        };
        let first = standard_input(&run, None).unwrap();
        let second = standard_input(&run, None).unwrap();
        assert!(
            first.is_some() && second.is_some(),
            "standard input is open"
        );
        let kept = run.stdin.get().unwrap().as_ref().unwrap();
        // The run's, and one for each transfer's read callback.
        assert_eq!(TryArc::count(kept), 3);
    }

    /// Every transfer's library text goes to the run's one sink, made
    /// once, as C's tool gives each the one `tool_stderr`: a sink each is
    /// an allocation each.
    #[test]
    fn transfers_share_one_library_text_sink() {
        let argv: Vec<Vec<u8>> = vec![b"curl".to_vec(), b"http://h/".to_vec()];
        let mut msgs = Messages::new();
        msgs.silent = true;
        let Ok(tool::Parsed::Run(line)) = tool::parse_args(&argv, &mut msgs, &mut |_, _| {}) else {
            panic!("the command line parses");
        };
        let stdout = Stdout::new().unwrap();
        let share = Share::new().unwrap();
        let linked = Linked::new().unwrap();
        let run = Shared {
            libcurl: None,
            global: &line.global,
            stdout: &stdout,
            tracer: None,
            msgs,
            share: &share,
            linked: &linked,
            claims: Claims::of_build(),
            server_named: output::ServerNamed::new().unwrap(),
            started: Cell::new(None),
            stdin_relay: nonblocking::Relay::default(),
            stdin: OnceCell::new(),
            library_text: OnceCell::new(),
        };
        let first = library_text(&run).unwrap();
        let second = library_text(&run).unwrap();
        assert!(Handler::ptr_eq(&first, &second));
    }
}
