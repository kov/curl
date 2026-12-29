//! Where a transfer's body and shown headers go: standard output, nowhere,
//! or a file, created when the first byte comes (`src/tool_cb_wrt.c`, and
//! the output side of `src/tool_cb_hdr.c`).

use core::ffi::CStr;
use curl_alloc::Lock;
use std::fs::File;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};

use curl_alloc::{OutOfMemory, TryArc, TryVec};
use curl_core::handler::{Handler, HeaderHandler, HeaderOrigin, Write, WriteHandler};
use curl_core::url::{GetOptions, ParseOptions, Part, SetOptions, Url};
use curl_core::version::Protocol;
use curl_os::fs::{self, Keep};

use crate::msgs::Messages;
use crate::options::Clobber;
use crate::os_message;
use crate::sanitize::{self, Allow};
use crate::stdio::{self, Closed, Stdio};
use crate::stdout::Stdout;

/// What `fopen` creates a file with, before the umask.
const NEW_FILE_MODE: u32 = 0o666;

/// C's limit on binary bytes checked for, at the start of the output.
const BINARY_CHECK: u64 = 2000;

/// Starts header names on a terminal.
const BOLD: &[u8] = b"\x1b[1m";
/// Ends them: every attribute off, as not every terminal knows bold off.
const BOLD_OFF: &[u8] = b"\x1b[0m";
/// Starts a hyperlink's target, and ends one's text when the target is
/// empty (OSC 8).
const LINK: &[u8] = b"\x1b]8;;";
/// Ends a target.
const LINK_END: &[u8] = b"\x1b\\";

/// A transfer's output, shared by its write and header handlers and the
/// code that runs the transfer.
#[derive(Clone)]
pub(crate) struct Output(TryArc<Lock<Stream>>);

/// Where output goes, and how (C's `struct OutStruct`).
pub(crate) struct Stream {
    target: Target,
    /// Bytes written since the file was opened or last kept
    /// (`outs->bytes`).
    bytes: u64,
    /// The file's size before them (`outs->init`).
    init: u64,
    /// Header lines are written too: `--include`.
    pub(crate) show_headers: bool,
    /// Standard output is a terminal: binary output is refused.
    pub(crate) terminal: bool,
    /// Header lines are styled for a terminal: their names bold, and a
    /// `Location:` a link (`isatty` and `styled_output`).
    pub(crate) styled: bool,
    /// `--output -`: binary output to a terminal is wanted.
    pub(crate) binary_ok: bool,
    /// `--no-buffer`: what is written is flushed at once.
    pub(crate) no_buffer: bool,
    /// `--clobber` or `--no-clobber`: whether a file that exists is
    /// emptied, or kept, the output going to the first free name numbered
    /// after it. A name the server gives is kept by default.
    pub(crate) clobber: Clobber,
    /// `--remote-header-name`: the file is named by the response, and the
    /// header lines to show wait until it is (`honor_cd_filename`).
    pub(crate) name_from_header: Option<FromHeader>,
    /// `--dump-header`: where header lines are written too.
    dump: Option<Dump>,
    /// `--etag-save`: where the ETag of a 2xx or 3xx response is written.
    pub(crate) etag_save: Option<EtagSave>,
    /// Header lines with a colon in the last response's head
    /// (`per->num_headers`).
    num_headers: u64,
    /// The last header line was blank: the next starts a response.
    after_blank: bool,
    /// What a write to a console left of a UTF-8 sequence at its end,
    /// for the next to complete (`outs->utf8seq`).
    #[cfg(windows)]
    utf8seq: [u8; 5],
    /// The files the run's transfers write under a name a server gave.
    server_named: ServerNamed,
    /// The file this transfer opened, if a regular file, kept once it is
    /// closed: what `--remove-on-error` may remove.
    opened: Option<fs::FileId>,
    /// The open file was made by this transfer, none being there, while
    /// another attempt might follow: one that names its own file removes
    /// it.
    made: bool,
    /// The flag its file's sink holds, under a name a server gave: set
    /// once a transfer writing under a name the user gave has opened it.
    /// Kept past the close, for `--remove-on-error` to ask.
    taken: Option<Taken>,
    msgs: Messages,
}

/// A server-named file's flag, as its transfer holds it, and whether the
/// transfer has said it was taken back: said once, when a write first
/// fails for it or else at the close.
struct Taken {
    flag: TryArc<AtomicBool>,
    said: bool,
}

/// The files a run's transfers have open under a name a server gave
/// (`--remote-header-name`), each with the flag that takes it back from
/// its transfer: a transfer of the same run that opens one under a name
/// the user gave sets it, and the file is that transfer's. Parallel
/// transfers write at once, and a server could otherwise name the file
/// another of them writes, writing over it. And those written so and
/// closed since, which hold what a server sent until one is opened under a
/// name the user gave and emptied. C's tool keeps no such list.
#[derive(Clone)]
pub(crate) struct ServerNamed(TryArc<Lock<Held>>);

#[derive(Default)]
struct Held {
    /// Each file held, with its transfer's flag.
    open: Vec<(fs::FileId, TryArc<AtomicBool>)>,
    /// Each file written under a server's name in the run, in order.
    written: Vec<fs::FileId>,
}

/// What a file opened under a name the user gave was to the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakenBack {
    /// No server had named it.
    Users,
    /// A transfer was writing it under a server's name.
    Held,
    /// One had written it, and closed it.
    Written,
}

impl ServerNamed {
    pub(crate) fn new() -> Result<ServerNamed, OutOfMemory> {
        Ok(ServerNamed(TryArc::try_new(Lock::new(Held::default()))?))
    }

    fn list(&self) -> curl_alloc::LockGuard<'_, Held> {
        self.0.lock().expect("no panic holds it")
    }

    /// `id` is written under a name a server gave: the flag that says it
    /// was taken back.
    fn hold(&self, id: fs::FileId) -> Result<TryArc<AtomicBool>, OutOfMemory> {
        let taken = TryArc::try_new(AtomicBool::new(false))?;
        let mut list = self.list();
        if let Err(at) = list.written.binary_search(&id) {
            list.written.try_push(id)?;
            list.written[at..].rotate_right(1);
        }
        list.open.try_push((id, taken.clone()))?;
        Ok(taken)
    }

    /// `id` is opened under a name the user gave, `keep` of it kept: any
    /// transfer writing it under a server's name writes it no more, and
    /// it is the user's unless it still holds what the server sent. What
    /// it was until now.
    fn take_back(&self, id: fs::FileId, keep: Keep) -> TakenBack {
        let mut list = self.list();
        let mut held_so = false;
        list.open.retain(|(held, taken)| {
            if *held == id {
                taken.store(true, Ordering::Relaxed);
                held_so = true;
            }
            *held != id
        });
        let written = list.written.binary_search(&id);
        if let Ok(at) = written
            && keep != Keep::Everything
        {
            list.written.remove(at);
        }
        match (held_so, written) {
            (true, _) => TakenBack::Held,
            (false, Ok(_)) => TakenBack::Written,
            (false, Err(_)) => TakenBack::Users,
        }
    }

    /// `file` is opened under a name the user gave for another of the
    /// transfer's outputs (`--dump-header`, `--etag-save`, `%output{}`),
    /// `keep` of it kept: taken back as an output file is. What it was
    /// until now.
    pub(crate) fn take_back_file(&self, file: &File, keep: Keep) -> TakenBack {
        fs::status_of(file)
            .ok()
            .and_then(|s| s.id())
            .map_or(TakenBack::Users, |id| self.take_back(id, keep))
    }

    /// The transfer whose flag is `taken` closed its file.
    fn release(&self, taken: &TryArc<AtomicBool>) {
        self.list().open.retain(|(_, t)| !TryArc::ptr_eq(t, taken));
    }
}

/// A name the response is to give the output file, while it has not.
pub(crate) struct FromHeader {
    /// `--output-dir`, which the name goes in.
    pub(crate) dir: Option<Vec<u8>>,
    /// Header lines to show, held until the file is named (`headlist`).
    held: Vec<Vec<u8>>,
    /// The body held of a response that is to be tried again, after the
    /// lines. The next may name another file, so this one is not emptied
    /// for it.
    body: Vec<u8>,
    /// Another attempt may follow this one.
    again: bool,
    /// And would, the last response's status being one that may pass.
    passing: bool,
    /// The name from the URL is not final as the file is opened, which
    /// must not empty one that is there: the response said its
    /// `Content-Disposition:` comes as a trailer, after the body, or its
    /// body, to be tried again, is too long to hold.
    late: bool,
}

impl FromHeader {
    /// One in `dir`, `again` if another attempt may follow the first.
    pub(crate) fn new(dir: Option<&[u8]>, again: bool) -> Result<FromHeader, OutOfMemory> {
        let dir = match dir {
            Some(dir) => {
                let mut owned = Vec::new();
                owned.try_extend_from_slice(dir)?;
                Some(owned)
            }
            None => None,
        };
        Ok(FromHeader {
            dir,
            held: Vec::new(),
            body: Vec::new(),
            again,
            passing: false,
            late: false,
        })
    }
}

/// What a header line did to a name from the response.
enum Naming {
    /// It is held, to be shown once the file is named.
    Held,
    /// It goes on as any header line.
    Shown,
    Failed,
}

/// Where `--etag-save` writes the ETag, standard output for `-` or a
/// file opened to add to, and the last ETag the transfer received, kept
/// until it has succeeded and its output is closed: only then is it
/// written, a regular file emptied of the one it held first
/// (`post_etag_save`).
pub(crate) struct EtagSave {
    target: EtagTarget,
    /// The ETag to write once the transfer succeeds.
    pending: Option<Pending>,
}

/// An ETag received, and how many redirects had been followed by then
/// (C's `etag`, `etag_redirects`).
struct Pending {
    etag: Vec<u8>,
    redirects: u32,
}

enum EtagTarget {
    Stdout(Stdout),
    File(File),
}

/// Writing the ETag failed: "Failed writing etag" and exit 23.
#[derive(Debug)]
pub(crate) struct EtagFailed;

impl EtagSave {
    /// The file `name`, `-` for standard output, opened as `etag_store`
    /// opens it, or `None` once said (`Failed creating file for saving
    /// etags`). A file opened is taken back from a transfer of the run
    /// writing it under a server's name, as an output file is.
    pub(crate) fn open(
        name: &[u8],
        stdout: &Stdout,
        run: &ServerNamed,
        msgs: &Messages,
    ) -> Option<EtagSave> {
        let target = if name == b"-" {
            // Always binary, as C makes it for header output.
            fs::set_binary(fs::Std::Out);
            EtagTarget::Stdout(stdout.clone())
        } else {
            match fs::with_c_name(name, |c| fs::open_write(c, Keep::Everything, NEW_FILE_MODE)) {
                Ok(file) => {
                    run.take_back_file(&file, Keep::Everything);
                    EtagTarget::File(file)
                }
                Err(_) => {
                    msgs.warn(&[
                        b"Failed creating file for saving etags: \"",
                        name,
                        b"\". Skip this transfer",
                    ]);
                    return None;
                }
            }
        };
        Some(EtagSave {
            target,
            pending: None,
        })
    }

    /// Keep the ETag in `value`, what follows `ETag:` in a whole header
    /// line, without the blanks around it (`save_etag`), in place of one
    /// kept before, received after `redirects` followed. `false` if it
    /// could not be kept.
    fn save(&mut self, value: &[u8], redirects: u32) -> bool {
        let Some((&b'\n', _)) = value.split_last() else {
            return true;
        };
        // The newline ends the blanks skipped.
        let start = value.iter().take_while(|&&b| is_blank(b)).count();
        // A byte that is no space is no blank either: it is at `start`
        // or after it.
        let Some(end) = value.iter().rposition(|&b| !is_space(b)) else {
            return true;
        };
        let mut kept = Vec::new();
        if kept.try_extend_from_slice(&value[start..=end]).is_err() {
            return false;
        }
        self.pending = Some(Pending {
            etag: kept,
            redirects,
        });
        true
    }

    /// The transfer succeeded, `redirects` followed, and its output
    /// closed: write the ETag kept, if any, with a newline after it, a
    /// regular file emptied of the one it held first (`post_etag_save`).
    /// The ETag of a redirect since followed is not the resource's.
    pub(crate) fn commit(&mut self, _: &Closed, redirects: u32) -> Result<(), EtagFailed> {
        let Some(Pending { etag, .. }) = self.pending.take().filter(|p| p.redirects == redirects)
        else {
            return Ok(());
        };
        match &mut self.target {
            EtagTarget::Stdout(out) => {
                if out.fwrite(&etag) != etag.len() || out.fwrite(b"\n") != 1 {
                    return Err(EtagFailed);
                }
                out.flush().map_err(|_| EtagFailed)
            }
            EtagTarget::File(file) => {
                if file.metadata().is_ok_and(|m| m.is_file()) && fs::truncate(file, 0).is_err() {
                    return Err(EtagFailed);
                }
                file.write_all(&etag).map_err(|_| EtagFailed)?;
                file.write_all(b"\n").map_err(|_| EtagFailed)
            }
        }
    }

    /// Forget the ETag kept: the attempt that received it is to be made
    /// again, and the next one's response says its own.
    pub(crate) fn forget(&mut self) {
        self.pending = None;
    }
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// C's `ISSPACE`.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Where `--dump-header` writes, and the name it was given.
struct Dump {
    target: DumpTarget,
    name: Vec<u8>,
}

enum DumpTarget {
    Stdout(Stdout),
    Stderr,
    File(Stdio<File>),
}

impl DumpTarget {
    /// Write `line`: how much of it was taken (`fwrite`).
    fn fwrite(&mut self, line: &[u8]) -> usize {
        match self {
            DumpTarget::Stdout(out) => out.fwrite(line),
            // Standard error is unbuffered.
            DumpTarget::Stderr => unbuffered(&mut crate::stderr::Stderr, line),
            DumpTarget::File(file) => file.fwrite(line),
        }
    }

    /// Write what is held (`fflush`).
    fn flush(&mut self) -> Result<(), stdio::Failed> {
        match self {
            DumpTarget::Stdout(out) => out.flush(),
            DumpTarget::Stderr => Ok(()),
            DumpTarget::File(file) => file.flush(),
        }
    }

    /// Close the file, if the dump has one of its own (`fclose` of
    /// `heads`); standard output and error stay open.
    fn finish(self) -> Result<Closed, stdio::Failed> {
        match self {
            DumpTarget::File(file) => stdio::close(file),
            DumpTarget::Stdout(_) | DumpTarget::Stderr => Ok(Closed::nothing_opened()),
        }
    }
}

/// Why `--dump-header`'s file could not be set up.
pub(crate) enum DumpFailed {
    OutOfMemory,
    /// It could not be opened; said already.
    Open,
}

enum Target {
    Stdout(Stdout),
    /// `--out-null`.
    Null,
    /// A file, by name with a zero byte after it; opened when needed, and
    /// written through stdio's buffer as C's `fopen`ed one is.
    File {
        name: FileName,
        file: Option<Stdio<OutFile>>,
    },
}

/// An output file the transfer opened, and, under a name a server gave,
/// the flag another transfer of the run sets to take it back. Every byte
/// and every call on the file passes here, so once taken back nothing of
/// this transfer's reaches it: not what its buffer holds at the close,
/// nor a truncation for a retry, nor its times.
struct OutFile {
    file: File,
    taken: Option<TryArc<AtomicBool>>,
}

impl OutFile {
    /// The file, unless another transfer took it back.
    fn file(&self) -> Option<&File> {
        let taken = self
            .taken
            .as_ref()
            .is_some_and(|t| t.load(Ordering::Relaxed));
        (!taken).then_some(&self.file)
    }

    fn file_mut(&mut self) -> Option<&mut File> {
        self.file()?;
        Some(&mut self.file)
    }
}

impl stdio::Sink for OutFile {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self.file_mut() {
            Some(file) => stdio::Sink::write(file, bytes),
            None => Err(std::io::Error::other("taken back by another transfer")),
        }
    }

    fn layout(&self) -> stdio::Layout {
        self.file.layout()
    }
}

impl stdio::Close for OutFile {
    fn close(self) -> std::io::Result<()> {
        stdio::Close::close(self.file)
    }
}

/// An output file's name, ended by a zero byte, and who gave it: the
/// one value, so a name the response gives cannot be taken for the
/// user's, whose file it may replace (`is_cd_filename`).
enum FileName {
    /// The user's, from the command line or the URL.
    Given(Vec<u8>),
    /// The response's (`--remote-header-name`), which replaces no file
    /// unless `--clobber` says to.
    FromServer(Vec<u8>),
}

impl FileName {
    fn bytes(&self) -> &Vec<u8> {
        match self {
            FileName::Given(name) | FileName::FromServer(name) => name,
        }
    }

    fn bytes_mut(&mut self) -> &mut Vec<u8> {
        match self {
            FileName::Given(name) | FileName::FromServer(name) => name,
        }
    }
}

impl Output {
    /// Output to standard output.
    pub(crate) fn stdout(
        stdout: &Stdout,
        run: &ServerNamed,
        msgs: Messages,
    ) -> Result<Output, OutOfMemory> {
        Output::new(Target::Stdout(stdout.clone()), run, msgs)
    }

    /// Output dropped.
    pub(crate) fn null(run: &ServerNamed, msgs: Messages) -> Result<Output, OutOfMemory> {
        Output::new(Target::Null, run, msgs)
    }

    /// Output to the file `name`, not opened yet: whenever it is, it is
    /// taken back from a transfer of `run` writing it under a server's
    /// name.
    pub(crate) fn file(
        name: &[u8],
        run: &ServerNamed,
        msgs: Messages,
    ) -> Result<Output, OutOfMemory> {
        let mut owned = Vec::new();
        owned.try_extend_from_slice(name)?;
        owned.try_push(0)?;
        Output::new(
            Target::File {
                name: FileName::Given(owned),
                file: None,
            },
            run,
            msgs,
        )
    }

    fn new(target: Target, run: &ServerNamed, msgs: Messages) -> Result<Output, OutOfMemory> {
        let stream = Stream {
            target,
            bytes: 0,
            init: 0,
            show_headers: false,
            terminal: false,
            styled: false,
            binary_ok: false,
            no_buffer: false,
            clobber: Clobber::Default,
            name_from_header: None,
            dump: None,
            etag_save: None,
            num_headers: 0,
            after_blank: true,
            #[cfg(windows)]
            utf8seq: [0; 5],
            server_named: run.clone(),
            opened: None,
            made: false,
            taken: None,
            msgs,
        };
        Ok(Output(TryArc::try_new(Lock::new(stream))?))
    }

    pub(crate) fn stream(&self) -> curl_alloc::LockGuard<'_, Stream> {
        self.0.lock().expect("no panic holds it")
    }

    /// Write header lines to `name` too, as `--dump-header` asks: `-` is
    /// standard output and `%` standard error; a file is emptied first if
    /// `fresh`, then added to (`setup_headerfile`).
    pub(crate) fn dump_to(
        &self,
        name: &[u8],
        fresh: bool,
        stdout: &Stdout,
        server_named: &ServerNamed,
    ) -> Result<(), DumpFailed> {
        let mut owned = Vec::new();
        owned
            .try_extend_from_slice(name)
            .map_err(|OutOfMemory| DumpFailed::OutOfMemory)?;
        let mut stream = self.stream();
        // Standard output or error is made binary for the headers, as C
        // makes it, from now on for whatever else goes there too.
        let target = match name {
            b"%" => {
                fs::set_binary(fs::Std::Err);
                DumpTarget::Stderr
            }
            b"-" => {
                fs::set_binary(fs::Std::Out);
                DumpTarget::Stdout(stdout.clone())
            }
            _ => {
                let mut c_name = Vec::new();
                c_name
                    .try_extend_from_slice(name)
                    .and_then(|()| c_name.try_push(0))
                    .map_err(|OutOfMemory| DumpFailed::OutOfMemory)?;
                let c_name = Stream::c_name(&c_name);
                let keep = if fresh {
                    Keep::Nothing
                } else {
                    Keep::Everything
                };
                match fs::open_write(c_name, keep, NEW_FILE_MODE) {
                    Ok(file) => {
                        server_named.take_back_file(&file, keep);
                        DumpTarget::File(Stdio::new(file))
                    }
                    Err(_) => {
                        stream.msgs.error(&[b"Failed to open ", name]);
                        return Err(DumpFailed::Open);
                    }
                }
            }
        };
        stream.dump = Some(Dump {
            target,
            name: owned,
        });
        Ok(())
    }

    /// The write handler: none of the stream's for output dropped, whose
    /// target never changes.
    pub(crate) fn body_handler(&self) -> Result<Handler<dyn WriteHandler>, OutOfMemory> {
        if matches!(self.stream().target, Target::Null) {
            return Handler::write(NullBody);
        }
        Handler::write(Body(self.clone()))
    }

    /// The header handler.
    pub(crate) fn header_handler(&self) -> Result<Handler<dyn HeaderHandler>, OutOfMemory> {
        Handler::header(Headers(self.clone()))
    }
}

/// HTTP or HTTPS, which the tool treats alike (`proto_http`,
/// `proto_https`).
pub(crate) fn is_http(protocol: Option<Protocol>) -> bool {
    matches!(protocol, Some(Protocol::Http | Protocol::Https))
}

/// Say that an attempt's `bytes` are dropped, for the next.
fn note_thrown_away(msgs: Messages, bytes: u64) {
    if let Ok(n) = curl_alloc::try_format(format_args!("{bytes}")) {
        msgs.note(&[b"Throwing away ", n.as_bytes(), b" bytes"]);
    }
}

/// Whether `--retry` takes an HTTP response of this status for a failure
/// that may pass (`retrycheck`).
pub(crate) fn may_pass(code: i32) -> bool {
    matches!(code, 408 | 429 | 500 | 502 | 503 | 504 | 522 | 524)
}

/// The most held of a body that is to be tried again: a longer one goes to
/// the file, if none of its name is there.
const HELD_BODY: usize = 1024 * 1024;

/// The most names tried for a file not to clobber (`MAX_CLOBBER_ATTEMPTS`).
const MAX_CLOBBER: u32 = 9999;

/// `name`, a file name ended by a zero byte, opened only if nothing has
/// it, or else the first of its numbered names that nothing has, which
/// `name` then becomes (`tool_create_output_file`). On failure `name` is
/// left as it was, and the error is the last name's.
fn open_unclobbered(name: &mut Vec<u8>) -> std::io::Result<File> {
    let first = fs::open_write(Stream::c_name(name), Keep::Absent, NEW_FILE_MODE);
    let mut err = match first {
        Ok(f) => return Ok(f),
        Err(e) => e,
    };
    #[cfg_attr(not(feature = "debug-hooks"), expect(unused_mut))]
    let mut max = MAX_CLOBBER;
    // The debug test build takes the limit from `CURL_MAX_CLOBBER`.
    #[cfg(feature = "debug-hooks")]
    // C reads the number the whole value starts with; the one its first
    // 32 bytes start with differs only where zeros lead it past them.
    if let curl_os::env::Var::Value(given) | curl_os::env::Var::TooLong { cut: given } =
        curl_os::env::var_into(b"CURL_MAX_CLOBBER", &mut [0u8; 32])
        && let Some(n) = crate::memlimit(given).filter(|&n| n <= 100_000)
    {
        max = n as u32;
    }
    let base = &name[..name.len() - 1];
    let mut next = 1;
    while matches!(
        err.kind(),
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::IsADirectory
    ) && next < max
    {
        let numbered = clobber_name(base, next).map_err(|OutOfMemory| err_oom())?;
        next += 1;
        match fs::open_write(Stream::c_name(&numbered), Keep::Absent, NEW_FILE_MODE) {
            Ok(f) => {
                *name = numbered;
                return Ok(f);
            }
            Err(e) => err = e,
        }
    }
    Err(err)
}

fn err_oom() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::OutOfMemory)
}

/// `name` numbered `n`, ended by a zero byte: before its extension if its
/// base name has one, after it if not (`clobber_name`).
fn clobber_name(name: &[u8], n: u32) -> Result<Vec<u8>, OutOfMemory> {
    let base = name.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let dot = name[base..]
        .iter()
        .rposition(|&b| b == b'.')
        .map(|i| base + i);
    let mut out = Vec::new();
    match dot {
        Some(dot) if dot != base && dot + 1 < name.len() => {
            out.try_extend_from_slice(&name[..dot])?;
            push_number(&mut out, b'-', n)?;
            out.try_extend_from_slice(&name[dot..])?;
        }
        _ => {
            out.try_extend_from_slice(name)?;
            push_number(&mut out, b'.', n)?;
        }
    }
    out.try_push(0)?;
    Ok(out)
}

/// `sep` and `n` in decimal, after what `out` holds.
fn push_number(out: &mut Vec<u8>, sep: u8, n: u32) -> Result<(), OutOfMemory> {
    out.try_push(sep)?;
    let mut digits = [0u8; 10];
    let mut cursor = std::io::Cursor::new(&mut digits[..]);
    write!(cursor, "{n}").expect("a u32 fits in ten digits");
    let len = cursor.position() as usize;
    out.try_extend_from_slice(&digits[..len])
}

impl Stream {
    /// Header lines with a colon in the last response's head.
    pub(crate) fn num_headers(&self) -> u64 {
        self.num_headers
    }

    /// The output file's name, if the output is a file.
    pub(crate) fn file_name(&self) -> Option<&[u8]> {
        match &self.target {
            Target::File { name, .. } => Some(&name.bytes()[..name.bytes().len() - 1]),
            Target::Stdout(_) | Target::Null => None,
        }
    }

    fn c_name(name: &[u8]) -> &CStr {
        CStr::from_bytes_with_nul(name).expect("a file name, ended by a zero byte")
    }

    /// Open the output file to add to what it holds, for a download
    /// resumed `from` an offset: where the output starts, which an
    /// attempt thrown away is cut back to, whatever the file's size. C
    /// reports the failure itself (`setup_outfile`).
    pub(crate) fn open_to_append(&mut self, from: u64) -> bool {
        let Target::File { name, file } = &mut self.target else {
            unreachable!("only a file is resumed");
        };
        let name = name.bytes();
        match fs::open_write(Stream::c_name(name), Keep::Everything, NEW_FILE_MODE) {
            Ok(f) => {
                // What it holds is a server's, not the start of the
                // user's download, which nothing is added to.
                let why: &[u8] = match self.server_named.take_back_file(&f, Keep::Everything) {
                    TakenBack::Users => b"",
                    TakenBack::Held => {
                        b"': another transfer is writing it under a name a server gave"
                    }
                    TakenBack::Written => {
                        b"': another transfer wrote it under a name a server gave"
                    }
                };
                if !why.is_empty() {
                    let shown = &name[..name.len() - 1];
                    self.msgs.error(&[b"cannot resume '", shown, why]);
                    return false;
                }
                // The offset resumed from, the file's size only for
                // `-C -` (`outs->init = config->resume_from`).
                self.init = from;
                *file = Some(Stdio::new(OutFile {
                    file: f,
                    taken: None,
                }));
                self.opened_now()
            }
            Err(_) => {
                let shown = &name[..name.len() - 1];
                self.msgs.error(&[b"cannot open '", shown, b"'"]);
                false
            }
        }
    }

    /// Create the output file, emptied, if it is one not open yet
    /// (`tool_create_output_file`). Asked before each write of the body,
    /// so the check is inlined and the opening is not.
    #[inline]
    fn create(&mut self) -> bool {
        match &self.target {
            Target::File { file: None, .. } => self.open_created(),
            Target::File { .. } | Target::Stdout(_) | Target::Null => true,
        }
    }

    #[inline(never)]
    fn open_created(&mut self) -> bool {
        let Target::File { name, file } = &mut self.target else {
            unreachable!("only a file is opened");
        };
        let from = self.name_from_header.as_ref();
        let late = from.is_some_and(|f| f.late);
        let again = from.is_some_and(|f| f.again);
        // Whether none was there is asked only where it matters.
        let mut made = true;
        let mut emptied = |name: &[u8]| {
            let name = Stream::c_name(name);
            if again && let Ok(file) = fs::open_write(name, Keep::Absent, NEW_FILE_MODE) {
                return Ok(file);
            }
            made = false;
            fs::open_write(name, Keep::Nothing, NEW_FILE_MODE)
        };
        let opened = match (self.clobber, &*name) {
            (Clobber::Never, _) => open_unclobbered(name.bytes_mut()),
            // A name the server gives does not replace a file, nor does
            // the URL's while the server may still give another.
            (Clobber::Default, FileName::FromServer(name)) => {
                fs::open_write(Stream::c_name(name), Keep::Absent, NEW_FILE_MODE)
            }
            (Clobber::Default, FileName::Given(name)) if late => {
                fs::open_write(Stream::c_name(name), Keep::Absent, NEW_FILE_MODE)
            }
            (Clobber::Default, FileName::Given(name))
            | (Clobber::Always, FileName::Given(name) | FileName::FromServer(name)) => {
                emptied(name)
            }
        };
        self.made = made;
        let name = name.bytes_mut();
        match opened {
            Ok(f) => {
                *file = Some(Stdio::new(OutFile {
                    file: f,
                    taken: None,
                }));
                self.bytes = 0;
                self.init = 0;
                self.opened_now()
            }
            Err(e) => {
                let shown = &name[..name.len() - 1];
                let reason = os_message(&e);
                self.msgs
                    .warn(&[b"Failed to open the file ", shown, b": ", reason.as_bytes()]);
                false
            }
        }
    }

    /// The output file was just opened: which file it is, and, under a
    /// name a server gave, held for the run, or else taken back from any
    /// transfer that holds it so. False if it could not be held.
    fn opened_now(&mut self) -> bool {
        if let Some(taken) = &self.taken {
            self.server_named.release(&taken.flag);
        }
        // The file it replaces may have been taken back unsaid.
        self.say_taken_back();
        self.taken = None;
        let Target::File {
            name,
            file: Some(file),
        } = &mut self.target
        else {
            unreachable!("only a file opened");
        };
        let from_server = matches!(name, FileName::FromServer(_));
        let sink = file.get_mut();
        self.opened = fs::status_of(&sink.file).ok().and_then(|s| s.id());
        let Some(id) = self.opened else {
            return true;
        };
        if !from_server {
            // One resumed onto was no server's; any other is emptied.
            self.server_named.take_back(id, Keep::Nothing);
            return true;
        }
        match self.server_named.hold(id) {
            Ok(flag) => {
                sink.taken = Some(flag.clone());
                self.taken = Some(Taken { flag, said: false });
                true
            }
            Err(OutOfMemory) => false,
        }
    }

    /// Another transfer of the run opened this one's file under a name the
    /// user gave: it is that one's to write.
    fn taken_back(&self) -> bool {
        self.taken
            .as_ref()
            .is_some_and(|t| t.flag.load(Ordering::Relaxed))
    }

    /// Say, once, that the file was taken back, by the name this transfer
    /// opened it under: the user's name for it wins, and this transfer
    /// writes it no more.
    fn say_taken_back(&mut self) {
        let Some(taken) = self.taken.as_mut() else {
            return;
        };
        if taken.said || !taken.flag.load(Ordering::Relaxed) {
            return;
        }
        taken.said = true;
        let Target::File { name, .. } = &self.target else {
            unreachable!("only a file is taken back");
        };
        let name = name.bytes();
        self.msgs.warn(&[
            b"\"",
            &name[..name.len() - 1],
            b"\" is also an output file named on the command line, which takes \
              precedence; not writing the server-named file",
        ]);
    }

    /// Whether `--remove-on-error` may remove the output file: it is the
    /// file this transfer opened, still by its name, and no other
    /// transfer of the run took it back. C removes whatever the name
    /// names by then.
    pub(crate) fn removable(&self) -> bool {
        let Some(name) = self.file_name() else {
            return false;
        };
        if self.taken_back() {
            return false;
        }
        match self.opened {
            Some(id) => fs::with_c_name(name, fs::stat).is_ok_and(|s| s.id() == Some(id)),
            // Not a regular file: removal is skipped, and said, by name.
            None => true,
        }
    }

    /// Bytes written since the file was opened or last kept.
    pub(crate) fn written(&self) -> u64 {
        self.bytes
    }

    /// Where the bytes written start in the file.
    pub(crate) fn start(&self) -> u64 {
        self.init
    }

    /// The output is a file, open (`outs->fopened && outs->stream`).
    pub(crate) fn is_open_file(&self) -> bool {
        matches!(self.target, Target::File { file: Some(_), .. })
    }

    /// The file the output goes to, if it is open.
    pub(crate) fn open_file(&self) -> Option<&File> {
        match &self.target {
            Target::File {
                file: Some(file), ..
            } => file.get_ref().file(),
            _ => None,
        }
    }

    /// Keep what was written, for the next attempt to add to: where that
    /// one starts. `None` past the largest size C can hold.
    pub(crate) fn keep(&mut self) -> Option<u64> {
        let end = self
            .init
            .checked_add(self.bytes)
            .filter(|&e| e < i64::MAX as u64)?;
        self.init = end;
        self.bytes = 0;
        Some(end)
    }

    /// Drop what is held of a body, or was written to a regular file, for
    /// the next attempt to write again (`retrycheck`). Standard output and
    /// what cannot be truncated keep it. False if the file could not be
    /// truncated; said already.
    pub(crate) fn throw_away(&mut self) -> bool {
        if let Some(from) = &mut self.name_from_header {
            from.held.clear();
            let body = std::mem::take(&mut from.body);
            if !body.is_empty() {
                note_thrown_away(self.msgs, body.len() as u64);
                return true;
            }
        }
        let Target::File {
            file: Some(file), ..
        } = &mut self.target
        else {
            return true;
        };
        if self.bytes == 0 {
            return true;
        }
        let Some(regular) = file
            .get_ref()
            .file()
            .map(|f| f.metadata().is_ok_and(|m| m.is_file()))
        else {
            self.msgs.error(&[b"Failed to truncate file"]);
            return false;
        };
        if !regular {
            return true;
        }
        // Unchecked, as in C: a failure shows in the truncation.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failure shows in the truncation"
        )]
        let _ = file.flush();
        note_thrown_away(self.msgs, self.bytes);
        // The debug test build fails it on request.
        let fail = cfg!(feature = "debug-hooks") && curl_os::env::is_set(b"CURL_DBG_TRUNCATE_FAIL");
        if fail
            || file
                .get_ref()
                .file()
                .is_none_or(|f| fs::truncate(f, self.init).is_err())
        {
            self.msgs.error(&[b"Failed to truncate file"]);
            return false;
        }
        // Written on from where it now ends.
        let end = file
            .get_mut()
            .file_mut()
            .map(|f| std::io::Seek::seek(f, std::io::SeekFrom::End(0)));
        if !matches!(end, Some(Ok(_))) {
            self.msgs.error(&[b"Failed seeking to end of file"]);
            return false;
        }
        self.bytes = 0;
        true
    }

    /// Write `bytes` through the stream's buffer: how many were taken
    /// (`fwrite`).
    fn fwrite(&mut self, bytes: &[u8]) -> usize {
        match &mut self.target {
            Target::Stdout(out) => out.fwrite(bytes),
            Target::Null => bytes.len(),
            Target::File { file, .. } => {
                let took = file.as_mut().expect("created before writing").fwrite(bytes);
                if took != bytes.len() {
                    self.say_taken_back();
                }
                took
            }
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.fwrite(bytes) == bytes.len() {
            Ok(())
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::WriteZero))
        }
    }

    /// Write what the stream holds, if it is open (`fflush`).
    pub(crate) fn flush(&mut self) -> Result<(), stdio::Failed> {
        match &mut self.target {
            Target::Stdout(out) => out.flush(),
            Target::File {
                file: Some(file), ..
            } => {
                let flushed = file.flush();
                if flushed.is_err() {
                    self.say_taken_back();
                }
                flushed
            }
            Target::Null | Target::File { file: None, .. } => Ok(()),
        }
    }

    /// The output is standard output (`!outs->regular_file`).
    pub(crate) fn to_stdout(&self) -> bool {
        matches!(self.target, Target::Stdout(_))
    }

    /// A write to the open stream failed (`ferror`).
    pub(crate) fn failed(&self) -> bool {
        matches!(&self.target, Target::File { file: Some(file), .. } if file.failed())
    }

    /// Set the output file's access and modification times to `t`
    /// (`setfiletime`), through the file this transfer opened, what it
    /// holds written out first so that its close changes neither. None
    /// where no file is open, or what it held could not be written, which
    /// its close says: a file the transfer did not open keeps its times
    /// whatever its name.
    pub(crate) fn date(&mut self, t: i64) -> Option<std::io::Result<()>> {
        let Target::File {
            file: Some(file), ..
        } = &mut self.target
        else {
            return None;
        };
        file.flush().ok()?;
        Some(fs::set_times(file.get_ref().file()?, t))
    }

    /// Close the output file, if one is open (`fclose`): whether what it
    /// held could be written, and if it could, the proof that the ETag
    /// may now be written (`EtagSave::commit`).
    pub(crate) fn close(&mut self) -> Result<Closed, stdio::Failed> {
        if let Some(taken) = &self.taken {
            self.server_named.release(&taken.flag);
        }
        // Released, it is taken back no more: said now if it was, also
        // when nothing was written after.
        self.say_taken_back();
        match &mut self.target {
            Target::File { file, .. } => file
                .take()
                .map_or(Ok(Closed::nothing_opened()), stdio::close),
            Target::Stdout(_) | Target::Null => Ok(Closed::nothing_opened()),
        }
    }

    /// Close `--dump-header`'s file, if one is open: every line was
    /// flushed as it came, so only the close itself is left to fail.
    pub(crate) fn close_dump(&mut self) -> Result<Closed, stdio::Failed> {
        self.dump
            .take()
            .map_or(Ok(Closed::nothing_opened()), |dump| dump.target.finish())
    }

    /// `tool_write_cb`.
    pub(crate) fn body(&mut self, body: &[u8]) -> Write {
        if matches!(self.target, Target::Null) {
            return Write::Accepted;
        }
        if self.holds(body) {
            let from = self.name_from_header.as_mut().expect("it holds the body");
            return match from.body.try_extend_from_slice(body) {
                Ok(()) => Write::Accepted,
                Err(OutOfMemory) => Write::Fail,
            };
        }
        if !self.create() {
            // Said once: what is held is not tried again at the end.
            if let Some(from) = &mut self.name_from_header {
                from.body.clear();
            }
            return Write::Fail;
        }
        if self.terminal && self.bytes < BINARY_CHECK && !self.binary_ok && body.contains(&0) {
            self.msgs.warn(&[
                b"Binary output can mess up your terminal. Use \"--output -\" to tell curl to \
                  output it to your terminal anyway, or consider \"--output <FILE>\" to save \
                  to a file.",
            ]);
            return Write::Fail;
        }
        // To a console on Windows, as UTF-16, past the C library and
        // without the header lines held (`win_console`).
        #[cfg(windows)]
        let console = self.write_console(body);
        #[cfg(not(windows))]
        let console: Option<Result<(), Failed>> = None;
        let took = match console {
            Some(Ok(())) => body.len(),
            Some(Err(Failed)) => return Write::Fail,
            None => {
                if self.write_held().is_err() {
                    return Write::Fail;
                }
                self.fwrite(body)
            }
        };
        if took == body.len() {
            self.bytes += body.len() as u64;
        }
        // `--no-buffer` writes it out now.
        if self.no_buffer && self.flush().is_err() {
            return Write::Fail;
        }
        if took == body.len() {
            Write::Accepted
        } else {
            Write::Took(took)
        }
    }

    /// Write `body` to the output's console, if it is one, as C's tool
    /// does on Windows: if it is a character device and a console's
    /// screen buffer (`isatty` and `GetConsoleScreenBufferInfo`). `None`
    /// when it is not.
    #[cfg(windows)]
    fn write_console(&mut self, body: &[u8]) -> Option<Result<(), Failed>> {
        use std::os::windows::io::AsHandle as _;
        let seq = &mut self.utf8seq;
        let write = |file: &File| {
            let handle = file.as_handle();
            if !curl_os::terminal::is_character_device(handle) {
                return None;
            }
            let console = curl_os::terminal::Console::of(handle)?;
            Some(console::write(console, seq, body))
        };
        match &self.target {
            Target::Stdout(out) => out.with_file(|file| file.and_then(write)),
            Target::File {
                file: Some(file), ..
            } => file.get_ref().file().and_then(write),
            Target::File { file: None, .. } | Target::Null => None,
        }
    }

    /// The `--dump-header` side of `tool_header_cb`: every line, flushed.
    fn dump(&mut self, line: &[u8]) -> Write {
        let Some(dump) = &mut self.dump else {
            return Write::Accepted;
        };
        // A line not all taken is a count for the library to report.
        let took = dump.target.fwrite(line);
        if took < line.len() {
            return Write::Took(took);
        }
        match dump.target.flush() {
            Ok(()) => Write::Accepted,
            Err(stdio::Failed) => {
                self.msgs
                    .error(&[b"Failed writing headers to ", &dump.name]);
                Write::Fail
            }
        }
    }

    /// The output side of `tool_header_cb`: shown header lines, their
    /// names in bold on a terminal, of a response to the transfer's URL
    /// `url`, or of what `origin` says, `redirects` followed by then.
    fn header(
        &mut self,
        line: &[u8],
        protocol: Option<Protocol>,
        code: Option<i32>,
        url: Option<&[u8]>,
        origin: HeaderOrigin,
        redirects: u32,
    ) -> Write {
        if self.after_blank {
            self.num_headers = 0;
        }
        self.after_blank = matches!(line.first(), Some(b'\r' | b'\n'));
        // The status line is no header, though its text have a colon.
        let status_line = line.len() >= 5
            && (line[..5].eq_ignore_ascii_case(b"HTTP/")
                || line[..5].eq_ignore_ascii_case(b"RTSP/"));
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .filter(|_| !status_line);
        if colon.is_some() {
            self.num_headers += 1;
        }
        let dumped = self.dump(line);
        if dumped != Write::Accepted {
            return dumped;
        }
        // An ETag is saved, and a name taken, from a 2xx or 3xx response
        // only; an ETag saved is not looked at for a name. The code is
        // the last response's as a proxy answers a CONNECT, a redirect's
        // after one: the proxy's ETag is not the resource's, and is not
        // saved, where C saves it (DIVERGENCE.md).
        let http = is_http(protocol);
        if let Some(from) = &mut self.name_from_header {
            from.passing = from.again && http && code.is_some_and(may_pass);
        }
        let answered = code.is_some_and(|c| matches!(c / 100, 2 | 3));
        let mut named = false;
        let etag = line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"etag:");
        if http
            && answered
            && etag
            && let Some(save) = &mut self.etag_save
        {
            if origin != HeaderOrigin::Connect && !save.save(&line[5..], redirects) {
                return Write::Fail;
            }
        } else if http && self.name_from_header.is_some() && answered {
            match self.name_from(line, code.unwrap_or(0)) {
                Naming::Held => return Write::Accepted,
                Naming::Failed => return Write::Fail,
                Naming::Shown => named = true,
            }
        }
        // C shows them for HTTP, HTTPS, RTSP, RTSPS and FILE.
        if !self.show_headers
            || !matches!(
                protocol,
                Some(
                    Protocol::File
                        | Protocol::Http
                        | Protocol::Https
                        | Protocol::Rtsp
                        | Protocol::Rtsps
                )
            )
        {
            return Write::Accepted;
        }
        // An interim response's lines wait for the name too.
        if http && !named && self.name_from_header.is_some() {
            return match self.hold(line) {
                Ok(()) => Write::Accepted,
                Err(OutOfMemory) => Write::Fail,
            };
        }
        if !self.create() {
            return Write::Fail;
        }
        let colon = colon.filter(|_| self.styled);
        // C does not check these writes: a failure shows when the output
        // is next written, flushed or closed.
        match colon {
            Some(at) => {
                let (name, value) = (&line[..at], &line[at + 1..]);
                for part in [BOLD, name, BOLD_OFF, b":"] {
                    self.fwrite(part);
                }
                if names_location(name) {
                    let mut buf = [0u8; 64];
                    let vte = match curl_os::env::var_into(b"VTE_VERSION", &mut buf) {
                        curl_os::env::Var::Unset => None,
                        curl_os::env::Var::Value(v) => Some(v),
                        // C reads the version the whole value starts
                        // with; the one its first 64 bytes start with
                        // differs only where zeros lead it past them.
                        curl_os::env::Var::TooLong { cut } => Some(cut),
                    };
                    self.linked_location(value, url, vte);
                } else {
                    self.fwrite(value);
                }
            }
            None => {
                self.fwrite(line);
            }
        }
        Write::Accepted
    }
}

impl Stream {
    /// A `Location:` line's `value`, after its colon, made a link to the
    /// URL it leads to from `url`, where that is HTTP or FTP, with or
    /// without TLS, and the terminal, its `VTE_VERSION` given as `vte`,
    /// shows links well (`write_linked_location`). The link starts after
    /// the leading blanks and ends after the line's end.
    fn linked_location(&mut self, value: &[u8], url: Option<&[u8]>, vte: Option<&[u8]>) {
        let skipped = value
            .iter()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count();
        match url.and_then(|url| link_target(&value[skipped..], url, vte)) {
            Some(target) => {
                for part in [
                    &value[..skipped],
                    LINK,
                    &target,
                    LINK_END,
                    &value[skipped..],
                    LINK,
                    LINK_END,
                ] {
                    self.fwrite(part);
                }
            }
            None => {
                self.fwrite(value);
            }
        }
    }

    /// The `--remote-header-name` side of `tool_header_cb`
    /// (`content_disposition`): a 3xx's `Location:` names the file for
    /// now; `Content-Disposition:` names it for good with its `filename=`,
    /// and has it made, with the lines held written to it.
    fn name_from(&mut self, line: &[u8], code: i32) -> Naming {
        let starts = |prefix: &[u8]| {
            line.len() > prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix)
        };
        if starts(b"Location:") && code / 100 == 3 {
            let at = 9 + blanks(&line[9..]);
            if at < line.len()
                && let Some(name) = file_name_in(&line[at..], None)
                && !self.rename(name)
            {
                return Naming::Failed;
            }
        } else if starts(b"Trailer:") {
            if line[8..]
                .split(|&b| b == b',')
                .any(|f| f.trim_ascii().eq_ignore_ascii_case(b"Content-Disposition"))
                && let Some(from) = self.name_from_header.as_mut()
            {
                from.late = true;
            }
        } else if starts(b"Content-disposition:") {
            match self.disposition(line) {
                Ok(true) => {}
                Ok(false) | Err(OutOfMemory) => return Naming::Failed,
            }
        }
        if self.name_from_header.is_some() && self.show_headers {
            return match self.hold(line) {
                Ok(()) => Naming::Held,
                Err(OutOfMemory) => Naming::Failed,
            };
        }
        Naming::Shown
    }

    /// The `filename=` of a `Content-Disposition:` line, if it has one
    /// that names a file (encoded ones, `filename*=`, are not read), which
    /// makes the file. A line naming none makes nothing: a later one may
    /// still name it, and the name from the URL made now would empty a
    /// file that `-J` leaves alone. The file is made as the body comes or
    /// the transfer ends (`content_disposition`). Whether all went well.
    fn disposition(&mut self, line: &[u8]) -> Result<bool, OutOfMemory> {
        let mut at = 20;
        loop {
            while at < line.len() && line[at] != 0 && !line[at].is_ascii_alphabetic() {
                at += 1;
            }
            if at + 9 > line.len() {
                break;
            }
            if !line[at..at + 9].eq_ignore_ascii_case(b"filename=") {
                // Not it: the next parameter.
                while at < line.len() && line[at] != 0 && line[at] != b';' {
                    at += 1;
                }
                if at < line.len() && line[at] != 0 {
                    continue;
                }
                break;
            }
            at += 9;
            at += blanks(&line[at..]);
            if let Some(name) = file_name_in(&line[at..], Some(b';')) {
                if !self.rename(name) {
                    return Ok(false);
                }
                // Named for good: what follows is shown as it comes.
                let held = self.name_from_header.take().map(|f| f.held);
                if !self.create() || self.write_lines(held.as_deref().unwrap_or(&[])).is_err() {
                    return Ok(false);
                }
            }
            break;
        }
        Ok(true)
    }

    /// Make the file at the transfer's end if nothing made it, with the
    /// header lines held for a name the server never gave written to it
    /// (`post_output_handling`). Whether all went well.
    pub(crate) fn create_at_end(&mut self) -> bool {
        self.create() && self.write_held().is_ok()
    }

    /// Name the file `name`, in the output directory if one is given,
    /// as the server says (`set_filename`); not once it is open, unless
    /// for an attempt whose bytes were thrown away, which made it: it is
    /// then removed. One that was there was emptied, which fails.
    fn rename(&mut self, name: Vec<u8>) -> bool {
        if self.is_open_file() && self.made && self.bytes == 0 && !self.remove_made() {
            return false;
        }
        let dir = self
            .name_from_header
            .as_ref()
            .and_then(|f| f.dir.as_deref());
        let Target::File {
            name: current,
            file,
        } = &mut self.target
        else {
            return false;
        };
        if file.is_some() {
            return false;
        }
        let mut full = Vec::new();
        let made = (|| {
            if let Some(dir) = dir {
                full.try_extend_from_slice(dir)?;
                full.try_push(b'/')?;
            }
            full.try_extend_from_slice(&name)?;
            full.try_push(0)
        })();
        if made.is_err() {
            return false;
        }
        *current = FileName::FromServer(full);
        true
    }

    /// Close and remove the file this transfer made, if it is still by its
    /// name. Whether it is gone.
    fn remove_made(&mut self) -> bool {
        self.removable()
            && self.close().is_ok()
            && self
                .file_name()
                .is_some_and(|name| fs::with_c_name(name, fs::remove).is_ok())
    }

    /// Whether `body` is of a response to be tried again, to hold while its
    /// file is neither named nor open.
    fn holds(&mut self, body: &[u8]) -> bool {
        let unopened = matches!(self.target, Target::File { file: None, .. });
        let Some(from) = self.name_from_header.as_mut().filter(|_| unopened) else {
            return false;
        };
        if !from.passing {
            return false;
        }
        let held = from.body.len() + body.len() <= HELD_BODY;
        if !held {
            // It goes to the file, which must not be one that is there.
            from.late = true;
        }
        held
    }

    /// Some of a body is held, for a file not made yet.
    pub(crate) fn holds_body(&self) -> bool {
        self.name_from_header
            .as_ref()
            .is_some_and(|f| !f.body.is_empty())
    }

    /// The attempt that comes is the last there may be, or not.
    pub(crate) fn last_attempt(&mut self, last: bool) {
        if let Some(from) = &mut self.name_from_header {
            from.again = !last;
            from.passing = false;
            from.late = false;
        }
    }

    /// Hold `line` until the file is named (`buffer_header`).
    fn hold(&mut self, line: &[u8]) -> Result<(), OutOfMemory> {
        let from = self
            .name_from_header
            .as_mut()
            .expect("held only while unnamed");
        let mut copy = Vec::new();
        copy.try_extend_from_slice(line)?;
        from.held.try_push(copy)
    }

    /// Write the lines held, as they came, and the body, and forget them
    /// (`tool_write_headers`).
    fn write_held(&mut self) -> std::io::Result<()> {
        let (held, body) = match &mut self.name_from_header {
            Some(from) => (
                std::mem::take(&mut from.held),
                std::mem::take(&mut from.body),
            ),
            None => return Ok(()),
        };
        self.write_lines(&held)?;
        self.write_all(&body)?;
        self.bytes += body.len() as u64;
        Ok(())
    }

    fn write_lines(&mut self, lines: &[Vec<u8>]) -> std::io::Result<()> {
        lines.iter().try_for_each(|line| self.write_all(line))
    }
}

/// Write `bytes` to `to` straight through until done or a write fails:
/// how many were written, as `fwrite` counts on an unbuffered stream.
fn unbuffered(to: &mut impl std::io::Write, bytes: &[u8]) -> usize {
    let mut at = 0;
    while at < bytes.len() {
        match to.write(&bytes[at..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => at += n,
        }
    }
    at
}

/// `s` up to the first `at` in it.
fn cut(s: &[u8], at: u8) -> &[u8] {
    match s.iter().position(|&b| b == at) {
        Some(end) => &s[..end],
        None => s,
    }
}

/// How many blanks `s` starts with.
fn blanks(s: &[u8]) -> usize {
    s.iter().take_while(|&&b| b == b' ' || b == b'\t').count()
}

/// The file name in `value`, the rest of a header line (`parse_filename`):
/// up to `stop`, or the quote it starts with, for `Content-Disposition`;
/// without a query or fragment for `Location`. Only the part after the
/// last slash or backslash is kept, up to a line end, and made fit on
/// Windows. Nothing, `.` or `..` names no file, nor a name Windows could
/// not make fit.
fn file_name_in(value: &[u8], stop: Option<u8>) -> Option<Vec<u8>> {
    // C reads it as a string.
    let mut s = &value[..value.iter().position(|&b| b == 0).unwrap_or(value.len())];
    match stop {
        Some(mut stop) => {
            if let Some(&quote @ (b'\'' | b'"')) = s.first() {
                stop = quote;
                s = &s[1..];
            }
            s = cut(s, stop);
        }
        None => s = cut(cut(s, b'?'), b'#'),
    }
    for separator in *b"/\\" {
        if let Some(at) = s.iter().rposition(|&b| b == separator) {
            s = &s[at + 1..];
        }
    }
    s = cut(cut(s, b'\r'), b'\n');
    let mut name = Vec::new();
    name.try_extend_from_slice(s).ok()?;
    // On Windows the name is made fit first, no path and no device in it.
    let name = sanitize::for_windows(name, Allow::NOTHING).ok()?;
    if name.is_empty() || name == b"." || name == b".." {
        return None;
    }
    Some(name)
}

/// `--stderr`: from now on standard error goes to the file `name`,
/// emptied, or to standard output for `-` (`tool_set_stderr_file`). A file
/// that cannot be opened is warned of, and standard error stays.
pub(crate) fn redirect_stderr(name: &[u8], msgs: &Messages) {
    let moved = if name == b"-" {
        fs::stderr_to(&std::io::stdout())
    } else {
        fs::with_c_name(name, |c| fs::open_write(c, Keep::Nothing, NEW_FILE_MODE))
            .and_then(|file| fs::stderr_to(&file))
    };
    if moved.is_err() {
        // C's text, with its prefix twice.
        msgs.warn(&[b"Warning: Failed to open ", name]);
    }
}

struct Body(Output);

impl WriteHandler for Body {
    fn write(&self, _: &mut curl_core::handler::WriteCx<'_>, body: &[u8]) -> Write {
        self.0.stream().body(body)
    }
}

/// The write handler of output dropped: the body goes before the stream
/// is reached, as C's callback returns first for `outs->out_null`.
struct NullBody;

impl WriteHandler for NullBody {
    fn write(&self, _: &mut curl_core::handler::WriteCx<'_>, _: &[u8]) -> Write {
        Write::Accepted
    }
}

struct Headers(Output);

impl HeaderHandler for Headers {
    fn header(
        &self,
        cx: &mut curl_core::handler::WriteCx<'_>,
        line: &[u8],
        origin: HeaderOrigin,
    ) -> Write {
        let report = cx.info(cx.me());
        let protocol = report.and_then(|r| r.protocol());
        let code = report.and_then(|r| r.response_code());
        let url = report.and_then(|r| r.url());
        let redirects = report.map_or(0, |r| r.redirects());
        self.0
            .stream()
            .header(line, protocol, code, url, origin, redirects)
    }
}

/// Whether a header `name` is taken for `Location`, as `curl_strnequal`
/// compares them: a shorter name that starts it is.
fn names_location(name: &[u8]) -> bool {
    let location = b"Location";
    name.len() <= location.len() && name.eq_ignore_ascii_case(&location[..name.len()])
}

/// What a `Location:` links to, `location` without its leading blanks
/// resolved against `url`, or nothing to link: a terminal that may show
/// links badly, its `VTE_VERSION` given as `vte`, a URL that does not
/// resolve, or one whose scheme is not HTTP or FTP, with or without TLS.
fn link_target(location: &[u8], url: &[u8], vte: Option<&[u8]>) -> Option<Vec<u8>> {
    // VTE 0.48.1 and older show some links badly.
    if let Some(version) = vte {
        let digits = version.iter().take_while(|b| b.is_ascii_digit()).count();
        let number = std::str::from_utf8(&version[..digits])
            .ok()
            .and_then(|d| d.parse::<i64>().ok());
        if number.is_none_or(|n| n <= 4801) {
            return None;
        }
    }
    let end = location
        .iter()
        .rposition(|&b| b != b'\r' && b != b'\n')
        .map_or(0, |at| at + 1);
    // C copies it as a string: it ends at a zero byte.
    let location = location[..end]
        .split(|&b| b == 0)
        .next()
        .unwrap_or_default();
    let mut parsed = Url::parse(url, ParseOptions::NONE).ok()?;
    parsed
        .set(Part::Url, Some(location), SetOptions::NONE)
        .ok()?;
    let target = parsed
        .get(
            Part::Url,
            GetOptions {
                no_default_port: true,
                ..GetOptions::NONE
            },
        )
        .ok()?;
    let scheme = parsed.get(Part::Scheme, GetOptions::NONE).ok()?;
    matches!(&scheme[..], b"http" | b"https" | b"ftp" | b"ftps").then_some(target)
}

/// A write to a console failed, or its UTF-16 could not be made.
#[derive(Debug, PartialEq, Eq)]
struct Failed;

/// A body written to a console as C's tool writes it there
/// (`win_console`): its UTF-8 made UTF-16 and written past the C library,
/// a sequence cut by the end of one write held for the next.
#[cfg(any(windows, test))]
mod console {
    #[cfg(windows)]
    use super::Failed;

    /// A UTF-8 continuation byte.
    fn trailing(b: u8) -> bool {
        (0x80..0xC0).contains(&b)
    }

    /// What `body` makes with `seq` held from the last write: the held
    /// sequence, once `body`'s first bytes complete it (whether or not it
    /// is well formed), to be converted on its own; and the rest of
    /// `body` to convert, less an incomplete sequence at its end, which
    /// is held in `seq`. As C does it, byte for byte.
    pub(super) fn split<'b>(seq: &mut [u8; 5], body: &'b [u8]) -> (Option<[u8; 5]>, &'b [u8]) {
        let mut rbuf = body;
        let take = |rbuf: &mut &'b [u8]| {
            let b = rbuf[0];
            *rbuf = &rbuf[1..];
            b
        };
        let mut completed = None;
        if seq[0] != 0 && !rbuf.is_empty() {
            let mut complete = false;
            if (0xC0..0xE0).contains(&seq[0]) {
                seq[1] = take(&mut rbuf);
                complete = true;
            } else if (0xE0..0xF0).contains(&seq[0]) {
                if seq[1] == 0 {
                    seq[1] = take(&mut rbuf);
                }
                if !rbuf.is_empty() && seq[2] == 0 {
                    seq[2] = take(&mut rbuf);
                    complete = true;
                }
            } else if (0xF0..0xF8).contains(&seq[0]) {
                if seq[1] == 0 {
                    seq[1] = take(&mut rbuf);
                }
                if !rbuf.is_empty() && seq[2] == 0 {
                    seq[2] = take(&mut rbuf);
                }
                if !rbuf.is_empty() && seq[3] == 0 {
                    seq[3] = take(&mut rbuf);
                    complete = true;
                }
            }
            if complete {
                completed = Some(*seq);
                *seq = [0; 5];
            }
        }
        let n = rbuf.len();
        if seq[0] == 0 && n > 0 && rbuf[n - 1] & 0x80 != 0 {
            let last = rbuf[n - 1];
            if (0xC0..0xF8).contains(&last) {
                seq[0] = last;
                rbuf = &rbuf[..n - 1];
            } else if n >= 2 && trailing(last) {
                if (0xE0..0xF8).contains(&rbuf[n - 2]) {
                    seq[..2].copy_from_slice(&rbuf[n - 2..]);
                    rbuf = &rbuf[..n - 2];
                } else if n >= 3 && trailing(rbuf[n - 2]) && (0xF0..0xF8).contains(&rbuf[n - 3]) {
                    seq[..3].copy_from_slice(&rbuf[n - 3..]);
                    rbuf = &rbuf[..n - 3];
                }
            }
        }
        (completed, rbuf)
    }

    /// Write `body` to `console`, `seq` held between writes.
    #[cfg(windows)]
    pub(super) fn write(
        console: curl_os::terminal::Console<'_>,
        seq: &mut [u8; 5],
        body: &[u8],
    ) -> Result<(), Failed> {
        use curl_os::terminal::utf8_to_wide;
        let (completed, rest) = split(seq, body);
        if let Some(completed) = completed {
            // Up to its terminator, which is converted too, into room for
            // two units and it; what does not fit, or is not converted,
            // is not written.
            let end = completed
                .iter()
                .position(|&b| b == 0)
                .expect("the last byte is 0");
            let mut prefix = [0u16; 3];
            if utf8_to_wide(&completed[..=end], &mut prefix) > 0 {
                let units = if prefix[1] != 0 { 2 } else { 1 };
                console.write(&prefix[..units]).map_err(|_| Failed)?;
            }
        }
        if rest.is_empty() {
            return Ok(());
        }
        let len = utf8_to_wide(rest, &mut []);
        if len == 0 {
            return Err(Failed);
        }
        let mut wide: Vec<u16> = Vec::new();
        curl_alloc::TryVec::try_resize(&mut wide, len, 0).map_err(|_| Failed)?;
        let len = utf8_to_wide(rest, &mut wide);
        if len == 0 {
            return Err(Failed);
        }
        console.write(&wide[..len]).map_err(|_| Failed)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    /// A body to a console is split as C's `win_console` splits it: a
    /// sequence cut by a write's end is held and completed by the next,
    /// whatever follows its lead byte; one ended by a byte that cannot
    /// continue it is passed on whole to be converted.
    #[test]
    fn splits_a_console_s_utf8_as_c_does() {
        let mut seq = [0u8; 5];
        // Whole sequences pass; one cut after its lead is held.
        assert_eq!(
            console::split(&mut seq, b"a\xc3\xa9b\xe2"),
            (None, &b"a\xc3\xa9b"[..])
        );
        assert_eq!(seq, [0xe2, 0, 0, 0, 0]);
        // Completed a byte at a time.
        assert_eq!(console::split(&mut seq, b"\x82"), (None, &b""[..]));
        assert_eq!(seq, [0xe2, 0x82, 0, 0, 0]);
        assert_eq!(
            console::split(&mut seq, b"\xacz"),
            (Some([0xe2, 0x82, 0xac, 0, 0]), &b"z"[..])
        );
        assert_eq!(seq, [0; 5]);
        // A lead and one continuation of three, or two of four, held.
        assert_eq!(console::split(&mut seq, b"x\xe2\x82"), (None, &b"x"[..]));
        assert_eq!(seq, [0xe2, 0x82, 0, 0, 0]);
        seq = [0; 5];
        assert_eq!(console::split(&mut seq, b"\xf0\x9f\x98"), (None, &b""[..]));
        assert_eq!(seq, [0xf0, 0x9f, 0x98, 0, 0]);
        // The next byte completes it, well formed or not.
        assert_eq!(
            console::split(&mut seq, b"Ab"),
            (Some([0xf0, 0x9f, 0x98, b'A', 0]), &b"b"[..])
        );
        // Two continuations after a two-byte lead, or a lone continuation,
        // are not held.
        assert_eq!(
            console::split(&mut seq, b"\xc3\xa9\xa9"),
            (None, &b"\xc3\xa9\xa9"[..])
        );
        assert_eq!(console::split(&mut seq, b"\xa9"), (None, &b"\xa9"[..]));
        assert_eq!(seq, [0; 5]);
        // A four-byte lead alone is held.
        assert_eq!(console::split(&mut seq, b"a\xf0"), (None, &b"a"[..]));
        assert_eq!(seq, [0xf0, 0, 0, 0, 0]);
        seq = [0; 5];
        // A byte past 0xF7 is no lead.
        assert_eq!(console::split(&mut seq, b"\xf8"), (None, &b"\xf8"[..]));
        // Nothing to complete with: the held sequence waits.
        seq = [0xc3, 0, 0, 0, 0];
        assert_eq!(console::split(&mut seq, b""), (None, &b""[..]));
        assert_eq!(seq, [0xc3, 0, 0, 0, 0]);
    }

    /// A number goes before an extension, or after a name without one;
    /// a leading dot or a trailing one is no extension.
    #[test]
    fn clobber_names_number_as_c_does() {
        let name = |n: &str, i| String::from_utf8(clobber_name(n.as_bytes(), i).unwrap()).unwrap();
        assert_eq!(name("a/b.txt", 1), "a/b-1.txt\0");
        assert_eq!(name("a.d/b", 2), "a.d/b.2\0");
        assert_eq!(name("a/.hidden", 3), "a/.hidden.3\0");
        assert_eq!(name("b.", 4), "b..4\0");
        assert_eq!(name("x.tar.gz", 12), "x.tar-12.gz\0");
    }

    fn quiet() -> Messages {
        let mut msgs = Messages::new();
        msgs.silent = true;
        msgs
    }

    /// The device that takes every write and keeps none.
    const NULL_DEVICE: &[u8] = if cfg!(windows) { b"NUL" } else { b"/dev/null" };

    fn to_terminal() -> Output {
        let out = Output::file(NULL_DEVICE, &ServerNamed::new().unwrap(), quiet()).unwrap();
        out.stream().terminal = true;
        out
    }

    /// The header count is the last response's lines with a colon,
    /// whether shown or not: an interim response's are forgotten.
    #[test]
    fn counts_the_last_responses_header_lines() {
        let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
        let mut s = out.stream();
        let lines: [&[u8]; 7] = [
            b"HTTP/1.1 100 Continue\r\n",
            b"A: 1\r\n",
            b"\r\n",
            b"HTTP/1.1 200 OK\r\n",
            b"B: 2\r\n",
            b"C: 3\r\n",
            b"\r\n",
        ];
        for line in lines {
            assert_eq!(
                s.header(
                    line,
                    Some(Protocol::Http),
                    Some(200),
                    None,
                    HeaderOrigin::Header,
                    0
                ),
                Write::Accepted
            );
        }
        assert_eq!(s.num_headers(), 2);
    }

    /// A status line with a colon in its text is no header: it is not
    /// counted (test 3052), nor is the text before its colon in bold.
    #[test]
    fn a_status_line_with_a_colon_is_no_header() {
        let http = Some(Protocol::Http);
        let lines: [&[u8]; 3] = [b"HTTP/1.1 503 Error: later\r\n", b"A: 1\r\n", b"\r\n"];
        let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
        let mut s = out.stream();
        for line in lines {
            assert_eq!(
                s.header(line, http, Some(503), None, HeaderOrigin::Header, 0),
                Write::Accepted
            );
        }
        assert_eq!(s.num_headers(), 1);
        for status in [
            &b"HTTP/1.1 503 Error: later\r\n"[..],
            b"rtsp/1.0 500 a:b\r\n",
        ] {
            assert_eq!(shown(&[status], Some(Protocol::Rtsp), true), status);
        }
        // Too short for one, and a name that only starts like it.
        let bold = |name: &str| format!("\x1b[1m{name}\x1b[0m: 1\r\n").into_bytes();
        assert_eq!(shown(&[b"HTTP: 1\r\n"], http, true), bold("HTTP"));
    }

    /// Binary output to a terminal is refused in its first 2000 bytes,
    /// unless `--output -` asks for it.
    #[test]
    fn refuses_binary_at_the_start_of_a_terminal() {
        let out = to_terminal();
        let mut s = out.stream();
        assert_eq!(s.body(b"text"), Write::Accepted);
        assert_eq!(s.body(b"a\0b"), Write::Fail);
        let out = to_terminal();
        let mut s = out.stream();
        assert_eq!(s.body(&[b'a'; 1999]), Write::Accepted);
        assert_eq!(s.body(b"\0"), Write::Fail);
        let out = to_terminal();
        let mut s = out.stream();
        assert_eq!(s.body(&[b'a'; 1000]), Write::Accepted);
        assert_eq!(s.body(&[b'a'; 1000]), Write::Accepted);
        assert_eq!(s.body(b"\0"), Write::Accepted);
        let out = to_terminal();
        let mut s = out.stream();
        s.binary_ok = true;
        assert_eq!(s.body(b"\0"), Write::Accepted);
        let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
        assert_eq!(out.stream().body(b"\0"), Write::Accepted);
    }

    /// `parse_filename`: the last part of a path, up to the stop or the
    /// quote it starts with, without a URL's query; `.` and `..` are no
    /// names.
    #[test]
    fn reads_a_file_name_as_c_does() {
        let name =
            |v: &str, stop| file_name_in(v.as_bytes(), stop).map(|n| String::from_utf8(n).unwrap());
        let cd = Some(b';');
        assert_eq!(name("\"a/b.txt\"; x\r\n", cd).as_deref(), Some("b.txt"));
        assert_eq!(name("'x;y'\r\n", cd).as_deref(), Some("x;y"));
        assert_eq!(name("n.txt; size=3\r\n", cd).as_deref(), Some("n.txt"));
        assert_eq!(name("c:\\dos\\f\r\n", cd).as_deref(), Some("f"));
        assert_eq!(
            name("/dir/f.html?q=/a#x\r\n", None).as_deref(),
            Some("f.html")
        );
        assert_eq!(name("..\r\n", cd), None);
        assert_eq!(name("\"\"\r\n", cd), None);
    }

    /// With `--remote-header-name`, the lines to show wait for the name,
    /// a 3xx's `Location:` names the file for now and
    /// `Content-Disposition:` for good; a file there is not replaced.
    #[test]
    fn names_the_file_from_the_response() {
        let dir = scratch("cd");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("url-name");
        let out = Output::file(
            path.as_os_str().as_encoded_bytes(),
            &ServerNamed::new().unwrap(),
            quiet(),
        )
        .unwrap();
        {
            let mut s = out.stream();
            s.show_headers = true;
            s.name_from_header =
                Some(FromHeader::new(Some(dir.as_os_str().as_encoded_bytes()), false).unwrap());
        }
        let http = Some(Protocol::Http);
        let lines: [(&[u8], i32); 5] = [
            (b"HTTP/1.1 301 Moved\r\n", 301),
            (b"Location: /a/moved?x\r\n", 301),
            (b"\r\n", 301),
            (b"HTTP/1.1 200 OK\r\n", 200),
            (b"Content-Disposition: inline; filename=\"final\"\r\n", 200),
        ];
        for (line, code) in lines {
            assert_eq!(
                out.stream()
                    .header(line, http, Some(code), None, HeaderOrigin::Header, 0),
                Write::Accepted
            );
        }
        assert_eq!(
            out.stream()
                .header(b"\r\n", http, Some(200), None, HeaderOrigin::Header, 0),
            Write::Accepted
        );
        assert_eq!(out.stream().body(b"body"), Write::Accepted);
        // Joined with a `/` everywhere, as C joins it (`"%s/%s"`).
        let final_path = std::path::PathBuf::from(format!("{}/final", dir.display()));
        assert_eq!(
            out.stream().file_name(),
            Some(final_path.as_os_str().as_encoded_bytes())
        );
        drop(out);
        let written = std::fs::read(&final_path).unwrap();
        assert_eq!(
            written,
            b"HTTP/1.1 301 Moved\r\nLocation: /a/moved?x\r\n\r\nHTTP/1.1 200 OK\r\n\
              Content-Disposition: inline; filename=\"final\"\r\n\r\nbody"
        );
        assert!(!dir.join("moved").exists() && !path.exists());
        // A second time the name is taken: the file stays.
        let out = Output::file(
            path.as_os_str().as_encoded_bytes(),
            &ServerNamed::new().unwrap(),
            quiet(),
        )
        .unwrap();
        out.stream().name_from_header =
            Some(FromHeader::new(Some(dir.as_os_str().as_encoded_bytes()), false).unwrap());
        let line = b"Content-Disposition: inline; filename=final\r\n";
        assert_eq!(
            out.stream()
                .header(line, http, Some(200), None, HeaderOrigin::Header, 0),
            Write::Fail
        );
        assert_eq!(std::fs::read(&final_path).unwrap(), written);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A `Content-Disposition:` naming no file makes none: a file of the
    /// URL's name is left as it is, a later line still names the file,
    /// and a transfer that ends without a body makes the URL's file then,
    /// with the lines held written to it (`content_disposition`,
    /// `post_output_handling`, CVE-2026-111951, test 1718).
    #[test]
    fn a_disposition_naming_no_file_makes_none() {
        let dir = scratch("cd-unnamed");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("url-name");
        std::fs::write(&path, b"precious").unwrap();
        let http = Some(Protocol::Http);
        let setup = || {
            let out = Output::file(
                path.as_os_str().as_encoded_bytes(),
                &ServerNamed::new().unwrap(),
                quiet(),
            )
            .unwrap();
            {
                let mut s = out.stream();
                s.show_headers = true;
                s.name_from_header =
                    Some(FromHeader::new(Some(dir.as_os_str().as_encoded_bytes()), false).unwrap());
            }
            out
        };
        let out = setup();
        for line in [
            &b"HTTP/1.1 200 OK\r\n"[..],
            b"Content-Disposition: inline\r\n",
        ] {
            assert_eq!(
                out.stream()
                    .header(line, http, Some(200), None, HeaderOrigin::Header, 0),
                Write::Accepted
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"precious");
        // The parameter's name is read in any case.
        let line = b"Content-Disposition: attachment; FileName=other\r\n";
        assert_eq!(
            out.stream()
                .header(line, http, Some(200), None, HeaderOrigin::Header, 0),
            Write::Accepted
        );
        assert_eq!(out.stream().body(b"body"), Write::Accepted);
        drop(out);
        assert_eq!(std::fs::read(&path).unwrap(), b"precious");
        assert_eq!(
            std::fs::read(dir.join("other")).unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Disposition: inline\r\n\
              Content-Disposition: attachment; FileName=other\r\nbody"
        );
        // No body and no name: the URL's file at the end, with the lines.
        std::fs::remove_file(&path).unwrap();
        let out = setup();
        for line in [
            &b"HTTP/1.1 200 OK\r\n"[..],
            b"Content-Disposition: inline\r\n",
            b"\r\n",
        ] {
            assert_eq!(
                out.stream()
                    .header(line, http, Some(200), None, HeaderOrigin::Header, 0),
                Write::Accepted
            );
        }
        assert!(!path.exists());
        assert!(out.stream().create_at_end());
        drop(out);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Disposition: inline\r\n\r\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What an attempt wrote is thrown away back to where the file was
    /// opened, and the next attempt written after it; or kept, the next
    /// added to it (`retrycheck`).
    /// A download resumed from an offset short of the file's end, `-C 2`
    /// on a five-byte file, starts its output there: an attempt thrown
    /// away cuts the file back to the offset, as C's `outs->init` does,
    /// and the next attempt's body follows it (measured with the C build:
    /// "abXYZ").
    #[test]
    fn a_resume_short_of_the_end_starts_at_its_offset() {
        let path = scratch("resumed-short");
        std::fs::write(&path, b"abcde").unwrap();
        let out = Output::file(
            path.as_os_str().as_encoded_bytes(),
            &ServerNamed::new().unwrap(),
            quiet(),
        )
        .unwrap();
        let mut s = out.stream();
        assert!(s.open_to_append(2));
        assert_eq!(s.start(), 2);
        assert_eq!(s.body(b"X"), Write::Accepted);
        assert!(s.throw_away());
        assert_eq!(s.body(b"XYZ"), Write::Accepted);
        assert_eq!(s.flush(), Ok(()));
        assert_eq!(std::fs::read(&path).unwrap(), b"abXYZ");
    }

    #[test]
    fn throws_away_or_keeps_what_an_attempt_wrote() {
        let path = scratch("retried");
        std::fs::write(&path, b"held").unwrap();
        let out = Output::file(
            path.as_os_str().as_encoded_bytes(),
            &ServerNamed::new().unwrap(),
            quiet(),
        )
        .unwrap();
        let mut s = out.stream();
        assert!(s.open_to_append(4));
        assert_eq!(s.start(), 4);
        assert_eq!(s.body(b"first"), Write::Accepted);
        assert_eq!(s.written(), 5);
        assert!(s.throw_away());
        assert_eq!(s.written(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"held");
        assert_eq!(s.body(b"again"), Write::Accepted);
        assert_eq!(s.keep(), Some(9));
        assert_eq!((s.start(), s.written()), (9, 0));
        assert_eq!(s.body(b"+more"), Write::Accepted);
        // Written once flushed, as stdio holds it until then.
        assert_eq!(std::fs::read(&path).unwrap(), b"held");
        assert_eq!(s.flush(), Ok(()));
        assert_eq!(std::fs::read(&path).unwrap(), b"heldagain+more");
        // A file created empty starts at 0, and is written from where it
        // was cut, not where the last write left off.
        drop(s);
        let path = scratch("retried-new");
        let out = Output::file(
            path.as_os_str().as_encoded_bytes(),
            &ServerNamed::new().unwrap(),
            quiet(),
        )
        .unwrap();
        let mut s = out.stream();
        assert_eq!(s.body(b"partial"), Write::Accepted);
        assert!(s.throw_away());
        assert_eq!(s.body(b"all"), Write::Accepted);
        assert_eq!(s.flush(), Ok(()));
        assert_eq!(std::fs::read(&path).unwrap(), b"all");
    }

    /// What is kept may end only before C's largest offset.
    #[test]
    fn keeps_up_to_the_largest_offset() {
        let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
        let mut s = out.stream();
        let max = i64::MAX as u64;
        (s.init, s.bytes) = (max - 5, 4);
        assert_eq!(s.keep(), Some(max - 1));
        (s.init, s.bytes) = (max - 5, 5);
        assert_eq!(s.keep(), None);
    }

    /// Only a regular file has what an attempt wrote thrown away: a
    /// device keeps it.
    #[test]
    fn throws_away_only_from_a_regular_file() {
        let out = Output::file(NULL_DEVICE, &ServerNamed::new().unwrap(), quiet()).unwrap();
        let mut s = out.stream();
        assert_eq!(s.body(b"abc"), Write::Accepted);
        assert!(s.throw_away());
        assert_eq!(s.written(), 3);
    }

    /// `--remove-on-error` may remove only the file the transfer opened,
    /// still by its name: once another file has taken the name, or none
    /// has, it is not the transfer's to remove.
    #[test]
    fn removes_only_the_file_it_opened() {
        let dir = scratch("removable");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out");
        let out = Output::file(
            path.as_os_str().as_encoded_bytes(),
            &ServerNamed::new().unwrap(),
            quiet(),
        )
        .unwrap();
        let mut s = out.stream();
        assert!(matches!(s.body(b"part"), Write::Accepted));
        assert!(s.close().is_ok());
        assert!(s.removable());
        std::fs::write(dir.join("other"), b"x").unwrap();
        std::fs::rename(dir.join("other"), &path).unwrap();
        assert!(!s.removable());
        std::fs::remove_file(&path).unwrap();
        assert!(!s.removable());
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A file opened under the user's name takes back that file alone,
    /// from whichever transfer holds it, and a transfer's file released
    /// is held no more, while the others stay held.
    #[test]
    fn takes_back_and_releases_only_the_file_named() {
        let dir = scratch("server-named");
        std::fs::create_dir_all(&dir).unwrap();
        let id = |name: &str| {
            let file = File::create(dir.join(name)).unwrap();
            fs::status_of(&file).unwrap().id().unwrap()
        };
        let (a, b, c) = (id("a"), id("b"), id("c"));
        let held = ServerNamed::new().unwrap();
        let (taken_a, taken_b) = (held.hold(a).unwrap(), held.hold(b).unwrap());
        let taken_c = held.hold(c).unwrap();
        held.take_back(a, Keep::Nothing);
        assert!(taken_a.load(Ordering::Relaxed));
        assert!(!taken_b.load(Ordering::Relaxed));
        held.take_back(b, Keep::Nothing);
        assert!(taken_b.load(Ordering::Relaxed));
        assert!(!taken_c.load(Ordering::Relaxed));
        let taken_d = held.hold(a).unwrap();
        held.release(&taken_c);
        assert_eq!(held.list().open.len(), 1);
        held.take_back(a, Keep::Nothing);
        assert!(taken_d.load(Ordering::Relaxed));
        assert!(held.list().open.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An ETag is saved without the blanks before it and the spaces
    /// after it, a newline added, the file emptied of the last one; a
    /// value of spaces alone, or a line without its newline, saves
    /// nothing and leaves the file as it is (`save_etag`).
    #[test]
    fn saves_an_etag_as_c_does() {
        let path = scratch("etag-save");
        std::fs::write(&path, b"old\n").unwrap();
        let mut save = EtagSave {
            target: EtagTarget::File(File::options().append(true).open(&path).unwrap()),
            pending: None,
        };
        for (value, want) in [
            (&b" \t\"abc\" \t\r\n"[..], &b"\"abc\"\n"[..]),
            (b"x\n", b"x\n"),
            (b"a b\n", b"a b\n"),
            (b" \t \r\n", b"a b\n"),
            (b"\n", b"a b\n"),
            (b" y", b"a b\n"),
            (b"\x0bz\x0c\n", b"\x0bz\n"),
        ] {
            assert!(save.save(value, 0), "{}", value.escape_ascii());
            save.commit(&Closed::nothing_opened(), 0).unwrap();
            assert_eq!(
                std::fs::read(&path).unwrap().escape_ascii().to_string(),
                want.escape_ascii().to_string(),
                "{}",
                value.escape_ascii()
            );
        }
        std::fs::remove_file(&path).unwrap();
    }

    /// A file's ETag waits for the transfer's success: until then the file
    /// keeps the last one, and one forgotten for a retry is never written.
    #[test]
    fn an_etag_is_written_only_once_the_transfer_succeeds() {
        let path = scratch("etag-pending");
        std::fs::write(&path, b"old\n").unwrap();
        let mut save = EtagSave {
            target: EtagTarget::File(File::options().append(true).open(&path).unwrap()),
            pending: None,
        };
        assert!(save.save(b" \"new\"\r\n", 0));
        assert_eq!(std::fs::read(&path).unwrap(), b"old\n");
        save.forget();
        save.commit(&Closed::nothing_opened(), 0).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"old\n");
        assert!(save.save(b" \"one\"\r\n", 0));
        assert!(save.save(b" \"two\"\r\n", 0));
        save.commit(&Closed::nothing_opened(), 0).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"\"two\"\n");
        // A redirect followed since: its ETag is not the resource's.
        assert!(save.save(b" \"moved\"\r\n", 1));
        save.commit(&Closed::nothing_opened(), 2).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"\"two\"\n");
        std::fs::remove_file(&path).unwrap();
    }

    /// A write of the ETag that fails is said to have failed, not taken
    /// for done (`post_etag_save`); with nothing kept nothing is written.
    #[test]
    fn a_failed_etag_write_fails() {
        let path = scratch("etag-readonly");
        std::fs::write(&path, b"old\n").unwrap();
        let mut save = EtagSave {
            target: EtagTarget::File(File::open(&path).unwrap()),
            pending: None,
        };
        save.commit(&Closed::nothing_opened(), 0).unwrap();
        assert!(save.save(b" \"new\"\r\n", 0));
        assert!(save.commit(&Closed::nothing_opened(), 0).is_err());
        std::fs::remove_file(&path).unwrap();
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("curl-tool-output-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    /// What `--include` writes of `lines` from a protocol, styled for a
    /// terminal or not.
    fn shown(lines: &[&[u8]], protocol: Option<Protocol>, styled: bool) -> Vec<u8> {
        let path = scratch(&format!("{protocol:?}-{styled}"));
        let out = Output::file(
            path.as_os_str().as_encoded_bytes(),
            &ServerNamed::new().unwrap(),
            quiet(),
        )
        .unwrap();
        {
            let mut s = out.stream();
            s.show_headers = true;
            s.styled = styled;
            for line in lines {
                assert_eq!(
                    s.header(line, protocol, None, None, HeaderOrigin::Header, 0),
                    Write::Accepted
                );
            }
            assert!(s.create());
        }
        drop(out);
        let shown = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        shown
    }

    /// `--dump-header` writes every line, for any protocol and whether
    /// shown or not; its file is emptied by an operation's first transfer
    /// and added to by the rest.
    #[test]
    fn dumps_headers_to_a_file() {
        let path = scratch("dump");
        std::fs::write(&path, b"old\n").unwrap();
        let name = path.as_os_str().as_encoded_bytes();
        let stdout = Stdout::new().unwrap();
        for (fresh, line) in [(true, &b"A: 1\r\n"[..]), (false, b"B: 2\r\n")] {
            let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
            assert!(
                out.dump_to(name, fresh, &stdout, &ServerNamed::new().unwrap())
                    .is_ok()
            );
            assert_eq!(
                out.stream()
                    .header(line, None, None, None, HeaderOrigin::Header, 0),
                Write::Accepted
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"A: 1\r\nB: 2\r\n");
        std::fs::remove_file(&path).unwrap();
        let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
        let missing = scratch("no/such/dir");
        assert!(matches!(
            out.dump_to(
                missing.as_os_str().as_encoded_bytes(),
                true,
                &stdout,
                &ServerNamed::new().unwrap(),
            ),
            Err(DumpFailed::Open)
        ));
    }

    /// A download is not resumed onto a file a server named for another
    /// transfer of the run, whose bytes are not the start of it: the file
    /// is taken back, nothing is added to it, and the resume fails, said,
    /// whether that transfer still writes it or has closed it. One the user
    /// named since is.
    #[test]
    fn a_server_named_file_is_not_resumed_onto() {
        let path = scratch("resume-taken");
        let _ = std::fs::remove_file(&path);
        let name = path.as_os_str().as_encoded_bytes();
        let run = ServerNamed::new().unwrap();
        let stdout = Stdout::new().unwrap();
        let said = crate::msgs::captured(|msgs| {
            let served = Output::file(name, &run, msgs).unwrap();
            {
                let mut s = served.stream();
                let Target::File { name: n, .. } = &mut s.target else {
                    unreachable!("made a file");
                };
                *n = FileName::FromServer(std::mem::take(n.bytes_mut()));
                assert_eq!(s.body(b"server's"), Write::Accepted);
                assert!(s.flush().is_ok());
            }
            let out = Output::file(name, &run, msgs).unwrap();
            assert!(!out.stream().open_to_append(8));
            assert!(!out.stream().is_open_file());
            let mut s = served.stream();
            assert!(s.taken_back());
            assert!(s.close().is_ok());
            drop(s);
            // It holds what it did, and is refused again, though another
            // output of a transfer added to it.
            drop(EtagSave::open(name, &stdout, &run, &msgs).unwrap());
            assert!(!out.stream().open_to_append(8));
            // The user's once emptied.
            assert_eq!(out.stream().body(b"user's"), Write::Accepted);
            assert!(out.stream().close().is_ok());
            assert!(out.stream().open_to_append(6));
            assert!(out.stream().close().is_ok());
            // Written under a server's name again, and closed.
            let id = fs::status_of(&File::open(&path).unwrap()).unwrap().id();
            let flag = run.hold(id.unwrap()).unwrap();
            run.release(&flag);
            let out = Output::file(name, &run, msgs).unwrap();
            assert!(!out.stream().open_to_append(8));
        });
        // Its lines are cut to the terminal's width, wherever that falls.
        let said = said.replace("\ncurl: ", "");
        assert_eq!(said.matches("cannot resume '").count(), 3, "{said}");
        assert!(!said.contains('\0'), "the name without its end: {said:?}");
        assert_eq!(std::fs::read(&path).unwrap(), b"user's");
        std::fs::remove_file(&path).unwrap();
    }

    /// A header dump opened under the name the user gave takes its file
    /// back from a transfer of the run writing it under a server's name,
    /// as an output file does, and that transfer says so once: at the
    /// write that first fails for it, not again at its close.
    #[test]
    fn a_dump_file_is_taken_back_from_a_server_named_one() {
        let path = scratch("dump-taken");
        let _ = std::fs::remove_file(&path);
        let name = path.as_os_str().as_encoded_bytes();
        let run = ServerNamed::new().unwrap();
        let said = crate::msgs::captured(|msgs| {
            let served = Output::file(name, &run, msgs).unwrap();
            {
                let mut s = served.stream();
                let Target::File { name: n, .. } = &mut s.target else {
                    unreachable!("made a file");
                };
                *n = FileName::FromServer(std::mem::take(n.bytes_mut()));
                assert_eq!(s.body(b"server's"), Write::Accepted);
                assert!(s.flush().is_ok());
                assert!(!s.taken_back());
            }
            let out = Output::null(&run, msgs).unwrap();
            let stdout = Stdout::new().unwrap();
            assert!(out.dump_to(name, true, &stdout, &run).is_ok());
            let mut s = served.stream();
            assert!(s.taken_back());
            assert_eq!(s.body(b" more"), Write::Accepted);
            assert!(s.flush().is_err());
            assert!(s.close().is_ok());
            assert!(out.stream().close_dump().is_ok());
        });
        let said = said.replace("\nWarning: ", "");
        assert_eq!(
            said,
            format!(
                "Warning: \"{}\" is also an output file named on the command line, which \
                 takes precedence; not writing the server-named file\n",
                path.display()
            )
        );
        std::fs::remove_file(&path).unwrap();
    }

    /// An ETag file is taken back from a server-named one as a header
    /// dump is; standard output is no file to take back.
    #[test]
    fn an_etag_file_is_taken_back_from_a_server_named_one() {
        let path = scratch("etag-taken");
        let _ = std::fs::remove_file(&path);
        let name = path.as_os_str().as_encoded_bytes();
        let run = ServerNamed::new().unwrap();
        let said = crate::msgs::captured(|msgs| {
            let served = Output::file(name, &run, msgs).unwrap();
            {
                let mut s = served.stream();
                let Target::File { name: n, .. } = &mut s.target else {
                    unreachable!("made a file");
                };
                *n = FileName::FromServer(std::mem::take(n.bytes_mut()));
                assert_eq!(s.body(b"server's"), Write::Accepted);
                assert!(s.flush().is_ok());
                assert!(!s.taken_back());
            }
            let stdout = Stdout::new().unwrap();
            assert!(EtagSave::open(b"-", &stdout, &run, &msgs).is_some());
            assert!(!served.stream().taken_back());
            assert!(EtagSave::open(name, &stdout, &run, &msgs).is_some());
            let mut s = served.stream();
            assert!(s.taken_back());
            assert_eq!(s.body(b" more"), Write::Accepted);
            assert!(s.flush().is_err());
            assert!(s.close().is_ok());
        });
        // Its lines joined, as wrapped at 79 columns.
        let said = said.replace("\nWarning: ", "");
        assert_eq!(
            said,
            format!(
                "Warning: \"{}\" is also an output file named on the command line, which \
                 takes precedence; not writing the server-named file\n",
                path.display()
            )
        );
        std::fs::remove_file(&path).unwrap();
    }

    /// A header line too long for the buffer fails at once, its count
    /// for the library to report; one held fails as it is flushed.
    // macOS has no `/dev/full`, a device every write to fails.
    #[cfg(target_os = "linux")]
    #[test]
    fn dumps_headers_short_to_a_full_device() {
        let stdout = Stdout::new().unwrap();
        let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
        assert!(
            out.dump_to(b"/dev/full", true, &stdout, &ServerNamed::new().unwrap())
                .is_ok()
        );
        let mut long = vec![b'x'; 16384];
        long.extend_from_slice(b": y\r\n");
        assert_eq!(
            out.stream()
                .header(&long, None, None, None, HeaderOrigin::Header, 0),
            Write::Took(0)
        );
        assert_eq!(
            out.stream()
                .header(b"A: 1\r\n", None, None, None, HeaderOrigin::Header, 0),
            Write::Fail
        );
    }

    /// A write to the output file that failed is remembered (`ferror`):
    /// what was written is then not resumed from.
    // macOS has no `/dev/full`, a device every write to fails.
    #[cfg(target_os = "linux")]
    #[test]
    fn remembers_a_failed_write() {
        let out = Output::file(b"/dev/full", &ServerNamed::new().unwrap(), quiet()).unwrap();
        let mut s = out.stream();
        assert!(s.create());
        assert!(!s.failed());
        assert_eq!(s.body(&[b'x'; 16384]), Write::Took(0));
        assert!(s.failed());
        let out = Output::file(NULL_DEVICE, &ServerNamed::new().unwrap(), quiet()).unwrap();
        let mut s = out.stream();
        assert_eq!(s.body(&[b'x'; 16384]), Write::Accepted);
        assert!(!s.failed());
    }

    /// A `Location:` links to where it leads from the transfer's URL, in a
    /// terminal that shows links well, for HTTP and FTP only
    /// (`write_linked_location`).
    #[test]
    fn links_a_location_as_c_does() {
        let base = b"http://example.com:80/a/b";
        let link = |location: &str, vte: Option<&str>| {
            link_target(location.as_bytes(), base, vte.map(str::as_bytes))
                .map(|t| String::from_utf8(t).unwrap())
        };
        let here = Some("http://example.com/a/here".to_string());
        assert_eq!(link("here\r\n", None), here);
        assert_eq!(link("here\n\r\n", Some("4802")), here);
        assert_eq!(link("here\r\n", Some("4802x")), here);
        assert_eq!(link("here\r\n", Some("4801")), None);
        assert_eq!(link("here\r\n", Some("")), None);
        assert_eq!(link("here\r\n", Some("99999999999999999999")), None);
        assert_eq!(
            link("/x\0y\r\n", None),
            Some("http://example.com/x".to_string())
        );
        assert_eq!(link("FTPS://h:990/f", None), Some("ftps://h/f".to_string()));
        assert_eq!(link("file:///etc/passwd", None), None);
        assert_eq!(link("http://[::1\r\n", None), None);
        assert!(names_location(b"location"));
        assert!(names_location(b"Loc"));
        assert!(names_location(b""));
        assert!(!names_location(b"Locations"));
        assert!(!names_location(b"Content-Location"));
    }

    /// A styled `Location:` is a link from after its blanks to past the
    /// line's end; one that does not link is written as it came.
    #[test]
    fn writes_a_linked_location_as_c_does() {
        let written = |value: &[u8], vte: Option<&[u8]>| {
            let path = scratch("linked");
            let out = Output::file(
                path.as_os_str().as_encoded_bytes(),
                &ServerNamed::new().unwrap(),
                quiet(),
            )
            .unwrap();
            {
                let mut s = out.stream();
                assert!(s.create());
                s.linked_location(value, Some(b"http://h/a/b"), vte);
            }
            drop(out);
            let written = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            String::from_utf8(written).unwrap()
        };
        assert_eq!(
            written(b" \t c\r\n", None),
            " \t \x1b]8;;http://h/a/c\x1b\\c\r\n\x1b]8;;\x1b\\"
        );
        assert_eq!(
            written(b"c\r\n", Some(b"5000")),
            "\x1b]8;;http://h/a/c\x1b\\c\r\n\x1b]8;;\x1b\\"
        );
        assert_eq!(written(b" c\r\n", Some(b"4801")), " c\r\n");
        assert_eq!(written(b" file:///x\r\n", None), " file:///x\r\n");
    }

    /// Header names are bold on a terminal; lines without one are not.
    #[test]
    fn shows_header_names_in_bold_on_a_terminal() {
        let lines: [&[u8]; 3] = [b"Name: a:b\r\n", b"plain\r\n", b"\r\n"];
        assert_eq!(
            shown(&lines, Some(Protocol::File), true),
            b"\x1b[1mName\x1b[0m: a:b\r\nplain\r\n\r\n"
        );
        assert_eq!(
            shown(&lines, Some(Protocol::File), false),
            b"Name: a:b\r\nplain\r\n\r\n"
        );
        assert_eq!(shown(&lines, None, false), b"");
    }

    const WORDS: &[&[u8]] = &[
        b"Content-Disposition:",
        b"content-disposition: ",
        b"attachment",
        b"; ",
        b";",
        b"filename=",
        b"filename*=",
        b"name=",
        b"\"",
        b"'",
        b"a.txt",
        b"/",
        b"\\",
        b"..",
        b".",
        b"Location:",
        b"location: ",
        b"http://h/dir/f.html",
        b"?q",
        b"#f",
        b"\r\n",
        b"\n",
        b"\0",
        b" ",
        b"\t",
        b"HTTP/1.1 200 OK\r\n",
        b"\r\n",
    ];
    const LINES: &[&[u8]] = &[
        b"Content-Disposition: attachment; filename=\"a b.txt\"\r\n",
        b"content-disposition: inline; name=x; filename='/etc/../passwd';\r\n",
        b"Location: http://h/dir/name.html?x#y\r\n",
        b"Content-Disposition: filename=\\\\server\\share\\f\r\n",
    ];

    proptest::proptest! {
        #![proptest_config(crate::untrusted::config(512))]

        /// Any header lines are shown, held or refused as the output is
        /// named from them, for any response code; a name taken from a
        /// line names a file in the directory, never one above it.
        #[test]
        fn any_header_names_a_file_or_not(
            lines in proptest::collection::vec(crate::untrusted::input(WORDS, LINES, 8), 1..6),
            code in proptest::sample::select(&[200i32, 204, 301, 302, 404][..]),
            show in proptest::prelude::any::<bool>(),
        ) {
            for line in &lines {
                for stop in [Some(b';'), None] {
                    if let Some(name) = file_name_in(line, stop) {
                        proptest::prop_assert!(!name.is_empty() && name != b"." && name != b"..");
                        proptest::prop_assert!(!name.iter().any(|b| matches!(b, b'/' | b'\\')));
                    }
                }
            }
            let out = Output::null(&ServerNamed::new().unwrap(), quiet()).unwrap();
            let mut s = out.stream();
            s.name_from_header = Some(FromHeader::new(Some(b"dir"), false).unwrap());
            s.show_headers = show;
            for line in &lines {
                s.header(line, Some(Protocol::Http), Some(code), None, HeaderOrigin::Header, 0);
            }
        }
    }
}
