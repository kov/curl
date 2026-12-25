//! `file:`, the local file system (`lib/file.c`). The request is the
//! whole transfer, done in DO: a download reads a file, or lists a
//! directory, into the pipeline; an upload writes the body to a file. C
//! does it in one call; here each piece of a file read or written is a
//! step of DO, so that the drive reads the clock between pieces as C's
//! `Curl_pgrsCheck` does after each.

use core::ffi::CStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use curl_alloc::TryVec;
use curl_os::fs::{self, Dir, Keep};

use crate::date::HttpDate;
use crate::deliver::{Expect, Pipeline, Reach};
use crate::error::ErrorKind;
use crate::error::url_error;
use crate::handler::HeaderOrigin;
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::multi::timers::TimeLeft;
use crate::options::{Method, Ranged, Resume};
use crate::progress;
use crate::proto::DoStep;
use crate::proto::closed::Closed;
use crate::text::Text;
use crate::trace;
use crate::upload::chain::Body;
use crate::upload::{self, Readout, Upload};
use crate::url::{self, GetOptions, Part, Url};

/// The failures a test has a transfer meet, where the file system will
/// not fail on demand.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Faults {
    /// Reading the file, or the directory, fails once this much of the
    /// body is delivered.
    pub(crate) read_fails_at: Option<u64>,
    /// The opened file cannot be stat'ed.
    pub(crate) stat_fails: bool,
    /// Closing the file an upload wrote to fails.
    pub(crate) close_fails: bool,
}

/// A request for one path.
#[derive(Debug)]
pub(crate) struct Request {
    /// The path, decoded, with a zero byte after it.
    path: Vec<u8>,
    /// What the request asks (`state.upload`, `req.no_body`).
    method: Method,
    /// Open to read, for anything but an upload; for an upload, open to
    /// write once the body's first read has gone well. On Windows a directory is not open, as it
    /// does not open there.
    file: Option<File>,
    /// What a piece is read into, once DO starts.
    buf: Vec<u8>,
    pipeline: Pipeline,
    doing: Doing,
    /// The file's size as its download started, where it started and how
    /// much of it was to be read, for a download whose size is known.
    sized: Option<Sized>,
}

/// What a download of a known size expects of its file.
#[derive(Clone, Copy, Debug)]
struct Sized {
    size: u64,
    from: u64,
    expected: u64,
}

/// How far DO is. The look at the progress C takes after each piece
/// (`Curl_pgrsCheck`) starts the next step, so that it is timed after the
/// piece, as C reads the clock for it.
#[derive(Debug)]
enum Doing {
    /// Not started.
    Start,
    /// Reading the file into the pipeline, a piece delivered and not
    /// looked at yet; this many bytes more of it if known, else to its
    /// end.
    Reading(Option<u64>),
    /// Writing the body to the file, a piece written and not looked at
    /// yet; the first `skip` bytes of the body stored already, and
    /// skipped.
    Writing { upload: Body, skip: u64 },
    /// The body is over: the last progress pass is left, after a look at
    /// the last piece if `check`, and of an upload, the file it wrote to
    /// closed after it.
    Ending {
        check: bool,
        written: Option<Written>,
    },
}

/// The file an upload wrote to: its writes count as done only once it is
/// closed, a close that fails failing the upload (`file_upload`). Only
/// `finish` ends it as done.
#[derive(Debug)]
pub(crate) struct Written(std::fs::File);

impl Written {
    /// Close it: the upload is done, or failed with a write error.
    fn finish<H: Host>(self, cx: &StepCx<'_, H>) -> Result<Closed, ErrorKind> {
        let closed = fs::close(self.0);
        #[cfg(test)]
        let closed = if cx.easy().options().file_faults.close_fails {
            Err(std::io::Error::other("injected"))
        } else {
            closed
        };
        #[cfg(not(test))]
        let _ = cx;
        Closed::of(closed).map_err(|_| ErrorKind::WriteError)
    }

    /// The upload ends as done only through its file's close.
    fn uploaded(_: Closed) -> DoStep {
        DoStep::Did
    }
}

/// `file:` opens its file before a connection is leased (`file_connect`,
/// in `Request::open`), and makes the whole transfer in DO, a piece a
/// step.
impl super::Phases for Request {
    fn connect<H: Host>(
        &mut self,
        _: &mut StepCx<'_, H>,
        _: &mut crate::conn::ConnLease,
    ) -> Result<super::Connect, ErrorKind> {
        Ok(super::Connect::Done(super::ready::ConnReady::no_login()))
    }

    fn make<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        _: &mut crate::conn::ConnLease,
        asked: super::DoPhase,
    ) -> Result<DoStep, ErrorKind> {
        assert_eq!(asked, super::DoPhase::Do, "a file is transferred in DO");
        self.do_it(cx)
    }

    fn waits(
        &self,
        _: super::Waiting,
        _: Option<&crate::conn::line::LineConn>,
    ) -> crate::conn::io::Events {
        unreachable!("a file transfer waits in no phase before its request")
    }
}

impl Request {
    /// The path `url` names, opened to read unless the request is an
    /// upload (`file_connect`). The host is not looked at: the URL's
    /// parser allows only this one.
    pub(crate) fn open<H: Host>(
        url: &Url,
        method: Method,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Request, ErrorKind> {
        // C asks for the path URL-encoded, which the parser has made it
        // already.
        let encoded = url.get(Part::Path, GetOptions::NONE).map_err(url_error)?;
        // A zero byte in a path is foul play.
        let mut path = url::decode_but_zero(&encoded)
            .map_err(url_error)?
            .ok_or(ErrorKind::UrlMalformat)?;
        #[cfg(windows)]
        dos_path(&mut path);
        path.try_push(0).map_err(|_| ErrorKind::OutOfMemory)?;
        let mut request = Request {
            path,
            method,
            file: None,
            buf: Vec::new(),
            pipeline: Pipeline::new(Reach::Local),
            doing: Doing::Start,
            sized: None,
        };
        if method != Method::Upload {
            match fs::open_read(request.c_path()) {
                Ok(file) => request.file = Some(file),
                // A directory does not open on Windows: it is listed by its
                // name (`file_stat`).
                #[cfg(windows)]
                Err(_) if fs::stat(request.c_path()).is_ok_and(|s| s.is_dir()) => {}
                Err(_) => {
                    let kind = ErrorKind::FileCouldntReadFile;
                    return Err(trace::fail_with(
                        cx,
                        kind,
                        &[b"Could not open file ", &encoded],
                    ));
                }
            }
        }
        Ok(request)
    }

    fn c_path(&self) -> &CStr {
        CStr::from_bytes_with_nul(&self.path).expect("a path without zero bytes, ended by one")
    }

    /// Whether output is held, the application having paused receiving: a
    /// write itself cannot ask for a pause.
    #[cfg(debug_assertions)]
    pub(crate) fn holds_output(&self) -> bool {
        self.pipeline.holds_output()
    }

    pub(crate) fn pipeline_mut(&mut self) -> &mut Pipeline {
        &mut self.pipeline
    }

    /// A step of the whole transfer (`file_do`): its start and first
    /// piece, a piece, or its end.
    pub(crate) fn do_it<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<DoStep, ErrorKind> {
        match std::mem::replace(&mut self.doing, Doing::Start) {
            Doing::Start => match self.method {
                Method::Upload => self.upload(cx),
                Method::Get | Method::Head | Method::Post => self.download(cx),
            },
            Doing::Reading(left) => {
                progress::check(cx, false)?;
                timed_out(cx)?;
                self.read_piece(cx, left)
            }
            Doing::Writing { upload, skip } => {
                progress::check(cx, false)?;
                timed_out(cx)?;
                self.next_piece(cx, upload, skip)
            }
            Doing::Ending { check, written } => {
                if check {
                    progress::check(cx, false)?;
                }
                progress::update(cx, false)?;
                // A close that fails fails the upload, unless it failed
                // before (`file_upload`).
                match written {
                    Some(written) => Ok(Written::uploaded(written.finish(cx)?)),
                    None => Ok(DoStep::Did),
                }
            }
        }
    }

    /// What the file's status says (`fstat`), or on Windows, for a
    /// directory, which is not open, what its name's does (`file_stat`).
    fn stated(&self) -> std::io::Result<Stated> {
        let Some(file) = &self.file else {
            let status = fs::stat(self.c_path())?;
            return Ok(Stated {
                is_dir: true,
                size: status.len(),
                mtime: status.modified(),
            });
        };
        let meta = file.metadata()?;
        Ok(Stated {
            is_dir: meta.is_dir(),
            size: meta.len(),
            mtime: mtime(&meta),
        })
    }

    fn download<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<DoStep, ErrorKind> {
        let meta = self.stated();
        #[cfg(test)]
        let meta = if cx.easy().options().file_faults.stat_fails {
            Err(std::io::Error::other("injected"))
        } else {
            meta
        };
        let Ok(meta) = meta else {
            return self.download_unstated(cx);
        };
        let is_dir = meta.is_dir;
        let st_size = i64::try_from(meta.size).expect("a file's size fits its offset type");
        cx.report_mut().set_filetime(meta.mtime);
        // A file the condition rules out is not read, nor are its headers
        // made, unless a range is asked for (`file_do`).
        let options = cx.easy().options();
        if let Some(condition) = options
            .time_condition
            .filter(|_| options.ranged().is_none())
            && let Err(unmet) = condition.met_by(meta.mtime)
        {
            trace::info(cx, format_args!("{unmet}"));
            cx.report_mut().set_condition_unmet();
            return Ok(DoStep::Did);
        }
        let mut line = Text::<80>::new();
        if !is_dir {
            write!(line, "Content-Length: {st_size}\r\n").expect("a header fits");
            self.header(cx, &mut line)?;
            write!(line, "Accept-ranges: bytes\r\n").expect("a header fits");
            self.header(cx, &mut line)?;
        }
        last_modified(meta.mtime, &mut line)?;
        self.header(cx, &mut line)?;
        line.write_str("\r\n").expect("a header fits");
        self.header(cx, &mut line)?;
        // C's arithmetic, in its signed offsets: -1 is a size not known.
        let mut expected = if is_dir { -1 } else { st_size };
        self.pipeline
            .announce_size(cx, u64::try_from(expected).ok());
        if self.method == Method::Head {
            return Ok(DoStep::Did);
        }
        let Span {
            mut resume, max, ..
        } = span_of(cx)?;
        if resume < 0 {
            // The last bytes of a file are no more than it has.
            if st_size < -resume {
                let kind = ErrorKind::BadDownloadResume;
                return Err(trace::fail(
                    cx,
                    kind,
                    format_args!("Offset ({resume}) was beyond file size ({st_size})"),
                ));
            }
            resume += st_size;
            cx.speedometer_mut().starts_at(resume);
        }
        // A size of 0 may be a virtual file with data to read: not known.
        let mut size_known = expected > 0;
        if resume > 0 {
            if resume > expected {
                let kind = ErrorKind::BadDownloadResume;
                return Err(trace::fail(
                    cx,
                    kind,
                    format_args!("failed to resume file:// transfer"),
                ));
            }
            expected -= resume;
        }
        if let Some(max) = max {
            // A range can make what is left smaller, never the file
            // larger.
            if !size_known || max < expected {
                expected = max;
                size_known = true;
            }
            // No more is delivered (`maxdownload`): a file's reads stop
            // there, a directory's listing is cut.
            self.pipeline.expect(Expect {
                max: u64::try_from(max).ok(),
                ..Expect::default()
            });
        }
        // Known, nothing may be left: a resume at the file's end.
        let known = size_known.then(|| u64::try_from(expected).ok()).flatten();
        if known.is_some() {
            self.pipeline.announce_size(cx, known);
        }
        // Reached only by the end of a directory its file system sizes at
        // nothing, as btrfs does an empty one: any other resume of a
        // directory is past its size of -1.
        if resume != 0 && is_dir {
            return Err(ErrorKind::BadDownloadResume);
        }
        let sought = match u64::try_from(resume).expect("not before the start") {
            0 => true,
            at => {
                let file = self.file.as_mut().expect("opened to read");
                file.seek(SeekFrom::Start(at)).ok() == Some(at)
            }
        };
        if !sought {
            return Err(ErrorKind::BadDownloadResume);
        }
        if is_dir {
            self.list(cx)?;
            progress::update(cx, false).map(|()| DoStep::Did)
        } else {
            self.sized = known.map(|expected| Sized {
                size: meta.size,
                from: u64::try_from(resume).expect("not before the start"),
                expected,
            });
            self.read_body(cx, known)
        }
    }

    /// Read a file that cannot be stat'ed all the same, as C does: without
    /// headers, its size unknown, and with no time condition, as nothing
    /// is known to check it against; a resume needs the size, and fails.
    fn download_unstated<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<DoStep, ErrorKind> {
        let Span { resume, max, .. } = span_of(cx)?;
        if resume < 0 {
            let kind = ErrorKind::ReadError;
            return Err(trace::fail(
                cx,
                kind,
                format_args!("cannot get the size of file."),
            ));
        }
        // Past the size of -1 C has for it.
        if resume > 0 {
            let kind = ErrorKind::BadDownloadResume;
            return Err(trace::fail(
                cx,
                kind,
                format_args!("failed to resume file:// transfer"),
            ));
        }
        // C returns before the body for a head request only after the
        // headers, which it has not made: the body is read, and its first
        // bytes, wanted by none and after no head, are a weird reply. It
        // reads on, the size unknown, and delivers no more than the range
        // asks for (`maxdownload`).
        let head = self.method == Method::Head;
        self.pipeline.expect(Expect {
            no_body: head,
            no_head: head,
            max: max.and_then(|n| u64::try_from(n).ok()),
            ..Expect::default()
        });
        self.read_body(cx, None)
    }

    fn header<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        line: &mut Text<80>,
    ) -> Result<(), ErrorKind> {
        let result = self.pipeline.header(cx, line.bytes(), HeaderOrigin::Header);
        *line = Text::new();
        result
    }

    /// Deliver the file from where it is, `left` bytes if known, else to
    /// its end: its first piece.
    fn read_body<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        left: Option<u64>,
    ) -> Result<DoStep, ErrorKind> {
        // The most of a file read at once: the transfer buffer, less the
        // byte C keeps for a terminating zero.
        let most = cx.easy().options().limits.buffer_size.get() - 1;
        let mut buf = Vec::new();
        buf.try_reserve_exact(most)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        #[expect(clippy::disallowed_methods, reason = "reserved above")]
        buf.resize(most, 0);
        self.buf = buf;
        self.read_piece(cx, left)
    }

    /// Read and deliver a piece of the file; at its end, on to the last
    /// progress pass.
    fn read_piece<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        mut left: Option<u64>,
    ) -> Result<DoStep, ErrorKind> {
        let buf = &mut self.buf;
        let most = buf.len();
        let want = left.map_or(most, |n| usize::try_from(n).map_or(most, |n| n.min(most)));
        let file = self.file.as_mut().expect("opened to read");
        // A read that fails fails the transfer (`file_do`'s
        // `CURLE_READ_ERROR`).
        let read = file.read(&mut buf[..want]);
        #[cfg(test)]
        let read = injected(cx, &self.pipeline).map_or(read, Err);
        let n = read.map_err(|_| ErrorKind::ReadError)?;
        if n == 0 {
            if let (Some(left), Some(sized)) = (left.filter(|&n| n > 0), self.sized)
                && shrunk(file, sized, left)
            {
                return Err(trace::fail(
                    cx,
                    ErrorKind::PartialFile,
                    format_args!("File ended before the expected size"),
                ));
            }
            self.doing = Doing::Ending {
                check: false,
                written: None,
            };
            return Ok(DoStep::Piece);
        }
        if let Some(left) = &mut left {
            *left -= n as u64;
        }
        self.pipeline.body(cx, &self.buf[..n])?;
        self.doing = Doing::Reading(left);
        Ok(DoStep::Piece)
    }

    /// Deliver a directory's names, a line each, but those starting with a
    /// dot.
    fn list<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
        let mut dir = Dir::open(self.c_path()).map_err(|_| ErrorKind::ReadError)?;
        // C stops at a failed read of the directory as at its end; here it
        // fails (DIVERGENCE.md).
        while let Some(name) = dir.next_name() {
            #[cfg(test)]
            let name = injected(cx, &self.pipeline).map_or(name, Err);
            let name = name.map_err(|_| ErrorKind::ReadError)?;
            if name.first() == Some(&b'.') {
                continue;
            }
            self.pipeline.body(cx, name)?;
            self.pipeline.body(cx, b"\n")?;
        }
        Ok(())
    }

    /// Write the body to the path (`file_upload`): the file opened, and
    /// the first piece.
    fn upload<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<DoStep, ErrorKind> {
        // C looks for something after the path's first separator.
        let path = &self.path[..self.path.len() - 1];
        if !path
            .iter()
            .position(|&b| b == DIRSEP)
            .is_some_and(|slash| slash + 1 < path.len())
        {
            return Err(ErrorKind::FileCouldntReadFile);
        }
        let options = cx.easy().options();
        let keep = match options.resume {
            Some(_) => Keep::Everything,
            None => Keep::Nothing,
        };
        let mode = options.new_file_mode.bits().into();
        // Opened keeping what it holds; emptied, if it is, only by the
        // body's first read (`Unemptied`).
        let Ok(target) = fs::open_write(self.c_path(), Keep::Everything, mode) else {
            let detail: [&[u8]; 3] = [b"cannot open ", path, b" for writing"];
            return Err(trace::fail_with(cx, ErrorKind::WriteError, &detail));
        };
        let resume = options.resume;
        let upload = Upload::open(cx)?;
        if let Some(size) = upload.size() {
            upload::announce_size(cx, Some(size));
        }
        let skip = match resume {
            None => 0,
            Some(Resume::At(n)) => n.get(),
            Some(Resume::AtEnd) => match target.metadata() {
                Ok(meta) => meta.len(),
                Err(_) => {
                    let detail: [&[u8]; 2] = [b"cannot get the size of ", path];
                    return Err(trace::fail_with(cx, ErrorKind::WriteError, &detail));
                }
            },
        };
        let mut buf = Vec::new();
        let room = cx.easy().options().limits.upload_buffer.get();
        buf.try_reserve_exact(room)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        super::http::zeros(&mut buf, room).map_err(|_| ErrorKind::OutOfMemory)?;
        // The reader is set as the body is first read (`Curl_client_read`).
        upload.trace_set(cx);
        let mut upload = Body::sent(upload, cx.easy().options().line_ends())
            .map_err(|_| ErrorKind::OutOfMemory)?;
        self.buf = buf;
        let target = Unemptied::new(target, keep);
        let (target, got) = target.first_read(cx, &mut upload, &mut self.buf, path)?;
        self.file = Some(target);
        self.write_piece(cx, upload, skip, got)
    }

    /// Read the body's next piece and write it.
    fn next_piece<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        mut upload: Body,
        skip: u64,
    ) -> Result<DoStep, ErrorKind> {
        let got = read_upload(cx, &mut upload, &mut self.buf)?;
        self.write_piece(cx, upload, skip, got)
    }

    /// Write the piece of the body `got` read; at its end, on to the last
    /// progress pass.
    fn write_piece<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        upload: Body,
        mut skip: u64,
        got: Readout,
    ) -> Result<DoStep, ErrorKind> {
        if got.n == 0 {
            self.doing = Doing::Ending {
                check: false,
                written: self.file.take().map(Written),
            };
            return Ok(DoStep::Piece);
        }
        let skipped = usize::try_from(skip).map_or(got.n, |s| s.min(got.n));
        skip -= skipped as u64;
        if skipped > 0 {
            // What is left to skip, as C counts its resume point down.
            let left = i64::try_from(skip).unwrap_or(i64::MAX);
            cx.speedometer_mut().starts_at(left);
        }
        let body = &self.buf[skipped..got.n];
        let target = self.file.as_mut().expect("opened to write");
        target.write_all(body).map_err(|_| ErrorKind::SendError)?;
        cx.report_mut().sizes_mut().upload += body.len() as u64;
        // Not read again past its end (`file_upload`'s `eos`).
        self.doing = if got.eos {
            Doing::Ending {
                check: true,
                written: self.file.take().map(Written),
            }
        } else {
            Doing::Writing { upload, skip }
        };
        Ok(DoStep::Piece)
    }
}

/// Read a piece of the body into `buf`. Not pausable: a pause is a read
/// error. Never chunked: no trailers are asked for.
fn read_upload<H: Host>(
    cx: &mut StepCx<'_, H>,
    upload: &mut Body,
    buf: &mut [u8],
) -> Result<Readout, ErrorKind> {
    let got = upload.read(cx, buf, false, |_| Ok(Vec::new()));
    upload::client_read(cx, buf.len(), &got);
    got
}

mod target {
    use std::fs::File;

    use curl_os::fs::{self, Keep};

    use super::read_upload;
    use crate::error::ErrorKind;
    use crate::multi::Host;
    use crate::multi::state::StepCx;
    use crate::trace;
    use crate::upload::Readout;
    use crate::upload::chain::Body;

    /// The file an upload writes to, opened keeping what it holds, and
    /// not written yet. Only [`first_read`](Unemptied::first_read) gives
    /// the file out, and it empties it, unless it is kept, only once the
    /// body's first read has gone well: an upload that fails before it
    /// has anything to write leaves the file as it was. C opens it
    /// emptied (DIVERGENCE.md).
    #[derive(Debug)]
    pub(super) struct Unemptied {
        file: File,
        keep: Keep,
    }

    impl Unemptied {
        pub(super) fn new(file: File, keep: Keep) -> Unemptied {
            Unemptied { file, keep }
        }

        /// Read the body's first piece into `buf`, then empty the file
        /// unless it is kept: the file to write the piece to, and what
        /// was read. `path` names it in the error.
        pub(super) fn first_read<H: Host>(
            self,
            cx: &mut StepCx<'_, H>,
            upload: &mut Body,
            buf: &mut [u8],
            path: &[u8],
        ) -> Result<(File, Readout), ErrorKind> {
            let got = read_upload(cx, upload, buf)?;
            let Unemptied { file, keep } = self;
            if keep == Keep::Nothing {
                // One already empty is cut too, which sets its time, as
                // `O_TRUNC` sets it. What cannot be cut and holds nothing
                // is as good as cut: a device or a pipe (`/dev/null`),
                // and on Windows a file the open made read-only by
                // `new_file_mode`.
                let empty = file.metadata().is_ok_and(|m| m.len() == 0);
                if fs::truncate(&file, 0).is_err() && !empty {
                    // What C's open fails with when it cannot empty the
                    // file.
                    let detail: [&[u8]; 3] = [b"cannot open ", path, b" for writing"];
                    return Err(trace::fail_with(cx, ErrorKind::WriteError, &detail));
                }
            }
            Ok((file, got))
        }
    }
}

use target::Unemptied;

/// Where a download starts and how much of it is asked for, in C's
/// signed offsets: a start below zero counts back from the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) resume: i64,
    pub(crate) max: Option<i64>,
    /// The two numbers as read, 0 for one missing.
    from: i64,
    to: i64,
}

impl Span {
    /// What the debug build traces of it (`Curl_range`'s `DEBUGF`).
    #[cfg(feature = "debug-hooks")]
    fn trace<H: Host>(self, cx: &mut StepCx<'_, H>) {
        let Span {
            resume,
            max,
            from,
            to,
        } = self;
        match max {
            None => trace::info(cx, format_args!("RANGE {from} to end of file")),
            Some(_) if resume < 0 => trace::info(cx, format_args!("RANGE the last {to} bytes")),
            Some(max) => trace::info(cx, format_args!("RANGE from {from} getting {max} bytes")),
        }
        let max = max.unwrap_or(-1);
        trace::info(
            cx,
            format_args!("range-download from {from} to {to}, totally {max} bytes"),
        );
    }
}

/// The span of the range asked for, if one is (`Curl_range`): `X-`, from X
/// to the end; `-Y`, the last Y bytes; `X-Y`, from X to Y. Whatever
/// follows the second number is not read. C makes a resume point a range
/// first (`setup_range`): N from N on, and its -1 the last byte.
fn span(ranged: Option<Ranged<'_>>) -> Result<Option<Span>, ErrorKind> {
    let range: &[u8] = match ranged {
        None => return Ok(None),
        // `N-`, read back as N.
        Some(Ranged::Resume(Resume::At(from))) => {
            let from = from.signed();
            return Ok(Some(Span {
                resume: from,
                max: None,
                from,
                to: 0,
            }));
        }
        Some(Ranged::Resume(Resume::AtEnd)) => b"-1-",
        Some(Ranged::Given(given)) => given,
    };
    let (from, rest) = match number(range) {
        Some((n, rest)) => (Some(n), rest),
        None => (None, range),
    };
    let Some(rest) = rest.strip_prefix(b"-") else {
        return Err(ErrorKind::RangeError);
    };
    let span = match (from, number(rest)) {
        // No first number and no second, `-`, is from 0 on.
        (from, None) => Span {
            resume: from.unwrap_or(0),
            max: None,
            from: from.unwrap_or(0),
            to: 0,
        },
        (None, Some((0, _))) => return Err(ErrorKind::RangeError),
        (None, Some((to, _))) => Span {
            resume: -to,
            max: Some(to),
            from: 0,
            to,
        },
        (Some(from), Some((to, _))) => {
            if from > to || to - from == i64::MAX {
                return Err(ErrorKind::RangeError);
            }
            Span {
                resume: from,
                max: Some(to - from + 1),
                from,
                to,
            }
        }
    };
    Ok(Some(span))
}

/// The span of the range asked for, traced as the debug build traces it;
/// none, the whole file.
pub(crate) fn span_of<H: Host>(cx: &mut StepCx<'_, H>) -> Result<Span, ErrorKind> {
    let span = span(cx.easy().options().ranged())?;
    #[cfg(feature = "debug-hooks")]
    if let Some(span) = span {
        span.trace(cx);
    }
    if let Some(span) = span {
        cx.speedometer_mut().starts_at(span.resume);
    }
    Ok(span.unwrap_or(Span {
        resume: 0,
        max: None,
        from: 0,
        to: 0,
    }))
}

/// A number at the start of `s` and what follows it, as
/// `curlx_str_number` reads one: digits, and none past what an offset
/// holds.
fn number(s: &[u8]) -> Option<(i64, &[u8])> {
    let len = s.iter().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        return None;
    }
    let mut n: i64 = 0;
    for &d in &s[..len] {
        n = n.checked_mul(10)?.checked_add(i64::from(d - b'0'))?;
    }
    Some((n, &s[len..]))
}

/// The failure a test has the next read meet, if any.
#[cfg(test)]
fn injected<H: Host>(cx: &StepCx<'_, H>, pipeline: &Pipeline) -> Option<std::io::Error> {
    let at = cx.easy().options().file_faults.read_fails_at?;
    (pipeline.bytecount() >= at).then(|| std::io::Error::other("injected"))
}

/// What a download knows of its file once stated.
struct Stated {
    is_dir: bool,
    size: u64,
    mtime: i64,
}

/// What separates a path's parts (`DIRSEP`).
#[cfg(unix)]
const DIRSEP: u8 = b'/';
#[cfg(windows)]
const DIRSEP: u8 = b'\\';

/// A URL's path made a Windows one, as C makes it on Windows
/// (`DOS_FILESYSTEM`): a slash before a drive letter dropped, a `|` after
/// the letter taken for `:`, and every slash a backslash. A path without
/// a drive stays relative to the current drive's root, as a browser
/// takes it.
#[cfg(any(windows, test))]
fn dos_path(path: &mut Vec<u8>) {
    if path.len() > 2 && path[0] == b'/' && path[1] != 0 && matches!(path[2], b':' | b'|') {
        path[2] = b':';
        path.remove(0);
    }
    for b in path.iter_mut() {
        if *b == b'/' {
            *b = b'\\';
        }
    }
}

/// A file that ends with `left` of the bytes expected unread had more
/// than were read when the download started, and is now shorter than
/// it was then (`file_check_eof`). A file the system sizes past what it
/// reads (`/proc`'s) has not shrunk; a status that cannot be read says
/// nothing.
/// The transfer's time ran out between two pieces: a file is read or
/// written in one go of the multi's loop after another, and the limit is
/// looked at after each (`file_read`, `file_upload`).
fn timed_out<H: Host>(cx: &mut StepCx<'_, H>) -> Result<(), ErrorKind> {
    match cx.time_left() {
        TimeLeft::Expired(_) => Err(trace::fail(
            cx,
            ErrorKind::OperationTimedout,
            format_args!("File transfer timed out"),
        )),
        TimeLeft::Unlimited | TimeLeft::Remaining(_) => Ok(()),
    }
}

fn shrunk(file: &File, sized: Sized, left: u64) -> bool {
    let read = sized.expected - left;
    sized.size - sized.from > read && file.metadata().is_ok_and(|m| m.len() < sized.size)
}

/// The file's modification time, in seconds after the epoch, as `fstat`
/// says it (`st_mtime`).
#[cfg(unix)]
fn mtime(meta: &std::fs::Metadata) -> i64 {
    std::os::unix::fs::MetadataExt::mtime(meta)
}

/// The file's modification time, in seconds after the epoch, as the C
/// library's `fstat` says it: the system's last write time, in 100 ns
/// steps since 1601, in whole seconds since 1970 (`st_mtime`).
#[cfg(windows)]
fn mtime(meta: &std::fs::Metadata) -> i64 {
    from_file_time(std::os::windows::fs::MetadataExt::last_write_time(meta))
}

/// A Windows file time, 100 ns steps since 1601, as seconds since 1970,
/// rounded down.
#[cfg(any(windows, test))]
fn from_file_time(t: u64) -> i64 {
    /// 1970 less 1601, in the file time's steps.
    const EPOCH: i128 = 116_444_736_000_000_000;
    let secs = (i128::from(t) - EPOCH).div_euclid(10_000_000);
    i64::try_from(secs).expect("a file time's seconds fit")
}

/// The header line of a modification time, `t` seconds after the epoch,
/// in UTC. A year past what C's `struct tm` holds is BadFunctionArgument,
/// as `gmtime_r` fails on it.
fn last_modified(t: i64, out: &mut Text<80>) -> Result<(), ErrorKind> {
    let date = HttpDate::of(t).map_err(|_| ErrorKind::BadFunctionArgument)?;
    write!(out, "Last-Modified: {date}\r\n").expect("a header fits");
    Ok(())
}

#[cfg(test)]
mod tests;
