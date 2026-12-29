//! A stream written as glibc's stdio writes a `FILE`: C's tool writes its
//! output with `fwrite` and finds out a write failed from what `fwrite`
//! returns, or only at `fflush` or `fclose`, so the rewrite holds bytes and
//! writes them in the same pieces at the same moments (glibc's
//! `libio/fileops.c`, `_IO_new_file_xsputn` and what it calls). The UCRT's
//! `fwrite` cuts a write into the same pieces; only the buffer's size and
//! when it is written out differ (`Layout`).

use std::fs::File;
use std::io;
#[cfg(unix)]
use std::io::IsTerminal as _;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

use curl_alloc::TryVec as _;

/// glibc's `BUFSIZ`: the largest buffer it gives a stream.
const BUFSIZ: usize = 8192;

/// A block size under this is not kept to whole blocks when writing past
/// the buffer.
const SMALL_BLOCK: usize = 128;

/// Where the bytes go: one `write(2)` at a time.
pub(crate) trait Sink {
    /// Write some of `bytes`, as one `write(2)` does.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize>;
    /// How glibc buffers it (`_IO_file_doallocate`): `BUFSIZ`, or the
    /// file's block size when smaller; a line at a time on a terminal.
    fn layout(&self) -> Layout;
}

/// A sink the stream may be closed with (`fclose`); standard output is
/// written to the end and never closed.
pub(crate) trait Close: Sink {
    /// Let go of it (`close(2)`): whether that went.
    fn close(self) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) size: usize,
    /// Written as each line ends (`_IO_LINE_BUF`).
    pub(crate) line: bool,
    /// Written as each write ends, the buffer set up before it: the UCRT's
    /// temporary buffering of `stdout` on a character device (`_stbuf`
    /// and `_ftbuf`, `__acrt_should_use_temporary_buffer`).
    pub(crate) temporary: bool,
}

impl Layout {
    /// What glibc gives a stream it cannot `fstat`.
    pub(crate) const UNKNOWN: Layout = Layout {
        size: BUFSIZ,
        line: false,
        temporary: false,
    };
}

impl Sink for File {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::Write::write(self, bytes)
    }

    #[cfg(unix)]
    fn layout(&self) -> Layout {
        match self.metadata() {
            Ok(meta) => Layout {
                size: buffer_size(meta.blksize()),
                line: meta.file_type().is_char_device() && self.is_terminal(),
                temporary: false,
            },
            Err(_) => Layout::UNKNOWN,
        }
    }

    /// The UCRT's: a stream's buffer is `_INTERNAL_BUFSIZ` whatever the
    /// file, written when it fills, console or not; only `stdout` is
    /// buffered for each write on a console ([`Layout::temporary`]).
    #[cfg(windows)]
    fn layout(&self) -> Layout {
        Layout {
            size: UCRT_BUFSIZ,
            line: false,
            temporary: false,
        }
    }
}

/// A file opened as text (`FOPEN_WRITETEXT`, `FOPEN_APPENDTEXT`), written
/// as the C library writes one: on Windows each line feed after a
/// carriage return ([`curl_os::fs::write_as_c`]).
pub(crate) struct TextFile(pub(crate) File);

impl Sink for TextFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        curl_os::fs::write_as_c(&self.0, curl_os::text::Mode::TEXT, bytes)
    }

    fn layout(&self) -> Layout {
        self.0.layout()
    }
}

impl io::Write for TextFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Sink::write(self, bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Close for TextFile {
    fn close(self) -> io::Result<()> {
        curl_os::fs::close(self.0)
    }
}

/// The UCRT's `_INTERNAL_BUFSIZ`: the buffer it gives a stream.
#[cfg(windows)]
pub(crate) const UCRT_BUFSIZ: usize = 4096;

impl Close for File {
    fn close(self) -> io::Result<()> {
        curl_os::fs::close(self)
    }
}

/// The buffer for a file of block size `block`: the block, when it is
/// smaller than `BUFSIZ` and not 0.
#[cfg(unix)]
fn buffer_size(block: u64) -> usize {
    match usize::try_from(block) {
        Ok(size @ 1..BUFSIZ) => size,
        _ => BUFSIZ,
    }
}

/// A write, or the write of what was held, failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Failed;

/// A stream opened for writing, as stdio keeps one (`FILE`).
pub(crate) struct Stdio<S: Sink> {
    /// Taken only as the stream is closed.
    sink: Option<S>,
    /// What is held, allocated at the first write.
    buf: Option<Buffer>,
    /// A write failed since the stream was opened (`ferror`).
    failed: bool,
}

struct Buffer {
    held: Vec<u8>,
    layout: Layout,
}

impl<S: Sink> Stdio<S> {
    pub(crate) fn new(sink: S) -> Stdio<S> {
        Stdio {
            sink: Some(sink),
            buf: None,
            failed: false,
        }
    }

    pub(crate) fn get_ref(&self) -> &S {
        self.sink.as_ref().expect("open until closed")
    }

    /// The sink, for calls on the stream's descriptor; what is held is
    /// for the caller to have flushed.
    pub(crate) fn get_mut(&mut self) -> &mut S {
        self.sink.as_mut().expect("open until closed")
    }

    /// A write failed since the stream was opened (`ferror`).
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }

    /// Write `data`: how much of it was taken (`fwrite`, whose count may
    /// say all was taken though writing it failed). A temporary buffer is
    /// set up first, and written out after, whatever came of the rest.
    pub(crate) fn fwrite(&mut self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        // Looked at once, as glibc looks at the descriptor once for the
        // buffer it makes (`_IO_file_doallocate`): one `fstat`, one
        // `isatty`.
        let fresh = self.buf.is_none().then(|| self.get_ref().layout());
        if let Some(layout) = fresh
            && layout.temporary
        {
            // Without one the write goes unbuffered, as it does here when
            // no buffer can be had.
            self.allocate(layout);
        }
        let took = self.fwrite_held(data, fresh);
        if self.buf.as_ref().is_some_and(|buf| buf.layout.temporary) {
            // A failure is the stream's, for `ferror`, and not the count's.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a failure is the stream's, for `ferror`"
            )]
            let _ = self.write_held();
        }
        took
    }

    /// [`Stdio::fwrite`], what is held left held; `fresh` is the sink's
    /// layout if there was no buffer as the write began.
    fn fwrite_held(&mut self, data: &[u8], fresh: Option<Layout>) -> usize {
        let n = data.len();
        let mut to_do = n;
        let mut at = 0;
        let mut must_flush = false;
        // First what fits in the buffer, up to the last line end of a
        // line buffer.
        let mut count = 0;
        if let Some(buf) = &self.buf {
            count = buf.layout.size - buf.held.len();
            if buf.layout.line
                && count >= n
                && let Some(p) = data.iter().rposition(|&b| b == b'\n')
            {
                count = p + 1;
                must_flush = true;
            }
        }
        if count > 0 {
            let count = count.min(to_do);
            let buf = self.buf.as_mut().expect("space is counted in a buffer");
            buf.held
                .try_extend_from_slice(&data[..count])
                .expect("the buffer is reserved whole");
            at += count;
            to_do -= count;
        }
        if to_do > 0 || must_flush {
            // The buffer written out, or made.
            let block = match &self.buf {
                Some(buf) => {
                    let size = buf.layout.size;
                    if self.write_held().is_err() {
                        // A count of all reads as all taken.
                        return if to_do == 0 { n } else { n - to_do };
                    }
                    size
                }
                None => match self.allocate(fresh.expect("looked at with no buffer")) {
                    Some(size) => size,
                    // Unbuffered.
                    None => return self.write_out(data),
                },
            };
            // Then whole blocks, past the buffer.
            let direct = if block >= SMALL_BLOCK {
                to_do - to_do % block
            } else {
                to_do
            };
            // Each writes nothing when it has nothing to write.
            let wrote = self.write_out(&data[at..at + direct]);
            to_do -= wrote;
            if wrote < direct {
                return n - to_do;
            }
            at += direct;
            to_do -= self.put(&data[at..]);
        }
        n - to_do
    }

    /// Write what is held (`fflush`); nothing held writes nothing.
    pub(crate) fn flush(&mut self) -> Result<(), Failed> {
        match &self.buf {
            Some(_) => self.write_held(),
            None => Ok(()),
        }
    }

    /// The buffer, as glibc sizes it from the sink's `layout`; `None` if
    /// it cannot be had, and the stream is then unbuffered.
    fn allocate(&mut self, layout: Layout) -> Option<usize> {
        let mut held = Vec::new();
        held.try_reserve_exact(layout.size).ok()?;
        self.buf = Some(Buffer { held, layout });
        Some(layout.size)
    }

    /// The rest of `data`, less than a block, into the buffer; on a line
    /// buffer a byte at a time, written as each line ends
    /// (`_IO_default_xsputn`). How much was taken.
    fn put(&mut self, data: &[u8]) -> usize {
        let mut at = 0;
        loop {
            let buf = self.buf.as_mut().expect("allocated before");
            if !buf.layout.line {
                let space = buf.layout.size - buf.held.len();
                let count = space.min(data.len() - at);
                buf.held
                    .try_extend_from_slice(&data[at..at + count])
                    .expect("the buffer is reserved whole");
                at += count;
            }
            if at == data.len() {
                return at;
            }
            // `_IO_new_file_overflow` with the next byte, which is not
            // counted taken if a write fails.
            let ch = data[at];
            if buf.held.len() == buf.layout.size && self.write_held().is_err() {
                return at;
            }
            let buf = self.buf.as_mut().expect("allocated before");
            buf.held.try_push(ch).expect("the buffer is reserved whole");
            if buf.layout.line && ch == b'\n' && self.write_held().is_err() {
                return at;
            }
            at += 1;
        }
    }

    /// Write what is held; it is dropped whether or not it all went
    /// (`_IO_new_do_write`).
    fn write_held(&mut self) -> Result<(), Failed> {
        let mut buf = self.buf.take().expect("allocated before");
        let wrote = self.write_out(&buf.held);
        let all = wrote == buf.held.len();
        buf.held.clear();
        self.buf = Some(buf);
        if all { Ok(()) } else { Err(Failed) }
    }

    /// Write `data` straight through until done or a write fails, which
    /// is not tried again (`_IO_new_file_write`). How much was written.
    fn write_out(&mut self, data: &[u8]) -> usize {
        let mut at = 0;
        while at < data.len() {
            match self.get_mut().write(&data[at..]) {
                // A write that takes nothing would be tried forever.
                Ok(0) | Err(_) => {
                    self.failed = true;
                    break;
                }
                Ok(wrote) => at += wrote,
            }
        }
        at
    }
}

impl<S: Sink> Drop for Stdio<S> {
    /// What is held is written at the end, as `fclose` and `exit` do; a
    /// failure then is for whoever flushed or closed first to report.
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failure is for whoever flushed or closed first to report"
        )]
        let _ = self.flush();
    }
}

/// An output closed, all it held written: what a step that may run only
/// once the output is whole takes (`EtagSave::commit`). Only a close that
/// succeeded makes one, or a sink with nothing of its own to close; an
/// output whose close C does not look at ends through
/// [`Closed::ignored_as_c`], which says so where it is called.
#[must_use = "an output is whole only once it closed: pass the `Closed` on, \
              or end it through `Closed::ignored_as_c`"]
#[derive(Debug)]
pub(crate) struct Closed(());

impl Closed {
    /// Nothing was opened to close: standard output or error, written to
    /// the end and never closed, or no output at all.
    pub(crate) fn nothing_opened() -> Closed {
        Closed(())
    }

    /// The close of an output whose close C does not look at (its
    /// `fclose` unchecked): a failure goes unsaid and the run's result
    /// stays what it was, as in C.
    pub(crate) fn ignored_as_c(closed: Result<Closed, Failed>) {
        match closed {
            Ok(Closed(())) | Err(Failed) => {}
        }
    }
}

/// Close `stream` (`fclose`): what is held written, then the sink let
/// go of, whichever fails; both went, or not.
pub(crate) fn close<S: Close>(mut stream: Stdio<S>) -> Result<Closed, Failed> {
    let flushed = stream.flush();
    let sink = stream.sink.take().expect("open until closed");
    flushed.and(close_sink(sink))
}

/// Close a sink written to without a buffer, nothing held (`fclose` of a
/// stream whose writes all went out): whether it went.
pub(crate) fn close_sink<S: Close>(sink: S) -> Result<Closed, Failed> {
    let closed = sink.close();
    // The debug test build fails every close on request, though it went,
    // as a file system that reports a lost write only at the close does.
    if cfg!(feature = "debug-hooks") && curl_os::env::is_set(b"CURL_DBG_CLOSE_FAIL") {
        return Err(Failed);
    }
    closed.map(|()| Closed(())).map_err(|_| Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sink that takes up to `room` bytes, then fails; each write is
    /// recorded. Its close fails if `close_fails`.
    struct Script {
        layout: Layout,
        room: usize,
        writes: Vec<usize>,
        close_fails: bool,
        /// How many times its layout was looked at.
        looks: std::cell::Cell<usize>,
    }

    impl Sink for Script {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::from_raw_os_error(28));
            }
            let n = bytes.len().min(self.room);
            self.room -= n;
            self.writes.push(n);
            Ok(n)
        }
        fn layout(&self) -> Layout {
            self.looks.set(self.looks.get() + 1);
            self.layout
        }
    }

    impl Close for Script {
        fn close(self) -> io::Result<()> {
            match self.close_fails {
                true => Err(io::Error::from_raw_os_error(5)),
                false => Ok(()),
            }
        }
    }

    fn stream(size: usize, line: bool, room: usize) -> Stdio<Script> {
        Stdio::new(Script {
            layout: Layout {
                size,
                line,
                temporary: false,
            },
            room,
            writes: Vec::new(),
            close_fails: false,
            looks: Default::default(),
        })
    }

    /// The descriptor is looked at once, for the buffer the first write
    /// makes (`_IO_file_doallocate`'s one `fstat` and `isatty`), whether
    /// or not the buffer is a temporary one, and not again.
    #[test]
    fn the_sink_is_looked_at_once_for_its_buffer() {
        for temporary in [false, true] {
            let mut s = stream(4096, false, usize::MAX);
            s.get_mut().layout.temporary = temporary;
            s.fwrite(&[1; 16384]);
            s.fwrite(&[1; 3000]);
            assert_eq!(s.get_ref().looks.get(), 1, "temporary: {temporary}");
        }
    }

    /// A close fails if writing what is held fails, or if letting go of
    /// the sink does though all was written (`fclose` returning `EOF`
    /// when `close(2)` fails).
    #[test]
    fn a_close_fails_with_the_sink_s() {
        let mut s = stream(4096, false, usize::MAX);
        s.fwrite(b"held");
        assert!(close(s).is_ok());
        let mut s = stream(4096, false, usize::MAX);
        s.fwrite(b"held");
        s.get_mut().close_fails = true;
        assert!(matches!(close(s), Err(Failed)));
        let mut s = stream(4096, false, 2);
        s.fwrite(b"held");
        assert!(matches!(close(s), Err(Failed)));
    }

    /// The first write makes the buffer and writes the whole blocks past
    /// it; the rest waits. Later writes fill the buffer first.
    #[test]
    fn writes_whole_blocks_and_holds_the_rest() {
        let mut s = stream(4096, false, usize::MAX);
        assert_eq!(s.fwrite(&[1; 16384]), 16384);
        assert_eq!(s.get_ref().writes, [16384]);
        assert_eq!(s.fwrite(&[1; 3000]), 3000);
        assert_eq!(s.get_ref().writes, [16384]);
        // 1096 fill the buffer, which goes; then two blocks, 1000 held.
        assert_eq!(s.fwrite(&[1; 10288]), 10288);
        assert_eq!(s.get_ref().writes, [16384, 4096, 8192]);
        assert_eq!(s.flush(), Ok(()));
        assert_eq!(s.get_ref().writes, [16384, 4096, 8192, 1000]);
        assert!(!s.failed());
    }

    /// What a failed write leaves `fwrite` to return, as on the C build:
    /// nothing, with the buffer new; what fit in the buffer, when writing
    /// it fails; what the descriptor took before it failed.
    #[test]
    fn counts_what_was_taken_as_glibc_does() {
        // `-o /dev/full`, the first piece.
        let mut s = stream(4096, false, 0);
        assert_eq!(s.fwrite(&[1; 16384]), 0);
        assert!(s.failed());
        // The next fills the buffer, whose write fails.
        assert_eq!(s.fwrite(&[1; 16384]), 4096);
        // A file system with 4096 bytes free.
        let mut s = stream(4096, false, 4096);
        assert_eq!(s.fwrite(&[1; 16384]), 4096);
        // Less than a block is held, and fails only when written.
        let mut s = stream(4096, false, 0);
        assert_eq!(s.fwrite(&[1; 3000]), 3000);
        assert!(!s.failed());
        assert_eq!(s.flush(), Err(Failed));
        assert!(s.failed());
        // What could not be written is dropped.
        assert_eq!(s.flush(), Ok(()));
    }

    /// A line buffer writes through the last line end of what fits, and
    /// holds the rest.
    #[test]
    fn a_line_buffer_writes_each_line() {
        let mut s = stream(4096, true, usize::MAX);
        assert_eq!(s.fwrite(b"a\nb"), 3);
        // The first write makes the buffer: its bytes go a byte at a time,
        // written at the line's end.
        assert_eq!(s.get_ref().writes, [2]);
        assert_eq!(s.fwrite(b"c\nd\ne"), 5);
        assert_eq!(s.get_ref().writes, [2, 5]);
        assert_eq!(s.fwrite(b"f"), 1);
        assert_eq!(s.get_ref().writes, [2, 5]);
        assert_eq!(s.flush(), Ok(()));
        assert_eq!(s.get_ref().writes, [2, 5, 2]);
        // A line end whose write fails is not counted, nor what follows.
        let mut s = stream(4096, true, 0);
        assert_eq!(s.fwrite(b"x"), 1);
        assert_eq!(s.fwrite(&[b'y'; 4096]), 4095);
        // Whatever fit up to the line end reads as all taken.
        let mut s = stream(4096, true, 0);
        assert_eq!(s.fwrite(b"x"), 1);
        assert_eq!(s.fwrite(b"y\n"), 2);
        assert!(s.failed());
        // The first write, put a byte at a time: up to the line end.
        let mut s = stream(4096, true, 0);
        assert_eq!(s.fwrite(b"a\nb"), 1);
    }

    /// A temporary buffer, the UCRT's for `stdout` on a console, is set up
    /// before the first write and written out after each, in the pieces
    /// the UCRT's `fwrite` cuts: what fills the buffer, the whole buffers
    /// past it, the rest.
    #[test]
    fn a_temporary_buffer_is_written_as_each_write_ends() {
        let mut s = stream(4096, false, usize::MAX);
        s.get_mut().layout.temporary = true;
        assert_eq!(s.fwrite(b"abc"), 3);
        assert_eq!(s.get_ref().writes, [3]);
        assert_eq!(s.fwrite(&[1; 10000]), 10000);
        assert_eq!(s.get_ref().writes, [3, 4096, 4096, 1808]);
        // The first write too: the buffer is there before it.
        let mut s = stream(4096, false, usize::MAX);
        s.get_mut().layout.temporary = true;
        assert_eq!(s.fwrite(&[1; 10000]), 10000);
        assert_eq!(s.get_ref().writes, [4096, 4096, 1808]);
        // A write held that fails still counts as taken, and is the
        // stream's error.
        let mut s = stream(4096, false, 0);
        s.get_mut().layout.temporary = true;
        assert_eq!(s.fwrite(b"abc"), 3);
        assert!(s.failed());
    }

    /// The buffer is `BUFSIZ`, or the file's block size when smaller and
    /// not 0.
    #[cfg(unix)]
    #[test]
    fn sizes_the_buffer_by_the_block() {
        for (block, size) in [(0, BUFSIZ), (1, 1), (4096, 4096), (8191, 8191)] {
            assert_eq!(buffer_size(block), size, "{block}");
        }
        for block in [8192, 65536, u64::MAX] {
            assert_eq!(buffer_size(block), BUFSIZ, "{block}");
        }
        let file = File::open("/dev/null").unwrap();
        let layout = Sink::layout(&file);
        let block = file.metadata().unwrap().blksize() as usize;
        assert_eq!(
            layout.size,
            if block > 0 { block.min(BUFSIZ) } else { BUFSIZ }
        );
        assert!(!layout.line);
    }

    /// The UCRT's buffer is 4096 bytes for any file, and a file is not
    /// written a line at a time, nor at each write.
    #[cfg(windows)]
    #[test]
    fn sizes_the_buffer_as_the_ucrt_does() {
        let path = std::env::temp_dir().join(format!("curl-stdio-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        assert_eq!(
            Sink::layout(&file),
            Layout {
                size: 4096,
                line: false,
                temporary: false,
            }
        );
        drop(file);
        std::fs::remove_file(&path).unwrap();
    }
}
