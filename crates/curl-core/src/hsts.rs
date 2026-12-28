//! HTTP Strict Transport Security (RFC 6797, `lib/hsts.c`): the hosts a
//! server said to reach only over HTTPS, until when, and whether their
//! subdomains too. A plain HTTP URL to one is switched to HTTPS before it
//! connects. The cache is read from files and from the application, and
//! written to a file and to the application.

use std::fmt;

use curl_alloc::{OutOfMemory, TryVec as _};

use crate::date::HttpDate;
use crate::url::is_ip_address;

/// The most entries kept: past it, the oldest goes (`MAX_HSTS_ENTRIES`).
const MAX_ENTRIES: usize = 10000;
/// The longest host name looked up or read (`MAX_HSTS_HOSTLEN`).
pub const MAX_HOST_LEN: usize = 2048;
/// The longest expiry date read (`MAX_HSTS_DATELEN`).
pub const MAX_DATE_LEN: usize = 17;
/// The longest quoted value a header's directive takes (`MAX_HSTS_LINE`).
const MAX_LINE: usize = 4095;
/// A `max-age` past two years counts as two years (`CAP_HSTS_MAX_AGE`).
const CAP_MAX_AGE: i64 = 2 * 365 * 24 * 3600;
/// An entry that never expires (`TIME_T_MAX`), written as `unlimited`.
const UNLIMITED: i64 = i64::MAX;

use store::{Again, Entries};

/// The entries kept, one per host: the only way in looks the host up
/// first, so no path that keeps an entry can keep a second one beside it,
/// whose stale state would hide the live one (upstream #24177).
mod store {
    use curl_alloc::{OutOfMemory, TryVec as _};

    use super::{MAX_ENTRIES, undotted};

    /// A host to reach only over HTTPS.
    #[derive(Debug)]
    pub(super) struct Entry {
        /// Without a trailing dot; set once, as the entry is kept.
        host: Vec<u8>,
        /// Its subdomains too (`includeSubDomains`).
        pub(super) subdomains: bool,
        /// When it expires, in seconds since 1970; `UNLIMITED` for never.
        pub(super) expires: i64,
    }

    impl Entry {
        pub(super) fn host(&self) -> &[u8] {
            &self.host
        }
    }

    /// What an entry already kept for a host becomes when the host is
    /// kept again.
    #[derive(Clone, Copy, Debug)]
    pub(super) enum Again {
        /// What is said now, as a server's header says it
        /// (`Curl_hsts_parse`).
        Replace,
        /// The later expiry of the two, and subdomains if either includes
        /// them, as a file, the application or a copied cache says it
        /// (`hsts_add_host_expire`, `Curl_hsts_copy`).
        Widen,
    }

    /// The entries, oldest first.
    #[derive(Debug, Default)]
    pub(super) struct Entries(Vec<Entry>);

    impl Entries {
        /// The entry for `host`, or with `subdomain` the one including it
        /// with the longest name, at `now`; those expired go as they are
        /// passed (`hsts_check`).
        pub(super) fn check(&mut self, host: &[u8], subdomain: bool, now: i64) -> Option<usize> {
            // No length limit: that is for names from a file or a callback,
            // which are refused as they are read. A live host of any length
            // is looked up, so a long one under an entry that includes
            // subdomains is still upgraded.
            if host.is_empty() {
                return None;
            }
            let host = undotted(host);
            self.0.retain(|e| e.expires > now);
            let mut best: Option<(usize, usize)> = None;
            for (at, e) in self.0.iter().enumerate() {
                let tail = e.host.len();
                if subdomain && e.subdomains && tail < host.len() {
                    let offs = host.len() - tail;
                    if host[offs - 1] == b'.'
                        && host[offs..].eq_ignore_ascii_case(&e.host)
                        && best.is_none_or(|(_, len)| tail > len)
                    {
                        best = Some((at, tail));
                    }
                }
                if host.eq_ignore_ascii_case(&e.host) {
                    return Some(at);
                }
            }
            best.map(|(at, _)| at)
        }

        /// Keep `host` until `expires`, its subdomains too if `subdomains`:
        /// the entry already kept for it at `now` becomes what `again`
        /// says, or a new one is kept, the oldest going if full; a host
        /// that is a dot alone is none.
        pub(super) fn upsert(
            &mut self,
            host: &[u8],
            subdomains: bool,
            expires: i64,
            now: i64,
            again: Again,
        ) -> Result<(), OutOfMemory> {
            match self.check(host, false, now) {
                Some(at) => {
                    let e = &mut self.0[at];
                    match again {
                        Again::Replace => {
                            e.expires = expires;
                            e.subdomains = subdomains;
                        }
                        Again::Widen => {
                            e.expires = e.expires.max(expires);
                            e.subdomains |= subdomains;
                        }
                    }
                    Ok(())
                }
                None => self.append(host, subdomains, expires),
            }
        }

        /// Keep a new entry for a host not kept, the oldest going if full;
        /// a host that is a dot alone is none (`hsts_create`).
        fn append(
            &mut self,
            host: &[u8],
            subdomains: bool,
            expires: i64,
        ) -> Result<(), OutOfMemory> {
            let host = undotted(host);
            if host.is_empty() {
                return Ok(());
            }
            let mut copy = Vec::new();
            copy.try_extend_from_slice(host)?;
            if self.0.len() == MAX_ENTRIES {
                self.0.remove(0);
            }
            self.0.try_push(Entry {
                host: copy,
                subdomains,
                expires,
            })
        }

        /// Let the entry at `at`, as [`Entries::check`] found it, go.
        pub(super) fn remove(&mut self, at: usize) {
            self.0.remove(at);
        }

        #[cfg(test)]
        pub(super) fn get(&self, at: usize) -> &Entry {
            &self.0[at]
        }

        pub(super) fn iter(&self) -> std::slice::Iter<'_, Entry> {
            self.0.iter()
        }

        pub(super) fn len(&self) -> usize {
            self.0.len()
        }

        pub(super) fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
    }
}

/// An entry as it is read from or given to the application and files:
/// the host, `expire` as `YYYYMMDD HH:MM:SS` or `unlimited`, and whether
/// its subdomains are included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HstsEntry<'a> {
    pub name: &'a [u8],
    pub expire: &'a [u8],
    pub subdomains: bool,
}

/// What a reader gave (`CURLSTS_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsRead {
    /// An entry, given to `keep`.
    Given,
    /// No more.
    Done,
    /// The transfer fails, `CURLE_ABORTED_BY_CALLBACK` (`CURLSTS_FAIL`).
    Abort,
    /// It gave no name, or wrote past what an entry holds; the transfer
    /// fails, `CURLE_BAD_FUNCTION_ARGUMENT`.
    Invalid,
}

/// Gives the application's entries as each transfer starts
/// (`CURLOPT_HSTSREADFUNCTION`): each call one, given to `keep`, until it
/// says there are no more. An entry's empty `expire` never expires.
pub trait HstsReader: Send + Sync {
    fn read(
        &self,
        keep: &mut dyn FnMut(HstsEntry<'_>) -> Result<(), BadEntry>,
    ) -> Result<HstsRead, BadEntry>;
}

/// What a writer said of an entry (`CURLSTS_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsWrite {
    /// The next, please.
    More,
    /// No more.
    Stop,
    /// No more, and the save fails.
    Fail,
}

/// Is given every entry, its place and the number of them, as the
/// handle goes (`CURLOPT_HSTSWRITEFUNCTION`).
pub trait HstsWriter: Send + Sync {
    fn write(&self, entry: HstsEntry<'_>, index: usize, total: usize) -> HstsWrite;
}

impl crate::handler::Handler<dyn HstsReader> {
    pub fn hsts_reader(reader: impl HstsReader + 'static) -> Result<Self, OutOfMemory> {
        Self::new(reader, |b| b)
    }
}

impl crate::handler::Handler<dyn HstsWriter> {
    pub fn hsts_writer(writer: impl HstsWriter + 'static) -> Result<Self, OutOfMemory> {
        Self::new(writer, |b| b)
    }
}

/// Why the application's reader stopped the transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullError {
    /// It said to (`CURLE_ABORTED_BY_CALLBACK`).
    Aborted,
    /// It gave what no entry is (`CURLE_BAD_FUNCTION_ARGUMENT`).
    Invalid,
    OutOfMemory,
}

/// The cache (C's `struct hsts`).
#[derive(Debug, Default)]
pub struct Hsts {
    entries: Entries,
    /// The files whose every entry it was given.
    files: WholeFiles,
    /// Their lines that did not read as one.
    unread: UnreadLines,
}

/// Why a `Strict-Transport-Security:` header was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StsError {
    /// It says no `max-age`, says one twice or one that is not a number,
    /// or says `includeSubDomains` twice (`CURLE_BAD_FUNCTION_ARGUMENT`).
    Illegal,
    OutOfMemory,
}

impl From<OutOfMemory> for StsError {
    fn from(OutOfMemory: OutOfMemory) -> Self {
        StsError::OutOfMemory
    }
}

/// Why a file could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    OutOfMemory,
    /// It opened but could not be read (`CURLE_READ_ERROR`).
    Read,
    /// A line is longer than C reads one (`CURLE_TOO_LARGE`).
    TooLarge,
}

impl From<OutOfMemory> for LoadError {
    fn from(OutOfMemory: OutOfMemory) -> Self {
        LoadError::OutOfMemory
    }
}

/// That a file was read to its end, every line of it, or that there is
/// none: nothing it holds is left out of what was read into. Made only by
/// [`FileLines::end`] and from the error that says there is no file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AllRead(());

impl AllRead {
    /// Of a file that does not open, if `why` is that there is none.
    pub(crate) fn of_none(why: &std::io::Error) -> Option<AllRead> {
        (why.kind() == std::io::ErrorKind::NotFound).then_some(AllRead(()))
    }
}

/// The lines of a cache's files that say something it could not read, an
/// entry damaged or of a kind it does not know: written back with its own,
/// as the file it writes takes the place of the one they are in. Each once,
/// however often its file is read.
#[derive(Debug, Default)]
pub(crate) struct UnreadLines(Vec<Vec<u8>>);

impl UnreadLines {
    /// Keep `line`, with the newline it is written back with.
    pub(crate) fn keep(&mut self, line: &[u8]) -> Result<(), OutOfMemory> {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if self.0.iter().any(|l| l.strip_suffix(b"\n") == Some(line)) {
            return Ok(());
        }
        let mut kept = Vec::new();
        kept.try_reserve(line.len() + 1)?;
        kept.try_extend_from_slice(line)?;
        kept.try_push(b'\n')?;
        self.0.try_push(kept)
    }

    /// Write them to the end of `out`, a file's text.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> Result<(), OutOfMemory> {
        self.0
            .iter()
            .try_for_each(|line| out.try_extend_from_slice(line))
    }
}

/// The files a cache was read from whole, the last read last: the only
/// ones it may be written back to, as writing replaces the file. One not
/// read yet, or whose reading stopped short, holds entries the cache does
/// not (curl/curl#24400, curl/curl#24520). C writes over any file named.
#[derive(Debug, Default)]
pub(crate) struct WholeFiles {
    names: Vec<Vec<u8>>,
    /// The last read was not read whole, or is not to be written back:
    /// neither it nor one read before it is, unless named.
    forgotten: bool,
}

impl WholeFiles {
    /// The file at `path` is about to be read: until `read`, it is not
    /// whole. The name to say so with.
    pub(crate) fn reading(&mut self, path: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
        let mut name = Vec::new();
        name.try_extend_from_slice(path)?;
        self.names.retain(|n| n != path);
        self.forgotten = true;
        Ok(name)
    }

    /// The file `reading` named is all read, as the reading shows.
    pub(crate) fn read(&mut self, name: Vec<u8>, _: AllRead) -> Result<(), OutOfMemory> {
        self.names.try_push(name)?;
        self.forgotten = false;
        Ok(())
    }

    /// The file last read is not where the cache is written back to.
    pub(crate) fn forget_last(&mut self) {
        self.forgotten = true;
    }

    /// Where the cache may be written: the file `named`, if it was read
    /// whole, or if none is, the last read.
    pub(crate) fn target(&self, named: Option<&[u8]>) -> Option<&[u8]> {
        match named {
            Some(named) => self.names.iter().find(|n| *n == named),
            None if self.forgotten => None,
            None => self.names.last(),
        }
        .map(Vec::as_slice)
    }
}

/// What reading a cache's file gave.
pub(crate) enum FileText {
    Text(Vec<u8>),
    /// There is no such file: nothing of it is left out.
    Absent(AllRead),
    /// It could not be opened, or is a directory: C passes it over.
    Unread,
}

/// The whole of the file at `path`.
pub(crate) fn read_file(path: &[u8]) -> Result<FileText, LoadError> {
    use std::io::Read as _;
    let mut z = Vec::new();
    z.try_extend_from_slice(path)?;
    z.try_push(0)?;
    let Ok(path) = std::ffi::CStr::from_bytes_with_nul(&z) else {
        return Ok(FileText::Unread);
    };
    let file = match curl_os::fs::open_read(path) {
        Ok(file) => file,
        Err(e) => return Ok(AllRead::of_none(&e).map_or(FileText::Unread, FileText::Absent)),
    };
    if file.metadata().is_ok_and(|m| m.is_dir()) {
        return Ok(FileText::Unread);
    }
    // Read as text (`FOPEN_READTEXT`).
    let mut file = curl_os::text::Reader::new(file, curl_os::text::Mode::TEXT);
    let mut text = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(FileText::Text(text)),
            Ok(n) => text.try_extend_from_slice(&chunk[..n])?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(LoadError::Read),
        }
    }
}

/// The lines of a file's `text` as `Curl_get_line` reads them into a
/// buffer limited to `limit` bytes, each with its newline but a last one
/// without, where C adds it. A line that does not fit, with the newline
/// C would add and the zero that ends the buffer's string, stops them:
/// whether all were given, [`FileLines::end`] says.
pub(crate) fn file_lines(text: &[u8], limit: usize) -> FileLines<'_> {
    FileLines { rest: text, limit }
}

/// The lines of a file's text not given yet.
pub(crate) struct FileLines<'a> {
    rest: &'a [u8],
    limit: usize,
}

impl FileLines<'_> {
    /// The lines were taken as far as they go: that the file is all read,
    /// or `TooLarge` if a line that does not fit stopped them.
    pub(crate) fn end(self) -> Result<AllRead, LoadError> {
        match self.rest {
            [] => Ok(AllRead(())),
            _ => Err(LoadError::TooLarge),
        }
    }
}

impl<'a> Iterator for FileLines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let line = self.rest.split_inclusive(|&b| b == b'\n').next()?;
        if line.len() + usize::from(!line.ends_with(b"\n")) >= self.limit {
            return None;
        }
        self.rest = &self.rest[line.len()..];
        Some(line)
    }
}

/// An entry given by the application that could not be taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadEntry {
    /// Its date is longer than a date can be.
    Date,
    OutOfMemory,
}

impl From<OutOfMemory> for BadEntry {
    fn from(OutOfMemory: OutOfMemory) -> Self {
        BadEntry::OutOfMemory
    }
}

/// When an entry whose date is `date` expires; none if it does not read.
fn expiry(date: &[u8]) -> Option<i64> {
    match date {
        b"unlimited" => Some(UNLIMITED),
        date => crate::date::parse(date).ok(),
    }
}

/// `name` without one trailing dot.
fn undotted(name: &[u8]) -> &[u8] {
    name.strip_suffix(b".").unwrap_or(name)
}

/// Give what the application's reader gives to `keep`, until it says no
/// more (`hsts_pull`). No cache is held across the reader, which is the
/// application's: `keep` reaches it for each entry.
pub(crate) fn pull_into(
    reader: &dyn HstsReader,
    keep: &mut dyn FnMut(HstsEntry<'_>) -> Result<(), BadEntry>,
) -> Result<(), PullError> {
    loop {
        let read = reader.read(&mut |entry| {
            keep(HstsEntry {
                expire: if entry.expire.is_empty() {
                    b"unlimited"
                } else {
                    entry.expire
                },
                ..entry
            })
        });
        match read {
            Ok(HstsRead::Given) => {}
            Ok(HstsRead::Done) => return Ok(()),
            Ok(HstsRead::Abort) => return Err(PullError::Aborted),
            Ok(HstsRead::Invalid) | Err(BadEntry::Date) => return Err(PullError::Invalid),
            Err(BadEntry::OutOfMemory) => return Err(PullError::OutOfMemory),
        }
    }
}

impl Hsts {
    /// The entry for `host`, or with `subdomain` the one including it
    /// with the longest name, at `now` (`hsts_check`).
    fn check(&mut self, host: &[u8], subdomain: bool, now: i64) -> Option<usize> {
        self.entries.check(host, subdomain, now)
    }

    /// Whether `host` is to be reached only over HTTPS at `now`, by an
    /// entry of its own or one that includes its subdomains
    /// (`Curl_hsts_applies`).
    pub fn applies(&mut self, host: &[u8], now: i64) -> bool {
        self.check(host, true, now).is_some()
    }

    /// Take what a `Strict-Transport-Security:` header from `host` says
    /// at `now` (`Curl_hsts_parse`): its `max-age`, which 0 makes the
    /// host's entry go, and `includeSubDomains`. An IP address is never
    /// one (RFC 6797).
    pub fn parse(&mut self, host: &[u8], header: &[u8], now: i64) -> Result<(), StsError> {
        if is_ip_address(host) {
            return Ok(());
        }
        let directives = directives(header)?;
        let Some(max_age) = directives.max_age else {
            return Err(StsError::Illegal);
        };
        if max_age == 0 {
            if let Some(at) = self.check(host, false, now) {
                self.entries.remove(at);
            }
            return Ok(());
        }
        let expires = now.checked_add(max_age).unwrap_or(UNLIMITED);
        self.entries
            .upsert(host, directives.subdomains, expires, now, Again::Replace)?;
        Ok(())
    }

    /// Keep an entry read from a file or the application, unless it has
    /// expired by `now` or is already kept, in which case the later expiry
    /// and the wider reach are kept (`hsts_add_host_expire`). A name with
    /// a leading dot includes its subdomains.
    pub fn add(&mut self, entry: HstsEntry<'_>, now: i64) -> Result<(), BadEntry> {
        if entry.expire.len() > MAX_DATE_LEN {
            return Err(BadEntry::Date);
        }
        // One that cannot be read has expired already.
        let expires = expiry(entry.expire).unwrap_or(0);
        if expires <= now {
            return Ok(());
        }
        let (host, subdomains) = match entry.name.strip_prefix(b".") {
            Some(host) => (host, true),
            None => (entry.name, entry.subdomains),
        };
        let host = undotted(host);
        if host.is_empty() {
            return Ok(());
        }
        self.entries
            .upsert(host, subdomains, expires, now, Again::Widen)?;
        Ok(())
    }

    /// Read the entries of the file at `path`, which once read whole is
    /// the one written back; a line that cannot be read, or whose date
    /// cannot, is no entry and is written back as it is, and a file that
    /// cannot be opened, or is a directory, adds nothing (`hsts_load`). A
    /// file that cannot be read, or has a line longer than C's buffer,
    /// fails.
    pub fn load(&mut self, path: &[u8], now: i64) -> Result<(), LoadError> {
        let name = self.files.reading(path)?;
        let text = match read_file(path)? {
            FileText::Text(text) => text,
            FileText::Absent(all) => return Ok(self.files.read(name, all)?),
            FileText::Unread => return Ok(()),
        };
        let mut lines = file_lines(&text, MAX_LINE);
        for line in &mut lines {
            let line = line.trim_ascii_start();
            if line.first() == Some(&b'#') || line.len() <= 1 {
                continue;
            }
            match file_line(line).filter(|entry| expiry(entry.expire).is_some()) {
                None => self.unread.keep(line)?,
                Some(entry) => match self.add(entry, now) {
                    Ok(()) | Err(BadEntry::Date) => {}
                    Err(BadEntry::OutOfMemory) => return Err(LoadError::OutOfMemory),
                },
            }
        }
        Ok(self.files.read(name, lines.end()?)?)
    }

    /// Keep what the application's reader gives, until it says no more
    /// (`hsts_pull`).
    pub fn pull(&mut self, reader: &dyn HstsReader, now: i64) -> Result<(), PullError> {
        pull_into(reader, &mut |entry| self.add(entry, now))
    }

    /// Give every entry to the application's writer, until it says no
    /// more (`Curl_hsts_save`'s `hsts_push`); false if it said the save
    /// fails, or an entry's date could not be told.
    pub fn push(&self, writer: &dyn HstsWriter) -> bool {
        let mut ok = true;
        self.each(|entry, index, total| match entry {
            None => {
                ok = false;
                false
            }
            Some(entry) => match writer.write(entry, index, total) {
                HstsWrite::More => true,
                HstsWrite::Stop => false,
                HstsWrite::Fail => {
                    ok = false;
                    false
                }
            },
        });
        ok
    }

    /// Where the cache may be written, the file `named` or else the last
    /// read: none if that was not read whole.
    pub fn file(&self, named: Option<&[u8]>) -> Option<&[u8]> {
        self.files.target(named)
    }

    /// The file last read is not where the cache is written back to.
    pub(crate) fn forget_file(&mut self) {
        self.files.forget_last();
    }

    /// The text of the file the cache is written as, every entry a line
    /// (`Curl_hsts_save`), then the lines that did not read; an entry whose
    /// date `gmtime` cannot hold is left out.
    pub fn text(&self) -> Result<Vec<u8>, OutOfMemory> {
        let mut out = Vec::new();
        out.try_extend_from_slice(
            b"# Your HSTS cache. https://curl.se/docs/hsts.html\n\
              # This file was generated by libcurl! Edit at your own risk.\n",
        )?;
        for e in self.entries.iter() {
            let Some(date) = Expire::of(e.expires) else {
                continue;
            };
            let dot: &[u8] = if e.subdomains { b"." } else { b"" };
            for part in [dot, e.host(), b" \"", date.bytes(), b"\"\n"] {
                out.try_extend_from_slice(part)?;
            }
        }
        self.unread.write(&mut out)?;
        Ok(out)
    }

    /// Each entry, in order, for the application; `None` for one whose
    /// date cannot be told, where C's write stops with an error.
    pub fn each(&self, mut f: impl FnMut(Option<HstsEntry<'_>>, usize, usize) -> bool) {
        let total = self.entries.len();
        for (index, e) in self.entries.iter().enumerate() {
            let date = Expire::of(e.expires);
            let entry = date.as_ref().map(|d| HstsEntry {
                name: e.host(),
                expire: d.bytes(),
                subdomains: e.subdomains,
            });
            if !f(entry, index, total) {
                break;
            }
        }
    }

    /// A copy of the entries alive at `now`, for a copy of the handle
    /// (`Curl_hsts_copy`); the file read is not the copy's.
    pub fn alive_copy(&self, now: i64) -> Result<Hsts, OutOfMemory> {
        let mut copy = Hsts::default();
        for e in self.entries.iter().filter(|e| e.expires > now) {
            copy.entries
                .upsert(e.host(), e.subdomains, e.expires, now, Again::Widen)?;
        }
        Ok(copy)
    }

    /// Keep `other`'s entries after these (`Curl_hsts_copy` into a cache
    /// that read its own first): a host already kept is one entry, with
    /// the later expiry of the two and subdomains included if either
    /// includes them; these are looked up at `now`, as C's `hsts_check`.
    pub fn merge(&mut self, other: Hsts, now: i64) -> Result<(), OutOfMemory> {
        for e in other.entries.iter() {
            self.entries
                .upsert(e.host(), e.subdomains, e.expires, now, Again::Widen)?;
        }
        Ok(())
    }

    /// How many entries it keeps.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// An expiry as files and the application read it: `YYYYMMDD HH:MM:SS`,
/// or `unlimited`.
struct Expire {
    text: [u8; MAX_DATE_LEN],
    len: usize,
}

impl Expire {
    /// `None` for a time `gmtime` cannot hold.
    fn of(expires: i64) -> Option<Expire> {
        let mut out = Expire {
            text: [0; MAX_DATE_LEN],
            len: 0,
        };
        if expires == UNLIMITED {
            out.text[..9].copy_from_slice(b"unlimited");
            out.len = 9;
            return Some(out);
        }
        let d = HttpDate::of(expires).ok()?;
        let mut w = Writer(&mut out);
        d.write_hsts(&mut w).ok()?;
        Some(out)
    }

    fn bytes(&self) -> &[u8] {
        &self.text[..self.len]
    }
}

struct Writer<'a>(&'a mut Expire);

impl fmt::Write for Writer<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let e = &mut *self.0;
        let end = e.len + s.len();
        e.text
            .get_mut(e.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        e.len = end;
        Ok(())
    }
}

/// A file's line, `host "date"`, read as C reads it (`hsts_add`): a word,
/// one space, a quoted date, then the line's end.
fn file_line(line: &[u8]) -> Option<HstsEntry<'_>> {
    let host_len = line
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(line.len());
    if host_len == 0 || host_len > MAX_HOST_LEN {
        return None;
    }
    let (host, rest) = line.split_at(host_len);
    let rest = rest.strip_prefix(b" ")?;
    let (date, rest) = quoted_word(rest, MAX_DATE_LEN)?;
    let rest = rest.strip_prefix(b"\r").unwrap_or(rest);
    if !(rest.is_empty() || rest == b"\n") {
        return None;
    }
    Some(HstsEntry {
        name: host,
        expire: date,
        subdomains: false,
    })
}

/// What is between the double quotes at the start of `s`, a backslash
/// keeping the byte after it, no more than `max` bytes, returned as
/// written; and what follows the closing quote (`curlx_str_quotedword`).
pub(crate) fn quoted_word(s: &[u8], max: usize) -> Option<(&[u8], &[u8])> {
    let s = s.strip_prefix(b"\"")?;
    let mut at = 0;
    while at < s.len() && s[at] != b'"' {
        if s[at] == b'\\' && at + 1 < s.len() {
            at += 1;
            if at > max {
                return None;
            }
        }
        at += 1;
        if at > max {
            return None;
        }
    }
    (at < s.len()).then(|| (&s[..at], &s[at + 1..]))
}

/// What a header's directives say.
#[derive(Default)]
struct Directives {
    max_age: Option<i64>,
    subdomains: bool,
}

/// The directives of a `Strict-Transport-Security:` header, read as C
/// reads them (`Curl_hsts_parse`).
fn directives(header: &[u8]) -> Result<Directives, StsError> {
    let blank = |b: &u8| *b == b' ' || *b == b'\t';
    let mut d = Directives::default();
    let mut p = header;
    loop {
        // Blanks and empty directives.
        loop {
            p = &p[p.iter().take_while(|b| blank(b)).count()..];
            match p.strip_prefix(b";") {
                Some(rest) => p = rest,
                None => break,
            }
        }
        let word_len = p.iter().take_while(|b| !b";=\r\n \t".contains(b)).count();
        if word_len == 0 {
            break;
        }
        let (word, rest) = p.split_at(word_len);
        p = &rest[rest.iter().take_while(|b| blank(b)).count()..];
        let mut value = None;
        if let Some(rest) = p.strip_prefix(b"=") {
            p = &rest[rest.iter().take_while(|b| blank(b)).count()..];
            if p.first() == Some(&b'"') {
                let Some((v, rest)) = quoted_word(p, MAX_LINE) else {
                    break;
                };
                value = Some(v);
                p = rest;
            } else {
                let len = p.iter().take_while(|b| !b", ;\r\n".contains(b)).count();
                if len == 0 {
                    break;
                }
                value = Some(&p[..len]);
                p = &p[len..];
            }
        }
        if let Some(v) = value.filter(|_| word.eq_ignore_ascii_case(b"max-age")) {
            if d.max_age.is_some() {
                return Err(StsError::Illegal);
            }
            d.max_age = Some(max_age(v)?);
        } else if word.eq_ignore_ascii_case(b"includesubdomains") {
            if d.subdomains {
                return Err(StsError::Illegal);
            }
            d.subdomains = true;
        }
        if p.is_empty() {
            break;
        }
    }
    Ok(d)
}

/// A `max-age` value: the number it starts with, past two years two years
/// (`curlx_str_number`, `CAP_HSTS_MAX_AGE`).
fn max_age(v: &[u8]) -> Result<i64, StsError> {
    let digits = v.iter().take_while(|b| b.is_ascii_digit());
    let mut n: i64 = 0;
    let mut any = false;
    for &d in digits {
        any = true;
        n = n * 10 + i64::from(d - b'0');
        if n > CAP_MAX_AGE {
            return Ok(CAP_MAX_AGE);
        }
    }
    if any { Ok(n) } else { Err(StsError::Illegal) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_728_465_947;

    fn names(h: &Hsts) -> Vec<(String, bool, i64)> {
        h.entries
            .iter()
            .map(|e| {
                (
                    String::from_utf8_lossy(e.host()).into_owned(),
                    e.subdomains,
                    e.expires,
                )
            })
            .collect()
    }

    /// A live host longer than a file's or a callback's name may be is
    /// still looked up: under an entry that includes subdomains it goes
    /// over HTTPS, and its own header updates its one entry rather than
    /// adding another (`hsts_check`, upstream 9f8e42c7bb).
    #[test]
    fn a_long_host_is_looked_up() {
        let mut long = vec![b'a'; MAX_HOST_LEN + 10];
        long.extend_from_slice(b".example.com");
        let mut h = Hsts::default();
        h.parse(b"example.com", b"max-age=1000; includeSubDomains", NOW)
            .unwrap();
        assert!(h.applies(&long, NOW));
        h.parse(&long, b"max-age=1000", NOW).unwrap();
        h.parse(&long, b"max-age=2000", NOW).unwrap();
        assert_eq!(h.entries.len(), 2);
        h.parse(&long, b"max-age=0", NOW).unwrap();
        assert_eq!(names(&h).len(), 1);
    }

    /// What the application's reader gives is kept (`hsts_pull`).
    #[test]
    fn a_reader_s_entries_are_kept() {
        struct One(std::sync::atomic::AtomicBool);
        impl HstsReader for One {
            fn read(
                &self,
                keep: &mut dyn FnMut(HstsEntry<'_>) -> Result<(), BadEntry>,
            ) -> Result<HstsRead, BadEntry> {
                if self.0.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    return Ok(HstsRead::Done);
                }
                keep(HstsEntry {
                    name: b"example.com",
                    expire: b"20991231 00:00:00",
                    subdomains: true,
                })?;
                Ok(HstsRead::Given)
            }
        }
        let mut h = Hsts::default();
        h.pull(&One(Default::default()), NOW).unwrap();
        let kept = names(&h);
        assert_eq!(kept.len(), 1);
        assert_eq!((&kept[0].0[..], kept[0].1), ("example.com", true));
    }

    /// Headers taken or refused, and what is kept after them, as C's
    /// `Curl_hsts_parse` and `hsts_check` have them.
    #[test]
    fn headers_are_taken_as_c_takes_them() {
        let mut h = Hsts::default();
        let mut parse = |host: &str, header: &str| h.parse(host.as_bytes(), header.as_bytes(), NOW);
        assert_eq!(parse("example.com", "max-age=31536000"), Ok(()));
        assert_eq!(parse("example.com", "max-age=\"21536000\""), Ok(()));
        assert_eq!(
            parse("example.com", "max-age=\"21536000"),
            Err(StsError::Illegal)
        );
        assert_eq!(
            parse("example.org", "max-age=\"21536000\"; includeSubDomains"),
            Ok(())
        );
        assert_eq!(parse("example.net", "max-age=0; includeSubDomains"), Ok(()));
        assert_eq!(parse("example.net", "max-age=-1"), Err(StsError::Illegal));
        assert_eq!(parse("example.net", ""), Err(StsError::Illegal));
        assert_eq!(
            parse("example.net", "includeSubDomains; includeSubDomains"),
            Err(StsError::Illegal)
        );
        assert_eq!(
            parse("example.net", "max-age=1; max-age=2"),
            Err(StsError::Illegal)
        );
        assert_eq!(parse("this.example", "max-age  = 1000"), Ok(()));
        assert_eq!(parse("big.example", "max-age=99999999999999999999"), Ok(()));
        assert_eq!(
            parse("127.0.0.1", "max-age=1000"),
            Ok(()),
            "an address is none"
        );
        assert_eq!(parse("anything", "; ; ;max-age=10;"), Ok(()));
        let kept = names(&h);
        assert_eq!(
            kept,
            [
                ("example.com".into(), false, NOW + 21_536_000),
                ("example.org".into(), true, NOW + 21_536_000),
                ("this.example".into(), false, NOW + 1000),
                ("big.example".into(), false, NOW + CAP_MAX_AGE),
                ("anything".into(), false, NOW + 10),
            ]
        );
        assert!(h.applies(b"example.com", NOW));
        assert!(h.applies(b"EXAMPLE.COM.", NOW), "any case, a trailing dot");
        assert!(!h.applies(b"www.example.com", NOW), "no subdomains");
        assert!(h.applies(b"www.example.org", NOW), "subdomains");
        assert!(!h.applies(b"xexample.org", NOW), "a label's end only");
        assert!(!h.applies(b"anything", NOW + 10), "expired");
        assert_eq!(h.len(), 4, "the expired one went");
        // max-age=0 drops the host's own entry, not one including it.
        h.parse(b"www.example.org", b"max-age=0", NOW).unwrap();
        assert!(h.applies(b"www.example.org", NOW));
        h.parse(b"example.org", b"max-age=0", NOW).unwrap();
        assert!(!h.applies(b"www.example.org", NOW));
    }

    /// unit1664's `curlx_str_quotedword` section, printed as the C
    /// program prints it and compared with what test 1664 says it
    /// prints: the word, and how far the line moved. `quoted_word` tells
    /// a failure from success and no more, so a failure's code is taken
    /// as C's where C fails too.
    #[test]
    fn unit1664_quoted_word() {
        use crate::altsvc::tests::{
            unit1664_arguments, unit1664_expected, unit1664_inputs, unit1664_word_line,
        };
        let inputs = unit1664_inputs("UNITTEST_BEGIN", "qwords[] =");
        let args = unit1664_arguments("\"curlx_str_quotedword\\n\"", "curlx_str_quotedword");
        let max = usize::try_from(args[2].int()).unwrap();
        let rows: Vec<_> = inputs
            .iter()
            .enumerate()
            .map(|(i, line)| {
                let got = quoted_word(line, max).map(|(w, rest)| (w, line.len() - rest.len()));
                unit1664_word_line(i, line, got)
            })
            .collect();
        let want = unit1664_expected("curlx_str_quotedword");
        let got = crate::c_source::print(want.as_bytes(), &rows);
        assert_eq!(String::from_utf8_lossy(&got), want);
    }

    /// A header's quoted `max-age` runs to its closing quote, past a quote
    /// a backslash keeps: what follows in it is no directive of its own.
    #[test]
    fn a_quoted_value_keeps_an_escaped_quote() {
        let mut h = Hsts::default();
        h.parse(b"this.example", br#"max-age="5\";includeSubDomains;""#, NOW)
            .unwrap();
        assert_eq!(names(&h), [("this.example".into(), false, NOW + 5)]);
        // Two max-age directives are refused; one hidden in a quote is not.
        h.parse(b"that.example", br#"max-age="5\";max-age=6""#, NOW)
            .unwrap();
        assert!(h.applies(b"that.example", NOW));
    }

    /// A line as long as C's buffer holds, its newline and the zero after
    /// it counted, is read; a longer one fails the load there, the entries
    /// before it kept, as does a last line without a newline that one
    /// added would make too long (unit3200's `Curl_get_line`, with the C
    /// build's limits for `--hsts`).
    #[test]
    fn unit3200_hsts_line_fits_c_s_buffer() {
        let path = std::env::temp_dir().join(format!("curl-core-hsts3200-{}", std::process::id()));
        for (len, last, ok) in [
            (MAX_LINE - 1, false, true),
            (MAX_LINE, false, false),
            (MAX_LINE - 2, true, true),
            (MAX_LINE - 1, true, false),
        ] {
            // A comment of `len` bytes, its newline counted unless last.
            let mut text = b"one.example \"20991231 10:00:00\"\n#".to_vec();
            text.resize(text.len() + len - 1 - usize::from(!last), b'x');
            if !last {
                text.extend_from_slice(b"\nthree.example \"20991231 10:00:00\"\n");
            }
            std::fs::write(&path, &text).unwrap();
            let mut h = Hsts::default();
            let loaded = h.load(path.as_os_str().as_encoded_bytes(), NOW);
            assert_eq!(loaded.is_ok(), ok, "{len} bytes, last {last}");
            if !ok {
                assert_eq!(loaded, Err(LoadError::TooLarge));
            }
            let hosts: Vec<_> = names(&h).into_iter().map(|(n, _, _)| n).collect();
            let kept: &[&str] = match (ok, last) {
                (true, false) => &["one.example", "three.example"],
                _ => &["one.example"],
            };
            assert_eq!(hosts, kept, "{len} bytes, last {last}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    /// A file's lines that do not read, an entry's whose date is damaged or
    /// one that is no entry, are written back as they were, each once
    /// however often the file is read; an entry that expired goes.
    #[test]
    fn a_line_that_does_not_read_is_written_back() {
        let path = std::env::temp_dir().join(format!("curl-core-unread-{}", std::process::id()));
        let at = path.as_os_str().as_encoded_bytes();
        let unread = "bad.example \"2099123x 10:00:00\"\n\
                      cut.example \"20991231 10:0\n\
                      new.example \"20991231 10:00:00\" 7\n";
        let text = format!(
            "# a comment\n\nold.example \"20010101 10:00:00\"\n{unread}one.example \"20991231 10:00:00\"\nlast"
        );
        std::fs::write(&path, text).unwrap();
        let mut h = Hsts::default();
        h.load(at, NOW).unwrap();
        h.load(at, NOW).unwrap();
        assert_eq!(names(&h).len(), 1);
        assert!(!h.applies(b"bad.example", NOW));
        assert_eq!(h.file(None), Some(at));
        let saved = String::from_utf8(h.text().unwrap()).unwrap();
        let lines: String = saved.split_inclusive('\n').skip(2).collect();
        assert_eq!(
            lines,
            format!("one.example \"20991231 10:00:00\"\n{unread}last\n")
        );
        std::fs::remove_file(&path).unwrap();
    }

    /// A cache whose last file was not read whole has no file to be
    /// written back to unnamed: not the one read whole before it, whose
    /// entries it would lose and which would be given the other's.
    #[test]
    fn a_last_file_read_in_part_leaves_no_file_to_write() {
        let named = |n: &str| {
            std::env::temp_dir().join(format!("curl-core-hsts-{n}-{}", std::process::id()))
        };
        let (whole, bad) = (named("whole"), named("bad"));
        std::fs::write(&whole, b"one.example \"20991231 10:00:00\"\n").unwrap();
        std::fs::write(&bad, vec![b'x'; MAX_LINE + 1]).unwrap();
        let (at, bad_at) = (
            whole.as_os_str().as_encoded_bytes(),
            bad.as_os_str().as_encoded_bytes(),
        );
        let mut h = Hsts::default();
        h.load(at, NOW).unwrap();
        assert_eq!(h.file(None), Some(at));
        assert_eq!(h.load(bad_at, NOW), Err(LoadError::TooLarge));
        assert_eq!(h.file(None), None);
        assert_eq!(h.file(Some(bad_at)), None);
        assert_eq!(h.file(Some(at)), Some(at), "named, it is written");
        h.load(at, NOW).unwrap();
        assert_eq!(h.file(None), Some(at), "read whole again");
        std::fs::remove_file(&whole).unwrap();
        std::fs::remove_file(&bad).unwrap();
    }

    /// unit3200: `Curl_get_line` over each of the program's files, read
    /// into a buffer of 4096 bytes as the loaders of `--hsts` and
    /// `--alt-svc` read theirs ([`file_lines`]; the loaders add the
    /// newline to a last line without one). The lines each case reads
    /// are what its branch of the program's `switch` checks: `None` where
    /// the read fails, the buffer left empty.
    #[test]
    fn unit3200_get_line() {
        let files = crate::c_source::table("tests/unit/unit3200.c", "filecontents[] =", |c| {
            panic!("{c}")
        });
        let read: &[&[Option<&[u8]>]] = &[
            &[Some(b"LINE1\n"), Some(b"LINE2 NEWLINE\n")],
            &[Some(b"LINE1\n"), Some(b"LINE2 NONEWLINE\n")],
            &[Some(b"LINE1\n"), None],
            &[Some(b"LINE1\n"), None],
            &[Some(b"LINE1\n"), None],
            &[Some(b"LINE1\x1aTEST\n")],
        ];
        assert_eq!(files.len(), read.len());
        for (i, (file, want)) in files.iter().zip(read).enumerate() {
            let mut lines = file_lines(file.str(), 4096);
            let mut got: Vec<Option<Vec<u8>>> = Vec::new();
            for line in &mut lines {
                let mut line = line.to_vec();
                if !line.ends_with(b"\n") {
                    line.push(b'\n');
                }
                got.push(Some(line));
            }
            if lines.end().is_err() {
                got.push(None);
            }
            let want: Vec<Option<Vec<u8>>> = want.iter().map(|l| l.map(<[u8]>::to_vec)).collect();
            assert_eq!(got, want, "case {i}");
        }
    }

    /// unit1674: a file of five hosts more than C keeps, all expiring at
    /// one time after the case's `CURL_TIME`, keeps the most C keeps, the
    /// first five read gone; the C program prints `OK` for that count, as
    /// the case's stdout says, and saves the cache again.
    #[test]
    fn unit1674_most_entries_kept() {
        use crate::proto::http1::fixture::section;
        let max = crate::c_source::constant("lib/hsts.h", "MAX_HSTS_ENTRIES");
        let max = usize::try_from(max).unwrap();
        assert_eq!(max, MAX_ENTRIES);
        let env = section(1674, "client", "setenv").unwrap().text;
        let now: i64 = std::str::from_utf8(&env)
            .unwrap()
            .trim()
            .strip_prefix("CURL_TIME=")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(section(1674, "verify", "stdout").unwrap().text, b"OK\n");
        // The file `render_unit1674` writes.
        let mut text = Vec::new();
        for i in 0..max + 5 {
            text.extend_from_slice(
                format!("host{i}.readfrom.example \"20211001 04:47:41\"\n").as_bytes(),
            );
        }
        let path = std::env::temp_dir().join(format!("curl-core-hsts1674-{}", std::process::id()));
        std::fs::write(&path, &text).unwrap();
        let mut h = Hsts::default();
        h.load(path.as_os_str().as_encoded_bytes(), now).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(h.len(), max);
        let kept = names(&h);
        assert_eq!(kept[0].0, "host5.readfrom.example");
        assert_eq!(kept[max - 1].0, format!("host{}.readfrom.example", max + 4));
        let saved = h.text().unwrap();
        assert_eq!(saved.iter().filter(|&&b| b == b'\n').count(), max + 2);
    }

    /// unit1660: a cache read from test 1660's file, then headers taken or
    /// refused and hosts looked up in turn, printed as the C program
    /// prints them, and the cache written back.
    #[test]
    fn unit1660_hsts_parses_checks_and_saves_as_c() {
        let now: i64 = 1_548_369_261;
        let dir = std::env::temp_dir();
        let path = dir.join(format!("curl-core-hsts1660-{}", std::process::id()));
        std::fs::write(
            &path,
            "# Your HSTS cache. https://curl.se/docs/hsts.html\n\
             # This file was generated by libcurl! Edit at your own risk.\n\
             .readfrom.example \"20211001 04:47:41\"\n\
             .old.example \"20161001 04:47:41\"\n\
             .new.example \"unlimited\"\n",
        )
        .unwrap();
        let mut h = Hsts::default();
        h.load(path.as_os_str().as_encoded_bytes(), now).unwrap();
        std::fs::remove_file(&path).unwrap();
        let rows: &[(&str, Option<&str>, Option<&str>, bool)] = &[
            ("-", Some("readfrom.example"), None, true),
            ("-", Some("old.example"), None, true),
            ("readfrom.example", None, Some("max-age=\"0\""), true),
            ("example.com", None, Some("max-age=\"31536000\"\r\n"), true),
            ("example.com", None, Some("max-age=\"21536000\"\r\n"), true),
            (
                "example.com",
                None,
                Some("max-age=\"21536000\"; \r\n"),
                true,
            ),
            (
                "example.com",
                None,
                Some("max-age=\"21536000\"; includeSubDomains\r\n"),
                true,
            ),
            ("example.org", None, Some("max-age=\"31536000\"\r\n"), true),
            ("this.example", None, Some("max=\"31536\";"), false),
            ("this.example", None, Some("max-age=\"31536"), false),
            ("this.example", None, Some("max-age=31536\""), true),
            ("this.example", None, Some("max-age=0"), true),
            ("another.example", None, Some("includeSubDomains; "), false),
            (
                "example.com",
                None,
                Some("max-age=\"21536000\"; includeSubDomains; max-age=\"3\";"),
                false,
            ),
            (
                "2.example.com",
                None,
                Some("max-age=\"21536000\"; includeSubDomains; includeSubDomains;"),
                false,
            ),
            (
                "3.example.com",
                None,
                Some("max-age=\"21536000\"; include; includeSubDomains;"),
                true,
            ),
            (
                "3.example.com",
                None,
                Some("max-age=\"0\"; includeSubDomains;"),
                true,
            ),
            ("-", Some("foo.example.com"), None, true),
            ("-", Some("foo.xample.com"), None, true),
            (
                "example.net",
                Some("forexample.net"),
                Some("max-age=\"31536000\"\r\n"),
                true,
            ),
            (
                "example.net",
                Some("forexample.net"),
                Some("max-age=\"31536000\"; includeSubDomains\r\n"),
                true,
            ),
            (
                "example.net",
                None,
                Some("max-age=\"0\"; includeSubDomains\r\n"),
                true,
            ),
            ("expire.example", None, Some("max-age=\"7\"\r\n"), true),
        ];
        let mut out = Vec::new();
        let show = |h: &mut Hsts, chost: &str, now: i64, out: &mut Vec<String>| match h.check(
            chost.as_bytes(),
            true,
            now,
        ) {
            None => out.push(format!("'{chost}' is not HSTS")),
            Some(at) => {
                let e = h.entries.get(at);
                let sub = if e.subdomains {
                    " includeSubDomains"
                } else {
                    ""
                };
                let host = String::from_utf8_lossy(e.host());
                out.push(format!("{chost} [{host}]: {}{sub}", e.expires));
            }
        };
        for (i, &(host, chost, hdr, ok)) in rows.iter().enumerate() {
            if let Some(hdr) = hdr {
                let r = h.parse(host.as_bytes(), hdr.as_bytes(), now);
                assert_eq!(r.is_ok(), ok, "row {i}");
                if r.is_err() {
                    out.push(format!("Input {i}: error 43"));
                    continue;
                }
            }
            show(&mut h, chost.unwrap_or(host), now, &mut out);
        }
        h.parse(
            b"prefix.example",
            b"max-age=60; includeSubDomainsExtra",
            now,
        )
        .unwrap();
        assert!(h.check(b"child.prefix.example", true, now).is_none());
        h.parse(b"prefix.example", b"max-age=0", now).unwrap();
        h.parse(b"unknown.example", b"max-age-extra=1; max-age=60", now)
            .unwrap();
        assert!(h.check(b"unknown.example", false, now).is_some());
        h.parse(b"unknown.example", b"max-age=0", now).unwrap();
        out.push(format!("Number of entries: {}", h.len()));
        for delta in 0..10 {
            show(&mut h, "expire.example", now + delta, &mut out);
        }
        let want = "readfrom.example [readfrom.example]: 1633063661 includeSubDomains
'old.example' is not HSTS
'readfrom.example' is not HSTS
example.com [example.com]: 1579905261
example.com [example.com]: 1569905261
example.com [example.com]: 1569905261
example.com [example.com]: 1569905261 includeSubDomains
example.org [example.org]: 1579905261
Input 8: error 43
Input 9: error 43
this.example [this.example]: 1548400797
'this.example' is not HSTS
Input 12: error 43
Input 13: error 43
Input 14: error 43
3.example.com [3.example.com]: 1569905261 includeSubDomains
3.example.com [example.com]: 1569905261 includeSubDomains
foo.example.com [example.com]: 1569905261 includeSubDomains
'foo.xample.com' is not HSTS
'forexample.net' is not HSTS
'forexample.net' is not HSTS
'example.net' is not HSTS
expire.example [expire.example]: 1548369268
Number of entries: 4
expire.example [expire.example]: 1548369268
expire.example [expire.example]: 1548369268
expire.example [expire.example]: 1548369268
expire.example [expire.example]: 1548369268
expire.example [expire.example]: 1548369268
expire.example [expire.example]: 1548369268
expire.example [expire.example]: 1548369268
'expire.example' is not HSTS
'expire.example' is not HSTS
'expire.example' is not HSTS";
        assert_eq!(out.join("\n"), want);
        assert_eq!(
            String::from_utf8(h.text().unwrap()).unwrap(),
            "# Your HSTS cache. https://curl.se/docs/hsts.html\n\
             # This file was generated by libcurl! Edit at your own risk.\n\
             .new.example \"unlimited\"\n\
             .example.com \"20191001 04:47:41\"\n\
             example.org \"20200124 22:34:21\"\n"
        );
    }

    /// A file's lines are read as C reads them, an entry kept unless
    /// expired or kept already, in which case the later expiry and the
    /// wider reach win; it is written back as C writes it.
    #[test]
    fn a_file_is_read_and_written_as_c_does() {
        let mut h = Hsts::default();
        let add = |h: &mut Hsts, name: &str, expire: &str| {
            let line = format!("{name} \"{expire}\"\n");
            if let Some(e) = file_line(line.as_bytes()) {
                h.add(e, NOW).unwrap();
            }
        };
        add(&mut h, "this.example", "99991001 04:47:41");
        add(&mut h, "expired.example", "20011001 04:47:41");
        add(&mut h, ".sub.example", "unlimited");
        add(&mut h, "this.example", "20991001 04:47:41");
        add(&mut h, ".this.example", "20991001 04:47:41");
        add(&mut h, "dotted.example.", "99991001 04:47:41");
        assert!(file_line(b"no-date").is_none());
        assert!(
            file_line(b"two  \"20991001 04:47:41\"\n").is_none(),
            "one space"
        );
        assert!(file_line(b"long \"200001010 04:47:41\"\n").is_none());
        assert_eq!(
            h.add(
                HstsEntry {
                    name: b"x",
                    expire: b"200001010 04:47:41",
                    subdomains: false
                },
                NOW
            ),
            Err(BadEntry::Date)
        );
        let text = String::from_utf8(h.text().unwrap()).unwrap();
        assert_eq!(
            text,
            "# Your HSTS cache. https://curl.se/docs/hsts.html\n\
             # This file was generated by libcurl! Edit at your own risk.\n\
             .this.example \"99991001 04:47:41\"\n\
             .sub.example \"unlimited\"\n\
             dotted.example \"99991001 04:47:41\"\n"
        );
        let copy = h.alive_copy(NOW).unwrap();
        assert_eq!(names(&copy), names(&h));
        assert!(
            h.alive_copy(i64::MAX - 1).unwrap().len() == 1,
            "the unlimited one"
        );
    }

    /// Every way a host comes in keeps one entry for it, case and a
    /// trailing dot aside: a header replaces what the entry says, a file's
    /// or the application's entry and a merged cache widen it, and a copy
    /// keeps it as it is (`hsts_check` before each `hsts_create`).
    #[test]
    fn a_host_kept_again_by_any_path_is_one_entry() {
        let one = |subdomains, expires| vec![("one.example".to_string(), subdomains, expires)];
        let mut h = Hsts::default();
        h.parse(b"one.example", b"max-age=100", NOW).unwrap();
        h.parse(b"ONE.example.", b"max-age=50; includeSubDomains", NOW)
            .unwrap();
        assert_eq!(names(&h), one(true, NOW + 50));
        h.parse(b"one.example", b"max-age=40", NOW).unwrap();
        assert_eq!(names(&h), one(false, NOW + 40), "a header replaces");
        let entry = |name, expire| HstsEntry {
            name,
            expire,
            subdomains: false,
        };
        h.add(entry(b"one.example.", b"unlimited"), NOW).unwrap();
        h.add(entry(b".One.example", b"20300101 00:00:00"), NOW)
            .unwrap();
        assert_eq!(names(&h), one(true, UNLIMITED), "an entry widens");
        let mut other = Hsts::default();
        other.parse(b"one.EXAMPLE", b"max-age=10", NOW).unwrap();
        h.merge(other, NOW).unwrap();
        assert_eq!(names(&h), one(true, UNLIMITED), "a merge widens");
        let copy = h.alive_copy(NOW).unwrap();
        assert_eq!(names(&copy), one(true, UNLIMITED));
    }

    /// A host the copy's cache already keeps is merged, not kept twice:
    /// the later expiry, subdomains if either includes them; the others
    /// are added (`Curl_hsts_copy`, upstream #24177).
    #[test]
    fn a_merged_host_already_kept_is_one_entry() {
        let mut mine = Hsts::default();
        let keep = |h: &mut Hsts, host: &[u8], subdomains, expires| {
            h.entries
                .upsert(host, subdomains, expires, NOW, Again::Replace)
                .unwrap()
        };
        keep(&mut mine, b"a.example", false, NOW + 10);
        keep(&mut mine, b"c.example", true, NOW + 50);
        let mut other = Hsts::default();
        keep(&mut other, b"A.example.", true, NOW + 100);
        keep(&mut other, b"b.example", false, NOW + 20);
        keep(&mut other, b"c.example", false, NOW + 5);
        mine.merge(other, NOW).unwrap();
        let kept: Vec<_> = mine
            .entries
            .iter()
            .map(|e| (e.host().to_vec(), e.subdomains, e.expires))
            .collect();
        assert_eq!(
            kept,
            [
                (b"a.example".to_vec(), true, NOW + 100),
                (b"c.example".to_vec(), true, NOW + 50),
                (b"b.example".to_vec(), false, NOW + 20),
            ]
        );
    }

    /// Of the entries including a host's subdomains, the one with the
    /// longest name is found, whichever was kept first (`hsts_check`'s
    /// "the tail match with the longest tail").
    #[test]
    fn the_longest_entry_including_a_host_is_found() {
        let mut h = Hsts::default();
        h.parse(b"example.com", b"max-age=10; includeSubDomains", NOW)
            .unwrap();
        h.parse(b"b.example.com", b"max-age=10; includeSubDomains", NOW)
            .unwrap();
        h.parse(b"c.b.example.com", b"max-age=10", NOW).unwrap();
        let found = |h: &mut Hsts, host: &[u8]| {
            let at = h.check(host, true, NOW).unwrap();
            String::from_utf8_lossy(h.entries.get(at).host()).into_owned()
        };
        assert_eq!(found(&mut h, b"a.b.example.com"), "b.example.com");
        assert_eq!(found(&mut h, b"a.c.b.example.com"), "b.example.com");
        assert_eq!(found(&mut h, b"a.example.com"), "example.com");
    }

    /// A copy keeps the entries alive at its time: one expiring that very
    /// second is left out, as `Curl_hsts_copy` keeps only those with
    /// `expires > now`. The cache says whether it keeps any.
    #[test]
    fn a_copy_leaves_out_an_entry_expiring_as_it_is_made() {
        let mut h = Hsts::default();
        assert!(h.is_empty());
        // The later one first: an entry the copy keeps is not dropped
        // again by a lookup of the next one it is given.
        h.parse(b"later.example", b"max-age=20", NOW).unwrap();
        h.parse(b"now.example", b"max-age=10", NOW).unwrap();
        assert!(!h.is_empty());
        let copy = h.alive_copy(NOW + 10).unwrap();
        assert_eq!(
            names(&copy),
            [("later.example".to_string(), false, NOW + 20)]
        );
        assert!(h.alive_copy(NOW + 20).unwrap().is_empty());
    }
}
