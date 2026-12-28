//! URLs, parsed and put back together as libcurl's URL API does
//! (`lib/urlapi.c`), so that the C ABI's `curl_url_*` and every transfer
//! read a URL the same way C does.
//!
//! Implemented: parsing a whole URL, resolving a relative one against it,
//! setting, clearing and appending to single parts, with every flag
//! `curl_url_set` takes, and getting any part back with every flag of
//! `curl_url_get`. The IDN conversions (`CURLU_PUNYCODE`,
//! `CURLU_PUNY2IDN`) need an IDN library (`Url::get_with`), and fail with
//! LacksIdn where they would convert without one, as in C's build
//! without one.

mod encode;

pub(crate) use encode::{decode as decode_but_control, decode_but_zero};
pub(crate) use host::{is_ip_address, pton4, pton6};
mod host;

/// Whether `name` may be a host name: none of the bytes a URL's host may
/// not hold, and not `.` alone nor ending in two dots
/// (`Curl_hostname_check`).
pub(crate) fn is_host_name(name: &[u8]) -> bool {
    host::check_name(name).is_ok()
}
mod path;
#[rustfmt::skip]
pub(crate) mod schemes;
#[cfg(test)]
#[rustfmt::skip]
mod c_tests;


use curl_alloc::Lock;

use curl_alloc::{OutOfMemory, TryArc, TryVec as _};

use crate::error::UrlErrorKind;
use crate::hash::Secret;
use crate::idn::{Idn, IdnFailure, NameRefused};
use encode::{Query, bad_octets, copy, push};

/// URL text: bytes, valid UTF-8 or not, without a terminating zero.
type Bytes = Vec<u8>;

/// `bytes` with every byte but letters, digits and `-._~` escaped as
/// `%XX` (`curl_easy_escape`).
pub fn escape(bytes: &[u8]) -> Result<Vec<u8>, curl_alloc::OutOfMemory> {
    encode::escape(bytes).map_err(|_| curl_alloc::OutOfMemory)
}

/// [`escape`] into the start of `out`, as `curl_easy_escape` writes into
/// the buffer of three times the input's size it allocates: how many
/// bytes it wrote. Bytes of `out` past those may be written too.
///
/// # Panics
///
/// If `out` is shorter than the escaped string; three times `bytes` is
/// always long enough.
pub fn escape_into(bytes: &[u8], out: &mut [core::mem::MaybeUninit<u8>]) -> usize {
    encode::escape_into(bytes, out)
}

/// `bytes` with its `%XX` escapes decoded, nothing refused
/// (`curl_easy_unescape`, `Curl_urldecode` with `REJECT_NADA`).
pub fn unescape(bytes: &[u8]) -> Result<Vec<u8>, curl_alloc::OutOfMemory> {
    match encode::decode_rejecting(bytes, |_| false) {
        Ok(Some(decoded)) => Ok(decoded),
        Ok(None) => unreachable!("nothing is refused"),
        Err(_) => Err(curl_alloc::OutOfMemory),
    }
}

/// [`unescape`] into the start of `out`, which is at least as long as
/// `bytes` (decoding never lengthens), as `Curl_urldecode` writes into
/// the buffer of the input's size it allocates: how many bytes it wrote.
///
/// # Panics
///
/// If `out` is shorter than `bytes`.
pub fn unescape_into(bytes: &[u8], out: &mut [u8]) -> usize {
    encode::decode_into(bytes, |_| false, out).expect("nothing is refused")
}

/// A byte of 1 in each of a word's eight.
pub(crate) const ONES: u64 = u64::from_ne_bytes([0x01; 8]);
/// The high bit of each of a word's eight bytes.
pub(crate) const HIGHS: u64 = u64::from_ne_bytes([0x80; 8]);

/// Whether some byte of `word` is below `n`, which is at most 128.
pub(crate) const fn has_below(word: u64, n: u8) -> bool {
    word.wrapping_sub(ONES * n as u64) & !word & HIGHS != 0
}

/// Where `needle` first is in `hay`, looked for eight bytes at a time as
/// C's `strchr` and `memchr` do, not one by one.
pub(crate) fn find_byte(hay: &[u8], needle: u8) -> Option<usize> {
    find_any(hay, [needle])
}

/// Where the first of `needles` is in `hay`, looked for eight bytes at a
/// time as C's `strcspn` and `memchr` do, not one by one.
pub(crate) fn find_any<const N: usize>(hay: &[u8], needles: [u8; N]) -> Option<usize> {
    // The first needle in a word, its lowest byte the first in memory: a
    // byte equal to a needle is a zero byte once xor'ed with it, and what
    // the subtraction borrows marks wrongly only bytes past a real one.
    let first = |chunk: &[u8; 8]| {
        let word = u64::from_le_bytes(*chunk);
        let marks = needles.iter().fold(0, |marks, &n| {
            let zeroed = word ^ (ONES * u64::from(n));
            marks | (zeroed.wrapping_sub(ONES) & !zeroed & HIGHS)
        });
        (marks != 0).then(|| marks.trailing_zeros() as usize / 8)
    };
    let (words, tail) = hay.as_chunks::<8>();
    for (i, chunk) in words.iter().enumerate() {
        if let Some(at) = first(chunk) {
            return Some(i * 8 + at);
        }
    }
    if tail.is_empty() {
        return None;
    }
    match hay.last_chunk::<8>() {
        // The last eight bytes, the first of them looked at already.
        Some(last) => first(last).map(|at| hay.len() - 8 + at),
        None => hay.iter().position(|b| needles.contains(b)),
    }
}

/// Whether `s` holds a byte up to `last`, the last control byte or the
/// space after it, or DEL, looked for eight bytes at a time.
pub(crate) fn has_control(s: &[u8], last: u8) -> bool {
    let (words, tail) = s.as_chunks::<8>();
    words.iter().any(|&w| {
        let word = u64::from_ne_bytes(w);
        // DEL is a zero byte once xor'ed with itself.
        has_below(word, last + 1) || has_below(word ^ (ONES * 0x7f), 1)
    }) || tail.iter().any(|&b| b <= last || b == 0x7f)
}

/// The longest URL C accepts (`CURL_MAX_INPUT_LENGTH`); its buffers also
/// stop just short of it.
pub const MAX_INPUT: usize = 8_000_000;

/// The scheme used when a URL has none and `default_scheme` is set.
const DEFAULT_SCHEME: &[u8] = b"https";

/// The longest scheme name looked for (`MAX_SCHEME_LEN`).
const MAX_SCHEME: usize = 40;

/// How a URL is parsed: the `CURLU_*` flags of `curl_url_set` that apply
/// to a whole URL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParseOptions {
    /// `CURLU_DEFAULT_SCHEME`: a URL without a scheme is `https`.
    pub default_scheme: bool,
    /// `CURLU_GUESS_SCHEME`: a URL without a scheme gets one from its host
    /// name, `http` unless it starts with `ftp.`, `dict.` and the like.
    pub guess_scheme: bool,
    /// `CURLU_NON_SUPPORT_SCHEME`: accept schemes libcurl does not know.
    pub non_support_scheme: bool,
    /// `CURLU_NO_AUTHORITY`: the host may be empty.
    pub no_authority: bool,
    /// `CURLU_PATH_AS_IS`: keep `.` and `..` segments.
    pub path_as_is: bool,
    /// `CURLU_DISALLOW_USER`: reject a URL with credentials.
    pub disallow_user: bool,
    /// `CURLU_ALLOW_SPACE`: spaces are allowed, and encoded as needed.
    pub allow_space: bool,
    /// `CURLU_URLENCODE`: percent-encode the path, query and fragment.
    pub url_encode: bool,
}

impl ParseOptions {
    pub const NONE: ParseOptions = ParseOptions {
        default_scheme: false,
        guess_scheme: false,
        non_support_scheme: false,
        no_authority: false,
        path_as_is: false,
        disallow_user: false,
        allow_space: false,
        url_encode: false,
    };

    /// Whether a URL without a scheme is taken for one that has none.
    fn guessing(self) -> bool {
        self.guess_scheme || self.default_scheme
    }
}

/// How `Url::set` takes a part: the `CURLU_*` flags of `curl_url_set`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetOptions {
    /// How a whole URL is parsed; `url_encode` also encodes a part set
    /// alone.
    pub parse: ParseOptions,
    /// `CURLU_APPENDQUERY`: a query is added to the one there, after a `&`.
    pub append_query: bool,
    /// How the URL a relative one is resolved against is read back: C
    /// reads it with the flags it was given to set with.
    pub get: GetOptions,
}

impl SetOptions {
    pub const NONE: SetOptions = SetOptions {
        parse: ParseOptions::NONE,
        append_query: false,
        get: GetOptions::NONE,
    };
}

/// How a part is returned: the `CURLU_*` flags of `curl_url_get`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GetOptions {
    /// `CURLU_DEFAULT_PORT`: the scheme's port when the URL has none.
    pub default_port: bool,
    /// `CURLU_NO_DEFAULT_PORT`: no port when it is the scheme's.
    pub no_default_port: bool,
    /// `CURLU_DEFAULT_SCHEME`: `https` when the URL has no scheme.
    pub default_scheme: bool,
    /// `CURLU_URLDECODE`: decode `%xx`, and `+` in the query.
    pub url_decode: bool,
    /// `CURLU_URLENCODE`: encode what needs it.
    pub url_encode: bool,
    /// `CURLU_GET_EMPTY`: an empty query or fragment is returned, and kept
    /// in the URL with its separator.
    pub get_empty: bool,
    /// `CURLU_NO_GUESS_SCHEME`: a guessed scheme counts as missing.
    pub no_guess_scheme: bool,
    /// `CURLU_PUNYCODE`: a host not in ASCII in its punycode form.
    pub punycode: bool,
    /// `CURLU_PUNY2IDN`: a host in ASCII with its punycode decoded.
    pub puny2idn: bool,
}

impl GetOptions {
    pub const NONE: GetOptions = GetOptions {
        default_port: false,
        no_default_port: false,
        default_scheme: false,
        url_decode: false,
        url_encode: false,
        get_empty: false,
        no_guess_scheme: false,
        punycode: false,
        puny2idn: false,
    };

    /// The host `held` shown as the IDN conversions asked for make it,
    /// `idn` converting: in punycode if not in ASCII, or decoded from it
    /// if in ASCII; none where nothing converts. With no IDN library, one
    /// that would convert is an error (`host_decode`, `host_encode`).
    fn idn(
        &self,
        held: &[u8],
        host: &[u8],
        idn: Option<&dyn Idn>,
    ) -> Result<Option<Bytes>, UrlErrorKind> {
        let ascii = held.is_ascii();
        let to_ascii = self.punycode && !ascii;
        if !to_ascii && !(self.puny2idn && ascii) {
            return Ok(None);
        }
        let idn = idn.ok_or(UrlErrorKind::LacksIdn)?;
        // Punycode is checked as a host name: a character IDNA maps to a
        // delimiter must not become one (`urlget_format`, `urlget_url`).
        let converted = if to_ascii {
            crate::idn::ascii_form(idn, host)
        } else {
            idn.to_unicode(host).map_err(NameRefused::Convert)
        };
        match converted {
            Ok(converted) => Ok(Some(converted)),
            Err(NameRefused::Convert(IdnFailure::OutOfMemory)) => Err(UrlErrorKind::OutOfMemory),
            Err(NameRefused::Convert(IdnFailure::Malformed) | NameRefused::Illegal(_)) => {
                Err(UrlErrorKind::BadHostname)
            }
        }
    }
}

/// Where a URL or a part of one is written, so that a reader with a
/// buffer of its own needs no copy made first.
pub trait UrlSink {
    /// Room for `len` bytes, asked for once, before the first `write`. No
    /// more than that many are written.
    fn reserve(&mut self, len: usize) -> Result<(), OutOfMemory>;
    /// `bytes`, after those written before.
    fn write(&mut self, bytes: &[u8]) -> Result<(), OutOfMemory>;
}

/// A sink that cannot take what it is given is out of memory.
fn sink_out_of_memory(_: OutOfMemory) -> UrlErrorKind {
    UrlErrorKind::OutOfMemory
}

impl UrlSink for Bytes {
    fn reserve(&mut self, len: usize) -> Result<(), OutOfMemory> {
        self.try_reserve(len).map_err(|_| OutOfMemory)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), OutOfMemory> {
        self.try_extend_from_slice(bytes).map_err(|_| OutOfMemory)
    }
}

/// A whole URL on its way to a sink, held to the limit of C's buffers.
struct Whole<'a> {
    sink: &'a mut dyn UrlSink,
    written: usize,
}

impl Whole<'_> {
    /// As `encode::push`: `TooLarge` past the limit.
    fn put(&mut self, s: &[u8]) -> Result<(), UrlErrorKind> {
        if self.written + s.len() >= MAX_INPUT {
            return Err(UrlErrorKind::TooLarge);
        }
        self.written += s.len();
        self.sink.write(s).map_err(sink_out_of_memory)
    }

    /// `s`, each `sep` in it written as `%XX` (`encode_sep`).
    fn put_encoding(&mut self, s: &[u8], sep: Option<u8>) -> Result<(), UrlErrorKind> {
        let Some(sep) = sep else {
            return self.put(s);
        };
        let mut pieces = s.split(|&b| b == sep);
        if let Some(first) = pieces.next() {
            self.put(first)?;
        }
        for piece in pieces {
            self.put(&[
                b'%',
                encode::UPPER_HEX[usize::from(sep >> 4)],
                encode::UPPER_HEX[usize::from(sep & 0xf)],
            ])?;
            self.put(piece)?;
        }
        Ok(())
    }
}

/// A part of a URL, as `CURLUPART_*` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Url,
    Scheme,
    User,
    Password,
    Options,
    Host,
    ZoneId,
    Port,
    Path,
    Query,
    Fragment,
}

#[derive(Debug, PartialEq, Eq)]
struct Scheme {
    name: SchemeName,
    /// Guessed from the host name rather than given.
    guessed: bool,
}

/// A URL's scheme: one libcurl knows, which needs no copy of its name, or
/// the name of another.
#[derive(Debug)]
enum SchemeName {
    Known(&'static schemes::Known),
    /// A name libcurl does not know, or one set alone not in lowercase,
    /// kept as it was given.
    Other(Bytes),
}

impl SchemeName {
    /// `name` in lowercase, as a parsed URL's is kept; `known`, if libcurl
    /// knows it.
    fn lower(name: &[u8], known: Option<&'static schemes::Known>) -> Result<Self, UrlErrorKind> {
        if let Some(known) = known {
            return Ok(SchemeName::Known(known));
        }
        let mut name = copy(name)?;
        name.make_ascii_lowercase();
        Ok(SchemeName::Other(name))
    }

    /// `name` as it is.
    fn exact(name: &[u8]) -> Result<Self, UrlErrorKind> {
        Ok(match known(name) {
            Some(known) if known.name.as_bytes() == name => SchemeName::Known(known),
            _ => SchemeName::Other(copy(name)?),
        })
    }

    fn text(&self) -> &[u8] {
        match self {
            SchemeName::Known(known) => known.name.as_bytes(),
            SchemeName::Other(name) => name,
        }
    }

    /// What libcurl knows of it, if anything.
    fn known(&self) -> Option<&'static schemes::Known> {
        match self {
            SchemeName::Known(known) => Some(known),
            SchemeName::Other(name) => known(name),
        }
    }

    fn try_clone(&self) -> Result<Self, UrlErrorKind> {
        Ok(match self {
            SchemeName::Known(known) => SchemeName::Known(known),
            SchemeName::Other(name) => SchemeName::Other(copy(name)?),
        })
    }
}

impl PartialEq for SchemeName {
    fn eq(&self, other: &Self) -> bool {
        self.text() == other.text()
    }
}

impl Eq for SchemeName {}

/// A query or a fragment that is there: its separator alone, or text
/// (C's `query_present` or `fragment_present`, and the text or NULL).
#[derive(Debug, PartialEq, Eq)]
enum Tail {
    /// The separator with nothing after it: a fragment parsed from a bare
    /// `#`, or a part set empty with `url_encode`.
    Bare,
    /// What follows the separator; empty for a query parsed from a bare
    /// `?`, or a part set empty.
    Text(Bytes),
}

/// A parsed URL: each part as `struct Curl_URL` holds it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Url {
    scheme: Option<Scheme>,
    user: Option<Bytes>,
    /// Zeroed as it goes, whatever replaces or clears it.
    password: Option<Secret<Bytes>>,
    options: Option<Bytes>,
    host: Option<Bytes>,
    zone_id: Option<Bytes>,
    port: Option<u16>,
    path: Option<Bytes>,
    query: Option<Tail>,
    fragment: Option<Tail>,
}

/// The scheme of `url`, lowercase, if it starts with one: a letter, up to
/// 39 more letters, digits, `+`, `-` or `.`, then `:`. When guessing, `:`
/// must also be followed by `/`, since `host:80` has no scheme
/// (`Curl_is_absolute_url`).
fn scheme_of(url: &[u8], guessing: bool) -> Option<&[u8]> {
    if !url.first()?.is_ascii_alphabetic() {
        return None;
    }
    // On Windows a drive is no scheme, guessing (`STARTS_WITH_DRIVE_PREFIX`).
    if cfg!(windows) && guessing && url.get(1) == Some(&b':') {
        return None;
    }
    let len = 1 + url[1..]
        .iter()
        .take(MAX_SCHEME - 1)
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        .count();
    match url.get(len..) {
        Some([b':', b'/', ..]) => Some(&url[..len]),
        Some([b':', ..]) if !guessing => Some(&url[..len]),
        _ => None,
    }
}

/// Whether libcurl knows `scheme`, lowercase, built in or not
/// (`Curl_get_scheme`).
pub(crate) fn is_known_scheme(scheme: &[u8]) -> bool {
    schemes::KNOWN
        .binary_search_by(|k| k.name.as_bytes().cmp(scheme))
        .is_ok()
}

/// The place of `scheme`, lowercase, among the schemes libcurl knows,
/// if it knows it: the bit it has in a `Protocols` set.
pub(crate) const fn known_index(scheme: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < schemes::KNOWN.len() {
        let name = schemes::KNOWN[i].name.as_bytes();
        if name.len() == scheme.len() {
            let mut at = 0;
            while at < name.len() && name[at] == scheme[at] {
                at += 1;
            }
            if at == name.len() {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// The location followed says which port it leads to: a whole URL, its
/// scheme's if it gives none, or `//` and a host with a port. Any other
/// leaves the port to what it came from. Made only by resolving one
/// ([`Url::follow`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OwnPort(());

/// Whether `url` starts with a scheme and `:` (`Curl_is_absolute_url`,
/// not guessing).
pub(crate) fn is_absolute(url: &[u8]) -> bool {
    scheme_of(url, false).is_some()
}

/// Whether `url` starts with a scheme, `:` and `/` (`Curl_is_absolute_url`
/// guessing).
pub(crate) fn has_scheme(url: &[u8]) -> bool {
    scheme_of(url, true).is_some()
}

/// The scheme `name` if libcurl knows it, built in or not.
pub(crate) fn known(name: &[u8]) -> Option<&'static schemes::Known> {
    // Each name as one number, in the table's order: numbers compared from
    // their first byte are in the order of the names.
    static NUMBERS: [u64; schemes::KNOWN.len()] = {
        let mut numbers = [0; schemes::KNOWN.len()];
        let mut i = 0;
        while i < numbers.len() {
            numbers[i] = match number(schemes::KNOWN[i].name.as_bytes()) {
                Some(n) => n,
                None => panic!("a scheme libcurl knows is longer than eight bytes"),
            };
            assert!(i == 0 || numbers[i - 1] < numbers[i], "in order");
            i += 1;
        }
        numbers
    };
    /// Up to eight bytes, letters in lowercase, as one number.
    const fn number(name: &[u8]) -> Option<u64> {
        if name.len() > 8 {
            return None;
        }
        let mut bytes = [0; 8];
        let mut i = 0;
        while i < name.len() {
            bytes[i] = name[i].to_ascii_lowercase();
            i += 1;
        }
        Some(u64::from_be_bytes(bytes))
    }
    let at = NUMBERS.binary_search(&number(name)?).ok()?;
    let known = &schemes::KNOWN[at];
    // A name ending in zero bytes has the number of one without them.
    (known.name.len() == name.len()).then_some(known)
}

/// `s` starts with `prefix`, in any case (`checkprefix`).
fn starts_with_nocase(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// A Windows drive at the start of a `file:` path: a letter, `:` or `|`,
/// then a slash, a backslash or the end (`STARTS_WITH_URL_DRIVE_PREFIX`).
fn drive_prefix(s: &[u8]) -> bool {
    matches!(s, [l, b':' | b'|', rest @ ..]
        if l.is_ascii_alphabetic() && matches!(rest.first(), None | Some(b'/' | b'\\')))
}

impl Url {
    /// Parse `url` as `curl_url_set(CURLUPART_URL)` does.
    pub fn parse(url: &[u8], opts: ParseOptions) -> Result<Url, UrlErrorKind> {
        let scheme = scheme_of(url, opts.guessing());
        let mut u = Url::default();
        u.fill(url, scheme, opts)?;
        Ok(u)
    }

    /// `parseurl_and_replace`: `url` parsed in this one's place, which
    /// stays as it was if `url` is refused; `scheme` is the one it starts
    /// with. The parts are written where
    /// they stay: a URL parsed apart and moved here is read back whole
    /// before its last parts' writes have settled, which costs more than
    /// the old one's move out of the way.
    fn replace(
        &mut self,
        url: &[u8],
        scheme: Option<&[u8]>,
        opts: ParseOptions,
    ) -> Result<(), UrlErrorKind> {
        let old = std::mem::take(self);
        if let Err(e) = self.fill(url, scheme, opts) {
            *self = old;
            return Err(e);
        }
        Ok(())
    }

    /// The parts of `url`, which starts with `scheme` if any
    /// (`scheme_of`), into this URL, which has none; left with some of
    /// them if `url` is refused.
    fn fill(
        &mut self,
        url: &[u8],
        scheme: Option<&[u8]>,
        opts: ParseOptions,
    ) -> Result<(), UrlErrorKind> {
        // C sees a NUL-terminated string: anything past a zero byte is not
        // part of the URL it was given.
        // An empty URL is valid only relative to one already set, which
        // `curl_url_set` resolves and parsing a fresh URL never sees.
        if url.is_empty() || url.len() > MAX_INPUT || url.contains(&0) {
            return Err(UrlErrorKind::MalformedInput);
        }
        let u = self;
        let (path, is_file) = if scheme.is_some_and(|s| s.eq_ignore_ascii_case(b"file")) {
            (u.parse_file(url)?, true)
        } else {
            (u.parse_authority_part(url, scheme, opts)?, false)
        };
        // The path still holds the query and the fragment.
        let mut path = path;
        if let Some(at) = find_byte(path, b'#') {
            u.fragment = Some(if path.len() - at <= 1 {
                Tail::Bare
            } else {
                Tail::Text(part_after(
                    &path[at..],
                    opts,
                    Query::No,
                    UrlErrorKind::BadFragment,
                )?)
            });
            path = &path[..at];
        }
        if let Some(at) = find_byte(path, b'?') {
            u.query = Some(Tail::Text(part_after(
                &path[at..],
                opts,
                Query::Yes,
                UrlErrorKind::BadQuery,
            )?));
            path = &path[..at];
        }
        u.path = path_part(path, opts, is_file)?;
        Ok(())
    }

    /// `parse_file`: a `file:` URL, the path it leaves.
    fn parse_file<'a>(&mut self, url: &'a [u8]) -> Result<&'a [u8], UrlErrorKind> {
        if url.len() <= 6 {
            return Err(UrlErrorKind::BadFileUrl);
        }
        let mut path = &url[5..];
        if path[0] != b'/' {
            return Err(UrlErrorKind::BadFileUrl);
        }
        if let Some(rest) = path.strip_prefix(b"//") {
            // An authority: empty, or localhost, or 127.0.0.1.
            path = if rest.first() == Some(&b'/') || drive_prefix(rest) {
                rest
            } else if starts_with_nocase(rest, b"localhost/")
                || starts_with_nocase(rest, b"127.0.0.1/")
            {
                &rest[9..]
            } else {
                return Err(UrlErrorKind::BadFileUrl);
            };
        }
        // Drive letters only mean something on Windows, where the slash
        // before one goes.
        #[cfg(unix)]
        if drive_prefix(path) || (path.first() == Some(&b'/') && drive_prefix(&path[1..])) {
            return Err(UrlErrorKind::BadFileUrl);
        }
        #[cfg(windows)]
        if path.first() == Some(&b'/') && drive_prefix(&path[1..]) {
            path = &path[1..];
        }
        self.scheme = Some(Scheme {
            name: SchemeName::exact(b"file")?,
            guessed: false,
        });
        Ok(path)
    }

    /// `parse_scheme` and the authority: what follows the scheme up to the
    /// path, which is returned.
    fn parse_authority_part<'a>(
        &mut self,
        url: &'a [u8],
        scheme: Option<&[u8]>,
        opts: ParseOptions,
    ) -> Result<&'a [u8], UrlErrorKind> {
        let host_start = match scheme {
            Some(name) => {
                let known = known(name);
                if known.is_none() && !opts.non_support_scheme {
                    return Err(UrlErrorKind::UnsupportedScheme);
                }
                let after = &url[name.len() + 1..];
                if after.first() != Some(&b'/') {
                    return Err(UrlErrorKind::BadSlashes);
                }
                let most = if opts.no_authority { 2 } else { 4 };
                let slashes = after.iter().take(most).take_while(|&&b| b == b'/').count();
                if !opts.no_authority && slashes > 3 {
                    return Err(UrlErrorKind::BadSlashes);
                }
                self.scheme = Some(Scheme {
                    name: SchemeName::lower(name, known)?,
                    guessed: false,
                });
                name.len() + 1 + slashes
            }
            None => {
                if !(opts.default_scheme || opts.guess_scheme) {
                    return Err(UrlErrorKind::BadScheme);
                }
                if opts.default_scheme {
                    self.scheme = Some(Scheme {
                        name: SchemeName::exact(DEFAULT_SCHEME)?,
                        guessed: false,
                    });
                }
                0
            }
        };
        let rest = &url[host_start..];
        let host_len = find_any(rest, *b"/?#").unwrap_or(rest.len());
        let (authority, path) = rest.split_at(host_len);
        if !authority.is_empty() {
            let host = self.parse_authority(authority, opts)?;
            if opts.guess_scheme && self.scheme.is_none() {
                let name: &[u8] = [
                    (&b"ftp."[..], &b"ftp"[..]),
                    (b"dict.", b"dict"),
                    (b"ldap.", b"ldap"),
                    (b"imap.", b"imap"),
                    (b"smtp.", b"smtp"),
                    (b"pop3.", b"pop3"),
                ]
                .into_iter()
                .find(|(prefix, _)| starts_with_nocase(&host, prefix))
                .map_or(b"http", |(_, name)| name);
                self.scheme = Some(Scheme {
                    name: SchemeName::exact(name)?,
                    guessed: true,
                });
            }
            self.host = Some(host);
        } else if opts.no_authority {
            self.host = Some(Bytes::new());
        } else {
            return Err(UrlErrorKind::NoHost);
        }
        Ok(path)
    }

    /// `parse_authority`: the credentials, host and port; returns the host.
    fn parse_authority(&mut self, auth: &[u8], opts: ParseOptions) -> Result<Bytes, UrlErrorKind> {
        let host_at = self.parse_login(auth, opts)?;
        let mut host = copy(&auth[host_at..])?;
        let port = parse_port(&mut host, self.scheme.is_some());
        if host.is_empty() {
            // A missing host outranks a bad port.
            return Err(UrlErrorKind::NoHost);
        }
        self.port = port?;
        if host.contains(&b'%') {
            host = encode::decode(&host)?.ok_or(UrlErrorKind::BadHostname)?;
        }
        if auth[host_at] == b'[' {
            self.zone_id = host::ipv6(&mut host)?;
        } else if let Some(a) = host::ipv4(&host) {
            host.clear();
            host::ipv4_text(&mut host, a)?;
        } else {
            host::check_name(&host)?;
        }
        Ok(host)
    }

    /// `parse_hostname_login`: `[user[:password][;options]]@` at the start
    /// of the authority; returns where the host starts. A password or
    /// options the login does not give leave those held; an authority
    /// without a login, or with one refused, clears all three.
    fn parse_login(&mut self, auth: &[u8], opts: ParseOptions) -> Result<usize, UrlErrorKind> {
        match self.take_login(auth, opts) {
            Ok(Some(at)) => Ok(at),
            other => {
                self.user = None;
                self.password = None;
                self.options = None;
                other.map(|_| 0)
            }
        }
    }

    /// The login `parse_login` takes, if the authority has one.
    fn take_login(
        &mut self,
        auth: &[u8],
        opts: ParseOptions,
    ) -> Result<Option<usize>, UrlErrorKind> {
        let Some(at) = find_byte(auth, b'@') else {
            return Ok(None);
        };
        let login = &auth[..at];
        let with_options = self
            .scheme
            .as_ref()
            .and_then(|s| s.name.known())
            .is_some_and(|k| k.flags.url_options);
        // `Curl_parse_login_details`: the password runs from the first `:`,
        // the options from the first `;`, each to the other or the end.
        let colon = login.iter().position(|&b| b == b':');
        let semi = with_options
            .then(|| login.iter().position(|&b| b == b';'))
            .flatten();
        let user_end = match (colon, semi) {
            (Some(c), Some(s)) => c.min(s),
            (Some(c), None) => c,
            (None, Some(s)) => s,
            (None, None) => login.len(),
        };
        let end_after = |from: usize, other: Option<usize>| match other {
            Some(o) if o > from => o,
            _ => login.len(),
        };
        if opts.disallow_user {
            return Err(UrlErrorKind::UserNotAllowed);
        }
        let user = copy(&login[..user_end])?;
        let password = colon
            .map(|c| Secret::joined(&[&login[c + 1..end_after(c, semi)]]))
            .transpose()
            .map_err(|OutOfMemory| UrlErrorKind::OutOfMemory)?;
        let options = semi
            .map(|s| &login[s + 1..end_after(s, colon)])
            .filter(|o| !o.is_empty())
            .map(copy)
            .transpose()?;
        if bad_octets(&user, opts.allow_space) {
            return Err(UrlErrorKind::BadUser);
        }
        if password
            .as_ref()
            .is_some_and(|p| bad_octets(p.bytes(), opts.allow_space))
        {
            return Err(UrlErrorKind::BadPassword);
        }
        if options
            .as_ref()
            .is_some_and(|o| bad_octets(o, opts.allow_space))
        {
            return Err(UrlErrorKind::MalformedInput);
        }
        self.user = Some(user);
        if password.is_some() {
            self.password = password;
        }
        if options.is_some() {
            self.options = options;
        }
        Ok(Some(at + 1))
    }

    /// A copy (`curl_url_dup`).
    pub fn try_clone(&self) -> Result<Url, UrlErrorKind> {
        let dup = |b: &Option<Bytes>| b.as_deref().map(copy).transpose();
        let tail = |t: &Option<Tail>| match t {
            None => Ok(None),
            Some(Tail::Bare) => Ok(Some(Tail::Bare)),
            Some(Tail::Text(t)) => Ok(Some(Tail::Text(copy(t)?))),
        };
        let scheme = match &self.scheme {
            Some(s) => Some(Scheme {
                name: s.name.try_clone()?,
                guessed: s.guessed,
            }),
            None => None,
        };
        Ok(Url {
            scheme,
            user: dup(&self.user)?,
            password: self
                .password
                .as_ref()
                .map(Secret::try_clone)
                .transpose()
                .map_err(|OutOfMemory| UrlErrorKind::OutOfMemory)?,
            options: dup(&self.options)?,
            host: dup(&self.host)?,
            zone_id: dup(&self.zone_id)?,
            port: self.port,
            path: dup(&self.path)?,
            query: tail(&self.query)?,
            fragment: tail(&self.fragment)?,
        })
    }

    /// Set part `what` to `value`, or clear it if `None`, as `curl_url_set`
    /// does. A whole URL replaces this one, or, if relative, is resolved
    /// against it. A part set alone is encoded or not, but not checked,
    /// but for the scheme, the port and the host. In a build without an
    /// IDN library.
    pub fn set(
        &mut self,
        what: Part,
        value: Option<&[u8]>,
        opts: SetOptions,
    ) -> Result<(), UrlErrorKind> {
        self.set_with(what, value, opts, None)
    }

    /// Follow `location` from this URL: `set` it as the whole URL, and
    /// say whether it told the port it leads to.
    pub(crate) fn follow(
        &mut self,
        location: &[u8],
        opts: SetOptions,
    ) -> Result<Option<OwnPort>, UrlErrorKind> {
        if location.len() > MAX_INPUT {
            return Err(UrlErrorKind::MalformedInput);
        }
        self.set_url(location, opts, None)
    }

    /// `set`, the host of a URL a relative one is resolved against
    /// converted by `idn` where the options ask, as `get_with` returns it.
    pub fn set_with(
        &mut self,
        what: Part,
        value: Option<&[u8]>,
        opts: SetOptions,
        idn: Option<&dyn Idn>,
    ) -> Result<(), UrlErrorKind> {
        let Some(value) = value else {
            self.clear(what);
            return Ok(());
        };
        if value.len() > MAX_INPUT {
            return Err(UrlErrorKind::MalformedInput);
        }
        if what == Part::Url {
            // Looked through for a zero byte as it is parsed.
            return self.set_url(value, opts, idn).map(|_| ());
        }
        // C sees a NUL-terminated string.
        if value.contains(&0) {
            return Err(UrlErrorKind::MalformedInput);
        }
        match what {
            Part::Port => {
                self.port = Some(port_number(value)?);
                return Ok(());
            }
            Part::Scheme => {
                check_scheme(value, opts.parse.non_support_scheme)?;
                self.scheme = Some(Scheme {
                    name: SchemeName::exact(value)?,
                    guessed: false,
                });
                return Ok(());
            }
            _ => {}
        }
        let url_encode = opts.parse.url_encode;
        let mut enc = Bytes::new();
        if what == Part::Path && value.first() != Some(&b'/') {
            push(&mut enc, b"/")?;
        }
        if url_encode {
            let query = what == Part::Query;
            let path = what == Part::Path;
            encode::encode_part(&mut enc, value, query, path, query && opts.append_query)?;
        } else {
            encode::uppercase_hex(&mut enc, value)?;
        }
        // C's buffer is no string until something is written to it: an
        // empty part encoded is set as missing.
        let text = if url_encode && enc.is_empty() {
            None
        } else {
            Some(enc)
        };
        match what {
            Part::Query => match text {
                Some(q) if opts.append_query => self.append_query(&q)?,
                Some(q) => self.query = Some(Tail::Text(q)),
                None => self.query = Some(Tail::Bare),
            },
            Part::Fragment => self.fragment = Some(text.map_or(Tail::Bare, Tail::Text)),
            Part::Host => {
                // The zone is the host's: a host refused leaves both, one
                // without a zone clears it.
                (self.host, self.zone_id) = match text {
                    Some(h) if !h.is_empty() => {
                        let (host, zone) = checked_host(h, url_encode)?;
                        (Some(host), zone)
                    }
                    _ if !opts.parse.no_authority => return Err(UrlErrorKind::BadHostname),
                    empty => (empty, None),
                };
            }
            Part::Password => self.password = text.map(Secret::new),
            Part::User => self.user = text,
            Part::Options => self.options = text,
            Part::ZoneId => self.zone_id = text,
            Part::Path => self.path = text,
            Part::Url | Part::Port | Part::Scheme => unreachable!("set above"),
        }
        Ok(())
    }

    /// `urlset_clear`.
    fn clear(&mut self, what: Part) {
        match what {
            Part::Url => *self = Url::default(),
            Part::Scheme => self.scheme = None,
            Part::User => self.user = None,
            Part::Password => self.password = None,
            Part::Options => self.options = None,
            Part::Host => self.host = None,
            Part::ZoneId => self.zone_id = None,
            Part::Port => self.port = None,
            Part::Path => self.path = None,
            Part::Query => self.query = None,
            Part::Fragment => self.fragment = None,
        }
    }

    /// `set_url`: a URL replaces this one, or a relative one is resolved
    /// against it.
    fn set_url(
        &mut self,
        url: &[u8],
        opts: SetOptions,
        idn: Option<&dyn Idn>,
    ) -> Result<Option<OwnPort>, UrlErrorKind> {
        if url.is_empty() {
            // The same URL without its fragment (RFC 3986 section
            // 5.2.2), if this one is whole.
            return match self.get_with(Part::Url, opts.get, idn) {
                Ok(_) => {
                    self.fragment = None;
                    Ok(None)
                }
                Err(UrlErrorKind::OutOfMemory) => Err(UrlErrorKind::OutOfMemory),
                Err(_) => Err(UrlErrorKind::MalformedInput),
            };
        }
        let scheme = scheme_of(url, opts.parse.guessing());
        if scheme.is_some() {
            self.replace(url, scheme, opts.parse)?;
            return Ok(Some(OwnPort(())));
        }
        // Empty separators are kept: they change where the relative URL
        // goes.
        let base_opts = GetOptions {
            get_empty: true,
            no_guess_scheme: false,
            ..opts.get
        };
        match self.get_with(Part::Url, base_opts, idn) {
            Ok(base) => self.resolve(&base, url, opts.parse),
            Err(UrlErrorKind::OutOfMemory) => Err(UrlErrorKind::OutOfMemory),
            // Not whole: nothing to be relative to.
            Err(_) => {
                self.replace(url, None, opts.parse)?;
                Ok(Some(OwnPort(())))
            }
        }
    }

    /// `redirect_url`: `rel` resolved against `base`, this URL as text,
    /// replaces this one.
    fn resolve(
        &mut self,
        base: &[u8],
        rel: &[u8],
        opts: ParseOptions,
    ) -> Result<Option<OwnPort>, UrlErrorKind> {
        let scheme = self
            .scheme
            .as_ref()
            .map_or(DEFAULT_SCHEME, |s| s.name.text());
        // Where the authority starts, after `scheme://`, which the base
        // was read back with.
        let host_at = scheme.len() + 3;
        assert!(base.len() >= host_at, "a whole URL starts with its scheme");
        let find = |b: u8| {
            base[host_at..]
                .iter()
                .position(|&c| c == b)
                .map(|i| host_at + i)
        };
        let (cutoff, rel, new_host) = match rel {
            [b'/', b'/', rest @ ..] => (Some(host_at), rest, true),
            [b'/', ..] => (find(b'/'), rel, false),
            [b'#', ..] => (self.fragment.as_ref().and_then(|_| find(b'#')), rel, false),
            _ => {
                let mut cutoff = if self.query.is_some() {
                    find(b'?')
                } else if self.fragment.is_some() {
                    find(b'#')
                } else {
                    None
                };
                if rel[0] != b'?' {
                    // After the last slash of the path.
                    let end = cutoff.unwrap_or(base.len());
                    cutoff = base[host_at..end]
                        .iter()
                        .rposition(|&c| c == b'/')
                        .map(|i| host_at + i + 1);
                }
                (cutoff, rel, false)
            }
        };
        let keep = cutoff.unwrap_or(base.len());
        let mut url = Bytes::new();
        let built = (|| {
            push(&mut url, &base[..keep])?;
            urlencode(&mut url, rel, !new_host, Query::NotYet)
        })();
        // C reports any failure to build it as out of memory.
        built.map_err(|_| UrlErrorKind::OutOfMemory)?;
        let opts = ParseOptions {
            path_as_is: false,
            ..opts
        };
        self.replace(&url, scheme_of(&url, opts.guessing()), opts)?;
        Ok((new_host && self.port.is_some()).then_some(OwnPort(())))
    }

    /// `url_append_query`: `q` after the query there and a `&`, unless it
    /// ends with one.
    fn append_query(&mut self, q: &[u8]) -> Result<(), UrlErrorKind> {
        let old = match &self.query {
            Some(Tail::Text(old)) if !old.is_empty() => old,
            _ => {
                self.query = Some(Tail::Text(copy(q)?));
                return Ok(());
            }
        };
        let mut joined = Bytes::new();
        push(&mut joined, old)?;
        if old.last() != Some(&b'&') {
            push(&mut joined, b"&")?;
        }
        push(&mut joined, q)?;
        self.query = Some(Tail::Text(joined));
        Ok(())
    }

    /// Whether it has a user or a password, even an empty one
    /// (`http://@h/`): what `get` would find either part.
    pub(crate) fn has_login(&self) -> bool {
        self.user.is_some() || self.password.is_some()
    }

    /// The host as held: an IPv6 address without its brackets or zone.
    /// Read without a copy, where `get` makes one.
    pub(crate) fn host_held(&self) -> Option<&[u8]> {
        self.host.as_deref()
    }

    /// The scheme as `get` reads `Part::Scheme` back, without a copy:
    /// none if the URL has none, or has only one guessed from its host
    /// and `no_guess` asks for one given.
    pub fn scheme_name(&self, no_guess: bool) -> Result<&[u8], UrlErrorKind> {
        match &self.scheme {
            Some(s) if no_guess && s.guessed => Err(UrlErrorKind::NoScheme),
            Some(s) => Ok(s.name.text()),
            None => Err(UrlErrorKind::NoScheme),
        }
    }

    /// Part `what`, as `curl_url_get` returns it in a build without an
    /// IDN library.
    pub fn get(&self, what: Part, opts: GetOptions) -> Result<Bytes, UrlErrorKind> {
        self.get_with(what, opts, None)
    }

    /// Part `what`, as `curl_url_get` returns it, its host converted by
    /// `idn` where the options ask.
    pub fn get_with(
        &self,
        what: Part,
        opts: GetOptions,
        idn: Option<&dyn Idn>,
    ) -> Result<Bytes, UrlErrorKind> {
        let mut out = Bytes::new();
        self.write_part(what, opts, idn, &mut out)?;
        Ok(out)
    }

    /// Part `what` written to `sink`, as `get_with` returns it. A part that
    /// nothing changes and a whole URL are written without a copy on the
    /// way.
    pub fn write_part(
        &self,
        what: Part,
        opts: GetOptions,
        idn: Option<&dyn Idn>,
        sink: &mut dyn UrlSink,
    ) -> Result<(), UrlErrorKind> {
        let mut opts = opts;
        let mut port_text = [0u8; 5];
        let (part, missing): (Option<&[u8]>, UrlErrorKind) = match what {
            Part::Url => return self.whole_into(opts, true, idn, sink),
            Part::Scheme => {
                opts.url_decode = false;
                (
                    Some(self.scheme_name(opts.no_guess_scheme)?),
                    UrlErrorKind::NoScheme,
                )
            }
            Part::User => (self.user.as_deref(), UrlErrorKind::NoUser),
            Part::Password => (
                self.password.as_ref().map(Secret::bytes),
                UrlErrorKind::NoPassword,
            ),
            Part::Options => (self.options.as_deref(), UrlErrorKind::NoOptions),
            Part::Host => (self.host.as_deref(), UrlErrorKind::NoHost),
            Part::ZoneId => (self.zone_id.as_deref(), UrlErrorKind::NoZoneid),
            Part::Port => {
                opts.url_decode = false;
                (
                    self.port_for(opts).map(|p| decimal(&mut port_text, p)),
                    UrlErrorKind::NoPort,
                )
            }
            Part::Path => (
                Some(self.path.as_deref().unwrap_or(b"/")),
                UrlErrorKind::UnknownPart,
            ),
            Part::Query => (
                match &self.query {
                    Some(Tail::Text(q)) if !q.is_empty() || opts.get_empty => Some(&q[..]),
                    _ => None,
                },
                UrlErrorKind::NoQuery,
            ),
            Part::Fragment => (
                match &self.fragment {
                    Some(Tail::Text(f)) => Some(&f[..]),
                    Some(Tail::Bare) if opts.get_empty => Some(&b""[..]),
                    _ => None,
                },
                UrlErrorKind::NoFragment,
            ),
        };
        let part = part.ok_or(missing)?;
        // `urlget_format`; a copy only of what it changes, zeroed as it
        // goes, as it may be the password.
        let mut changed: Option<Secret<Bytes>> = None;
        if opts.url_decode {
            let spaced = if what == Part::Query && part.contains(&b'+') {
                let mut spaced = copy(part)?;
                for b in spaced.iter_mut().filter(|b| **b == b'+') {
                    *b = b' ';
                }
                Some(spaced)
            } else {
                None
            };
            let decoded = encode::decode(spaced.as_deref().unwrap_or(part))?;
            changed = Some(Secret::new(decoded.ok_or(UrlErrorKind::Urldecode)?));
        }
        if opts.url_encode {
            let text = changed.as_ref().map_or(part, Secret::bytes);
            // Most parts need nothing done.
            if !encode::reencodes_to_itself(text) {
                let mut enc = Bytes::new();
                let query = if what == Part::Query {
                    Query::Yes
                } else {
                    Query::No
                };
                encode::reencode(&mut enc, text, query)?;
                changed = Some(Secret::new(enc));
            }
        } else if what == Part::Host
            && let Some(converted) =
                opts.idn(part, changed.as_ref().map_or(part, Secret::bytes), idn)?
        {
            changed = Some(Secret::new(converted));
        }
        let text = changed.as_ref().map_or(part, Secret::bytes);
        sink.reserve(text.len()).map_err(sink_out_of_memory)?;
        sink.write(text).map_err(sink_out_of_memory)
    }

    /// The port to show: the URL's, unless it is the scheme's and
    /// `no_default_port` asks to leave it out, or the scheme's if the URL
    /// has none and `default_port` asks for it.
    fn port_for(&self, opts: GetOptions) -> Option<u16> {
        let scheme = self.scheme.as_ref().and_then(|s| s.name.known());
        match self.port {
            Some(p) if opts.no_default_port && scheme.is_some_and(|k| k.default_port == p) => None,
            Some(p) => Some(p),
            None if opts.default_port => scheme.map(|k| k.default_port),
            None => None,
        }
    }

    /// The port a connection for the URL goes to: its own, or else its
    /// scheme's, as `get` reads `Part::Port` back with `default_port`.
    pub(crate) fn port_or_default(&self) -> Option<u16> {
        self.port_for(GetOptions {
            default_port: true,
            ..GetOptions::NONE
        })
    }

    /// What a request for the URL names, as C reads it for `state.up`:
    /// the path encoded (`CURLU_URLENCODE`), then `?` and the query as
    /// it was given, kept even empty (`CURLU_GET_EMPTY`). Made at once,
    /// as long as the two as they stand, unless encoding lengthens the
    /// path.
    pub(crate) fn request_target(&self) -> Result<Bytes, UrlErrorKind> {
        let query = match &self.query {
            Some(Tail::Text(q)) => Some(q),
            _ => None,
        };
        let path = self.path.as_deref().unwrap_or(b"/");
        let mut out = Bytes::new();
        out.try_reserve_exact(path.len() + query.map_or(0, |q| 1 + q.len()))
            .map_err(|_| UrlErrorKind::OutOfMemory)?;
        let encoded = GetOptions {
            url_encode: true,
            ..GetOptions::NONE
        };
        self.write_part(Part::Path, encoded, None, &mut out)?;
        if query.is_some() {
            out.try_push(b'?').map_err(sink_out_of_memory)?;
            let as_given = GetOptions {
                get_empty: true,
                ..GetOptions::NONE
            };
            self.write_part(Part::Query, as_given, None, &mut out)?;
        }
        Ok(out)
    }

    /// The whole URL as `get` reads it back with `get_empty`, without its
    /// user and password: what a report shows of it (`effective_url`).
    pub(crate) fn shown(&self) -> Result<Bytes, UrlErrorKind> {
        let opts = GetOptions {
            get_empty: true,
            ..GetOptions::NONE
        };
        let mut out = Bytes::new();
        self.whole_into(opts, false, None, &mut out)?;
        Ok(out)
    }

    /// The application's port in place of the URL's own (`CURLOPT_PORT`).
    pub(crate) fn set_port(&mut self, port: std::num::NonZeroU16) {
        self.port = Some(port.get());
    }

    /// The whole URL written to `sink`, with its user and password if
    /// `credentials`, its host converted by `idn` where the options ask
    /// (`urlget_url`). Nothing is asked of the sink for a URL that is not
    /// whole.
    fn whole_into(
        &self,
        opts: GetOptions,
        credentials: bool,
        idn: Option<&dyn Idn>,
        sink: &mut dyn UrlSink,
    ) -> Result<(), UrlErrorKind> {
        let (user, password) = if credentials {
            (
                self.user.as_deref(),
                self.password.as_ref().map(Secret::bytes),
            )
        } else {
            (None, None)
        };
        // Each shown with its separator, or not at all.
        let fragment = match &self.fragment {
            Some(Tail::Text(f)) => Some(&f[..]),
            Some(Tail::Bare) if opts.get_empty => Some(&b""[..]),
            _ => None,
        };
        let query = match &self.query {
            Some(Tail::Text(q)) if !q.is_empty() || opts.get_empty => Some(&q[..]),
            Some(Tail::Bare) if opts.get_empty => Some(&b""[..]),
            _ => None,
        };
        let parts = [
            self.scheme.as_ref().map(|s| s.name.text()),
            user,
            password,
            self.options.as_deref(),
            self.host.as_deref(),
            self.zone_id.as_deref(),
            self.path.as_deref(),
            query,
            fragment,
        ];
        let held = parts.iter().flatten().map(|p| p.len()).sum::<usize>();
        // The parts as they are, the host as shown and every separator,
        // the longest of which together come to less than this: the sink
        // is asked once, for all the URL can need.
        const SEPARATORS: usize = 32;
        let room = |shown: usize| (held + shown + SEPARATORS).min(MAX_INPUT);
        let tail = |out: &mut Whole| -> Result<(), UrlErrorKind> {
            if let Some(q) = query {
                out.put(b"?")?;
                out.put(q)?;
            }
            if let Some(f) = fragment {
                out.put(b"#")?;
                out.put(f)?;
            }
            Ok(())
        };
        if self
            .scheme
            .as_ref()
            .is_some_and(|s| s.name.text().eq_ignore_ascii_case(b"file"))
        {
            sink.reserve(room(0)).map_err(sink_out_of_memory)?;
            let mut out = Whole { sink, written: 0 };
            out.put(b"file://")?;
            // A path cleared or never set is `/`, as `CURLUPART_PATH` reads
            // it (`file_url`).
            out.put(self.path.as_deref().unwrap_or(b"/"))?;
            return tail(&mut out);
        }
        let host = self.host.as_deref().ok_or(UrlErrorKind::NoHost)?;
        let scheme = match &self.scheme {
            Some(s) => s.name.text(),
            None if opts.default_scheme => DEFAULT_SCHEME,
            None => return Err(UrlErrorKind::NoScheme),
        };
        let known = known(scheme);
        // With the scheme's default port asked for, the scheme must be
        // known to have one; `port_for` only knows the URL's own scheme.
        let port = match self.port {
            Some(p) if opts.no_default_port && known.is_some_and(|k| k.default_port == p) => None,
            Some(p) => Some(p),
            None if opts.default_port => known.map(|k| k.default_port),
            None => None,
        };
        let options = self
            .options
            .as_deref()
            .filter(|_| known.is_none_or(|k| k.flags.url_options));
        // A scheme with login options reads the user and the password up
        // to a `;`, and the options up to a `:` when no password comes
        // first: such a byte in the part is written encoded, so the URL
        // reads back into the same parts.
        let separators = |part: Option<&[u8]>, sep: u8| -> Option<u8> {
            known
                .is_some_and(|k| k.flags.url_options)
                .then_some(sep)
                .filter(|&sep| part.is_some_and(|p| p.contains(&sep)))
        };
        let user_sep = separators(user, b';');
        let password_sep = separators(password, b';');
        let options_sep = separators(options, b':').filter(|_| password.is_none());
        // Each such byte takes two more as `%XX`.
        let encoded = [
            (user, user_sep),
            (password, password_sep),
            (options, options_sep),
        ]
        .iter()
        .filter_map(|&(part, sep)| {
            let (part, sep) = (part?, sep?);
            Some(part.iter().filter(|&&b| b == sep).count() * 2)
        })
        .sum::<usize>();
        let shown_host = if host.first() == Some(&b'[') {
            match &self.zone_id {
                Some(zone) => {
                    let mut h = copy(&host[..host.len() - 1])?;
                    push(&mut h, b"%25")?;
                    push(&mut h, zone)?;
                    push(&mut h, b"]")?;
                    Some(h)
                }
                None => None,
            }
        } else if opts.url_encode {
            Some(encode::escape(host)?)
        } else {
            opts.idn(host, host, idn)?
        };
        sink.reserve(room(shown_host.as_ref().map_or(0, Vec::len) + encoded))
            .map_err(sink_out_of_memory)?;
        let mut out = Whole { sink, written: 0 };
        if !opts.no_guess_scheme || !self.scheme.as_ref().is_some_and(|s| s.guessed) {
            out.put(scheme)?;
            out.put(b"://")?;
        }
        if let Some(user) = user {
            out.put_encoding(user, user_sep)?;
        }
        if let Some(password) = password {
            out.put(b":")?;
            out.put_encoding(password, password_sep)?;
        }
        if let Some(options) = options {
            out.put(b";")?;
            out.put_encoding(options, options_sep)?;
        }
        if user.is_some() || password.is_some() || options.is_some() {
            out.put(b"@")?;
        }
        out.put(shown_host.as_deref().unwrap_or(host))?;
        if let Some(p) = port {
            let mut text = [0u8; 5];
            out.put(b":")?;
            out.put(decimal(&mut text, p))?;
        }
        out.put(self.path.as_deref().unwrap_or(b"/"))?;
        tail(&mut out)
    }
}

/// `s` re-encoded onto `out` (`urlencode_str`): a URL that is not
/// `relative` has what runs to the end of its host copied as it is, as a
/// host is never encoded.
fn urlencode(out: &mut Bytes, s: &[u8], relative: bool, query: Query) -> Result<(), UrlErrorKind> {
    let host_end = if relative { 0 } else { host_sep(s) };
    push(out, &s[..host_end])?;
    encode::reencode(out, &s[host_end..], query)
}

/// Where the host of `url` ends, after any `//`: at its first `/` or `?`
/// (`find_host_sep`).
fn host_sep(url: &[u8]) -> usize {
    let start = url
        .windows(2)
        .position(|w| w == b"//")
        .map_or(0, |at| at + 2);
    start
        + url[start..]
            .iter()
            .position(|&b| matches!(b, b'/' | b'?'))
            .unwrap_or(url.len() - start)
}

/// A port set alone: decimal digits, at most 65535 (`set_url_port`).
fn port_number(s: &[u8]) -> Result<u16, UrlErrorKind> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return Err(UrlErrorKind::BadPortNumber);
    }
    let mut port: u32 = 0;
    for &d in s {
        port = port * 10 + u32::from(d - b'0');
        if port > 0xffff {
            return Err(UrlErrorKind::BadPortNumber);
        }
    }
    Ok(u16::try_from(port).expect("checked above"))
}

/// A scheme set alone (`set_url_scheme`): one this build implements, or
/// with `any` one well formed, `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
fn check_scheme(s: &[u8], any: bool) -> Result<(), UrlErrorKind> {
    if s.is_empty() || s.len() > MAX_SCHEME {
        return Err(UrlErrorKind::BadScheme);
    }
    let found = known(s);
    if !any && !found.is_some_and(|k| k.built) {
        return Err(UrlErrorKind::UnsupportedScheme);
    }
    let well_formed = s[0].is_ascii_alphabetic()
        && s[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if found.is_none() && !well_formed {
        return Err(UrlErrorKind::BadScheme);
    }
    Ok(())
}

/// `p` in decimal, in `buf`.
fn decimal(buf: &mut [u8; 5], mut p: u16) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (p % 10) as u8;
        p /= 10;
        if p == 0 {
            return &buf[at..];
        }
    }
}

/// `parse_port`: take the port off the end of `host`. `Ok(None)` when
/// there is none, or only a `:` and the URL has a scheme.
fn parse_port(host: &mut Bytes, has_scheme: bool) -> Result<Option<u16>, UrlErrorKind> {
    let colon = if host.first() == Some(&b'[') {
        let close = host[1..]
            .iter()
            .position(|&b| b == b']')
            .ok_or(UrlErrorKind::BadIpv6)?
            + 2;
        match host.get(close) {
            None => None,
            Some(b':') => Some(close),
            Some(_) => return Err(UrlErrorKind::BadPortNumber),
        }
    } else {
        find_byte(host, b':')
    };
    let Some(colon) = colon else {
        return Ok(None);
    };
    let port = port_after_colon(&host[colon + 1..], has_scheme);
    host.truncate(colon);
    port
}

/// The port in `digits`, what follows the host's `:`.
fn port_after_colon(digits: &[u8], has_scheme: bool) -> Result<Option<u16>, UrlErrorKind> {
    if digits.is_empty() {
        return if has_scheme {
            Ok(None)
        } else {
            Err(UrlErrorKind::BadPortNumber)
        };
    }
    let n = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    match digits.get(n) {
        // A backslash ends the digits, first or not.
        Some(b'\\') => return Err(UrlErrorKind::Backslash),
        Some(_) => return Err(UrlErrorKind::BadPortNumber),
        None => {}
    }
    let mut port: u32 = 0;
    for &d in digits {
        port = port * 10 + u32::from(d - b'0');
        if port > 0xffff {
            return Err(UrlErrorKind::BadPortNumber);
        }
    }
    Ok(Some(u16::try_from(port).expect("checked above")))
}

/// The query or fragment after its `?` or `#` (`handle_query`,
/// `handle_fragment`). Empty when there is nothing after it.
fn part_after(
    s: &[u8],
    opts: ParseOptions,
    query: Query,
    bad: UrlErrorKind,
) -> Result<Bytes, UrlErrorKind> {
    if s.len() <= 1 {
        return Ok(Bytes::new());
    }
    if opts.url_encode {
        let mut enc = Bytes::new();
        encode::reencode(&mut enc, &s[1..], query)?;
        return Ok(enc);
    }
    // C checks the separator too, which is never a bad byte.
    if bad_octets(s, opts.allow_space) {
        return Err(bad);
    }
    copy(&s[1..])
}

/// The path (`handle_path`): kept only if it is more than `/` (or, for
/// `file:`, more than nothing), checked, and with dot segments removed
/// unless `path_as_is`.
fn path_part(
    path: &[u8],
    opts: ParseOptions,
    is_file: bool,
) -> Result<Option<Bytes>, UrlErrorKind> {
    let mut encoded = None;
    if !path.is_empty() && opts.url_encode {
        let mut enc = Bytes::new();
        encode::reencode(&mut enc, path, Query::No)?;
        encoded = Some(enc);
    }
    let text = encoded.as_deref().unwrap_or(path);
    if text.len() < 1 + usize::from(!is_file) {
        return Ok(encoded);
    }
    if bad_octets(text, opts.allow_space) {
        return Err(UrlErrorKind::BadPath);
    }
    let kept = match encoded {
        Some(e) => e,
        None => copy(path)?,
    };
    if opts.path_as_is {
        return Ok(Some(kept));
    }
    Ok(Some(path::remove_dot_segments(&kept)?.unwrap_or(kept)))
}

/// A URL the application keeps and may change between transfers, each
/// of which reads it as it starts (`CURLOPT_CURLU`). Every copy is the
/// same URL. It is reached only for the length of one call, so that no
/// borrow of it outlives what it was taken for.
#[derive(Clone, Debug)]
pub struct SharedUrl(TryArc<UrlCell>);

/// What a `SharedUrl` counts: closed, so that the count can be held as a
/// bare pointer without the URL being reached any way but through
/// `SharedUrl`.
#[derive(Debug)]
pub struct UrlCell(Lock<Url>);

impl SharedUrl {
    pub fn new(url: Url) -> Result<SharedUrl, OutOfMemory> {
        Ok(SharedUrl(TryArc::try_new(UrlCell(Lock::new(url)))?))
    }

    /// The count this handle is one of, for an owner that holds the URL
    /// as a bare pointer (`TryArc::into_raw`).
    pub fn into_arc(self) -> TryArc<UrlCell> {
        self.0
    }

    /// The handle `into_arc` gave up.
    pub fn from_arc(arc: TryArc<UrlCell>) -> SharedUrl {
        SharedUrl(arc)
    }

    /// What `f` reads of the URL.
    pub fn with<R>(&self, f: impl FnOnce(&Url) -> R) -> R {
        f(&self.0.0.lock().expect("no panic holds it"))
    }

    /// What `f` makes of the URL, changing it.
    pub fn update<R>(&self, f: impl FnOnce(&mut Url) -> R) -> R {
        f(&mut self.0.0.lock().expect("no panic holds it"))
    }
}

/// `url_sethost`: `host` checked, as given or decoded, and an IPv4 address
/// in any form C reads written as four decimals; with the zone id of a
/// bracketed address, whose host keeps its own text.
fn checked_host(host: Bytes, encoded: bool) -> Result<(Bytes, Option<Bytes>), UrlErrorKind> {
    let bad = |_| UrlErrorKind::BadHostname;
    let plain = if encoded {
        copy(&host)?
    } else {
        encode::decode(&host)?.ok_or(UrlErrorKind::BadHostname)?
    };
    if plain.first() == Some(&b'[') {
        let mut addr = plain;
        let zone = host::ipv6(&mut addr).map_err(bad)?;
        // Set as encoded, it is held as checked: normalized, its zone id
        // apart, as a parsed URL holds it (`url_sethost`).
        return Ok((if encoded { host } else { addr }, zone));
    }
    host::check_name(&plain).map_err(bad)?;
    match host::ipv4(&plain) {
        Some(a) => {
            let mut dotted = Bytes::new();
            host::ipv4_text(&mut dotted, a)?;
            Ok((dotted, None))
        }
        None => Ok((host, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The password is held as a secret, however it came: parsed, set,
    /// copied. What shows a URL shows its length, never its bytes, and
    /// the parts that show it still give it.
    #[test]
    fn a_password_is_held_as_a_secret() {
        let p = ParseOptions::NONE;
        let parsed = Url::parse(b"http://u:hunter2@h/", p).unwrap();
        let mut set = Url::parse(b"http://h/", p).unwrap();
        set.set(Part::Password, Some(b"hunter2"), SetOptions::default())
            .unwrap();
        for url in [&parsed, &set, &parsed.try_clone().unwrap()] {
            let shown = format!("{url:?}");
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("104, 117"), "{shown}");
            assert!(shown.contains("Secret(7 bytes)"), "{shown}");
            let got = url.get(Part::Password, GetOptions::NONE).unwrap();
            assert_eq!(got, b"hunter2");
        }
        assert_eq!(parsed.try_clone().unwrap(), parsed);
    }

    /// Eight bytes at a time finds the first of a byte as one at a time
    /// does: at every position of haystacks up to three words long, with
    /// bytes either side of it in value (which a carry between bytes would
    /// confuse) and a second copy after it.
    #[test]
    fn finds_a_byte_as_one_at_a_time() {
        for needle in [b'#', b'?', 0, 0x80, 0xff] {
            for len in 0..24 {
                for at in 0..=len {
                    for fill in [
                        needle.wrapping_sub(1),
                        needle.wrapping_add(1),
                        needle ^ 0x80,
                    ] {
                        for second in [false, true] {
                            let mut hay = vec![fill; len];
                            if at < len {
                                hay[at] = needle;
                                if second && at + 3 < len {
                                    hay[at + 3] = needle;
                                }
                            }
                            let want = hay.iter().position(|&b| b == needle);
                            assert_eq!(find_byte(&hay, needle), want, "{hay:?} {needle}");
                            let other = needle ^ 0x55;
                            let want = hay.iter().position(|&b| b == needle || b == other);
                            assert_eq!(find_any(&hay, [other, needle]), want, "{hay:?}");
                        }
                    }
                }
            }
        }
    }

    /// What a reader's own buffer is asked for and given.
    #[derive(Debug, Default)]
    struct Measuring {
        asked: Vec<usize>,
        written: usize,
    }

    impl UrlSink for Measuring {
        fn reserve(&mut self, len: usize) -> Result<(), OutOfMemory> {
            self.asked.push(len);
            Ok(())
        }

        fn write(&mut self, bytes: &[u8]) -> Result<(), OutOfMemory> {
            self.written += bytes.len();
            Ok(())
        }
    }

    /// A sink is asked once, for at least what it is given; a part that
    /// nothing changes for exactly that, and for nothing if there is no
    /// such part or no whole URL to write.
    #[test]
    fn a_sink_is_asked_once_for_what_it_is_given() {
        let measure = |u: &Url, what, opts| {
            let mut sink = Measuring::default();
            let res = u.write_part(what, opts, None, &mut sink);
            (res, sink)
        };
        let url = b"http://user:pw@[fe80::1%25eth0]:8080/path?q#f";
        let u = Url::parse(url, ParseOptions::NONE).unwrap();
        let (res, sink) = measure(&u, Part::Url, GetOptions::NONE);
        res.unwrap();
        assert_eq!(sink.written, url.len());
        assert_eq!(sink.asked.len(), 1);
        assert!(sink.asked[0] >= sink.written);
        let (res, sink) = measure(&u, Part::Path, GetOptions::NONE);
        res.unwrap();
        assert_eq!((sink.asked, sink.written), (vec![5], 5));
        let (res, sink) = measure(&u, Part::Options, GetOptions::NONE);
        assert_eq!(res, Err(UrlErrorKind::NoOptions));
        assert!(sink.asked.is_empty());
        let mut hostless = u;
        hostless.set(Part::Host, None, SetOptions::NONE).unwrap();
        let (res, sink) = measure(&hostless, Part::Url, GetOptions::NONE);
        assert_eq!(res, Err(UrlErrorKind::NoHost));
        assert!(sink.asked.is_empty(), "a URL not whole asks for nothing");
        let file = Url::parse(
            b"file:///a/path/longer/than/any/room/for/separators",
            ParseOptions::NONE,
        );
        let (res, sink) = measure(&file.unwrap(), Part::Url, GetOptions::NONE);
        res.unwrap();
        assert!(sink.asked[0] >= sink.written, "{sink:?}");
    }

    /// The room asked for counts what showing the URL adds to its parts,
    /// past what the separators' allowance covers: each login separator
    /// written as `%XX`, and a host written encoded.
    #[test]
    fn a_sink_is_asked_for_what_encoding_adds() {
        let measure = |u: &Url, opts| {
            let mut sink = Measuring::default();
            u.write_part(Part::Url, opts, None, &mut sink).unwrap();
            sink
        };
        // A user of nothing but `;`, which IMAP reads its options after.
        let mut u = Url::parse(b"imap://example.com/", ParseOptions::NONE).unwrap();
        let user = [b';'; 40];
        u.set(Part::User, Some(&user[..]), SetOptions::NONE)
            .unwrap();
        let sink = measure(&u, GetOptions::NONE);
        let shown = "imap://".len() + user.len() * 3 + "@example.com/".len();
        assert_eq!(sink.written, shown);
        assert!(sink.asked[0] >= sink.written, "{sink:?}");
        // Each byte of the host three as it is encoded.
        let host = "\u{e4}".repeat(20);
        let u = Url::parse(format!("http://{host}/").as_bytes(), ParseOptions::NONE).unwrap();
        let encoded = GetOptions {
            url_encode: true,
            ..GetOptions::NONE
        };
        let sink = measure(&u, encoded);
        assert_eq!(sink.written, "http://".len() + host.len() * 3 + 1);
        assert!(sink.asked[0] >= sink.written, "{sink:?}");
    }

    /// A request's target is the path read back encoded, then `?` and the
    /// query read back as given, kept when empty; made at once where the
    /// path needs no encoding. The port is the URL's or its scheme's.
    #[test]
    fn a_request_target_is_its_path_and_query_read_back() {
        let encoded = GetOptions {
            url_encode: true,
            ..GetOptions::NONE
        };
        let as_given = GetOptions {
            get_empty: true,
            ..GetOptions::NONE
        };
        let opts = ParseOptions {
            allow_space: true,
            ..ParseOptions::NONE
        };
        for url in [
            "http://h",
            "http://h/p",
            "http://h/p?",
            "http://h/p?q=1&r",
            "http://h/a b?c d",
            "http://h:8080/%7e?x#f",
            "https://h/?",
        ] {
            let u = Url::parse(url.as_bytes(), opts).unwrap();
            let mut want = u.get(Part::Path, encoded).unwrap();
            if let Ok(q) = u.get(Part::Query, as_given) {
                want.push(b'?');
                want.extend_from_slice(&q);
            }
            let target = u.request_target().unwrap();
            assert_eq!(target, want, "{url}");
            if !url.contains(' ') {
                assert_eq!(target.capacity(), target.len(), "{url}");
            }
            let port = u.get(
                Part::Port,
                GetOptions {
                    default_port: true,
                    ..GetOptions::NONE
                },
            );
            let port = port.map(|p| std::str::from_utf8(&p).unwrap().parse().unwrap());
            assert_eq!(u.port_or_default(), port.ok(), "{url}");
        }
    }

    /// The limit on a whole URL is on what has been written so far and the
    /// piece to come, together: a URL well under it is written whole.
    #[test]
    fn a_long_url_under_the_limit_is_written_whole() {
        let url = format!("http://h/{}", "a".repeat(MAX_INPUT / 2));
        let u = Url::parse(url.as_bytes(), ParseOptions::NONE).unwrap();
        assert_eq!(u.get(Part::Url, GetOptions::NONE).unwrap(), url.as_bytes());
    }

    /// The C code of `kind`.
    fn code(kind: UrlErrorKind) -> usize {
        1 + UrlErrorKind::ALL
            .iter()
            .position(|&k| k == kind)
            .expect("every kind is listed")
    }

    /// The parts of `u` as lib1560's `checkparts` prints them. C prints
    /// into 256 bytes; no row is that long, and one that were would fail
    /// here rather than compare truncated.
    fn checkparts(u: &Url, opts: GetOptions) -> Vec<u8> {
        let parts = [
            Part::Scheme,
            Part::User,
            Part::Password,
            Part::Options,
            Part::Host,
            Part::Port,
            Part::Path,
            Part::Query,
            Part::Fragment,
        ];
        let mut out = Vec::new();
        for (i, part) in parts.into_iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b" | ");
            }
            match u.get(part, opts) {
                Ok(p) => {
                    out.extend_from_slice(&p);
                    if part == Part::Host
                        && p.first() == Some(&b'[')
                        && let Ok(z) = u.get(Part::ZoneId, opts)
                    {
                        out.push(b' ');
                        out.extend_from_slice(&z);
                    }
                }
                Err(e) => out.extend_from_slice(format!("[{}]", code(e)).as_bytes()),
            }
        }
        out
    }

    /// A URL that is refused, whole or relative, leaves the one it was
    /// to replace with every part it had (`parseurl_and_replace` frees
    /// the old one only once the new one parsed).
    #[test]
    fn a_refused_url_leaves_the_one_it_was_to_replace() {
        let whole = b"https://user:secret@example.com:8443/a/b?q=1#frag";
        let mut u = Url::parse(whole, ParseOptions::NONE).unwrap();
        // Refused at the port, with the scheme and the credentials read.
        for bad in [&b"http://other:pw@h:99999/x?y#z"[..], b"//h:99999/x"] {
            assert!(u.set(Part::Url, Some(bad), SetOptions::NONE).is_err());
            assert_eq!(u, Url::parse(whole, ParseOptions::NONE).unwrap());
            assert_eq!(u.get(Part::Url, GetOptions::NONE).unwrap(), whole);
        }
        // One that is not whole, which a URL replaces rather than joins.
        let mut part = Url::default();
        part.set(Part::Path, Some(b"/only"), SetOptions::NONE)
            .unwrap();
        assert!(
            part.set(Part::Url, Some(b"http://h:99999/"), SetOptions::NONE)
                .is_err()
        );
        assert_eq!(part.get(Part::Path, GetOptions::NONE).unwrap(), b"/only");
        assert_eq!(
            part.get(Part::Host, GetOptions::NONE),
            Err(UrlErrorKind::NoHost)
        );
        assert_eq!(
            part.get(Part::Scheme, GetOptions::NONE),
            Err(UrlErrorKind::NoScheme)
        );
    }

    fn show(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }

    /// lib1560's `get_parts`: every row's parts, or its error.
    #[test]
    fn lib1560_get_parts() {
        let mut failed = Vec::new();
        for case in c_tests::PARTS {
            let got = Url::parse(case.url, case.parse).map(|u| checkparts(&u, case.get));
            let ok = match (&got, case.code) {
                (Ok(parts), None) => parts == case.expect,
                (Err(e), Some(c)) => *e == c,
                _ => false,
            };
            if !ok {
                failed.push(format!(
                    "{:?}: got {:?}, C {:?}",
                    show(case.url),
                    got.map(|p| show(&p)),
                    case.code.ok_or_else(|| show(case.expect))
                ));
            }
        }
        assert!(
            failed.is_empty(),
            "{} of {} rows differ:\n{}",
            failed.len(),
            c_tests::PARTS.len(),
            failed.join("\n")
        );
    }

    /// lib1560's `get_url`: every row's URL, or its error.
    #[test]
    fn lib1560_get_url() {
        let mut failed = Vec::new();
        for case in c_tests::URLS {
            let got = Url::parse(case.url, case.parse).and_then(|u| u.get(Part::Url, case.get));
            let ok = match (&got, case.code) {
                (Ok(url), None) => url == case.expect,
                (Err(e), Some(c)) => *e == c,
                _ => false,
            };
            if !ok {
                failed.push(format!(
                    "{:?}: got {:?}, C {:?}",
                    show(case.url),
                    got.map(|p| show(&p)),
                    case.code.ok_or_else(|| show(case.expect))
                ));
            }
        }
        assert!(
            failed.is_empty(),
            "{} of {} rows differ:\n{}",
            failed.len(),
            c_tests::URLS.len(),
            failed.join("\n")
        );
    }

    /// lib1560's `updateurl`: each `part=value,` of `cmds` set in turn,
    /// `NULL` clearing the part and `""` setting it empty; the first error.
    fn updateurl(u: &mut Url, cmds: &[u8], opts: SetOptions) -> Result<(), UrlErrorKind> {
        let mut rest = cmds;
        // A command counts only with its comma, as C reads them.
        while let Some(comma) = rest.iter().position(|&b| b == b',') {
            let cmd = &rest[..comma];
            rest = &rest[comma + 1..];
            // `sscanf("%79[^=]=%79[^,]")`: both sides not empty.
            let Some(eq) = cmd.iter().position(|&b| b == b'=') else {
                continue;
            };
            let (name, value) = (&cmd[..eq], &cmd[eq + 1..]);
            if name.is_empty() || value.is_empty() {
                continue;
            }
            assert!(name.len() < 80 && value.len() < 80, "C reads at most 79");
            let part = match name {
                b"url" => Part::Url,
                b"scheme" => Part::Scheme,
                b"user" => Part::User,
                b"password" => Part::Password,
                b"options" => Part::Options,
                b"host" => Part::Host,
                b"port" => Part::Port,
                b"path" => Part::Path,
                b"query" => Part::Query,
                b"fragment" => Part::Fragment,
                b"zoneid" => Part::ZoneId,
                other => panic!("unknown part {}", show(other)),
            };
            let value = match value {
                b"NULL" => None,
                b"\"\"" => Some(&b""[..]),
                v => Some(v),
            };
            u.set(part, value, opts)?;
        }
        Ok(())
    }

    /// lib1560's `set_url`: a URL, relative or not, set on one.
    #[test]
    fn lib1560_set_url() {
        let mut failed = Vec::new();
        for case in c_tests::REDIRECTS {
            let mut u = Url::default();
            let got = match u.set(Part::Url, Some(case.url), case.url_flags) {
                Ok(()) => u
                    .set(Part::Url, Some(case.rel), case.set_flags)
                    .and_then(|()| {
                        let get_empty = GetOptions {
                            get_empty: true,
                            ..GetOptions::NONE
                        };
                        u.get(Part::Url, get_empty)
                    }),
                Err(e) if Some(e) == case.code => continue,
                Err(e) => Err(e),
            };
            if got.as_deref() != Ok(case.expect) {
                failed.push(format!(
                    "{:?} + {:?}: got {:?}, C {:?}",
                    show(case.url),
                    show(case.rel),
                    got.map(|p| show(&p)),
                    show(case.expect)
                ));
            }
        }
        assert!(
            failed.is_empty(),
            "{} rows differ:\n{}",
            failed.len(),
            failed.join("\n")
        );
    }

    /// lib1560's `set_parts` and `setget_parts`: parts set on a URL, and
    /// the URL or the parts got back.
    #[test]
    fn lib1560_set_parts() {
        let mut failed = Vec::new();
        let tables = [(c_tests::SET_PARTS, false), (c_tests::SETGET_PARTS, true)];
        for (case, parts) in tables
            .iter()
            .flat_map(|(t, p)| t.iter().map(move |c| (c, *p)))
        {
            let mut u = Url::default();
            let set = match case.url {
                Some(url) => u.set(Part::Url, Some(url), case.url_flags),
                None => Ok(()),
            };
            let got = match set {
                Err(e) if Some(e) == case.url_code => continue,
                Err(e) => Err(e),
                Ok(()) => match updateurl(&mut u, case.cmds, case.set_flags) {
                    Err(e) if Some(e) == case.code => continue,
                    Err(e) => Err(e),
                    Ok(()) if parts => Ok(checkparts(&u, case.get)),
                    Ok(()) => u.get(Part::Url, GetOptions::NONE),
                },
            };
            let ok = case.code.is_none() && got.as_deref() == Ok(case.expect);
            if !ok {
                failed.push(format!(
                    "{:?} with {:?}: got {:?}, C {:?}",
                    case.url.map(show),
                    show(case.cmds),
                    got.map(|p| show(&p)),
                    case.code.ok_or_else(|| show(case.expect))
                ));
            }
        }
        assert!(
            failed.is_empty(),
            "{} rows differ:\n{}",
            failed.len(),
            failed.join("\n")
        );
    }

    /// lib1560's `append`: a query appended to a URL's.
    #[test]
    fn lib1560_append() {
        for case in c_tests::APPENDS {
            let mut u = Url::default();
            u.set(Part::Url, Some(case.url), case.url_flags).unwrap();
            let set = u.set(Part::Query, Some(case.query), case.set_flags);
            assert_eq!(set.err(), case.code, "{}", show(case.url));
            if case.code.is_none() {
                let got = u.get(Part::Url, GetOptions::NONE).unwrap();
                assert_eq!(show(&got), show(case.expect), "{}", show(case.url));
            }
        }
    }

    /// lib1560's `clear_url`: every part gone with the URL cleared.
    #[test]
    fn lib1560_clear_url() {
        let mut u = Url::default();
        for c in c_tests::CLEARS {
            u.set(c.part, Some(c.value), SetOptions::NONE).unwrap();
            u.set(Part::Url, None, SetOptions::NONE).unwrap();
            let got = u.get(c.part, GetOptions::NONE);
            assert_eq!(got.as_ref().err().copied(), c.code, "{:?}", c.part);
            if let (Ok(got), Some(expect)) = (got, c.expect) {
                assert_eq!(got, expect, "{:?}", c.part);
            }
        }
    }

    /// The scheme read without a copy is what `get` reads back, given or
    /// guessed, asked for given or not, and none.
    #[test]
    fn the_scheme_held_is_the_scheme_read() {
        let guess = ParseOptions {
            guess_scheme: true,
            ..ParseOptions::NONE
        };
        let given = Url::parse(b"HTTPS://example.com/", guess).unwrap();
        let guessed = Url::parse(b"ftp.example.com/", guess).unwrap();
        for u in [&given, &guessed, &Url::default()] {
            for no_guess in [false, true] {
                let opts = GetOptions {
                    no_guess_scheme: no_guess,
                    ..GetOptions::NONE
                };
                let read = u.get(Part::Scheme, opts);
                assert_eq!(u.scheme_name(no_guess).map(<[u8]>::to_vec), read);
            }
        }
        assert_eq!(given.scheme_name(true), Ok(&b"https"[..]));
        assert_eq!(guessed.scheme_name(false), Ok(&b"ftp"[..]));
        assert_eq!(guessed.scheme_name(true), Err(UrlErrorKind::NoScheme));
        assert_eq!(
            Url::default().scheme_name(false),
            Err(UrlErrorKind::NoScheme)
        );
    }

    /// lib1560's `get_nothing` and `scopeid`, and what C gives where its
    /// tables do not look.
    #[test]
    fn sets_parts_as_c_does() {
        let none = SetOptions::NONE;
        let g = GetOptions::NONE;
        let u = Url::default();
        for (part, missing) in [
            (Part::Scheme, UrlErrorKind::NoScheme),
            (Part::Host, UrlErrorKind::NoHost),
            (Part::User, UrlErrorKind::NoUser),
            (Part::Password, UrlErrorKind::NoPassword),
            (Part::Options, UrlErrorKind::NoOptions),
            (Part::Query, UrlErrorKind::NoQuery),
            (Part::Fragment, UrlErrorKind::NoFragment),
            (Part::ZoneId, UrlErrorKind::NoZoneid),
        ] {
            assert_eq!(u.get(part, g), Err(missing), "{part:?}");
        }
        assert_eq!(u.get(Part::Path, g).unwrap(), b"/");

        let mut u = Url::default();
        let zoned = b"https://[fe80::20c:29ff:fe9c:409b%25eth0]/hello.html";
        u.set(Part::Url, Some(zoned), none).unwrap();
        u.set(Part::Host, Some(b"[::1]"), none).unwrap();
        assert_eq!(u.get(Part::ZoneId, g), Err(UrlErrorKind::NoZoneid));
        assert_eq!(
            show(&u.get(Part::Url, g).unwrap()),
            "https://[::1]/hello.html"
        );
        u.set(Part::ZoneId, Some(b"eth1"), none).unwrap();
        u.set(Part::Host, Some(b"example.com"), none).unwrap();
        assert_eq!(u.get(Part::ZoneId, g), Err(UrlErrorKind::NoZoneid));
        u.set(Part::Host, Some(b"[fe80::20c:29ff:fe9c:409b%25eth0]"), none)
            .unwrap();
        assert_eq!(u.get(Part::ZoneId, g).unwrap(), b"eth0");
        // The host is held without its zone, which goes once.
        assert_eq!(
            show(&u.get(Part::Url, g).unwrap()),
            "https://[fe80::20c:29ff:fe9c:409b%25eth0]/hello.html"
        );
        // A host refused leaves the one there, its zone with it.
        for refused in [&b"bad host"[..], b"[::1", b""] {
            let set = u.set(Part::Host, Some(refused), none);
            assert_eq!(set, Err(UrlErrorKind::BadHostname));
            assert_eq!(u.get(Part::ZoneId, g).unwrap(), b"eth0");
        }
        u.set(Part::ZoneId, Some(b"clown"), none).unwrap();
        assert_eq!(u.get(Part::ZoneId, g).unwrap(), b"clown");

        // An IPv4 address in any form is written in decimal.
        u.set(Part::Host, Some(b"0x7f.1"), none).unwrap();
        assert_eq!(u.get(Part::Host, g).unwrap(), b"127.0.0.1");
        // A port set alone: digits only, at most 65535.
        assert_eq!(u.set(Part::Port, Some(b"00080"), none), Ok(()));
        assert_eq!(u.get(Part::Port, g).unwrap(), b"80");
        for bad in [&b""[..], b"65536", b"8o", b" 80", b"+80"] {
            assert_eq!(
                u.set(Part::Port, Some(bad), none),
                Err(UrlErrorKind::BadPortNumber),
                "{}",
                show(bad)
            );
        }
        // A scheme set alone must be built, unless any is allowed.
        let any = SetOptions {
            parse: ParseOptions {
                non_support_scheme: true,
                ..ParseOptions::NONE
            },
            ..none
        };
        assert_eq!(
            u.set(Part::Scheme, Some(b"socks5"), none),
            Err(UrlErrorKind::UnsupportedScheme)
        );
        assert_eq!(u.set(Part::Scheme, Some(b"socks5"), any), Ok(()));
        assert_eq!(u.set(Part::Scheme, Some(b"x-y.z+1"), any), Ok(()));
        for bad in [&b"1x"[..], b"x_y", b"", &[b'a'; 41][..]] {
            assert_eq!(
                u.set(Part::Scheme, Some(bad), any),
                Err(UrlErrorKind::BadScheme),
                "{}",
                show(bad)
            );
        }
        assert_eq!(u.set(Part::Scheme, Some(b"HTTP"), none), Ok(()));
        assert_eq!(u.get(Part::Scheme, g).unwrap(), b"HTTP", "as given");

        // A part set empty with encoding is missing, its separator kept.
        let encode = SetOptions {
            parse: ParseOptions {
                url_encode: true,
                ..ParseOptions::NONE
            },
            ..none
        };
        let get_empty = GetOptions {
            get_empty: true,
            ..g
        };
        let mut u = Url::parse(b"http://h/p?q#f", ParseOptions::NONE).unwrap();
        u.set(Part::Query, Some(b""), encode).unwrap();
        u.set(Part::Fragment, Some(b""), encode).unwrap();
        u.set(Part::User, Some(b""), encode).unwrap();
        assert_eq!(u.get(Part::Query, get_empty), Err(UrlErrorKind::NoQuery));
        assert_eq!(u.get(Part::Fragment, get_empty).unwrap(), b"");
        assert_eq!(u.get(Part::User, g), Err(UrlErrorKind::NoUser));
        assert_eq!(show(&u.get(Part::Url, get_empty).unwrap()), "http://h/p?#");
        assert_eq!(show(&u.get(Part::Url, g).unwrap()), "http://h/p");
        // Without, it is there and empty: a fragment shows its `#`.
        u.set(Part::Fragment, Some(b""), none).unwrap();
        assert_eq!(u.get(Part::Fragment, g).unwrap(), b"");
        assert_eq!(show(&u.get(Part::Url, g).unwrap()), "http://h/p#");

        // A file: URL without a path has `/` for it.
        let mut u = Url::parse(b"http://h", ParseOptions::NONE).unwrap();
        u.set(Part::Scheme, Some(b"FILE"), none).unwrap();
        assert_eq!(show(&u.get(Part::Url, g).unwrap()), "file:///");

        // No IDN library: a conversion that would happen fails.
        let puny = GetOptions {
            punycode: true,
            ..g
        };
        let idn = GetOptions {
            puny2idn: true,
            ..g
        };
        let u = Url::parse("http://räksmörgås.se/".as_bytes(), ParseOptions::NONE).unwrap();
        assert_eq!(u.get(Part::Host, puny), Err(UrlErrorKind::LacksIdn));
        assert_eq!(u.get(Part::Url, puny), Err(UrlErrorKind::LacksIdn));
        assert!(u.get(Part::Host, idn).is_ok(), "nothing to decode");
        let u = Url::parse(b"http://xn--rksmrgs-5wao1o.se/", ParseOptions::NONE).unwrap();
        assert!(u.get(Part::Url, puny).is_ok(), "already ASCII");
        assert_eq!(u.get(Part::Host, idn), Err(UrlErrorKind::LacksIdn));
        let copy = u.try_clone().unwrap();
        assert_eq!(copy, u);

        // A relative URL is resolved against this one as those options
        // read it, its host converted (`set_url`).
        let relative = |url: &[u8], get, idn| {
            let mut u = Url::parse(url, ParseOptions::NONE).unwrap();
            let opts = SetOptions { get, ..none };
            u.set_with(Part::Url, Some(b"../q"), opts, idn)
                .map(|()| show(&u.get(Part::Url, g).unwrap()))
        };
        let lib: Option<&dyn crate::idn::Idn> = Some(&crate::idn::FakeIdn);
        assert_eq!(
            relative("http://åäö.test/a/b".as_bytes(), puny, lib),
            Ok("http://xn--4cab6c.test/q".into())
        );
        assert_eq!(
            relative(b"http://xn--4cab6c.test/a/b", idn, lib),
            Ok("http://åäö.test/q".into())
        );
        assert_eq!(
            relative(b"http://h/a/b", idn, None),
            Err(UrlErrorKind::BadScheme),
            "not read back, so no URL to be relative to"
        );

        // With one, the host converts either way, in the part and in the
        // whole URL; a name that does not convert is a bad host name
        // (`host_decode`, `host_encode`).
        let fake: Option<&dyn crate::idn::Idn> = Some(&crate::idn::FakeIdn);
        let u = Url::parse("http://åäö.test/p".as_bytes(), ParseOptions::NONE).unwrap();
        let got = |what, opts| u.get_with(what, opts, fake).map(|v| show(&v));
        assert_eq!(got(Part::Host, puny), Ok("xn--4cab6c.test".into()));
        assert_eq!(got(Part::Url, puny), Ok("http://xn--4cab6c.test/p".into()));
        assert_eq!(got(Part::Host, idn), Ok("åäö.test".into()), "not ASCII");
        let u = Url::parse(b"http://xn--4cab6c.test/p", ParseOptions::NONE).unwrap();
        let got = |what, opts| u.get_with(what, opts, fake).map(|v| show(&v));
        assert_eq!(got(Part::Host, idn), Ok("åäö.test".into()));
        assert_eq!(got(Part::Url, idn), Ok("http://åäö.test/p".into()));
        assert_eq!(got(Part::Host, puny), Ok("xn--4cab6c.test".into()), "ASCII");
        let u = Url::parse("http://unknown-å.test/".as_bytes(), ParseOptions::NONE).unwrap();
        assert_eq!(
            u.get_with(Part::Host, puny, fake),
            Err(UrlErrorKind::BadHostname)
        );
        // Nor does one whose punycode is no host name: a fullwidth `@` or
        // `/` maps to the delimiter itself; a fullwidth stop is a dot
        // (lib1560's `set_idn_url`).
        for (name, ok) in [
            ("https://trusted.example\u{ff20}evil.example/", None),
            ("https://bad\u{ff0f}host.example/", None),
            (
                "https://bad\u{ff0e}host.example/",
                Some("https://bad.host.example/"),
            ),
        ] {
            let u = Url::parse(name.as_bytes(), ParseOptions::NONE).unwrap();
            let got = u.get_with(Part::Url, puny, fake).map(|v| show(&v));
            let host = u.get_with(Part::Host, puny, fake).map(|v| show(&v));
            match ok {
                Some(url) => assert_eq!(got, Ok(url.into()), "{name}"),
                None => {
                    assert_eq!(got, Err(UrlErrorKind::BadHostname), "{name}");
                    assert_eq!(host, Err(UrlErrorKind::BadHostname), "{name}");
                }
            }
        }

        // A relative URL resolved against a base read with the flags
        // given: the default port is written into the result.
        let default_port = SetOptions {
            get: GetOptions {
                default_port: true,
                ..g
            },
            ..none
        };
        let mut u = Url::parse(b"http://h/a/b", ParseOptions::NONE).unwrap();
        u.set(Part::Url, Some(b"c d?e f"), default_port).unwrap();
        assert_eq!(
            show(&u.get(Part::Url, g).unwrap()),
            "http://h:80/a/c%20d?e+f"
        );
        // A new host is taken as it is, the rest encoded.
        u.set(Part::Url, Some(b"//other/x y"), none).unwrap();
        assert_eq!(show(&u.get(Part::Url, g).unwrap()), "http://other/x%20y");
        assert_eq!(
            u.set(Part::Url, Some(b"//bad host/x y"), none),
            Err(UrlErrorKind::BadHostname)
        );
    }

    /// unit1620's login strings, read from its source: each split into
    /// user, password and options as `Curl_parse_login_details` splits
    /// it, read here as a URL's login, of a scheme that takes options.
    /// Its handle checks are the shim's `unit1620_handles`.
    #[test]
    fn unit1620_login_details() {
        let calls = crate::c_source::calls("tests/unit/unit1620.c", "t1620_parse");
        assert_eq!(calls.len(), 14, "the calls were read");
        for call in calls {
            let [login, user, password, options] = &call[..] else {
                panic!("{call:?}")
            };
            let mut url = Url::parse(b"imap://host/", ParseOptions::NONE).unwrap();
            let auth = [login.str(), b"@host"].concat();
            assert_eq!(
                url.parse_login(&auth, ParseOptions::NONE),
                Ok(login.str().len() + 1)
            );
            let got = [
                url.user.as_deref(),
                url.password.as_ref().map(Secret::bytes),
                url.options.as_deref(),
            ];
            let want = [user.bytes(), password.bytes(), options.bytes()];
            assert_eq!(got, want, "{}", show(login.str()));
        }
    }

    /// unit1675's `urlencode_str` table, read from its source: each
    /// string re-encoded, relative or after a host copied as it is, in
    /// or out of a query.
    #[test]
    fn unit1675_urlencode() {
        let rows = crate::c_source::table("tests/unit/unit1675.c", "urlencode_test tests[]", |c| {
            panic!("{c}")
        });
        assert!(rows.len() > 20, "the table was read");
        for row in rows {
            let [input, relative, query, out] = row.group() else {
                panic!("{row:?}")
            };
            let relative = match relative.word() {
                "TRUE" => true,
                "FALSE" => false,
                other => panic!("{other}"),
            };
            let query = match query.word() {
                "QUERY_NO" => Query::No,
                "QUERY_YES" => Query::Yes,
                "QUERY_NOT_YET" => Query::NotYet,
                other => panic!("{other}"),
            };
            let mut got = Bytes::new();
            urlencode(&mut got, input.str(), relative, query).unwrap();
            assert_eq!(
                show(&got),
                show(out.str()),
                "{} {query:?}",
                show(input.str())
            );
        }
    }

    /// unit1675's `parse_file` table, read from its source, its Windows
    /// rows on Windows: each `file:` URL's path, or its refusal.
    #[test]
    fn unit1675_parse_file() {
        let rows = crate::c_source::table("tests/unit/unit1675.c", "file_test tests[]", |c| {
            assert_eq!(c, "defined(_WIN32)");
            cfg!(windows)
        });
        assert!(rows.len() >= 7, "the table was read");
        for row in rows {
            let [input, path, fine] = row.group() else {
                panic!("{row:?}")
            };
            let got = Url::default().parse_file(input.str()).map(show);
            match fine.word() {
                "TRUE" => assert_eq!(got, Ok(show(path.str())), "{}", show(input.str())),
                "FALSE" => assert!(got.is_err(), "{}: {got:?}", show(input.str())),
                other => panic!("{other}"),
            }
        }
    }

    /// unit1675's `parse_hostname_login` table, read from its source: a
    /// URL holding a user, password and options, of the scheme given or
    /// none, takes an authority's login, keeping a password or options
    /// it does not give, and clearing all three without one or with one
    /// refused; where the host starts.
    #[test]
    fn unit1675_parse_hostname_login() {
        let rows = crate::c_source::table("tests/unit/unit1675.c", "struct test tests[]", |c| {
            panic!("{c}")
        });
        assert_eq!(rows.len(), 5, "the table was read");
        let held = |s: &[u8]| Some(s.to_vec());
        for row in rows {
            let [code, input, scheme, flags, user, password, options, offset] = row.group() else {
                panic!("{row:?}")
            };
            let mut url = Url {
                scheme: scheme.bytes().map(|name| Scheme {
                    name: SchemeName::exact(name).unwrap(),
                    guessed: false,
                }),
                user: held(b"u"),
                password: Some(Secret::joined(&[b"p"]).unwrap()),
                options: held(b"o"),
                ..Url::default()
            };
            let opts = ParseOptions {
                disallow_user: match flags.word() {
                    "0" => false,
                    "CURLU_DISALLOW_USER" => true,
                    other => panic!("{other}"),
                },
                ..ParseOptions::NONE
            };
            let want = match code.word() {
                "CURLUE_OK" => Ok(usize::try_from(offset.int()).unwrap()),
                "CURLUE_USER_NOT_ALLOWED" => Err(UrlErrorKind::UserNotAllowed),
                other => panic!("{other}"),
            };
            let name = show(input.str());
            assert_eq!(url.parse_login(input.str(), opts), want, "{name}");
            let got = [
                url.user.as_deref(),
                url.password.as_ref().map(Secret::bytes),
                url.options.as_deref(),
            ];
            let want = [user.bytes(), password.bytes(), options.bytes()];
            assert_eq!(got, want, "{name}");
        }
    }

    /// unit1675's hosts, read from its source, set as a whole URL and as
    /// a host alone: an IPv4 address in any of its forms comes back the
    /// same, dotted, either way. Its table of `Curl_url_same_origin` has
    /// no counterpart: the rewrite compares origins as peers, a pushed
    /// URL's against its request's (`Request::pushed_url`), not two URL
    /// handles.
    #[test]
    fn unit1675_host_parity() {
        let rows = crate::c_source::table("tests/unit/unit1675.c", "host_test tests[]", |c| {
            panic!("{c}")
        });
        assert!(rows.len() > 10, "the table was read");
        for row in rows {
            let [host, out] = row.group() else {
                panic!("{row:?}")
            };
            let host = host.str();
            let url = Url::parse(&[b"http://", host, b"/"].concat(), ParseOptions::NONE).unwrap();
            let mut alone = Url::default();
            alone
                .set(Part::Scheme, Some(b"http"), SetOptions::NONE)
                .unwrap();
            alone.set(Part::Host, Some(host), SetOptions::NONE).unwrap();
            for u in [url, alone] {
                let got = u.get(Part::Host, GetOptions::NONE).unwrap();
                assert_eq!(show(&got), show(out.str()), "{}", show(host));
            }
        }
    }

    /// unit1627's schemes, read from its source: each it knows, in any
    /// case, found and named in lowercase; each it does not, not found.
    #[test]
    fn unit1627_schemes() {
        let okay = crate::c_source::table("tests/unit/unit1627.c", "okay[]", |c| panic!("{c}"));
        assert!(okay.len() > 70, "okay was read");
        for name in &okay {
            let name = name.str();
            let k = known(name).unwrap_or_else(|| panic!("{}", show(name)));
            assert_eq!(
                k.name.as_bytes(),
                name.to_ascii_lowercase(),
                "{}",
                show(name)
            );
            assert!(is_known_scheme(&name.to_ascii_lowercase()));
        }
        let bad = crate::c_source::table("tests/unit/unit1627.c", "notokay[]", |c| panic!("{c}"));
        assert!(bad.len() > 100, "notokay was read");
        for name in &bad {
            let name = name.str();
            assert!(known(name).is_none(), "{}", show(name));
            assert!(!is_known_scheme(&name.to_ascii_lowercase()));
        }
        // Nor a name with a zero byte in it.
        assert!(known(b"http").is_some_and(|k| k.name == "http"));
        assert!(known(b"http\0").is_none());
    }

    /// unit1653: the port taken off a host, an IPv6 address's after its
    /// `]` (what is inside it is not looked at here), none where there is
    /// no port or only a `:` in a URL with a scheme, and an error for
    /// anything else after it. Its hosts, whether each URL has a scheme,
    /// and what it expects of each are read from its source: whether
    /// `parse_port` succeeds (with what code for its last row), and the
    /// port the URL then has or that it has none. Where C checks only
    /// success, the port is the digits after the `]:`, or none.
    #[test]
    fn unit1653_ports() {
        const SRC: &str = "tests/unit/unit1653.c";
        let no = |c: &str| panic!("{c}");
        let hosts = crate::c_source::every_call(SRC, "curlx_strdup", no);
        let schemes = crate::c_source::every_call(SRC, "my_parse_port", no);
        // Per host: the result `parse_port` is expected to give, and
        // then what the URL's port is checked to be.
        let mut expected: Vec<(String, Option<Option<u16>>)> = Vec::new();
        for check in crate::c_source::every_call(SRC, "fail_unless", no) {
            let (expr, what) = (check[0].word(), check[1].str());
            if what.starts_with(b"parse_port") {
                expected.push((expr.to_owned(), None));
            } else if what == b"curl_url_get portnum returned something" {
                expected.last_mut().unwrap().1 = Some(None);
            } else if let Some(n) = expr.strip_prefix("portnum && !strcmp(portnum, \"") {
                let n = n.strip_suffix("\")").unwrap().parse().unwrap();
                expected.last_mut().unwrap().1 = Some(Some(n));
            }
        }
        assert_eq!(hosts.len(), 12);
        assert_eq!(schemes.len(), hosts.len());
        assert_eq!(expected.len(), hosts.len());
        for ((host, scheme), (result, port)) in hosts.iter().zip(&schemes).zip(&expected) {
            let host = host[0].str();
            let has_scheme = match scheme[2].word() {
                "TRUE" => true,
                "FALSE" => false,
                other => panic!("{other}"),
            };
            let show = String::from_utf8_lossy(host);
            let mut h = host.to_vec();
            let got = parse_port(&mut h, has_scheme);
            match result.as_str() {
                "ret == CURLUE_OK" => {
                    let digits = show.rsplit_once("]:").map(|(_, p)| p).unwrap_or("");
                    let own = digits.parse().ok();
                    let want = port.unwrap_or(own);
                    assert_eq!(want, own, "{show}");
                    assert_eq!(got, Ok(want), "{show}");
                    if want.is_some() {
                        assert_eq!(h, host[..show.rfind(':').unwrap()], "{show}");
                    }
                }
                "ret != CURLUE_OK" => assert!(got.is_err(), "{show}: {got:?}"),
                "ret == CURLUE_BAD_PORT_NUMBER" => {
                    assert_eq!(got, Err(UrlErrorKind::BadPortNumber), "{show}")
                }
                other => panic!("{other}"),
            }
        }
    }

    /// unit1395: dot segments removed as `dedotdotify` removes them.
    #[test]
    fn unit1395_dot_segments() {
        for &(input, expect) in c_tests::DOT_SEGMENTS {
            let got = path::remove_dot_segments(input).unwrap();
            assert_eq!(got.as_deref(), expect, "{:?}", show(input));
        }
    }

    /// Branches lib1560 does not reach, with what C's `curl_url_get` gives.
    #[test]
    fn branches_as_c_takes_them() {
        let get = |url: &str, part, parse, get| {
            Url::parse(url.as_bytes(), parse)
                .and_then(|u| u.get(part, get))
                .map(|b| show(&b))
        };
        let none = (ParseOptions::NONE, GetOptions::NONE);
        let (p, g) = none;
        assert_eq!(
            get("imap://user;@host/", Part::Options, p, g),
            Err(UrlErrorKind::NoOptions)
        );
        assert_eq!(
            get("imap://user;@host/", Part::Url, p, g).as_deref(),
            Ok("imap://user@host/")
        );
        assert_eq!(
            get("imap://user;x@host/", Part::Options, p, g).as_deref(),
            Ok("x")
        );
        let zone = format!("http://[fe80::1%25{}]/", "a".repeat(15));
        assert_eq!(
            get(&zone, Part::ZoneId, p, g).as_deref(),
            Ok(&"a".repeat(15)[..])
        );
        let zone = format!("http://[fe80::1%25{}]/", "a".repeat(16));
        assert_eq!(get(&zone, Part::ZoneId, p, g), Err(UrlErrorKind::BadIpv6));
        for drive in [
            "file:///c:/foo",
            "file://c:/foo",
            "file:/c:/foo",
            "file:///c|/foo",
        ] {
            // Windows takes the drive, its slash before it dropped.
            #[cfg(unix)]
            let want = Err(UrlErrorKind::BadFileUrl);
            #[cfg(windows)]
            let want = Ok(format!("file://{}", &drive[drive.len() - 6..]));
            assert_eq!(get(drive, Part::Url, p, g), want, "{drive}");
        }
        assert_eq!(
            get("file:c:/foo", Part::Url, p, g),
            Err(UrlErrorKind::BadFileUrl)
        );
        assert_eq!(
            get("file:///cc:/foo", Part::Path, p, g).as_deref(),
            Ok("/cc:/foo")
        );
        for local in ["file://localhost/a", "file://LocalHost/a"] {
            assert_eq!(get(local, Part::Url, p, g).as_deref(), Ok("file:///a"));
        }
        assert_eq!(
            get("file://localhostx/a", Part::Url, p, g),
            Err(UrlErrorKind::BadFileUrl)
        );
        // Parts C lets an application set one at a time.
        let mut u = Url::parse(b"http://h/", p).unwrap();
        u.password = Some(Secret::joined(&[b"pw"]).unwrap());
        assert_eq!(show(&u.get(Part::Url, g).unwrap()), "http://:pw@h/");
        let mut u = Url::parse(b"imap://h/", p).unwrap();
        u.options = Some(copy(b"opt").unwrap());
        assert_eq!(show(&u.get(Part::Url, g).unwrap()), "imap://;opt@h/");
        let mut u = Url::parse(b"http://h/", p).unwrap();
        u.scheme = None;
        assert_eq!(u.get(Part::Url, g), Err(UrlErrorKind::NoScheme));
        let default_scheme = GetOptions {
            default_scheme: true,
            ..GetOptions::NONE
        };
        assert_eq!(
            show(&u.get(Part::Url, default_scheme).unwrap()),
            "https://h/"
        );
        // The input limit, inclusive.
        let long = |n: usize| format!("http://h/{}", "a".repeat(n - 9));
        assert!(get(&long(MAX_INPUT), Part::Path, p, g).is_ok());
        assert_eq!(
            get(&long(MAX_INPUT + 1), Part::Path, p, g),
            Err(UrlErrorKind::MalformedInput)
        );
        assert_eq!(
            get("http://h/\0", Part::Path, p, g),
            Err(UrlErrorKind::MalformedInput)
        );
        let default_port = GetOptions {
            default_port: true,
            ..GetOptions::NONE
        };
        let no_default_port = GetOptions {
            no_default_port: true,
            ..GetOptions::NONE
        };
        let any_scheme = ParseOptions {
            non_support_scheme: true,
            ..ParseOptions::NONE
        };
        assert_eq!(
            get("http://h/", Part::Url, p, default_port).as_deref(),
            Ok("http://h:80/")
        );
        assert_eq!(
            get("foo://h/", Part::Url, any_scheme, default_port).as_deref(),
            Ok("foo://h/")
        );
        assert_eq!(
            get("http://h:80/", Part::Url, p, no_default_port).as_deref(),
            Ok("http://h/")
        );
    }

    #[test]
    fn parses_the_milestone_urls() {
        let guess = ParseOptions {
            guess_scheme: true,
            non_support_scheme: true,
            ..ParseOptions::NONE
        };
        let url = |s: &str| {
            let u = Url::parse(s.as_bytes(), guess).unwrap();
            String::from_utf8(u.get(Part::Url, GetOptions::NONE).unwrap()).unwrap()
        };
        assert_eq!(url("127.0.0.1:8990/22"), "http://127.0.0.1:8990/22");
        assert_eq!(
            url("http://127.0.0.1:8990?mooo/59"),
            "http://127.0.0.1:8990/?mooo/59"
        );
        assert_eq!(url("http://h/1109#test"), "http://h/1109#test");
        let u = Url::parse(b"http://:example@h/367", guess).unwrap();
        assert_eq!(u.get(Part::User, GetOptions::NONE).unwrap(), b"");
        assert_eq!(u.get(Part::Password, GetOptions::NONE).unwrap(), b"example");
        assert_eq!(
            Url::parse(b"htfp://h/none.htfml", ParseOptions::NONE).unwrap_err(),
            UrlErrorKind::UnsupportedScheme
        );
    }

    /// `base` with `what` set to `value` as `opts` say, read back whole.
    fn set_on(
        base: &str,
        what: Part,
        value: &[u8],
        opts: SetOptions,
    ) -> Result<String, UrlErrorKind> {
        let mut u = Url::parse(base.as_bytes(), ParseOptions::NONE)?;
        u.set(what, Some(value), opts)?;
        let whole = u.get(Part::Url, GetOptions::NONE)?;
        Ok(String::from_utf8(whole).unwrap())
    }

    /// Parts set alone, and relative URLs, as the C build's
    /// `curl_url_set` makes them.
    #[test]
    fn parts_are_set_as_c_sets_them() {
        let none = SetOptions::NONE;
        let append = SetOptions {
            append_query: true,
            ..none
        };
        let encode = SetOptions {
            parse: ParseOptions {
                url_encode: true,
                ..ParseOptions::NONE
            },
            ..none
        };
        let both = SetOptions {
            append_query: true,
            ..encode
        };
        let q = Part::Query;
        let cases: &[(&str, Part, &[u8], SetOptions, &str)] = &[
            ("http://h/?a=1", q, b"b=2", none, "http://h/?b=2"),
            ("http://h/?a=1", q, b"b=2", append, "http://h/?a=1&b=2"),
            (
                "http://h/?a=1",
                q,
                b"c=d e=f",
                both,
                "http://h/?a=1&c=d+e%3Df",
            ),
            // Only an appended query keeps its first `=`.
            ("http://h/", q, b"a=b=c d", encode, "http://h/?a%3Db%3Dc+d"),
            (
                "http://h/",
                Part::Fragment,
                b"a=b=c d",
                both,
                "http://h/#a%3Db%3Dc%20d",
            ),
            (
                "http://h/",
                Part::User,
                b"a=b=c d",
                both,
                "http://a%3Db%3Dc%20d@h/",
            ),
            (
                "http://h/",
                Part::Path,
                b"a=b c=d",
                both,
                "http://h/a=b%20c=d",
            ),
        ];
        for &(base, what, value, opts, want) in cases {
            assert_eq!(
                set_on(base, what, value, opts).as_deref(),
                Ok(want),
                "{base} {what:?} {}",
                show(value)
            );
        }
        // A query set empty, not encoded, is there but empty: what is
        // appended to it needs no `&`.
        let mut u = Url::parse(b"http://h/", ParseOptions::NONE).unwrap();
        u.set(q, Some(b""), none).unwrap();
        let empty = GetOptions {
            get_empty: true,
            ..GetOptions::NONE
        };
        assert_eq!(u.get(Part::Url, empty).unwrap(), b"http://h/?");
        u.set(q, Some(b"b=1"), append).unwrap();
        assert_eq!(
            u.get(Part::Url, GetOptions::NONE).unwrap(),
            b"http://h/?b=1"
        );
        // As long as C takes, and no longer.
        let path = |n: usize| {
            let mut p = vec![b'a'; n];
            p[0] = b'/';
            p
        };
        let mut u = Url::parse(b"http://h/", ParseOptions::NONE).unwrap();
        assert_eq!(u.set(Part::Path, Some(&path(MAX_INPUT)), none), Ok(()));
        assert_eq!(
            u.set(Part::Path, Some(&path(MAX_INPUT + 1)), none),
            Err(UrlErrorKind::MalformedInput)
        );
        assert_eq!(
            u.set(Part::Path, Some(b"/a\0b"), none),
            Err(UrlErrorKind::MalformedInput)
        );
        // A URL followed is held to the same.
        let whole = |n: usize| format!("http://i{}", show(&path(n - 8))).into_bytes();
        let mut u = Url::parse(b"http://h/", ParseOptions::NONE).unwrap();
        assert!(u.follow(&whole(MAX_INPUT), none).is_ok());
        assert!(matches!(
            u.follow(&whole(MAX_INPUT + 1), none),
            Err(UrlErrorKind::MalformedInput)
        ));
    }

    /// A relative URL set over a whole one is resolved against it as C
    /// resolves it: a scheme guessed or defaulted makes `x:y` relative, a
    /// base whose scheme was guessed is read back with it, dot segments go
    /// whatever the flags, and a new host ends at its first `/` or `?`.
    #[test]
    fn relative_urls_resolve_as_c_resolves_them() {
        let with = |parse: ParseOptions| SetOptions {
            parse,
            ..SetOptions::NONE
        };
        let default = with(ParseOptions {
            default_scheme: true,
            ..ParseOptions::NONE
        });
        let guess = with(ParseOptions {
            guess_scheme: true,
            ..ParseOptions::NONE
        });
        let as_is = with(ParseOptions {
            path_as_is: true,
            ..ParseOptions::NONE
        });
        let u = Part::Url;
        let dir = "http://example.com/dir/";
        type Case<'a> = (&'a str, &'a [u8], SetOptions, Result<&'a str, UrlErrorKind>);
        let cases: &[Case<'_>] = &[
            (
                dir,
                b"foo:bar",
                default,
                Ok("http://example.com/dir/foo:bar"),
            ),
            (dir, b"foo:bar", guess, Ok("http://example.com/dir/foo:bar")),
            ("http://h/a/b", b"../c/./d", as_is, Ok("http://h/c/d")),
            ("http://h/a/b", b"/x/../y", as_is, Ok("http://h/y")),
            (
                "http://h/a/b?c",
                b"//other.example:8080/x?y",
                SetOptions::NONE,
                Ok("http://other.example:8080/x?y"),
            ),
            // The new host's part is kept as it came, and only what
            // follows it encoded.
            (
                "http://h/a/b?c",
                b"//u ser@o.example/p q",
                with(ParseOptions {
                    allow_space: true,
                    ..ParseOptions::NONE
                }),
                Ok("http://u ser@o.example/p%20q"),
            ),
            (
                "http://h/a/b?c",
                b"//u%2fs@o.example/a%2fb",
                SetOptions::NONE,
                Ok("http://u%2fs@o.example/a%2Fb"),
            ),
            // The host's part ends at its first `/` or `?`, looked for
            // after any later `//` (`find_host_sep`).
            (
                "http://h/a/b?c",
                b"//o?x y",
                SetOptions::NONE,
                Ok("http://o/?x+y"),
            ),
            (
                "http://h/a/b?c",
                b"//o.example/a%2f//c%2f/x",
                SetOptions::NONE,
                Ok("http://o.example/a%2f//c%2f/x"),
            ),
            (
                "http://h/a/b?c",
                b"//other.example?q=1",
                SetOptions::NONE,
                Ok("http://other.example/?q=1"),
            ),
            (
                "http://h/a/b?c",
                b"//other.example",
                SetOptions::NONE,
                Ok("http://other.example/"),
            ),
            (
                "http://h/a/b?c",
                b"//o.example/p//q",
                SetOptions::NONE,
                Ok("http://o.example/p//q"),
            ),
            (
                "http://h/a/b?c",
                b"//u@o.example:81",
                SetOptions::NONE,
                Ok("http://u@o.example:81/"),
            ),
        ];
        for &(base, rel, opts, want) in cases {
            assert_eq!(
                set_on(base, u, rel, opts).as_deref(),
                want.as_deref(),
                "{base} {}",
                show(rel)
            );
        }
        // Not guessing, `foo:` is a scheme this build does not know.
        assert!(set_on(dir, u, b"foo:bar", SetOptions::NONE).is_err());
        // A base whose scheme was guessed is read back with it, whatever
        // the flags say of reading.
        let mut g = Url::parse(b"example.com/a/", guess.parse).unwrap();
        let no_guess = SetOptions {
            get: GetOptions {
                no_guess_scheme: true,
                ..GetOptions::NONE
            },
            ..SetOptions::NONE
        };
        g.set(u, Some(b"b"), no_guess).unwrap();
        assert_eq!(
            g.get(u, GetOptions::NONE).unwrap(),
            b"http://example.com/a/b"
        );
    }

    /// A URL parsed as a transfer parses it, its path read encoded and its
    /// query not (`url.c` filling `state.up`): bytes past ASCII encoded,
    /// lowercase hex made uppercase, a bad escape and `+` left alone, and
    /// the query's bytes as they came.
    #[test]
    fn a_transfer_s_path_reads_encoded() {
        let u = Url::parse(
            b"http://h/\xc3\xa9/%c3%a9/%zz/+?q=\xc3\xa9&%c3",
            ParseOptions::NONE,
        )
        .unwrap();
        let encoded = GetOptions {
            url_encode: true,
            ..GetOptions::NONE
        };
        assert_eq!(u.get(Part::Path, encoded).unwrap(), b"/%C3%A9/%C3%A9/%zz/+");
        assert_eq!(
            u.get(Part::Path, GetOptions::NONE).unwrap(),
            b"/\xc3\xa9/%c3%a9/%zz/+"
        );
        assert_eq!(
            u.get(Part::Query, GetOptions::NONE).unwrap(),
            b"q=\xc3\xa9&%c3"
        );
    }

    /// `curl_easy_escape`: all but letters, digits and `-._~`.
    #[test]
    fn escape_is_c_s() {
        assert_eq!(
            escape("a b/\u{e9}-._~".as_bytes()).unwrap(),
            b"a%20b%2F%C3%A9-._~"
        );
    }

    const WORDS: &[&[u8]] = &[
        b"http://",
        b"https://",
        b"file://",
        b"ftp://",
        b"imap://",
        b"x-y+z://",
        b"http:",
        b"//",
        b"user",
        b":",
        b"@",
        b"host",
        b"example.com",
        b"[",
        b"]",
        b"::1",
        b"%25eth0",
        b"fe80::1",
        b"1.2.3.4",
        b"0x7f.1",
        b"4294967296",
        b"80",
        b"65536",
        b"/",
        b"..",
        b".",
        b"?",
        b"#",
        b"%",
        b"%2e",
        b"%00",
        b"%zz",
        b" ",
        b"\\",
        b";",
        b"=",
        b"&",
        b"+",
        b"\t",
        b"\xc3\xa9",
        b"localhost",
        b"c:",
        b"|",
        b"xn--",
        b"\x7f",
        b"\r\n",
    ];
    const URLS: &[&[u8]] = &[
        b"http://user:pass;opt@example.com:8080/a/./b/../c?q=1&r#frag",
        b"https://[fe80::1%25eth0]:443/",
        b"file:///etc/passwd",
        b"imap://u;AUTH=x@host/INBOX",
        b"example.com/path with space",
        b"../up?x#y",
        b"//other.example/x",
    ];
    const PARTS: &[Part] = &[
        Part::Url,
        Part::Scheme,
        Part::User,
        Part::Password,
        Part::Options,
        Part::Host,
        Part::ZoneId,
        Part::Port,
        Part::Path,
        Part::Query,
        Part::Fragment,
    ];

    fn parse_options() -> impl proptest::strategy::Strategy<Value = ParseOptions> {
        use proptest::prelude::*;
        any::<[bool; 8]>().prop_map(|b| ParseOptions {
            default_scheme: b[0],
            guess_scheme: b[1],
            non_support_scheme: b[2],
            no_authority: b[3],
            path_as_is: b[4],
            disallow_user: b[5],
            allow_space: b[6],
            url_encode: b[7],
        })
    }

    fn get_options() -> impl proptest::strategy::Strategy<Value = GetOptions> {
        use proptest::prelude::*;
        any::<[bool; 9]>().prop_map(|b| GetOptions {
            default_port: b[0],
            no_default_port: b[1],
            default_scheme: b[2],
            url_decode: b[3],
            url_encode: b[4],
            get_empty: b[5],
            no_guess_scheme: b[6],
            punycode: b[7],
            puny2idn: b[8],
        })
    }

    fn set_options() -> impl proptest::strategy::Strategy<Value = SetOptions> {
        use proptest::prelude::*;
        (parse_options(), any::<bool>(), get_options()).prop_map(|(parse, append_query, get)| {
            SetOptions {
                parse,
                append_query,
                get,
            }
        })
    }

    /// Every part of `u`, each read or refused.
    fn read_all(u: &Url, opts: GetOptions) {
        for &part in PARTS {
            u.get(part, opts).ok();
        }
    }

    fn part_value() -> impl proptest::strategy::Strategy<Value = (Part, Option<Vec<u8>>)> {
        (
            proptest::sample::select(PARTS),
            proptest::option::weighted(0.9, crate::untrusted::input(WORDS, URLS, 8)),
        )
    }

    proptest::proptest! {
        #![proptest_config(crate::untrusted::config(256))]

        /// Any URL is parsed or refused under any flags, and every part of
        /// one parsed is read back; any part set, alone or as a URL
        /// resolved against it, leaves a URL whose parts read back too,
        /// as does a redirect to it, followed or not.
        #[test]
        fn any_url_is_parsed_read_and_changed(
            url in crate::untrusted::input(WORDS, URLS, 16),
            popts in parse_options(),
            gopts in get_options(),
            sets in proptest::collection::vec((part_value(), set_options()), 0..4),
            location in crate::untrusted::input(WORDS, URLS, 10),
            path_as_is in proptest::prelude::any::<bool>(),
        ) {
            let mut u = Url::parse(&url, popts).unwrap_or_default();
            read_all(&u, gopts);
            for ((part, value), sopts) in &sets {
                if u.set(*part, value.as_deref(), *sopts).is_ok() {
                    read_all(&u, gopts);
                }
            }
            let copy = u.try_clone().unwrap();
            if let Ok((followed, _)) = crate::proto::http1::follow::resolve(copy, &location, path_as_is) {
                read_all(&followed, gopts);
            }
            let copy = u.try_clone().unwrap();
            crate::proto::http1::follow::would_redirect(copy, &location, path_as_is).ok();
        }
    }
}
