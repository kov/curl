//! URL globbing (`tool_urlglob.c`): `{a,b}` sets and `[1-9]` or `[a-z]`
//! ranges in a URL, which expand it into the URL of every combination,
//! and the `#N` and `#<name>` references an output file name makes to
//! them.

use std::fmt::{self, Write as _};

use curl_alloc::{OutOfMemory, TryVec as _, try_format};
use curl_core::error::{ErrorKind, UrlErrorKind};
use curl_core::url::{ParseOptions, Url};

use crate::msgs::Messages;
use crate::options::exit_code;

/// The most patterns a URL may have, its fixed parts counted (`add_glob`).
const MAX_PATTERNS: usize = 255;
/// The most elements a set may have.
const MAX_SET: usize = 100_000;
/// The longest name a pattern may have (`MAX_GLOBNAME_LEN`).
const MAX_NAME: usize = 64;
/// The most of an error's message shown (`glob_show_error`'s buffer).
const TEXT_MAX: usize = 511;
/// The longest IPv6 literal a `[` may start (`MAX_IP6LEN`).
const MAX_IP6: usize = 128;

/// A URL's patterns, in order, and where the expansion is.
pub(crate) struct Glob {
    items: Vec<Item>,
    /// The first URL was made.
    started: bool,
}

struct Item {
    kind: Kind,
    /// The pattern's number among those that are not fixed text, from
    /// zero, for `#N`.
    index: Option<usize>,
    /// `{<name>...}` or `[<name>...]`, for `#<name>`.
    name: Option<Vec<u8>>,
}

enum Kind {
    /// A set, or fixed text as a set of one.
    Set { elems: Vec<Vec<u8>>, at: usize },
    /// `[a-z]` with a step.
    Letters(Walk),
    /// `[1-9]` with a step, padded with zeros to `pad` digits.
    Numbers { walk: Walk, pad: usize },
}

/// Why a pattern was refused: the error, and what to show of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GlobError {
    pub(crate) kind: ErrorKind,
    /// The message, if there is one to show; running out of memory has
    /// none.
    what: Option<&'static str>,
    /// The column it is about, from 1, or 0 for none.
    pos: usize,
}

impl GlobError {
    fn new(what: &'static str, pos: usize, kind: ErrorKind) -> GlobError {
        GlobError {
            kind,
            what: Some(what),
            pos,
        }
    }

    fn malformed(what: &'static str, pos: usize) -> GlobError {
        GlobError::new(what, pos, ErrorKind::UrlMalformat)
    }

    /// The message about `text`, the pattern refused, with a caret under
    /// the column if there is one (`glob_show_error`). Whether there is
    /// one: running out of memory has none.
    pub(crate) fn show(&self, text: &[u8], msgs: &Messages) -> bool {
        let Some(what) = self.what else {
            return false;
        };
        // Out of memory, the message is lost and the error stays.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "out of memory, the message is lost and the error stays"
        )]
        let _ = self.try_show(what, text, msgs);
        true
    }

    fn try_show(&self, what: &str, text: &[u8], msgs: &Messages) -> Result<(), OutOfMemory> {
        let mut message = Vec::new();
        message.try_extend_from_slice(what.as_bytes())?;
        if self.pos > 0 {
            let head = try_format(format_args!(" in position {}:\n", self.pos))?;
            message.try_extend_from_slice(head.as_bytes())?;
            message.try_extend_from_slice(text)?;
            // The caret under the column: C pads one blank to `pos - 1`
            // (`%*s`). Written by hand, as a width past 65535 is more than
            // Rust's formatter takes; past what is kept of the message,
            // none would show.
            let blanks = (self.pos - 1).clamp(1, TEXT_MAX);
            message.try_push(b'\n')?;
            message.try_resize(message.len() + blanks, b' ')?;
            message.try_push(b'^')?;
        }
        // C formats it into a buffer of `TEXT_MAX` bytes and its zero.
        message.truncate(TEXT_MAX);
        let code = try_format(format_args!("curl: ({}) ", exit_code(self.kind)))?;
        msgs.error_line(&[code.as_bytes(), &message, b"\n"]);
        Ok(())
    }
}

impl From<OutOfMemory> for GlobError {
    fn from(OutOfMemory: OutOfMemory) -> GlobError {
        GlobError {
            kind: ErrorKind::OutOfMemory,
            what: None,
            pos: 0,
        }
    }
}

/// Whether `url` has anything a glob would read (`glob_url`'s check): one
/// without is taken as it is.
pub(crate) fn has_patterns(url: &[u8]) -> bool {
    url.iter().any(|b| b"{}[]".contains(b))
}

impl Glob {
    /// An expansion of no patterns: a URL taken as it is, whose output
    /// name still reads its references.
    pub(crate) fn literal() -> Glob {
        Glob {
            items: Vec::new(),
            started: false,
        }
    }

    /// `url`'s patterns, and how many URLs they make (`glob_url`).
    pub(crate) fn parse(url: &[u8]) -> Result<(Glob, i64), GlobError> {
        let mut glob = Glob::literal();
        let amount = glob.parse_all(url)?;
        Ok((glob, amount))
    }

    /// `glob_parse`: fixed text up to each `{` or `[`, and the pattern
    /// it starts.
    fn parse_all(&mut self, url: &[u8]) -> Result<i64, GlobError> {
        let mut amount: i64 = 1;
        let mut text = Vec::new();
        let mut at = 0;
        let mut pos = 1;
        let mut index = 0;
        while at < url.len() {
            while at < url.len() && url[at] != b'{' {
                let c = url[at];
                if c == b'[' {
                    // An IPv6 literal, or `[]`, is fixed text.
                    let skip = match ipv6_literal(&url[at..])? {
                        Some(len) => len,
                        None if url.get(at + 1) == Some(&b']') => 2,
                        None => 0,
                    };
                    if skip > 0 {
                        text.try_extend_from_slice(&url[at..at + skip])?;
                        at += skip;
                        continue;
                    }
                    break;
                }
                if c == b'}' || c == b']' {
                    return Err(GlobError::malformed("unmatched close brace/bracket", pos));
                }
                // Only a pattern's bytes may be escaped.
                if c == b'\\' && url.get(at + 1).is_some_and(|n| b"{[}]".contains(n)) {
                    at += 1;
                    pos += 1;
                }
                text.try_push(url[at])?;
                at += 1;
                pos += 1;
            }
            if !text.is_empty() {
                let mut elems = Vec::new();
                elems.try_push(std::mem::take(&mut text))?;
                self.add(
                    Item {
                        kind: Kind::Set { elems, at: 0 },
                        index: None,
                        name: None,
                    },
                    pos,
                )?;
                continue;
            }
            if at == url.len() {
                break;
            }
            let set = url[at] == b'{';
            at += 1;
            pos += 1;
            let start = at;
            let name = match named(&url[at..]) {
                Some(name) => {
                    if self.find(name).is_some() {
                        return Err(GlobError::malformed(
                            "Duplicate glob name",
                            at + name.len() + 2,
                        ));
                    }
                    let mut owned = Vec::new();
                    owned.try_extend_from_slice(name)?;
                    at += name.len() + 2;
                    pos += at - start;
                    Some(owned)
                }
                None => None,
            };
            let kind = if set {
                parse_set(url, &mut at, &mut pos, &mut amount)?
            } else {
                parse_range(url, &mut at, &mut pos, &mut amount)?
            };
            self.add(
                Item {
                    kind,
                    index: Some(index),
                    name,
                },
                pos,
            )?;
            index += 1;
        }
        Ok(amount)
    }

    /// `add_glob`.
    fn add(&mut self, item: Item, pos: usize) -> Result<(), GlobError> {
        self.items.try_push(item)?;
        if self.items.len() > MAX_PATTERNS {
            return Err(GlobError::malformed("too many {} sets", pos));
        }
        Ok(())
    }

    /// The pattern named `name`, in any case but its own
    /// (`glob_find_name`).
    fn find(&self, name: &[u8]) -> Option<&Item> {
        self.items.iter().find(|i| i.name.as_deref() == Some(name))
    }

    /// The pattern `#N` names, from 1: the Nth that is not fixed text.
    fn numbered(&self, n: usize) -> Option<&Item> {
        self.items.iter().find(|i| i.index == Some(n - 1))
    }

    /// The next URL, or `None` after the last (`glob_next_url`): the
    /// rightmost pattern moves on first.
    pub(crate) fn next_url(&mut self) -> Result<Option<Vec<u8>>, OutOfMemory> {
        if self.started {
            let mut carry = true;
            for item in self.items.iter_mut().rev() {
                if !carry {
                    break;
                }
                carry = item.kind.step();
            }
            if carry {
                return Ok(None);
            }
        }
        self.started = true;
        // Measured first, so made at once.
        let mut url = Vec::new();
        url.try_reserve_exact(self.items.iter().map(|i| i.kind.len()).sum())?;
        for item in &self.items {
            item.kind.write(&mut url)?;
        }
        Ok(Some(url))
    }

    /// `name`, an output file name, with each reference to a pattern
    /// replaced by the pattern's current text (`glob_match_url`). `#N`
    /// that names no pattern is kept as it is; `#<name>` that names
    /// none is an error. `upload` is the upload file's expansion, whose
    /// names are looked at after this one's.
    pub(crate) fn output_name(
        &self,
        name: &[u8],
        upload: Option<&Glob>,
    ) -> Result<Vec<u8>, GlobError> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < name.len() {
            let rest = &name[at..];
            let mut found = None;
            if rest[0] == b'#' && rest.get(1).is_some_and(u8::is_ascii_digit) {
                let digits = rest[1..].iter().take_while(|b| b.is_ascii_digit()).count();
                if let Some(n) = number(&rest[1..=digits], self.items.len() as i64)
                    && n > 0
                    && let Some(item) = self.numbered(n as usize)
                {
                    found = Some(item);
                    at += 1 + digits;
                }
            } else if rest.starts_with(b"#<")
                && let Some(wanted) = named(&rest[1..])
            {
                at += wanted.len() + 3;
                let item = self
                    .find(wanted)
                    .or_else(|| upload.and_then(|u| u.find(wanted)));
                match item {
                    Some(item) => found = Some(item),
                    None => {
                        return Err(GlobError::new(
                            "no glob exists with this name",
                            at,
                            ErrorKind::BadFunctionArgument,
                        ));
                    }
                }
            }
            match found {
                Some(item) => item.kind.write(&mut out)?,
                None => {
                    out.try_push(rest[0])?;
                    at += 1;
                }
            }
        }
        Ok(out)
    }
}

/// A range walked from its start towards its stop, up or down, never past
/// it.
#[derive(Clone, Copy, Debug)]
struct Walk {
    start: i64,
    stop: i64,
    /// Towards the stop: negative downwards.
    step: i64,
    at: i64,
}

impl Walk {
    /// From `start` to `stop`, neither negative, by `width`, more than 0.
    fn new(start: i64, stop: i64, width: i64) -> Walk {
        Walk {
            start,
            stop,
            step: if start > stop { -width } else { width },
            at: start,
        }
    }

    /// How many it goes through, if that can be counted.
    fn count(&self) -> Option<i64> {
        ((self.stop - self.start) / self.step).checked_add(1)
    }

    /// Move on by one; whether it went round to its start.
    fn step(&mut self) -> bool {
        self.at += self.step;
        let past = if self.step > 0 {
            self.at > self.stop
        } else {
            self.at < self.stop
        };
        if past {
            self.at = self.start;
        }
        past
    }
}

impl Kind {
    /// Move on by one; whether it went round to its first.
    fn step(&mut self) -> bool {
        match self {
            Kind::Set { elems, at } => {
                *at += 1;
                if *at == elems.len() {
                    *at = 0;
                    return true;
                }
            }
            Kind::Letters(walk) => return walk.step(),
            Kind::Numbers { walk, .. } => return walk.step(),
        }
        false
    }

    /// The length of the current text.
    fn len(&self) -> usize {
        match self {
            Kind::Set { elems, at } => elems[*at].len(),
            Kind::Letters(_) => 1,
            // A range's numbers are never negative: each end is digits.
            Kind::Numbers { walk, pad } => walk
                .at
                .unsigned_abs()
                .checked_ilog10()
                .map_or(1, |d| d as usize + 1)
                .max(*pad),
        }
    }

    /// The current text, after what `out` holds.
    fn write(&self, out: &mut Vec<u8>) -> Result<(), OutOfMemory> {
        match self {
            Kind::Set { elems, at } => out.try_extend_from_slice(&elems[*at]),
            Kind::Letters(walk) => out.try_push(walk.at as u8),
            Kind::Numbers { walk, pad } => {
                let at = walk.at;
                /// Formatting straight into `out`: an `i64` fails to
                /// format only as `out` cannot grow.
                struct Appending<'a>(&'a mut Vec<u8>);
                impl fmt::Write for Appending<'_> {
                    fn write_str(&mut self, s: &str) -> fmt::Result {
                        self.0
                            .try_extend_from_slice(s.as_bytes())
                            .map_err(|OutOfMemory| fmt::Error)
                    }
                }
                // Zeros put in by hand to `pad` digits (`%0*`), as a width
                // past 65535 is more than Rust's formatter takes; a
                // range's numbers are never negative.
                let digits = at
                    .unsigned_abs()
                    .checked_ilog10()
                    .map_or(1, |d| d as usize + 1);
                let zeros = pad.saturating_sub(digits);
                out.try_resize(out.len() + zeros, b'0')?;
                write!(Appending(out), "{at}").map_err(|fmt::Error| OutOfMemory)
            }
        }
    }
}

/// `<name>` at the start of `s`: the name, at least a byte and at most
/// `MAX_NAME`, up to a `>` that is there.
fn named(s: &[u8]) -> Option<&[u8]> {
    let rest = s.strip_prefix(b"<")?;
    let len = rest.iter().position(|&b| b == b'>')?;
    (len > 0 && len <= MAX_NAME).then(|| &rest[..len])
}

/// How long the IPv6 literal at the start of `s`, a `[`, is with its
/// `]`, if it is one a URL could have as its host (`peek_ipv6`).
fn ipv6_literal(s: &[u8]) -> Result<Option<usize>, GlobError> {
    let Some(end) = s.iter().position(|&b| b == b']') else {
        return Ok(None);
    };
    let len = end + 1;
    if len >= MAX_IP6 {
        return Ok(None);
    }
    let guess = ParseOptions {
        guess_scheme: true,
        ..ParseOptions::NONE
    };
    match Url::parse(&s[..len], guess) {
        Ok(_) => Ok(Some(len)),
        Err(UrlErrorKind::OutOfMemory) => Err(GlobError::from(OutOfMemory)),
        Err(_) => Ok(None),
    }
}

/// The decimal number `digits` spells, if it is one up to `max`
/// (`curlx_str_number`).
fn number(digits: &[u8], max: i64) -> Option<i64> {
    let mut n: i64 = 0;
    for &d in digits {
        n = n.checked_mul(10)?.checked_add(i64::from(d - b'0'))?;
        if n > max {
            return None;
        }
    }
    (!digits.is_empty()).then_some(n)
}

/// The decimal number at `*at` in `s`, up to `max`, moving past it; on
/// failure `*at` stays.
fn take_number(s: &[u8], at: &mut usize, max: i64) -> Option<i64> {
    let digits = s[*at..].iter().take_while(|b| b.is_ascii_digit()).count();
    let n = number(&s[*at..*at + digits], max)?;
    *at += digits;
    Some(n)
}

/// `byte` at `*at` in `s`, moving past it.
fn take_byte(s: &[u8], at: &mut usize, byte: u8) -> bool {
    let there = s.get(*at) == Some(&byte);
    *at += usize::from(there);
    there
}

/// `amount` times `with`, if it fits (`multiply`).
fn multiply(amount: &mut i64, with: i64) -> bool {
    if with <= 0 || *amount <= 0 {
        *amount = 0;
        return true;
    }
    match amount.checked_mul(with) {
        Some(n) => {
            *amount = n;
            true
        }
        None => false,
    }
}

/// `glob_set`: the elements of the set whose `{` is before `*at`, up to
/// its `}`.
fn parse_set(
    url: &[u8],
    at: &mut usize,
    pos: &mut usize,
    amount: &mut i64,
) -> Result<Kind, GlobError> {
    let open = *at;
    let mut elems = Vec::new();
    let mut elem = Vec::new();
    loop {
        match url.get(*at) {
            None => return Err(GlobError::malformed("unmatched brace", *pos)),
            Some(b'{' | b'[') => return Err(GlobError::malformed("nested brace", *pos)),
            Some(&c @ (b'}' | b',')) => {
                let done = c == b'}';
                if done {
                    if *at == open {
                        return Err(GlobError::malformed("empty string within braces", *pos));
                    }
                    if !multiply(amount, elems.len() as i64 + 1) {
                        return Err(GlobError::malformed("range overflow", 0));
                    }
                }
                if elems.len() >= MAX_SET {
                    return Err(GlobError::malformed("range overflow", 0));
                }
                elems.try_push(std::mem::take(&mut elem))?;
                *at += 1;
                if done {
                    return Ok(Kind::Set { elems, at: 0 });
                }
                *pos += 1;
            }
            Some(b']') => return Err(GlobError::malformed("unexpected close bracket", *pos)),
            Some(&c) => {
                // A backslash takes the byte after it as it is.
                if c == b'\\' && *at + 1 < url.len() {
                    *at += 1;
                    *pos += 1;
                }
                elem.try_push(url[*at])?;
                *at += 1;
                *pos += 1;
            }
        }
    }
}

/// `glob_range`: the range whose `[` is before `*at`, up to its `]`.
fn parse_range(
    url: &[u8],
    at: &mut usize,
    pos: &mut usize,
    amount: &mut i64,
) -> Result<Kind, GlobError> {
    let start = *at;
    let first = url.get(start).copied().unwrap_or(0);
    if first.is_ascii_alphabetic() {
        let mut matched = false;
        let mut step: i64 = 1;
        let p = |i: usize| url.get(start + i).copied().unwrap_or(0);
        if p(1) == b'-' && p(2) != 0 && p(3) != 0 {
            matched = true;
            match p(3) {
                b':' => {
                    let mut q = start + 4;
                    step = match take_number(url, &mut q, 256) {
                        // C keeps the step in an unsigned char.
                        Some(n) if take_byte(url, &mut q, b']') => i64::from(n as u8),
                        _ => 0,
                    };
                    *at = q;
                }
                b']' => *at = start + 4,
                _ => matched = false,
            }
        }
        *pos += *at - start;
        let (from, to) = (i64::from(p(0)), i64::from(p(2)));
        let span = (to - from).abs();
        // A lower-case letter ends at another, and an upper-case one so.
        let cased = |class: fn(&u8) -> bool| !class(&p(0)) || class(&p(2));
        if !matched
            || step == 0
            || (from == to && step != 1)
            || (from != to
                && (step > span
                    || span > i64::from(b'z' - b'a')
                    || !cased(u8::is_ascii_lowercase)
                    || !cased(u8::is_ascii_uppercase)))
        {
            return Err(GlobError::malformed("bad range", *pos));
        }
        let walk = Walk::new(from, to, step);
        if !walk.count().is_some_and(|n| multiply(amount, n)) {
            return Err(GlobError::malformed("range overflow", *pos));
        }
        return Ok(Kind::Letters(walk));
    }
    if !first.is_ascii_digit() {
        return Err(GlobError::malformed("bad range specification", *pos));
    }
    // A leading zero pads every number to that end's width: the first
    // end's, or else the other's.
    let zeros = |end: usize| {
        let digits = url[end..].iter().take_while(|b| b.is_ascii_digit());
        if url.get(end) == Some(&b'0') {
            digits.count()
        } else {
            0
        }
    };
    let mut pad = zeros(start);
    let (mut from, mut to, mut step) = (0, 0, 0);
    if let Some(n) = take_number(url, at, i64::MAX) {
        from = n;
        if take_byte(url, at, b'-') {
            while matches!(url.get(*at), Some(b' ' | b'\t')) {
                *at += 1;
            }
            if pad == 0 {
                pad = zeros(*at);
            }
            if let Some(n) = take_number(url, at, i64::MAX) {
                to = n;
                if take_byte(url, at, b']') {
                    step = 1;
                } else if take_byte(url, at, b':')
                    && let Some(n) = take_number(url, at, i64::MAX)
                    && take_byte(url, at, b']')
                {
                    step = n;
                }
            }
        }
    }
    *pos += *at - start;
    if step == 0 || (from == to && step != 1) || (from != to && step > (to - from).abs()) {
        return Err(GlobError::malformed("bad range", *pos));
    }
    if i64::MAX - step < to {
        return Err(GlobError::malformed("range end/step overflow", *pos));
    }
    let walk = Walk::new(from, to, step);
    if !walk.count().is_some_and(|n| multiply(amount, n)) {
        return Err(GlobError::malformed("range overflow", *pos));
    }
    Ok(Kind::Numbers { walk, pad })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(url: &str) -> (Vec<String>, i64) {
        let (mut glob, n) = Glob::parse(url.as_bytes()).unwrap();
        let mut urls = Vec::new();
        while let Some(u) = glob.next_url().unwrap() {
            urls.push(String::from_utf8(u).unwrap());
        }
        (urls, n)
    }

    fn refused(url: &str) -> (Option<&'static str>, usize) {
        let e = Glob::parse(url.as_bytes()).err().unwrap();
        (e.what, e.pos)
    }

    /// Widths past what Rust's formatter takes (65535) are written as C
    /// writes them, not aborted on: a range padded to 65536 digits, and
    /// the caret under an error 70000 bytes in, the message cut at C's
    /// buffer.
    #[test]
    fn widths_past_65535_are_written_as_c_writes_them() {
        let zeros = "0".repeat(65_536);
        let (urls, n) = all(&format!("h/[{zeros}-1]"));
        assert_eq!(n, 2);
        let one = format!("h/{}1", &zeros[1..]);
        assert_eq!(urls, [format!("h/{zeros}"), one]);
        let url = format!("h/{}[z-A]", "a".repeat(70_000));
        let e = Glob::parse(url.as_bytes()).err().unwrap();
        assert!(e.pos > 65_536, "{}", e.pos);
        let said = crate::msgs::captured(|msgs| {
            assert!(e.show(url.as_bytes(), &msgs));
        });
        assert!(
            said.starts_with("curl: (3) bad range in position 70008:\nh/aaa"),
            "{said:?}"
        );
        assert_eq!(said.len(), "curl: (3) ".len() + TEXT_MAX + 1, "{said:?}");
    }

    /// The rightmost pattern moves first; numbers keep their zeros.
    #[test]
    fn expands_every_combination() {
        let (urls, n) = all("h/{a,b}/[08-10:2]");
        assert_eq!(urls, ["h/a/08", "h/a/10", "h/b/08", "h/b/10"]);
        assert_eq!(n, 4);
        let (urls, n) = all("h/[a-e:2]{x,}");
        assert_eq!(urls, ["h/ax", "h/a", "h/cx", "h/c", "h/ex", "h/e"]);
        assert_eq!(n, 6);
        // Escapes, IPv6 literals and `[]` are fixed text.
        assert_eq!(all(r"h/\{a\}/{x\,y}").0, ["h/{a}/x,y"]);
        assert_eq!(
            all("http://[::1]:8/[1-2]").0,
            ["http://[::1]:8/1", "http://[::1]:8/2"]
        );
        assert_eq!(all("h/a[]").0, ["h/a[]"]);
        // A range's bounds may be equal, its step as wide as it, and a
        // blank may follow the `-` of numbers.
        assert_eq!(all("h/[a-c]x").0, ["h/ax", "h/bx", "h/cx"]);
        assert_eq!(all("h/[a-c:2]").0, ["h/a", "h/c"]);
        assert_eq!(all("h/[a-a]").0, ["h/a"]);
        assert_eq!(all("h/[a-z]").1, 26);
        assert_eq!(all("h/[3-3]").0, ["h/3"]);
        assert_eq!(all("h/[1- 3]").0, ["h/1", "h/2", "h/3"]);
        assert_eq!(all("h/[1-3:2]").0, ["h/1", "h/3"]);
        // The last end whose step cannot overflow.
        let (_, n) = Glob::parse(b"h/[1-9223372036854775806]").unwrap();
        assert_eq!(n, 9_223_372_036_854_775_806);
        // A name is 1 to 64 bytes: `<>`, or a longer one, is text.
        let long = "a".repeat(64);
        assert_eq!(all(&format!("h/{{<{long}>x}}")).0, ["h/x"]);
        assert_eq!(
            all(&format!("h/{{<{long}a>x}}")).0,
            [format!("h/<{long}a>x")]
        );
        assert_eq!(all("h/{<>a}").0, ["h/<>a"]);
    }

    /// Tool unit test 2155's tables, read from its source: what each
    /// pattern makes, ranges going down among them, what is refused and
    /// where, and the names made from the first URL's patterns.
    #[test]
    fn tool2155_globs() {
        use curl_core::c_source::{Value, table};
        const FILE: &str = "tests/tunit/tool2155.c";
        let rows = |name: &str| {
            let rows = table(FILE, &format!("{name}[]"), |c| match c {
                "defined(_WIN32) || defined(MSDOS)" => false,
                "!(defined(_WIN32) || defined(MSDOS))" => true,
                other => panic!("{other}"),
            });
            assert!(rows.len() > 1, "{name}");
            rows
        };
        let text = |v: &Value| String::from_utf8(v.str().to_vec()).unwrap();
        let mut down = 0;
        for row in rows("expand_cases") {
            let [url, n, urls] = row.group() else {
                panic!("{row:?}")
            };
            let want: Vec<String> = table(FILE, &format!("{}[]", urls.word()), |c| panic!("{c}"))
                .iter()
                .filter(|v| v.bytes().is_some())
                .map(text)
                .collect();
            let url = text(url);
            assert_eq!(all(&url), (want, n.int() as i64), "{url}");
            down += usize::from(urls.word().contains("_rev"));
        }
        assert!(down > 20, "{down}");
        for row in rows("error_cases") {
            let [url, _, what, pos] = row.group() else {
                panic!("{row:?}")
            };
            let (said, at) = refused(&text(url));
            assert_eq!(
                (said, at as i128),
                (Some(&*text(what)), pos.int()),
                "{url:?}"
            );
        }
        let names = |url: &[u8], upload: Option<&[u8]>, name: &[u8]| {
            let first = |url: &[u8]| {
                let mut glob = Glob::parse(url).unwrap().0;
                glob.next_url().unwrap();
                glob
            };
            first(url)
                .output_name(name, upload.map(first).as_ref())
                .ok()
        };
        let mut named = 0;
        for row in rows("match_cases") {
            // The row whose name differs on Windows is cut by its `#if`,
            // where the reader's table ends.
            let [url, upload, name, want, _] = row.group() else {
                break;
            };
            let got = names(url.str(), upload.bytes(), name.str());
            assert_eq!(got.as_deref(), want.bytes(), "{name:?}");
            named += 1;
        }
        assert_eq!(named, 12);
        // That row and those after it.
        let site = "http://example.com/{<site>siteA,siteB}";
        let part = Some(&b"[<part>1-2]"[..]);
        for (url, upload, name, want) in [
            ("h/{<name>a,b}", None, "#<unclosed", "#<unclosed"),
            (site, part, "dump_#<site>_#<part>.tar", "dump_siteA_1.tar"),
            (site, part, "part_#<part>.bin", "part_1.bin"),
            ("h/page.html", None, "saved_#1.html", "saved_#1.html"),
            ("h/[02-01]", None, "file_#1.dat", "file_02.dat"),
            ("h/[<rev>3-1]", None, "file_#<rev>.txt", "file_3.txt"),
        ] {
            let got = names(url.as_bytes(), upload, name.as_bytes());
            assert_eq!(got.as_deref(), Some(want.as_bytes()), "{name}");
        }
    }

    /// Zeros leading either end of a range pad its numbers.
    #[test]
    fn either_end_s_zeros_pad() {
        assert_eq!(all("h/[9-010:1]").0, ["h/009", "h/010"]);
        assert_eq!(all("h/[1-0]").0, ["h/1", "h/0"]);
        assert_eq!(all("h/[10- 09]").0, ["h/10", "h/09"]);
        assert_eq!(all("h/[002-01]").0, ["h/002", "h/001"]);
    }

    /// Each URL is measured before it is made, and measured as long as
    /// it comes out, numbers crossing a power of ten or padded with zeros.
    #[test]
    fn measures_each_url_as_it_comes_out() {
        for url in [
            "h/[8-12]",
            "h/[098-101]/{ab,c,}[x-z]",
            "h/[0-0]",
            "h/[101-098]/[c-a]",
            "[99-100]",
        ] {
            let (mut glob, _) = Glob::parse(url.as_bytes()).unwrap();
            while let Some(u) = glob.next_url().unwrap() {
                let measured: usize = glob.items.iter().map(|i| i.kind.len()).sum();
                assert_eq!(measured, u.len(), "{url}: {}", String::from_utf8_lossy(&u));
            }
        }
    }

    /// A URL may have 255 patterns, its fixed parts counted, and no more.
    #[test]
    fn counts_its_patterns() {
        let url = |n: usize| -> Vec<u8> {
            (0..n)
                .flat_map(|i| if i % 2 == 0 { &b"a"[..] } else { b"{b}" })
                .copied()
                .collect()
        };
        assert!(Glob::parse(&url(255)).is_ok());
        let e = Glob::parse(&url(256)).err().unwrap();
        assert_eq!((e.what, e.pos), (Some("too many {} sets"), 385));
    }

    /// Errors carry C's words and its column, from 1.
    #[test]
    fn refuses_as_c_does() {
        assert_eq!(
            refused("http://a-site-never-accessed.example.org/[2-]"),
            (Some("bad range"), 45)
        );
        assert_eq!(refused("h/{a"), (Some("unmatched brace"), 5));
        assert_eq!(refused("h/{a[b]}"), (Some("nested brace"), 5));
        assert_eq!(refused("h/{}"), (Some("empty string within braces"), 4));
        assert_eq!(refused("h/a}"), (Some("unmatched close brace/bracket"), 4));
        assert_eq!(refused("h/[!-z]"), (Some("bad range specification"), 4));
        assert_eq!(refused("h/[a-z:0]"), (Some("bad range"), 10));
        assert_eq!(refused("h/[1-3:5]"), (Some("bad range"), 10));
        assert_eq!(refused("{<n>a}{<n>b}"), (Some("Duplicate glob name"), 10));
        // The columns count escapes, names and the elements before.
        let cases = [
            (r"h/\{a}", "unmatched close brace/bracket", 6),
            ("h/{<>a}x}", "unmatched close brace/bracket", 8),
            ("h/[<n>3-3:2]", "bad range", 13),
            ("h/{a,b", "unmatched brace", 7),
            (r"h/{a\", "unmatched brace", 6),
            (r"h/{\a", "unmatched brace", 6),
            ("h/[ab]]", "bad range", 4),
            ("h/[a-c", "bad range", 4),
            // C reads the URL up to its zero.
            ("h/[a-\0]x", "bad range", 4),
            ("h/[c-A]", "bad range", 8),
            ("h/[Z-[]", "bad range", 8),
            ("h/[y-{]", "bad range", 8),
            ("h/[a-a:2]", "bad range", 10),
            ("h/[a-c:3]", "bad range", 10),
            ("h/[A-z]", "bad range", 8),
            ("h/[3-1:3]", "bad range", 10),
            ("h/[1-3", "bad range", 7),
            ("h/[3-3:2]", "bad range", 10),
            ("h/[1-3:3]", "bad range", 10),
            ("h/[1-9223372036854775807]", "range end/step overflow", 26),
            ("h/[9223372036854775807-0]", "range overflow", 26),
        ];
        for (url, what, pos) in cases {
            assert_eq!(refused(url), (Some(what), pos), "{url}");
        }
    }

    /// `#N` names the Nth pattern; `#<name>` a named one, which must
    /// exist.
    #[test]
    fn names_outputs_from_the_patterns() {
        let (mut glob, _) = Glob::parse(b"h/{a,b}/[<n>1-2]").unwrap();
        glob.next_url().unwrap();
        glob.next_url().unwrap();
        let name = |g: &Glob, n: &str| {
            g.output_name(n.as_bytes(), None)
                .map(|o| String::from_utf8(o).unwrap())
        };
        assert_eq!(name(&glob, "#1-#2-#<n>-#3-#0#").unwrap(), "a-2-2-#3-#0#");
        let e = name(&glob, "x#<m>y").unwrap_err();
        assert_eq!(
            (e.what, e.pos, e.kind),
            (
                Some("no glob exists with this name"),
                5,
                ErrorKind::BadFunctionArgument
            )
        );
        assert_eq!(name(&Glob::literal(), "#1#<").unwrap(), "#1#<");
        // The last pattern can be named.
        let (mut glob, _) = Glob::parse(b"{a,b}").unwrap();
        glob.next_url().unwrap();
        assert_eq!(name(&glob, "#1").unwrap(), "a");
    }

    const WORDS: &[&[u8]] = &[
        b"http://h/",
        b"{",
        b"}",
        b",",
        b"[",
        b"]",
        b"-",
        b":",
        b"a",
        b"z",
        b"A",
        b"0",
        b"9",
        b"10",
        b"99999999999999999999",
        b"\\",
        b"<",
        b">",
        b"<n>",
        b"#",
        b"#1",
        b"#2",
        b"#<n>",
        b"::1",
        b"%",
        b"\0",
        b" ",
    ];
    const URLS: &[&[u8]] = &[
        b"http://h/{a,b}/[1-3:2]/[a-z]",
        b"http://[::1]/{<n>x,y}[<m>01-10]",
        b"ftp://h/{a\\,b}[]",
        b"h/[9-1][a-a:0]{}",
    ];
    const NAMES: &[&[u8]] = &[b"#1_#2", b"#<n>-#<m>", b"#0#9#<x>", b"#", b"file"];

    proptest::proptest! {
        #![proptest_config(crate::untrusted::config(512))]

        /// Any URL is a glob or is refused, and the refusal shown; a glob
        /// makes at least one URL, and names any output file after its
        /// patterns, or refuses the name.
        #[test]
        fn any_url_globs_or_is_refused(
            url in crate::untrusted::input(WORDS, URLS, 16),
            name in crate::untrusted::input(WORDS, NAMES, 6),
            with_upload in proptest::prelude::any::<bool>(),
        ) {
            let mut msgs = Messages::new();
            msgs.silent = true;
            match Glob::parse(&url) {
                Ok((mut glob, amount)) => {
                    proptest::prop_assert!(amount >= 1);
                    // The first few: a glob may make more than can be listed.
                    for _ in 0..4 {
                        if glob.next_url().unwrap().is_none() {
                            break;
                        }
                    }
                    let upload = Glob::parse(b"{<n>u,v}").unwrap().0;
                    let upload = with_upload.then_some(&upload);
                    if let Err(e) = glob.output_name(&name, upload) {
                        e.show(&name, &msgs);
                    }
                }
                Err(e) => {
                    e.show(&url, &msgs);
                }
            }
        }
    }
}
