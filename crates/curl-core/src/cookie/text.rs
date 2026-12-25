//! A cookie's strings, and the path among them, made only as C stores
//! one: a path that starts with a slash.

use curl_alloc::{OutOfMemory, TryVec as _};

/// The path a cookie is sent for, as C stores it (`sanitize_cookie_path`).
/// It starts with `/`, which matching it relies on: a path of one byte is
/// `/`, and goes to every path (`pathmatch`). Only
/// [`sanitized`](CookiePath::sanitized) and [`ROOT`](CookiePath::ROOT)
/// make one, and a cookie's strings take no other, so no path without its
/// slash reaches the matcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CookiePath<'a>(&'a [u8]);

impl CookiePath<'static> {
    /// `/`: every path.
    pub(super) const ROOT: CookiePath<'static> = CookiePath(b"/");
}

impl<'a> CookiePath<'a> {
    /// `path` as stored (`sanitize_cookie_path`): out of the quotes some
    /// sites put it in, `/` for one that does not then start with a slash,
    /// empty or not, and without the slashes a longer one ends in.
    pub(super) fn sanitized(path: &'a [u8]) -> CookiePath<'a> {
        let mut path = unquoted_path(path);
        if path.first() != Some(&b'/') {
            return CookiePath::ROOT;
        }
        while let [shorter @ .., b'/'] = path
            && !shorter.is_empty()
        {
            path = shorter;
        }
        CookiePath(path)
    }

    pub(super) fn bytes(self) -> &'a [u8] {
        self.0
    }

    /// Its length: 1 for `/`, never 0.
    pub(super) fn len(self) -> usize {
        self.0.len()
    }

    /// Whether the cookie goes to a request for `path` (`pathmatch`, RFC
    /// 6265 5.1.4): the same, or below it.
    pub(super) fn matches(self, path: &[u8]) -> bool {
        let cookie_path = self.0;
        if cookie_path.len() == 1 {
            return true;
        }
        let path = if path.first() == Some(&b'/') {
            path
        } else {
            b"/"
        };
        path.starts_with(cookie_path)
            && (path.len() == cookie_path.len() || path[cookie_path.len()] == b'/')
    }
}

/// A cookie path out of the quotes some sites put it in: the first byte
/// if it is one, then the last if it is one too.
pub(super) fn unquoted_path(path: &[u8]) -> &[u8] {
    match path.strip_prefix(b"\"") {
        Some(rest) => rest.strip_suffix(b"\"").unwrap_or(rest),
        None => path,
    }
}

/// A cookie's strings, in one block, one after another, as C keeps them
/// after its cookie (`cookiedup`): one allocation a cookie.
#[derive(Debug)]
pub(super) struct Text {
    /// Boxed, to keep a cookie small: a bucket of them holds C's list of
    /// cookies in one block.
    bytes: Box<[u8]>,
    /// Where the name ends and the value starts.
    name: usize,
    /// Where the value ends and the path starts.
    value: usize,
    /// Where the path ends and the domain, if the cookie has one
    /// (`Cookie::has_domain`), starts.
    path: usize,
}

impl Text {
    pub(super) fn new(
        name: &[u8],
        value: &[u8],
        path: CookiePath<'_>,
        domain: &[u8],
    ) -> Result<Text, OutOfMemory> {
        let path = path.bytes();
        let rest = domain;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(name.len() + value.len() + path.len() + rest.len())?;
        for part in [name, value, path, rest] {
            bytes.try_extend_from_slice(part)?;
        }
        // Room was made for the length exactly: it does not shrink.
        #[allow(clippy::disallowed_methods)]
        let bytes = bytes.into_boxed_slice();
        Ok(Text {
            bytes,
            name: name.len(),
            value: name.len() + value.len(),
            path: name.len() + value.len() + path.len(),
        })
    }

    pub(super) fn name(&self) -> &[u8] {
        &self.bytes[..self.name]
    }

    pub(super) fn value(&self) -> &[u8] {
        &self.bytes[self.name..self.value]
    }

    /// The path, as it was made.
    pub(super) fn path(&self) -> CookiePath<'_> {
        CookiePath(&self.bytes[self.value..self.path])
    }

    /// What follows the path: the domain, if the cookie has one.
    pub(super) fn rest(&self) -> &[u8] {
        &self.bytes[self.path..]
    }

    /// The whole block.
    #[cfg(test)]
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever a path is read as, it is stored as C stores it, and
    /// starts with a slash: none of these, as given, does, and the root's
    /// shortcut in the matcher would send such a one-byte path to every
    /// path.
    #[test]
    fn a_cookie_path_starts_with_a_slash_whatever_it_was_read_as() {
        for (given, stored) in [
            (&b""[..], &b"/"[..]),
            (b"x", b"/"),
            (b"xy/", b"/"),
            (b"\"", b"/"),
            (b"\"\"", b"/"),
            (b"\"x\"", b"/"),
            (b"\"x", b"/"),
            (b"/", b"/"),
            (b"//", b"/"),
            (b"/a/", b"/a"),
            (b"/a//", b"/a"),
            (b"\"/a\"", b"/a"),
            (b"\"/a/\"", b"/a"),
            (b"\"/a", b"/a"),
        ] {
            let path = CookiePath::sanitized(given);
            assert_eq!(path.bytes(), stored, "{:?}", given.escape_ascii());
            assert_eq!(path.bytes().first(), Some(&b'/'));
        }
        // The text keeps it as it was made.
        let text = Text::new(b"n", b"v", CookiePath::sanitized(b"x"), b"d").unwrap();
        assert_eq!(text.path(), CookiePath::ROOT);
        assert_eq!(text.bytes(), b"nv/d");
        // A one-byte path is the root, for every path; another goes to
        // what is below it alone.
        assert!(CookiePath::ROOT.matches(b"/anything"));
        assert!(!CookiePath::sanitized(b"/a").matches(b"/b"));
        assert!(CookiePath::sanitized(b"/a").matches(b"/a/b"));
    }
}
