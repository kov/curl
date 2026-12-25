//! `.netrc` files (`lib/netrc.c`): the login and password a file gives
//! for a host, read when a transfer asks for them.
//!
//! The file is the user's, and read as untrusted input: bounded in size,
//! its tokens bounded in length, and anything it does not understand
//! passed over, as C passes it over. It holds passwords: what is read of
//! it, and each password taken from it, is a `Secret`, its room taken
//! whole first, so nothing of it is left in memory let go of.

use std::ffi::CStr;

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use crate::hash::Secret;

/// The longest line read, its newline included, as C's line buffer.
const MAX_LINE: usize = 16384 - 1;
/// The most of the file kept, comments left out.
const MAX_FILE: usize = 128 * 1024 - 1;
/// The longest login, password or machine name.
const MAX_TOKEN: usize = 4096 - 1;

/// Why no credentials came from the file (`NETRCcode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetrcError {
    /// No entry matches.
    NoMatch,
    /// The file is malformed: a token or line too long, a quote not
    /// closed, the file too large.
    Syntax,
    /// The file is not there, or is a directory.
    FileMissing,
    OutOfMemory,
}

impl NetrcError {
    /// As C's `Curl_netrc_strerror` says it.
    pub(crate) fn text(self) -> &'static str {
        match self {
            NetrcError::FileMissing => "no such file",
            NetrcError::NoMatch => "no matching entry",
            NetrcError::OutOfMemory => "out of memory",
            NetrcError::Syntax => "syntax error",
        }
    }
}

impl From<OutOfMemory> for NetrcError {
    fn from(_: OutOfMemory) -> Self {
        NetrcError::OutOfMemory
    }
}

/// The credentials an entry gives.
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Found {
    pub(crate) user: Vec<u8>,
    pub(crate) password: Secret<Vec<u8>>,
}

/// What C puts between the home directory and the file's name
/// (`DIR_CHAR`).
#[cfg(unix)]
const DIR_CHAR: u8 = b'/';
#[cfg(windows)]
const DIR_CHAR: u8 = b'\\';

/// Where the file is when the application names none: `$NETRC`, else
/// `.netrc` in `$HOME`, else in the user's home directory; a variable set
/// empty is as unset (`curl_getenv`).
pub(crate) fn default_path() -> Result<Option<Vec<u8>>, OutOfMemory> {
    path_from(curl_os::env::var, home_directory)
}

/// Where C looks next on Windows when the file [`default_path`] names is
/// missing: the old-style `_netrc` in the same home directory; none when
/// `$NETRC` named the file, or no home directory is known.
#[cfg(windows)]
pub(crate) fn old_style_path() -> Result<Option<Vec<u8>>, OutOfMemory> {
    old_style_from(curl_os::env::var, home_directory)
}

/// The user's home directory: as the user database has it, or on
/// Windows `%USERPROFILE%`, in the ANSI code page files are named in (C's
/// `curl_getenv("USERPROFILE")`).
fn home_directory() -> Result<Option<Vec<u8>>, OutOfMemory> {
    curl_os::users::home_directory()
}

/// [`default_path`], from the environment `var` reads and the user's
/// home directory `home` finds.
fn path_from(
    var: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, OutOfMemory>,
    home: impl FnOnce() -> Result<Option<Vec<u8>>, OutOfMemory>,
) -> Result<Option<Vec<u8>>, OutOfMemory> {
    if let Some(path) = var(b"NETRC")?.filter(|v| !v.is_empty()) {
        return Ok(Some(path));
    }
    in_home(var, home, b".netrc")
}

/// [`old_style_path`], from the environment `var` reads and the user's
/// home directory `home` finds.
#[cfg(any(windows, test))]
fn old_style_from(
    var: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, OutOfMemory>,
    home: impl FnOnce() -> Result<Option<Vec<u8>>, OutOfMemory>,
) -> Result<Option<Vec<u8>>, OutOfMemory> {
    if var(b"NETRC")?.is_some_and(|v| !v.is_empty()) {
        return Ok(None);
    }
    in_home(var, home, b"_netrc")
}

/// The file `name` in `$HOME`, else in the user's home directory `home`
/// finds.
fn in_home(
    var: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, OutOfMemory>,
    home: impl FnOnce() -> Result<Option<Vec<u8>>, OutOfMemory>,
    name: &[u8],
) -> Result<Option<Vec<u8>>, OutOfMemory> {
    let set = |name| Ok::<_, OutOfMemory>(var(name)?.filter(|v| !v.is_empty()));
    let mut path = match set(b"HOME")? {
        Some(home) => home,
        None => match home()? {
            Some(home) => home,
            None => return Ok(None),
        },
    };
    path.try_push(DIR_CHAR)?;
    path.try_extend_from_slice(name)?;
    Ok(Some(path))
}

/// The `.netrc` a handle's request read, kept until the request ends
/// (`store_netrc`): a request that scans again, as one let out of PENDING
/// does, scans what it read then, whatever the file holds now or whether
/// it is still there. The request's end lets it go (`multi_done`'s
/// `Curl_netrc_cleanup`), and so does the next transfer's start, for one
/// refused before it had a connection to end with.
#[derive(Debug, Default)]
pub(crate) struct Store {
    /// Made when a file is first read, a pointer on every handle until
    /// then: most never read one.
    kept: Option<Box<KeptFile>>,
}

/// A file read whole, and the name it was read by.
#[derive(Debug)]
struct KeptFile {
    path: Vec<u8>,
    text: Secret<Vec<u8>>,
}

impl Store {
    /// The text of the file at `path`, to be scanned: the text kept if
    /// it was read by that name, else the file read now and kept. A file
    /// that cannot be read leaves nothing kept (`netrc_scan_file`).
    pub(crate) fn text(&mut self, path: &CStr) -> Result<&[u8], NetrcError> {
        let kept = match self.kept.take() {
            Some(kept) if kept.path == path.to_bytes() => kept,
            _ => {
                let text = load(path)?;
                let mut name = Vec::new();
                name.try_extend_from_slice(path.to_bytes())?;
                try_box(KeptFile { path: name, text })?
            }
        };
        Ok(self.kept.insert(kept).text.bytes())
    }

    /// The text kept let go of, as the request ends.
    pub(crate) fn clear(&mut self) {
        self.kept = None;
    }

    /// Nothing is kept.
    #[cfg(test)]
    pub(crate) fn is_clear(&self) -> bool {
        self.kept.is_none()
    }
}

/// The file at `path`, its comment lines left out (`file2memory`).
fn load(path: &CStr) -> Result<Secret<Vec<u8>>, NetrcError> {
    let Ok(file) = curl_os::fs::open_read(path) else {
        return Err(NetrcError::FileMissing);
    };
    let size = match file.metadata() {
        Ok(m) if m.is_dir() => return Err(NetrcError::FileMissing),
        Ok(m) => usize::try_from(m.len()).unwrap_or(usize::MAX),
        Err(_) => 0,
    };
    // Read as text (`FOPEN_READTEXT`).
    read_kept(
        &mut curl_os::text::Reader::new(file, curl_os::text::Mode::TEXT),
        size,
    )
}

/// What `input` holds, its comment lines left out; a read interrupted is
/// tried again, one failing is malformed, as C's `Curl_get_line` says.
/// `size` is what the file is expected to hold: room for that is taken
/// first, and more as more is read.
fn read_kept(input: &mut impl std::io::Read, size: usize) -> Result<Secret<Vec<u8>>, NetrcError> {
    let mut kept = Kept::new(size)?;
    let mut chunk = Secret::new([0u8; 4096]);
    loop {
        match input.read(chunk.bytes_mut()) {
            Ok(0) => return kept.finish(),
            Ok(n) => kept.feed(&chunk.bytes()[..n])?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(NetrcError::Syntax),
        }
    }
}

/// A file's lines as they are read, but those whose first non-blank byte
/// is `#`, each ended by a newline: room for a file of the size expected
/// taken first, the newline a last line may lack included, and never more
/// than the most of each.
struct Kept {
    text: Secret<Vec<u8>>,
    /// The line being read.
    line: Secret<Vec<u8>>,
}

/// Room in `buf` for `more` bytes past those it holds, `most` in all at
/// most: a buffer outgrown at least doubles, as C's `dynbuf` does.
fn room(buf: &mut Secret<Vec<u8>>, more: usize, most: usize) -> Result<(), OutOfMemory> {
    let need = buf.len() + more;
    debug_assert!(need <= most, "checked against the most first");
    if need > buf.capacity() {
        buf.grow_to(need.max(buf.capacity().saturating_mul(2)).min(most))?;
    }
    Ok(())
}

impl Kept {
    fn new(size: usize) -> Result<Kept, OutOfMemory> {
        let size = size.saturating_add(1);
        Ok(Kept {
            text: Secret::with_capacity(size.min(MAX_FILE))?,
            line: Secret::with_capacity(size.min(MAX_LINE))?,
        })
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Result<(), NetrcError> {
        while !bytes.is_empty() {
            let end = bytes.iter().position(|&b| b == b'\n');
            let take = end.map_or(bytes.len(), |at| at + 1);
            if self.line.len() + take > MAX_LINE {
                return Err(NetrcError::Syntax);
            }
            room(&mut self.line, take, MAX_LINE)?;
            self.line.extend(&bytes[..take]);
            bytes = &bytes[take..];
            if end.is_some() {
                self.keep_line()?;
            }
        }
        Ok(())
    }

    fn keep_line(&mut self) -> Result<(), NetrcError> {
        let blanks = self.line.bytes().iter().take_while(|&&b| blank(b)).count();
        let line = &self.line.bytes()[blanks..];
        if line.first() != Some(&b'#') {
            if self.text.len() + line.len() > MAX_FILE {
                return Err(NetrcError::Syntax);
            }
            room(&mut self.text, line.len(), MAX_FILE)?;
            self.text.extend(line);
        }
        self.line.clear();
        Ok(())
    }

    /// The text kept, the last line given its newline.
    fn finish(mut self) -> Result<Secret<Vec<u8>>, NetrcError> {
        if self.line.len() > 0 {
            self.feed(b"\n")?;
        }
        Ok(self.text)
    }
}

#[cfg(test)]
fn without_comments(raw: &[u8]) -> Result<Vec<u8>, NetrcError> {
    let mut kept = Kept::new(raw.len())?;
    kept.feed(raw)?;
    Ok(kept.finish()?.bytes().to_vec())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Eof,
    /// Its text is in the lexer's `literal`.
    Literal,
    Machine,
    Default,
    Account,
    Login,
    Password,
    Macdef,
    Junk,
}

/// The file's tokens, one at a time, one of which can be put back.
struct Lexer<'a> {
    text: &'a [u8],
    at: usize,
    /// Room for the longest taken first.
    literal: Secret<Vec<u8>>,
    pushed: Option<Token>,
}

fn blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn newline(b: u8) -> bool {
    b == b'\r' || b == b'\n'
}

impl<'a> Lexer<'a> {
    fn new(text: &'a [u8]) -> Result<Lexer<'a>, OutOfMemory> {
        // C reads the text as a string: a zero byte ends it.
        let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        Ok(Lexer {
            text: &text[..end],
            at: 0,
            literal: Secret::with_capacity(MAX_TOKEN)?,
            pushed: None,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    /// Past blanks, then carriage returns, then a newline, again and
    /// again: blanks after a carriage return not before a newline stop
    /// it, as C's do (`netrc_skip_blanks`).
    fn skip_blanks(&mut self) {
        loop {
            while self.peek().is_some_and(blank) {
                self.at += 1;
            }
            while self.peek() == Some(b'\r') {
                self.at += 1;
            }
            if self.peek() != Some(b'\n') {
                return;
            }
            self.at += 1;
        }
    }

    /// Past the next empty line, which ends a macro.
    fn skip_to_empty_line(&mut self) {
        while let Some(b) = self.peek() {
            self.at += 1;
            if b == b'\n' {
                while self.peek() == Some(b'\r') {
                    self.at += 1;
                }
                if self.peek() == Some(b'\n') {
                    return;
                }
            }
        }
    }

    fn add(&mut self, bytes: &[u8]) -> Result<(), NetrcError> {
        if self.literal.len() + bytes.len() > MAX_TOKEN {
            return Err(NetrcError::Syntax);
        }
        self.literal.extend(bytes);
        Ok(())
    }

    /// A quoted literal, after its opening quote: `\n`, `\r` and `\t`
    /// escaped, any other byte after a backslash taken as it is.
    fn quoted(&mut self) -> Result<(), NetrcError> {
        self.at += 1;
        let mut escape = false;
        while let Some(mut b) = self.peek() {
            self.at += 1;
            if escape {
                escape = false;
                b = match b {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    other => other,
                };
            } else if b == b'\\' {
                escape = true;
                continue;
            } else if b == b'"' {
                return Ok(());
            }
            self.add(&[b])?;
        }
        Err(NetrcError::Syntax)
    }

    /// The next token; a bare word is a literal if one is `wanted`, else
    /// a keyword or junk.
    fn next(&mut self, wanted: bool) -> Result<Token, NetrcError> {
        if let Some(token) = self.pushed.take() {
            return Ok(token);
        }
        self.literal.clear();
        self.skip_blanks();
        match self.peek() {
            None => Ok(Token::Eof),
            Some(b'"') => {
                self.quoted()?;
                Ok(Token::Literal)
            }
            Some(_) => {
                let start = self.at;
                while self.peek().is_some_and(|b| !blank(b) && !newline(b)) {
                    self.at += 1;
                }
                let word = &self.text[start..self.at];
                if wanted {
                    // An empty word, a blank after a carriage return, is
                    // an empty literal.
                    self.add(word)?;
                    return Ok(Token::Literal);
                }
                if word.is_empty() {
                    return Err(NetrcError::Syntax);
                }
                if word[0] == b'#' {
                    // A comment, to the line's end.
                    while self.peek().is_some_and(|b| b != b'\n') {
                        self.at += 1;
                    }
                    return Ok(Token::Junk);
                }
                let is = |name: &str| word.eq_ignore_ascii_case(name.as_bytes());
                Ok(if is("machine") {
                    Token::Machine
                } else if is("default") {
                    Token::Default
                } else if is("account") {
                    Token::Account
                } else if is("login") {
                    Token::Login
                } else if is("password") {
                    Token::Password
                } else if is("macdef") {
                    Token::Macdef
                } else {
                    Token::Junk
                })
            }
        }
    }
}

/// The entry being read.
#[derive(Default)]
struct Entry {
    matches_host: bool,
    /// It named a login, of another user's pair passed over too: a
    /// password it gives alone after is not for any user.
    had_login: bool,
    login: Option<Vec<u8>>,
    password: Option<Secret<Vec<u8>>>,
}

/// The credentials `text` gives for `host`, and for `user` if one is
/// named: the first entry for the host, or `default`, with a login (the
/// user's, with a password) or a password alone. An entry's first login
/// and password for the user are what it gives, whatever follows them
/// (`netrc_scan`).
pub(crate) fn scan(text: &[u8], host: &[u8], user: Option<&[u8]>) -> Result<Found, NetrcError> {
    let user = user.filter(|u| !u.is_empty());
    let mut lexer = Lexer::new(text)?;
    let mut entry = Entry::default();
    loop {
        let token = lexer.next(false)?;
        if matches!(
            token,
            Token::Eof | Token::Machine | Token::Default | Token::Macdef
        ) {
            if let Some(found) = end_entry(&mut entry, user)? {
                return Ok(found);
            }
            entry = Entry::default();
        }
        match token {
            Token::Eof => return Err(NetrcError::NoMatch),
            Token::Machine => match lexer.next(true)? {
                Token::Literal => {
                    entry.matches_host = lexer.literal.bytes().eq_ignore_ascii_case(host);
                }
                other => lexer.pushed = Some(other),
            },
            Token::Default => entry.matches_host = true,
            Token::Account => account(&mut lexer)?,
            Token::Login => {
                if literal(&mut lexer, entry.matches_host)? {
                    let mut login = Vec::new();
                    login.try_extend_from_slice(lexer.literal.bytes())?;
                    entry.login = Some(login);
                    entry.had_login = true;
                }
            }
            Token::Password => {
                if literal(&mut lexer, entry.matches_host)? {
                    entry.password = Some(lexer.literal.try_clone()?);
                }
            }
            Token::Macdef => lexer.skip_to_empty_line(),
            Token::Literal | Token::Junk => {}
        }
        if entry.login.is_some() && entry.password.is_some() {
            if let Some(found) = end_entry(&mut entry, user)? {
                return Ok(found);
            }
            // Another user's: the entry may go on to give this one's.
            (entry.login, entry.password) = (None, None);
        }
    }
}

/// An account's name passed over, one starting with `#` too, but not a
/// keyword that starts what comes next: it had no name
/// (`netrc_scan_account`).
fn account(lexer: &mut Lexer<'_>) -> Result<(), NetrcError> {
    lexer.skip_blanks();
    let named = lexer.peek() == Some(b'#');
    let token = lexer.next(named)?;
    if matches!(
        token,
        Token::Eof | Token::Machine | Token::Default | Token::Macdef
    ) {
        lexer.pushed = Some(token);
    }
    Ok(())
}

/// Whether a literal follows a keyword, in the lexer's `literal`, and is
/// to be `kept`; anything else is put back.
fn literal(lexer: &mut Lexer<'_>, kept: bool) -> Result<bool, NetrcError> {
    match lexer.next(true)? {
        Token::Literal => Ok(kept),
        other => {
            lexer.pushed = Some(other);
            Ok(false)
        }
    }
}

/// What the entry gives, if it is the one (`netrc_scan_end_entry`).
fn end_entry(entry: &mut Entry, user: Option<&[u8]>) -> Result<Option<Found>, NetrcError> {
    if !entry.matches_host {
        return Ok(None);
    }
    let found = match (&entry.login, user) {
        // Compared as C's `Curl_timestrcmp` compares them.
        (Some(login), Some(user)) => {
            crate::auth::creds::same_secret(login, user) && entry.password.is_some()
        }
        (Some(_), None) => true,
        (None, _) => entry.password.is_some() && !entry.had_login,
    };
    if !found {
        return Ok(None);
    }
    let user = match user {
        Some(user) => {
            let mut copy = Vec::new();
            copy.try_extend_from_slice(user)?;
            copy
        }
        None => entry.login.take().unwrap_or_default(),
    };
    Ok(Some(Found {
        user,
        password: entry.password.take().unwrap_or_else(Secret::empty),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &[u8] = b"machine example.com login admin password passwd\n\
        machine curl.example.com login none password none\n";

    fn found(user: &str, password: &str) -> Result<Found, NetrcError> {
        Ok(Found {
            user: user.as_bytes().to_vec(),
            password: Secret::joined(&[password.as_bytes()]).unwrap(),
        })
    }

    /// The file and its tokens are read where their room was taken whole
    /// first: a password read in is never moved as it grows, leaving a
    /// copy of it in memory let go of.
    #[test]
    fn a_password_is_read_where_its_room_was_taken() {
        let password = "p".repeat(MAX_TOKEN);
        let file = format!("machine h login u password \"{password}\"\n");
        let text = read_kept(&mut file.as_bytes(), file.len()).unwrap();
        let mut lexer = Lexer::new(text.bytes()).unwrap();
        let at = lexer.literal.bytes().as_ptr();
        while lexer.next(true).unwrap() != Token::Eof {
            assert_eq!(lexer.literal.bytes().as_ptr(), at, "moved as it grew");
        }
        let found = scan(text.bytes(), b"h", None).unwrap();
        assert_eq!(found.password.bytes(), password.as_bytes());
    }

    /// The netrc file of test 1304, which runs unit1304.
    fn file_1304() -> Vec<u8> {
        crate::proto::http1::fixture::section(1304, "client", "file")
            .expect("test 1304 has a file")
            .text
    }

    /// The quoted string after `marker` in a C expression.
    fn quoted_after<'a>(expr: &'a str, marker: &str) -> Option<&'a str> {
        let at = expr.find(marker)? + marker.len();
        let rest = expr[at..].trim_start().strip_prefix('"')?;
        Some(&rest[..rest.find('"')?])
    }

    /// Unit 1304: hosts and users found and not, in test 1304's file. Its
    /// scans and what it expects of each are read from its source: the
    /// result each `fail_unless` compares, and the login and password a
    /// found entry gives.
    #[test]
    fn unit1304_finds_entries() {
        const SRC: &str = "tests/unit/unit1304.c";
        let holds = |c: &str| match c {
            "!(defined(CURL_DISABLE_NETRC))" => true,
            "!(!(defined(CURL_DISABLE_NETRC)))" => false,
            other => panic!("{other}"),
        };
        let file = file_1304();
        // The scans of the file the test is given, `arg`.
        let scans: Vec<_> = crate::c_source::every_call(SRC, "Curl_netrc_scan", holds)
            .into_iter()
            .filter(|args| args[4].word() == "arg")
            .collect();
        // What follows each: its result, then the entry's fields.
        let mut expected: Vec<(bool, Option<String>, Option<String>)> = Vec::new();
        for check in crate::c_source::every_call(SRC, "fail_unless", holds) {
            // A check of a call alone, such as `t1304_no_passwd(cr_out)`,
            // holds of an entry not found.
            let crate::c_source::Value::Word(expr) = &check[0] else {
                continue;
            };
            let expr = expr.as_str();
            match expr {
                "res == NETRC_OK" => expected.push((true, None, None)),
                "res == NETRC_NO_MATCH" => expected.push((false, None, None)),
                _ => {
                    let Some(last) = expected.last_mut() else {
                        continue;
                    };
                    if let Some(p) = quoted_after(expr, "Curl_creds_passwd(cr_out),") {
                        last.2 = Some(p.to_owned());
                    } else if let Some(u) = quoted_after(expr, "Curl_creds_user(cr_out),") {
                        last.1 = Some(u.to_owned());
                    }
                }
            }
        }
        assert_eq!(scans.len(), 8);
        assert_eq!(scans.len(), expected.len());
        for (args, (ok, user, password)) in scans.iter().zip(&expected) {
            let (host, who) = (args[2].str(), args[3].bytes());
            let got = scan(&file, host, who);
            let show = (
                String::from_utf8_lossy(host),
                who.map(String::from_utf8_lossy),
            );
            if *ok {
                let (user, password) = (user.as_deref().unwrap(), password.as_deref().unwrap());
                assert_eq!(got, found(user, password), "{show:?}");
            } else {
                assert_eq!(got, Err(NetrcError::NoMatch), "{show:?}");
            }
        }
    }

    /// A host matches in any case, and an empty user is no user.
    #[test]
    fn finds_a_host_in_any_case_and_no_user_for_an_empty_one() {
        let file = file_1304();
        assert_eq!(
            scan(&file, b"EXAMPLE.com", Some(b"admin")),
            found("admin", "passwd")
        );
        assert_eq!(
            scan(&file, b"example.com", Some(b"")),
            found("admin", "passwd")
        );
    }

    /// Unit 1304's tables, read from its source: the empty literals, and
    /// the entries whose first login and password, comments and accounts
    /// decide what they give, some for a user named. Each file's text is
    /// scanned for `example.com` afresh.
    #[test]
    fn unit1304_reads_its_tables() {
        for (table, rows_there) in [
            ("static void t1304_empty_literals(", 8),
            ("static void t1304_first_pair(", 38),
        ] {
            let rows = crate::c_source::table("tests/unit/unit1304.c", table, |c| panic!("{c}"));
            assert_eq!(rows.len(), rows_there, "{table}");
            for row in &rows {
                let none = crate::c_source::Value::Word("NULL".to_owned());
                let (content, user, result, login, passwd) = match row.group() {
                    [content, result, login, passwd] => (content, &none, result, login, passwd),
                    [content, user, result, login, passwd] => {
                        (content, user, result, login, passwd)
                    }
                    _ => panic!("{row:?}"),
                };
                let got = scan(content.str(), b"example.com", user.bytes());
                let show = String::from_utf8_lossy(content.str());
                match result.word() {
                    "NETRC_OK" => {
                        let want = Found {
                            user: login.str().to_vec(),
                            password: Secret::joined(&[passwd.str()]).unwrap(),
                        };
                        assert_eq!(got, Ok(want), "{show} {user:?}");
                    }
                    "NETRC_NO_MATCH" => {
                        assert_eq!(got, Err(NetrcError::NoMatch), "{show} {user:?}");
                    }
                    other => panic!("{other}"),
                }
            }
        }
    }

    /// Quotes, escapes, macros, keywords in any case, and what is passed
    /// over; a user named is found only with a password.
    #[test]
    fn reads_the_rest_of_the_grammar() {
        let scan =
            |text: &str, user: Option<&str>| scan(text.as_bytes(), b"h", user.map(str::as_bytes));
        assert_eq!(
            scan("MACHINE h LOGIN \"a b\\\"\\n\" PASSWORD p\\x", None),
            found("a b\"\n", "p\\x")
        );
        assert_eq!(
            scan("macdef m\nmachine h login x\n\nmachine h login y", None),
            found("y", ""),
            "a macro runs to an empty line"
        );
        assert_eq!(scan("junk machine h junk login u", None), found("u", ""));
        assert_eq!(
            scan("machine h login u\nmachine h login u password p", Some("u")),
            found("u", "p")
        );
        assert_eq!(scan("machine h password p", Some("me")), found("me", "p"));
        assert_eq!(scan("machine h account a login u", None), found("u", ""));
        assert_eq!(
            scan("machine h login \"open", None),
            Err(NetrcError::Syntax)
        );
        assert_eq!(scan("machine", None), Err(NetrcError::NoMatch));
        assert_eq!(scan("machine h login", None), Err(NetrcError::NoMatch));
        assert_eq!(scan("machine h\0 login u", None), Err(NetrcError::NoMatch));
        // A blank after a carriage return is an empty word: a syntax
        // error where a keyword is due, an empty literal where one is.
        assert_eq!(scan("machine h\r login u", None), Err(NetrcError::Syntax));
        assert_eq!(scan("machine h login\r u", None), found("", ""));
        assert_eq!(scan("machine h\r\nlogin u\r\n", None), found("u", ""));
        let long = format!("machine h login {}", "x".repeat(MAX_TOKEN));
        assert_eq!(scan(&long, None), found(&"x".repeat(MAX_TOKEN), ""));
        let longer = format!("machine h login {}", "x".repeat(MAX_TOKEN + 1));
        assert_eq!(scan(&longer, None), Err(NetrcError::Syntax));
    }

    /// Comment lines go as the file is read; every line ends with a
    /// newline; a line or a file too long is malformed.
    #[test]
    fn leaves_out_comments_and_bounds_lines() {
        assert_eq!(
            without_comments(b"a\n  # c\n\t#d\nb").unwrap(),
            b"a\nb\n".to_vec()
        );
        let line = vec![b'x'; MAX_LINE - 1];
        assert!(without_comments(&line).is_ok());
        let line = vec![b'x'; MAX_LINE];
        assert_eq!(without_comments(&line), Err(NetrcError::Syntax));
        let mut many = Vec::new();
        while many.len() <= MAX_FILE {
            many.extend_from_slice(&[b'x'; 99]);
            many.push(b'\n');
        }
        assert_eq!(without_comments(&many), Err(NetrcError::Syntax));
        let comments: Vec<u8> = many
            .iter()
            .map(|&b| if b == b'x' { b'#' } else { b })
            .collect();
        assert_eq!(
            without_comments(&comments).unwrap(),
            b"".to_vec(),
            "only what is kept counts"
        );
    }

    /// C's bounds (`MAX_NETRC_LINE`, `MAX_NETRC_FILE`, `MAX_NETRC_TOKEN`),
    /// each a buffer of that size with room for its terminator.
    #[test]
    fn bounds_lines_files_and_tokens_as_c() {
        let mut line = vec![b'x'; 16382];
        line.push(b'\n');
        assert!(without_comments(&line).is_ok());
        line.insert(0, b'x');
        assert_eq!(without_comments(&line), Err(NetrcError::Syntax));
        // 131071 bytes kept, in lines.
        let mut file = Vec::new();
        for _ in 0..1310 {
            file.extend_from_slice(&[b'x'; 99]);
            file.push(b'\n');
        }
        file.extend_from_slice(&[b'x'; 70]);
        assert_eq!(without_comments(&file).map(|t| t.len()), Ok(131071));
        file.push(b'x');
        assert_eq!(without_comments(&file), Err(NetrcError::Syntax));
        let token = |n: usize| {
            let text = format!("machine h login {}", "x".repeat(n));
            scan(text.as_bytes(), b"h", None).map(|f| f.user.len())
        };
        assert_eq!(token(4095), Ok(4095));
        assert_eq!(token(4096), Err(NetrcError::Syntax));
    }

    /// A macro ends only at an empty line, carriage returns allowed
    /// before its newline.
    #[test]
    fn ends_a_macro_at_an_empty_line() {
        let scan = |text: &str| scan(text.as_bytes(), b"h", None);
        assert_eq!(
            scan("macdef m\nbody\n\rmachine h login b"),
            Err(NetrcError::NoMatch)
        );
        assert_eq!(
            scan("macdef m\nbody\n\r\r\nmachine h login b"),
            found("b", "")
        );
    }

    /// Room for the file's own size is taken first, never more than the
    /// most C reads; a file longer than its size said is read whole all
    /// the same.
    #[test]
    fn takes_room_for_the_size_of_the_file() {
        let small = Kept::new(10).unwrap();
        assert_eq!((small.text.capacity(), small.line.capacity()), (11, 11));
        let big = Kept::new(usize::MAX).unwrap();
        assert_eq!(
            (big.text.capacity(), big.line.capacity()),
            (MAX_FILE, MAX_LINE)
        );
        let file = b"machine h login u password p\n".repeat(50);
        let text = read_kept(&mut &file[..], 3).unwrap();
        assert_eq!(text.bytes(), &file[..]);
        let exact = read_kept(&mut &file[..], file.len()).unwrap();
        assert_eq!(exact.capacity(), file.len() + 1, "grew though it fit");
    }

    /// A store scans the text it kept for as long as it keeps it, the
    /// file changed or gone, as C's `netrc_scan_file` scans its loaded
    /// copy: a file named otherwise is read anew, one that cannot be read
    /// leaves nothing kept, and one let go of is read again.
    #[test]
    fn a_store_scans_what_it_kept_until_let_go() {
        let base =
            std::env::temp_dir().join(format!("curl-core-netrc-store-{}", std::process::id()));
        let at = |n: &str| {
            let p = base.with_extension(n);
            let mut c = p.as_os_str().as_encoded_bytes().to_vec();
            c.push(0);
            (p, std::ffi::CString::from_vec_with_nul(c).unwrap())
        };
        let ((a, a_name), (b, b_name)) = (at("a"), at("b"));
        let mut store = Store::default();
        let scan = |store: &mut Store, name: &CStr| {
            store.text(name).and_then(|text| scan(text, b"h", None))
        };
        std::fs::write(&a, b"machine h login u password p\n").unwrap();
        assert_eq!(scan(&mut store, &a_name), found("u", "p"));
        std::fs::write(&a, b"machine h login n password q\n").unwrap();
        assert_eq!(scan(&mut store, &a_name), found("u", "p"));
        std::fs::remove_file(&a).unwrap();
        assert_eq!(scan(&mut store, &a_name), found("u", "p"));
        std::fs::write(&b, b"machine h login b password c\n").unwrap();
        assert_eq!(scan(&mut store, &b_name), found("b", "c"));
        std::fs::remove_file(&b).unwrap();
        assert_eq!(scan(&mut store, &a_name), Err(NetrcError::FileMissing));
        std::fs::write(&a, b"machine h login n password q\n").unwrap();
        assert_eq!(scan(&mut store, &a_name), found("n", "q"));
        std::fs::write(&a, b"machine h login m password r\n").unwrap();
        store.clear();
        assert_eq!(scan(&mut store, &a_name), found("m", "r"));
        std::fs::remove_file(&a).unwrap();
    }

    /// A read interrupted is made again; one failing is a syntax error,
    /// as C's `Curl_get_line` failing is.
    #[test]
    fn reads_again_when_interrupted() {
        use std::io::{Error, ErrorKind};
        struct Reads(Vec<Result<&'static [u8], ErrorKind>>);
        impl std::io::Read for Reads {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                assert!(!self.0.is_empty(), "read after the end");
                match self.0.remove(0) {
                    Ok(bytes) => {
                        buf[..bytes.len()].copy_from_slice(bytes);
                        Ok(bytes.len())
                    }
                    Err(kind) => Err(Error::from(kind)),
                }
            }
        }
        let mut interrupted = Reads(vec![
            Ok(b"machine h\n"),
            Err(ErrorKind::Interrupted),
            Ok(b"login u"),
            Ok(b""),
        ]);
        assert_eq!(
            read_kept(&mut interrupted, 0).map(|t| t.bytes().to_vec()),
            Ok(b"machine h\nlogin u\n".to_vec())
        );
        let mut failing = Reads(vec![Ok(b"machine h\n"), Err(ErrorKind::Other)]);
        assert_eq!(
            read_kept(&mut failing, 0).map(|t| t.bytes().to_vec()),
            Err(NetrcError::Syntax)
        );
    }

    /// `$NETRC`, else `.netrc` in `$HOME`, else in the user's home
    /// directory; one set empty is as unset, as `curl_getenv` returns
    /// none for it; a refused copy is out of memory.
    #[test]
    fn finds_the_file_as_c() {
        type Env<'a> = &'a [(&'a [u8], &'a [u8])];
        let path = |env: Env<'_>, home: Option<&[u8]>| {
            path_from(
                |name| {
                    Ok(env
                        .iter()
                        .find(|(n, _)| *n == name)
                        .map(|(_, v)| v.to_vec()))
                },
                || Ok(home.map(<[u8]>::to_vec)),
            )
        };
        let netrc: Env<'_> = &[(b"NETRC", b"/n/rc"), (b"HOME", b"/h")];
        assert_eq!(path(netrc, Some(b"/pw")), Ok(Some(b"/n/rc".to_vec())));
        let home: Env<'_> = &[(b"NETRC", b""), (b"HOME", b"/h")];
        assert_eq!(path(home, Some(b"/pw")), Ok(Some(joined(b"/h", b".netrc"))));
        let none: Env<'_> = &[(b"NETRC", b""), (b"HOME", b"")];
        assert_eq!(
            path(none, Some(b"/pw")),
            Ok(Some(joined(b"/pw", b".netrc")))
        );
        assert_eq!(path(none, None), Ok(None));
        let refused = path_from(|_| Err(OutOfMemory), || Ok(None));
        assert_eq!(refused, Err(OutOfMemory));
    }

    /// `dir`, C's `DIR_CHAR`, then `name`.
    fn joined(dir: &[u8], name: &[u8]) -> Vec<u8> {
        [dir, &[DIR_CHAR], name].concat()
    }

    /// Windows' fallback, the old-style `_netrc`, sits where `.netrc`
    /// would, and is none when `$NETRC` named the file, as C's `home` is
    /// unset then.
    #[test]
    fn the_old_style_file_is_beside_the_default_one() {
        type Env<'a> = &'a [(&'a [u8], &'a [u8])];
        let path = |env: Env<'_>, home: Option<&[u8]>| {
            old_style_from(
                |name| {
                    Ok(env
                        .iter()
                        .find(|(n, _)| *n == name)
                        .map(|(_, v)| v.to_vec()))
                },
                || Ok(home.map(<[u8]>::to_vec)),
            )
        };
        let netrc: Env<'_> = &[(b"NETRC", b"/n/rc"), (b"HOME", b"/h")];
        assert_eq!(path(netrc, Some(b"/pw")), Ok(None));
        let home: Env<'_> = &[(b"NETRC", b""), (b"HOME", b"/h")];
        assert_eq!(path(home, Some(b"/pw")), Ok(Some(joined(b"/h", b"_netrc"))));
        let none: Env<'_> = &[(b"HOME", b"")];
        assert_eq!(
            path(none, Some(b"/pw")),
            Ok(Some(joined(b"/pw", b"_netrc")))
        );
        assert_eq!(path(none, None), Ok(None));
    }

    /// The process's own environment: `$NETRC` if it is set, else a
    /// `.netrc` in a home directory.
    #[test]
    fn the_default_path_is_the_environment_s() {
        let path = default_path().unwrap().expect("a home under the tests");
        match std::env::var_os("NETRC").filter(|n| !n.is_empty()) {
            Some(n) => assert_eq!(path, n.as_encoded_bytes()),
            None => {
                let tail = joined(b"", b".netrc");
                assert!(path.len() > 7 && path.ends_with(&tail), "{path:?}");
            }
        }
    }

    const WORDS: &[&[u8]] = &[
        b"machine",
        b"default",
        b"login",
        b"password",
        b"account",
        b"macdef",
        b"example.com",
        b"curl.example.com",
        b"admin",
        b"passwd",
        b" ",
        b"\t",
        b"\n",
        b"\r\n",
        b"\n\n",
        b"#",
        b"\"",
        b"\\",
        b"\\n",
        b"\0",
        b"x",
    ];
    const FILES: &[&[u8]] = &[
        FILE,
        b"# comment\ndefault login anonymous password \"a b\\\"c\"\n",
        b"macdef init\ncd /\n\nmachine example.com password only\n",
        b"machine example.com login admin account x password\n",
    ];
    const HOSTS: &[&[u8]] = &[b"example.com", b"curl.example.com", b"other"];
    const USERS: &[&[u8]] = &[b"admin", b"none", b"anonymous", b""];

    /// `pieces`, as a file read gives them.
    struct Pieces<'a>(std::vec::IntoIter<&'a [u8]>);

    impl std::io::Read for Pieces<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(piece) = self.0.next() else {
                return Ok(0);
            };
            // A piece longer than the buffer comes in turns.
            let n = piece.len().min(buf.len());
            buf[..n].copy_from_slice(&piece[..n]);
            if n < piece.len() {
                let rest: Vec<&[u8]> = std::iter::once(&piece[n..])
                    .chain(self.0.by_ref())
                    .collect();
                self.0 = rest.into_iter();
            }
            Ok(n)
        }
    }

    proptest::proptest! {
        #![proptest_config(crate::untrusted::config(256))]

        /// Any file is read alike in any pieces, and scanned for any host
        /// and user to credentials C's buffers hold, or refused.
        #[test]
        fn any_file_is_read_and_scanned(
            raw in crate::untrusted::input(WORDS, FILES, 40),
            cuts in crate::untrusted::cuts(),
            host in proptest::sample::select(HOSTS),
            user in proptest::option::of(proptest::sample::select(USERS)),
        ) {
            let whole = without_comments(&raw);
            let pieces = crate::untrusted::pieces(&raw, &cuts);
            // Room for none of it first: the room taken grows as it is read.
            let read = read_kept(&mut Pieces(pieces.into_iter()), 0).map(|t| t.bytes().to_vec());
            proptest::prop_assert_eq!(read, whole.clone());
            if let Ok(text) = whole
                && let Ok(found) = scan(&text, host, user)
            {
                proptest::prop_assert!(found.user.len() <= MAX_TOKEN);
                proptest::prop_assert!(found.password.len() <= MAX_TOKEN);
            }
        }
    }
}
