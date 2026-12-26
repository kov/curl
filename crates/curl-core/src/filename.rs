//! What the name of a file, as a peer gives it, may do to who saves the
//! file by it: name another directory, or, on Windows, another drive, a
//! stream of a file or a device. One rule, for the names of an FTP
//! listing and for the tool's output files.

/// The system whose rules a name is read by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Unix,
}

impl Platform {
    /// The one this is built for.
    pub const HERE: Platform = if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Unix
    };

    /// Whether `b` in a name ends a directory's part of it or, on Windows,
    /// a drive's or a file's before one of its streams.
    pub fn separates(self, b: u8) -> bool {
        b == b'/' || (self == Platform::Windows && matches!(b, b'\\' | b':'))
    }

    /// Whether a file made by `name` in a directory is a file there.
    fn plain(self, name: &[u8]) -> bool {
        !name.iter().any(|&b| self.separates(b))
            && (self != Platform::Windows || device(name).is_none())
    }
}

/// The name of a file in a listing a server gave: one that names a file in
/// the directory listed and nothing else.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ListedName<'n>(&'n [u8]);

impl<'n> ListedName<'n> {
    /// `name`, if it is one on `platform`.
    pub(crate) fn new(name: &'n [u8], platform: Platform) -> Option<ListedName<'n>> {
        platform.plain(name).then_some(ListedName(name))
    }

    pub(crate) fn bytes(self) -> &'n [u8] {
        self.0
    }
}

/// Where the device's name ends, the blanks after it in, if Windows may
/// take `name` for one of its devices: `NUL` alone, and with an extension
/// or a stream after it (`rename_if_reserved_dos`).
pub fn device(name: &[u8]) -> Option<usize> {
    let end = reserved(name)?;
    let blanks = name[end..].iter().take_while(|&&b| b == b' ').count();
    let end = end + blanks;
    matches!(name.get(end), None | Some(b'.' | b':')).then_some(end)
}

/// How long the reserved device name `name` starts with is
/// (`prefix_reserved`). `COM` and `LPT` take a digit from 1 to 9, or a
/// superscript 1, 2 or 3 in Latin-1 or UTF-8, which Windows takes for one.
fn reserved(name: &[u8]) -> Option<usize> {
    let starts = |prefix: &[u8]| {
        name.get(..prefix.len())
            .is_some_and(|n| n.eq_ignore_ascii_case(prefix))
    };
    if starts(b"COM") || starts(b"LPT") {
        return match &name[3..] {
            [b'1'..=b'9' | 0xb9 | 0xb2 | 0xb3, ..] => Some(4),
            [0xc2, 0xb9 | 0xb2 | 0xb3, ..] => Some(5),
            _ => None,
        };
    }
    if [b"CON", b"PRN", b"AUX", b"NUL"]
        .into_iter()
        .any(|p| starts(p))
    {
        return Some(3);
    }
    starts(b"CLOCK$").then_some(6)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a listing may name on each platform: no other directory and,
    /// on Windows, no other drive, no stream and no device.
    #[test]
    fn a_listed_name_is_a_file_of_the_directory() {
        for (name, unix, windows) in [
            (&b"a.txt"[..], true, true),
            (b"..", true, true),
            (b"d/a", false, false),
            (b"..\\a", true, false),
            (b"C:a", true, false),
            (b"a:s", true, false),
            (b"NUL", true, false),
            (b"con.txt", true, false),
            (b"aux .c", true, false),
            (b"com1", true, false),
            (b"LPT\xc2\xb2", true, false),
            (b"console", true, true),
            (b"nul-1.txt", true, true),
            (b"a.nul", true, true),
            (b"com10", true, true),
            (b"com0", true, true),
        ] {
            let taken = |p| ListedName::new(name, p).map(ListedName::bytes) == Some(name);
            assert_eq!(
                (taken(Platform::Unix), taken(Platform::Windows)),
                (unix, windows),
                "{}",
                name.escape_ascii()
            );
        }
    }
}
