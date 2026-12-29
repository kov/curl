//! Files the library writes whole, in place of what they held
//! (`Curl_fopen`): written under a name of their own beside the file and
//! renamed over it once complete, so that a reader never sees half of
//! one. A file that is not a regular one is written in place.

#[cfg(unix)]
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use curl_alloc::{OutOfMemory, TryVec as _};
use curl_os::fs::{self, Keep};
use curl_os::text::{Mode, Writer};

/// Why a file could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveError {
    OutOfMemory,
    /// It could not be opened, written or renamed (`CURLE_WRITE_ERROR`).
    Write,
    /// It holds what was not read from it, and would be lost: it is left
    /// as it was.
    NotAllRead,
}

impl From<OutOfMemory> for SaveError {
    fn from(_: OutOfMemory) -> Self {
        SaveError::OutOfMemory
    }
}

impl From<io::Error> for SaveError {
    fn from(_: io::Error) -> Self {
        SaveError::Write
    }
}

/// Whether a cache (HSTS, alt-svc) is written back to its file as the
/// handle goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheFile {
    /// Written back.
    #[default]
    ReadWrite,
    /// Read, never written (`CURLHSTS_READONLYFILE`, `CURLALTSVC_READONLYFILE`).
    ReadOnly,
}

/// How many random letters and digits name the file written first.
const TEMP_NAME: usize = 40;

/// What a new file is made with, before the umask, as `fopen` makes it.
const SHARED: u32 = 0o666;

/// Write `text` to the file at `path`, in place of what it held
/// (`cookie_output`, `Curl_hsts_save`, `Curl_altsvc_save`).
pub(crate) fn replace(path: &[u8], text: &[u8]) -> Result<(), SaveError> {
    Replacing::open(path, SHARED)?.write(text)
}

/// A file about to be written whole in place of what it holds: all that
/// is opened for it is, and it still holds what it held. On Windows C
/// looks at no file there first: it always writes a new one and renames
/// it over, in text mode.
#[must_use = "what was made to write it is left behind unless it is written"]
#[derive(Debug)]
pub struct Replacing(To);

#[derive(Debug)]
enum To {
    /// Not a regular file: written after what it holds.
    #[cfg(unix)]
    InPlace(File),
    /// A new file, `temp`, to be renamed over `target`.
    Beside {
        file: File,
        temp: CString,
        target: CString,
    },
}

impl Replacing {
    /// The file at `path`, made if missing, for its owner alone: what is
    /// written to it is secret. One that is there keeps its mode.
    pub fn private(path: &[u8]) -> Result<Replacing, SaveError> {
        Replacing::open(path, 0o600)
    }

    /// The file at `path`, made with `mode`, before the umask, if missing:
    /// opened as C's `fopen(.., "a")` opens it, what it holds kept until
    /// the new file replaces it.
    #[cfg(unix)]
    fn open(path: &[u8], mode: u32) -> Result<Replacing, SaveError> {
        let target = c_path(path)?;
        let file = fs::open_append(&target, mode)?;
        let was = file.metadata()?;
        if !was.is_file() {
            return Ok(Replacing(To::InPlace(file)));
        }
        let temp = temp_beside(path)?;
        let file = make_temp(&temp, &was)?;
        Ok(Replacing(To::Beside { file, temp, target }))
    }

    /// The same; Windows has no mode to make it with.
    #[cfg(windows)]
    fn open(path: &[u8], _: u32) -> Result<Replacing, SaveError> {
        let target = c_path(path)?;
        let temp = temp_beside(path)?;
        let file = fs::open_write(&temp, Keep::Absent, 0o600)?;
        Ok(Replacing(To::Beside { file, temp, target }))
    }

    /// Write `text` to it. A write that fails, its close included (a
    /// write the kernel held may fail only then), fails the save and
    /// leaves a regular file as it was.
    pub fn write(self, text: &[u8]) -> Result<(), SaveError> {
        match self.0 {
            #[cfg(unix)]
            To::InPlace(file) => write_text(file, text),
            To::Beside { file, temp, target } => {
                let renamed = write_text(file, text).and_then(|()| Ok(fs::rename(&temp, &target)?));
                if renamed.is_err() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the failure that matters is the one returned"
                    )]
                    let _ = fs::remove(&temp);
                }
                renamed
            }
        }
    }
}

/// Write `text` to `file` and close it, as text (`FOPEN_WRITETEXT`): on
/// Windows each line feed after a carriage return.
fn write_text(file: File, text: &[u8]) -> Result<(), SaveError> {
    let mut out = Writer::new(file, Mode::TEXT);
    out.write_all(text)?;
    Ok(fs::close(out.into_inner())?)
}

/// A random name for the file written first, in the directory of `path`,
/// the root's for a file directly under it (`dirslash`).
fn temp_beside(path: &[u8]) -> Result<CString, SaveError> {
    let dir = dir_of(path);
    let mut temp = Vec::new();
    // One allocation, whatever the name's length.
    temp.try_reserve_exact(dir.map_or(0, <[u8]>::len) + 1 + TEMP_NAME + b".tmp".len())
        .map_err(|_| SaveError::OutOfMemory)?;
    if let Some(dir) = dir {
        temp.try_extend_from_slice(dir)?;
        temp.try_push(PATHSEP)?;
    }
    let mut random = [0u8; TEMP_NAME];
    alphanumeric(&mut random)?;
    temp.try_extend_from_slice(&random)?;
    temp.try_extend_from_slice(b".tmp")?;
    c_path(&temp)
}

/// A new file at `temp`, with the mode of the file it is to replace if
/// the same user and group own them.
#[cfg(unix)]
fn make_temp(temp: &CStr, was: &std::fs::Metadata) -> Result<File, SaveError> {
    let file = fs::open_write(temp, Keep::Absent, 0o600)?;
    let new = match file.metadata() {
        Ok(new) => new,
        Err(e) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the failure that matters is the one returned"
            )]
            let _ = fs::remove(temp);
            return Err(e.into());
        }
    };
    if new.uid() == was.uid() && new.gid() == was.gid() {
        // A mode that cannot be copied leaves the new file's 0600, as C
        // lets it (`fchmod`'s failure ignored).
        file.set_permissions(std::fs::Permissions::from_mode(was.mode()))
            .ok();
    }
    Ok(file)
}

/// What C puts after the directory a temporary file is made in
/// (`PATHSEP`).
#[cfg(unix)]
const PATHSEP: u8 = b'/';
#[cfg(windows)]
const PATHSEP: u8 = b'\\';

/// Whether `b` separates a name's parts (`IS_SEP`): Windows takes both
/// slashes.
fn is_sep(b: u8) -> bool {
    b == b'/' || (cfg!(windows) && b == b'\\')
}

/// The directory part of `path`, without the separators after it, if it
/// names one (`dirslash`, which then adds one `PATHSEP`): a file directly
/// under `/` is in the empty one, the root, and a bare name in none.
fn dir_of(path: &[u8]) -> Option<&[u8]> {
    let mut n = path.len();
    while n > 0 && !is_sep(path[n - 1]) {
        n -= 1;
    }
    if n == 0 {
        return None;
    }
    while n > 0 && is_sep(path[n - 1]) {
        n -= 1;
    }
    Some(&path[..n])
}

/// Random letters and digits (`Curl_rand_alnum`).
fn alphanumeric(out: &mut [u8]) -> Result<(), SaveError> {
    const ALNUM: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut bytes = [0u8; TEMP_NAME];
    let bytes = &mut bytes[..out.len()];
    curl_os::random::fill(bytes)?;
    for (o, b) in out.iter_mut().zip(bytes.iter()) {
        // A slight bias to the first letters does not matter for a name.
        *o = ALNUM[usize::from(*b) % ALNUM.len()];
    }
    Ok(())
}

fn c_path(path: &[u8]) -> Result<CString, SaveError> {
    let mut v = Vec::new();
    v.try_reserve_exact(path.len() + 1)
        .map_err(|_| SaveError::OutOfMemory)?;
    v.try_extend_from_slice(path)?;
    // A name with a zero byte in it names no file. The vector has room
    // for the zero byte `new` adds, so it does not grow.
    #[allow(clippy::disallowed_methods)]
    CString::new(v).map_err(|_| SaveError::Write)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_directory_as_c() {
        assert_eq!(dir_of(b"/a/b/file"), Some(&b"/a/b"[..]));
        assert_eq!(dir_of(b"a//b"), Some(&b"a"[..]));
        assert_eq!(dir_of(b"file"), None);
        // The root, which C's `dirslash` gives as one separator.
        assert_eq!(dir_of(b"/file"), Some(&b""[..]));
        assert_eq!(dir_of(b"//file"), Some(&b""[..]));
        // A backslash separates only on Windows.
        let windows = cfg!(windows);
        assert_eq!(
            dir_of(br"c:\a\\b"),
            if windows { Some(&br"c:\a"[..]) } else { None }
        );
        assert_eq!(dir_of(br"c:\a/b"), Some(&br"c:\a"[..]));
    }

    /// unit1699: the directory a temporary file is named in, as C's
    /// `dirslash` gives it: with one separator after it, and empty for a
    /// bare name.
    #[test]
    fn unit1699_names_the_temporary_file_in_the_directory() {
        let sep = char::from(PATHSEP);
        let mut cases = vec![
            ("cookies", String::new()),
            ("/cookies", format!("{sep}")),
            ("//cookies", format!("{sep}")),
            ("/etc/cookies", format!("/etc{sep}")),
            ("/etc/curl/cookies", format!("/etc/curl{sep}")),
        ];
        if cfg!(windows) {
            cases.extend([
                (r"\cookies", format!("{sep}")),
                (r"C:\cookies", format!("C:{sep}")),
                (r"C:\curl\cookies", format!(r"C:\curl{sep}")),
            ]);
        }
        for (path, dir) in cases {
            let temp = temp_beside(path.as_bytes()).unwrap().into_string().unwrap();
            let (at, name) = temp.split_at(temp.len() - TEMP_NAME - b".tmp".len());
            assert_eq!(at, dir, "{path}");
            assert!(name.ends_with(".tmp"), "{path}: {temp}");
        }
    }

    /// unit1699: a replacement written and never renamed over its target,
    /// as when a save fails, leaves the target's contents.
    #[cfg(unix)]
    #[test]
    fn unit1699_an_abandoned_replacement_leaves_the_original() {
        let dir = scratch("abandoned");
        let target = dir.join("jar");
        std::fs::write(&target, "x").unwrap();
        let temp = temp_beside(target.as_os_str().as_encoded_bytes()).unwrap();
        let file = make_temp(&temp, &std::fs::metadata(&target).unwrap()).unwrap();
        write_text(file, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"x");
        let temp = temp.into_string().unwrap();
        assert_eq!(std::fs::read(temp).unwrap(), b"new");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The file written first is beside the one it replaces: in its
    /// directory, the root's for a file under `/`, and the current one's
    /// for a bare name.
    #[test]
    fn the_first_file_is_written_beside_its_target() {
        let sep = char::from(PATHSEP);
        for (path, dir) in [
            (&b"/cookies"[..], format!("{sep}")),
            (b"/a/b/jar", format!("/a/b{sep}")),
            (b"jar", String::new()),
        ] {
            let temp = temp_beside(path).unwrap().into_string().unwrap();
            let name = temp.strip_prefix(&dir).unwrap_or_else(|| panic!("{temp}"));
            assert_eq!(name.len(), TEMP_NAME + 4, "{temp}");
            assert!(name.ends_with(".tmp"), "{temp}");
            assert!(!name.contains(['/', '\\']), "{temp}");
        }
    }

    /// On Windows the file is replaced whatever it was, and written as
    /// text, as C's `"wt"` writes it.
    #[cfg(windows)]
    #[test]
    fn a_file_is_replaced_in_text_mode() {
        let dir = scratch("text");
        let path = dir.join("jar");
        std::fs::write(&path, b"old and longer").unwrap();
        replace(path.as_os_str().as_encoded_bytes(), b"a\nb\n\nc").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"a\r\nb\r\n\r\nc");
        // Nothing is left beside it.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(replace(b"", b"new"), Err(SaveError::Write));
    }

    #[cfg(unix)]
    #[test]
    fn replaces_a_file_and_keeps_its_mode() {
        let dir = std::env::temp_dir().join(format!("curl-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jar");
        std::fs::write(&path, b"old and longer").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let bytes = path.as_os_str().as_encoded_bytes();
        replace(bytes, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o640);
        // Nothing is left beside it.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A private file is made for its owner alone, whatever the umask
    /// lets others have, and one that is there keeps the mode it was
    /// given.
    #[cfg(unix)]
    #[test]
    fn a_private_file_is_made_for_its_owner_alone() {
        let dir = scratch("private");
        let path = dir.join("sessions");
        let bytes = path.as_os_str().as_encoded_bytes();
        let mode = || std::fs::metadata(&path).unwrap().mode() & 0o777;
        Replacing::private(bytes).unwrap().write(b"one").unwrap();
        assert_eq!(
            (std::fs::read(&path).unwrap(), mode()),
            (b"one".to_vec(), 0o600)
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        Replacing::private(bytes).unwrap().write(b"two").unwrap();
        assert_eq!(
            (std::fs::read(&path).unwrap(), mode()),
            (b"two".to_vec(), 0o640)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A fresh directory for one test.
    fn scratch(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("curl-save-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn a_regular_file_is_replaced_and_any_other_written_in_place() {
        let dir = scratch("rename");
        let path = dir.join("jar");
        std::fs::write(&path, b"old").unwrap();
        let before = std::fs::metadata(&path).unwrap().ino();
        replace(path.as_os_str().as_encoded_bytes(), b"new").unwrap();
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), before);
        std::fs::remove_dir_all(&dir).unwrap();
        // No file could be made beside `/dev/null`.
        assert_eq!(replace(b"/dev/null", b"new"), Ok(()));
        assert_eq!(replace(b"", b"new"), Err(SaveError::Write));
    }

    // The user's groups from `/proc`, which only Linux has.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_mode_is_kept_only_where_the_group_is_the_same() {
        // A group of the user's other than the one new files get.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap()
                .split_whitespace()
                .map(|g| g.parse::<u32>().unwrap())
                .collect::<Vec<_>>()
        };
        let egid = field("Gid:")[1];
        let Some(other) = field("Groups:").into_iter().find(|&g| g != egid) else {
            eprintln!("not run: the user is in no group but {egid}");
            return;
        };
        let dir = scratch("group");
        let path = dir.join("jar");
        std::fs::write(&path, b"old").unwrap();
        std::os::unix::fs::chown(&path, None, Some(other)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        replace(path.as_os_str().as_encoded_bytes(), b"new").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!((meta.gid(), meta.mode() & 0o777), (egid, 0o600));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The file written first is named by random letters alone, not
    /// after the file it replaces, so a name as long as the file system
    /// takes is replaced too (CVE-2023-46219, where C's temporary name
    /// was the target's with a suffix, too long to make).
    #[cfg(unix)]
    #[test]
    fn a_file_named_as_long_as_the_system_takes_is_replaced() {
        let dir = scratch("long");
        let path = dir.join("j".repeat(255));
        std::fs::write(&path, b"old").unwrap();
        replace(path.as_os_str().as_encoded_bytes(), b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A save that cannot make its file beside the target fails with the
    /// target as it was, as C's `Curl_fopen` leaves it: it opens the
    /// target to append, which keeps what it holds, before it makes the
    /// new file (upstream 3ffedaa792).
    #[cfg(unix)]
    #[test]
    fn a_save_that_cannot_make_its_file_leaves_the_target_as_it_was() {
        let dir = scratch("readonly");
        let path = dir.join("jar");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let saved = replace(path.as_os_str().as_encoded_bytes(), b"new");
        let left = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // A user the directory's mode does not bind writes it anyway.
        if saved.is_ok() {
            assert_eq!(left, b"new");
            eprintln!("not run: the directory's mode does not bind this user");
            return;
        }
        assert_eq!(saved, Err(SaveError::Write));
        assert_eq!(left, b"old");
    }

    #[test]
    fn a_temporary_name_takes_every_letter_and_digit() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            let mut name = [0u8; TEMP_NAME];
            alphanumeric(&mut name).unwrap();
            assert!(name.iter().all(u8::is_ascii_alphanumeric));
            seen.extend(name);
        }
        // 4000 draws miss one of 62 about once in 10^25 runs.
        assert_eq!(seen.len(), 62);
    }
}
