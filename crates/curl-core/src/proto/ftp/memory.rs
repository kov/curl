//! What an FTP connection remembers of its server's side of the session
//! from one transfer to the next, to leave out the commands that would set
//! it as it is: the directory it is in and the type data moves in. Each is
//! known only from an answer that says so, and known no more once a
//! command goes that may change it, the application's own among them. C
//! notes a type as it is asked for, and lets no command of the
//! application's change what it notes (DIVERGENCE.md).

/// What a command of the application's may leave otherwise than it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Changes {
    Nothing,
    /// The type.
    Type,
    /// The directory.
    Dir,
    /// Either, for all that is known of the command.
    Either,
    /// What nothing sets back: who is logged in, and with that all the
    /// rest, or how the server sends and stores data, and from where.
    Session,
}

/// The commands that change neither the directory nor the type, the
/// listings a custom request asks for among them.
const HARMLESS: &[&[u8]] = &[
    b"ALLO", b"APPE", b"CLNT", b"DELE", b"FEAT", b"HASH", b"HELP", b"MDTM", b"MFMT", b"MKD",
    b"NOOP", b"OPTS", b"PWD", b"RMD", b"RNFR", b"RNTO", b"SITE", b"SIZE", b"STAT", b"SYST",
    b"XMKD", b"XPWD", b"XRMD", b"LIST", b"MLSD", b"MLST", b"NLST",
];

/// The commands after which the connection is not as its login left it,
/// and nothing sent for the next transfer would make it so: another login,
/// how data is sent and stored, how each side of it is protected, and
/// where in its file the next transfer starts.
const LASTING: &[&[u8]] = &[
    b"ACCT", b"AUTH", b"CCC", b"MODE", b"PASS", b"PBSZ", b"PROT", b"RANG", b"REIN", b"REST",
    b"SSCN", b"STRU", b"USER",
];

/// What `cmd` may change: more than one line, anything; a command not
/// known, the directory and the type.
fn changes(cmd: &[u8]) -> Changes {
    let cmd = cmd.trim_ascii();
    if cmd.iter().any(|b| matches!(b, b'\r' | b'\n')) {
        return Changes::Session;
    }
    let verb = cmd.split(|&b| b == b' ').next().unwrap_or_default();
    let is = |name: &[u8]| verb.eq_ignore_ascii_case(name);
    if HARMLESS.iter().any(|name| is(name)) {
        Changes::Nothing
    } else if is(b"TYPE") {
        Changes::Type
    } else if LASTING.iter().any(|name| is(name)) {
        Changes::Session
    } else if [&b"CWD"[..], b"CDUP", b"XCWD", b"XCUP"].into_iter().any(is) {
        Changes::Dir
    } else {
        Changes::Either
    }
}

/// The type of the transfers the server is set for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Type {
    /// As it starts, or not known.
    #[default]
    Unknown,
    /// `TYPE` was sent, its answer not read.
    Asked(u8),
    /// The server took it.
    Set(u8),
}

/// What is remembered (`transfertype` and `prevpath`).
#[derive(Debug, Default)]
pub(super) struct Memory {
    kind: Type,
    /// The directory the last transfer reached, as its URL names it.
    dir: Option<Vec<u8>>,
    /// A command of the application's may have left the connection in
    /// another directory than any transfer knows: the next goes back to
    /// the one the login started in before it does anything else.
    astray: bool,
    /// One may have changed what nothing sets back ([`LASTING`]): no other
    /// transfer is to use the connection.
    spent: bool,
}

impl Memory {
    /// The server is set for transfers of type `kind`.
    pub(super) fn is_set(&self, kind: u8) -> bool {
        self.kind == Type::Set(kind)
    }

    /// `TYPE` was sent for `kind`: none is known until it is answered.
    pub(super) fn type_asked(&mut self, kind: u8) {
        self.kind = Type::Asked(kind);
    }

    /// The server took the type asked for.
    pub(super) fn type_taken(&mut self) {
        if let Type::Asked(kind) = self.kind {
            self.kind = Type::Set(kind);
        }
    }

    /// The directory the connection is in, as a URL names it, if known.
    pub(super) fn dir(&self) -> Option<&[u8]> {
        self.dir.as_deref()
    }

    /// The connection is on its way to another directory: where it is, is
    /// known again once it arrives ([`Memory::reached`]).
    pub(super) fn leave(&mut self) {
        self.dir = None;
    }

    /// It reached `dir`, unless a command of the application's may have
    /// led it on from there; none if there was no memory to say it in.
    pub(super) fn reached(&mut self, dir: Option<Vec<u8>>) {
        self.dir = dir.filter(|_| !self.astray);
    }

    /// The application's command `cmd` was sent.
    pub(super) fn commanded(&mut self, cmd: &[u8]) {
        match changes(cmd) {
            Changes::Nothing => {}
            Changes::Type => self.kind = Type::Unknown,
            Changes::Dir => self.stray(),
            Changes::Either => {
                self.kind = Type::Unknown;
                self.stray();
            }
            Changes::Session => {
                self.kind = Type::Unknown;
                self.stray();
                self.spent = true;
            }
        }
    }

    fn stray(&mut self) {
        self.dir = None;
        self.astray = true;
    }

    pub(super) fn astray(&self) -> bool {
        self.astray
    }

    pub(super) fn spent(&self) -> bool {
        self.spent
    }

    /// The connection is back where its login started.
    pub(super) fn home(&mut self) {
        self.astray = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a command changes is read from its first word, whatever its
    /// case; what is not known may change the directory.
    #[test]
    fn a_command_changes_what_it_may() {
        for (cmd, what) in [
            (&b"NOOP"[..], Changes::Nothing),
            (b"site CHMOD 644 f", Changes::Nothing),
            (b"DELE TYPE", Changes::Nothing),
            (b"type A", Changes::Type),
            (b"CWD d", Changes::Dir),
            (b" cdup", Changes::Dir),
            (b"XCUP", Changes::Dir),
            (b"NOOPS", Changes::Either),
            (b"", Changes::Either),
            (b"MLSD d", Changes::Nothing),
            (b"rein", Changes::Session),
            (b"USER other", Changes::Session),
            (b"mode Z", Changes::Session),
            (b"PROT C", Changes::Session),
            (b"SSCN ON", Changes::Session),
            (b"rest 100", Changes::Session),
            (b"RANG 1 2", Changes::Session),
            (b"NOOP\r\nREIN", Changes::Session),
        ] {
            assert_eq!(changes(cmd), what, "{}", cmd.escape_ascii());
        }
    }

    /// A type is known once the server takes it, and a directory once
    /// reached; a command that may change one ends it.
    #[test]
    fn what_is_remembered_is_what_the_server_said() {
        let mut m = Memory::default();
        assert!(!m.is_set(b'I'));
        m.type_asked(b'I');
        assert!(!m.is_set(b'I'), "not answered");
        m.type_taken();
        assert!(m.is_set(b'I') && !m.is_set(b'A'));
        m.reached(Some(b"d".to_vec()));
        m.commanded(b"NOOP");
        assert!(m.is_set(b'I') && m.dir() == Some(b"d"));
        m.commanded(b"TYPE A");
        assert!(!m.is_set(b'I') && !m.is_set(b'A') && m.dir() == Some(b"d"));
        m.type_taken();
        assert!(!m.is_set(b'I'), "not asked for");
        m.type_asked(b'I');
        m.type_taken();
        m.commanded(b"CWD x");
        assert!(m.dir().is_none() && m.astray() && !m.spent());
        assert!(m.is_set(b'I'), "no matter of the directory's");
        m.commanded(b"XTRA");
        assert!(!m.is_set(b'I'));
        m.reached(Some(b"d".to_vec()));
        assert_eq!(m.dir(), None, "led on from there");
        m.home();
        m.reached(Some(b"d".to_vec()));
        assert_eq!(m.dir(), Some(&b"d"[..]));
        m.leave();
        assert_eq!(m.dir(), None);
        m.commanded(b"REIN");
        assert!(m.astray() && m.spent());
    }
}
