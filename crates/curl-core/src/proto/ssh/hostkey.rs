//! What the check of an SSH server's host key gives: a `HostVerified`,
//! which only this module makes, each from the evidence of one check.
//! Every authentication state of either machine holds one, so none is
//! entered before the server's key is checked as the transfer asks.

use curl_alloc::OutOfMemory;

use crate::handler::{Handler, HostKey, KeyMatch, KeyVerdict, SshHostKeyHandler, SshKeyHandler};
use crate::multi::TransferCx;
use crate::options::Ssh;

/// What a transfer asks the server's host key be checked against: kept
/// on the route of the connection made for it, which a transfer reusing
/// the connection must ask the same of, unless it asks nothing.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HostAsk {
    /// The SHA-256 fingerprint, in base64
    /// (`CURLOPT_SSH_HOST_PUBLIC_KEY_SHA256`).
    pub(super) sha256: Option<Vec<u8>>,
    /// The MD5 fingerprint, in hex (`CURLOPT_SSH_HOST_PUBLIC_KEY_MD5`).
    pub(super) md5: Option<Vec<u8>>,
    /// The known-hosts file (`CURLOPT_SSH_KNOWNHOSTS`).
    pub(super) known_hosts: Option<Vec<u8>>,
    /// Decides on the key against the known-hosts file's
    /// (`CURLOPT_SSH_KEYFUNCTION`).
    pub(super) key_handler: Option<Handler<dyn SshKeyHandler>>,
    /// Decides on the key in place of the known-hosts file
    /// (`CURLOPT_SSH_HOSTKEYFUNCTION`).
    pub(super) host_key_handler: Option<Handler<dyn SshHostKeyHandler>>,
}

impl HostAsk {
    /// What `ssh` asks.
    pub(super) fn of(ssh: &Ssh) -> Result<HostAsk, OutOfMemory> {
        let copy = |v: &Option<Vec<u8>>| v.as_deref().map(crate::options::copy).transpose();
        Ok(HostAsk {
            sha256: copy(&ssh.host_key_sha256)?,
            md5: copy(&ssh.host_key_md5)?,
            known_hosts: copy(&ssh.known_hosts)?,
            key_handler: ssh.key_handler.clone(),
            host_key_handler: ssh.host_key_handler.clone(),
        })
    }

    /// Whether it asks for no check at all.
    fn nothing(&self) -> bool {
        *self == HostAsk::default()
    }

    /// Whether a connection whose key was checked as `self` asks serves a
    /// transfer that asks `want`: one asking nothing takes any, as C
    /// takes it; one asking anything, only a connection checked as it
    /// asks, its handlers the same ones. C reuses the connection
    /// whatever was asked of either.
    pub(super) fn serves(&self, want: &HostAsk) -> bool {
        want.nothing() || self == want
    }
}

/// How much of the known-hosts file the library's search for a host
/// covered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KnownRead {
    /// All of it, or there is no file. A host not found is not in the
    /// file.
    Whole,
    /// Not all: a line does not parse. For libssh2, which stops at the
    /// first such line, the host may be listed after it; for libssh, the
    /// line is one for the host. Writing back what was read would drop
    /// the rest.
    InPart,
    /// None: there is one, and it does not open. Any host may be listed
    /// in it, and writing it anew would drop them all.
    Unread,
    /// The library failed before it looked.
    Unsearched,
}

impl KnownRead {
    /// Of `file`, which does not open: there is none only if the system
    /// says so.
    pub(super) fn unopened(file: &[u8]) -> KnownRead {
        match curl_os::fs::with_c_name(file, curl_os::fs::stat) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => KnownRead::Whole,
            _ => KnownRead::Unread,
        }
    }
}

/// What the search of the known-hosts file for the server's key gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LookedUp {
    /// The host is listed with the key.
    Same,
    /// The host is listed with another key.
    Differs,
    /// The host was not found in as much of the file as was read.
    NotFound(KnownRead),
    /// The library failed at it, as the key handler is told.
    Failed,
}

/// How the server's key compares with the known-hosts file's: what a key
/// handler is asked with, and what decides without one. Made only by
/// `of`, so that no host is said to be missing from a file that was not
/// searched whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Matched(KeyMatch);

impl Matched {
    /// Of what the search gave; for a host not found in a file not read
    /// whole, why it is not known to be missing, said around the file's
    /// name.
    pub(super) fn of(found: LookedUp) -> Result<Matched, [&'static [u8]; 2]> {
        Ok(Matched(match found {
            LookedUp::Same => KeyMatch::Ok,
            LookedUp::Differs => KeyMatch::Mismatch,
            LookedUp::Failed => KeyMatch::Failure,
            LookedUp::NotFound(KnownRead::Whole) => KeyMatch::Missing,
            LookedUp::NotFound(KnownRead::InPart) => {
                return Err([
                    b"SSH: host not found in the part of known hosts file ",
                    b" that could be parsed",
                ]);
            }
            LookedUp::NotFound(KnownRead::Unread) => {
                return Err([
                    b"SSH: host not looked for in known hosts file ",
                    b", which does not open",
                ]);
            }
            LookedUp::NotFound(KnownRead::Unsearched) => {
                return Err([
                    b"SSH: host not looked for in known hosts file ",
                    b", the search failed",
                ]);
            }
        }))
    }

    /// Whether the file has the key.
    pub(super) fn is_same(self) -> bool {
        self.0 == KeyMatch::Ok
    }

    /// Ask the application's key handler about the key `offered`, the
    /// file's being `known`.
    pub(super) fn ask(
        self,
        handler: &dyn SshKeyHandler,
        cx: &mut TransferCx<'_>,
        known: Option<HostKey<'_>>,
        offered: HostKey<'_>,
    ) -> KeyVerdict {
        handler.check(cx, known, offered, self.0)
    }
}

/// The server's host key was checked as the transfer asks, as `how` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HostVerified(HostCheck);

/// How a server's host key was found to be the one expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HostCheck {
    /// Its SHA-256 fingerprint is the one given
    /// (`CURLOPT_SSH_HOST_PUBLIC_KEY_SHA256`).
    Sha256,
    /// Its MD5 fingerprint is the one given
    /// (`CURLOPT_SSH_HOST_PUBLIC_KEY_MD5`).
    Md5,
    /// The known-hosts file, and the key handler if one is set, took it.
    KnownHosts,
    /// The application's host key handler took it
    /// (`CURLOPT_SSH_HOSTKEYFUNCTION`).
    Handler,
    /// Nothing was asked: no fingerprint, no known-hosts file, no
    /// handler. Any key is taken, as C takes it.
    NotRequested,
}

/// What a check of the server's key found, from which alone a
/// `HostVerified` is made.
#[derive(Clone, Copy, Debug)]
pub(super) enum Evidence<'a> {
    /// The key's SHA-256 fingerprint, `found` in base64, against `want`.
    Sha256 { want: &'a [u8], found: &'a [u8] },
    /// The key's MD5 fingerprint, `found` in hex, against `want`.
    Md5 { want: &'a [u8], found: &'a [u8] },
    /// The application's host key handler's answer, whether the key is
    /// fine (`CURLOPT_SSH_HOSTKEYFUNCTION`).
    HostKeyHandler(bool),
    /// How the key compared with the known-hosts file's, with no key
    /// handler to decide.
    KnownHosts(Matched),
    /// What the key handler decided against the known-hosts file
    /// (`CURLOPT_SSH_KEYFUNCTION`).
    KeyHandler(KeyVerdict),
    /// What the transfer asked: a key is taken unchecked only where it
    /// asked for no check.
    Asked(&'a HostAsk),
}

impl HostVerified {
    /// How the key was checked.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "held by the states as the proof; asked only by tests"
        )
    )]
    pub(super) fn how(self) -> HostCheck {
        self.0
    }

    /// The key is the one expected, as `evidence` shows, or not (`None`).
    /// A fingerprint is compared up to its padding (SHA-256) or whatever
    /// its case (MD5). A key handler's every verdict that says fine is
    /// taken; what follows from it, adding the key to the file or
    /// replacing the file's, is the machine's. No check asked takes any
    /// key: the host key handler, which only libssh2's machine asks
    /// first, is the caller's to have asked.
    pub(super) fn of(evidence: Evidence<'_>) -> Option<HostVerified> {
        let how = match evidence {
            Evidence::Sha256 { want, found } => {
                let unpadded = |s: &[u8]| s.iter().position(|&b| b == b'=').unwrap_or(s.len());
                let (w, f) = (unpadded(want), unpadded(found));
                (w == f && want[..w] == found[..w]).then_some(HostCheck::Sha256)
            }
            Evidence::Md5 { want, found } => {
                found.eq_ignore_ascii_case(want).then_some(HostCheck::Md5)
            }
            Evidence::HostKeyHandler(took) => took.then_some(HostCheck::Handler),
            Evidence::KnownHosts(matched) => matched.is_same().then_some(HostCheck::KnownHosts),
            Evidence::KeyHandler(verdict) => match verdict {
                KeyVerdict::Fine | KeyVerdict::FineAddToFile | KeyVerdict::FineReplace => {
                    Some(HostCheck::KnownHosts)
                }
                KeyVerdict::Reject | KeyVerdict::Defer => None,
            },
            Evidence::Asked(ask) => {
                let asked = ask.sha256.is_some() || ask.md5.is_some() || ask.known_hosts.is_some();
                (!asked).then_some(HostCheck::NotRequested)
            }
        };
        how.map(HostVerified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::ColdGroup as _;

    /// A known-hosts file that does not open is none only where there is
    /// no such file: one that cannot even be looked for may list any host.
    #[test]
    fn a_known_hosts_file_is_missing_only_if_the_system_says_so() {
        let dir = std::env::temp_dir();
        let missing = dir.join(format!("curl-no-known-hosts-{}", std::process::id()));
        let missing = missing.as_os_str().as_encoded_bytes();
        assert_eq!(KnownRead::unopened(missing), KnownRead::Whole);
        let too_long = vec![b'k'; 100_000];
        assert_eq!(KnownRead::unopened(&too_long), KnownRead::Unread);
        let there = dir.as_os_str().as_encoded_bytes();
        assert_eq!(KnownRead::unopened(there), KnownRead::Unread);
    }

    /// A fingerprint is taken only where it is the one given, SHA-256's
    /// up to its padding, MD5's in either case; a handler's answer and
    /// the known-hosts file's match only where they say fine; each says
    /// which.
    #[test]
    fn a_key_is_verified_only_on_evidence_that_says_so() {
        let of = |e| HostVerified::of(e).map(HostVerified::how);
        let sha = |want, found| of(Evidence::Sha256 { want, found });
        let md5 = |want, found| of(Evidence::Md5 { want, found });
        assert_eq!(sha(b"abcd", b"abcd=="), Some(HostCheck::Sha256));
        assert_eq!(sha(b"abcd", b"abce"), None);
        assert_eq!(sha(b"abc", b"abcd"), None);
        assert_eq!(md5(b"0A1b", b"0a1B"), Some(HostCheck::Md5));
        assert_eq!(md5(b"0a1b", b"0a1c"), None);
        assert_eq!(of(Evidence::HostKeyHandler(true)), Some(HostCheck::Handler));
        assert_eq!(of(Evidence::HostKeyHandler(false)), None);
        let known = Some(HostCheck::KnownHosts);
        let matched = |found| Evidence::KnownHosts(Matched::of(found).unwrap());
        assert_eq!(of(matched(LookedUp::Same)), known);
        for m in [
            LookedUp::Differs,
            LookedUp::NotFound(KnownRead::Whole),
            LookedUp::Failed,
        ] {
            assert_eq!(of(matched(m)), None, "{m:?}");
        }
        for v in [
            KeyVerdict::Fine,
            KeyVerdict::FineAddToFile,
            KeyVerdict::FineReplace,
        ] {
            assert_eq!(of(Evidence::KeyHandler(v)), known, "{v:?}");
        }
        for v in [KeyVerdict::Reject, KeyVerdict::Defer] {
            assert_eq!(of(Evidence::KeyHandler(v)), None, "{v:?}");
        }
    }

    /// A host is missing only from a file searched whole.
    #[test]
    fn a_host_is_missing_only_from_a_file_searched_whole() {
        let of = |read| Matched::of(LookedUp::NotFound(read));
        assert_eq!(of(KnownRead::Whole), Ok(Matched(KeyMatch::Missing)));
        for read in [KnownRead::InPart, KnownRead::Unread, KnownRead::Unsearched] {
            assert!(of(read).is_err(), "{read:?}");
        }
    }

    /// Any key is taken only where no check was asked: no fingerprint
    /// and no known-hosts file.
    #[test]
    fn a_key_is_taken_unchecked_only_where_no_check_is_asked() {
        let none = HostAsk::of(&Ssh::NONE).unwrap();
        let taken = HostVerified::of(Evidence::Asked(&none)).map(HostVerified::how);
        assert_eq!(taken, Some(HostCheck::NotRequested));
        let asks: [fn(&mut Ssh); 3] = [
            |s| s.host_key_sha256 = Some(b"x".to_vec()),
            |s| s.host_key_md5 = Some(b"x".to_vec()),
            |s| s.known_hosts = Some(b"/kh".to_vec()),
        ];
        for ask in asks {
            let mut ssh = Ssh::NONE;
            ask(&mut ssh);
            let ask = HostAsk::of(&ssh).unwrap();
            assert_eq!(HostVerified::of(Evidence::Asked(&ask)), None, "{ssh:?}");
        }
    }
}
