//! What a session proves of its peer as its handshake ends (`Checked`):
//! the checks curl-core makes itself, how the peer's name was found to be
//! the host's (`PeerName`), each bound to the session's identity, and the
//! weaknesses its backend reports it kept (`Residuals`). The checks a
//! library makes (the chain, the status, the issuer, the name where the
//! library matches it) are not proved here: their tests, sabotage entries
//! and the peer-name case table (`inventory/measure/peername.py`) guard
//! them.

use std::fmt;

use curl_alloc::TryArc;

use super::hostcheck::NameMatch;
use super::pin::Pinned;
use super::{SessionPeer, TlsCx, TlsIdentity};
use crate::error::ErrorKind;

/// A weakness a session's check of its peer keeps, named by what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Residual {
    /// The peer's name is checked only with its chain: with the host to
    /// be checked and the peer not to be verified, neither is.
    HostCheckFollowsChain,
    /// The application set the library's context up itself
    /// (`CURLOPT_SSL_CTX_FUNCTION`), and may have changed what the
    /// library verifies: what it says of the chain is the application's.
    AppHadContext,
    /// Made by a test, of no check.
    Testing,
}

impl Residual {
    fn bit(self) -> u8 {
        match self {
            Residual::HostCheckFollowsChain => 1,
            Residual::AppHadContext => 2,
            Residual::Testing => 4,
        }
    }
}

/// The residuals of one check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Residuals(u8);

impl Residuals {
    pub const NONE: Residuals = Residuals(0);

    /// The backend checks the peer's name only with its chain: kept where
    /// the session's identity asks for the name to be checked and not
    /// the peer, which is where it weakens the check; nothing otherwise.
    #[must_use]
    pub fn host_check_follows_chain(self, io: &TlsCx<'_>) -> Residuals {
        let identity = io.identity();
        if identity.verify_host && !identity.verify_peer {
            self.with(Residual::HostCheckFollowsChain)
        } else {
            self
        }
    }

    /// It holds `residual`.
    pub fn has(self, residual: Residual) -> bool {
        self.0 & residual.bit() != 0
    }

    fn with(self, residual: Residual) -> Residuals {
        Residuals(self.0 | residual.bit())
    }
}

/// Who found the peer's name to be the host's, or that no one was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedBy {
    /// curl-core's matcher, over the names the library read from the
    /// certificate (`hostcheck::check`).
    Core,
    /// The library, asked once the handshake was done, and answering the
    /// one value it gives for a match ([`LibraryAnswer::of`]).
    Library,
    /// The handshake, the library set to fail it on a name that does not
    /// match, succeeded ([`PeerName::by_handshake`]). That is all it
    /// says: the match happened inside the library, which gives no answer
    /// of its own to take (mbedTLS, Rustls, SSPI, wolfSSL for a name with
    /// the chain verified); the peer-name case table is its control.
    Handshake,
    /// No one: the identity does not ask for the name to be checked, or
    /// the backend checks it only with the chain and the chain is not
    /// verified (`Residual::HostCheckFollowsChain`).
    NotAsked,
}

/// How the peer's name was found to be the host's, for one session's
/// identity: what [`Checked::new`] takes of the name. Made by
/// `hostcheck::check` (curl-core's match), by a [`LibraryAnswer`] that
/// matched, by [`PeerName::by_handshake`] or by [`PeerName::not_asked`];
/// a mismatch makes none.
#[derive(Debug)]
pub struct PeerName {
    identity: TryArc<TlsIdentity>,
    by: NamedBy,
}

impl PeerName {
    fn made(io: &TlsCx<'_>, by: NamedBy) -> PeerName {
        PeerName {
            identity: io.identity().clone(),
            by,
        }
    }

    /// The handshake succeeded, its library set to fail it where the
    /// peer's name does not match and the identity asks for the name to
    /// be checked: [`NamedBy::Handshake`] where it asks,
    /// [`NamedBy::NotAsked`] where it does not.
    pub fn by_handshake(io: &TlsCx<'_>) -> PeerName {
        let by = if io.identity().verify_host {
            NamedBy::Handshake
        } else {
            NamedBy::NotAsked
        };
        PeerName::made(io, by)
    }

    /// The name was not checked. [`Checked::new`] takes it only where the
    /// identity does not ask for the name, or the check kept
    /// `Residual::HostCheckFollowsChain`.
    pub fn not_asked(io: &TlsCx<'_>) -> PeerName {
        PeerName::made(io, NamedBy::NotAsked)
    }

    /// Who named the peer.
    pub fn by(&self) -> NamedBy {
        self.by
    }

    /// Made for `identity`.
    fn is_for(&self, identity: &TryArc<TlsIdentity>) -> bool {
        TryArc::ptr_eq(&self.identity, identity)
    }
}

/// curl-core's match.
impl From<NameMatch> for PeerName {
    fn from(name: NameMatch) -> PeerName {
        PeerName {
            identity: name.into_identity(),
            by: NamedBy::Core,
        }
    }
}

/// A TLS library's answer to whether the peer's certificate names the
/// host, asked once the handshake is done: only a match carries the
/// token a check is made of.
#[derive(Debug)]
pub enum LibraryAnswer {
    Matched(PeerName),
    Mismatch,
}

impl LibraryAnswer {
    /// The library answered `answer`, and gives `yes` for a match and for
    /// nothing else: a match only if the two are equal. Any other answer
    /// is a mismatch, a refusal and an error alike, so no answer the
    /// binding did not foresee can be taken for a match.
    pub fn of<T: PartialEq>(io: &TlsCx<'_>, answer: T, yes: T) -> LibraryAnswer {
        if answer == yes {
            LibraryAnswer::Matched(PeerName::made(io, NamedBy::Library))
        } else {
            LibraryAnswer::Mismatch
        }
    }
}

/// The session's peer was checked, as far as curl-core proves it: the
/// pinned key compared where the identity pins one, and the name found
/// to be the host's where the identity asks for it, by curl-core, by the
/// library's answer or by its handshake (`PeerName`); each for this
/// session's identity. Made only by [`Checked::new`], from tokens only
/// curl-core makes. A connection's TLS layer, and its QUIC connection,
/// take a session as open only with one for their own identity.
///
/// Neither it nor the tokens it is made of can be made outside their
/// modules, as a backend crate sees them:
///
/// ```compile_fail
/// let c = curl_core::tls::Checked {
///     identity: unimplemented!(),
///     pinned: true,
///     named: curl_core::tls::NamedBy::Core,
///     residuals: curl_core::tls::Residuals::NONE,
/// };
/// ```
/// ```compile_fail
/// let p = curl_core::tls::pin::Pinned { identity: unimplemented!(), matched: true };
/// ```
/// ```compile_fail
/// let a = curl_core::tls::pin::PinAsk { identity: unimplemented!() };
/// ```
/// ```compile_fail
/// let n = curl_core::tls::hostcheck::NameMatch { identity: unimplemented!() };
/// ```
/// ```compile_fail
/// let n = curl_core::tls::PeerName {
///     identity: unimplemented!(),
///     by: curl_core::tls::NamedBy::Library,
/// };
/// ```
#[derive(Clone)]
pub struct Checked {
    identity: TryArc<TlsIdentity>,
    pinned: bool,
    named: NamedBy,
    residuals: Residuals,
}

impl Checked {
    /// The check of a session: its pin `pin`, its peer's name `name`,
    /// keeping `residuals`. Fails closed if a token is not this
    /// session's, or if the identity asks for the name to be checked and
    /// `name` says it was not, unless the residuals say the backend's
    /// check follows the chain.
    pub fn new(
        io: &mut TlsCx<'_>,
        pin: Pinned,
        name: PeerName,
        residuals: Residuals,
    ) -> Result<Checked, ErrorKind> {
        let identity = io.identity().clone();
        let why = if !pin.is_for(&identity) {
            Some("a pin checked for another session")
        } else if !name.is_for(&identity) {
            Some("a name matched for another session")
        } else if name.by == NamedBy::NotAsked
            && identity.verify_host
            && !residuals.has(Residual::HostCheckFollowsChain)
        {
            Some("the peer's name was not checked")
        } else {
            None
        };
        if let Some(why) = why {
            return Err(io.fail(
                ErrorKind::PeerFailedVerification,
                format_args!("internal: {why}"),
            ));
        }
        let residuals = if io.configures_context() {
            residuals.with(Residual::AppHadContext)
        } else {
            residuals
        };
        Ok(Checked {
            pinned: pin.matched(),
            identity,
            named: name.by,
            residuals,
        })
    }

    /// The weaknesses the check kept.
    pub fn residuals(&self) -> Residuals {
        self.residuals
    }

    /// The pinned key was compared and matched; else none was pinned.
    pub fn pinned(&self) -> bool {
        self.pinned
    }

    /// Who found the peer's name to be the host's.
    pub fn named(&self) -> NamedBy {
        self.named
    }

    /// It was made for the connection whose sessions `peer` names: the
    /// same identity, not one equal to it.
    pub(crate) fn is_for(&self, peer: &SessionPeer) -> bool {
        TryArc::ptr_eq(&self.identity, peer.identity())
    }

    /// It was made for the session `io` works for, as `is_for`.
    pub(crate) fn is_for_session(&self, io: &TlsCx<'_>) -> bool {
        TryArc::ptr_eq(&self.identity, io.identity())
    }

    /// One for the session `io` works for, of no check, its residuals
    /// saying so: for the tests of what takes one.
    #[cfg(any(test, feature = "test-util"))]
    pub fn testing(io: &TlsCx<'_>) -> Checked {
        Checked {
            identity: io.identity().clone(),
            pinned: false,
            named: NamedBy::NotAsked,
            residuals: Residuals::NONE.with(Residual::Testing),
        }
    }

    /// One of no check for the session of `peer`, which need not be the
    /// session it is given to: for the tests of a check made for another.
    #[cfg(test)]
    pub(crate) fn testing_for(peer: &SessionPeer) -> Checked {
        Checked {
            identity: peer.identity().clone(),
            pinned: false,
            named: NamedBy::NotAsked,
            residuals: Residuals::NONE.with(Residual::Testing),
        }
    }
}

/// Two checks are the same if made for the same identity and saying the
/// same.
impl PartialEq for Checked {
    fn eq(&self, other: &Checked) -> bool {
        TryArc::ptr_eq(&self.identity, &other.identity)
            && self.pinned == other.pinned
            && self.named == other.named
            && self.residuals == other.residuals
    }
}

impl Eq for Checked {}

impl fmt::Debug for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checked")
            .field("pinned", &self.pinned)
            .field("named", &self.named)
            .field("residuals", &self.residuals)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
