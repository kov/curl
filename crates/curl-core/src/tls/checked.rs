//! What a session proves of its peer as its handshake ends (`Checked`):
//! the checks curl-core makes itself and how the peer's name was found to
//! be the host's (`PeerName`), that the peer showed a certificate, or
//! resumed a session whose own check covered as much (`PeerEvidence`), and
//! that its status was found good where it is asked for (`StatusProof`),
//! each bound to the session's identity; a name left unchecked is let
//! through only where the backend says its check follows the chain
//! (`Residuals`). What a library finds of the chain, which it is asked who
//! verified, of the status, of the issuer and of the name where it matches
//! it, is its word: their tests, sabotage entries and the peer-name case
//! table (`inventory/measure/peername.py`) guard them.

use std::fmt;

use curl_alloc::TryArc;

use super::cache::TicketProof;
use super::hostcheck::NameMatch;
use super::pin::Pinned;
use super::{SessionPeer, TlsCx, TlsIdentity};
use crate::error::ErrorKind;

/// A weakness a backend's check of its peer has, named by what it does:
/// what [`Checked::new`] lets through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Residual {
    /// The peer's name is checked only with its chain: with the host to
    /// be checked and the peer not to be verified, neither is.
    HostCheckFollowsChain,
}

impl Residual {
    fn bit(self) -> u8 {
        match self {
            Residual::HostCheckFollowsChain => 1,
        }
    }
}

/// Who verified the peer's chain, as a backend tells [`Checked::new`]:
/// what a session it gives is later resumed on the word of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedBy {
    /// The TLS library.
    Library,
    /// Apple's SecTrust, where the library did not (`sectrust_verified`).
    SecTrust,
    /// Nobody: a check only for a session whose peer is not to be
    /// verified.
    Nobody,
}

/// The residuals of one check, as its backend gives them to
/// [`Checked::new`].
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

/// What the handshake had of its peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    /// Its certificate.
    Leaf,
    /// No certificate.
    Nothing,
    /// A session of its, resumed, and what its ticket says of the check
    /// that made it.
    Resumed(TicketProof),
}

/// What one session's handshake had of its peer, which its check is made
/// on: a certificate, a session resumed, or nothing, which
/// [`Checked::new`] takes only where neither the peer nor its name is to
/// be verified.
#[derive(Debug)]
pub struct PeerEvidence {
    identity: TryArc<TlsIdentity>,
    seen: Seen,
}

impl PeerEvidence {
    /// The peer's own certificate as the library gives it, in whatever
    /// form it does; none where it has none.
    pub fn leaf<C: ?Sized>(io: &TlsCx<'_>, cert: Option<&C>) -> PeerEvidence {
        PeerEvidence {
            identity: io.identity().clone(),
            seen: match cert {
                Some(_) => Seen::Leaf,
                None => Seen::Nothing,
            },
        }
    }

    /// The library says the handshake resumed the session it was offered:
    /// the peer is as the check that session came from left it, which its
    /// ticket says. The ticket is the one curl-core gave out last
    /// (`TlsCx::take_session`, `TlsCx::take_given_session`); where it gave
    /// none, nothing vouches for the peer.
    pub fn resumed(io: &TlsCx<'_>) -> PeerEvidence {
        PeerEvidence {
            identity: io.identity().clone(),
            seen: Seen::Resumed(io.offered()),
        }
    }
}

/// Who found the status of the peer's certificate to be good
/// (`CURLOPT_SSL_VERIFYSTATUS`), or that no one was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusBy {
    /// The library, or the backend with it, reading the stapled response.
    Library,
    /// Apple's SecTrust, told to require a positive answer.
    SecTrust,
    /// No one.
    NotAsked,
}

/// The status of the peer's certificate, for one session's identity: what
/// [`Checked::new`] takes of it. One not good makes none.
#[derive(Debug)]
pub struct StatusProof {
    identity: TryArc<TlsIdentity>,
    by: StatusBy,
}

impl StatusProof {
    fn made(io: &TlsCx<'_>, by: StatusBy) -> StatusProof {
        StatusProof {
            identity: io.identity().clone(),
            by,
        }
    }

    /// The status was not looked at. [`Checked::new`] takes it only where
    /// the identity does not ask for it, the session resumed is one whose
    /// own check had it, or the peer showed no certificate to have one.
    pub fn not_asked(io: &TlsCx<'_>) -> StatusProof {
        StatusProof::made(io, StatusBy::NotAsked)
    }

    /// The stapled response, its signature and dates checked, says
    /// `answer` of the peer's certificate, and `good` is the library's one
    /// value for a good one: none for any other.
    pub fn of<T: PartialEq>(io: &TlsCx<'_>, answer: T, good: T) -> Option<StatusProof> {
        (answer == good).then(|| StatusProof::made(io, StatusBy::Library))
    }

    /// Apple's SecTrust trusts the peer, given the response `staple`:
    /// proof of its status only if it was told to require a positive
    /// answer, `required`, and the peer stapled one. It takes no bad
    /// response for a good one: it asks the certificate's issuer in its
    /// place.
    pub fn by_sectrust(io: &TlsCx<'_>, staple: &[u8], required: bool) -> Option<StatusProof> {
        (required && !staple.is_empty()).then(|| StatusProof::made(io, StatusBy::SecTrust))
    }

    /// Who found it good.
    pub fn by(&self) -> StatusBy {
        self.by
    }
}

/// The session's peer was checked, as far as curl-core proves it: its
/// certificate seen, or a session resumed whose own check covered what the
/// identity asks; its certificate's status good where that is asked; the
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
///     verified: curl_core::tls::VerifiedBy::Library,
///     pinned: true,
///     named: curl_core::tls::NamedBy::Core,
///     status: true,
/// };
/// ```
/// ```compile_fail
/// let e = curl_core::tls::PeerEvidence { identity: unimplemented!(), seen: unimplemented!() };
/// ```
/// ```compile_fail
/// let s = curl_core::tls::StatusProof {
///     identity: unimplemented!(),
///     by: curl_core::tls::StatusBy::Library,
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
    verified: VerifiedBy,
    pinned: bool,
    named: NamedBy,
    /// The peer's status was found good, by this check or by that of the
    /// session it resumed.
    status: bool,
}

impl Checked {
    /// The check of a session: who verified its peer's chain, what the
    /// handshake had of the peer, `peer`, its certificate's status, its
    /// pin `pin`, its peer's name `name`, with the backend's `residuals`.
    /// Fails closed if a token is not this session's, if the identity asks
    /// for the peer to be verified and nobody did, for the peer or its
    /// name and there was no certificate, or a session resumed whose own
    /// check did not cover as much, for the status and it was not found
    /// good, or for the name to be checked and `name` says it was not,
    /// unless the residuals say the backend's check follows the chain.
    ///
    /// From here on the connection keeps the sessions its peer gives, and
    /// the one it gave before, during the handshake
    /// (`TlsCx::keep_session`).
    pub fn new(
        io: &mut TlsCx<'_>,
        verified: VerifiedBy,
        peer: PeerEvidence,
        status: StatusProof,
        pin: Pinned,
        name: PeerName,
        residuals: Residuals,
    ) -> Result<Checked, ErrorKind> {
        let identity = io.identity().clone();
        let host_asked = identity.verify_host && !residuals.has(Residual::HostCheckFollowsChain);
        // A resumed session's check had the status its ticket says.
        let status_good = match peer.seen {
            Seen::Resumed(proof) => proof.status(),
            Seen::Leaf | Seen::Nothing => status.by != StatusBy::NotAsked,
        };
        let why = if verified == VerifiedBy::Nobody && identity.verify_peer {
            Some("the peer was not verified")
        } else if !TryArc::ptr_eq(&peer.identity, &identity) {
            Some("a peer seen by another session")
        } else if !TryArc::ptr_eq(&status.identity, &identity) {
            Some("a status checked for another session")
        } else if peer.seen == Seen::Nothing && (identity.verify_peer || host_asked) {
            Some("the peer showed no certificate")
        } else if let Seen::Resumed(proof) = peer.seen
            && !proof.covers(&identity)
        {
            Some("the session resumed was not checked for as much")
        } else if identity.options.verify_status && !status_good && peer.seen != Seen::Nothing {
            Some("the peer's certificate status was not checked")
        } else if !pin.is_for(&identity) {
            Some("a pin checked for another session")
        } else if !name.is_for(&identity) {
            Some("a name matched for another session")
        } else if name.by == NamedBy::NotAsked && host_asked {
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
        let checked = Checked {
            // Asked for nothing, a library that verified the peer anyway
            // is not to be trusted on it: it let a failure pass.
            verified: match identity.verify_peer {
                true => verified,
                false => VerifiedBy::Nobody,
            },
            pinned: pin.matched(),
            identity,
            named: name.by,
            status: status_good,
        };
        io.peer_checked(&checked);
        Ok(checked)
    }

    /// Who verified the peer's chain.
    pub fn verified(&self) -> VerifiedBy {
        self.verified
    }

    /// The pinned key was compared and matched; else none was pinned.
    pub fn pinned(&self) -> bool {
        self.pinned
    }

    /// Who found the peer's name to be the host's.
    pub fn named(&self) -> NamedBy {
        self.named
    }

    /// What a ticket of the session's says of this check.
    pub(crate) fn proof(&self) -> TicketProof {
        TicketProof::Checked {
            by: self.verified,
            host: self.identity.verify_host,
            status: self.status,
        }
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

    /// One for the session `io` works for, as if all its identity asks for
    /// had been checked: for the tests of what takes one.
    #[cfg(any(test, feature = "test-util"))]
    pub fn testing(io: &mut TlsCx<'_>) -> Checked {
        let checked = Checked {
            identity: io.identity().clone(),
            verified: match io.identity().verify_peer {
                true => VerifiedBy::Library,
                false => VerifiedBy::Nobody,
            },
            pinned: false,
            named: NamedBy::NotAsked,
            status: io.identity().options.verify_status,
        };
        io.peer_checked(&checked);
        checked
    }

    /// One of no check for the session of `peer`, which need not be the
    /// session it is given to: for the tests of a check made for another.
    #[cfg(test)]
    pub(crate) fn testing_for(peer: &SessionPeer) -> Checked {
        Checked {
            identity: peer.identity().clone(),
            verified: VerifiedBy::Nobody,
            pinned: false,
            named: NamedBy::NotAsked,
            status: false,
        }
    }
}

/// Two checks are the same if made for the same identity and saying the
/// same.
impl PartialEq for Checked {
    fn eq(&self, other: &Checked) -> bool {
        TryArc::ptr_eq(&self.identity, &other.identity)
            && self.verified == other.verified
            && self.pinned == other.pinned
            && self.named == other.named
            && self.status == other.status
    }
}

impl Eq for Checked {}

impl fmt::Debug for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checked")
            .field("verified", &self.verified)
            .field("pinned", &self.pinned)
            .field("named", &self.named)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
