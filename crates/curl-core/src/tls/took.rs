//! How many of the bytes a call was given it moved: a count made from the
//! bytes themselves, so that no binding can report more than it was
//! given, whatever its library answers.

use std::io;
use std::num::NonZeroUsize;

use super::SendFailed;

/// The first bytes of a buffer a call was given that it moved: sent from
/// it, or read into it. Made only from the buffer and the count its
/// library answered ([`Took::of`]), which is refused past the buffer's
/// end, so its length is never more than the buffer's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Took<'b>(&'b [u8]);

impl Took<'static> {
    /// No bytes: a read that met the connection's end.
    pub const NONE: Took<'static> = Took(&[]);
}

impl<'b> Took<'b> {
    /// The first `n` bytes of `given`; none if it holds fewer.
    pub fn of(given: &'b [u8], n: usize) -> Option<Took<'b>> {
        given.get(..n).map(Took)
    }

    /// How many they are.
    pub fn len(self) -> usize {
        self.0.len()
    }

    /// None at all.
    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

/// What a session's send moved of the bytes it was given
/// (`TlsSession::send`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsSent<'b> {
    /// These, the first of them, never none ([`TlsSent::of`]).
    Bytes(SentBytes<'b>),
    /// None, as the send would have blocked.
    WouldBlock,
}

/// Bytes a send took: at least one, and no more than it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentBytes<'b>(Took<'b>);

impl SentBytes<'_> {
    /// How many they are.
    pub fn get(self) -> NonZeroUsize {
        NonZeroUsize::new(self.0.len()).expect("made from at least one")
    }
}

impl<'b> TlsSent<'b> {
    /// What a send of `given` moved, by its library's count `n`: none
    /// would have blocked, as a library's write of none says. A count
    /// past what it was given is the library's, or its binding's, broken
    /// word, which a caller advancing by it would read past its buffer
    /// on: refused, never clamped. Refused as a retryable failure, no
    /// byte of the send counted as sent.
    pub fn of(given: &'b [u8], n: usize) -> Result<TlsSent<'b>, SendFailed> {
        match Took::of(given, n) {
            None => Err(SendFailed::Retryable(io::Error::other(
                "the TLS library said it sent more than it was given",
            ))),
            Some(took) if took.is_empty() => Ok(TlsSent::WouldBlock),
            Some(took) => Ok(TlsSent::Bytes(SentBytes(took))),
        }
    }

    /// All of `given`, which is not empty.
    pub fn all(given: &'b [u8]) -> TlsSent<'b> {
        assert!(!given.is_empty(), "a send has bytes");
        TlsSent::Bytes(SentBytes(Took(given)))
    }

    /// How many went: none for a send that would have blocked.
    pub fn count(self) -> usize {
        match self {
            TlsSent::Bytes(n) => n.get().get(),
            TlsSent::WouldBlock => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A count is the given bytes' or fewer; past them, it is refused,
    /// never clamped to them.
    #[test]
    fn a_count_is_never_more_than_was_given() {
        let given = b"abc";
        assert_eq!(Took::of(given, 0).map(Took::len), Some(0));
        assert_eq!(Took::of(given, 3).map(Took::len), Some(3));
        assert_eq!(Took::of(given, 4), None);
        assert_eq!(Took::of(given, usize::MAX), None);
        assert_eq!(TlsSent::of(given, 0).unwrap(), TlsSent::WouldBlock);
        assert_eq!(TlsSent::of(given, 2).unwrap().count(), 2);
        assert_eq!(TlsSent::of(given, 3).unwrap(), TlsSent::all(given));
        assert!(matches!(
            TlsSent::of(given, 4),
            Err(SendFailed::Retryable(_))
        ));
    }
}
