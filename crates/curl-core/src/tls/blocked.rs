//! A write a TLS library could not finish, which is to be made again.

use std::hash::{DefaultHasher, Hasher as _};

/// What a TLS library took of a write it could not finish: it sends that
/// whatever it is given next, and counts it as sent then. Kept as its
/// length and a digest of it, so that a retry with other bytes is
/// refused rather than reported as sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockedWrite {
    len: usize,
    digest: u64,
}

impl BlockedWrite {
    /// The `held` bytes after the `counted` ones of `given`, what the
    /// library was given; as many of them as there are.
    pub(crate) fn of(given: &[u8], counted: usize, held: usize) -> Option<BlockedWrite> {
        let rest = given.get(counted..)?;
        let bytes = &rest[..held.min(rest.len())];
        (!bytes.is_empty()).then(|| BlockedWrite {
            len: bytes.len(),
            digest: digest(bytes),
        })
    }

    /// Whether `given` starts with other bytes than the ones taken. Fewer
    /// than were taken cannot tell: the session refuses those.
    pub(crate) fn differs(self, given: &[u8]) -> bool {
        given
            .get(..self.len)
            .is_some_and(|again| digest(again) != self.digest)
    }
}

fn digest(bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    h.write(bytes);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A retry starts with the bytes taken, which follow the ones
    /// counted; whether fewer are the same is not told. Nothing taken is
    /// no blocked write.
    #[test]
    fn a_retry_starts_with_the_bytes_taken() {
        let b = BlockedWrite::of(b"ab01234xyz", 2, 5).unwrap();
        assert!(!b.differs(b"01234"));
        assert!(!b.differs(b"0123456789"));
        assert!(b.differs(b"01235"));
        assert!(b.differs(b"x1234abc"));
        assert!(b.differs(b"ab012"));
        assert!(!b.differs(b"0123"));
        // No more is held than was given.
        let b = BlockedWrite::of(b"ab01234", 2, 500).unwrap();
        assert!(!b.differs(b"01234any"));
        assert!(b.differs(b"01235any"));
        assert_eq!(BlockedWrite::of(b"01234", 2, 0), None);
        assert_eq!(BlockedWrite::of(b"01234", 5, 3), None);
        assert_eq!(BlockedWrite::of(b"01234", 6, 3), None);
    }
}
