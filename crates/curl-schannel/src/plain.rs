//! The plain text Schannel decrypted that is not read yet
//! (`backend->decdata`). A record is decrypted whole, and a reader may
//! take it in many small parts.

use curl_alloc::{OutOfMemory, TryVec as _};

/// Plain text waiting to be read, in one buffer whose read part is left
/// in place until the next record comes: a part read moves nothing.
#[derive(Debug, Default)]
pub(crate) struct Plain {
    bytes: Vec<u8>,
    /// How much of `bytes` was read: all of it only where `bytes` is
    /// empty.
    read: usize,
}

impl Plain {
    pub(crate) const fn new() -> Plain {
        Plain {
            bytes: Vec::new(),
            read: 0,
        }
    }

    /// How much waits.
    pub(crate) fn len(&self) -> usize {
        self.bytes.len() - self.read
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Add a record's text behind what waits. Out of memory, what waits
    /// is as it was.
    pub(crate) fn add(&mut self, text: &[u8]) -> Result<(), OutOfMemory> {
        self.bytes.drain(..self.read);
        self.read = 0;
        self.bytes.try_extend_from_slice(text)
    }

    /// Give out what waits, at most `buf`'s length: how much was.
    pub(crate) fn take(&mut self, buf: &mut [u8]) -> usize {
        let waits = &self.bytes[self.read..];
        let n = buf.len().min(waits.len());
        buf[..n].copy_from_slice(&waits[..n]);
        self.read += n;
        if self.read == self.bytes.len() {
            // The room is kept for the next record.
            self.bytes.clear();
            self.read = 0;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records are read in the order they came, in parts that end
    /// anywhere in them, one added while another is partly read among
    /// them.
    #[test]
    fn records_are_read_in_order_in_any_parts() {
        let sent: Vec<u8> = (0..30_001_u32).map(|n| (n % 251) as u8).collect();
        for part in [1, 7, 1025, 16_384, 40_000] {
            let mut plain = Plain::new();
            let mut got = Vec::new();
            let mut buf = vec![0; part];
            for record in sent.chunks(16_384) {
                plain.add(record).unwrap();
                assert!(!plain.is_empty());
                // As the session reads: more is decrypted once less waits
                // than is asked for.
                while plain.len() >= part {
                    let n = plain.take(&mut buf);
                    assert_eq!(n, part);
                    got.extend_from_slice(&buf[..n]);
                }
            }
            let n = plain.take(&mut buf);
            got.extend_from_slice(&buf[..n]);
            assert!(plain.is_empty());
            assert_eq!(plain.take(&mut buf), 0);
            assert!(got == sent, "in parts of {part}");
        }
    }

    /// A part read moves no byte of the rest.
    #[test]
    fn a_part_read_leaves_the_rest_where_it_is() {
        let mut plain = Plain::new();
        plain.add(b"abcdef").unwrap();
        let at = plain.bytes.as_ptr();
        let mut buf = [0; 2];
        assert_eq!((plain.take(&mut buf), &buf), (2, b"ab"));
        assert_eq!(plain.bytes, b"abcdef");
        assert_eq!((plain.take(&mut buf), &buf), (2, b"cd"));
        assert_eq!(plain.bytes.as_ptr(), at);
        assert_eq!(plain.len(), 2);
    }
}
