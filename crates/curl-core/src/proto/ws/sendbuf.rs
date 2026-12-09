//! A WebSocket's send buffer (`sendbuf`), counting what is taken out of
//! it (`sendbuf_out`), so that where a frame's bytes end in it is a mark
//! that is passed once they are taken, whoever takes them.

use curl_alloc::OutOfMemory;

use crate::bufq::ChunkQueue;

/// What is encoded and not yet sent, and how much was taken out before.
#[derive(Debug)]
pub(crate) struct SendBuf {
    q: ChunkQueue,
    /// The bytes taken out so far (`sendbuf_out`).
    out: u64,
}

/// A place in what goes through a send buffer: the bytes before it are
/// gone once that many are taken out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Mark(u64);

impl SendBuf {
    /// Empty, with chunks of `chunk` bytes, full at `max` of them.
    pub(crate) fn new(chunk: usize, max: usize) -> SendBuf {
        SendBuf {
            q: ChunkQueue::new(chunk, max),
            out: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.q.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    pub(crate) fn is_full(&self) -> bool {
        self.q.is_full()
    }

    pub(crate) fn chunk_size(&self) -> usize {
        self.q.chunk_size()
    }

    /// What is left of the first chunk, to be sent.
    pub(crate) fn peek(&self) -> &[u8] {
        self.q.peek()
    }

    /// `more` put after what is held, all of it.
    pub(crate) fn write(&mut self, more: &[u8]) -> Result<(), OutOfMemory> {
        self.q.write(more)
    }

    /// The first `n` bytes held, sent, are taken out.
    pub(crate) fn skip(&mut self, n: usize) {
        self.q.skip(n);
        self.out += n as u64;
    }

    /// The first bytes held taken out into `buf`, as many as fit: how
    /// many.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = self.q.read(buf);
        self.out += n as u64;
        n
    }

    /// Where the bytes taken out so far end.
    pub(crate) fn out(&self) -> Mark {
        Mark(self.out)
    }

    /// Where the bytes held now end, once taken out.
    pub(crate) fn end(&self) -> Mark {
        Mark(self.out + self.len() as u64)
    }

    /// Whether bytes before `mark` are still held.
    pub(crate) fn holds_before(&self, mark: Mark) -> bool {
        mark > self.out()
    }

    /// How many of the bytes held come before `mark`.
    pub(crate) fn held_before(&self, mark: Mark) -> usize {
        let before = mark.0.saturating_sub(self.out);
        usize::try_from(before).map_or(self.len(), |b| b.min(self.len()))
    }

    /// The room its chunks have left.
    #[cfg(test)]
    pub(crate) fn room(&self) -> usize {
        self.q.room()
    }
}
