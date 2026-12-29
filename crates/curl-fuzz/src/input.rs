//! How a scenario reads its input: a few bytes of choices, then what the
//! servers say.

/// Ends one reply and starts the next.
pub const NEXT: &[u8] = b"\n%%\n";

/// The most input worth running: past it a run only gets slower.
pub const MOST: usize = 16 * 1024;

/// An input being read: its choices from the front, each a byte counted
/// from `0`, so that a seed is written as text; an absent one is 0.
pub struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Input<'a> {
        Input(data)
    }

    pub fn choice(&mut self) -> Choices {
        let (first, rest) = match self.0.split_first() {
            Some((&b, rest)) => (b.wrapping_sub(b'0'), rest),
            None => (0, self.0),
        };
        self.0 = rest;
        Choices(first)
    }

    /// The rest, undivided.
    pub fn rest(self) -> &'a [u8] {
        self.0
    }

    /// The rest, as the replies `NEXT` splits it into.
    pub fn replies(self) -> Vec<&'a [u8]> {
        let mut rest = self.0;
        let mut replies = Vec::new();
        while let Some(at) = rest.windows(NEXT.len()).position(|w| w == NEXT) {
            replies.push(&rest[..at]);
            rest = &rest[at + NEXT.len()..];
        }
        replies.push(rest);
        replies
    }
}

/// A byte of choices, each bit one.
#[derive(Clone, Copy)]
pub struct Choices(u8);

impl Choices {
    pub const NONE: Choices = Choices(0);

    pub fn has(self, bit: u8) -> bool {
        self.0 & (1 << bit) != 0
    }

    pub fn number(self) -> u8 {
        self.0
    }
}
