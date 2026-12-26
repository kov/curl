//! Values kept for as long as what borrows them, however many: what the
//! command line parsed borrows from the files it named, whose number only
//! the parse finds out.

use std::cell::OnceCell;

use curl_alloc::{OutOfMemory, try_box};

/// Values that stay where they are until all go together, one linked
/// from another.
pub(crate) struct Arena<T>(Link<T>);

type Link<T> = OnceCell<Box<Kept<T>>>;

struct Kept<T> {
    value: T,
    next: Link<T>,
}

impl<T> Arena<T> {
    pub(crate) fn new() -> Arena<T> {
        Arena(OnceCell::new())
    }

    /// What adds to it. There may be several, each adding past what the
    /// others did.
    pub(crate) fn keeper(&self) -> Keeper<'_, T> {
        Keeper(&self.0)
    }
}

impl<T> Drop for Arena<T> {
    /// One after another: each dropping the next would take a stack frame
    /// for every value.
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(mut kept) = next {
            next = kept.next.take();
        }
    }
}

/// Adds to an [`Arena`], from the last value it knows of.
pub(crate) struct Keeper<'a, T>(&'a Link<T>);

impl<'a, T> Keeper<'a, T> {
    /// `value`, kept as long as the arena is.
    pub(crate) fn keep(&mut self, value: T) -> Result<&'a T, OutOfMemory> {
        let mut made = try_box(Kept {
            value,
            next: OnceCell::new(),
        })?;
        loop {
            match self.0.set(made) {
                Ok(()) => {
                    let kept = self.0.get().expect("just set");
                    self.0 = &kept.next;
                    return Ok(&kept.value);
                }
                // Another keeper added there: past it.
                Err(back) => {
                    made = back;
                    self.0 = &self.0.get().expect("set by another").next;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values stay readable as others are added, by one keeper or by
    /// several in turn.
    #[test]
    fn what_is_kept_stays() {
        let arena = Arena::new();
        let (mut a, mut b) = (arena.keeper(), arena.keeper());
        let kept: Vec<&String> = (0..10)
            .map(|i| {
                let keeper = if i % 3 == 0 { &mut a } else { &mut b };
                keeper.keep(i.to_string()).unwrap()
            })
            .collect();
        let said: Vec<&str> = kept.iter().map(|s| s.as_str()).collect();
        assert_eq!(said, ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]);
    }

    /// An arena of any number of values goes in one stack frame.
    #[test]
    fn many_go_without_recursing() {
        let arena = Arena::new();
        let mut keeper = arena.keeper();
        for i in 0..200_000u32 {
            assert_eq!(keeper.keep(i), Ok(&i));
        }
    }
}
