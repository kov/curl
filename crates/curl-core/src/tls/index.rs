//! The index a TLS library gives a backend, once for the process, to keep
//! data of its own with each session's object under.

use core::ffi::c_int;
use std::sync::OnceLock;

use curl_alloc::Lock;

/// An index asked of the library as it is first needed. One it gave never
/// changes. A refusal is not kept: the library is asked again the next
/// time, as it may have been out of memory for the moment.
#[derive(Default)]
pub struct OwnIndex {
    given: OnceLock<c_int>,
    asking: Lock<()>,
}

impl OwnIndex {
    pub const fn new() -> OwnIndex {
        OwnIndex {
            given: OnceLock::new(),
            asking: Lock::new(()),
        }
    }

    /// The index, `ask`ed of the library if it gave none yet; none if it
    /// has none to give now. 0 is the application data's own, which a
    /// library may give first, and is passed over.
    pub fn get(&self, ask: impl Fn() -> c_int) -> Option<c_int> {
        if let Some(index) = self.given.get() {
            return Some(*index);
        }
        // One thread asks at a time, so that none takes an index for
        // nothing: a library may have few.
        let _asking = self.asking.lock().expect("no panic while asking");
        if let Some(index) = self.given.get() {
            return Some(*index);
        }
        let index = match ask() {
            0 => ask(),
            n => n,
        };
        (index > 0).then(|| *self.given.get_or_init(|| index))
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;

    /// A refusal is asked about again, an index given is kept, and the
    /// application data's is passed over.
    #[test]
    fn a_refused_index_is_asked_for_again_and_a_given_one_kept() {
        let index = OwnIndex::new();
        assert_eq!(index.get(|| -1), None);
        assert_eq!(index.get(|| 0), None, "nothing but the application's");
        let next = Cell::new(0);
        let gives = || next.replace(next.get() + 1);
        assert_eq!(index.get(gives), Some(1));
        assert_eq!(index.get(|| unreachable!("it was given")), Some(1));
        assert_eq!(next.get(), 2);
    }
}
