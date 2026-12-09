//! Proof that the head being read is a final response's.

/// The head being read is a final response's, its status 200 or more:
/// what a 1xx response says may be traced and delivered, but changes no
/// state that outlives it. A 103 could otherwise store a cookie, an HSTS
/// or alternative-service entry, a retry wait or a Negotiate setting the
/// final response never sent (upstream #24166).
///
/// Each handler of a header that changes such state takes one; only the
/// head's reader makes it, from the status it read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FinalHead(());

impl FinalHead {
    /// One for a head that is not interim, none for a 1xx's.
    pub(super) fn unless_interim(interim: bool) -> Option<FinalHead> {
        (!interim).then_some(FinalHead(()))
    }
}
