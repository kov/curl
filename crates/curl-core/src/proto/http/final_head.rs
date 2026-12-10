//! Proof that the head being read is a final response's.

/// The head being read is a final response's, its status 200 or more:
/// what a 1xx response says may be traced and delivered, but changes no
/// state that outlives it. A 103 could otherwise store a cookie, an HSTS
/// or alternative-service entry, a retry wait, a media type, a Negotiate
/// setting or a proxy's word on the connection the final response never
/// sent (upstream #24166), and a head below 100, refused only once it
/// ends, the same before it is refused (C's `httpcode/100 >= 2`). An RTSP
/// session id is taken only from a final head too, where C takes an
/// interim one's (DIVERGENCE.md).
///
/// Each handler of a header that changes such state takes one; only the
/// head's reader makes it, from the status it read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FinalHead(());

impl FinalHead {
    /// One for a head whose status is `code`, if that is 200 or more.
    pub(in crate::proto) fn of(code: u16) -> Option<FinalHead> {
        (code >= 200).then_some(FinalHead(()))
    }
}
