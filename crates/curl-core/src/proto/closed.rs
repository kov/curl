//! What ends a transfer that wrote to a file or a remote handle: the
//! close of what it wrote, which only a close that succeeded makes.

/// A file or remote handle the transfer wrote to, closed: the step that
/// ends the transfer as a success takes it, so a close whose failure goes
/// unlooked-at cannot read as one (`file:`'s upload, an SFTP file, an SCP
/// channel). Only a close that succeeded makes one ([`Closed::of`]), or
/// a step that found nothing open to close ([`Closed::nothing_open`]). A
/// broken transfer's close, which C does not look at either, is let go
/// of by name ([`Closed::let_go`]).
#[must_use = "a transfer that wrote is done only through its close: pass the `Closed` to \
              the step that ends it, or let a broken transfer's close go by name"]
#[derive(Debug)]
pub(crate) struct Closed(());

impl Closed {
    /// What a close came to: its success as the proof.
    pub(crate) fn of<E>(closed: Result<(), E>) -> Result<Closed, E> {
        closed.map(|()| Closed(()))
    }

    /// Nothing was open to close: the step's handle or channel was let
    /// go of before, or never made.
    pub(crate) fn nothing_open() -> Closed {
        Closed(())
    }

    /// The close of a transfer that has failed already, or ended without
    /// writing (a shutdown, a goodbye): whatever it came to was said, if
    /// C says it, and changes nothing.
    pub(crate) fn let_go<E>(closed: Result<Closed, E>) {
        match closed {
            Ok(Closed(())) | Err(_) => {}
        }
    }
}
