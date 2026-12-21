//! Notifications: what the multi tells the application about its transfers
//! at the end of a pass (`lib/multi_ntfy.c`).

use curl_alloc::{OutOfMemory, TryVec};

use super::TransferId;

/// A kind of notification the application can ask for
/// (`CURLMNOTIFY_*`). All are off until enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyKind {
    /// Messages wait to be read.
    InfoRead,
    /// A transfer is done, before its message is posted.
    EasyDone,
}

impl NotifyKind {
    fn bit(self) -> u8 {
        match self {
            NotifyKind::InfoRead => 1,
            NotifyKind::EasyDone => 2,
        }
    }

    /// The number C's trace names it by (`CURLMNOTIFY_*`).
    pub(crate) fn number(self) -> u32 {
        match self {
            NotifyKind::InfoRead => 0,
            NotifyKind::EasyDone => 1,
        }
    }
}

/// One notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notification {
    /// The first message of a batch was posted: none was unread before it
    /// (`CURLMNOTIFY_INFO_READ`).
    InfoRead,
    /// The transfer is done (`CURLMNOTIFY_EASY_DONE`).
    EasyDone(TransferId),
}

impl Notification {
    pub fn kind(self) -> NotifyKind {
        match self {
            Notification::InfoRead => NotifyKind::InfoRead,
            Notification::EasyDone(_) => NotifyKind::EasyDone,
        }
    }
}

/// The notifications of a pass, in the order they happened.
///
/// Room is reserved when a transfer is added for one `EasyDone` per
/// transfer and one `InfoRead`, and the queue is empty between passes,
/// so a pass queues without allocating unless a transfer enters DONE
/// more than once in it (a wildcard download's next file). Room it then
/// cannot have fails the pass's delivery, as C's chunk that cannot be
/// had does (`ntfy.failure`): what was queued waits for the next.
#[derive(Debug, Default)]
pub(crate) struct NotifyQueue {
    entries: Vec<Notification>,
    enabled: u8,
    /// Room for one could not be had since the last delivery: nothing is
    /// queued until then.
    failed: bool,
    /// The last delivery failed: what it would have delivered waits.
    held: bool,
}

impl NotifyQueue {
    /// Make room for the notifications of transfers in `rows` rows.
    pub(crate) fn reserve(&mut self, rows: u32) -> Result<(), OutOfMemory> {
        let room = (rows as usize).saturating_mul(2);
        if self.entries.capacity() < room {
            self.entries.try_reserve_exact(room - self.entries.len())?;
        }
        Ok(())
    }

    pub(crate) fn set(&mut self, kind: NotifyKind, on: bool) {
        if on {
            self.enabled |= kind.bit();
        } else {
            self.enabled &= !kind.bit();
        }
    }

    pub(crate) fn is_enabled(&self, kind: NotifyKind) -> bool {
        self.enabled & kind.bit() != 0
    }

    /// Queue `n` if its kind is enabled, the host takes notifications
    /// and none has failed to queue since the last delivery
    /// (`Curl_mntfy_add`): whether it was added, as C says it, whether or
    /// not it found room.
    pub(crate) fn push(&mut self, n: Notification, wanted: bool) -> bool {
        if !wanted || self.failed || !self.is_enabled(n.kind()) {
            return false;
        }
        if self.entries.try_push(n).is_err() {
            self.failed = true;
        }
        true
    }

    /// Whether one failed to queue since the last delivery, which this
    /// delivery reports in place of delivering: the failure is cleared,
    /// and what was queued waits for the next.
    pub(crate) fn take_failure(&mut self) -> bool {
        let failed = std::mem::take(&mut self.failed);
        self.held |= failed;
        failed
    }

    /// Whether the last delivery failed, leaving what it had queued: for
    /// the multi's own checks, which a debug build makes.
    #[cfg(debug_assertions)]
    pub(crate) fn held(&self) -> bool {
        self.held
    }

    /// Fail the next push, as an allocation that cannot be had.
    #[cfg(test)]
    pub(crate) fn fail(&mut self) {
        self.failed = true;
    }

    pub(crate) fn get(&self, i: usize) -> Option<Notification> {
        self.entries.get(i).copied()
    }

    /// All delivered.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.held = false;
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}
