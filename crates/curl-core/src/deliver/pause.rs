//! Whether a transfer's directions are paused (`curl_easy_pause`,
//! `CURL_WRITEFUNC_PAUSE`, `CURL_READFUNC_PAUSE`).

/// What the application wants paused: every direction not named runs
/// (`CURLPAUSE_*`, which set the state rather than change it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PauseRequest {
    pub recv: bool,
    pub send: bool,
}

impl PauseRequest {
    /// Nothing paused (`CURLPAUSE_CONT`).
    pub const CONT: PauseRequest = PauseRequest {
        recv: false,
        send: false,
    };
    pub const RECV: PauseRequest = PauseRequest {
        recv: true,
        send: false,
    };
    pub const SEND: PauseRequest = PauseRequest {
        recv: false,
        send: true,
    };
    pub const ALL: PauseRequest = PauseRequest {
        recv: true,
        send: true,
    };
}

/// A transfer's pause, one value per direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pause {
    pub(crate) recv: RecvPause,
    pub(crate) send: SendPause,
    /// How many times a pause a read handler asked for was lifted.
    lifts: Lifts,
    /// A reader keeps a pause a read handler asked of it, which may
    /// outlive the transfer's: a part read after other bytes in the same
    /// fill pauses the reader, not the transfer (`Curl_creader_is_paused`
    /// while `Curl_xfer_send_is_paused` is not).
    kept: bool,
}

/// A count of the lifts of a transfer's asked-for send pauses: a reader
/// that keeps such a pause keeps the count it was asked at, and the pause
/// holds while the count is the same (`mime_unpause`). A lift needs no
/// reader to hear of it, so none can miss it. The count wraps: a kept
/// pause is checked by the next read, and the next asked-for pause comes
/// from a read, so at most one lift falls between the keeping and the
/// check: a lift is counted only for a pause asked or kept since the
/// last. Kept small, as every transfer carries it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lifts(u16);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RecvPause {
    #[default]
    Running,
    /// Running again, the output held to be handed on as the transfer next
    /// runs, before it reads more (`writer.needs_flush`): not where it was
    /// let go, which may be within another handler.
    Resumed,
    /// Paused by the application: nothing more is read, and output that
    /// would go to the application is held as it comes (`Held`).
    Stopped,
    /// A write handler asked for a pause: delivery stops at once and the
    /// output is held.
    Held,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SendPause {
    #[default]
    Running,
    /// Paused by the application from outside a read.
    Paused,
    /// A read handler asked for a pause (`CURL_READFUNC_PAUSE`): until it
    /// is lifted the reader is paused too (`Curl_creader_is_paused`), and
    /// an application pause changes nothing.
    Asked,
}

impl Pause {
    /// Set what `req` asks for. A receive pause asked for while output is
    /// held keeps it held.
    pub(crate) fn apply(&mut self, req: PauseRequest) {
        self.recv = match (req.recv, self.recv) {
            (false, RecvPause::Running) => RecvPause::Running,
            (false, _) => RecvPause::Resumed,
            (true, RecvPause::Held) => RecvPause::Held,
            (true, _) => RecvPause::Stopped,
        };
        // An unpause lifts a pause a reader keeps, whether or not the
        // transfer's send is paused too (`curl_easy_pause`'s
        // `Curl_creader_is_paused`): once for each pause kept.
        if !req.send && (self.send == SendPause::Asked || self.kept) {
            self.lifts.0 = self.lifts.0.wrapping_add(1);
            self.kept = false;
        }
        self.send = match (req.send, self.send) {
            (false, _) => SendPause::Running,
            (true, SendPause::Asked) => SendPause::Asked,
            (true, _) => SendPause::Paused,
        };
    }

    /// Receiving stops, as a layer of the transfer's asks
    /// (`Curl_xfer_pause_recv`), until the application unpauses it;
    /// output held stays held.
    pub(crate) fn stop_recv(&mut self) {
        if !self.recv_paused() {
            self.recv = RecvPause::Stopped;
        }
    }

    /// Whether output held is to be handed on now, which the caller does.
    pub(crate) fn take_resumed(&mut self) -> bool {
        let resumed = self.recv == RecvPause::Resumed;
        if resumed {
            self.recv = RecvPause::Running;
        }
        resumed
    }

    /// A read handler asked for a pause.
    pub(crate) fn ask_send(&mut self) {
        self.send = SendPause::Asked;
    }

    /// The lifts so far of the pauses read handlers asked for.
    pub(crate) fn lifts(&self) -> Lifts {
        self.lifts
    }

    /// A reader keeps a pause a read handler asked for, until the next
    /// lift: the count it holds until then.
    pub(crate) fn keep(&mut self) -> Lifts {
        self.kept = true;
        self.lifts
    }

    pub(crate) fn recv_paused(&self) -> bool {
        matches!(self.recv, RecvPause::Stopped | RecvPause::Held)
    }

    pub(crate) fn send_paused(&self) -> bool {
        self.send != SendPause::Running
    }

    /// Whether the pause stops a request moving bytes the ways it does
    /// (`Curl_xfer_is_blocked`): every way, or receiving when it only
    /// receives, or sending when it only sends. One that moves none is
    /// never blocked.
    pub(crate) fn blocks(&self, ways: Directions) -> bool {
        match (ways.recv, ways.send) {
            (false, false) => false,
            (true, false) => self.recv_paused(),
            (false, true) => self.send_paused(),
            (true, true) => self.recv_paused() && self.send_paused(),
        }
    }
}

/// The ways a request moves bytes, once it is made (C's `REQ_IO_RECV`
/// and `REQ_IO_SEND`): none before, and each until it is done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Directions {
    pub(crate) recv: bool,
    pub(crate) send: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_sets_each_direction() {
        let mut p = Pause::default();
        p.apply(PauseRequest::RECV);
        assert_eq!((p.recv, p.send), (RecvPause::Stopped, SendPause::Running));
        p.apply(PauseRequest::SEND);
        assert_eq!((p.recv, p.send), (RecvPause::Resumed, SendPause::Paused));
        p.apply(PauseRequest::ALL);
        assert_eq!((p.recv, p.send), (RecvPause::Stopped, SendPause::Paused));
        p.apply(PauseRequest::CONT);
        assert_eq!((p.recv, p.send), (RecvPause::Resumed, SendPause::Running));
        assert!(!p.recv_paused());
        assert!(p.take_resumed());
        assert_eq!(p, Pause::default());
        p.apply(PauseRequest::CONT);
        assert!(!p.take_resumed(), "nothing was paused");
    }

    /// A pause a handler asked for stays so under the application's pause,
    /// and counts a lift when it ends; the application's own does not.
    #[test]
    fn a_lift_counts_the_end_of_an_asked_pause() {
        let mut p = Pause::default();
        p.apply(PauseRequest::SEND);
        p.apply(PauseRequest::CONT);
        assert_eq!(p.lifts(), Lifts(0));
        p.ask_send();
        assert!(p.send_paused());
        p.apply(PauseRequest::SEND);
        assert_eq!((p.send, p.lifts()), (SendPause::Asked, Lifts(0)));
        p.apply(PauseRequest::RECV);
        assert_eq!((p.send, p.lifts()), (SendPause::Running, Lifts(1)));
        p.apply(PauseRequest::CONT);
        assert_eq!(p.lifts(), Lifts(1));
    }

    /// A pause a reader keeps is lifted by the next unpause though the
    /// transfer's send runs, and counted once.
    #[test]
    fn an_unpause_lifts_a_kept_pause_once() {
        let mut p = Pause::default();
        assert_eq!(p.keep(), Lifts(0));
        p.apply(PauseRequest::CONT);
        assert_eq!(p.lifts(), Lifts(1));
        p.apply(PauseRequest::CONT);
        assert_eq!(p.lifts(), Lifts(1), "nothing kept, nothing lifted");
        p.keep();
        p.apply(PauseRequest::SEND);
        assert_eq!(p.lifts(), Lifts(1), "a pause lifts nothing");
        p.apply(PauseRequest::RECV);
        assert_eq!(p.lifts(), Lifts(2));
    }

    #[test]
    fn held_output_stays_held_under_a_receive_pause() {
        let mut p = Pause {
            recv: RecvPause::Held,
            ..Pause::default()
        };
        p.apply(PauseRequest::RECV);
        assert_eq!(p.recv, RecvPause::Held);
        p.apply(PauseRequest::ALL);
        assert_eq!((p.recv, p.send), (RecvPause::Held, SendPause::Paused));
        p.apply(PauseRequest::CONT);
        assert_eq!(p.recv, RecvPause::Resumed);
    }
}
