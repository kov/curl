//! The layer a TLS session makes of a connection (C's SSL filter,
//! `lib/vtls/vtls.c`): it hands each call to the session with the layers
//! below, the caller's buffer and length as they are, so the session's
//! own reads are the sizes below it. A handshake the session puts off
//! for early data goes on as the first bytes are sent, which it sends
//! early, or as the first read, with none (`ssl_cf_connect_deferred`).

use std::fmt;
use std::io;
use std::num::NonZeroUsize;

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use super::io::{Events, Recv, Sent};
use super::layer::{
    Alive, Below, Handshake, Layer, LayerAnswer, LayerCx, LayerQuery, Part, Parting, Reuse,
};
use crate::components::Component;
use crate::conn::layer::LayerCalls as _;
use crate::error::ErrorKind;
use crate::tls::blocked::BlockedWrite;
use crate::tls::{
    Checked, Farewell, OwnSessions, Published, RecvFailed, SendFailed, SessionPeer, ShakeWait,
    Shaken, TlsIo, TlsSent, TlsSession, TlsTicket, TlsWait, Watch,
};

pub(crate) struct TlsLayer {
    /// The session, its library's objects published as it changes them,
    /// and taken back before it goes.
    session: Published<dyn TlsSession>,
    /// A watch of them, for the origin's to answer `LayerQuery::TlsNative`
    /// with.
    natives: Watch,
    /// What the connection received before the layer was put on it,
    /// after a proxy's answer: the peer's first bytes, read before any
    /// from below.
    early: Vec<u8>,
    /// Who the session's tickets are kept for.
    peer: SessionPeer,
    /// What it keeps of its sessions apart from the cache.
    own: OwnSessions,
    /// The filter C's chain holds for it: the origin's (`SSL`) or an
    /// HTTPS proxy's (`SSL-PROXY`).
    filter: Component,
    peer_state: PeerState,
    /// What the session's library took of the last send and did not count
    /// as sent: the next is to start with it.
    held: Option<BlockedWrite>,
    /// What its goodbye came to when last moved on, once begun: from then
    /// on the layer waits for what that says, whatever its session's last
    /// read or write waited for.
    farewell: Option<Farewell>,
}

/// Where the session's handshake and the check of its peer are (C's
/// `cf->connected` and `earlydata_state`, with its `earlydata` and
/// `earlydata_skip`). Only an open session is read from or written to.
#[derive(Debug)]
enum PeerState {
    /// The handshake goes on, waiting for `on` once begun.
    Shaking { on: Option<ShakeWait> },
    /// It is put off until the first bytes are sent, of which `most` may
    /// go early: done as far as the connection goes.
    Awaiting { most: usize },
    /// It goes on, `early` going first as early data, waiting for `on`
    /// once begun.
    Going {
        early: Vec<u8>,
        on: Option<ShakeWait>,
    },
    /// It is done and the peer checked, as `checked` says. If the peer
    /// took early data, the sends after start again with `early[at..]`,
    /// which went already, and are taken without sending them
    /// (`earlydata_skip`).
    Open {
        #[expect(
            dead_code,
            reason = "held as the proof the session is open; asked of nothing yet"
        )]
        checked: Checked,
        skip: Option<(Vec<u8>, usize)>,
    },
    /// It failed with `kind`: so does each send and receive after.
    Failed(ErrorKind),
    /// It was open, and a read or write of its records failed: its
    /// library may not be asked to read, write or say goodbye again
    /// (mbedTLS, OpenSSL and wolfSSL forbid it after a fatal error), so
    /// each send and receive after fails, and it is left unsaid. The
    /// failure was the transfer's when it came: none is kept to name.
    Broken,
}

impl PeerState {
    /// The handshake is done as far as the connection goes (C's
    /// `cf->connected`).
    fn connected(&self) -> bool {
        !matches!(self, PeerState::Shaking { .. })
    }
}

/// The handshake is done with `checked`, made for the session of
/// `peer`: open, or failed if made for another (said to `cx`).
fn opened(
    cx: &mut dyn LayerCx,
    peer: &SessionPeer,
    checked: Checked,
    skip: Option<(Vec<u8>, usize)>,
) -> PeerState {
    if checked.is_for(peer) {
        return PeerState::Open { checked, skip };
    }
    let kind = cx.fails(
        ErrorKind::PeerFailedVerification,
        format_args!("internal: a check made for another session"),
    );
    PeerState::Failed(kind)
}

/// A handshake that waits for nothing outside it goes on as soon as the
/// multi next runs: its transfer is marked to run again, as no socket
/// tells of it.
fn run_again(cx: &mut dyn LayerCx, wait: ShakeWait) {
    if wait == ShakeWait::Now
        && let Some(transfer) = cx.transfer()
    {
        transfer.mark_dirty();
    }
}

impl TlsLayer {
    /// The layer over a connection that received `early` and has not
    /// used it, its sessions kept for `peer` and as `own` says, the
    /// filter `filter` of C's chain: `SSL` for the origin's, `SSL-PROXY`
    /// for an HTTPS proxy's.
    pub(crate) fn boxed(
        session: Box<dyn TlsSession>,
        early: Vec<u8>,
        peer: SessionPeer,
        own: OwnSessions,
        filter: Component,
    ) -> Result<Box<dyn Layer>, OutOfMemory> {
        assert!(
            matches!(filter, Component::Ssl | Component::SslProxy),
            "a TLS filter"
        );
        let session = Published::try_new(session)?;
        Ok(try_box(TlsLayer {
            natives: session.watch(),
            session,
            early,
            peer,
            own,
            filter,
            peer_state: PeerState::Shaking { on: None },
            held: None,
            farewell: None,
        })?)
    }

    /// What it waits for on the socket: its goodbye, once begun; its
    /// handshake, while it goes on; or else its session's last read or
    /// write.
    fn waits(&self) -> TlsWait {
        match self.farewell {
            None => match &self.peer_state {
                PeerState::Shaking { on } | PeerState::Going { on, .. } => {
                    on.map_or(TlsWait::Nothing, TlsWait::from)
                }
                PeerState::Awaiting { .. } | PeerState::Failed(_) => TlsWait::Nothing,
                PeerState::Open { .. } | PeerState::Broken => self.session.waits(),
            },
            Some(Farewell::Done) => TlsWait::Nothing,
            Some(Farewell::Waits(on)) => on.into(),
            // Run again at once, whatever the socket says; and it reads.
            Some(Farewell::Reading) => TlsWait::Recv,
        }
    }

    /// Move the open session's goodbye on, as `goodbye` says.
    fn part(
        &mut self,
        cx: &mut dyn LayerCx,
        below: Below<'_>,
        goodbye: crate::tls::Goodbye,
    ) -> Result<Parting, ErrorKind> {
        let came = self.call(cx, below, |session, io| session.shutdown(io, goodbye));
        // One that failed is over.
        self.farewell = Some(came.unwrap_or(Farewell::Done));
        came.map(|farewell| match farewell {
            Farewell::Done => Parting::Done,
            Farewell::Waits(_) => Parting::Waiting,
            Farewell::Reading => Parting::Again,
        })
    }

    /// Call `f` with the session and what it reaches for one call; what
    /// the session's objects are once it returns is published.
    fn call<R>(
        &mut self,
        cx: &mut dyn LayerCx,
        below: Below<'_>,
        f: impl FnOnce(&mut dyn TlsSession, &mut TlsIo<'_>) -> R,
    ) -> R {
        let TlsLayer {
            session,
            early,
            peer,
            own,
            filter,
            ..
        } = self;
        let mut io = TlsIo::new(below, cx, early, *filter, peer, own);
        f(&mut *session.get_mut(), &mut io)
    }

    /// Move a handshake put off on, once it has its early data: whether
    /// the session is open, as a send or receive may go on. Over, the peer
    /// took the early data or not, the origin's says so to the transfer.
    /// A session not open nor going on is used by no send or receive.
    fn go_on(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> io::Result<bool> {
        let TlsLayer {
            session,
            early,
            peer,
            own,
            filter,
            peer_state,
            ..
        } = self;
        let (bytes, on) = match peer_state {
            PeerState::Going { early, on } => (early, on),
            PeerState::Open { .. } => return Ok(true),
            PeerState::Failed(_) | PeerState::Broken | PeerState::Shaking { .. } => {
                return Err(io::ErrorKind::Other.into());
            }
            PeerState::Awaiting { .. } => unreachable!("given its early data first"),
        };
        // Lent for writing only here: each loan's end tells the readers of
        // the session's objects.
        let mut session = session.get_mut();
        // Each go at it is a connect of the filter's (`ssl_cf_connect`).
        cx.of(*filter, format_args!("cf_connect()"));
        let mut io = TlsIo::new(below, cx, early, *filter, peer, own);
        let shaken = session.handshake_early(&mut io, bytes);
        let (code, done) = match &shaken {
            Ok(Shaken::Waiting(_)) => (0, 0),
            Ok(Shaken::Done(_) | Shaken::Deferred(_)) => (0, 1),
            Err(kind) => (kind.number(), 0),
        };
        cx.of(*filter, format_args!("cf_connect() -> {code}, done={done}"));
        match shaken {
            Ok(Shaken::Waiting(wait)) => {
                *on = Some(wait);
                run_again(cx, wait);
                Ok(false)
            }
            Ok(Shaken::Done(checked)) => {
                let n = bytes.len();
                let sent = i64::try_from(n).expect("at most what a session allows");
                let origin = *filter == Component::Ssl;
                let skip = if session.early_accepted() {
                    cx.info(format_args!("Server accepted {n} bytes of TLS early data."));
                    if origin {
                        cx.early_done(sent);
                    }
                    (n > 0).then(|| (std::mem::take(bytes), 0))
                } else {
                    // Refused, it is all sent again.
                    cx.info(format_args!("Server rejected TLS early data."));
                    if origin {
                        cx.early_done(-sent);
                    }
                    None
                };
                *peer_state = opened(cx, peer, checked, skip);
                match peer_state {
                    PeerState::Open { .. } => Ok(true),
                    _ => Err(io::ErrorKind::Other.into()),
                }
            }
            Ok(Shaken::Deferred(_)) => {
                // Put off once only: a session putting it off again
                // never checks its peer.
                let kind = ErrorKind::SslConnectError;
                let kind = cx.fails(kind, format_args!("internal: a handshake put off twice"));
                *peer_state = PeerState::Failed(kind);
                Err(io::ErrorKind::Other.into())
            }
            Err(kind) => {
                *peer_state = PeerState::Failed(kind);
                Err(io::ErrorKind::Other.into())
            }
        }
    }
}

impl TlsLayer {
    /// An open session whose read or write just failed fatally is broken;
    /// one refused, or failed but usable as its library documents the
    /// code, is not, and stays open for the caller to call again.
    fn broken(&mut self) {
        if let PeerState::Open { .. } = self.peer_state {
            self.peer_state = PeerState::Broken;
        }
    }
}

impl fmt::Debug for TlsLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsLayer")
            .field("early", &self.early.len())
            .field("peer", &self.peer)
            .field("filter", &self.filter)
            .field("peer_state", &self.peer_state)
            .finish_non_exhaustive()
    }
}

impl Part<Below<'_>> for TlsLayer {
    /// A handshake the session puts off is done as far as the connection
    /// goes: it goes on as the connection is used.
    fn connect(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> Result<Handshake, ErrorKind> {
        match self.peer_state {
            PeerState::Shaking { .. } => {}
            PeerState::Awaiting { .. }
            | PeerState::Going { .. }
            | PeerState::Open { .. }
            | PeerState::Broken => {
                return Ok(Handshake::Done);
            }
            PeerState::Failed(kind) => return Err(kind),
        }
        // A handshake that fails is over: the layer stays failed and is
        // not started again. C's filter has no such state, and a
        // connection whose handshake failed is closed before anything
        // could connect it again; here a second connect cannot step a
        // session its library has given up on.
        let shaken = self.call(cx, below, |session, io| session.handshake(io));
        let shaken = shaken.inspect_err(|&kind| {
            self.peer_state = PeerState::Failed(kind);
        })?;
        match shaken {
            Shaken::Waiting(wait) => {
                self.peer_state = PeerState::Shaking { on: Some(wait) };
                run_again(cx, wait);
                Ok(Handshake::Waiting)
            }
            Shaken::Deferred(deferred) => {
                self.peer_state = PeerState::Awaiting {
                    most: deferred.most,
                };
                Ok(Handshake::Done)
            }
            Shaken::Done(checked) => {
                self.peer_state = opened(cx, &self.peer, checked, None);
                match self.peer_state {
                    PeerState::Failed(kind) => Err(kind),
                    _ => Ok(Handshake::Done),
                }
            }
        }
    }

    /// What the session waits for replaces what the transfer wants
    /// (`Curl_ssl_adjust_pollset`'s `set_out_only` and `set_in_only`).
    fn adjust_pollset(&self, wanted: Events) -> Events {
        match self.waits() {
            TlsWait::Nothing => wanted,
            TlsWait::Recv => Events::IN,
            TlsWait::Send => Events::OUT,
        }
    }

    /// What the session waits for, said as C's filter says it.
    fn pollset_said(&self) -> Option<Events> {
        match self.waits() {
            TlsWait::Nothing => None,
            TlsWait::Recv => Some(Events::IN),
            TlsWait::Send => Some(Events::OUT),
        }
    }

    /// The bytes received before the layer, those the session holds
    /// (`SSL_pending`), or those below (`ssl_cf_data_pending`). A layer
    /// still shaking hands is passed over for the one below, as C's
    /// connection asks only its connected filters
    /// (`Curl_conn_data_pending`): what its handshake fed the session is
    /// no input a read could give yet.
    fn data_pending(&self, below: Below<'_>) -> bool {
        if !self.peer_state.connected() {
            return below.data_pending();
        }
        // A broken session's library is not asked what it holds.
        if let PeerState::Broken = self.peer_state {
            return !self.early.is_empty() || below.data_pending();
        }
        !self.early.is_empty() || self.session.pending() || below.data_pending()
    }

    /// What the session received and has not given out is input pending
    /// as what waits on the socket is: the next transfer would read it as
    /// its own.
    fn is_alive(&mut self, cx: &mut dyn LayerCx, mut below: Below<'_>) -> Alive {
        let alive = below.reborrow().alive(cx);
        let idle = Alive::Alive {
            input_pending: false,
        };
        if alive != idle || !matches!(self.peer_state, PeerState::Open { .. }) {
            return alive;
        }
        let unread = self.call(cx, below, |session, io| session.unread(io));
        Alive::Alive {
            input_pending: unread || !self.early.is_empty(),
        }
    }

    fn filter(&self) -> Option<Component> {
        Some(self.filter)
    }

    fn shutdown(&mut self, cx: &mut dyn LayerCx, below: Below<'_>) -> Result<Parting, ErrorKind> {
        // Only a session whose handshake is done says goodbye; one still
        // shaking, put off or failed is left as it is, unsaid
        // (`ssl_cf_shutdown`), and so is one whose read or write failed
        // after, which C's says goodbye to.
        if !matches!(self.peer_state, PeerState::Open { .. }) {
            return Ok(Parting::Done);
        }
        let r = self.part(cx, below, crate::tls::Goodbye::Mutual);
        let (code, done) = match &r {
            Ok(came) => (0, u8::from(*came == Parting::Done)),
            Err(kind) => (kind.number(), 0),
        };
        cx.of(
            self.filter,
            format_args!("cf_shutdown -> {code}, done={done}"),
        );
        r
    }

    fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>> {
        let origin = self.filter == Component::Ssl;
        match q {
            LayerQuery::TlsNative if origin => Some(LayerAnswer::TlsNative(&self.natives)),
            LayerQuery::TlsNative => None,
            LayerQuery::Alpn => Some(LayerAnswer::Alpn(self.session.chosen(), self.filter)),
            LayerQuery::TlsWaits if origin => Some(LayerAnswer::TlsWaits(self.waits())),
            LayerQuery::ProxyTlsWaits if !origin => Some(LayerAnswer::TlsWaits(self.waits())),
            LayerQuery::TlsWaits | LayerQuery::ProxyTlsWaits => None,
            LayerQuery::TlsDeferred if origin => match self.peer_state {
                PeerState::Awaiting { .. } | PeerState::Going { .. } => {
                    Some(LayerAnswer::TlsDeferred)
                }
                PeerState::Shaking { .. }
                | PeerState::Open { .. }
                | PeerState::Failed(_)
                | PeerState::Broken => None,
            },
            LayerQuery::TlsDeferred | LayerQuery::Tunnel | LayerQuery::Maintained => None,
            LayerQuery::Failure => match self.peer_state {
                PeerState::Failed(kind) => Some(LayerAnswer::Failure(kind)),
                _ => None,
            },
        }
    }
}

impl Layer for TlsLayer {
    /// A session whose handshake or records failed is asked for nothing
    /// again (`ssl_cf_connect_deferred`'s `connclose`).
    fn reuse(&self) -> Reuse {
        match self.peer_state {
            PeerState::Shaking { .. }
            | PeerState::Awaiting { .. }
            | PeerState::Going { .. }
            | PeerState::Open { .. } => Reuse::Fit,
            PeerState::Failed(_) | PeerState::Broken => Reuse::Spent,
        }
    }

    /// A handshake put off goes on with no early data (`ssl_cf_recv`).
    fn recv(
        &mut self,
        cx: &mut dyn LayerCx,
        mut below: Below<'_>,
        buf: &mut [u8],
    ) -> io::Result<Recv> {
        if let PeerState::Awaiting { .. } = self.peer_state {
            self.peer_state = PeerState::Going {
                early: Vec::new(),
                on: None,
            };
        }
        if !self.go_on(cx, below.reborrow())? {
            return Ok(Recv::WouldBlock);
        }
        match self.call(cx, below, |session, io| session.recv(io, buf)) {
            Ok(got) => Ok(got),
            Err(RecvFailed::Retryable(e)) => Err(e),
            Err(RecvFailed::Fatal(e)) => {
                self.broken();
                Err(e)
            }
        }
    }

    /// A TLS session makes no empty write: the end of what goes, with no
    /// bytes, stops here (`ssl_cf_send`).
    fn send_end(&mut self, _: &mut dyn LayerCx, _: Below<'_>) -> io::Result<bool> {
        Ok(true)
    }

    /// A handshake put off goes on with the first bytes sent as early
    /// data, as many as it allows (`ssl_cf_set_earlydata`); the sends
    /// after the peer took them begin with them again, and are taken
    /// without sending them again (`ssl_cf_send`).
    fn send(
        &mut self,
        cx: &mut dyn LayerCx,
        mut below: Below<'_>,
        bytes: &[u8],
    ) -> io::Result<Sent> {
        if let PeerState::Awaiting { most } = self.peer_state {
            let n = bytes.len().min(most);
            let mut early = Vec::new();
            early
                .try_extend_from_slice(&bytes[..n])
                .map_err(|OutOfMemory| io::Error::from(io::ErrorKind::OutOfMemory))?;
            if n > 0 {
                let line = format_args!("ssl_cf_set_earlydata(len={n}) -> {n}");
                cx.of(self.filter, line);
            }
            self.peer_state = PeerState::Going { early, on: None };
        }
        if !self.go_on(cx, below.reborrow())? {
            return Ok(Sent::WouldBlock);
        }
        let mut skipped = 0;
        if let PeerState::Open { skip, .. } = &mut self.peer_state
            && let Some((early, at)) = skip
        {
            let left = &early[*at..];
            let n = left.len().min(bytes.len());
            // The caller is to give again what went early. Other bytes,
            // which an application's own send may give after a send that
            // would block, are refused: C counts them as sent and sends
            // what went early in their place (`earlydata_skip`).
            if bytes[..n] != left[..n] {
                return Err(io::Error::other("bytes other than the early data sent"));
            }
            *at += n;
            skipped = n;
            if *at == early.len() {
                *skip = None;
            }
        }
        let skip = NonZeroUsize::new(skipped);
        if skipped == bytes.len() {
            return Ok(Sent::Bytes(skip.expect("a send has bytes")));
        }
        let given = &bytes[skipped..];
        // Of other bytes than its library holds, the session would say
        // that they went, and send the held ones.
        if self.held.is_some_and(|held| held.differs(given)) {
            let why = format_args!("re-send data differs from previously");
            cx.fails(ErrorKind::BadFunctionArgument, why);
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (sent, holds) = self.call(cx, below, |session, io| {
            let sent = session.send(io, given);
            (sent, session.holds())
        });
        // Refused, the session took nothing, and holds what it held.
        if !matches!(sent, Err(SendFailed::Refused(_))) {
            let counted = sent.as_ref().map_or(0, |sent| sent.count());
            self.held = BlockedWrite::of(given, counted, holds);
        }
        let sent = match sent {
            Ok(sent) => Ok(sent),
            Err(SendFailed::Refused(e) | SendFailed::Retryable(e)) => Err(e),
            Err(SendFailed::Fatal(e)) => {
                self.broken();
                Err(e)
            }
        };
        // The count is of `given`, so no more than it holds: past it, the
        // session refused it as it was made (`TlsSent::of`).
        match (sent, skip) {
            (Ok(TlsSent::Bytes(n)), _) => Ok(Sent::Bytes(n.get().saturating_add(skipped))),
            (Ok(TlsSent::WouldBlock), Some(skip)) => Ok(Sent::Bytes(skip)),
            (Ok(TlsSent::WouldBlock), None) => Ok(Sent::WouldBlock),
            (Err(e), _) => Err(e),
        }
    }

    /// The session's objects, once its library made them, the origin's
    /// alone: an HTTPS proxy's layer passes the question down, as C's
    /// answers only for the origin (`ssl_cf_query`). Either answers what
    /// was agreed by ALPN, saying it is the one that answers, and what it
    /// waits for, the proxy's asked apart.
    /// The origin's alone: an HTTPS proxy's is never bound to.
    fn channel_binding(
        &self,
        notes: &mut dyn crate::tls::BindingNotes,
    ) -> Option<Result<Option<Vec<u8>>, ErrorKind>> {
        (self.filter == Component::Ssl).then(|| self.session.channel_binding(notes))
    }

    fn latest_session(&self) -> Option<&TlsTicket> {
        (self.filter == Component::Ssl)
            .then(|| self.own.latest())
            .flatten()
    }

    fn clear_tls(
        &mut self,
        cx: &mut dyn LayerCx,
        below: Below<'_>,
        goodbye: crate::tls::Goodbye,
    ) -> Option<Result<Parting, ErrorKind>> {
        if self.filter != Component::Ssl {
            return None;
        }
        // Only an open session says goodbye, as in `shutdown`.
        if !matches!(self.peer_state, PeerState::Open { .. }) {
            return Some(Ok(Parting::Done));
        }
        Some(self.part(cx, below, goodbye))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::io::{Conversation, FakeNet, Peer};
    use crate::time::ManualClock;
    use crate::tls::{Kept, On};

    /// A session that holds bytes, or not, waits as it is told, and whose
    /// handshake waits for what it is told, or is done.
    struct Holding(bool, TlsWait, Option<ShakeWait>);

    impl TlsSession for Holding {
        fn handshake(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
            Ok(match self.2 {
                None => Shaken::Done(Checked::testing(io)),
                Some(on) => Shaken::Waiting(on),
            })
        }
        fn recv(&mut self, _: &mut TlsIo<'_>, _: &mut [u8]) -> Result<Recv, RecvFailed> {
            Ok(Recv::WouldBlock)
        }
        fn send<'b>(&mut self, _: &mut TlsIo<'_>, _: &'b [u8]) -> Result<TlsSent<'b>, SendFailed> {
            Ok(TlsSent::WouldBlock)
        }
        fn shutdown(
            &mut self,
            _: &mut TlsIo<'_>,
            _: crate::tls::Goodbye,
        ) -> Result<Farewell, ErrorKind> {
            Ok(Farewell::Done)
        }
        fn holds(&self) -> usize {
            0
        }
        fn waits(&self) -> TlsWait {
            self.1
        }
        fn pending(&self) -> bool {
            self.0
        }
        fn channel_binding(
            &self,
            _: &mut dyn crate::tls::BindingNotes,
        ) -> Result<Option<Vec<u8>>, ErrorKind> {
            Ok(None)
        }
    }

    /// Bytes are pending, which a poll of the socket cannot see, while the
    /// session holds some or the bytes received before it are unread,
    /// once its handshake is done: what a handshake under way holds is no
    /// input yet, as C asks only a connected filter. And the transfer
    /// waits on what the session waits for, in place of what it wants.
    #[test]
    fn the_layer_says_what_its_session_holds_and_waits_for() {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock)
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::new(b"", false));
        let socket = crate::conn::io::dial(&mut net, at);
        let pending = |session: Holding, early: &[u8]| {
            let peer = crate::tls::SessionPeer::testing();
            let layer = TlsLayer::boxed(
                try_box(session).unwrap(),
                early.to_vec(),
                peer,
                crate::tls::OwnSessions::default(),
                Component::Ssl,
            )
            .unwrap();
            let mut layers = [layer];
            let (top, rest) = layers.split_last_mut().unwrap();
            let before = top.data_pending(Below::new(rest, &*socket));
            let shaken = top.connect(&mut Noting(None), Below::new(rest, &*socket));
            assert!(shaken.is_ok());
            let after = top.data_pending(Below::new(rest, &*socket));
            // Before another transfer is given it, as input it would read.
            assert_eq!(
                top.is_alive(&mut Noting(None), Below::new(rest, &*socket)),
                Alive::Alive {
                    input_pending: after
                }
            );
            (before, after)
        };
        let done = None;
        assert_eq!(
            pending(Holding(false, TlsWait::Nothing, done), b""),
            (false, false)
        );
        assert_eq!(
            pending(Holding(true, TlsWait::Nothing, done), b""),
            (false, true)
        );
        assert_eq!(
            pending(Holding(false, TlsWait::Nothing, done), b"early"),
            (false, true)
        );
        let shaking = Holding(true, TlsWait::Recv, Some(On::Recv.into()));
        assert_eq!(pending(shaking, b"early"), (false, false));
        let waits = |w| {
            let peer = crate::tls::SessionPeer::testing();
            let mut layer = TlsLayer::boxed(
                try_box(Holding(false, w, None)).unwrap(),
                Vec::new(),
                peer,
                crate::tls::OwnSessions::default(),
                Component::Ssl,
            )
            .unwrap();
            let done = layer.connect(&mut Noting(None), Below::new(&mut [], &*socket));
            assert_eq!(done, Ok(Handshake::Done));
            layer.adjust_pollset(Events::IN)
        };
        assert_eq!(waits(TlsWait::Nothing), Events::IN);
        assert_eq!(waits(TlsWait::Send), Events::OUT);
        assert_eq!(waits(TlsWait::Recv), Events::IN);
    }

    /// The transfer of a handshake under way waits on what the handshake
    /// said it waits for, whatever the session says of its records; one
    /// that waits for nothing outside it has the transfer run again at
    /// once, each time, and one that waits for the application does not.
    #[test]
    fn a_handshake_waits_as_it_says_or_runs_again_at_once() {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock)
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::new(b"", false));
        let socket = crate::conn::io::dial(&mut net, at);
        let boxed = |session: Box<dyn TlsSession>| {
            let peer = crate::tls::SessionPeer::testing();
            TlsLayer::boxed(
                session,
                Vec::new(),
                peer,
                OwnSessions::default(),
                Component::Ssl,
            )
            .unwrap()
        };
        let noting = || {
            let mut cx = Kept::new();
            cx.context = Some(crate::tls::ContextHandler::default());
            cx
        };
        let marked = |cx: &Kept| cx.context.as_ref().expect("given").marked;
        for (on, said, marks) in [
            (On::Recv.into(), Some(Events::IN), 0),
            (On::Send.into(), Some(Events::OUT), 0),
            (ShakeWait::Now, None, 1),
            (ShakeWait::Application, None, 0),
        ] {
            // Its first handshake.
            let other = TlsWait::Send;
            let mut layer = boxed(try_box(Holding(false, other, Some(on))).unwrap());
            assert_eq!(layer.pollset_said(), None, "not begun");
            let mut cx = noting();
            for n in 1..=2 {
                let went = layer.connect(&mut cx, Below::new(&mut [], &*socket));
                assert_eq!(went, Ok(Handshake::Waiting));
                assert_eq!(layer.pollset_said(), said, "{on:?}");
                assert_eq!(marked(&cx), n * marks, "{on:?}");
            }
            // One put off, as its first bytes are sent.
            let mut layer = boxed(
                try_box(Deferring {
                    most: 4,
                    waits: Some(on),
                    ..Deferring::default()
                })
                .unwrap(),
            );
            let mut cx = noting();
            let went = layer.connect(&mut cx, Below::new(&mut [], &*socket));
            assert_eq!(went, Ok(Handshake::Done), "put off");
            assert_eq!(layer.pollset_said(), None, "put off");
            let sent = layer.send(&mut cx, Below::new(&mut [], &*socket), b"abcd");
            assert!(matches!(sent, Ok(Sent::WouldBlock)));
            assert_eq!(layer.pollset_said(), said, "{on:?}, early");
            assert_eq!(marked(&cx), marks, "{on:?}, early");
        }
    }

    /// A session whose handshake is put off for `most` bytes of early
    /// data: it notes what it was given early and what it sent, its
    /// peer taking the early data if `takes`, its handshake failing if
    /// `fails`, waiting once before it is done if `waits`; sending
    /// nothing after its early data if `quiet`, and never said goodbye
    /// to if `unsaid`.
    #[derive(Debug, Default)]
    struct Deferring {
        most: usize,
        takes: bool,
        fails: bool,
        waits: Option<ShakeWait>,
        quiet: bool,
        unsaid: bool,
        going: bool,
        given: Option<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl TlsSession for Deferring {
        fn handshake(&mut self, _: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
            assert!(!self.going, "a handshake put off goes on early");
            Ok(Shaken::Deferred(crate::tls::Deferred {
                most: self.most,
                alpn: crate::tls::Chosen::Http11,
            }))
        }
        fn handshake_early(
            &mut self,
            io: &mut TlsIo<'_>,
            early: &[u8],
        ) -> Result<Shaken, ErrorKind> {
            self.going = true;
            if let Some(given) = &self.given {
                assert_eq!(given, early, "given the same bytes each call");
            }
            self.given = Some(early.to_vec());
            if self.fails {
                return Err(ErrorKind::SslConnectError);
            }
            if let Some(on) = self.waits.take() {
                return Ok(Shaken::Waiting(on));
            }
            Ok(Shaken::Done(Checked::testing(io)))
        }
        fn early_accepted(&self) -> bool {
            self.takes
        }
        fn recv(&mut self, _: &mut TlsIo<'_>, _: &mut [u8]) -> Result<Recv, RecvFailed> {
            Ok(Recv::WouldBlock)
        }
        fn send<'b>(
            &mut self,
            _: &mut TlsIo<'_>,
            bytes: &'b [u8],
        ) -> Result<TlsSent<'b>, SendFailed> {
            assert!(!self.quiet, "{bytes:?} sent again after it went early");
            self.sent.extend_from_slice(bytes);
            Ok(TlsSent::all(bytes))
        }
        fn shutdown(
            &mut self,
            _: &mut TlsIo<'_>,
            _: crate::tls::Goodbye,
        ) -> Result<Farewell, ErrorKind> {
            assert!(!self.unsaid, "a goodbye said before the handshake is done");
            Ok(Farewell::Done)
        }
        fn holds(&self) -> usize {
            0
        }
        fn waits(&self) -> TlsWait {
            TlsWait::Nothing
        }
        fn pending(&self) -> bool {
            false
        }
        fn channel_binding(
            &self,
            _: &mut dyn crate::tls::BindingNotes,
        ) -> Result<Option<Vec<u8>>, ErrorKind> {
            Ok(None)
        }
    }

    /// A context noting what the layer tells the transfer of its early
    /// data.
    struct Noting(Option<i64>);

    impl LayerCx for Noting {
        fn now(&self) -> crate::time::Instant {
            crate::time::Clock::now(&ManualClock::new().unwrap())
        }

        fn trace(&mut self) -> Option<&mut dyn crate::conn::layer::Trace> {
            None
        }

        fn failures(&mut self) -> Option<&mut dyn crate::conn::layer::Failures> {
            None
        }

        fn transfer(&mut self) -> Option<&mut dyn crate::conn::layer::ForTransfer> {
            None
        }

        fn tls_sessions(&mut self) -> Option<&mut dyn crate::conn::layer::TlsSessions> {
            None
        }

        fn early_data(&mut self) -> Option<&mut dyn crate::conn::layer::EarlyData> {
            Some(self)
        }

        fn quic_timer(&mut self) -> Option<&mut dyn crate::conn::layer::QuicTimer> {
            None
        }

        fn h3_event(
            &mut self,
            _stream: crate::http3::StreamId,
            _event: &crate::http3::StreamEvent<'_>,
        ) -> crate::http3::Heard {
            crate::http3::Heard::Fine
        }

        fn recv_room(&mut self) -> Option<&mut crate::conn::quic::RecvRoom> {
            None
        }

        fn recv_buf(&mut self) -> Option<&mut crate::conn::buf::XferBuf> {
            None
        }
    }

    impl crate::conn::layer::EarlyData for Noting {
        fn early_sent(&mut self, sent: i64) {
            assert_eq!(self.0.replace(sent), None, "told once");
        }

        fn connected_late(&mut self) {
            assert!(self.0.is_some(), "told after the count");
        }
    }

    /// Run `f` on a layer over `session`, connected, with the stream
    /// below it and a context noting what it is told.
    fn deferring(session: Deferring, f: impl FnOnce(&mut dyn Layer, Below<'_>, &mut Noting)) {
        deferring_as(Component::Ssl, session, f);
    }

    /// As `deferring`, for the filter `filter`.
    fn deferring_as(
        filter: Component,
        session: Deferring,
        f: impl FnOnce(&mut dyn Layer, Below<'_>, &mut Noting),
    ) {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock)
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::new(b"", false));
        let socket = crate::conn::io::dial(&mut net, at);
        let peer = crate::tls::SessionPeer::testing();
        let session = try_box(session).unwrap();
        let mut layers =
            [TlsLayer::boxed(session, Vec::new(), peer, OwnSessions::default(), filter).unwrap()];
        let (top, rest) = layers.split_last_mut().unwrap();
        let mut cx = Noting(None);
        let shaken = top.connect(&mut cx, Below::new(rest, &*socket));
        assert_eq!(shaken, Ok(Handshake::Done), "connected, put off");
        f(&mut **top, Below::new(rest, &*socket), &mut cx);
    }

    /// Only the origin's layer says its handshake is put off; a proxy's,
    /// put off too, does not.
    #[test]
    fn only_the_origin_s_layer_says_its_handshake_is_put_off() {
        let put_off = |filter| {
            let mut answer = None;
            let session = Deferring {
                most: 4,
                ..Deferring::default()
            };
            deferring_as(filter, session, |layer, _, _| {
                answer =
                    Some(layer.query(LayerQuery::TlsDeferred) == Some(LayerAnswer::TlsDeferred));
            });
            answer.expect("asked")
        };
        assert!(put_off(Component::Ssl));
        assert!(!put_off(Component::SslProxy));
    }

    /// How a read or write of an open session ends.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ends {
        Fine,
        /// It fails, as a fatal error of the library's does.
        Fails,
        /// It fails once, as an error the library documents as leaving
        /// the session usable does.
        FailsOnce,
        /// It is refused as the caller's error, once.
        Refused,
        /// A send counts so many bytes, holding as many more, once.
        Takes(usize, usize),
    }

    /// A session open from its handshake whose reads and writes end as
    /// `recv` and `send` say, noting each call into it in `reached`.
    struct Answering {
        recv: Ends,
        send: Ends,
        held: usize,
        farewell: Farewell,
        reached: std::sync::Arc<curl_alloc::Lock<Vec<&'static str>>>,
    }

    impl Answering {
        fn reach(&self, what: &'static str) {
            self.reached.lock().unwrap().push(what);
        }
    }

    impl TlsSession for Answering {
        fn handshake(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
            Ok(Shaken::Done(Checked::testing(io)))
        }
        fn recv(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> Result<Recv, RecvFailed> {
            self.reach("recv");
            match std::mem::replace(&mut self.recv, Ends::Fine) {
                Ends::Fine => {
                    buf[0] = b'x';
                    Ok(Recv::Data(NonZeroUsize::MIN))
                }
                Ends::Fails => {
                    self.recv = Ends::Fails;
                    io.fail(ErrorKind::RecvError, format_args!("bad record mac"));
                    Err(RecvFailed::Fatal(io::ErrorKind::Other.into()))
                }
                Ends::FailsOnce => {
                    io.fail(ErrorKind::RecvError, format_args!("warning alert"));
                    Err(RecvFailed::Retryable(io::ErrorKind::Other.into()))
                }
                Ends::Refused | Ends::Takes(..) => unreachable!("no read ends so"),
            }
        }
        fn send<'b>(
            &mut self,
            io: &mut TlsIo<'_>,
            bytes: &'b [u8],
        ) -> Result<TlsSent<'b>, SendFailed> {
            self.reach("send");
            if bytes.len() < self.held {
                return Err(SendFailed::Refused(io::ErrorKind::Other.into()));
            }
            match std::mem::replace(&mut self.send, Ends::Fine) {
                Ends::Fine => {
                    self.held = 0;
                    Ok(TlsSent::all(bytes))
                }
                Ends::Takes(counted, held) => {
                    self.held = held;
                    TlsSent::of(bytes, counted)
                }
                Ends::Fails => {
                    self.send = Ends::Fails;
                    io.fail(ErrorKind::SendError, format_args!("bad record mac"));
                    Err(SendFailed::Fatal(io::ErrorKind::Other.into()))
                }
                Ends::FailsOnce => {
                    io.fail(ErrorKind::SendError, format_args!("interrupted"));
                    Err(SendFailed::Retryable(io::ErrorKind::Other.into()))
                }
                Ends::Refused => {
                    let why = format_args!("re-send data shorter than previously");
                    io.fail(ErrorKind::BadFunctionArgument, why);
                    Err(SendFailed::Refused(io::ErrorKind::Other.into()))
                }
            }
        }
        fn shutdown(
            &mut self,
            _: &mut TlsIo<'_>,
            _: crate::tls::Goodbye,
        ) -> Result<Farewell, ErrorKind> {
            self.reach("shutdown");
            Ok(self.farewell)
        }
        fn holds(&self) -> usize {
            self.held
        }
        fn waits(&self) -> TlsWait {
            TlsWait::Nothing
        }
        fn pending(&self) -> bool {
            self.reach("pending");
            false
        }
        fn channel_binding(
            &self,
            _: &mut dyn crate::tls::BindingNotes,
        ) -> Result<Option<Vec<u8>>, ErrorKind> {
            Ok(None)
        }
    }

    /// Run `f` on a layer connected over a session whose reads and writes
    /// end as `recv` and `send` say: the calls that reached the session.
    fn answering(
        recv: Ends,
        send: Ends,
        f: impl FnOnce(&mut dyn Layer, Below<'_>, &mut Noting),
    ) -> Vec<&'static str> {
        answering_over(None, recv, send, f)
    }

    /// `answering`, the session's goodbye coming to `farewell`.
    fn saying(
        farewell: Farewell,
        f: impl FnOnce(&mut dyn Layer, Below<'_>, &mut Noting),
    ) -> Vec<&'static str> {
        answered(None, Ends::Fine, Ends::Fine, farewell, f)
    }

    /// `answering`, the layer over `under` if there is one.
    fn answering_over(
        under: Option<Box<dyn Layer>>,
        recv: Ends,
        send: Ends,
        f: impl FnOnce(&mut dyn Layer, Below<'_>, &mut Noting),
    ) -> Vec<&'static str> {
        answered(under, recv, send, Farewell::Done, f)
    }

    fn answered(
        under: Option<Box<dyn Layer>>,
        recv: Ends,
        send: Ends,
        farewell: Farewell,
        f: impl FnOnce(&mut dyn Layer, Below<'_>, &mut Noting),
    ) -> Vec<&'static str> {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock)
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::new(b"", false));
        let socket = crate::conn::io::dial(&mut net, at);
        let reached = std::sync::Arc::new(curl_alloc::Lock::new(Vec::new()));
        let session = Answering {
            recv,
            send,
            held: 0,
            farewell,
            reached: std::sync::Arc::clone(&reached),
        };
        let mut layers: Vec<Box<dyn Layer>> = under.into_iter().collect();
        layers.push(
            TlsLayer::boxed(
                try_box(session).unwrap(),
                Vec::new(),
                SessionPeer::testing(),
                OwnSessions::default(),
                Component::Ssl,
            )
            .unwrap(),
        );
        let (top, rest) = layers.split_last_mut().unwrap();
        let mut cx = Noting(None);
        let shaken = top.connect(&mut cx, Below::new(rest, &*socket));
        assert_eq!(shaken, Ok(Handshake::Done));
        f(&mut **top, Below::new(rest, &*socket), &mut cx);
        std::mem::take(&mut *reached.lock().unwrap())
    }

    /// A send that starts with other bytes than the library holds of the
    /// last is refused before the session is asked, whatever its library:
    /// it would say these went, and send the ones it holds, as C's do. The
    /// refusal leaves the connection to be sent on with the right ones.
    #[test]
    fn a_send_of_other_bytes_than_the_library_holds_is_refused() {
        // Blocked with four held; then with one counted and three held.
        for (takes, first, rest) in [
            (Ends::Takes(0, 4), Sent::WouldBlock, &b"abcd"[..]),
            (
                Ends::Takes(1, 3),
                Sent::Bytes(NonZeroUsize::MIN),
                &b"bcd"[..],
            ),
        ] {
            let calls = answering(Ends::Fine, takes, |layer, mut below, cx| {
                let sent = layer.send(cx, below.reborrow(), b"abcdef").unwrap();
                assert_eq!(sent, first);
                let mut other = rest.to_vec();
                *other.last_mut().unwrap() = b'x';
                for _ in 0..2 {
                    let refused = layer.send(cx, below.reborrow(), &other).unwrap_err();
                    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
                }
                // Those, and more after them, go; then any.
                let more = [rest, b"yz"].concat();
                let sent = layer.send(cx, below.reborrow(), &more).unwrap();
                assert!(matches!(sent, Sent::Bytes(n) if n.get() == more.len()));
                assert!(layer.send(cx, below, b"other").is_ok());
            });
            assert_eq!(calls, ["send", "send", "send"]);
        }
    }

    /// A send its session refuses, for fewer bytes than its library
    /// holds, leaves the layer to refuse other bytes still.
    #[test]
    fn a_send_refused_leaves_what_is_held() {
        answering(Ends::Fine, Ends::Takes(0, 4), |layer, mut below, cx| {
            assert_eq!(
                layer.send(cx, below.reborrow(), b"abcd").unwrap(),
                Sent::WouldBlock
            );
            assert!(layer.send(cx, below.reborrow(), b"ab").is_err());
            assert!(layer.send(cx, below, b"abcx").is_err());
        });
    }

    /// Read, write, ask what is pending, say goodbye and clear the TLS of
    /// the layer once each: none of it may reach a broken session.
    fn use_after(layer: &mut dyn Layer, mut below: Below<'_>, cx: &mut Noting) {
        let mut out = [0u8; 4];
        assert!(layer.recv(cx, below.reborrow(), &mut out).is_err());
        assert!(layer.send(cx, below.reborrow(), b"ab").is_err());
        assert!(!layer.data_pending(below.reborrow()));
        assert_eq!(layer.shutdown(cx, below.reborrow()), Ok(Parting::Done));
        let cleared = layer.clear_tls(cx, below, crate::tls::Goodbye::Mutual);
        assert_eq!(cleared, Some(Ok(Parting::Done)));
        // Its connection serves no request again, and the failure was
        // the transfer's as it came: none is kept to name.
        assert_eq!(layer.reuse(), Reuse::Spent);
        assert_eq!(layer.query(LayerQuery::Failure), None);
    }

    /// TLS taken off in place before its handshake was done goes without a
    /// goodbye (`ssl_cf_shutdown`, which asks only a connected filter).
    #[test]
    fn a_session_not_open_is_cleared_unasked() {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock)
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::new(b"", false));
        let socket = crate::conn::io::dial(&mut net, at);
        let reached = std::sync::Arc::new(curl_alloc::Lock::new(Vec::new()));
        let session = Answering {
            recv: Ends::Fine,
            send: Ends::Fine,
            held: 0,
            farewell: Farewell::Done,
            reached: std::sync::Arc::clone(&reached),
        };
        let mut layer = TlsLayer::boxed(
            try_box(session).unwrap(),
            Vec::new(),
            SessionPeer::testing(),
            OwnSessions::default(),
            Component::Ssl,
        )
        .unwrap();
        let below = Below::new(&mut [], &*socket);
        let cleared = layer.clear_tls(&mut Noting(None), below, crate::tls::Goodbye::Mutual);
        assert_eq!(cleared, Some(Ok(Parting::Done)));
        assert!(!reached.lock().unwrap().contains(&"shutdown"));
    }

    /// An open session whose read or write failed fatally is asked
    /// nothing more: no read, write or question of what it holds, and no
    /// goodbye, which mbedTLS, OpenSSL and wolfSSL forbid after a fatal
    /// error and C's `ssl_cf_shutdown` still says (curl/curl#24307).
    #[test]
    fn a_session_whose_read_or_write_failed_is_asked_nothing_more() {
        let reached = answering(Ends::Fails, Ends::Fine, |layer, mut below, cx| {
            let mut out = [0u8; 4];
            assert!(layer.recv(cx, below.reborrow(), &mut out).is_err());
            use_after(layer, below, cx);
        });
        assert_eq!(reached, ["recv"]);
        let reached = answering(Ends::Fine, Ends::Fails, |layer, mut below, cx| {
            assert!(layer.send(cx, below.reborrow(), b"ab").is_err());
            use_after(layer, below, cx);
        });
        assert_eq!(reached, ["send"]);
    }

    /// A broken session's layer still says what the layers below it hold,
    /// as C's `ssl_cf_data_pending` asks the next filter whatever its own
    /// library says: only the library is not asked.
    #[test]
    fn a_broken_session_says_what_is_pending_below_it() {
        let held = crate::conn::layer::testing::holding(b"held");
        let reached = answering_over(
            Some(held),
            Ends::Fails,
            Ends::Fine,
            |layer, mut below, cx| {
                let mut out = [0u8; 4];
                assert!(layer.recv(cx, below.reborrow(), &mut out).is_err());
                assert!(layer.data_pending(below));
            },
        );
        assert_eq!(reached, ["recv"]);
    }

    /// An open session's connection is as alive as what is below it, and
    /// its session is asked what it holds unread only of one with nothing
    /// to read: a dead one stays dead.
    #[test]
    fn an_open_session_is_as_alive_as_what_is_below_it() {
        use crate::conn::layer::testing::dying;
        let idle = Alive::Alive {
            input_pending: false,
        };
        for (under, expected, asked) in [
            (Some(dying()), Alive::Dead, vec![]),
            (None, idle, vec!["pending"]),
        ] {
            let reached = answering_over(under, Ends::Fine, Ends::Fine, |layer, below, cx| {
                assert_eq!(layer.is_alive(cx, below), expected);
            });
            assert_eq!(reached, asked, "{expected:?}");
        }
    }

    /// A read or write that fails with an error the library documents as
    /// leaving the session usable leaves it open: the next read or write
    /// reaches it, as C's next call reaches its library, and it is said
    /// goodbye to.
    #[test]
    fn a_session_whose_read_or_write_failed_but_usable_stays_open() {
        let reached = answering(Ends::FailsOnce, Ends::Fine, |layer, mut below, cx| {
            let mut out = [0u8; 4];
            assert!(layer.recv(cx, below.reborrow(), &mut out).is_err());
            let got = layer.recv(cx, below.reborrow(), &mut out).unwrap();
            assert_eq!(got, Recv::Data(NonZeroUsize::MIN));
            assert_eq!(layer.reuse(), Reuse::Fit);
            assert_eq!(layer.shutdown(cx, below), Ok(Parting::Done));
        });
        assert_eq!(reached, ["recv", "recv", "shutdown"]);
        let reached = answering(Ends::Fine, Ends::FailsOnce, |layer, mut below, cx| {
            assert!(layer.send(cx, below.reborrow(), b"ab").is_err());
            let sent = layer.send(cx, below.reborrow(), b"ab").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(2).unwrap()));
            assert_eq!(layer.reuse(), Reuse::Fit);
            assert_eq!(layer.shutdown(cx, below), Ok(Parting::Done));
        });
        assert_eq!(reached, ["send", "send", "shutdown"]);
    }

    /// A send the session refuses as the caller's error leaves it open:
    /// the caller may send again, and it is said goodbye to.
    #[test]
    fn a_send_refused_as_the_caller_s_error_leaves_the_session_open() {
        let reached = answering(Ends::Fine, Ends::Refused, |layer, mut below, cx| {
            assert!(layer.send(cx, below.reborrow(), b"a").is_err());
            let sent = layer.send(cx, below.reborrow(), b"ab").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(2).unwrap()));
            assert_eq!(layer.reuse(), Reuse::Fit);
            assert_eq!(layer.shutdown(cx, below), Ok(Parting::Done));
        });
        assert_eq!(reached, ["send", "send", "shutdown"]);
    }

    /// A goodbye not over waits for what it says itself, not for what the
    /// session's last read or write did, and one that read on is to run
    /// again at once.
    #[test]
    fn a_goodbye_not_over_says_what_it_goes_on_with() {
        use crate::tls::On;
        for (farewell, parting, events) in [
            (Farewell::Waits(On::Send), Parting::Waiting, Events::OUT),
            (Farewell::Waits(On::Recv), Parting::Waiting, Events::IN),
            (Farewell::Reading, Parting::Again, Events::IN),
        ] {
            let reached = saying(farewell, |layer, below, cx| {
                assert_eq!(layer.adjust_pollset(Events::NONE), Events::NONE);
                assert_eq!(layer.shutdown(cx, below), Ok(parting));
                assert_eq!(layer.adjust_pollset(Events::NONE), events);
                assert_eq!(layer.pollset_said(), Some(events));
            });
            assert_eq!(reached, ["shutdown"]);
        }
    }

    /// A session put off is said no goodbye, nor is one whose handshake
    /// failed; once open, it is (`ssl_cf_shutdown`).
    #[test]
    fn only_a_session_whose_handshake_is_done_is_said_goodbye() {
        let unsaid = Deferring {
            most: 4,
            unsaid: true,
            ..Deferring::default()
        };
        deferring(unsaid, |layer, below, cx| {
            assert_eq!(layer.shutdown(cx, below), Ok(Parting::Done));
        });
        let failed = Deferring {
            most: 4,
            fails: true,
            unsaid: true,
            ..Deferring::default()
        };
        deferring(failed, |layer, mut below, cx| {
            assert!(layer.send(cx, below.reborrow(), b"ab").is_err());
            assert_eq!(layer.shutdown(cx, below), Ok(Parting::Done));
        });
        let open = Deferring {
            most: 4,
            ..Deferring::default()
        };
        deferring(open, |layer, mut below, cx| {
            layer.send(cx, below.reborrow(), b"ab").unwrap();
            assert_eq!(layer.shutdown(cx, below), Ok(Parting::Done));
        });
    }

    /// Early data a handshake that waited took is skipped across the
    /// sends after it, each given part of it again: none of it goes
    /// twice.
    #[test]
    fn early_data_given_again_in_parts_is_not_sent_again() {
        let session = Deferring {
            most: 4,
            takes: true,
            waits: Some(On::Recv.into()),
            quiet: true,
            ..Deferring::default()
        };
        deferring(session, |layer, mut below, cx| {
            let sent = layer.send(cx, below.reborrow(), b"abcd").unwrap();
            assert_eq!(sent, Sent::WouldBlock, "the handshake waits");
            let sent = layer.send(cx, below.reborrow(), b"ab").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(2).unwrap()));
            assert_eq!(cx.0, Some(4));
            let sent = layer.send(cx, below.reborrow(), b"c").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(1).unwrap()));
            let sent = layer.send(cx, below, b"d").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(1).unwrap()));
        });
    }

    /// A send after the handshake took early data that gives other bytes
    /// than went early fails, and the session is not asked to send them:
    /// counting them as sent would report bytes that never went.
    #[test]
    fn other_bytes_than_went_early_are_refused() {
        let session = Deferring {
            most: 4,
            takes: true,
            waits: Some(On::Recv.into()),
            quiet: true,
            ..Deferring::default()
        };
        deferring(session, |layer, mut below, cx| {
            let sent = layer.send(cx, below.reborrow(), b"abcd").unwrap();
            assert_eq!(sent, Sent::WouldBlock, "the handshake waits");
            let refused = layer.send(cx, below.reborrow(), b"abXY");
            assert!(refused.is_err(), "{refused:?}");
            let sent = layer.send(cx, below, b"abcd").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(4).unwrap()));
        });
    }

    /// The first send gives the handshake its early data, as much as the
    /// session allows; taken, the sends after skip what went early, even
    /// a send of less than that; refused, it is all sent.
    #[test]
    fn a_handshake_put_off_takes_the_first_bytes_sent_early() {
        let taken = Deferring {
            most: 4,
            takes: true,
            ..Deferring::default()
        };
        deferring(taken, |layer, mut below, cx| {
            let sent = layer.send(cx, below.reborrow(), b"ab").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(2).unwrap()));
            assert_eq!(cx.0, Some(2));
            assert_eq!(layer.query(LayerQuery::TlsDeferred), None, "over");
            let sent = layer.send(cx, below.reborrow(), b"abcd").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(4).unwrap()));
            let sent = layer.send(cx, below.reborrow(), b"cd").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(2).unwrap()));
            let mut out = [0u8; 4];
            assert!(matches!(
                layer.recv(cx, below, &mut out),
                Ok(Recv::WouldBlock)
            ));
        });
        let clipped = Deferring {
            most: 4,
            takes: true,
            ..Deferring::default()
        };
        deferring(clipped, |layer, below, cx| {
            let sent = layer.send(cx, below, b"abcdef").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(6).unwrap()));
            assert_eq!(cx.0, Some(4));
        });
        let refused = Deferring {
            most: 4,
            ..Deferring::default()
        };
        deferring(refused, |layer, below, cx| {
            let sent = layer.send(cx, below, b"abcdef").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(6).unwrap()));
            assert_eq!(cx.0, Some(-4));
        });
    }

    /// A receive before any send lets the handshake go on with no early
    /// data (`ssl_cf_recv`).
    #[test]
    fn a_receive_first_lets_a_handshake_put_off_go_on_without_early_data() {
        let session = Deferring {
            most: 4,
            takes: true,
            ..Deferring::default()
        };
        deferring(session, |layer, mut below, cx| {
            let mut out = [0u8; 4];
            assert!(matches!(
                layer.recv(cx, below.reborrow(), &mut out),
                Ok(Recv::WouldBlock)
            ));
            assert_eq!(cx.0, Some(0));
            let sent = layer.send(cx, below, b"ab").unwrap();
            assert_eq!(sent, Sent::Bytes(NonZeroUsize::new(2).unwrap()));
        });
    }

    /// A handshake put off that fails fails the send that let it go on,
    /// and each use after, naming the handshake's error; and its
    /// connection is spent.
    #[test]
    fn a_handshake_put_off_that_fails_names_its_error() {
        let session = Deferring {
            most: 4,
            fails: true,
            ..Deferring::default()
        };
        deferring(session, |layer, mut below, cx| {
            assert!(layer.send(cx, below.reborrow(), b"ab").is_err());
            let failure = Some(LayerAnswer::Failure(ErrorKind::SslConnectError));
            assert_eq!(layer.query(LayerQuery::Failure), failure);
            // Its connection serves no request again.
            assert_eq!(layer.reuse(), Reuse::Spent);
            let mut out = [0u8; 4];
            assert!(layer.recv(cx, below, &mut out).is_err());
            assert_eq!(cx.0, None, "nothing told of a handshake that failed");
        });
    }

    /// A session whose handshake is done with a check made for another
    /// session than the layer's, or not done, and which reads and writes
    /// as if open: neither may be read from or written to.
    /// A session whose handshake ends checked for `.0`, or goes on if
    /// none, or fails with `.1`; `.2` counts the handshake's steps.
    struct Unopened(
        Option<SessionPeer>,
        Option<ErrorKind>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    );

    impl TlsSession for Unopened {
        fn handshake(&mut self, _: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
            self.2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(kind) = self.1 {
                return Err(kind);
            }
            Ok(match &self.0 {
                Some(other) => Shaken::Done(Checked::testing_for(other)),
                None => Shaken::Waiting(On::Recv.into()),
            })
        }
        fn recv(&mut self, _: &mut TlsIo<'_>, buf: &mut [u8]) -> Result<Recv, RecvFailed> {
            buf[0] = b'x';
            Ok(Recv::Data(NonZeroUsize::MIN))
        }
        fn send<'b>(
            &mut self,
            _: &mut TlsIo<'_>,
            bytes: &'b [u8],
        ) -> Result<TlsSent<'b>, SendFailed> {
            TlsSent::of(bytes, 1)
        }
        fn shutdown(
            &mut self,
            _: &mut TlsIo<'_>,
            _: crate::tls::Goodbye,
        ) -> Result<Farewell, ErrorKind> {
            Ok(Farewell::Done)
        }
        fn holds(&self) -> usize {
            0
        }
        fn waits(&self) -> TlsWait {
            TlsWait::Nothing
        }
        fn pending(&self) -> bool {
            false
        }
        fn channel_binding(
            &self,
            _: &mut dyn crate::tls::BindingNotes,
        ) -> Result<Option<Vec<u8>>, ErrorKind> {
            Ok(None)
        }
    }

    /// Connect the layer over `session` once, then read and write
    /// through it: what the connect gave, and whether the read or the
    /// write reached the session.
    fn used(session: Unopened) -> (Result<Handshake, ErrorKind>, bool, bool) {
        let (shaken, _, read, written) = used_twice(session);
        (shaken, read, written)
    }

    /// As `used`, the connect made a second time after the first: what
    /// each gave.
    fn used_twice(
        session: Unopened,
    ) -> (
        Result<Handshake, ErrorKind>,
        Result<Handshake, ErrorKind>,
        bool,
        bool,
    ) {
        let clock = ManualClock::new().unwrap();
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let mut net = FakeNet::new(clock)
            .with_peer(at, Peer::Accepts)
            .with_conversation(at, Conversation::new(b"", false));
        let socket = crate::conn::io::dial(&mut net, at);
        let mut layers = [TlsLayer::boxed(
            try_box(session).unwrap(),
            Vec::new(),
            SessionPeer::testing(),
            OwnSessions::default(),
            Component::Ssl,
        )
        .unwrap()];
        let (top, rest) = layers.split_last_mut().unwrap();
        let mut cx = Noting(None);
        let shaken = top.connect(&mut cx, Below::new(rest, &*socket));
        let again = top.connect(&mut cx, Below::new(rest, &*socket));
        let mut out = [0u8; 4];
        let read = top.recv(&mut cx, Below::new(rest, &*socket), &mut out);
        let written = top.send(&mut cx, Below::new(rest, &*socket), b"ab");
        (
            shaken,
            again,
            matches!(read, Ok(Recv::Data(_))),
            matches!(written, Ok(Sent::Bytes(_))),
        )
    }

    /// A check made for another session's identity fails the handshake
    /// it ends, and the session is neither read from nor written to; nor
    /// is one whose handshake is not done.
    #[test]
    fn only_a_session_checked_for_its_own_peer_is_read_or_written() {
        let other = SessionPeer::testing();
        let (shaken, read, written) = used(Unopened(Some(other), None, Default::default()));
        assert_eq!(shaken, Err(ErrorKind::PeerFailedVerification));
        assert!(
            !read && !written,
            "a session checked for another is not used"
        );
        let (shaken, read, written) = used(Unopened(None, None, Default::default()));
        assert_eq!(shaken, Ok(Handshake::Waiting));
        assert!(
            !read && !written,
            "a session still shaking hands is not used"
        );
    }

    /// A handshake that fails leaves the layer failed: connected again,
    /// it gives the same failure without starting the handshake over, and
    /// the session is neither read from nor written to.
    #[test]
    fn a_failed_handshake_is_not_started_again() {
        let steps = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refused = Some(ErrorKind::SslConnectError);
        let (shaken, again, read, written) = used_twice(Unopened(None, refused, steps.clone()));
        assert_eq!(shaken, Err(ErrorKind::SslConnectError));
        assert_eq!(again, Err(ErrorKind::SslConnectError));
        assert_eq!(steps.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(!read && !written, "a failed session is not used");
    }
}
