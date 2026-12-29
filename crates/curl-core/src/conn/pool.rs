//! The connection pool: the connections kept idle for the transfers after
//! the one that used them, and the only issuer and consumer of leases
//! (`lib/conncache.c`). A leased connection is its lease's, so the
//! transfer holding it uses it without the pool; the pool keeps its place
//! and number, and counts it against its limits.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use curl_alloc::{OutOfMemory, TryVec as _, try_box};

use super::connect::{
    ConnCx, ConnectError, ConnectMachine, DriveOptions, Drove, Progress, SetupNames,
};
use super::io::{Closer, Events, Socket, SocketKey};
use super::layer::{Alive, LayerAnswer, LayerQuery, Reuse, Silent};
use super::mux::Mux as _;
use super::shutdown::{ConnSettings, Exits, discard, terminate_unmade};
use super::{
    Conn, ConnId, ConnNumber, ConnSlot, Dial, Peer, Route, TlsWants, TransferNumber, Transport, Use,
};
use crate::id::{Arena, ArenaPolicy};
use crate::proto::http::StreamSending;
use crate::proto::http::negotiate::Wants;
use crate::share::Share;
use crate::time::Instant;

/// A transfer's hold on a connection, and the connection, being set up or
/// up. Only the pool makes one, and only `Pool::release` takes one back,
/// that pool being the one `home` names; dropping one is a bug, and aborts.
///
/// A lease on a connection that multiplexes is a key: the connection
/// lives in its pool place, shared by the transfers attached to it, and
/// is out with a lease only for the step of the transfer holding it
/// (`Pool::check_out`, `Pool::check_in`).
#[must_use]
#[derive(Debug)]
pub(crate) struct ConnLease {
    id: ConnId,
    /// None only as the pool takes it back, and, for a key, while the
    /// connection is in its place: whether the lease is a key, its pool's
    /// place says.
    conn: Option<Box<ConnSlot>>,
    /// The pool it is from, and goes back to.
    home: Home,
}

/// The pool a lease is from: the multi's own, or a share's. Ids alone
/// cannot tell, as a share's table and a multi's hand out equal ones. A
/// multi's pool is not told from another multi's: a lease never leaves
/// the multi that holds it, but a share's lease is run by any multi.
#[derive(Clone, Debug)]
pub(crate) enum Home {
    Multi,
    Share(Share),
}

impl Home {
    /// Whether the two name the same pool: a share by its identity.
    fn is(&self, other: &Home) -> bool {
        match (self, other) {
            (Home::Multi, Home::Multi) => true,
            (Home::Share(a), Home::Share(b)) => a.is(b),
            (Home::Multi | Home::Share(_), Home::Multi | Home::Share(_)) => false,
        }
    }
}

impl ConnLease {
    /// Its place in its pool: what a transfer keeps of the connection it
    /// had last, and what the tests tell leases apart by.
    pub(crate) fn id(&self) -> ConnId {
        self.id
    }

    /// The connection, if the lease has it: a key has it only while its
    /// transfer's step has it out.
    pub(crate) fn holding(&self) -> Option<&ConnSlot> {
        self.conn.as_deref()
    }

    /// Move the connection's setup on by one event with `step`,
    /// `ConnectMachine::drive` or one of its kind, beside `names`, the
    /// resolves of its DNS filters above its attempts. A connection already up says so.
    pub(crate) fn connect(
        &mut self,
        cx: &mut dyn ConnCx,
        setup: DriveOptions,
        names: &mut SetupNames,
        step: impl FnOnce(
            ConnectMachine,
            &mut dyn ConnCx,
            DriveOptions,
            &mut SetupNames,
        ) -> Result<Drove, ConnectError>,
    ) -> Result<Connected, ConnectError> {
        let number = self.number();
        let (slot, connected) = match std::mem::replace(self.slot_mut(), ConnSlot::Failed(number)) {
            ConnSlot::Connecting(machine) => match step(machine, cx, setup, names) {
                Ok(Drove::Connecting(m, progress)) => {
                    (ConnSlot::Connecting(m), Ok(Connected::Connecting(progress)))
                }
                Ok(Drove::Established(conn)) => {
                    let up = Connected::Established {
                        remote: conn.remote.clone().expect("set up over the network"),
                        local: conn.local(),
                        at: conn.connected_at,
                    };
                    (ConnSlot::Open(conn), Ok(up))
                }
                Err(e) => (ConnSlot::Failed(number), Err(e)),
            },
            ConnSlot::Open(conn) => {
                let up = Connected::AlreadyUp {
                    remote: conn.remote.clone(),
                    local: conn.local(),
                };
                (ConnSlot::Open(conn), Ok(up))
            }
            ConnSlot::Failed(_) => unreachable!("a failed setup is not driven again"),
        };
        *self.slot_mut() = slot;
        connected
    }

    /// The connection's setup, while it is set up: none once it is up or
    /// its setup failed.
    pub(crate) fn setup(&self) -> Option<&ConnectMachine> {
        match self.slot() {
            ConnSlot::Connecting(machine) => Some(machine),
            ConnSlot::Open(_) | ConnSlot::Failed(_) => None,
        }
    }

    /// The connection's setup, which is under way.
    pub(crate) fn setting_up(&mut self) -> &mut ConnectMachine {
        let id = self.id;
        match self.slot_mut() {
            ConnSlot::Connecting(machine) => machine,
            _ => panic!("{id:?} is not setting up"),
        }
    }

    /// The setup failed, or was given up: the lease holds it failed, and
    /// its machine is given back, to be discarded or closed. None if it
    /// had failed already.
    pub(crate) fn fail_setup(&mut self) -> Option<ConnectMachine> {
        let number = self.number();
        match std::mem::replace(self.slot_mut(), ConnSlot::Failed(number)) {
            ConnSlot::Connecting(machine) => Some(machine),
            ConnSlot::Failed(_) => None,
            ConnSlot::Open(_) => panic!("{:?} is up", self.id),
        }
    }

    /// A race's other attempt made the connection, `conn`, in place of
    /// the setup the lease held, which is given back to go with the race,
    /// if it had not failed.
    pub(crate) fn adopt(&mut self, conn: Conn) -> (Connected, Option<ConnectMachine>) {
        let up = Connected::Established {
            remote: conn.remote.clone().expect("set up over the network"),
            local: conn.local(),
            at: conn.connected_at,
        };
        let lost = match std::mem::replace(self.slot_mut(), ConnSlot::Open(conn)) {
            ConnSlot::Connecting(other) => Some(other),
            ConnSlot::Failed(_) => None,
            ConnSlot::Open(_) => panic!("{:?} was up", self.id),
        };
        (up, lost)
    }

    /// Whether its setup failed, which a race of two outlives.
    pub(crate) fn setup_failed(&self) -> bool {
        matches!(self.slot(), ConnSlot::Failed(_))
    }

    /// The setup's handshakes are made: the connection is up.
    pub(crate) fn handshaken(&mut self) -> Connected {
        let number = self.number();
        let ConnSlot::Connecting(machine) =
            std::mem::replace(self.slot_mut(), ConnSlot::Failed(number))
        else {
            panic!("{:?} is not setting up", self.id);
        };
        let conn = machine.handshaken();
        let up = Connected::Established {
            remote: conn.remote.clone().expect("set up over the network"),
            local: conn.local(),
            at: conn.connected_at,
        };
        *self.slot_mut() = ConnSlot::Open(conn);
        up
    }

    /// The connection, once up.
    pub(crate) fn conn(&self) -> &Conn {
        match self.slot() {
            ConnSlot::Open(conn) => conn,
            _ => panic!("{:?} is not up", self.id),
        }
    }

    /// The connection is up: set up already, as one reused is.
    pub(crate) fn is_up(&self) -> bool {
        matches!(self.slot(), ConnSlot::Open(_))
    }

    /// The connection is up and to close after its request
    /// (`bits.close`).
    pub(crate) fn closes(&self) -> bool {
        matches!(self.slot(), ConnSlot::Open(conn) if conn.closes())
    }

    /// The connection is up and marked to close, or spent, whatever its
    /// protocol's exchange: what a request leaves it that no protocol's
    /// DONE judged, as its setup failed.
    pub(crate) fn marked_to_close(&self) -> bool {
        matches!(self.slot(), ConnSlot::Open(conn) if conn.marked_to_close())
    }

    /// Whether the connection is up and multiplexes.
    pub(crate) fn multiplexes(&self) -> bool {
        matches!(self.slot(), ConnSlot::Open(conn) if conn.multiplexes())
    }

    /// The connection, once up, to use.
    pub(crate) fn get(&mut self) -> &mut Conn {
        let id = self.id;
        match self.slot_mut() {
            ConnSlot::Open(conn) => conn,
            _ => panic!("{id:?} is not up"),
        }
    }

    /// What the connection's layers answer `q` (`ConnSlot::query`).
    pub(crate) fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>> {
        self.slot().query(q)
    }

    pub(crate) fn number(&self) -> ConnNumber {
        match self.slot() {
            ConnSlot::Connecting(m) => m.number(),
            ConnSlot::Open(conn) => conn.number,
            ConnSlot::Failed(number) => *number,
        }
    }
}

impl Conn {
    /// What its layers answer `q`, the topmost that does: its session is
    /// on top, an HTTP/3 one the filter that answers for QUIC.
    fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>> {
        let session = self
            .session()
            .and_then(|s| crate::conn::part::Part::query(s, q));
        match &self.transport {
            Transport::Stream(stream) => session.or_else(|| stream.query(q)),
            Transport::Datagram(_) => session,
            Transport::Local => None,
        }
    }

    /// It is to serve no other request: marked so (`connclose`), a layer
    /// of it says it is spent, as a handshake put off for early data that
    /// failed does (`ssl_cf_connect_deferred`), or its protocol is
    /// mid-exchange ([`LineConn::rest`](super::line::LineConn::rest)).
    fn closes(&self) -> bool {
        self.marked_to_close()
            || self
                .line()
                .is_some_and(|l| l.rest() != super::line::Rest::AtRest)
    }

    /// The same, but for its protocol's exchange: marked so, or spent.
    fn marked_to_close(&self) -> bool {
        self.close
            || match &self.transport {
                Transport::Stream(stream) => stream.reuse() == Reuse::Spent,
                Transport::Datagram(_) | Transport::Local => false,
            }
    }

    /// It is to be kept up while its transfer moves nothing: its session
    /// or a layer says so (`Curl_conn_wants_maintenance`).
    fn wants_maintenance(&self) -> bool {
        matches!(
            self.query(LayerQuery::Maintained),
            Some(LayerAnswer::Maintained)
        )
    }
}

/// What can be read of a connection wherever it is, with its lease or in
/// its place: what a transfer waits on it for, outside its step.
impl ConnSlot {
    /// The connection's sockets: its attempts' while it is set up, none
    /// without a network.
    pub(crate) fn sockets(&self) -> impl Iterator<Item = &dyn Socket> {
        let (setup, open) = match self {
            ConnSlot::Connecting(m) => (Some(m), None),
            ConnSlot::Open(Conn {
                transport: Transport::Stream(stream),
                ..
            }) => (None, Some(stream.socket())),
            ConnSlot::Open(Conn {
                transport: Transport::Datagram(datagrams),
                ..
            }) => (None, Some(datagrams.socket())),
            ConnSlot::Open(_) | ConnSlot::Failed(_) => (None, None),
        };
        setup
            .into_iter()
            .flat_map(ConnectMachine::sockets)
            .chain(open)
    }

    /// The state its protocol keeps on the connection, if it is up and one
    /// does.
    pub(crate) fn line(&self) -> Option<&super::line::LineConn> {
        match self {
            ConnSlot::Open(conn) => conn.line(),
            ConnSlot::Connecting(_) | ConnSlot::Failed(_) => None,
        }
    }

    /// What a transfer is to wait for on the connection, given what it
    /// wants: its layers' say, once it is up. A transfer wanting nothing
    /// is not asked about, as its layers' sockets would then be ready
    /// forever (`Curl_conn_adjust_pollset`).
    /// A multiplexed connection weighs `sending`, the transfer's stream.
    pub(crate) fn adjust_pollset(&self, wanted: Events, sending: Option<StreamSending>) -> Events {
        let h2 = sending.and_then(|s| match s {
            StreamSending::H2(id) => Some(id),
            StreamSending::H3(_) => None,
        });
        let h3 = sending.and_then(|s| match s {
            StreamSending::H3(s) => Some(s),
            StreamSending::H2(_) => None,
        });
        match self {
            ConnSlot::Open(Conn {
                transport: Transport::Stream(stream),
                session,
                ..
            }) if !wanted.is_empty() => {
                let wanted = match session.session() {
                    Some(super::mux::Session::H2(h2conn)) => h2conn.adjust_pollset(wanted, h2),
                    Some(super::mux::Session::H3(h3conn)) => h3conn.adjust_pollset(wanted, h3),
                    None => wanted,
                };
                stream.adjust_pollset(wanted)
            }
            // Nothing lies between the socket and its QUIC connection.
            ConnSlot::Open(Conn {
                transport: Transport::Datagram(_),
                session,
                ..
            }) if !wanted.is_empty() => match session.session() {
                Some(super::mux::Session::H3(h3conn)) => h3conn.adjust_pollset(wanted, h3),
                _ => wanted,
            },
            ConnSlot::Open(_) | ConnSlot::Connecting(_) | ConnSlot::Failed(_) => wanted,
        }
    }

    /// Whether the connection, once up, is to be kept up while its
    /// transfer moves nothing (`Curl_conn_wants_maintenance`).
    pub(crate) fn wants_maintenance(&self) -> bool {
        matches!(self, ConnSlot::Open(conn) if conn.wants_maintenance())
    }

    /// What the connection's layers answer `q`, the topmost that does,
    /// while it is set up and once it is up.
    pub(crate) fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>> {
        match self {
            ConnSlot::Connecting(m) => m.query(q),
            ConnSlot::Open(conn) => conn.query(q),
            ConnSlot::Failed(_) => None,
        }
    }

    /// The connection, once up.
    pub(crate) fn open(&self) -> Option<&Conn> {
        match self {
            ConnSlot::Open(conn) => Some(conn),
            ConnSlot::Connecting(_) | ConnSlot::Failed(_) => None,
        }
    }
}

impl ConnLease {
    /// The lease taken apart, as only the pool does.
    fn into_parts(mut self) -> (ConnId, Option<Box<ConnSlot>>, Home) {
        let conn = self.conn.take();
        let home = std::mem::replace(&mut self.home, Home::Multi);
        let id = self.id;
        // Taken apart, not dropped: it held nothing more.
        #[expect(
            clippy::mem_forget,
            reason = "taken apart, it holds nothing more to drop"
        )]
        std::mem::forget(self);
        (id, conn, home)
    }

    /// The pool the lease is from, and is given back to.
    pub(crate) fn home(&self) -> &Home {
        &self.home
    }

    fn slot(&self) -> &ConnSlot {
        self.conn
            .as_ref()
            .expect("held until given back, and out of its place")
    }

    fn slot_mut(&mut self) -> &mut ConnSlot {
        self.conn
            .as_mut()
            .expect("held until given back, and out of its place")
    }
}

impl Drop for Pool {
    /// A share's connection lent to a multi goes back with the last of
    /// its keys, which the multi gives back before its pool goes.
    fn drop(&mut self) {
        assert!(
            std::thread::panicking() || self.lent.is_empty(),
            "a pool dropped with a share's connection lent to it"
        );
    }
}

impl Drop for ConnLease {
    fn drop(&mut self) {
        assert!(
            std::thread::panicking(),
            "the lease on {:?} was dropped, not released",
            self.id
        );
    }
}

/// What a transfer looking for a connection wants of one: the route it
/// serves, and how it authenticated, as far as that binds it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Wanted<'w> {
    pub(crate) route: &'w Route,
    pub(crate) auth: Wants<'w>,
    /// The connection the transfer used last, tried first, so that a
    /// transfer sticks to its connection (`state.last_conn_id`). An id
    /// of a connection gone, or of another pool, finds nothing or an
    /// unrelated connection judged as any other, so it needs no clearing.
    pub(crate) last: Option<ConnId>,
    /// The HTTP versions the transfer may speak: a connection that speaks
    /// another is passed over (`url_match_http_version`).
    pub(crate) versions: crate::proto::http::Versions,
    /// The transfer may share a connection that multiplexes, with at most
    /// this many transfers on it (`xfer_may_multiplex`,
    /// `Curl_multi_max_concurrent_streams`).
    pub(crate) multiplex: Option<NonZeroU32>,
    /// The transfer would rather wait for a connection being set up to
    /// say it multiplexes than make its own (`CURLOPT_PIPEWAIT`).
    pub(crate) pipewait: bool,
    /// For a share's pool: what the searching multi has of the share's
    /// connections lent to it.
    pub(crate) lending: Lending<'w>,
}

/// How long the transfer looking for a connection lets one be idle, and
/// live (`CURLOPT_MAXAGE_CONN`, `CURLOPT_MAXLIFETIME_CONN`); none for no
/// limit, as 0 is for either in C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReuseRules {
    pub(crate) max_idle: Option<Duration>,
    pub(crate) max_age: Option<Duration>,
    /// No idle connection is to be reused (`reuse_fresh`).
    pub(crate) fresh: bool,
}

/// How the transfer holding a lease finished with the connection
/// (`multi_done`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Finish {
    /// The transfer stopped before its request was complete, so the
    /// connection's state is unknown.
    pub(crate) premature: bool,
    /// The application forbade the connection's reuse
    /// (`CURLOPT_FORBID_REUSE`).
    pub(crate) forbid_reuse: bool,
    /// The transfer only connected (`CURLOPT_CONNECT_ONLY`): the
    /// connection is kept for its handle to send and receive on.
    pub(crate) reserve: bool,
    /// Its session takes no more transfers: its server shut it down
    /// (`Curl_conn_get_max_concurrent` is 0).
    pub(crate) shut_down: bool,
}

/// What the pool did with a connection given back (`multi_done_locked`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Released {
    /// Kept for another transfer; the pool was `full`, if it was, and
    /// closed another.
    Idle {
        number: ConnNumber,
        full: Option<Full>,
    },
    /// Kept, then closed at once: the pool was full, and it was the
    /// oldest idle connection.
    Evicted(Full),
    /// Closed, gracefully where the connection has a way to.
    Closed(ConnNumber),
    /// Closed at once: the transfer ended prematurely.
    Terminated(ConnNumber),
    /// Closed, as `Closed` or `Terminated` by `premature`, though nothing
    /// else would have: its server shut it down.
    ShutDown { number: ConnNumber, premature: bool },
    /// Kept for the transfers still attached to it, this many.
    InUse(NonZeroU32),
}

/// The pool had more connections than it keeps when one went idle, and
/// closed the idle one longest unused, if any was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Full {
    /// Connections in the pool, busy or idle, before the close.
    pub(crate) conns: u32,
    /// How many it keeps.
    pub(crate) max: u32,
}

/// What a pool given a connection back still has to close, once the
/// transfer said why.
#[must_use = "its connection is not closed until `Pool::close` or `Left::close` does it"]
pub(crate) enum Owed {
    /// The idle connection longest unused of a pool holding too many,
    /// still there.
    Oldest(ConnId),
    /// The connection given back, which left the pool.
    Left(Left),
}

/// A connection that left the pool it was given back to, not closed yet.
pub(crate) struct Left {
    slot: Box<ConnSlot>,
    /// Its transfer ended prematurely: it is not shut down
    /// (`cpool_discard_conn`).
    premature: bool,
    /// The connections its pool holds without it.
    pool: u32,
}

impl Left {
    /// Close it, which takes nothing of the pool.
    pub(crate) fn close(self, exits: &mut dyn Exits, now: Instant) {
        match *self.slot {
            ConnSlot::Connecting(m) => terminate_unmade(m.number(), exits, |net| m.close(net)),
            ConnSlot::Open(conn) => discard(conn, self.premature, true, self.pool, exits, now),
            ConnSlot::Failed(number) => terminate_unmade(number, exits, |_| {}),
        }
    }
}

/// The limits a new connection is added under
/// (`CURLMOPT_MAX_HOST_CONNECTIONS`, `CURLMOPT_MAX_TOTAL_CONNECTIONS`);
/// none for no limit.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AddLimits {
    pub(crate) max_host: Option<NonZeroU32>,
    pub(crate) max_total: Option<NonZeroU32>,
}

/// Why a transfer waits for a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitReason {
    /// As many to its destination as allowed.
    HostLimit,
    /// As many in all as allowed: this many.
    TotalLimit(NonZeroU32),
    /// A connection being set up may take it (`CURLOPT_PIPEWAIT`).
    Multiplex,
}

/// A connection for a transfer.
#[derive(Debug)]
pub(crate) enum Acquired {
    /// A new one, to set up.
    New(ConnLease),
    /// An idle one, up already.
    Reused(ConnLease),
    /// None: a new one would pass a limit.
    Wait(WaitReason),
}

/// Something the search for a connection did, for the transfer to trace,
/// and the connection that closes once it is said, as C says why it closes
/// one before it does (`url_match_conn`).
pub(crate) struct Note {
    pub(crate) said: PoolNote,
    pub(crate) closes: Option<Left>,
}

impl From<PoolNote> for Note {
    fn from(said: PoolNote) -> Note {
        Note { said, closes: None }
    }
}

/// What a [`Note`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PoolNote {
    /// A match idle for too long (`cpool_conn_too_old`). One alive too
    /// long is passed over before its health is checked, so says nothing.
    IdleTooLong { idle_ms: u64, max_ms: u64 },
    /// A match not healthy (`url_match_conn`).
    Dead(ConnNumber),
    /// A match not multiplexed, alive but with input waiting, which it
    /// should not have with no transfer on it: said as C's debug build
    /// says it, before it is found dead (`Curl_cpool_conn_seems_healthy`).
    InputPending,
    /// A connection that multiplexes, and serves the transfer, has as many
    /// on it as the multi lets it, or as its server takes if `peer`
    /// (`url_match_multiplex_limits`).
    Full {
        number: ConnNumber,
        users: u32,
        peer: bool,
    },
    /// A connection that multiplexes was joined.
    Multiplexed,
    /// HTTP/3's session said how many transfers its connection takes,
    /// with `in_use` on it (`cf_ngtcp2_query`'s `CF_QUERY_MAX_CONCURRENT`).
    MaxConcurrent {
        number: ConnNumber,
        max: u32,
        in_use: u32,
    },
    /// A connection that serves the transfer, which may multiplex, is
    /// not up, or not known to multiplex (`url_match_fully_connected`).
    NotOpenEnough(ConnNumber),
    /// The transfer waits for such a one (`url_match_result`).
    PendingCandidate,
    /// A connection that serves the transfer speaks a version it does not
    /// allow (`url_match_http_version`).
    Unwanted {
        number: ConnNumber,
        version: crate::report::ResponseVersion,
    },
    /// A connection closed, gracefully.
    Closed(ConnNumber),
    /// The transfer's last connection is in the pool no longer: the
    /// transfer forgets it, its id traced as none (`Curl_cpool_find`'s
    /// `last_conn_id = -1`).
    LastGone,
}

/// What a step of a connection's setup came to.
#[derive(Debug)]
pub(crate) enum Connected {
    /// Still setting up.
    Connecting(Progress),
    /// Up, from `local` to `remote`, found so at `at`: as the race is
    /// won, or at the end of a proxy's handshake.
    Established {
        remote: super::io::Remote,
        local: Option<SocketAddr>,
        at: Instant,
    },
    /// Up before this step: a reused connection, from `local` to
    /// `remote`.
    AlreadyUp {
        remote: Option<super::io::Remote>,
        local: Option<SocketAddr>,
    },
}

/// A connection's slot that holds it open: the one allocation the slot
/// has, whichever place it is in.
#[derive(Debug)]
struct OpenSlot(Box<ConnSlot>);

impl OpenSlot {
    /// `slot`, which must hold its connection open.
    fn of(slot: Box<ConnSlot>) -> OpenSlot {
        assert!(matches!(*slot, ConnSlot::Open(_)), "a connection is open");
        OpenSlot(slot)
    }

    fn as_slot(&self) -> &ConnSlot {
        &self.0
    }

    /// The slot again, to lease.
    fn into_slot(self) -> Box<ConnSlot> {
        self.0
    }

    fn into_conn(self) -> Conn {
        match *self.0 {
            ConnSlot::Open(conn) => conn,
            _ => unreachable!("made open"),
        }
    }
}

impl std::ops::Deref for OpenSlot {
    type Target = Conn;

    fn deref(&self) -> &Conn {
        match &*self.0 {
            ConnSlot::Open(conn) => conn,
            _ => unreachable!("made open"),
        }
    }
}

impl std::ops::DerefMut for OpenSlot {
    fn deref_mut(&mut self) -> &mut Conn {
        match &mut *self.0 {
            ConnSlot::Open(conn) => conn,
            _ => unreachable!("made open"),
        }
    }
}

/// A connection reserved for its handle, with that handle for one send or
/// receive; `Pool::return_reserved` puts it back.
pub(crate) struct LentReserved {
    id: ConnId,
    slot: OpenSlot,
}

impl LentReserved {
    pub(crate) fn conn_mut(&mut self) -> &mut Conn {
        &mut self.slot
    }
}

/// Where a connection of the pool is.
enum Place {
    /// Kept for another transfer.
    Idle(OpenSlot),
    /// Leased: its lease has it.
    Leased(Leased),
    /// Kept for the handle whose transfer only connected
    /// (`CURLOPT_CONNECT_ONLY`), which sends and receives on it: never
    /// reused, pruned or closed to make room, but counted toward the
    /// limits (`bits.connect_only`).
    Reserved(OpenSlot),
    /// Reserved, and with its handle for a send or a receive, out of the
    /// pool's lock: counted as it was, and reached by nothing else.
    WithHandle(Route),
    /// Multiplexing, leased by the transfers attached to it, whose leases
    /// are keys. Its count of them is the connection's
    /// `Use::Leased`.
    Attached(Shared),
}

/// What the pool knows of a connection leased: enough to count it, and
/// to tell a transfer that may multiplex whether to wait for it.
struct Leased {
    route: Route,
    number: ConnNumber,
    verdict: Verdict,
    /// A share's connection found to multiplex is lent to a multi while
    /// it does: the multi it is lent to has it among those lent to it.
    loan: Loan,
}

/// Whether a share's connection leased is lent to a multi, and what the
/// share's upkeep asked of the multi that has it (`Pool::upkeep`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loan {
    Kept,
    Lent { asked: Option<UpkeepAsk> },
}

/// An upkeep asked at `at`, with the calling handle's `interval`: the
/// connection is kept alive if it was due then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UpkeepAsk {
    at: Instant,
    interval: Duration,
}

impl UpkeepAsk {
    /// Keep `conn`, in use, alive as asked, at `now`: none is closed
    /// whatever its keep-alive does, and the caller hears nothing of it.
    pub(crate) fn keep_alive(self, conn: &mut Conn, now: Instant) {
        let _in_use = conn.upkeep_at(&mut Silent(now), self.interval, self.at);
    }

    /// Of two asks, the one by which the connection is due sooner, or at
    /// all: the later `at` less its interval.
    fn most_overdue(self, other: UpkeepAsk) -> UpkeepAsk {
        if self.at.after(other.interval) >= other.at.after(self.interval) {
            self
        } else {
            other
        }
    }
}

/// Whether a leased connection may yet take more transfers, as its
/// lease's step last left it (`url_match_fully_connected`,
/// `url_match_multiplex_needs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Being set up, or not yet known to speak HTTP/2 or not.
    Pending,
    /// Up, and takes one request at a time.
    Single,
}

impl Verdict {
    /// A connection's, `settled` if its transfer found what it speaks.
    fn of(conn: Option<&Conn>, settled: bool) -> Verdict {
        match conn {
            Some(conn) if settled && !conn.multiplexes() => Verdict::Single,
            _ => Verdict::Pending,
        }
    }
}

/// What the search saw of the connections to the transfer's route that
/// it could not use (`url_conn_match`'s `seen_*`).
#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    pending: bool,
    single: bool,
    multiplex: bool,
}

/// What the search found.
#[derive(Debug)]
pub(crate) enum Found {
    Lease(ConnLease),
    /// The share's connection `id`, lent to the searching multi, which
    /// takes the transfer: the multi's pool has it.
    Lent(ConnId),
    /// Nothing to use, nor to wait for.
    Nothing,
    /// Nothing to use yet, but a connection being set up may take the
    /// transfer once it is known to multiplex (`wait_pipe`).
    Wait,
}

#[cfg(test)]
impl Found {
    /// The lease found, if one was.
    pub(crate) fn lease(self) -> Option<ConnLease> {
        match self {
            Found::Lease(lease) => Some(lease),
            Found::Lent(_) | Found::Nothing | Found::Wait => None,
        }
    }
}

/// A connection that multiplexes, in its place.
struct Shared {
    /// None while the step of one of its transfers has it out.
    slot: Option<OpenSlot>,
    route: Route,
}

impl Shared {
    fn conn(&self) -> &Conn {
        self.slot
            .as_deref()
            .expect("an attached connection is out with a step")
    }

    fn conn_mut(&mut self) -> &mut Conn {
        self.slot
            .as_deref_mut()
            .expect("an attached connection is out with a step")
    }
}

/// A share's connection that multiplexes for the multi, kept by the
/// multi's pool while it does; its keys are the share's leases, naming
/// it by its place there, which says it is lent.
struct Lent {
    shared: Shared,
    share: Share,
    id: ConnId,
}

/// What a connection that multiplexes would make of a transfer looking
/// for one (`url_match_multiplex_needs`, `url_match_multiplex_limits`).
#[derive(Clone, Copy, Debug)]
enum JoinVerdict {
    /// Closing, or to another route: not seen.
    Passed,
    /// Seen, but it cannot take the transfer.
    Seen,
    /// Seen, but speaking a version the transfer does not allow.
    Unwanted(PoolNote),
    /// Seen, with as many transfers on it as it takes; its session was
    /// asked how many, saying so if `asked`.
    Full {
        number: ConnNumber,
        users: u32,
        peer: bool,
        asked: Option<PoolNote>,
    },
    Join {
        asked: Option<PoolNote>,
    },
}

/// What the multi searching a share's pool has of the share's
/// connections lent to it: what each would make of the transfer, by its
/// place in the share's pool.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Lending<'w> {
    lent: &'w [(ConnId, JoinVerdict)],
}

impl Lending<'_> {
    pub(crate) const NONE: Lending<'static> = Lending { lent: &[] };
}

/// The multi's side of a search of a share's pool, `Pool::lending`.
pub(crate) struct LentCandidates {
    lent: Vec<(ConnId, JoinVerdict)>,
}

impl LentCandidates {
    pub(crate) fn lending(&self) -> Lending<'_> {
        Lending { lent: &self.lent }
    }
}

/// What a connection the search tried came to.
enum Took {
    Lease(ConnLease),
    Lent(ConnId),
}

/// What `release_lent` gave back.
pub(crate) enum LentBack {
    /// Others are still on it, this many.
    InUse(NonZeroU32),
    /// The last is done: the share's lease, for the share's pool to take
    /// back.
    Last(ConnLease),
}

impl Place {
    /// The idle connection, if this is one.
    fn idle(&self) -> Option<&Conn> {
        match self {
            Place::Idle(slot) => Some(slot),
            Place::Leased(_) | Place::Reserved(_) | Place::WithHandle(_) | Place::Attached(_) => {
                None
            }
        }
    }

    fn idle_mut(&mut self) -> Option<&mut Conn> {
        match self {
            Place::Idle(slot) => Some(slot),
            Place::Leased(_) | Place::Reserved(_) | Place::WithHandle(_) | Place::Attached(_) => {
                None
            }
        }
    }

    /// The connection, if the pool holds it: idle or reserved.
    fn held(&self) -> Option<&Conn> {
        match self {
            Place::Idle(slot) | Place::Reserved(slot) => Some(slot),
            Place::Leased(_) | Place::WithHandle(_) | Place::Attached(_) => None,
        }
    }

    /// The peer the connection goes to, if over a network.
    fn destination(&self) -> Option<&Peer> {
        match self {
            Place::Idle(slot) | Place::Reserved(slot) => slot.as_slot().destination(),
            Place::Leased(Leased {
                route: Route::Net(tcp),
                ..
            })
            | Place::WithHandle(Route::Net(tcp))
            | Place::Attached(Shared {
                route: Route::Net(tcp),
                ..
            }) => Some(tcp.destination()),
            Place::Leased(_) | Place::WithHandle(_) | Place::Attached(_) => None,
        }
    }
}

/// Every connection of a multi (or of a share): those idle here, and
/// where those leased were.
pub(crate) struct Pool {
    conns: Arena<Place, ConnSlot>,
    /// A multi's: the share's connections lent to it.
    lent: Vec<Lent>,
    next_number: u64,
    /// Connections numbered below this were made before the network last
    /// changed (`CURLMNWC_CLEAR_CONNS`): none is reused, and the prune
    /// closes each once it is idle, as C marks every one `no_reuse`.
    stale_below: u64,
    /// When the search last pruned dead connections (`last_cleanup`).
    last_prune: Option<Instant>,
    /// The number the next transfer to join the pool is given
    /// (`next_easy_id`).
    next_transfer: u64,
}

impl Pool {
    pub(crate) fn new() -> Result<Pool, OutOfMemory> {
        Ok(Pool {
            conns: Arena::new(ArenaPolicy::DOUBLING)?,
            lent: Vec::new(),
            next_number: 0,
            stale_below: 0,
            last_prune: None,
            next_transfer: 0,
        })
    }

    /// A number for a transfer joining the pool: one more than the last
    /// one's, from 0, back to 0 short of the largest `curl_off_t`
    /// (`Curl_cpool_xfer_init`).
    pub(crate) fn join(&mut self) -> TransferNumber {
        let number = TransferNumber(self.next_transfer);
        self.next_transfer += 1;
        if self.next_transfer == i64::MAX as u64 {
            self.next_transfer = 0;
        }
        number
    }

    /// A connection for `route`, leased to the caller: an idle one whose
    /// route is equal, healthy and young enough, or a new one within
    /// `limits`, open at once without a network and set up by
    /// `ConnLease::connect` over one; or none, for want of room. What the
    /// search did is added to `notes`. A pool others share is searched,
    /// and added to, one under its lock at a time, as C does.
    #[cfg(test)]
    #[expect(clippy::too_many_arguments, reason = "what `find` and `add` take")]
    pub(crate) fn acquire(
        &mut self,
        here: &Home,
        route: Route,
        rules: ReuseRules,
        limits: AddLimits,
        exits: &mut dyn Exits,
        now: Instant,
        notes: &mut Vec<PoolNote>,
    ) -> Result<Acquired, OutOfMemory> {
        let mut found = Vec::new();
        let lease = if searches(&route, rules) {
            let wanted = Wanted {
                route: &route,
                auth: Wants::NONE,
                last: None,
                versions: crate::proto::http::Versions::ALL,
                multiplex: None,
                pipewait: false,
                lending: Lending::NONE,
            };
            self.find(here, wanted, rules, exits, now, &mut found)?
                .lease()
        } else {
            None
        };
        for note in found {
            notes.try_push(note.said)?;
            if let Some(left) = note.closes {
                left.close(exits, now);
            }
        }
        if let Some(lease) = lease {
            return Ok(Acquired::Reused(lease));
        }
        let settings = ConnSettings::DEFAULT;
        self.add(
            here,
            route,
            Dial::Stream,
            Closer::System,
            settings,
            limits,
            exits,
            now,
        )
    }

    /// A new connection for `route`, within `limits`, or none, for want
    /// of room (`Curl_cpool_add`); its lease is from `here`, the pool this
    /// is. It closes its sockets with `closer` and keeps `settings`, its
    /// creating transfer's, whoever closes it. The TLS the route wants is
    /// made here, of the transfer's settings, which `exits` lends.
    #[expect(
        clippy::too_many_arguments,
        reason = "C's `Curl_cpool_add` and what it captures"
    )]
    pub(crate) fn add(
        &mut self,
        here: &Home,
        route: Route,
        dial: Dial,
        closer: Closer,
        settings: ConnSettings,
        limits: AddLimits,
        exits: &mut dyn Exits,
        now: Instant,
    ) -> Result<Acquired, OutOfMemory> {
        // A connection without a network is added with no limits
        // (`Curl_cpool_add(data, needle, 0, 0)`).
        if let Route::Net(tcp) = &route {
            let evicted = Evicted::of(here);
            let to = tcp.destination();
            if let Some(reason) = make_room(&mut self.conns, to, limits, evicted, exits, now) {
                return Ok(Acquired::Wait(reason));
            }
        }
        // Its TLS made of the transfer's settings, as its handle has them
        // now, only once there is room for it.
        let route = route.made(exits.tls_wants())?;
        let number = ConnNumber(self.next_number);
        let leased = Leased {
            route: route.clone(),
            number,
            verdict: Verdict::of(None, false),
            loan: Loan::Kept,
        };
        let slot = match route {
            Route::Local => ConnSlot::Open(Conn {
                number,
                route,
                dial: Dial::Stream,
                transport: Transport::Local,
                remote: None,
                created: now,
                connected_at: now,
                use_: Use::Leased(NonZeroU32::MIN),
                upkept_ms: 0,
                served: false,
                socks5_authenticated: false,
                multiplex_told: false,
                seen_version: None,
                local: std::sync::OnceLock::new(),
                close: false,
                settings,
                negotiate: None,
                session: super::mux::Speaks::Http1,
            }),
            Route::Net(tcp) => ConnSlot::Connecting(ConnectMachine::new(
                number, tcp, dial, now, closer, settings,
            )),
        };
        // Its own allocation, as C's `connectdata`: a transfer holds a
        // pointer to it, so a handle pays for no connection it has not.
        let slot = try_box(slot)?;
        let id = self.conns.reserve()?.fill(Place::Leased(leased));
        self.next_number += 1;
        Ok(Acquired::New(ConnLease {
            id,
            conn: Some(slot),
            home: here.clone(),
        }))
    }

    /// The search for an idle connection to reuse (`Curl_cpool_find`,
    /// `url_match_conn`): a prune of the dead ones at most once a second,
    /// then the first match in the table's order. A match too old or not
    /// healthy leaves the pool, its note to close it, and the search goes on. The lease is from
    /// `here`, the pool this is. A match serves the route `wanted`
    /// names, and what authenticated over it suits what the transfer
    /// wants.
    pub(crate) fn find(
        &mut self,
        here: &Home,
        wanted: Wanted<'_>,
        rules: ReuseRules,
        exits: &mut dyn Exits,
        now: Instant,
        notes: &mut Vec<Note>,
    ) -> Result<Found, OutOfMemory> {
        if self.last_prune.is_none_or(|at| now.ms_since(at) >= 1000) {
            self.last_prune = Some(now);
            prune(&mut self.conns, self.stale_below, rules, exits, now);
        }
        // The transfer's last connection first, then the others in the
        // table's order (`Curl_cpool_find`).
        if let Some(last) = wanted.last
            && self.conns.get(last).is_none()
        {
            notes.try_push(PoolNote::LastGone.into())?;
        }
        let mut seen = Seen::default();
        let found = |took| match took {
            Took::Lease(lease) => Found::Lease(lease),
            Took::Lent(id) => Found::Lent(id),
        };
        if let Some(last) = wanted.last
            && let Some(took) =
                self.take(last, here, &wanted, rules, exits, now, notes, &mut seen)?
        {
            return Ok(found(took));
        }
        let mut cursor = None;
        while let Some(id) = self.conns.next_after(cursor) {
            cursor = Some(id);
            if Some(id) == wanted.last {
                continue;
            }
            if let Some(took) = self.take(id, here, &wanted, rules, exits, now, notes, &mut seen)? {
                return Ok(found(took));
            }
        }
        // A connection that takes one request at a time, with none seen
        // that takes more, says the server does not multiplex: none is
        // waited for (`url_match_result`).
        if seen.single && !seen.multiplex {
            return Ok(Found::Nothing);
        }
        if seen.pending && wanted.pipewait {
            notes.try_push(PoolNote::PendingCandidate.into())?;
            return Ok(Found::Wait);
        }
        Ok(Found::Nothing)
    }

    /// The connection `id`, leased from `here` if it is idle, matches
    /// `wanted` and is young and healthy enough; one too old or not
    /// healthy is closed, and its notes said.
    /// A leased one that serves the transfer is told in `seen`.
    #[expect(
        clippy::too_many_arguments,
        reason = "what `find` takes, the id, and what it saw"
    )]
    fn take(
        &mut self,
        id: ConnId,
        here: &Home,
        wanted: &Wanted<'_>,
        rules: ReuseRules,
        exits: &mut dyn Exits,
        now: Instant,
        notes: &mut Vec<Note>,
        seen: &mut Seen,
    ) -> Result<Option<Took>, OutOfMemory> {
        match self.conns.get(id) {
            Some(Place::Attached(_)) => {
                // The transfer's TLS settings as its handle has them now,
                // borrowed for this comparison alone: a socket's callback
                // that runs as a connection closes may change them.
                let tls = exits.tls_wants();
                return Ok(self
                    .join_if(id, here, wanted, tls, notes, seen)?
                    .map(Took::Lease));
            }
            // Lent to the searching multi, it takes the transfer as its
            // pool says; lent to another, it is seen and passed over
            // (`url_match_multi`).
            Some(Place::Leased(Leased {
                loan: Loan::Lent { .. },
                route,
                ..
            })) => {
                let verdict = wanted.lending.lent.iter().find(|(lent, _)| *lent == id);
                return match verdict {
                    Some(&(_, verdict)) => {
                        Ok(judged(verdict, notes, seen)?.then_some(Took::Lent(id)))
                    }
                    None => {
                        if !seen.multiplex && route.reaches(wanted.route) {
                            seen.multiplex = true;
                        }
                        Ok(None)
                    }
                };
            }
            // Noted as soon as it reaches the transfer's origin, before
            // anything else is compared (`url_match_fully_connected`,
            // `url_match_multiplex_needs`).
            Some(Place::Leased(leased)) => {
                // Compared only where the answer can tell: a pending one
                // is noted only for a transfer that multiplexes, and one
                // single-use connection seen says as much as many.
                let tells = match leased.verdict {
                    Verdict::Pending => wanted.multiplex.is_some(),
                    Verdict::Single => !seen.single,
                };
                if tells && leased.route.reaches(wanted.route) {
                    match leased.verdict {
                        Verdict::Pending if wanted.multiplex.is_some() => {
                            seen.pending = true;
                            notes.try_push(PoolNote::NotOpenEnough(leased.number).into())?;
                        }
                        Verdict::Pending => {}
                        Verdict::Single => seen.single = true,
                    }
                }
                return Ok(None);
            }
            _ => {}
        }
        let Some(conn) = self.conns.get_mut(id).and_then(Place::idle_mut) else {
            return Ok(None);
        };
        let Use::Idle { since, .. } = conn.use_ else {
            unreachable!("an idle connection is idle");
        };
        if conn.number.get() < self.stale_below
            || !conn.serves(wanted.route, exits.tls_wants())
            || !conn.serves_auth(&wanted.auth)
        {
            return Ok(None);
        }
        let version = match conn.session() {
            Some(session) => session.version(),
            None => crate::report::ResponseVersion::Http11,
        };
        if !wanted.versions.allows(version) {
            notes.try_push(
                PoolNote::Unwanted {
                    number: conn.number,
                    version,
                }
                .into(),
            )?;
            return Ok(None);
        }
        let number = conn.number;
        // One that lived too long is passed over for a younger one
        // (`CPOOL_MATCH_TOO_OLD`); one not healthy is reported.
        let verdict = if rules
            .max_age
            .is_some_and(|max| past(made_ms(conn, now), max))
        {
            Err(None)
        } else {
            health(conn, since, rules, now, exits).map_err(Some)
        };
        match verdict {
            Ok(()) => {
                let leased = Leased {
                    route: conn.route.clone(),
                    number: conn.number,
                    // An idle one carried a request, which found it.
                    verdict: Verdict::of(Some(conn), true),
                    loan: Loan::Kept,
                };
                let Some(Place::Idle(mut slot)) = self
                    .conns
                    .replace_with(id, |place| (Place::Leased(leased), place))
                else {
                    unreachable!("just found idle");
                };
                slot.use_ = Use::Leased(NonZeroU32::MIN);
                return Ok(Some(Took::Lease(ConnLease {
                    id,
                    conn: Some(slot.into_slot()),
                    home: here.clone(),
                })));
            }
            Err(sick) => {
                if let Some(why) = sick {
                    if let Some(old) = why {
                        notes.try_push(old.into())?;
                    }
                    notes.try_push(PoolNote::Dead(number).into())?;
                }
                // Out of the pool only once there is room to say so.
                notes.try_reserve(1).map_err(|_| OutOfMemory)?;
                let Some(Place::Idle(slot)) = self.conns.remove(id) else {
                    unreachable!("just found idle");
                };
                let closed = Note {
                    said: PoolNote::Closed(number),
                    closes: Some(Left {
                        slot: slot.into_slot(),
                        premature: false,
                        pool: self.conns.len(),
                    }),
                };
                notes.try_push(closed).expect("room was made");
            }
        }
        Ok(None)
    }

    /// A key to the attached connection `id`, from `here`, if the transfer
    /// may share it and it takes one more (`url_match_multiplex_needs`,
    /// `url_match_multiplex_limits`).
    fn join_if(
        &mut self,
        id: ConnId,
        here: &Home,
        wanted: &Wanted<'_>,
        tls: Option<TlsWants<'_>>,
        notes: &mut Vec<Note>,
        seen: &mut Seen,
    ) -> Result<Option<ConnLease>, OutOfMemory> {
        let Some(Place::Attached(shared)) = self.conns.get(id) else {
            unreachable!("just found attached");
        };
        // Not looked at, as C's `url_match_connect_config` comes first.
        if shared.conn().number.get() < self.stale_below {
            return Ok(None);
        }
        if !judged(join_verdict(shared.conn(), wanted, tls), notes, seen)? {
            return Ok(None);
        }
        Ok(Some(self.join_attached(id, here)))
    }

    /// What each of `share`'s connections lent to this multi would make
    /// of the transfer `wanted` describes, its TLS settings `tls`, for the
    /// search of the share's pool to judge them by in its order.
    pub(crate) fn lending(
        &self,
        share: &Share,
        wanted: &Wanted<'_>,
        tls: Option<TlsWants<'_>>,
    ) -> Result<LentCandidates, OutOfMemory> {
        let mut lent = Vec::new();
        for l in self.lent.iter().filter(|l| l.share.is(share)) {
            lent.try_push((l.id, join_verdict(l.shared.conn(), wanted, tls)))?;
        }
        Ok(LentCandidates { lent })
    }

    /// A key to `share`'s connection `id`, lent to this multi, for one
    /// more transfer, the search of the share's pool having found it takes
    /// the transfer.
    pub(crate) fn join_lent(&mut self, share: &Share, id: ConnId) -> ConnLease {
        let l = self.lent_mut(share, id).expect("found lent");
        let conn = l.shared.conn_mut();
        let Use::Leased(n) = conn.use_ else {
            unreachable!("a lent connection is leased");
        };
        conn.use_ = Use::Leased(n.checked_add(1).expect("a count of transfers fits"));
        conn.served = true;
        ConnLease {
            id,
            conn: l.shared.slot.take().map(OpenSlot::into_slot),
            home: Home::Share(share.clone()),
        }
    }

    /// The connection `share`'s `id` names, if it is lent here.
    fn lent_mut(&mut self, share: &Share, id: ConnId) -> Option<&mut Lent> {
        self.lent
            .iter_mut()
            .find(|l| l.id == id && l.share.is(share))
    }

    /// The lent connection `lease`, a share's, is a key to, if it is one.
    fn lent_of(&self, lease: &ConnLease) -> Option<&Lent> {
        self.lent_at(lease).map(|at| &self.lent[at])
    }

    /// Where among those lent here the connection `lease` is a key to is.
    fn lent_at(&self, lease: &ConnLease) -> Option<usize> {
        let Home::Share(share) = &lease.home else {
            return None;
        };
        self.lent
            .iter()
            .position(|l| l.id == lease.id && l.share.is(share))
    }

    /// The share's connection `lease` holds, up and leased by it alone,
    /// found to multiplex: kept here while it does, the lease a key to it
    /// from now on, naming it as before. Its place in the share's pool is
    /// to say it is lent (`Pool::lend`).
    pub(crate) fn borrow(&mut self, lease: &mut ConnLease) -> Result<(), OutOfMemory> {
        let Home::Share(share) = &lease.home else {
            panic!("{:?} is not a share's", lease.id);
        };
        let ConnSlot::Open(conn) = lease.slot() else {
            panic!("{:?} is not up", lease.id);
        };
        assert_eq!(conn.use_, Use::Leased(NonZeroU32::MIN), "one lease");
        let route = conn.route.clone();
        let share = share.clone();
        self.lent.try_reserve(1)?;
        let slot = lease.conn.take().expect("held until given back");
        // Room made first: the slot is not lost to a refusal.
        let pushed = self.lent.try_push(Lent {
            shared: Shared {
                slot: Some(OpenSlot::of(slot)),
                route,
            },
            share,
            id: lease.id,
        });
        pushed.expect("room was made");
        Ok(())
    }

    /// The connection `id`, leased from this share's pool, is lent to a
    /// multi: transfers of that multi alone join it.
    pub(crate) fn lend(&mut self, id: ConnId) {
        let Some(Place::Leased(leased)) = self.conns.get_mut(id) else {
            panic!("{id:?} is not leased");
        };
        assert_eq!(leased.loan, Loan::Kept, "{id:?} is lent already");
        leased.loan = Loan::Lent { asked: None };
    }

    /// A key to a share's connection lent here given back: one transfer
    /// less on it, and if it was the last, the connection leased as any
    /// by the lease the share's pool takes back, out of its place here.
    /// A lease not lent here is the share's to take back as it is.
    pub(crate) fn release_lent(&mut self, lease: ConnLease, now: Instant) -> LentBack {
        let Some(at) = self.lent_at(&lease) else {
            return LentBack::Last(lease);
        };
        let (id, slot, home) = lease.into_parts();
        assert!(slot.is_none(), "a key's connection is in its place");
        let conn = self.lent[at].shared.conn_mut();
        conn.returned(now);
        let Use::Leased(n) = conn.use_ else {
            unreachable!("a lent connection is leased");
        };
        if let Some(fewer) = NonZeroU32::new(n.get() - 1) {
            conn.use_ = Use::Leased(fewer);
            return LentBack::InUse(fewer);
        }
        let l = self.lent.swap_remove(at);
        LentBack::Last(ConnLease {
            id,
            conn: l.shared.slot.map(OpenSlot::into_slot),
            home,
        })
    }

    /// The network changed (`Curl_cpool_nw_changed`): no connection
    /// made before is reused, and each no transfer uses is closed now,
    /// as C closes those it can; one reserved for its handle stays.
    pub(crate) fn network_changed(&mut self, exits: &mut dyn Exits, now: Instant) {
        self.stale_below = self.next_number;
        let mut cursor = None;
        while let Some(id) = self.conns.next_after(cursor) {
            cursor = Some(id);
            if let Some(Place::Idle(_)) = self.conns.get(id) {
                close(&mut self.conns, id, Evicted::Linger, exits, now);
            }
        }
    }

    /// Discard every connection no one leases (`Curl_cpool_destroy`):
    /// each shut down once, and kept by the multi's set behind `exits`
    /// if that does not finish; one reserved for its handle is closed at
    /// once.
    pub(crate) fn close_idle(&mut self, exits: &mut dyn Exits, now: Instant) {
        let mut cursor = None;
        while let Some(id) = self.conns.next_after(cursor) {
            cursor = Some(id);
            match self.conns.get(id) {
                Some(Place::Idle(_)) => close(&mut self.conns, id, Evicted::Linger, exits, now),
                Some(Place::Reserved(_)) => {
                    self.close_reserved(id, exits, now);
                }
                Some(Place::Leased(_) | Place::WithHandle(_) | Place::Attached(_)) | None => {}
            }
        }
    }

    /// Keep each connection it holds alive that has gone `interval`
    /// without (`Curl_cpool_upkeep`, `conn_upkeep`): idle, reserved for
    /// its handle, or multiplexing transfers between their steps. An idle
    /// one whose keep-alive fails is closed; one in use stays, as C
    /// closes only what it can (`cpool_conn_can_be_closed`). A connection
    /// leased whole is its transfer's, out of the pool's reach.
    pub(crate) fn upkeep(&mut self, interval: Duration, exits: &mut dyn Exits, now: Instant) {
        let mut cursor = None;
        while let Some(id) = self.conns.next_after(cursor) {
            cursor = Some(id);
            let (conn, idle) = match self.conns.get_mut(id) {
                Some(Place::Idle(slot)) => (&mut **slot, true),
                Some(Place::Reserved(slot)) => (&mut **slot, false),
                Some(Place::Attached(shared)) => match shared.slot.as_deref_mut() {
                    Some(conn) => (conn, false),
                    // Out with a transfer's step, which keeps it.
                    None => continue,
                },
                // A share's lent to a multi is asked of the multi that has
                // it, which takes the ask as it can.
                Some(Place::Leased(Leased {
                    loan: Loan::Lent { asked },
                    ..
                })) => {
                    let ask = UpkeepAsk { at: now, interval };
                    *asked = Some(asked.map_or(ask, |a| a.most_overdue(ask)));
                    continue;
                }
                // With its handle, the handle's work is the next thing on it.
                Some(Place::Leased(_) | Place::WithHandle(_)) | None => continue,
            };
            // Traced, and failed, as the multi's own handle's: the
            // caller's hears of neither.
            if let Some(Err(_)) = conn.upkeep(&mut Silent(now), interval)
                && idle
            {
                close(&mut self.conns, id, Evicted::Linger, exits, now);
            }
        }
    }

    /// What the upkeep asked of the connection `id`, lent to a multi,
    /// taken by that multi.
    pub(crate) fn take_ask(&mut self, id: ConnId) -> Option<UpkeepAsk> {
        match self.conns.get_mut(id) {
            Some(Place::Leased(Leased {
                loan: Loan::Lent { asked },
                ..
            })) => asked.take(),
            _ => None,
        }
    }

    /// How many connections of shares are lent to this multi.
    #[cfg(test)]
    pub(crate) fn lent_here(&self) -> usize {
        self.lent.len()
    }

    /// The connection `id`, reserved for its handle, if the pool still
    /// has it there.
    pub(crate) fn reserved_mut(&mut self, id: ConnId) -> Option<&mut Conn> {
        match self.conns.get_mut(id)? {
            Place::Reserved(slot) => Some(slot),
            Place::Idle(_) | Place::Leased(_) | Place::WithHandle(_) | Place::Attached(_) => None,
        }
    }

    /// The watch of the TLS library's objects of the connection `id`,
    /// reserved for its handle, if the pool still has it there.
    pub(crate) fn reserved_natives(&self, id: ConnId) -> Option<&crate::tls::Watch> {
        match self.conns.get(id)? {
            Place::Reserved(slot) => crate::multi::state::native_of(
                slot.as_slot()
                    .query(crate::conn::layer::LayerQuery::TlsNative),
            ),
            _ => None,
        }
    }

    /// The connection `id`, reserved for its handle, out of the pool for
    /// a send or a receive by that handle, if the pool still has it there.
    /// The lock of a share's pool need not be held meanwhile: nothing else
    /// reaches a reserved connection, and its place stays counted.
    pub(crate) fn lend_reserved(&mut self, id: ConnId) -> Option<LentReserved> {
        let route = self.reserved_mut(id)?.route.clone();
        let Some(Place::Reserved(slot)) = self
            .conns
            .replace_with(id, |place| (Place::WithHandle(route), place))
        else {
            unreachable!("just found reserved");
        };
        Some(LentReserved { id, slot })
    }

    /// The connection `lent` back from its handle.
    pub(crate) fn return_reserved(&mut self, lent: LentReserved) {
        let LentReserved { id, slot } = lent;
        let was = self
            .conns
            .replace_with(id, |place| (Place::Reserved(slot), place));
        assert!(
            matches!(was, Some(Place::WithHandle(_))),
            "{id:?} is with its handle"
        );
    }

    /// Close the connection `id` reserved for its handle, at once, as C
    /// closes one whose use it cannot know (`Curl_conn_close`, aborted):
    /// its number, if the pool still had it there.
    pub(crate) fn close_reserved(
        &mut self,
        id: ConnId,
        exits: &mut dyn Exits,
        now: Instant,
    ) -> Option<ConnNumber> {
        if !matches!(self.conns.get(id), Some(Place::Reserved(_))) {
            return None;
        }
        let Some(Place::Reserved(slot)) = self.conns.remove(id) else {
            unreachable!("checked above");
        };
        let conn = slot.into_conn();
        let number = conn.number;
        let left = self.conns.len();
        discard(conn, true, false, left, exits, now);
        Some(number)
    }

    /// The socket of the connection `id`, if the pool holds it, idle or
    /// reserved (`Curl_getconnectinfo`).
    pub(crate) fn socket(&self, id: ConnId) -> Option<SocketKey> {
        match &self.conns.get(id)?.held()?.transport {
            Transport::Stream(stream) => Some(stream.socket().key()),
            Transport::Datagram(datagrams) => Some(datagrams.socket().key()),
            Transport::Local => None,
        }
    }

    /// Take a lease back and decide the connection's fate as
    /// `multi_done_locked` does: kept idle if its protocol allows reuse
    /// and the transfer finished with it, else closed. A connection kept
    /// may leave the pool over its limit (`cpool_conn_now_idle`). The
    /// lease must be from `here`, the pool this is.
    #[cfg(test)]
    pub(crate) fn release(
        &mut self,
        here: &Home,
        lease: ConnLease,
        finish: Finish,
        limit: Limit,
        exits: &mut dyn Exits,
        now: Instant,
    ) -> Released {
        let (released, owed) = self.give_back(here, lease, finish, limit, now);
        match owed {
            Some(Owed::Oldest(oldest)) => self.close_oldest(here, oldest, exits, now),
            Some(Owed::Left(left)) => left.close(exits, now),
            None => {}
        }
        released
    }

    /// Close `oldest`, which `give_back` found the pool to hold too many
    /// with.
    pub(crate) fn close_oldest(
        &mut self,
        here: &Home,
        oldest: ConnId,
        exits: &mut dyn Exits,
        now: Instant,
    ) {
        evict(&mut self.conns, oldest, Evicted::of(here), exits, now);
    }

    /// As `release`, nothing closed yet, for the transfer to say so first,
    /// as C does (`multi_done_locked`, `cpool_conn_now_idle`).
    pub(crate) fn give_back(
        &mut self,
        here: &Home,
        lease: ConnLease,
        finish: Finish,
        limit: Limit,
        now: Instant,
    ) -> (Released, Option<Owed>) {
        let (id, slot, home) = lease.into_parts();
        assert!(
            home.is(here),
            "a lease on {id:?} from {home:?} given back to {here:?}"
        );
        let mut slot = match slot {
            Some(slot) => {
                assert!(
                    matches!(self.conns.get(id), Some(Place::Leased(_))),
                    "a lease on {id:?}, which the pool no longer has"
                );
                slot
            }
            // A key: the connection is in its place. Another's still
            // there, it stays (`CONN_INUSE`); the last decides its fate.
            None => match self.detach(id) {
                Some(slot) => slot,
                None => {
                    let Some(Place::Attached(shared)) = self.conns.get_mut(id) else {
                        unreachable!("just detached from");
                    };
                    shared.conn_mut().returned(now);
                    let Use::Leased(in_use) = shared.conn().use_ else {
                        unreachable!("an attached connection is leased");
                    };
                    return (Released::InUse(in_use), None);
                }
            },
        };
        if let ConnSlot::Open(conn) = &mut *slot {
            conn.returned(now);
        }
        // Kept for another transfer, unless its server shut it down,
        // which C asks only of one it would keep (`multi_done_locked`).
        let keeps = |conn: &Conn| {
            matches!(&conn.route, Route::Net(tcp)
                // One only connected is the handle's, whatever its protocol.
                if tcp.origin.scheme().reuse() || finish.reserve)
                // An HTTP/2 connection outlives a stream cut short
                // (`Curl_conn_is_multiplex`).
                && (!finish.premature || conn.multiplexes())
                // Forbidden its reuse, it is kept all the same for the
                // request Negotiate's handshake makes again on it.
                && (!finish.forbid_reuse || conn.negotiating())
                && !conn.closes()
        };
        let kept = matches!(&*slot, ConnSlot::Open(conn) if keeps(conn));
        let shut_down = kept && finish.shut_down;
        if kept
            && !shut_down
            && let ConnSlot::Open(conn) = &mut *slot
        {
            assert_eq!(conn.use_, Use::Leased(NonZeroU32::MIN), "one lease");
            conn.use_ = Use::Idle { since: now };
            conn.served = true;
            let number = conn.number;
            *self.conns.get_mut(id).expect("checked above") = match finish.reserve {
                true => Place::Reserved(OpenSlot::of(slot)),
                false => Place::Idle(OpenSlot::of(slot)),
            };
            let (full, oldest) = over_limit(&self.conns, limit, now).unzip();
            let oldest = oldest.flatten();
            let released = match full {
                Some(full) if oldest == Some(id) => Released::Evicted(full),
                full => Released::Idle { number, full },
            };
            return (released, oldest.map(Owed::Oldest));
        }
        self.conns.remove(id);
        let number = match &*slot {
            ConnSlot::Connecting(m) => m.number(),
            ConnSlot::Open(conn) => conn.number,
            ConnSlot::Failed(number) => *number,
        };
        let left = Left {
            slot,
            premature: finish.premature,
            pool: self.conns.len(),
        };
        let released = if shut_down {
            Released::ShutDown {
                number,
                premature: finish.premature,
            }
        } else if finish.premature {
            Released::Terminated(number)
        } else {
            Released::Closed(number)
        };
        (released, Some(Owed::Left(left)))
    }

    /// Make the connection `lease` holds, up and leased by it alone, one
    /// that multiplexes: it goes to its place, and the lease becomes a
    /// key to it, as C attaches a transfer to a connection others may
    /// join.
    pub(crate) fn attach(&mut self, lease: &mut ConnLease) {
        let id = lease.id;
        assert!(!self.is_attached(lease), "{id:?} is attached already");
        let slot = lease.conn.take().expect("held until given back");
        let ConnSlot::Open(conn) = &*slot else {
            panic!("{id:?} is not up");
        };
        assert_eq!(conn.use_, Use::Leased(NonZeroU32::MIN), "one lease");
        let route = conn.route.clone();
        let place = self.conns.get_mut(id).expect("leased from this pool");
        assert!(matches!(place, Place::Leased(_)), "{id:?} is not leased");
        *place = Place::Attached(Shared {
            slot: Some(OpenSlot::of(slot)),
            route,
        });
    }

    /// Keep what a lease's step left its connection as, for others'
    /// searches: whether it is up and takes one request at a time, its
    /// transfer having found what it speaks if `settled`. The lease must
    /// be from `here`, the pool this is.
    pub(crate) fn settle(&mut self, here: &Home, lease: &ConnLease, settled: bool) {
        assert!(
            lease.home.is(here),
            "{:?} settled in another pool",
            lease.id
        );
        let Some(Place::Leased(leased)) = self.conns.get_mut(lease.id) else {
            return;
        };
        let conn = lease.conn.as_deref().and_then(ConnSlot::open);
        leased.verdict = Verdict::of(conn, settled);
    }

    /// Whether `lease` is a key to a connection in its place here, one
    /// that multiplexes: only the multi's own pool has them, its own and
    /// those lent to it.
    pub(crate) fn is_attached(&self, lease: &ConnLease) -> bool {
        match lease.home {
            Home::Multi => matches!(self.conns.get(lease.id), Some(Place::Attached(_))),
            Home::Share(_) => self.lent_of(lease).is_some(),
        }
    }

    /// The place a key's connection is in here, its own or a lent one.
    fn shared_mut(&mut self, lease: &ConnLease) -> &mut Shared {
        let id = lease.id;
        match &lease.home {
            Home::Share(share) => {
                &mut self
                    .lent_mut(share, id)
                    .expect("a key to a lent connection")
                    .shared
            }
            Home::Multi => match self.conns.get_mut(id) {
                Some(Place::Attached(shared)) => shared,
                _ => panic!("a key to {id:?}, which is not attached"),
            },
        }
    }

    /// A key to the connection `id`, attached, for one more transfer, from
    /// `here`, the pool this is: the connection out with the key, for the
    /// joining transfer's step.
    fn join_attached(&mut self, id: ConnId, here: &Home) -> ConnLease {
        let Some(Place::Attached(shared)) = self.conns.get_mut(id) else {
            panic!("{id:?} is not attached");
        };
        let conn = shared.conn_mut();
        let Use::Leased(n) = conn.use_ else {
            unreachable!("an attached connection is leased");
        };
        conn.use_ = Use::Leased(n.checked_add(1).expect("a count of transfers fits"));
        // Another's request is on it: the joining one reuses it.
        conn.served = true;
        // Out with the step that joined it.
        ConnLease {
            id,
            conn: shared.slot.take().map(OpenSlot::into_slot),
            home: here.clone(),
        }
    }

    /// One transfer less on the attached connection `id`: the connection,
    /// leased as any by the lease going back, if that was its last, out
    /// of its place.
    fn detach(&mut self, id: ConnId) -> Option<Box<ConnSlot>> {
        let Some(Place::Attached(shared)) = self.conns.get_mut(id) else {
            panic!("a key to {id:?}, which is not attached");
        };
        let conn = shared.conn_mut();
        let Use::Leased(n) = conn.use_ else {
            unreachable!("an attached connection is leased");
        };
        if let Some(fewer) = NonZeroU32::new(n.get() - 1) {
            conn.use_ = Use::Leased(fewer);
            return None;
        }
        let Some(Place::Attached(shared)) = self.conns.replace_with(id, |place| {
            let Place::Attached(shared) = &place else {
                unreachable!("just found attached");
            };
            let leased = Leased {
                route: shared.route.clone(),
                number: shared.conn().number,
                verdict: Verdict::Pending,
                loan: Loan::Kept,
            };
            (Place::Leased(leased), place)
        }) else {
            unreachable!("just found attached");
        };
        shared.slot.map(OpenSlot::into_slot)
    }

    /// Take the connection a key names out of its place, for its
    /// transfer's step or its release, unless it has it out already; a
    /// lease that holds its connection holds it already. Another step
    /// having it out is a bug.
    pub(crate) fn check_out(&mut self, lease: &mut ConnLease) {
        if lease.conn.is_some() || !self.is_attached(lease) {
            return;
        }
        let slot = self.shared_mut(lease).slot.take();
        lease.conn = Some(slot.expect("out with another step").into_slot());
    }

    /// A key to the connection `lease` has out in its step, for a
    /// transfer the server pushes on it: one more user, found by no search
    /// (`Curl_multi_add_perform`'s `Curl_attach_connection`). A connection
    /// of the multi's own not attached yet is from now, and stays out with
    /// the step; a share's is lent here first (`StepCx::pushed_lease`),
    /// and is out with the step from now as well.
    pub(crate) fn pushed(&mut self, lease: &mut ConnLease) -> ConnLease {
        if !self.is_attached(lease) {
            assert!(
                matches!(lease.home, Home::Multi),
                "a share's connection is lent here before it is pushed on"
            );
            self.attach(lease);
        }
        self.check_out(lease);
        let conn = lease.get();
        let Use::Leased(n) = conn.use_ else {
            unreachable!("an attached connection is leased");
        };
        conn.use_ = Use::Leased(n.checked_add(1).expect("a count of transfers fits"));
        ConnLease {
            id: lease.id,
            conn: None,
            home: lease.home.clone(),
        }
    }

    /// Put the connection a key's step had out back in its place, if it
    /// had it out.
    pub(crate) fn check_in(&mut self, lease: &mut ConnLease) {
        if !self.is_attached(lease) {
            return;
        }
        let id = lease.id;
        // Given back outside a step, as an abandoned transfer's is, a key
        // has nothing out.
        let Some(slot) = lease.conn.take() else {
            return;
        };
        let shared = self.shared_mut(lease);
        assert!(shared.slot.is_none(), "{id:?} is in its place already");
        shared.slot = Some(OpenSlot::of(slot));
    }

    /// The connection a lease names, wherever it is: with the lease, or,
    /// for a key, in its place; none while another transfer's step has it
    /// out, as a sibling the stepping transfer delivers to asks.
    pub(crate) fn slot_of<'a>(&'a self, lease: &'a ConnLease) -> Option<&'a ConnSlot> {
        if let Some(slot) = &lease.conn {
            return Some(slot);
        }
        if let Home::Share(_) = lease.home {
            let lent = self.lent_of(lease).expect("a key to a lent connection");
            return lent.shared.slot.as_ref().map(OpenSlot::as_slot);
        }
        let Some(Place::Attached(shared)) = self.conns.get(lease.id) else {
            panic!("a key to {:?}, which is not attached", lease.id);
        };
        shared.slot.as_ref().map(OpenSlot::as_slot)
    }

    /// The connection `lease` names, if another transfer is on it too:
    /// the transfer holding the lease joined it in use
    /// (`attached_xfers > 1`).
    pub(crate) fn joined<'a>(&'a self, lease: &'a ConnLease) -> Option<&'a Conn> {
        self.slot_of(lease)
            .and_then(ConnSlot::open)
            .filter(|conn| matches!(conn.use_, Use::Leased(n) if n.get() > 1))
    }

    /// Connections in the pool, busy or idle.
    pub(crate) fn len(&self) -> u32 {
        self.conns.len()
    }

    /// Leases out, between steps: one for each connection leased, and
    /// one for each transfer on a connection attached.
    #[cfg(debug_assertions)]
    pub(crate) fn leased(&self) -> usize {
        let mut leased = 0;
        let mut cursor = None;
        while let Some(id) = self.conns.next_after(cursor) {
            cursor = Some(id);
            leased += match self.conns.get(id) {
                Some(Place::Leased(_)) => 1,
                Some(Place::Attached(shared)) => match shared.conn().use_ {
                    Use::Leased(n) => n.get() as usize,
                    Use::Idle { .. } => unreachable!("an attached connection is leased"),
                },
                _ => 0,
            };
        }
        leased
    }
}

/// What the connection `conn`, which multiplexes, makes of the transfer
/// `wanted` describes, its TLS settings `tls` (`url_match_multiplex_needs`,
/// `url_match_multiplex_limits`).
fn join_verdict(conn: &Conn, wanted: &Wanted<'_>, tls: Option<TlsWants<'_>>) -> JoinVerdict {
    if conn.closes() || !conn.serves(wanted.route, tls) {
        return JoinVerdict::Passed;
    }
    let Some(max) = wanted.multiplex else {
        return JoinVerdict::Seen;
    };
    let Some(session) = conn.session() else {
        unreachable!("a connection that multiplexes has a session");
    };
    if !conn.serves_auth(&wanted.auth) {
        return JoinVerdict::Seen;
    }
    if !wanted.versions.allows(session.version()) {
        return JoinVerdict::Unwanted(PoolNote::Unwanted {
            number: conn.number,
            version: session.version(),
        });
    }
    let Use::Leased(users) = conn.use_ else {
        unreachable!("a connection that multiplexes is leased");
    };
    // The multi's limit first, then the session's, asked only then.
    if users >= max {
        return JoinVerdict::Full {
            number: conn.number,
            users: users.get(),
            peer: false,
            asked: None,
        };
    }
    let peer_max = session.max_concurrent(users.get(), max.get());
    let asked = session
        .says_max_concurrent()
        .then_some(PoolNote::MaxConcurrent {
            number: conn.number,
            max: peer_max,
            in_use: users.get(),
        });
    if users.get() >= peer_max {
        return JoinVerdict::Full {
            number: conn.number,
            users: users.get(),
            peer: true,
            asked,
        };
    }
    JoinVerdict::Join { asked }
}

/// Whether the transfer joins a connection that made `verdict` of it,
/// what the search saw of it in `seen` and its notes said.
fn judged(
    verdict: JoinVerdict,
    notes: &mut Vec<Note>,
    seen: &mut Seen,
) -> Result<bool, OutOfMemory> {
    match verdict {
        JoinVerdict::Passed => Ok(false),
        JoinVerdict::Seen => {
            seen.multiplex = true;
            Ok(false)
        }
        JoinVerdict::Unwanted(note) => {
            seen.multiplex = true;
            notes.try_push(note.into())?;
            Ok(false)
        }
        JoinVerdict::Full {
            number,
            users,
            peer,
            asked,
        } => {
            seen.multiplex = true;
            if let Some(asked) = asked {
                notes.try_push(asked.into())?;
            }
            notes.try_push(
                PoolNote::Full {
                    number,
                    users,
                    peer,
                }
                .into(),
            )?;
            Ok(false)
        }
        JoinVerdict::Join { asked } => {
            seen.multiplex = true;
            if let Some(asked) = asked {
                notes.try_push(asked.into())?;
            }
            notes.try_push(PoolNote::Multiplexed.into())?;
            Ok(true)
        }
    }
}

/// Whether a transfer on `route` looks for an idle connection to reuse:
/// only over a network, and only unless it must have a fresh one.
pub(crate) fn searches(route: &Route, rules: ReuseRules) -> bool {
    matches!(route, Route::Net(..)) && !rules.fresh
}

/// How many connections a pool keeps once one goes idle
/// (`CURLMOPT_MAXCONNECTS`); with none set, a guess from the transfers.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limit {
    pub(crate) max: Option<NonZeroU32>,
    /// The transfers in the multi (`Curl_multi_xfers_attached`).
    pub(crate) attached: u32,
}

/// With more connections than `limit` keeps, the idle one to close, the
/// longest unused (`cpool_conn_now_idle`, `cpool_get_oldest_idle`). Without a
/// limit set, the pool keeps twice the transfers, and closes only a
/// connection idle for a second.
fn over_limit(
    conns: &Arena<Place, ConnSlot>,
    limit: Limit,
    now: Instant,
) -> Option<(Full, Option<ConnId>)> {
    let (max, min_idle_ms) = match limit.max {
        Some(max) => (max.get(), 0),
        None => (limit.attached.saturating_mul(2), 1000),
    };
    // Every place counts, so the pool is within its limit without a
    // look at its connections, as C counts them (`cpool->num_conn`).
    if max == 0 || max == u32::MAX || conns.len() <= max {
        return None;
    }
    let mut count = 0;
    let mut oldest = None;
    let mut cursor = None;
    while let Some(id) = conns.next_after(cursor) {
        cursor = Some(id);
        let Some(place) = conns.get(id) else {
            continue;
        };
        if let Some(conn) = place.idle()
            && let Use::Idle { since, .. } = conn.use_
        {
            // In C's milliseconds: of two as old, the first.
            let idle_ms = idle_ms(conn, since, now);
            if idle_ms >= min_idle_ms && oldest.is_none_or(|(_, ms)| idle_ms > ms) {
                oldest = Some((id, idle_ms));
            }
        }
        count += 1;
    }
    if count <= max {
        return None;
    }
    Some((Full { conns: count, max }, oldest.map(|(id, _)| id)))
}

/// Make room for a connection to `to` within `limits`
/// (`cpool_check_limits`): past either limit, close the idle connections
/// longest unused, first among those to the same destination, then the
/// oldest shutting down in the multi's set, which count toward both; why
/// there is none, if there is not. Each idle one closed is said on the
/// multi's internal trace, as C's internal handle says it, and why.
fn make_room(
    conns: &mut Arena<Place, ConnSlot>,
    to: &Peer,
    limits: AddLimits,
    evicted: Evicted,
    exits: &mut dyn Exits,
    now: Instant,
) -> Option<WaitReason> {
    let to_host = |place: &Place| place.destination().is_some_and(|d| d.same_bundle(to));
    if let Some(max) = limits.max_host {
        let max = max.get();
        let mut live = count(conns, to_host);
        if live >= max {
            for _ in max..=live {
                let Some(id) = oldest_idle(conns, to_host, now) else {
                    break;
                };
                let why = format_args!("destination limit of {max}");
                say_evicted(conns, id, "connection", why, exits);
                evict(conns, id, evicted, exits, now);
            }
            live = count(conns, to_host);
        }
        let shutdowns = shutdowns_over(exits, Some(to), live, max);
        if live + shutdowns >= max {
            return Some(WaitReason::HostLimit);
        }
    }
    if let Some(max) = limits.max_total {
        let any = |_: &Place| true;
        let live = count(conns, any);
        for _ in max.get()..=live {
            let Some(id) = oldest_idle(conns, any, now) else {
                break;
            };
            let why = format_args!("total limit of {max}");
            say_evicted(conns, id, "idle connection", why, exits);
            evict(conns, id, evicted, exits, now);
        }
        let live = count(conns, any);
        let shutdowns = shutdowns_over(exits, None, live, max.get());
        if live + shutdowns >= max.get() {
            return Some(WaitReason::TotalLimit(max));
        }
    }
    None
}

/// The idle connection `id`, `what` as the line says it, is to make room
/// for another under the limit `why` names (`cpool_check_limits`).
fn say_evicted(
    conns: &Arena<Place, ConnSlot>,
    id: ConnId,
    what: &str,
    why: std::fmt::Arguments<'_>,
    exits: &mut dyn Exits,
) {
    if let Some(trace) = internal(exits)
        && let Some(place) = conns.get(id)
        && let (Some(conn), Some(to)) = (place.idle(), place.destination())
    {
        trace.of(
            crate::components::Component::Multi,
            format_args!(
                "Shutting down {what} {} to '{}' due to {why}",
                conn.number,
                to.bundle()
            ),
        );
    }
}

/// Close the idle connection `id` to make room (`cpool_evict_conn`), a
/// multi's said to shut down as any its internal handle closes.
fn evict(
    conns: &mut Arena<Place, ConnSlot>,
    id: ConnId,
    evicted: Evicted,
    exits: &mut dyn Exits,
    now: Instant,
) {
    match evicted {
        Evicted::Linger => close_internally(conns, id, exits, now),
        Evicted::Closed => close(conns, id, evicted, exits, now),
    }
}

/// The connections shutting down in the multi's set (to `to`, if given)
/// that are left once those past `max`, with the `live` ones, are closed,
/// oldest first (`Curl_cshutdn_dest_count`, `Curl_cshutdn_count`,
/// `Curl_cshutdn_close_oldest`).
fn shutdowns_over(exits: &mut dyn Exits, to: Option<&Peer>, live: u32, max: u32) -> u32 {
    let (net, linger) = exits.parts();
    let Some(linger) = linger else {
        return 0;
    };
    let set = linger.set;
    let mut shutdowns = match to {
        Some(to) => set.count_to(to),
        None => u32::try_from(set.len()).expect("a set's size fits"),
    };
    if shutdowns > 0 && live + shutdowns >= max {
        let over = live + shutdowns - max + 1;
        shutdowns -= set.close_oldest(to, over, net, &mut *linger.room);
    }
    shutdowns
}

/// The connections `which` picks, busy, idle or being set up. A failed
/// setup is counted until its lease is given back, as C counts a
/// connection until its transfer is done.
fn count(conns: &Arena<Place, ConnSlot>, which: impl Fn(&Place) -> bool) -> u32 {
    let mut n = 0;
    let mut cursor = None;
    while let Some(id) = conns.next_after(cursor) {
        cursor = Some(id);
        if conns.get(id).is_some_and(&which) {
            n += 1;
        }
    }
    n
}

/// The idle connection `which` picks that has been unused longest; of
/// two as old in C's milliseconds, the first (`cpool_get_oldest_idle`,
/// `cpool_bundle_get_oldest_idle`).
fn oldest_idle(
    conns: &Arena<Place, ConnSlot>,
    which: impl Fn(&Place) -> bool,
    now: Instant,
) -> Option<ConnId> {
    let mut oldest: Option<(ConnId, i64)> = None;
    let mut cursor = None;
    while let Some(id) = conns.next_after(cursor) {
        cursor = Some(id);
        if let Some(place) = conns.get(id)
            && let Some(conn) = place.idle()
            && let Use::Idle { since, .. } = conn.use_
            && which(place)
        {
            let idle_ms = idle_ms(conn, since, now);
            if oldest.is_none_or(|(_, ms)| idle_ms > ms) {
                oldest = Some((id, idle_ms));
            }
        }
    }
    oldest.map(|(id, _)| id)
}

/// Close the idle connections that are not healthy, saying nothing to
/// the transfer: C's prune works on its internal handle
/// (`cpool_prune_dead`), and says its closes there.
fn prune(
    conns: &mut Arena<Place, ConnSlot>,
    stale_below: u64,
    rules: ReuseRules,
    exits: &mut dyn Exits,
    now: Instant,
) {
    let mut cursor = None;
    while let Some(id) = conns.next_after(cursor) {
        cursor = Some(id);
        if let Some(conn) = conns.get_mut(id).and_then(Place::idle_mut)
            && let Use::Idle { since, .. } = conn.use_
            && (conn.number.get() < stale_below || health(conn, since, rules, now, exits).is_err())
        {
            close_internally(conns, id, exits, now);
        }
    }
}

/// Close the idle connection `id` as C's internal handle does, saying so
/// on the multi's internal trace first (`cpool_conn_close` on
/// `Curl_get_admin`'s handle).
fn close_internally(
    conns: &mut Arena<Place, ConnSlot>,
    id: ConnId,
    exits: &mut dyn Exits,
    now: Instant,
) {
    if let Some(trace) = internal(exits)
        && let Some(conn) = conns.get(id).and_then(Place::idle)
    {
        trace.info(format_args!("shutting down connection {}", conn.number));
    }
    close(conns, id, Evicted::Linger, exits, now);
}

/// What becomes of an idle connection a pool evicts to make room
/// (`cpool_evict_conn`): a multi's goes as any it closes, into the
/// multi's set if it shuts down slowly; a share's pool, which no multi
/// owns, closes it after one try of its shutdown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Evicted {
    Linger,
    Closed,
}

impl Evicted {
    fn of(here: &Home) -> Evicted {
        match here {
            Home::Multi => Evicted::Linger,
            Home::Share(_) => Evicted::Closed,
        }
    }
}

/// Discard the idle connection `id` names (`cpool_conn_close`, or
/// `cpool_evict_conn` as `evicted` says).
fn close(
    conns: &mut Arena<Place, ConnSlot>,
    id: ConnId,
    evicted: Evicted,
    exits: &mut dyn Exits,
    now: Instant,
) {
    match conns.remove(id) {
        Some(Place::Idle(slot)) => {
            let left = conns.len();
            discard(
                slot.into_conn(),
                false,
                evicted == Evicted::Linger,
                left,
                exits,
                now,
            );
        }
        Some(Place::Leased(_)) => panic!("{id:?} is leased"),
        Some(Place::Reserved(_) | Place::WithHandle(_)) => panic!("{id:?} is reserved"),
        Some(Place::Attached(_)) => panic!("{id:?} is attached"),
        None => unreachable!("closing {id:?}, which the pool no longer has"),
    }
}

/// The multi's internal trace, on which C's internal handle says what it
/// asks of an idle connection (`Curl_get_admin`).
fn internal(exits: &mut dyn Exits) -> Option<crate::trace::Internal> {
    exits.parts().1.and_then(|l| l.set.internal().cloned())
}

/// Whether an idle connection may be reused
/// (`Curl_cpool_conn_seems_healthy`): not idle or alive too long, and with
/// nothing to read, as an idle HTTP/1 connection must not have (RFC 9112,
/// section 9.2) and a closed one has. What the check reads is said on
/// the multi's internal trace, and a change it finds is the multi's
/// news, behind `exits`.
fn health(
    conn: &mut Conn,
    idle_since: Instant,
    rules: ReuseRules,
    now: Instant,
    exits: &mut dyn Exits,
) -> Result<(), Option<PoolNote>> {
    let idle = idle_ms(conn, idle_since, now);
    if let Some(max) = rules.max_idle
        && past(idle, max)
    {
        return Err(Some(PoolNote::IdleTooLong {
            idle_ms: idle.unsigned_abs(),
            max_ms: whole_ms(max),
        }));
    }
    // Only the prune meets one alive too long here, and says nothing.
    if rules
        .max_age
        .is_some_and(|max| past(made_ms(conn, now), max))
    {
        return Err(None);
    }
    // Idle, it is looked at each time, multiplexed or not
    // (`Curl_cpool_conn_seems_healthy`).
    alive(conn, now, exits)
}

/// The milliseconds from `conn`'s making to `now`, as C keeps its times
/// of use (`curlx_ptimediff_ms(pnow, &conn->created)`).
fn made_ms(conn: &Conn, now: Instant) -> i64 {
    now.ms_since(conn.created)
}

/// The milliseconds `conn` has been idle at `now`, since `since`, as C
/// counts them: from its making to now, less from its making to its
/// return (`lastused_ms`).
fn idle_ms(conn: &Conn, since: Instant, now: Instant) -> i64 {
    made_ms(conn, now) - made_ms(conn, since)
}

/// Whether `conn` is alive and has no input it should not: input waiting
/// is unhealthy on an idle HTTP/1 connection; a session reads its peer's
/// frames (`http2_connisalive`), and RTSP's server may send RTP between
/// requests (`rtsp_conn_is_dead`). A change the session read of how
/// many transfers the connection takes is the news of the multi behind
/// `exits`, if there is one (`Curl_multi_connchanged`), whose room a
/// QUIC connection receives in.
fn alive(conn: &mut Conn, now: Instant, exits: &mut dyn Exits) -> Result<(), Option<PoolNote>> {
    let trace = internal(exits);
    // A QUIC connection's look receives into the multi's room, as each of
    // its receives does (`Curl_multi_xfer_sockbuf_borrow`), not into one
    // made for the look.
    let alive = {
        let (_, linger) = exits.parts();
        let mut cx = crate::trace::InternalCx {
            now,
            trace: trace.as_ref(),
            room: linger.map(|l| l.room),
        };
        conn.alive(&mut cx)
    };
    match alive {
        Alive::Alive {
            input_pending: false,
        } => Ok(()),
        Alive::Changed => {
            if let Some(linger) = exits.parts().1 {
                linger.set.conn_changed();
            }
            Ok(())
        }
        Alive::Alive {
            input_pending: true,
        } if !conn.multiplexes() && !conn.speaks_rtsp() => Err(Some(PoolNote::InputPending)),
        Alive::Alive {
            input_pending: true,
        } if conn.speaks_rtsp() => Ok(()),
        Alive::Alive {
            input_pending: true,
        }
        | Alive::Dead => Err(None),
    }
}

/// Whether `elapsed_ms` is past the limit `max`, in milliseconds as C
/// counts them (`age_ms > conn_max_idle_ms`).
fn past(elapsed_ms: i64, max: Duration) -> bool {
    elapsed_ms > crate::time::millis(max)
}

fn whole_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
