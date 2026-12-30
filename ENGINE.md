# The transfer engine

The shape of the transfer engine in `curl-core`: the multi loop, transfers, connections, the
data path, HTTP/1.x, and how the C ABI maps onto them, at the level of types and steps.
`DESIGN.md` holds the decisions every crate builds on and `MILESTONES.md` the order the engine
is built in; this file is where the engine's design lives in detail. It describes the engine as
designed: when the code departs from it, or the design changes, this file changes in the same
commit.

C facts are cited by file and line from the C tree this rewrite is written against. Stage
numbers are those of `SCOPE.md`.

---

## 1. Summary of decisions

**State model**

1. **A transfer's state is one closed enum, and the connection lease lives inside the variants
   that hold a connection.** `ConnLease` is linear (no `Clone`, created only by the pool,
   consumed by `Pool::release`). C's `data->conn`, `conn->attached_xfers`, `attached_multi` and
   `state.done` collapse into "which variant holds the lease". The lease is released only by
   the `Done` step, after protocol `done`, `DataDone` and writer flush, never by a transition
   helper.
2. **`Completed` is reachable through one exit function.** `remove` uses it too, so the bypass
   at multi.c:815 cannot be written.
3. **Set membership is derived from the state.** process, pending and msgsent are functions of
   the variant (msgsent is `Completed`'s `Message`); the trace's `MState` agrees with it,
   PENDING exactly while the variant is `Pending`, which the debug build's check holds. The
   only stored set that is a separate fact is `dirty` (a work queue). The pending queue is not
   one: it holds the id of each transfer in `Pending`, and the debug
   build's check holds its entries to the `Pending` variants both ways. Counters are an
   index with one writer (the transition function) and a full recount in the debug build after
   every pass.
4. **The options are the only owner of time limits.** No copy of them is kept: each check reads
   them as it asks (`TimeLimits`), so a limit changed mid-transfer counts at once, as in C. The
   wake-up and the "is it late" check are both derived from the same stored instants, the
   report's `Starts`, which the getinfo times are taken from too. `Deadlines` holds only the
   armed timers; the timer queue is an index over them.
5. **Connection identity is an immutable `Route`; reuse matching names every field.** The
   comparison destructures each struct it compares without `..`, so a new field does not
   compile until it is compared or excused with a reason. Nothing on a pooled connection is rewritten on
   reuse.
6. **A connection is `ConnSlot::{Connecting, Open, Failed}` under a stable `ConnId`.**
   `Connecting` holds a typed `ConnectMachine` (resolve, eyeballs, then the proxy's tunnel or
   SOCKS handshake over the `Dialed` connection), each stage owning the output of the one
   before. Operations that need a handshaken connection exist only on `Open`. Bytes move
   through one `Stream` (the socket, its layers and its receive buffer), owned first by
   `Dialed` and then by the `Conn`. The layers are a pull chain, as C's filters are (§4.3).
   Where a connection is, is its place in its pool: `Leased` by one transfer, `Idle`,
   `Reserved` for the handle whose transfer only connected (`WithHandle` while that handle
   sends or receives on it), or `Attached`, leased by the transfers multiplexing on it; one
   shutting down is in no pool but in its multi's
   `ShutdownSet` (§4.6). A lease names its home pool and is given
   back only to it; every socket carries the closer it was opened with.
7. **Generational ids everywhere**: `TransferId`, `ConnId` (whose generation is the
   "Connection #N" number), `HeaderCursor`. A stale id fails its own lookup. A resolve that
   answers later is not named by an id at all: whoever waits for it owns it (§4.8).

**Call-outs and re-entrancy**

8. **Every call-out receives a context, and the context is the api.c table as types.**
   `TransferCx` (write, header, read, debug, progress, prereq, seek), `EventCx` (socket and
   timer callbacks: no `pause`) and `NotifyCx` (adds `add`, `remove`). A method exists on a
   context only if C allows that call from that callback. Contexts reach every other transfer
   and the multi's tables through `EngineRest`.
9. **No engine borrow is live across a call-out except owned values moved out of their
   homes**: the stepping transfer's `Run`, its connection's receive buffer, and a multiplexed
   connection the step has out of its pool place (§4.4). Everything else stays in
   `EngineRest`, which the context borrows. One exception, typed: a WebSocket transfer's
   connection is lent to the step (`StepCx::lending_ws`) while its frames are delivered to the
   write handler and its upload is read, for `curl_ws_send`, `curl_ws_recv`,
   `curl_ws_start_frame` and `curl_ws_meta` from inside those handlers. The handlers reach it
   only through `TransferCx`'s `ws_*` calls. What is lent is a `WsLend`, made only of a
   connection that speaks WebSocket, and it gives the WebSocket's state and its carrier and
   nothing else of the connection; the WebSocket stage of the pipeline and the upload's
   encoder find it there and assert it is, so a delivery that forgets the lend fails loudly.
   The connection's TLS objects, which the handlers also reach, are no such exception: the
   step holds a `Watch` of the cell the session's owner publishes them in (§4.9), an owned
   handle that reads none once the session is gone, never a borrow of the connection or a
   copy of its pointers.
10. **Side effects are synchronous where C's are.** The timer callback fires inside `add`,
    `remove` and `pause`; the socket callback fires inside `remove` and `pause`; the pollset of
    each transfer is re-assessed right after it runs in `run_dirty`. Pause from a write
    callback runs the timer and socket callbacks before `curl_easy_pause` returns, as
    easy.c:1229 and :1236 do.
11. **The shim routes re-entrant C calls through the live context** behind one gate
    (`with_multi`/`with_easy`). The routing table is generated from `lib/api.c` and tested
    against it.

**Data path**

12. **Pause is one value per direction**: `RecvPause::{Running, Stopped, Held}` and
    `SendPause::{Running, Paused, Asked}`. `Stopped` is an API pause (no new reads; output
    about to reach the application turns it into `Held`); `Held` is output held (a callback's
    pause, or an API pause met by output). `Paused` is an API pause of
    sending; `Asked` a read handler's, which an API pause leaves as it is and whose lift the
    `Pause` counts (`Lifts`, §5.4.1). Rate limiting is a separate fact.
13. **The response pipeline is a fixed struct**, ordered by its fields, not a phase-sorted list.
    Paused output is ranges into one buffer, O(1) per append, EOS a separate event.
14. **A multiplexed connection delivers each stream's data at once, as C does**: what the
    session reads for a sibling stream goes to that sibling's pipeline in the step that read
    it, the sibling's request lent in turn; a paused sibling's bytes wait in its pipeline's
    paused output (§4.4).
15. **`TransferReport` is created whole at transfer start, written live by the engine during
    the transfer, and stays in the `Easy` afterwards.** getinfo inside a callback reads it live
    (lib1541, lib1485). The header store is part of it and spans every request of the transfer.

**Ownership and API**

16. **`Multi::add` takes the `Easy` by value and `remove` gives it back.** `Easy::perform`
    moves itself into its private multi with `mem::take` and back, so `Easy` has no
    "None during perform" field.
17. **No admin easy.** Connection-level work, a connect drive included, takes a connection
    context (`ConnCx`, §4.7) with settings captured per connection.
18. **The clock is the system's**, read by the drive before each step and passed down as
    `now`; only a test gives a multi another (`Box<dyn Clock>`, under `test-util`).
19. **Sockets and polling live in `curl-os`** (`net.rs`, `poll.rs`, behind a `net` feature);
    `curl-core` depends on it and adapts it in safe code. Only `conn::*` and `multi::wait`
    touch sockets, but for a socket a protocol owns by nature (FTP's listener, TFTP's
    datagrams), through `conn::io::Socket`.
20. **C's read cap at `size - bytecount` is kept**, deliberately, for byte-identical `DATA_IN`
    traces and reuse decisions, until a C-leg comparison on 1701 and 3223 shows it can go.
21. **C's two-anchor total timeout is ported as is** (wake-up from the leg start, lateness from
    the operation start), both judged from the report's `Starts`. A single anchor needs a test on the C
    build reproducing the late wake-up first.

**Delivery**

22. **Compatibility wins over efficiency.** Where the two pull apart, the engine does what C
    does, and a more efficient variant can come later as an opt-in. Section 9 lists the choices
    this settles.

---

## 2. Module and type layout

### 2.1 Crates

The crates, what each binds and where each may use unsafe are in DESIGN.md's
[Crates](DESIGN.md#crates) table. `curl-core` forbids unsafe and depends on `curl-alloc` and
`curl-os` (its `net` and `fs` features); every C library is bound by a crate of its own,
which the shim and the tool hand to a handle.

`curl-os` exposes safe functions; it does not implement `curl-core` traits (that would be a
dependency cycle). `curl-core::conn::io::SystemNet` adapts `curl-os` to the `Net` trait in safe
code. The libraries the core does not depend on (libpsl, the decoders, the Ed25519 signer, the
TLS library and the security library) are handed to a handle by whoever builds it: the shim and
the tool. The decoders, the signer, the TLS library and the security library come as one
`Libraries` (`curl_core::libraries`), which a handle holds as `SharedLibraries`, as it holds its
`Components`. `curl-backends` makes it (`curl_backends::libraries`), pairing the TLS library its
features chose with the HTTP/3 library and Ed25519 signer that go with it; what differs between
the two callers is how the TLS library is held (`curl_backends::tls`). The shim's are statics
(`SharedLibraries::of_static`), the C ABI's one owned root, over a static library logging to the
root's key log (`tls::logging_keys_to`, `Library::Static`); the tool's are made by `main` and
shared with its handles (`SharedLibraries::new`), each over a library made from the tool's
static of the library's process-wide state and logging to the tool's own key log (`tls::owned`,
`Library::Owned`). A handle given none has
`Libraries::NONE`. The TLS library is the backend the build's features choose (DESIGN.md),
OpenSSL's by default (`curl_openssl::OpenSsl`); the security library (`Libraries.security`) is MIT krb5's GSS-API (`curl_gssapi::GSSAPI`, behind
`curl_core::gss::Gss`), with C's debug stub under `debug-hooks`, chosen per context by
`CURL_STUB_GSS_CREDS` as C's wrappers choose per call; on Windows it is SSPI
(`curl_sspi::SSPI`, behind `curl_core::sspi::Sspi`), as C's `USE_WINDOWS_SSPI`. The core
decides what C decides with either, and only the calls differ: SPNEGO's context, SOCKS5's
GSS-API method, and, with SSPI, HTTP Digest and SASL DIGEST-MD5, which the package makes in
place of the core's own. The shim and the tool each have a second static without it and hand a
handle the one the build's Kerberos claim picks (`HAVE_GSSAPI` is C's library being linked):
unclaimed, SOCKS5 offers no GSS-API, as a C build without it. With the OpenSSL backend, each
initialises OpenSSL as C's global init does (`OPENSSL_init_ssl` with the configuration and the
built-in engines): the shim at `curl_global_init`, the tool as it starts; the signer does it again before it signs, so a
program that never called `curl_global_init` signs the same.

### 2.2 `curl-core` modules

```
curl-core/src/
  error.rs, error/kinds.rs   Error, ErrorKind (kinds generated by gen/errors.py)
  date.rs                    the date parser (parsedate.c), pure
  filename.rs                what a name a peer gives may do to who saves by it (`ListedName`)
  version.rs                 the features and protocols this build reports
  time.rs                    Instant, TimeLimit; Clock, SystemClock, ManualClock (test-util)
  id/                        Arena<T>, ArenaPolicy, Key<T>, TransferId; C's mid order (generated)
  url/                       Url and its parts; urlapi.c-compatible parser (host, path, encode);
                             schemes.rs, the scheme table and `Protocol` (generated)
  options/                   typed config groups: Network, Http, Output, Limits, Callbacks…,
                             the seldom-set ones in `Cold<T>`; script.rs: what the test
                             protocol `script:` plays (test-util)
  easy.rs                    Easy, Easy::perform
  report.rs, report/         TransferReport, Timings, Starts, Sizes; HeaderStore, HeaderCursor
  handler.rs                 handler traits, their verdict enums, Handler
  trace.rs, text.rs          failf/infof: a failure's reason and text lines, on a stack buffer
  components.rs              Components, Component, Level: which components trace
  share.rs                   Share, Kind, Access, ShareLock: what transfers of several handles keep
  psl.rs                     PslCache, PslUse, SuffixLibrary: the public suffix list of a multi or
                             share, its time to live and its lock calls
  cookie.rs                  Jar, Cookie, Suffixes: the cookie jar (cookie.c)
  hsts.rs                    Hsts, HstsEntry, HstsReader, HstsWriter: the HSTS cache (hsts.c)
  altsvc.rs                  AltSvc, AltSvcCtrl, Alpn: the alt-svc cache (altsvc.c)
  idn.rs                     Idn, IdnFailure: host names in Unicode, converted by a library
  doh.rs                     DNS messages as DoH carries them, the query and the answer read
                             back, and the HTTPS record (HttpsRecord, RecordAnswer), sans-IO
  http2.rs, http2/           Http2, Session, Event: the seam an HTTP/2 library implements;
                             fake.rs: FakeH2, frames as lines (test-util)
  http3.rs, http3/           Http3, Connection, Event: the seam a QUIC and HTTP/3 library
                             implements; fake.rs: FakeHttp3, run by a Script (test-util)
  netrc.rs                   .netrc files: the file's path, its entries for a host
  coding.rs                  Coding, Decoder, Decoders, AcceptEncoding: the content codings
  libraries.rs               Libraries, SharedLibraries, Library, Ed25519: what the bound C
                             libraries do for a handle
  gss.rs                     Gss, GssContext: the seam a GSS-API library implements
  tls.rs, tls/               TlsIdentity, the seam a TLS library implements (TlsBackend,
                             TlsSession, TlsIo, TlsPeer, TlsWait); cache.rs: SessionCache,
                             SessionPeer, TlsTicket (vtls_scache.c); cache/spack.rs, a
                             session packed to leave the cache and come back
                             (vtls_spack.c); keylog.rs: KeyLog, SharedKeyLog;
                             fake.rs: FakeTls (test-util)
  hash.rs                    MD5, SHA-256 and SHA-512/256, for Digest
  base64.rs                  base64 both ways and base64url (curlx/base64.c)
  auth.rs, auth/             authenticating, as lib/vauth and its callers: gate.rs, the
                             first origin and every request's gate (FirstOrigin, Origins,
                             CredentialGate, SameOrigin, OriginTrusted, OwnLeave, Leave);
                             creds.rs, who a request authenticates as (Credentials,
                             Secret); digest.rs, Digest's
                             challenge and response; http.rs, how HTTP picks a method from a
                             peer's challenges (Auth, PeerAuth, Challenges, AuthAct), sans-IO,
                             which HTTP/1's head parser reads into
  save.rs                    a file written whole under a name of its own, then renamed
  lent.rs                    Lent: a value out of its home while a call-out runs (§3.6)
  multi/
    mod.rs                   Multi<H>, Host, Slot, ConnLimits, the public API
    state.rs                 Run, TransferState and its variant structs, the steps (`step_lent`);
                             state/cx.rs: StepCx, what the layers ask of a step;
                             state/connecting.rs: Connecting, the race, Handshake, how a
                             setup ends; state/leg.rs: the next request's URL, redirect or
                             retry, route, proxy and connection;
                             state/tunnel.rs, state/h2tunnel.rs, state/h3tunnel.rs,
                             state/quictunnel.rs, state/socks.rs, state/haproxy.rs,
                             state/tls.rs: the CONNECT and SOCKS handshakes, the PROXY
                             line and the origin's TLS handshake a transfer makes;
                             state/https.rs: the HTTPS connect filter heading an
                             https setup, its HTTPS-RR lookup and its timer;
                             state/names.rs: C's DNS filters' lines; state/side.rs: a
                             connection beside the transfer's own, FTP's data connection
    mstate.rs                MState: where a transfer is in C's states, for the trace
    sched.rs                 RowSet (the dirty set), Counts, Tally
    timers.rs                Deadlines, TimerQueue, TimerAnnounce
    sockets.rs               SocketTable, pollset diff, announce
    notify.rs                NotifyQueue, Notification, NotifyKind
    check.rs                 the debug build's invariant check
    cx.rs                    EngineRest, TransferCx, EventCx, NotifyCx, CloseLater
    wait.rs                  wait, the waker, drive_to_completion over Net
    push.rs                  a pushed response: what was promised, what the application made of it
    raw.rs                   what a handle does itself on the connection its transfer only made
    doh.rs                   DoH's probes: Lookup, Probe, the transfers a setup adds per query
    dns.rs                   a transfer's resolves by its resolver library (DnsLibrary)
    ssls.rs                  a handle's TLS sessions imported and exported by the application
    props.rs                 random call sequences checked against a model (tests)
  conn/
    mod.rs                   Caches, ConnSlot, Conn, Route, ProxyRoute, NetRoute, Dialing, Scheme, Peer,
                             Transport, ConnNumber
    pool.rs                  Pool, ConnLease, ReuseRules, Released
    connect.rs               ConnectMachine, Eyeballs, Racing, Dialed
    proxy.rs                 the proxy a transfer goes through: the options' or the
                             environment's, the no-proxy list, a proxy URL parsed
    socks.rs                 the SOCKS4, 4a and 5 handshakes, sans-IO
    socks/gss.rs             SOCKS5's GSS-API method (RFC 1961), states of the same
                             handshake
    bind.rs                  a socket's local end bound before it connects (`cf_socket_open`), and
                             the name it is bound to, resolved beside the setup
    h2proxy.rs, h3proxy.rs   a tunnel through an HTTPS proxy speaking HTTP/2 or HTTP/3
    capsule.rs               HTTP Datagrams in capsules, as a CONNECT-UDP tunnel carries them
    threaded.rs              the threaded resolver, its queries on a pool of threads
    asyncs.rs                Asyncs, Holder, ResolveCount, ResolveNumber: C's records of the
                             resolves that answer later, numbered for the trace
    connect_to.rs            the CURLOPT_CONNECT_TO entry matcher and parser
    dns.rs                   DnsCache, Answer, the CURLOPT_RESOLVE entry parser
    buf.rs                   RecvBuf, XferBuf, Rooms: what was received, the multi's buffer
                             lent to a read (`lending`)
    io.rs                    Net, Socket, SystemNet, FakeNet (test-util)
    stream.rs                Stream: a socket, its layers and its receive buffer
    part.rs                  Part, Lower: what every piece of a connection answers of its life
    layer.rs                 Layer, Below, LayerStack, LayerCx; the tests' layers
    mux.rs                   Session, Mux, Carrier: the session a connection multiplexes over
    line.rs                  LineConn: a protocol's own state on a connection, its goodbye
    quic.rs                  Quic, QuicIo, RecvRoom: a QUIC connection over its UDP
                             socket or a tunnel's layers, its packets batched both
                             ways and its timer
    tls.rs                   TlsLayer: the layer over a TLS library's session
    shutdown.rs, shutdown/   ShutdownSet, ConnSettings: connections saying goodbye
    chain.rs                 Chain: C's filter chain rendered for the trace from how
                             far the setup got, the handshake under way, the route
                             and the socket
  deliver/                   BodyAccountant, ClientOut; held.rs: HeldOutput;
                             decode.rs: Gate, the decoders' chain;
                             pause.rs: Pause, PauseRequest, Directions
  progress/                  Speedometer, the low-speed check; meter.rs, the meter's text
  upload/                    Upload, Readout (C's client readers); chain.rs: Body, Chain
  mime/                      Mime, Part, Content, Encoder, MimeSource; read.rs: MimeReader
  proto/
    mod.rs                   ProtoState (File, Http, Ftp, Pop3, Imap, Smtp, Ssh, Ldap, Dict,
                             Gopher, Mqtt, Telnet, Tftp; test-util: Null, Stall, Script, Tcp),
                             Before, Ended
    base.rs                  RequestBase: what every network protocol's request holds: where
                             it goes, the body on its way, and who it goes as
    file.rs                  FILE (file.c)
    http.rs, http/           the HTTP driver: the request sent, the response read;
                             h2.rs and h3.rs, the request's HTTP/2 and HTTP/3 stream;
                             rtsp.rs, RTSP (rtsp.c); ws.rs, the upgrade to WebSocket;
                             cookies.rs (the jar as HTTP uses it), hsts.rs, alt_svc.rs,
                             negotiate.rs, sigv4.rs, httpsig.rs; suite.rs, C's test cases
                             over the fake network
    http2.rs                 H2Conn: a connection's HTTP/2 session and its output; the
                             request's head read back into fields
    http3.rs                 H3Conn: a connection's HTTP/3 session
    http1/                   the parsers and the renderer, sans-IO, which import nothing of
                             the driver: request.rs, response.rs, framing.rs, chunked.rs
                             (decoder and encoder), fields.rs, follow.rs (where a
                             `Location:` leads, HTTP's `Inherited`); tunnel.rs, CONNECT and the proxy's
                             answer; fixture.rs, the test cases' sections (tests)
    ws.rs, ws/               WebSocket (ws.c): what a connection that switched to it keeps,
                             frames sent; frame.rs, the codec; sendbuf.rs, the send buffer,
                             counting what is taken out of it
    ftp.rs, ftp/             FTP and FTPS (ftp.c): the control connection's machine; data.rs,
                             the data connection; memory.rs, what a connection knows of its
                             server's directory and type; path.rs, port.rs, reply.rs; list.rs
                             and wildcard.rs, a wildcard download's listing and walk
    imap.rs, pop3.rs, smtp.rs
                             IMAP, POP3 and SMTP (imap.c, pop3.c, smtp.c): each one's login,
                             commands and body
    mail.rs                  what POP3, IMAP and SMTP share of their login and connect
    pingpong.rs, pingpong/   Pingpong: the line protocols' reader and writer (pingpong.c),
                             sans-IO; ftp.rs, imap.rs, pop3.rs, smtp.rs: where each one's
                             reply ends
    xfer.rs                  the receive side of FTP, IMAP, POP3, DICT and Gopher (`Receive`,
                             its `Source` and `Sink`): `sendrecv_dl`'s reads and traces
    ssh/                     SCP and SFTP (libssh.c): mod.rs, SshConn and the state
                             machine over the `ssh` library traits; libssh2.rs
                             (libssh2.c), Ssh2Conn and its machine over the `ssh2`
                             traits; path.rs, the request's path, quote paths, ranges
                             and numbers
    ldap.rs                  LDAP (openldap.c): LdapConn, the connect's binds over the
                             `ldap` library traits, the search, the entries as LDIF;
                             ldap/local.rs, LDAP (ldap.c) over the `Local` traits
    raw.rs                   a request sent whole in DO, DICT's and Gopher's (`Outgoing`);
                             raw/wire.rs, their tests' fake server (tests)
    dict.rs, gopher.rs       DICT (dict.c) and Gopher (gopher.c): the request each makes of
                             the URL
    mqtt.rs                  MQTT (mqtt.c): its packets, made and read, and the exchange in
                             DOING
    telnet.rs                TELNET (telnet.c): the options, the negotiation, the server's
                             bytes read, and the loop of rounds in DOING
    tftp.rs                  TFTP (tftp.c): its packets, made and read, and the machine of
                             blocks, answers and time-outs over an unconnected UDP socket
    script.rs                the test protocol `script:` (test-util)
  untrusted.rs, test_cell.rs input for the never-panics properties; a Cell for handlers (tests)
```

Planned, not built: `DebugNet`.

### 2.3 Ids and the arena

```rust
pub struct Key<T> { row: u32, generation: NonZeroU32, _of: PhantomData<fn() -> T> }  // Copy, Eq
pub struct ArenaPolicy { initial: u32, reserved: u32 }
impl ArenaPolicy {
    pub fn new(initial: u32, reserved: u32) -> Option<Self>;  // None unless a row is left to hand out;
                                                              // pub under test-util, else pub(crate)
}
impl<T, K = T> Arena<T, K> {                     // values T, keys Key<K>
    pub fn new(p: ArenaPolicy) -> Result<Self, OutOfMemory>;
    pub fn reserve(&mut self) -> Result<Vacancy<'_, T, K>, OutOfMemory>; // grows by the policy
    pub fn get(&self, k: Key<K>) -> Option<&T>;                // stale key: None
    pub fn get_mut(&mut self, k: Key<K>) -> Option<&mut T>;
    pub fn remove(&mut self, k: Key<K>) -> Option<T>;          // bumps the generation
    pub fn next_after(&self, k: Option<Key<K>>) -> Option<Key<K>>; // ascending row cursor
    pub fn key_at(&self, row: u32) -> Option<Key<K>>;
}
impl<T, K> Vacancy<'_, T, K> {
    pub fn rows(&self) -> u32;                                 // to reserve the other tables
    pub fn fill(self, v: T) -> Key<K>;                         // cannot fail: the row is free
}
pub enum Transfer {}                              // TransferId's marker: Slot stays private
pub type TransferId = Key<Transfer>;
pub struct ConnNumber(u64);                       // monotonic per pool: "Connection #N"
pub(crate) type ConnId = Key<ConnSlot>;            // the Conn carries its ConnNumber
```

Slot selection copies `Curl_uint32_tbl_add`: scan for a free row from `last_added + 1`, wrap
from the first unreserved row; grow when fewer than `max(capacity/8, 4)` rows are free, by
`clamp(capacity/2, 128, 2048)` (multi.c:419-440). Because `curl_multi_info_read` and
`multi_perform` walk ascending mids, matching the policy keeps message order identical to C
under add/remove churn (751). `reserve` then `fill` is the add: `add` reserves rows in every
table it needs before it fills any, and filling cannot fail. The test replays a seeded churn
whose ids `gen/arena.py` records from C's real multi, built against the C build's `libcurlu`.

A multi's policy comes from its kind, with the rest of what C sizes as it makes a multi, so
that no multi has one kind's sizes and the other's ways:

```rust
pub enum MultiKind { Application, HandleOwn }
pub enum Ids { FromZero, AsC }                   // AsC: row 0 never handed out
impl<H: Host> Multi<H> {
    pub fn new(kind: MultiKind, ids: Ids) -> Result<Self, OutOfMemory>;
}
```

| kind | C | rows | resolver threads | TLS session peers | handle's own |
|---|---|---|---|---|---|
| `Application` | `curl_multi_init` (multi.c:53) | 128 | 20, idling 2 s | 25 | no |
| `HandleOwn` | `curl_easy_perform`'s (easy.c:805) | 16 | 2, idling 10 ms | 3 | yes |

The threads are `Threads::MULTI` and `Threads::EASY`, in a build with the threaded resolver.
`Multi::new` also makes the waker (none without the descriptors for one) and the system's
network for the kind, and fails as memory does when the resolver cannot be set up
(`Curl_multi_handle`'s `goto error`). The ids are the caller's choice:
- `Ids::AsC` leaves row 0 unused only so that indices equal C's mids, where the admin easy
  holds mid 0; the core has no admin easy. The shim makes both its multis with it, and so
  does the tool's `--parallel` multi (an `Application` one, as C's tool makes its multi with
  `curl_multi_init`): transfers report in C's order as the ids wrap past row 127 (3314).
- `Easy::perform`'s own multi is `HandleOwn` with `Ids::FromZero`.

Under `test-util` a test chooses each part itself: `Multi::with_env(Env { clock, net, arena,
waker })` is an `Application` multi in all else, `make_handle_own` makes it one handle's own,
`Multi::with_net(kind, ids, net)` is `new` over the test's network, and `Share::with_net(net)`
is a share over it (`Share::new`'s is the system's).

The handle's last connection is one value in its report, `LastConn`: C's `last_cpid` and
`last_conn_id`, which C sets and clears together, as the connection's `ConnId` and its number,
with whether the handle used it itself. CONNECT_ONLY's "last connection" (`ACTIVESOCKET`,
`curl_easy_send`/`recv`) is an ordinary lookup by the `ConnId` that fails on its own when the
connection is gone; `CURLINFO_CONN_ID` and the trace's ids report the number. It is set as the
transfer attaches (`attach_conn`), kept as a transfer starts over, and forgotten whole
(`forget_conn`) when the pool closes the connection as it comes back, when the next search
finds it gone (`PoolNote::LastGone`), as the handle joins a multi or changes to or from a share
keeping connections, and as the handle is reset; `CURLINFO_XFER_ID` is a number the pool (the share's if it keeps
connections) hands each transfer that joins it, kept in the report across its restarts. A
handle a multi took out keeps C's COMPLETED state (`Easy::left_multi`): joining one again, it
traces `-> [INIT]` under its old numbers before it is numbered anew.

### 2.4 Time

```rust
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);                         // µs since the clock's epoch; saturating ops
pub struct TimeLimit(NonZeroU64);                // ms; C's 0 ("no limit") is None
#[cfg(any(test, feature = "test-util"))]
pub trait Clock: Send { fn now(&self) -> Instant; fn unix_time(&self) -> i64;
                        fn identity(&self) -> ClockId; }
#[cfg(any(test, feature = "test-util"))]
pub struct SystemClock(());                      // pub(crate) in a normal build
#[cfg(any(test, feature = "test-util"))]
pub struct ManualClock(TryArc<ManualTime>);       // tests hold a second handle and advance it
```

A multi reads the system's monotonic clock, as C reads the OS's (`curlx_now`): a normal build
has no clock to choose, and the multi's `SharedClock` is a zero-sized reader of it. Under
`test-util`, `multi::Env::clock` gives a multi a clock of the test's (`Multi::new` the system's),
held once in the `SharedClock` it and its QUIC connections read. A pass reads `now` at entry, and the drive reads it again before
each step of a transfer, as C's `multi_runsingle` does at the top of its loop: a step that took
time (a `file:` transfer's, a slow handler's) is timed, and checked against its time limit, as
the next step starts. Steps, decoders, limiters and filters receive `now` as an argument and
never read the clock. `socket_action` keeps C's second read after it ran something (§3.5).
Timing records (`Timings::mark`) take the step's `now`; under
`ManualClock` everything is deterministic. The calendar time (`unix_time`, C's `time(NULL)`)
comes from the same clock, read where a date is compared with the present (a Retry-After
date) and never for a limit; `ManualClock::set_unix_time` sets it for a test.
The names and public suffix list a share keeps are stamped and aged at the share's time
(`Share::now`), read as each use of them begins: a use of them takes no `now` from the multi
(`dns::Names::section` hands the cache over with its keeper's time, `psl::Home`). The share's
time is the system's; a test's share reads the clock of the first multi that uses its names,
connections, TLS sessions or suffix list (`Share::used_under`), and the debug build panics at a
use under a second clock, as the share's entries and connections carry one clock's instants:
the multis of a test that share one are given clones of one `ManualClock`.

An instant keeps the reading C's `curltime` holds (the clock's seconds and the microseconds into
the second), so where C counts the time between two readings in milliseconds
(`curlx_timediff_ms`), `Instant::ms_since` counts it the same way: the seconds apart in
thousands plus the microseconds' difference divided towards zero, one more than the whole
milliseconds between them when the later reading's microseconds are the fewer. The pool's ages,
idle times and upkeep, the shutdown's time left, the DNS cache's ages, the races' delays, the
server's and the 100-continue's waits, the low-speed check and the TLS store cache count so.
Where C counts in microseconds (`Curl_pgrs_since_ms` for a transfer's time left, the `-w`
timings), `since` does.

### 2.5 Errors and outcomes

```rust
pub struct Error { kind: ErrorKind, detail: Option<Vec<u8>> }  // detail dropped on OOM, kind kept
pub enum Recv { Data(NonZeroUsize), Eof, WouldBlock }
pub enum Sent { Bytes(NonZeroUsize), WouldBlock }
pub enum Acquired { New(ConnLease), Reused(ConnLease), Wait(WaitReason) }
pub enum WaitReason { HostLimit, TotalLimit(NonZeroU32) }  // Multiplexable(ConnId) with HTTP/2
pub enum ConnectStep<S> { Pending(Interest, Option<Instant>), Next(S), Restart(RestartReason) }
pub enum Wake { Again, Idle }          // Again: run this transfer again in the same pass
```

A failure's reason is given where it happens: `trace::fail(cx, kind, args)` (`failf`) formats it
on the stack, at most 255 bytes as `CURL_ERROR_SIZE` allows, keeps the first one a transfer gives
in its report (`TransferReport::failure`, cleared when the report restarts) and traces every
one as a text line for a verbose transfer. `Easy::perform`'s `Error` carries a copy; the shim
copies it into ERRORBUFFER. `trace::info` (`infof`) traces a line only for a verbose transfer,
cut at 2048 bytes and marked `...` as `trc_end_buf` does, so a quiet transfer formats nothing.
Text goes to the debug handler, or without one to the STDERR sink after `* `. The debug build's
"!!! WARNING !!!" lines go to the first transfer added to a multi, at its first step rather than
inside `add`, which has no transfer context. `trace::debug_info` is C's `DEBUGF(infof(...))`: a
line only the debug-hooks build traces, under plain verbose, at the point C's debug build does
(HTTP's sends and their end, the 100-continue reader's states, the end of the connection, a
failed read pass and a failed pass, `file:`'s range).

Whether a transfer is verbose is read for each line, as C reads `set.verbose`, so a handler that
changes it, its own transfer's or another's, changes the next line. A step reads it through what
it last read (`StepCx::verbose`), good while the multi's count of changes to its handles
(`multi::held::Edits`) stays. A slot holds its handle as a `Held`, which lends it as `&mut` only
through the call that counts (`Held::easy_mut`; the report, which holds no option, has its own),
so no change to a handle's options, by a handler or by the engine, can miss the count: one that
tries does not compile. A sibling lent the step is read as its slot is taken. Builds with debug
assertions check each such read against the option.

Which components trace is a `Components` handle (`components.rs`): a `Level` per `Component`,
C's trace features and filter types (its DNS feature and DNS filter share a name, so they are one
component), parsed from C's configuration syntax (`all`, `protocol`, `network`, `proxy`, a name,
each after an optional `+` or `-`). Copies share one setting, read at each line, so a change
shows in transfers already running. `Easy` holds it outside its options, kept through `reset` and
by a copy of the handle; without one, only lines of no component are traced. The shim gives every
handle the process's, a static `Levels` beside its root that `curl_global_trace` sets (and the
debug build's `CURL_DEBUG` after it); the tool owns one, set by `--trace-config` and each `v`
past the first of `-vv`. A component's line is traced when the transfer is verbose and the
component is on, after `[NAME] `. With `LIB-IDS` on, every line but a failure's reason starts with `[T-C] ` (`x` for
a number the transfer has none of), and so does what `trace::bytes` (`Curl_debug`) gives the
debug handler, when it fits a trace line. Not traced: the source line number C's debug build adds
to a state change.

What C traces on the multi's internal handle (`multi->admin`), verbose only in its debug build
under `CURL_DEBUG`, goes to the multi's internal trace (`trace::Internal`): on in the
`debug-hooks` build when `CURL_DEBUG` is set as the multi is made, with the components of the
first transfer added (the process's, every handle's), its lines written to standard error after
`* ` (and `[x-x] ` with `LIB-IDS`), as a verbose handle with no debug function writes them. The
work done for no transfer runs with `InternalCx`, which traces there when the trace is on and
nowhere when it is off. It carries the shutdowns (`ShutdownSet`, `discard`): C's `[SHUTDOWN]`
lines, the start of each shutdown, each layer's `shut down …` in its filter's name, the TLS
layer's own lines, and a closed socket's `Curl_multi_will_close`. It says what C says on the
internal handle besides: `multi_perform(running=N)` as each perform starts; the handle's own
pollset first as pollsets are collected (`wait`, `sockets`), `pollset[], timeouts=K` with the
set's deadline its one timer, or the resolver's wake after `adding wakeup` while that is
listened on, then each closing chain's (`Layer::pollset_said`, TLS's `adjust_pollset` line),
asked again as the socket callback hears of a connection joining; the event drive's `call
curl_multi_socket_action(socket N)`; and the cleanup, once (`close_connections`, the drop after
it finding nothing): `[CPOOL] destroy, N connections` first, `multi_cleanup, closing admin
handle, done` last. Not said: C's `[TIMER]` lines. A connection given back is closed once the
transfer said why (`Left`), so its lines there follow the transfer's.

`WRITE` follows a response through C's writer chain, which the pipeline (`deliver/`) stands
for: each write at the chain's start (`client_write`, `xfer_write_resp`), the transfer and
content decoders stacked as their header is read, the chunked decoder's chunks and trailers, the
header store (`header_collect`, the pipeline's for HTTP's family alone, as C's collector is
installed for it alone: RTSP's header lines and a proxy's answer to `CONNECT` for another
protocol are not kept), the download writer (`download_write`), the gate in front of
the content decoders (`[PAUSE]`) and the handlers (`[OUT]`), with C's numeric write types and
results. A `Transfer-Encoding` list is read by the head parser, which has no context to trace
in; the line it hands out carries a `CodingTale` the protocol retells, before the line, as C
traces while it reads.

`MULTI` follows C's state machine (`multi/mstate.rs`): each slot keeps the `MState` C would be
in, which every multi line names, and a change is traced in the state left. The engine's states
fold several of C's (INIT runs C's INIT and SETUP and starts its CONNECT), so the step enters C's
at the points C passes them, and after each step the state is brought to the one the engine's
names. A change says what the state left came to (`-> [FAILED], err=28`, `multistate_error`), and
the slot keeps the state before, which C's FAILED judges the connection by. Traced: the
changes, the times taken (`[PGRS-*]`), the transfer's coming and going, `[CPOOL]`'s new
connection, `Curl_conn_setup`, `multi_done`'s lines, and the chain C's filters make
(`Curl_cfchain_trc`), rendered by `conn/chain.rs` from how far the setup got, the handshake
under way, the route and the socket, as no filter object exists to name itself:
`[CHAIN][…]<fd=N>`, `[CHAIN-1]` for a connection's second, `...` after the tag for an attempt's
part of it, the socket once the chain holds it. Each line needs the multi's trace on as well as
its own filter's: `[SETUP] connect …` as SETUP's connect is entered (once a call of
`Curl_conn_connect` finds the name resolved, again as it adds a filter and as it starts over),
from SETUP down below the HTTPS connect filter, which says its attempt's name and chain once a
call before it (`h1 [CHAIN]...`); `[HAPPY-EYEBALLS] attempt [CHAIN]...` at each connect of an
attempt, the first before its socket opens; `merged winner` as the race's winner joins the
chain and as the HTTPS connect filter's does; then the multi's `connected [CHAIN]…` and
`reduced to [CHAIN]…` as the connection is up, and `failed to connect [CHAIN]…` before `connect
failed -> N`, for a failed race and a failed handshake alike; `Curl_multi_will_close fd=N` as a drive closes a socket
(`DriveCx`), which a socket a connection keeps is not: C closes it on its internal handle, which
says it on the internal trace. As a leg starts, its `.netrc` step's lines (`[NETRC] scanning`,
`netrc: using credentials for`) and `transfer credentials:`, which says the credentials the
handle's last request set out with (C's `state.creds` before the new ones replace it, kept on
the `Easy` as `Shown`, through `reset`), except where a file was asked for and the credentials
leave it nothing to change; then POSTQUEUE. `xfer_setup: want_recv=…, want_send=…` is said where
C sets the request up (`Curl_xfer_setup_*`): HTTP's request, both ways, before its body is read;
a file's connect, neither; POP3's body, IMAP's literal, APPEND and request without a body, and
SMTP's mail body and request without one.
A transfer's pollset is traced wherever C makes one (`Curl_multi_pollset`): `pollset[…],
timeouts=N` (`paused S/R (r/w)` for an empty one), for each transfer the multi works on (neither
completed nor PENDING) as `wait` and `sockets` (`curl_multi_fdset`, `curl_multi_waitfds`)
collect them, and for the transfer event handling assesses, after each run and as it is taken
out; then `wait`'s `multi_wait(fds=N, timeout=T) tinternal=I` on the last of them, after the
multi's own timeout is read, the waker counted in `fds` as it is watched (§3.6). A socket
action traces `multi_run_dirty` as it comes to each dirty transfer. Not traced: event mode's socket-hash
lines (`ev new entry`, `ev entry … added transfer`, `ev update`, `ev update call`, `ev last user
gone`), which count the readers, writers and owners of C's socket hash entries, a bookkeeping the
engine's `SocketTable` does not keep in that form. A transfer let out of PENDING enters CONNECT
as it is let, traced on it then (`move_pending_to_connect`), so a wait before it runs collects its
empty pollset; one let out as a transfer is removed is let before the removal is said
(`curl_multi_remove_handle`). As it runs it says its credentials again and marks POSTQUEUE
again, as C's `Curl_connect` does when it looks for a connection anew. A pollset holds eight sockets in place and more on the heap, as C's
`easy_pollset` grows past its own: a setup racing HTTP/3 against TCP waits on up to twice an
address race's six attempts. One that cannot grow fails the wait, `fdset` or `waitfds` for
memory, as C's.

`TCP` traces each send and receive on a transfer's connection, and the PROXY protocol's line,
with what it asked for and what it came to. Through the drive's context (§3.6), it traces an
attempt's socket as `cf-socket.c` does: its opening (`cf_socket_open() -> 0, fd=N`) and local
address after `Trying`; at each check of its connect, `not connected yet on fd=N`, `connected
on fd=N`, or `poll/select error on fd=N` for one that polls in error or hung up; and `destroy` as
its filter goes: after the failure's `connect to … failed` for a failed attempt, and before
`cf_socket_close, fd=N` and the multi's `Curl_multi_will_close` for a socket still open (the
race's losers and its oldest attempt pruned, and a 407's redial). A connection that leaves the
pool traces no `destroy`, as C closes it on its internal handle. With a pollset made while the
connection is set up, the socket's part in it: `adjust_pollset, !connected, POLLOUT fd=N` for
each attempt, and `adjust_pollset, sub-chain, POLLIN fd=N` for the socket a handshake runs over
while its filter is in a chain a parent holds, the race's attempt's or the HTTPS connect filter's
attempt's (`Chain::socket_held_apart`, C's `cf->chain->parent`); merged into the connection's
chain, it says nothing, the filters above putting the socket in. A socket whose
connect fails at once traces its opening, `Immediate connect fail`, its close and the failure,
as C does. The health check's `is_alive` lines are the multi's internal trace's, as C makes
that check on its internal handle. Not traced: the receive
C tries before its first poll in PERFORMING, which the engine does not make; a tunnel's reads
and writes, as C reads a proxy's answer to `CONNECT` a byte at a time from the socket, where
the engine reads what is there. A SOCKS handshake's are traced, each read asking for what the
reply still needs, as C's `socks_recv` does.

`SETUP` traces cf-setup.c's lines as the transfer's step meets the points C passes: `happy
eyeballing to origin|proxy H:P` as the race starts, `added SOCKS filter to H:P`, `added HTTP proxy tunnel filter` and `added HAPROXY filter` as each
handshake starts, `retrying connect` with the try's number as a 407 redials, and `removing
connected setup filter` and `destroy` as the connection is up. `HTTP-PROXY` and `HAPROXY`, setup filters too,
trace their removal and `destroy` with it, and the tunnel's two filters (`HTTP-PROXY`,
`H1-PROXY`) their `destroy` as a redial discards them. The `DNS` and `HAPPY-EYEBALLS` filters,
setup filters as well, go with them in the chain's order (`Chain::going`). No filter says it
was added to a chain, as C's do not since 123c11cbac.
`HTTP-PROXY` says `CONNECT` (`CONNECT-UDP`) under each `[SETUP] connect` line while the tunnel
is to be made, and `installing subfilter for HTTP/x` once the proxy's ALPN, or its type, names
the tunnel's protocol (`http_proxy_cf_connect`). `SOCKS` traces C's filter's lines from the
sans-IO handshake, which keeps C's state (`conn::socks::State`, numbered as `socks_state_t`):
each change of state, as only C's debug build does (the `debug-hooks` feature, without its
source line), the destination it connects to and how it is resolved, the grant, and, in place
of the socket's pollset line, `adjust pollset in|out (N)` while it runs. `H1-PROXY` says
`connect` under `HTTP-PROXY`'s `CONNECT` each call once it is put in, and C's lines of its
state (`multi::state::tunnel::State`, `h1_tunnel_state`): `CONNECT start`, `send`, `receive`
and `response` as each call meets them, each `new tunnel state`, `failed` too as the tunnel up
lets its state go (`cf_tunnel_free`), and what it heeds of the answer, which the parser says
(`proto::http1::tunnel::Traced`): the status, a close, a forwarded challenge, how the body is
framed. The socket's sends and reads under it are traced as the socket's; C reads the answer a
byte at a time, the tunnel a buffer at a time, so their lengths and number differ.

`TIMER` names each of a transfer's timers by C's `expire_id` (`TimerKind::name`) where C arms or
clears it: the leg's limits as it starts, the low-speed check, the rate limits, the next connect
attempt, the wait for a 100 and a line protocol's server's time to answer, each with what is left of its wait read from the clock as it is traced; the race's timer as
its attempt connects and the 100's as it comes, runs out or the body ends. The first timer due
is named as a socket action fires it; a perform fires it silently, as C's does. With the
multi's lines on, each armed timer's `[X] expires in Nus` follows its transfer's pollset line,
the first to fire first (`Deadlines::in_order`). `[X] gives multi timeout in Nms` names the timer
the multi waits for, on its transfer, when nothing is ready (`multi_timeout`, which `wait`, the
timer update and `Multi::timeout_traced`, the shim's `curl_multi_timeout`, call);
`Multi::timeout(&self)` stays untraced for Rust callers.

`HAPPY-EYEBALLS` traces the connect machine's race (C's `cf_ip_ballers_run`), the drive its
steps and the transfer what a drive reports: each attempt as it starts, the first or the next
and its family, the start of the next as the delay runs out, the oldest attempt discarded to keep
the limit, the winner by its place among the attempts running before the losers close, the delay
armed while an address is left, the peer it connected to, and the end of a race with no attempt
left. As C goes back over the running attempts after starting one (`goto evaluate`), the drive
checks them again before the new attempt's socket opens: one connecting then wins without it,
and one failing then goes as it opens. The race's first drive says it is set up (`init ip
ballers for transport N`: 3 for TCP, 5 for QUIC, 6 for a Unix socket). It asks for addresses as
C's run asks its DNS filter, each question traced as `[DNS] get Nth result for HOST:PORT,
family=F, dns=1` (`Curl_conn_dns_get_ai`; the families numbered as Linux's, a Unix socket's
path asked for as family 1 and port 0, no IPv6 asked for it): looking for the next attempt's
(`want to do more`, `check for next AAAA|A address: found|none`, IPv4's asked first unless the
last attempt was IPv4's), whether one is left once the running attempts are checked, and again as
the run ends to arm its timer. A race with none running and no address left looks once more and
finds none before its failure says so.

`DNS` traces the lookup of the name a connection goes to first, from what the connect machine
reports (`Found`, `Unresolved`): the cache looked in, found, missing, stale or holding the
resolver's no; what answered a name it did not have, a shortcut at once or the resolver later as
the reference build's c-ares does; the answer kept, or the no. The queries are named as the IP
version and an address's own family make them; the debug build's `hostip_resolv` line comes with
the `debug-hooks` feature. C's DNS filters' own lines (`multi/state/names.rs`) are traced where
they fall: each `created DNS filter for H:P, transport=T` as the chain is set up, the HTTPS
record's first, then the addresses', and a
SOCKS target resolved here's before its SOCKS filter is added; each `cf_dns_start` as the
first connect reaches it (a Unix socket's with `resolved unix://P`); one `connected filter
chain below` each as the chain is up. The queries are named from the IP version alone; the
transport is the connection's wanted one, 6 for a Unix socket, 5 only where an alternative
service switched the origin to HTTP/3 (`AltSvcSaid::SwitchedToH3`), 4 for TFTP's datagrams,
else 3, HTTP/3 asked for otherwise being the HTTPS connect filter's choice over a TCP
connection. The race's `init ip ballers for transport T` numbers its sockets the same way. A STARTTLS upgrade
(IMAP, POP3, SMTP) says its connect as C's `Curl_conn_connect` does, under `SSL`:
`Curl_conn_connect(block=0) -> R, done=D`, and once
done the `APPCONNECT` time, `Established connection` and the chain `connected`/`reduced to`; a
failure says `filter returned R` and `failed to connect` with the chain. FTP's `AUTH` puts its
TLS in below FTP's filter during the login, which the setup's connect says (`[!FTP][!SSL]`,
then `[!FTP][SSL]`), and the connection is said up once, as the login ends. Each resolve's record
is said as C's are: `[DNS] [N] shutdown async` as the transfer is done, `[DNS] [N] destroy
async` as its filter's chain connects or the handle lets go of it. The pollset's lines say a
resolve's sockets in the set, not as a socket filter's. A SOCKS proxy's destination resolved
here is looked up as C's DNS filter for it, above the setup filter, looks it up: started
(`cf_dns_start`) as the SOCKS handshake first waits, the setup filter then entered again; asked
for its answer each call before the setup filter is entered, its answer marking the name's time
and reported there; and asked for the address as the handshake reaches its RESOLVING state
(`get 0th result`). How many times `resolve incomplete` and its cache lookup are
said depends on when answers arrive, in C as here.

The TLS components, as the reference build traces them on the transfer. `SSL` (the origin's
layer) traces the handshake as it is driven (`cf_connect()`, `ossl_connect, step1|2|3`,
`SSL_connect() -> err=-1, detail=2`, `want recv`, `cf_connect() -> R, done=D`, `ossl_connect,
done`), each read and write its BIO makes on the layer below with the length OpenSSL asked for
(`ossl_bio_cf_in_read(len=5) -> 81, 0`, under the `TCP` line of the same call), each receive
with the caller's length and what OpenSSL still holds (`ossl_recv(len=102400) -> 0, 44
(in_pending=1)`), `configuring OpenSSL's x509 trust store` at the first read, and
`adjust_pollset, POLLIN fd=N` (or `POLLOUT`) while its session waits, connecting or not, above
the socket's own pollset line; an HTTPS proxy's is said twice under an HTTP/1 tunnel, which asks
it again, and once under an HTTP/2 proxy's session, whose own `[H2-PROXY] adjust_pollset,
want_recv=N want_send=N -> 0` goes before it while the socket is waited on. Its first connect checks the versions allowed first
(`ssl_prefs_check`): a newest older than the oldest fails it, `CURL_SSLVERSION_MAX incompatible
with CURL_SSLVERSION`. Without a component, as text lines: `ALPN: curl offers …`, `SSL
connection using …`, `ALPN: server did not agree on a protocol. Uses default.`, the `Server
certificate:` block, the trust anchors, the verification's lines; and the msg callback's
handshake lines (`TLSv1.3 (OUT), TLS handshake, Client hello (1):`) beside the record bytes as
SSL data. `HTTPS-CONNECT`, the filter C puts above SETUP for an `https` origin with ALPN on and
no forwarding proxy (`multi/state/https.rs`), is rendered in the chain with the DNS filter that
asks for the origin's HTTPS-RR above the name's (`[CHAIN][!DNS][!DNS][!HTTPS-CONNECT][!SETUP]`, one
DNS filter for an address) and traces `connect, init`, `HTTPS-RR
not available`, `1st attempt uses h1 from wanted versions`, its `connect -> R, done=D` at the end
of each connect call (after `connect, all attempts failed` for a failure, whose chain C names
truncated at it) and `adjust_pollset -> 0, N socks`. `query ALPN` is traced by the filter a
question of what ALPN agreed is asked of: by `SETUP` as the chain below it is connected, for
HTTP's protocol filters (`Curl_http_setup_filters`), and by `HAPPY-EYEBALLS` or `SOCKS` under a
tunnel's `CONNECT`; the TLS layer adds what it answers (`query ALPN: returning 'http/1.1'`,
`'(nil)'` for none). `SETUP` then says the version it found: `using HTTP/3 (via ALPN)`,
`adding HTTP/2 filter` and `using HTTP/2 (via ALPN)` or `(over clean TCP)`, or `using
HTTP/1.x`; nothing says the version as the first request is sent. Each call of the chain's connect ends with its top filter's
`[DNS] Curl_conn_connect(block=0) -> R, done=D`. `SSLS` traces the session cache's lookups,
additions and takings as C's (§4.9). `SSL-PROXY` traces an HTTPS proxy's TLS layer as `SSL`
traces the origin's, its part of a pollset said once, and twice once a tunnel through it is made
(the tunnel's filter asks it again); a tunnel's filter keeps the ALPN question it is asked, so
the proxy's layer answers only where no tunnel is between it and the filter asked: for the
CONNECT itself, and for a request forwarded to the proxy. The tunnel's answer is read through it a
byte at a time, as C's `recv_CONNECT_resp` reads, each read the socket's. C's `[SHUTDOWN]` lines and a
shutdown's TLS lines are its internal handle's, so on the internal trace (§4.6).

**The race of HTTP/3 against TCP** (`--http3`, `CURL_HTTP_VERSION_3`, or a version an
alternative service prefers; `cf-https-connect.c`'s two ballers). The HTTPS connect filter
chooses its attempts' versions from the transfer's negotiation alone (`https::Choosing`, a pure
function of it, of whether a library speaks HTTP/2, and of whether HTTP/3 may be spoken over the
route: a QUIC library, `Curl_conn_may_http3`, no proxy yet): the first is the preferred version
if allowed, else the first wanted, else the first allowed (`1st attempt uses h3 from preferred
version`); the second, chosen as the origin's record is known, the preferred else the first
wanted other than the first's, neither HTTP/2 nor HTTP/1 after either, as each offers the other.
Why HTTP/3 may not be spoken is said the first time it is weighed. The plan dials QUIC where the
first is HTTP/3, and `start` asserts the first's setup agrees; a first in HTTP/1 takes HTTP/2 from the
wanted versions, so its ALPN offers `http/1.1` alone. HTTP/3 alone (`--http3-only`) is one
attempt and no race. The first's setup is the lease's throughout; the second, made from the
addresses the first resolved, runs beside it in `Race::second` (boxed, as a handle's size is
budgeted). One of the two leads (`Race::lead`): the first, until a second over TCP starts and
leads from then on. Each attempt's machine holds its own handshake, and each is driven the same way, its connect and then its
handshakes (`connect_once`, `handshake_next` and `enter_setup` for an `Attempt`); a failure
of the attempt beside the lead is its own (`https::other_failed`). Either attempt's wait arms the
race's timer for its next attempt; with none left it stays as it was, as C's
`cf_ip_ballers_run` only ever arms it, until the race is won or the transfer ends. The lead is the setup the transfer reports and names its
timeout after (`Connecting::lead`); the other is driven in its turn (`drive_other`), and
nothing is moved between the lease and the race. Each connect call drives, and each pollset lists, the two in their ballers' order, which
`https::other_leads` reads from the first's version: the first before the second. A second
that makes the connection puts it in the lease, which gives back the first's machine to go as
the loser (`ConnLease::adopt`). The second starts as the first fails (`h3
baller failed`), at the soft timeout (half the eyeballs timeout) if the first's peer has sent
nothing (`[HAPPY-EYEBALLS] query connect reply: -1ms`, `has not seen any data after 100ms`),
else at the hard timeout (`inconclusive after 200`), the `ALPN_EYEBALLS` timer armed again for
what is left of it. While the first races, its happy eyeballs filter answers with its QUIC
attempts' first datagram (`cf_ip_ballers_min_reply_ms`); once its first hop is dialed the
filter is connected and the question reaches the socket, which has heard from its peer or not,
untraced: a first through a proxy that answered (a CONNECT-UDP tunnel's `101`) holds the second
to the hard timeout. An attempt that fails while the other runs is let go;
once both fail, the setup fails with the first's failure (`ballers[0].result`). The loser goes
with the HTTPS connect filter at `connected`, its setup's filters with it (`[SETUP] destroy`,
`[HAPPY-EYEBALLS] destroy` and its attempts'); a first that failed lost its attempts as it
failed. Each attempt that fails once dialed is kept, its handshake let go, to go with the
connection, as C keeps a failed baller's chain: the first in `Race::failed`, the second as
`RaceSecond::Kept`, which is `Unstarted`, `Running`, `Kept` or `Gone`; when every attempt has failed, the chain is named
to the HTTPS connect filter and the first of them that connected says the connect time
(`cf_hc_cntrl`), after it. A race given up, failed, timed out or its transfer removed, goes into
`Done` with the lease, and `multi_done` closes its first attempt, then its second, each running
or kept as it failed (the lease's first taken out of the lease as given up), all with the
connection on no transfer's trace (C's `cf_hc_ctx_destroy`, its sockets announced gone), and lets the race's answer go once. The dial, TCP or QUIC, is not the
route's: the plan's goes to the first's setup as the lease is added, the second's setup is made
with its own, each machine holds its (`ConnectMachine::dial`) and the connection records the
winner's (`Conn::dialing`). What depends on it, the socket's filter, the first hop's transport, a
CONNECT-UDP tunnel, is read off a route as one setup dials it (`Dialing`): what is traced of a
socket or a chain, from the leading setup (the first's once a leading second is gone), or from
the connection the winner made. Through an HTTP proxy HTTP/3 goes over the proxy's CONNECT-UDP (§
the CONNECT-UDP tunnel), alone or as the race's first attempt, its second over CONNECT on a
connection of its own; HTTP/3 is weighed there as anywhere, a SOCKS proxy refusing it
(`cf_hc_may_h3`). A tunnel the proxy refuses fails its attempt, not the transfer, and an attempt
that fails once dialed keeps its connection until the race ends, going then with the HTTPS
connect filter, its chain's filters and its socket after the winner's setup filter, as C's failed
baller goes in `cf_hc_ctx_destroy`. Through an HTTP/3 proxy's tunnel the race's attempt is the QUIC connection to
the proxy (§ the HTTP/3 tunnel).

`READ` traces a request's body as C's client readers read it: the reader set as the request is
built (`add buf reader`, `add fread reader`) and each read of it, by the reader C would have, a
buffer, the application's read handler or a mime tree (`cr_buf_read`, `cr_in_read`,
`cr_mime_read` with its special sizes), the line-end conversion and the chunk stage around it
(`cr_lc_read`, `http_chunk`), and `client_read` with the
room the request's buffer had; a body held for a 100 is asked for and gives nothing. The
readers are reset as a request starts and as it ends without error, kept to be rewound when the
next request is to send the body again (a redirect or 417 that asks it, a retry always), and
rewound before that request is issued. A pause the read handler or a tree's part asked for,
lifted, is told to each reader C would stack, by name from the network's side (`unpausing
chunked/cr-exp100/cr-lineconv/cr-in|cr-mime -> 0`, `Curl_creader_unpause`): the slot keeps which
those are, set as HTTP makes the body and let go with the readers, since the lift mostly comes
from a handler while the run is out. How a body starts over is the handler's to trace
(`TransferCx::trace`), as only it knows which of the application's functions it asked: the shim
and the tool say C's `cr_in, rewind via set.seek_func -> N` so.

Outside a transfer the handle's `DebugHandler` is not reached: it takes a `TransferCx`, which a
handle in no transfer has none of. What C traces there (`CURLOPT_COOKIELIST`'s commands, as
they are set, and the calls on a connection a transfer left, `multi::raw`) is handed to a `notes`
closure the caller passes, piece by piece in the transfer's own formatting; the shim sends those
pieces to the debug function, or the STDERR stream, once the handle is no longer borrowed, so the
function may call back into it.

C's `CURLE_AGAIN` has three meanings (would-block, "rebuild the sub-chain", "nothing yet") and
"OK with 0 bytes" means EOF; here they are distinct variants. `NO_CONNECTION_AVAILABLE` is
`Acquired::Wait`, never an `Error`. The core's generated enums (`ErrorKind`, `MultiErrorKind`,
`UrlErrorKind`) hold only the codes the core produces; `gen/errors.py` lists the codes only
libcurl's C API produces (`SHIM_ONLY`) and generates them into the shim's `EasyError`,
`MultiError` and `ShareError`, each beside the core's kind and mapped to C with no wildcard.
Shim-only: `CURLE_AGAIN`, `CURLE_NO_CONNECTION_AVAILABLE` and `CURLE_RECURSIVE_API_CALL`
(`CURLE_UNKNOWN_OPTION` is the core's, for a TELNET option it does not know); every multi code but out of memory, a bad easy handle, an abort by
callback and an unrecoverable poll; and every share code, as the core's share fails only with
its own `InUse` and `OutOfMemory`. TLS's codes stay in `ErrorKind`, which TLS will produce.
The number of `CURLE_AGAIN`, which the core traces (`-> 81`) but never returns, is a generated
constant of the core's.

### 2.6 Easy

```rust
#[derive(Default)]                 // Default allocates nothing
pub struct Easy {
    options: Options,              // typed groups; handlers are Option<Box<dyn …>> inside
    report: TransferReport,        // the current or last transfer's; replaced whole at Init
    private: Option<Box<Private>>, // perform's multi, created on first perform with a waker
                                   // as C's has one, kept after; Private(Box<dyn OwnMulti>)
}
impl Easy {
    pub fn perform(&mut self) -> Result<(), Error>;
    pub fn perform_boxed(self: Box<Self>) -> (Box<Easy>, Result<(), Error>);
    pub fn report(&self) -> &TransferReport;
    pub fn options_mut(&mut self) -> &mut Options;
    pub fn try_clone(&self) -> Result<Easy, OutOfMemory>;   // duphandle: options only
    pub fn reset(&mut self);                                 // keeps `private`, as C
    pub fn reset_in(holder: &impl ResetHolder);              // the same, one kept with settings of the holder's
}
```

`perform` boxes `mem::take(self)`, which leaves an allocation-free default behind, runs
`perform_boxed` on the box and writes the handle back into `*self`. `perform_boxed`, for a
handle already in a box of its own (the tool's, from the moment it makes one):
1. takes `self.private`, or creates it (`Multi::new(MultiKind::HandleOwn, Ids::FromZero)`, two
   `try_box`es: the multi behind its trait object, and the fat pointer, so the field stays one
   word);
2. `multi.add(easy, (), &mut NoEvents)`, then `drive_to_completion`, then `remove`;
3. puts the private multi into the handle and gives back the same box.

The `Multi<NoHost>` is reached only through the crate-private `OwnMulti` trait (run, its pool
and clock, upkeep), whose object only `perform` makes. A program that never calls
`Easy::perform` (libcurl, whose `curl_easy_perform` runs a `Multi<CHost>` of the shim's) thus
compiles no `NoHost` engine: the `Easy` type names none, so its drop glue and its calls on the
kept connections (`recv_raw`, `ws`, `tls_native`, …) instantiate nothing for it. The calls on
the kept connections are the handle's, written once against the pool and clock the trait
hands out, so the trait's object carries no code a program that never makes them would keep.

Connections and DNS persist in the private multi across performs (1512, 3208).
`Multi::add` drops an added `Easy`'s private multi (C's `multi_easy` destruction at
multi.c:495), by `Drop`.

### 2.7 Multi, slots and the transfer

```rust
pub trait Host { type Transfer; type Socket: Copy;         // app values per transfer and per socket
    fn start_url(t: &Self::Transfer) -> Option<SharedUrl>; } // the URL it keeps for one, default none
pub struct NoHost;                                // Host<Transfer = (), Socket = ()>

type Slots<H> = Arena<Box<Slot<H>>, Transfer>; // boxed, as C's rows hold pointers

pub struct Multi<H: Host = NoHost> {
    slots: Slots<H>,
    dirty: RowSet,                   // transfers to run at the next pass
    timers: TimerQueue<Transfer>,    // one entry per slot, reserved at add
    announce: TimerAnnounce,         // what the timer callback was last told (unit 3230)
    notify: NotifyQueue, delivering: bool,
    caches: Caches,                  // the connection pool and the DNS cache
    tls: Option<TlsShared>,          // what the TLS library keeps across its connections
    shutdowns: ShutdownSet,          // the connections saying goodbye, whichever pool they left
    limits: ConnLimits,              // MAXCONNECTS, MAX_HOST_CONNECTIONS, MAX_TOTAL_CONNECTIONS
    pending: PendingQueue,           // the transfers waiting for a connection
    sockets: SocketTable<H::Socket>, // fd → users and what each waits for, told, assigned value
    clock: SharedClock,              // the system's; a test's own under test-util
    net: Box<dyn Net + Send>,
    ipv6_works: bool,                // as the network said once (`Curl_probeipv6`)
    waker: Option<TryArc<Waker>>,
    counts: Tally,
    life: Life,                      // Alive | Dead (a callback returned Abort)
    #[cfg(feature = "debug-hooks")]
    warned: bool,                    // a transfer was told the library is a debug build
}

enum Owner<H: Host> {
    App(H::Transfer),                // what the application gave as it added the transfer
    Internal {                       // the multi's own, for a master's work (§4.8.1)
        master: TransferId,
        probe: Probe,
        host: Option<H::Transfer>,   // what the host made for it; the tool's makes none
    },
}
struct Slot<H: Host> {
    owner: Owner<H>,
    easy: Box<Easy>,                 // options + live report; reachable from contexts
    pause: Pause,                    // reachable while the run is out (§3.6)
    judge_pause: bool,               // its own handler paused while it was out
    speedometer: Speedometer,        // beside the pause, which starts it over
    rate: RateLimits,                // the speed limits' buckets, which the pause starts over
    run: Seat,                       // see below
    mstate: MState,                  // where it is in C's states, for the trace
    readers: Option<Readers>,        // C's readers of the body, for the unpause trace
}
pub(crate) struct Run {              // created at add, dropped at removal
    state: TransferState,
    deadlines: Deadlines,
    url: Vec<u8>,                    // the request's URL read back whole (C's state.url)
    retries: u8,                     // fresh connections tried this transfer (retrycount)
    first: FirstOrigin,              // the first request's origin (state.initial_origin)
    asked: AskedBy,                  // the application, or a push: never retried (set.never_retry)
    method: Method,                  // the method, as a redirect changed it (state.httpreq)
    course: Course,                  // whether a redirect was followed, and one told its own port,
                                     // so that CURLOPT_PORT applies no more (state.allow_port)
    http: follow::Inherited,         // what HTTP's next request takes, HTTP's alone: HTTP/1.0
                                     // seen, Expect refused, the custom method dropped
}
```

A row holds its slot boxed: a slot is most of a kilobyte, and a table starts with C's sixteen
rows, which C's limits on a transfer's memory count as pointers (libtest 500).

The `Easy` is boxed on its own and handed in and out by that box (`Multi::add` takes a
`Box<Easy>`; `Removed` and `AddError` give it back): the C shim keeps a handle's `Easy` in the
same box while it is on its own, so its options and report exist once, wherever the handle is,
and a handle's memory is one `Easy`, not one in the shim's handle and a second in the slot
(libtest 751 adds a thousand handles under a cap). The `Run` lives in the slot, as C's
per-transfer state lives in its `Curl_easy`: one allocation at `add`, not two.

`Slot.run` is a `Seat`, which gives the `Run` only while it is in and whole. It reads as out,
`None`, in two situations, both the middle of a step: while the engine has moved the `Run` out
to run it (a step, or `pause_transfer` telling its connection), and while its HTTP request is
lent to the step of another transfer on its connection (`StepCx::lend_sibling`, §4.4). The
second moves only the request's box (`proto::HttpBox`) and leaves the rest of the `Run` where it
is: a sibling is lent once for each packet read for it, and moving its run out and back for
each would copy it twice a packet. That the request is out of its box is the one fact the
`Seat` reads, so nothing else can reach a run lent this way. For either duration the slot is
reachable only through `EngineRest`, whose methods treat the missing run as "this is the
transfer being stepped". It is not a lifecycle flag: the `Run` exists from `add` to `remove`,
and `TransferState::Init` and `Completed` are its first and last variants.

`Multi` borrows nothing: it owns its `Net` and its caches, so it can move into an
`Easy` or a shim handle.

### 2.8 Handlers

```rust
pub enum Write { Accepted, Pause, Fail, Took(usize) } // Took(n != len) fails, as a short count
pub enum Read { Data(NonZeroUsize), Eof, Pause, Abort } // Data(n > buf.len()) is rejected, not asserted
pub enum ProgressVerdict { Continue, ContinueWithMeter, Abort }
pub trait WriteHandler  { fn write(&self, cx: &mut WriteCx<'_>, body: &[u8]) -> Write; }
pub trait HeaderHandler { fn header(&self, cx: &mut WriteCx<'_>, line: &[u8], o: HeaderOrigin) -> Write; }
pub trait ReadHandler   { fn read(&self, cx: &mut TransferCx<'_>, buf: &mut [u8]) -> Read; }
pub trait DebugHandler  { fn debug(&self, cx: &mut TransferCx<'_>, k: DebugKind, data: &[u8]); }
pub trait ProgressHandler { fn progress(&self, cx: &mut TransferCx<'_>, p: ProgressNow) -> ProgressVerdict; }
pub trait TextSink      { fn write(&self, text: &[u8]); }  // CURLOPT_STDERR; None is the process's
pub trait PrereqHandler { fn prereq(&self, cx: &mut TransferCx<'_>, ends: Option<&Ends>) -> Result<(), Abort>; }
pub trait Rewind        { fn rewind(&self, cx: &mut TransferCx<'_>) -> Result<(), RewindFailed>;
                          fn seek(&self, cx: &mut TransferCx<'_>, offset: u64) -> Result<(), SeekFailed>; } // default CantSeek
pub struct Handler<T: ?Sized>(TryArc<T>);   // Clone shares it; Handler::write(h) etc. make one block of count and handler
pub trait OnSocket<H: Host> { fn socket(&mut self, cx: &mut EventCx<'_, H>, who: SocketFor, s: SocketKey,
                                        what: SocketWhat, assigned: Option<H::Socket>) -> Result<(), Abort>; }
pub trait OnTimer<H: Host>  { fn timer(&mut self, cx: &mut EventCx<'_, H>, t: TimerChange) -> Result<(), Abort>; }
pub trait OnNotify<H: Host> { fn notify(&mut self, cx: &mut NotifyCx<'_, H>, n: Notification); }
pub trait OnPush<H: Host>   { fn push(&mut self, cx: &mut EventCx<'_, H>, offer: &PushOffer<'_>, easy: Box<Easy>) -> Pushed<H>; }
pub trait MultiEvents<H: Host> {         // each receiver asked for anew at each event; None by default
    fn on_socket(&mut self) -> Option<&mut dyn OnSocket<H>>;   // C keeps socket bookkeeping only with socket_cb set
    fn on_timer(&mut self) -> Option<&mut dyn OnTimer<H>>;
    fn on_notify(&mut self) -> Option<&mut dyn OnNotify<H>>;   // C queues notifications only with notify_cb set
    fn on_push(&mut self) -> Option<&mut dyn OnPush<H>>;
}
```

Handlers live in `Options::callbacks` as `Handler<dyn …>`, two words each, the handler in one
block with its count; the debug and trailer handlers, which few transfers set, are a cold group
of their own there (`Callbacks::rare`), so a handle without them carries one pointer for both.
Shared: a copy of the options
(`curl_easy_duphandle`) shares each handler, as C's copies share a callback and its userdata
pointer. So a handler is called through `&self`, and every handler trait is `Send + Sync`: a
copy of a handle sent to another thread calls the same handler, so its state is behind a lock
or an atomic. With that, `Easy` is `Send` (a compile-time assertion holds it), its private
multi too, whose network (and a test's clock) is boxed `Send`; a multi is not `Sync`. The shim's
adapters, which hold a handle's pointer and the application's userdata, are declared `Send +
Sync` on C's contract that one thread at a time uses a handle.

The write and header handlers take a `WriteCx`, a `TransferCx` (which it derefs to) that only
`deliver/give.rs` makes: no other code can call them, so the pause, the cut and the size limit,
applied by its one entry (`give`), hold for every piece of output. RTSP's RTP is output of its own
kind (`OutKind::Rtp`, `Pipeline::rtp`): whole to the interleave handler or in pieces to the write
handler, held in its place among the rest while the application has paused receiving. A handler
that answers it by asking for a pause fails the transfer, as in C's `rtp_client_write`.

`TransferCx` names no `Host`: the handlers live in an `Easy`, which has none. It wraps a
crate-private object-safe trait, `TransferCalls`, which the step context implements for each
`H`. The calls api.c allows a transfer callback that need `H` (a message's owner value, a
socket's assigned value) are offered without the `H` part or not at all.

---

## 3. The multi loop and the transfer state machine

### 3.1 Transfer states

```rust
pub(crate) enum TransferState {
    Init,                              // added, not yet run
    Pending,                           // PENDING: no lease, runs only when its time is up
    Setup,                             // CONNECT from PENDING: let look for a connection again
    Connecting(Connecting),            // holds a lease on a ConnSlot::Connecting
    LoggingIn(LoggingIn),              // CONNECTING too: FTP's filter logs in over the chain below it
    ProtoConnect(Attached),            // PROTOCONNECT: one step, never waited in
    ProtoConnecting(Attached),         // PROTOCONNECTING: the protocol's connect waits
    Do(Attached),                      // DO
    DoResumed(Attached),               // DO still: `file:`'s next piece
    Doing(Attached),                   // DOING: the request's first half waits
    DoingMore(Attached),               // DOING_MORE: its second half waits
    Did(Attached),                     // DID: one step, to Exchanging or, with nothing to exchange, Finish
    Exchanging(Attached),              // PERFORMING
    RateLimiting(Attached),            // RATELIMITING: over a speed limit, waits on its timer
    Finish(Finishing),                 // FINISH: the exchange over, its output handed on, held while paused
    Retry(Attached, RetryCause),       // RETRY: one step, to be made again on a fresh connection
    Done(Done),                        // DONE, FOLLOW or FAILED, by its result and what comes next:
                                       // multi_done pending or awaiting the protocol's answer; holds the lease
    Failed(ErrorKind),                 // FAILED with no connection
    Completed(Completed),              // terminal until remove
}
type Origin = TryArc<Peer>;          // the request's peer, shared with its connection's route
pub(crate) struct Plan { proto: ProtoState, route: NetRoute,  // the leg's route, built in start_leg
                         dial: Dial }                      // the first attempt's, given to its setup
pub(crate) struct Connecting { lease: ConnLease, proto: ProtoState, route: NetRoute,
                               https: Option<HttpsConnect>,       // the HTTPS connect filter
                               race: Option<Box<Race>>,           // HTTP/3 against TCP, its second
                               negotiate: Option<Box<Negotiate>> } // the tunnel's, across a redial
pub(crate) struct Attached { lease: ConnLease, proto: ProtoState, origin: Option<Origin> }
pub(crate) struct Finishing { x: Attached, reached: Reached, next: AfterRequest }
pub(crate) enum RetryCause { Empty, Received, Sent, Http11 }  // nothing came; a receive or DO's send
                                      // failed on a reused connection; HTTP/2 said HTTP/1.1
pub(crate) struct Done { lease: ConnLease, proto: Option<ProtoState>,
                         unconnected: Unconnected,  // what the protocol's end does without `proto`
                         result: Result<(), ErrorKind>, reached: Reached,
                         origin: Option<Origin>, next: AfterRequest,
                         race: Option<Box<Race>>,  // the race it failed in, its attempt out of the lease
                         names: SetupNames,        // the resolves its setup failed beside
                         record: Option<Box<RecordLookup>>,  // the origin's HTTPS record's
                         ending: Ending }
enum Ending { Ahead, Waiting { premature: bool }, Cut }  // multi_done not begun; its protocol's done
                                      // awaits an answer; that wait given up (failed or removed),
                                      // the connection closing
enum Reached { Short, Exchanged }     // Exchanged: the exchange ran to its end
pub(crate) enum AfterRequest { Complete, Nothing, // Nothing: a wildcard download with no more to get
                               Retry(Result<(), ErrorKind>),  // what the protocol's end is told
                               Redirect { location: Vec<u8>, code: u16 },
                               Again,     // the same URL: a challenge answered, or without `Expect:`
                               Unfollowed(Vec<u8>) }  // a place noted, not gone to (FOLLOW_FAKE)
                                                  // the protocol's `exchanged` decides it
pub(crate) struct Completed { outcome: Result<(), ErrorKind> }  // its message: the Tally's
```

The pending queue (`multi/pending.rs`, C's `multi->pending`) holds, by row, the id of each
transfer in `Pending`, with a bitset of its rows to walk them a word at a time and the row last
let out (`last_pending_mid`). Room is reserved as a transfer is added, so starting to wait
allocates nothing. An entry is reached only by the full `TransferId` it went in with. A
transfer goes in as its setup finds no room, and comes out as it is let out, as its own step
finds its time up, as it is removed (before the look its removal makes, multi.c:860 and 867),
and as a dead multi fails it. Letting one out takes the first row after the one let out last,
or else the first row; a look that finds none after starts the next from the first row too
(`multi_schedule_pending`). Insertion order does not matter: the order is C's, by row.

A transfer let out keeps nothing of what it was to be: `leg::set_out_again` plans it anew from
the URL it asked for and its options as they are then, through the code that planned it first
(`leg::set_out`), as C runs `Curl_connect` again. What the application changed while it waited
(a login, a proxy, an IP version, how far TLS is asked for) is what it goes by, and a new option
needs nothing said here. The route is built once per look and kept by `Connecting`, which reads
its destination and target from it.

**The protocol decides what follows an exchange; the engine carries it out.** When an exchange
is complete, the engine asks the protocol (`ProtoState::exchanged`), which answers with the
`AfterRequest` to go through `Finish` with; `Unfollowed(location)` is a `Location:` the engine
keeps where it would have led (FOLLOW_FAKE, generic in C's multi.c too), noted in FOLLOW.
HTTP's answer holds everything HTTP-specific: a 417 or an answerable 401/407 made again as a
`Follow` to the request's own URL, the challenges applied to `Easy::auth` and the report, a
redirect followed (§6.4); every other protocol completes. It is asked at the exchange's end,
before `multi_done`, as C's http.c sets `req.newurl` while it reads the head: the progress
callback sees the report already updated, and a failure in deciding fails the request with it.
What the end of a request another follows comes to, an abort at its last pass among them, is let
go (`Done::goes_on`): the next is made all the same, as C's is (`(void)multi_done`). A retry is
the engine's own (`should_retry`, asked once, before the protocol is asked, then `retry_request`
in RETRY, which a callback may run ahead of),
and the protocol's `done` is told the `AfterRequest` only to leave out "Empty reply" for a retry. The engine keeps the generic
follow mechanics of C's multi.c: the redirect limit, counting and resolving the location, the
port's leave, rewinding the body, "Issue another request", and starting the next leg
(`follow_leg`, `retry_leg`, `next_leg`); what a redirect changes of the next request is the
protocol's (`ProtoState::redirected`). The leg's `Plan` is built from where it leads.

**A speed limit is a state of its own** (`RateLimiting`, C's RATELIMITING), not a flag on
`Exchanging`. `Exchanging` asks the limits (`mspeed_check`) before its step and after one that
leaves the request going: over either, it moves to `RateLimiting`, its `TooFast` timer armed for
the wait and its run in the next pass called off; under them, the timer is armed for the next
tokens. `RateLimiting` waits on that timer, and to read on a connection kept up meanwhile, as
its session and layers adjust that (`mstate_ratelimit_pollset`); at each wake it fails at the
time limit, takes the progress and low-speed check, and goes back to `Exchanging` at once once
the limits allow. Still over them, it keeps its connection up (`Curl_conn_do_maintenance`,
`ProtoState::maintain`): an HTTP/3 session over ngtcp2 and an HTTP/3 proxy's layer, the ones
that answer `LayerQuery::Maintained`, read what came and send what they hold, their timer set
again (`cf_ngtcp2_cmn_maintenance`); every other layer passes the call down. A failure there
ends the transfer as the progress check's does. Such a transfer is never run again for what
its connection holds (`input_polled` passes it over), or it would spin. C's state changes inside `mspeed_check`, so the move to RATELIMITING and
back is traced there, before the timer is armed, among its `[RLIMIT]` lines.

**A transfer runs as legs.** Init runs C's pretransfer once (the report restarted, `Starts::op`,
the option's URL parsed) and `start_leg` for the first request: `Starts::single`, the limits
armed (every list option, as the shim copies each `curl_slist` option as it is set, as C's is,
is held by value; a list's lines are shared, never changed in place, by a handle's copies and
the handles given one list), the URL read back into `Run::url`, the protocol with its
credentials, POSTQUEUE, and a connection.
`Curl_retry_request` is the engine's: a request that got nothing back over a reused connection
(`ProtoState::retryable`: HTTP with no head line and no body byte; a line protocol with no reply
byte read for the request, C's `headerbytecount`, and no body byte, that wants a body and has not
read it whole, C's `!no_body && !done`; RTSP when it wants a body, is no receive and was not
ended by the connection's close, a reset leaving it open), at the end of the exchange, on a
receive error, or on a send error at DO, goes to `Retry`, whose step closes the connection and
ends the request (`Done { next: Retry(told) }`), whose result is not failed by the protocol's
`done` (C's `(void)multi_done`); the protocol's `done` then says no "Empty reply" (C's
`conn->bits.retry`), and a request not sent tells it so, as it has no answer to await. The step
parses `Run::url` again. For HTTP, whose `follow` makes the next request (`ProtoState::follows`), it traces "Issue
another request to this URL", counts a new request in the header store, marks REDIRECT, clears
the expected sizes and starts the next leg; any other protocol's next leg starts at once, its
readers' reset traced as one a rewind waits on (`multi_follow` with no `follow`). The fifth
retry of a transfer fails it with SendError.

- **The lease is released in exactly one place**: the `Done` step runs C's `multi_done` order —
  protocol `done` if past PROTOCONNECT, `pgrs_done` if past CONNECTING, then
  `pool.release(lease, verdict)` — and goes to `Completed`. Because `Done` owns the lease until
  that last step, a connection can never return to the pool before the protocol has finished
  with it. A protocol's `done` may await its last answer (`proto::Finish::Waiting`), as IMAP's
  after a FETCH or an APPEND, and SMTP's after a mail's body, which C reads blocking
  (`imap_block_statemach`, `smtp_block_statemach`): the `Done` step
  then rests, `Ending::Waiting`, its head (the "multi_done" line, the premature verdict) run
  once, in the state its end began in, waiting for what the protocol's `waits(Waiting::Done)` and `due` say, and each wake
  runs `finishing` until it is over; no progress pass follows its steps, as none follows C's
  call. A failure meanwhile (a dead multi) or a removal gives the wait up (`Ending::Cut`), the
  connection closed. The others of the multi go on meanwhile, where C's wait stalls them
  (DIVERGENCE.md). Output still held at `Done` is that of a failed request and is dropped with the
  protocol; a request that succeeds reaches `Done` only through `Finish`, with nothing held (§3.2).
- **Every failure goes to C's FAILED, by one function.** `TransferState::fail(self, err)` picks
  the variant: `Failed(err)` without a connection (Init's setup, a wait for room), else `Done {
  result: Err(..) }`, whose step judges it before ending it (`failed`, C's
  `mstate_process_failed`). It goes by the state before FAILED: one made from DO to before DID
  takes the times it skipped; a connection past DO is in no known state and is marked
  (`Conn::stream_close`, nothing on one that multiplexes), one whose time ran out not trusted at
  all, and FTP's past DO is left to its own end, its data connection being what failed. The end
  is premature, what C passes `multi_done`, for time run out and for a failure before DO; an
  application's own abort or refusal makes it so too (`is_premature`). An abort at the
  request's last progress call, its exchange over, does not: the connection is kept, as C keeps
  it. A connection never made
  has its protocol's end all the same (`Unconnected`): a mail protocol says so and marks it, SSH
  has a last progress pass made. A transfer already in `Failed`, `Done` with a failure or
  `Completed` keeps its result, as `multi_done` runs once. A dead multi's transfers fail the same
  way, ahead of their step.
- **`abandon` is `remove`'s premature end**: past connecting, a last progress pass
  (`Curl_pgrsDone`) with a watch of the connection's TLS objects lent, then the stream let go, a
  connection past DO marked (`close_past_do`).
- **`completed` is the one exit hook** (`mstate_process_completed`): the total time, the deadlines
  cleared, the message and EASY_DONE queued, and MSGSENT, once for a transfer however many
  requests it made.
- **A pushed transfer starts in `Exchanging`** (`start_pushed`), given its lease and its
  request on the promised stream, owned by what the application's `MultiEvents::push` gave
  (§4.4). What can fail in its start comes last, so one that cannot start is set up as a
  started transfer; its slot is marked `discard`, and the parent's `run_single` takes it out
  as the step ends (`discard_unstarted`), before anything else runs it.

### 3.2 Per-request substates

Before its request is made, a protocol answers `proto::Phases` (`proto/mod.rs`), one trait
with no defaults that each protocol's state implements and `ProtoState` dispatches over:
`connect` (C's `connect_it`, then `connecting`) answers `Connect { Done(ConnReady), Waiting }`,
where `ConnReady` (`proto/ready.rs`, a leaf module so no protocol can make one but through its
constructors) is the proof the connection is logged in, or named as going without a login:
from SASL's `Authenticated`, from a clear login the server took (`accepted`), or
`no_login()` for a protocol that logs in at no connect of its own and `without_login(Skipped)`
for one that goes without as C lets it (nothing to log in with, no login offered, IMAP's
`PREAUTH`). A login's machine keeps its proof on the connection's state from the login's end
until `Connect::once_logged_in` takes it as the machine stops. `make` is
asked in a `DoPhase { Do, Doing, More }` and answers the phase it goes on in
(`DoStep { Did, Doing, More, Piece }`), and `waits(Waiting, line)` is the pollset of each waiting
phase, `Waiting::c_default` C's (IN while connecting, OUT while making the request, nothing in
DONE, where C blocks). `line` is what the protocol keeps on the connection, read when asked:
a request keeps no copy of its back and forth's or its session's wait, nor does `interest`,
which is given it too. What every network protocol's request holds, its peer, its pipeline and
its credentials, is `proto::base::RequestBase`, from which `ProtoState` answers `network`,
`scheme`, `pipeline_mut` and `holds_output`; `file:` and the test protocols have no peer and answer
for themselves. `secured` and `sends_datagrams` read the request's `Scheme`. `ProtoState::done` answers a `Finish { Done(result), Waiting }`, and
`finishing` reads on what it awaits (§3.1). HTTP and
`file:` connect at once and make their request in DO; `script:` reads its phases from the
script's first pieces. A request's substates belong to its protocol, inside `ProtoState`; the engine sees only
`ProtoStep { Done, Blocked, AtReadLimit }` from a step and asks whether output is held. The HTTP driver
(`proto/http.rs`) keeps the head being sent (`out`, `sent`), the response's `Stage { Head,
Body(Body), Done }`, with `Body` the framing decided once at the end of the head (length,
chunked, until close), and whether the response is interim. Each C flag is a variant there:
`k->header` is `Stage::Head`, `download_done` is `Stage::Done`, and `chunk`, `ignore_cl`,
`http_bodyless`, `size`/`maxdownload` are the `Body` and the pipeline's `Expect`. The send side
is the send buffer with what of it has gone, and beside it one enum for where sending stands:

```rust
enum Sending { Idle /* before DO */, Head { left: NonZeroUsize, then: AfterHead },
               HeadSent, AwaitingContinue(Instant), Body(Reading), Done, Aborted }
enum AfterHead { Continue /* held for a 100 */, Body(Reading) }
struct Reading { eos_read: bool, announced: bool /* the head said Expect: 100-continue */,
                 eos_sent: bool }
```

C's `sendbuf_hds_len` is `Head`'s `left`, `eos_read` and `eos_sent` are `Reading`'s, `upload_done` is `Done` or
`Aborted`, `upload_aborted` is `Aborted`, and `cr_exp100`'s states are `AfterHead::Continue`
and `HeadSent` (`EXP100_SENDING_REQUEST`, before and after the head has gone),
`AwaitingContinue` and a `Reading` that is `announced` (`EXP100_SEND_DATA`;
`http_exp100_is_selected` is any of them). A body held for a 100 is
never read behind the head, so it cannot be held and read at once; a 100 or an error response
that lets the body go on turns either holding state into a `Reading`. Nothing in it is
HTTP/1's framing: HTTP/2 keeps one per stream. Whether the connection is used again is not
part of it: the request's own decision (`streamclose`, `closing`; on a multiplexed connection
the stream's alone), what the response's head
says (`Connection: close`, a body read until the connection closes) and what its body showed
(more than expected, or any where none was) stay separate sources, read together at the
request's end, with, on HTTP/1, whether `Sending` reached `Done`: one `Aborted` or short of it
left the body it announced owed.
The request is over when its response is and nothing more of it is to send.

A step reads first, until the socket has nothing, the response is over or receiving pauses, and
at most eleven times (`sendrecv_dl`'s `maxloops`), then sends what is left with at most one more
buffer of the body (`Curl_sendrecv`), so a response that comes while the body goes is heard
within a buffer. A response that ends on a connection that is to close stops the sending, as
the server may close it now ("we are done reading and this is set to close, stop send"), and
the connection's end stops it too (`Curl_req_stop_send_recv`): either is `Sending::Aborted`, a
body waiting for a 100 included, with nothing more sent. A step that stops at the eleventh read says `ProtoStep::AtReadLimit`, and the engine,
past the step's timeout and progress checks, marks the transfer dirty (`Curl_multi_mark_dirty`):
it runs in the next pass without waiting on its socket, and the multi's timeout is 0 until then.
A peer that sends faster than it is read thus cannot keep a pass from ending, so the time limits,
the progress handler and the other transfers get their turn as in C. Work below the step that
cuts its own loop short marks its transfer the same way: `StepCx::mark_dirty`, or
`ForTransfer::mark_dirty` from a layer, as libssh2's SFTP listing does every 1000 entries and the
HTTP/2 proxy's read once it has taken in 16 KiB before its tunnel is established, the tunnel's
window after. An HTTP/2 transfer that reads the server's SETTINGS while it sends marks itself so
too, as they may open its stream's window with no WINDOW_UPDATE (`on_frame_recv`). C's other exits from that
loop: a receive limit spent ends the step without a dirty mark, the engine then waiting for
the limit's timer (§5.3), and bytes held where a poll cannot see them, which run the transfer
again (`data_pending`, §4.3: what a layer holds, as TLS holds decrypted bytes or says, as
OpenSSL's `input_pending` does, that a read may give some, or the stream's `rx`). That mark is
made as the transfer's pollset is, when the multi waits, lists its sockets or tells the socket
callback (`Curl_multi_pollset`'s `multi_adjust_pollset`), for any state from PROTOCONNECT to
PERFORMING, not as a step ends. One that asks for another request, by a location to
follow or for credentials, weighs what of the body is left (`http_perhapsrewind`, in the head
parser, fed an `Unsent` with each piece): 2000 bytes or more, or an unknown amount, and the
connection closes rather than carry it, the response ending at its head; less, and it goes to be
dropped on a connection kept.

The pipeline and the done gate belong to the engine. Each protocol owns a `Pipeline`
(accounting, the write handlers, held output) and drives it. The engine moves `Exchanging` to
`Finish` when the protocol says `Done`, and on from there only once receiving is neither paused
nor resumed with output yet to hand on; it then tells the writers the output is over
(`Pipeline::done`, C's `Curl_xfer_write_done`), which nothing else does. So a protocol cannot
end a request whose output is still held, whatever it does with its own stages, and a request
that failed says no end of its output.

Which ways a request moves bytes (C's `req.io_flags`) is `Directions`, never stored: it is
derived from the protocol's state where a pause is judged (`TransferState::directions`), none
before DID and none from Finish on (§3.6).

### 3.3 Transitions

| From | To | Condition and work (C's order) |
|---|---|---|
| Init | Exchanging setup | pretransfer: `Starts::op`, fresh `TransferReport` (header store empties), cookies and resolve list; on failure `fail` → Failed |
| (setup) | Connecting / Exchanging / Pending | `Starts::single`; arm Total and Connect; `pool.acquire(route)` → `Connecting(lease)`, `Ready(lease)` (reused or `file:`), or `Wait`; a connection joined while another transfer is on it (`Pool::joined`, C's `attached_xfers > 1`) goes to ProtoConnect at once, its ends set, where one reused with none on it goes through Connecting |
| Pending | Setup | `schedule_pending` (one per call, the pending queue's next, marked dirty): after a connection is given back, as a new connection is made, when a transfer is removed, when a woken one fails, when a connection of the multi's changed (§3.5), and in DID over one that multiplexes; or its own step finding its time up ("PENDING handle timeout", after the timeout's failure is traced once) |
| Setup | Connecting / Pending / Failed | the search again, as from setup; past its time (connect limit too), fails with the timeout traced a second time |
| Connecting | ProtoConnect | the slot became `Open`; not advanced while `recv != Running` |
| ProtoConnect | Do / ProtoConnecting / Done | over a reused connection, Do at once; else, for a protocol that logs in here (`ProtoState::logs_in`), the prereq callback (FTP's, which logs in within Connecting, was called there), and `ProtoState::connect` (`Connect::Done(ConnReady)` or `Waiting`); a failure is premature |
| ProtoConnecting | Do / ProtoConnecting / Done | `connect` again, a pass each while `Waiting`; the connect limit judged after the step (§3.4), from STARTSINGLE (C's `Curl_is_connecting`), "Operation timed out …", the connection left as it is |
| Do | DoResumed / Doing / DoingMore / Did / Done | prereq callback unless it heard before the login (`Attached::prereq`; DIVERGENCE.md), then `ProtoState::make(DoPhase::Do)`: `DoStep::Did` made the request, `Doing` or `More` go on in that phase in the same pass, `Piece` (`file:`'s each piece read or written, C's one call: the step goes to DoResumed, which makes the next piece with no progress pass, no time check and no prereq, so the drive's clock read times each piece); DID entry marks PRETRANSFER as DID's step runs (+POSTTRANSFER if nothing to send); a failure is Done, not premature; a send that failed over a reused connection is Retry |
| Doing / DoingMore | Did / Doing / DoingMore / Done | `make(DoPhase::Doing / More)`, a pass each while it stays; DOING_MORE's `Doing` is DOMORE_GOBACK; a failure is Done, not premature; past the transfer's time, cut short with the connection closed (C's `mstate > MSTATE_DO`) |
| Did | Exchanging / Finish | past its time, fails (C's loop-top `mstate_handle_timeout`; `file:` writes its whole upload first); Finish at once if the protocol exchanges nothing more (`file:`, C's DID without sockets); an HTTP-family protocol yields once when more than one transfer is alive (C returns CURLM_OK there) |
| Exchanging | Finish / Retry | request complete, `next` what the protocol says follows; or nothing came over a reused connection, a receive failed there, or HTTP/1.1 is required |
| Finish | Done | past its time, fails; the output held is handed on, rests while receiving is paused, then the writers are told it is over |
| Retry | (leg) / Done | the retry counted and its connection closed, then `multi_done` and the next leg; the fifth fails |
| connected | Done(Err) | progress callback abort |
| any live | Done(Err) / Failed | an error, a timeout, or a dead multi (AbortedByCallback) |
| Failed | Completed | `multi_done`'s line alone |
| Done | (leg) / Completed / Done | `Unfollowed` writes `report.redirect_url` first; `multi_done`'s order; Follow starts the next leg, past its time at CONNECT failing there; rests while the protocol's `done` awaits its answer |
| Completed, message unread | Completed, message read | `info_read`, the drive to its end, `remove` |

Each step but INIT's first checks the transfer's time, ahead of the state's work, as C's loop
does at the top of each pass (`mstate_handle_timeout`); `PassCheck::of` names every state, so
that none can be added without saying how it is checked. CONNECT (Setup, and a leg's start
within its step) counts the connect limit too; CONNECTING fails as the setup's handshake says
it; PROTOCONNECT to FINISH fail "Operation
timed out …", the connection closed past DO. Unchecked: PENDING (its timer), DO's later
pieces, a protocol that times its own DOING, and a request whose end has begun, each within
one call of C's.

"Setup" is not a resting state: C's SETUP and CONNECT always run in the same pass, so they are
one step that produces `Connecting`, or `ProtoConnect` for a protocol without a network, or
`Pending` when the connection limits leave no room ("No more connections allowed to host",
"No connections available, total of N reached."). A `Pending` transfer is not run with the
others: its step does nothing until its time is up.

Setup parses the URL as `parseurlandfillconn` does: with the URL rules, guessing a scheme, and
accepting one libcurl does not know (the protocol lookup refuses it next). A default protocol is
given to a URL that has no scheme of its own; for `file` the scheme is looked for before parsing,
since a bare path is no URL.

Timeout errors come from one function on the state, producing C's texts: in `Connecting`,
"Resolving timed out after N milliseconds" or "Connection timed out after N milliseconds";
elsewhere "Operation timed out after N milliseconds with X out of Y bytes received". A race
that finds the time up with none of its attempts connected says it itself, "Connection
timeout after N ms", then "Failed to connect to H:P after N ms: Timeout was reached"
(`cf_ip_ballers_run`, `is_connected`). A setup
that fails or times out with its first hop connected keeps what is known of it, as
`Curl_conn_report_failed` does: the connection's ends (`CURLINFO_PRIMARY_IP` and the rest) and
`TIMER_CONNECT` at the moment TCP connected, so a TLS handshake cut short still reports them
(5029); attempts still racing report nothing.

### 3.4 Deadlines and timers

```rust
pub(crate) struct Deadlines {
    at: [Option<Instant>; TimerKind::COUNT],      // C's per-transfer expire list
    derived: Option<Derived>,                     // the state's own wait, and whether it has fired
}
pub(crate) struct TimeLimits { total: Option<TimeLimit>, connect: Option<TimeLimit> }  // the options', as asked
pub(crate) enum TimerKind { Total, Connect, Proto, AsyncName, Eyeballs, SpeedCheck,
                            TooFast, Quic, FtpAccept, AlpnEyeballs, Shutdown, ServerResponse }
impl Deadlines {
    fn start_leg(&mut self, now: Instant, limits: TimeLimits);  // SETUP: arms Total and Connect
    fn arm_in(&mut self, kind: TimerKind, now: Instant, wait: Duration);  // a wait from now
    fn arm_at(&mut self, kind: TimerKind, now: Instant, at: Instant);     // an instant already set
    fn arm_no_later(&mut self, kind: TimerKind, now: Instant, wait: Duration) -> Option<Instant>;  // unless sooner already
    fn follow(&mut self, now: Instant, due: Option<(TimerKind, Instant)>);  // the state's wait
    fn clear(&mut self, kind: TimerKind); fn clear_all(&mut self);
    fn wake_at(&self) -> Option<Instant>;                  // earliest armed timer
    fn expire(&mut self, now: Instant);                    // an expiry pass consumed them
}
impl TimeLimits {
    fn time_left(self, starts: Starts, now: Instant, phase: Phase) -> TimeLeft;  // timeleft_now_ms
}
// StepCx::time_limits() reads them from the options; StepCx::time_left_in(now, phase) asks.
pub(crate) struct Starts { op: Instant, single: Instant }  // in Timings: TIMER_STARTOP, _STARTSINGLE
```

- **A wait counts from the clock reading it was found by**, not from another taken since or the
  step's start (`Curl_expire_set`'s `pnow`): a timer armed from an earlier one fires before
  whoever waits agrees that it is time.
- **A wait a state gives fires once.** `TransferState::due` says when the wait of a protocol's
  state is over, and `follow` arms its timer after each step: for that instant itself, as one cut
  to whole milliseconds would fire before the state agrees and be spent, and not again once it
  has fired, as a transfer that stays in the state, paused, would be woken without end.
- **The C behaviour is ported**: `start_leg` arms `Total` and `Connect` from the leg's start
  (C arms EXPIRE_TIMEOUT and EXPIRE_CONNECTTIMEOUT at every SETUP, `mstate_process_setup`), and
  `time_left` judges the total limit from `Starts::op` and the connect limit (300 s when unset)
  from `Starts::single` (connect.c:70), in C's whole-millisecond arithmetic, where a limit
  reached exactly counts as passed by 1 ms. The connect timer is armed at every leg, with the
  300 s default when no limit is set, as in C. A timer stays armed after its instant until an expiry pass consumes it
  (`add_next_timeout`), so a timer armed in the past still wakes the transfer at once. The N
  in the error text follows C's two checks: the multi-level check reports the time since
  `Starts::single` while connecting and since `Starts::op` after (multi.c:1820), the check at the
  end of a receive/send pass always since `Starts::single` (transfer.c:382-393).
- **The connect limit is judged once the step has looked at the connection**: a step checks
  only the overall limit as it starts (`StepCx::total_left_at`, C's
  `Curl_timeleft_total_now_ms`), so that a connection that came up while the application did
  not run the transfer is taken, however late. The connect limit is judged by the race after
  it polls its attempts, and after the step (`connect_limit_after_step`, on the clock read
  then) for a transfer that waits still connecting: its setup, its protocol's connect, a
  request still connecting past DO, or a connect of the request's own. Not while the step
  runs again at once or a connection of the multi's changed (C's `CURLM_CALL_MULTI_PERFORM`
  and `multi_ischanged`). SETUP and PENDING, where no connect is under way, check both limits
  as they start.
- **A WebSocket is still connecting until its 101**: past DO, a request whose switch no 101
  has taken up yet (`ProtoState::still_connecting`, C's `state.still_connecting`) is timed in
  `Phase::Connecting`, its connect limit from `Starts::single` and its error's N since then.
  One that only connects never asks, and is not.
- **A connect past DO counts the connect limit from its own start**: while an FTP data
  connection is not made, `time_left` takes `Phase::SecondConnecting` with the instant it
  started (C's `connect_start_ms`, connect.c:141), so the multi's check sees the connect limit
  as well as the total. The wait for that connection after the server said it moves the data,
  where C blocks (`ftp_initiate_transfer`), is FTP's own: it is left out of the multi's check
  (`times_itself`), wakes at the limit through its `due`, and fails "connect timeout".
  The wait for the server to connect to a port offered is the accept's (`cf_tcp_accept_timeleft`):
  it ends with 12 at the accept timeout, or at the connect limit counted from the listen whenever
  that has less left than the whole accept timeout, as the step looks at it, ahead of the multi's
  check after it. The server's answers read meanwhile, and in DONE, count the connect limit from
  the data connection's start too (`drive::ResponseLimit`, C's `Curl_pp_state_timeleft_ms`), so
  the `ServerResponse` timer wakes the wait at that limit. That start outlives a data connection
  given up unmade, for the rest of the request (`FtpRequest::second_connecting`); C keeps it on
  the connection (DIVERGENCE.md). The `Connect` timer, armed at the leg's start, fires before
  that limit: fired with the data connection still being made, it is armed again for the rest
  as the step ends (`rearm_connect_limit`), which C does not (`DIVERGENCE.md`, "Waits C puts
  off").
- `MultiPending` is not a kind: C declares EXPIRE_MULTI_PENDING (urldata.h:498) and never arms
  it.
- `Proto` is HTTP's wait for a 100 (EXPIRE_100_TIMEOUT): never stored apart from the
  protocol's state, it is derived after every step from `TransferState::due`, as `Directions`
  is, and armed or cleared there.
- `ServerResponse` (EXPIRE_SERVER_RESPONSE) is a line protocol's server's time to answer: each
  time `pingpong::drive::timed` drives the back and forth it sets it for what is left
  (`StepCx::server_response_in`, traced `set for` as C's `Curl_pp_statemach` does), armed as the
  step ends. Like C's it is never cleared: it lasts until it fires or the transfer completes, so
  a POP3 body's PERFORMING still lists it and COMPLETED says `[TIMEOUT] all cleared`. A DONE
  awaiting its answer, where C blocks and arms nothing, is woken by it at its poll's end.
- `FtpAccept` (EXPIRE_FTP_ACCEPT) is FTP's wait for the server to connect to the port it was
  offered (`CURLOPT_ACCEPTTIMEOUT_MS`, 60 s by default): derived from the protocol's state as
  `Proto` is (`ProtoState::due_timer`), apart from `ServerResponse`, which each step arms
  again. It fires once, as C's does: a wait that goes on past it is dropped from the state.
- `AlpnEyeballs` (EXPIRE_ALPN_EYEBALLS, half the happy eyeballs delay, 100 ms by default) is
  armed as the HTTPS connect filter's attempt starts while its ballers are not complete: with a
  second baller (the race of HTTP/3 against TCP, §2.5), or with the origin's HTTPS-RR answer still
  to come. With one baller that is a host name whose HTTPS-RR is not known as the attempt starts (`localhost`, which 758
  uses, or a name `CURLOPT_RESOLVE` gives, which answers the addresses only); never an address,
  which asks for none, nor a name whose answer is cached. Once armed it is not cleared when the
  attempt wins: it stays in the transfer's pollset lines until `[TIMEOUT] all cleared` at
  COMPLETED. Without DoH or c-ares, and without the threaded resolver, the engine resolves no
  HTTPS-RR, and has the answer the
  reference build's resolver gives a name without one: it looks for the record in the DNS cache
  as the setup's first connect starts, as C's does (`queries=HTTPS -> 0 not found`, `hostip_resolv
  started -> 81`), and at the setup's next connect has the answer, none, as C's local resolver
  gives it before the attempt is looked at again, keeping it in the cache (`cache negative name
  resolve for H:P type=HTTPS`). As C's `Curl_resolv_take_result` does, it looks in the cache again
  as the resolve starts and as the answer is taken, each a use of a share's names; one kept
  meanwhile by another transfer is not kept again (`Hostname 'H' was found in DNS cache`). The
  same holds for the addresses: each look for a resolve's answer (`Pending::take`) looks in the
  cache first, and an answer another transfer kept meanwhile ends this one's resolve, its record
  told so (`[N] shutdown async`); a name kept as not existing fails it, after the cache's own
  lines, as C's `Curl_async_failed` says (`Could not resolve host: H`, then the filter's
  `[Q] error resolving: 6`). A later setup for the name finds it (`Hostname H was found in DNS
  cache`, `HTTPS-RR H:P: -`) and arms nothing. The threaded resolver is asked for the record and
  never answers, as in C's threaded build: the setup looks in the cache once more as the resolve
  starts, then goes on without the record and keeps nothing of it, each attempt it chooses saying
  `HTTPS-RR not available`, and the timer is not armed for it.
- `Shutdown`: the shutdown set's deadline is the multi's, not a transfer's: C arms EXPIRE_SHUTDOWN on its internal
  handle for the earliest deadline of the connections shutting down (cshutdn.c:359–367). Built:
  the `ShutdownSet` keeps it as one `Option<Instant>` of its own beside the `TimerQueue`, not a
  row in it (a row would need a transfer's slot). Only a pass of the set arms it, at the least
  time left of its connections, replacing what was armed, as `Curl_expire` does; a connection
  joining arms nothing. `due`, `multi_timeout` and the timer announcement take the earlier of
  it and the queue's head; once past, it marks the set dirty as an expired transfer is. Nothing
  traces it, as C's internal handle has no debug function.
  A transfer's own `Shutdown` timer is for its second connection, FTP's data connection, whose
  shutdown it drives itself (`Curl_cshutdn_cfchain_try_once`): each try that is not done asks,
  through `SideDue`, for what is left of a connection shutdown's 2 s counted from the first,
  armed at the step's end unless it fires sooner (`arm_no_later`); a try once that is out says
  "shutdown timeout" and fails with `OperationTimedout`, which an upload's send ignores and a
  download's read returns, as C's FTP filter's do.
- **`TimerQueue`** is an indexed binary min-heap with one entry per transfer, holding
  `deadlines.wake_at()` of that transfer, keyed by its `Key` with the position index by row.
  Capacity is reserved at `add`, and `update(key, Option<Instant>)` is O(log n) with no
  allocation. Transfers due at the same instant come out in the order they were queued, as from
  C's splay tree; an update to an unchanged instant keeps the transfer's place. C instead
  re-queues a transfer whose first timer is re-armed or cleared even when its earliest instant
  stays the same, which only reorders transfers due in the same microsecond. It is an index over
  `Deadlines`, rewritten after each step of that transfer, never consulted for "is it late".
  Unit 1309's due order (from test1309's expected output) ports against it.
- **`TimerAnnounce`** owns the unit 3230 dedupe, in the core because Rust users of
  `socket_action` need the same contract: call the timer callback only on a change (clear after
  set, set after none, different absolute expiry), 0 ms whenever a dirty transfer is in process
  (re-announced at each new instant, as C compares the time of the check), and
  `socket_action(Timeout)` forgets the last value so it is re-announced. Waits are rounded up to
  whole milliseconds and capped at `INT_MAX`. A callback `Abort` makes the multi `Dead`.

### 3.5 The pass

```rust
impl<H: Host> Multi<H> {
    pub fn new(kind: MultiKind, ids: Ids) -> Result<Self, OutOfMemory>;   // §2.3
    pub fn add(&mut self, easy: Easy, owner: H::Transfer, ev: &mut dyn MultiEvents<H>)
        -> Result<TransferId, AddError>;          // AddError hands the Easy back
    pub fn remove(&mut self, id: TransferId, ev: &mut dyn MultiEvents<H>)
        -> Option<Removed<H>>;     // None: not in this multi; Removed { easy, owner, status }
    pub fn perform(&mut self, ev: &mut dyn MultiEvents<H>) -> Result<Running, MultiError>;
    pub fn socket_action(&mut self, what: SocketEvent, ev: &mut dyn MultiEvents<H>)
        -> Result<Running, MultiError>;
    pub fn socket_all(&mut self, ev: &mut dyn MultiEvents<H>) -> Result<Running, MultiError>;
    pub fn pause(&mut self, id: TransferId, p: PauseRequest, ev: &mut dyn MultiEvents<H>)
        -> Result<(), Error>;
    pub fn info_read(&mut self) -> Option<Message<'_, H>>;   // lowest slot first
    pub fn timeout(&self) -> Option<Duration>;
    pub fn wait(&mut self, extra: &mut [PollFd<'_>], max: Duration, mode: WaitMode)
        -> Result<u32, MultiError>;
    pub fn waker(&self) -> Option<TryArc<Waker>>;            // Send + Sync, for curl_multi_wakeup
    pub fn assign(&mut self, s: SocketKey, v: H::Socket) -> Result<(), MultiError>;
    pub fn easy_mut(&mut self, id: TransferId) -> Option<&mut Easy>;
    pub fn report(&self, id: TransferId) -> Option<&TransferReport>;
    pub fn counts(&self) -> Counts;
}
pub fn drive_to_completion<H: Host>(m: &mut Multi<H>, id: TransferId,
                                    ev: &mut dyn MultiEvents<H>) -> Result<Result<(), Error>, MultiError>;
```

**`add`** reserves everything the engine's tables can need for the transfer: the arena row,
the timer-queue entry, the dirty-set capacity, two notification entries and two socket-user
entries. It marks the transfer dirty and calls `timer_update`, so the timer callback sees 0 ms
inside `curl_multi_add_handle` (multi.c:550). On OOM nothing is left behind and the `Easy` is
returned.

**`remove`**: a transfer that is not `Completed` gives back its lease as a premature end and
leaves no message, as `curl_multi_remove_handle` (multi.c:780), with its slot still in place so
the connection's end is traced to it ("closing connection #N", as `multi_done` runs attached);
forget its socket interest (socket callback REMOVE inside the call, multi.c:821); release the
timer entry; remove the row; `schedule_pending`; `timer_update` (multi.c:868). The `Easy` and the
owner value come back even when the timer callback aborts; `status` carries the abort. Removing
an id that is not in this multi returns `None`, which the shim maps to `CURLM_OK` (3105).
`clean_up` takes the multi down (`curl_multi_cleanup`): the queue of those waiting for a connection
is emptied first, so none is let out as the others leave, each transfer is given back in turn,
said neither removed nor to the timer, and the connections close last. Dropping a `Multi` removes
every transfer still in it the same way.

**`perform`** (multi.c:2898), with `now` read once:
0. drive the `ShutdownSet` (`Curl_cshutdn_perform`), as C's internal handle is the first of
   its process set and is run on every `perform`;
1. run every process transfer in ascending slot order with an index cursor, so a transfer
   added during the walk at a higher slot runs in the same pass;
2. `schedule_pending` if a connection of the multi's changed since a step last looked
   (`multi_ischanged`, below), untraced;
3. dispatch notifications;
4. sweep the timer queue for entries before `now`; a late `Pending` transfer goes to setup and
   fails there with the timeout;
5. `timer_update`.
`perform` does not re-assess pollsets or call the socket callback, as in C.

**`socket_action`** (multi.c:3249):
1. `now = clock.now()`;
2. for a socket: mark every user dirty (a connection user marks the `ShutdownSet` dirty, which
   `run_dirty` drives first and counts as one that ran, as C's internal handle);
   `ev_bitmask` is not passed to the core; an unknown socket does nothing. For `Timeout`:
   forget the announced expiry and drain the waker;
3. mark expired timer entries dirty, then `run_dirty(now)`, which after each transfer
   re-assesses that transfer's pollset and calls the socket callback for the changes, at once;
4. if anything ran: `now2 = clock.now()`, expire and `run_dirty(now2)` exactly once more;
5. `schedule_pending` if flagged, dispatch notifications, `timer_update`. A socket callback's
   abort ends the call after step 3 or 4 with `AbortedByCallback`, before notifications and the
   timer, as `multi_socket`'s `goto out`.

The `SocketTable` (`multi/sockets.rs`, C's `multi_ev.c`) is the one record of who waits on each
socket: an entry holds its users and what each waits for, what the application was last told,
and the value it assigned; a transfer keeps no copy and is found by asking the table. It is kept
only while the events want sockets, as C keeps it only with a socket callback. A transfer is
assessed after it runs in `socket_action`, inside `pause` when the pause changed and the
transfer is not done (easy.c:1233, after the timer), and with nothing to wait on inside `remove`
(`Curl_multi_ev_xfer_done`); `perform` assesses nothing, and `socket_all` every transfer once it
has performed. A change is told when the sockets'
users together want something else than the application last heard; an announcement whose
callback aborts is not recorded, so no REMOVE follows it. The abort is the call's error, the
first if there are more: the dirty transfers after it run, and fail, in the same call, and the
one it was for in the next. The resolver's wake is told as the first transfer comes alive, and
`socket_action`'s timer run tells it again, for a callback set late. The shim's
`curl_multi_cleanup` tells the socket callback but not the timer.

**`wait`** (multi.c:1522) polls the multi's sockets, the application's `extra` descriptors and,
when the wait will be one (`WaitMode::Poll`, or anything else to poll), the waker, through
`Net::poll`, for `max` capped by `timeout()`; a socket several transfers wait on, as those on one
connection do, is one entry with what any of them wants (C's `cpfds_add_sock` folding), so it is
counted and traced once. `WaitMode::Wait` with nothing to poll returns at
once; `Poll` sleeps. The waker's event is drained and not counted; `extra`'s events are copied
back into its entries; a failed poll is `UnrecoverablePoll`, a signal ending it early counts as
nothing ready. A negative timeout is the shim's BAD_FUNCTION_ARGUMENT. `Net` has `poll` for the
waits, and `connect` and `close` for connections; a `Socket` says how its readiness is learned:
a descriptor to poll, or, for a fake one, what it is ready for now and when it will be.
`FakeNet` polls real descriptors without waiting and, when none is ready, moves the
`ManualClock` to the first fake socket's answer or on by the whole timeout. What each transfer
waits on is one computation, `TransferState::pollset` over `Pool::socket` (C's
`Curl_multi_pollset`), which `wait`, `Multi::sockets` and the shim's `fdset` and `waitfds` all
read: a setup waits to write on its attempt's socket unless receiving is paused. `drive_to_completion` is
`easy_transfer`:
`wait(Poll, 1 s)`, `perform`, until the transfer completes; its message is read, other
transfers' are not. A transfer not in the multi, checked every round as a callback may take it
out, is `BadEasyHandle`.

`run_dirty` iterates by index cursor, re-reading the dirty set after each transfer; a transfer
marked dirty by a callback at a higher index is visited in the same pass (C's `bset_next`).

**A connection changed.** The multi keeps one note that a connection of its changed (C's
`recheckstate`, set by `Curl_multi_connchanged`), held by its `ShutdownSet`, where every
connection it closes passes: set as a connection closes, from the set or at once
(`Curl_cshutdn_terminate`), one closed while it is set up or after its setup failed among them
(`terminate_unmade`), and by a transfer's step as a connection is first found to
multiplex (`Conn::tell_multiplex`, once per connection, as `bits.multiplex`), as an HTTP/2
server's stream limit changes or its GOAWAY comes, or as the final response or 101 to an upgrade
asked for is read (`http_on_response`). The pool sets it too as the health check of an idle
HTTP/2 connection reads a new stream limit (`Alive::Changed`), as C's internal handle tells its
multi. Each
step of a transfer that is neither completed nor ending a request that failed (which C ends in
the call that failed it) first takes the note: it traces "multi changed, check CONNECT_PEND
queue" in its state and lets one waiting transfer look again, itself if it is the next waiting.
A request made again or redirected takes it too as it enters SETUP within the step, where C's
loop passes again (`connections_changed`).
The end of `perform` and `socket_action` takes it untraced. Apart from the note, a new
connection, whether or not it multiplexes, lets one waiting look as it is made, once PROTOCONNECT
is entered (`mstate_process_connect`, `mstate_process_connecting`), and DID over one that
multiplexes lets another (`mstate_process_did`). One found to reuse lets none.

**`run_single(id, now)`** moves the `Run` out of the slot, and loops
while the step returns `Wake::Again`, or while the note is set and the transfer is not completed
(`multi_runsingle`'s loop on `multi_ischanged`): the state's time check (`PassCheck`), dispatch on
the variant, then `is_finished` (error → `fail`; else the progress callback once connected,
`Abort` → `Done(Err)`), and the connect limit of one that waits still connecting
(`connect_limit_after_step`). It puts the `Run` back before
`assess` and before the next transfer runs. A dead multi completes the transfer with
AbortedByCallback.

### 3.6 Call-outs and contexts

```rust
pub struct EngineRest<'a, H: Host> {      // the multi minus what the step holds
    slots: &'a mut Slots<H>,              // the stepping slot's `run` is moved out
    pool: &'a mut PoolRef, sockets: &'a mut SocketTable<H>, timers: &'a mut TimerQueue,
    announce: &'a mut TimerAnnounce, sched: &'a mut Sched, notify: &'a mut NotifyQueue,
    net: &'a mut dyn Net, now: Instant, life: &'a mut MultiLife,
}
pub struct TransferCx<'a> { calls: &'a mut dyn TransferCalls }
pub(crate) struct StepCx<'a, H: Host> {     // implements TransferCalls
    me: TransferId,
    me_basis: PollBasis,                  // my pollset before pause masking, computed at call-out
    rest: EngineRest<'a, H>,
    events: &'a mut dyn MultiEvents<H>,
}
impl TransferCx<'_> {                        // api.c's "may recurse" column
    pub fn me(&self) -> TransferId;
    pub fn info(&self, id: TransferId) -> Option<&TransferReport>;
    pub fn header(&self, id: TransferId, q: HeaderQuery) -> Result<HeaderView<'_>, HeaderError>;
    pub fn options_mut(&mut self, id: TransferId) -> Option<&mut Options>;
    pub fn pause(&mut self, id: TransferId, p: PauseRequest) -> Result<(), Error>;
    pub fn duplicate(&self, id: TransferId) -> Result<Easy, OutOfMemory>;
    pub fn info_read(&mut self) -> Option<(TransferId, Result<(), Error>)>;  // no owner value
    pub fn counts(&self) -> Counts;
    pub fn set_notify(&mut self, kind: NotifyKind, on: bool);
}
pub struct EventCx<'a, H: Host>  { /* the same methods except `pause` (api.c no_event_cb) */ }
pub struct NotifyCx<'a, H: Host> { /* + add, remove, wait, poll, timeout: api.c allow_ntfy_cb */ }
pub enum NotifyKind { InfoRead, EasyDone }               // CURLMNOTIFY_*, all off until enabled
pub enum Notification { InfoRead, EasyDone(TransferId) } // Copy: borrows nothing
```

`NotifyCx::add` and `remove` call the timer, whose `MultiEvents` is the one already borrowed
for the `notify` call, so they take it as an argument and the handler passes `self`; a timer
callback nested inside them gets its own `EventCx`.

The rules that keep this sound:
- **During a call-out, the engine holds only owned values moved out of their homes**: the
  stepping transfer's `Run` and, while delivering received bytes, the `RecvBuf` they were read
  in, the multi's lent to the read (§4.1) or the connection's own (taken with `mem::take`,
  which allocates nothing, and put back after delivery).
  Any other value a call-out could reach the home of is lent as a `Lent<T>` (`lent.rs`): at
  home or out, taken only by `Lent::with`, which runs a closure with the value and its owner
  beside it and puts the value back on every path, an unwinding panic included. Its home
  reads `None` while it is out, never a stand-in that passes for the value, and `Lent` has no
  `Default`, so a home is not emptied with `mem::take`. So lent while handlers run: the
  WebSocket decoder (the writer's pass), the RTSP connection's state (a response read), the
  transfer codings (their run), the multi's TLS session cache (a use of it), a connection's
  HTTP/2 or HTTP/3 session (a step driving it), the WebSocket connection lent to a step (each
  of its handlers' WebSocket calls), and the multi's receive buffer and room (a read). A call that
  reaches one out answers as if the value were absent, at the boundary with C's error for that
  call: a handler's `curl_ws_recv` on a transfer that does not only connect is refused before
  it reads (`CONNECT_ONLY is required`), as C's is, and a decoder found out is no WebSocket.
  The stepping transfer's `Run` is not a `Lent` but a `Seat` (§2.7), which reads as absent
  the same way: a run leaves its seat for good on some paths (abandoned, its slot removed),
  is taken and put back by different functions around a step, and is half out while its
  request alone is lent to a sibling (`lend_http`), none of which one closure's scope holds.
  The pool, the other slots and every table stay in `EngineRest`. No iterator over engine state
  is live across a call-out. An option is never moved out: a callback reaches the options and
  may set them (`TransferCx::options_mut`), so a trace line that names one is formatted while
  it is borrowed and traced once it is not (`trace::line`, `trace::reason`).
- **The stepping transfer's pollset during its own callback** is `me_basis` (computed from
  the state and the layers' interest just before the call-out; neither can change while the
  engine is suspended in the callback) masked by `shared.pause`, which the callback may change.
  So `pause` from a write callback calls `timer_update` and `assess(me)` synchronously, and the
  socket callback runs inside `curl_easy_pause` as in C. For any other transfer the pollset is
  computed from its `Run`, which is in its slot. Built so far: neither call happens inside a
  pause from the transfer's own handler; the timer hears at the end of the pass and the socket
  callback after the step. `me_basis` comes with step 13, the first state that waits on its
  socket while a handler runs.
- **Whether a pause blocks a transfer** is judged against the ways its request moves bytes,
  `Directions` (C's `REQ_IO_RECV` and `REQ_IO_SEND`), derived from its protocol when judged:
  none before DID (so a pause never blocks a setup) and none from Done on; between, receiving
  if it exchanges and sending while it has more to send. A transfer runs again unless the
  pause stops every way it moves (`Curl_xfer_is_blocked`). A pause from the transfer's own
  handler, its run out of the slot, sets `judge_pause`; the engine judges it when the run is
  back (`put_back`), against the protocol as the step left it. A blocked transfer that runs
  anyway, by a timer, neither reads, sends nor takes the progress check: it keeps its
  connection up (`ProtoState::maintain`, as `RateLimiting` does), a failure handled as a
  step's; the update at the run's end still calls its progress handler. HTTP's pollset reads
  while the response is to come, whatever the pause says, and the pause takes that out
  unless the connection is kept up (`ProtoState::reads_through_pause`,
  `multi_adjust_pollset`): a paused transfer over ngtcp2 waits to read, and its connection
  adds what it wants on top.
- **A call on a sibling transfer** routes to that slot. An unpause, from a handler, the notify
  callback or outside (`Multi::pause`), calls no handler: it marks the transfer to run, and its
  next step hands on what it holds before it reads more (`RecvPause::Resumed`, C's
  `writer.needs_flush`), so no handler is called inside another's.
- **A connection being driven** is driven in its lease: `ConnLease::connect` moves the
  machine out of the lease's `ConnSlot::Connecting`, drives it and puts the result back, the
  pool not borrowed at all. The machine is part of the stepping transfer's `Run`, so it is one
  of the owned values moved out. A drive takes a `&mut dyn ConnCx` (§4.7), implemented over
  the `StepCx` (`DriveCx`), and makes call-outs through it: trace lines (`SETUP`, `TCP`, the
  chain's), the socket callback's REMOVE as an attempt's socket closes (`DriveCx` is the
  drive's network, and builds an `Announcing` for each close, never held across the drive),
  and the socket hooks (OPENSOCKET, SOCKOPT), the transfer's own handlers called with a
  `TransferCx` over the step, and a failure's first reason (`failf`). The context reaches no
  pool. The names it reaches are the transfer's: its share's when the share keeps them, taken
  from the transfer as the context is made, never named by the caller. A drive traces its own lines, in C's order among them: its attempts' and their
  sockets' (`HAPPY-EYEBALLS`, `TCP`, `Trying`, a failure), a close's `Curl_multi_will_close`, a
  redial's `retrying connect`. What it reports as `Progress` the transfer traces after it (the
  name's lookup, the winner's peer, the timers), and the chain's lines with it.
- **Outside a step** (`wait`, the timeout, `fdset`, `waitfds`, `assess`), a trace line for a
  transfer is made through a `StepCx` built for a transfer whose `Run` is in its slot, as
  `trace_membership` and `mark_expired_dirty` build one. `wait` takes the events for that, and
  traces in C's order: each process transfer's pollset and its timers, the transfer whose timer
  gives the multi's timeout, `multi_wait` on the last, then the poll; the socket list is built
  after those call-outs, so no borrow of a socket is live across a debug handler. A pollset's
  trace reads what it says from the run first (`PollsetTrace`), so the run stays in its slot
  while the debug handler runs.
- **Nested flushes cannot happen.** A callback of the transfer being stepped or replayed runs
  with its `Run` out, so `pause(me, Cont)` there only flips the value and marks it dirty; the
  replay under way sees it before its next entry, and one that had stopped resumes
  at the transfer's next step, which replays before it reads. The progress and prereq callbacks
  (7e) are made between pipeline calls, so the step replays right after they return.
- **Event call-outs** (socket, timer) are made between transfers with no `Run` moved out;
  `EventCx` cannot pause.
- **Notifications** are dispatched at the end of `perform`/`socket_action` with no borrow live;
  `NotifyCx` borrows the whole multi minus the call-out entry points. A stale id resolves to
  nothing and is dropped; internal transfers are never passed (3107). A transfer queues `EasyDone`
  as it enters DONE, or COMPLETED from short of DONE after COMPLETED's times (`mstate_process_done`,
  `mstate_process_completed`), then at its step's end `InfoRead` if no other message was unread
  (`multi_addmsg`); removing one queues nothing. A kind is queued only while enabled and the host
  gives an `on_notify`, and delivered only if both still hold. Each one queued is traced as C's
  `[NTFY] add` (`EasyDone` on the transfer, `InfoRead` on the internal trace), and each delivered
  as `[NTFY] dispatch` on the internal trace. Room for two entries per row is reserved at `add` and
  the queue is empty between passes, so a pass queues without allocating unless a transfer enters
  DONE more than once in it (a wildcard download's files); room then refused fails the pass's
  delivery with `OutOfMemory`, nothing more queued until it and what was queued kept for the next,
  as C's `ntfy.failure`.

**Handlers are read at each call.** Before a call-out the engine clones the shared handle from
`easy.options.callbacks` (no allocation), builds the context and calls it, leaving the options
alone. A handler installed from inside its own call wins, and the next piece of the same write
uses it (fix 8940c1436b, #23085). A handler called again from inside itself (through a
sibling's unpause, say) is the application's to allow: its state is in cells.

### 3.7 Counts and messages

`Counts { running, current, added_ever }` lives in a `Tally` whose only writers are its methods
for a transfer added, refused after adding, completed, its message posted or read, and removed.
The `Tally` is also the one record of the unread messages: a `RowSet` of the rows of the
application's completed transfers whose message is unread, and its count (C's `msgsent`).
A completion posts the message as its run is put back, the multi's own transfers' excepted;
`info_read`, the drive of one transfer to its end and `remove` read it. After
every `add`, `remove`, `perform` and `socket_action`, the debug build recounts from the states
and checks the counts, that no `Run` is out of its slot or resting in `Done`, that the timer
queue holds exactly each transfer's next wake-up, that the pool holds exactly the leased
connections, that every dirty row names a transfer, that every unread row names a completed
transfer of the application's and the count is theirs, and, outside delivery, that no
notification is left queued (`multi/check.rs`). `running_handles` is "added and not `Completed`" (Init and
Pending count).
`info_read` takes the lowest unread row, as C's `Curl_uint32_bset_first` does, and reports the
count still unread: a word of the set at a time, never a walk of the transfers. The census's
`unread` (`CURLMINFO_XFERS_DONE`) is the count, and the first message posted while none is
unread queues `InfoRead`.

---

## 4. Connection filters, pool and resolver

### 4.1 Connection slots

```rust
pub(crate) enum ConnSlot { Connecting(ConnectMachine), Open(Conn), Failed(ConnNumber) }

pub(crate) struct Conn {
    number: ConnNumber, route: Route, dial: Dial,   // dial: how its first hop was dialed
    transport: Transport,              // Stream(Stream), a Unix socket's too | Datagram(Datagrams)
                                       // | Local
    remote: Option<Remote>,            // Inet(SocketAddr) | Unix(UnixPeer); none without a
                                       // network; the local end is the socket's
    created: Instant, connected_at: Instant,
    use_: Use,                         // Leased(n) | Idle { since }
    served: bool,                      // carried a request before (C's bits.reuse)
    socks5_authenticated: bool,        // its SOCKS5 proxy authenticated the user
    seen_version: Option<ResponseVersion>,                   // C's httpversion_seen
    close: bool,                       // not reusable, released as Close: the response
                                       // said so, or the peer closed (EOF read)
    settings: ConnSettings,            // what it keeps of the creating transfer's settings
    negotiate: Option<Box<Negotiate>>, // its Negotiate with its proxy (C's proxyneg)
    session: mux::Speaks,              // Unmade | Http1 | Made(Lent<Session>)
                                       // | Line(Box<LineConn>)
}
pub(crate) struct Stream {             // conn/stream.rs
    socket: Sock,                      // the socket and the closer it was opened with (§4.6)
    layers: LayerStack,                // empty for plain TCP, one pointer (§4.3)
    rx: RecvBuf,                       // received, not yet used: what a read left; the
                                       // multi's buffer in its place while a read is lent it
}
```

One `Stream` type, owned by the setup's `Dialed` stage and then by the `Conn` it becomes, gives
one read path: `recv(cx, max)` fills `rx` through the layers (`RecvBuf::fill`, where a read that
reports more than the room it had is an error from the socket, `InvalidData`, not an assertion),
`send` writes through them; `Conn::recv` adds that bytes received and not used, which only a
handshake's read past its answer leaves (D11), are given first without asking the socket.

A transfer's read is in the multi's buffer (`XferBuf`, a `Lent<RecvBuf>`, §3.6, C's
`xfer_buf`), one per multi, made at the first read, grown fallibly to the most any read in it
asked for, and lent to one read at a time by `buf::lending`: it swaps the buffer into the connection's `rx` for a closure that reads
once and uses what came, and when the closure returns, moves what it left into the
connection's own `rx` and gives the buffer back to the multi empty. The closure cannot keep the
buffer, and what one connection received is never read as another's. Bytes waiting in the
connection's own `rx` are read from there, nothing lent. `LayerCx::recv_buf` says what a
context lends, as `recv_room` does for QUIC (§4.4.1): the step's the multi's, the multi's own
work on its pool and its shutdowns (an h2 connection's health check, a line protocol's goodbye
answer, read in place when the set has no room) the multi's, and a context with no multi
(`curl_easy_recv`, the tests) none, the read then in the connection's own. The reads lent it
are the response's (HTTP/1, HTTP/2's ingress, a stream-read body, a raw protocol's read) and a
line protocol's replies; a handshake's (proxy, SOCKS) and a read into the caller's own buffer
(`recv_into`: `curl_easy_recv`, WebSocket, LDAP and libssh2's callbacks, as C's
`Curl_conn_recv` there takes no `xfer_buf`) are in the connection's own. A second loan while one
is out is a read inside a read, which nothing makes: it asserts. An HTTP/2 connection's read
borrows it too, where C reads into the connection's own `inbufq`: what reaches the session is
the same bytes in the same reads. An idle connection in the pool holds a receive buffer of its own only where a read left it
bytes (a proxy's answer, a WebSocket's 101) or a handshake or a read with no multi read in it. The
end of input marks the connection `close` only where its protocol closes there, as HTTP's read
and a line protocol's command do; an IMAP body the server ends by closing leaves it to go back
to the pool, "left intact", for the next transfer's health check to find dead, as C does. A
POP3 body ended so, before its end-of-body marker, fails the transfer as a partial file, and the
failure closes the connection. A connection that multiplexes (§4.4) is
leased by several transfers at once: `Use::Leased(n)` counts them, one more for each that joins
it and each pushed transfer. FTP's data connection is a second stream beside the control
connection, held by the transfer's FTP request (`proto::ftp::Request`, `proto::ftp::data::DataConn`),
never by the connection: connected through its own
`ConnectMachine` over the control connection's route at the port the server named, its name
looked up in the transfer's cache (`side_drive`), and its proxies' handshakes made by the same
drivers from FTP's own phases (`SideSetup`, as C's ftp.c connects the second socket's filters),
over what FTP's request lends them; or listened for and accepted, with TLS of the control connection's identity
when protected, resuming first the copy of its latest session the control connection's TLS
layer keeps (`tls::OwnSessions`, C's `connssl->session`), as servers may insist on; its socket joins the transfer's pollset (`ProtoState::side_pollset`,
for what `ProtoState::side_interest` wants of it, the control connection's leaving it while the data
moves, as nothing reads that then; in DO and DO_MORE, once up, for nothing, as C's FTP filter has
both, `cf_ftp_adjust_pollset`; and while its
first hop is dialed its socket and happy eyeballs filters say the pollset as the second chain's,
and while its TLS is made its TLS filter says what the handshake waits for, `ProtoState::side_says`).
A download is read through FTP's filter, as C's (`cf_ftp_recv`, `[FTP] recv(...)` beside the
data chain's own reads): asked for no range, it is read to the data connection's end, whatever
size was said, as FTP's filter says that end reliably (`CF_TYPE_SAFE_EOS`,
`xfer::Source::safe_eos`), and the read that meets it shuts the data connection down and closes
it, the transfer going on without it; a range or a resume is read to its size alone. An
upload goes through FTP's filter too (`cf_ftp_send`, `[FTP] send(...)`): the send that carries
its end, even with no bytes in it, shuts the data connection down, its bytes said sent only once
that is done, and closes it. The transfer's DONE closes a data connection still there (`ftp_done`), whatever ended the transfer,
its removal from the multi among them: one owner and one closer, so no later transfer on the
connection can reach it, and one left unclosed is a socket dropped, which panics. FTP's `CCC` takes the control
connection's own TLS off again (`LayerStack::clear_tls`, `Curl_ssl_cfilter_remove`): its
session's goodbye is moved on (`tls::Goodbye`, mutual when active, only the server's read when
passive) without blocking, a try as the socket is ready or at once after one that read on
(`Parting::Again`), in the time a shutdown has, and its layer goes once the goodbye is
over or has failed; what follows on the connection, its end among it, is in clear.

A QUIC connection dialed straight to its peer is `Transport::Datagram`: its socket alone
(`Datagrams`), no layers and no `rx`, the QUIC connection reading and writing its datagrams
itself; the session's `mux::Carrier` is then over it, and asks of it only its socket
(`Carrier::layers` is bare: `Below::bare`) and whether it is alive; its shutdown reads nothing,
as C drains a TCP socket alone.
QUIC through a tunnel (CONNECT-UDP, over TCP or over an HTTP/3 proxy's stream) keeps the
tunnel's `Stream`, its datagrams going through the tunnel's layers. Protocols without a network
(`file:`, C's PROTOPT_NONETWORK) lease a `Conn` with `Transport::Local`: no socket, no layers,
never pooled for reuse (released as Close), with an empty `rx` that allocates nothing; the file
protocol reads the file into the pipeline itself. This keeps one lease-holding path through
`Done` for every protocol, as C attaches a connection for `file:` too.

`ConnLease::connect` moves the machine of the slot its lease holds on by one event, with the
step it is given (`ConnectMachine::drive`, or one that ends a race's tunnel), and replaces the
slot in the lease: `Established(conn)` makes it `Open`, a failure `Failed`, which holds nothing
open and goes when its lease is released. A race's second setup is held beside the lease
(§4.2); the connection it makes takes the lease's slot (`ConnLease::adopt`), the first's machine
given back to be discarded. The `ConnId` and every outstanding lease survive the handshake.
Send, receive, reuse matching, health checks and upkeep exist only on `Conn`; the setup is
reached through the lease as its machine (`ConnLease::setup`, `setting_up`), which the lease does
not speak for. A `Connecting` slot with a matching route counts toward the limits and makes
`acquire` return `Wait(Multiplexable(id))` when the needle wants PIPEWAIT (C's
`seen_pending_conn`).

### 4.2 Connection setup

```rust
pub(crate) struct ConnectMachine {     // conn/connect.rs: one setup of one connection
    number: ConnNumber, route: NetRoute,
    dial: Dial,                        // Stream | Quic: how it dials the first hop
    created: Instant, stage: Stage, redials: u8, closer: Closer, settings: ConnSettings,
    socks_retry: Option<socks::Family>, // the family a SOCKS5 handshake was retried in
}
enum Stage { Resolving(Option<Pending>), Racing(Racing), Dialed(Dialed) }
struct Racing { eyeballs: Eyeballs, attempts: Vec<Racer>, last_start: Option<Instant> }
enum Racer { Open(Attempt), Again(Making) }   // Again: no socket, its local port was busy
struct Attempt { remote: Remote, socket: Sock, link: Link }
enum Link { Connect, Quic(Box<Quic>), Tunnel(Box<H3Proxy>) }   // what decides the attempt
pub(crate) struct Dialed {             // connected to the first hop, its handshakes to make
    remote: Remote, stream: Stream, connected_at: Instant, answer: Addresses,
    target: SocksTarget,               // the destination for SOCKS4/5: to look up, or found
    target_late: Option<Pending>,      // its lookup, while it goes on
    socks5_authenticated: bool, made: Made, preface: Option<bool>,
    quic: Option<Box<Quic>>,           // the origin's, made through a CONNECT-UDP tunnel
}
pub(crate) struct Made {               // each handshake made over it, once (Made::with)
    socks: bool, proxy_tls: bool, tunnel: Option<Tunneled>, preface: bool, tls: bool, quic: bool,
}
pub(crate) enum Drove { Connecting(ConnectMachine, Progress), Established(Conn) }
pub(crate) enum Progress { Resolved(Found), Trying { .. }, Failed, Waiting { until },
                           Resolving { retry }, Dialed, Tunnel { until } }

struct Connecting {                    // multi/state/connecting.rs: the transfer's side of a setup
    lease: ConnLease,                  // the connection's slot, the first setup's machine in it
    proto: ProtoState, route: NetRoute,
    https: Option<HttpsConnect>,       // the HTTPS connect filter's race, when it runs one
    race: Option<Box<Race>>,           // the second setup, who leads
    negotiate: Option<Box<Negotiate>>,
}
```

**One setup** is a `ConnectMachine`, driven in its lease's slot, the pool not borrowed (§3.6),
reaching the transfer only through its `ConnCx`, `DriveOptions` carrying the transfer's settings
for the drive (the eyeballs delay, the scope, the socket options, the names' rules, the PROXY
line). A drive moves it by at most one event and gives it back. The transfer's step drives it
again for as long as one call of C's `Curl_conn_connect` would go on (`multi/state/connecting.rs`'s
`connecting`): through a name resolved, an attempt failed or connected at once and a handshake
made. A new attempt's socket is looked at in the call that starts its connect (`Attempt::look`,
`cf_tcp_connect`): one connected or refused by then, as over the loopback, is decided at once; one
still under way ends the call, its socket waited on and announced to the socket callback. A transfer whose receiving is paused is not driven
(`mstate_process_connecting`). The overall limit is judged before each drive, the connect limit
after it: by the race once its running attempts are polled (`ConnCx::connect_time_up`), and by
the step's end for a setup waiting past the race (§3.4).

- **Resolving** answers what C answers without a resolver backend (an IP literal, and the
  loopback addresses for `localhost` and the names under it), else asks the resolver through the
  cache; the record lives with the machine that started it, and happy eyeballs never reads DNS
  sideways (C's `Curl_conn_dns_get_ai`). A resolved name is reported as `cf_dns_report` reports
  it ("Host H:P was resolved.", then each family's addresses), read back from the machine through
  the pool, and NAMELOOKUP is marked when it resolves. Whether IPv6 works is the multi's, asked of
  its `Net` once as the multi is made (`Net::probe_ipv6`, as `Curl_probeipv6`) and reached through
  `ConnCx::ipv6_works`: without it a name is resolved for IPv4 alone, and for IPv6 alone not at all
  (`Unresolved::NoIpv6`).
- **Racing.** `Eyeballs` holds the `Answer` and picks the next address as `cf_ip_ballers_run`
  does, the families alternating, IPv6 first; `IpVersion` limits a name's addresses, never a
  literal's. Up to six attempts run, oldest first (`IP_HE_MAX_CONCURRENT_ATTEMPTS`, the oldest
  closed to make room): the next starts once none runs or the happy eyeballs delay
  (`CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS`) has passed since the last started; a failed attempt is
  traced and dropped; the first to connect wins and the others close. `Progress::Waiting { until }`
  names when the next attempt is due, which the transfer arms as `TimerKind::Eyeballs` and clears
  when the race ends. Unit 2600's cases are a test of the machine over a manual clock. A drive
  traces its attempts in C's words ("  Trying …", "connect to … from … failed: …"), and the
  transfer what the drive reports ("Established connection to … ", then `failf`'s "Failed to
  connect to H:P after N ms: …" or "Could not resolve host: …"). A reason an attempt gives for
  failing the transfer (`failed to open socket`, a bind's) is let go as the race starts the next
  attempt, connects, or ends with none left (`Curl_reset_fail`): the reason kept is the race's, or
  none. A failure, one for want of memory while other attempts run among them, leaves through
  `drive`, which closes the sockets still open. An IPv6 attempt's address carries C's
  `conn->scope_id`: `CURLOPT_ADDRESS_SCOPE` as the route was made with it, else the destination
  peer's scope, else the scope its resolver gave the address (`ScopedIp`, §4.8),
  else, for a link-local address, that of the interface the socket binds to by name
  (`interface_scope_id`), or the first non-loopback interface's (`Net::link_local_scope`,
  `get_scope_id`), which `Progress::Trying` carries for its trace.
  FTP's passive data connection is made in the scope the control connection's socket is in, however
  it was found (`DataHost`, made by `Control::scope`).
- **What decides an attempt** is its `Link`, as C's transport table gives each attempt its
  filter (`cf-ip-happy.c`): a TCP or Unix socket's connect; a QUIC connection's handshake
  (`Curl_cf_quic_create`); or, to an HTTP/3 proxy, the tunnel over the QUIC connection to it
  (`Curl_cf_h3_proxy_create`). A QUIC attempt's socket is connected, QUIC's options set on it
  (ECN, path MTU discovery, GRO; a failure ignored, as C ignores it), and the connection made over
  a QUIC TLS session and started, its first flight sent, as the attempt starts. The race drives
  it each time it is checked (`conn/quic.rs`); it wins when its handshake is done and its peer
  checked, and goes straight to an open connection whose session is `Session::H3`, timed as
  connected at its first datagram and as through TLS at its handshake. A failed one is traced
  (`QUIC connect to … failed: …`), its close sent if it failed past saving, and its filters
  destroyed before its socket closes; its chain reads `[HTTP/3][UDP]`. `Curl_conn_may_http3`'s
  refusals come first: over a Unix socket, to an origin not over TLS, through a SOCKS proxy. An
  attempt to an HTTP/3 proxy whose handshake is done becomes a `Link::Tunnel` and races on
  (`Progress::Tunnel`); the transfer drives the race's tunnels as the race checks its attempts
  (§ the HTTP/3 tunnel), and the race is won only once one is through.
- **Dialed.** A setup that makes a handshake does not end at the winning attempt: a route
  through SOCKS or an HTTP proxy that tunnels (`NetRoute::handshakes`), one secured, or a
  route that sends the PROXY line (`NetRoute::haproxy`), has the machine keep its socket as `Stage::Dialed`, with a
  receive buffer, and return `Progress::Dialed`. Each handshake runs over that `Stream`. One whose
  layer goes on working once it is done (TLS, an HTTP/2 or HTTP/3 proxy's tunnel) pushes it on
  the stream; SOCKS and the HTTP/1.1 tunnel, which only pass bytes once connected, are recorded
  as made (`Made`, one fact per handshake, the tunnel's with what it is a stream of,
  `Tunneled`), not as boxed layers that do nothing. The last makes the `Conn`
  (`ConnLease::handshaken`), keeping what came after the answer, and it is traced as
  established only then.
- **Handshake order** is decided in one place, `handshake_due` (`multi/state/connecting.rs`), from the
  route, its PROXY line and what `Dialed::made` records, in cf-setup.c's order: the
  eyeballs race, then SOCKS, then the proxy's TLS, then the HTTP proxy's `CONNECT`, then the
  PROXY line, then the origin's TLS (or its QUIC through a CONNECT-UDP tunnel). Each handshake,
  once made, ends with none under way, and the step goes on to the next within the same call,
  tracing SETUP's `added … filter` line for it; with none left the connection is open. The PROXY line goes
  before the connection is `Open`, so no `Open` connection exists with it unsent, and a transfer
  taken out mid-setup gives back a connection that is not open, which closes.
- **Handshake drivers.** The machine does only a handshake's I/O; the transfer makes it
  (`multi/state/{socks,tunnel,h2tunnel,haproxy,tls,quictunnel}.rs`, and `h3tunnel.rs` for the
  HTTP/3 proxy's, which runs in the race). A driver takes the setup it works on (`SetupMut`:
  the machine, the first's or the second's, and its handshake held apart for the step, going
  back to the machine as the view goes) and what the transfer lends it (`Lent`: the route; what its request lends a
  setup, `SetupLend`, which each request answers itself, with no default: whether credentials
  may go to its origin, the pipeline a `CONNECT`'s answer goes through and, for HTTP's alone,
  the versions it may speak, which TLS offers by ALPN and the HTTPS connect filter chooses by;
  the connection's Negotiate with its proxy; and which of the transfer's connections it is, the
  second's lines saying `2nd` as C's do). It returns whether to go on at once or wait, or how it failed (`Failure::of`): its
  attempt alone, which a race outlives, or the transfer, as running out of memory does; the
  caller, not the driver, decides what a failed attempt does to a race. TLS is made and moved on
  over a `Stream` (`tls::put_on`, `tls::shake`), so that an open connection can be upgraded by
  the same code.
- **The HTTP proxy's tunnel** (`multi/state/tunnel.rs`) renders the `CONNECT` with the proxy's
  side of its `Auth`, sends it and reads the answer through the machine's `Dialed` stage, parses
  it with `proto::http1::tunnel::Answer`, and delivers each line through its own pipeline as
  `HeaderOrigin::Connect`, so the report, header handler and auth state are the transfer's to
  write. It reads until the socket would block or the answer is whole, as C does, and takes stock
  of the transfer (`progress::update`) as C's byte-at-a-time read does: once for each byte of the
  answer, the byte after a header line counted before the line is taken in, once for the
  connection's end, and once each time it returns for more or has the answer. A 407 is answered
  with another `CONNECT` on the same connection, its body dropped, but for a chunked one's
  trailers, delivered and counted as lines of the answer's head; a 2xx records the tunnel made.
  A proxy that closes the connection on its 407 starts the setup over from its addresses
  (`ConnectMachine::redial`, cf-setup.c's "AGAIN"), at most 5 times; each connection to the proxy
  counts toward `CURLINFO_NUM_CONNECTS` as it is made.
- **SOCKS** likewise (`multi/state/socks.rs`, over the sans-IO `conn::socks::Handshake`). For
  SOCKS4 and SOCKS5, which resolve the destination here, the handshake stops at C's RESOLVING
  state for the address (`Handshake::resolved`); the lookup, through the same cache, starts as
  the handshake first waits and is moved on as C's DNS filter above the setup filter is
  (`ConnectMachine::target_look`), and `Dialed` carries the answer. A lookup that fails fails the
  transfer as the name's, `ErrorKind::CouldntResolveHost`, the SOCKS handshake not run again.
  A SOCKS5 proxy that refuses the address type of the family it was asked for (code 8), the
  destination's name not an address, the connection insisting on no family and the name
  resolved to the other too, is connected to again: the handshake goes back to its start, the
  machine discards the connection and races the proxy's addresses again
  (`ConnectMachine::redial_socks`, not counted as the 407's redials and not said as SETUP's),
  and the new handshake asks for the other family, which the machine keeps as the one fact
  that it was retried (`socks5_addr_retried`): never again in that setup, and cleared when a
  407's redial makes the SOCKS handshake anew. SETUP's lines for the eyeballs and the SOCKS
  filter are not said again, as C's SOCKS filter puts its own eyeballs filter below it.
  A handshake's failure is `ErrorKind::Proxy` with
  the `ProxyError` kept for `CURLINFO_PROXY_ERROR`, and the SOCKS handshake, like C's, takes no
  stock of the transfer; a SOCKS5 proxy that authenticated the user marks the `Conn`, which alone
  serves a transfer insisting on it (`CURLAUTH_ONLY`). SOCKS5's GSS-API method is offered where
  the handle has a GSS-API library and the options allow it. Picked, it is three more states of
  the same `Handshake` (`conn/socks/gss.rs`): the context is made with the proxy's service
  (`rcmd`, or the credentials', which a disallowed basic method takes away as C unlinks them) and
  stepped one RFC 1961 message at a time, then the protection level is asked and read, wrapped by
  the context or, in NEC's way, as it is. The context lives in the boxed handshake and is dropped
  with it, or as soon as the proxy grants no protection. C makes the socket blocking for the
  whole exchange (`Curl_blockread_all`); here each message is sent and read as the socket lets
  it, the same bytes (`DIVERGENCE.md`). The connect deadline reached while a message is awaited
  fails its read as C's blocking read does; a GSS-API failure is traced as C's `failf`s are, the
  library's words for the call, the step's, then "Unable to negotiate SOCKS5 GSS-API context.",
  the first of them the transfer's reason. Protection granted fails once the request went
  (`CURLPX_GSSAPI_PROTECTION`), as C does.
- **A SOCKS pre-proxy** (`CURLOPT_PRE_PROXY`) sits in front of an HTTP proxy only, set on its
  `ProxyRoute` through `ProxyRoute::behind`, which asserts it; alone, it is the route's SOCKS
  proxy. The route then dials the pre-proxy first (`NetRoute::destination`), its SOCKS handshake
  asks for the HTTP proxy (`NetRoute::socks` gives the leg), and a tunnelling HTTP proxy's
  `CONNECT` follows over the same `Dialed` stage; a SOCKS5 authentication is kept on `Dialed` and
  carried to the `Conn`. Reuse compares the pre-proxy too.
- **The PROXY line** goes over `Dialed`, after any proxy's handshake, if the route sends one
  (`RouteCold::haproxy`, `multi/state/haproxy.rs`, `cf-haproxy.c`), with the addresses of the
  socket to the first hop or the client address it names, which is an address and nothing else
  (`options::ClientIp`): anything else fails the transfer. The route's is the transfer's as it
  was routed: an option changed from a callback mid-setup does not change it, where C reads it
  as the setup reaches that stage (`cf_setup_add_haproxy`). A reused connection sends none, and
  serves only a transfer asking for the same line or none (deliberate differences,
  DIVERGENCE.md).

**Two setups at once.** C's HTTPS connect filter races two ballers for an `https://` origin
asking HTTP/3 (`cf_hc`; its lines are in §2.5). Here the first setup is the
lease's machine; the second, made as the race starts it (as the first fails, or at the soft or
hard ALPN eyeballs timeout), is `Race::second`, both following the name's one resolve (`Connecting::name`). Each machine
holds its own handshake, which goes with it. Both are driven the same
way, in C's order (`cf_hc_connect`): the attempt leading (`Race::lead`, `Attempt::{First,
Second}`) through its connect and then its handshakes, the other beside it as its turn comes
(`drive_other`), each failure its own attempt's. The pollset covers both attempts' sockets and
handshakes. The one that makes the connection wins: its machine's `Conn` takes the lease's slot,
and the loser goes with the HTTPS connect filter, its chain from its setup filter down
(`cf_hc_ctx_destroy`); an attempt that failed once dialed keeps its connection until then. HTTP/3
is weighed through an HTTP proxy as anywhere (only SOCKS refuses it, `cf_hc_may_h3`): its attempt
goes over the proxy's CONNECT-UDP, the other over CONNECT on a connection of its own, and a
tunnel the proxy refuses fails its attempt, not the transfer.

**C's filter chain is rendered, not built.** The setup filters (SETUP, DNS, HTTPS-CONNECT,
HAPPY-EYEBALLS, HTTP-PROXY, HAPROXY) exist in C only until the chain connects and are then removed
(`Curl_conn_remove_setup_filters`); here the typed machines stand for them, and `conn/chain.rs`
renders the chain C would have at each point for the trace (`cf_setup_connect
[0][!DNS][!SETUP][!HAPPY-EYEBALLS]`, `connected [0][DNS][SETUP][HAPPY-EYEBALLS][TCP]`, `reduced to
[0][TCP]`), allocating nothing, from the setup that leads and the route it dials (`Dialing`), or
from the connection the winner made. The handshakes made and the stream's layers are C's reduced
chain: `[TCP]`, `[SOCKS][TCP]`, `[H1-PROXY][TCP]`, `[H1-PROXY][SOCKS][TCP]` behind a pre-proxy,
`[H2-PROXY][SSL-PROXY][TCP]` through a proxy that speaks HTTP/2, `[H3-PROXY][UDP]` through one
that speaks HTTP/3. For a SOCKS5 proxy that is not to resolve the name, C adds a second DNS filter
for the destination, which the rendered chain shows as `[!DNS][!DNS]` (`--socks5`, and a SOCKS5
pre-proxy; `--socks5-hostname` has one).

**Socket open order** is the attempt's, in C's sequence (`cf_socket_open`, `do_connect`): the
OPENSOCKET callback, which may change the address, or `Net::open`, a non-blocking socket of the
`SocketKind` the setup's `Dial` needs (a stream, or a UDP socket for QUIC and for TFTP's
`Dial::Udp`); the "Trying" trace;
on a TCP socket alone, TCP_NODELAY (on by default), and keepalive with its idle time, interval and
count only while it is on; the SOCKOPT callback (`AlreadyConnected` wins the attempt as it opens,
with no connect to check; any other failure closes the socket and is AbortedByCallback);
non-blocking, for a socket the application opened; `cf_socket_open() -> 0`; for `Dial::Udp`,
nothing more: the socket connects to no peer and wins as it opens, the connection's transport
its datagrams, its local end never asked (`cf_udp_connect`, `set_local_ip`);
TCP_FASTOPEN_CONNECT, on TCP's; the connect and the local address. `Socket::set`,
`set_nonblocking` and `connect` are each one system call. A socket that does not open, or closes
as it is set, is traced as C traces it, with neither address known or the local one not, and the
setup's failure is the last attempt's kind (`ConnectError::Failed`); an attempt that fails at
once is traced as tried first, as C opens and traces the socket before its connect. The local end
is bound between the SOCKOPT callback and non-blocking (`conn/bind.rs`, `cf_socket_bind_local`),
as the route's `LocalBind` says (`CURLOPT_INTERFACE`, `LOCALPORT`, `LOCALPORTRANGE`): an interface
by name with `SO_BINDTODEVICE`, else by its address (`Net::interface_address`, `Curl_if2ip`), else
a host's, resolved; then the ports of the range in turn. A failure closes the socket as one not
opened; an address of the other family fails the attempt as `CouldntConnect`, letting the next
address be tried, any other as `InterfaceFailed`. A socket the application connected is not bound.
A port of the range a connect finds in use, as Windows' may of one its bind took, counts as one a
bind found so: the attempt's socket is closed and the attempt is `Racer::Again` until the transfer's
next run, asked for at once, makes another from the port after it (`cf_socket_next_port`).

**The bind name** is resolved by a DNS filter of its own (`BindName`, held with the name's `Late`
in the setup's `SetupNames`), for the families the connection may use, at port 80. The first
socket to need it puts the filter in, below the first hop's, unless it is that hop's own name and
port, whose filter then answers for it (`cf_dns_add_resolve`). The attempt keeps its socket at
`Link::Bind`, open but neither bound nor polled (`cf_socket_open() -> 81`), and the filter starts
in the same call (`call_waits`); while it is shut nothing below it connects, no attempt more
starts, and the transfer waits as on any resolve. Every attempt binds to the name's address in its
own family. That it has none, or does not resolve, fails the attempts (`cf_dns_vital_query`), each
in turn. A transfer that runs out of time on it says "Connection timed out" once the name of the
host is known.

**Unix sockets.** A transfer over the network with `Sockets::unix` set connects to that socket in
place of its host (`url_set_conn_origin_etc`): the route's `via` is a `Peer` at it (`PeerAt::Unix`
or `AbstractUnix`, the path as its host, compared exactly), no connect-to entry is read and no
proxy is chosen. A SOCKS proxy at `localhost` with a path is at the Unix socket of that path
(`conn/proxy.rs`). The setup makes the socket's one address rather than resolving
(`Addresses::Unix`; a path its address cannot hold fails as `CouldntResolveHost`), and its attempt
opens an `AF_UNIX` socket (`Remote::Unix`, which `Net::open`, `Socket::connect`, the opener hook
and `Ends` carry) with none of TCP's options or bind; its filter traces as `UNIX`, its address as
the path (nothing for an abstract name) at port 0, and the infos give it no ports.

### 4.3 Established layers

```rust
pub(crate) trait Part<B: Lower> {                  // conn/part.rs; C's Curl_cftype, less the bytes
    fn connect(&mut self, cx: &mut dyn LayerCx, below: B) -> Result<Handshake, ErrorKind>;
    fn adjust_pollset(&self, wanted: Events) -> Events;      // TLS wants OUT while reading
    fn data_pending(&self, below: B) -> bool;                 // bytes a poll cannot see
    fn is_alive(&mut self, cx: &mut dyn LayerCx, below: B) -> Alive;
    fn shutdown(&mut self, cx: &mut dyn LayerCx, below: B) -> Result<Handshake, ErrorKind>;
    fn query(&self, q: LayerQuery) -> Option<LayerAnswer<'_>>; // TLS's objects, ALPN, waits
}
pub(crate) trait Layer: for<'a> Part<Below<'a>> + Send + Debug {   // conn/layer.rs
    fn recv(&mut self, cx: &mut dyn LayerCx, below: Below<'_>, buf: &mut [u8])
        -> io::Result<Recv>;
    fn send(&mut self, cx: &mut dyn LayerCx, below: Below<'_>, bytes: &[u8]) -> io::Result<Sent>;
}
pub enum Handshake { Done, Waiting }                         // public: a TLS session returns it
pub(crate) enum Alive { Dead, Alive { input_pending: bool } }
pub(crate) struct Below<'a> { layers: &'a mut [Box<dyn Layer>], socket: &'a dyn Socket }
pub(crate) struct LayerStack { layers: Option<Box<Vec<Box<dyn Layer>>>> }   // bottom first
pub(crate) trait LayerCx {           // each capability lent or not; no defaults
    fn now(&self) -> Instant;
    fn trace(&mut self) -> Option<&mut dyn Trace>;               // CURL_TRC_CF, infof
    fn failures(&mut self) -> Option<&mut dyn Failures>;         // failf, state.os_errno
    fn transfer(&mut self) -> Option<&mut dyn ForTransfer>;      // debug, report, SSL_CTX, pause
    fn tls_sessions(&mut self) -> Option<&mut dyn TlsSessions>;  // the share's or the multi's
    fn early_data(&mut self) -> Option<&mut dyn EarlyData>;      // Curl_pgrsEarlyData
    fn quic_timer(&mut self) -> Option<&mut dyn QuicTimer>;      // EXPIRE_QUIC
    fn h3_event(&mut self, stream: StreamId, event: &StreamEvent) -> Heard; // a stream's transfer
    fn recv_room(&mut self) -> Option<&mut RecvRoom>;            // xfer_sockbuf
    fn recv_buf(&mut self) -> Option<&mut XferBuf>;              // xfer_buf
}
pub(crate) trait LayerCalls: LayerCx { /* of, info, fails, socket_failed, bytes, quic_due,
    ...: each through its capability, nothing where none is lent */ }
```

Every piece of a connection is a `Part`, over what lies below it (`Lower`): its setup, what it
waits on, what it holds unseen, whether the connection seems usable, its goodbye, and the
questions asked of the connection, each passed below by a piece that keeps the default. The
pieces are the layers over a stream, which `Layer` refines with the bytes both ways, and the
session that multiplexes over the stream (§4.4, `conn::mux`), whose `Part` is over the stream
(`Carrier`). The connection asks its pieces from the top: the session, then the layers, so its
health check and its goodbye have no case for any one version.

Layers form a **pull chain**, as C's filters do (cfilters.h:217–232, cfilters.c:186–222): a
read asks the top layer for at most the caller's length, and each layer reads from the one
below it as it needs, down to the socket. C's `destroy` is `Drop`, and its `cntrl` codes are
typed methods. Pulling keeps the sizes the caller asked for down to the layer that reframes
the bytes (`SSL_read(len)` is the caller's length; below it, the lengths are those OpenSSL's
BIO asks for: a record's 5-byte header and then the record during the handshake, the room
of its own buffer after), on which decision 20's read cap and the eleven-read loop (§3.2)
depend; a push chain with a buffer between layers would not keep them. `Below` is the stack
split at the layer being called, ending at the socket, so a TLS layer's BIO reads and writes
the layer below without aliasing its own state.

`LayerStack` holds the layers that work on the bytes, boxed, behind one pointer, so a
connection stays within C's `connectdata` (§8.2); for TCP, a SOCKS proxy or a tunnel it is
empty and allocates nothing. Only TLS pushes a layer, and pushing one allocates.
A connection's `data_pending` is asked from the top, as `Curl_conn_data_pending` asks the chain:
its session first, an HTTP/2 one pending while it holds what came behind an upgrade's 101
(`cf_h2_data_pending`'s `inbufq`), then what it works over. The stack answers for the stream:
`data_pending` is true while a layer holds bytes or the stream's `rx` is not empty (bytes that came after a tunnel's or a SOCKS proxy's answer, which
`Conn::recv` gives before it reads again, as a layer gives what it holds); a read that would
block while data is pending runs the transfer again (`sendrecv_dl` and
`Curl_conn_data_pending`, through the step's `AtReadLimit` without its trace line). The pollset
of an exchanging transfer passes through each layer's `adjust_pollset`, top down, unless the
transfer waits for nothing, as `Curl_conn_adjust_pollset` gates a connected chain. Such a step
traces `sendrecv_dl() no EAGAIN/pending data, mark as dirty`; if the input is still held as
the exchange goes to wait for more, C's pollset traces `pollset[] has POLLIN, but there is still
buffered input -> mark as dirty` (`multi_adjust_pollset`), which the step's end traces and
makes, as C's does: a step whose read found nothing can still leave input held, taken in by its
sends, as an HTTP/3 proxy's connection takes the tunnel's bytes in with its packets. A transfer
waiting in PROTOCONNECTING, DOING or DOING_MORE is marked the same way when its protocol's
pollset waits for input (before the layers adjust it) and its receiving is not over its limit,
as C's adjusts every state's pollset: a line protocol's answer a TLS record left inside the
library is read in the next pass, not after a wait. The pool's health check asks `is_alive`
down the chain, as `Curl_conn_is_alive` does (cf-socket.c:1811–1846, conncache.c:1041–1068), the
socket at the bottom polled at once: an error or a hang-up is dead, anything to read is input
pending, and input pending on an idle connection that does not multiplex makes it unhealthy
(1701) but for RTSP's, whose server may send RTP between requests (`rtsp_conn_is_dead`), said first as C's debug build says it (`connection has no transfer but input, not
healthy`).

`LayerCx` is an argument, never stored, which removes C's `CF_DATA_SAVE/RESTORE` and its
dangling-easy class. Inside a step it is the transfer's (`ConnCx`, §4.7, extends it); a pool
section has a silent one (`Silent`). It is split by who needs what: each capability a layer may
need is a trait of its own, and the context says, with no default, whether it lends it (an
accessor answering `Some` or `None`). The step's context lends all but the streams; one over
another's (the drive's over the step's, QUIC's calls over the transfer's) lends that one's, or
says why not; work for no transfer lends little: the internal handle's trace and the multi's
room (`InternalCx`), a handle's failures (`RawCx`), or nothing (`Silent`). What a layer calls
(`LayerCalls`: `of`, `info`, `fails`, `socket_failed`, `bytes`, `quic_due`, `h3_event`, ...)
asks the capability it needs and is nothing, or the answer of work for no transfer, where none
is lent; no context writes a call that does nothing. A use of a cache of TLS sessions is given
less still (`SessionSays`: its lines and its failure), which a share's use under its lock holds
until the lock is let go. A call on the socket that fails, a receive or a send at the bottom of
`Below`, or an attempt to connect in the drive, is told to `socket_failed`, which the
transfer's failures keep in its report as C's socket filter keeps `os_errno` (cf-socket.c), and
a silent context drops; the report starts over without it with each transfer. A layer asks another layer something only through `query`. Only
`conn::*` and `multi::wait` call `Net`.

TLS's is the one layer pushed outside the tests (`conn::tls::TlsLayer`, §4.9): pushed by the
setup's last handshake, connected there through `connect` (`Stream::connect`, the top layer's
handshake over the ones below), and kept once the connection is up. A test's transfer may name
another (`Options::layer`, `cfg(test)`) that each direct connection it makes puts on its
stream once up, and `conn::layer::testing` holds those that arm each call (`Upper`,
`Holdback`, `WantsOut`, `Dying`). `shutdown` is called by the discard and the `ShutdownSet`
(§4.6), from the top layer down, one at a time, a layer done never asked again: TLS's says
goodbye, and `Lingering` (test-util, pushed on every connection a multi makes under
`Multi::linger_connections`) waits as one would. `LayerCx`'s trace is the connect machine's (`ConnCx` extends it) and, through `TlsIo`, a TLS
library's.

The bytes a tunnel's handshake read past its answer, which `rx` holds, are the first bytes the
TLS layer pushed over that stream reads: they move into the layer once, as it is pushed
(`Stream::push_over_received`), and its session reads them through `TlsIo` before it reads
below. That is what C's byte-at-a-time read of the answer comes to: whatever followed the
answer reaches the TLS handshake first, on both legs. A binding crate cannot implement
`Layer`, which stays crate-private: the core's `TlsLayer` implements it over the public
`curl_core::tls::TlsSession` a library makes (§4.9).

The transfer's capability (`ForTransfer`) carries what a TLS layer reaches through the
transfer: `bytes(kind, data)` for the SSL data a handshake and its records make (C's msg
callback, `CURLINFO_SSL_DATA_IN`/`OUT`), `configure_tls(native)`, the application's context
handler (`CURLOPT_SSL_CTX_FUNCTION`), called through the transfer's context, and `pause_recv`,
a handshake waiting for the application (`Curl_xfer_pause_recv`); the silent context of a pool
section lends none of it, as C's internal handle has no debug function and no SSL_CTX
callback. A connection's layers are
asked from the top (`LayerStack::query`, the first that answers): `LayerQuery::TlsNative` is
answered by the origin's TLS layer with a watch of its library's objects (§4.9, `LayerAnswer`
borrows it from the layer), `LayerQuery::Alpn` with
the protocol its peer chose of the offer, and `LayerQuery::TlsWaits` with what its session
waits for, which the pollset's trace says. The key log is not on `LayerCx`: the shim's
root and the tool own it and hand it to the backend.

### 4.4 HTTP/2 and multiplexing

**The session.** HTTP/2 is spoken by a session a binding crate makes (nghttp2,
`crates/curl-nghttp2`), behind the core's `http2::Http2` and `http2::Session`, as TLS is behind
`TlsSession`, with a fake for the tests (`http2::fake`, frames as lines). The seam is a binding's,
not a library-agnostic API: the binding's own failure numbers cross it only inside `FrameError`,
for C's messages; error codes on the wire are `H2Error`, and a window update names its stream or
none for the connection's. The core feeds the session the connection's bytes and takes the
bytes it wants sent as the session frames them (C's send callback): into one 16 KiB chunk
(`outbufq`, `crate::bufq::ChunkQueue`), passed to the connection whole each time the next frame
needs its room and what is left of it once the session frames no more, so the connection is
sent chunks cut across frames, as C sends them. What the chunk has no room for, the connection
blocking, stays in the session, which gives it again first; a frame is told sent once it is
taken whole. The session hands back events per stream (headers, data, end, window, close,
reset) and per connection (settings, goaway). An event the caller cannot take fails the session's
reading, as C's callbacks return `NGHTTP2_ERR_CALLBACK_FAILURE`; what C's callbacks call back
into the session for (consuming, resetting, resuming, windows) is gathered as the read runs and
done once it returns, in scratch kept on the request's stream between reads, so a body's frames
allocate nothing. The layers reach a session only through `http2::Latched` (C's `ngh2_shim`):
its first fatal failure is kept, every later call answers it without reaching the library, and
its questions answer nothing; a fatal failure in what was gathered fails the read it was
gathered for, as C's shim makes a callback's the read's result. A connection whose session
ended is dead, takes no more transfers than it has, sends no goodbye and resets no stream. Each response field is made into its line (`name: value\r\n`) in a buffer the
`H2Conn` keeps and lends to the read, as C's `ctx->scratch`, so a head's fields allocate nothing
once the connection has seen one as long.

The session lives on the `Conn` as its `conn::mux::Session` (`Session::H2`, a
`proto::http2::H2Conn` with the bytes it gave that the connection has not taken), above its
layer stack, not as a `Layer`: a `Layer` moves one byte stream, and the session moves many. It is
a `Part` over the stream (`Carrier`: the stream, its socket's trace and the connection's mark to
close), so the connection's health check and goodbye ask it first with no case for its version,
and a `Mux`, which answers what the pool asks of any session: the version it speaks and the
peer's limit on streams. The pool and the engine ask `Conn::multiplexes`, never a version; the
HTTP code reaches `H2Conn` by matching. What an HTTP connection speaks is found as it is set
up, once the chain below the setup filter is connected (`cf_setup_add_protocol_filters`,
`Curl_http_setup_filters`): HTTP/3 if its QUIC filter won; HTTP/2 if ALPN agreed on `h2`
(offered first where the handle has an HTTP/2 library and its version allows it,
`alpn_get_spec`) or by prior knowledge with no forwarding proxy between, the session made then
and its filter shown in the chain right below the setup filter, which is said to connect again
over it; otherwise HTTP/1. The connection then speaks it for good. FTP's protocol filter goes in
there too (`ftp_setup_filters`): the connection's `FtpConn` is put on, the greeting awaited, and
the login runs as the setup filter connects the chain again over it, each pass of the setup a
pass of the login (`cf_ftp_connect`). The login is a state of its own, `LoggingIn`: the
setup, its attempts over, and the ends the chain below FTP's filter connected between, which
C shows as CONNECTING still. The connection is up, timed and said
`Established`, once the login is over; `AUTH`'s TLS, made in place during it, is timed as the
connection's `APPCONNECT` and shown below FTP's filter in the chain. While it logs in, the
transfer waits as the login's back and forth does, its connect limit the setup's: the wait for
an answer counts it and runs out in the step ("server response timeout", `Curl_pp_statemach`),
before the step's end would judge it ("Connection timed out after"), and a login that fails
fails the connect. PROTOCONNECT then only moves to
PROTOCONNECTING, whose one pass finds the login over (C's FTP has a `connecting` and no
`connect_it`). What the connection speaks is one field, `conn::mux::Speaks`: not
found yet (`Unmade`, as a connection is made, and for good on one no HTTP request found it out
on), HTTP/1 (`Http1`, no session; a local connection's from the start), a session made (`Made`),
a protocol's own state with no session (`Line`, `conn/line.rs`'s `LineConn`: what FTP, IMAP,
POP3, SMTP, SSH, LDAP, RTSP and the test protocol `tcp:` keep of the connection between requests, put
on as their connect makes it), or its session out for a step (`Out`, naming the version). A step takes the session off the
connection for the call that drives it and gives it back after (`with_session`, `with_h3`), so
the lease is free beside it; while it is out the connection reads as having none, and only the
version taken out is given back. A new session goes only on a connection with none: HTTP/2's
where nothing was found yet or, by an upgrade, on HTTP/1; HTTP/3's as its handshake is done.

**The request and the response.** A request is made as C makes it: its head rendered in
HTTP/1's form with `HTTP/2` in its request line and traced as sent, then read back into the
stream's fields (`proto::http2::fields_of`, C's `Curl_h1_req_parse_read` and
`Curl_http_req_to_h2`): `:method`, `:scheme`, `:authority` from `Host:` and `:path` first, names
in lowercase, the connection's own headers left out, `TE` only as `trailers`. Neither chunked
framing nor an added `Expect:` goes over HTTP/2. The body goes into the stream's buffer, four
chunks of 16 KiB filled no further than they have room for (`sendbuf`), which the session frames
as the peer's window lets it: a full buffer takes nothing more, so the body is read no faster
than it goes and the buffer never holds more than its chunks. The body's end with no bytes left
goes as an empty send (`req_flush`). While the peer's window is shut, the stream's or the
connection's, the transfer's pollset, made from the connection as it is asked
(`H2Conn::adjust_pollset`), waits to read the peer's update instead of to write, but for what the
session itself has to send (`cf_h2_adjust_pollset`).

A response head reaches the HTTP head parser as C hands it on: the status as
`HTTP/2 <code> \r\n` and each field as `name: value\r\n`, through one entry that takes a whole
line (`HeadParser::line`, C's `http_rw_hd`), with no folding, no hold of a last line, no line
limit and no HTTP/0.9 decision; `feed` stays HTTP/1's assembler in front of it. The per-line
work (cookies, file time, codings, Negotiate, alt-svc, the header store) is `head_input`'s for
either. What the session reads for the stream is handed on as it reads it, as C's callbacks write
it: the head a line at a time, the body as the connection's would be, consumed as delivered, and
the trailers, held to C's limits (5,000 fields, 1 MiB), once the stream closes. The stream's
close is the response's end, as a connection's end is HTTP/1's (`stream_recv`,
`http2_handle_stream_close`): a reset fails it, but for a refused stream, made again
(`REFUSED_STREAM, retrying a fresh connect`), and HTTP_1_1_REQUIRED, made again in HTTP/1.1; one
closed before its head ended fails it too. A request over with its stream open resets it
(`http2_data_done`), in the request's `done`, which a transfer taken out of the multi reaches as
any other through `multi_done`.

**Upgrade.** Over clear text, a transfer that wants HTTP/2 by an upgrade
(`CURL_HTTP_VERSION_2_0`) and has a library asks for one on a connection that speaks HTTP/1
(`H1_HD_UPGRADE`): `Upgrade: h2c` and `HTTP2-Settings:`, its settings in base64url, both named
in `Connection:` after `TE`, and no `Expect:`. A 101 to it, its head handed on as an interim
one, switches the connection: the session is made from the settings the request sent, the
response comes on stream 1, the head parser reads a new head in HTTP/2 (`HeadParser::restart`),
and what followed the 101 is fed to the session (`Curl_http2_upgrade`). A server that does not
take it answers in HTTP/1.1.

**What hears a read calls the session.** nghttp2 lets its callbacks call into the session that
reads, and C's do: a stream's window set as its bytes are written, those bytes consumed, a reset
asked for as a frame is heard. `Session::recv` lends its hearer the calls a callback may make
(`http2::Streams`; `InRead` with the connection's routes), so each is made where C makes it, in
C's order, and nothing is gathered for after the read. A fatal failure of one ends the session
there and is what the read comes to (`Latched::recv`, `Curl_ngh2_session_mem_recv`).

**The connection's life.** An idle HTTP/2 connection with input waiting is not dead as an HTTP/1
one is: the session's `is_alive` reads the frames (a SETTINGS or PING), and it is alive unless the
session failed, a GOAWAY came or the session wants nothing more (`http2_connisalive`). The
peer's close with no GOAWAY before it is nothing for the session to read, so the connection is
still alive to the check, and the transfer that reuses it fails with `CURLE_HTTP2` as the close
reaches its stream, as C's does (its buffered read takes the end for no error). A
connection that shuts down has the session say GOAWAY first, with C's debug data, through its
`shutdown`, which never waits (`cf_h2_shutdown`). A read the session fails, whichever
transfer's step it is in, is the session's, not the stream's: the session (`H2Conn`) records it
once, is never read again, and closes its connection; every other transfer on it fails with
`CURLE_HTTP2` as it next reads (`[0] ingress: session is closed`), its stream not reset
(`DIVERGENCE.md`). So does one on a session that wants neither to read nor to write, as when it
said GOAWAY of itself for a peer that broke the protocol (`H2Conn::over`, `should_close_session`). A GOAWAY read wakes every other transfer on
it, as do the connection's end, its failure and the session's. After each read the session is
asked whether it takes another request (`Session::takes_requests`), which a GOAWAY or its stream
ids used up end: if not, the connection is marked to close (`h2_process_pending_input`), so no
search joins it, and the transfer that gives it back last closes it. A transfer's
failure, or its request's decision not to trust its stream again (`streamclose`:
`Conn::stream_close`, `Meta`'s own), closes no connection that multiplexes; only the
connection's own end does (`connclose`: a GOAWAY, a refused stream, a session failed). An
HTTP/3 connection a call ended takes no stream again (`Connection::ended`,
`!Curl_ngtcp2_valid`), so the request's end closes it as one the server shut down.

**Ownership.** A connection that multiplexes lives in its pool place, `Attached(Shared)`, which
holds its slot and route; an attached lease is a key, the `ConnId` and the stream, and
`Use::Leased(n)` counts the transfers on it. A step moves the `Conn` out of the place for its duration and back after, a
third owned value decision 9 allows; the place says it is out meanwhile, and a lookup that finds
it out is a bug. Each step checks the connection out of its place and back in after
(`Pool::check_out`, `check_in`), and a lease given back outside a step checks it out to be given
back. What reads a lease's connection outside a step (the pollsets, `tls_native`,
`CURLINFO_ACTIVESOCKET`) reads it through the pool (`Pool::slot_of`); one out with another
transfer's step waits on nothing of its own. The last lease given back decides the connection's
fate as `multi_done_locked` does.

A connection of the multi's own becomes `Attached` at the end of the step in which its first
request found it speaks HTTP/2 (the protocol's step cannot reach the pool): its slot moves into
the place, and the lease becomes a key; whether a lease is a key, its place alone says
(`Pool::is_attached`). A share's connection found to speak HTTP/2 is lent to the multi instead
(`Pool::borrow`): its slot moves into the multi's pool, out of the share's lock, and its leases
stay the share's, keys the multi's pool finds it by (the share and its id there). Its place in
the share's pool stays leased, with its number and against its limits, marked lent
(`Pool::lend`, unlocked as C sets `attached_multi`). A search of the share's pool judges a lent
connection by what the searching multi's pool says of it (`Pool::lending`, computed before the
share's lock is taken, in the share's order): one lent to another multi is seen and passed over
(`url_match_multi`). Every key given back is one use of the share's pool, as `Curl_cpool_return`
locks for each; the last gives the share its lease back (`Pool::release_lent`), to be released
as any.

**Joining and streams.** The search joins an `Attached` connection (`Pool::join_if`) that serves
the transfer's route and credentials, if the transfer may speak HTTP/2 or HTTP/3 and the multi
multiplexes (`CURLMOPT_PIPELINING`), the connection is not closing, and it has fewer transfers on
it than the multi's `CURLMOPT_MAX_CONCURRENT_STREAMS` and then than its session takes
(`Mux::max_concurrent`, C's `CF_QUERY_MAX_CONCURRENT`, asked only past the multi's limit), with
C's lines for each (`url_match_multiplex_limits`): HTTP/2's the server's
`SETTINGS_MAX_CONCURRENT_STREAMS`, or those it has once its peer is gone or its session failed; HTTP/3's those it has and the
streams the peer still allows, QUIC counting those opened over the connection's life, the
multi's limit before the peer says, none once it shuts down, its answer traced as C's QUIC filter
traces it. The transfer giving a connection back asks it too, once none is on it and nothing else
closes it (`multi_done_locked`): one that takes none is closed, "was shutdown by server". The session's streams map to their transfers (`H2Conn`'s routes,
set as a request opens its stream and let go as it is done); the session's events and body reads
come with the transfer their stream is routed to, looked up as they come. What the session reads
for a sibling's stream goes to it as it is read, in the order C delivers it, by lending that
sibling's request to the step (`StepCx::lend_sibling`), its run read as out meanwhile (§2.7), and
a copy of the step's watch of the connection's TLS
objects lent with it (§4.9), which reads none once the session is gone; the sibling is
marked to run, not stepped in the same pass. A paused sibling's bytes wait in its pipeline's
paused output, as C's client writer holds them. A sibling's body is read from its own buffer as
the session frames it, and the streams the session closes as it sends are told once it is done.

A leased connection's place keeps a verdict for others' searches, written only at the end of its
lease's step (in a share's pool unlocked, as C reads `bits.multiplex`): pending while it is set
up or its first request has not found what it speaks (an `h2c` upgrade unanswered counts as not
found), single-use once it speaks HTTP/1. A transfer that may multiplex and finds a pending one
says so ("not open enough"), and with `CURLOPT_PIPEWAIT` (which the tool sets for `--parallel`
unless `--parallel-immediate`) waits in PENDING for it, unless a single-use one to the route,
with no multiplexing one, says the server does not multiplex (`url_match_result`). Each is
noted once it reaches the transfer's origin (`Route::reaches`), before its proxy, TLS and
authentication are compared, as C notes it in `url_match_conn`; the notes are said as the
search returns, before a connection is made or attached, so the tool's ids name none for the
transfer (`[1-x]`). A connection
found to multiplex, or an upgrade's answer read, is news the multi takes as a step
next starts (§3.5, "A connection changed"), which lets one waiting transfer look again, as does
one given back and one newly made. A transfer pipewaiting on a connection being made thus looks
again as it is, and makes its own if that one takes one request at a time.

**Windows.** Each stream's receive window is the one its transfer asks for
(`cf_h2_update_local_win`): the most once its head is in, what a receive limit allows under one,
none while its output is paused or failed, so that the server holds back what would only be
buffered. It is asked for as each piece of the response is written to the transfer, in whichever
transfer's step the session read it, and again as the transfer next reads; a window grown tells
the peer by how much. A pause or unpause tells the stream as C's `http2_data_pause` does: from
outside a step (`Multi::pause`) the window is set and the update
sent before the pause returns, the connection checked out of its place for it, and `stream now
(un)paused` said; one a write asked for in a step (the write handler's pause, or a handler
pausing its own transfer) is said once the session's read returns and the window it asks for is
set, where C sets it inside the write. A pause asked while another transfer's step has the
connection out reaches the stream only: its next read sets the window, and nothing is said.

**Server push.** The client says it takes pushes (`SETTINGS_ENABLE_PUSH`) when the application's
events do (`MultiEvents::on_push`). A promise heard by one of the multi's own transfers (a
DoH probe's) is refused before the application is asked (`push_promise`'s `state.internal`). A
pushed transfer's run inherits its parent request's first origin (`FirstOrigin::inherited`)
and is never made again, by a retry or HTTP/1.1's (`AskedBy::Push`, C's `never_retry`). A
PUSH_PROMISE's fields come to the request whose stream it is beside, which keeps them as C does (`name:value`, at most 1,280) and fails the read on one
naming another authority (`on_header`). On the promise, the request makes the pushed transfer's
`Easy` as `h2_duphandle` does (`Easy::pushed`: libraries, share, the write, header,
debug and progress handlers; not the cookie engine, so its cookies are off even on a share that
keeps them), sets its URL from the pseudo-fields, refusing one of another
origin unasked, and offers it with the fields (`MultiEvents::push`). Taken, the transfer is
added from inside the step (the add's part that a step can make, `insert`; the engine's parts
carry the timer rows and the counts for it): its run starts in PERFORMING in its own context,
as `with_sibling` lends one, with a request on the promised stream waiting for its head and a
key to the parent's connection, one more user found by no search (`Pool::pushed`); a
connection of the multi's own not attached yet is attached then, and a share's not lent yet is
lent then (`StepCx::pushed_lease`), as the step would at its end. The promised stream is routed to it at once,
within the read, so the frames that follow the promise go to it as a sibling's; the room to
route it is made before the offer, and a push without it is refused unasked. Refused, the
stream is cancelled; failed (`CURL_PUSH_ERROROUT`), the parent fails too. Taken, and then
unable to start (only for memory), its stream is cancelled as a refused one's and the
transfer is taken out as the parent's step ends, with no message, its `Easy` and owner handed
back through `MultiEvents::unpushed` for the host to close, as C closes the handle it added
(`discard_newhandle`); C does it inside the read (`DIVERGENCE.md`).

**Priorities.** A request's priority (RFC 9218, `options::Priority`) goes in its
head, as `Priority:`, unless it is the default or the application writes its own; its weight (RFC
7540) goes with an HTTP/2 stream's head. Each stream keeps what its server was told (`Told`,
`H3Stream::told`), and is the one place that tells it more: an HTTP/2 stream as it opens, whose
head's priority the session does not know, and any stream whose transfer's options have changed
since. `Multi::priority_changed` (`Curl_conn_ev_prio_changed`) reaches the connection at once from
outside a step, and marks the transfer dirty to send what that queued; from the transfer's own
handler, whose step has the connection, the step tells it before it sends what it leaves
(`h2_egress`, `h3_recv`). A failure to tell is traced, and fails only a request being opened.

An idle connection's health is looked at each time the prune or a reuse meets it, multiplexed
or not (`Curl_cpool_conn_seems_healthy`); C spares only a connection in use a second look
within a second, and neither its prune nor its reuse looks at one in use.

The upkeep (`curl_easy_upkeep`, `Curl_cpool_upkeep`; `Easy::upkeep`, `Multi::upkeep`) visits
every connection of the calling handle's pool the pool holds, idle, reserved or attached
between steps; one leased whole is its transfer's and is passed over. Each is due once the
caller's `CURLOPT_UPKEEP_INTERVAL_MS` has passed since `Conn::upkept_ms`, milliseconds
since it was made, set as it is found connected, at every lease given back and at each
keep-alive (`lastupkeep_ms`). A due connection asks its session to keep it alive
(`Part::keep_alive`): HTTP/2 sends a PING, at once on a connection with no stream open, else
with its transfers' next send (DIVERGENCE.md); HTTP/3, whose QUIC connection keeps itself alive
on its own timer, the layers and an HTTP/2 proxy's tunnel send nothing, as C's filters pass it
down to a socket that does nothing. An idle connection whose keep-alive fails is closed; the
caller hears nothing of it, as C fails it to the multi's admin handle.

A share's connection lent to a multi is that multi's while it is lent, and the share's pool
keeps only its place (`Leased`, `Loan::Lent`), with no way to the multi, the caller's or
another. The upkeep of a share's pool asks instead: it marks the place with the time and the
caller's interval (`UpkeepAsk`), and the multi holding the connection keeps it alive as asked,
judged due at the time asked, not when it gets to it. The multi takes the mark under the
share's pool's own lock, never the application's, as C keeps the connection's fields: as a
transfer on the connection sends (`h2_egress`), its PING going with that send, and as a
transfer gives the connection back, before the return starts the interval again, so a
connection given back before its multi sends on it is kept alive first. Asked twice before it
is taken, the place keeps the ask most overdue, and the connection gets one PING for both. A
handle with no multi asks the share's pool as any other, as C's release build walks the share's
pool with the handle as its admin (`Curl_get_admin`, whose debug build asserts there). C sends
the PING as it is asked; a lent connection is in use, and its PING goes with its transfers'
next send as on any connection in use (DIVERGENCE.md).

### 4.4.1 HTTP/3

**The libraries.** QUIC and HTTP/3 are spoken by a binding crate (ngtcp2, its crypto for the
build's TLS library and nghttp3, `crates/curl-ngtcp2`; or quiche, `crates/curl-quiche`) behind the core's `http3::Http3` and `http3::Connection`, shaped
as `http2`'s seam is: library-shaped, the libraries' failures crossing only inside `QuicError`
(which library, a TLS failure of the QUIC library's apart, which call, its code and text) for
C's messages. No other number of the libraries' crosses: a callback's call into the other library
is told as a `Result<(), QuicError>`, printed as C prints its return; a close's type is a
`CloseKind`, its number said only for the traces, its code read for a TLS alert or a refusal by
`CloseError`'s own methods; a request refused as the connection closes is
`SubmitFailed::Closing`. The ngtcp2 library is linked statically
from the copy `inventory/measure/deps.py` builds, the version the C oracle uses. The connection
is made over a TLS session already made (`TlsBackend::quic_session`, a `QuicTls`), which it
keeps. The binding of ngtcp2 owns the session and frees it first, as C frees its TLS before ngtcp2.
Each binding refuses a session of a library its crypto does not read (`ConnectFailed::Crypto`)
before reading any of it: the session's objects carry the kind of library that made them
(`TlsNative::kind`, a `TlsKind` each backend gives them in its unsafe module, as
`TlsNative::new` is unsafe; `TlsNative::other` makes those of no library a QUIC library reads), checked against ngtcp2's crypto as the
context is set up and the connection made, and against OpenSSL's family by quiche, which also
needs the session to be one that can be handed over (`QuicTls::quiche`, a `QuicheTls`, which only
OpenSSL's session is). The quiche library takes the session's SSL itself and frees it as its connection drops: the session gives it
up (`QuicheTls::give_up_session`, curl-openssl's `Held::Given`, which never frees it) and keeps
the context, callbacks and BIO method the SSL uses, and the binding drops quiche's connection
before the session (its fields' order). The core feeds it one datagram at a time and
asks it for one packet at a time; batching, GSO and the socket are the core's.

**The TLS library's part** (`lib/vquic/vquic-tls.c`). Each TLS backend with QUIC makes its own
QUIC session (`TlsBackend::quic_session`), in its C order: the transfer's settings, the QUIC
library's setup of the library's object at the point C calls it (`QuicContextSetup`, given
`Http3::setup_tls_context`: OpenSSL's context, GnuTLS's session,
`ngtcp2_crypto_gnutls_configure_client_session`, wolfSSL's context,
`ngtcp2_crypto_wolfssl_configure_client_context`), then the ALPN `h3` and a resumed ticket.
`curl-ngtcp2` is built for one TLS library (its `openssl`, `gnutls` or `wolfssl` feature, which
`curl-backends`' TLS feature names) and links that library's
`ngtcp2_crypto_*`, which finds the connection through the library's own pointer on the session
(OpenSSL's and wolfSSL's application data, GnuTLS's session pointer): curl-ngtcp2 sets it, and
the TLS crate never uses it for a QUIC session. The records are the QUIC library's: a QUIC
session never reads or writes the connection. The session keeps the peer's tickets with the
transport parameters, as C's per-library new-session callbacks do, only where the transfer keeps
sessions; the peer is checked, by the backend's own check, inside the handshake's end, and a
failed check forgets the peer's kept sessions. The connection keeps the check's word as a
`PeerCheck` (`conn/quic.rs`): `Unchecked` until the `HandshakeDone` event reports it, then
`Checked`, holding the backend's `Checked` (`DriveCall::handshake_done` gives it), or `Failed`;
a `Checked` made for another session's identity is `Failed`. `Unchecked` is usable only while the library says the handshake is under
way, as a connection sending early data uses it: once the handshake is done, an unreported
check fails the connect and every send and receive after (`Quic::verified`). The HTTP/3 proxy is OpenSSL's alone, as C's
CMake has `USE_PROXY_HTTP3` only with OpenSSL: the `proxy-http3` feature, which only the
`openssl` features take, claims it, and without it `CURLPROXY_HTTPS3` is `CURLE_NOT_BUILT_IN`
and `--proxy-http3` the tool's unsupported option.

**quiche** (`lib/vquic/cf-quiche.c`). C's quiche filter is the same connection spoken another
way, so the core is told which (`Http3::flavour`, a `Flavour`) and speaks it: its traces
(`quiche_send_request() -> N`, `<- [HEADERS]`, `cf_recv(len=..) -> .., total=..`), sends (each
burst of up to ten packets sent as one shorter than the largest comes, that largest its segment
size, until quiche has none), a stream held back as `H3_ERR_STREAM_BLOCKED` made again as the
transfer next sends, a draining connection failing the connect as a weird reply and a receive
as `CURLE_HTTP3`, and its close (the application's, no error, its packet not sent). The quiche library has
no callbacks: what it read is polled once all the call's datagrams were read
(`Connection::ingress_done`, `cf_poll_events`), and the connection is found established after
the connect call's flush (`Connection::egress_done`), the handshake said complete before the
peer is checked; both run inside `QuicTls::drive`, as every quiche call that may move the
handshake on does. The quiche library opens its windows itself, holds a body's bytes as it takes them and
has no early data: C's filter passes its TLS no session callbacks, so a connection over it
keeps no session the peer gives, but looks one up and resumes one kept already
(`SessionPeer::keeping_none`). The quiche library runs over BoringSSL alone: the `quiche` feature is the
OpenSSL backend over the BoringSSL quiche's build makes, the quiche crate built without its own
(no `boring` crate), so the program holds one copy, and C's CMake builds no HTTP/3 proxy with
it. In the debug build quiche's allocations go untracked, as C's quiche makes them in its own
library.

**Callbacks.** Each call that may move the handshake on (reading a packet, writing one, its
timers) runs inside the session's `QuicTls::drive`, which lends the libraries' callbacks a
`DriveCall`: the transfer's `TlsCx`, and the check the handshake's end runs inside ngtcp2's
callback, so nothing of the peer's is read before it is checked. The callbacks reach the
connection's state by one raw pointer and hold no reference to it across a call into either
library, as ngtcp2's reading of stream data calls nghttp3, which calls back in turn. What passes
between the two libraries (stream data read, acknowledged, closed, reset, unblocked; framing
consumed; the connection's window as body data arrives) the binding does inside the callback as
C does; what C's filter traces or decides is told to the caller as an `http3::Event`, with the
transfer: the connection's own (`ConnEvent`: the handshake's end, HTTP/3 failing to set up, the
streams the peer allows), which `Quic` hears, or a stream's (`StreamEvent`, with its id), which
`Quic` hands to who hears the call's streams (`LayerCx::h3_event`, one call per event: a
packet's data is one), so that neither consumer has a case it cannot be told. Where C's
callbacks act on the connection for the caller (a stream's receive window,
`cf_ngtcp2_upd_rx_win`), the caller does it once the call returns, which changes nothing on the
wire before the connection next writes.

**The driver.** `conn::quic::Quic` is C's `vquic.c` and `cf-ngtcp2.c`'s connection half over
the seam: egress collects the library's packets into runs of one size, each sent in one call the
kernel cuts (`UDP_SEGMENT`); a packet larger than the run, which may probe the path's MTU, is
sent apart from it; a datagram too large for the path is lost and counted as sent; a failed cut
(`EIO`) sends a datagram at a time from then on; a blocked send keeps its packets and asks to be
called in a millisecond. Ingress reads batches of datagrams (`recvmmsg`, GRO) into the multi's
one receive buffer, lent and given back across the call, at most 1000 packets a pass; a
datagram's packets go to the library in one call (`Connection::read_packets`), so what its
callbacks reach is set up once a datagram, not once a packet. Windows,
which has neither, sends each datagram with a `send` of its own from the start and receives one
at a time with `recvfrom`, traced by those names, as C's build there does. The
library's timer is armed as the transfer's `QUIC` timer, in whole milliseconds rounded up, a
wait from now that any multi stepping it arms. With ngtcp2 it keeps a timer still to come by
less than that, in whole milliseconds (`Curl_expire_latest`, `Deadlines::arm_no_later`), so an
earlier call is never put off; a step weighs it against the timer as the step started
(`StepCx::quic_armed`). With quiche it is armed as asked. Every library call is given the time read again
then (`Curl_cf_ngtcp2_io_ctx_update_time`) from the clock the connection was made under, which
it keeps (`SharedClock`, the multi's one clock: the system's, or a test's held once): whichever transfer, multi or share
uses it later, the library is never handed a time before one it had. A fatal error closes the
connection, its close packet sent at once. The transfer reaches all of this through `LayerCx`,
and where the datagrams go through `QuicIo`, asked for at each call: the socket stays in the
connection while the library's events reach the transfers.

The room a connection on a socket receives in is the multi's (`RecvRoom`, C's `xfer_sockbuf`,
kept beside its byte buffer in `Rooms`, §4.1; a `Lent` of the room, none until made), one per multi, made at the first receive and lent to one receive at a time. It is
a `curl_os::net::DatagramRoom`, a batch of slots whose bytes are unwritten until a receive writes them, as the
buffer C `malloc`s is: the room remembers how far each slot was written and gives a datagram's bytes only that
far, so no byte is read that nothing wrote, and a receiver that writes into bytes (Windows' `recvfrom`, a test's
socket) is given its slot zeroed once. A room the allocator zeroes is written whole for each multi, a megabyte
and a half for each of the tool's serial transfers. Every
`LayerCx` says what it lends (`recv_room`), the step's and the drive's the multi's room, a
context over another's that one's, the multi's own work on its pool and its shutdowns the
multi's as C's admin handle borrows it, and a context with no multi none, the receive then
making one for the call as C mallocs one with no multi. A second loan while the first is out is
a receive inside a receive on the room, which nothing makes: it asserts. (`LayerCx` carries the
room, the QUIC timer and the streams' events since a connection to an HTTP/3 proxy works as a
layer of the origin's stream, given only a `LayerCx`.) The calls on a connection lend what
they are for: a request's step (`H3Step`) the streams' transfers; a call into the proxy's
connection (`h3proxy::Tunnelled`) the tunnel; a
pooled connection's check or goodbye (`quic::Lone`) streams no transfer has and no timer; an
attempt's (`quic::Over`) the drive's, which lends a timer of its own and no early data, since a
connection sending it is connected at once and its handshake ends past the race. Where a call's
datagrams go is the call's context's to say, the connection holding no flag of it:
`QuicIo::via` gives the context back as a `SocketIo`, which reaches the connection's own UDP
socket, or a `LayersIo`, which reaches the layers of a stream, the one fact behind the choice
being the connection's transport for an open connection (`Transport::Datagram` or `Stream`,
`Carrier::quic_call` for a pooled connection's check and goodbye, `Conn::datagram_socket` for
a request's step) and the attempt's kind for a handshake (the race's socket, or the tunnel's
stream in `multi/state/quictunnel.rs`); `Over` is either, by what it is over. A connection
whose datagrams go through a proxy's CONNECT-UDP tunnel sends each datagram to the stream's
layers on its own (`LayersIo::send_below`), a run cut at its
segment size and only a whole datagram sent (`vquic_cf_send`), and comes back one per receive
into a room of its own (`tunnel_inbuf`), C's 64 KiB or the path's largest datagram if larger,
made zeroed at its first receive and grown as that grows, at most 1000 a pass (`recv_below`,
`progress_ingress(sub-filters)`): the multi's room is the proxy connection's below it, which
receives while the origin's receive runs. What the layers hold from before is flushed as
each egress starts (`flush_below`), as C flushes its filters before it drives them.

**A request's stream.** `proto/http/h3.rs` is C's `h3_stream_ctx` and `cf_ngtcp2_send` and
`_recv`, in their order: each call reads what came first, sends after, and sets the timer, the
trace C's. For the call the session is lent out of the connection (`Conn::session_home`, §3.6) and the
request's step is the libraries' context, `H3Step`: what the library tells of a stream goes to
the stream's transfer as it is read, the stepping one's own or a sibling's through
`lend_sibling`, routed by `conn::mux::Routes`, which HTTP/2 shares; a stream no transfer has is
heard as C's callbacks hear one without user data. A sibling is marked to run only for its head's
end, its stream's close or reset, and its flow unblocked once blocked, as C's callbacks mark it;
its body, written to it as it is read, is not (HTTP/2's siblings are marked for every event). The response's head reaches the request a
line at a time, as HTTP/2's does; the windows its reading opens are opened once the call
returns. How the stream ended is one field, closed or reset with the peer's error (C's `closed`,
`reset` and `error3`). The library's timer, set in a step, is armed on the transfer after it. The stream is
done with as the connection hears the transfer is (`Curl_conn_ev_data_done`), after the
request's own end. A failure of the connection's own, a read that failed or the library's call
failing, is every stream's on it, whichever transfer's step met it: `Quic` counts them, and a
call under which the count moved has every other transfer on the connection run at once
(`with_h3`), so each meets the connection as it now is, as C's quiche filter marks them
(`cf_quiche_do_expire`); C's ngtcp2 filter leaves them to their own socket events and timers
(`DIVERGENCE.md`). A stream the HTTP/3 library refused is said on its own transfer (`error on
known stream`).

**The connection's life.** A kept connection is dead once it shuts down, or once idle, since its
last datagram went or came, past the idle timeout the peer gave, in milliseconds; else it
is as its socket is, and input waiting on it is read there and then, alive if that reads
(`Curl_cf_ngtcp2_cmn_conn_is_alive`). Its goodbye is the close packet, sent as the pool shuts it
down (`Curl_cf_ngtcp2_cmn_shutdown`). Neither call has a transfer stepping it: the connection is
given `quic::Lone`, a context in which every stream is one no transfer has, the receive room is
the one the call lends and no timer is armed.

**Request bodies.** nghttp3 points at a body's bytes until the peer acknowledges them, so the
binding holds them: chunks of 64 KiB whose room is reserved as each is made, so that what is
added never moves what was handed; at most ten, as C's `sendbuf`; a chunk goes once all of it is
acknowledged. A cancelled stream's body stays until ngtcp2 closes the stream. The binding alone
says when the body ends (its `ended`, all it holds handed). The body ends only by the sender's
`eos`, as C's `sendbuf_eos`: `write_body` is given it with the last bytes, or with none once the
reader says the body is done after its bytes went (`req_flush`'s send of none), and a body taken
whole with it ends. An upload cut short never says so, and its stream is closed without an end
of stream. The body's bytes that came with the head go into the stream as it opens
(`h3_stream_open`; for quiche once it is said opened, `h3_open_stream`). The head ends the
stream when the send that opens it carries the end and no body bytes; otherwise the stream has a
body, of no bytes if none comes, ended by a send of none. A send with as much in flight as the stream's ideal, or
that the binding has no room for, is AGAIN and sends nothing; the transfer's pollset, made from
the connection as it is asked (`H3Conn::adjust_pollset`), then waits on what the peer says rather
than on the socket's room (`cf_ngtcp2_adjust_pollset`).

### 4.5 Route and reuse

```rust
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Route {
    dest: Destination,                 // host:port, or connect-to / UDS peer
    transport: TransportKind,
    proxy: Option<ProxyRoute>,         // type, peer, credentials
    tls: Option<OriginTls>,            // wanted, or made: every field that affects the handshake (§4.9)
    ip: IpPrefs, local: LocalBind,
    proto: ProtoFamily, scheme: SchemeConfig,
}
```

Built so far: `enum Route { Local, Net(NetRoute) }`, with `NetRoute { origin, via, proxy, tls,
cold }`; `tls` is the origin's TLS, from the start (`OriginTls::Start`, a scheme
with `PROTOPT_SSL`) or the STARTTLS upgrade's (`OriginTls::Upgrade`), each a `RouteTls`:
`Wanted` on a transfer's route, `Made` on a connection's (§4.9); `cold` is `RouteCold { ip,
delegation, proxy_delegation, local, login, use_ssl, ftp, ssh, login_setup, login_options, haproxy, socks, doh }` behind one shared pointer, none when a route
has none of it, as few do (it keeps every connection's slot at C's size): the `IpVersion`
other than any (`NetRoute::ip`), the GSS-API delegation to the origin and to the proxy, the local end, the credentials a connection logs in with for a scheme without
`PROTOPT_CREDSPERREQUEST` (moved there from the request, which then holds none), the
`CURLOPT_USE_SSL` level, what FTP and SSH set up with (FTP's account, `CCC`, `AUTH` order
and `EPSV`/`EPRT`), how a SASL connection logs in (`LoginSetup`: the mechanisms allowed, the
initial response; and apart from it the login options), the PROXY line, the SOCKS5 logins, and who answers its names where that is DoH. Each is taken
as the leg starts, and a connection's set-up reads it there, never from the transfer's options,
where C reads some later (DIVERGENCE.md). `Peer` is C's
`struct Curl_peer`: the `Scheme` (its row in the scheme table, below), the host as the URL names it, the port, the IPv6 zone and its scope (a
numeric zone as it is, a name as its interface's index by `if_nametoindex`, one naming no
interface none; `CURLOPT_ADDRESS_SCOPE` replaces the zone on the URL's peer), made once per
leg and shared by the transfer, as its origin, and the connection it sets up. A host the URL,
a proxy's URL or a connect-to entry names in Unicode keeps its ASCII form beside it (C's
`hostname` apart from `user_hostname`), which the handle's IDN library makes
(`Libraries::idn`, libidn2's `idn2_lookup_ul` in `crates/curl-idn2`, non-transitional IDNA
2008, then 2003's transitional): the name it is resolved, sent (`Host:`, a forwarding proxy's
target, `CONNECT`), matched, verified and looked up in `.netrc` by; a name that does not
convert, or converts to nothing, fails the transfer as a malformed URL. Without an IDN
library the name goes as it is, as from a C build without one. The traces that show a host
show it as the URL names it. `Url::get_with` converts a host for `CURLU_PUNYCODE` and
`CURLU_PUNY2IDN` with the library the shim gives it. `via` is the
peer a connect-to entry names in the origin's place (C's `via_peer`, `conn/connect_to.rs`),
none when it names the origin itself; the setup resolves and connects to `via` if there is
one, and the traces name it where C's do. Matching is `Route::serves`, in C's order two
stages: `reaches` (`url_match_connect_config`, `url_match_destination`), which come before the
search notes what it saw, then `suits` (`url_match_proxy_use`, `url_match_ssl_config`,
`url_match_auth`'s delegation). It asks the same origin by `Peer::same_destination`, which is
`Curl_peer_same_destination` (the host in any case, and the zone by its scope, or by its text
when it has none), of the same scheme or of one whose protocol is the connection's scheme's
family (`Scheme::serves`, from the generated table: an HTTPS or IMAPS connection reaches an
HTTP or IMAP transfer, never the reverse), the same `via` by its destination or none on both,
the same `IpVersion` unless the
transfer takes any (`url_match_conn`, `url_match_destination`), and TLS made with the same
settings (`TlsView::same`) or none on both (`url_match_ssl_use`, `url_match_ssl_config`), and the same local end
(`url_match_connect_config`): the same interface as written, or none on both, and the same
ports when the transfer names an interface or a port. A line protocol's connection
(`suits`) is reused only by the same credentials, compared in constant time
(`url_match_auth`, `Curl_creds_same`), and by the same upgrade settings when either side may
upgrade or the scheme has `PROTOPT_SSL_REUSE`; `Conn::serves` reads whether the connection
is under the origin's TLS from its layers, as STARTTLS adds one, and refuses one in the
clear to a transfer that requires TLS (`url_match_ssl_use`'s `require_tls`). Beyond C, it is
reused only by a transfer that would log in alike: the same `LoginSetup`, compared whole by its
`Eq` (a route without one holding the defaults), so that a field added is compared with the
rest. The login options are not compared, as in C: upstream documents them as a login property
that does not affect which connections are reused (`CURLOPT_LOGIN_OPTIONS.md`), so they are kept
apart from `LoginSetup` and named in `suits` with that reason. Beyond C too, one in the clear
that did not ask for TLS serves no transfer that would try it, and an FTP one only a transfer
asking for TLS with the same `AUTH` order (DIVERGENCE.md). Plain HTTP never takes an HTTPS
connection that reaches it: its TLS settings are none, the connection's are not, as C's
`url_match_ssl_use` refuses it for lack of `PROTOPT_SSL_REUSE`. `Peer`'s `Eq` is
`Curl_peer_equal`, the scheme and the destination, which the credential gate, Digest and
Negotiate's binding compare. It,
`ProxyRoute`'s key, `Peer`'s `Eq` and `TlsView::same` destructure every field without `..`,
so a field added later does not compile until it is compared; the exceptions are named where
they are made (the transfer's `IpVersion::Any`; `auth_only`, which `Conn::serves` checks against
what the connection did; a peer's host, compared as its name; whether ALPN is offered, which C
keeps on the handle).

The proxy is chosen at setup, after the connect-to entries (`Curl_proxy_init_conn`): the
options' (`Options::proxy`), or else the one the environment names for the scheme
(`conn/proxy.rs`, `detect`, never `HTTP_PROXY` in upper case), unless the no-proxy list names
the origin's host (`excluded`, unit 1614's cases); an empty proxy turns the environment's off.
`ProxyRoute { kind, peer, creds, forward, pre }` joins the route, the SOCKS pre-proxy in front of
an HTTP one shared (`TryArc`), as few routes have one, and two routes match only through
the same proxy, compared without its scheme, as the same user and the same way
(`proxy_info_matches`, `origin_is_proxy`), dialed in the same IPv6 scope
(`CURLOPT_ADDRESS_SCOPE`). A plain HTTP request goes whole to an HTTP proxy
(`forward`): the route's origin is then the proxy's peer, so one connection serves any origin
through it and the traces name the proxy, and the request names the whole URL without its
fragment or credentials (`Request::forward`, made from the `Url` before it goes to the report)
with `Proxy-Connection: Keep-Alive`; the response's `Proxy-Connection` keeps or closes the
connection (`Asked::http_proxy`). A tunnel (`CURLOPT_HTTPPROXYTUNNEL`, a connect-to peer, or
an `https` origin, which never goes whole) is set up with `CONNECT` (`multi/state/tunnel.rs`), SOCKS4, 4a and 5 with their handshakes
(`conn/socks.rs`, driven from `multi/state/socks.rs`), over the connection to the proxy the
setup dialed. An HTTPS proxy (`https://`, refused as `NotBuiltIn` without a TLS library)
speaks TLS before anything else goes to it (§4.9).

**The scheme table is generated** (`gen/schemes.py`) from `lib/protocol.c`'s `Curl_scheme_*`
rows and `lib/protocol.h`: each scheme's name, its `Protocol` and family (the protocol without
TLS: `imaps`'s is IMAP), its default port, C's `PROTOPT_*` flags as named bools (a flag the
generator does not know fails it) and whether the reference build has it. `Protocol` is
`version::Protocol`, public and `#[non_exhaustive]`, without C's bits; the shim's
`CURLPROTO_*` bit and scheme name for each are generated beside it (`curl-sys-abi`'s
`protocols.rs`). A `Scheme` is a row of that table, the tests' own schemes rows of theirs; two
are equal by name. What this build implements stays written by hand: `ProtoState::start` and
`version().protocols`.

`Route` is computed once per leg from the `Target` and options and never mutated. Matching is
`candidate.route.reusable_for(&needle)`: `Eq` on each sub-struct plus the deliberate
asymmetries (a TLS connection may serve the plain scheme, STARTTLS reuse with
`PROTOPT_SSL_REUSE`, HTTP-version allowances, MAXLIFETIME, busy non-multiplexed, max streams,
another multi). The dial, TCP or QUIC, is not compared, as C compares no transport: the version
a connection speaks must be one the transfer allows (`url_match_http_version`), so a transfer
that asks for no version takes a connection in HTTP/3, and one that allows HTTP/3 alone passes a
connection in HTTP/2 over (`not reusing conn #N, we do not want h2` in the debug build, as the
search passes it). A field added to `TlsOptions` or `SchemeConfig` joins the comparison by
construction, which is the class behind CVE-2021-22924, CVE-2022-27782 and CVE-2023-27535/27538.
The transfer's authority (origin, credentials) lives on its `Target`, never written onto a
shared connection (C's `url_conn_reuse_adjust` has no counterpart). Idle connections are
health-checked before reuse; input pending on an idle HTTP/1 connection makes it unhealthy
(1701), on an RTSP one not.

The one exception is HTTP Negotiate, whose authentication C binds to the connection
(`proto/http/negotiate.rs`, lib/http_negotiate.c). Its state lives on the `Conn`, as
`negotiate: Option<Box<Negotiate>>`, made the first time a transfer negotiates on it: for the
origin and for the HTTP proxy each, C's `http_negotiate_state` and `proxy_negotiate_state` and
a `negotiatedata` (the context, the step's progress, the `Persistent-Auth` flags), and for the
origin the binding — the origin and the credentials (C's `creds` and `creds_origin`) the
connection authenticated as. A tunnel's `CONNECT` negotiates with the proxy before there is a
`Conn`: the transfer setting it up holds the box in `Connecting` (kept across a redial, as C
keeps it on the connection whose filters it makes again) and hands it to the `Conn` as the
connection comes up. The pool asks `Conn::serves_auth` with the transfer's `Wants` (whether it
wants Negotiate, its credentials and its origin; whether it wants Negotiate of the proxy with
credentials for it) after `Route::serves`, as C's `url_match_auth` and `url_match_auth_nego`:
a connection bound to credentials serves only those, one mid-handshake with the origin serves
only a transfer negotiating as the same credentials with the same origin, and one negotiating
with its proxy only a transfer negotiating with it — the proxy's credentials, its service
among them, are the route's. The delegation asked (`CURLOPT_GSSAPI_DELEGATION`) is the
origin's alone; a proxy's GSS-API contexts, Negotiate's and SOCKS5's, delegate as
`Proxy::delegation` says, none unless a Rust caller sets it (`negotiate::delegation` picks by
side). Both are part of the route, in `RouteCold`, compared in `Route::serves` (url.c:882). A connection whose handshake with
either peer is in progress (state `Recv`) is kept even when the transfer forbade reuse, as
multi.c keeps it. Negotiate runs only with a GSS-API library on the handle; without one the
challenges are still read, so `CURLINFO_HTTPAUTH_AVAIL` has the bit, which the shim reports only
where the build claims SPNEGO.

Over HTTPS each step is bound to the origin's TLS channel. Before a step, after the checks of
an empty challenge, the request asks the connection's `Stream` for its `channel_binding`, which
only the origin's TLS layer answers (`TlsSession::channel_binding`: RFC 5929's
`tls-server-end-point:` and the certificate's hash, nothing, or a failure). The proxy's
Negotiate gets the origin's binding too, never the HTTPS proxy's, as C's
`Curl_ssl_get_channel_binding` finds only the `SSL` filter. A failure resets that side and fails
the request; while a tunnel is set up there is no binding, the origin's TLS having no peer yet.

### 4.6 Pool and lease

```rust
#[must_use]
pub struct ConnLease { id: ConnId, conn: Option<ConnSlot>, home: Home }  // no Clone/Copy
pub enum Home { Multi, Share(Share) }      // the pool the lease came from and goes back to
impl ConnLease {
    pub fn connect(&mut self, cx: &mut dyn ConnCx, options: DriveOptions)
        -> Result<Connected, ConnectError>;                     // Connecting, Established, AlreadyUp
    pub fn get(&mut self) -> &mut Conn;                                         // once up
    pub fn home(&self) -> &Home;
}
impl Pool {
    pub fn find(&mut self, here: &Home, route: &Route, rules: ReuseRules, net: &mut dyn Net,
                now: Instant, notes: &mut Vec<PoolNote>) -> Result<Option<ConnLease>, OutOfMemory>;
    pub fn add(&mut self, here: &Home, route: Route, closer: Closer, limits: AddLimits,
               net: &mut dyn Net, now: Instant) -> Result<Acquired, OutOfMemory>;
    pub fn release(&mut self, here: &Home, lease: ConnLease, finish: Finish, limit: Limit,
                   net: &mut dyn Net, now: Instant) -> Released;
    pub fn close_idle(&mut self, net: &mut dyn Net);                            // multi drop
}
enum Place {                               // where a connection in the table is
    Idle(OpenSlot),                        // kept for another transfer; always open
    Leased(Leased),                        // its one lease has it
    Reserved(OpenSlot),                    // CONNECT_ONLY, kept for its handle; always open
    WithHandle(Route),                     // reserved, out with its handle for a send or receive
    Attached(Shared),                      // multiplexed, leased by its transfers, each a key
}
pub(crate) struct Sock { socket: Box<dyn Socket>, closer: Closer }   // closed only by Net::close
pub(crate) enum Closer { System, Hook(Handler<dyn SocketCloser>) }
```

- A transfer searches before it adds (`find`, `Curl_cpool_find`), unless the transfer wants a fresh
  connection (`CURLOPT_FRESH_CONNECT`, but for a redirect's request): at most once a second it first prunes
  the idle connections that are not healthy, silently, as C's prune traces to its internal
  handle; then it takes the transfer's last connection if that is idle and serves it, so a
  transfer sticks to its connection (the `ConnId` its `Run` keeps from its last lease, none at
  `add`, as C's `last_cpid`), else the first idle connection, in table order, whose route is
  equal. One
  alive longer than the searching transfer's `max_age` is closed and passed over before its
  health is checked; one idle longer than its `max_idle`, or with anything to read, is closed as
  dead. What the search did comes back as `PoolNote`s, which the transfer traces in
  C's words ("Too old connection (…), disconnect it", "Connection N seems to be dead,
  terminating", "shutting down connection #N"). The rules are the searching transfer's, as C's
  match and the settings it copies to its internal handle make them. A reused connection is
  driven like a new one and says `AlreadyUp`, with no trace and no times, as
  `Curl_conn_connect` returns at once. Finding none, it adds one within the multi's
  `max_host` and `max_total` (`cpool_check_limits`): past either, the idle connection longest
  unused is closed to make room, first among those to the same destination (C's `destination`:
  the peer connected to, host and port in any case, IPv6 scope, any scheme), then among all;
  with no room left it returns `Wait`. A connection without a network is added unchecked, and
  counts toward the total.
- `release` decides the connection's fate as `multi_done_locked` does, from what the pool knows
  (other leases, the route's reuse rules, a close mark, a layer spent, and where its
  protocol's exchange stands: `LineConn::rest`, `Rest::Owes(Owed)` for a ping-pong command
  part sent or a reply owed, or an SSH state machine short of its stop) and what the
  transfer reports in `Finish` (premature, reuse forbidden by `CURLOPT_FORBID_REUSE`). A
  connection mid-exchange closes whichever exit left it so, where C keeps it unless that exit
  marked it (DIVERGENCE.md):
  `Released::{Idle, Evicted, Closed, Terminated}` so far,
  traced as "Connection #N to host H:P left intact", nothing, "shutting down connection #N",
  "closing connection #N". A connection kept idle may leave the pool over its `Limit`
  (`cpool_conn_now_idle`): the multi's `max_connects` (`CURLMOPT_MAXCONNECTS`; an easy
  handle's own multi takes `CURLOPT_MAXCONNECTS`), or with none set twice the transfers in the
  multi, closing then only a connection idle for a second. Over it, the idle connection
  longest unused is closed, and the transfer traces "Connection pool is full, closing the
  oldest of N/M"; its close goes to the internal trace, as C's goes to the internal handle. `Evicted` is
  the released connection closed so. The limit is the multi's, not the pool's, so that the
  application's callbacks can set it while the pool is in use. A connection's use is one fact,
  `Use::{Leased(n), Idle { since }}`.
- The connection table starts empty and doubles from 16 when full (`ArenaPolicy::DOUBLING`), as
  `Curl_cpool_add` grows its table.
- The pool knows every connection by its place. An idle one is in the pool; a leased one's
  slot is in its lease, which the pool alone issues and consumes, so it counts the leases itself; a connection's lease count, its `Session` users and the transfer's
  variant cannot disagree because only `acquire` and `release` change them. The per-route index
  is maintained by those same functions; a dangling id in it is an assertion, never repaired.
- A debug-build drop check on `ConnLease` asserts it was released (internal invariant).
- **A lease knows its home.** `find` and `add` stamp the lease with the pool they run in,
  which `EngineRest::pool_section` hands its section beside the pool, and `release` asserts the lease's `Home` is the pool it is given back
  to, shares compared by pointer. Ids alone cannot tell: a share's arena and a multi's hand out
  equal ids. `Home` allocates nothing; an identity by counter would be global mutable state, and
  by address would move with the multi.
- **Places.** `Leased`, `Idle`, `Reserved` and `WithHandle`, and `Attached` for a connection
  that multiplexes (§4.4, "Ownership"). A transfer that only connects
  (`Options::connect_only`, `CURLOPT_CONNECT_ONLY` 1) never searches, is done once connected
  without a request (`mstate_process_do`), and gives its connection back as `Finish::reserve`: the
  pool keeps it `Reserved`, whatever its protocol, unless it must close, as C keeps one with
  `bits.connect_only`. A reserved connection is never found, pruned, closed to make room or by
  the idle limit, but counts toward the limits (3231, 3232). The handle names it by its last
  connection (the report's `LastConn`, C's `last_cpid`): set as a transfer acquires one, forgotten as
  the handle joins a multi or changes to or from a share that keeps connections (3234), and by
  a lookup that finds it gone. `multi::raw` sends and receives on it for the handle
  (`Multi::send_raw`/`recv_raw` for one added, `send_raw_for`/`recv_raw_for` for one a
  handle's own multi ran; `curl_easy_send`, `curl_easy_recv`), refusing a handle that does not
  only connect or whose connection is gone as C does. The pool is locked only to find the
  connection and to put it back (`Pool::lend_reserved`, `Place::WithHandle`): the bytes move out
  of a share's lock, which the application is told of once. A failure is kept in the report and
  told to the error sink. What the call traces, the handle's, after its last transfer's numbers as
  C's lines are, goes to the `Notes` the call is given: no transfer runs, so there is no `TransferCx`
  for the debug handler. A TLS 1.3 ticket read on the connection goes to the handle's share if it
  keeps sessions, else to the multi of a handle still in one; a handle out of its multi has none
  (C's `data->multi`). `CURLINFO_TLS_SSL_PTR` answers once a call has taken the connection up
  (`LastConn::used`, C's `data->conn`). `Multi::active_socket` tells the
  socket of the connection a transfer holds or its pool keeps (`CURLINFO_ACTIVESOCKET`,
  `LASTSOCKET`). The connection closes at once, said "closing connection #N", as the handle
  leaves a multi of the application's, or, in a handle's own multi
  (`MultiKind::HandleOwn`, C's `multi_easy`), as the handle's next transfer is added if the
  handle used it; else as the pool goes. `ConnectOnly::WebSocket` (2) makes its request, a WebSocket's upgrade, and
  reserves the connection after: the application receives and sends frames on it with
  `Easy::ws` and `Multi::ws` (`curl_ws_recv`, `curl_ws_send`, `curl_ws_start_frame`), what
  came behind the 101 left in the connection's receive buffer for the first receive. The shim
  reads C's flags and lengths into `ws::Asked` (`Call::SendAsked`, `Call::StartAsked`): the
  arguments as given, which the trace names, and what they come to, a frame or a refusal in C's
  words. The core keeps C's order: it says the call, looks for the connection, sends what waits,
  and takes up a refusal only if a frame would start now. `Attached(Shared)` is a connection
  several transfers lease at once (a pool place, not the transfer state of §3.1 that holds a
  lease): its slot, `None` while one of their steps has it out, and its route; its count of
  leases is the connection's `Use::Leased`. A connection in any other place has one lease at
  most. A connection shutting down is in no pool: its multi's `ShutdownSet` owns it (below).
- **Shutting down** (built, `conn/shutdown.rs`). Every path on which a connection
  leaves a pool (given back to close, evicted, found dead or too old, pruned, closed for room,
  a cleanup) goes through one discard, shaped as `cpool_discard_conn` (conncache.c:187–247): an
  aborted transfer's or a CONNECT_ONLY connection is terminated at once, as a shutdown would
  tell the server the transfer succeeded; else it gets one `Layer::shutdown` try with the
  silent context (`Curl_cshutdn_try_once`); done, it is closed (with the 1 KB drain below);
  not done, it joins the `ShutdownSet` of the releasing transfer's multi, whichever pool it
  came from, a share's included (conncache.c:242), and is terminated when there is no multi
  (a share's cleanup). A share's pool evicting for room terminates after the one try, as
  `cpool_evict_conn` does for a pool with no multi of its own; one whose protocol's goodbye
  awaits its answer joins the set all the same, marked to close once answered with its layers
  given one try (`Shutting::once`). The set is the one owner,
  holding the connection with its stream, settings and closer, each under a `ClosingId` of
  the set's own, as a connection there is no longer in an arena. It is capped as C caps it:
  `max_total` less the connections in the releasing multi's own pool, 1 when none is left,
  and with no limit `max(n / 4, 128)` for `n` in that pool; past the cap the oldest closing
  connection whose goodbye awaits no answer is terminated. Those awaiting one (below, "A
  protocol's goodbye") are kept past the cap, as C's set never meets one, up to
  `AWAITING_CAP_FACTOR` (2) times it; past that the oldest is terminated after all, its answer
  waited for in place. A termination from the set reads nothing first but that answer: the
  drain is part of a shutdown, not of a close. Closing connections
  count toward the host and total limits a new connection is checked against
  (`cpool_check_limits`): after the oldest idle ones, the oldest closing ones to the same
  destination, then any, are terminated to make room, but not one awaiting its goodbye's
  answer, and only what cannot be closed makes the
  transfer wait. Each connection's deadline is its `ConnSettings`' shutdown timeout, always
  C's default of 2 s (`set.shutdowntimeout` is set by no option), counted from the first try;
  the earliest is the set's own deadline (§3.4). Under a share's lock the room a new
  connection checks for is the share's pool and the multi's set together. `perform` and `socket_action` drive the set (`Curl_cshutdn_perform`),
  `wait`, `fdset` and `waitfds` include its sockets, and a multi's cleanup gives it one
  best-effort pass (timeout 0), or with `debug-hooks` waits `CURL_GRACEFUL_SHUTDOWN` ms, and
  longer for a protocol goodbye still awaiting its answer, in that connection's time. Its
  sockets are owned by the connection (`SocketOwner::Conn`, §4.7): as a connection moves into
  the set its socket stays registered, its transfer gone from it (C's `removed transfer,
  total=0/1 (xfer/conn)`) and no socket callback made; the callback hears `remove` when the
  set closes it, through the internal `CURL *` (`SocketFor::Multi`, §7.5), at the latest at
  the multi's cleanup (758's sequence). A share's connection joining the set is announced
  once the share's lock is let go, where C announces it under the lock. It is traced on the
  multi's internal trace, as C's `[SHUTDOWN]` lines and the shutdown's TLS lines are on its
  internal handle, each layer's end and then the socket's own (`cf_socket_shutdown, fd=N`,
  `shut down successfully`) in their names. What a share's pool closes with no multi (as the
  share goes, or in its upkeep) is said on the share's own internal trace, on under the debug
  build's `CURL_DEBUG` with the components of the first transfer that uses the share, as C's
  share makes its own handle verbose (`share->admin`): its `[SHARE] [CPOOL] destroy` line and
  the shutdowns, but none of a multi's (`Curl_multi_will_close`, `trigger multi
  connchanged`). A kept-alive TLS connection sends its close_notify from
  the cleanup's pass, as the reference does. Plain TCP waits in the set only for the answer to
  a protocol's goodbye, which C blocks for in its disconnect: C's TCP shutdown itself finishes in one
  call (cf-socket.c:1094–1114). A transfer arms SHUTDOWN itself only for a TLS
  or FTP shutdown it makes on its own connection (vtls.c:1572; ftp.c:562, through
  `Curl_xfer_set_shutdown`), with STARTTLS and FTP.
- On a share's pool, `find`, `add` and `release` are each one use of it under its lock, and a
  transfer joining its multi is one more with nothing done (`Curl_cpool_xfer_init`). Test 1554
  pins this sequence (SHARE, CONNECT ×3 on first perform; CONNECT on return), so these four
  never merge or split.
- Leaving the pool, a connection is closed at once. Every close of an established TCP connection
  but a terminated one (`Released::Terminated`, an aborted transfer's) first reads up to 1 KB
  from the socket and drops it, as C's `cf_socket_shutdown` does (cf-socket.c:1102–1110) on
  each non-aborted close (`cpool_discard_conn`): given back to close (`Released::Closed`),
  evicted, found dead or too old, pruned, closed for room, or closed at a multi's or share's
  cleanup. A setup's sockets are closed without it, as C's socket filter is not connected yet.
  A connection whose layers shut down gracefully (TLS's close_notify) is in the
  `ShutdownSet` instead until they are done (above).
- **The closer is carried from creation.** `Pool::add` captures the creating transfer's
  closer (CLOSESOCKETFUNCTION and its data, else the system's) and the connect machine gives it
  to every socket the connection opens, the attempts included, as C copies it onto the
  connection (url.c:1167) for `socket_close` to use whoever closes (cf-socket.c:535–556; its
  return is ignored, and an accepted socket is closed without it). A socket is a `Sock`, which
  only `Net::close` consumes; dropping one unclosed is a debug-build assertion.
- **Socket close order** is enforced by the network the pool is handed: inside a multi it is
  `Announcing` (`EngineRest::net`, `EngineRest::pool_section`), whose `close` forgets the socket
  in the `SocketTable` first (socket callback REMOVE if the application was told of it, C's
  `Curl_multi_will_close`), then closes it through its closer. Every pool path that closes a
  socket goes through it, so none can skip the order. A share's pool section holds the sockets
  it closes (`CloseLater`) and closes them once the lock is let go, so neither the socket
  callback nor the closer runs under a share's lock. It holds as many as a lease given back
  closes (each attempt of a setup, and one idle connection over the limit) without allocating;
  a search or an addition, which may close any idle connection, first makes room for one socket
  for each connection in the pool, under the lock, and fails for memory without it
  (`pool_search`). A socket with no room is an assertion, never a close under the lock.

### 4.6.1 The share

`Share` (`share.rs`, `CURLSH`) keeps what it is asked to (`Share::keep`, `CURLSHOPT_SHARE`):
idle connections (`Kind::Connections`), names (`Kind::Names`), cookies (`Kind::Cookies`), TLS
sessions (`Kind::SslSessions`), the public suffix list (`Kind::Psl`) and the HSTS cache
(`Kind::Hsts`), each behind a mutex of its own, and the network its idle connections close through at the end, as
C's share closes them through its own internal handle. Each closes through the closer its
socket was opened with (§4.6): the CLOSESOCKETFUNCTION, with its CLOSESOCKETDATA, of the
transfer that made the connection, even once that handle is gone, as C keeps both on the
connection (url.c:1167) and `curl_share_cleanup` closes through them; so does a multi's
cleanup for its own pool, and an easy handle's cleanup for its private multi's. What it
keeps cannot change while a handle holds it (`Share::holders`). A handle holds its share
(`Easy::set_share`, C's `data->share`): kept through `reset`, not copied by `try_clone`, as C's
`duphandle` links none, and refused a change while the handle holds a connection, however it is
reached: on its own by `Easy::set_share`, in a multi by `Multi::set_share`, which asks what its
transfer holds (`ShareInUse`). `Multi::easy_mut` gives out an `EasyView`, without the share's
setters, so a change cannot go round that. Each transfer uses its share's pool, names or jar where the share keeps
that kind, else its multi's (or, for cookies, its handle's), whichever multi or thread runs it,
so a connection one handle's multi made is reused by the next (tests 2051, 2052, 3225).
Told to keep connections no more (`stop_keeping`), a share closes those it has, as when it goes
(test 3235).
Where a handle's data of each kind lives is answered in one place, `Easy::shared(kind)`: for
cookies and the HSTS cache, what the handle took up as it joined the share (`JarUse`,
`HstsUse`), as C points the handle at the share's then; for the other kinds, what the share
keeps at that use, as C asks its `specifier`. A use asks it once and keeps the answer, a
connection lent going back to the pool it came from. Cookies, TLS sessions and the HSTS cache
are kept exactly while the share's container for them is there (`Share::keep` makes it,
`stop_keeping` empties it), with no second fact beside it; a use matches the container it locks,
so one emptied by a share unshared on another thread as a handle linked is no cache to that use
(DIVERGENCE.md), never an abort.

Each use is one short section under that kind's mutex, with nothing called out from inside:
a search of the pool, an addition to it, a release; a lookup, a name kept, the names pruned at
a transfer's end; a cookie file read, a `Set-Cookie:` stored, a `Cookie:` line built, the
application's calls on the jar, a save. Sockets a pool section closes are held and closed once
the lock is let go (`CloseLater`), as closing one tells the socket callback; what a cookie
section would trace is held and traced after (`Held`). A connection a transfer uses is out of
the pool, its lease's, until it is released to the pool `ConnLease::home` names.

The application's lock functions are told around each use, for the kinds the share keeps,
where and as C calls them (test 506 for names and cookies, 1554 for connections): the handle
holds them as a watch with its share (`Easy::set_share_watched`, a `ShareLock`), and they are
called outside the share's own mutex, so they can neither guard nor break it. Some of C's
lock points do nothing here and are told all the same: a transfer joining its multi, a DNS
filter letting go of its entry (`Curl_dns_entry_unlink`), the jar's start and a flush with no
file. Each DNS filter of a setup lets go of its entry as C's does (§4.8, `Holds`): as it is
destroyed once the connection is said established, or, the setup given up, as the transfer
is done; a race's two attempts share one.
Each lock call says the access it wants (`Access`, `curl_lock_access`): `Single` everywhere but
the public suffix list's reads, as in C. The list's calls come inside the jar's where the share
keeps both (section 6.5), and the HSTS cache is told of only around the files a transfer reads,
not at any other use (section 6.6).
The cookie files a transfer starts with are told as one use around the whole walk, warnings
and what each file's lines say traced inside it, as C locks once around it; each file is read
under the mutex in a section of its own. The share's cleanup tells CONNECT around closing its connections with no handle, where C gives
its internal one. A share's idle connections close when its last clone drops, each given its
one shutdown try with no clock (so in time) and terminated.

### 4.7 No admin easy

```rust
pub(crate) trait ConnCx: LayerCx {         // the connection context C's admin handle stands in for
    fn net(&mut self) -> &mut dyn Net;
    fn names(&mut self) -> Names<'_>;       // the multi's DnsCache, or the share's under its lock
    fn open_socket(&mut self, address: &mut SocketAddr) -> Opened;  // OPENSOCKET, or the network
    fn configure_socket(&mut self, socket: &dyn Socket) -> Configured; // SOCKOPT
    fn fail(&mut self, reason: fmt::Arguments<'_>); // failf: the first reason is kept
}
```

Connection-level work takes a `ConnCx`: a connect drive (`DriveCx`, over the stepping
transfer's `StepCx`, §3.6), and pruning, health checks, upkeep, shutdown and shutdown pollsets.
The settings a connection needs after its transfer (shutdown timeout, no_signal) are captured
per connection at creation, from the creating transfer's options and the multi's, as
`ConnSettings`, instead of C's `Curl_get_admin` copying the last caller's settings; the closer
is captured the same way (§4.6). The reuse limits (max idle, max age) are the searching
transfer's, passed to `find`. Connection-owned sockets appear in the `SocketTable` with a
`SocketOwner::Conn(ClosingId)` user while the connection is in the `ShutdownSet` (§4.6).

Built: `ConnCx` and `DriveCx`; the tests drive with `Plain`, which traces nothing and has no
hooks. The closer is not a call-out: it is captured with the connection (§4.6). `ConnSettings`
(the shutdown timeout, in ms) and `SocketOwner::Conn`; a shutdown's context is `Silent`.

### 4.8 Names

A name is answered by the cache, the shortcuts, or one of three backends: the network's
resolver (the system's or the threaded one, below), a resolver library (c-ares, §4.8.1), or
DoH's transfers (§4.8.1). The setup holds the resolve it waits on as one of the three
(`Via::Resolver`, `Via::Library`, `Via::Doh` in `Pending`), each an object it owns: dropped,
whoever drops it and wherever, the resolve ends and nothing of it is left where it was asked.
They stay three variants because each says its lines as its backend in C does
(`asyn-thrdd.c`, `asyn-ares.c`, `doh.c`); none needs the network, or anything else, to be
let go of.

```rust
pub trait Resolver {
    fn start(&mut self, name: &[u8], family: Family, waiter: Waiter) -> Result<Resolve, ResolveFailure>;
    fn answered(&mut self, each: &mut dyn FnMut(Waiter));
    fn waker(&self) -> Option<TryArc<Waker>>;
    fn explain(&self, why: ResolveFailure) -> Option<&'static str>;
    fn pool(&self) -> Option<ResolverThreads>;                                   // default: None
    fn retry(&self) -> Option<Duration>;                                         // default: None
    fn asked_for_records(&self) -> bool;                                         // default: false
}
pub enum Resolve { Answer(Vec<ScopedIp>), Pending { resolve: Box<dyn Resolving>, v6: bool, v4: bool } }
pub trait Resolving: Send {   // dropped, it ends: its queries and answer leave the resolver
    fn answer(&mut self) -> Option<Result<Vec<ScopedIp>, ResolveFailure>>;
    fn partial(&mut self) -> Result<Option<Partial>, OutOfMemory>;               // default: None
    fn wait(&mut self) -> Result<Vec<ScopedIp>, ResolveFailure>;
}
pub enum ScopedIp { V4(Ipv4Addr), V6(Ipv6Addr, Option<NonZeroU32>) }   // curl_os::resolve
```

An answer's address carries the scope its resolver gave it (`sin6_scope_id`), an IPv6 one's
alone: the system's resolver and c-ares read it, DoH, `CURLOPT_RESOLVE` and the shortcuts give
none (`From<IpAddr>`). It travels with the address through the cache to the attempt, which
connects in the application's scope, else the URL's zone, else the resolver's, and only then,
for a link-local address, a local interface's (`get_scope_id`). Said addresses (the resolved
lines, a bind's or a SOCKS request's) are the address alone, as C prints them.

The network has its resolver, as it has its sockets, lent to a closure (`Net::with_resolver`,
so that a network a test shares behind a lock lends it too): the system's network the system's
resolver, the tests' fake network names it answers for, at once or when the test lets them. A
resolve that answers later is handed to its waiter as a `Resolving` it owns, holding what it
shares with its resolver rather than an id into it: the threaded resolver's (`Handle`) keeps
its queries and answers under the resolver's lock, and its `Drop` takes them out there; the
fake's does the same with the fake's. Its answer is taken once. `Waiter` is the transfer that
started it (C's `mid` in each queued item): the multi asks the resolver which have answered
each time it runs its own work, before the transfers (C's admin handle,
`Curl_async_thrdd_multi_process`), and runs those again. The resolvers come in order: the
shortcuts (IP literals and `localhost`), then the resolver; the resolver-start callback is
announced for the shortcuts too (655 and 464), and for a name's HTTPS record where C asks for
it (over DoH, a resolver library or the threaded resolver), before the addresses'. A resolver
library tells it once its channel has taken the transfer's settings and before it asks anything
(`DnsLibrary::resolve_told`), so settings it refuses fail the resolve untold. A resolve
the callback stops fails its start as C's `hostip_resolv` says it, the record made first for
it, by a library or the threaded resolver, let go at once; stopping the record's fails the
setup as its filter connects (2786), where any other failure of the record's is not one of
the setup's. Whether the resolver is asked for a name's HTTPS
record, which it never answers, is the resolver's to say (`asked_for_records`: the threaded
one is, as in C's threaded build; the system's is not, as C's synchronous one is not).

The setup's own resolve waits in `Stage::Resolving`, held there, its answer asked for each time
the transfer is run, and let go of as the setup closes or is dropped. What it finds goes to the
cache as before.
One other resolve waits where it is, as C's does (`Curl_resolv_blocking`): the address FTP's
`PORT` offers. Its backend is a `Waited`, the resolver's or a library's, with no
DoH variant, as C cannot wait for DoH: the lookup is started generic over its backend
(`Backend`, `Pending<V>`), and only the setup's (`Via`) can be DoH. A SOCKS proxy's destination, resolved here, waits as the setup's own
does (C's second DNS filter): its resolve is held by the dialed setup, the handshake,
going on beside it as far as it can without the address. One that does not resolve
(`SocksTarget::Failed`) is the handshake's to fail with, as the proxy's error, once it needs the
address (`cf_dns_vital_query`). What a resolve has found while it goes
on (`Resolver::partial`, DoH's and the threaded resolver's) is connected to once AAAA and the
origin's HTTPS record have answered, or 25 ms after the first look that found an address
(`ResolveDelay`, `cf_dns_ready_to_connect`); with no address, nothing starts. The resolve goes on to the name's `Late`, its
addresses growing as the queries answer. It is the setup's, not an attempt's, as C's one DNS
filter heads the chain above the HTTPS connect filter and both its attempts: `Connecting::names`
owns it, each attempt's machine is handed it by reference as it is driven
(`ConnectMachine::drive`, `Eyeballs::follow`) and never holds it, so no attempt's failure,
discard or win can take it from the other. It is looked at once in each pass whichever attempt
leads or is left (`look_at_name`), its sockets first in the pollset and its due time on
`AsyncName`; an answer that comes is kept and said, starting no attempt, and one the second
attempt can still race to is raced to. Its failure fails the setup at once, whichever attempt
leads, as C's filter fails the connect it is in before its chain's. It is kept until the setup's chain connects, as C's DNS filter keeps it until the chain below it does
(`cf_dns_connect`'s `Curl_resolv_destroy`), and let go of after its record's `destroy async`: a
library's sockets said closed, DoH's `[DoH] probe done`. A transfer done without that connect
carries it into `Done`, which ends it (`Late::end`) before the race's machines close, and it
is let go of all the same if dropped. FTP's data connection does the same over its own chain:
it owns its name's resolve beside its setup and its connection (`DataName` in
`proto/ftp/data.rs`); up before its TLS is made, it keeps it, looked at first in each call of
its connect and its sockets first in its pollset, until all of the chain connects, the TLS too;
each call arms the name's timer once, for the soonest of its wait and of a record a library
answered while it is kept, where C arms it from each DNS filter for each kept resolve, as the
transfer's own setup does. A race out of addresses waits for what is still to come. The system's resolver asks `getaddrinfo` and answers at once, as C's
synchronous resolver does; the threaded resolver (step 48b) answers
later, from a thread pool, waking the multi.

The threaded resolver (`conn/threaded.rs`, `lib/vdns/asyn-thrdd.c` with `thrdpool.c` and
`thrdqueue.c`) is the build's when curl-core's `threaded-resolver` feature is on, which the shim
and the tool forward: one build has one resolver, as C's configure makes it. `SystemNet` holds
it, one per multi as C's queue is, sized by the multi's kind (§2.3): a handle's own multi keeps
at most 2 threads, idle ones let go after 10 ms; an application's at most 20
(`CURLMOPT_RESOLVE_THREADS_MAX`), after 2 seconds; none are kept when idle. A resolve of both
families is two queries, IPv6's queued first, each a thread's `getaddrinfo`; its answer is
both's addresses, IPv6's first, or, with none, a failure that is negative (kept as "the name
does not exist") only if every query said so. A worker that finishes a query wakes the multi
through the resolver's own eventfd (C's `wakeup_internal`), which the multi polls, and tells
the socket callback of, as its own socket while any transfer is alive; the multi drains it and
takes the answers before running its transfers. A thread that cannot be started leaves its
query queued, and the next start or pass tries again. Dropping the resolver lets its threads
go: each ends as its query does, and the multi's cleanup waits for them unless
`CURLMOPT_QUICK_EXIT` is set.

While a transfer is alive (from its first run to its message read, or its removal: C's
`xfers_really_alive`), the multi listens on the resolver's eventfd, if its resolver lends one:
the socket callback is told of it, as the multi's own socket, as the first transfer comes alive,
before that transfer's sockets, and told to remove it as the last is done; `wait` and the fd
set poll it, and `wait` counts it among the descriptors ready (`multi_assess_wakeup`).

The pool's settings are the resolver's, under its lock; the multi reaches them through a
`ResolverThreads` handle the resolver lends with its eventfd, so that an option set inside a
socket or timer callback, while a transfer holds the network, still reaches them. The most
threads (`CURLMOPT_RESOLVE_THREADS_MAX`) is taken by the shim only in a build with the feature,
which refuses 0 and anything past `UINT32_MAX`, as C's `#ifdef` does; raising it while a query
waits for a thread wakes the multi, whose next pass starts one. A quick exit
(`CURLMOPT_QUICK_EXIT`, and an easy handle's `CURLOPT_QUICK_EXIT` for `curl_easy_perform`'s
multi) leaves the threads running as the resolver goes rather than joining them; the tool asks
for it always but in the debug build, where only `CURL_QUICK_EXIT` does.

A resolve that answers later says how it was queued (`Queued`: the number of its record, and
which families went as a query of their own), which the answer, or the failure, carries back
to the transfer's DNS
trace: each query as queued, `queueing query [transfer/id] AAAA name:port`, IPv6's first, and
each query's addresses as taken, `Host name:port resolved IPv4: ...`, IPv4's first, `(none)` for
none, in the places C's lines fall among the cache's. The setup's resolve says them as C's do,
as it goes: as it starts (`hostip_resolv(name:port)` in the debug build, the cache's miss, each
query, `hostip_resolv started -> 81`), then at each look for its answer the cache's miss and
either `resolve incomplete, responses=R, ongoing=N` or each family's addresses not yet said, as
they are taken. The transfer in `queueing query [transfer/id]` is the transfer's number and the
id the number of the record kept of the resolve (`ResolveNumber`, `hostip_async_new`), taken
as the resolve starts, for the setup's resolve and for a blocking one alike; the resolver's
own resolves have no number the trace sees. A blocking resolve's other lines are written as it ends. A name not answered within
the connect limit is timed out by the step's end, as "Resolving", not "Connection": no race runs
without an address.

Built so far (step 48b): the pool, its queries and answers, the eventfd it wakes, `SystemNet`
holding it in a build with the feature, the multi listening on that eventfd, the two options,
the resolver's DNS lines, and the debug build's variables (`DebugVars`, read as the resolver is
made: `CURL_DBG_RESOLV_DELAY`, `_FAIL_DELAY`, `_FAIL_NEGATIVE`, `_MAX_THREADS`,
`CURL_DBG_THRDPOOL_FAIL_STARTS`). A thread that cannot be started leaves its queries queued;
the resolver then asks to be tried again in 100 ms (`Resolver::retry`), which the setup arms as
its `ASYNC_NAME` timer, and the next pass starts one. The debug build's
`CURL_DBG_RESOLV_FAIL_IPV6`, `hostip_resolv`'s for every resolver, is read as the multi is made:
a resolve of IPv6 addresses alone then fails before the cache and the shortcuts are asked
(`Unresolved::DebugFailIpv6`). Left out by decision: the
blocking resolve's `await` lines (`Curl_async_await`'s "await, waiting Nms") and the thread
queue's own trace (`thrdq`), which no test reads and whose count depends on the threads'
timing. Not ported: C's re-query, for `AF_UNSPEC`, of an IPv6 answer
with a link-local address but no scope (`async_thrdd_item_missing_scope`), a workaround for a
glibc that gives scopes only to `AF_UNSPEC` queries. Reproduced against glibc 2.43 (a DNS
server in a network namespace answering `fe80::1`), neither query gives a scope, so the
re-query gains nothing; the connect fills a link-local address's missing scope from the
interface, as cf-socket.c does. Only pytest's test_21_16 looks for the re-query's line, and it
needs a build that overrides DNS, which the threaded oracle is not.
`DnsCache` is in the multi's `Caches`, or a share's (section 4.6.1): a hash map keyed by name, in
any case, port and kind (addresses or HTTPS-RR), as C hashes `name:port`; a lookup probes it with
a borrowed key, the `*` wildcard a second probe only when wildcards are on. Each key holds a `TryRc<Answer>` that the connect machine using it shares, recording
the family asked (`dns_queries`): an answer for one family is no answer for both. Each entry
records too who answered it (`Source`): the network's resolver, a resolver library with its
settings, or DoH with its server and what decides how that is found and trusted
(`Easy::names_source`), the settings as a digest. It serves only a transfer whose names are
answered alike; to another it is not there, and the other's answer takes its place. What nobody
was asked for, a `CURLOPT_RESOLVE` entry's or an address's own, serves all.
That a setup's DNS filter holds its entry (C's `cf_dns_ctx.dns`, the entry's count of users)
is the transfer's `Holds`, a bit for each filter: the first hop's addresses and the SOCKS
target's, on the transfer's connection and its second. A filter holds its entry from the moment
its resolve answers, a Unix socket's path too, until the filter goes: as its chain is connected,
each DNS filter's `destroy` right after the connection is said established
(`Curl_conn_remove_setup_filters`); as the second chain is set up again; or, the setup
unfinished, as the transfer is done (`CF_CTRL_DATA_DONE`). Letting go is a use of the cache, the
share's lock callbacks told of it (`Curl_dns_entry_unlink`). The filter outlives the machine an
attempt is driven by: a failed attempt, or a race's two attempts below one filter, leave its bit
as it is. The addresses themselves stay the machine's. A setup
looks in the cache first (`hostip_resolv`), then asks the shortcuts, then the resolver, and
keeps what they answer for the cache's timeout (`CURLOPT_DNS_CACHE_TIMEOUT`, the transfer's: 60
seconds unless set, for ever at -1). That a name does not exist, or has no address of the family
asked, is kept too, as an answer with no addresses ("Negative DNS entry"), which ages twice as
fast; that the resolver could not answer is not. A name's HTTPS-RR answer is an entry of its
own beside its addresses (C's `CURL_DNST_HTTPS`), that it has none, aging as a negative answer
does; it shares the name with the addresses' answer. A resolver's failure is said as it answers,
with the resolver's reason if it gives one (`Resolver::explain`: c-ares's "Domain name not
found" for the resolvers that stand in for the reference build's, none for the threaded
resolver, as C's gives none), then said again without it. `CURLOPT_RESOLVE` entries are read into the cache when a transfer
starts, once for each time the list is set (`Options::resolve` carries a stamp, the easy the
stamp it last read); the entries given are shared, never copied, by the handles set from one list
and the transfer reading them, and the shim copies the application's `curl_slist` as the option
is set, as C does. A list set while one is read, from the
debug handler, is taken as read too, as C clears `state.resolve` after reading. An entry whose answer is kept
already, the same name byte for byte and the same addresses in order, unshuffled, is kept again from then
(`DnsCache::renew`), as the answer C makes in its place would be. They are permanent unless given with `+`, and `*` answers for any name on
its port. A transfer's end prunes what has gone stale (`multi_done`).

### 4.8.1 DoH, resolver libraries and the records

A transfer with `options.doh.url` resolves a name the cache does not answer, and that is no
address or `localhost`, by adding two transfers to its multi, AAAA's first (`multi/doh.rs`,
C's `doh_probe_run`). The message and its checks are `curl_core::doh`, free of the engine.

- **One owner.** The master's setup holds a `Lookup` as it holds a resolver's resolve
  (`Via::Doh` in `Pending`). A `Probe`, in the slot's `Owner::Internal`, shares its state: a body kept per
  query, then what the query came to. `Lookup`'s `Drop` marks the state gone, so whichever way
  the setup ends, nothing a probe does afterwards reaches anything: its writes fail, its end is
  a no-op. `master` is only a row to wake, and its generation makes a reused row name nobody.
- **One removal.** `Multi::reap` takes out every probe whose lookup or master is gone, and is
  called at the end of `remove` and of each application transfer's step; so no orphan is left
  between calls, which `check` asserts. It looks through the slots only when a lookup has dropped
  since its last look, or in `remove`: the multi's lookups share one count, `Released`, made
  with its first resolve over DoH, that the `Lookup`'s drop bumps, so steps while every lookup
  is wanted cost no scan, and no teardown path has anything more to do. Dropping the multi drops
  slots with their lookups.
- **The master is not told through callbacks.** A probe's end records its query and wakes the
  master; the master polls its `Lookup` in its own setup and takes the answer as it takes a
  resolver's, into the cache. No address, and every query said the name does not exist: kept as
  negative. Any other failure says nothing of the name and is not kept.
- **What a probe has.** `Easy::doh_probe` makes it from nothing rather than from a copy of the
  master, with C's list: the `doh` group's URL and verification, the master's share, its other
  TLS file settings but not its client certificate, the time left. No proxy, no user agent.
  HTTP/2 over TLS, `pipewait`. HTTPS only outside the debug hooks build.
- **The host.** `MultiEvents::internal` lets it make its value for the probe and `internal_gone`
  gives it back; the shim's is a `ShimEasy` marked internal, which `easy::handle` refuses as C's
  `state.internal` is refused, called back with its debug function and its master's data. The
  host is never handed the probe's id through `added`; its socket callback names it, but every
  call taking a `TransferId` looks it up through `Slots::app`, which finds none for a probe, so
  only `owner` answers. The shim keeps the probe's handle as `Home::Internal(multi)`, its
  callbacks lent through that multi's stack.
- **c-ares.** `Libraries::dns` names a `DnsLibrary`, `curl-ares` in a build without the threaded
  resolver: a channel per resolve (`DnsResolve`), held by the setup as `Via::Library`, its sockets
  in the transfer's pollset and its next try on `TimerKind::AsyncName`, within the resolve's time
  left (`Curl_ares_timeout_ms`). Answered, the channel stays open in C until the record goes, and
  arms the timer for the time left as each pollset is made: the record answered by a library
  (`Asyncs::answered_by_library`) arms it so while the setup runs, and nothing disarms it as the
  record goes, so it stays armed into PERFORMING until it fires or the transfer's timers are
  cleared. The network's resolver arms it for the time left until its answer is taken, which
  disarms it, as C's threaded resolver does with its own wake-up. The `--dns-*` settings
  (`options.dns`) are read as a resolve starts, and refused there as C refuses them. A blocking
  resolve, a socket's interface name or FTP's address, is the library's too, waited for in place for
  as long as the transfer may (`await_library`, `Curl_async_await`). A socket the library closes
  is told as C's `sock_state_cb` tells it: said, and forgotten, so a number the library uses again
  is announced anew. Every resolve the transfer starts is handed its slot's `SocketsClosed`, which
  the library writes to as it closes, dropped or not; the multi reads it after each look at the
  library and at the end of each step, so a resolve dropped anywhere is told without its owner
  having to remember. A resolve whose queries are out as it is asked is run once inside its start,
  the setup's, a blocking one's and the HTTPS record's alike (`take_in_start`, `look_in_start`);
  an answer the library has then is taken there, as `hostip_resolv_start` takes it on
  `CURLE_AGAIN`: `ares_take_result` and `resolve complete`, its record destroyed at once,
  `hostip_resolv started -> 0`, then the answer kept (`Asked::InStart`). A failure had then is
  said in the same place: the take's words, the record destroyed, `started -> 6`, the name kept as
  not existing whatever the lookup otherwise keeps (`Unresolved::Resolver::in_start`). One the
  library had as it was asked, with no query out, is not looked at in the start, as c-ares's
  `Curl_async_getaddrinfo` returns `CURLE_OK` for it: `started -> 81`, then the look after,
  which takes the answer there if the library has it, the HTTPS record's as the addresses'
  (`look_at_library`, `hostip_resolv_take_result`).
- **Going on before the name is known.** With an address, and AAAA and the origin's HTTPS record
  answered or their wait over, the setup goes on to its race though A has not answered
  (`cf_dns_ready_to_connect`), as do the HTTPS filter's first connect and its choice of attempts.
  A record that only names an alias does not end the wait (`https::service_known`). A name whose
  addresses are all known waits for the record in `Stage::Resolved`. The wait runs on
  `TimerKind::Eyeballs`, the resolve's next try on `AsyncName`. The name's `Late` holds the
  resolve still going on, and a race waits on it when it has nothing to try; a transfer timing
  out while it goes on times out `Resolving`, as C's per-connection `dns_resolved` says. What
  more it found is taken once in each connect call, after the record's answer and before the
  HTTPS connect filter's own connect (`look_at_name`), as C's chain puts the name's DNS filter
  between the record's and the HTTPS connect filter. Neither attempt asks a resolver of its own:
  before each drive it is given what the name has found (`Eyeballs::follow`).
- **What C keeps of each resolve.** A resolve that does not answer at once (a library's, the
  threaded resolver's, DoH's, and the record's ask in builds that cannot answer it) gets a number
  from the multi (`ResolveCount` in `Caches`, C's `last_resolv_id`) and a record on the handle
  (`Easy::asyncs`, C's `state.async`), naming the DNS filter it is for: the record's, a
  connection's addresses', the SOCKS target's, or a blocking resolve. The records are for the
  lines alone; the resolves themselves end as their answers come, or, still going as their filter
  connects, with their record, a library's sockets said closed after its `destroy async`. A record
  goes where C's does:
  as its filter connects (`destroy async` after that filter's `connected filter chain below`), at
  once if the ask failed, as a blocking resolve's wait ends, or, still kept, as the next request
  on the handle starts, as the handle is reset, or as it is dropped (`trace::of_lone`, through a
  handler context reaching that handle alone, under its id in its multi if it is in one). The C
  shim lets go of them before it frees a handle, while the handle is whole, and asserts as it
  frees one that none is left. A transfer done tells each still kept it is not wanted, the newest
  first (`shutdown async` after `multi_done`), as does a record found in the cache meanwhile.
  While the setup runs, each DNS filter of its chain arms `AsyncName` as the pollset is made, once
  for each record kept, the newest first, whose resolve still runs or whose library answered it,
  each for its own wait (`after_step`; C's `cf_dns_adjust_pollset`, `Curl_async_pollset`). The
  timer being one, C's oldest's wait stands; here the soonest is armed once more after the walk
  where it was not the last armed, so it stands (`DIVERGENCE.md`, "Waits C puts off").
- **A name's HTTPS record.** `https.rs` starts a third probe of its own (`start_https`), named
  `_port._https.name` off port 443, before the name's addresses are asked for; over a Unix socket
  none is asked, its filter taking the socket's path as its address (`cf_dns_start`), and the
  record is known to be none at once. Its answer, kept in
  the cache beside them, chooses the attempts' versions ahead of what is wanted, if it is about
  the origin itself. The first attempt is chosen by the record if it was taken before
  `connect, init`, as C's init asks the DNS filter for it, the plan's dial changed to match
  (`set_dial`); `CURL_DBG_AWAIT_HTTPSRR` waits for it. A record arriving later chooses the
  second, once the addresses' answer of the same call is taken (`second_chosen`, C's
  `cf_hc_set_baller2` below the DNS filters). With no version but the first's allowed
  (`Choosing::others`, C's `cf_hc_may_choose_alpn`), there is no second to wait for: the
  selection is complete at the start, no ALPN-eyeballs timer is armed, and the first's failure
  ends the setup with its own error. Otherwise, while the record is still to come, the setup races
  its first attempt (`may_race`), so that the first's failure ends it only once the record has
  come and chosen no second, as C's filter gives up only with its second chosen
  (`ballers_complete`): a server that never answers holds the failed transfer until the
  resolver gives up. A server's no such name is kept as a negative entry and an answer
  without a record as an empty one; any other failure keeps nothing.
- **Encrypted Client Hello's record.** The origin's TLS stage whose ECH is tried or hard with no
  list of the transfer's (`Ech::needs_record`, C's `Curl_ssl_need_httpsrr`) waits for the record
  in a handshake of its own, `Handshake::EchRecord`, tracing C's "need HTTPS-RR for ECH,
  delaying connect" at each step, as C's filter delays its connect until
  `Curl_conn_dns_resolved_https`. The session is then made with the record's ECHConfigList if
  the record is about the origin and its port (`RecordNow::ech_configs`,
  `Curl_httpsrr_is_for_peer`), handed to the library as `TlsPeer::ech_configs`; GREASE and a
  list of the transfer's wait for nothing, and a proxy's TLS tries no ECH. A QUIC attempt is
  handed what the setup knows of the record as the transfer drives its race
  (`DriveCx::knowing`, `ConnCx::https_record`, an `OriginRecord`: still coming, or known with
  the record if there is one), as C's QUIC filter reads `Curl_conn_dns_resolved_https` and
  `Curl_conn_dns_get_https`. The origin's attempt whose ECH needs the record, the record still
  coming, connects its UDP socket and holds it as `Link::Record`, a `RecordWait` of the ends it
  connects, with no QUIC connection: it traces C's "need HTTPS-RR, delaying connect" there and
  at each check of the race, its socket polled to read (C's UDP filter's `sub-chain, POLLIN`),
  and is made, its session with the record's list and its first flight sent, at the first
  check that finds the record known; it goes, unmade, as C's filter does (`destroy`). Where no
  HTTPS connect filter heads the setup (`wss`, `https` without ALPN), the origin's TLS asks for
  the record itself as it is added, as
  `Curl_cf_ssl_insert_after` does: one `RecordAsk` per setup, the filter's or the TLS's, holds
  where the asking is, its DNS filter rendered below the others (`Head::tls_record`) and
  started as the pollset after its call is made (`tls_ask_starts`, `cf_dns_adjust_pollset`).
  The session is made before that, so, as in C, it waits for nothing and is handed no list
  (`ECH: requested but no ECHConfig available`); the answer is only kept in the cache.
- **The trace.** `Easy::doing` names DoH before each line but those of DNS and the like, which
  name themselves (`state.feat`). A probe is verbose only with DoH's trace on.

### 4.9 TLS

Built (steps 43d to 43h): the seam, the layer, the identity reuse compares, the `https`
scheme and the setup's TLS stage, the goodbye through the shutdown set, driven in the core's
tests by a fake library (`tls::fake::FakeTls`); and OpenSSL's session in curl-openssl (**The
BIO**, the context, **Verification** and the host check), which the tool and the C ABI give
every handle (`Libraries::tls`), reporting `https`, `SSL` and `OpenSSL/3.5.9` as C's build does
(`curl -V`, `curl_version_info`); the CA store each multi keeps for its next connections
(`TlsShared`); close_notify (**Shutdown**); **The session cache** and the key log.
MILESTONES.md step 43 lists the sub-steps.

```rust
// curl_core::tls, public: the seam a TLS library implements (curl-openssl)
pub trait TlsBackend: Send + Sync {
    fn session(&self, identity: &TryArc<TlsIdentity>, peer: &TlsPeer<'_>, alpn: Alpn,
               shared: &TlsShared) -> Result<Box<dyn TlsSession>, ErrorKind>;
    fn ca_defaults(&self) -> CaDefaults;           // the build's CA file and path, the system's store
    fn support(&self) -> TlsSupport;               // what it can do past the handshake
    fn id(&self) -> &dyn fmt::Display;             // `OpenSSL/3.5.9`, as a session's key names it
}
pub struct TlsSupport {                            // C's SSLSUPP_* and the checks by name; no Default
    pub ca_path: bool, pub ca_blob: bool, pub ca_cache: bool, pub cert_info: bool,
    pub pinned_key: bool, pub context_handler: bool, pub https_proxy: bool, pub ciphers: bool,
    pub tls13_ciphers: bool, pub curves: bool, pub signature_algorithms: bool,
    pub crl_file: bool, pub issuer_cert: bool, pub issuer_cert_blob: bool, pub ech: bool,
    pub cert_status: bool, pub engines: bool,
}
pub struct CaDefaults { pub file: Option<&'static str>, pub path: Option<&'static str>,
                        pub system: SystemStore }  // no Default
pub enum SystemStore { Asked, Default, Own }       // NATIVE_CA only; also when none named; Schannel's
pub enum Alpn { None, Http11, Http10 }             // the offer, from the HTTP version
#[derive(Clone)] pub struct TlsShared(/* TryArc<Lock<Option<Box<dyn Any + Send>>>> */);
impl TlsShared {                                   // the library's per-multi state, its own type
    pub fn with<T: Any + Send, R>(&self, make: impl FnOnce() -> T, f: impl FnOnce(&mut T) -> R)
        -> Result<Option<R>, OutOfMemory>;         // none: another library's state is there
}
pub enum Shaken { Waiting(ShakeWait), Deferred(Deferred), Done(Checked) } // as a call leaves it
pub enum ShakeWait { Socket(On), Now, Application }  // never nothing ("What a handshake waits for")
pub trait TlsSession: Send {                       // one connection's TLS, never Sync
    fn handshake(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind>;
    fn handshake_early(&mut self, io: &mut TlsIo<'_>, early: &[u8]) -> Result<Shaken, ErrorKind>;
    fn recv(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> io::Result<Recv>;
    fn send(&mut self, io: &mut TlsIo<'_>, bytes: &[u8]) -> io::Result<Sent>;
    fn holds(&self) -> usize;                      // bytes of the last send taken, not counted
    fn shutdown(&mut self, io: &mut TlsIo<'_>) -> Result<Handshake, ErrorKind>;
    fn waits(&self) -> TlsWait;                    // of its records: Nothing, Recv or Send
    fn pending(&self) -> bool;                     // decrypted bytes not yet read
    fn native(&self) -> Option<TlsNative<'_>>;     // the library's objects, once made
    fn chosen(&self) -> Option<Chosen>;           // what the peer chose by ALPN, once done
}
#[derive(Clone, Copy)] pub struct TlsNative<'a> { // opaque to the core, which passes it on
    kind: TlsKind,                                 // the library that made them
    context: NonNull<c_void>, session: Option<NonNull<c_void>>,  // SSL_CTX *, SSL *
    objects: PhantomData<&'a ()>,                  // borrowed from what keeps them alive
}                                                  // in curl-tls-native, re-exported
impl<'a> TlsNative<'a> {
    pub unsafe fn new(kind, context, session) -> TlsNative<'a>;  // live for 'a, kind's library
    pub fn other(context, session) -> TlsNative<'a>; // TlsKind::Other: of no library named
}
pub struct Published<S: Natives + ?Sized>;         // an owner of the objects and their cell:
                                                   // get_mut republishes, drop empties it
#[derive(Clone)] pub struct Watch;                 // a reader's hold of the cell
impl Watch { pub fn get(&self) -> Option<TlsNative<'_>>; }  // none once the owner is gone
pub struct TlsIo<'a> { /* Below<'a>, &'a mut dyn LayerCx, the early bytes; private */ }
impl TlsIo<'_> {                                   // what a library's BIO and callbacks reach
    pub fn recv(&mut self, buf: &mut [u8]) -> io::Result<Recv>;   // the early bytes first
    pub fn send(&mut self, bytes: &[u8]) -> io::Result<Sent>;
    pub fn trace(&mut self, line: fmt::Arguments<'_>); pub fn info(&mut self, ..);
    pub fn fail(&mut self, kind: ErrorKind, why: fmt::Arguments<'_>) -> ErrorKind; // failf
    pub fn record(&mut self, way: TlsWay, bytes: &[u8]); // CURLINFO_SSL_DATA_IN/OUT
    pub fn debugs(&self) -> bool;                  // a debug handler is set (fdebug)
    pub fn now(&self) -> Instant;                  // the pass's time (Curl_pgrs_now)
    pub fn configures_context(&self) -> bool;      // CURLOPT_SSL_CTX_FUNCTION is set
    pub fn configure_context(&mut self, native: TlsNative<'_>) -> Result<(), ErrorKind>;
    pub fn pause_recv(&mut self);                  // Curl_xfer_pause_recv
    pub fn peer_alive(&mut self) -> bool;          // is_alive of the layers below
    pub fn unix_time(&self) -> i64;                // time(NULL), a ticket's lifetime's start
    pub fn caches_sessions(&self) -> bool;         // Curl_ssl_scache_use
    pub fn take_session(&mut self) -> Option<TlsTicket>;   // Curl_ssl_scache_take: only one
                                                   // whose check covers this one's
    pub fn keep_session(&mut self, t: TlsTicket, until: PeerUntil); // Curl_ssl_scache_put, once
                                                   // the peer is Checked, held until then; no
                                                   // later than the peer's certificates are good
    pub fn return_session(&mut self, t: Option<TlsTicket>); // Curl_ssl_scache_return
    pub fn forget_sessions(&mut self);             // Curl_ssl_scache_remove_all
    pub fn session_object<T: Any + Clone>(&mut self) -> Option<T>;   // Curl_ssl_scache_get_obj
    pub fn keep_session_object<T: Any + Send>(&mut self, o: T) -> Result<(), ErrorKind>;
                                                   // Curl_ssl_scache_add_obj
}
pub struct TlsTicket { pub data: Vec<u8>, pub version: u16, pub alpn: Option<Chosen>,
                       pub earlydata_max: usize, /* valid_until, peer_until, proof */ }
pub struct TlsPeer<'a> { pub name: &'a [u8], pub port: u16, pub kind: TlsPeerKind,
                         pub early_data: bool, pub ech_configs: Option<&'a [u8]> }
pub struct TlsIdentity { pub verify_peer: bool, pub verify_host: bool, pub options: TlsOptions,
                         pub ca_defaults: CaDefaults }
```

**The seam.** The dependency runs from the binding to the core, as the decoders' does, so the
core names no library's type. `Layer` stays crate-private; the core's `conn::tls::TlsLayer`
implements it over the `Box<dyn TlsSession>` a library makes: `connect` is the handshake,
`recv` and `send` pass the caller's buffer and length as they are, `adjust_pollset` replaces
what the transfer wants with what the session waits for (`Curl_ssl_adjust_pollset`'s
`set_out_only` and `set_in_only`: OUT while a read must write), `data_pending` is the session's
`pending` and the early bytes, `is_alive` asks below and then the session's `unread`, which is
exact where `pending` may be a maybe, so that bytes left in it are input pending, and `shutdown`
is the session's. A
library's error is its `ErrorKind`, and it gives the text it fails with itself (`TlsIo::fail`,
C's failf), as C's filters each give theirs: a read or a send through a session that said why
it failed is not said for again by HTTP, and a socket failing under a session is said first,
as the socket says it (`Recv failure:`, `Send failure:`). A handle
reaches its library through one `SharedLibraries` (the decoders, the Ed25519 signer, the
TLS library, the GSS-API library), the shim's statics or the tool's shared value, so a handle
carries one pointer for all of them; `Easy: Default` takes `Libraries::NONE`. Without a TLS library `https` is a scheme the
build leaves out (`Protocol "https" is disabled`, `UnsupportedProtocol`), as in C built
without TLS; the shim and the tool give every handle OpenSSL. One library of the OpenSSL
family is built, whichever openssl-sys finds (`OPENSSL_DIR`): OpenSSL 3.0 or later, LibreSSL
3.4.1 or later, AWS-LC or BoringSSL. The build script of curl-openssl reads which from what
openssl-sys says of its headers (`DEP_OPENSSL_*`) and sets cfgs named for C's macros
(`ossl3` for `HAVE_OPENSSL3`, `libressl`, `awslc`, `boringssl`, `boringssl_like` for
`HAVE_BORINGSSL_LIKE`, `no_ocsp`), so that each branch is the branch of `lib/vtls/openssl.c`
it follows; it refuses an older OpenSSL or LibreSSL, and init refuses an OpenSSL older than
3.0 (`OpenSSL_version_num`), a backend that is not there. A fork's differences from OpenSSL's
C API stop in `ffi.rs`, where each is reconciled once. What a fork lacks is what C's build
over it lacks: early data, post-handshake authentication, engines and providers, and the
chain said by its levels, on both; on BoringSSL the TLS 1.3 cipher list and the stapled
status as well (their options not built in). The version is `AWS-LC/5.11.0`, or `BoringSSL`
alone, as C's CMake gives it no version. `curl_global_sslset` answers OK for
`CURLSSLBACKEND_OPENSSL` or `"openssl"`, also after init, and `CURLSSLSET_UNKNOWN_BACKEND` for
any other, with only OpenSSL available.

**The stage.** `https` is HTTP over TLS (`proto::http::HTTPS`, port 443, which `Host:` and the
signatures leave out): its route wants TLS from the start (`OriginTls::Start`), which is what
C's `PROTOPT_SSL` comes to here, and through an HTTP proxy it always tunnels (`Curl_proxy_init_conn`). A connection on
such a route is dialed for its handshakes, and the origin's TLS is the last of them
(`handshake_due`, after SOCKS, the tunnel and the PROXY line): `multi/state/tls.rs` asks the
library for a session with the origin as the peer (no SNI for an address, `TlsPeerKind`),
pushes its layer on the stream with the bytes the stream received and did not use, and moves
the handshake on as the socket lets it, waiting for what the layer says beside the socket's own
IN; the connect limit covers it (`Connection timed out after N milliseconds`). `SETUP` traces
`added SSL filter for origin`, and the chain shows `[SSL]` right below SETUP until the setup
filters go (`reduced to [0][SSL][TCP]`). As it is up, `TIMER_APPCONNECT` is marked, then
`TIMER_CONNECT`. Secure cookies go over it and may be set from it (`Curl_secure_context`).

**The BIO.** curl-openssl drives OpenSSL as `lib/vtls/openssl.c` does, through a BIO method of
its own whose read and write go to the layer below, so the `SSL *` and `SSL_CTX *` the
application is handed look as they do in C, and the trace shows OpenSSL's own read pattern.
For the length of each `SSL_*` call the BIO's data points at a slot on the stack holding the
`TlsIo` and the call's result; the trampolines read through it, set the retry flags and note the
peer's close; the slot is set before the call and cleared after, and the callbacks run only
inside those calls, on that thread (the SAFETY invariant of `bio.rs`). The context's callbacks
find the slot on the SSL itself, under an index of curl-openssl's own (`SSL_set_ex_data`): the
library gives the index once for the process (`tls::OwnIndex`), and it never changes. No callback touches the
session's own fields while the `SSL_*` call holds them. The X509 store is set up at the first
read, as C does, so the ClientHello goes out before the CA file is read (`recv(len=5) -> 81`,
then `configuring OpenSSL's x509 trust store`). No option C does not set (read-ahead among
them), so the record pattern is the same library's on both legs. `ERR_clear_error` precedes
each call; `SSL_ERROR_WANT_*` is would-block, `ZERO_RETURN` the end, `SYSCALL` the socket's
error; a NULL from a constructor is `OutOfMemory`. OpenSSL allocates from libc, outside the
debug tracker, as in C: `CRYPTO_set_mem_functions` is process-wide and fails once the
application has used OpenSSL, so it is not called.

**GnuTLS** (curl-gnutls, `lib/vtls/gtls.c`) is the backend the `gnutls` feature takes in
OpenSSL's place, with Ed25519 from GnuTLS's nettle and HTTP/3 over ngtcp2's GnuTLS crypto. The session's logic (`session.rs`, `trust.rs`, `verify.rs`) is safe code over a
`Gnutls` trait, one method per library call `gtls.c` makes; `gnutls.rs` implements it over the
library, and the tests over a scripted fake (`fake.rs`). The library's callbacks (push, pull,
the handshake hook, the key log) reach the `Call` of the session's call under way, through the
transport pointer set for that call alone; the session pointer is ngtcp2's. The session is made at the first step,
`gnutls_init` with `GNUTLS_CLIENT | GNUTLS_FORCE_CLIENT_CERT` (and early data, where the
transfer may send it, for a resumed ticket that allows a known amount), its priority string `NORMAL:%PROFILE_MEDIUM:-ARCFOUR-128:-CTYPE-ALL:+CTYPE-X509`
plus the version range, the cipher list added to it (`+`, `-`, `!`) or replacing it. The trust
anchors and revocation lists load into the credentials at the first pull, after the ClientHello
is written (before it with a client certificate, which goes into the same credentials), and are
kept in the multi's `TlsShared` by CA file for its next connections while the taking transfer's
`CURLOPT_CA_CACHE_TIMEOUT` allows; only credentials with no CA path, blob, CRL, native store or
client certificate, for a verified peer, are taken or kept. The credentials are a `TryArc` from
their making, changed only while one session holds them. The peer is checked by GnuTLS's chain
verdict, the certificate's dates, the stapled status under `VERIFYSTATUS`, the issuer file,
`gnutls_x509_crt_check_hostname` and the pinned key, in `gtls_verifyserver`'s order and words.
A TLS 1.2 session is kept as the peer is checked, before ALPN is agreed (`alpn=-`); a TLS 1.3
ticket as the handshake hook sees it. `CURLINFO_TLS_SSL_PTR` and `TLS_SESSION` both hand out
the `gnutls_session_t`, as `gtls_get_internals` does. A QUIC session (`quic.rs`) is made as
`Curl_gtls_ctx_init` makes one for `TRNSPRT_QUIC`: `gnutls_init` with early data and
`GNUTLS_NO_END_OF_EARLY_DATA` for a resumed ticket that allows any and a transfer that may send it, ngtcp2's setup of the session
right after, QUIC's priority (TLS 1.3 alone, P-256 the last group; refused if the transfer's maximum is
below it), and the handshake hook only where sessions are kept, which traces each message
(`SSL message: <- Name [n]`) and keeps a ticket with `h3` and the transport parameters. Under a
resumed ticket the QUIC library decides on early data, and the ALPN offer waits for its word, as
`gnutls_alpn_set_protocols` adds to an offer made before: `h3` alone where early data goes,
whole where it does not. The
trust loads before the peer's first packet is read; the handshake's end reports the session, then
checks the peer by `Curl_gtls_verifyserver`.

**mbedTLS** (curl-mbedtls, `lib/vtls/mbedtls.c`) is the backend the `mbedtls` feature takes in
OpenSSL's place, with no HTTP/3 and no message signatures, as C's mbedTLS build. Its shape is
GnuTLS's: the session's logic (`session.rs`, `verify.rs`, `suites.rs`) is safe code over an
`Mbedtls` trait, one method per library call `mbedtls.c` makes, implemented over the library by
`mbedtls.rs` and scripted by the tests (`fake.rs`). The library's objects are the caller's to
allocate at sizes its build's configuration decides: `csrc/layout.c` compiles them, and the
offsets of the fields the headers reach only through inline functions (the versions), into a
table the binding reads, and refuses a library configured without what `mbedtls.c` needs. The
BIO and verify callbacks reach the `Call` under way through the connection's slot, set for
that call alone. The random number generator (CTR-DRBG with prediction resistance over the
entropy source), a file-scope static in C, is the `MbedTls` value's, made by its `init` (C's
global init) and held by each session as long as it lives; the debug tracker does not count it,
as curl's memory debugging never sees C's. The objects are set up at the first step in
`mbed_configure_ssl`'s order: the CA blob (verified peers only), else the file, and the
directory; the client's certificate and key; the revocation list; TLS 1.2 to 1.3; the cipher
lists walked into the library's numbers by `lib/vtls/cipher_suite.c`'s table; FTP's or the
cache's session resumed; SNI and ALPN. The library verifies always; its callback clears the
flags of the checks that are off and says what is left, and dumps and reports the leaf. A TLS
1.2 session is kept after the handshake, TLS 1.3's as the library tells of each ticket during a
read or write. A write that would block is made again with as many bytes, as the library
requires. `CURLINFO_TLS_SSL_PTR` and `TLS_SESSION` both hand out the `mbedtls_ssl_context`; the
context callback gets the `mbedtls_ssl_config`.

**wolfSSL** (curl-wolfssl, `lib/vtls/wolfssl.c`) is the backend the `wolfssl` feature takes in
OpenSSL's place, with message signatures (wolfCrypt's Ed25519) and HTTP/3 over ngtcp2's
wolfSSL crypto, as C's wolfSSL build. It is linked statically, before it the crypto that needs
it, from the copy `inventory/measure/deps.py` builds
at the version and with the flags curl's CI uses (`--enable-all`), in `build/deps/wolfssl`
unless `CURL_WOLFSSL_DIR` names another; `csrc/layout.c` refuses one configured otherwise than
the binding follows (no TLS 1.3 secret callback, no secure renegotiation, as that build). Its
shape is GnuTLS's: the session's logic (`session.rs`, `trust.rs`) is safe code over a `Wolfssl`
trait, one method per library call `wolfssl.c` makes, implemented by `wolfssl.rs` and scripted
by the tests (`fake.rs`). The BIO method the session objects read and write the connection
through, a file-scope static in C made by the global init, is the `WolfSsl` value's, made by
its `init` and held by each session object as long as it lives; its callbacks reach the `Call`
under way through a slot the BIO's data points at, set for that call alone, and the
new-session callback through the same slot, kept with the object under an index of
curl-wolfssl's own; the library has few, and with none left no session is kept. The object's application data is left to ngtcp2's crypto. The context is
made at the first step in `Curl_wssl_ctx_init`'s
order: the version range, the cipher list (the transfer's TLS 1.3 suites, else the library's,
then the others, else the library's, in 4096 bytes), curves as groups, the client's
certificate and key, the verify mode, SNI, the new-session callback, the context callback (its
trust store set up first), then the session object, FTP's or the cache's session resumed and
the ALPN offer. The trust store is loaded as the handshake's first read is about to be made,
after the ClientHello is written, or after the first `wolfSSL_connect` if that read none, but
before the session object is made where the context callback or a revocation list needs it then.
A list (`CURLOPT_CRLFILE`, in a library built with `HAVE_CRL`) is loaded after the trust
anchors, one PEM block at a time, and has every certificate of the chain checked against what
was loaded alone; a file that is not lists throughout fails the setup with 82. The store is
kept in the multi's `TlsShared` (`StoreCache`, as OpenSSL's) by CA file while the taking
transfer's `CURLOPT_CA_CACHE_TIMEOUT` allows, a store of its own made for it (the context's
first is not shareable), for a verified peer with no CA path, blob, CRL or native store. The
library checks the name (`wolfSSL_check_domain_name`); an address is checked after the
handshake. Sessions are kept as the library tells of each, with what ALPN had agreed by then; a
resumed TLS 1.3 session that allows early data puts the handshake off for it, the offer
restricted to the session's protocol. `CURLINFO_TLS_SSL_PTR` hands out the `WOLFSSL`,
`TLS_SESSION` and the context callback the `WOLFSSL_CTX`. A QUIC session (`quic.rs`) is made
at once as `Curl_wssl_ctx_init` makes one for `TRNSPRT_QUIC`: the stream's steps with the
transfer's versions (ngtcp2's setup makes them TLS 1.3), ngtcp2's setup of the context after
SNI, then the new-session callback where sessions are kept, the session object told
`wolfSSL_set_quic_use_legacy_codepoint(0)`, and a BIO for the callbacks alone; no name check
before the handshake, no "curl offers" line. A resumed TLS 1.3 ticket goes to the QUIC library
to decide on early data, and the ALPN offer waits for its word (`QuicTls::early_data_decided`):
where early data goes, the library is told the ticket's most and the offer is `h3` alone; where it
does not, the offer is whole. Tickets are
kept for `h3` with the transport parameters. The trust loads before the peer's first packet is
read; the handshake's end reports the session, then checks the peer as
`Curl_vquic_tls_verify_peer`: where the host is verified, the name (`wolfSSL_X509_check_host`)
or the address, passing only on `WOLFSSL_SUCCESS` (`LibraryAnswer::of`) and failing with no
words, no certificate read as no memory; then the pinned key. An untrusted chain fails inside the library, as ngtcp2's crypto.

**Rustls** (curl-rustls, `lib/vtls/rustls.c`) is the backend the `rustls` feature takes in
OpenSSL's place, with neither HTTP/3 nor message signatures, as C's Rustls build. C drives
rustls through rustls-ffi; the rewrite calls the rustls crate itself, pinned to the version the
rustls-ffi release C is measured with builds (0.15.5: rustls 0.23.46, aws-lc-rs's provider,
TLS 1.2 and post-quantum key exchange preferred), and is safe Rust throughout. The session's
logic (`session.rs`) is safe code over a `Rustls` trait, one method per rustls-ffi call
`rustls.c` makes, implemented by `rustls.rs` as rustls-ffi implements it and scripted by the
tests (`fake.rs`); failures are said in rustls-ffi's words for its result codes (`result.rs`,
ported from its `error.rs`), which also decide whether a failure is the peer's verification.
Each connection builds its configuration in `cr_init_backend`'s order: the versions and the
suites (the core's `tls::suites::select`, as `cr_get_selected_ciphers`), the ALPN offer, the
verifier (none where the peer is not verified, else the platform's for the native store, else
webpki's over the CA blob or file with the revocation list), the client's certificate and key
(PEM, from blobs or files), the key log (opened as the configuration is built), then the
connection to the name. Nothing is kept between connections: C's backend resumes no session.
The process-wide crypto provider rustls-ffi installs is a value made where each call needs it.
`CURLINFO_TLS_SSL_PTR` gives a NULL `internals`, as there is no rustls-ffi object to give
(`DIVERGENCE.md`).

**Verification.** The CA default is decided at build time as CMake decides it
(CMakeLists.txt:1475), by the library's build script through curl-build's `write_ca_defaults`,
the same for each library that takes a bundle: `CURL_BUILD_CA_BUNDLE` and `CURL_BUILD_CA_PATH` from
the environment (`none`, `auto` or a path; anything that is not text fails the build; CMake's own
names, one of which the tool reads as it runs, set nothing and are warned of), else found on
the building machine unless it builds for another or for Windows: the first of CMake's five bundles
that exists (`/etc/ssl/certs/ca-certificates.crt` here), and `/etc/ssl/certs` as the path if it
holds hashed certificates (`xxxxxxxx.0`; none here); one set explicitly stops the other being
looked for; no fallback to OpenSSL's own paths. They are `&'static str`
(`TlsBackend::ca_defaults`), so a handle holds no CA string until the application sets one, and
`CURLINFO_CAINFO` returns the constant whatever the handle set, as C's does. The tool reads
`CURL_CA_BUNDLE`, `SSL_CERT_DIR` and `SSL_CERT_FILE` as tool_operate.c does.
**The certificate reader** (`tls::x509`, x509asn1.c) reads a DER certificate as C's light ASN.1
reader does, for the libraries that hand the peer's over whole (Schannel): its parts for
pinning, and its fields as text for `CURLINFO_CERTINFO` and the leaf's verbose lines
(`Curl_extract_certinfo`); a certificate that does not read is refused.
**The CA store cache** (`Curl_ssl_setup_x509_store`, the core's `tls/store.rs`, which
wolfSSL's backend shares): a store a
connection loads is kept for the multi's next ones, which take it at their first read instead of
loading (nothing traced: no `configuring OpenSSL's x509 trust store`, `SSL Trust Anchors:` or
`CAfile:`), while it is younger than the taking transfer's `CURLOPT_CA_CACHE_TIMEOUT`
(`CaCache` in the TLS options, a day unless set, `Forever` for -1, `Off` for 0; not compared for
reuse, as `alpn`) on the multi's clock, and was loaded for the same CA file, CA path (as they
resolve) and partial-chain bit; a store loaded in its place is kept from then. Only a verified
peer with no blob, no CRL and no `NATIVE_CA` takes or keeps one. It is OpenSSL's state in the
multi's `TlsShared`, which the multi makes with its first session (`Multi::tls`, beside the
caches, never a share's, as C keeps it in `multi->proto_hash`) and hands to every session; the
session keeps a clone until its store is set up, so a connection does not keep it alive, and it
goes with the multi. `curl_easy_perform`'s private multi lasts from one perform to the next, so
a handle's later performs take its store, as C's `multi_easy` does. Without room for it, a store
is loaded and not kept, as C does. A CA file that cannot be read
fails the first read's setup and, as in C, is tried and said again by the handshake's step (77,
`error adding trust anchors from file:` twice).
A revocation list (`CURLOPT_CRLFILE`, `--crlfile`) is loaded into the store after the trust
anchors, by OpenSSL's file lookup, and turns the CRL check on for every certificate of the chain
(` CRLfile:`; a file holding no list fails the setup with 82, `error loading CRL file:`); with
one no chain is taken as partial (OpenSSL's issue 5081), and its store is not kept for the multi.
The host check is hostcheck.c's, ported into the core for every library (`tls::hostcheck`,
unit 1397), after `ossl_verifyhost`
(`subjectAltName: "localhost" matches cert's "localhost"`); the failure texts are C's
(`SSL certificate problem: …`). OpenSSL's verify result is the report's
(`CURLINFO_SSL_VERIFYRESULT`, `%{ssl_verify_result}`): 1 from the session's first step, then
the library's code once the peer is checked or its handshake fails verifying; like C's
`set.ssl.certverifyresult` it is the handle's, kept as transfers start over and cleared by a
reset. With the peer unverified (`-k`) no CA is loaded, even one given (`SSL Trust: peer
verification disabled`), and the result is traced and ignored (`OpenSSL verify result: 14`,
`SSL certificate verification failed, continuing anyway!`); a pinned key (`--pinnedpubkey`) is checked after, `-k` or not (90,
`SSL: public key does not match pinned public key`): the library gives the DER of the peer's
SubjectPublicKeyInfo and the core compares it (`tls::pin`, vtls.c's
`Curl_pin_peer_pubkey`), by the base64 of its SHA-256 (`sha256//`, several `;` apart, ` public key
hash:` said) or as a file of it in DER or PEM.

**What a check of the peer gives** (`tls::checked`). Every backend ends its check in a
`Checked`, which only the core can make, from tokens only the core can make: a `Pinned`, from
`tls::pin::of(io)` (the session's own identity pins nothing) or a `PinAsk` compared against the
peer's key; and a `PeerName`, saying who found the peer's name to be the host's (`NamedBy`).
The core makes it four ways: from a `NameMatch` of `hostcheck::check`, against the name and
kind the connection's `SessionPeer` keeps (OpenSSL; Schannel, over the names CryptoAPI reads,
where SSPI does not check the name); from a `LibraryAnswer` that matched, made by
`LibraryAnswer::of` from the library's own answer after the handshake and the one value it
gives for a match, any other answer a `Mismatch` that makes no token (GnuTLS's
`gnutls_x509_crt_check_hostname`, wolfSSL's `wolfSSL_X509_check_host` and `check_ip_asc`); by `PeerName::by_handshake`, which says only that the
handshake succeeded with the library set to fail it on a name that does not match (mbedTLS,
Rustls, SSPI, wolfSSL for a name with the chain verified), and which the peer-name case table
(`inventory/measure/peername.py`) is the control of; or by `PeerName::not_asked`.
`Checked::new` fails closed (`internal: the peer's name was not checked`) on a name not asked
for where the host is to be checked, unless the residuals say the backend checks the name only
with the chain. Two more tokens say what the handshake had of the peer. A `PeerEvidence` is its
certificate, as the library gives it (`leaf`; mbedTLS's as our verify callback saw it, or, where
the application's own setup kept that from being called, as the library kept it), or the word that
the session offered was resumed (`resumed`: OpenSSL, and mbedTLS where one was offered and our
callback saw no certificate); with neither, the check fails where the peer or its name is to be
verified. Whether it resumed, mbedTLS does not say: where one was offered and our callback saw none
after an application's setup, a session kept is good until the sooner of the offered one's end and
the certificates'. A
`StatusProof` is the stapled status found good, made only from the library's one value for good
(`of`) or from SecTrust's trust where it was told to require a positive answer and the peer
stapled a response (`by_sectrust`; SecTrust asks the issuer in place of a response it cannot
use); not asked for, it fails the check under `CURLOPT_SSL_VERIFYSTATUS`, a peer that shows no
certificate among them.
A session resumed is as good as the check it came from: a `TlsTicket` carries that check's
`TicketProof` (who verified the peer, whether its name was asked for, whether its status was
found good), set as the check has it kept, and a ticket whose proof does not cover what the
connection asks for is not given out (`take_session`, `take_given_session`), so the handshake
is a full one. A session the application imports is taken at its word.
A token made for another session's identity fails closed too. A backend says
its check is weaker in the `Residuals` it gives `Checked::new`, which keeps none:
`host_check_follows_chain` where the library matches the name only with the chain and the
chain is not verified (Rustls; wolfSSL where a handshake that found no signer for the chain is
let off, the peer not verified, as C lets it off).
The handshake hands the `Checked` over as it ends (`Shaken::Done`), and over QUIC as the
library says it is done (`DriveCall::handshake_done`). The TLS layer's state
(`conn::tls::PeerState`: `Shaking`, `Awaiting` and `Going` for a handshake put off, `Open`,
`Failed`) is `Open` only with a `Checked` made for its own `SessionPeer`'s identity, and only an
open session is read from, written to or said goodbye (`ssl_cf_shutdown`); one made for
another fails the handshake (`PeerFailedVerification`, `internal: a check made for another
session`).

**What a handshake waits for** is in what its step returns (`Shaken::Waiting(ShakeWait)`, also of
one sending its early data), and the layer's `Shaking` and `Going` keep it to answer the pollset
with; the session's `waits` is asked only of an open session, about its records. A `ShakeWait` is a
way of the socket (`On`); `Application`, where OpenSSL's verification waits for the application's
word (`SSL_ERROR_WANT_RETRY_VERIFY`), the transfer's receiving paused until then; or `Now`, where
the step ended with nothing outside it to wait for, as GnuTLS's does at a warning alert: the layer
marks the transfer to run again at once (`ForTransfer::mark_dirty`), as what came with the alert may
be held by the layers below, where no socket tells of it. A GnuTLS step takes one alert, so a peer
that sends them without end has one step a pass, and the connect timeout still ends it.

**The client's certificate** (`cert.rs`, `client_cert`) is loaded into the context before the
session is made, when a certificate, a blob or a type is set: PEM as a chain (from a file, or
from memory as `SSL_CTX_use_certificate_chain_file` reads one), DER, or PKCS#12 with its CAs
added to the chain; the key from its own file or blob, of its own type, or else the
certificate's with the certificate's type, then checked against it. A password reaches OpenSSL
through `passwd_callback`, held by the session as long as the context that points at it. An
engine's or a provider's certificate or key fails as C's does with none set (`crypto engine not
set, cannot load certificate`, 58); an unknown type is 43, as C. The tool's `--cert` splits
`name:password` as `parse_cert_parameter` does, `\` escaping a colon or itself.

**The peer's chain** (`CURLOPT_CERTINFO`, a per-handle bit in `Tls` that the identity does not
compare) is read first in the peer check (`certinfo.rs`, `ossl_certchain`): each certificate's
fields as `label:value` lines worded as C's, into a `CertInfo` the transfer's report holds
(`info.certs`, through `LayerCalls::certinfo_report`), so a peer that then fails its check has
been reported all the same, and a chain longer than 100 fails the handshake (35). The report's
restart clears it. The shim answers `CURLINFO_CERTINFO` with the handle's `struct curl_certinfo`,
made again only when the chain differs; the tool asks for it whenever `-w` is given, for
`%{certs}` and `%{num_certs}`. A resumed session skips it, as its chain is not sent.

**Engines and providers** (`engine.rs`, `CURLOPT_SSLENGINE` and `_DEFAULT`, handle fields in
`TlsOptions`; the identity compares the engine, and a session's key holds it, where the client has
a certificate or key, which its engine may be what names, `TlsView::identity_engine`) are selected first in `step1`, as
`ossl_set_engine`: an engine of that id, started (66 if it will not start), else a provider
`name[:properties]` loaded into a library context of the session's own with `base` beside it
(53 if it cannot be; 43 for no name or one over 128), the context then made in it
(`SSL_CTX_new_ex`) and no store kept for the multi (`USING_PROVIDER`); an engine is made the
default for every algorithm when asked (54). OpenSSL 3.5's engines (`afalg`, `loader_attic`,
and any `OPENSSL_ENGINES` holds) are found by id; `dynamic` will not start. A `PROV`
certificate or key is read from the provider's store (`providerload`, `providercheck`), a
PKCS#11 URI selecting `pkcs11` when none is; an `ENG` certificate is the engine's
`LOAD_CERT_CTRL` command's (`engineload`) and an `ENG` key `ENGINE_load_private_key`'s
(`enginecheck`), its prompt for the default password answered with the key's password by a UI
method of C's (`ssl_ui_reader`, `ssl_ui_writer`). The peer tests build an engine of that kind
(`tests/peer/curltest_engine.c`). `CURLINFO_SSL_ENGINES` and the tool's `--engine list` list
the library's engines, once it is initialised.

**The issuer and the stapled status** follow the verify result, as in `Curl_ossl_check_peer_cert`.
With `CURLOPT_SSL_VERIFYSTATUS` (`--cert-status`) the session asks for a stapled OCSP response
and `ocsp.rs` checks it as `verifystatus` does: there, successful, signed by the verified chain
against the context's store, naming the peer's certificate, current within five minutes' skew,
and good; each shortfall is 91 in C's words. A resumed session is not checked, as in C; a
transfer that checks the status resumes none from the cache, so only the control connection's
session an FTP data connection resumes would be. `CURLOPT_ISSUERCERT` or its blob then names the
certificate that must have issued the peer's (`ossl_check_issuer`): 83 if it cannot be read or
did not, said only when the peer is verified. The pinned key comes last.

**Identity and reuse.** A connection keeps a `TlsIdentity` for each TLS it speaks: the verify
bits and a copy of the transfer's cold `TlsOptions`, every field `match_ssl_primary_config`
compares (versions, the options bits, the status check, CA file, path and blob, the CRL, the
issuer, the client certificate and key with their formats and password, the cipher lists,
curves, signature algorithms, the pinned key, ECH), and, where the transfer has a context
handler, what it sets the TLS up as: its `SetupKey` (the shim's is the C function, whatever its
data), or the handler itself for one without, kept to compare and never called. A transfer whose
handler sets contexts up otherwise, or that has none, takes no such connection. The sessions
made under a handler are keyed by its key (`:CTX-`) and kept local, never exported; one with no
key keeps none, as nothing outliving it could name them. A store of certificates loaded for such
a connection is its own, never the multi's kept one. It is
made only as a connection is set up (`Curl_ssl_conn_config_init`): a transfer's route holds
`RouteTls::Wanted(Option<SameOrigin>)`, the request's gate's word that its origin is the
transfer's first (`CredentialGate::same_origin`), the one comparison of the first origin with
the request's peer. Only that word makes a view the first origin's (`TlsView::first`); a view
made without it (`TlsView::of`) is another origin's, whose view and identity leave out the
client's certificate and key with their formats and password, the pinned key, ECH, and a
certificate the system picks (`Curl_peer_equal(initial_origin, origin)` in
`Curl_ssl_filter_config_tmp_init`; `CURLOPT_UNRESTRICTED_AUTH` does not bring them back). An
HTTPS proxy's view has them all, as C's has no initial origin to differ from. A `TlsIdentity`
has a private field, so only `TlsView::made` builds one (the backends' tests through
`TlsIdentity::for_tests`, under `test-util`); and the pool's `add`, once there is room, makes the route
(`NetRoute::made`), whose identities the connection, its setup's stages and the session
cache's key (`SessionPeer`) then take; `ConnectMachine` refuses a route not made. A transfer
looking for a connection compares the connection's identity with its own settings where its
options hold them (`TlsView`, C's shallow `Curl_ssl_filter_config_tmp_init`), so a reuse
copies nothing. The view is borrowed from the searching transfer's handle through the pool
section's exits (`Exits::tls_wants`, the section's `Announcing`), afresh for each comparison
and for the making, never across the section: a socket callback told of a connection the
section closes may change the handle's options. An identity is seen as a view too
(`TlsIdentity::view`), and `TlsView::same` is the one comparison, of two identities (`eq`) or
of an identity and a transfer: it destructures every field, the paths, blobs and keys exactly
(`Curl_safecmp`), the lists and formats in any case (`curl_strequal`), the password in
constant time (`Curl_timestrcmp`); ALPN, the CA cache, the engine and the session cache are
not compared. `TlsView::made` builds the identity through the same view, so the two cannot
drift. A transfer that verifies never takes a connection made without (the CVE-2021-22924
class). The CA file and path keep the build's default apart from none (`CaSetting`), and the
view carries the library's defaults, so it compares the file and path they resolve to: a
handle that names the default's path matches one that keeps the default, as C finds them,
having copied the default into the setting (`Curl_ssl_filter_config_tmp_init`). An HTTPS
proxy's TLS is wanted as its type says and made as the origin's is, C's `proxy_ssl_config`
(`TlsView::proxy`): the proxy's options (`Proxy::tls`, `CURLOPT_PROXY_SSL*`), its CA defaulting
as the origin's, without curves, signature algorithms or ECH, which C sets for the origin alone,
and with the origin's ALPN, CA cache, engine and session cache, which C keeps once for both;
the made identity sits in the proxy's cold part. The route compares it beside the proxy key
(`url_match_proxy_use`), so a connection never serves a transfer whose proxy TLS differs,
whatever its origin's; sessions with the proxy share the multi's cache, keyed by the proxy as a
peer.

**The session cache** (`tls/cache.rs`, vtls_scache.c) keeps what peers give to resume. Its one
owner is the multi (`Caches::sessions`, 25 peers, `curl_easy_perform`'s own multi 3 as
easy.c's), or the share in its place when the share keeps `Kind::SslSessions`
(`CURL_LOCK_DATA_SSL_SESSION`, 25 peers, made as it is kept and dropped as it is let go): a
transfer uses its share's if it has one (`cf_ssl_scache_get`). It is reached only through
the layer context (`LayerCx::tls_sessions`), the share's under its lock with the application's
lock function told first and its unlock last, as `Curl_ssl_scache_lock` nests them; the
multi's lent out of the multi for the call. A peer is a slot, made as first needed up to the
cache's count: found by its key and by the client certificate and key password it was added
with (a certificate blob is named by its address in C, so its sessions are never found again;
here likewise); a new peer takes a free slot, else one holding no session, else the least
recently taken from. A peer keeps two tickets: one before TLS 1.3 replaces the others, one of
TLS 1.3 joins those still good, the oldest dropped; a lifetime is cut to a week for TLS 1.3, a
day before, and none given is a day; a ticket out of date is dropped as it is looked at. A
ticket taken is TLS 1.3's alone, never given back (RFC 8446 C.4); one before is kept again.
A peer also holds one object of the library's own in place of tickets (`sobj`): Schannel keeps
its credential there, a shared handle whose last holder frees it, since the system resumes
sessions per credential; a peer holding an object is not taken as idle, only as the oldest.
The key (`SessionPeer`, made with the TLS layer, `Curl_ssl_peer_key_make`) is the origin and
every setting a session must share, each text after its length, a blob by its SHA-256, a
relative path made absolute (`realpath`) or the key made local (`:L`), and the library's id:
`https:localhost:18443:KEY-V3:TLSVER-6-0:CA-58:<CA file>:IMPL-13:OpenSSL/3.5.9:G`, with
`NO-VRFY-PEER:NO-VRFY-HOST` and no CA for an unverified peer, and a connect-to's peer
(`CHOST`, `CPORT`) while either check is off. `CURLOPT_SSL_SESSIONID_CACHE` (`--no-sessionid`)
is the connection's (`TlsOptions::session_cache`, not compared for reuse, as C): off, nothing
is looked up or kept. OpenSSL's session takes one at its first step, between SNI and ALPN,
unless the status is to be checked (`ossl_init_session_and_alpns`: `SSL reusing session with
ALPN '-'`, `SSL verify result: 0`, or why it was not), and keeps each session the library
tells of (`SSL_CTX_sess_set_new_cb`, `SSL_SESS_CACHE_NO_INTERNAL`) as its DER through the SSL's
slot: before TLS 1.3 at the handshake's end, TLS 1.3's NewSessionTicket messages as the
transfer reads its response. A session goes to the cache only with the check of its connection's
peer: `OwnSessions` holds one given before it, and `Checked::new`, which alone makes a check,
has it kept, with who verified the peer (`VerifiedBy`: the library, SecTrust or nobody) and
until when (`PeerUntil`) that word is good. How long the session itself is good is an `Expiry`,
`NotSaid` where its library does not say. Whether a handshake is put off to send early data is
decided by `Deferred::decide` for every library. A peer that fails its check has its sessions
forgotten. A ticket arriving while a connection says goodbye has no transfer to be kept for and
is dropped; C keeps it in the multi's cache through its internal handle (not built,
MILESTONES.md). The trace is C's under `ssls`.

**Import and export** (`SSLS-EXPORT`, `curl_easy_ssls_import`, `curl_easy_ssls_export`,
`--ssl-sessions`). `Easy::ssls_import` and `Multi::ssls_import` reach the cache a transfer of the
handle would use, its share's or, while it is in one, its multi's; `perform`'s own multi does not
count, and a handle with neither is refused. A blob is hostile: `tls::cache::spack` parses it
before any lock, byte for byte C's `vtls_spack.c`, and refuses what does not parse; what parses
may have no ticket, any ALPN name (`TicketAlpn::Other`, offered by no connection, going out as it
came) or a date before 1970 (refused as it goes out). A peer imported by the salted HMAC of its
key has `CachePeer::hmac` and no key until a connection's key hashes to it
(`cf_ssl_find_peer_by_key`); a slot with either is not free. An import keeps the lifetime it is
given. An export (`Exporting`) tells the application's lock function, packs what may go out under
the share's lock (no client certificate or password, a key of `:G` or none), lets the lock go, and
only then calls the application's function, the multi unborrowed, telling the unlock at its end.
Meanwhile the gate (`no_scache_lock`) refuses on that thread the calls C's refuses while it holds
the cache's lock: on a handle using that cache, and on the multi if the cache is the multi's.
Whether a cache's sessions are going out, and on which thread, is one `SessionsOut` its owner
(the share or the multi) holds; the export marks it while it lasts, and the shim's gate asks the
multi's through a clone it took as the first export from the multi's cache made it, as the
multi itself may be lent to a callback. Each is made by the first export from its cache, so a
plain GET allocates none, and neither does a share that exports nothing.

**Early data** (TLS 1.3's 0-RTT, `CURLSSLOPT_EARLYDATA`, `--tls-earlydata`). A transfer that
asks and makes requests (`TlsPeer::early_data`, not `bits.connect_only`) has OpenSSL put its
handshake off when it resumes a TLS 1.3 session that allows early data and agreed by ALPN to a
protocol the transfer offers (`Curl_on_session_reuse`): only that protocol is offered, and the
session answers it as agreed (`TlsSession::chosen`) until the peer agrees again or the handshake
fails (`Curl_alpn_set_negotiated`'s confirmation). The handshake says it is put off
(`Shaken::Deferred`), so the connection is set up and the protocol starts; the TLS layer
holds the deferral (`conn::tls::PeerState`, `ssl_cf_connect_deferred`). The first send gives it
its early data, as much of the bytes as the session allows (at most 64 KiB), which OpenSSL writes
before going on (`TlsSession::handshake_early`); a receive first lets it go on with none. Until
it is over each send and receive waits on it. Taken by the peer, the sends after skip the bytes
that went early, which their caller sends again as it always does after a send that waited
(asserted); refused, they are all sent. Over, the origin's layer tells the transfer
(`LayerCalls::early_done`), which times its TLS then rather than as the connection is set up and
keeps the count, negative if refused (`CURLINFO_EARLYDATA_SENT_T`, `%{tls_earlydata}`; the
handle's, kept as transfers start over and cleared by a reset). A handshake put off that fails
fails every use of the connection after with its own error, which the transfer fails with in
place of the send's or receive's (`LayerQuery::Failure`).

Over QUIC the QUIC library sends the early data, so OpenSSL defers nothing: a session resuming
under the same conditions only says so (`QuicTls::early_data`, the ticket). The connection, as
it is made, takes the ticket's transport parameters as the peer's, sets HTTP/3 up and tells
OpenSSL to send early data (`Quic::early_data`, `Connection::set_early_params` and
`start_early`; `cf_ngtcp2_on_session_reuse`), each refusal traced as C's and the connection then
made as any other. Its TLS session is then told whether early data goes
(`QuicTls::early_data_decided`, C's `do_early_data`): it does once the parameters are taken and
HTTP/3 set up, even where OpenSSL then refuses to send it, as C's callback says so before
OpenSSL is asked. Where it goes the ALPN offer is `h3` alone, OpenSSL's replaced, as C restricts
it then. Sending early data it counts as connected at once, its attempt winning as it
starts, and the request's bytes taken before the handshake ends are counted; the handshake's
end tells the transfer whether the peer took them (`Event::HandshakeDone::early_data`, asked of
the TLS library, `DriveCall::early_data_accepted`, as ngtcp2 is not told), through the same
`early_done`. Early data the peer refused is sent again on the same connection (RFC 9001,
section 4.6.2; `send_again`, `curl-ngtcp2`): ngtcp2 forgets its streams
(`ngtcp2_conn_tls_early_data_rejected`), nghttp3's session is made anew, and each request opens
a stream of the id it had, its body from its start, its window and priority as they were, its
transfer told (`StreamEvent::Reopened`). The binding keeps the requests for it until the
handshake is done (`EarlyRequest`), and their bodies until acknowledged. One the peer's own limit
leaves no stream for is told refused, made again on another connection, and this connection opens
no more. A connection to an
HTTP/3 proxy whose TLS options ask for early data goes the same way, its tunnel's `CONNECT`
the early data; its handshake's end keeps the count for the transfer but does not time the
transfer's TLS (`LayerCalls::proxy_early_done`; C's `CF_TYPE_PROXY`), whether it ends as the
tunnel is driven (`multi/state/h3tunnel.rs`) or in a call into the connection after.

**The key log** (`tls/keylog.rs`, keylog.c): the file `SSLKEYLOGFILE` names, opened to append
by the shim's first global init (also `curl_easy_init`'s, for a program that made none) and
closed by its last cleanup, and opened by the tool as it starts: each owns one `KeyLog`, the
shim's a static in its root, the tool's in the value `main` holds, handed as a `SharedKeyLog` to
the OpenSSL value its handles are given (`OpenSsl::logging_keys_to`); the core keeps none. Each
session OpenSSL makes holds its own `SharedKeyLog`, so the log outlives its owner while a
session does. OpenSSL here is built without its own (`OPENSSL_NO_SSLKEYLOG`), so as C the
session sets the library's keylog callback while the log is open, whose lines are written
whole, a line end added (NSS's format: five secrets for TLS 1.3, `CLIENT_RANDOM` before it);
each handshake done says `SSLKEYLOGFILE set, all TLS secrets are logged to '<file>'`.
GnuTLS's log is opened as each session is made instead (`Curl_gtls_ctx_init`), not by the
global init: a run that makes no TLS session makes no file, as C's GnuTLS build. The mbedTLS
backend never opens it, as C's mbedTLS build logs no keys. The wolfSSL backend's is opened by the global init, as
OpenSSL's; this build of it has no TLS 1.3 secret callback, so only a TLS 1.2 session's
`CLIENT_RANDOM` is logged, from the arrays the session keeps until its handshake ends.

**The application's hands on the library.** A library's objects reach the application as a
`TlsNative`: two pointers the core never looks through, the context and, once made, the
session's own object, with the kind of library that made them. `CURLOPT_SSL_CTX_FUNCTION` is a transfer call-out (api.c's
`easy_fsslctx`), so it is a `TlsContextHandler` in the TLS options' cold group (the handle's:
the identity a connection keeps holds none), called through the transfer's context
(`TlsIo::configure_context`, `LayerCalls::configure_tls`) with the context alone; its error fails
the transfer with its kind (`error signaled by SSL ctx callback`). A transfer's handlers reach the
objects of the origin's connection it holds (`TransferCx::tls_native`, `EventCx`, `NotifyCx` and
`Multi::tls_native` alike, by id): through the run in its slot, its connection's layers asked
(`LayerQuery::TlsNative`); for the stepping transfer, whose run is out of its slot, the step
lends its `StepCx` a watch of what its connection's first chain answers, and the context
handler's call is given the context it configures, as C's getinfo finds them on `data->conn`'s
first chain (`conn->chain.cf`): a data connection's are never the transfer's. None once the
request is over (`Done`), as `multi_done` lets the connection go, nor without a connection.
What is handed out is a `TlsNative<'a>`, borrowed from what reaches it: the handler's context,
the multi, the handle; a value read in a handler is not kept past the call, nor one read from a
multi across a call that may close the connection (`Multi::tls_native`'s doctest). The step
cannot borrow the session while it calls a handler: the handler runs nested in `&mut` calls on
the connection (a trace from the handshake, the context handler from inside the library's
connect, a write from inside a receive). So the session's owner publishes its objects instead:
the TLS layer, and QUIC's connection, hold their session as a `Published` (curl-tls-native),
which keeps the objects the session last answered in a counted cell, republishes after each
`&mut` call on the session (`Published::get_mut`'s guard), and empties the cell before the
session drops. What the step lends is a `Watch` of that cell, never the pointers: a session
gone, closed by `CCC`, by a failed data connection or by the connection's end, reads as none
from then on, whatever still holds the watch, and what decides when the step lends one (the
first chain alone, none while the HTTPS connect filter hides its attempts, none from
`release` on) chooses between live objects and none, never a freed one. A session may
stop the transfer's receiving (`TlsIo::pause_recv`, C's `Curl_xfer_pause_recv`): its handshake
is not moved on and its pollset is empty (`paused 0/1 (r/w)`), its socket removed, until the
application unpauses it. OpenSSL's objects are its `SSL_CTX` and `SSL`; its session calls the
handler before `SSL_new`, its trust store set up first (C's #11800), and pauses so for
`SSL_ERROR_WANT_RETRY_VERIFY` (`SSL_connect() -> want retry_verify`), a verify callback the
application installed asking to be retried (lib758). The shim keeps each handle's function and
data (`CURLOPT_SSL_CTX_FUNCTION`, `_DATA`), copied by `curl_easy_duphandle` and cleared by a
reset, and calls the function with the handle and the `SSL_CTX`; a code the transfer can end
with is its result, any other an abort (DIVERGENCE.md). `CURLINFO_TLS_SSL_PTR` and `TLS_SESSION`
point at the handle's `curl_tlssessioninfo`, `CURLSSLBACKEND_OPENSSL` with the `SSL` or the
`SSL_CTX`, NULL while the transfer holds no connection, as C's getinfo answers. The SSL data (`CURLINFO_SSL_DATA_IN`,
`OUT`) and the msg callback's text lines go through `TlsIo::bytes` and `info`.

**ALPN.** The origin is offered `h2,http/1.1` where an HTTP/2 library is linked and the request
allows both, `h2` alone by prior knowledge, `http/1.1` otherwise, and `http/1.0` to a request in
HTTP/1.0; the HTTPS connect filter names its attempt for the first offered (`1st attempt uses h2
from wanted versions`, `cf_hc_get_first_alpn`). The goldens without HTTP/2 are the reference's
`--http1.1` runs. `ENABLE_ALPN` off offers none. The HTTPS-CONNECT race and
its timer are rendered and armed as §2.5 and §3.4 say; SNI is sent for a host name, never for an
IP literal.

**The chain.** The origin's TLS is the last handshake (`handshake_due`), pushed as a layer over
the stream once the others are made: `[SSL][TCP]`, `[SSL][SOCKS][TCP]`, `[SSL][H1-PROXY][TCP]`.
An HTTPS proxy's TLS is made after the eyeballs race and any SOCKS pre-proxy, before the
proxy's `CONNECT`, and stays a layer: `[SSL][H1-PROXY][SSL-PROXY][TCP]` through a tunnel, TLS in
TLS, the origin's layer's `Below` being the proxy's layer; `[SSL-PROXY][TCP]` for a request
forwarded to the proxy, whose SETUP line C words `added SSL filter for origin`. The race does
not apply to the proxy's handshake. The two sides are `TlsSide`, the layer's filter
(`Component::SslProxy`) telling its session it is the proxy's (`TlsIo::for_proxy`): it offers
`http/1.1` by ALPN (`cf_ssl_proxy_create`), and `h2,http/1.1` to a proxy asked for in HTTP/2
(`CURLPROXY_HTTPS2`, `--proxy-http2`), ALPN on or off. The requests such a proxy agreed to
HTTP/2 for are sent on in HTTP/2, their absolute-form target the stream's scheme, authority and
path (`start_req`); a tunnel through it is the HTTP/2 tunnel below. It names the peer's
certificate `Proxy certificate:`, keeps its verification apart (`Report::proxy_verify_result`), answers neither the TLS library's
objects nor the waits of the origin's layer, and does not mark `TIMER_APPCONNECT`.

**The HTTP/2 tunnel** (`cf-h2-proxy.c`) is the tunnel through an HTTPS proxy whose TLS agreed to
`h2`, or agreed to nothing for a proxy asked for in HTTP/2 (`http_proxy_cf_connect`):
`[SSL][H2-PROXY][SSL-PROXY][TCP]`. `conn/h2proxy.rs`'s `H2Proxy` is the session with the proxy,
its buffers and its one stream, the `CONNECT`. The setup's `Handshake::H2Connect` holds it while
the `CONNECT` goes, its fields made of the head the HTTP/1.1 tunnel would send (`Host` and
`Proxy-Connection` left out, as `fields_of` leaves them), and reads and writes it over the
stream's layers; once the proxy's 2xx is in, the same box is pushed as the layer the tunnel's
bytes pass through, its stream's DATA, with whatever it read past the answer. The answer is
traced as C traces it (`CONNECT Response Status`, each field, `CONNECT tunnel established`,
`CONNECT phase completed for HTTP/2 proxy`) and is neither delivered nor counted as the HTTP/1.1
tunnel's is. The layer's own lines are C's filter's, in its order: the session made and the
`CONNECT` started, the tunnel's state as it moves (`H2Proxy::go_state`), each read below with
what it came to, a read that would block among them, the frames read and the answer's fields as
the session's callbacks see them, what the session took of the bytes, the tunnel's close, and
each read of the tunnel's bytes with the window opened by it. What came on the stream waits for the layer above in `conn/buf.rs`'s `HeldBytes`:
one slice, what was read moved off its front before more is added once it is at least as much as
what is held or the more would not fit, so what is stored stays within about twice what the
stream's window lets be held however long the download, as C's `bufq` frees each chunk read; a
read takes from it without moving anything. The bytes going the other way are buffered as the
direct HTTP/2 session's are: the layer above's in 128 KiB of 16 KiB chunks, a send taking only
what they have room for (`sendbuf`), and the session's frames in one chunk passed below whole as
the next frame needs its room, and what is left of it once the session frames no more
(`outbufq`, the queue's `write_pass` and `pass`), so the proxy's TLS is sent chunks cut across
frames, as C sends it. A refusal fails the transfer as `CouldntConnect`
with no message; a 407 asks again only for a Negotiate challenge taken, as only Negotiate sets
C's `newurl`. The layer opens the stream's window by what the layer above reads
(`nghttp2_session_consume`), waits to read when the proxy's window for it is shut, answers
`LayerQuery::Tunnel` with its filter for the chain, and says GOAWAY as it shuts down. What is
inside the tunnel speaks what the origin agrees: the proxy's ALPN is not the origin's
(`query_alpn` passes over the SSL-PROXY answer).

**The HTTP/3 tunnel** (`cf-ngtcp2-proxy.c`) is the tunnel through an HTTPS proxy asked for in
HTTP/3 (`CURLPROXY_HTTPS3`, `--proxy-http3`): a stream of a QUIC connection to the proxy,
`[H3-PROXY][UDP]` under the race. C makes the H3-PROXY filter the race's attempt, with neither
HTTP-PROXY nor SSL-PROXY above it, so the setup dials QUIC to the proxy (`Dialing::first_hop_quic`)
and the race's attempt is a `Quic` of `Component::H3Proxy`, its TLS the proxy's identity
(`TlsIo::for_proxy`), early data as the proxy's TLS options say. The attempt holds the tunnel,
as C's H3-PROXY filter does (`Link::Tunnel`): once its QUIC connection is up (its handshake
done, or at once for early data) the machine makes `conn/h3proxy.rs`'s
`H3Proxy` of the connection, the `Quic`, its one stream's `Tunnel` (state, the answer, what came
on the stream, held as the HTTP/2 tunnel's is, and its window) and the room the library's events
land in, and the attempt races on. Each of C's flags that say one fact is one field: the
stream's life is unopened, open (flow-blocked or not) or closed (reset with an error or not), and
the answer waiting, being read or final, the status its own.
The race's tunnels are driven by `multi/state/h3tunnel.rs`, which the machine lends them to
(`ConnectMachine::tunnels`) before it checks its other attempts, as C's race checks each attempt
(`cf_ip_attempt_connect`): the `CONNECT` goes as the HTTP/2 tunnel's fields in the pass its
handshake ends; the answer is traced as the HTTP/2 tunnel's. A 2xx establishes the tunnel and
marks the transfer to run at once (`Curl_multi_mark_dirty`); at that next pass the attempt is
connected (`H3_TUNNEL_ESTABLISHED`), the race won (`ConnectMachine::tunneled`) and the box pushed
as the layer the tunnel's bytes pass through, each read and write its stream's, the window opened
by 512 KiB as C does (`PROXY_H3_TUNNEL_RX_WIN`). Until then the chain shows `[!HAPPY-EYEBALLS]`,
the next address is started at the eyeballs delay as for any attempt still running, and a
timeout is the race's, not a `CONNECT`'s. A refusal fails the attempt
(`ConnectMachine::tunnel_failed`): the race goes on to an address left, and with none fails as a
race does, `Failed to connect … over proxy …` and `CouldntConnect`. A read once the stream is gone
fails (`RecvError`). The library's timer is asked for through
`LayerCalls::quic_due`, which a layer below the transfer's reaches as the transfer's own QUIC
connection does. Requests not tunnelled go to such a proxy over TCP, as C sends them
(`Curl_http_proxy_transport`). An HTTP/3 origin through an HTTP/3 proxy is QUIC in QUIC: the
tunnel is CONNECT-UDP's (§ the CONNECT-UDP tunnel), its capsules the stream's DATA, as C's
`cf-ngtcp2-proxy.c` sends them; `H3Proxy` knows it is (`udp`) only for its lines.

**The CONNECT-UDP tunnel** (RFC 9297, 9298; `http_proxy_create_CONNECTUDP`, `cf-capsule.c`) is
how HTTP/3 goes through an HTTP proxy: `Dialing::tunnels_udp`, a route dialed for QUIC through an
HTTP proxy's tunnel, over TCP or over QUIC to an HTTP/3 proxy. The race is the proxy's; the
tunnel's request asks the proxy
itself, at `/.well-known/masque/udp/<host>/<port>/` (an IPv6 address's colons as `%3A`), to carry
datagrams: over HTTP/1.1 a `GET` to upgrade to `connect-udp` (`ConnectRequest::udp`), answered
by a 101 or a 2xx; over HTTP/2 and HTTP/3 an extended `CONNECT`
(`proto::http2::connect_udp_fields`: the proxy's scheme and authority, the path, its
authorization, `:protocol`, `capsule-protocol`, then the application's headers, no `Host`,
`User-Agent` or `Proxy-Connection`), whose 2xx must name no capsule protocol but `?1`
(`tunnel::udp_answer`). The lines are C's, `CONNECT-UDP` for `CONNECT`. Once through, the
setup's next handshake is `Due::Quic` in place of the origin's TLS (`multi/state/quictunnel.rs`):
`conn/capsule.rs`'s `CapsuleLayer` goes on the stream, seeded with what the proxy sent after its
answer, each datagram a capsule both ways (the codec C's `capsule.c`, a bad capsule failing the
read as C says it; at most four 16 KiB chunks held to read, a capsule taken whole to send, `OUT`
asked for while some waits); the origin's `Quic` is made for the stream's ends
(`ConnectMachine::tunnel_quic`, the origin's TLS and `Component::Http3` whatever the race made)
and held by `Handshake::Quic`, started and its connect driven over the layers, each call's
context an `Over` the stream's layers, as one over a
socket is (`Quic::start`, then `Quic::connect`), so under a session allowing early data it is
connected at once and the request goes as early data, reported as over a socket; done, it rides in `Dialed` (`put_quic`, `Handshook::Quic`) and becomes the connection's HTTP/3
session as the setup ends. The chain is C's: `[HTTP/3][CAPSULE]` on top of the tunnel's filters,
the capsule filter connected at once, HAPPY-EYEBALLS going with the setup's others,
`[HTTP/3][CAPSULE][H1-PROXY][TCP]` once reduced, `[HTTP/3][CAPSULE][H3-PROXY][UDP]` through an
HTTP/3 proxy.

**A protocol's goodbye.** A connection a protocol keeps state on (`Speaks::Line`) says the
protocol's goodbye as its shutdown starts, once (`Shutting::said`, C's
`bits.shutdown_handler`), before its session and layers say theirs, which go on try by try
(`cshutdn_run_once`). It is sent as the connection takes it then. POP3's and SMTP's `QUIT`
and IMAP's `LOGOUT` then await a reply before the layers start (`Shutting::answer_due`,
`line::Goodbye`; C's disconnects block for it), IMAP's its tagged one; a socket closed with
a reply unread, or before it comes, is reset. FTP says no goodbye (`ftp_disconnect`): its
control connection closes with whatever the server still says unread, an `ABOR`'s answer
among it. The wait polls the socket for input, holds the connection in the set, and gives up once a second
passes with nothing more of it (`drive::BLOCKING_POLL`, C's `Curl_pp_statemach` disconnecting) or
the shutdown's 2 s are spent; a multi's cleanup waits for it whatever time that gives the
rest, as C's blocks inside the disconnect. Each try reads at most `MAX_READS` (C's
`maxloops`), and the whole answer at most `GOODBYE_READ_MAX`, 64 KB (`DYN_PINGPPONG_CMD`, the
most C's back and forth holds of one reply): a server sending lines without end is let go with
the rest unread, as C's would after the first byte. A connection awaiting its answer is never
closed without it where C would have read it: one the set's cap or a full set closes, one
there is no memory to keep, one the socket callback refuses to watch, and one closed with no
multi (a share's pool, a share's cleanup) have it waited for in place, polling their socket
alone on the multi's or the share's clock (`Shutting::await_answer`, allocating nothing),
as C's disconnect blocks; one in the set is not closed to make room for a new connection,
which waits for it instead (above). A connection discarded as its transfer aborted tells the
protocol it is dead, and nothing is said (`dead_connection`).

**A session's goodbye.** An HTTP/2 session's shutdown is `cf_h2_shutdown`'s: GOAWAY once, then
each pass what the session wants sent and one receive of what it wants read, however short
(`h2_progress_ingress` with `sent_goaway`, upstream d0031b97b2), until it wants neither with
its output gone, or the peer closed. The layers below start theirs only once it is done
(`cshutdn_cfchain_try_once`), and a failure ends the shutdown. While it waits, the set polls
for what the session wants, the layers adjusting that (`shutdown_pollset`'s `above`); input
already held below that a poll cannot see makes the pass `Tried::Again`, which marks the set
dirty so the next runs at once, as C marks its internal handle. With no stream open it wants
nothing more once GOAWAY is out, so a connection whose transfers are done takes one pass. An
HTTP/3 session's goodbye is not waited on: the datagram connection closes after the pass.

**Shutdown.** A TLS layer's `shutdown` is its session's: the discard's one try, then the
multi's `ShutdownSet` until the peer's goodbye or the connection's 2 s. What a call of it came
to is a `tls::Farewell`: done, waiting on a named way of the socket (`On`, which has no
"nothing"), or `Reading`, the peer's data read for as long as one call reads. The layer keeps it
as what it waits for in place of its session's `waits`. After `Reading` the pass is
`Parting::Again`, and the next runs at once, as what is left may be inside the library: the set
is marked dirty (`Tried::Again`), or the transfer whose data connection or `CCC` it is. Each pass
reads a bounded amount and the shutdown's time still ends it, so a peer that never stops sending
holds up nothing else.

OpenSSL's is `ossl_shutdown` with C's `send_shutdown` set, once, and only after a handshake that
was done: it reads first for a close_notify the peer sent, and sends nothing to a peer that
closed after it; else it sends close_notify (`SSL_shutdown`) and reads for the peer's, waiting as the read or the
send says; a read that fails ends it. An aborted transfer's connection is terminated by §4.6's
discard and says nothing, as a goodbye would tell the server the transfer went well. So
close_notify goes on every graceful close, as the reference sends it: after the server's own
(`openssl s_server -www`), and from the cleanup's pass for a connection still kept.

**Errors.** The kinds `ErrorKind` kept get their producers: `SslConnectError` 35,
`PeerFailedVerification` 60, `SslCacertBadfile` 77, `SslCipher` 59, `SslCertproblem` 58,
`SslClientcert` 98, `SslPinnedpubkeynotmatch` 90, `SslInvalidcertstatus` 91, `SslCrlBadfile`
82, `SslIssuerError` 83, the engine's 53, 54 and 66, `RecvError` 56 and `SendError` 55 from TLS
I/O, `OperationTimedout` 28 for a handshake past the connect limit. They come as C's do: a
server that wants a client certificate the client lacks fails the first send, not the
handshake, under TLS 1.3 (`OpenSSL SSL_write: … Connection reset by peer, errno 104`, 55, or
`OpenSSL SSL_read: OpenSSL/3.5.9: error:0A00045C:…certificate required`, 56, when the alert is
read first: the failures `SSL_read` and `SSL_write` raise print `ossl_strerror`'s whole buffer,
the version before the error), and
OpenSSL 3.5 loads `--engine` as a provider (`Failed to initialize provider: …`, 53; `--engine
list` lists `dynamic`).

---

## 5. The data path and callbacks

### 5.1 Receive

A protocol reaches its connection through `StepCx::conn(&lease)`; `connect`, `make`, `step` and `done`
are given the lease the transfer's state holds. Inside an `Exchanging` step of `http:`:
1. what is left of the request's head is sent (`Conn::send`, traced as HEADER_OUT as it goes);
   the request owns its send buffer, as C's `req.sendbuf` is per request;
2. reads follow until one would block, the response is over, receiving pauses or eleven reads
   were made (`sendrecv_dl`'s `maxloops`, §3.2): each `Conn::recv` reads into `conn.rx`, which
   the step takes out (`mem::take`), feeds whole to the head parser, the body and the chunk
   decoder, and puts back emptied. A read that would block while the stream has data pending
   runs the transfer again (§4.3);
3. EOF decides: a head cut short with a size known is "transfer closed with N bytes remaining to
   read" (18), a short body "end of response with N bytes missing" (18), unfinished chunks
   "transfer closed with outstanding read data remaining" (18), an `UntilClose` body ends. A
   connection that read EOF is not reused. A request on a reused connection that delivered
   nothing is made again on a fresh one (`AfterRequest::Retry`, at most `MAX_RETRIES` times).
4. `ProtoState::done`, before the last progress pass (`multi_done` calls the handler's `done`
   first), delivers a line the head parser still holds after the trace of whatever failed, as
   `Curl_http_done` does, ignoring what comes of it, and judges GOT_NOTHING ("Empty reply from
   server", 52, the connection closed).
While exchanging, the transfer waits on its socket for what the protocol says: IN while the
response is not over and receiving is not paused, OUT while the head has more to send.

Reads are capped at the transfer's BUFFERSIZE (`Limits::buffer_size`: 16384 unless set; the
tool sets 100 KiB, or its `--limit-rate` under that), by the receive limit's tokens, and at
`size - bytecount` in a body of known size on
non-multiplexed connections, as transfer.c's `xfer_recv_resp` does. The cap is redundant with
leftovers kept (they would simply move to `conn.rx`), but it fixes how `DATA_IN` traces are
chunked and when unsolicited input is seen; it is dropped only after a C-leg comparison on 1701
and 3223.

The read is in the multi's buffer (§4.1), as C's is in its `xfer_buf`: the largest BUFFERSIZE
any of its transfers asked for, which `Curl_xfer_recv` cuts to the transfer's own; ours grows to
the largest read asked of it, fallibly, and never shrinks while the multi lives, as C's. A `file:` read takes the transfer's BUFFERSIZE less one, where C's takes the
multi's buffer whole: a file read beside a transfer with a larger buffer is read in larger
pieces there.

### 5.2 Response pipeline

```rust
pub(crate) struct Pipeline {
    raw_trace: bool,                             // DATA_IN of raw bytes before any decoding
    framing: BodyDecoder,                        // None | Length{left} | Chunked | UntilClose
    codings: Option<Box<Codings>>,               // transfer decoders, gate, content decoders
    accountant: BodyAccountant,                  // STARTTRANSFER, maxdownload, max_filesize (raw), short EOS
    out: ClientOut,
}
pub(crate) enum ClientOut { Direct, Held(HeldOutput), Failed }
pub(crate) struct HeldOutput { bytes: Vec<u8>, entries: Vec<Entry>, first: usize, held: usize }  // cap 64 MiB
```

- **Order is the chain's**: raw trace, transfer decoding (chunks, then the `Codings`' transfer
  decoders), accounting, pause gate, content decoders (last listed runs first), client output. The header collector writes into the
  report's `HeaderStore` from the response parser, before the line reaches `out`.
  An FTP body sent as text (`TYPE A`) has one stage there instead, `LineEnds`: its CRLFs and lone
  CRs become line feeds, except on Windows (`ftp_cw_lc`), its size counted as it came.
- **`ClientOut`** passes body in pieces of at most 16384 bytes whatever BUFFERSIZE is, header
  lines whole; with `include_header` a line goes to the write handler, then the header handler.
  Once anything is held, every later write is appended behind it and the entries replayed in
  order, so interleaving is kept. An included header line is body and joins the body entry
  before it; each header-handler line is its own entry. Consecutive body entries extend the
  last range: O(1) per append (C's quadratic class). The cap counts what is still held;
  delivered bytes are compacted away once more than the cap has gone, by moving, never
  allocating.
- **The gate** (`cw-pause`) exists from the first decoder that may make more than it reads
  (`Decoder::blows_up`, C's `CURL_CW_FLAG_BLOWUP`), so a response without one runs as it
  would with no gate. Body and header lines alike pass through it, the body in pieces of at
  most 4096 bytes; while a handler's pause holds output (`pause.recv == Held`, the one test
  `ClientOut`'s replay uses too) it holds what comes, still encoded and without a cap, and
  hands it on in order when the output is flushed. The transfer holds output while it does.
  `Write::Pause` → `Held` with the unconsumed piece kept and `pause.recv = Held`; on a protocol
  without pause support (`file://`) it is WriteError "Write callback asked for PAUSE when not
  supported". `Write::Fail`, or `Write::Took` short of the piece (WriteError "Failure writing
  output to destination, passed N returned M"), → `Failed`, a terminal variant with no path to a
  handler (#13337). Held beyond 64 MiB → TooLarge "pause buffer not large enough".
  `max_filesize` against delivered bytes is checked before each piece; SIZE_DELIVERED is bumped
  after the handler returns.
- **Decoders** (`coding::Decoder`, C's unencoding writers) are stacked as a `Content-Encoding`
  line is read, before it is traced, when the request asked for codings (`accept_encoding`), the
  application does not want them raw (`raw_content`) and the response is not bodyless. Each
  name stacks one: `identity` and `none` a decoder passing the body by, a name the handle has no
  decoder for one that fails at the first body byte ("Unrecognized content encoding type"); a
  sixth is BadContentEncoding at once. The last stacked undoes first. The decoders are the
  handle's (`Easy::set_libraries`, kept through `reset`), given by the tool and the shim from the
  binding crates, as the public suffixes are; `Accept-Encoding` lists them for
  `AcceptEncoding::All`. Transfer codings other than chunked, asked for with `TE: gzip` (only
  where the handle undoes gzip), are stacked the same way when the body starts, and undone
  before the body is counted, so the size downloaded is the decoded one, as in C. A decoder writes to a `coding::Sink`, which also answers whether the
  transfer's time is up and says a failure as the transfer's error. At the request's end
  (`Pipeline::done`, C's `Curl_cw_out_done`) a WebSocket's writer says its flush, as
  `ws_cw_flush` does, and each decoder is told the body ended
  (`Decoder::end`), the last stacked first, unless the gate still holds body it was not given: a
  stream begun and not finished fails the transfer with BadContentEncoding, unless it failed
  already.
- **Accounting after the call**: the handler is called with a context that borrows the report;
  the context is dropped; then `accountant` bumps SIZE_DOWNLOAD. The borrow checker enforces the
  order, which reproduces "dlnow inside the write callback excludes this chunk".
- **EOS is an event**, after the last piece, never a flag copied onto split pieces (#23461).
- Decoders check `deadlines.expired(now)` every 1 MiB of output ("Operation timed out while
  decoding payload"); a second gzip member is a WriteError; an unknown coding fails on the first
  body byte.

### 5.3 Pause

```rust
pub struct Pause { recv: RecvPause, send: SendPause }
pub enum RecvPause { Running, Stopped, Held }
pub enum SendPause { Running, Paused }
```

- `curl_easy_pause(RECV)` → `Stopped`: no new socket reads; output that then reaches the
  application's handlers (`deliver::app_paused`, before each piece) is held there as under
  `Write::Pause`, and the state becomes `Held`, so a pause asked inside a write stops after the
  piece under way.
- `Write::Pause` → `Held`: delivery stops at once and output is held.
- `Read::Pause` and an API send pause → `SendPause::Paused`.
- `CONT` → `Resumed`: the token bucket and the speed window start over, a mux is told
  (`stream_pause`), and the transfer is marked to run. In `Exchanging`, its next step makes it
  `Running` and hands on what is held (`Attached::replay`, `Curl_client_flush`), once its speed
  limits let it and before it reads.
- A new request (redirect, retry) starts with both `Running`. `Held` goes with the output it
  held when the transfer completes; a `Stopped` the application asked for stays.
- Derived effects: `Connecting` does not advance while receiving is paused (`Stopped`, `Held`);
  the pollset drops IN while it is and OUT while `send == Paused`; speed checks are skipped while
  either is paused; `Exchanging` does not reach `Done` until `recv == Running`.

`pause` (core of `curl_easy_pause`):
1. no lease held → BadFunctionArgument;
2. apply per direction: an unpause of receiving marks the transfer dirty, its next step to hand
   on what is held and to fail if that does;
3. unless blocked in every wanted direction, mark the transfer dirty;
4. if anything changed: `timer_update`, then `assess(id)`; an `Abort` from either is
   AbortedByCallback.

The speed limits are `RateLimits` in the slot beside the pause (`progress/rate.rs`, C's
`Curl_rlimit`): a token bucket per direction, its rate read from the options at each use (so a
rate set mid-transfer applies, as C's setopt changes the bucket). C's `blocked` is the pause
itself: a paused direction has no tokens, spends none and waits for none, and its unpause
starts the bucket over, the time paused earning nothing. Both buckets start as the transfer
does, a step's tokens in hand, before its connection is made (`Curl_pretransfer`): its
redirects and retries go on with that step, and a pushed response, which has no start, fills
its buckets to their burst at their first use. The receive bucket starts over at the
body's first write, tuned for its size if known, and takes the body's bytes as counted (before
content decoding); the send bucket starts over at the body's first read and takes the body's
bytes as sent, framing included. A read is cut to the receive tokens and stops when they are
spent; a read of the upload likewise, and one send carries at most a second's worth of body
(`xfer_send`). A `file:` transfer is not limited (DIVERGENCE.md).

### 5.4 Send side

```rust
pub(crate) struct Upload { source: Source /* None | Bytes(TryArc<Vec<u8>>) | Lent | Read { handler, rewind, size }
                                             | Mime(MimeReader) */,
                           read: u64, latch: Latch /* Open | Eof | Errored */, called: bool }
pub(crate) struct Body { upload: Upload, chain: Chain }   // upload/chain.rs: what a request reads
struct Chain { chunks: Option<ChunkEncoder>, lines: Option<Box<LineConv>> }   // a slot per C phase
```

`Upload` is C's client readers at `CURL_CR_CLIENT` (`cr_null`, `cr_buf`, `cr_in`, `cr_mime`) as
one struct, made per request from `options.upload`. What it gives goes through `Chain`, the
readers C stacks above it in phase order (`cr_lc` at `CONTENT_ENCODE`, `cr_chunked` at
`TRANSFER_ENCODE`): sans-IO stages, each owning its fixed buffer, one slot per phase rather than
a list of boxes. A read of the `Body` asks the last stage: one with output gives it; one without
names the room in its buffer it wants filled (`wants`), the stage before it, or the source, fills
it, and it frames what came (`got`, with the trailers at the end for the chunk stage). The protocol
reads only the `Body`. `Expect: 100-continue` is not a stage: C's `cr_exp100` only holds reads
back, which `Sending::AwaitingContinue` does (§6.1). `CURLOPT_CRLF` is the `LineConv` stage
(C's `cr_lc`), which `Body::sent` alone adds, as the options' `LineEnds` say, to any body not
known to be empty (`do_init_reader_stack`), `file:`'s too: each LF not after a CR
goes as CRLF, a CR ending one read carried to the next; a read with no LF passes through, one
with an LF is converted into the stage's buffer, boxed and grown fallibly as only such a body
needs it. TFTP's netascii has a form of its own (`LineEnds::Netascii`): each LF goes as CRLF and
each CR as CR NUL. It makes the body's size unknown (`Body::size`, C's total length), so HTTP sends it
chunked, while `Expect: 100-continue` still weighs the client's size, as `addexpect` does. A
length a head says of the body (HTTP's `Content-Length` and `Content-Range` total, RTSP's
`Content-Length`, SCP's offer of the file) is a `WireSize`, which only `Body::size` gives: the
body is made before its head, and a size of the source cannot be said in its place. RTSP and
SCP refuse a converted body, whose length they must say.
SMTP's end of body is the `MailEnd` stage (C's `cr_eob`), after the line conversion: a dot that
starts a line, after a CRLF or a bare LF, is doubled, however the reads cut it, and the body ends with CRLF `.` CRLF, or the
part of it the body's last bytes do not already give. FTP's ASCII uploads (`--crlf`,
`--use-ascii`, `;type=a`) go through the same line conversion (`Body::sent`).

- The request head is rendered into the request's own send buffer, as C's `req.sendbuf` is per
  request, measured first so that it takes one allocation; body bytes are pulled from the `Body`
  into the remaining space (the first read is reduced by the head length, as C's shared chunk).
  A head longer than one chunk of the buffer (the upload buffer's size, C's `sendbuf` chunk) has
  nothing read behind it and goes a chunk at a time, none of the sends the request's last; the
  end of no body is read in the next pass and sent with no bytes, which the socket says it sent
  and a TLS layer drops (`Layer::send_end`); an HTTP/2 or HTTP/3 proxy's tunnel takes it as a send
  of none, holding nothing for its stream, which goes on, and the capsule layer as a capsule of no
  datagram. A layer that does not take it has it sent again in the next pass. HTTP/2 and HTTP/3 take the pieces as the head is
  parsed, the stream not open (id -1), and open it with the last.
  HEADER_OUT and DATA_OUT are traced for the bytes `Net::send` accepted, split at the head
  length; SIZE_UPLOAD counts accepted body bytes only (`upload::sent`), as sent: a chunked
  body's framing included.
- Sending more of the request reads first, behind what of the body still waits, while the buffer
  has room and the body has not ended, and then sends what waits (`Curl_req_send_more`); the
  buffer starts over only once all of it went. A send that takes less than it was given ends
  the pass's sending, the rest waiting (`req_send_buffer_flush`): over HTTP/3, the first takes
  only the head, so the body goes once the request is under way, as C's does. The bodies FTP,
  IMAP, SMTP, SFTP and SCP send after their commands (`upload::sending`) are read at most once a
  pass too: an end read after the last bytes went is read, and sent with no bytes, in the next.
- A read handler is given room for `min(free space, what is left of a known size, rate
  tokens)`. The read that completes a known size ends the body; a size of 0 never calls the
  handler. It is latched at EOF and on error (Abort is AbortedByCallback; more than the room is
  ReadError "read function returned funny value") and not called again until a rewind. EOF
  short of a known size is ReadError "client read function EOF fail, only X/Y of needed bytes
  read". `Read::Data` carries a `NonZeroUsize`: the shim maps C's 0 to `Eof`.
- `Read::Pause` pauses the transfer's sending (`SendPause::Asked`) and gives nothing; on a
  protocol that cannot pause it is ReadError "Read callback asked for PAUSE when not supported".
- COPYPOSTFIELDS is `Bytes`. Non-copied POSTFIELDS is `Lent`, a shim `LentBytes` over the
  app's pointer (§7.6) that copies from an offset the `Upload` keeps; the core never holds a raw
  borrow, and it reads at transfer time as C does. Like `Bytes` (C's `cr_buf`), lent bytes keep
  their size whatever the coding.
- HTTP/1's chunked coding is the chain's `ChunkEncoder` (`http1/chunked.rs`, C's `cr_chunked`):
  once what it framed is taken, it reads the body into its own buffer, at least 1 KiB however
  little room the send buffer has, otherwise what fits framed (at most 64 KiB); each read is a
  chunk, and the body's end `0\r\n\r\n`. Whether a body goes chunked is decided as each request
  is built, from the header lists as they are then (a source a Rust application gives read
  again, `Options::reread_headers`; the shim's copied as set, as C's): the application's `Transfer-Encoding` line, or else a body of unknown size. A
  POST read from a handler and asked chunked is read to its end, whatever size it was given
  (`Upload::read_to_end`, `set_reader`).
- A body needs a rewind (`Upload::needs_rewind`, which the head parser's `Unsent` carries and
  "Need to rewind upload for next request" says) once any of it was read (`Bytes`, `Lent`:
  C's `cr_buf`, copied or not; `Mime`, C's `cr_mime`) or the handler was called (`Read`).
  `Upload::rewind` is a no-op otherwise; `Bytes` and `Lent` start over and `Read` calls its
  `Rewind` (shim: SEEKFUNCTION(0), IOCTLFUNCTION, fseek iff the default fread), without one or
  on its failure SendFailRewind "necessary data rewind was not possible".
- Resume is the protocols': a file:// upload skips the offset in its read loop (§5.6); FTP and
  SFTP call `Upload::resume_from` before the body is read (`ftp_state_ul_setup`,
  `myssh_in_UPLOAD_INIT`). A `Read` source's `Rewind::seek` moves it (shim: SEEKFUNCTION with
  `SEEK_SET`; tool: `lseek`, `tool_seek_cb`); `CantSeek`, or no rewind handler, has the handler
  itself read and drop the bytes before, untraced, as C calls its read function; `Fail` is
  FtpCouldntUseRest "Could not seek stream", a read short of the point FtpCouldntUseRest
  "Failed to read data". The source's known size becomes what is left; FTP and SFTP have the
  reader traced as set ("add fread reader, len=") by the body's first read
  (`Upload::trace_set_when_read`), with that size, as C makes its reader only then. Other sources are
  read to the point through `Upload::read`. Where the application gives no seek function, the
  shim answers `CantSeek`, and they are read past. C's reader-level `resume_from` is never called and is not ported.
- The protocol announces the body's size (CONTENT_LENGTH_UPLOAD) and, for a request with a
  body, marks POSTTRANSFER when the body is sent rather than at DID.

#### 5.4.1 MIME

```rust
pub struct Mime { boundary: Boundary, parts: Vec<Part> }                  // mime/mod.rs
pub struct Part { name, filename, mime_type: Option<Vec<u8>>, headers: Vec<Vec<u8>>,
                  encoder: Option<Encoder>, content: Content, reached: Reached }
pub enum Content { None, Bytes(TryArc<Vec<u8>>), File(FileData /* path, size if regular */),
                   Read { handler, rewind: Option<Handler<dyn Rewind>>, size: Option<u64> },
                   Parts(Mime) }
pub enum Encoder { Binary, EightBit, SevenBit, Base64, QuotedPrintable }
pub trait MimeSource: Send + Sync { fn mime(&self) -> Result<Option<TryArc<Mime>>, MimeError>;
                                    fn sent_head(&self) -> Option<&SentHead> { None } }
pub(crate) struct MimeReader { mime: TryArc<Mime>, cursor: Cursor /* a tree beside the parts */,
                               size: Option<u64>, head: Vec<Vec<u8>> /* the top part's headers */ }
```

- **The tree is a value; the reading is the reader's.** `Mime` says what to send and nothing of
  how far it has been read. `MimeReader` (`mime/read.rs`), made per request inside `Upload`,
  holds a cursor per part, built at once beside the tree: C's `mime_state`, `encstate` and
  `lastreadstatus`, and the open file. The headers C prepares into `curlheaders`
  (`Curl_mime_prepare_headers`) are computed when the reader is made: `Content-Disposition`
  (`form-data` inside a `multipart/form-data`, else `attachment` for a named part), the type
  given or guessed from the file name's extension, `Content-Transfer-Encoding` for an encoder,
  names escaped as `CURLOPT_MIME_OPTIONS` asks (C's form or mail table). More than 40 levels
  is TooLarge. A mail (`MimeReader::mail`, `Upload::open_mail`, C's `MIMESTRATEGY_MAIL`, for
  IMAP's APPEND and SMTP) is the tree whole: its top part's headers in the body, a
  `multipart/mixed` unless the request's `Content-Type` says otherwise, then `Mime-Version:
  1.0` unless the request has one, then the request's lines as the top part's own
  (`curl_mime_headers`); plain text is untyped even with a file name, any other typed leaf
  `8bit`, and names are quoted with backslashes.
- **The top part is the body, its headers the request's.** As C's `MIME_BODY_ONLY`, the body is
  the boundaries and parts; the top part's headers (`Content-Type: multipart/form-data;
  boundary=…`, the application's own `Content-Type` value in place of the type) go in the
  request head after `Content-Length` (`http_add_content_hds`), and the application's
  `Content-Type` line is left out of its headers (`Curl_add_custom_headers`).
  An authentication probe, sent without the body, sends the lines the last request that sent a
  tree sent, as C sends the `curlheaders` it made last: the source keeps them
  (`MimeSource::sent_head`, a `SentHead`), and clears them as the post is set again (the
  shim's `forget_post_state`, C's `state.mimepost` cleared); before any request has sent a
  tree, a probe sends none.
- **Size as C's `mime_size`.** Each part: its headers with CRLFs, the blank line and its
  content, encoded: base64's computed, quoted-printable's unknown unless empty, the others the
  content's. A boundary line is 52 bytes, the last 54 with its dashes. Unknown if any part's
  is: a callback part without a size, a file that is not regular, subparts with one. Unknown
  makes the request chunked on HTTP/1.1, and `Expect: 100-continue` is added as for any body
  over 1 MiB or of unknown size, from the reader's size (C's `Curl_creader_client_length`).
- **Reading as C's `Curl_mime_read`.** One fill reads boundaries, headers and in-memory bytes
  as far as its room goes, but calls at most one handler or file read (C's `hasread`, and only
  in-memory bytes are `MIME_FAST_READ`), then stops: the pieces a chunked body is cut into are
  C's (645, 667, 668). A part of known size is not read past it, and a file that came short is
  at its end without another read (`feof`). Encoders keep a 256-byte input buffer per part and
  lines of at most 76; a read with no more than 4 bytes of room reads 256 into a side buffer
  first, as `cr_mime_read`'s `tmpbuf` does, so a base64 group always fits.
- **Failures** are latched as `Upload`'s: Abort is AbortedByCallback "operation aborted by
  callback"; a handler's failure or its -2, a file that cannot be opened, a failed read of a
  file that is not regular, a 7bit byte at or over 0x80, "read error getting mime data" (a
  failed read of a regular file ends the part there, as C's `fread` does, for the size check);
  a handler giving more than its room, "read function returned funny value"; the end short of a
  known size, "client mime read EOF fail, only X/Y of needed bytes read"; all ReadError. A pause
  is kept in each part it passes through, with the transfer's count of lifted handler pauses
  (`Last::Paused(Lifts)`, `lastreadstatus`): a fill that gave bytes before its handler paused
  gives them, and the next read gives the pause without calling the handler. The pause holds
  while the count is the one it was kept with; an unpause moves the count when it lifts
  `SendPause::Asked` or a pause a part kept since the last lift, the transfer's send running
  or not, as C's `curl_easy_pause` unpauses a paused reader (`Curl_creader_is_paused`), and every kept pause is then stale and reads as a fine status (`mime_unpause`).
  No unpause reaches into the reader, so none can miss a part.
- **Rewind.** Whether a request's reading reached a part since it last started over is kept
  in the part (`Part::reached`, a shared flag the copies a source makes of one part hold), as C
  keeps its part state past `MIMESTATE_BEGIN` from one request and one transfer to the next. A
  part counts as reached once its headers are read, before its content. Making the reader
  starts over every part reached (`Curl_creader_set_mime`'s `mime_rewind`), and
  `Upload::rewind` the whole tree: a `Read` part's `Rewind` is called (C's seek function),
  even if its handler never was; its failure, a part without one, or a file that is not regular
  is SendFailRewind "Cannot rewind mime/post data"; bytes and nothing start over, and a regular
  file is opened again at its next read.
- **One tree, the application's.** The application gives `UploadSource::Mime(Handler<dyn
  MimeSource>)`; the core asks it for the tree each time it builds a request with a body, so a
  tree changed between performs (653) or given subparts after setopt (695) is sent as it is then, and one that is gone (`None`)
  is an empty POST, `Content-Length: 0`, as C's unbound part is (584, 654). The tree a request
  gets is shared (`TryArc`), not copied, and is dropped with the request.
- **Its C shape stays in the shim.** `curl_mime` and `curl_mimepart` are the shim's
  (`curl-sys-abi/src/mime.rs`): boxed nodes with the links C's API needs (a tree attached once,
  `curl_mime_subparts` taking ownership, `curl_mime_free` freeing its subtree without
  recursion, the free callback called when a part's content goes). The shim's `MimeSource`
  builds a core `Mime` from them at each request: bytes shared, strings and header lines copied,
  a callback part's read and rewind handlers adapters over that part. CURLOPT_MIMEPOST keeps a
  pointer to the application's `curl_mime` and the `curl_mime` a link back to the handle, so
  `curl_mime_free` takes it from the handle (C's `mime_subparts_unbind`) and the handle never
  holds a dangling pointer. `curl_easy_duphandle` copies the tree into one the copy owns and
  frees (`Curl_mime_duppart`); a tree past 40 levels fails the copy.
- **The boundary** is 24 dashes and 22 characters of `[A-Za-z0-9]`, each from a 32-bit random
  number below the largest multiple of 62 (`Curl_rand_alnum`), drawn when the tree is made
  (`curl_mime_init`): from curl-os's `getrandom`, or under debug-hooks from `CURL_ENTROPY` as C's
  debug build draws them (its first four bytes a big-endian seed, one more per draw, kept in
  the shim's root where C keeps a static).
- **Allocation.** The tree, the cursors and the prepared headers are fallible, made when the
  reader is; reading allocates nothing. A handle pays little for MIME it does not use: the core's
  `UploadSource::Mime` is a pointer, `CURLOPT_MIME_OPTIONS` lives in a `Cold` group, and the
  shim's handle holds a pointer to the tree and which body a POST sends (`PostBody`: its own,
  the MIME tree or the form chain, C's `HTTPREQ_POST`, `_POST_MIME` and `_POST_FORM`).
- **The form API is a tree made from a chain.** `curl_formadd` builds the application's
  `curl_httppost` chain from the allocator it installed, with C's checks and codes
  (`curl-sys-abi/src/formdata.rs`); `curl_formfree` frees it. `CURLOPT_HTTPPOST` keeps the
  chain's pointer; the first request that sends it makes a `curl_mime` tree of it through the
  tree's own API (`Curl_getformdata`), a stream part reading with the read function set then,
  and the handle keeps that tree until the chain is set again, `CURLOPT_MIMEPOST` is set or
  the handle goes (C's `state.formp`), so contents lent by pointer are copied at that request.
- **Read outside a transfer.** `mime::read_whole` reads a tree as one part that is not
  `MIME_BODY_ONLY`, its own headers first, in C's pieces, for `curl_formget`; with no transfer to
  call a handler in, the shim reads a callback part whole first, and the core fails one it
  meets.

### 5.5 Progress and timings

`Timings` holds per-leg sums (each at least 1 µs, one STARTTRANSFER per leg) plus points
(REDIRECT) and is written by the engine as C's set points occur: STARTOP at Init, STARTSINGLE per
leg, POSTQUEUE once the protocol has its credentials, NAMELOOKUP at the first answer, CONNECT/APPCONNECT from the connect
machine's stats event, PRETRANSFER at DID, POSTTRANSFER at DID with nothing to send or at upload
done, STARTTRANSFER at the first non-CONNECT client write, TOTAL every progress pass and at
completion; a jump to completion from before DID marks PRE, POST and START together.

The report starts whole at Init (`Curl_pgrsStart`). `Sizes` (download, delivered; upload with the send side)
count the current request and start over at each leg's connection (`Curl_init_transfer`); with
one leg per transfer, until redirects and retries, the fresh report already does that. Inside a
write handler the download size leaves out the write in progress, the delivered size only the
piece in progress. A transfer the dead multi ends before it ran gets a report started and
completed at once.

`options.progress` is `Off` (NOPROGRESS, the default), `Meter`, or `Handler(h)`; the shim
derives it from NOPROGRESS and the two callbacks. `ProgressNow` gives sizes not known as `None`;
the shim passes 0. Stock is taken at every pass whatever the mode (`Speedometer::take_stock`,
C's `progress_calc`): the average speeds into the report, TOTAL as of then, and the current speed
over the last five one-second records. The handler is called, or the meter drawn, only when not
`Off`:
- after every receive/send pass, with the low-speed check unless the request is done or either
  direction is paused; while `LowSpeed` is set the check re-arms `SpeedCheck` for a second;
- after every step that went well while holding a connection (the tail of `multi_runsingle`'s
  loop); the state the step went to is
  traced first, as C's switch changes state before `is_finished`. Every C state from CONNECT on
  that holds a connection is a step of its own, so the counts are C's: file:// pins them,
  two before DO and three after it; a piece of DO is not a C state, and has none;
- in `file:`'s DO, after each piece, with the low-speed check, at the start of the step after
  it (C's `Curl_pgrsCheck`, which reads the clock after the piece);
- at each wake of `RateLimiting`, with the low-speed check;
- a last call from the `Done` step, shown whatever the time but only if the request is done or a
  second has passed, unless the outcome is AbortedByCallback or the request never got past
  connecting (C's `mstate > MSTATE_CONNECTING`): a failed resolve or connect shows nothing. An `Abort` there fails a transfer
  that had succeeded. "Done" is C's `req.done`: the exchange ran to its end (`Reached::Exchanged`).
  A request with nothing to exchange, as file://'s, never is, so a quick one draws its meter once.
An unpause of a direction starts the records over; any unpause that leaves the transfer
running forgets the slow time. The meter's titles are written once per handle, its line is
drawn at most once a second and at the end, and only `Meter` ends the line with a newline
(`ContinueWithMeter` leaves it to the application). The meter's columns are unit 1636's; the
low-speed check is unit 1606's. Its "Resuming transfer from byte position" line comes with
resume (7f).

---

### 5.6 `file:`

`proto/file.rs` is `lib/file.c`: no network (`Reach::Local`: a pausing write is WriteError, a
pausing read ReadError, header lines are not kept for the headers API), and no exchange after
DO, so `Did` goes straight to `Done`.
- **At setup**, before a connection is leased (`file_connect`): the path, URL-encoded then
  decoded with only a zero byte rejected (UrlMalformat), is opened to read unless the request
  is an upload; a failure is FileCouldntReadFile, ending the transfer from `Init`.
- **Download, all in DO:** the file's status gives the file time, the headers (Content-Length
  and Accept-ranges for a file, Last-Modified in UTC, the blank line) and the announced size;
  a head request stops there. Resume is C's range arithmetic in signed offsets (`setup_range`,
  `Curl_range`): `At(n)` skips n, BadDownloadResume past the size; `AtEnd` is C's -1, the
  last byte. The body is read in pieces of the transfer buffer less one, no further than the
  size at the status, a progress check after each; a directory is its names but those
  starting with a dot, a line each, without checks. A last progress update ends DO.
- **Upload, all in DO:** a path with nothing after its first slash is FileCouldntReadFile;
  the file is opened keeping what it holds, with `new_file_mode` (WriteError), and unless the
  upload resumes, emptied once the body's first read has gone well, so a body that fails
  before it gives anything leaves the file as it was (C empties it as it opens it;
  `DIVERGENCE.md`). The body is read through `Upload` in 64 KiB pieces, the resume point (`AtEnd`: the file's
  size) skipped, each piece written (SendError), counted without a DATA_OUT trace and
  checked; a last update ends DO.
- Files are opened, renamed and removed and directories listed through `curl_os::fs`, which
  copies neither the path nor an entry's name.

### 5.7 The line protocols' reader and writer

`proto/pingpong.rs` is `lib/pingpong.c` for FTP, IMAP, POP3 and SMTP, sans-IO: one
`Pingpong` per connection holds the answer read, the command being sent and the instant the
server's time to answer runs from. `pingpong::drive` runs it over a connection, for a
protocol's phases (the drive, below).
- **Reading is one event per call.** `received` takes one read (a driver asks for `READ_SIZE`,
  900, at most `MAX_READS` times a pass, so that what follows a reply is what C holds);
  `next(&ends)` gives `NeedMore`, a `Line` that ends no reply, or the `Reply` line with what
  the protocol's `Ends` reads in it and its `ReplySize` (bytes pushed since the last reply).
  Each line goes out raw, its LF included, for the step to trace as HEADER_IN and deliver as
  C does, before the step acts on it. Only LF ends a line. A read is taken only once nothing
  whole is held, as C reads only with no `overflow`; a push otherwise is a bug, and panics.
- **The reply's line stays until the next call** (`reply_line`, C's `nfinal`), and what was
  read past it is `after_reply` (C's `overflow` as the reply is found): STARTTLS, `STLS` and
  `AUTH TLS` refuse a reply anything follows (`begin_upgrade`, which alone makes the
  `UpgradeReady` the upgrading state holds); an IMAP literal or a POP3 body is taken from it
  (`consume_after_reply`), the rest read on as lines. `unscanned` is C's `overflow` as the
  step polls it: bytes held and not looked through, which run the step without waiting on the
  connection; a partial line looked through is not, though `more_data` counts it.
- **Limits are C's.** What is held, plus the read and a zero byte, stays within 64 KiB
  (`TooLarge`), the reply's line dropped first; a whole line with a zero byte is
  `WeirdServerReply`; an empty read is `RecvError`. Each failure is final: every later call
  gives it again. Lines that end no reply go as they are read, so a reply of many lines has
  no limit.
- **What ends a reply is the protocol's, per line, in its state**: `ftp::Ftp` (three digits
  and a space, any code), `smtp::Smtp { continuations }` (a code and a space or a line of five
  bytes; `250-` lines in EHLO and custom commands; a server's 1 reads as 0), `pop3::Pop3
  { capa }` (`-ERR` first; each CAPA line to the dot; `+OK`, other `+` lines), `imap::Imap`
  (the `Tag`, then the untagged responses and continuations the state reads, a stray
  continuation its own reply for the step to fail on). A code of 0 is a reply, which C's steps
  take for none. `imap::literal` reads a line's `{N}`.
- **A command is built whole** (`command`: the prefix and a space, the parts, CRLF; within
  64 KiB with its zero byte), and its first send says what is traced as HEADER_OUT
  (`Unsent::wrote`: what it wrote, even nothing); the rest is flushed (`unsent`, `flushed`)
  untraced, `wants` saying to write meanwhile. The time to answer
  (`time_left`, the server-response limit or 60 s, or the transfer's if less) runs from the
  last bytes sent or received (`Curl_pp_activity`), and again from the end of a transfer, whose
  own time does not count: FTP, IMAP and SMTP restart it before the answer that ends one
  (`restart_response_timer`).
- **`pending_resp` is C's**: set at init and by each command, cleared as a read that found a
  reply ends (`reads_ended`); FTP's DONE reads it.
- **The drive** (`proto/pingpong/drive.rs`): `send` sends a command and traces what its first
  send wrote as HEADER_OUT, `flush` the rest; `read` reads up to `MAX_READS` × `READ_SIZE` a
  pass, traces each line as HEADER_IN and delivers it to the header handler as INFO
  (`Pipeline::info`, C's `CLIENTWRITE_INFO`), counting it in the header bytes; a line starts
  the response's time only once the request's sending is done (`upload_done`), which a
  command's never is, so POP3 marks it with its body alone; `timed` fails
  the transfer once the time to answer is out ("server response timeout") and gives the instant
  it runs out as the step's due, and the step then runs without polling the socket, its read
  coming to nothing where nothing came, as C's `Curl_pp_statemach` runs its state machine. The connection's protocol state is
  its `LineConn` (POP3's `Pop3Conn`: its `Pingpong`, state, SASL and what CAPA offered, and a
  key to the route's cold group for its credentials; IMAP's `ImapConn` also its tag count and
  the mailbox selected; SMTP's `SmtpConn` what EHLO offered and the domain it greets with);
  a transfer's is its `ProtoState`. Its goodbye (`QUIT`, `LOGOUT`) is sent as the connection
  shuts down, and its answer awaited (§4.9, "A protocol's goodbye").
- **IMAP's transfer ends with an answer.** A FETCH's literal (`{N}`) is the body, what came
  with its line written at once and the rest read to its size and no further (`Expect::max`);
  the tagged answer after it, or after an APPEND's body and the empty line that ends it, is
  read in DONE, after `multi_done` begins, as C's `imap_done` reads it, and its refusal is the
  transfer's result, so the connection is kept. C reads it blocking; the drive's `runs_done`
  is C's blocking `Curl_pp_statemach` made rounds of a wait (`drive::Blocking`): each starts
  with the time to answer ("server response timeout", the transfer's own limit among it),
  polls at most a second, then checks the progress as C does after each poll, and runs the
  step if the poll found it ready; no timer is armed for C to hear of. Whether a transfer goes
  from DID to PERFORMING is the connection's `want_recv` as C leaves it: a transfer that set
  up nothing (a FETCH whose literal came whole, `-I`) goes to DONE, and leaves the next one
  that sets up nothing to go there too (`ImapConn::no_socket`); output the application paused
  is delivered in PERFORMING first, where C goes to DONE and drops it. An APPEND's body is
  read as the send limit allows and sent as C's request buffer sends it (`xfer_send`), its end
  taking the post-transfer time; the answer's first line starts the response's time. The
  request's progress starts over as it is made (`progress::reset`, C's `Curl_pgrsReset` in
  `imap_regular_transfer`, and POP3's and SMTP's). Credentials go to a redirect's other host
  only as HTTP's do (`CredentialGate`).
- **SMTP's transfer is a mail or a command.** The connection greets the server with `EHLO`, or
  `HELO` where EHLO is refused and TLS is not required or already there, then STARTTLS and EHLO
  again where TLS is asked for, then SASL where the server offers AUTH. An upload or a MIME
  post with recipients is a mail: `MAIL FROM` (the submitter's `AUTH=` once SASL logged in,
  `SIZE=` where offered and known, `SMTPUTF8` where offered and a mailbox needs it), a `RCPT
  TO` for each recipient, read from the live option at the walk's place as C reads it, so
  a list a callback emptied before the first fails the transfer (`FailedInit`), `DATA`, then
  the body through the `MailEnd` stage, sent as IMAP's
  APPEND is; the answer to it is read in DONE as IMAP's is, anything but 250 failing the
  transfer with the connection kept. Anything else is a command: `VRFY` of each recipient,
  the application's command of each, or it or `HELP` alone, each line of its answer the body.
  Mailboxes are read as `smtp_parse_address` reads them, the host IDN-converted where it can
  be; one with a CR or LF is refused before any command goes. The connection keeps, as C's
  `want_recv` and `want_send` do, whether the last transfer set up nothing after its request
  (`SmtpConn::no_socket`), and a reuse says C's let-go of the connection it made to compare
  (`smtp_disconnect(), finished`).
- **STARTTLS** upgrades in place (`multi::state::tls::upgrade`): the origin's session, made
  with the route's upgrade settings and offering no ALPN, goes on the carrier's stream once,
  and each call moves its handshake on; the protocol then asks for its capabilities again.
  A reply anything follows is refused first (`WeirdServerReply`). Whether to upgrade, log in
  as the connection is, or refuse is `pingpong::tls_gate`'s, and what a refused upgrade
  leaves is `upgrade_refused`'s, for IMAP, POP3, SMTP and FTP alike: each protocol's login
  takes the `ClearOrTls` only these make.
- **The login sees the route, not the options.** Every step of FTP's, IMAP's, POP3's, SMTP's
  and LDAP's set-up and login takes a `LoginCx` (`proto/login.rs`), the step lent without
  its options: the clock, the trace, the report, the libraries, the commands sent, the TLS put
  on, and the transfer's `CONNECT_ONLY` by name. What the connection logs in with is read from
  its route (`RouteCold`: `use_ssl`, `delegation`, `FtpSetup`, `LoginSetup`, `login_options`), so a setting
  the route does not hold cannot be read there. Each protocol's state machine reads the reply
  with the step and hands a login state's reply to the login's own function; the helpers
  both share (`set_state`, FTP's `send`) take a `Talk`, which either lends. What the login
  still reads of the transfer is the server's time to answer, read live by `run` as C reads
  it, and what the TLS layer below reads as it puts TLS on.
- **The connect is done only with the login's proof.** Each way a login of FTP, IMAP, POP3,
  SMTP or LDAP ends leaves a `ConnReady` on the connection's state as it stops: SASL's
  success, the server's acceptance of `LOGIN`, `APOP`, `PASS`, a 2xx to `USER` or `PASS`
  (230 at the greeting) or `ACCT`'s 230, or a simple bind, or the named way it went without
  one. `connect` reports `Done` only with it.

### 5.8 SCP and SFTP

`proto/ssh/` is `lib/vssh/libssh.c` over the core's `ssh` traits (`ssh.rs`), which
`curl-libssh` answers with libssh and the tests with a fake. The connection's `LineConn::Ssh`
holds the session, the SFTP session, the file or directory open, and C's state machine
(`SshConn`: the state, the next, the result it comes to, what the session waits on); each
call that would wait leaves the machine where it is and the transfer waiting on the session's
poll flags, as C's nonblocking machine does. The request (`ssh::Request`) holds its path, the
range and resume point, and the body read or sent.

- **The socket is lent to the library.** The connect hands libssh a copy of the connection's
  socket (`SSH_OPTIONS_FD`), so libssh reads and writes past every layer and buffer of ours:
  the hand-over is refused (`Carrier::bare_socket`) while a layer works on the stream or
  received bytes are unread, and for these schemes a tunnel's answer is read a byte at a time
  and a SOCKS grant no further than it goes, as C reads them, so the server's banner stays
  in the socket. The blocking calls of libssh leave the shared file description blocking; the
  shutdown's drain makes it nonblocking first, as C's does.
- **The connect** is the session's: the host key checked against the fingerprints, the
  known-hosts file and the key handler, then the logins in C's order of fallbacks, then
  SFTP's subsystem and home directory. A key handler is told that the host is missing from the
  known-hosts file only of a file searched whole (`hostkey::Matched`, both machines'); one that
  does not open, or has a line for the host with no key to compare, fails the connect. What the connection is set up with is its route's
  `SshSetup` (`RouteCold::ssh`), its first transfer's: the key files, what the host key is
  checked against, the ways to log in and compression; the set-up reads it from there, never
  from a later transfer's options. A connection serves only a transfer with the same key files
  (`ssh_config_matches`) and the same ways to log in, that asks no host key check or the same
  one (deliberate differences, DIVERGENCE.md). Every login state holds a `HostVerified`,
  which only `proto::ssh::hostkey` makes, each from one check's evidence: a fingerprint that
  matched, the handler's or the file's acceptance, or none of the three asked for, where any
  key is taken as C takes it. A user authentication the server took leaves the `ConnReady`
  the connect ends with (C's `authed`), and `SSH_AUTH_DONE` without one fails the login.
- **DO** runs SFTP's quote commands, then the transfer's setup: a listing (each entry's line
  written as it is read), a download (its size, range and resume point), or an upload (the
  directories made once if missing and asked for; one that empties its file has the body's
  first piece read before the file is opened, once however often the open is made, where C
  reads it after: DIVERGENCE.md); SCP's channel is opened to read or write.
  The body is then read or sent in PERFORMING, at most `MAX_READS` reads a step.
- **DONE** closes the file or channel and runs the commands after the transfer, blocking as
  C runs them, its waits answered as `Finish::Waiting`, each looked at again within a second
  (`due`), as C's `ssh_block_statemach` waits on its socket; each pass checks the progress
  and the time left, and a transfer out of time fails "Operation timed out", whether or not
  the run ended. A run cut short, by the time, a progress handler's abort or a failure, leaves
  the connection mid-exchange, which then closes (`LineConn::rest`). An SCP upload's channel
  that fails to close (libssh's `ssh_scp_close`, libssh2's wait for the close or the free)
  fails the upload; a failed EOF is only said, as C says it. C runs that end inside the send
  of the upload's last chunk (`scp_send`), before the transfer reaches DONE; the rewrite runs
  it in DONE, with the same calls in the same order and the same result, so only where its
  lines fall in the trace differs. The session says goodbye as the connection shuts down.
- **libssh2 is the other library**, as C's configure chooses `USE_LIBSSH2` over
  `USE_LIBSSH`: `Libraries::ssh` is an `SshLibrary`, libssh's traits or libssh2's (`ssh2.rs`,
  answered by `curl-libssh2`), and the connect over libssh2 makes the connection's
  `LineConn::Ssh2` (`libssh2.rs`'s `Ssh2Conn`), whose machine is `lib/vssh/libssh2.c`'s state
  for state: every call nonblocking, its wait the session's block directions; the known-hosts
  entry for the host picks the key type asked for before the handshake; the host key handler
  (`CURLOPT_SSH_HOSTKEYFUNCTION`) is libssh2's alone; logins by key files, password, the
  agent, then keyboard-interactive; SFTP's `statvfs` quote command. The `Request`, its path,
  range and body, is the one both machines share; `Request`'s steps go to the libssh2
  machine's when the connection holds it. SCP's channel ends with its EOF and close waited
  for, and its connection is kept. The goodbye runs the shutdown's states blocking, a second
  at most by the multi's clock, read each pass as C's reads the time ("Disconnect timed out",
  said on the internal trace); the shutdown hands that clock down to the line's goodbye, and
  with none (a pool's own tests) the goodbye runs one pass without blocking. Under an HTTPS proxy's TLS, or any layer of the
  connection's, the session reads and writes through its pipes (`ssh2::Pipes`), not the
  socket: its receive and send callbacks take from and give to them, and after each call that
  would wait the machine moves them to and from the connection's layers (`pump`), each piece
  traced as data as C's `ssh_tls_recv` and `ssh_tls_send` trace it, and makes the call again
  if anything moved. Over the socket the receive callback is ours too (`socket_recv`), reading
  straight into libssh2's buffer. Both callbacks count what they read, and refuse once a share
  of it came (`ssh2::Share`, 1 MiB), as libssh2 reads on inside one call for as long as packets
  come: the call answers that it would wait, `Session2::share_spent` says why, and the step
  ends with the transfer marked to run again at once, its limits checked first; the goodbye
  looks at its clock and goes on. The refusal begins the next share, so that no call site has
  one to begin.

### 5.9 DICT and Gopher

`proto/dict.rs` and `proto/gopher.rs` are `lib/dict.c` and `lib/gopher.c`: no connect of
their own (gophers's TLS is the connection's), no state on the connection, which is not
kept (neither scheme has `PROTOPT_CONN_REUSE`). DO makes the request of the URL (DICT's
`CLIENT`, command and `QUIT`, a word escaped as RFC 2229 has it, as C's `char` reads it;
Gopher's selector of the path past its item type and the query, a decoded CR or LF
refused) and sends it (`raw::Outgoing`): DICT traces each piece sent as `DATA_OUT`, Gopher
writes the selector to the application as header bytes, which are not kept for the headers
API (`Pipeline::protocol_header`; C collects HTTP's alone). C sends the whole request in DO,
waiting on the socket; what the connection does not take goes on in DOING, waiting to send.
The answer is the body, read in PERFORMING until the server closes the connection
(`xfer::Receive`).

### 5.10 MQTT

`proto/mqtt.rs` is `lib/mqtt.c`. A connection is never reused (no `PROTOPT_CONN_REUSE`), so
what C keeps on it (the state, the packet id) is the request's. DO says CONNECT, its client
id `curl` and eight letters or digits drawn as `Curl_rand_alnum` draws them from the
`Random` hook, then forgets the credentials; everything after is DOING, as in C, and the
request exchanges nothing once made. Each pass reads at most C's reads: one packet type
byte, its remaining length a byte at a time (four at most), a CONNACK or SUBACK's fixed
bytes, or up to 4 KiB of a PUBLISH, whose whole remaining length, its topic too, is the
body. A GET SUBSCRIBEs and reads until DISCONNECT; a POST of bytes PUBLISHes them and says
DISCONNECT. What of a packet the connection does not take waits, and DOING waits to send
it before anything else, as C's `mqtt_pollset` says. PINGREQ goes once
nothing was sent for the upkeep interval, whatever came, between packets or between the reads
of a PUBLISH, when DOING runs then, as C's does; there is no timer for it. The server's bytes are checked as C checks them: lengths, the CONNACK's code, the
SUBACK's id, a PINGRESP or DISCONNECT with a length or reserved bits, and a PUBLISH past
the most the transfer may deliver.

### 5.11 TELNET

`proto/telnet.rs` is `lib/telnet.c`. Its connection is never reused. DO reads the
application's options (`Small::telnet`, copied as the option is set, as C's are), adds the user as the `USER` variable, and runs the first round of C's loop; the
rest are DOING, a round each pass: one read of the server's bytes, taken through `telrcv`'s
states (commands out, an IAC doubled in, a NUL after a CR dropped, suboptions gathered in
C's 512 bytes and answered), C's own negotiation once after the server has started one
(RFC 1143's states, but WANTNO and the queue, which only asking to disable an option
reaches, and C never asks that),
then one call of the input handler (`Small::input`, C's read function whatever the
method), its bytes sent with each IAC doubled. C blocks in DO with a poll of 100 ms between
rounds; here a round runs when the socket is readable or 100 ms after the last (`due`).
What the connection does not take waits and goes before the next read. Each round ends
with C's own time check, "Time-out", which replaces a failure of the round's own, and a
progress update; the last round, at the server's close or a failure, says the transfer set up
to move nothing (`xfer_setup: want_recv=0, want_send=0`); the engine's timeout check
leaves TELNET's DOING to it (`times_itself`), as C's multi never sees that time pass. The
bytes read count as downloaded twice, once read and once delivered, as C counts them. The
server closing ends the transfer; an input that aborts fails it as aborted, "operation
aborted by callback", and one that cannot be read as a read error.

On Windows the rounds are C's `USE_WINSOCK` loop (`WINSOCK`): a round with the server's
bytes reads no input; the input handler is called only once the socket has been quiet for
100 ms (`quiet_since`, started again by each of the server's reads and each reading of the
input), then until it has nothing or the connection takes no more. Nothing is counted but
the body delivered, no progress update is made, and an input that aborts is a read error.

### 5.12 TFTP

`proto/tftp.rs` is `lib/tftp.c`. Its plan dials `Dial::Udp`: one UDP socket, bound as the
transfer asks or else to any address of the peer's family by the connect phase, connected to
no peer, its connection marked to close. The connect phase sizes the packets for the block size
asked (`Small::tftp_blksize`), and sets the retries to the time left (`tftp_set_timeouts`). DO
sends RRQ or WRQ with the file name, the mode (`;mode=` of the path, else `CURLOPT_TRANSFERTEXT`)
and, unless `Small::tftp_no_options`, the size, block size and time-out options, then looks once;
DOING looks again, when the socket is readable or a second after the last look (`due`), and
checks the speed. A look is C's `tftp_multi_statemach`: a time-out past the retry interval drives
the machine, else one datagram read (`Socket::recv_from`), its sender pinned on the first and
any other refused, a DATA block delivered if it is the next, an ERROR's code kept, an OACK's
options read (`parse_oack`) and checked against what was asked. The machine is C's: START sends
or resends the request, RX acknowledges each block and ends on a short one, TX reads each block
from the upload and ends after a short one is acknowledged; each resends on a time-out until the
retries run out. An upload is a `Body`, made as its request is, whose `tsize` is the length it
goes at, 0 where a conversion leaves that unknown. Every packet goes with `Socket::send_to`, untraced, as C's `sendto`. The
exchange's error, if any, is the transfer's at DONE (`tftp_translate_code`). A datagram's opcode
is taken as an event whatever it is, as C takes it. Through an HTTP proxy, the tunnel refuses the
scheme with C's `PROTOPT_NOTCPPROXY` message, before sending anything; C instead asks the proxy for
a CONNECT-UDP tunnel, then writes its packets to the proxy's TCP socket unframed (`DIVERGENCE.md`).

### 5.13 LDAP

`proto/ldap.rs` is `lib/openldap.c` over the core's `ldap` traits (`ldap.rs`), which
`curl-ldap` answers with OpenLDAP's libldap. The connection's `LineConn::Ldap` holds the
session, C's connect state and the message whose answer it awaits; the request holds the
search's message and the URL's parts.

- **The session reads through the connection.** It is made for the connection's socket
  (`ldap_init_fd`), which stays the connection's, the library's to poll alone: an I/O layer
  replaces the library's own on the session's buffer (`oldap_use_cf_io`), and reads and writes
  the connection's chain, whatever is in it (`Wire`, lent for the length of each library call,
  `ConnWire` over the carrier, each call traced as `[LDAP] cfio, ..`). A session dropped has no
  wire: its unbind goes nowhere, and the socket is not closed. One its layer cannot go on is
  left no socket before it is freed.
- **The connect** is C's machine (`oldap_connecting`): version 3 and no referrals, then
  STARTTLS (never within the TLS of `ldaps:`; refused, the bind goes on only for `--ssl`), and
  the bind: SASL's where the login options or the HTTP methods ask for a mechanism (the
  mechanisms read from the server's root, `Sasl` with raw messages, as LDAP carries them), else
  a simple one; a protocol error falls back to version 2 once. A STARTTLS handshake done says
  the connection is established again, as C's `Curl_conn_connect` does.
- **DO** sends the URL's search; PERFORMING reads its answer an entry a step, written as C's
  LDIF (a name or value with bytes LDIF does not allow in base64, a binary type's always, an
  attribute type with them refused) and a referral passed over, until the result, whose code is
  the transfer's. DONE abandons a search not answered; the connection unbinds as it shuts down.

Where libldap has no `ldap_init_fd`, as macOS's LDAP.framework, C's build takes `lib/ldap.c`
instead, and so does the rewrite: `Libraries.ldap` is an `LdapLibrary`, `Fd` for the above or
`Local` for `proto/ldap/local.rs` over the `Local` traits, which WinLDAP's binding answers too.
The whole exchange is DO's, blocking in each library call as C's `ldap_do` does: the library
opens a connection of its own to the host and port the transfer's connection reached (which
carries nothing and is closed after), sets C's options, binds (again in version 2 where the server
speaks no version 3 in the clear), sends the search and waits for its messages one by one, no
longer than the transfer's time lets it: each entry is written as it comes, as LDIF, a referral is
passed over, and a search that takes the time left or whose entry cannot be written is abandoned.
A failing code is the transfer's response code, and its error C's for that code (`mapped`); the
codes the library makes itself are numbered by each library its own way, so it says which one a
code is (`Local::own_failure`). What differs by library is the library's to say: its URL parser
(`parse_url`, handed the URL's text and its path and query; WinLDAP has none, so C's own
`ldap_url_parse_low` is the core's `ldap::parse_url_low`), whether it binds by SASL (`has_sasl`),
and the kind of session it opens (`LocalSession`), whose trait holds that library's settings and
bind and no other's. `OpenLdap` (`OpenLdapSession`) has timeouts, a limit on what it reads, the CA
file and certificate checks as `LDAP_OPT_X_TLS` options, which hold in a TLS context made of them,
STARTTLS for `--ssl`, a simple bind, and a SASL one where the login options ask for a mechanism
(`bind_sasl`, the same `Sasl` as `openldap.c`'s path, each step waited for); `Windows`
(`WinLdapSession`) is made for TLS, turns `LDAP_OPT_SSL` on, leaves the peer to the system's store
or a callback accepting any certificate where it is not checked, and binds as `ldap_win_bind`
chooses (`WinBind`: a simple bind with the login, an SSPI one with it, or one as the process's
user). What both have (`LocalCalls`: the version, referrals, the search and its messages) is
reached through `LocalSession::calls`.
WinLDAP's binding makes C's `TCHAR` calls: the ANSI ones, or in the Unicode build the wide ones,
with the strings converted from UTF-8 and back; there C's parser refuses a part that is not
UTF-8 where it reads it (`parse_url_low`'s `utf8`, which the binding sets as it sets its calls).

## 6. HTTP/1.x

### 6.1 Request

```rust
pub(crate) struct RequestHead<'o> {
    method: &'o [u8], target: &'o [u8], version: Version,
    host: &'o [u8], port: Option<u16>, user_agent: Option<&'o [u8]>, headers: &'o UserHeaders,
}
pub struct UserHeaders { lines: Vec<UserHeader> }      // each line classified once, when given
struct UserHeader { line: Vec<u8>, name: (usize, usize) /* trimmed */, asks: Asks }
enum Asks { Value, Blank, Nothing }
pub(crate) fn render_h1(head: &RequestHead<'_>, gate: &CredentialGate, out: &mut Vec<u8>)
    -> Result<(), ErrorKind>;                         // past 1 MiB less a byte: TooLarge
```

- **Order is the declaration order of `Part`**, which rendering walks, so the sequence of
  `http_hd_t` is a property of the type: request line, Host, Proxy-Authorization,
  Authorization, Range, User-Agent, Accept, TE, Accept-Encoding, Referer, Proxy-Connection,
  Transfer-Encoding, Alt-Used, Upgrade, Cookie, conditionals, custom headers in the order given,
  content headers, Connection, blank line. A part no option asks for yet renders nothing.
- **`UserHeaders` classifies each line once**: `Name;` sends an empty header, a line with no
  colon or nothing after it sends nothing, any other goes as given. Two lookups stay distinct, as
  in C: whether a line *replaces* a library header is a case-blind prefix of the untrimmed line
  followed by `:` or `;` (`Curl_checkheaders`), so `Accept:` drops the default Accept but
  `Accept :x` does not; what a line *is* for the gate and the skips uses the trimmed name, so
  `Authorization :` is still an Authorization. A custom Host is `Host:` plus the bytes after the
  name (1121, 1292), and `Host:` alone removes it (461); every other duplicate goes in order.
  Connection is assembled last: the first with a value, trimmed, then the rest as given.
- **One credential gate.** `auth::gate` owns the run's first origin (`FirstOrigin`). A request
  over a network is addressed before it is made (`proto::addressed`, as C makes the origin in
  `url_set_data_origin_and_creds` before the protocol's setup): its peer is worked out, recorded
  as the first origin if none is yet (`FirstOrigin::lend`, the one writer), and handed to the
  constructor with the first origin as `Addressed`, so every gate compares with a first origin
  and the first request's compares equal to itself. Each request keeps the first origin, and a
  pushed stream's run inherits the one of the request it was promised on. `auth::gate` is the
  one place a gate is decided: `Origins::gate` compares the first origin with the request's
  (`Curl_peer_equal`) and adds `CURLOPT_UNRESTRICTED_AUTH`,
  and needs a `GateKey` only `proto/base.rs` makes, so the only gate a request gets is the one
  `RequestBase::new` decides for the peer it keeps. `CredentialGate` is neither `Copy` nor
  `Clone`, and has no always-open constant. A custom Host is reached only through
  `UserHeaders::host(SameOrigin)`, and Authorization and Cookie lines only through
  `UserHeaders::sendable(Option<OriginTrusted>)`: a new emit site cannot skip the gate. What
  the application gave for the first origin is held as `ForOrigin<T>` (the login's user,
  password, token, service and identity to act for, FTP's account and alternative to `USER`),
  which the application sets and the library reads only by `ForOrigin::get(OriginTrusted)`:
  a read that skips the gate does not compile. An RTSP session id says who gave it
  (`SessionFrom::Application`, which goes anywhere, or `Server(peer)`, which goes back there).
  Credentials the request's own URL or a `.netrc` entry carry go by `OwnLeave`, which is no
  `OriginTrusted`. Every network protocol's request holds its gate in its `RequestBase`,
  which a tunnel's `CONNECT` sends by (`SetupLend::trusted`, FTP's data connection's too, which
  borrows the base). `file:`, which has no origin to keep a login from, is given the
  application's by a gate always open (`CredentialGate::local`) and keeps none; it and the tests' own
  protocols hold no gate, and a tunnel made for them trusts nothing. The HTTP
  request a forwarding proxy is sent for FTP takes the FTP request's base
  (`RequestBase::forwarded`), its gate decided for the FTP origin, as C's origin stays the
  URL's. A fence test in `curl-sys-abi` keeps the calls of `FirstOrigin::fresh` and
  `OwnLeave::given` where they belong.
- **One rendered request for every version.** HTTP/2 makes its request as C does, rendered in
  HTTP/1's form, traced as sent, and read back into the stream's fields (`fields_of`, C's
  `Curl_h1_req_parse_read`, §4.4); HTTP/3 is to read it back the same way, as C's does (`cf-ngtcp2.c`'s `h3_stream_open`).
- `Expect: 100-continue`, asked for or added (`addexpect`), holds the body back: it is not
  read behind the head. Once the head has drained, the request is `Sending::HeadSent` until
  the body is next asked for, in a later pass, as C's readers are asked before the send buffer
  is flushed; from then it is `Sending::AwaitingContinue` until a deadline (`continue_wait`),
  not asking to write, the deadline its `due`. A 100,
  the deadline ("Done waiting for 100-continue") or keep-sending-on-error opens it. A final
  response of 300 or more before the body has gone, the connection not closing anyway, stops
  the send ("HTTP error before end of send, stop sending", then "abort upload") and the
  connection is not used again, unless keep-sending-on-error. A 417 to the library's own, of a
  POST or a PUT, makes the request again without it, on a second leg
  (`follow::Inherited::no_expect`) and a new connection, whether or not this one was to close
  (`Unsent::expects`, asked as the head ends); to the application's it is the response. Whatever
  stopped it, an HTTP/1 request whose body did not go whole closes its connection as it ends
  (`framed_whole`): the server would read the next request as the rest of it.
  Unknown body length on HTTP/1.1 uses the chunk encoder (chunks ≤ 64 KiB, trailers from the
  trailer handler); on HTTP/1.0 it is UploadFailed.

### 6.2 Response

```rust
pub(crate) struct HeadParser { line: Vec<u8> /* 100 KiB less a byte */, maybe_folded, unfolding,
                               lines: u32, status: Option<Status>, request_bytes: u64, .. }
pub(crate) enum HeadEvent<'a> { Line(Line<'a>), Http09(&'a [u8]) }
pub(crate) struct Line<'a> { bytes: &'a [u8], kind: LineKind, then: Result<(), HeadError> }
pub(crate) enum LineKind { Status(Status), Header, End { interim: bool } }
pub enum BodyFraming { None, Length(u64), Chunked, UntilClose }
fn decide_framing(meta: &ResponseMeta, method: &Method<'_>, opts: &FramingOptions)
    -> Result<BodyFraming, Error>;
```

- `feed(&mut self, input) -> Result<(usize, Option<HeadEvent>), HeadError>`
  is pure and gives out at most one line per call, assembled in the parser's own buffer as C's
  `headerb` is (a line over 100 KiB less a byte is `TooLarge`, silently). Folding lives in the
  parser, not in transfer state (1274): a header line at the end of the input waits for the next
  byte, and a blank-led continuation is joined by one space.
- A line is given out only once it is good: the status line read (and the version checked
  against the request's), the line verified (NUL, stray CR, missing colon → 8). The driver then
  delivers it (HEADER_IN, the store, the handlers) and raises its `then`: a blank line ending a
  head whose code is below 100 fails after it is delivered. The size limits are the output
  pipeline's (`deliver::HeadBytes`), as `cw_download_limit_hds` is in C's chain of writers: a line
  is counted once the store has it and before the handlers do, so the one past a limit never
  reaches them, whichever protocol read it. What of it came from 1xx responses is counted apart,
  for "Empty reply from server". A first line that is no HTTP is
  `Http09` (or 8 on a reused connection or after a status line, 1 when 0.9 is not allowed),
  decided on a partial line as soon as it cannot become `HTTP/`.
- What a line says is applied as it arrives, with C's gates (`framing.rs`'s `Meta`): the status
  line makes the response bodyless (1xx, 204 and 304, the last two with a size of 0) and an
  HTTP/1.0 one closing; `Content-Length` is read only when the response may have a body, the
  option does not ignore it and no other coding than chunked came before it, and a second value
  must equal the first (8); `Transfer-Encoding` is read only when not bodyless, not a HEAD and
  not a 304, each coding stacked as `Curl_build_unencoding_stack` stacks it, and one other than
  chunked closes the connection and voids the length; `Connection: close` counts on HTTP/1,
  `keep-alive` on 1.0 only. An infof C writes while reading a line rides on it as a `Note`, to be
  traced before the line is delivered.
- **Framing is folded once, at the final blank line, by `Meta::decide`**: a HEAD and a size of 0
  have no body, chunked is `Chunked`, a size is `Length`, anything else `UntilClose`; an HTTP/1.1
  body with no size, no chunks and no close closes ("no chunk, no close, no size"), and a size
  past `max_filesize` is 63 after the blank line is delivered, but for a body ignored, whether
  dropped or not read. These are the inputs pinned by 365,
  2918, 1722, 1723, 2119, 334, 499, 1484, 178, 394 and 282. A 1xx is interim but for a 101
  nothing asked to upgrade to, which C takes for the final response (`http_on_101_upgrade`): it
  ends the head without `decide`, its body all that follows until the connection closes, its
  lines still a 1xx's; to a request not sent as HTTP/1.1 it is 8 once its head is delivered.
  An upgrade the request asked for (h2c, WebSocket) takes the bytes after it instead. A
  WebSocket's 101 switches the connection to `LineConn::Ws`, the frames' decoder, encoder and
  buffers (`proto/ws.rs`), which says no goodbye; its body is decoded by the pipeline's
  WebSocket stage in front of the content codings, the payload handed on a frame's piece at a
  time (an empty frame as a write of nothing, `CW_OUT_BODY_0LEN`), what the handler is told of
  each kept on the connection. A transfer that only connects leaves the bytes after the 101
  unread and reads no more. Any final response to a WebSocket's request is 22, "Refused
  WebSocket upgrade"; as in C, `Sec-WebSocket-Accept` is not checked.
- **Every peer limit is an `Error`**: 100 KiB per line, 300 KiB per response and 20× that per
  transfer (one counter per limit in `HeaderBudget`), 5000 stored headers, 17 hex digits per
  chunk size, 4 KiB per trailer line, 5 codings.
- **`ChunkDecoder`** (`chunked.rs`) is C's HEX/LF/DATA/POSTLF/TRAILER/STOP/DONE machine as an
  enum, fed like the head parser and giving out data from the input, a trailer line (CRLF
  ended, verified as a header with the final head's line count) or the end. A trailer, chunked or
  a stream's, is counted against the head limit as it is delivered, all of them together with the head. The size state swallows everything up to its LF, extensions
  included. Raw (`--raw`), the driver delivers each piece of input as it came and the decoder
  only reads the body to its end. Its errors say what C says: a reason where C gives one, then
  "… in chunked-encoding"; the input ending first is 18. A failure delivering data or a trailer
  (the header store refusing a colon-less fold, say) is reported by the driver as the delivery's
  own error, then "Failed reading the chunked-encoded stream"; input left after the end is traced
  as "Leftovers after chunking: N bytes", and the connection is not used again
  (`Pipeline::left_over`).
- The status line: `HTTP/1.[01] DDD` and anything after, `HTTP/2 DDD ` and `HTTP/3 DDD `; a bad
  1.x subversion or an unknown major version is 1, another major version than the request's is
  8, and any other line starting `HTTP/` in some case is a 200 in HTTP/1.0 (the HTTP200ALIASES
  check, which always knows `HTTP/`).
- GOT_NOTHING is computed in one place, `HeadParser::got_nothing`, from the request's head
  bytes and the body's, less the interim heads' up to the last that ended.
- The pipeline's accountant is told what the final head expects (`Pipeline::expect`: size,
  most to deliver, no body wanted). Past the most, the rest is excess: traced, not written, and
  the connection given up, the body complete. A body where none was wanted is dropped, and the
  connection with it; the response stands, as a head was read. `Pipeline::end` fails a body
  short of its size with "end of response with N bytes missing" (18).

### 6.3 Header store

```rust
pub struct HeaderStore { generation: u32, request: u16, bytes: Vec<u8>, entries: Vec<Entry> }
struct Entry { name: Range<u32>, value: Range<u32>, origin: HeaderOrigin, request: u16 }
pub struct HeaderCursor { generation: u32, entry: u32 }
impl HeaderStore {
    pub fn get(&self, name: &[u8], index: usize, origins: Origins, request: Request)
        -> Result<HeaderView<'_>, HeaderError>;              // curl_easy_header
    pub fn next(&self, origins: Origins, request: Request, prev: Option<HeaderCursor>)
        -> Option<HeaderView<'_>>;                           // curl_easy_nextheader
}
pub enum Request { Last, Nth(u16) }                           // C's -1 and n
pub enum HeaderError { NoHeaders, NoRequest, Missing, BadIndex }
```

It lives in `TransferReport`, so it spans every request of the transfer and stays readable after
`perform` returns, until the next transfer's Init, a reset or the `Easy` is dropped (headers.c).
`Pipeline::header` stores each line before delivering it; a status line goes through
`Pipeline::status`, which does not (`CLIENTWRITE_STATUS`). `push` keeps `Curl_headers_push`'s
rules: the blank line is skipped, a line without CR or LF or all blank is WeirdServerReply, the
5001st header TooLarge, one without a colon (or with a NUL before it) BadFunctionArgument; the
value is trimmed of blanks at both ends, the name keeps what precedes the colon. Growth is
fallible. Each new store's generation is the last one's plus one, so a `HeaderCursor` from an
earlier transfer or from before a reset fails its generation check and the shim returns NULL
from `curl_easy_nextheader`, where C chases a freed list node. A bad origin mask or a request
below -1 is the shim's BAD_ARGUMENT. `next` counts a header's index and amount by scanning,
where C sorts once per walk and caches; a walk over all 5000 headers is quadratic until a
measurement says it matters.

### 6.4 Redirects and auth

The head parser keeps a response's `Location:` as the server gave it (`http_header_l`), on any
response, interim ones too, checked before the line is traced: an empty one or a repeat is
ignored, a different second one fails WeirdServerReply. Where it leads is resolved by
`http1::follow` against the request's URL, parsed again from `Run::url` as C's `state.uh` was
(credentials and all), never against the report's URL. A Location not followed is resolved at
the end of a complete exchange, C's FOLLOW_FAKE: any scheme accepted, read back without
credentials, or kept as given if it does not resolve, into `report.redirect_url`
(`CURLINFO_REDIRECT_URL`); the report starts empty with each transfer.

A Location is followed when it came with a 3xx and following is on (C's `req.newurl`), decided
by the head parser as it takes the line and handed to the engine by HTTP's `exchanged` (§3.1). Its body is not delivered: on a connection that closes
the response ends at its head (`Framing::Abandoned`), on a kept one the body is read and dropped.
A complete exchange ends `Done { next: AfterRequest::Redirect }`; the Done step releases
the connection first, then `follow_leg` checks the limit (past it, FOLLOW_FAKE's URL is kept and
the transfer fails TooManyRedirects), counts the redirect in the report (C's
`state.followlocation`, which is also what "this is a follow" means), resolves the location as
FOLLOW_REDIR does and starts the next leg through `next_leg`, the tail it shares with a retry.
That leg's URL replaces `Run::url` whole (C's `state.url`). Every leg's scheme must be in
`Options::schemes.allowed` (`CURLOPT_PROTOCOLS_STR`, all unless set), and a redirect's in
`Options::schemes.redirect` too (`CURLOPT_REDIR_PROTOCOLS_STR`, C's `CURLPROTO_REDIR` unless set:
HTTP, HTTPS, FTP, FTPS), checked as the leg starts (`url_set_conn_scheme`). `Run::first` holds the first leg's origin (`state.initial_origin`):
each request's `CredentialGate` is fixed when the request is made, from that origin and its own
(`RequestBase::new`). The gate holds back what the application said; credentials in the
request's own URL go to its origin regardless (`OwnLeave`), as C takes them per leg in
`url_set_data_creds`. Each request composes its `Credentials` so (`for_request`): the
application's `Login`, if the gate trusts the origin; the URL's parts in place of the login's
unless the login named a user. Where they came from carries what lets them go (`Proof`: the
login by the gate's `OriginTrusted`, the URL's by the gate's leave or their own, a `.netrc`
entry's by its own), so the two are one value, read as their `Leave`; no credentials reach a
header without it. The application's token, service and identity are `AppSecrets`, which only
the gate's `OriginTrusted` makes: a request to an origin the gate shuts has none to carry, and
a `.netrc` entry keeps those it is handed and makes none. A `.netrc`
file (`Options::netrc`) is read last, per request, for the request's own host: never over the
login, over the URL's only to complete them, or, when required, to replace their password
(`netrc_lookup`); an entry found replaces the user and password and goes to its host wherever
the transfer started. `netrc.rs` is the file's parser, a port of `lib/netrc.c` bounded as C's
is. As in C, an entry found is written, URL-encoded, into the URL a redirect is resolved against
(`multi/state/leg.rs`), so that a redirect to the same origin carries it as the URL's own.
Each request reads the file once, by the origin's name. The handle keeps the text it read
(`netrc::Store` on the `Easy`, C's `state.netrc`) by the name it read it by, until the request
ends (`multi_done`): a request let out of PENDING scans that text again, as C's `Curl_connect`
does, whatever the file holds by then, or reads the file if its first pass could not, and what
that finds is its credentials from there (`Plan::renew_credentials`: the request's, moved on to
its route for a scheme that logs in per connection). A request that keeps credentials reads
it as it is made; one whose protocol sends none, and a URL no request is made for (a protocol
not built, or one `CURLOPT_PROTOCOLS_STR` refuses), read it through `proto::netrc_unkept`, as C
reads it before it checks the protocol: what is wrong with the origin fails first, a required
file missing or malformed then fails the transfer with `ReadError`, and an entry not found is
said, before the protocol is refused.
What one request takes from the ones before it is on `Run`, reset at a transfer's start: the
first origin and the method (C's `state.httpreq`), which any protocol's request reads (its
`RequestBase::method`, never the option, which may be set for the next transfer under way), and
HTTP's own, `http1::follow::Inherited`, which the engine holds for HTTP and never reads:
whether the custom method is still sent (`state.http_ignorecustom`), whether a response said
HTTP/1.0 (`rcvd_min`, which makes the later requests HTTP/1.0; HTTP's `done` records it) and
whether Expect was refused. A request is given them as `Before` and copies what it needs when
it is made. Following a
redirect, in C's order: the old request's body is rewound (`Curl_req_soft_reset`), "Issue
another request" is said, then HTTP's `redirected`: `FIRSTONLY` drops the custom method,
`follow::switches_to_get` decides from `(code, method, POSTREDIR)` and `switch_to_get` applies
it (a HEAD stays one).
A failed rewind fails the transfer unless the next request is a GET. A retry rewinds the same
way. A 417 to a body held behind the library's `Expect: 100-continue` makes the exchange end with a Follow
to the request's own URL, as C's `newurl` does: counted as a redirect, and with
`no_expect` set so the library adds no Expect again. The connection is closed, the body it
announced not sent whole. A URL the application keeps (`SharedUrl`, `CURLOPT_CURLU`, which the shim's `CURLU *` is) goes
before the text URL. The shim keeps the option's pointer as given, never in `Options`, and the
core asks its host for the URL behind it as each transfer starts (`Host::start_url`, before
`Options::shared_url`), as C reads `set.uh` only in `Curl_pretransfer`: that share lasts the read,
so a handle holds the pointer alone and a copy of it never reaches the application's URL. Each
transfer reads it as it starts, taking a copy of it as the first leg's
parsed URL and its text as the text URL (`Curl_pretransfer` into `STRING_SET_URL`, which a refused
`CURLOPT_URL` leaves reported); it is reached only inside a closure, so no borrow of it outlives
the read.
`Options::port` replaces the port of that first URL, and of each leg after, until a redirect
tells its own: a whole URL, or `//host:port`, and never a request made again
(`Course::drop_port`, which takes the resolver's word for it, `url::OwnPort`); as C sets it only in `state.uh`, it goes into
where the request goes and what a relative redirect resolves against (`request_url`), never into
`Run::url`, so the URL a retry traces, the report keeps and a referer names is the one asked for. The referer a request sends is the report's (`state.referer`): the application's, copied
at the transfer's start, until a redirect followed with AUTOREFERER replaces it with the URL it
came from, without credentials or fragment.
A wildcard download (`CURLOPT_WILDCARDMATCH`, FTP's alone) is a run of requests too, each from
INIT to DONE (`mstate_process_done`): one lists the directory, one gets each file the pattern
matched, and a last finds nothing left, its DO making no request and the transfer going to
COMPLETED without a DONE (`DoStep::Nothing`, `AfterRequest::Nothing`). What they share,
`proto::ftp::Wildcard` (C's `data->wildcard`), is on `Run`, made as the first starts if the
options say so (`Run::wildcard_match`, read as each starts, as `Curl_pretransfer` reads it), lent
to each FTP request as its leg is planned and given back as its DONE ends; a request of another
scheme is made without it. While the listing is read, the body goes to its reader
(`proto::ftp::list`, `ftplistparser.c`) in place of the write handler, at the handlers' stage
(`Pipeline::list_into`, C's `Curl_ftp_listmode` in cw-out), so it is traced, counted and held
to the size limit as a body is.
Authenticating is `Auth`, on the `Easy` as C keeps `state.authhost`, `state.authproxy` and
`state.authproblem` on the handle: a `PeerAuth` for the origin and one for the proxy a request
goes to whole, and one problem flag that stops both. Each side's method picked outlives the
transfer, cut to the methods wanted as the next one starts (`start`; the proxy's are
`Options::proxy.auth`). The proxy's side belongs to the proxy setting it was picked under: the
options' setters of the proxy's URL and port move a `ProxyGeneration` on where C's
`changeproxy` runs, and a transfer started under another generation starts that side over,
Digest state and all. `Picked` tells a method not yet picked from a pick that found nothing
(C's `CURLAUTH_PICKNONE`), which sends nothing until the next transfer. Each request asks each side
what to send (`output`, from a `Secret`: the request's `Credentials` for the origin, the
route's `ProxyCreds` for the proxy, never a token; the method and the path): the proxy's
first, as `Proxy-Authorization`, and only to a proxy the request goes to whole: the line is a
`ProxyAuthorization`, whose only place in a request's head is its `Forwarding`, and a CONNECT
is given the proxy's lines as `ProxyHeaders`, which only `options::Proxy` makes. One method
wanted is sent at once, more wait for a peer to choose. Basic and Bearer are done once sent;
AWS SigV4, never a proxy's and never offered by a peer, is in use at once when it is the one
method wanted and sends nothing itself: the request signs itself where it renders
(`proto::http::sigv4`, with what the request will be: method, path, query, the application's
headers, the POST data), and the lines it makes go where `Authorization` goes. An HTTP
message signature (RFC 9421, `proto::http::httpsig`) is the same, but signs with its own key
(`Options::http.signing.message`, in the `Cold` group that holds SigV4's parameters too), so it
is used without credentials as well, and only for an origin the request's gate trusts; its
`Signature-Input` and `Signature` go where `Authorization` goes, unless the application sends
either. HMAC-SHA256 is the core's; Ed25519 is the handle's `Libraries`' signer, which gets the
key's 32 bytes and the signature base and gives the 64 bytes sent (curl-openssl's, as C's
`Curl_ed25519_sign`: a key or signing OpenSSL refuses is `AuthError`, untraced; one too old for
this build, or a handle with no signer, is not built in, as in a C build whose TLS library lacks
it). Digest is in use from the start and done only once it answers a challenge, so a request
with a body sent before that is a probe: `Content-Length: 0` in place of the application's, no
body read (`authneg`). The request hands its response's head parser an `AuthAsked`, and the
parser reads a 401's `WWW-Authenticate:` and a 407's `Proxy-Authenticate:` lines into each
side's `Challenges` as they come, as it reads
`Location:`, so that at the head's end it knows, before the End line is delivered, whether
the response is answered again (`AuthAct`, which picks for the origin on a 401 and for the
proxy, never Bearer, on a 407: its body dropped as a followed redirect's is) and whether
fail-on-error lets it through. A probe let through is made again with its body. The
exchange's end moves the challenges into `HostAuth`: the methods offered and not picked from
stay open across responses and transfers until a pick, as C's `avail` does, so a Digest
challenge met while Digest is still open is a duplicate and not read (test 2027). The Digest
challenge read is kept with the peer that sent it, the request's URL host for the origin's and
the connection's for the proxy's, and the credentials first answering it; asked for by another
peer or with other credentials it is not there. It is held in a `ForPeer`, whose fields only its
module reads, so no reader reaches the challenge without naming the peer. Only a challenge
with something to answer is kept; an ask for another peer, or with other credentials, drops it,
and the request traces why (`digest_flush_stale`'s `http_digest, reset on peer change to …`),
which with none kept says nothing. An answered 401
ends `Follow` to the request's own URL, counted as a redirect, keeping `Options::port`. Each
request counts what it moves from nothing (`Sizes::new_request`, `Curl_pgrsReset`); heads and
request bytes are counted over the transfer. The hashes Digest computes with (MD5, SHA-256,
SHA-512/256) and SigV4's HMAC-SHA256 are `crate::hash`, fixed state and no allocation, ported
from C's built-ins.

### 6.5 Cookies

The jar is `cookie::Jar`, a port of `lib/cookie.c` that keeps C's 63 buckets, its hash and the
order within each bucket, which decide the order `CURLINFO_COOKIELIST` lists; the cap of 150 a
request sends keeps the best of all that match, wherever they are (DIVERGENCE.md); it does no I/O and reads no clock. It is the `Easy`'s
(`cookies: Option<Jar>`, C's `cookies` with `cookie_engine`), on once `Cookies::files` names
any file or `save_to` is set, or the application turns it on (`enable_cookies`,
`add_cookie`); it is kept through `reset`, and a duplicate gets an empty one if the original's
is on. A share that keeps cookies (`Kind::Cookies`, `CURL_LOCK_DATA_COOKIE`) has its jar used
in place of the handle's own, whose presence then only says the jar is on: one operation at a
time under the share's lock (section 4.6.1), as C locks `CURL_LOCK_DATA_COOKIE` around each, so
handles on different threads take turns with it.
As each transfer starts (pretransfer, before the resolve list), the files are read into it
again, live cookies kept over a file's, and it is started (`running`): a jar not started is
not written. The request's `Cookie:` line is the jar's matches for the cookie host (a custom
`Host:`'s name where the first origin sends one, else the URL's host) and the URL's path,
then `Cookies::send` if the gate trusts the origin and the application sends no `Cookie:` of
its own, under C's 8190-byte cap. A `Set-Cookie:` line is stored before it is traced, 50 a
request at most; its expiry, from `Expires` or `Max-Age`, no later than 400 days on (`Expiry::said`), where a file's
is taken as written. A file's line whose path does not start with `/` is dropped (C
sends it to every path; DIVERGENCE.md). `Easy::save_cookies` writes the jar to `save_to` (`Curl_flush_cookies`):
the shim at `curl_easy_cleanup` and FLUSH, the tool as each transfer's handle is done with. A
cookie file whose reading began and did not reach its end (`Jar::may_replace`) is not written
over (DIVERGENCE.md).
Files are written whole and renamed into place (`save::replace`, C's `Curl_fopen`), the target
kept as it was until then; a failed write or close fails the save, the jar's and the HSTS and
alt-svc caches' alike, as in C. Domains
are checked against public suffixes through `cookie::PublicSuffixes`, a list `curl-psl` makes
over libpsl, reached through `Libraries::psl` (`psl::SuffixLibrary`). The list is the multi's
(`Caches::psl`), or the share's where it keeps `Kind::Psl` (`psl::PslCache`, C's `data->psl`):
loaded at the first question and looked for again from 72 hours on (`Curl_psl_use`), the system's
latest, else the library's own unless the one kept is itself the system's, which then stays,
looked for at each use. Only a server's cookies and those of the files a transfer starts with are
asked of it: the application's and a reload's are not (`COOKIE_NOPSL`). Each question is one use:
`Shared`, or `Shared`, `Single`, `Shared` where it looked for a list, each with its unlock.
They are told in that order inside the jar's use, but after the question, once the jar's mutex is
let go (`psl::PslUse`, DIVERGENCE.md). A handle whose libraries have none behaves as
C built without libpsl: a domain needs a dot not at its end, or to be `localhost`
(`bad_domain`). A list that cannot be loaded refuses every domain, as C's does.

### 6.6 HSTS

`hsts::Hsts` is C's cache (`lib/hsts.c`), the hosts to reach only over HTTPS: each with whether
its subdomains are included and when it expires, at most 10000 kept, oldest first. A handle has
one once the application turns it on (`Easy::enable_hsts`, `add_hsts_file`: `CURLOPT_HSTS_CTRL`,
`CURLOPT_HSTS`), kept through `reset`. A share keeping `Kind::Hsts` has its cache used in place of
the handle's, whatever options the handle has set: joining, the handle's own is gone; leaving, it
has none. Turned off while on the share, the handle lets the share's go, and turned on again
makes one of its own. Which it uses is one value (`HstsUse`: off, its own, the share's, or the
share's let go with its own if made since), changed only by these calls and the share's coming
and going. The files named are the handle's (C's `state.hstslist`),
surviving all this, and read into whichever cache it uses; with none they are not read
(DIVERGENCE.md). A line of theirs that does not read is no entry, and is written back after the
entries as it was (`UnreadLines`, which the alt-svc cache has too). Every use goes through `Easy::with_hsts` or `read_hsts`, under the share's
mutex and untold; only the walk of the files, `Easy::with_hsts_told`, is told, `Single`, and
that whenever the share keeps a cache, even with the handle using its own, as C's lock asks only
what the share keeps. The application's reader and writer run out of the mutex: each entry a
reader gives is one section, and a writer is given a copy taken as the save starts. As each
transfer starts (pretransfer) the files named are read into it, then what the application's
reader gives (`HstsReader`, `CURLOPT_HSTSREADFUNCTION`). As each leg starts, after the
application's port is applied, an `http` URL to a host it keeps, by the host's own entry or the
longest including it, is switched to `https`: the URL read back is the transfer's and the
report's, and the trace says "Switched from HTTP to HTTPS due to HSTS". A
`Strict-Transport-Security:` field is kept from a response over HTTPS, or over HTTP when the
debug build's `CURL_HSTS_HTTP` says so; one the cache cannot take is said and passed over. The
time is the clock's, or the debug build's `CURL_TIME`. The cache is written as the handle goes
(`Easy::save_hsts`, which the shim's cleanup and the tool's handle call), to
`HstsOptions::file` or the file last read, if it was read whole (`WholeFiles`), unless the cache's file is read-only
(`CacheFile::ReadOnly`, `CURLHSTS_READONLYFILE`, which C never honours: DIVERGENCE.md, a mode
the handle holds, as a share's cache has several handles), then to
the application's writer (`HstsWriter`). A copy of the handle reads its file and reader into a
new cache of the same file mode, then takes the entries alive; the shim makes the copy's
adapters before that read (`Easy::try_clone_with`), so the application's reader is handed the
copy, as C hands it `outcurl`.

### 6.7 Alternative services

`altsvc::AltSvc` is C's cache (`lib/altsvc.c`): for an origin spoken to by one HTTP version,
another host, port and version it may be reached by, until when, at most 5000 kept, oldest
first. A handle has one once the application turns it on (`Easy::enable_alt_svc`,
`add_alt_svc_file`: `CURLOPT_ALTSVC_CTRL`, `CURLOPT_ALTSVC`), kept through `reset`; it and
the HSTS cache share one box, made the first time either is turned on (`HostCaches`), which
keeps a handle that turns on neither within its byte budget. The file is read as it is named,
not as transfers start. As each leg picks its peer, an origin no connect-to entry sends
elsewhere, over `https` (or any URL with the debug build's `CURL_ALTSVC_HTTP`), is looked up
by its ASCII name and port as C's `url_set_conn_peer` does, from the transfer's negotiation
(`proto::http::Negotiation`, C's `state.http_neg`: set as the transfer starts, held by each
request, changed there and handed to the next as it ends): as an HTTP/3 origin first, where
HTTP/3 is wanted and a library speaks it, then as an HTTP/2 origin, where HTTP/2 is wanted, a
library speaks it and not by prior knowledge, then as an HTTP/1 origin unless only HTTP/1.0
is; for an alternative of a version the request and the control allow (by default every one
the build speaks) and a library speaks. One on another host or port is the peer, as a
connect-to entry's is: traced "Alt-svc connecting from ...", and named by the request's
`Alt-Used:` unless the application sends its own; one in another version than the one looked
up switches the transfer to that version alone, HTTP/3 dialed over QUIC. One on the origin's
own host and port adds its version to those wanted and makes it the one preferred, which the
HTTPS connect filter tries first (§2.5). An `Alt-Svc:` field from a
response over HTTPS, or HTTP with `CURL_ALTSVC_HTTP`, is parsed as C parses it, as alternatives
of the origin in the version the response came in, the cache taken out of the handle meanwhile so that what parsing says is traced as
it is said. The cache is written as the handle goes (`Easy::save_alt_svc`, the shim's cleanup
and the tool's handle), to `AltSvcOptions::file` or the file last read, if read whole, unless read-only. A copy
of the handle has an empty cache of the same control, which reads the file named; C's copy
loses the control (DIVERGENCE.md).

---

### 6.8 RTSP

`rtsp://`, and `rtsps://` over TLS, is HTTP's request in a mode (`proto/http/rtsp.rs`, after
`lib/rtsp.c`), as C speaks it through `http.c`: `Request::rtsp` makes one in HTTP/1.1 alone, with its `Rtsp` (the request's
kind, the CSeq it went with and the one its response said, whether a body is read). Its connect
starts the handle's sequence numbers at 1 and puts `LineConn::Rtsp` on a new connection: the RTP
message read in part between responses, which says no goodbye. Its DO is `rtsp_do`: a RECEIVE
sends nothing and reads; any other renders its head (`http1/request/rtsp.rs`, at most 64 KiB
less the byte C's buffer keeps for its end) in
C's order, the request line naming the stream URI (`*` by default) and the CSeq, then the session
(only to the origin that named it, unless credentials may go anywhere), the option's transport
for a SETUP, a DESCRIBE's `Accept` and `Accept-Encoding`, the range of a PLAY, PAUSE or RECORD,
the referer, the user agent, the origin's authorization for the method and the stream URI, a
SETUP's or DESCRIBE's time condition, the application's headers and an ANNOUNCE's, SET_PARAMETER's
or GET_PARAMETER's body headers; a GET_PARAMETER with no body is a heartbeat, reading none. It goes
out through HTTP's sending. The response is read by HTTP's head parser in RTSP's mode (`RTSP/1.0`
and a code, taken as HTTP/1.1; anything else 8, unsaid), each header line after HTTP's own reading
of it read for the CSeq, the session (kept with its origin, or checked against the one set) and
the interleaved channels, kept on the handle (`easy::RtspState`, which `curl_easy_reset` keeps and
a copy of the handle starts afresh). No length is no body; a length overrides the method's want
of one unless the application asked for none. What is read goes through the RTP filter
(`rtsp_rtp_write_resp`, `rtsp_filter_rtp`): outside a head, `$`, a channel the handle named and a
two-byte length make a message for the interleave handler (else the write handler, through
`Pipeline::rtp`), anything else
is body as far as the body is due and dropped past it, and `RTSP/` outside a body stops the
filter for the head parser; reading stops once the body is whole, what is unread left on the
connection for the next request. The connection's end cuts a body short (18); a head it cuts
short has its last line unread, as C's parser holds a line until the next starts, so a CSeq
there is never read (85) and a length there never sized the body; a receive reads one read's
worth, and the response's CSeq must be the request's at DONE.

## 7. The C ABI mapping: the hard cases

### 7.1 Handles

```rust
struct ShimEasy {                         // what CURL * points to; stable address
    magic: Cell<u32>,
    internal: bool,                       // a multi's own handle (C's `state.internal`): no call may use it
    stack: EasyStack,                     // easy calls under way (C's `data->callstack`)
    home: RefCell<Home>,                  // Detached(Easy) | Added { multi: NonNull<ShimMulti>, id }
                                          // | Alone(Option<(Frame, TransferId)>) (its own handlers running) | Nowhere (mid-add)
    ccb: Cell<CCallbacks>,                // C fn pointers + userdata, read by the adapters when they run
    set: Cell<CSettings>,                 // what setopt keeps that the core holds only combined
    errbuf: Cell<*mut c_char>,            // CURLOPT_ERRORBUFFER
    private: Cell<Option<NonNull<ShimMulti>>>, // curl_easy_perform's multi, kept across performs
    msg: UnsafeCell<CURLMsg>,             // what info_read points into
}
struct ShimMulti {
    magic: AtomicU32,                     // curl_multi_wakeup reads it from other threads
    stack: MultiStack,                    // depth, the innermost Frame, event and notify counts
    core: UnsafeCell<Multi<CHost>>,       // CHost { Transfer = NonNull<ShimEasy> }
    waker: Option<TryArc<Waker>>,         // curl_multi_wakeup without touching `core`
    cb: Cell<MultiCallbacks>,             // timer and notify functions and data
    admin: ShimEasy,                      // the CURL * a notification about the multi names
}
enum Frame { Transfer(NonNull<TransferCx<'static>>), Event(NonNull<EventCx<'static, CHost>>),
             Notify(NonNull<NotifyCx<'static, CHost>>) }
```

The getinfo string copies and the header slots join `ShimEasy` with the infos and
`curl_easy_header`.

### 7.2 Re-entrant calls: one gate

Every exported function enters its handle's stack first (`gate/`): `MultiStack::enter(call)`
for a multi call, `EasyStack::enter(call, multi)` for an easy call on a handle in `multi`. Each
applies `TABLE[call]` as api.c does (recursion, `allow_ntfy_cb`, `no_event_cb`, the depth limits
of 15 and 7) and returns an entry that pops the call when dropped. A multi entry carries the
`Reach` its call has, decided before the call counts itself:

1. A frame is present: the call goes through the context the running callback lent (`Frame`'s
   methods reach the target transfer by id, the caller's own or a sibling's); a call that context
   cannot make (an add or a remove outside a notification) is RECURSIVE_API_CALL.
2. No frame and nothing under way: `Direct`, the call borrows `&mut Multi` from the `UnsafeCell`
   (no frame means no outstanding borrow of `core`; a frame is pushed only while the core is
   suspended in a call-out on this thread).
3. No frame but a call under way: another thread's call, refused.

An easy call reaches its `Easy` through `ShimEasy::with_easy`: in the handle, or in its multi by
the same rule. The callback adapters (`callbacks.rs`) and `ShimEvents` push the frame around each
C call with `MultiStack::lend` and restore the previous one after it; panics abort, so the pop
cannot be skipped. A handle in no multi whose own handlers run outside any transfer (its
resolves' records let go of by cleanup or reset) has its `Easy` out for the call
(`Home::Alone`); the adapter lends the frame to the handle itself (`ShimEasy::lend_alone`), so a
call back into the handle reaches it, as C's reaches a whole handle. Reset and cleanup never reach
a transfer through a frame: they may not recurse, and a frame exists only while a callback runs. The `'static` in `Frame` is lifetime erasure confined to the lend: the
adapter turns its `&mut` context into the raw pointer before calling C and does not use the
reference again until `lend` returns, so the only access path during the C call is the frame.
`ShimEvents` holds `&ShimMulti`: every field it reaches is behind a `Cell` or never changes, and
`core` only through the gate. A call on a handle in another multi takes that multi's own path.

`TABLE` is generated from `lib/api.c`'s `eapi_fn_props`, `mapi_fn_props` and the event-callback
flag (`gen/api.py`), and a shim test parses the C file and compares the columns. The Rust API
has no depth limits because the context types bound nesting.

The adapters are installed only where C's default differs from the core's: the write adapter
always (the body goes to the application's C stream, never Rust's standard output), the header
one with a header function or data, the debug one with a debug function, the text one with a
STDERR stream other than standard error, ERRORBUFFER's with a buffer, and the progress and read
ones as the settings call for. A handle allocates about what C's does (751).

An adapter holds its handle's address, so a copy must never keep the original's: the copy would
call the application with the original's `CURL *`, freed once the original is cleaned up. One
function makes a handle's adapters whole, `ShimEasy::adapt`: it drops whatever adapters the
options hold (`callbacks::forget`) and makes every one again from the handle's C-side settings
(the callbacks and settings, ERRORBUFFER, the socket and `SSL_CTX` functions). A new handle and a
copy (`ShimEasy::boxed`, which `curl_easy_duphandle` reaches with a copy of the original's C side)
and `curl_easy_reset` call it, and nothing else makes a set of them; a setopt adds or drops only
the adapter of the option it sets, and keeps one it wants that the options already hold: an
adapter reads the function and data as it calls, so setting the header function, its data and
STDERR, as the C tool does on every handle, makes one header adapter. A slot a setopt keeps is one
`forget` clears. An option that brings a new adapter is made in `adapt` from its C-side setting,
and gets a test that a copy calls through itself once the original is freed.

### 7.3 `curl_easy_pause`

- Detached handle, or no lease → CURLE_BAD_FUNCTION_ARGUMENT.
- `Added { multi, id }` with a `Transfer` frame → `cx.pause(id, req)`: own transfer or sibling;
  a sibling's write callbacks run inside, and the timer and socket callbacks hear of the
  change at the end of the pass (§7.8).
- `Event` frame → RECURSIVE_API_CALL (`no_event_cb`).
- No frame → `Multi::pause(id, req, &mut ShimEvents)`: flush (write callbacks), then the timer
  callback, then the socket callback, inside the call, as easy.c:1187-1236.

### 7.4 `curl_easy_perform`, `curl_easy_perform_ev`, cleanup

- `perform`: reject if `Added`; close a leftover CONNECT_ONLY connection; take or create the
  private `ShimMulti` (`MultiKind::HandleOwn`: a transfer table of 16 rows, as C's
  `multi_easy`; `Ids::AsC`, row 0 C's admin handle's, as every `ShimMulti`'s, so ids equal
  C's); copy MAXCONNECTS and QUICK_EXIT; move the `Easy` in
  (`home = Added { private, id }`); `drive_to_completion` (the same core function `Easy::perform`
  uses, plus frames); remove; move the `Easy` back. An internal multi error maps to OutOfMemory
  or BadFunctionArgument.
- `perform_ev` (debug-hooks): the same, driven through `socket_action` by `drive_by_events`,
  with an event table owned by that call, not C's `static struct events` (easy.c:705); any
  multi error → CURLE_URL_MALFORMAT, as C. The table holds what the timer and socket callbacks
  were told, sockets by key; the multi polls them by resolving each key to the socket a
  transfer waits on (`poll_watched`), never from its own list, so an announcement missed
  stalls the transfer instead of passing unseen. `Easy::perform_ev` and the tool's
  `--test-event` use the same driver (`drive_by_events_with`), its table kept with the handle's
  own multi (`Private`), as C's callbacks stay set on it: the multi's cleanup closes its
  connections through it. Each change the table hears is traced as C's `events_socket` says it,
  `socket cb: socket N ADDED as IN|OUT|INOUT`, `UPDATED as …` or `REMOVED`: on the transfer's
  trace for its socket (`trace::info_outside`, through `EventCalls`, outside its step), on the
  multi's internal trace for the multi's own.
- `curl_multi_add_handle` of an easy with a private multi drops that multi; already added →
  ADDED_ALREADY; the core names the new transfer to the host (`MultiEvents::added`) before the
  timer callback hears of it, so the shim attaches the handle first and a setopt from that
  callback reaches it, as in C; dead multi → ABORTED_BY_CALLBACK until no transfer remains (530, 758); clears
  ERRORBUFFER and os_errno.
- `curl_easy_cleanup` on an added handle removes it first (753, 1939). `curl_multi_cleanup`
  removes every app transfer, returning each `Easy` to its `ShimEasy`, drops internal ones, then
  terminates connections (timeout 0 unless CURL_GRACEFUL_SHUTDOWN).
- `curl_multi_remove_handle`: not added → OK (3105); wrong multi → BAD_EASY_HANDLE.

### 7.5 Socket and timer callbacks, info_read, counts

- Socket callback: `SocketWhat` → `CURL_POLL_*`; the easy argument is the owner's `ShimEasy`
  for `SocketFor::Transfer`, or the multi's internal handle (`admin`) for `SocketFor::Multi`,
  a closing connection's socket (non-NULL, as C passes its admin easy); `socketp` is the `assign`ed value; `-1` → `Abort` → dead multi. `curl_multi_assign`
  inside the callback goes through `EventCx::assign`. From a transfer's own handler it answers
  CURLM_BAD_SOCKET, where C assigns: a handler's `TransferCx` does not reach the socket table,
  and is not generic over the host whose socket value it would store.
- Timer callback: `TimerChange::Set(d)` → `long` ms capped at INT_MAX; `Clear` → -1.
- `curl_multi_info_read` writes `CURLMSG_DONE`, the `CURL *` and the mapped code into
  `ShimEasy.msg` and returns a pointer to it: valid until that easy is removed or cleaned up.
- `CURLMINFO_XFERS_*` from `census()`, which every context has, so they read the same from any
  callback as from outside: RUNNING is the transfers worked on, those `counts().running` gives
  `curl_multi_perform` less the ones in `Pending` (C's process set; no "minus admin" because
  there is no admin row in the counts), PENDING is the ones in `Pending`, DONE is unread
  messages (2453). A run out of its slot, being stepped, is neither.
- `curl_multi_wait`: negative timeout → BAD_FUNCTION_ARGUMENT; capped at `timeout()`; no fds →
  returns at once (`wait`) or sleeps (`poll`); the waker is polled only when waiting and is not
  counted; extra revents use the CURL_WAIT_POLL* bits. Up to ten sockets and ten descriptors
  are kept on the stack, as C's `a_few_on_stack`, so a loop of waits allocates nothing (671,
  whose easy loop polls with no timeout while a response drains). `waitfds` too small → OUT_OF_MEMORY with
  the needed count. `fdset` skips sockets above FD_SETSIZE; both include closing connections.

### 7.6 Callback adapters (C shapes stay here)

- **Write**: `(ptr, 1, len, userdata)`; CURL_WRITEFUNC_PAUSE → `Write::Pause`; CURL_WRITEFUNC_ERROR
  → `Fail` ("client returned ERROR on write of N bytes"); any other count `n` → `Took(n)`, which
  the core reports when it is not all; NULL → fwrite to WRITEDATA or stdout. The adapter
  reads `ccb` at call time, so a setopt of WRITEFUNCTION/WRITEDATA inside the callback applies to
  the next piece.
- **Header**: HEADERFUNCTION, else WRITEFUNCTION if HEADERDATA is set, else discard; userdata is
  always HEADERDATA.
- **Read**: `n > nmemb` passed through as `Read::Data(n)` for the core to reject ("read function
  returned funny value"); READFUNC_ABORT → `Abort`; READFUNC_PAUSE → `Pause`.
- **MIME parts' callbacks** (`curl_mime_data_cb`): read as Read is, but (size_t)-1, C's
  `READ_ERROR`, is `Fail`, and so is -2, which C loops on (DIVERGENCE.md); the rewind adapter
  calls the seek function, failing without one (`mime_part_rewind`), when the core starts the
  part over, which it does only for a part reached (§5.4.1): the shim's part holds the
  `Reached` each tree built of it shares, so it lasts from one perform to the next and is
  cleared as the part's content is set again; the free function runs when the part's content is replaced or
  freed, once for each copy `curl_easy_duphandle` made.
- **Progress**: XFERINFO if set, else PROGRESS with doubles; CURL_PROGRESSFUNC_CONTINUE →
  `ContinueWithMeter`.
- **Rewind**: SEEKFUNCTION(0), then IOCTLFUNCTION(RESTARTREAD), then fseek iff READFUNCTION is the
  default, else fail.
- **Non-copied POSTFIELDS**: a shim `LentBytes` over the app's pointer and POSTFIELDSIZE, read at
  transfer time (SAFETY: the CURLOPT_POSTFIELDS contract keeps the buffer alive). Setting it after
  `add_handle` takes effect (1531).
- **Sockets**: OPEN/SOCKOPT/CLOSESOCKETFUNCTION as the core's `SocketOpener`,
  `SocketConfigurer` and `SocketCloser` handlers, kept in the options' cold `Sockets` group
  with the TCP options (`CURLOPT_TCP_NODELAY`, `_KEEPALIVE`, `_KEEPIDLE`, `_KEEPINTVL`,
  `_KEEPCNT`, `_FASTOPEN`; the group is made only for a value off its default). The opener and
  configurer are adapters reading the function and data at call time, called as transfer
  callbacks (api.c:117, 121); the opener is given a `Curl_sockaddr_ex` with room for either
  family, and the shim adopts the descriptor it returns (`curl_os::net::adopt`). The closer
  holds the function and data it was made with, as a connection outlives its handle and a
  share's cleanup closes with no handle; it gets no context. The functions and data live in
  a store the handle makes when one is first set (8 bytes a handle), copied by
  `curl_easy_duphandle`, whose adapters `ShimEasy::adapt` makes again for the copy (§7.2), and
  cleared by `curl_easy_reset`.

### 7.7 setopt, getinfo, headers, errors

- `curl_easy_setopt` reads its argument by the id's type class (long, pointer, function,
  offset, blob), checks it as setopt.c does and applies it where `with_easy` finds the `Easy`
  (frame → `options_mut(id)`, else `multi.easy_mut(id)`, else the detached one). Callback
  options update `ccb`, and install or drop the adapter they need. An option that reaches
  `ccb`, `set` or `errbuf` is set (`apply_stateful`) on copies of them, kept only once the
  change is whole; the others (`apply`) copy nothing. An id
  `inventory/options.json` lists (`gen/setopt.py`) that the shim does not implement yet is
  CURLE_NOT_BUILT_IN; any other, CURLE_UNKNOWN_OPTION.
- `curl_easy_getinfo`: frame → `cx.info(id)`; else `multi.report(id)` or the detached report.
  Strings are copied into `InfoStrings`. CURL_TIME and CURL_DEBUG_SIZE overrides apply here
  under debug-hooks.
- `curl_easy_header` copies into `hdr_out[0]`; `nextheader` into `hdr_out[1]`, with the anchor
  holding a `HeaderCursor`; the reserved origin bit 1<<27 is set by the shim.
- `ErrorKind` → `CURLcode` through the existing generated match, no wildcard; the detail goes to
  ERRORBUFFER as `failf` gives it: the core tells `Callbacks::failure` a transfer's first reason,
  and the shim's sink copies it, in a multi as in a perform. Shim-only codes: RECURSIVE_API_CALL, CURLE_AGAIN from `Recv::WouldBlock` in
  `curl_easy_recv`/`send`, CURLM_BAD_SOCKET, CURLM_BAD_FUNCTION_ARGUMENT.
- Every function the system's libcurl exports is exported, so a program linked against it
  loads (Fedora's binaries bind every symbol as they start). The entry points of what the build
  leaves out answer as C's build without them does: a server push's headers NULL.
  `curl_easy_option_*` walk C's
  table, generated from `lib/easyoptions.c` and checked against the inventory
  (`gen/easyoptions.py`). `curl_multi_get_handles` answers NULL inside a transfer's callback,
  as `curl_multi_info_read` does here, where the handles are not reached.

### 7.8 Deliberate differences from C

Each is either unobservable through the ABI or a fixed bug:
- Stale notifications, socket users and the pending cursor resolve to nothing (generational
  ids); C may hand them to whatever easy reuses the mid.
- `remove` runs the completion hook (C bypasses it at multi.c:815).
- A transfer the timer callback refuses inside `add` is not counted as running. C takes it out
  of its table but leaves its process bit and `xfers_alive`, so `running_handles` stays one too
  high for the life of the multi, and the debug build asserts at the next perform
  (multi.c:2916). It still counts towards `CURLMINFO_XFERS_ADDED`, as in C.
- `EXPIRE_MULTI_PENDING` does not exist (never armed in C).
- Connection settings are captured per connection, not last-writer-wins on an admin easy.
- `curl_easy_reset` cannot desynchronise socket bookkeeping: the announced pollset lives in the
  multi's slot, not in the easy's meta hash.
- `curl_easy_nextheader` with a stale `prev` returns NULL instead of reading freed memory.
- A pause from a transfer's own handler tells the timer and socket callbacks at the end of the
  pass, not inside `curl_easy_pause`; the announcement still comes before the multi call
  returns, so an event loop sees the same.
- `curl_easy_perform_ev` keeps its event state per call, not in a process-wide static. After
  the timer runs out it holds no timer until the multi sets one; C's `wait_or_timeout` sets 0
  there, and polls without waiting until a socket is ready when the multi never set one.
- A transfer without a URL starts a fresh report. C fails it in `Curl_pretransfer` before
  `Curl_pgrsStart`, so it completes on the previous transfer's start time, or on a zero one.
- file:// fails with ReadError where reading the file, its status or its directory fails; C
  ends the transfer successfully at a failed read or listing, and reads a file it cannot stat.
  Its descriptors are opened close-on-exec.

---

## 8. Allocation, OOM and testing without a network

### 8.1 Where memory is allocated

| What | When | Bound |
|---|---|---|
| arena row, timer entry, dirty capacity, socket-user and notification capacity | `add` (fails with the `Easy` handed back) | transfers added |
| `Box<Slot>` (the `Run` in it) | `add` | one per transfer |
| `Box<Easy>` | the shim's `curl_easy_init` and `curl_easy_duphandle`; `Easy::perform` | one per handle; one per `Easy::perform`, freed when it returns |
| `ConnectMachine`, attempts' sockets, `Conn` buffers, layer pipes | acquire / stage entry | limits, BUFFERSIZE, UPLOAD_BUFFERSIZE |
| `HeaderStore` growth | per line, after the budget check; the first header's makes room for 1 KiB of text and 16 entries | 300 KiB/response, 20× per transfer, 5000 |
| `HeldOutput` | only while held | 64 MiB → TooLarge |
| `UserHeaders`, `Url`, option strings | setopt | per handle; shared strings are `TryRc` |
| a cold option group (`Cold<T>`: proxy, login, `.netrc`, cookies, signing, size and speed limits, custom request parts) | the first setopt of one of its options to other than its default | one per group per handle |
| a Digest challenge's state | a response's Digest challenge | one per peer per handle |
| socket table entries beyond the reserved two | connect-machine stage entry, before the socket opens | 6 attempts + ALPN racers |
| error detail | on error | dropped if boxing it fails |
| request head | once, measured before it is written | 1 MiB → TooLarge |
| `Conn` receive buffer, head parser line | grows to the largest read and line, the line from 256 bytes | BUFFERSIZE, 100 KiB |
| HTTP/2 field line (`H2Conn`'s) | grows to the longest response field on the connection | the longest field the session hands on |
| trace lines, polling | none: stack buffers; a poll of one socket or of none makes no list | — |
| the TLS options (`Cold<TlsOptions>`; the SSL_CTX handler among them, and the proxy's in `Cold<Proxy>`) | the first setopt of one | one group per handle |
| a connection's `TlsIdentity` | the pool's `add` of a connection over a TLS route | one per TLS the connection speaks; none for a reuse |
| a TLS layer (`TlsLayer` and the library's session), the layer stack, the handshake's marker | the handshake's start | one per TLS layer; OpenSSL's own memory is libc's, uncounted |
| the multi's `TlsShared` and the library's state boxed in it (OpenSSL's: the kept store, the identity it was loaded for shared) | the multi's first TLS session; the state at its first store set up | one per multi |
| session cache entries | a ticket kept | 25 peers × 2 tickets (3 peers for `perform`'s multi) |

Nothing allocates per chunk. Peer-sized reservations happen after the limit check, so a hostile
peer gets a protocol error, not an out-of-memory one.

### 8.2 OOM tests and budgets

- `curl_alloc::track::fail_after(n, scenario)` runs a scenario with only `n` tracked
  allocations allowed, for n = 0, 1, … until a run has nothing refused; every run must end in
  `OutOfMemory` (or an earlier clean error), never abort, and leave `track::live_tracked()` where
  it was. The scenarios are harness-free test binaries (`crates/curl-core/tests/torture.rs`), as
  the limit is process-wide. Scenarios: add/perform/remove, a plain GET (a run that succeeds
  must have sent the whole request), a reused GET, a redirect, pause and replay.
  `track::fail_once_after` refuses one allocation alone, the rest allowed: the GET is also run
  so, and every such run must fail, for a refusal taken for success is a failure swallowed. The fake
  network and its peer are made untracked and hold room for a test's sockets and requests, so
  that what is refused is the library's.
- Budgets count allocations on the test's thread (`curl_alloc::track::count_allocations`). They
  are set as each scenario lands, at what this design calls for: the first, a plain GET over
  `FakeNet`, is fixed beside the test (`GET_BUDGET`) at 37, some of these taking more than one: the multi, and the test's clock,
  shared with the QUIC connections the multi makes (a build without `test-util` reads the system
  clock and holds none); the easy's URL, user
  agent and handlers; the transfer's place in the multi and its slot, boxed so the table's
  empty rows cost little, as C's hold pointers, and its place in the pending queue with that
  queue's bitset of rows (C's `multi->pending`, sized as the transfer table grows); the URL as
  fetched and its parts; the URL read
  back once parsed, as C reads it back; the target, its path and query made at once; the protocol's state;
  the peer; the effective URL kept for the report; the answer for the host kept in the DNS
  cache (its name, its addresses, the answer shared, the cache's table); the connection, as
  C's `connectdata`; the list of connect attempts; the socket; the request head; the receive buffer; the head parser's line; and the
  header store. `Stream`, `Sock`, `Closer::System`, `Home` and an empty
  `LayerStack` allocate nothing, so step 40 leaves the budget as it is.
- The core's own part of an HTTPS GET is pinned over the fake TLS library
  (`HTTPS_FAKE_GET_BUDGET`, 47): the plain GET's 37, then the connection's `TlsIdentity`, made
  as it is set up, the handshake under way, the library's session (the fake's one box), its
  layer, the stream's layer stack and its list, the multi's `TlsShared` with the fake's state
  in its box, and the key the connection's sessions are kept by. The same GET is run with each
  allocation refused in turn and alone; its server says goodbye back at once, so the
  connection's shutdown, as the multi goes, finishes in its one try and joins no set.
  A plain GET makes no TLS group, identity or layer.
- An HTTP/2 GET by prior knowledge over the fake HTTP/2 library, its head of eight fields of
  a usual length, is pinned at its measured 48 (`H2_GET_BUDGET`): the plain GET's own beside
  the session, its stream and the request's fields. Its fields' lines, read and stored, grow
  no buffer but the connection's line, which grows to the longest; a body's DATA frames
  allocate nothing of their own (`an_http_2_body_s_frames_allocate_nothing`).
- HTTP/3 runs over the fake TLS and HTTP/3 libraries, every component traced and a response
  header that is not UTF-8: a GET in HTTP/3 alone, a GET in HTTP/1.1 through an HTTP/3 proxy's
  tunnel, and a GET in HTTP/3 alone through that proxy's CONNECT-UDP, each with every
  allocation refused in turn and alone. The fake HTTP/3 library keeps its bookkeeping out of the
  tracker (curl-core's `test-util` turns curl-alloc's on), as a real library's memory is its
  own. A refusal inside the library's read callbacks fails the read, and the transfer with
  `RecvError`, as C fails any callback's failure (`cf_ngtcp2_recv`); those runs take it beside
  `OutOfMemory`. The GET is pinned at its measured 58 allocations (`H3_GET_BUDGET`), not yet
  itemised against the HTTPS GET's 47.
- Over OpenSSL, `crates/curl-openssl/tests/peer.rs` pins three, as the core cannot depend on
  the binding; OpenSSL's own allocations are libc's, not counted, as C's tracker does not count
  them, and the ALPN list and trace text are on the stack:
  - an HTTPS GET against the same GET over plain HTTP (`HTTPS_GET_EXTRA`, 18): the connection's
    `TlsIdentity` and the CA file's copy in it, the layer, the stack's box and list, the
    handshake's marker, the session's box and its copy of the host name, the host name and CA
    file ended by a zero byte for OpenSSL, freed as the calls return, the multi's `TlsShared`
    and the box of OpenSSL's CA store cache in it, the key the connection's sessions are kept
    by, and, as the server's two TLS 1.3 tickets arrive, the multi's session cache: its slots,
    the slot's copy of the key and its list, and each ticket's DER;
  - a GET through an HTTPS proxy against the same through an HTTP proxy
    (`HTTPS_PROXY_GET_EXTRA`, 19): the 18, to the proxy, and the proxy route's cold part that
    holds the proxy's identity;
  - a second HTTPS GET in the multi, resuming the first's ticket on a new connection, against
    the first (`RESUMED_GET_FEWER`, exactly 18 fewer, on every leg): the multi's, the DNS cache's, the CA store's and
    the session cache's first-time allocations are not made again, the CA file is not read
    again, and a resumed session is given one ticket, not two, and two more are not yet itemised; its TLS
    layer costs the first's.
  The same file's torture scenario refuses each allocation of a verified HTTPS GET with a
  pinned key's file, a client certificate, a CRL and the chain reported, with the rest and
  alone: every run fails (or, alone, succeeds whole where C lets that allocation fail, a
  ticket's copy for the cache) and leaves nothing allocated.
- Test 1's 140-allocation and 136000-byte limit is whole-process (argv, option parsing, output
  and trace files, the library). The tool's count is measured on `file://` in the milestone,
  before `http` is reported.
- `runtests.pl -t` over the milestone's tests checks the same at process level, against a torture
  run of the C build.

### 8.3 Fakes and test ports

- **`FakeNet`** (feature `test-util`): peers per address that accept, accept late, refuse or
  never answer, and fd numbers that reuse closed ones to exercise the socket table. A
  `Conversation` scripts what the next connection to an address says: like the suite's server,
  the peer answers each request's head with its next reply, then closes or stays open after the
  last, and keeps what it was sent for the test to compare; an idle connection whose reply was
  read whole has nothing waiting, so the pool's health check keeps it; a test can hang a peer up. Would-block points and partial sends
  are added when a case needs them. **`ManualClock`**: `wait` advances it to the next deadline
  when nothing is ready, so timeout tests take microseconds.
- **`RecordingEvents`** logs every socket, timer and notify call; **recording handlers** can run a
  scripted action through their context (pause, setopt, getinfo, sibling calls) to test
  re-entrancy. Golden call sequences for 530, 758, 1540, 1555 and 2453 come from the C
  leg's run of the libtest and are replayed against the core over `FakeNet`.
- **`tls::fake::FakeTls`** (test-util), a TLS library whose wire form a `Conversation` can
  script: a handshake of text lines (the client's hello a request head the peer answers, the
  server's welcome read as one record, the client's finished line), records of ROT13'd bytes
  behind a hex length, and a goodbye each way. It arms each path of the layer (a read that must
  write, partial records, bytes it holds, a shutdown that waits for the peer) and logs what it
  was asked (the peer, the identity's verify bit, the room of each read); a session allocates
  nothing past its box. `Conversation::stalling_sends_after` stalls sends mid-conversation.
  `Lingering` (test-util), a layer whose shutdown waits a number of passes or for its peer,
  arms the `ShutdownSet` without TLS (`multi::shutdown_tests`).
- **curl-openssl's peer** (`tests/peer.rs`): a server thread speaking TLS through the `openssl`
  crate on a loopback socket, with certificates made per test and signed by a CA made per
  test, so the OpenSSL paths have cargo tests over the system's network: a verified GET, the
  host check, an unverified peer, an unknown issuer, a missing CA file, the build's default CA,
  the BIO's read lengths, and the budget. The C captures that pin TLS's lines and 758's
  callback sequence (the
  retry-verify pause, and the socket kept through a connection's shutdown until the multi's
  cleanup) are the goldens.
- **Pure units**: `ResponseHeadParser`, `ChunkDecoder`, `decide_framing`, `render_h1`,
  `UserHeaders`, `Url` and the `Pipeline`, fed whole, one byte at a time, and at every split point.
- **A fixture runner reading `tests/data`** for the HTTP milestone set
  (`proto/http/suite.rs`): at test time it takes each case's reply, maps its command line to
  typed options, and compares the request the peer got, the output (as `-i` writes it), the
  dumped headers and the error code with the case's, after variable substitution, as
  `runtests.pl` compares them. The peer closes when the suite's server would. A case it cannot
  map is listed as skipped with why; a case that fails for want of a feature is listed as known,
  and the test fails when it starts passing. Nothing is generated, so the cases stay the single
  source. It is armed by a broken framing rule. When it says green and `runtests.pl` says red,
  the mapping has drifted: the runner is the fixture bug until shown otherwise.
- **Ported unit tests**, named after their originals: 1303, 1309, 3230 (table generated), 1399,
  1606, 1636, 1625, 1626, 2602, 2603, 1675, 2600, and 1560 growing with the URL parser.
- **Property tests**: random add/remove/pause/socket events checking the invariants (counts equal
  the recount, every lease released exactly once, the socket aggregate equals the OR of its users'
  announced pollsets, stale ids fail).
- **Malformed input never panics**: one property per parser at the trust boundary (the response
  head, chunked bodies, a proxy's answer, header fields, challenges, Digest, SOCKS replies,
  connect-to and resolve entries, proxy URLs and no-proxy lists, cookies, netrc, dates, URLs,
  the header store; in the tool, configuration files, globs, `--write-out` formats, file names
  from headers, protocol lists and numeric arguments). Inputs are built from each parser's
  words and from valid samples with bytes spliced in, under any options; the incremental
  parsers are fed whole and in random pieces and must agree, never stall, and keep within their
  buffers. The strategies are in each crate's `untrusted.rs`; `PROPTEST_CASES` raises the
  counts for a longer hunt. That a line's notes fit `Notes`' four slots is checked over every
  mix of what adds one.
- **`runtests.pl` on both legs** is the floor, read through its skipped line for every flip.

---

## 9. Choices made for compatibility

- **TLS** uses a custom BIO method over the layer below, as C does (section 4.9).
- **getinfo is live** during a transfer, and the header store spans it (sections 5.5, 6.3).
- **Total timeout**: C's two anchors are kept (section 3.4).
- **Read cap** at the response's remaining size is kept (section 5.1).
- **Read size** is the transfer's BUFFERSIZE, as `Curl_xfer_recv` cuts C's per-multi buffer to
  it (section 5.1).
- **`socket_action` reads the clock a second time** after it ran something, as C does (section
  3.5).
- **The share lock** is taken at C's four points in the Rust default too (section 4.6).
- **Connection-owned sockets** reach the socket callback with a non-NULL internal `CURL *`, as
  C passes its admin easy (section 7.5).
- **The Rust multi stores the application's values** (`Multi<H: Host>`), so the shim keeps no
  second map (section 2.7).
- **Sockets and polling** are `curl-os` modules over `libc`.
- **The URL parser** is built for what each milestone needs, behind its final type; unit 1560 is
  reported partial until it is complete.
- **Allocation budgets** are set when each scenario lands, at what this design calls for (section
  8.2).
- **The differences in section 7.8** are kept: each is unobservable through the ABI or a fixed
  bug.
