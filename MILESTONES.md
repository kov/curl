# Milestones

The order the engine is built in, as commit-sized steps. `ENGINE.md` holds the design they
implement. Each step records its status: **done** (with the commit), **in progress**, or
**to do**. When a step lands, is split, or is reordered, this file changes in the same commit,
along with the tests it flipped as `runtests.pl` reported them.

## Milestone 1: `file://`, then HTTP/1.1 GET

Status: **done**. Every ring passes through runtests.pl on both legs; the libtests that wait on
later work are listed in step 21.

Constraints the order follows, checked in the tree:
- `runtests.pl` gates every test on the protocols in the `Protocols:` line of `curl -V`
  (runtests.pl:1080, "curl lacks $1 support"). Nothing flips until the tool reports the protocol,
  and reporting it turns that protocol's skips into failures until the rings land.
- `runner.pm:824-880` always adds `--output`, `--include` (unless `no-include`) and
  `--trace-ascii FILE --trace-time`, so the debug handler, the trace format and `-i` output are
  needed for the first flip of each protocol.
- `RUNTESTS_ARGS` is `-a -n -j8` (`inventory/measure/suite.py:23`), with no `-e`; event mode and
  `curl_easy_perform_ev` are not on the first path.
- Test 1's allocation limit covers the whole tool process.
- SCOPE stage 3 orders `file://` before HTTP/1.1.

Each step: the formatter, `cargo clippy -- -D warnings`, the touched tests, and every new test
armed by breaking what it checks (for example, removing the generation bump must fail the
stale-id test). Every flip is checked on both legs through `runtests.pl`'s skipped line. The
suite-test lists below are taken from the inventory and the test files; each step regenerates
its list from `inventory/tests.json` and drops any test whose servers or features it does not
yet meet.

**Prerequisites (Rust tests only)**

1. **alloc: add fallible reference-counted pointers.** **Done.** `TryRc<T>` and `TryArc<T>`
   for sized `T`, without weak references; shared bytes are `TryRc<Vec<u8>>`. Tests: both fail
   past the tracker's limit without aborting; the last handle drops the value once; handles
   cross threads.
2. **core: depend on curl-alloc; add Instant, Clock and the arena.** **Done.** `time.rs`
   (`Instant`, `Clock`, `SystemClock`, `ManualClock` behind `test-util`) and `id/` (`Arena`,
   `Key`, `ArenaPolicy`, `Vacancy`). Tests: a stale key fails after its row is reused; a seeded
   add/remove churn gets the ids C's real multi gives it, recorded by `gen/arena.py` through a
   harness linked against `libcurlu`. Growth failing under the allocation limit is exercised by
   step 5's add/perform/remove torture scenario.
3. **url: add the Url type and urlapi.c's parser.** **Done.** `url/`: a whole URL parsed with
   every `curl_url_set` flag, and every part got with every `curl_url_get` flag but the IDN
   conversions; the known schemes generated from `lib/protocol.c` by `gen/schemes.py`. Tests,
   generated from the C tests by `gen/url_c_tests.py`: lib1560's `get_parts_list` and
   `get_url_list` as the reference build compiles them (173 and 226 rows, with the 4 and 1 that
   ask for IDN conversions left out), and unit1395's pairs
   (ported as `unit1395_dot_segments`); plus the branches those tables do not reach, with C's
   answers. Not yet: setting single parts, relative URLs and appending to the query (lib1560's
   other tables), IDN. Test 1560 itself runs once the shim exports `curl_url_*`.
4. **core: add Deadlines, TimerQueue and TimerAnnounce; check the ports.** **Done.**
   `multi/timers.rs` and `TimeLimit`. Ports: unit 1309 (removal, the due order test1309
   expects, the rounded-up wait), unit 1303 (its 34 cases of time left, connect versus total),
   both with their data generated from the C tests by `gen/timer_c_tests.py`, and unit 3230
   (the timer callback's dedupe, a sequence of calls rather than a table). Tests: the two anchors told apart, timers consumed by an expiry pass, an
   unchanged wake-up keeping its place, a stale key caught. `inventory/measure/ported.py` lists
   each unit-test program as ported or missing from the Rust tests named after it, or as having
   no counterpart in the rewrite, and fails on a port of a program that does not exist. A new leg (`start_leg`, as at a follow) keeps `started_op` and resets
   `started_single`, pinned by the two-anchor test.
5. **The multi, in five commits.**
   - **5a — conn: add a networkless connection pool.** **Done.** `conn/`: `Pool`, `ConnLease`,
     `ConnNumber`, `Route::LOCAL`. C attaches a connection to a `file:` transfer too, numbered
     in the pool ("Connection #N") and closed at done, since the scheme forbids reuse. Tests:
     numbers count from 0 and are never reused; a released local connection is closed, or
     terminated after a premature end; a dropped lease is caught in debug builds.
   - **5b — multi: add Easy and the transfer state machine with a null protocol.** **Done.**
     `Easy` and `Options` (the URL and the two limits), `Multi`, `Host`/`NoHost`, `Slot`, `Run`,
     the dirty `RowSet`, `Counts`, `TransferState` with the variants a networkless transfer
     reaches (`Init`, `Exchanging`, `Done`, `Completed`), the test-only `null:` (completes at
     once) and `stall:` (never does) protocols, `add`/`remove`/`perform`/
     `socket_action(Timeout)`/`info_read`/`counts`/`timeout`, the transfer.c timeout check, and
     a `Drop` that removes every transfer; step 4's timers wired in. The setup step parses the
     URL with `GUESS_SCHEME | NON_SUPPORT_SCHEME` and fails a scheme this build lacks with
     UnsupportedProtocol (23), and a missing URL with URL_MALFORMAT. Tests: info_read order;
     remove twice (3105); the timer callback inside `add` and `remove`; the dead multi (530:
     an abort inside `add` refuses the transfer, a dead multi fails its transfers, takes no
     more until empty, and tells the timer nothing); `running` counting transfers not yet run;
     a timed-out transfer failing with OPERATION_TIMEDOUT. `drive_to_completion` waits for
     step 6's `wait`. `TransferReport` comes with step 7.
   - **5c — multi: add the event contexts and notifications.** **Done.** `EventCx` for the
     timer callback and `NotifyCx` for `notify`, each with the calls api.c allows there that
     exist so far (`info_read`, `counts`, `set_notify`, `options`, `options_mut`, `duplicate`;
     `NotifyCx` adds `add`, `remove`, `timeout`); `Notification`, `NotifyKind`, and
     `NotifyQueue` dispatched at the end of `perform` and `socket_action`. Tests: the order C's
     notify callback sees (`EasyDone`, then `InfoRead` once per batch of unread messages), kinds
     off until enabled and dropped when turned off before delivery, a transfer removed inside a
     callback getting nothing, `add` and `remove` from a notification, `info_read` from the
     timer callback. `EngineRest`, `TransferCx` and the handler traits come with step 7, whose
     callbacks are the first to need them.
   - **5d — multi: check the invariants.** **Done.** The counts behind a `Tally` with one method
     per event; `multi/check.rs` recounting and cross-checking every table after each `add`,
     `remove`, `perform` and `socket_action` in the debug build; a proptest property test of
     random adds, removes, passes, clock moves, reads, notification switches, timer aborts and
     removals from inside notifications against a model of what the application sees. It
     found that a transfer refused inside `add` counts as added, as in C; C's leaked running
     count for it is recorded as a deliberate difference.
   - **5e — multi: survive allocation failure.** **Done.** `track::fail_after` and
     `track::live_tracked` in curl-alloc; `tests/torture.rs`, which runs 20 completing, failing
     and timing-out transfers through add, both passes, a timeout, reads and removes once for
     each of its 113 allocations, refusing that one and every later one: the arena's growth
     past 16 rows among them. Every run ends cleanly with nothing left allocated, and a pass
     allocates nothing. curl-core dev-depends on itself with `test-util`, so a plain
     `cargo test` builds the test doubles and runs it.
6. **os: add sockets, polling and the waker.** **Done.** `curl-os` (feature `net`): `net.rs`
   (nonblocking TCP: connect, recv, send, `SO_ERROR`; UDP and Unix sockets when a protocol
   needs them), `poll.rs`, `wake.rs` (an eventfd, as C's), with the CLAUDE.md unsafe list
   updated; core `Net` (just `poll` so far), `SystemNet`, `FakeNet`; `Env` gains the network and
   the waker; `Multi::wait` with `WaitMode::{Wait, Poll}`, `Multi::waker`,
   `drive_to_completion`. Loopback tests for connect done or in progress, refusal, would-block
   both ways, data then EOF, an interrupted poll and a woken wait. `fdset` and `waitfds` are the
   shim's, built from step 11's `Multi::sockets`, as no transfer owns a socket before then.

**`file://` end to end**

7. **deliver: add the pipeline, client output and pause.** In parts:
   - 7a. **Done.** `EngineRest`, `TransferCx` and the write and header handlers, shared and read
     at each call; the callbacks options; the test protocol `script:` (header lines and body
     pieces). The other handlers come with the parts that call them. Test: a handler replaced
     inside its own call.
   - 7b. **Done.** `Pipeline`: raw trace, the accountant's byte count and size limit,
     `ClientOut` Direct/Failed with the delivered-size check; the debug handler; the output
     options. The accountant's STARTTRANSFER mark is 7c's, its `maxdownload` cut and short-body
     end step 13's, with framing. Tests: 16 KiB pieces; header lines whole; `-i` order;
     `Failed` is terminal.
   - 7c. **Done.** `TransferReport`, `Timings`, `Sizes` and `HeaderStore`, with the
     accountant's STARTTRANSFER and download size and `TransferCx::info`. Ports unit 1399. Test:
     getinfo inside callbacks.
   - 7d. **Done.** `Pause`, `PauseRequest`, `ClientOut::Held` with `HeldOutput`, and
     `Multi::pause`/`TransferCx::pause`, a sibling's unpause replaying at once. Tests: pause and
     replay with interleaving, the kept piece, the 64 MiB cap, a pause
     where none is supported, the timer told of an unpause. The timer and socket callbacks
     inside `TransferCx::pause` (decision 10) come with step 13; until then the timer hears of
     it at the end of the pass and the socket callback after the step.
   - 7e. **Done.** `Speedometer`, the low-speed check and `SpeedCheck` timer, the progress
     handler (`Progress`, `ProgressNow`, `ProgressVerdict`) and the meter on a `TextSink`; the
     report's speeds, expected download size and running total; script pieces for a size and
     a wait. Ports units 1606 and 1636 (generated from the C tests). Tests: calls per pass,
     aborts, the meter's once-a-second line and titles once per handle, the speed check and
     pause.
   - 7f. **Done.** `Upload` from `options.upload` (none, shared bytes, a `ReadHandler` with an
     optional `Rewind` and size): the length clamp, the EOF and error latches, read pause,
     rewind; the report's upload size, expected size and speed; POSTTRANSFER when a body is
     sent; script pieces that send and rewind. Resume is the protocols' (step 8 for file://,
     the FTP stage): C's reader-level resume is dead code.
   - 7g. **Done.** The pause torture scenario: a transfer whose handlers pause again and again,
     replayed by unpauses from outside while it sends a body and reports progress, run with
     every allocation refused in turn.
8. **proto: add file:// and Easy::perform.** **Done.** The PROTOCONNECT, DO and DID steps, with
   progress counts pinned against C on file://; `curl_os::fs`; `proto/file.rs` (downloads,
   directory listings, head, resume, uploads and upload resume; no pause support: PAUSE is a
   WriteError, READFUNC_PAUSE a ReadError); `url_rules` (DISALLOW_USER, PATH_AS_IS) in setup;
   `version` reporting `file`; `Easy::perform` in a private multi, returning `Error`. RANGE and
   TIMECONDITION, which file.c honours, come with the options that set them.
9. **tool: run file:// transfers through the core.** **Done.** Each URL is a node with its output
   and upload, run in turn (`operate.rs`): output to standard output, nowhere or a file created at
   the first byte (`output.rs`), `-i`, `-s`/`-S`, `-v`, `--trace`/`--trace-ascii`/`--trace-time`
   (`trace.rs`, with `curl_os::time`), the result line and exit status, `-C`, `-T`,
   `--skip-existing`, `--remote-time`, `-w` with the variables a file transfer reports
   (`write_out.rs`), `--proto-default` (DEFAULT_PROTOCOL in setup). What the parser accepts but
   the transfers cannot do yet is refused with "not implemented yet": URL globbing, `-T -`, `-vv`,
   `--proto`, `--proto-redir`, the etag options, `--no-clobber`, `--remove-on-error`, an upload to
   a URL without a file name, the `-w` variables and functions not written yet.
   `crates/curl-tool/tests/transfers.rs` runs on either tool (`CURL_TOOL_UNDER_TEST`). Measured
   2026-10-20: `curl -s -o O file://…` makes 25 allocations, the C tool 59. Flips: 200–205, 231,
   288, 686, 1145, 1146, 1220, 1440–1442, 1445, 1469, 1490, 1491, 2036, 2044, 2071, 2072, 3016,
   3203, 4040.
10. **abi: add easy and multi handles.** **Done.** `ShimEasy` (`easy.rs`) holds its `Easy` while
    on its own and names it in its multi while added; `ShimMulti` (`multi.rs`) holds its core
    behind the gate (`gate/`, `TABLE` generated from `lib/api.c`), which hands a call either the
    core or the context the running callback lent (`Frame`). `ShimEvents` runs the timer and
    notify callbacks. The callback adapters (`callbacks.rs`) read the application's functions
    when they run, and are installed only where C's default differs from the core's, so a
    handle allocates about what C's does (751). `curl_easy_setopt` (`setopt/`) checks each
    option as setopt.c does; an id libcurl knows but the shim lacks is `CURLE_NOT_BUILT_IN`
    (`gen/setopt.py` lists the ids). `curl_easy_getinfo` answers the report's fields.
    `curl_easy_perform` runs in a private `ShimMulti`; `curl_easy_pause`; the multi entry
    points (`fdset` and `waitfds` list no sockets until step 11). A handler explains its own
    failure (`TransferCx::fail`) and the core adds no reason of its own. Flips: 502, 751, 1508,
    1550, 1558, 1564, 1592, 1791, 2414, 3105. Left for the options and steps that need them:
    the debug build's `CURL_TIME` getinfo override, C's "boolean setopt got unsupported
    argument" text, multi calls from a transfer's own callback (`info_read` and the counts
    answer `RECURSIVE_API_CALL`), a setopt from the timer callback during `curl_multi_add_handle`
    (`RECURSIVE_API_CALL`, where C allows it), `curl_easy_perform_ev`, and the multi options
    past the timer and notify callbacks.

**HTTP/1.1 GET**

11. **conn: add plain TCP connections to the pool**, in five parts.
    - **a. The connect path.** **Done.** `TransferState::Connecting` holds a lease on a
      `ConnSlot::Connecting`, whose `ConnectMachine` goes `Resolving` (IP literals only) →
      `Racing` (one attempt) → established in the slot it started in, or `Failed`. `Net` has
      `connect` and `close`; `FakeNet` has peers by address (accepts, accepts after a delay,
      refuses, silent). C's traces and texts for refusal, an immediate failure, an unresolved
      name and the connect timeout, and the connection's end ("closing connection #N",
      "shutting down connection #N", which `file:` transfers now trace too). `wait` polls the
      connecting sockets. `tcp:` is the test protocol that connects and completes.
    - **b. Pool semantics.** **Done.** Routes with the protocol's reuse flag; a connection
      finished with stays idle ("left intact") and an equal route reuses it ("Reusing existing
      tcp: connection", no connect and no times); the search prunes once a second and closes
      matches too old or not healthy, with C's traces; idle connections close with their multi;
      the table doubles from 16; the four lock points, pinned by a recording `Lock` test with
      1554's sequence. Left for the steps that need them: MAXCONNECTS and the pool-full eviction
      ("Connection pool is full, closing the oldest of N/M"), FORBID_REUSE and the protocol's
      close mark, the total and per-host limits, and setopt for MAXAGE_CONN and
      MAXLIFETIME_CONN.
    - **c. The transfers' sockets.** **Done.** One pollset per transfer, from its state and its
      connection's socket (a setup waits to write unless receiving is paused), behind `wait`,
      `Multi::sockets` and the shim's `fdset` and `waitfds`; a transfer removed, or left in a
      multi that goes, traces "closing connection #N". Plain TCP closes at once, as
      `cf_socket_shutdown` is done in one call, so `ShutdownSet` comes with TLS; the 1 KB drain
      before the close comes with step 12's reads.
    - **d. The socket callback.** **Done.** `SocketTable`, `Host::Socket`,
      `MultiEvents::socket`, `socket_action` on a socket, `assign`, each transfer's pollset
      re-assessed after it runs in `socket_action` and inside `remove` and `pause`, and REMOVE
      before a socket closes through the pool's `Announcing` network; the shim's
      SOCKETFUNCTION, SOCKETDATA and `curl_multi_assign`. Left: the timer and socket callbacks
      inside a pause from a transfer's own handler (step 13, whose responses are the first
      requests to wait on their socket while a handler runs), `curl_multi_assign` from a transfer's
      handler (BAD_SOCKET until `TransferCx` can reach the table), and `curl_multi_socket_all`.
    - **e. The pollset's basis.** **Done.** `Directions`, the ways a request moves bytes (C's
      `REQ_IO_*`): none before DID, set there from the protocol, sending cleared once the body
      is sent. A pause blocks a transfer only when it stops every way it moves
      (`Curl_xfer_is_blocked`), so it never blocks a setup or `file:`.
12. **http1: render requests behind the credential gate.** **Done.** `RequestHead`,
    `UserHeaders`, `render_h1`, `CredentialGate` in `proto/http1/request.rs`. Fixture tests
    compare byte-exactly with the `<protocol>` of 1, 14, 47, 461, 1121, 1292; the application's
    headers, Connection, the gate and the 1 MiB cap have their own. The parts no option asks for
    yet (authentication, range, cookies, conditionals, content headers and the rest) render
    nothing, and the options that feed a head (`-H`, the user agent, the version) come with the
    protocol in step 14.
13. **http1: parse responses and decide framing.** `ResponseHeadParser`, `decide_framing`,
    `ChunkDecoder`, trailers, GOT_NOTHING, every limit, the accountant's `maxdownload` cut and
    short-body end ("end of response with N bytes missing"). Byte-fed tests at every split point from
    the fixtures of 1274, 1430–1433, 1466, 365, 2918, 1722, 1723, 2119, 772, 773, 497, 747, 1154,
    34, 36, 207, 1416, 1417, 2106. Ports units 1625, 1626. Built in five parts, each its own
    commit, pure and fed bytes by tests; the protocol drives them from step 14.
    - **a. Field helpers.** **Done.** `proto/http1/fields.rs`: a header's value
      (`Curl_copy_header_value`, unit 1626), whether it lists a token (`Curl_compareheader`,
      unit 1625), and whether a line is one (`Curl_verify_header`).
    - **b. Lines and the status line.** **Done.** `proto/http1/response.rs`: `HeadParser`
      assembles lines over any split, joins folds, decides HTTP/0.9, reads the status line
      and counts the request's and the transfer's head bytes, giving out one line at a time
      in `http_rw_hd`'s order. Tests feed 1274, 1430–1433, 1466 and 497 whole, split at every
      byte and a byte at a time; the status-line and bad-line cases were checked against the
      C binary.
    - **c. What the headers say, and the framing.** **Done.** `proto/http1/framing.rs`:
      Content-Length, Transfer-Encoding, Connection, Content-Type and Trailer applied as each
      header arrives, with C's gates; the framing and the close folded at the final blank
      line; max-filesize at the head. Fixtures 365, 2918, 1722, 1723, 2119, 334, 499, 1484,
      178, 394, 282, 262, 398, 415, 2105, 129 and 1473, and the cases no fixture pins checked
      against the C binary. Decoding codings other than chunked, Content-Encoding,
      Content-Range and Location come with the steps that use them.
    - **d. Chunks and trailers.** **Done.** `proto/http1/chunked.rs`: `ChunkDecoder` with
      trailers, raw mode and the hex and trailer limits. Fixtures 34, 36, 207, 266, 326,
      1116, 1416, 1417, 1482, 1483, 1493 and 2106, fed whole, split at every byte and a byte
      at a time, and the grammar's corners checked against the C binary.
    - **e. Accounting.** **Done.** `deliver::Expect` and the accountant's cut at the expected
      size ("Excess found writing body…", the connection given up), the short body at the end
      (18), a body where none was wanted dropped with the connection, and
      `HeadParser::got_nothing`, the interim heads' bytes deducted. Messages checked against the
      C binary.
14. **http1: run requests, and the fixture runner.** In three parts:
    - **a. Bytes on a connection.** **Done.** `Socket::recv` and `send`; a connection's `rx`
      (`conn/buf.rs`), `Conn::recv` behind what waits and `Conn::send`; `FakeNet`
      conversations, a peer that replies to a request's head and then closes or not, and keeps
      what it was sent.
    - **b. The HTTP/1 driver.** **Done.** `proto/http.rs`: `http:` as a protocol, the head
      rendered at DO and sent, the response read and parsed, each line traced and delivered,
      the body framed by length (reads capped at its end), chunks or the close, the end judged
      (nothing, short, outstanding chunks, a head cut short), a held line delivered at done,
      the connection kept or closed. `Options::http` holds what the driver reads. Armed end to
      end on tests 1, 266 and 326 over `FakeNet`, the outcomes and texts taken from the C
      binary. Not yet: a request body, retrying a reused connection that delivered nothing,
      C's debug-build-only trace lines.
    - **c. The fixture runner.** **Done.** `proto/http/suite.rs` reads the milestone set's
      cases from `tests/data` and runs them over `FakeNet` and `ManualClock`: 72 of 81 run
      (the rest need a server command, `-f`, `-o`, a stderr check, or a reply where 419 has
      none), and all but 367 (Basic auth from the URL) pass; armed by breaking a framing rule. It found
      the second `Location` (772) and HEAD over HTTP/0.9 (1144). The plain-GET torture
      scenario and allocation budget (38) are in `tests/torture.rs`; the scenario found memory
      failures reported as `UrlMalformat`, `CouldntConnect` and `RecvError`.
15. **tool: run HTTP transfers.** **Done.** The tool maps `-H`, `-A`, `-e`, `-0`/`--http1.0`/
    `--http1.1`/`--http0.9`, `-D`, `--raw`, `--ignore-content-length`, `--max-filesize`, `-I`,
    `-f` and `-N`, checked against the C tool by `crates/curl-tool/tests/http.rs`; the library
    gained the referer and failing on error codes. `--tr-encoding` and `-H @file` came later.
    Test 1 as runtests.pl runs it makes 60 allocations and 41357 bytes at most (the C tool 95
    and 126805), within its 140/136000.
16. **version: report http.** **Done.** `curl -V` lists `http`; the tool shows HTTP headers
    for `-i`/`-I` and maps `-m`, `--connect-timeout` and `-g` (runtests.pl checks its servers
    with them); the request sends Basic credentials from the URL (367). Ring A (1, 14, 22, 23,
    47, 59, 151, 260, 334, 367, 461, 1109, 1121, 1292) passes through runtests.pl on the Rust
    leg, test 1 within its `<limits>`; 497, 747 and 767's limits are checked with their rings.
17. **Ring B, chunked and transfer codings.** **Done.** 34, 207, 266, 319, 326, 365, 1116, 1416,
    1417, 1482, 1483, 1493–1496, 1722, 1723, 2106, 2119, 2918 pass.
18. **Ring C, response errors and limits.** **Done.** 30, 37, 282, 1665; 178, 262, 394, 398, 415,
    1473, 2105; 129, 1430–1433, 1466; 497, 747, 1154, 1205 pass, each within its `<limits>`.
19. **Ring D.** **Done.** HTTP/0.9 (66, 1144, 1172, 1174, 1266, 1267); 1xx (1033, 1115, 1480);
    folding (1274); a body on HEAD (499, 1484); 395, 767–773 pass.
20. **Ring E, tool options.** **Done.** 292, 293, 393, 457, 24, 152, 269, 419 and 26 pass; HTTP
    resume (`-C`, `Range`, the 416 read and dropped) came with them. The 84 ring tests of steps
    16 to 20 pass on both legs.
21. **abi: the HTTP libtests.** **Done**, but for those that wait on later work. Easy: 566, 1485,
    1532, 1541, 1556, 1594, 1595, 1596, 1649, 1907, 2306, 2308. Multi: 528, 535, 573, 580, 581, 1500,
    2405, 2412, 2453. Re-entrancy and events: 1555, 3107, 530. The shim gained the HTTP options,
    the response's infos, `curl_easy_recv`/`curl_easy_send` and the headers API (`headers-api`
    ON); the date parser (`date.rs`, lib517 and unit4781's tables) gives `curl_getdate` (517)
    and Retry-After dates. Waiting: 3010 (`CURLINFO_REDIRECT_URL`), 1940, 1942 and 1943 (they
    set `CURLOPT_FOLLOWLOCATION`), all with redirects; 758 needs an HTTPS server.

## Milestone 2: more than one leg, the resolver, and the rest of HTTP/1.1

Status: **done**. The rest of SCOPE stage 3: what a transfer needs to make a second
request (redirects, retries, authentication), names resolved and connections limited, request
bodies, cookies, proxies and compression, with the tool's T1 ring and its multi-URL and event
modes. Each step opens with the change to the engine it stands on, then the features, then the
tests it flips, checked on both legs as in milestone 1. At its end, the sabotage sweep and
cargo-mutants run on the milestone's diff.

22. **core: run a transfer as legs.** **Done.** Setup splits into a pretransfer run once per
    transfer and `start_leg`, run per request; `Run` keeps the request's URL, read back whole,
    and the retry count. `Done` carries `AfterRequest { Complete, Retry }`. First user:
    `Curl_retry_request`, a request that got nothing back over a reused connection made again
    on a fresh one, up to five times a transfer, with C's traces (checked against the C build
    with a libcurl program and a server closing the reused connection). Witnessed by core
    tests; no C test flips by itself.
23. **conn: resolve names and limit connections.** **Done.** A list `Pollset`
    in place of one socket; a refcounted `Peer` as the one owner of the host, shared by the
    transfer and its connection and matched for reuse as `Curl_peer_equal` does (case, zone);
    `localhost` and its names resolved as C resolves them, the answer reported, its addresses
    limited by `CURLOPT_IPRESOLVE` (`-4`, `-6`; test 389); happy eyeballs, its attempts raced
    as unit 2600 has them; IPv6 reported as a feature (tests 240, 242); a DNS cache on the
    multi and `--resolve` read into it (tests 1317, 1318, 1322, 1324, 1458, 3019);
    `--connect-to` (tests 1659, 2049, 2054, 3020); MAXCONNECTS, MAXAGE_CONN and
    MAXLIFETIME_CONN (tests 1506, 1510, 1542); the per-host and total limits, a transfer
    waiting for room in `Pending` (test 1557); FORBID_REUSE and FRESH_CONNECT; the
    getaddrinfo resolver, with negative answers kept and the resolver's reason in a failure
    (test 241); `CURLOPT_DNS_CACHE_TIMEOUT`. Tests 3231 and 3232 wait for CONNECT_ONLY.
24. **tool: the T1 ring.** **Done.** The `-w` variables read from the transfer report (the
    response, the URL and its parts, the times, sizes and speeds, the content type, the
    connection's ends and count, the header count), `-w @file` and `%output{}`;
    `--fail-with-body`; `-#`; `--stderr`, pointing descriptor 2 as C's `freopen` does; and
    the getinfo answers for the same report fields. Tests 15, 57, 192, 349, 360, 361, 423,
    435, 978, 990, 991, 1148, 1188, 1223, 1271, 1278, 1429, 1438, 1439, 1721 and 3014 pass,
    and libtest 500 within its memory limit now that a multi's rows hold their transfers
    boxed. The rest of the ring waits on the steps named for it below: `%{method}` and
    `%{referer}` are tested only through redirects.
25. **http: send request bodies.** **Done.** `Directions` derived from the protocol where a
    pause is judged, no longer stored; a body of known size sent behind the head from one
    64 KiB send buffer, with its `Content-Length`, a POST's form type and C's end-of-send
    trace; a body of unknown size, or one the application asks so, sent chunked, ending
    with the trailer handler's trailers; `Expect: 100-continue`, waited for until a 100 or
    the timeout, and an error response before the body has gone stopping it or not
    (`KEEP_SENDING_ON_ERROR`); `CURLOPT_CUSTOMREQUEST`; the method's options (NOBODY, POST,
    POSTFIELDS, COPYPOSTFIELDS, POSTFIELDSIZE, UPLOAD, HTTPGET) combined in the shim; the
    tool's `-d` family, `--json`, `-X`, `-T -` and `--expect100-timeout`. T1 tests 1295,
    1740, 1741 and 2093. The 417 retry and the body's rewind for a new leg come with step
    26's legs; `-T .` (standard input without blocking) is still refused.
26. **http: follow redirects.** **Done.** Relative URL resolution and the part setters
    (lib1560's tables), the shim's `curl_url_*` (1559, 1921, 1965, 1967, 1989) and
    `CURLOPT_CURLU`, read as each transfer starts (658, 674, 1518, 1567, 1977), with
    `CURLOPT_PORT` (1906). `CURLINFO_REDIRECT_URL`; FOLLOWLOCATION, MAXREDIRS and
    UNRESTRICTED_AUTH, with the tool's `-L`, `--follow`, `--location-trusted` and
    `--max-redirs`; the credential gate's first origin kept in `Run`, so the application's
    Authorization, Cookie and Host stay with it while a redirect's own URL credentials go to
    its host; 301/302/303 method changes with POSTREDIR and `--post30x`, the custom method as
    the follow mode says; the request body rewound for a redirect or a retry; an HTTP/1.0
    response making the transfer's later requests HTTP/1.0; a 417 making the request again
    without `Expect` (357); AUTOREFERER and `-e ";auto"`. The infos and variables
    `%{method}`, `%{referer}`, `%{redirect_url}` and `%{num_redirects}`. T1 tests 193, 1029,
    1067, 1089, 1090, 1159, 1197, 1261, 1270, 2081 and 3015 pass, and 3010, 1940, 1942, 1943
    and the followlocation family; 1080 and 1081 need step 27's several URLs, and 1560 https
    and IDN in the build. Not done: a redirect before a large body is all sent closing the
    connection instead of sending the rest (`http_perhapsrewind`'s abort half), and a
    connection's own memory of HTTP/1.0 (`conn->httpversion_seen`).
27. **tool: several URLs, then globbing.** **Done**, but for what waits on later work. The
    multi's pool and DNS cache are one `Caches`, and `Telling` the one bundle of what the
    socket callback reaches, which `EngineRest` and `Announcing` hold; the tool's transfers share
    one `Share`, so they reuse connections and names across URLs (2051, 2052, 3225, 3226, 1080, 1081); `-O` and `--remote-name-all` (422,
    681, 690, 691, 1334-1347, 1644, 3008, 3009, 3013), `--no-clobber` (481, 1681, 1683, 4644)
    and `--output-dir` (1682); URL and upload file globbing, with output names reading the
    patterns, and an upload's file name added to a URL whose path has none (74, 75, 86, 87,
    214, 490-492, 759, 761, 994, 2053 and others); `--create-dirs` (3011, 3031); `-J`, from
    `Content-Disposition` or a redirect's `Location` (1210, 1310-1313, 1338-1341, 1368-1371,
    1422, 1460, 1487, 1492, 1584, 1585, 1641-1643, 3012, 3037); `-K` and the default `.curlrc`,
    a file's text kept while what was parsed from it lives (17, 56, 411, 430-436, 468, 1639,
    3228 and others); `--retry`, its delay, time limit and `--retry-all-errors`, the output cut
    back or kept and resumed between attempts (197, 198, 366, 752, 1269, 1497, 1633-1637, 1673,
    1716, 1909, 3035, 3036); URLs read from a file with `--url @file` (2012); `-R`, from
    HTTP's `Last-Modified` (762, 1443). Waiting: `--retry-connrefused`, for the connect's
    errno in the report.
28. **multi: event mode.** **Done**, but for what waits on later work. `drive_by_events`,
    behind `curl_easy_perform_ev`, `Easy::perform_ev` and the tool's `--test-event`; the
    regression list passes under `runtests.pl -e` on both legs. The core names a new transfer
    to the host (`MultiEvents::added`) before the add's timer callback, so a setopt from it
    reaches the handle. Waiting: `curl_multi_assign` from a transfer's own handler, for a
    `TransferCx` that reaches the socket table; the timer and socket callbacks inside a pause
    from a transfer's own handler, which come at the end of the pass instead (ENGINE.md 7.8).
29. **http: authenticate.** **Done**, but for what waits on later work. Basic from the options, then netrc, Bearer and
    Digest, and the 401/407 retry as a second leg; FAILONERROR's 401/407 exception (step 15)
    with it. T1 tests 1876 and 1877. Done: the login (`CURLOPT_USERPWD`, `USERNAME`,
    `PASSWORD`, `XOAUTH2_BEARER`, the tool's `-u` and `--oauth2-bearer`) composed with the
    URL's per request, gated to the first origin; `.netrc` files (`CURLOPT_NETRC`,
    `NETRC_FILE`, `--netrc`, `--netrc-optional`, `--netrc-file`); the methods asked for
    (`CURLOPT_HTTPAUTH`, `--basic`, `--anyauth`), a 401's challenges read and answered as a
    second request, FAILONERROR's 401 exception, `CURLINFO_HTTPAUTH_AVAIL` and `_USED`; Basic,
    Bearer and Digest (`--digest`; MD5, SHA-256 and SHA-512/256) with its body-less probe. T1
    tests 1876 and 1877 pass; the 44 Digest tests pass on both legs, behind `runtests.pl`'s
    `crypto`, which the Rust leg claims since step 44 claims Kerberos and SPNEGO.
    Waiting: NTLM and Negotiate, refused as not built until their own steps, as a C build
    without them refuses; 407, with the proxies
    (step 31);
    `http_perhapsrewind`'s early close of a large body, and its "Need to rewind" line on an
    auth reload, with step 34.
30. **http: cookies.** **Done**, but for what waits on later work. The jar (ENGINE.md 6.5),
    the handle's or its share's, borrowed per operation, so a share's serves a C multi's
    transfers too; its files read as each transfer starts; `Set-Cookie:` stored and the
    request's `Cookie:` sent; `CURLOPT_COOKIE`, `COOKIEFILE`, `COOKIEJAR`, `COOKIESESSION`,
    `COOKIELIST` and `CURLINFO_COOKIELIST`; the tool's `-b`, `-c` and `-j`; public suffixes
    through libpsl (`curl-psl`); the shim's `curl_share_*`, with the lock functions called
    for the share itself. The 45 cookie and PSL tests the Rust leg runs pass. Waiting: the proxy tests, with step 31; the lock
    functions at the pool's and the jar's sites (1554), with the share's planned split
    (ENGINE.md 4.6.1); `CONNECT_ONLY` (3234).
31. **http: proxies.** **Done**, but for what waits on later work. The proxy chosen at setup from the options or
    the environment and the no-proxy list, joining the route (ENGINE.md 4.5); a plain HTTP
    request forwarded whole, with `Proxy-Connection`; `CURLOPT_PROXY`, `NOPROXY`,
    `PROXYPORT`, `PROXYTYPE`, `HTTPPROXYTUNNEL` and `CURLINFO_USED_PROXY`; the tool's `-x`,
    `--noproxy`, `--proxy1.0` and `-p`; Proxy-Authorization and the proxy's 407, with
    `CURLOPT_PROXYUSERPWD`, `PROXYUSERNAME`, `PROXYPASSWORD`, `PROXYAUTH`,
    `CURLINFO_PROXYAUTH_*` and the tool's `-U`, `--proxy-anyauth`, `--proxy-basic` and
    `--proxy-digest`; tunnels with `CONNECT` (ENGINE.md 4.2), for `-p` or a connect-to
    peer, answering the proxy's 407 on the same connection or a new one, with
    `CURLINFO_HTTP_CONNECTCODE`, `%{http_connect}`, `CURLOPT_SUPPRESS_CONNECT_HEADERS` and
    `--suppress-connect-headers`; a 407's challenge read only from a forwarding proxy (gated
    test 1616); SOCKS4, 4a and 5 (ENGINE.md 4.2), with `CURLOPT_SOCKS5_AUTH`,
    `CURLINFO_PROXY_ERROR` and the tool's `--socks4`, `--socks4a`, `--socks5` and
    `--socks5-hostname`; the proxy's own headers, with `CURLOPT_PROXYHEADER`,
    `CURLOPT_HEADEROPT` and `--proxy-header`; the PROXY protocol's line, with
    `CURLOPT_HAPROXYPROTOCOL`, `CURLOPT_HAPROXY_CLIENT_IP`, `--haproxy-protocol` and
    `--haproxy-clientip`; a SOCKS pre-proxy in front of the HTTP proxy, with
    `CURLOPT_PRE_PROXY` and `--preproxy`. HTTPS proxies wait on TLS.
32. **http: decompress.** **Done.** The pause gate holds a paused body still
    coded, as C's does; Content-Encoding and `Accept-Encoding` (`--compressed`), Transfer-Encoding
    and `TE` (`--tr-encoding`), and `--raw` for both, with a binding crate per library:
    `curl-zlib` (`deflate`, `gzip`), `curl-brotli` (`br`) and `curl-zstd`. The 27 compression
    tests run on both legs and pass.
33. **http: the headers API, and time conditions.** **Done.** Each request's headers kept for
    `curl_easy_header` and `curl_easy_nextheader`, by origin and request across redirects, and
    the tool's `%header{}` and `%{header_json}` reading them (421, 764, 765, 1670, 1671). `-z`
    and `CURLOPT_TIMECONDITION` over HTTP and FILE: the conditional header, a document ruled
    out ending as a 304 would, and `CURLINFO_CONDITION_UNMET` (77, 78, 249, 1126–1128, 1239,
    1424, 1511, 1593). FTP's waits on FTP.
34. **core: read the response while the body goes.** **Done.** A step reads first, then sends
    what is left with at most one more buffer of the body, as C's `Curl_sendrecv` does
    (ENGINE.md 3.2), and a response asking for another request weighs what of the body is left
    (`http_perhapsrewind`): 2000 bytes or more, or an unknown amount, and the connection closes
    rather than carry it ("close instead of sending N more bytes"); less, and it goes to be
    dropped on a connection kept. Against a server answering a 30 MB PUT's head with a 307,
    or a 401 to `--anyauth`, before reading the body, the trace matches C's line for line, and
    both reload on a new connection after under a few MB. No suite test sees it; Rust tests do,
    from a redirect, a challenge, a body of unknown size and one with little left. `perf.py`
    cannot measure the Rust leg (its scorecard runs over TLS); measured 2026-10-21 instead,
    release builds, a 256 MiB PUT and GET over plain HTTP to a local server, medians of 9:
    upload client CPU 0.065 s before, 0.072 s after, C 0.078 s; downloads unchanged at 0.025 s.

35. **share: safe across threads.** **Done**: the share keeps each kind behind its own lock,
    with the application's lock functions told around each use (506, 1554); the shim's
    `CURLSH` is `Sync`, tested by two threads through the C ABI and, for the jar, under Miri;
    `Easy` is `Send`, its handlers `Send + Sync`. Not done: 3234, which waits on
    `CURLOPT_CONNECT_ONLY`. C's
    `CURLSH` may be used from several threads, guarded by the application's lock functions;
    ours is `TryRc` and `RefCell`, so that is a data race. The share becomes `Send + Sync`
    with its own locks, one per kind of data, so safety never rests on the application's:
    those are still called where and as C calls them, with no internal lock held across them
    or across any callback. What it holds becomes `Send` (connections and sockets, `Net`, the
    DNS cache, the jar), and so does `Easy`, held to it by a compile-time assertion; a
    fallible `TryArc` joins `curl-alloc`; DESIGN.md's threading decision changes to say the
    share is `Sync` and the multi is not. Asking a share for only some kinds (DNS without
    connections) comes with it, as C does. Tested by two threads through the C ABI with no
    lock functions, under Miri where it reaches.

36. **tool: the remaining HTTP/1.1 options.** **Done.** `-G`/
    `--get` and `--url-query` (2008); `-r`/`CURLOPT_RANGE`, with the 206 and 416 answers
    (gated 1001), and `CURLOPT_RESUME_FROM` -1 on a GET sending C's `Range: bytes=-N-`;
    `--limit-rate` (729, `MAX_RECV_SPEED_LARGE`, `MAX_SEND_SPEED_LARGE`), reading at most
    `CURLOPT_BUFFERSIZE` at a time; `--request-target` (1613); every `-w` variable and
    `%{json}` (970, 972), and `%time{}`; `--aws-sigv4`; HTTP message signatures
    (`CURLAUTH_HTTPSIG`) with HMAC-SHA256, and Ed25519 on the OpenSSL binding (step 43b); `--ipfs-gateway` (1851); the linked libraries in `curl_version` and `-V`; the
    tool's locale taken from the environment for all but numbers, as C's `LC_ALL` is.
37. **http: multipart/MIME.** **Done**, but for what waits on other protocols. The upload
    source is a source plus a chain of reader stages (ENGINE.md 5.4); the MIME tree a value in
    the core, read again at each request, with its encoders, size, rewind and the
    `Content-Type` boundary; `CURLOPT_MIMEPOST` and the shim's `curl_mime_*`;
    `CURLOPT_HTTPPOST` with `curl_formadd`, `curl_formget` and `curl_formfree`; the tool's
    `-F`, `--form-string` and `--form-escape`; `CURLOPT_UPLOAD_BUFFERSIZE`. Every MIME and
    form test the Rust leg runs passes (49). Waiting: SMTP (646, 648, 649, 652, 1187), IMAP
    (647, 1553, 1590), TLS (304, 1972), NTLM (170), the `crypto` gate (258, 259),
    `--libcurl` (1404) and the manual (1708).
38. **Matching C, and what the milestone's reviews found.** **Done.**
    - The application's lists copied as they are set, as C 8.24 freezes them: `HTTPHEADER` and
      `PROXYHEADER` as `CONNECT_TO` and `RESOLVE` already were, so a line appended after the
      option is not sent until the list is set again, and the list may be freed at once
      (the WebKit backend's append-after-set pattern no longer reaches the wire, on either leg).
    - The read half bounded to C's 11 reads a pass, then run again while data may be pending, so
      a fast peer cannot starve timeouts, progress or other transfers.
    - The tool's password prompt for `-u` and `-U` without one (`checkpasswd`).
    - Unknown `CURLOPT_HTTPAUTH`/`PROXYAUTH` bits accepted and ignored, as C does.
    - file:// reads on through a failed `fstat`, without a size, as C does.
    - `curl_multi_waitfds` folds a socket listed twice into one entry (`cwfds_add_sock`).
    - `Route` compared field by field with nothing left out by `..`, built once per leg.
    - No option taken from its home across a trace a debug handler can see.
    - The send side's flags as one state enum.
    - A property test per parser entry point: malformed input returns an error, never panics.
    - A 401's retry trace names the URL as given, not with `CURLOPT_PORT` applied.
    - IPv6 zone ids applied to the socket address, with C's link-local fallback.
    - `DIVERGENCE.md` lists each deliberate, permanent difference from C with its pinning test;
      temporary gaps stay in this file.
    - Smaller differences from C found while closing the milestone: `-o` output buffered as C's
      (a failed write reported at close, "Failed writing body"), and its "passed N returned M"
      on a short write; the application's and a cookie file's cookies counted toward a
      transfer's limit of 50; `CURLOPT_IPRESOLVE` read again while a transfer waits for a
      connection; a RESOLVE list set while one is read dropped; cookie files loaded as each is
      traced; a chunked POST decided when the request is built, not at setopt; the CONNECT
      and SOCKS handshakes' read loops; the end of a body whose size was known.

## Milestone 3: connections in layers, then TLS

Status: **done**, but for what each step lists. Opens with what TLS stands on, decided at
milestone 2's review.

39. **Component tracing.** **Done**, but for what waits on later steps. `curl_global_trace`
    and `--trace-config`: one process-wide setting in the shim's root, read live through a
    shared handle the core is given; C's components, syntax and `ids`/`time` prefixes;
    `CURL_DEBUG` in the debug build. The lines of the components built so far, as ENGINE.md
    describes them: MULTI, TCP, WRITE, READ, TIMER, HAPPY-EYEBALLS and DNS, each later protocol
    bringing its own. The debug handler reachable outside a transfer, so `COOKIELIST`'s cookie
    lines are traced where C traces them. Closes 1515 and 19. Waiting: the
    connection setup filter's and the pollset's lines (step 40), and 758 (step 43).
40. **The engine rewrite:** **Done.** Who owns a connection (exclusive leases checked against their home
    pool; the socket's closer carried from its creation) and the layer stack as a pull chain
    like C's filters, one `Stream` owned by a dialed socket and a connection alike (ENGINE.md
    4.1–4.3, 4.6). With them, the trace lines C makes from inside a connect and from `wait`:
    SETUP, `cf_setup_connect`, `connected` and `reduced to`, the TCP socket's lines, the
    pollset and `multi_wait`, a timer's `expires in` and the `gives multi timeout` line. The
    DNS and happy eyeballs filters' own lines stay untraced (ENGINE.md 2.5). Each trace
    sub-step is proved by goldens taken from C captures, and one `tests/data` case for the
    lines that carry no descriptor, time or port, on both legs.
    - **a. Captures and design.** **Done.** The C build's traces of each case the step
      reproduces (direct, refused, connect timeout, reuse, `Connection: close`, SOCKS5 and
      5h, CONNECT, a 407 that redials, HAPROXY, a pre-proxy, IPv6 refused beside IPv4, event
      mode), and a C program showing a share's cleanup closes through the creating transfer's
      CLOSESOCKETFUNCTION; ENGINE.md rewritten for the design.
    - **b. `Stream`.** **Done.** TCP_NODELAY set by default, as C does, first. Then one `Stream` (socket
      and receive buffer) owned by `Dialed` and `Conn`, one read path, `RecvBuf::fill`, a read
      over its room an error; the sizes of `ConnSlot` and `Slot` pinned.
    - **c. A lease's home.** **Done.** `Home` stamped by `find` and `add` inside the pool section,
      checked by `release`; `set_home` goes.
    - **d. The closer.** **Done.** `Sock` and `Closer`, captured at `Pool::add` and carried by every
      socket the connection opens; a share's and a multi's idle connections close through it
      at cleanup. Then the 1 KB drain before a clean close.
    - **e. The layer stack.** **Done.** `Layer`, `Below`, `LayerStack` and `LayerCx`; the
      stream reads and writes through it, the pollset passes through it, the health check asks
      `is_alive`, and data pending runs the transfer again; bytes read past a tunnel's answer
      are given first.
    - **f. A drive's context.** **Done.** `ConnCx`, over the step's context, given to each
      drive; the lines step 39 traces still reported through `Progress`.
    - **g. Handshakes in C's order** over the `Dialed` stream. **Done.** The PROXY line before
      the connection is open, SOCKS and the tunnel recorded as made on the dialed connection,
      the order decided in one place.
    - **h. The chain's trace:** SETUP's lines and `cf_setup_connect`, `connected`, `reduced
      to` and `failed to connect`, rendered from the machine's stage. **Done.** A step drives
      the setup for as long as one call of C's connect goes on; a connect under way is polled
      at the next run.
    - **i. The TCP socket's trace** (`cf_socket_open`, local address, `connected`,
      `adjust_pollset`, `poll/select error`, `destroy`) and `Curl_multi_will_close`. **Done.**
      The drive traces its attempts itself, in C's order; `adjust_pollset` goes with j's
      pollset line.
    - **j. The trace of `wait`:** pollsets, `expires in`, `gives multi timeout` and
      `multi_wait`, from a traced internal `multi_timeout`. **Done.** With them the socket's
      `adjust_pollset` lines and event mode's `multi_run_dirty`; its `ev …` lines are not
      traced.
    - **k. The shim's socket hooks:** OPENSOCKETFUNCTION, SOCKOPTFUNCTION and
      CLOSESOCKETFUNCTION (585, 1522, 1530, 1960); the socket options as C sets them (TCP keepalive on
      by default in the tool, `--tcp-nodelay`, `--tcp-fastopen`, `--keepalive*`, `--ip-tos`,
      `--vlan-priority`, `--mptcp`) and their setopts. **Done.** Each socket is opened,
      set and connected in `cf_socket_open`'s order, through the application's opener,
      configurer and closer; the tool sets its flags as `tcp_setopts` does, with its own
      opener for `--mptcp` and configurer for `--ip-tos` and `--vlan-priority`. The waker is
      an eventfd, as C's.
    - **l. Closing the step:** the sabotage sweep over conn, multi and share, and
      cargo-mutants on the step's diff. **Done.** The sweep over the connection, multi,
      share, layer, chain, TCP, wait, socket and pool entries has no hole; cargo-mutants'
      survivors on h–j are tested.
41. **Error codes only the shim produces** in a shim-side enum, before TLS's codes go live.
    **Done.**
42. **HTTP's decisions after an exchange** moved from the engine into `proto/http`. **Done.**
    The protocol decides what follows an exchange as it ends (`ProtoState::exchanged`), and
    what a redirect changes of the next request (`redirected`); the engine keeps C's generic
    follow mechanics. The redirect schemes come from an option with C's default list.
43. **TLS through OpenSSL** (ENGINE.md 4.9 and 4.6's shutdown set). **Done**, but for: a TLS 1.3
    ticket that arrives while a connection says goodbye is dropped, where C keeps it;
    a `PROV` key with no file
    says it is not supported, where C opens the provider's store by no name; 1631 and 1632
    wait for the FTP server (stage 6), and 1679 for step 46's `--libcurl` output. And
    cargo-mutants, run over steps 43 and 44 together, leaves about 165 mutants no test checks,
    nearly all in this step's code. They are in the core's TLS layer and session cache, the
    `LayerCx` methods of contexts the tests drive little, the interface binding, the shim's
    proxy TLS options, and the tool's TLS options; two more are Negotiate's rewind and
    closure decisions (`PeerAsked::picked`, `Challenges::refuse`), which need the reference
    build's behaviour first.
    - **a. Captures, the red list and the design.** **Done.** The reference build's traces of
      HTTPS against stunnel and `openssl s_server` (`-k`, verified, a verify failure, wrong
      names, mTLS, pinning, reuse, a resumed session, close_notify, CONNECT and HTTPS proxies,
      engines), each also with `--http1.1`, and lib758's callback sequence; the red list below;
      ENGINE.md and DESIGN.md written for the design.
    - **b. curl-openssl and Ed25519 signatures.** **Done.** openssl-sys 0.9.117, declarations only, never
      `vendored`; OpenSSL 3.0 or later, checked at build and at init; httpsig signs Ed25519
      through the handle's `Libraries` (5000, 5001, 5003–5007, 5011–5014, 5018, 5021–5025).
    - **c. `Closing`.** **Done.** The multi's `ShutdownSet`, its SHUTDOWN deadline, sockets
      owned by a connection and announced with the internal `CURL *`, every discard through
      one path; armed with a test layer whose shutdown waits. No runtests change.
    - **d. TLS in the core.** **Done.** `curl_core::tls` (the seam a library implements),
      `TlsLayer`, `Cold<TlsOptions>`, `TlsIdentity` on `Route` and compared for reuse, `https`
      with a TLS library and the origin's handshake as the setup's last stage, the bytes past a
      tunnel's answer read first, the goodbye through the shutdown set; over `FakeTls`. No
      runtests change: the shim and the tool name no TLS
      library until e1, which also brings the CA default.
    - **e1. The OpenSSL layer and the flip.** **Done.** The BIO, the context, verification and
      hostcheck (1397), the CA default, C's TLS failure texts, the tool's `-k`, `--cacert`,
      `--capath`, version, cipher, curve and signature options, the C ABI's (`CAINFO_BLOB`
      among them), `curl_global_sslset`, a failed setup's ends and connect time (5029);
      `https`, `SSL` and `OpenSSL/3.5.9` reported; the CA store each multi
      keeps for its next connections (`TlsShared`, `CURLOPT_CA_CACHE_TIMEOUT`). Its list below
      passes on both legs.
    - **e2. Client certificates, pinning, CRL, issuer, OCSP stapling, certinfo, engines.**
      **Done**, but for a `PROV` key with no file, which says it is not supported where C
      opens the provider's store by no name. PEM, DER, PKCS#12 and blob identities, the
      key's password, `--pinnedpubkey`, `--crlfile`, the issuer, the stapled status, certinfo
      (`%{certs}`, `CURLINFO_CERTINFO`), `CURLINFO_SSL_VERIFYRESULT` for the origin (the
      proxy's is i's), `--engine` and `--engine list`, and providers with their stores. Its
      list below passes on both legs, with 2095.
    - **f. The application's hands on OpenSSL.** **Done.** `SSL_CTX_FUNCTION` and its data,
      `TLS_SSL_PTR` and `TLS_SESSION` (the core's `TlsNative`), the retry-verify pause;
      close_notify as `Closing`'s first producer, in the reference's order (758, 1587). 758
      checks its result only.
    - **g. ALPN's trace.** **Done.** HTTPS-CONNECT heads an https setup, with the DNS filter
      of the origin's HTTPS-RR; ALPN_EYEBALLS is armed where C's outstanding HTTPS-RR query
      arms it, the record's answer (none) kept in the DNS cache as C keeps it, so a second
      connection to the name arms nothing; `query ALPN` where C asks it, on new connections
      only; SSL's `cf_connect()` lines, its pollset line and `ssl_prefs_check`; the chain's
      `Curl_conn_connect` line. 758's callbacks match C's but for c-ares's socket (C's first
      socket, read, is its HTTPS-RR query's; both runs make the IPv6 attempt) and for where
      the response arrives, which decides whether the transfer completes in the call that
      unpauses it: measured 2026-10-24, the rewrite's run reads it there, C's on the next
      call, which makes one more timer callback.
    - **h. The session cache**, the share's `SSL_SESSION` kind, `--no-sessionid`, the key log.
      **Done.** Left: a TLS 1.3 ticket that arrives while a connection says goodbye is
      dropped, where C keeps it through the multi's internal handle; `curl_easy_ssls_import`
      and `export` answer `CURLE_NOT_BUILT_IN`.
    - **i. HTTPS proxy.** **Done.** `SSL-PROXY`, TLS to the proxy and TLS in TLS, the proxy's
      own identity in reuse matching, the proxy's TLS options in the tool and the C ABI,
      `%{proxy_ssl_verify_result}` and `CURLINFO_PROXY_SSL_VERIFYRESULT`; `HTTPS-proxy`
      reported. 2009–2011, 1630, 3401 and 1481 pass on both legs; 1631 and 1632 wait for the
      FTP server (stage 6).
    - **j. Closing the step.** **Done.** `runtests.pl -t` on both legs over 300, 305, 313,
      414, 417, 560, 1630, 2009, 2034, 2042, 2088, 2090, 2095, 3102 and 3207 (plain HTTPS, a
      verify failure, CRL, session reuse, certinfo, the multi, an HTTPS proxy, TLS in TLS,
      pinning, mTLS, a blob identity, the key log): the one Rust failure, an abort naming a
      pinned key's file, fixed; the exit codes under refusal are C's kinds. A torture
      scenario over OpenSSL in curl-openssl's peer tests; the budgets of an HTTPS GET over the
      fake (55) and over OpenSSL (+18), through an HTTPS proxy (+19) and resumed (16 fewer)
      pinned and listed in ENGINE.md 8.2; the sweep over the TLS areas; the certificate's names
      printed only when verbose; an engine's certificate and key (`--cert-type ENG`,
      `--key-type ENG`), tested with an engine the peer tests build. cargo-mutants runs
      separately on banana.

    Green at the flip (e1) means no test that passed before fails. Measured 2026-10-23 with
    the tool claiming `https`, `SSL` and `OpenSSL/3.5.9`, over the 199 tests that need TLS or
    name it: 1244, 1939, 1941, 1945, 2824 and 4657 then pass already and must stay green, with
    1827, which passes today. The 52 that run and fail, each with what closes it:
    - e1: 94, 300–306, 309–312, 325, 364, 410, 414, 474, 560, 1561, 1562, 1849, 2118, 2885,
      3000, 3001, 3106, 3208, 3305, 3611, 5029;
    - e2: 3102 (certinfo), 308, 313, 417, 2034, 2035, 2037, 2038, 2041, 2042, 2048, 2088, 2089;
    - f: 758, 1587. h: 2090, 3207. i: 2009–2011 (`--proxy-insecure` with an HTTPS proxy),
      1481 (`--proxy-tlsv1`). Step 46 (`--libcurl`): 1679.

    Skipped at the flip by their prechecks: 678 (`CAINFO_BLOB`, passing since e1), 2095 (`SSLCERT_BLOB`,
    e2), 307 (engines, skipped on the C leg too). Skipped for what is built elsewhere: HSTS
    (446, 780–783, 1586, 3109), alt-svc (358, 359) and DoH (2100, 2117), stage 7; Unix sockets
    (1470), step 46; GSS-API (1582) and `crypto` (1647, 1933–1938 and 14 more), run since step 44;
    `HTTPS-proxy` (1630, 3401) until i, 1631 and 1632 then for FTP; HTTP/2 and HTTP/3, stage 5; the FTP, mail, MQTT
    and Gopher servers and their TLS forms, stage 6; `SSLS-EXPORT` (1678), step 93; NTLM,
    Schannel, ECH and 4656, not in this build. Every one of the 199 that runs on the C leg passes there
    (2095 failed once in that run, 56, and passes alone).
44. **GSS-API** (Kerberos, SPNEGO, `--negotiate`, `--proxy-negotiate`): the Rust build then
    claims them and `crypto` turns on. Opening `crypto` runs 85 tests that already pass; the GSS-API tests are 2056, 2057, 2077, 2078,
    2094 and 1582. C's debug build answers from a stub in `lib/curl_gssapi.c` when
    `CURL_STUB_GSS_CREDS` is set; the Rust build's stub is the same, under `debug-hooks`.
    **Done.**
    - **a. The binding and the seam.** **Done.** `crates/curl-gssapi` over MIT krb5's
      `gssapi_krb5`, `curl_core::gss` (`Gss`, `GssContext`) on the handle's `Libraries`, and
      the stub.
    - **b. Options, tool and shim.** **Done.** Gated on the build's claim, as C's
      `USE_SPNEGO`/`HAVE_GSSAPI` are: until the flip they answer as a C build without GSS-API.
    - **c. HTTP Negotiate with the origin.** **Done.** Per-connection state, the 401 round trip,
      `Persistent-Auth`, reuse matching (delegation included), `CURLINFO_HTTPAUTH_*`.
    - **d. Proxy Negotiate,** forwarding and CONNECT. **Done.** The origin's token goes
      through a tunnel, where C spends it on the CONNECT (DIVERGENCE.md).
    - **e. Channel binding over HTTPS** (1582). **Done.** The origin's TLS session alone
      answers it, for the proxy's Negotiate too; OpenSSL's follows `ossl_get_channel_binding`.
    - **f. SOCKS5 GSS-API,** before the flip, so the greeting changes with the claim. **Done.** C makes
      the socket blocking for the exchange; here it is states of the SOCKS handshake.
    - **g. The flip.** **Done.** `GSS-API`, `Kerberos` and `SPNEGO` claimed, `mit-krb5/` and
      the library's version in `curl_version`; `crypto` opens. The stub cases 2097–2099, 2112,
      2122 and 3707 run on the Rust leg, and the SOCKS5 greeting tests (3310, 3311, 1742) see method
      1 offered; of the 107 tests needing `crypto`, the 86 that run pass, the other 21 skipping
      for POP3, SMTP and IMAP.
    - **h. Closing the step.** **Done.** The sabotage sweep catches every entry; the two
      that guarded a build without GSS-API are gone. Torture passes on the GSS-API and SOCKS5
      greeting tests. The cargo-mutants survivors in this step's code have tests, or are
      excluded with their reasons, but for two Negotiate decisions step 43 lists.
45. **The tool's options that need no new engine work,** built alongside step 40. **Done.**
    `--variable` and the `--expand-` prefix (`tool_vars.c`), `--styled-output`,
    `--fail-early`, `--rate`; `--disallow-username-in-url`, `--speed-limit`, `--speed-time`
    and `--create-file-mode` wired to what the core has; `--retry-connrefused`; the deprecated
    `--random-file` and `--egd-file` as C's no-ops. The socket options are step 40k's.
46. **The tool's larger pieces.** **Done**, but for `--doh-url` (2101), the `--dns-*` options
    (c-ares), and the `--libcurl` output 1679 expects of a TLS build. Built:
    `--libcurl` (`tool_easysrc.c`: 1400–1404, 1465, 1687), `--manual` (`tool_hugehelp.c`: 1708,
    and the hint C's error messages end with), `--xattr` (644, 687, 688), `--parallel` (496);
    `--interface` and `--local-port`, bound before the connect (1045, 1046, 1082–1085);
    `--unix-socket` and `--abstract-unix-socket` (1268, 1435, 1436, 1467, 1468, 1470); `-T .`
    (1498), `--test-duphandle`, `--socks5-basic` and `--socks5-gssapi`, `--crlf` (3320, 3321),
    `-H @file`, `--etag-compare` and `--etag-save`.

After this milestone: **a corpus of real command lines**, as compatibility guidance. Some
thousands of curl invocations sampled from public shell scripts, Dockerfiles, CI configurations
and documentation, kept under `inventory/` with their sources and parsed as a shell would (quotes,
globs, variables). It ranks which options, combinations and spellings are used, to order and
weigh the work, and each line is run through both tools' option parsing, without a transfer, to
diff what they accept, warn about and refuse. It is also the evidence for a difference from C
(DIVERGENCE.md): whether anyone relies on the C behaviour.

Later, with the protocol that needs it: the scheme facts (family, PROTOPT flags, default port)
generated from `gen/schemes.py` rather than copied by hand; resting connect and DO states and
connection-scoped protocol state, with the first stage-6 protocol or STARTTLS; FTP's data
connection as a second chain beside the control connection's, and its FTP_ACCEPT and
SERVER_RESPONSE timers traced; `curl_multi_assign` from a transfer's own handler, if a real user
shows it used (none in the libcurl usage corpus, measured 2026-12-14).

After the port, as an addition: a rustls backend behind the same `curl_core::tls` traits, to
shrink the C the library depends on.

## Milestone 4: HTTP/2, and the rest of what an HTTP client links libcurl for

Status: **done**. SCOPE stage 5's first half, with the pieces HTTP-only applications expect of
a distribution's libcurl. It ends when our library, through `LD_LIBRARY_PATH`, stands in for
the system's under the HTTP-only programs installed here.

47. **The corpus of real command lines,** as the paragraph above describes. **Done.**
    - **a. The collection.** **Done.** The sources of Ubuntu 24.04's packages (through `apt-get
      source`) that depend on, recommend or suggest the `curl` tool or build with it, and of
      every small `golang-`, `node-`, `python-` and `ruby-` package, which keep their upstream
      trees whole: each invocation in their shell scripts, Dockerfiles, CI configurations,
      makefiles and documentation, with its package, version, file and line, kept in
      `inventory/corpus_lines.json` by `inventory/measure/corpus_run.py --collect`. 2263
      invocations from 576 of the 6786 packages read: 995 in shell scripts, 708 in
      documentation, 381 in CI configurations, 106 in Dockerfiles, 73 in makefiles.
    - **b. The parse and the ranking.** **Done.** Each line split as a shell splits it (quotes,
      escapes, line continuations, command substitutions; a variable kept as a variable), its
      options read against C's table (`inventory/cli.json`): which options, spellings and
      pairs are used, and how often (`inventory/gen/corpus.py`, `inventory/corpus.{json,md}`).
    - **c. Both tools over every line.** **Done.** Each line run by the C tool and the Rust
      tool with no transfer (`--proto =file --proto-default file` closing each operation, in
      an empty directory, standard input empty), their exit codes, standard output, standard
      error and the files left compared, the differences grouped
      (`inventory/measure/corpus_run.py --diff`, `inventory/corpus_diff.{json,md}`). 1400 of
      the 1411 distinct invocations behave the same; of the 11, 7 use options not built yet
      (`--http2`, step 52; FTP's `-Q`, `-l` and `--ftp-create-dirs`, stage 6), 2 are `-V`'s
      lists, and 2 a required `.netrc` that is missing, which C fails before it looks at the
      protocol (d).
    - **d. The differences closed.** **Done.** A `.netrc` is read before the protocol is
      checked, as C reads it, for every scheme libcurl knows; one it does not know is refused
      first. 1402 of the 1411 distinct invocations behave the
      same; the 9 left wait on later steps: 7 use options not built yet (`--http2`, step 52;
      FTP's `-Q`, `-l` and `--ftp-create-dirs`, stage 6), and 2 are `-V`'s lists of protocols
      and features, which grow as steps 48–52 and the later stages add them.
    - **e. Closing the step.** **Done.** The sweep and cargo-mutants on what it changed: no
      mutant missed but one, `Linked::open_key_log`, which a tool test now catches.
48. **The threaded resolver,** `AsynchDNS` as distributions build it, beside c-ares. **Done.**
    - **a. The resolver seam.** **Done.** The `Resolver` trait ENGINE.md lays out (`start`,
      `answer`, `wait`, `cancel`, `answered`), lent by the network, in place of `Net::resolve`'s
      answer-at-once: the connect machine waits in a resolving state for an answer that comes
      later, and the cache, the shortcuts and the negative answers stay where they are. The
      system's resolver and the fake network answer through it, the fake one at once or later
      as a test asks.
    - **b. The threaded resolver.** **Done.** The blocking resolve's `await` lines and the
      thread queue's trace, which no test reads, are left out by decision (ENGINE.md §4.8). C's
      (`lib/vdns/asyn-thrdd.c`, `thrdpool.c`, `thrdqueue.c`): a thread pool per multi
      (`CURLMOPT_RESOLVE_THREADS_MAX`, threads made as needed and let go when idle), each
      address family a query of its own, an answer delivered by waking the multi, the
      resolve's own timer and timeout, the DNS traces, the debug build's variables
      (`CURL_DBG_RESOLV_FAIL_IPV6` among them), and no reason given for a failure. C's
      link-local `AF_UNSPEC` re-query is not ported: reproduced against glibc 2.43, neither
      query gives a scope.
    - **c. The build's resolver and its oracle.** **Done.** The `threaded-resolver` feature
      picks the threaded resolver, as C's configure does; the build then claims `AsynchDNS`
      (both claim `threadsafe`) and curlinfo `resolv-threaded`. `baseline.py --threaded`
      builds and measures `build/c-threaded`, `score.py --threaded` scores the leg against it:
      the same 32 runtests failures as the reference leg, all from before this milestone, and
      3026 and every non-DoH pytest test_21 case pass; under valgrind no errors, 3026 failing
      there on both legs (valgrind's guard pages on this machine).
    - **d. Closing the step.** **Done.** The sweep over the DNS, multi, trace, wait, alloc,
      tool and report entries, and cargo-mutants over the step's diff, crate by crate: each
      survivor tested or excluded with its reason in `.cargo/mutants.toml`.
49. **IDN** through libidn2. **Done.** `crates/curl-idn2`, given to every handle by the shim and
    the tool (`Libraries::idn`): a host in Unicode is resolved, sent, matched and looked up in
    `.netrc` by its ASCII form, for the origin, a proxy and a connect-to entry; the URL API
    converts with `CURLU_PUNYCODE` and `CURLU_PUNY2IDN`; `IDN` is claimed and libidn2 listed.
    165, 763, 1034, 1035, 1448, 2046 and 2047 pass; the SMTP IDN tests (962–969) wait on
    stage 6.
50. **HSTS and alt-svc,** their caches, files and options, without the share (milestone 7).
    **Done.**
    - **a. HSTS.** **Done.** The cache (`hsts::Hsts`, unit1660 ported), read from its files and
      the application's reader as each transfer starts, an `http` URL switched to `https`, a
      response's field kept over HTTPS, the cache written to its file and the application's
      writer as the handle goes, and kept by a copy of the handle; `--hsts`, `CURLOPT_HSTS`,
      `CURLOPT_HSTS_CTRL` and the read and write functions; `HSTS` claimed. 440, 441, 446,
      493, 780–783, 1586, 1638, 1862, 1900, 1915, 1922 and 3109 pass.
    - **b. alt-svc.** **Done.** The cache (`altsvc::AltSvc`, unit1654 and unit1669 ported),
      read from its file as it is named, an origin connected to by its HTTP/1 or HTTP/2
      alternative with `Alt-Used:`, the request switched to the alternative's version, a
      response's field kept over HTTPS as an alternative of the version it came in, the cache
      written as the handle goes; `--alt-svc`, `CURLOPT_ALTSVC` and `CURLOPT_ALTSVC_CTRL`;
      `alt-svc` claimed. 355, 356, 358, 359, 412, 413, 437, 438, 1713, 1908 and 1997 pass.
    - **c. Closing the step.** **Done.** The sweep over the HSTS and alt-svc entries, and
      cargo-mutants over the step's diff: each survivor tested or excluded with its reason.
51. **The pool's `Attached` place,** a connection several transfers lease (ENGINE.md §4.4).
    **Done**, with 52b, its only user.
52. **HTTP/2** through nghttp2, in stages (ENGINE.md §4.4). **Done.**
    - **a. One stream per connection.** **Done.** The session on the connection, beside its
      layers (`crates/curl-nghttp2` behind `http2::Http2`, a fake for the core's tests); ALPN
      offering `h2` by the versions a request may speak, prior knowledge, and the `h2c`
      upgrade on a 101; the request's head read back into the stream's fields, and the
      response head through the whole-line entry; the body both ways, under the receive
      limit; trailers, resets, GOAWAY, a refused stream made again, HTTP_1_1_REQUIRED made
      again in HTTP/1.1; a connection reused by one transfer after another, only by one that
      may speak its version, kept after a stream fails, its idle frames read by the pool's
      health check, saying GOAWAY as it shuts down; `--http2`, `--http2-prior-knowledge`,
      `CURLOPT_STREAM_WEIGHT`, `CURLMOPT_PIPELINING`, `CURLMOPT_MAX_CONCURRENT_STREAMS`;
      `HTTP2` claimed and nghttp2 listed. 471, 1700, 1702, 1704, 1800, 2400–2403 and 2406
      pass; of pytest's HTTP/2 cases, those of one transfer at a time. Not built (step 55):
      `curl_easy_upkeep`'s PING, and the `--trace-config http/2` lines.
    - **b. Multiplexing,** with 51, in parts. **Done.**
      - **1. Sharing a connection.** **Done.** A transfer joins the multi's HTTP/2 connection
        to its origin within the multi's and the server's limits on streams, each stream's
        data delivered to its transfer as it is read, a sibling's body sent from its own
        buffer. 2404 passes.
      - **2. `PIPEWAIT`** and `--parallel-immediate`: a transfer waits for a connection being
        set up to its origin to say whether it multiplexes. **Done.** 2405 and 2407 pass.
      - **3. A paused stream's window,** its sibling's window kept: **done**; each stream's
        receive window follows its transfer's pause and receive limit. Server push: **done**;
        a pushed response is a transfer of its own, offered to the application with the
        promise's fields (`CURLMOPT_PUSHFUNCTION`, `curl_pushheader_bynum` and `_byname`).
        pytest 09_02 passes.
      - **4. TLS early data.** **Done.** A resumed TLS 1.3 session that allows it takes the
        first bytes sent as early data, the handshake put off until then; `--tls-earlydata`,
        `CURLSSLOPT_EARLYDATA`, `CURLINFO_EARLYDATA_SENT_T`, `%{tls_earlydata}`. pytest 08_08
        passes; 02_32 and 07_70 run against nghttpx, which their fixture starts only for a curl
        that claims HTTP/3, so they wait on milestone 5.
    - **c. HTTP/2 to an HTTPS proxy** (`--proxy-http2`, `CURLPROXY_HTTPS2`): a request sent
      on through it, and a tunnel as a stream (`cf-h2-proxy.c`); pytest test_10, test_13 and
      test_40's HTTP/2 proxy cases. **Done**: test_10, test_13 and test_40 pass whole on the
      Rust leg.
    - **d. A share's connections multiplexed:** a connection the share's pool keeps serves
      several transfers of one multi at once, as the multi's own do. **Done**: lent to the multi
      while it multiplexes, the share's lock taken as C takes it; a push on one is taken (step
      55).
53. **`CURLOPT_CONNECT_ONLY`** with the pool's `Reserved` place (3231, 3232, 3234). **Done**,
    ahead of 51 and 52, as it needs neither: a transfer that only connects is done once
    connected, its connection reserved for the handle in its pool; `curl_easy_send`,
    `curl_easy_recv`, `CURLINFO_ACTIVESOCKET` and `CURLINFO_LASTSOCKET`; the connection closed as
    the handle leaves the application's multi or performs again. 556, 696, 3231, 3232 and 3234
    pass.
54. **Closing the milestone.** **Done.** The `tests/http` pytest suite's HTTP/1.1 and HTTP/2
    cases on both legs; the installed programs that link libcurl for HTTP run on ours. Every
    function the system's libcurl exports is exported: the 507 installed programs that link it
    resolve every libcurl symbol against ours, and the system's `curl` and cmake's downloads run
    on it. The score at the close: runtests 1311 of the 1311 C passes but five, pytest 618 of the
    650 C passes run. What still fails waits on later work:
    - runtests 96 and 558, the memory tracker's dump, which names C's source files: the
      tracker's report is the debug build's, cross-milestone.
    - runtests 1013 and 1014, `curl-config`'s protocol and feature lists against `curl -V`'s:
      the C build's lists, which ours reach as milestones 5 and 6 build the rest.
    - runtests 1521, every option set and read: the options of later milestones.
    - runtests 1919, `CURLOPT_SASL_AUTHZID`, refused until SASL is built (milestone 6).
    - pytest 02_32 and 07_70, TLS early data against nghttpx, which their fixture starts only
      for a curl that claims HTTP/3 (milestone 5).
    - pytest test_30, vsftpd: FTP (milestone 6).

    With C's library under our tool, the C unit programs pass and the failures are the core's,
    which the tool drives; with a stub library, the programs that link libcurl fail, as a check
    that the library arm measures the library.

## Milestone 5: HTTP/3

Status: **done**. SCOPE stage 5's
second half: QUIC through ngtcp2 and nghttp3, the HTTP/3 proxy, Happy Eyeballs across QUIC and
TCP, and alt-svc upgrading to h3. Measured 2026-10-27 on the Rust leg: pytest 789 pass, none
fail; 25 errors are vsftpd's (milestone 6).

55. **What HTTP/2 left unbuilt,** each with a test, run on the C leg too where the C leg can
    show it:
    - `curl_easy_upkeep` sends a PING on an HTTP/2 connection past its upkeep interval
      (`CURLOPT_UPKEEP_INTERVAL_MS`, `Curl_cpool_upkeep`, `http2_conn_upkeep`). **Done**,
      pinned against the fake at the interval's last millisecond and its first: the C leg
      cannot see a PING, which its test servers do not record and C traces to its admin handle.
      A share's connection lent to a multi is asked of that multi, which keeps it alive as it
      next sends on it or gives it back.
    - The pool checks a multiplexed connection's health at most once a second
      (`lastchecked_ms`). **Done**, pinned against the fake at 999 and 1000 ms: the C leg
      cannot time a server's GOAWAY that closely.
    - The `--trace-config http/2` lines (`CURL_TRC_CF` of `cf-h2`). **Done**, in C's order
      against the C leg's traces of a GET, a POST, parallel GETs and an h2c upgrade; the
      session made at DO leaves the filter out of the chain's lines and its `query ALPN`.
    - A push on a share's connection is taken, as C takes it. **Done**: the connection lent to
      the multi as the push takes it; the C suite has no push on a share to run.
56. **A connection behind a pointer, budgets against C's.** **Done.** The lease holds its
    connection's slot boxed, one allocation per connection as C's `connectdata`; a handle is
    held to C's 3,081 bytes (2,856 measured) and a connection to C's 656 (232) (DESIGN.md, "A
    size budget is measured against C's equivalent"). The facts the pool's multiplex verdict
    reads stay with the request, their one owner: whether its head was made and an `h2c`
    upgrade is unanswered.
57. **One lifecycle for a connection's pieces, multiplexing not tied to HTTP/2.** **Done.**
    `conn::part::Part` (setup, pollset, pending bytes, liveness, goodbye, queries) over every
    piece of a connection, refined by `Layer` (a byte stream); the session a connection
    multiplexes over is `conn::mux::Session`, an enum implementing `Part` over the stream and
    `Mux` (its version, the peer's limit on streams). The connection's health check and goodbye
    ask the session first with no case for its version, and the pool and engine ask
    `multiplexes()`. The request's one h1/h2/h3 version set, its stream as a `Wire` with its close
    state, and `Http3` in the public `Version` come with HTTP/3's request (step 61), where a third
    version gives them their shape.
58. **Datagrams.** **Done.** UDP sockets in `curl-os`; the socket's `SocketKind` told to
    `Net::open` and the application's opener, which C hands `SOCK_DGRAM` and `IPPROTO_UDP` (its
    configurer is told `CURLSOCKTYPE_IPCXN` for either, as C's is); a route's `Dial` (TCP or
    QUIC), compared as any of its fields, picks the kind. TCP's options are set on TCP's
    sockets alone, and QUIC's traces as `UDP`. The QUIC socket's own options (ECN, path MTU,
    don't-fragment, GRO) come with the QUIC connection (step 61).
59. **QUIC's TLS.** **Done.** `TlsBackend::quic_session`, from the same identity, CA cache, keylog and
    context hook as a stream session, its peer verified as a stream session's is; the QUIC
    transport parameters kept with a session's ticket. `curl-ngtcp2` borrows the native `SSL*`
    through `TlsNative` and does not depend on `curl-openssl`.
60. **The QUIC and HTTP/3 libraries.** **Done.** `curl-ngtcp2`: ngtcp2, its OpenSSL crypto and
    nghttp3, behind the core's `http3` seam as nghttp2 is behind `http2`; a GET against caddy
    over it. The seam's fake comes with its first user, step 61.
61. **HTTP/3 requests.** **Done.** `--http3-only` (`CURL_HTTP_VERSION_3ONLY`): the setup dials
    QUIC, the connection's session is `Session::H3`, requests go on its streams and multiplex
    as HTTP/2's do, with C's trace; the build claims `HTTP3`. In five parts:
    - (a) **The connect over QUIC.** **Done.** Each address the setup tries over QUIC is a whole
      QUIC connection, won when its handshake is done and its peer checked, not when its UDP
      socket connects (`cf-ip-happy.c`'s transport table makes each attempt
      `Curl_cf_quic_create`); the losers are closed with their connections. The request's
      version set gains h3 (C's `http_neg`); `Version::Http3Only` and the tool's
      `--http3-only`. The seam's fake. Against caddy the trace is C's to the connection made,
      and a peer not trusted fails each address and the setup with exit 60, as C's.
    - (b) **A request and its response.** **Done.** The request's stream as a `Wire`; its head
      opens a stream with its fields, the response is written as the library reads it, the
      head a line at a time; a stream closed early, reset or refused fails as C's; the
      library's timer runs as the multi's `QUIC` timer. Against caddy a GET's trace is C's.
    - (c) **Streams multiplexed and the connection kept**: several requests on one connection,
      as many as `MAX_CONCURRENT` says, and a connection reused under another multi's clock,
      its health checked (`is_alive`), its goodbye sent and a refused request retried.
      **Done.**
    - (d) **Request bodies.** **Done.** Of known size, of unknown size ended once sent, and
      none for a body of no bytes; held back while as much is in flight as the stream's
      ideal, the transfer waiting on the peer. Against caddy (an echo backend behind its
      `reverse_proxy`) `-d hello`, a body of 1 MB, `-T -` and `-d ''` arrive whole, with C's
      lines.
    - (e) **The version told.** **Done.** `HTTP3` among the features, ngtcp2's and
      nghttp3's versions in `-V`, `curl_version` and `quic_version`, the C ABI's handles given
      HTTP/3 and `CURL_HTTP_VERSION_3ONLY` taken. `CURL_HTTP_VERSION_3` and `Http3` in the
      public `Version`, HTTP/3 with a fallback, are the race (step 62).
62. **The race.** `--http3` (`CURL_HTTP_VERSION_3`, `Http3` in the public `Version`): a
    connection's setup as a value (`conn::Setup`), which the transfer owns and steps, its
    context given at each step as C's filters get `data`; the HTTPS connect filter races an
    HTTP/3 setup against an HTTP/2-or-1 one, as `cf-https-connect.c` does, with its soft and
    hard timeouts. A pollset grows past its inline sockets. **Done**: the race's first attempt
    is the lease's setup until the second takes its place; a connection is reused by the
    versions a transfer allows, not by how it was dialed. Against caddy, `--http3` to a server
    that refuses UDP, takes it silently or answers junk falls back as C's does, at C's times
    and with C's lines; runtests 2500 to 2503 pass, and pytest test_06 but 06_21, which
    follows alt-svc (step 63).
63. **Alt-svc to h3**, and HTTP/3's early data (0-RTT), its transport parameters kept with the
    session's ticket.
    - (a) **Alt-svc to h3.** **Done**: the transfer's version negotiation is one stored value,
      as C's `state.http_neg`; an alternative in HTTP/3 is looked up and taken, one on the
      origin itself makes its version the one preferred, and the HTTPS connect filter chooses
      both its attempts as C does, the race run either way round (a TCP first and an HTTP/3
      second). Against caddy, C's five shapes (pytest 06_20, 06_21, 06_24, a switch to h3
      elsewhere, h2 to h1 on the origin) reach C's version with C's choice of attempts.
    - (b) **Early data.** **Done**: a QUIC session resuming a ticket made for h3 with its
      transport parameters sends the request as early data, the connection counted as
      connected before its first packet, and the peer's verdict reported as the handshake ends.
      Against caddy, C's count (102 bytes) and lines; pytest 02_32, 07_70 and 08_08 pass.
64. **The HTTP/3 proxy** (`--proxy-http3`, CONNECT-UDP; pytest test_60). Built with OpenSSL,
    with no switch: C's is experimental and off unless built with `USE_PROXY_HTTP3`, but for its
    code's youth, not its standards (RFC 9297, 9298), and the reference build has it on; C's
    CMake allows it with OpenSSL alone, so the other TLS builds have none, as C's. With it, HTTP/3
    through an HTTP proxy goes over its CONNECT-UDP.
    - (a) **Done.** The tunnel over QUIC to the proxy (CONNECT on a stream of it), the race's
      attempt as C's H3-PROXY filter is, its chain and trace C's, a refusal the attempt's
      failure, the race going on to an address left. The attempt holds the tunnel, and the race
      is won as C's is, once the tunnel is up. test_60's cases with an HTTP/1.1 or HTTP/2
      origin pass (01, 02, 06–11, 14, 16, 17); 12 needs session export.
    - (b) **Done.** The datagram seam: a QUIC connection with no socket sends and receives each
      datagram through the layers below (`QuicIo::send_below`, `recv_below`), as C's does
      through `cf->next`.
    - (c) **Done.** Capsules (`capsule.c`, `cf-capsule.c`) and CONNECT-UDP over HTTP/1.1 and
      HTTP/2 proxies, for `--http3-only`: test_60 01 h3 over h1 and h2, 02 h3 over h1, 03 pass,
      their chains C's.
    - (d) **Done.** CONNECT-UDP over the HTTP/3 proxy, QUIC in QUIC, the capsules the tunnel
      stream's DATA: all of test_60 passes (12 and 04 skip, as C's do).

## Milestone 6: the other protocols

Status: **done**. SCOPE stage 6, in groups, each through the test servers `runtests.pl`
starts: POP3, IMAP and SMTP with STARTTLS; FTP and FTPS (the data connection a second chain
beside the control connection's); SCP and SFTP through libssh, the SSH library distributions
build with, with a C oracle built against it; then LDAP, MQTT, WebSocket, DICT, Gopher,
RTSP, TELNET and TFTP. SMB is not ported: the C tree no longer has it (7bbaf2fffd), and it
needs NTLM, which stays out of scope (SCOPE.md). WebSocket's step lends a write
callback a send handle on its own connection, a typed exception to ENGINE's decision 9, as C
allows `curl_ws_send` there. It opens with what milestone 5's design review found the
protocols need, each step leaving behaviour and traces as they are:

65. **A connection's setup apart from its transfer.** **Done.** The handshake
    under way is held by its `ConnectMachine`, and the drivers run over a view
    of the leading setup (`SetupMut`) and what the transfer lends them (`Lent`), the TLS one
    over a stream (`tls::put_on`, `tls::shake`) so that it can upgrade an open connection
    too; Negotiate stays the connection's, as C's proxyneg is per connection. The HTTPS race
    runs its second attempt inline in `Race::second` beside the lease's first, one of them
    leading, with no swaps, aside or placeholder slot; a second's failure is read off the race.
    `dial` has left the route for the attempt (`ConnectMachine::dial`, `Dialing`), recorded
    on the connection once up. A QUIC connection dialed straight to its peer is
    `Transport::Datagram`. Sizes and allocation budgets are unchanged. `Made` is a struct of
    facts; the other attempt is driven as the lead is; `--http3` races through an HTTP proxy
    as C does, its HTTP/3 attempt over CONNECT-UDP, the other over CONNECT on a connection of
    its own; 64(a)'s race is won once the tunnel is up. FTP's data connection, a second
    setup of a connection, comes with FTP in milestone 6.
66. **Types for what flags say.** **Done.** The context of a layered connection's calls is a
    type of its own: a QUIC connection holds no flag of where its datagrams go, and each
    call's context says it (`QuicIo::via`, a `SocketIo` or a `LayersIo`, no `unreachable!`
    default), from the connection's transport for an open connection and the attempt's kind
    for a handshake. `Conn`'s session is `mux::Speaks` (`Unmade`, `Http1`, `Made`, `Out`);
    `LayerCx` lends each capability through an accessor every context answers, with no
    default, and what a layer calls (`LayerCalls`) goes through it; HTTP/3's connection and
    stream events are apart, its stream and tunnel state one fact per field and its library
    seam's failures typed, as HTTP/2's are. Sizes and allocation budgets are unchanged.
67. **The protocol phases.** **Done.** A protocol answers `proto::Phases` (connect, make,
    waits; no defaults), and the transfer waits in C's PROTOCONNECTING, DOING and DOING_MORE,
    each with C's default pollset, PROTOCONNECTING timed on the connect limit from
    STARTSINGLE; a reused connection skips the protocol's connect, and the pre-request
    handler is asked as DO starts. A protocol's own connection state is `Speaks::Line`
    (`conn::line::LineConn`), whose goodbye the shutdown says once, before the session and
    layers, never waited on, and not on a dead connection. The scheme table, each scheme's
    protocol, family and flags, is generated (`gen/schemes.py`), `version::Protocol` with it;
    a connection reaches transfers of its protocol family (`Scheme::serves`), and the search
    notes a candidate as soon as it reaches the origin, as C's `url_match_conn` does. Auth is
    `auth` (credentials, Digest, HTTP's picking), base64 its own module. HTTP and `file:`
    answer each phase at once, so their traces, sizes and allocation budgets are unchanged.
    The reuse facts no built protocol sets yet (the STARTTLS level, per-connection
    credentials for a scheme without `PROTOPT_CREDSPERREQUEST`, FTP's account, alternative
    user and CCC, SSH's keys) come with step 68's STARTTLS and the protocols that set them.
68. **One reader for the line protocols.** **Done.** A sans-IO response reader and command
    writer for FTP, IMAP, POP3 and SMTP (C's pingpong, `proto::pingpong`, ENGINE §5.7), at
    the trust boundary, with what ends each protocol's reply, C's limits, the bytes read past
    a reply, the traces' bytes and the time to answer; and its drive over a connection on
    step 67's phases (`pingpong::drive`), with C's `pending_resp`, set by each command and
    cleared as a read ends. STARTTLS upgrades an open connection in place
    (`tls::upgrade`) only when no bytes follow the reply, failing `WEIRD_SERVER_REPLY` as C
    does (test 982), never by handing them to TLS as a proxy's answer is. The reuse rules
    live in the route's cold group (`RouteCold`), which took over `local`'s pointer so the
    slot did not grow: `url_match_ssl_use`'s `require_tls` and `url_match_ssl_config`'s
    `may_tls` from `CURLOPT_USE_SSL`, with the settings an upgrade's TLS is made with;
    whether the connection is TLS, read live from its layers; and the credentials a
    connection logged in with, for a scheme without `PROTOPT_CREDSPERREQUEST`. FTP's
    `AUTH TLS`, CCC (which removes the TLS layer after its goodbye) and
    `Curl_ftp_conns_match` come with FTP.
69. **POP3.** **Done.** `pop3://` and `pop3s://` (`proto::pop3`, after `lib/pop3.c`): the
    greeting, CAPA, STLS, APOP, USER and PASS, and SASL (`auth::sasl`, after
    `curl_sasl.c`: EXTERNAL, DIGEST-MD5, CRAM-MD5, OAUTHBEARER, XOAUTH2, PLAIN, LOGIN);
    the command with `-X` and `-I`, the body's end and its stuffed dots; QUIT as the
    connection's goodbye. The tool's `--ssl`, `--ssl-reqd`, `--login-options`, `--sasl-ir`,
    `--sasl-authzid` and `--list-only`, and the C ABI's options for them. Random bytes come
    through the `Random` library hook, which the debug build's `CURL_ENTROPY` fills as C's
    does. Every POP3 test both legs run passes; GSSAPI, SCRAM and NTLM SASL wait (NTLM is
    out of scope), as do 445, 983 and 1407, which need gopher and FTP.
70. **IMAP.** **Done.** `imap://` and `imaps://` (`proto::imap`, after `lib/imap.c`): the
    greeting and PREAUTH, CAPABILITY, STARTTLS, SASL with SASL-IR and LOGIN with its atoms
    quoted; the URL's mailbox, UIDVALIDITY, UID, MAILINDEX, SECTION and PARTIAL and its
    query, read in DO; LIST, SELECT kept on the connection with its UIDVALIDITY, FETCH and
    its literal, SEARCH, `-X` commands and their literals, and APPEND of an upload or of a
    MIME tree as a mail message (`MimeReader::mail`, C's `MIMESTRATEGY_MAIL`, which SMTP
    shares), with its flags; the answer after a FETCH or an APPEND read in DONE, as C's
    `imap_done` reads it but without stalling the multi (`proto::Finish`, which FTP's DONE
    takes too);
    LOGOUT as the connection's goodbye. The application's login goes to a redirect's other
    host only as HTTP's does. The tool's `--upload-flags` and the C ABI's
    `CURLOPT_UPLOAD_FLAGS`. Every IMAP test both legs run passes but 677, which fails on
    the C leg too; 445, 1420 and 1560 wait on gopher, FTP and SMTP, and NTLM is out of
    scope.
71. **SMTP.** **Done.** `smtp://` and `smtps://` (`proto::smtp`, after `lib/smtp.c`): the
    greeting, EHLO and its capabilities with HELO as its fallback, STARTTLS and EHLO again,
    SASL; a mail's MAIL FROM (AUTH=, SIZE=, SMTPUTF8), a RCPT TO for each recipient with
    `--mail-rcpt-allowfails`, DATA and the body through the end-of-body stage (`MailEnd`,
    C's `cr_eob`), of an upload or of a MIME tree as a mail message; VRFY, EXPN and `-X`
    commands, their answers the body; mailboxes parsed as C parses them, their hosts
    IDN-converted, one with a CR or LF refused; the answer to the body read in DONE without
    stalling the multi, as IMAP's; QUIT as the connection's goodbye. The tool's `--mail-from`,
    `--mail-rcpt`, `--mail-rcpt-allowfails` and `--mail-auth`, and the C ABI's options for
    them. Every SMTP, IMAP and POP3 test both legs run passes; 1406, 1407 and 1420 wait on
    FTP, 3227 is a unit test of C's, and NTLM is out of scope.
72. **FTP and FTPS.** **Done.** `ftp://` and `ftps://` (`proto::ftp`, after `lib/ftp.c`):
    the login with ACCT and the alternative to USER, PWD and the entry path, the three CWD
    methods and `--ftp-create-dirs`, the quote commands, TYPE, SIZE, MDTM, REST, time
    conditions, ranges and resumes, RETR, STOR, APPE, LIST and NLST; the data connection
    passive (EPSV, PASV, `--ftp-skip-pasv-ip`, PRET) or active (EPRT, PORT, `--ftp-port`, its
    accept timed by `FtpAccept`), held by the transfer's request and closed by its DONE, and
    through a SOCKS or HTTP proxy; FTPS from the start or by AUTH TLS or SSL, with PBSZ and PROT, and CCC,
    passive or active, clearing the control connection's TLS after its close_notify within
    the shutdown's time; reuse by `Curl_ftp_conns_match`; an FTP URL asked of a forwarding
    HTTP proxy; DONE's 226 and `-Q -command` answers read without stalling the multi, as
    IMAP's and SMTP's; wildcard downloads (`CURLOPT_WILDCARDMATCH`), the listing read by C's
    parser's rules and matched by `fnmatch` or the application's matcher, with the chunk
    callbacks. The tool's FTP options and the C ABI's. Every FTP and FTPS test both legs run
    passes, and vsftpd's pytest suite (test_30, test_31) passes whole.
73. **SCP and SFTP.** **Done.** `scp://` and `sftp://` (`proto::ssh`, after
    `lib/vssh/libssh.c`) through libssh (`curl-libssh`, the core's `ssh` traits), its C oracle
    in `build/c-libssh`: the session handed the connection's socket (`SSH_OPTIONS_FD`), a tunnel's
    answer and a SOCKS grant read no further than they go so that no byte waits in a buffer of
    ours, and the hand-over refused while one does; the host key against `--hostpubsha256`,
    `--hostpubmd5`, the known-hosts file and the key function; the logins by public key,
    agent, GSS-API, keyboard-interactive and password, with C's fallbacks; SFTP's quote
    commands (`statvfs` unknown, as C's libssh build has it), listings and their links,
    ranges, resumes, uploads and `--ftp-create-dirs`; SCP's downloads and uploads; reuse by
    the key files (`ssh_config_matches`). The tool's SSH options and the known-hosts default
    of `ssh_setopts`, the C ABI's options and key function, and `curl -V`. Every SCP and SFTP
    test both legs run passes (55 on the Rust leg, 59 on C's: 2604 and 2605 are C unit tests,
    445 and 2004 wait on gopher and TFTP; 3500, 3990 and 3991 need libssh2 on both).
74. **DICT.** **Done.** `dict://` (`proto::dict`, after `lib/dict.c`): `MATCH`, `DEFINE`
    and any other command of the URL's path, the client's name and `QUIT` with it, a word
    escaped as C escapes it; the answer read to the server's close (`proto::raw`, which
    Gopher shares), and `curl -V`. Its test, 1450, passes on both legs.
75. **Gopher and gophers.** **Done.** `gopher://` and `gophers://` (`proto::gopher`,
    after `lib/gopher.c`): the selector of the path and query, a CR or LF decoded into it
    refused, written to the application as header bytes the headers API does not keep; the
    answer read to the close; `curl -V`. Every Gopher test both legs run passes (1200 to
    1202, 1272, 1563, 1609, 5028, 445).
76. **MQTT and mqtts.** **Done.** `mqtt://` and `mqtts://` (`proto::mqtt`, after
    `lib/mqtt.c`): CONNECT with the client id and the login, SUBSCRIBE and each PUBLISH's
    remaining length as the body until DISCONNECT, or, for a post of bytes, PUBLISH and
    DISCONNECT; packets the connection takes in part finished first; PINGREQ after the
    upkeep interval; the server's packets checked as C checks them; `curl -V`. Every MQTT
    test both legs run passes (28); 1693 is a C unit test, on the C leg only.
77. **WebSocket.** **Done.** `ws://` and `wss://` over HTTP/1.1
    (`proto::ws`, `proto::http::ws`, after `lib/ws.c`): the upgrade request with its key from
    the random hook, the 101 switching the connection to `LineConn::Ws`, any final response
    refused; the frame codec both ways, masking, fragments, control frames, auto-pong and
    close, its refusals of hostile frames tested at every split point. Callback mode decodes
    in a stage of the pipeline, `curl_ws_meta` answering inside the write callback, and an
    upload goes out as frames (`ws-encode`); `CURLOPT_CONNECT_ONLY` 2 leaves the connection to
    `curl_ws_recv`, `curl_ws_send` and `curl_ws_start_frame`. `CURLWS_RAW_MODE`,
    `CURLWS_NOAUTOPONG`, `curl -V`'s ws and wss. The handlers reach the connection through a
    `WsLend` (ENGINE.md decision 9's exception). Every WebSockets runtests both legs run
    passes (29 of 29), and pytest's `test_20_websockets.py` (20 of 20).
78. **TELNET.** **Done.** `telnet://` (`proto::telnet`, after `lib/telnet.c`): the
    options of `CURLOPT_TELNETOPTIONS` and `-t` (`TTYPE`, `XDISPLOC`, `NEW_ENV`, `WS`,
    `BINARY`) refused as C refuses them; RFC 1143's negotiation with C's preferences and its
    trace; the terminal type, display, variables and window size sent when asked; the
    server's bytes as the body; the read function's bytes sent, the tool's reading standard
    input without `-T`, as C's does; C's loop a round a pass in DOING, with its time-out and
    its counts; `curl -V`. Every TELNET test both legs run passes (1326, 1327, 1452, 1548,
    1714, 3555, 445).
79. **TFTP.** **Done.** `tftp://` (`proto::tftp`, after `lib/tftp.c`) over an unconnected UDP
    socket (`Dial::Udp`, `Socket::send_to` and `recv_from`): RRQ and WRQ with the mode and the
    `tsize`, `blksize` and `timeout` options, `--tftp-blksize` and `--tftp-no-options` and their
    C ABI options; the OACK read and checked, blocks acknowledged and sent, resent on C's
    time-outs, the server's address pinned; the server's errors as C's codes; `curl -V`. Every
    TFTP test both legs run passes (271, 283 to 286, 332, 1007, 1009, 1049, 1093, 1094, 1099,
    1238, 1242, 1243, 1453, 2002 to 2004).
80. **RTSP and RTSPS.** **Done.** `rtsp://` and `rtsps://` (`proto::http::rtsp`, after `lib/rtsp.c`), a mode of HTTP's
    request: every request kind of `CURLOPT_RTSP_REQUEST`, its head in C's order with the
    stream URI, transport, session and CSeq options, the CSeq and the session checked, the
    channels a `Transport:` names, the RTP interleaved with the responses taken out for
    `CURLOPT_INTERLEAVEFUNCTION`, the `CURLOPT_RTSP_*` options and `CURLINFO_RTSP_*` infos, the
    tool's headers shown, `curl -V`. The tool has no `--rtsp-*` options, as C's has none. The
    filter and the header readings are tested at every split point and with mutated input.
    Every RTSP test both legs run passes (445, 548, 555, 567 to 572, 577, 657, 689, 1688, 2622,
    3100, 3233).
81. **LDAP and LDAPS.** **Done.** `ldap://` and `ldaps://` (`proto::ldap`, after
    `lib/openldap.c`) through OpenLDAP's libldap, bound in `crates/curl-ldap` behind
    `curl_core::ldap::Ldap` as SSH is behind its trait: the session over a copy of the
    connection's socket, and, once TLS is on, over an I/O layer that reads and writes through
    the connection's chain. Version 3 with C's fallback to 2, STARTTLS with `--ssl` and
    `--ssl-reqd`, the simple bind or SASL's (`AUTH=` login options, the mechanisms read from
    the server's root, the messages raw), the URL's search, each entry written as C's LDIF with
    an unsafe name or value in base64 and an unsafe attribute type refused; C's traces and
    codes; `curl -V`. The LDIF writer and the login options are tested with mutated input, and
    the binding with mutated answers. Every LDAP test both legs run passes (445, 1462, 1538).

## Milestone 7: shared state

Status: **done**. SCOPE stage 7: the share interface (cookies, DNS, connections, SSL
sessions, HSTS, PSL; alt-svc stays per handle, as C's has no share) with its lock callbacks, DoH (`--doh-url`, 2101), the `--dns-*`
options, and SSL session import and export (`SSLS-EXPORT`, 1678).

Its first steps are milestone 6's design-review changes.

82. **Parity with C.** **Done.** One `.netrc` read per request on every scheme; DICT's and Gopher's
    end-of-body writer lines; SSH's "end of response with N bytes missing"; the FTP data
    connection keeping its next-attempt, resolver-retry and tunnel deadlines; `retryable` on the
    line protocols against C's `!req.done`; `CURLOPT_SHARE` refused on a running transfer, its
    refusal from a callback kept and recorded in DIVERGENCE.md; `Resume` rejected at the option
    rather than clamped. DIVERGENCE.md's source-only entries measured on the libssh leg.
83. **Calls on a detached connection.** **Done.** Sends and receives on a connection a transfer
    only made run out of the pool's lock (`Pool::lend_reserved`); they trace on the calling handle,
    through `Notes`, what C traces there, a debug function free to call back in; `curl_ws_send`'s
    arguments that can be no frame say C's lines from the shim; TLS 1.3 tickets read on such a
    connection go to the share or the handle's multi, and `CURLINFO_TLS_SSL_PTR` answers once a
    call took it up.
84. **The FTP data connection's indexed trace names** (`[SSL-1]`, `[TCP-1]`, its setup and
    shutdown lines). Done. Not said, as the first connection's trace does not say them either or
    the pollset has no step to say them in: the HTTP proxy tunnel's `[H1-PROXY-1]` state lines,
    TLS's `[SSL-1]` detail lines beyond those the first chain says, `adjust_pollset`'s, and
    `[TIMER] [SHUTDOWN]`, as no timer stands for the shutdown of a data connection.
85. **Budgets.** **Done.** 768 and 2136 stay as tripwires; `held` is the budget, and DESIGN.md says a size
    trade is justified only against a budget derived from C. The socket rule allows sockets a
    protocol owns by nature (FTP's listener, TFTP's datagrams).
86. **Types a budget cost.** **Done.** The handshake moves into `ConnectMachine`; each timer holds its own
    `Option<Instant>` through a niche in `Instant`; `RouteCold`'s reuse check goes by name;
    `Race` machines after the handshake's move (`RaceSecond`). Measured 2026-11-01 on a build
    without test-util: a transfer's slot 560 bytes, a connection 272.
87. **Types that hold more than they say.** **Done.** `OpenSlot` in the pool; line state passed to `waits`
    and `interest` rather than mirrored in requests; the SSH and LDAP library traits take
    `Option<BorrowedFd>` and answer in real statuses and flag types; SSH's `kbd` an enum and
    its session reset trimmed; `State::SftpQuoteStat(kind)`; LDAP's library stored in `Request`.
88. **What the protocols share.** **Done.** One receive side, `proto::xfer::Receive`, for FTP, IMAP, POP3,
    DICT and Gopher; `RequestBase`; a table for `over_tls` and the transport; the mail protocols'
    shared glue (`proto::mail`), each protocol keeping its `run`; FTP, SSH and LDAP inline in the
    boxed `LineConn`.
89. **Waits C blocks in.** **Done.** TELNET's exchange and FTP's CCC stay non-blocking, each
    recorded in DIVERGENCE.md with a test that other transfers do not stall. SSH's DONE blocks
    inside libssh's closes and quote commands, the multi with it, as C's does (measured
    2026-11-01, 1.16 s beside 1.14 s): its session cannot be made nonblocking there without
    `ssh_scp_close` closing before the server's EOF, so it follows C.
90. **DoH's owner.** **Done.** `Owner::App` or `Owner::Internal`, so an internal transfer has an
    owner on every host, the tool's included; DoH runs its probes as such transfers, its DNS
    messages decoded with C's checks (ENGINE.md §4.8.1). HTTPS-RR is claimed, asked for over DoH
    and c-ares, and chooses the attempts' versions; a SOCKS destination's name goes over DoH, the
    handshake waiting for it; what came of a resolve is connected to as C's DNS filter does.
    `crates/curl-ares` binds c-ares with the `--dns-*` options and their setopts, a channel per
    resolve, blocking ones too, as the reference build has it; its sockets closing are told to the
    multi. A `threaded-resolver` build does not link it (`c-ares`, a default feature).
91. **`multi/state.rs` split** **Done.** Mechanically, and the stale parts of ENGINE.md and DESIGN.md and
    stale size comments brought up to date; the two unsafe blocks the SAFETY scan did not match
    (`curl-ngtcp2/src/sys.rs`, `curl-sys-abi/src/printf/mod.rs`) examined.
92. **The share.** **Done.** The kinds above with their lock callbacks. PSL per multi or share,
    with its TTL; `ShareLock::lock` takes the access it wants; HSTS a `with_hsts` with told and
    untold forms, as C tells the callback only around file loads; a handle's own jar goes as it
    joins a share keeping cookies, and its jar as it leaves.
93. **SSL session import and export.** **Done.** `SSLS-EXPORT`, `curl_easy_ssls_import`,
    `curl_easy_ssls_export` and `--ssl-sessions`: C's packed form byte for byte, a peer found by the
    salted HMAC of its key, and what may go out (ENGINE.md, TLS sessions). A session file written
    by C's build resumes in this one and the other way round.

## Milestone 8: a WebKit port on the curl backend

Its performance scenarios use the threaded-resolver build and turn VERBOSE on, as WebKit does.

Status: **in progress**. The application validation: a WebKit port built with its libcurl network
backend (`inventory/references/webkit-curl/`) against our library, its own HTTP tests run
against ours and C's, and its test browser in use. Performance against the C reference
(SCOPE stage 8) is measured here, on the scorecard and on the browser's loads. The scorecards
are `inventory/perf.md` (Linux aarch64), `inventory/perf-x86_64.md` and
`inventory/perf-macos.md`; what is left is the gaps they show, HTTP/3's parallel downloads on
aarch64 the widest.

## Milestone 9: Windows

Status: **done**. The library, the shim DLL and curl.exe built with MSVC, scored on
the suite against two oracles: the curl.exe Windows ships (Schannel, SSPI, WinIDN, WinLDAP,
`ENABLE_UNICODE`, the threaded resolver), the main one, and the curl.se build (LibreSSL,
libssh2, HTTP/2 and HTTP/3, WinIDN, WinLDAP, native CA store, no Unicode). The TLS library is
chosen as the shim and the tool are built: `openssl` (the default) or `schannel`. Kerberos goes
through SSPI; MIT krb5 stays Unix-only.

94. **The C ABI per target, `curl-os` and `curl-core` on Windows.** **Done.** c-ares builds
    there too, as in C's Windows builds: its sockets are Winsock's `SOCKET`s, polled through
    `curl_os::poll` as `Curl_ares_perform` polls them; curl-ares's, the tool's and the shim's
    tests pass on the guest with the `c-ares` feature. Measured 2026-11-07, the suite with CI's
    flags against C's build with OpenSSL, c-ares and libssh2 (`C:\work\c-openssl`), the Rust
    built with the same three and libidn2, as C's (`C:\work\suite.sh`): 1966 of 1981 pass on
    the Rust leg and 1967 of 1981 on C's, the DNS server's 2102 to 2104, the 61 SCP and SFTP
    tests and the 15 of nghttpx's HTTP/2 and HTTP/3 servers among them on both (nghttp2
    1.70.0's nghttpx, built under MSYS by `C:\work\nghttpx\build.sh`); the Rust leg fails no
    test C's passes but the replaced 96 and 558.
95. **The shim DLL and curl.exe on Windows**: names in the ANSI code page, console writes, the
    DLL named as CMake names it. **Done.** Output names made fit for Windows as
    `sanitize_file_name` makes them (`-o`, `-O`, `-J`, a redirect's), `--create-dirs` through
    both separators, help and the version in text mode, and the debug build's `curl_dbg_fopen`
    reading names as the build does, with the Unicode DLL's `curl_dbg_wcsdup`. curl-tool's
    tests all pass on Windows, ANSI and Unicode; where Windows differs they say what C's
    curl.exe does, checked on the C build with OpenSSL (`C:\work\c-openssl`), which fails
    only the tests of DIVERGENCE.md's differences and, built with c-ares, the one of DNS
    options without it. 48 hand cases of names and 11 of directories give that build's bytes
    but for an `-O` name sanitized to nothing, which C's debug build asserts on and its release
    build fails with 23, as the Rust does. Microsoft's curl.exe 8.21.0 agrees on all of them
    but two `-J` names it fails with 23 where the C build and the Rust save a file: `%20.%20`
    as it is, and `com` and a Latin-1 `¹`, a device to them, as `_com¹`.
96. **Text mode** on stderr, `-w`, stdout before binary mode and the files C opens in text mode,
    as one translating filter (`curl_os::text`); C's `curl-ca-bundle.crt` search. **Done.**
    Byte for byte against the C build on 41 cases; on the guest's suite the Rust leg fails no
    test C passes but the replaced 96 and 558 and the WinLDAP and SSPI listings of 1013 and
    1014.
97. **Schannel**, with its CA store and `CURLSSLOPT_*` options. **Done.** The `schannel` build has
    no HTTP/3 and no message signatures, as C's; what each library can do it declares
    (`TlsBackend::support`), and the shim and the tool refuse or pass over what it lacks as C's
    do. The guest's suite with CI's flags, measured 2026-11-07 against C's Schannel build with
    c-ares, libssh2 and WinLDAP (`C:\work\c-schannel`), the Rust built with Schannel, c-ares
    and libssh2: 1928 of 1943 pass on the Rust leg and 1929 of 1943 on C's, the 11 tests of
    nghttpx's HTTP/2 server among them on both, and the Rust leg fails no test C's passes but
    the replaced 96 and 558. Twelve hand cases (CA file, pinning, certinfo, revocation and client-certificate flags, a cipher
    list, an untrusted root, a name mismatch, credential and CA store reuse, the options Schannel
    lacks) give C's verbose output but for the debug lines of when the peer's data arrived.
98. **SSPI**: Kerberos, SPNEGO and Digest as C routes them on Windows. **Done.** On Windows a
    handle's security library (`Libraries.security`) is SSPI (`curl-sspi`, behind
    `curl_core::sspi::Sspi`) in GSS-API's place: SPNEGO by the Negotiate package without NTLM,
    HTTP Digest and SASL DIGEST-MD5 by WDigest, SASL GSSAPI and SOCKS5's GSS-API method by
    Kerberos, each with C's calls, flags and words (`lib/vauth/*_sspi.c`, `lib/socks_sspi.c`),
    in the ANSI or the Unicode build's text. `curl -V` and `curl_version_info` list SSPI, Kerberos and SPNEGO and no
    GSS-API, as every Windows C build. Digest's token is completed with the credentials'
    handle where SSPI asks, as C hands it. SSPI's buffers and handles are `curl-sspi`'s, which
    `curl-schannel` shares. C would bind Negotiate to Schannel's channel through
    `conn->sslContext`, which nothing in C sets: no bindings are passed. NTLM is not built
    (SCOPE.md), and `--ntlm` and `--proxy-ntlm` are refused as by a C build without it. Measured
    2026-11-05 on the guest, which is in no domain: the suite with CI's flags against the C build
    with OpenSSL and WinIDN (`C:\work\c-ossl-winidn`), with the same 72 tests skipped for SSPI
    on both legs, passes 1947 of 1962 on the Rust leg and 1949 of 1963 on C's; the Rust leg fails
    no test C's passes but the replaced 96 and 558. Eleven hand cases (`--negotiate` as the
    process's user, as a user and with `--fail`, `--proxy-negotiate`, `--digest` as a user and as
    the process's, `--proxy-digest`, `--anyauth`, `--socks5-gssapi` with and without a service,
    through `--socks5-hostname`, `--ntlm`) give the C build's exit codes, requests and trace;
    Microsoft's curl.exe 8.21.0 agrees but for sending NTLM's token in Negotiate, which it
    predates C's refusal of. Through `--socks5`, C's build resolves the origin with c-ares
    alongside the handshake and may fail on the name first (exit 6), as the Rust leg's threaded
    resolver does not. Measured 2026-11-05 against a Samba AD domain (`CURLTEST.LAN`, a VM on
    banana with Apache, Squid, Dovecot and Dante requiring Kerberos) with the guest joined:
    47 cases (`--negotiate` and `--proxy-negotiate` as the domain's logon and with given
    credentials, `--anyauth`, IMAP, POP3 and SMTP with `AUTH=GSSAPI`, with and without
    `--sasl-ir`, `--socks5-gssapi`, `--digest` with a domain account) give the same exit codes
    and traces on both Rust builds, at this step's last commit, as on C's Schannel and OpenSSL
    builds; Microsoft's curl.exe agrees on exit codes, and sends NTLM in Negotiate where no
    ticket is to be had. Every client
    stops `--socks5-gssapi` at Dante's grant of confidentiality ("protection not yet
    implemented"). WDigest with a domain account answers with the domain as its realm, whatever
    the server's, and its first call succeeds outright (`SEC_E_OK`): no live exchange reaches
    the completion call. The Digest and Kerberos decisions are also checked against a scripted
    SSPI.
    SASL GSSAPI is GSS-API's too where that is the security library (`krb5_gssapi.c`): the
    core makes C's decisions for both and only the library's calls differ. Measured 2026-11-05
    on banana against the same domain, C's GSS-API build from this tree beside the Rust debug
    build: 19 GSSAPI cases (IMAP, POP3 and SMTP with `AUTH=GSSAPI` or any mechanism, with
    and without `--sasl-ir`, an authorization identity, a wrong password, a user without a
    domain, no ticket cache, an expired ticket, a service name, `--delegation always` with a
    forwardable ticket, `--connect-to`, an address as the host) give the same exit codes and
    verbose output but for the tokens' bytes, and the same ticket's service and token length;
    POP3 and SMTP with `--sasl-ir` fail on both, as C steps its kept, already complete,
    context again once the token is too long to go first. No test in the suite logs in by SASL GSSAPI. The 84
    Digest, Negotiate and GSS-API tests that run on Linux, where the reshaped Digest and
    Negotiate paths are GSS-API's, pass on the Rust leg.
99. **WinIDN.** **Done**, a Windows build's default as in both oracles (`libidn2` asks for
    libidn2 instead): `IdnToAscii` and `IdnToUnicode` on the name read as UTF-8, in C's 255-unit
    buffers, `WinIDN` in the version string and no `libidn`. Against
    C's build with OpenSSL and WinIDN (`C:\work\c-ossl-winidn`): 763, 1034, 1035 and 1560 pass
    on both legs, and 165, 1448, 2046 and 2047, which `DISABLED` lists for the non-Unicode
    build, fail alike when forced; 64 hand cases, by config file and by argv, give the same
    bytes as C's, and the same results as Microsoft's curl.exe 8.21.0.
100. **WinLDAP.** **Done**: `lib/ldap.c`'s way over `wldap32` (`crates/curl-ldap/src/win.rs`),
     a session type of its own beside libldap's (`LocalSession`), C's own URL parser
     (`ldap::parse_url_low`), `ldap_sslinit` and `LDAP_OPT_SSL` for `ldaps:` with any
     certificate accepted under `-k`, and `ldap_win_bind`'s simple, SSPI and current-user binds;
     the ANSI calls, or in the Unicode build the wide ones, as C's `TCHAR` calls are; `ldap` and
     `ldaps` listed and `WinLDAP` in the version string. Against C's WinLDAP builds, 36 hand
     cases on a fake server (searches, the parser's errors, binds of each kind, `ldaps:` through
     stunnel) give the same output, exit code, binds and trace, ports, timings and TLS record
     sizes aside, ANSI (`C:\work\c-ossl-winidn`) and Unicode (`C:\work\c-unicode-winidn`),
     and 14 more with names outside ASCII in the URL, the login and the answer on the
     Unicode one; on the suite the Rust leg passes 1013, 445 and 3690, and fails no test C
     passes but 96, 558 and 1014 and FTP's intermittent ones.
101. **`ENABLE_UNICODE`**: wide argv, paths and environment, beside the ANSI build. **Done**
     (the `unicode` feature): `wmain`'s arguments, the program's path, the CA bundle's search
     and a directory's entries in UTF-8, names opened as UTF-8 through the UTF-16 calls, a name
     that is not UTF-8 refused as C refuses it; the environment stays in the ANSI code page, as
     C's `curl_getenv` reads it, and libidn2 is asked with `idn2_lookup_u8`. Against C's build
     with OpenSSL, WinIDN, WinLDAP and `ENABLE_UNICODE` (`C:\work\c-unicode-winidn`), the
     suite with CI's flags passes 2037 of 2050 on the Rust leg and 1954 of 1967 on C's; the
     Rust leg fails no test C's passes but 96, 558 and 1014, as the ANSI build does, and FTP's
     135 and 336, which fail now and then on the ANSI build too. 165, 1448, 2046, 2047, 1560
     and 3203's Unicode branch run and pass on both legs, and with WinIDN (`C:\work\c-unicode-winidn`)
     all but 165, which `DISABLED` lists for WinIDN. Hand cases (arguments, `-o`, `-T`, `-K`,
     `--cacert`, cookie jars, `CURL_HOME` and the proxy variables, a `file://` listing, the
     console) give C's bytes but for `--remove-on-error`, which DIVERGENCE.md records.
     Microsoft's curl.exe 8.21.0 agrees on names, `-K`, the environment and the console; it
     lists no `file://` directory and reads no `.curlrc` beside a copy of itself.
102. **The curl.se build's set**: LibreSSL (with ngtcp2 over it) and the native CA store
     (`CURLSSLOPT_NATIVE_CA`). **Done**; libssh2 is milestone 10's. `cfg(libressl)` takes C's
     `LIBRESSL_VERSION_NUMBER` branches, its `TlsSupport` is OpenSSL's but for the signature
     algorithms, HTTP/3 goes over ngtcp2's LibreSSL crypto, and Windows' ROOT and CA stores are
     read in as C reads them. The `native-ca` feature is `CURL_CA_NATIVE`: OpenSSL's
     `CaDefaults` make the system's store the default, and `NativeCA` is claimed. The C leg is
     this tree built with CMake over vcpkg's LibreSSL 4.4.0 (`C:\vcpkg-lsl`, its `openssl` port
     an empty one depending on `libressl`), with `CURL_CA_NATIVE`, libssh2, libidn2 and the
     threaded resolver (`C:\work\c-libressl`); the Rust leg has `native-ca`, `libidn2` and the
     threaded resolver. Measured 2026-11-05, the suite with CI's flags passes 2031 of 2045 on
     the Rust leg and 1918 of 1959 on C's; the Rust leg fails no test C's passes but 96, 558
     and 1014, as the other builds do, and the intermittent FTP 2307. `curl -V` lists curl.se's
     8.23.0 features, and its versions but for
     libssh2 and, with `libidn2` asked for, WinIDN. By hand against both legs, the same text
     and trace for https://curl.se/ over TLS and HTTP/3, the system's stores (with the suite's
     CA added to them and without), eleven combinations of the CA options, `--sigalgs` and
     `--engine list`, a peer that closes or resets in the handshake, engine and provider
     certificate types, TLS 1.2 resumption and the TLS 1.2 key log. curl-openssl's unit tests
     pass over LibreSSL, and its peer tests on the guest, 87 of 87 run over LibreSSL and 89 of
     89 over OpenSSL. Where the library or Windows answers otherwise than OpenSSL 3 on Linux,
     each expects what C's build there says, checked with `curl.exe` on both legs against the
     same servers. The blob, channel binding and failures planted below the socket follow C's
     branch by reading; C's SSPI build never asks for a channel binding. Not built: over
     LibreSSL, the Ed25519 server certificate and the peer without a certificate, neither of
     which the test's server can be over LibreSSL; on Windows, the engine compiled by `cc`.
     The shim's unit tests pass on the guest, 205 of 205 run over LibreSSL and over OpenSSL;
     over LibreSSL six expect what C's build there does, checked with a program linked against
     it: no engines, `OPENSSL_CONF` not read, a raw call's TLS 1.3 records not traced, no TLS
     1.3 session kept, and no retried verify.

## Milestone 10: the other backends

Status: **done**, but for quictls (step 103) and what step 112 leaves. The backends C builds
with that the rewrite did not bind, each behind
its category's interface and scored on a C leg built with it, on Linux and, where C supports
it there, Windows.

103. **TLS**: GnuTLS, wolfSSL, mbedTLS, Rustls; the OpenSSL forks C supports (BoringSSL,
     AWS-LC, LibreSSL, quictls) as variants of the OpenSSL backend. **Done** but for quictls.
     GnuTLS is **done**: `curl-gnutls` behind the core's TLS seam as `lib/vtls/gtls.c` drives
     it, chosen by the `gnutls` feature in place of `openssl`, with Ed25519 from its nettle and
     HTTP/3 over ngtcp2's GnuTLS crypto (104). Scored with `score.py --gnutls` against C's
     GnuTLS build (`baseline.py --gnutls`, `build/c-gnutls`, with HTTP/3 and without the HTTP/3
     proxy): measured 2026-11-07, runtests.pl passes all 1982 tests C's passes and pytest all
     799, the h3 cases and the 7 of early data among them; 3706 and the 51 cases of
     `test_17_09_ssl_min_max`, refused by the system's crypto policy, fail on both. `curl -V` is
     C's, and what the tool says of the options GnuTLS lacks is C's
     tool's. The session's logic is tested through a scripted fake of the library; every
     mutant of it is caught, or excluded in `.cargo/mutants.toml` with why. mbedTLS is
     **done** too: `curl-mbedtls` as `lib/vtls/mbedtls.c` drives it, chosen by the `mbedtls`
     feature, with neither HTTP/3 nor message signatures, as C's mbedTLS build. Scored with
     `score.py --mbedtls` against C's mbedTLS build (`baseline.py --mbedtls`,
     `build/c-mbedtls`): measured 2026-11-07, runtests.pl passes all 1955 tests C's passes
     and pytest all 749; 3706 fails on both, with the same message. Its session's logic is
     tested through a scripted fake of the library, and `lib/vtls/cipher_suite.c`'s table by
     unit3205. wolfSSL is **done** too: `curl-wolfssl` as `lib/vtls/wolfssl.c` drives it,
     chosen by the `wolfssl` feature, with Ed25519 from its wolfCrypt and HTTP/3 over ngtcp2's
     wolfSSL crypto (104), over the wolfSSL `inventory/measure/deps.py` builds at the version
     and with the flags curl's CI uses (5.9.4, `--enable-all`). Scored with `score.py
     --wolfssl` against C's wolfSSL build (`baseline.py --wolfssl`, `build/c-wolfssl`, with
     HTTP/3 and without the HTTP/3 proxy): measured 2026-11-07, runtests.pl passes all 1979
     tests C's passes and pytest all 906, the h3 cases and the h3 early-data cases among them;
     3706 fails on both. `curl -V` is C's. Encrypted Client Hello is step 112. Its session's logic is tested through a scripted fake of the library. Rustls is
     **done** too: `curl-rustls` as `lib/vtls/rustls.c` drives rustls-ffi, made of the rustls
     crate itself at the version rustls-ffi 0.15.5 pins (no rustls-ffi, no unsafe code), chosen
     by the `rustls` feature, with neither HTTP/3 nor message signatures, as C's Rustls build.
     Scored with `score.py --rustls` against C's build over rustls-ffi (`baseline.py --rustls`,
     `build/c-rustls`): measured 2026-11-07, runtests.pl passes all 1949 tests C's passes;
     pytest passes 645 of the 701 C's passes, the other 56 the libtest clients that call
     rustls-ffi on `CURLINFO_TLS_SSL_PTR`'s `internals`, NULL here (`DIVERGENCE.md`), which
     abort at that call, so what they go on to check (parallel and serial downloads, resumes,
     aborts, connection limits, shutdown, session reuse) is unchecked on this leg; 3706
     fails on both, with the same message. `curl -V` is C's. Its session's logic is tested
     through a scripted fake of the library and against a rustls server. LibreSSL is a
     variant of the OpenSSL backend already (102). AWS-LC and BoringSSL are **done** as
     variants of it: curl-openssl over the fork openssl-sys finds (`OPENSSL_DIR`, linked
     statically), detected from the fork's headers, each branch of `lib/vtls/openssl.c` and
     `lib/vquic` C's, with HTTP/3 and its proxy over ngtcp2's BoringSSL crypto (104), at the
     versions curl's CI pins (5.11.0, 0.20260929.0). Scored with `score.py --awslc` and
     `--boringssl` against C's builds over them (`baseline.py --awslc`, `--boringssl`):
     measured 2026-11-07, runtests.pl passes all 1936 tests C's passes on both, and pytest all
     851 over AWS-LC and all 788 over BoringSSL, the h3 cases among them; 582 and the 24 TLS
     1.0 and 1.1 cases of `test_17_09_ssl_min_max` fail on both. `curl -V` is C's
     (`AWS-LC/5.11.0`, `BoringSSL`). Left: quictls, which C still names apart
     (`OSSL_PACKAGE`, ngtcp2's quictls crypto) but curl's CI no longer builds.
104. **QUIC**: quiche, and ngtcp2 over the TLS backends it has crypto for. **Done.**
     The QUIC TLS setup is a seam, as `lib/vquic/vquic-tls.c`'s: each TLS backend makes its
     QUIC session, the QUIC library's setup called on its context or session where C calls it,
     and curl-ngtcp2, built for one TLS library, links that library's `ngtcp2_crypto_*`
     (`deps.py` builds ngtcp2 with the OpenSSL, GnuTLS and wolfSSL crypto). GnuTLS is
     **done**: HTTP/3 over `ngtcp2_crypto_gnutls`, scored as 103 says; the HTTP/3 proxy is
     OpenSSL's alone, as in C's CMake. wolfSSL is **done** too: HTTP/3 over
     `ngtcp2_crypto_wolfssl`, scored as 103 says. AWS-LC and BoringSSL are **done**: HTTP/3
     and its proxy over `ngtcp2_crypto_boringssl`, from an ngtcp2 `deps.py` builds for each
     fork, scored as 103 says. quiche is **done**: `curl-quiche`, the `quiche` feature in
     `openssl`'s place, HTTP/3 over quiche's Rust API with the OpenSSL backend's session handed
     to it, over the one BoringSSL quiche's build makes, no HTTP/3 proxy, as C's CMake has it.
     Scored with `score.py --quiche` against C's build with quiche (`baseline.py --quiche`):
     measured 2026-11-07, runtests.pl passes all 1994 tests C's passes, and pytest all 796, the
     h3 cases among them; 1275 and the 24 TLS 1.0 and 1.1 cases of `test_17_09_ssl_min_max`
     fail on both. `curl -V` is C's (`BoringSSL`, `quiche/0.30.0`). The binding is tested
     against a quiche server of the test's own (`crates/curl-quiche/tests/peer.rs`), and the
     core's quiche branches through the fake library: every mutant of `curl-quiche`, and of the
     core's QUIC connection, is caught, or excluded in `.cargo/mutants.toml` with why it changes
     nothing observable.
105. **SSH**: libssh2. **Done**: `curl-libssh2` behind the
     core's `ssh2` traits, `proto/ssh/libssh2.rs` as `lib/vssh/libssh2.c`'s state machine,
     chosen by the `libssh2` feature in place of `libssh` (the default); scored with
     `score.py --libssh2` against the reference build: every SCP and SFTP test, 3500, 3990
     and 3991 with them, passes as on C, and what each traces of SSH matches C's (1725's
     `Applied default protocol` and 2004's progress meter after its TFTP transfer differ on the
     libssh leg too: the URL's and the tool's, not SSH's). SSH through an HTTPS proxy reads
     and writes the proxy's TLS, as C's does through libssh2's callbacks: 3712 on both legs,
     its disconnect sent through the TLS before the session is freed. Measured 2026-11-07 on
     x86_64 Linux: runtests.pl passes all 1988 tests the reference passes
     (`inventory/baseline.json`), and pytest all 917 cases that ran; the 25 HTTP/3 proxy cases
     (`test_60`) were skipped on both legs there, for want of h2o. On Windows, measured
     2026-11-07 on the guest: runtests.pl's 61 SCP and SFTP tests pass on both legs against C's
     build with OpenSSL, c-ares and libssh2 (`C:\work\c-openssl`), the Rust built with the same
     three, and against C's Schannel build (`C:\work\c-schannel`), the Rust built with
     Schannel, c-ares and libssh2. The state machine is tested through a scripted fake of the
     library: every mutant of it is caught, or excluded in `.cargo/mutants.toml` with why it
     changes nothing observable.
106. **GSS-API**: GNU GSS beside MIT krb5, as C's build can choose. **Done.** `curl-gssapi`'s
     `gnu-gss` feature (C's `HAVE_GSSGNU`) links GNU GSS over Shishi from `build/deps/gnugss`
     (`deps.py --gnugss`): `curl -V` names `libgss/` and `gss.h`'s version, SPNEGO's mechanisms
     are not narrowed (no `gss_set_neg_mechs`), and delegation by policy is left out and warned of
     at each step (no `GSS_C_DELEG_POLICY_FLAG`), as in C. The binding is checked against the
     header C includes (`csrc/layout.c`). Scored with `score.py --gnugss` against C's GNU GSS
     build (`baseline.py --gnugss`, `build/c-gnugss`): measured 2026-11-07, runtests.pl passes
     all 1994 tests C's passes and pytest all 917, as the MIT krb5 build with libssh2 does against
     the reference (`score.py --libssh2`). Heimdal is not C's: this tree's FindGSS
     refuses it ("MIT, GNU or Apple GSS is required"), and so does the build script.

112. **Encrypted Client Hello**, on the backends C has it on that the rewrite binds: wolfSSL,
     Rustls, and AWS-LC and BoringSSL as variants of the OpenSSL backend (`lib/vtls/vtls.c`'s
     ECH, `setopt_ech`, and each backend's: `wssl_init_ech`, `init_config_builder_ech`,
     `ossl_init_ech`). `CURLOPT_ECH` and the tool's `--ech` (`false`, `grease`, `true`, `hard`,
     `ecl:`, `pn:`), refused where the library has no ECH; `curl -V`'s `ECH`; the three settings
     in connection reuse; an origin's ECH configurations from its HTTPS record, the handshake
     waiting for the record where ECH needs it; what each backend offers, its GREASE, the
     fallback of `true` against `hard`, its retry configurations, its `ECH:` lines and its
     errors. Scored on the wolfSSL, Rustls, AWS-LC and BoringSSL legs (103) with C's built with
     `USE_ECH`, as curl's CI builds them, and its pytest cases over an nghttpx serving ECH.
     **Done** over TCP. Scored on banana 2026-11-07: the Rust leg fails no runtests or pytest
     case the C leg passes on any of the four but those listed elsewhere (96 and 558 replaced;
     Rustls's 56 libtest cases, DIVERGENCE.md); 2117, 4000 and 4001 pass on all four legs, and
     test_23_ech's 14 cases that need no OpenSSL of its own run on both legs of each, failing on
     both where C's do (wolfSSL's 23_06, refused by the library with -425; Rustls's 23_03, the
     outer hello's certificate not for the public name). A setup no HTTPS connect filter heads
     (`wss`, `--no-alpn`) asks for the record as its TLS is added, as C's
     `Curl_cf_ssl_insert_after` does, too late for the session, which C's does not wait for
     either. Over QUIC, an attempt made once the origin's HTTPS record is known offers the
     record's list: measured 2026-11-07, with the record known from an earlier transfer, the
     good, bad and missing configurations of an ECH h3 case over nghttpx end as C's do on the
     AWS-LC, BoringSSL and wolfSSL legs. A QUIC attempt made while the record is still coming
     holds its connected socket until it comes ("need HTTPS-RR, delaying connect"), as C's
     filters delay their connect: measured 2026-11-08, test_23_ech's 23_08 (the record 0.2 s
     late over c-ares: good, bad, none and never, `true` and `hard`) ends as C's does on the
     AWS-LC, BoringSSL and wolfSSL legs (0, 60, 0/35, 28), the traces the same but for when
     the handshake's datagrams are read. **Left:** the origin's QUIC through a CONNECT-UDP
     tunnel asks for no record and tries ECH with no list, where C's
     `Curl_cf_quic_insert_after` asks for it and its filter waits, as C's code reads: not
     reproduced. Over DoH, the record's probe
     still under way as the chain connects is reaped later, where C ends it as the record's
     filter connects (its `multi_done` with `premature=1`, then `[DoH] probe done`); and a TLS
     handshake done in the call its record's filter is put in (early data) would, as C's code
     reads, leave C's filter unconnected in the chain, where the rewrite's connects: not
     reproduced.

macOS has its own: Apple SecTrust (verification beside OpenSSL or GnuTLS), AppleIDN, and the
experimental Apple fast UDP. They go with the macOS port.

## Milestone 11: macOS

Status: **done**; Apple fast UDP, experimental in C, is not built, nor is SecTrust beside
GnuTLS (C's `gtls.c` with `USE_APPLE_SECTRUST`): `apple-sectrust` verifies beside OpenSSL
alone. The library, the shim and
the tool on aarch64-apple-darwin, scored on
the suite against C's build from this tree with the Linux reference's options (`alface`,
`~/work/c-ref`: 2082 of 2082). The curl macOS ships (8.7.1, SecureTransport and LibreSSL 3.3.6)
cannot be built from this tree, which dropped SecureTransport and needs LibreSSL 3.4.1: it is a
behaviour oracle only.

107. **The C ABI on aarch64-apple-darwin**, a third target for `gen/ffi.py`. **Done.**
108. **`curl-os` on macOS**, along C's Apple paths (sockets, waker, random, errno, xattr, argv).
     **Done.**
109. **`curl-core`, the tool and the shim on macOS**, the C libraries linked. **Done.**
     runtests on the Mac, measured 2026-11-13 with libssh2 as C's build has it: 2101 of 2103
     against C's 2103 of 2103, the two failures 96 and 558, which are replaced.
110. **LDAP through `lib/ldap.c`'s path**: macOS's OpenLDAP 2.4 has no `ldap_init_fd`, so C's
     build takes the code WinLDAP takes; one port for both. **Done** on macOS
     (`Local`, a second LDAP library kind), WinLDAP since (step 100).
111. **Apple SecTrust and AppleIDN**, compared against the shipped curl. **Done**
     (`apple-sectrust`, `apple-idn`): runtests against C's build with both on (`~/work/c-apple`,
     2102 of 2102, measured 2026-11-13), the same failures as the plain build (96, 558).
