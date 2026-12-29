# Design of the rewrite

The architectural decisions that every stage builds on. `CLAUDE.md` holds the principles and
`SCOPE.md` what is covered; this file says how the code is shaped to honour them. It records
decisions, not implementation details: those live beside the code.

## Crates

| Crate | Role | Unsafe |
|---|---|---|
| `curl-core` | The Rust API: handles, protocols, caches, the transfer engine. | forbidden |
| `curl-sys-abi` | The C ABI over `curl-core`, built as `libcurl.so.4`. | yes: it is the shim |
| `curl-tool` | The `curl` binary, written against the Rust API, not the C ABI. | forbidden |
| `curl-backends` | The build's C libraries, chosen once by its features (one TLS library with the QUIC library and crypto that go with it, one SSH library, the resolver, IDN and GSS-API), and the core's `Libraries` made of them; the shim's and the tool's features pass through to its. | forbidden |
| `curl-alloc` | Fallible allocation; the debug build's memory tracker. | in named modules |
| `curl-os` | Operating-system interfaces: the command line, the environment, the terminal, error texts, the user database, random bytes, files, sockets, polling and the system's resolver. | in named modules |
| `curl-tls-native` | `TlsNative<'a>` and `TlsKind`, re-exported by `curl_core::tls`: a TLS library's own objects, tagged with the library that made them and borrowed from what keeps them alive; and `Published`/`Watch`, the cell a session's owner publishes them in for readers that cannot borrow it, emptied before the session drops. | in the declarations alone: claiming the objects are a named library's is unsafe (`TlsNative::new`), as a QUIC library casts them on its word, and the cell's pointers are declared `Send`, as nothing in Rust looks through them |
| `curl-psl` | libpsl's public suffix list, behind `curl_core::psl::SuffixLibrary`. | yes: it is a binding |
| `curl-zlib` | zlib's inflate, behind `curl_core::coding::Decoder`. | yes: it is a binding |
| `curl-brotli` | brotli's decoder, behind `curl_core::coding::Decoder`. | yes: it is a binding |
| `curl-zstd` | zstd's decoder, behind `curl_core::coding::Decoder`. | yes: it is a binding |
| `curl-openssl` | OpenSSL: the TLS library behind `curl_core::tls`, and Ed25519 for HTTP signatures, behind `curl_core::libraries::Ed25519`. | yes: it is a binding |
| `curl-schannel` | Schannel (Windows): the TLS library behind `curl_core::tls` a build takes in OpenSSL's place, through SSPI and CryptoAPI. | yes: it is a binding |
| `curl-gnutls` | GnuTLS: the TLS library behind `curl_core::tls` a build takes in OpenSSL's place, and Ed25519 for HTTP signatures from its nettle. | in `sys.rs`, `gnutls.rs` and `sign.rs`; the session's logic is safe code over the `Gnutls` trait `gnutls.rs` implements |
| `curl-mbedtls` | mbedTLS: the TLS library behind `curl_core::tls` a build takes in OpenSSL's place. | in `sys.rs` and `mbedtls.rs`; the session's logic is safe code over the `Mbedtls` trait `mbedtls.rs` implements |
| `curl-wolfssl` | wolfSSL: the TLS library behind `curl_core::tls` a build takes in OpenSSL's place, and Ed25519 for HTTP signatures from its wolfCrypt. | in `sys.rs`, `wolfssl.rs` and `sign.rs`; the session's logic is safe code over the `Wolfssl` trait `wolfssl.rs` implements |
| `curl-rustls` | Rustls: the TLS library behind `curl_core::tls` a build takes in OpenSSL's place, the rustls crate called as rustls-ffi calls it. | no: the rustls crate is Rust |
| `curl-nghttp2` | nghttp2's HTTP/2 session, behind `curl_core::http2::Http2`. | yes: it is a binding |
| `curl-ngtcp2` | ngtcp2 and nghttp3: QUIC and HTTP/3, behind `curl_core::http3::Http3`. | yes: it is a binding |
| `curl-quiche` | quiche: QUIC and HTTP/3 behind `curl_core::http3::Http3`, a build's in ngtcp2's place over the OpenSSL backend's BoringSSL. | in `tls.rs`, the one call of quiche's C API that hands it the session's SSL; the rest is quiche's Rust API |
| `curl-libssh` | libssh's SCP and SFTP, behind `curl_core::ssh`'s traits. | yes: it is a binding |
| `curl-libssh2` | libssh2's SCP and SFTP, behind `curl_core::ssh2`'s traits: the SSH library a build with the `libssh2` feature takes in libssh's place. | yes: it is a binding |
| `curl-ldap` | OpenLDAP's libldap, behind `curl_core::ldap`'s traits. | yes: it is a binding |
| `curl-idn2` | libidn2's host names, behind `curl_core::idn::Idn`. | yes: it is a binding |
| `curl-ares` | c-ares's resolves, behind `curl_core::conn::io::DnsLibrary`. | yes: it is a binding |
| `curl-gssapi` | MIT krb5's GSS-API, behind `curl_core::gss::Gss`; with `debug-hooks`, the debug build's stub for the tests (`CURL_STUB_GSS_CREDS`). Not on Windows, where SSPI takes its place. | in `sys.rs` |
| `curl-sspi` | Windows' SSPI for authentication, behind `curl_core::sspi::Sspi`: Kerberos, SPNEGO and Digest as C's Windows build makes them; and SSPI's buffers and handles, which `curl-schannel` shares. | in `sys.rs` and `handle.rs` |
| `curl-fuzz` | The fuzzed transfers and what they promise, over `curl-core`'s test doubles; empty without its `test-util` feature. Run by `fuzz/`, a workspace of its own. | forbidden |

Code that must talk to C or to the OS gets its own crate, never a module of `curl-core`:
- one crate per bound C library (OpenSSL, nghttp2, ngtcp2, libssh, c-ares and the rest);
- one crate for sockets, polling and other OS interfaces (`curl-os`, over `libc` on Unix and
  `windows-sys` on Windows), with Linux first and other platforms behind the same API. It exposes safe functions; `curl-core` adapts
  them to its own traits;
- one crate for allocation: the fallible constructors std lacks on stable (see
  [Allocation failure](#allocation-failure)) and the debug build's memory tracker (see
  [Debug hooks](#debug-hooks)).

That keeps `#![forbid(unsafe_code)]` on `curl-core` true for the whole project. The workspace
denies `unsafe_code`, and each module allowed to use it opts in by name and is listed in
`CLAUDE.md`.

Each backend category is a trait in `curl-core`. The crate binding the C library implements
it, and a Rust crate may implement the same trait. Selection happens at build time through
Cargo features, and at run time where the C ABI allows it (`curl_global_sslset`).

TLS is the pair `curl_core::tls::TlsBackend` (a client session from a configuration and a
peer) and `TlsSession` (one connection's handshake, records and shutdown, over the layer
below), which the core's own layer drives; the core names no TLS library's types, and the
application's hands on the library (`CURLOPT_SSL_CTX_FUNCTION`, `CURLINFO_TLS_SSL_PTR`) reach it
as an opaque `TlsNative<'a>`, borrowed from what reaches it, the untyped context and session
objects the backend hands out, which
the shim passes on as C's `SSL_CTX *` and `SSL *`, tagged with the kind of library that made
them (`TlsKind`), which a QUIC library checks before its crypto reads them. Tagging them with a
named library is unsafe (`TlsNative::new`), done in the backend's unsafe module that made them;
the objects of no library a QUIC library reads are `TlsNative::other`'s. A build has one backend, chosen by
`curl-backends`' Cargo features, which exclude each other and which the shim's and the tool's
pass through: `openssl` (the default, the reference
build's: OpenSSL 3.0 or later, the system's library, linked as the reference links it, never
openssl-sys's `vendored` copy, checked at build and at init; or, as C builds the same backend
over them, LibreSSL, or AWS-LC or BoringSSL as `deps.py` builds them, named by openssl-sys's
`OPENSSL_DIR` and linked statically, each detected from its own headers and its branches C's;
`quiche` in `openssl`'s place is the same backend over the BoringSSL quiche's build makes, with
HTTP/3 from quiche instead of ngtcp2 and no HTTP/3 proxy, as C's CMake has it), `gnutls` (GnuTLS 3.6.5 or later,
the system's, with HTTP/3 over ngtcp2's GnuTLS crypto but not the HTTP/3 proxy, C's OpenSSL's
alone), `mbedtls` (mbedTLS 3.2 or later, before 4.0, the system's, with
neither HTTP/3 nor message signatures), `wolfssl` (wolfSSL 5.0 or later, the copy
`inventory/measure/deps.py` builds as curl's CI does, linked statically, with HTTP/3 over
ngtcp2's wolfSSL crypto but not the HTTP/3 proxy), `rustls` (the rustls crate at the version
the rustls-ffi release C is measured with pins, over aws-lc-rs, with neither HTTP/3 nor message
signatures) or `schannel` (Windows). The CA
default is the one CMake detects at build time, kept as static strings. How a backend takes the
system's store is declared beside it (`CaDefaults::system`): only where asked
(`CURLSSLOPT_NATIVE_CA`), also where a transfer names no CA (the `native-ca` feature, C's
`CURL_CA_NATIVE`, and Apple's SecTrust), or as its own (Schannel). The core's default and the
tool's reading of the CA environment both follow that one answer. `curl_global_sslset` knows
only the one built.

What a backend can do past the handshake is its own declaration, `TlsBackend::support`, a
`TlsSupport` of one named `bool` per capability C's backends declare (`SSLSUPP_*`, the stapled
status, engines) and no default, so a capability added is a compile error in every backend until
it says yes or no. No list of what a library lacks lives anywhere else. The option asking for a
capability is refused where it enters: the shim's `curl_easy_setopt` maps each `CURLOPT_*` to
the capability C checks it against and refuses it with `CURLE_NOT_BUILT_IN` before reading the
value; the tool asks the same declaration where C's tool sees libcurl's refusal, passing the
option over (and leaving it out of `--libcurl`'s program) or warning as C's does. Making such a
setting unrepresentable to a Rust caller is not feasible: the library is a run-time `dyn` in
`Libraries`, and the option groups are plain public fields, so it would need the option types
generic over the library, which the C ABI's run-time option numbers could not use; nor would a
setter that checks hold, as a handle's libraries may be set after its options. A Rust caller
that sets a field the library lacks, to anything but its default, has the transfer fail with
`NotBuiltIn` as it starts, before it resolves or connects and whatever its URL, as C's
transfer never gets the option: one check (`TlsSupport::asked_by` against the handle's
library, or `TlsSupport::NONE` without one) covers every connection the transfer makes or
reuses, STARTTLS and QUIC included. An HTTPS proxy is refused, as C's `parse_proxy` refuses it,
where the library cannot speak to one or there is none (every TLS library bound here can). The
features `curl_version_info` and `curl -V` list follow the same declaration where C's depend on
the TLS library: ECH is listed where the library has it (`version_with_tls`, C's
`ech_present`).

## The release link

The release profile is one codegen unit, optimised whole (`lto = "fat"`), with panics
aborting. On Linux the release links of libcurl and of the tool also lay their hot functions
out first in `.text`, so that a transfer's code shares fewer instruction-cache lines with
cold code: our hot code per request is larger than C's, and on a core with a large L1i
(aarch64) the misses that adds cost request rates more than the order does nothing.

- **The lists name functions as code does, not as the linker does.** `hot.order` in
  curl-sys-abi and curl-tool holds demangled paths without crate hashes, generic arguments
  included (`<curl_core::conn::pool::Pool>::close_idle`); mangled names change with the
  toolchain, the features and the profile, and a list of them would go stale silently.
  `inventory/measure/order.py` writes them from callgrind runs of the scorecard's traffic.
- **They are resolved at the link, against the link's own objects.** `.cargo/config.toml`
  names `.cargo/link/cc` as the Linux linker: the system's `cc`, untouched, unless the build
  script marked the link (release, the library or the `curl` binary). For a marked link,
  `hot_order.py` asks the linker the link runs for its version and passes it the listed
  functions it finds: GNU ld 2.43 and later `--section-ordering-file` (each function is its own
  section), LLD `--symbol-ordering-file`. Neither mold, gold nor an older GNU ld has such an
  option.
- **ngtcp2 follows the hot functions whole** (`BESIDE` in `hot_order.py`), where it is linked
  in: HTTP/3 goes back and forth between the two for every packet, and an Apple M1 runs that
  slower the further apart they are, a tenth slower at the 3.5 MB the linker left between them.
  On that machine it shows only with the program mapped near its shared libraries
  (`inventory/perf.md` says what their distance costs).
- **Failing to order is loud, not fatal.** An unsupported linker, or a configured linker
  other than the wrapper, warns in cargo's output and the build goes on unordered; a list of
  which under 80% resolves warns that it is stale, and what does resolve is still laid out
  first. `inventory/measure/perf.py` fails a measurement whose artefacts do not start with
  the list.
- macOS (ld64's `-order_file`) and Windows (`/ORDER`) link unordered.

## Execution model

- **The application drives the I/O.** `curl_multi_socket_action` and the socket and timer
  callbacks hand the event loop to the application, so the core cannot own one.
- **No async runtime and no threads of our own** beyond those the C library uses for the same
  job. The application's threads are its own: a handle is `Send` and moves to whichever runs its
  next transfer, its handlers `Send + Sync` because copies of it share them; a share is `Sync`;
  a multi is used by one thread at a time.
- **Parsers are sans-IO; drivers do I/O only through a connection.** A protocol's parsers and
  renderers (`proto/http1/`) consume bytes and the current time and produce bytes and events,
  with no I/O. Its driver (`proto/http.rs`) sends and receives through the leased `Conn` only,
  never a socket, and reports what it waits for next; only the multi loop and the pool touch
  a connection's sockets. A protocol may own a socket that is its nature rather than a
  connection's, FTP's listener or TFTP's datagrams, through `conn::io::Socket`.
- **`curl_easy_perform` runs a private multi loop**, as in C.
- **Protocols are testable without a network.** Unit tests feed bytes and a clock, with no
  sockets and no sleeps.
- **A connection is a stack of filters.** TCP, then a proxy tunnel, then TLS, then HTTP/2, each
  with the same pull interface: a layer reads from and writes to the one below it, and only the
  socket at the bottom touches the operating system. This is the C tree's `cfilters` model, and
  it keeps the combinations orthogonal.
- **A TLS backend is driven as C drives it.** The OpenSSL layer gets a custom BIO method over the
  layer below, as `lib/vtls/openssl.c` does, so the `SSL *` and `SSL_CTX *` an application is
  handed look the same as C's. A more efficient arrangement can come later as an opt-in.
- **Time is the system's clock, injected only by tests**: the drive reads it before each step
  and everything below receives that `now` as an argument. A normal build has no clock to
  choose, as C has none; under `test-util` a multi takes a `ManualClock`, so timeouts are
  deterministic under test, and the multis sharing one share read one clock.
- **A multi is one of C's two kinds, named whole.** `MultiKind::Application`
  (`curl_multi_init`'s) or `MultiKind::HandleOwn` (`curl_easy_perform`'s) decides together
  its transfer table's rows, its resolver's threads, the TLS peers it keeps and whether it is a
  handle's own; a caller says only the kind and where its ids start. Its network is the
  system's: a multi or a share made outside `test-util` has no network to choose, and under it
  a test gives its own, as it gives its clock.
- **Callbacks fire when C fires them.** The timer callback runs inside `add`, `remove` and
  `pause`; the socket callback inside `remove` and `pause`, including a pause made from a write
  callback; each transfer's pollset is assessed right after it runs. Ordering the application
  can observe is part of the ABI.

## The transfer engine

- **A transfer's state is one enum.** The lease on its connection lives only inside the variants
  that hold a connection, and only the step that finishes a request releases it, after the
  protocol is done and the output flushed. `Completed` has one way in, which `remove` uses too.
  C's `data->conn`, `conn->attached_xfers`, the multi's set memberships and `state.done` are all
  read off the variant instead of being kept in step.
- **A request's two directions are states, not flags.** Sending is head, waiting for
  `100-continue`, body, done or aborted; receiving is head, body or done. How the body is framed
  (length, chunked, until close) is decided once when the headers end.
- **Time limits have one owner.** The options hold the limits, read as each check asks
  (`TimeLimits`, never kept apart from them, as C's `Curl_timeleft_ms` reads `data->set`);
  `Deadlines` holds the armed timers, and the report's `Timings` the start instants (`Starts`)
  the limits are judged from; both the wake-up and the "is it late" check are computed from them, and the timer queue is an
  index over it with one entry per transfer, reserved when the transfer is added. C's two anchors
  for the total timeout (the wake-up from the current request, lateness from the whole
  operation) are kept until a test on the C build shows the difference is a bug.
- **A connection's identity is a `Route`, fixed when it is created.** Reuse means the routes are
  equal, plus the deliberate allowances C makes (a TLS connection serving the plain scheme,
  multiplexing limits). A setting added to the route joins the comparison by construction, and
  nothing is written onto a pooled connection when it is reused. A transfer's route wants TLS
  without copying its settings: they are compared where the handle holds them, and copied into
  the identity a connection keeps only when one is made (as C's shallow
  `Curl_ssl_filter_config_tmp_init` and deep `Curl_ssl_conn_config_init`).
- **The pool owns the idle connections and issues leases; a lease owns its busy one,** unless
  the connection multiplexes: then it stays in its pool place, and each lease is a key to it
  (a stream), the stepping transfer moving the connection out for its step. A
  connection is connecting or open under one id that survives its handshake, and closing in
  its multi's shutdown set, which owns it, under that set's own; setup is a
  pipeline of stages (resolve, race the addresses, proxy, TLS), each owning what the one before
  produced. Operations that need a handshaken connection exist only on an open one. The lease
  names the pool it came from, and goes back only there.
- **Pause is one value per direction.** Receiving is running, stopped by `curl_easy_pause` (the
  current buffer still finishes) or held by a callback's pause (output is held at once); sending
  is running or paused. A multiplexed connection delivers a sibling stream's data at once, as
  C does; a paused sibling's bytes wait in its own pipeline's paused output.
- **No engine borrow is live across a call-out** except values moved out of their homes for its
  duration (the stepping transfer's state, the multi's receive buffer lent to a read, a multiplexed
  connection the stepping transfer has out of its pool place), so a callback's
  context can reach every other transfer without aliasing. An option is never one of them: a
  callback may read and set the options, and must find them where they are. **A value out of
  its home is a type, never a stand-in**: its home is a `Lent<T>`, which reads as absent while
  the value is out and is taken only by a use that puts it back on every path, so what
  reaches the home meanwhile finds nothing, not a valid-looking empty value it would act on.
- **Reads are capped at the response's remaining size** on connections that are not
  multiplexed, as C caps them, keeping traces and reuse decisions identical; the cap goes only
  if both legs agree without it.
- **A protocol is reported in `curl -V` as soon as its basic transfer works.** Tests that need
  it then fail instead of skipping, which is the honest state.

## Variadic C functions

The `...` and `va_list` functions (`curl_easy_setopt`, the `curl_m*printf` family) read their
arguments in the shim with `core::ffi::VaList`, after a safe parse has typed every argument.
Stable Rust cannot read a `long double`. A format with `%L` conversions therefore has its
arguments read by a small C helper (`csrc/va_fetch.c`), unless the shim is built with its
`nightly` feature, which reads them as `f128` on aarch64.

## Ownership and lifetimes

- **The multi handle owns the live state.** It holds the transfers, connections, the
  connection pool, the timers and, unless shared, the DNS cache. Ids are handed out as C hands
  out its transfer ids (the next free row after the last one used, with C's growth policy), so
  message and processing order match C's under add and remove churn.
- **Cross-references are generational keys, never pointers or references.** A `TransferId`
  or `ConnId` names an arena slot. Looking up a slot that has been freed and reused fails by
  itself, so a stale id is an error at the lookup instead of a use-after-free.
- **Work a backend does for one waiter is an object the waiter owns, not an id.** A resolve
  that answers later, from the network's resolver, a resolver library or DoH, is handed out as
  a value holding what it shares with its backend; dropped on any path, it takes itself out
  there. No teardown has a cancel to remember, and none needs the backend at hand.
- **An easy handle is configuration plus at most one running transfer.** The C `CURL *` mixes
  the options, the in-flight state and the results of the last transfer. In Rust:
  - `Easy` owns the options;
  - `Multi::add` takes the `Easy` by value and `remove` hands it back; `Easy::perform` moves
    itself into its private multi and back. The private multi, with its connections and DNS
    cache, persists across performs;
  - starting a transfer creates its state, and finishing it drops that state;
  - what `curl_easy_getinfo` reports is a `TransferReport`, created whole when a transfer
    starts, written only by the engine while it runs (getinfo inside a callback reads it live),
    and left unchanged in the `Easy` until the next transfer replaces it. Its header store spans
    every request of the transfer, since `curl_easy_header` is callable after `perform`.
- **Connection-level work has no easy handle.** Pruning, health checks and shutdown take a
  connection context whose limits are captured per connection when it is created, not copied
  from whichever transfer ran last. The shim passes one internal `CURL *` per multi where the C
  ABI shows connection-owned sockets.
- **Work that is a transfer is a transfer the multi owns.** A DoH probe has a request, a
  response and a connection like any other, so it is an ordinary slot whose owner is
  `Owner::Internal { master, .. }` rather than `Owner::App`: on every host, as the host's own
  value is optional there. The application is never told of one: no message, no removal, no
  place in its lists, no `added`. Every call taking a `TransferId` looks it up through
  `Slots::app`, which finds none for an internal transfer, as C's API refuses a
  `state.internal` handle; only its owner, the host's value its callbacks name it by, is
  answered.
- **The Rust multi carries the application's values.** `Multi<H: Host>` stores one value per
  transfer and one per socket, so the shim keeps no second map from ids to its handles.
- **Typestate is used where C keeps flags.** Examples are a connection before and after its
  handshake, and a response before and after its headers. An operation that is valid in only
  one state exists only on that state's type.
- **Trace settings are a handle, not a global.** Which components trace (C's process-wide
  `curl_global_trace` levels) is a `Components` value the application gives each `Easy`; copies
  share it and it is read at each line. The shim's root keeps the process's one, the tool its own.
- **Shared caches live in one owner, behind their own locks.** The share keeps each kind it is
  asked for (idle connections, names, cookies, TLS sessions, the public suffix list, the HSTS
  cache) behind a mutex of its own, held for one use at a time and never across a callback, so
  the share is `Send + Sync` and its safety never rests on the application's lock functions. Those
  are told where and with the access C calls them (a watch the handle holds with its share),
  outside the share's own locks. A kind not kept is the multi's or the handle's own. A kind with a
  container (cookies, TLS sessions, the HSTS cache) is kept exactly while that container is
  there, and where each kind of a handle's lives is answered by one function, `Easy::shared`.

## Types

- **Every integer that means something has a newtype.** Ports, socket handles, transfer and
  connection ids, byte counts and offsets are each their own type. Durations are `Duration`,
  never milliseconds in a `long`.
- **Wire data is bytes.** Headers, paths, cookies and bodies are `&[u8]` or `Vec<u8>`. They
  become `str` only after validation.
- **URLs use a parser of our own** that matches `lib/urlapi.c`'s semantics. Test 1560 alone
  checks hundreds of cases. WHATWG-based crates parse differently.
- **The Rust API has typed setters.** An option takes its real type (`Duration`, an enum, a
  `Url`), and related options form a config struct. No setter takes an option id.
  - The C ABI's `CURLoption` → setter dispatch is matched by hand in the shim, each option
    checked as setopt.c checks it. The ids libcurl knows are generated from
    `inventory/options.json` (`gen/setopt.py`), so an id the shim lacks answers
    `CURLE_NOT_BUILT_IN` and an unknown one `CURLE_UNKNOWN_OPTION`.
  - A group most transfers never set (the proxy, the login, `.netrc`, the cookies, the size and
    speed limits, a request's custom method, target and referer, the trace's and the trailers'
    handlers) is a `Cold<T>`: made, fallibly,
    the first time one of its options is set, so the setopt that makes it is the one that can run
    out of memory, and read as the group's defaults until then; clearing an option of a group never
    made, or setting one to its default, makes nothing (`Cold::set`, `Cold::assign`). Every handle pays only for the hot groups and a pointer per
    cold one; a new option of a seldom-used kind joins a cold group. A handle's memory is pinned
    below C's (libtest 751's thousand handles; the shim's `a_handle_costs_no_more_than_cs`).
- **Errors:** one error kind per API that can fail in the core (easy, multi, URL), with a
  variant per way the core fails; the easy `Error` also carries an optional detail message.
  - The codes only the C API produces (an unknown option, a bad handle, a call from a
    callback, every share code) are not the core's: the shim's own enums hold them beside the
    core's kinds (`gen/errors.py`'s `SHIM_ONLY`).
  - The shim maps each kind to its `CURLcode` with a `match` that has no wildcard, so a new
    kind fails the build until it is mapped.
  - The detail message is what `CURLOPT_ERRORBUFFER` shows.
- **Callbacks are traits.** Example: a write handler receives `&[u8]` and returns an enum.
  Pausing is a variant of that enum, not a magic return value. The shim implements these
  traits over the application's function pointers and user data.
- **What a callback may call is a type.** Each call-out receives a context whose methods are
  exactly the calls C allows from that callback (`lib/api.c`): transfer callbacks may pause,
  read info or headers and change options of any transfer in the multi; socket and timer
  callbacks may not pause; notification callbacks may also add and remove. The shim routes a
  re-entrant C call through the live context, by a table generated from `lib/api.c`.
- **Options are read when C reads them.** C reads options live, so a setopt during a transfer
  takes effect per piece, per request or per transfer depending on the option. The core reads
  each option where C does (handlers at each call, limits at the transfer's start). The shim
  copies every `curl_slist` option as it is set, as C's frozen lists are, and the core takes
  each list by value: one the application changes it sets again. A list walked across a request's steps is walked
  through a cursor, never by an index kept between steps: the list taken where C takes it
  (`TakenCursor`), or read live at each step as C counts its place (`LiveCursor`). A MIME
  tree (`CURLOPT_MIMEPOST`) is the same: a `MimeSource` the core asks for the tree at each
  request; the C-shaped `curl_mime` stays in the shim (ENGINE.md §5.4.1).
- **A security check ends in a value only the check makes.** Code past a check holds proof of
  it, so a path that skips the check does not compile: a TLS layer opens only on its own
  session's `Checked`, made of the peer's pin and name tokens, the name's from the core's match
  or the library's own answer, never a flag (ENGINE.md); an SSH login state
  holds the `HostVerified` its host-key check made; an upgrade to TLS holds the
  `UpgradeReady` that nothing followed the server's go-ahead, and a mail or FTP login the
  `ClearOrTls` that `use_ssl` lets it go on; a protocol's connect is done only with a
  `ConnReady`, made from the SASL module's `Authenticated`, from a clear login the server took,
  or by naming why there is no login. Each is made in one module, and a deliberate
  acceptance without a check (no SSH host check asked, as C) is a named variant, not a
  missing call.
- **What a connection is set up with is its route's.** A setting that shapes a pooled
  connection is taken into its route as the leg starts and compared at reuse or named as not;
  the line protocols' login steps are lent the step without the transfer's options
  (`LoginCx`), so reading a live option there does not compile (ENGINE.md §5.7).
- **Strings handed to C belong to the shim.** It keeps NUL-terminated copies with the lifetime
  the C API promises (`CURLINFO_EFFECTIVE_URL` lives until the next transfer or cleanup), so
  the core never stores C-shaped strings.

## Allocation

Most of C's allocations exist because of C: a copy of every string option, a node per list
item, a temporary string per formatted message. They have no counterpart here. What remains is
state that outlives a call, since the application drives I/O and every call returns. The rule:
**heap at setup, borrow on the hot path, small temporaries on the stack, buffers reused.**

- **State that lives across calls lives in its handle**, allocated when the handle, the
  connection or the transfer is set up, and borrowed after that. Large state stays where it is
  and is passed by reference, not moved: a move is a copy.
- **Temporaries within a call go on the stack, and stay small.** We run on the application's
  threads, whose stacks may be small: a log line or a formatted number belongs on the stack, a
  receive buffer does not.
- **No allocation per chunk on the data path.** The multi has one receive buffer, lent to each
  transfer's read on its connection as C lends its `xfer_buf`, and grown to the largest read
  asked of it: many connections taking turns read into the same warm memory. What a read leaves
  unused moves to the connection's own buffer, which otherwise holds only what a handshake reads. Each connection
  has a send buffer, sized once and reused. Parsers return slices borrowed from the receive
  buffer, and write callbacks get those slices directly.
- **Response headers live in one store per transfer**, as byte ranges into a buffer, not one
  string per header. It belongs to the `TransferReport` and lives as long as it does.
- **Requests are formatted straight into the send buffer.** No intermediate strings.
- **A duplicated handle owns copies of its configuration strings**, as C's `duphandle` copies
  them, so no two handles share a mutable setting. What is large and never changed once set
  (copied post fields, the public suffix list) is shared between copies, reference-counted.
- **Small, bounded collections are inline arrays**, not `Vec`s.

Two sets of budgets check this:

- **The C suite's limits are ceilings.** The debug test build counts our allocations (see
  [Debug hooks](#debug-hooks)), and every test is capped at 1000 allocations and 1 MB peak
  unless its `<limits>` says otherwise; test 1, a plain HTTP GET, allows 140 and 136000 bytes.
  They were set for C's design, and ours should sit well below them.
- **Our own budgets are tighter, as Rust tests.** Each scenario (a plain GET, a reused
  connection, a redirect, the steady-state data path) has a test that counts the allocations
  its thread makes and fails above the budget, so a regression fails the build rather than a
  benchmark. Budgets are set as each scenario lands, at what the design calls for, not at what
  the code happens to do.
- **A size budget is measured against C's equivalent, like for like.** A handle added to a
  multi holds no more than C's (`Curl_easy` and its URL: 3,081 bytes, libtest 751's shape), and
  a connection no more than C's `connectdata` (656 bytes). A handle holds its connection behind
  a pointer, as C's does. When a fact does not fit, first check whether the budget is paying
  for something C allocates apart; making room by moving a fact away from its owner is not a
  fix.
- **A size trade is justified only against a budget derived from C**, in the layout the product
  ships, checked by a product-build print or a pin in both builds. The added handle's 3,081
  bytes and the connection's 656 are such budgets. A transfer slot's 768 bytes and a new
  handle's 2,152 are tripwires of ours that name what grew: raising one with a reason is
  routine, and neither justifies making a type weaker.

Memory the application frees with `curl_free` comes from the application's allocator: the
`curl_global_init_mem` callbacks when set, `malloc` otherwise. Everything internal uses the
Rust allocator. The two never mix.

## Allocation failure

We ship a shared library, and a library must not take down the process that loaded it. A failed
allocation is an error: `CURLE_OUT_OF_MEMORY` at the C ABI, an `OutOfMemory` error kind in the
Rust API, and a NULL return from the C functions that return pointers. The C library behaves
this way, and its torture tests (`runtests.pl -t`) check it by failing each allocation of a test
in turn. The rule covers `curl-core`, the shim and the tool, which those tests also run.

Rust's standard library aborts when an allocation fails, and stable Rust offers no hook to change
that. Allocation is therefore always explicit and always fallible:

- **Collections grow only through `try_reserve`.** `Vec`, `String`, `VecDeque` and `HashMap`
  have it on stable; a push is valid only within capacity already reserved.
- **Heap objects are created through the allocation crate.** It provides the constructors std
  has only on nightly: a fallible `Box`, and a reference-counted pointer of its own, since std's
  `Arc` cannot be built fallibly on stable.
- **The infallible APIs are banned at build time.** Clippy's `disallowed_methods` and
  `disallowed_macros` reject `Box::new`, `Arc::new`, `format!`, `vec!`, `to_string`,
  `to_owned`, `collect` and the growing methods of the collections in these crates, and std's
  calls that take a file's name (`File::open`, `fs::metadata`, `fs::rename` and the rest), which
  copy a name of 384 bytes or more to the heap infallibly: `curl_os::fs` takes it as a C string.
- **Locks are `curl_alloc::Lock`, never std's `Mutex`.** Where the system has no futex (macOS),
  std's `Mutex` is a pthread mutex boxed on its first lock, infallibly, a block C's locks never
  make. `Lock` is std's `RwLock`, which is queue-based there and allocates nothing, taken only
  for writing, so that, like a `Mutex`, it needs its value `Send` alone. Clippy's
  `disallowed_types` rejects `Mutex`; the threaded resolver keeps it, as a `Condvar` waits on
  nothing else and starting the thread allocates infallibly already.
- **Third-party Rust crates are vetted for this before use.** A crate that allocates
  infallibly on a path we call cannot be used there. The C libraries we bind report allocation
  failure as an error themselves. OpenSSL is bound through `openssl-sys`, which declares the
  functions and the macros' equivalents and allocates nothing; the `openssl` crate is not used,
  as it allocates infallibly on paths we would call (its error stack, its stream BIO's state,
  its getters' `String`s) and its stream owns the stream it wraps. OpenSSL's own allocations
  are libc's, as in C, which the debug tracker does not count. The rustls crate is the
  exception, taken because C's Rustls backend is rustls itself behind rustls-ffi: it allocates
  infallibly and takes its objects in std's `Arc`. `curl-rustls` allows the infallible calls in
  `rustls.rs` alone, where rustls takes them, and keeps every call into rustls out of the debug
  tracker (`curl_alloc::track::untracked`), as C's tracker never sees rustls-ffi's allocations,
  but for its calls back into the connection below, which are curl's (`track::tracked`); so
  under `CURL_MEMLIMIT` an allocation of rustls's is never the one failed, as in C, and one
  failing for real ends the process.
- **Peer-chosen sizes are bounded first.** Lengths, chunk sizes and header counts are checked
  against limits at the trust boundary before anything is reserved for them, so a hostile peer
  gets a protocol error, not an out-of-memory one.
- **The torture tests enforce the rule.** The debug tracker honours `CURL_MEMLIMIT` by failing
  the Nth allocation. Any allocation site that is still infallible then aborts, and the test
  fails. Rust unit tests use the same mechanism to fail every allocation of a code path in turn.

## Debug hooks

The test build is the counterpart of the C debug build (`SCOPE.md`), and `runtests.pl` ties memory
checking to the `Debug` feature, which 148 tests require: once we claim it, every test must leave
a memdump that `tests/memanalyze.pl` finds leak-free and within the test's limits. The tracking
behind it exists for what it checks in our model, not to mirror `lib/memdebug.c`:
- **Allocation failure is an error** (see [Allocation failure](#allocation-failure)). Torture
  runs fail each tracked allocation in turn; any infallible site left aborts the test. This is
  the main purpose: the clippy ban cannot see `clone`, `collect` or allocations made in other
  crates on our behalf.
- **The allocation budgets** above.
- **Leaks across the C boundary**, in memory the application and the shim share. Inside Rust,
  ownership frees memory; a leak report there means a forgotten exclusion or a reference cycle.

What is tracked: our allocations, not the process's, as C's tracker sees libcurl's and not
libc's. Tracking starts when `CURL_MEMDEBUG` or `CURL_MEMLIMIT` turns it on and covers every
Rust allocation from then on, except those made inside a named exclusion: the standard
library's lazily created globals, such as the standard output buffer, which are created once
and never freed. Excluding by name, rather than including by entry point, makes a mistake loud:
a missing exclusion reports a leak, where a missing inclusion would silently under-count.

A `debug-hooks` feature provides it, on `curl-alloc`, `curl-sys-abi` and `curl-tool`:
- **`curl-alloc`** owns the tracker: the memdump, written line by line with nothing allocated
  while logging, and the allocation limit. Its global allocator tags each block when it is
  made, so a block made before tracking started is never reported as a bad free. Being
  Rust's global allocator, it is process-wide by definition. It and the command line
  `curl-os` captures for the tool, written once before `main`, are the only globals outside
  the shim's root besides the C libraries' own one-time setups (c-ares's, libssh2's, ngtcp2's
  crypto's, OpenSSL's), which the bindings run once per process and never undo. It also counts allocations per thread, for the budget tests, and holds a
  thread's limit of its own apart from the process's, so tests refused an allocation each on
  harness threads side by side do not spend each other's.
- **`curl-sys-abi`** installs that allocator and adds:
  - the `libcurl-d.so.4` soname;
  - the `curl_dbg_*` exports the C test programs import, logging to the same memdump and
    counting against the same limit. The application's blocks and those the shim hands out
    carry no header and come from the installed C allocator, so `curl_free` and
    `curl_dbg_free` each free either, as in C;
  - `curl_easy_perform_ev`.
- **`curl-tool`** installs the allocator and turns tracking on from `CURL_MEMDEBUG` and
  `CURL_MEMLIMIT`, as `src/tool_main.c` does.

Release builds contain none of this.

The C unit-test programs link C internals, so they never run on the Rust leg; the tests that
use them are scored apart, and their Rust ports stand in for them (see below).

## Ported unit tests

`tests/unit` and `tests/tunit` become Rust tests beside the code they exercise. Each port must
provably test the same thing as its C original:
- **Tables are generated, not copied.** Where a C unit test is driven by a table of inputs and
  expected outputs, a generator extracts the table into data the Rust test reads (`gen/*_c_tests.py`
  into a `c_tests.rs`), or the test reads it from the C source as it runs
  (`curl_core::c_source::table`, which joins literals, reads escapes as C does and asks the
  test which preprocessor conditions hold). A few short vectors, such as a hash's digests of two
  strings, are written out instead.
- **Ports are named after their originals.** Each Rust test is named `unitNNNN_<what>` or
  `toolNNNN_<what>`, after the C test it replaces. A test renamed so is a whole port: one that
  checks only some of the original's cases gets the rest first, and a case with no counterpart
  in Rust is said so in its doc comment.
- **A checker compares the two lists.** `inventory/measure/ported.py` maps the unit-test
  programs the inventory records to the Rust tests named after them (`cargo test -- --list`),
  reports each program as ported or missing, and fails on a port of a program that does not
  exist. A program that tests a C internal with no counterpart in the rewrite (C's own lists,
  hash table and thread pool), or that the reference build compiles to nothing, is listed in its
  `NO_COUNTERPART` with the reason and counted apart; the checker fails if one of them gains a
  port, or names no program. It does not count cases: the C tests share no notion of one. A
  port tests the same cases as its original because its tables are generated or read from it.
