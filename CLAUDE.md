# curl, in Rust

A rewrite of curl and libcurl in Rust. The C tree here is what it is written against: it is the
reference implementation, and its test suite (`tests/`, driven by `runtests.pl`; see
`docs/tests/TEST-SUITE.md` and `docs/tests/FILEFORMAT.md`) is the floor the rewrite is scored
on. The C is not upstream to us: there is no obligation to feed anything back, and upstream's
contribution etiquette does not apply here. This file does.

What the rewrite covers (platforms, backends, which tests count, the reference build) is decided
in [`SCOPE.md`](SCOPE.md); what the C tree contains is enumerated in [`inventory/`](inventory/README.md).
How the code is shaped (crates, ownership, types, allocation) is in [`DESIGN.md`](DESIGN.md); the
transfer engine in detail is in [`ENGINE.md`](ENGINE.md), and the order it is built in, with each
step's status, in [`MILESTONES.md`](MILESTONES.md); work agreed on but not yet scheduled is in
[`BACKLOG.md`](BACKLOG.md). Bringing the C tree up to upstream's, and acting
on the vulnerability reports published since, follows [`UPSTREAM.md`](UPSTREAM.md).

## Why Rust, and what follows from it

We are not porting for fashion. The language is the point: it is meant to remove whole classes
of the bugs this code has cost its users. Every rule below is that reason, applied.

**The measure is fewer vulnerabilities than the C.** Memory safety removes one class; the rest
of curl's advisories are logic, and Rust prevents those only where the code is shaped so the
wrong program does not compile. When designing or reviewing, ask of each fact who owns it, what
its absent value permits, and whether a later step can run without the check before it.
[`HARDENING.md`](HARDENING.md) holds the patterns, with the types that close them, and the
review method.

**Keep `unsafe` minimal and wrapped.** Unsafe lives in named modules and nowhere else: the
bindings to C libraries (TLS backends, compression, resolvers and the like), the socket and OS
interfaces, and the C shim that exposes the libcurl ABI. Every unsafe block carries a `SAFETY:`
comment naming the invariant and who upholds it. The rest of the code is safe Rust, and an
unsafe block outside these modules is a design failure, not a shortcut. Name each such module in
this list when it is created, and keep the list exhaustive on purpose: a module that starts
needing unsafe is a module whose types are wrong.

Allowed to use unsafe, each opting in with `#![allow(unsafe_code)]`:

- `crates/curl-sys-abi`: the C ABI shim.
- `crates/curl-alloc/src/boxed.rs`: the fallible `Box` constructor std lacks on stable.
- `crates/curl-alloc/src/zeroed.rs`: the fallible zeroed byte buffer (`calloc`) std lacks on
  stable.
- `crates/curl-alloc/src/rc.rs`: the fallible reference-counted pointers std lacks on stable, the
  count in one block with a value or with a trait object unsized from it.
- `crates/curl-alloc/src/lock.rs`: the lock that never allocates, std's `RwLock` taken only for
  writing, made `Sync` for a value that is `Send` alone, as a `Mutex` is.
- `crates/curl-alloc/src/track.rs`: the debug test build's global allocator and memory tracker.
- `crates/curl-tls-native/src/lib.rs`: the claims that two pointers are a named TLS library's
  objects (`TlsNative::new`), that they were just made for one QUIC session and nothing
  else uses them (`FreshQuicTls::new`), and that they are one QUIC session's own, lent by the
  session that owns them (`LentQuicTls::new`), and that the pointers a session's owner
  publishes for its readers may move between threads with it (`Send` for the cell's `Kept`):
  four unsafe declarations, no unsafe blocks.
- `crates/curl-ngtcp2/tests/kind.rs` and `crates/curl-quiche/tests/kind.rs`: a false such claim
  on dangling pointers, which the QUIC library under test must refuse before reading them.
- `crates/curl-psl/src/lib.rs`: libpsl, the public suffix list cookies are checked against.
- `crates/curl-zlib/src/lib.rs`: zlib's inflate, undoing the `deflate` and `gzip` codings.
- `crates/curl-brotli/src/lib.rs`: brotli's decoder, undoing the `br` coding.
- `crates/curl-zstd/src/lib.rs`: zstd's decoder, undoing the `zstd` coding.
- `crates/curl-nghttp2/src/lib.rs` and `src/sys.rs`: nghttp2's HTTP/2 session, its callbacks and
  the declarations of the functions it calls.
- `crates/curl-ngtcp2/src/lib.rs` and `src/sys.rs`: ngtcp2's QUIC connection with its OpenSSL,
  LibreSSL, BoringSSL (for AWS-LC and BoringSSL), GnuTLS or wolfSSL crypto, and nghttp3's HTTP/3 session over it: their callbacks, the TLS
  library's pointer its crypto finds the connection by, and the declarations of the functions
  they call.
- `crates/curl-quiche/src/tls.rs`: quiche's connection made over the OpenSSL backend's SSL,
  whose ownership passes to quiche (`quiche_conn_new_with_tls`) and which comes back as
  quiche's own Rust connection, and the library's version; the rest of the crate is quiche's
  Rust API.
- `crates/curl-libssh/src/lib.rs` and `src/sys.rs`: libssh's session over the connection's
  socket, its SCP channel and SFTP session, and the declarations of the functions they call.
- `crates/curl-libssh2/src/lib.rs` and `src/sys.rs`: libssh2's session over the connection's
  socket, its known-hosts collection and agent, the keyboard-interactive callback, the
  receive callback over the socket, and it and the send callback over an HTTPS proxy's TLS,
  its SCP channel and SFTP session, and the declarations of the functions they call.
- `crates/curl-ldap/src/openldap.rs` and `src/sys.rs`: libldap's session over the connection's
  socket, the I/O layer it reads and writes the connection's layers through, its messages, and
  the declarations of the functions they call.
- `crates/curl-ldap/src/local.rs`: libldap's session over a connection of its own, as
  `lib/ldap.c` drives it, the entries of its search, and the I/O layers that
  count what a call of it reads and hand it a message at a time.
- `crates/curl-ldap/src/common.rs`: libldap's URL parser, its words for a code, its version,
  and the strings and values passed to and from it, for both of the above.
- `crates/curl-ldap/src/win.rs`: WinLDAP's session as `lib/ldap.c` drives it on Windows,
  through the ANSI calls or, in the Unicode build, the wide ones: its binds simply or by SSPI
  with an identity of its own, the callback that accepts any certificate, the entries of its
  search, and the strings the library hands back.
- `crates/curl-ares/src/lib.rs` and `src/sys.rs`: c-ares's channels, their callbacks and sockets,
  and the declarations of the functions they call.
- `crates/curl-idn2/src/idn2.rs`: libidn2, converting host names to and from punycode.
- `crates/curl-idn2/src/apple.rs`: ICU's IDNA and iconv on macOS, the same conversion as
  `USE_APPLE_IDN`'s.
- `crates/curl-idn2/src/win.rs`: Windows' `IdnToAscii` and `IdnToUnicode`, and the UTF-8 to
  UTF-16 conversions around them, the same conversion as `USE_WIN32_IDN`'s.
- `crates/curl-openssl/src/sys.rs`: OpenSSL's initialisation, and the version of the library
  loaded.
- `crates/curl-openssl/src/sign.rs`: OpenSSL's Ed25519, signing HTTP message signatures.
- `crates/curl-openssl/src/apple.rs`: Apple's SecTrust verifying the peer's chain OpenSSL did
  not, through Security.framework and CoreFoundation.
- `crates/curl-schannel/src/sspi.rs`: Schannel's credentials and security contexts through
  SSPI: the handshake's tokens, the records both ways, and what a context is asked of; and the
  version of Windows, or of Wine (`wine_get_version`); the handles and buffers themselves are
  `curl-sspi`'s.
- `crates/curl-schannel/src/crypt.rs`: CryptoAPI's certificate stores and contexts: a CA
  file's certificates, a client's from a PKCS #12 file or a system store, the peer's chain
  built and checked by a chain engine, and its names.
- `crates/curl-gssapi/src/sys.rs`: MIT krb5's or GNU GSS's GSS-API: names, credentials,
  security contexts and the library's buffers, and the table of the header's values they are
  checked against.
- `crates/curl-sspi/src/sys.rs`: Windows' SSPI for authentication: the identities and
  credentials of the Negotiate, Kerberos and WDigest packages, their security contexts, and
  the buffers passed to and from them.
- `crates/curl-sspi/src/handle.rs`: what is generic to SSPI, for authentication and Schannel
  alike: the buffer descriptions, a buffer SSPI allocated, and the credential and context
  handles, each released as it goes.
- `crates/curl-openssl/src/cert.rs`: the client's certificate and key, loaded into OpenSSL's
  context.
- `crates/curl-openssl/src/certinfo.rs`: the peer's chain, each certificate's fields as OpenSSL
  prints them.
- `crates/curl-openssl/src/engine.rs`: OpenSSL's crypto engines and providers, and a provider's
  store.
- `crates/curl-openssl/src/ocsp.rs`: the peer's stapled certificate status.
- `crates/curl-openssl/src/ffi.rs`: the OpenSSL functions openssl-sys does not declare, and
  LibreSSL's, AWS-LC's and BoringSSL's under the names and types the rest of the crate calls.
- `crates/curl-openssl/src/winstore.rs`: Windows' ROOT and CA certificate stores, read into
  OpenSSL's trust store for the native CA store.
- `crates/curl-openssl/src/bio.rs`: the BIO OpenSSL reads and writes a connection through, its
  trace of the records, and the callbacks that keep its sessions and log its keys.
- `crates/curl-openssl/src/ssl.rs`: OpenSSL's TLS session: the context, the handshake, the
  records both ways, and a QUIC session's SSL given up to the QUIC library that frees it.
- `crates/curl-openssl/src/x509.rs`: the certificates a session trusts, and the peer's checked.
- `crates/curl-gnutls/src/sys.rs`: the declarations of the GnuTLS and nettle functions the crate
  calls, and of the table of the headers' values they are checked against.
- `crates/curl-gnutls/src/gnutls.rs`: GnuTLS's credentials, session and certificates: the
  handshake, the records both ways, the callbacks that move them over the connection and log
  its keys, a QUIC session's handshake hook and its calls driven by ngtcp2, and the peer's chain
  and stapled status.
- `crates/curl-gnutls/src/sign.rs`: nettle's Ed25519, signing HTTP message signatures.
- `crates/curl-mbedtls/src/sys.rs`: the declarations of the mbedTLS functions the crate calls,
  and of the tables of the headers' values and of the sizes and offsets of the library's objects.
- `crates/curl-mbedtls/src/mbedtls.rs`: mbedTLS's random number generator and each connection's
  objects, held in room of the sizes its build gives them: the configuration, the handshake,
  the records both ways, the callbacks that move them over the connection and weigh the
  peer's chain, and the sessions saved and resumed.
- `crates/curl-wolfssl/src/sys.rs`: the declarations of the wolfSSL and wolfCrypt functions the
  crate calls, and of the table of the headers' values they are checked against.
- `crates/curl-wolfssl/src/wolfssl.rs`: wolfSSL's context, session object and store of
  certificates: the handshake, the records both ways, the BIO and callbacks that move them over
  the connection and keep its sessions, its early data, a QUIC session's calls driven by ngtcp2,
  and the peer's certificate and keys.
- `crates/curl-wolfssl/src/sign.rs`: wolfCrypt's Ed25519, signing HTTP message signatures.
- `crates/curl-os/src/args.rs`: the process's command line, captured before `main` and wiped in
  place (on macOS where `_NSGetArgv` says); on Windows the C library's `argv`, read (in the
  Unicode build its `wmain` arguments, `_configure_wide_argv`, converted to UTF-8), and the
  program's file name.
- `crates/curl-os/src/env.rs`: reading the environment, its values copied fallibly
  (`GetEnvironmentVariableA` on Windows).
- `crates/curl-os/src/error.rs`: the text of an operating-system error, `strerror_r` into a
  buffer on the stack; on Windows `strerror_s`, then `FormatMessageA`; and leaving one as the
  thread's last error (`errno`, `SetLastError`) for a C library to read.
- `crates/curl-os/src/fnmatch.rs`: matching a name against a shell pattern, the system's
  `fnmatch`; on Windows C's own matcher, in `fnmatch/own.rs`, which forbids unsafe.
- `crates/curl-os/src/fs.rs`: opening, cutting and closing files, a file's status and identity, by name or open, removing
  and renaming files by name, setting an open file's times, resolving a name to its absolute path, making
  and listing directories, reading standard input unbuffered, making a file's reads nonblocking,
  and pointing standard error at a file; on Windows through the Win32 file calls, with the C
  library's text or binary mode of the standard streams (`_setmode`) and writing as it writes
  in each, and finding a file along the system's search path (`SearchPath`); names converted
  to and from UTF-16 in the ANSI code page, or as UTF-8 in the Unicode build.
- `crates/curl-os/src/net.rs`: opening, setting and connecting sockets, listening and
  accepting on one, adopting one the application opened, receiving on one a library was lent,
  connecting with fast open on macOS
  (`connectx`), the room a batch of datagrams is received into, left unwritten until the kernel
  writes it, and the machine's host name; on Windows through Winsock, and starting it
  (`WSAStartup`).
- `crates/curl-os/src/poll.rs`: `poll(2)`; Winsock's `select` on Windows.
- `crates/curl-os/src/wake.rs`: the multi's waker, an eventfd; a pipe on macOS; a loopback TCP pair
  on Windows.
- `crates/curl-os/src/random.rs`: random bytes from the kernel, `getrandom` (`getentropy` on
  macOS, `BCryptGenRandom` on Windows).
- `crates/curl-os/src/resolve.rs`: the system's resolver, `getaddrinfo`.
- `crates/curl-os/src/terminal.rs`: the terminal's width, and reading a password from it with
  echo off (the console and `_getch` on Windows); on Windows also telling a character device
  and a console apart, writing UTF-8 to a console as UTF-16, and converting text between
  UTF-16 and a code page, the console's own (`GetConsoleOutputCP`) among them.
- `crates/curl-os/src/time.rs`: the monotonic clock on Windows, the local time of day, and
  formatting it in the process's locale (`strftime`).
- `crates/curl-os/src/locale.rs`: the process's locale, from the environment (`setlocale`).
- `crates/curl-tool/src/main.rs`: one statement, the call taking the process's locale from the
  environment before any thread starts.
- `crates/curl-os/src/users.rs`: the user database.
- `crates/curl-os/src/xattr.rs`: setting an open file's extended attributes (`fsetxattr`, macOS's
  with its position and options); on Windows writing a file's alternate data stream.
- `crates/curl-sys-abi/csrc/va_fetch.c`: C, not Rust; reads the printf arguments stable Rust
  cannot (`long double`). The `nightly` feature reads them in Rust instead.

**Make bad state unrepresentable; fail the build, not the run.** Use the type system in our
favour. libcurl is a soup of bare integers, `long` options and `void *` — option values, socket
descriptors, connection ids, transfer ids, lengths and offsets, all mutually interchangeable and
none of them checked. Each gets its own newtype. Where an operation is only valid in one state
(a connection before and after the handshake, a transfer before and after its headers), that
state is a distinct type, not a flag someone must remember to test.

**When the language can't enforce it, crash loudly.** `assert!` and `.expect()` are runtime
safety nets that surface a problem at the moment it is introduced, not three frames later.
Never silently ignore, never paper over, never `let _ =` a real error.

**Except at the trust boundary, where input is never allowed to crash us.** An assert fires on
a violated *internal* invariant — something we got wrong. Malformed, hostile or nonsensical input
is not that: a server, a proxy, a URL, a header, a cookie jar, a redirect or an option value from
the application that is out of range must be rejected with an error, never allowed to abort the
process. One bad peer must not be able to take down the application that embeds us. Validate and
reject at the boundary; assert behind it.

**Panics abort; they never unwind into C.** Unwinding across `extern "C"` is undefined
behaviour, so the C shim never lets one through. A loud abort is the behaviour we want anyway.

**No global mutable state.** The C carries process-wide state behind `curl_global_init` and
file-scope statics, which is where data races live. State hangs off an explicitly owned root (the
easy, multi and share handles) and is reached through it. Where the C ABI demands a global, it is
a single owned root at the shim — one place, not a habit.

**The Rust API is the product; the C ABI is a translation of it.** Wherever the two are in
tension, the ABI takes the hit — in performance, in efficiency, in ergonomics. Never the other
way round.

Concretely: C's idiosyncrasies stop at the shim and never leak inward. No `CURLcode` in a Rust
signature, no bare-integer id where a newtype belongs, no `bool` or `int` standing in for a
`Result`, no `repr(C)` argument struct in a Rust API, no length travelling beside the buffer it
measures, no varargs-shaped option setter, and no concept that exists only because a C header
says so. Review every signature against one question: **would this still make sense if the C
shim were deleted?** If the answer needs a C header to explain it, the translation belongs in the
shim.

**Do what the C does.** Observable behaviour — the bytes on the wire and their order, what is
traced, returned, reported and called back — follows the C unless the C's is a clear bug, and
a security weakness is one: there the rewrite does the safe thing, as the owner decides each
case (`HARDENING.md`, "Diverging from C for security"). Where
compatibility and performance or efficiency pull apart, compatibility wins, and the faster way
comes later as an addition or an opt-in. That choice is not a question for the user: take C's.
Before copying a behaviour, ask whether it is safe, without waiting for curl to report it
(`HARDENING.md`, "Question C before copying it"): what is not goes to the owner first.
A deliberate difference from C is recorded, with the test that pins it, in `DIVERGENCE.md`.

**Two values that must agree are one value.** A count and its pointer, an offset and its base, a
capacity and its buffer. Passed onward as a pair, every layer in between has to be trusted to keep
them in step — and the layer that quietly repairs a mismatch is worse than the one that crashes,
because it reports success for work it did not do. Reconcile the pair once, at the boundary that
knows the truth (the parser for a wire field, the shim for a C one), and pass a slice or a newtype
from there on. Where the wire genuinely lets the two disagree, that same boundary is where the
peer's version is rejected — never averaged, never clamped. The pair may reappear only as the
arguments of the foreign call that needs it, rebuilt from the single value.

The rule is about state as much as about wire pairs. Two containers holding one fact, two maps
each holding a copy of a handle, two writers deciding one thing — each is a bug waiting. The same
reconciliation applies: one owner, and everything else holds a key to it rather than a copy of it.

**A lifetime mismatch is a design bug, and wants a structural fix.** When something outlives what
it describes — an id still naming a closed connection, a record surviving the transfer it
recorded, a cached answer outliving what it was true of — the fix is never another cleanup to
remember at another teardown site. Adding one leaves the next teardown path to be found by
whoever hits it in production. Restructure so the stale thing cannot be reached: make one place
the owner, have everything else name it indirectly, and let a reference to something gone fail on
its own. The test of a proposed fix is whether a future call site can still get it wrong. If it
can, it is a patch, not a fix.

**Generated code is generated.** Fixing a bug by editing generated output puts it somewhere no
one will find it and the next regeneration eats it. Fix the generator or its input.

## Testing discipline

- **Every behaviour fix carries a test that would have caught it**, in the suite that reaches it
  most directly: a `tests/data/testNNNN` case, a unit test, or a Rust test beside the code.
- **The C leg is the oracle.** When the rewrite and the C disagree on a test, run the C build on
  the same case before deciding which side is wrong. A fix designed from a review finding has
  no test yet to disagree on: one that changes when a connection is closed, kept or reused, or
  when an option is read, names in its commit message the C-build run that shows C's behaviour
  there, or says "not run on C" in those words.
- **A documented C limitation is a hypothesis until a test reproduces it.** The C tree carries
  workarounds whose comments assert things that are no longer true; porting one faithfully
  carries the folklore forward and hides that the real bug was fixed elsewhere. Reproduce it
  first, then port it or delete it.
- **Arm a new test by breaking the fix.** A test you have not watched fail is not a test, and
  agreement is worth only what would have made it differ.
- **A test that guards an invariant gets a sabotage entry** (`sabotage/entries/`, format in
  `sabotage/sweep.py`) in the same commit: the fault that breaks the invariant, planted by hand,
  and the test that must catch it. `cargo test` fails when an entry's text has left the tree.
- **At the end of a large piece of work, run the sweep and cargo-mutants on what it changed**:
  `sabotage/sweep.py <area>` for the faults about meaning (the wrong anchor, the wrong order),
  cargo-mutants for the mechanical ones, from a clean worktree and under a memory cap (the recipe
  heads `.cargo/mutants.toml`; a runaway mutant otherwise takes the session down). Not on every
  commit: their builds are slow. A survivor is code no test checks: add the test, or exclude the
  mutant in that config with a comment saying why it changes nothing observable.
- **After each batch of upstream security reports, and at the end of a large piece of work, run
  the two security reviews** in `HARDENING.md`: what would have prevented each report here, and
  the idiom audit of the tree. A reviewer's finding is a hypothesis until re-read at its lines.
- **A rule a machine can check fails the build**, over old code as over new: a lint in
  `Cargo.toml`, a type, or a test that reads the sources (`HARDENING.md`, "What the build
  holds"). A rule only reviewers hold covers only what they thought to look at.
- **Fuzz the promises, not only crashes**: a password never reaches another host, a reply split
  otherwise comes to the same, a transfer ends. Code that reads what a peer sends gets a
  scenario in `crates/curl-fuzz` with the promise it could break (`fuzz/README.md`).
- **An unrun test is absent, not passing.** A skipped test, a feature missing from the build or a
  test number not in the run all read as success. Read `runtests.pl`'s skipped line, and check
  the test ran on both legs.
- **Before believing a null, check the needle.** "No failures" and "no difference" are evidence
  only if you can name the result that would have shown the effect. A grep for error lines needs
  a positive control: also assert a line that is always written, or a dead needle reads green.
- **Proxies lie, and they lie towards success.** An exit code of 0, a clean log, a status that
  reads healthy: each is true about something, and none of them is the bytes on the wire or in the
  output. For a load-bearing claim, look at the artifact the claim is about.
- **Check a long run every 10 minutes while it runs** (the suite, a sweep, cargo-mutants): its log
  still grows, and no test process has sat at 0% CPU for longer than its test can take. A quiet
  background job reads the same whether it is working or hung. A tool hung under `runtests.pl`
  inherits its ignored SIGINT and SIGTERM: end it with `kill -9`.
- **Poke the live failure before bisecting.** One run against it beats a day of reasoning, and a
  bisect is only as good as its oracle.

## Working here

- Keep `ENGINE.md` and `MILESTONES.md` true as the engine is built. A commit that makes the code
  depart from the design, or changes the design, updates `ENGINE.md` (and `DESIGN.md` for the
  decisions it holds); a commit that finishes, splits or reorders a step updates its status in
  `MILESTONES.md`. They describe what is, not how it got there.
- Commit as work finishes. Never `git add -A` — this tree has untracked local files that must
  not be committed. Never push without asking.
- Before committing, run the project's formatter, `cargo clippy -- -D warnings` and the tests the
  change touches.
- A change to an unsafe module also runs that crate's unit tests under Miri with the Tree
  Borrows model (`MIRIFLAGS=-Zmiri-tree-borrows cargo +nightly miri test -p <crate> --lib`,
  with the crate's features), where Miri can run them; say so when it cannot (FFI,
  `.init_array`).

## Commit messages

Linux-style: `git log --oneline` should tell a reader who has not seen the code what each diff
does. The aphoristic voice of the rules above is for principles; it does not belong in a commit.

- **Subject:** `area: <imperative verb> <concrete object>`, aim for 60 characters, never over 72.
  It names what the code does differently, not the principle the change serves. A subject that
  needs "and" is usually two commits.
- **Body**, wrapped at 72, in this order: the problem as observable behaviour; its cause, if not
  obvious; what this commit changes; how it was verified. History — false starts, what was
  measured and rejected — goes last, in its own paragraph, and only if it would stop someone
  repeating it.
- **Plain words.** Code identifiers in backticks. Project shorthand is glossed once or not used.
  No first person, no rhetorical closers, no session names.
- **Trailers:** `Fixes: <sha12> ("<subject>")` when correcting an earlier commit.
