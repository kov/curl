# Backlog

Work agreed on and not yet scheduled. Each entry says what is wrong or missing, the shape of the
fix, and where to start. An entry leaves this file when its work lands, or moves to
[`MILESTONES.md`](MILESTONES.md) when it is scheduled as a step.

## GnuTLS verifies with Apple's SecTrust

To be done first, once the catch-up with upstream at `43f2ebfb1c` is closed.

C verifies a peer's chain with SecTrust beside OpenSSL or GnuTLS (`USE_APPLE_SECTRUST`,
`lib/vtls/gtls.c`); `apple-sectrust` here does so beside OpenSSL alone. The calls into
Security.framework are written, in `crates/curl-openssl/src/apple.rs`.

- **Where the calls live.** Both backends need them, so they move to a crate of their own that
  each depends on, and `CLAUDE.md`'s list of unsafe modules follows.
- **The feature.** `apple-sectrust` in `crates/curl-backends/Cargo.toml` turns it on for
  `curl-gnutls` too, and `curl -V` says `AppleSecTrust` there as C's does.
- **CVE-2026-111953 comes with it.** The combination is where C had that defect; its fix
  (84a4c39311) is part of the first version, with a test that fails without it.
- **Verified** on the Mac, against a C build with GnuTLS and SecTrust.

## libssh's run result travels with the step that ends it

`SshConn::actual` (`crates/curl-core/src/proto/ssh/mod.rs`) is C's `actualcode`: a step that
fails stores its failure in the field and moves to the disconnect or close states, and
`session_free` returns it at the end of the run. Twenty-one sites write or read it. A step that
moves on without setting it, or sets it and then succeeds, ends the run with the wrong result,
and nothing in the types stops it.

The libssh2 backend (`proto/ssh/libssh2.rs`) has no such field: each state's work returns a
`Halt` (`Again` or `Fail`), and the states that end a transfer carry its `End`, made good only from
the `Closed` of what the transfer wrote. The fix
is to drive libssh's states the same way, so that the failure is a value the next state is
handed instead of a field it reads. This means porting the libssh state machine
(`lib/vssh/libssh.c`, 3,268 lines) to that pattern state by state. Each state's tests stay as
they are, and the traces must not change.

## The TLS library our symbols bind to is the family we were built for

`TlsNative` carries a `TlsKind` that the ngtcp2 and quiche crates check before casting a TLS
library's pointers. Nothing checks that the library the calls actually reach belongs to that
family, for example when two OpenSSL-like libraries are loaded in one process or one is
interposed. Add a check, once per process in each backend's initialisation:

- Take the address of a function the backend calls, such as `SSL_new`.
- Find the object that defines it with `dladdr`; on Windows, `GetModuleHandleEx` with
  `FROM_ADDRESS`.
- In that object, look up a symbol only that family exports, with `dlsym` (`GetProcAddress` on
  Windows). Candidates to confirm on banana, where every backend is built:
  - OpenSSL 3: `OSSL_PROVIDER_load`, with the `OPENSSL_3.0.0` version, through `dlvsym`.
  - AWS-LC: `awslc_api_version_num`.
  - BoringSSL: `BORINGSSL_self_test`, and none of AWS-LC's.
  - GnuTLS: `gnutls_global_init`.
  - wolfSSL: `wolfSSL_Init`.
  - mbedTLS: `mbedtls_ssl_init`.
  - LibreSSL: no marker settled.

Notes on the design:

- **What it checks.** It checks the object the calls go to, not what is loaded, since an
  application may load another TLS library for itself.
- **Static links.** A library linked statically is defined in our own object. That binding
  cannot be interposed, so it passes.
- **On a mismatch.** The backend refuses to initialise. C has no such check, so this goes in
  `DIVERGENCE.md`.
- **New unsafe module.** It needs one, for example `crates/curl-os/src/dl.rs`, named in
  `CLAUDE.md`'s list.
- **Assumption to test.** It assumes an unversioned `SSL_new` from another library cannot
  satisfy our versioned reference. Test that with `LD_PRELOAD` against the release library.
- **Ruled out.** Telling a library apart by one of its objects: none of these libraries has a
  stable type tag, and every query function reads the pointer first.

## A read loop spends a budget

Due before the next merge from upstream: the class has hit again and again (`HARDENING.md`, "What
would have prevented it").

Seven defects were read loops with no bound of their own, each fixed with a counter of its own
(`cc188f2fab`, `fc1b8247d4`, `913b447296`, `c0a2144e05`, `1ff858ae85`, and IMAP's and SMTP's DONE,
`34bcb6fb64`): a peer that keeps data coming held a transfer, or the multi, for as long as it
liked. FTP's DONE had been capped, and the two loops like it were not. The structural shape is for
`xfer_recv` and the layers' `recv` to take a `&mut Budget` whose `spend()` fails with "yield" once
the pass has done its share, so a loop without a bound cannot call a read. It touches every
receive call site. `pingpong::drive::Laps` counts for the line protocols' DONE.

## An IMAP URL's parameters are parsed as what they are

`UID=1%3A*` in an `imap:` URL becomes `UID FETCH 1:*`: the decoded `UID`, `MAILINDEX`, `SECTION`
and `PARTIAL` go into the command as they are (`fetch` and `parse_path` in
`crates/curl-core/src/proto/imap.rs`; curl/curl#24347, open). C does the same, and delivers the
first message alone.

- **The shape.** A `MessageNumber` over `NonZeroU32`, a `Partial` of an offset and a length, and a
  `Section` made only from RFC 3501 section text, so no raw text of the URL reaches a command.
- **What it waits for.** Curl's own decision: ranges work today, and refusing them departs from C.

## A tunnel's CONNECT is built from the route alone

`connect_head` (`crates/curl-core/src/multi/state/tunnel.rs`) reads the application's proxy headers
and user agent from the options, so what a tunnel was asked for with and what the pool compares
can drift apart. The part that mattered, `Proxy-Authorization`, is on the route and compared
(curl/curl#24598, `DIVERGENCE.md`). The fix is to lend `connect_head` the route and no options, as
`LoginCx` does for logins. The headers not compared stay named as such.

## A size limit belongs to what is delivered

`CURLOPT_MAXFILESIZE` is weighed in the HTTP/1 framing beside the decision whether a body is read
at all (`crates/curl-core/src/proto/http1/framing.rs`). A redirect whose body is not read no longer
fails for its size (curl/curl#24480), but one whose `Content-Length` does not fit 63 bits still
does, as in C. The fix is one function, given the length and the limit once the body is known to be
delivered, with a length that overflows as one of its cases. Accepting that redirect departs
from C. It fails closed today.

## A peer's scope says where it came from

An IPv6 scope is a number whose 0 means both "none given" and "the default"
(`crates/curl-core/src/conn/mod.rs`, `connect.rs`); a zone that names no interface was once read as
0 (curl/curl#24381). The fix is an enum: not given, default, a `NonZeroU32` scope, or an unknown
name, which connects nowhere. No behaviour changes.

## A mail's dot after a bare line feed

To watch for, not to do. SMTP doubles a dot that starts a line of a mail's body, and a line starts
after a bare LF as after a CRLF (`MailEnd`, `crates/curl-core/src/upload/chain.rs`). A server that
takes only a CRLF for a line's end does not take that dot out again, so a mail sent from a file with
Unix line ends could arrive with a dot too many at the start of such a line, and a signature over it
could fail. If a report of either comes, this is the change to look at: `LineAt::AfterBareLf` is the
one place that decides it, and `--crlf` (`CURLOPT_CRLF`), which sends every line with a CRLF, avoids
it. The other ways out are to send each bare LF as a CRLF, or to refuse it.

## More of the hardening rules held by lint

Clippy can hold three more rules once their hits are gone over (counted 2026-12-29, in shipped
code):

- `fn_params_excessive_bools` with one `bool` at most, 33 functions: two positional `bool`s become
  enums, or a named type.
- `cast_possible_truncation`, `cast_sign_loss` and `cast_possible_wrap`, 226 casts: each becomes a
  `try_from`, or says why it cannot lose anything.
- `wildcard_enum_match_arm`, 287 arms: those over a foreign library's answers and over states
  first.

## Fuzz what the scenarios do not reach

`crates/curl-fuzz` runs HTTP/1, HTTP/2, WebSocket, proxies and the line protocols. Not reached:

- **SSH.** The libraries parse the protocol; ours are the listings, the SCP replies and the
  known-hosts answers. It needs a scripted `SshLibrary`, or those parsers called directly.
- **HTTP/3 and TLS**, over the tests' fakes, for the promises: early data and resumed sessions
  among them.
- **Content codings**, with the real zlib, brotli and zstd, under a bound on what is made of an
  input.
- **The C interface**, by curl's own fuzzer linked to this library: its targets build and run
  against it by hand; a script here would make that repeatable.

## OpenSSL 4 has no engines

`crates/curl-openssl/src/engine.rs` calls `ENGINE_*`, which OpenSSL 4 removed, so the library does
not link with it. C leaves its engine code out there. The calls go behind what the build finds.
