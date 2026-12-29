# Designing out vulnerabilities

The rewrite exists to have fewer vulnerabilities than the C, not the same ones in another
language. Memory safety comes free with Rust and removes one class. The rest of curl's
advisories are logic: a credential sent to the wrong host, a connection reused when its set-up
differs, a length that disagrees with the bytes it describes, a state a peer can steer into an
abort. Rust only prevents those where the code is shaped so the wrong program does not compile.
This file says how to shape it, and how to review the code for the places that are not.

`CLAUDE.md` holds the rules; this file holds the patterns behind them, each with the type that
closes it and where the tree already uses it. Read it before designing a change that touches a
trust boundary (a peer, a URL, an option from the application, a callback), and use it as the
checklist of a review.

## The patterns

Each pattern is a C idiom, the way it turns into a vulnerability, and the shape that makes the
wrong code fail to compile or fail closed. The idiom is internal shape in nearly every case, so
removing it changes no byte on the wire.

### One fact, one owner; decisions derived where they are used

A flag set at one site and read at another (`mark_close()`, `late`, `yielded`, `wired`) makes
the decision the sum of every site that remembers to set it. The next path that forgets is the
bug. Store the fact once and derive the decision from it at the point of use:

- whether a connection may be pooled is asked of the connection (`LineConn`'s rest), not of the
  29 sites that may close it;
- whether an HTTP/1 response closes its connection follows from its framing being abandoned
  (`Response::closes`), not from a flag set beside it;
- how an HTTP/2 stream ended is one `StreamEnd`, not three fields that five writers set in
  different combinations.

Two values that must agree are one value: a count and its buffer, a state and a flag about the
state, two containers holding one handle. A keyed store has one insert, and it is an upsert: the
raw append is private to the store, so no load, merge or copy path can keep a key twice
(the HSTS cache's `upsert`).

### A value read once for every decision it takes

A value that decides two things is read once, and both decisions take that read. Read again
from a source that can change between the reads (the live options, a buffer the peer fills, a
callback's answer), it gives two answers that only agree by timing. A connection's TLS context
handler is the one its pooled identity holds, read as the identity is made, not read again
from the transfer's options as the context is set up (`TlsCx::configure_context`).

### A kept answer ends with what made it true

An answer kept for later (a verdict, a remembered state, a file's text) outlives what it was
true of unless its end is kept with it. A resumed session was trusted after the certificate that
vouched for it had expired; a `.netrc` read for one transfer served the next. A kept verdict
holds the end of its evidence (`PeerUntil`, which keeping a TLS session requires, as it does the
`Checked` proof of its peer), and a kept state is taken out before the act that makes it false
and put back only by that act's success.

### No permissive sentinel

An absent or zero value that means "allowed" (`None` for "any origin", `0` for "all", `-1` for
"unknown") lets every caller that forgot to fill a field grant the widest permission.
`Option` means present or absent, nothing else. When absence carries a policy, the policy is a
variant of its own, and the type has no state for "not decided yet":

- the first origin is recorded before a request is built, so a request's gate has no open arm
  (`FirstOrigin`, `Origins`);
- a port range starts at a `NonZeroU16` (`LocalPorts`), so "no port" is the absence of the
  range, not a range from zero;
- an SSH host-key requirement that asks nothing is compared as such (`HostAsk::serves`), not
  read from four `Option`s at each use.

A sentinel that means "not known" is the same hazard in the other direction: a datagram size of
0 sent a run as datagrams of no bytes, and a width of -1 beside a flag let digits after `*`
replace the width while the flag still said it came from an argument. "Not known" is `None` of
a `NonZero` type, or a variant of an enum whose every state is a real case (a width that is
fixed, from an argument, or absent), so a later write cannot leave the two halves out of step.

An invalid value narrows; it never widens. A scope (a path, a domain, a lifetime) that fails
its check is refused or read as the narrowest it can mean, and an attribute that is ignored
leaves nothing behind: a cookie file's path that does not start with `/` drops its line rather
than become `/`, a Max-Age that does not parse sets no expiry, and any expiry a server sets is
capped (`Expiry::said`, the only way its word becomes one).

### An empty message is a message

Zero bytes do not stand for an answer. Where a count of nothing also means "nothing yet" or
"the end", an empty message is lost: a WebSocket frame of no payload, written to a handler
that paused on it, was counted as taken and never given again. What was taken is its own
variant (`Took::All`, `Took::Part`), so an empty write not taken is held like any other.

### Origin-bound values only through the gate

What the application said for the first origin (credentials, an FTP account) must not reach
another, and what a server gave goes back to that server alone (an RTSP session id it set). An
RTSP session id the application sets is not of the first origin: it goes with every request, as
in C. C reads `data->set` at the point of use, so each use is a place to forget the check. Here the value is wrapped (`ForOrigin<T>`), and its only reader inside the
engine takes the gate's token (`get(&self, _: OriginTrusted)`), so a read without the decision
does not compile. A secret is never compared with `==`: equality on `ForOrigin` exists in test
builds only, and library code compares secrets with `same_secret`.

Where a value came from is part of the value, and survives every copy, default and conversion:
a copy of a handle copies a server-given value as server-given, with its origin, never as one
the application set; "absent" and "empty" stay two states where one is a wildcard. A copy that
rebuilds the value through the constructor meant for another source relabels it.

### A connection describes itself completely

A connection is reused when its description matches the transfer's. Anything that shaped the
connection but is not in that description is something no reusing transfer is asked about: the
shape of the reuse advisories (CVE-2022-27782, CVE-2023-27535, CVE-2023-27536, CVE-2023-27538).
So:

- set-up reads what it is set up with from the connection's route (`RouteCold`, `SshSetup`,
  `FtpSetup`, `LoginSetup`), taken once as the leg starts, never from the transfer's options:
  where C reads such a setting later in the set-up, the route still wins, and the difference
  is recorded in `DIVERGENCE.md`. A line protocol's login steps take a `LoginCx`, which lends
  no options;
- every comparison destructures its type by name, so a new field does not compile until it is
  compared or named with the reason it is not (`Route::reaches`, `RouteCold::suits`,
  `SshSetup::serves`), or compares the type whole by its `Eq`, where every field is compared
  alike (`LoginSetup`); what a reusing transfer need not ask alike is kept apart from such a
  type and named in the comparison with its reason (the login options, `RouteCold::login_options`,
  a login property upstream documents as not affecting reuse);
- a requirement the connection did not meet (a host key check, the SASL mechanisms allowed)
  gets a new connection, even where C reuses; the login options are not such a requirement;
- a connection a library makes for itself (libldap's own, `proto/ldap/local.rs`) is handed every
  setting the transfer has for its peer. The checks on our own connections do not run on it, so a
  setting the library cannot take, or refuses, fails the transfer before anything secret is
  sent (`refuse_ungivable`).

The same holds for every cache shared between transfers: whatever shaped a cached CA store,
TLS session or pooled connection is part of what the cache is keyed and compared by, or the
entry is that transfer's alone.

### What the application gave is taken where C reads it

The application may set an option from any of its callbacks, and the engine runs callbacks in
the middle of a protocol's exchange. A step that finds a value by its place in the live options
after a callback ran (the next recipient, the next quote command, the cookie string) reads a
list the callback may have emptied or replaced: an `expect` that aborts, or a command applied to
another command's arguments. Take the value where C reads it, shared rather than copied, and
have every later step read what was taken: FTP's postquote list as DONE starts, an SFTP quote
run's list as it starts (`QuoteRun`), the cookie string before the jar is traced. Where C reads
live at each step, read live, and let a missing entry end the list: SMTP's recipients and FTP's
quote and prequote commands, the place in the list counted from its head at each step as C
counts it; except a setting that shapes a pooled connection, which its route holds (above). A
list is walked across steps only through a cursor, `TakenCursor` for the first kind and
`LiveCursor` for the second (`options/mod.rs`): `Lines` gives no line by its place to anyone
else, so no index outlives the read that found it. Which a walk gets is C's read point, found by
changing the list from a callback mid-walk on the C build.

### What the application hands over is copied as it is handed

What an option points at is copied when it is set, unless the API documents that the
application keeps it alive while the handle has it. A list read in place at each transfer
reads lines appended later, and reads freed memory once the application lets the list go after
setting it. Every `curl_slist` option is copied at setopt (`set_list`, `header_list`), as C's frozen
lists are; the shim keeps no pointer to the application's list.

### A callback reaches only what it was lent

Every call into application code either lends the callback a frame through which its calls
reach the transfer, or lends nothing, and then the gate refuses what would reach a borrowed
handle or a held multi (`CURLE_RECURSIVE_API_CALL`), never panics on the borrow. An easy call
reaches a multi's core only counted as a call on it (`MultiStack::hold`), so a callback inside
it cannot take the core a second time; the uncounted reach is private to the gate.

### A call that blocks says what it took

A send that would block after the library took some bytes leaves the caller an unstated duty:
give the same bytes again. A shorter retry made rustls count bytes the caller no longer held,
and Schannel abort. A call that blocks either takes nothing or reports what it took; where a
library keeps the duty, it refuses a retry that breaks it, and the core refuses a count larger
than the bytes it handed down, or a retry of other bytes than the library holds (`TlsLayer::send`,
`TlsSession::holds`).

### A step that can wait is under way until it is done

"Asked for" is not "done". A handshake or a goodbye that would block was marked as made, and the
next step passed over it: a renegotiation was left half done, a goodbye never sent. A step's
state says under way, with what it waits for, and only the call that ends it says done. A result
that can be `Waiting` is matched on it, never taken as `Ok(_)`. What it waits for is in the result,
in a type with no "nothing": two TLS backends returned "not done" with no wait set, and the goodbye
stalled until its time was out; a GnuTLS handshake that met a warning alert did the same, with the
rest of the server's flight already read by the layer below. `tls::Farewell` waits on a way of the
socket or says it read on, and `tls::ShakeWait` on a way of the socket, on the application, or on
nothing outside the session, which runs it again: bytes already inside a library make no socket
event. Running again at once is one bounded step a pass, so the peer that causes it holds up
nothing else.

### The peer does not choose how long we work

Every loop driven by peer input returns to the multi after bounded work, and every wait taken
from the peer has a cap set by our side or the user. A layer says data is pending only when a
read would give something, or the transfer reads again and again for nothing: the capsule
layer answers from its parser, not its byte count (`CapsuleLayer::data_pending`). A delay the
peer names is clamped where it is read (`MAX_RETRY_AFTER`). A parse is linear in its input: a
scan stops at the first byte that settles its answer, and a search over offsets never reads a
run again from each one (FTP's 227 and 150 numbers, read one run of digits at a time).

Nor does a deadline bound a loop inside one step: the step's clock (`cx.now()`) stands still, so no
timeout passes in it. A loop a peer can keep going counts its laps and gives the step back, as the
readers do at `MAX_READS`. And a wait is timed from where it begins: every branch that enters it
restarts its timer first.

### A limit comes after the decision it depends on

A cut made before the ranking, or a size weighed before it is known whether the body is wanted,
gives the limit's answer to the wrong question: a search for cookies stopped at its cap in the
order they were stored, so a sibling host's pushed out the host's own, and a redirect whose body
is never read failed for its size. Rank first, then cut; decide what is delivered, then weigh it.

### A failure is not a count

A read that returns how much it got, with failure as a flag beside it or a state to ask for
afterwards (`ferror`, a failed close), lets the caller take a short count for the end: an upload
read from a stream that failed was sent short and reported complete, and a form file's failed
read ended its part where the body's size could not catch it. The read returns
`Result<usize, _>`, so "failed, but here are bytes" cannot be represented, and a close or flush
whose failure loses data returns its error to the save that depends on it. Where C reports
through a count and a flag, the binding turns the pair into the `Result` at once.

Every output the tool writes ends through a close that returns `Result<Closed, _>`, `Closed`
being `#[must_use]`: what may run only once the output is whole takes the `Closed`, and an
output whose close C does not look at ends through `Closed::ignored_as_c`, which names the
choice where it is made instead of leaving it to a dropped `Result`. A protocol that wrote a
file or a remote handle (`file:`'s upload, an SFTP file, libssh2's SCP channel) does the same
with `proto::closed::Closed`: the step that ends the transfer as done takes it, and a broken
transfer's close is let go of by name (`Closed::let_go`). Over libssh2 the states after the close
carry how the transfer ended (`End`), and DONE takes no other stop for success.

### An exchange ends when its awaited end is seen

An early goodbye, an answer still owed and a decoder never told of the end each look like an
exchange with nothing left to do. Success is made from the value only the awaited end gives (the
last reply, the final chunk, the decoder's own end), matched on what was awaited and what came
together, so a peer that ends sooner is an error and not a short success.

### Backends share a rule by sharing its code

A limit, a check or a safe write that holds for every backend, or for every path to one end,
lives in the layer they all pass through, so that one added later cannot omit it. Where one
backend must hold it alone, the test of it runs on each.

### Where the build trusts by default is said for that alone

The builder's environment, the files of the machine that builds and a feature's side effect are
not a choice of whom to trust. A default trust store comes from a setting made for it and nothing
else, and a combination of features that cannot honour it does not compile.

### One question, one answer

Two methods that answer halves of one question drift apart as layers override one and not the
other: an HTTP/2 proxy tunnel holding the origin's bytes said no input was pending, because its
liveness check chose the answer per branch while the fact sat in the tunnel's buffer, which
`data_pending` already reported. A question is answered in one place, from the state that holds
the fact, and every layer contributes to that place rather than overriding a second method.

### Foreign errors are typed, not defaulted

`unwrap_or_default()`, `.ok()` and `Err(_) => {}` on a foreign library's result turn a refusal
into a value that means something else: quiche's "stream stopped" became "nothing taken", and an
upload was offered again for ever. A binding returns the library's answer as an enum the caller
must match (`BodyRefused`; a TLS session's `RecvFailed` and `SendFailed`, each failure refused,
retryable or fatal, with no conversion that picks one for it). A library's answer to a check
passes only as the one value it gives for a pass: `LibraryAnswer::of` takes the answer and that
value, and every other answer is a mismatch. A check that validates a value
returns the validated value, so a caller has nothing to use after an `Err`: `alpn_negotiated`
returns the protocol to speak, and no backend sets one itself.

A protection refused is not tried again with less. A second, looser try names the one failure it
is for, and every other failure ends the attempt: a host name IDNA refused was converted again by
older rules, and a login went on when NTLM could not be ruled out. Nor is it passed over: a
setting that narrows whom to trust or which way to go is applied, or the transfer fails.

### A library's behaviour inside a call is tested, not assumed

What a foreign library does within one call (its own loops, what it buffers, the features it
cannot combine) shows in no signature: a goodbye read for as long as the peer sent, a session
resumed under ECH crashed. A scripted library does not have the real one's faults. Such a case is
a test against the real library, run over every backend that offers the feature, and a fault
found in one backend is looked for in the others in the same change.

### An unsafe module's safe surface is sound in any order

A safe function in an unsafe module must stay sound whatever the caller does before and after.
No reference into an object lives across a foreign call whose callback writes that object
through its own pointer; such an object lives behind that one pointer and is borrowed only
between calls (c-ares's `Answers`). A precondition on call order or on a library's lifetime is
an `unsafe fn` or a type, not a sentence in a `SAFETY:` comment no test checks.

### Lengths come from the thing they measure

A size kept beside the bytes it measures drifts from them: a converted upload announced with its
source's size, a control message's length tested in one place and its data read in another.
The length that goes on the wire is read from the built body only (`WireSize`), and a check and
the read it guards are one function. A count of bytes a TLS library sent or read is made from
the bytes it was given (`tls::Took`, `TlsSent::of`), so no library's answer reaches a caller as
more than them.

### Assert only what this module established

`assert!` and `expect` are for violated internal invariants. A state that peer input can reach
through another module's dispatch is not internal: there the function returns an error, or
takes a value only the right state can produce. A failed operation leaves its state failed, not
at a value that can be entered again (a TLS layer whose handshake failed stays failed, and so
does one whose session failed fatally after it: nothing more reaches the library, not even a
goodbye). A
failure returned once and not kept lets the next call go on as if nothing failed: each stage
that can fail keeps its failure as its own state, as a WebSocket decoder does outside the step. The same
holds for states an application can reach from its own callbacks: a handle added from inside its
own cleanup is refused with an error, not an `unreachable!`.

### Proofs, not booleans

Where a later step must only run after a check, the check returns a value only its module can make,
and the step takes it: `OriginTrusted` and `SameOrigin` from the gate, `HostVerified` from the SSH
host-key check, `Checked` from TLS verification (a resumed session's from the proof its ticket
carries), `ConnReady` from a login or the named absence of one, without which a protocol's connect
is not done. A `bool` at a decision point is a question someone answered elsewhere; an enum with a
variant per case names the answer, and two positional `bool`s are a call site waiting to swap them.
A proof is made from the fact itself, not from a flag about it: a head is final by its status code
(`FinalHead::of`), and every handler of state that outlives the response (cookies, HSTS, Alt-Svc,
Retry-After, the media type, the RTSP session) takes the token, so a 1xx or a 0xx head changes none
of it.

### Check, then change through what the check returns

A setter checks everything that can refuse it before it changes anything, and changes state
only through the value the check returns. A change made first and checked after leaves the
state half changed when the check refuses, or freed when it was still in use: a handle's
posted mime tree is let go of only through `ForPost::into_post`, which only
`attachable_to_post` makes, after it has refused a tree attached elsewhere or one that does not
rewind. Where two uses check different things, each has its own value: a tree checked for a
handle is not one checked against a part's root (`ForPart`). A step that depends on an earlier
one succeeding takes what that step returns, not a place in the statement order: the tool saves
an ETag only with the `Closed` its output's close returned.

### One door to the application's handlers

The write and header handlers are reached through `deliver` alone, which applies the pause and
the size limit in one place. A second caller is a second place to forget them. RTSP's
interleaved RTP goes the same way (`deliver::rtp`), under the same limit and cut to the same
size for the write handler; C's goes around both (#23804).

### Teardown claims before it calls out

An object being destroyed stops answering as live before any application code runs: a free
function, a lock function, a socket callback. Then a call back into it finds nothing to free
twice. A share clears its mark before its fields go and calls no lock function at cleanup; a
mime tree is marked as being freed, and stays allocated, until its parts' free functions have
run, and `curl_mime_free` refuses a tree so marked. No reference into the object is held across
the call out.

### A secret is zeroed where it is made

A password and everything that stands for it (a key, a Digest HA1, an HMAC result) lives only in
`Secret`, which zeroes its bytes as it goes, lends them and never moves them out. Each is built
at its full length first, so no reallocation leaves a copy behind in freed memory: the options'
password and bearer token (`ForOrigin::secret`), the proxy's password, a `.netrc` file and the
password it gives, and the URL's password and the copy `Url::get` decodes. Not yet so: user
names; the TLS key's password and the FTP account; a URL or proxy option as the application gave
it, credentials and all; the headers and messages a password is sent in (the Basic and Bearer
header values, the SOCKS authentication request); the buffers a password is percent-encoded
into, by `Url::set` and `Url::get`, which grow before they are made secrets; on Windows, the
text reader's chunk a `.netrc` file passes through; and the copies the tool and the C shim hand
out.

### Text enters another syntax through a type

Text from a URL, a script or a peer that becomes part of a command, an option's syntax or a path
is parsed into what it may be there, or quoted for it, by the only constructor of the type that
goes in: a server's file name with a backslash is a path on Windows, and a word starting with `@`
names a file. Text used as a key is brought to one form, and doing that twice changes nothing
(`CookiePath`).

### Nothing is destroyed before what replaces it is in hand

A target is emptied, cut or replaced only once the first read of what goes in its place has
succeeded, or the new content is written beside it and renamed over it (`save::replace`). A
`file://` upload opens its target whole, and only the body's first read gives it out, emptied
(`Unemptied::first_read`); an SFTP upload reads its first piece before it opens the remote file
to cut it (`Sending::read_first`). A source that fails at once leaves the target as it was.

What is written back over a file is all that was in it. A cache of hosts or services knows which
files it read to their end (`WholeFiles`), and only those are replaced as it is saved: one never
read, or read as far as a line it could not take, would come back with entries missing, and the
hosts lost are then asked for in clear text. The cookie jar, which may be written to a file it
never read, knows the files it began to read and did not finish, and leaves those. Either is told
that a file is all read only with the `AllRead` its last line gives.

### A record is checked, not trusted

Comments in an exhaustive destructure, and records such as a backend's `Residual`s, are prose:
the compiler checks the destructure, not the sentence beside a `_`. Where a record stands for a
decision, a test reads the record (two identities differing in any input give different keys; a
residual is asserted by the test that shows the weakness).

## What the build holds

A pattern a machine can check is checked by the build, so that code older than the pattern is
held to it as well. Clippy denies, for the whole workspace (`Cargo.toml`), a result let go of
with `let _`, text sliced at a byte offset, `unwrap`, `mem::forget`, a last match arm standing for
one variant, and allocation that cannot fail (`clippy.toml`). An exception is an `expect` with its
reason, at its line. Tests that read the sources (`crates/curl-sys-abi/src/lib.rs`) hold that
unsafe code is only where `CLAUDE.md` lists it, that no comparison a connection, session or
cached store is reused by passes over fields with `..`, and that the credential gate opens only
where it may. Settings told apart never share a TLS session
(`settings_told_apart_never_share_a_session`).

A pattern added to this file comes with its check, or with the reason no machine can hold it.

## Question C before copying it

C's behaviour is what we copy, and copying a weakness makes it ours. Before a behaviour is
ported, and again when a port changes one, ask of it, without waiting for a report:

- Who may learn a secret by it: another host, port or user, a proxy, a log, a file?
- What does it do when a check cannot be made, a setting is refused or a library says no: stop,
  or go on with less?
- What does it take an absent or empty value to permit?
- What does it reuse, and what of the new transfer's settings is not asked about?
- What can a peer make it do for ever, or as often as the peer likes?
- What does it destroy or overwrite before the replacement is in hand?

An answer that would trouble a user is put to the owner before the port lands, with what C does,
run on the C build, and what a difference would change for an application. Whether to differ is
the owner's decision, each time.

## Diverging from C for security

Observable behaviour follows C, except where C's behaviour is the weakness. Then the rewrite
does the safe thing: a new connection where C reuses one, an error where C proceeds, a refusal
where C aborts or corrupts. Each such divergence is the owner's decision, is recorded in
`DIVERGENCE.md` with the test that pins it, as what each side does. A weakness already public
(an upstream issue, a disclosed report) is described plainly, citing it; one not yet public
is described only in the private `build/UPSTREAM-REGISTER.md`, never in a tracked file or a
commit message, until it is. Run the C build on the case before writing the divergence, so
the entry rests on an observation.

Keeping a weakness private is only for one curl itself would treat as a vulnerability, judged
by its `docs/VULN-DISCLOSURE-POLICY.md` and its record. Its "not security issues" list rules
out, among others, flaws in experimental features, busy loops a timeout ends, and a server or
proxy the user chose doing what its position already allows. Such a flaw, and one upstream
has already dismissed, is an ordinary bug: described plainly in tracked text, it holds back
no push and needs no report to the security team. Judge each against the policy before
treating it as secret; do not default to secrecy.

## Reviews

Two kinds, both run after each batch of upstream security reports and at the end of a
large piece of work.

### What would have prevented it

For each upstream vulnerability report and security fix (GitHub issues labelled `vuln:*`,
disclosed HackerOne reports, upstream's fix commits):

1. Is the rewrite affected, or was it until a port fixed it? Reproduce it on both legs; a claim
   read from the code is labelled as such. Whether a ported fix's defect was ever here is read
   from our own history, at the port's parent, never inferred from C having had it.
2. The root cause in one line.
3. What language feature or design would have made it impossible here.
4. Whether the C idiom behind it is needed for C's observable behaviour, or internal shape only.
5. The class: search the tree for other instances of the same idiom, reachable or not.
6. A shield is shown, not argued: a `compile_fail` test that writes C's mistake and fails with the
   intended error, or a planted fault that puts C's shape back and is caught. Until then the row
   says "by reading".

Rank the structural changes by the classes they close against their cost. A patch is right only
where no type can hold the invariant (a foreign library's default, a policy); then the control
is a test against the real library.

A class that hits twice gets its structural change before the next merge, or the owner's written
reason why not. It does not wait in `BACKLOG.md` for another defect.

### The idiom audit

Sweep the tree for the patterns above, without waiting for a report:

- `Option` fields and parameters whose `None` is a policy, sentinels compared with `0` or `-1`,
  and a number beside a flag that says what the number means;
- reads that return a count with the failure kept elsewhere (`(usize, bool)`, `ferror`), and
  closes or flushes whose error is dropped where data depends on it;
- one question answered by two methods (`is_alive` beside `data_pending`), or by each branch;
- copies, defaults and conversions of a value whose source matters (`duphandle`, `Clone`);
- `bool` parameters and fields at decision points;
- options read from `Options` during connection set-up or in a protocol's connection state;
- options read by index, or read again, after a step that runs a callback;
- `assert!`, `expect`, `unreachable!` and indexing in modules that peer input reaches;
- flags set by `mark_*` at one site and read at another;
- two fields or containers that hold one fact;
- a value started anew with `..`, and what the fields it does not name forget;
- `Copy` types holding pointers, and pointers handed out through the ABI into storage that can
  move or be freed while the application holds them;
- narrowing with `try_from().expect` and unchecked subtraction of counts;
- `as` casts on lengths and offsets; `.ok()`, `unwrap_or_default()` and `Err(_) => {}` on a
  `Result`, a foreign library's above all;
- a loop within one step that a peer can keep going, and whether its laps are counted;
- a `RefCell` borrow, or a `&mut` into the core, held across a call into application code;
- a reference held across a foreign call that may call back;
- a call that may block after taking input, and what it asks of the caller's retry;
- `Ok(_)` over a result that can be `Waiting`, and a flag set before the call it records;
- `is_err()` followed only by a trace, and an `if let Ok(..)` chain with no `else`, on a check;
- a second, looser try after a refusal, and an arm that answers OK without acting;
- a kept answer with no end, and what a failed load leaves for a later save;
- a cap applied before the ranking or the decision it depends on;
- a decision taken from a URL's text beside the parser, and outside text put in a command or path;
- tests, comments and `DIVERGENCE.md` entries that state a permissive result as right;
- comments that claim a property a test does not check.

A pattern added here is searched for over the whole tree when it is added: code older than a rule
was never written to it.

Every review includes a critique of what the last round landed, as a step, not an option: one
read-only pass over the round's fixes, since each fix is a new design and its gaps are the next
round's findings.

### Every finding

- is re-read at the cited lines before it is acted on; a reviewer's claim is a hypothesis;
- is fixed with a test armed by breaking the fix, and a sabotage entry where it guards an
  invariant;
- is labelled "C weakness" where C behaves the same and the behaviour is a weakness, which
  routes it to the private register.
