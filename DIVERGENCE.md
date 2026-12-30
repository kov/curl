# Where the rewrite differs from C

The rewrite does what the C does, except where the C's behaviour is a clear bug (see
`CLAUDE.md`), is undefined by its API, or hands out something the rewrite does not have. Each
such difference is deliberate and permanent, and is listed here with the test that pins it: the
test asserts the rewrite's behaviour and its comment says what C does. Behaviour not built yet is
not a difference: it is tracked in `MILESTONES.md`. The last section is the exception, and says
so: weaknesses kept because C has them.

## Failures C reports as success

- **An MQTT broker that disconnects before it did what it was asked fails the transfer.** A
  `DISCONNECT` ends a subscription in success, once the broker accepted it. One that comes
  before the broker accepted the connection or the subscription fails here with
  `CURLE_WEIRD_SERVER_REPLY` (8), "Broker disconnected before it answered". C ends in success
  on any (`mqtt_doing`): against a broker that answers `CONNECT` with it, a publish exits 0
  with nothing published. Run on the C build too. Pinned by
  `a_disconnect_before_the_answer_fails` (`crates/curl-core/src/proto/mqtt/tests.rs`).
- **A TFTP options acknowledgement after the first block is ignored.** Once a block has come,
  a repeated `OACK`, which UDP may deliver, changes nothing. C's `tftp_rx` sets its block back
  to 0 and acknowledges the options again, so the server's next block 1 is written a second
  time, and the transfer succeeds with a file that is not the server's. Run on the C build
  too. Pinned by `an_oack_after_a_block_is_ignored` (`crates/curl-core/src/proto/tftp/tests.rs`).
- **A WebSocket upload whose read function gives more than the frame it started fails.** A
  read function that starts a frame of a length (`curl_ws_start_frame`) and returns more bytes
  than are left of it fails the transfer with `CURLE_READ_ERROR` (26), saying how many of
  each. C's `cr_ws_read` puts what fits in the frame, drops the rest, and says nothing. Not
  run on C. Pinned by `a_read_past_the_frame_it_starts_fails`
  (`crates/curl-core/src/proto/http/tests/ws.rs`).
- **An upload that cannot be read fails.** `curl -T dir URL`, or any upload whose file fails a
  read, exits 26 (`CURLE_READ_ERROR`). C's tool takes the failed read for the end of the file,
  sends what it has (nothing, for a directory) and exits 0. A sample of 161 shell scripts on
  GitHub using `-T` (measured 2026-10-21) had no argument that could name a directory. Pinned by
  `an_upload_that_cannot_be_read_fails` (`crates/curl-tool/tests/transfers.rs`).
  To a `file://` URL, an upload that fails before its first read gives anything (a read that
  fails, an abort, a pause) leaves the target as it was: the file is opened keeping what it
  holds and emptied only once that read has gone well. C's `file_upload` opens it with
  `O_TRUNC` first, so `curl -T dir file:///path` empties `path` (curl/curl#24298). Measured
  against the C build: `-T dir`, and `-T -` with a directory as standard input, empty an
  existing target and exit 0; the rewrite exits 26 and leaves it whole. A target that does not
  exist is still made, empty, on both. Pinned by
  `an_upload_failing_before_its_first_byte_leaves_the_file`
  (`crates/curl-core/src/proto/file/tests.rs`).
  To an `sftp://` URL, an upload that would empty its file (neither appended nor resumed)
  reads the body's first piece before it opens the file: one that fails or aborts there leaves
  the file as it was, and makes none that is missing. C opens the file emptying it, or makes
  it, before the first read, on both SSH backends. Measured against OpenSSH's server: on
  `-T dir` the C build with libssh2 empties an existing file and exits 0, and the one with
  libssh empties it, or makes a missing one, and exits 55; libssh2's empties it on `-T -`
  with a directory as standard input too, and with a read callback that aborts it empties the
  file, or makes a missing one, and fails with 42. The rewrite's tool exits 26 and leaves the
  file whole, or makes none. The first read is so made before the open, also where the server
  then refuses the file, which C refuses before any read. An empty body empties the file on
  both. A first read that pauses, or that the send limit holds back, reads nothing, and the
  file is then opened, emptied, as in C (read from the code). An append or a resume opens the
  file before the first read, as C does. SCP is unchanged: the server's `scp -t` writes the
  file, and a read callback that aborts leaves it whole on the C build. Pinned by
  `an_upload_failing_before_its_first_byte_leaves_the_file` and
  `an_upload_s_first_piece_is_read_once_across_its_opens`, each in
  `crates/curl-core/src/proto/ssh/tests.rs` and `crates/curl-core/src/proto/ssh/libssh2/tests.rs`.

- **A file of lines that cannot be read fails the command line.** A file read a line at a
  time, `-K file`, `--url @file`, `-H @file`, `--proxy-header @file` or `-F
  'name=value;headers=@file'`, that opens but fails a read, such as a directory, fails the way
  each option fails a line C's `my_get_line` (`src/tool_parsecfg.c`) sets its error flag for:
  an error reading a file (exit 26), and for `-F` `Failed to read field headers` and a bad use
  of the option (exit 2). C's `get_line` takes the failed `fgets` for the end of the file:
  `curl -K dir URL`, `curl --url @dir URL`, `curl -H @dir URL` and `curl -F
  'a=b;headers=@dir' URL` fetch `URL` and exit 0, the file read as empty. Measured against the
  C build. Pinned by `a_file_of_lines_that_cannot_be_read_fails`
  (`crates/curl-tool/tests/transfers.rs`) and `a_header_file_that_cannot_be_read_is_refused`
  (`crates/curl-tool/src/form.rs`).

- **A `file://` directory listing whose read fails partway is a read error.** A `readdir()`
  failing partway through a listing ends the transfer with 26 (`CURLE_READ_ERROR`). C's
  `file_do` (`lib/file.c`) takes it for the listing's end and succeeds with the listing
  truncated. Pinned by `a_listing_failing_partway_fails`
  (`crates/curl-core/src/proto/file/tests.rs`).

- **An environment variable whose copy cannot be allocated is out of memory.** The proxy
  variables (`http_proxy`, `NO_PROXY` and the rest), `NETRC` and `HOME` for the `.netrc` file,
  and the tool's `CURL_HOME`, `XDG_CONFIG_HOME` and `IPFS_PATH` are copied as they are read; a
  copy refused fails the transfer or the command with `CURLE_OUT_OF_MEMORY`. C's `curl_getenv` returns NULL then, which reads as unset: a proxy the
  environment names is passed over and the transfer goes direct. Pinned by
  `a_refused_copy_is_out_of_memory` (`crates/curl-os/tests/env_oom.rs`) and
  `finds_the_file_as_c` (`crates/curl-core/src/netrc.rs`).

- **`-f` keeps a failure it gives up retrying for its wait.** With `--fail` or
  `--fail-with-body`, `--retry` and `--retry-max-time`, a response that would be tried again
  but whose `Retry-After:` would go past the limit fails the command, 22, as the same response
  does with no retries left. C's `retry_sleep` (`src/tool_operate.c`) gives up the retry there
  and `retrycheck` returns `CURLE_OK`, so after `curl: (22) The requested URL returned error:
  503` C exits 0, and `%{exitcode}` says 0. Measured against the C build with `curl -sS -f
  --retry 3 --retry-max-time 10` and a 503 with `Retry-After: 60`. Pinned by
  `a_failure_not_retried_for_its_wait_still_fails` (`crates/curl-tool/tests/http.rs`).

- **wolfSSL over QUIC passes a peer's name only on the library's match.** After an HTTP/3
  handshake, C's `Curl_vquic_tls_verify_peer` (`lib/vquic/vquic-tls.c`) fails the name check
  only when `wolfSSL_X509_check_host` returns `WOLFSSL_FAILURE`; its other failure,
  `WOLFSSL_FATAL_ERROR`, which a `WOLFSSL_SMALL_STACK` build returns when decoding the
  certificate fails to allocate, counts there as a match. The rewrite takes only
  `WOLFSSL_SUCCESS` as a match, as C's TCP path does, and fails the connection with 60 on any
  other answer. Read from wolfSSL 5.9.4's source; not reproduced, the builds here not being
  small-stack. Pinned by `a_peer_passes_its_check_only_where_the_library_says_it_matches`
  (`crates/curl-wolfssl/src/tests/quic.rs`).

## Loops C never leaves

- **A form part's read function answering -2 fails the transfer.** -2 is
  `CURL_READFUNC_STOP_FILLING`, which no part's read function may give; here it is a read error,
  26 (`CURLE_READ_ERROR`). C's `read_part_content` (`lib/mime.c`) takes it for "nothing now" and
  asks the function again for ever: measured against the C build, the transfer had not returned
  when a 10 s `timeout` killed it. Pinned by `a_part_read_answering_stop_filling_fails`
  (`crates/curl-sys-abi/src/handle_tests.rs`).

- **A GSS-API status the library has no words for is said without them.** SOCKS5's GSS-API
  method lays a failed call's status out as `check_gss_err` does (`lib/socks_gssapi.c`), the
  major code's text, `.\n`, the minor code's; for each it asks `gss_display_status` once. C asks
  again while the call fails and says no more follows (`while(!msg_ctx)`), which is for ever for
  a minor code the library does not know: measured against the C build with its GSS-API stub,
  whose `C` answer to a Kerberos context fails with such a code, the transfer had not returned
  when a 10 s `timeout` killed it. Here it fails, 97, the minor code's text empty. Pinned by
  `a_status_without_words_is_said_without_them` (`crates/curl-gssapi/tests/socks.rs`). MIT
  krb5's alone: GNU GSS has words for the stub's code, and C's GNU GSS build says them and
  fails, 97, as here (measured 2026-11-07).

- **An SFTP upload with `--ftp-create-dirs` makes the directories once.** When the file
  cannot be opened, the directories up to it are made, and an open refused again fails the
  upload, as C's libssh2 code does (`secondCreateDirs`, `lib/vssh/libssh2.c:1022`). C's libssh
  code, whose library the rewrite binds, sets the same flag for an upload and reads it only
  for a directory to list, so a server that keeps refusing the file is asked to make the
  directories again for as long as it refuses. Measured 2026-11-01 on C's libssh build,
  uploading to a path that is a directory, which OpenSSH's server refuses with
  `SSH_FX_FAILURE`: 4900 rounds in 5 s, when `timeout` killed it; here one round, exit 79.
  Pinned by
  `a_file_refused_again_is_not_tried_again` and `missing_directories_are_made_once`
  (`crates/curl-core/src/proto/ssh/tests.rs`).

- **An SSH server's flood does not hold a transfer past its time limit, over libssh2.** libssh2
  reads on inside one call for as long as packets come, those it drops (`SSH_MSG_IGNORE`) among
  them, and C, whose limits are checked between its steps, waits for the call. Measured
  2026-12-28 with libssh2 1.11.1, `-m 3` and a server that sends 32000-byte packets for 40 s in
  place of answering: C gave up after 6 to 17 s directly, and after 29 to 40 s through an HTTPS
  proxy; the flood's end is the only bound. Here a call stops once the session read 1 MiB, the
  limits are checked, and it goes on. Pinned by `a_flood_does_not_hold_a_call`
  (`crates/curl-libssh2/src/tests.rs`) and `every_call_that_waits_is_made_again`
  (`crates/curl-core/src/proto/ssh/libssh2/tests.rs`).

## Waits C spins through

- **An FTPS download waits on its data connection while the file's bytes are late.** A data
  read that would block is tried again at once only for input the data connection holds. C's
  FTP filter also asks the control connection (`cf_ftp_data_pending`), whose OpenSSL filter
  says input may be pending from the last reply read until a read finds none
  (`input_pending`); nothing reads the control connection while the file is read, so each
  read that would block marks the transfer to run again (`sendrecv_dl`) until the bytes come.
  Measured 2026-12-02 against the C build with OpenSSL, the file sent a second after `150`:
  61382 `sendrecv_dl() no EAGAIN/pending data, mark as dirty` lines and 1.0 s of CPU in a
  1.05 s wait; here none, and no CPU time. Pinned by
  `a_data_read_that_would_block_waits_whatever_the_control_tls_says`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

- **A SOCKS proxy's answers are read as they come while the destination's name resolves.** With
  `socks4` or `socks5`, whose destination is looked up here, C holds the whole handshake back
  until the lookup ends, and the proxy's socket, readable meanwhile, wakes the transfer over
  and over: measured 2026-12-25, some 400 rounds in one lookup. Here each answer is read as it
  comes, and the handshake waits for the name only where it needs the address. The bytes sent
  are the same. Pinned by `a_late_socks_target_is_asked_before_the_setup_is_entered`
  (`crates/curl-core/src/proto/http/tests/setup_trace.rs`).

## Waits C puts off

- **A resolve's sooner wait is not replaced by an older one's.** While a connection is set up,
  each DNS filter of its chain arms the transfer's one name timer (`ASYNC_NAME`) for each
  resolve it keeps, the newest first, each for its own wait, and the trace says each, `[TIMER]
  [ASYNC_NAME] set for N us`, as C's does (`cf_dns_adjust_pollset`, `Curl_resolv_pollset`,
  `Curl_async_pollset` in `lib/`). In C the last armed stands: the oldest resolve's wait. With
  an origin's HTTPS record and its addresses both resolving over c-ares, the record's wait,
  up to the resolve's time left (300 s with no timeout set), replaces the sooner one c-ares
  gives for the newer AAAA query's resend, about 2 s, so a lost DNS packet is not sent again
  until other activity or the connect timeout; measured against C's debug build over c-ares
  with pytest's `test_21_09`. Here, where the last armed is not the soonest, the soonest is
  armed once more after the walk, so its line is traced too: one `set for` line more than C's
  in such a pass, the last naming the wait that stands, and the `[TIMER] [ASYNC_NAME] expires
  in` lines that follow show that sooner wait where C's show the older one. A pass whose last
  armed is already the soonest, as with a single resolve, traces as C's does. Pinned by
  `each_dns_filter_arms_the_name_timer_for_each_resolve_kept`
  (`crates/curl-core/src/multi/late_tests.rs`).

- **An HTTP/3 proxy's `CONNECT` sets the QUIC timer.** Over ngtcp2, C sets a transfer's QUIC
  timer after each round of reads and sends, but not in the steps that send the tunnel's
  `CONNECT` and wait for its answer (`cf_h3_proxy_tunnel` in `lib/vquic/cf-ngtcp2-proxy.c`), nor
  as its connect ends with the handshake (`Curl_cf_ngtcp2_cmn_connect`): the timer the handshake
  set stands. Once that has fired, nothing wakes the transfer at the time ngtcp2 would send a
  lost `CONNECT` again, so it waits for other activity or the connect timeout. Here both steps
  set the timer as the library asks, so a lost `CONNECT` is sent again in time, and the trace
  has `[TIMER] [QUIC] set for` lines between `CONNECT start` and the tunnel's being up where C's
  has none. Through h2o the C build traced none there in 2 runs, and waited 3 ms where the
  rewrite waited 1 ms, then 29 ms; a lost packet was not run on C, its wait is read from the
  source. Pinned by `an_http3_proxy_s_connect_sets_the_quic_timer`
  (`crates/curl-core/src/proto/http/tests/h3_trace.rs`).

- **An FTP data connection's connect limit wakes the transfer.** The limit of
  `--connect-timeout` (300 s without one) counts from the data connection's start, but the
  timer that wakes the transfer for it, `CONNECTTIMEOUT`, is armed only as the transfer starts
  (`mstate_process_setup` in `lib/multi.c`), so it fires before the limit is up. Where no other
  timer is due then, as when the data address of an `EPSV` or `PASV` answer is silent, C ends
  the transfer at its next wake, whatever brings it: the tool polls at least once a second, an
  application driving the multi by its sockets and timer may wait much longer. Here the timer,
  fired while the data connection is still being made, is armed again for what is left, traced
  `[TIMER] [CONNECTTIMEOUT] set for N us`; a transfer whose data connection is made before the
  timer fires traces as C's. With `--connect-timeout 2` and a silent data address, 5 of 48 runs
  of the C debug build took 3 s. Pinned by
  `a_silent_data_address_is_woken_at_its_own_connect_limit`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

## Waits C makes blocking

- **SOCKS5's GSS-API messages are sent and read as the socket lets them.** C makes the socket
  blocking for the whole RFC 1961 exchange (`Curl_SOCKS5_gssapi_negotiate`, then
  `Curl_blockread_all` for each reply), so every other transfer of the multi waits on the proxy
  until it answers or the transfer's time runs out. Here each message is a state of the SOCKS
  handshake, sent and read without blocking, the other transfers going on meanwhile. The bytes
  on the wire, the lines said, and a read whose time runs out failing the method (97, "Failed
  to receive GSS-API authentication response.") are C's, measured against the C build with its
  GSS-API stub and a hand-rolled RFC 1961 proxy. While a message waits, the SOCKS filter says
  the pollset in C's GSS-API state, `[SOCKS] adjust pollset in (8)` or `out (8)`, a line C never
  says. Pinned by `a_socks5_proxy_authenticates_by_gss_api`,
  `an_unanswered_message_fails_its_read_when_the_time_is_out` and
  `a_gss_api_wait_is_said_in_its_state`
  (`crates/curl-core/src/proto/http/tests/socks_gss.rs`).

- **IMAP's answer after a FETCH or an APPEND, SMTP's after a mail's body, and FTP's after a
  transfer's data and after each command that follows it, are awaited without stalling the
  multi.** C reads the tagged answer that follows a fetched literal, or an APPEND's body and its
  empty line, in `imap_done`, the answer to a mail's body and its end-of-data dot in
  `smtp_done`, and FTP's 226 and the answers to `-Q -command`s in `ftp_done`, blocking
  (`imap_block_statemach`, `smtp_block_statemach`, `getftpresponse`, `ftp_sendquote`), so every
  other transfer of the multi waits on the server. Here the transfer waits in DONE
  for what the answer's read waits for, the others going on meanwhile; the bytes on the wire,
  the trace but for the wait's pollset lines, the progress meter, the timing and the result
  are C's. Measured against the C build with `curl -Z` and a server that answers a second
  late: C's `LIST` beside an APPEND took 1.003 s, ours 1.5 ms; C's `VRFY` beside a mail, to a
  server that greets half a second late, took 1.005 s, ours 0.504 s; measured 2026-10-30, C's
  FTP download beside one whose 226 comes a second after its data, from a server greeting it
  half a second late, took 1.051 s, ours 0.551 s. A protected data connection's TLS
  handshake, which C makes blocking (`ftp_initiate_transfer`, `Curl_conn_connect` with
  `blocking`), waits the same way: for the server's flight as a connection's own handshake
  does, the other transfers going on meanwhile. Its bytes on the wire and its result are C's,
  and so is what the end of C's connect says: the handshake's time (`PGRS-APPCONNECT`,
  `%{time_appconnect}`) and "Established 2nd connection", after the handshake. Not said are
  the blocking connect's waits, `do poll` and `Curl_poll() -> 1`, which the multi's pollset
  and wait lines stand in for; their timing was not measured against the C build. As C's blocking connect
  polls the data connection alone, so does the transfer's pollset while a passive data
  connection's handshake waits: input the control connection's TLS holds unread is no reason
  to run again (`a_data_connection_s_handshake_waits_on_it_alone`). A resolve of the data
  connection's name still going on through its handshake is looked at in each call, as C's
  DNS filter does, but C's threaded resolver hands its answers over only in the multi's own
  run (`Curl_async_thrdd_multi_process`, with `ENABLE_INTERNAL_WAKEUP`), never inside the
  blocking connect: an AAAA answered meanwhile is not taken, and goes with the filter as the
  chain connects. Ours takes it and says it (`Host ... was resolved.`), as C does over c-ares;
  `a_data_connection_s_late_resolve_lasts_through_its_tls` pins it.
  The same holds for the goodbye on a closing connection: POP3's and SMTP's `QUIT` and IMAP's
  `LOGOUT` await a reply as C's do, but in the shutdown set, the other transfers going on
  meanwhile; FTP's connection, as C's, says no goodbye. So an application driving the multi by
  its socket callback may be told to watch a plain connection for input while it waits, and
  hears its removal later, where C closes it before DONE ends. Both give up after a second
  with nothing more of the answer, and within the shutdown's 2 s. What ends the wait differs:
  C's SMTP and IMAP waits end at the first byte that can be read, which they leave unread
  (their state machines fail without the transfer's state, `FAILED_INIT`), where ours read a
  whole reply, IMAP's the tagged one after its `BYE`; C's POP3 reads a whole reply, as ours
  does. A whole reply is read no further than 64 KB, as much as C holds of one
  (`DYN_PINGPPONG_CMD`): past that the connection closes with the rest unread, as C's SMTP and
  IMAP do after the first byte. Measured against the C build: a silent server is let go after
  1.03 s, and a partial reply at once by C's SMTP and IMAP. A connection awaiting its answer
  stays in the set past the set's cap, which C's never meets, up to twice the cap; past that,
  and where there is no set or no memory to grow it, the answer is waited for in place,
  blocking the multi as C does. A new connection that needs the room such a connection holds
  under `CURLMOPT_MAX_TOTAL_CONNECTIONS` or the host limit waits for the answer where C's
  disconnect blocks for it (`pop3_disconnect` and the others): C, too, connects to the next
  host only after the answer, but its multi is blocked meanwhile. Pinned by
  `a_transfer_needing_room_waits_for_the_answer_to_quit`,
  `an_endless_answer_to_quit_is_read_no_further_than_64_kb`,
  `quit_waits_a_second_for_its_answer`,
  `quit_waits_for_an_answer_no_longer_than_a_second_of_silence` and
  `quit_awaiting_its_answer_stalls_no_other_transfer`
  (`crates/curl-core/src/proto/pop3/tests.rs`),
  `a_full_set_keeps_those_awaiting_an_answer_to_twice_its_cap`,
  `room_held_by_a_goodbye_awaiting_its_answer_is_waited_for`
  (`crates/curl-core/src/multi/shutdown_tests.rs`),
  `quit_waits_a_second_for_its_answer`
  (`crates/curl-core/src/proto/smtp/tests/over_the_wire.rs`),
  `logout_waits_for_its_tagged_answer_past_its_bye`
  (`crates/curl-core/src/proto/imap/tests/over_the_wire.rs`), and by
  `an_answer_awaited_in_done_stalls_no_other_transfer`
  (`crates/curl-core/src/proto/imap/tests/over_the_wire.rs`,
  `crates/curl-core/src/proto/smtp/tests/over_the_wire.rs` and
  `crates/curl-core/src/proto/ftp/tests.rs`), and by
  `a_handshake_after_auth_stalls_no_other_transfer` and
  `a_data_connection_s_handshake_stalls_no_other_transfer`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

- **A TELNET exchange leaves the multi's other transfers moving.** C runs the whole exchange
  in `telnet_do`, polling in its own loop until the server closes (`lib/telnet.c`), so every
  other transfer of the multi waits for it. Here each pass of that loop is a step of the
  transfer's DO, the others going on meanwhile. Measured 2026-11-01 with `curl -Z` and a
  TELNET server that closes after a second, beside an HTTP server that answers in 0.3 s: the
  HTTP transfer took 1.304 s on C's build, 0.301 s here. The trace says the rounds after the
  first in DOING, where C's say them all in DO. Pinned by
  `an_exchange_stalls_no_other_transfer` (`crates/curl-core/src/proto/telnet/tests.rs`).

- **Schannel's sends and renegotiations wait without stalling the multi.** C's
  `schannel_send` sends each record whole, waiting on the socket (`SOCKET_WRITABLE` with the
  transfer's time left) whenever it takes only part, and `schannel_recv_renegotiate` waits on
  the socket, up to `MAX_RENEG_BLOCK_TIME`, for the direction the renegotiation needs (TLS
  1.3's tickets take every connection through it), so every other transfer of the multi waits
  for the peer meanwhile. Here the session keeps what is left of the record, or where the
  renegotiation stands, says what it waits for, and is called again once the socket is ready:
  the rest of the record goes before anything else, a renegotiation's token and the goodbye
  among them, and the renegotiation's own time limit and failure text are C's. The bytes on the wire are C's; the waits are not timed against C's
  build. The renegotiation's wait has no test of its own. Pinned by
  `a_record_half_sent_is_waited_for_by_the_multi` and `a_goodbye_waits_for_a_record_half_sent`
  (`crates/curl-schannel/tests/peer.rs`, Windows only).

- **The wait for TLS to end after FTP's `CCC` leaves the multi's other transfers moving.** C
  waits in `Curl_ssl_cfilter_remove` (`vtls_shutdown_blocking`), so every other transfer of the
  multi waits on the server's close_notify. Here it waits in the state after `CCC`, for what
  the shutdown waits for, the others going on meanwhile. The commands that follow and the
  result are C's. Measured 2026-11-01 with `curl -Z`, active `CCC` and a server whose
  close_notify comes a second after its answer, beside an HTTP server that answers in 0.3 s:
  the HTTP transfer took 1.007 s on C's build, 0.303 s here, both downloads then sending the
  same commands and exiting 13. Pinned by `a_ccc_s_shutdown_stalls_no_other_transfer`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

- **An SFTP or SCP transfer over libssh2 taken out of the multi midway does not wait for the
  server.** C's `curl_multi_remove_handle` runs `sftp_done` or `scp_done`, which close the file
  or end the channel blocking (`ssh_block_statemach`) until the server answers or the
  transfer's time runs out, with no bound when none is set. Measured 2026-12-21 against the C
  build, uploads to an sshd stopped midway and removed: with no timeout the removal had not
  returned after 40 s, with a 5 s one it returned after 5.4 s. Here the removal's DONE makes
  one pass that does not wait (`[SSH_SFTP_CLOSE] statemachine() -> 0, block=1`, or
  `[SSH_SCP_SEND_EOF]`), gives the rest up, and closes the connection, whose goodbye waits a
  second at most and then frees what is left: an SFTP file whose close is still unanswered
  then never gets as far as the session's disconnect. Against a server that answers, both
  builds say the whole goodbye. Pinned by
  `a_transfer_removed_midway_gives_its_close_up`, with the goodbye's bound by
  `the_goodbye_waits_a_second_at_most` and `the_goodbye_frees_all_past_its_deadline`
  (`crates/curl-core/src/proto/ssh/libssh2/tests.rs`).

- **An SCP channel that does not open fails the transfer, though libssh2 says no error.** C takes
  the failure from the session's last error (`libssh2_session_error_to_CURLE`,
  `lib/vssh/libssh2.c`), which is none for `LIBSSH2_ERROR_NONE`, and goes on without a channel.
  Here it is a failure: 25 for an upload, 79 for a download. No server is known to bring it
  about. Read in C, not run on it. Pinned by `scp_s_channel_as_c_drives_it`
  (`crates/curl-core/src/proto/ssh/libssh2/tests.rs`).

## Replies C waits for without asking

- **A message named without a mailbox is listed, and the list ends the transfer.**
  `imap://host/;UID=1`, or `;MAILINDEX=1`, names no mailbox to select, so `LIST "" *` is sent,
  as C sends it, and its answer ends the transfer. C's `imap_done` then waits for a FETCH's
  answer (`IMAP_FETCH_FINAL`) whenever the URL names a UID or an index, whatever was sent: no
  FETCH went, so none comes, and C fails the transfer with 28 once the server's time to answer
  runs out (`PINGPONG_TIMEOUT_MS`, 60 s unless set), or at the transfer's own limit if sooner.
  Measured 2026-12-20 against the C build and a server answering the greeting, `CAPABILITY`
  and `LIST` and then keeping the connection open: for both URLs C entered `FETCH_FINAL` after
  the `LIST` and had not returned when a 10 s `timeout` killed it; left alone, it failed with
  28 after 60.0 s. The rewrite's tool ended at once with the list, exit 0. Pinned by
  `a_message_without_a_mailbox_is_listed_and_not_waited_for`
  (`crates/curl-core/src/proto/imap/tests/over_the_wire.rs`).

- **A mail taken out of the multi with its body unsent is not waited for.** C's
  `curl_multi_remove_handle` runs `smtp_done`, which waits blocking for the answer to the end
  of the mail (`SMTP_POSTDATA`) though the end-of-data dot was never sent: no server can
  answer, and the removal returns only when the server's time to answer runs out
  (`PINGPONG_TIMEOUT_MS`, 60 s unless set) or the transfer's own, failing with 28
  (`smtp_done(status=0, premature=1) -> 28`). Measured 2026-12-21 against the C build and a
  local server, the mail removed half a second into its body: C's removal took 59.5 s, 4.5 s
  with a 5 s server timeout, 2.5 s with a 3 s transfer timeout; the rewrite's took 0.1 ms in
  each. Neither build sends the dot or `QUIT` (the connection is within the body, where either
  would be read as more of it), and both close the connection, as the server's log shows.
  Pinned by `a_mail_removed_with_its_body_unsent_closes_its_connection`
  (`crates/curl-core/src/proto/smtp/tests/over_the_wire.rs`).

## Bodies C cannot send again

- **A request reset with HTTP_1_1_REQUIRED is over without a word.** When a server resets an
  HTTP/2 stream with `HTTP_1_1_REQUIRED` on a fresh connection, the request is made again in
  HTTP/1.1. C's verbose trace says "Empty reply from server" of the request reset as it makes
  it again, though the transfer then succeeds; here nothing is said of it. Measured against the
  C build. Pinned by `an_upload_downgraded_to_http_1_1_is_sent_again_from_its_start`
  (`crates/curl-tool/tests/http.rs`).

- **HTTP/3 early data a server refuses is said refused and sent again.** A server that has lost
  the ticket's key, or refuses early data, says so in its TLS handshake. The caller of ngtcp2 is
  to tell it, as its crypto for OpenSSL, GnuTLS and wolfSSL does not; C does not, asks
  ngtcp2, and says the early data accepted (`CURLINFO_EARLYDATA_SENT_T` and `%{tls_earlydata}`
  positive). The request then goes only as ngtcp2 takes its packets for lost, and where the
  server offers less than the ticket remembers, as one run again with smaller windows does,
  ngtcp2 fails the connection: 55, `ERR_PROTO`. Measured 2026-12-28 against nghttpx restarted
  between two transfers with `--tls-earlydata`, over all three libraries. The rewrite asks the
  TLS library, reports the count negative, as over TCP, and sends the requests again from the
  start on the same connection, as RFC 9001, section 4.6.2, has a client do, saying "early data
  refused, request sent again" of each stream in the HTTP/3 trace. Pinned by
  `refused_early_data_is_sent_again` and
  `refused_early_data_past_the_server_s_streams_is_refused` (`crates/curl-ngtcp2/tests/caddy.rs`).

## Options C loses

- **`--silent` keeps an upload of standard input without blocking quiet.** `curl -s -T . URL`
  draws no progress meter. To let the paused upload go on, C's tool sets `CURLOPT_NOPROGRESS`
  to 0 with a progress callback (`tool_readbusy_cb`, `src/tool_cb_rea.c`) that has the library
  draw its meter unless `--no-progress-meter` or output to a terminal says not to: `--silent`
  is not counted, and C draws the meter on standard error under `-s`. Measured against the C
  build. Pinned by `a_silent_upload_of_standard_input_draws_no_meter`
  (`crates/curl-tool/tests/http.rs`).

## State C carries across transfers

- **A Digest challenge refused as malformed leaves nothing behind.** C reads a challenge into
  the handle's Digest state before it checks it (`Curl_auth_decode_digest_http_message`), and
  forgets a refused one only if it gave no nonce (`Curl_input_digest`): one with a nonce,
  refused for a `-sess` algorithm without a qop or for an `algorithm` it does not know, stays
  there, the unknown name kept as the server wrote it. Here a challenge that does not read
  leaves an empty state, and an algorithm is kept only where it is one the build knows, with the
  name the server spelled it with. A well-formed challenge refused only because a nonce was
  answered already and the new one is not called stale is kept, as C keeps it: an application
  retrying with other credentials answers it (test 2027). Read from the code. Pinned by
  `reads_digest_challenges_as_c` (`crates/curl-core/src/auth/http.rs`).

- **`--etag-compare` sends one `If-None-Match:` a transfer.** Each transfer of a URL pattern
  reads the file again and sends its ETag once. C's `etag_compare` (`src/tool_operate.c`) adds
  the header to the operation's own list, `add2list(&config->headers, header)`, for every
  transfer it makes, so the n-th transfer of `curl 'http://h/{x,y}' --etag-compare f` sends n
  of them, the earlier files' ETags first. Measured against the C build. Pinned by
  `each_transfer_compares_one_etag` (`crates/curl-tool/tests/http.rs`).

- **An `--etag-save` file that does not open passes over its operation.** The warning is
  given, the rest of the operation's URLs are not transferred, and the next operation runs as
  given; with none, `no transfer performed` and exit 26 as in C. C's `single_transfer` breaks
  out leaving the operation's URL walk (`state->urlnode`) where it was: the next operation's
  options are applied to this one's URL, and its own URLs are not reached. `curl --etag-save
  nowhere/t http://a/ --next http://b/` warns, then fetches `http://a/` with the next
  operation's options and says `(3) URL using bad/illegal format or missing URL` instead of
  fetching `http://b/`; with a pattern, `http://a/{x,y}`, it exits 3 without a word. Measured against the C build.
  Pinned by `an_etag_file_that_does_not_open_passes_over_its_urls`
  (`crates/curl-tool/tests/http.rs`).

- **On Windows, every `-T .` of a run reads standard input's one relay.** The first sets up
  the thread that reads standard input into a loopback connection, and each later `-T .` reads
  the same connection, so what the thread has read goes to the next upload. C keeps the
  connection's reading socket in a static (`win32_stdin_read_thread`, `src/tool_doswin.c`) and
  hands it to each `-T .`, but closes it as each transfer ends (`post_per_transfer`'s
  `sclose(per->infd)`): the next `-T .` is handed the closed socket, warns `fcntl failed on
  fd=N: No such file or directory`, reads it as ended and uploads nothing, and a socket opened
  meanwhile may have been given the same number. Uploading standard input with
  `-T .` first to `file:///C:/no/such/x` and then to `file:///C:/t/dst` in one run leaves
  `dst` empty on C's Windows build and holds the input here.
  Measured against the C build on Windows. Pinned by
  `a_second_upload_of_standard_input_reads_what_the_first_left`
  (`crates/curl-tool/tests/http.rs`).

- **A connection a 101's body ended by closing is not kept.** A 101 nothing asked to upgrade
  to is the final response, and its body runs until the server closes the connection; the
  rewrite then drops the connection and traces `shutting down connection #0`. C's
  `http_on_101_upgrade` (`lib/http.c`) accepts the 101 with `k->header = FALSE` and returns
  before the response's end is worked out, so nothing marks the connection for closing: it
  goes back to the pool, closed by the server, with `Connection #0 to host ... left intact`.
  `curl -v` against a server
  that sends `HTTP/1.1 101 Switching Protocols`, `Upgrade: x`, a body and closes shows it.
  Measured against the C build. Pinned by `a_switch_nothing_asked_for_is_the_response`
  (`crates/curl-core/src/proto/http/tests.rs`).

- **An RTSP session an interim response names is not kept.** A `Session:` in a 1xx head is
  checked against the session the handle has, as in C, but becomes the handle's only when the
  final head names it: a 1xx head changes no state that outlives it, as for cookies, HSTS and
  alt-svc. C's `Curl_rtsp_parseheader` (`lib/rtsp.c`, called from `lib/http.c`'s header
  handling for every head) keeps the first `Session:` it reads, interim or final: a server
  answering `RTSP/1.0 100 Continue` with `Session: interim123`, then `200 OK` with none, gives
  the handle that session, `CURLINFO_RTSP_SESSION_ID` reports it and the next requests send
  `Session: interim123`; a final head then naming another session fails with
  `CURLE_RTSP_SESSION_ERROR`. Here the handle has no session after it, the next request sends
  none, and a final head's other session is taken. `CSeq:` is read from every head as in C: a
  final head's replaces an interim one's, and an interim one's stands where the final head has
  none. Measured against the C build with a libcurl program making four OPTIONS requests on
  one handle. Pinned by `a_session_an_interim_head_names_is_not_kept`
  (`crates/curl-core/src/proto/http/tests/rtsp.rs`).

- **Output to a terminal is a matter of its own transfer.** The tool's C keeps "the output is a
  terminal" for the whole run (`global->isatty`), so in `curl URL --next -i -o file URL2` at a
  terminal it saves `file`'s header lines with the terminal's codes for bold in them, and draws
  no progress meter for it. Here the file holds the header lines as they came, and the meter is
  drawn. Measured 2026-12-25 on both builds. Pinned by
  `output_to_a_terminal_leaves_later_transfers_theirs` (`crates/curl-tool/tests/transfers.rs`).

## Names C lists that leave the directory

- **On Windows, a wildcard match skips a listed name with a backslash or a colon, and a device's.**
  An application that saves each file by the name `CURLOPT_CHUNK_BGN_FUNCTION` gives it, as the
  documentation's example does, would let the FTP server name a file in another directory or on
  another drive, or have the file written to a device. Such a name is dropped as one with a slash
  is, on every platform and in C; C reads the slash alone (`ftp_pl_insert_finfo`), and no file of a
  name with either byte can be made on Windows. A device's is what the tool's own names are checked
  for (`curl_core::filename::device`, C's `prefix_reserved`): `NUL`, `CON`, `COM1` and the like,
  alone or with an extension. Older versions of Windows open the device for `aux.c` too; on
  Windows 11 it is a file like any other, and is skipped all the same. Elsewhere all are names like
  any other. `.` and `..` are listed, as in C. Run on the C build on Windows 11 2026-12-26: it lists
  `NUL`, `nul.txt`, `aux.c`, `COM1`, `..\b`, `C:c` and `d:s` (curl/curl#24649). Pinned by
  `a_name_that_leaves_the_directory_is_not_kept` (`crates/curl-core/src/proto/ftp/list/tests.rs`)
  and `a_listed_name_is_a_file_of_the_directory` (`crates/curl-core/src/filename.rs`).

## Sizes C holds RTP to none of

- **Interleaved RTP counts toward the size limit, and the write handler gets it in pieces of 16384
  bytes at most.** What an RTSP connection carries between responses goes to the interleave
  handler a message at a time, as in C, and to the write handler, where there is no other, cut as
  a body is. Either way it counts toward `CURLOPT_MAXFILESIZE`, and a transfer that goes past it
  fails with 63. The pieces of a message are as a body's in this too: one after a pause is held
  until the transfer goes on. C counts none of it, and hands the write handler a message whole, up
  to 65539 bytes where its documentation promises no more than `CURL_MAX_WRITE_SIZE`; an
  application that relies on that is overrun. Measured 2026-12-25 with a limit of 100000: C
  delivers 196617 bytes in three calls of 65539, and ends with 0 (curl/curl#23804). Pinned by
  `rtp_is_held_to_the_size_limit_and_the_write_size`
  (`crates/curl-core/src/proto/http/tests/rtsp.rs`).

## Reads C makes smaller

- **A proxy's answer to `CONNECT` is read in bulk.** The tunnel reads what the socket holds, up
  to 16384 bytes, and keeps what follows the answer in the connection's receive buffer, where
  the transfer through the tunnel reads it first. C's `recv_CONNECT_resp`
  (`lib/cf-h1-proxy.c:520`) reads the answer one byte at a time "to avoid a race condition": its
  filter has no way to hand bytes past the answer back up the chain. The bytes on the wire and
  their order are the same; here there are fewer `recv` calls, and fewer `recv` lines in the
  TCP component's trace: C traces a `recv(len=1)` for each byte of the answer (measured against
  the C build: 19 for `HTTP/1.1 200 OK` and its blank line). No libcurl user in the usage
  corpus reads the socket in a way that could tell (measured 2026-12-14). Pinned by
  `bytes_after_a_tunnel_s_answer_are_read_first` (`crates/curl-core/src/proto/http/tests.rs`).
  Not for `scp:` and `sftp:`, whose library is
  handed the socket and reads past any buffer of ours: their tunnel reads the answer a byte at
  a time, as C's, so the SSH banner stays in the socket.

## Reads C makes larger

- **An HTTP/2 step's last read of the connection takes what is left of its allowance.** The
  session reads the layers below 16 KiB at a time, as C reads into its input queue's chunks,
  until a buffer's worth (`CURLOPT_BUFFERSIZE`) came in the step; the last read asks for what is
  left of that buffer. C's `h2_progress_ingress` asks a whole chunk on every read
  (`Curl_cf_recv_bufq` with no limit), so it can take up to 16 KiB less one byte past the
  buffer, and with a buffer under 16 KiB reads a whole chunk at once. Here a step on a shared
  connection takes no more than its buffer of what is meant for its siblings. The bytes and
  their order are the same; the last `ingress: read` line of a step, and the TLS or socket read
  under it, may be smaller than C's. Pinned by `a_step_reads_a_buffer_of_the_connection_at_most`
  (`crates/curl-core/src/proto/http/tests/h2.rs`).

## Lengths C says of a converted body

- **RTSP refuses a text transfer's upload, as it refuses `CURLOPT_CRLF`'s.** Under
  `CURLOPT_TRANSFERTEXT`, where LF is the system's line end, an upload's LF line ends go as
  CRLF, so the body is longer than its source. C's RTSP refuses the conversion only under
  `CURLOPT_CRLF` (`rtsp_setup_body`) and otherwise says the source's size as the
  `Content-Length`, so the server reads the body short and takes its rest as the start of the
  next message. Here the length comes only from the body as sent, which a conversion leaves
  without one, and the request fails with C's own "Cannot do CRLF conversions on upload".
  Windows converts no text, and sends such a body as C does. Pinned by
  `a_body_with_converted_line_ends_is_refused` (`crates/curl-core/src/proto/http/tests/rtsp.rs`).

## Input C misreads

- **A TFTP upload ends with its last block, whatever that block's number.** Block numbers wrap
  after 65535. C knows the last block's acknowledgement by a number above 1 and a short block
  (`tftp_tx`), so an upload whose last block is numbered 65535 or 0, 33.5 MB in blocks of 512
  bytes, sends an empty block more, which a server that has the whole file does not answer,
  and times out. Here the state says whether the last block was sent. Run on the C build too.
  Pinned by `an_upload_whose_last_block_s_number_wraps_ends`
  (`crates/curl-core/src/proto/tftp/tests.rs`).
- **A protocol the server chose by ALPN must be one that was offered.** Another fails the
  handshake with `CURLE_SSL_CONNECT_ERROR` (35). RFC 7301 has the server choose from the
  offer, and TLS libraries check it, each as it sees fit; C passes on what the library
  answers (`Curl_alpn_set_negotiated`). Where the transfer offers nothing, a choice is
  accepted as in C: the application may have made an offer in its `CURLOPT_SSL_CTX_FUNCTION`.
  Not run on C. Pinned by `a_protocol_not_offered_is_refused`
  (`crates/curl-core/src/tls/tests.rs`).
- **A literal in the answer to a custom IMAP FETCH of several messages ends nothing.** A
  `CURLOPT_CUSTOMREQUEST` of `FETCH` or `UID FETCH` with a range or a list of messages has its
  untagged lines read one by one, and C looks for the command's tag at the start of each, the
  lines of a message's literal (`{N}`) among them: a message holding a line that starts
  `A003 NO`, which anyone who can send mail to the mailbox can plant, ends the command there,
  as a failure or, with `OK`, as a success with the rest of the answer left on the connection
  (upstream #22865, open). Here the `N` bytes after a line that announces a literal are passed
  on as they come, split at line ends as before, none taken for a reply; what follows the
  literal continues its line and may announce another. Read from the code (`imap_endofresp`
  sees every line). Pinned by `a_custom_fetch_listing_s_literals_end_nothing`
  (`crates/curl-core/src/proto/imap/tests/over_the_wire.rs`).
- **An SFTP quote command's group or owner is read as a number, over libssh2.** `chgrp` and
  `chown` take a decimal id up to what a `curl_off_t` holds, as C's libssh2 build means to
  (`curlx_str_number` bounded by `ULONG_MAX`, `lib/vssh/libssh2.c`). That bound is -1 as a
  `curl_off_t` where a `long` is 64 bits, so C reads no id at all: its debug build aborts on
  `DEBUGASSERT(max >= 0)` in `str_num_base`, and its release build, which takes any digit as
  past the bound, fails every such command with `Syntax error: chgrp gid not a number` (21,
  `CURLE_QUOTE_ERROR`). Measured against the C debug build: `-Q "chgrp 1000 file"` over SFTP
  aborts it; the release build's answer is read from the code. C's libssh build bounds the id by
  `UINT_MAX` and reads it. Pinned by `chgrp_and_chown_take_an_id_past_32_bits`
  (`crates/curl-core/src/proto/ssh/libssh2/tests.rs`).

- **A zero byte in a config file line ends that line, and nothing else.** C's `get_line`
  (`src/tool_parsecfg.c`) reads in 128-byte `fgets` pieces and takes each as a string: the rest
  of a piece after a zero is lost, its newline with it, so the next line is glued onto this one
  (`write-out "A` NUL, then `-s` on the next line, becomes `write-out "A-s`); and a piece that
  starts with a zero ends the file there, every later line unread. Pinned by
  `a_zero_byte_ends_its_line_alone` (`crates/curl-tool/src/config.rs`).

- **A zero byte in a `-F` header file line ends that line, and nothing else.** The file a form
  part's `headers=@file` names is read with the same `get_line` as a config file
  (`read_field_headers`, `src/tool_formparse.c`), and the rewrite reads it as it reads a config
  file: the rest of a line after a zero is dropped, and the next line is a header of its own.
  In C, `-F 'a=b;headers=@file'` with `X-A: 1` NUL `zz`, then `X-B: 2` sends one header
  `X-A: 1X-B: 2`, and a line starting with a zero ends the file: the headers after it are not
  sent. Measured against the C build. Pinned by `a_zero_byte_ends_its_header_line_alone`
  (`crates/curl-tool/src/form.rs`).

- **A zero byte in a line of a `--url @file` ends that line, and nothing else.** The file of
  URLs is read with the same `get_line` as a config file (`parse_url`, `src/tool_getparam.c`),
  and the rewrite reads it as it reads a config file: the rest of a line after a zero is
  dropped, and the next line is a URL of its own. In C, a file holding
  `http://127.0.0.1:PORT/a` NUL `zz`, then `http://127.0.0.1:PORT/b`, makes one request,
  `GET /ahttp://127.0.0.1:PORT/b`, and a line starting with a zero ends the file: the URLs
  after it are not fetched. Measured against the C build. Pinned by
  `a_zero_byte_ends_its_url_line_alone` (`crates/curl-tool/src/config.rs`).

- **A zero byte in a line of a `-H @file` ends that line, and nothing else.** The file of
  headers `-H @file` and `--proxy-header @file` name is read with the same `get_line`
  (`parse_header`, `src/tool_getparam.c`), and the rewrite reads it as it reads a file of URLs:
  the rest of a line after a zero is dropped, and the next line is a header of its own. In C, a
  file holding `X-Z: a` NUL `zz`, then `X-After: z`, sends one header `X-Z: aX-After: z`, and a
  line starting with a zero ends the file: the headers after it are not sent. Measured against
  the C build. Pinned by `a_zero_byte_ends_a_header_file_line_alone`
  (`crates/curl-tool/src/config.rs`).

- **Blanks after the last signed component are blanks.** `--httpsig-headers "method  "`
  (`CURLOPT_HTTPSIG_HEADERS`), with more than one blank after its last component, fails in C
  with `httpsig: too many signature components (max 16)`: `parse_components`
  (`lib/http_httpsig.c`) leaves its cursor on the second blank when it stops at the end, and
  reads anything under the cursor as a seventeenth component. Here the components are signed;
  a seventeenth is refused as in C. Measured against the C build: `"method "` signs, `"method  "`
  fails with 43. Pinned by `signs_the_components_named`
  (`crates/curl-core/src/proto/http/httpsig/tests.rs`).

- **`CURLOPT_SSLVERSION` refuses a newest version of SSL 2 or 3.** `Curl_setopt_SSLVERSION`
  (`lib/setopt.c`) refuses SSL 2 and 3 as the oldest version but takes them as the newest
  (`CURL_SSLVERSION_MAX_*` has no such value; `2 << 16` and `3 << 16` pass its range check), and
  the transfer then fails its handshake, `CURL_SSLVERSION_MAX incompatible with
  CURL_SSLVERSION`, unless the oldest is `CURL_SSLVERSION_TLSv1`, when OpenSSL is given no
  newest at all. Measured against the C build: the option returns 0 and the transfer fails with
  35. Here the option is refused with `CURLE_BAD_FUNCTION_ARGUMENT`, as the same values are as
  the oldest. Pinned by `tls_options_are_kept_as_c_keeps_them`
  (`crates/curl-sys-abi/src/handle_tests.rs`).

- **An `Alt-Svc:` field from an origin named by a dot alone is passed over.** For
  `http://./`, `Curl_altsvc_parse` (`lib/altsvc.c`) returns `CURLE_OUT_OF_MEMORY` when
  `altsvc_createid` refuses the source host, empty once its trailing dot is gone, and the
  transfer fails with 27 although no allocation failed. Here the alternative is not kept and
  the response is read on. Pinned by `an_origin_named_by_a_dot_alone_keeps_nothing`
  (`crates/curl-core/src/altsvc/tests.rs`).

- **An RTSP SETUP sends the application's `Transport:` header once.** With `Transport:` among
  the application's headers, C's `rtsp_setup_request` (`lib/rtsp.c`) keeps the header line
  `Curl_checkheaders` found as its own transport header and sends it, without its line end,
  ahead of the application's headers, which carry it again: the first copy runs into the line
  after it. Here it goes once, with the application's other headers. Pinned by
  `the_application_s_transport_goes_once` (`crates/curl-core/src/proto/http/tests/rtsp.rs`).

## Undefined behaviour in C, defined here

- **A blob option's bytes are copied, `CURL_BLOB_NOCOPY` or not.** C keeps the application's
  pointer for a `CURL_BLOB_NOCOPY` blob (`Curl_setblobopt`, `lib/setopt.c`) and reads it when it
  uses the option: memory freed before then is read after its free, and bytes changed before
  then are the ones used. Here the bytes are copied as the option is set, so the bytes given
  are the ones used. Pinned by `tls_options_are_kept_as_c_keeps_them`
  (`crates/curl-sys-abi/src/handle_tests.rs`).

- **A header pointer libcurl did not hand out leads nowhere.** `curl_easy_nextheader` given a
  `prev` that is not a header it returned, such as a copy of one, returns NULL; C reads its
  internal anchor through whatever the pointer points at. Pinned by
  `headers_are_looked_up_and_walked_as_in_c` (`crates/curl-sys-abi/src/handle_tests.rs`).

- **A header cursor from an earlier transfer leads nowhere**, where C reads the freed header
  store. Pinned by `a_cursor_from_an_earlier_transfer_leads_nowhere`
  (`crates/curl-core/src/report/headers.rs`).

- **A mime tree freed again from inside its own free is freed once.** A part's free function
  (`curl_mime_data_cb`) that calls `curl_mime_free` on the tree being freed, or on a tree of
  subparts queued to be, gets nothing done: the call returns at once, and the call outside
  frees the tree and runs each part's free function once. C's `curl_mime_free`
  (`lib/mime.c`) frees the tree again inside, the rest of its parts with it, and the call
  outside then reads and frees it a second time. Measured against the C build with a tree of
  two parts, the first's free function freeing the tree: both free functions run, then
  `free(): double free detected in tcache 2` and an abort; valgrind shows `curl_mime_free`
  reading the tree after the inner call freed it. A part a free function adds to the tree
  (`curl_mime_addpart`) is freed with the rest and its free function run, as C does for one
  added before its last part is freed; one added from the last part's free function C links
  to the part being freed and leaves behind, its free function never run (measured: valgrind
  reports the part's 472 bytes possibly lost). Pinned by
  `a_free_function_freeing_its_tree_again_is_refused`
  (`crates/curl-sys-abi/src/mime.rs`), under Miri as well.

- **A part's free function that sets the part's content again runs once.** Each setter of a
  part's content (`curl_mime_data`, `curl_mime_data_cb`, `curl_mime_filedata`,
  `curl_mime_subparts`) first lets go of the content it replaces, calling its free function.
  Here the content is taken from the part before that call, so a setter the free function calls
  on the same part finds nothing to free, and the setter outside then sets its own content.
  C's `cleanup_part_content` (`lib/mime.c`) calls the free function while it is still set on
  the part, so the setter inside calls it again, and so on: measured 2026-12-16 against C's
  debug build, a free function calling `curl_mime_data` on its part ran some 70000 times
  nested before the process died of `SIGSEGV`, the stack spent. Pinned by
  `a_free_function_setting_its_part_again_runs_once` (`crates/curl-sys-abi/src/mime.rs`).

- **A form chain's file node without a file has no content.** `curl_formadd` refuses such a
  node, as C does, but an application can build a `curl_httppost` chain by hand with one:
  sending the form, or `curl_formget`, then gives that part no content, where C compares the
  missing file name with `-` and crashes. Pinned by
  `a_file_part_without_a_file_is_refused_or_empty` (`crates/curl-sys-abi/src/formdata.rs`).

- **A GSS-API stub's context is nothing to the library, and fails.** In the debug build, a SOCKS5
  GSS-API context the stub (`CURL_STUB_GSS_CREDS`) completed is then asked who it authenticated
  (`gss_inquire_context`), which the stub has no stand-in for: C hands the stub's context to the
  library, which crashes (measured against the C build: a segmentation fault). Here the library
  is not asked; the call fails as on a context it never made, "GSS-API error:
  gss_inquire_context failed: ...", then "Failed to determine username.", 97. Pinned by
  `the_stub_s_context_names_no_user` (`crates/curl-gssapi/tests/socks.rs`).

- **On Windows, a time or a format the C library cannot take is refused first.** A time before
  1970 or after the year 3000 (`_gmtime64_s`, `_localtime64_s`), or a `strftime` format with a
  conversion the C library does not know, gives no time and no text: `curl_os::time` checks
  both before calling. The UCRT documents that these calls hand such an argument to the
  invalid-parameter handler, which by default ends the process. That documented behaviour has
  not been measured against the C build. Pinned by `refuses_what_the_c_library_cannot_take`
  (`crates/curl-os/src/time.rs`, run on Windows).

## Traces C cuts short

- **The `USER` sent after `AUTH` is traced.** C puts the TLS in below FTP's filter as the 234
  comes and sends `USER` at once (`ftp_state_auth_resp`, `ftp_state_user`): the TLS, its
  handshake under way, takes none of it, so C traces an empty `> ` and `[AUTH] -> [USER]`
  before the handshake is made, and the command, sent once it is (`Curl_pp_flushsend`), is
  never traced. Here `USER` waits for the handshake, as nothing may be sent before it is
  made, and is traced as it goes, `> USER anonymous` then `[AUTH] -> [USER]`, after the
  handshake's lines. The bytes on the wire are C's. Pinned by
  `a_connection_upgraded_after_auth_is_up_once_its_login_is`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

- **With the ids on, traced bytes reach the debug handler whole.** `Curl_debug`
  (`lib/curl_trc.c`) writes the ids and then the bytes into one line with `"%.*s"` when the
  two fit a trace line, so the handler sees them cut at their first zero byte: a TLS record of
  271 bytes arrives as 7 or 9, and so does any body or header holding a zero. Here the bytes
  after the ids are the bytes traced, zeros and all. Pinned by
  `traced_bytes_with_the_ids_keep_a_zero_byte` (`crates/curl-core/src/proto/http/tests.rs`).

- **Event mode's socket-hash lines are not traced.** C traces each entry of the hash it keeps
  sockets in as it is made, changed and dropped (`ev new entry fd=N`, `ev entry … added
  transfer`, `ev update`, `ev last user gone`, `lib/multi_ev.c`), with its counts of readers
  and writers and of the transfers and connections using it. `SocketTable` keeps no such
  counts. What the application is told, each call of its socket callback, is C's.

## Sends of nothing

- **An empty upload's end sends nothing to the socket.** C passes the end of an upload with no
  bytes left down the connection's filters (`xfer_send`, `Curl_xfer_try_send`), and the socket's
  filter traces a send of no bytes, `[TCP-1] send(len=0) -> 0, 0` (`cf_socket_send`). Here a
  socket is never asked to send nothing: an FTP upload's empty end still goes through FTP's
  filter, which shuts the data connection down, closes it and traces
  `[FTP] send(len=0, eos=1) -> 0, 0` as C's does, but the socket's line is not said. The bytes
  on the wire are C's. Pinned by `an_upload_s_end_shuts_its_data_connection_down_and_closes_it`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

## Goodbyes C never sends

- **A TLS close_notify the socket would not take is sent once it does.** OpenSSL and mbedTLS
  count one as sent from the first try, and send it when asked to again; C asks once, then waits
  for the peer's answer to what never went, 2 seconds over an FTP data connection. Here the
  library is asked again until it went. Measured 2026-12-25 against vsftpd with
  `strict_ssl_read_eof`, the socket refusing the first try alone: C's upload, whole at the
  server, fails with 18 after 2 seconds, vsftpd answering 426; here it is answered 226 and ends
  with 0 (curl/curl#24660). Pinned by
  `a_goodbye_the_socket_would_not_take_is_sent_once_it_does`
  (`crates/curl-openssl/tests/peer/goodbye.rs`) and `a_goodbye_not_taken_is_said_again`
  (`crates/curl-mbedtls/src/tests.rs`).

## Handshakes C stalls

- **A GnuTLS handshake goes on at once after a warning alert.** At a warning, `cf_gtls_handshake`
  says it in the trace and returns not done with no `io_need`: the transfer polls no socket for
  TLS, and goes on only when something else runs it. Over a plain connection the rest of the
  server's flight wakes it; through an HTTPS proxy, where the alert and the flight come in one
  record of the proxy's TLS, the flight is already read and nothing does. C's tool then loses a
  second for each alert, its longest wait, and an application driven by events hangs until its
  connect timeout or the server closes. Here the next step runs at once, one alert a step. Measured
  2026-12-26 with such a proxy, TLS 1.2 and 1.3: C's tool takes 1.0 second more for each alert,
  and with `--test-event` it ends only at the time allowed (28), or as the proxy closes. OpenSSL,
  mbedTLS and Rustls read on past a warning by themselves. Pinned by `a_handshake_a_warning_interrupts_goes_on_at_once`
  (`crates/curl-core/src/proto/http/tests/tls_hands.rs`),
  `a_handshake_waits_as_it_says_or_runs_again_at_once` (`crates/curl-core/src/conn/tls.rs`) and
  `a_failed_handshake_says_why` (`crates/curl-gnutls/src/tests.rs`).

## Goodbyes C stalls

- **A goodbye over mbedTLS or Rustls that read data reads on.** After its close_notify a
  connection reads for the server's, ten reads of 1 KB a pass. When all ten gave data, C's
  `mbedtls_shutdown` and `cr_shutdown` return not done with no `io_need`: the closing connection
  polls no socket, and stays in the multi until its shutdown's 2 seconds are out. Here, and over
  every TLS library, the next pass runs at once and reads on: the server's close_notify ends it,
  or the 2 seconds do if the server never stops. Its pollset says `POLLIN` meanwhile
  (`[SSL] adjust_pollset`), as C's says over GnuTLS, OpenSSL and wolfSSL. Measured 2026-12-26
  against a TLS server that answers the client's close_notify with 400,000 bytes and then its
  own, `CURL_GRACEFUL_SHUTDOWN=2000`: C's tool ends 2.06 seconds after it starts over mbedTLS and
  2.08 over Rustls, and in 0.06 over the other three; here all five end within 0.08. An FTPS
  upload whose data connection meets the same server does not stall in C, whose transfer still
  polls to write. Pinned by `a_tls_goodbye_reads_on_what_its_library_holds`
  (`crates/curl-core/src/multi/shutdown_tests.rs`), `the_goodbye_reads_past_what_still_comes`
  (`crates/curl-mbedtls/src/tests/more.rs`) and `the_goodbye_is_c_s`
  (`crates/curl-rustls/src/tests.rs`).

## Shutdowns C fails

- **An FTP control connection is shut down politely as the multi closes it.** C shuts the
  connection down through its FTP filter (`cf_ftp_shutdown`), which runs the FTP state
  machine on the handle doing the shutdown; at a multi's or share's cleanup that is the
  internal handle, which holds no FTP request, so the machine fails (`ftp_pp_statemachine`'s
  `CURLE_FAILED_INIT`, traced `[FTP] shut down failed with 2`) and the connection is closed at
  once: an FTPS control connection's TLS says no close_notify, and TCP is not shut down. Here
  the connection's layers shut down as any connection's do, the TLS saying its goodbye first.
  Neither sends `QUIT`. Pinned by
  `a_protected_control_connection_says_its_goodbye_as_the_multi_closes`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

## Transfers C fails for the TLS they asked off

- **An `ftps://` transfer that asks for `CCC` goes on in clear.** `CURLOPT_FTP_SSL_CCC` takes
  the TLS off the control connection after the login, as the application asked. C, since 8.21.0,
  then fails the transfer: the check that a TLS scheme's connection is still over TLS
  (`Curl_cfchain_connect`, `lib/connect.c`) does not allow for `CCC`, and says "transfer
  requires SSL, but not connected via SSL". Here the transfer goes on, the data connection still
  protected (`PROT P`), and the cleared connection serves later only a transfer that asks for
  the same `CCC`. An `ftp://` URL upgraded by `CURLOPT_USE_SSL` is cleared in C as here.
  Measured 2026-12-30 with `curl --ftp-ssl-ccc`, a download and an upload: C exits
  2 after `PWD` (a release build, 8.24.0-DEV) or aborts at the check's assertion (a debug build,
  8.25.0-DEV), and here both transfers complete. Pinned by
  `an_ftps_connection_ccc_cleared_serves_no_transfer_that_keeps_its_tls`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

## Calls C makes of a TLS library after its fatal error

- **No TLS session is said goodbye after a read or write of its records failed fatally.** Once
  the handshake is done, a read or write that fails with an error its library documents as
  ending the session (OpenSSL's `SSL_ERROR_SSL` and `SSL_ERROR_SYSCALL`, and any failed
  OpenSSL send, a GnuTLS code
  `gnutls_error_is_fatal` calls fatal, any mbedTLS code but `*_IN_PROGRESS`, one wolfSSL leaves
  its session dead for, any rustls read and any rustls write but one that took no bytes, any
  Schannel read and any Schannel send whose record SSPI made) leaves the connection's TLS layer
  broken: its library is not read from, written to, asked what it holds or said goodbye to
  again, and its connection is not reused. A send refused as the caller's error (a retry with
  fewer or other bytes than the one that would block) and a failure the library documents as
  leaving the session usable (a GnuTLS warning alert or `E_INTERRUPTED`, OpenSSL's
  `SSL_ERROR_WANT_X509_LOOKUP` to a read, mbedTLS's `*_IN_PROGRESS`, rustls taking no bytes)
  leave it open, and the next call reaches the library, as C's does. Each backend's session says which
  it was (`RecvFailed`, `SendFailed` in `crates/curl-core/src/tls.rs`). C's `ssl_cf_shutdown`
  (`lib/vtls/vtls.c`) says goodbye to any session whose handshake completed, and each
  backend's `shut_down` then calls into a library that has given up on the session (mbedTLS's
  `mbedtls_ssl_close_notify` and up to ten reads, OpenSSL's probing `SSL_read`), though mbedTLS
  and OpenSSL forbid further I/O after a fatal error, as wolfSSL does (curl/curl#24307). Here
  such a goodbye is over unsaid, with no `cf_shutdown` trace. It is reached by an idle HTTP/2
  connection whose look at what the peer sent fails on a bad record (`http2_connisalive`),
  which the pool then closes gracefully. Read from the code. Pinned by
  `a_session_whose_read_or_write_failed_is_asked_nothing_more`,
  `a_session_whose_read_or_write_failed_but_usable_stays_open` and
  `a_send_refused_as_the_caller_s_error_leaves_the_session_open`
  (`crates/curl-core/src/conn/tls.rs`), and each backend's tests of the codes it answers.
- **wolfSSL is asked nothing after a fatal answer.** A call that moves records
  (`wolfSSL_read`, `wolfSSL_write`, `wolfSSL_shutdown`, `wolfSSL_write_early_data`) that wolfSSL
  answers with anything but nothing, a wait or the peer's close_notify leaves the session dead, as
  wolfSSL forbids any further I/O on it. Every later read and write fails in the library's words of
  that answer, a later goodbye is over unsaid, a handshake put off for early data fails as its send
  did, and nothing is pending to read, all without a call into wolfSSL. C's `wssl_shutdown`
  (`lib/vtls/wolfssl.c`) goes on: after a fatal `wolfSSL_read` probing for the peer's close_notify
  it sends its own, and after a fatal `wolfSSL_shutdown` it reads for the peer's, up to ten times;
  its `wssl_recv` and `wssl_send` call the library whatever it answered before. The goodbye here
  ends as curl/curl#24307 (open, not merged) has it end: over, traced `SSL shutdown, fatal recv
  before send`, after the probe; failed with `CURLE_RECV_ERROR`, traced `SSL shutdown, ignore send
  error`, after our close_notify. An error the I/O below's wait explains stays a wait, as
  `wssl_recv` and `wssl_send` read it. Read from the code. Pinned by
  `nothing_is_asked_of_wolfssl_after_its_fatal_answer` (`crates/curl-wolfssl/src/tests.rs`).

## What C's quiche filter drops

- **A stream reset over quiche keeps the peer's code.** quiche gives the code a stream was reset
  with (`QUICHE_H3_EVENT_RESET`); C's filter marks the stream reset and never sets its
  `error3`, so every reset says `reset by server (error 0x0 NO_ERROR)`, and one refused with
  `H3_REQUEST_REJECTED` is not made again on a new connection, as C's ngtcp2 filter makes it,
  but fails. Here the code is the peer's, said and acted on as over ngtcp2. Read from
  `lib/vquic/cf-quiche.c`; no test server here resets a stream to show it. Pinned by
  `a_request_quiche_s_peer_refuses_is_made_again`
  (`crates/curl-core/src/proto/http/tests/h3_trace.rs`).
- **An interim response over quiche ends its head.** C's filter writes a head's end only at
  the first body bytes or the stream's end, once (`resp_hds_complete`), so a 1xx head runs into
  the final one's status line. Here each head ends as its fields do, as over ngtcp2. Read from
  `lib/vquic/cf-quiche.c`; neither suite has a server that sends a 1xx over HTTP/3. Pinned by
  `an_interim_head_over_quiche_ends_before_the_final_one`
  (`crates/curl-core/src/proto/http/tests/h3_trace.rs`).
- **A status after the body over quiche fails the stream.** quiche hands on a trailers'
  block's fields as any other, a `:status` among them, and C's filter writes it as a new status
  line into a response whose head is over (`cb_each_header`). A pseudo-header in trailers is a
  malformed response (RFC 9114, 4.3), which nghttp3 refuses over ngtcp2; here the transfer
  fails with `CURLE_RECV_ERROR`, as on a status it cannot read, and the connection's other
  transfers go on. Read from `lib/vquic/cf-quiche.c`. Pinned by
  `a_status_after_the_body_over_quiche_fails_the_stream`
  (`crates/curl-core/src/proto/http/tests/h3_trace.rs`).

## Error numbers C leaves stale

- **A server that closes before its greeting is said with `errno: 0`**, in `response reading
  failed (errno: 0)`; C says `errno: 115`, the `EINPROGRESS` its connect left behind. Pinned by
  `a_server_that_closes_fails_the_read` (`crates/curl-core/src/proto/pop3/tests.rs`).

## Sockets C hands over

- **An SCP or SFTP transfer through an HTTPS proxy fails before SSH starts.** The SSH library
  reads and writes the connection's socket itself, so it is handed the socket only while no
  layer of the rewrite works on its bytes; under the proxy's TLS it is not, and the transfer
  fails with 2 (`CURLE_FAILED_INIT`), "Could not set socket". C's libssh build hands the
  library the raw socket whatever filters are over it (`myssh_connect`, `lib/vssh/libssh.c`),
  and the library's writes bypass the proxy's TLS: SSH goes onto the connection in clear, in
  the middle of the TLS session, where the proxy reads it as broken records. It fails with 2,
  "Failure establishing ssh session". Measured 2026-11-01 on C's libssh build, against a
  proxy that grants the tunnel: `SSH-2.0-libssh_0.12.2` was next on its TCP stream, and its
  TLS read failed. Pinned by `the_socket_is_not_handed_over_under_a_proxy_s_tls`
  (`crates/curl-core/src/proto/ssh/tests.rs`). The libssh2 build reads and writes the proxy's
  TLS as C's does.
- **SCP or SFTP over libssh2 through an HTTP/2 proxy fails before SSH starts.** C's sets
  libssh2's send and receive callbacks over the connection's filters for an HTTPS proxy alone
  (`CURLPROXY_HTTPS`, `ssh_connect`); under one that speaks HTTP/2 (`CURLPROXY_HTTPS2`) it
  hands the library the raw socket, past the proxy's TLS, as its libssh build does above. The
  rewrite refuses such a transfer with 2 (`CURLE_FAILED_INIT`), "SSH is not built over this
  proxy's TLS", where C's fails as its libssh build does above. Pinned by
  `only_an_https_proxy_s_tls_is_read_through_pipes`
  (`crates/curl-core/src/proto/ssh/libssh2/tests.rs`).

## Codes C passes through

- **An `SSL_CTX` function's code that no transfer ends with is an abort.** A
  `CURLOPT_SSL_CTX_FUNCTION` that returns a code fails the transfer with it, as in C, when the
  code is one a transfer can end with. C returns any other code as the transfer's result too:
  measured against the C build, 1000 from the function is 1000 from `curl_easy_perform`;
  `CURLE_AGAIN` trips an assertion in `Curl_ossl_ctx_init` on the debug build. A transfer's result here is one of the codes it can end with, so such a code
  fails it with `CURLE_ABORTED_BY_CALLBACK`, as a callback that stopped it, with C's `error
  signaled by SSL ctx callback`. Pinned by `a_function_s_code_is_the_transfer_s_if_it_can_be`
  (`crates/curl-sys-abi/src/tls.rs`) and `the_ssl_ctx_function_s_code_fails_the_transfer`
  (`crates/curl-sys-abi/src/tls_tests.rs`).

## Requests C makes again, or does not

- **An RTSP receive is not made again over TLS.** Where the server closes a reused `rtsps:`
  connection as a `CURL_RTSPREQ_RECEIVE` waits on it, C says "Connection died, retrying a fresh
  connect", makes a second connection, on which a receive has nothing to send, and fails with 56
  as that ends. Over `rtsp:` it makes none. Here neither does, and both fail with 56 at the
  first connection's end. Measured 2026-12-25 on both builds. Pinned by
  `a_receive_over_tls_makes_no_fresh_connection` (`crates/curl-core/src/proto/http/tests/rtsp.rs`).
- **A request whose send fails on a reused connection is made again.** A connection may have
  closed as it was reused, so a request that got nothing back over it is made again on a fresh
  one. Since upstream e66a4e99ff, C does so where the end is read but not where the request's
  own send fails: it goes from DO to RETRY to FAILED, and the transfer fails with 55. Here it is
  made again, as C's was before. Measured 2026-12-25 with a `send` that fails with `EPIPE`.
  Pinned by `a_reused_connection_that_died_is_retried_on_a_fresh_one`
  (`crates/curl-core/src/proto/ftp/tests.rs`).
- **An abort as a reused connection proves dead ends the transfer.** Where the progress callback
  asks to stop at the very call made as the connection's end is read, C drops it and makes the
  request again (`mstate_process_performing` looks at the retry before the result). Here the
  transfer ends with 42. An abort at the call after it, the dead request's last, is dropped on
  both, as C asks nothing of `multi_done` there. Measured 2026-12-25 on both builds, the call
  after read from the code. Pinned by
  `an_abort_as_a_reused_connection_proves_dead_ends_the_transfer`
  (`crates/curl-core/src/proto/http/tests.rs`).

## LDAP's TLS as C starts it

- **`ldaps:` with TLS asked for starts none inside its own.** Since upstream 558428bbd2, C sends
  a STARTTLS inside the TLS of an `ldaps:` connection where `CURLOPT_USE_SSL` (`--ssl`,
  `--ssl-reqd`) is set; as the server refuses it, C goes on in version 2 of the protocol or
  fails. Here the session binds at once, as C's did before. Run on C 2026-12-25. Pinned by
  `ldaps_starts_no_tls_inside_its_own` (`crates/curl-core/src/proto/ldap/tests.rs`).
- **An accepted STARTTLS completes.** Since the same commit, C fails with 7 where the TLS
  handshake after STARTTLS takes more than one step. Here the handshake is waited for, and the
  session goes on over TLS. Run on C 2026-12-25. Pinned by
  `an_accepted_starttls_upgrades_the_connection` (`crates/curl-core/src/proto/ldap/tests.rs`).

## Raw bytes C reads as a request

- **A connect-only handle's bytes go as they are over HTTP/2 too.** With `CURLOPT_CONNECT_ONLY`,
  `curl_easy_send` and `curl_easy_recv` move the connection's own bytes. Where the connection
  speaks HTTP/2, C passes them through its HTTP/2 filter, which reads what is sent as an
  HTTP/1.1 request and opens a stream for it; measured 2026-12-25 against nghttpd, its
  `curl_easy_recv` then fails with 56 as the response's headers come, so no response reaches the
  application. Here they are sent and received untouched. Test 1995, which expects the
  filter's lines, fails for it. Pinned by `raw_bytes_go_past_http2`
  (`crates/curl-core/src/proto/http/tests/h2.rs`).

## A tunnel C asks for and cannot use

- **TFTP through a proxy, its socket bound to an address or a port, or through SOCKS.** Through
  an HTTP proxy's tunnel, a socket `--interface 127.0.0.1` or `--local-port` bound is spared
  the transfer's bind. C then sends its request on that socket, which is connected to the proxy,
  and fails with 55, "Received too short packet" once the proxy closes; here the send fails
  with 55, "Failed sending data to the peer", nothing sent after the tunnel's request (measured
  2026-11-01; `a_socket_bound_to_a_port_fails_to_send_through_a_tunnel`,
  `crates/curl-core/src/proto/tftp/tests.rs`). Through a SOCKS proxy, C opens a UDP socket to
  the proxy and fails with 97, "Send failure: Destination address required", sending nothing;
  here the SOCKS handshake is made over TCP and fails with 97 with what that finds (measured
  2026-11-01; `a_socks_proxy_is_spoken_to_over_tcp`). Neither gets a transfer through, on either
  side.

## Frames C sends beside a transfer

- **A PING on an HTTP/2 connection with streams open goes with their transfer's next send.**
  `curl_easy_upkeep` on such a connection queues the PING in the session, and the next send
  of a transfer on it frames and sends it. C's `http2_send_ping` sends it at once
  (`nghttp2_session_send`), framing with it whatever request body the streams have buffered,
  which its read callback reaches in the stream's own buffer; here the body is the transfer's,
  reached only from its step, and a send without it would fail the stream. An idle connection
  has no stream open, and is sent its PING at once as in C. A share's connection lent to a
  multi is asked of that multi, which keeps it alive as one of its transfers sends on it or
  gives it back, judged due at the time asked; C's share pool reaches it and sends the PING at
  once. Pinned by `a_connection_in_use_is_pinged_with_its_transfer_s_next_send` and
  `a_share_s_connection_lent_elsewhere_is_kept_alive_as_asked`
  (`crates/curl-core/src/proto/http/tests/h2.rs`).

- **An HTTP/2 stream paused or unpaused by a sibling's handler is told the peer in its own
  step.** When a handler of one transfer pauses or unpauses another whose stream shares its
  connection, while its own step has that connection out, the stream learns of it at once but
  its window is set, and a grown one's WINDOW_UPDATE sent, as its own transfer next reads, and
  `stream now (un)paused` is not said. C's `curl_easy_pause` reaches the stream's filter from
  inside the sibling's write (`http2_data_pause`), sets the window there and says so, and the
  update goes once nghttp2's call returns, within the sibling's step; here the session is the
  stepping transfer's until its step ends. A pause from outside any step, the common
  case, tells the peer before it returns as C does. Pinned by
  `a_stream_unpaused_in_a_siblings_step_opens_its_window_in_its_own`
  (`crates/curl-core/src/proto/http/tests/h2.rs`).

## Replies C is documented not to send

- **A passive `CCC` never answers the server's close_notify.** `CURLFTPSSL_CCC_PASSIVE` is
  documented to send no reply, and OpenSSL's shutdown sends none when the server's close_notify
  is there at its first read. When that read finds nothing and the close_notify comes before
  its second, a moment later in the same call, C's `ossl_shutdown` takes the
  `SSL_ERROR_ZERO_RETURN` there for a mutual shutdown and calls `SSL_shutdown`, which sends
  ours, and the server, gone to clear text, reads it as the start of the next command. Here
  the second read's close_notify is not answered either. Over loopback on macOS the server's
  close_notify landed in that moment in 5 of 20 runs; C's debug build against a server sending
  its answer and close_notify in one write, its reads capped to the answer's record and half
  of them made to block (`CURL_DBG_SOCK_RMAX=31`, `CURL_DBG_SOCK_RBLOCK=50`), sent a TLS record
  after a passive `CCC` in 7 of 20 runs (both measured 2026-11-08). Pinned by
  `a_passive_ccc_reading_the_close_notify_on_its_second_try_answers_none`
  (`crates/curl-openssl/tests/peer/ccc.rs`), which holds the client's first read until the
  close_notify is sent.

## Changing a handle's share

- **`CURLOPT_SHARE` from a callback is refused without a word.** A callback running on the
  handle's multi gets `CURLE_BAD_FUNCTION_ARGUMENT`, as C's does once the transfer has a
  connection, but nothing is traced where C traces "Cannot change share object while in use"
  and "setopt 0x2774 got bad argument" (both measured with the C build from a write callback).
  The step in progress holds the transfer's `Easy` and may be using the share the change would
  replace. Pinned by `a_callback_cannot_change_the_share`
  (`crates/curl-sys-abi/src/handle_tests.rs`).
- **A share that stops keeping TLS sessions under a use leaves it no cache.** An application
  that unshares `CURL_LOCK_DATA_SSL_SESSION` on one thread while a handle links on another can
  have a transfer, an import or an export that chose the share's cache find it gone. C uses the
  cache it has freed; here the use goes on with no cache: an import is refused, an export gives
  nothing and a transfer neither takes nor gives a session, each lock call still made. Pinned by
  `sessions_gone_under_a_use_are_no_cache` (`crates/curl-core/src/multi/ssls/tests.rs`) and
  `sessions_gone_under_a_transfer_s_use_are_no_cache`
  (`crates/curl-core/src/proto/http/tests/tls.rs`).

## Public suffix locks

- **The lock functions hear of the public suffix list after the jar has used it.** The order of
  lock calls is C's, the list's inside the jar's, but where the share keeps cookies the jar's own
  mutex is held as the list is asked, and the application is never called under it. So a
  `CURL_LOCK_DATA_PSL` call comes once the jar's use is done, before its unlock, and where a file's
  lines are traced, before those lines rather than among them. Pinned by
  `the_public_suffixes_are_told_inside_the_jar_as_c_locks_them`
  (`crates/curl-core/src/proto/http/tests.rs`).

## The HSTS cache on a share

- **A share's HSTS cache is not held across the application's reader and writer.** C runs both on
  the live cache, without telling the lock functions. Here the reader's entries are kept one at a
  time and the writer is given a copy of the entries taken as the save starts, so that no callback
  runs under the share's own lock. A writer changing the cache sees no change in what it is given.
  Pinned by `a_share_s_cache_is_not_locked_across_the_application` (same file).

## Cache files C writes over without having read them

- **An HSTS or alt-svc file is written back only by a cache that read it whole.** Writing one
  replaces it. C writes the file named by `CURLOPT_HSTS` as the handle goes whatever the cache
  holds, so a handle no transfer ran on empties it (`curl --hsts f -T missing URL`, or
  `--skip-existing` with the output there), and a file with a line longer than C reads one, or
  that failed as it was read, keeps only the entries before it; alt-svc files are cut the same
  way. The next `http://` request to a host lost goes in clear text. Here such a file is left as
  it is, and a file no transfer looked for is not made. One that is not there counts as read
  whole. Upstream has the reports open or documented them (curl/curl#24400, curl/curl#24520).
  Pinned by `a_file_not_read_whole_is_not_written_over`
  (`crates/curl-core/src/proto/http/tests/hsts.rs`) and
  `a_long_line_fails_and_a_directory_adds_nothing` (`crates/curl-core/src/altsvc/tests.rs`).
- **A cookie jar is not saved over a cookie file it was not read from to the end.** With one file
  as both `CURLOPT_COOKIEFILE` and `CURLOPT_COOKIEJAR` (`-b jar -c jar`), C writes the jar over it
  whatever became of the read. Measured on the C build 2026-12-26: a file that does not open for
  reading (mode 0200) is left with the transfer's cookies alone, and one with a line longer than
  C reads (8,000,000 bytes) with those before the line. Here the file is left as it was, and the
  save fails: `CURLOPT_COOKIELIST` "FLUSH" traces C's warning of a failed save, saying "it was not
  read to its end", and the save as the handle goes says nothing, as any failed there. So is a
  file named after one that cannot be read, which stops the reading of them all. The file is
  known by any name that leads to it. A jar saved to another file, one that is not there, one read
  whole since, and a file the handle was never told to read are written as in C, and so is any once
  "ALL" has cleared the jar's cookies. Pinned by
  `a_jar_is_saved_only_over_a_cookie_file_read_to_its_end`
  (`crates/curl-core/src/proto/http/tests.rs`).

## Handles C closes inside a read

- **A pushed transfer that cannot start goes as its parent's step ends.** When the push
  callback has returned `CURL_PUSH_OK` and the pushed transfer then cannot be set up, which
  only running out of memory causes, both close the handle the callback took without a
  `CURLMSG_DONE`, and cancel its stream. C does it at once, inside the read of the
  PUSH_PROMISE (`discard_newhandle`, through `Curl_multi_remove_handle`). Here the transfer is
  taken out when the parent's step ends, the first point at which the connection it was
  attached to is back with the multi. Until then the rest of that read is handled: the parent's
  callbacks run for the frames after the promise, the handle is still among the multi's
  (`curl_multi_get_handles`, its counts), and its "removed from multi" trace line, timer and
  socket calls come after the parent's. Pinned by
  `a_push_that_cannot_start_leaves_nothing_running` (`crates/curl-core/tests/torture.rs`),
  which checks that the parent's body is written by the time the handle is given back.

## Probes C removes inside their master's step

- **A DoH probe still running as its master's connection is set up goes when the step ends.**
  When the chain of an `https` transfer resolving over DoH connects with its HTTPS record's
  probe unanswered, both let go of the record's resolve there and trace `[DoH] probe done`
  right after its `destroy async` line. C removes the probe at that point, inside the master's
  step (`doh_close`, through `Curl_multi_remove_handle`): with the multi's and DoH's traces on,
  the probe's `multi_done … premature=1`, `closing connection` and `removed from multi` lines
  come before `[DoH] probe done`, and the connection it closes makes the master's next state
  trace `multi changed, check CONNECT_PEND queue`. Here the probe is taken out of the multi
  when the step ends (`Multi::reap`): the same lines come after `[DoH] probe done`, and the
  change is seen at the end of the call, so the master traces no `CONNECT_PEND` line. Measured
  against the C build. Pinned by `a_probe_removed_as_its_master_connects_ends_after_the_step`
  (`crates/curl-core/src/multi/doh_tests.rs`).
- **DoH probes still running as their master is done go when the step ends.** When a transfer
  resolving over DoH is done with its probes running (its resolve out of time, runtests 2101;
  its setup failed or given up with its HTTPS record's probe unanswered, pytest test_22_07),
  C's `multi_done` removes them there (`Curl_resolv_shutdown_all`, `doh_close`): each probe's
  `multi_done … premature=1`, `[TIMEOUT] all cleared` and `removed from multi` lines come
  between the master's `shutdown async` and its `[DoH] probe done`, and each `removed from
  multi` counts the master as still running. Here the master says `[DoH] probe done` right
  after `shutdown async`, and the probes are taken out when the step ends, in C's order (A's
  probe, then AAAA's), after the master's own end and its `-> [MSGSENT]`, which they no longer
  count. Measured against the C build (runtests 2101, both C runs). Pinned by
  `probes_still_running_go_in_c_s_order_as_their_master_is_done`
  (`crates/curl-core/src/multi/doh_tests.rs`).

## Sessions C reads again

- **An HTTP/2 session whose read failed is not read again.** When nghttp2 fails a read of the
  connection's bytes (`nghttp2 recv error`, its callbacks refusing a frame: a PUSH_PROMISE for
  another authority, or memory), the transfer reading fails with 56. C leaves the bytes it
  gave in the connection's buffer (`h2_process_pending_input` skips none on failure), and the
  next transfer on the connection gives them to the session again from their start, though
  the session took some of them already. What follows is whatever nghttp2 makes of the
  repeat: against a server sending such a promise, a GOAWAY with `COMPRESSION_ERROR` (`nghttp2
  shuts down connection with error 9`), and the other transfers fail with 16 then; a failure
  between frames would have the session read those frames twice. Here the session is marked
  failed once: every other transfer on it is woken and fails with 16 as it runs, with C's
  `[0] ingress: session is closed` and `premature DATA_DONE, RST stream`, no stream is reset
  on it, and the connection is closed, with the GOAWAY its shutdown sends. Without the mark
  they would wait for their timeouts, as nothing more comes to read. Measured against the C
  build with three transfers over one connection and such a promise (2026-11-04: C 56, 16,
  16 within 0.1 s; the rewrite 56, 16, 16 at once). Pinned by
  `a_failed_read_fails_every_stream_on_the_connection`
  (`crates/curl-core/src/proto/http/tests/h2.rs`) and, for a pushed transfer refused memory,
  `a_read_refused_memory_fails_a_push_it_started` (`crates/curl-core/tests/torture.rs`).

- **A failure of an HTTP/3 connection runs every transfer on it at once.** When a read of a
  QUIC connection fails, or the library's call on it does (a stream's bytes the HTTP/3
  library refuses, which closes the connection), the transfer whose step met it fails with
  56, and each other transfer on the connection fails with 56 as it next runs, as C's do.
  C's ngtcp2 filter has the others run only on their own socket's events and timers
  (`cf_ngtcp2_recv`; its quiche filter marks them, `cf_quiche_do_expire`): a step that read
  the failure without its socket's event, a transfer's timer run first as an event loop does,
  leaves them waiting for a datagram that will not come on a closed connection, or for a timer
  they may not have. Here every other transfer on the connection is run at once. Where the
  socket's event ran them all anyway, both builds give the same codes and lines: three
  transfers over one connection against a server breaking one stream's framing, driven by
  `curl_multi_perform` and by `curl_multi_socket_action` (2026-11-04: 56 for each, the 50
  lines after the failed read identical). Pinned by
  `a_failed_read_run_by_a_timer_fails_the_other_transfer_at_once`
  (`crates/curl-core/src/proto/http/tests/h3_trace.rs`).

## Descriptors C shares with a library

- **libssh is handed a copy of the connection's socket.** C gives libssh the connection's own
  descriptor (`SSH_OPTIONS_FD`), and libssh closes it on some failures, behind the connection
  that also closes it. Here the session gets a duplicate (`F_DUPFD_CLOEXEC`) and closes only
  that, so the connection's socket is closed once, by the connection. The copy takes a
  descriptor number of its own, so the descriptor numbers in an SSH transfer's trace after it
  differ from C's; no runtests or pytest case compares them. Pinned by
  `a_failed_connect_leaves_the_connection_s_socket` and
  `a_session_never_connected_closes_its_copy` (`crates/curl-libssh/src/tests.rs`).

## Memory the library keeps for itself

- **What the library keeps for itself comes from Rust's allocator, not the application's.** The
  functions given to `curl_global_init_mem` make and free only the blocks the application is
  handed, or hands over (`DESIGN.md`, "Everything internal uses the Rust allocator"). C makes all
  its memory with them. An application that counts, limits or fails the library's allocations
  through them sees only those blocks: test 1756, which has the copy `CURLOPT_COPYPOSTFIELDS`
  makes fail, fails for it, as the option succeeds. What the test asks of C holds here: with no
  memory for the copy the option fails with 27 and the body set before is still the one sent.
  Pinned by `post_fields_not_copied_leave_the_last_ones` (`crates/curl-sys-abi/src/handle_tests.rs`).

## Blocks C grows as it writes

- **`curl_url_get` asks the application's allocator once.** The result is written straight
  into one block: a part's is its size, a whole URL's can be larger than the string by about 32
  bytes plus the shown host's length; the bytes returned are C's. C copies a part, then decodes
  the copy into a second block the size of the undecoded part (`CURLU_URLDECODE`) or encodes
  it into a growing buffer (`CURLU_URLENCODE`); a whole URL grows in such a buffer
  (`urlget_url`, `lib/urlapi.c`), a `realloc` of 32 bytes and then one doubling it each time it
  is outgrown, with a block of its own for each login part whose separators it encodes.
  Measured 2026-12-09 through `curl_global_init_mem`, sizes net of the C debug build's 24-byte
  header: `http://user:pw@host:8080/path?q#f` (34 bytes with its zero) costs C a `realloc` of 32
  and one of 64, and one `malloc` of 54 here; the user `us%20er` with `CURLU_URLDECODE` costs C
  two blocks of 8, and one of 6 here. Test 1560's run makes 3622 allocations on the C build
  and 3654 here, against its limit of 3750. The URL's lock is held across the application's
  malloc, so a malloc callback calling `curl_url_*` on the same handle deadlocks. Pinned by
  `calls_cost_what_c_s_do` (`crates/curl-sys-abi/src/url.rs`).

## Lengths SSPI cannot count

- **Text or a buffer longer than SSPI's `u32` counts is refused as out of memory.** C casts such
  a length down to the `unsigned long` SSPI takes, so SSPI would be told of fewer bytes than the
  buffer holds; `Text::new` and `counted` (`crates/curl-sspi/src/sys.rs`) fail the call instead,
  `CURLE_OUT_OF_MEMORY`. Reaching it takes a user name, password, token or message of 4 GiB.
  No test: a buffer of that size cannot be made in a test run.

## Names C reads two ways

- **`--remove-on-error` removes a partial output with a name outside ASCII on Windows' Unicode
  build.** The name the command line gave is UTF-8 there, and the rewrite opens, checks and
  removes it as UTF-8. C's tool checks it with `curlx_stat`, which converts it to UTF-16, but
  removes it with `unlink` (`_unlink`), which reads it in the ANSI code page: `curl
  --remove-on-error -o café URL` on a transfer that fails warns `Failed removing: café` and
  leaves the partial file, as Microsoft's curl.exe 8.21.0 and C's build from this tree with
  `ENABLE_UNICODE` both do. The library's own removals of a temporary file it failed to rename
  (`Curl_fopen`'s callers) take the same path. Pinned by `removes_a_partial_output_by_its_name`
  (`crates/curl-tool/tests/http.rs`).

## Allocations the platform makes

- **On macOS, the threaded resolver's lock allocates on its first use, and that allocation
  cannot fail.** Rust's standard `Mutex` on macOS boxes a pthread mutex the first time it is
  locked, through an allocation the standard library aborts on rather than returns. The library's
  and the tool's locks are `curl_alloc::Lock`, which allocates nothing (`DESIGN.md`); the
  threaded resolver keeps a `Mutex`, as its `Condvar` waits on nothing else, beside the thread it
  starts, which allocates infallibly already. The standard streams' locks are made before memory
  tracking starts, as C's tracker never sees the C library's stdio internals
  (`curl_alloc::track`). Linux and Windows locks allocate nothing. Pinned by
  `a_lock_allocates_nothing` (`crates/curl-alloc/src/lock.rs`), which counts no allocation for a
  `Lock` and, on macOS, one for a `Mutex`.
- **In the Windows Unicode build, no file name's UTF-16 is counted by the debug build.** Every
  file call (`curl_os::fs`) converts the name to UTF-16 for the system's wide calls, and makes a
  name past `MAX_PATH` absolute, in memory the tracker does not count, as C's `win32-fopen.c`
  does with the system's `malloc` for `fopen`, `open` and `stat`. C's Unicode build converts
  the name of `curlx_CreateFile` (the tool's file times), `curlx_FindFirstFile` (a `file:`
  directory's listing) and `curlx_win32_rename` with `curlx_convert_UTF8_to_wchar`, which its
  tracker counts and `CURL_MEMLIMIT` can refuse; the Rust build makes those calls with one
  allocation fewer each, none of which `CURL_MEMLIMIT` refuses. The ANSI build counts none on
  either side. Pinned by `takes_a_long_name_without_allocating` (`crates/curl-os/tests/fs_alloc.rs`)
  and `removes_a_partial_file_named_long_without_allocating` (`crates/curl-tool/src/operate.rs`).

## A TLS library C links and the rewrite does not

- **Over Rustls, `CURLINFO_TLS_SSL_PTR` gives `CURLSSLBACKEND_RUSTLS` and a NULL `internals`.**
  C's gives rustls-ffi's `rustls_connection *`, which an application may pass back to
  rustls-ffi's own functions. The rewrite calls the rustls crate itself and links no rustls-ffi,
  so it has no such object to give, and an object of rustls-ffi's layout cannot be made in safe
  Rust. An application calling rustls-ffi on what it got passes it NULL: the pytest suite's
  libtest clients do (`cli_hx_download`'s `rustls_connection_get_protocol_version`, asserting
  the version is not 0, and `cli_tls_session_reuse`, asserting `internals` is not NULL), and
  those 56 cases fail on the Rustls build alone (`score.py --rustls`, 2026-11-07). Pinned by
  `the_library_s_objects_are_not_handed_out` (`crates/curl-rustls/src/tests.rs`).
- **Over Rustls, the version string names rustls-ffi, which the build does not link.** C's says
  `rustls-ffi/0.15.5/rustls/0.23.46/aws-lc-rs`; the rewrite says the same, naming the rustls-ffi
  release whose behaviour it ports and the rustls that release pins, which is the one it is
  built with. `runtests.pl` and the pytest suite know a Rustls build by the `rustls-ffi` in it,
  and an application matching on it finds what it would in C's. Pinned by
  `the_version_names_the_rustls_linked` (`crates/curl-rustls/src/tests/real.rs`), which also
  ties the rustls named to the one in `Cargo.lock`.

## A resume point C applies twice

- **An SFTP download over libssh resumes with all that is left of the file.** C asks for a resume
  point as the range from it, and its libssh machine then weighs the point against what that range
  left, not against the file (`myssh_in_SFTP_DOWNLOAD_STAT`): of a file of 100 bytes resumed at 40
  it gets 20 of the 60 missing and ends with 0, resumed at 50 it gets none and ends with 0, and
  past the middle it fails with 36. Its libssh2 machine weighs it against the file, as both do
  here (`span`, `crates/curl-core/src/proto/ssh/mod.rs`). Run on C's libssh build against sshd
  2026-12-26. Pinned by `a_resumed_download_gives_the_rest_of_the_file`
  (`crates/curl-core/src/proto/ssh/tests.rs`).

## What C remembers of an FTP server

What an FTP connection knows of its server's directory and type, to leave out commands on the next
transfer, is one value here (`ftp::memory::Memory`): set by an answer that says so, and dropped by
a command that may change it. Run on the C build 2026-12-26, each case on one connection.

- **A directory the server refused to make is not remembered.** With
  `CURLOPT_FTP_CREATE_MISSING_DIRS` at 1, `CWD x` and `MKD x` both refused leave C believing that
  the connection is in `x`: the first transfer fails with 9, and the next to the same directory
  gets its file from where the connection is and ends with 0. Here the next changes directory again.
  Pinned by `a_directory_not_made_is_not_remembered`.
- **A type the server refused is not remembered.** C notes the type as it sends `TYPE`: after a
  refusal, which fails that transfer with 17, the next sends none, gets its file in the type the
  server is in, text at first, and ends with 0. Here it is asked for again. Pinned by
  `a_type_refused_is_asked_for_again`.
- **A transfer after a command that may have changed directory starts from where the login did.**
  After `-Q "CWD d"`, C gets the next transfer's file from `d` too, whose URL says nothing of it,
  and given for both transfers, a relative one leads the second to `d/d`. Here the next transfer
  sends `CWD` to the entry path first, then its own commands, and finds what it would on a new
  connection. The transfer a command is given for goes where it leads, as in C. After a
  `TYPE` of the application's the type is sent again; C leaves the next transfer in it. After
  `REIN` or a login, a command that sets how data is sent, stored or protected or where a
  transfer starts (`MODE`, `STRU`, `PROT`, `REST` and the like), or where the login did not say where it started, the connection serves no
  other transfer. A command known to change neither (`SITE`, `DELE`, `NOOP` and the like) costs
  nothing. A directory's custom request (`CURLOPT_CUSTOMREQUEST`) is such a command too, and one
  that lists costs nothing. Pinned by
  `a_transfer_starts_from_home_after_a_command_that_may_have_left_it`,
  `a_custom_request_may_leave_home_too` and `a_connection_with_no_way_home_is_not_used_again`.

All tests are in `crates/curl-core/src/proto/ftp/tests.rs`.

## A trust store C claims and does not load

- **mbedTLS is not built with the system's certificates as its default trust.** With
  `CURL_CA_NATIVE`, C's build looks for no CA bundle and its version output lists `NativeCA`, with
  mbedTLS as with any TLS library, but `lib/vtls/mbedtls.c` never reads `native_ca_store`: such a
  build has no default trust unless it is given a bundle by hand, and fails to verify every server
  where no CA is named. Here the
  `native-ca` and `mbedtls` features together fail the build and say why. C's side is read from
  its source, not run. Held by a `compile_error!` in `crates/curl-backends/src/tls.rs`; no test
  builds the pair.

## Hashes C takes from its TLS library

- **Every build has MD5 and SHA-256, Rustls's and one without TLS among them.** C has no hashes
  of its own (upstream ff18b2469c): it takes them from the TLS library or the system, and a
  build with neither, as over Rustls, has no HTTP Digest, CRAM-MD5, DIGEST-MD5, APOP or
  `--aws-sigv4`, and fails the TLS session cache's hashing of a peer's key; its `curlinfo` says
  `md5: OFF` and `sha256: OFF`, and the test suites skip what needs them. The rewrite computes
  both itself (`crates/curl-core/src/hash.rs`), does all of these over any TLS library, and its
  `curlinfo` says `md5: ON` and `sha256: ON`, so the suites run those tests on the Rust leg
  (`score.py --rustls` scores them as run where C's were skipped). SHA-512/256 Digest follows
  C's build with the same TLS library. Pinned by `the_hashes_are_reported_as_the_build_has_them`
  (`crates/curl-tool/src/bin/curlinfo.rs`), and by the suite's tests needing `md5` or `sha256`
  on the Rustls leg.

## A pin C's Rustls build cannot check

- **A pinned public key is checked over Rustls.** C's Rustls backend has no pinning: it does not
  claim `SSLSUPP_PINNEDPUBKEY`, and `CURLOPT_PINNEDPUBLICKEY` answers `CURLE_NOT_BUILT_IN`. Here
  it is taken, for the server and an HTTPS proxy, by hash or by file, and compared with the key the
  handshake's signature was verified with, as Rustls itself reads it from the certificate, whether
  or not the peer is verified: another key fails the transfer with 90. Read from
  `lib/vtls/rustls.c` and `lib/setopt.c`. Pinned by `the_pinned_key_must_be_the_peer_s`
  (`crates/curl-rustls/src/tests/real.rs`).

## An upload that cannot be read again is not retried

- **`--retry` sends an upload again only from where it began.** Before another attempt, standard
  input that is a file is set back to where the first found it, and a file given by name is opened
  again. What was read from a pipe is gone: the transfer then ends with "The upload cannot be read
  again from its start, so it is not retried" and what it failed with, or 65
  (`CURLE_SEND_FAIL_REWIND`) if only its status said to try again. So it does on Windows for
  `-T .`, which a thread reads ahead. C sends what is left, for `echo payload | curl --retry 1
  -T -` after a 503 an empty body, and exits 0 when that is accepted; so it does for a redirected
  file. Run on C. Pinned by `retries_only_an_upload_it_can_read_again` and
  `does_not_retry_an_upload_from_a_named_pipe` (`crates/curl-tool/tests/http.rs`).

## Files C empties before it knows their name

- **`-O -J` empties no file for a response that does not settle its name.** A response whose
  `Trailer:` names Content-Disposition has the URL-named file opened only where no file of that
  name is there: one that is fails the transfer (23) untouched. C opens it emptying as the body
  starts, then refuses the trailer's name (23), the old file gone. With `--retry`, a response
  whose status is to be tried again (a 503, say) opens no file: up to 1 MiB of its body is held,
  dropped when the next attempt starts and written out when none follows, and a longer one fails
  the transfer (23) where a file of the URL's name is there. C writes the body, or makes the empty
  file of a response without one, before the retry: the old file is emptied, and a name the next
  response gives is then refused (23). Any other response settles it, as in C: a 200 cut short
  has emptied a file of the URL's name, and another name from the next attempt fails (23). Where
  none was there, the file begun is removed and the new name taken; C fails (23). Upstream, for the response without a body: #23858,
  PR #23887. Pinned by `a_name_not_yet_final_empties_no_file` and
  `a_body_held_for_a_retry_is_the_output_without_one` (`crates/curl-tool/tests/http.rs`).

## The remote time set through the open file

- **`--remote-time` dates the output through the transfer's own handle, before it closes.**
  Both date only a file the transfer opened (upstream #23807, 940b262312). The rewrite writes
  the file out and sets the time on its handle (`futimens`, `SetFileTime`) before the close; C
  closes the file, then sets the time by name (`setfiletime` in `post_close_output`), and only
  if the close succeeded. Where the close fails, both fail the transfer (23), but the
  rewrite's file has been dated and C's has not. No test has the close fail at that moment.
  That both date only an opened file is pinned by
  `the_remote_time_dates_only_a_file_the_transfer_opened`
  (`crates/curl-tool/tests/transfers.rs`) and tests 3041 and 3042.

## Speeds C draws below zero

- **The parallel meter draws a speed of 0 for a transfer whose counts both went down.** Once
  the meter's ten stored draws have wrapped, its speed is the counts' change since the oldest
  draw. A transfer whose attempt started over (a redirect, an authentication round) after a
  larger body has counts below the stored ones: the rewrite counts such a change as none.
  C subtracts signed `curl_off_t` (`progress_meter`, `src/tool_progress.c`) and draws the
  larger of the two directions' speeds, so with one direction gone down it draws the other's,
  as the rewrite does, and with both gone down a negative speed. Read from the code. Pinned by
  `a_count_that_goes_down_draws_no_speed` (`crates/curl-tool/src/operate/parallel.rs`).

## Files C lets two transfers write

- **A file a server names for `-J` is given up to a transfer of the same run that opens it
  under a name the user gave.** Each file a transfer opens is known by its device and number
  (`st_dev` and `st_ino`; the volume's serial number and the file's index on Windows), and the
  run keeps those opened under a name a server gave. A transfer that opens one of them under
  a name the user gave, as its output (`-o`, `-O`), its header dump (`-D`), its ETag file
  (`--etag-save`) or a write-out file (`%output{}`), takes it back: the server-named
  transfer's next write fails, 23, and its failure removes nothing under
  `--remove-on-error`. That transfer warns, once, at the write that first fails or else at
  its close, so also when it writes nothing more: `Warning: "<name>" is also an output file
  named on the command line, which takes precedence; not writing the server-named file`,
  `<name>` the server's name as the transfer opened it, in the output directory; muted by
  `--silent` as every warning is. C's tool checks a server's name
  only by creating it with `O_EXCL`, so in a parallel run a server that names the file another
  transfer is yet to open writes its own body over that transfer's, or removes it, both
  transfers exiting 0. Two transfers writing names the user gave share a file as on both.
  `--remove-on-error` also removes only the file the transfer opened, still under its name:
  C's `unlink` removes whatever the name names by then. Measured 2026-11-24: `--parallel
  --remote-name-all -J` of an honest `/report.txt` and a server naming `report.txt` that
  sends its body last leaves C's file holding the server's body, both transfers exiting 0;
  the rewrite's holds the honest body and the server's transfer exits 23. Upstream: #23761.
  Measured 2026-12-07 for a write-out file: the same run with the honest transfer's
  `-w '%output{report.txt}honest'` in place of its output exits 0 on the C build and 23 here.
  Pinned by `a_server_named_file_is_given_up_to_the_transfer_the_user_named_it_for` and
  `a_server_named_file_is_given_up_to_a_write_out_file` (`crates/curl-tool/tests/http.rs`),
  `a_dump_file_is_taken_back_from_a_server_named_one` and `removes_only_the_file_it_opened`
  (`crates/curl-tool/src/output.rs`).

## Credentials C lets go past their party

- **GSS-API delegation is the origin's alone.** `CURLOPT_GSSAPI_DELEGATION` sets the
  delegation of the origin's Negotiate context only. An HTTP proxy's Negotiate, forwarding or
  tunnelling, and SOCKS5's GSS-API delegate as `Proxy::delegation` says, none by default; the C
  ABI has no option for it, so through the shim a proxy never gets the application's
  credentials. C reads the one option for every context (`Curl_gss_init_sec_context`), so
  asking to delegate to the server delegates the ticket to each proxy on the way. Upstream:
  #23820, treated as documentation. Pinned by `delegation_to_the_origin_does_not_reach_the_proxy`
  (`crates/curl-core/src/proto/http/tests/negotiate.rs`) and
  `delegation_to_the_origin_does_not_reach_the_socks_proxy`
  (`crates/curl-core/src/proto/http/tests/socks_gss.rs`).
- **The pre-request handler hears of a new connection before the login goes over it.** Over
  FTP, IMAP, POP3, SMTP, SCP, SFTP and LDAP a new connection logs in as it is set up, and
  `CURLOPT_PREREQFUNCTION`'s handler is called once the connection is up, its TLS too where that
  comes first, and before anything of the protocol is sent. An application that refuses an
  address so sends it no password. C calls the handler after the login, as its documentation
  says: measured 2026-12-25 with a handler that refuses, C sends an FTP server `USER` and `PASS`,
  and IMAP, POP3 and SMTP ones their logins, then fails with 42; here the server is sent nothing
  (curl/curl#24378). The handler is called once a request, as in C, and as the request is made
  over a reused connection or a protocol with no login. TLS begun by a command (`STARTTLS`,
  `AUTH TLS`) comes after it. Where libldap makes the connection itself, it binds within the
  request on both, after the handler. Pinned by
  `a_login_waits_for_the_pre_request_handler` (`crates/curl-core/src/proto/http/tests.rs`),
  `an_ssh_login_waits_for_the_pre_request_handler` (`crates/curl-core/src/proto/ssh/tests.rs`) and
  `a_bind_waits_for_the_pre_request_handler` (`crates/curl-core/src/proto/ldap/tests.rs`).
- **SPNEGO does not go on where NTLM could not be left out.** Before a Negotiate login the
  credentials are narrowed to every mechanism but NTLM, where the library can narrow them (MIT
  krb5). If listing the mechanisms or narrowing to them fails, the login fails, and says which
  call did; the request goes without it. C traces `gss_set_neg_mechs() failed` and goes on with
  NTLM among the mechanisms, or says nothing if it was the listing that failed: measured
  2026-12-25 with a library whose `gss_set_neg_mechs` fails, C calls `gss_init_sec_context`
  next, and here it is not called (curl/curl#24648). Pinned by
  `the_library_s_contexts_from_a_cached_ticket` (`crates/curl-gssapi/src/tests.rs`) and
  `the_library_s_failures_are_said_as_c_says_them`
  (`crates/curl-core/src/proto/http/tests/negotiate.rs`).
- **The FTP account goes only where the login may.** `CURLOPT_FTP_ACCOUNT` and
  `CURLOPT_FTP_ALTERNATIVE_TO_USER` reach the login only when the request's credential gate
  trusts its origin: the first origin, or any with `CURLOPT_UNRESTRICTED_AUTH`. C reads both
  from the options (`ftp_state_user_resp`), so an HTTP redirect to
  `ftp://` on another host sends that server the account when it asks for one, though not the
  user and password. Upstream: #23856, treated as documentation. Pinned by
  `a_redirect_s_ftp_server_is_sent_no_account_or_alternative`
  (`crates/curl-core/src/proto/ftp/tests.rs`).

## Redirects C sends to the application's port

- **A redirect to `//host:port/` goes to that port.** `CURLOPT_PORT` goes over the port of each
  request until a redirect gives an absolute URL. C takes only one with a scheme for that
  (`Curl_is_absolute_url`), so with the option set `Location: //host:9000/x` is requested on the
  application's port, while the trace and `CURLINFO_EFFECTIVE_URL` say 9000. Here a location that
  gives a port is reached on it, with a scheme or not. One that names a host alone
  (`//host/x`) keeps the application's port, as in C. Run on the C build 2026-12-26. Pinned by
  `a_redirect_with_a_port_and_no_scheme_goes_to_that_port` and
  `a_location_without_a_scheme_keeps_the_applied_port` (`crates/curl-core/src/proto/http/tests.rs`).

## Proxy headers C takes for the server's

- **`--etag-save` saves no ETag from a proxy's answer to `CONNECT`.** C's tool saves the ETag of
  any header line that comes while the transfer's response code is 2xx or 3xx
  (`tool_header_cb`). The lines of a proxy's answer to `CONNECT` come to it too, the code still
  the last response's: 0 on a transfer's first request, but 302 after a redirect. There the
  proxy's ETag is saved for the resource's, unless the server sends one after it. Here a
  `CONNECT` answer's ETag is never saved, and the file keeps what it held. Measured 2026-12-22
  on both builds, an HTTPS origin through an HTTP proxy: after a redirect the C build's file
  held the proxy's ETag; with no redirect it held none, on either. The name `-J` takes is as in
  C: it turns `--suppress-connect-headers` on, and only where the user turns that off again can
  a proxy name the file after a redirect. Pinned by
  `a_proxy_s_connect_answer_names_no_etag_to_save` (`crates/curl-tool/tests/http.rs`).

## Peers C takes a datagram from

- **TFTP takes its first answer only from the host it asked.** The first datagram is accepted
  from the address the request went to, on any port, and the transfer then keeps to that
  address and port. A datagram from anyone else, before or after, is answered with ERROR 5
  ("Unknown transfer ID", RFC 1350) and ignored, and the transfer carries on. C pins whichever
  address answers first (`tftp_receive_packet`), so any host that answers before the server
  becomes the peer; once pinned, a datagram from another address fails the transfer with
  `CURLE_RECV_ERROR`, so a stray packet ends it. A sender that forges the server's own
  address is still taken: UDP without a handshake cannot tell it apart. Upstream: #23583,
  closed without a change. Pinned by `a_first_answer_from_another_host_is_refused` and
  `a_datagram_from_another_port_is_refused_and_ignored`
  (`crates/curl-core/src/proto/tftp/tests.rs`).

## Connections C never reuses

- **A connection to an HTTPS proxy is reused for `http://` URLs.** Such a request is sent to the
  proxy whole, with no tunnel, over the connection's TLS with the proxy. The rewrite reuses the
  connection for the next one, to any host, if the TLS would be made with the same settings. C
  makes another connection, and another handshake, for each request: the transfer takes the
  proxy's `https` scheme, for which `url_match_ssl_use` wants a connection that is TLS to its end,
  and a proxy's TLS does not count as that (`cf_is_ssl`). Through an `http://` proxy C reuses the
  connection as the rewrite does. Measured with two URLs through each kind of proxy, to one host
  and to two: two connections through the HTTPS proxy on the C build and on curl 8.18.0, one in
  the rewrite. Test 1586's trace shows it. Pinned by
  `an_https_proxy_s_connection_is_reused_only_with_the_same_proxy_tls`
  (`crates/curl-core/src/proto/http/tests/tls.rs`).

## Connections C keeps mid-exchange

- **A connection through an HTTP/2 or HTTP/3 proxy whose tunnel has ended is not reused.** A
  proxy ends the tunnel's stream when the origin closes its connection. The connection to the
  proxy lives on, and C asks only after that one (`cf_h2_proxy_is_alive`,
  `Curl_cf_ngtcp2_cmn_conn_is_alive`), so the next transfer takes a connection whose origin is
  gone, and fails or is made again. Here it is dead, as a socket its peer closed is. Not run
  on C. Pinned by `a_tunnel_whose_stream_is_over_is_dead`
  (`crates/curl-core/src/conn/h2proxy/tests.rs` and `crates/curl-core/src/conn/h3proxy/tests.rs`).
- **A connection whose protocol is mid-exchange is closed, not kept.** As a request ends, its
  connection is asked where its exchange stands (`LineConn::rest`). One with a ping-pong
  command partly sent or its reply owed, or an SSH state machine short of its stop, closes,
  whichever exit left it so. C keeps such a connection unless that exit called `connclose`, so a
  later transfer takes it on with the old exchange's bytes still to come. One such exit is a progress handler's abort while SSH's DONE waits:
  `ssh_block_statemach` returns on `Curl_pgrsCheck`'s failure without `connclose`. A libssh2
  connection whose host key was refused is another: its machine stops at `SSH_SESSION_FREE`
  with the session live, and C, leaving it unmarked, terminates it only for the request being
  premature, so of its `multi_done` line only `close=` differs (pytest
  `test_50_02_unknown_hosts` over libssh2). Pinned by
  `a_done_stopped_by_the_progress_handler_closes` (`crates/curl-core/src/proto/ssh/tests.rs`
  and `crates/curl-core/src/proto/ssh/libssh2/tests.rs`),
  `a_host_key_refused_closes_the_connection` (the latter) and
  `the_back_and_forth_rests_only_between_a_reply_and_a_command`
  (`crates/curl-core/src/proto/pingpong/tests.rs`).

- **An HTTP/1 connection the server closed within a response's head is closed, not kept.** A
  final response cut off before the blank line that ends its head succeeds in both, if its
  head announces no body: the end of the connection ends it. The rewrite marks the connection,
  whose end it has read, and shuts it down (`shutting down connection #0`). C decides whether a
  connection closes as the head ends (`http_on_response`), which it never does here, so the dead
  connection goes back to its pool (`Connection #0 to host ... left intact`), and the next
  request to the host finds it dead and makes another. Measured against the C build with two
  URLs to a server sending `HTTP/1.1 200 OK`, a header or none, and closing: two connections
  in both, the first ended by C only as the second request looks for one. Test 3034 traces it.
  Pinned by `a_connection_closed_within_a_head_is_not_kept`
  (`crates/curl-core/src/proto/http/tests.rs`).

## Datagram sizes C keeps past their run

- **What a failed write leaves of a QUIC run is cut at that run's size.** The packets collected
  to send carry the size their datagrams are cut at, taken from the run's first packet as it is
  collected and forgotten once the run is sent. When the library fails to write a packet partway
  through a run, the connection closes and its close sends what was collected. C sends those
  packets cut at the size the run sent before them was cut at (`ctx->q.gsolen`, which
  `cf_progress_egress` sets only once a run is complete and `Curl_vquic_flush` reads), or with
  none on the first run. Here they go at their own run's size. Read from
  `lib/vquic/cf-ngtcp2-cmn.c` and `lib/vquic/vquic.c`; neither suite fails a write partway
  through a run. Pinned by `a_run_cut_short_by_a_failure_is_cut_at_its_own_size` and
  `a_first_run_cut_short_by_a_failure_goes_as_one_datagram`
  (`crates/curl-core/src/conn/quic.rs`).

## Ends C runs inside a send

- **An SCP upload's channel is closed in DONE.** C sends the EOF and waits for the channel to
  close and be freed inside the send of the upload's last chunk (`scp_send` in
  `lib/vssh/libssh2.c` and `lib/vssh/libssh.c`), before the transfer reaches DONE. Here the
  upload's sends write the body alone and DONE runs that end, with the same library calls in
  the same order, the same result and a failed close failing the upload as C's does. Two things
  differ: where its lines fall in a verbose trace, and the count of bytes sent, which C's last
  chunk adds only once the channel has closed (`*pnwritten` stays 0 until then), so a failed
  close leaves C's count short by that chunk. The same goes for the `scp_send` trace: here the
  last send's line says the write's result alone, where C's carries the close's, says
  `-> 81, 0` while the close blocks and "N already sent" on its retry, and an empty last chunk
  is a send of its own in C and none here. Moving it would have the upload pipeline tell
  the protocol which chunk is its last. Upstream: #23774. Pinned by `scp_s_channel_as_c_drives_it`
  and `scp_s_sends_are_said_as_c_says_them` (`crates/curl-core/src/proto/ssh/libssh2/tests.rs`)
  and `an_scp_close_that_fails_fails_the_upload` (`crates/curl-core/src/proto/ssh/tests.rs`).

## Bytes C counts as sent

- **A send after early data that gives other bytes fails.** TLS early data goes with the first
  send while the handshake is put off. That send answers that it would block, and the sends
  after it are to begin with the same bytes, which are then counted without being sent again.
  C counts that many bytes of whatever the later send gives (`earlydata_skip` in `ssl_cf_send`,
  `lib/vtls/vtls.c`), so different bytes are reported as sent while the early bytes went in
  their place. An application's own send (`curl_easy_send`) is free to give other bytes after
  a send that would block. Here such a send fails with a send error and the session is not
  asked to send it. Pinned by `other_bytes_than_went_early_are_refused`
  (`crates/curl-core/src/conn/tls.rs`).
- **A send after one that blocked in the TLS library that gives other bytes fails.** The
  library has taken a write that would block, and sends those bytes whatever the next send
  gives. C checks the length of the next alone, and over OpenSSL and mbedTLS only
  (`blocked_ssl_write_len` in `ossl_send`, `send_blocked_len` in `mbed_send`), so other bytes
  are reported as sent while the library sends the blocked ones in their place. Here the
  core's TLS layer keeps a digest of what the library holds (`TlsSession::holds`), over every
  TLS library, and refuses a send that starts with anything else, "re-send data differs from
  previously", before the library is asked; what it holds is kept for a retry made right. One
  shorter than what it holds is refused by each library's session. GnuTLS and wolfSSL do not
  say how much of a blocked send they hold: the whole of it counts over wolfSSL, as much as a
  record takes over GnuTLS. Measured 2026-11-24 with `curl_easy_send` on a connection whose
  peer had stopped reading: after the send that blocked, a retry of 16384 other bytes returned
  0 with 16384 sent on C's release build with OpenSSL, and its peer then read only the blocked
  bytes; the rewrite's returned 55 (`CURLE_SEND_ERROR`), as both return for a shorter retry.
  Over the other libraries C's is read from the code. Pinned by
  `a_send_of_other_bytes_than_the_library_holds_is_refused`
  (`crates/curl-core/src/conn/tls.rs`).

## Handles C adds from inside themselves

- **A handle is not added to a multi from its own handlers outside a transfer.** While cleanup
  or reset lets go of a handle's resolves, its debug function is told of each
  (`Curl_resolv_destroy_all`). Here the handle's transfer is out of reach meanwhile, and a
  `curl_multi_add_handle` of that handle from the function is refused with
  `CURLM_RECURSIVE_API_CALL`. C's `curl_multi_add_handle` adds it. Pinned by
  `a_handle_being_cleaned_up_is_not_added_from_its_callback`
  (`crates/curl-sys-abi/src/handle_tests.rs`).
- **A handle is not added to a multi from a callback of a call working on it.** A
  `CURLOPT_COOKIELIST` "FLUSH" saves the handle's jar under its share's lock, so the share's
  lock function is told of the handle while the call has it. A `curl_multi_add_handle` of that
  handle from the lock function is refused with `CURLM_RECURSIVE_API_CALL`, and a
  `curl_multi_remove_handle` answers `CURLM_OK`, the handle being in no multi. C adds it and
  takes it out again: measured 2026-12-04 against C's debug build, both return 0. Pinned by
  `a_handle_added_from_its_share_s_lock_function_is_refused`
  (`crates/curl-sys-abi/src/handle_tests.rs`).

## A form set again during its upload

- **A form chain set again from a callback while its upload is under way goes on to its end.**
  The handle makes a tree of the chain it posts (`CURLOPT_HTTPPOST`), and setting the option
  again lets that tree go. A request reading a part through the application's read function
  holds its own copy of the function and its argument, taken as the request is made, so the
  upload goes on with them to the part's end: `hello` arrives whole when the read function sets
  the option to NULL after giving `he`. C's does not go on with them: measured 2026-11-20
  against C's debug build, the transfer returns 0 with only `he` of the 5-byte part sent before
  the closing boundary. Pinned by
  `a_form_set_again_from_its_read_function_finishes_its_upload` (`crates/curl-sys-abi/src/mime.rs`).

## Names a proxy resolves

- **The origin's HTTPS record is not looked up here when a proxy resolves its name.** Through an
  HTTP proxy's tunnel, or a SOCKS proxy that is sent the name (`socks4a`, `socks5h`), the origin's
  addresses are not looked up here, and neither is its HTTPS record: no query of type 65 goes to
  the resolver or the DoH server. ALPN is then chosen without the record, and ECH that takes its
  configuration from the record has none, as when the origin has no record. C asks for the
  record through both. Measured 2026-11-20 against C's debug build with c-ares for `socks5h`:
  `-x socks5h://... https://o.example/` sends one type-65 query for `o.example` to
  `--dns-servers` and no address query, where this build sends none. Measured 2026-12-10 against
  the same build through an HTTP proxy's CONNECT tunnel to `https://localhost` (a pytest server):
  C's trace says `ares: query records for _PORT._https.localhost`, where this build's DNS filter
  for the record starts and asks nothing. The record's filter is still in the chain, as C's is, and knows
  at once there is none, so the HTTPS connect filter chooses its second attempt before the first
  starts, as over C's threaded resolver. Pytest's `test_22_06_httpsrr_proxy`, which expects the
  record to choose ALPN through the tunnel, fails for it. Pinned by
  `a_record_is_looked_up_here_only_where_the_name_is_resolved_here`
  (`crates/curl-core/src/multi/state/https.rs`) and
  `a_get_through_a_socks_proxy_over_a_unix_socket_races_the_socket`
  (`crates/curl-core/src/proto/http/tests/https_trace.rs`).

## Closes C makes under a share's lock

- **An upkeep closes a share's failed connections once the share's locks are let go.** A
  connection kept by a share whose keep-alive fails during `curl_easy_upkeep`, from a handle in
  a multi or in none, is closed by C under the share's connection lock (`Curl_cpool_upkeep`
  under `CPOOL_LOCK`): the application's lock function holds it while the close-socket function
  runs, so a close-socket function that reaches the share again, through another handle, waits
  on a lock its own thread holds. Here the connection's goodbye is tried under the locks, and its
  socket held and closed once the pool's lock and the application's are let go. Read from the
  code. Pinned by `a_share_s_connection_whose_upkeep_fails_closes_out_of_its_locks`
  (`crates/curl-core/src/proto/http/tests/h2.rs`), which also pins that a handle's own upkeep
  closes out of the lock on the share's own network.
- **A pool search or a connection given back closes a share's sockets once the share's locks
  are let go.** A connection a share keeps that a transfer's pool search finds dead, or one
  given back that may not be reused, is closed by C under the same lock (`CPOOL_LOCK`, the
  application's lock function holding it). Here its socket is held and closed once the pool's
  lock and the application's are let go. Read from the code. Pinned by
  `a_share_s_sockets_close_out_of_its_lock` (`crates/curl-core/src/multi/tests.rs`).
- **A share that stops keeping connections closes their sockets once the share's locks are let
  go.** `CURLSHOPT_UNSHARE` of `CURL_LOCK_DATA_CONNECT` closes them in C between the calls of the
  application's lock and unlock functions (`Curl_cpool_destroy` under `CPOOL_LOCK`). Here each
  connection's goodbye is said there, and its socket closed after the unlock function returns.
  Measured 2026-12-25 on both builds with a kept HTTP/1.1 connection. Pinned by
  `a_share_that_keeps_connections_no_more_closes_them`
  (`crates/curl-core/src/multi/shutdown_tests.rs`).

## Calls C lets in from callbacks

- **A call from a callback lent nothing of the transfer is refused.** `curl_easy_upkeep` holds
  the handle's transfer, and the multi it is in, while the connection pool's lock functions
  run (`CURLSHOPT_LOCKFUNC`); the share's lock function is lent nothing of either. Here a
  `curl_easy_getinfo` from it gets `CURLE_RECURSIVE_API_CALL`, and a `curl_multi_perform` of the
  handle's multi gets `CURLM_RECURSIVE_API_CALL`, as any call made inside a multi call is; C
  answers both. Measured 2026-11-19 against C's release build: both return 0 there. Pinned by
  `a_lock_function_s_call_during_upkeep_is_refused`
  (`crates/curl-sys-abi/src/handle_tests.rs`).
- **A call from a callback that a call on the same multi runs with nothing lent is refused.** A
  call that reached the multi through a callback's context holds that context while it runs: a
  `curl_multi_remove_handle` from a notify callback, or a `curl_easy_setopt` of
  `CURLOPT_MIMEPOST` from a transfer's callback. The functions it runs meanwhile with nothing of
  the multi lent (a socket's close function as the removed transfer's connection closes, a mime
  part's free or seek function as the old tree goes) get `CURLM_RECURSIVE_API_CALL` from
  `curl_multi_assign`, `curl_multi_info_read` or the notify switches, and
  `CURLE_RECURSIVE_API_CALL` from `curl_easy_pause`, `curl_easy_setopt` or `curl_easy_getinfo`
  of a handle of that multi, as any call inside a multi call is. So do the same calls of a handle
  in no multi, from a function that a call made by its own debug function runs as it is reset or
  cleaned up. C answers them: read from the
  code, these calls may recurse there (`lib/api.c`), and nothing C holds is borrowed. Pinned by
  `a_call_holds_the_frame_it_reached` (`crates/curl-sys-abi/src/gate/mod.rs`) and
  `a_callback_within_a_callback_s_call_is_refused_a_lone_handle`
  (`crates/curl-sys-abi/src/handle_tests.rs`).

## State C hands the application

- **The resolver-start callback is given no resolver state.** `CURLOPT_RESOLVER_START_FUNCTION`
  is called with NULL as its `resolver_state` for every lookup. C's c-ares build hands it the
  c-ares channel of each name it resolves, the HTTPS record's and the addresses' alike
  (`Curl_resolv_announce_start`, `lib/vdns/asyn-ares.c`), which its documentation says can set
  up the channel's DNS servers; its threaded build without c-ares, and the shortcuts for an
  address or `localhost`, hand NULL as here. The rewrite's c-ares channel belongs to its
  resolver crate and is not lent to the application. Measured 2026-12-09 against the default
  C build: `state=set` on both calls there, NULL here. Of the libcurl users surveyed, pycurl
  calls the callback and ignores the state, and ethon and node-libcurl do not offer it. Pinned by
  `the_resolver_start_callback_is_given_no_resolver_state`
  (`crates/curl-sys-abi/src/handle_tests.rs`).

## Connections C reuses whatever they were set up with

- **An SSH connection serves a transfer that asks for a host key check only if it was checked
  as that transfer asks.** A connection's route keeps what its first transfer asked the
  server's host key be checked against: the SHA-256 and MD5 fingerprints, the known-hosts
  file and the key handlers. A later transfer that asks for any of them takes the connection
  only if it was made with the same; otherwise a new connection is made and checked. One that
  asks nothing takes any, as in C. C compares the key files alone (`ssh_config_matches`,
  `lib/url.c`) and reuses the connection.
  Handlers are the same where they are the same handler object: two easy handles given the
  same C function each hold their own, and do not share connections when they set one. Pinned
  by `a_connection_is_reused_only_where_its_host_key_was_checked_as_asked`
  (`crates/curl-core/src/proto/ssh/tests.rs`).
- **An SSH connection serves only a transfer that allows the same ways to log in.** The route
  keeps the ways its first transfer allowed (`CURLOPT_SSH_AUTH_TYPES`), and a transfer that
  allows other ways gets a new connection, which logs in only as it allows. C does not compare
  them and reuses the connection. Pinned by
  `a_connection_is_reused_only_with_the_same_ways_to_log_in`
  (`crates/curl-core/src/proto/ssh/tests.rs`).

- **A connection that sent the PROXY protocol's line serves only a transfer asking for the
  same line.** The line says who the requests over the connection come from: the client address
  the application gives (`CURLOPT_HAPROXY_CLIENT_IP`), or the socket's. The route keeps the line
  its first transfer asked for, or that it asked for none, and a transfer asking otherwise gets a
  connection of its own, which sends its own line. C does not compare them and reuses the
  connection. Pinned by `a_connection_is_reused_only_by_a_transfer_asking_its_proxy_line`
  (`crates/curl-core/src/proto/http/tests.rs`).
- **A connection through a SOCKS5 proxy serves only a transfer that allows the same ways to log
  in.** The route keeps the ways its first transfer allowed the proxy to log the user in
  (`CURLOPT_SOCKS5_AUTH`'s user and password and GSS-API) and whether GSS-API's protection level
  goes unwrapped (`CURLOPT_SOCKS5_GSSAPI_NEC`); a transfer allowing otherwise gets a connection of
  its own, which logs in only as it allows. The handshake reads them, with the IP version and the
  proxy's delegation, from the route. C compares none of them and reuses the connection:
  measured 2026-11-20 against C's debug build, `--socks5-basic` then `--socks5-gssapi` with
  `--next` through one SOCKS5 proxy make one connection there. Pinned by
  `a_socks5_connection_is_reused_only_with_the_same_ways_to_log_in`
  (`crates/curl-core/src/proto/http/tests.rs`).
- **A tunnel opened with the application's own `Proxy-Authorization` line serves only a transfer
  giving the same line.** The route keeps the lines of that name among the proxy's headers
  (`CURLOPT_PROXYHEADER`, or `CURLOPT_HTTPHEADER` where the two are one), compared as secrets; a
  transfer giving another, or none, gets a tunnel of its own. The `CONNECT` sends the route's, so
  one the application changes from a callback between two `CONNECT`s goes with the next transfer.
  No other header is compared, and a request sent whole to a proxy carries its own. C compares
  the user and password alone and reuses the tunnel, as its documentation says: measured
  2026-12-25, four transfers as `alice`, `bob`, nobody and `alice` make one `CONNECT` there and
  three here (curl/curl#24598). Pinned by
  `a_tunnel_is_reused_only_with_the_same_own_authorization`
  (`crates/curl-core/src/proto/http/tests.rs`) and
  `the_application_s_authorization_is_the_route_s`
  (`crates/curl-core/src/proto/http1/tunnel/tests.rs`).
- **A GnuTLS ticket is kept only as long as its server says it is good.** GnuTLS tells an
  application nothing of a ticket's lifetime, and C keeps each as one with none given, for a day.
  Past the server's word GnuTLS does not offer the ticket, but a handshake put off to send early
  data under it (`CURLSSLOPT_EARLYDATA`) then fails: `gnutls_handshake()` answers `The request is
  invalid` and the transfer ends with 35. Here the lifetime is read from the NewSessionTicket
  message before GnuTLS handles it, and the transfer after it makes a full handshake. Measured
  2026-12-26 with GnuTLS 3.8.13 and a TLS 1.3 server whose tickets live 2 seconds, two transfers 5
  seconds apart with `--tls-earlydata`: C fails the second with 35; within the lifetime both send
  their early data. Pinned by `a_ticket_is_kept_as_long_as_its_peer_says_it_is_good`
  (`crates/curl-gnutls/src/tests.rs`) and, over the real library,
  `a_real_ticket_is_kept_as_long_as_its_server_says` (`src/gnutls.rs`).
- **A TLS session is not resumed past the certificates that verified its peer.** A resumed
  session shows no certificate, and gives new sessions in turn, so C goes on accepting a server
  whose certificate has expired as long as it keeps reconnecting. Here a session is kept no
  longer than the certificate is good, and so are those given by a connection that resumed it;
  past that the handshake is made in full, and fails as a new process's would. With OpenSSL the
  whole chain the peer was verified by counts, with mbedTLS every certificate it checked, and with GnuTLS
  every one the server showed; with wolfSSL, AWS-LC, BoringSSL and LibreSSL, the server's own. A session imported
  (`curl_easy_ssls_import`) comes with no such word: what follows from it lasts no longer than
  it did, though the library shows a certificate that is good for longer. A peer not verified is held to
  nothing. Schannel keeps its sessions itself, and they are as C's. Measured 2026-12-25 with a
  certificate that lives 5 seconds, over TLS 1.2 and 1.3: C's build resumes past its end with
  OpenSSL, AWS-LC, BoringSSL, mbedTLS and wolfSSL, and fails with 60 with GnuTLS, which checks a
  resumed session's chain again, and rustls, which resumes nothing (curl/curl#24465). Pinned by
  `no_session_outlives_the_certificates_of_its_peer`
  (`crates/curl-openssl/tests/peer/resume.rs`),
  `a_session_does_not_outlive_its_peer_s_certificate`
  (`crates/curl-core/src/tls/cache/tests.rs`),
  `a_session_kept_is_good_as_long_as_its_peer_s_chain` (`curl-gnutls`) and
  `a_session_kept_is_good_as_long_as_its_peer_s_certificate` (`curl-mbedtls` and
  `curl-wolfssl`).
- **A TLS connection made under an `SSL_CTX` function serves only transfers with the same
  function.** The connection's TLS identity keeps the function its transfer set
  (`CURLOPT_SSL_CTX_FUNCTION`), not its data: a transfer with the same function and other data
  reuses it, and its function is not called; one with another function, or none, makes a
  connection of its own, and one with a function takes no connection made without it. The TLS
  sessions made under a function are kept for transfers with the same function, are not
  exported (`curl_easy_ssls_export`), and an imported session (`curl_easy_ssls_import`) is not
  resumed under one; a Rust context handler that names no key keeps none. The store of
  certificates a connection with a function loads is that connection's, never kept for the
  multi's next connections. C compares no function, keys no session by it, and keeps the store
  the function was handed for the multi's next connections. Measured 2026-11-20 against C's
  debug build: four handles sharing connections, the first and second with one function and
  different data, the third with another function, the fourth with none, make one connection in
  C and three here. Pinned by
  `a_connection_serves_only_transfers_with_the_same_ssl_ctx_function`
  (`crates/curl-sys-abi/src/tls_tests.rs`), `a_context_handler_s_setup_tells_identities_apart`
  (`crates/curl-core/src/tls/tests.rs`),
  `a_session_made_under_a_context_handler_is_keyed_by_it_and_local`
  (`crates/curl-core/src/tls/cache/tests.rs`), and the store tests of `curl-openssl`
  (`cache.rs`) and `curl-wolfssl` (`trust.rs`).
- **Whether the PROXY line goes is decided as the transfer is routed.** C reads
  `CURLOPT_HAPROXYPROTOCOL` as the setup reaches that stage, so an application that turns it on
  from a callback during the proxy's handshake gets the line; here the route was decided before,
  and it does not. Pinned by `the_proxy_protocol_is_decided_as_the_transfer_is_routed`
  (`crates/curl-core/src/multi/tests.rs`).
- **What an FTP, IMAP, POP3, SMTP or LDAP connection is set up and logs in with is decided as
  the transfer is routed.** The connection's route takes these from the transfer's options as
  its leg starts, and its set-up reads them there alone: whether the login asks for TLS
  (`CURLOPT_USE_SSL`), FTP's `CCC` and how it takes the TLS off (`CURLOPT_FTP_SSL_CCC`), the
  order FTP's `AUTH` asks in (`CURLOPT_FTPSSLAUTH`), the SASL mechanisms allowed
  (`CURLOPT_HTTPAUTH`), whether SASL's first response goes with its command
  (`CURLOPT_SASL_IR`) and GSS-API's delegation (`CURLOPT_GSSAPI_DELEGATION`). An application
  that changes one from a callback after that changes nothing of the connection being set up.
  C reads each later: `USE_SSL` as FTP's filter is made once the socket is connected, as IMAP,
  POP3 and SMTP read the server's capabilities, and as LDAP's session starts and its bind is
  answered; `FTP_SSL_CCC` as `PROT` and then `CCC` are answered; `FTPSSLAUTH` after the
  greeting; `HTTPAUTH` as POP3's, SMTP's and LDAP's connect starts (IMAP's as the connection is
  made, as here); `SASL_IR` as SASL starts; the delegation as GSS-API's context is made. So a
  header callback that asks for TLS at the greeting gets STARTTLS in C and a login in the clear
  here, and one that asks for `CCC` mid-login gets it in C on a connection whose description
  says none. Measured 2026-12-14 against C's debug build, each option set from a header or a
  socket callback: the `AUTH` order, `CCC`, STARTTLS in IMAP, POP3 and SMTP, the initial
  response, FTP's and SMTP's `USE_SSL` and POP3's mechanisms; LDAP's and the delegation's read
  points are from C's source. Pinned by `ccc_asked_for_during_the_login_is_not_sent`,
  `ccc_made_active_during_the_login_stays_passive`,
  `the_auth_order_changed_at_the_greeting_is_not_this_connection_s` and
  `tls_tried_for_once_routed_is_not_asked_of_this_connection`
  (`crates/curl-core/src/proto/ftp/tests.rs`);
  `tls_asked_for_at_the_greeting_does_not_upgrade_this_connection` in IMAP's, POP3's and SMTP's
  tests; `an_initial_response_asked_for_at_the_greeting_waits_on_this_connection`,
  `sasl_mechanisms_changed_once_routed_do_not_change_this_login` and
  `delegation_asked_for_at_the_greeting_is_not_this_login_s`
  (`crates/curl-core/src/proto/pop3/tests.rs`), and SMTP's
  `sasl_mechanisms_changed_once_routed_do_not_change_this_login`
  (`crates/curl-core/src/proto/smtp/tests/over_the_wire.rs`);
  `tls_asked_for_once_routed_does_not_start_on_this_connection`
  (`crates/curl-core/src/proto/ldap/tests.rs`).
- **An FTP, IMAP, POP3, SMTP or LDAP connection serves only a transfer that would log in
  alike.** The pool compares what the route's login set-up holds: a transfer with other SASL
  mechanisms (`CURLOPT_HTTPAUTH`) or another choice of initial response (`CURLOPT_SASL_IR`) gets
  a connection of its own, as does an FTP transfer asking for TLS with `AUTH` in another order
  (`CURLOPT_FTPSSLAUTH`'s `CURLFTPAUTH_TLS` against `CURLFTPAUTH_SSL` or the default, which send
  the same), and a transfer that tries TLS (`CURLOPT_USE_SSL` at `CURLUSESSL_TRY`) a connection
  in the clear that never asked for it; one that tried and was refused serves it. C compares
  none of these (`url_match_conn`; `Curl_ftp_conn_matches` compares FTP's account, alternative
  to `USER`, `CCC` and `USE_SSL`, and `url_match_ssl_use` refuses a connection in the clear to a
  transfer that requires TLS, both kept here) and reuses the connection, logged in as its first
  transfer asked. The login options (`CURLOPT_LOGIN_OPTIONS`, or the URL's `;AUTH=`) are not
  compared, here as in C: upstream documents them as a login property, which does not change the
  security context and does not affect which connections are reused
  (`docs/libcurl/opts/CURLOPT_LOGIN_OPTIONS.md`), and test 1982 pins it. Measured 2026-12-16
  against C's build, with the tool's `--next` against a POP3 server offering `STLS` and SASL
  `PLAIN` and `LOGIN`: nothing then `--ssl`, nothing then `--sasl-ir`, and nothing then
  `--digest` each make one connection, the second transfer sending no login, no `STLS` and no
  `AUTH`, where each option alone logs in otherwise (`--ssl` sends `STLS`, `--sasl-ir` the
  initial response, `--digest` fails with 67); and a libcurl program performing one handle twice
  against an FTP server refusing `AUTH`, trying TLS with `CURLFTPAUTH_TLS` and then
  `CURLFTPAUTH_SSL`, makes one connection, whose `AUTH TLS`, `AUTH SSL` order is the first's. A
  different `CURLOPT_SASL_AUTHZID` makes a new connection in both, as part of the credentials.
  Pinned by `sasl_connections_serve_transfers_logging_in_alike` and
  `ftp_connections_serve_transfers_set_up_alike` (`crates/curl-core/src/conn/mod.rs`) and
  `a_connection_serves_only_a_transfer_logging_in_alike`
  (`crates/curl-core/src/proto/pop3/tests.rs`).

## Key verdicts C's SSH backends read apart

- **libssh replaces the entry a key handler's `CURLKHSTAT_FINE_REPLACE` asks it to.** Documented
  since 7.73.0 as taking the key and replacing the file's entry; C's libssh backend refuses the
  connection (`lib/vssh/libssh.c` `myssh_is_known`, its default case), and its libssh2 backend
  replaces it. Here the libssh machine writes the known-hosts file again without the entries
  libssh matches to the host with a key of the server key's type, keeping every other line, and
  adds the key, as libssh2's does; a write that fails warns, as below. The C over libssh2 writes the
  file from its own list of entries, so comments and lines it cannot read are lost; here they
  are kept. Read from the code. Pinned by `a_key_taken_in_place_of_the_file_s_replaces_its_entry`
  (`crates/curl-core/src/proto/ssh/tests.rs`) and
  `a_known_hosts_line_is_the_host_s_as_libssh_matches_it` (`crates/curl-libssh/src/tests.rs`).
- **A key the known-hosts file could not be given is still fine with libssh.** A key handler
  answering `CURLKHSTAT_FINE_ADD_TO_FILE` asks for the key to be taken and added; where adding
  it to the file fails, C's libssh backend refuses the connection (`lib/vssh/libssh.c`
  `myssh_is_known`), and its libssh2 backend takes it with `WARNING: writing <file> failed`
  (`lib/vssh/libssh2.c`). Both machines here take it with that warning: the key was verified,
  and the file is a record of it. Read from the code. Pinned by
  `a_key_the_file_cannot_be_given_is_fine_with_a_warning`
  (`crates/curl-core/src/proto/ssh/tests.rs`).

## Frees C leaves pointing at freed memory

- **An HTTP/3 connection over ngtcp2 is freed before its TLS session.** C frees the session
  first (`Curl_cf_ngtcp2_ctx_cleanup`, "as ngtcp2 objects might be registered there"), so as
  `ngtcp2_conn_del` runs, the connection's native handle names a freed session (GnuTLS's,
  wolfSSL's and BoringSSL's and LibreSSL's session object itself; OpenSSL's crypto state,
  which outlives it). Version 1.26 of ngtcp2 reads no handle as it frees a connection, so nothing in C
  goes wrong today. Here the session is first cleared of what leads back to the connection
  (`SSL_set_app_data(ssl, NULL)` or the library's equivalent, as `ngtcp2_crypto_ossl.h` asks of
  a session freed after its connection), then the connection is freed, then the session, then
  OpenSSL's crypto state: at no point does a library hold a pointer to something freed. Nothing
  is sent or traced differently. Pinned by
  `a_session_is_freed_after_its_connection_and_leads_to_none` (`crates/curl-ngtcp2/src/lib.rs`).

## Cookies C does not look at

- **The cookies a request sends are the best of all that match.** Where more match than a
  request holds, 150 or 8190 bytes, those the fewest hosts could have set are kept, as in C. C
  stops looking at four times either limit, in the order the jar has them, so a host that sets
  600 cookies for the parent domain before another host's own hides them: measured 2026-12-25,
  with 599 before it C sends the host's own cookie, and with 600 it does not. Here every one is
  weighed, and no more than four times the limits are held at once. Which are sent differs only
  past that (curl/curl#24402). Pinned by `a_flood_of_any_length_hides_no_cookie`
  (`crates/curl-core/src/cookie/tests.rs`).

## Cookies C keeps past what they were set for

- **A cookie file's line whose path does not start with `/` is dropped.** A line in the
  Netscape format, from a cookie file or `CURLOPT_COOKIELIST`, whose path field, out of the
  quotes C strips, is not empty and does not start with a slash is dropped, silently, as C
  drops a line it cannot read. C's `sanitize_cookie_path` makes such a path `/`, so the
  cookie goes to every path on its host. An empty path is `/` on both, and a `Set-Cookie:`
  line's `Path` without a slash still gives way to the default path on both. Measured
  against the C build: lines with `foo` and `"foo"` as their path are written by `-c` with
  `/` and sent with a request for `/other/x`; the rewrite's tool neither writes nor sends
  them, and keeps a line with `""` as `/` as C does. No runtests case or real user in the corpus
  writes such a line. Pinned by `a_line_s_path_without_a_slash_drops_it`
  (`crates/curl-core/src/cookie/tests.rs`).

## Peers C takes without a certificate

- **A peer that shows no certificate has no good status.** With `CURLOPT_SSL_VERIFYSTATUS` set,
  `CURLOPT_SSL_VERIFYPEER` and `CURLOPT_SSL_VERIFYHOST` off and no key pinned, C over OpenSSL
  returns from its check of the peer before it comes to the status where there is no certificate,
  and the transfer goes on, though the option's documentation says verification fails if the
  server gives no status. A server is only without one where the application enables cipher
  suites that authenticate nobody. Here the transfer fails with 91. Measured 2026-12-29 over TLS
  1.2 with `ADH-AES128-GCM-SHA256:@SECLEVEL=0`: C's library gives 0 and the body with the option
  and without it. The tool is not affected: it asks for the certificates' details, which fails
  such a transfer with 35 on both. Pinned by `a_peer_without_a_certificate_passes_only_unchecked`
  (`crates/curl-openssl/tests/peer/store.rs`) and, for every backend,
  `a_status_not_found_good_fails_closed_where_it_is_asked`
  (`crates/curl-core/src/tls/checked/tests.rs`).

## Residuals shared with C

Weaknesses the rewrite has because C has them, kept to do what C does. Closing one would be a
deliberate difference and is the owner's call.

- **OpenSSL's configuration file is loaded by default.** `init_ssl`
  (`crates/curl-openssl/src/sys.rs`) asks OpenSSL to load its configuration, as C's default
  does: a build against an OpenSSL whose configuration directory a user can write loads a file
  planted there (CVE-2019-5443). The OpenSSL this project builds with on Windows (vcpkg's
  `libcrypto-3-x64.dll`) names `C:\Program Files\Common Files\SSL`, which users can only read.
  C's opt-out, `CURL_DISABLE_OPENSSL_AUTO_LOAD_CONFIG`, is the `disable-openssl-auto-load-config`
  feature of `curl-openssl`, `curl-backends`, `curl-sys-abi` and `curl-tool`: OpenSSL is told
  never to read the file (`OPENSSL_INIT_NO_LOAD_CONFIG`), nor is it read into a provider's
  library context. Pinned by `init_reads_the_configuration` (`crates/curl-openssl/src/sys.rs`)
  and `the_global_init_reads_openssl_s_configuration`
  (`crates/curl-sys-abi/src/handle_tests.rs`), which assert either build's behaviour; a build
  with the feature is not part of the regular runs, only of the sabotage entry for it. The
  provider's context is not tested.

- **A cookie with no domain goes to every address.** A cookie a cookie file or
  `CURLOPT_COOKIELIST` gives without a domain is sent to every host named by an IPv4 or IPv6
  address, whichever server it was meant for, and here to no host named by a name. Reported as curl/curl#24048 and closed upstream as not a bug; kept as C has it
  by the owner's decision. Measured against the C build with `-b` and a file holding
  `Set-Cookie: nodomain=1; path=/`: both send `Cookie: nodomain=1` to `http://127.0.0.1:<port>/`
  and none to `http://localhost:<port>/`. Pinned by
  `a_cookie_without_a_domain_goes_to_every_address` (`crates/curl-core/src/cookie/tests.rs`).
