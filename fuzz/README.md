# Fuzzing

Coverage-guided fuzzing of whole transfers, run by libFuzzer through `cargo fuzz`. Each target
makes up what every server says; `crates/curl-fuzz` runs the transfer over the fake network
and checks the promises, so a crash is not the only finding.

| Target | What the servers send |
| --- | --- |
| `http1` | HTTP/1 responses: redirects between three origins, cookies, challenges |
| `http2` | HTTP/2 frames for nghttp2, or the lines of the tests' own library |
| `websocket` | the upgrade and the frames after it |
| `proxy` | an HTTP proxy's answers to `CONNECT`, SOCKS4 and SOCKS5, and the origin's through it |
| `lines` | FTP, IMAP, POP3, SMTP, RTSP, MQTT, DICT and Gopher |

## The promises

- **What was given for one origin reaches no other.** The user, password, token, the
  application's own `Authorization` and `Cookie` lines and its cookies never reach another host
  or port, the jar's cookie never another host, a proxy's login never an origin, and an origin's
  nothing `CONNECT` carries. An input that holds a secret itself is passed over.
- **How the bytes were split changes nothing.** The replies are read whole, and again in reads
  of a few bytes: both transfers end well with the same, or neither does. Where C also depends
  on what one read brings, the scenario says so and why.
- **A transfer ends**, in a bounded number of waits, well before its timeout if its server is
  done with it.

A new promise goes here and into the scenario that can break it, armed as any test is: break
the code that keeps it and see a run fail.

## Running

With a nightly toolchain and `cargo install cargo-fuzz`:

```sh
cargo +nightly fuzz run http1 fuzz/corpus/http1 crates/curl-fuzz/seeds/http1 -- \
  -max_total_time=600 -max_len=2048 -rss_limit_mb=1024
```

`cargo test -p curl-fuzz` runs the scenarios on the seeds, and on random changes to them, with
the stable toolchain; `PROPTEST_CASES` raises the count. `crates/curl-fuzz/examples/replay.rs`
runs one input, and prints its transfers' traces with `CURL_FUZZ_TRACE` set.

An input is three bytes of choices, each counted from `0`, and then the replies, `%%` on a line
of its own between one and the next.

## A finding

1. Shrink it: `cargo +nightly fuzz tmin TARGET FILE`.
2. Run the C build on the same exchange. A difference is a bug of ours; the same fault in both is
   judged first (`HARDENING.md`, "Diverging from C for security"), and one curl would treat as a
   vulnerability goes to no tracked file, its input included, until it is public.
3. Fix it with a test in the suite that reaches it most directly, and add the input to
   `crates/curl-fuzz/seeds/TARGET` under a name that says what it holds.
