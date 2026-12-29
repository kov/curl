//! The tool running HTTP transfers: the options that shape the request
//! and what is done with the response.
//!
//! The expectations are the C tool's: `CURL_TOOL_UNDER_TEST` names
//! another tool to run them on, as
//! `CURL_TOOL_UNDER_TEST=build/c/src/curl LD_LIBRARY_PATH=build/c/lib`.

#![allow(
    clippy::let_underscore_must_use,
    clippy::mem_forget,
    clippy::string_slice,
    clippy::unwrap_used
)]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::thread::JoinHandle;

/// Each connection's replies, one for each request on it.
type Script = Vec<Vec<Vec<u8>>>;

/// The null device, as a name the tool opens.
const NULL: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// A server that answers one request with `reply`, then closes; joining
/// it gives the request it got, its port written as `PORT`.
struct Server {
    port: u16,
    request: JoinHandle<Vec<u8>>,
    /// Told of each connection as it is taken.
    connected: std::sync::mpsc::Receiver<()>,
}

impl Server {
    fn new(reply: &'static [u8]) -> Server {
        Server::script(vec![vec![reply.to_vec()]])
    }

    /// A server that takes a connection for each of `conns` in turn,
    /// answers each request on it with the connection's next reply, then
    /// closes it; joining it gives the requests, one after another.
    fn script(conns: Script) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (taken, connected) = std::sync::mpsc::channel();
        let request = std::thread::spawn(move || {
            let mut all = Vec::new();
            for replies in conns {
                let (mut peer, _) = curl_core::test_server::accept(&listener);
                // A test that does not ask has dropped the other end.
                let _ = taken.send(());
                for reply in replies {
                    let mut got = Vec::new();
                    let mut buf = [0; 4096];
                    while !request_ended(&got) {
                        match peer.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    all.extend_from_slice(&got);
                    let _ = peer.write_all(&reply);
                }
                // Closed as a server lingers: the end sent, then what the
                // client still sends read until it closes, beside the next
                // connection's script. Dropped with bytes unread, the
                // socket would answer them with a reset, which the client
                // may read before the replies it was sent.
                let _ = peer.shutdown(std::net::Shutdown::Write);
                let _ = peer.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                std::thread::spawn(move || {
                    let mut buf = [0; 4096];
                    while matches!(peer.read(&mut buf), Ok(n) if n > 0) {}
                });
            }
            String::from_utf8_lossy(&all)
                .replace(&port.to_string(), "PORT")
                .into_bytes()
        });
        Server {
            port,
            request,
            connected,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    fn request(self) -> String {
        String::from_utf8(self.request.join().unwrap()).unwrap()
    }
}

/// Whether `got` holds a whole request: its head, and the body its
/// Content-Length or chunked coding says.
fn request_ended(got: &[u8]) -> bool {
    let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
    let body = &got[end + 4..];
    if head.contains("\r\ntransfer-encoding: chunked") {
        return body.ends_with(b"0\r\n\r\n");
    }
    let length = head
        .split("\r\n")
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0);
    body.len() >= length
}

struct Run {
    code: i32,
    stdout: Vec<u8>,
    /// What went to standard error, as `messages` reads it.
    stderr: String,
    /// What went to standard error, byte for byte.
    err: Vec<u8>,
}

/// Text the tool wrote through the C library's text mode (standard error,
/// standard output before a body went there, a file C opens as text), its
/// line ends as a test on any platform expects them: on Windows, where
/// text mode writes a carriage return before each line feed, each such
/// pair is read as its line feed. The tests of the mode itself look at
/// the bytes.
fn messages(err: &[u8]) -> String {
    let text = String::from_utf8(err.to_owned()).unwrap();
    if cfg!(windows) {
        text.replace("\r\n", "\n")
    } else {
        text
    }
}

/// Run the tool with `args`, without a configuration file.
fn curl(args: &[&str]) -> Run {
    curl_columns(args, None)
}

/// `curl`, with messages wrapped at `columns` instead of the default 79:
/// a message naming a file under the temporary directory is as long as
/// that directory's name.
fn curl_columns(args: &[&str], columns: Option<&str>) -> Run {
    // Every run here leaves out the CA path cargo hands its children
    // (`SSL_CERT_DIR`): a library without CA paths warns of it, as C's
    // tool does.
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut command = Command::new(tool);
    command.env_remove("SSL_CERT_DIR");
    if let Some(columns) = columns {
        command.env("COLUMNS", columns);
    }
    let out = command.arg("-q").args(args).output().unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: out.stdout,
        stderr: messages(&out.stderr),
        err: out.stderr,
    }
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nA: b\r\n\r\n-foo-\n";

/// `-A`, `-e` (its `;auto` cut), `-H` adding, replacing and removing,
/// and `-0`, as they reach the request.
#[test]
fn options_shape_the_request() {
    let s = Server::new(OK);
    let url = s.url();
    let run = curl(&[
        "-s",
        "-A",
        "me/1",
        "-e",
        "http://r/;auto",
        "-H",
        "X-A: 1",
        "-H",
        "Accept;",
        "-0",
        &url,
    ]);
    assert_eq!((run.code, &run.stdout[..]), (0, &b"-foo-\n"[..]));
    assert_eq!(
        s.request(),
        "GET / HTTP/1.0\r\nHost: 127.0.0.1:PORT\r\nUser-Agent: me/1\r\nReferer: http://r/\r\n\
         X-A: 1\r\nAccept:\r\n\r\n"
    );
}

/// `-H @file` adds each line of the file as a header as it is, a carriage
/// return before its newline kept (but on Windows, where C reads the file
/// as text and the pair is its line feed), and leaves out blank lines and
/// comments; `--proxy-header @-` reads standard input, for the proxy
/// alone. A line that does not look like a header is not warned about.
#[test]
fn reads_headers_from_a_file() {
    let dir = scratch("header-file");
    let file = dir.join("heads");
    std::fs::write(
        &file,
        "One: 1\r\n\r\n \t\n# c\n  # c2\nno-colon\n\tTab: t\nUser-Agent:\nLast: x",
    )
    .unwrap();
    let s = Server::new(OK);
    let url = s.url();
    let at = format!("@{}", file.display());
    let run = curl(&[
        "--no-progress-meter",
        "-H",
        "First: 0",
        "-H",
        &at,
        "-H",
        "After: 2",
        &url,
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let one = if cfg!(windows) {
        "One: 1\r\n"
    } else {
        "One: 1\r\r\n"
    };
    assert_eq!(
        s.request(),
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nAccept: */*\r\nFirst: 0\r\n\
             {one}\tTab: t\r\nLast: x\r\nAfter: 2\r\n\r\n"
        )
    );

    let s = Server::new(OK);
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let out = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .args([
            "-q",
            "-sS",
            "-A",
            "",
            "--proxy-header",
            "@-",
            "-x",
            &s.url(),
        ])
        .arg("http://example.invalid/")
        .stdin(std::fs::File::open(&file).unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", out);
    assert_eq!(
        s.request(),
        format!(
            "GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\nAccept: */*\r\n\
             Proxy-Connection: Keep-Alive\r\n{one}\tTab: t\r\nLast: x\r\n\r\n"
        )
    );

    // Proxy headers are not sent to a server.
    let s = Server::new(OK);
    let run = curl(&["-s", "-A", "", "--proxy-header", &at, &s.url()]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    assert_eq!(
        s.request(),
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nAccept: */*\r\n\r\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file of headers that does not open is said, and is an error reading
/// a file; an empty one adds no header.
#[test]
fn a_header_file_that_does_not_open_fails() {
    let dir = scratch("header-file-missing");
    let missing = dir.join("missing");
    for option in ["-H", "--proxy-header"] {
        // Wide enough that a long scratch path is not wrapped.
        let run = curl_columns(
            &[
                option,
                &format!("@{}", missing.display()),
                "http://127.0.0.1:1/",
            ],
            Some("500"),
        );
        assert_eq!(run.code, 26);
        let said = format!(
            "curl: Failed to open {}\ncurl: option {option}: error encountered when reading a file\n",
            missing.display()
        );
        assert!(run.stderr.starts_with(&said), "{}", run.stderr);
    }
    let empty = dir.join("empty");
    std::fs::write(&empty, "").unwrap();
    let s = Server::new(OK);
    let run = curl(&[
        "-s",
        "-A",
        "",
        "-H",
        &format!("@{}", empty.display()),
        &s.url(),
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    assert_eq!(
        s.request(),
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nAccept: */*\r\n\r\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `-i` shows the header lines before the body, and `-I` them alone.
#[test]
fn shows_the_headers_of_http() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nA: b\r\n\r\n";
    let s = Server::new(OK);
    let run = curl(&["-s", "-i", &s.url()]);
    assert_eq!(run.stdout, [&head[..], b"-foo-\n"].concat());
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nA: b\r\n\r\n");
    let run = curl(&["-s", "-I", &s.url()]);
    assert_eq!((run.code, &run.stdout[..]), (0, &head[..]));
    assert!(s.request().starts_with("HEAD / HTTP/1.1\r\n"));
}

/// `-D` writes the header lines, and only those, to its file.
#[test]
fn dumps_the_headers() {
    let dir = std::env::temp_dir().join(format!("curl-tool-http-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("heads");
    let s = Server::new(OK);
    let run = curl_columns(&["-s", "-D", file.to_str().unwrap(), &s.url()], Some("500"));
    assert_eq!((run.code, &run.stdout[..]), (0, &b"-foo-\n"[..]));
    assert_eq!(
        std::fs::read(&file).unwrap(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nA: b\r\n\r\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
    // One that cannot be opened fails the transfer before it starts.
    let missing = dir.join("no/such/heads");
    let run = curl_columns(
        &[
            "-sS",
            "-D",
            missing.to_str().unwrap(),
            "http://127.0.0.1:1/",
        ],
        Some("500"),
    );
    assert_eq!(run.code, 23);
    assert_eq!(
        run.stderr,
        format!(
            "curl: Failed to open {}\n\
             curl: (23) Failed writing received data to disk/application\n",
            missing.display()
        )
    );
}

/// `-f` fails a 404, with what the library says, writing no body.
#[test]
fn fails_on_an_error_code() {
    let s = Server::new(b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nabcde");
    let run = curl(&["-sS", "-f", &s.url()]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (
            22,
            &b""[..],
            "curl: (22) The requested URL returned error: 404\n"
        )
    );
}

/// `--fail-with-body` writes the error response's body, then fails.
#[test]
fn fails_on_an_error_code_after_its_body() {
    let s = Server::new(b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nabcde");
    let run = curl(&["-sS", "--fail-with-body", &s.url()]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (
            22,
            &b"abcde"[..],
            "curl: (22) The requested URL returned error: 404\n"
        )
    );
}

/// `--max-filesize` takes a unit; a body announced larger fails at once.
#[test]
fn limits_the_file_size() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\nabc");
    let run = curl(&["-sS", "--max-filesize", "1k", &s.url()]);
    assert_eq!(
        (run.code, &run.stderr[..]),
        (63, "curl: (63) Maximum file size exceeded\n")
    );
}

/// `-m` ends a transfer that takes too long, counted from its start.
#[test]
fn gives_up_after_the_time_allowed() {
    // Connected by the backlog, never answered.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}/", silent.local_addr().unwrap().port());
    let started = std::time::Instant::now();
    let run = curl(&["-sS", "-m", "0.3", &url]);
    let took = started.elapsed();
    assert_eq!(run.code, 28, "{}", run.stderr);
    assert!(
        run.stderr
            .starts_with("curl: (28) Operation timed out after 3")
            && run
                .stderr
                .ends_with(" milliseconds with 0 bytes received\n"),
        "{}",
        run.stderr
    );
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}

/// `-I` with `-T` asks for two methods: the transfer is not made.
#[test]
fn takes_one_method() {
    let run = curl(&["-I", "-T", NULL, "http://127.0.0.1:1/"]);
    assert_eq!(run.code, 2);
    assert_eq!(
        run.stderr,
        "Warning: You can only select one HTTP request method! You asked for both PUT \n\
         Warning: (-T, --upload-file) and HEAD (-I, --head).\n"
    );
    let run = curl(&["-d", "x", "-T", NULL, "http://127.0.0.1:1/"]);
    assert_eq!(run.code, 2);
    assert_eq!(
        run.stderr,
        "Warning: You can only select one HTTP request method! You asked for both PUT \n\
         Warning: (-T, --upload-file) and POST (-d, --data).\n"
    );
}

/// `-d` and its kin join their data with `&` into a POST's body, typed
/// as a form; `--data-urlencode` encodes, its spaces as `+`.
#[test]
fn posts_the_data_given() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&[
        "-sS",
        "-d",
        "a=b",
        "--data-raw",
        "@c d",
        "--data-urlencode",
        "n=x y&",
        &s.url(),
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(request.starts_with("POST / HTTP/1.1\r\n"), "{request}");
    let body = "a=b&@c d&n=x+y%26";
    assert!(
        request.ends_with(&format!(
            "Content-Length: {}\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n{body}",
            body.len()
        )),
        "{request}"
    );
}

/// `-G` puts the data in the URL's query, after a `&` if it has one, and
/// asks with a GET, or a HEAD after `-I`; no body is sent.
#[test]
fn gets_the_data_in_the_query() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let url = format!("{}?x=1", s.url());
    let run = curl(&["-sS", "-G", "-d", "a=b", "--data-urlencode", "c=d e", &url]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(
        request.starts_with("GET /?x=1&a=b&c=d+e HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.ends_with("Accept: */*\r\n\r\n"), "{request}");
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&["-sS", "-I", "-G", "-d", "a", &s.url()]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(request.starts_with("HEAD /?a HTTP/1.1\r\n"), "{request}");
    let run = curl(&["-G", "-d", "x", "-T", NULL, "http://127.0.0.1:1/"]);
    assert_eq!(run.code, 2);
    assert_eq!(
        run.stderr,
        "Warning: You can only select one HTTP request method! You asked for both PUT \n\
         Warning: (-T, --upload-file) and GET (-G, --get).\n"
    );
    // A URL the query cannot be added to is said once, in the tool's
    // words.
    let run = curl(&["-sS", "-G", "-d", "a", "nosuch://host/"]);
    assert_eq!(run.code, 1);
    assert_eq!(
        run.stderr,
        "curl: (1) Could not parse the URL, failed to set query\n"
    );
}

/// `--url-query` adds to the query, encoded unless it starts with `+`,
/// whatever the method; the data `-G` puts there goes before it (test 32).
#[test]
fn adds_the_url_query() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&[
        "-sS",
        "--url-query",
        "a b",
        "--url-query",
        "+%3d",
        "-d",
        "x",
        &s.url(),
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(
        request.starts_with("POST /?a+b&%3D HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.ends_with("\r\n\r\nx"), "{request}");
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let url = format!("{}?base", s.url());
    let run = curl(&["-sS", "--url-query", "q r", "-G", "-d", "x", &url]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(
        request.starts_with("GET /?base&x&q+r HTTP/1.1\r\n"),
        "{request}"
    );
    // Joined, they must fit in C's buffer of 100000 bytes, its
    // terminating zero counted. Given in a configuration file, as
    // Windows' command line holds no more than 32767 characters.
    let dir = scratch("url-query");
    let half = format!("url-query = +{}\n", "a".repeat(49_999));
    let more = format!("url-query = +{}\n", "a".repeat(50_000));
    let fits = dir.join("fits");
    std::fs::write(&fits, [half.as_str(), &half].concat()).unwrap();
    let run = curl(&["-s", "-K", fits.to_str().unwrap(), "http://127.0.0.1:1/"]);
    assert_eq!(run.code, 7, "{}", run.stderr);
    let over = dir.join("over");
    std::fs::write(&over, [more.as_str(), &half].concat()).unwrap();
    let over = over.to_str().unwrap();
    let run = curl_columns(&["-K", over, "http://127.0.0.1:1/"], Some("500"));
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(run.code, 2);
    let said = format!(
        "curl: {over}:2 config file option 'url-query' out of memory\n\
         curl: option -K: out of memory\n"
    );
    assert!(run.stderr.starts_with(&said), "{}", run.stderr);
}

/// `--request-target` replaces the request line's target, also to a
/// proxy, and may not be blank.
#[test]
fn sends_the_request_target() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let proxy = s.url();
    let run = curl(&[
        "-sS",
        "--request-target",
        "*",
        "-X",
        "OPTIONS",
        "-x",
        &proxy,
        "http://example.invalid/p?q",
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(
        request.starts_with("OPTIONS * HTTP/1.1\r\nHost: example.invalid\r\n"),
        "{request}"
    );
    let run = curl(&["--request-target", "", "http://127.0.0.1:1/"]);
    assert_eq!(run.code, 2);
    assert!(
        run.stderr.starts_with(
            "curl: option --request-target: blank argument where content is expected\n"
        ),
        "{}",
        run.stderr
    );
}

/// `-T -` sends standard input, chunked as its size is not known.
#[test]
fn uploads_standard_input() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut child = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-sS", "-T", "-", "-H", "Expect:", &s.url()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"hello").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let request = s.request();
    assert!(request.starts_with("PUT / HTTP/1.1\r\n"), "{request}");
    assert!(
        request.ends_with("Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        "{request}"
    );
}

/// Every `-T .` of a run reads the one standard input: a first whose
/// transfer fails before it reads (a `file:` upload into a directory
/// that is not there) leaves all of it to the next. On Windows the first
/// sets up the thread that reads it into a loopback connection, and the
/// next reads that connection too, as C keeps one for the process
/// (`win32_stdin_read_thread`); a thread of its own would find the input
/// already taken by the first's. C closes that connection as each
/// transfer ends, so its second upload is empty: a deliberate difference
/// from C (DIVERGENCE.md), and this test fails on its Windows tool. The
/// second is HTTP, whose upload waits for input the thread has not
/// passed on yet, where a `file:` one fails.
#[test]
fn a_second_upload_of_standard_input_reads_what_the_first_left() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let dir = scratch("stdin-twice");
    std::fs::write(dir.join("input"), b"hello").unwrap();
    let missing = dir.join("missing").join("x");
    let missing = missing.to_str().unwrap();
    let missing = if cfg!(windows) {
        format!("file:///{}", missing.replace('\\', "/"))
    } else {
        format!("file://{missing}")
    };
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let out = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-s", "-T", ".", &missing, "-T", ".", "-H", "Expect:"])
        .arg(s.url())
        .stdin(std::fs::File::open(dir.join("input")).unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let request = s.request();
    assert!(
        request.ends_with("Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        "{request}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A redirect that has `-T -` send its body again cannot, from a pipe:
/// the seek fails, and the library says so after the tool's reason. On
/// Windows the C library's seek of a pipe succeeds, as C's tool finds
/// it: the redirect sends what is left, nothing.
#[test]
fn cannot_send_piped_standard_input_again() {
    // The server closes the first connection after its reply: the
    // redirect goes on a second.
    let again = b"HTTP/1.1 307 Again\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n".to_vec();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    let s = Server::script(vec![vec![again], vec![ok]]);
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut child = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-sSv", "-L", "-T", "-", "-H", "Expect:", &s.url()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"hello").unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = messages(&out.stderr);
    if cfg!(windows) {
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert!(!stderr.contains("seek callback"), "{stderr}");
        let requests = s.request();
        let second = &requests[requests.find("PUT /b HTTP/1.1\r\n").unwrap()..];
        assert!(second.ends_with("\r\n\r\n0\r\n\r\n"), "{second}");
        return;
    }
    assert_eq!(out.status.code(), Some(65), "{stderr}");
    assert!(
        stderr.contains(
            "\n* seek callback returned error 2\n\
             * rewind of client reader 'cr-in' failed: 65\n"
        ),
        "{stderr}"
    );
    assert!(
        stderr.ends_with("\ncurl: (65) seek callback returned error 2\n"),
        "{stderr}"
    );
}

/// `-X` sends its method, noting when it is the one implied; data is
/// not resumed.
#[test]
fn sends_the_method_asked_for() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&[
        "-v",
        "--no-progress-meter",
        "-X",
        "POST",
        "-d",
        "x",
        &s.url(),
    ]);
    assert_eq!(run.code, 0);
    assert!(
        run.stderr
            .starts_with("Note: Unnecessary use of -X or --request, POST is already inferred.\n"),
        "{}",
        run.stderr
    );
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&["-sS", "-X", "DELETE", &s.url()]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    assert!(s.request().starts_with("DELETE / HTTP/1.1\r\n"));
    let run = curl(&["-d", "x", "-C", "-", "http://127.0.0.1:1/"]);
    assert_eq!(
        (run.code, &run.stderr[..]),
        (43, "curl: (43) HTTP upload cannot be resumed\n")
    );
}

/// `--json` types the request and accepts JSON unless `-H` says
/// otherwise, and joins its data with nothing.
#[test]
fn posts_json() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&[
        "-sS",
        "--json",
        "{",
        "--json",
        "}",
        "-H",
        "accept: text/x",
        &s.url(),
    ]);
    assert_eq!(run.code, 0);
    let request = s.request();
    assert!(
        request.contains("\r\naccept: text/x\r\nContent-Type: application/json\r\n"),
        "{request}"
    );
    assert!(!request.contains("Accept: application/json"), "{request}");
    assert!(request.ends_with("\r\n\r\n{}"), "{request}");
}

/// `-H` warns of a header with neither colon nor semicolon, and a second
/// HTTP version option warns that it overrides the first.
#[test]
fn warns_of_odd_header_and_version_options() {
    let warning = "Warning: The provided HTTP header 'foo' does not look like a header?\n";
    let overrides = "Warning: Overrides previous HTTP version option\n";
    for (args, want) in [
        (&["-H", "foo"][..], warning.to_owned()),
        (&["-H", "a:b", "-H", "c;"], String::new()),
        (&["-0", "--http1.1"], overrides.to_owned()),
        (&["-0", "-0"], String::new()),
    ] {
        // No transfer: the URL's port refuses.
        let mut all = vec!["--no-progress-meter", "-o", NULL];
        all.extend_from_slice(args);
        all.push("http://127.0.0.1:1/");
        let run = curl(&all);
        if want.is_empty() {
            assert!(!run.stderr.contains("Warning"), "{args:?}: {}", run.stderr);
        } else {
            assert!(run.stderr.starts_with(&want), "{args:?}: {}", run.stderr);
        }
    }
}

/// `-D -` dumps the header lines to standard output, `-D %` to standard
/// error.
#[test]
fn dumps_the_headers_to_the_standard_streams() {
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nA: b\r\n\r\n";
    let s = Server::new(OK);
    let run = curl(&["-s", "-D", "-", &s.url()]);
    assert_eq!(run.stdout, [head.as_bytes(), b"-foo-\n"].concat());
    let s = Server::new(OK);
    let run = curl(&["-s", "-D", "%", &s.url()]);
    assert_eq!(
        (&run.stdout[..], &run.err[..]),
        (&b"-foo-\n"[..], head.as_bytes())
    );
}

/// With two URLs, `-D` starts its file afresh for the first transfer and
/// adds the second's header lines after.
#[test]
fn dumps_the_headers_of_each_transfer() {
    let dir = std::env::temp_dir().join(format!("curl-tool-heads-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("heads");
    std::fs::write(&file, "old\n").unwrap();
    let (a, b) = (Server::new(OK), Server::new(OK));
    let run = curl(&["-s", "-D", file.to_str().unwrap(), &a.url(), &b.url()]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nA: b\r\n\r\n";
    assert_eq!(std::fs::read(&file).unwrap(), [&head[..], head].concat());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A directory of its own for a test, emptied.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("curl-tool-http-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A server answering `-J` in a parallel run that names the file another
/// transfer of the run writes under the name the user gave loses it:
/// once that transfer opens the file, the server's writes to it fail
/// (23), what it held unwritten included, and with `--remove-on-error`
/// its failure removes nothing. The server's transfer warns, once, that
/// the user's name wins, also when it writes nothing after (unless
/// `--silent`). C's
/// tool writes the server's body over the other transfer's file, or
/// removes it. A deliberate difference from C (DIVERGENCE.md), so this
/// test fails on its tool.
#[test]
fn a_server_named_file_is_given_up_to_the_transfer_the_user_named_it_for() {
    // What the server sends with its head, what after the other file is
    // written (none: it drops the connection), the exit code, and whether
    // the run is `--silent`.
    type Order = (
        &'static str,
        &'static [u8],
        Option<&'static [u8]>,
        i32,
        bool,
    );
    let orders: [Order; 4] = [
        (
            "taken",
            b"",
            Some(b"MALICIOUS CONTENT, quite long\n"),
            23,
            false,
        ),
        (
            "taken-early",
            b"MALICIOUS ",
            Some(b"CONTENT, quite long\n"),
            23,
            false,
        ),
        ("taken-rm", b"", None, 18, false),
        (
            "taken-silent",
            b"",
            Some(b"MALICIOUS CONTENT, quite long\n"),
            23,
            true,
        ),
    ];
    for (name, early, rest, code, silent) in orders {
        let drop_body = rest.is_none();
        let dir = scratch(name);
        let honest = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let urls = [
            format!(
                "http://127.0.0.1:{}/report.txt",
                honest.local_addr().unwrap().port()
            ),
            format!(
                "http://127.0.0.1:{}/update",
                other.local_addr().unwrap().port()
            ),
        ];
        let file = dir.join("report.txt");
        let (sent, honest_done) = std::sync::mpsc::channel();
        let honest = {
            let file = file.clone();
            std::thread::spawn(move || {
                let (mut peer, _) = curl_core::test_server::accept(&honest);
                let mut buf = [0; 4096];
                let _ = peer.read(&mut buf).unwrap();
                // The other server's name is opened before this body comes.
                while !file.exists() {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nhonest\n")
                    .unwrap();
                sent.send(()).unwrap();
            })
        };
        let other = {
            let file = file.clone();
            std::thread::spawn(move || {
                let (mut peer, _) = curl_core::test_server::accept(&other);
                let mut buf = [0; 4096];
                let _ = peer.read(&mut buf).unwrap();
                let mut head = b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; \
                                 filename=report.txt\r\nContent-Length: 30\r\n\r\n"
                    .to_vec();
                head.extend_from_slice(early);
                peer.write_all(&head).unwrap();
                honest_done.recv().unwrap();
                while std::fs::read(&file).unwrap() != b"honest\n" {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if let Some(rest) = rest {
                    let _ = peer.write_all(rest);
                }
            })
        };
        let quiet = if silent { "-s" } else { "--no-progress-meter" };
        let mut args = vec![quiet, "--parallel", "--remote-name-all", "-J"];
        if drop_body {
            args.push("--remove-on-error");
        }
        args.extend(["--output-dir", dir.to_str().unwrap(), &urls[0], &urls[1]]);
        let run = curl_columns(&args, Some("10000"));
        honest.join().unwrap();
        other.join().unwrap();
        assert_eq!(run.code, code, "{name}: {}", run.stderr);
        assert_eq!(std::fs::read(&file).unwrap(), b"honest\n", "{name}");
        let said = run
            .stderr
            .matches(&taken_back(dir.to_str().unwrap()))
            .count();
        assert_eq!(said, usize::from(!silent), "{name}: {}", run.stderr);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// What a transfer writing `report.txt` in `dir` under the name a server
/// gave warns when another transfer of the run takes the file back: the
/// name it opened, the output directory joined with `/` as the tool joins
/// it.
fn taken_back(dir: &str) -> String {
    format!(
        "Warning: \"{dir}/report.txt\" is also an output file named on the command \
         line, which takes precedence; not writing the server-named file\n"
    )
}

/// A file `-w '%output{}'` opens under the name the user gave is taken
/// back from a transfer of the same parallel run writing it under the
/// name a server gave (`-J`), as an output file is: the server's writes
/// to it fail (23), it warns once, and the file holds what the write-out
/// wrote.
#[test]
fn a_server_named_file_is_given_up_to_a_write_out_file() {
    // `%output{}` opens its file as text, as C's does.
    const HONEST: &[u8] = if cfg!(windows) {
        b"honest\r\n"
    } else {
        b"honest\n"
    };
    let dir = scratch("taken-output");
    let honest = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let urls = [
        format!("http://127.0.0.1:{}/a", honest.local_addr().unwrap().port()),
        format!(
            "http://127.0.0.1:{}/update",
            other.local_addr().unwrap().port()
        ),
    ];
    let file = dir.join("report.txt");
    let (sent, honest_done) = std::sync::mpsc::channel();
    let honest = {
        let file = file.clone();
        std::thread::spawn(move || {
            let (mut peer, _) = curl_core::test_server::accept(&honest);
            let mut buf = [0; 4096];
            let _ = peer.read(&mut buf).unwrap();
            // The server's name is opened before this transfer ends.
            while !file.exists() {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            sent.send(()).unwrap();
        })
    };
    let other = {
        let file = file.clone();
        std::thread::spawn(move || {
            let (mut peer, _) = curl_core::test_server::accept(&other);
            let mut buf = [0; 4096];
            let _ = peer.read(&mut buf).unwrap();
            peer.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; \
                  filename=report.txt\r\nContent-Length: 30\r\n\r\n",
            )
            .unwrap();
            honest_done.recv().unwrap();
            while std::fs::read(&file).unwrap() != HONEST {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let _ = peer.write_all(b"MALICIOUS CONTENT, quite long\n");
        })
    };
    let out_dir = dir.to_str().unwrap();
    let write_out = format!("%output{{{}}}honest\n", file.to_str().unwrap());
    let run = curl_columns(
        &[
            "--no-progress-meter",
            "--parallel",
            "-o",
            NULL,
            "-w",
            &write_out,
            &urls[0],
            "--next",
            "-O",
            "-J",
            "--output-dir",
            out_dir,
            &urls[1],
        ],
        Some("10000"),
    );
    honest.join().unwrap();
    other.join().unwrap();
    assert_eq!(run.code, 23, "{}", run.stderr);
    assert_eq!(std::fs::read(&file).unwrap(), HONEST);
    let said = run.stderr.matches(&taken_back(out_dir)).count();
    assert_eq!(said, 1, "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--remove-on-error` removes a partial output whatever its name. In
/// Windows' Unicode build the name is UTF-8, which every other call on it
/// takes; C's tool removes it with `unlink`, which reads it in the ANSI
/// code page instead, and warns `Failed removing` for a name outside
/// ASCII, the file left (`DIVERGENCE.md`, "Names C reads two ways").
#[test]
fn removes_a_partial_output_by_its_name() {
    let dir = scratch("rm-partial");
    let name = if cfg!(feature = "unicode") {
        "\u{6f22}\u{5b57}-caf\u{e9}"
    } else {
        "partial"
    };
    let out = dir.join(name);
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789");
    let run = curl(&[
        "--no-progress-meter",
        "--remove-on-error",
        "-o",
        out.to_str().unwrap(),
        &s.url(),
    ]);
    assert_eq!(run.code, 18, "{}", run.stderr);
    assert!(!run.stderr.contains("Failed removing"), "{}", run.stderr);
    assert!(!out.exists(), "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--etag-save` gives its file the response's ETag only once the
/// transfer has succeeded: one whose body is cut short leaves the ETag
/// the file held, where C's tool has already written the new one.
#[test]
fn saves_the_etag_only_of_a_transfer_that_succeeded() {
    let dir = scratch("etag-save");
    let etag = dir.join("etag");
    std::fs::write(&etag, b"\"old\"\n").unwrap();
    let out = dir.join("out");
    let cut =
        Server::new(b"HTTP/1.1 200 OK\r\nETag: \"full\"\r\nContent-Length: 100\r\n\r\n0123456789");
    let args = |url: &str| {
        let mut a = vec!["-s", "--etag-save", etag.to_str().unwrap()];
        a.extend(["-o", out.to_str().unwrap()]);
        a.push(url);
        a.into_iter().map(String::from).collect::<Vec<_>>()
    };
    let a = args(&cut.url());
    let run = curl(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(run.code, 18, "{}", run.stderr);
    assert_eq!(std::fs::read(&etag).unwrap(), b"\"old\"\n");
    let whole =
        Server::new(b"HTTP/1.1 200 OK\r\nETag: \"full\"\r\nContent-Length: 10\r\n\r\n0123456789");
    let a = args(&whole.url());
    let run = curl(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(std::fs::read(&etag).unwrap(), b"\"full\"\n");
    // A retried attempt's ETag is forgotten: the attempt that succeeds
    // says none, and the file keeps the one it held.
    let retried = Server::script(vec![
        vec![b"HTTP/1.1 200 OK\r\nETag: \"a\"\r\nContent-Length: 100\r\n\r\n0123456789".to_vec()],
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789".to_vec()],
    ]);
    let mut a = args(&retried.url());
    a.splice(
        0..0,
        ["--retry", "1", "--retry-all-errors", "--retry-delay", "0"].map(String::from),
    );
    let run = curl(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(std::fs::read(&etag).unwrap(), b"\"full\"\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--etag-save` saves no ETag of a redirect that is followed: the file
/// keeps what it held if the last response names none (test 3041). A
/// redirect not followed is the last response.
#[test]
fn saves_no_etag_of_a_redirect_followed() {
    let dir = scratch("etag-redirect");
    let etag = dir.join("etag");
    let moved = b"HTTP/1.1 302 Found\r\nETag: \"moved\"\r\nLocation: /b\r\n\
        Content-Length: 0\r\n\r\n";
    let unchanged = b"HTTP/1.1 304 Not Modified\r\n\r\n";
    for (follow, want) in [("-L", "\"old\"\n"), ("-s", "\"moved\"\n")] {
        std::fs::write(&etag, b"\"old\"\n").unwrap();
        let s = Server::script(vec![vec![moved.to_vec(), unchanged.to_vec()]]);
        let etag = etag.to_str().unwrap();
        let run = curl(&["-sS", follow, "--etag-save", etag, &s.url()]);
        assert_eq!((run.code, &run.stderr[..]), (0, ""), "{follow}");
        assert_eq!(std::fs::read_to_string(etag).unwrap(), want, "{follow}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--etag-save` saves the server's ETag, never the one a proxy's answer
/// to `CONNECT` names. After a redirect C's tool takes the proxy's, the
/// redirect's 302 still the response's code as the answer comes
/// (DIVERGENCE.md).
#[test]
fn a_proxy_s_connect_answer_names_no_etag_to_save() {
    let dir = scratch("etag-connect");
    let etag = dir.join("etag");
    let out = dir.join("out");
    for (own, want) in [("", "\"old\"\n"), ("ETag: \"own\"\r\n", "\"own\"\n")] {
        std::fs::write(&etag, b"\"old\"\n").unwrap();
        let connect = b"HTTP/1.1 200 OK\r\nETag: \"proxy\"\r\n\r\n".to_vec();
        let proxy = Server::script(vec![
            vec![
                connect.clone(),
                b"HTTP/1.1 302 Found\r\nLocation: http://b.test/\r\nContent-Length: 0\r\n\r\n"
                    .to_vec(),
            ],
            vec![
                connect,
                format!("HTTP/1.1 200 OK\r\n{own}Content-Length: 3\r\n\r\nok\n").into_bytes(),
            ],
        ]);
        let run = curl(&[
            "-sSL",
            "-p",
            "-x",
            &proxy.url(),
            "--etag-save",
            etag.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "http://a.test/",
        ]);
        assert_eq!(run.code, 0, "{}", run.stderr);
        assert_eq!(std::fs::read(&out).unwrap(), b"ok\n");
        let asked = proxy.request();
        assert!(asked.contains("CONNECT b.test:80 "), "{asked}");
        assert_eq!(std::fs::read_to_string(&etag).unwrap(), want);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--etag-save -` writes the ETag to standard output as a file is
/// written, once the transfer has succeeded; a write that fails, here
/// to a device that is always full, fails the transfer with 23
/// (`post_etag_save`).
#[test]
fn saves_the_etag_to_standard_output_only_of_a_transfer_that_succeeded() {
    let dir = scratch("etag-stdout");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out");
    const CUT: &[u8] =
        b"HTTP/1.1 200 OK\r\nETag: \"full\"\r\nContent-Length: 100\r\n\r\n0123456789";
    const WHOLE: &[u8] =
        b"HTTP/1.1 200 OK\r\nETag: \"full\"\r\nContent-Length: 10\r\n\r\n0123456789";
    let cut = Server::new(CUT);
    let o = out.to_str().unwrap();
    let run = curl(&["-s", "--etag-save", "-", "-o", o, &cut.url()]);
    assert_eq!(
        (run.code, &run.stdout[..]),
        (18, &b""[..]),
        "{}",
        run.stderr
    );
    let whole = Server::new(WHOLE);
    let run = curl(&["-s", "--etag-save", "-", "-o", o, &whole.url()]);
    assert_eq!(
        (run.code, &run.stdout[..]),
        (0, &b"\"full\"\n"[..]),
        "{}",
        run.stderr
    );
    #[cfg(target_os = "linux")]
    {
        let whole = Server::new(WHOLE);
        let run = curl(&["-sS", "--etag-save", "/dev/full", "-o", o, &whole.url()]);
        assert_eq!(run.code, 23, "{}", run.stderr);
        assert!(run.stderr.contains("Failed writing etag"), "{}", run.stderr);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `-c` saves the cookies the server set once the transfer is done; a
/// jar that cannot be written goes unsaid, as C traces nothing after its
/// transfer is cleaned up.
#[test]
fn saves_the_cookie_jar() {
    let dir = scratch("jar");
    let jar = dir.join("jar");
    let set = b"HTTP/1.1 200 OK\r\nSet-Cookie: n=v\r\nContent-Length: 0\r\n\r\n";
    let s = Server::new(set);
    let run = curl(&["-sS", "-c", jar.to_str().unwrap(), &s.url()]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    // Written in text mode, as C writes it.
    let saved = messages(&std::fs::read(&jar).unwrap());
    assert!(
        saved.ends_with("\n127.0.0.1\tFALSE\t/\tFALSE\t0\tn\tv\n"),
        "{saved}"
    );
    let s = Server::new(set);
    let run = curl(&["-sv", "-c", "/nonexistent/dir/jar", &s.url()]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stderr.contains("* Added cookie n=\"v\""),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("save cookies"), "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--xattr` stores where a download came from with the file the
/// transfer wrote, once it succeeded: on Linux a pipe takes no
/// attributes, and that is warned of, with the reason; macOS sets them on
/// a pipe, and C says nothing there.
#[cfg(unix)]
#[test]
fn stores_where_a_download_came_from() {
    let dir = scratch("xattr");
    let pipe = dir.join("pipe");
    let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(made.success());
    let name = pipe.to_str().unwrap();
    for (reply, args, warned) in [
        (OK, &["--xattr"][..], true),
        (
            &b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nabcde"[..],
            &["--xattr", "--fail-with-body"][..],
            false,
        ),
    ] {
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = {
            let pipe = pipe.clone();
            let done = done.clone();
            std::thread::spawn(move || read_fifo(&pipe, &done))
        };
        let s = Server::new(reply);
        let url = s.url();
        let mut all = vec!["--no-progress-meter", "-o", name, &url];
        all.extend_from_slice(args);
        let run = curl_columns(&all, Some("1000"));
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        let wrote = reader.join().unwrap();
        assert_eq!(
            wrote.len(),
            if warned { 6 } else { 5 },
            "{args:?}: exit {}, {}",
            run.code,
            run.stderr
        );
        let warning = format!(
            "Warning: Error setting extended attributes on '{name}': Operation not permitted\n"
        );
        let warns = warned && cfg!(target_os = "linux");
        let said = run.stderr.matches(&warning).count();
        assert_eq!(said, usize::from(warns), "{}", run.stderr);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Everything written to the fifo `path`, read without ever blocking on
/// a writer: the read end opens non-blocking and is polled, so a tool
/// that never opens its output leaves the reader to end with nothing
/// once `done` is set, not stuck in `open`. The end is the writer
/// closing after it wrote, or `done` with nothing more to read.
#[cfg(unix)]
fn read_fifo(path: &std::path::Path, done: &std::sync::atomic::AtomicBool) -> Vec<u8> {
    use std::os::unix::fs::OpenOptionsExt as _;
    /// `O_NONBLOCK`: Linux's, macOS's.
    const O_NONBLOCK: i32 = if cfg!(target_vendor = "apple") {
        0x4
    } else {
        0o4000
    };
    let mut fifo = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
        .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match fifo.read(&mut buf) {
            // No writer yet reads as end of file too: only data seen
            // first makes it the end.
            Ok(0) if !got.is_empty() || done.load(std::sync::atomic::Ordering::SeqCst) => {
                return got;
            }
            Ok(0) => std::thread::sleep(std::time::Duration::from_millis(5)),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if done.load(std::sync::atomic::Ordering::SeqCst) {
                    return got;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => panic!("reading the fifo: {e}"),
        }
    }
}

/// HTTP's options are for a URL the tool takes for HTTP's: a file read
/// with `-c` and `-b` keeps no jar, sends nothing and warns of nothing,
/// as C's `http_setopts` is not run for it.
#[test]
fn gives_http_s_options_only_to_http() {
    let dir = scratch("not-http");
    let jar = dir.join("jar");
    let file = dir.join("f");
    std::fs::write(&file, b"x").unwrap();
    let url = format!("file://{}", file.to_str().unwrap());
    let long = format!("a={}", "b".repeat(8200));
    let run = curl(&["-sS", "-c", jar.to_str().unwrap(), "-b", &long, &url]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (0, &b"x"[..], "")
    );
    assert!(!jar.exists(), "no jar for a file");
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&["-sS", "-c", jar.to_str().unwrap(), &s.url()]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    assert!(jar.exists(), "a jar for HTTP");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An `ipfs://` URL goes to the gateway, under its path, as `/ipfs/` and
/// the URL's host and path, without HTTP's options; a gateway that does
/// not parse fails it, said once.
#[test]
fn goes_to_the_ipfs_gateway() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let gateway = format!("{}g", s.url());
    let run = curl(&[
        "-sS",
        "-b",
        "a=b",
        "--ipfs-gateway",
        &gateway,
        "ipfs://cid/p?q#f",
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(
        request.starts_with("GET /g/ipfs/cid/p?q HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(!request.contains("Cookie"), "{request}");
    let run = curl(&["--ipfs-gateway", "http://a,b:1", "ipfs://cid"]);
    assert_eq!(run.code, 43);
    assert!(
        run.stderr
            .starts_with("curl: --ipfs-gateway was given a malformed URL\ncurl: try "),
        "{}",
        run.stderr
    );
    assert_eq!(run.stderr.lines().count(), 2, "{}", run.stderr);
}

/// `-b` strings are joined by `;`, and a blank unless the next starts
/// with one; together they may be 8199 bytes at most.
#[test]
fn joins_the_cookies_given() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&[
        "-sS",
        "-b",
        "a=1",
        "-b",
        "b=2",
        "-b",
        " c=3",
        "-b",
        "\tc=4",
        &s.url(),
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(
        request.contains("\r\nCookie: a=1; b=2; c=3;\tc=4\r\n"),
        "{request}"
    );
    let most = format!("a={}", "x".repeat(8197));
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&["-sS", "-b", &most, &s.url()]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    assert!(s.request().contains(&format!("\r\nCookie: {most}\r\n")));
    let run = curl(&["-b", &format!("{most}x"), "http://127.0.0.1:1/"]);
    assert_eq!(
        (run.code, &run.stderr[..]),
        (
            100,
            "Warning: skipped provided cookie, the cookie header would go over 8200 bytes\n\
             curl: (100) A value or data field grew larger than allowed\n"
        )
    );
}

/// What `--retry` does with a download it resumes (`-C -`): what an
/// attempt wrote is kept, and the rest asked for, when the response says
/// a range may be asked for (`Accept-Ranges: bytes`) or answers a range
/// asked for; otherwise it is thrown away and the whole asked for again.
#[test]
fn resumes_a_retried_download() {
    let retry = [
        "-sS",
        "-C",
        "-",
        "--retry",
        "1",
        "--retry-all-errors",
        "--retry-delay",
        "0.01",
    ];
    let partial = |head: &str, body: &str| format!("{head}\r\n\r\n{body}").into_bytes();
    let rest = partial(
        "HTTP/1.1 206 Partial\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5",
        "56789",
    );
    let whole = partial("HTTP/1.1 200 OK\r\nContent-Length: 10", "0123456789");
    let cases = [
        // The first response, and the file there before, if any.
        (
            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 10",
            "01234",
            None,
            Some("bytes=5-"),
        ),
        (
            "HTTP/1.1 200 OK\r\nAccept-Ranges: none\r\nContent-Length: 10",
            "01234",
            None,
            None,
        ),
        (
            "HTTP/1.1 206 Partial\r\nContent-Range: bytes 2-9/10\r\nContent-Length: 8",
            "234",
            Some("01"),
            Some("bytes=5-"),
        ),
        // A range not asked for is no range.
        (
            "HTTP/1.1 206 Partial\r\nContent-Range: bytes 0-9/10\r\nContent-Length: 10",
            "01234",
            None,
            None,
        ),
    ];
    let dir = scratch("resume");
    for (i, (head, body, before, again)) in cases.into_iter().enumerate() {
        let out = dir.join(format!("out{i}"));
        if let Some(before) = before {
            std::fs::write(&out, before).unwrap();
        }
        let second = match again {
            Some(_) => rest.clone(),
            None => whole.clone(),
        };
        let s = Server::script(vec![vec![partial(head, body)], vec![second]]);
        let mut args = retry.to_vec();
        args.extend(["-o", out.to_str().unwrap()]);
        let url = s.url();
        args.push(&url);
        let run = curl(&args);
        assert_eq!(
            (run.code, &run.stderr[..]),
            (0, "curl: (18) end of response with 5 bytes missing\n"),
            "{head}"
        );
        assert_eq!(std::fs::read(&out).unwrap(), b"0123456789", "{head}");
        let requests = s.request();
        let ranges: Vec<_> = requests
            .lines()
            .filter_map(|l| l.strip_prefix("Range: "))
            .collect();
        let first = before.map(|b| format!("bytes={}-", b.len()));
        let want: Vec<_> = first.as_deref().into_iter().chain(again).collect();
        assert_eq!(ranges, want, "{head}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A response that says to try again waits as its `Retry-After:` says,
/// over `--retry-delay`, unless that would go past `--retry-max-time`;
/// without either, the first wait is a second.
#[test]
fn waits_as_the_server_says() {
    let busy =
        |after: &str| format!("HTTP/1.1 503 Busy\r\n{after}Content-Length: 0\r\n\r\n").into_bytes();
    let fine = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n".to_vec();
    let waited = "Warning: Problem : HTTP error. Retrying in 1 second. 1 retry left.\n";
    let s = Server::script(vec![vec![busy("Retry-After: 1\r\n")], vec![fine.clone()]]);
    let run = curl(&[
        "--no-progress-meter",
        "--retry",
        "1",
        "--retry-delay",
        "0.01",
        &s.url(),
    ]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (0, &b"ok\n"[..], waited)
    );
    let s = Server::script(vec![vec![busy("")], vec![fine]]);
    let run = curl(&["--no-progress-meter", "--retry", "1", &s.url()]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (0, &b"ok\n"[..], waited)
    );
    let s = Server::script(vec![vec![busy("Retry-After: 2\r\n")]]);
    let run = curl(&[
        "--no-progress-meter",
        "--retry",
        "1",
        "--retry-max-time",
        "1",
        "-w",
        "%{http_code} %{num_retries}",
        &s.url(),
    ]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (
            0,
            &b"503 0"[..],
            "Warning: The Retry-After: time would make this command line exceed the maximum \n\
             Warning: allowed time for retries.\n"
        )
    );
}

/// With `-f`, a 503 whose `Retry-After:` would go past `--retry-max-time`
/// is not tried again and fails the command, 22. C's `retry_sleep` gives up
/// the retry, and `retrycheck` then turns the failure into success
/// (`src/tool_operate.c`): it says `curl: (22)` and exits 0, `%{exitcode}`
/// 0. A deliberate difference from C (DIVERGENCE.md), so this test fails
/// on its tool.
#[test]
fn a_failure_not_retried_for_its_wait_still_fails() {
    let busy = b"HTTP/1.1 503 Busy\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n".to_vec();
    for fail in ["-f", "--fail-with-body"] {
        let s = Server::script(vec![vec![busy.clone()]]);
        let run = curl(&[
            "-sS",
            fail,
            "--retry",
            "1",
            "--retry-max-time",
            "1",
            "-w",
            "%{exitcode}",
            &s.url(),
        ]);
        assert_eq!(
            (run.code, &run.stdout[..], &run.stderr[..]),
            (
                22,
                &b"22"[..],
                "curl: (22) The requested URL returned error: 503\n"
            ),
            "{fail}"
        );
    }
}

/// `--fail-with-body` adds its failure only to a transfer that did not
/// fail already, or failed unsaid (`-s`).
#[test]
fn fails_with_body_unless_failed_already() {
    let too_big = b"HTTP/1.1 404 Nope\r\nContent-Length: 6\r\n\r\nabcdef";
    for (quiet, code, said) in [
        (None, 63, "curl: (63) Maximum file size exceeded\n"),
        (Some("-sS"), 63, "curl: (63) Maximum file size exceeded\n"),
        (Some("-s"), 22, ""),
    ] {
        let s = Server::new(too_big);
        let url = s.url();
        let mut args = vec![
            "--no-progress-meter",
            "--fail-with-body",
            "--max-filesize",
            "2",
        ];
        args.extend(quiet);
        args.push(&url);
        let run = curl(&args);
        assert_eq!((run.code, &run.stderr[..]), (code, said), "{quiet:?}");
    }
}

/// `--haproxy-protocol` starts the connection with a PROXY line, which
/// `--haproxy-clientip` alone also sends, with its address.
#[test]
fn sends_a_proxy_protocol_line() {
    for (args, from) in [
        (&["--haproxy-protocol"][..], "127.0.0.1 127.0.0.1"),
        (&["--haproxy-clientip", "10.1.2.3"], "10.1.2.3 10.1.2.3"),
    ] {
        let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let url = s.url();
        let mut all = vec!["-sS"];
        all.extend_from_slice(args);
        all.push(&url);
        let run = curl(&all);
        assert_eq!((run.code, &run.stderr[..]), (0, ""));
        let request = s.request();
        assert!(
            request.starts_with(&format!("PROXY TCP4 {from} ")) && request.contains("\r\nGET / "),
            "{request}"
        );
    }
}

/// `-i` shows a tunnel's CONNECT response before the response through it,
/// unless `--suppress-connect-headers`.
#[test]
fn shows_the_connect_response_unless_suppressed() {
    let tunnel = || {
        Server::script(vec![vec![
            b"HTTP/1.1 200 Connection established\r\nX-P: 1\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n".to_vec(),
        ]])
    };
    let through = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n";
    for (suppress, shown) in [
        (
            false,
            &b"HTTP/1.1 200 Connection established\r\nX-P: 1\r\n\r\n"[..],
        ),
        (true, b""),
    ] {
        let s = tunnel();
        let proxy = s.url();
        let mut args = vec!["-sS", "-i", "-p", "-x", &proxy];
        if suppress {
            args.push("--suppress-connect-headers");
        }
        args.push("http://target.invalid/");
        let run = curl(&args);
        assert_eq!((run.code, &run.stderr[..]), (0, ""));
        assert_eq!(run.stdout, [shown, through].concat(), "{suppress}");
        assert!(
            s.request()
                .starts_with("CONNECT target.invalid:80 HTTP/1.1\r\n")
        );
    }
}

/// `--netrc-file` alone reads its file for the login; `-u` sends one,
/// basic.
#[test]
fn logs_in_as_told() {
    let dir = scratch("netrc");
    let netrc = dir.join("netrc");
    std::fs::write(&netrc, "machine 127.0.0.1 login me password pw\n").unwrap();
    for (args, auth) in [
        (vec!["--netrc-file", netrc.to_str().unwrap()], "bWU6cHc="),
        (vec!["-u", "a:b"], "YTpi"),
    ] {
        let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let url = s.url();
        let mut all = vec!["-sS"];
        all.extend(args);
        all.push(&url);
        let run = curl(&all);
        assert_eq!((run.code, &run.stderr[..]), (0, ""));
        let request = s.request();
        assert!(
            request.contains(&format!("\r\nAuthorization: Basic {auth}\r\n")),
            "{request}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--resolve` gives a name its address.
#[test]
fn resolves_as_told() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n");
    let to = format!("nosuch.invalid:{}:127.0.0.1", s.port);
    let url = format!("http://nosuch.invalid:{}/", s.port);
    let run = curl(&["-sS", "--resolve", &to, &url]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (0, &b"ok\n"[..], "")
    );
    assert!(s.request().contains("\r\nHost: nosuch.invalid:PORT\r\n"));
}

/// `--compressed` asks for the codings this build undoes, and undoes
/// them.
#[test]
fn undoes_a_compressed_response() {
    // "hello\n", gzipped.
    let gzipped = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0xe7, 0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00,
    ];
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        gzipped.len()
    );
    let s = Server::script(vec![vec![[head.as_bytes(), &gzipped].concat()]]);
    let run = curl(&["-sS", "--compressed", &s.url()]);
    assert_eq!(
        (run.code, &run.stdout[..], &run.stderr[..]),
        (0, &b"hello\n"[..], "")
    );
    assert!(s.request().contains("\r\nAccept-Encoding: "));
}

/// Under `-O -J` the name the URL gives is not final while the server
/// may still give another: a file of that name is not emptied by a
/// response that says its `Content-Disposition:` comes as a trailer
/// (the transfer fails as one whose file cannot be made), nor by an
/// attempt `--retry` makes again, whatever its body.
#[test]
fn a_name_not_yet_final_empties_no_file() {
    let dir = scratch("late-name");
    let at = dir.to_str().unwrap();
    let kept = dir.join("url-name");
    std::fs::write(&kept, b"precious").unwrap();
    let trailed: &[u8] = b"HTTP/1.1 200 OK\r\nTrailer: Content-Disposition\r\n\
                           Transfer-Encoding: chunked\r\n\r\n3\r\nok\n\r\n0\r\n\
                           Content-Disposition: attachment; filename=\"other\"\r\n\r\n";
    let s = Server::script(vec![vec![trailed.to_vec()]]);
    let url = format!("{}url-name", s.url());
    let run = curl(&["-s", "-O", "-J", "--output-dir", at, &url]);
    assert_eq!(run.code, 23, "{}", run.stderr);
    assert_eq!(std::fs::read(&kept).unwrap(), b"precious");
    assert!(!dir.join("other").exists());

    let named = b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"other\"\r\n\
                  Content-Length: 3\r\n\r\nok\n";
    for body in ["", "busy"] {
        for more in [&[][..], &["-i"], &["-Z"]] {
            let s = Server::script(vec![vec![busy(body)], vec![named.to_vec()]]);
            let url = format!("{}url-name", s.url());
            let mut args = vec!["-s", "-O", "-J", "--retry", "1", "--output-dir", at, &url];
            args.extend(more);
            let run = curl(&args);
            let why = format!("{body:?} {more:?} {}", run.stderr);
            assert_eq!(run.code, 0, "{why}");
            assert_eq!(std::fs::read(&kept).unwrap(), b"precious", "{why}");
            let mut want = named.to_vec();
            if more != ["-i"] {
                want = b"ok\n".to_vec();
            }
            // The attempt thrown away leaves nothing in the file kept.
            assert_eq!(std::fs::read(dir.join("other")).unwrap(), want, "{why}");
            std::fs::remove_file(dir.join("other")).unwrap();
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A 503 with `body`.
fn busy(body: &str) -> Vec<u8> {
    let len = body.len();
    format!("HTTP/1.1 503 Busy\r\nContent-Length: {len}\r\n\r\n{body}").into_bytes()
}

/// Under `-O -J --retry` the body of a response to be tried again is still
/// the output if no attempt follows: with no retry left, its wait too
/// long, or cut short. One too long to hold replaces no file, and the
/// file it began otherwise goes for a later attempt's.
#[test]
fn a_body_held_for_a_retry_is_the_output_without_one() {
    let dir = scratch("held-body");
    let at = dir.to_str().unwrap();
    let file = dir.join("url-name");
    let run = |conns: Vec<Vec<u8>>, more: &[&str]| {
        let s = Server::script(conns.into_iter().map(|c| vec![c]).collect());
        let url = format!("{}url-name", s.url());
        let mut args = vec!["-s", "-O", "-J", "--retry", "1", "--output-dir", at, &url];
        args.extend(more);
        curl(&args)
    };
    std::fs::write(&file, b"old").unwrap();
    let got = run(vec![busy("one"), busy("two")], &[]);
    assert_eq!(
        (got.code, std::fs::read(&file).unwrap()),
        (0, b"two".to_vec())
    );

    let later = b"HTTP/1.1 503 Busy\r\nRetry-After: 60\r\nContent-Length: 5\r\n\r\nlater";
    let got = run(vec![later.to_vec()], &["--retry-max-time", "10"]);
    assert_eq!(
        (got.code, std::fs::read(&file).unwrap()),
        (0, b"later".to_vec())
    );

    let cut = b"HTTP/1.1 503 Busy\r\nRetry-After: 60\r\nContent-Length: 9\r\n\r\ncut".to_vec();
    let got = run(vec![cut], &["--retry-max-time", "10"]);
    assert_eq!(
        (got.code, std::fs::read(&file).unwrap()),
        (18, b"cut".to_vec())
    );

    let long = "x".repeat(1024 * 1024 + 1);
    let named = b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=other\r\n\
                  Content-Length: 3\r\n\r\nok\n";
    let got = run(vec![busy(&long)], &["--no-silent", "--no-progress-meter"]);
    assert_eq!(
        (got.code, std::fs::read(&file).unwrap()),
        (23, b"cut".to_vec())
    );
    let said = got.stderr.matches("Failed to open the file").count();
    assert_eq!(said, 1, "{}", got.stderr);

    // No attempt follows the last, nor the only one: its body is final,
    // however long, and replaces the file.
    let got = run(vec![busy("one"), busy(&long)], &["-v", "--no-silent"]);
    assert_eq!(got.code, 0, "{}", got.stderr);
    assert!(
        got.stderr.contains("Throwing away 3 bytes"),
        "{}",
        got.stderr
    );
    assert_eq!(std::fs::read(&file).unwrap(), long.as_bytes());
    std::fs::write(&file, b"old").unwrap();
    let got = run(vec![busy(&long)], &["--retry", "0"]);
    assert_eq!(got.code, 0, "{}", got.stderr);
    assert_eq!(std::fs::read(&file).unwrap(), long.as_bytes());

    // As much as is held, and one byte more where no file is there.
    let got = run(vec![busy(&long[1..]), named.to_vec()], &[]);
    assert_eq!(got.code, 0, "{}", got.stderr);
    assert_eq!(std::fs::read(&file).unwrap(), long.as_bytes());
    std::fs::remove_file(dir.join("other")).unwrap();
    std::fs::remove_file(&file).unwrap();
    let got = run(vec![busy(&long), named.to_vec()], &["-v", "--no-silent"]);
    assert!(
        got.stderr.contains("Throwing away 1048577 bytes"),
        "{}",
        got.stderr
    );
    assert_eq!(got.code, 0, "{}", got.stderr);
    assert_eq!(std::fs::read(dir.join("other")).unwrap(), b"ok\n");
    assert!(!file.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Under `-O -J --retry` a download cut short was named by its response, or
/// by the URL: a file that was there is emptied, and the next attempt
/// naming another fails, as in C. A file the transfer made itself is
/// removed, and the next attempt's name taken, the same one too.
#[test]
fn a_download_cut_short_names_its_file_anew() {
    let dir = scratch("cut-named");
    let at = dir.to_str().unwrap();
    let cut = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ncut".to_vec();
    let named = |name: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename={name}\r\n\
             Content-Length: 3\r\n\r\nok\n"
        )
        .into_bytes()
    };
    let moved = b"HTTP/1.1 302 Found\r\nLocation: /moved\r\nContent-Length: 0\r\n\
                  Connection: close\r\n\r\n"
        .to_vec();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n".to_vec();
    let old = dir.join("url-name");
    for (there, conns, code, left) in [
        (
            true,
            vec![cut.clone(), named("other")],
            23,
            ("url-name", ""),
        ),
        (
            false,
            vec![cut.clone(), named("other")],
            0,
            ("other", "ok\n"),
        ),
        (
            false,
            vec![cut.clone(), named("url-name")],
            0,
            ("url-name", "ok\n"),
        ),
        (
            false,
            vec![moved.clone(), cut, moved, ok],
            0,
            ("moved", "ok\n"),
        ),
    ] {
        if there {
            std::fs::write(&old, b"old").unwrap();
        }
        let s = Server::script(conns.into_iter().map(|c| vec![c]).collect());
        let url = format!("{}url-name", s.url());
        let run = curl(&[
            "-sSL",
            "-O",
            "-J",
            "--retry",
            "1",
            "--retry-all-errors",
            "--output-dir",
            at,
            &url,
        ]);
        assert_eq!(run.code, code, "{left:?} {}", run.stderr);
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(files, [left.0]);
        assert_eq!(std::fs::read_to_string(dir.join(left.0)).unwrap(), left.1);
        std::fs::remove_file(dir.join(left.0)).unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--xattr` stores where a body came from with its file also when the
/// body was held for a retry that did not follow: a pipe takes no
/// attributes, which is warned of.
#[cfg(target_os = "linux")]
#[test]
fn a_held_body_is_saved_with_where_it_came_from() {
    let dir = scratch("held-xattr");
    let pipe = dir.join("url-name");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let (pipe, done) = (pipe.clone(), done.clone());
        std::thread::spawn(move || read_fifo(&pipe, &done))
    };
    let s = Server::new(b"HTTP/1.1 503 Busy\r\nRetry-After: 60\r\nContent-Length: 5\r\n\r\nlater");
    let url = format!("{}url-name", s.url());
    let at = dir.to_str().unwrap();
    let mut args = vec![
        "--no-progress-meter",
        "-O",
        "-J",
        "--xattr",
        "--output-dir",
        at,
    ];
    args.extend(["--retry", "1", "--retry-max-time", "10", &url]);
    let run = curl_columns(&args, Some("1000"));
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(reader.join().unwrap(), b"later");
    assert_eq!(run.code, 0, "{}", run.stderr);
    let warned = run
        .stderr
        .contains("Error setting extended attributes on '");
    assert!(warned, "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--retry` sends an upload again only if it can be read again from where
/// it began: a file is, by name or as standard input, and so is a pipe
/// that gave nothing. One that gave something fails the transfer, 65, or
/// with what it failed for.
#[test]
fn retries_only_an_upload_it_can_read_again() {
    const REFUSED: &str =
        "curl: The upload cannot be read again from its start, so it is not retried\n";
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    let args = |s: &Server, more: &[&str]| {
        let base = ["-q", "-sS", "--retry", "1", "-H", "Expect:"];
        let mut all: Vec<String> = base.iter().chain(more).map(|a| a.to_string()).collect();
        all.push(s.url());
        all
    };
    for (more, code) in [
        (&["-T", "-"][..], 65),
        (&["-T", "."], 65),
        (&["-Z", "-T", "-"], 65),
        (&["-f", "-T", "-"], 22),
    ] {
        let s = Server::script(vec![vec![busy("")]]);
        let all = args(&s, more);
        let all: Vec<_> = all.iter().map(|a| a.as_str()).collect();
        let run = curl_input(&all, b"payload");
        assert_eq!(run.code, code, "{more:?} {}", run.stderr);
        assert!(run.stderr.ends_with(REFUSED), "{more:?} {}", run.stderr);
        let request = s.request();
        assert!(
            request.ends_with("\r\n7\r\npayload\r\n0\r\n\r\n"),
            "{request}"
        );
    }

    let s = Server::script(vec![vec![busy("")], vec![ok.clone()]]);
    let all = args(&s, &["-T", "-"]);
    let all: Vec<_> = all.iter().map(|a| a.as_str()).collect();
    let run = curl_input(&all, b"");
    assert_eq!((run.code, run.stderr.contains(REFUSED)), (0, false));
    assert_eq!(s.request().matches("\r\n\r\n0\r\n\r\n").count(), 2);

    // From where standard input stood, not the file's start.
    let dir = scratch("retried-upload");
    let input = dir.join("input");
    std::fs::write(&input, b"skipped,payload").unwrap();
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    for name in ["-", "."] {
        // Read ahead of the upload on Windows, it cannot be sent again.
        if name == "." && cfg!(windows) {
            continue;
        }
        let s = Server::script(vec![vec![busy("")], vec![ok.clone()]]);
        let mut file = std::fs::File::open(&input).unwrap();
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(8)).unwrap();
        let out = Command::new(&tool)
            .env_remove("SSL_CERT_DIR")
            .args(args(&s, &["-T", name]))
            .stdin(file)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{name} {out:?}");
        let request = s.request();
        assert_eq!(
            request.matches("\r\n7\r\npayload\r\n0\r\n").count(),
            2,
            "{request}"
        );
    }
    let s = Server::script(vec![vec![busy("")], vec![ok]]);
    let run = curl(&[
        "-sS",
        "--retry",
        "1",
        "-T",
        input.to_str().unwrap(),
        &s.url(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(s.request().matches("\r\n\r\nskipped,payload").count(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A named pipe is read once, by its name too: an upload from one is not
/// tried again, which would wait for another writer.
#[cfg(unix)]
#[test]
fn does_not_retry_an_upload_from_a_named_pipe() {
    let dir = scratch("retried-fifo");
    let fifo = dir.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let to = fifo.clone();
    let writer = std::thread::spawn(move || std::fs::write(to, b"payload").unwrap());
    let s = Server::script(vec![vec![busy("")]]);
    let run = curl(&[
        "-sS",
        "--retry",
        "1",
        "-T",
        fifo.to_str().unwrap(),
        &s.url(),
    ]);
    writer.join().unwrap();
    assert_eq!(run.code, 65, "{}", run.stderr);
    assert!(s.request().contains("payload"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `-J` names the file `-O` saves as the response's
/// `Content-Disposition:` says; a name `-o` gives is kept, and `-O`
/// alone takes the URL's.
#[test]
fn names_a_remote_file_as_the_server_says() {
    let named = b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename= \"cd-name\"\r\n\
                  Content-Length: 3\r\n\r\nok\n";
    let dir = scratch("remote-name");
    let at = dir.to_str().unwrap();
    let given = dir.join("given");
    for (args, file) in [
        (vec!["-O", "-J", "--output-dir", at], "cd-name"),
        (vec!["-J", "-o", given.to_str().unwrap()], "given"),
        (vec!["-O", "--output-dir", at], "url-name"),
    ] {
        let s = Server::new(named);
        let url = format!("{}url-name", s.url());
        let mut all = vec!["-sS"];
        all.extend(&args);
        all.push(&url);
        let run = curl(&all);
        assert_eq!((run.code, &run.stderr[..]), (0, ""), "{args:?}");
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(files, [file], "{args:?}");
        assert_eq!(std::fs::read(dir.join(file)).unwrap(), b"ok\n");
        std::fs::remove_file(dir.join(file)).unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A body sent after `Expect: 100-continue` waits a second for the 100
/// that does not come, or as long as `--expect100-timeout` says.
#[test]
fn waits_for_a_continue_as_long_as_told() {
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    for (wait, at_least, below) in [(None, 900, 3000), (Some("0.1"), 0, 700)] {
        let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let url = s.url();
        let mut args = vec!["-q", "-sS", "-T", "-"];
        if let Some(wait) = wait {
            args.extend(["--expect100-timeout", wait]);
        }
        args.push(&url);
        let started = std::time::Instant::now();
        let mut child = Command::new(&tool)
            .env_remove("SSL_CERT_DIR")
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"hello").unwrap();
        let out = child.wait_with_output().unwrap();
        let took = started.elapsed().as_millis();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!((at_least..below).contains(&took), "{wait:?}: {took} ms");
        assert!(s.request().contains("\r\nExpect: 100-continue\r\n"));
    }
}

/// What `-O -J` saves a response as, and with `-i` what it writes:
/// `Content-Disposition:` without a file name leaves the URL's, a 3xx's
/// `Location:` names the file until then, and the lines shown before the
/// name is known wait for it.
#[test]
fn reads_the_name_the_server_gives_as_c_does() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n".to_vec();
    let disposed = |value: &str| {
        format!("HTTP/1.1 200 OK\r\nContent-Disposition: {value}\r\nContent-Length: 3\r\n\r\nok\n")
            .into_bytes()
    };
    let moved = |code: u16| {
        format!(
            "HTTP/1.1 {code} Moved\r\nLocation: moved-name\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n"
        )
        .into_bytes()
    };
    let interim = [
        &b"HTTP/1.1 100 Continue\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=cd-name\r\n",
        b"Content-Length: 3\r\n\r\nok\n",
    ]
    .concat();
    let cases: [(Script, bool, &str, &[u8]); 7] = [
        (vec![vec![disposed("inline")]], false, "url-name", b"ok\n"),
        (
            vec![vec![disposed("abcdefghijk")]],
            false,
            "url-name",
            b"ok\n",
        ),
        (
            vec![vec![disposed("abcdefghij;   ")]],
            false,
            "url-name",
            b"ok\n",
        ),
        (
            vec![vec![moved(301)], vec![ok.clone()]],
            false,
            "moved-name",
            b"ok\n",
        ),
        (vec![vec![moved(200)]], false, "url-name", b""),
        (vec![vec![interim.clone()]], true, "cd-name", &interim),
        // Without a body, a disposition naming no file makes none until
        // the transfer ends: the whole head held is written then.
        (
            vec![vec![
                b"HTTP/1.1 200 OK\r\nContent-Disposition: inline\r\nContent-Length: 0\r\n\r\n"
                    .to_vec(),
            ]],
            true,
            "url-name",
            b"HTTP/1.1 200 OK\r\nContent-Disposition: inline\r\nContent-Length: 0\r\n\r\n",
        ),
    ];
    let dir = scratch("server-names");
    let at = dir.to_str().unwrap();
    for (i, (script, show, file, content)) in cases.into_iter().enumerate() {
        let s = Server::script(script);
        let url = format!("{}url-name", s.url());
        let mut args = vec!["-sS", "-L", "-O", "-J", "--output-dir", at];
        if show {
            args.push("-i");
        }
        args.push(&url);
        let run = curl(&args);
        assert_eq!((run.code, &run.stderr[..]), (0, ""), "{i}");
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(files, [file], "{i}");
        assert_eq!(
            String::from_utf8_lossy(&std::fs::read(dir.join(file)).unwrap()),
            String::from_utf8_lossy(content),
            "{i}"
        );
        std::fs::remove_file(dir.join(file)).unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// On Windows a file is named as Windows allows (`sanitize_file_name`):
/// `-o`'s name keeps its path and devices but not `?*<>|"`, unless
/// globbing is off; the URL's name for `-O` and the server's for `-J`
/// lose those, their trailing dots and spaces, and a device name, as C's
/// curl.exe names them; one that is left with nothing names no file.
#[cfg(windows)]
#[test]
fn names_files_as_windows_allows() {
    let ok = || b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n".to_vec();
    let disposed = |name: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\
             Content-Length: 3\r\n\r\nok\n"
        )
        .into_bytes()
    };
    let moved = b"HTTP/1.1 301 Moved\r\nLocation: moved*x\r\nContent-Length: 0\r\n\r\n".to_vec();
    let dir = scratch("windows-names");
    let at = dir.to_str().unwrap();
    let inside = |name: &str| format!("{at}\\{name}");
    // The arguments before the URL, its path, the replies and the files
    // made, or the exit code if none is.
    type Case<'a> = (Vec<String>, &'a str, Script, Result<&'a [&'a str], i32>);
    let cases: [Case; 14] = [
        (
            vec!["-o".into(), inside("a?b")],
            "x",
            vec![vec![ok()]],
            Ok(&["a_b"]),
        ),
        (
            vec!["-o".into(), inside("c*d<e>f|g\"h")],
            "x",
            vec![vec![ok()]],
            Ok(&["c_d_e_f_g_h"]),
        ),
        (
            vec!["-o".into(), inside("g?#1")],
            "{a,b}",
            vec![vec![ok()], vec![ok()]],
            Ok(&["g_a", "g_b"]),
        ),
        (
            vec!["-g".into(), "-o".into(), inside("e?f")],
            "x",
            vec![vec![ok()]],
            Err(23),
        ),
        (
            vec!["-O".into(), "--output-dir".into(), at.into()],
            "d/CON",
            vec![vec![ok()]],
            Ok(&["_CON"]),
        ),
        (
            vec!["-O".into(), "--output-dir".into(), at.into()],
            "d/con.txt",
            vec![vec![ok()]],
            Ok(&["con_txt"]),
        ),
        (
            vec!["-O".into(), "--output-dir".into(), at.into()],
            "d/a*b",
            vec![vec![ok()]],
            Ok(&["a_b"]),
        ),
        (
            vec!["-O".into(), "--output-dir".into(), at.into()],
            "d/trail..",
            vec![vec![ok()]],
            Ok(&["trail"]),
        ),
        (
            vec!["-O".into(), "--output-dir".into(), at.into()],
            "d/...",
            vec![vec![ok()]],
            Err(23),
        ),
        (
            vec!["-OJ".into(), "--output-dir".into(), at.into()],
            "url-name",
            vec![vec![disposed("a?b.txt")]],
            Ok(&["a_b.txt"]),
        ),
        (
            vec!["-OJ".into(), "--output-dir".into(), at.into()],
            "url-name",
            vec![vec![disposed("nul.txt")]],
            Ok(&["nul_txt"]),
        ),
        (
            vec!["-OJ".into(), "--output-dir".into(), at.into()],
            "url-name",
            vec![vec![disposed("dir\\lpt3")]],
            Ok(&["_lpt3"]),
        ),
        (
            vec!["-OJ".into(), "--output-dir".into(), at.into()],
            "url-name",
            vec![vec![disposed(" . ")]],
            Ok(&["url-name"]),
        ),
        (
            vec!["-L".into(), "-OJ".into(), "--output-dir".into(), at.into()],
            "url-name",
            vec![vec![moved], vec![ok()]],
            Ok(&["moved_x"]),
        ),
    ];
    for (i, (args, path, script, made)) in cases.into_iter().enumerate() {
        let s = Server::script(script);
        let url = format!("{}{path}", s.url());
        let mut all = vec!["-s"];
        all.extend(args.iter().map(String::as_str));
        all.push(&url);
        let run = curl(&all);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        match made {
            Ok(names) => {
                assert_eq!(run.code, 0, "{i}: {}", run.stderr);
                assert_eq!(files, names, "{i}");
                for name in names {
                    assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"ok\n", "{i}");
                    std::fs::remove_file(dir.join(name)).unwrap();
                }
            }
            Err(code) => {
                assert_eq!(run.code, code, "{i}: {}", run.stderr);
                assert_eq!(files, [""; 0], "{i}");
            }
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Run the tool with `args` and `typed` on standard input, outside any
/// terminal: `setsid` leaves it without one, so a password asked for is
/// read from standard input (`/dev/tty` would wait for a person). Linux
/// only: on Windows C reads a password from the console alone
/// (`_getch`), never from standard input, so nothing can be typed, and
/// `setsid` is util-linux's, which macOS does not have.
#[cfg(target_os = "linux")]
fn curl_typing(args: &[&str], typed: &[u8]) -> Run {
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut child = Command::new("setsid")
        .arg("-w")
        .arg(tool)
        .args(["-q", "-sS"])
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // One write, so one read takes all of it. A tool that asks for
    // nothing may exit before the write, which is then a broken pipe,
    // not a failure of the test.
    match child.stdin.take().unwrap().write_all(typed) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => panic!("typing: {e}"),
        _ => {}
    }
    let out = child.wait_with_output().unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: out.stdout,
        stderr: messages(&out.stderr),
        err: out.stderr,
    }
}

/// The `Authorization` and `Proxy-Authorization` lines of `request`.
#[cfg(target_os = "linux")]
fn logins(request: &str) -> Vec<&str> {
    request
        .split("\r\n")
        .filter(|line| line.contains("Authorization: "))
        .collect()
}

#[cfg(target_os = "linux")]
const CLOSED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A `-u` or `-U` without a password asks for one on standard error and
/// takes one read of standard input, a newline ending it cut, up to a
/// zero byte; options after the user stay. `;options` alone, a password,
/// even empty, and `--oauth2-bearer` ask for none.
#[cfg(target_os = "linux")]
#[test]
fn asks_for_a_missing_password() {
    /// The arguments, what is typed, the prompts, the logins sent.
    type Case = (
        &'static [&'static str],
        &'static [u8],
        &'static str,
        &'static [&'static str],
    );
    let host = "Enter host password for user 'bob':\n";
    let cases: [Case; 9] = [
        (
            &["-u", "bob"],
            b"secret\n",
            host,
            &["Authorization: Basic Ym9iOnNlY3JldA=="],
        ),
        // bob;opt:secret
        (
            &["-u", "bob;opt"],
            b"secret\n",
            host,
            &["Authorization: Basic Ym9iO29wdDpzZWNyZXQ="],
        ),
        // ;x:
        (
            &["-u", ";x"],
            b"secret\n",
            "",
            &["Authorization: Basic O3g6"],
        ),
        // bob:
        (
            &["-u", "bob:"],
            b"secret\n",
            "",
            &["Authorization: Basic Ym9iOg=="],
        ),
        (
            &["-u", "bob"],
            b"",
            host,
            &["Authorization: Basic Ym9iOg=="],
        ),
        // bob:secret: piped with no newline, it keeps its last byte.
        (
            &["-u", "bob"],
            b"secret",
            host,
            &["Authorization: Basic Ym9iOnNlY3JldA=="],
        ),
        // bob:se
        (
            &["-u", "bob"],
            b"se\0cret\n",
            host,
            &["Authorization: Basic Ym9iOnNl"],
        ),
        (
            &["-u", "bob", "--oauth2-bearer", "tok"],
            b"secret\n",
            "",
            &["Authorization: Bearer tok"],
        ),
        // The first read takes both lines: bob:a\nb, then pete:.
        (
            &[
                "-u",
                "bob",
                "-x",
                "URL",
                "-U",
                "pete",
                "http://example.invalid/",
            ],
            b"a\nb\n",
            "Enter host password for user 'bob':\nEnter proxy password for user 'pete':\n",
            &[
                "Proxy-Authorization: Basic cGV0ZTo=",
                "Authorization: Basic Ym9iOmEKYg==",
            ],
        ),
    ];
    for (i, (args, typed, prompts, sent)) in cases.into_iter().enumerate() {
        let s = Server::new(CLOSED);
        let url = s.url();
        let mut all: Vec<&str> = args
            .iter()
            .map(|&a| if a == "URL" { &url[..] } else { a })
            .collect();
        if !args.contains(&"-x") {
            all.push(&url);
        }
        let run = curl_typing(&all, typed);
        assert_eq!((run.code, &run.stderr[..]), (0, prompts), "{i}");
        assert_eq!(logins(&s.request()), sent, "{i}");
    }
}

/// The prompt is an operation's, not a URL's: one for all the URLs of
/// one, numbered when `--next` makes several, and all asked before the
/// first transfer.
#[cfg(target_os = "linux")]
#[test]
fn asks_for_each_operation_s_password() {
    let cases: [(&[&str], &str, &[&str]); 3] = [
        (
            &["-u", "bob", "URL", "URL"],
            "Enter host password for user 'bob':\n",
            &[
                "Authorization: Basic Ym9iOnNlY3JldA==",
                "Authorization: Basic Ym9iOnNlY3JldA==",
            ],
        ),
        (
            &["-u", "bob", "URL", "--next", "URL"],
            "Enter host password for user 'bob' on URL #1:\n",
            &["Authorization: Basic Ym9iOnNlY3JldA=="],
        ),
        (
            &[
                "URL",
                "--next",
                "-U",
                "pete",
                "-x",
                "URL",
                "http://example.invalid/",
            ],
            "Enter proxy password for user 'pete' on URL #2:\n",
            &["Proxy-Authorization: Basic cGV0ZTpzZWNyZXQ="],
        ),
    ];
    for (i, (args, prompts, sent)) in cases.into_iter().enumerate() {
        let s = Server::script(vec![vec![CLOSED.to_vec()], vec![CLOSED.to_vec()]]);
        let url = s.url();
        let all: Vec<&str> = args
            .iter()
            .map(|&a| if a == "URL" { &url[..] } else { a })
            .collect();
        let run = curl_typing(&all, b"secret\n");
        assert_eq!((run.code, &run.stderr[..]), (0, prompts), "{i}");
        assert_eq!(logins(&s.request()), sent, "{i}");
    }
    // Asked before the first operation finds it has no URL; the help
    // line after differs with the manual built in.
    let run = curl_typing(&["-u", "bob"], b"secret\n");
    assert_eq!(run.code, 2);
    assert!(
        run.stderr
            .starts_with("Enter host password for user 'bob':\ncurl: (2) no URL specified\n"),
        "{}",
        run.stderr
    );
}

/// The prompt is cut at 255 bytes; a password typed past 2047 bytes is
/// cut there; and a login that would reach 100 KiB fails the run, as
/// out of memory and without a word.
#[cfg(target_os = "linux")]
#[test]
fn bounds_the_password_asked_for() {
    let s = Server::new(CLOSED);
    let url = s.url();
    let user = "u".repeat(300);
    let mut typed = vec![b'p'; 3000];
    typed.push(b'\n');
    let run = curl_typing(&["-u", &user, &url], &typed);
    let prompt = format!("Enter host password for user '{user}");
    assert_eq!(
        (run.code, &run.stderr[..]),
        (0, &format!("{}\n", &prompt[..255])[..])
    );
    let request = s.request();
    let sent = logins(&request);
    assert_eq!(sent.len(), 1);
    let login = sent[0].strip_prefix("Authorization: Basic ").unwrap();
    // 4 characters for each 3 bytes of `user:` and 2047 bytes typed.
    assert_eq!(login.len(), (300 + 1 + 2047usize).div_ceil(3) * 4);

    // 102397 bytes of user, `:` and one of password: 102399 fit.
    let user = "u".repeat(102_397);
    let s = Server::new(CLOSED);
    let run = curl_typing(&["-u", &user, &s.url()], b"x\n");
    assert_eq!((run.code, run.stderr.len()), (0, 256));
    assert_eq!(logins(&s.request()).len(), 1);
    // 102400 do not, and nothing is transferred: no server listens.
    let run = curl_typing(&["-u", &user, "http://127.0.0.1:1/"], b"xy\n");
    assert_eq!((run.code, run.stderr.len()), (27, 256));
}

/// `--remove-on-error`: the file a failed transfer wrote is removed, a
/// note saying so when tracing; one that is no regular file is kept,
/// warned of; one never opened, as the transfer failed first, is kept as
/// it was; and a transfer that succeeds keeps its file.
#[test]
fn removes_the_file_a_failed_transfer_wrote() {
    const PARTIAL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nhalf";
    let dir = std::env::temp_dir().join(format!("curl-tool-rm-on-error-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("out");
    let name = file.to_str().unwrap();
    let s = Server::new(PARTIAL);
    let run = curl_columns(
        &[
            "--no-progress-meter",
            "-v",
            "--remove-on-error",
            &s.url(),
            "-o",
            name,
        ],
        Some("500"),
    );
    let said: Vec<_> = run
        .stderr
        .lines()
        .filter(|l| !l.starts_with(['*', '<', '>', '{', '}']))
        .collect();
    assert_eq!(run.code, 18);
    let note = format!("Note: Removed output file: {name}");
    assert_eq!(
        said,
        [
            "curl: (18) end of response with 16 bytes missing",
            note.as_str()
        ]
    );
    assert!(!file.exists());
    // Not tracing, nothing is said of it.
    let s = Server::new(PARTIAL);
    let run = curl_columns(
        &["-sS", "--remove-on-error", &s.url(), "-o", name],
        Some("500"),
    );
    assert_eq!(
        run.stderr,
        "curl: (18) end of response with 16 bytes missing\n"
    );
    assert!(!file.exists());
    let s = Server::new(PARTIAL);
    let run = curl_columns(
        &[
            "-S",
            "--no-progress-meter",
            "--remove-on-error",
            &s.url(),
            "-o",
            NULL,
        ],
        Some("500"),
    );
    assert_eq!(
        run.stderr,
        format!(
            "curl: (18) end of response with 16 bytes missing\n\
             Warning: Skipping removal; not a regular file: {NULL}\n"
        )
    );
    std::fs::write(&file, "before").unwrap();
    let run = curl_columns(
        &[
            "-sS",
            "--remove-on-error",
            "http://127.0.0.1:1/",
            "-o",
            name,
        ],
        Some("500"),
    );
    assert_eq!(run.code, 7);
    assert_eq!(std::fs::read(&file).unwrap(), b"before");
    let s = Server::new(OK);
    let run = curl_columns(
        &["-sS", "--remove-on-error", &s.url(), "-o", name],
        Some("500"),
    );
    assert_eq!(
        (run.code, std::fs::read(&file).unwrap()),
        (0, b"-foo-\n".to_vec())
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `request` with each boundary it names written `B0`, `B1`, ... in the
/// order they come: they are random.
fn unbound(request: &str) -> String {
    let mut out = request.to_owned();
    let mut rest = request;
    let mut n = 0;
    while let Some(at) = rest.find("boundary=") {
        rest = &rest[at + "boundary=".len()..];
        let end = rest.find("\r\n").unwrap();
        out = out.replace(&rest[..end], &format!("B{n}"));
        n += 1;
    }
    out
}

/// `-F` warns of what it passes over as C's tool does: data after a
/// quoted value that is not blank, an unknown setting, a setting a kind
/// of part does not take, and what is left after a value; and sends the
/// rest.
#[test]
fn warns_of_form_fields_as_c_does() {
    let dir = scratch("form-warns");
    let file = dir.join("f1.txt");
    std::fs::write(&file, "F1").unwrap();
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let e = format!("e=<{};filename=z;encoder=8bit", file.display());
    let run = curl_columns(
        &[
            "--no-progress-meter",
            "-F",
            r#"a="x" y;type=t"#,
            "-F",
            r#"b="x" ;type=t"#,
            "-F",
            "c=v;bogus=1",
            "-F",
            "d=(;filename=x;encoder=y;type=multipart/mixed",
            "-F",
            &e,
            "-F",
            "=)",
            "-F",
            "f=v;type=t x",
            &s.url(),
        ],
        Some("500"),
    );
    assert_eq!(
        (run.code, &run.stderr[..]),
        (
            0,
            "Warning: Trailing data after quoted form parameter\n\
             Warning: skip unknown form field: bogus=1\n\
             Warning: Field filename not allowed here: x\n\
             Warning: Field encoder not allowed here: y\n\
             Warning: Field filename not allowed here: z\n\
             Warning: garbage at end of field specification:  x\n"
        )
    );
    let request = unbound(&s.request());
    let body = "--B0\r\n\
        Content-Disposition: form-data; name=\"a\"\r\nContent-Type: t\r\n\r\nx\r\n--B0\r\n\
        Content-Disposition: form-data; name=\"b\"\r\nContent-Type: t\r\n\r\nx\r\n--B0\r\n\
        Content-Disposition: form-data; name=\"c\"\r\n\r\nv\r\n--B0\r\n\
        Content-Disposition: form-data; name=\"d\"\r\n\
        Content-Type: multipart/mixed; boundary=B1\r\n\r\n--B1\r\n\
        Content-Disposition: attachment; name=\"e\"\r\n\
        Content-Transfer-Encoding: 8bit\r\n\r\nF1\r\n--B1--\r\n\r\n--B0\r\n\
        Content-Disposition: form-data; name=\"f\"\r\nContent-Type: t\r\n\r\nv\r\n--B0--\r\n";
    assert!(
        request.ends_with(&format!(
            "Content-Length: 859\r\n\
             Content-Type: multipart/form-data; boundary=B0\r\n\r\n{body}"
        )),
        "{request}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Standard input that is a regular file is a part read as it is sent:
/// from where it stood, as many bytes as it then held, again from there
/// when a redirect sends the part again, though the file has grown.
#[test]
fn sends_standard_input_again_as_it_stood() {
    let dir = scratch("form-stdin");
    let file = dir.join("in");
    std::fs::write(&file, "0123456789").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let grown = file.clone();
    let server = std::thread::spawn(move || {
        let (mut peer, _) = curl_core::test_server::accept(&listener);
        let mut requests = Vec::new();
        for reply in [
            &b"HTTP/1.1 307 Again\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ] {
            let mut got = Vec::new();
            let mut buf = [0; 4096];
            while !request_ended(&got) {
                match peer.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            requests.push(String::from_utf8(got).unwrap());
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&grown)
                .unwrap();
            f.write_all(b"XYZ").unwrap();
            peer.write_all(reply).unwrap();
        }
        requests
    });
    let mut input = std::fs::File::open(&file).unwrap();
    std::io::Seek::seek(&mut input, std::io::SeekFrom::Start(3)).unwrap();
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let out = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-sS", "-L", "-F", "a=@-"])
        .arg(format!("http://127.0.0.1:{port}/"))
        .stdin(input)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let requests = server.join().unwrap();
    for request in &requests {
        let request = unbound(request);
        assert!(
            request.ends_with(
                "\r\n\r\n--B0\r\n\
                 Content-Disposition: form-data; name=\"a\"; filename=\"-\"\r\n\r\n\
                 3456789\r\n--B0--\r\n"
            ),
            "{request}"
        );
    }
    assert_eq!(requests.len(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Standard input that cannot be read, a directory here, is read again
/// as the part is sent, and that read failing is said and ends the
/// transfer. Windows opens no directory, and the C library reads a file
/// open only for writing as empty: the part is sent empty, as C's tool
/// sends it.
#[test]
fn fails_on_standard_input_it_cannot_read() {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let unreadable = if cfg!(windows) {
        let at = scratch("unreadable-stdin");
        std::fs::File::create(at.join("w")).unwrap()
    } else {
        std::fs::File::open(std::env::temp_dir()).unwrap()
    };
    let out = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .args([
            "-q",
            "--no-progress-meter",
            "-H",
            "Expect:",
            "-F",
            "a=<-",
            &s.url(),
        ])
        .stdin(unreadable)
        .output()
        .unwrap();
    let request = unbound(&s.request());
    let (code, said, end) = if cfg!(windows) {
        (0, "", "--B0--\r\n")
    } else {
        (
            42,
            "Warning: Failed to read from stdin: Is a directory\n\
             curl: (42) operation aborted by callback\n",
            "",
        )
    };
    assert_eq!(
        (out.status.code(), &messages(&out.stderr)[..]),
        (Some(code), said)
    );
    let request = request.strip_suffix(end).unwrap();
    assert!(
        request.ends_with("--B0\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n"),
        "{request}"
    );
}

/// The tool with `args` and only the environment `env` names for the
/// IPFS gateway, `HOME` among them.
fn curl_ipfs_env(args: &[&str], env: &[(&str, &std::ffi::OsStr)]) -> Run {
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut command = Command::new(tool);
    command.env_remove("SSL_CERT_DIR");
    command
        .env_remove("IPFS_GATEWAY")
        .env_remove("IPFS_PATH")
        .env_remove("HOME");
    for (name, value) in env {
        command.env(name, value);
    }
    let out = command.arg("-q").args(args).output().unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: out.stdout,
        stderr: messages(&out.stderr),
        err: out.stderr,
    }
}

/// Without `--ipfs-gateway`, the gateway is `IPFS_GATEWAY`, else the
/// first line of `gateway` in `IPFS_PATH`, a `/` put between them, else
/// in `~/.ipfs`, an empty `IPFS_PATH` being none; a `gateway` that
/// cannot be read is no gateway.
#[test]
fn finds_the_ipfs_gateway_as_c_does() {
    let dir = scratch("ipfs-env");
    let home = dir.join("home");
    std::fs::create_dir_all(home.join(".ipfs")).unwrap();
    let path = dir.join("path");
    std::fs::create_dir_all(&path).unwrap();
    let unreadable = dir.join("unreadable");
    std::fs::create_dir_all(unreadable.join("gateway")).unwrap();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    for at in ["gateway", "home", "path"] {
        let s = Server::new(ok);
        let url = s.url();
        std::fs::write(home.join(".ipfs/gateway"), format!("{url}\nnot this\n")).unwrap();
        std::fs::write(path.join("gateway"), format!("{url}\r\n")).unwrap();
        let empty = std::ffi::OsStr::new("");
        let env: &[(&str, &std::ffi::OsStr)] = match at {
            "gateway" => &[("IPFS_GATEWAY", url.as_ref())],
            "home" => &[("IPFS_PATH", empty), ("HOME", home.as_os_str())],
            _ => &[("IPFS_PATH", path.as_os_str()), ("HOME", empty)],
        };
        let run = curl_ipfs_env(&["-sS", "ipfs://cid/p"], env);
        assert_eq!((run.code, &run.stderr[..]), (0, ""), "{at}");
        let request = s.request();
        assert!(
            request.starts_with("GET /ipfs/cid/p HTTP/1.1\r\n"),
            "{at}: {request}"
        );
    }
    let run = curl_ipfs_env(
        &["-sS", "ipfs://cid"],
        &[("IPFS_PATH", unreadable.as_os_str())],
    );
    assert_eq!(run.code, 37);
    assert!(
        run.stderr
            .starts_with("curl: IPFS automatic gateway detection failed\n"),
        "{}",
        run.stderr
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The debug build's times and sizes for `--write-out`, as tests 970
/// and 1981 set them: `CURL_TIME` for the time now and every time, both
/// speeds and the local port, `CURL_DEBUG_SIZE` for the header and
/// request sizes; a status code, three digits as text and a number in
/// JSON; a value missing, nothing as text and `null` in JSON; and a
/// part of the URL and an address, as they are in text and quoted in
/// JSON.
#[cfg(feature = "debug-hooks")]
#[test]
fn writes_out_the_debug_build_s_times_and_sizes() {
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let run = |env: &[(&str, &str)], format: &str| {
        let s = Server::new(OK);
        let out = Command::new(&tool)
            .env_remove("SSL_CERT_DIR")
            .args(["-q", "-s", "-o", NULL, "-w", format, &s.url()])
            .envs(env.iter().copied())
            .output()
            .unwrap();
        s.request();
        assert_eq!(out.status.code(), Some(0), "{format}");
        // In text mode: standard output is not a transfer's.
        messages(&out.stdout)
    };
    assert_eq!(
        run(
            &[("CURL_TIME", "1754037103"), ("LC_TIME", "C"), ("TZ", "UTC")],
            "Time: %time{%d/%b/%Y %H:%M:%S.%f %z %Z%%s %s}\n"
        ),
        "Time: 01/Aug/2025 08:31:43.037103 +0000 UTC%s 1754037103\n"
    );
    assert_eq!(
        run(
            &[("CURL_TIME", "13"), ("CURL_DEBUG_SIZE", "4019")],
            "%{time_total} %{size_header} %{size_request} %{local_port} %{speed_download}"
        ),
        "0.000013 4019 4019 13 13"
    );
    let json = run(
        &[],
        "%{http_connect} [%{redirect_url}] [%{url.path}] [%{local_ip}] %{json}",
    );
    assert!(json.starts_with("000 [] [/] [127.0.0.1] {"), "{json}");
    assert!(json.contains(",\"local_ip\":\"127.0.0.1\","), "{json}");
    assert!(json.contains(",\"url.path\":\"/\","), "{json}");
    assert!(json.contains(",\"http_connect\":0,"), "{json}");
    assert!(json.contains(",\"redirect_url\":null,"), "{json}");
}

/// `--httpsig-*` signs the request with the algorithm named in any
/// case, Ed25519 unless named, its key read from the file after `@`, a
/// file named `-` among them; an unknown algorithm and an empty key file
/// are refused as C refuses them. Ed25519 needs a TLS backend: without
/// one it is refused by its name.
#[test]
fn signs_the_request_as_told() {
    let keys = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data");
    let ed25519 = keys.join("data-httpsig-ed25519.key");
    let hmac = keys.join("data-httpsig-hmac-sha256.key");
    let dir = scratch("httpsig");
    std::fs::copy(&hmac, dir.join("-")).unwrap();
    std::fs::write(dir.join("empty"), "").unwrap();
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let run = |args: &[&str], url: &str| {
        let out = Command::new(&tool)
            .env_remove("SSL_CERT_DIR")
            .arg("-q")
            .args(["-sS", "--httpsig-keyid", "k"])
            .args(args)
            .arg(url)
            .current_dir(&dir)
            .output()
            .unwrap();
        (out.status.code().unwrap(), messages(&out.stderr))
    };
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let key = |p: &std::path::Path| format!("@{}", p.display());
    let no_tls = "curl: (4) httpsig: algorithm 'ed25519' not supported by TLS backend\n";
    for (args, alg) in [
        (
            vec![
                "--httpsig-algo",
                "HMAC-SHA256",
                "--httpsig-key",
                &key(&hmac),
            ],
            "hmac-sha256",
        ),
        (
            vec!["--httpsig-algo", "hmac-sha256", "--httpsig-key", "@-"],
            "hmac-sha256",
        ),
        (
            vec!["--httpsig-algo", "Ed25519", "--httpsig-key", &key(&ed25519)],
            "ed25519",
        ),
        (vec!["--httpsig-key", &key(&ed25519)], "ed25519"),
    ] {
        let s = Server::new(ok);
        let got = run(&args, &s.url());
        let request = s.request();
        if alg == "ed25519" && got == (4, no_tls.to_owned()) {
            continue;
        }
        assert_eq!(got, (0, String::new()), "{args:?}");
        let input = format!(";keyid=\"k\";alg=\"{alg}\"\r\n");
        assert!(request.contains(&input), "{args:?}: {request}");
        assert!(
            request.contains("\r\nSignature: sig1=:"),
            "{args:?}: {request}"
        );
    }
    let (code, stderr) = run(
        &["--httpsig-algo", "rsa", "--httpsig-key", "00"],
        "http://127.0.0.1:1/",
    );
    assert_eq!(code, 2);
    assert!(
        stderr.starts_with("curl: --httpsig-algo: unsupported algorithm 'rsa'\n"),
        "{stderr}"
    );
    let (code, stderr) = run(&["--httpsig-key", "@empty"], "http://127.0.0.1:1/");
    assert_eq!(code, 43);
    assert!(
        stderr.starts_with("curl: httpsig: key file 'empty' is empty\n"),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `-x` alone sends the request to the proxy, with the `--proxy-header`
/// lines; `-p` alone tunnels through the proxy the environment names,
/// `--noproxy` alone goes around it and `--proxy-digest` alone is its
/// method; `-b` naming a file sends the cookies it holds.
#[test]
fn proxies_and_cookie_files_reach_the_request() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let s = Server::new(ok);
    let run = curl(&[
        "-sS",
        "-x",
        &s.url(),
        "--proxy-header",
        "X-P: 1",
        "http://example.test/a",
    ]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(
        request.starts_with("GET http://example.test/a HTTP/1.1\r\nHost: example.test\r\n"),
        "{request}"
    );
    assert!(request.contains("\r\nX-P: 1\r\n"), "{request}");
    // The proxy the environment names: `-p` alone tunnels through it,
    // `--noproxy` alone goes around it.
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let s = Server::new(b"HTTP/1.1 200 Connection established\r\n\r\n");
    Command::new(&tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-s", "-p", "http://example.test/x"])
        .env("http_proxy", s.url())
        .output()
        .unwrap();
    let request = s.request();
    assert!(
        request.starts_with("CONNECT example.test:80 HTTP/1.1\r\n"),
        "{request}"
    );
    let s = Server::new(ok);
    let out = Command::new(&tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-sS", "--noproxy", "127.0.0.1", &s.url()])
        .env("http_proxy", "http://127.0.0.1:1/")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(s.request().starts_with("GET / HTTP/1.1\r\n"));
    // A proxy method alone is the environment's proxy's: Digest sends
    // nothing before it is asked, as Basic would.
    let s = Server::new(ok);
    let out = Command::new(&tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-sS", "--proxy-digest", "--proxy-user", "u:p"])
        .arg("http://example.test/d")
        .env("http_proxy", s.url())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let request = s.request();
    assert!(
        request.starts_with("GET http://example.test/d HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(!request.contains("Proxy-Authorization"), "{request}");
    let dir = scratch("cookie-file");
    let jar = dir.join("jar");
    std::fs::write(&jar, "127.0.0.1\tFALSE\t/\tFALSE\t0\tname\tvalue\n").unwrap();
    let s = Server::new(ok);
    let run = curl(&["-sS", "-b", jar.to_str().unwrap(), &s.url()]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    let request = s.request();
    assert!(request.contains("\r\nCookie: name=value\r\n"), "{request}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `-r` warns of a character in the range that is no digit, dash or
/// comma, and of nothing in one that has none.
#[test]
fn warns_of_odd_characters_in_a_range() {
    let warning = "Warning: Invalid character is found in given range.";
    for (range, warns) in [("1-2,3-4", false), ("1-a", true), ("x-2", true)] {
        // No transfer: the URL's port refuses.
        let run = curl_columns(
            &["--no-progress-meter", "-r", range, "http://127.0.0.1:1/"],
            Some("500"),
        );
        assert_eq!(
            run.stderr.starts_with(warning),
            warns,
            "{range}: {}",
            run.stderr
        );
        assert!(run.stderr.contains("curl: (7) "), "{range}: {}", run.stderr);
    }
}

/// The socket options a transfer sets through the tool's own handlers:
/// a priority the system refuses is warned of, and the transfer goes on
/// (`sockopt_callback`); `--mptcp` opens a Multipath TCP socket, which
/// talks to a plain TCP server as TCP (`tool_socket_open_mptcp_cb`).
#[test]
fn sets_the_socket_options_it_handles() {
    let s = Server::new(OK);
    let url = s.url();
    // Above 6 needs CAP_NET_ADMIN, which the tests do not run with.
    let run = curl(&["--no-progress-meter", "--vlan-priority", "7", &url]);
    assert_eq!((run.code, &run.stdout[..]), (0, &b"-foo-\n"[..]));
    let root = Command::new("id").arg("-u").output().unwrap().stdout == b"0\n";
    // Only Linux has a socket priority (`SO_PRIORITY`); elsewhere C sets
    // none and says nothing.
    if cfg!(target_os = "linux") && !root {
        assert_eq!(
            run.stderr,
            "Warning: VLAN priority 7 failed with errno 1: Operation not permitted\n"
        );
    }
    s.request();
    let enabled = std::fs::read("/proc/sys/net/mptcp/enabled").is_ok_and(|e| e == b"1\n");
    if enabled {
        let s = Server::new(OK);
        let url = s.url();
        let run = curl(&["-s", "--mptcp", "--ip-tos", "CS1", &url]);
        assert_eq!((run.code, &run.stdout[..]), (0, &b"-foo-\n"[..]));
        assert!(s.request().starts_with("GET / HTTP/1.1\r\n"));
    }
}

/// One after another, the transfers share their connections, as C's
/// tool shares them through its share (`CURL_LOCK_DATA_CONNECT`): the
/// second reuses the first's.
#[test]
fn serial_transfers_share_a_connection() {
    let s = Server::script(vec![vec![OK.to_vec(), OK.to_vec()]]);
    let url = s.url();
    let run = curl(&[
        "-s",
        "-o",
        NULL,
        "-o",
        NULL,
        "-w",
        "%{num_connects}\n",
        &url,
        &url,
    ]);
    assert_eq!((run.code, messages(&run.stdout)), (0, "1\n0\n".to_owned()));
    assert_eq!(s.request().matches("GET / ").count(), 2);
}

const COOKIE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nSet-Cookie: a=1\r\n\r\n";

/// In parallel the multi keeps the connections, and the share still
/// the cookies: a cookie the first transfer gets goes with the second,
/// over the connection it left.
#[test]
fn parallel_transfers_share_cookies_and_connections() {
    let s = Server::script(vec![vec![COOKIE.to_vec(), OK.to_vec()]]);
    let url = s.url();
    let run = curl(&[
        "-s",
        "-Z",
        "--parallel-max",
        "1",
        "-b",
        "nosuchfile",
        "-o",
        NULL,
        "-o",
        NULL,
        "-w",
        "%{num_connects}\n",
        &url,
        &url,
    ]);
    assert_eq!((run.code, messages(&run.stdout)), (0, "1\n0\n".to_owned()));
    let requests = s.request();
    let second = requests.rsplit("GET / ").next().unwrap();
    assert!(second.contains("\r\nCookie: a=1\r\n"), "{requests}");
}

/// A response that says its ETag with blanks around it, and closes.
const TAGGED: &[u8] =
    b"HTTP/1.1 200 OK\r\nETag:  \"new\" \t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n";

/// The `If-None-Match:` lines of `request`.
fn if_none_match(request: &str) -> Vec<&str> {
    request
        .split("\r\n")
        .filter(|l| l.starts_with("If-None-Match:"))
        .collect()
}

/// `--etag-compare` sends the file's bytes without their line ends and
/// zero bytes, after the other headers, and `""` for a file that is empty
/// or does not open, which is said; a file of line ends alone makes a
/// header without a value, not sent. `--etag-save` writes the ETag without
/// the blanks around it, emptying the file first, after the file to
/// compare is read: one file serves both.
#[test]
fn compares_and_saves_etags() {
    let dir = scratch("etags");
    let tag = dir.join("tag");
    std::fs::write(&tag, b"\"a\"\r\nb\0\nc").unwrap();
    let tag = tag.display().to_string();
    let s = Server::new(TAGGED);
    let run = curl(&[
        "-s",
        "-A",
        "",
        "-H",
        "X: 1",
        "--etag-compare",
        &tag,
        "--etag-save",
        &tag,
        &s.url(),
    ]);
    assert_eq!((run.code, &run.stdout[..]), (0, &b"ok\n"[..]));
    assert_eq!(
        s.request(),
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nAccept: */*\r\nX: 1\r\n\
         If-None-Match: \"a\"bc\r\n\r\n"
    );
    assert_eq!(std::fs::read(&tag).unwrap(), b"\"new\"\n");

    let missing = dir.join("missing").display().to_string();
    let empty = dir.join("empty");
    std::fs::write(&empty, b"").unwrap();
    let blank = dir.join("blank");
    std::fs::write(&blank, b"\r\n\0").unwrap();
    let s = Server::new(OK);
    let blank = blank.display().to_string();
    let run = curl(&["-s", "--etag-compare", &blank, &s.url()]);
    assert_eq!(run.code, 0);
    assert!(if_none_match(&s.request()).is_empty());
    for (file, said) in [
        (
            missing.clone(),
            format!("Warning: Failed to open {missing}: No such file or directory\n"),
        ),
        (empty.display().to_string(), String::new()),
    ] {
        let s = Server::new(OK);
        let run = curl_columns(
            &["--no-progress-meter", "--etag-compare", &file, &s.url()],
            Some("500"),
        );
        assert_eq!((run.code, &run.stderr[..]), (0, &said[..]));
        assert_eq!(if_none_match(&s.request()), ["If-None-Match: \"\""]);
    }

    // To standard output once the transfer is done, after its body; a
    // response without one leaves the file as it was.
    let s = Server::new(TAGGED);
    let run = curl(&["-s", "--etag-save", "-", &s.url()]);
    assert_eq!((run.code, &run.stdout[..]), (0, &b"ok\n\"new\"\n"[..]));
    drop(s.request());
    std::fs::write(&tag, b"kept\n").unwrap();
    let s = Server::new(OK);
    let run = curl(&["-s", "--etag-save", &tag, &s.url()]);
    assert_eq!(run.code, 0);
    drop(s.request());
    assert_eq!(std::fs::read(&tag).unwrap(), b"kept\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Each transfer of a pattern sends one `If-None-Match:`, of the file as
/// it is then: the second sends the ETag the first saved. C adds the
/// header to the operation's list for every transfer, so its second
/// sends both (DIVERGENCE.md); this test fails on its tool.
#[test]
fn each_transfer_compares_one_etag() {
    let dir = scratch("etag-glob");
    let tag = dir.join("tag");
    std::fs::write(&tag, b"\"old\"").unwrap();
    let tag = tag.display().to_string();
    let s = Server::script(vec![vec![TAGGED.to_vec()], vec![TAGGED.to_vec()]]);
    let url = format!("{}{{x,y}}", s.url());
    let run = curl(&["-s", "--etag-compare", &tag, "--etag-save", &tag, &url]);
    assert_eq!(run.code, 0);
    let request = s.request();
    assert_eq!(
        if_none_match(&request),
        ["If-None-Match: \"old\"", "If-None-Match: \"new\""]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An `--etag-save` file that does not open passes over the rest of its
/// operation, said; with nothing else to do no transfer is made, an
/// error reading a file. C goes on with the next operation's options
/// and the URLs left of this one (DIVERGENCE.md), so the last part of
/// this test fails on its tool.
#[test]
fn an_etag_file_that_does_not_open_passes_over_its_urls() {
    let dir = scratch("etag-unopened");
    let nowhere = dir.join("nowhere/tag").display().to_string();
    let run = curl_columns(
        &["--etag-save", &nowhere, "http://127.0.0.1:1/"],
        Some("500"),
    );
    assert_eq!(run.code, 26);
    assert_eq!(
        run.stderr,
        format!(
            "Warning: Failed creating file for saving etags: \"{nowhere}\". Skip this \
             transfer\ncurl: no transfer performed\n"
        )
    );
    let s = Server::new(OK);
    let run = curl_columns(
        &[
            "--no-progress-meter",
            "--etag-save",
            &nowhere,
            "http://127.0.0.1:1/{a,b}",
            "--next",
            &s.url(),
        ],
        Some("500"),
    );
    assert_eq!((run.code, &run.stdout[..]), (0, &b"-foo-\n"[..]));
    assert_eq!(
        run.stderr,
        format!(
            "Warning: Failed creating file for saving etags: \"{nowhere}\". Skip this \
             transfer\n"
        )
    );
    drop(s.request());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A 304 leaves the output file as it was, or not made, whatever asked
/// for it: C's `CURLINFO_CONDITION_UNMET` says the condition was unmet.
#[test]
fn a_304_leaves_the_output_alone() {
    let dir = scratch("not-modified");
    const NOT_MODIFIED: &[u8] = b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n";
    let kept = dir.join("kept");
    std::fs::write(&kept, b"old\n").unwrap();
    let absent = dir.join("absent");
    for out in [&kept, &absent] {
        let s = Server::new(NOT_MODIFIED);
        let run = curl(&[
            "-s",
            "-H",
            "If-None-Match: \"x\"",
            "-o",
            &out.display().to_string(),
            &s.url(),
        ]);
        assert_eq!(run.code, 0);
        drop(s.request());
    }
    assert_eq!(std::fs::read(&kept).unwrap(), b"old\n");
    assert!(!absent.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--test-duphandle` runs each transfer on a copy of its handle: the
/// copy has its options, and shares the connections as the original
/// would, so the second transfer reuses the first's.
#[cfg(feature = "debug-hooks")]
#[test]
fn runs_each_transfer_on_a_copy_of_its_handle() {
    let s = Server::script(vec![vec![OK.to_vec(), OK.to_vec()]]);
    let url = s.url();
    let run = curl(&[
        "--test-duphandle",
        "-sSv",
        "-m",
        "10",
        "-A",
        "dup",
        &url,
        &url,
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, b"-foo-\n-foo-\n");
    assert!(
        run.stderr
            .contains("\n* Reusing existing http: connection with host 127.0.0.1\n"),
        "{}",
        run.stderr
    );
    let request = s.request();
    assert_eq!(
        request.matches("\r\nUser-Agent: dup\r\n").count(),
        2,
        "{request}"
    );
}

/// `-T .` with the input coming in `parts`, `pause` apart, counted once
/// the tool has connected, however long it took to start, and `args`:
/// what the tool said, once it is done, and the request. A tool that
/// takes ten seconds is killed: an upload left paused for good.
fn upload_dot(parts: &[&'static [u8]], pause: u64, args: &[&str]) -> (Run, String) {
    let s = Server::new(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n");
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut child = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .args(["-q", "-H", "Expect:", "-T", "."])
        .args(args)
        .arg(s.url())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id().to_string();
    let mut input = child.stdin.take().unwrap();
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(child.wait_with_output().unwrap()));
    for (i, part) in parts.iter().enumerate() {
        if i == 1 {
            // One that never connects fails below.
            let _ = s.connected.recv_timeout(std::time::Duration::from_secs(5));
        }
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_millis(pause));
        }
        input.write_all(part).unwrap();
    }
    drop(input);
    let out = match ended.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(out) => out,
        Err(_) => {
            Command::new("kill").args(["-9", &pid]).status().unwrap();
            panic!("{args:?}: still running after ten seconds");
        }
    };
    let run = Run {
        code: out.status.code().unwrap(),
        stdout: out.stdout,
        stderr: messages(&out.stderr),
        err: out.stderr,
    };
    (run, s.request())
}

/// `-T .` reads standard input without waiting for it: a read that
/// finds nothing pauses the upload, which goes on once there is more,
/// each part sent as it comes. With `--max-time`, each read waits for
/// input instead, up to the time left (`tool_read_cb`). Standard input
/// names no file in the URL.
#[test]
fn uploads_standard_input_without_waiting_for_it() {
    let paused = "\n* [READ] cr_in_read, callback returned CURL_READFUNC_PAUSE\n";
    // With `-m` C's tool waits for input, but not on Windows (`waitfd` is not
    // built there).
    for (mode, pauses) in [
        (&["-sSv", "--trace-config", "read"][..], true),
        (&["-Z", "-sSv", "--trace-config", "read"], true),
        (
            &["-m", "10", "-sSv", "--trace-config", "read"],
            cfg!(windows),
        ),
    ] {
        let (run, request) = upload_dot(&[b"abc", b"def"], 300, mode);
        assert_eq!(
            (run.code, &run.stdout[..]),
            (0, &b"ok\n"[..]),
            "{mode:?}: {}",
            run.stderr
        );
        assert_eq!(
            run.stderr.contains(paused),
            pauses,
            "{mode:?}: {}",
            run.stderr
        );
        assert!(request.starts_with("PUT / HTTP/1.1\r\n"), "{request}");
        assert!(
            request.ends_with("\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"),
            "{mode:?}: {request}"
        );
    }
}

/// `-T .` draws the meter as the library does, which C's tool does under
/// `--silent` too (`tool_readbusy_cb`): here `--silent` draws none. A
/// deliberate difference from C (DIVERGENCE.md), so this test fails on
/// its tool.
#[test]
fn a_silent_upload_of_standard_input_draws_no_meter() {
    let (run, request) = upload_dot(&[b"abc", b"def"], 300, &["-s"]);
    assert_eq!((run.code, &run.stderr[..]), (0, ""));
    assert!(request.ends_with("\r\n0\r\n\r\n"), "{request}");
    let (run, _) = upload_dot(&[b"abc"], 0, &[]);
    assert_eq!(run.code, 0);
    assert!(
        run.stderr.starts_with("  % Total    % Received % Xferd"),
        "{}",
        run.stderr
    );
}

/// The frames a server answers an HTTP/2 preface with when it wants the
/// request in HTTP/1.1: SETTINGS, the client's SETTINGS acknowledged, and
/// stream 1 reset with HTTP_1_1_REQUIRED.
const H2_RESET_TO_H1: &[u8] = b"\0\0\0\x04\0\0\0\0\0\
    \0\0\0\x04\x01\0\0\0\0\
    \0\0\x04\x03\0\0\0\0\x01\0\0\0\x0d";

/// An upload whose HTTP/2 stream is reset with HTTP_1_1_REQUIRED on a
/// fresh connection is made again in HTTP/1.1 from its start: a file is
/// sent again whole, and standard input, which cannot be rewound, fails
/// with 65, and nothing is said of the request reset, where C says "Empty
/// reply from server" (DIVERGENCE.md). On Windows a
/// seek of a pipe succeeds without moving, for C's tool as for this
/// one: standard input is sent again as what is left of it, as C's is.
#[test]
fn an_upload_downgraded_to_http_1_1_is_sent_again_from_its_start() {
    let dir = scratch("h2-downgrade-upload");
    std::fs::create_dir_all(&dir).unwrap();
    let body = dir.join("body.txt");
    std::fs::write(&body, b"hello\n").unwrap();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    let s = Server::script(vec![vec![H2_RESET_TO_H1.to_vec()], vec![ok]]);
    let url = s.url();
    let run = curl(&[
        "-sv",
        "--http2-prior-knowledge",
        "-T",
        body.to_str().unwrap(),
        &url,
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stderr.contains("> PUT /body.txt HTTP/1.1"));
    assert!(!run.stderr.contains("Empty reply"), "{}", run.stderr);
    let sent = s.request();
    let again = &sent[sent.find("PUT /body.txt HTTP/1.1").expect("sent again")..];
    assert!(
        again.ends_with("Content-Length: 6\r\n\r\nhello\n"),
        "{again}"
    );
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    let s = if cfg!(windows) {
        Server::script(vec![vec![H2_RESET_TO_H1.to_vec()], vec![ok]])
    } else {
        Server::script(vec![vec![H2_RESET_TO_H1.to_vec()]])
    };
    let url = s.url();
    let run = curl_input(
        &["-s", "--http2-prior-knowledge", "-T", "-", &url],
        b"hello\n",
    );
    if cfg!(windows) {
        assert_eq!(run.code, 0, "{}", run.stderr);
        let sent = s.request();
        let again = &sent[sent.find("PUT / HTTP/1.1").expect("sent again")..];
        assert!(again.ends_with("\r\n\r\n0\r\n\r\n"), "{again}");
    } else {
        assert_eq!(run.code, 65, "{}", run.stderr);
        drop(s.request());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Run the tool with `args`, `input` on its standard input.
fn curl_input(args: &[&str], input: &[u8]) -> Run {
    let tool = std::env::var_os("CURL_TOOL_UNDER_TEST")
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_curl")), PathBuf::from);
    let mut child = Command::new(tool)
        .env_remove("SSL_CERT_DIR")
        .arg("-q")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    Run {
        code: out.status.code().unwrap(),
        stdout: out.stdout,
        stderr: messages(&out.stderr),
        err: out.stderr,
    }
}

/// How many line ends of `text` are after a carriage return, and how
/// many there are.
fn line_ends(text: &[u8]) -> (usize, usize) {
    let after = text.windows(2).filter(|w| w == b"\r\n").count();
    (after, text.iter().filter(|&&b| b == b'\n').count())
}

const NOTHING: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// The library writes its cookie jar as text, which on Windows puts a
/// carriage return before each line feed.
#[test]
fn the_cookie_jar_is_written_as_text() {
    let dir = scratch("jar-text");
    let jar = dir.join("jar");
    let s = Server::new(b"HTTP/1.1 200 OK\r\nSet-Cookie: n=v\r\nContent-Length: 0\r\n\r\n");
    let run = curl(&["-s", "-c", jar.to_str().unwrap(), &s.url()]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    s.request();
    let (after, lines) = line_ends(&std::fs::read(&jar).unwrap());
    assert!(lines > 3);
    assert_eq!(after, if cfg!(windows) { lines } else { 0 });
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Data read from standard input by `-d @-` and `--json @-` is read as
/// text, as C reads `stdin` until it makes it binary: on Windows a
/// carriage return before a line feed is left out and a Ctrl-Z ends it.
/// `--data-binary @-` makes it binary first.
#[test]
fn data_from_standard_input_is_text_but_for_data_binary() {
    let input = b"a=1\r\nb=2\x1ac=3";
    let body = |args: &[&str]| {
        let s = Server::new(NOTHING);
        let url = s.url();
        let all: Vec<&str> = args.iter().copied().chain(["-s", &url]).collect();
        assert_eq!(curl_input(&all, input).code, 0);
        let request = s.request();
        request.split_once("\r\n\r\n").unwrap().1.to_owned()
    };
    let text = if cfg!(windows) {
        "a=1b=2"
    } else {
        "a=1b=2\x1ac=3"
    };
    assert_eq!(body(&["-d", "@-"]), text);
    let json = if cfg!(windows) {
        "a=1\nb=2"
    } else {
        "a=1\r\nb=2\x1ac=3"
    };
    assert_eq!(body(&["--json", "@-"]), json);
    assert_eq!(body(&["--data-binary", "@-"]), "a=1\r\nb=2\x1ac=3");
}

/// The HSTS cache and a `.netrc` are read as text, a carriage return
/// before a line feed left out and a Ctrl-Z ending them, and the cache is
/// written back as text.
#[cfg(windows)]
#[test]
fn the_library_reads_its_files_as_text() {
    let dir = scratch("library-text");
    let hsts = dir.join("hsts");
    std::fs::write(
        &hsts,
        b"# x\r\n.example.com \"20380101 00:00:00\"\r\n\x1aexample.org \"20370101 00:00:00\"\r\n",
    )
    .unwrap();
    let netrc = dir.join("netrc");
    std::fs::write(
        &netrc,
        b"machine 127.0.0.1\r\nlogin user\r\npassword pass\r\n\x1amachine 127.0.0.1 login other\r\n",
    )
    .unwrap();
    let s = Server::new(NOTHING);
    let args = [
        "-s",
        "--hsts",
        hsts.to_str().unwrap(),
        "--netrc-file",
        netrc.to_str().unwrap(),
        &s.url(),
    ];
    let run = curl(&args);
    assert_eq!(run.code, 0, "{}", run.stderr);
    // `user:pass`, nothing after the Ctrl-Z.
    let request = s.request();
    assert!(
        request.contains("Authorization: Basic dXNlcjpwYXNz\r\n"),
        "{request}"
    );
    let back = std::fs::read(&hsts).unwrap();
    let shown = String::from_utf8_lossy(&back);
    assert!(
        shown.contains(".example.com \"20380101 00:00:00\"\r\n"),
        "{shown}"
    );
    assert!(!shown.contains("example.org"), "{shown}");
    let (after, lines) = line_ends(&back);
    assert_eq!(after, lines, "{shown}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The last line the meter drew in `shown`, a `--stderr` file. The file
/// is text, as C's is: on Windows each line feed has a carriage return
/// before it.
fn last_meter_line(shown: &str) -> &str {
    let drawn = shown.strip_suffix('\n').unwrap_or(shown);
    let drawn = if cfg!(windows) {
        drawn.strip_suffix('\r').unwrap_or(drawn)
    } else {
        drawn
    };
    drawn.rsplit('\r').next().unwrap()
}

/// A parallel transfer tried again counts once in the meter: after two
/// attempts cut short, the last line is the last attempt's 10 bytes down
/// and 6 up, each 100% of one transfer's sizes (test 3039).
#[test]
fn a_parallel_transfer_tried_again_is_metered_once() {
    let cut = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nbad\n";
    let whole = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ncomplete!\n";
    let s = Server::script(vec![
        vec![cut.to_vec()],
        vec![cut.to_vec()],
        vec![whole.to_vec()],
    ]);
    let dir = std::env::temp_dir().join(format!("curl-tool-meter-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (out, meter) = (dir.join("out"), dir.join("meter"));
    let args = [
        "--parallel",
        "--retry",
        "2",
        "--retry-all-errors",
        "--retry-delay",
        "0.1",
        "--stderr",
        meter.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--data-binary",
        "upload",
        &s.url(),
    ];
    let run = curl(&args);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(std::fs::read(&out).unwrap(), b"complete!\n");
    let shown = String::from_utf8(std::fs::read(&meter).unwrap()).unwrap();
    let last = last_meter_line(&shown);
    let fields: Vec<&str> = last.split_whitespace().take(4).collect();
    assert_eq!(fields, ["100", "100", "10", "6"], "{shown:?}");
    s.request();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Bytes a resumed retry kept count in the meter's next attempt: three
/// pieces of 26 bytes, each attempt resuming where the last was cut, end
/// at 26 down, as one transfer (test 3040).
#[test]
fn a_parallel_transfer_resumed_is_metered_with_what_it_kept() {
    let first = b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 26\r\nConnection: close\r\n\r\nabcde";
    let second = b"HTTP/1.1 206 Partial Content\r\nContent-Length: 21\r\nContent-Range: bytes 5-25/26\r\nConnection: close\r\n\r\nfghijk";
    let last = b"HTTP/1.1 206 Partial Content\r\nContent-Length: 15\r\nContent-Range: bytes 11-25/26\r\nConnection: close\r\n\r\nlmnopqrstuvwxyz";
    let s = Server::script(vec![
        vec![first.to_vec()],
        vec![second.to_vec()],
        vec![last.to_vec()],
    ]);
    let dir = std::env::temp_dir().join(format!("curl-tool-kept-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (out, meter) = (dir.join("out"), dir.join("meter"));
    let args = [
        "--parallel",
        "--stderr",
        meter.to_str().unwrap(),
        "--continue-at",
        "-",
        "--retry",
        "4",
        "--retry-delay",
        "0.1",
        "--retry-all-errors",
        "-o",
        out.to_str().unwrap(),
        &s.url(),
    ];
    let run = curl(&args);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(std::fs::read(&out).unwrap(), b"abcdefghijklmnopqrstuvwxyz");
    let shown = String::from_utf8(std::fs::read(&meter).unwrap()).unwrap();
    let last = last_meter_line(&shown);
    let fields: Vec<&str> = last.split_whitespace().take(4).collect();
    assert_eq!(fields, ["100", "--", "26", "0"], "{shown:?}");
    s.request();
    std::fs::remove_dir_all(&dir).unwrap();
}
