//! A transfer over the fake network, and what is checked of every one.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock};

use curl_core::components::Components;
use curl_core::conn::io::{Conversation, FakeNet, Peer};
use curl_core::easy::Easy;
use curl_core::error::ErrorKind;
use curl_core::handler::{
    DebugHandler, DebugKind, Handler, HeaderHandler, HeaderOrigin, Write, WriteCx, WriteHandler,
};
use curl_core::id::ArenaPolicy;
use curl_core::multi::{Env, Multi, NoEvents, TransferCx, drive_within};
use curl_core::options::Limits;
use curl_core::time::{ManualClock, TimeLimit};

/// The connections each server has something to say to; one more meets a
/// server that says nothing and is not looked at.
const CONNECTIONS: usize = 12;

/// The waits a transfer may take. Its clock moves on by up to a second in
/// each it has nothing to do in, and it may take `SECONDS`, so that one
/// still running by then spins.
const ROUNDS: usize = 60_000;
const SECONDS: u64 = 30;

/// A server: the address it is at, and the names it goes by.
#[derive(Clone, Copy)]
pub struct Server {
    pub names: &'static [&'static str],
    pub at: ([u8; 4], u16),
}

impl Server {
    fn addr(&self) -> SocketAddr {
        SocketAddr::from(self.at)
    }
}

/// How the servers speak.
#[derive(Clone, Copy, Default)]
pub struct Manner {
    /// They close once they said it all.
    pub close: bool,
    /// They speak first.
    pub greet: bool,
    /// They answer each send, not each request's head.
    pub per_send: bool,
}

/// How the replies arrive: whole, or in reads of so many bytes.
type Split = Option<NonZeroUsize>;

/// What a transfer came to: all of it that must not depend on the split.
#[derive(Debug, PartialEq, Eq)]
pub struct Came {
    pub result: Result<(), ErrorKind>,
    pub body: Vec<u8>,
    pub headers: Vec<u8>,
}

/// Whether how much one read brings may fail a transfer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OneReadMay {
    Nothing,
    /// It may, in C as here: bytes after the transfer's end that are wrong
    /// fail it if they were read with that end, and are never read if they
    /// came later.
    Fail,
    /// It may, and may give more too, in C as here: what came in one read
    /// after the end is given with it, a WebSocket's frames after the
    /// server's CLOSE and the bytes after a chunked body passed on raw.
    FailOrGiveMore,
}

impl Came {
    /// Both end well, with the same, or neither does: one that fails may
    /// have delivered more or less by then, and may fail for another of
    /// the things wrong with its input. That one waits for what will not
    /// come while the other ends is never right.
    fn agrees(&self, other: &Came, one_read_may: OneReadMay) -> bool {
        match (&self.result, &other.result) {
            (Ok(()), Ok(())) if one_read_may == OneReadMay::FailOrGiveMore => {
                self.headers == other.headers
                    && (self.body.starts_with(&other.body) || other.body.starts_with(&self.body))
            }
            (Ok(()), Ok(())) => self == other,
            (Err(_), Err(_)) => true,
            (Ok(()), Err(kind)) | (Err(kind), Ok(())) => {
                one_read_may != OneReadMay::Nothing && *kind != ErrorKind::OperationTimedout
            }
        }
    }
}

impl std::fmt::Display for Came {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?}, headers \"{}\", body \"{}\"",
            self.result,
            self.headers.escape_ascii(),
            self.body.escape_ascii()
        )
    }
}

/// What each server was sent, in the order they were given.
pub struct Heard(pub Vec<Vec<u8>>);

impl Heard {
    /// The requests sent, by the blank lines that end them.
    fn requests(&self) -> usize {
        let ends = |heard: &Vec<u8>| heard.windows(4).filter(|w| w == b"\r\n\r\n").count();
        self.0.iter().map(ends).sum()
    }
}

struct Taker(Arc<Mutex<Vec<u8>>>);

impl Taker {
    fn take(&self, bytes: &[u8]) -> Write {
        self.0.lock().expect("one thread").extend_from_slice(bytes);
        Write::Accepted
    }
}

impl WriteHandler for Taker {
    fn write(&self, _: &mut WriteCx<'_>, body: &[u8]) -> Write {
        self.take(body)
    }
}

impl HeaderHandler for Taker {
    fn header(&self, _: &mut WriteCx<'_>, line: &[u8], _: HeaderOrigin) -> Write {
        self.take(line)
    }
}

/// Prints the trace, for looking into a finding.
struct Printer;

impl DebugHandler for Printer {
    fn debug(&self, _: &mut TransferCx<'_>, kind: DebugKind, text: &[u8]) {
        eprintln!("{kind:?} {}", text.escape_ascii());
    }
}

/// `CURL_FUZZ_TRACE` is set: every transfer prints its trace, every
/// component's lines in it.
fn traced() -> bool {
    static TRACED: OnceLock<bool> = OnceLock::new();
    *TRACED.get_or_init(|| std::env::var_os("CURL_FUZZ_TRACE").is_some())
}

/// Run one transfer, set up by `set`, against `servers`, which say
/// `replies`: the first connection to the first server all of them in
/// turn, each other connection the same from a later one on.
pub fn transfer(
    servers: &[Server],
    replies: &[&[u8]],
    manner: Manner,
    split: Split,
    set: &dyn Fn(&mut Easy),
) -> (Came, Heard) {
    let clock = ManualClock::new().expect("a clock");
    let mut net = FakeNet::new(clock.clone());
    let mut talks = Vec::new();
    for (i, server) in servers.iter().enumerate() {
        net = net.with_peer(server.addr(), Peer::Accepts);
        for name in server.names {
            net = net.with_name(name, &[IpAddr::V4(Ipv4Addr::from(server.at.0))]);
        }
        let mut said = Vec::new();
        for connection in 0..CONNECTIONS {
            let from = (i + connection) % replies.len();
            let mut talk = Conversation::replies(&replies[from..], manner.close);
            if manner.greet {
                talk = talk.greeting();
            }
            if manner.per_send {
                talk = talk.per_send();
            }
            if let Some(n) = split {
                talk = talk.giving(n);
            }
            net = net.with_conversation(server.addr(), talk.clone());
            said.push(talk);
        }
        talks.push(said);
    }
    let env = Env {
        clock: Box::new(clock),
        net: Box::new(net),
        arena: ArenaPolicy::new(16, 0).expect("a valid policy"),
        waker: None,
    };
    let mut multi: Multi = Multi::with_env(env).expect("memory");
    let mut easy = Easy::new();
    let (body, headers) = (Arc::default(), Arc::default());
    let options = easy.options_mut();
    options.callbacks.write = Some(Handler::write(Taker(Arc::clone(&body))).expect("memory"));
    options.callbacks.header = Some(Handler::header(Taker(Arc::clone(&headers))).expect("memory"));
    options.limits = Limits {
        total: TimeLimit::from_millis(SECONDS * 1000),
        ..Limits::default()
    };
    if traced() {
        eprintln!("--- a transfer, its replies split: {split:?}");
        options.output.verbose = true;
        let printer = Handler::debug(Printer).expect("memory");
        let rare = &mut options.callbacks.rare;
        rare.set(|r| &mut r.debug, Some(printer)).expect("memory");
        let components = Components::new().expect("memory");
        components.configure(b"all");
        easy.set_components(Some(components));
    }
    set(&mut easy);
    let id = match multi.add(Box::new(easy), (), &mut NoEvents) {
        Ok(id) => id,
        Err(e) => panic!("the transfer was refused: {:?}", e.kind),
    };
    let result = drive_within(&mut multi, id, ROUNDS, &mut NoEvents).expect("in the multi");
    multi.remove(id, &mut NoEvents).expect("in the multi");
    drop(multi);
    let heard = talks
        .iter()
        .map(|said| said.iter().flat_map(Conversation::received).collect())
        .collect();
    let taken = |from: Arc<Mutex<Vec<u8>>>| std::mem::take(&mut *from.lock().expect("one thread"));
    let came = Came {
        result,
        body: taken(body),
        headers: taken(headers),
    };
    (came, Heard(heard))
}

/// `transfer` with its replies whole, and again in reads of `n` bytes,
/// and that the two agree, if `exchanges` requests at most were made. More
/// may go to different servers, as bytes left over between two of them
/// keep a connection from being reused only if they were read.
pub fn split_or_not(
    servers: &[Server],
    replies: &[&[u8]],
    manner: Manner,
    n: usize,
    exchanges: usize,
    one_read_may: OneReadMay,
    set: &dyn Fn(&mut Easy),
) -> Heard {
    let (whole, heard) = transfer(servers, replies, manner, None, set);
    let (cut, cut_heard) = transfer(servers, replies, manner, NonZeroUsize::new(n), set);
    if heard.requests() <= exchanges && cut_heard.requests() <= exchanges {
        assert!(
            whole.agrees(&cut, one_read_may),
            "in one read, and in reads of {n} bytes:\n{whole}\n{cut}"
        );
    }
    heard
}

/// What the application gave for one server only, each as it goes on the
/// wire. The text is nothing a fuzzer comes by, unless it read it here.
pub struct Secrets(pub &'static [&'static str]);

impl Secrets {
    /// The input holds one itself, as given or percent-encoded, so that a
    /// server may tell the client to send it anywhere.
    pub fn told_by(&self, data: &[u8]) -> bool {
        let plain = percent_decoded(data);
        [data, &plain[..]].iter().any(|d| self.found(d).is_some())
    }

    /// No other server heard one.
    pub fn not_in(&self, who: &str, heard: &[u8]) {
        if let Some(secret) = self.found(heard) {
            panic!(
                "{who} was sent {secret}: {}",
                String::from_utf8_lossy(heard)
            );
        }
    }

    fn found(&self, bytes: &[u8]) -> Option<&'static str> {
        let holds = |s: &&&str| bytes.windows(s.len()).any(|w| w == s.as_bytes());
        self.0.iter().find(holds).copied()
    }
}

fn percent_decoded(data: &[u8]) -> Vec<u8> {
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut plain = Vec::with_capacity(data.len());
    let mut at = 0;
    while let Some(&b) = data.get(at) {
        let code = data.get(at + 1..at + 3).and_then(|d| {
            let code = hex(d[0])? * 16 + hex(d[1])?;
            (b == b'%').then(|| u8::try_from(code).expect("two digits"))
        });
        plain.push(code.unwrap_or(b));
        at += if code.is_some() { 3 } else { 1 };
    }
    plain
}
