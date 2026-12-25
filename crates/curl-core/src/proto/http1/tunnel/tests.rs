use super::*;
use crate::auth::gate::OriginTrusted;
use crate::auth::http::{Challenges, PeerAsked};
use crate::proto::http1::request::UserHeaders;

/// Every line `input` gives out, each applied, until the answer ends or
/// the input runs out; the head's end with `auth_problem`.
fn lines(
    answer: &mut Answer,
    input: &[u8],
    auth_problem: bool,
) -> (Vec<Vec<u8>>, Vec<Applied>, usize) {
    let (mut got, mut applied, mut at) = (Vec::new(), Vec::new(), 0);
    loop {
        let (used, read) = answer.read(&input[at..]).unwrap();
        at += used;
        match read {
            Read::Line => {
                got.push(answer.line().to_vec());
                let a = answer.apply().unwrap();
                if a == Applied::End {
                    let _ended = answer.end_head(auth_problem, false);
                }
                applied.push(a);
            }
            Read::ChunkStart(_) | Read::Dropped(_) | Read::Trailer => {}
            Read::More | Read::Done => return (got, applied, at),
        }
    }
}

/// As test 80's proxy sees it.
#[test]
fn renders_connect_as_c() {
    let none = UserHeaders::default();
    let mut out = Vec::new();
    let request = ConnectRequest {
        authority: b"test.80:8990",
        http10: true,
        proxy_authorization: Some(ProxyAuthorization::new("Basic", b"eW91YXJlOnlvdXJzZWxm")),
        user_agent: Some(b""),
        headers: ProxyHeaders::testing(&none),
        own_authorization: None,
        trusted: Some(OriginTrusted::testing()),
        udp: None,
    };
    request.render(&mut out).unwrap();
    assert_eq!(
        out,
        b"CONNECT test.80:8990 HTTP/1.0\r\nHost: test.80:8990\r\n\
          Proxy-Authorization: Basic eW91YXJlOnlvdXJzZWxm\r\n\
          Proxy-Connection: Keep-Alive\r\n\r\n"
    );
    out.clear();
    let request = ConnectRequest {
        authority: b"[::1]:80",
        http10: false,
        proxy_authorization: None,
        user_agent: Some(b"curl/test"),
        headers: ProxyHeaders::testing(&none),
        own_authorization: None,
        trusted: Some(OriginTrusted::testing()),
        udp: None,
    };
    request.render(&mut out).unwrap();
    assert_eq!(
        out,
        b"CONNECT [::1]:80 HTTP/1.1\r\nHost: [::1]:80\r\nUser-Agent: curl/test\r\n\
          Proxy-Connection: Keep-Alive\r\n\r\n"
    );
}

/// The application's lines for the proxy replace the library's Host,
/// User-Agent and Proxy-Connection, then follow them as `CONNECT` sends
/// them (tests 287 and 1428), read as a request's are: a name and a
/// value trimmed, the value cut at the line's end, a semicolon in a name
/// before its colon kept, and an empty `Name;`; those with no value or no
/// name left out, and Authorization and Cookie unless they may go. C's
/// curl sends the same for `--proxy-header` lines.
#[test]
fn the_proxy_s_lines_replace_the_library_s_and_follow() {
    let headers = UserHeaders::new([
        &b"User-Agent: looser/2007"[..],
        b"Host: elsewhere",
        b"X-Pad :  v  ",
        b"X-Empty;",
        b"X-None:",
        b"X-Semi; x",
        b"X-Semi;a: b",
        b"X-Tab:\tt\t",
        b"X-Line: v\r\nX-Inject: w",
        b" : ignored",
        b"no colon",
        b"Cookie: a=b",
    ])
    .unwrap();
    let request = |trusted| ConnectRequest {
        authority: b"origin:80",
        http10: false,
        proxy_authorization: None,
        user_agent: Some(b"curl/test"),
        headers: ProxyHeaders::testing(&headers),
        own_authorization: None,
        trusted,
        udp: None,
    };
    let mut out = Vec::new();
    request(Some(OriginTrusted::testing()))
        .render(&mut out)
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out),
        "CONNECT origin:80 HTTP/1.1\r\nProxy-Connection: Keep-Alive\r\n\
         User-Agent: looser/2007\r\nHost: elsewhere\r\nX-Pad: v\r\nX-Empty: \r\n\
         X-Semi;a: b\r\nX-Tab: t\r\nX-Line: v\r\nCookie: a=b\r\n\r\n"
    );
    out.clear();
    request(None).render(&mut out).unwrap();
    assert!(!out.windows(7).any(|w| w == b"Cookie:"));
    let own = UserHeaders::new([&b"Proxy-Connection: close"[..]]).unwrap();
    out.clear();
    ConnectRequest {
        headers: ProxyHeaders::testing(&own),
        ..request(None)
    }
    .render(&mut out)
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out),
        "CONNECT origin:80 HTTP/1.1\r\nHost: origin:80\r\nUser-Agent: curl/test\r\n\
         Proxy-Connection: close\r\n\r\n"
    );
}

/// A 200's head is read to its blank line and no further: what follows
/// is the tunnel's. Its length and coding are noted and ignored.
#[test]
fn reads_a_2xx_head_and_nothing_past_it() {
    let mut a = Answer::new();
    let input =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1";
    let (got, applied, used) = lines(&mut a, input, false);
    assert_eq!(got.len(), 4);
    assert_eq!(got[3], b"\r\n");
    assert_eq!(
        applied,
        [
            Applied::Nothing,
            Applied::Note(Note::IgnoringLength(200)),
            Applied::Note(Note::IgnoringEncoding(200)),
            Applied::End
        ]
    );
    assert_eq!(
        (used, a.code(), a.done()),
        (input.len() - 8, Some(200), true)
    );
}

/// Input that comes a byte at a time reads as input that comes whole;
/// a line that goes on is unfolded into one.
#[test]
fn reads_byte_by_byte_and_unfolds() {
    let input = b"HTTP/1.0 200 Fine\r\nX: a  \r\n \t b\r\nConnection: close\r\n\r\n";
    let mut a = Answer::new();
    let (whole, ..) = lines(&mut a, input, false);
    assert!(a.closes());
    let mut a = Answer::new();
    let mut bytes = Vec::new();
    for b in input {
        bytes.extend(lines(&mut a, std::slice::from_ref(b), false).0);
    }
    assert_eq!(bytes, whole);
    assert_eq!(whole[1], b"X: a b\r\n");
}

/// A 407's body is read and dropped by its length or its chunks, unless
/// authenticating went wrong, and nothing past it is read.
#[test]
fn drops_a_407_s_body() {
    let head =
        |extra: &str| format!("HTTP/1.1 407 Who\r\nProxy-Authenticate: Basic\r\n{extra}\r\n");
    let mut a = Answer::new();
    let input = head("Content-Length: 3\r\n") + "abcNEXT";
    let (_, applied, used) = lines(&mut a, input.as_bytes(), false);
    assert_eq!(applied[1], Applied::Challenge);
    assert_eq!(&input[used..], "NEXT");
    assert!(a.done() && !a.chunks_read());
    let mut a = Answer::new();
    let input = head("Transfer-Encoding: chunked\r\n") + "3\r\nabc\r\n0\r\n\r\nNEXT";
    let (_, _, used) = lines(&mut a, input.as_bytes(), false);
    assert_eq!(&input[used..], "NEXT");
    assert!(a.done() && a.chunks_read());
    let mut a = Answer::new();
    let input = head("Content-Length: 3\r\n") + "abc";
    let (_, _, used) = lines(&mut a, input.as_bytes(), true);
    assert_eq!(&input[used..], "abc", "not read with a problem");
    let mut a = Answer::new();
    let (_, _, used) = lines(&mut a, head("").as_bytes(), false);
    assert_eq!(used, head("").len());
    assert!(a.done(), "no length: the connection ends it");
}

/// A 407 saying both a length and chunks is decoded as chunks, and the
/// note says so (test 1715, upstream 0613e0ec32).
#[test]
fn decodes_chunks_over_a_length() {
    let input = b"HTTP/1.1 407 Who\r\nContent-Length: 13\r\n\
                  Transfer-Encoding: chunked\r\n\r\nsome content\n";
    let mut a = Answer::new();
    let mut at = 0;
    let mut notes = Vec::new();
    let failed = loop {
        match a.read(&input[at..]) {
            Ok((used, Read::Line)) => {
                at += used;
                if a.apply().unwrap() == Applied::End {
                    notes.push(a.end_head(false, false).note);
                }
            }
            Ok((_, read)) => panic!("read {read:?} past bad chunks"),
            Err(e) => break e,
        }
    };
    assert_eq!(notes, [Some(Note::IgnoreChunked)]);
    assert_eq!(
        failed.said().map(|s| s.to_string()).as_deref(),
        Some("chunk hex-length char not a hex digit: 0x73")
    );
}

/// A dropped chunked body's starts, bytes and trailers are given out as
/// they are read, a byte at a time, but raw no trailers; an LF that ends
/// a trailer alone is looked at, then read next.
#[test]
fn a_dropped_body_s_chunks_and_trailers_are_given_out() {
    let read = |raw: bool| {
        let input = b"HTTP/1.1 407 Who\r\nTransfer-Encoding: chunked\r\n\r\n\
                      2;x\r\nok\r\n0\r\nA: b\r\nC: d\n\r\nafter";
        let mut a = Answer::new();
        let (mut at, mut got) = (0, Vec::new());
        loop {
            let (used, read) = a.read(&input[at..]).unwrap();
            at += used;
            match read {
                Read::Line => {
                    if a.apply().unwrap() == Applied::End {
                        let _ended = a.end_head(false, raw);
                    }
                }
                Read::Trailer => {
                    got.push(format!("{:?}", String::from_utf8_lossy(a.trailer())));
                    got.push(format!("{:?} {}", char::from(input[at]), a.looked_ahead()));
                }
                Read::Done => break,
                read => got.push(format!("{read:?}")),
            }
        }
        assert!(a.chunks_read() && a.done());
        assert_eq!(&input[at..], b"after");
        got
    };
    let chunks = ["ChunkStart(2)", "Dropped(1)", "Dropped(0)"];
    assert_eq!(read(true), chunks);
    let trailers = [
        r#""A: b\r\n""#,
        r"'\n' false",
        r#""C: d\r\n""#,
        r"'\n' true",
    ];
    assert_eq!(read(false), [&chunks[..], &trailers[..]].concat());
}

/// The head of `input`, applied: the notes at its end, and whether the
/// connection then closes.
fn head(input: &[u8]) -> (Option<Note>, bool) {
    let mut a = Answer::new();
    let mut at = 0;
    loop {
        let (used, read) = a.read(&input[at..]).unwrap();
        at += used;
        assert!(matches!(read, Read::Line), "{read:?}");
        if a.apply().unwrap() == Applied::End {
            let note = a.end_head(false, false).note;
            return (note, a.closes());
        }
    }
}

/// A `Transfer-Encoding` alone frames the body: a length said before or
/// after it is not read, not even to refuse it; an encoding that does not
/// end in chunks ends the body as the connection closes, which is then
/// not asked again over, whatever the code (`on_resp_header`,
/// `single_header`, test 2824).
#[test]
fn an_encoding_frames_the_body_alone() {
    let cases: [(&[u8], Option<Note>, bool); 5] = [
        (
            b"HTTP/1.1 407 Who\r\nTransfer-Encoding: chunked\r\nContent-Length: 13\r\n\r\n",
            Some(Note::IgnoreChunked),
            false,
        ),
        (
            b"HTTP/1.1 407 Who\r\nTransfer-Encoding: chunked\r\nContent-Length: x\r\n\r\n",
            Some(Note::IgnoreChunked),
            false,
        ),
        (
            b"HTTP/1.1 407 Who\r\nContent-Length: 0\r\nTransfer-Encoding: gzip\r\n\
              Transfer-Encoding: chunked\r\n\r\n",
            Some(Note::IgnoreChunked),
            false,
        ),
        (
            b"HTTP/1.1 407 Who\r\nTransfer-Encoding: identity\r\nContent-Length: 0\r\n\r\n",
            None,
            true,
        ),
        (
            b"HTTP/1.1 500 No\r\nContent-Length: 5\r\nTransfer-Encoding: gzip\r\n\r\n",
            None,
            true,
        ),
    ];
    for (input, note, closes) in cases {
        assert_eq!(head(input), (note, closes), "{}", input.escape_ascii());
    }
}

/// What C refuses, and how it says so.
#[test]
fn refuses_what_c_refuses() {
    let fails = |input: &[u8]| {
        let mut a = Answer::new();
        let mut at = 0;
        loop {
            let (used, read) = match a.read(&input[at..]) {
                Ok(read) => read,
                Err(e) => return Some(e),
            };
            at += used;
            if read != Read::Line {
                return None;
            }
            if let Err(e) = a.verify() {
                return Some(e);
            }
            match a.apply() {
                Ok(Applied::End) => {
                    let _ended = a.end_head(false, false);
                }
                Ok(_) => {}
                Err(e) => return Some(e),
            }
        }
    };
    assert_eq!(
        fails(b"HTTP/1.1 2000 OK\r\n\r\n"),
        Some(AnswerError::BadStatus)
    );
    assert_eq!(
        fails(b"HTTP/1.2 200 OK\r\n\r\n"),
        Some(AnswerError::BadStatus)
    );
    assert_eq!(
        fails(b"HTTP/1.1 20 OK\r\n\r\n"),
        Some(AnswerError::BadStatus)
    );
    assert_eq!(fails(b"\r\n"), Some(AnswerError::NoHead));
    assert_eq!(
        fails(b"HTTP/1.1 200 OK\r\nX: a\0b\r\n\r\n"),
        Some(AnswerError::BadLine(BadLine::Nul))
    );
    assert_eq!(
        fails(b"HTTP/1.1 100 Go\r\nContent-Length: 1\r\n\r\n"),
        Some(AnswerError::LengthIn1xx(100))
    );
    assert_eq!(
        fails(b"HTTP/1.1 101 Go\r\nTransfer-Encoding: chunked\r\n\r\n"),
        Some(AnswerError::EncodingIn1xx(101))
    );
    assert_eq!(
        fails(b"HTTP/1.1 407 Who\r\nContent-Length: x\r\n\r\n"),
        Some(AnswerError::BadLength)
    );
    // A header with no colon passes, as C checks it before counting.
    assert_eq!(fails(b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n"), None);
    let mut long = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    long.resize(long.len() + MAX_LINE, b'a');
    assert_eq!(fails(&long), Some(AnswerError::TooLarge));
    let said = |e: AnswerError| e.said().map(|s| s.to_string());
    assert_eq!(
        said(AnswerError::BadStatus).as_deref(),
        Some("Invalid response header")
    );
    assert_eq!(
        said(AnswerError::LengthIn1xx(100)).as_deref(),
        Some("Invalid Content-Length: in 100 response")
    );
    assert_eq!(said(AnswerError::NoHead), None);
}

/// A line read whole when the connection closes is given out.
#[test]
fn a_close_gives_out_the_line_read() {
    let mut a = Answer::new();
    assert_eq!(a.read(b"HTTP/1.1 200 OK\r\n").unwrap(), (17, Read::More));
    assert_eq!(a.closed(), Read::Line);
    assert_eq!(a.apply().unwrap(), Applied::Nothing);
    assert_eq!(a.closed(), Read::Done);
    assert!(!a.done());
}

/// What reading an answer notes, in C's words.
#[test]
fn notes_are_said_as_c() {
    for (note, want) in [
        (
            Note::IgnoringLength(200),
            "Ignoring Content-Length in CONNECT 200 response",
        ),
        (
            Note::IgnoringEncoding(99),
            "Ignoring Transfer-Encoding in CONNECT 099 response",
        ),
        (Note::IgnoreBytes(13), "Ignore 13 bytes of response-body"),
        (Note::IgnoreChunked, "Ignore chunked response-body"),
    ] {
        assert_eq!(note.to_string(), want);
    }
    let said = |e: AnswerError| e.said().map(|s| s.to_string());
    assert_eq!(said(AnswerError::BadChunks(ChunkError::Malformed)), None);
    assert_eq!(
        said(AnswerError::BadChunks(ChunkError::NotHex(b'x'))).as_deref(),
        Some("chunk hex-length char not a hex digit: 0x78")
    );
}

/// A line is held to C's buffer, a byte short of `MAX_LINE` with its
/// terminating NUL.
#[test]
fn a_line_is_held_to_c_s_buffer() {
    let answer = |line_len: usize| {
        let mut input = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        input.resize(input.len() + line_len - 5, b'a');
        input.extend_from_slice(b"\r\n\r\n");
        let mut a = Answer::new();
        let mut at = 0;
        loop {
            let (used, read) = a.read(&input[at..])?;
            at += used;
            match read {
                Read::Line if a.apply()? == Applied::End => return Ok(a.line().len()),
                Read::Line => {}
                _ => unreachable!("the head ends"),
            }
        }
    };
    assert_eq!(answer(MAX_LINE - 1), Ok(2));
    assert_eq!(answer(MAX_LINE), Err(AnswerError::TooLarge));
}

/// A first line of blanks alone that goes on folds to nothing before
/// the next part.
#[test]
fn a_blank_line_that_goes_on_folds_to_nothing() {
    let mut a = Answer::new();
    let (used, read) = a.read(b" \t \r\n x\r\n\r\n").unwrap();
    assert_eq!((used, read), (9, Read::Line));
    assert_eq!(a.line(), b" x\r\n");
}

/// Only a 2xx's length and coding are ignored; 3xx and later are read,
/// and a 407's tell what of its body is dropped. Its status is read from
/// all three digits.
#[test]
fn a_3xx_s_length_and_coding_are_read() {
    let mut a = Answer::new();
    let input = b"HTTP/1.1 300 Moved\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (_, applied, _) = lines(&mut a, input, false);
    assert_eq!(
        applied[1..],
        [Applied::Nothing, Applied::Nothing, Applied::End]
    );
    assert_eq!(a.code(), Some(300));
    let ended = |head: &str| {
        let mut a = Answer::new();
        let input = format!("HTTP/1.1 407 Who\r\n{head}\r\n");
        let mut at = 0;
        loop {
            let (used, read) = a.read(&input.as_bytes()[at..]).unwrap();
            at += used;
            assert_eq!(read, Read::Line);
            if a.apply().unwrap() == Applied::End {
                return a.end_head(false, false).note;
            }
        }
    };
    assert_eq!(ended(""), None);
    assert_eq!(
        ended("Transfer-Encoding: chunked\r\n"),
        Some(Note::IgnoreChunked)
    );
    assert_eq!(ended("Content-Length: 7\r\n"), Some(Note::IgnoreBytes(7)));
    for (line, code) in [("HTTP/1.1 299 Fine", 299), ("HTTP/1.0 417 No", 417)] {
        let mut a = Answer::new();
        let input = format!("{line}\r\n\r\n");
        lines(&mut a, input.as_bytes(), false);
        assert_eq!(a.code(), Some(code), "{line}");
    }
}

/// What reading an answer came to, as the tunnel's driver reads it.
#[derive(Debug, PartialEq, Eq)]
struct Answered {
    lines: Vec<(Vec<u8>, Applied)>,
    notes: Vec<Note>,
    /// Each start of a dropped chunk, byte of one, and trailer.
    dropped: Vec<(Read, Vec<u8>)>,
    code: Option<u16>,
    closes: bool,
    done: bool,
    chunks_read: bool,
    /// Input used when the answer ended, if it did before the input.
    ended_at: Option<usize>,
    error: Option<AnswerError>,
}

/// Read `pieces` as the tunnel does: each line checked, then applied, a
/// challenge read for the proxy; the connection closed after the last.
fn drive(pieces: &[&[u8]], asked: &PeerAsked) -> Answered {
    let mut answer = Answer::new();
    let mut challenges = Challenges::default();
    let mut got = Answered {
        lines: Vec::new(),
        notes: Vec::new(),
        dropped: Vec::new(),
        code: None,
        closes: false,
        done: false,
        chunks_read: false,
        ended_at: None,
        error: None,
    };
    let mut at = 0;
    let mut line = |answer: &mut Answer, got: &mut Answered| -> Result<(), AnswerError> {
        assert!(
            answer.line().len() < MAX_LINE,
            "a line kept past C's buffer"
        );
        answer.verify()?;
        let applied = answer.apply()?;
        match applied {
            Applied::Challenge => {
                let value = fields::header_value(answer.line()).unwrap_or(&[]);
                challenges.read(value, asked).expect("no allocation fails");
            }
            Applied::End => got
                .notes
                .extend(answer.end_head(challenges.refused(), false).note),
            Applied::Nothing | Applied::Note(_) | Applied::Traced(_) => {}
        }
        got.lines.push((answer.line().to_vec(), applied));
        Ok(())
    };
    let mut result = Ok(());
    'pieces: for piece in pieces {
        let mut piece = *piece;
        loop {
            let (used, read) = match answer.read(piece) {
                Ok(r) => r,
                Err(e) => {
                    result = Err(e);
                    break 'pieces;
                }
            };
            assert!(used <= piece.len(), "used more than given");
            at += used;
            piece = &piece[used..];
            match read {
                Read::Line => {
                    if let Err(e) = line(&mut answer, &mut got) {
                        result = Err(e);
                        break 'pieces;
                    }
                }
                Read::ChunkStart(_) | Read::Dropped(_) => got.dropped.push((read, Vec::new())),
                Read::Trailer => got.dropped.push((read, answer.trailer().to_vec())),
                Read::More => {
                    assert!(piece.is_empty() || used > 0, "no progress");
                    if piece.is_empty() {
                        break;
                    }
                }
                Read::Done => {
                    got.ended_at = Some(at);
                    break 'pieces;
                }
            }
        }
    }
    if result.is_ok() && got.ended_at.is_none() && answer.closed() == Read::Line {
        result = line(&mut answer, &mut got);
    }
    got.error = result.err();
    got.code = answer.code();
    got.closes = answer.closes();
    got.done = answer.done();
    got.chunks_read = answer.chunks_read();
    got
}

const WORDS: &[&[u8]] = &[
    b"HTTP/1.1 ",
    b"HTTP/1.0 ",
    b"HTTP/1.1 200 OK\r\n",
    b"HTTP/1.1 407 Auth\r\n",
    b"200",
    b"407",
    b"100",
    b"301",
    b"\r\n",
    b"\n",
    b"\r",
    b" ",
    b"\t",
    b":",
    b"\0",
    b"Content-Length: ",
    b"Content-Length: 3\r\n",
    b"Content-Length: 99999999999999999999\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Connection: close\r\n",
    b"Proxy-Connection: close\r\n",
    b"Proxy-authenticate: Basic\r\n",
    b"Proxy-Authenticate: Digest nonce=\"1\"\r\n",
    b"0\r\n\r\n",
    b"5\r\nhello\r\n",
    b"abc",
];
const ANSWERS: &[&[u8]] = &[
    b"HTTP/1.1 200 Connection established\r\n\r\nafter",
    b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic\r\nContent-Length: 3\r\n\r\nabcafter",
    b"HTTP/1.0 407 Auth\r\nProxy-Authenticate: Digest nonce=\"1\"\r\n\
      Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    b"HTTP/1.1 301 Gone\r\nFolded: a\r\n b\r\n\r\n",
];

const STATUS_LINES: &[&[u8]] = &[
    b"HTTP/1.1 200 Connection established\r\n",
    b"HTTP/1.1 407 Auth\r\n",
    b"HTTP/1.0 301 Moved\r\n",
    b"HTTP/1.1 100 Continue\r\n",
];
const HEADER_LINES: &[&[u8]] = &[
    b"Content-Length: 3\r\n",
    b"Content-Length: 18446744073709551616\r\n",
    b"Content-Length:  9223372036854775808\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Connection: close\r\n",
    b"Proxy-Connection: close\r\n",
    b"Proxy-authenticate: Basic\r\n",
    b"Folded: a\r\n b\r\n",
];
const BODIES: &[&[u8]] = &[
    b"",
    b"abc",
    b"5\r\nhello\r\n0\r\n\r\n",
    b"1\nx\n0\nA: b\nC: d\r\n\n",
];

/// An answer of whole lines, each one that says something of what
/// follows, and a body: what reaches the end of the head most often.
fn whole_lines() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    use proptest::prelude::*;
    use proptest::sample::select;
    (
        select(STATUS_LINES),
        proptest::collection::vec(select(HEADER_LINES), 0..5),
        select(BODIES),
    )
        .prop_map(|(status, headers, body)| [status, &headers.concat(), b"\r\n", body].concat())
}

proptest::proptest! {
    #![proptest_config(crate::untrusted::config(256))]

    /// Any answer is read or refused as it is whole, whatever pieces it
    /// comes in, never stalls, and keeps no line past C's buffer.
    #[test]
    fn any_answer_is_read_alike_in_any_pieces(
        answer in proptest::prop_oneof![
            crate::untrusted::input(WORDS, ANSWERS, 40),
            whole_lines(),
        ],
        cuts in crate::untrusted::cuts(),
        asked in crate::auth::http::arbitrary::peer_asked(),
    ) {
        let whole = drive(&[&answer], &asked);
        let pieces = crate::untrusted::pieces(&answer, &cuts);
        proptest::prop_assert_eq!(drive(&pieces, &asked), whole);
    }
}

/// What C's filter traces of an answer (`on_resp_header`, `single_header`):
/// a close said either way, and how a head's body is framed as it ends.
#[test]
fn the_filter_s_lines_are_said() {
    use super::{HeadEnd, Traced};
    let mut a = Answer::new();
    let input = b"HTTP/1.1 407 Who\r\nConnection: close\r\nProxy-Connection: close\r\n\r\n";
    let (_, applied, _) = lines(&mut a, input, false);
    assert_eq!(
        applied[1..3],
        [
            Applied::Traced(Traced::ConnectionClose),
            Applied::Traced(Traced::ProxyConnectionClose)
        ]
    );
    let ended = |code: u16, head: &str| {
        let mut a = Answer::new();
        let input = format!("HTTP/1.1 {code} X\r\n{head}\r\n");
        let mut at = 0;
        loop {
            let (used, _) = a.read(&input.as_bytes()[at..]).unwrap();
            at += used;
            if a.apply().unwrap() == Applied::End {
                return a.end_head(false, false);
            }
        }
    };
    let end = |framed, note, unframed| HeadEnd {
        framed,
        note,
        unframed,
    };
    let chunked = "Transfer-Encoding: chunked\r\n";
    let gzip = "Transfer-Encoding: gzip\r\n";
    assert_eq!(ended(407, ""), end(None, None, true));
    assert_eq!(ended(407, "Content-Length: 0\r\n"), end(None, None, true));
    assert_eq!(
        ended(407, chunked),
        end(Some(Traced::Chunked), Some(Note::IgnoreChunked), false)
    );
    assert_eq!(
        ended(407, gzip),
        end(Some(Traced::CloseDelimited), None, true)
    );
    assert_eq!(
        ended(500, gzip),
        end(Some(Traced::CloseDelimited), None, false)
    );
    assert_eq!(ended(500, ""), end(None, None, false));
    let said = |t: Traced| t.line("CONNECT-UDP").to_string();
    assert_eq!(
        said(Traced::ConnectionClose),
        "CONNECT-UDP Connection: close"
    );
    assert_eq!(
        said(Traced::Unframed),
        "CONNECT: no content-length or chunked"
    );
}

/// The application's Proxy-Authorization lines are the route's, each where
/// the options have one now, any more after the rest: a list changed since
/// opens the tunnel with what the route says, and in the order C sends an
/// unchanged one.
#[test]
fn the_application_s_authorization_is_the_route_s() {
    let sent = |now: &[&[u8]], routed: &[&[u8]]| {
        let now = UserHeaders::new(now.iter().copied()).unwrap();
        let routed = UserHeaders::new(routed.iter().copied()).unwrap();
        let own = OwnProxyAuth::of(ProxyHeaders::testing(&routed)).unwrap();
        let mut out = Vec::new();
        ConnectRequest {
            authority: b"o:80",
            http10: false,
            proxy_authorization: None,
            user_agent: None,
            headers: ProxyHeaders::testing(&now),
            own_authorization: own.as_ref(),
            trusted: None,
            udp: None,
        }
        .render(&mut out)
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        let lines = out.split("\r\n").skip(3).filter(|l| !l.is_empty());
        lines.collect::<Vec<_>>().join("|")
    };
    let a: &[u8] = b"Proxy-Authorization: a";
    let b: &[u8] = b"proxy-authorization : b";
    let (x, y): (&[u8], &[u8]) = (b"X: 1", b"Y: 2");
    let all = [x, a, y, b];
    assert_eq!(
        sent(&all, &all),
        "X: 1|Proxy-Authorization: a|Y: 2|proxy-authorization: b"
    );
    assert_eq!(
        sent(&[x, b, y], &[a, x]),
        "X: 1|Proxy-Authorization: a|Y: 2"
    );
    assert_eq!(sent(&[x, a, y], &[x]), "X: 1|Y: 2");
    assert_eq!(sent(&[x], &[a]), "X: 1|Proxy-Authorization: a");
}
