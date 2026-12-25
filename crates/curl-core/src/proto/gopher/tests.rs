use super::*;
use crate::conn::io::Conversation;
use crate::proto::raw::wire::{against, serving};

fn selector(path: &str, query: Option<&str>) -> Result<Vec<u8>, Refused> {
    selector_of(path.as_bytes(), query.map(str::as_bytes))
}

/// The selector is the path past its slash and item type, with the query
/// after a `?`, decoded; `/` and `/1` ask for none.
#[test]
fn the_selector_is_the_path_past_its_type() {
    assert_eq!(selector("/", None), Ok(b"".to_vec()));
    assert_eq!(selector("/1", None), Ok(b"".to_vec()));
    assert_eq!(selector("/1/foo", None), Ok(b"/foo".to_vec()));
    assert_eq!(selector("/7/s", Some("q")), Ok(b"/s?q".to_vec()));
    assert_eq!(selector("/", Some("q")), Ok(b"q".to_vec()));
    assert_eq!(selector("/1", Some("")), Ok(b"?".to_vec()));
    assert_eq!(selector("/0a%20b%09c", None), Ok(b"a b\tc".to_vec()));
}

/// A zero byte, CR or LF decoded into the selector refuses it.
#[test]
fn a_zero_cr_or_lf_is_refused() {
    assert_eq!(selector("/0a%00", None), Err(Refused::Malformed));
    assert_eq!(selector("/0a%0d", None), Err(Refused::LineEnd));
    assert_eq!(selector("/0a", Some("%0a")), Err(Refused::LineEnd));
}

const MENU: &[u8] = b"iMenu results\t\terror.host\t1\r\n.\r\n";

/// The answer's end goes through the writers.
#[test]
fn a_menu_ends_through_the_writers() {
    let talk = Conversation::new(MENU, true).per_send();
    crate::proto::raw::wire::ends_through_the_writers(&talk, "gopher://127.0.0.1:PORT/1/x");
}

/// The selector goes with a CRLF; the application has it, and the CRLF,
/// as header bytes, and the answer to the server's close as the body.
#[test]
fn a_menu_is_read_to_the_close() {
    let talk = Conversation::new(MENU, true).per_send();
    let (said, ran) = against(talk, "gopher://127.0.0.1:PORT/1/1200", |_| {});
    assert_eq!(ran.result, Some(Ok(())), "{}", ran.text);
    assert_eq!(said, b"/1200\r\n");
    assert_eq!(ran.headers, b"/1200\r\n");
    assert_eq!(ran.body, MENU);
    // Not kept for the headers API: C collects HTTP's only.
    assert!(!ran.stored_headers);
}

/// An empty selector is a lone CRLF; only that CRLF is a header.
#[test]
fn the_root_sends_a_lone_crlf() {
    let talk = Conversation::new(MENU, true).per_send();
    let (said, ran) = against(talk, "gopher://127.0.0.1:PORT/", |_| {});
    assert_eq!(ran.result, Some(Ok(())), "{}", ran.text);
    assert_eq!(said, b"\r\n");
    assert_eq!(ran.headers, b"\r\n");
}

/// A selector the connection takes a piece at a time goes whole, each
/// piece of it a header as it goes, the CRLF after.
#[test]
fn a_selector_taken_in_pieces_is_sent_whole() {
    let three = std::num::NonZeroUsize::new(3).unwrap();
    let talk = Conversation::new(MENU, true)
        .per_send()
        .stalling_sends_after(1, 2)
        .taking(three);
    let (said, ran) = against(talk, "gopher://127.0.0.1:PORT/0/a/long/selector", |_| {});
    assert_eq!(ran.result, Some(Ok(())), "{}", ran.text);
    assert_eq!(said, b"/a/long/selector\r\n");
    assert_eq!(ran.headers, b"/a/long/selector\r\n");
    assert_eq!(ran.body, MENU);
}

/// A CR or LF in the selector fails as C fails it, nothing sent.
#[test]
fn a_line_end_in_the_selector_fails_the_transfer() {
    let talk = Conversation::new(MENU, true).per_send();
    let (said, ran) = against(talk, "gopher://127.0.0.1:PORT/0a%0d%0aRSET", |_| {});
    assert_eq!(ran.result, Some(Err(ErrorKind::UrlMalformat)));
    assert!(
        ran.text
            .contains("Bad gopher selector, CR or LF not allowed\n"),
        "{}",
        ran.text
    );
    assert!(said.is_empty());
}

proptest::proptest! {
    #![proptest_config(crate::untrusted::config(512))]

    /// Any path and query make a selector or are refused.
    #[test]
    fn any_url_makes_a_selector_or_is_refused(
        path in crate::untrusted::soup(&[b"/", b"%", b"%0d", b"%00", b"1", b"?"], 10),
        query in proptest::option::of(crate::untrusted::soup(&[b"%0a", b"%", b"x"], 6)),
    ) {
        let _ = selector_of(&path, query.as_deref());
    }
}

/// Over TLS, Gopher's handler and MQTT's have a `connecting` of their
/// own, found done at once: C passes through PROTOCONNECTING (the C
/// build's traces of tests 1272 and 1640). In the clear they have none.
#[test]
fn over_tls_the_connect_takes_a_step_more() {
    let states = crate::proto::raw::wire::states;
    let through = [
        "[PROTOCONNECT] -> [PROTOCONNECTING], err=0",
        "[PROTOCONNECTING] -> [DO], err=0",
    ];
    // A CONNACK, and the server's close.
    let connack = b"\x20\x02\0\0";
    for (answer, scheme) in [(MENU, "gopher"), (&connack[..], "mqtt")] {
        let url = |s: &str| format!("{scheme}{s}://127.0.0.1:PORT/1/x");
        let over = states(answer, &url("s"), true);
        assert!(over.windows(2).any(|w| w == through), "{over:?}");
        let clear = states(answer, &url(""), false);
        let straight = clear.iter().any(|s| s == "[PROTOCONNECT] -> [DO], err=0");
        assert!(straight, "{clear:?}");
    }
}

/// Without a TLS library, `gophers:` is a scheme the build leaves out,
/// nothing sent.
#[test]
fn gophers_needs_a_tls_library() {
    let talk = Conversation::replies(&[], false);
    let (said, ran) = against(talk, "gophers://127.0.0.1:PORT/x", |_| {});
    assert_eq!(
        ran.result,
        Some(Err(crate::error::ErrorKind::UnsupportedProtocol)),
        "{}",
        ran.text
    );
    assert!(said.is_empty());
}

/// A paused writer holds the answer until it is taken.
#[test]
fn a_paused_answer_is_held_until_taken() {
    let talk = Conversation::new(b"iline\r\n.\r\n", true).per_send();
    let took = crate::proto::raw::wire::paused_then_taken(&talk, "gopher://127.0.0.1:PORT/1/x");
    assert_eq!(took, b"iline\r\n.\r\n");
}

/// While the request goes, the transfer waits for room to send it; then
/// for the answer.
#[test]
fn the_request_waits_for_room_then_for_the_answer() {
    use crate::conn::io::Events;
    use crate::multi::NoEvents;
    use crate::proto::raw::wire::{added, waits};
    for stalled in [true, false] {
        let mut talk = Conversation::new(b"", false).per_send();
        if stalled {
            talk = talk.stalling_sends_after(0, 1000);
        }
        let mut m = serving(&[&talk]);
        added(&mut m, "gopher://127.0.0.1:PORT/1/x", |_| {});
        for _ in 0..5 {
            m.perform(&mut NoEvents).unwrap();
        }
        let want = if stalled { Events::OUT } else { Events::IN };
        assert_eq!(waits(&mut m), [want], "stalled {stalled}");
    }
}

/// A URL without a port goes to the scheme's.
#[test]
fn a_url_without_a_port_goes_to_the_scheme_s() {
    let talk = Conversation::new(b"", true).per_send();
    let (said, ran) = against(talk, "gopher://127.0.0.1/1/x", |_| {});
    assert_eq!(
        ran.result,
        Some(Err(ErrorKind::CouldntConnect)),
        "{}",
        ran.text
    );
    assert!(said.is_empty());
    assert!(ran.text.contains("port 70"), "{}", ran.text);
}
