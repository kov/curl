//! A test library that frames HTTP/2 as lines a test can write and read:
//! no binary framing, no windows, but streams, their fields, bodies, ends,
//! resets and a GOAWAY, read over any split of the input.
//!
//! The client sends, and the server is written as, these frames:
//!
//! - `S\n`: SETTINGS; the client's with its settings, `S MCS=100;...\n`,
//!   the server's with its limit on streams open at once, `S <n>\n`, and
//!   the window each stream of the client's starts with, `S <n> <w>\n`.
//!   Until a server says one, the client's streams send unlimited; once
//!   it has, a stream sends no more DATA than its window, which the
//!   server's `U <id> <n>\n` opens by `<n>`, and which reads as nothing
//!   once shut, as nghttp2's does.
//! - `H <id> <end>\n` then `name: value\n` per field and `\n`: a header
//!   block; `<end>` is 1 if it ends the stream.
//! - `D <id> <len> <end>\n` then `<len>` bytes: DATA.
//! - `R <id> <code>\n`: RST_STREAM.
//! - `G <last> <code>\n`: GOAWAY.
//! - `U <id>\n`: WINDOW_UPDATE; the client's says by how much,
//!   `U <id> <n>\n`. Each stream's receive window starts at 64 KiB, and
//!   the server is not held to it; as with nghttp2, a closed stream's
//!   window is no one's, and an update queued for it is not sent. What
//!   the client says it used of a stream's data goes as an update once it
//!   comes to half the stream's window, as nghttp2 sends it without
//!   automatic updates; a window shut to nothing gets none.
//! - `P\n`: PING.
//! - `PP <id> <promised>\n` then `name: value\n` per field and `\n`: a
//!   PUSH_PROMISE on stream `<id>`, which the client cannot have closed.
//!
//! A client's header block longer than 64 KiB is not sent, its stream
//! closed refused, as nghttp2 refuses one over its limit.
//!
//! A server's lines that are no frames:
//!
//! - `XW <id>\n`: the next setting of stream `<id>`'s receive window
//!   fails, as nghttp2's fails out of memory.
//! - `XWI <id>\n`: the next setting of stream `<id>`'s receive window
//!   fails without ending the session, as nghttp2's refuses an invalid
//!   argument.
//! - `XF\n`: from here on, a header block's fields are told as their
//!   lines come, before the block's end has, as nghttp2 tells the fields
//!   of a block split across reads (a HEADERS frame and its CONTINUATION,
//!   or one frame cut by the transport). Until then a block is told only
//!   once it is whole, its fields and its end in the same read.
//! - `XE\n`: a frame that breaks the protocol, for which the session says
//!   GOAWAY of itself and, once that went, wants nothing more, as
//!   nghttp2's `nghttp2_session_terminate_session` has it.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    clippy::unwrap_used,
    clippy::string_slice
)]

use std::collections::VecDeque;
use std::fmt::Write as _;

use curl_alloc::OutOfMemory;

use super::{
    BodyRead, DataWindow, Event, Frame, FrameError, FrameKind, H2Error, Heard, Hears, Http2,
    Session, Setting, StreamId, Streams, Took, Wants,
};

/// The longest header block nghttp2 sends by default
/// (`NGHTTP2_DEFAULT_MAX_SEND_HEADER_BLOCK_LENGTH`), here the frame's
/// lines.
const MAX_SEND_HEADER_BLOCK: usize = 65536;

/// Run `f`, the fake's own bookkeeping, untracked: a library's memory is
/// its own, not the core's to account for, and the torture tests refuse
/// only the core's.
fn own<R>(f: impl FnOnce() -> R) -> R {
    curl_alloc::track::untracked(f)
}

/// How often this thread's sessions were asked to do what a test counts:
/// to send, to resume a stream, for a send window, the stream's or the
/// connection's, and for a receive window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Calls {
    pub send: usize,
    pub resume: usize,
    pub send_windows: usize,
    pub recv_windows: usize,
}

thread_local! {
    static CALLS: std::cell::Cell<Calls> = const {
        std::cell::Cell::new(Calls {
            send: 0,
            resume: 0,
            send_windows: 0,
            recv_windows: 0,
        })
    };
}

/// The calls this thread's sessions were asked so far.
pub fn calls() -> Calls {
    CALLS.with(std::cell::Cell::get)
}

fn count(f: impl FnOnce(&mut Calls)) {
    CALLS.with(|c| {
        let mut calls = c.get();
        f(&mut calls);
        c.set(calls);
    });
}

/// The window of a DATA frame told before it is read.
fn no_window() -> (i32, i32) {
    (0, 0)
}

/// The fake library.
#[derive(Debug, Default)]
pub struct FakeH2;

impl Http2 for FakeH2 {
    fn client(&self) -> Result<Box<dyn Session>, OutOfMemory> {
        Ok(own(|| Box::new(FakeSession::default())))
    }

    fn error_text(&self, code: H2Error) -> &'static str {
        match code.0 {
            0 => "NO_ERROR",
            1 => "PROTOCOL_ERROR",
            2 => "INTERNAL_ERROR",
            5 => "STREAM_CLOSED",
            7 => "REFUSED_STREAM",
            8 => "CANCEL",
            _ => "unknown",
        }
    }

    fn settings_payload(&self, settings: &[Setting], out: &mut [u8]) -> Result<usize, FrameError> {
        let text = own(|| settings_text(settings));
        let n = text.len();
        out.get_mut(..n)
            .ok_or(FrameError {
                code: -501,
                text: "Insufficient buffer size given to function",
                fatal: false,
            })?
            .copy_from_slice(text.as_bytes());
        Ok(n)
    }
}

fn settings_text(settings: &[Setting]) -> String {
    let mut text = String::new();
    for s in settings {
        match s {
            Setting::MaxConcurrentStreams(n) => write!(text, "MCS={n};"),
            Setting::InitialWindowSize(n) => write!(text, "IWS={n};"),
            Setting::EnablePush(b) => write!(text, "EP={};", u8::from(*b)),
        }
        .unwrap();
    }
    text
}

/// A block of fields, ending at an empty line: the fields, and how far
/// the block goes; none until it is whole.
fn block(rest: &[u8]) -> Option<(Vec<&[u8]>, usize)> {
    let mut fields = Vec::new();
    let mut at = 0;
    loop {
        let e = rest[at..].iter().position(|&b| b == b'\n')?;
        let field = &rest[at..at + e];
        at += e + 1;
        if field.is_empty() {
            return Some((fields, at));
        }
        fields.push(field);
    }
}

/// The whole lines of a block not yet whole: the fields come so far.
fn whole_lines(rest: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = rest.split(|&b| b == b'\n').collect();
    // What follows the last line's end is a line still coming.
    lines.pop();
    lines
}

/// A field's name and value; a pseudo-header's name starts with its colon.
fn split_field(field: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = field.iter().position(|&b| b == b':')?;
    let colon = if colon == 0 {
        1 + field[1..].iter().position(|&b| b == b':')?
    } else {
        colon
    };
    let value = &field[colon + 1..];
    Some((&field[..colon], value.strip_prefix(b" ").unwrap_or(value)))
}

/// A stream's state, as the client sees it.
#[derive(Debug, Default)]
struct Stream {
    /// The client's side is done: its last frame went.
    local_end: bool,
    /// The server's side is done.
    remote_end: bool,
    /// Its body waits to be resumed.
    deferred: bool,
    /// It has a body to read.
    body: bool,
    closed: bool,
    /// The client reset it, which has not gone: what comes on it is
    /// ignored, and another reset is not queued
    /// (`NGHTTP2_STREAM_CLOSING`).
    closing: bool,
    /// Its receive window, less 64 KiB, its start.
    window: i32,
    /// What the client used of its data and did not tell the peer yet.
    consumed: i32,
    /// The next setting of its receive window fails, ending the session
    /// if `fatal`.
    window_fails: Option<bool>,
    /// What the server sent on it since the client last opened its
    /// window by as much (`effective_recv_data_length`).
    received: i32,
    /// The DATA bytes the client sent on it.
    sent: i64,
    /// What the server's updates opened its send window by.
    granted: i64,
}

/// Each stream's receive window as it opens.
const STREAM_WINDOW: i32 = 64 * 1024;

/// A fake session.
#[derive(Debug, Default)]
pub struct FakeSession {
    next: i32,
    streams: Vec<(i32, Stream)>,
    /// Frames queued to go, before any body.
    queued: VecDeque<Vec<u8>>,
    /// Input not yet a whole frame.
    input: Vec<u8>,
    goaway: bool,
    /// It ended itself, for a frame that broke the protocol (`XE`).
    terminated: bool,
    /// Streams the client reset, told closed as their RST_STREAM goes.
    resets: Vec<(i32, H2Error)>,
    /// The server's limit on streams open at once, as its `S <n>` said.
    max_concurrent: Option<u32>,
    /// The connection's receive window, as set, less what came since.
    local_window: i32,
    /// The debug data of the GOAWAY the client queued.
    goaway_debug: Vec<u8>,
    /// A frame the connection took only some of, given again first.
    unsent: Option<Unsent>,
    /// The send window each stream starts with, once the server said one.
    send_window: Option<i64>,
    /// A header block's fields are told as their lines come (`XF`).
    fields_as_they_come: bool,
    /// The fields already told of the header block at the front of the
    /// input, not yet whole.
    fields_told: usize,
}

/// A frame the connection took only some of: from `at` on, and the
/// stream it ends, a last DATA's.
#[derive(Debug)]
struct Unsent {
    frame: Vec<u8>,
    at: usize,
    ends: Option<i32>,
}

/// A frame of the fake's, as the trace describes it: its length the
/// bytes after its line, or what nghttp2's would carry where the fake
/// carries none.
fn described<'a>(frame: &[u8], goaway_debug: &'a [u8]) -> Frame<'a> {
    let nl = frame
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(frame.len());
    let line = std::str::from_utf8(&frame[..nl]).unwrap_or_default();
    // A frame's line has a few words: kept in place, so that describing
    // it allocates nothing, as the real library's description does not.
    let mut words = [""; 8];
    for (slot, word) in words.iter_mut().zip(line.split(' ')) {
        *slot = word;
    }
    let num = |i: usize| -> i64 { words.get(i).and_then(|w| w.parse().ok()).unwrap_or(0) };
    let rest = frame.len().saturating_sub(nl + 1);
    let end = |i: usize| if num(i) == 1 { 0x01 } else { 0 };
    let (stream, length, flags, kind) = match words[0] {
        "S" => {
            let settings = line.matches(';').count();
            (0, 6 * settings, 0, FrameKind::Settings)
        }
        "H" => (num(1), rest, 0x04 | end(2), FrameKind::Headers),
        "D" => (
            num(1),
            usize::try_from(num(2)).unwrap_or(0),
            end(3),
            FrameKind::Data {
                padlen: 0,
                window: DataWindow::new(&no_window),
            },
        ),
        "R" => (
            num(1),
            4,
            0,
            FrameKind::RstStream {
                error: H2Error(u32::try_from(num(2)).unwrap_or(0)),
            },
        ),
        "G" => (
            0,
            8 + goaway_debug.len(),
            0,
            FrameKind::GoAway {
                last_stream: StreamId(i32::try_from(num(1)).unwrap_or(0)),
                error: H2Error(u32::try_from(num(2)).unwrap_or(0)),
                debug: goaway_debug,
            },
        ),
        "U" => (
            num(1),
            4,
            0,
            FrameKind::WindowUpdate {
                increment: i32::try_from(num(2)).unwrap_or(0),
            },
        ),
        "P" => (0, 8, 0, FrameKind::Ping),
        "PP" => (num(1), rest + 4, 0x04, FrameKind::PushPromise),
        _ => (0, frame.len(), 0, FrameKind::Other(0xff)),
    };
    Frame {
        stream: StreamId(i32::try_from(stream).unwrap_or(0)),
        length,
        flags,
        kind,
    }
}

impl FakeSession {
    /// Give `out` what is left of `frame` from `at`, until it took all of
    /// it, told sent and ending the stream `ends` if any, as nghttp2 tells
    /// a frame once its send callback took it whole; or until it blocks,
    /// what is left kept to be given first next time. Whether all went.
    fn offer(
        &mut self,
        frame: Vec<u8>,
        mut at: usize,
        ends: Option<i32>,
        out: &mut dyn FnMut(&[u8]) -> Took,
        events: &mut dyn FnMut(Event<'_>) -> Heard,
    ) -> Result<bool, FrameError> {
        while at < frame.len() {
            match out(&frame[at..]) {
                Took::Bytes(n) => at += n.get(),
                Took::Blocked => {
                    self.unsent = Some(Unsent { frame, at, ends });
                    return Ok(false);
                }
                Took::Failed => {
                    return Err(FrameError {
                        code: -902,
                        text: "The user callback function failed",
                        fatal: true,
                    });
                }
            }
        }
        events(Event::Sent(described(&frame, &self.goaway_debug)));
        if let Some(id) = ends {
            self.stream(id).unwrap().local_end = true;
            if let Some(closed) = self.maybe_close(id) {
                events(closed);
            }
        }
        Ok(true)
    }

    /// What `s` may send, as the server's windows say.
    fn send_room(&self, s: &Stream) -> i64 {
        self.send_window
            .map_or(i64::from(i32::MAX), |w| (w + s.granted - s.sent).max(0))
    }

    fn stream(&mut self, id: i32) -> Option<&mut Stream> {
        self.streams
            .iter_mut()
            .find(|(i, _)| *i == id)
            .map(|(_, s)| s)
    }

    /// `id`, while it is open.
    fn open(&mut self, id: i32) -> Option<&mut Stream> {
        self.stream(id).filter(|s| !s.closed)
    }

    /// Whether `frame` is a WINDOW_UPDATE for a stream since closed.
    fn stale_update(&mut self, frame: &[u8]) -> bool {
        let Some(rest) = frame.strip_prefix(b"U ") else {
            return false;
        };
        let id = rest.split(|&b| b == b' ').next().unwrap_or_default();
        let id: i32 = std::str::from_utf8(id).unwrap().parse().unwrap();
        id != 0 && self.open(id).is_none()
    }

    /// Close `id` if both its sides are done: what to tell of it then.
    fn maybe_close(&mut self, id: i32) -> Option<Event<'static>> {
        let s = self.stream(id)?;
        if s.local_end && s.remote_end && !s.closed {
            s.closed = true;
            return Some(Event::Closed {
                stream: StreamId(id),
                error: H2Error::NO_ERROR,
            });
        }
        None
    }

    /// One whole frame from the front of the input, read and told: how
    /// many bytes it was, or none if it is not all there.
    fn frame(&mut self, events: &mut Hears<'_>) -> Result<Option<usize>, FrameError> {
        let input = std::mem::take(&mut self.input);
        let r = self.frame_of(&input, events);
        self.input = input;
        r
    }

    fn frame_of(
        &mut self,
        input: &[u8],
        events: &mut Hears<'_>,
    ) -> Result<Option<usize>, FrameError> {
        let bad = FrameError {
            code: -505,
            text: "Received bad client magic byte string",
            fatal: true,
        };
        let failed = FrameError {
            code: -902,
            text: "The user callback function failed",
            fatal: true,
        };
        let Some(nl) = input.iter().position(|&b| b == b'\n') else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&input[..nl]).map_err(|_| bad)?;
        // The line's first words, on the stack: a frame read allocates
        // nothing of the fake's own, so that a budget counts the core's.
        let mut words = [""; 8];
        let mut count = 0;
        for (slot, word) in words.iter_mut().zip(line.split(' ')) {
            *slot = word;
            count += 1;
        }
        let words = &words[..count];
        let num = |i: usize| -> Result<i64, FrameError> {
            words.get(i).and_then(|w| w.parse().ok()).ok_or(bad)
        };
        let check = |h: Heard| {
            if h == Heard::Failed {
                Err(failed)
            } else {
                Ok(())
            }
        };
        match words[0] {
            "S" => {
                if words.len() > 1 {
                    self.max_concurrent = Some(u32::try_from(num(1)?).map_err(|_| bad)?);
                }
                if words.len() > 2 {
                    self.send_window = Some(num(2)?);
                }
                // The server's settings say six bytes a setting.
                let frame = Frame {
                    stream: StreamId(0),
                    length: 6 * (words.len() - 1),
                    flags: 0,
                    kind: FrameKind::Settings,
                };
                check(events(self, Event::Received(frame)))?;
                let max_concurrent = self.max_concurrent.unwrap_or(u32::MAX);
                check(events(
                    self,
                    Event::Settings {
                        max_concurrent,
                        enable_push: true,
                    },
                ))?;
                Ok(Some(nl + 1))
            }
            "P" => {
                check(events(self, Event::Received(described(&input[..nl], &[]))))?;
                Ok(Some(nl + 1))
            }
            "XE" => {
                self.goaway(H2Error::PROTOCOL_ERROR, b"")?;
                self.terminated = true;
                Ok(Some(nl + 1))
            }
            "XF" => {
                self.fields_as_they_come = true;
                Ok(Some(nl + 1))
            }
            "XW" | "XWI" => {
                let id = num(1)? as i32;
                let fatal = words[0] == "XW";
                if let Some(s) = self.stream(id) {
                    s.window_fails = Some(fatal);
                }
                Ok(Some(nl + 1))
            }
            "U" => {
                let id = num(1)? as i32;
                if words.len() > 2
                    && let Some(s) = self.stream(id)
                {
                    s.granted += num(2)?;
                }
                check(events(self, Event::Received(described(&input[..nl], &[]))))?;
                // Stream 0's is the connection's.
                check(events(
                    self,
                    Event::WindowUpdate {
                        stream: Some(StreamId(id)).filter(|s| s.0 != 0),
                    },
                ))?;
                Ok(Some(nl + 1))
            }
            "PP" => {
                let id = num(1)? as i32;
                let promised = num(2)? as i32;
                let Some((fields, at)) = own(|| block(&input[nl + 1..])) else {
                    return Ok(None);
                };
                for field in fields {
                    let (name, value) = split_field(field).ok_or(bad)?;
                    check(events(
                        self,
                        Event::PushField {
                            stream: StreamId(id),
                            name,
                            value,
                        },
                    ))?;
                }
                let frame = described(&input[..nl + 1 + at], &[]);
                check(events(self, Event::Received(frame)))?;
                // The client sends nothing on a pushed stream.
                own(|| {
                    self.streams.push((
                        promised,
                        Stream {
                            local_end: true,
                            ..Stream::default()
                        },
                    ));
                });
                check(events(
                    self,
                    Event::Promised {
                        stream: StreamId(id),
                        promised: StreamId(promised),
                    },
                ))?;
                Ok(Some(nl + 1 + at))
            }
            "H" => {
                let id = num(1)? as i32;
                let end = num(2)? == 1;
                let Some((fields, at)) = own(|| block(&input[nl + 1..])) else {
                    if self.fields_as_they_come {
                        let lines = own(|| whole_lines(&input[nl + 1..]));
                        for field in &lines[self.fields_told..] {
                            let (name, value) = split_field(field).ok_or(bad)?;
                            check(events(
                                self,
                                Event::Header {
                                    stream: StreamId(id),
                                    name,
                                    value,
                                },
                            ))?;
                        }
                        self.fields_told = lines.len();
                    }
                    return Ok(None);
                };
                // Nor is what comes after the server ended it.
                if self.stream(id).is_some_and(|s| s.closing || s.remote_end) {
                    return Ok(Some(nl + 1 + at));
                }
                for field in &fields[std::mem::take(&mut self.fields_told)..] {
                    let (name, value) = split_field(field).ok_or(bad)?;
                    check(events(
                        self,
                        Event::Header {
                            stream: StreamId(id),
                            name,
                            value,
                        },
                    ))?;
                }
                let frame = described(&input[..nl + 1 + at], &[]);
                check(events(self, Event::Received(frame)))?;
                check(events(
                    self,
                    Event::HeadersDone {
                        stream: StreamId(id),
                        end_stream: end,
                    },
                ))?;
                if end && let Some(s) = self.stream(id) {
                    s.remote_end = true;
                }
                if let Some(closed) = self.maybe_close(id) {
                    check(events(self, closed))?;
                }
                Ok(Some(nl + 1 + at))
            }
            "D" => {
                let id = num(1)? as i32;
                let len = num(2)? as usize;
                let end = num(3)? == 1;
                let Some(bytes) = input.get(nl + 1..nl + 1 + len) else {
                    return Ok(None);
                };
                // Nor is what comes after the server ended it.
                if self.stream(id).is_some_and(|s| s.closing || s.remote_end) {
                    return Ok(Some(nl + 1 + len));
                }
                if !bytes.is_empty() {
                    if let Some(s) = self.stream(id) {
                        s.received += i32::try_from(len).expect("a frame fits a window");
                    }
                    self.local_window -= i32::try_from(len).expect("a frame fits a window");
                    check(events(
                        self,
                        Event::Data {
                            stream: StreamId(id),
                            bytes,
                        },
                    ))?;
                }
                let mut frame = described(&input[..nl], &[]);
                let window = (
                    self.stream_recv_length(StreamId(id)),
                    self.stream_window(StreamId(id)),
                );
                let ask = move || window;
                frame.kind = FrameKind::Data {
                    padlen: 0,
                    window: DataWindow::new(&ask),
                };
                check(events(self, Event::Received(frame)))?;
                if end {
                    check(events(
                        self,
                        Event::DataEnd {
                            stream: StreamId(id),
                        },
                    ))?;
                    if let Some(s) = self.stream(id) {
                        s.remote_end = true;
                    }
                    if let Some(closed) = self.maybe_close(id) {
                        check(events(self, closed))?;
                    }
                }
                Ok(Some(nl + 1 + len))
            }
            "R" => {
                let id = num(1)? as i32;
                let code = num(2)? as u32;
                check(events(self, Event::Received(described(&input[..nl], &[]))))?;
                check(events(
                    self,
                    Event::Reset {
                        stream: StreamId(id),
                        error: H2Error(code),
                    },
                ))?;
                if let Some(s) = self.stream(id)
                    && !s.closed
                {
                    s.closed = true;
                    check(events(
                        self,
                        Event::Closed {
                            stream: StreamId(id),
                            error: H2Error(code),
                        },
                    ))?;
                }
                Ok(Some(nl + 1))
            }
            "G" => {
                let last = num(1)? as i32;
                let code = num(2)? as u32;
                self.goaway = true;
                check(events(self, Event::Received(described(&input[..nl], &[]))))?;
                check(events(
                    self,
                    Event::GoAway {
                        last_stream: StreamId(last),
                        error: H2Error(code),
                    },
                ))?;
                let refused: Vec<i32> = own(|| {
                    self.streams
                        .iter()
                        .filter(|(i, s)| *i > last && !s.closed)
                        .map(|(i, _)| *i)
                        .collect()
                });
                for id in refused {
                    self.stream(id).unwrap().closed = true;
                    check(events(
                        self,
                        Event::Closed {
                            stream: StreamId(id),
                            error: super::H2Error::REFUSED_STREAM,
                        },
                    ))?;
                }
                Ok(Some(nl + 1))
            }
            _ => Err(bad),
        }
    }
}

impl Streams for FakeSession {
    fn set_stream_window(&mut self, stream: StreamId, size: i32) -> Result<(), FrameError> {
        let Some(s) = self.open(stream.0) else {
            return Ok(());
        };
        match s.window_fails.take() {
            Some(true) => {
                return Err(FrameError {
                    code: -901,
                    text: "Out of memory",
                    fatal: true,
                });
            }
            Some(false) => {
                return Err(FrameError {
                    code: -501,
                    text: "Invalid argument",
                    fatal: false,
                });
            }
            None => {}
        }
        // Growing it, nghttp2 tells the peer by how much itself.
        let by = size - STREAM_WINDOW - s.window;
        s.window = size - STREAM_WINDOW;
        if by > 0 {
            let id = stream.0;
            own(|| self.queued.push_back(format!("U {id} {by}\n").into_bytes()));
        }
        Ok(())
    }

    fn stream_window(&self, stream: StreamId) -> i32 {
        count(|c| c.recv_windows += 1);
        self.streams
            .iter()
            .find(|(i, s)| *i == stream.0 && !s.closed)
            .map_or(-1, |(_, s)| s.window + STREAM_WINDOW)
    }

    fn consume(&mut self, stream: StreamId, n: usize) -> Result<(), FrameError> {
        let id = stream.0;
        let Some(s) = self.open(id) else {
            return Ok(());
        };
        s.consumed += i32::try_from(n).expect("a read fits a window");
        let window = s.window + STREAM_WINDOW;
        if window > 0 && s.consumed >= window / 2 {
            let by = std::mem::take(&mut s.consumed);
            s.received -= by;
            own(|| self.queued.push_back(format!("U {id} {by}\n").into_bytes()));
        }
        Ok(())
    }

    fn resume(&mut self, stream: StreamId) -> Result<(), FrameError> {
        count(|c| c.resume += 1);
        if let Some(s) = self.stream(stream.0) {
            s.deferred = false;
        }
        Ok(())
    }

    fn reset(&mut self, stream: StreamId, error: H2Error) -> Result<(), FrameError> {
        let id = stream.0;
        // One already closed is not sent, as nghttp2 drops it.
        if self.stream(id).is_some_and(|s| s.closed || s.closing) {
            return Ok(());
        }
        if let Some(s) = self.stream(id) {
            s.closing = true;
        }
        own(|| {
            self.queued
                .push_back(format!("R {id} {error}\n").into_bytes());
            self.resets.push((id, error));
        });
        Ok(())
    }

    fn local_closed(&self, stream: StreamId) -> bool {
        self.streams
            .iter()
            .find(|(i, s)| *i == stream.0 && !s.closed)
            .is_none_or(|(_, s)| s.local_end)
    }
}

impl Session for FakeSession {
    fn submit_settings(&mut self, settings: &[Setting]) -> Result<(), FrameError> {
        own(|| {
            self.queued
                .push_back(format!("S {}\n", settings_text(settings)).into_bytes());
        });
        Ok(())
    }

    fn set_local_window(&mut self, size: i32) -> Result<(), FrameError> {
        self.local_window = size;
        Ok(())
    }

    fn submit_request(
        &mut self,
        fields: &[(&[u8], &[u8])],
        body: bool,
        weight: u16,
    ) -> Result<StreamId, FrameError> {
        self.next = if self.next == 0 { 1 } else { self.next + 2 };
        let id = self.next;
        own(|| {
            let mut frame = format!("H {id} {}\n", u8::from(!body)).into_bytes();
            // A weight not the default goes with the head, as PRIORITY does.
            if weight != super::DEFAULT_WEIGHT {
                frame.extend_from_slice(format!("weight: {weight}\n").as_bytes());
            }
            for (name, value) in fields {
                frame.extend_from_slice(name);
                frame.extend_from_slice(b": ");
                frame.extend_from_slice(value);
                frame.push(b'\n');
            }
            frame.push(b'\n');
            self.queued.push_back(frame);
            self.streams.push((
                id,
                Stream {
                    local_end: !body,
                    body,
                    ..Stream::default()
                },
            ));
        });
        Ok(StreamId(id))
    }

    fn submit_weight(&mut self, stream: StreamId, weight: u16) -> Result<(), FrameError> {
        own(|| {
            let frame = format!("P {} weight {weight}\n\n", stream.0);
            self.queued.push_back(frame.into_bytes());
        });
        Ok(())
    }

    fn submit_priority(
        &mut self,
        stream: StreamId,
        priority: crate::options::Priority,
    ) -> Result<(), FrameError> {
        own(|| {
            let frame = format!("P {} {priority}\n\n", stream.0);
            self.queued.push_back(frame.into_bytes());
        });
        Ok(())
    }

    fn upgrade(&mut self, _: &[u8], _: bool) -> Result<StreamId, FrameError> {
        self.next = 1;
        own(|| {
            self.streams.push((
                1,
                Stream {
                    local_end: true,
                    ..Stream::default()
                },
            ));
        });
        Ok(StreamId(1))
    }

    fn recv(&mut self, bytes: &[u8], events: &mut Hears<'_>) -> Result<usize, FrameError> {
        own(|| self.input.extend_from_slice(bytes));
        while let Some(n) = self.frame(events)? {
            self.input.drain(..n);
        }
        Ok(bytes.len())
    }

    fn send(
        &mut self,
        out: &mut dyn FnMut(&[u8]) -> Took,
        body: &mut dyn FnMut(StreamId, &mut [u8]) -> BodyRead,
        events: &mut dyn FnMut(Event<'_>) -> Heard,
    ) -> Result<(), FrameError> {
        count(|c| c.send += 1);
        // A stream the client reset closes as its RST_STREAM goes, as
        // nghttp2 tells it.
        for (id, error) in std::mem::take(&mut self.resets) {
            let Some(s) = self.open(id) else {
                continue;
            };
            s.closed = true;
            events(Event::Closed {
                stream: StreamId(id),
                error,
            });
        }
        if let Some(Unsent { frame, at, ends }) = self.unsent.take()
            && !self.offer(frame, at, ends, out, events)?
        {
            return Ok(());
        }
        while let Some(frame) = self.queued.pop_front() {
            if self.stale_update(&frame) {
                continue;
            }
            // A header block longer than nghttp2 sends is not sent: its
            // stream closes refused (`max_send_header_block_length`,
            // `on_frame_not_send`).
            if frame.starts_with(b"H ") && frame.len() > MAX_SEND_HEADER_BLOCK {
                let id = std::str::from_utf8(&frame[2..])
                    .ok()
                    .and_then(|f| f.split(' ').next())
                    .and_then(|id| id.parse::<i32>().ok())
                    .expect("the fake queued the frame");
                self.stream(id).unwrap().closed = true;
                events(Event::Closed {
                    stream: StreamId(id),
                    error: H2Error::REFUSED_STREAM,
                });
                continue;
            }
            if !self.offer(frame, 0, None, out, events)? {
                return Ok(());
            }
        }
        let open: Vec<i32> = own(|| {
            self.streams
                .iter()
                .filter(|(_, s)| s.body && !s.local_end && !s.deferred && !s.closed)
                .map(|(i, _)| *i)
                .collect()
        });
        for id in open {
            loop {
                // A stream whose window is shut waits for the server's
                // update, framing nothing (nghttp2's flow control).
                let s = &self.streams.iter().find(|(i, _)| *i == id).unwrap().1;
                let window = self.send_room(s);
                if window == 0 {
                    break;
                }
                let mut room = [0u8; 16384];
                let room = &mut room[..usize::try_from(window.min(16384)).unwrap()];
                let (n, last) = match body(StreamId(id), room) {
                    BodyRead::Bytes(n) => (n, false),
                    BodyRead::Last(n) => (n, true),
                    BodyRead::Later => {
                        self.stream(id).unwrap().deferred = true;
                        break;
                    }
                    BodyRead::Failed => {
                        own(|| self.queued.push_back(format!("R {id} 2\n").into_bytes()));
                        let s = self.stream(id).unwrap();
                        s.closed = true;
                        events(Event::Closed {
                            stream: StreamId(id),
                            error: H2Error::INTERNAL_ERROR,
                        });
                        break;
                    }
                };
                let frame = own(|| {
                    let mut frame = format!("D {id} {n} {}\n", u8::from(last)).into_bytes();
                    frame.extend_from_slice(&room[..n]);
                    frame
                });
                self.stream(id).unwrap().sent += i64::try_from(n).unwrap();
                let ends = last.then_some(id);
                if !self.offer(frame, 0, ends, out, events)? {
                    return Ok(());
                }
                if last {
                    break;
                }
            }
        }
        while let Some(frame) = self.queued.pop_front() {
            if self.stale_update(&frame) {
                continue;
            }
            if !self.offer(frame, 0, None, out, events)? {
                return Ok(());
            }
        }
        Ok(())
    }

    fn stream_recv_length(&self, stream: StreamId) -> i32 {
        count(|c| c.recv_windows += 1);
        self.streams
            .iter()
            .find(|(i, s)| *i == stream.0 && !s.closed)
            .map_or(-1, |(_, s)| s.received)
    }

    fn local_window(&self) -> i32 {
        count(|c| c.recv_windows += 1);
        self.local_window
    }

    fn peer_enables_push(&self) -> bool {
        true
    }

    /// The fake keeps no connection send window: the peer always has
    /// room.
    fn remote_window(&self) -> i32 {
        count(|c| c.send_windows += 1);
        i32::MAX
    }

    fn stream_remote_window(&self, stream: StreamId) -> i32 {
        count(|c| c.send_windows += 1);
        self.streams
            .iter()
            .find(|(i, s)| *i == stream.0 && !s.closed)
            .map_or(-1, |(_, s)| {
                i32::try_from(self.send_room(s)).unwrap_or(i32::MAX)
            })
    }

    fn goaway(&mut self, error: H2Error, debug: &[u8]) -> Result<(), FrameError> {
        own(|| {
            self.goaway_debug = debug.to_vec();
            self.queued.push_back(format!("G 0 {error}\n").into_bytes());
        });
        self.goaway = true;
        Ok(())
    }

    fn ping(&mut self) -> Result<(), FrameError> {
        own(|| self.queued.push_back(b"P\n".to_vec()));
        Ok(())
    }

    fn max_concurrent(&self) -> u32 {
        self.max_concurrent.unwrap_or(u32::MAX)
    }

    fn takes_requests(&self) -> bool {
        !self.goaway
    }

    fn wants(&self) -> Wants {
        // A stream its window holds back wants nothing written, as
        // nghttp2 takes it off its queue until the window opens.
        let body = self.streams.iter().any(|(_, s)| {
            s.body && !s.local_end && !s.deferred && !s.closed && self.send_room(s) > 0
        });
        let write = !self.queued.is_empty() || body || self.unsent.is_some();
        if self.terminated {
            return Wants { read: write, write };
        }
        Wants {
            read: !self.goaway || self.streams.iter().any(|(_, s)| !s.closed),
            write,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The events of each read of `reads`, in order, as the trace names
    /// them: a field by its name, a block's end, a frame as read.
    fn told(reads: &[&[u8]]) -> Vec<Vec<String>> {
        let mut session = FakeSession::default();
        reads
            .iter()
            .map(|bytes| {
                let mut seen = Vec::new();
                session
                    .recv(bytes, &mut |_, event| {
                        seen.push(match event {
                            Event::Header { name, .. } => String::from_utf8(name.to_vec()).unwrap(),
                            Event::HeadersDone { .. } => "done".to_owned(),
                            Event::Received(_) => "frame".to_owned(),
                            other => format!("{other:?}"),
                        });
                        Heard::Fine
                    })
                    .unwrap();
                seen
            })
            .collect()
    }

    /// A header block cut across reads is told once it is whole, unless
    /// `XF` said its fields are told as they come; each field once, the
    /// block's end only when it comes.
    #[test]
    fn a_block_s_fields_are_told_as_they_come_only_after_xf() {
        let whole = told(&[b"H 1 0\n:status: 200\nfoo: ", b"bar\n", b"\n"]);
        assert_eq!(
            whole,
            [vec![], vec![], vec![":status", "foo", "frame", "done"]]
        );
        let split = told(&[b"XF\nH 1 0\n:status: 200\nfoo: ", b"bar\n", b"\n"]);
        assert_eq!(split, [vec![":status"], vec!["foo"], vec!["frame", "done"]]);
        let at_once = told(&[b"XF\nH 1 0\n:status: 200\n\n"]);
        assert_eq!(at_once, [vec![":status", "frame", "done"]]);
    }
}
