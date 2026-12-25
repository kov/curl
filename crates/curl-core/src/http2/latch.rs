//! A session the library has said is ended is called no more
//! (`ngh2_shim`): nghttp2 allows no call into a session after one
//! failed fatally, so the first fatal failure is kept, and every later
//! call answers it without reaching the library.

use super::{
    BodyRead, Event, FrameError, H2Error, Heard, Hears, Session, Setting, StreamId, Streams, Took,
    Wants,
};

/// A library's session, and the fatal failure that ended it, once one
/// has. The only way the layers reach a session.
#[derive(Debug)]
pub(crate) struct Latched {
    session: Box<dyn Session>,
    ended: Option<FrameError>,
}

impl Latched {
    pub(crate) fn new(session: Box<dyn Session>) -> Latched {
        Latched {
            session,
            ended: None,
        }
    }

    /// The fatal failure that ended the session, if one has
    /// (`Curl_ngh2_valid`'s negation).
    pub(crate) fn ended(&self) -> Option<FrameError> {
        self.ended
    }

    /// `f` called on the session, unless it has ended, which answers
    /// the failure that ended it instead; a fatal failure of `f`'s ends
    /// it (`ngh2_check`).
    fn call<T>(
        &mut self,
        f: impl FnOnce(&mut dyn Session) -> Result<T, FrameError>,
    ) -> Result<T, FrameError> {
        checked(&mut self.ended, || f(&mut *self.session))
    }

    /// What `f` asks of the session, or `none` once it has ended.
    fn ask<T>(&self, none: T, f: impl FnOnce(&dyn Session) -> T) -> T {
        if self.ended.is_some() {
            none
        } else {
            f(&*self.session)
        }
    }
}

/// `f` called, unless the session `ended`; a fatal failure of `f`'s ends
/// it.
fn checked<T>(
    ended: &mut Option<FrameError>,
    f: impl FnOnce() -> Result<T, FrameError>,
) -> Result<T, FrameError> {
    if let Some(e) = *ended {
        return Err(e);
    }
    let r = f();
    if let Err(e) = r
        && e.fatal
    {
        *ended = Some(e);
    }
    r
}

/// The streams of a session reading, called no more once one of the calls
/// failed fatally: the latch, held for what hears the read.
struct Latch<'a> {
    streams: &'a mut dyn Streams,
    ended: &'a mut Option<FrameError>,
}

impl Streams for Latch<'_> {
    fn set_stream_window(&mut self, stream: StreamId, size: i32) -> Result<(), FrameError> {
        checked(self.ended, || self.streams.set_stream_window(stream, size))
    }

    fn stream_window(&self, stream: StreamId) -> i32 {
        match self.ended {
            Some(_) => 0,
            None => self.streams.stream_window(stream),
        }
    }

    fn consume(&mut self, stream: StreamId, n: usize) -> Result<(), FrameError> {
        checked(self.ended, || self.streams.consume(stream, n))
    }

    fn resume(&mut self, stream: StreamId) -> Result<(), FrameError> {
        checked(self.ended, || self.streams.resume(stream))
    }

    fn reset(&mut self, stream: StreamId, error: H2Error) -> Result<(), FrameError> {
        checked(self.ended, || self.streams.reset(stream, error))
    }

    fn local_closed(&self, stream: StreamId) -> bool {
        self.ended.is_some() || self.streams.local_closed(stream)
    }
}

impl Streams for Latched {
    fn set_stream_window(&mut self, stream: StreamId, size: i32) -> Result<(), FrameError> {
        self.call(|s| s.set_stream_window(stream, size))
    }

    fn stream_window(&self, stream: StreamId) -> i32 {
        self.ask(0, |s| s.stream_window(stream))
    }

    fn consume(&mut self, stream: StreamId, n: usize) -> Result<(), FrameError> {
        self.call(|s| s.consume(stream, n))
    }

    fn resume(&mut self, stream: StreamId) -> Result<(), FrameError> {
        self.call(|s| s.resume(stream))
    }

    fn reset(&mut self, stream: StreamId, error: H2Error) -> Result<(), FrameError> {
        self.call(|s| s.reset(stream, error))
    }

    fn local_closed(&self, stream: StreamId) -> bool {
        self.ask(true, |s| s.local_closed(stream))
    }
}

impl Session for Latched {
    fn submit_settings(&mut self, settings: &[Setting]) -> Result<(), FrameError> {
        self.call(|s| s.submit_settings(settings))
    }

    fn set_local_window(&mut self, size: i32) -> Result<(), FrameError> {
        self.call(|s| s.set_local_window(size))
    }

    fn submit_request(
        &mut self,
        fields: &[(&[u8], &[u8])],
        body: bool,
        weight: u16,
    ) -> Result<StreamId, FrameError> {
        self.call(|s| s.submit_request(fields, body, weight))
    }

    fn submit_weight(&mut self, stream: StreamId, weight: u16) -> Result<(), FrameError> {
        self.call(|s| s.submit_weight(stream, weight))
    }

    fn submit_priority(
        &mut self,
        stream: StreamId,
        priority: crate::options::Priority,
    ) -> Result<(), FrameError> {
        self.call(|s| s.submit_priority(stream, priority))
    }

    fn upgrade(&mut self, settings: &[u8], head: bool) -> Result<StreamId, FrameError> {
        self.call(|s| s.upgrade(settings, head))
    }

    /// What heard the read may have ended the session, which is then what
    /// the read came to (`Curl_ngh2_session_mem_recv`).
    fn recv(&mut self, bytes: &[u8], events: &mut Hears<'_>) -> Result<usize, FrameError> {
        if let Some(e) = self.ended {
            return Err(e);
        }
        let ended = &mut self.ended;
        let read = self.session.recv(bytes, &mut |streams, event| {
            events(&mut Latch { streams, ended }, event)
        });
        self.call(|_| read)
    }

    fn send(
        &mut self,
        out: &mut dyn FnMut(&[u8]) -> Took,
        body: &mut dyn FnMut(StreamId, &mut [u8]) -> BodyRead,
        events: &mut dyn FnMut(Event<'_>) -> Heard,
    ) -> Result<(), FrameError> {
        self.call(|s| s.send(out, body, events))
    }

    fn stream_recv_length(&self, stream: StreamId) -> i32 {
        self.ask(0, |s| s.stream_recv_length(stream))
    }

    fn local_window(&self) -> i32 {
        self.ask(0, |s| s.local_window())
    }

    fn peer_enables_push(&self) -> bool {
        self.ask(false, |s| s.peer_enables_push())
    }

    fn remote_window(&self) -> i32 {
        self.ask(0, |s| s.remote_window())
    }

    fn stream_remote_window(&self, stream: StreamId) -> i32 {
        self.ask(0, |s| s.stream_remote_window(stream))
    }

    fn goaway(&mut self, error: H2Error, debug: &[u8]) -> Result<(), FrameError> {
        self.call(|s| s.goaway(error, debug))
    }

    fn ping(&mut self) -> Result<(), FrameError> {
        self.call(|s| s.ping())
    }

    fn takes_requests(&self) -> bool {
        self.ask(false, |s| s.takes_requests())
    }

    fn wants(&self) -> Wants {
        self.ask(
            Wants {
                read: false,
                write: false,
            },
            |s| s.wants(),
        )
    }

    fn max_concurrent(&self) -> u32 {
        self.ask(0, |s| s.max_concurrent())
    }
}

#[cfg(test)]
mod tests;
