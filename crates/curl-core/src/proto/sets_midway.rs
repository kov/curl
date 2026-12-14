//! Handlers that change a transfer's options from inside a callback, as
//! an application may while its connection is set up and logs in.

use crate::handler::{
    Configured, Handler, HeaderHandler, HeaderOrigin, SocketConfigurer, SocketToSet, Write, WriteCx,
};
use crate::multi::TransferCx;
use crate::options::Options;

/// Changes the transfer's options as `set` says at each reply line that
/// starts with `on`.
struct OnHeader {
    on: &'static [u8],
    set: fn(&mut Options),
}

impl HeaderHandler for OnHeader {
    fn header(&self, cx: &mut WriteCx<'_>, line: &[u8], _: HeaderOrigin) -> Write {
        if line.starts_with(self.on) {
            let me = cx.me();
            (self.set)(cx.options_mut(me).expect("the transfer's own options"));
        }
        Write::Took(line.len())
    }
}

/// Changes the transfer's options as `set` says as each socket is set,
/// before it connects (`CURLOPT_SOCKOPTFUNCTION`): after the transfer is
/// routed, before its connection's set-up starts. C refuses a change
/// from its debug callback, and lets this one through.
struct OnSocket {
    set: fn(&mut Options),
}

impl SocketConfigurer for OnSocket {
    fn configure(&self, cx: &mut TransferCx<'_>, _: SocketToSet<'_>) -> Configured {
        let me = cx.me();
        (self.set)(cx.options_mut(me).expect("the transfer's own options"));
        Configured::Ok
    }
}

/// `o`'s header handler changes its options as `set` says at each reply
/// line that starts with `on`.
pub(crate) fn on_header(o: &mut Options, on: &'static [u8], set: fn(&mut Options)) {
    o.callbacks.header = Some(Handler::header(OnHeader { on, set }).unwrap());
}

/// `o`'s socket handler changes its options as `set` says as each
/// socket is set, before it connects.
pub(crate) fn on_socket(o: &mut Options, set: fn(&mut Options)) {
    o.sockets.make_mut().unwrap().configure =
        Some(Handler::socket_configurer(OnSocket { set }).unwrap());
}
