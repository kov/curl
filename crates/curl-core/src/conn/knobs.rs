//! What C's debug build makes a socket's filter do to its socket, as the
//! environment asks when the filter is made (`cf_socket_ctx_init`): sends
//! and receives that answer they would block, sends that take part of
//! what they are given, receives held to a size, a wait after each
//! connect starts, and (`socket_open`) IPv6 sockets that fail to open;
//! and how short it makes the sends a protocol asks for over it
//! (`Curl_conn_send`, `xfer_send`).
//! A build without the `debug-hooks` feature reads none of it.

use std::num::NonZeroUsize;
use std::time::Duration;

use super::threaded::number;

/// A share in a hundred, as a knob gives one: 0 is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Percent(u8);

impl Percent {
    /// The share `n`, which is at most 100.
    fn of(n: Option<u64>) -> Percent {
        Percent(n.map_or(0, |n| u8::try_from(n).expect("at most 100")))
    }

    /// Whether a random byte `drawn` falls in the share: from
    /// `(100 - share) * 256 / 100` up, as C draws it.
    fn takes(self, drawn: u8) -> bool {
        u32::from(drawn) >= (100 - u32::from(self.0)) * 256 / 100
    }

    fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// What the debug build makes a socket's filter do (`cf_socket_ctx`'s
/// `wblock_percent`, `wpartial_percent`, `rblock_percent`, `recv_max`,
/// `connect_wait_ms`, and `CURL_DBG_SOCK_FAIL_IPV6`): nothing, unless the
/// environment says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketKnobs {
    /// The share of sends that answer they would block, UDP's too
    /// (`CURL_DBG_SOCK_WBLOCK`).
    wblock: Percent,
    /// The share of a send's bytes the send takes, one at least, when
    /// it has more than 8, not over UDP (`CURL_DBG_SOCK_WPARTIAL`).
    wpartial: Percent,
    /// The share of receives that answer they would block, not over UDP
    /// (`CURL_DBG_SOCK_RBLOCK`).
    rblock: Percent,
    /// The most a receive reads, not over UDP (`CURL_DBG_SOCK_RMAX`).
    rmax: Option<NonZeroUsize>,
    /// How long a connect waits once started, whatever it came to
    /// (`CURL_DBG_SOCK_CONNECT_WAIT_MS`).
    connect_wait: Option<Duration>,
    /// Whether an IPv6 socket the library would open itself fails to
    /// open (`CURL_DBG_SOCK_FAIL_IPV6`).
    fail_ipv6: bool,
    /// The most a protocol's send over the connection takes, when it has
    /// as much, the layers under it left alone (`CURL_SMALLSENDS`).
    small_sends: Option<NonZeroUsize>,
    /// The most of a request's body one send of the request has, when it
    /// has as much, its head not counted (`CURL_SMALLREQSEND`).
    small_body: Option<NonZeroUsize>,
}

/// The knobs' variables as the environment sets them, each value as
/// given, or `fail_ipv6` set at all.
#[derive(Clone, Copy, Debug, Default)]
pub struct GivenKnobs<'a> {
    pub wblock: Option<&'a [u8]>,
    pub wpartial: Option<&'a [u8]>,
    pub rblock: Option<&'a [u8]>,
    pub rmax: Option<&'a [u8]>,
    pub connect_wait_ms: Option<&'a [u8]>,
    pub fail_ipv6: bool,
    pub small_sends: Option<&'a [u8]>,
    pub small_body: Option<&'a [u8]>,
}

/// What a knob makes of one send or receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Knobbed {
    /// It answers it would block, the socket not asked.
    Block,
    /// It goes to the socket with only this many bytes, or room for them.
    Cut(usize),
    /// It goes to the socket as it was asked.
    AsAsked,
}

impl SocketKnobs {
    /// None of them.
    pub const NONE: SocketKnobs = SocketKnobs {
        wblock: Percent(0),
        wpartial: Percent(0),
        rblock: Percent(0),
        rmax: None,
        connect_wait: None,
        fail_ipv6: false,
        small_sends: None,
        small_body: None,
    };

    /// As the environment sets them, in a debug build; none in another.
    pub fn from_env() -> SocketKnobs {
        #[cfg(feature = "debug-hooks")]
        {
            use curl_os::env::{Var, is_set};
            /// The variable `name`'s value in `buf`. C reads the number
            /// the whole value starts with; the one its first 32 bytes
            /// start with differs only where zeros lead it past them.
            fn given<'b>(name: &[u8], buf: &'b mut [u8]) -> Option<&'b [u8]> {
                match curl_os::env::var_into(name, buf) {
                    Var::Unset => None,
                    Var::Value(v) | Var::TooLong { cut: v } => Some(v),
                }
            }
            let mut bufs = [[0u8; 32]; 7];
            let [wblock, wpartial, rblock, rmax, wait, sends, body] = &mut bufs;
            SocketKnobs::from_given(GivenKnobs {
                wblock: given(b"CURL_DBG_SOCK_WBLOCK", wblock),
                wpartial: given(b"CURL_DBG_SOCK_WPARTIAL", wpartial),
                rblock: given(b"CURL_DBG_SOCK_RBLOCK", rblock),
                rmax: given(b"CURL_DBG_SOCK_RMAX", rmax),
                connect_wait_ms: given(b"CURL_DBG_SOCK_CONNECT_WAIT_MS", wait),
                fail_ipv6: is_set(b"CURL_DBG_SOCK_FAIL_IPV6"),
                small_sends: given(b"CURL_SMALLSENDS", sends),
                small_body: given(b"CURL_SMALLREQSEND", body),
            })
        }
        #[cfg(not(feature = "debug-hooks"))]
        SocketKnobs::NONE
    }

    /// The variables' values read as C reads them (`curlx_str_number`):
    /// each the number it starts with, a share no more than 100, the
    /// most a receive reads no more than `curl_off_t` holds and a wait no
    /// more than `int` does; a value that is not such a number, or is
    /// 0, is none.
    pub fn from_given(given: GivenKnobs<'_>) -> SocketKnobs {
        let percent = |v| Percent::of(number(v, 100));
        let size = |v| {
            number(v, i64::MAX as u64)
                .and_then(|n| NonZeroUsize::new(usize::try_from(n).unwrap_or(usize::MAX)))
        };
        SocketKnobs {
            wblock: percent(given.wblock),
            wpartial: percent(given.wpartial),
            rblock: percent(given.rblock),
            rmax: size(given.rmax),
            connect_wait: number(given.connect_wait_ms, i32::MAX as u64)
                .filter(|&ms| ms > 0)
                .map(Duration::from_millis),
            fail_ipv6: given.fail_ipv6,
            small_sends: size(given.small_sends),
            small_body: size(given.small_body),
        }
    }

    /// How long a connect waits once started, if it does.
    pub(crate) fn connect_wait(&self) -> Option<Duration> {
        self.connect_wait
    }

    /// How much of `len` bytes a protocol's send takes.
    pub(crate) fn sends(&self, len: usize) -> usize {
        self.small_sends.map_or(len, |most| len.min(most.get()))
    }

    /// How much of `len` bytes of a request's body one send of it has.
    pub(crate) fn body(&self, len: usize) -> usize {
        self.small_body.map_or(len, |most| len.min(most.get()))
    }

    /// Whether an IPv6 socket the library would open itself fails to.
    pub(crate) fn fails_ipv6(&self) -> bool {
        self.fail_ipv6
    }

    /// What a send of `len` bytes is made, over UDP if `udp`; a random
    /// byte drawn from `draw` only if sends are to block at all
    /// (`cf_socket_send`).
    pub(crate) fn send(&self, len: usize, udp: bool, draw: impl FnOnce() -> u8) -> Knobbed {
        if !self.wblock.is_none() && self.wblock.takes(draw()) {
            return Knobbed::Block;
        }
        if !udp && !self.wpartial.is_none() && len > 8 {
            return Knobbed::Cut((len * usize::from(self.wpartial.0) / 100).max(1));
        }
        Knobbed::AsAsked
    }

    /// What a receive of up to `len` bytes is made, over UDP if `udp`;
    /// a random byte drawn from `draw` only if receives are to block at
    /// all (`cf_socket_recv`).
    pub(crate) fn recv(&self, len: usize, udp: bool, draw: impl FnOnce() -> u8) -> Knobbed {
        if udp {
            return Knobbed::AsAsked;
        }
        if !self.rblock.is_none() && self.rblock.takes(draw()) {
            return Knobbed::Block;
        }
        match self.rmax {
            Some(max) if max.get() < len => Knobbed::Cut(max.get()),
            _ => Knobbed::AsAsked,
        }
    }
}

/// A random byte from the system, for a knob's draw; 0 if none could be
/// had, as C leaves its byte when its draw fails.
pub(crate) fn drawn() -> u8 {
    let mut byte = [0u8];
    match curl_os::random::fill(&mut byte) {
        Ok(()) => byte[0],
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(name: &str, value: &'static [u8]) -> SocketKnobs {
        let mut g = GivenKnobs::default();
        let slot = match name {
            "wblock" => &mut g.wblock,
            "wpartial" => &mut g.wpartial,
            "rblock" => &mut g.rblock,
            "rmax" => &mut g.rmax,
            "wait" => &mut g.connect_wait_ms,
            _ => unreachable!(),
        };
        *slot = Some(value);
        SocketKnobs::from_given(g)
    }

    /// A share's threshold is C's: the byte from `(100 - share) * 256 /
    /// 100` up falls in it, the one just below does not.
    #[test]
    fn a_share_takes_the_bytes_from_cs_threshold_up() {
        for (share, threshold) in [(100u8, 0u32), (90, 25), (50, 128), (1, 253)] {
            let p = Percent(share);
            assert!(p.takes(u8::try_from(threshold).unwrap()), "{share}");
            if let Some(below) = threshold.checked_sub(1) {
                assert!(!p.takes(u8::try_from(below).unwrap()), "{share}");
            }
            assert!(p.takes(255), "{share}");
        }
    }

    /// A knob's draw is the system's random byte, not one fixed value:
    /// 64 draws are not all alike (by chance, once in 256^63).
    #[test]
    fn a_knob_s_draw_is_random() {
        let first = drawn();
        assert!((1..64).any(|_| drawn() != first), "always {first}");
    }

    /// A receive with RBLOCK set answers it would block for a byte at or
    /// above the threshold and reads for one below; with none set, no
    /// byte is drawn.
    #[test]
    fn rblock_blocks_a_receive_by_the_byte_drawn() {
        let k = given("rblock", b"90");
        assert_eq!(k.recv(100, false, || 25), Knobbed::Block);
        assert_eq!(k.recv(100, false, || 24), Knobbed::AsAsked);
        let none = SocketKnobs::NONE;
        assert_eq!(
            none.recv(100, false, || unreachable!("no draw")),
            Knobbed::AsAsked
        );
    }

    /// WBLOCK blocks a send by the byte drawn, UDP's too; with none set,
    /// no byte is drawn.
    #[test]
    fn wblock_blocks_a_send_udp_too() {
        let k = given("wblock", b"80");
        // (100 - 80) * 256 / 100
        let threshold = 51;
        for udp in [false, true] {
            assert_eq!(k.send(100, udp, || threshold), Knobbed::Block);
            assert_eq!(k.send(100, udp, || threshold - 1), Knobbed::AsAsked);
        }
        assert_eq!(
            SocketKnobs::NONE.send(100, false, || unreachable!("no draw")),
            Knobbed::AsAsked
        );
    }

    /// WPARTIAL cuts a send of more than 8 bytes to its share, one at
    /// least; 8 or fewer go whole, and so does UDP's.
    #[test]
    fn wpartial_cuts_a_send_of_more_than_eight_bytes() {
        let k = given("wpartial", b"50");
        let draw = || unreachable!("no draw");
        assert_eq!(k.send(100, false, draw), Knobbed::Cut(50));
        assert_eq!(k.send(9, false, draw), Knobbed::Cut(4));
        assert_eq!(k.send(8, false, draw), Knobbed::AsAsked);
        assert_eq!(k.send(100, true, draw), Knobbed::AsAsked);
        let one = given("wpartial", b"1");
        assert_eq!(one.send(50, false, draw), Knobbed::Cut(1));
    }

    /// RMAX holds a receive to its size, only one asking for more; UDP's
    /// is not held, nor blocked.
    #[test]
    fn rmax_holds_a_receive_to_its_size() {
        let k = given("rmax", b"10");
        let draw = || unreachable!("no draw");
        assert_eq!(k.recv(100, false, draw), Knobbed::Cut(10));
        assert_eq!(k.recv(10, false, draw), Knobbed::AsAsked);
        assert_eq!(k.recv(100, true, draw), Knobbed::AsAsked);
        let blocks = given("rblock", b"100");
        assert_eq!(blocks.recv(100, true, draw), Knobbed::AsAsked);
    }

    /// The values are read as `curlx_str_number` reads them: the number
    /// a value starts with, none past the knob's largest, nothing for a
    /// value that does not start with a digit.
    #[test]
    fn values_are_read_as_c_reads_them() {
        assert_eq!(given("rblock", b"50%"), given("rblock", b"50"));
        assert_eq!(given("rblock", b"101"), SocketKnobs::NONE);
        assert_eq!(given("rblock", b"-5"), SocketKnobs::NONE);
        assert_eq!(given("rblock", b" 5"), SocketKnobs::NONE);
        assert_eq!(given("rblock", b"100").rblock, Percent(100));
        assert_eq!(given("rmax", b"0"), SocketKnobs::NONE);
        assert_eq!(
            given("rmax", b"9223372036854775807").rmax,
            NonZeroUsize::new(usize::try_from(i64::MAX).unwrap_or(usize::MAX))
        );
        assert_eq!(given("rmax", b"9223372036854775808"), SocketKnobs::NONE);
        assert_eq!(given("rmax", b"99999999999999999999999"), SocketKnobs::NONE);
        assert_eq!(given("wait", b"0").connect_wait(), None);
        assert_eq!(
            given("wait", b"1000").connect_wait(),
            Some(Duration::from_millis(1000))
        );
        assert_eq!(given("wait", b"2147483648"), SocketKnobs::NONE);
    }
}
