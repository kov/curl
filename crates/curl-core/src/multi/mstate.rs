//! Where a transfer is in C's state machine (`CURLMstate`), for the multi
//! component's trace: each of its lines names the state, and each change
//! of state is traced as C's `multistate` traces it. The engine's own
//! states fold several of C's into one, or leave one out; this follows
//! C's.

use crate::components::Component;
use crate::error::ErrorKind;
use crate::multi::state::StepCx;
use crate::multi::{Host, Notification};
use crate::report::{Marked, Timer};
use crate::trace;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum MState {
    #[default]
    Init,
    Setup,
    Pending,
    Connect,
    Connecting,
    ProtoConnect,
    ProtoConnecting,
    Do,
    Doing,
    DoingMore,
    Did,
    Performing,
    RateLimiting,
    Finish,
    Follow,
    Retry,
    Done,
    Failed,
    Completed,
    MsgSent,
}

impl MState {
    /// Its name (`CURL_MSTATE_NAME`).
    pub(crate) fn name(self) -> &'static str {
        match self {
            MState::Init => "INIT",
            MState::Pending => "PENDING",
            MState::Setup => "SETUP",
            MState::Connect => "CONNECT",
            MState::Connecting => "CONNECTING",
            MState::ProtoConnect => "PROTOCONNECT",
            MState::ProtoConnecting => "PROTOCONNECTING",
            MState::Do => "DO",
            MState::Doing => "DOING",
            MState::DoingMore => "DOING_MORE",
            MState::Did => "DID",
            MState::Performing => "PERFORMING",
            MState::RateLimiting => "RATELIMITING",
            MState::Finish => "FINISH",
            MState::Follow => "FOLLOW",
            MState::Retry => "RETRY",
            MState::Done => "DONE",
            MState::Failed => "FAILED",
            MState::Completed => "COMPLETED",
            MState::MsgSent => "MSGSENT",
        }
    }
}

/// A line of the multi component's (`CURL_TRC_M`), after the state the
/// transfer is in.
pub(crate) fn trace<H: Host>(cx: &mut StepCx<'_, H>, args: std::fmt::Arguments<'_>) {
    if trace::traces(cx, Component::Multi) {
        let state = cx.mstate().name();
        trace::of(cx, Component::Multi, format_args!("[{state}] {args}"));
    }
}

/// The request is set up to move bytes the `ways` given, said as C
/// says it (`xfer_setup`, the connection's `want_recv` and `want_send`).
pub(crate) fn xfer_setup<H: Host>(cx: &mut StepCx<'_, H>, ways: crate::deliver::Directions) {
    let (recv, send) = (u8::from(ways.recv), u8::from(ways.send));
    trace(
        cx,
        format_args!("xfer_setup: want_recv={recv}, want_send={send}"),
    );
}

/// `trace` with a line made of `parts`, which need not be text.
pub(crate) fn trace_with<H: Host>(cx: &mut StepCx<'_, H>, parts: &[&[u8]]) {
    if trace::traces(cx, Component::Multi) {
        let state = cx.mstate().name();
        let mut line = trace::Line::new();
        line.text(format_args!("[{state}] "));
        for part in parts {
            line.raw(part);
        }
        trace::of_with(cx, Component::Multi, &[line.bytes()]);
    }
}

/// The transfer goes to `next` (`multistate`): traced in the state it
/// leaves. Nothing is traced for a state it is in already.
pub(crate) fn enter<H: Host>(cx: &mut StepCx<'_, H>, next: MState) {
    enter_with(cx, next, Ok(()));
}

/// `enter`, for what came of the state it leaves (`multistate_error`).
pub(crate) fn enter_with<H: Host>(
    cx: &mut StepCx<'_, H>,
    next: MState,
    result: Result<(), ErrorKind>,
) {
    if cx.mstate() == next {
        return;
    }
    let (name, err) = (next.name(), trace::Code(result));
    trace(cx, format_args!("-> [{name}], err={err}"));
    cx.set_mstate(next);
}

/// The application's transfer is done: its notification queued, if the
/// host takes it, and traced (`CURLM_NTFY`'s `CURLMNOTIFY_EASY_DONE`).
pub(crate) fn easy_done<H: Host>(cx: &mut StepCx<'_, H>) {
    let me = cx.me;
    let slot = cx.rest.tell.slots.get(me).expect("the stepping transfer");
    if slot.owner.is_internal() {
        return;
    }
    let wanted = cx.rest.events.on_notify().is_some();
    let n = Notification::EasyDone(me);
    if cx.rest.tell.notify.push(n, wanted) {
        let (kind, mid) = (n.kind().number(), super::c_mid(cx.rest.tell.slots, me));
        trace(cx, format_args!("[NTFY] add {kind} for xfer {mid}"));
    }
}

/// What taking a time did (`Curl_pgrsTimeWas`).
pub(crate) fn marked<H: Host>(cx: &mut StepCx<'_, H>, timer: Timer, marked: Marked) {
    let name = timer.name();
    match marked {
        Marked::Set => trace(cx, format_args!("[{name}] set")),
        Marked::Added(us) => trace(cx, format_args!("[{name}] added {us}us")),
        Marked::Ignored => trace(cx, format_args!("[{name}] ignored")),
    }
}
