//! What a GSS-API library does for the core (C's `lib/curl_gssapi.c`
//! and the library under it): security contexts with a named service,
//! by Kerberos or by SPNEGO, stepped one token at a time, for HTTP's
//! Negotiate, SOCKS5's GSS-API method and SASL's GSSAPI mechanism. The
//! core links no library;
//! whoever builds a handle names one in its `Libraries`, and without
//! one these methods are not built in, as in a C build without GSS-API.
//!
//! The library's statuses pass through the core opaque: only the
//! library says what they mean, in the text it gives for them.

use std::fmt;

use curl_alloc::OutOfMemory;

/// A GSS-API library.
pub trait Gss: Send + Sync {
    /// A security context with `target`, by `mech`, which `flags` ask of
    /// the peer: the name imported (`gss_import_name`), nothing sent yet.
    fn context(
        &self,
        target: Target<'_>,
        mech: Mech,
        flags: Flags,
    ) -> Result<Box<dyn GssContext>, GssFailure>;

    /// What the library says of `status`, laid out as `style` asks, in
    /// the pieces `out` is given: its bytes as the library has them.
    /// `Err` when the text is longer than the layout's buffer holds,
    /// which in `Style::Socks` C answers by saying nothing.
    fn describe(
        &self,
        status: &GssStatus,
        style: Style,
        out: &mut dyn FnMut(&[u8]),
    ) -> Result<(), TooLong>;
}

impl fmt::Debug for dyn Gss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Gss")
    }
}

/// One security context, from its first token to its last; the library
/// releases what it holds of it when it is dropped
/// (`gss_delete_sec_context`, `gss_release_name`, `gss_release_cred`).
pub trait GssContext: Send {
    /// The next step of the exchange (`gss_init_sec_context`): `input` is
    /// the peer's last token, none for the first step; `binding` is the
    /// TLS channel's binding data, if the exchange goes over TLS. The
    /// token to send goes to `sink`, which may be called with an empty
    /// one; what the library notes on the way, without failing, goes
    /// there too.
    fn step(
        &mut self,
        input: Option<&[u8]>,
        binding: Option<&[u8]>,
        sink: &mut dyn StepSink,
    ) -> Result<Step, GssFailure>;

    /// `message` protected for the peer, integrity only (`gss_wrap` with
    /// no confidentiality), handed to `out`.
    fn wrap(
        &mut self,
        message: &[u8],
        out: &mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>,
    ) -> Result<(), GssFailure>;

    /// The message `token` protects (`gss_unwrap`), handed to `out`.
    fn unwrap(
        &mut self,
        token: &[u8],
        out: &mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>,
    ) -> Result<(), GssFailure>;

    /// The name the context authenticated as, as the library displays
    /// it (`gss_inquire_context`, `gss_display_name`), handed to `out`.
    fn initiator(
        &mut self,
        out: &mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>,
    ) -> Result<(), GssFailure>;
}

impl fmt::Debug for dyn GssContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GssContext")
    }
}

/// Where a step puts what it makes.
pub trait StepSink {
    /// The token to send to the peer: called once, though possibly with
    /// no bytes. The library's buffer is released when this returns.
    fn token(&mut self, token: &[u8]) -> Result<(), OutOfMemory>;

    /// Something the library failed at on the way, without failing the
    /// step.
    fn note(&mut self, note: GssNote);
}

/// What a context is with: a host-based service (`service@host`, as
/// `GSS_C_NT_HOSTBASED_SERVICE`), or a name the library parses as it
/// is (SOCKS5's service names holding a `/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    Service { service: &'a [u8], host: &'a [u8] },
    Name(&'a [u8]),
}

/// The mechanism a context uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mech {
    /// Kerberos 5 itself (SOCKS5, SASL's GSSAPI).
    Kerberos,
    /// SPNEGO (HTTP's Negotiate), never settling on NTLM: the library
    /// is told to leave it out where it can be, and a context that
    /// chose it anyway fails.
    Spnego,
}

/// What a context asks of the peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    /// The peer is to prove who it is too (`GSS_C_MUTUAL_FLAG`).
    pub mutual: bool,
    /// The credentials are delegated to the peer where policy allows
    /// (`CURLGSSAPI_DELEGATION_POLICY_FLAG`).
    pub delegate_by_policy: bool,
    /// The credentials are delegated to the peer
    /// (`CURLGSSAPI_DELEGATION_FLAG`).
    pub delegate: bool,
}

/// Where a step left the context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub progress: Progress,
    /// The context can keep messages secret (`GSS_C_CONF_FLAG`).
    pub confidentiality: bool,
    /// The context can keep messages whole (`GSS_C_INTEG_FLAG`).
    pub integrity: bool,
}

/// How far a step that did not fail took the exchange, as the library's
/// major status says it, which C compares exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Complete on our side (`GSS_S_COMPLETE`).
    Complete,
    /// The peer's next token is needed (`GSS_S_CONTINUE_NEEDED`).
    Continue,
    /// Neither, though not an error: a status with supplementary bits.
    Other,
}

/// What the library failed at, without failing the step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GssNote {
    /// Delegation by policy was asked for, which the library cannot do
    /// (C built without `GSS_C_DELEG_POLICY_FLAG`): noted at every step.
    NoDelegationPolicy,
}

impl GssNote {
    /// What C says of `NoDelegationPolicy` (`Curl_gss_init_sec_context`).
    pub const NO_DELEGATION_POLICY: &str =
        "WARNING: support for CURLGSSAPI_DELEGATION_POLICY_FLAG not compiled in";
}

/// A library call that failed, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GssFailure {
    pub call: GssCall,
    pub kind: GssFailureKind,
}

impl GssFailure {
    pub fn status(call: GssCall, status: GssStatus) -> GssFailure {
        GssFailure {
            call,
            kind: GssFailureKind::Status(status),
        }
    }

    pub fn out_of_memory(call: GssCall) -> GssFailure {
        GssFailure {
            call,
            kind: GssFailureKind::OutOfMemory,
        }
    }
}

/// The library call a failure is of, which C's messages name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GssCall {
    ImportName,
    AcquireCred,
    /// The library's mechanisms listed, to leave NTLM out of SPNEGO's.
    IndicateMechs,
    CreateEmptyOidSet,
    SetNegMechs,
    InitSecContext,
    InquireContext,
    DisplayName,
    Wrap,
    Unwrap,
}

/// How a call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GssFailureKind {
    /// The library said no, with this status.
    Status(GssStatus),
    /// SPNEGO settled on NTLM, which is not allowed.
    NtlmChosen,
    /// SPNEGO made no token to send.
    EmptyToken,
    OutOfMemory,
}

/// A status the library answered with: its own codes, which only it
/// can say anything of (`Gss::describe`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GssStatus {
    major: u32,
    minor: u32,
}

impl GssStatus {
    /// For the library: its major and minor codes.
    pub fn new(major: u32, minor: u32) -> GssStatus {
        GssStatus { major, minor }
    }

    /// For the library: the codes it made the status with.
    pub fn codes(&self) -> (u32, u32) {
        (self.major, self.minor)
    }
}

/// A status's text did not fit its layout's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong;

/// How a status's text is laid out, as C's two layouts have it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// `Curl_gss_log_error`'s: every message of the major code, unless
    /// it is the bare `GSS_S_FAILURE`, then every message of the minor
    /// code, each followed by `". "`, as many as 1024 bytes hold; never
    /// too long.
    Log,
    /// `check_gss_err`'s: the major code's first message, `".\n"`, the
    /// minor code's first message, in at most 1023 bytes.
    Socks,
}

/// A GSS-API library whose steps are scripted, for the core's tests:
/// each step taken by any of its contexts answers with the next of the
/// answers given it, and what was asked of it is kept to be read back.
#[cfg(test)]
pub(crate) mod testing {
    use curl_alloc::Lock;
    use std::collections::VecDeque;
    use std::sync::{Arc, PoisonError};

    use super::*;

    /// What a scripted step answers.
    #[derive(Clone, Debug)]
    pub(crate) enum Answer {
        /// The step makes `token` and gets this far.
        Token(Progress, Vec<u8>),
        /// The step makes `token` and gets as far as `Step` says.
        Stepped(Step, Vec<u8>),
        /// `wrap` makes this token, or fails.
        Wrapped(Result<Vec<u8>, GssFailure>),
        /// `unwrap` finds this message, or fails.
        Unwrapped(Result<Vec<u8>, GssFailure>),
        /// `initiator` names this user, or fails.
        Initiator(Result<Vec<u8>, GssFailure>),
        /// The step fails.
        Fails(GssFailure),
        /// The step notes a failure on the way, then answers as the next
        /// answer says.
        Notes(GssNote),
    }

    /// Something asked of the library, in order.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Asked {
        /// A context with `service@host`, by a mechanism, with flags.
        Context {
            service: Vec<u8>,
            host: Vec<u8>,
            mech: Mech,
            flags: Flags,
        },
        /// A context with a name parsed as it is.
        Named {
            name: Vec<u8>,
            mech: Mech,
            flags: Flags,
        },
        /// A step, with the peer's token if there was one.
        Step(Option<Vec<u8>>),
        /// A message wrapped.
        Wrap(Vec<u8>),
        /// A token unwrapped.
        Unwrap(Vec<u8>),
        /// The initiator's name.
        Initiator,
        /// A context was dropped.
        Dropped,
    }

    /// The major code whose text is too long for SOCKS's layout.
    pub(crate) const TOO_LONG: u32 = 0xdead;

    #[derive(Debug, Default)]
    struct Script {
        answers: VecDeque<Answer>,
        asked: Vec<Asked>,
        /// The channel binding each step was given.
        bindings: Vec<Option<Vec<u8>>>,
        /// Making a context fails with this, once.
        import_fails: Option<GssStatus>,
    }

    /// The library.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct Scripted(Arc<Lock<Script>>);

    impl Scripted {
        /// A library made for a test, and kept to its end, as a handle's
        /// libraries are.
        pub(crate) fn leaked() -> &'static Scripted {
            Box::leak(Box::new(Scripted::default()))
        }

        /// The next step answers `answer`.
        pub(crate) fn then(&self, answer: Answer) -> &Self {
            self.0.lock().unwrap().answers.push_back(answer);
            self
        }

        /// The next step makes `token`, its context then wanting more.
        pub(crate) fn then_token(&self, token: &[u8]) -> &Self {
            self.then(Answer::Token(Progress::Continue, token.to_vec()))
        }

        /// The next context made fails to import its name.
        pub(crate) fn import_fails(&self, status: GssStatus) {
            self.0.lock().unwrap().import_fails = Some(status);
        }

        /// What was asked of it so far, taken.
        pub(crate) fn asked(&self) -> Vec<Asked> {
            std::mem::take(&mut self.0.lock().unwrap().asked)
        }

        /// The channel binding each step since the last ask was given.
        pub(crate) fn bindings(&self) -> Vec<Option<Vec<u8>>> {
            std::mem::take(&mut self.0.lock().unwrap().bindings)
        }

        /// The answers given and not yet used.
        pub(crate) fn unused(&self) -> usize {
            self.0.lock().unwrap().answers.len()
        }
    }

    impl Gss for Scripted {
        fn context(
            &self,
            target: Target<'_>,
            mech: Mech,
            flags: Flags,
        ) -> Result<Box<dyn GssContext>, GssFailure> {
            let mut script = self.0.lock().unwrap();
            if let Some(status) = script.import_fails.take() {
                return Err(GssFailure::status(GssCall::ImportName, status));
            }
            script.asked.push(match target {
                Target::Service { service, host } => Asked::Context {
                    service: service.to_vec(),
                    host: host.to_vec(),
                    mech,
                    flags,
                },
                Target::Name(name) => Asked::Named {
                    name: name.to_vec(),
                    mech,
                    flags,
                },
            });
            Ok(Box::new(ScriptedContext(self.0.clone())))
        }

        /// A status as `major.minor` in the log's layout, and as two
        /// lines in SOCKS's, where a major code of `TOO_LONG` has a text
        /// too long.
        fn describe(
            &self,
            status: &GssStatus,
            style: Style,
            out: &mut dyn FnMut(&[u8]),
        ) -> Result<(), TooLong> {
            let (major, minor) = status.codes();
            match style {
                Style::Log => out(format!("status {major}.{minor}. ").as_bytes()),
                Style::Socks if major == TOO_LONG => return Err(TooLong),
                Style::Socks => out(format!("major {major}.\nminor {minor}").as_bytes()),
            }
            Ok(())
        }
    }

    struct ScriptedContext(Arc<Lock<Script>>);

    impl Drop for ScriptedContext {
        fn drop(&mut self) {
            // A step that panicked with the script locked left it
            // poisoned, and the context is dropped as that panic unwinds:
            // panicking again here would abort the test binary rather
            // than fail the test with the first panic's message.
            let mut script = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            script.asked.push(Asked::Dropped);
        }
    }

    impl GssContext for ScriptedContext {
        fn step(
            &mut self,
            input: Option<&[u8]>,
            binding: Option<&[u8]>,
            sink: &mut dyn StepSink,
        ) -> Result<Step, GssFailure> {
            let mut script = self.0.lock().unwrap();
            script.asked.push(Asked::Step(input.map(<[u8]>::to_vec)));
            script.bindings.push(binding.map(<[u8]>::to_vec));
            loop {
                match script.answers.pop_front().expect("a step scripted") {
                    Answer::Notes(note) => sink.note(note),
                    Answer::Fails(failure) => return Err(failure),
                    Answer::Token(progress, token) => {
                        let step = Step {
                            progress,
                            confidentiality: false,
                            integrity: false,
                        };
                        return handed(&token, step, sink);
                    }
                    Answer::Stepped(step, token) => return handed(&token, step, sink),
                    other => panic!("a step scripted, not {other:?}"),
                }
            }
        }

        fn wrap(
            &mut self,
            message: &[u8],
            out: &mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>,
        ) -> Result<(), GssFailure> {
            let mut script = self.0.lock().unwrap();
            script.asked.push(Asked::Wrap(message.to_vec()));
            match script.answers.pop_front() {
                Some(Answer::Wrapped(answer)) => given(answer, GssCall::Wrap, out),
                other => panic!("a wrap scripted, not {other:?}"),
            }
        }

        fn unwrap(
            &mut self,
            token: &[u8],
            out: &mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>,
        ) -> Result<(), GssFailure> {
            let mut script = self.0.lock().unwrap();
            script.asked.push(Asked::Unwrap(token.to_vec()));
            match script.answers.pop_front() {
                Some(Answer::Unwrapped(answer)) => given(answer, GssCall::Unwrap, out),
                other => panic!("an unwrap scripted, not {other:?}"),
            }
        }

        fn initiator(
            &mut self,
            out: &mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>,
        ) -> Result<(), GssFailure> {
            let mut script = self.0.lock().unwrap();
            script.asked.push(Asked::Initiator);
            match script.answers.pop_front() {
                Some(Answer::Initiator(answer)) => given(answer, GssCall::DisplayName, out),
                other => panic!("an initiator scripted, not {other:?}"),
            }
        }
    }

    /// A step's `token` handed to `sink`, then `step`.
    fn handed(token: &[u8], step: Step, sink: &mut dyn StepSink) -> Result<Step, GssFailure> {
        sink.token(token)
            .map_err(|OutOfMemory| GssFailure::out_of_memory(GssCall::InitSecContext))?;
        Ok(step)
    }

    /// A scripted answer's bytes handed to `out`, or its failure.
    fn given(
        answer: Result<Vec<u8>, GssFailure>,
        call: GssCall,
        out: &mut dyn FnMut(&[u8]) -> Result<(), OutOfMemory>,
    ) -> Result<(), GssFailure> {
        out(&answer?).map_err(|OutOfMemory| GssFailure::out_of_memory(call))
    }
}
