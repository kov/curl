//! What the set-up and login of a line protocol's connection (FTP, IMAP,
//! POP3, SMTP, LDAP) are lent of the transfer's step: its clock, its
//! trace, its report and its libraries, the exchange over the connection
//! and the TLS put on it, and never the transfer's options. What the
//! connection is set up and logs in with is its route's alone
//! (`RouteCold`, HARDENING.md, "A connection describes itself
//! completely"): a set-up step that reads a live option does not
//! compile. The one thing of the transfer's own a set-up step reads has
//! its named reader here.

use std::fmt;

use curl_alloc::TryArc;

use crate::components::Component;
use crate::conn::Peer;
use crate::conn::layer::LayerCx;
use crate::conn::mux::Carrier;
use crate::error::ErrorKind;
use crate::libraries::SharedLibraries;
use crate::multi::Host;
use crate::multi::state::StepCx;
use crate::multi::state::tls::InPlace;
use crate::options::ConnectOnly;
use crate::proto::pingpong::Pingpong;
use crate::proto::pingpong::drive;
use crate::report::TransferReport;
use crate::time::Instant;
use crate::tls::{Handshake, TlsIdentity};
use crate::trace;

/// The transfer's step, as a line protocol's set-up and login are lent
/// it.
pub(crate) struct LoginCx<'s, 'a, H: Host> {
    cx: &'s mut StepCx<'a, H>,
}

impl<'a, H: Host> StepCx<'a, H> {
    /// The step, as a line protocol's set-up and login are lent it.
    pub(crate) fn login_cx(&mut self) -> LoginCx<'_, 'a, H> {
        LoginCx { cx: self }
    }
}

/// What a line protocol's steps shared by its login and its request
/// take: a command sent and a line traced, by the step or by a
/// `LoginCx`.
pub(crate) trait Talk {
    /// As `drive::send`.
    fn send(
        &mut self,
        pp: &mut Pingpong,
        carrier: &mut Carrier<'_>,
        prefix: Option<&[u8]>,
        parts: &[&[u8]],
    ) -> Result<(), ErrorKind>;

    /// As `trace::of`.
    fn of(&mut self, component: Component, args: fmt::Arguments<'_>);

    /// As `trace::debug_info`.
    fn debug_info(&mut self, args: fmt::Arguments<'_>);
}

impl<H: Host> Talk for StepCx<'_, H> {
    fn send(
        &mut self,
        pp: &mut Pingpong,
        carrier: &mut Carrier<'_>,
        prefix: Option<&[u8]>,
        parts: &[&[u8]],
    ) -> Result<(), ErrorKind> {
        drive::send(self, pp, carrier, prefix, parts)
    }

    fn of(&mut self, component: Component, args: fmt::Arguments<'_>) {
        trace::of(self, component, args);
    }

    fn debug_info(&mut self, args: fmt::Arguments<'_>) {
        trace::debug_info(self, args);
    }
}

impl<H: Host> Talk for LoginCx<'_, '_, H> {
    fn send(
        &mut self,
        pp: &mut Pingpong,
        carrier: &mut Carrier<'_>,
        prefix: Option<&[u8]>,
        parts: &[&[u8]],
    ) -> Result<(), ErrorKind> {
        drive::send(self.cx, pp, carrier, prefix, parts)
    }

    fn of(&mut self, component: Component, args: fmt::Arguments<'_>) {
        trace::of(self.cx, component, args);
    }

    fn debug_info(&mut self, args: fmt::Arguments<'_>) {
        trace::debug_info(self.cx, args);
    }
}

impl<H: Host> LoginCx<'_, '_, H> {
    pub(crate) fn now(&self) -> Instant {
        self.cx.now()
    }

    pub(crate) fn report(&self) -> &TransferReport {
        self.cx.easy().report()
    }

    pub(crate) fn report_mut(&mut self) -> &mut TransferReport {
        self.cx.report_mut()
    }

    pub(crate) fn libraries(&self) -> SharedLibraries {
        self.cx.easy().shared_libraries()
    }

    /// Whether the transfer only connects (`CURLOPT_CONNECT_ONLY`): the
    /// transfer's own, not its connection's, which C reads as LDAP's TLS
    /// is made (`oldap_ssl_connect`).
    pub(crate) fn connect_only(&self) -> ConnectOnly {
        self.cx.easy().options().connect_only
    }

    /// As `trace::info`.
    pub(crate) fn info(&mut self, args: fmt::Arguments<'_>) {
        trace::info(self.cx, args);
    }

    /// As `trace::info_with`.
    pub(crate) fn info_with(&mut self, parts: &[&[u8]]) {
        trace::info_with(self.cx, parts);
    }

    /// As `trace::fail`.
    pub(crate) fn fail(&mut self, kind: ErrorKind, args: fmt::Arguments<'_>) -> ErrorKind {
        trace::fail(self.cx, kind, args)
    }

    /// As `trace::fail_with`.
    pub(crate) fn fail_with(&mut self, kind: ErrorKind, parts: &[&[u8]]) -> ErrorKind {
        trace::fail_with(self.cx, kind, parts)
    }

    /// As `drive::timed_with`.
    pub(crate) fn timed_with(
        &mut self,
        pp: &Pingpong,
        limit: drive::ResponseLimit,
    ) -> Result<(), ErrorKind> {
        drive::timed_with(self.cx, pp, limit)
    }

    /// As `tls::upgrade`: the connection's TLS put on, made with the
    /// identity its route made for it.
    pub(crate) fn upgrade(
        &mut self,
        carrier: &mut Carrier<'_>,
        identity: &TryArc<TlsIdentity>,
        peer: &Peer,
        in_place: &InPlace,
    ) -> Result<Handshake, ErrorKind> {
        crate::multi::state::tls::upgrade(carrier, identity, peer, in_place, self.cx)
    }
}

/// What the layers below ask of it is the step's.
impl<H: Host> LayerCx for LoginCx<'_, '_, H> {
    fn now(&self) -> Instant {
        LayerCx::now(self.cx)
    }

    fn trace(&mut self) -> Option<&mut dyn crate::conn::layer::Trace> {
        self.cx.trace()
    }

    fn failures(&mut self) -> Option<&mut dyn crate::conn::layer::Failures> {
        self.cx.failures()
    }

    fn transfer(&mut self) -> Option<&mut dyn crate::conn::layer::ForTransfer> {
        self.cx.transfer()
    }

    fn tls_sessions(&mut self) -> Option<&mut dyn crate::conn::layer::TlsSessions> {
        self.cx.tls_sessions()
    }

    fn early_data(&mut self) -> Option<&mut dyn crate::conn::layer::EarlyData> {
        self.cx.early_data()
    }

    fn quic_timer(&mut self) -> Option<&mut dyn crate::conn::layer::QuicTimer> {
        self.cx.quic_timer()
    }

    fn h3_event(
        &mut self,
        stream: crate::http3::StreamId,
        event: &crate::http3::StreamEvent<'_>,
    ) -> crate::http3::Heard {
        self.cx.h3_event(stream, event)
    }

    fn recv_room(&mut self) -> Option<&mut crate::conn::quic::RecvRoom> {
        self.cx.recv_room()
    }

    fn recv_buf(&mut self) -> Option<&mut crate::conn::buf::XferBuf> {
        self.cx.recv_buf()
    }
}
