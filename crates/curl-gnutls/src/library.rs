//! What the session asks of GnuTLS, one method per call of the library's
//! that `lib/vtls/gtls.c` makes, so that the order of the calls, and
//! what is made of each answer, is this crate's safe code (`session.rs`,
//! `trust.rs`, `verify.rs`). The library itself is `gnutls.rs`; the tests
//! give a scripted one.
//!
//! A call that may read or write the connection is given the `Call` of
//! the session's call under way, which its callbacks reach: GnuTLS's
//! push and pull functions, its handshake hook and its key log function
//! (C's `gtls_push`, `gtls_pull`, `gtls_handshake_cb` and
//! `keylog_callback`). A QUIC session's calls are the QUIC library's,
//! which this crate's `drive` runs with the `Call` reaching only the
//! transfer: its records are the QUIC library's to carry, and its hook is
//! C's `quic_gtls_handshake_cb`.

use std::ffi::CStr;
use std::fmt;
use std::io;
use std::time::Duration;

use curl_core::conn::io::{Recv, Sent};
use curl_core::error::ErrorKind;
use curl_core::tls::{
    Checked, Chosen, DriveCall, Expiry, KeyLog, PeerUntil, TlsCx, TlsIo, TlsTicket, Took,
};

use curl_core::tls::Text;
use curl_core::tls::x509::RevocationLists;

/// `CURLE_AGAIN`, as the trace numbers a call that would block.
pub(crate) const AGAIN: u16 = 81;

/// A number the library answers with: 0 or more, a success (for some
/// calls a count), less than 0, one of its `GNUTLS_E_*` errors.
pub(crate) type Rc = i32;

/// The formats of a certificate or key file (`gnutls_x509_crt_fmt_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Der,
    Pem,
}

/// GnuTLS: what it makes, and what it says of a number.
pub(crate) trait Gnutls: Sync + 'static {
    type Creds: Creds;
    type Session: Session<Creds = Self::Creds, Cert = Self::Cert>;
    type Cert: Cert;

    /// Certificate credentials, empty
    /// (`gnutls_certificate_allocate_credentials`).
    fn creds(&self) -> Result<Self::Creds, Rc>;

    /// A client session of `flags` (`gnutls_init`).
    fn session(&self, flags: u32) -> Result<Self::Session, Rc>;

    /// A certificate, empty (`gnutls_x509_crt_init`).
    fn cert(&self) -> Result<Self::Cert, Rc>;

    /// The text of `rc` (`gnutls_strerror`).
    fn strerror(&self, rc: Rc) -> &'static [u8];

    /// `rc` ends the session (`gnutls_error_is_fatal`).
    fn is_fatal(&self, rc: Rc) -> bool;
}

/// Certificate credentials: the anchors to trust, the lists of revoked
/// certificates, and the client's certificate and key. Each answers as
/// the library does: the count of what was added, or an error. They are
/// changed only while one session holds them (`trust::populate` asserts
/// it), through the library's pointer: never while shared.
pub(crate) trait Creds: Send + Sync + 'static {
    /// `gnutls_certificate_set_x509_system_trust`.
    fn system_trust(&self) -> Rc;
    /// `gnutls_certificate_set_x509_trust_mem`, of PEM.
    fn trust_mem(&self, pem: &[u8]) -> Rc;
    /// `gnutls_certificate_set_verify_flags`, with
    /// `GNUTLS_VERIFY_ALLOW_X509_V1_CA_CRT`.
    fn allow_v1_ca(&self);
    /// `gnutls_certificate_set_x509_trust_file`, of PEM.
    fn trust_file(&self, file: &CStr) -> Rc;
    /// `gnutls_certificate_set_x509_trust_dir`, of PEM.
    fn trust_dir(&self, dir: &CStr) -> Rc;
    /// `gnutls_certificate_set_x509_crl_file`, of PEM: how many lists it
    /// loaded, and who issued each and until when it is good; or why none.
    fn crl_file(&self, file: &CStr) -> Result<(Rc, RevocationLists), Rc>;
    /// `gnutls_certificate_set_x509_simple_pkcs12_file`, of DER.
    fn pkcs12_file(&self, file: &CStr, password: &CStr) -> Rc;
    /// `gnutls_certificate_set_x509_key_file2`, with the key encryptions
    /// C allows.
    fn key_file(&self, cert: &CStr, key: &CStr, format: Format, password: Option<&CStr>) -> Rc;
}

/// One connection's session.
pub(crate) trait Session: Send {
    type Creds;
    type Cert: Cert;

    /// `gnutls_server_name_set` with a DNS name.
    fn server_name(&mut self, name: &[u8]) -> Rc;
    /// `gnutls_set_default_priority`.
    fn default_priority(&mut self) -> Rc;
    /// `gnutls_priority_set_direct`: on an error, the part of `priority`
    /// it fails at (`err_pos`), if it says.
    fn priority<'p>(&mut self, priority: &'p CStr) -> Result<(), (Rc, Option<&'p [u8]>)>;
    /// `gnutls_credentials_set` of the certificate kind. The session
    /// points at `creds`, which must outlive it or be replaced.
    fn credentials(&mut self, creds: &Self::Creds) -> Rc;
    /// `gnutls_ocsp_status_request_enable_client`, asking for no
    /// particular responder.
    fn status_request(&mut self) -> Rc;
    /// `gnutls_session_set_data`: resume the session `data` describes.
    fn set_data(&mut self, data: &[u8]) -> Rc;
    /// `gnutls_session_get_data`: the session to resume, as the library
    /// keeps it, empty if it has none; `Err` out of memory.
    fn data(&mut self) -> Result<Vec<u8>, ErrorKind>;
    /// `gnutls_record_get_max_early_data_size`.
    fn max_early_data(&mut self) -> usize;
    /// `gnutls_alpn_set_protocols`, mandatory.
    fn alpn(&mut self, protocols: &[&[u8]]) -> Rc;
    /// `gnutls_session_set_keylog_function`: the secrets told of reach
    /// `Call::keylog_secret`.
    fn log_keys(&mut self);
    /// `gnutls_handshake_set_hook_function` for every message after it
    /// is handled (`Call::handshake_message`), and the transport's push
    /// and pull functions (`Call::push`, `Call::pull`).
    fn hook(&mut self);
    /// For a QUIC session: the hook, if `tickets` (`cf_ngtcp2_tls_ctx_setup`
    /// sets it only where sessions are kept), and push and pull functions
    /// that a QUIC session's library never calls, its records being the
    /// QUIC library's.
    fn quic_hook(&mut self, tickets: bool);
    /// Run `op`, a call into the QUIC library that drives the session,
    /// with the session's callbacks reaching `call`, and lend `op` what
    /// the QUIC library's own callbacks reach: `call`'s transfer, and
    /// `check` run on the session and the transfer as the QUIC library
    /// says the handshake is done.
    fn drive(
        &mut self,
        call: &mut Call<'_, '_, Self::Creds>,
        check: &mut dyn FnMut(&mut Self, &mut TlsCx<'_>) -> Result<Checked, ErrorKind>,
        op: &mut dyn FnMut(&mut dyn DriveCall),
    );

    /// `gnutls_handshake`.
    fn handshake(&mut self, call: &mut Call<'_, '_, Self::Creds>) -> Rc;
    /// `gnutls_record_send`: a count, or an error.
    fn send(&mut self, call: &mut Call<'_, '_, Self::Creds>, bytes: &[u8]) -> isize;
    /// `gnutls_record_recv`: a count, 0 the end, or an error.
    fn recv(&mut self, call: &mut Call<'_, '_, Self::Creds>, buf: &mut [u8]) -> isize;
    /// `gnutls_record_send_early_data`.
    fn send_early(&mut self, call: &mut Call<'_, '_, Self::Creds>, bytes: &[u8]) -> isize;
    /// `gnutls_bye`, our side's alone: it reads nothing. Both ways, it
    /// would read until the peer's, keeping all the application data that
    /// comes before it, however much.
    fn bye(&mut self, call: &mut Call<'_, '_, Self::Creds>) -> Rc;
    /// `gnutls_alert_send`: the warning that no renegotiation is done.
    fn refuse_renegotiation(&mut self, call: &mut Call<'_, '_, Self::Creds>) -> Rc;

    /// `gnutls_record_get_direction`: the last call that would have
    /// blocked would have written.
    fn wants_write(&mut self) -> bool;
    /// `gnutls_alert_get_name` of `gnutls_alert_get`.
    fn alert_name(&mut self) -> Option<&'static [u8]>;
    /// `gnutls_record_check_pending`: decrypted bytes held.
    fn pending(&self) -> bool;
    /// `gnutls_protocol_get_version`, the library's number.
    fn version(&mut self) -> i32;
    /// `gnutls_protocol_get_name` of the version.
    fn version_name(&mut self) -> Option<&'static [u8]>;
    /// `gnutls_cipher_suite_get_name` of the agreed key exchange,
    /// cipher and MAC.
    fn suite_name(&mut self) -> Option<&'static [u8]>;
    /// `gnutls_group_get_name` of the agreed group (`gnutls_group_get`).
    fn group_name(&mut self) -> Option<&'static [u8]>;
    /// `gnutls_sign_algorithm_get_name` (`gnutls_sign_get_name`) of the
    /// peer's signature algorithm (`gnutls_sign_algorithm_get`).
    fn sign_name(&mut self) -> Option<&'static [u8]>;
    /// `gnutls_alpn_get_selected_protocol`, empty if none.
    fn alpn_selected(&mut self) -> &[u8];
    /// `gnutls_session_get_flags` has `GNUTLS_SFLAGS_EARLY_DATA`.
    fn early_data_accepted(&mut self) -> bool;
    /// `gnutls_certificate_get_peers`: the peer's chain, DER, leaf
    /// first; none if it sent none.
    fn peers(&self) -> Option<impl ExactSizeIterator<Item = &[u8]> + Clone>;
    /// `gnutls_certificate_verify_peers` for TLS server authentication,
    /// the chain's extended key usage checked: the status bits, or the
    /// error.
    fn verify_peers(&self) -> Result<u32, Rc>;
    /// The stapled status checked for `cert` (`gtls_verify_ocsp_status`'s
    /// calls): one that says it good is verified, whether or not the peer
    /// is.
    fn stapled_status(&self, cert: &Self::Cert) -> Stapled;
    /// The session's own object, as both the session and the context,
    /// for the application (`CURLINFO_TLS_SSL_PTR`) and the QUIC library.
    fn native(&self) -> curl_core::tls::TlsNative<'_>;

    /// The same, for the QUIC library to set up, while they are just made
    /// and not yet used: once, before any call talks through the session.
    /// None after.
    fn fresh_quic(&self) -> Option<curl_core::tls::FreshQuicTls<'_>>;

    /// The same, the session's own, lent to the QUIC library to write its
    /// connection into.
    fn lend(&mut self) -> curl_core::tls::LentQuicTls<'_>;
}

/// What the peer's stapled status came to, at each step C says it fails
/// at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stapled {
    /// None came.
    None,
    /// One came the library would not give.
    Invalid,
    /// No room to read it.
    InitFailed,
    /// It does not parse.
    Unparsed,
    /// Its overall status is not successful.
    NotSuccessful,
    /// It says nothing of the peer's certificate.
    NotForPeer,
    /// The part for the peer's certificate does not read.
    SingleUnparsed,
    /// It says the certificate is good, and that did not verify: it is out
    /// of date, or not signed for the certificate's issuer.
    Unverified,
    /// The certificate's status: `GNUTLS_OCSP_CERT_*`.
    Status(u32),
}

/// A certificate.
pub(crate) trait Cert {
    /// `gnutls_x509_crt_import`.
    fn import(&mut self, data: &[u8], format: Format) -> Rc;
    /// The first common name of the subject, as C reads it into 65
    /// bytes (`gnutls_x509_crt_get_dn_by_oid`): the text, in `buf`, or
    /// the error.
    fn common_name<'b>(&self, buf: &'b mut [u8; 65]) -> Result<&'b [u8], Rc>;
    /// `gnutls_x509_crt_get_expiration_time`, -1 if it has none.
    fn expiration(&self) -> i64;
    /// `gnutls_x509_crt_get_activation_time`, -1 if it has none.
    fn activation(&self) -> i64;
    /// `gnutls_x509_crt_check_hostname`.
    fn matches_host(&self, name: &CStr) -> bool;
    /// `gnutls_x509_crt_check_issuer`.
    fn issued_by(&self, issuer: &Self) -> bool;
    /// `gnutls_pk_algorithm_get_name` of `gnutls_x509_crt_get_pk_algorithm`.
    fn key_algorithm(&self) -> Option<&'static [u8]>;
    /// `gnutls_x509_crt_get_version`.
    fn version(&self) -> i32;
    /// `gnutls_x509_crt_get_dn2`: the subject as text, or the error.
    fn subject(&self) -> Result<Vec<u8>, Rc>;
    /// `gnutls_x509_crt_get_issuer_dn2`.
    fn issuer(&self) -> Result<Vec<u8>, Rc>;
    /// The DER of the public key (`gnutls_pubkey_export` of
    /// `gnutls_pubkey_import_x509`), none if any step fails.
    fn public_key(&self) -> Option<Vec<u8>>;
}

/// What the last read or write below came to (`io_result`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IoResult {
    Ok,
    /// It would have blocked (`CURLE_AGAIN`).
    Again,
    /// It failed, as this kind; the reason said.
    Failed(ErrorKind),
}

impl IoResult {
    /// The failure, if it failed (a nonzero `io_result`).
    pub(crate) fn failure(self) -> Option<ErrorKind> {
        match self {
            IoResult::Failed(kind) => Some(kind),
            IoResult::Ok | IoResult::Again => None,
        }
    }

    /// As C's trace numbers it.
    fn number(self) -> u16 {
        match self {
            IoResult::Ok => 0,
            IoResult::Again => AGAIN,
            IoResult::Failed(kind) => kind.number(),
        }
    }
}

/// What a push or pull answers the library.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Moved<'b> {
    /// These of the bytes it gave, or the room it gave, never more; none
    /// for a pull, the connection's end.
    Bytes(Took<'b>),
    /// None, as it would have blocked (`EAGAIN`).
    Again,
    /// None, as it failed (`EINVAL`).
    Failed,
}

/// Points the session of the call under way at other credentials
/// (`gnutls_credentials_set`, called from inside the library's call, as
/// C calls it from its pull function).
pub(crate) type SetCreds<'f, C> = &'f mut dyn FnMut(&C) -> Rc;

/// Sets the trust anchors up, as the peer's first bytes are about to be
/// read (`Curl_gtls_client_trust_setup`), given how to point the session
/// at the multi's credentials.
pub(crate) type TrustSetup<'s, C> =
    &'s mut dyn FnMut(&mut TlsCx<'_>, SetCreds<'_, C>) -> Result<(), ErrorKind>;

/// What a call's callbacks reach of the connection: a stream session's
/// layers below and its transfer, or a QUIC session's transfer alone.
pub(crate) enum Reach<'s, 'a> {
    Stream(&'s mut TlsIo<'a>),
    Quic(&'s mut TlsCx<'a>),
}

impl<'a> Reach<'_, 'a> {
    /// The transfer.
    pub(crate) fn cx(&mut self) -> &mut TlsCx<'a> {
        match self {
            Reach::Stream(io) => io,
            Reach::Quic(cx) => cx,
        }
    }

    /// The layers below: a stream session's alone, as a QUIC session's
    /// records are the QUIC library's to carry.
    fn below(&mut self) -> &mut TlsIo<'a> {
        match self {
            Reach::Stream(io) => io,
            Reach::Quic(_) => unreachable!("a QUIC session's records are the QUIC library's"),
        }
    }
}

/// Encodes the QUIC connection's transport parameters, which a session
/// the peer gives is kept with (`ngtcp2_conn_encode_0rtt_transport_params`).
pub(crate) type QuicParams<'s> = &'s mut dyn FnMut() -> Option<Vec<u8>>;

/// What the callbacks of one call into the library reach, for a session
/// of credentials `C`.
pub(crate) struct Call<'s, 'a, C> {
    pub(crate) io: Reach<'s, 'a>,
    pub(crate) io_result: IoResult,
    /// Sets the trust anchors up, until they are.
    pub(crate) trust: Option<TrustSetup<'s, C>>,
    /// The anchors are set up.
    pub(crate) trust_ready: bool,
    /// Where secrets go, while the key log is open.
    pub(crate) keylog: Option<&'s KeyLog>,
    /// What ALPN agreed, which a session the peer gives is kept with
    /// (`connssl->negotiated.alpn`).
    pub(crate) alpn: Option<Chosen>,
    /// A QUIC session's transport parameters, for the sessions it keeps.
    pub(crate) quic_params: Option<QuicParams<'s>>,
    /// How long the last session ticket the peer sent is good for, if it
    /// said (`ticket_life`): the session is had once the library handled
    /// the message, or before TLS 1.3 at the end of the handshake.
    pub(crate) life: Option<Duration>,
}

impl<C> Call<'_, '_, C> {
    /// The library writes `bytes` (`gtls_push`).
    pub(crate) fn push<'b>(&mut self, bytes: &'b [u8]) -> Moved<'b> {
        let got = if bytes.is_empty() {
            Ok(Sent::WouldBlock)
        } else {
            self.io.below().send(bytes)
        };
        // A count past the bytes given is the layer below's broken word:
        // failed, never passed on.
        let got = got.and_then(|sent| match sent {
            Sent::Bytes(n) => Took::of(bytes, n.get())
                .map(Some)
                .ok_or_else(|| io::Error::other("sent more than given")),
            Sent::WouldBlock => Ok(None),
        });
        let (moved, n) = match got {
            Ok(Some(took)) => {
                self.io_result = IoResult::Ok;
                (Moved::Bytes(took), took.len())
            }
            Ok(None) => {
                self.io_result = IoResult::Again;
                (Moved::Again, 0)
            }
            Err(_) => {
                self.io_result = IoResult::Failed(ErrorKind::SendError);
                (Moved::Failed, 0)
            }
        };
        let (len, code) = (bytes.len(), self.io_result.number());
        self.io
            .cx()
            .trace(format_args!("gtls_push(len={len}) -> {code}, {n}"));
        moved
    }

    /// The library reads into `buf` (`gtls_pull`): the trust anchors set
    /// up first, unless they are, `set` pointing the session at other
    /// credentials.
    pub(crate) fn pull<'b>(&mut self, buf: &'b mut [u8], set: SetCreds<'_, C>) -> Moved<'b> {
        if !self.trust_ready
            && let Some(setup) = self.trust.as_mut()
        {
            match setup(self.io.cx(), set) {
                Ok(()) => self.trust_ready = true,
                Err(kind) => {
                    self.io_result = IoResult::Failed(kind);
                    return Moved::Failed;
                }
            }
        }
        let got = if buf.is_empty() {
            Ok(Recv::WouldBlock)
        } else {
            self.io.below().recv(buf)
        };
        let buf: &'b [u8] = buf;
        // A count past the room given is the layer below's broken word:
        // failed, never passed on.
        let got = got.and_then(|got| match got {
            Recv::Data(n) => Took::of(buf, n.get())
                .map(Some)
                .ok_or_else(|| io::Error::other("read more than room")),
            Recv::Eof => Ok(Some(Took::NONE)),
            Recv::WouldBlock => Ok(None),
        });
        let (moved, n) = match got {
            Ok(Some(took)) => {
                self.io_result = IoResult::Ok;
                (Moved::Bytes(took), took.len())
            }
            Ok(None) => {
                self.io_result = IoResult::Again;
                (Moved::Again, 0)
            }
            Err(_) => {
                self.io_result = IoResult::Failed(ErrorKind::RecvError);
                (Moved::Failed, 0)
            }
        };
        let (len, code) = (buf.len(), self.io_result.number());
        self.io
            .cx()
            .trace(format_args!("gtls_pull(len={len}) -> {code}, {n}"));
        moved
    }

    /// The library is about to handle the handshake message `msg` of type
    /// `kind`, in a connection of `version`: what a session ticket says of
    /// its lifetime is read here, as the library does not tell it.
    pub(crate) fn handshake_message_due(&mut self, kind: u32, version: i32, msg: &[u8]) {
        if kind == crate::sys::GNUTLS_HANDSHAKE_NEW_SESSION_TICKET {
            self.life = ticket_life(version, msg);
        }
    }

    /// The library handled a handshake message of type `kind`, the
    /// peer's if `incoming` (`gtls_handshake_cb`; over QUIC,
    /// `quic_gtls_handshake_cb`): whether it is a session ticket the
    /// connection would keep, which the caller then hands to
    /// `keep_ticket`.
    pub(crate) fn handshake_message(&mut self, kind: u32, incoming: bool) -> bool {
        let cx = self.io.cx();
        if self.quic_params.is_some() {
            let way = if incoming { "<-" } else { "->" };
            let name = message_name(kind);
            cx.trace(format_args!("SSL message: {way} {name} [{kind}]"));
        } else {
            let way = if incoming { "incoming" } else { "outgoing" };
            cx.trace(format_args!("handshake: {way} message type {kind}"));
        }
        kind == crate::sys::GNUTLS_HANDSHAKE_NEW_SESSION_TICKET && cx.caches_sessions()
    }

    /// Keep the session the library has (`cf_gtls_update_session_id`);
    /// over QUIC, made for HTTP/3 and with the connection's transport
    /// parameters, where they encode (`quic_gtls_handshake_cb`).
    pub(crate) fn keep_ticket(&mut self, saved: Saved) {
        let (alpn, params) = match self.quic_params.as_mut() {
            Some(params) => (Some(Chosen::H3), params()),
            None => (self.alpn, None),
        };
        keep_ticket(self.io.cx(), saved, self.life, alpn, params);
    }

    /// The library tells of a secret (`keylog_callback`): written with
    /// the connection's client random, which must be 32 bytes. Whether it
    /// was taken.
    pub(crate) fn keylog_secret(&mut self, label: &[u8], random: &[u8], secret: &[u8]) -> bool {
        let Ok(random) = <&[u8; 32]>::try_from(random) else {
            return false;
        };
        if let Some(log) = self.keylog {
            log.write_secret(label, random, secret);
        }
        true
    }
}

/// The name of a handshake message of type `kind`, as C's QUIC trace
/// says it (`gtls_hs_msg_name`).
pub(crate) fn message_name(kind: u32) -> &'static str {
    match kind {
        1 => "ClientHello",
        2 => "ServerHello",
        4 => "SessionTicket",
        8 => "EncryptedExtensions",
        11 => "Certificate",
        13 => "CertificateRequest",
        15 => "CertificateVerify",
        20 => "Finished",
        24 => "KeyUpdate",
        254 => "MessageHash",
        _ => "Unknown",
    }
}

/// The version `version`, the library's number, as the wire has it
/// (`gtls_get_ietf_proto`); 0 for one it does not name.
pub(crate) fn ietf_version(version: i32) -> u16 {
    use crate::sys::{GNUTLS_SSL3, GNUTLS_TLS1_0, GNUTLS_TLS1_1, GNUTLS_TLS1_2, GNUTLS_TLS1_3};
    match version {
        GNUTLS_SSL3 => 0x300,
        GNUTLS_TLS1_0 => 0x301,
        GNUTLS_TLS1_1 => 0x302,
        GNUTLS_TLS1_2 => 0x303,
        GNUTLS_TLS1_3 => 0x304,
        _ => 0,
    }
}

/// Until when a session's peer, which showed `chain`, is trusted: as long
/// as every certificate of it is good.
pub(crate) fn chain_until<'c>(chain: Option<impl Iterator<Item = &'c [u8]>>) -> PeerUntil {
    chain
        .into_iter()
        .flatten()
        .fold(PeerUntil::UNSEEN, PeerUntil::and_cert)
}

/// How long the peer says the ticket it sent in the NewSessionTicket
/// message `msg`, with no handshake header, is good for: its first field,
/// in seconds, which before TLS 1.3 may be 0 for no word of it (RFC 8446
/// 4.6.1, RFC 5077 3.3).
pub(crate) fn ticket_life(version: i32, msg: &[u8]) -> Option<Duration> {
    let secs = u32::from_be_bytes(*msg.first_chunk::<4>()?);
    (secs != 0 || version >= crate::sys::GNUTLS_TLS1_3)
        .then(|| Duration::from_secs(u64::from(secs)))
}

/// A session the library gave to resume.
pub(crate) struct Saved {
    /// The library's form of it, empty if it gave none.
    pub(crate) data: Vec<u8>,
    /// Its connection's version, as the library numbers it.
    pub(crate) version: i32,
    /// The bytes of early data it allows.
    pub(crate) early_max: usize,
    /// Until when its peer is trusted.
    pub(crate) peer_until: PeerUntil,
}

/// Keep the session `saved`, good for `life` if its peer said how long
/// (`ticket_life`), agreed `alpn`, with the QUIC transport
/// parameters `params`, if any, in the transfer's cache
/// (`Curl_gtls_cache_session`), unless it keeps none or the library gave
/// none.
pub(crate) fn keep_ticket(
    io: &mut TlsCx<'_>,
    saved: Saved,
    life: Option<Duration>,
    alpn: Option<Chosen>,
    params: Option<Vec<u8>>,
) {
    let Saved {
        data,
        version,
        early_max,
        peer_until,
    } = saved;
    if data.is_empty() {
        return;
    }
    let name = alpn.map_or("-", Chosen::name);
    io.trace(format_args!(
        "get session id (len={}, alpn={name}, earlymax={early_max}) and store in cache",
        data.len()
    ));
    let expiry = match life {
        Some(life) => Expiry::after(io.unix_time(), life),
        None => Expiry::NotSaid,
    };
    let ticket = TlsTicket::new(data, ietf_version(version), alpn, early_max, expiry);
    let ticket = match params {
        Some(params) => ticket.with_quic_params(params),
        None => ticket,
    };
    io.keep_session(ticket, peer_until);
}

pub(crate) use curl_core::tls::{as_c, c_string};

impl<C> fmt::Debug for Call<'_, '_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Call")
            .field("io_result", &self.io_result)
            .field("trust_ready", &self.trust_ready)
            .finish_non_exhaustive()
    }
}

/// The library's text of `rc`, as C's `%s` prints it.
pub(crate) fn strerror<G: Gnutls>(lib: &G, rc: Rc) -> Text<'static> {
    Text(lib.strerror(rc))
}
