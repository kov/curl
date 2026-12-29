//! One connection's Rustls (`lib/vtls/rustls.c`): its configuration built
//! and its connection made at the handshake's first step
//! (`cr_init_backend`), the handshake (`cr_connect`), then the records both
//! ways (`cr_recv`, `cr_send`) and the goodbye (`cr_shutdown`). C keeps no
//! session to resume, and builds each connection's configuration anew.

use std::io;
use std::num::NonZeroUsize;

use curl_alloc::{OutOfMemory, TryArc, TryVec as _};
use curl_core::conn::io::Recv;
use curl_core::error::ErrorKind;
use curl_core::options::{EchMode, TlsMaxVersion, TlsMinVersion};
use curl_core::report::CertInfo;
use curl_core::tls::pin::{self, Pin};
use curl_core::tls::{
    Alpn, BindingNotes, Chosen, Farewell, Goodbye, On, RecvFailed, SendFailed, SharedKeyLog, Text,
    TlsIdentity, TlsIo, TlsNative, TlsPeer, TlsSent, TlsSession, TlsWait,
};
use curl_core::tls::{
    Checked, PeerEvidence, PeerName, Residual, Residuals, Shaken, StatusProof, TlsCx, VerifiedBy,
};

use crate::files::{self, Read};
use crate::library::{Call, Conn, Errno, Plain, Rustls, TLS1_2, TLS1_3};
use crate::result::Code;

/// Where a connection's handshake is (`ssl_connection_state`), by C's
/// numbers, as `cr_connect` traces them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    None = 0,
    Negotiating = 2,
    Complete = 3,
}

/// The most certificates of the peer's chain reported
/// (`MAX_ALLOWED_CERT_AMOUNT`).
const MOST_CERTS: usize = 100;

/// The largest client certificate and key read, and revocation list
/// (`DYN_CERTFILE_SIZE`, `DYN_KEYFILE_SIZE`, `DYN_CRLFILE_SIZE`).
const CERT_MOST: usize = 100 * 1024;
const KEY_MOST: usize = 100 * 1024;
const CRL_MOST: usize = 400 * 1024 * 1024;

/// What a send came to (`cr_send`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flushed {
    Done,
    /// It would have blocked (`CURLE_AGAIN`).
    Again,
}

/// What a receive came to (`cr_recv`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Got {
    /// This many bytes, none being the peer's close_notify.
    Bytes(usize),
    /// None yet (`CURLE_AGAIN`).
    Again,
}

/// One connection's Rustls, through the library `G`.
pub(crate) struct Session<G: Rustls> {
    lib: &'static G,
    conn: Option<G::Conn>,
    identity: TryArc<TlsIdentity>,
    /// The origin's name as the URL gives it, without brackets: the name
    /// the connection is made to (`connssl->peer.origin->hostname`).
    host: Vec<u8>,
    alpn: Alpn,
    keylog: Option<SharedKeyLog>,
    state: State,
    waits: TlsWait,
    /// Plain bytes the library took for a send that then blocked, which
    /// the next send counts first (`plain_out_buffered`).
    plain_out_buffered: usize,
    /// The library may hold plain bytes not yet read (`data_in_pending`).
    data_in_pending: bool,
    /// The goodbye was sent (`sent_shutdown`), and it is over or failed
    /// (the filter's `shutdown`).
    sent_shutdown: bool,
    shut: bool,
    /// What ALPN agreed (`connssl->negotiated.alpn`).
    negotiated: Option<Chosen>,
    /// The ECHConfigList of the origin's HTTPS record, if it has one.
    ech_record: Option<Vec<u8>>,
}

/// An error the session said why it failed for: what the core reads as
/// the read's or the send's failure.
fn said() -> io::Error {
    io::ErrorKind::Other.into()
}

/// The transfer's error for a failure rustls-ffi numbered `code`
/// (`map_error`).
fn kind_of(code: Code) -> ErrorKind {
    if code.is_cert_error() {
        return ErrorKind::PeerFailedVerification;
    }
    match code {
        Code::NullParameter => ErrorKind::BadFunctionArgument,
        _ => ErrorKind::RecvError,
    }
}

/// A result's number, as C's traces show it: 0, or the error's.
fn number<T>(r: &Result<T, ErrorKind>) -> u16 {
    r.as_ref().err().map_or(0, |kind| kind.number())
}

/// Why a send of the application's bytes failed, `kind` its error, and
/// what it leaves of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendErr {
    /// Refused as the caller's error, before rustls was asked anything.
    Refused(ErrorKind),
    /// rustls took none of the bytes and is as it was: they may be given
    /// again.
    Retryable(ErrorKind),
    /// rustls failed, or took bytes the caller is not told of, or the
    /// connection below failed while bytes rustls took were written.
    Fatal(ErrorKind),
}

impl SendErr {
    fn kind(self) -> ErrorKind {
        match self {
            SendErr::Refused(k) | SendErr::Retryable(k) | SendErr::Fatal(k) => k,
        }
    }
}

impl<G: Rustls> Session<G> {
    /// A session for one connection to `peer`, nothing of the library's
    /// made yet, logging its secrets to `keylog` if given one.
    pub(crate) fn new(
        lib: &'static G,
        identity: &TryArc<TlsIdentity>,
        peer: &TlsPeer<'_>,
        alpn: Alpn,
        keylog: Option<SharedKeyLog>,
    ) -> Result<Session<G>, ErrorKind> {
        let mut host = Vec::new();
        host.try_extend_from_slice(peer.name)
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        let ech_record = match peer.ech_configs {
            Some(list) => {
                let mut copy = Vec::new();
                copy.try_extend_from_slice(list)
                    .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
                Some(copy)
            }
            None => None,
        };
        Ok(Session {
            lib,
            conn: None,
            identity: identity.clone(),
            host,
            alpn,
            keylog,
            state: State::None,
            waits: TlsWait::Nothing,
            plain_out_buffered: 0,
            data_in_pending: false,
            sent_shutdown: false,
            shut: false,
            negotiated: None,
            ech_record,
        })
    }

    fn conn(&mut self) -> &mut G::Conn {
        self.conn
            .as_mut()
            .expect("made at the handshake's first step")
    }

    /// The configuration's suites (`init_provider`), then its versions
    /// (`init_config_builder`).
    fn config_builder(&self, io: &mut TlsIo<'_>) -> Result<G::Builder, ErrorKind> {
        let o = &self.identity.options;
        let suites = self
            .lib
            .suites()
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        let selected = curl_core::tls::suites::select(
            io,
            "rustls",
            &suites,
            |s| s.id,
            |s| s.tls13,
            o.ciphers.as_deref(),
            o.tls13_ciphers.as_deref(),
        )?;
        let mut versions = [TLS1_2, TLS1_3];
        let mut len = 2;
        match o.min_version {
            TlsMinVersion::Tls1
            | TlsMinVersion::Tls1_0
            | TlsMinVersion::Tls1_1
            | TlsMinVersion::Tls1_2 => {}
            TlsMinVersion::Tls1_3 => {
                versions[0] = TLS1_3;
                len = 1;
            }
        }
        match o.max_version {
            TlsMaxVersion::Default | TlsMaxVersion::None | TlsMaxVersion::Tls1_3 => {}
            TlsMaxVersion::Tls1_2 if versions[0] == TLS1_2 => len = 1,
            TlsMaxVersion::Tls1_2 | TlsMaxVersion::Tls1_1 | TlsMaxVersion::Tls1_0 => {
                return Err(io.fail(
                    ErrorKind::BadFunctionArgument,
                    format_args!("rustls: unsupported maximum TLS version value"),
                ));
            }
        }
        // ECH, GREASE too, holds the handshake to TLS 1.3 whether or not
        // it is set up.
        if o.ech.enabled() {
            versions[0] = TLS1_3;
            len = 1;
            io.info(format_args!("rustls: ECH enabled, forcing TLSv1.3"));
        }
        self.lib
            .builder(&selected, &versions[..len])
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)
    }

    /// The certificates to trust, from the blob, else the file, and the
    /// revocation list, made into the configuration's verifier
    /// (`init_config_builder_verifier`).
    fn verifier(
        &self,
        io: &mut TlsIo<'_>,
        builder: &mut G::Builder,
        blob: Option<&[u8]>,
        file: Option<&[u8]>,
    ) -> Result<(), ErrorKind> {
        let lib = self.lib;
        let roots = if let Some(blob) = blob {
            lib.roots(blob).map_err(|code| {
                io.fail(
                    ErrorKind::SslCacertBadfile,
                    format_args!(
                        "failed to parse trusted certificates from blob: {}",
                        code.words()
                    ),
                )
            })?
        } else {
            let file = file.expect("a blob or a file");
            // rustls-ffi reads the file itself, and says any failure to
            // open or read it, its name not UTF-8 among them, as I/O's.
            let read = match files::read(file, usize::MAX) {
                Read::Data(data) if core::str::from_utf8(file).is_ok() => lib.roots(&data),
                Read::OutOfMemory => return Err(ErrorKind::OutOfMemory),
                Read::Data(_) | Read::Failed | Read::TooLarge => Err(Code::Io),
            };
            read.map_err(|code| {
                io.fail(
                    ErrorKind::SslCacertBadfile,
                    format_args!("failed to load trusted certificates: {}", code.words()),
                )
            })?
        };
        let mut crls = None;
        if let Some(crl) = self.identity.options.crl_file.as_deref() {
            let data = match files::read(crl, CRL_MOST) {
                Read::Data(data) => data,
                Read::OutOfMemory | Read::Failed | Read::TooLarge => {
                    return Err(io.fail(
                        ErrorKind::SslCrlBadfile,
                        format_args!("rustls: failed to read revocation list file"),
                    ));
                }
            };
            crls = Some(lib.crls(&data).map_err(|code| {
                io.fail(
                    ErrorKind::SslCrlBadfile,
                    format_args!("failed to parse revocation list: {}", code.words()),
                )
            })?);
        }
        let verifier = lib.webpki(roots, crls).map_err(|code| {
            io.fail(
                ErrorKind::SslCacertBadfile,
                format_args!("failed to build certificate verifier: {}", code.words()),
            )
        })?;
        lib.verifier(builder, verifier);
        Ok(())
    }

    /// The client's certificate and key, PEM only, from their blobs or
    /// files (`init_config_builder_client_auth`).
    fn client_auth(&self, io: &mut TlsIo<'_>, builder: &mut G::Builder) -> Result<(), ErrorKind> {
        let o = &self.identity.options;
        let have_cert = o.cert.is_some() || o.cert_blob.is_some();
        let have_key = o.key.is_some() || o.key_blob.is_some();
        if have_cert && !have_key {
            return Err(io.fail(
                ErrorKind::SslCertproblem,
                format_args!("rustls: must provide key with certificate"),
            ));
        }
        if !have_cert && have_key {
            return Err(io.fail(
                ErrorKind::SslCertproblem,
                format_args!("rustls: must provide certificate with key"),
            ));
        }
        if let Some(t) = o.cert_type.as_deref().filter(|t| !is_pem(t)) {
            return Err(io.fail(
                ErrorKind::SslCertproblem,
                format_args!(
                    "rustls: unsupported certificate type '{}', only 'PEM' is supported",
                    Text(t)
                ),
            ));
        }
        if let Some(t) = o.key_type.as_deref().filter(|t| !is_pem(t)) {
            return Err(io.fail(
                ErrorKind::SslCertproblem,
                format_args!(
                    "rustls: unsupported key type '{}', only 'PEM' is supported",
                    Text(t)
                ),
            ));
        }
        let cert = match (o.cert_blob.as_deref(), o.cert.as_deref()) {
            (Some(blob), _) => copy_blob(io, blob, CERT_MOST, "client certificate blob")?,
            (None, file) => {
                let file = file.expect("a certificate's blob or file");
                match files::read(file, CERT_MOST) {
                    Read::Data(data) => data,
                    Read::OutOfMemory | Read::Failed | Read::TooLarge => {
                        return Err(io.fail(
                            ErrorKind::SslCertproblem,
                            format_args!(
                                "rustls: failed to read client certificate file: '{}'",
                                Text(file)
                            ),
                        ));
                    }
                }
            }
        };
        let key = match (o.key_blob.as_deref(), o.key.as_deref()) {
            (Some(blob), _) => copy_blob(io, blob, KEY_MOST, "key blob")?,
            (None, file) => {
                let file = file.expect("a key's blob or file");
                match files::read(file, KEY_MOST) {
                    Read::Data(data) => data,
                    Read::OutOfMemory | Read::Failed | Read::TooLarge => {
                        return Err(io.fail(
                            ErrorKind::SslCertproblem,
                            format_args!("rustls: failed to read key file: '{}'", Text(file)),
                        ));
                    }
                }
            }
        };
        let lib = self.lib;
        if cert.is_empty() {
            return Err(io.fail(
                ErrorKind::SslCertproblem,
                format_args!("rustls: empty client certificate"),
            ));
        }
        let key = lib.signing_key(&key).map_err(|code| {
            io.fail(
                ErrorKind::SslCertproblem,
                format_args!("rustls: failed to load private key: {}", code.words()),
            )
        })?;
        let certified = lib.certified_key(&cert, key).map_err(|code| {
            io.fail(
                ErrorKind::SslCertproblem,
                format_args!("rustls: failed to build certified key: {}", code.words()),
            )
        })?;
        lib.keys_match(&certified).map_err(|code| {
            io.fail(
                ErrorKind::SslCertproblem,
                format_args!(
                    "rustls: client certificate and keypair files do not match:: {}",
                    code.words()
                ),
            )
        })?;
        lib.certify(builder, certified);
        Ok(())
    }

    /// The configuration built and the connection made from it
    /// (`cr_init_backend`).
    fn init_backend(&mut self, io: &mut TlsIo<'_>) -> Result<(), ErrorKind> {
        let lib = self.lib;
        let mut builder = self.config_builder(io)?;
        if let Some(offer) = self.alpn.offer() {
            let mut names = Vec::new();
            for name in self.alpn.names() {
                names
                    .try_push(name)
                    .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            }
            lib.alpn(&mut builder, &names)
                .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            io.info(format_args!("ALPN: curl offers {offer}"));
        }
        let identity = self.identity.clone();
        // The blob in place of the file (`CURLOPT_CAINFO_BLOB` overrides
        // `CURLOPT_CAINFO`).
        let blob = identity.ca_blob();
        let file = if blob.is_some() {
            None
        } else {
            identity.ca_file()
        };
        if !identity.verify_peer {
            lib.verify_none(&mut builder);
        } else if identity.native_ca_store() {
            if identity.options.crl_file.is_some() {
                return Err(io.fail(
                    ErrorKind::NotBuiltIn,
                    format_args!(
                        "rustls: CRL file not supported with native CA store; the platform verifier has no CRL attachment API"
                    ),
                ));
            }
            let verifier = lib.platform().map_err(|code| {
                io.fail(
                    ErrorKind::SslCacertBadfile,
                    format_args!(
                        "failed to create platform certificate verifier: {}",
                        code.words()
                    ),
                )
            })?;
            lib.verifier(&mut builder, verifier);
        } else if blob.is_some() || file.is_some() {
            self.verifier(io, &mut builder, blob, file)?;
        }
        let o = &identity.options;
        if o.cert.is_some() || o.cert_blob.is_some() || o.key.is_some() || o.key_blob.is_some() {
            self.client_auth(io, &mut builder)?;
        }
        // ECH that cannot be set up fails the handshake only where it is
        // hard; else the handshake goes on without it, said.
        if o.ech.enabled()
            && let Err(kind) = self.init_ech(io, &mut builder)
            && o.ech.mode == EchMode::Hard
        {
            return Err(kind);
        }
        // The key log is opened as a connection's configuration is built
        // (`init_config_builder_keylog`), and its secrets go to it while
        // it is open.
        if let Some(log) = &self.keylog {
            log.open();
            if log.enabled() {
                lib.key_log(&mut builder, log.clone());
            }
        }
        let config = lib.build(builder).map_err(|code| {
            io.fail(
                ErrorKind::SslConnectError,
                format_args!("failed to build client config: {}", code.words()),
            )
        })?;
        let conn = lib.connect(config, &self.host).map_err(|code| {
            io.fail(
                ErrorKind::CouldntConnect,
                format_args!("rustls_client_connection_new: {}", code.words()),
            )
        })?;
        self.conn = Some(conn);
        Ok(())
    }

    /// Encrypted Client Hello set up on the configuration
    /// (`init_config_builder_ech`): GREASE; else the transfer's list,
    /// from base64, or the origin's HTTPS record's. An outer name cannot
    /// be set. What fails is said, and fails the handshake as the caller
    /// decides.
    fn init_ech(&self, io: &mut TlsIo<'_>, builder: &mut G::Builder) -> Result<(), ErrorKind> {
        let ech = &self.identity.options.ech;
        if ech.public_name.is_some() {
            return Err(io.fail(
                ErrorKind::SslConnectError,
                format_args!("rustls: ECH outername not supported"),
            ));
        }
        if ech.mode == EchMode::Grease {
            return self.lib.ech_grease(builder).map_err(|code| {
                io.fail(
                    ErrorKind::SslConnectError,
                    format_args!("rustls: failed to configure ECH GREASE: {}", code.words()),
                )
            });
        }
        let decoded;
        let list: &[u8] = match &ech.config {
            Some(b64) => {
                if b64.is_empty() {
                    io.info(format_args!("rustls: ECHConfig from command line empty"));
                    return Err(ErrorKind::SslConnectError);
                }
                // Out of memory is a failure to decode, as C's is.
                let Ok(Some(list)) = curl_core::tls::base64_decode(b64) else {
                    io.info(format_args!(
                        "rustls: cannot base64 decode ECHConfig from command line"
                    ));
                    return Err(ErrorKind::SslConnectError);
                };
                decoded = list;
                &decoded
            }
            None => match &self.ech_record {
                Some(list) => list,
                None => {
                    return Err(io.fail(
                        ErrorKind::SslConnectError,
                        format_args!("rustls: ECH requested but no ECHConfig available"),
                    ));
                }
            },
        };
        self.lib.ech(builder, list).map_err(|code| {
            io.fail(
                ErrorKind::SslConnectError,
                format_args!("rustls: failed to configure ECH: {}", code.words()),
            )
        })
    }

    /// Read the peer's records and make what the library can of them
    /// (`tls_recv_more`): how many bytes were read, none if the peer
    /// closed the connection, or none yet.
    fn recv_more(&mut self, io: &mut TlsIo<'_>) -> Result<Option<usize>, ErrorKind> {
        let conn = self
            .conn
            .as_mut()
            .expect("made at the handshake's first step");
        let n = match conn.read_tls(&mut Call { io }) {
            Ok(n) => n,
            Err(Errno::Again) => return Ok(None),
            Err(e) => {
                return Err(io.fail(
                    ErrorKind::RecvError,
                    format_args!("reading from socket: {e}"),
                ));
            }
        };
        if let Err(code) = conn.process_new_packets() {
            return Err(io.fail(
                kind_of(code),
                format_args!("rustls_connection_process_new_packets: {}", code.words()),
            ));
        }
        self.data_in_pending = true;
        Ok(Some(n))
    }

    /// Read into `buf` what the library has of the peer's plain text, and
    /// read its records for more while it has none (`cr_recv`).
    fn recv_plain(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> Result<Got, ErrorKind> {
        let len = buf.len();
        let mut nread = 0;
        let r = self.recv_into(io, buf, &mut nread);
        io.trace(format_args!(
            "rustls_recv(len={len}) -> {}, {nread}",
            match &r {
                Ok(Got::Again) => crate::library::AGAIN,
                r => number(r),
            }
        ));
        r
    }

    fn recv_into(
        &mut self,
        io: &mut TlsIo<'_>,
        buf: &mut [u8],
        nread: &mut usize,
    ) -> Result<Got, ErrorKind> {
        let mut eof = false;
        while *nread < buf.len() {
            if !self.data_in_pending && self.recv_more(io)?.is_none() {
                break;
            }
            match self.conn().read(&mut buf[*nread..]) {
                // A record with no plain text: no more is read for now, so
                // that a server cannot keep us here for ever.
                Plain::Empty => {
                    self.data_in_pending = false;
                    break;
                }
                Plain::UnexpectedEof => {
                    return Err(io.fail(
                        ErrorKind::RecvError,
                        format_args!(
                            "rustls: peer closed TCP connection without first closing TLS connection"
                        ),
                    ));
                }
                Plain::Failed(code) => {
                    return Err(io.fail(
                        ErrorKind::RecvError,
                        format_args!("rustls_connection_read: {}", code.words()),
                    ));
                }
                // The peer's close_notify, perhaps after bytes read before
                // it, which go out first.
                Plain::Read(0) => {
                    eof = true;
                    break;
                }
                Plain::Read(n) => *nread += n,
            }
        }
        if !eof && *nread == 0 {
            return Ok(Got::Again);
        }
        Ok(Got::Bytes(*nread))
    }

    /// Write out every record the library has (`cr_flush_out`).
    fn flush_out(&mut self, io: &mut TlsIo<'_>) -> Result<Flushed, ErrorKind> {
        let conn = self
            .conn
            .as_mut()
            .expect("made at the handshake's first step");
        let mut total = 0;
        while conn.wants_write() {
            match conn.write_tls(&mut Call { io }) {
                Err(Errno::Again) => {
                    io.trace(format_args!("cf_send: EAGAIN after {total} bytes"));
                    return Ok(Flushed::Again);
                }
                Err(e) => {
                    return Err(
                        io.fail(ErrorKind::SendError, format_args!("writing to socket: {e}"))
                    );
                }
                Ok(0) => {
                    return Err(io.fail(ErrorKind::SendError, format_args!("EOF in swrite")));
                }
                Ok(n) => {
                    io.trace(format_args!("cf_send: wrote {n} TLS bytes"));
                    total += n;
                }
            }
        }
        Ok(Flushed::Done)
    }

    /// Write out the library's records alone, for the handshake and the
    /// goodbye (`cr_send` with no data, upstream 35bb30a835): no retry of
    /// the application's send, so what a send that blocked left with the
    /// library stays counted for its retry.
    fn flush_records(&mut self, io: &mut TlsIo<'_>) -> Result<Flushed, ErrorKind> {
        io.trace(format_args!("cf_send(len=0)"));
        let r = self.flush_out(io);
        let code = match &r {
            Ok(Flushed::Again) => crate::library::AGAIN,
            r => number(r),
        };
        io.trace(format_args!("rustls_send(len=0) -> {code}, 0"));
        r
    }

    /// Hand `plain` to the library, after counting what it took of a send
    /// that blocked, and write out its records (`cr_send`): how many of
    /// `plain`'s bytes are sent, or none yet.
    fn send_plain(
        &mut self,
        io: &mut TlsIo<'_>,
        plain: &[u8],
    ) -> Result<(Flushed, usize), SendErr> {
        let len = plain.len();
        io.trace(format_args!("cf_send(len={len})"));
        let mut written = 0;
        let mut buf = plain;
        if self.plain_out_buffered > 0 {
            let buffered = self.plain_out_buffered;
            // The library took these bytes already; a retry with fewer
            // cannot have them counted as sent.
            if len < buffered {
                return Err(SendErr::Refused(io.fail(
                    ErrorKind::BadFunctionArgument,
                    format_args!(
                        "rustls: send retried with less data ({len}) than the \
                         {buffered} bytes already buffered"
                    ),
                )));
            }
            let r = self.flush_out(io);
            let code = match &r {
                Ok(Flushed::Again) => crate::library::AGAIN,
                r => number(r),
            };
            io.trace(format_args!(
                "cf_send: flushing {buffered} previously added bytes -> {code}"
            ));
            if r.map_err(SendErr::Fatal)? == Flushed::Again {
                return Ok((Flushed::Again, 0));
            }
            buf = &buf[buffered..];
            written += buffered;
            self.plain_out_buffered = 0;
        }
        let r = self.add_and_flush(io, buf, written);
        let (code, n) = match &r {
            Ok((Flushed::Again, n)) => (crate::library::AGAIN, *n),
            Ok((Flushed::Done, n)) => (0, *n),
            Err(e) => (e.kind().number(), written),
        };
        io.trace(format_args!("rustls_send(len={len}) -> {code}, {n}"));
        r
    }

    /// Hand `buf` to the library and write out its records, `written`
    /// bytes of the send counted already: a library that takes none of
    /// them, its buffer full, fails the send as C's does, but leaves the
    /// bytes to be given again, unless some of the send went before.
    fn add_and_flush(
        &mut self,
        io: &mut TlsIo<'_>,
        buf: &[u8],
        mut written: usize,
    ) -> Result<(Flushed, usize), SendErr> {
        let mut plainwritten = 0;
        if !buf.is_empty() {
            io.trace(format_args!(
                "cf_send: adding {} plain bytes to Rustls",
                buf.len()
            ));
            match self.conn().write(buf) {
                Err(code) => {
                    return Err(SendErr::Fatal(io.fail(
                        ErrorKind::WriteError,
                        format_args!("rustls_connection_write: {}", code.words()),
                    )));
                }
                Ok(0) => {
                    let kind = io.fail(
                        ErrorKind::WriteError,
                        format_args!("rustls_connection_write: EOF"),
                    );
                    return Err(match written {
                        0 => SendErr::Retryable(kind),
                        _ => SendErr::Fatal(kind),
                    });
                }
                Ok(n) => plainwritten = n,
            }
        }
        match self.flush_out(io).map_err(SendErr::Fatal)? {
            // The records may be partly written, but the whole send waits,
            // remembering what the library took.
            Flushed::Again => {
                self.plain_out_buffered = plainwritten;
                if written > 0 {
                    return Ok((Flushed::Done, written));
                }
                Ok((Flushed::Again, written))
            }
            Flushed::Done => {
                written += plainwritten;
                Ok((Flushed::Done, written))
            }
        }
    }

    /// What the peer chose of the ALPN offer (`cr_set_negotiated_alpn`),
    /// said and kept. C makes nothing of what it says: a choice it
    /// refuses is said, and the handshake goes on.
    fn set_negotiated_alpn(&mut self, io: &mut TlsIo<'_>) {
        let conn = self
            .conn
            .as_ref()
            .expect("made at the handshake's first step");
        let chosen = conn.alpn().unwrap_or_default();
        let asked = self.negotiated.map(|c| c.name().as_bytes());
        // `cr_set_negotiated_alpn` is void: a choice `Curl_alpn_set_negotiated`
        // refuses is said, and the handshake goes on with what was agreed
        // before, if anything; only an accepted one is kept.
        if let Ok(agreed) = curl_core::tls::alpn_negotiated(io, self.alpn, asked, chosen) {
            self.negotiated = agreed;
        }
    }

    /// The handshake is over: what was agreed said, and the peer's chain
    /// reported if asked for.
    fn complete(&mut self, io: &mut TlsIo<'_>) -> Result<(), ErrorKind> {
        let conn = self
            .conn
            .as_ref()
            .expect("made at the handshake's first step");
        let ver = match conn.version() {
            TLS1_3 => "TLSv1.3",
            TLS1_2 => "TLSv1.2",
            _ => "TLS version unknown",
        };
        io.info(format_args!(
            "rustls: handshake complete, {ver}, ciphersuite: {}, key exchange group: {}",
            conn.suite_name(),
            conn.group_name()
        ));
        if io.wants_certinfo() {
            let mut count = 0;
            while conn.peer_cert(count).is_some() {
                count += 1;
                if count > MOST_CERTS {
                    return Err(io.fail(
                        ErrorKind::SslConnectError,
                        format_args!("{count} certificates is more than allowed ({MOST_CERTS})"),
                    ));
                }
            }
            let mut info = CertInfo::new(count).map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
            for i in 0..count {
                let der = conn.peer_cert(i).expect("counted above");
                curl_core::tls::x509::certinfo(io, &mut info, i, der)?;
            }
            io.set_certinfo(Some(info))?;
        }
        Ok(())
    }

    /// Move the handshake on, until it is done or the socket would block
    /// (`cr_connect`).
    fn connect(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
        io.trace(format_args!("cr_connect, state={}", self.state as i32));
        if self.conn.is_none() {
            let r = self.init_backend(io);
            io.trace(format_args!("cr_connect, init backend -> {}", number(&r)));
            r?;
            self.state = State::Negotiating;
        }
        loop {
            if !self.conn().is_handshaking() {
                // The library says it is done before it has sent its
                // Finished: it is let write once more.
                self.set_negotiated_alpn(io);
                if self.flush_records(io)? == Flushed::Again {
                    return Ok(Shaken::Waiting(On::Send.into()));
                }
                self.complete(io)?;
                let checked = checked(self.conn.as_ref(), io)?;
                self.state = State::Complete;
                return Ok(Shaken::Done(checked));
            }
            let conn = self.conn();
            let wants_read = conn.wants_read();
            let wants_write = conn.wants_write();
            assert!(
                wants_read || wants_write,
                "a handshake under way wants to read or to write"
            );
            if wants_write {
                io.trace(format_args!("rustls_connection wants us to write_tls."));
                if self.flush_records(io)? == Flushed::Again {
                    io.trace(format_args!("writing would block"));
                    return Ok(Shaken::Waiting(On::Send.into()));
                }
            }
            if wants_read {
                io.trace(format_args!("rustls_connection wants us to read_tls."));
                match self.recv_more(io) {
                    Ok(Some(0)) => {
                        return Err(io.fail(
                            ErrorKind::SslConnectError,
                            format_args!("TLS connect error: Connection closed abruptly"),
                        ));
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        io.trace(format_args!("reading would block"));
                        return Ok(Shaken::Waiting(On::Recv.into()));
                    }
                    Err(ErrorKind::RecvError) => return Err(ErrorKind::SslConnectError),
                    Err(kind) => return Err(kind),
                }
            }
        }
    }

    /// The goodbye (`cr_shutdown`).
    fn goodbye(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Result<Farewell, ErrorKind> {
        if !self.sent_shutdown {
            // Only once.
            self.sent_shutdown = true;
            if goodbye.sends() {
                self.conn().send_close_notify();
            }
        }
        match self.flush_records(io) {
            Ok(Flushed::Again) => return Ok(Farewell::Waits(On::Send)),
            Ok(Flushed::Done) => {}
            Err(kind) => {
                io.trace(format_args!("shutdown send failed: {}", kind.number()));
                return Err(kind);
            }
        }
        let mut buf = [0u8; 1024];
        let mut last = Ok(Got::Bytes(0));
        for _ in 0..10 {
            last = self.recv_plain(io, &mut buf);
            if !matches!(last, Ok(Got::Bytes(_))) {
                break;
            }
        }
        match last {
            Ok(Got::Again) => Ok(Farewell::Waits(On::Recv)),
            Err(kind) => {
                io.trace(format_args!("shutdown, error: {}", kind.number()));
                Err(kind)
            }
            // The peer's close_notify read: done.
            Ok(Got::Bytes(0)) => Ok(Farewell::Done),
            Ok(Got::Bytes(_)) => Ok(Farewell::Reading),
        }
    }
}

/// The type names PEM (`curl_strequal(type, "PEM")`).
fn is_pem(kind: &[u8]) -> bool {
    kind.eq_ignore_ascii_case(b"PEM")
}

/// A copy of the blob `blob`, if it fits a buffer of `most` bytes with
/// the zero byte C adds; else the transfer fails with why, said of `what`
/// (`curlx_dyn_addn`).
fn copy_blob(
    io: &mut TlsIo<'_>,
    blob: &[u8],
    most: usize,
    what: &str,
) -> Result<Vec<u8>, ErrorKind> {
    let (kind, why) = if blob.len() >= most {
        (ErrorKind::TooLarge, "too large")
    } else {
        let mut copy = Vec::new();
        if copy.try_extend_from_slice(blob).is_ok() {
            return Ok(copy);
        }
        (ErrorKind::OutOfMemory, "out of memory")
    };
    Err(io.fail(kind, format_args!("rustls: failed to copy {what} ({why})")))
}

/// The peer checked as its handshake ends: the library matched its name
/// with its chain, or, verifying neither, neither. The key it proved to
/// hold is the one pinned, if one is, whether or not it is verified.
fn checked<C: Conn>(conn: Option<&C>, io: &mut TlsCx<'_>) -> Result<Checked, ErrorKind> {
    let pin = match pin::of(io) {
        Pin::NotAsked(pin) => pin,
        Pin::Asked(ask) => {
            let Some(key) = conn.and_then(Conn::peer_key) else {
                return Err(io.fail(
                    ErrorKind::SslPinnedpubkeynotmatch,
                    format_args!("rustls: failed to read the peer's public key"),
                ));
            };
            match ask.check(io, &key) {
                Ok(pin) => pin,
                Err(kind @ ErrorKind::SslPinnedpubkeynotmatch) => {
                    return Err(io.fail(
                        kind,
                        format_args!("SSL: public key does not match pinned public key"),
                    ));
                }
                Err(kind) => return Err(kind),
            }
        }
    };
    let residuals = Residuals::NONE.host_check_follows_chain(io);
    // The verifier, set with the server's name where the peer is
    // verified, matched it in the handshake; where the peer is not, there
    // is none.
    let name = if residuals.has(Residual::HostCheckFollowsChain) {
        PeerName::not_asked(io)
    } else {
        PeerName::by_handshake(io)
    };
    // The verifier set where the peer is to be verified fails the
    // handshake of one it does not verify.
    let peer = PeerEvidence::leaf(io, conn.and_then(|c| c.peer_cert(0)));
    let status = StatusProof::not_asked(io);
    Checked::new(io, VerifiedBy::Library, peer, status, pin, name, residuals)
}

impl<G: Rustls> TlsSession for Session<G> {
    /// Once complete, the check made again is the same: it is the
    /// session's settings, which do not change.
    fn handshake(&mut self, io: &mut TlsIo<'_>) -> Result<Shaken, ErrorKind> {
        if self.state == State::Complete {
            return Ok(Shaken::Done(checked(self.conn.as_ref(), io)?));
        }
        self.connect(io)
    }

    /// Every read that fails is fatal: a socket's failure, which rustls
    /// is not told of again, or rustls's own, which it keeps and answers
    /// with again (`rustls_connection_process_new_packets`), or the peer's
    /// end without its close_notify.
    fn recv(&mut self, io: &mut TlsIo<'_>, buf: &mut [u8]) -> Result<Recv, RecvFailed> {
        match self.recv_plain(io, buf) {
            Ok(Got::Again) => Ok(Recv::WouldBlock),
            Ok(Got::Bytes(n)) => Ok(NonZeroUsize::new(n).map_or(Recv::Eof, Recv::Data)),
            Err(_) => Err(RecvFailed::Fatal(said())),
        }
    }

    fn send<'b>(&mut self, io: &mut TlsIo<'_>, bytes: &'b [u8]) -> Result<TlsSent<'b>, SendFailed> {
        match self.send_plain(io, bytes) {
            Ok((_, n)) => TlsSent::of(bytes, n),
            Err(SendErr::Refused(_)) => Err(SendFailed::Refused(said())),
            Err(SendErr::Retryable(_)) => Err(SendFailed::Retryable(said())),
            Err(SendErr::Fatal(_)) => Err(SendFailed::Fatal(said())),
        }
    }

    fn shutdown(&mut self, io: &mut TlsIo<'_>, goodbye: Goodbye) -> Result<Farewell, ErrorKind> {
        if self.conn.is_none() || self.shut {
            return Ok(Farewell::Done);
        }
        self.waits = TlsWait::Nothing;
        let done = self.goodbye(io, goodbye);
        self.shut = matches!(done, Ok(Farewell::Done) | Err(_));
        done
    }

    fn holds(&self) -> usize {
        self.plain_out_buffered
    }

    fn waits(&self) -> TlsWait {
        self.waits
    }

    fn pending(&self) -> bool {
        self.data_in_pending
    }

    fn unread(&mut self, _io: &mut TlsIo<'_>) -> bool {
        self.data_in_pending && self.conn().unread()
    }

    fn chosen(&self) -> Option<Chosen> {
        self.negotiated
    }

    /// None: C hands out its `rustls_connection`, rustls-ffi's, which
    /// this build has none of (`DIVERGENCE.md`).
    fn native(&self) -> Option<TlsNative<'_>> {
        None
    }

    /// None: C's Rustls build makes no channel binding
    /// (`get_channel_binding` is NULL).
    fn channel_binding(&self, _: &mut dyn BindingNotes) -> Result<Option<Vec<u8>>, ErrorKind> {
        Ok(None)
    }
}

#[cfg(test)]
mod unit2640 {
    use curl_alloc::TryArc;
    use curl_core::options::{CaSetting, ColdGroup as _};
    use curl_core::tls::{
        Alpn, CaDefaults, Kept, TlsIdentity, TlsIo, TlsOrigin, TlsPeer, TlsPeerKind,
    };

    use super::*;
    use crate::fake::{Fake, Wire, World};

    const HOST: &[u8] = b"example.com";

    /// A send before the handshake's end, `partial` bytes of the hello
    /// going out before it blocks, then retried: with the same bytes or
    /// more (`extend`), after a flush of no bytes (`flush_only`), or into
    /// a socket that then fails (`fatal`).
    fn run(partial: usize, extend: bool, flush_only: bool, fatal: bool) {
        let case = format!("partial {partial}, {extend}, {flush_only}, {fatal}");
        let lib = Fake::new(World::default());
        lib.w().out.push_back(b"ClientHello".to_vec());
        let mut id = TlsIdentity::for_tests(
            true,
            true,
            curl_core::options::TlsOptions::NONE,
            CaDefaults::NONE,
            TlsOrigin::First,
        );
        id.options.ca_blob = CaSetting::Given(b"CA".to_vec());
        let id = TryArc::try_new(id).unwrap();
        let peer = TlsPeer {
            name: HOST,
            port: 443,
            kind: TlsPeerKind::Name,
            early_data: false,
            ech_configs: None,
        };
        let mut s = Session::new(lib, &id, &peer, Alpn::None, None).unwrap();
        let mut kept = Kept::new();
        let mut wire = Wire {
            room: Some(0),
            ..Wire::default()
        };
        macro_rules! io {
            ($f:expr) => {
                TlsIo::testing(&id, HOST, &mut kept, &wire, $f)
            };
        }
        io!(|io| s.handshake(io).map(|shaken| shaken.as_handshake())).unwrap();
        assert!(wire.sent.lock().unwrap().is_empty(), "{case}");

        let buf = [b'x'; 1024];
        let retry = [b'x'; 1536];
        let writes = || lib.w().made("write_tls").len();
        let sent_len = |wire: &Wire| wire.sent.lock().unwrap().len();
        if partial > 0 {
            wire.room = Some(partial);
            lib.w().write_tls_fails.extend([None, Some(Errno::Again)]);
        }
        let got = io!(|io| s.send(io, &buf)).unwrap();
        assert_eq!(got, TlsSent::WouldBlock, "{case}");
        assert_eq!(sent_len(&wire), partial, "{case}");
        wire.room = Some(0);
        let got = io!(|io| s.send(io, &retry[..1024])).unwrap();
        assert_eq!(got, TlsSent::WouldBlock, "{case}");

        let before = writes();
        let got = io!(|io| s.send(io, &retry[..1023]));
        assert!(
            matches!(got, Err(SendFailed::Refused(_))),
            "{case}: {got:?}"
        );
        assert_eq!(writes(), before, "{case}: a short retry wrote");
        if flush_only {
            assert_eq!(io!(|io| s.flush_records(io)), Ok(Flushed::Again), "{case}");
        }
        if fatal {
            wire.room = None;
            lib.w().write_tls_fails.push_back(Some(Errno::Invalid));
            let got = io!(|io| s.send(io, &retry[..1024]));
            assert!(matches!(got, Err(SendFailed::Fatal(_))), "{case}: {got:?}");
            return;
        }
        wire.room = None;
        if flush_only {
            assert_eq!(io!(|io| s.flush_records(io)), Ok(Flushed::Done), "{case}");
            assert!(sent_len(&wire) > partial, "{case}");
        }
        let before = writes();
        let got = io!(|io| s.send(io, &retry[..1023]));
        assert!(
            matches!(got, Err(SendFailed::Refused(_))),
            "{case}: {got:?}"
        );
        assert_eq!(writes(), before, "{case}: a short retry wrote");

        let len = if extend { retry.len() } else { buf.len() };
        let got = io!(|io| s.send(io, &retry[..len])).unwrap();
        assert_eq!(got.count(), len, "{case}");
        assert!(sent_len(&wire) > partial, "{case}");
        // The library was given each byte once.
        let want: &[&str] = match extend {
            true => &["write(1024)", "write(512)"],
            false => &["write(1024)"],
        };
        assert_eq!(lib.w().made("write("), want, "{case}");
        let mut plain = [b"ClientHello".to_vec(), b"E:".to_vec(), buf.to_vec()].concat();
        if extend {
            plain.extend_from_slice(b"E:");
            plain.extend_from_slice(&[b'x'; 512]);
        }
        assert_eq!(*wire.sent.lock().unwrap(), plain, "{case}");
    }

    /// unit2640: a send that blocked keeps count of what the library took
    /// of it: a shorter retry is refused and writes nothing, a socket's
    /// failure is not hidden, and a retry of the same bytes or more counts
    /// them without handing them over again. C runs each case against a
    /// server's session and a proxy's, which here are one type.
    #[test]
    fn unit2640_a_blocked_send_s_retry_adds_nothing_twice() {
        for partial in [0, 7] {
            for extend in [false, true] {
                for flush_only in [false, true] {
                    for fatal in [false, true] {
                        run(partial, extend, flush_only, fatal);
                    }
                }
            }
        }
    }
}
