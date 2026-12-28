//! FTP (`lib/ftp.c`): a control connection that logs in once, after
//! `AUTH` if TLS is asked for and it is not over TLS already, and learns
//! where it starts; then for each transfer the commands that reach its
//! directory, set its type and ask its size, and a data connection of its
//! own, its second, which the transfer's bytes go over, the server's
//! verdict on them read on the control connection as the transfer ends.

mod data;
mod list;
mod memory;
mod path;
mod port;
mod reply;
#[cfg(test)]
mod tests;
mod wildcard;

pub(crate) use wildcard::{Matching, Wildcard};

use curl_alloc::{TryArc, TryVec as _};

use self::data::{Caller, DataConn, DataTls, Reached};
use self::path::{Path, PathError, TypeCode};
use super::login::{LoginCx, Talk};
use super::pingpong::drive::{self, Read, Reader};
use super::pingpong::ftp::Ftp as Ends;
use super::pingpong::{
    ClearOrTls, MAX_READS, Pingpong, TlsGate, UpgradeReady, tls_gate, upgrade_refused,
};
use super::ready::ConnReady;
use super::xfer::{ReadFailed, Receive, Sink, Source, write_end};
use super::{Connect, DoPhase, DoStep, Finish, ProtoStep, Waiting};
use crate::auth::creds::{Credentials, Takes};
use crate::components::Component;
use crate::conn::RecvFailed;
use crate::conn::io::{Recv, Sent};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use crate::conn::io::{Closer, Events, InterfaceAddress, Remote, Sock, Socket};
use crate::conn::layer::{LayerAnswer, LayerQuery, Lower as _, Parting};
use crate::conn::line::LineConn;
use crate::conn::mux::Carrier;
use crate::conn::{ConnLease, Held, NetRoute, Peer, RouteCold};
use crate::deliver::{self, Expect, Pause, Pipeline, Reach};
use crate::error::{ErrorKind, url_error};
use crate::multi::Host;
use crate::multi::cx::DriveCx;
use crate::multi::state::StepCx;
use crate::multi::timers::TimeLeft;
use crate::options::{Ccc, CreateDirs, FtpMethod, Lines, LiveCursor, Method, TakenCursor, UseSsl};
use crate::time::Instant;
use crate::tls::TlsWait;
use crate::trace;
use crate::upload::chain::Body;
use crate::upload::sending::Sending;
use crate::upload::{self, Upload};
use crate::url::{GetOptions, Part, Url};

/// Where the connection's back and forth is (`ftpstate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Stop,
    Wait220,
    Auth,
    User,
    Pass,
    Acct,
    Pbsz,
    Prot,
    Ccc,
    Pwd,
    Syst,
    Namefmt,
    Quote,
    RetrPrequote,
    StorPrequote,
    ListPrequote,
    /// `CWD` to where the login started, before a transfer's own commands
    /// ([`go_home`]). C has no such state.
    Home,
    Cwd,
    Mkd,
    Mdtm,
    Type,
    ListType,
    RetrListType,
    RetrType,
    StorType,
    Size,
    RetrSize,
    StorSize,
    Rest,
    RetrRest,
    Port,
    Pret,
    Pasv,
    List,
    Retr,
    Stor,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Stop => "STOP",
            State::Wait220 => "WAIT220",
            State::Auth => "AUTH",
            State::User => "USER",
            State::Pass => "PASS",
            State::Acct => "ACCT",
            State::Pbsz => "PBSZ",
            State::Prot => "PROT",
            State::Ccc => "CCC",
            State::Pwd => "PWD",
            State::Syst => "SYST",
            State::Namefmt => "NAMEFMT",
            State::Quote => "QUOTE",
            State::RetrPrequote => "RETR_PREQUOTE",
            State::StorPrequote => "STOR_PREQUOTE",
            State::ListPrequote => "LIST_PREQUOTE",
            State::Home | State::Cwd => "CWD",
            State::Mkd => "MKD",
            State::Mdtm => "MDTM",
            State::Type => "TYPE",
            State::ListType => "LIST_TYPE",
            State::RetrListType => "RETR_LIST_TYPE",
            State::RetrType => "RETR_TYPE",
            State::StorType => "STOR_TYPE",
            State::Size => "SIZE",
            State::RetrSize => "RETR_SIZE",
            State::StorSize => "STOR_SIZE",
            State::Rest => "REST",
            State::RetrRest => "RETR_REST",
            State::Port => "PORT",
            State::Pret => "PRET",
            State::Pasv => "PASV",
            State::List => "LIST",
            State::Retr => "RETR",
            State::Stor => "STOR",
        }
    }
}

/// What a transfer moves over the data connection (`curl_pp_transfer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transfer {
    /// The file or the listing (`PPTRANSFER_BODY`).
    Body,
    /// What is known of the file alone, its size and time
    /// (`PPTRANSFER_INFO`).
    Info,
    /// Nothing (`PPTRANSFER_NONE`).
    None,
}

/// How a passive data connection is asked for: its index in C's
/// `mode[]` (`count1` in `FTP_PASV`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Passive {
    Epsv,
    Pasv,
}

/// What FTP keeps on its connection (`struct ftp_conn`, and the
/// connection's FTP bits).
#[derive(Debug)]
pub(crate) struct FtpConn {
    pp: Pingpong,
    state: State,
    /// The type the server is set to and the directory the last transfer
    /// ended in, as far as they are known (`transfertype`, `prevpath`).
    memory: memory::Memory,
    /// Where the login left it (`entrypath`).
    entry_path: Option<Vec<u8>>,
    /// The server's system, once asked (`server_os`).
    server_os: Option<Vec<u8>>,
    /// Passive data connections are asked for with `EPSV`
    /// (`bits.ftp_use_epsv`), as its route says until one is refused.
    use_epsv: bool,
    /// Active ones are offered with `EPRT` (`bits.ftp_use_eprt`),
    /// likewise.
    use_eprt: bool,
    /// The data connection is protected by TLS (`bits.ftp_use_data_ssl`).
    data_tls: bool,
    /// What of its route few routes have, the credentials and the
    /// settings it logs in with among it: the route owns them.
    cold: Option<TryArc<RouteCold>>,
    /// The TLS identity it is upgraded with, made for it as it was set
    /// up, if it may be (`NetRoute::upgrade`).
    upgrade: Option<TryArc<crate::tls::TlsIdentity>>,
    /// The protocol's connect was called on it, its connecting is next
    /// (`bits.protoconnstart`).
    proto_connecting: bool,
    /// The proof of its login, from the server's taking it until the
    /// connect, done, takes it.
    ready: Option<ConnReady>,
}

impl FtpConn {
    /// Where its back and forth is.
    pub(crate) fn state(&self) -> State {
        self.state
    }

    /// Where its back and forth stands between two requests
    /// ([`Pingpong::rest`]).
    pub(crate) fn rest(&self) -> crate::conn::line::Rest {
        self.pp.rest()
    }
}

/// The credentials a connection logs in with, as its route holds them.
fn login_of(cold: &Option<TryArc<RouteCold>>) -> Option<&Credentials> {
    cold.as_deref().and_then(|c| c.login.as_ref())
}

/// What the connection is set up and logs in with beyond its
/// credentials: the account and the alternative to `USER`, as the
/// request's gate let them in, its `CCC`, its `AUTH` and its data
/// connections' commands (`route_cold`), which every FTP route has.
fn setup_of(cold: &Option<TryArc<RouteCold>>) -> &crate::conn::FtpSetup {
    cold.as_deref()
        .and_then(|c| c.ftp.as_ref())
        .expect("an FTP connection's route has its setup")
}

/// How long DONE leaves the multi to its other transfers and its timers
/// once it has read or sent `MAX_READS` times for one answer in a step.
const DONE_REST: std::time::Duration = std::time::Duration::from_millis(1);

/// How far the connection asks for TLS (`ftpc->use_ssl`), as its route
/// says.
fn use_ssl_of(cold: &Option<TryArc<RouteCold>>) -> UseSsl {
    RouteCold::of(cold).use_ssl
}

/// What a transfer knows of its control connection, for the data
/// connection it makes.
#[derive(Debug)]
struct Control {
    route: NetRoute,
    number: crate::conn::ConnNumber,
    /// The address it reached, as a peer's host names it.
    remote: Option<Vec<u8>>,
    /// The address it reached, and its end here.
    remote_addr: Option<SocketAddr>,
    local: Option<SocketAddr>,
    /// It goes through a proxy (`Curl_conn_is_tunneling`).
    tunnels: bool,
}

/// Where a passive data connection goes: a host, and the IPv6 scope its
/// address is of, which only what is known of the control connection
/// tells, as no answer of the server's names one.
struct DataHost {
    name: Vec<u8>,
    scope: Option<NonZeroU32>,
}

impl Control {
    /// The scope its peer's address is of: its own socket's, however it
    /// was found (the URL's zone, the resolver's answer, a local
    /// interface's), else the one the peer is named in. Through a proxy
    /// the socket's is the proxy's, and says nothing of the server's.
    fn scope(&self) -> Option<NonZeroU32> {
        let socket = match self.remote_addr {
            Some(SocketAddr::V6(a)) if !self.tunnels => NonZeroU32::new(a.scope_id()),
            _ => None,
        };
        socket.or(self.route.destination().scope())
    }

    /// Whom the server's data connection comes from when it connects
    /// back: the address this one reached, unless that is a proxy's.
    fn calls_back_from(&self) -> Caller {
        match self.remote_addr {
            Some(at) if !self.tunnels => Caller::server(at.ip()),
            _ => Caller::Unknown,
        }
    }
}

/// Where DONE is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    /// The answer to the transfer's command is read (`ftp_done_control_reply`).
    Reply,
    /// The commands after the transfer are sent, the one their walk is
    /// at awaiting its answer (`ftp_sendquote`).
    Postquote,
}

/// What an answer read while the server is to connect was taken for as its
/// read began (`ftp_check_ctrl_on_data_wait`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heeding {
    /// A refusal, held before the wait began: it fails whatever it says.
    Refusal,
    /// An answer, whose code says what it means.
    Answer,
}

/// An answer C reads blocking is read, `read` bytes of it, or its read
/// failed, said as C's read says it ends (`getftpresponse`): its code,
/// which a 421 has though it fails the read, 0 for another failure.
fn response_read<H: Host>(
    cx: &mut StepCx<'_, H>,
    result: Result<u32, ErrorKind>,
    read: u64,
) -> u32 {
    let (result, code) = match result {
        Ok(code) => (0, code),
        Err(e @ ErrorKind::OperationTimedout) => (e.number(), 421),
        Err(e) => (e.number(), 0),
    };
    trace::of(
        cx,
        Component::Ftp,
        format_args!("getftpresponse -> result={result}, nread={read}, ftpcode={code}"),
    );
    code
}

/// An FTP transfer (`struct FTP`, and what C's request and connection
/// keep of it while it runs).
/// A transfer's data connection, as far as it came (C's `chain_data`,
/// told apart by `data_shutdown`).
#[derive(Debug, Default)]
enum Data {
    /// None is open: none was set up yet, or the one set up was given up
    /// before its end.
    #[default]
    NotOpen,
    /// Set up: being made, or up.
    Open(Box<DataConn>),
    /// Read or sent to its end, then shut down and closed in the exchange
    /// (`data_shutdown`).
    Spent,
}

impl Data {
    fn open(&self) -> Option<&DataConn> {
        match self {
            Data::Open(data) => Some(data),
            Data::NotOpen | Data::Spent => None,
        }
    }

    fn open_mut(&mut self) -> Option<&mut DataConn> {
        match self {
            Data::Open(data) => Some(data),
            Data::NotOpen | Data::Spent => None,
        }
    }

    /// The open one, taken: none is open after.
    fn take_open(&mut self) -> Option<Box<DataConn>> {
        match std::mem::take(self) {
            Data::Open(data) => Some(data),
            other => {
                *self = other;
                None
            }
        }
    }
}

/// The control connection's TLS being shut down after `CCC`.
#[derive(Clone, Copy, Debug)]
struct Clearing {
    /// The instant it is over at the latest.
    deadline: Instant,
    /// The last try read all one pass reads: the next does not wait for
    /// the socket.
    read_on: bool,
}

#[derive(Debug)]
pub(crate) struct Request {
    pub(super) base: super::base::RequestBase,
    /// The URL's path after its first slash, encoded, its `;type=` cut
    /// off (`ftp->path`).
    encoded: Vec<u8>,
    /// The path decoded and split, in DO (`rawpath`, `dirs`, `file`);
    /// none before, or once let go.
    parsed: Option<Path>,
    /// The transfer is in ASCII (`state.prefer_ascii`).
    prefer_ascii: bool,
    /// A listing is of names alone (`state.list_only`).
    list_only: bool,
    /// The transfer stores a file (`state.upload`).
    upload: bool,
    /// No body is wanted (`req.no_body`).
    no_body: bool,
    transfer: Transfer,
    /// The size of the download, once known (`downloadsize`).
    download_size: Option<u64>,
    /// The file's size, known before asking (`known_filesize`).
    known_filesize: Option<u64>,
    /// Where in the file the transfer starts; below zero, how much of
    /// its end it takes (`state.resume_from`).
    resume_from: i64,
    /// The most of the file asked for (`req.maxdownload`).
    max_download: Option<u64>,
    /// The download is of a range: its end is not checked
    /// (`dont_check`).
    dont_check: bool,
    /// The download asks for a range, taken as it starts
    /// (`state.use_range`): the data connection's end is not its end.
    use_range: bool,
    /// The second connection is to be made after DO (`bits.do_more`).
    do_more: bool,
    /// The connection carried a transfer before this one (`bits.reuse`).
    reused: bool,
    /// The control connection's TLS is being made, after `AUTH`, its
    /// go-ahead all the server sent.
    upgrading: Option<UpgradeReady>,
    /// The control connection's TLS is being shut down after `CCC`, until
    /// this instant at the latest.
    clearing: Option<Clearing>,
    /// The server is about to move the data, and the data connection is
    /// not up yet, its TLS still being made, or, for an active one, the
    /// server not connected back (`wait_data_conn`): DO_MORE waits for it.
    initiating: bool,
    /// The size of the upload, less what a resume skips
    /// (`state.infilesize`).
    infilesize: Option<u64>,
    /// The directories are reached (`cwddone`): from the start, or once the
    /// walk to them ended well.
    cwd_done: bool,
    /// The data is text, its line ends the platform's to be (`TYPE A`).
    text: bool,
    /// The `CWD`s sent (`cwdcount`).
    cwd_count: usize,
    /// A `MKD` was tried for the directory a `CWD` failed for (`count2`
    /// in `FTP_CWD`).
    mkd_tried: bool,
    /// The `MKD`s that may fail before the `CWD` is tried again (`count3`
    /// in `FTP_MKD`).
    mkd_may_fail: u8,
    /// The application's commands after the transfer, as DONE started
    /// sending them (`ftp_sendquote`'s list), and the one sent: what a
    /// callback sets while they go reaches the next request, not this one.
    postquote: TakenCursor,
    /// Where the walk of the quote commands before the transfer or its
    /// command is, the list read live at each (`count1` in the quote
    /// states).
    quote: LiveCursor,
    /// It may fail (`count2` in the quote states).
    quote_may_fail: bool,
    /// The `AUTH` asked, by its index in C's `ftpauth[]` (`count1` in
    /// `FTP_AUTH`), the step to the next (`count2`) and the tries made
    /// after the first (`count3`).
    auth_at: usize,
    auth_next: bool,
    auth_tries: u8,
    /// How the passive data connection is asked for.
    passive: Passive,
    /// Which command offered the active one, if one was sent.
    port_cmd: Option<PortCmd>,
    /// `USER` was refused and the command the application gives in its
    /// place sent (`ftp_trying_alternative`).
    trying_alternative: bool,
    /// The data connection (C's `SECONDARYSOCKET`), from the command
    /// that sets it up to DONE, which closes it (`ftp_done`): the
    /// transfer's alone, so that nothing past its end can reach it.
    data: Data,
    /// The upload as it goes.
    sending: Option<Box<Sending>>,
    /// The download: the size the server says it is (`req.size`), and
    /// whether it is still being read (`KEEP_RECV`).
    receive: Receive,
    /// The upload is all sent (`upload_done`).
    upload_done: bool,
    control: Option<Control>,
    /// What TLS is made with and said as as the control connection is
    /// upgraded.
    in_place: crate::multi::state::tls::InPlace,
    /// The login is driven as the connection is set up, by FTP's filter
    /// below the setup filter (`cf_ftp_connect`).
    in_setup: bool,
    /// When the control connection's TLS, put on in place during the
    /// login, was made: the connection's TLS time, said as it is up.
    tls_made: Option<Instant>,
    /// The answers' bytes (`req.headerbytecount`).
    header_bytes: u64,
    /// DONE's step, once it reads on the control connection.
    ending: Option<Ending>,
    /// The bytes of the whole answers DONE has read (`nread`): a line
    /// of one not yet ended counts for nothing.
    ending_read: u64,
    /// The answer that ends the wait for the server to connect is being
    /// read.
    heeding: Option<Heeding>,
    round: drive::Blocking,
    due: Option<Instant>,
    /// When the wait for the data connection after the transfer started
    /// runs out of time, as it waits (`initiating`).
    data_due: Option<Instant>,
    /// Since when a data connection is being made: the first to begin,
    /// though it was given up for another, until one is made
    /// (`second_connecting`).
    connect_start: Option<Instant>,
    /// What DONE was given, for its trace and the checks after the
    /// answer.
    status: Result<(), ErrorKind>,
    premature: bool,
    /// The wildcard download the request is one of, while it is made.
    wildcard: Option<Box<Wildcard>>,
}

/// The ways a step of the back and forth can fail.
type Step = Result<(), ErrorKind>;

/// C's `ftpauth[]`.
const AUTHS: [&[u8]; 2] = [b"SSL", b"TLS"];

impl Request {
    /// Its setup for the connection, said (`ftp_setup_connection`'s
    /// trace).
    pub(crate) fn set_up_said<H: Host>(cx: &mut StepCx<'_, H>) {
        trace::of(cx, Component::Ftp, format_args!("setup connection -> 0"));
    }

    /// A transfer of `url`, `ftps` if `secured`: its peer, the
    /// credentials its URL and the application give, a `.netrc`'s if
    /// asked for, and its path, a `;type=` cut off its end
    /// (`ftp_setup_connection`, `type_url_check`).
    pub(crate) fn new<H: Host>(
        url: &Url,
        to: super::Addressed<'_>,
        cx: &mut StepCx<'_, H>,
    ) -> Result<Request, ErrorKind> {
        let scheme = to.peer.scheme();
        let pipeline = Pipeline::new(Reach::Network);
        let mut base = super::base::RequestBase::new(to, pipeline);
        let takes = Takes::of(Some(scheme));
        let credentials = super::request_credentials(cx, base.gate(), url, takes)?;
        base.credentials = super::with_netrc(credentials, base.peer().name(), takes, cx)?;
        let encoded = GetOptions {
            url_encode: true,
            ..GetOptions::NONE
        };
        let path = url.get(Part::Path, encoded).map_err(url_error)?;
        let mut encoded = Vec::new();
        encoded
            .try_extend_from_slice(path.strip_prefix(b"/").unwrap_or(&path))
            .map_err(|_| ErrorKind::OutOfMemory)?;
        let options = cx.easy().options();
        let mut prefer_ascii = options.line.ftp.ascii;
        let mut list_only = options.line.list_only;
        match path::type_code(&mut encoded) {
            Some(TypeCode::Ascii) => prefer_ascii = true,
            Some(TypeCode::Names) => list_only = true,
            Some(TypeCode::Binary) => prefer_ascii = false,
            None => {}
        }
        let (upload, no_body) = (base.uploads(), base.method() == Method::Head);
        Ok(Request {
            base,
            encoded,
            parsed: None,
            prefer_ascii,
            list_only,
            upload,
            no_body,
            transfer: Transfer::Body,
            download_size: Some(0),
            known_filesize: None,
            resume_from: 0,
            max_download: None,
            dont_check: false,
            use_range: false,
            do_more: false,
            reused: false,
            upgrading: None,
            clearing: None,
            initiating: false,
            infilesize: options.upload.size(),
            cwd_done: false,
            text: false,
            cwd_count: 0,
            mkd_tried: false,
            mkd_may_fail: 0,
            postquote: TakenCursor::start(&Lines::NONE),
            quote: LiveCursor::start(),
            quote_may_fail: false,
            auth_at: 0,
            auth_next: true,
            auth_tries: 0,
            passive: Passive::Epsv,
            port_cmd: None,
            trying_alternative: false,
            data: Data::NotOpen,
            sending: None,
            receive: Receive::default(),
            upload_done: false,
            control: None,
            in_place: Default::default(),
            in_setup: false,
            tls_made: None,
            header_bytes: 0,
            ending: None,
            ending_read: 0,
            heeding: None,
            round: drive::Blocking::default(),
            due: None,
            data_due: None,
            connect_start: None,
            status: Ok(()),
            premature: false,
            wildcard: None,
        })
    }

    /// The request is one of `wildcard`'s, given to it until it is over.
    pub(crate) fn give_wildcard(&mut self, wildcard: Box<Wildcard>) {
        self.wildcard = Some(wildcard);
    }

    /// Its credentials, which its route takes.
    pub(crate) fn take_login(&mut self) -> Option<Credentials> {
        self.base.credentials.take()
    }

    /// Whether nothing came back for the request, which waits for a body
    /// it has not read to its end: one that may be made again on a fresh
    /// connection, its reused one having died (`Curl_retry_request` for a
    /// scheme outside HTTP's, which retries no upload).
    pub(crate) fn received_nothing(&self) -> bool {
        !self.no_body && self.header_bytes == 0 && self.base.pipeline.bytecount() == 0
    }

    /// The size of the body to receive, once the answer to `RETR` or the
    /// listing's command settled it (`req.size`).
    pub(crate) fn request_size(&self) -> Option<u64> {
        self.receive.size()
    }

    /// Whether the request, once made, moves anything over the data
    /// connection.
    pub(crate) fn exchanges(&self) -> bool {
        self.receive.is_receiving() || self.sending.is_some()
    }

    /// Whether the upload has more to send.
    pub(crate) fn sending(&self) -> bool {
        self.sending.is_some()
    }

    /// When DONE, as it awaits an answer, looks again: its poll's end.
    pub(crate) fn due(&self) -> Option<Instant> {
        match (self.due, self.data_due) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Since when its data connection is being made, one given up on the
    /// way among it, until one is made (C's `connect_start_ms`, which only
    /// a connect that completes clears): the connect limit counts from
    /// then.
    pub(crate) fn second_connecting(&self) -> Option<Instant> {
        self.connect_start
    }

    /// It waits for its data connection to be made after the transfer
    /// started, where C blocks (`ftp_initiate_transfer`'s connect): it
    /// times that wait itself.
    pub(crate) fn waits_for_data(&self) -> bool {
        self.data_due.is_some()
    }

    /// What the exchange waits for on the control connection: nothing,
    /// the data connection's bytes are its own (`Curl_xfer_setup_recv`
    /// of the second socket).
    pub(crate) fn interest(&self, _: Pause) -> Events {
        Events::NONE
    }

    /// What the control connection waits for while the data moves, the
    /// transfer wanting `transfer` of its connections: FTP's filter, at
    /// the head of the control connection's layers, gives the transfer's
    /// wants to the data connection and leaves the control connection
    /// waiting for input, and for output too while a command is part
    /// sent (`cf_ftp_adjust_pollset`). Not while the data connection is
    /// up and no answer awaited: nothing reads the control connection
    /// then, and a server that writes on it would have each wait end at
    /// once. A transfer that wants nothing has no filter asked
    /// (`Curl_cfchain_adjust_pollset`).
    pub(crate) fn control_interest(&self, transfer: Events, line: Option<&LineConn>) -> Events {
        // Defensive, and C's shape (`Curl_cfchain_adjust_pollset` asks the
        // chain only when the pollset already holds a socket). For FTP it
        // changes nothing observable and has no witness: a reachable empty
        // `transfer` always means the data connection is up and the control
        // idle, which the `Stop` arm below already answers `NONE`, and
        // `line` is never `None` here, since an FTP transfer keeps an FTP
        // state. Removing it is an equivalent mutant, so it has no sabotage
        // entry.
        if transfer.is_empty() {
            return Events::NONE;
        }
        match line {
            Some(LineConn::Ftp(pc)) => {
                let waits = drive::waits(&pc.pp) | Events::IN;
                let up = self.data.open().is_some_and(|d| d.reached() == Reached::Up);
                if up && pc.state == State::Stop && !waits.contains(Events::OUT) {
                    Events::NONE
                } else {
                    waits
                }
            }
            Some(_) => unreachable!("an FTP transfer's connection keeps FTP's state"),
            None => Events::IN,
        }
    }

    /// What the transfer wants of the data connection: its bytes as the
    /// exchange moves them, unless paused; nothing while the request is
    /// made, its setup waiting for what it needs.
    pub(crate) fn data_wants(&self, pause: Pause, exchanging: bool) -> Events {
        if !exchanging {
            Events::NONE
        } else if self.sending.is_some() {
            if pause.send_paused() {
                Events::NONE
            } else {
                Events::OUT
            }
        } else if self.receive.is_receiving() && !pause.recv_paused() {
            Events::IN
        } else {
            Events::NONE
        }
    }

    /// The data connection's sockets, and what each waits for, the
    /// transfer wanting `wanted` of it and `transfer` of all its
    /// connections.
    pub(crate) fn data_pollset(
        &self,
        wanted: Events,
        transfer: Events,
    ) -> impl Iterator<Item = (&dyn Socket, Events)> {
        self.data
            .open()
            .into_iter()
            .flat_map(move |d| d.pollset(wanted, transfer))
    }

    /// What the data connection says in the pollset.
    pub(crate) fn data_says(
        &self,
    ) -> Option<
        crate::multi::state::side::SideSays<impl Iterator<Item = crate::conn::io::SocketKey> + '_>,
    > {
        self.data.open().and_then(DataConn::says)
    }

    /// `f` run with the data connection, if there is one, and the request
    /// beside it, which its setup borrows; the data connection is the
    /// request's again whatever `f` returns.
    fn with_data<R>(&mut self, f: impl FnOnce(&mut Self, &mut DataConn) -> R) -> Option<R> {
        let mut data = self.data.take_open()?;
        let r = f(self, &mut data);
        assert!(
            matches!(self.data, Data::NotOpen),
            "one data connection at a time"
        );
        // One a read or a send closed at its end is spent.
        self.data = if data.closed() {
            Data::Spent
        } else {
            Data::Open(data)
        };
        Some(r)
    }

    /// What the back and forth waits for on the control connection in
    /// `phase` (`ftp_pollset`, `ftp_domore_pollset`): its answer, once
    /// DO_MORE's commands stopped to wait for the data connection; and
    /// nothing while a passive data connection is made after the server
    /// said it would move the data, as C makes it blocking, polling the
    /// data connection alone (`ftp_initiate_transfer`): input the control
    /// connection holds unread then is no reason to run again.
    fn control_waits(&self, phase: Waiting, line: Option<&LineConn>) -> Events {
        if self.initiating && self.port_cmd.is_none() {
            return Events::NONE;
        }
        match line {
            Some(LineConn::Ftp(pc)) if phase == Waiting::More && pc.state == State::Stop => {
                Events::IN
            }
            Some(LineConn::Ftp(pc)) => drive::waits(&pc.pp),
            Some(_) => unreachable!("an FTP transfer's connection keeps FTP's state"),
            None => Events::IN,
        }
    }
}

/// The end of a request that failed with `kind` as its filter logged in,
/// in `state` (`ftp_done` of a premature end).
pub(crate) fn login_done<H: Host>(cx: &mut StepCx<'_, H>, state: State, kind: ErrorKind) {
    let ended = format_args!("FTP ended with bad error code");
    trace::of(cx, Component::Ftp, ended);
    let (state, n) = (state.name(), kind.number());
    let done = format_args!("[{state}] done, result={n}");
    trace::of(cx, Component::Ftp, done);
}

/// The connection's FTP state and what it works over.
fn ftp_of(lease: &mut ConnLease) -> (&mut FtpConn, Carrier<'_>) {
    match lease.get().line_mut() {
        Some((LineConn::Ftp(pc), carrier)) => (pc, carrier),
        _ => unreachable!("an FTP transfer's connection keeps FTP's state"),
    }
}

/// Move the state on, said as C's `ftp_state` says it.
fn set_state(cx: &mut impl Talk, pc: &mut FtpConn, state: State) {
    if pc.state != state {
        let (from, to) = (pc.state.name(), state.name());
        cx.of(Component::Ftp, format_args!("[{from}] -> [{to}]"));
    }
    pc.state = state;
}

/// A copy of `bytes`, for a command made of what something else holds.
fn copied(bytes: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    let mut v = Vec::new();
    v.try_extend_from_slice(bytes)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    Ok(v)
}

/// Whether a value that becomes part of a command carries a control
/// byte, which would end the command and let another follow it
/// (`ftp_has_ctrl`).
fn has_ctrl(value: &[u8]) -> bool {
    value.iter().any(|&b| b < 0x20)
}

/// Send `parts` as one command.
fn send(cx: &mut impl Talk, pc: &mut FtpConn, carrier: &mut Carrier<'_>, parts: &[&[u8]]) -> Step {
    cx.send(&mut pc.pp, carrier, None, parts)
}

impl Request {
    /// The connection's FTP state, set up the first time (`ftp_connect`,
    /// `ftp_setup_connection`'s connection half), the greeting awaited.
    fn conn_state<H: Host>(&mut self, cx: &mut LoginCx<'_, '_, H>, lease: &mut ConnLease) -> Step {
        let cold = lease.conn().net_route().and_then(|r| r.cold.clone());
        let setup = setup_of(&cold);
        let pc = FtpConn {
            pp: Pingpong::new(cx.now()),
            state: State::Stop,
            memory: memory::Memory::default(),
            entry_path: None,
            server_os: None,
            use_epsv: setup.use_epsv,
            use_eprt: setup.use_eprt,
            data_tls: false,
            cold,
            upgrade: lease.conn().net_route().and_then(|r| r.upgrade().cloned()),
            proto_connecting: false,
            ready: None,
        };
        let line = curl_alloc::try_box(LineConn::Ftp(pc)).map_err(|_| ErrorKind::OutOfMemory)?;
        lease.get().put_line(line);
        let (pc, _) = ftp_of(lease);
        set_state(cx, pc, State::Wait220);
        Ok(())
    }

    /// FTP's filter put in below the setup filter, once the chain below
    /// it is connected (`ftp_setup_filters`): the connection's FTP state,
    /// the greeting awaited, its login then driven as the connection is
    /// set up.
    pub(crate) fn setup_filters<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<(), ErrorKind> {
        self.in_setup = true;
        self.conn_state(&mut cx.login_cx(), lease)
    }

    /// Move the login on as FTP's filter connects (`cf_ftp_connect`):
    /// whether it is over.
    pub(crate) fn log_in<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<bool, ErrorKind> {
        let done = self.run(cx, lease)?;
        if done {
            self.in_setup = false;
        }
        Ok(done)
    }

    /// The TLS the login put on the control connection in place, if it
    /// did, made or not; none once `CCC` took it off.
    pub(crate) fn tls_in_place(&self, lease: &mut ConnLease) -> Option<bool> {
        if self.upgrading.is_some() {
            return Some(false);
        }
        let from_start = lease
            .conn()
            .net_route()
            .is_some_and(NetRoute::secured_from_start);
        let (_, carrier) = ftp_of(lease);
        (!from_start && carrier.over_tls()).then_some(true)
    }

    /// When the login's TLS was made, if it put any on.
    pub(crate) fn tls_made(&self) -> Option<Instant> {
        self.tls_made
    }

    /// What the transfer knows of its control connection, read as a
    /// phase starts.
    fn know_control(&mut self, lease: &ConnLease) -> Result<(), ErrorKind> {
        let conn = lease.conn();
        let Some(route) = conn.net_route() else {
            return Err(ErrorKind::FailedInit);
        };
        let remote = match conn.remote().and_then(crate::conn::io::Remote::inet) {
            Some(std::net::SocketAddr::V4(a)) => Some(
                curl_alloc::try_format(format_args!("{}", a.ip()))
                    .map_err(|_| ErrorKind::OutOfMemory)?
                    .into_bytes(),
            ),
            Some(std::net::SocketAddr::V6(a)) => Some(
                curl_alloc::try_format(format_args!("[{}]", a.ip()))
                    .map_err(|_| ErrorKind::OutOfMemory)?
                    .into_bytes(),
            ),
            None => None,
        };
        self.control = Some(Control {
            route: route.clone(),
            number: conn.number(),
            remote,
            remote_addr: conn.remote().and_then(crate::conn::io::Remote::inet),
            local: conn.local(),
            // A SOCKS proxy's, an HTTP proxy's tunnel and an HTTPS
            // proxy's TLS each stay on the connection once it is up
            // (`CF_TYPE_PROXY`); an FTP URL asked of a proxy that
            // forwards it is HTTP's.
            tunnels: route.proxy.is_some(),
        });
        Ok(())
    }

    /// Run the back and forth as far as the connection lets it now
    /// (`ftp_statemach`): whether it stopped, its phase's commands done.
    fn run<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<bool, ErrorKind> {
        let limit = drive::ResponseLimit {
            server: cx.easy().options().line.server_response,
            connecting: self.second_connecting(),
        };
        let in_place = crate::multi::state::tls::InPlace::of(lease.conn());
        self.in_place = if self.in_setup {
            in_place.in_setup()
        } else {
            in_place
        };
        let (pc, mut carrier) = ftp_of(lease);
        let ran = if self.clearing.is_some() {
            // As C blocks for it, the shutdown's own time limits it, not
            // the server's to answer.
            self.clear_tls(&mut cx.login_cx(), pc, &mut carrier)
        } else if self.in_setup
            && let Some(ready) = self.upgrading
        {
            // The TLS `AUTH` put on is the chain's below FTP's filter: its
            // handshake moves on alone, the connect's time limiting it,
            // and FTP's machine runs once it is made (`cf_ftp_connect`).
            self.upgrade_tls(&mut cx.login_cx(), pc, &mut carrier, ready, Some(limit))
        } else {
            match drive::timed_with(cx, &pc.pp, limit) {
                Ok(()) => self.machine(cx, pc, &mut carrier),
                Err(e) => Err(e),
            }
        };
        ran.map(|()| pc.state == State::Stop)
    }

    /// Read the answer on, and act on a whole one (`ftp_readresp`): its
    /// code the transfer's latest; a 421 ends the back and forth, the
    /// server having given up on the connection. None while it is not
    /// whole.
    fn read_reply<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Result<Option<u32>, ErrorKind> {
        self.read_whole(cx, pc, carrier).map(|(code, _)| code)
    }

    /// `read_reply`, and the size of the answer it read whole, 0 while
    /// none is (`Curl_pp_readresp`'s `size`).
    fn read_whole<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Result<(Option<u32>, usize), ErrorKind> {
        let read = drive::read(
            cx,
            &mut pc.pp,
            carrier,
            &Ends,
            &mut self.base.pipeline,
            &mut self.header_bytes,
            self.upload_done,
        )?;
        let (code, size) = match read {
            Read::Reply(code, size) => (code.get(), size.get()),
            Read::Waiting => (0, 0),
        };
        cx.report_mut()
            .set_reply_code(i32::try_from(code).unwrap_or(i32::MAX));
        if code == 421 {
            trace::info(cx, format_args!("We got a 421 - timeout"));
            set_state(cx, pc, State::Stop);
            return Err(ErrorKind::OperationTimedout);
        }
        Ok(((code != 0).then_some(code), size))
    }

    /// The state machine, a whole answer at a time
    /// (`ftp_pp_statemachine`).
    fn machine<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        if let Some(ready) = self.upgrading {
            return self.upgrade_tls(&mut cx.login_cx(), pc, carrier, ready, None);
        }
        if pc.pp.needs_flush() {
            return drive::flush(cx, &mut pc.pp, carrier);
        }
        let Some(code) = self.read_reply(cx, pc, carrier)? else {
            return Ok(());
        };
        match pc.state {
            State::Wait220
            | State::Auth
            | State::User
            | State::Pass
            | State::Acct
            | State::Pbsz
            | State::Prot
            | State::Ccc
            | State::Pwd
            | State::Syst
            | State::Namefmt => self.login_reply(&mut cx.login_cx(), pc, carrier, code),
            State::Quote | State::RetrPrequote | State::StorPrequote | State::ListPrequote => {
                if code >= 400 && !self.quote_may_fail {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::QuoteError,
                        format_args!("QUOT command failed with {code:03}"),
                    ));
                }
                let state = pc.state;
                self.quote(cx, pc, carrier, false, state)
            }
            State::Home => {
                if code / 100 != 2 {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::RemoteAccessDenied,
                        format_args!("Server denied you to change to the given directory"),
                    ));
                }
                pc.memory.home();
                self.quote(cx, pc, carrier, true, State::Quote)
            }
            State::Cwd => self.cwd_resp(cx, pc, carrier, code),
            State::Mkd => {
                let may_fail = self.mkd_may_fail;
                self.mkd_may_fail = may_fail.saturating_sub(1);
                if code / 100 != 2 && may_fail == 0 {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::RemoteAccessDenied,
                        format_args!("Failed to MKD dir: {code:03}"),
                    ));
                }
                set_state(cx, pc, State::Cwd);
                send(
                    cx,
                    pc,
                    carrier,
                    &[b"CWD ", self.path().dir(self.cwd_count - 1)],
                )
            }
            State::Mdtm => self.mdtm_resp(cx, pc, carrier, code),
            State::Type
            | State::ListType
            | State::RetrType
            | State::StorType
            | State::RetrListType => {
                let state = pc.state;
                self.type_resp(cx, pc, carrier, code, state)
            }
            State::Size | State::RetrSize | State::StorSize => {
                let state = pc.state;
                self.size_resp(cx, pc, carrier, code, state)
            }
            State::Rest | State::RetrRest => {
                let state = pc.state;
                self.rest_resp(cx, pc, carrier, code, state)
            }
            State::Port => self.port_resp(cx, pc, carrier, code),
            State::Pret => {
                if code != 200 {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::FtpPretFailed,
                        format_args!("PRET command not accepted: {code:03}"),
                    ));
                }
                self.use_pasv(cx, pc, carrier)
            }
            State::Pasv => self.pasv_resp(cx, pc, carrier, code),
            State::List | State::Retr => {
                let state = pc.state;
                self.get_resp(cx, pc, carrier, code, state)
            }
            State::Stor => self.stor_resp(cx, pc, carrier, code),
            State::Stop => {
                set_state(cx, pc, State::Stop);
                Ok(())
            }
        }
    }

    /// A whole answer in the login, by the state it came in: the login's
    /// states alone, lent no options of the transfer's.
    fn login_reply<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        match pc.state {
            State::Wait220 => self.wait_resp(cx, pc, carrier, code),
            State::Auth => self.auth_resp(cx, pc, carrier, code),
            State::User | State::Pass => self.user_resp(cx, pc, carrier, code),
            State::Acct => {
                if code != 230 {
                    return Err(cx.fail(
                        ErrorKind::FtpWeirdPassReply,
                        format_args!("ACCT rejected by server: {code:03}"),
                    ));
                }
                self.logged_in(cx, pc, carrier, ConnReady::accepted())
            }
            State::Pbsz => {
                let level: &[u8] = if self.use_ssl(pc) == UseSsl::Control {
                    b"C"
                } else {
                    b"P"
                };
                send(cx, pc, carrier, &[b"PROT ", level])?;
                set_state(cx, pc, State::Prot);
                Ok(())
            }
            State::Prot => {
                if code / 100 == 2 {
                    // The data is protected too, unless only the commands
                    // are to be.
                    pc.data_tls = self.use_ssl(pc) != UseSsl::Control;
                } else if self.use_ssl(pc) > UseSsl::Control {
                    return Err(ErrorKind::UseSslFailed);
                }
                if setup_of(&pc.cold).ccc != Ccc::None {
                    send(cx, pc, carrier, &[b"CCC"])?;
                    set_state(cx, pc, State::Ccc);
                    Ok(())
                } else {
                    pwd(cx, pc, carrier)
                }
            }
            State::Ccc => {
                if code < 500 {
                    // The TLS goes, in the time a shutdown has: tested
                    // with servers that say their close_notify and wait
                    // for none, so the passive way sends none.
                    cx.of(
                        Component::Ssl,
                        format_args!("shutdown and remove SSL, start"),
                    );
                    let time = crate::conn::shutdown::ConnSettings::DEFAULT.shutdown_time();
                    self.clearing = Some(Clearing {
                        deadline: cx.now().after(time),
                        read_on: false,
                    });
                    return self.clear_tls(cx, pc, carrier);
                }
                pwd(cx, pc, carrier)
            }
            State::Pwd => self.pwd_resp(cx, pc, carrier, code),
            State::Syst => {
                if code == 215 {
                    let os = copied(reply::system(pc.pp.held()))?;
                    if os.eq_ignore_ascii_case(b"OS/400") {
                        // OS/400's name format 1, the path read again.
                        send(cx, pc, carrier, &[b"SITE NAMEFMT 1"])?;
                        pc.server_os = Some(os);
                        set_state(cx, pc, State::Namefmt);
                        return Ok(());
                    }
                    pc.server_os = Some(os);
                }
                connected(cx, pc);
                Ok(())
            }
            State::Namefmt => {
                if code == 250 {
                    return pwd(cx, pc, carrier);
                }
                connected(cx, pc);
                Ok(())
            }
            state => unreachable!("{state:?} is a request's, not the login's"),
        }
    }

    /// How far the connection asks for TLS: an implicit TLS scheme asks
    /// for it on both connections (`ftp_use_ssl`).
    fn use_ssl(&self, pc: &FtpConn) -> UseSsl {
        match use_ssl_of(&pc.cold) {
            UseSsl::None if self.base.peer().scheme().over_tls() => UseSsl::All,
            use_ssl => use_ssl,
        }
    }

    /// The greeting (`ftp_wait_resp`): a 230 is a login already, taken
    /// as one unless TLS is required and not up; then `AUTH` if TLS is
    /// asked for and not up, else `USER`.
    fn wait_resp<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        if code == 230 {
            // Logged in already: taken as the login, where it may be had
            // without TLS.
            if let TlsGate::Proceed(_gate) =
                tls_gate(use_ssl_of(&pc.cold), carrier.over_tls(), false)
            {
                return self.user_resp(cx, pc, carrier, code);
            }
        } else if code != 220 {
            return Err(cx.fail(
                ErrorKind::WeirdServerReply,
                format_args!("Got a {code:03} ftp-server response when 220 was expected"),
            ));
        }
        // `AUTH` is always tried.
        match tls_gate(use_ssl_of(&pc.cold), carrier.over_tls(), true) {
            TlsGate::Upgrade | TlsGate::Refuse => {
                self.auth_tries = 0;
                (self.auth_at, self.auth_next) = if setup_of(&pc.cold).ssl_auth.tls_first() {
                    (1, false)
                } else {
                    (0, true)
                };
                send(cx, pc, carrier, &[b"AUTH ", AUTHS[self.auth_at]])?;
                set_state(cx, pc, State::Auth);
                Ok(())
            }
            TlsGate::Proceed(gate) => self.user(cx, pc, carrier, gate),
        }
    }

    /// The answer to `AUTH`: TLS goes on at 234 or 334, else the other
    /// kind is asked once, and then the login goes on in the clear unless
    /// TLS is required.
    fn auth_resp<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        // What came after the answer was not under TLS: refused.
        let ready = pc.pp.begin_upgrade()?;
        if code == 234 || code == 334 {
            // TLS over the control connection, the data in the clear until
            // `PROT` says otherwise. C makes it blocking.
            self.upgrading = Some(ready);
            return self.upgrade_tls(cx, pc, carrier, ready, None);
        }
        if self.auth_tries < 1 {
            self.auth_tries += 1;
            self.auth_at = if self.auth_next { 1 } else { 0 };
            send(cx, pc, carrier, &[b"AUTH ", AUTHS[self.auth_at]])
        } else {
            match upgrade_refused(use_ssl_of(&pc.cold)) {
                Some(gate) => self.user(cx, pc, carrier, gate),
                // Not asked of TLS at all, it would not have asked.
                None => Err(ErrorKind::UseSslFailed),
            }
        }
    }

    /// Move the control connection's TLS handshake on, after `AUTH` was
    /// taken with nothing after it; once made, the login. Made in a pass
    /// that began with it, FTP's machine only runs now, the server's time
    /// to answer held to `starts` first.
    fn upgrade_tls<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        _ready: UpgradeReady,
        starts: Option<drive::ResponseLimit>,
    ) -> Step {
        let Some(identity) = pc.upgrade.clone() else {
            return Err(ErrorKind::UseSslFailed);
        };
        let shaken = cx.upgrade(carrier, &identity, self.base.peer(), &self.in_place)?;
        if shaken == crate::tls::Handshake::Waiting {
            return Ok(());
        }
        self.upgrading = None;
        if let Some(limit) = starts {
            cx.timed_with(&pc.pp, limit)?;
        }
        if self.in_setup {
            self.tls_made = Some(cx.now());
        }
        pc.data_tls = false;
        match tls_gate(use_ssl_of(&pc.cold), carrier.over_tls(), false) {
            TlsGate::Proceed(gate) => self.user(cx, pc, carrier, gate),
            TlsGate::Upgrade | TlsGate::Refuse => Err(ErrorKind::UseSslFailed),
        }
    }

    /// Move the control connection's TLS shutdown on after `CCC`, its
    /// layer taken off once it is over or failed; then the login goes on
    /// in clear (`Curl_ssl_cfilter_remove`, `vtls_shutdown_blocking`).
    fn clear_tls<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        let Clearing { deadline, read_on } = self.clearing.expect("clearing after CCC");
        let goodbye = match setup_of(&pc.cold).ccc {
            Ccc::Active => crate::tls::Goodbye::Mutual,
            Ccc::Passive | Ccc::None => crate::tls::Goodbye::Heard,
        };
        // A try once what it waited for is there, as C's poll returns
        // ready: on any other wake it waits on. One that read on goes on.
        let ready = match carrier.stream_mut().query(LayerQuery::TlsWaits) {
            Some(LayerAnswer::TlsWaits(TlsWait::Recv)) => carrier.ready_now(Events::IN),
            Some(LayerAnswer::TlsWaits(TlsWait::Send)) => carrier.ready_now(Events::OUT),
            _ => true,
        };
        let ready = read_on || ready;
        // Out of time, the connection fails with its TLS on, and is closed
        // without the goodbye a failed connection never says.
        let cleared = if cx.now() >= deadline {
            Err(cx.fail(
                ErrorKind::OperationTimedout,
                format_args!("SSL shutdown timeout"),
            ))
        } else if !ready {
            Ok(Parting::Waiting)
        } else {
            let traced = Some(carrier.socket_component());
            carrier.stream_mut().clear_tls(cx, traced, goodbye)
        };
        match cleared {
            Ok(came @ (Parting::Waiting | Parting::Again)) => {
                let read_on = came == Parting::Again;
                if read_on {
                    cx.mark_dirty();
                }
                self.clearing = Some(Clearing { deadline, read_on });
                self.due = Some(deadline);
                Ok(())
            }
            Ok(Parting::Done) => {
                self.clearing = None;
                self.due = None;
                pwd(cx, pc, carrier)
            }
            Err(kind) => {
                self.clearing = None;
                self.due = None;
                Err(cx.fail(
                    kind,
                    format_args!("Failed to clear the command channel (CCC)"),
                ))
            }
        }
    }

    /// `USER` (`ftp_state_user`).
    fn user<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        _gate: ClearOrTls,
    ) -> Step {
        // With none given, the anonymous login's (`CURL_DEFAULT_USER`).
        let user = copied(login_of(&pc.cold).map_or(&b"anonymous"[..], Credentials::user))?;
        send(cx, pc, carrier, &[b"USER ", &user])?;
        self.trying_alternative = false;
        set_state(cx, pc, State::User);
        Ok(())
    }

    /// The answer to `USER` or `PASS` (`ftp_state_user_resp`).
    fn user_resp<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        if code == 331 && pc.state == State::User {
            let password =
                login_of(&pc.cold).map_or(&b"ftp@example.com"[..], |c| c.secret().password());
            let password = copied(password)?;
            send(cx, pc, carrier, &[b"PASS ", &password])?;
            set_state(cx, pc, State::Pass);
            Ok(())
        } else if code / 100 == 2 {
            self.logged_in(cx, pc, carrier, ConnReady::accepted())
        } else if code == 332 {
            let Some(account) = setup_of(&pc.cold).account.as_deref() else {
                return Err(cx.fail(
                    ErrorKind::LoginDenied,
                    format_args!("ACCT requested but none available"),
                ));
            };
            if has_ctrl(account) {
                return Err(cx.fail(
                    ErrorKind::BadFunctionArgument,
                    format_args!("Control byte in FTP account"),
                ));
            }
            let account = copied(account)?;
            send(cx, pc, carrier, &[b"ACCT ", &account])?;
            set_state(cx, pc, State::Acct);
            Ok(())
        } else {
            let alt = setup_of(&pc.cold).alternative_to_user.as_deref();
            match alt {
                Some(alt) if !self.trying_alternative => {
                    if has_ctrl(alt) {
                        return Err(cx.fail(
                            ErrorKind::BadFunctionArgument,
                            format_args!("Control byte in FTP alternative-to-user command"),
                        ));
                    }
                    let alt = copied(alt)?;
                    send(cx, pc, carrier, &[&alt])?;
                    self.trying_alternative = true;
                    set_state(cx, pc, State::User);
                    Ok(())
                }
                _ => Err(cx.fail(
                    ErrorKind::LoginDenied,
                    format_args!("Access denied: {code:03}"),
                )),
            }
        }
    }

    /// Logged in, as `ready` proves (`ftp_state_loggedin`): over TLS,
    /// `PBSZ 0` first.
    fn logged_in<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        ready: ConnReady,
    ) -> Step {
        pc.ready = Some(ready);
        if carrier.over_tls() {
            send(cx, pc, carrier, &[b"PBSZ 0"])?;
            set_state(cx, pc, State::Pbsz);
            Ok(())
        } else {
            pwd(cx, pc, carrier)
        }
    }

    /// The answer to `PWD` (`ftp_pwd_resp`): the directory the login
    /// starts in, and `SYST` if it does not look like a path, as on
    /// OS/400.
    fn pwd_resp<H: Host>(
        &mut self,
        cx: &mut LoginCx<'_, '_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        if code == 257 {
            match reply::entry_path(pc.pp.held()) {
                Err(reply::ReplyError::Weird) => return Err(ErrorKind::WeirdServerReply),
                Err(reply::ReplyError::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
                Ok(Some(dir)) => {
                    let odd = pc.server_os.is_none() && dir.first() != Some(&b'/');
                    if odd {
                        send(cx, pc, carrier, &[b"SYST"])?;
                    }
                    cx.info_with(&[b"Entry path is '", &dir, b"'"]);
                    let recent = copied(&dir)?;
                    cx.report_mut()
                        .set_ftp_entry_path(recent)
                        .map_err(|_| ErrorKind::OutOfMemory)?;
                    pc.entry_path = Some(dir);
                    if odd {
                        set_state(cx, pc, State::Syst);
                        return Ok(());
                    }
                }
                Ok(None) => cx.info(format_args!("Failed to figure out path")),
            }
        }
        connected(cx, pc);
        Ok(())
    }
}

/// `PWD` (`ftp_state_pwd`). The debug test build's first transfer sends
/// nothing and stops here on request (`CURL_FTP_PWD_STOP`), its
/// connection quiet.
fn pwd<H: Host>(cx: &mut LoginCx<'_, '_, H>, pc: &mut FtpConn, carrier: &mut Carrier<'_>) -> Step {
    if cfg!(feature = "debug-hooks")
        && cx.report().transfer_number().is_some_and(|n| n.get() == 0)
        && curl_os::env::is_set(b"CURL_FTP_PWD_STOP")
    {
        return Ok(());
    }
    send(cx, pc, carrier, &[b"PWD"])?;
    set_state(cx, pc, State::Pwd);
    Ok(())
}

/// The connect phase is over.
fn connected<H: Host>(cx: &mut LoginCx<'_, '_, H>, pc: &mut FtpConn) {
    set_state(cx, pc, State::Stop);
    cx.of(
        Component::Ftp,
        format_args!("[STOP] protocol connect phase DONE"),
    );
}

/// `CWD` to where the login started, as an application's command may have
/// led the connection anywhere: what a transfer finds is then what it finds
/// on a new connection, its own commands' doing included.
fn go_home<H: Host>(cx: &mut StepCx<'_, H>, pc: &mut FtpConn, carrier: &mut Carrier<'_>) -> Step {
    let entry = pc.entry_path.as_deref();
    let entry = copied(entry.expect("one with no way home was closed"))?;
    send(cx, pc, carrier, &[b"CWD ", &entry])?;
    set_state(cx, pc, State::Home);
    Ok(())
}

/// What a transfer's commands before its data connection are: the
/// states that reach its directory, ask of its file and set its type
/// (ftp.c's DO phase).
impl Request {
    /// The path as DO split it.
    fn path(&self) -> &Path {
        self.parsed.as_ref().unwrap_or(&path::UNPARSED)
    }

    /// The file the path names, copied for a command.
    fn file(&self) -> Result<Vec<u8>, ErrorKind> {
        copied(self.path().file().unwrap_or_default())
    }

    /// Decode and split the path (`ftp_parse_url_path`): an upload names
    /// a file; a path the connection's last transfer ended in, or a new
    /// connection's empty one, is not changed into again.
    fn parse_path<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        reused: bool,
    ) -> Step {
        let method = cx.easy().options().line.ftp.method;
        self.parsed = Some(match Path::parse(&self.encoded, method) {
            Ok(path) => path,
            Err(PathError::Control) => {
                return Err(trace::fail(
                    cx,
                    ErrorKind::UrlMalformat,
                    format_args!("path contains control characters"),
                ));
            }
            Err(PathError::TooDeep) => return Err(ErrorKind::UrlMalformat),
            Err(PathError::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
        });
        if self.upload && self.path().file().is_none() && self.transfer == Transfer::Body {
            return Err(trace::fail(
                cx,
                ErrorKind::UrlMalformat,
                format_args!("Uploading to a URL without a filename"),
            ));
        }
        self.cwd_done = false;
        if method == FtpMethod::NoCwd && self.path().absolute() {
            // Absolute paths need no `CWD`.
            self.cwd_done = true;
        } else {
            // A new connection is in its entry path.
            let old = if reused {
                pc.memory.dir()
            } else {
                Some(&b""[..])
            };
            if old == Some(self.path().working_dir(method)) {
                trace::info(
                    cx,
                    format_args!("Request has same path as previous transfer"),
                );
                self.cwd_done = true;
            }
        }
        Ok(())
    }

    /// The next quote command of the list `instate` sends, or on once
    /// they are all sent (`ftp_state_quote`); one starting with `*` may
    /// fail.
    fn quote<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        init: bool,
        instate: State,
    ) -> Step {
        if init {
            self.quote = LiveCursor::start();
        } else {
            self.quote.advance();
        }
        let line = &cx.easy().options().line;
        let list = match instate {
            State::RetrPrequote | State::StorPrequote | State::ListPrequote => &line.prequote,
            _ => &line.quote,
        };
        let next = self
            .quote
            .current(list)
            .map(|cmd| match cmd.strip_prefix(b"*") {
                Some(rest) => (copied(rest), true),
                None => (copied(cmd), false),
            });
        if let Some((cmd, may_fail)) = next {
            self.quote_may_fail = may_fail;
            let cmd = cmd?;
            pc.memory.commanded(&cmd);
            send(cx, pc, carrier, &[&cmd])?;
            set_state(cx, pc, instate);
            return Ok(());
        }
        match instate {
            State::RetrPrequote => {
                if self.transfer != Transfer::Body {
                    set_state(cx, pc, State::Stop);
                    Ok(())
                } else if let Some(known) = self.known_filesize {
                    self.base.pipeline.announce_size(cx, Some(known));
                    self.retr(cx, pc, carrier, Some(known))
                } else if cx.easy().options().http.ignore_content_length || self.prefer_ascii {
                    // A growing file's size is not asked, nor an ASCII
                    // transfer's, which servers give unconverted.
                    let file = self.file()?;
                    send(cx, pc, carrier, &[b"RETR ", &file])?;
                    set_state(cx, pc, State::Retr);
                    Ok(())
                } else {
                    let file = self.file()?;
                    send(cx, pc, carrier, &[b"SIZE ", &file])?;
                    set_state(cx, pc, State::RetrSize);
                    Ok(())
                }
            }
            State::StorPrequote => self.ul_setup(cx, pc, carrier, false),
            State::ListPrequote => {
                set_state(cx, pc, State::ListType);
                self.list(cx, pc, carrier)
            }
            _ => self.cwd(cx, pc, carrier),
        }
    }

    /// The `CWD`s to the transfer's directory, the entry path's first on
    /// a reused connection unless the path is absolute (`ftp_state_cwd`).
    fn cwd<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        if self.cwd_done {
            return self.mdtm(cx, pc, carrier);
        }
        self.mkd_tried = false;
        let absolute = self.path().depth() > 0 && self.path().absolute();
        match pc.entry_path.as_deref() {
            Some(entry) if self.reused && !absolute => {
                self.cwd_count = 0;
                let entry = copied(entry)?;
                pc.memory.leave();
                send(cx, pc, carrier, &[b"CWD ", &entry])?;
                set_state(cx, pc, State::Cwd);
                Ok(())
            }
            _ if self.path().depth() > 0 => {
                self.cwd_count = 1;
                pc.memory.leave();
                send(cx, pc, carrier, &[b"CWD ", self.path().dir(0)])?;
                set_state(cx, pc, State::Cwd);
                Ok(())
            }
            _ => {
                self.cwd_done = true;
                self.mdtm(cx, pc, carrier)
            }
        }
    }

    /// The answer to a `CWD`: the next, or on; a failure makes the
    /// directory if asked, once.
    fn cwd_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        if code / 100 != 2 {
            let create = cx.easy().options().line.ftp.create_dirs;
            if create != CreateDirs::No && self.cwd_count > 0 && !self.mkd_tried {
                self.mkd_tried = true;
                // A `MKD` that fails, another session having made the
                // directory meanwhile, is let pass once for a retry.
                self.mkd_may_fail = u8::from(create == CreateDirs::Retry);
                send(
                    cx,
                    pc,
                    carrier,
                    &[b"MKD ", self.path().dir(self.cwd_count - 1)],
                )?;
                set_state(cx, pc, State::Mkd);
                return Ok(());
            }
            return Err(trace::fail(
                cx,
                ErrorKind::RemoteAccessDenied,
                format_args!("Server denied you to change to the given directory"),
            ));
        }
        self.mkd_tried = false;
        if self.cwd_count >= self.path().depth() {
            self.cwd_done = true;
            return self.mdtm(cx, pc, carrier);
        }
        self.cwd_count += 1;
        send(
            cx,
            pc,
            carrier,
            &[b"CWD ", self.path().dir(self.cwd_count - 1)],
        )
    }

    /// `MDTM`, if the file's time is asked for or a condition on it
    /// (`ftp_state_mdtm`).
    fn mdtm<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        let options = cx.easy().options();
        if (options.filetime || options.time_condition.is_some()) && self.path().file().is_some() {
            let file = self.file()?;
            send(cx, pc, carrier, &[b"MDTM ", &file])?;
            set_state(cx, pc, State::Mdtm);
            Ok(())
        } else {
            self.type_(cx, pc, carrier)
        }
    }

    /// The answer to `MDTM` (`ftp_state_mdtm_resp`): the file's time,
    /// said as HTTP would for a request of no body, then the condition on
    /// it.
    fn mdtm_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        let mut filetime = cx.easy().report().filetime();
        match code {
            213 => {
                let time = reply::file_time(pc.pp.held()).and_then(|t| {
                    let text = curl_alloc::try_format(format_args!(
                        "{:04}{:02}{:02} {:02}:{:02}:{:02} GMT",
                        t.year, t.month, t.day, t.hour, t.minute, t.second
                    ))
                    .ok()?;
                    crate::date::parse(text.as_bytes()).ok()
                });
                if let Some(t) = time {
                    cx.report_mut().set_filetime(t);
                    filetime = Some(t);
                    let options = cx.easy().options();
                    if self.no_body && self.path().file().is_some() && options.filetime {
                        let date = crate::date::HttpDate::of(t)
                            .map_err(|_| ErrorKind::BadFunctionArgument)?;
                        let line =
                            curl_alloc::try_format(format_args!("Last-Modified: {date}\r\n"))
                                .map_err(|_| ErrorKind::OutOfMemory)?;
                        self.base.pipeline.included_header(cx, line.as_bytes())?;
                    }
                }
            }
            550 => trace::info(
                cx,
                format_args!("MDTM failed: file does not exist or permission problem, continuing"),
            ),
            _ => trace::info(cx, format_args!("unsupported MDTM reply format")),
        }
        if let Some(condition) = cx.easy().options().time_condition {
            match filetime {
                Some(t) if t > 0 && condition.time > 0 => {
                    let unmet = match condition.when {
                        crate::options::Condition::UnmodifiedSince => (t > condition.time)
                            .then_some("The requested document is not old enough"),
                        _ => (t <= condition.time)
                            .then_some("The requested document is not new enough"),
                    };
                    if let Some(why) = unmet {
                        trace::info(cx, format_args!("{why}"));
                        self.transfer = Transfer::None;
                        cx.report_mut().set_condition_unmet();
                        set_state(cx, pc, State::Stop);
                        return Ok(());
                    }
                }
                _ => trace::info(cx, format_args!("Skipping time comparison")),
            }
        }
        self.type_(cx, pc, carrier)
    }

    /// `TYPE` before `SIZE`, for a request of no body on a file, if the
    /// server's type is not the one wanted (`ftp_state_type`): sizes
    /// differ between them.
    fn type_<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        let want = if self.prefer_ascii { b'A' } else { b'I' };
        if self.no_body && self.path().file().is_some() && !pc.memory.is_set(want) {
            self.transfer = Transfer::Info;
            self.nb_type(cx, pc, carrier, self.prefer_ascii, State::Type)
        } else {
            self.size(cx, pc, carrier)
        }
    }

    /// `TYPE A` or `TYPE I`, unless the server is set so, then on as if
    /// it answered (`ftp_nb_type`).
    fn nb_type<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        ascii: bool,
        state: State,
    ) -> Step {
        let want = if ascii { b'A' } else { b'I' };
        self.text = ascii;
        if pc.memory.is_set(want) {
            set_state(cx, pc, state);
            return self.type_resp(cx, pc, carrier, 200, state);
        }
        pc.memory.type_asked(want);
        send(cx, pc, carrier, &[b"TYPE ", &[want]])?;
        set_state(cx, pc, state);
        Ok(())
    }

    /// The answer to `TYPE` (`ftp_state_type_resp`), any 2xx taken.
    fn type_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
        instate: State,
    ) -> Step {
        if code / 100 != 2 {
            return Err(trace::fail(
                cx,
                ErrorKind::FtpCouldntSetType,
                format_args!("Could not set desired mode"),
            ));
        }
        pc.memory.type_taken();
        if code != 200 {
            trace::info(
                cx,
                format_args!("Got a {code:03} response code instead of the assumed 200"),
            );
        }
        match instate {
            State::Type => self.size(cx, pc, carrier),
            State::ListType => self.list(cx, pc, carrier),
            State::RetrType => self.quote(cx, pc, carrier, true, State::RetrPrequote),
            State::StorType => self.quote(cx, pc, carrier, true, State::StorPrequote),
            State::RetrListType => self.quote(cx, pc, carrier, true, State::ListPrequote),
            _ => Ok(()),
        }
    }

    /// `SIZE`, for what is known of a file (`ftp_state_size`).
    fn size<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        if self.transfer == Transfer::Info && self.path().file().is_some() {
            let file = self.file()?;
            send(cx, pc, carrier, &[b"SIZE ", &file])?;
            set_state(cx, pc, State::Size);
            Ok(())
        } else {
            self.rest(cx, pc, carrier)
        }
    }

    /// The answer to `SIZE` (`ftp_state_size_resp`): the digits the line
    /// ends in, whatever comes before them.
    fn size_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
        instate: State,
    ) -> Step {
        let mut filesize = None;
        if code == 213 {
            filesize = pc.pp.reply_line().and_then(reply::size);
        } else if code == 550 && instate != State::StorSize {
            // A size refused for an upload only says which command to use.
            return Err(trace::fail(
                cx,
                ErrorKind::RemoteFileNotFound,
                format_args!("The file does not exist"),
            ));
        }
        match instate {
            State::Size => {
                if let Some(size) = filesize {
                    let line = curl_alloc::try_format(format_args!("Content-Length: {size}\r\n"))
                        .map_err(|_| ErrorKind::OutOfMemory)?;
                    self.base.pipeline.included_header(cx, line.as_bytes())?;
                }
                self.base.pipeline.announce_size(cx, filesize);
                self.rest(cx, pc, carrier)
            }
            State::RetrSize => {
                self.base.pipeline.announce_size(cx, filesize);
                self.retr(cx, pc, carrier, filesize)
            }
            _ => {
                self.resume_from = filesize.map_or(-1, |s| i64::try_from(s).unwrap_or(i64::MAX));
                cx.speedometer_mut().starts_at(self.resume_from);
                self.ul_setup(cx, pc, carrier, true)
            }
        }
    }

    /// `REST 0`, for a request of no body on a file, to learn whether the
    /// server takes ranges (`ftp_state_rest`).
    fn rest<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        if self.transfer != Transfer::Body && self.path().file().is_some() {
            send(cx, pc, carrier, &[b"REST 0"])?;
            set_state(cx, pc, State::Rest);
            Ok(())
        } else {
            self.prepare_transfer(cx, pc, carrier)
        }
    }

    /// The answer to `REST` (`ftp_state_rest_resp`).
    fn rest_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
        instate: State,
    ) -> Step {
        if instate == State::RetrRest {
            if code != 350 {
                return Err(trace::fail(
                    cx,
                    ErrorKind::FtpCouldntUseRest,
                    format_args!("Could not use REST"),
                ));
            }
            let file = self.file()?;
            send(cx, pc, carrier, &[b"RETR ", &file])?;
            set_state(cx, pc, State::Retr);
            return Ok(());
        }
        if code == 350 {
            self.base
                .pipeline
                .included_header(cx, b"Accept-ranges: bytes\r\n")?;
        }
        self.prepare_transfer(cx, pc, carrier)
    }

    /// The data connection asked for, passively unless an address is
    /// given to offer, `PRET` first if asked; or, for no data, the
    /// prequote commands still (`ftp_state_prepare_transfer`).
    fn prepare_transfer<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        if self.transfer != Transfer::Body {
            set_state(cx, pc, State::RetrPrequote);
            return self.quote(cx, pc, carrier, true, State::RetrPrequote);
        }
        let options = cx.easy().options();
        if options.line.ftp.port.is_some() {
            return self.use_port(cx, pc, carrier, PortCmd::Eprt);
        }
        if options.line.ftp.use_pret {
            let custom = options.http.custom.method.as_deref();
            let cmd = match (self.path().file(), custom) {
                (None, Some(custom)) => copied(custom)?,
                (None, None) if self.list_only => copied(b"NLST")?,
                (None, None) => copied(b"LIST")?,
                (Some(_), _) => Vec::new(),
            };
            if self.path().file().is_none() {
                send(cx, pc, carrier, &[b"PRET ", &cmd])?;
            } else {
                let file = self.file()?;
                let what: &[u8] = if self.upload {
                    b"PRET STOR "
                } else {
                    b"PRET RETR "
                };
                send(cx, pc, carrier, &[what, &file])?;
            }
            set_state(cx, pc, State::Pret);
            return Ok(());
        }
        self.use_pasv(cx, pc, carrier)
    }

    /// Whether the control connection is to an IPv6 address
    /// (`bits.ipv6`).
    fn control_ipv6(&self) -> bool {
        self.control
            .as_ref()
            .and_then(|c| c.remote.as_deref())
            .is_some_and(|r| r.first() == Some(&b'['))
    }

    /// `EPSV`, or `PASV` if that is not to be used, as it is not over
    /// IPv4 (`ftp_state_use_pasv`).
    fn use_pasv<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        if !pc.use_epsv && self.control_ipv6() {
            // Over IPv6, only EPSV can name a port.
            pc.use_epsv = true;
        }
        let (mode, cmd): (_, &[u8]) = if pc.use_epsv {
            (Passive::Epsv, b"EPSV")
        } else {
            (Passive::Pasv, b"PASV")
        };
        send(cx, pc, carrier, &[cmd])?;
        self.passive = mode;
        set_state(cx, pc, State::Pasv);
        trace::info(cx, format_args!("Connect data stream passively"));
        Ok(())
    }

    /// The control connection's address, for a passive data connection
    /// to go to; through a proxy's tunnel, the origin's name
    /// (`ftp_control_addr_dup`).
    fn control_addr<H: Host>(&self, cx: &mut StepCx<'_, H>) -> Result<DataHost, ErrorKind> {
        let control = self
            .control
            .as_ref()
            .expect("DO knows its control connection");
        let name = if control.tunnels {
            copied(self.base.peer().shown())?
        } else if let Some(remote) = control.remote.as_deref() {
            copied(remote)?
        } else {
            return Err(trace::fail(
                cx,
                ErrorKind::FtpCantGetHost,
                format_args!("unable to get peername of DATA connection"),
            ));
        };
        Ok(DataHost {
            name,
            scope: control.scope(),
        })
    }

    /// The data connection, if there is one, moved on as far as it goes
    /// now (`DataConn::connect`), its proxies' handshakes lent the
    /// request's pipeline. Its lines name the host the control connection
    /// is said to be to: its first proxy, else the peer a connect-to
    /// names, else the origin (`CURL_CONN_HOST_DISPNAME`), borrowed, as
    /// each pass that waits on the connection asks again.
    fn connect_data<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
    ) -> Option<Result<Reached, ErrorKind>> {
        let data = self.data.open_mut()?;
        let control = self
            .control
            .as_ref()
            .expect("DO knows its control connection");
        let lent = &mut Lent {
            base: &mut self.base,
        };
        let limited = *self.connect_start.get_or_insert(cx.now());
        let reached = data.connect(cx, &control.route, lent, limited);
        if reached == Ok(Reached::Up) {
            self.connect_start = None;
        }
        // The accept's timer fires once, as C's does
        // (`EXPIRE_FTP_ACCEPT`): a wait for the server that goes on past
        // it, under a connect limit with less left than the whole accept
        // timeout, is woken by the transfer's own timers.
        let listens = self.data.open().is_some_and(DataConn::listens);
        if listens && self.due.is_some_and(|at| at <= cx.now()) {
            self.due = None;
        }
        Some(reached)
    }

    /// The answer to `EPSV` or `PASV` (`ftp_state_pasv_resp`): the data
    /// connection set up to the port it names, on the control
    /// connection's address or, if the server's is to be used, the one
    /// it names; a refused `EPSV` tries `PASV`.
    fn pasv_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        let held = pc.pp.held();
        let (host, port) = match (self.passive, code) {
            (Passive::Epsv, 229) => match reply::epsv_port(held) {
                Ok(Some(port)) => (self.control_addr(cx)?, port),
                Err(()) => {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::FtpWeirdPasvReply,
                        format_args!("Illegal port number in EPSV reply"),
                    ));
                }
                Ok(None) => {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::FtpWeirdPasvReply,
                        format_args!("Weirdly formatted EPSV reply"),
                    ));
                }
            },
            (Passive::Pasv, 227) => {
                let Some(ip) = reply::pasv_numbers(held) else {
                    return Err(trace::fail(
                        cx,
                        ErrorKind::FtpWeird227Format,
                        format_args!("Could not interpret the 227-response"),
                    ));
                };
                let port = u16::from(ip[4]) << 8 | u16::from(ip[5]);
                let host = if cx.easy().options().line.ftp.skip_pasv_ip {
                    let [a, b, c, d, ..] = ip;
                    trace::info_with(
                        cx,
                        &[
                            curl_alloc::try_format(format_args!(
                                "Skip {a}.{b}.{c}.{d} for data connection, reuse "
                            ))
                            .map_err(|_| ErrorKind::OutOfMemory)?
                            .as_bytes(),
                            self.base.peer().name(),
                            b" instead",
                        ],
                    );
                    self.control_addr(cx)?
                } else {
                    let [a, b, c, d, ..] = ip;
                    DataHost {
                        name: curl_alloc::try_format(format_args!("{a}.{b}.{c}.{d}"))
                            .map_err(|_| ErrorKind::OutOfMemory)?
                            .into_bytes(),
                        scope: None,
                    }
                };
                (host, port)
            }
            (Passive::Epsv, _) => return self.epsv_disable(cx, pc, carrier),
            _ => {
                return Err(trace::fail(
                    cx,
                    ErrorKind::FtpWeirdPasvReply,
                    format_args!("Bad PASV/EPSV response: {code:03}"),
                ));
            }
        };
        self.data_setup(cx, pc, carrier, host, port)?;
        self.do_more = true;
        set_state(cx, pc, State::Stop);
        Ok(())
    }

    /// Set the data connection up to `host` at `port`, through what the
    /// control connection goes through to its peer (`Curl_conn_setup` of
    /// the second socket), said as C says it.
    fn data_setup<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &Carrier<'_>,
        host: DataHost,
        port: u16,
    ) -> Step {
        let control = self
            .control
            .as_ref()
            .expect("DO knows its control connection");
        // An HTTP/3 proxy's tunnels are raced as its QUIC connections
        // are made, which only the transfer's own setup does.
        if control.route.proxy_over_quic() {
            return Err(ErrorKind::NotBuiltIn);
        }
        let mut route = control.route.clone();
        let origin =
            Peer::new(self.base.peer().scheme(), host.name, port, None).in_scope(host.scope);
        // A peer the control connection goes to in the origin's place,
        // the data connection does too, at the new port.
        route.via = match route.via.as_deref() {
            Some(via) => Some(
                TryArc::try_new(via.at_port(port).map_err(|_| ErrorKind::OutOfMemory)?)
                    .map_err(|_| ErrorKind::OutOfMemory)?,
            ),
            None => None,
        };
        route.tls = None;
        let tls = self.data_tls(pc, carrier)?;
        let mut said = Vec::new();
        said.try_extend_from_slice(b"Connecting to ")
            .and_then(|()| said.try_extend_from_slice(origin.name()))
            .map_err(|_| ErrorKind::OutOfMemory)?;
        route.origin = TryArc::try_new(origin).map_err(|_| ErrorKind::OutOfMemory)?;
        let closer = socket_closer(cx);
        let data = DataConn::start(cx, control.number, route, closer, tls)?;
        if let Some(old) = self.data.take_open() {
            old.discard(cx);
        }
        self.data = Data::Open(curl_alloc::try_box(data).map_err(|_| ErrorKind::OutOfMemory)?);
        trace::info_with(
            cx,
            &[
                &said,
                curl_alloc::try_format(format_args!(" port {port}"))
                    .map_err(|_| ErrorKind::OutOfMemory)?
                    .as_bytes(),
            ],
        );
        Ok(())
    }

    /// Close the data connection, said as C's trace says it
    /// (`close_secondarysocket`).
    fn close_data<H: Host>(&mut self, cx: &mut StepCx<'_, H>, pc: &mut FtpConn) {
        let state = pc.state.name();
        trace::of(
            cx,
            Component::Ftp,
            format_args!("[{state}] closing DATA connection"),
        );
        if let Some(data) = self.data.take_open() {
            data.discard(cx);
        }
    }

    /// `EPSV` failed: `PASV` for this transfer and those after it on the
    /// connection, unless over IPv6, where only `EPSV` names a port
    /// (`ftp_epsv_disable`).
    fn epsv_disable<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        let tunnels = self.control.as_ref().is_some_and(|c| c.tunnels);
        if self.control_ipv6() && !tunnels {
            return Err(trace::fail(
                cx,
                ErrorKind::WeirdServerReply,
                format_args!("Failed EPSV attempt, exiting"),
            ));
        }
        trace::info(cx, format_args!("Failed EPSV attempt. Disabling EPSV"));
        pc.use_epsv = false;
        self.close_data(cx, pc);
        // The next failure's reason is the one kept (`state.errorbuf`).
        cx.report_mut().reset_failure();
        send(cx, pc, carrier, &[b"PASV"])?;
        self.passive = Passive::Pasv;
        set_state(cx, pc, State::Pasv);
        Ok(())
    }

    /// The listing's command: the application's, or `NLST` or `LIST`,
    /// naming the directory for a method that does not change into it
    /// (`ftp_state_list`).
    fn list<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        let options = cx.easy().options();
        let custom = options.http.custom.method.as_deref();
        let cmd: &[u8] = match custom {
            Some(custom) => {
                pc.memory.commanded(custom);
                custom
            }
            None if self.list_only => b"NLST",
            None => b"LIST",
        };
        let cmd = copied(cmd)?;
        let arg = if options.line.ftp.method == FtpMethod::NoCwd {
            self.path().listed_dir()
        } else {
            None
        };
        match arg {
            Some(dir) => {
                let dir = copied(dir)?;
                send(cx, pc, carrier, &[&cmd, b" ", &dir])?;
            }
            None => send(cx, pc, carrier, &[&cmd])?,
        }
        set_state(cx, pc, State::List);
        Ok(())
    }

    /// `RETR`, or `REST` first to resume, the size known checked against
    /// the limit and the resume point (`ftp_state_retr`).
    fn retr<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        filesize: Option<u64>,
    ) -> Step {
        let state = pc.state.name();
        trace::of(
            cx,
            Component::Ftp,
            format_args!("[{state}] ftp_state_retr()"),
        );
        if let (Some(max), Some(size)) = (cx.easy().options().flow.max_filesize, filesize)
            && size > max.get()
        {
            return Err(trace::fail(
                cx,
                ErrorKind::FilesizeExceeded,
                format_args!("Maximum file size exceeded"),
            ));
        }
        self.download_size = filesize;
        if self.resume_from == 0 {
            let file = self.file()?;
            send(cx, pc, carrier, &[b"RETR ", &file])?;
            set_state(cx, pc, State::Retr);
            return Ok(());
        }
        match filesize {
            None => trace::info(cx, format_args!("ftp server does not support SIZE")),
            Some(size) => {
                let size = i64::try_from(size).unwrap_or(i64::MAX);
                // From the start or from the end, as far in as the file
                // goes at most.
                if size < self.resume_from.saturating_abs() {
                    let from = self.resume_from;
                    return Err(trace::fail(
                        cx,
                        ErrorKind::BadDownloadResume,
                        format_args!("Offset ({from}) was beyond file size ({size})"),
                    ));
                }
                let left = if self.resume_from < 0 {
                    // The last bytes of it, from where they start.
                    let left = -self.resume_from;
                    self.resume_from = size - left;
                    cx.speedometer_mut().starts_at(self.resume_from);
                    left
                } else {
                    size - self.resume_from
                };
                self.download_size = Some(u64::try_from(left).unwrap_or(0));
            }
        }
        if self.download_size == Some(0) {
            crate::multi::mstate::xfer_setup(cx, deliver::Directions::default());
            trace::info(cx, format_args!("File already completely downloaded"));
            self.transfer = Transfer::None;
            set_state(cx, pc, State::Stop);
            return Ok(());
        }
        let from = self.resume_from;
        trace::info(
            cx,
            format_args!("Instructs server to resume from offset {from}"),
        );
        let rest = curl_alloc::try_format(format_args!("REST {from}"))
            .map_err(|_| ErrorKind::OutOfMemory)?;
        send(cx, pc, carrier, &[rest.as_bytes()])?;
        set_state(cx, pc, State::RetrRest);
        Ok(())
    }

    /// The upload's start: its body opened, then `STOR`, or `APPE` to
    /// resume, the stored file's size asked first if the resume point is
    /// to be it (`ftp_state_ul_setup`).
    fn ul_setup<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        size_checked: bool,
    ) -> Step {
        let mut append = cx.easy().options().line.ftp.append;
        if (self.resume_from != 0 && !size_checked) || (self.resume_from > 0 && size_checked) {
            if self.resume_from < 0 {
                let file = self.file()?;
                send(cx, pc, carrier, &[b"SIZE ", &file])?;
                set_state(cx, pc, State::StorSize);
                return Ok(());
            }
            append = true;
        }
        let mut upload = Upload::open(cx)?;
        self.infilesize = upload.size();
        if append && self.resume_from > 0 {
            let from = u64::try_from(self.resume_from).unwrap_or(0);
            // Before the source is asked to seek there, or read.
            if self.infilesize.is_some_and(|size| from > size) {
                let kind = ErrorKind::BadDownloadResume;
                let why = format_args!("Resume point beyond source size");
                return Err(trace::fail(cx, kind, why));
            }
            upload.resume_from(cx, from)?;
            if let Some(size) = self.infilesize.filter(|&s| s > 0) {
                let left = size - from;
                self.infilesize = Some(left);
                if left == 0 {
                    trace::info(cx, format_args!("File already completely uploaded"));
                    crate::multi::mstate::xfer_setup(cx, deliver::Directions::default());
                    // No data to move: DONE finds no failure in that.
                    self.transfer = Transfer::None;
                    set_state(cx, pc, State::Stop);
                    return Ok(());
                }
            }
        }
        // C makes its reader as the body is first read, of the size left.
        upload.trace_set_when_read();
        let ends = crate::upload::chain::LineEnds::of(cx.easy().options().crlf, self.prefer_ascii);
        let body = Body::sent(upload, ends).map_err(|_| ErrorKind::OutOfMemory)?;
        let room = cx.easy().options().limits.upload_buffer.get();
        self.sending = Some(Sending::new(body, room)?);
        let file = self.file()?;
        let cmd: &[u8] = if append { b"APPE " } else { b"STOR " };
        send(cx, pc, carrier, &[cmd, &file])?;
        set_state(cx, pc, State::Stor);
        Ok(())
    }

    /// The answer to `STOR` or `APPE` (`ftp_state_stor_resp`).
    fn stor_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        if code >= 400 {
            let why = format_args!("Failed FTP upload: {code}");
            let kind = trace::fail(cx, ErrorKind::UploadFailed, why);
            set_state(cx, pc, State::Stop);
            return Err(kind);
        }
        if !self.accepted(cx, pc, carrier)? {
            return Ok(());
        }
        self.initiate_transfer(cx, pc)
    }

    /// The answer to `RETR` or the listing's command
    /// (`ftp_state_get_resp`): the size the server says, or the one asked
    /// before, and then the transfer; a listing of nothing (450) is no
    /// failure.
    fn get_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
        instate: State,
    ) -> Step {
        if code == 150 || code == 125 {
            let mut size = None;
            let ignore_cl = cx.easy().options().http.ignore_content_length;
            if instate != State::List
                && !self.prefer_ascii
                && !ignore_cl
                && self.download_size.is_none_or(|s| s < 1)
            {
                // Listings give no size, or 0; ASCII sizes are not the
                // bytes that come.
                // Of the 150's line alone: the 226 may be held behind it.
                size = pc.pp.reply_line().and_then(reply::transfer_size);
            } else if let Some(known) = self.download_size {
                size = Some(known);
            }
            match (size, self.max_download) {
                (Some(s), Some(max)) if s > max && max > 0 => size = Some(max),
                _ if instate != State::List && self.prefer_ascii => size = None,
                _ => {}
            }
            self.receive.set_size(size);
            let max = self
                .max_download
                .map_or(-1, |m| i64::try_from(m).unwrap_or(i64::MAX));
            trace::info(cx, format_args!("Maxdownload = {max}"));
            if instate != State::List {
                let shown = size.map_or(-1, |s| i64::try_from(s).unwrap_or(i64::MAX));
                trace::info(cx, format_args!("Getting file with size: {shown}"));
            }
            if !self.accepted(cx, pc, carrier)? {
                return Ok(());
            }
            return self.initiate_transfer(cx, pc);
        }
        if instate == State::List && code == 450 {
            // No files match.
            self.transfer = Transfer::None;
            set_state(cx, pc, State::Stop);
            return Ok(());
        }
        let kind = if instate == State::Retr && code == 550 {
            ErrorKind::RemoteFileNotFound
        } else {
            ErrorKind::FtpCouldntRetrFile
        };
        Err(trace::fail(
            cx,
            kind,
            format_args!("RETR response: {code:03}"),
        ))
    }

    /// The server is about to move the data (`ftp_initiate_transfer`):
    /// its connection made all the way, TLS and all, then the transfer
    /// set to move it, the server's verdict expected on the control
    /// connection after. Until the data connection is up, the transfer
    /// waits for it in DO_MORE.
    fn initiate_transfer<H: Host>(&mut self, cx: &mut StepCx<'_, H>, pc: &mut FtpConn) -> Step {
        if !self.initiating {
            trace::of(cx, Component::Ftp, format_args!("ftp_initiate_transfer()"));
        }
        let reached = self.connect_data(cx).ok_or(ErrorKind::FailedInit)?;
        if reached? != Reached::Up {
            self.initiating = true;
            // C blocks here as long as the time left allows, the connect
            // limit counted from the data connection's start.
            let since = self.second_connecting().expect("not made yet");
            self.data_due = None;
            match cx.time_left_connecting_since(since) {
                TimeLeft::Expired(_) => {
                    let kind = ErrorKind::OperationTimedout;
                    return Err(trace::fail(cx, kind, format_args!("connect timeout")));
                }
                TimeLeft::Remaining(left) => self.data_due = Some(cx.now().after(left)),
                TimeLeft::Unlimited => unreachable!("the connect limit always counts"),
            }
            return Ok(());
        }
        self.data_due = None;
        self.initiating = false;
        if self.upload {
            upload::announce_size(cx, self.infilesize);
            let ways = crate::deliver::Directions {
                recv: false,
                send: true,
            };
            crate::multi::mstate::xfer_setup(cx, ways);
        } else {
            let ways = crate::deliver::Directions {
                recv: true,
                send: false,
            };
            crate::multi::mstate::xfer_setup(cx, ways);
            if let Some(size) = self.receive.size().filter(|&s| s > 0) {
                self.base.pipeline.announce_size(cx, Some(size));
            }
            self.base.pipeline.expect(Expect {
                size: self.receive.size(),
                max: self.max_download,
                ..Expect::default()
            });
            if self.text {
                self.base.pipeline.text_lines()?;
            }
            self.receive.start();
        }
        pc.pp.awaits_answer();
        set_state(cx, pc, State::Stop);
        Ok(())
    }
}

/// The data connection, as an upload's body goes to it through FTP's
/// filter (`cf_ftp_send`): the send that ends the body shuts the data
/// connection down and, once that is done, closes it, the bytes said sent
/// only then; each send said as the filter's.
struct DataOutlet<'d>(&'d mut DataConn);

impl DataOutlet<'_> {
    /// The data connection's shutdown moved on, a failure of it, its
    /// time's running out among them, taken as done: the server's answer
    /// says how the upload went. Once done, the connection is closed. What
    /// the send of `len` bytes answers, and whether it is done: all of
    /// them once it is, none until then.
    fn shut_down<H: Host>(&mut self, cx: &mut StepCx<'_, H>, len: usize) -> (Sent, bool) {
        if !self.0.shutdown(cx).unwrap_or(true) {
            return (Sent::WouldBlock, false);
        }
        self.0.close_spent(cx);
        let sent = std::num::NonZeroUsize::new(len).map_or(Sent::WouldBlock, Sent::Bytes);
        (sent, true)
    }
}

impl<H: Host> crate::upload::sending::Outlet<H> for DataOutlet<'_> {
    fn put(&mut self, cx: &mut StepCx<'_, H>, bytes: &[u8], eos: bool) -> std::io::Result<Sent> {
        let len = bytes.len();
        // Never empty: an empty end goes to `put_end`. So the shutdown's
        // answer is the bytes once done, AGAIN until then.
        let sent = if self.0.shutting() {
            // The body is all sent: only its shutdown is moved on.
            self.shut_down(cx, len).0
        } else {
            let mut close = false;
            let mut carrier = self
                .0
                .carrier(&mut close)
                .expect("an upload goes over a connected data connection");
            // The data connection's AGAIN or failure goes back untraced,
            // as C's filter returns its next filter's error at once.
            match cx.as_second(|cx| carrier.send(cx, bytes))? {
                Sent::Bytes(n) if eos && n.get() == len => self.shut_down(cx, len).0,
                Sent::Bytes(n) => Sent::Bytes(n),
                Sent::WouldBlock => return Ok(Sent::WouldBlock),
            }
        };
        let (code, n) = match sent {
            Sent::Bytes(n) => (0, n.get()),
            Sent::WouldBlock => (crate::error::AGAIN_NUMBER, 0),
        };
        let eos = u8::from(eos);
        trace::of(
            cx,
            Component::Ftp,
            format_args!("send(len={len}, eos={eos}) -> {code}, {n}"),
        );
        Ok(sent)
    }

    /// Its end goes through FTP's filter even with nothing in it
    /// (`xfer_send` of no bytes): down the data connection's layers first,
    /// once, where the socket says its send of none and a TLS session
    /// leaves it, then the data connection is shut down (`cf_ftp_send`,
    /// which sends on only until `data_shutdown`). It went once the
    /// shutdown is done, AGAIN until then. The layers' AGAIN or failure
    /// goes back untraced, as C's filter returns its next filter's error
    /// at once.
    fn put_end(&mut self, cx: &mut StepCx<'_, H>) -> std::io::Result<bool> {
        if !self.0.shutting() {
            let mut close = false;
            let mut carrier = self
                .0
                .carrier(&mut close)
                .expect("an upload goes over a connected data connection");
            if !cx.as_second(|cx| carrier.send_end(cx))? {
                return Ok(false);
            }
        }
        let (_, done) = self.shut_down(cx, 0);
        let code = if done { 0 } else { crate::error::AGAIN_NUMBER };
        trace::of(
            cx,
            Component::Ftp,
            format_args!("send(len=0, eos=1) -> {code}, 0"),
        );
        Ok(done)
    }
}

/// What a download reads from: the data connection, its reads the second
/// chain's, read through FTP's filter (`cf_ftp_recv`). Whatever end a read
/// meets, the data connection is shut down and closed in that read, as
/// the transfer goes on. With no range asked for, that end is the
/// download's, which FTP's filter says reliably (`CF_TYPE_SAFE_EOS`): the
/// data connection is read to it.
struct DataSource<'a> {
    data: &'a mut DataConn,
    /// The buffer the multi lent the read in, once the read closed the
    /// data connection it was in.
    spare: crate::conn::RecvBuf,
    /// Its end is the download's (`Curl_conn_has_safe_eos`, unless
    /// `use_range`).
    safe_eos: bool,
}

impl<'a> DataSource<'a> {
    fn new(data: &'a mut DataConn, use_range: bool) -> Self {
        DataSource {
            data,
            spare: Default::default(),
            safe_eos: !use_range,
        }
    }

    /// Its carrier, which exists as long as the download is read.
    fn with<R>(&mut self, f: impl FnOnce(&mut Carrier<'_>) -> R) -> R {
        let mut close = false;
        let mut carrier = self
            .data
            .carrier(&mut close)
            .expect("a download is read over a connected data connection");
        f(&mut carrier)
    }

    /// The data connection's shutdown moved on; once it is done, the
    /// connection closed (`Curl_cshutdn_cfchain_try_once`,
    /// `Curl_cfchain_reset`), as it is once it failed: the read's answer,
    /// its end once it closed, or the failure the read fails with.
    fn shut<H: Host>(&mut self, cx: &mut StepCx<'_, H>) -> Result<Recv, ErrorKind> {
        let done = self.data.shutdown(cx);
        if done == Ok(false) {
            return Ok(Recv::WouldBlock);
        }
        self.spare = self.data.close_spent(cx);
        done.map(|_| Recv::Eof)
    }
}

impl<H: Host> Source<H> for DataSource<'_> {
    fn recv(&mut self, cx: &mut StepCx<'_, H>, max: usize) -> Result<Recv, ReadFailed> {
        let got = if self.data.shutting() {
            // Its end was met: only its shutdown is moved on.
            self.shut(cx).map_err(ReadFailed::Shutdown)
        } else {
            match self.with(|carrier| cx.as_second(|cx| carrier.recv(cx, max))) {
                // Any end met is shut down in the read, a range's cut
                // short among them (`cf_ftp_recv`'s `data_shutdown`).
                Ok(Recv::Eof) => self.shut(cx).map_err(ReadFailed::Shutdown),
                got => Ok(got?),
            }
        };
        let (code, n) = match &got {
            Ok(Recv::Data(n)) => (0, n.get()),
            Ok(Recv::Eof) => (0, 0),
            Ok(Recv::WouldBlock) => (crate::error::AGAIN_NUMBER, 0),
            Err(ReadFailed::Shutdown(kind)) => (kind.number(), 0),
            Err(ReadFailed::Recv(RecvFailed::OutOfMemory)) => (ErrorKind::OutOfMemory.number(), 0),
            Err(ReadFailed::Recv(RecvFailed::Os(_))) => (ErrorKind::RecvError.number(), 0),
        };
        trace::of(
            cx,
            Component::Ftp,
            format_args!("recv(len={max}) -> {code}, {n}"),
        );
        got
    }

    /// Asked of the data connection alone: the control connection's TLS
    /// may say input is pending from its last reply for the whole
    /// download, which C's filter asks too (`cf_ftp_data_pending`) and
    /// runs the transfer again on until the file's bytes come.
    fn data_pending(&mut self) -> bool {
        !self.data.closed() && self.with(|carrier| carrier.reborrow().data_pending())
    }

    fn safe_eos(&self) -> bool {
        self.safe_eos
    }
}

impl crate::conn::buf::HoldsRx for DataSource<'_> {
    fn swap_rx(&mut self, rx: crate::conn::RecvBuf) -> crate::conn::RecvBuf {
        if self.data.closed() {
            return std::mem::replace(&mut self.spare, rx);
        }
        self.with(|carrier| std::mem::replace(carrier.rx_mut(), rx))
    }
}

/// Where a download's bytes go. Its end fails a body short of its size.
struct DataBody<'a>(&'a mut Pipeline);

impl<'s, H: Host> Sink<H, DataSource<'s>> for DataBody<'_> {
    fn body(&mut self, cx: &mut StepCx<'_, H>, bytes: &[u8]) -> Result<bool, ErrorKind> {
        self.0.body(cx, bytes)?;
        Ok(self.0.body_done())
    }

    fn bytecount(&self) -> u64 {
        self.0.bytecount()
    }

    /// The end written through the writers, which check a range's size
    /// (`cw_download_write`). A data connection read to its end is closed
    /// by then; one read to its size is closed as the transfer is done
    /// (`ftp_done_secondary_socket`).
    fn end(&mut self, cx: &mut StepCx<'_, H>, _: &mut DataSource<'s>) -> Result<(), ErrorKind> {
        write_end(cx, self.0)
    }
}

impl Request {
    /// DO (`ftp_do`, `ftp_regular_transfer`, `ftp_perform`): the path
    /// read, the quote commands and those after them started; on in
    /// DOING until they stop.
    fn do_<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<DoStep, ErrorKind> {
        self.know_control(lease)?;
        // One that may be astray goes home first, and is then as one just
        // logged in.
        let astray = ftp_of(lease).0.memory.astray();
        self.reused = lease.conn().reused() && !astray;
        self.do_more = false;
        let reused = self.reused;
        {
            let (pc, _) = ftp_of(lease);
            if self.wildcard.is_none() {
                self.parse_path(cx, pc, reused)?;
            } else if self.wildcard_do(cx, pc, reused)? {
                return Ok(DoStep::Nothing);
            }
        }
        self.receive.set_size(None);
        // The progress counts from nothing (`Curl_pgrsReset`).
        crate::progress::reset(cx);
        let started = {
            let (pc, mut carrier) = ftp_of(lease);
            let state = pc.state.name();
            trace::of(
                cx,
                Component::Ftp,
                format_args!("[{state}] DO phase starts"),
            );
            if self.no_body {
                self.transfer = Transfer::Info;
            }
            if astray {
                go_home(cx, pc, &mut carrier)
            } else {
                self.quote(cx, pc, &mut carrier, true, State::Quote)
            }
        };
        let done = started.and_then(|()| self.run(cx, lease));
        let done = match done {
            Ok(done) => done,
            Err(e) => {
                self.parsed = None;
                return Err(e);
            }
        };
        let (pc, _) = ftp_of(lease);
        let state = pc.state.name();
        let connected = self.data.open().is_some_and(|d| d.reached() == Reached::Up);
        if connected {
            trace::info(
                cx,
                format_args!("[FTP] [{state}] perform, DATA connection established"),
            );
        } else {
            trace::of(
                cx,
                Component::Ftp,
                format_args!("[{state}] perform, awaiting DATA connect"),
            );
        }
        if !done {
            return Ok(DoStep::Doing);
        }
        trace::of(
            cx,
            Component::Ftp,
            format_args!("[{state}] DO phase is complete1"),
        );
        self.dophase_done(cx, lease, connected)
    }

    /// The commands of DO are done (`ftp_dophase_done`): with the data
    /// connection up, on with its commands at once; with no data, nothing
    /// moves; else the data connection is made in DO_MORE.
    fn dophase_done<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        connected: bool,
    ) -> Result<DoStep, ErrorKind> {
        if connected && let Err(e) = self.do_more_(cx, lease) {
            let (pc, _) = ftp_of(lease);
            self.close_data(cx, pc);
            return Err(e);
        }
        if self.transfer != Transfer::Body {
            crate::multi::mstate::xfer_setup(cx, deliver::Directions::default());
        } else if !connected {
            self.do_more = true;
        }
        Ok(if self.do_more {
            DoStep::More
        } else {
            DoStep::Did
        })
    }

    /// DO_MORE (`ftp_do_more`): the data connection made, then the
    /// commands for the data, once it is connected: `TYPE` and the
    /// listing's or the file's; done once the server is about to move the
    /// data. A data connection `EPSV` named that fails tries `PASV`, back
    /// in DOING.
    fn do_more_<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<DoStep, ErrorKind> {
        {
            let (pc, mut carrier) = ftp_of(lease);
            let listened = self.data.open().is_some_and(DataConn::listens);
            if let Some(connected) = self.connect_data(cx) {
                // One the server is to connect to is not waited for here:
                // it connects once told what to move.
                let listens = listened;
                match connected {
                    Err(ErrorKind::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
                    Err(e) => {
                        // Left as it failed: DONE closes it, or `PASV`'s
                        // taking its place.
                        if !listens && self.passive == Passive::Epsv {
                            // An `EPSV` port that cannot be reached: `PASV`.
                            self.epsv_disable(cx, pc, &mut carrier)?;
                            return Ok(DoStep::Doing);
                        }
                        return Err(e);
                    }
                    Ok(Reached::Connecting) if !listens => return Ok(DoStep::More),
                    Ok(_) => {}
                }
            }
            if self.initiating {
                if self.port_cmd.is_some() {
                    return self.await_accept(cx, pc, &mut carrier);
                }
                self.initiate_transfer(cx, pc)?;
                return Ok(if self.initiating {
                    DoStep::More
                } else {
                    DoStep::Did
                });
            }
            if pc.state != State::Stop {
                // Its commands are under way.
                let complete = self.run(cx, lease)?;
                if complete && self.initiating && self.port_cmd.is_some() {
                    let (pc, mut carrier) = ftp_of(lease);
                    return self.await_accept(cx, pc, &mut carrier);
                }
                return Ok(if complete && !self.initiating {
                    DoStep::Did
                } else {
                    DoStep::More
                });
            }
        }
        if self.transfer == Transfer::None {
            // No data to move.
            crate::multi::mstate::xfer_setup(cx, deliver::Directions::default());
            let (pc, _) = ftp_of(lease);
            let state = pc.state.name();
            trace::of(
                cx,
                Component::Ftp,
                format_args!("[{state}] DO-MORE phase ends with 0"),
            );
            return Ok(DoStep::Did);
        }
        {
            let (pc, mut carrier) = ftp_of(lease);
            if self.upload {
                // Where it resumes, -1 for the server's file's end
                // (`state.resume_from`).
                self.resume_from = cx.easy().options().resume.map_or(0, |r| r.signed());
                self.nb_type(cx, pc, &mut carrier, self.prefer_ascii, State::StorType)?;
            } else {
                // A download: its size unknown as yet.
                self.download_size = None;
                // A range that cannot be read fails the download, as a
                // file's does (test 1449).
                let span = super::file::span_of(cx)?;
                self.use_range = cx.easy().options().ranged().is_some();
                self.resume_from = span.resume;
                self.max_download = span.max.and_then(|m| u64::try_from(m).ok());
                if self.max_download.is_some() {
                    // The end of a range is not checked.
                    self.dont_check = true;
                }
                let prequote = !cx.easy().options().line.prequote.is_empty();
                let file = self.path().file().is_some();
                if (self.list_only || !file) && !prequote {
                    // A directory: listed, in ASCII.
                    if self.transfer == Transfer::Body {
                        self.nb_type(cx, pc, &mut carrier, true, State::ListType)?;
                    }
                } else if prequote && !file {
                    self.nb_type(cx, pc, &mut carrier, true, State::RetrListType)?;
                } else {
                    let ascii = self.prefer_ascii;
                    self.nb_type(cx, pc, &mut carrier, ascii, State::RetrType)?;
                }
            }
        }
        let complete = self.run(cx, lease)?;
        Ok(if complete && !self.initiating {
            DoStep::Did
        } else {
            DoStep::More
        })
    }

    /// The server, told what to move, is waited for until the data
    /// connection is up, its TLS made: looked for once more in the pass,
    /// as C's DO_MORE does (`wait_data_conn`), and the control connection
    /// looked at meanwhile, on its own once an answer there is being read.
    fn await_accept<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Result<DoStep, ErrorKind> {
        let up = |r: &Request| r.data.open().map(DataConn::reached) == Some(Reached::Up);
        if self.heeding.is_none()
            && !up(self)
            && let Some(connected) = self.connect_data(cx)
        {
            connected?;
        }
        if !up(self) {
            self.check_ctrl(cx, pc, carrier)?;
            return Ok(DoStep::More);
        }
        // Up: the transfer starts now.
        self.due = None;
        self.initiating = false;
        self.initiate_transfer(cx, pc)?;
        Ok(if self.initiating {
            DoStep::More
        } else {
            DoStep::Did
        })
    }

    /// The exchange (`sendrecv_dl`, `sendrecv_ul` over the second
    /// socket): the download read from the data connection to its end,
    /// or the upload sent over it, and it shut down then.
    pub(crate) fn step<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        _: &mut ConnLease,
    ) -> Result<ProtoStep, ErrorKind> {
        match self.with_data(|r, data| r.exchange(cx, data)) {
            Some(step) => step,
            None => Ok(ProtoStep::Done),
        }
    }

    /// The exchange's step over its data connection, `data`.
    fn exchange<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        data: &mut DataConn,
    ) -> Result<ProtoStep, ErrorKind> {
        if let Some(sending) = self.sending.as_deref_mut() {
            if sending.send_to(cx, &mut DataOutlet(data))? != ProtoStep::Done {
                return Ok(ProtoStep::Blocked);
            }
            self.sending = None;
            self.upload_done = true;
        }
        if self.receive.is_receiving() {
            let mut source = DataSource::new(data, self.use_range);
            let read = self
                .receive
                .read(cx, &mut source, &mut DataBody(&mut self.base.pipeline));
            if read? != ProtoStep::Done {
                return read;
            }
            // The read is over: all of the body came, if its size was
            // said, as the transfer checks once its reads are
            // (`Curl_sendrecv`).
            let got = self.base.pipeline.bytecount();
            if let Some(size) = self.receive.size()
                && size != got
            {
                let left = i128::from(size) - i128::from(got);
                return Err(trace::fail(
                    cx,
                    ErrorKind::PartialFile,
                    format_args!("transfer closed with {left} bytes remaining to read"),
                ));
            }
        }
        Ok(ProtoStep::Done)
    }

    /// The transfer is over (`ftp_done`): what its result says of the
    /// control connection, the directory remembered, the data connection
    /// closed, `ABOR` for a range cut short; then the server's verdict
    /// on the data read, and the commands after the transfer sent, each
    /// answer awaited.
    pub(crate) fn done<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        result: Result<(), ErrorKind>,
        premature: bool,
        exchanged: bool,
    ) -> Finish {
        self.status = result;
        self.premature = premature;
        if !lease.conn().keeps_line() {
            // It failed before its connection had FTP's state, so before
            // any command could set up its data connection.
            assert!(
                matches!(self.data, Data::NotOpen),
                "a data connection without FTP's state"
            );
            return Finish::Done(result);
        }
        let mut result = self.done_status(cx, lease, result, premature);
        // The path is remembered before a wildcard's end lets it go.
        self.done_path(cx, lease, result);
        self.wildcard_done(cx);
        result = self.done_data(cx, lease, result);
        let (pc, _) = ftp_of(lease);
        if result.is_ok() && self.transfer == Transfer::Body && pc.pp.pending_resp() && !premature {
            // The server's verdict, its time to answer from now.
            pc.pp.restart_response_timer(cx.now());
            self.ending = Some(Ending::Reply);
            self.await_answer(cx);
            return self.finishing(cx, lease, exchanged);
        }
        self.after_reply(cx, lease, result, exchanged)
    }

    /// What the result says of the control connection
    /// (`ftp_done_status`): a failure of the transfer alone leaves it
    /// usable, unless premature; any other wedges it.
    fn done_status<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        status: Result<(), ErrorKind>,
        premature: bool,
    ) -> Result<(), ErrorKind> {
        let harmless = match status {
            Ok(()) => true,
            Err(kind) => matches!(
                kind,
                ErrorKind::BadDownloadResume
                    | ErrorKind::FtpWeirdPasvReply
                    | ErrorKind::FtpPortFailed
                    | ErrorKind::FtpAcceptFailed
                    | ErrorKind::FtpAcceptTimeout
                    | ErrorKind::FtpCouldntSetType
                    | ErrorKind::FtpCouldntRetrFile
                    | ErrorKind::PartialFile
                    | ErrorKind::UploadFailed
                    | ErrorKind::RemoteAccessDenied
                    | ErrorKind::FilesizeExceeded
                    | ErrorKind::RemoteFileNotFound
                    | ErrorKind::WriteError
            ),
        };
        if harmless && !premature {
            return Ok(());
        }
        trace::of(
            cx,
            Component::Ftp,
            format_args!("FTP ended with bad error code"),
        );
        lease.get().mark_close();
        status
    }

    /// The directory the connection is in, remembered for the next
    /// transfer on it, unless the transfer failed (`ftp_done_path`).
    fn done_path<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        result: Result<(), ErrorKind>,
    ) {
        let method = cx.easy().options().line.ftp.method;
        if result.is_err() {
            let (pc, _) = ftp_of(lease);
            pc.memory.leave();
            lease.get().mark_close();
            return;
        }
        let (pc, _) = ftp_of(lease);
        if let Some(path) = &self.parsed
            && !(method == FtpMethod::NoCwd && path.absolute())
        {
            let dir = self.cwd_done.then(|| copied(path.working_dir(method)));
            pc.memory.reached(dir.and_then(Result::ok));
        }
        if let Some(prev) = pc.memory.dir() {
            let prev = copied(prev).unwrap_or_default();
            trace::info_with(cx, &[b"Remembering we are in directory \"", &prev, b"\""]);
        }
    }

    /// The data connection closed, `ABOR` first for a range cut short
    /// (`ftp_done_secondary_socket`).
    fn done_data<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        mut result: Result<(), ErrorKind>,
    ) -> Result<(), ErrorKind> {
        let (pc, mut carrier) = ftp_of(lease);
        // One spent is closed already, as C's chain is reset at its end.
        if self.data.open().is_none() {
            return result;
        }
        if result.is_ok() && self.dont_check && self.max_download.is_some_and(|m| m > 0) {
            // A partial download completed.
            if let Err(e) = send(cx, pc, &mut carrier, &[b"ABOR"]) {
                let why = e.message();
                result = Err(trace::fail(
                    cx,
                    e,
                    format_args!("Failure sending ABOR command: {why}"),
                ));
                carrier.mark_close();
            }
        }
        let (pc, _) = ftp_of(lease);
        self.close_data(cx, pc);
        result
    }

    /// Start awaiting an answer in DONE, as C's blocking read of it
    /// starts (`getftpresponse`), said as it says it.
    fn await_answer<H: Host>(&mut self, cx: &mut StepCx<'_, H>) {
        self.ending_read = 0;
        self.round = drive::Blocking::default();
        trace::of(cx, Component::Ftp, format_args!("getftpresponse start"));
    }

    /// Read on what DONE awaits, as far as the connection lets it now:
    /// C reads it blocking (`getftpresponse`, `ftp_sendquote`).
    pub(crate) fn finishing<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        exchanged: bool,
    ) -> Finish {
        let limit = drive::ResponseLimit {
            server: cx.easy().options().line.server_response,
            connecting: self.second_connecting(),
        };
        let mut laps = 0;
        loop {
            // The step's time stands still: a peer that keeps the loop
            // going would keep every timeout from passing.
            if laps == MAX_READS {
                self.due = Some(cx.now().after(DONE_REST));
                return Finish::Waiting;
            }
            laps += 1;
            let read = {
                let (pc, mut carrier) = ftp_of(lease);
                let round = &mut self.round;
                let ran = drive::runs_done_as(
                    cx,
                    &pc.pp,
                    &mut carrier,
                    limit,
                    exchanged,
                    round,
                    Reader::Ftp,
                );
                match ran {
                    Ok((false, due)) => {
                        self.due = Some(due);
                        return Finish::Waiting;
                    }
                    Ok((true, _)) => {
                        let flushed = drive::flush(cx, &mut pc.pp, &mut carrier);
                        // No answer is read before the command it is to
                        // has gone: one that came early is not its answer,
                        // and the next command could not be built.
                        if flushed.is_ok() && pc.pp.needs_flush() {
                            continue;
                        }
                        let read = flushed.and_then(|()| self.read_whole(cx, pc, &mut carrier));
                        read.map(|(code, size)| {
                            self.ending_read += size as u64;
                            code
                        })
                    }
                    Err(e) => {
                        self.due = None;
                        // Out of time, C's read returns unsaid.
                        if e != ErrorKind::OperationTimedout {
                            response_read(cx, Err(e), self.ending_read);
                        }
                        return self.ending_failed(cx, lease, e, exchanged);
                    }
                }
            };
            match read {
                Ok(None) => continue,
                Ok(Some(code)) => {
                    self.due = None;
                    self.round = drive::Blocking::default();
                    response_read(cx, Ok(code), self.ending_read);
                    if let Some(finish) = self.answered(cx, lease, code, exchanged) {
                        return finish;
                    }
                    // Commands are as many as the application gave.
                    laps = 0;
                }
                Err(e) => {
                    self.due = None;
                    response_read(cx, Err(e), self.ending_read);
                    return self.ending_failed(cx, lease, e, exchanged);
                }
            }
        }
    }

    /// A read DONE awaited failed: one that read nothing in time says the
    /// control connection looks dead.
    fn ending_failed<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        e: ErrorKind,
        exchanged: bool,
    ) -> Finish {
        if self.ending == Some(Ending::Reply)
            && self.ending_read == 0
            && e == ErrorKind::OperationTimedout
        {
            trace::fail(cx, e, format_args!("control connection looks dead"));
            lease.get().mark_close();
        }
        // A command after the transfer is left partly sent.
        if self.ending == Some(Ending::Postquote) && ftp_of(lease).0.pp.needs_flush() {
            lease.get().mark_close();
        }
        self.ending = None;
        let _ = exchanged;
        self.finished(cx, lease, Err(e))
    }

    /// The answer DONE awaited came: none if more is to be awaited, else
    /// DONE's end.
    fn answered<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        code: u32,
        exchanged: bool,
    ) -> Option<Finish> {
        match self.ending.expect("DONE awaits an answer") {
            Ending::Reply => {
                let mut result = Ok(());
                if self.dont_check && self.max_download.is_some_and(|m| m > 0) {
                    // `ABOR` went, and whether it worked is not known.
                    trace::info(
                        cx,
                        format_args!("partial download completed, closing connection"),
                    );
                    lease.get().mark_close();
                    self.ending = None;
                    return Some(self.finished(cx, lease, Ok(())));
                }
                if !self.dont_check {
                    match code {
                        226 | 250 => {}
                        552 => {
                            result = Err(trace::fail(
                                cx,
                                ErrorKind::RemoteDiskFull,
                                format_args!("Exceeded storage allocation"),
                            ));
                        }
                        _ => {
                            result = Err(trace::fail(
                                cx,
                                ErrorKind::PartialFile,
                                format_args!("server did not report OK, got {code}"),
                            ));
                        }
                    }
                }
                self.ending = None;
                Some(self.after_reply(cx, lease, result, exchanged))
            }
            Ending::Postquote => {
                let cmd = self.postquote.current();
                let cmd = cmd.expect("the command answered is the request's list's");
                let (cmd, may_fail) = match cmd.strip_prefix(b"*") {
                    Some(rest) => (rest, true),
                    None => (cmd, false),
                };
                if !may_fail && code >= 400 {
                    let cmd = copied(cmd).unwrap_or_default();
                    let kind = trace::fail_with(
                        cx,
                        ErrorKind::QuoteError,
                        &[b"QUOT string not accepted: ", &cmd],
                    );
                    self.ending = None;
                    return Some(self.finished(cx, lease, Err(kind)));
                }
                self.postquote.advance();
                self.postquote(cx, lease)
            }
        }
    }

    /// After the verdict (`ftp_done_check_partial`, then the commands
    /// after the transfer): what moved checked against what was to.
    fn after_reply<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        result: Result<(), ErrorKind>,
        exchanged: bool,
    ) -> Finish {
        let _ = exchanged;
        let result = self.check_partial(cx, result);
        self.transfer = Transfer::Body;
        self.dont_check = false;
        self.postquote = TakenCursor::start(&cx.easy().options().line.postquote);
        let postquote = self.postquote.current().is_some();
        if self.status.is_ok() && result.is_ok() && !self.premature && postquote {
            return self.postquote(cx, lease).expect("the list has a command");
        }
        self.finished(cx, lease, result)
    }

    /// The command after the transfer the walk is at, sent and its answer
    /// awaited; none past the list's end (`ftp_sendquote`).
    fn postquote<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Option<Finish> {
        let Some(cmd) = self.postquote.current() else {
            self.ending = None;
            return Some(self.finished(cx, lease, Ok(())));
        };
        let cmd = cmd.strip_prefix(b"*").unwrap_or(cmd);
        let sent = copied(cmd).and_then(|cmd| {
            let (pc, mut carrier) = ftp_of(lease);
            pc.memory.commanded(&cmd);
            send(cx, pc, &mut carrier, &[&cmd])?;
            pc.pp.restart_response_timer(cx.now());
            Ok(())
        });
        if let Err(e) = sent {
            self.ending = None;
            return Some(self.finished(cx, lease, Err(e)));
        }
        self.ending = Some(Ending::Postquote);
        self.await_answer(cx);
        Some(self.finishing(cx, lease, true))
    }

    /// What moved, checked against what was to (`ftp_done_check_partial`).
    fn check_partial<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        result: Result<(), ErrorKind>,
    ) -> Result<(), ErrorKind> {
        if result.is_err() || self.premature {
            return result;
        }
        if self.upload {
            let written = cx.easy().report().sizes().upload;
            // Either may have converted, on any system (`ftp_done_check_partial`).
            let converts = cx.easy().options().crlf || self.prefer_ascii;
            if self.transfer == Transfer::Body
                && let Some(size) = self.infilesize
                && ((!converts && size != written) || (converts && size > written))
            {
                return Err(trace::fail(
                    cx,
                    ErrorKind::PartialFile,
                    format_args!("Uploaded unaligned file size ({written} out of {size} bytes)"),
                ));
            }
            return Ok(());
        }
        let got = self.base.pipeline.bytecount();
        if let Some(size) = self.receive.size()
            && size != got
            && self.max_download != Some(got)
        {
            return Err(trace::fail(
                cx,
                ErrorKind::PartialFile,
                format_args!("Received only partial file: {got} bytes"),
            ));
        }
        if !self.dont_check && got == 0 && self.receive.size().is_some_and(|s| s > 0) {
            return Err(trace::fail(
                cx,
                ErrorKind::FtpCouldntRetrFile,
                format_args!("No data was received"),
            ));
        }
        Ok(())
    }

    /// DONE is over with `result`, said as `ftp_done` says it.
    fn finished<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        result: Result<(), ErrorKind>,
    ) -> Finish {
        let (pc, _) = ftp_of(lease);
        let state = pc.state.name();
        // One the application's commands may have logged in anew, or led
        // astray with no way back known, serves no other transfer.
        let lost = pc.memory.astray() && pc.entry_path.is_none();
        if pc.memory.spent() || lost {
            lease.get().mark_close();
        }
        let code = result.err().map_or(0, ErrorKind::number);
        trace::of(
            cx,
            Component::Ftp,
            format_args!("[{state}] done, result={code}"),
        );
        Finish::Done(result)
    }
}

impl Request {
    /// What the request has in common with others, for the HTTP request a
    /// forwarding proxy is sent in its place.
    pub(super) fn into_base(self: Box<Self>) -> super::base::RequestBase {
        self.base
    }
}

/// FTP connects over its connection by logging in, and makes its request
/// in DO and DOING, the data connection made in DO_MORE (`ftp_connect`,
/// `ftp_multi_statemach`, `ftp_do`, `ftp_doing`, `ftp_do_more`).
/// An FTP request lends its pipeline, which the answer to its data
/// connection's `CONNECT` goes through as its control connection's did;
/// its credentials go to a tunnel's `CONNECT` as its gate lets them, and
/// it speaks no HTTP.
impl crate::multi::state::SetupLend for Request {
    fn trusted(&self) -> Option<crate::auth::gate::OriginTrusted> {
        self.base.gate().trusted()
    }

    fn pipeline(&mut self) -> &mut Pipeline {
        &mut self.base.pipeline
    }

    fn negotiation(&self) -> Option<crate::proto::http::Negotiation> {
        None
    }

    fn negotiation_mut(&mut self) -> Option<&mut crate::proto::http::Negotiation> {
        None
    }
}

/// What the request lends its data connection's setup, as it lends its
/// control connection's: its base, borrowed apart from the rest of it,
/// beside which the setup borrows the control connection's host: its
/// pipeline, and its gate, which the data connection's `CONNECT` sends by
/// as the control connection's did.
struct Lent<'a> {
    base: &'a mut super::base::RequestBase,
}

impl crate::multi::state::SetupLend for Lent<'_> {
    fn trusted(&self) -> Option<crate::auth::gate::OriginTrusted> {
        self.base.gate().trusted()
    }

    fn pipeline(&mut self) -> &mut Pipeline {
        &mut self.base.pipeline
    }

    fn negotiation(&self) -> Option<crate::proto::http::Negotiation> {
        None
    }

    fn negotiation_mut(&mut self) -> Option<&mut crate::proto::http::Negotiation> {
        None
    }
}

impl super::Phases for Request {
    fn connect<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
    ) -> Result<Connect, ErrorKind> {
        assert!(
            lease.conn().keeps_line(),
            "FTP's filter logged in as the connection was set up"
        );
        // FTP has no protocol connect of its own, only its connecting
        // (`connect_it` none, `ftp_multi_statemach`): the first call
        // goes on to it, each after moves the back and forth on.
        let (pc, _) = ftp_of(lease);
        if !pc.proto_connecting {
            pc.proto_connecting = true;
            return Ok(Connect::Waiting);
        }
        let stopped = self.run(cx, lease)?;
        Ok(Connect::once_logged_in(stopped, &mut ftp_of(lease).0.ready))
    }

    fn make<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        lease: &mut ConnLease,
        asked: DoPhase,
    ) -> Result<DoStep, ErrorKind> {
        match asked {
            DoPhase::Do => self.do_(cx, lease),
            DoPhase::Doing => match self.run(cx, lease) {
                Err(e) => {
                    let (pc, _) = ftp_of(lease);
                    let state = pc.state.name();
                    trace::of(
                        cx,
                        Component::Ftp,
                        format_args!("[{state}] DO phase failed"),
                    );
                    Err(e)
                }
                Ok(true) => {
                    let step = self.dophase_done(cx, lease, false);
                    let (pc, _) = ftp_of(lease);
                    let state = pc.state.name();
                    trace::of(
                        cx,
                        Component::Ftp,
                        format_args!("[{state}] DO phase is complete2"),
                    );
                    step
                }
                Ok(false) => Ok(DoStep::Doing),
            },
            DoPhase::More => self.do_more_(cx, lease),
        }
    }

    fn waits(&self, phase: Waiting, line: Option<&LineConn>) -> Events {
        self.control_waits(phase, line)
    }
}

/// Which command offers an active data connection (`ftpport`, `count1`
/// in `FTP_PORT`): `EPRT` first, then `PORT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PortCmd {
    Eprt,
    Port,
}

impl Request {
    /// A socket listening for the server's data connection, and the
    /// command from `cmd` on that offers it (`ftp_state_use_port`): a
    /// failure leaves nothing open, the state stopped. However it ends,
    /// the address resolved is let go of first, then the state stopped,
    /// then a socket no filter took closed, as C's cleanup goes; and the
    /// wait for the server armed once all is set.
    fn use_port<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        cmd: PortCmd,
    ) -> Step {
        let (mut held, mut sock) = (None, None);
        let set = self.set_port(cx, pc, carrier, cmd, &mut held, &mut sock);
        if let Some(held) = held {
            held.let_go(&mut DriveCx::new(cx, None));
        }
        if set.is_err() {
            set_state(cx, pc, State::Stop);
        }
        if let Some(sock) = sock {
            close_socket(cx, sock);
        }
        if let (Ok(()), Some(at)) = (set, self.due) {
            let kind = crate::multi::timers::TimerKind::FtpAccept;
            crate::multi::state::trace_set(cx, kind, at);
        }
        set
    }

    /// `use_port`'s work, before its cleanup: what it resolved held in
    /// `held`, the socket in `sock` until a filter takes it.
    fn set_port<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        cmd: PortCmd,
        held: &mut Option<Held>,
        sock: &mut Option<Sock>,
    ) -> Step {
        let (offered, bound) = self.listen(cx, pc, held, sock)?;
        self.offer_port(cx, pc, carrier, cmd, offered, bound)?;
        let tls = self.data_tls(pc, carrier)?;
        let timeout = cx.easy().options().line.ftp.accept_timeout.map_or(
            std::time::Duration::from_secs(60),
            crate::time::TimeLimit::duration,
        );
        let since = cx.now();
        self.connect_start.get_or_insert(since);
        let caller = self
            .control
            .as_ref()
            .expect("DO knows its control connection")
            .calls_back_from();
        let listening = sock.take().expect("a socket listens");
        // One before it goes first (`Curl_cfchain_reset`).
        if let Some(old) = self.data.take_open() {
            old.discard(cx);
        }
        let data = DataConn::listening(cx, (listening, caller), tls, since, timeout);
        match curl_alloc::try_box_or_back(data) {
            Ok(data) => self.data = Data::Open(data),
            Err(data) => {
                data.discard(cx);
                return Err(ErrorKind::OutOfMemory);
            }
        }
        self.do_more = false;
        self.due = Some(since.after(timeout));
        Ok(())
    }

    /// The socket listening, in `sock`, the address the command offers and
    /// the one it is bound to (`ftp_port_parse_string`,
    /// `ftp_port_default_host`, `ftp_port_resolve_host`,
    /// `ftp_port_open_socket`, `ftp_port_bind_socket`, `ftp_port_listen`);
    /// the addresses resolved held in `held`.
    fn listen<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        held: &mut Option<Held>,
        sock: &mut Option<Sock>,
    ) -> Result<(IpAddr, SocketAddr), ErrorKind> {
        let failed = ErrorKind::FtpPortFailed;
        let control = self
            .control
            .as_ref()
            .expect("DO knows its control connection");
        let (remote, local) = (control.remote_addr, control.local);
        let options = cx.easy().options();
        let spec_text = copied(options.line.ftp.port.as_deref().unwrap_or_default())?;
        let ip_version = options.ip_version;
        let spec = port::parse(&spec_text);
        let mut non_local = true;
        let host: Vec<u8> = match spec.addr {
            Some(addr) => {
                let Some(remote) = remote else {
                    return Err(failed);
                };
                if addr.len() >= 50 {
                    return Err(failed);
                }
                let scope = curl_os::net::ipv6_scope(remote.ip());
                let scope_id = match remote {
                    SocketAddr::V6(a) => a.scope_id(),
                    SocketAddr::V4(_) => 0,
                };
                let mut dcx = DriveCx::new(cx, None);
                use crate::conn::ConnCx as _;
                match dcx
                    .net()
                    .interface_address(addr, remote.is_ipv6(), scope, scope_id)
                {
                    InterfaceAddress::NotFound(_) => copied(addr)?,
                    InterfaceAddress::OtherFamily => return Err(failed),
                    InterfaceAddress::Found(ip, _) => text_of(format_args!("{ip}"))?,
                }
            }
            None => {
                // The control connection's own address.
                let Some(local) = local else {
                    return Err(trace::fail(
                        cx,
                        failed,
                        format_args!("getsockname() failed: Bad file descriptor"),
                    ));
                };
                non_local = false;
                text_of(format_args!("{}", local.ip()))?
            }
        };
        let addrs = held.insert(self.port_addresses(cx, &host, ip_version)?);
        // A socket of the first family that opens.
        let mut dcx = DriveCx::new(cx, None);
        let mut opened = None;
        let mut why = None;
        for ip in addrs.addrs().iter().map(|a| a.ip()) {
            use crate::conn::ConnCx as _;
            let mut at = Remote::Inet(SocketAddr::new(ip, 0));
            let open = dcx.open_socket(&mut at, crate::conn::io::SocketKind::Stream);
            match open.socket {
                Ok(socket) => {
                    if open.by_application
                        && let Err(e) = socket.set_nonblocking()
                    {
                        why = Some(e);
                        let closer = socket_closer(dcx.step);
                        crate::conn::io::Net::close(&mut dcx, Sock::new(socket, closer));
                        continue;
                    }
                    opened = Some((socket, ip));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::OutOfMemory => {
                    return Err(ErrorKind::OutOfMemory);
                }
                Err(e) => why = Some(e),
            }
        }
        let Some((socket, offered)) = opened else {
            let why = why.unwrap_or_else(|| std::io::Error::from_raw_os_error(0));
            let why = curl_os::error::ErrorText::of(&why);
            return Err(trace::fail_with(
                cx,
                failed,
                &[b"socket failure: ", why.as_bytes()],
            ));
        };
        let listening = sock.insert(Sock::new(socket, socket_closer(cx)));
        let state = pc.state.name();
        trace::of(
            cx,
            Component::Ftp,
            format_args!("[{state}] ftp_state_use_port(), opened socket"),
        );
        let bound = bind_listen(cx, listening, offered, local, spec.min, spec.max, non_local)?;
        Ok((offered, bound))
    }

    /// The addresses `host` names for the command to offer, as the
    /// resolver gives them (`ftp_port_resolve_host`).
    fn port_addresses<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        host: &[u8],
        ip_version: crate::options::IpVersion,
    ) -> Result<Held, ErrorKind> {
        let setup = crate::multi::state::drive_options(cx);
        let mut dcx = DriveCx::new(cx, None);
        let family = crate::conn::family(ip_version, &dcx);
        let answer = crate::conn::resolve_blocking(&mut dcx, host, 0, family, setup)?;
        match answer {
            Some(answer) => Ok(answer),
            None => Err(trace::fail_with(
                cx,
                ErrorKind::CouldntResolveHost,
                &[b"failed to resolve the address provided to PORT: ", host],
            )),
        }
    }

    /// `EPRT`, or `PORT` from `cmd` on, offering `offered` at the port
    /// `bound` has (`ftp_port_send_command`).
    fn offer_port<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        cmd: PortCmd,
        offered: IpAddr,
        bound: SocketAddr,
    ) -> Step {
        if !pc.use_eprt && self.control_ipv6() {
            // Not to be done without over IPv6.
            pc.use_eprt = true;
        }
        let port = bound.port();
        let mut sent = None;
        for at in [PortCmd::Eprt, PortCmd::Port] {
            if at < cmd || (at == PortCmd::Eprt && !pc.use_eprt) {
                continue;
            }
            if at == PortCmd::Port && !bound.is_ipv4() {
                // IPv4's alone.
                continue;
            }
            let line = match at {
                PortCmd::Eprt => {
                    let family = if bound.is_ipv4() { 1 } else { 2 };
                    text_of(format_args!("EPRT |{family}|{offered}|{port}|"))?
                }
                PortCmd::Port => {
                    let dotted = text_of(format_args!("{offered}"))?;
                    let mut line = copied(b"PORT ")?;
                    for b in dotted {
                        line.try_push(if b == b'.' { b',' } else { b })
                            .map_err(|_| ErrorKind::OutOfMemory)?;
                    }
                    let tail = text_of(format_args!(",{},{}", port >> 8, port & 0xff))?;
                    line.try_extend_from_slice(&tail)
                        .map_err(|_| ErrorKind::OutOfMemory)?;
                    line
                }
            };
            if let Err(e) = send(cx, pc, carrier, &[&line]) {
                let name = if at == PortCmd::Eprt { "EPRT" } else { "PORT" };
                let why = e.message();
                return Err(trace::fail(
                    cx,
                    e,
                    format_args!("Failure sending {name} command: {why}"),
                ));
            }
            sent = Some(at);
            break;
        }
        // With none sent the state waits for an answer all the same, as
        // C's does.
        self.port_cmd = sent;
        set_state(cx, pc, State::Port);
        Ok(())
    }

    /// The answer to `EPRT` or `PORT` (`ftp_state_port_resp`): one
    /// refused tries the next, with `EPRT` not used again.
    fn port_resp<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        code: u32,
    ) -> Step {
        if code / 100 != 2 {
            if self.port_cmd == Some(PortCmd::Eprt) {
                trace::info(cx, format_args!("disabling EPRT usage"));
                pc.use_eprt = false;
                return self.use_port(cx, pc, carrier, PortCmd::Port);
            }
            return Err(trace::fail(
                cx,
                ErrorKind::FtpPortFailed,
                format_args!("Failed to do PORT"),
            ));
        }
        trace::info(cx, format_args!("Connect data stream actively"));
        set_state(cx, pc, State::Stop);
        Ok(())
    }

    /// The server is told to move the data and, for an active connection,
    /// it is to connect back: whether the connection is up, its TLS made
    /// if the data is protected (`ftp_state_stor_resp`,
    /// `ftp_state_get_resp`, the `ftp_use_port` branch). Not yet, the
    /// control connection is looked at for an answer that says the server
    /// never will connect; an upload's command is done with before, a
    /// download's after, as C's are.
    fn accepted<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Result<bool, ErrorKind> {
        if self.port_cmd.is_none() {
            return Ok(true);
        }
        if self.upload {
            set_state(cx, pc, State::Stop);
        }
        let reached = self
            .connect_data(cx)
            .expect("an active data connection is set up");
        if reached? == Reached::Up {
            self.due = None;
            return Ok(true);
        }
        trace::info(cx, format_args!("Data conn was not available immediately"));
        set_state(cx, pc, State::Stop);
        self.initiating = true;
        self.check_ctrl(cx, pc, carrier)?;
        Ok(false)
    }

    /// While the server is to connect back, an answer on the control
    /// connection says it will not (`ftp_check_ctrl_on_data_wait`): a
    /// refusal fails the accept, anything else is weird, unless it is
    /// the transfer's own end read ahead of the data.
    fn check_ctrl<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
    ) -> Step {
        // An answer held already: one that is no go-ahead says the server
        // will not connect.
        if let Some(&first) = pc.pp.held().first()
            && (!first.is_ascii_digit() || first > b'3')
            && self.heeding.is_none()
        {
            trace::info(
                cx,
                format_args!("There is negative response in cache while serv connect"),
            );
            return self.heed(cx, pc, carrier, Heeding::Refusal);
        }
        if let Some(heeding) = self.heeding {
            return self.heed(cx, pc, carrier, heeding);
        }
        let response = pc.pp.unscanned() || carrier.ready_now(Events::IN);
        if !response {
            return Ok(());
        }
        trace::info(
            cx,
            format_args!("Ctrl conn has data while waiting for data conn"),
        );
        if let Some(after) = pc.pp.after_reply().filter(|_| pc.pp.unscanned())
            && after.len() > 3
            && after.get(..3) == Some(b"226")
            && after[3] == b' '
        {
            // The transfer's end read ahead of its data: the data
            // connection is read for all the same.
            trace::info(cx, format_args!("Got 226 before data activity"));
            return Ok(());
        }
        self.heed(cx, pc, carrier, Heeding::Answer)
    }

    /// The answer that ends the wait for the server to connect read, said
    /// as C's blocking read says it (`getftpresponse`), then what it
    /// means: fine while the rest of it is still to come, which C waits
    /// for.
    fn heed<H: Host>(
        &mut self,
        cx: &mut StepCx<'_, H>,
        pc: &mut FtpConn,
        carrier: &mut Carrier<'_>,
        heeding: Heeding,
    ) -> Step {
        if self.heeding.replace(heeding).is_none() {
            trace::of(cx, Component::Ftp, format_args!("getftpresponse start"));
        }
        let code = match self.read_whole(cx, pc, carrier) {
            Ok((None, _)) => return Ok(()),
            Ok((Some(code), size)) => {
                response_read(cx, Ok(code), size as u64);
                code
            }
            Err(ErrorKind::OutOfMemory) => return Err(ErrorKind::OutOfMemory),
            Err(e) => response_read(cx, Err(e), 0),
        };
        self.heeding = None;
        if heeding == Heeding::Refusal {
            // Whatever it is.
            return Err(ErrorKind::FtpAcceptFailed);
        }
        trace::info(cx, format_args!("FTP code: {code:03}"));
        if code / 100 > 3 {
            return Err(ErrorKind::FtpAcceptFailed);
        }
        Err(ErrorKind::WeirdServerReply)
    }

    /// What the data's TLS is made with, if it is protected: the control
    /// connection's identity and peers, and a copy of its latest session
    /// to resume, as servers may insist (`Curl_ssl_get_cf_session`).
    fn data_tls(&self, pc: &FtpConn, carrier: &Carrier<'_>) -> Result<Option<DataTls>, ErrorKind> {
        if !pc.data_tls {
            return Ok(None);
        }
        let control = self
            .control
            .as_ref()
            .expect("DO knows its control connection");
        let identity = control
            .route
            .start_tls()
            .or_else(|| control.route.upgrade())
            .cloned();
        let identity = identity.ok_or(ErrorKind::NotBuiltIn)?;
        let resume = carrier
            .latest_session()
            .map(crate::tls::TlsTicket::try_clone)
            .transpose()
            .map_err(|_| ErrorKind::OutOfMemory)?;
        Ok(Some(DataTls {
            identity,
            origin: control.route.origin.clone(),
            via: control.route.via.clone(),
            resume,
        }))
    }
}

/// Bind `sock` to `offered` at a port from `min` to `max`, or to the
/// control connection's address `local` if `offered` is not one here
/// and `non_local` says it may not be, then listen: the address bound
/// (`ftp_port_bind_socket`, `ftp_port_listen`).
fn bind_listen<H: Host>(
    cx: &mut StepCx<'_, H>,
    sock: &Sock,
    offered: IpAddr,
    local: Option<SocketAddr>,
    min: u16,
    max: u16,
    mut non_local: bool,
) -> Result<SocketAddr, ErrorKind> {
    let failed = ErrorKind::FtpPortFailed;
    let mut ip = offered;
    let mut port = min;
    loop {
        match sock.socket().bind(SocketAddr::new(ip, port)) {
            Ok(()) => break,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                let why = curl_os::error::ErrorText::of(&e);
                if non_local && errno == libc_errno::EADDRNOTAVAIL {
                    let line = text_of(format_args!(
                        "bind(port={port}) on non-local address failed: "
                    ))?;
                    trace::info_with(cx, &[&line, why.as_bytes()]);
                    let Some(local) = local else {
                        return Err(trace::fail(
                            cx,
                            failed,
                            format_args!("getsockname() failed: Bad file descriptor"),
                        ));
                    };
                    ip = local.ip();
                    port = min;
                    non_local = false;
                    continue;
                }
                if errno != libc_errno::EADDRINUSE && errno != libc_errno::EACCES {
                    let line = text_of(format_args!("bind(port={port}) failed: "))?;
                    return Err(trace::fail_with(cx, failed, &[&line, why.as_bytes()]));
                }
            }
        }
        if port == max {
            return Err(trace::fail(
                cx,
                failed,
                format_args!("bind() failed, ran out of ports"),
            ));
        }
        port += 1;
    }
    let bound = match sock.socket().local_addr() {
        Ok(bound) => bound,
        Err(e) => {
            let why = curl_os::error::ErrorText::of(&e);
            return Err(trace::fail_with(
                cx,
                failed,
                &[b"getsockname() failed: ", why.as_bytes()],
            ));
        }
    };
    trace::of(
        cx,
        Component::Ftp,
        format_args!("ftp_port_bind_socket(), socket bound to port {port}"),
    );
    if let Err(e) = sock.socket().listen() {
        let why = curl_os::error::ErrorText::of(&e);
        return Err(trace::fail_with(
            cx,
            failed,
            &[b"socket failure: ", why.as_bytes()],
        ));
    }
    trace::of(
        cx,
        Component::Ftp,
        format_args!("ftp_port_listen(), listening on port"),
    );
    Ok(bound)
}

/// The numbers of the system's errors the bind loop tells apart: on
/// Windows Winsock's (`SOCKEACCES`, `SOCKEADDRINUSE`, `WSAEADDRNOTAVAIL`).
#[cfg(all(unix, not(target_vendor = "apple")))]
mod libc_errno {
    pub(super) const EACCES: i32 = 13;
    pub(super) const EADDRINUSE: i32 = 98;
    pub(super) const EADDRNOTAVAIL: i32 = 99;
}
#[cfg(target_vendor = "apple")]
mod libc_errno {
    pub(super) const EACCES: i32 = 13;
    pub(super) const EADDRINUSE: i32 = 48;
    pub(super) const EADDRNOTAVAIL: i32 = 49;
}
#[cfg(windows)]
mod libc_errno {
    pub(super) const EACCES: i32 = 10013;
    pub(super) const EADDRINUSE: i32 = 10048;
    pub(super) const EADDRNOTAVAIL: i32 = 10049;
}

/// The closer the transfer's sockets close with.
fn socket_closer<H: Host>(cx: &mut StepCx<'_, H>) -> Closer {
    match &cx.easy().options().sockets.close {
        Some(close) => Closer::Hook(close.clone()),
        None => Closer::System,
    }
}

/// Close `sock` for the transfer.
fn close_socket<H: Host>(cx: &mut StepCx<'_, H>, sock: Sock) {
    let mut dcx = DriveCx::new(cx, None);
    crate::conn::io::Net::close(&mut dcx, sock);
}

/// `args` as text, for a command or a line.
fn text_of(args: std::fmt::Arguments<'_>) -> Result<Vec<u8>, ErrorKind> {
    curl_alloc::try_format(args)
        .map(String::into_bytes)
        .map_err(|_| ErrorKind::OutOfMemory)
}
