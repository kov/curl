//! What each option does, as the option handlers of
//! `src/tool_getparam.c` (`opt_none`, `opt_bool`, `opt_string` and the
//! rest) do it.
//!
//! The match over the options is exhaustive: a new option in the table
//! does not compile until it is placed.

use std::borrow::Cow;
use std::num::NonZeroU16;

use curl_alloc::{OutOfMemory, TryVec};
use curl_core::components::Components;
use curl_core::options::{
    AuthMethods, Condition, Delegation, Follow, Lines, PostRedir, ProxyType, ResolveList,
    TimeCondition, UserHeaders,
};
use curl_core::version::Protocol;

use super::protocols::{self, Protocols};
use super::table::Opt;
use super::{ParamError, Spec, number};
use crate::msgs::Messages;
use crate::slurp::{As, ReadFailed};
use crate::write_out;

/// The longest `--url-query` joined, less one (`MAX_QUERY_LEN`).
const MAX_QUERY_LEN: usize = 100_000;

/// An option's argument, read according to its kind.
#[allow(
    dead_code,
    reason = "numbers are read once numeric options are implemented"
)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum Value<'a> {
    /// An option that takes nothing.
    Switch,
    /// A boolean option: false when given as `--no-...`.
    Toggle(bool),
    /// A string or file name, as given.
    Text(&'a [u8]),
    /// Seconds, in milliseconds.
    Millis(u64),
    /// A whole number.
    Number(u64),
}

impl<'a> Value<'a> {
    fn toggle(self) -> bool {
        match self {
            Value::Toggle(on) => on,
            other => unreachable!("a boolean option got {other:?}"),
        }
    }

    fn text(self) -> &'a [u8] {
        match self {
            Value::Text(text) => text,
            other => unreachable!("a string option got {other:?}"),
        }
    }

    fn millis(self) -> u64 {
        match self {
            Value::Millis(ms) => ms,
            other => unreachable!("an option of seconds got {other:?}"),
        }
    }

    fn number(self) -> u64 {
        match self {
            Value::Number(n) => n,
            other => unreachable!("a numeric option got {other:?}"),
        }
    }
}

/// What parsing does after an option.
pub(crate) enum Flow<'a> {
    Continue,
    /// `--next`: the options after it are for a new set of transfers.
    NextOperation,
    /// Stop and show something instead of running transfers.
    Request(Request<'a>),
    /// `--config`: read the options in this file next.
    Config(&'a [u8]),
    /// `--url @file`: read URLs from this file next, one a line.
    Urls(&'a [u8]),
    /// `-H @file` or `--proxy-header @file`: read headers from this file
    /// next, one a line.
    Headers {
        name: &'a [u8],
        proxy: bool,
    },
}

/// What the command line asked to be shown.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Request<'a> {
    Version,
    Manual,
    /// `--help`, with the category or option asked about.
    Help(Option<&'a [u8]>),
    /// `--dump-ca-embed`.
    CaEmbed,
    /// `--engine list`.
    Engines,
}

/// What an HTTP message signature signs with, as the command line gives
/// it; none of it given, nothing is signed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Httpsig<'a> {
    pub(crate) algorithm: Option<&'a [u8]>,
    /// The key in hex, or `@` and the file it is in.
    pub(crate) key: Option<&'a [u8]>,
    pub(crate) key_id: Option<&'a [u8]>,
    pub(crate) components: Option<&'a [u8]>,
}

/// The TLS options of an operation, as given (C's `insecure_ok`,
/// `cacert`, `ssl_version` and the rest).
#[derive(Debug, Default)]
pub(crate) struct Tls<'a> {
    /// `--insecure`.
    pub(crate) insecure: bool,
    /// `--proxy-insecure`: an HTTPS proxy goes unverified.
    pub(crate) proxy_insecure: bool,
    /// `--doh-url`: where names are resolved.
    pub(crate) doh_url: Option<&'a [u8]>,
    pub(crate) dns_servers: Option<&'a [u8]>,
    pub(crate) dns_interface: Option<&'a [u8]>,
    pub(crate) dns_ipv4: Option<&'a [u8]>,
    pub(crate) dns_ipv6: Option<&'a [u8]>,
    /// `--doh-insecure`: the DoH server goes unverified.
    pub(crate) doh_insecure: bool,
    /// `--doh-cert-status`.
    pub(crate) doh_cert_status: bool,
    /// An HTTPS proxy's other TLS options.
    pub(crate) proxy: ProxyTls<'a>,
    /// `--cacert`, or the environment's (`cacertpaths`).
    pub(crate) cacert: Option<Cow<'a, [u8]>>,
    /// `--capath`, or the environment's.
    pub(crate) capath: Option<Cow<'a, [u8]>>,
    /// `--ca-native`.
    pub(crate) native_ca: bool,
    /// `--ssl-allow-beast`.
    pub(crate) allow_beast: bool,
    /// `--tls-earlydata`.
    pub(crate) earlydata: bool,
    /// `--ssl-no-revoke`, `--ssl-revoke-best-effort`,
    /// `--ssl-auto-client-cert`: bits only Schannel acts on.
    pub(crate) no_revoke: bool,
    pub(crate) revoke_best_effort: bool,
    pub(crate) auto_client_cert: bool,
    /// The oldest version, C's numbering: 0 the default, 1 TLS 1.0 to 4
    /// TLS 1.3.
    pub(crate) version: u8,
    /// `--tls-max`, numbered as `version`; 0 for none.
    pub(crate) version_max: u8,
    /// `--ciphers`.
    pub(crate) ciphers: Option<&'a [u8]>,
    /// `--tls13-ciphers`.
    pub(crate) tls13_ciphers: Option<&'a [u8]>,
    /// `--curves`.
    pub(crate) curves: Option<&'a [u8]>,
    /// `--sigalgs`.
    pub(crate) sigalgs: Option<&'a [u8]>,
    /// `--no-alpn`.
    pub(crate) no_alpn: bool,
    /// `--crlfile`.
    pub(crate) crlfile: Option<&'a [u8]>,
    /// `--pinnedpubkey`.
    pub(crate) pinned_key: Option<&'a [u8]>,
    /// `--cert`, without the passphrase it may end in.
    pub(crate) cert: Option<Cow<'a, [u8]>>,
    /// `--cert-type`, `--key`, `--key-type`.
    pub(crate) cert_type: Option<&'a [u8]>,
    pub(crate) key: Option<&'a [u8]>,
    pub(crate) key_type: Option<&'a [u8]>,
    /// `--pass`, or the passphrase `--cert` ends in.
    pub(crate) key_password: Option<&'a [u8]>,
    /// `--engine`.
    pub(crate) engine: Option<&'a [u8]>,
    /// `--cert-status`.
    pub(crate) cert_status: bool,
    /// `--no-sessionid`.
    pub(crate) no_sessionid: bool,
    /// `--ech`'s last mode, `ecl:` and `pn:`, each as given, prefix and
    /// all, a file's `ecl:` with its text in the name's place (C's `ech`,
    /// `ech_config`, `ech_public`).
    pub(crate) ech: Option<&'a [u8]>,
    pub(crate) ech_config: Option<Cow<'a, [u8]>>,
    pub(crate) ech_public: Option<&'a [u8]>,
}

/// The TLS options of an HTTPS proxy, as given (C's `proxy_cacert`,
/// `proxy_ssl_version` and the rest).
#[derive(Debug, Default)]
pub(crate) struct ProxyTls<'a> {
    /// `--proxy-cacert`, `--proxy-capath`.
    pub(crate) cacert: Option<&'a [u8]>,
    pub(crate) capath: Option<&'a [u8]>,
    /// `--proxy-ca-native`, `--proxy-ssl-allow-beast`,
    /// `--proxy-ssl-auto-client-cert`.
    pub(crate) native_ca: bool,
    pub(crate) allow_beast: bool,
    pub(crate) auto_client_cert: bool,
    /// `--proxy-tlsv1`: any TLS 1.x.
    pub(crate) tlsv1: bool,
    /// `--proxy-ciphers`, `--proxy-tls13-ciphers`.
    pub(crate) ciphers: Option<&'a [u8]>,
    pub(crate) tls13_ciphers: Option<&'a [u8]>,
    /// `--proxy-crlfile`.
    pub(crate) crlfile: Option<&'a [u8]>,
    /// `--proxy-pinnedpubkey`.
    pub(crate) pinned_key: Option<&'a [u8]>,
    /// `--proxy-cert`, without the passphrase it may end in.
    pub(crate) cert: Option<Cow<'a, [u8]>>,
    /// `--proxy-cert-type`, `--proxy-key`, `--proxy-key-type`.
    pub(crate) cert_type: Option<&'a [u8]>,
    pub(crate) key: Option<&'a [u8]>,
    pub(crate) key_type: Option<&'a [u8]>,
    /// `--proxy-pass`, or the passphrase `--proxy-cert` ends in.
    pub(crate) key_password: Option<&'a [u8]>,
}

/// `--proto-default`: the protocol, as named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DefaultProtocol<'a> {
    pub(crate) protocol: Protocol,
    /// Its name as given, in any case.
    pub(crate) given: &'a [u8],
}

/// The transfers one part of the command line asks for: the whole of it,
/// or the part between two `--next`.
#[derive(Debug, Default)]
pub(crate) struct Operation<'a> {
    /// Each URL with its output and upload, in the order given.
    pub(crate) nodes: Vec<Node<'a>>,
    /// `--continue-at`.
    pub(crate) resume: Option<Resume>,
    /// `--range`, as given, or with a dash added after a lone number.
    pub(crate) range: Option<Vec<u8>>,
    /// `--clobber` and `--no-clobber`.
    pub(crate) clobber: Clobber,
    /// `--remove-on-error`.
    pub(crate) remove_on_error: bool,
    /// `--etag-save`.
    pub(crate) etag_save: Option<&'a [u8]>,
    /// `--etag-compare`.
    pub(crate) etag_compare: Option<&'a [u8]>,
    /// `--proto`: the protocols allowed, if limited.
    pub(crate) protocols: Option<Protocols>,
    /// `--proto-redir`: the protocols a redirect may go to, if set.
    pub(crate) redirect_protocols: Option<Protocols>,
    /// `--proto-default`.
    pub(crate) default_protocol: Option<DefaultProtocol<'a>>,
    /// `--include` and `--show-headers`: header lines go to the output.
    pub(crate) show_headers: bool,
    /// `--remote-time`.
    pub(crate) remote_time: bool,
    /// `--crlf`.
    pub(crate) crlf: bool,
    /// `--skip-existing`.
    pub(crate) skip_existing: bool,
    /// `--remote-header-name`: a file `--remote-name` names takes the name
    /// the response gives.
    pub(crate) remote_header_name: bool,
    /// `--create-dirs`: the directories an output file is in are made.
    pub(crate) create_dirs: bool,
    /// `--remote-name-all`: each URL given after it saves to its own name
    /// unless told otherwise.
    pub(crate) remote_name_all: bool,
    /// `--output-dir`: where a file output is written.
    pub(crate) output_dir: Option<&'a [u8]>,
    /// `--write-out`.
    pub(crate) write_out: Option<write_out::Format<'a>>,
    /// `--header`, in the order given.
    pub(crate) headers: Vec<&'a [u8]>,
    /// The library's header list, `headers` and the lines `--json` adds,
    /// made for the first transfer that has no other line to add and
    /// shared by every one after, as C's tool gives each the one
    /// `curl_slist`.
    pub(crate) header_list: std::cell::OnceCell<UserHeaders>,
    /// `--proxy-header`, in the order given.
    pub(crate) proxy_headers: Vec<&'a [u8]>,
    /// `proxy_headers` as the library's list, made once.
    pub(crate) proxy_header_list: std::cell::OnceCell<UserHeaders>,
    /// `--resolve`, in the order given.
    pub(crate) resolve: Vec<&'a [u8]>,
    /// `resolve` as the library's list, made for the first transfer and
    /// shared by every one after, as C's tool gives each the one
    /// `curl_slist`.
    pub(crate) resolve_list: std::cell::OnceCell<ResolveList>,
    /// `--connect-to`, in the order given.
    pub(crate) connect_to: Vec<&'a [u8]>,
    /// `connect_to` as the library's list, made once.
    pub(crate) connect_to_list: std::cell::OnceCell<Lines>,
    /// `--user-agent`.
    pub(crate) user_agent: Option<&'a [u8]>,
    /// `-u`: `user:password`, or a user alone until its password is
    /// asked for.
    pub(crate) user: Option<Cow<'a, [u8]>>,
    /// `--oauth2-bearer`.
    pub(crate) bearer: Option<&'a [u8]>,
    /// `--login-options`.
    pub(crate) login_options: Option<&'a [u8]>,
    /// `--sasl-authzid`.
    pub(crate) sasl_authzid: Option<&'a [u8]>,
    /// `--sasl-ir`.
    pub(crate) sasl_ir: bool,
    /// `--upload-flags`: seen only, unless changed.
    pub(crate) upload_flags: curl_core::options::UploadFlags,
    /// `--mail-from`.
    pub(crate) mail_from: Option<&'a [u8]>,
    /// `--mail-rcpt`, in the order given.
    pub(crate) mail_rcpt: Vec<&'a [u8]>,
    /// `--telnet-option`, in the order given.
    pub(crate) telnet_options: Vec<&'a [u8]>,
    /// `--tftp-blksize`; 0 for none.
    pub(crate) tftp_blksize: u64,
    /// `--tftp-no-options`.
    pub(crate) tftp_no_options: bool,
    /// `--mail-rcpt-allowfails`.
    pub(crate) mail_rcpt_allowfails: bool,
    /// `--mail-auth`.
    pub(crate) mail_auth: Option<&'a [u8]>,
    /// `--list-only` (C's `dirlistonly`).
    pub(crate) list_only: bool,
    /// `--quote`'s commands: before the transfer, those after it (a `-`
    /// first) and those just before its data (a `+` first).
    pub(crate) quote: Vec<&'a [u8]>,
    pub(crate) postquote: Vec<&'a [u8]>,
    pub(crate) prequote: Vec<&'a [u8]>,
    /// `--append`.
    pub(crate) append: bool,
    /// `--use-ascii`.
    pub(crate) use_ascii: bool,
    /// `--ftp-port`; `--ftp-pasv` clears it.
    pub(crate) ftp_port: Option<&'a [u8]>,
    /// `--disable-epsv`, `--epsv` off.
    pub(crate) disable_epsv: bool,
    /// `--disable-eprt`, `--eprt` off.
    pub(crate) disable_eprt: bool,
    /// `--ftp-ssl-ccc`, and the mode `--ftp-ssl-ccc-mode` names: 1 for
    /// passive, 2 for active.
    pub(crate) ftp_ssl_ccc: bool,
    pub(crate) ftp_ssl_ccc_mode: i64,
    /// `--ftp-account`.
    pub(crate) ftp_account: Option<&'a [u8]>,
    /// `--ftp-alternative-to-user`.
    pub(crate) ftp_alternative_to_user: Option<&'a [u8]>,
    /// `--ftp-skip-pasv-ip`: on unless turned off.
    pub(crate) ftp_no_skip_ip: bool,
    /// `--ftp-method`, as `CURLFTPMETHOD_*` numbers it.
    pub(crate) ftp_method: i64,
    /// `--ftp-pret`.
    pub(crate) ftp_pret: bool,
    /// `--ftp-create-dirs`.
    pub(crate) ftp_create_dirs: bool,
    /// `--pubkey`.
    pub(crate) pubkey: Option<&'a [u8]>,
    /// `--hostpubmd5`, 32 hex digits.
    pub(crate) hostpubmd5: Option<&'a [u8]>,
    /// `--hostpubsha256`.
    pub(crate) hostpubsha256: Option<&'a [u8]>,
    /// `--knownhosts`, a file that exists.
    pub(crate) knownhosts: Option<&'a [u8]>,
    /// The known-hosts file worked out when none is given, by the first
    /// SSH transfer that needs one and kept for the rest
    /// (`config->knownhosts`, stored "to avoid repeated checks").
    pub(crate) knownhosts_default: std::cell::RefCell<Option<Vec<u8>>>,
    /// `--compressed-ssh`.
    pub(crate) ssh_compression: bool,
    /// `--ftp-ssl-control` (C's `ftp_ssl_control`).
    pub(crate) ssl_control: bool,
    /// `--ssl`, `--ftp-ssl` (C's `ftp_ssl`): TLS if the server has it.
    pub(crate) ssl: bool,
    /// `--ssl-reqd`, `--ftp-ssl-reqd` (C's `ftp_ssl_reqd`).
    pub(crate) ssl_reqd: bool,
    /// The TLS options.
    pub(crate) tls: Tls<'a>,
    /// `--netrc`: the file is required.
    pub(crate) netrc: bool,
    /// `--netrc-optional`.
    pub(crate) netrc_optional: bool,
    /// `--netrc-file`, which requires it unless `--netrc-optional`.
    pub(crate) netrc_file: Option<&'a [u8]>,
    /// The methods to authenticate with; none for the library's default
    /// (C's `authtype`).
    pub(crate) auth: AuthMethods,
    /// `--no-ntlm` since the last `--anyauth`: NTLM's bit taken out of
    /// the methods it asked for, which the library lacks but the mask
    /// passes (`togglebit`).
    pub(crate) no_ntlm: bool,
    /// `--aws-sigv4`: what AWS SigV4 signs with, as given.
    pub(crate) aws_sigv4: Option<&'a [u8]>,
    /// `--httpsig-algo`, `--httpsig-key`, `--httpsig-keyid` and
    /// `--httpsig-headers`: what an HTTP message signature signs with,
    /// as given.
    pub(crate) httpsig: Httpsig<'a>,
    /// `--request`.
    pub(crate) custom_request: Option<&'a [u8]>,
    /// `--referer`, without its `;auto`.
    pub(crate) referer: Option<&'a [u8]>,
    /// `--referer` ending in `;auto`: a redirect sends the URL it came
    /// from, which only matters with `--location` (not implemented).
    pub(crate) auto_referer: bool,
    /// `--cookie` strings, in the order given.
    pub(crate) cookies: Vec<&'a [u8]>,
    /// `--cookie` files, in the order given.
    pub(crate) cookie_files: Vec<&'a [u8]>,
    /// `--cookie-jar`.
    pub(crate) cookie_jar: Option<&'a [u8]>,
    /// The HSTS cache's file (`--hsts`).
    pub(crate) hsts: Option<&'a [u8]>,
    /// The alt-svc cache's file (`--alt-svc`).
    pub(crate) alt_svc: Option<&'a [u8]>,
    /// `--proxy` and `--proxy1.0`; empty for none.
    pub(crate) proxy: Option<&'a [u8]>,
    /// What `--proxy1.0` makes the proxy.
    pub(crate) proxy_kind: ProxyType,
    /// `--noproxy`.
    pub(crate) noproxy: Option<&'a [u8]>,
    /// `--preproxy`.
    pub(crate) preproxy: Option<&'a [u8]>,
    /// `--proxytunnel`.
    pub(crate) proxytunnel: bool,
    /// `--haproxy-protocol`.
    pub(crate) haproxy_protocol: bool,
    /// `--haproxy-clientip`.
    pub(crate) haproxy_clientip: Option<&'a [u8]>,
    /// `--suppress-connect-headers`, or `--remote-header-name`, whichever
    /// came last.
    pub(crate) suppress_connect_headers: bool,
    /// `--path-as-is`.
    pub(crate) path_as_is: bool,
    /// `--proxy-user`, as `-u`.
    pub(crate) proxy_user: Option<Cow<'a, [u8]>>,
    /// `--proxy-anyauth`.
    pub(crate) proxy_anyauth: bool,
    /// `--proxy-basic`.
    pub(crate) proxy_basic: bool,
    /// `--proxy-digest`.
    pub(crate) proxy_digest: bool,
    /// `--proxy-negotiate`.
    pub(crate) proxy_negotiate: bool,
    /// `--service-name`.
    pub(crate) service_name: Option<&'a [u8]>,
    /// `--proxy-service-name` and `--socks5-gssapi-service`, one option.
    pub(crate) proxy_service_name: Option<&'a [u8]>,
    /// `--delegation`.
    pub(crate) delegation: Delegation,
    /// `--socks5-gssapi-nec`.
    pub(crate) socks5_gssapi_nec: bool,
    /// `--socks5-basic` and `--socks5-gssapi`: the SOCKS5 methods asked
    /// for, the library's default if neither.
    pub(crate) socks5_basic: bool,
    pub(crate) socks5_gssapi: bool,
    /// `--junk-session-cookies`.
    pub(crate) cookie_session: bool,
    /// `--http1.0` and `--http1.1`.
    pub(crate) http_version: Option<HttpVersion>,
    /// `--http0.9`.
    pub(crate) http09: bool,
    /// `--dump-header`: a file, `-` for standard output, `%` for standard
    /// error.
    pub(crate) dump_header: Option<&'a [u8]>,
    /// `--raw`.
    pub(crate) raw: bool,
    /// `--compressed`.
    pub(crate) compressed: bool,
    /// `--tr-encoding`.
    pub(crate) tr_encoding: bool,
    /// `--time-cond`, if given.
    pub(crate) time_cond: Option<TimeCond>,
    /// `--happy-eyeballs-timeout-ms`, if given.
    pub(crate) happy_eyeballs_ms: Option<u64>,
    /// `--no-tcp-nodelay`: Nagle's algorithm left on.
    pub(crate) nagle: bool,
    /// `--tcp-fastopen`.
    pub(crate) tcp_fastopen: bool,
    /// `--mptcp`.
    pub(crate) mptcp: bool,
    /// `--interface`, never empty.
    pub(crate) interface: Option<&'a [u8]>,
    /// `--unix-socket` or `--abstract-unix-socket`, the last given, and
    /// which.
    pub(crate) unix_socket: Option<&'a [u8]>,
    pub(crate) abstract_unix_socket: bool,
    /// `--local-port`: the ports a connection is made from; none if not
    /// asked for, or asked for from port 0.
    pub(crate) local_ports: Option<LocalPorts>,
    /// `--no-keepalive`.
    pub(crate) no_keepalive: bool,
    /// `--keepalive-time`, in seconds; 0 leaves libcurl's.
    pub(crate) keepalive_time: u64,
    /// `--keepalive-cnt`; 0 leaves libcurl's.
    pub(crate) keepalive_cnt: u64,
    /// `--ip-tos`; 0 sets none.
    pub(crate) ip_tos: u8,
    /// `--vlan-priority`, at most 7; 0 sets none.
    pub(crate) vlan_priority: u8,
    /// `--ipv4` or `--ipv6`, whichever came last.
    pub(crate) ip_version: Option<IpVersion>,
    /// `--ignore-content-length`.
    pub(crate) ignore_content_length: bool,
    /// `--max-filesize`, in bytes; 0 is no limit.
    pub(crate) max_filesize: u64,
    /// `--limit-rate`, in bytes a second, for receiving and sending
    /// alike; 0 is no limit.
    pub(crate) limit_rate: u64,
    /// `--max-time`, in milliseconds; 0 is no limit.
    pub(crate) timeout_ms: u64,
    /// `--connect-timeout`, in milliseconds; 0 is the library's default.
    pub(crate) connect_timeout_ms: u64,
    /// `--expect100-timeout`, in milliseconds; 0 is the library's default.
    pub(crate) expect100_timeout_ms: u64,
    /// `--retry`: how many times a transfer that failed for a passing
    /// reason is tried again.
    pub(crate) retry: u64,
    /// `--retry-delay`, in milliseconds; 0 doubles the wait each time.
    pub(crate) retry_delay_ms: u64,
    /// `--retry-max-time`, in milliseconds; 0 is no limit.
    pub(crate) retry_max_time_ms: u64,
    /// `--retry-all-errors`: any failure is tried again.
    pub(crate) retry_all_errors: bool,
    /// `--retry-connrefused`: a connection refused is tried again.
    pub(crate) retry_connrefused: bool,
    /// `--location` and `--follow`.
    pub(crate) follow: Follow,
    /// `--location-trusted`.
    pub(crate) unrestricted_auth: bool,
    /// `--max-redirs`; -1 is no limit, and none the tool's 50.
    pub(crate) max_redirs: Option<i64>,
    /// `--post301`, `--post302` and `--post303`.
    pub(crate) post_redirect: PostRedir,
    /// `--globoff`: URLs and uploads are taken as they are.
    pub(crate) globoff: bool,
    /// `--head`: no body is asked for.
    pub(crate) no_body: bool,
    /// The HTTP method the options chose (C's `config->httpreq`).
    pub(crate) method: Method,
    /// `--fail` or `--fail-with-body`, the last one said.
    pub(crate) fail: Fail,
    /// `--no-buffer`: output is written as it comes.
    pub(crate) no_buffer: bool,
    /// What `--data` and its kin give, joined: the body a POST sends (C's
    /// `postdata`), empty if they gave nothing.
    pub(crate) post: Option<Vec<u8>>,
    /// `--form` and `--form-string`: the parts of a multipart POST.
    pub(crate) form: Option<crate::form::Form>,
    /// `--form-escape`: names are escaped with backslashes.
    pub(crate) form_escape: bool,
    /// `--json` was given: the request is typed and accepts JSON.
    pub(crate) json: bool,
    /// `--get`: what `--data` gives goes in the URL's query, asked for
    /// with a GET (C's `use_httpget`).
    pub(crate) get: bool,
    /// What `--url-query` gives, joined by `&`: added to each URL's query
    /// unless `--get` adds the data there.
    pub(crate) url_query: Option<Vec<u8>>,
    /// `--request-target`.
    pub(crate) request_target: Option<&'a [u8]>,
    /// `--ipfs-gateway`.
    pub(crate) ipfs_gateway: Option<&'a [u8]>,
    /// `--disallow-username-in-url`.
    pub(crate) disallow_username: bool,
    /// `--speed-limit`, in bytes a second; 0 is none.
    pub(crate) low_speed_limit: u64,
    /// `--speed-time`, in seconds; 0 is none.
    pub(crate) low_speed_time: u64,
    /// `--create-file-mode`; 0 leaves the library's default.
    pub(crate) create_file_mode: u16,
    /// `--xattr`: where a download came from is stored with its file.
    pub(crate) xattr: bool,
}

/// The addresses `--ipv4` and `--ipv6` limit a name to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpVersion {
    V4,
    V6,
}

/// The HTTP version `--http1.0` and `--http1.1` ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpVersion {
    Http10,
    Http11,
    /// `--http2`.
    Http2,
    /// `--http2-prior-knowledge`.
    Http2Prior,
    /// `--http3`.
    Http3,
    /// `--http3-only`.
    Http3Only,
}

/// The HTTP method the options chose (C's `HttpReq`); only one may be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Method {
    #[default]
    Unset,
    Get,
    Head,
    /// `--form`'s multipart POST.
    Mime,
    Post,
    Put,
}

impl Method {
    /// How C names the method, with the option that asks for it.
    fn name(self) -> &'static [u8] {
        match self {
            Method::Unset => b"",
            Method::Get => b"GET (-G, --get)",
            Method::Head => b"HEAD (-I, --head)",
            Method::Mime => b"multipart formpost (-F, --form)",
            Method::Post => b"POST (-d, --data)",
            Method::Put => b"PUT (-T, --upload-file)",
        }
    }

    /// The method the request is sent with when none is asked for
    /// (`customrequest_helper`'s list).
    pub(crate) fn implied(self) -> &'static [u8] {
        match self {
            Method::Unset | Method::Get => b"GET",
            Method::Head => b"HEAD",
            Method::Mime | Method::Post => b"POST",
            Method::Put => b"PUT",
        }
    }

    /// Choose `wanted`, unless another method was chosen already
    /// (`SetHTTPrequest`): then warn and refuse.
    pub(crate) fn choose(&mut self, wanted: Method, msgs: &Messages) -> Result<(), ()> {
        if *self == Method::Unset || *self == wanted {
            *self = wanted;
            return Ok(());
        }
        msgs.warn(&[
            b"You can only select one HTTP request method! You asked for both ",
            wanted.name(),
            b" and ",
            self.name(),
            b".",
        ]);
        Err(())
    }
}

impl Global<'_> {
    /// Whether header lines are styled, written to a terminal or not
    /// (`isatty` and `styled_output`).
    pub(crate) fn styles(&self, terminal: bool) -> bool {
        terminal && !self.unstyled
    }
}

/// What `cell` holds, made by `make` the first time it is asked for.
fn made_once<T>(
    cell: &std::cell::OnceCell<T>,
    make: impl FnOnce() -> Result<T, OutOfMemory>,
) -> Result<&T, OutOfMemory> {
    if let Some(made) = cell.get() {
        return Ok(made);
    }
    let made = make()?;
    Ok(cell.get_or_init(|| made))
}

impl<'a> Operation<'a> {
    /// `--resolve`'s entries as the library's list, made once.
    pub(crate) fn resolve_list(&self) -> Result<&ResolveList, OutOfMemory> {
        made_once(&self.resolve_list, || {
            let mut list = ResolveList::default();
            list.set(self.resolve.iter().copied())?;
            Ok(list)
        })
    }

    /// `--connect-to`'s entries as the library's list, made once.
    pub(crate) fn connect_to_list(&self) -> Result<&Lines, OutOfMemory> {
        made_once(&self.connect_to_list, || {
            let mut list = Lines::NONE;
            list.set(self.connect_to.iter().copied())?;
            Ok(list)
        })
    }

    /// The header list `make` makes, made once: for the transfers whose
    /// lines are the operation's alone.
    pub(crate) fn header_list(
        &self,
        make: impl FnOnce() -> Result<UserHeaders, OutOfMemory>,
    ) -> Result<&UserHeaders, OutOfMemory> {
        made_once(&self.header_list, make)
    }

    /// `--proxy-header`'s lines as the library's list, made once.
    pub(crate) fn proxy_header_list(&self) -> Result<&UserHeaders, OutOfMemory> {
        made_once(&self.proxy_header_list, || {
            UserHeaders::new(self.proxy_headers.iter().copied())
        })
    }

    /// The `CURLAUTH_*` mask C's tool passes for the methods asked for.
    pub(crate) fn auth_mask(&self) -> u64 {
        let mask = crate::easysrc::auth_mask(self.auth);
        if self.no_ntlm {
            mask & !crate::easysrc::CURLAUTH_NTLM
        } else {
            mask
        }
    }

    /// The URLs given.
    pub(crate) fn url_count(&self) -> usize {
        self.nodes.iter().filter(|n| n.url.is_some()).count()
    }

    /// The first node `taken` says is free of what is being set, or a new
    /// one (`add_url`, `parse_output` and `parse_upload_file` each look
    /// for theirs).
    /// Give the next node without a URL `url` (`add_url`); one `from_file`
    /// is named as `--remote-name` names it and never globbed.
    pub(crate) fn add_url(
        &mut self,
        url: &'a [u8],
        from_file: bool,
        msgs: &Messages,
    ) -> Result<(), ParamError> {
        if url.is_empty() {
            return Err(ParamError::BlankString);
        }
        let node = self.free_node(|n| n.url.is_some())?;
        node.url = Some(url);
        if from_file {
            node.remote = true;
            node.literal = true;
        }
        if self.url_count() > 1 && (self.etag_save.is_some() || self.etag_compare.is_some()) {
            return Err(etag_single_url(msgs));
        }
        Ok(())
    }

    fn free_node(
        &mut self,
        taken: impl Fn(&Node<'a>) -> bool,
    ) -> Result<&mut Node<'a>, ParamError> {
        let at = match self.nodes.iter().position(|n| !taken(n)) {
            Some(at) => at,
            None => {
                self.nodes.try_push(Node {
                    remote: self.remote_name_all,
                    ..Node::default()
                })?;
                self.nodes.len() - 1
            }
        };
        Ok(&mut self.nodes[at])
    }
}

/// A URL and where its output goes and its upload comes from (C's
/// `struct getout`). Options set them in turn: a URL, `--output` and
/// `--upload-file` each fill the first node without one.
#[derive(Debug, Default)]
pub(crate) struct Node<'a> {
    pub(crate) url: Option<&'a [u8]>,
    pub(crate) output: Output<'a>,
    pub(crate) upload: Upload<'a>,
    /// The output is the URL's own file name if not set: the node was
    /// made after `--remote-name-all` (`useremote`, from `new_getout`), or
    /// its URL read from a file.
    pub(crate) remote: bool,
    /// The URL is taken as it is, never globbed: it was read from a file
    /// (`noglob`).
    pub(crate) literal: bool,
}

/// Where a URL's output goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Output<'a> {
    /// Not said: standard output.
    #[default]
    Unset,
    /// `--output`; `-` is standard output.
    File(&'a [u8]),
    /// `--out-null`: nowhere.
    Null,
    /// `--remote-name`: a file named as the URL's path ends.
    Remote,
    /// `--no-remote-name` after `--remote-name-all`: standard output.
    Stdout,
}

/// What a URL uploads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Upload<'a> {
    #[default]
    Unset,
    /// `--upload-file ""`: nothing, as if not set.
    Nothing,
    /// `--upload-file`: this file, or standard input for `-`.
    File(&'a [u8]),
}

/// How transfers are traced (C's `global->tracetype`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Trace {
    #[default]
    None,
    /// `--verbose`: lines marked by what they are.
    Plain,
    /// `--trace-ascii`: dumps of the text.
    Ascii,
    /// `--trace`: dumps in hexadecimal and text.
    Binary,
}

/// What the whole command line sets, for every operation (C's `global`).
#[derive(Debug, Default)]
pub(crate) struct Global<'a> {
    pub(crate) trace: Trace,
    /// Where the trace goes: a file, `-` for standard output, `%` for
    /// standard error.
    pub(crate) trace_dump: Option<&'a [u8]>,
    /// `--ssl-sessions`: the file TLS sessions are loaded from and saved
    /// to.
    pub(crate) ssl_sessions: Option<&'a [u8]>,
    /// `--trace-time`.
    pub(crate) trace_time: bool,
    /// `--trace-ids`: the transfer's and connection's numbers before
    /// each line.
    pub(crate) trace_ids: bool,
    /// `--trace-config` was given, so `-v` keeps the components it chose.
    trace_set: bool,
    /// Which of the library's components trace, once a trace option or
    /// `-v` sets any (C's `curl_global_trace`, process-wide there).
    pub(crate) components: Option<Components>,
    /// How many `-v` in one word.
    verbosity: u8,
    /// `--no-progress-meter`.
    pub(crate) no_progress: bool,
    /// `--progress-bar`: the bar in place of the meter.
    pub(crate) progress_bar: bool,
    /// `--rate`: the shortest time between the starts of two transfers,
    /// in milliseconds; 0 for none.
    pub(crate) ms_per_transfer: u64,
    /// `--fail-early`: the first transfer to fail ends the rest.
    pub(crate) fail_early: bool,
    /// `--no-styled-output`: header lines to a terminal are written as
    /// they came.
    pub(crate) unstyled: bool,
    /// What `--variable` sets, for `--expand-` options to use.
    pub(crate) variables: crate::vars::Variables,
    /// `--libcurl`: where the C program the transfers amount to is
    /// written, `-` for standard output.
    pub(crate) libcurl: Option<&'a [u8]>,
    /// `--parallel`: the transfers run at once, driven by one multi.
    pub(crate) parallel: bool,
    /// `--parallel-immediate`: a transfer connects at once rather than
    /// wait for a connection that may multiplex.
    pub(crate) parallel_immediate: bool,
    /// `--parallel-max`: how many run at once; none for the default.
    pub(crate) parallel_max: Option<NonZeroU16>,
    /// `--parallel-max-host`: how many connections to one host; none for
    /// no limit.
    pub(crate) parallel_host: Option<NonZeroU16>,
    /// `--test-event`: transfers are driven by the multi's events (the
    /// debug build's).
    #[cfg(feature = "debug-hooks")]
    pub(crate) test_event: bool,
    /// `--test-duphandle`: each serial attempt runs on a copy of its
    /// handle (the debug build's).
    #[cfg(feature = "debug-hooks")]
    pub(crate) test_duphandle: bool,
}

/// A cap `--parallel-max` or `--parallel-max-host` gives: past the
/// largest, the largest; below 1, none, for the default
/// (`MAX_PARALLEL`, `MAX_PARALLEL_HOST`).
fn parallel_cap(given: u64) -> Option<NonZeroU16> {
    NonZeroU16::new(u16::try_from(given).unwrap_or(u16::MAX))
}

/// Where a transfer resumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resume {
    /// At this byte.
    At(u64),
    /// Where the output file ends: `--continue-at -`.
    FromOutput,
}

/// What an HTTP error response makes of the transfer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Fail {
    /// Nothing: it succeeds.
    #[default]
    Off,
    /// `--fail`: the library fails it, and no body is written.
    WithoutBody,
    /// `--fail-with-body`: the body is written, and the tool fails it.
    WithBody,
}

/// Whether an output file that exists is overwritten.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Clobber {
    /// As the output options decide.
    #[default]
    Default,
    /// `--clobber`.
    Always,
    /// `--no-clobber`.
    Never,
}

/// The error the options exclusive of `--continue-at` report.
fn exclusive_with_resume(msgs: &Messages, other: &[u8]) -> ParamError {
    msgs.error(&[b"--continue-at is mutually exclusive with ", other]);
    ParamError::BadUse
}

/// `--range`'s value (`parse_range`): a lone number gets the dash a
/// range needs; any other is taken as given, with a warning for a
/// character that is no digit, dash or comma after a leading `N-`.
fn range(msgs: &Messages, given: &[u8]) -> Result<Vec<u8>, ParamError> {
    let copy = |s: &[u8]| {
        let mut v = Vec::new();
        v.try_extend_from_slice(s)
            .map(|()| v)
            .map_err(|_| ParamError::NoMem)
    };
    let digits = given.iter().take_while(|b| b.is_ascii_digit()).count();
    // The number as `curlx_str_number` reads it: one past what an offset
    // holds is none, and the text is checked from its start.
    let number = (digits > 0)
        .then(|| {
            std::str::from_utf8(&given[..digits])
                .ok()?
                .parse::<i64>()
                .ok()
        })
        .flatten();
    let checked = match number {
        Some(n) => match given[digits..].strip_prefix(b"-") {
            Some(rest) => rest,
            None => {
                msgs.warn(&[
                    b"A specified range MUST include at least one dash (-). Appending one for you",
                ]);
                // As C prints it: without the leading zeros given.
                let mut digits = [0u8; 20];
                let mut at = digits.len();
                let mut n = n;
                loop {
                    at -= 1;
                    digits[at] = b'0' + (n % 10) as u8;
                    n /= 10;
                    if n == 0 {
                        break;
                    }
                }
                let mut text = copy(&digits[at..])?;
                text.try_push(b'-').map_err(|_| ParamError::NoMem)?;
                return Ok(text);
            }
        },
        None => given,
    };
    if checked
        .iter()
        .any(|&b| !b.is_ascii_digit() && b != b'-' && b != b',')
    {
        msgs.warn(&[
            b"Invalid character is found in given range. A specified range MUST have only digits in 'start'-'stop'. The server's response to this request is uncertain.",
        ]);
    }
    if given.is_empty() {
        return Err(ParamError::BlankString);
    }
    copy(given)
}

/// `--local-port`'s `N` or `N-M`, a blank allowed on each side of the
/// dash: the first port and how many are tried (`parse_localport`); none
/// for a first port of 0, which C reads, checks and then sets nothing
/// for, whatever the range (`config->localport` tested before
/// `CURLOPT_LOCALPORT`).
fn local_port(given: &[u8]) -> Result<Option<LocalPorts>, ParamError> {
    let digits = given.iter().take_while(|b| b.is_ascii_digit()).count();
    let (first, rest) = given.split_at(digits);
    let last = if rest.is_empty() {
        None
    } else {
        let rest = rest
            .strip_prefix(b" ")
            .or(rest.strip_prefix(b"\t"))
            .unwrap_or(rest);
        let rest = rest.strip_prefix(b"-").ok_or(ParamError::BadUse)?;
        Some(
            rest.strip_prefix(b" ")
                .or(rest.strip_prefix(b"\t"))
                .unwrap_or(rest),
        )
    };
    let port = |text: &[u8]| match number::unsigned(text) {
        Ok(n) => u16::try_from(n).map_err(|_| ParamError::BadUse),
        Err(_) => Err(ParamError::BadUse),
    };
    let first = port(first)?;
    let last = match last {
        None => first,
        Some(last) => port(last)?,
    };
    // A range that ends before it starts is badly used, the first port
    // 0 or not.
    let span = last.checked_sub(first).ok_or(ParamError::BadUse)?;
    let Some(first) = NonZeroU16::new(first) else {
        return Ok(None);
    };
    // From a first port of 1 at least, the most ports a range can count
    // is 65535.
    Ok(Some(LocalPorts {
        first,
        range: span + 1,
    }))
}

/// `--local-port`'s ports: the first, never 0, and how many from it are
/// tried, 1 to 65535.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalPorts {
    pub(crate) first: NonZeroU16,
    pub(crate) range: u16,
}

/// The error of an etag option on more than one URL.
fn etag_single_url(msgs: &Messages) -> ParamError {
    msgs.error(&[b"The etag options only work on a single URL"]);
    ParamError::BadUse
}

/// What the command line asks for.
#[derive(Debug)]
pub(crate) struct CommandLine<'a> {
    /// Never empty: the last is the one options apply to.
    pub(crate) operations: Vec<Operation<'a>>,
    pub(crate) global: Global<'a>,
    /// The default configuration file was read without a failure.
    pub(crate) read_curlrc: bool,
    /// Options read so far in the current word, as C's `verbose_nopts`:
    /// `-vv` counts twice, `-v -v` once.
    pub(crate) options_in_word: usize,
}

impl<'a> CommandLine<'a> {
    pub(crate) fn new() -> Result<Self, ParamError> {
        let mut operations = Vec::new();
        operations.try_push(Operation::default())?;
        Ok(CommandLine {
            operations,
            global: Global::default(),
            read_curlrc: false,
            options_in_word: 0,
        })
    }

    pub(crate) fn current(&mut self) -> &mut Operation<'a> {
        self.operations
            .last_mut()
            .expect("there is always an operation")
    }

    /// Start the operation after `--next`, whose first node needs a URL
    /// before it.
    pub(crate) fn next_operation(&mut self, msgs: &Messages) -> Result<(), ParamError> {
        if self.current().nodes.first().and_then(|n| n.url).is_none() {
            msgs.error(&[b"missing URL before --next"]);
            return Err(ParamError::BadUse);
        }
        self.operations.try_push(Operation::default())?;
        Ok(())
    }
}

impl From<curl_alloc::OutOfMemory> for ParamError {
    fn from(_: curl_alloc::OutOfMemory) -> Self {
        ParamError::NoMem
    }
}

/// `--time-cond` as given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeCond {
    /// The condition, on the time of the date or of the file.
    Set(TimeCondition),
    /// Neither a date nor a file: no condition, but the time C's tool
    /// sets beside none is the -1 `curl_getdate` failed with, which
    /// `--libcurl` writes.
    Unreadable,
}

/// `--time-cond`'s argument: `+` or nothing for modified since, `-` for
/// not modified since, `=` for the `Last-Modified` header, then a date or
/// a file whose modification time to take (`parse_time_cond`). Neither
/// is a warning, and no condition.
fn time_cond(arg: &[u8], msgs: &Messages) -> TimeCond {
    let (when, rest) = match arg.first() {
        Some(b'-') => (Condition::UnmodifiedSince, &arg[1..]),
        Some(b'=') => (Condition::LastModified, &arg[1..]),
        Some(b'+') => (Condition::ModifiedSince, &arg[1..]),
        _ => (Condition::ModifiedSince, arg),
    };
    // `curl_getdate`, which gives one second before 1970 as 0.
    let time = match curl_core::date::parse(rest) {
        Ok(-1) => Some(0),
        Ok(t) => Some(t),
        Err(_) => match curl_os::fs::with_c_name(rest, curl_os::fs::stat) {
            Ok(status) => Some(status.modified()),
            Err(e) => {
                let why = crate::os_message(&e);
                msgs.warn(&[b"Failed to get filetime: ", why.as_bytes()]);
                None
            }
        },
    };
    let Some(time) = time else {
        msgs.warn(&[
            b"Illegal date format for -z, --time-cond (and not a filename). Disabling time \
              condition. See curl_getdate(3) for valid date syntax.",
        ]);
        return TimeCond::Unreadable;
    };
    TimeCond::Set(TimeCondition { when, time })
}

/// Apply option `spec` with `value` to `line`.
pub(crate) fn apply<'a>(
    line: &mut CommandLine<'a>,
    msgs: &mut Messages,
    spec: &'static Spec,
    value: Value<'a>,
) -> Result<Flow<'a>, ParamError> {
    match spec.opt {
        Opt::Url => {
            let url = value.text();
            if let Some(file) = url.strip_prefix(b"@") {
                return Ok(Flow::Urls(file));
            }
            line.current().add_url(url, false, msgs)?;
        }
        Opt::Output => {
            let file = value.text();
            if file.is_empty() {
                return Err(ParamError::BlankString);
            }
            let op = line.current();
            op.free_node(|n| n.output != Output::Unset)?.output = Output::File(file);
        }
        Opt::OutNull => {
            let op = line.current();
            op.free_node(|n| n.output != Output::Unset)?.output = Output::Null;
        }
        Opt::UploadFile => {
            let file = value.text();
            let upload = if file.is_empty() {
                Upload::Nothing
            } else {
                Upload::File(file)
            };
            let op = line.current();
            op.free_node(|n| n.upload != Upload::Unset)?.upload = upload;
        }
        Opt::EtagSave | Opt::EtagCompare => {
            let op = line.current();
            if op.url_count() > 1 {
                return Err(etag_single_url(msgs));
            }
            let file = Some(value.text()).filter(|f| !f.is_empty());
            let file = file.ok_or(ParamError::BlankString)?;
            if spec.opt == Opt::EtagSave {
                op.etag_save = Some(file);
            } else {
                op.etag_compare = Some(file);
            }
        }
        Opt::ContinueAt => {
            let op = line.current();
            if op.range.is_some() {
                return Err(exclusive_with_resume(msgs, b"--range"));
            }
            if op.remove_on_error {
                return Err(exclusive_with_resume(msgs, b"--remove-on-error"));
            }
            if op.clobber == Clobber::Never {
                return Err(exclusive_with_resume(msgs, b"--no-clobber"));
            }
            op.resume = Some(match value.text() {
                b"-" => Resume::FromOutput,
                at => Resume::At(number::offset(at)?),
            });
        }
        Opt::Range => {
            if line.current().resume.is_some() {
                return Err(exclusive_with_resume(msgs, b"--range"));
            }
            let range = range(msgs, value.text())?;
            line.current().range = Some(range);
        }
        Opt::RemoveOnError => {
            let on = value.toggle();
            let op = line.current();
            if on && op.resume.is_some() {
                return Err(exclusive_with_resume(msgs, b"--remove-on-error"));
            }
            op.remove_on_error = on;
        }
        Opt::Clobber => {
            let on = value.toggle();
            let op = line.current();
            if !on && op.resume.is_some() {
                return Err(exclusive_with_resume(msgs, b"--no-clobber"));
            }
            // `--clobber` differs from the default only for a name the
            // server gives, which `--remote-header-name` asks for.
            op.clobber = if on { Clobber::Always } else { Clobber::Never };
        }
        Opt::Proto => {
            let set = protocols::parse(Protocols::all(), value.text(), msgs)?;
            line.current().protocols = Some(set);
        }
        Opt::ProtoRedir => {
            let set = protocols::parse(Protocols::redirect_default(), value.text(), msgs)?;
            line.current().redirect_protocols = Some(set);
        }
        Opt::ProtoDefault => {
            let name = value.text();
            if name.is_empty() {
                return Err(ParamError::BlankString);
            }
            let protocol = protocols::token(name).ok_or(ParamError::LibcurlUnsupportedProtocol)?;
            line.current().default_protocol = Some(DefaultProtocol {
                protocol,
                given: name,
            });
        }
        Opt::Include | Opt::ShowHeaders => line.current().show_headers = value.toggle(),
        Opt::Xattr => line.current().xattr = value.toggle(),
        Opt::Head => {
            let on = value.toggle();
            let op = line.current();
            op.no_body = on;
            op.show_headers = on;
            let wanted = if on { Method::Head } else { Method::Get };
            op.method
                .choose(wanted, msgs)
                .map_err(|()| ParamError::BadUse)?;
        }
        Opt::Header | Opt::ProxyHeader => {
            let header = value.text();
            let proxy = spec.opt == Opt::ProxyHeader;
            if let Some(name) = header.strip_prefix(b"@") {
                return Ok(Flow::Headers { name, proxy });
            }
            if !header.iter().any(|&b| b == b':' || b == b';') {
                let kind: &[u8] = if proxy { b"proxy" } else { b"HTTP" };
                msgs.warn(&[
                    b"The provided ",
                    kind,
                    b" header '",
                    header,
                    b"' does not look like a header?",
                ]);
            }
            let op = line.current();
            if proxy {
                op.proxy_headers.try_push(header)?;
            } else {
                op.headers.try_push(header)?;
            }
        }
        Opt::Cookie => {
            // A string with `=` is cookies to send, else a file to read.
            let given = value.text();
            let op = line.current();
            if given.contains(&b'=') {
                op.cookies.try_push(given)?;
            } else {
                op.cookie_files.try_push(given)?;
            }
        }
        Opt::Hsts => line.current().hsts = Some(value.text()),
        Opt::AltSvc => line.current().alt_svc = Some(value.text()),
        Opt::CookieJar => {
            let op = line.current();
            op.cookie_jar = None;
            let jar = value.text();
            if jar.is_empty() {
                return Err(ParamError::BlankString);
            }
            op.cookie_jar = Some(jar);
        }
        Opt::JunkSessionCookies => line.current().cookie_session = value.toggle(),
        Opt::Proxy => {
            let op = line.current();
            op.proxy = Some(value.text());
            if !matches!(op.proxy_kind, ProxyType::Https2 | ProxyType::Https3) {
                op.proxy_kind = ProxyType::Http;
            }
        }
        Opt::Proxy10 | Opt::Socks4 | Opt::Socks4a | Opt::Socks5 | Opt::Socks5Hostname => {
            let op = line.current();
            op.proxy = None;
            let proxy = value.text();
            if proxy.is_empty() {
                return Err(ParamError::BlankString);
            }
            op.proxy = Some(proxy);
            op.proxy_kind = match spec.opt {
                Opt::Socks4 => ProxyType::Socks4,
                Opt::Socks4a => ProxyType::Socks4a,
                Opt::Socks5 => ProxyType::Socks5,
                Opt::Socks5Hostname => ProxyType::Socks5Hostname,
                _ => ProxyType::Http10,
            };
        }
        Opt::Noproxy => line.current().noproxy = Some(value.text()),
        Opt::Preproxy => {
            let url = value.text();
            if url.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().preproxy = Some(url);
        }
        Opt::Proxytunnel => line.current().proxytunnel = value.toggle(),
        Opt::HaproxyProtocol => line.current().haproxy_protocol = value.toggle(),
        Opt::HaproxyClientip => {
            let ip = value.text();
            if ip.is_empty() {
                return Err(ParamError::BlankString);
            }
            if curl_core::options::ClientIp::parse(ip).is_err() {
                return Err(ParamError::BadUse);
            }
            line.current().haproxy_clientip = Some(ip);
        }
        Opt::SuppressConnectHeaders => line.current().suppress_connect_headers = value.toggle(),
        Opt::PathAsIs => line.current().path_as_is = value.toggle(),
        Opt::ProxyUser => line.current().proxy_user = Some(Cow::Borrowed(value.text())),
        Opt::ProxyAnyauth => line.current().proxy_anyauth = value.toggle(),
        Opt::ProxyHttp2 => {
            // Refused even to turn off, as C's check has no toggle.
            if !super::parse::claims_proxy_http("HTTP2") {
                return Err(ParamError::LibcurlDoesntSupport);
            }
            line.current().proxy_kind = if value.toggle() {
                ProxyType::Https2
            } else {
                ProxyType::Https
            };
        }
        // A build without the HTTP/3 proxy (`USE_PROXY_HTTP3`) refuses it,
        // and takes its negation as HTTPS.
        Opt::ProxyHttp3 if !super::parse::claims("proxy-HTTP3") => {
            if value.toggle() {
                return Err(ParamError::LibcurlDoesntSupport);
            }
            line.current().proxy_kind = ProxyType::Https;
        }
        Opt::ProxyHttp3 => {
            // Refused even to turn off, as C's check has no toggle.
            if !super::parse::claims_proxy_http("HTTP3") {
                return Err(ParamError::LibcurlDoesntSupport);
            }
            line.current().proxy_kind = if value.toggle() {
                ProxyType::Https3
            } else {
                ProxyType::Https
            };
        }
        Opt::ProxyBasic => line.current().proxy_basic = value.toggle(),
        Opt::ProxyDigest => line.current().proxy_digest = value.toggle(),
        Opt::Socks5Basic => line.current().socks5_basic = value.toggle(),
        Opt::Socks5Gssapi => line.current().socks5_gssapi = value.toggle(),
        Opt::Socks5GssapiNec => line.current().socks5_gssapi_nec = value.toggle(),
        Opt::ProxyNegotiate => {
            // Refused even to turn off, as C's check has no toggle.
            if !super::parse::claims_spnego() {
                return Err(ParamError::LibcurlDoesntSupport);
            }
            line.current().proxy_negotiate = value.toggle();
        }
        Opt::Negotiate => {
            let on = value.toggle();
            if on && !super::parse::claims_spnego() {
                return Err(ParamError::LibcurlDoesntSupport);
            }
            let op = line.current();
            op.auth = if on {
                op.auth | AuthMethods::NEGOTIATE
            } else {
                op.auth & !AuthMethods::NEGOTIATE
            };
        }
        Opt::Delegation => line.current().delegation = delegation(value.text(), msgs),
        Opt::ServiceName | Opt::ProxyServiceName | Opt::Socks5GssapiService => {
            let name = value.text();
            if name.is_empty() {
                return Err(ParamError::BlankString);
            }
            let op = line.current();
            match spec.opt {
                Opt::ServiceName => op.service_name = Some(name),
                _ => op.proxy_service_name = Some(name),
            }
        }
        Opt::Resolve => line.current().resolve.try_push(value.text())?,
        Opt::ConnectTo => line.current().connect_to.try_push(value.text())?,
        Opt::UserAgent => line.current().user_agent = Some(value.text()),
        Opt::User => line.current().user = Some(Cow::Borrowed(value.text())),
        Opt::Anyauth => {
            let op = line.current();
            op.auth = AuthMethods::ANY;
            op.no_ntlm = false;
        }
        Opt::Insecure => line.current().tls.insecure = value.toggle(),
        Opt::ProxyInsecure => line.current().tls.proxy_insecure = value.toggle(),
        Opt::ProxyCaNative => line.current().tls.proxy.native_ca = value.toggle(),
        Opt::ProxySslAllowBeast => line.current().tls.proxy.allow_beast = value.toggle(),
        Opt::ProxySslAutoClientCert => {
            line.current().tls.proxy.auto_client_cert = value.toggle();
        }
        Opt::ProxyTlsv1 => line.current().tls.proxy.tlsv1 = true,
        Opt::ProxyCacert => {
            let file = value.text();
            existing_file(file, b"proxy-cacert", msgs)?;
            line.current().tls.proxy.cacert = Some(non_blank(file)?);
        }
        Opt::ProxyCapath => line.current().tls.proxy.capath = Some(non_blank(value.text())?),
        Opt::ProxyCrlfile => {
            let file = value.text();
            existing_file(file, b"proxy-crlfile", msgs)?;
            line.current().tls.proxy.crlfile = Some(non_blank(file)?);
        }
        Opt::ProxyCert => {
            let (cert, pass) = super::cert::split(value.text())?;
            let proxy = &mut line.current().tls.proxy;
            proxy.cert = cert;
            if pass.is_some() {
                proxy.key_password = pass;
            }
        }
        Opt::ProxyCertType => line.current().tls.proxy.cert_type = Some(non_blank(value.text())?),
        // A blank key and password are taken (`ALLOW_BLANK`).
        Opt::ProxyKey => line.current().tls.proxy.key = Some(value.text()),
        Opt::ProxyKeyType => line.current().tls.proxy.key_type = Some(non_blank(value.text())?),
        Opt::ProxyPass => line.current().tls.proxy.key_password = Some(value.text()),
        Opt::ProxyPinnedpubkey => {
            line.current().tls.proxy.pinned_key = Some(non_blank(value.text())?);
        }
        Opt::ProxyCiphers => line.current().tls.proxy.ciphers = Some(non_blank(value.text())?),
        Opt::ProxyTls13Ciphers => {
            line.current().tls.proxy.tls13_ciphers = Some(non_blank(value.text())?);
        }
        Opt::CaNative => line.current().tls.native_ca = value.toggle(),
        Opt::SslAllowBeast => line.current().tls.allow_beast = value.toggle(),
        Opt::TlsEarlydata => line.current().tls.earlydata = value.toggle(),
        Opt::CertStatus => line.current().tls.cert_status = value.toggle(),
        Opt::Sessionid => line.current().tls.no_sessionid = !value.toggle(),
        Opt::SslNoRevoke => line.current().tls.no_revoke = value.toggle(),
        Opt::SslRevokeBestEffort => line.current().tls.revoke_best_effort = value.toggle(),
        Opt::SslAutoClientCert => line.current().tls.auto_client_cert = value.toggle(),
        Opt::Alpn => line.current().tls.no_alpn = !value.toggle(),
        Opt::Cacert => {
            let file = value.text();
            existing_file(file, b"cacert", msgs)?;
            line.current().tls.cacert = Some(Cow::Borrowed(non_blank(file)?));
        }
        Opt::Crlfile => {
            let file = value.text();
            existing_file(file, b"crlfile", msgs)?;
            line.current().tls.crlfile = Some(non_blank(file)?);
        }
        Opt::Pinnedpubkey => line.current().tls.pinned_key = Some(non_blank(value.text())?),
        Opt::Cert => {
            let (cert, pass) = super::cert::split(value.text())?;
            let tls = &mut line.current().tls;
            tls.cert = cert;
            if pass.is_some() {
                tls.key_password = pass;
            }
        }
        Opt::CertType => line.current().tls.cert_type = Some(non_blank(value.text())?),
        Opt::Key => line.current().tls.key = Some(non_blank(value.text())?),
        Opt::KeyType => line.current().tls.key_type = Some(non_blank(value.text())?),
        Opt::Pass => line.current().tls.key_password = Some(non_blank(value.text())?),
        Opt::Engine => {
            let engine = non_blank(value.text())?;
            line.current().tls.engine = Some(engine);
            if engine == b"list" {
                return Ok(Flow::Request(Request::Engines));
            }
        }
        Opt::Capath => line.current().tls.capath = Some(Cow::Borrowed(non_blank(value.text())?)),
        Opt::Ciphers => line.current().tls.ciphers = Some(non_blank(value.text())?),
        Opt::Tls13Ciphers => line.current().tls.tls13_ciphers = Some(non_blank(value.text())?),
        Opt::Curves => line.current().tls.curves = Some(non_blank(value.text())?),
        Opt::SignatureAlgorithms => line.current().tls.sigalgs = Some(non_blank(value.text())?),
        Opt::Tlsv1 | Opt::Tlsv10 => tls_min(line.current(), msgs, 1)?,
        Opt::Tlsv11 => tls_min(line.current(), msgs, 2)?,
        Opt::Tlsv12 => tls_min(line.current(), msgs, 3)?,
        Opt::Tlsv13 => tls_min(line.current(), msgs, 4)?,
        Opt::TlsMax => {
            // `str2tls_max`.
            let max = match value.text() {
                b"default" => 0,
                b"1.0" => 1,
                b"1.1" => 2,
                b"1.2" => 3,
                b"1.3" => 4,
                _ => return Err(ParamError::BadUse),
            };
            let tls = &mut line.current().tls;
            tls.version_max = max;
            // `default` sets no maximum, so no minimum is above it.
            if max != 0 && max < tls.version {
                msgs.error(&[b"--tls-max set lower than minimum accepted version"]);
                return Err(ParamError::BadUse);
            }
        }
        Opt::Netrc => line.current().netrc = value.toggle(),
        Opt::Ssl | Opt::FtpSsl => {
            let on = value.toggle();
            line.current().ssl = on;
            if on {
                msgs.warn(&[
                    b"--",
                    spec.long.as_bytes(),
                    b" is an insecure option, consider --ssl-reqd instead",
                ]);
            }
            if on && line.current().ssl_control {
                line.current().ssl_control = false;
                msgs.warn(&[b"--", spec.long.as_bytes(), b" overrides --ftp-ssl-control"]);
            }
        }
        Opt::FtpSslControl => {
            let on = value.toggle();
            line.current().ssl_control = on;
            if on && line.current().ssl {
                line.current().ssl = false;
                msgs.warn(&[b"--", spec.long.as_bytes(), b" overrides --ssl"]);
            }
        }
        Opt::Quote => {
            // `parse_quote`.
            let text = value.text();
            let op = line.current();
            match text.first() {
                Some(b'-') => op.postquote.try_push(&text[1..])?,
                Some(b'+') => op.prequote.try_push(&text[1..])?,
                _ => op.quote.try_push(text)?,
            }
        }
        Opt::Append => line.current().append = value.toggle(),
        Opt::UseAscii => line.current().use_ascii = value.toggle(),
        Opt::FtpPort => line.current().ftp_port = Some(non_blank(value.text())?),
        Opt::FtpPasv => line.current().ftp_port = None,
        Opt::DisableEpsv => line.current().disable_epsv = value.toggle(),
        Opt::Epsv => line.current().disable_epsv = !value.toggle(),
        Opt::DisableEprt => line.current().disable_eprt = value.toggle(),
        Opt::Eprt => line.current().disable_eprt = !value.toggle(),
        Opt::FtpSslCcc => {
            let op = line.current();
            op.ftp_ssl_ccc = value.toggle();
            if op.ftp_ssl_ccc_mode == 0 {
                op.ftp_ssl_ccc_mode = 1;
            }
        }
        Opt::FtpSslCccMode => {
            // `ftpcccmethod`.
            let text = value.text();
            let mode = if text.eq_ignore_ascii_case(b"passive") {
                1
            } else if text.eq_ignore_ascii_case(b"active") {
                2
            } else {
                msgs.warn(&[b"unrecognized ftp CCC method '", text, b"', using default"]);
                1
            };
            let op = line.current();
            op.ftp_ssl_ccc = true;
            op.ftp_ssl_ccc_mode = mode;
        }
        Opt::FtpAccount => line.current().ftp_account = Some(non_blank(value.text())?),
        Opt::FtpAlternativeToUser => {
            line.current().ftp_alternative_to_user = Some(non_blank(value.text())?);
        }
        Opt::FtpSkipPasvIp => line.current().ftp_no_skip_ip = !value.toggle(),
        Opt::FtpMethod => {
            // `ftpfilemethod`.
            let text = value.text();
            line.current().ftp_method = if text.eq_ignore_ascii_case(b"singlecwd") {
                3
            } else if text.eq_ignore_ascii_case(b"nocwd") {
                2
            } else if text.eq_ignore_ascii_case(b"multicwd") {
                1
            } else {
                msgs.warn(&[b"unrecognized ftp file method '", text, b"', using default"]);
                1
            };
        }
        Opt::FtpPret => line.current().ftp_pret = value.toggle(),
        Opt::FtpCreateDirs => line.current().ftp_create_dirs = value.toggle(),
        Opt::SslReqd | Opt::FtpSslReqd => line.current().ssl_reqd = value.toggle(),
        Opt::LoginOptions => line.current().login_options = Some(value.text()),
        Opt::SaslAuthzid => {
            let text = value.text();
            if text.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().sasl_authzid = Some(text);
        }
        Opt::SaslIr => line.current().sasl_ir = value.toggle(),
        Opt::MailFrom | Opt::MailAuth => {
            let text = value.text();
            if text.is_empty() {
                return Err(ParamError::BlankString);
            }
            let op = line.current();
            match spec.opt {
                Opt::MailFrom => op.mail_from = Some(text),
                _ => op.mail_auth = Some(text),
            }
        }
        Opt::MailRcpt => line.current().mail_rcpt.try_push(value.text())?,
        Opt::TelnetOption => line.current().telnet_options.try_push(value.text())?,
        Opt::TftpBlksize => line.current().tftp_blksize = value.number(),
        Opt::TftpNoOptions => line.current().tftp_no_options = value.toggle(),
        Opt::MailRcptAllowfails => line.current().mail_rcpt_allowfails = value.toggle(),
        Opt::UploadFlags => {
            let op = line.current();
            op.upload_flags = upload_flags(op.upload_flags, value.text())?;
        }
        Opt::ListOnly => line.current().list_only = value.toggle(),
        Opt::NetrcOptional => line.current().netrc_optional = value.toggle(),
        Opt::NetrcFile => {
            let file = value.text();
            existing_file(file, b"netrc-file", msgs)?;
            line.current().netrc_file = Some(file);
        }
        Opt::Oauth2Bearer => {
            let text = value.text();
            if text.is_empty() {
                return Err(ParamError::BlankString);
            }
            let op = line.current();
            op.bearer = Some(text);
            op.auth = op.auth | AuthMethods::BEARER;
        }
        Opt::AwsSigv4 => {
            let op = line.current();
            op.auth = op.auth | AuthMethods::AWS_SIGV4;
            op.aws_sigv4 = Some(value.text());
        }
        Opt::HttpsigAlgorithm | Opt::HttpsigKey | Opt::HttpsigKeyid | Opt::HttpsigHeaders => {
            let op = line.current();
            let given = &mut op.httpsig;
            let field = match spec.opt {
                Opt::HttpsigAlgorithm => {
                    // As C's tool, whatever the transfer's protocol.
                    op.auth = op.auth | AuthMethods::HTTPSIG;
                    &mut given.algorithm
                }
                Opt::HttpsigKey => &mut given.key,
                Opt::HttpsigKeyid => &mut given.key_id,
                _ => &mut given.components,
            };
            *field = None;
            let text = value.text();
            if text.is_empty() {
                return Err(ParamError::BlankString);
            }
            *field = Some(text);
        }
        Opt::Basic => {
            let op = line.current();
            op.auth = if value.toggle() {
                op.auth | AuthMethods::BASIC
            } else {
                op.auth & !AuthMethods::BASIC
            };
        }
        Opt::Digest => {
            let op = line.current();
            op.auth = if value.toggle() {
                op.auth | AuthMethods::DIGEST
            } else {
                op.auth & !AuthMethods::DIGEST
            };
        }
        Opt::OutputDir => {
            let text = value.text();
            if text.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().output_dir = Some(text);
        }
        Opt::Request => {
            let text = value.text();
            if text.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().custom_request = Some(text);
        }
        Opt::Referer => {
            let text = value.text();
            let op = line.current();
            let given = match text.strip_suffix(b";auto") {
                Some(given) => {
                    op.auto_referer = true;
                    given
                }
                None => {
                    op.auto_referer = false;
                    text
                }
            };
            op.referer = (!given.is_empty()).then_some(given);
        }
        Opt::Http10
        | Opt::Http11
        | Opt::Http2
        | Opt::Http2PriorKnowledge
        | Opt::Http3
        | Opt::Http3Only => {
            let version = match spec.opt {
                Opt::Http10 => HttpVersion::Http10,
                Opt::Http11 => HttpVersion::Http11,
                Opt::Http2 => HttpVersion::Http2,
                Opt::Http3 => HttpVersion::Http3,
                Opt::Http3Only => HttpVersion::Http3Only,
                _ => HttpVersion::Http2Prior,
            };
            let op = line.current();
            if op.http_version.is_some_and(|v| v != version) {
                msgs.warn(&[b"Overrides previous HTTP version option"]);
            }
            op.http_version = Some(version);
        }
        Opt::Http09 => line.current().http09 = value.toggle(),
        Opt::DumpHeader => {
            let file = value.text();
            if file.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().dump_header = Some(file);
        }
        Opt::Raw => line.current().raw = value.toggle(),
        Opt::Compressed => line.current().compressed = value.toggle(),
        Opt::TrEncoding => line.current().tr_encoding = value.toggle(),
        Opt::TimeCond => line.current().time_cond = Some(time_cond(value.text(), msgs)),
        Opt::HappyEyeballsTimeoutMs => line.current().happy_eyeballs_ms = Some(value.number()),
        Opt::TcpNodelay => line.current().nagle = !value.toggle(),
        Opt::TcpFastopen => line.current().tcp_fastopen = value.toggle(),
        Opt::Mptcp => line.current().mptcp = value.toggle(),
        Opt::UnixSocket | Opt::AbstractUnixSocket => {
            let path = value.text();
            if path.is_empty() {
                return Err(ParamError::BlankString);
            }
            let op = line.current();
            op.unix_socket = Some(path);
            op.abstract_unix_socket = spec.opt == Opt::AbstractUnixSocket;
        }
        Opt::Interface => {
            let name = value.text();
            if name.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().interface = Some(name);
        }
        Opt::LocalPort => {
            line.current().local_ports = local_port(value.text())?;
        }
        Opt::Keepalive => line.current().no_keepalive = !value.toggle(),
        Opt::KeepaliveTime => line.current().keepalive_time = value.number(),
        Opt::KeepaliveCnt => line.current().keepalive_cnt = value.number(),
        Opt::VlanPriority => {
            let n = u8::try_from(value.number()).ok().filter(|&n| n <= 7);
            line.current().vlan_priority = n.ok_or(ParamError::NumberTooLarge)?;
        }
        Opt::IpTos => line.current().ip_tos = type_of_service(value.text())?,
        Opt::Ipv4 => line.current().ip_version = Some(IpVersion::V4),
        Opt::Ipv6 => line.current().ip_version = Some(IpVersion::V6),
        Opt::IgnoreContentLength => line.current().ignore_content_length = value.toggle(),
        Opt::MaxFilesize => line.current().max_filesize = number::size(value.text())?,
        Opt::LimitRate => line.current().limit_rate = number::size(value.text())?,
        Opt::MaxTime => line.current().timeout_ms = value.millis(),
        Opt::ConnectTimeout => line.current().connect_timeout_ms = value.millis(),
        Opt::Expect100Timeout => line.current().expect100_timeout_ms = value.millis(),
        Opt::Retry => line.current().retry = value.number(),
        // As C keeps it, in 32 bits.
        Opt::RetryDelay => line.current().retry_delay_ms = value.millis().min(i32::MAX as u64),
        Opt::RetryMaxTime => line.current().retry_max_time_ms = value.millis(),
        Opt::RetryAllErrors => line.current().retry_all_errors = value.toggle(),
        Opt::RetryConnrefused => line.current().retry_connrefused = value.toggle(),
        Opt::DisallowUsernameInUrl => line.current().disallow_username = value.toggle(),
        // Each fills the other in when not given (`opt_unum`).
        Opt::SpeedLimit => {
            let op = line.current();
            op.low_speed_limit = value.number();
            if op.low_speed_time == 0 {
                op.low_speed_time = 30;
            }
        }
        Opt::SpeedTime => {
            let op = line.current();
            op.low_speed_time = value.number();
            if op.low_speed_limit == 0 {
                op.low_speed_limit = 1;
            }
        }
        Opt::CreateFileMode => {
            let mode = number::octal(value.text(), 0o777)?;
            line.current().create_file_mode = u16::try_from(mode).expect("at most 0o777");
        }
        Opt::Location | Opt::LocationTrusted => {
            let on = value.toggle();
            let op = line.current();
            if spec.opt == Opt::LocationTrusted {
                op.unrestricted_auth = on;
            }
            if op.follow == Follow::ObeyCode {
                msgs.warn(&[b"--location overrides --follow"]);
            }
            op.follow = if on { Follow::All } else { Follow::No };
        }
        Opt::Follow => {
            let on = value.toggle();
            let op = line.current();
            if op.follow == Follow::All {
                msgs.warn(&[b"--follow overrides --location"]);
            }
            op.follow = if on { Follow::ObeyCode } else { Follow::No };
        }
        Opt::Post301 => line.current().post_redirect.post301 = value.toggle(),
        Opt::Post302 => line.current().post_redirect.post302 = value.toggle(),
        Opt::Post303 => line.current().post_redirect.post303 = value.toggle(),
        Opt::MaxRedirs => {
            let n = number::signed(value.text())?;
            if n < -1 {
                return Err(ParamError::BadNumeric);
            }
            line.current().max_redirs = Some(n);
        }
        Opt::Globoff => line.current().globoff = value.toggle(),
        Opt::Get => line.current().get = value.toggle(),
        Opt::IpfsGateway => {
            let gateway = value.text();
            if gateway.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().ipfs_gateway = Some(gateway);
        }
        Opt::RequestTarget => {
            let target = value.text();
            if target.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.current().request_target = Some(target);
        }
        Opt::UrlQuery => {
            // `+` takes the rest as it is; anything else is encoded as
            // `--data-urlencode` encodes (`url_query`).
            let text = value.text();
            let query = match text.strip_prefix(b"+") {
                Some(raw) => {
                    let mut query = Vec::new();
                    query.try_extend_from_slice(raw)?;
                    query
                }
                None => url_encoded(text, msgs)?,
            };
            match &mut line.current().url_query {
                // C joins them in a buffer of at most 100000 bytes, its
                // terminating zero counted (`MAX_QUERY_LEN`).
                Some(joined) if joined.len() + 1 + query.len() >= MAX_QUERY_LEN => {
                    return Err(ParamError::NoMem);
                }
                Some(joined) => {
                    joined.try_push(b'&')?;
                    joined.try_extend_from_slice(&query)?;
                }
                none => *none = Some(query),
            }
        }
        Opt::Fail | Opt::FailWithBody => {
            let (this, other, deselects) = if spec.opt == Opt::Fail {
                (
                    Fail::WithoutBody,
                    Fail::WithBody,
                    &b"--fail deselects --fail-with-body here"[..],
                )
            } else {
                (
                    Fail::WithBody,
                    Fail::WithoutBody,
                    &b"--fail-with-body deselects --fail here"[..],
                )
            };
            let on = value.toggle();
            let op = line.current();
            if on && op.fail == other {
                msgs.warn(&[deselects]);
            }
            op.fail = if on { this } else { Fail::Off };
        }
        Opt::Buffer => line.current().no_buffer = !value.toggle(),
        Opt::Form | Opt::FormString => {
            // "form data" simulation: the parts are read now, the tree made
            // for each transfer.
            let op = line.current();
            let form = op.form.get_or_insert_with(crate::form::Form::default);
            if form
                .add(value.text(), spec.opt == Opt::FormString, msgs)
                .is_err()
            {
                return Err(ParamError::BadUse);
            }
            op.method
                .choose(Method::Mime, msgs)
                .map_err(|()| ParamError::BadUse)?;
        }
        Opt::FormEscape => line.current().form_escape = value.toggle(),
        Opt::Stderr => crate::output::redirect_stderr(value.text(), msgs),
        Opt::SslSessions => {
            let file = value.text();
            if file.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.global.ssl_sessions = Some(file);
        }
        Opt::Data
        | Opt::DataAscii
        | Opt::DataBinary
        | Opt::DataRaw
        | Opt::DataUrlencode
        | Opt::Json => {
            let data = data(spec.opt, value.text(), msgs)?;
            let op = line.current();
            op.json |= spec.opt == Opt::Json;
            let post = op.post.get_or_insert_with(Vec::new);
            // `--json` adds no separator.
            if !post.is_empty() && spec.opt != Opt::Json {
                post.try_push(b'&')?;
            }
            post.try_extend_from_slice(&data)?;
        }
        // `--no-remote-name` sets an output only to undo
        // `--remote-name-all` (`parse_remote_name`).
        Opt::RemoteName => {
            let on = value.toggle();
            let op = line.current();
            if on || op.remote_name_all {
                let output = if on { Output::Remote } else { Output::Stdout };
                op.free_node(|n| n.output != Output::Unset)?.output = output;
            }
        }
        Opt::RemoteNameAll => line.current().remote_name_all = value.toggle(),
        Opt::RemoteTime => line.current().remote_time = value.toggle(),
        Opt::Crlf => line.current().crlf = value.toggle(),
        Opt::SkipExisting => line.current().skip_existing = value.toggle(),
        Opt::CreateDirs => line.current().create_dirs = value.toggle(),
        Opt::Config => return Ok(Flow::Config(value.text())),
        // The name comes from the origin's headers, not a proxy's: the
        // tunnel's response is kept from the header callback, and
        // `--no-remote-header-name` lets it through again.
        Opt::RemoteHeaderName => {
            let on = value.toggle();
            let op = line.current();
            op.remote_header_name = on;
            op.suppress_connect_headers = on;
        }
        Opt::WriteOut => {
            let format = match value.text().strip_prefix(b"@") {
                // A file's text, or standard input's, with no line ends
                // (`parse_writeout`, `file2string`).
                Some(name) => {
                    let shown = if name == b"-" { &b"<stdin>"[..] } else { name };
                    match write_out::Format::read(name) {
                        Ok(format) if format.bytes().is_empty() => {
                            msgs.warn(&[b"Failed to read ", shown]);
                            None
                        }
                        Ok(format) => Some(format),
                        Err(crate::slurp::ReadFailed::OutOfMemory) => {
                            return Err(ParamError::NoMem);
                        }
                        Err(crate::slurp::ReadFailed::Open) => {
                            msgs.error(&[b"Failed to open ", shown]);
                            return Err(ParamError::ReadError);
                        }
                        Err(crate::slurp::ReadFailed::Read) => return Err(ParamError::ReadError),
                    }
                }
                None => Some(write_out::Format::Given(value.text())),
            };
            line.current().write_out = format;
        }
        Opt::ProgressMeter => line.global.no_progress = !value.toggle(),
        Opt::ProgressBar => line.global.progress_bar = value.toggle(),
        Opt::StyledOutput => line.global.unstyled = !value.toggle(),
        Opt::FailEarly => line.global.fail_early = value.toggle(),
        Opt::Variable => {
            // Noted as C notes: if a trace was asked for before.
            msgs.tracing = line.global.trace != Trace::None;
            line.global.variables.set(value.text(), msgs)?;
        }
        Opt::Rate => {
            line.global.ms_per_transfer = number::rate(value.text(), &mut |m| msgs.error(&[m]))?;
        }
        Opt::Verbose => verbose(line, msgs, value.toggle())?,
        Opt::Trace | Opt::TraceAscii => {
            let file = value.text();
            if file.is_empty() {
                return Err(ParamError::BlankString);
            }
            let (trace, warning): (_, &[u8]) = if spec.opt == Opt::Trace {
                (
                    Trace::Binary,
                    b"--trace overrides an earlier trace/verbose option",
                )
            } else {
                (
                    Trace::Ascii,
                    b"--trace-ascii overrides an earlier trace/verbose option",
                )
            };
            let g = &mut line.global;
            g.trace_dump = Some(file);
            if g.trace != Trace::None && g.trace != trace {
                msgs.warn(&[warning]);
            }
            g.trace = trace;
        }
        Opt::TraceTime => line.global.trace_time = value.toggle(),
        Opt::TraceIds => line.global.trace_ids = value.toggle(),
        Opt::TraceConfig => {
            line.global.trace_set = true;
            line.global.trace_config(value.text())?;
        }
        Opt::Next => return Ok(Flow::NextOperation),
        Opt::Silent => msgs.silent = value.toggle(),
        Opt::ShowError => msgs.show_error = value.toggle(),
        // `--no-version` and `--no-manual` do nothing.
        Opt::Version if value.toggle() => return Ok(Flow::Request(Request::Version)),
        Opt::Manual if value.toggle() => return Ok(Flow::Request(Request::Manual)),
        Opt::Version | Opt::Manual => {}
        // Only `-hcategory` gets here, which C ignores.
        Opt::Help => {}
        Opt::DumpCaEmbed => return Ok(Flow::Request(Request::CaEmbed)),
        // Only meaningful first, where reading the configuration file
        // already took it into account.
        Opt::Disable => {}
        // Deprecated: the parser warns of them and applies nothing.
        Opt::EgdFile
        | Opt::Krb
        | Opt::Krb4
        | Opt::Metalink
        | Opt::Npn
        | Opt::NtlmWb
        | Opt::ProxyTlsauthtype
        | Opt::ProxyTlspassword
        | Opt::ProxyTlsuser
        | Opt::RandomFile
        | Opt::Sslv2
        | Opt::Sslv3
        | Opt::Tlsauthtype
        | Opt::Tlspassword
        | Opt::Tlsuser => unreachable!("a deprecated option is not applied"),
        #[cfg(feature = "debug-hooks")]
        Opt::TestDuphandle => line.global.test_duphandle = value.toggle(),
        #[cfg(feature = "debug-hooks")]
        Opt::TestEvent => line.global.test_event = value.toggle(),
        Opt::Parallel => line.global.parallel = value.toggle(),
        Opt::ParallelImmediate => line.global.parallel_immediate = value.toggle(),
        Opt::ParallelMax => line.global.parallel_max = parallel_cap(value.number()),
        Opt::ParallelHost => line.global.parallel_host = parallel_cap(value.number()),
        Opt::Libcurl => {
            let file = value.text();
            if file.is_empty() {
                return Err(ParamError::BlankString);
            }
            line.global.libcurl = Some(file);
        }
        Opt::CompressedSsh => line.current().ssh_compression = value.toggle(),
        Opt::Pubkey => line.current().pubkey = Some(non_blank(value.text())?),
        Opt::Hostpubmd5 => {
            let md5 = non_blank(value.text())?;
            if md5.len() != 32 {
                return Err(ParamError::BadUse);
            }
            line.current().hostpubmd5 = Some(md5);
        }
        Opt::Hostpubsha256 => line.current().hostpubsha256 = Some(non_blank(value.text())?),
        Opt::Knownhosts => {
            let file = value.text();
            existing_file(file, b"knownhosts", msgs)?;
            line.current().knownhosts = Some(file);
        }
        // These need c-ares, which a build with the threaded resolver does
        // not use.
        Opt::DnsInterface | Opt::DnsIpv4Addr | Opt::DnsIpv6Addr | Opt::DnsServers
            if cfg!(feature = "threaded-resolver") =>
        {
            return Err(ParamError::LibcurlDoesntSupport);
        }
        Opt::DnsInterface => line.current().tls.dns_interface = Some(value.text()),
        Opt::DnsIpv4Addr => line.current().tls.dns_ipv4 = Some(value.text()),
        Opt::DnsIpv6Addr => line.current().tls.dns_ipv6 = Some(value.text()),
        Opt::DnsServers => line.current().tls.dns_servers = Some(value.text()),
        Opt::DohCertStatus => line.current().tls.doh_cert_status = value.toggle(),
        Opt::DohInsecure => line.current().tls.doh_insecure = value.toggle(),
        // A blank one makes it none again.
        Opt::DohUrl => {
            let url = value.text();
            line.current().tls.doh_url = (!url.is_empty()).then_some(url);
        }
        // NTLM is never built (SCOPE.md): refused as by a C build without
        // it, `--proxy-ntlm` even to turn off, as C's check has no toggle;
        // `--no-ntlm` takes it out of what `--anyauth` asked for.
        Opt::ProxyNtlm => return Err(ParamError::LibcurlDoesntSupport),
        Opt::Ntlm if value.toggle() => return Err(ParamError::LibcurlDoesntSupport),
        Opt::Ntlm => line.current().no_ntlm = true,
        Opt::Ech => ech(line.current(), value.text(), msgs)?,
        // Kept a boolean, so `--no-false-start` is taken too, and warned
        // of either way (`opt_depr` from `opt_bool`).
        Opt::FalseStart => super::parse::deprecated(msgs, spec),
    }
    Ok(Flow::Continue)
}

/// `--upload-flags`' argument applied to `flags`: names separated by
/// commas, each set, or cleared after a `-`; any other name fails the
/// option (`parse_upload_flags`).
fn upload_flags(
    mut flags: curl_core::options::UploadFlags,
    text: &[u8],
) -> Result<curl_core::options::UploadFlags, ParamError> {
    use curl_core::options::UploadFlags;
    const NAMES: [(&[u8], UploadFlags); 5] = [
        (b"answered", UploadFlags::ANSWERED),
        (b"deleted", UploadFlags::DELETED),
        (b"draft", UploadFlags::DRAFT),
        (b"flagged", UploadFlags::FLAGGED),
        (b"seen", UploadFlags::SEEN),
    ];
    for name in text.split(|&b| b == b',') {
        let (negate, name) = match name.strip_prefix(b"-") {
            Some(name) => (true, name),
            None => (false, name),
        };
        let Some(&(_, flag)) = NAMES.iter().find(|(n, _)| *n == name) else {
            return Err(ParamError::OptionUnknown);
        };
        flags = if negate {
            flags.without(flag)
        } else {
            flags.or(flag)
        };
    }
    Ok(flags)
}

/// `--delegation`'s argument, in any case; anything else is warned of
/// and none (`delegation`).
fn delegation(text: &[u8], msgs: &Messages) -> Delegation {
    if text.eq_ignore_ascii_case(b"none") {
        Delegation::default()
    } else if text.eq_ignore_ascii_case(b"policy") {
        Delegation {
            by_policy: true,
            always: false,
        }
    } else if text.eq_ignore_ascii_case(b"always") {
        Delegation {
            by_policy: false,
            always: true,
        }
    } else {
        msgs.warn(&[b"unrecognized delegation method '", text, b"', using none"]);
        Delegation::default()
    }
}

/// `file` exists, as the option `name` needs (`existingfile`).
fn existing_file(file: &[u8], name: &[u8], msgs: &Messages) -> Result<(), ParamError> {
    if curl_os::fs::with_c_name(file, curl_os::fs::stat).is_err() {
        msgs.error(&[
            b"The file '",
            file,
            b"' provided to --",
            name,
            b" does not exist",
        ]);
        return Err(ParamError::BadUse);
    }
    Ok(())
}

/// `text`, which a blank does not give (`getstr`'s `DENY_BLANK`).
/// `--ech`'s argument `arg` kept as the word it is (`parse_ech`): `pn:`
/// and a name, `ecl:` and an ECHConfigList or `@` and the file it is in
/// (`-` for standard input), its text read with no line ends, or else a
/// mode. The prefixes are found in any case, and the library reads the
/// word as it reads `CURLOPT_ECH`'s. Refused where the library has no
/// ECH.
fn ech<'a>(op: &mut Operation<'a>, arg: &'a [u8], msgs: &Messages) -> Result<(), ParamError> {
    if !super::parse::claims("ECH") {
        return Err(ParamError::LibcurlDoesntSupport);
    }
    let prefixed = |prefix: &[u8]| {
        arg.len() > prefix.len() + 1 && arg[..prefix.len()].eq_ignore_ascii_case(prefix)
    };
    if prefixed(b"pn:") {
        op.tls.ech_public = Some(non_blank(arg)?);
    } else if prefixed(b"ecl:") {
        let Some(name) = arg[4..].strip_prefix(b"@") else {
            op.tls.ech_config = Some(Cow::Borrowed(non_blank(arg)?));
            return Ok(());
        };
        let text = match crate::slurp::read(name, As::Text, curl_os::text::Mode::TEXT) {
            Ok(text) => text,
            Err(crate::slurp::ReadFailed::Open) => {
                msgs.warn(&[
                    b"Could not read file \"",
                    name,
                    b"\" specified for \"--ech ecl:\" option",
                ]);
                return Err(ParamError::BadUse);
            }
            Err(crate::slurp::ReadFailed::Read) => return Err(ParamError::ReadError),
            Err(crate::slurp::ReadFailed::OutOfMemory) => return Err(ParamError::NoMem),
        };
        let mut word = Vec::new();
        word.try_extend_from_slice(b"ecl:")?;
        word.try_extend_from_slice(&text)?;
        op.tls.ech_config = Some(Cow::Owned(word));
    } else {
        op.tls.ech = Some(non_blank(arg)?);
    }
    Ok(())
}

fn non_blank(text: &[u8]) -> Result<&[u8], ParamError> {
    if text.is_empty() {
        Err(ParamError::BlankString)
    } else {
        Ok(text)
    }
}

/// `--tlsv1.x` (`opt_sslver`): no newer than `--tls-max`.
fn tls_min(op: &mut Operation<'_>, msgs: &Messages, version: u8) -> Result<(), ParamError> {
    if op.tls.version_max != 0 && op.tls.version_max < version {
        msgs.error(&[b"Minimum TLS version set higher than max"]);
        return Err(ParamError::BadUse);
    }
    op.tls.version = version;
    Ok(())
}

/// The names `--ip-tos` takes for its values (`tos_entries`), in
/// `strcmp` order.
const TYPES_OF_SERVICE: &[(&[u8], u8)] = &[
    (b"AF11", 0x28),
    (b"AF12", 0x30),
    (b"AF13", 0x38),
    (b"AF21", 0x48),
    (b"AF22", 0x50),
    (b"AF23", 0x58),
    (b"AF31", 0x68),
    (b"AF32", 0x70),
    (b"AF33", 0x78),
    (b"AF41", 0x88),
    (b"AF42", 0x90),
    (b"AF43", 0x98),
    (b"CE", 0x03),
    (b"CS0", 0x00),
    (b"CS1", 0x20),
    (b"CS2", 0x40),
    (b"CS3", 0x60),
    (b"CS4", 0x80),
    (b"CS5", 0xa0),
    (b"CS6", 0xc0),
    (b"CS7", 0xe0),
    (b"ECT0", 0x02),
    (b"ECT1", 0x01),
    (b"EF", 0xb8),
    (b"LE", 0x04),
    (b"LOWCOST", 0x02),
    (b"LOWDELAY", 0x10),
    (b"MINCOST", 0x02),
    (b"RELIABILITY", 0x04),
    (b"THROUGHPUT", 0x08),
];

/// `--ip-tos`'s value: a name, as written, or a number up to 255.
fn type_of_service(given: &[u8]) -> Result<u8, ParamError> {
    if let Ok(i) = TYPES_OF_SERVICE.binary_search_by(|(name, _)| name.cmp(&given)) {
        return Ok(TYPES_OF_SERVICE[i].1);
    }
    u8::try_from(number::unsigned(given)?).map_err(|_| ParamError::NumberTooLarge)
}

/// `--verbose`, which counts: `-vv` in one word is more than `-v`, while
/// `-v -v` is `-v` (`parse_verbose`). Each `v` past the first turns on
/// more of the library's components.
fn verbose(line: &mut CommandLine<'_>, msgs: &Messages, on: bool) -> Result<(), ParamError> {
    let first_in_word = line.options_in_word == 0;
    let g = &mut line.global;
    if !on {
        g.verbosity = 0;
        g.trace_config(b"-all")?;
        g.trace = Trace::None;
        return Ok(());
    }
    if first_in_word {
        // The first `-v` of a word starts again from nothing, unless
        // `--trace-config` chose the components.
        g.verbosity = 0;
        if !g.trace_set {
            g.trace_config(b"-all")?;
        }
    }
    match g.verbosity {
        0 => {
            g.verbosity = 1;
            g.trace_dump = Some(b"%");
            if g.trace != Trace::None && g.trace != Trace::Plain {
                msgs.warn(&[b"-v, --verbose overrides an earlier trace option"]);
            }
            g.trace = Trace::Plain;
        }
        1 => {
            g.verbosity = 2;
            g.trace_config(b"ids,time,protocol")?;
        }
        2 => {
            g.verbosity = 3;
            g.trace = Trace::Ascii;
            g.trace_config(b"ssl,read,write")?;
        }
        3 => {
            g.verbosity = 4;
            g.trace_config(b"network")?;
        }
        _ => {}
    }
    Ok(())
}

impl Global<'_> {
    /// Apply a `--trace-config` list (`set_trace_config`): `ids` and
    /// `time` are the tool's own, `all` turns them with every component
    /// but the library's ids, as the tool writes its own; each other
    /// name goes to the library alone, with the library's ids kept off.
    /// One space after a comma is passed over.
    pub(crate) fn trace_config(&mut self, list: &[u8]) -> Result<(), ParamError> {
        let mut rest = Some(list);
        while let Some(token) = rest {
            let (word, next) = match token.iter().position(|&b| b == b',') {
                Some(at) => (&token[..at], Some(&token[at + 1..])),
                None => (token, None),
            };
            let (on, name) = match word {
                [b'-', name @ ..] => (false, name),
                [b'+', name @ ..] => (true, name),
                name => (true, name),
            };
            if name.eq_ignore_ascii_case(b"all") {
                self.trace_ids = on;
                self.trace_time = on;
                // Turned off, the rest of the list goes to the library
                // with it, as C passes it on from there.
                let config: &[u8] = if on { b"all,-lib-ids" } else { token };
                self.components()?.configure(config);
            } else if name.eq_ignore_ascii_case(b"ids") {
                self.trace_ids = on;
            } else if name.eq_ignore_ascii_case(b"time") {
                self.trace_time = on;
            } else {
                // C's 64-byte buffer: what does not fit is cut.
                let mut buffer = [0u8; 63];
                let mut w = &mut buffer[..];
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "what does not fit is cut, as in C's buffer"
                )]
                let _ = std::io::Write::write_all(&mut w, if on { b"+" } else { b"-" })
                    .and_then(|()| std::io::Write::write_all(&mut w, name))
                    .and_then(|()| std::io::Write::write_all(&mut w, b",-lib-ids"));
                let len = 63 - w.len();
                self.components()?.configure(&buffer[..len]);
            }
            rest = next.map(|n| n.strip_prefix(b" ").unwrap_or(n));
        }
        Ok(())
    }

    /// The tool's trace setting, made the first time it is changed.
    pub(crate) fn components(&mut self) -> Result<&Components, curl_alloc::OutOfMemory> {
        if self.components.is_none() {
            self.components = Some(Components::new()?);
        }
        Ok(self.components.as_ref().expect("made above"))
    }
}

/// What one of the `--data` options gives (`set_data`): its text, or the
/// file `@` names (`-` standard input) for all but `--data-raw`, read as
/// text but for `--data-binary` and `--json`; `--data-urlencode` encodes.
fn data(opt: Opt, text: &[u8], msgs: &Messages) -> Result<Vec<u8>, ParamError> {
    if opt == Opt::DataUrlencode {
        return url_encoded(text, msgs);
    }
    let mut data = Vec::new();
    match text.strip_prefix(b"@").filter(|_| opt != Opt::DataRaw) {
        Some(name) => {
            let how = if matches!(opt, Opt::DataBinary | Opt::Json) {
                As::Binary
            } else {
                As::Text
            };
            // A file is read as it is; standard input in the mode it is
            // in, made binary first for `--data-binary`.
            if opt == Opt::DataBinary && name == b"-" {
                curl_os::fs::set_binary(curl_os::fs::Std::In);
            }
            data = read_named(name, how, msgs)?;
        }
        None => data.try_extend_from_slice(text)?,
    }
    Ok(data)
}

/// `--data-urlencode`'s `[name]=content` or `[name]@file`, the content
/// escaped and its spaces made `+` (`data_urlencode`).
fn url_encoded(text: &[u8], msgs: &Messages) -> Result<Vec<u8>, ParamError> {
    let at = text
        .iter()
        .position(|&b| b == b'=')
        .or_else(|| text.iter().position(|&b| b == b'@'));
    let (name, content) = match at {
        Some(at) if text[at] == b'@' => {
            let name = &text[at + 1..];
            // Standard input is made binary first, a file read as it is.
            if name == b"-" {
                curl_os::fs::set_binary(curl_os::fs::Std::In);
            }
            (&text[..at], read_named(name, As::Binary, msgs)?)
        }
        Some(at) => {
            let mut content = Vec::new();
            content.try_extend_from_slice(&text[at + 1..])?;
            (&text[..at], content)
        }
        None => {
            let mut content = Vec::new();
            content.try_extend_from_slice(text)?;
            (&text[..0], content)
        }
    };
    if content.len() > crate::vars::ESCAPE_MAX {
        msgs.error(&[b"too much data to URL encode"]);
        return Err(ParamError::BadUse);
    }
    let escaped = curl_core::url::escape(&content)?;
    let mut out = Vec::new();
    if !name.is_empty() {
        out.try_extend_from_slice(name)?;
        out.try_push(b'=')?;
    }
    let mut rest = &escaped[..];
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix(b"%20") {
            out.try_push(b'+')?;
            rest = after;
        } else {
            out.try_push(rest[0])?;
            rest = &rest[1..];
        }
    }
    Ok(out)
}

/// The file `name` (`-` standard input), or C's error for one that does
/// not open.
fn read_named(name: &[u8], how: As, msgs: &Messages) -> Result<Vec<u8>, ParamError> {
    match crate::slurp::read(name, how, curl_os::text::Mode::Binary) {
        Ok(data) => Ok(data),
        Err(ReadFailed::Open) => {
            msgs.error(&[b"Failed to open ", name]);
            Err(ParamError::ReadError)
        }
        Err(ReadFailed::Read) => Err(ParamError::ReadError),
        Err(ReadFailed::OutOfMemory) => Err(ParamError::NoMem),
    }
}
