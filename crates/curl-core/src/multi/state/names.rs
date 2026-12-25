//! C's DNS filters' own lines (`lib/vdns/cf-dns.c`): each made as the
//! setup's chain is (`cf_dns_create`), started as its first connect
//! reaches it (`cf_dns_start`), and connected once the chain below it is
//! (`cf_dns_connect`). The engine resolves without filters; these say
//! what C's would, where they would.

use super::{ConnRank, DriveCx, StepCx};
use crate::components::Component;
use crate::conn::asyncs::Holder;
use crate::conn::asyncs::ResolveNumber;
use crate::conn::chain::Head;
use crate::conn::{Dial, NetRoute, Peer, SetupNames};
use crate::multi::Host;
use crate::options::IpVersion;
use crate::text::Text;
use crate::trace;
use curl_alloc::OutOfMemory;

/// The address queries a DNS filter asks for a name, from the IP version
/// alone (`Curl_resolv_dns_queries`): an address's own family is no
/// part of it.
fn queries(ip: IpVersion, ipv6_works: bool) -> &'static str {
    match ip {
        IpVersion::V4 => "A",
        IpVersion::V6 => "AAAA",
        IpVersion::Any if ipv6_works => "A+AAAA",
        IpVersion::Any => "A",
    }
}

/// `:port`, as the filters' lines show it after a name.
fn at(peer: &Peer) -> Text<8> {
    Text::clipped(format_args!(":{}", peer.port())).0
}

/// A DNS filter for `peer` asking `queries` is made
/// ([`crate::conn::filter_created`]).
fn created<H: Host>(cx: &mut StepCx<'_, H>, queries: &str, peer: &Peer, transport: u8) {
    crate::conn::filter_created(&mut DriveCx::new(cx, None), queries, peer, transport);
}

/// The chain is set up over `route` (`Curl_conn_setup`): the filter
/// asking for the origin's HTTPS record first, if one is asked for
/// (`Curl_conn_dns_add_https_resolve`), then the one for the addresses
/// of the peer connected to, put after it. The transport is what the
/// connection wants (`transport_wanted`), as it is to be `dialed`: a
/// Unix socket's, QUIC's where an alternative service switched the origin
/// to HTTP/3, UDP's for TFTP's datagrams, else TCP's.
pub(super) fn chain_set_up<H: Host>(
    cx: &mut StepCx<'_, H>,
    route: &NetRoute,
    record: bool,
    dialed: Dial,
) {
    let first = route.destination();
    let transport = match dialed {
        _ if first.is_unix() => 6,
        Dial::Quic => 5,
        Dial::Udp => 4,
        Dial::Stream => 3,
    };
    if record {
        created(cx, "HTTPS", route.target(), transport);
    }
    let queries = queries(route.ip(), cx.rest.ipv6_works);
    created(cx, queries, first, transport);
}

/// The origin's TLS, added where no HTTPS connect filter heads the setup,
/// puts in a filter asking for the origin's HTTPS record after the
/// chain's other DNS filters (`Curl_cf_ssl_insert_after`'s
/// `cf_dns_insert_after`).
pub(super) fn tls_record_created<H: Host>(cx: &mut StepCx<'_, H>, route: &NetRoute) {
    let transport = if route.destination().is_unix() { 6 } else { 3 };
    created(cx, "HTTPS", route.target(), transport);
}

/// The HTTPS record's filter starts, for the origin (`cf_dns_start`).
/// Over a Unix socket it asks for no record: the socket's path is made its
/// address at once, as the addresses' filter makes it (`resolv_unix`).
pub(super) fn record_started<H: Host>(cx: &mut StepCx<'_, H>, route: &NetRoute) {
    let peer = route.target();
    let unix = peer.is_unix();
    let head: &[u8] = if unix {
        b"[HTTPS] cf_dns_start unix-domain-socket "
    } else {
        b"[HTTPS] cf_dns_start host "
    };
    trace::of_with(
        cx,
        Component::DnsFilter,
        &[head, peer.name(), at(peer).bytes()],
    );
    resolved_unix(cx, peer);
}

/// The addresses' filter starts, for the peer connected to
/// (`cf_dns_start`): a Unix socket's path is its address, made at once
/// and reported (`resolv_unix`, `cf_dns_report`) unless it is too long
/// for one.
pub(super) fn started<H: Host>(cx: &mut StepCx<'_, H>, route: &NetRoute) {
    let peer = route.destination();
    let queries = queries(route.ip(), cx.rest.ipv6_works);
    let unix = peer.is_unix();
    let kind = if unix { "unix-domain-socket" } else { "host" };
    let head = Text::<48>::clipped(format_args!("[{queries}] cf_dns_start {kind} ")).0;
    let dns = Component::DnsFilter;
    trace::of_with(cx, dns, &[head.bytes(), peer.name(), at(peer).bytes()]);
    resolved_unix(cx, peer);
}

/// A Unix socket's path made its address, reported unless it is too long
/// for one (`resolv_unix`, `cf_dns_report`); nothing for a name.
fn resolved_unix<H: Host>(cx: &mut StepCx<'_, H>, peer: &Peer) {
    let unix = peer.is_unix();
    if unix && peer.name().len() < curl_os::net::UNIX_PATH_ROOM {
        trace::of_with(
            cx,
            Component::DnsFilter,
            &[b"resolved unix://", peer.name()],
        );
    }
}

/// The bind name's filter in `names` starts, if it is put in and has not
/// (`cf_dns_start`).
pub(super) fn bind_started<H: Host>(cx: &mut StepCx<'_, H>, names: &SetupNames) {
    let Some((peer, asked)) = names.bind.unstarted() else {
        return;
    };
    let queries = crate::conn::family_queries(asked);
    let head = Text::<48>::clipped(format_args!("[{queries}] cf_dns_start host ")).0;
    trace::of_with(
        cx,
        Component::DnsFilter,
        &[head.bytes(), peer.name(), at(peer).bytes()],
    );
}

/// Which DNS filters a chain has beside the first hop's: the origin's
/// HTTPS record's if the HTTPS connect filter asks for it, the bind
/// name's, the SOCKS proxy's target's if it is resolved here, and the
/// record's if the origin's TLS asks for it.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Filters {
    pub(super) record: bool,
    pub(super) bind: bool,
    pub(super) target: bool,
    pub(super) tls_record: bool,
}

impl Filters {
    /// Those a setup headed as `head` says has, a SOCKS proxy's `target`
    /// among them or not.
    pub(super) fn of(head: Head, target: bool) -> Filters {
        Filters {
            record: head.record,
            bind: head.bind,
            target,
            tls_record: head.tls_record,
        }
    }

    /// Those of a second connection's `chain`, which asks for no record.
    pub(super) fn of_second(chain: &super::Chain) -> Filters {
        let bind = chain.binds_a_name();
        Filters {
            bind,
            target: chain.dns_filters() > 1 + usize::from(bind),
            ..Filters::default()
        }
    }

    /// Whose each is, on the chain set up for `rank`, top first
    /// (`cf_dns_add_resolve`).
    pub(super) fn holders(self, rank: ConnRank) -> impl DoubleEndedIterator<Item = Holder> + Clone {
        [
            self.record.then_some(Holder::Record),
            Some(Holder::Addresses(rank)),
            self.bind.then_some(Holder::Bind(rank)),
            self.target.then_some(Holder::Target),
            self.tls_record.then_some(Holder::Record),
        ]
        .into_iter()
        .flatten()
    }
}

/// The chain below each of the DNS filters of the chain set up for
/// `rank` is connected, the lowest first, as `filters` names them. Each
/// lets go of its resolve's record (`cf_dns_connect`'s
/// `Curl_resolv_destroy`), then `gone` is told the resolve has gone.
pub(super) fn connected<H: Host>(
    cx: &mut StepCx<'_, H>,
    rank: ConnRank,
    filters: Filters,
    mut gone: impl FnMut(&mut StepCx<'_, H>, Holder),
) {
    for holder in filters.holders(rank).rev() {
        trace::of(
            cx,
            Component::DnsFilter,
            format_args!("connected filter chain below"),
        );
        let kept = cx.easy_mut().asyncs.take(holder);
        if let Some(id) = kept {
            said(cx, id, "destroy");
        }
        gone(cx, holder);
    }
}

/// The setup filters of `connected`, the chain set up for `rank`, go once
/// it is connected, top first (`Curl_conn_remove_setup_filters`), each
/// said, and each DNS filter, `dns` naming them top first, letting go of
/// the entry it holds (`cf_dns_ctx_destroy`). `each` is told of each
/// filter as it goes.
pub(super) fn setup_filters_go<H: Host>(
    cx: &mut StepCx<'_, H>,
    connected: &super::Chain,
    rank: ConnRank,
    mut dns: impl Iterator<Item = Holder> + Clone,
    mut each: impl FnMut(&mut StepCx<'_, H>, Component),
) {
    assert_eq!(
        dns.clone().count(),
        connected.dns_filters(),
        "a holder for each DNS filter"
    );
    for filter in connected.going() {
        trace::of(cx, filter, format_args!("removing connected setup filter"));
        trace::of(cx, filter, format_args!("destroy"));
        if filter == Component::DnsFilter {
            let holder = dns.next().expect("a holder for each DNS filter");
            filter_gone(cx, holder, rank);
        }
        each(cx, filter);
    }
}

/// The filters of `chain`, set up for `rank` and closed before it was
/// connected, go, top first, down to its sockets' (`Curl_cfchain_reset`):
/// those that say so said, and each DNS filter, `dns` naming them top
/// first, letting go of the entry it holds.
pub(super) fn filters_discarded<H: Host>(
    cx: &mut StepCx<'_, H>,
    chain: &super::Chain,
    rank: ConnRank,
    mut dns: impl Iterator<Item = Holder>,
) {
    for filter in chain.discarded() {
        trace::of(cx, filter, format_args!("destroy"));
        if filter == Component::DnsFilter {
            let holder = dns.next().expect("a holder for each DNS filter");
            filter_gone(cx, holder, rank);
        }
    }
}

/// `holder`'s DNS filter on `rank`'s chain goes, letting go of the entry
/// it holds, if it holds one (`Curl_dns_entry_unlink`). The record's holds
/// none.
fn filter_gone<H: Host>(cx: &mut StepCx<'_, H>, holder: Holder, rank: ConnRank) {
    if holder != Holder::Record && cx.holds_mut().take(holder, rank) {
        let_go(cx, 1);
    }
}

/// The chain of `rank` is set up again, or the transfer is done with
/// every setup, `rank` none: the entries its DNS filters still hold let
/// go of (`Curl_conn_cf_discard_all`, `CF_CTRL_DATA_DONE`).
pub(crate) fn filters_done<H: Host>(cx: &mut StepCx<'_, H>, rank: Option<ConnRank>) {
    let held = cx.holds_mut().take_all(rank);
    let_go(cx, held);
}

/// `n` entries let go of, each a use of the cache, its share's if the
/// transfer shares one.
fn let_go<H: Host>(cx: &mut StepCx<'_, H>, n: u32) {
    let kept = cx.rest.kept(cx.me, crate::share::Kind::Names);
    let mut names = cx.rest.net_names(cx.me, kept.as_ref()).1;
    for _ in 0..n {
        names.release();
    }
}

/// A record of a resolve that answers later kept for `holder`, numbered
/// by the multi (`hostip_async_new`).
pub(crate) fn async_kept<H: Host>(
    cx: &mut StepCx<'_, H>,
    holder: Holder,
) -> Result<(), OutOfMemory> {
    let id = cx.rest.caches.resolves.next();
    cx.easy_mut().asyncs.keep(id, holder)
}

/// The newest of `holder`'s told it is no longer needed, its answer found
/// in the cache meanwhile (`Curl_resolv_take_result`'s
/// `Curl_async_shutdown`).
pub(crate) fn async_shut<H: Host>(cx: &mut StepCx<'_, H>, holder: Holder) {
    if let Some(id) = cx.easy().asyncs.newest(holder) {
        said(cx, id, "shutdown");
    }
}

/// The newest of `holder`'s let go of (`Curl_async_destroy`).
pub(crate) fn async_gone<H: Host>(cx: &mut StepCx<'_, H>, holder: Holder) {
    if let Some(id) = cx.easy_mut().asyncs.take(holder) {
        said(cx, id, "destroy");
    }
}

/// The transfer is done: each record still kept told so, the newest
/// first, and kept until the handle lets go of them (`multi_done`'s
/// `Curl_resolv_shutdown_all`). What still goes on for its holder,
/// `let_go` lets go of, saying whether that went over DoH: its probes are
/// said done with right after (`Curl_async_shutdown`'s
/// `Curl_doh_cleanup`), as the sockets a library's closed are.
pub(crate) fn asyncs_done<H: Host>(cx: &mut StepCx<'_, H>, mut let_go: impl FnMut(Holder) -> bool) {
    let mut n = 0;
    while let Some((id, holder)) = cx.easy().asyncs.nth_newest_kept(n) {
        said(cx, id, "shutdown");
        if let_go(holder) {
            trace::of(cx, Component::Dns, format_args!("[DoH] probe done"));
        }
        cx.libraries_closed();
        n += 1;
    }
}

/// The request starts from nothing: each record still kept let go of, the
/// newest first (`Curl_req_hard_reset`'s `Curl_resolv_destroy_all`).
pub(crate) fn asyncs_let_go<H: Host>(cx: &mut StepCx<'_, H>) {
    while let Some(id) = cx.easy_mut().asyncs.pop_newest() {
        said(cx, id, "destroy");
    }
}

/// `[N] shutdown async` or `[N] destroy async`.
fn said<H: Host>(cx: &mut StepCx<'_, H>, id: ResolveNumber, what: &str) {
    let id = id.get();
    trace::of(cx, Component::Dns, format_args!("[{id}] {what} async"));
}

/// The SOCKS proxy's target, resolved here, has a DNS filter of its own,
/// asking in the families `ip` allows, put after the others
/// (`socks_proxy_cf_insert_after`).
pub(super) fn target_created<H: Host>(cx: &mut StepCx<'_, H>, target: &Peer, ip: IpVersion) {
    let queries = queries(ip, cx.rest.ipv6_works);
    created(cx, queries, target, 3);
}

/// The SOCKS proxy's target's filter starts as the handshake does
/// (`cf_dns_start`).
pub(super) fn target_started<H: Host>(cx: &mut StepCx<'_, H>, target: &Peer, ip: IpVersion) {
    let queries = queries(ip, cx.rest.ipv6_works);
    let head = Text::<32>::clipped(format_args!("[{queries}] cf_dns_start host ")).0;
    trace::of_with(
        cx,
        Component::DnsFilter,
        &[head.bytes(), target.name(), at(target).bytes()],
    );
}
