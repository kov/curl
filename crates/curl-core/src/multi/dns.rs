//! A transfer's resolves by its resolver library.

use super::{Abort, Host, StepCx};
use crate::components::Component;
use crate::conn::io::{DnsAsk, DnsRefused, DnsResolve, DnsTell, Family};
use crate::options::DnsOptions;

/// A resolve of `name` on `port` by the transfer's library if it has one:
/// the addresses of `family`, or with none its HTTPS record. The settings
/// are the transfer's, unless DoH's own transfers inherit them. The
/// application is told it starts once the library is set up for it, and
/// may stop it (`DnsRefused::Stopped`).
pub(crate) fn start<H: Host>(
    cx: &mut StepCx<'_, H>,
    name: &[u8],
    port: u16,
    family: Option<Family>,
) -> Option<Result<Box<dyn DnsResolve>, DnsRefused>> {
    let library = cx.easy().libraries().dns?;
    let dns = cx.easy().options().dns.try_clone_for_resolve();
    let dns: DnsOptions = match dns {
        Ok(dns) => dns,
        Err(_) => return Some(Err(DnsRefused::OutOfMemory)),
    };
    let Ok(closed) = cx.closed_sockets() else {
        return Some(Err(DnsRefused::OutOfMemory));
    };
    let ask = DnsAsk {
        name,
        port,
        family,
        stream: true,
        options: &dns,
        closed: &closed,
    };
    Some(library.resolve_told(ask, &mut Telling(cx)))
}

/// The transfer, hearing of its library's resolve as it starts.
struct Telling<'c, 'a, H: Host>(&'c mut StepCx<'a, H>);

impl<H: Host> DnsTell for Telling<'_, '_, H> {
    fn say(&mut self, parts: &[&[u8]]) {
        crate::trace::of_with(self.0, Component::Dns, parts);
    }

    fn starts(&mut self) -> Result<(), Abort> {
        super::cx::announce_resolve(self.0)
    }
}
