//! Ordered routing evaluation, separate from graph selection and handler construction.

#[cfg(test)]
mod tests;

use std::net::{IpAddr, SocketAddr};
use xray_config::{Network, RouteContext, RoutingConfig, RoutingDomainStrategy, RoutingRule};
use xray_routing::Target;
use xray_transport::DnsResolver;

use super::{target_domain, target_ip, target_network};
use crate::CoreError;

// Bound rule-by-address work even for an injected platform resolver. Never
// silently truncate the answer: a discarded address could change the route.
const MAX_IP_ON_DEMAND_ADDRESSES: usize = 256;

/// The rule that takes a flow and its place, where one does.
pub(super) type Taken<'a> = Option<(usize, &'a RoutingRule)>;

/// Routes `target`: the rule that fits and, once the domain was looked up,
/// the address that the rules were held against: the one by which it fits, or
/// else the first, where there is any.
/// `original_ip` is the destination IP a `routeOnly`
/// sniffed domain stands in for: as Xray-core keeps it in `ob.Target` beside
/// `ob.RouteTarget`, rules see both the domain and that IP. Under
/// `IPOnDemand` the addresses of the domain replace it, and it is left only
/// when the lookup fails. Under `IPIfNonMatch` the rules see it first, and
/// the addresses of the domain only when no rule matched.
pub(super) async fn select_routed_target_with_resolver<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    target: &Target,
    original_ip: Option<&IpAddr>,
    dns_resolver: &dyn DnsResolver,
) -> Result<(Taken<'a>, Option<Option<IpAddr>>), CoreError> {
    let original_ip = target_domain(target).and(original_ip);
    if routing.domain_strategy == RoutingDomainStrategy::IpOnDemand {
        if let Some(domain) = target_domain(target) {
            return select_on_demand(routing, route, domain, target, original_ip, dns_resolver)
                .await;
        }
    }

    if let Some(selected) = select_routed_target(
        routing,
        route,
        target_domain(target),
        target_ip(target).or(original_ip),
        Some(target_network(target)),
        Some(target.port),
    ) {
        return Ok((Some(selected), None));
    }

    if routing.domain_strategy == RoutingDomainStrategy::IpIfNonMatch {
        if let Some(domain) = target_domain(target) {
            let Ok(resolved) = dns_resolver.resolve_all(domain, target.port).await else {
                return Ok((None, Some(original_ip.copied())));
            };
            let (taken, address) = select_routed_target_with_resolved_ips(
                routing,
                route,
                Some(domain),
                resolved.socket_addrs(),
                Some(target_network(target)),
                Some(target.port),
            );
            return Ok((taken, Some(address)));
        }
    }
    Ok((None, None))
}

async fn select_on_demand<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    domain: &str,
    target: &Target,
    original_ip: Option<&IpAddr>,
    dns_resolver: &dyn DnsResolver,
) -> Result<(Taken<'a>, Option<Option<IpAddr>>), CoreError> {
    // None means not attempted; Some(None) remembers a failed lookup so later
    // IP rules cannot trigger a retry storm. The lookup stays on this future:
    // cancellation drops it and the caller retains one policy revision. A
    // failed lookup leaves the original IP of a `routeOnly` flow, as
    // Xray-core's `ResolvableContext` falls back to the target's own IPs.
    let mut resolution = None;
    let mut first = None;
    for (place, rule) in routing.rules.iter().enumerate() {
        // Xray-core v26.10.31's BuildCondition checks these before the
        // destination IP, then the source and local IPs, then the domain. A
        // later mismatch in a combined rule must not suppress its DNS lookup.
        // An earlier matching domain-only rule still wins.
        if !rule.matches_local_os()
            || !rule.matches_inbound(route.inbound_tag)
            || !rule.matches_network(Some(target_network(target)))
            || !rule.matches_protocol(route.protocol)
            || !rule.matches_port(Some(target.port))
            || !rule.origin.matches_ports_and_user(route)
            || !rule.matches_attributes(route.attributes)
        {
            continue;
        }
        let mut address = first;
        if let Some(addresses) = &rule.ip_matchers {
            // A rule that looks no name up takes the answer an earlier one got.
            if resolution.is_none() && addresses.looks_names_up() {
                let resolved = dns_resolver.resolve_all(domain, target.port).await.ok();
                if resolved
                    .as_ref()
                    .is_some_and(|lookup| lookup.socket_addrs().len() > MAX_IP_ON_DEMAND_ADDRESSES)
                {
                    return Err(CoreError::RoutingDnsAddressLimitExceeded {
                        limit: MAX_IP_ON_DEMAND_ADDRESSES,
                    });
                }
                first = Some(match &resolved {
                    Some(lookup) => lookup.ips().next(),
                    None => original_ip.copied(),
                });
                resolution = Some(resolved);
            }
            let matches = |ip: &IpAddr| rule.matches_ip(Some(ip));
            let matched = match resolution.as_ref().and_then(Option::as_ref) {
                Some(lookup) => lookup.ips().find(matches),
                None => original_ip.copied().filter(matches),
            };
            if matched.is_none() {
                continue;
            }
            // Where nobody looked its name up, that was the flow's own.
            address = first.map(|_| matched);
        }
        if rule.origin.matches_ips(route) && rule.matches_domain(Some(domain)) {
            return Ok((Some((place, rule)), address));
        }
    }
    Ok((None, first))
}

pub(super) fn select_routed_target<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    target_domain: Option<&str>,
    target_ip: Option<&IpAddr>,
    target_network: Option<Network>,
    target_port: Option<u16>,
) -> Taken<'a> {
    routing.rules.iter().enumerate().find(|(_, rule)| {
        rule.matches_route(route, target_domain, target_ip, target_network, target_port)
    })
}

pub(super) fn select_routed_target_with_resolved_ips<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    target_domain: Option<&str>,
    target_addrs: &[SocketAddr],
    target_network: Option<Network>,
    target_port: Option<u16>,
) -> (Taken<'a>, Option<IpAddr>) {
    let addresses = || target_addrs.iter().map(SocketAddr::ip);
    let taken = routing.rules.iter().enumerate().find_map(|(place, rule)| {
        let address = addresses().find(|ip| {
            rule.matches_route(route, target_domain, Some(ip), target_network, target_port)
        });
        Some((Some((place, rule)), Some(address?)))
    });
    taken.unwrap_or_else(|| (None, addresses().next()))
}
