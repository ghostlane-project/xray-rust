//! Where a connection that was routed before would go by the rules of now.
//!
//! What is kept of it is not all that rules go by, and nothing is looked up
//! for it. So a rule takes it, or does not, or may: one by address where only
//! a name is known, by the client's own address, or by what sniffing found.

#[cfg(test)]
mod tests;

use xray_config::{
    IpMatcherSet, ProcessImage, RoutingConfig, RoutingDomainStrategy, RoutingOrigin, RoutingRule,
    RoutingRuleTarget,
};
use xray_routing::Target;

use super::groups::RoutePath;
use super::{target_domain, target_ip, target_network};
use super::{OutboundNode, OutboundRouter, RoutingPolicyState};

/// What is kept of a connection that rules go by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KnownFlow<'a> {
    pub(crate) inbound_tag: Option<&'a str>,
    pub(crate) user: Option<&'a str>,
    /// `None` where nobody could say, or nobody asked. Then no rule by program
    /// takes it, as with a new flow: that it may be one of them is no reason
    /// to leave it where it is.
    pub(crate) program: Option<&'a ProcessImage>,
    pub(crate) target: &'a Target,
    /// The name it was routed by, where that is not the target's.
    pub(crate) site: Option<&'a str>,
}

/// Whether a rule, or one of its conditions, takes a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    No,
    Perhaps,
    Yes,
}

impl Fit {
    /// Of a condition on something that is not known, which not every rule
    /// has.
    fn unknown(has: bool) -> Self {
        if has {
            Self::Perhaps
        } else {
            Self::Yes
        }
    }
}

impl From<bool> for Fit {
    fn from(fits: bool) -> Self {
        if fits {
            Self::Yes
        } else {
            Self::No
        }
    }
}

/// A flow in front of the rules.
#[derive(Debug, Clone, Copy)]
struct Hop<'a> {
    flow: KnownFlow<'a>,
    /// It came out of a loopback. Then it has no protocol and no attributes,
    /// and its name is not looked up.
    looped: bool,
}

impl<'a> Hop<'a> {
    fn domain(&self) -> Option<&'a str> {
        self.flow.site.or(target_domain(self.flow.target))
    }

    /// The conditions of `rule` that are checked before the address, as
    /// `select_on_demand` has them.
    fn before_address(&self, rule: &RoutingRule) -> Fit {
        let Self { flow, looped } = *self;
        let RoutingOrigin {
            source_ports,
            local_ports,
            users,
            process,
            // After it.
            source_ips: _,
            local_ips: _,
        } = &rule.origin;
        let found = |has: bool| {
            if looped {
                Fit::from(!has)
            } else {
                Fit::unknown(has)
            }
        };
        let known = rule.matches_local_os()
            && rule.matches_inbound(flow.inbound_tag)
            && rule.matches_network(Some(target_network(flow.target)))
            && rule.matches_port(Some(flow.target.port))
            && users.as_ref().is_none_or(|users| users.matches(flow.user))
            && process
                .as_ref()
                .is_none_or(|process| process.matches(flow.program));
        Fit::from(known)
            .min(found(rule.protocols.is_some()))
            .min(found(rule.attributes.is_some()))
            .min(Fit::unknown(source_ports.is_some()))
            .min(Fit::unknown(local_ports.is_some()))
    }

    /// The conditions on the address, and those after it. `looked_up` is for
    /// a flow whose name was looked up for the rules: nobody kept the answer.
    fn address_and_after(&self, rule: &RoutingRule, looked_up: bool) -> Fit {
        let address = if looked_up {
            Fit::unknown(rule.ip_matchers.is_some())
        } else {
            rule.matches_ip(target_ip(self.flow.target)).into()
        };
        address
            .min(Fit::unknown(rule.origin.source_ips.is_some()))
            .min(Fit::unknown(rule.origin.local_ips.is_some()))
            .min(rule.matches_domain(self.domain()).into())
    }

    /// The rules that may take the flow, by their places and in order, as far
    /// as the first that does for certain; where none does, `None` is the
    /// last, for the default outbound. The order is that of `routing.rs`.
    fn ways<'r>(&self, routing: &'r RoutingConfig) -> Vec<Option<(usize, &'r RoutingRuleTarget)>> {
        let strategy = match self.domain() {
            Some(_) if !self.looped => routing.domain_strategy,
            _ => RoutingDomainStrategy::AsIs,
        };
        let rules = || routing.rules.iter().enumerate();
        let mut ways = Vec::new();
        let mut looked_up = false;
        for (place, rule) in rules() {
            let before = self.before_address(rule);
            let asks = rule
                .ip_matchers
                .as_ref()
                .is_some_and(IpMatcherSet::looks_names_up);
            looked_up |= strategy == RoutingDomainStrategy::IpOnDemand && asks && before != Fit::No;
            match before.min(self.address_and_after(rule, looked_up)) {
                Fit::No => {}
                Fit::Perhaps => ways.push(Some((place, &rule.target))),
                Fit::Yes => {
                    ways.push(Some((place, &rule.target)));
                    return ways;
                }
            }
        }
        if strategy == RoutingDomainStrategy::IpIfNonMatch {
            // The rules once more, by the addresses of the name.
            ways.extend(
                rules()
                    .filter(|(_, rule)| rule.ip_matchers.is_some())
                    .filter(|(_, rule)| self.before_address(rule) != Fit::No)
                    .filter(|(_, rule)| self.address_and_after(rule, true) != Fit::No)
                    .map(|(place, rule)| Some((place, &rule.target))),
            );
        }
        ways.push(None);
        ways
    }
}

impl OutboundRouter {
    /// How the rules of `policy` may still lead `flow` the way it went, by
    /// the balancers of `path` to the outbound called `outbound`; `None` when
    /// they lead it another way, whatever it is that is not known of it.
    ///
    /// Two ways are one when their first balancer is the same, or their
    /// outbound where there is none: whom a balancer chooses is its own
    /// affair.
    pub(crate) fn still_leads(
        &self,
        policy: &RoutingPolicyState,
        flow: KnownFlow<'_>,
        path: RoutePath,
        outbound: Option<&str>,
    ) -> Option<RoutePath> {
        let graph = self.graph();
        let selection = self.selection();
        let balancer = path.groups().next();
        let mut hops = vec![Hop {
            flow,
            looped: false,
        }];
        // What comes out of a loopback for the second time goes no new way.
        let mut loopbacks = Vec::new();
        while let Some(hop) = hops.pop() {
            for way in hop.ways(&policy.routing) {
                let (place, target) = way.unzip();
                let node = match target {
                    Some(RoutingRuleTarget::Balancer(tag)) => {
                        let index = selection.group_for_tag(tag).map(|(index, _)| index);
                        if index.is_ok_and(|at| Some(at) == balancer || selection.may_loop(at)) {
                            return Some(path.led_by(place, policy.revision));
                        }
                        continue;
                    }
                    Some(RoutingRuleTarget::Outbound(tag)) => graph.node_for_tag(tag),
                    None => graph.default_node(),
                };
                let Some(node) = node else {
                    continue;
                };
                match graph.loopback_inbound_tag(node) {
                    Some(tag) if loopbacks.contains(&tag) => {}
                    Some(tag) => {
                        loopbacks.push(tag);
                        let inbound_tag = Some(tag);
                        hops.push(Hop {
                            flow: KnownFlow {
                                inbound_tag,
                                program: None,
                                ..flow
                            },
                            looped: true,
                        });
                    }
                    None => {
                        let tag = graph.node(node).and_then(OutboundNode::tag);
                        if balancer.is_none() && tag == outbound {
                            return Some(path.led_by(place, policy.revision));
                        }
                    }
                }
            }
        }
        None
    }
}
