//! Where a connection that was routed before would go by the rules of now.
//!
//! They are asked about it as about a new one, by what is kept of it, and
//! nothing is looked up. That a rule may take it is no reason to leave it on
//! a way that was taken back: where it goes by the address of a name that
//! nobody looked up, the connection stays only if that makes no difference.
//! The client's address and what sniffing found are not kept either, and a
//! rule by one of them takes only what such a rule led before.

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use xray_config::{
    IpMatcherSet, ProcessImage, RoutingConfig, RoutingDomainStrategy, RoutingOrigin, RoutingRule,
    RoutingRuleTarget,
};
use xray_routing::Target;

use super::groups::RoutePath;
use super::{target_domain, target_ip, target_network};
use super::{OutboundNode, OutboundRouter, RoutingPolicyState};

/// What is kept of a connection that rules go by, beside what its path has.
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

/// What came to light while the rules led a flow, for the rules after them. It
/// is a matter of the flow, and stays when others lead it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Learned {
    /// An address of its name, once that was looked up: the one by which a
    /// rule took it, or else the first. `Some(None)` where there is none.
    pub(super) address: Option<Option<IpAddr>>,
    pub(super) unkept: Unkept,
    /// A balancer chose a loopback for it. The path does not say which, as it
    /// has the balancers behind the loopback.
    pub(super) by_choice: bool,
}

/// Conditions of rules on what nobody keeps of a connection, a bit for each.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Unkept(u8);

impl Unkept {
    /// On what sniffing finds, which nothing has that comes out of a loopback.
    const SNIFFED: Self = Self(0b11);
    /// Those that `select_on_demand` checks before it has a name looked up.
    const BEFORE_LOOKUP: Self = Self(0b1111);

    pub(super) fn of(rule: &RoutingRule) -> Self {
        let RoutingOrigin {
            source_ips,
            source_ports,
            local_ips,
            local_ports,
            // Kept.
            users: _,
            process: _,
        } = &rule.origin;
        let conditions = [
            rule.protocols.is_some(),
            rule.attributes.is_some(),
            source_ports.is_some(),
            local_ports.is_some(),
            source_ips.is_some(),
            local_ips.is_some(),
        ];
        let bits = conditions.iter().zip(0..);
        Self(bits.fold(0, |bits, (has, at)| bits | u8::from(*has) << at))
    }

    pub(super) fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn is_within(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    fn has_any_of(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

/// Whether a rule takes a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fit {
    No,
    /// It goes by what is not kept, as one did that led the flow.
    Perhaps,
    /// It goes by the address of a name that nobody looked up.
    Unknown,
    Yes,
}

/// A flow in front of the rules.
#[derive(Debug, Clone, Copy)]
struct Hop<'a> {
    flow: KnownFlow<'a>,
    learned: Learned,
    /// It came out of a loopback. Then its name is not looked up.
    looped: bool,
}

impl<'a> Hop<'a> {
    fn domain(&self) -> Option<&'a str> {
        self.flow.site.or(target_domain(self.flow.target))
    }

    /// Whether the conditions of `rule` that are checked before its addresses
    /// hold, as far as it is known what they go by.
    fn comes_to_addresses(&self, rule: &RoutingRule) -> bool {
        let flow = &self.flow;
        let RoutingOrigin { users, process, .. } = &rule.origin;
        rule.matches_local_os()
            && rule.matches_inbound(flow.inbound_tag)
            && rule.matches_network(Some(target_network(flow.target)))
            && rule.matches_port(Some(flow.target.port))
            && users.as_ref().is_none_or(|users| users.matches(flow.user))
            && process
                .as_ref()
                .is_none_or(|process| process.matches(flow.program))
            && !(self.looped && Unkept::of(rule).has_any_of(Unkept::SNIFFED))
    }

    /// Whether `rule`, to whose addresses it comes, takes it. They are held
    /// against one of `addresses`, whichever that is; `None` for those of a
    /// name that nobody looked up.
    fn fit(&self, rule: &RoutingRule, addresses: Option<[Option<IpAddr>; 2]>) -> Fit {
        let unkept = Unkept::of(rule);
        if !rule.matches_domain(self.domain()) || !unkept.is_within(self.learned.unkept) {
            return Fit::No;
        }
        let certain = unkept == Unkept::default();
        let fits = match addresses {
            _ if rule.ip_matchers.is_none() => [true; 2],
            Some(addresses) => addresses.map(|address| rule.matches_ip(address.as_ref())),
            None if certain => return Fit::Unknown,
            // Or the rest of it does not hold, and nobody looks the name up.
            None => [false; 2],
        };
        match fits {
            [false, false] => Fit::No,
            [true, true] if certain => Fit::Yes,
            _ => Fit::Perhaps,
        }
    }

    /// The rules in the order in which they are asked, which is that of
    /// `routing.rs`, with their places and what they say of the flow.
    fn asks<'r>(
        &self,
        routing: &'r RoutingConfig,
    ) -> impl Iterator<Item = (usize, &'r RoutingRule, Fit)> + use<'_, 'a, 'r> {
        let strategy = match self.domain() {
            Some(_) if !self.looped => routing.domain_strategy,
            _ => RoutingDomainStrategy::AsIs,
        };
        let rules = || {
            let rules = routing.rules.iter().enumerate();
            rules.filter(|(_, rule)| self.comes_to_addresses(rule))
        };
        let answer = self.learned.address.map(|address| [address; 2]);
        // Its own, until its name is looked up.
        let mut addresses = Some([target_ip(self.flow.target).copied(); 2]);
        let once = rules().map(move |(place, rule)| {
            let looks_up = strategy == RoutingDomainStrategy::IpOnDemand
                && rule
                    .ip_matchers
                    .as_ref()
                    .is_some_and(IpMatcherSet::looks_names_up);
            if !looks_up {
                return (place, rule, self.fit(rule, addresses));
            }
            if !Unkept::of(rule).has_any_of(Unkept::BEFORE_LOOKUP) {
                addresses = answer;
            } else if let (Some([one, _]), Some([answer, _])) = (&mut addresses, answer) {
                // That may have been done for this rule, and may not.
                *one = answer;
            }
            (place, rule, self.fit(rule, answer))
        });
        // The rules once more, by the address of the name.
        let again = (strategy == RoutingDomainStrategy::IpIfNonMatch).then(rules);
        let again = again
            .into_iter()
            .flatten()
            .filter_map(move |(place, rule)| {
                rule.ip_matchers.as_ref()?;
                Some((place, rule, self.fit(rule, answer)))
            });
        once.chain(again)
    }
}

/// The place of the rule by which a flow goes where it went, `Some(None)` for
/// none of them; `None` when it goes elsewhere.
type There = Option<Option<usize>>;

/// Whether rules lead a flow the way it went.
struct Question<'a> {
    router: &'a OutboundRouter,
    routing: &'a RoutingConfig,
    flow: KnownFlow<'a>,
    path: RoutePath,
    outbound: Option<&'a str>,
    /// What was found behind the loopbacks it came to, by their tags.
    loopbacks: Vec<(&'a str, There)>,
}

impl<'a> Question<'a> {
    fn ask(&mut self, flow: KnownFlow<'a>, looped: bool) -> There {
        let hop = Hop {
            flow,
            learned: self.path.learned,
            looped,
        };
        for (place, rule, fit) in hop.asks(self.routing) {
            if fit == Fit::No {
                continue;
            }
            let there = self.leads_there(Some(place), Some(&rule.target));
            match fit {
                Fit::Yes => return there,
                Fit::Perhaps if there.is_some() => return there,
                Fit::Unknown if there.is_none() => return None,
                _ => {}
            }
        }
        self.leads_there(None, None)
    }

    /// Two ways are one when their first balancer is the same, or their
    /// outbound where there is none: whom a balancer chooses is its own
    /// affair.
    fn leads_there(
        &mut self,
        place: Option<usize>,
        target: Option<&'a RoutingRuleTarget>,
    ) -> There {
        let (graph, selection) = (self.router.graph(), self.router.selection());
        let balancer = self.path.groups().next();
        let nodes = match target {
            Some(RoutingRuleTarget::Balancer(tag)) => {
                let (index, _) = selection.group_for_tag(tag).ok()?;
                if Some(index) == balancer {
                    return Some(place);
                }
                // It may be the one that chose a loopback.
                let chose = self.path.learned.by_choice;
                chose.then(|| selection.loopbacks(index))?
            }
            Some(RoutingRuleTarget::Outbound(tag)) => vec![graph.node_for_tag(tag)?],
            None => vec![graph.default_node()?],
        };
        nodes.into_iter().find_map(|node| {
            if let Some(tag) = graph.loopback_inbound_tag(node) {
                return self.behind(tag);
            }
            let tag = graph.node(node).and_then(OutboundNode::tag);
            (balancer.is_none() && tag == self.outbound).then_some(place)
        })
    }

    /// Where it goes when it comes out of the loopback of `tag`.
    fn behind(&mut self, tag: &'a str) -> There {
        if let Some((_, there)) = self.loopbacks.iter().find(|(known, _)| *known == tag) {
            return *there;
        }
        let at = self.loopbacks.len();
        // Round and round it goes nowhere.
        self.loopbacks.push((tag, None));
        let flow = KnownFlow {
            inbound_tag: Some(tag),
            program: None,
            ..self.flow
        };
        let there = self.ask(flow, true);
        self.loopbacks[at].1 = there;
        there
    }
}

impl OutboundRouter {
    /// How the rules of `policy` lead `flow` the way it went, by the balancers
    /// of `path` to the outbound called `outbound`; `None` when they lead it
    /// another way.
    pub(crate) fn still_leads(
        &self,
        policy: &RoutingPolicyState,
        flow: KnownFlow<'_>,
        path: RoutePath,
        outbound: Option<&str>,
    ) -> Option<RoutePath> {
        let mut question = Question {
            router: self,
            routing: &policy.routing,
            flow,
            path,
            outbound,
            loopbacks: Vec::new(),
        };
        let place = question.ask(flow, false)?;
        Some(path.led_by(place, policy.revision))
    }
}
