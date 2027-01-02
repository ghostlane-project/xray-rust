//! Groups of servers: balancers that name their members in order, which may
//! be groups themselves, and choose among them by the application's word or
//! by what the members answered when [`crate::group_checks`] asked them.
//!
//! A flow never waits for a choice and asks nobody: it reads what is known.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{futures::Notified, Notify};
use xray_config::{RoutingBalancer, RoutingBalancerStrategy, RoutingGroupCheck};

use super::reroute::Learned;
use super::{OutboundNode, OutboundNodeId, OutboundNodeKind, OutboundSelectionOverlay};
use crate::health::{reaches_its_own_server, FailureReports};
use crate::startup_probe::ProbeTimes;
use crate::CoreError;

/// Where a flow goes, for a group that keeps every site to one member.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FlowSite<'a> {
    pub(crate) domain: Option<&'a str>,
    pub(crate) ip: Option<&'a IpAddr>,
}

/// How many groups may stand one in another: the parser refuses more.
const DEPTH: usize = 8;

/// The balancers a flow went by, the rule's own first, each as its place in
/// the configuration counted from one; then zeros.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct GroupPath([u8; DEPTH]);

impl GroupPath {
    pub(crate) fn push(&mut self, index: usize) {
        if let Some(free) = self.0.iter_mut().find(|place| **place == 0) {
            *free = u8::try_from(index + 1).unwrap_or(0);
        }
    }
}

/// How a flow came to its outbound.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoutePath {
    /// The rule that decided, counted from one; zero when none did.
    rule: u32,
    /// Which rules those were: the revision of the routing policy.
    revision: u32,
    groups: GroupPath,
    /// What the next rules are told of it.
    pub(super) learned: Learned,
}

impl RoutePath {
    pub(crate) fn new(rule: usize, groups: GroupPath) -> Self {
        Self {
            groups,
            ..Self::default()
        }
        .led_by(Some(rule), 0)
    }

    /// The same balancers, led to by the rule at place `rule` of the rules of
    /// `revision`, or by none of them.
    pub(crate) fn led_by(self, rule: Option<usize>, revision: u64) -> Self {
        Self {
            rule: rule.map_or(0, |rule| u32::try_from(rule + 1).unwrap_or(0)),
            ..self
        }
        .by_rules_of(revision)
    }

    fn by_rules_of(self, revision: u64) -> Self {
        Self {
            revision: u32::try_from(revision).unwrap_or(u32::MAX),
            ..self
        }
    }

    /// The same, behind the loopback that `before` led to.
    pub(super) fn behind(self, before: &Self) -> Self {
        let learned = Learned {
            address: before.learned.address,
            unkept: before.learned.unkept.and(self.learned.unkept),
            by_choice: before.learned.by_choice || before.groups().next().is_some(),
        };
        Self { learned, ..self }
    }

    /// Whether the rules of `revision` came after those that decided.
    pub(crate) fn is_before(&self, revision: u64) -> bool {
        u64::from(self.revision) < revision
    }

    /// The place among the routing rules of the one that decided, or `None`
    /// for a flow none fitted, which takes the default outbound.
    pub fn rule(&self) -> Option<usize> {
        usize::try_from(self.rule).ok()?.checked_sub(1)
    }

    /// The places among `routing.balancers` of those the flow went by, the
    /// rule's own first.
    pub fn groups(&self) -> impl Iterator<Item = usize> + '_ {
        self.groups
            .0
            .iter()
            .take_while(|place| **place != 0)
            .map(|place| usize::from(*place) - 1)
    }
}

/// The outbound a flow goes to, and how it came to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RoutedNode {
    pub(crate) node: OutboundNodeId,
    pub(crate) path: RoutePath,
}

impl RoutedNode {
    /// Notes that the rules of `revision` led there.
    pub(crate) fn by_rules_of(self, revision: u64) -> Self {
        Self {
            path: self.path.by_rules_of(revision),
            ..self
        }
    }
}

impl From<OutboundNodeId> for RoutedNode {
    /// For a flow that no rule led there.
    fn from(node: OutboundNodeId) -> Self {
        Self {
            node,
            path: RoutePath::default(),
        }
    }
}

/// What a leaf said the last time it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// It was never asked.
    Unknown,
    /// It keeps silent while flows need it. It may answer yet.
    Late,
    /// It did not answer.
    Nothing,
    In(Duration),
}

impl Answer {
    const UNKNOWN: u32 = 0;
    const LATE: u32 = 1;
    const NOTHING: u32 = 2;
    const IN: u32 = 3;

    fn encode(self) -> u32 {
        match self {
            Self::Unknown => Self::UNKNOWN,
            Self::Late => Self::LATE,
            Self::Nothing => Self::NOTHING,
            Self::In(delay) => u32::try_from(delay.as_millis())
                .unwrap_or(u32::MAX)
                .saturating_add(Self::IN),
        }
    }

    fn decode(value: u32) -> Self {
        match value {
            Self::UNKNOWN => Self::Unknown,
            Self::LATE => Self::Late,
            Self::NOTHING => Self::Nothing,
            delay => Self::In(Duration::from_millis(u64::from(delay - Self::IN))),
        }
    }

    /// Flows had better go elsewhere.
    pub(crate) fn is_dead(self) -> bool {
        matches!(self, Self::Late | Self::Nothing)
    }

    pub(crate) fn delay(self) -> Option<Duration> {
        match self {
            Self::In(delay) => Some(delay),
            _ => None,
        }
    }
}

/// What a balancer with `members` does now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundGroupSnapshot {
    /// The member its flows go by; `None` where they are spread over those
    /// that answer.
    pub current: Option<String>,
    /// The outbound `current` is, or the one it leads to as a group itself.
    pub outbound: Option<String>,
    /// All its members, in their order.
    pub members: Vec<OutboundGroupMember>,
}

/// A member of a group and what is known of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundGroupMember {
    pub tag: String,
    /// The outbound it is, or the one it leads to now as a group itself.
    pub outbound: Option<String>,
    pub answer: OutboundGroupAnswer,
    /// How long the answer took from the request written to its first bytes,
    /// over what was open by then. `None` with no answer.
    pub round_trip: Option<Duration>,
}

/// What a member said the last time it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundGroupAnswer {
    NotAsked,
    Silent,
    In(Duration),
}

impl From<Answer> for OutboundGroupAnswer {
    fn from(answer: Answer) -> Self {
        match answer {
            Answer::Unknown => Self::NotAsked,
            Answer::Late | Answer::Nothing => Self::Silent,
            Answer::In(delay) => Self::In(delay),
        }
    }
}

/// What the configuration says of its groups, beside their members in
/// [`super::OutboundSelectorGroup`]. Empty without groups.
#[derive(Debug, Default)]
pub(super) struct GroupPlan {
    /// The different ways members are asked. Groups that ask alike share the
    /// answers.
    checks: Box<[RoutingGroupCheck]>,
    /// By balancer; `None` for one in Xray's form.
    groups: Box<[Option<Group>]>,
    /// The groups, each after those that stand in it.
    order: Box<[usize]>,
}

#[derive(Debug)]
struct Group {
    /// The member it goes by until one is chosen, and whether the
    /// configuration named it.
    first: (usize, bool),
    /// How its members are asked, as an index into the checks.
    asked: usize,
    /// Whether their answers decide where flows go: then they are asked
    /// without the host, too.
    goes_by_answers: bool,
    /// What tells its members apart to `bySite`: a hash of each one's tag.
    hashes: Box<[u64]>,
}

/// The members of `balancer` by their tags, in its order; `groups` are the
/// balancers a tag may name when no outbound has it. A tag nobody has, which
/// the parser refuses, is left out.
pub(super) fn members<'a>(
    balancer: &'a RoutingBalancer,
    outbounds: &HashMap<String, OutboundNodeId>,
    groups: &HashMap<&str, OutboundNodeId>,
) -> Vec<(&'a str, OutboundNodeId)> {
    balancer
        .members
        .iter()
        .filter_map(|tag| {
            let node = outbounds.get(tag).or_else(|| groups.get(tag.as_str()))?;
            Some((tag.as_str(), *node))
        })
        .collect()
}

impl GroupPlan {
    /// The plan of `balancers`, whose resolved members are `members` and
    /// whose nodes follow the `leaf_count` outbounds. A group that leads back
    /// to itself, which the parser refuses, leaves no group at all.
    pub(super) fn new(
        balancers: &[RoutingBalancer],
        members: &[&[OutboundNodeId]],
        nodes: &[OutboundNode],
        leaf_count: usize,
    ) -> Self {
        if balancers.iter().all(|balancer| balancer.members.is_empty()) {
            return Self::default();
        }
        let mut checks: Vec<RoutingGroupCheck> = Vec::new();
        let mut groups = Vec::with_capacity(balancers.len());
        for (balancer, members) in balancers.iter().zip(members) {
            if members.is_empty() || balancer.members.is_empty() {
                groups.push(None);
                continue;
            }
            let tags: Vec<&str> = members
                .iter()
                .map(|member| nodes[member.index].tag().unwrap_or_default())
                .collect();
            let named = balancer
                .first
                .as_deref()
                .and_then(|first| tags.iter().position(|tag| *tag == first));
            let Some(check) = balancer.strategy.check() else {
                groups.push(None);
                continue;
            };
            let asked = checks
                .iter()
                .position(|known| known == check)
                .unwrap_or_else(|| {
                    checks.push(check.clone());
                    checks.len() - 1
                });
            groups.push(Some(Group {
                first: (named.unwrap_or(0), named.is_some()),
                asked,
                goes_by_answers: balancer.strategy.goes_by_answers(),
                hashes: tags.iter().map(|tag| hash(tag.as_bytes())).collect(),
            }));
        }
        let Some(order) = inner_first(members, &groups, leaf_count) else {
            return Self::default();
        };
        Self {
            checks: checks.into(),
            groups: groups.into(),
            order: order.into(),
        }
    }
}

/// The groups, each after those that stand in it, or `None` when one leads
/// back to itself.
fn inner_first(
    members: &[&[OutboundNodeId]],
    groups: &[Option<Group>],
    leaf_count: usize,
) -> Option<Vec<usize>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Seen {
        Not,
        Open,
        Done,
    }
    let mut seen = vec![Seen::Not; groups.len()];
    let mut order = Vec::with_capacity(groups.len());
    for start in 0..groups.len() {
        if groups[start].is_none() || seen[start] != Seen::Not {
            continue;
        }
        seen[start] = Seen::Open;
        let mut open = vec![(start, 0)];
        while let Some((group, looked)) = open.last_mut() {
            let Some(member) = members[*group].get(*looked) else {
                seen[*group] = Seen::Done;
                order.push(*group);
                open.pop();
                continue;
            };
            *looked += 1;
            let Some(inner) = member.index.checked_sub(leaf_count) else {
                continue;
            };
            match seen[inner] {
                Seen::Open => return None,
                Seen::Not if groups[inner].is_some() => {
                    seen[inner] = Seen::Open;
                    open.push((inner, 0));
                }
                _ => {}
            }
        }
    }
    Some(order)
}

/// What changes in the groups while the core runs. Empty without groups.
#[derive(Debug)]
pub(super) struct GroupState {
    /// By check, what each leaf answered.
    answers: Box<[Box<[AtomicU32]>]>,
    /// By check, the round trip of each leaf's last answer, in milliseconds.
    /// It says something only beside an [`Answer::In`].
    round_trips: Box<[Box<[AtomicU32]>]>,
    /// By balancer, the member its strategy chose, plus one; zero before.
    present: Box<[AtomicUsize]>,
    /// By balancer, whether a flow went by it since its members were asked.
    used: Box<[AtomicBool]>,
    /// The leaves that flows failed through.
    failures: FailureReports,
    /// Wakes the checks for a use or a choice.
    wake: Notify,
}

impl GroupState {
    pub(super) fn new(plan: &GroupPlan, leaf_count: usize) -> Self {
        let leaf_count = if plan.groups.is_empty() {
            0
        } else {
            leaf_count
        };
        let by_check = |value: u32| -> Box<[Box<[AtomicU32]>]> {
            let leaves = |_| (0..leaf_count).map(|_| AtomicU32::new(value)).collect();
            plan.checks.iter().map(leaves).collect()
        };
        Self {
            answers: by_check(Answer::UNKNOWN),
            round_trips: by_check(0),
            present: plan
                .groups
                .iter()
                .map(|group| match group {
                    // A member the configuration names is as good as chosen:
                    // it stays until it is asked.
                    Some(Group {
                        first: (first, true),
                        ..
                    }) => AtomicUsize::new(first + 1),
                    _ => AtomicUsize::new(0),
                })
                .collect(),
            used: plan.groups.iter().map(|_| AtomicBool::new(false)).collect(),
            failures: FailureReports::new(leaf_count),
            wake: Notify::new(),
        }
    }

    pub(super) fn report_failure(&self, leaf: usize) {
        self.failures.report(leaf);
    }
}

/// Selection within groups, and what the checks and the application need of
/// it. `index` is a balancer's index in the configuration everywhere.
impl OutboundSelectionOverlay {
    fn group(&self, index: usize) -> Option<&Group> {
        self.graph.groups.groups.get(index)?.as_ref()
    }

    pub(super) fn has_members(&self, index: usize) -> bool {
        self.graph
            .config
            .routing
            .balancers
            .get(index)
            .is_some_and(|balancer| !balancer.members.is_empty())
    }

    fn members(&self, index: usize) -> &[OutboundNodeId] {
        self.graph.selector_groups[index].members()
    }

    fn strategy(&self, index: usize) -> &RoutingBalancerStrategy {
        self.graph.selector_groups[index].strategy()
    }

    /// The group `node` is, if it is none of the outbounds.
    fn inner_group(&self, node: OutboundNodeId) -> Option<usize> {
        node.index.checked_sub(self.graph.leaf_count)
    }

    /// The outbound the group sends a flow to `site` through. Every group on
    /// the way is added to `path`.
    pub(super) fn select_in_group(
        &self,
        index: usize,
        site: FlowSite<'_>,
        path: &mut GroupPath,
    ) -> Result<OutboundNodeId, CoreError> {
        let mut index = index;
        loop {
            path.push(index);
            // No group leads back to itself: `GroupPlan::new`.
            let group = self.group(index).ok_or(CoreError::NoSupportedOutbound)?;
            if group.goes_by_answers {
                self.note_use(index);
            }
            let member = match self.strategy(index) {
                RoutingBalancerStrategy::BySite { .. } => self
                    .living_choice(index)
                    .unwrap_or_else(|| self.member_for_site(index, group, site)),
                RoutingBalancerStrategy::InTurn { .. } => self
                    .living_choice(index)
                    .unwrap_or_else(|| self.member_in_turn(index)),
                _ => self.standing_member(index, group),
            };
            let node = self.members(index)[member];
            match self.inner_group(node) {
                Some(inner) => index = inner,
                None => return Ok(node),
            }
        }
    }

    fn note_use(&self, index: usize) {
        let used = &self.group_state.used[index];
        if !used.load(Ordering::Relaxed) && !used.swap(true, Ordering::AcqRel) {
            self.group_state.wake.notify_one();
        }
    }

    /// The member the application chose.
    fn chosen_member(&self, index: usize) -> Option<usize> {
        self.groups[index]
            .override_member
            .load(Ordering::Acquire)
            .checked_sub(1)
    }

    /// The member the application chose in a group that chooses by itself:
    /// it holds while it answers.
    fn living_choice(&self, index: usize) -> Option<usize> {
        self.chosen_member(index)
            .filter(|member| !self.member_answer(index, *member).is_dead())
    }

    fn present_member(&self, index: usize) -> Option<usize> {
        self.group_state.present[index]
            .load(Ordering::Acquire)
            .checked_sub(1)
    }

    /// The member that stands for the group where no flow is asked about:
    /// the one all flows go by, or the first that answers of those they are
    /// spread over.
    fn standing_member(&self, index: usize, group: &Group) -> usize {
        match self.strategy(index) {
            RoutingBalancerStrategy::Fastest { .. }
            | RoutingBalancerStrategy::FirstAlive { .. } => self
                .living_choice(index)
                .or_else(|| self.present_member(index))
                .unwrap_or(group.first.0),
            RoutingBalancerStrategy::BySite { .. } | RoutingBalancerStrategy::InTurn { .. } => self
                .living_choice(index)
                .or_else(|| {
                    (0..group.hashes.len())
                        .find(|member| !self.member_answer(index, *member).is_dead())
                })
                .unwrap_or(0),
            _ => self.chosen_member(index).unwrap_or(group.first.0),
        }
    }

    /// The outbound that stands for `node`: itself, or the end of the chain
    /// that begins with the group it is.
    fn end_of(&self, mut node: OutboundNodeId) -> Option<OutboundNodeId> {
        while let Some(index) = self.inner_group(node) {
            node = self.members(index)[self.standing_member(index, self.group(index)?)];
        }
        Some(node)
    }

    /// The loopback outbounds by which a flow may leave balancer `index`, and
    /// from which the rules lead it on.
    pub(super) fn loopbacks(&self, index: usize) -> Vec<OutboundNodeId> {
        let graph = &self.graph;
        let mut balancers = vec![index];
        let mut loopbacks = Vec::new();
        let mut at = 0;
        while let Some(&index) = balancers.get(at) {
            at += 1;
            let balancer = &graph.selector_groups[index];
            // Where nobody is chosen.
            let fallback = match balancer.fallback_tag() {
                Some(tag) => graph.node_for_tag(tag),
                None => graph.default_node(),
            };
            for node in balancer.members().iter().copied().chain(fallback) {
                if graph.nodes[node.index].kind() == OutboundNodeKind::Loopback {
                    loopbacks.push(node);
                }
                if let Some(inner) = self.inner_group(node) {
                    if !balancers.contains(&inner) {
                        balancers.push(inner);
                    }
                }
            }
        }
        loopbacks
    }

    /// What a member said the last time it was asked as the group has it.
    fn member_answer(&self, index: usize, member: usize) -> Answer {
        let Some(group) = self.group(index) else {
            return Answer::Unknown;
        };
        self.end_of(self.members(index)[member])
            .map_or(Answer::Nothing, |leaf| self.answer(group.asked, leaf.index))
    }

    /// What a host is shown of group `index`; `None` for a balancer in
    /// Xray's form.
    pub(super) fn group_snapshot(&self, index: usize) -> Option<OutboundGroupSnapshot> {
        let group = self.group(index)?;
        let tag = |node: OutboundNodeId| {
            self.graph
                .nodes
                .get(node.index)
                .and_then(|node| node.tag())
                .unwrap_or_default()
                .to_owned()
        };
        let current = match self.strategy(index) {
            RoutingBalancerStrategy::BySite { .. } | RoutingBalancerStrategy::InTurn { .. } => {
                self.living_choice(index)
            }
            _ => Some(self.standing_member(index, group)),
        };
        let members = self.members(index);
        Some(OutboundGroupSnapshot {
            current: current.map(|member| tag(members[member])),
            outbound: current
                .and_then(|member| self.end_of(members[member]))
                .map(tag),
            members: members
                .iter()
                .enumerate()
                .map(|(member, node)| {
                    let end = self.end_of(*node);
                    let answer = self.member_answer(index, member);
                    let round_trip = |leaf: OutboundNodeId| {
                        let millis = &self.group_state.round_trips[group.asked][leaf.index];
                        Duration::from_millis(millis.load(Ordering::Acquire).into())
                    };
                    OutboundGroupMember {
                        tag: tag(*node),
                        outbound: end.map(tag),
                        answer: answer.into(),
                        round_trip: answer.delay().and(end).map(round_trip),
                    }
                })
                .collect(),
        })
    }

    pub(crate) fn answer(&self, check: usize, leaf: usize) -> Answer {
        Answer::decode(self.group_state.answers[check][leaf].load(Ordering::Acquire))
    }

    /// Whichever of the living members has the greatest weight for the site:
    /// one that dies moves its own sites alone, and they come back with it.
    fn member_for_site(&self, index: usize, group: &Group, site: FlowSite<'_>) -> usize {
        let site = site_hash(site);
        let heaviest = |living: bool| {
            group
                .hashes
                .iter()
                .enumerate()
                .filter(|(member, _)| !living || !self.member_answer(index, *member).is_dead())
                .max_by_key(|(_, hash)| mix(site ^ **hash))
                .map(|(member, _)| member)
        };
        heaviest(true).or_else(|| heaviest(false)).unwrap_or(0)
    }

    fn member_in_turn(&self, index: usize) -> usize {
        let count = self.members(index).len();
        let turn = self.groups[index]
            .round_robin_cursor
            .fetch_add(1, Ordering::Relaxed);
        let start = usize::try_from(turn % count as u64).expect("a remainder of a usize fits it");
        (0..count)
            .map(|step| (start + step) % count)
            .find(|member| !self.member_answer(index, *member).is_dead())
            .unwrap_or(start)
    }

    /// Brings the members the strategies chose up to date with the answers.
    /// Before a round of asks is over, `finally` is false, and a group leaves
    /// a member only if it has none yet or that one is dead.
    pub(crate) fn decide_groups(&self, finally: bool) {
        let _update = self
            .update_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut changed = false;
        // A group is decided after those in it, by where they lead now.
        for &index in &self.graph.groups.order {
            let Some(chosen) = self.decide(index, finally) else {
                continue;
            };
            let present = &self.group_state.present[index];
            changed |= present.swap(chosen + 1, Ordering::AcqRel) != chosen + 1;
        }
        if changed {
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The member that group `index` should go by, if the answers name one.
    fn decide(&self, index: usize, finally: bool) -> Option<usize> {
        let present = self.present_member(index);
        let answers =
            || (0..self.members(index).len()).map(|member| self.member_answer(index, member));
        match self.strategy(index) {
            RoutingBalancerStrategy::FirstAlive { .. } => {
                // One that was not asked yet is no worse than the next.
                answers().position(|answer| !answer.is_dead())
            }
            RoutingBalancerStrategy::Fastest { tolerance, .. } => {
                let (delay, best) = answers()
                    .enumerate()
                    .filter_map(|(member, answer)| Some((answer.delay()?, member)))
                    .min()?;
                let Some(present) = present else {
                    return Some(best);
                };
                let stays = match self.member_answer(index, present) {
                    Answer::In(now) => !finally || now <= delay.saturating_add(*tolerance),
                    Answer::Unknown => true,
                    Answer::Late | Answer::Nothing => false,
                };
                Some(if stays { present } else { best })
            }
            _ => None,
        }
    }

    // What the checks need.

    pub(crate) fn group_checks(&self) -> &[RoutingGroupCheck] {
        &self.graph.groups.checks
    }

    /// Whether a group goes by answers, so that somebody has to ask.
    pub(crate) fn has_checks(&self) -> bool {
        self.graph
            .groups
            .groups
            .iter()
            .flatten()
            .any(|group| group.goes_by_answers)
    }

    /// The group called `tag`, and the check its members are asked by; `None`
    /// for a balancer in Xray's form.
    pub(crate) fn group_to_ask(&self, tag: &str) -> Option<(usize, usize)> {
        let (index, _) = self.group_for_tag(tag).ok()?;
        Some((index, self.group(index)?.asked))
    }

    /// The groups that go by the answers to `check`.
    pub(crate) fn groups_of_check(&self, check: usize) -> Vec<usize> {
        (0..self.graph.groups.groups.len())
            .filter(|index| {
                self.group(*index)
                    .is_some_and(|group| group.goes_by_answers && group.asked == check)
            })
            .collect()
    }

    /// The outbounds that answer for the members of group `index`, in order.
    pub(crate) fn leaves_of_group(&self, index: usize) -> Vec<usize> {
        self.members(index)
            .iter()
            .filter_map(|member| Some(self.end_of(*member)?.index))
            .collect()
    }

    /// The outbound that the flows of group `index` go through; `None` where
    /// they are spread over several.
    pub(crate) fn carrying_leaf(&self, index: usize) -> Option<usize> {
        let group = self.group(index)?;
        let member = match self.strategy(index) {
            RoutingBalancerStrategy::BySite { .. } | RoutingBalancerStrategy::InTurn { .. } => {
                self.living_choice(index)?
            }
            _ => self.standing_member(index, group),
        };
        Some(self.end_of(self.members(index)[member])?.index)
    }

    /// The outbounds that flows of group `index` go through: one, or those
    /// of every living member where they are spread.
    pub(crate) fn carrying_leaves(&self, index: usize) -> Vec<usize> {
        match self.carrying_leaf(index) {
            Some(leaf) => vec![leaf],
            None => self.successors(index, usize::MAX),
        }
    }

    /// The outbounds of the group's living members, as many as `count`, the
    /// one it would go by first.
    pub(crate) fn successors(&self, index: usize, count: usize) -> Vec<usize> {
        let mut living: Vec<_> = self
            .members(index)
            .iter()
            .enumerate()
            .map(|(member, node)| (self.member_answer(index, member), *node))
            .filter(|(answer, _)| !answer.is_dead())
            .collect();
        if matches!(
            self.strategy(index),
            RoutingBalancerStrategy::Fastest { .. }
        ) {
            living.sort_by_key(|(answer, _)| answer.delay().unwrap_or(Duration::MAX));
        }
        living
            .into_iter()
            .take(count)
            .filter_map(|(_, node)| Some(self.end_of(node)?.index))
            .collect()
    }

    /// Whether leaf `index` has somebody to ask: a server of its own, or the
    /// device's own network.
    pub(crate) fn leaf_answers(&self, index: usize) -> bool {
        !matches!(
            self.graph.nodes[index].kind(),
            OutboundNodeKind::Blackhole | OutboundNodeKind::Dns | OutboundNodeKind::Loopback
        )
    }

    pub(crate) fn leaf_tag(&self, index: usize) -> Option<&str> {
        self.graph.nodes.get(index)?.tag()
    }

    pub(crate) fn record_answer(&self, check: usize, leaf: usize, answer: Answer) {
        self.group_state.answers[check][leaf].store(answer.encode(), Ordering::Release);
        self.revision.fetch_add(1, Ordering::AcqRel);
    }

    /// Notes what `leaf` answered when it was asked, `None` for nothing.
    pub(crate) fn record_heard(&self, check: usize, leaf: usize, heard: Option<ProbeTimes>) {
        let answer = match heard {
            Some(times) => {
                let millis = u32::try_from(times.round_trip.as_millis()).unwrap_or(u32::MAX);
                self.group_state.round_trips[check][leaf].store(millis, Ordering::Release);
                Answer::In(times.delay)
            }
            None => Answer::Nothing,
        };
        self.record_answer(check, leaf, answer);
    }

    /// Whether a flow went by group `index` since this was last asked.
    pub(crate) fn take_use(&self, index: usize) -> bool {
        self.group_state.used[index].swap(false, Ordering::AcqRel)
    }

    pub(crate) fn is_used(&self, index: usize) -> bool {
        self.group_state.used[index].load(Ordering::Acquire)
    }

    pub(crate) fn group_failures(&self) -> &FailureReports {
        &self.group_state.failures
    }

    /// Has the flows that fail through an outbound with a server of its own
    /// report it.
    pub(crate) fn watch_group_failures(&self, watched: bool) {
        for node in &self.graph.nodes[..self.graph.leaf_count] {
            if reaches_its_own_server(node.kind()) {
                self.group_state.failures.watch(node.id.index, watched);
            }
        }
    }

    /// The outbounds reported since this was last asked.
    pub(crate) fn take_group_failures(&self) -> Vec<usize> {
        let failures = &self.group_state.failures;
        (0..self.graph.leaf_count)
            .filter(|leaf| failures.take(*leaf))
            .collect()
    }

    pub(crate) fn group_wake(&self) -> Notified<'_> {
        self.group_state.wake.notified()
    }

    /// The application chose another member somewhere: what stands for a
    /// group may be an outbound nobody asked yet.
    pub(super) fn choice_changed(&self) {
        if self.has_checks() {
            self.group_state.wake.notify_one();
        }
    }
}

/// FNV-1a.
fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte.to_ascii_lowercase())).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Spreads every bit of `value` over all the others: the last step of
/// SplitMix64.
fn mix(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn site_hash(site: FlowSite<'_>) -> u64 {
    match (site.domain, site.ip) {
        (Some(domain), _) => hash(site_of(domain).as_bytes()),
        (None, Some(IpAddr::V4(ip))) => hash(&ip.octets()),
        (None, Some(IpAddr::V6(ip))) => hash(&ip.octets()),
        (None, None) => hash(&[]),
    }
}

/// What the names of one site share: the last two labels, or the last three
/// where a country registers under `co`, `com` and the like. Two sites of a
/// registry this does not know go through the same member, no worse.
fn site_of(domain: &str) -> &str {
    const REGISTRIES: [&str; 12] = [
        "ac", "co", "com", "edu", "go", "gob", "gov", "mil", "ne", "net", "or", "org",
    ];
    let domain = domain.trim_end_matches('.');
    let mut dots = domain.rmatch_indices('.').map(|(at, _)| at);
    let (Some(last), Some(second)) = (dots.next(), dots.next()) else {
        return domain;
    };
    let country = domain.len() - last - 1 == 2;
    let under = &domain[second + 1..last];
    if country
        && REGISTRIES
            .iter()
            .any(|name| name.eq_ignore_ascii_case(under))
    {
        return dots.next().map_or(domain, |third| &domain[third + 1..]);
    }
    &domain[second + 1..]
}
