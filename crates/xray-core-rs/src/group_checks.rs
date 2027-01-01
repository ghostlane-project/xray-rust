//! Asks the members of the groups whether they answer and how fast, so that
//! the groups that choose by themselves have something to go by.
//!
//! Nobody is asked before a flow goes by a group, nor while none does, so
//! that a phone in a pocket sleeps. Members are asked in rounds: all of them
//! at the first use and then at every interval, and only the one that flows
//! go through when they fail. What a round hears is written to the
//! selection, which decides; see [`crate::outbound::groups`].

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::{Id, JoinSet};
use tokio::time::Instant;
use xray_config::RoutingGroupCheck;
use xray_transport::{memory_class, DnsResolver, MemoryClass, TransportDialer};

use crate::health::{network_changed, sleep_until_due, wait_for_shutdown};
use crate::outbound::groups::Answer;
use crate::outbound::{OutboundRouter, OutboundSelectionOverlay};
use crate::startup_probe::{
    run_health_probe, ProbePath, ProbeRequest, ProbeStatusPolicy, StartupProbeOptions,
};

/// How long a member that flows are waiting for may keep silent before they
/// try another that answers.
const PATIENCE: Duration = Duration::from_millis(1_500);
/// How long after a round for failed flows the next such round may begin, and
/// how long a round waits after one that nobody answered. The second wait
/// doubles, up to the interval.
const REST: Duration = Duration::from_secs(10);
/// The longest wait after a round nobody answered when no interval says it.
const LONGEST_REST: Duration = Duration::from_secs(300);
/// A new network is given this long to carry traffic.
const NETWORK_SETTLE: Duration = Duration::from_secs(1);
/// How many members are asked at once when the one in use is dead.
const SUCCESSORS: usize = 3;

/// One question to one outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ask {
    check: usize,
    leaf: usize,
    round: u64,
}

/// Why members are asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// A flow goes by one of the groups for the first time.
    FirstUse,
    /// The interval is over, or what was heard before is of another network.
    Clock,
    /// Flows failed through a member.
    Failure,
    /// A group now leads to an outbound that was never asked.
    NewMember,
}

impl Why {
    /// Flows are waiting: a silent member is left before its time is over.
    fn is_urgent(self) -> bool {
        matches!(self, Self::FirstUse | Self::Failure)
    }
}

#[derive(Debug)]
struct Round {
    number: u64,
    why: Why,
    waiting: VecDeque<usize>,
    /// Asked and not heard from, and since when.
    asked: Vec<(usize, Instant)>,
    heard: HashSet<usize>,
    /// Asked for the second time.
    again: HashSet<usize>,
    somebody_answered: bool,
}

impl Round {
    /// Whether `leaf` was asked in it, or is going to be.
    fn knows(&self, leaf: usize) -> bool {
        self.heard.contains(&leaf)
            || self.waiting.contains(&leaf)
            || self.asked.iter().any(|(asked, _)| *asked == leaf)
    }
}

/// The rounds of one way to ask.
#[derive(Debug)]
struct Rounds {
    spec: RoutingGroupCheck,
    /// The groups that go by it.
    groups: Vec<usize>,
    round: Option<Round>,
    /// When all members were last asked, or `None` before the first use.
    began: Option<Instant>,
    /// What was heard is no good: all are asked again as soon as they may.
    outdated: bool,
    /// Flows wanted a round that a change of network cut short.
    cut_short: bool,
    /// No round begins before.
    rest_until: Option<Instant>,
    /// How long to rest after the next round that nobody answers.
    rest: Duration,
    /// The outbounds flows failed through.
    failed: HashSet<usize>,
}

/// Who is asked when, without the asking.
struct Schedule {
    selection: Arc<OutboundSelectionOverlay>,
    checks: Vec<Rounds>,
    /// The number of the last round begun.
    rounds: u64,
    /// The check whose turn it is to ask.
    turn: usize,
}

impl Schedule {
    fn new(selection: Arc<OutboundSelectionOverlay>) -> Self {
        let checks: Vec<Rounds> = selection
            .group_checks()
            .iter()
            .enumerate()
            .map(|(check, spec)| Rounds {
                spec: spec.clone(),
                groups: selection.groups_of_check(check),
                round: None,
                began: None,
                outdated: false,
                cut_short: false,
                rest_until: None,
                rest: REST,
                failed: HashSet::new(),
            })
            .collect();
        selection.watch_group_failures(true);
        Self {
            selection,
            checks,
            rounds: 0,
            turn: 0,
        }
    }

    /// Does what the time has come for.
    fn tick(&mut self, now: Instant) {
        for leaf in self.selection.take_group_failures() {
            for check in &mut self.checks {
                check.failed.insert(leaf);
            }
        }
        for check in 0..self.checks.len() {
            if self.checks[check].round.is_some() {
                self.leave_the_silent(check, now);
            } else if let Some((why, leaves)) = self.due(check, now) {
                self.begin(check, why, leaves, now);
            }
        }
    }

    /// Whether flows go by the groups of `check`, or it does not care.
    fn is_needed(&self, check: usize) -> bool {
        let check = &self.checks[check];
        !check.spec.lazy
            || check.cut_short
            || check
                .groups
                .iter()
                .any(|group| self.selection.is_used(*group))
    }

    /// The round that `check` needs now, and whom it asks.
    fn due(&mut self, check: usize, now: Instant) -> Option<(Why, Vec<usize>)> {
        let failed = self.failed_carriers(check);
        let rounds = &self.checks[check];
        if rounds.rest_until.is_some_and(|until| now < until) {
            return None;
        }
        if self.is_needed(check) {
            let Some(began) = rounds.began else {
                return Some((Why::FirstUse, self.everybody(check)));
            };
            let interval = rounds.spec.interval;
            if rounds.outdated || (!interval.is_zero() && now >= began + interval) {
                return Some((Why::Clock, self.everybody(check)));
            }
            let strangers: Vec<usize> = self
                .everybody(check)
                .into_iter()
                .filter(|leaf| self.selection.answer(check, *leaf) == Answer::Unknown)
                .collect();
            if !strangers.is_empty() {
                return Some((Why::NewMember, strangers));
            }
        }
        (!failed.is_empty()).then_some((Why::Failure, failed))
    }

    /// The outbounds that flows failed through and still go through by a
    /// group of `check`. Of the others, a round of everybody will tell.
    fn failed_carriers(&mut self, check: usize) -> Vec<usize> {
        if self.checks[check].failed.is_empty() {
            return Vec::new();
        }
        let carriers: HashSet<usize> = self.checks[check]
            .groups
            .iter()
            .flat_map(|group| self.selection.carrying_leaves(*group))
            .collect();
        let rounds = &mut self.checks[check];
        rounds.failed.retain(|leaf| carriers.contains(leaf));
        rounds.failed.iter().copied().collect()
    }

    /// The outbounds behind the members of every group of `check`, those
    /// that flows go through now first.
    fn everybody(&self, check: usize) -> Vec<usize> {
        let groups = &self.checks[check].groups;
        let carriers = groups
            .iter()
            .filter_map(|group| self.selection.carrying_leaf(*group));
        let members = groups
            .iter()
            .flat_map(|group| self.selection.leaves_of_group(*group));
        let mut seen = HashSet::new();
        carriers
            .chain(members)
            .filter(|leaf| seen.insert(*leaf))
            .collect()
    }

    fn begin(&mut self, check: usize, why: Why, leaves: Vec<usize>, now: Instant) {
        self.rounds += 1;
        let number = self.rounds;
        let rounds = &mut self.checks[check];
        if matches!(why, Why::FirstUse | Why::Clock) {
            rounds.began = Some(now);
            rounds.outdated = false;
            rounds.cut_short = false;
            rounds.failed.clear();
            for group in &rounds.groups {
                self.selection.take_use(*group);
            }
        }
        for leaf in &leaves {
            rounds.failed.remove(leaf);
        }
        rounds.round = Some(Round {
            number,
            why,
            waiting: VecDeque::new(),
            asked: Vec::new(),
            heard: HashSet::new(),
            again: HashSet::new(),
            somebody_answered: false,
        });
        self.ask_these(check, leaves);
        self.go_on(check, now);
    }

    /// Puts `leaves` in the round's line, each once a round. One that leads
    /// nowhere, as `block` does, is not asked: it never answers.
    fn ask_these(&mut self, check: usize, leaves: Vec<usize>) {
        let Some(round) = self.checks[check].round.as_mut() else {
            return;
        };
        for leaf in leaves {
            if round.knows(leaf) {
                continue;
            }
            if self.selection.leaf_answers(leaf) {
                round.waiting.push_back(leaf);
            } else {
                round.heard.insert(leaf);
                self.selection.record_answer(check, leaf, Answer::Nothing);
            }
        }
    }

    /// The next question, each check in its turn.
    fn next(&mut self, now: Instant) -> Option<Ask> {
        for _ in 0..self.checks.len() {
            let check = self.turn % self.checks.len();
            self.turn = check + 1;
            if let Some(round) = self.checks[check].round.as_mut() {
                if let Some(leaf) = round.waiting.pop_front() {
                    round.asked.push((leaf, now));
                    return Some(Ask {
                        check,
                        leaf,
                        round: round.number,
                    });
                }
            }
        }
        None
    }

    /// Takes the answer to `ask`, or `None` for none.
    fn hear(&mut self, ask: Ask, delay: Option<Duration>, now: Instant) {
        let Ask { check, leaf, .. } = ask;
        let carries = self.carries(check, leaf);
        let Some(round) = self.checks[check]
            .round
            .as_mut()
            .filter(|round| round.number == ask.round)
        else {
            return;
        };
        round.asked.retain(|(asked, _)| *asked != leaf);
        let answer = match delay {
            Some(delay) => {
                round.somebody_answered = true;
                Answer::In(delay)
            }
            None => {
                // No flow complained of it, and a phone that wakes up may not
                // have its network yet.
                let answered_before = self.selection.answer(check, leaf).delay().is_some();
                if round.why == Why::Clock && carries && answered_before && round.again.insert(leaf)
                {
                    round.waiting.push_back(leaf);
                    return;
                }
                Answer::Nothing
            }
        };
        round.heard.insert(leaf);
        self.checks[check].failed.remove(&leaf);
        self.selection.record_answer(check, leaf, answer);
        self.go_on(check, now);
    }

    fn carries(&self, check: usize, leaf: usize) -> bool {
        self.checks[check]
            .groups
            .iter()
            .any(|group| self.selection.carrying_leaves(*group).contains(&leaf))
    }

    /// Draws from what was heard so far whatever follows from it.
    fn go_on(&mut self, check: usize, now: Instant) {
        let Some(round) = self.checks[check].round.as_ref() else {
            return;
        };
        self.selection.decide_groups(false);
        if round.why == Why::Failure {
            // Whoever takes over from a dead member has to answer as well,
            // and those after it are asked along with it.
            let next: Vec<usize> = self.checks[check]
                .groups
                .iter()
                .filter(|group| {
                    self.selection
                        .carrying_leaf(**group)
                        .is_some_and(|leaf| !round.knows(leaf))
                })
                .flat_map(|group| self.selection.successors(*group, SUCCESSORS))
                .collect();
            self.ask_these(check, next);
        }
        let Rounds { round, groups, .. } = &mut self.checks[check];
        let Some(round) = round.as_mut() else {
            return;
        };
        if round.waiting.is_empty() && round.asked.is_empty() {
            self.end(check, now);
            return;
        }
        // Flows are on their way to these.
        for leaf in groups
            .iter()
            .filter_map(|group| self.selection.carrying_leaf(*group))
        {
            if let Some(at) = round.waiting.iter().position(|waiting| *waiting == leaf) {
                round.waiting.remove(at);
                round.waiting.push_front(leaf);
            }
        }
    }

    fn end(&mut self, check: usize, now: Instant) {
        let rounds = &mut self.checks[check];
        let Some(round) = rounds.round.take() else {
            return;
        };
        if round.somebody_answered {
            rounds.rest = REST;
            rounds.rest_until = (round.why == Why::Failure).then(|| now + REST);
        } else {
            // All of them at once is the device's own network, more likely.
            let longest = match rounds.spec.interval {
                Duration::ZERO => LONGEST_REST,
                interval => interval.max(REST),
            };
            rounds.outdated = true;
            rounds.rest_until = Some(now + rounds.rest);
            rounds.rest = (rounds.rest * 2).min(longest);
        }
        self.selection.decide_groups(true);
    }

    /// In a round that flows are waiting for, a member they go through and
    /// that has kept silent for [`PATIENCE`] counts as dead until it speaks.
    fn leave_the_silent(&mut self, check: usize, now: Instant) {
        // One that is left may make way for another as silent.
        loop {
            let silent = self
                .silent_carriers(check)
                .find(|(_, since)| now >= *since + PATIENCE);
            let Some((leaf, _)) = silent else {
                return;
            };
            self.selection.record_answer(check, leaf, Answer::Late);
            self.go_on(check, now);
        }
    }

    /// The members flows wait for, and when each was asked.
    fn silent_carriers(&self, check: usize) -> impl Iterator<Item = (usize, Instant)> + '_ {
        self.checks[check]
            .round
            .iter()
            .filter(|round| round.why.is_urgent())
            .flat_map(|round| round.asked.iter().copied())
            .filter(move |(leaf, _)| {
                self.selection.answer(check, *leaf) != Answer::Late && self.carries(check, *leaf)
            })
    }

    /// When there will be something to do, if nothing happens before.
    fn wake_at(&mut self, now: Instant) -> Option<Instant> {
        (0..self.checks.len())
            .filter_map(|check| {
                if self.checks[check].round.is_some() {
                    return self
                        .silent_carriers(check)
                        .map(|(_, since)| since + PATIENCE)
                        .min();
                }
                let failed = !self.failed_carriers(check).is_empty();
                let needed = self.is_needed(check);
                let rounds = &self.checks[check];
                let by_clock = match rounds.began {
                    _ if !needed => None,
                    None => Some(now),
                    Some(_) if rounds.outdated => Some(now),
                    Some(_) if rounds.spec.interval.is_zero() => None,
                    Some(began) => Some(began + rounds.spec.interval),
                };
                let due = match by_clock {
                    _ if failed => Some(now),
                    due => due,
                }?;
                Some(rounds.rest_until.map_or(due, |until| due.max(until)))
            })
            .min()
    }

    /// The device moved to another network: what was asked is lost with the
    /// old one, and what was heard says little of the new one.
    fn change_network(&mut self, now: Instant) {
        for rounds in &mut self.checks {
            match rounds.round.take().map(|round| round.why) {
                Some(Why::FirstUse) => {
                    rounds.began = None;
                    rounds.cut_short = true;
                }
                Some(Why::Clock) => rounds.cut_short = true,
                _ => {}
            }
            rounds.outdated = rounds.began.is_some();
            rounds.failed.clear();
            rounds.rest = REST;
            rounds.rest_until = Some(now + NETWORK_SETTLE);
        }
    }
}

impl Drop for Schedule {
    fn drop(&mut self) {
        self.selection.watch_group_failures(false);
    }
}

pub(crate) struct GroupChecksRuntime {
    pub(crate) outbound_router: Arc<OutboundRouter>,
    pub(crate) destination_resolver: Arc<dyn DnsResolver>,
    pub(crate) bootstrap_resolver: Arc<dyn DnsResolver>,
    pub(crate) transport_dialer: Arc<TransportDialer>,
}

/// How many members are asked at once, whatever the number of groups: each
/// one is a connection to another server, with its buffers.
pub(crate) fn asks_at_once() -> usize {
    match memory_class() {
        MemoryClass::Constrained => 4,
        MemoryClass::Standard => 10,
    }
}

pub(crate) async fn run_group_checks(
    runtime: Arc<GroupChecksRuntime>,
    mut shutdown: watch::Receiver<bool>,
) {
    let selection = runtime.outbound_router.selection_handle();
    let mut changes = runtime.transport_dialer.network_changes().observe();
    let mut schedule = Schedule::new(Arc::clone(&selection));
    let mut asks = JoinSet::new();
    let mut questions: HashMap<Id, Ask> = HashMap::new();
    let at_once = asks_at_once();
    loop {
        let now = Instant::now();
        schedule.tick(now);
        while questions.len() < at_once {
            let Some(ask) = schedule.next(now) else {
                break;
            };
            let spec = schedule.checks[ask.check].spec.clone();
            let runtime = Arc::clone(&runtime);
            let task = asks.spawn(async move { ask_leaf(&runtime, &spec, ask.leaf).await });
            questions.insert(task.id(), ask);
        }
        let wake_at = schedule.wake_at(now);
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => return,
            () = network_changed(&mut changes) => {
                asks.abort_all();
                schedule.change_network(Instant::now());
            }
            Some(joined) = asks.join_next_with_id(), if !asks.is_empty() => {
                let (id, delay) = match joined {
                    Ok(answered) => answered,
                    Err(error) => (error.id(), None),
                };
                if let Some(ask) = questions.remove(&id) {
                    schedule.hear(ask, delay, Instant::now());
                }
            }
            () = selection.group_failures().notified() => {}
            () = selection.group_wake() => {}
            () = sleep_until_due(wake_at) => {}
        }
    }
}

/// Asks every member of group `index` now, as `check` has it, for a host that
/// shows them. What is heard is written to the selection as it comes, and
/// the groups that go by the same check make of it what they make of a round
/// of their own. Dropped, it asks nobody any more.
pub(crate) async fn ask_group(runtime: Arc<GroupChecksRuntime>, index: usize, check: usize) {
    let selection = runtime.outbound_router.selection_handle();
    let Some(spec) = selection.group_checks().get(check) else {
        return;
    };
    let mut seen = HashSet::new();
    let mut waiting: VecDeque<usize> = selection
        .leaves_of_group(index)
        .into_iter()
        .filter(|leaf| seen.insert(*leaf))
        .collect();
    let mut asks = JoinSet::new();
    loop {
        while asks.len() < asks_at_once() {
            let Some(leaf) = waiting.pop_front() else {
                break;
            };
            if !selection.leaf_answers(leaf) {
                selection.record_answer(check, leaf, Answer::Nothing);
                continue;
            }
            let (runtime, spec) = (Arc::clone(&runtime), spec.clone());
            asks.spawn(async move { (leaf, ask_leaf(&runtime, &spec, leaf).await) });
        }
        let Some(joined) = asks.join_next().await else {
            break;
        };
        if let Ok((leaf, delay)) = joined {
            let answer = delay.map_or(Answer::Nothing, Answer::In);
            selection.record_answer(check, leaf, answer);
            selection.decide_groups(false);
        }
    }
    selection.decide_groups(true);
}

/// Asks outbound `leaf` as `spec` has it: how long its answer took, or `None`
/// for none or one that does not count.
pub(crate) async fn ask_leaf(
    runtime: &GroupChecksRuntime,
    spec: &RoutingGroupCheck,
    leaf: usize,
) -> Option<Duration> {
    let tag = runtime.outbound_router.selection().leaf_tag(leaf)?;
    run_health_probe(
        &runtime.outbound_router,
        StartupProbeOptions {
            url: spec.url.clone(),
            timeout: spec.timeout,
            outbound_tag: Some(tag.to_owned()),
        },
        ProbeRequest {
            method: "HEAD",
            path: ProbePath::Outbound,
        },
        runtime.destination_resolver.as_ref(),
        runtime.bootstrap_resolver.as_ref(),
        &runtime.transport_dialer,
        if spec.status.is_empty() {
            ProbeStatusPolicy::AnyResponse
        } else {
            ProbeStatusPolicy::OneOf(&spec.status)
        },
    )
    .await
    .ok()
}
