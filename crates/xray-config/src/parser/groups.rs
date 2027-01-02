//! Groups of servers: balancers that name their `members` in order, other
//! balancers among them, and the ways to choose that come with them.
//! Xray-core has none of it.

use super::{parse_xray_duration, Parser};
use crate::surface;
use crate::{RoutingBalancer, RoutingBalancerStrategy, RoutingGroupCheck};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// The most members all groups of a configuration may have together.
const MAX_GROUP_MEMBERS: usize = 16_384;
/// How many groups may stand one in another.
const MAX_GROUP_DEPTH: usize = 8;
/// The most balancers beside groups: a flow notes each it went by in a byte.
const MAX_GROUP_BALANCERS: usize = 255;
const MAX_CHECK_STATUS_RANGES: usize = 28;

/// Whether `kind` is a way to choose that only a balancer with `members` has.
pub(super) fn is_strategy(kind: &str) -> bool {
    Kind::named(kind).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Select,
    Fastest,
    FirstAlive,
    BySite,
    InTurn,
}

impl Kind {
    fn named(kind: &str) -> Option<Self> {
        [
            ("select", Self::Select),
            ("fastest", Self::Fastest),
            ("firstAlive", Self::FirstAlive),
            ("bySite", Self::BySite),
            ("inTurn", Self::InTurn),
        ]
        .into_iter()
        .find_map(|(name, found)| name.eq_ignore_ascii_case(kind).then_some(found))
    }
}

impl Parser<'_> {
    /// The balancer at `path` that names its `members`. `total` counts those
    /// of all groups.
    pub(super) fn parse_group(
        &mut self,
        balancer: &Value,
        path: &str,
        tag: &str,
        total: &mut usize,
    ) -> Option<RoutingBalancer> {
        for (field, problem) in [
            ("selector", "a balancer has `members` instead of `selector`"),
            (
                "fallbackTag",
                "a balancer with `members` has no `fallbackTag`",
            ),
        ] {
            if balancer.get(field).is_some_and(|value| !value.is_null()) {
                self.error(format!("{path}.{field}"), problem);
                return None;
            }
        }
        let members = self.parse_group_members(balancer, &format!("{path}.members"), total)?;
        let (strategy, first) = self.parse_group_strategy(balancer, path, &members)?;
        Some(RoutingBalancer {
            tag: tag.to_owned(),
            selectors: Vec::new(),
            members,
            first,
            strategy,
            fallback_tag: None,
        })
    }

    /// The members named at `path`, each once, where it is named first.
    fn parse_group_members(
        &mut self,
        balancer: &Value,
        path: &str,
        total: &mut usize,
    ) -> Option<Vec<String>> {
        let Some(items) = balancer.get("members").and_then(Value::as_array) else {
            self.error(path, "routing balancer members must be an array");
            return None;
        };
        if items.is_empty() {
            self.error(path, "routing balancer members cannot be empty");
            return None;
        }
        *total = total.saturating_add(items.len());
        if *total > MAX_GROUP_MEMBERS {
            self.error(
                path,
                format!("the balancers have more than {MAX_GROUP_MEMBERS} members together"),
            );
            return None;
        }
        let mut seen = HashSet::with_capacity(items.len());
        let mut members = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let Some(tag) = item.as_str() else {
                self.error(
                    format!("{path}[{index}]"),
                    "a routing balancer member must be a string",
                );
                return None;
            };
            if seen.insert(tag) {
                members.push(tag.to_owned());
            }
        }
        Some(members)
    }

    /// How a group with `members` chooses, and the member it starts with.
    fn parse_group_strategy(
        &mut self,
        balancer: &Value,
        path: &str,
        members: &[String],
    ) -> Option<(RoutingBalancerStrategy, Option<String>)> {
        let path = format!("{path}.strategy");
        let none = Value::Null;
        let strategy = balancer.get("strategy").unwrap_or(&none);
        if !strategy.is_null() && !strategy.is_object() {
            self.error(path, "routing balancer strategy must be an object or null");
            return None;
        }
        self.reject_unknown_fields(strategy, &path, &surface::BALANCER_STRATEGY);
        let kind = match self.nullable_string_at(strategy, "type", format!("{path}.type"))? {
            "" => Kind::Select,
            kind => match Kind::named(kind) {
                Some(kind) => kind,
                None => {
                    self.error(
                        format!("{path}.type"),
                        format!("a balancer with `members` has no strategy `{kind}`"),
                    );
                    return None;
                }
            },
        };
        let path = format!("{path}.settings");
        let settings = strategy.get("settings").unwrap_or(&none);
        if !settings.is_null() && !settings.is_object() {
            self.error(
                path,
                "routing balancer strategy settings must be an object or null",
            );
            return None;
        }
        let fields = match kind {
            Kind::Select => &surface::GROUP_SELECT,
            Kind::Fastest => &surface::GROUP_FASTEST,
            Kind::FirstAlive | Kind::BySite | Kind::InTurn => &surface::GROUP_CHECK,
        };
        self.reject_unknown_fields(settings, &path, fields);
        let first = match self.nullable_string_at(settings, "first", format!("{path}.first"))? {
            "" => None,
            first if members.iter().any(|member| member == first) => Some(first.to_owned()),
            first => {
                self.error(
                    format!("{path}.first"),
                    format!("{first:?} is no member of this balancer"),
                );
                return None;
            }
        };
        let check = self.parse_group_check(settings, &path)?;
        let strategy = match kind {
            Kind::Fastest => RoutingBalancerStrategy::Fastest {
                check,
                tolerance: self.group_duration(
                    settings,
                    &path,
                    "tolerance",
                    Duration::ZERO,
                    Duration::ZERO..=Duration::from_secs(60),
                    "must be at most 60s",
                )?,
            },
            Kind::Select => RoutingBalancerStrategy::Select { check },
            Kind::FirstAlive => RoutingBalancerStrategy::FirstAlive { check },
            Kind::BySite => RoutingBalancerStrategy::BySite { check },
            Kind::InTurn => RoutingBalancerStrategy::InTurn { check },
        };
        Some((strategy, first))
    }

    fn parse_group_check(&mut self, settings: &Value, path: &str) -> Option<RoutingGroupCheck> {
        let usual = RoutingGroupCheck::default();
        let url = match self.nullable_string_at(settings, "url", format!("{path}.url"))? {
            "" => usual.url,
            url => url.to_owned(),
        };
        if !is_check_url(&url) {
            self.error(
                format!("{path}.url"),
                "the address a group asks must be an http:// or https:// URL",
            );
            return None;
        }
        let interval = self.group_duration(
            settings,
            path,
            "interval",
            usual.interval,
            Duration::from_secs(10)..=Duration::from_secs(24 * 3600),
            "must be 0s, or between 10s and 24h",
        )?;
        let timeout = self.group_duration(
            settings,
            path,
            "timeout",
            usual.timeout,
            Duration::from_millis(100)..=Duration::from_secs(60),
            "must be between 100ms and 60s",
        )?;
        if timeout.is_zero() {
            self.error(
                format!("{path}.timeout"),
                "`timeout` must be between 100ms and 60s",
            );
            return None;
        }
        let status = match self.nullable_string_at(settings, "status", format!("{path}.status"))? {
            "" => Vec::new(),
            status => match status_ranges(status) {
                Some(ranges) => ranges,
                None => {
                    self.error(
                        format!("{path}.status"),
                        "`status` must name HTTP status codes, such as \"200-299,404\"",
                    );
                    return None;
                }
            },
        };
        let lazy_path = format!("{path}.lazy");
        let lazy = match settings.get("lazy") {
            None | Some(Value::Null) => usual.lazy,
            Some(_) => self.optional_bool_at(settings, "lazy", lazy_path)?,
        };
        Some(RoutingGroupCheck {
            url,
            interval,
            timeout,
            status,
            lazy,
        })
    }

    /// A duration of a group's settings: in `range`, or zero.
    fn group_duration(
        &mut self,
        settings: &Value,
        path: &str,
        field: &str,
        default: Duration,
        range: std::ops::RangeInclusive<Duration>,
        bounds: &str,
    ) -> Option<Duration> {
        let path = format!("{path}.{field}");
        let Some(value) = settings.get(field).filter(|value| !value.is_null()) else {
            return Some(default);
        };
        let parsed = value.as_str().and_then(parse_xray_duration);
        let Some(duration) = parsed else {
            self.error(
                path,
                format!("`{field}` must be a duration, such as \"300s\""),
            );
            return None;
        };
        if !duration.is_zero() && !range.contains(&duration) {
            self.error(path, format!("`{field}` {bounds}"));
            return None;
        }
        Some(duration)
    }

    /// Every member is an outbound or a balancer, and no group leads back to
    /// itself. All balancers of the configuration, in its order.
    ///
    /// A document without outbounds is one of routing alone, which changes the
    /// rules of a running core. Nobody here can say whom its members name, and
    /// the core takes no other balancers than it was started with.
    pub(super) fn check_groups(&mut self, balancers: &[RoutingBalancer]) {
        if balancers.iter().all(|balancer| balancer.members.is_empty()) {
            return;
        }
        if balancers.len() > MAX_GROUP_BALANCERS {
            self.error(
                "$.routing.balancers",
                format!("with `members` in one of them there may be {MAX_GROUP_BALANCERS} balancers at most"),
            );
            return;
        }
        let root = self.root;
        let Some(outbounds) = root.get("outbounds") else {
            return;
        };
        let outbounds: HashSet<&str> = outbounds
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|outbound| outbound.get("tag")?.as_str())
            .collect();
        let by_tag: HashMap<&str, usize> = balancers
            .iter()
            .enumerate()
            .map(|(index, balancer)| (balancer.tag.as_str(), index))
            .collect();
        let mut inner = Vec::with_capacity(balancers.len());
        for (index, balancer) in balancers.iter().enumerate() {
            let mut groups = Vec::new();
            for member in &balancer.members {
                // As a rule's target, a tag is an outbound's first.
                if outbounds.contains(member.as_str()) {
                    continue;
                }
                let problem = match by_tag.get(member.as_str()) {
                    Some(&group) if !balancers[group].members.is_empty() => {
                        groups.push(group);
                        continue;
                    }
                    Some(_) => format!("{member:?} is a balancer without `members`"),
                    None => format!("{member:?} names no outbound and no balancer"),
                };
                let members = format!("/routing/balancers/{index}/members");
                let place = root
                    .pointer(&members)
                    .and_then(Value::as_array)
                    .and_then(|members| members.iter().position(|item| item == member))
                    .expect("a member is named in its balancer");
                self.error(
                    format!("$.routing.balancers[{index}].members[{place}]"),
                    problem,
                );
                return;
            }
            inner.push(groups);
        }
        let mut depths = vec![Depth::Unknown; balancers.len()];
        for index in 0..balancers.len() {
            let problem = match depth_of(index, &inner, &mut depths) {
                None => "a group leads back to itself through its members".to_owned(),
                Some(depth) if depth > MAX_GROUP_DEPTH => {
                    format!("groups stand one in another deeper than {MAX_GROUP_DEPTH}")
                }
                Some(_) => continue,
            };
            self.error(format!("$.routing.balancers[{index}].members"), problem);
            return;
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Depth {
    Unknown,
    /// Its members are being looked at: coming here again is a circle.
    Open,
    Known(usize),
}

/// How many groups stand one in another from `group` down, itself counted;
/// `None` when it leads back to itself. Every group is opened once.
fn depth_of(group: usize, inner: &[Vec<usize>], depths: &mut [Depth]) -> Option<usize> {
    // The groups opened, each with how many of its members were looked at and
    // the deepest of them.
    if let Depth::Known(depth) = depths[group] {
        return Some(depth);
    }
    let mut open = vec![(group, 0, 0)];
    depths[group] = Depth::Open;
    loop {
        let (at, looked, deepest) = open.last_mut()?;
        let Some(&member) = inner[*at].get(*looked) else {
            let (at, depth) = (*at, *deepest + 1);
            depths[at] = Depth::Known(depth);
            open.pop();
            match open.last_mut() {
                Some((_, _, deepest)) => *deepest = (*deepest).max(depth),
                None => return Some(depth),
            }
            continue;
        };
        *looked += 1;
        match depths[member] {
            Depth::Known(depth) => *deepest = (*deepest).max(depth),
            Depth::Open => return None,
            Depth::Unknown => {
                depths[member] = Depth::Open;
                open.push((member, 0, 0));
            }
        }
    }
}

fn is_check_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    !authority.is_empty()
        && !authority.starts_with(':')
        && !authority.contains('@')
        && !url.contains('#')
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `200-299, 404` as ranges; `None` for anything that is no HTTP status.
fn status_ranges(raw: &str) -> Option<Vec<(u16, u16)>> {
    let code = |raw: &str| {
        let code = raw.trim().parse::<u16>().ok()?;
        (100..=599).contains(&code).then_some(code)
    };
    let ranges = raw
        .split(',')
        .map(|item| {
            let (from, to) = item.split_once('-').unwrap_or((item, item));
            let (from, to) = (code(from)?, code(to)?);
            (from <= to).then_some((from, to))
        })
        .collect::<Option<Vec<_>>>()?;
    (ranges.len() <= MAX_CHECK_STATUS_RANGES).then_some(ranges)
}
