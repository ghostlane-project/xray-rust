use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Value};
use xray_config::CoreConfig;

use super::*;
use crate::outbound::OutboundRouter;

/// `s1` … `s5`, `direct` and `block` under the given balancers.
fn config(balancers: Value) -> CoreConfig {
    let mut outbounds: Vec<Value> = (1..=5)
        .map(|at| {
            json!({"tag": format!("s{at}"), "protocol": "socks",
                "settings": {"address": format!("192.0.2.{at}"), "port": 1080}})
        })
        .collect();
    outbounds.push(json!({"tag": "direct", "protocol": "freedom"}));
    outbounds.push(json!({"tag": "block", "protocol": "blackhole"}));
    let raw = json!({"outbounds": outbounds, "routing": {"balancers": balancers}});
    xray_config::parse_xray_json(&raw.to_string())
        .unwrap_or_else(|error| panic!("{raw}: {error:?}"))
        .config
}

struct Groups(OutboundRouter);

impl Groups {
    fn new(balancers: Value) -> Self {
        Self(OutboundRouter::new(Arc::new(config(balancers))))
    }

    /// Where a flow by `group` to `domain` goes.
    fn to(&self, group: &str, domain: &str) -> String {
        let site = FlowSite {
            domain: Some(domain),
            ip: None,
        };
        let node = self
            .0
            .selection()
            .select(group, site, &mut GroupPath::default())
            .unwrap()
            .expect("a group always picks a member");
        self.0.graph().node(node).unwrap().tag().unwrap().to_owned()
    }

    fn end(&self, group: &str) -> String {
        self.to(group, "example.com")
    }

    fn choose(&self, group: &str, member: &str) {
        self.0.selection().set_override(group, member).unwrap();
    }

    /// Records what outbounds said to the only check, `None` for nothing.
    fn heard(&self, answers: &[(&str, Option<u64>)]) {
        assert_eq!(self.0.selection().group_checks().len(), 1);
        for (tag, delay) in answers {
            let leaf = self.0.graph().node_for_tag(tag).unwrap();
            let answer = delay.map_or(Answer::Nothing, |delay| {
                Answer::In(Duration::from_millis(delay))
            });
            self.0.selection().record_answer(0, leaf.index, answer);
        }
    }

    fn round_ends(&self, answers: &[(&str, Option<u64>)]) {
        self.heard(answers);
        self.0.selection().decide_groups(true);
    }
}

fn group(tag: &str, kind: &str, members: &[&str], settings: Value) -> Value {
    json!({"tag": tag, "members": members, "strategy": {"type": kind, "settings": settings}})
}

#[test]
fn a_group_goes_by_its_first_member_until_one_is_chosen() {
    let groups = Groups::new(json!([
        group("plain", "select", &["s3", "s1"], json!({})),
        group(
            "named",
            "select",
            &["s3", "s1", "s2"],
            json!({"first": "s1"})
        ),
    ]));
    assert_eq!(groups.end("plain"), "s3");
    assert_eq!(groups.end("named"), "s1");

    groups.choose("plain", "s1");
    assert_eq!(groups.end("plain"), "s1");
    assert_eq!(
        groups.end("named"),
        "s1",
        "each group has a choice of its own"
    );
    groups.0.selection().clear_override("plain").unwrap();
    assert_eq!(groups.end("plain"), "s3");

    for stranger in ["s2", "named", "nobody"] {
        assert!(
            groups
                .0
                .selection()
                .set_override("plain", stranger)
                .is_err(),
            "{stranger} is no member"
        );
    }
}

#[test]
fn a_group_in_a_group_leads_on_to_where_it_goes_itself() {
    let groups = Groups::new(json!([
        group(
            "sites",
            "select",
            &["country", "direct", "block"],
            json!({})
        ),
        group("country", "select", &["city", "s1"], json!({})),
        group("city", "select", &["s2", "s3"], json!({})),
    ]));
    assert_eq!(groups.end("sites"), "s2");
    groups.choose("city", "s3");
    assert_eq!(
        groups.end("sites"),
        "s3",
        "the change inside is seen outside"
    );
    groups.choose("country", "s1");
    assert_eq!(groups.end("sites"), "s1");
    for end in ["direct", "block"] {
        groups.choose("sites", end);
        assert_eq!(groups.end("sites"), end);
    }
    groups.choose("sites", "country");
    groups.choose("country", "city");
    assert_eq!(groups.end("sites"), "s3");
}

#[test]
fn the_fastest_carries_and_stays_within_the_tolerance() {
    let members = ["s1", "s2", "s3", "block"];
    let groups = Groups::new(json!([group(
        "auto",
        "fastest",
        &members,
        json!({"tolerance": "50ms"})
    )]));
    assert_eq!(groups.end("auto"), "s1", "nobody was asked yet");

    groups.round_ends(&[("s1", Some(300)), ("s2", Some(200)), ("s3", Some(210))]);
    assert_eq!(groups.end("auto"), "s2");
    groups.round_ends(&[("s2", Some(200)), ("s3", Some(150))]);
    assert_eq!(
        groups.end("auto"),
        "s2",
        "slower by 50 ms is not worth a move"
    );
    groups.round_ends(&[("s2", Some(201)), ("s3", Some(150))]);
    assert_eq!(groups.end("auto"), "s3");
    groups.round_ends(&[("s1", None), ("s2", None), ("s3", None), ("block", None)]);
    assert_eq!(groups.end("auto"), "s3", "with nobody alive it stays");
}

#[test]
fn before_a_round_is_over_only_a_dead_member_is_left() {
    let groups = Groups::new(json!([group(
        "auto",
        "fastest",
        &["s1", "s2", "s3"],
        json!({})
    )]));
    let decide = || groups.0.selection().decide_groups(false);

    groups.heard(&[("s2", Some(200))]);
    decide();
    assert_eq!(
        groups.end("auto"),
        "s2",
        "the first answer is better than none"
    );
    groups.heard(&[("s3", Some(100))]);
    decide();
    assert_eq!(
        groups.end("auto"),
        "s2",
        "flows are not moved at every answer"
    );
    groups.heard(&[("s2", None)]);
    decide();
    assert_eq!(groups.end("auto"), "s3");

    let leaf = groups.0.graph().node_for_tag("s3").unwrap().index;
    groups.heard(&[("s1", Some(400))]);
    groups.0.selection().record_answer(0, leaf, Answer::Late);
    decide();
    assert_eq!(
        groups.end("auto"),
        "s1",
        "one that keeps silent is left too"
    );
}

#[test]
fn a_member_named_as_the_first_stays_until_it_is_asked() {
    let settings = json!({"first": "s3"});
    let groups = Groups::new(json!([group(
        "auto",
        "fastest",
        &["s1", "s2", "s3"],
        settings
    )]));
    assert_eq!(groups.end("auto"), "s3");
    groups.heard(&[("s1", Some(10))]);
    groups.0.selection().decide_groups(false);
    assert_eq!(groups.end("auto"), "s3", "it was the best the last time");
    groups.round_ends(&[("s3", None)]);
    assert_eq!(groups.end("auto"), "s1");
}

#[test]
fn the_first_alive_is_the_first_in_order_that_is_not_dead() {
    let members = ["s3", "s1", "s2"];
    let groups = Groups::new(json!([group("reserve", "firstAlive", &members, json!({}))]));
    groups.round_ends(&[("s1", Some(10)), ("s2", Some(5))]);
    assert_eq!(groups.end("reserve"), "s3", "nothing bad is known of it");
    groups.round_ends(&[("s3", None)]);
    assert_eq!(groups.end("reserve"), "s1");
    groups.round_ends(&[("s1", None)]);
    assert_eq!(groups.end("reserve"), "s2");
    groups.round_ends(&[("s2", None)]);
    assert_eq!(groups.end("reserve"), "s2", "with nobody alive it stays");
    groups.round_ends(&[("s3", Some(900))]);
    assert_eq!(
        groups.end("reserve"),
        "s3",
        "the first is back, however slow"
    );
}

#[test]
fn a_choice_in_a_group_that_chooses_by_itself_holds_while_it_answers() {
    for kind in ["fastest", "firstAlive", "bySite", "inTurn"] {
        let groups = Groups::new(json!([group("auto", kind, &["s1", "s2", "s3"], json!({}))]));
        groups.round_ends(&[("s1", Some(100)), ("s2", Some(200)), ("s3", Some(300))]);
        groups.choose("auto", "s3");
        for site in ["a.com", "b.com", "c.com", "d.com"] {
            assert_eq!(groups.to("auto", site), "s3", "{kind}");
        }
        groups.round_ends(&[("s3", None)]);
        for site in ["a.com", "b.com", "c.com", "d.com"] {
            assert_ne!(groups.to("auto", site), "s3", "{kind}");
        }
        groups.round_ends(&[("s3", Some(300))]);
        assert_eq!(groups.end("auto"), "s3", "{kind}");
    }
}

#[test]
fn a_site_keeps_its_member_and_a_dead_one_moves_its_own_sites_alone() {
    let members = ["s1", "s2", "s3", "s4"];
    let groups = Groups::new(json!([group("spread", "bySite", &members, json!({}))]));
    let sites: Vec<String> = (0..400).map(|at| format!("site{at}.com")).collect();
    let map = || -> HashMap<String, String> {
        sites
            .iter()
            .map(|site| (site.clone(), groups.to("spread", site)))
            .collect()
    };

    let before = map();
    for member in members {
        let share = before.values().filter(|end| *end == member).count();
        assert!((60..=140).contains(&share), "{member} has {share} of 400");
    }
    for site in &sites {
        assert_eq!(groups.to("spread", &format!("cdn.{site}")), before[site]);
    }

    groups.heard(&[("s2", None)]);
    let without = map();
    for (site, end) in &before {
        if end == "s2" {
            assert_ne!(without[site], "s2");
        } else {
            assert_eq!(&without[site], end, "{site} had no reason to move");
        }
    }
    groups.heard(&[("s2", Some(50))]);
    assert_eq!(map(), before, "its sites come back with it");

    groups.heard(&[("s1", None), ("s2", None), ("s3", None), ("s4", None)]);
    assert_eq!(map(), before, "with nobody alive every site stays");
}

#[test]
fn addresses_without_a_name_are_spread_too() {
    let groups = Groups::new(json!([group("spread", "bySite", &["s1", "s2"], json!({}))]));
    let ends: HashSet<_> = (0..32)
        .map(|at| {
            let ip = IpAddr::from([198, 51, 100, at]);
            let site = FlowSite {
                domain: None,
                ip: Some(&ip),
            };
            let select = || {
                groups
                    .0
                    .selection()
                    .select("spread", site, &mut GroupPath::default())
                    .unwrap()
            };
            assert_eq!(select(), select());
            select()
        })
        .collect();
    assert_eq!(ends.len(), 2);
}

#[test]
fn in_turn_passes_over_the_dead() {
    let members = ["s1", "s2", "s3"];
    let groups = Groups::new(json!([group("turns", "inTurn", &members, json!({}))]));
    let six = || -> Vec<String> { (0..6).map(|_| groups.end("turns")).collect() };
    assert_eq!(six(), ["s1", "s2", "s3", "s1", "s2", "s3"]);
    groups.heard(&[("s2", None)]);
    assert!(six().iter().all(|end| end != "s2"));
    groups.heard(&[("s1", None), ("s3", None)]);
    assert_eq!(six(), ["s1", "s2", "s3", "s1", "s2", "s3"]);
}

#[test]
fn a_group_answers_as_the_outbound_it_leads_to() {
    let groups = Groups::new(json!([
        group(
            "best",
            "fastest",
            &["germany", "finland", "spread"],
            json!({})
        ),
        group("germany", "select", &["s1", "s2"], json!({})),
        group("finland", "select", &["s3"], json!({})),
        group("spread", "bySite", &["s4", "s5"], json!({})),
    ]));
    groups.round_ends(&[
        ("s1", Some(90)),
        ("s2", Some(20)),
        ("s3", Some(50)),
        ("s4", Some(300)),
    ]);
    assert_eq!(groups.end("best"), "s3");
    groups.choose("germany", "s2");
    groups.0.selection().decide_groups(true);
    assert_eq!(groups.end("best"), "s2");
}

#[test]
fn a_group_is_decided_after_those_in_it() {
    let groups = Groups::new(json!([
        group("best", "fastest", &["inner", "s3"], json!({})),
        group("inner", "fastest", &["s1", "s2"], json!({})),
    ]));
    groups.round_ends(&[("s1", Some(400)), ("s2", Some(20)), ("s3", Some(100))]);
    assert_eq!(groups.end("best"), "s2", "in one pass, through both");
}

#[test]
fn groups_that_ask_alike_share_the_answers() {
    let other = json!({"url": "https://other.test/"});
    let groups = Groups::new(json!([
        group("a", "fastest", &["s1", "s2"], json!({})),
        group("b", "firstAlive", &["s1", "s2"], json!({})),
        group("c", "fastest", &["s1", "s2"], other),
        group("d", "select", &["a", "b", "c"], json!({})),
    ]));
    let selection = groups.0.selection();
    assert_eq!(selection.group_checks().len(), 2);
    assert_eq!(selection.groups_of_check(0), [0, 1]);
    assert_eq!(selection.groups_of_check(1), [2]);
    let s1 = groups.0.graph().node_for_tag("s1").unwrap().index;
    selection.record_answer(0, s1, Answer::Nothing);
    selection.decide_groups(true);
    assert_eq!(groups.end("b"), "s2");
    assert_eq!(groups.end("c"), "s1", "`c` asks another site");
}

#[test]
fn a_use_is_told_once_until_it_is_taken() {
    let groups = Groups::new(json!([
        group("outer", "select", &["inner"], json!({})),
        group("inner", "fastest", &["s1", "s2"], json!({})),
    ]));
    let selection = groups.0.selection();
    assert!(!selection.take_use(1));
    groups.end("outer");
    groups.end("outer");
    assert!(
        selection.take_use(1),
        "a flow by the outer group goes by the inner"
    );
    assert!(!selection.take_use(1));
    assert!(
        !selection.take_use(0),
        "a group nobody is asked for has no use"
    );
}

/// A configuration built without the parser may say anything.
#[test]
fn a_circle_made_by_hand_closes_flows_and_does_not_hang() {
    let mut config = config(json!([
        group("a", "select", &["s1"], json!({})),
        group("b", "select", &["s2"], json!({})),
    ]));
    config.routing.balancers[0].members = vec!["b".to_owned()];
    config.routing.balancers[1].members = vec!["a".to_owned(), "nobody".to_owned()];
    let router = OutboundRouter::new(Arc::new(config));
    assert!(router
        .selection()
        .select("a", FlowSite::default(), &mut GroupPath::default())
        .is_err());
}

#[test]
fn a_session_without_groups_holds_nothing_for_them() {
    let router = OutboundRouter::new(Arc::new(config(json!([
        {"tag": "xray", "selector": ["s"]}
    ]))));
    let selection = router.selection();
    assert!(selection.group_checks().is_empty());
    assert!(selection.group_state.present.is_empty());
    assert!(selection.group_state.used.is_empty());
    assert!(!selection.has_members(0));
}

#[test]
fn a_site_is_what_its_names_share() {
    for (name, site) in [
        ("example.com", "example.com"),
        ("www.example.com", "example.com"),
        ("a.b.c.example.com.", "example.com"),
        ("www.bbc.co.uk", "bbc.co.uk"),
        ("bbc.co.uk", "bbc.co.uk"),
        ("co.uk", "co.uk"),
        ("api.vk.me", "vk.me"),
        ("static.ok.ru", "ok.ru"),
        ("www.gov.com.br", "gov.com.br"),
        ("cdn.co.com", "co.com"),
        ("localhost", "localhost"),
        ("", ""),
    ] {
        assert_eq!(site_of(name), site, "{name}");
    }
}

#[test]
fn answers_survive_their_encoding() {
    for answer in [
        Answer::Unknown,
        Answer::Late,
        Answer::Nothing,
        Answer::In(Duration::ZERO),
        Answer::In(Duration::from_millis(1)),
        Answer::In(Duration::from_secs(60)),
    ] {
        assert_eq!(Answer::decode(answer.encode()), answer);
    }
}

/// `tag>outbound answer` of every member, and what the group goes by.
fn shown(groups: &Groups, tag: &str) -> (Option<String>, Option<String>, Vec<String>) {
    let snapshot = groups.0.selection().snapshot();
    let found = snapshot.groups.into_iter().find(|group| group.tag == tag);
    let group = found.unwrap().group.expect("it has members");
    let members = group
        .members
        .into_iter()
        .map(|member| {
            let answer = match member.answer {
                OutboundGroupAnswer::NotAsked => "?".to_owned(),
                OutboundGroupAnswer::Silent => "silent".to_owned(),
                OutboundGroupAnswer::In(delay) => delay.as_millis().to_string(),
            };
            format!("{}>{} {answer}", member.tag, member.outbound.unwrap())
        })
        .collect();
    (group.current, group.outbound, members)
}

#[test]
fn a_host_sees_where_a_group_leads_and_what_its_members_said() {
    let groups = Groups::new(json!([
        group("sites", "select", &["auto", "s3", "direct"], json!({})),
        group("auto", "fastest", &["s1", "s2"], json!({})),
        group("spread", "bySite", &["s1", "s2"], json!({})),
    ]));
    let some = |tag: &str| Some(tag.to_owned());
    assert_eq!(
        shown(&groups, "sites"),
        (
            some("auto"),
            some("s1"),
            vec![
                "auto>s1 ?".into(),
                "s3>s3 ?".into(),
                "direct>direct ?".into()
            ]
        )
    );

    // All three ask alike: nobody said otherwise.
    groups.round_ends(&[("s1", None), ("s2", Some(40)), ("s3", Some(90))]);
    assert_eq!(
        shown(&groups, "sites"),
        (
            some("auto"),
            some("s2"),
            vec![
                "auto>s2 40".into(),
                "s3>s3 90".into(),
                "direct>direct ?".into()
            ]
        )
    );
    assert_eq!(
        shown(&groups, "auto"),
        (
            some("s2"),
            some("s2"),
            vec!["s1>s1 silent".into(), "s2>s2 40".into()]
        )
    );
    let (current, outbound, _) = shown(&groups, "spread");
    assert_eq!((current, outbound), (None, None), "it goes by both");

    groups.choose("sites", "s3");
    groups.choose("spread", "s2");
    assert_eq!(shown(&groups, "sites").1, some("s3"));
    assert_eq!(shown(&groups, "spread").0, some("s2"));
}

#[test]
fn a_balancer_in_xray_s_form_has_its_name_and_nothing_more() {
    let groups = Groups::new(json!([
        {"tag": "old", "selector": ["s"], "strategy": {"type": "roundRobin"}},
        group("sites", "select", &["s1"], json!({})),
    ]));
    let snapshot = groups.0.selection().snapshot();
    assert_eq!(snapshot.groups[0].strategy, "roundRobin");
    assert_eq!(snapshot.groups[0].group, None);
    assert_eq!(snapshot.groups[1].strategy, "select");
    assert!(
        !groups.0.selection().has_checks(),
        "a choice by hand has nobody asked"
    );
    assert_eq!(groups.0.selection().group_to_ask("old"), None);
    assert_eq!(groups.0.selection().group_to_ask("sites"), Some((1, 0)));
}
