//! Groups of servers: balancers that name their `members`, and the strategies
//! that come with them.

use std::time::Duration;

use serde_json::{json, Value};
use xray_config::{
    parse_xray_json, RoutingBalancer, RoutingBalancerStrategy, RoutingGroupCheck, RoutingRuleTarget,
};

fn config(balancers: Value) -> String {
    json!({
        "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}],
        "outbounds": [
            {"tag": "de", "protocol": "socks", "settings": {"address": "192.0.2.1", "port": 1080}},
            {"tag": "nl", "protocol": "socks", "settings": {"address": "192.0.2.2", "port": 1080}},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"}
        ],
        "routing": {
            "balancers": balancers,
            "rules": [{"domain": ["full:example.test"], "balancerTag": "sites"}]
        }
    })
    .to_string()
}

fn groups(balancers: Value) -> Vec<RoutingBalancer> {
    let raw = config(balancers);
    let parsed = parse_xray_json(&raw).unwrap_or_else(|error| panic!("{raw}: {error:?}"));
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    assert_eq!(
        parsed.config.routing.rules[0].target,
        RoutingRuleTarget::Balancer("sites".to_owned())
    );
    parsed.config.routing.balancers
}

fn refusal(balancers: Value) -> (String, String) {
    let raw = config(balancers);
    let error = parse_xray_json(&raw).expect_err(&format!("{raw} should be refused"));
    let first = error.diagnostics.first().expect("a diagnostic");
    (
        first.path.clone().unwrap_or_default(),
        first.message.clone(),
    )
}

fn check(url: &str) -> RoutingGroupCheck {
    RoutingGroupCheck {
        url: url.to_owned(),
        interval: Duration::from_secs(300),
        timeout: Duration::from_secs(5),
        status: Vec::new(),
        lazy: true,
    }
}

#[test]
fn a_group_keeps_its_members_in_the_order_given() {
    let parsed = groups(json!([
        {"tag": "sites", "members": ["nl", "auto", "direct", "block", "de", "nl"], "strategy": {"type": "select"}},
        {"tag": "auto", "members": ["nl", "de"], "strategy": {"type": "fastest"}}
    ]));

    assert_eq!(
        parsed[0].members,
        ["nl", "auto", "direct", "block", "de"],
        "a member named twice stands where it was named first"
    );
    assert!(parsed[0].selectors.is_empty());
    let usual = check("https://www.gstatic.com/generate_204");
    assert_eq!(
        parsed[0].strategy,
        RoutingBalancerStrategy::Select { check: usual }
    );
    assert_eq!(parsed[0].first, None);
    assert_eq!(parsed[1].members, ["nl", "de"]);
    assert_eq!(
        parsed[1].strategy,
        RoutingBalancerStrategy::Fastest {
            check: check("https://www.gstatic.com/generate_204"),
            tolerance: Duration::ZERO,
        }
    );
}

#[test]
fn every_way_to_choose_has_its_settings() {
    let parsed = groups(json!([
        {"tag": "sites", "members": ["de", "nl"], "strategy": {"type": "select", "settings": {"first": "nl", "url": "https://a.test/"}}},
        {"tag": "fast", "members": ["de", "nl"], "strategy": {"type": "Fastest", "settings": {
            "first": "nl", "url": "http://check.test/ok", "interval": "1m30s", "timeout": "800ms",
            "tolerance": "50ms", "status": "200-299, 404", "lazy": false
        }}},
        {"tag": "first", "members": ["de", "nl"], "strategy": {"type": "firstAlive", "settings": {"interval": "0s"}}},
        {"tag": "spread", "members": ["de", "nl"], "strategy": {"type": "bySite", "settings": null}},
        {"tag": "turns", "members": ["de", "nl"], "strategy": {"type": "inTurn"}},
        {"tag": "plain", "members": ["de", "nl"]}
    ]));

    let usual = check("https://www.gstatic.com/generate_204");
    let nl = Some("nl".to_owned());
    let expected = [
        (
            RoutingBalancerStrategy::Select {
                check: check("https://a.test/"),
            },
            nl.clone(),
        ),
        (
            RoutingBalancerStrategy::Fastest {
                check: RoutingGroupCheck {
                    url: "http://check.test/ok".to_owned(),
                    interval: Duration::from_secs(90),
                    timeout: Duration::from_millis(800),
                    status: vec![(200, 299), (404, 404)],
                    lazy: false,
                },
                tolerance: Duration::from_millis(50),
            },
            nl,
        ),
        (
            RoutingBalancerStrategy::FirstAlive {
                check: RoutingGroupCheck {
                    interval: Duration::ZERO,
                    ..usual.clone()
                },
            },
            None,
        ),
        (
            RoutingBalancerStrategy::BySite {
                check: usual.clone(),
            },
            None,
        ),
        (
            RoutingBalancerStrategy::InTurn {
                check: usual.clone(),
            },
            None,
        ),
        (RoutingBalancerStrategy::Select { check: usual }, None),
    ];
    for (group, (strategy, first)) in parsed.iter().zip(expected) {
        assert_eq!(group.strategy, strategy, "{}", group.tag);
        assert_eq!(group.first, first, "{}", group.tag);
    }
    assert_eq!(parsed.len(), 6);
}

/// What replaces the rules of a running core: its `routing` and no more.
#[test]
fn a_document_of_routing_alone_has_the_groups_it_was_started_with() {
    let routing = json!({
        "balancers": [
            {"tag": "sites", "members": ["country", "de"]},
            {"tag": "country", "members": ["nl", "de"], "strategy": {"type": "fastest"}},
        ],
        "rules": [{"domain": ["a.test"], "balancerTag": "sites"}],
    });
    let outbounds = json!([
        {"tag": "de", "protocol": "freedom"},
        {"tag": "nl", "protocol": "freedom"},
    ]);
    let of = |document: Value| {
        parse_xray_json(&document.to_string())
            .unwrap()
            .config
            .routing
    };
    let whole = of(json!({"outbounds": outbounds, "routing": routing}));
    assert_eq!(of(json!({"routing": routing})), whole);
    assert_eq!(whole.balancers.len(), 2);
}

#[test]
fn a_group_that_cannot_work_is_refused_where_it_is_wrong() {
    let group = |fields: Value| {
        let mut group = json!({"tag": "sites", "members": ["de", "nl"]});
        for (key, value) in fields.as_object().unwrap() {
            group[key] = value.clone();
        }
        json!([group])
    };
    let strategy = |kind: &str, settings: Value| {
        group(json!({"strategy": {"type": kind, "settings": settings}}))
    };
    let at = "$.routing.balancers[0]";
    for (balancers, path, says) in [
        (
            group(json!({"members": []})),
            format!("{at}.members"),
            "cannot be empty",
        ),
        (
            group(json!({"members": "de"})),
            format!("{at}.members"),
            "must be an array",
        ),
        (
            group(json!({"members": ["de", 1]})),
            format!("{at}.members[1]"),
            "must be a string",
        ),
        (
            group(json!({"members": ["de", "fr"]})),
            format!("{at}.members[1]"),
            "names no outbound and no balancer",
        ),
        (
            group(json!({"members": ["de", "sites"]})),
            format!("{at}.members"),
            "leads back to itself",
        ),
        (
            group(json!({"selector": ["d"]})),
            format!("{at}.selector"),
            "instead of `selector`",
        ),
        (
            group(json!({"fallbackTag": "direct"})),
            format!("{at}.fallbackTag"),
            "has no `fallbackTag`",
        ),
        (
            strategy("random", json!({})),
            format!("{at}.strategy.type"),
            "has no strategy `random`",
        ),
        (
            strategy("leastPing", json!({})),
            format!("{at}.strategy.type"),
            "has no strategy `leastPing`",
        ),
        (
            strategy("best", json!({})),
            format!("{at}.strategy.type"),
            "has no strategy `best`",
        ),
        (
            group(json!({"strategy": "select"})),
            format!("{at}.strategy"),
            "must be an object",
        ),
        (
            group(json!({"strategy": {"type": "select", "settings": []}})),
            format!("{at}.strategy.settings"),
            "must be an object",
        ),
        (
            strategy("select", json!({"first": "direct"})),
            format!("{at}.strategy.settings.first"),
            "is no member",
        ),
        (
            strategy("select", json!({"interval": "300s"})),
            format!("{at}.strategy.settings.interval"),
            "unsupported field",
        ),
        (
            strategy("fastest", json!({"url": "ftp://a.test/"})),
            format!("{at}.strategy.settings.url"),
            "http",
        ),
        (
            strategy("fastest", json!({"interval": "5s"})),
            format!("{at}.strategy.settings.interval"),
            "10s",
        ),
        (
            strategy("fastest", json!({"timeout": "61s"})),
            format!("{at}.strategy.settings.timeout"),
            "60s",
        ),
        (
            strategy("fastest", json!({"tolerance": "-1ms"})),
            format!("{at}.strategy.settings.tolerance"),
            "duration",
        ),
        (
            strategy("fastest", json!({"status": "700"})),
            format!("{at}.strategy.settings.status"),
            "status",
        ),
        (
            strategy("fastest", json!({"lazy": 1})),
            format!("{at}.strategy.settings.lazy"),
            "boolean",
        ),
        (
            strategy("firstAlive", json!({"tolerance": "1ms"})),
            format!("{at}.strategy.settings.tolerance"),
            "unsupported field",
        ),
    ] {
        let (at, message) = refusal(balancers.clone());
        assert_eq!(at, path, "{balancers}: {message}");
        assert!(message.contains(says), "{balancers}: {message}");
    }
}

#[test]
fn the_new_ways_to_choose_ask_for_members() {
    for kind in ["select", "fastest", "firstAlive", "bySite", "inTurn"] {
        let (path, message) =
            refusal(json!([{"tag": "sites", "selector": ["de"], "strategy": {"type": kind}}]));
        assert_eq!(path, "$.routing.balancers[0].strategy.type");
        assert!(message.contains("`members`"), "{message}");
    }
}

#[test]
fn groups_stand_in_groups_but_never_in_a_circle_nor_too_deep() {
    let (path, message) = refusal(json!([
        {"tag": "sites", "members": ["a"]},
        {"tag": "a", "members": ["de", "b"]},
        {"tag": "b", "members": ["c"]},
        {"tag": "c", "members": ["nl", "a"]}
    ]));
    assert!(message.contains("leads back to itself"), "{message}");
    assert!(path.ends_with(".members"), "{path}");

    // `sites`, g1 … g7: eight groups, one in another.
    let chain = |deep: usize| {
        let mut all = vec![json!({"tag": "sites", "members": ["g1"]})];
        for at in 1..deep {
            let next = if at + 1 == deep {
                "de".to_owned()
            } else {
                format!("g{}", at + 1)
            };
            all.push(json!({"tag": format!("g{at}"), "members": [next]}));
        }
        Value::Array(all)
    };
    assert_eq!(groups(chain(8)).len(), 8);
    let (_, message) = refusal(chain(9));
    assert!(message.contains("deeper than 8"), "{message}");
}

#[test]
fn a_balancer_that_chooses_by_selector_is_no_member() {
    let (path, message) = refusal(json!([
        {"tag": "sites", "members": ["de", "xray"]},
        {"tag": "xray", "selector": ["nl"]}
    ]));
    assert_eq!(path, "$.routing.balancers[0].members[1]");
    assert!(message.contains("without `members`"), "{message}");
}

#[test]
fn a_tag_is_an_outbounds_before_it_is_a_balancers() {
    let parsed = groups(json!([
        {"tag": "sites", "members": ["de"]},
        {"tag": "de", "members": ["sites"]}
    ]));
    assert_eq!(
        parsed.len(),
        2,
        "`de` is the outbound, so nothing leads back"
    );
}

#[test]
fn a_configuration_with_groups_holds_as_many_balancers_as_a_flow_can_note() {
    let many = |count: usize| {
        let mut balancers = vec![json!({"tag": "sites", "members": ["de"]})];
        balancers.extend((1..count).map(|at| json!({"tag": format!("b{at}"), "selector": ["nl"]})));
        Value::Array(balancers)
    };
    assert_eq!(groups(many(255)).len(), 255);
    assert_eq!(refusal(many(256)).0, "$.routing.balancers");
}
