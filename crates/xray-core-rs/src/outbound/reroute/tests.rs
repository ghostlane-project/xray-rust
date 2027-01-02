use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
use serde_json::{json, Value};
use xray_config::RouteContext;
use xray_routing::{Network, TargetAddr};
use xray_transport::{DnsLookup, DnsResolver, TransportError};

use super::*;
use crate::connection::{ConnectionLease, ConnectionRegistry, Origin};

/// `line`, which is the default, `direct`, `other` and the loopback `again`;
/// the balancers `best`, of `line` and `other`, `rest`, of `best` and
/// `direct`, and `round`, of `again`, in `outer`.
fn config(strategy: &str, rules: &Value) -> xray_config::CoreConfig {
    let group = |tag: &str, members: &[&str]| json!({"tag": tag, "members": members});
    let raw = json!({
        "outbounds": [
            {"tag": "line", "protocol": "freedom"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "other", "protocol": "freedom"},
            {"tag": "again", "protocol": "loopback", "settings": {"inboundTag": "looped"}},
        ],
        "routing": {
            "domainStrategy": strategy,
            "rules": rules,
            "balancers": [
                group("best", &["line", "other"]),
                group("rest", &["best", "direct"]),
                group("round", &["again"]),
                group("outer", &["round"]),
            ],
        },
    });
    xray_config::parse_xray_json(&raw.to_string())
        .unwrap_or_else(|error| panic!("{raw}: {error:?}"))
        .config
}

/// One connection, with all that rules may go by.
#[derive(Debug, Clone)]
struct Flow {
    inbound: &'static str,
    user: Option<&'static str>,
    program: Option<Arc<ProcessImage>>,
    source: SocketAddr,
    protocol: Option<&'static str>,
    network: Network,
    port: u16,
    name: Option<&'static str>,
    address: Option<IpAddr>,
    /// What a question for its name is answered with, if it is.
    answer: Option<Vec<IpAddr>>,
}

impl Flow {
    /// To `to`, a name or an address, over TCP.
    fn to(to: &'static str) -> Self {
        let address = to.parse().ok();
        Self {
            inbound: "in",
            user: None,
            program: None,
            source: "10.0.0.1:5000".parse().unwrap(),
            protocol: None,
            network: Network::Tcp,
            port: 443,
            name: address.is_none().then_some(to),
            address,
            answer: None,
        }
    }

    fn udp(self) -> Self {
        Self {
            network: Network::Udp,
            ..self
        }
    }

    fn of_program(self, path: &str) -> Self {
        Self {
            program: Some(program(path)),
            ..self
        }
    }

    fn answered(self, address: &str) -> Self {
        Self {
            answer: Some(vec![address.parse().unwrap()]),
            ..self
        }
    }

    fn target(&self, addr: TargetAddr) -> Target {
        Target::new(addr, self.port, self.network)
    }

    /// What the rules are asked for, and where it goes.
    fn targets(&self) -> (Target, Target) {
        let name = self.name.map(|name| TargetAddr::Domain(name.to_owned()));
        let address = self.address.map(TargetAddr::Ip);
        let routed = name.clone().or(address.clone()).unwrap();
        (self.target(routed), self.target(address.or(name).unwrap()))
    }
}

fn program(path: &str) -> Arc<ProcessImage> {
    Arc::new(ProcessImage {
        pid: 1,
        path: path.to_owned(),
        packages: Vec::new(),
    })
}

struct Answer<'a>(&'a Flow);

#[async_trait]
impl DnsResolver for Answer<'_> {
    async fn resolve(&self, _: &str, _: u16) -> Result<SocketAddr, TransportError> {
        unreachable!("rules ask for every address")
    }

    async fn resolve_all(&self, domain: &str, port: u16) -> Result<DnsLookup, TransportError> {
        match &self.0.answer {
            Some(answer) => Ok(DnsLookup::from_ips(answer.clone(), port, None)),
            None => Err(TransportError::NoResolvedAddress(domain.into(), port)),
        }
    }
}

struct Lab {
    strategy: &'static str,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
}

impl Lab {
    fn new(strategy: &'static str, rules: &Value) -> Self {
        let router = OutboundRouter::new(Arc::new(config(strategy, rules)));
        Self {
            strategy,
            router: Arc::new(router),
            registry: Arc::new(ConnectionRegistry::new()),
        }
    }

    /// The way of `flow` by the rules of now, and the outbound at its end.
    async fn way(&self, flow: &Flow) -> Option<(RoutePath, String)> {
        let route = RouteContext {
            source: Some(flow.source),
            user: flow.user,
            protocol: flow.protocol,
            process: flow.program.as_deref(),
            ..RouteContext::inbound(Some(flow.inbound))
        };
        let (target, dial_target) = flow.targets();
        let routed = self
            .router
            .select_session_node_with_resolver(&route, &target, &dial_target, &Answer(flow))
            .await
            .ok()?;
        let node = self.router.graph().node(routed.node).unwrap();
        Some((routed.path, node.tag().unwrap().to_owned()))
    }

    /// Opens `flow` as an inbound does.
    async fn open(&self, flow: &Flow) -> ConnectionLease {
        let (path, outbound) = self.way(flow).await.unwrap();
        self.register(flow, path, outbound)
    }

    fn register(&self, flow: &Flow, path: RoutePath, outbound: String) -> ConnectionLease {
        let (target, dial_target) = flow.targets();
        self.registry.register_from(
            Some(flow.inbound.to_owned()),
            Some(outbound),
            dial_target.clone(),
            Origin::new(path, &target, &dial_target).of_client(flow.user, flow.program.clone()),
        )
    }

    fn replace(&self, rules: &Value) {
        let routing = config(self.strategy, rules).routing;
        self.router.replace_routing_policy(routing).unwrap();
    }

    /// Holds what is open to `rules` and says what of it was closed.
    fn hold<const N: usize>(&self, rules: &Value, open: [&ConnectionLease; N]) -> [bool; N] {
        self.replace(rules);
        let closed = self.registry.close_rerouted(&self.router);
        let asked = open.map(|lease| lease.close_signal().is_asked());
        let counted = asked.iter().filter(|asked| **asked).count();
        assert_eq!(closed, counted as u64);
        assert_eq!(self.registry.close_rerouted(&self.router), 0, "twice");
        asked
    }

    /// The places of the rules the connections are said to go by.
    fn places(&self) -> Vec<Option<usize>> {
        let shown = self.registry.snapshot().connections;
        shown.iter().map(|info| info.path.rule()).collect()
    }
}

#[tokio::test]
async fn what_the_new_rules_send_another_way_is_closed() {
    let lab = Lab::new(
        "AsIs",
        &json!([
            {"domain": ["domain:a.test"], "balancerTag": "best"},
            {"domain": ["domain:b.test"], "balancerTag": "best"},
            {"ip": ["192.0.2.0/24"], "outboundTag": "direct"},
            {"network": "udp", "port": 443, "outboundTag": "other"},
            {"network": "tcp,udp", "balancerTag": "rest"},
        ]),
    );
    let by_name = lab.open(&Flow::to("www.a.test")).await;
    let other_name = lab.open(&Flow::to("www.b.test")).await;
    let by_address = lab.open(&Flow::to("192.0.2.1")).await;
    let other_address = lab.open(&Flow::to("198.51.100.1")).await;
    let udp = lab.open(&Flow::to("c.test").udp()).await;
    let tcp = lab.open(&Flow::to("c.test")).await;
    // It goes to an address of the net, and its name was found in it.
    let found = Flow {
        name: Some("www.b.test"),
        ..Flow::to("192.0.2.1")
    };
    let found = lab.open(&found).await;
    let open = [
        &by_name,
        &other_name,
        &by_address,
        &other_address,
        &udp,
        &tcp,
        &found,
    ];
    // `a.test` and the net go to the rest, and UDP by `line` and not `other`.
    let rules = json!([
        {"network": "udp", "port": 443, "outboundTag": "line"},
        {"domain": ["domain:b.test"], "balancerTag": "best"},
        {"network": "tcp,udp", "balancerTag": "rest"},
    ]);
    assert_eq!(
        lab.hold(&rules, open),
        [true, false, true, false, true, false, false]
    );
    // What stays is told by the rules there are now.
    let places = lab.places();
    let stayed = [places[1], places[3], places[5], places[6]];
    assert_eq!(stayed, [1, 2, 2, 1].map(Some));
}

#[tokio::test]
async fn the_first_balancer_is_the_way_and_whom_it_chose_is_not() {
    let rule = |to: &str| json!([{"network": "tcp,udp", "balancerTag": to}]);
    let lab = Lab::new("AsIs", &rule("rest"));
    let open = lab.open(&Flow::to("a.test")).await;
    lab.router
        .selection()
        .set_override("rest", "direct")
        .unwrap();
    assert_eq!(lab.hold(&rule("rest"), [&open]), [false]);
    // `best` is the second balancer it went by.
    assert_eq!(lab.hold(&rule("best"), [&open]), [true]);

    // `line` is where both lead, but nobody may choose any more.
    let open = lab.open(&Flow::to("a.test")).await;
    assert_eq!(lab.hold(&json!([]), [&open]), [true]);
    // No rule and a rule to the same outbound are one way.
    let open = lab.open(&Flow::to("a.test")).await;
    let named = json!([{"network": "tcp", "outboundTag": "line"}]);
    assert_eq!(lab.hold(&named, [&open]), [false]);
}

#[tokio::test]
async fn an_address_nobody_kept_closes_nothing_that_may_go_the_same_way() {
    for strategy in ["IPOnDemand", "IPIfNonMatch"] {
        let to = |way: &str| {
            json!([
                {"ip": ["192.0.2.0/24"], "outboundTag": "direct"},
                {"network": "udp", "balancerTag": way},
                {"domain": ["domain:b.test"], "balancerTag": way},
            ])
        };
        let lab = Lab::new(strategy, &to("rest"));
        let inside = lab.open(&Flow::to("a.test").answered("192.0.2.1")).await;
        let named = lab.open(&Flow::to("b.test").answered("203.0.113.1")).await;
        let udp = Flow::to("a.test").answered("203.0.113.1").udp();
        let udp = lab.open(&udp).await;
        let plain = lab.open(&Flow::to("203.0.113.1").udp()).await;
        let open = [&inside, &named, &udp, &plain];
        assert_eq!(lab.hold(&to("rest"), open), [false; 4], "{strategy}");
        // `inside` may still be at home. The others went by `rest`, where no
        // rule leads any more, whatever their addresses are.
        assert_eq!(
            lab.hold(&to("best"), open),
            [false, true, true, true],
            "{strategy}"
        );
        // Nor does a rule lead home.
        assert_eq!(lab.hold(&json!([]), [&inside]), [true], "{strategy}");
    }
}

#[tokio::test]
async fn a_rule_by_address_alone_does_not_have_the_name_looked_up() {
    // The app's own rule for the local network, in front of everything.
    let at_home = json!({"ip": ["192.168.0.0/16"], "resolve": false, "outboundTag": "direct"});
    let rest = json!({"network": "tcp,udp", "balancerTag": "rest"});
    let outside = json!({"domain": ["domain:a.test"], "outboundTag": "direct"});
    let lab = Lab::new("IPOnDemand", &json!([at_home, outside, rest]));
    let site = lab.open(&Flow::to("a.test").answered("192.168.1.1")).await;
    let other = lab.open(&Flow::to("b.test").answered("192.168.1.1")).await;
    let printer = lab.open(&Flow::to("192.168.1.1")).await;
    // The site has to go by a server now. Nobody takes it for one at home.
    assert_eq!(
        lab.hold(&json!([at_home, rest]), [&site, &other, &printer]),
        [true, false, false]
    );
}

#[tokio::test]
async fn a_rule_by_program_takes_what_is_known_to_be_of_it_and_nothing_else() {
    let outside = |program: &str| json!({"process": [program], "outboundTag": "direct"});
    let udp = json!({"network": "udp", "outboundTag": "direct"});
    let rest = json!({"network": "tcp,udp", "balancerTag": "rest"});
    let lab = Lab::new("AsIs", &json!([outside("/bin/a"), udp, rest]));
    let a = lab.open(&Flow::to("a.test").of_program("/bin/a")).await;
    let b = lab.open(&Flow::to("a.test").of_program("/bin/b")).await;
    let unknown = lab.open(&Flow::to("a.test")).await;
    let unknown_udp = lab.open(&Flow::to("a.test").udp()).await;
    // Nobody knows whose the last one is. It has to go by a server now, and
    // does not stay outside because it may be one of `/bin/b`.
    assert_eq!(
        lab.hold(
            &json!([outside("/bin/b"), rest]),
            [&a, &b, &unknown, &unknown_udp]
        ),
        [true, true, false, true]
    );
}

#[tokio::test]
async fn a_login_is_kept_and_what_the_core_asks_itself_stays() {
    let rules = |way: &str| {
        json!([
            {"user": ["line"], "outboundTag": "line"},
            {"network": "tcp,udp", "outboundTag": way},
        ])
    };
    let lab = Lab::new("AsIs", &rules("direct"));
    let login = Flow {
        user: Some("line"),
        ..Flow::to("a.test")
    };
    let of_the_line = lab.open(&login).await;
    let flow = Flow::to("192.0.2.53");
    let (path, outbound) = lab.way(&flow).await.unwrap();
    let (target, _) = flow.targets();
    let question = lab.registry.register_from(
        Some("in".to_owned()),
        Some(outbound),
        target.clone(),
        Origin::new(path, &target, &target).own(),
    );
    let plain = lab.open(&flow).await;
    assert_eq!(
        lab.hold(&rules("other"), [&of_the_line, &question, &plain]),
        [false, false, true]
    );
}

/// The rules changed while its name was being looked up.
#[tokio::test]
async fn a_flow_that_older_rules_led_is_asked_about_when_it_comes() {
    let rule = |to: &str| json!([{"network": "tcp,udp", "outboundTag": to}]);
    let lab = Lab::new("AsIs", &rule("direct"));
    let flow = Flow::to("a.test");
    let (path, outbound) = lab.way(&flow).await.unwrap();
    lab.replace(&rule("other"));
    let kept = lab.register(&flow, path, outbound.clone());
    assert!(!kept.close_signal().is_asked(), "nobody has asked for it");
    assert_eq!(lab.registry.close_rerouted(&lab.router), 1);

    let late = lab.register(&flow, path, outbound.clone());
    assert!(late.close_signal().is_asked());
    assert!(!lab.open(&flow).await.close_signal().is_asked());
    lab.replace(
        &json!([{"port": 80, "outboundTag": "other"}, {"port": 443, "outboundTag": "direct"}]),
    );
    let back = lab.register(&flow, path, outbound);
    assert!(!back.close_signal().is_asked(), "the rules of now hold");
    assert_eq!(lab.places().last(), Some(&Some(1)));
}

#[tokio::test]
async fn a_loopback_is_followed() {
    let rules = |looped: &str| {
        json!([
            {"inboundTag": ["looped"], "domain": ["domain:a.test"], "outboundTag": looped},
            {"inboundTag": ["looped"], "outboundTag": "line"},
            {"network": "tcp,udp", "outboundTag": "again"},
        ])
    };
    let lab = Lab::new("AsIs", &rules("direct"));
    let a = lab.open(&Flow::to("a.test")).await;
    let b = lab.open(&Flow::to("b.test")).await;
    assert_eq!(lab.hold(&rules("direct"), [&a, &b]), [false, false]);
    assert_eq!(lab.places(), [Some(0), Some(1)]);
    assert_eq!(lab.hold(&rules("other"), [&a, &b]), [true, false]);
    // Round and round leads nowhere.
    let spin = json!([{"network": "tcp,udp", "outboundTag": "again"}]);
    assert_eq!(lab.hold(&spin, [&b]), [true]);
}

/// What it chooses is its own affair, and here the rules have the next word.
#[tokio::test]
async fn a_balancer_that_leads_to_a_loopback_may_lead_anywhere() {
    for balancer in ["round", "outer"] {
        let rules = json!([
            {"inboundTag": ["looped"], "outboundTag": "direct"},
            {"network": "tcp,udp", "balancerTag": balancer},
        ]);
        let lab = Lab::new("AsIs", &rules);
        let open = lab.open(&Flow::to("a.test")).await;
        assert_eq!(lab.places(), [Some(0)]);
        assert_eq!(lab.hold(&rules, [&open]), [false], "{balancer}");
        let best = json!([{"network": "tcp,udp", "balancerTag": "best"}]);
        assert_eq!(lab.hold(&best, [&open]), [true], "{balancer}");
    }
}

/// A rule with some of the conditions there are.
fn some_rule(rng: &mut StdRng) -> Value {
    let mut rule = serde_json::Map::new();
    let mut add = |rng: &mut StdRng, name: &str, values: &[&str]| {
        if rng.gen_ratio(1, 5) {
            let value = values.choose(rng).unwrap();
            rule.insert(name.to_owned(), json!([value]));
        }
    };
    add(rng, "domain", &["full:a.test", "full:b.test"]);
    add(rng, "ip", &["192.0.2.1", "192.0.2.2", "192.0.2.0/24"]);
    add(rng, "user", &["u"]);
    add(rng, "inboundTag", &["in", "looped"]);
    add(rng, "source", &["10.0.0.1", "10.0.0.2"]);
    add(rng, "process", &["/bin/a", "/bin/b"]);
    add(rng, "protocol", &["tls"]);
    let networks = ["tcp", "udp", "tcp,udp", "tcp,udp"];
    rule.insert("network".to_owned(), json!(networks.choose(rng)));
    if rule.contains_key("ip") && rng.gen_ratio(1, 3) {
        rule.insert("resolve".to_owned(), json!(false));
    }
    let (kind, to) = *[
        ("outboundTag", "line"),
        ("outboundTag", "direct"),
        ("outboundTag", "other"),
        ("outboundTag", "again"),
        ("balancerTag", "best"),
        ("balancerTag", "rest"),
    ]
    .choose(rng)
    .unwrap();
    rule.insert(kind.to_owned(), json!(to));
    Value::Object(rule)
}

fn some_rules(rng: &mut StdRng) -> Value {
    (0..rng.gen_range(0..5)).map(|_| some_rule(rng)).collect()
}

fn some_flow(rng: &mut StdRng) -> Flow {
    let addresses = ["192.0.2.1", "192.0.2.2", "203.0.113.1"].map(|ip| ip.parse().unwrap());
    let name = ["a.test", "b.test"].choose(rng).copied();
    let (name, address) = match rng.gen_range(0..3) {
        0 => (name, None),
        1 => (None, addresses.choose(rng).copied()),
        _ => (name, addresses.choose(rng).copied()),
    };
    Flow {
        user: [None, Some("u")].choose(rng).copied().unwrap(),
        program: rng.gen_bool(0.5).then(|| program("/bin/a")),
        network: *[Network::Tcp, Network::Udp].choose(rng).unwrap(),
        name,
        address,
        ..Flow::to("a.test")
    }
}

/// `flow` with all that nobody keeps of it, however it may have been.
fn cases(flow: &Flow) -> Vec<Flow> {
    let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
    let answers = [
        None,
        Some(vec![]),
        Some(vec![ip(1)]),
        Some(vec![ip(2)]),
        Some(vec![ip(1), ip(2)]),
        Some(vec!["203.0.113.1".parse().unwrap()]),
    ];
    let mut cases = Vec::new();
    for source in ["10.0.0.1:5000", "10.0.0.2:5000"] {
        for protocol in [None, Some("tls")] {
            for answer in &answers {
                cases.push(Flow {
                    source: source.parse().unwrap(),
                    protocol,
                    answer: answer.clone(),
                    ..flow.clone()
                });
            }
        }
    }
    cases
}

/// The flows' own selection is asked for every case that what is not kept
/// leaves open, for rules and flows made at random: a flow that may go the
/// same way is never closed, and one of which all that matters is known is
/// closed when it goes another.
#[tokio::test]
async fn the_answer_is_the_one_the_rules_give_the_flow_itself() {
    let mut rng = StdRng::seed_from_u64(0x6c69_7665);
    let mut told = [0; 3];
    for _ in 0..1_500 {
        let strategy = *["AsIs", "IPIfNonMatch", "IPOnDemand"]
            .choose(&mut rng)
            .unwrap();
        let (old, new) = (some_rules(&mut rng), some_rules(&mut rng));
        let (lab, flow) = (Lab::new(strategy, &old), some_flow(&mut rng));
        let opened = cases(&flow).choose(&mut rng).cloned().unwrap();
        let Some((path, outbound)) = lab.way(&opened).await else {
            // Round and round.
            continue;
        };
        lab.replace(&new);
        let (target, dial_target) = flow.targets();
        let known = KnownFlow {
            inbound_tag: Some(flow.inbound),
            user: flow.user,
            program: flow.program.as_deref(),
            target: &dial_target,
            site: flow.address.and(target_domain(&target)),
        };
        let policy = lab.router.routing_policy_state();
        let stays = lab
            .router
            .still_leads(&policy, known, path, Some(&outbound))
            .is_some();

        let way = |path: RoutePath, outbound: &str| match path.groups().next() {
            Some(balancer) => Err(balancer),
            None => Ok(outbound.to_owned()),
        };
        let went = way(path, &outbound);
        let mut may = false;
        for case in cases(&flow) {
            if let Some((path, outbound)) = lab.way(&case).await {
                may |= way(path, &outbound) == went;
            }
        }
        let rules = new.as_array().unwrap();
        let has = |name: &str| rules.iter().any(|rule| rule.get(name).is_some());
        let looks_up = match strategy {
            "AsIs" => false,
            // `resolve` is a word for the other one alone.
            "IPIfNonMatch" => has("ip"),
            _ => rules
                .iter()
                .any(|rule| rule.get("ip").is_some() && rule.get("resolve").is_none()),
        };
        let all_known = !has("source") && !has("protocol") && (flow.name.is_none() || !looks_up);
        let case = format!("{strategy}: {flow:?} went {went:?} by {old}\nnow {new}");
        assert!(stays || !may, "closed without need: {case}");
        assert!(!all_known || stays == may, "kept without need: {case}");
        told[usize::from(stays) + usize::from(stays && !all_known)] += 1;

        lab.replace(&old);
        let policy = lab.router.routing_policy_state();
        let again = lab
            .router
            .still_leads(&policy, known, path, Some(&outbound));
        assert!(again.is_some(), "its own rules ended it: {case}");
    }
    assert!(told.iter().all(|seen| *seen > 100), "{told:?}");
}
