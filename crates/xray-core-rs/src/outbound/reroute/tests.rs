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

/// The local network goes directly by its addresses, which every name is looked
/// up for. A name that a rule before that took has no address that anybody
/// knows of: it may be one of the local network, and that is no reason to
/// leave it on a way that was taken back.
#[tokio::test]
async fn a_way_that_was_taken_back_is_not_kept_by_a_rule_that_may_fit() {
    let ways = [
        ("outboundTag", "direct"),
        ("outboundTag", "other"),
        ("balancerTag", "best"),
    ];
    for strategy in ["IPOnDemand", "IPIfNonMatch"] {
        for (to, way) in ways {
            let own = [
                json!({"domain": ["domain:a.test"], to: way}),
                json!({"port": 8443, to: way}),
                json!({"network": "udp", to: way}),
                json!({"user": ["u"], to: way}),
                json!({"process": ["/bin/a"], to: way}),
            ];
            let home = json!({"ip": ["192.168.0.0/16"], to: way});
            let all = own.iter().chain([&home]).collect::<Vec<_>>();
            let lab = Lab::new(strategy, &json!(all));
            let b = Flow::to("b.test");
            let by_name = lab.open(&Flow::to("a.test")).await;
            let by_port = Flow {
                port: 8443,
                ..b.clone()
            };
            let by_port = lab.open(&by_port).await;
            let by_network = lab.open(&b.clone().udp()).await;
            let by_login = Flow {
                user: Some("u"),
                ..b.clone()
            };
            let by_login = lab.open(&by_login).await;
            let by_program = lab.open(&b.of_program("/bin/a")).await;
            let open = [&by_name, &by_port, &by_network, &by_login, &by_program];
            let case = format!("{strategy} by {way}");
            assert_eq!(lab.places(), [0, 1, 2, 3, 4].map(Some), "{case}");
            assert_eq!(lab.hold(&json!(all), open), [false; 5], "{case}");
            assert_eq!(lab.hold(&json!([home]), open), [true; 5], "{case}");
        }
    }
}

/// The address by which a rule took a name is kept with the connection. So
/// what such a rule led stays for as long as one takes that address the same
/// way, and another rule by address is not taken for it.
#[tokio::test]
async fn what_went_by_the_address_of_its_name_is_asked_about_by_that_address() {
    for strategy in ["IPOnDemand", "IPIfNonMatch"] {
        let more = json!({"domain": ["domain:c.test"], "outboundTag": "other"});
        let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "direct"});
        let country = json!({"ip": ["203.0.113.0/24"], "outboundTag": "direct"});
        let lab = Lab::new(strategy, &json!([home, country]));
        let at_home = lab.open(&Flow::to("a.test").answered("192.168.1.1")).await;
        // The country's address is the second of its two.
        let inside = Flow {
            answer: Some(
                ["198.51.100.1", "203.0.113.1"]
                    .map(|ip| ip.parse().unwrap())
                    .into(),
            ),
            ..Flow::to("a.test")
        };
        let inside = lab.open(&inside).await;
        let outside = lab.open(&Flow::to("a.test").answered("198.51.100.1")).await;
        let open = [&at_home, &inside, &outside];
        assert_eq!(lab.places(), [Some(0), Some(1), None], "{strategy}");
        assert_eq!(
            lab.hold(&json!([more, home, country]), open),
            [false; 3],
            "nothing to do with them: {strategy}"
        );
        assert_eq!(lab.places(), [Some(1), Some(2), None], "{strategy}");
        assert_eq!(
            lab.hold(&json!([more, home]), open),
            [false, true, false],
            "the country is taken back: {strategy}"
        );
        assert_eq!(
            lab.hold(&json!([more]), [&at_home, &outside]),
            [true, false],
            "{strategy}"
        );
    }
}

/// A name was looked up for the rules before the one that led it, too. So it
/// is known whether a new one by address takes it.
#[tokio::test]
async fn a_new_rule_by_address_takes_what_was_looked_up_for_others() {
    for strategy in ["IPOnDemand", "IPIfNonMatch"] {
        let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "direct"});
        let country = json!({"ip": ["203.0.113.0/24"], "outboundTag": "other"});
        let lab = Lab::new(strategy, &json!([home]));
        let inside = lab.open(&Flow::to("a.test").answered("203.0.113.1")).await;
        let outside = lab.open(&Flow::to("b.test").answered("198.51.100.1")).await;
        // It has no address, or nobody could say.
        let nowhere = lab.open(&Flow::to("c.test")).await;
        let open = [&inside, &outside, &nowhere];
        assert_eq!(
            lab.hold(&json!([home, country]), open),
            [true, false, false],
            "{strategy}"
        );
    }
}

/// What is known of a connection goes with it from change to change, whatever
/// leads it in between.
#[tokio::test]
async fn several_changes_in_a_row_ask_about_the_same_connection() {
    let by_name = |name: &str| json!({"domain": [name], "outboundTag": "direct"});
    let (a, b) = (by_name("domain:a.test"), by_name("domain:b.test"));
    let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "direct"});
    let country = json!({"ip": ["203.0.113.0/24"], "outboundTag": "direct"});
    let lab = Lab::new("IPOnDemand", &json!([b, home, country]));
    let by_address = Flow::to("a.test").answered("203.0.113.1");
    let by_address = lab.open(&by_address).await;
    let by_name = Flow::to("b.test").answered("203.0.113.1");
    let by_name = lab.open(&by_name).await;
    let open = [&by_address, &by_name];
    assert_eq!(lab.places(), [Some(2), Some(0)]);
    // A rule by its name leads the first one now, and the country's is gone.
    assert_eq!(lab.hold(&json!([a, b, home]), open), [false; 2]);
    assert_eq!(lab.places(), [Some(0), Some(1)]);
    // Then the country is back, and nothing goes by its name. Nobody has
    // looked the second one's up, so it does not count as one of the country.
    assert_eq!(lab.hold(&json!([home, country]), open), [false, true]);
    assert_eq!(lab.places()[0], Some(1));
    assert_eq!(lab.hold(&json!([home]), [&by_address]), [true]);
}

/// A name that a rule before any by address took was never looked up. Such a
/// connection stays where every address leads the same way.
#[tokio::test]
async fn an_address_that_nobody_knows_has_to_make_no_difference() {
    let named = json!({"domain": ["domain:a.test"], "balancerTag": "best"});
    let rest = json!({"network": "tcp,udp", "balancerTag": "best"});
    let home = |to: &str| json!({"ip": ["192.168.0.0/16"], "balancerTag": to});
    let unasked = json!({"ip": ["192.168.0.0/16"], "resolve": false, "balancerTag": "rest"});
    for (rules, closed) in [
        (json!([named, home("rest"), rest]), false),
        (json!([home("best"), rest]), false),
        (json!([home("rest"), rest]), true),
        (json!([home("best")]), true),
        (json!([home("rest"), named, rest]), true),
        // It has the address of no name that was not looked up before.
        (json!([unasked, rest]), false),
        (json!([home("best"), unasked, rest]), true),
    ] {
        let lab = Lab::new("IPOnDemand", &json!([named, rest]));
        let open = lab.open(&Flow::to("a.test").answered("198.51.100.1")).await;
        assert_eq!(lab.hold(&rules, [&open]), [closed], "{rules}");
    }
}

/// The client's address and what sniffing found are not kept. A rule that goes
/// by one of them may still fit what such a rule led, and nothing else.
#[tokio::test]
async fn a_rule_by_what_nobody_keeps_holds_what_such_a_rule_led() {
    let direct =
        |condition: &str, value: &str| json!({condition: [value], "outboundTag": "direct"});
    let name = direct("domain", "domain:a.test");
    let protocol = direct("protocol", "tls");
    let source = direct("source", "10.0.0.1");
    let more = json!({"port": 80, "outboundTag": "other"});
    // Of none of them, or else its name had been looked up.
    let both = json!({"protocol": ["quic"], "ip": ["192.168.0.0/16"], "outboundTag": "other"});
    let lab = Lab::new("IPOnDemand", &json!([both, name, protocol, source]));
    let by_name = lab.open(&Flow::to("a.test")).await;
    let by_protocol = Flow {
        protocol: Some("tls"),
        source: "10.0.0.2:5000".parse().unwrap(),
        ..Flow::to("b.test")
    };
    let by_protocol = lab.open(&by_protocol).await;
    let by_source = lab.open(&Flow::to("b.test")).await;
    let open = [&by_name, &by_protocol, &by_source];
    assert_eq!(lab.places(), [1, 2, 3].map(Some));
    let same = json!([more, both, name, protocol, source]);
    assert_eq!(lab.hold(&same, open), [false; 3]);
    assert_eq!(lab.hold(&json!([protocol]), open), [true, false, true]);
    // Over one more change, and not by the other condition.
    assert_eq!(lab.hold(&json!([source]), [&by_protocol]), [true]);
}

/// A name is looked up for a rule only where what is checked before its
/// address holds. That may be what nobody keeps, and then it may have been done
/// and may not.
#[tokio::test]
async fn a_lookup_that_may_have_been_made_for_a_rule_closes_nothing() {
    let asks = json!({"protocol": ["quic"], "ip": ["192.168.0.0/16"], "outboundTag": "other"});
    let country = json!({"ip": ["203.0.113.0/24"], "resolve": false, "outboundTag": "direct"});
    let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "other"});
    let more = json!({"port": 80, "outboundTag": "other"});
    let flow = Flow::to("a.test").answered("203.0.113.1");
    let quic = Flow {
        protocol: Some("quic"),
        ..flow.clone()
    };
    let lab = Lab::new("IPOnDemand", &json!([asks, country]));
    let open = [&lab.open(&quic).await, &lab.open(&flow).await];
    assert_eq!(lab.places(), [Some(1), None]);
    assert_eq!(lab.hold(&json!([more, asks, country]), open), [false; 2]);
    // The name of this one was looked up, and now it may not be.
    let lab = Lab::new("IPOnDemand", &json!([home]));
    let open = lab.open(&flow).await;
    assert_eq!(lab.hold(&json!([asks, country]), [&open]), [false]);
    assert_eq!(lab.hold(&json!([home, country]), [&open]), [true]);
}

#[tokio::test]
async fn a_rule_by_address_says_what_it_says_of_the_address_there_was() {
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
        // `inside` is still at home. The others went by `rest`, where no rule
        // leads any more, whatever their addresses are.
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

/// So is one that the answer led: by what the answer was.
#[tokio::test]
async fn a_flow_that_comes_late_brings_the_address_its_name_had() {
    let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "direct"});
    let country = json!({"ip": ["203.0.113.0/24"], "outboundTag": "direct"});
    let named = json!({"domain": ["domain:a.test"], "outboundTag": "direct"});
    let lab = Lab::new("IPOnDemand", &json!([home, country]));
    let by_address = Flow::to("b.test").answered("203.0.113.1");
    let (path, outbound) = lab.way(&by_address).await.unwrap();
    lab.replace(&json!([named, home, country]));
    let by_name = Flow::to("a.test");
    let (path_of_name, _) = lab.way(&by_name).await.unwrap();
    lab.replace(&json!([country, home]));
    assert_eq!(lab.registry.close_rerouted(&lab.router), 0);
    let stays = lab.register(&by_address, path, outbound.clone());
    assert!(!stays.close_signal().is_asked());
    let goes = lab.register(&by_name, path_of_name, outbound.clone());
    assert!(goes.close_signal().is_asked());
    lab.replace(&json!([home]));
    assert_eq!(lab.registry.close_rerouted(&lab.router), 1);
    let late = lab.register(&by_address, path, outbound);
    assert!(late.close_signal().is_asked());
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

    // Whatever its address is, it comes into the same one.
    let lab = Lab::new("IPOnDemand", &rules("direct"));
    let a = lab.open(&Flow::to("a.test")).await;
    let mut more = rules("direct");
    let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "again"});
    more.as_array_mut().unwrap().insert(2, home);
    assert_eq!(lab.hold(&more, [&a]), [false]);
}

/// The first rules go by the address of a name and by where it comes from, and
/// what comes out of the loopback by neither. Both are known of it all the same.
#[tokio::test]
async fn what_led_to_a_loopback_is_known_behind_it() {
    let looped = json!({"inboundTag": ["looped"], "outboundTag": "direct"});
    let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "direct"});
    let country = json!({"ip": ["203.0.113.0/24"], "outboundTag": "again"});
    let source = json!({"source": ["10.0.0.1"], "outboundTag": "again"});
    let other = json!({"source": ["10.0.0.2"], "outboundTag": "direct"});
    let lab = Lab::new("IPOnDemand", &json!([looped, home, country, source]));
    let inside = Flow::to("a.test").answered("203.0.113.1");
    let inside = lab.open(&inside).await;
    let outside = Flow::to("a.test").answered("198.51.100.1");
    let outside = lab.open(&outside).await;
    let open = [&inside, &outside];
    assert_eq!(lab.places(), [Some(0), Some(0)]);
    assert_eq!(
        lab.hold(&json!([home, looped, country, source]), open),
        [false; 2]
    );
    // Without the country, that others go directly by their addresses.
    assert_eq!(
        lab.hold(&json!([home, looped, source]), open),
        [true, false]
    );
    // That one may come from there.
    assert_eq!(lab.hold(&json!([home, other]), [&outside]), [false]);
    assert_eq!(lab.hold(&json!([home]), [&outside]), [true]);

    // What sniffing found does not come out of it.
    let sniffed = json!({"protocol": ["tls"], "outboundTag": "again"});
    let behind = json!({"inboundTag": ["looped"], "protocol": ["tls"], "outboundTag": "direct"});
    let lab = Lab::new("AsIs", &json!([looped, sniffed]));
    let tls = Flow {
        protocol: Some("tls"),
        ..Flow::to("a.test")
    };
    let tls = lab.open(&tls).await;
    assert_eq!(lab.hold(&json!([looped, behind, sniffed]), [&tls]), [false]);
    assert_eq!(lab.hold(&json!([behind, sniffed]), [&tls]), [true]);
}

/// Whom it chooses is its own affair. Where that may be a loopback, the rules
/// have the next word.
#[tokio::test]
async fn a_balancer_that_leads_to_a_loopback_leads_where_the_rules_say() {
    for balancer in ["round", "outer"] {
        let rules = |looped: &str| {
            json!([
                {"inboundTag": ["looped"], "outboundTag": looped},
                {"network": "tcp,udp", "balancerTag": balancer},
            ])
        };
        let lab = Lab::new("AsIs", &rules("direct"));
        let open = lab.open(&Flow::to("a.test")).await;
        assert_eq!(lab.places(), [Some(0)]);
        assert_eq!(lab.hold(&rules("direct"), [&open]), [false], "{balancer}");
        assert_eq!(lab.places(), [Some(0)]);
        assert_eq!(lab.hold(&rules("other"), [&open]), [true], "{balancer}");
        let open = lab.open(&Flow::to("a.test")).await;
        let best = json!([{"network": "tcp,udp", "balancerTag": "best"}]);
        assert_eq!(lab.hold(&best, [&open]), [true], "{balancer}");
    }
}

#[test]
fn every_condition_on_what_nobody_keeps_is_told_from_the_others() {
    let of = |condition: &str, value: Value| {
        let rule = json!([{condition: value, "outboundTag": "line"}]);
        Unkept::of(&config("AsIs", &rule).routing.rules[0])
    };
    let unkept = [
        of("protocol", json!(["tls"])),
        of("attrs", json!({":method": "GET"})),
        of("sourcePort", json!(5000)),
        of("localPort", json!(1080)),
        of("source", json!(["10.0.0.1"])),
        of("localIP", json!(["10.0.0.1"])),
    ];
    for (at, one) in unkept.iter().enumerate() {
        // The order in which a new connection is asked about them.
        assert_eq!(one.has_any_of(Unkept::SNIFFED), at < 2, "{at}");
        assert_eq!(one.has_any_of(Unkept::BEFORE_LOOKUP), at < 4, "{at}");
        for (other_at, other) in unkept.iter().enumerate() {
            assert_eq!(one.is_within(*other), at == other_at, "{at} {other_at}");
        }
    }
    for (condition, value) in [
        ("inboundTag", json!(["in"])),
        ("network", json!("tcp")),
        ("port", json!(443)),
        ("domain", json!(["a.test"])),
        ("ip", json!(["192.0.2.1"])),
        ("user", json!(["u"])),
        ("process", json!(["/bin/a"])),
    ] {
        assert_eq!(of(condition, value), Unkept::default(), "{condition}");
    }
}

/// It is kept with every connection there is.
#[test]
fn the_path_of_a_connection_stays_small() {
    assert!(std::mem::size_of::<RoutePath>() <= 36);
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
    add(rng, "protocol", &["tls", "quic"]);
    let networks = ["tcp", "udp", "tcp,udp", "tcp,udp"];
    rule.insert("network".to_owned(), json!(networks.choose(rng)));
    if rng.gen_ratio(1, 5) {
        let port = [5000, 6000].choose(rng);
        rule.insert("sourcePort".to_owned(), json!(port));
    }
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
        ("balancerTag", "round"),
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

/// `flow` from each of `sources` by each of `protocols`, with every one of
/// `answers`.
fn cases(
    flow: &Flow,
    sources: &[&str],
    protocols: &[Option<&'static str>],
    answers: &[Option<Vec<IpAddr>>],
) -> Vec<Vec<Flow>> {
    let of_clients = sources.iter().flat_map(|source| {
        let source = source.parse().unwrap();
        protocols.iter().map(move |protocol| (source, *protocol))
    });
    let with_answers = of_clients.map(|(source, protocol)| {
        let cases = answers.iter().map(|answer| Flow {
            source,
            protocol,
            answer: answer.clone(),
            ..flow.clone()
        });
        cases.collect()
    });
    with_answers.collect()
}

const SOURCES: [&str; 4] = [
    "10.0.0.1:5000",
    "10.0.0.1:6000",
    "10.0.0.2:5000",
    "10.0.0.2:6000",
];
const PROTOCOLS: [Option<&str>; 3] = [None, Some("tls"), Some("quic")];

/// No answer, one without an address, and some with the addresses there are:
/// `192.0.2.3` is in the net of a rule, and the last in none.
fn answers() -> Vec<Option<Vec<IpAddr>>> {
    let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
    let other = "203.0.113.1".parse().unwrap();
    let some = [
        vec![],
        vec![ip(1)],
        vec![ip(2)],
        vec![ip(3)],
        vec![ip(2), ip(1)],
        vec![other],
    ];
    [None].into_iter().chain(some.map(Some)).collect()
}

/// `flow`, which went by `path`, as the rules of now are asked about it: with
/// each client's address and protocol where a rule by such a thing led it, and
/// else with one that no rule has; and with the address that is kept of its
/// name, or every one where nobody looked it up.
fn cases_after(flow: &Flow, path: RoutePath) -> Vec<Vec<Flow>> {
    let led_by = |condition: Value| {
        let mut rule = json!({"outboundTag": "line"});
        rule.as_object_mut()
            .unwrap()
            .extend(condition.as_object().unwrap().clone());
        let rule = &config("AsIs", &json!([rule])).routing.rules[0];
        Unkept::of(rule).is_within(path.learned.unkept)
    };
    let sources: &[_] = match (
        led_by(json!({"source": ["10.0.0.1"]})),
        led_by(json!({"sourcePort": "5000"})),
    ) {
        (true, true) => &SOURCES,
        (true, false) => &["10.0.0.1:7000", "10.0.0.2:7000"],
        (false, true) => &["10.0.0.9:5000", "10.0.0.9:6000"],
        (false, false) => &["10.0.0.9:7000"],
    };
    let protocols: &[_] = if led_by(json!({"protocol": ["tls"]})) {
        &PROTOCOLS
    } else {
        &PROTOCOLS[..1]
    };
    let answers = match path.learned.address {
        Some(address) => vec![Some(address.into_iter().collect())],
        None => answers(),
    };
    cases(flow, sources, protocols, &answers)
}

/// The flows' own selection is asked for every case that what is kept leaves
/// open, for rules and flows made at random. A flow stays where one client and
/// protocol lead it the way it went with every address its name may have, and
/// is closed where none do. The rules that led it never end it.
#[tokio::test]
async fn the_answer_is_the_one_the_rules_give_the_flow_itself() {
    let mut rng = StdRng::seed_from_u64(0x6c69_7665);
    let mut told = [0; 4];
    for _ in 0..5_000 {
        let strategy = *["AsIs", "IPIfNonMatch", "IPOnDemand"]
            .choose(&mut rng)
            .unwrap();
        let (old, new) = (some_rules(&mut rng), some_rules(&mut rng));
        let (lab, flow) = (Lab::new(strategy, &old), some_flow(&mut rng));
        let opened = cases(&flow, &SOURCES, &PROTOCOLS, &answers()).concat();
        let opened = opened.choose(&mut rng).unwrap();
        let Some((path, outbound)) = lab.way(opened).await else {
            // Round and round.
            continue;
        };
        let case = format!("{strategy}: {opened:?} went by {old}\nnow {new}");
        let there_are = opened.answer.clone();
        let there_are = there_are.unwrap_or(opened.address.into_iter().collect());
        match path.learned.address {
            Some(Some(address)) => assert!(there_are.contains(&address), "{path:?}: {case}"),
            Some(None) => assert_eq!(there_are, [] as [IpAddr; 0], "{case}"),
            None => {}
        }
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
        for addresses in cases_after(&flow, path) {
            let mut all = true;
            for case in addresses {
                all &= lab.way(&case).await.is_some_and(|(now, outbound)| {
                    // A balancer in front of a loopback, which the path does
                    // not say, is a way of its own.
                    let another = now.learned.by_choice && !path.learned.by_choice;
                    !another && way(now, &outbound) == went
                });
            }
            may |= all;
        }
        let new = new.as_array().unwrap();
        let by_address = new.iter().filter(|rule| rule.get("ip").is_some());
        // One of them may take every address that another has.
        let hidden = path.learned.address.is_none() && by_address.clone().count() > 1;
        assert!(
            stays || !may || hidden,
            "closed without need, {went:?}: {case}"
        );
        // A name that such a rule may have had looked up, and may not.
        let perhaps = by_address.filter(|rule| rule.get("resolve").is_none());
        let perhaps = perhaps
            .filter(|rule| rule.get("protocol").or(rule.get("sourcePort")).is_some())
            .count();
        let all_known = path.learned.unkept == Unkept::default() && perhaps == 0;
        assert!(
            !stays || may || !all_known,
            "kept without need, {went:?}: {case}"
        );
        told[usize::from(stays) + 2 * usize::from(all_known && !hidden)] += 1;

        lab.replace(&old);
        let policy = lab.router.routing_policy_state();
        let again = lab
            .router
            .still_leads(&policy, known, path, Some(&outbound));
        assert!(again.is_some(), "its own rules ended it: {case}");
    }
    assert!(told.iter().all(|seen| *seen > 200), "{told:?}");
}
