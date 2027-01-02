use std::sync::atomic::Ordering;

use serde_json::{json, Value};

use super::*;
use crate::health::tests::{parse, socks, socks_connect, socks_server};
use crate::outbound::groups::{FlowSite, GroupPath};
use crate::{Core, OutboundGroupAnswer, OutboundGroupMember, OutboundProbeError};

/// A network of five servers, `direct` and `block` in which time is told,
/// not waited for.
struct Lab {
    router: OutboundRouter,
    schedule: Schedule,
    start: Instant,
    now: Instant,
    /// In how many milliseconds each outbound answers; the others keep silent
    /// until the question is given up.
    servers: HashMap<&'static str, u64>,
    /// The questions under way, and when each ends with what.
    asked: Vec<(Instant, Ask, Option<Duration>)>,
    /// Who was asked, in order, and when.
    log: Vec<(u64, String)>,
}

fn group(tag: &str, kind: &str, members: &[&str], settings: Value) -> Value {
    json!({"tag": tag, "members": members, "strategy": {"type": kind, "settings": settings}})
}

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

impl Lab {
    fn new(balancers: Value, servers: &[(&'static str, u64)]) -> Self {
        let mut outbounds: Vec<Value> = (1..=5)
            .map(|at| {
                json!({"tag": format!("s{at}"), "protocol": "socks",
                    "settings": {"address": format!("192.0.2.{at}"), "port": 1080}})
            })
            .collect();
        outbounds.push(json!({"tag": "direct", "protocol": "freedom"}));
        outbounds.push(json!({"tag": "block", "protocol": "blackhole"}));
        let config = parse(&json!({"outbounds": outbounds, "routing": {"balancers": balancers}}));
        let router = OutboundRouter::new(Arc::new(config));
        let schedule = Schedule::new(router.selection_handle());
        let start = Instant::now();
        Self {
            router,
            schedule,
            start,
            now: start,
            servers: servers.iter().copied().collect(),
            asked: Vec::new(),
            log: Vec::new(),
        }
    }

    /// Lives on for `time` as the task does, four questions at once.
    fn pass(&mut self, time: Duration) {
        let end = self.now + time;
        for _ in 0..10_000 {
            self.schedule.tick(self.now);
            while self.asked.len() < 4 {
                let Some(ask) = self.schedule.next(self.now) else {
                    break;
                };
                let tag = self.router.selection().leaf_tag(ask.leaf).unwrap();
                let timeout = self.schedule.checks[ask.check].spec.timeout;
                let answer = self.servers.get(tag).copied().map(ms);
                let answer = answer.filter(|delay| *delay < timeout);
                self.log
                    .push(((self.now - self.start).as_millis() as u64, tag.to_owned()));
                self.asked
                    .push((self.now + answer.unwrap_or(timeout), ask, answer));
            }
            let wake_at = self.schedule.wake_at(self.now);
            let heard_at = self.asked.iter().map(|(at, _, _)| *at).min();
            let next = wake_at.into_iter().chain(heard_at).min();
            let Some(next) = next.filter(|next| *next <= end) else {
                self.now = end;
                return;
            };
            self.now = self.now.max(next);
            if let Some(at) = self.asked.iter().position(|(at, _, _)| *at <= self.now) {
                let (_, ask, answer) = self.asked.remove(at);
                let round_trip = Duration::ZERO;
                let answer = answer.map(|delay| ProbeTimes { delay, round_trip });
                self.schedule.hear(ask, answer, self.now);
            }
        }
        panic!("it goes round and round");
    }

    /// Where a flow by `group` goes now.
    fn flow(&self, group: &str) -> String {
        let node = self
            .router
            .selection()
            .select(group, FlowSite::default(), &mut GroupPath::default())
            .unwrap()
            .unwrap();
        self.router
            .graph()
            .node(node)
            .unwrap()
            .tag()
            .unwrap()
            .to_owned()
    }

    /// A flow by `group` that cannot open.
    fn failed_flow(&self, group: &str) {
        let tag = self.flow(group);
        let node = self.router.graph().node_for_tag(&tag).unwrap();
        self.router.selection().report_dial_failure(node);
    }

    /// Who was asked since this was last called.
    fn asked(&mut self) -> Vec<String> {
        self.log.drain(..).map(|(_, tag)| tag).collect()
    }
}

#[test]
fn nobody_is_asked_before_a_flow_and_then_everybody_is() {
    let members = ["s2", "block", "s1", "s3"];
    let mut lab = Lab::new(
        json!([group("auto", "fastest", &members, json!({}))]),
        &[("s1", 80), ("s2", 300), ("s3", 120)],
    );
    lab.pass(secs(600));
    assert_eq!(lab.asked(), [""; 0]);

    assert_eq!(lab.flow("auto"), "s2");
    lab.pass(ms(79));
    assert_eq!(
        lab.asked(),
        ["s2", "s1", "s3"],
        "and nobody else: `block` has nothing to say"
    );
    assert_eq!(lab.flow("auto"), "s2");
    lab.pass(ms(1));
    assert_eq!(lab.flow("auto"), "s1", "the first answer decides");
    lab.pass(secs(1));
    assert_eq!(lab.flow("auto"), "s1");
}

#[test]
fn when_all_have_answered_the_fastest_is_taken() {
    let mut lab = Lab::new(
        json!([group(
            "auto",
            "fastest",
            &["s1", "s2", "s3", "s4", "s5"],
            json!({})
        )]),
        &[
            ("s1", 100),
            ("s2", 110),
            ("s3", 120),
            ("s4", 130),
            ("s5", 20),
        ],
    );
    lab.flow("auto");
    lab.pass(ms(119));
    // Four are asked at once, so the fifth had to wait for the first answer.
    assert_eq!(lab.flow("auto"), "s1");
    lab.pass(ms(11));
    assert_eq!(lab.flow("auto"), "s5");
}

#[test]
fn a_silent_first_member_is_left_while_others_answer() {
    for kind in ["fastest", "firstAlive"] {
        let settings = json!({"first": "s1"});
        let mut lab = Lab::new(
            json!([group("auto", kind, &["s1", "s2", "s3"], settings)]),
            &[("s2", 200), ("s3", 100)],
        );
        lab.flow("auto");
        lab.pass(ms(1_499));
        assert_eq!(lab.flow("auto"), "s1", "{kind}: it has its time");
        lab.pass(ms(1));
        let next = if kind == "fastest" { "s3" } else { "s2" };
        assert_eq!(lab.flow("auto"), next, "{kind}");
        lab.pass(secs(5));
        assert_eq!(lab.flow("auto"), next, "{kind}");
    }
}

#[test]
fn a_late_answer_is_an_answer() {
    let mut lab = Lab::new(
        json!([group("auto", "firstAlive", &["s1", "s2"], json!({}))]),
        &[("s1", 2_000), ("s2", 200)],
    );
    lab.flow("auto");
    lab.pass(ms(1_999));
    assert_eq!(lab.flow("auto"), "s2");
    lab.pass(ms(1));
    assert_eq!(
        lab.flow("auto"),
        "s1",
        "it is the first in order, and it lives"
    );
}

#[test]
fn members_are_asked_again_at_every_interval_while_flows_go_by_them() {
    let mut lab = Lab::new(
        json!([group(
            "auto",
            "fastest",
            &["s1", "s2"],
            json!({"interval": "60s"})
        )]),
        &[("s1", 100), ("s2", 200)],
    );
    lab.flow("auto");
    lab.pass(secs(1));
    assert_eq!(lab.asked(), ["s1", "s2"]);

    lab.flow("auto");
    lab.servers.insert("s2", 50);
    lab.pass(secs(58));
    assert_eq!(lab.asked(), [""; 0]);
    lab.pass(secs(2));
    assert_eq!(lab.asked(), ["s1", "s2"]);
    assert_eq!(lab.flow("auto"), "s2");

    // That flow is the last one: one more round, and everybody sleeps.
    lab.pass(secs(60));
    assert_eq!(lab.asked().len(), 2);
    lab.pass(secs(36_000));
    assert_eq!(lab.asked(), [""; 0]);
    assert_eq!(lab.schedule.wake_at(lab.now), None, "no timer runs either");

    lab.servers.remove("s2");
    lab.flow("auto");
    lab.pass(ms(100));
    assert_eq!(lab.asked(), ["s2", "s1"], "the one in use comes first");
}

#[test]
fn a_group_that_is_not_lazy_is_asked_from_the_start_on() {
    let settings = json!({"interval": "60s", "lazy": false});
    let mut lab = Lab::new(
        json!([group("auto", "fastest", &["s1", "s2"], settings)]),
        &[("s1", 100), ("s2", 50)],
    );
    lab.pass(secs(1));
    assert_eq!(lab.asked(), ["s1", "s2"]);
    assert_eq!(lab.flow("auto"), "s2");
    lab.pass(secs(180));
    assert_eq!(lab.asked().len(), 6);
}

#[test]
fn without_an_interval_the_clock_asks_nobody() {
    let mut lab = Lab::new(
        json!([group(
            "auto",
            "fastest",
            &["s1", "s2"],
            json!({"interval": "0s"})
        )]),
        &[("s1", 100), ("s2", 50)],
    );
    for _ in 0..5 {
        lab.flow("auto");
        lab.pass(secs(3_600));
    }
    assert_eq!(lab.asked(), ["s1", "s2"]);
    lab.failed_flow("auto");
    lab.pass(secs(1));
    assert_eq!(lab.asked(), ["s2"]);
}

#[test]
fn a_failed_flow_has_its_member_asked_and_nobody_else_while_it_answers() {
    let mut lab = Lab::new(
        json!([group("auto", "fastest", &["s1", "s2", "s3"], json!({}))]),
        &[("s1", 50), ("s2", 100), ("s3", 150)],
    );
    lab.flow("auto");
    lab.pass(secs(1));
    lab.asked();

    // A site is down behind a server that works.
    lab.failed_flow("auto");
    lab.pass(secs(1));
    assert_eq!(lab.asked(), ["s1"]);
    for _ in 0..8 {
        lab.failed_flow("auto");
        lab.pass(secs(1));
    }
    assert_eq!(lab.asked(), [""; 0], "once in ten seconds is enough");
    lab.pass(secs(3));
    assert_eq!(lab.asked(), ["s1"]);
    assert_eq!(lab.flow("auto"), "s1");
}

#[test]
fn a_dead_member_hands_over_to_the_best_known_one() {
    let mut lab = Lab::new(
        json!([group(
            "auto",
            "fastest",
            &["s1", "s2", "s3", "s4", "s5"],
            json!({})
        )]),
        &[
            ("s1", 50),
            ("s2", 300),
            ("s3", 100),
            ("s4", 200),
            ("s5", 400),
        ],
    );
    lab.flow("auto");
    lab.pass(secs(30));
    lab.asked();
    assert_eq!(lab.flow("auto"), "s1");

    lab.servers.remove("s1");
    lab.servers.remove("s3");
    lab.failed_flow("auto");
    lab.pass(ms(1_499));
    assert_eq!(lab.asked(), ["s1"]);
    assert_eq!(lab.flow("auto"), "s1");
    lab.pass(ms(1));
    assert_eq!(lab.flow("auto"), "s3", "at once, by what it said before");
    assert_eq!(
        lab.asked(),
        ["s3", "s4", "s2"],
        "but it has to say it again"
    );
    lab.pass(ms(1_500));
    assert_eq!(lab.flow("auto"), "s4", "it did not, and the next one did");
    lab.pass(secs(20));
    assert_eq!(lab.asked(), [""; 0]);
    assert_eq!(lab.flow("auto"), "s4");
}

#[test]
fn a_refusal_is_quicker_than_silence() {
    let mut lab = Lab::new(
        json!([group("reserve", "firstAlive", &["s1", "s2"], json!({}))]),
        &[("s1", 50), ("s2", 100)],
    );
    lab.flow("reserve");
    lab.pass(secs(30));
    lab.failed_flow("reserve");
    lab.schedule.tick(lab.now);
    let ask = lab.schedule.next(lab.now).unwrap();
    lab.schedule.hear(ask, None, lab.now);
    assert_eq!(lab.flow("reserve"), "s2");
}

#[test]
fn one_silence_at_the_interval_is_not_the_end_of_the_member_in_use() {
    let mut lab = Lab::new(
        json!([group(
            "auto",
            "firstAlive",
            &["s1", "s2"],
            json!({"interval": "60s"})
        )]),
        &[("s1", 50), ("s2", 100)],
    );
    lab.flow("auto");
    lab.pass(secs(1));
    lab.flow("auto");
    lab.asked();

    // The phone wakes up: its network comes back three seconds later.
    lab.servers.clear();
    lab.pass(secs(62));
    assert_eq!(lab.asked(), ["s1", "s2"]);
    lab.servers.extend([("s1", 50), ("s2", 100)]);
    lab.pass(secs(3));
    assert_eq!(lab.asked(), ["s1"], "asked once more");
    assert_eq!(lab.flow("auto"), "s1");

    lab.servers.remove("s1");
    lab.pass(secs(70));
    assert_eq!(lab.flow("auto"), "s2", "twice silent is dead");
}

#[test]
fn when_nobody_answers_the_choice_stays_and_the_rests_grow() {
    let mut lab = Lab::new(
        json!([group(
            "auto",
            "fastest",
            &["s1", "s2"],
            json!({"interval": "60s", "timeout": "1s"})
        )]),
        &[("s1", 50), ("s2", 100)],
    );
    lab.flow("auto");
    lab.pass(secs(1));
    lab.servers.clear();
    lab.log.clear();
    for _ in 0..300 {
        lab.flow("auto");
        lab.pass(secs(1));
    }
    assert_eq!(lab.flow("auto"), "s1");
    let rounds: Vec<u64> = lab
        .log
        .iter()
        .filter(|(_, tag)| tag == "s2")
        .map(|(at, _)| at / 1_000)
        .collect();
    // The round of the interval takes two seconds: the member in use is
    // asked twice. Ten seconds of rest, then twenty, forty, sixty, sixty.
    assert_eq!(rounds, [60, 72, 93, 134, 195, 256]);

    lab.servers.extend([("s1", 50), ("s2", 10)]);
    for _ in 0..62 {
        lab.flow("auto");
        lab.pass(secs(1));
    }
    assert_eq!(lab.flow("auto"), "s2");
}

#[test]
fn a_choice_that_leads_to_somebody_new_has_them_asked() {
    let mut lab = Lab::new(
        json!([
            group("best", "fastest", &["country", "s5"], json!({})),
            group("country", "select", &["s1", "s2", "s3"], json!({})),
        ]),
        &[("s1", 300), ("s2", 50), ("s3", 400), ("s5", 200)],
    );
    lab.flow("best");
    lab.pass(secs(1));
    assert_eq!(
        lab.asked(),
        ["s1", "s5"],
        "who stands for the country, and nobody behind"
    );
    assert_eq!(lab.flow("best"), "s5");

    lab.router
        .selection()
        .set_override("country", "s2")
        .unwrap();
    lab.pass(secs(1));
    assert_eq!(lab.asked(), ["s2"]);
    assert_eq!(lab.flow("best"), "s2");
}

#[test]
fn a_change_of_network_has_everybody_asked_again() {
    let mut lab = Lab::new(
        json!([group("auto", "fastest", &["s1", "s2"], json!({}))]),
        &[("s1", 50), ("s2", 100)],
    );
    lab.flow("auto");
    lab.pass(secs(5));
    lab.flow("auto");
    lab.asked();

    lab.schedule.change_network(lab.now);
    lab.servers.insert("s2", 20);
    lab.pass(ms(999));
    assert_eq!(lab.asked(), [""; 0], "the new one settles first");
    lab.pass(ms(100));
    assert_eq!(lab.asked(), ["s1", "s2"]);
    lab.pass(secs(1));
    assert_eq!(lab.flow("auto"), "s2");

    // In the middle of the very first round: it begins anew.
    let mut lab = Lab::new(
        json!([group("auto", "fastest", &["s1", "s2"], json!({}))]),
        &[("s1", 500), ("s2", 600)],
    );
    lab.flow("auto");
    lab.pass(ms(100));
    lab.schedule.change_network(lab.now);
    lab.pass(secs(4));
    assert_eq!(lab.asked(), ["s1", "s2", "s1", "s2"]);
}

#[test]
fn spread_flows_report_their_own_member_alone() {
    let mut lab = Lab::new(
        json!([group("turns", "inTurn", &["s1", "s2", "s3"], json!({}))]),
        &[("s1", 50), ("s2", 60), ("s3", 70)],
    );
    lab.flow("turns");
    lab.pass(secs(1));
    lab.asked();
    assert_eq!(lab.flow("turns"), "s2");
    lab.servers.remove("s3");
    lab.failed_flow("turns");
    lab.pass(secs(2));
    assert_eq!(lab.asked(), ["s3"]);
    assert!((0..6).all(|_| lab.flow("turns") != "s3"));
}

#[test]
fn two_ways_to_ask_take_turns() {
    let other = json!({"url": "https://other.test/"});
    let mut lab = Lab::new(
        json!([
            group("a", "fastest", &["s1", "s2", "s3", "s4", "s5"], json!({})),
            group("b", "fastest", &["s1", "s2", "s3", "s4", "s5"], other),
        ]),
        &[("s1", 10), ("s2", 10), ("s3", 10), ("s4", 10), ("s5", 10)],
    );
    lab.flow("a");
    lab.flow("b");
    lab.schedule.tick(lab.now);
    let order: Vec<usize> = (0..4)
        .map(|_| lab.schedule.next(lab.now).unwrap().check)
        .collect();
    assert_eq!(order, [0, 1, 0, 1]);
}

/// A core with a SOCKS inbound whose every flow goes by `auto`, a group of
/// the servers at `ports`.
async fn core_with_group(kind: &str, ports: &[(&str, u16)]) -> Core {
    let settings = json!({"url": "http://192.0.2.1/ok", "timeout": "2s", "status": "204"});
    core_with(group("auto", kind, &tags(ports), settings), ports).await
}

fn tags<'a>(ports: &[(&'a str, u16)]) -> Vec<&'a str> {
    ports.iter().map(|(tag, _)| *tag).collect()
}

async fn core_with(auto: Value, ports: &[(&str, u16)]) -> Core {
    let outbounds: Vec<Value> = ports
        .iter()
        .map(|(tag, port)| socks(tag, "127.0.0.1", *port))
        .collect();
    let mut core = Core::new(parse(&json!({
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
            "settings": {"auth": "noauth"}}],
        "outbounds": outbounds,
        "routing": {
            "balancers": [auto],
            "rules": [{"network": "tcp,udp", "balancerTag": "auto"}],
        },
        "policy": {"levels": {"0": {"handshake": 1}}},
    })))
    .expect("build core");
    core.start().await.expect("start core");
    core
}

/// Waits until `core` has `auto` go by `member`.
async fn goes_by(core: &Core, member: &str) {
    let selection = core.outbound_selection();
    let node = core.outbound_graph().node_for_tag(member);
    tokio::time::timeout(secs(10), async {
        while selection
            .select("auto", FlowSite::default(), &mut GroupPath::default())
            .unwrap()
            != node
        {
            tokio::time::sleep(ms(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("`auto` should go by {member}"));
}

/// The whole way: a flow through a running core, the questions through the
/// members' own servers, the next flow by the better one, and back when that
/// one is gone.
#[tokio::test]
async fn a_running_core_moves_its_flows_to_the_server_that_answers_best() {
    let (slow, slow_hits, _slow) = socks_server(ms(300)).await;
    let (quick, quick_hits, quick_server) = socks_server(Duration::ZERO).await;
    let mut core = core_with_group("fastest", &[("slow", slow), ("quick", quick)]).await;
    let inbound = core.inbound_addr(Some("in")).expect("the inbound listens");

    assert_eq!(
        slow_hits.load(Ordering::Acquire),
        0,
        "nobody asks before a flow"
    );
    assert_eq!(socks_connect(inbound).await, 0);
    goes_by(&core, "quick").await;
    tokio::time::sleep(ms(500)).await;
    let (slow_before, quick_before) = (
        slow_hits.load(Ordering::Acquire),
        quick_hits.load(Ordering::Acquire),
    );
    assert_eq!(
        (slow_before, quick_before),
        (2, 1),
        "a flow and a question, a question"
    );
    assert_eq!(socks_connect(inbound).await, 0);
    assert_eq!(quick_hits.load(Ordering::Acquire), quick_before + 1);

    quick_server.abort();
    let _ = quick_server.await;
    assert_ne!(socks_connect(inbound).await, 0);
    goes_by(&core, "slow").await;
    assert_eq!(socks_connect(inbound).await, 0);
    core.stop().await.expect("stop core");
}

#[tokio::test]
async fn an_answer_of_another_status_is_none() {
    let (port, _hits, _server) = socks_server(Duration::ZERO).await;
    let core = core_with_group("fastest", &[("only", port)]).await;
    let selection = core.outbound_selection();
    let mut spec = selection.group_checks()[0].clone();
    let runtime = GroupChecksRuntime {
        outbound_router: Arc::clone(&core.outbound_router),
        destination_resolver: crate::system_dns_resolver(&Default::default()),
        bootstrap_resolver: crate::system_dns_resolver(&Default::default()),
        transport_dialer: Arc::new(TransportDialer::system().expect("system dialer")),
    };
    assert!(ask_leaf(&runtime, &spec, 0).await.is_some());
    spec.status = vec![(200, 203), (205, 299)];
    assert!(ask_leaf(&runtime, &spec, 0).await.is_none());
    spec.status = Vec::new();
    assert!(ask_leaf(&runtime, &spec, 0).await.is_some());
}

#[tokio::test]
async fn a_question_under_way_does_not_keep_a_core_from_stopping() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let mut core = core_with_group("firstAlive", &[("silent", port)]).await;
    let _ =
        core.outbound_selection()
            .select("auto", FlowSite::default(), &mut GroupPath::default());
    let (_held, _) = tokio::time::timeout(secs(5), silent.accept())
        .await
        .expect("it is asked")
        .unwrap();
    tokio::time::timeout(secs(1), core.stop())
        .await
        .expect("it stops at once")
        .expect("stop core");
}

/// The members of `auto`, in their order.
fn members(core: &Core) -> Vec<OutboundGroupMember> {
    let snapshot = core.outbound_selection_snapshot();
    let group = snapshot.groups.into_iter().next().unwrap().group;
    group.expect("it has members").members
}

/// What they said.
fn said(core: &Core) -> Vec<OutboundGroupAnswer> {
    members(core).iter().map(|member| member.answer).collect()
}

/// A person opens the group and has it asked: everybody is, whatever the
/// strategy, without a flow.
#[tokio::test]
async fn a_host_has_every_member_asked_when_it_wants() {
    let (slow, _, _slow) = socks_server(ms(300)).await;
    let (quick, quick_hits, _quick) = socks_server(Duration::ZERO).await;
    let (gone, _, server) = socks_server(Duration::ZERO).await;
    server.abort();
    let _ = server.await;
    let servers = [("slow", slow), ("quick", quick), ("gone", gone)];

    let mut core = core_with_group("fastest", &servers).await;
    assert_eq!(said(&core), [OutboundGroupAnswer::NotAsked; 3]);
    core.check_outbound_group("auto")
        .await
        .expect("it is asked");
    let answers = said(&core);
    let delay = |at: usize| match answers[at] {
        OutboundGroupAnswer::In(delay) => delay,
        other => panic!("{other:?}"),
    };
    assert!(delay(0) >= ms(300) && delay(1) < delay(0), "{answers:?}");
    assert_eq!(answers[2], OutboundGroupAnswer::Silent);
    goes_by(&core, "quick").await;
    assert_eq!(
        core.check_outbound_group("nobody").await,
        Err(OutboundProbeError::UnknownGroup)
    );
    core.stop().await.expect("stop core");
    assert_eq!(
        core.check_outbound_group("auto").await,
        Err(OutboundProbeError::NotRunning)
    );

    // A choice by hand stays with whom it was: the person sees who is quicker.
    let mut core = core_with_group("select", &servers).await;
    let before = quick_hits.load(Ordering::Acquire);
    core.check_outbound_group("auto")
        .await
        .expect("it is asked");
    assert!(matches!(said(&core)[1], OutboundGroupAnswer::In(_)));
    assert_eq!(quick_hits.load(Ordering::Acquire), before + 1);
    goes_by(&core, "slow").await;
    core.stop().await.expect("stop core");
}

/// What is at `port`, `opening` later than a connection to it is made.
async fn late(port: u16, opening: Duration) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(opening).await;
                let mut far = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
                tokio::io::copy_bidirectional(&mut near, &mut far).await
            });
        }
    });
    front
}

/// Both take as long all in all: one to open, the other to answer.
#[tokio::test]
async fn the_round_trip_of_an_answer_is_told_apart_from_the_opening() {
    let (quick, _, _quick) = socks_server(Duration::ZERO).await;
    let (slow, _, server) = socks_server(ms(300)).await;
    let servers = [("opens", late(quick, ms(300)).await), ("answers", slow)];
    let mut core = core_with_group("select", &servers).await;
    let round_trips = |core: &Core| members(core).iter().map(|one| one.round_trip).collect();
    let nobody: Vec<_> = round_trips(&core);
    assert_eq!(nobody, [None; 2]);

    core.check_outbound_group("auto").await.expect("asked");
    let asked = members(&core);
    let times = |at: usize| match (asked[at].answer, asked[at].round_trip) {
        (OutboundGroupAnswer::In(delay), Some(round_trip)) => (delay, round_trip),
        other => panic!("{other:?}"),
    };
    let ((opens, quick), (answers, slow)) = (times(0), times(1));
    assert!(opens >= quick + ms(300), "{quick:?} of {opens:?}");
    assert!(
        answers >= slow && slow >= ms(300),
        "{slow:?} of {answers:?}"
    );

    server.abort();
    let _ = server.await;
    core.check_outbound_group("auto").await.expect("asked");
    assert_eq!(said(&core)[1], OutboundGroupAnswer::Silent);
    let after: Vec<_> = round_trips(&core);
    assert!(after[0].is_some() && after[1].is_none(), "{after:?}");
    core.stop().await.expect("stop core");
}

#[tokio::test]
async fn a_host_that_no_longer_looks_ends_the_questions() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let mut core = core_with_group("fastest", &[("silent", port)]).await;
    let (answer, ()) = tokio::join!(core.check_outbound_group("auto"), async {
        let _held = silent.accept().await.unwrap();
        core.cancel_inflight_outbound_probes();
    });
    assert_eq!(answer, Err(OutboundProbeError::CancelledInFlight));
    assert_eq!(
        said(&core),
        [OutboundGroupAnswer::NotAsked],
        "who was not heard out is not dead"
    );
    core.stop().await.expect("stop core");
}
