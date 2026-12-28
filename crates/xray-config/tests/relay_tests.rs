//! The `relay` mask's settings: Ghostlane's own mask, Hysteria only.
use serde_json::{json, Value};
use xray_config::{parse_xray_json, RelayMask, RelaySource};

fn hysteria(masks: Value) -> String {
    json!({"outbounds":[{"tag":"proxy","protocol":"hysteria",
        "settings":{"version":2,"address":"203.0.113.9","port":443},
        "streamSettings":{"network":"hysteria","security":"tls",
            "hysteriaSettings":{"version":2,"auth":"synthetic-auth"},
            "tlsSettings":{"serverName":"example.com"},
            "finalmask":{"udp":masks}}}]})
    .to_string()
}

fn parse(masks: Value) -> Result<RelayMask, Vec<String>> {
    match parse_xray_json(&hysteria(masks)) {
        Ok(parsed) => Ok(parsed.config.outbounds[0].stream.udp_relay.clone().unwrap()),
        Err(error) => Err(error.diagnostics.into_iter().map(|d| d.message).collect()),
    }
}

fn refused(masks: Value, expected: &str) {
    let errors = parse(masks.clone()).unwrap_err();
    assert!(
        errors.iter().any(|error| error.contains(expected)),
        "{masks}: {expected:?} not in {errors:?}"
    );
}

fn turn() -> Value {
    json!({"type":"relay","settings":{"service":"turn",
        "servers":["turn:relay.example.com:3478?transport=udp","turn:203.0.113.5:443?transport=tcp"],
        "username":"synthetic-user","password":"synthetic-pass"}})
}

fn dion() -> Value {
    json!({"type":"relay","settings":{"service":"dion","room":"synthetic-room"}})
}

#[test]
fn both_sources_are_read_and_hide_their_secrets() {
    let RelaySource::Turn {
        servers,
        username,
        password,
    } = parse(json!([turn()])).unwrap().source
    else {
        panic!("a turn relay");
    };
    assert_eq!(servers.len(), 2);
    assert_eq!(username.as_str(), "synthetic-user");
    assert_eq!(password.as_str(), "synthetic-pass");
    let mask = parse(json!([dion()])).unwrap();
    let RelaySource::Service { name, room } = &mask.source else {
        panic!("a service relay");
    };
    assert_eq!((name.as_str(), room.as_str()), ("dion", "synthetic-room"));
    let text = format!("{mask:?} {:?}", parse(json!([turn()])).unwrap());
    for secret in ["synthetic-room", "synthetic-user", "synthetic-pass"] {
        assert!(!text.contains(secret), "{text}");
    }
}

#[test]
fn it_may_name_who_is_asked_for_names() {
    let with = |resolvers: Value| {
        let mut mask = dion();
        mask["settings"]["resolvers"] = resolvers;
        json!([mask])
    };
    assert!(parse(json!([dion()])).unwrap().resolvers.is_empty());
    let read = parse(with(json!([
        "192.0.2.53",
        "192.0.2.54:5353",
        "2001:db8::53",
        "[2001:db8::54]:53"
    ])));
    let expected = [
        "192.0.2.53:53",
        "192.0.2.54:5353",
        "[2001:db8::53]:53",
        "[2001:db8::54]:53",
    ];
    assert_eq!(
        read.unwrap().resolvers,
        expected.map(|address| address.parse().unwrap())
    );
    for bad in [
        "",
        "dns.example.com",
        "192.0.2.53:0",
        "192.0.2.53:x",
        "tcp://192.0.2.53",
    ] {
        refused(with(json!([bad])), "a relay resolver is an IP address");
    }
}

#[test]
fn salamander_and_noise_stay_before_it() {
    let salamander = json!({"type":"salamander","settings":{"password":"synthetic-salamander"}});
    let noise = json!({"type":"noise","settings":{"noise":[{"rand":8}]}});
    assert!(parse(json!([salamander, noise, dion()])).is_ok());
}

#[test]
fn it_is_the_outermost_mask() {
    let salamander = json!({"type":"salamander","settings":{"password":"synthetic-salamander"}});
    refused(json!([dion(), salamander]), "must be the last UDP mask");
    let sudoku = json!({"type":"sudoku","settings":{"password":"synthetic"}});
    refused(json!([sudoku, dion()]), "cannot be combined with sudoku");
    let hop = json!({"type":"udphop","settings":{"mode":"intervalLocal","remotePorts":"443,8443"}});
    refused(json!([hop, dion()]), "must be the last UDP mask");
    let realm = json!({"type":"realm","settings":{
        "url":"realm://token@example.com/name","stunServers":["203.0.113.7:3478"]}});
    refused(json!([realm, dion()]), "cannot be combined with realm");
    let xicmp = json!({"type":"xicmp","settings":{}});
    refused(json!([xicmp, dion()]), "cannot be combined with xicmp");
}

#[test]
fn only_hysteria_takes_it() {
    let text = json!({"outbounds":[{"tag":"proxy","protocol":"vless",
        "settings":{"vnext":[{"address":"203.0.113.9","port":443,
            "users":[{"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","encryption":"none"}]}]},
        "streamSettings":{"network":"kcp","finalmask":{"udp":[dion()]}}}]})
    .to_string();
    let error = parse_xray_json(&text).unwrap_err();
    assert!(error
        .diagnostics
        .iter()
        .any(|d| d.message.contains("only supported on Hysteria")));
}

#[test]
fn missing_and_unknown_fields_are_refused() {
    let relay = |settings: Value| json!([{"type":"relay","settings":settings}]);
    refused(relay(json!({})), "turn or dion");
    refused(
        relay(json!({"service":"nowhere","room":"x"})),
        "turn or dion",
    );
    refused(relay(json!({"service":"dion"})), "needs a room");
    refused(
        relay(json!({"service":"dion","room":"x","username":"u"})),
        "takes a room",
    );
    refused(relay(json!({"service":"turn"})), "needs servers");
    refused(
        relay(json!({"service":"turn","servers":["turn:relay.example.com"]})),
        "username and a password",
    );
    refused(
        relay(
            json!({"service":"turn","servers":["turns:relay.example.com:443"],
            "username":"u","password":"p"}),
        ),
        "turns: is not supported",
    );
    refused(relay(json!({"service":"dion","room":"x","lane":1})), "lane");
}
