//! The `tuic` outbound, TUIC version 5.
use serde_json::{json, Value};
use xray_config::{
    parse_xray_json, DiagnosticSeverity, Network, OutboundSettings, StreamSecurity,
    StreamTransport, TargetAddr, TuicCongestion, TuicOutboundSettings, TuicUdpRelayMode,
};

fn example() -> Value {
    serde_json::from_str(include_str!("../../../tests/fixtures/configs/tuic.json")).unwrap()
}

fn settings(value: &Value) -> TuicOutboundSettings {
    let parsed = parse_xray_json(&value.to_string()).unwrap();
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    match &parsed.config.outbounds[0].settings {
        OutboundSettings::Tuic(settings) => settings.clone(),
        other => panic!("not TUIC: {other:?}"),
    }
}

fn errors(value: &Value) -> String {
    let error = parse_xray_json(&value.to_string()).expect_err("refused");
    error
        .diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Error)
        .map(|d| format!("{}: {}\n", d.path.clone().unwrap_or_default(), d.message))
        .collect()
}

#[test]
fn the_canonical_profile_is_read_whole() {
    let parsed = parse_xray_json(&example().to_string()).unwrap();
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let outbound = &parsed.config.outbounds[0];
    assert_eq!(outbound.stream.network, Network::Udp);
    assert!(matches!(outbound.stream.transport, StreamTransport::Tuic));
    let StreamSecurity::Tls(tls) = &outbound.stream.security else {
        panic!("TLS");
    };
    assert!(tls.fingerprint.is_none(), "TUIC uses native QUIC TLS");
    assert_eq!(tls.alpn, ["h3"]);
    assert_eq!(tls.server_name.as_deref(), Some("server.example"));
    let settings = settings(&example());
    assert_eq!(settings.server, TargetAddr::Domain("server.example".into()));
    assert_eq!(settings.port, 443);
    assert_eq!(
        settings.uuid.as_bytes(),
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    );
    assert_eq!(settings.password.as_str(), "synthetic-example-password");
    assert_eq!(settings.congestion, TuicCongestion::Bbr);
    assert_eq!(settings.udp_relay_mode, TuicUdpRelayMode::Native);
    assert!(!settings.zero_rtt);
    assert_eq!(settings.heartbeat_secs, 10);
    let debug = format!("{outbound:?}");
    assert!(!debug.contains("synthetic-example-password"));
    assert!(!debug.contains("00010203"));
}

#[test]
fn absent_keys_take_the_defaults_and_each_choice_is_read() {
    let mut value = example();
    value["outbounds"][0]["settings"] = json!({"address": "198.51.100.7", "port": 8443,
        "uuid": "00010203-0405-0607-0809-0a0b0c0d0e0f", "password": "p"});
    value["outbounds"][0]["streamSettings"]["tlsSettings"] = json!({});
    let defaults = settings(&value);
    assert_eq!(
        defaults.server,
        TargetAddr::Ip("198.51.100.7".parse().unwrap())
    );
    assert_eq!(defaults.congestion, TuicCongestion::Bbr);
    assert_eq!(defaults.udp_relay_mode, TuicUdpRelayMode::Native);
    assert!(!defaults.zero_rtt);
    assert_eq!(defaults.heartbeat_secs, 10);

    for (name, congestion) in [
        ("cubic", TuicCongestion::Cubic),
        ("newreno", TuicCongestion::NewReno),
    ] {
        value["outbounds"][0]["settings"]["congestion"] = json!(name);
        assert_eq!(settings(&value).congestion, congestion);
    }
    value["outbounds"][0]["settings"]["udpRelayMode"] = json!("quic");
    value["outbounds"][0]["settings"]["zeroRtt"] = json!(true);
    for heartbeat in [3, 60] {
        value["outbounds"][0]["settings"]["heartbeat"] = json!(heartbeat);
        let chosen = settings(&value);
        assert_eq!(chosen.udp_relay_mode, TuicUdpRelayMode::Quic);
        assert!(chosen.zero_rtt);
        assert_eq!(u64::from(chosen.heartbeat_secs), heartbeat);
    }
}

#[test]
fn what_tuic_cannot_do_is_refused_without_showing_the_password() {
    for (key, replacement) in [
        ("address", json!("bad address")),
        ("address", json!("")),
        ("address", Value::Null),
        ("port", json!(0)),
        ("port", json!(65536)),
        ("uuid", json!("not-a-uuid")),
        ("uuid", Value::Null),
        ("password", json!("")),
        ("password", json!("x".repeat(4097))),
        ("password", json!(5)),
        ("congestion", json!("brutal")),
        ("udpRelayMode", json!("udp")),
        ("zeroRtt", json!("yes")),
        ("heartbeat", json!(2)),
        ("heartbeat", json!(61)),
        ("heartbeat", json!("10s")),
        ("token", json!("version-four")),
        ("version", json!(4)),
    ] {
        let mut value = example();
        value["outbounds"][0]["settings"][key] = replacement;
        let errors = errors(&value);
        assert!(
            errors.contains(&format!("$.outbounds[0].settings.{key}: ")),
            "{key}: {errors}"
        );
        assert!(!errors.contains("synthetic-example-password"), "{errors}");
    }
}

#[test]
fn the_protocol_and_the_network_go_together_over_tls() {
    let mut value = example();
    value["outbounds"][0]["streamSettings"]["network"] = json!("raw");
    assert!(errors(&value).contains("TUIC outbound and transport must be selected together"));

    let mut value = example();
    value["outbounds"][0]["protocol"] = json!("trojan");
    value["outbounds"][0]["settings"] =
        json!({"servers": [{"address": "server.example", "port": 443, "password": "p"}]});
    assert!(errors(&value).contains("TUIC outbound and transport must be selected together"));

    let mut value = example();
    value["outbounds"][0]["streamSettings"]["security"] = json!("none");
    value["outbounds"][0]["streamSettings"]
        .as_object_mut()
        .unwrap()
        .remove("tlsSettings");
    assert!(errors(&value).contains("TUIC requires TLS"));

    let mut value = example();
    value["outbounds"][0]["proxySettings"] = json!({"tag": "direct", "transportLayer": true});
    value["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"tag": "direct", "protocol": "freedom"}));
    assert!(errors(&value).contains("TUIC outbound chaining is unsupported"));
}

#[test]
fn congestion_is_not_read_from_quic_params() {
    for (key, set) in [
        ("congestion", json!("brutal")),
        ("bbrProfile", json!("standard")),
        ("brutalUp", json!("10 mbps")),
        ("brutalDisableLossCompensation", json!(true)),
    ] {
        let mut value = example();
        value["outbounds"][0]["streamSettings"]["finalmask"] = json!({"quicParams": {key: set}});
        assert!(errors(&value).contains(&format!("quicParams.{key} is unsupported on TUIC")));
    }
    let mut value = example();
    value["outbounds"][0]["streamSettings"]["finalmask"] =
        json!({"quicParams": {"maxIdleTimeout": 45}});
    settings(&value);
}

#[test]
fn the_udp_masks_of_hysteria_are_taken() {
    let mut value = example();
    value["outbounds"][0]["streamSettings"]["finalmask"] = json!({"udp": [
        {"type": "salamander", "settings": {"password": "synthetic-mask-password"}}
    ]});
    let parsed = parse_xray_json(&value.to_string()).unwrap();
    assert!(parsed.config.outbounds[0].stream.udp_salamander.is_some());
}
