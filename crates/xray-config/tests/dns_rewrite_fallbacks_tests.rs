//! A DNS outbound's `rewriteFallbacks`: who is asked when the server at
//! `rewriteAddress` refuses, fails or keeps silent.

use std::net::IpAddr;

use serde_json::{json, Value};
use xray_config::{parse_xray_json, OutboundSettings};

fn config(settings: Value) -> String {
    json!({
        "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}],
        "outbounds": [{"tag": "dns-out", "protocol": "dns", "settings": settings}]
    })
    .to_string()
}

fn fallbacks(settings: Value) -> Vec<IpAddr> {
    let raw = config(settings);
    let parsed = parse_xray_json(&raw).unwrap_or_else(|error| panic!("{raw}: {error:?}"));
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    match &parsed.config.outbounds[0].settings {
        OutboundSettings::Dns(settings) => settings.rewrite_fallbacks.clone(),
        other => panic!("a dns outbound, not {other:?}"),
    }
}

fn refusal(settings: Value) -> (String, String) {
    let raw = config(settings);
    let error = parse_xray_json(&raw).expect_err(&format!("{raw} should be refused"));
    let first = error.diagnostics.first().expect("a diagnostic");
    (
        first.path.clone().unwrap_or_default(),
        first.message.clone(),
    )
}

#[test]
fn fallbacks_are_addresses_behind_the_rewrite_address() {
    assert_eq!(
        fallbacks(json!({
            "rewriteAddress": "192.168.1.1", "rewritePort": 53,
            "rewriteFallbacks": ["77.88.8.8", "2620:fe::fe"]
        })),
        ["77.88.8.8", "2620:fe::fe"].map(|address| address.parse::<IpAddr>().unwrap())
    );
    // Xray's aliases name the same server.
    assert_eq!(
        fallbacks(json!({"address": "192.168.1.1", "port": 53, "rewriteFallbacks": ["9.9.9.9"]})),
        ["9.9.9.9".parse::<IpAddr>().unwrap()]
    );
    for none in [json!(null), json!([])] {
        assert!(fallbacks(json!({"rewriteFallbacks": none})).is_empty());
    }
}

#[test]
fn fallbacks_need_a_server_to_stand_behind() {
    for settings in [
        json!({"rewriteFallbacks": ["9.9.9.9"]}),
        json!({"rewriteAddress": "192.168.1.1", "rewriteFallbacks": ["9.9.9.9"]}),
        json!({"rewriteAddress": "dns.example", "rewritePort": 53, "rewriteFallbacks": ["9.9.9.9"]}),
    ] {
        let (path, message) = refusal(settings);
        assert_eq!(path, "$.outbounds[0].settings.rewriteFallbacks");
        assert!(message.contains("rewriteAddress"), "{message}");
    }
}

#[test]
fn fallbacks_that_are_not_addresses_are_refused() {
    let with = |fallbacks: Value| {
        refusal(json!({
            "rewriteAddress": "192.168.1.1", "rewritePort": 53, "rewriteFallbacks": fallbacks
        }))
    };
    for bad in [
        json!("dns.example"),
        json!(""),
        json!("fe80::1%en0"),
        json!(53),
        json!(null),
    ] {
        let (path, _) = with(json!(["9.9.9.9", bad]));
        assert_eq!(path, "$.outbounds[0].settings.rewriteFallbacks[1]");
    }
    assert_eq!(
        with(json!("9.9.9.9")).0,
        "$.outbounds[0].settings.rewriteFallbacks"
    );
    let many: Vec<String> = (1..=8).map(|last| format!("192.0.2.{last}")).collect();
    let (path, message) = with(json!(many));
    assert_eq!(path, "$.outbounds[0].settings.rewriteFallbacks");
    assert!(message.contains("at most 7"), "{message}");
}
