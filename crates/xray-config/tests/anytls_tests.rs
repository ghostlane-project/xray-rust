use serde_json::{json, Value};
use xray_config::{parse_xray_json, OutboundSettings, StreamSecurity, TargetAddr};

const PASSWORD: &str = "synthetic-anytls-test-secret";

fn server() -> Value {
    json!({"address":"server.example","port":443,"password":PASSWORD})
}

fn tls() -> Value {
    json!({"network":"raw","security":"tls","tlsSettings":{"serverName":"server.example","fingerprint":"chrome"}})
}

fn profile(settings: Value, stream: Value) -> Value {
    json!({"outbounds":[{"tag":"out","protocol":"anytls","settings":settings,"streamSettings":stream}]})
}

fn settings_of(config: &Value) -> xray_config::AnytlsOutboundSettings {
    let parsed = parse_xray_json(&config.to_string()).unwrap();
    let OutboundSettings::Anytls(settings) = &parsed.config.outbounds[0].settings else {
        panic!("AnyTLS")
    };
    settings.clone()
}

fn refused(config: &Value) -> String {
    let error = format!("{:?}", parse_xray_json(&config.to_string()).unwrap_err());
    assert!(!error.contains(PASSWORD), "{error}");
    error
}

#[test]
fn the_contracts_shape_parses_with_the_idle_defaults() {
    let settings = settings_of(&profile(server(), tls()));
    assert_eq!(settings.server, TargetAddr::Domain("server.example".into()));
    assert_eq!(settings.port, 443);
    assert_eq!(settings.password.as_str(), PASSWORD);
    assert_eq!(
        (
            settings.idle_session_check_interval,
            settings.idle_session_timeout,
            settings.min_idle_session
        ),
        (30, 30, 0)
    );
    assert!(!format!("{settings:?}").contains(PASSWORD));

    let mut given = server();
    given["idleSessionCheckInterval"] = json!(5);
    given["idleSessionTimeout"] = json!(600);
    given["minIdleSession"] = json!(2);
    let settings = settings_of(&profile(given, tls()));
    assert_eq!(
        (
            settings.idle_session_check_interval,
            settings.idle_session_timeout,
            settings.min_idle_session
        ),
        (5, 600, 2)
    );
    let mut zero = server();
    zero["idleSessionCheckInterval"] = json!(0);
    zero["idleSessionTimeout"] = json!(0);
    let settings = settings_of(&profile(zero, tls()));
    assert_eq!(settings.idle_session_timeout, 30);
    assert_eq!(settings.idle_session_check_interval, 30);
}

#[test]
fn reality_and_an_absent_network_are_taken() {
    let reality = json!({"security":"reality","realitySettings":{
        "serverName":"server.example","fingerprint":"chrome",
        "publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"0123456789abcdef"}});
    let parsed = parse_xray_json(&profile(server(), reality).to_string()).unwrap();
    assert!(matches!(
        parsed.config.outbounds[0].stream.security,
        StreamSecurity::Reality(_)
    ));
    for network in ["tcp", "raw"] {
        let mut stream = tls();
        stream["network"] = json!(network);
        settings_of(&profile(server(), stream));
    }
}

#[test]
fn bad_settings_are_refused_without_the_password() {
    for settings in [json!(null), json!([]), json!({})] {
        refused(&profile(settings, tls()));
    }
    for (key, value) in [
        ("address", json!("")),
        ("address", json!("bad\u{0}host")),
        ("port", json!(0)),
        ("port", json!(65536)),
        ("password", json!("")),
        ("password", json!("a".repeat(4097))),
        ("password", json!(1)),
        ("idleSessionCheckInterval", json!(-1)),
        ("idleSessionCheckInterval", json!("30s")),
        ("idleSessionTimeout", json!(86401)),
        ("minIdleSession", json!(33)),
        ("level", json!(0)),
        ("servers", json!([])),
        ("extra", json!(true)),
    ] {
        let mut settings = server();
        settings[key] = value;
        let error = refused(&profile(settings, tls()));
        assert!(error.contains(key) || key == "address", "{key}: {error}");
    }
}

#[test]
fn only_tls_or_reality_over_raw_tcp_and_no_mux() {
    for stream in [
        json!({}),
        json!({"security":"none"}),
        json!({"network":"ws","security":"tls"}),
        json!({"network":"grpc","security":"tls"}),
        json!({"network":"raw","security":"tls",
            "rawSettings":{"header":{"type":"http"}}}),
    ] {
        refused(&profile(server(), stream));
    }
    // Plaintext is refused even to a private address.
    let mut private = server();
    private["address"] = json!("127.0.0.1");
    refused(&profile(private, json!({"security":"none"})));

    let mut muxed = profile(server(), tls());
    muxed["outbounds"][0]["mux"] = json!({"enabled":true,"concurrency":8});
    assert!(refused(&muxed).contains("mux"));
    muxed["outbounds"][0]["mux"] = json!({"enabled":false});
    settings_of(&muxed);
    let mut through = profile(server(), tls());
    through["outbounds"][0]["sendThrough"] = json!("192.0.2.1");
    refused(&through);
}

#[test]
fn a_waived_certificate_check_is_warned_about() {
    let mut stream = tls();
    stream["tlsSettings"]["allowInsecure"] = json!(true);
    let parsed = parse_xray_json(&profile(server(), stream).to_string()).unwrap();
    assert!(parsed
        .diagnostics
        .iter()
        .any(|warning| format!("{warning:?}").contains("server.example")));
}

#[test]
fn the_canonical_example_parses() {
    parse_xray_json(include_str!("../../../tests/fixtures/configs/anytls.json")).unwrap();
}
