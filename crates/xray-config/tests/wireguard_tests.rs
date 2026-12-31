use serde_json::{json, Value};
use xray_config::{parse_xray_json, DiagnosticSeverity, DomainStrategy, OutboundSettings};
fn example() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/wireguard.json"
    ))
    .unwrap()
}
#[test]
fn wireguard_canonical_keys_addresses_and_defaults_are_bounded_and_redacted() {
    let mut value = example();
    let parsed = parse_xray_json(&value.to_string()).unwrap();
    assert!(parsed.diagnostics.is_empty());
    let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
        panic!()
    };
    assert_eq!(settings.addresses.len(), 2);
    assert_eq!(settings.mtu, 1420);
    assert!(!format!("{parsed:?}").contains(&"42".repeat(32)));
    for key in ["address", "mtu"] {
        value["outbounds"][0]["settings"]
            .as_object_mut()
            .unwrap()
            .remove(key);
    }
    value["outbounds"][0]["settings"]["peers"][0]
        .as_object_mut()
        .unwrap()
        .remove("allowedIPs");
    assert!(parse_xray_json(&value.to_string()).is_ok());
}
#[test]
fn wireguard_rejects_invalid_keys_limits_types_and_unsupported_options() {
    for (key, bad) in [
        ("secretKey", json!("invalid-secret-value")),
        ("secretKey", Value::Null),
        ("address", json!([])),
        ("address", json!(["10.44.0.2/33"])),
        ("address", json!(["10.44.0.2", "10.44.0.3"])),
        ("address", json!(["fe80::2"])),
        ("mtu", json!(1279)),
        ("mtu", json!(1421)),
        ("mtu", json!("1420")),
        ("reserved", json!([1, 2])),
        ("noKernelTun", Value::Null),
        ("remoteDNS", json!("192.0.2.1")),
    ] {
        let mut value = example();
        value["outbounds"][0]["settings"][key] = bad;
        let error = parse_xray_json(&value.to_string()).unwrap_err();
        assert!(!format!("{error:?}").contains("invalid-secret-value"));
    }
    for (key, bad) in [
        ("preSharedKey", json!("sensitive-psk")),
        ("publicKey", json!("00".repeat(32))),
        ("keepAlive", json!(65536)),
        ("keepAlive", Value::Null),
        ("endpoint", json!("[::1]:0")),
        ("endpoint", json!("[fe80::1%3]:51820")),
        ("endpoint", json!("a:bad")),
        ("allowedIPs", json!([])),
        ("allowedIPs", json!(["0.0.0.0/33"])),
        ("allowedIPs", json!(vec!["0.0.0.0/0"; 257])),
    ] {
        let mut value = example();
        value["outbounds"][0]["settings"]["peers"][0][key] = bad;
        let error = parse_xray_json(&value.to_string()).unwrap_err();
        assert!(!format!("{error:?}").contains("sensitive-psk"));
    }
    // An empty streamSettings asks for nothing, as in Xray-core.
    let mut value = example();
    value["outbounds"][0]["streamSettings"] = json!({});
    assert!(parse_xray_json(&value.to_string()).is_ok());
    let mut value = example();
    let second = value["outbounds"][0]["settings"]["peers"][0].clone();
    value["outbounds"][0]["settings"]["peers"]
        .as_array_mut()
        .unwrap()
        .push(second);
    assert!(parse_xray_json(&value.to_string()).is_err());
}

/// Xray-core reads `reserved` as a Go `[]byte` through `encoding/json` and
/// takes 0 or 3 bytes (`infra/conf/wireguard.go`). Each case below was run
/// through Xray-core v26.11.9's `conf.WireGuardConfig` (unmarshal + Build).
#[test]
fn wireguard_reserved_accepts_go_byte_slice_forms_of_zero_or_three_bytes() {
    for (value, expected) in [
        (json!([1, 2, 3]), Some([1, 2, 3])),
        (json!([255, 255, 255]), Some([255, 255, 255])),
        (json!("AQID"), Some([1, 2, 3])),
        (json!("/+/+"), Some([255, 239, 254])),
        // Go's base64 decoding skips line breaks.
        (json!("AQ\nID\r\n"), Some([1, 2, 3])),
        // Go leaves a null element at zero.
        (json!([null, 2, 3]), Some([0, 2, 3])),
        (json!([0, 0, 0]), None),
        (json!([null, null, null]), None),
        (json!("AAAA"), None),
        (json!([]), None),
        (json!(""), None),
        (Value::Null, None),
    ] {
        let mut config = example();
        config["outbounds"][0]["settings"]["reserved"] = value.clone();
        let parsed = parse_xray_json(&config.to_string())
            .unwrap_or_else(|error| panic!("{value}: {error:?}"));
        assert!(parsed.diagnostics.is_empty(), "{value}");
        let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
            panic!()
        };
        assert_eq!(settings.reserved, expected, "{value}");
    }
    let parsed = parse_xray_json(&example().to_string()).unwrap();
    let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
        panic!()
    };
    assert_eq!(settings.reserved, None);
}
#[test]
fn wireguard_reserved_rejects_what_xray_core_rejects() {
    for value in [
        // Wrong lengths.
        json!([1]),
        json!([1, 2]),
        json!([1, 2, 3, 4]),
        json!("AQ=="),
        json!("AQI="),
        json!("AQIDBA=="),
        // Out of range or not an integer.
        json!([256, 0, 0]),
        json!([-1, 0, 0]),
        json!([1.5, 0, 0]),
        json!([1.0, 2, 3]),
        json!(["1", 2, 3]),
        json!([true, 0, 0]),
        // Not Go's padded standard base64.
        json!("AQID="),
        json!("AQ ID"),
        json!("AQID\t"),
        json!("_-_-"),
        json!("1,2,3"),
        // Neither an array nor a string.
        json!(1),
        json!({}),
        json!(true),
    ] {
        let mut config = example();
        config["outbounds"][0]["settings"]["reserved"] = value.clone();
        let error = parse_xray_json(&config.to_string()).unwrap_err();
        assert!(
            error
                .diagnostics
                .iter()
                .any(|d| d.path.as_deref() == Some("$.outbounds[0].settings.reserved")),
            "{value}: {error:?}"
        );
    }
}

#[test]
fn wireguard_psk_accepts_key_spellings_and_redacts_parsed_and_cloned_configs() {
    use base64::{engine::general_purpose, Engine};
    let bytes = std::array::from_fn::<_, 32, _>(|i| (0xe0 + i) as u8);
    for encoded in [
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        general_purpose::STANDARD.encode(bytes),
        general_purpose::STANDARD_NO_PAD.encode(bytes),
        general_purpose::URL_SAFE.encode(bytes),
        general_purpose::URL_SAFE_NO_PAD.encode(bytes),
    ] {
        let mut value = example();
        value["outbounds"][0]["settings"]["peers"][0]["preSharedKey"] = json!(encoded);
        let parsed = parse_xray_json(&value.to_string()).unwrap();
        let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
            panic!()
        };
        assert_eq!(
            settings.peers[0]
                .preshared_key
                .as_ref()
                .unwrap()
                .expose_bytes(),
            &bytes
        );
        let debug = format!("{:?}", parsed.config.clone());
        assert!(!debug.contains(&encoded));
        assert!(!debug.contains("224, 225, 226"));
        assert!(debug.contains("preshared_key: Some(KeyMaterial(<redacted>))"));
    }
}
#[test]
fn wireguard_psk_absent_empty_and_zero_are_unset_and_invalid_values_are_rejected() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    for value in [
        json!(""),
        json!("00".repeat(32)),
        json!(STANDARD.encode([0; 32])),
    ] {
        let mut config = example();
        config["outbounds"][0]["settings"]["peers"][0]["preSharedKey"] = value;
        let parsed = parse_xray_json(&config.to_string()).unwrap();
        let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
            panic!()
        };
        assert!(settings.peers[0].preshared_key.is_none());
    }
    for value in [
        Value::Null,
        json!(0),
        json!([]),
        json!(STANDARD.encode([0x64; 31])),
        json!(STANDARD.encode([0x64; 33])),
        json!("secret-psk-invalid"),
        json!("64".repeat(8192)),
    ] {
        let mut config = example();
        config["outbounds"][0]["settings"]["peers"][0]["preSharedKey"] = value.clone();
        let error = parse_xray_json(&config.to_string()).unwrap_err();
        if let Some(secret) = value.as_str() {
            assert!(!format!("{error:?}").contains(secret));
        }
    }
}

#[test]
fn wireguard_multi_peer_order_keys_and_aggregate_prefix_budget() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut value = example();
    let original = value["outbounds"][0]["settings"]["peers"][0].clone();
    let peers: Vec<_> = (0..8)
        .map(|index| {
            let mut peer = original.clone();
            peer["publicKey"] = json!(STANDARD.encode([0x53 + index; 32]));
            peer["allowedIPs"] = json!(vec!["198.51.100.7/24"; 32]);
            peer["keepAlive"] = json!(index);
            peer
        })
        .collect();
    value["outbounds"][0]["settings"]["peers"] = json!(peers);
    let parsed = parse_xray_json(&value.to_string()).unwrap();
    let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
        panic!()
    };
    assert_eq!(settings.peers.len(), 8);
    for (index, peer) in settings.peers.iter().enumerate() {
        assert_eq!(peer.public_key.expose_bytes(), &[0x53 + index as u8; 32]);
        assert_eq!(peer.keepalive, index as u16);
        assert_eq!(
            peer.allowed_ips[0].network(),
            "198.51.100.0".parse::<std::net::IpAddr>().unwrap()
        );
    }
    let mut overflow = value.clone();
    overflow["outbounds"][0]["settings"]["peers"][7]["allowedIPs"]
        .as_array_mut()
        .unwrap()
        .push(json!("::/0"));
    assert!(parse_xray_json(&overflow.to_string()).is_err());
    let mut overflow = value.clone();
    let mut ninth = original.clone();
    ninth["publicKey"] = json!("63".repeat(32));
    overflow["outbounds"][0]["settings"]["peers"]
        .as_array_mut()
        .unwrap()
        .push(ninth);
    assert!(parse_xray_json(&overflow.to_string()).is_err());
    for (field, bad) in [
        ("publicKey", json!("53".repeat(32))), // same decoded key, different spelling
        ("publicKey", json!("00".repeat(32))),
        ("endpoint", json!("[::1]:0")),
        ("unknown", json!(true)),
    ] {
        let mut bad_config = value.clone();
        bad_config["outbounds"][0]["settings"]["peers"][7][field] = bad;
        assert!(
            parse_xray_json(&bad_config.to_string()).is_err(),
            "last peer: {field}"
        );
    }
    value["outbounds"][0]["settings"]["peers"] = json!([]);
    assert!(parse_xray_json(&value.to_string()).is_err());
}

#[test]
fn wireguard_warns_when_no_remote_dns_server_is_routable_through_the_tunnel() {
    let diagnostics = |address: Value, allowed_ips: Value, remote_dns: Option<Value>| {
        let mut value = example();
        let settings = &mut value["outbounds"][0]["settings"];
        settings["address"] = address;
        settings["peers"][0]["allowedIPs"] = allowed_ips;
        if let Some(remote_dns) = remote_dns {
            settings["remoteDNS"] = remote_dns;
        }
        parse_xray_json(&value.to_string()).unwrap().diagnostics
    };
    let both = json!(["10.44.0.2/32", "fd44::2/128"]);
    let split = json!(["198.51.100.0/24", "2001:db8:a::/64"]);
    // Covered by allowedIPs, but the device has no IPv6 address to send from.
    let covered_v6 = json!(["2001:db8::/32"]);
    for (address, allowed_ips, remote_dns) in [
        (&both, &split, Some(json!(["192.0.2.53", "2001:db8::53"]))),
        (&both, &split, None), // the default public resolvers
        (
            &json!(["10.44.0.2/32"]),
            &covered_v6,
            Some(json!(["2001:db8::53"])),
        ),
    ] {
        let found = diagnostics(address.clone(), allowed_ips.clone(), remote_dns);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].severity, DiagnosticSeverity::Warning);
        assert_eq!(
            found[0].path.as_deref(),
            Some("$.outbounds[0].settings.remoteDNS")
        );
        assert!(found[0].message.contains("outside the tunnel"));
    }
    // One routable server is enough to keep DNS in the tunnel.
    let one_covered = json!(["198.51.100.0/24", "192.0.2.53/32"]);
    let found = diagnostics(
        both.clone(),
        one_covered,
        Some(json!(["192.0.2.53", "2001:db8::53"])),
    );
    assert!(found.is_empty(), "{found:?}");
    let found = diagnostics(both, json!(["0.0.0.0/0", "::/0"]), None);
    assert!(found.is_empty(), "{found:?}");
}

/// Xray-core v26.10.31 has no WireGuard `domainStrategy`: any value is
/// accepted and not read, with a warning here.
#[test]
fn wireguard_domain_strategy_is_not_read() {
    for value in [
        json!("ForceIPv4"),
        json!("AsIs"),
        json!("anything"),
        json!(5),
    ] {
        let mut config = example();
        config["outbounds"][0]["settings"]["domainStrategy"] = value.clone();
        let parsed = parse_xray_json(&config.to_string())
            .unwrap_or_else(|error| panic!("{value}: {error:?}"));
        assert!(parsed.diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == DiagnosticSeverity::Warning
                && diagnostic.path.as_deref() == Some("$.outbounds[0].settings.domainStrategy")
        }));
    }
}

/// `streamSettings` holds `sockopt`, whose options and domain strategy
/// WireGuard reads, and UDP masks; chaining stays unsupported.
#[test]
fn wireguard_takes_socket_options_and_udp_masks_from_streams() {
    let mut config = example();
    config["outbounds"][0]["streamSettings"] = json!({"sockopt": {
        "mark": 7, "interface": "eth0", "domainStrategy": "UseIPv6v4", "tcpKeepAliveIdle": 30
    }});
    let parsed = parse_xray_json(&config.to_string()).unwrap();
    let options = parsed.config.outbounds[0]
        .stream
        .socket_options
        .clone()
        .unwrap();
    assert_eq!(options.mark, 7);
    assert_eq!(options.interface, "eth0");
    assert_eq!(options.domain_strategy, DomainStrategy::UseIpv6v4);
    // An empty dialerProxy chains nothing.
    config["outbounds"][0]["streamSettings"] = json!({"sockopt": {"dialerProxy": ""}});
    assert!(parse_xray_json(&config.to_string()).is_ok());
    // Xray-core dials the socket through FinalMask.DialUDP.
    config["outbounds"][0]["streamSettings"] = json!({"finalmask": {"udp": [
        {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "synthetic"}]}},
        {"type": "salamander", "settings": {"password": "synthetic"}}
    ]}});
    let stream = &parse_xray_json(&config.to_string())
        .unwrap()
        .config
        .outbounds[0]
        .stream;
    assert!(stream.udp_noise.is_some() && stream.udp_salamander.is_some());

    for (stream, path) in [
        (
            json!({"network": "ws"}),
            "$.outbounds[0].streamSettings.network",
        ),
        (
            json!({"security": "tls"}),
            "$.outbounds[0].streamSettings.security",
        ),
        // It dials no TCP.
        (
            json!({"finalmask": {"tcp": [{"type": "sudoku", "settings": {"password": "synthetic"}}]}}),
            "$.outbounds[0].streamSettings.finalmask.tcp",
        ),
        (
            json!({"sockopt": {"dialerProxy": "socks-in"}}),
            "$.outbounds[0]",
        ),
        (json!("raw"), "$.outbounds[0].streamSettings"),
    ] {
        let mut config = example();
        config["outbounds"][0]["streamSettings"] = stream.clone();
        let error = parse_xray_json(&config.to_string()).unwrap_err();
        assert!(
            error
                .diagnostics
                .iter()
                .any(|d| d.path.as_deref() == Some(path)),
            "{stream}: {:?}",
            error.diagnostics
        );
    }
}

fn amnezia(value: Value) -> Value {
    let mut config = example();
    config["outbounds"][0]["settings"]["amnezia"] = value;
    config
}
fn parsed_amnezia(config: &Value) -> Option<xray_proxy::wireguard::Amnezia> {
    let parsed = parse_xray_json(&config.to_string()).unwrap_or_else(|error| panic!("{error:?}"));
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
        panic!()
    };
    settings.amnezia.clone()
}

#[test]
fn wireguard_amnezia_reads_numbers_decimal_strings_ranges_and_signatures() {
    use xray_proxy::wireguard::{HeaderRange, MessageKind};
    let parsed = parsed_amnezia(&amnezia(json!({
        "jc": 4, "jmin": "40", "jmax": 70, "s1": 15, "s2": "20", "s3": 0, "s4": null,
        "h1": "100000-200000", "h2": "300000", "h3": 400000, "h4": "500000",
        "i1": "<b 0xc700000001><r 16>", "i2": "", "i3": null, "i5": "<t>"
    })))
    .unwrap();
    assert_eq!(parsed.junk_count(), 4);
    assert_eq!(parsed.padding(MessageKind::Initiation), 15);
    assert_eq!(parsed.padding(MessageKind::Response), 20);
    assert_eq!(parsed.padding(MessageKind::Transport), 0);
    let header = |kind| parsed.header(kind);
    let range = HeaderRange::parse("100000-200000").unwrap();
    assert_eq!(header(MessageKind::Initiation), range);
    assert_eq!(header(MessageKind::Response), HeaderRange::single(300_000));
    assert_eq!(
        header(MessageKind::CookieReply),
        HeaderRange::single(400_000)
    );
    assert_eq!(header(MessageKind::Transport), HeaderRange::single(500_000));
    assert_eq!(parsed.signatures().len(), 2);
}

#[test]
fn wireguard_amnezia_that_changes_nothing_is_the_configuration_without_it() {
    let plain = parse_xray_json(&example().to_string()).unwrap().config;
    for value in [
        Value::Null,
        json!({}),
        json!({"jc": 0, "jmin": 0, "jmax": 0, "s1": 0, "s2": 0, "s3": 0, "s4": 0,
               "h1": 1, "h2": "2", "h3": "3-3", "h4": "4",
               "i1": "", "i2": "", "i3": "", "i4": "", "i5": ""}),
    ] {
        let config = amnezia(value.clone());
        assert_eq!(parsed_amnezia(&config), None, "{value}");
        let parsed = parse_xray_json(&config.to_string()).unwrap().config;
        assert_eq!(parsed, plain, "{value}");
    }
}

#[test]
fn wireguard_amnezia_refusals_name_the_field_and_say_why() {
    for (value, field, words) in [
        (json!([]), "", "object"),
        (json!("jc=4"), "", "object"),
        (json!({"jc": 129}), ".jc", "at most 128"),
        (json!({"jc": -1}), ".jc", "whole number"),
        (json!({"jc": 1.5}), ".jc", "whole number"),
        (json!({"jc": ""}), ".jc", "whole number"),
        (json!({"jc": "+4"}), ".jc", "whole number"),
        (json!({"s4": true}), ".s4", "whole number"),
        (json!({"s1": 2049}), ".s1", "at most 2048"),
        (json!({"jmax": 65508}), ".jmax", "at most 65507"),
        (json!({"jmin": 9, "jmax": 8}), ".jmin", "greater than jmax"),
        (json!({"h1": "9-8"}), ".h1", "range"),
        (json!({"h1": 4294967296u64}), ".h1", "range"),
        (json!({"h2": []}), ".h2", "range"),
        (json!({"h1": "10-20", "h2": "20-30"}), ".h2", "overlaps h1"),
        (json!({"h1": "4"}), ".h4", "overlaps h1"),
        (json!({"i1": 7}), ".i1", "text"),
        (json!({"i2": "<b 0x1>"}), ".i2", "hex"),
        (json!({"i3": "<wt 5>"}), ".i3", "unknown tag"),
        (
            json!({"headerProtectionKey": "x"}),
            ".headerProtectionKey",
            "32 bytes in base64",
        ),
        (
            json!({"headerProtectionKey": 1}),
            ".headerProtectionKey",
            "text",
        ),
        (
            json!({"headerProtectionKey": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
                   "s1": 12, "s2": 12, "s3": 12, "s4": 11}),
            ".s4",
            "12 or more",
        ),
        (
            json!({"randomTrailers": "on"}),
            ".randomTrailers",
            "true or false",
        ),
        (
            json!({"disableCookies": 1}),
            ".disableCookies",
            "true or false",
        ),
        (json!({"rekeyAfterTime": true}), ".rekeyAfterTime", "range"),
        (json!({"rekeyTimeout": "7-3"}), ".rekeyTimeout", "range"),
        (
            json!({"rejectAfterTime": 65536}),
            ".rejectAfterTime",
            "from 1 to 65535",
        ),
        (json!({"version": 3}), ".version", "unsupported field"),
        (json!({"Jc": 4}), ".Jc", "unsupported field"),
    ] {
        let error = parse_xray_json(&amnezia(value.clone()).to_string()).unwrap_err();
        let path = format!("$.outbounds[0].settings.amnezia{field}");
        assert!(
            error
                .diagnostics
                .iter()
                .any(|d| { d.path.as_deref() == Some(path.as_str()) && d.message.contains(words) }),
            "{value}: {error:?}"
        );
    }
}

/// Padding and message types are written where `reserved` is; junk and
/// signatures are datagrams of their own.
#[test]
fn wireguard_amnezia_with_reserved_takes_only_what_goes_ahead_of_a_handshake() {
    let mut config = amnezia(json!({"jc": 3, "jmin": 10, "jmax": 20, "i1": "<r 8>"}));
    config["outbounds"][0]["settings"]["reserved"] = json!([1, 2, 3]);
    assert!(parsed_amnezia(&config).is_some());
    for value in [json!({"s4": 1}), json!({"s1": 1}), json!({"h3": "77"})] {
        config["outbounds"][0]["settings"]["amnezia"] = value.clone();
        let error = parse_xray_json(&config.to_string()).unwrap_err();
        assert!(
            error
                .diagnostics
                .iter()
                .any(|d| d.message.contains("cannot be used with reserved")),
            "{value}: {error:?}"
        );
        config["outbounds"][0]["settings"]["reserved"] = json!([0, 0, 0]);
        assert!(parsed_amnezia(&config).is_some(), "{value}");
        config["outbounds"][0]["settings"]["reserved"] = json!([1, 2, 3]);
    }
}

#[test]
fn wireguard_amnezia_reads_what_amneziawg_3_adds() {
    let parsed = parsed_amnezia(&amnezia(json!({
        "s1": 40, "s2": 40, "s3": 40, "s4": 40,
        "headerProtectionKey": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
        "contentPaddingAddition": "10-100", "randomTrailers": true, "disableCookies": true,
        "rekeyAfterTime": "100-120", "rekeyTimeout": "3-7", "rejectAfterTime": 180,
        "keepaliveTimeout": "5-15", "maxHandshakeAttempts": "15-20"
    })))
    .unwrap();
    assert_eq!(
        parsed.header_protection_key().unwrap().expose_bytes()[31],
        32
    );
    assert_eq!(parsed.content_padding().unwrap().bounds(), (10, 100));
    assert!(parsed.random_trailers() && parsed.cookies_disabled() && parsed.changes_messages());
    let timers = parsed.timers();
    let bounds = |range: Option<xray_proxy::wireguard::HeaderRange>| range.unwrap().bounds();
    assert_eq!(bounds(timers.rekey_after), (100, 120));
    assert_eq!(bounds(timers.rekey_timeout), (3, 7));
    assert_eq!(bounds(timers.reject_after), (180, 180));
    assert_eq!(bounds(timers.keepalive_timeout), (5, 15));
    assert_eq!(bounds(timers.handshake_attempts), (15, 20));
}

#[test]
fn wireguard_keepalive_may_be_a_range() {
    let peer_keepalive = |value: Value| {
        let mut config = example();
        config["outbounds"][0]["settings"]["peers"][0]["keepAlive"] = value;
        parse_xray_json(&config.to_string()).map(|parsed| {
            let OutboundSettings::Wireguard(settings) = &parsed.config.outbounds[0].settings else {
                panic!()
            };
            (settings.peers[0].keepalive, settings.peers[0].keepalive_max)
        })
    };
    assert_eq!(peer_keepalive(json!(25)).unwrap(), (25, 0));
    assert_eq!(peer_keepalive(json!("22-30")).unwrap(), (22, 30));
    for refused in ["25", "0-5", "30-22", "22-", "-30", "1-65536", "a-b"] {
        assert!(peer_keepalive(json!(refused)).is_err(), "{refused}");
    }
}
