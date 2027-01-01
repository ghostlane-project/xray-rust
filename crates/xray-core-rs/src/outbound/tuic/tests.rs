use super::*;
use xray_transport::MemoryClass;

fn example() -> xray_config::CoreConfig {
    xray_config::parse_xray_json(include_str!(
        "../../../../../tests/fixtures/configs/tuic.json"
    ))
    .unwrap()
    .config
}

fn configured() -> OutboundConfig {
    example().outbounds.remove(0)
}

fn settings(change: impl FnOnce(&mut xray_config::TuicOutboundSettings)) -> OutboundConfig {
    let mut config = configured();
    let OutboundSettings::Tuic(settings) = &mut config.settings else {
        panic!("TUIC");
    };
    change(settings);
    config
}

#[test]
fn what_the_outbound_cannot_run_is_refused_before_the_start() {
    let mut refused = vec![
        settings(|s| s.port = 0),
        settings(|s| s.password = String::new().into()),
        settings(|s| s.heartbeat_secs = 2),
        settings(|s| s.heartbeat_secs = 61),
    ];
    for mutation in 0..3 {
        let mut config = configured();
        match mutation {
            0 => config.stream.network = Network::Tcp,
            1 => config.stream.security = StreamSecurity::None,
            _ => {
                if let StreamSecurity::Tls(tls) = &mut config.stream.security {
                    tls.fingerprint = Some("chrome".into());
                }
            }
        }
        refused.push(config);
    }
    for config in refused {
        assert!(TuicOutbound::new(&config).is_err(), "{config:?}");
        let mut whole = example();
        whole.outbounds[0] = config;
        assert!(crate::Core::new(whole).is_err());
    }
    TuicOutbound::new(&configured()).unwrap();
    crate::Core::new(example()).unwrap();
}

#[test]
fn settings_reach_the_connection() {
    let windows = HysteriaWindows::for_class(MemoryClass::Standard);
    let quic = |config: &OutboundConfig| {
        let OutboundSettings::Tuic(settings) = &config.settings else {
            panic!("TUIC");
        };
        tuic_quic_config(config.stream.quic_params.as_ref(), windows, settings).unwrap()
    };
    for (congestion, expected) in [
        (xray_config::TuicCongestion::Bbr, H3Congestion::BbrStandard),
        (xray_config::TuicCongestion::Cubic, H3Congestion::Cubic),
        (xray_config::TuicCongestion::NewReno, H3Congestion::Reno),
    ] {
        let built = quic(&settings(|s| s.congestion = congestion));
        assert_eq!(built.congestion, expected);
        assert!(!built.chrome_parrot);
        assert_eq!(built.initial_stream_receive_window, windows.stream_receive);
        assert_eq!(
            built.initial_connection_receive_window,
            windows.connection_receive
        );
        assert_eq!(built.max_idle_timeout, Duration::from_secs(30));
        // They grow as far as the host's memory class lets them.
        assert_eq!(built.max_stream_receive_window, None);
        assert_eq!(built.max_connection_receive_window, None);
    }
    // A bound of the configuration's is offered from the start, and stays.
    let mut bounded = configured();
    bounded.stream.quic_params = Some(QuicParamsSettings {
        max_stream_receive_window: 5 << 20,
        ..QuicParamsSettings::default()
    });
    let bounded = quic(&bounded);
    assert_eq!(bounded.initial_stream_receive_window, 5 << 20);
    assert_eq!(bounded.max_stream_receive_window, Some(5 << 20));
    assert_eq!(bounded.max_connection_receive_window, None);
    // The idle timeout outlasts the heartbeats.
    let slow = quic(&settings(|s| s.heartbeat_secs = 60));
    assert_eq!(slow.max_idle_timeout, Duration::from_secs(180));

    let outbound = TuicOutbound::new(&settings(|s| {
        s.udp_relay_mode = xray_config::TuicUdpRelayMode::Quic;
        s.zero_rtt = true;
        s.heartbeat_secs = 7;
    }))
    .unwrap();
    let dialer = TransportDialer::system().unwrap();
    let address = "198.51.100.7:443".parse().unwrap();
    // Early data goes to an address that has answered before.
    assert!(!outbound.config(address, false, &dialer).zero_rtt);
    let built = outbound.config(address, true, &dialer);
    assert_eq!(built.udp_relay, TuicUdpRelayMode::Quic);
    assert!(built.zero_rtt);
    assert_eq!(built.heartbeat, Duration::from_secs(7));
    assert_eq!(built.password.as_str(), "synthetic-example-password");
    assert_eq!(built.uuid[15], 0x0f);
    assert_eq!(built.tls.server_name, "server.example");
    assert_eq!(built.tls.alpn, ["h3"]);
    assert!(built.network_changes.is_some());
    assert!(!format!("{built:?}").contains("synthetic-example-password"));
}
