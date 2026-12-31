//! The `tuic` outbound, TUIC version 5, and the transport it goes with.
use super::*;
use crate::{TuicCongestion, TuicOutboundSettings, TuicUdpRelayMode};
use zeroize::Zeroizing;

/// The longest password: it is the context of a TLS exporter.
const MAX_TUIC_PASSWORD: usize = 4096;
const DEFAULT_HEARTBEAT_SECS: u64 = 10;
const HEARTBEAT_SECS: std::ops::RangeInclusive<u64> = 3..=60;

impl Parser<'_> {
    pub(super) fn parse_tuic_settings(
        &mut self,
        outbound: &Value,
        index: usize,
    ) -> Option<TuicOutboundSettings> {
        let path = format!("$.outbounds[{index}].settings");
        let Some(settings) = outbound.get("settings").filter(|s| s.is_object()) else {
            self.error(path, "TUIC settings must be an object");
            return None;
        };
        self.reject_unknown_fields(settings, &path, &surface::TUIC);

        let server = match settings.get("address").and_then(Value::as_str) {
            Some(address) => {
                let address = normalize_xray_address_text(address);
                if address.is_empty()
                    || address.len() > 253
                    || address.chars().any(char::is_whitespace)
                {
                    self.error(format!("{path}.address"), "invalid TUIC server address");
                    None
                } else {
                    Some(
                        address
                            .parse::<IpAddr>()
                            .map_or_else(|_| TargetAddr::Domain(address.into()), TargetAddr::Ip),
                    )
                }
            }
            None => {
                self.error(format!("{path}.address"), "TUIC requires a server address");
                None
            }
        };
        let port = self.u16_at(settings, "port", format!("{path}.port"));
        if port == Some(0) {
            self.error(format!("{path}.port"), "TUIC port must be nonzero");
        }
        let uuid = settings
            .get("uuid")
            .and_then(Value::as_str)
            .and_then(|uuid| uuid::Uuid::try_parse(uuid).ok());
        if uuid.is_none() {
            self.error(format!("{path}.uuid"), "TUIC requires a UUID");
        }
        let password = settings
            .get("password")
            .and_then(Value::as_str)
            .filter(|password| (1..=MAX_TUIC_PASSWORD).contains(&password.len()));
        if password.is_none() {
            self.error(
                format!("{path}.password"),
                format!("TUIC requires a password of 1..={MAX_TUIC_PASSWORD} bytes"),
            );
        }
        let congestion = self.tuic_choice(
            settings,
            &path,
            "congestion",
            &[
                ("bbr", TuicCongestion::Bbr),
                ("cubic", TuicCongestion::Cubic),
                ("newreno", TuicCongestion::NewReno),
            ],
        );
        let udp_relay_mode = self.tuic_choice(
            settings,
            &path,
            "udpRelayMode",
            &[
                ("native", TuicUdpRelayMode::Native),
                ("quic", TuicUdpRelayMode::Quic),
            ],
        );
        let zero_rtt = match settings.get("zeroRtt") {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(zero_rtt)) => Some(*zero_rtt),
            Some(_) => {
                self.error(format!("{path}.zeroRtt"), "zeroRtt must be a boolean");
                None
            }
        };
        let heartbeat = match settings.get("heartbeat") {
            None | Some(Value::Null) => Some(DEFAULT_HEARTBEAT_SECS),
            Some(value) => value
                .as_u64()
                .filter(|seconds| HEARTBEAT_SECS.contains(seconds)),
        };
        if heartbeat.is_none() {
            self.error(
                format!("{path}.heartbeat"),
                "heartbeat must be a whole number of seconds from 3 to 60",
            );
        }
        Some(TuicOutboundSettings {
            server: server?,
            port: port?,
            uuid: uuid?,
            password: Zeroizing::new(password?.into()),
            congestion: congestion?,
            udp_relay_mode: udp_relay_mode?,
            zero_rtt: zero_rtt?,
            heartbeat_secs: heartbeat? as u8,
        })
    }

    /// One of the named `choices`, the first when `key` is absent or null.
    fn tuic_choice<T: Copy>(
        &mut self,
        settings: &Value,
        path: &str,
        key: &str,
        choices: &[(&str, T)],
    ) -> Option<T> {
        let chosen = match settings.get(key) {
            None | Some(Value::Null) => choices.first(),
            Some(value) => value
                .as_str()
                .and_then(|name| choices.iter().find(|(choice, _)| *choice == name)),
        };
        if chosen.is_none() {
            let names: Vec<_> = choices.iter().map(|(name, _)| *name).collect();
            self.error(
                format!("{path}.{key}"),
                format!("{key} must be one of {}", names.join(", ")),
            );
        }
        chosen.map(|(_, value)| *value)
    }

    /// TUIC's congestion control is its own `settings.congestion`.
    pub(super) fn validate_tuic_quic_params(&mut self, stream: Option<&Value>, index: usize) {
        let Some(quic) = stream.and_then(|s| s.pointer("/finalmask/quicParams")) else {
            return;
        };
        for key in [
            "congestion",
            "bbrProfile",
            "brutalUp",
            "brutalDown",
            "brutalDisableLossCompensation",
        ] {
            let set = quic.get(key).is_some_and(|value| {
                !value.is_null() && value.as_str() != Some("") && value.as_bool() != Some(false)
            });
            if set {
                self.error(
                    format!("$.outbounds[{index}].streamSettings.finalmask.quicParams.{key}"),
                    format!("quicParams.{key} is unsupported on TUIC, whose congestion control is settings.congestion"),
                );
            }
        }
    }

    pub(super) fn validate_tuic_pair(
        &mut self,
        settings: &OutboundSettings,
        stream: &StreamSettings,
        chained: bool,
        index: usize,
    ) {
        let tuic = matches!(settings, OutboundSettings::Tuic(_));
        if tuic != matches!(stream.transport, StreamTransport::Tuic) {
            self.error(
                format!("$.outbounds[{index}].streamSettings.network"),
                "TUIC outbound and transport must be selected together",
            );
        }
        if !tuic {
            return;
        }
        if !matches!(stream.security, StreamSecurity::Tls(_)) {
            self.error(
                format!("$.outbounds[{index}].streamSettings.security"),
                "TUIC requires TLS",
            );
        }
        if chained {
            self.error(
                format!("$.outbounds[{index}].proxySettings"),
                "TUIC outbound chaining is unsupported",
            );
        }
    }
}
