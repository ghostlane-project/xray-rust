use super::*;
use crate::AnytlsOutboundSettings;

/// The most `idleSessionCheckInterval` and `idleSessionTimeout` take.
const MAX_IDLE_SECONDS: u32 = 86_400;
const DEFAULT_IDLE_SECONDS: u32 = 30;

impl Parser<'_> {
    pub(super) fn parse_anytls_settings(
        &mut self,
        outbound: &Value,
        index: usize,
    ) -> Option<AnytlsOutboundSettings> {
        let path = format!("$.outbounds[{index}].settings");
        let Some(settings) = outbound.get("settings").filter(|v| v.is_object()) else {
            self.error(path, "AnyTLS settings must be an object");
            return None;
        };
        self.reject_unknown_fields(settings, &path, &surface::ANYTLS);
        let Some(address) = self.string_at(settings, "address") else {
            self.error(
                format!("{path}.address"),
                "AnyTLS requires a server address",
            );
            return None;
        };
        let address = normalize_xray_address_text(address);
        if address.is_empty()
            || address.len() > 255
            || address.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            self.error(format!("{path}.address"), "invalid AnyTLS server address");
            return None;
        }
        let address = address
            .parse::<IpAddr>()
            .map_or_else(|_| TargetAddr::Domain(address.into()), TargetAddr::Ip);
        let port = self.u16_at(settings, "port", format!("{path}.port"))?;
        if port == 0 {
            self.error(format!("{path}.port"), "AnyTLS port must be nonzero");
        }
        let Some(password) = self.string_at(settings, "password") else {
            self.error(format!("{path}.password"), "AnyTLS requires a password");
            return None;
        };
        if password.is_empty() || password.len() > xray_proxy::anytls::MAX_PASSWORD_LENGTH {
            self.error(
                format!("{path}.password"),
                "AnyTLS password must contain 1..4096 UTF-8 bytes",
            );
            return None;
        }
        let password = zeroize::Zeroizing::new(password.to_owned());
        let idle_session_check_interval =
            self.anytls_idle_seconds(settings, "idleSessionCheckInterval", &path);
        let idle_session_timeout = self.anytls_idle_seconds(settings, "idleSessionTimeout", &path);
        let min_idle_session = self
            .optional_u32_at(settings, "minIdleSession", format!("{path}.minIdleSession"))
            .unwrap_or_default();
        if min_idle_session as usize > xray_proxy::anytls::MAX_IDLE_SESSIONS {
            self.error(
                format!("{path}.minIdleSession"),
                "minIdleSession must be at most 32",
            );
        }
        Some(AnytlsOutboundSettings {
            server: address,
            port,
            password,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
        })
    }

    fn anytls_idle_seconds(&mut self, settings: &Value, key: &str, path: &str) -> u32 {
        let seconds = self
            .optional_u32_at(settings, key, format!("{path}.{key}"))
            .unwrap_or_default();
        if seconds > MAX_IDLE_SECONDS {
            self.error(
                format!("{path}.{key}"),
                format!("{key} must be at most {MAX_IDLE_SECONDS} seconds"),
            );
        }
        if seconds == 0 {
            DEFAULT_IDLE_SECONDS
        } else {
            seconds
        }
    }

    pub(super) fn validate_anytls_stream(
        &mut self,
        settings: &OutboundSettings,
        stream: &StreamSettings,
        index: usize,
    ) {
        if !matches!(settings, OutboundSettings::Anytls(_)) {
            return;
        }
        let path = format!("$.outbounds[{index}].streamSettings");
        if stream.security == StreamSecurity::None {
            self.error(format!("{path}.security"), "AnyTLS requires TLS or REALITY");
        }
        if !matches!(stream.transport, StreamTransport::Raw) {
            self.error(format!("{path}.network"), "AnyTLS runs over raw TCP only");
        } else if stream.raw_http_header.is_some() {
            self.error(
                format!("{path}.rawSettings.header"),
                "AnyTLS takes no HTTP header",
            );
        }
    }
}
