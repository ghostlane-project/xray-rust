//! The `relay` UDP mask, Ghostlane's own: Hysteria through a TURN relay. No
//! Xray-core has it.
use super::*;
use crate::{go_lowercase, RelayMask, RelaySource};

impl Parser<'_> {
    /// The `relay` entry of `finalmask.udp`. The stream checks its carrier
    /// and the masks it cannot run with.
    pub(super) fn parse_udp_relay(
        &mut self,
        stream: Option<&Value>,
        index: usize,
    ) -> Option<RelayMask> {
        let masks = stream?.pointer("/finalmask/udp")?.as_array()?;
        let i = masks.iter().position(|mask| {
            mask.get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| go_lowercase(kind) == "relay")
        })?;
        let path = format!("$.outbounds[{index}].streamSettings.finalmask.udp[{i}]");
        // It stands for the socket, so nothing can come after it.
        if masks[i + 1..].iter().any(|mask| !filter::is_filter(mask)) {
            self.error(&path, "relay must be the last UDP mask");
        }
        let path = format!("{path}.settings");
        let Some(settings) = masks[i].get("settings").filter(|s| s.is_object()) else {
            self.error(path, "relay settings must be an object");
            return None;
        };
        self.reject_unknown_fields(settings, &path, &surface::RELAY_MASK);
        let text = |parser: &mut Self, key: &str| {
            parser
                .nullable_string_at(settings, key, format!("{path}.{key}"))
                .map(ToOwned::to_owned)
        };
        let service = go_lowercase(&text(self, "service")?).into_owned();
        let room = zeroize::Zeroizing::new(text(self, "room")?);
        let username = zeroize::Zeroizing::new(text(self, "username")?);
        let password = zeroize::Zeroizing::new(text(self, "password")?);
        let servers = match settings.get("servers") {
            None | Some(Value::Null) => Vec::new(),
            Some(_) => self.go_string_list_at(settings, "servers", format!("{path}.servers"))?,
        };
        let resolvers = match settings.get("resolvers") {
            None | Some(Value::Null) => Vec::new(),
            Some(_) => {
                self.go_string_list_at(settings, "resolvers", format!("{path}.resolvers"))?
            }
        };
        let resolvers = resolvers
            .iter()
            .enumerate()
            .filter_map(|(j, text)| {
                let address = resolver_address(text);
                if address.is_none() {
                    self.error(
                        format!("{path}.resolvers[{j}]"),
                        "a relay resolver is an IP address, with a port when it is not 53",
                    );
                }
                address
            })
            .collect();
        let source = match service.as_str() {
            "turn" => {
                if !room.is_empty() {
                    self.error(format!("{path}.room"), "relay service turn takes no room");
                }
                if servers.is_empty() {
                    self.error(
                        format!("{path}.servers"),
                        "relay service turn needs servers",
                    );
                }
                for (j, server) in servers.iter().enumerate() {
                    if !turn_url(server) {
                        self.error(
                            format!("{path}.servers[{j}]"),
                            "a relay server is turn:host[:port][?transport=udp|tcp]; turns: is not supported",
                        );
                    }
                }
                if username.is_empty() || password.is_empty() {
                    self.error(&path, "relay service turn needs a username and a password");
                }
                RelaySource::Turn {
                    servers,
                    username,
                    password,
                }
            }
            "dion" => {
                if !servers.is_empty() || !username.is_empty() || !password.is_empty() {
                    self.error(
                        &path,
                        "relay service dion takes a room, not servers or a credential",
                    );
                }
                if room.is_empty() {
                    self.error(format!("{path}.room"), "relay service dion needs a room");
                }
                RelaySource::Service {
                    name: service,
                    room,
                }
            }
            _ => {
                self.error(format!("{path}.service"), "relay service is turn or dion");
                return None;
            }
        };
        Some(RelayMask { source, resolvers })
    }
}

/// `address`, `address:port` or `[address]:port`; the port is 53 without one.
fn resolver_address(text: &str) -> Option<std::net::SocketAddr> {
    let address = match text.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, 53),
        Err(_) => text.parse().ok()?,
    };
    (address.port() != 0).then_some(address)
}

/// The shape of a server the transport reads.
fn turn_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("turn:") else {
        return false;
    };
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !matches!(query, "" | "transport=udp" | "transport=tcp") {
        return false;
    }
    let (host, port) = match address.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, port)) => match port.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return false,
            },
            None => return false,
        },
        None => match address.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (address, None),
        },
    };
    !host.is_empty() && port.is_none_or(|port| port.parse::<u16>().is_ok_and(|port| port != 0))
}
