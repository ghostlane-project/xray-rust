//! What a running core tells its host about its balancers and connections,
//! as the JSON documents that the C ABI and `ghostlane-engine` both hand out.
//! Fields are only ever added.

use std::time::Duration;

use serde_json::{json, Value};
use xray_routing::{Network, TargetAddr};

use crate::{
    ConnectionInfo, ConnectionState, Core, OutboundGroupAnswer, OutboundGroupMember,
    OutboundSelectorGroup, OutboundSelectorGroupSnapshot,
};

/// The balancers, what was chosen in them and, of those with `members`, what
/// they go by now and what every member answered.
pub fn balancers(core: &Core) -> Value {
    let snapshot = core.outbound_selection_snapshot();
    json!({
        "schemaVersion": 1,
        "revision": snapshot.revision,
        "groups": snapshot.groups.into_iter().map(balancer).collect::<Vec<_>>(),
    })
}

fn balancer(balancer: OutboundSelectorGroupSnapshot) -> Value {
    let (current, outbound, members) = match balancer.group {
        Some(group) => (
            group.current,
            group.outbound,
            Some(group.members.into_iter().map(member).collect::<Vec<_>>()),
        ),
        None => (None, None, None),
    };
    json!({
        "tag": balancer.tag,
        "candidates": balancer.candidates,
        "overrideTag": balancer.override_tag,
        "strategy": balancer.strategy,
        "current": current,
        "outbound": outbound,
        "members": members,
    })
}

fn member(member: OutboundGroupMember) -> Value {
    let millis = |time: Duration| u64::try_from(time.as_millis()).ok();
    let delay = match member.answer {
        OutboundGroupAnswer::In(delay) => millis(delay),
        OutboundGroupAnswer::NotAsked | OutboundGroupAnswer::Silent => None,
    };
    json!({
        "tag": member.tag,
        "outbound": member.outbound,
        "delayMs": delay,
        "roundTripMs": member.round_trip.and_then(millis),
        "silent": member.answer == OutboundGroupAnswer::Silent,
    })
}

/// The connections there are, each with the rule and the balancers that led
/// it where it goes, and the last ones that ended.
pub fn connections(core: &Core) -> Value {
    let snapshot = core.connection_snapshot();
    let balancers = core.outbound_graph().selector_groups();
    let list = |connections: Vec<ConnectionInfo>| {
        connections
            .into_iter()
            .map(|info| connection(info, balancers))
            .collect::<Vec<_>>()
    };
    json!({
        "schemaVersion": 1,
        "revision": snapshot.revision,
        "connections": list(snapshot.connections),
        "ended": list(snapshot.ended),
    })
}

fn connection(connection: ConnectionInfo, balancers: &[OutboundSelectorGroup]) -> Value {
    let state = match connection.state {
        ConnectionState::Opening => "opening",
        ConnectionState::Active => "active",
    };
    let network = match connection.network {
        Network::Tcp => "tcp",
        Network::Udp => "udp",
    };
    let (address_type, address) = match connection.target.addr {
        TargetAddr::Ip(ip) => ("ip", ip.to_string()),
        TargetAddr::Domain(domain) => ("domain", domain),
    };
    let groups: Vec<&str> = connection
        .path
        .groups()
        .filter_map(|place| Some(balancers.get(place)?.tag()))
        .collect();
    json!({
        "id": connection.id.get(),
        "state": state,
        "inboundTag": connection.inbound_tag,
        "outboundTag": connection.outbound_tag,
        "network": network,
        "addressType": address_type,
        "address": address,
        "port": connection.target.port,
        "startedUnixMs": connection.started_unix_ms,
        "rule": connection.path.rule(),
        "groups": groups,
        "site": connection.site,
        "program": connection.program,
        "uplinkBytes": connection.uplink_bytes,
        "downlinkBytes": connection.downlink_bytes,
        "endedUnixMs": connection.ended_unix_ms,
    })
}
