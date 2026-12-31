//! Size guards for the SOCKS inbound's UDP futures (memory model 05, section 15
//! T1). Release sizes: run with `cargo test --release`. A TCP connection's task
//! is its relay and no more: `a_connection_task_is_no_larger_than_its_relay`
//! holds it, beside [`serve_connection`]'s callers.
use super::*;
use crate::size_guard::{never, size_of_returned};

/// One UDP flow's task future lives for the flow. Formula: the flow holds its
/// own state (target, `SocksUdpFlowContext` 400 B, the queue receiver, the
/// shutdown receiver, the open permit) plus one pointer for the boxed arm it
/// awaits. Base 36,192 B, reached 2,576 B, of which 16 are the pointer to the
/// tunnel's admission, kept twice as every argument is. Ceiling 2,688 B: with
/// the task's 128 bytes the block stays in malloc's class of 3,072 on Apple's
/// systems.
const UDP_FLOW_FUTURE_MAX: usize = 2_688;
#[test]
#[cfg_attr(debug_assertions, ignore = "sizes are release-mode sizes")]
fn udp_flow_future_stays_under_one_page() {
    let size =
        size_of_returned(|| bridge_socks_udp_flow(never(), never(), never(), never(), never()));
    assert!(
        size <= UDP_FLOW_FUTURE_MAX,
        "bridge_socks_udp_flow future is {size} B, ceiling {UDP_FLOW_FUTURE_MAX} B"
    );
}

/// The boxed arms of a UDP flow: a flow holds one of them for its life, so
/// each is guarded at the size reached (VLESS 2,416 B, was 9,920 B with its
/// open future stored twice; DNS 6,192 B; freedom 4,768 B; the datagram relay
/// 7,248 B, was 34,384 B) plus about 6 %.
const VLESS_ARM_MAX: usize = 2_560;
const DNS_ARM_MAX: usize = 6_656;
const FREEDOM_ARM_MAX: usize = 5_120;
const DATAGRAM_ARM_MAX: usize = 7_680;

#[test]
#[cfg_attr(debug_assertions, ignore = "sizes are release-mode sizes")]
fn udp_flow_arms_stay_small() {
    let vless = size_of_returned(|| {
        bridge_socks_udp_vless_flow(
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
        )
    });
    let dns = size_of_returned(|| {
        bridge_socks_udp_dns_flow(
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
        )
    });
    let freedom = size_of_returned(|| {
        bridge_socks_udp_freedom_flow(
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
        )
    });
    let datagram = size_of_returned(|| {
        datagram::bridge(
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
            never(),
        )
    });
    assert!(
        vless <= VLESS_ARM_MAX,
        "VLESS UDP flow is {vless} B, ceiling {VLESS_ARM_MAX} B"
    );
    assert!(
        dns <= DNS_ARM_MAX,
        "DNS UDP flow is {dns} B, ceiling {DNS_ARM_MAX} B"
    );
    assert!(
        freedom <= FREEDOM_ARM_MAX,
        "freedom UDP flow is {freedom} B, ceiling {FREEDOM_ARM_MAX} B"
    );
    assert!(
        datagram <= DATAGRAM_ARM_MAX,
        "datagram relay is {datagram} B, ceiling {DATAGRAM_ARM_MAX} B"
    );
}
