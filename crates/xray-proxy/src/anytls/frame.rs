//! Session frames, the SOCKS address of a stream's target and the datagrams
//! of UDP over TCP version 2.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;
use xray_routing::{Network, Target, TargetAddr};

/// A command, a stream number and a data length.
pub const HEADER_LEN: usize = 7;
/// The most one frame carries.
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

/// The target that asks a server for UDP over TCP version 2 on a stream.
pub const UDP_OVER_TCP_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";
/// An address type, a domain's length and name, a port, a payload length and
/// the largest payload.
pub const MAX_DATAGRAM_FRAME: usize = 1 + 1 + 255 + 2 + 2 + u16::MAX as usize;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    #[error("AnyTLS password must contain 1..4096 UTF-8 bytes")]
    PasswordLength,
    #[error("AnyTLS domain must contain 1..255 UTF-8 bytes without whitespace or controls")]
    Domain,
    #[error("AnyTLS target port must be nonzero")]
    Port,
    #[error("AnyTLS datagram requires a UDP target")]
    Network,
    #[error("incomplete AnyTLS datagram")]
    Incomplete,
    #[error("invalid AnyTLS address type")]
    AddressType,
    #[error("AnyTLS datagram payload exceeds 65535 bytes")]
    PayloadLength,
}

pub fn header(command: u8, stream: u32, length: u16) -> [u8; HEADER_LEN] {
    let stream = stream.to_be_bytes();
    let length = length.to_be_bytes();
    [
        command, stream[0], stream[1], stream[2], stream[3], length[0], length[1],
    ]
}

/// Appends one frame. `data` is at most [`MAX_FRAME_PAYLOAD`] long.
pub(crate) fn push(out: &mut Vec<u8>, command: u8, stream: u32, data: &[u8]) {
    debug_assert!(data.len() <= MAX_FRAME_PAYLOAD);
    out.extend_from_slice(&header(command, stream, data.len() as u16));
    out.extend_from_slice(data);
}

fn check_domain(domain: &str) -> Result<(), WireError> {
    if domain.is_empty()
        || domain.len() > 255
        || domain.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(WireError::Domain);
    }
    Ok(())
}

/// An address and a port under the type numbers `[IPv4, domain, IPv6]`.
fn push_address(out: &mut Vec<u8>, types: [u8; 3], target: &Target) -> Result<(), WireError> {
    match &target.addr {
        TargetAddr::Ip(IpAddr::V4(ip)) => {
            out.push(types[0]);
            out.extend_from_slice(&ip.octets());
        }
        TargetAddr::Ip(IpAddr::V6(ip)) => {
            out.push(types[2]);
            out.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(domain) => {
            check_domain(domain)?;
            out.extend_from_slice(&[types[1], domain.len() as u8]);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

const SOCKS: [u8; 3] = [1, 3, 4];
const DATAGRAM: [u8; 3] = [0, 2, 1];

/// The first data of a stream: where the server is to connect.
pub fn stream_target(target: &Target) -> Result<Vec<u8>, WireError> {
    let udp_over_tcp = matches!(&target.addr, TargetAddr::Domain(d) if d == UDP_OVER_TCP_ADDRESS);
    if target.port == 0 && !udp_over_tcp {
        return Err(WireError::Port);
    }
    let mut out = Vec::new();
    push_address(&mut out, SOCKS, target)?;
    Ok(out)
}

/// What a UDP over TCP stream starts with: datagrams that each name their
/// destination, `target` being the first.
pub fn datagram_request(target: &Target) -> Result<Vec<u8>, WireError> {
    if target.network != Network::Udp {
        return Err(WireError::Network);
    }
    if target.port == 0 {
        return Err(WireError::Port);
    }
    let mut out = vec![0];
    push_address(&mut out, SOCKS, target)?;
    Ok(out)
}

/// Appends one datagram for `target`.
pub fn push_datagram(out: &mut Vec<u8>, target: &Target, payload: &[u8]) -> Result<(), WireError> {
    if target.network != Network::Udp {
        return Err(WireError::Network);
    }
    if target.port == 0 {
        return Err(WireError::Port);
    }
    let length = u16::try_from(payload.len()).map_err(|_| WireError::PayloadLength)?;
    push_address(out, DATAGRAM, target)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Decodes one datagram from the start of `input`, with how many bytes it
/// took. [`WireError::Incomplete`] is retryable; any other error ends the
/// stream. A whole datagram is never longer than [`MAX_DATAGRAM_FRAME`].
pub fn decode_datagram(input: &[u8]) -> Result<(Target, &[u8], usize), WireError> {
    let take =
        |from: usize, length: usize| input.get(from..from + length).ok_or(WireError::Incomplete);
    let kind = take(0, 1)?[0];
    let (address, mut at) = match kind {
        0 => {
            let bytes: [u8; 4] = take(1, 4)?.try_into().expect("four bytes");
            (TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(bytes))), 5)
        }
        1 => {
            let bytes: [u8; 16] = take(1, 16)?.try_into().expect("sixteen bytes");
            (TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(bytes))), 17)
        }
        2 => {
            let length = usize::from(take(1, 1)?[0]);
            let domain = std::str::from_utf8(take(2, length)?).map_err(|_| WireError::Domain)?;
            check_domain(domain)?;
            (TargetAddr::Domain(domain.to_owned()), 2 + length)
        }
        _ => return Err(WireError::AddressType),
    };
    let fields = take(at, 4)?;
    let port = u16::from_be_bytes([fields[0], fields[1]]);
    let length = usize::from(u16::from_be_bytes([fields[2], fields[3]]));
    if port == 0 {
        return Err(WireError::Port);
    }
    at += 4;
    let payload = take(at, length)?;
    Ok((
        Target::new(address, port, Network::Udp),
        payload,
        at + length,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(address: TargetAddr, port: u16) -> Target {
        Target::new(address, port, Network::Udp)
    }

    #[test]
    fn a_frame_head_is_seven_big_endian_bytes() {
        assert_eq!(header(CMD_PSH, 0x0102_0304, 0x0506), [2, 1, 2, 3, 4, 5, 6]);
        let mut out = Vec::new();
        push(&mut out, CMD_SYN, 7, &[]);
        push(&mut out, CMD_PSH, 7, b"ab");
        assert_eq!(out, [1, 0, 0, 0, 7, 0, 0, 2, 0, 0, 0, 7, 0, 2, b'a', b'b']);
    }

    #[test]
    fn a_stream_target_is_a_socks_address() {
        let tcp = |address, port| Target::new(address, port, Network::Tcp);
        assert_eq!(
            stream_target(&tcp(TargetAddr::Ip([192, 0, 2, 1].into()), 443)).unwrap(),
            [1, 192, 0, 2, 1, 1, 187]
        );
        assert_eq!(
            stream_target(&tcp(TargetAddr::Domain("example.com".into()), 80)).unwrap(),
            [&[3, 11][..], b"example.com", &[0, 80]].concat()
        );
        let v6 = stream_target(&tcp(TargetAddr::Ip("2001:db8::1".parse().unwrap()), 53)).unwrap();
        assert_eq!((v6[0], v6.len()), (4, 19));
        let magic = tcp(TargetAddr::Domain(UDP_OVER_TCP_ADDRESS.into()), 0);
        assert_eq!(stream_target(&magic).unwrap()[..2], [3, 23]);
        for (target, error) in [
            (
                tcp(TargetAddr::Domain("example.com".into()), 0),
                WireError::Port,
            ),
            (tcp(TargetAddr::Domain(String::new()), 1), WireError::Domain),
            (tcp(TargetAddr::Domain("a b".into()), 1), WireError::Domain),
            (
                tcp(TargetAddr::Domain("a".repeat(256)), 1),
                WireError::Domain,
            ),
        ] {
            assert_eq!(stream_target(&target).unwrap_err(), error);
        }
    }

    #[test]
    fn datagrams_name_their_destination() {
        let target = udp(TargetAddr::Ip([198, 51, 100, 7].into()), 53);
        assert_eq!(
            datagram_request(&target).unwrap(),
            [0, 1, 198, 51, 100, 7, 0, 53]
        );
        let mut out = Vec::new();
        push_datagram(&mut out, &target, b"hi").unwrap();
        assert_eq!(out, [0, 198, 51, 100, 7, 0, 53, 0, 2, b'h', b'i']);
        for target in [
            target,
            udp(TargetAddr::Ip("2001:db8::2".parse().unwrap()), 5353),
            udp(TargetAddr::Domain("example.com".into()), 443),
        ] {
            for payload in [vec![], vec![9; 1500], vec![8; 65535]] {
                let mut wire = Vec::new();
                push_datagram(&mut wire, &target, &payload).unwrap();
                assert!(wire.len() <= MAX_DATAGRAM_FRAME);
                let used = wire.len();
                wire.extend_from_slice(b"next");
                let (source, data, taken) = decode_datagram(&wire).unwrap();
                assert_eq!((source, data, taken), (target.clone(), &payload[..], used));
                for cut in [0, 1, used.min(3), used - 1] {
                    assert_eq!(
                        decode_datagram(&wire[..cut]).unwrap_err(),
                        WireError::Incomplete
                    );
                }
            }
        }
    }

    #[test]
    fn malformed_datagrams_are_refused() {
        let target = udp(TargetAddr::Ip([192, 0, 2, 1].into()), 53);
        assert_eq!(
            push_datagram(&mut Vec::new(), &target, &vec![0; 65536]).unwrap_err(),
            WireError::PayloadLength
        );
        for (wire, error) in [
            (&[3, 0, 0, 0, 0][..], WireError::AddressType),
            (&[255], WireError::AddressType),
            (&[0, 192, 0, 2, 1, 0, 0, 0, 0], WireError::Port),
            (&[2, 0, 0, 53, 0, 0], WireError::Domain),
            (&[2, 1, b' ', 0, 53, 0, 0], WireError::Domain),
            (&[2, 1, 0xff, 0, 53, 0, 0], WireError::Domain),
        ] {
            assert_eq!(decode_datagram(wire).unwrap_err(), error, "{wire:?}");
        }
    }
}
