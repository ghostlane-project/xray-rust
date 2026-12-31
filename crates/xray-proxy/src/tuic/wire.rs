use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;

pub const VERSION: u8 = 5;

const AUTHENTICATE: u8 = 0;
const CONNECT: u8 = 1;
const PACKET: u8 = 2;
const DISSOCIATE: u8 = 3;
const HEARTBEAT_TYPE: u8 = 4;

const ADDRESS_DOMAIN: u8 = 0;
const ADDRESS_IPV4: u8 = 1;
const ADDRESS_IPV6: u8 = 2;
const ADDRESS_NONE: u8 = 0xff;

/// A domain name's length is one byte.
pub const MAX_DOMAIN_LENGTH: usize = 255;
/// A packet's payload, or one fragment of it: `SIZE` is two bytes.
pub const MAX_PAYLOAD: usize = 65535;
/// Version, type, association, packet, fragment total and number, size.
const PACKET_FIXED_LENGTH: usize = 10;
/// The longest address: type, length, domain name and port.
const MAX_ADDRESS_LENGTH: usize = 1 + 1 + MAX_DOMAIN_LENGTH + 2;
/// The longest command this client reads: a `Packet` of the longest address
/// and payload.
pub const MAX_COMMAND_LENGTH: usize = PACKET_FIXED_LENGTH + MAX_ADDRESS_LENGTH + MAX_PAYLOAD;

pub const AUTHENTICATE_LENGTH: usize = 50;
pub const DISSOCIATE_LENGTH: usize = 4;
pub const HEARTBEAT: [u8; 2] = [VERSION, HEARTBEAT_TYPE];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("incomplete TUIC command")]
    Incomplete,
    #[error("unsupported TUIC version")]
    Version,
    #[error("unknown TUIC command")]
    Command,
    #[error("invalid TUIC address")]
    Address,
    #[error("invalid TUIC fragment numbers")]
    Fragment,
    #[error("TUIC packet size differs from its payload")]
    PayloadLength,
    #[error("a datagram is too small to carry this TUIC packet")]
    DatagramLimit,
}

/// A command's address. `None` is what every fragment of a packet but the
/// first carries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Address<'a> {
    None,
    Domain(&'a str, u16),
    Ip(SocketAddr),
}

impl fmt::Debug for Address<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destinations are traffic data.
        f.write_str(match self {
            Self::None => "None",
            Self::Domain(..) => "Domain",
            Self::Ip(_) => "Ip",
        })
    }
}

/// One `Packet` command: a UDP packet, or a fragment of one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub association: u16,
    pub packet_id: u16,
    pub fragment_total: u8,
    pub fragment_id: u8,
    pub address: Address<'a>,
    pub payload: &'a [u8],
}

impl fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("association", &self.association)
            .field("packet_id", &self.packet_id)
            .field("fragment_total", &self.fragment_total)
            .field("fragment_id", &self.fragment_id)
            .field("address", &self.address)
            .field("payload_length", &self.payload.len())
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Command<'a> {
    Authenticate { uuid: [u8; 16], token: [u8; 32] },
    Connect(Address<'a>),
    Packet(Packet<'a>),
    Dissociate(u16),
    Heartbeat,
}

impl fmt::Debug for Command<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authenticate { .. } => f.write_str("Authenticate"),
            Self::Connect(address) => f.debug_tuple("Connect").field(address).finish(),
            Self::Packet(packet) => packet.fmt(f),
            Self::Dissociate(association) => {
                f.debug_tuple("Dissociate").field(association).finish()
            }
            Self::Heartbeat => f.write_str("Heartbeat"),
        }
    }
}

pub fn authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> [u8; AUTHENTICATE_LENGTH] {
    let mut command = [0; AUTHENTICATE_LENGTH];
    command[0] = VERSION;
    command[1] = AUTHENTICATE;
    command[2..18].copy_from_slice(uuid);
    command[18..].copy_from_slice(token);
    command
}

pub fn dissociate(association: u16) -> [u8; DISSOCIATE_LENGTH] {
    let [high, low] = association.to_be_bytes();
    [VERSION, DISSOCIATE, high, low]
}

pub fn address_length(address: &Address<'_>) -> usize {
    match address {
        Address::None => 1,
        Address::Domain(domain, _) => 2 + domain.len() + 2,
        Address::Ip(SocketAddr::V4(_)) => 1 + 4 + 2,
        Address::Ip(SocketAddr::V6(_)) => 1 + 16 + 2,
    }
}

/// Appends `address` to `output`. A domain name must have 1 to
/// [`MAX_DOMAIN_LENGTH`] bytes.
pub fn put_address(output: &mut impl Extend<u8>, address: &Address<'_>) -> Result<(), WireError> {
    match address {
        Address::None => output.extend([ADDRESS_NONE]),
        Address::Domain(domain, port) => {
            let length = u8::try_from(domain.len()).map_err(|_| WireError::Address)?;
            if length == 0 {
                return Err(WireError::Address);
            }
            output.extend([ADDRESS_DOMAIN, length]);
            output.extend(domain.bytes());
            output.extend(port.to_be_bytes());
        }
        Address::Ip(socket) => {
            match socket.ip() {
                IpAddr::V4(ip) => {
                    output.extend([ADDRESS_IPV4]);
                    output.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    output.extend([ADDRESS_IPV6]);
                    output.extend(ip.octets());
                }
            }
            output.extend(socket.port().to_be_bytes());
        }
    }
    Ok(())
}

/// Appends a `Connect` command, which starts a TCP stream.
pub fn put_connect(output: &mut Vec<u8>, address: &Address<'_>) -> Result<(), WireError> {
    if *address == Address::None {
        return Err(WireError::Address);
    }
    output.extend_from_slice(&[VERSION, CONNECT]);
    put_address(output, address)
}

/// What comes before a packet's payload.
pub fn packet_header_length(address: &Address<'_>) -> usize {
    PACKET_FIXED_LENGTH + address_length(address)
}

/// Appends a `Packet` command without its payload, which follows it.
pub fn put_packet_header<B: Extend<u8>>(
    output: &mut B,
    packet: &Packet<'_>,
) -> Result<(), WireError> {
    check_fragment(packet.fragment_total, packet.fragment_id)?;
    let size = u16::try_from(packet.payload.len()).map_err(|_| WireError::PayloadLength)?;
    output.extend([VERSION, PACKET]);
    output.extend(packet.association.to_be_bytes());
    output.extend(packet.packet_id.to_be_bytes());
    output.extend([packet.fragment_total, packet.fragment_id]);
    output.extend(size.to_be_bytes());
    put_address(output, &packet.address)
}

/// Splits a whole packet into the commands that datagrams of `limit` bytes
/// carry, without copying its payload. Only the first names the address.
pub fn fragment_packet<'a>(
    packet: Packet<'a>,
    limit: usize,
) -> Result<impl Iterator<Item = Packet<'a>>, WireError> {
    if packet.payload.len() > MAX_PAYLOAD {
        return Err(WireError::PayloadLength);
    }
    if packet.fragment_total != 1 || packet.fragment_id != 0 {
        return Err(WireError::Fragment);
    }
    let capacity = |header: usize| {
        limit
            .checked_sub(header)
            .map(|left| left.min(MAX_PAYLOAD))
            .filter(|left| *left > 0)
    };
    let first = capacity(packet_header_length(&packet.address)).ok_or(WireError::DatagramLimit)?;
    let (head, rest) = packet.payload.split_at(first.min(packet.payload.len()));
    let next = if rest.is_empty() {
        1
    } else {
        capacity(packet_header_length(&Address::None)).ok_or(WireError::DatagramLimit)?
    };
    let total = u8::try_from(1 + rest.len().div_ceil(next)).map_err(|_| WireError::DatagramLimit)?;
    let head = Packet {
        fragment_total: total,
        payload: head,
        ..packet
    };
    Ok(std::iter::once(head).chain(rest.chunks(next).zip(1..).map(
        move |(payload, fragment_id)| Packet {
            fragment_total: total,
            fragment_id,
            address: Address::None,
            payload,
            ..packet
        },
    )))
}

fn check_fragment(total: u8, id: u8) -> Result<(), WireError> {
    // Also refuses a total of zero.
    if id >= total {
        return Err(WireError::Fragment);
    }
    Ok(())
}

struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], WireError> {
        let bytes = self.input[self.position..]
            .get(..length)
            .ok_or(WireError::Incomplete)?;
        self.position += length;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn byte(&mut self) -> Result<u8, WireError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn address(&mut self) -> Result<Address<'a>, WireError> {
        Ok(match self.byte()? {
            ADDRESS_NONE => Address::None,
            ADDRESS_DOMAIN => {
                let length = usize::from(self.byte()?);
                let domain =
                    std::str::from_utf8(self.take(length)?).map_err(|_| WireError::Address)?;
                if domain.is_empty() {
                    return Err(WireError::Address);
                }
                Address::Domain(domain, self.u16()?)
            }
            ADDRESS_IPV4 => {
                let ip = Ipv4Addr::from(self.array::<4>()?);
                Address::Ip(SocketAddr::new(ip.into(), self.u16()?))
            }
            ADDRESS_IPV6 => {
                let ip = Ipv6Addr::from(self.array::<16>()?);
                Address::Ip(SocketAddr::new(ip.into(), self.u16()?))
            }
            _ => return Err(WireError::Address),
        })
    }

    fn command(&mut self) -> Result<Command<'a>, WireError> {
        if self.byte()? != VERSION {
            return Err(WireError::Version);
        }
        Ok(match self.byte()? {
            AUTHENTICATE => Command::Authenticate {
                uuid: self.array()?,
                token: self.array()?,
            },
            CONNECT => match self.address()? {
                Address::None => return Err(WireError::Address),
                address => Command::Connect(address),
            },
            PACKET => {
                let association = self.u16()?;
                let packet_id = self.u16()?;
                let fragment_total = self.byte()?;
                let fragment_id = self.byte()?;
                check_fragment(fragment_total, fragment_id)?;
                let size = usize::from(self.u16()?);
                let address = self.address()?;
                if fragment_id == 0 && address == Address::None {
                    return Err(WireError::Address);
                }
                Command::Packet(Packet {
                    association,
                    packet_id,
                    fragment_total,
                    fragment_id,
                    address,
                    payload: self.take(size)?,
                })
            }
            DISSOCIATE => Command::Dissociate(self.u16()?),
            HEARTBEAT_TYPE => Command::Heartbeat,
            _ => return Err(WireError::Command),
        })
    }
}

/// The command at the start of `input` and how many bytes it takes; what
/// follows a `Connect` is the stream's data.
pub fn decode_command(input: &[u8]) -> Result<(Command<'_>, usize), WireError> {
    let mut reader = Reader { input, position: 0 };
    let command = reader.command()?;
    Ok((command, reader.position))
}

/// A `Packet` command that is the whole of `input`: a datagram, or a
/// unidirectional stream. `None` for another command.
pub fn decode_packet(input: &[u8]) -> Result<Option<Packet<'_>>, WireError> {
    match decode_command(input)? {
        (Command::Packet(packet), length) if length == input.len() => Ok(Some(packet)),
        (Command::Packet(_), _) => Err(WireError::PayloadLength),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Address<'static> {
        Address::Ip(text.parse().unwrap())
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        (0..digits.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
            .collect()
    }

    // The vectors are written by hand from the specification's tables.

    #[test]
    fn authenticate_dissociate_and_heartbeat_are_the_specifications() {
        let uuid = [0x11; 16];
        let token = [0x22; 32];
        let mut expected = hex("05 00");
        expected.extend([0x11; 16]);
        expected.extend([0x22; 32]);
        assert_eq!(authenticate(&uuid, &token).as_slice(), expected);
        assert_eq!(
            decode_command(&expected),
            Ok((Command::Authenticate { uuid, token }, 50))
        );
        assert_eq!(dissociate(0x0102).as_slice(), hex("05 03 01 02"));
        assert_eq!(
            decode_command(&hex("05 03 01 02")),
            Ok((Command::Dissociate(0x0102), 4))
        );
        assert_eq!(HEARTBEAT.as_slice(), hex("05 04"));
        assert_eq!(
            decode_command(&hex("05 04")),
            Ok((Command::Heartbeat, 2))
        );
    }

    #[test]
    fn connect_takes_each_address_form_and_leaves_the_data() {
        for (address, wire) in [
            (
                Address::Domain("example.com", 443),
                "05 01 00 0b 6578616d706c652e636f6d 01bb",
            ),
            (ip("192.0.2.7:80"), "05 01 01 c0000207 0050"),
            (
                ip("[2001:db8::1]:8443"),
                "05 01 02 20010db8000000000000000000000001 20fb",
            ),
        ] {
            let wire = hex(wire);
            let mut encoded = Vec::new();
            put_connect(&mut encoded, &address).unwrap();
            assert_eq!(encoded, wire);
            assert_eq!(address_length(&address), wire.len() - 2);
            let mut with_data = wire.clone();
            with_data.extend(b"data");
            assert_eq!(
                decode_command(&with_data),
                Ok((Command::Connect(address), wire.len()))
            );
            for length in 0..wire.len() {
                assert_eq!(
                    decode_command(&wire[..length]),
                    Err(WireError::Incomplete),
                    "{length}"
                );
            }
        }
    }

    #[test]
    fn a_packet_is_its_header_and_exactly_its_size() {
        // ASSOC_ID 0x0201, PKT_ID 0x0403, 1 fragment, number 0, SIZE 3.
        let wire = hex("05 02 0201 0403 01 00 0003 01 c0000207 0035 616263");
        let packet = Packet {
            association: 0x0201,
            packet_id: 0x0403,
            fragment_total: 1,
            fragment_id: 0,
            address: ip("192.0.2.7:53"),
            payload: b"abc",
        };
        assert_eq!(decode_packet(&wire), Ok(Some(packet)));
        let mut encoded = Vec::new();
        put_packet_header(&mut encoded, &packet).unwrap();
        assert_eq!(encoded.len(), packet_header_length(&packet.address));
        encoded.extend_from_slice(packet.payload);
        assert_eq!(encoded, wire);

        let mut short = wire.clone();
        short.pop();
        assert_eq!(decode_packet(&short), Err(WireError::Incomplete));
        let mut long = wire.clone();
        long.push(0);
        assert_eq!(decode_packet(&long), Err(WireError::PayloadLength));
        assert_eq!(decode_packet(&hex("05 04")), Ok(None));
        // A later fragment names no address, so it has no port either.
        assert_eq!(
            decode_packet(&hex("05 02 0201 0403 02 01 0001 ff 7a")),
            Ok(Some(Packet {
                fragment_total: 2,
                fragment_id: 1,
                address: Address::None,
                payload: b"z",
                ..packet
            }))
        );
    }

    #[test]
    fn malformed_commands_are_refused() {
        for (wire, error) in [
            ("04 04", WireError::Version),
            ("05 05", WireError::Command),
            ("05 ff", WireError::Command),
            // Address type, an empty and a non-UTF-8 name.
            ("05 01 03 0000", WireError::Address),
            ("05 01 ff", WireError::Address),
            ("05 01 00 00 0050", WireError::Address),
            ("05 01 00 01 ff 0050", WireError::Address),
            // No fragments, a number past the total.
            ("05 02 0001 0001 00 00 0000 ff", WireError::Fragment),
            ("05 02 0001 0001 02 02 0000 ff", WireError::Fragment),
            // The first fragment names its address.
            ("05 02 0001 0001 02 00 0001 ff 61", WireError::Address),
            // SIZE past what follows.
            (
                "05 02 0001 0001 01 00 ffff 01 7f000001 0001 61",
                WireError::Incomplete,
            ),
        ] {
            assert_eq!(decode_command(&hex(wire)), Err(error), "{wire}");
        }
        let long = "a".repeat(MAX_DOMAIN_LENGTH + 1);
        assert_eq!(
            put_connect(&mut Vec::new(), &Address::Domain(&long, 1)),
            Err(WireError::Address)
        );
        assert_eq!(
            put_connect(&mut Vec::new(), &Address::Domain("", 1)),
            Err(WireError::Address)
        );
        assert_eq!(
            put_connect(&mut Vec::new(), &Address::None),
            Err(WireError::Address)
        );
    }

    #[test]
    fn no_input_makes_the_decoder_panic() {
        let seed = hex("05 02 0001 0001 02 00 0004 00 03 616263 0050 01020304");
        for length in 0..=seed.len() {
            for at in 0..length {
                for value in [0, 1, 2, 0x7f, 0xff] {
                    let mut input = seed[..length].to_vec();
                    input[at] = value;
                    let _ = decode_command(&input);
                }
            }
        }
    }

    #[test]
    fn a_large_packet_is_cut_into_datagrams_and_only_the_first_is_addressed() {
        let payload: Vec<u8> = (0..3000).map(|at| (at % 251) as u8).collect();
        let packet = Packet {
            association: 7,
            packet_id: 9,
            fragment_total: 1,
            fragment_id: 0,
            address: Address::Domain("example.com", 53),
            payload: &payload,
        };
        let limit = 1200;
        let fragments: Vec<_> = fragment_packet(packet, limit).unwrap().collect();
        assert_eq!(fragments.len(), 3);
        let mut whole = Vec::new();
        for (id, fragment) in fragments.iter().enumerate() {
            assert_eq!(fragment.fragment_total, 3);
            assert_eq!(usize::from(fragment.fragment_id), id);
            assert_eq!(fragment.address == Address::None, id > 0);
            let mut wire = Vec::new();
            put_packet_header(&mut wire, fragment).unwrap();
            wire.extend_from_slice(fragment.payload);
            assert!(wire.len() <= limit);
            // All but the last fill the datagram.
            assert_eq!(wire.len() == limit, id < 2);
            assert_eq!(decode_packet(&wire), Ok(Some(*fragment)));
            whole.extend_from_slice(fragment.payload);
        }
        assert_eq!(whole, payload);

        // A packet that fits stays whole, an empty one included.
        for length in [0, 1, limit - packet_header_length(&packet.address)] {
            let small = Packet {
                payload: &payload[..length],
                ..packet
            };
            let fragments: Vec<_> = fragment_packet(small, limit).unwrap().collect();
            assert_eq!(fragments, [small]);
        }
        // A limit the header fills, and more fragments than a byte counts.
        assert!(matches!(
            fragment_packet(packet, packet_header_length(&packet.address)),
            Err(WireError::DatagramLimit)
        ));
        let huge = vec![0; MAX_PAYLOAD];
        let huge = Packet {
            payload: &huge,
            ..packet
        };
        assert!(matches!(
            fragment_packet(huge, 100),
            Err(WireError::DatagramLimit)
        ));
        let over = vec![0; MAX_PAYLOAD + 1];
        let over = Packet {
            payload: &over,
            ..packet
        };
        assert!(matches!(
            fragment_packet(over, 1200),
            Err(WireError::PayloadLength)
        ));
    }

    #[test]
    fn debug_output_names_no_destination_and_no_secret() {
        let text = format!(
            "{:?} {:?}",
            Command::Authenticate {
                uuid: [0xab; 16],
                token: [0xcd; 32]
            },
            Command::Connect(Address::Domain("secret.example", 1)),
        );
        assert_eq!(text, "Authenticate Connect(Domain)");
    }
}
