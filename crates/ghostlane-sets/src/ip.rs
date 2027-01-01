//! Address prefixes, and the prefixes that cover a range.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{dat::Entries, SetError};

/// `address/prefix`, the host bits cleared; `None` for anything else.
pub(crate) fn prefix(text: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = text.split_once('/')?;
    // `parse` would take a sign.
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    Some(match address.parse().ok()? {
        IpAddr::V4(v4) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (Ipv4Addr::from(u32::from(v4) & mask).into(), prefix)
        }
        IpAddr::V6(v6) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (Ipv6Addr::from(u128::from(v6) & mask).into(), prefix)
        }
        _ => return None,
    })
}

/// A prefix, or a bare address as the prefix of itself.
pub(crate) fn prefix_or_address(text: &str) -> Option<(IpAddr, u8)> {
    if text.contains('/') {
        return prefix(text);
    }
    let address: IpAddr = text.parse().ok()?;
    Some((address, if address.is_ipv4() { 32 } else { 128 }))
}

/// Adds the fewest prefixes that cover `from..=to`, two 16-byte addresses. IPv4
/// comes mapped and is written as IPv4; a range with only one end mapped, or
/// that runs backwards, is no range.
pub(crate) fn cover(from: u128, to: u128, entries: &mut Entries) -> Result<(), SetError> {
    let mapped = |address: u128| address >> 32 == 0xffff;
    if from > to || mapped(from) != mapped(to) {
        entries.skip();
        return Ok(());
    }
    let (mut from, to, bits) = if mapped(from) {
        (from & 0xffff_ffff, to & 0xffff_ffff, 32)
    } else {
        (from, to, 128)
    };
    loop {
        // The largest block that begins here and does not pass the end.
        let fitting = match (to - from).checked_add(1) {
            Some(size) => 127 - size.leading_zeros(),
            None => 128,
        };
        let host_bits = from.trailing_zeros().min(fitting).min(bits);
        let address: IpAddr = if bits == 32 {
            Ipv4Addr::from(from as u32).into()
        } else {
            Ipv6Addr::from(from).into()
        };
        entries.range(address, (bits - host_bits) as u8)?;
        let last = from
            | 1_u128
                .checked_shl(host_bits)
                .map_or(u128::MAX, |size| size - 1);
        if last >= to {
            return Ok(());
        }
        from = last + 1;
    }
}
