//! What the tests share: conversion in one call, and a plain protobuf reader
//! of the `.dat`, so that a test can name every record that was written.

// Each test binary uses a part of it.
#![allow(dead_code)]

use std::collections::BTreeMap;

use ghostlane_sets::{Behavior, Format, Report, Room, Set, SetError, Writer};

/// Room for the tests that are not about room.
pub const AMPLE: Room = Room {
    unpacked: 64 << 20,
    names: 2_000_000,
    ranges: 500_000,
    patterns: 10_000,
};

/// `(kind, value)` of each domain record, and `address/prefix` of each range.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Dat {
    pub names: BTreeMap<String, Vec<(u8, String)>>,
    pub ranges: BTreeMap<String, Vec<String>>,
}

pub const PLAIN: u8 = 0;
pub const REGEX: u8 = 1;
pub const DOMAIN: u8 = 2;
pub const FULL: u8 = 3;

pub fn convert_with(
    room: Room,
    behavior: Behavior,
    format: Format,
    source: &[u8],
) -> (Result<Report, SetError>, Vec<u8>) {
    let mut writer = Writer::new(Vec::new(), room, room);
    let report = writer.add(
        &Set {
            code: "set",
            behavior,
            format,
        },
        source,
    );
    (report, writer.finish().unwrap())
}

pub fn convert(behavior: Behavior, format: Format, source: &[u8]) -> (Report, Dat) {
    let (report, bytes) = convert_with(AMPLE, behavior, format, source);
    (report.unwrap(), decode(&bytes))
}

pub fn domains(source: &str) -> (Report, Vec<(u8, String)>) {
    let (report, mut dat) = convert(Behavior::Domain, Format::Text, source.as_bytes());
    (report, dat.names.remove("SET").unwrap_or_default())
}

pub fn rec(kind: u8, value: &str) -> (u8, String) {
    (kind, value.to_owned())
}

fn varint(bytes: &mut &[u8]) -> u64 {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (first, rest) = bytes.split_first().expect("a whole varint");
        *bytes = rest;
        value |= u64::from(first & 0x7f) << shift;
        if first & 0x80 == 0 {
            break;
        }
    }
    value
}

fn fields(mut body: &[u8]) -> Vec<(u64, u64, &[u8])> {
    let mut found = Vec::new();
    while !body.is_empty() {
        let key = varint(&mut body);
        match key & 7 {
            0 => {
                let value = varint(&mut body);
                found.push((key >> 3, value, &body[..0]));
            }
            2 => {
                let length = varint(&mut body) as usize;
                found.push((key >> 3, 0, &body[..length]));
                body = &body[length..];
            }
            other => panic!("wire type {other}"),
        }
    }
    found
}

pub fn decode(file: &[u8]) -> Dat {
    let mut dat = Dat::default();
    for (number, _, entry) in fields(file) {
        assert_eq!(number, 1);
        let mut parts = fields(entry).into_iter();
        let (first, _, code) = parts.next().expect("a code");
        assert_eq!(first, 1, "the code comes first");
        let code = String::from_utf8(code.to_vec()).unwrap();
        for (number, _, record) in parts {
            assert_eq!(number, 2);
            let record = fields(record);
            if record[0].2.is_empty() && record[0].0 == 1 {
                // A domain: its type is a varint.
                let value = String::from_utf8(record[1].2.to_vec()).unwrap();
                dat.names
                    .entry(code.clone())
                    .or_default()
                    .push((record[0].1 as u8, value));
            } else {
                let address = record[0].2;
                let prefix = record[1].1;
                let address: std::net::IpAddr = match address.len() {
                    4 => <[u8; 4]>::try_from(address).unwrap().into(),
                    16 => <[u8; 16]>::try_from(address).unwrap().into(),
                    other => panic!("address of {other} bytes"),
                };
                dat.ranges
                    .entry(code.clone())
                    .or_default()
                    .push(format!("{address}/{prefix}"));
            }
        }
    }
    dat
}
