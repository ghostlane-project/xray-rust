//! The protobuf of a `.dat` file, and the entries of the set being read.

use std::{
    io::{self, Write},
    net::IpAddr,
};

use crate::{Report, Room, SetError, MAX_ENTRY_NAMES};

/// `Domain.Type` of v2fly.
pub(crate) const PLAIN: u8 = 0;
pub(crate) const REGEX: u8 = 1;
pub(crate) const DOMAIN: u8 = 2;
pub(crate) const FULL: u8 = 3;

const CHUNK: usize = 256 * 1024;

/// The records of one entry, in chunks: one growing buffer would be held twice
/// over whenever it moved.
#[derive(Default)]
pub(crate) struct Body {
    chunks: Vec<Vec<u8>>,
    len: u64,
}

impl Body {
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    fn push(&mut self, record: &[u8]) {
        if self
            .chunks
            .last()
            .is_none_or(|chunk| chunk.capacity() - chunk.len() < record.len())
        {
            self.chunks
                .push(Vec::with_capacity(CHUNK.max(record.len())));
        }
        if let Some(chunk) = self.chunks.last_mut() {
            chunk.extend_from_slice(record);
        }
        self.len += record.len() as u64;
    }
}

/// What one set has come to so far, held until all of it was read, so that a
/// set that fails leaves nothing in the file.
pub(crate) struct Entries {
    pub(crate) room: Room,
    pub(crate) names: Body,
    pub(crate) ranges: Body,
    pub(crate) report: Report,
    /// Bytes of the source that were read.
    pub(crate) unpacked: u64,
    /// What is left of the file the engine takes. Names of a trie can come to
    /// hundreds of times their bytes in it, so the set is stopped as it grows,
    /// not when it is written.
    file_left: u64,
    record: Vec<u8>,
}

impl Entries {
    pub(crate) fn new(room: Room, file_left: u64) -> Self {
        Self {
            room,
            names: Body::default(),
            ranges: Body::default(),
            report: Report::default(),
            unpacked: 0,
            file_left,
            record: Vec::new(),
        }
    }

    fn check_file(&self) -> Result<(), SetError> {
        if self.names.len + self.ranges.len > self.file_left {
            return Err(SetError::Room("file"));
        }
        Ok(())
    }

    pub(crate) fn skip(&mut self) {
        self.report.skipped += 1;
    }

    /// Adds one domain record of `kind`.
    pub(crate) fn domain(&mut self, kind: u8, value: &str) -> Result<(), SetError> {
        let report = &mut self.report;
        if report.names + report.patterns >= MAX_ENTRY_NAMES {
            return Err(SetError::Room("names"));
        }
        if kind == REGEX {
            if report.patterns >= self.room.patterns {
                return Err(SetError::Room("patterns"));
            }
            report.patterns += 1;
        } else {
            if report.names >= self.room.names {
                return Err(SetError::Room("names"));
            }
            report.names += 1;
        }
        // The type is written also when it is zero: the loader reads a record
        // that begins with it without a walk over its fields.
        let mut length = [0; 10];
        let value_length = varint(&mut length, value.len() as u64);
        self.record.clear();
        self.record.push(0x12);
        let mut whole = [0; 10];
        let whole = varint(&mut whole, (3 + value_length.len() + value.len()) as u64);
        self.record.extend_from_slice(whole);
        self.record.extend_from_slice(&[0x08, kind, 0x12]);
        self.record.extend_from_slice(value_length);
        self.record.extend_from_slice(value.as_bytes());
        self.names.push(&self.record);
        self.check_file()
    }

    /// Adds one prefix, whose host bits the caller has cleared.
    pub(crate) fn range(&mut self, address: IpAddr, prefix: u8) -> Result<(), SetError> {
        // IPv4 written as IPv6 (`::ffff:0:0/96`) is an IPv6 prefix to mihomo,
        // which no IPv4 destination is in. The loader would read it as IPv4 and
        // refuse the whole entry for its length, so it is left out.
        if prefix >= 96 && matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            self.skip();
            return Ok(());
        }
        if self.report.ranges >= self.room.ranges {
            return Err(SetError::Room("ranges"));
        }
        self.report.ranges += 1;
        let (octets, length): ([u8; 16], usize) = match address {
            IpAddr::V4(v4) => {
                let mut octets = [0; 16];
                octets[..4].copy_from_slice(&v4.octets());
                (octets, 4)
            }
            IpAddr::V6(v6) => (v6.octets(), 16),
        };
        self.record.clear();
        // A prefix of 128 takes two bytes; every other length here takes one.
        let mut buffer = [0; 10];
        let prefix = varint(&mut buffer, u64::from(prefix));
        self.record.extend_from_slice(&[
            0x12,
            (length + 3 + prefix.len()) as u8,
            0x0a,
            length as u8,
        ]);
        self.record.extend_from_slice(&octets[..length]);
        self.record.push(0x10);
        self.record.extend_from_slice(prefix);
        self.ranges.push(&self.record);
        self.check_file()
    }
}

fn varint(buffer: &mut [u8; 10], mut value: u64) -> &[u8] {
    let mut length = 0;
    while value >= 0x80 {
        buffer[length] = value as u8 | 0x80;
        value >>= 7;
        length += 1;
    }
    buffer[length] = value as u8;
    &buffer[..=length]
}

/// The head of an entry: its key and length, and the code, which comes first
/// because the loader indexes a file by it.
fn head(code: &str, body: &Body) -> Vec<u8> {
    let mut buffer = [0; 10];
    let mut code_field = vec![0x0a];
    code_field.extend_from_slice(varint(&mut buffer, code.len() as u64));
    code_field.extend_from_slice(code.as_bytes());
    let mut head = vec![0x0a];
    head.extend_from_slice(varint(&mut buffer, code_field.len() as u64 + body.len));
    head.extend(code_field);
    head
}

/// How many bytes of the file the entry takes.
pub(crate) fn entry_size(code: &str, body: &Body) -> u64 {
    head(code, body).len() as u64 + body.len
}

pub(crate) fn write_entry(out: &mut impl Write, code: &str, body: &Body) -> io::Result<()> {
    out.write_all(&head(code, body))?;
    body.chunks
        .iter()
        .try_for_each(|chunk| out.write_all(chunk))
}
