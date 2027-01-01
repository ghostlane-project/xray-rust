//! Clash "rule-provider" files turned into entries of one geodata `.dat`, which
//! the engine reads with the loader it has for `geosite.dat` and `geoip.dat`.
//!
//! A set of names becomes the entry `<code>`, its address ranges the entry
//! `<code>-ip`. The files come from strangers, and the code runs on phones:
//! nothing is allocated by a length a file claims, and what is held for one set
//! is bounded by its [`Room`].

mod classical;
mod dat;
mod domain;
pub mod files;
mod ip;
mod lines;
mod mrs;

use std::{
    collections::HashSet,
    io::{self, Read, Write},
};

use dat::Entries;

/// What the entries of a set are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    /// Domain patterns, such as `+.example.com`.
    Domain,
    /// Address prefixes.
    IpCidr,
    /// Rule lines without a target, such as `DOMAIN-SUFFIX,example.com`.
    Classical,
}

/// How the file of a set is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// A `payload:` or `rules:` list.
    Yaml,
    /// One entry a line.
    Text,
    /// mihomo's binary form of a domain or address set.
    Mrs,
}

/// One set to convert.
#[derive(Debug, Clone, Copy)]
pub struct Set<'a> {
    /// The name its entries get in the `.dat`, in upper case there.
    pub code: &'a str,
    /// What its entries are.
    pub behavior: Behavior,
    /// How its file is written.
    pub format: Format,
}

/// What one set, or all sets of a file together, may come to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// Bytes of the source, after decompression.
    pub unpacked: u64,
    /// Names: exact ones, those with what is under them, and keywords.
    pub names: usize,
    /// Address prefixes written.
    pub ranges: usize,
    /// Regular expressions, each of which the engine compiles by itself.
    pub patterns: usize,
}

/// What became of a set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Names written, the regular expressions not among them.
    pub names: usize,
    /// Prefixes written.
    pub ranges: usize,
    /// Regular expressions written.
    pub patterns: usize,
    /// Entries that could not be read or that mihomo would skip too.
    pub skipped: usize,
    /// Classical lines of a kind the `.dat` cannot hold, for the app to make
    /// rules of: at most 2,000 of at most 1 KB each.
    pub rest: Vec<String>,
    /// Lines that did not fit into `rest`.
    pub rest_dropped: usize,
    /// Whether any address line of a classical set lacked `no-resolve`, so that
    /// its rule looks names up.
    pub resolve: bool,
}

/// Why a set was not written.
#[derive(Debug, thiserror::Error)]
pub enum SetError {
    /// The source could not be read, or its zstd stream is broken or cut.
    #[error("cannot read the set: {0}")]
    Read(#[from] io::Error),
    /// The output refused the bytes. The file is not usable any more.
    #[error("cannot write the file: {0}")]
    Write(io::Error),
    /// An earlier write failed.
    #[error("the file was not written completely")]
    Broken,
    /// The set, or the file with it, comes to more than its [`Room`] or more
    /// than the engine reads.
    #[error("the set needs more room than there is: {0}")]
    Room(&'static str),
    /// A line is longer than any list has.
    #[error("a line of the set is too long")]
    Line,
    /// The code is not one a rule can name, or it was used already.
    #[error("the code of the set cannot be used")]
    Code,
    /// An mrs file is not what its format says.
    #[error("not an mrs file: {0}")]
    Mrs(&'static str),
    /// A yaml file has no list under `payload:` or `rules:`.
    #[error("the file has no payload list")]
    NoPayload,
    /// mihomo has no such form of this behaviour.
    #[error("classical sets have no mrs form")]
    Unsupported,
}

/// What the engine's loader takes of one file: more and it refuses all of it.
const MAX_FILE: u64 = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 65_536;
/// Of one `geosite` and one `geoip` entry.
const MAX_ENTRY_NAMES: usize = 4_000_000;
const MAX_ENTRY_RANGES: usize = 500_000;
/// A code of the loader's 256 bytes, with room for `-IP`.
const MAX_CODE: usize = 253;

/// Writes sets one after another into one `.dat`.
pub struct Writer<W: Write> {
    out: W,
    set_room: Room,
    file_room: Room,
    used: Room,
    written: u64,
    codes: HashSet<String>,
    broken: bool,
}

impl<W: Write> Writer<W> {
    /// A file of which each set may come to `set_room` and all of them together
    /// to `file_room`.
    pub fn new(out: W, set_room: Room, file_room: Room) -> Self {
        Self {
            out,
            set_room,
            file_room,
            used: Room {
                unpacked: 0,
                names: 0,
                ranges: 0,
                patterns: 0,
            },
            written: 0,
            codes: HashSet::new(),
            broken: false,
        }
    }

    /// Converts `source` into the entry `set.code` (names) and the entry
    /// `<set.code>-ip` (ranges); an entry with nothing in it is not written.
    /// After an error nothing of this set is in the file and the writer goes on
    /// with the next set, unless the output itself failed.
    pub fn add(&mut self, set: &Set<'_>, source: impl Read) -> Result<Report, SetError> {
        if self.broken {
            return Err(SetError::Broken);
        }
        let code = set.code.to_ascii_uppercase();
        let usable = !code.is_empty()
            && code.len() <= MAX_CODE
            && code
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b':' | b'@' | b','));
        let ip_code = format!("{code}-IP");
        // Either name being taken refuses the set, whether or not it turns out
        // to have both entries.
        if !usable || self.codes.contains(&code) || self.codes.contains(&ip_code) {
            return Err(SetError::Code);
        }

        let room = self.remaining();
        let mut entries = Entries::new(room, MAX_FILE - self.written);
        match (set.format, set.behavior) {
            (Format::Mrs, Behavior::Domain) => mrs::domains(source, &mut entries)?,
            (Format::Mrs, Behavior::IpCidr) => mrs::ranges(source, &mut entries)?,
            (Format::Mrs, Behavior::Classical) => return Err(SetError::Unsupported),
            (format, behavior) => lines::read(format, behavior, source, &mut entries)?,
        }

        let mut size = 0;
        let mut count = 0;
        for (code, body) in [(&code, &entries.names), (&ip_code, &entries.ranges)] {
            if body.len() > 0 {
                size += dat::entry_size(code, body);
                count += 1;
            }
        }
        if self.written + size > MAX_FILE || self.codes.len() + count > MAX_ENTRIES {
            return Err(SetError::Room("file"));
        }
        for (code, body) in [(code, &entries.names), (ip_code, &entries.ranges)] {
            if body.len() > 0 {
                if let Err(error) = dat::write_entry(&mut self.out, &code, body) {
                    self.broken = true;
                    return Err(SetError::Write(error));
                }
                self.codes.insert(code);
            }
        }
        self.written += size;
        let report = entries.report;
        self.used.unpacked += entries.unpacked;
        self.used.names += report.names;
        self.used.ranges += report.ranges;
        self.used.patterns += report.patterns;
        Ok(report)
    }

    /// Flushes the file and hands the output back. An error when a write had
    /// failed, for the file is cut then.
    pub fn finish(mut self) -> io::Result<W> {
        if self.broken {
            return Err(io::Error::other("an earlier write of the file failed"));
        }
        self.out.flush()?;
        Ok(self.out)
    }

    /// What the next set may come to.
    fn remaining(&self) -> Room {
        let (set, file, used) = (self.set_room, self.file_room, self.used);
        Room {
            unpacked: set
                .unpacked
                .min(file.unpacked.saturating_sub(used.unpacked)),
            names: set.names.min(file.names.saturating_sub(used.names)),
            ranges: set
                .ranges
                .min(file.ranges.saturating_sub(used.ranges))
                .min(MAX_ENTRY_RANGES),
            patterns: set
                .patterns
                .min(file.patterns.saturating_sub(used.patterns)),
        }
    }
}
