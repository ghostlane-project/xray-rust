//! The same from files into a file, asked for in JSON: for a host that hands
//! over paths and not bytes.

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, BufReader, BufWriter},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{Behavior, Format, Report, Room, Set, SetError, Writer};

/// A request names its files and nothing else of any length.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// Why there is no file, or no report.
#[derive(Debug, thiserror::Error)]
pub enum ConvertError {
    /// The request is not one.
    #[error("the request cannot be read: {0}")]
    Request(String),
    /// The `.dat` or the report could not be written.
    #[error("cannot write: {0}")]
    Write(#[from] io::Error),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    out: PathBuf,
    report: PathBuf,
    set_room: Limits,
    file_room: Limits,
    sets: Vec<Asked>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    unpacked: u64,
    names: usize,
    ranges: usize,
    patterns: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asked {
    code: String,
    behavior: Kind,
    format: Written,
    file: PathBuf,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Domain,
    Ipcidr,
    Classical,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Written {
    Yaml,
    Text,
    Mrs,
}

#[derive(Serialize)]
struct Answer<'a> {
    sets: Vec<Became<'a>>,
}

/// What became of one set: its numbers, or why it is not in the file.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Became<'a> {
    code: &'a str,
    names: usize,
    ranges: usize,
    patterns: usize,
    skipped: usize,
    rest: Vec<String>,
    rest_dropped: usize,
    resolve: bool,
    error: Option<String>,
}

impl From<Limits> for Room {
    fn from(limits: Limits) -> Self {
        Self {
            unpacked: limits.unpacked,
            names: limits.names,
            ranges: limits.ranges,
            patterns: limits.patterns,
        }
    }
}

/// Converts the sets a request names, one after another, into its file:
///
/// ```json
/// {"out": "/x/sets.dat", "report": "/x/sets.json",
///  "setRoom": {"unpacked": 67108864, "names": 1000000, "ranges": 200000, "patterns": 500},
///  "fileRoom": {"unpacked": 268435456, "names": 2000000, "ranges": 400000, "patterns": 2000},
///  "sets": [{"code": "SET0", "behavior": "domain", "format": "mrs", "file": "/x/0.mrs"}]}
/// ```
///
/// `behavior` is `domain`, `ipcidr` or `classical`, `format` is `yaml`, `text`
/// or `mrs`. The report has `sets`, one for each asked in their order: `code`,
/// what [`Report`] has (`restDropped`), and `error`, why the set is not in the
/// file, or null. Both files appear whole or not at all. Without one set that
/// could be converted there is no `out`, and one that was there is gone.
///
/// # Errors
/// The request is not understood, or a file could not be written. A set's own
/// failure is in the report.
pub fn convert(request: &str) -> Result<(), ConvertError> {
    if request.len() > MAX_REQUEST_BYTES {
        return Err(ConvertError::Request("it is too long".to_owned()));
    }
    // Serde's words carry the line and the column, and a field's name: no path.
    let request: Request =
        serde_json::from_str(request).map_err(|error| ConvertError::Request(error.to_string()))?;

    let part = beside(&request.out);
    let mut writer = Writer::new(
        BufWriter::new(File::create(&part)?),
        request.set_room.into(),
        request.file_room.into(),
    );
    let mut sets = Vec::with_capacity(request.sets.len());
    let mut any = false;
    for asked in &request.sets {
        let became = one(&mut writer, asked);
        any |= became.is_ok();
        sets.push(told(&asked.code, became));
    }
    let written = writer.finish().map(drop);
    if written.is_err() || !any {
        let _ = fs::remove_file(&part);
        written?;
        match fs::remove_file(&request.out) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    } else {
        fs::rename(&part, &request.out)?;
    }

    let report = serde_json::to_vec(&Answer { sets }).map_err(io::Error::other)?;
    let part = beside(&request.report);
    fs::write(&part, report)?;
    fs::rename(&part, &request.report)?;
    Ok(())
}

fn one(writer: &mut Writer<BufWriter<File>>, asked: &Asked) -> Result<Report, SetError> {
    let set = Set {
        code: &asked.code,
        behavior: match asked.behavior {
            Kind::Domain => Behavior::Domain,
            Kind::Ipcidr => Behavior::IpCidr,
            Kind::Classical => Behavior::Classical,
        },
        format: match asked.format {
            Written::Yaml => Format::Yaml,
            Written::Text => Format::Text,
            Written::Mrs => Format::Mrs,
        },
    };
    writer.add(&set, BufReader::new(File::open(&asked.file)?))
}

fn told(code: &str, became: Result<Report, SetError>) -> Became<'_> {
    let (report, error) = match became {
        Ok(report) => (report, None),
        Err(error) => (Report::default(), Some(error.to_string())),
    };
    Became {
        code,
        names: report.names,
        ranges: report.ranges,
        patterns: report.patterns,
        skipped: report.skipped,
        rest: report.rest,
        rest_dropped: report.rest_dropped,
        resolve: report.resolve,
        error,
    }
}

/// Where a file is written until it is whole: a name of its own in the folder
/// it is to be in.
fn beside(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(".part");
    PathBuf::from(name)
}
