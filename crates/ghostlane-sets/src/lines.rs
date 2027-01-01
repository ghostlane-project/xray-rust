//! Text and yaml sets, read a line at a time as mihomo reads them. No yaml
//! library: the largest files have hundreds of thousands of lines, and only a
//! list of scalars is taken of them.

use std::io::{self, BufRead, BufReader, Read};

use crate::{classical, dat::Entries, domain, ip, Behavior, Format, SetError};

/// Longer than any entry, and than any flow list that was seen on one line.
const MAX_LINE: u64 = 1 << 20;

/// A source that ends in an error once it gives more than `left` bytes.
pub(crate) struct Bounded<R> {
    inner: R,
    left: u64,
    /// How many bytes were given.
    pub(crate) read: u64,
    /// Whether the source had more than was left.
    pub(crate) over: bool,
}

impl<R: Read> Bounded<R> {
    pub(crate) fn new(inner: R, left: u64) -> Self {
        Self {
            inner,
            left,
            read: 0,
            over: false,
        }
    }
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            if self.inner.read(&mut [0])? == 0 {
                return Ok(0);
            }
            self.over = true;
            return Err(io::Error::other("more than there is room for"));
        }
        let want = buffer
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let got = self.inner.read(&mut buffer[..want])?;
        self.left -= got as u64;
        self.read += got as u64;
        Ok(got)
    }
}

fn entry(behavior: Behavior, text: &str, entries: &mut Entries) -> Result<(), SetError> {
    if text.is_empty() {
        return Ok(());
    }
    match behavior {
        Behavior::Domain => domain::pattern(text, entries),
        Behavior::Classical => classical::line(text, entries),
        Behavior::IpCidr => match ip::prefix_or_address(text) {
            Some((address, prefix)) => entries.range(address, prefix),
            None => {
                entries.skip();
                Ok(())
            }
        },
    }
}

/// Where a yaml file has been read to.
#[derive(Clone, Copy, PartialEq)]
enum Yaml {
    /// The `payload:` line is not there yet.
    Head,
    /// In the list of `- item` lines.
    Items,
    /// Inside `[ ... ]`.
    Flow,
    /// The flow list is closed.
    End,
}

pub(crate) fn read(
    format: Format,
    behavior: Behavior,
    source: impl Read,
    entries: &mut Entries,
) -> Result<(), SetError> {
    let mut reader = BufReader::new(Bounded::new(source, entries.room.unpacked));
    let mut buffer = Vec::new();
    let mut state = Yaml::Head;
    let mut first = true;
    loop {
        buffer.clear();
        let got = (&mut reader)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut buffer);
        if reader.get_ref().over {
            return Err(SetError::Room("unpacked"));
        }
        if got? == 0 {
            break;
        }
        if buffer.len() as u64 > MAX_LINE {
            return Err(SetError::Line);
        }
        let mut bytes = &buffer[..];
        if std::mem::take(&mut first) {
            bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        }
        let Ok(line) = std::str::from_utf8(bytes) else {
            entries.skip();
            continue;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if format == Format::Text {
            if !line.starts_with("//") {
                entry(behavior, line, entries)?;
            }
            continue;
        }
        match state {
            Yaml::Head => {
                let Some(rest) = line
                    .strip_prefix("payload:")
                    .or_else(|| line.strip_prefix("rules:"))
                else {
                    continue;
                };
                let rest = rest.trim_start();
                if rest.is_empty() || rest.starts_with('#') {
                    state = Yaml::Items;
                } else if let Some(items) = rest.strip_prefix('[') {
                    state = flow(behavior, items, entries)?;
                }
            }
            Yaml::Items => match item(line) {
                Some(value) => entry(behavior, &value, entries)?,
                None => entries.skip(),
            },
            Yaml::Flow => state = flow(behavior, line, entries)?,
            Yaml::End => break,
        }
    }
    if format == Format::Yaml && state == Yaml::Head {
        return Err(SetError::NoPayload);
    }
    // A list that is still open was cut.
    if state == Yaml::Flow {
        return Err(SetError::Read(io::ErrorKind::UnexpectedEof.into()));
    }
    entries.unpacked = reader.get_ref().read;
    Ok(())
}

/// A quoted scalar at the start of `text`, and what follows it.
fn quoted(text: &str) -> Option<(String, &str)> {
    let mut chars = text.char_indices();
    let (_, quote) = chars.next()?;
    let mut value = String::new();
    while let Some((at, c)) = chars.next() {
        if c == quote {
            // Two single quotes are one.
            if quote == '\'' && text[at + 1..].starts_with('\'') {
                chars.next();
                value.push('\'');
                continue;
            }
            return Some((value, &text[at + 1..]));
        }
        if c == '\\' && quote == '"' {
            value.push(match chars.next()?.1 {
                c @ ('\\' | '"' | '/') => c,
                _ => return None,
            });
        } else {
            value.push(c);
        }
    }
    None
}

/// Whether yaml would take `text` as a plain scalar of a list.
fn plain(text: &str) -> bool {
    !text.starts_with([
        '*', '&', '!', '|', '>', '%', '@', '`', '{', '}', '[', ']', ',', '#', '?', ':',
    ]) && !text.starts_with("- ")
        && !text.contains(": ")
        && !text.ends_with(':')
}

/// The value of a `- item` line.
fn item(line: &str) -> Option<std::borrow::Cow<'_, str>> {
    let rest = line.strip_prefix('-')?;
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let rest = rest.trim_start();
    if rest.starts_with(['\'', '"']) {
        let (value, after) = quoted(rest)?;
        let tail = after.trim_start();
        let comment = tail.starts_with('#') && tail.len() < after.len();
        return (tail.is_empty() || comment).then_some(value.into());
    }
    // A comment needs a space in front of it.
    let end = rest
        .match_indices('#')
        .find(|(at, _)| *at == 0 || rest[..*at].ends_with([' ', '\t']))
        .map_or(rest.len(), |(at, _)| at);
    let value = rest[..end].trim_end();
    (value.is_empty() || plain(value)).then_some(value.into())
}

/// The items of one line of a flow list, and whether the list goes on.
fn flow(behavior: Behavior, mut text: &str, entries: &mut Entries) -> Result<Yaml, SetError> {
    loop {
        text = text.trim_start_matches([' ', '\t', ',']);
        if text.is_empty() || text.starts_with('#') {
            return Ok(Yaml::Flow);
        }
        if text.starts_with(']') {
            return Ok(Yaml::End);
        }
        if text.starts_with(['\'', '"']) {
            let Some((value, after)) = quoted(text) else {
                entries.skip();
                return Ok(Yaml::Flow);
            };
            entry(behavior, &value, entries)?;
            text = after;
        } else {
            // A classical line holds commas of its own, which is why yaml
            // wants it quoted here.
            let end = text.find([',', ']']).unwrap_or(text.len());
            let comment = text[..end].find(" #");
            let value = text[..comment.unwrap_or(end)].trim_end();
            if plain(value) {
                entry(behavior, value, entries)?;
            } else {
                entries.skip();
            }
            if comment.is_some() {
                return Ok(Yaml::Flow);
            }
            text = &text[end..];
        }
    }
}
