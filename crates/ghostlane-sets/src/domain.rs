//! Clash domain patterns as records of the `.dat`, with mihomo's rules for what
//! is a pattern at all.

use std::borrow::Cow;

use crate::{
    dat::{Entries, DOMAIN, FULL, REGEX},
    SetError,
};

/// The limits of a name in DNS.
pub(crate) const MAX_NAME: usize = 253;
pub(crate) const MAX_LABELS: usize = 127;

/// `text` in lower case, or `None` when no name can hold it: empty or over the
/// limits, with a space or control character, with a `/`, or a trailing dot.
pub(crate) fn name(text: &str) -> Option<Cow<'_, str>> {
    if text.ends_with('.') || text.contains('/') {
        return None;
    }
    word(text)
}

/// `text` in lower case, or `None` when it is empty, longer than a pattern of a
/// name can be, or holds a space or control character.
pub(crate) fn word(text: &str) -> Option<Cow<'_, str>> {
    let bad = |c: char| c.is_whitespace() || c.is_control();
    if text.is_empty() || text.len() > MAX_NAME + 2 || text.contains(bad) {
        return None;
    }
    let lower = if text.bytes().any(|b| b.is_ascii_uppercase()) || !text.is_ascii() {
        Cow::Owned(text.to_lowercase())
    } else {
        Cow::Borrowed(text)
    };
    Some(lower)
}

/// Whether the name itself, without a `+.` or `.` in front, is within DNS.
fn fits(name: &str) -> bool {
    name.len() <= MAX_NAME && name.split('.').count() <= MAX_LABELS
}

/// Adds one pattern of a domain set. `example.com` is the name, `+.example.com`
/// it and what is under it, `.example.com` only what is under it, and `*` is
/// exactly one label.
pub(crate) fn pattern(text: &str, entries: &mut Entries) -> Result<(), SetError> {
    let Some(text) = name(text) else {
        entries.skip();
        return Ok(());
    };
    // What stands in front of the name: `+.`, `.` or nothing.
    let (front, rest) = if let Some(rest) = text.strip_prefix("+.") {
        ("+", rest)
    } else if let Some(rest) = text.strip_prefix('.') {
        (".", rest)
    } else {
        ("", &*text)
    };
    let mut star = false;
    for label in rest.split('.') {
        let wild = label == "*";
        star |= wild;
        if label.is_empty() || label.contains('+') || (!wild && label.contains('*')) {
            entries.skip();
            return Ok(());
        }
    }
    if !fits(rest) {
        entries.skip();
        return Ok(());
    }
    match front {
        "+" if !star => entries.domain(DOMAIN, rest),
        "" if !star => entries.domain(FULL, rest),
        _ => {
            let labels: Vec<String> = rest
                .split('.')
                .map(|label| match label {
                    "*" => "[^.]+".to_owned(),
                    label => regex::escape(label),
                })
                .collect();
            let front = match front {
                "+" => r"(.+\.)?",
                "." => r".+\.",
                _ => "",
            };
            entries.domain(REGEX, &format!("^{front}{}$", labels.join(r"\.")))
        }
    }
}
