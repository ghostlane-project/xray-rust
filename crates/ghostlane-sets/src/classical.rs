//! Rule lines of a classical set, `TYPE,value[,no-resolve]`, without a target.

use regex::RegexBuilder;

use crate::{
    dat::{Entries, DOMAIN, FULL, PLAIN, REGEX},
    domain, ip, SetError,
};

const MAX_REST_LINES: usize = 2_000;
const MAX_REST_LINE: usize = 1024;
/// A domain value of the loader.
const MAX_REGEX: usize = 4 * 1024;
/// Smaller than what the engine compiles with, so that a list cannot make it
/// spend megabytes on one line.
const MAX_COMPILED_REGEX: usize = 1 << 20;

/// Keeps a line for the app.
fn keep(line: &str, entries: &mut Entries) {
    let report = &mut entries.report;
    if line.len() <= MAX_REST_LINE && report.rest.len() < MAX_REST_LINES {
        report.rest.push(line.to_owned());
    } else {
        report.rest_dropped += 1;
    }
}

/// A regular expression the engine can compile, matching without regard to
/// case as mihomo's does. The engine lowers the name it matches, so only a
/// pattern with capitals has to say so.
fn regex(pattern: &str) -> Option<String> {
    let pattern = if pattern.bytes().any(|b| b.is_ascii_uppercase()) {
        format!("(?i){pattern}")
    } else {
        pattern.to_owned()
    };
    if pattern.len() > MAX_REGEX {
        return None;
    }
    RegexBuilder::new(&pattern)
        .size_limit(MAX_COMPILED_REGEX)
        .build()
        .is_ok()
        .then_some(pattern)
}

/// `*` is any characters and `?` one, over the whole name.
fn wildcard(pattern: &str) -> String {
    let mut out = String::from("^");
    for c in pattern.chars() {
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            c => out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    out.push('$');
    out
}

pub(crate) fn line(line: &str, entries: &mut Entries) -> Result<(), SetError> {
    let mut parts = line.split(',').map(str::trim);
    let kind = parts.next().unwrap_or_default().to_ascii_uppercase();
    let value = parts.clone().next().unwrap_or_default();
    match kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" => {
            // A suffix with a dot in front matches nothing in mihomo.
            let dotted = kind == "DOMAIN-SUFFIX" && value.starts_with('.');
            // A keyword is a piece of a name and may end anywhere.
            let lowered = if kind == "DOMAIN-KEYWORD" {
                domain::word(value)
            } else {
                domain::name(value)
            };
            match lowered {
                Some(name) if !dotted && name.len() <= domain::MAX_NAME => {
                    let kind = match kind.as_str() {
                        "DOMAIN" => FULL,
                        "DOMAIN-SUFFIX" => DOMAIN,
                        _ => PLAIN,
                    };
                    return entries.domain(kind, &name);
                }
                _ => entries.skip(),
            }
        }
        "DOMAIN-WILDCARD" => match domain::name(value) {
            Some(name) => return entries.domain(REGEX, &wildcard(&name)),
            None => entries.skip(),
        },
        "DOMAIN-REGEX" => {
            // Commas belong to the expression: this type takes no parameters.
            let pattern = parts.collect::<Vec<_>>().join(",");
            if pattern.is_empty() {
                entries.skip();
            } else if let Some(pattern) = regex(&pattern) {
                return entries.domain(REGEX, &pattern);
            } else {
                keep(line, entries);
            }
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let params: Vec<&str> = parts.skip(1).collect();
            if params.contains(&"src") {
                keep(line, entries);
            } else if let Some((address, prefix)) = ip::prefix(value) {
                entries.report.resolve |= !params.contains(&"no-resolve");
                return entries.range(address, prefix);
            } else {
                entries.skip();
            }
        }
        // mihomo refuses these inside a set.
        "MATCH" | "RULE-SET" | "SUB-RULE" => entries.skip(),
        _ => keep(line, entries),
    }
    Ok(())
}
