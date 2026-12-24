// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! What no text may say (`withhold.go`): [`mask_text`] takes the secrets and
//! everything shaped like join data, a token, a portal host or an address out
//! of a text.

use std::borrow::Cow;
use std::sync::LazyLock;

use olc_net::form::query_escape;
use regex::Regex;

const WITHHELD: &str = "<withheld>";

/// The masks run in this order: the join data before the JWT shape it may
/// have, IPv6 before the IPv4 tail it may hold. An IPv6 match cannot begin
/// inside a dotted address: `192.0.2.10:53:` would otherwise lose its last
/// octet and port to it and leave the other three.
static MASKS: LazyLock<[(Regex, &'static str); 6]> = LazyLock::new(|| {
    let re = |p: &str| Regex::new(p).expect("a literal pattern");
    [
        (re(r#"roomData=[^&\s"'<>]+"#), "roomData=<withheld>"),
        (
            re(r#""roomData"\s*:\s*"[^"]*""#),
            r#""roomData":"<withheld>""#,
        ),
        (
            re(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
            "<token>",
        ),
        (
            re(
                r"(?i)[a-z0-9-]+\.bitrix24\.(com\.br|com\.tr|ru|by|kz|com|de|eu|es|fr|it|pl|uk|in)(?-u:\b)",
            ),
            "<portal>",
        ),
        (
            re(
                r"(?i)(^|[^.0-9a-f])(?:[0-9a-f]{0,4}:){2,}(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{0,4})",
            ),
            "${1}<addr>",
        ),
        (
            re(r"(?-u:\b)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?-u:\b)"),
            "<addr>",
        ),
    ]
});

/// Takes `secrets`, in plain and query-escaped form, and everything shaped
/// like join data, a token, a portal host or an address out of `text`
/// (`MaskText`).
#[must_use]
pub fn mask_text<S: AsRef<str>>(text: &str, secrets: &[S]) -> String {
    let mut forms: Vec<String> = secrets
        .iter()
        .map(AsRef::as_ref)
        .filter(|s| !s.is_empty())
        .flat_map(|s| [s.to_owned(), query_escape(s)])
        .collect();
    // The longest first, so a portal goes whole before its label.
    forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if let Some(form) = forms.iter().find(|f| rest.starts_with(f.as_str())) {
            out.push_str(WITHHELD);
            rest = &rest[form.len()..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    for (re, with) in MASKS.iter() {
        if let Cow::Owned(masked) = re.replace_all(&out, *with) {
            out = masked;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: [&str; 0] = [];

    /// `TestMaskTextMasksAddressesAndKeepsVersions`.
    #[test]
    fn addresses_are_masked_and_versions_kept() {
        for (given, want) in [
            (
                "cand 192.0.2.10:3478 and [2001:db8::10]:3478 via turns:turn.example.test:443",
                "cand <addr>:3478 and [<addr>]:3478 via turns:turn.example.test:443",
            ),
            (
                "sdk=js&version=1.6.7&protocol=8",
                "sdk=js&version=1.6.7&protocol=8",
            ),
            (
                "wss://media.example.test/rtc?roomData=cm9v&x=1",
                "wss://media.example.test/rtc?roomData=<withheld>&x=1",
            ),
            (r#"{"roomData" : "cm9v"}"#, r#"{"roomData":"<withheld>"}"#),
            (
                "token eyJhbGciOiJIUzI1NiJ9.eyJjYWxsIjoxfQ.Y2FsbC1zaWc end",
                "token <token> end",
            ),
            (
                "https://ACME.Bitrix24.RU/x acme-2.bitrix24.com.br",
                "https://<portal>/x <portal>",
            ),
            (
                "from ::1 and fe80::1ff:fe23:4567:890a",
                "from <addr> and <addr>",
            ),
            (
                "join https://slb.bitrix24.tech/v2/join",
                "join https://slb.bitrix24.tech/v2/join",
            ),
            // `TestMaskTextTakesAnAddressBeforeItsPortAndColonWhole`.
            (
                "lookup host on 192.0.2.10:53: no such host",
                "lookup host on <addr>:53: no such host",
            ),
        ] {
            assert_eq!(mask_text(given, &NONE), want, "{given}");
        }
        assert_eq!(
            mask_text(
                "a=x%2Fy+z b=x/y z c=acme.bitrix24.ru d=acme",
                &["x/y z", "acme", "acme.bitrix24.ru", ""],
            ),
            "a=<withheld> b=<withheld> c=<withheld> d=<withheld>"
        );
    }
}
