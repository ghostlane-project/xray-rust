// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! What the guest reads and writes (`guest.go`): the conference page's
//! fields, the forms of `call.user.register` and `call.Call.tryJoinCall`, and
//! the guest's name. [`crate::auth`] runs the calls.
// Portions adapted from kulikov0/whitelist-bypass (MIT), its Bitrix24 relay.

use std::fmt;
use std::sync::LazyLock;

use olc_net::form::query_escape;
use regex::bytes::Regex as Bytes;
use regex::Regex;

/// The cookie that brings a guest back as the same portal user.
pub(crate) const HASH_COOKIE: &str = "BITRIX_CALL_HASH";
/// The most characters of a guest's name.
pub const MAX_NAME_CHARS: usize = 64;
/// The header the CSRF token also goes in.
pub const CSRF_HEADER: &str = "X-Bitrix-Csrf-Token";
pub(crate) const CSRF_REFUSED: &str = "invalid_csrf";
pub(crate) const REGISTER_PATH: &str = "/rest/call.user.register.json";
pub(crate) const AJAX_PATH: &str = "/bitrix/services/main/ajax.php";
const JOIN_ACTION: &str = "call.Call.tryJoinCall";

fn pattern(p: &str) -> Bytes {
    Bytes::new(p).expect("a literal pattern")
}

static CONFERENCE: LazyLock<Bytes> =
    LazyLock::new(|| pattern(r"(?-u)conferenceId:\s*'([^']+)'"));
static CHAT: LazyLock<Bytes> = LazyLock::new(|| pattern(r"(?-u)chatId:\s*'([^']+)'"));
static ALIAS: LazyLock<Bytes> = LazyLock::new(|| pattern(r"(?-u)alias:\s*'([^']+)'"));
static SESSID: LazyLock<Bytes> =
    LazyLock::new(|| pattern(r#"(?-u)bitrix_sessid["']?\s*[:=]\s*["']([a-f0-9]{8,})"#));
/// Go's `unicode.IsDigit`.
static DIGITS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\p{Nd}+").expect("a literal pattern"));

/// What the guest's conference page says; a field not found is empty. `Debug`
/// shows no value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GuestPage {
    /// `conferenceId`.
    pub conference_id: String,
    /// `chatId`.
    pub chat_id: String,
    /// `alias`.
    pub alias: String,
    /// `bitrix_sessid`, the CSRF token.
    pub sessid: String,
}

impl fmt::Debug for GuestPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestPage").finish_non_exhaustive()
    }
}

/// `ReadGuestPage`: picks the four fields out of the page.
#[must_use]
pub fn read_guest_page(body: &[u8]) -> GuestPage {
    let field = |re: &Bytes| {
        re.captures(body)
            .and_then(|c| c.get(1))
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .unwrap_or_default()
    };
    GuestPage {
        conference_id: field(&CONFERENCE),
        chat_id: field(&CHAT),
        alias: field(&ALIAS),
        sessid: field(&SESSID),
    }
}

/// `formBody`: pairs in the order given, as the page sends them.
fn form_body(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(n, v)| format!("{}={}", query_escape(n), query_escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The body of `call.user.register` (`registerForm`).
#[must_use]
pub fn register_form(page: &GuestPage, hash: &str, name: &str) -> String {
    form_body(&[
        ("call_auth_id", "guest"),
        ("videoconf_id", &page.conference_id),
        ("call_chat_id", &page.chat_id),
        ("alias", &page.alias),
        ("user_hash", hash),
        ("name", name),
    ])
}

/// The query of `call.Call.tryJoinCall` (`joinQuery`).
#[must_use]
pub fn join_query(sessid: &str) -> String {
    format!("action={JOIN_ACTION}&sessid={}", query_escape(sessid))
}

/// The body of `call.Call.tryJoinCall` (`joinForm`).
#[must_use]
pub fn join_form(chat_id: &str, sessid: &str) -> String {
    form_body(&[
        ("entityType", "chat"),
        ("entityId", &format!("chat{chat_id}")),
        ("provider", "Bitrix"),
        ("callType", "2"),
        ("sessid", sessid),
    ])
}

fn without_digits(s: &str) -> String {
    DIGITS.replace_all(s, "").trim().to_owned()
}

/// `guestName`: the digits go, since the service refuses a name that holds
/// one, and it is cut to [`MAX_NAME_CHARS`]; `generate` stands in for an
/// empty one.
#[must_use]
pub fn guest_name(name: &str, generate: impl FnOnce() -> String) -> String {
    let mut clean = without_digits(name);
    if clean.is_empty() {
        clean = without_digits(&generate());
    }
    match clean.char_indices().nth(MAX_NAME_CHARS) {
        Some((at, _)) => clean[..at].trim().to_owned(),
        None => clean,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TestAGuestNameHoldsNoDigit`.
    #[test]
    fn a_guests_name_holds_no_digit() {
        let other = || "Ann 7 Bee".to_owned();
        assert_eq!(guest_name("Pixel 8", other), "Pixel");
        assert_eq!(guest_name("42", other), "Ann  Bee");
        assert_eq!(guest_name("\u{664}", other), "Ann  Bee");
        assert_eq!(
            guest_name(&"é".repeat(100), other).chars().count(),
            MAX_NAME_CHARS
        );
    }

    #[test]
    fn a_page_without_a_field_leaves_it_empty_and_debug_shows_none() {
        let p = read_guest_page(b"chatId: '', chatId:\t'77', bitrix_sessid='abc'");
        assert_eq!(p.chat_id, "77");
        assert_eq!((p.conference_id.as_str(), p.sessid.as_str()), ("", ""));
        assert!(!format!("{p:?}").contains("77"));
    }
}
