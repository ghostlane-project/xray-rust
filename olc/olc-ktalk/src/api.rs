// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Which class a status belongs to (`internal/auth/ktalk/api.go`,
//! `classify`): the same status is a different class on each of the three
//! calls.

/// Which of the three requests a status belongs to (`call`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// `GET /api/context`.
    Context,
    /// `POST /api/authorize/session`.
    Session,
    /// `GET /api/rooms/<room>`.
    Room,
}

/// The class of a refused call (`ErrGuestsRefused`, `ErrSpaceUnknown`,
/// `ErrUnreachable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A space or a room that does not take guests.
    GuestsRefused,
    /// A space the service does not know.
    SpaceUnknown,
    /// A service that did not answer sensibly.
    Unreachable,
}

/// The most bytes of an answer read: 1 MiB (`bodyLimit`). Go truncates
/// silently at it; here an answer past it fails the call as
/// [`Class::Unreachable`].
pub const BODY_LIMIT: usize = 1 << 20;

/// Maps a status that is not 200 to its class (`classify`). 408, 425 and
/// 429 are unreachable on every call: the service asks to be tried later.
#[must_use]
pub fn classify(call: Call, status: u16) -> Class {
    match status {
        500.. | 408 | 425 | 429 => Class::Unreachable,
        300..=499 if call == Call::Context => Class::SpaceUnknown,
        400..=499 if call != Call::Context => Class::GuestsRefused,
        _ => Class::Unreachable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_is_a_class_per_call() {
        assert_eq!(classify(Call::Context, 302), Class::SpaceUnknown);
        assert_eq!(classify(Call::Session, 302), Class::Unreachable);
        assert_eq!(classify(Call::Room, 404), Class::GuestsRefused);
        assert_eq!(classify(Call::Context, 404), Class::SpaceUnknown);
        for call in [Call::Context, Call::Session, Call::Room] {
            for status in [408, 425, 429, 500, 503] {
                assert_eq!(classify(call, status), Class::Unreachable);
            }
        }
        assert_eq!(classify(Call::Room, 201), Class::Unreachable);
    }
}
