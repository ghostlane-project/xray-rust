// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `AtomicU64` on every target (xray-rust router patch). 32-bit MIPS routers
//! (`mipsel-unknown-linux-musl`) have no 64-bit atomics, so std has no
//! `AtomicU64` there and portable-atomic's lock-based fallback stands in.
//! Everywhere else this is std's own type, at no cost.

#[cfg(target_has_atomic = "64")]
pub(crate) use std::sync::atomic::AtomicU64;

#[cfg(not(target_has_atomic = "64"))]
pub(crate) use portable_atomic::AtomicU64;
