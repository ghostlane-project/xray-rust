//! `ghostlane-engine interface`: the interface of a system's tunnel, made and
//! kept for as long as the program runs. It carries nothing: a session that
//! names it (`tunnel`) does, and the interface outlives that session's engine,
//! with the routes that lead into it.
//!
//! On Windows alone, where an interface goes with who made it. On Linux it
//! stays by itself (`ip tuntap add dev NAME mode tun user USER`).
//!
//! What to make is in a file, as a session is:
//!
//! ```json
//! {
//!   "version": 1,
//!   "interface": "Ghostlane-Tun",
//!   "mtu": 65535,
//!   "addresses": ["198.18.0.1", "fd67:686c:6e00::1"]
//! }
//! ```

use std::net::IpAddr;
use std::path::Path;

use serde::Deserialize;

use crate::events::{FailureCode, PROTOCOL};
use crate::{session, Failure};

/// The interface that is to be made.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    /// The protocol, a session's.
    pub version: u32,
    /// Its name.
    pub interface: String,
    /// The largest packet, 1280 to 65535.
    pub mtu: u32,
    /// Its own addresses.
    pub addresses: Vec<IpAddr>,
}

/// An interface that was made. It is gone when this is dropped.
pub struct Made(
    #[cfg(windows)]
    #[allow(dead_code)]
    ghostlane_tunnel::device::Adapter,
);

impl Interface {
    /// Reads the file at `path`.
    ///
    /// # Errors
    /// [`FailureCode::Session`], as [`session::load`].
    pub fn load(path: &Path) -> Result<Self, Failure> {
        Self::parse(&session::read("session file", path)?)
    }

    fn parse(text: &str) -> Result<Self, Failure> {
        let refused = |why: String| Failure::new(FailureCode::Session, why);
        let interface: Self = serde_json::from_str(text)
            .map_err(|error| refused(format!("the file describes no interface: {error}")))?;
        if interface.version != PROTOCOL {
            return Err(refused(format!(
                "the file names protocol {}; this engine reads protocol {PROTOCOL}",
                interface.version
            )));
        }
        if interface.interface.is_empty() {
            return Err(refused("the interface has no name".to_owned()));
        }
        if !(1280..=65535).contains(&interface.mtu) {
            return Err(refused(
                "the interface's `mtu` must be 1280 to 65535".to_owned(),
            ));
        }
        Ok(interface)
    }

    /// Makes it.
    ///
    /// # Errors
    /// [`FailureCode::Unsupported`] where this build makes none, and
    /// [`FailureCode::Internal`] with what the system says.
    #[cfg(windows)]
    pub fn make(&self) -> Result<Made, Failure> {
        let made = || -> std::io::Result<Made> {
            let adapter = ghostlane_tunnel::device::Adapter::create(&self.interface, "Ghostlane")?;
            adapter.set_mtu(self.mtu)?;
            for address in &self.addresses {
                adapter.add_address(*address)?;
            }
            Ok(Made(adapter))
        };
        made().map_err(|error| {
            let why = format!("the interface {} cannot be made: {error}", self.interface);
            Failure::new(FailureCode::Internal, why)
        })
    }

    /// Refuses: nothing here is made.
    ///
    /// # Errors
    /// [`FailureCode::Unsupported`].
    #[cfg(not(windows))]
    pub fn make(&self) -> Result<Made, Failure> {
        Err(Failure::unsupported("this build makes no interface"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_description_is_read_and_a_wrong_one_refused() {
        let text =
            r#"{"version":1,"interface":"T","mtu":65535,"addresses":["198.18.0.1","fd67::1"]}"#;
        let read = Interface::parse(text).unwrap();
        assert_eq!((read.interface.as_str(), read.mtu), ("T", 65535));
        assert_eq!(
            read.addresses,
            ["198.18.0.1", "fd67::1"].map(|text| text.parse::<IpAddr>().unwrap())
        );
        for (from, to, why) in [
            ("65535", "1279", "`mtu`"),
            ("65535", "65536", "`mtu`"),
            (r#""T""#, r#""""#, "no name"),
            (r#"n":1"#, r#"n":2"#, "protocol 2"),
            ("fd67::1", "nowhere", "describes no interface"),
            (r#""mtu""#, r#""m""#, "unknown field `m`"),
        ] {
            let failure = Interface::parse(&text.replace(from, to)).unwrap_err();
            assert_eq!(failure.code, FailureCode::Session);
            assert!(failure.message.contains(why), "{}", failure.message);
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn only_windows_needs_it() {
        let interface =
            Interface::parse(r#"{"version":1,"interface":"T","mtu":1500,"addresses":[]}"#);
        let refused = interface.unwrap().make().err().unwrap();
        assert_eq!(refused.code, FailureCode::Unsupported);
    }
}
