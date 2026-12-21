//! `GHOSTLANE_RUNTIME_PROFILE`: which of the two runtime shapes a process
//! takes when its embedding code has not chosen one.
//!
//! `phone` is the shape of the iOS extension: one worker thread and the
//! constrained memory class. `host` is the desktop shape: workers by usable
//! CPUs and the standard class. The variable is for diagnosis and
//! measurement (a phone build's code paths can be looked at on a laptop or a
//! Linux host with the ordinary tools), and a small Linux host may use it as
//! well. Unset, empty or any other value leaves the target's own default,
//! and an explicit [`crate::runtime::configure`] or
//! [`crate::set_memory_class`] by the embedding code wins over it. The
//! variable is read once per process, on first use.

use std::sync::OnceLock;

/// The variable's name.
pub const VARIABLE: &str = "GHOSTLANE_RUNTIME_PROFILE";

/// What the variable asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requested {
    /// One worker and the constrained memory class.
    Phone,
    /// The desktop shape and the standard memory class.
    Host,
}

/// The request in `value` (the variable's text, `None` when unset). Case and
/// surrounding spaces do not matter; an unknown value asks for nothing.
#[must_use]
pub fn parse(value: Option<&str>) -> Option<Requested> {
    match value?.trim().to_ascii_lowercase().as_str() {
        "phone" => Some(Requested::Phone),
        "host" => Some(Requested::Host),
        _ => None,
    }
}

/// The process's request, read from the environment on the first call.
#[must_use]
pub fn requested() -> Option<Requested> {
    static READ: OnceLock<Option<Requested>> = OnceLock::new();
    *READ.get_or_init(|| parse(std::env::var(VARIABLE).ok().as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_values_are_read_and_anything_else_asks_for_nothing() {
        assert_eq!(parse(Some("phone")), Some(Requested::Phone));
        assert_eq!(parse(Some("host")), Some(Requested::Host));
        assert_eq!(parse(Some(" Phone\n")), Some(Requested::Phone));
        assert_eq!(parse(Some("HOST")), Some(Requested::Host));
        for other in [
            None,
            Some(""),
            Some("  "),
            Some("tablet"),
            Some("phone,host"),
        ] {
            assert_eq!(parse(other), None, "{other:?}");
        }
    }
}
