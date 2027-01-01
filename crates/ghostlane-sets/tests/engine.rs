//! What was written, matched by the engine's own matchers (`xray-routing`),
//! each record put in as its loader puts it (`insert_into` in the config
//! crate). The loader itself is private to that crate, whose build needs files
//! from the workspace root, so its limits are asserted here by number.

mod common;

use std::net::IpAddr;

use common::*;
use ghostlane_sets::{Behavior, Format, Set, Writer};
use xray_routing::{Cidr, DomainNameMode, DomainPatternSet, IpRangeSet, RegexMatcher};

fn names(records: &[(u8, String)]) -> DomainPatternSet {
    let mut builder = DomainPatternSet::builder();
    for (kind, value) in records {
        assert!(!value.is_empty() && value.len() <= 4 * 1024);
        match *kind {
            PLAIN => builder.insert_keyword(value),
            REGEX => builder.insert_regex(&RegexMatcher::new(value.as_str()).unwrap()),
            DOMAIN => builder.insert_suffix(value, DomainNameMode::Routing),
            FULL => builder.insert_full(value, DomainNameMode::Routing),
            other => panic!("type {other}"),
        }
    }
    builder.build().unwrap()
}

/// As the loader reads them: it refuses the whole entry for one prefix that is
/// too long for its address, and counts a mapped address as IPv4.
fn ranges(prefixes: &[String]) -> IpRangeSet {
    let mut builder = IpRangeSet::builder();
    for prefix in prefixes {
        let (address, length) = prefix.split_once('/').unwrap();
        builder.insert_cidr(Cidr::new(address.parse().unwrap(), length.parse().unwrap()).unwrap());
    }
    builder.build()
}

#[test]
fn the_engine_matches_what_the_sets_name_and_nothing_else() {
    let mut writer = Writer::new(Vec::new(), AMPLE, AMPLE);
    for (code, behavior, source) in [
        (
            "names",
            Behavior::Domain,
            "one.example.com\n+.two.example.com\n.three.example.com\n*.four.example.com\n",
        ),
        (
            "Mixed",
            Behavior::Classical,
            "DOMAIN-KEYWORD,needle\nDOMAIN-WILDCARD,w?.*.example.net\n\
             DOMAIN-REGEX,^Re[0-9]+\\.example$\nIP-CIDR,198.51.100.0/24\n\
             IP-CIDR6,2001:db8:1::/48\nIP-CIDR6,::ffff:192.0.2.0/120\n",
        ),
    ] {
        let set = Set {
            code,
            behavior,
            format: Format::Text,
        };
        writer.add(&set, source.as_bytes()).unwrap();
    }
    let dat = decode(&writer.finish().unwrap());

    let first = names(&dat.names["NAMES"]);
    for name in [
        "one.example.com",
        "two.example.com",
        "a.b.two.example.com",
        "a.three.example.com",
        "x.four.example.com",
    ] {
        assert!(first.matches(name), "{name}");
    }
    for name in [
        "a.one.example.com",
        "three.example.com",
        "four.example.com",
        "a.b.four.example.com",
        "xtwo.example.com",
    ] {
        assert!(!first.matches(name), "{name}");
    }
    let mixed = names(&dat.names["MIXED"]);
    for name in [
        "a.needle.example",
        "w1.a.b.example.net",
        "re42.example",
        "RE1.EXAMPLE",
    ] {
        assert!(mixed.matches(name), "{name}");
    }
    for name in ["w.a.example.net", "re.example", "other.example"] {
        assert!(!mixed.matches(name), "{name}");
    }
    let addresses = ranges(&dat.ranges["MIXED-IP"]);
    for (ip, expected) in [
        ("198.51.100.200", true),
        ("198.51.101.1", false),
        ("2001:db8:1::5", true),
        ("2001:db8:2::5", false),
        ("192.0.2.9", false),
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(addresses.contains(ip), expected, "{ip}");
    }
}
