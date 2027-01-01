//! `ipcidr` sets and classical rule lines.

mod common;

use common::*;
use ghostlane_sets::{Behavior, Format};

#[test]
fn prefixes_and_bare_addresses_with_host_bits_cleared() {
    let source = "198.51.100.77/24\n192.0.2.5\n2001:db8:1::ff/48\n2001:db8::1\n\
                  192.0.2.0/33\n192.0.2.0/+8\nexample.com\n2001:db8::/129\n0.0.0.0/0\n";
    let (report, dat) = convert(Behavior::IpCidr, Format::Text, source.as_bytes());
    assert_eq!(
        dat.ranges["SET-IP"],
        [
            "198.51.100.0/24",
            "192.0.2.5/32",
            "2001:db8:1::/48",
            "2001:db8::1/128",
            "0.0.0.0/0",
        ]
    );
    assert!(dat.names.is_empty());
    assert_eq!((report.ranges, report.skipped), (5, 4));
    assert!(!report.resolve);
}

#[test]
fn classical_lines_go_to_names_ranges_and_the_rest() {
    let source = concat!(
        "payload:\n",
        "  - DOMAIN,One.Example.com\n",
        "  - domain-suffix, example.org\n",
        "  - DOMAIN-KEYWORD,Tracker\n",
        "  - 'DOMAIN-REGEX,^a{1,3}\\.example\\.net$'\n",
        "  - DOMAIN-WILDCARD,*.cdn?.Example.com\n",
        "  - IP-CIDR,198.51.100.9/24,no-resolve\n",
        "  - IP-CIDR6,2001:db8::/32,no-resolve\n",
        "  - PROCESS-NAME,client.exe\n",
        "  - DST-PORT,443\n",
        "  - AND,((NETWORK,udp),(DST-PORT,443))\n",
        "  - GEOIP,cn\n",
        "  - IP-CIDR,192.0.2.0/24,src\n",
        "  - MATCH\n",
        "  - DOMAIN,\n",
        "  - DOMAIN-SUFFIX,.example.com\n",
        "  - IP-CIDR,192.0.2.1\n",
    );
    let (report, dat) = convert(Behavior::Classical, Format::Yaml, source.as_bytes());
    assert_eq!(
        dat.names["SET"],
        [
            rec(FULL, "one.example.com"),
            rec(DOMAIN, "example.org"),
            rec(PLAIN, "tracker"),
            rec(REGEX, r"^a{1,3}\.example\.net$"),
            rec(REGEX, r"^.*\.cdn.\.example\.com$"),
        ]
    );
    assert_eq!(dat.ranges["SET-IP"], ["198.51.100.0/24", "2001:db8::/32"]);
    assert_eq!(
        report.rest,
        [
            "PROCESS-NAME,client.exe",
            "DST-PORT,443",
            "AND,((NETWORK,udp),(DST-PORT,443))",
            "GEOIP,cn",
            "IP-CIDR,192.0.2.0/24,src",
        ]
    );
    assert_eq!((report.names, report.patterns, report.ranges), (3, 2, 2));
    assert_eq!(report.skipped, 4);
    assert!(!report.resolve);
}

#[test]
fn one_address_line_without_no_resolve_is_told() {
    let source = "IP-CIDR,192.0.2.0/24,no-resolve\nIP-CIDR,198.51.100.0/24\n";
    let (report, _) = convert(Behavior::Classical, Format::Text, source.as_bytes());
    assert!(report.resolve);
}

#[test]
fn a_regex_the_engine_cannot_compile_is_given_back() {
    let source =
        "DOMAIN-REGEX,^(?=a)example\\.com$\nDOMAIN-REGEX,(\nDOMAIN-REGEX,\\w{100}{100}{100}\n\
                  DOMAIN-REGEX,^Example\\.com$\n";
    let (report, dat) = convert(Behavior::Classical, Format::Text, source.as_bytes());
    assert_eq!(dat.names["SET"], [rec(REGEX, r"(?i)^Example\.com$")]);
    assert_eq!(report.rest.len(), 3);
}

#[test]
fn the_rest_is_bounded_in_lines_and_in_their_length() {
    let mut source = format!("PROCESS-NAME,{}\n", "a".repeat(1100));
    for n in 0..2005 {
        source.push_str(&format!("DST-PORT,{n}\n"));
    }
    let (report, _) = convert(Behavior::Classical, Format::Text, source.as_bytes());
    assert_eq!(report.rest.len(), 2000);
    assert_eq!(report.rest_dropped, 6);
}

#[test]
fn ipv4_written_as_ipv6_is_left_out() {
    let source = "::ffff:192.0.2.77/120\n::ffff:192.0.2.1\n";
    let (report, dat) = convert(Behavior::IpCidr, Format::Text, source.as_bytes());
    assert!(dat.ranges.is_empty());
    assert_eq!((report.ranges, report.skipped), (0, 2));
}

#[test]
fn a_keyword_may_end_in_a_dot() {
    let (report, dat) = convert(
        Behavior::Classical,
        Format::Text,
        b"DOMAIN-KEYWORD,Example.\n",
    );
    assert_eq!(dat.names["SET"], [rec(PLAIN, "example.")]);
    assert_eq!(report.skipped, 0);
}
