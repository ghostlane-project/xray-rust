//! mrs files made by mihomo's own `convert-ruleset` (v1.19.36) from the text
//! beside them; the `.dump` files are what it reads back out of them.

mod common;

use std::collections::BTreeSet;

use common::*;
use ghostlane_sets::{Behavior, Format};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/", $name)).as_slice()
    };
}

#[test]
fn a_domain_set_of_mihomo_reads_as_its_text_does() {
    let (report, mut dat) = convert(Behavior::Domain, Format::Mrs, fixture!("domain.mrs"));
    let mrs: BTreeSet<_> = dat.names.remove("SET").unwrap().into_iter().collect();
    // What mihomo reads back, read by the crate as text, is the oracle.
    let (_, dumped) = domains(include_str!("fixtures/domain.dump"));
    assert_eq!(mrs, dumped.into_iter().collect());
    let mrs: Vec<_> = mrs.into_iter().collect();
    assert_eq!(
        mrs,
        [
            rec(REGEX, r"^(.+\.)?[^.]+\.deep\.example\.com$"),
            rec(REGEX, r"^.+\.sub\.example\.net$"),
            rec(REGEX, r"^[^.]+\.star\.example\.com$"),
            rec(REGEX, r"^api\.[^.]+\.example\.net$"),
            rec(DOMAIN, "both.example.net"),
            rec(DOMAIN, "example.org"),
            rec(FULL, "a.b.c.d.example.com"),
            rec(FULL, "aexample.com"),
            rec(FULL, "example.com"),
            rec(FULL, "xn--e1afmkfd.example.com"),
            rec(FULL, "пример.example.com"),
        ]
    );
    assert_eq!((report.names, report.patterns, report.skipped), (7, 4, 0));
}

#[test]
fn a_set_of_many_names_reads_whole() {
    let (report, mut dat) = convert(Behavior::Domain, Format::Mrs, fixture!("many.mrs"));
    let found: BTreeSet<_> = dat.names.remove("SET").unwrap().into_iter().collect();
    let made = include_str!("fixtures/many.txt")
        .lines()
        .map(|name| rec(FULL, name))
        .collect();
    assert_eq!(found, made);
    assert_eq!((report.names, report.skipped), (200, 0));
}

#[test]
fn an_address_set_reads_as_mihomo_writes_it_back() {
    let (report, dat) = convert(Behavior::IpCidr, Format::Mrs, fixture!("ip.mrs"));
    let dumped: Vec<_> = include_str!("fixtures/ip.dump").lines().collect();
    assert_eq!(dat.ranges["SET-IP"], dumped);
    assert_eq!((report.ranges, report.skipped), (dumped.len(), 0));
}
