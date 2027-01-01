//! Domain patterns, as text and as yaml.

mod common;

use common::*;
use ghostlane_sets::{Behavior, Format};

#[test]
fn a_name_is_full_and_a_plus_name_is_the_name_and_what_is_under_it() {
    let (report, records) = domains("Example.COM\n+.example.org\n");
    assert_eq!(
        records,
        [rec(FULL, "example.com"), rec(DOMAIN, "example.org")]
    );
    assert_eq!((report.names, report.patterns, report.skipped), (2, 0, 0));
}

#[test]
fn a_leading_dot_is_what_is_under_and_not_the_name() {
    let (report, records) = domains(".example.com\n");
    assert_eq!(records, [rec(REGEX, r"^.+\.example\.com$")]);
    assert_eq!((report.names, report.patterns), (0, 1));
}

#[test]
fn a_star_is_exactly_one_label() {
    let (_, records) =
        domains("*.example.com\napi.*.example.com\n*\n+.*.example.com\n.*.a-b.com\n");
    assert_eq!(
        records,
        [
            rec(REGEX, r"^[^.]+\.example\.com$"),
            rec(REGEX, r"^api\.[^.]+\.example\.com$"),
            rec(REGEX, r"^[^.]+$"),
            rec(REGEX, r"^(.+\.)?[^.]+\.example\.com$"),
            rec(REGEX, r"^.+\.[^.]+\.a\-b\.com$"),
        ]
    );
}

#[test]
fn what_mihomo_skips_is_skipped_and_counted() {
    let long_name = format!("{}.com", "a".repeat(260));
    let many_labels = "a.".repeat(127) + "a";
    let huge = "a".repeat(10 * 1024);
    let source = [
        "example.com/path",
        "a..example.com",
        "example.com.",
        "a.+.example.com",
        "+",
        "*a.example.com",
        "x+.example.com",
        "two words.example.com",
        &long_name,
        &many_labels,
        &huge,
        "ok.example.com",
    ]
    .join("\n");
    let (report, records) = domains(&source);
    assert_eq!(records, [rec(FULL, "ok.example.com")]);
    assert_eq!(report.skipped, 11);
}

#[test]
fn text_takes_comments_blank_lines_crlf_and_a_mark() {
    let (report, records) =
        domains("\u{feff}# a comment\r\n// another\r\n\r\n  one.example.com  \r\ntwo.example.com");
    assert_eq!(
        records,
        [rec(FULL, "one.example.com"), rec(FULL, "two.example.com")]
    );
    assert_eq!(report.skipped, 0);
}

fn yaml(source: &str) -> (usize, Vec<(u8, String)>) {
    let (report, mut dat) = convert(Behavior::Domain, Format::Yaml, source.as_bytes());
    (report.skipped, dat.names.remove("SET").unwrap_or_default())
}

#[test]
fn yaml_takes_a_payload_list() {
    let (skipped, records) = yaml(concat!(
        "\u{feff}# head\r\n",
        "payload: # the list\r\n",
        "  - one.example.com\r\n",
        "  - 'two.example.com' # why\r\n",
        "  - \"+.three.example.com\"\r\n",
        "\r\n",
        "  # a comment\r\n",
        "- four.example.com # why\r\n",
        "  - ''\r\n",
    ));
    assert_eq!(
        records,
        [
            rec(FULL, "one.example.com"),
            rec(FULL, "two.example.com"),
            rec(DOMAIN, "three.example.com"),
            rec(FULL, "four.example.com"),
        ]
    );
    assert_eq!(skipped, 0);
}

#[test]
fn yaml_takes_a_rules_key_and_ignores_what_comes_before_it() {
    let (_, records) = yaml("name: x\n  - not.example.com\nrules:\n  - a.example.com\n");
    assert_eq!(records, [rec(FULL, "a.example.com")]);
}

#[test]
fn yaml_takes_the_flow_form_also_over_lines() {
    let (skipped, records) =
        yaml("payload: ['a.example.com', \"+.b.example.com\", c.example.com]\n- d.example.com\n");
    assert_eq!(
        records,
        [
            rec(FULL, "a.example.com"),
            rec(DOMAIN, "b.example.com"),
            rec(FULL, "c.example.com"),
        ]
    );
    assert_eq!(skipped, 0);
    let (_, records) = yaml("payload: [ a.example.com,\n  'b.example.com', # why\n  ]\n");
    assert_eq!(
        records,
        [rec(FULL, "a.example.com"), rec(FULL, "b.example.com")]
    );
}

#[test]
fn yaml_skips_what_yaml_would_not_read() {
    // An unquoted `*` begins an alias in yaml, and mihomo loses the line.
    let (skipped, records) = yaml(concat!(
        "payload:\n",
        "  - *.example.com\n",
        "  - 'open.example.com\n",
        "  - 'a.example.com' b\n",
        "  - key: value\n",
        "other:\n",
        "  - z.example.com\n",
    ));
    assert_eq!(records, [rec(FULL, "z.example.com")]);
    assert_eq!(skipped, 5);
}

#[test]
fn a_yaml_without_a_list_is_refused() {
    let (result, bytes) = convert_with(
        AMPLE,
        Behavior::Domain,
        Format::Yaml,
        b"<html>\n<body>Not found</body>\n</html>\n",
    );
    assert!(matches!(result, Err(ghostlane_sets::SetError::NoPayload)));
    assert!(bytes.is_empty());
}

#[test]
fn a_bracket_in_a_comment_does_not_close_a_flow_list() {
    let (_, records) = yaml("payload: [a.example.com # not ] yet\n , b.example.com]\n");
    assert_eq!(
        records,
        [rec(FULL, "a.example.com"), rec(FULL, "b.example.com")]
    );
}
