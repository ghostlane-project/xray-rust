//! The writer: codes, entries, room, and going on after an error.

mod common;

use common::*;
use ghostlane_sets::{Behavior, Format, Room, Set, SetError, Writer};

fn set(code: &str) -> Set<'_> {
    Set {
        code,
        behavior: Behavior::Domain,
        format: Format::Text,
    }
}

#[test]
fn entries_follow_one_another_with_upper_case_codes_and_empty_ones_are_not_written() {
    let mut writer = Writer::new(Vec::new(), AMPLE, AMPLE);
    writer
        .add(&set("a-one"), &b"one.example.com\n"[..])
        .unwrap();
    writer.add(&set("empty"), &b"# nothing\n"[..]).unwrap();
    writer.add(&set("two"), &b"two.example.com\n"[..]).unwrap();
    let dat = decode(&writer.finish().unwrap());
    assert_eq!(dat.names.keys().collect::<Vec<_>>(), ["A-ONE", "TWO"]);
    assert!(dat.ranges.is_empty());
}

#[test]
fn a_code_that_cannot_be_named_or_was_used_is_refused() {
    let long = "a".repeat(260);
    let mut writer = Writer::new(Vec::new(), AMPLE, AMPLE);
    for code in ["", "a:b", "a@b", "a,b", "a b", long.as_str()] {
        assert!(
            matches!(
                writer.add(&set(code), &b"a.example.com"[..]),
                Err(SetError::Code)
            ),
            "{code}"
        );
    }
    writer.add(&set("same"), &b"a.example.com"[..]).unwrap();
    assert!(matches!(
        writer.add(&set("SAME"), &b"b.example.com"[..]),
        Err(SetError::Code)
    ));
    // The ranges of `x` are `X-IP`, which a set of names may not take.
    let ranges = Set {
        code: "x",
        behavior: Behavior::IpCidr,
        format: Format::Text,
    };
    writer.add(&ranges, &b"192.0.2.0/24"[..]).unwrap();
    assert!(matches!(
        writer.add(&set("x-ip"), &b"a.example.com"[..]),
        Err(SetError::Code)
    ));
}

#[test]
fn room_is_counted_per_set_and_for_the_file_and_the_writer_goes_on() {
    let per_set = Room { names: 2, ..AMPLE };
    let file = Room { names: 3, ..AMPLE };
    let mut writer = Writer::new(Vec::new(), per_set, file);
    let three = &b"a.example.com\nb.example.com\nc.example.com\n"[..];
    assert!(matches!(
        writer.add(&set("big"), three),
        Err(SetError::Room("names"))
    ));
    writer
        .add(&set("two"), &b"a.example.com\nb.example.com\n"[..])
        .unwrap();
    assert!(matches!(
        writer.add(&set("more"), &b"c.example.com\nd.example.com\n"[..]),
        Err(SetError::Room("names"))
    ));
    writer.add(&set("last"), &b"c.example.com\n"[..]).unwrap();
    let dat = decode(&writer.finish().unwrap());
    assert_eq!(dat.names.keys().collect::<Vec<_>>(), ["LAST", "TWO"]);
}

#[test]
fn patterns_ranges_and_bytes_have_room_of_their_own() {
    let tight = Room {
        patterns: 1,
        ranges: 1,
        unpacked: 40,
        ..AMPLE
    };
    let full = |behavior, source: &str| {
        convert_with(tight, behavior, Format::Text, source.as_bytes())
            .0
            .unwrap_err()
            .to_string()
    };
    assert!(full(Behavior::Domain, "*.a.com\n*.b.com\n").contains("patterns"));
    assert!(full(Behavior::IpCidr, "192.0.2.1\n192.0.2.2\n").contains("ranges"));
    assert!(full(Behavior::Domain, &"# x\n".repeat(11)).contains("unpacked"));
}

#[test]
fn a_failing_output_ends_the_writing() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("full disk"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Writer::new(Broken, AMPLE, AMPLE);
    assert!(matches!(
        writer.add(&set("a"), &b"a.example.com"[..]),
        Err(SetError::Write(_))
    ));
    assert!(matches!(
        writer.add(&set("b"), &b"a.example.com"[..]),
        Err(SetError::Broken)
    ));
    assert!(writer.finish().is_err());
}
