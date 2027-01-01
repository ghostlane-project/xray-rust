//! Sets from files into a file, and that file through the engine's own loader.

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use ghostlane_sets::files::{convert, ConvertError, MAX_REQUEST_BYTES};
use serde_json::{json, Value};
use xray_config::{parse_xray_json_with_exclusive_geodata_dirs, RoutingRule};

/// A folder of the test's own, gone with it.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "ghostlane-sets-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path
    }

    fn request(&self, sets: Value) -> String {
        let room = json!({"unpacked": 1 << 20, "names": 1000, "ranges": 1000, "patterns": 10});
        json!({
            "out": self.0.join("sets.dat"), "report": self.0.join("report.json"),
            "setRoom": room, "fileRoom": room, "sets": sets,
        })
        .to_string()
    }

    fn report(&self) -> Value {
        serde_json::from_slice(&fs::read(self.0.join("report.json")).unwrap()).unwrap()
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// One rule with `condition`, its lists read from this folder.
    fn rule(&self, condition: Value) -> RoutingRule {
        let mut rule = json!({"type": "field", "outboundTag": "direct"});
        rule.as_object_mut()
            .unwrap()
            .extend(condition.as_object().unwrap().clone());
        let config = json!({
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [rule]},
        });
        let mut parsed =
            parse_xray_json_with_exclusive_geodata_dirs(&config.to_string(), &[&self.0]).unwrap();
        parsed.config.routing.rules.remove(0)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_engine_reads_what_was_converted() {
    let folder = Folder::new();
    let names = folder.file("names.txt", "one.example.com\n+.two.example.com\n");
    let ranges = folder.file("ranges.yaml", "payload:\n  - '198.51.100.0/24'\n");
    let mixed = folder.file(
        "mixed.yaml",
        "payload:\n  - DOMAIN-SUFFIX,three.example.com\n  - IP-CIDR,203.0.113.0/24,no-resolve\n  - DST-PORT,443\n",
    );
    convert(&folder.request(json!([
        {"code": "set0", "behavior": "domain", "format": "text", "file": names},
        {"code": "set1", "behavior": "ipcidr", "format": "yaml", "file": ranges},
        {"code": "set2", "behavior": "classical", "format": "yaml", "file": mixed},
        {"code": "set3", "behavior": "domain", "format": "mrs", "file": folder.0.join("absent")},
        {"code": "set4", "behavior": "domain", "format": "mrs", "file": names},
    ])))
    .unwrap();

    let by_name = folder.rule(json!({"domain": ["ext:sets.dat:set0", "ext:sets.dat:set2"]}));
    for name in [
        "one.example.com",
        "a.two.example.com",
        "x.three.example.com",
    ] {
        assert!(by_name.matches_domain(Some(name)), "{name}");
    }
    for name in ["a.one.example.com", "example.com"] {
        assert!(!by_name.matches_domain(Some(name)), "{name}");
    }
    let by_address = folder.rule(json!({"ip": ["ext:sets.dat:set1-ip", "ext:sets.dat:set2-ip"]}));
    for address in ["198.51.100.7", "203.0.113.9"] {
        assert!(
            by_address.matches_ip(Some(&address.parse().unwrap())),
            "{address}"
        );
    }
    assert!(!by_address.matches_ip(Some(&"192.0.2.1".parse().unwrap())));

    let report = folder.report();
    let sets = report["sets"].as_array().unwrap();
    assert_eq!(sets.len(), 5);
    assert_eq!(
        sets[0],
        json!({"code": "set0", "names": 2, "ranges": 0, "patterns": 0, "skipped": 0,
               "rest": [], "restDropped": 0, "resolve": false, "error": null})
    );
    assert_eq!(sets[2]["rest"], json!(["DST-PORT,443"]));
    assert_eq!(sets[2]["resolve"], json!(false));
    for failed in &sets[3..] {
        assert!(failed["error"].is_string(), "{failed}");
    }
    assert!(!report.to_string().contains("absent"), "no path is told");
    let left = folder.names();
    assert!(left.iter().all(|name| !name.ends_with(".part")), "{left:?}");
}

#[test]
fn without_one_set_there_is_no_file_and_an_old_one_goes() {
    let folder = Folder::new();
    folder.file("sets.dat", "of an earlier time");
    let broken = folder.file("broken.mrs", "not an mrs file");
    convert(&folder.request(json!([
        {"code": "a", "behavior": "domain", "format": "mrs", "file": broken},
    ])))
    .unwrap();
    assert_eq!(folder.names(), ["broken.mrs", "report.json"]);
    assert!(folder.report()["sets"][0]["error"].is_string());
}

#[test]
fn a_request_that_is_none_changes_nothing() {
    let folder = Folder::new();
    let asked = |text: &str| convert(text).unwrap_err();
    for text in [
        "",
        "{}",
        r#"{"sets": []}"#,
        &folder.request(json!([{"code": "a", "behavior": "domain", "format": "zip", "file": "x"}])),
        &" ".repeat(MAX_REQUEST_BYTES + 1),
    ] {
        assert!(matches!(asked(text), ConvertError::Request(_)));
    }
    assert!(folder.names().is_empty());
    // A folder that is not there is the host's mistake, not a set's.
    let nowhere = folder
        .request(json!([]))
        .replace("sets.dat", "absent/sets.dat");
    assert!(matches!(asked(&nowhere), ConvertError::Write(_)));
}
