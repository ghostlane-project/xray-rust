//! What a large geosite list costs: the bytes a loaded configuration holds and
//! the most that is held at any moment of the load. An iPhone stops a VPN whose
//! memory passes 50 MB, so both are part of the loader's contract.
//!
//! The allocator that counts is why these tests have a binary of their own.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Instant;

use xray_config::{parse_xray_json_with_exclusive_geodata_dirs, ParsedConfig};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// The counters are the process's: one test measures at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn grew(bytes: usize) {
    PEAK.fetch_max(HELD.fetch_add(bytes, Relaxed) + bytes, Relaxed);
}

// SAFETY: every call goes to `System` as it came; only the sizes are counted.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Relaxed);
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // A block that grows may be copied: both count until it has. One that
        // shrinks mostly stays where it is, and counts twice when it did not.
        if size > layout.size() {
            grew(size);
            HELD.fetch_sub(layout.size(), Relaxed);
            return System.realloc(ptr, layout, size);
        }
        let moved = System.realloc(ptr, layout, size);
        if moved != ptr {
            PEAK.fetch_max(HELD.load(Relaxed) + size, Relaxed);
        }
        HELD.fetch_sub(layout.size() - size, Relaxed);
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const MB: usize = 1_000_000;

/// Loads a configuration with one routing rule on `geosite:code` from `dir`,
/// and returns it with the bytes it holds and the most held while it loaded.
fn load(dir: &Path, code: &str) -> (ParsedConfig, usize, usize) {
    let raw = format!(
        r#"{{"outbounds": [{{"protocol": "freedom", "tag": "direct"}}],
            "routing": {{"rules": [{{"domain": ["geosite:{code}"], "outboundTag": "direct"}}]}}}}"#
    );
    let dirs = [dir.to_path_buf()];
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let started = Instant::now();
    let parsed = parse_xray_json_with_exclusive_geodata_dirs(&raw, &dirs);
    let taken = started.elapsed();
    let held = HELD.load(Relaxed).saturating_sub(before);
    let peak = PEAK.load(Relaxed).saturating_sub(before);
    let parsed = parsed.expect("the list should load");
    eprintln!("geosite:{code}: {held} bytes held, {peak} at the peak, loaded in {taken:?}");
    (parsed, held, peak)
}

fn varint(mut value: usize, output: &mut Vec<u8>) {
    while value >= 0x80 {
        output.push(value as u8 | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

/// The name of an index, of the length real ones have (20 bytes), written over
/// `name` without formatting: a debug build makes millions of them.
fn write_name(mut index: usize, name: &mut [u8; 20]) {
    name.copy_from_slice(b"n0000000.example.net");
    for digit in name[1..8].iter_mut().rev() {
        *digit = b'0' + (index % 10) as u8;
        index /= 10;
    }
}

fn name(index: usize) -> String {
    let mut name = [0; 20];
    write_name(index, &mut name);
    String::from_utf8(name.to_vec()).unwrap()
}

/// Writes `geosite.dat` with one entry `LARGE` of `names` `domain:` names,
/// every eighth with an attribute and every hundredth a repeat of the first,
/// so that the room for repeats is given back as it would be.
fn write_list(dir: &Path, names: usize) {
    let mut body = Vec::with_capacity(names * 32);
    body.extend_from_slice(b"\x0a\x05LARGE");
    let mut domain = Vec::with_capacity(64);
    let mut value = [0; 20];
    for index in 0..names {
        write_name(if index % 100 == 99 { 0 } else { index }, &mut value);
        domain.clear();
        domain.extend_from_slice(&[0x08, 0x02, 0x12, value.len() as u8]);
        domain.extend_from_slice(&value);
        if index % 8 == 0 {
            domain.extend_from_slice(b"\x1a\x07\x0a\x03ads\x10\x01");
        }
        body.push(0x12);
        varint(domain.len(), &mut body);
        body.extend_from_slice(&domain);
    }
    let mut file = BufWriter::new(File::create(dir.join("geosite.dat")).unwrap());
    let mut header = vec![0x0a];
    varint(body.len(), &mut header);
    file.write_all(&header).unwrap();
    file.write_all(&body).unwrap();
    file.flush().unwrap();
}

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("xray-config-memory-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The size of the largest public list: about 1.8 million names.
#[test]
fn a_list_of_1_8_million_names_fits_an_iphone() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let names = 1_800_000;
    let dir = Dir::new("large");
    write_list(&dir.0, names);

    let (parsed, held, peak) = load(&dir.0, "large");

    let rule = &parsed.config.routing.rules[0];
    for index in [0, 1, names / 2, names - 2] {
        assert!(rule.matches_domain(Some(&name(index))), "{index}");
        assert!(rule.matches_domain(Some(&format!("www.{}", name(index)))));
    }
    assert!(!rule.matches_domain(Some(&name(names))));
    assert!(held <= 16 * MB, "{held} bytes held");
    assert!(peak <= 20 * MB, "{peak} bytes at the peak");
}

/// The same figures for a real list, printed: run with
/// `XRAY_GEODATA_TEST_DIR=<dir>` in a release build. `XRAY_GEODATA_TEST_CODE`
/// names another entry than the largest.
#[test]
#[ignore = "needs XRAY_GEODATA_TEST_DIR with geosite.dat"]
fn a_real_list_is_measured() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let dir = PathBuf::from(
        std::env::var_os("XRAY_GEODATA_TEST_DIR").expect("XRAY_GEODATA_TEST_DIR is set"),
    );
    let code =
        std::env::var("XRAY_GEODATA_TEST_CODE").unwrap_or_else(|_| "ru-blocked-all".to_owned());
    load(&dir, &code);
}
