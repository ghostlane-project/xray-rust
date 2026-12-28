// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
//! What a carrier keeps of a guest between starts of the program, so that
//! its service knows the guest again: one small JSON file, which the Go engine
//! reads and writes too:
//!
//! ```json
//! {"v":1,"guests":{"<key>":{"value":"...","used":1767000000}}}
//! ```
//!
//! `<key>` is the lower case hex of SHA-256 over the caller's key, so the
//! file names no room. At most [`MAX_ENTRIES`], the least recently used goes
//! first; a value of at most [`MAX_VALUE`] bytes; a file of at most
//! [`MAX_FILE`]. A broken, bigger or other version's file is started afresh:
//! nothing here fails a connection. No path set: nothing is kept.
//!
//! Several processes may write it (a tunnel and a check): each write reads the
//! file again and merges, the last write of a key winning.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// The most entries of the file.
pub const MAX_ENTRIES: usize = 64;
/// The most bytes of one value.
pub const MAX_VALUE: usize = 512;
/// The most bytes of the file.
pub const MAX_FILE: usize = 64 * 1024;
/// The file's format, `"v"`.
const VERSION: u64 = 1;
/// A use that changes nothing is written down this often at most, in seconds.
const USE_EVERY: u64 = 24 * 60 * 60;

#[derive(Serialize, Deserialize)]
struct Entry {
    value: String,
    /// When it was last stored or used, in Unix seconds.
    used: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct Contents {
    v: u64,
    guests: BTreeMap<String, Entry>,
}

impl Default for Contents {
    fn default() -> Self {
        Self {
            v: VERSION,
            guests: BTreeMap::new(),
        }
    }
}

impl Contents {
    /// Drops the least recently used entry other than `keep`.
    fn drop_oldest(&mut self, keep: &str) -> bool {
        let oldest = self
            .guests
            .iter()
            .filter(|(k, _)| *k != keep)
            .min_by_key(|(_, e)| e.used)
            .map(|(k, _)| k.clone());
        oldest.is_some_and(|k| self.guests.remove(&k).is_some())
    }

    /// The file's bytes, at most [`MAX_FILE`] of them: the oldest entries
    /// make room.
    fn encode(&mut self, keep: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        while self.guests.len() > MAX_ENTRIES && self.drop_oldest(keep) {}
        loop {
            let mut out = Zeroizing::new(Vec::with_capacity(MAX_FILE));
            serde_json::to_writer(&mut *out, self)?;
            if out.len() <= MAX_FILE || !self.drop_oldest(keep) {
                return Ok(out);
            }
        }
    }
}

/// The key as the file holds it: it names nothing.
fn hashed(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One read-and-write of the process at a time; between processes the last
/// write wins.
static WRITING: Mutex<()> = Mutex::new(());

/// One guest file. It is read at every call, so what another process wrote is
/// seen and kept.
pub struct GuestStore {
    path: PathBuf,
    warned: AtomicBool,
}

impl GuestStore {
    /// The store in the file at `path`, whose directory exists.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            warned: AtomicBool::new(false),
        }
    }

    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The value kept under `key`. [`GuestStore::put`] records the use.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<Zeroizing<String>> {
        let mut entry = self.read().guests.remove(&hashed(key))?;
        Some(Zeroizing::new(std::mem::take(&mut entry.value)))
    }

    /// Keeps `value` under `key`, or notes that it was used. A value over
    /// [`MAX_VALUE`] is not kept, nor is the one before it.
    pub fn put(&self, key: &str, value: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.put_at(key, value, now);
    }

    fn put_at(&self, key: &str, value: &str, now: u64) {
        if value.len() > MAX_VALUE {
            self.forget(key);
            return;
        }
        let key = hashed(key);
        let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        let mut contents = self.read();
        let unchanged = contents
            .guests
            .get(&key)
            .is_some_and(|e| e.value == value && now.saturating_sub(e.used) < USE_EVERY);
        if unchanged {
            return;
        }
        let entry = Entry {
            value: value.to_owned(),
            used: now,
        };
        contents.guests.insert(key.clone(), entry);
        self.write(&mut contents, &key);
    }

    /// Drops what is kept under `key`.
    pub fn forget(&self, key: &str) {
        let key = hashed(key);
        let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        let mut contents = self.read();
        if contents.guests.remove(&key).is_some() {
            self.write(&mut contents, &key);
        }
    }

    /// What the file holds; nothing for a file that is absent, cannot be
    /// read, is too big or is not of this format.
    fn read(&self) -> Contents {
        let read = || -> Option<Contents> {
            // Never a pipe or a device: opening one may not return.
            if !fs::metadata(&self.path).ok()?.is_file() {
                return None;
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE + 1));
            fs::File::open(&self.path)
                .ok()?
                .take(MAX_FILE as u64 + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() > MAX_FILE {
                return None;
            }
            let mut contents: Contents = serde_json::from_slice(&bytes).ok()?;
            contents.guests.retain(|_, e| e.value.len() <= MAX_VALUE);
            (contents.v == VERSION).then_some(contents)
        };
        read().unwrap_or_default()
    }

    /// Writes a temporary file beside the store's and renames it over. A
    /// failure is logged once, and changes nothing else.
    fn write(&self, contents: &mut Contents, keep: &str) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let mut temporary = self.path.clone().into_os_string();
        temporary.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let temporary = PathBuf::from(temporary);
        let written = contents.encode(keep).and_then(|bytes| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &self.path)
        });
        if let Err(error) = written {
            let _ = fs::remove_file(&temporary);
            if !self.warned.swap(true, Ordering::Relaxed) {
                // The kind alone: an error's text may hold the path.
                crate::info!("guest store: not written: {}", error.kind());
            }
        }
    }
}

static STORE: RwLock<Option<Arc<GuestStore>>> = RwLock::new(None);

/// Sets the process's guest file, once, before the first join; `None` keeps
/// guests in memory only, as when it was never set.
pub fn set_guest_store(path: Option<PathBuf>) {
    *STORE.write().unwrap_or_else(PoisonError::into_inner) =
        path.map(|path| Arc::new(GuestStore::new(path)));
}

/// The process's store, when a path is set.
#[must_use]
pub fn guest_store() -> Option<Arc<GuestStore>> {
    STORE.read().unwrap_or_else(PoisonError::into_inner).clone()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use super::*;

    /// A tunnel's key of one conference, and `sha256sum` of it.
    const KEY: &str = "bitrix24\nacme.bitrix24.ru/abcd1234\n0";
    const HEX: &str = "8d9628f085352cb24fa5557ff41862fee3b472e1dd24797a5646981242ead844";

    /// A directory of one test's own, removed when dropped.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "olc-guests-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join("guests.json")
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn value(store: &GuestStore, key: &str) -> Option<String> {
        store.get(key).map(|v| v.to_string())
    }

    fn json(dir: &Dir) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(dir.file()).unwrap()).unwrap()
    }

    #[test]
    fn a_value_is_kept_between_stores_and_forgotten() {
        let dir = Dir::new();
        GuestStore::new(dir.file()).put(KEY, "h1");
        let again = GuestStore::new(dir.file());
        assert_eq!(value(&again, KEY).as_deref(), Some("h1"));
        assert_eq!(value(&again, "other"), None);
        again.forget(KEY);
        assert_eq!(value(&GuestStore::new(dir.file()), KEY), None);
    }

    /// The format the Go engine reads and writes too.
    #[test]
    fn the_file_is_version_1_and_names_no_key() {
        let dir = Dir::new();
        GuestStore::new(dir.file()).put_at(KEY, "h1", 1_000_000);
        assert_eq!(
            json(&dir),
            serde_json::json!({"v": 1, "guests": {HEX: {"value": "h1", "used": 1_000_000}}})
        );
        let text = std::fs::read_to_string(dir.file()).unwrap();
        for word in ["bitrix24", "acme", "abcd1234"] {
            assert!(!text.contains(word), "{word}");
        }
    }

    #[test]
    fn a_file_of_the_other_engine_is_read_with_fields_it_does_not_know() {
        let dir = Dir::new();
        std::fs::write(
            dir.file(),
            format!(r#"{{"v":1,"x":1,"guests":{{"{HEX}":{{"value":"h9","used":5,"y":"z"}}}}}}"#),
        )
        .unwrap();
        assert_eq!(
            value(&GuestStore::new(dir.file()), KEY).as_deref(),
            Some("h9")
        );
    }

    #[test]
    fn two_stores_of_one_file_are_merged() {
        let dir = Dir::new();
        let (a, b) = (GuestStore::new(dir.file()), GuestStore::new(dir.file()));
        a.put("a", "1");
        b.put("b", "2");
        a.put("c", "3");
        b.put("a", "4");
        for (key, want) in [("a", "4"), ("b", "2"), ("c", "3")] {
            assert_eq!(value(&a, key).as_deref(), Some(want), "{key}");
        }
    }

    #[test]
    fn a_broken_an_alien_or_a_big_file_is_started_afresh() {
        let big = format!(
            r#"{{"v":1,"guests":{{}},"pad":"{}"}}"#,
            "p".repeat(MAX_FILE)
        );
        for text in [
            "{nonsense".to_owned(),
            format!(r#"{{"v":2,"guests":{{"{HEX}":{{"value":"h","used":1}}}}}}"#),
            r#"{"v":1,"guests":[]}"#.to_owned(),
            big,
        ] {
            let dir = Dir::new();
            std::fs::write(dir.file(), &text).unwrap();
            let store = GuestStore::new(dir.file());
            assert_eq!(value(&store, KEY), None);
            store.put("k", "v");
            assert_eq!(value(&store, "k").as_deref(), Some("v"));
            assert_eq!(json(&dir)["guests"].as_object().unwrap().len(), 1);
        }
    }

    #[test]
    fn the_least_recently_used_goes_first() {
        let dir = Dir::new();
        let store = GuestStore::new(dir.file());
        for i in 0..MAX_ENTRIES {
            store.put_at(&format!("k{i}"), "v", 1000 + i as u64);
        }
        // Used again a day later: k1 is now the oldest.
        store.put_at("k0", "v", 200_000);
        store.put_at("new", "v", 200_001);
        assert_eq!(json(&dir)["guests"].as_object().unwrap().len(), MAX_ENTRIES);
        assert_eq!(value(&store, "k1"), None);
        for key in ["k0", "k2", "new"] {
            assert!(value(&store, key).is_some(), "{key}");
        }
    }

    #[test]
    fn a_value_and_the_file_are_bounded() {
        let dir = Dir::new();
        let store = GuestStore::new(dir.file());
        store.put("long", &"v".repeat(MAX_VALUE + 1));
        assert_eq!(value(&store, "long"), None);
        store.put("most", &"v".repeat(MAX_VALUE));
        assert_eq!(value(&store, "most").map(|v| v.len()), Some(MAX_VALUE));
        // Quotes take two bytes each in the file.
        for i in 0..MAX_ENTRIES {
            store.put_at(&format!("k{i}"), &"\"".repeat(MAX_VALUE), 1000 + i as u64);
        }
        assert!(std::fs::metadata(dir.file()).unwrap().len() <= MAX_FILE as u64);
        assert!(value(&store, &format!("k{}", MAX_ENTRIES - 1)).is_some());
    }

    #[test]
    fn a_mere_use_rewrites_the_file_once_a_day_at_most() {
        let dir = Dir::new();
        let store = GuestStore::new(dir.file());
        let used = || json(&dir)["guests"][HEX]["used"].as_u64().unwrap();
        store.put_at(KEY, "h", 1_000_000);
        store.put_at(KEY, "h", 1_000_000 + 86_399);
        assert_eq!(used(), 1_000_000);
        store.put_at(KEY, "h", 1_000_000 + 86_400);
        assert_eq!(used(), 1_086_400);
        // A change is written at once.
        store.put_at(KEY, "i", 1_086_401);
        assert_eq!(used(), 1_086_401);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_its_owners_alone_and_no_temporary_is_left() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new();
        std::fs::write(dir.file(), "{}").unwrap();
        std::fs::set_permissions(dir.file(), std::fs::Permissions::from_mode(0o644)).unwrap();
        GuestStore::new(dir.file()).put("k", "v");
        let mode = std::fs::metadata(dir.file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_write_is_logged_once_without_the_path_or_the_value() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = lines.clone();
        crate::log::set_sink(Some(Arc::new(move |l: &str| {
            sink.lock().unwrap().push(l.to_owned());
        })));
        let dir = Dir::new();
        let store = GuestStore::new(dir.0.join("no-such-dir").join("guests.json"));
        store.put("secret-room", "secret-hash");
        store.put("secret-room", "secret-hash");
        crate::log::set_sink(None);
        let said: Vec<String> = lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("guest store"))
            .cloned()
            .collect();
        assert_eq!(said.len(), 1, "{said:?}");
        for word in ["no-such-dir", "secret", "guests.json"] {
            assert!(!said[0].contains(word), "{}", said[0]);
        }
    }
}
