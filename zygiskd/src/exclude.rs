#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

// src/exclude.rs

//! Per-app module exclusion list, managed from the WebUI.
//!
//! The WebUI stores two keys in `config.prop`:
//! - `exclude_apps=<pkg>,<pkg>,...`: packages that must not load any Zygisk module.
//! - `exclude_unmount=0|1`: whether excluded apps also get their module mounts reverted
//!   (defaults to enabled when the key is absent). For apps in `exclude_apps`, this overrides
//!   the root manager's default/DenyList unmount flag.
//!
//! Only regular application uids can ever match, so system_server and the system uids
//! are never affected, whatever the file contains.

use log::{debug, warn};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

pub const CONFIG_FILE_NAME: &str = "config.prop";
pub const PACKAGES_LIST_DIR: &str = "/data/system";
pub const PACKAGES_LIST_FILE_NAME: &str = "packages.list";
const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";

const PER_USER_RANGE: u32 = 100_000;
const AID_APP_START: u32 = 10_000;
const AID_APP_END: u32 = 19_999;

type FileStamp = (u64, u64, Option<SystemTime>, u64);

struct State {
    config_path: String,
    packages_list_path: String,
    loaded: bool,
    config_stamp: Option<FileStamp>,
    list_stamp: Option<FileStamp>,
    unmount: bool,
    packages: HashSet<String>,
    /// App ids (uid % PER_USER_RANGE) whose every package is in the exclusion list.
    app_ids: HashSet<u32>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            config_path: format!("{}/{}", crate::constants::DEFAULT_WORK_DIR, CONFIG_FILE_NAME),
            packages_list_path: PACKAGES_LIST_PATH.to_owned(),
            loaded: false,
            config_stamp: None,
            list_stamp: None,
            unmount: true,
            packages: HashSet::new(),
            app_ids: HashSet::new(),
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
/// True while `inotify` holds active watches on both `config.prop`'s directory and
/// `/data/system`, allowing `lookup()` to skip per-query `stat()` syscalls.
static WATCHER_ACTIVE: AtomicBool = AtomicBool::new(false);

fn file_stamp(path: &str) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino(), meta.modified().ok(), meta.len()))
}

fn parse_config(text: &str) -> (HashSet<String>, bool) {
    let mut packages = HashSet::new();
    let mut unmount = true;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("exclude_apps=") {
            packages = value
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect();
        } else if let Some(value) = line.strip_prefix("exclude_unmount=") {
            unmount = value.trim() != "0";
        }
    }
    (packages, unmount)
}

fn parse_packages_list(text: &str, packages: &HashSet<String>) -> HashSet<u32> {
    if packages.is_empty() {
        return HashSet::new();
    }

    // packages.list line: "<package> <uid> <debuggable> <dataDir> <seinfo> <gids>".
    // Packages sharing one uid are either all excluded or none is, so that excluding one
    // app can never silently strip modules from an unrelated one.
    let mut by_app_id: HashMap<u32, (usize, usize)> = HashMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(uid)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(uid) = uid.parse::<u32>() else {
            continue;
        };
        let app_id = uid % PER_USER_RANGE;
        if !(AID_APP_START..=AID_APP_END).contains(&app_id) {
            continue;
        }
        let entry = by_app_id.entry(app_id).or_insert((0, 0));
        entry.0 += 1;
        if packages.contains(name) {
            entry.1 += 1;
        }
    }
    by_app_id
        .into_iter()
        .filter(|(_, (total, excluded))| *excluded > 0 && total == excluded)
        .map(|(app_id, _)| app_id)
        .collect()
}

/// Resolves excluded app IDs from `packages.list`.
/// Returns `None` on transient non-`NotFound` read errors so the caller preserves cached `app_ids`.
fn resolve_app_ids(packages: &HashSet<String>, packages_list_path: &str) -> Option<HashSet<u32>> {
    if packages.is_empty() {
        return Some(HashSet::new());
    }
    match fs::read_to_string(packages_list_path) {
        Ok(text) => Some(parse_packages_list(&text, packages)),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(HashSet::new()),
        Err(e) => {
            warn!(
                "exclude: cannot read {}: {}; preserving cached app ids",
                packages_list_path, e
            );
            None
        }
    }
}

fn reload_unconditional(state: &mut State) -> bool {
    let config_stamp = file_stamp(&state.config_path);
    let list_stamp = file_stamp(&state.packages_list_path);

    let (packages, unmount, config_read_ok) = match fs::read_to_string(&state.config_path) {
        Ok(text) => {
            let (pkgs, um) = parse_config(&text);
            (pkgs, um, true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (HashSet::new(), true, true),
        Err(e) => {
            warn!(
                "exclude: cannot read {}: {}; preserving cached config",
                state.config_path, e
            );
            (state.packages.clone(), state.unmount, false)
        }
    };

    let (app_ids, list_read_ok) = match resolve_app_ids(&packages, &state.packages_list_path) {
        Some(ids) => (ids, true),
        None => (state.app_ids.clone(), false),
    };

    let effective_changed = !state.loaded || state.app_ids != app_ids || state.unmount != unmount;
    state.app_ids = app_ids;
    state.packages = packages;
    state.unmount = unmount;
    state.config_stamp = if config_read_ok { config_stamp } else { None };
    state.list_stamp = if list_read_ok { list_stamp } else { None };
    state.loaded = true;
    debug!(
        "exclude: {} package(s), {} app id(s), unmount={} (changed={})",
        state.packages.len(),
        state.app_ids.len(),
        state.unmount,
        effective_changed
    );
    effective_changed
}

fn reload_if_stamp_changed(state: &mut State) -> bool {
    let config_stamp = file_stamp(&state.config_path);
    let list_stamp = file_stamp(&state.packages_list_path);
    if state.loaded && state.config_stamp == config_stamp && state.list_stamp == list_stamp {
        return false;
    }
    reload_unconditional(state)
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(State::default);
    f(state)
}

/// Initializes the exclusion list path from the daemon's work directory and loads once.
pub fn init(work_dir: &str) {
    let trimmed = work_dir.trim_end_matches('/');
    let base = if trimmed.is_empty() {
        crate::constants::DEFAULT_WORK_DIR
    } else {
        trimmed
    };
    with_state(|state| {
        state.config_path = format!("{}/{}", base, CONFIG_FILE_NAME);
        let _ = reload_unconditional(state);
    });
}

/// Records whether `inotify` watches are currently active on both directories.
pub fn set_watcher_active(active: bool) {
    WATCHER_ACTIVE.store(active, Ordering::Release);
}

/// Unconditionally reloads `config.prop` and `packages.list` (used on `inotify` events so
/// sub-tick timestamp updates are never skipped). Returns `true` when the effective
/// excluded app-id set or unmount flag changed.
pub fn force_reload() -> bool {
    with_state(reload_unconditional)
}

/// Fallback stamp check used only when `inotify` is unavailable or re-arming a watch.
pub fn reload_if_changed() -> bool {
    with_state(reload_if_stamp_changed)
}

/// Returns `Some(unmount)` when `uid` belongs to an excluded user app.
pub fn lookup(uid: u32) -> Option<bool> {
    let app_id = uid % PER_USER_RANGE;
    if !(AID_APP_START..=AID_APP_END).contains(&app_id) {
        return None;
    }
    with_state(|state| {
        if WATCHER_ACTIVE.load(Ordering::Acquire) {
            if !state.loaded {
                let _ = reload_unconditional(state);
            }
        } else {
            let _ = reload_if_stamp_changed(state);
        }
        state.app_ids.contains(&app_id).then_some(state.unmount)
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn parses_config_and_shared_uid_rules() {
        let (pkgs, unmount) = parse_config(
            "anonymous_memory=1\nexclude_apps= com.foo.a , com.bar.b ,,\nexclude_unmount=0\n",
        );
        assert!(!unmount);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.contains("com.foo.a"));
        assert!(pkgs.contains("com.bar.b"));

        let list = "\
com.foo.a 10123 0 /data/user/0/com.foo.a default:targetSdkVersion=35 none
com.bar.b 10200 0 /data/user/0/com.bar.b default:targetSdkVersion=35 none
com.bar.shared_peer 10200 0 /data/user/0/com.bar.shared_peer default:targetSdkVersion=35 none
android.system 1000 0 /data/system platform:privapp none
";
        let app_ids = parse_packages_list(list, &pkgs);
        // 10123's sole package is excluded; 10200 shares UID with an unexcluded peer.
        assert!(app_ids.contains(&10123));
        assert!(!app_ids.contains(&10200));
    }

    #[test]
    fn stamp_detects_len_change_and_preserves_cache_on_non_not_found_errors() {
        let dir = std::env::temp_dir().join(format!(
            "nyazygisk_exclude_stamp_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg = dir.join("config.prop");
        let list = dir.join("packages.list");
        let unreadable_dir = dir.join("is_a_directory");
        fs::create_dir_all(&unreadable_dir).unwrap();

        fs::write(&cfg, "exclude_apps=com.foo.a\nexclude_unmount=0\n").unwrap();
        fs::write(
            &list,
            "com.foo.a 10123 0 /data/user/0/com.foo.a default none\n\
             com.foo.b 10124 0 /data/user/0/com.foo.b default none\n",
        )
        .unwrap();

        let mut state = State {
            config_path: cfg.to_string_lossy().into_owned(),
            packages_list_path: list.to_string_lossy().into_owned(),
            ..State::default()
        };

        assert!(reload_unconditional(&mut state));
        assert_eq!(state.app_ids, HashSet::from([10123]));
        assert!(!state.unmount);

        // Unchanged stamp is a no-op.
        assert!(!reload_if_stamp_changed(&mut state));

        // Same-tick edit with different length is detected by `(mtime, len)`.
        fs::write(&cfg, "exclude_apps=com.foo.a,com.foo.b\nexclude_unmount=0\n").unwrap();
        assert!(reload_if_stamp_changed(&mut state));
        assert_eq!(state.app_ids, HashSet::from([10123, 10124]));

        // Transient non-NotFound error on config.prop (EISDIR) preserves cached state.
        state.config_path = unreadable_dir.to_string_lossy().into_owned();
        assert!(!reload_unconditional(&mut state));
        assert_eq!(state.packages.len(), 2);
        assert_eq!(state.app_ids, HashSet::from([10123, 10124]));
        assert!(!state.unmount);

        // Transient non-NotFound error on packages.list (EISDIR) preserves cached app_ids.
        state.config_path = cfg.to_string_lossy().into_owned();
        state.packages_list_path = unreadable_dir.to_string_lossy().into_owned();
        assert!(!reload_unconditional(&mut state));
        assert_eq!(state.app_ids, HashSet::from([10123, 10124]));

        // Genuine NotFound on config.prop clears cached exclusions and resets unmount=true.
        state.config_path = dir.join("missing.prop").to_string_lossy().into_owned();
        state.packages_list_path = list.to_string_lossy().into_owned();
        assert!(reload_unconditional(&mut state));
        assert!(state.packages.is_empty());
        assert!(state.app_ids.is_empty());
        assert!(state.unmount);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stamp_detects_same_length_atomic_rename_and_retries_after_transient_list_error() {
        let dir = std::env::temp_dir().join(format!(
            "nyazygisk_exclude_atomic_rename_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg = dir.join("config.prop");
        let cfg_tmp = dir.join("config.prop.tmp");
        let list = dir.join("packages.list");
        let unreadable_dir = dir.join("unreadable_list_dir");
        fs::create_dir_all(&unreadable_dir).unwrap();

        fs::write(&cfg, "exclude_apps=com.foo.a\nexclude_unmount=0\n").unwrap();
        fs::write(
            &list,
            "com.foo.a 10123 0 /data/user/0/com.foo.a default none\n\
             com.foo.b 10124 0 /data/user/0/com.foo.b default none\n",
        )
        .unwrap();

        let mut state = State {
            config_path: cfg.to_string_lossy().into_owned(),
            packages_list_path: list.to_string_lossy().into_owned(),
            ..State::default()
        };

        assert!(reload_unconditional(&mut state));
        assert_eq!(state.app_ids, HashSet::from([10123]));
        assert!(!state.unmount);

        // Same-length atomic rename (toggling exclude_unmount=0 -> 1) changes inode
        // even if mtime falls in the same filesystem tick.
        fs::write(&cfg_tmp, "exclude_apps=com.foo.a\nexclude_unmount=1\n").unwrap();
        fs::rename(&cfg_tmp, &cfg).unwrap();
        assert!(reload_if_stamp_changed(&mut state));
        assert!(state.unmount);

        // Update config.prop to add com.foo.b while packages.list hits a transient error:
        // config_stamp updates, list_stamp is cleared so fallback polling retries once
        // packages.list becomes readable again (even with its unchanged original stamp).
        fs::write(&cfg, "exclude_apps=com.foo.a,com.foo.b\nexclude_unmount=1\n").unwrap();
        state.packages_list_path = unreadable_dir.to_string_lossy().into_owned();
        assert!(!reload_if_stamp_changed(&mut state));
        assert!(state.config_stamp.is_some());
        assert!(state.list_stamp.is_none());
        assert_eq!(state.app_ids, HashSet::from([10123]));

        // packages.list recovers with its original untouched file stamp.
        state.packages_list_path = list.to_string_lossy().into_owned();
        assert!(reload_if_stamp_changed(&mut state));
        assert_eq!(state.app_ids, HashSet::from([10123, 10124]));
        assert!(state.list_stamp.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
