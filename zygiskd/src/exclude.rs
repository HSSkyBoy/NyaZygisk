// src/exclude.rs

//! Per-app module exclusion list, managed from the WebUI.
//!
//! The WebUI stores two keys in `config.prop`:
//! - `exclude_apps=<pkg>,<pkg>,...`: packages that must not load any Zygisk module.
//! - `exclude_unmount=0|1`: whether excluded apps also get their module mounts reverted
//!   (defaults to enabled when the key is absent).
//!
//! Only regular application uids can ever match, so system_server and the system uids
//! are never affected, whatever the file contains.

use log::{debug, warn};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

const DEFAULT_WORK_DIR: &str = "/data/system_de/nyazygisk";
pub const CONFIG_FILE_NAME: &str = "config.prop";
pub const PACKAGES_LIST_DIR: &str = "/data/system";
pub const PACKAGES_LIST_FILE_NAME: &str = "packages.list";
const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";

const PER_USER_RANGE: u32 = 100_000;
const AID_APP_START: u32 = 10_000;
const AID_APP_END: u32 = 19_999;

struct State {
    config_path: String,
    packages_list_path: String,
    loaded: bool,
    config_mtime: Option<SystemTime>,
    list_mtime: Option<SystemTime>,
    unmount: bool,
    packages: HashSet<String>,
    /// App ids (uid % PER_USER_RANGE) whose every package is in the exclusion list.
    app_ids: HashSet<u32>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            config_path: format!("{}/{}", DEFAULT_WORK_DIR, CONFIG_FILE_NAME),
            packages_list_path: PACKAGES_LIST_PATH.to_owned(),
            loaded: false,
            config_mtime: None,
            list_mtime: None,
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

fn mtime(path: &str) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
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

fn resolve_app_ids(packages: &HashSet<String>, packages_list_path: &str) -> HashSet<u32> {
    if packages.is_empty() {
        return HashSet::new();
    }
    match fs::read_to_string(packages_list_path) {
        Ok(text) => parse_packages_list(&text, packages),
        Err(e) => {
            warn!("exclude: cannot read {}: {}", packages_list_path, e);
            HashSet::new()
        }
    }
}

fn reload_unconditional(state: &mut State) -> bool {
    let config_mtime = mtime(&state.config_path);
    let list_mtime = mtime(&state.packages_list_path);
    let (packages, unmount) = match fs::read_to_string(&state.config_path) {
        Ok(text) => parse_config(&text),
        Err(_) => (HashSet::new(), true),
    };
    let app_ids = resolve_app_ids(&packages, &state.packages_list_path);
    let effective_changed = !state.loaded || state.app_ids != app_ids || state.unmount != unmount;
    state.app_ids = app_ids;
    state.packages = packages;
    state.unmount = unmount;
    state.config_mtime = config_mtime;
    state.list_mtime = list_mtime;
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

fn reload_if_mtime_changed(state: &mut State) -> bool {
    let config_mtime = mtime(&state.config_path);
    let list_mtime = mtime(&state.packages_list_path);
    if state.loaded && state.config_mtime == config_mtime && state.list_mtime == list_mtime {
        return false;
    }
    reload_unconditional(state)
}

/// Initializes the exclusion list path from the daemon's work directory and loads once.
pub fn init(work_dir: &str) {
    let trimmed = work_dir.trim_end_matches('/');
    let base = if trimmed.is_empty() {
        DEFAULT_WORK_DIR
    } else {
        trimmed
    };
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(State::default);
    state.config_path = format!("{}/{}", base, CONFIG_FILE_NAME);
    reload_unconditional(state);
}

/// Records whether `inotify` watches are currently active on both directories.
pub fn set_watcher_active(active: bool) {
    WATCHER_ACTIVE.store(active, Ordering::Release);
}

/// Unconditionally reloads `config.prop` and `packages.list` (used on `inotify` events so
/// sub-tick timestamp updates are never skipped). Returns `true` when the effective
/// excluded app-id set or unmount flag changed.
pub fn force_reload() -> bool {
    let mut guard = STATE.lock().unwrap();
    reload_unconditional(guard.get_or_insert_with(State::default))
}

/// Fallback mtime check used only when `inotify` is unavailable or re-arming a watch.
pub fn reload_if_changed() -> bool {
    let mut guard = STATE.lock().unwrap();
    reload_if_mtime_changed(guard.get_or_insert_with(State::default))
}

/// Returns `Some(unmount)` when `uid` belongs to an excluded user app.
pub fn lookup(uid: u32) -> Option<bool> {
    let app_id = uid % PER_USER_RANGE;
    if !(AID_APP_START..=AID_APP_END).contains(&app_id) {
        return None;
    }
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(State::default);
    if WATCHER_ACTIVE.load(Ordering::Acquire) {
        if !state.loaded {
            reload_unconditional(state);
        }
    } else {
        reload_if_mtime_changed(state);
    }
    state.app_ids.contains(&app_id).then_some(state.unmount)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_config_and_shared_uid_rules() {
        let (pkgs, unmount) =
            parse_config("anonymous_memory=1\nexclude_apps= com.foo.a , com.bar.b ,,\nexclude_unmount=0\n");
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
}
