#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

// src/root_impl/apatch.rs

//! Detection and interaction logic for the APatch root solution.

use crate::constants::MIN_APATCH_VERSION;
use log::{debug, warn};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

pub const APATCH_CONFIG_DIR: &str = "/data/adb/ap";
pub const APATCH_CONFIG_FILE_NAME: &str = "package_config";

const CONFIG_FILE: &str = "/data/adb/ap/package_config";
const APD_FALLBACK_BIN: &str = "/data/adb/apd";
const PER_USER_RANGE: u32 = 100_000;

/// Represents the detected version status of APatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Supported,
    TooOld,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedConfig {
    granted_uids: HashSet<i32>,
    excluded_uids: HashSet<i32>,
}

#[derive(Default)]
struct ApatchState {
    loaded: bool,
    stamp: Option<FileStamp>,
    config: ParsedConfig,
}

/// True while `inotify` holds an active watch on `/data/adb/ap`.
static WATCHER_ACTIVE: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<Option<ApatchState>> = Mutex::new(None);

fn file_stamp(path: &str) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    Some(FileStamp {
        mtime: meta.modified().ok(),
        len: meta.len(),
    })
}

fn query_apd_version(bin: &str) -> Option<i32> {
    let output = Command::new(bin)
        .arg("-V")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let version_str = String::from_utf8(output.stdout).ok()?;
    version_str.split_whitespace().nth(1)?.parse::<i32>().ok()
}

fn has_apatch_env() -> bool {
    env::var_os("APATCH").is_some_and(|v| !v.is_empty())
}

fn detect_version_with<F>(apatch_env_active: bool, mut query: F) -> Option<Version>
where
    F: FnMut(&str) -> Option<i32>,
{
    let version = query("apd").or_else(|| {
        if apatch_env_active {
            query(APD_FALLBACK_BIN)
        } else {
            None
        }
    })?;
    if version >= MIN_APATCH_VERSION {
        Some(Version::Supported)
    } else {
        Some(Version::TooOld)
    }
}

/// Detects if APatch is installed and if its version is supported.
pub fn detect_version() -> Option<Version> {
    detect_version_with(has_apatch_env(), query_apd_version)
}

/// Parses APatch `package_config` CSV (`pkg,exclude,allow,uid,to_uid,sctx`).
fn parse_package_config(content: &str) -> ParsedConfig {
    let mut parsed = ParsedConfig::default();
    let mut saw_first_data_or_header = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').collect();
        if !saw_first_data_or_header {
            saw_first_data_or_header = true;
            if parts.first().copied() == Some("pkg")
                && parts.get(1).copied() == Some("exclude")
                && parts.get(2).copied() == Some("allow")
            {
                continue;
            }
        }
        if parts.len() < 6 {
            warn!(
                "APatch package_config: skipping malformed row {} (expected >= 6 columns): {:?}",
                idx + 1,
                trimmed
            );
            continue;
        }
        let exclude = parts.get(1).and_then(|v| v.trim().parse::<u8>().ok());
        let allow = parts.get(2).and_then(|v| v.trim().parse::<u8>().ok());
        let uid = parts.get(3).and_then(|v| v.trim().parse::<i32>().ok());
        match (exclude, allow, uid) {
            (Some(ex @ (0 | 1)), Some(al @ (0 | 1)), Some(u)) if u >= 0 => {
                if al == 1 {
                    parsed.granted_uids.insert(u);
                }
                if ex == 1 {
                    parsed.excluded_uids.insert(u);
                }
            }
            _ => {
                warn!(
                    "APatch package_config: skipping malformed row {}: {:?}",
                    idx + 1,
                    trimmed
                );
            }
        }
    }

    parsed
}

fn reload_locked(state: &mut ApatchState, force: bool) -> bool {
    let stamp = file_stamp(CONFIG_FILE);
    if !force && state.loaded && state.stamp == stamp {
        return false;
    }

    let parsed = match fs::read_to_string(CONFIG_FILE) {
        Ok(content) => parse_package_config(&content),
        Err(e) if e.kind() == ErrorKind::NotFound => ParsedConfig::default(),
        Err(e) => {
            debug!("Could not read APatch config file: {}", e);
            return false;
        }
    };

    let changed = !state.loaded || state.config != parsed;
    state.loaded = true;
    state.stamp = stamp;
    state.config = parsed;
    changed
}

fn with_state<R>(f: impl FnOnce(&mut ApatchState) -> R) -> R {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(ApatchState::default);
    f(state)
}

pub(crate) fn init() {
    with_state(|state| {
        let _ = reload_locked(state, true);
    });
}

pub(crate) fn is_cacheable() -> bool {
    WATCHER_ACTIVE.load(Ordering::Acquire)
}

pub(crate) fn set_watcher_active(active: bool) {
    WATCHER_ACTIVE.store(active, Ordering::Release);
}

pub(crate) fn reload_if_changed() -> bool {
    with_state(|state| reload_locked(state, false))
}

pub(crate) fn force_reload() -> bool {
    with_state(|state| reload_locked(state, true))
}

/// Checks if a UID is configured to have root access in APatch.
#[allow(dead_code)]
pub fn uid_granted_root(uid: i32) -> bool {
    with_state(|state| {
        if !state.loaded || !WATCHER_ACTIVE.load(Ordering::Acquire) {
            let _ = reload_locked(state, false);
        }
        state.config.granted_uids.contains(&uid)
    })
}

/// Checks if a UID is on the denylist in APatch.
#[allow(dead_code)]
pub fn uid_should_umount(uid: i32) -> bool {
    with_state(|state| {
        if !state.loaded || !WATCHER_ACTIVE.load(Ordering::Acquire) {
            let _ = reload_locked(state, false);
        }
        state.config.excluded_uids.contains(&uid)
    })
}

/// Queries `(is_manager, granted_root, should_umount)` atomically under one `STATE` lock.
pub fn query_uid_policy(uid: i32) -> (bool, bool, bool) {
    let is_manager = uid_is_manager(uid);
    let (granted_root, should_umount) = with_state(|state| {
        if !state.loaded || !WATCHER_ACTIVE.load(Ordering::Acquire) {
            let _ = reload_locked(state, false);
        }
        (
            state.config.granted_uids.contains(&uid),
            state.config.excluded_uids.contains(&uid),
        )
    });
    (is_manager, granted_root, should_umount)
}

/// Checks if a UID belongs to the APatch manager app (multi-user app_id match).
pub fn uid_is_manager(uid: i32) -> bool {
    let Ok(target_uid) = u32::try_from(uid) else {
        return false;
    };
    let target_app_id = target_uid % PER_USER_RANGE;
    for path in ["/data/user_de/0/me.bmax.apatch", "/data/data/me.bmax.apatch"] {
        if let Ok(s) = rustix::fs::stat(path) {
            return (s.st_uid % PER_USER_RANGE) == target_app_id;
        }
    }
    false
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
    fn parses_apatch_package_config_and_skips_malformed_or_comment_rows() {
        let sample = "\
# comment line

pkg,exclude,allow,uid,to_uid,sctx
com.example.root,0,1,10100,0,u:r:magisk:s0
com.example.excluded,1,0,10101,0,u:r:untrusted_app:s0
com.example.both,1,1,10102,0,u:r:magisk:s0
com.example.none,0,0,10103,0,u:r:untrusted_app:s0
short,0,1
com.example.bad_flag,2,1,10104,0,u:r:magisk:s0
com.example.bad_uid,0,1,not_a_uid,0,u:r:magisk:s0
com.example.neg_uid,0,1,-5,0,u:r:magisk:s0
";
        let parsed = parse_package_config(sample);
        assert_eq!(parsed.granted_uids, HashSet::from([10100, 10102]));
        assert_eq!(parsed.excluded_uids, HashSet::from([10101, 10102]));
    }

    #[test]
    fn skips_hardcoded_apd_fallback_without_apatch_env() {
        let mut queried = Vec::new();
        let res = detect_version_with(false, |bin| {
            queried.push(bin.to_string());
            (bin == APD_FALLBACK_BIN).then_some(MIN_APATCH_VERSION)
        });
        assert_eq!(res, None);
        assert_eq!(queried, vec!["apd"]);
    }

    #[test]
    fn uses_hardcoded_apd_fallback_when_apatch_env_is_set() {
        let mut queried = Vec::new();
        let supported = detect_version_with(true, |bin| {
            queried.push(bin.to_string());
            (bin == APD_FALLBACK_BIN).then_some(MIN_APATCH_VERSION)
        });
        assert_eq!(supported, Some(Version::Supported));
        assert_eq!(queried, vec!["apd", APD_FALLBACK_BIN]);

        let too_old = detect_version_with(true, |bin| {
            (bin == APD_FALLBACK_BIN).then_some(MIN_APATCH_VERSION - 1)
        });
        assert_eq!(too_old, Some(Version::TooOld));
    }

    #[test]
    fn prefers_path_apd_without_probing_fallback() {
        let mut queried = Vec::new();
        let res = detect_version_with(true, |bin| {
            queried.push(bin.to_string());
            (bin == "apd").then_some(MIN_APATCH_VERSION)
        });
        assert_eq!(res, Some(Version::Supported));
        assert_eq!(queried, vec!["apd"]);
    }
}
