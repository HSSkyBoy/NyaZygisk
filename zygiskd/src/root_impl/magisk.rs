// src/root_impl/magisk.rs

//! Detection and interaction logic for the Magisk root solution.

use crate::constants::MIN_MAGISK_VERSION;
use log::{debug, info, warn};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;
use std::{env, fs};

const MAGISK_OFFICIAL_PKG: &str = "com.topjohnwu.magisk";
const MAGISK_THIRD_PARTIES: &[(&str, &str)] = &[
    ("alpha", "io.github.vvb2060.magisk"),
    ("kitsune", "io.github.huskydg.magisk"),
];
const ALL_KNOWN_MANAGER_PKGS: &[&str] = &[
    MAGISK_OFFICIAL_PKG,
    "io.github.vvb2060.magisk",
    "io.github.huskydg.magisk",
];

pub const MAGISK_DB_DIR: &str = "/data/adb";
pub const MAGISK_DB_FILE_NAME: &str = "magisk.db";
pub const MAGISK_DB_WAL_FILE_NAME: &str = "magisk.db-wal";
pub const MAGISK_DB_JOURNAL_FILE_NAME: &str = "magisk.db-journal";

const MAGISK_DB_PATH: &str = "/data/adb/magisk.db";
const MAGISK_DB_WAL_PATH: &str = "/data/adb/magisk.db-wal";
const MAGISK_DB_JOURNAL_PATH: &str = "/data/adb/magisk.db-journal";
const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";
const PER_USER_RANGE: u32 = 100_000;

/// Represents the detected version status of Magisk.
pub enum Version {
    Supported,
    TooOld,
}

/// Lazily detected package name of the installed Magisk variant.
static MAGISK_VARIANT_PKG: OnceLock<&'static str> = OnceLock::new();
/// Lazily resolved path to the `magisk` CLI binary.
static MAGISK_BIN: OnceLock<String> = OnceLock::new();
/// True while `inotify` holds active watches on both `/data/adb` and `/data/system`.
static WATCHER_ACTIVE: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
}

type DbStamp = (Option<FileStamp>, Option<FileStamp>, Option<FileStamp>);

#[derive(Default)]
struct MagiskState {
    db_loaded: bool,
    db_stamp: DbStamp,
    requester_pkg: Option<String>,
    granted_uids: HashSet<i32>,
    denylist_pkgs: HashSet<String>,
    pkg_loaded: bool,
    pkg_stamp: Option<FileStamp>,
    pkgs_by_app_id: HashMap<u32, Vec<String>>,
    uid_by_pkg: HashMap<String, u32>,
}

static STATE: Mutex<Option<MagiskState>> = Mutex::new(None);

fn file_stamp(path: &str) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    Some(FileStamp {
        mtime: meta.modified().ok(),
        len: meta.len(),
    })
}

fn current_db_stamp() -> DbStamp {
    (
        file_stamp(MAGISK_DB_PATH),
        file_stamp(MAGISK_DB_WAL_PATH),
        file_stamp(MAGISK_DB_JOURNAL_PATH),
    )
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn magisk_bin() -> &'static str {
    MAGISK_BIN.get_or_init(|| {
        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                let candidate = dir.join("magisk");
                if is_executable(&candidate) {
                    if let Some(s) = candidate.to_str() {
                        return s.to_owned();
                    }
                }
            }
        }
        for fallback in ["/sbin/magisk", "/system/bin/magisk", "/debug_ramdisk/magisk"] {
            if is_executable(Path::new(fallback)) {
                return fallback.to_owned();
            }
        }
        "magisk".to_owned()
    })
}

/// Executes a command and returns its stdout only when the process exits with status 0.
fn run_command(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?
        .wait_with_output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn run_magisk(args: &[&str]) -> Option<String> {
    run_command(magisk_bin(), args)
}

/// Detects the installed Magisk variant (Official, Alpha, Kitsune, etc.).
fn detect_variant() -> &'static str {
    if let Some(version_str) = run_magisk(&["-v"]) {
        let lower = version_str.to_ascii_lowercase();
        for (keyword, pkg_name) in MAGISK_THIRD_PARTIES {
            if lower.contains(keyword) {
                info!("Detected Magisk variant: {}", keyword);
                return pkg_name;
            }
        }
    }
    info!("Detected official Magisk variant.");
    MAGISK_OFFICIAL_PKG
}

/// Detects if Magisk is installed and if its version is supported.
pub fn detect_version() -> Option<Version> {
    let version_str = run_magisk(&["-V"])?;
    let version = version_str.trim().parse::<i32>().ok()?;

    // As a side effect of successful version detection, cache the variant.
    MAGISK_VARIANT_PKG.get_or_init(detect_variant);

    if version >= MIN_MAGISK_VERSION {
        Some(Version::Supported)
    } else {
        Some(Version::TooOld)
    }
}

fn parse_sqlite_snapshot(
    requester_out: &str,
    policies_out: &str,
    denylist_out: Option<&str>,
) -> (Option<String>, HashSet<i32>, HashSet<String>) {
    let requester_pkg = requester_out
        .lines()
        .find_map(|line| line.trim().strip_prefix("value="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let granted_uids = policies_out
        .lines()
        .filter_map(|line| line.trim().strip_prefix("uid="))
        .filter_map(|s| s.trim().parse::<i32>().ok())
        .collect();

    let denylist_pkgs = denylist_out
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("package_name="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    (requester_pkg, granted_uids, denylist_pkgs)
}

fn parse_packages_list(text: &str) -> (HashMap<u32, Vec<String>>, HashMap<String, u32>) {
    let mut pkgs_by_app_id: HashMap<u32, Vec<String>> = HashMap::new();
    let mut uid_by_pkg: HashMap<String, u32> = HashMap::new();

    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(uid_str)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        let app_id = uid % PER_USER_RANGE;
        let list = pkgs_by_app_id.entry(app_id).or_default();
        if !list.iter().any(|existing| existing == name) {
            list.push(name.to_owned());
        }
        uid_by_pkg
            .entry(name.to_owned())
            .and_modify(|cur| {
                if uid < *cur {
                    *cur = uid;
                }
            })
            .or_insert(uid);
    }

    (pkgs_by_app_id, uid_by_pkg)
}

fn reload_db_unconditional(state: &mut MagiskState) -> bool {
    let stamp = current_db_stamp();
    let requester_out =
        run_magisk(&["--sqlite", "SELECT value FROM strings WHERE key=\"requester\" LIMIT 1"]);
    let policies_out = run_magisk(&["--sqlite", "SELECT uid FROM policies WHERE policy=2"]);

    let (Some(requester_out), Some(policies_out)) = (requester_out, policies_out) else {
        warn!("magisk: failed to query magisk.db via `magisk --sqlite`; keeping previous state");
        return false;
    };

    // Keep `denylist` independent so forks without a `denylist` table still load
    // `requester` and `policies` cleanly.
    let denylist_out = run_magisk(&["--sqlite", "SELECT package_name FROM denylist"]);
    let (requester_pkg, granted_uids, denylist_pkgs) =
        parse_sqlite_snapshot(&requester_out, &policies_out, denylist_out.as_deref());

    let changed = !state.db_loaded
        || state.requester_pkg != requester_pkg
        || state.granted_uids != granted_uids
        || state.denylist_pkgs != denylist_pkgs;

    state.requester_pkg = requester_pkg;
    state.granted_uids = granted_uids;
    state.denylist_pkgs = denylist_pkgs;
    state.db_stamp = stamp;
    state.db_loaded = true;
    debug!(
        "magisk: db loaded (requester={:?}, root_uids={}, denylist={}, changed={})",
        state.requester_pkg,
        state.granted_uids.len(),
        state.denylist_pkgs.len(),
        changed
    );
    changed
}

fn reload_packages_unconditional(state: &mut MagiskState) -> bool {
    let stamp = file_stamp(PACKAGES_LIST_PATH);
    let Ok(text) = fs::read_to_string(PACKAGES_LIST_PATH) else {
        return false;
    };
    let (pkgs_by_app_id, uid_by_pkg) = parse_packages_list(&text);
    let changed = !state.pkg_loaded
        || state.pkgs_by_app_id != pkgs_by_app_id
        || state.uid_by_pkg != uid_by_pkg;
    state.pkgs_by_app_id = pkgs_by_app_id;
    state.uid_by_pkg = uid_by_pkg;
    state.pkg_stamp = stamp;
    state.pkg_loaded = true;
    changed
}

fn ensure_fresh(state: &mut MagiskState) {
    if WATCHER_ACTIVE.load(Ordering::Acquire) {
        if !state.db_loaded {
            reload_db_unconditional(state);
        }
        if !state.pkg_loaded {
            reload_packages_unconditional(state);
        }
    } else {
        if !state.db_loaded || state.db_stamp != current_db_stamp() {
            reload_db_unconditional(state);
        }
        if !state.pkg_loaded || state.pkg_stamp != file_stamp(PACKAGES_LIST_PATH) {
            reload_packages_unconditional(state);
        }
    }
}

/// Preloads Magisk policy/denylist state once at daemon startup so early boot bursts
/// do not spawn `magisk --sqlite` per specializing app.
pub fn init() {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(MagiskState::default);
    reload_packages_unconditional(state);
    reload_db_unconditional(state);
}

/// Records whether `inotify` watches are active on `/data/adb` and `/data/system`.
pub fn set_watcher_active(active: bool) {
    WATCHER_ACTIVE.store(active, Ordering::Release);
}

/// Unconditionally reloads `magisk.db` and (optionally) `packages.list` on `inotify` events.
/// Returns `true` when cached `ProcessFlags` in shared memory may have changed.
pub fn force_reload(db_changed: bool, packages_changed: bool) -> bool {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(MagiskState::default);
    let mut changed = false;
    if db_changed || !state.db_loaded {
        changed |= reload_db_unconditional(state);
    }
    if packages_changed || !state.pkg_loaded {
        let pkg_changed = reload_packages_unconditional(state);
        if pkg_changed && (!state.denylist_pkgs.is_empty() || state.requester_pkg.is_some()) {
            changed = true;
        }
    }
    changed
}

/// Fallback mtime/size check used when `inotify` is unavailable or unarmed.
pub fn reload_if_changed() -> bool {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(MagiskState::default);
    let mut changed = false;
    if !state.db_loaded || state.db_stamp != current_db_stamp() {
        changed |= reload_db_unconditional(state);
    }
    if !state.pkg_loaded || state.pkg_stamp != file_stamp(PACKAGES_LIST_PATH) {
        let pkg_changed = reload_packages_unconditional(state);
        if pkg_changed && (!state.denylist_pkgs.is_empty() || state.requester_pkg.is_some()) {
            changed = true;
        }
    }
    changed
}

/// Returns `true` once `magisk.db` has been read cleanly at least once, guarding shared
/// memory against caching incomplete flags during a transient early-boot `magiskd` failure.
pub fn is_cacheable() -> bool {
    let guard = STATE.lock().unwrap();
    guard.as_ref().is_some_and(|s| s.db_loaded)
}

fn resolve_installed_pkg_uid(pkg: &str, state: &MagiskState) -> Option<u32> {
    if let Ok(meta) = fs::metadata(format!("/data/user_de/0/{}", pkg)) {
        return Some(meta.uid());
    }
    // Older FDE (non-FBE) devices and early boot paths may only populate `/data/data/<pkg>`
    // or `/data/system/packages.list`.
    if let Ok(meta) = fs::metadata(format!("/data/data/{}", pkg)) {
        return Some(meta.uid());
    }
    state.uid_by_pkg.get(pkg).copied()
}

fn uid_is_manager_with_state(uid: i32, state: &MagiskState) -> bool {
    let Ok(target_uid) = u32::try_from(uid) else {
        return false;
    };
    let target_app_id = target_uid % PER_USER_RANGE;

    // 1. Prefer the `requester` package recorded in `magisk.db` when that package is still installed.
    if let Some(requester) = state.requester_pkg.as_deref() {
        if let Some(mgr_uid) = resolve_installed_pkg_uid(requester, state) {
            return (mgr_uid % PER_USER_RANGE) == target_app_id;
        }
    }

    // 2. Check the detected variant's default package name when installed.
    if let Some(&variant_pkg) = MAGISK_VARIANT_PKG.get() {
        if let Some(mgr_uid) = resolve_installed_pkg_uid(variant_pkg, state) {
            return (mgr_uid % PER_USER_RANGE) == target_app_id;
        }
    }

    // 3. Fallback across all known Magisk manager package names (covers forks like Kitsune
    //    that omit variant keywords from `magisk -v` before `requester` is populated).
    for &pkg in ALL_KNOWN_MANAGER_PKGS {
        if let Some(mgr_uid) = resolve_installed_pkg_uid(pkg, state) {
            if (mgr_uid % PER_USER_RANGE) == target_app_id {
                return true;
            }
        }
    }

    debug!("Could not determine Magisk manager UID.");
    false
}

/// Checks if a UID has been granted root by querying the cached Magisk policy table.
pub fn uid_granted_root(uid: i32) -> bool {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(MagiskState::default);
    ensure_fresh(state);
    state.granted_uids.contains(&uid)
}

/// Checks if a UID is on the denylist using cached `packages.list` and `magisk.db` tables
/// (avoiding per-app `/system/bin/pm` Java VM spawns that stall or fail on older Android).
pub fn uid_should_umount(uid: i32) -> bool {
    let Ok(target_uid) = u32::try_from(uid) else {
        return false;
    };
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(MagiskState::default);
    ensure_fresh(state);
    if state.denylist_pkgs.is_empty() {
        return false;
    }
    let app_id = target_uid % PER_USER_RANGE;
    state
        .pkgs_by_app_id
        .get(&app_id)
        .is_some_and(|pkgs| pkgs.iter().any(|pkg| state.denylist_pkgs.contains(pkg)))
}

/// Checks if a UID belongs to the Magisk manager app.
pub fn uid_is_manager(uid: i32) -> bool {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(MagiskState::default);
    ensure_fresh(state);
    uid_is_manager_with_state(uid, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sqlite_and_packages_list_without_pm() {
        let (req, policies, deny) = parse_sqlite_snapshot(
            "value=com.repackaged.stub\n",
            "uid=10155\nuid=2000\n",
            Some("package_name=com.target.bank\npackage_name=com.peer.one\n"),
        );
        assert_eq!(req.as_deref(), Some("com.repackaged.stub"));
        assert!(policies.contains(&10155));
        assert!(policies.contains(&2000));
        assert!(deny.contains("com.target.bank"));

        let pkg_list = "\
com.topjohnwu.magisk 10100 0 /data/user/0/com.topjohnwu.magisk default none
com.target.bank 10210 0 /data/user/0/com.target.bank default none
com.peer.other 10220 0 /data/user/0/com.peer.other default none
com.peer.one 10220 0 /data/user/0/com.peer.one default none
";
        let (pkgs_by_app_id, uid_by_pkg) = parse_packages_list(pkg_list);
        let state = MagiskState {
            db_loaded: true,
            requester_pkg: req, // stale uninstalled stub -> falls back to installed official pkg
            granted_uids: policies,
            denylist_pkgs: deny,
            pkg_loaded: true,
            pkgs_by_app_id,
            uid_by_pkg,
            ..MagiskState::default()
        };

        // Stale requester falls back to installed com.topjohnwu.magisk in packages.list,
        // matching across Android multi-user profiles via `uid % 100_000`.
        assert!(uid_is_manager_with_state(10100, &state));
        assert!(uid_is_manager_with_state(110100, &state));
        assert!(!uid_is_manager_with_state(10210, &state));

        // Shared UID 10220 matches denylist via com.peer.one; secondary user 1010210 also matches app_id 10210.
        assert!(
            state
                .pkgs_by_app_id
                .get(&(1010210 % PER_USER_RANGE))
                .unwrap()
                .iter()
                .any(|p| state.denylist_pkgs.contains(p))
        );
        assert!(
            state
                .pkgs_by_app_id
                .get(&10220)
                .unwrap()
                .iter()
                .any(|p| state.denylist_pkgs.contains(p))
        );
    }
}
