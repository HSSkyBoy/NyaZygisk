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
use std::time::{SystemTime, UNIX_EPOCH};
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
/// Cached Headless System User Mode flag (`ro.fw.mu.headless_system_user`).
static IS_HSUM: OnceLock<bool> = OnceLock::new();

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
    /// Granted root policies: `uid -> until` (`0` = permanent, `> 0` = Unix epoch seconds).
    granted_policies: HashMap<i32, u64>,
    /// Magisk `settings.multiuser_mode` (`0` Owner Only, `1` Owner Managed, `2` User Independent).
    multiuser_mode: u32,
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

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_hsum() -> bool {
    *IS_HSUM.get_or_init(|| {
        let val = crate::utils::get_property("ro.fw.mu.headless_system_user").unwrap_or_default();
        matches!(val.trim(), "1" | "true")
    })
}

fn policy_is_active(until: u64, now_secs: u64) -> bool {
    until == 0 || until > now_secs
}

fn parse_sqlite_snapshot(
    requester_out: &str,
    policies_out: &str,
    denylist_out: Option<&str>,
    multiuser_out: Option<&str>,
) -> (Option<String>, HashMap<i32, u64>, HashSet<String>, u32) {
    let requester_pkg = requester_out
        .lines()
        .find_map(|line| line.trim().strip_prefix("value="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut granted_policies: HashMap<i32, u64> = HashMap::new();
    for line in policies_out.lines() {
        let mut uid = None;
        let mut until = 0u64;
        for part in line.trim().split('|') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("uid=") {
                uid = v.trim().parse::<i32>().ok();
            } else if let Some(v) = part.strip_prefix("until=") {
                until = v.trim().parse::<u64>().unwrap_or(0);
            }
        }
        if let Some(uid) = uid {
            granted_policies
                .entry(uid)
                .and_modify(|cur| {
                    if *cur == 0 || until == 0 {
                        *cur = 0;
                    } else if until > *cur {
                        *cur = until;
                    }
                })
                .or_insert(until);
        }
    }

    let denylist_pkgs = denylist_out
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("package_name="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    let multiuser_mode = multiuser_out
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.trim().strip_prefix("value="))
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);

    (requester_pkg, granted_policies, denylist_pkgs, multiuser_mode)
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
    let policies_out =
        run_magisk(&["--sqlite", "SELECT uid, until FROM policies WHERE policy=2"]);

    let (Some(requester_out), Some(policies_out)) = (requester_out, policies_out) else {
        warn!("magisk: failed to query magisk.db via `magisk --sqlite`; keeping previous state");
        return false;
    };

    // Keep `denylist` and `multiuser_mode` independent so forks without those rows
    // still load `requester` and `policies` cleanly.
    let denylist_out = run_magisk(&["--sqlite", "SELECT package_name FROM denylist"]);
    let multiuser_out =
        run_magisk(&["--sqlite", "SELECT value FROM settings WHERE key=\"multiuser_mode\" LIMIT 1"]);
    let (requester_pkg, granted_policies, denylist_pkgs, multiuser_mode) = parse_sqlite_snapshot(
        &requester_out,
        &policies_out,
        denylist_out.as_deref(),
        multiuser_out.as_deref(),
    );

    let changed = !state.db_loaded
        || state.requester_pkg != requester_pkg
        || state.granted_policies != granted_policies
        || state.multiuser_mode != multiuser_mode
        || state.denylist_pkgs != denylist_pkgs;

    state.requester_pkg = requester_pkg;
    state.granted_policies = granted_policies;
    state.multiuser_mode = multiuser_mode;
    state.denylist_pkgs = denylist_pkgs;
    state.db_stamp = stamp;
    state.db_loaded = true;
    debug!(
        "magisk: db loaded (requester={:?}, root_policies={}, multiuser_mode={}, denylist={}, changed={})",
        state.requester_pkg,
        state.granted_policies.len(),
        state.multiuser_mode,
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

fn resolve_manager_uid_with_state(state: &MagiskState) -> Option<u32> {
    // 1. Prefer the `requester` package recorded in `magisk.db` when that package is still installed.
    if let Some(requester) = state.requester_pkg.as_deref() {
        if let Some(mgr_uid) = resolve_installed_pkg_uid(requester, state) {
            return Some(mgr_uid);
        }
    }

    // 2. Check the detected variant's default package name when installed.
    if let Some(&variant_pkg) = MAGISK_VARIANT_PKG.get() {
        if let Some(mgr_uid) = resolve_installed_pkg_uid(variant_pkg, state) {
            return Some(mgr_uid);
        }
    }

    // 3. Fallback across all known Magisk manager package names (covers forks like Kitsune
    //    that omit variant keywords from `magisk -v` before `requester` is populated).
    for &pkg in ALL_KNOWN_MANAGER_PKGS {
        if let Some(mgr_uid) = resolve_installed_pkg_uid(pkg, state) {
            return Some(mgr_uid);
        }
    }

    debug!("Could not determine Magisk manager UID.");
    None
}

fn uid_is_manager_with_state(uid: i32, state: &MagiskState) -> bool {
    let Ok(target_uid) = u32::try_from(uid) else {
        return false;
    };
    let target_app_id = target_uid % PER_USER_RANGE;
    resolve_manager_uid_with_state(state)
        .is_some_and(|mgr_uid| (mgr_uid % PER_USER_RANGE) == target_app_id)
}

fn uid_granted_root_with_state(
    uid: i32,
    now_secs: u64,
    is_hsum: bool,
    owner_user_id: Option<u32>,
    state: &MagiskState,
) -> bool {
    let Ok(u) = u32::try_from(uid) else {
        return false;
    };
    let user_id = u / PER_USER_RANGE;
    let app_id = u % PER_USER_RANGE;
    let is_active = |target: i32| {
        state
            .granted_policies
            .get(&target)
            .is_some_and(|&until| policy_is_active(until, now_secs))
    };

    match state.multiuser_mode {
        // Owner Managed: grants on the app_id or owner user apply to secondary users/profiles.
        1 => {
            is_active(uid)
                || is_active(app_id as i32)
                || owner_user_id
                    .and_then(|o| o.checked_mul(PER_USER_RANGE)?.checked_add(app_id))
                    .and_then(|v| i32::try_from(v).ok())
                    .is_some_and(is_active)
        }
        // User Independent: exact UID match only.
        2 => is_active(uid),
        // Owner Only (default 0).
        _ => {
            if is_hsum {
                match owner_user_id {
                    Some(owner) => (user_id == 0 || user_id == owner) && is_active(uid),
                    None => is_active(uid),
                }
            } else {
                user_id == 0 && is_active(uid)
            }
        }
    }
}

fn next_policy_expiry_ms_at(granted_policies: &HashMap<i32, u64>, now_secs: u64) -> Option<i32> {
    let mut soonest: Option<u64> = None;
    for &until in granted_policies.values() {
        if until == 0 {
            continue;
        }
        if until <= now_secs {
            return Some(0);
        }
        let delta = until - now_secs;
        soonest = Some(soonest.map_or(delta, |cur| cur.min(delta)));
    }
    soonest.map(|secs| secs.saturating_mul(1000).clamp(1, i32::MAX as u64) as i32)
}

fn prune_expired_at(granted_policies: &mut HashMap<i32, u64>, now_secs: u64) -> bool {
    let before = granted_policies.len();
    granted_policies.retain(|_, &mut until| policy_is_active(until, now_secs));
    granted_policies.len() != before
}

/// Returns milliseconds until the next timed Magisk root policy expires, or `None` if none exist.
pub fn next_policy_expiry_ms() -> Option<i32> {
    let guard = STATE.lock().unwrap();
    let state = guard.as_ref()?;
    next_policy_expiry_ms_at(&state.granted_policies, now_epoch_secs())
}

/// Removes expired timed Magisk root policies from cache, returning `true` if any were dropped.
pub fn prune_expired() -> bool {
    let mut guard = STATE.lock().unwrap();
    let Some(state) = guard.as_mut() else {
        return false;
    };
    prune_expired_at(&mut state.granted_policies, now_epoch_secs())
}

/// Checks if a UID has been granted an active root policy under the current Magisk multiuser mode.
pub fn uid_granted_root(uid: i32) -> bool {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(MagiskState::default);
    ensure_fresh(state);
    let hsum = is_hsum();
    let owner_user_id = if hsum {
        resolve_manager_uid_with_state(state).map(|u| u / PER_USER_RANGE)
    } else {
        Some(0)
    };
    uid_granted_root_with_state(uid, now_epoch_secs(), hsum, owner_user_id, state)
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
        let (req, policies, deny, multiuser) = parse_sqlite_snapshot(
            "value=com.repackaged.stub\n",
            "uid=10155|until=0\nuid=2000|until=500\n",
            Some("package_name=com.target.bank\npackage_name=com.peer.one\n"),
            Some("value=1\n"),
        );
        assert_eq!(req.as_deref(), Some("com.repackaged.stub"));
        assert_eq!(policies.get(&10155), Some(&0));
        assert_eq!(policies.get(&2000), Some(&500));
        assert_eq!(multiuser, 1);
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
            granted_policies: policies,
            multiuser_mode: multiuser,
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

    #[test]
    fn enforces_policy_expiry_and_multiuser_modes() {
        let (_, mut policies, _, _) = parse_sqlite_snapshot(
            "",
            "uid=10155|until=100\nuid=10155|until=250\nuid=10160|until=0\nuid=10160|until=300\nuid=1010155|until=400\nuid=2000\n",
            None,
            None,
        );
        // Duplicate UID rows: max timed until wins; permanent 0 always wins.
        assert_eq!(policies.get(&10155), Some(&250));
        assert_eq!(policies.get(&10160), Some(&0));
        assert_eq!(policies.get(&2000), Some(&0));

        assert_eq!(next_policy_expiry_ms_at(&policies, 200), Some(50_000));
        assert_eq!(next_policy_expiry_ms_at(&policies, 250), Some(0));
        assert!(!prune_expired_at(&mut policies, 249));
        assert!(prune_expired_at(&mut policies, 250));
        assert!(!policies.contains_key(&10155));
        assert!(policies.contains_key(&10160));
        assert_eq!(next_policy_expiry_ms_at(&policies, 250), Some(150_000));

        let mut state = MagiskState {
            db_loaded: true,
            granted_policies: HashMap::from([(10155, 500), (1010160, 0), (1010170, 0)]),
            multiuser_mode: 0,
            ..MagiskState::default()
        };

        // Mode 0 (Owner Only), non-HSUM: only user 0 allowed, respecting expiry.
        assert!(uid_granted_root_with_state(10155, 499, false, Some(0), &state));
        assert!(!uid_granted_root_with_state(10155, 500, false, Some(0), &state));
        assert!(!uid_granted_root_with_state(1010160, 100, false, Some(0), &state));
        assert!(!uid_granted_root_with_state(1010155, 100, false, Some(0), &state));

        // Mode 0 (Owner Only), HSUM with owner user 10: user 0 and user 10 allowed; user 11 denied.
        assert!(uid_granted_root_with_state(10155, 100, true, Some(10), &state));
        assert!(uid_granted_root_with_state(1010160, 100, true, Some(10), &state));
        assert!(!uid_granted_root_with_state(1110160, 100, true, Some(10), &state));

        // Mode 1 (Owner Managed): secondary user 11 inherits owner user 10 / app_id grant.
        state.multiuser_mode = 1;
        assert!(uid_granted_root_with_state(1110155, 100, false, Some(0), &state));
        assert!(!uid_granted_root_with_state(1110155, 500, false, Some(0), &state));
        assert!(uid_granted_root_with_state(1110170, 100, true, Some(10), &state));

        // Mode 2 (User Independent): exact UID match only.
        state.multiuser_mode = 2;
        assert!(uid_granted_root_with_state(10155, 100, false, Some(0), &state));
        assert!(!uid_granted_root_with_state(1110155, 100, false, Some(0), &state));
        assert!(uid_granted_root_with_state(1010170, 100, true, Some(10), &state));
        assert!(!uid_granted_root_with_state(1110170, 100, true, Some(10), &state));
        assert!(!uid_granted_root_with_state(-1, 100, false, Some(0), &state));
    }
}
