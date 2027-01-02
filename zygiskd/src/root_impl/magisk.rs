#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

// src/root_impl/magisk.rs

//! Detection and interaction logic for the Magisk root solution.

use crate::constants::MIN_MAGISK_VERSION;
use log::{debug, info, warn};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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
const AID_APP_START: u32 = 10_000;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_COMMAND_STDOUT_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on `poll()` sleep when timed root policies exist so forward NTP
/// or backward RTC steps are reconciled promptly without busy-spinning.
const MAX_TIMED_POLICY_POLL_MS: u64 = 30_000;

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
    /// All parsed root policies from `magisk.db`: `uid -> until` (`0` = permanent, `> 0` = Unix epoch seconds).
    /// Retained non-destructively so backward RTC corrections restore still-valid timed grants.
    granted_policies: HashMap<i32, u64>,
    /// Timed policy UIDs (`until > 0`) that were active at the last DB load or reconciliation.
    active_timed_uids: HashSet<i32>,
    /// Magisk `settings.multiuser_mode` (`0` Owner Only, `1` Owner Managed, `2` User Independent).
    multiuser_mode: u32,
    denylist_pkgs: HashSet<String>,
    pkg_loaded: bool,
    pkg_stamp: Option<FileStamp>,
    pkgs_by_app_id: HashMap<u32, Vec<String>>,
    uid_by_pkg: HashMap<String, u32>,
}

struct FetchedDb {
    stamp: DbStamp,
    requester_pkg: Option<String>,
    granted_policies: HashMap<i32, u64>,
    denylist_pkgs: HashSet<String>,
    multiuser_mode: u32,
}

struct FetchedPackages {
    stamp: Option<FileStamp>,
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

fn set_fd_nonblock(fd: libc::c_int) -> bool {
    // SAFETY: `fd` is a live pipe file descriptor owned by this function.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 {
            return false;
        }
        libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) >= 0
    }
}

/// Executes a command with a bounded timeout and returns its stdout only on exit status 0.
/// Always kills and reaps the child on timeout or error so no zombies leak.
fn run_command_with_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };

    let fd = stdout.as_raw_fd();
    if !set_fd_nonblock(fd) {
        drop(stdout);
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut eof = false;
    let mut io_failed = false;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let poll_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` struct.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, poll_ms) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            io_failed = true;
            break;
        }
        if rc == 0 {
            break;
        }

        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    if buf.len().saturating_add(n) > MAX_COMMAND_STDOUT_BYTES {
                        io_failed = true;
                        break;
                    }
                    if let Some(slice) = chunk.get(..n) {
                        buf.extend_from_slice(slice);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    io_failed = true;
                    break;
                }
            }
        }
        if eof || io_failed {
            break;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            io_failed = true;
            break;
        }
    }

    drop(stdout);

    if !eof || io_failed {
        if !io_failed {
            warn!(
                "magisk: command `{}` timed out after {:?}",
                program, timeout
            );
        }
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    warn!(
                        "magisk: command `{}` exit timed out after {:?}",
                        program, timeout
                    );
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    }?;

    if !status.success() {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Executes a command and returns its stdout only when the process exits with status 0.
fn run_command(program: &str, args: &[&str]) -> Option<String> {
    run_command_with_timeout(program, args, COMMAND_TIMEOUT)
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

fn compute_active_timed_uids(
    granted_policies: &HashMap<i32, u64>,
    now_secs: u64,
) -> HashSet<i32> {
    granted_policies
        .iter()
        .filter_map(|(&uid, &until)| (until > 0 && until > now_secs).then_some(uid))
        .collect()
}

fn effective_granted_uids(
    granted_policies: &HashMap<i32, u64>,
    active_timed_uids: &HashSet<i32>,
) -> HashSet<i32> {
    let mut out: HashSet<i32> = granted_policies
        .iter()
        .filter_map(|(&uid, &until)| (until == 0).then_some(uid))
        .collect();
    out.extend(active_timed_uids.iter().copied());
    out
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
        let mut until: Option<u64> = None;
        for part in line.trim().split('|') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("uid=") {
                uid = v.trim().parse::<i32>().ok();
            } else if let Some(v) = part.strip_prefix("until=") {
                until = match v.trim().parse::<i64>() {
                    Ok(val) if val >= 0 => Some(val as u64),
                    _ => None,
                };
            }
        }
        if let (Some(uid), Some(until)) = (uid, until) {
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

fn fetch_db_snapshot() -> Option<FetchedDb> {
    let stamp = current_db_stamp();
    let requester_out =
        run_magisk(&["--sqlite", "SELECT value FROM strings WHERE key='requester' LIMIT 1"]);
    let policies_out =
        run_magisk(&["--sqlite", "SELECT uid, until FROM policies WHERE policy=2"]);

    let (Some(requester_out), Some(policies_out)) = (requester_out, policies_out) else {
        warn!("magisk: failed to query magisk.db via `magisk --sqlite`; keeping previous state");
        return None;
    };

    // Keep `denylist` and `multiuser_mode` independent so forks without those rows
    // still load `requester` and `policies` cleanly.
    let denylist_out = run_magisk(&["--sqlite", "SELECT package_name FROM denylist"]);
    let multiuser_out = run_magisk(&[
        "--sqlite",
        "SELECT value FROM settings WHERE key='multiuser_mode' LIMIT 1",
    ]);
    let (requester_pkg, granted_policies, denylist_pkgs, multiuser_mode) = parse_sqlite_snapshot(
        &requester_out,
        &policies_out,
        denylist_out.as_deref(),
        multiuser_out.as_deref(),
    );

    Some(FetchedDb {
        stamp,
        requester_pkg,
        granted_policies,
        denylist_pkgs,
        multiuser_mode,
    })
}

fn apply_fetched_db(state: &mut MagiskState, fetched: FetchedDb, now_secs: u64) -> bool {
    let prev_effective = effective_granted_uids(&state.granted_policies, &state.active_timed_uids);
    let next_active_timed = compute_active_timed_uids(&fetched.granted_policies, now_secs);
    let next_effective = effective_granted_uids(&fetched.granted_policies, &next_active_timed);

    let changed = !state.db_loaded
        || state.requester_pkg != fetched.requester_pkg
        || prev_effective != next_effective
        || state.multiuser_mode != fetched.multiuser_mode
        || state.denylist_pkgs != fetched.denylist_pkgs;

    state.requester_pkg = fetched.requester_pkg;
    state.granted_policies = fetched.granted_policies;
    state.active_timed_uids = next_active_timed;
    state.multiuser_mode = fetched.multiuser_mode;
    state.denylist_pkgs = fetched.denylist_pkgs;
    state.db_stamp = fetched.stamp;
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

fn fetch_packages_snapshot() -> Option<FetchedPackages> {
    let stamp = file_stamp(PACKAGES_LIST_PATH);
    let text = fs::read_to_string(PACKAGES_LIST_PATH).ok()?;
    let (pkgs_by_app_id, uid_by_pkg) = parse_packages_list(&text);
    Some(FetchedPackages {
        stamp,
        pkgs_by_app_id,
        uid_by_pkg,
    })
}

fn apply_fetched_packages(state: &mut MagiskState, fetched: FetchedPackages) -> bool {
    let changed = !state.pkg_loaded
        || state.pkgs_by_app_id != fetched.pkgs_by_app_id
        || state.uid_by_pkg != fetched.uid_by_pkg;
    state.pkgs_by_app_id = fetched.pkgs_by_app_id;
    state.uid_by_pkg = fetched.uid_by_pkg;
    state.pkg_stamp = fetched.stamp;
    state.pkg_loaded = true;
    changed
}

fn ensure_fresh_before_query() {
    let watcher_active = WATCHER_ACTIVE.load(Ordering::Acquire);
    let (cur_db_stamp, cur_pkg_stamp) = if watcher_active {
        (None, None)
    } else {
        (Some(current_db_stamp()), Some(file_stamp(PACKAGES_LIST_PATH)))
    };

    let (need_db, need_pkg) = {
        let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => {
                let need_db = !s.db_loaded || cur_db_stamp.is_some_and(|st| s.db_stamp != st);
                let need_pkg = !s.pkg_loaded || cur_pkg_stamp.is_some_and(|st| s.pkg_stamp != st);
                (need_db, need_pkg)
            }
            None => (true, true),
        }
    };
    if !need_db && !need_pkg {
        return;
    }

    let fetched_db = if need_db { fetch_db_snapshot() } else { None };
    let fetched_pkgs = if need_pkg {
        fetch_packages_snapshot()
    } else {
        None
    };
    if fetched_db.is_none() && fetched_pkgs.is_none() {
        return;
    }

    let now_secs = now_epoch_secs();
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    if let Some(db) = fetched_db {
        let _ = apply_fetched_db(state, db, now_secs);
    }
    if let Some(pkgs) = fetched_pkgs {
        let _ = apply_fetched_packages(state, pkgs);
    }
}

/// Preloads Magisk policy/denylist state once at daemon startup so early boot bursts
/// do not spawn `magisk --sqlite` per specializing app.
pub fn init() {
    let fetched_pkgs = fetch_packages_snapshot();
    let fetched_db = fetch_db_snapshot();
    let now_secs = now_epoch_secs();

    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    if let Some(pkgs) = fetched_pkgs {
        let _ = apply_fetched_packages(state, pkgs);
    }
    if let Some(db) = fetched_db {
        let _ = apply_fetched_db(state, db, now_secs);
    }
}

/// Records whether `inotify` watches are active on `/data/adb` and `/data/system`.
pub fn set_watcher_active(active: bool) {
    WATCHER_ACTIVE.store(active, Ordering::Release);
}

/// Unconditionally reloads `magisk.db` and (optionally) `packages.list` on `inotify` events.
/// Returns `true` when cached `ProcessFlags` in shared memory may have changed.
pub fn force_reload(db_changed: bool, packages_changed: bool) -> bool {
    let (need_db, need_pkg) = {
        let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => (db_changed || !s.db_loaded, packages_changed || !s.pkg_loaded),
            None => (true, true),
        }
    };

    let fetched_db = if need_db { fetch_db_snapshot() } else { None };
    let fetched_pkgs = if need_pkg {
        fetch_packages_snapshot()
    } else {
        None
    };
    let now_secs = now_epoch_secs();

    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    let mut changed = false;
    if let Some(db) = fetched_db {
        changed |= apply_fetched_db(state, db, now_secs);
    }
    if let Some(pkgs) = fetched_pkgs {
        let pkg_changed = apply_fetched_packages(state, pkgs);
        if pkg_changed && (!state.denylist_pkgs.is_empty() || state.requester_pkg.is_some()) {
            changed = true;
        }
    }
    changed
}

/// Fallback mtime/size check used when `inotify` is unavailable or unarmed.
pub fn reload_if_changed() -> bool {
    let cur_db_stamp = current_db_stamp();
    let cur_pkg_stamp = file_stamp(PACKAGES_LIST_PATH);

    let (need_db, need_pkg) = {
        let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => (
                !s.db_loaded || s.db_stamp != cur_db_stamp,
                !s.pkg_loaded || s.pkg_stamp != cur_pkg_stamp,
            ),
            None => (true, true),
        }
    };

    let fetched_db = if need_db { fetch_db_snapshot() } else { None };
    let fetched_pkgs = if need_pkg {
        fetch_packages_snapshot()
    } else {
        None
    };
    if fetched_db.is_none() && fetched_pkgs.is_none() {
        return false;
    }

    let now_secs = now_epoch_secs();
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    let mut changed = false;
    if let Some(db) = fetched_db {
        changed |= apply_fetched_db(state, db, now_secs);
    }
    if let Some(pkgs) = fetched_pkgs {
        let pkg_changed = apply_fetched_packages(state, pkgs);
        if pkg_changed && (!state.denylist_pkgs.is_empty() || state.requester_pkg.is_some()) {
            changed = true;
        }
    }
    changed
}

/// Returns `true` once `magisk.db` has been read cleanly at least once, guarding shared
/// memory against caching incomplete flags during a transient early-boot `magiskd` failure.
pub fn is_cacheable() -> bool {
    let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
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

/// Evaluates whether `uid` has an active root grant matching upstream Magisk's
/// `multiuser_mode` / HSUM / `AID_ROOT` / `AID_APP_START` semantics.
fn uid_granted_root_with_state(
    uid: i32,
    now_secs: u64,
    is_hsum: bool,
    state: &MagiskState,
) -> bool {
    if uid == 0 {
        return true;
    }
    let Ok(u) = u32::try_from(uid) else {
        return false;
    };
    let user_id = u / PER_USER_RANGE;
    let app_id = u % PER_USER_RANGE;
    let effective_mode = if is_hsum { 2 } else { state.multiuser_mode };

    let mut eval_uid = match effective_mode {
        // Owner Managed: evaluate only the app_id across all users/profiles.
        1 => app_id,
        // User Independent (also forced unconditionally on HSUM): evaluate exact UID.
        2 => u,
        // Owner Only (default 0): only user 0 is permitted.
        _ => {
            if user_id != 0 {
                return false;
            }
            u
        }
    };

    if (eval_uid % PER_USER_RANGE) < AID_APP_START {
        eval_uid %= PER_USER_RANGE;
    }

    let Ok(eval_i32) = i32::try_from(eval_uid) else {
        return false;
    };
    state
        .granted_policies
        .get(&eval_i32)
        .is_some_and(|&until| policy_is_active(until, now_secs))
}

fn uid_should_umount_with_state(uid: i32, state: &MagiskState) -> bool {
    let Ok(target_uid) = u32::try_from(uid) else {
        return false;
    };
    if state.denylist_pkgs.is_empty() {
        return false;
    }
    let app_id = target_uid % PER_USER_RANGE;
    state
        .pkgs_by_app_id
        .get(&app_id)
        .is_some_and(|pkgs| pkgs.iter().any(|pkg| state.denylist_pkgs.contains(pkg)))
}

fn next_policy_expiry_ms_at(
    granted_policies: &HashMap<i32, u64>,
    active_timed_uids: &HashSet<i32>,
    now_secs: u64,
) -> Option<i32> {
    let mut has_timed = false;
    let mut soonest: Option<u64> = None;
    for (&uid, &until) in granted_policies {
        if until == 0 {
            continue;
        }
        has_timed = true;
        let is_now_active = until > now_secs;
        let was_active = active_timed_uids.contains(&uid);
        if is_now_active != was_active {
            return Some(0);
        }
        if is_now_active {
            let delta = until - now_secs;
            soonest = Some(soonest.map_or(delta, |cur| cur.min(delta)));
        }
    }
    if active_timed_uids
        .iter()
        .any(|uid| granted_policies.get(uid).is_none_or(|&u| u == 0))
    {
        return Some(0);
    }
    if !has_timed {
        return None;
    }
    match soonest {
        Some(secs) => Some(secs.saturating_mul(1000).clamp(1, MAX_TIMED_POLICY_POLL_MS) as i32),
        None => Some(MAX_TIMED_POLICY_POLL_MS as i32),
    }
}

fn reconcile_timed_policies_at(state: &mut MagiskState, now_secs: u64) -> bool {
    let next_active = compute_active_timed_uids(&state.granted_policies, now_secs);
    if next_active == state.active_timed_uids {
        return false;
    }
    state.active_timed_uids = next_active;
    true
}

/// Returns milliseconds until the next timed Magisk root policy expires (capped at 30s
/// whenever timed policies exist so NTP/RTC steps are reconciled promptly), or `None`
/// if only permanent policies exist.
pub fn next_policy_expiry_ms() -> Option<i32> {
    let guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.as_ref()?;
    next_policy_expiry_ms_at(
        &state.granted_policies,
        &state.active_timed_uids,
        now_epoch_secs(),
    )
}

/// Reconciles active timed Magisk root policies against the current wall clock
/// without discarding parsed DB rows, returning `true` if the active set changed.
pub fn prune_expired() -> bool {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(state) = guard.as_mut() else {
        return false;
    };
    reconcile_timed_policies_at(state, now_epoch_secs())
}

/// Queries `(is_manager, granted_root, should_umount)` atomically under one `STATE` lock.
pub fn query_uid_policy(uid: i32) -> (bool, bool, bool) {
    ensure_fresh_before_query();
    let hsum = is_hsum();
    let now_secs = now_epoch_secs();
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    (
        uid_is_manager_with_state(uid, state),
        uid_granted_root_with_state(uid, now_secs, hsum, state),
        uid_should_umount_with_state(uid, state),
    )
}

/// Checks if a UID has been granted an active root policy under the current Magisk multiuser mode.
#[allow(dead_code)]
pub fn uid_granted_root(uid: i32) -> bool {
    ensure_fresh_before_query();
    let hsum = is_hsum();
    let now_secs = now_epoch_secs();
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    uid_granted_root_with_state(uid, now_secs, hsum, state)
}

/// Checks if a UID is on the denylist using cached `packages.list` and `magisk.db` tables
/// (avoiding per-app `/system/bin/pm` Java VM spawns that stall or fail on older Android).
#[allow(dead_code)]
pub fn uid_should_umount(uid: i32) -> bool {
    ensure_fresh_before_query();
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    uid_should_umount_with_state(uid, state)
}

/// Checks if a UID belongs to the Magisk manager app.
#[allow(dead_code)]
pub fn uid_is_manager(uid: i32) -> bool {
    ensure_fresh_before_query();
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(MagiskState::default);
    uid_is_manager_with_state(uid, state)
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
        assert!(uid_should_umount_with_state(1010210, &state));
        assert!(uid_should_umount_with_state(10220, &state));
        assert!(!uid_should_umount_with_state(10100, &state));
    }

    #[test]
    fn parses_until_strictly_rejecting_negative_malformed_and_missing() {
        let (_, policies, _, _) = parse_sqlite_snapshot(
            "",
            "\
uid=10155|until=100
uid=10155|until=250
uid=10160|until=0
uid=10160|until=300
uid=10161|until=-1
uid=10162|until=notanumber
uid=10163|until=
uid=10164
uid=2000|until=0
",
            None,
            None,
        );
        // Duplicate UID rows: max timed until wins; permanent 0 always wins.
        assert_eq!(policies.get(&10155), Some(&250));
        assert_eq!(policies.get(&10160), Some(&0));
        assert_eq!(policies.get(&2000), Some(&0));
        // Negative, malformed, empty, or missing `until` rows are skipped (never turned into permanent 0).
        assert!(!policies.contains_key(&10161));
        assert!(!policies.contains_key(&10162));
        assert!(!policies.contains_key(&10163));
        assert!(!policies.contains_key(&10164));
    }

    #[test]
    fn reconciles_timed_policies_non_destructively_across_ntp_and_rtc_steps() {
        let mut state = MagiskState::default();
        let make_db = || FetchedDb {
            stamp: DbStamp::default(),
            requester_pkg: None,
            granted_policies: HashMap::from([(10155, 250), (10160, 0), (1010155, 400)]),
            denylist_pkgs: HashSet::new(),
            multiuser_mode: 0,
        };

        // Initial load at t=200: 10155 and 1010155 are active timed grants.
        assert!(apply_fetched_db(&mut state, make_db(), 200));
        assert_eq!(state.active_timed_uids, HashSet::from([10155, 1010155]));

        // Next expiry capped at 30_000 ms (50s > 30s) so forward NTP jumps are caught within 30s.
        assert_eq!(
            next_policy_expiry_ms_at(&state.granted_policies, &state.active_timed_uids, 200),
            Some(30_000)
        );
        // Within 30s window, exact delta is returned (10s -> 10_000 ms).
        assert_eq!(
            next_policy_expiry_ms_at(&state.granted_policies, &state.active_timed_uids, 240),
            Some(10_000)
        );
        // At t=250, 10155 expired -> immediate wakeup (0 ms) and reconcile returns true.
        assert_eq!(
            next_policy_expiry_ms_at(&state.granted_policies, &state.active_timed_uids, 250),
            Some(0)
        );
        assert!(!reconcile_timed_policies_at(&mut state, 249));
        assert!(reconcile_timed_policies_at(&mut state, 250));
        // Non-destructive: row remains in `granted_policies`, removed only from `active_timed_uids`.
        assert_eq!(state.granted_policies.get(&10155), Some(&250));
        assert_eq!(state.active_timed_uids, HashSet::from([1010155]));
        // Already-reconciled expired row does NOT busy-spin at 0ms; capped at 30s for 1010155.
        assert_eq!(
            next_policy_expiry_ms_at(&state.granted_policies, &state.active_timed_uids, 250),
            Some(30_000)
        );

        // Unrelated magisk.db rewrite with stale expired row 10155 causes ZERO SHM flushes.
        assert!(!apply_fetched_db(&mut state, make_db(), 260));
        assert!(!reconcile_timed_policies_at(&mut state, 260));

        // Backward RTC correction (260 -> 220): 10155 is automatically restored and signals flush!
        assert_eq!(
            next_policy_expiry_ms_at(&state.granted_policies, &state.active_timed_uids, 220),
            Some(0)
        );
        assert!(reconcile_timed_policies_at(&mut state, 220));
        assert_eq!(state.active_timed_uids, HashSet::from([10155, 1010155]));

        // Permanent-only policies sleep indefinitely (None).
        let perm_only = HashMap::from([(10160, 0)]);
        assert_eq!(next_policy_expiry_ms_at(&perm_only, &HashSet::new(), 220), None);
    }

    #[test]
    fn enforces_upstream_magisk_hsum_multiuser_and_system_app_id_semantics() {
        let mut state = MagiskState {
            db_loaded: true,
            granted_policies: HashMap::from([
                (2000, 0),       // shell (app_id < 10_000)
                (10155, 500),    // user 0 app 10155 (timed)
                (1010160, 0),    // user 10 app 10160
                (1110170, 0),    // user 11 app 10170
            ]),
            multiuser_mode: 0,
            ..MagiskState::default()
        };

        // AID_ROOT (uid == 0) is always granted regardless of mode, HSUM, or DB rows.
        assert!(uid_granted_root_with_state(0, 1000, false, &state));
        assert!(uid_granted_root_with_state(0, 1000, true, &state));
        assert!(!uid_granted_root_with_state(-1, 100, false, &state));

        // Mode 0 (Owner Only), non-HSUM: only user 0 allowed, respecting expiry.
        assert!(uid_granted_root_with_state(10155, 499, false, &state));
        assert!(!uid_granted_root_with_state(10155, 500, false, &state));
        assert!(uid_granted_root_with_state(2000, 100, false, &state));
        assert!(!uid_granted_root_with_state(1002000, 100, false, &state));
        assert!(!uid_granted_root_with_state(1010160, 100, false, &state));
        assert!(!uid_granted_root_with_state(1010155, 100, false, &state));

        // HSUM unconditionally overrides effective mode to 2 (User Independent) even when DB mode is 0 or 1.
        assert!(uid_granted_root_with_state(10155, 100, true, &state));
        assert!(uid_granted_root_with_state(1010160, 100, true, &state));
        assert!(uid_granted_root_with_state(1110170, 100, true, &state));
        assert!(!uid_granted_root_with_state(1110160, 100, true, &state));
        assert!(!uid_granted_root_with_state(1010155, 100, true, &state));
        // Secondary-user shell (1002000) has app_id 2000 < 10_000 -> folded to 2000 on HSUM / Mode 2.
        assert!(uid_granted_root_with_state(1002000, 100, true, &state));

        // Mode 1 (Owner Managed), non-HSUM: evaluates ONLY app_id; stale Mode 2 secondary-user rows do NOT match.
        state.multiuser_mode = 1;
        assert!(uid_granted_root_with_state(1110155, 100, false, &state));
        assert!(!uid_granted_root_with_state(1110155, 500, false, &state));
        assert!(!uid_granted_root_with_state(1010160, 100, false, &state));
        assert!(!uid_granted_root_with_state(1110170, 100, false, &state));
        assert!(uid_granted_root_with_state(1002000, 100, false, &state));
        // On HSUM with DB mode 1, HSUM still forces Mode 2 (no cross-user inheritance).
        assert!(!uid_granted_root_with_state(1110155, 100, true, &state));
        assert!(uid_granted_root_with_state(1010160, 100, true, &state));

        // Mode 2 (User Independent), non-HSUM: exact UID match for apps, app_id folding for < 10_000.
        state.multiuser_mode = 2;
        assert!(uid_granted_root_with_state(10155, 100, false, &state));
        assert!(!uid_granted_root_with_state(1110155, 100, false, &state));
        assert!(uid_granted_root_with_state(1010160, 100, false, &state));
        assert!(uid_granted_root_with_state(1002000, 100, false, &state));
    }

    #[test]
    fn run_command_with_timeout_returns_output_and_kills_hung_children() {
        let out = run_command_with_timeout("/bin/sh", &["-c", "printf 'hello'"], Duration::from_secs(2));
        assert_eq!(out.as_deref(), Some("hello"));

        let fail = run_command_with_timeout("/bin/sh", &["-c", "exit 1"], Duration::from_secs(2));
        assert_eq!(fail, None);

        let start = Instant::now();
        let timed_out = run_command_with_timeout(
            "/bin/sh",
            &["-c", "sleep 5"],
            Duration::from_millis(150),
        );
        assert_eq!(timed_out, None);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
