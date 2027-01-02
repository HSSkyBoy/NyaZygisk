// src/root_impl/kernelsu.rs

//! Detection and interaction logic for the KernelSU root solution.
//!
//! This module provides a unified API to interface with KernelSU v2.0+ (`>= 20000`)
//! through the modern `ioctl` interface.
//!
//! Detection runs once on the first call to `detect_version()` and caches the result
//! globally in `KSU_RESULT`. If the `ioctl` driver is unavailable while `/data/adb/ksud`
//! exists, a minimal legacy `prctl(CMD_GET_VERSION)` probe distinguishes an outdated
//! KernelSU kernel (`Version::TooOld`) from no KernelSU at all.

use crate::constants::{MAX_KSU_VERSION, MIN_KSU_VERSION};
use log::{debug, info, warn};
use std::collections::HashMap;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::{
    Mutex, Once, OnceLock,
    atomic::{AtomicBool, Ordering},
};

const PER_USER_RANGE: u32 = 100_000;

/// Owned or borrowed KernelSU driver FD; closes on drop only when opened by this process.
struct DriverFd {
    fd: RawFd,
    owned: bool,
}

impl DriverFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for DriverFd {
    fn drop(&mut self) {
        if self.owned && self.fd >= 0 {
            // SAFETY: `self.fd` was opened via `SYS_reboot` and is exclusively owned here.
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

// --- KernelSU Cached State ---

struct KsuInfo {
    version: i32,
    uapi_version: Option<u32>,
}

enum KsuState {
    Supported {
        driver: DriverFd,
        #[allow(dead_code)]
        version: i32,
        uapi_version: Option<u32>,
    },
    TooOld,
}

/// Cached snapshot from KernelSU UAPI v7 `KSU_IOCTL_GET_UID_POLICY_SNAPSHOT`.
#[derive(Debug, Clone)]
struct KsuPolicySnapshot {
    generation: u64,
    manager_appid: u32,
    default_umount_modules: bool,
    /// `uid -> (allow_su, umount_modules)`
    entries: HashMap<u32, (bool, bool)>,
}

impl KsuPolicySnapshot {
    fn effective_eq(&self, other: &Self) -> bool {
        self.manager_appid == other.manager_appid
            && self.default_umount_modules == other.default_umount_modules
            && self.entries == other.entries
    }
}

/// Lazily initialized detection result cached for the lifetime of the process.
static KSU_RESULT: OnceLock<Option<KsuState>> = OnceLock::new();
static WATCHER_ACTIVE: AtomicBool = AtomicBool::new(false);
static POLICY_STATE: Mutex<Option<KsuPolicySnapshot>> = Mutex::new(None);
static POLICY_EVENT_FD: Mutex<Option<OwnedFd>> = Mutex::new(None);

/// Path to the Android 17 (API 37+) Rust native isolated-service zygote binary.
const ZYGOTE_NEXT_PATH: &str = "/system/bin/zygote_next";
static UMOUNT_FALLBACK_REASON: OnceLock<Option<&'static str>> = OnceLock::new();
static UMOUNT_FALLBACK_LOGGED: Once = Once::new();

// --- Modern `ioctl` Interface Constants and Structs ---

/// Magic numbers used in the `reboot` syscall to request a KernelSU driver file descriptor.
const KSU_INSTALL_MAGIC1: u32 = 0xDEADBEEF;
const KSU_INSTALL_MAGIC2: u32 = 0xCAFEBABE;

/*
 * --- How to Calculate IOCTL Command Numbers ---
 * The ioctl command number is a 32-bit integer encoded with information about the
 * direction of data transfer, a magic 'type' character, and a sequence number. The size
 * field is deliberately set to 0 by KernelSU's driver, bypassing the kernel's size check.
 *
 * The formula, from `<asm-generic/ioctl.h>`, is:
 *   (((dir) << 30) | ((type) << 8) | (nr) | ((size) << 16))
 *
 * - dir: Data direction (_IOC_NONE=0, _IOC_WRITE=1, _IOC_READ=2).
 * - type: An 8-bit magic number. For KernelSU, this is 'K' (ASCII 75).
 * - nr: The 8-bit command sequence number.
 * - size: The size of the argument. KernelSU explicitly uses 0.
 *
 * Example Calculation for KSU_IOCTL_GET_INFO:
 * - C Definition: _IOC(_IOC_READ, 'K', 2, 0)
 * - dir=2, type='K'=75, nr=2, size=0
 * - Value = (2 << 30) | (75 << 8) | 2 = 0x80004B02
 */

// Calculated IOCTL command codes.
// Variant KernelSU kernels (e.g. SukiSU) encode size=16 in `_IOR('K', 2, struct ksu_get_info_cmd_v2)`
// (`0x80104B02`), while upstream `supercalls.h` uses `_IOC(..., 0)` (`0x80004B02`).
const KSU_IOCTL_GET_INFO_16: u32 = 0x80104B02;       // nr=2, dir=R, size=16
const KSU_IOCTL_GET_INFO: u32 = 0x80004B02;          // nr=2, dir=R, size=0
const KSU_IOCTL_UID_GRANTED_ROOT: u32 = 0xC0004B08;  // nr=8, dir=RW
const KSU_IOCTL_UID_SHOULD_UMOUNT: u32 = 0xC0004B09; // nr=9, dir=RW
const KSU_IOCTL_GET_MANAGER_UID: u32 = 0x80004B0A;   // nr=10, dir=R
const KSU_IOCTL_GET_FEATURE: u32 = 0xC0004B0D;       // nr=13, dir=RW
const KSU_IOCTL_SET_FEATURE: u32 = 0x40004B0E;       // nr=14, dir=W
const KSU_IOCTL_GET_UID_POLICY_SNAPSHOT: u32 = 0xC0204B18; // _IOWR('K', 24, 32)
const KSU_IOCTL_GET_UID_POLICY_EVENT_FD: u32 = 0x40104B19; // _IOW('K', 25, 16)

const KSU_UAPI_V7: u32 = 7;
const SYSTEM_UID: i32 = 1000;
const SHELL_UID: i32 = 2000;

/// KernelSU feature identifier for in-kernel per-app module unmounting.
const KSU_FEATURE_KERNEL_UMOUNT: u32 = 1;
const KSU_FEATURE_FLAG_SUPPORTED: u8 = 1 << 0;
const KSU_FEATURE_FLAG_FORCED: u8 = 1 << 1;

/// Data structures for ioctl commands.
/// The `#[repr(C)]` attribute is critical to ensure that the memory layout of these
/// Rust structs is identical to their C counterparts in the kernel, preventing data
/// corruption during FFI calls.
#[repr(C)]
struct KsuGetInfoCmd16 {
    version: u32,
    flags: u32,
    features: u32,
    uapi_version: u32,
}

#[repr(C)]
struct KsuGetInfoCmd {
    version: u32,
    flags: u32,
    features: u32,
}

const _: () = {
    assert!(std::mem::size_of::<KsuGetInfoCmd16>() == 16);
    assert!(std::mem::size_of::<KsuGetInfoCmd>() == 12);
};

#[repr(C)]
struct KsuUidGrantedRootCmd {
    uid: u32,
    granted: u8,
}

#[repr(C)]
struct KsuUidShouldUmountCmd {
    uid: u32,
    should_umount: u8,
}

#[repr(C)]
struct KsuGetManagerUidCmd {
    uid: u32,
}

/// Mirrors `struct ksu_get_feature_cmd` from KernelSU's UAPI.
#[repr(C)]
struct KsuGetFeatureCmd {
    feature_id: u32,
    value: u64,
    supported: u8,
}

/// Mirrors `struct ksu_set_feature_cmd` from KernelSU's UAPI.
#[repr(C)]
struct KsuSetFeatureCmd {
    feature_id: u32,
    value: u64,
}

/// Mirrors `struct ksu_uid_policy` from KernelSU UAPI v7.
#[repr(C)]
#[derive(Clone, Copy)]
struct KsuUidPolicyEntry {
    uid: u32,
    allow_su: u8,
    umount_modules: u8,
    reserved: u16,
}

/// Mirrors `struct ksu_get_uid_policy_snapshot_cmd` from KernelSU UAPI v7 (`__aligned_u64`).
#[repr(C, align(8))]
struct KsuGetUidPolicySnapshotCmd {
    entries: u64,
    generation: u64,
    capacity: u32,
    count: u32,
    manager_appid: u32,
    default_umount_modules: u8,
    reserved: [u8; 3],
}

/// Mirrors `struct ksu_get_uid_policy_event_fd_cmd` from KernelSU UAPI v7 (`__aligned_u64`).
#[repr(C, align(8))]
struct KsuGetUidPolicyEventFdCmd {
    generation: u64,
    flags: u32,
    reserved: u32,
}

/// Mirrors `struct ksu_uid_policy_event` from KernelSU UAPI v7 (`__aligned_u64`).
#[repr(C, align(8))]
struct KsuUidPolicyEvent {
    generation: u64,
}

const _: () = {
    assert!(std::mem::size_of::<KsuUidPolicyEntry>() == 8);
    assert!(std::mem::size_of::<KsuGetUidPolicySnapshotCmd>() == 32);
    assert!(std::mem::align_of::<KsuGetUidPolicySnapshotCmd>() == 8);
    assert!(std::mem::size_of::<KsuGetUidPolicyEventFdCmd>() == 16);
    assert!(std::mem::align_of::<KsuGetUidPolicyEventFdCmd>() == 8);
    assert!(std::mem::size_of::<KsuUidPolicyEvent>() == 8);
    assert!(std::mem::align_of::<KsuUidPolicyEvent>() == 8);
};

// --- Legacy `prctl` Constants (TooOld detection only) ---

/// The magic number identifying KernelSU-specific prctl commands.
const KERNEL_SU_OPTION: i32 = 0xdeadbeefu32 as i32;
/// prctl command code for querying legacy KernelSU version.
const CMD_GET_VERSION: usize = 2;

/// Cached negative flag when the kernel driver rejects `KSU_IOCTL_GET_MANAGER_UID` with `ENOTTY`/`EINVAL`.
static IOCTL_MANAGER_UID_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

fn is_same_app_id(uid: i32, manager_uid: u32) -> bool {
    // Reject `u32::MAX` (standard KSU invalid manager sentinel) and `u16::MAX` (BakaSU `u16` sentinel).
    if manager_uid == u32::MAX || manager_uid == u16::MAX as u32 {
        return false;
    }
    u32::try_from(uid).is_ok_and(|u| (u % PER_USER_RANGE) == (manager_uid % PER_USER_RANGE))
}

fn classify_ioctl_version(version_code: i32, has_ksud: bool) -> Option<Version> {
    if !has_ksud || version_code <= 0 {
        return None;
    }
    if version_code >= MIN_KSU_VERSION {
        Some(Version::Supported)
    } else {
        Some(Version::TooOld)
    }
}

fn classify_legacy_prctl_version(version_code: i32, has_ksud: bool) -> Option<Version> {
    if has_ksud && version_code > 0 {
        Some(Version::TooOld)
    } else {
        None
    }
}

/// Represents the detected version status of KernelSU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Supported,
    TooOld,
}

// --- Core Detection and Dispatch Logic ---

/// Detects if KernelSU is active via the modern `ioctl` interface and caches the result.
///
/// Requires `/data/adb/ksud` up front so dormant old KernelSU kernels on Magisk/APatch
/// devices never report `TooOld` and trigger `RootImpl::Multiple`.
pub fn detect_version() -> Option<Version> {
    let result = KSU_RESULT.get_or_init(|| {
        let has_ksud = Path::new("/data/adb/ksud").exists();
        if !has_ksud {
            return None;
        }

        // --- Stage 1: Modern ioctl interface ---
        if let Some(driver_fd) = init_driver_fd()
            && let Some(info) = query_info_ioctl(driver_fd.as_raw_fd())
        {
            match classify_ioctl_version(info.version, has_ksud) {
                Some(Version::Supported) => {
                    if info.version > MAX_KSU_VERSION {
                        warn!("KernelSU version {} may have incomplete support", info.version)
                    }
                    if let Some(uapi) = info.uapi_version {
                        info!("KSU ioctl v{} (uapi {})", info.version, uapi);
                    } else {
                        info!("KSU ioctl v{}", info.version);
                    }
                    return Some(KsuState::Supported {
                        driver: driver_fd,
                        version: info.version,
                        uapi_version: info.uapi_version,
                    });
                }
                Some(Version::TooOld) => {
                    warn!("KSU ioctl v{} < {}", info.version, MIN_KSU_VERSION);
                    return Some(KsuState::TooOld);
                }
                None => {}
            }
        }

        // --- Stage 2: Minimal legacy prctl probe (TooOld identification only) ---
        let mut version_code = 0i32;
        unsafe {
            // Safety: This is an FFI call. All 5 variadic args are cast to c_ulong.
            libc::prctl(
                KERNEL_SU_OPTION as libc::c_int,
                CMD_GET_VERSION as libc::c_ulong,
                (&raw mut version_code) as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
        }
        if classify_legacy_prctl_version(version_code, has_ksud) == Some(Version::TooOld) {
            warn!("Legacy KSU prctl v{} < {}", version_code, MIN_KSU_VERSION);
            return Some(KsuState::TooOld);
        }

        None
    });

    result.as_ref().map(|state| match state {
        KsuState::Supported { .. } => Version::Supported,
        KsuState::TooOld => Version::TooOld,
    })
}

fn supported_driver_fd() -> Option<RawFd> {
    match KSU_RESULT.get().and_then(|opt| opt.as_ref()) {
        Some(KsuState::Supported { driver, .. }) => Some(driver.as_raw_fd()),
        _ => None,
    }
}

pub(crate) fn uapi_version() -> Option<u32> {
    match KSU_RESULT.get().and_then(|opt| opt.as_ref()) {
        Some(KsuState::Supported { uapi_version, .. }) => *uapi_version,
        _ => None,
    }
}

pub(crate) fn has_policy_snapshot() -> bool {
    POLICY_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some()
}

pub(crate) fn policy_cache_ready() -> bool {
    if is_cacheable() {
        return true;
    }
    has_policy_snapshot()
        && POLICY_EVENT_FD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
}

pub(crate) fn is_cacheable() -> bool {
    WATCHER_ACTIVE.load(Ordering::Acquire) && has_policy_snapshot()
}

pub(crate) fn set_watcher_active(active: bool) {
    WATCHER_ACTIVE.store(active, Ordering::Release);
    if !active {
        *POLICY_STATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

pub(crate) fn take_policy_event_fd() -> Option<OwnedFd> {
    POLICY_EVENT_FD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

fn eval_snapshot_is_manager(snap: &KsuPolicySnapshot, uid: i32) -> bool {
    is_same_app_id(uid, snap.manager_appid)
}

fn eval_snapshot_granted_root(snap: &KsuPolicySnapshot, uid: i32) -> Option<bool> {
    if uid == SHELL_UID {
        // `allow_shell` is not included in the UAPI v7 snapshot; query the kernel live.
        return None;
    }
    if uid == 0 {
        return Some(true);
    }
    if uid < 0 || (uid < SHELL_UID && uid != SYSTEM_UID) {
        return Some(false);
    }
    if is_same_app_id(uid, snap.manager_appid) {
        return Some(true);
    }
    Some(
        snap.entries
            .get(&(uid as u32))
            .is_some_and(|&(allow, _)| allow),
    )
}

fn eval_snapshot_should_umount(snap: &KsuPolicySnapshot, uid: i32) -> Option<bool> {
    if uid == SHELL_UID {
        return None;
    }
    if uid < 0 || is_same_app_id(uid, snap.manager_appid) {
        return Some(false);
    }
    Some(
        snap.entries
            .get(&(uid as u32))
            .map_or(snap.default_umount_modules, |&(_, umount)| umount),
    )
}

fn with_active_snapshot<R>(f: impl FnOnce(&KsuPolicySnapshot) -> Option<R>) -> Option<R> {
    if !WATCHER_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let guard = POLICY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().and_then(f)
}

/// Initializes opportunistic KernelSU UAPI v7 snapshot and event-fd policy tracking.
/// Leaves snapshot state empty on older kernels or ioctl errors so queries fall back cleanly.
pub(crate) fn init() {
    let Some(uapi) = uapi_version() else {
        return;
    };
    if uapi < KSU_UAPI_V7 {
        return;
    }
    let Some(fd) = supported_driver_fd() else {
        return;
    };

    let snap = match fetch_uid_policy_snapshot(fd) {
        Ok(s) => s,
        Err(err) => {
            debug!("KSU UAPI v{} policy snapshot unavailable: {}", uapi, err);
            return;
        }
    };
    let event_fd = match open_uid_policy_event_fd(fd, snap.generation) {
        Ok(efd) => efd,
        Err(err) => {
            debug!("KSU UAPI v{} policy event fd unavailable: {}", uapi, err);
            return;
        }
    };
    info!(
        "KSU UAPI v{} policy snapshot active (gen={}, entries={}, default_umount={})",
        uapi,
        snap.generation,
        snap.entries.len(),
        snap.default_umount_modules
    );
    *POLICY_STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(snap);
    *POLICY_EVENT_FD.lock().unwrap_or_else(|e| e.into_inner()) = Some(event_fd);
}

/// Fetches a fresh UAPI v7 policy snapshot and updates `POLICY_STATE`.
/// Returns `Some(true)` when effective policy changed, `Some(false)` when unchanged,
/// or `None` if the snapshot ioctl failed.
pub(crate) fn force_reload() -> Option<bool> {
    let fd = supported_driver_fd()?;
    let next = match fetch_uid_policy_snapshot(fd) {
        Ok(s) => s,
        Err(err) => {
            warn!("KSU policy snapshot reload failed: {}", err);
            return None;
        }
    };
    let mut guard = POLICY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let changed = guard.as_ref().is_none_or(|prev| !prev.effective_eq(&next));
    *guard = Some(next);
    Some(changed)
}

/// Non-blockingly drains queued `KsuUidPolicyEvent` records from the event fd.
/// Returns `Ok(last_generation)` until `EAGAIN`/`EWOULDBLOCK`, or `Err` on EOF/partial/fatal error.
pub(crate) fn drain_policy_events(fd: RawFd) -> std::io::Result<Option<u64>> {
    let mut last_gen = None;
    let mut event = KsuUidPolicyEvent { generation: 0 };
    let event_size = std::mem::size_of::<KsuUidPolicyEvent>();
    loop {
        // SAFETY: `event` is a valid writable `#[repr(C)]` buffer of `event_size` bytes.
        let n = unsafe {
            libc::read(
                fd,
                (&raw mut event).cast::<libc::c_void>(),
                event_size,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => return Ok(last_gen),
                _ => return Err(err),
            }
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "KSU policy event fd closed",
            ));
        }
        if (n as usize) != event_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("short KSU policy event read: {} bytes", n),
            ));
        }
        last_gen = Some(event.generation);
    }
}

/// Checks if a UID has been granted root by KernelSU.
#[allow(dead_code)]
pub fn uid_granted_root(uid: i32) -> bool {
    if let Some(cached) = with_active_snapshot(|s| eval_snapshot_granted_root(s, uid)) {
        return cached;
    }
    supported_driver_fd().is_some_and(|fd| uid_granted_root_ioctl(fd, uid))
}

/// Checks if a UID is on the unmount list in KernelSU.
#[allow(dead_code)]
pub fn uid_should_umount(uid: i32) -> bool {
    if let Some(cached) = with_active_snapshot(|s| eval_snapshot_should_umount(s, uid)) {
        return cached;
    }
    supported_driver_fd().is_some_and(|fd| uid_should_umount_ioctl(fd, uid))
}

/// Checks if a UID belongs to the KernelSU manager app.
#[allow(dead_code)]
pub fn uid_is_manager(uid: i32) -> bool {
    if let Some(cached) = with_active_snapshot(|s| Some(eval_snapshot_is_manager(s, uid))) {
        return cached;
    }
    supported_driver_fd().is_some_and(|fd| uid_is_manager_ioctl(fd, uid))
}

/// Queries `(is_manager, granted_root, should_umount)` from a single `POLICY_STATE`
/// acquisition when UAPI v7 caching is active, falling back to live ioctls when
/// snapshot caching is inactive or for fields excluded from the snapshot (e.g. `SHELL_UID`).
pub fn query_uid_policy(uid: i32) -> (bool, bool, bool) {
    let snap_res = with_active_snapshot(|s| {
        Some((
            eval_snapshot_is_manager(s, uid),
            eval_snapshot_granted_root(s, uid),
            eval_snapshot_should_umount(s, uid),
        ))
    });

    if let Some((is_manager, granted_opt, umount_opt)) = snap_res {
        let granted = granted_opt.unwrap_or_else(|| {
            supported_driver_fd().is_some_and(|fd| uid_granted_root_ioctl(fd, uid))
        });
        let should_umount = umount_opt.unwrap_or_else(|| {
            supported_driver_fd().is_some_and(|fd| uid_should_umount_ioctl(fd, uid))
        });
        return (is_manager, granted, should_umount);
    }

    match supported_driver_fd() {
        Some(fd) => (
            uid_is_manager_ioctl(fd, uid),
            uid_granted_root_ioctl(fd, uid),
            uid_should_umount_ioctl(fd, uid),
        ),
        None => (false, false, false),
    }
}

fn has_zygote_next_at(path: &Path) -> bool {
    path.exists()
}

#[cfg_attr(not(any(target_pointer_width = "64", test)), allow(dead_code))]
fn has_unmanaged_zygote32_with(
    is_64bit_build: bool,
    ro_zygote: &str,
    app_process32_exists: bool,
    zygiskd32_exists: bool,
) -> bool {
    if !is_64bit_build || zygiskd32_exists || !app_process32_exists {
        return false;
    }
    let trimmed = ro_zygote.trim();
    trimmed.is_empty() || trimmed.contains("32")
}

#[cfg(target_pointer_width = "64")]
fn has_unmanaged_zygote32() -> bool {
    let ro_zygote = crate::utils::get_property("ro.zygote").unwrap_or_default();
    has_unmanaged_zygote32_with(
        true,
        &ro_zygote,
        Path::new("/system/bin/app_process32").exists(),
        false,
    )
}

#[cfg(not(target_pointer_width = "64"))]
fn has_unmanaged_zygote32() -> bool {
    false
}

fn umount_fallback_reason() -> Option<&'static str> {
    *UMOUNT_FALLBACK_REASON.get_or_init(|| {
        if has_zygote_next_at(Path::new(ZYGOTE_NEXT_PATH)) {
            Some("zygote_next")
        } else if has_unmanaged_zygote32() {
            Some("unmanaged zygote32")
        } else {
            None
        }
    })
}

/// Toggles KernelSU's in-kernel per-app module unmount (`kernel_umount`).
///
/// On Android <= 16 (API <= 36) without an unmanaged 32-bit Zygote, NyaZygisk handles
/// mount cleanup for all `app_process` children via its Clean mount namespace
/// (`setns(CLONE_NEWNS)`), so KernelSU's in-kernel `kernel_umount` is turned off to avoid
/// out-of-step or double unmounts.
///
/// On Android 17+ (`zygote_next`) or dual-ABI 64-bit-only installs (`zygote32`),
/// `kernel_umount` is preserved as fallback.
pub fn disable_kernel_umount() {
    let Some(fd) = supported_driver_fd() else {
        return;
    };

    if let Some(reason) = umount_fallback_reason() {
        UMOUNT_FALLBACK_LOGGED.call_once(|| {
            info!("preserving KSU kernel_umount ({})", reason);
        });
        return;
    }

    if let Ok((value, supported)) = get_feature_ioctl(fd, KSU_FEATURE_KERNEL_UMOUNT) {
        if (supported & KSU_FEATURE_FLAG_SUPPORTED) == 0
            || (supported & KSU_FEATURE_FLAG_FORCED) != 0
            || value == 0
        {
            return;
        }
    }

    match set_feature_ioctl(fd, KSU_FEATURE_KERNEL_UMOUNT, 0) {
        Ok(()) => info!("KSU kernel_umount disabled"),
        Err(error) => warn!("KSU kernel_umount disable failed: {}", error),
    }
}

// --- `ioctl` Implementation Details ---

/// Scans `/proc/self/fd` to find an existing driver file descriptor.
/// This is an important optimization to avoid the `reboot` syscall if the fd
/// has already been opened, for example, by a parent process.
fn scan_driver_fd() -> Option<RawFd> {
    let fd_dir = fs::read_dir("/proc/self/fd").ok()?;
    for entry in fd_dir.flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            if target.to_string_lossy().contains("[ksu_driver]") {
                return entry.file_name().to_string_lossy().parse().ok();
            }
        }
    }
    None
}

fn set_fd_cloexec(fd: RawFd) {
    // SAFETY: `fcntl(F_GETFD/F_SETFD)` on a valid non-negative fd prevents `[ksu_driver]`
    // inheritance across `fork()+exec` (companions, `nsdaemon`, `uname`).
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

/// Initializes the driver file descriptor. It first attempts to scan for an
/// existing one and falls back to the `reboot` syscall "secret knock" if none is found.
/// Ensures `FD_CLOEXEC` is set on both paths so child processes never inherit `[ksu_driver]`.
fn init_driver_fd() -> Option<DriverFd> {
    if let Some(fd) = scan_driver_fd() {
        set_fd_cloexec(fd);
        return Some(DriverFd { fd, owned: false });
    }

    let mut fd: RawFd = -1;
    unsafe {
        // Safety: This is a raw syscall. The kernel expects specific magic numbers
        // and a valid pointer to write the resulting file descriptor into.
        libc::syscall(
            libc::SYS_reboot,
            KSU_INSTALL_MAGIC1 as libc::c_ulong,
            KSU_INSTALL_MAGIC2 as libc::c_ulong,
            0 as libc::c_ulong,
            (&raw mut fd) as libc::c_ulong,
        );
    }
    if fd >= 0 {
        set_fd_cloexec(fd);
        Some(DriverFd { fd, owned: true })
    } else {
        None
    }
}

/// Probes the 16-byte `KSU_IOCTL_GET_INFO_16` (`0x80104B02`) first for variant KSU kernels
/// (e.g. SukiSU, BakaSU), falling back to standard `KSU_IOCTL_GET_INFO` (`0x80004B02`).
/// Does not enforce `uapi_version >= 7` so kernels like BakaSU (`uapi_version = 6`) stay supported.
fn query_info_ioctl(fd: RawFd) -> Option<KsuInfo> {
    let mut cmd16 = KsuGetInfoCmd16 {
        version: 0,
        flags: 0,
        features: 0,
        uapi_version: 0,
    };
    if ksuctl_ioctl(fd, KSU_IOCTL_GET_INFO_16, &mut cmd16).is_ok() {
        let ver = cmd16.version as i32;
        if ver > 0 {
            return Some(KsuInfo {
                version: ver,
                uapi_version: Some(cmd16.uapi_version),
            });
        }
    }
    let mut cmd = KsuGetInfoCmd {
        version: 0,
        flags: 0,
        features: 0,
    };
    if ksuctl_ioctl(fd, KSU_IOCTL_GET_INFO, &mut cmd).is_ok() {
        let ver = cmd.version as i32;
        if ver > 0 {
            return Some(KsuInfo {
                version: ver,
                uapi_version: None,
            });
        }
    }
    None
}

/// A safe, generic wrapper around the `ioctl` syscall, matching the style of the
/// official KernelSU Manager for consistency.
fn ksuctl_ioctl<T>(fd: RawFd, request: u32, arg: *mut T) -> std::io::Result<()> {
    // Safety: FFI call. `fd` must be a valid file descriptor, and `arg` must
    // point to a valid memory region for a `#[repr(C)]` struct.
    let ret = unsafe { libc::ioctl(fd, request as _, arg) };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn next_snapshot_capacity(capacity: usize, kernel_count: u32) -> Option<usize> {
    let max_cap = u16::MAX as usize;
    let min_cap = capacity.saturating_mul(2).min(max_cap);
    let next_cap = (kernel_count as usize).clamp(min_cap, max_cap);
    (next_cap > capacity).then_some(next_cap)
}

fn fetch_uid_policy_snapshot_with<F>(mut ioctl_fn: F) -> std::io::Result<KsuPolicySnapshot>
where
    F: FnMut(&mut KsuGetUidPolicySnapshotCmd, &mut [KsuUidPolicyEntry]) -> std::io::Result<()>,
{
    let mut capacity: usize = 256;
    for _ in 0..4 {
        let mut buf = vec![
            KsuUidPolicyEntry {
                uid: 0,
                allow_su: 0,
                umount_modules: 0,
                reserved: 0,
            };
            capacity
        ];
        let mut cmd = KsuGetUidPolicySnapshotCmd {
            entries: buf.as_mut_ptr() as usize as u64,
            generation: 0,
            capacity: capacity as u32,
            count: 0,
            manager_appid: u32::MAX,
            default_umount_modules: 0,
            reserved: [0; 3],
        };
        match ioctl_fn(&mut cmd, &mut buf) {
            Ok(()) => {
                let count = cmd.count as usize;
                if count > buf.len() {
                    if count <= u16::MAX as usize
                        && let Some(next_cap) = next_snapshot_capacity(capacity, cmd.count)
                    {
                        capacity = next_cap;
                        continue;
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "KSU policy snapshot count {} exceeded buffer length {}",
                            cmd.count,
                            buf.len()
                        ),
                    ));
                }
                let mut entries = HashMap::with_capacity(count);
                for entry in buf.iter().take(count) {
                    entries.insert(
                        entry.uid,
                        (entry.allow_su != 0, entry.umount_modules != 0),
                    );
                }
                return Ok(KsuPolicySnapshot {
                    generation: cmd.generation,
                    manager_appid: cmd.manager_appid,
                    default_umount_modules: cmd.default_umount_modules != 0,
                    entries,
                });
            }
            Err(err) if err.raw_os_error() == Some(libc::ENOSPC) => {
                let Some(next_cap) = next_snapshot_capacity(capacity, cmd.count) else {
                    return Err(err);
                };
                capacity = next_cap;
            }
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
}

/// Queries the UAPI v7 UID policy snapshot through the modern ioctl interface.
fn fetch_uid_policy_snapshot(fd: RawFd) -> std::io::Result<KsuPolicySnapshot> {
    fetch_uid_policy_snapshot_with(|cmd, _buf| {
        ksuctl_ioctl(fd, KSU_IOCTL_GET_UID_POLICY_SNAPSHOT, cmd)
    })
}

fn open_uid_policy_event_fd(fd: RawFd, generation: u64) -> std::io::Result<OwnedFd> {
    let mut cmd = KsuGetUidPolicyEventFdCmd {
        generation,
        flags: 0,
        reserved: 0,
    };
    // SAFETY: `KSU_IOCTL_GET_UID_POLICY_EVENT_FD` takes a `KsuGetUidPolicyEventFdCmd` pointer
    // and returns a newly allocated `CLOEXEC` anon-inode fd directly (or `-1` with errno).
    let raw = unsafe {
        libc::ioctl(
            fd,
            KSU_IOCTL_GET_UID_POLICY_EVENT_FD as _,
            (&raw mut cmd).cast::<libc::c_void>(),
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created fd owned exclusively by this caller.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(owned.as_raw_fd());
    // SAFETY: Require `O_NONBLOCK` so `drain_policy_events()` can never deadlock the watcher loop.
    unsafe {
        let fl = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
        if fl < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(owned)
}

fn get_feature_ioctl(fd: RawFd, feature_id: u32) -> std::io::Result<(u64, u8)> {
    let mut cmd = KsuGetFeatureCmd {
        feature_id,
        value: 0,
        supported: 0,
    };
    ksuctl_ioctl(fd, KSU_IOCTL_GET_FEATURE, &mut cmd)?;
    Ok((cmd.value, cmd.supported))
}

/// Updates a KernelSU feature through the modern ioctl interface.
fn set_feature_ioctl(fd: RawFd, feature_id: u32, value: u64) -> std::io::Result<()> {
    let mut cmd = KsuSetFeatureCmd { feature_id, value };
    ksuctl_ioctl(fd, KSU_IOCTL_SET_FEATURE, &mut cmd)
}

/// `ioctl` implementation for checking if a UID has root.
fn uid_granted_root_ioctl(fd: RawFd, uid: i32) -> bool {
    let mut cmd = KsuUidGrantedRootCmd {
        uid: uid as u32,
        granted: 0,
    };
    ksuctl_ioctl(fd, KSU_IOCTL_UID_GRANTED_ROOT, &mut cmd)
        .map(|_| cmd.granted != 0)
        .unwrap_or(false)
}

/// `ioctl` implementation for checking if a UID should have mounts unmounted.
fn uid_should_umount_ioctl(fd: RawFd, uid: i32) -> bool {
    let mut cmd = KsuUidShouldUmountCmd {
        uid: uid as u32,
        should_umount: 0,
    };
    ksuctl_ioctl(fd, KSU_IOCTL_UID_SHOULD_UMOUNT, &mut cmd)
        .map(|_| cmd.should_umount != 0)
        .unwrap_or(false)
}

/// `ioctl` implementation for checking if a UID is the manager app (multi-user app_id match).
fn uid_is_manager_ioctl(fd: RawFd, uid: i32) -> bool {
    if IOCTL_MANAGER_UID_UNSUPPORTED.load(Ordering::Relaxed) {
        return false;
    }
    let mut cmd = KsuGetManagerUidCmd { uid: 0 };
    match ksuctl_ioctl(fd, KSU_IOCTL_GET_MANAGER_UID, &mut cmd) {
        Ok(()) => is_same_app_id(uid, cmd.uid),
        Err(err) => {
            if matches!(err.raw_os_error(), Some(libc::ENOTTY | libc::EINVAL)) {
                IOCTL_MANAGER_UID_UNSUPPORTED.store(true, Ordering::Relaxed);
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_zygote_next_binary_presence() {
        let base = std::env::temp_dir().join(format!(
            "nyazygisk_zygote_next_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let fake_bin = base.join("zygote_next");
        assert!(!has_zygote_next_at(&fake_bin));
        fs::write(&fake_bin, b"").unwrap();
        assert!(has_zygote_next_at(&fake_bin));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn manager_app_id_matches_across_android_users() {
        assert!(is_same_app_id(10123, 10123));
        assert!(is_same_app_id(110123, 10123));
        assert!(is_same_app_id(1010123, 10123));
        assert!(is_same_app_id(10123, 110123));
        assert!(!is_same_app_id(110124, 10123));
        assert!(!is_same_app_id(-1, 10123));
        // Standard KSU invalid manager sentinel (`u32::MAX`)
        assert!(!is_same_app_id(67295, u32::MAX));
        assert!(!is_same_app_id(167295, u32::MAX));
        // BakaSU `u16` invalid manager sentinel (`u16::MAX` = 65535)
        assert!(!is_same_app_id(65535, u16::MAX as u32));
        assert!(!is_same_app_id(165535, u16::MAX as u32));
    }

    #[test]
    fn classifies_ioctl_and_legacy_versions_with_ksud_guard() {
        assert_eq!(classify_ioctl_version(0, true), None);
        assert_eq!(classify_ioctl_version(-1, true), None);
        assert_eq!(classify_ioctl_version(10940, false), None);
        assert_eq!(classify_ioctl_version(35309, false), None);
        assert_eq!(classify_ioctl_version(10940, true), Some(Version::TooOld));
        assert_eq!(classify_ioctl_version(19999, true), Some(Version::TooOld));
        assert_eq!(classify_ioctl_version(20000, true), Some(Version::Supported));
        assert_eq!(classify_ioctl_version(35309, true), Some(Version::Supported));

        assert_eq!(classify_legacy_prctl_version(0, true), None);
        assert_eq!(classify_legacy_prctl_version(12000, false), None);
        assert_eq!(classify_legacy_prctl_version(35000, false), None);
        assert_eq!(classify_legacy_prctl_version(12000, true), Some(Version::TooOld));
        assert_eq!(classify_legacy_prctl_version(35000, true), Some(Version::TooOld));
    }

    #[test]
    fn detects_unmanaged_zygote32_for_dual_abi_guard() {
        assert!(has_unmanaged_zygote32_with(true, "zygote64_32", true, false));
        assert!(has_unmanaged_zygote32_with(true, "zygote32_64", true, false));
        assert!(has_unmanaged_zygote32_with(true, "", true, false));
        assert!(!has_unmanaged_zygote32_with(true, "zygote64", true, false));
        assert!(!has_unmanaged_zygote32_with(true, "zygote64_32", false, false));
        assert!(!has_unmanaged_zygote32_with(true, "zygote64_32", true, true));
        assert!(!has_unmanaged_zygote32_with(false, "zygote32", true, false));
    }

    #[test]
    fn snapshot_capacity_clamps_safely_without_panic() {
        assert_eq!(next_snapshot_capacity(256, 300), Some(512));
        assert_eq!(next_snapshot_capacity(256, 35_000), Some(35_000));
        // Previously panicked because `35_000 * 2 > u16::MAX` made `clamp(min, max)` invalid.
        assert_eq!(next_snapshot_capacity(35_000, 35_001), Some(u16::MAX as usize));
        assert_eq!(next_snapshot_capacity(u16::MAX as usize, 70_000), None);
        assert_eq!(next_snapshot_capacity(u16::MAX as usize, 0), None);
    }

    #[test]
    fn fetch_snapshot_retries_enospc_and_truncated_ok_and_rejects_oversized() {
        // Case 1: ENOSPC with capacity > 32767 grows cleanly to u16::MAX without panicking.
        let mut calls = 0usize;
        let snap = fetch_uid_policy_snapshot_with(|cmd, buf| {
            calls += 1;
            if calls == 1 {
                cmd.count = 35_000;
                return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
            }
            if calls == 2 {
                assert_eq!(buf.len(), 35_000);
                cmd.count = 35_001;
                return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
            }
            assert_eq!(buf.len(), u16::MAX as usize);
            cmd.generation = 9;
            cmd.manager_appid = 10200;
            cmd.default_umount_modules = 1;
            cmd.count = 1;
            buf[0] = KsuUidPolicyEntry {
                uid: 10100,
                allow_su: 1,
                umount_modules: 0,
                reserved: 0,
            };
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(snap.generation, 9);
        assert_eq!(snap.entries.get(&10100), Some(&(true, false)));

        // Case 2: Ok(()) with cmd.count > buf.len() (<= u16::MAX) retries instead of truncating.
        let mut trunc_calls = 0usize;
        let snap2 = fetch_uid_policy_snapshot_with(|cmd, buf| {
            trunc_calls += 1;
            if trunc_calls == 1 {
                cmd.count = 400;
                return Ok(());
            }
            assert!(buf.len() >= 400);
            cmd.count = 1;
            buf[0] = KsuUidPolicyEntry {
                uid: 10500,
                allow_su: 0,
                umount_modules: 1,
                reserved: 0,
            };
            Ok(())
        })
        .unwrap();
        assert_eq!(trunc_calls, 2);
        assert_eq!(snap2.entries.get(&10500), Some(&(false, true)));

        // Case 3: Ok(()) with cmd.count > u16::MAX returns InvalidData.
        let err = fetch_uid_policy_snapshot_with(|cmd, _buf| {
            cmd.count = (u16::MAX as u32) + 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn evaluates_uapi_v7_policy_snapshot_semantics() {
        let mut entries = HashMap::new();
        entries.insert(10100, (true, false));
        entries.insert(10101, (false, true));
        entries.insert(10102, (false, false));

        let snap = KsuPolicySnapshot {
            generation: 5,
            manager_appid: 10200,
            default_umount_modules: true,
            entries,
        };

        // Shell UID bypasses snapshot so `allow_shell` is queried live.
        assert_eq!(eval_snapshot_granted_root(&snap, SHELL_UID), None);
        assert_eq!(eval_snapshot_should_umount(&snap, SHELL_UID), None);

        // Root UID (0) always has root; forbidden system UIDs (1..2000 and != 1000) never receive root from snapshot.
        assert_eq!(eval_snapshot_granted_root(&snap, 0), Some(true));
        assert_eq!(eval_snapshot_granted_root(&snap, 1001), Some(false));
        assert_eq!(eval_snapshot_granted_root(&snap, -1), Some(false));

        // System UID (1000) consults the snapshot table like regular UIDs.
        assert_eq!(eval_snapshot_granted_root(&snap, SYSTEM_UID), Some(false));

        // Manager app matches across Android users and is never unmounted.
        assert!(eval_snapshot_is_manager(&snap, 10200));
        assert!(eval_snapshot_is_manager(&snap, 110200));
        assert!(!eval_snapshot_is_manager(&snap, 10100));
        assert_eq!(eval_snapshot_granted_root(&snap, 110200), Some(true));
        assert_eq!(eval_snapshot_should_umount(&snap, 110200), Some(false));

        // Explicit entries override defaults; unrecorded UIDs inherit `default_umount_modules`.
        assert_eq!(eval_snapshot_granted_root(&snap, 10100), Some(true));
        assert_eq!(eval_snapshot_should_umount(&snap, 10100), Some(false));
        assert_eq!(eval_snapshot_granted_root(&snap, 10101), Some(false));
        assert_eq!(eval_snapshot_should_umount(&snap, 10101), Some(true));
        assert_eq!(eval_snapshot_should_umount(&snap, 10102), Some(false));
        assert_eq!(eval_snapshot_granted_root(&snap, 10999), Some(false));
        assert_eq!(eval_snapshot_should_umount(&snap, 10999), Some(true));

        // `effective_eq` ignores generation bumps when effective policy is unchanged.
        let same_policy = KsuPolicySnapshot {
            generation: 6,
            ..snap.clone()
        };
        assert!(snap.effective_eq(&same_policy));

        let changed_default = KsuPolicySnapshot {
            default_umount_modules: false,
            ..snap.clone()
        };
        assert!(!snap.effective_eq(&changed_default));
    }
}
