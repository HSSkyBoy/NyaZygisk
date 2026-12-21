// src/root_impl/kernelsu.rs

//! Detection and interaction logic for the KernelSU root solution.
//!
//! This module provides a unified API to interface with KernelSU, abstracting away the
//! underlying communication details. It is designed with backwards compatibility in mind,
//! supporting both the modern `ioctl` interface and the legacy `prctl` interface.
//!
//! The core design revolves around a one-shot detection mechanism. On the first call to
//! any function in this module, `detect_version`'s initialization logic runs once.
//! It first attempts to connect using the modern `ioctl` method. If that fails, it falls
//! back to the legacy `prctl` method. The result of this detection—including the determined
//! communication method and version status—is cached globally for the lifetime of the process.
//! All subsequent calls are then dispatched to the correct implementation instantly,
//! avoiding any repeated detection overhead.

use crate::constants::{MAX_KSU_VERSION, MIN_KSU_VERSION};
use log::{info, warn};
use std::ffi::c_char;
use std::fs;
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::{
    Once, OnceLock,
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

// --- KernelSU Communication Method Enum & Cached State ---

/// Represents the detected communication method for the current KernelSU version.
/// This enum is central to dispatching calls to the correct implementation.
enum Method {
    /// Modern ioctl interface via a dedicated file descriptor. Held in `KSU_RESULT`
    /// for the process lifetime once detection succeeds.
    Ioctl(DriverFd),
    /// Legacy prctl interface, used by older KernelSU versions.
    Prctl,
}

/// Represents the complete, immutable result of the one-time detection process.
/// Caching this entire struct ensures all necessary information is available atomically.
struct DetectionResult {
    /// The communication channel to use (ioctl or prctl).
    method: Method,
    /// The determined version status of KernelSU.
    version: Version,
}

/// Lazily initialized detection result. This `OnceLock` is the cornerstone of the module's
/// one-shot detection and caching strategy. It ensures that the detection logic is
/// thread-safe and executes exactly once.
static KSU_RESULT: OnceLock<Option<DetectionResult>> = OnceLock::new();

/// Path to the Android 17 (API 37+) Rust native isolated-service zygote binary.
const ZYGOTE_NEXT_PATH: &str = "/system/bin/zygote_next";
static HAS_ZYGOTE_NEXT: OnceLock<bool> = OnceLock::new();
static ZYGOTE_NEXT_UMOUNT_LOGGED: Once = Once::new();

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

/// KernelSU feature identifier for in-kernel per-app module unmounting.
const KSU_FEATURE_KERNEL_UMOUNT: u32 = 1;
const KSU_FEATURE_FLAG_SUPPORTED: u8 = 1 << 0;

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

// --- Legacy `prctl` Interface Constants ---

/// The magic number identifying KernelSU-specific prctl commands.
const KERNEL_SU_OPTION: i32 = 0xdeadbeefu32 as i32;
/// prctl command codes for the legacy interface.
const CMD_GET_VERSION: usize = 2;
const CMD_UID_GRANTED_ROOT: usize = 12;
const CMD_UID_SHOULD_UMOUNT: usize = 13;
const CMD_GET_MANAGER_UID: usize = 16;
/// Special prctl command to detect KernelSU variants (e.g., "Next").
const CMD_HOOK_MODE: usize = 0xC0DEAD1A;

/// Represents detected variants of KernelSU, which had slightly different behavior
/// in the legacy prctl implementation.
#[derive(Clone, Copy, Debug)]
enum KernelSuVariant {
    Official,
    Next,
}

/// Lazily initialized variant for the legacy prctl method. Only used if fallback occurs.
static LEGACY_VARIANT: OnceLock<KernelSuVariant> = OnceLock::new();
/// Lazily initialized capability flag for the legacy prctl method. Only used if fallback occurs.
static LEGACY_SUPPORTS_MANAGER_UID: OnceLock<bool> = OnceLock::new();
/// Cached negative flag when the kernel driver rejects `KSU_IOCTL_GET_MANAGER_UID` with `ENOTTY`/`EINVAL`.
static IOCTL_MANAGER_UID_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

fn is_same_app_id(uid: i32, manager_uid: u32) -> bool {
    if manager_uid == u32::MAX {
        return false;
    }
    u32::try_from(uid).is_ok_and(|u| (u % PER_USER_RANGE) == (manager_uid % PER_USER_RANGE))
}

/// Represents the detected version status of KernelSU, independent of the communication method.
#[derive(Clone, Copy)]
pub enum Version {
    Supported,
    TooOld,
}

// --- Core Detection and Dispatch Logic ---

/// Detects if KernelSU is active and its version, determining the correct communication method.
/// This function implements the "ioctl-first, prctl-fallback" strategy and caches the result.
pub fn detect_version() -> Option<Version> {
    // `get_or_init` ensures the complex detection logic within the closure runs exactly once.
    // The closure's return value of type `Option<DetectionResult>` is then cached in `KSU_RESULT`.
    let result = KSU_RESULT.get_or_init(|| {
        // --- Stage 1: Attempt to use the modern ioctl interface ---
        // This is the preferred method for modern KernelSU versions.
        // If probing fails or `ksud` is absent, `driver_fd` drops here and closes any fd
        // opened via `SYS_reboot`.
        if let Some(driver_fd) = init_driver_fd() {
            if let Some(version_code) = query_info_version_ioctl(driver_fd.as_raw_fd()) {
                if MIN_KSU_VERSION <= version_code && Path::new("/data/adb/ksud").exists() {
                    if version_code > MAX_KSU_VERSION {
                        warn!("Support for current KernelSU (variant) could be incomplete")
                    }
                    // Version is supported and ksud exists. Cache the result and finish.
                    return Some(DetectionResult {
                        method: Method::Ioctl(driver_fd),
                        version: Version::Supported,
                    });
                } else if version_code < MIN_KSU_VERSION {
                    // Version is too old but detected. Cache the result and finish.
                    return Some(DetectionResult {
                        method: Method::Ioctl(driver_fd),
                        version: Version::TooOld,
                    });
                }
                // If ksud is missing, `driver_fd` drops cleanly and prctl fallback runs.
            }
        }

        // --- Stage 2: Fallback to the legacy prctl interface ---
        // This block only executes if the ioctl method fails to yield a valid result.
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

        if version_code > 0 {
            // Success with prctl. We must now probe for legacy capabilities.
            init_legacy_variant_probe();
            let method = Method::Prctl;
            if MIN_KSU_VERSION <= version_code && Path::new("/data/adb/ksud").exists() {
                if version_code > MAX_KSU_VERSION {
                    warn!("Support for current KernelSU (variant) could be incomplete")
                }
                return Some(DetectionResult {
                    method,
                    version: Version::Supported,
                });
            } else if version_code < MIN_KSU_VERSION {
                return Some(DetectionResult {
                    method,
                    version: Version::TooOld,
                });
            }
        }

        // --- Stage 3: Failure ---
        // If both the ioctl and prctl methods fail, KernelSU is not detected.
        None
    });

    // After the cache is populated (or retrieved), map the cached `DetectionResult`
    // to this function's public return type, `Option<Version>`.
    result.as_ref().map(|r| r.version)
}

/// Checks if a UID has been granted root by KernelSU.
/// This is a high-level dispatcher function. It checks the cached detection result
/// and calls the appropriate low-level implementation.
pub fn uid_granted_root(uid: i32) -> bool {
    match KSU_RESULT.get().and_then(|opt| opt.as_ref()) {
        Some(result) => match &result.method {
            Method::Ioctl(driver) => uid_granted_root_ioctl(driver.as_raw_fd(), uid),
            Method::Prctl => uid_granted_root_prctl(uid),
        },
        None => false,
    }
}

/// Checks if a UID is on the unmount list in KernelSU.
/// This is a high-level dispatcher function.
pub fn uid_should_umount(uid: i32) -> bool {
    match KSU_RESULT.get().and_then(|opt| opt.as_ref()) {
        Some(result) => match &result.method {
            Method::Ioctl(driver) => uid_should_umount_ioctl(driver.as_raw_fd(), uid),
            Method::Prctl => uid_should_umount_prctl(uid),
        },
        None => false,
    }
}

/// Checks if a UID belongs to the KernelSU manager app.
/// This is a high-level dispatcher function.
pub fn uid_is_manager(uid: i32) -> bool {
    match KSU_RESULT.get().and_then(|opt| opt.as_ref()) {
        Some(result) => match &result.method {
            Method::Ioctl(driver) => uid_is_manager_ioctl(driver.as_raw_fd(), uid),
            Method::Prctl => uid_is_manager_prctl(uid),
        },
        None => false,
    }
}

fn has_zygote_next_at(path: &Path) -> bool {
    path.exists()
}

fn has_zygote_next() -> bool {
    *HAS_ZYGOTE_NEXT.get_or_init(|| has_zygote_next_at(Path::new(ZYGOTE_NEXT_PATH)))
}

/// Toggles KernelSU's in-kernel per-app module unmount (`kernel_umount`).
///
/// On Android <= 16 (API <= 36), NyaZygisk handles mount cleanup for all `app_process`
/// children via its Clean mount namespace (`setns(CLONE_NEWNS)`), so KernelSU's in-kernel
/// `kernel_umount` is turned off to avoid out-of-step or double unmounts (for example the
/// `/product` resource-overlay carve-out we deliberately preserve, see JingMatrix/NeoZygisk#26).
///
/// On Android 17+ (API 37+), `/system/bin/zygote_next` spawns native isolated services
/// outside `app_process`. Until dedicated `zygote_next` CleanNs isolation is implemented,
/// we leave KernelSU's `kernel_umount` enabled as fallback: `app_process` children still
/// switch into the Clean mount namespace (`unshare`/`setns`) before `setresuid` triggers
/// `kernel_umount`, while `zygote_next` children continue to receive `kernel_umount` coverage.
///
/// Only modern (ioctl) KernelSU exposes this feature; on legacy prctl KernelSU or any
/// other root solution this is a no-op.
pub fn disable_kernel_umount() {
    let Some(result) = KSU_RESULT.get().and_then(|result| result.as_ref()) else {
        return;
    };
    let Method::Ioctl(driver) = &result.method else {
        return;
    };
    let fd = driver.as_raw_fd();

    if has_zygote_next() {
        ZYGOTE_NEXT_UMOUNT_LOGGED.call_once(|| {
            info!(
                "{} detected (Android 17+ native isolated services); preserving KernelSU kernel_umount as fallback until native zygote_next isolation is implemented",
                ZYGOTE_NEXT_PATH
            );
        });
        return;
    }

    if let Ok((value, supported)) = get_feature_ioctl(fd, KSU_FEATURE_KERNEL_UMOUNT) {
        if (supported & KSU_FEATURE_FLAG_SUPPORTED) == 0 || value == 0 {
            return;
        }
    }

    match set_feature_ioctl(fd, KSU_FEATURE_KERNEL_UMOUNT, 0) {
        Ok(()) => info!("KernelSU kernel_umount disabled; NyaZygisk owns mount cleanup"),
        Err(error) => warn!("Failed to disable KernelSU kernel_umount: {}", error),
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
/// (e.g. SukiSU), falling back to standard `KSU_IOCTL_GET_INFO` (`0x80004B02`).
fn query_info_version_ioctl(fd: RawFd) -> Option<i32> {
    let mut cmd16 = KsuGetInfoCmd16 {
        version: 0,
        flags: 0,
        features: 0,
        uapi_version: 0,
    };
    if ksuctl_ioctl(fd, KSU_IOCTL_GET_INFO_16, &mut cmd16).is_ok() {
        let ver = cmd16.version as i32;
        if ver > 0 {
            return Some(ver);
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
            return Some(ver);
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

/// Queries a KernelSU feature's value and support flags through the modern ioctl interface.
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

// --- `prctl` Implementation Details ---

/// Probes and caches capabilities for the legacy prctl method.
/// This is necessary because the old API was not unified, and different KernelSU
/// versions or variants had different feature sets that must be detected at runtime.
fn init_legacy_variant_probe() {
    LEGACY_VARIANT.get_or_init(|| {
        let mut mode: [c_char; 16] = [0; 16];
        unsafe {
            // Safety: FFI call with all 5 variadic args cast to c_ulong.
            libc::prctl(
                KERNEL_SU_OPTION as libc::c_int,
                CMD_HOOK_MODE as libc::c_ulong,
                mode.as_mut_ptr() as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
        }
        if mode[0] != 0 {
            KernelSuVariant::Next
        } else {
            KernelSuVariant::Official
        }
    });

    LEGACY_SUPPORTS_MANAGER_UID.get_or_init(|| {
        let mut result_ok: i32 = 0;
        unsafe {
            // Safety: FFI call with all 5 variadic args cast to c_ulong.
            libc::prctl(
                KERNEL_SU_OPTION as libc::c_int,
                CMD_GET_MANAGER_UID as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                (&raw mut result_ok) as libc::c_ulong,
            );
        }
        // The prctl interface confirms support by writing back the magic number.
        result_ok as u32 == KERNEL_SU_OPTION as u32
    });
}

/// A safe wrapper for the legacy boolean `prctl` commands.
/// This function handles the specific API contract of the old interface, where
/// success is indicated by the kernel writing back a magic number.
fn ksu_prctl_bool_query(command: usize, uid: i32) -> Option<bool> {
    let mut result_payload: bool = false;
    let mut result_ok: u32 = 0;
    unsafe {
        // Safety: FFI call with all 5 variadic args cast to c_ulong.
        libc::prctl(
            KERNEL_SU_OPTION as libc::c_int,
            command as libc::c_ulong,
            uid as u32 as libc::c_ulong,
            (&raw mut result_payload) as libc::c_ulong,
            (&raw mut result_ok) as libc::c_ulong,
        );
    }
    if result_ok == KERNEL_SU_OPTION as u32 {
        Some(result_payload)
    } else {
        None
    }
}

/// `prctl` implementation for checking if a UID has root.
fn uid_granted_root_prctl(uid: i32) -> bool {
    ksu_prctl_bool_query(CMD_UID_GRANTED_ROOT, uid).unwrap_or(false)
}

/// `prctl` implementation for checking if a UID should have mounts unmounted.
fn uid_should_umount_prctl(uid: i32) -> bool {
    ksu_prctl_bool_query(CMD_UID_SHOULD_UMOUNT, uid).unwrap_or(false)
}

/// `prctl` implementation for checking if a UID is the manager app.
/// This function contains its own internal fallback, which was necessary due to the
/// inconsistencies of the old API.
fn uid_is_manager_prctl(uid: i32) -> bool {
    // First, try the most reliable method: asking the kernel directly.
    if *LEGACY_SUPPORTS_MANAGER_UID.get().unwrap_or(&false) {
        let mut manager_uid: u32 = 0;
        let mut result_ok: u32 = 0;
        unsafe {
            // Safety: FFI call with all 5 variadic args cast to c_ulong.
            libc::prctl(
                KERNEL_SU_OPTION as libc::c_int,
                CMD_GET_MANAGER_UID as libc::c_ulong,
                (&raw mut manager_uid) as libc::c_ulong,
                0 as libc::c_ulong,
                (&raw mut result_ok) as libc::c_ulong,
            );
        }
        if result_ok == KERNEL_SU_OPTION as u32 {
            return is_same_app_id(uid, manager_uid);
        }
    }

    // Fallback: if the kernel doesn't support the direct query, check the known package
    // paths on disk based on the detected variant. This is less reliable.
    let manager_path = match LEGACY_VARIANT.get() {
        Some(KernelSuVariant::Official) => "/data/user_de/0/me.weishu.kernelsu",
        Some(KernelSuVariant::Next) => "/data/user_de/0/com.rifsxd.ksunext",
        None => return false, // Should not happen if detect_version ran.
    };
    if let Ok(s) = rustix::fs::stat(manager_path) {
        return is_same_app_id(uid, s.st_uid);
    }
    false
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
        assert!(!is_same_app_id(67295, u32::MAX));
        assert!(!is_same_app_id(167295, u32::MAX));
    }
}
