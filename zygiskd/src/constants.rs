// src/constants.rs

//! Defines global constants, enums, and bitflags used throughout the project.

use bitflags::bitflags;
use konst::primitive::parse_i32;
use konst::unwrap_ctx;
use log::LevelFilter;
use num_enum::TryFromPrimitive;
use std::sync::atomic::AtomicU32;

// --- Versioning Constants ---
// These are set at compile time from environment variables.

/// The minimum compatible version of APatch.
pub const MIN_APATCH_VERSION: i32 = unwrap_ctx!(parse_i32(match option_env!("MIN_APATCH_VERSION") {
    Some(v) => v,
    None => "10762",
}));
/// The minimum compatible version of KernelSU.
pub const MIN_KSU_VERSION: i32 = unwrap_ctx!(parse_i32(match option_env!("MIN_KSU_VERSION") {
    Some(v) => v,
    None => "20000",
}));
/// The maximum compatible version of KernelSU.
pub const MAX_KSU_VERSION: i32 = unwrap_ctx!(parse_i32(match option_env!("MAX_KSU_VERSION") {
    Some(v) => v,
    None => "50000",
}));
/// The minimum compatible version of Magisk.
pub const MIN_MAGISK_VERSION: i32 = unwrap_ctx!(parse_i32(match option_env!("MIN_MAGISK_VERSION") {
    Some(v) => v,
    None => "26400",
}));
/// The version of the NeoZygisk daemon itself.
pub const ZKSU_VERSION: &str = match option_env!("ZKSU_VERSION") {
    Some(v) => v,
    None => "v2.7.0-dev",
};

/// 64-bit domain-separated FNV-1a build ID: hashes `"nyabld" || '\0' || version`.
/// Must match `zygiskd::Fnv1a64BuildId` in `loader/src/include/daemon.hpp` bit-for-bit.
pub const fn fnv1a64_build_id(version: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut i = 0;
    let domain = b"nyabld";
    while i < domain.len() {
        hash ^= domain[i] as u64;
        hash = hash.wrapping_mul(0x100000001b3);
        i += 1;
    }
    hash = hash.wrapping_mul(0x100000001b3);
    let bytes = version.as_bytes();
    let mut j = 0;
    while j < bytes.len() {
        hash ^= bytes[j] as u64;
        hash = hash.wrapping_mul(0x100000001b3);
        j += 1;
    }
    hash
}

/// Compile-time build identity shared between `zygiskd` and `libzygisk.so`.
pub const BUILD_ID: u64 = fnv1a64_build_id(ZKSU_VERSION);

// --- Configuration Constants ---

/// The maximum log level for the daemon. Set to `Trace` for debug builds and `Info` for release builds.
#[cfg(debug_assertions)]
pub const MAX_LOG_LEVEL: LevelFilter = LevelFilter::Trace;
#[cfg(not(debug_assertions))]
pub const MAX_LOG_LEVEL: LevelFilter = LevelFilter::Info;

/// The directory where Zygisk modules are stored. The same path under APatch, KernelSU
/// and Magisk, and already assumed absolute elsewhere (see `clean_mount_namespace`).
///
/// Named absolutely rather than resolved against the working directory, which a reinstall
/// or hot install invalidates by renaming the live module directory away.
pub const PATH_MODULES_DIR: &str = "/data/adb/modules";

/// Default runtime work directory (`/data/system_de/0/.nz` unless overridden at build time).
pub const DEFAULT_WORK_DIR: &str = match option_env!("WORK_DIRECTORY") {
    Some(v) => v,
    None => "/data/system_de/0/.nz",
};

/// Legacy file-socket filename inside the work directory (`<work_dir>/init_monitor`),
/// only removed if left behind by pre-abstract releases.
pub const MONITOR_SOCKET_NAME: &str = "init_monitor";
/// Exclusive flock filename inside the work directory (`<work_dir>/init_monitor.lock`),
/// matching `init_bridge::kLockName` for seamless hotinstall interoperability with v2.7.
pub const MONITOR_LOCK_NAME: &str = "init_monitor.lock";
/// Resident PID 1 lifecycle bridge library filename (`libsys_bridge.so`).
pub const BRIDGE_LIB_NAME: &str = "libsys_bridge.so";
/// Dynamic `zn_modules.txt` target file read by `libsys_bridge.so` (`<work_dir>/init_targets`).
pub const INIT_TARGETS_FILE_NAME: &str = "init_targets";
/// Cross-zygote flock filename inside the work directory (`<work_dir>/.ul`) used by
/// `DaemonSocketAction::AcquireUnshareLock` to serialize zygote64/zygote32 init unshare.
pub const UNSHARE_LOCK_NAME: &str = ".ul";
/// Per-boot random socket salt file inside the work directory (`<work_dir>/.salt`).
pub const SOCKET_SALT_NAME: &str = ".salt";
/// Per-boot marker indicating v2.7.1+ `libsys_bridge.so` (32-hex salted event socket)
/// was installed during the current boot (`<work_dir>/.bridge_v2`).
pub const BRIDGE_V2_MARKER_NAME: &str = ".bridge_v2";
/// Persistent bootloop sentinel written right before PID 1 `--init-agent` injection
/// and removed once the bridge proves live (`<work_dir>/.injecting`).
pub const INIT_INJECTING_SENTINEL: &str = ".injecting";
/// Persistent diagnostic note written when a stale `.injecting` sentinel is observed
/// across a reboot (`<work_dir>/.abort_msg`).
pub const INIT_ABORT_MSG: &str = ".abort_msg";

/// Exit codes returned by `zygisk-ptrace{64,32} trace ...`.
pub const TRACE_OK: i32 = 0;
#[allow(dead_code)]
pub const TRACE_FAILED: i32 = 1;
pub const TRACE_MAPPED_ONLY: i32 = 2;
pub const TRACE_DEFERRED: i32 = 3;
pub const TRACE_ROLLBACK_FAILED: i32 = 4;

// --- IPC Constants ---
// These are magic numbers used in communication with the controller.

/// IPC code indicating that Zygote has been successfully injected.
pub const ZYGOTE_INJECTED: i32 = 4;
/// IPC code for sending daemon status information.
pub const DAEMON_SET_INFO: i32 = 5;
/// IPC code for sending daemon error information.
pub const DAEMON_SET_ERROR_INFO: i32 = 6;
/// IPC code indicating that the Android system server has started.
pub const SYSTEM_SERVER_STARTED: i32 = 7;

/// Commands sent over the monitor's abstract UNIX datagram control socket.
#[derive(Debug, Eq, PartialEq, TryFromPrimitive, Copy, Clone)]
#[repr(i32)]
pub enum MonitorCommand {
    Start = 1,
    Stop = 2,
    Exit = 3,
    ZygoteInjected = 4,
    DaemonSetInfo = 5,
    DaemonSetErrorInfo = 6,
    SystemServerStarted = 7,
    Rearm = 8,
}

/// 1-byte reply returned by `MonitorCommand::Rearm`.
#[derive(Debug, Eq, PartialEq, TryFromPrimitive, Copy, Clone)]
#[repr(u8)]
pub enum RearmResult {
    Injecting = 0,
    AlreadyHooked = 1,
    NoZygote = 2,
    Failed = 3,
    Deferred = 4,
}

impl RearmResult {
    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Injecting => "Injecting",
            Self::AlreadyHooked => "AlreadyHooked",
            Self::NoZygote => "NoZygote",
            Self::Failed => "Failed",
            Self::Deferred => "Deferred",
        }
    }
}

/// Defines the set of actions that can be requested from the daemon over its main Unix socket.
#[derive(Debug, Eq, PartialEq, TryFromPrimitive, Copy, Clone)]
#[repr(u8)]
pub enum DaemonSocketAction {
    PingHeartbeat,
    GetProcessFlags,
    CacheMountNamespace,
    UpdateMountNamespace,
    ReadModules,
    RequestCompanionSocket,
    GetModuleDir,
    ZygoteRestart,
    SystemServerStarted,
    GetSharedMemoryFd,
    RequestZnCompanionSocket,
    GetZnPlan,
    ReportZnModule,
    /// Rebuild the module snapshot from disk and acknowledge with 1 (ok) or 0 (kept the
    /// previous snapshot).
    RefreshModules,
    /// Register a `SOCK_DGRAM` broker socketpair end created in `hyos_spawner` so
    /// specialized app children can request ZN companion streams via `SCM_RIGHTS`
    /// without connecting to `cp64.sock`.
    RegisterZnCompanionBroker,
    /// Same target plan as `GetZnPlan`, but backed by regular files labeled
    /// `u:object_r:system_lib_file:s0` (with `u:object_r:system_file:s0` fallback) under
    /// `<TMP_PATH>/zn_libs` (passed to the target as an open fd, never by path) for
    /// non-zygote services whose SELinux domain forbids `su:memfd_file`.
    GetZnFilePlan,
    /// Acquires an exclusive cross-zygote `flock` on `<TMP_PATH>/.ul` held for the
    /// lifetime of the connection. Must stay last to match `SocketAction` in `daemon.hpp`.
    AcquireUnshareLock,
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ProcessFlags: u32 {
        /// The process has been granted root privileges.
        const PROCESS_GRANTED_ROOT = 1 << 0;
        /// The process is on the denylist and module mounts should be hidden.
        const PROCESS_ON_DENYLIST = 1 << 1;
        /// The process is a user app on the exclusion list and must not load any module.
        const PROCESS_EXCLUDED = 1 << 26;
        /// The process is the root manager application itself.
        const PROCESS_IS_MANAGER = 1 << 27;
        /// The active root solution is APatch.
        const PROCESS_ROOT_IS_APATCH = 1 << 28;
        /// The active root solution is KernelSU.
        const PROCESS_ROOT_IS_KSU = 1 << 29;
        /// The active root solution is Magisk.
        const PROCESS_ROOT_IS_MAGISK = 1 << 30;
    }
}
// --- Shared Memory ---
pub const SHM_HASH_MAP_SIZE: usize = 8192; // Must remain a power of two for hashing

#[repr(C)]
pub struct ShmEntry {
    pub uid: AtomicU32,
    pub flags: AtomicU32,
}

#[repr(C)]
pub struct ShmLayout {
    pub version: AtomicU32,
    pub entries: [ShmEntry; SHM_HASH_MAP_SIZE],
}
