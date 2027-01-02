// src/root_impl/mod.rs

//! A module for detecting and interfacing with the underlying root solution.
//!
//! It supports APatch, KernelSU, and Magisk. The active root solution is detected
//! once at startup and cached for all subsequent calls.

pub(crate) mod apatch;
pub(crate) mod kernelsu;
pub(crate) mod magisk;

use std::sync::OnceLock;

/// Represents the detected root solution on the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootImpl {
    /// No supported root solution was found.
    None,
    /// A supported root solution was found, but its version is too old.
    TooOld,
    /// Multiple conflicting root solutions were detected.
    Multiple,
    /// APatch is the active root solution.
    APatch,
    /// KernelSU is the active root solution.
    KernelSU,
    /// Magisk is the active root solution.
    Magisk,
}

/// A thread-safe, lazily initialized static variable holding the detected `RootImpl`.
static ROOT_IMPL: OnceLock<RootImpl> = OnceLock::new();

/// Probes the system to detect which root solution is active.
///
/// This function should only be called once. `get()` handles this logic automatically.
fn detect_root() -> RootImpl {
    let apatch_version = apatch::detect_version();
    let ksu_version = kernelsu::detect_version();
    let magisk_version = magisk::detect_version();

    let mut found = Vec::new();
    if apatch_version.is_some() {
        found.push("APatch");
    }
    if ksu_version.is_some() {
        found.push("KernelSU");
    }
    if magisk_version.is_some() {
        found.push("Magisk");
    }

    if found.len() > 1 {
        log::warn!("Multiple root implementations detected: {}", found.join(", "));
        return RootImpl::Multiple;
    }

    if let Some(version) = apatch_version {
        return match version {
            apatch::Version::Supported => RootImpl::APatch,
            apatch::Version::TooOld => RootImpl::TooOld,
        };
    }
    if let Some(version) = ksu_version {
        return match version {
            kernelsu::Version::Supported => RootImpl::KernelSU,
            kernelsu::Version::TooOld => RootImpl::TooOld,
        };
    }
    if let Some(version) = magisk_version {
        return match version {
            magisk::Version::Supported => RootImpl::Magisk,
            magisk::Version::TooOld => RootImpl::TooOld,
        };
    }

    RootImpl::None
}

/// Performs the root detection and caches the result.
/// This must be called once near startup before any other functions in this module are used.
pub fn setup() {
    let detected = detect_root();
    ROOT_IMPL
        .set(detected)
        .expect("setup() should only be called once");
    match detected {
        RootImpl::APatch => apatch::init(),
        RootImpl::KernelSU => kernelsu::init(),
        RootImpl::Magisk => magisk::init(),
        _ => {}
    }
}

/// Returns a reference to the detected root implementation.
/// Panics if `setup()` has not been called first.
pub fn get() -> &'static RootImpl {
    ROOT_IMPL
        .get()
        .expect("root_impl::setup() must be called before get()")
}

/// Returns whether the root backend's current flag query result is authoritative and safe
/// to persist in shared memory.
pub fn is_cacheable() -> bool {
    match get() {
        RootImpl::APatch => apatch::is_cacheable(),
        RootImpl::KernelSU => kernelsu::is_cacheable(),
        RootImpl::Magisk => magisk::is_cacheable(),
        _ => true,
    }
}

/// Returns the detected KernelSU UAPI version when exposed by the kernel driver.
pub fn ksu_uapi_version() -> Option<u32> {
    if matches!(get(), RootImpl::KernelSU) {
        kernelsu::uapi_version()
    } else {
        None
    }
}

/// Returns true when KernelSU UAPI v7 snapshot + eventfd policy caching is active.
pub fn ksu_policy_cache_active() -> bool {
    matches!(get(), RootImpl::KernelSU) && kernelsu::policy_cache_ready()
}

/// Checks if a given UID has been granted root privileges by the active root manager.
#[allow(dead_code)]
pub fn uid_granted_root(uid: i32) -> bool {
    match get() {
        RootImpl::APatch => apatch::uid_granted_root(uid),
        RootImpl::KernelSU => kernelsu::uid_granted_root(uid),
        RootImpl::Magisk => magisk::uid_granted_root(uid),
        _ => false,
    }
}

/// Checks if mounts should be hidden (unmounted) for a given UID.
#[allow(dead_code)]
pub fn uid_should_umount(uid: i32) -> bool {
    match get() {
        RootImpl::APatch => apatch::uid_should_umount(uid),
        RootImpl::KernelSU => kernelsu::uid_should_umount(uid),
        RootImpl::Magisk => magisk::uid_should_umount(uid),
        _ => false,
    }
}

/// Takes ownership of per-app module unmounting from the active root solution.
///
/// NyaZygisk prepares and selects clean mount namespaces itself.
/// Root solutions that also unmount in parallel must therefore be disabled
/// to preserve the exclusions applied by NyaZygisk's mount policy.
pub fn take_over_umount() {
    if matches!(get(), RootImpl::KernelSU) {
        kernelsu::disable_kernel_umount();
    }
}

/// Checks if a given UID belongs to the active root manager application.
#[allow(dead_code)]
pub fn uid_is_manager(uid: i32) -> bool {
    match get() {
        RootImpl::APatch => apatch::uid_is_manager(uid),
        RootImpl::KernelSU => kernelsu::uid_is_manager(uid),
        RootImpl::Magisk => magisk::uid_is_manager(uid),
        _ => false,
    }
}

/// Queries `(is_manager, granted_root, should_umount)` atomically from the active root backend.
pub fn query_uid_policy(uid: i32) -> (bool, bool, bool) {
    match get() {
        RootImpl::APatch => apatch::query_uid_policy(uid),
        RootImpl::KernelSU => kernelsu::query_uid_policy(uid),
        RootImpl::Magisk => magisk::query_uid_policy(uid),
        _ => (false, false, false),
    }
}
