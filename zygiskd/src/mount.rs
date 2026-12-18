// src/mount.rs

//! Manages Linux mount namespaces for the NeoZygisk daemon.
//!
//! This module provides a unified API for caching, cleaning, and switching
//! between different mount namespaces, which is crucial for isolating Zygisk
//! modules and providing them with a clean environment.

use anyhow::{Result, bail};
use log::{debug, trace, warn};
use rustix::thread as rustix_thread;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Error};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicU64, Ordering},
};

const ROOT_SOURCES: &[&str] = &["magisk", "KSU", "APatch", "kpatch"];
const HELPER_POLL_TIMEOUT_MS: i32 = 5000;
const REFRESH_POLL_TIMEOUT_MS: i32 = 2500;
const MAX_UNMOUNT_PATH_BYTES: usize = 4096;

/// Represents the two types of mount namespaces the daemon manages.
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
#[repr(u8)]
pub enum MountNamespace {
    /// A "clean" namespace with all root-related mounts removed.
    Clean,
    /// The root namespace of the system, as seen by Zygote.
    Root,
}

impl TryFrom<u8> for MountNamespace {
    type Error = anyhow::Error;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(MountNamespace::Clean),
            1 => Ok(MountNamespace::Root),
            _ => anyhow::bail!("Invalid MountNamespace value: {}", value),
        }
    }
}

/// Switches the current thread into the mount namespace of a given process.
pub fn switch_mount_namespace(pid: i32) -> Result<()> {
    // Entering the namespace is the point of this call. Saving and restoring the working
    // directory around it is a convenience and must not be able to fail it: a module
    // update can have renamed the tree this process was started from.
    let cwd = std::env::current_dir();
    let mnt_ns_file = fs::File::open(format!("/proc/{}/ns/mnt", pid))?;
    rustix_thread::move_into_link_name_space(
        mnt_ns_file.as_fd(),
        Some(rustix_thread::LinkNameSpaceType::Mount),
    )?;
    // `setns` can change the current working directory, so we restore it.
    match cwd {
        Ok(cwd) => {
            if let Err(e) = std::env::set_current_dir(&cwd) {
                debug!("Could not restore the working directory {:?}: {}", cwd, e);
            }
        }
        Err(e) => debug!("Could not read the working directory to restore it: {}", e),
    }
    Ok(())
}

/// RAII guard ensuring a helper child is always killed and reaped on every exit path.
struct ChildReapGuard(libc::pid_t);

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            while libc::waitpid(self.0, std::ptr::null_mut(), 0) == -1 {
                if Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break;
                }
            }
        }
    }
}

/// Lightweight parsed record from `/proc/<pid>/mountinfo`.
///
/// Parsed directly instead of via `procfs::MountInfo` so repeated overlayfs super-options
/// (e.g. Linux 6.8+ `lowerdir+=...`) are never overwritten in a `HashMap`, octal path
/// escapes (`\040`) are decoded for `umount2()`, and fast-path scans avoid per-line maps.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    mnt_id: i32,
    root: String,
    mount_point: String,
    fs_type: String,
    mount_source: Option<String>,
    super_options: String,
}

/// Compact identity of a root/module mount observed in `/proc/1/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MountSignature {
    mnt_id: i32,
    mount_point: String,
    root: String,
    mount_source: Option<String>,
    super_options: String,
}

struct CleanNamespace {
    fd: Arc<OwnedFd>,
    init_root_mounts: Vec<MountSignature>,
}

fn unescape_mountinfo_path(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned())
}

fn unescape_overlay_path(raw: &str) -> String {
    let octal_decoded = unescape_mountinfo_path(raw);
    if !octal_decoded.contains('\\') {
        return octal_decoded;
    }
    let mut out = String::with_capacity(octal_decoded.len());
    let mut chars = octal_decoded.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push(c);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn split_unescaped(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut backslashes = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == sep && (backslashes % 2 == 0) {
            parts.push(&s[start..idx]);
            start = idx + ch.len_utf8();
        }
        backslashes = 0;
    }
    parts.push(&s[start..]);
    parts
}

fn is_adb_path(path: &str) -> bool {
    path == "/data/adb" || path.starts_with("/data/adb/")
}

fn is_adb_root(root: &str) -> bool {
    root == "/adb" || root.starts_with("/adb/") || is_adb_path(root)
}

fn is_adb_overlay(entry: &MountEntry) -> bool {
    if entry.fs_type != "overlay" && entry.fs_type != "overlayfs" {
        return false;
    }
    for opt in split_unescaped(&entry.super_options, ',') {
        let Some((key, val)) = opt.split_once('=') else {
            continue;
        };
        match key {
            "lowerdir"
                if split_unescaped(val, ':')
                    .into_iter()
                    .any(|seg| is_adb_path(&unescape_overlay_path(seg))) =>
            {
                return true;
            }
            "lowerdir+" | "datadir+" | "upperdir" | "workdir"
                if is_adb_path(&unescape_overlay_path(val)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn parse_mountinfo_line(line: &str) -> Option<MountEntry> {
    let mut parts = line.split(' ');
    let mnt_id = parts.next()?.parse::<i32>().ok()?;
    let _parent_id = parts.next()?;
    let _majmin = parts.next()?;
    let root = unescape_mountinfo_path(parts.next()?);
    let mount_point = unescape_mountinfo_path(parts.next()?);
    let _mount_options = parts.next()?;

    loop {
        match parts.next()? {
            "-" => break,
            _ => continue,
        }
    }

    let fs_type = parts.next()?.to_owned();
    let mount_source = match parts.next()? {
        "" | "none" => None,
        src => Some(unescape_mountinfo_path(src)),
    };
    let super_options = parts.collect::<Vec<_>>().join(" ");

    Some(MountEntry {
        mnt_id,
        root,
        mount_point,
        fs_type,
        mount_source,
        super_options,
    })
}

fn parse_mountinfo_reader<R: BufRead>(reader: R) -> Result<Vec<MountEntry>> {
    let mut entries = Vec::with_capacity(160);
    for line in reader.lines() {
        let line = line?;
        if let Some(entry) = parse_mountinfo_line(&line) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn read_mount_entries(pid: i32) -> Result<Vec<MountEntry>> {
    let file = fs::File::open(format!("/proc/{}/mountinfo", pid))?;
    parse_mountinfo_reader(BufReader::new(file))
}

fn find_adb_loop_sources(entries: &[MountEntry]) -> Vec<String> {
    let mut sources: Vec<String> = entries
        .iter()
        .filter(|info| is_adb_path(&info.mount_point))
        .filter_map(|info| info.mount_source.as_ref())
        .filter(|src| src.starts_with("/dev/block/loop"))
        .cloned()
        .collect();
    sources.sort();
    sources.dedup();
    sources
}

fn is_root_mount(info: &MountEntry, adb_loop_sources: &[String]) -> bool {
    if info.mount_point == "/" {
        return false;
    }
    let mount_source_str = info.mount_source.as_deref();
    is_adb_path(&info.mount_point)
        || is_adb_root(&info.root)
        || mount_source_str.is_some_and(|source| ROOT_SOURCES.contains(&source))
        || mount_source_str
            .is_some_and(|source| adb_loop_sources.iter().any(|loop_src| loop_src == source))
        || is_adb_overlay(info)
}

fn collect_unmount_targets_from_entries(
    entries: &[MountEntry],
    init_loop_sources: &[String],
) -> Vec<CString> {
    let mut effective_loop_sources = find_adb_loop_sources(entries);
    for src in init_loop_sources {
        if !effective_loop_sources.iter().any(|existing| existing == src) {
            effective_loop_sources.push(src.clone());
        }
    }

    let mut unmount_targets: Vec<&MountEntry> = entries
        .iter()
        .filter(|info| is_root_mount(info, &effective_loop_sources))
        .collect();

    // Unmount in reverse order of mnt_id to handle nested and stacked mounts correctly.
    unmount_targets.sort_by_key(|a| std::cmp::Reverse(a.mnt_id));

    let mut cpaths = Vec::with_capacity(unmount_targets.len());
    for target in unmount_targets {
        debug!(
            "Queued unmount {} (mnt_id: {})",
            target.mount_point, target.mnt_id
        );
        if let Ok(cstr) = CString::new(target.mount_point.as_str()) {
            cpaths.push(cstr);
        }
    }
    cpaths
}

fn extract_init_root_snapshot(entries: &[MountEntry]) -> (Vec<MountSignature>, Vec<String>) {
    let loop_sources = find_adb_loop_sources(entries);
    let mut sigs: Vec<MountSignature> = entries
        .iter()
        .filter(|info| is_root_mount(info, &loop_sources))
        .map(|info| MountSignature {
            mnt_id: info.mnt_id,
            mount_point: info.mount_point.clone(),
            root: info.root.clone(),
            mount_source: info.mount_source.clone(),
            super_options: info.super_options.clone(),
        })
        .collect();
    sigs.sort();
    sigs.dedup();
    (sigs, loop_sources)
}

/// Returns `true` if `current` contains any root/module mount not present in `previous`.
/// Both slices must be sorted (as produced by `extract_init_root_snapshot`).
fn has_new_root_mounts(previous: &[MountSignature], current: &[MountSignature]) -> bool {
    current.iter().any(|sig| previous.binary_search(sig).is_err())
}

fn poll_fd(fd: RawFd, events: i16, timeout_ms: i32, context: &str) -> Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        let pret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if pret < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            bail!("poll ({}) failed: {}", context, Error::last_os_error());
        }
        if pret == 0 {
            bail!("poll ({}) timed out after {}ms", context, timeout_ms);
        }
        return Ok(());
    }
}

fn write_all_with_timeout(fd: RawFd, data: &[u8], timeout_ms: i32, context: &str) -> Result<()> {
    let mut written = 0usize;
    while written < data.len() {
        poll_fd(fd, libc::POLLOUT, timeout_ms, context)?;
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const libc::c_void,
                data.len() - written,
            )
        };
        if n < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            bail!("write ({}) failed: {}", context, Error::last_os_error());
        }
        if n == 0 {
            bail!("write ({}) returned 0 bytes", context);
        }
        written += n as usize;
    }
    Ok(())
}

/// Async-signal-safe `read_exact` for forked helper child processes.
unsafe fn child_read_exact(fd: RawFd, buf: &mut [u8]) -> bool {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = unsafe {
            libc::read(
                fd,
                buf[read_total..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - read_total,
            )
        };
        if n < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        read_total += n as usize;
    }
    true
}

/// Async-signal-safe single-byte signal write for forked helper child processes.
unsafe fn child_write_byte(fd: RawFd, byte: u8) -> bool {
    loop {
        let n = unsafe { libc::write(fd, &byte as *const u8 as *const libc::c_void, 1) };
        if n == 1 {
            return true;
        }
        if n < 0 && Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return false;
    }
}

/// Enters an existing cached `Clean` mount namespace inside a short-lived helper child,
/// inspects `Clean`'s own `/proc/<child>/mountinfo`, and detaches any newly propagated
/// root/module mounts while leaving real system mounts untouched.
fn refresh_clean_namespace_fd(clean_fd: RawFd, init_loop_sources: &[String]) -> Result<usize> {
    let (c2p_read, c2p_write) = rustix::pipe::pipe()?;
    let (p2c_read, p2c_write) = rustix::pipe::pipe()?;
    let c2p_read_fd = c2p_read.as_raw_fd();
    let c2p_write_fd = c2p_write.as_raw_fd();
    let p2c_read_fd = p2c_read.as_raw_fd();
    let p2c_write_fd = p2c_write.as_raw_fd();

    match unsafe { libc::fork() } {
        0 => {
            // --- Child Process (async-signal-safe syscalls only) ---
            unsafe {
                libc::close(c2p_read_fd);
                libc::close(p2c_write_fd);

                if libc::setns(clean_fd, libc::CLONE_NEWNS) != 0 {
                    libc::_exit(1);
                }

                if !child_write_byte(c2p_write_fd, 1) {
                    libc::_exit(2);
                }

                let mut count_bytes = [0u8; 4];
                if !child_read_exact(p2c_read_fd, &mut count_bytes) {
                    libc::_exit(3);
                }
                let count = u32::from_le_bytes(count_bytes);

                if count > 0 {
                    // Re-assert slave propagation on `/` before detaching anything so an
                    // unmount in `Clean` can never propagate back to `init` or `Root`.
                    if libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_SLAVE | libc::MS_REC,
                        std::ptr::null(),
                    ) != 0
                    {
                        libc::_exit(4);
                    }

                    let mut path_buf = [0u8; MAX_UNMOUNT_PATH_BYTES];
                    for _ in 0..count {
                        let mut len_bytes = [0u8; 4];
                        if !child_read_exact(p2c_read_fd, &mut len_bytes) {
                            libc::_exit(5);
                        }
                        let len = u32::from_le_bytes(len_bytes) as usize;
                        if len < 2 || len > path_buf.len() {
                            libc::_exit(6);
                        }
                        if !child_read_exact(p2c_read_fd, &mut path_buf[..len]) {
                            libc::_exit(7);
                        }
                        if path_buf[len - 1] != 0 {
                            libc::_exit(8);
                        }
                        let _ = libc::umount2(
                            path_buf.as_ptr() as *const libc::c_char,
                            libc::MNT_DETACH,
                        );
                    }
                }

                let _ = child_write_byte(c2p_write_fd, 0);
                libc::close(c2p_write_fd);
                libc::close(p2c_read_fd);
                libc::_exit(0);
            }
        }
        child_pid if child_pid > 0 => {
            // --- Parent Process ---
            let _reap_guard = ChildReapGuard(child_pid);
            drop(c2p_write);
            drop(p2c_read);

            poll_fd(
                c2p_read_fd,
                libc::POLLIN,
                REFRESH_POLL_TIMEOUT_MS,
                "clean refresh ready",
            )?;
            let mut ready = [0u8; 1];
            if rustix::io::read(&c2p_read, &mut ready)? == 0 {
                bail!(
                    "clean-refresh helper child {} exited before entering Clean namespace",
                    child_pid
                );
            }

            let clean_entries = read_mount_entries(child_pid)?;
            let targets: Vec<CString> =
                collect_unmount_targets_from_entries(&clean_entries, init_loop_sources)
                    .into_iter()
                    .filter(|cstr| {
                        let ok = cstr.as_bytes_with_nul().len() <= MAX_UNMOUNT_PATH_BYTES;
                        if !ok {
                            warn!(
                                "Skipping overlong unmount target ({} bytes)",
                                cstr.as_bytes_with_nul().len()
                            );
                        }
                        ok
                    })
                    .collect();

            let count_u32 = u32::try_from(targets.len())
                .map_err(|_| anyhow::anyhow!("too many unmount targets: {}", targets.len()))?;
            write_all_with_timeout(
                p2c_write_fd,
                &count_u32.to_le_bytes(),
                REFRESH_POLL_TIMEOUT_MS,
                "clean refresh count",
            )?;
            for target in &targets {
                let bytes = target.as_bytes_with_nul();
                let len_u32 = bytes.len() as u32;
                write_all_with_timeout(
                    p2c_write_fd,
                    &len_u32.to_le_bytes(),
                    REFRESH_POLL_TIMEOUT_MS,
                    "clean refresh path len",
                )?;
                write_all_with_timeout(
                    p2c_write_fd,
                    bytes,
                    REFRESH_POLL_TIMEOUT_MS,
                    "clean refresh path",
                )?;
            }
            drop(p2c_write);

            poll_fd(
                c2p_read_fd,
                libc::POLLIN,
                REFRESH_POLL_TIMEOUT_MS,
                "clean refresh done",
            )?;
            let mut done = [0u8; 1];
            if rustix::io::read(&c2p_read, &mut done)? == 0 {
                bail!(
                    "clean-refresh helper child {} failed while detaching late mounts",
                    child_pid
                );
            }

            Ok(targets.len())
        }
        _ => bail!(Error::last_os_error()),
    }
}

/// Manages the lifecycle and caching of mount namespace file descriptors.
///
/// This manager is responsible for creating and holding onto file descriptors
/// that represent specific mount namespaces, preventing them from being destroyed.
pub struct MountNamespaceManager {
    clean_mnt_ns: RwLock<Option<CleanNamespace>>,
    root_mnt_ns_fd: RwLock<Option<Arc<OwnedFd>>>,
    /// Serializes slow-path namespace creation and on-demand `Clean` refreshes
    /// without blocking concurrent fast-path readers.
    ops_lock: Mutex<()>,
    generation: AtomicU64,
}

impl MountNamespaceManager {
    /// Creates a new, empty `MountNamespaceManager`.
    pub fn new() -> Self {
        Self {
            clean_mnt_ns: RwLock::new(None),
            root_mnt_ns_fd: RwLock::new(None),
            ops_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
        }
    }

    /// Gets the cached file descriptor for a given namespace type, if it exists.
    ///
    /// For `MountNamespace::Clean`, checks `/proc/1/mountinfo` for late-arriving
    /// root/module mounts and detaches any that propagated into `Clean` before
    /// handing the FD to the caller.
    ///
    /// Returns a cloned `Arc<OwnedFd>` so concurrent `reset()` cannot close the FD
    /// while a caller is sending it over a Unix socket.
    pub fn get_namespace_fd(&self, namespace_type: MountNamespace) -> Option<Arc<OwnedFd>> {
        match namespace_type {
            MountNamespace::Root => {
                let guard = self.root_mnt_ns_fd.read().ok()?;
                guard.as_ref().map(Arc::clone)
            }
            MountNamespace::Clean => self.get_clean_namespace_fd(),
        }
    }

    fn get_clean_namespace_fd(&self) -> Option<Arc<OwnedFd>> {
        // Fast check before touching /proc/1/mountinfo when Clean has not been cached yet.
        {
            let guard = self.clean_mnt_ns.read().ok()?;
            guard.as_ref()?;
        }

        let current_sigs = match read_mount_entries(1) {
            Ok(entries) => extract_init_root_snapshot(&entries).0,
            Err(e) => {
                warn!("Failed to read /proc/1/mountinfo for Clean check: {}", e);
                let guard = self.clean_mnt_ns.read().ok()?;
                return guard.as_ref().map(|state| Arc::clone(&state.fd));
            }
        };

        // Fast path: no new root/module mounts in PID 1.
        let shrink_candidate: Option<Arc<OwnedFd>> = {
            let guard = self.clean_mnt_ns.read().ok()?;
            let state = guard.as_ref()?;
            if state.init_root_mounts == current_sigs {
                return Some(Arc::clone(&state.fd));
            }
            if !has_new_root_mounts(&state.init_root_mounts, &current_sigs) {
                Some(Arc::clone(&state.fd))
            } else {
                None
            }
        };

        if let Some(fd) = shrink_candidate {
            // PID 1 lost a previously seen root mount (no new ones appeared). Record the
            // shrunken snapshot so future mnt_id reuse at the same path is still detected.
            if let Ok(mut guard) = self.clean_mnt_ns.write() {
                if let Some(state) = guard.as_mut() {
                    if Arc::ptr_eq(&state.fd, &fd)
                        && !has_new_root_mounts(&state.init_root_mounts, &current_sigs)
                    {
                        state.init_root_mounts = current_sigs;
                    }
                }
            }
            return Some(fd);
        }

        // Slow path: serialize on-demand Clean refresh across workers.
        let _ops = self.ops_lock.lock().ok()?;

        let (fresh_sigs, fresh_loop_sources) = match read_mount_entries(1) {
            Ok(entries) => extract_init_root_snapshot(&entries),
            Err(e) => {
                warn!("Failed to re-read /proc/1/mountinfo for Clean refresh: {}", e);
                let guard = self.clean_mnt_ns.read().ok()?;
                return guard.as_ref().map(|state| Arc::clone(&state.fd));
            }
        };

        let (fd, needs_refresh, needs_shrink) = {
            let guard = self.clean_mnt_ns.read().ok()?;
            let state = guard.as_ref()?;
            let new_mounts = has_new_root_mounts(&state.init_root_mounts, &fresh_sigs);
            let shrunk = !new_mounts && state.init_root_mounts != fresh_sigs;
            (Arc::clone(&state.fd), new_mounts, shrunk)
        };

        if !needs_refresh {
            if needs_shrink {
                if let Ok(mut guard) = self.clean_mnt_ns.write() {
                    if let Some(state) = guard.as_mut() {
                        if Arc::ptr_eq(&state.fd, &fd)
                            && !has_new_root_mounts(&state.init_root_mounts, &fresh_sigs)
                        {
                            state.init_root_mounts = fresh_sigs;
                        }
                    }
                }
            }
            return Some(fd);
        }

        match refresh_clean_namespace_fd(fd.as_raw_fd(), &fresh_loop_sources) {
            Ok(detached) => {
                debug!(
                    "Refreshed cached Clean mount namespace (detached {} late mount(s))",
                    detached
                );
                if let Ok(mut guard) = self.clean_mnt_ns.write() {
                    if let Some(state) = guard.as_mut() {
                        if Arc::ptr_eq(&state.fd, &fd) {
                            state.init_root_mounts = fresh_sigs;
                        }
                    }
                }
            }
            Err(e) => {
                warn!(
                    "Failed to refresh cached Clean mount namespace (will retry next launch): {}",
                    e
                );
            }
        }

        Some(fd)
    }

    /// Resets cached namespace file descriptors (e.g. on soft reboot / Zygote restart).
    pub fn reset(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.clean_mnt_ns.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.root_mnt_ns_fd.write() {
            *guard = None;
        }
        debug!("MountNamespaceManager: reset cached mount namespaces");
    }

    /// Caches a handle to a specific mount namespace (`Clean` or `Root`).
    ///
    /// # Arguments
    /// * `pid` - The PID of a process currently in the target mount namespace.
    /// * `namespace_type` - The type of namespace to save.
    pub fn save_mount_namespace(
        &self,
        pid: i32,
        namespace_type: MountNamespace,
    ) -> Result<Arc<OwnedFd>> {
        // Fast path: check under read lock without contending on ops_lock.
        if let Some(fd) = self.get_cached_raw(namespace_type)? {
            return Ok(fd);
        }

        let _ops = self
            .ops_lock
            .lock()
            .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;

        // Re-check after acquiring ops_lock in case another worker populated it.
        if let Some(fd) = self.get_cached_raw(namespace_type)? {
            return Ok(fd);
        }

        let generation = self.generation.load(Ordering::Acquire);

        // Prepare every heap allocation BEFORE fork() so the child in a multi-threaded
        // daemon calls only async-signal-safe libc syscalls and never deadlocks on
        // allocator or logger mutexes.
        let pid_ns_path = CString::new(format!("/proc/{}/ns/mnt", pid))?;
        let (init_root_mounts, unmount_targets) = if namespace_type == MountNamespace::Clean {
            // Capture PID 1's root-mount snapshot BEFORE inspecting `pid` so any mount
            // arriving mid-setup is absent from `init_root_mounts` and triggers a Clean
            // refresh on the next lookup.
            let (init_sigs, init_loop_sources) = match read_mount_entries(1) {
                Ok(entries) => extract_init_root_snapshot(&entries),
                Err(e) => {
                    warn!(
                        "Failed to read /proc/1/mountinfo while caching Clean namespace: {}",
                        e
                    );
                    (Vec::new(), Vec::new())
                }
            };
            let pid_entries = read_mount_entries(pid)?;
            let targets = collect_unmount_targets_from_entries(&pid_entries, &init_loop_sources);
            (init_sigs, targets)
        } else {
            (Vec::new(), Vec::new())
        };

        // Create a pipe for synchronization between parent and child.
        let (pipe_reader, pipe_writer) = rustix::pipe::pipe()?;
        let reader_fd = pipe_reader.as_raw_fd();
        let writer_fd = pipe_writer.as_raw_fd();

        match unsafe { libc::fork() } {
            0 => {
                // --- Child Process (async-signal-safe syscalls only) ---
                unsafe {
                    libc::close(reader_fd);

                    let ns_fd =
                        libc::open(pid_ns_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                    if ns_fd < 0 {
                        libc::_exit(1);
                    }
                    if libc::setns(ns_fd, libc::CLONE_NEWNS) != 0 {
                        libc::close(ns_fd);
                        libc::_exit(2);
                    }
                    libc::close(ns_fd);

                    // Clone a private mount namespace with slave propagation for both `Root`
                    // and `Clean`:
                    // - `Root`: isolates the pre-unmount snapshot from `zygote` (which shares
                    //   `system_server`'s namespace and subsequently detaches root mounts),
                    //   while still receiving downstream mounts from `init` (e.g. vold).
                    // - `Clean`: prevents `umount2()` below from propagating back out to
                    //   `init` / `zygote` on older devices where `/` or `/sbin` is `MS_SHARED`.
                    if libc::unshare(libc::CLONE_NEWNS) != 0 {
                        libc::_exit(3);
                    }
                    let slave_ret = libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_SLAVE | libc::MS_REC,
                        std::ptr::null(),
                    );
                    if namespace_type == MountNamespace::Clean && !unmount_targets.is_empty() {
                        if slave_ret != 0 {
                            libc::_exit(4);
                        }
                        for target in &unmount_targets {
                            let _ = libc::umount2(target.as_ptr(), libc::MNT_DETACH);
                        }
                    }

                    // Signal to the parent that setup is complete.
                    let _ = child_write_byte(writer_fd, 0);
                    libc::close(writer_fd);

                    // Wait indefinitely until parent kills us after opening /proc/<child>/ns/mnt.
                    loop {
                        libc::pause();
                    }
                }
            }
            child_pid if child_pid > 0 => {
                // --- Parent Process ---
                let _reap_guard = ChildReapGuard(child_pid);
                drop(pipe_writer);

                poll_fd(
                    pipe_reader.as_raw_fd(),
                    libc::POLLIN,
                    HELPER_POLL_TIMEOUT_MS,
                    "mount-ns helper pipe",
                )?;

                let mut buf: [u8; 1] = [0];
                if rustix::io::read(&pipe_reader, &mut buf)? == 0 {
                    bail!(
                        "child {} exited before setting up the mount namespace",
                        child_pid
                    );
                }
                trace!("Child {} finished setting up mount namespace.", child_pid);

                let ns_path = format!("/proc/{}/ns/mnt", child_pid);
                let ns_file = fs::File::open(&ns_path)?;
                let ns_arc = Arc::new(OwnedFd::from(ns_file));

                let raw_fd = ns_arc.as_raw_fd();
                if self.generation.load(Ordering::Acquire) != generation {
                    bail!(
                        "MountNamespaceManager was reset while caching {:?}",
                        namespace_type
                    );
                }

                match namespace_type {
                    MountNamespace::Clean => {
                        let mut guard = self
                            .clean_mnt_ns
                            .write()
                            .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
                        if self.generation.load(Ordering::Acquire) != generation {
                            bail!("MountNamespaceManager was reset while caching Clean");
                        }
                        *guard = Some(CleanNamespace {
                            fd: Arc::clone(&ns_arc),
                            init_root_mounts,
                        });
                    }
                    MountNamespace::Root => {
                        let mut guard = self
                            .root_mnt_ns_fd
                            .write()
                            .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
                        if self.generation.load(Ordering::Acquire) != generation {
                            bail!("MountNamespaceManager was reset while caching Root");
                        }
                        *guard = Some(Arc::clone(&ns_arc));
                    }
                }

                trace!("{:?} namespace cached as FD {}", namespace_type, raw_fd);
                Ok(ns_arc)
            }
            _ => bail!(Error::last_os_error()),
        }
    }

    fn get_cached_raw(&self, namespace_type: MountNamespace) -> Result<Option<Arc<OwnedFd>>> {
        match namespace_type {
            MountNamespace::Clean => {
                let guard = self
                    .clean_mnt_ns
                    .read()
                    .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
                Ok(guard.as_ref().map(|state| Arc::clone(&state.fd)))
            }
            MountNamespace::Root => {
                let guard = self
                    .root_mnt_ns_fd
                    .read()
                    .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
                Ok(guard.as_ref().map(Arc::clone))
            }
        }
    }
}

impl Default for MountNamespaceManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse_fixture(text: &str) -> Vec<MountEntry> {
        parse_mountinfo_reader(Cursor::new(text)).expect("fixture should parse")
    }

    #[test]
    fn detects_late_loop_bind_mount_after_modules_dir_unmounted() {
        let init_mountinfo = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro,seclabel
112 48 7:38 / /data/adb/modules rw,relatime shared:45 - ext4 /dev/block/loop38 rw,seclabel
389 92 7:38 /zygisk_lsposed/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro,relatime shared:88 - ext4 /dev/block/loop38 ro,seclabel
";
        let init_entries = parse_fixture(init_mountinfo);
        let (sigs, init_loop_sources) = extract_init_root_snapshot(&init_entries);
        assert_eq!(init_loop_sources, vec!["/dev/block/loop38"]);
        assert_eq!(sigs.len(), 2);

        // Clean namespace already detached /data/adb/modules, but late dex2oat64 propagated in.
        let clean_mountinfo = "\
35 1 254:0 / / ro,relatime master:1 - erofs /dev/block/dm-0 ro,seclabel
389 92 7:38 /zygisk_lsposed/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro,relatime master:88 - ext4 /dev/block/loop38 ro,seclabel
";
        let clean_entries = parse_fixture(clean_mountinfo);

        // Without init_loop_sources, Clean cannot identify /dev/block/loop38 once /data/adb/modules is gone.
        assert!(collect_unmount_targets_from_entries(&clean_entries, &[]).is_empty());

        // With init_loop_sources from /proc/1/mountinfo, it catches the late bind mount cleanly.
        let targets = collect_unmount_targets_from_entries(&clean_entries, &init_loop_sources);
        assert_eq!(
            targets,
            vec![CString::new("/apex/com.android.art/bin/dex2oat64").unwrap()]
        );
    }

    #[test]
    fn detects_metamodule_and_general_adb_mounts_without_false_positives() {
        let init_mountinfo = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro,seclabel
48 35 254:40 / /data rw,relatime shared:20 - f2fs /dev/block/dm-40 rw,seclabel
95 35 7:5 / /apex/com.android.art ro,relatime shared:10 - erofs /dev/block/loop5 ro,seclabel
96 48 7:5 / /data/adblock/cache rw,relatime shared:20 - ext4 /dev/block/loop5 rw,seclabel
97 35 254:40 /adblock/etc /system/etc/adblock ro,relatime shared:1 - f2fs /dev/block/dm-40 ro,seclabel
110 48 0:60 / /data/adb/ksu/tmp rw,relatime shared:20 - tmpfs tmpfs rw,seclabel
112 48 7:42 / /data/adb/metamodule/mnt rw,relatime shared:45 - ext4 /dev/block/loop42 rw,seclabel
113 48 7:43 / /data/adb/hybrid-mount/mnt rw,relatime shared:46 - ext4 /dev/block/loop43 rw,seclabel
114 35 0:61 / /data_mirror rw,relatime shared:21 - tmpfs tmpfs rw,seclabel
210 95 7:42 /zygisk_lsposed/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro,relatime shared:88 - ext4 /dev/block/loop42 ro,seclabel
211 35 254:40 /adb/lspd/bin/foo /system/bin/foo ro,relatime shared:1 - f2fs /dev/block/dm-40 ro,seclabel
212 35 254:40 /data/adb/custom/bar /vendor/bin/bar ro,relatime shared:1 - f2fs /dev/block/dm-40 ro,seclabel
";
        let init_entries = parse_fixture(init_mountinfo);
        let (sigs, init_loop_sources) = extract_init_root_snapshot(&init_entries);
        assert_eq!(
            init_loop_sources,
            vec!["/dev/block/loop42", "/dev/block/loop43"]
        );
        assert_eq!(sigs.len(), 6);

        let targets = collect_unmount_targets_from_entries(&init_entries, &[]);
        let paths: Vec<&str> = targets.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(
            paths,
            vec![
                "/vendor/bin/bar",
                "/system/bin/foo",
                "/apex/com.android.art/bin/dex2oat64",
                "/data/adb/hybrid-mount/mnt",
                "/data/adb/metamodule/mnt",
                "/data/adb/ksu/tmp",
            ]
        );

        // Once Clean detached all /data/adb/* mounts, init_loop_sources still identifies
        // late bind mounts from either metamodule loop image without touching stock loop5.
        let clean_mountinfo = "\
35 1 254:0 / / ro,relatime master:1 - erofs /dev/block/dm-0 ro,seclabel
95 35 7:5 / /apex/com.android.art ro,relatime master:10 - erofs /dev/block/loop5 ro,seclabel
96 48 7:5 / /data/adblock/cache rw,relatime master:20 - ext4 /dev/block/loop5 rw,seclabel
310 95 7:42 /mod/bin/a /apex/com.android.art/bin/a ro,relatime master:88 - ext4 /dev/block/loop42 ro,seclabel
311 35 7:43 /mod/bin/b /vendor/bin/b ro,relatime master:89 - ext4 /dev/block/loop43 ro,seclabel
";
        let clean_entries = parse_fixture(clean_mountinfo);
        let late_targets = collect_unmount_targets_from_entries(&clean_entries, &init_loop_sources);
        let late_paths: Vec<&str> = late_targets.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(late_paths, vec!["/vendor/bin/b", "/apex/com.android.art/bin/a"]);
    }

    #[test]
    fn matches_adb_overlayfs_variants_without_false_positives() {
        let mountinfo = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro
90 35 0:42 / /odm/etc ro,relatime shared:1 - overlay overlay ro,seclabel,lowerdir=/my_company/etc:/odm/etc
91 35 0:43 / /vendor/etc ro,relatime shared:1 - overlay overlay ro,seclabel,lowerdir=/data/adblock/etc:/vendor/etc
180 35 0:78 / /product/overlay ro,relatime shared:1 - overlay overlay ro,seclabel,lowerdir=/data/adb/modules/bar/product/overlay:/product/overlay
181 35 0:79 / /system/etc ro,relatime shared:1 - overlay overlay ro,seclabel,lowerdir+=/data/adb/metamodule/mnt/system/etc,lowerdir+=/system/etc
182 35 0:80 / /system_ext/app ro,relatime shared:1 - overlayfs overlay rw,seclabel,upperdir=/data/adb/ksu/upper,workdir=/data/adb/ksu/work,lowerdir=/system_ext/app
183 35 0:81 / /vendor/bin ro,relatime shared:1 - tmpfs kpatch rw,seclabel
";
        let entries = parse_fixture(mountinfo);
        let targets = collect_unmount_targets_from_entries(&entries, &[]);
        let paths: Vec<&str> = targets.iter().map(|c| c.to_str().unwrap()).collect();

        // Reverse mnt_id order; stock overlays (/odm/etc, /vendor/etc) excluded.
        assert_eq!(
            paths,
            vec![
                "/vendor/bin",
                "/system_ext/app",
                "/system/etc",
                "/product/overlay",
            ]
        );
    }

    #[test]
    fn detects_new_and_reused_root_mount_signatures() {
        let boot_init = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro
112 48 7:38 / /data/adb/modules rw,relatime shared:45 - ext4 /dev/block/loop38 rw
200 35 0:50 / /system/bin/foo ro,relatime shared:1 - tmpfs KSU ro
";
        let (boot_sigs, _) = extract_init_root_snapshot(&parse_fixture(boot_init));

        // Identical snapshot -> no refresh needed.
        assert!(!has_new_root_mounts(&boot_sigs, &boot_sigs));

        // Shrunk snapshot (a mount was detached in PID 1) -> no new mounts.
        let shrunk_init = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro
112 48 7:38 / /data/adb/modules rw,relatime shared:45 - ext4 /dev/block/loop38 rw
";
        let (shrunk_sigs, _) = extract_init_root_snapshot(&parse_fixture(shrunk_init));
        assert!(!has_new_root_mounts(&boot_sigs, &shrunk_sigs));

        // Late mount added -> refresh required.
        let late_init = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro
112 48 7:38 / /data/adb/modules rw,relatime shared:45 - ext4 /dev/block/loop38 rw
200 35 0:50 / /system/bin/foo ro,relatime shared:1 - tmpfs KSU ro
389 92 7:38 /zygisk_lsposed/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro,relatime shared:88 - ext4 /dev/block/loop38 ro
";
        let (late_sigs, _) = extract_init_root_snapshot(&parse_fixture(late_init));
        assert!(has_new_root_mounts(&boot_sigs, &late_sigs));

        // After updating stored snapshot to `shrunk_sigs`, re-mounting on the same path
        // even with the reused mnt_id 200 triggers a refresh.
        assert!(has_new_root_mounts(&shrunk_sigs, &boot_sigs));
    }

    #[test]
    fn unescapes_octal_paths_and_sorts_stacked_mounts_descending() {
        let mountinfo = "\
50 35 254:55 /data/adb/modules/a /system/etc/My\\040Dir ro,relatime - f2fs /dev/block/dm-55 ro
75 50 254:55 /adb/modules/b /system/etc/My\\040Dir ro,relatime - f2fs /dev/block/dm-55 ro
80 75 254:55 /adb/modules/c /system/etc/My\\040Dir/sub ro,relatime - f2fs /dev/block/dm-55 ro
";
        let entries = parse_fixture(mountinfo);
        let targets = collect_unmount_targets_from_entries(&entries, &[]);
        let paths: Vec<&str> = targets.iter().map(|c| c.to_str().unwrap()).collect();

        assert_eq!(
            paths,
            vec![
                "/system/etc/My Dir/sub",
                "/system/etc/My Dir",
                "/system/etc/My Dir",
            ]
        );
    }

    #[test]
    fn ignores_root_mountpoint_even_if_overlay_references_adb() {
        let mountinfo = "\
1 0 0:20 / / ro,relatime - overlay overlay ro,lowerdir=/data/adb/weird:/
";
        let entries = parse_fixture(mountinfo);
        assert!(collect_unmount_targets_from_entries(&entries, &[]).is_empty());
    }

    #[test]
    fn handles_datadir_plus_and_escaped_overlay_options() {
        let mountinfo = "\
200 35 0:82 / /vendor/app ro,relatime - overlay overlay ro,datadir+=/data/adb/modules/m1/vendor/app,datadir+=/vendor/app
201 35 0:83 / /system/fonts ro,relatime - overlay overlay ro,lowerdir=/data/adb/modules/m\\:2/fonts:/system/fonts
202 35 0:84 / /system/media ro,relatime - overlay overlay ro,lowerdir=/system/foo\\:bar:/system/media
";
        let entries = parse_fixture(mountinfo);
        let targets = collect_unmount_targets_from_entries(&entries, &[]);
        let paths: Vec<&str> = targets.iter().map(|c| c.to_str().unwrap()).collect();

        assert_eq!(paths, vec!["/system/fonts", "/vendor/app"]);
    }

    #[test]
    fn pipe_framing_helpers_roundtrip_targets() {
        let (r, w) = rustix::pipe::pipe().expect("pipe");
        let payload = CString::new("/apex/com.android.art/bin/dex2oat64").unwrap();
        let bytes = payload.as_bytes_with_nul();

        write_all_with_timeout(w.as_raw_fd(), &(1u32).to_le_bytes(), 1000, "test count").unwrap();
        write_all_with_timeout(
            w.as_raw_fd(),
            &(bytes.len() as u32).to_le_bytes(),
            1000,
            "test len",
        )
        .unwrap();
        write_all_with_timeout(w.as_raw_fd(), bytes, 1000, "test path").unwrap();
        assert!(unsafe { child_write_byte(w.as_raw_fd(), 0x5a) });
        drop(w);

        let mut count_bytes = [0u8; 4];
        assert!(unsafe { child_read_exact(r.as_raw_fd(), &mut count_bytes) });
        assert_eq!(u32::from_le_bytes(count_bytes), 1);

        let mut len_bytes = [0u8; 4];
        assert!(unsafe { child_read_exact(r.as_raw_fd(), &mut len_bytes) });
        let len = u32::from_le_bytes(len_bytes) as usize;
        assert_eq!(len, bytes.len());

        let mut buf = vec![0u8; len];
        assert!(unsafe { child_read_exact(r.as_raw_fd(), &mut buf) });
        assert_eq!(buf.as_slice(), bytes);

        let mut sig = [0u8; 1];
        assert!(unsafe { child_read_exact(r.as_raw_fd(), &mut sig) });
        assert_eq!(sig[0], 0x5a);
    }

    #[test]
    fn parses_live_self_mountinfo_and_handles_empty_manager() {
        let entries = read_mount_entries(std::process::id() as i32).expect("read self mountinfo");
        assert!(entries.iter().any(|e| e.mount_point == "/"));

        let mgr = MountNamespaceManager::new();
        assert!(mgr.get_namespace_fd(MountNamespace::Clean).is_none());
        assert!(mgr.get_namespace_fd(MountNamespace::Root).is_none());
        mgr.reset();
        assert_eq!(mgr.generation.load(Ordering::Acquire), 1);
    }
}
