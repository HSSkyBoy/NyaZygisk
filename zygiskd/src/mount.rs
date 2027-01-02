// src/mount.rs

//! Manages the isolated `Clean` mount namespace for the NyaZygisk daemon.
//!
//! Instead of detaching root/module mounts directly inside `zygote` (and keeping a
//! separate `Root` namespace to rescue non-denylist apps), NyaZygisk leaves `zygote`'s
//! own mount table untouched and maintains a single private `Clean` mount namespace
//! held alive by a persistent `nsdaemon` child process.
//!
//! `nsdaemon` runs inside the private `Clean` namespace (with `MS_SLAVE | MS_REC`
//! re-asserted on `/` so detachments can never propagate back out to `init` or
//! `zygote`) and sleeps in `poll()` on `/proc/self/mountinfo`. Whenever a late
//! root/module mount propagates in, `nsdaemon` wakes up and detaches it immediately.

use anyhow::{Result, bail};
use log::{debug, info, trace, warn};
use rustix::thread as rustix_thread;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Error, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

const ROOT_SOURCES: &[&str] = &[
    "magisk",
    "KSU",
    "APatch",
    "kpatch",
    "kernelsu",
    "magic_mount",
    "meta-hybrid",
    "meta_hybird",
];
const ROOT_MOUNT_PATHS: &[&str] = &[
    "/.magisk",
    "/debug_ramdisk/.magisk",
    "/.magic_mount",
    "/patch_hw",
    "/dev/meta_hybird_mnt",
];
const EXCLUDED_EXACT_STAGING_ROOTS: &[&str] = &[
    "/",
    "/data",
    "/mnt",
    "/dev",
    "/tmp",
    "/cache",
    "/metadata",
    "/debug_ramdisk",
    "/sbin",
    "/storage",
];
const EXCLUDED_STAGING_TREES: &[&str] = &[
    "/system",
    "/vendor",
    "/product",
    "/system_ext",
    "/odm",
    "/apex",
    "/oem",
    "/mi_ext",
    "/data_mirror",
    "/bootstrap-apex",
    "/proc",
    "/sys",
];
const HELPER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const RESPAWN_COOLDOWN: Duration = Duration::from_secs(5);
const RESPAWN_THREAD_STACK_SIZE: usize = 256 * 1024;
const MOUNTINFO_REOPEN_BACKOFF_MS: i32 = 1000;
pub const MAX_CLEAN_MOUNTS_BYTES: usize = 256 * 1024;

unsafe extern "C" {
    static environ: *const *const libc::c_char;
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
struct ChildReapGuard {
    pid: libc::pid_t,
    reaped: bool,
}

impl ChildReapGuard {
    fn new(pid: libc::pid_t) -> Self {
        Self { pid, reaped: false }
    }

    fn reap_exit_status(&mut self) -> Option<String> {
        if self.reaped {
            return None;
        }
        let mut status: libc::c_int = 0;
        for attempt in 0..5 {
            let waited = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if waited == self.pid {
                self.reaped = true;
                return Some(format_wait_status(status));
            }
            if waited < 0 {
                match Error::last_os_error().raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ECHILD) => {
                        self.reaped = true;
                        return None;
                    }
                    _ => return None,
                }
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        None
    }
}

fn format_wait_status(status: libc::c_int) -> String {
    if libc::WIFEXITED(status) {
        format!("exit code {}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        format!("signal {}", libc::WTERMSIG(status))
    } else {
        format!("raw status {:#x}", status)
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            while libc::waitpid(self.pid, std::ptr::null_mut(), 0) == -1 {
                if Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break;
                }
            }
        }
        self.reaped = true;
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
    dev: (u32, u32),
    root: String,
    mount_point: String,
    fs_type: String,
    mount_source: Option<String>,
    super_options: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ZygoteMappedFile {
    dev: (u32, u32),
    path: String,
}

fn parse_dev_pair(raw: &str, radix: u32) -> Option<(u32, u32)> {
    let (maj, min) = raw.split_once(':')?;
    Some((
        u32::from_str_radix(maj, radix).ok()?,
        u32::from_str_radix(min, radix).ok()?,
    ))
}

fn parse_decimal_dev(raw: &str) -> Option<(u32, u32)> {
    parse_dev_pair(raw, 10)
}

fn parse_proc_maps_line(line: &str) -> Option<ZygoteMappedFile> {
    let mut rest = line.trim_end_matches(['\n', '\r']);
    let mut fields = [""; 5];
    for slot in &mut fields {
        rest = rest.trim_start_matches([' ', '\t']);
        let end = rest.find([' ', '\t'])?;
        *slot = &rest[..end];
        rest = &rest[end..];
    }
    let dev = parse_dev_pair(fields[3], 16)?;
    let inode = fields[4].parse::<u64>().ok()?;
    let path = rest.trim_start_matches([' ', '\t']).trim_end();
    if dev == (0, 0) || inode == 0 || !path.starts_with('/') || path.ends_with(" (deleted)") {
        return None;
    }
    Some(ZygoteMappedFile {
        dev,
        path: path.to_owned(),
    })
}

fn parse_proc_maps_reader<R: BufRead>(mut reader: R) -> std::io::Result<Vec<ZygoteMappedFile>> {
    let mut files = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        if let Some(mapped) = parse_proc_maps_line(&line) {
            files.push(mapped);
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn read_process_mapped_files(pid: i32) -> std::io::Result<Vec<ZygoteMappedFile>> {
    let task_path = format!("/proc/{}/task/{}/maps", pid, pid);
    match fs::File::open(&task_path) {
        Ok(file) => parse_proc_maps_reader(BufReader::new(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let file = fs::File::open(format!("/proc/{}/maps", pid))?;
            parse_proc_maps_reader(BufReader::new(file))
        }
        Err(e) => Err(e),
    }
}

fn collect_live_zygote_mapped_files() -> Option<Vec<ZygoteMappedFile>> {
    let zygotes = crate::monitor::proc_utils::find_zygotes();
    if zygotes.is_empty() {
        return None;
    }
    let mut all = Vec::new();
    let mut read_any = false;
    for zpid in zygotes {
        match read_process_mapped_files(zpid) {
            Ok(mut files) => {
                read_any = true;
                all.append(&mut files);
            }
            Err(e) if is_process_gone_error(&e) => continue,
            Err(e) => {
                debug!("failed to read maps for zygote pid {}: {}", zpid, e);
                continue;
            }
        }
    }
    if !read_any {
        return None;
    }
    all.sort();
    all.dedup();
    Some(all)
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
    is_same_or_subpath_bytes(path.as_bytes(), b"/data/adb")
}

fn is_adb_root(root: &str) -> bool {
    is_same_or_subpath_bytes(root.as_bytes(), b"/adb") || is_adb_path(root)
}

fn is_root_source(source: &str) -> bool {
    ROOT_SOURCES
        .iter()
        .any(|root_src| source.eq_ignore_ascii_case(root_src))
}

fn is_root_mount_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    ROOT_MOUNT_PATHS
        .iter()
        .any(|root| is_same_or_subpath_bytes(bytes, root.as_bytes()))
}

fn is_excluded_staging_dir(path: &str) -> bool {
    if path.is_empty() || !path.starts_with('/') {
        return true;
    }
    if EXCLUDED_EXACT_STAGING_ROOTS.contains(&path) {
        return true;
    }
    if path.starts_with("/my_") {
        return true;
    }
    let bytes = path.as_bytes();
    EXCLUDED_STAGING_TREES
        .iter()
        .any(|tree| is_same_or_subpath_bytes(bytes, tree.as_bytes()))
}

fn is_root_overlay_option_path(path: &str, root_staging_dirs: &[String]) -> bool {
    if is_adb_root(path) || is_root_mount_path(path) {
        return true;
    }
    let bytes = path.as_bytes();
    root_staging_dirs
        .iter()
        .any(|dir| is_same_or_subpath_bytes(bytes, dir.as_bytes()))
}

fn is_adb_overlay(entry: &MountEntry, root_staging_dirs: &[String]) -> bool {
    if entry.fs_type != "overlay" && entry.fs_type != "overlayfs" {
        return false;
    }
    for opt in split_unescaped(&entry.super_options, ',') {
        let Some((key, val)) = opt.split_once('=') else {
            continue;
        };
        match key {
            "lowerdir"
                if split_unescaped(val, ':').into_iter().any(|seg| {
                    is_root_overlay_option_path(&unescape_overlay_path(seg), root_staging_dirs)
                }) =>
            {
                return true;
            }
            "lowerdir+" | "datadir+" | "upperdir" | "workdir"
                if is_root_overlay_option_path(&unescape_overlay_path(val), root_staging_dirs) =>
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
    let dev = parse_decimal_dev(parts.next()?)?;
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
        dev,
        root,
        mount_point,
        fs_type,
        mount_source,
        super_options,
    })
}

fn parse_mountinfo_reader<R: BufRead>(mut reader: R) -> std::io::Result<Vec<MountEntry>> {
    let mut entries = Vec::with_capacity(160);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim_end_matches(['\n', '\r']);
        if let Some(entry) = parse_mountinfo_line(line) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Reads mountinfo via `/proc/{pid}/task/{pid}/mountinfo` first so daemon-side checks
/// avoid instantiating the tgid-level `/proc/{pid}/mountinfo` inode.
fn read_process_mount_entries(pid: i32) -> std::io::Result<Vec<MountEntry>> {
    let task_path = format!("/proc/{}/task/{}/mountinfo", pid, pid);
    match fs::File::open(&task_path) {
        Ok(file) => parse_mountinfo_reader(BufReader::new(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let file = fs::File::open(format!("/proc/{}/mountinfo", pid))?;
            parse_mountinfo_reader(BufReader::new(file))
        }
        Err(e) => Err(e),
    }
}

fn read_self_mount_entries() -> std::io::Result<Vec<MountEntry>> {
    let file = fs::File::open("/proc/self/mountinfo")?;
    parse_mountinfo_reader(BufReader::new(file))
}

fn read_init_root_hints() -> std::io::Result<(Vec<String>, Vec<String>)> {
    let entries = read_process_mount_entries(1)?;
    let loop_sources = find_adb_loop_sources(&entries);
    let staging_dirs = find_root_staging_dirs(&entries, &loop_sources);
    Ok((loop_sources, staging_dirs))
}

fn is_process_gone_error(err: &Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

fn is_loop_device_source(src: &str) -> bool {
    let suffix = src
        .strip_prefix("/dev/block/loop")
        .or_else(|| src.strip_prefix("/dev/loop"));
    suffix.is_some_and(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

fn find_adb_loop_sources(entries: &[MountEntry]) -> Vec<String> {
    let mut sources: Vec<String> = entries
        .iter()
        .filter(|info| is_adb_path(&info.mount_point))
        .filter_map(|info| info.mount_source.as_ref())
        .filter(|src| is_loop_device_source(src))
        .cloned()
        .collect();
    sources.sort();
    sources.dedup();
    sources
}

fn find_root_staging_dirs(entries: &[MountEntry], adb_loop_sources: &[String]) -> Vec<String> {
    let mut dirs: Vec<String> = entries
        .iter()
        .filter(|info| {
            !is_excluded_staging_dir(&info.mount_point)
                && !is_adb_root(&info.mount_point)
                && !is_root_mount_path(&info.mount_point)
                && info.mount_source.as_deref().is_some_and(|src| {
                    is_root_source(src)
                        || adb_loop_sources.iter().any(|loop_src| loop_src == src)
                })
        })
        .map(|info| info.mount_point.clone())
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

fn is_root_mount(
    info: &MountEntry,
    adb_loop_sources: &[String],
    root_staging_dirs: &[String],
) -> bool {
    if info.mount_point == "/" {
        return false;
    }
    let mount_source_str = info.mount_source.as_deref();
    is_adb_path(&info.mount_point)
        || is_root_mount_path(&info.mount_point)
        || is_adb_root(&info.root)
        || mount_source_str.is_some_and(is_root_source)
        || mount_source_str
            .is_some_and(|source| adb_loop_sources.iter().any(|loop_src| loop_src == source))
        || is_adb_overlay(info, root_staging_dirs)
}

fn mount_component_depth(path: &str) -> usize {
    path.split('/').filter(|seg| !seg.is_empty()).count()
}

fn is_preservable_bind_mount(entry: &MountEntry) -> bool {
    entry.dev.0 != 0
        && !matches!(
            entry.fs_type.as_str(),
            "overlay" | "overlayfs" | "tmpfs" | "rootfs"
        )
        && !is_adb_path(&entry.mount_point)
        && !is_root_mount_path(&entry.mount_point)
}

fn is_preserved_zygote_mount(entry: &MountEntry, zygote_maps: &[ZygoteMappedFile]) -> bool {
    if !is_preservable_bind_mount(entry) {
        return false;
    }
    let mp = entry.mount_point.as_bytes();
    zygote_maps
        .iter()
        .any(|m| m.dev == entry.dev && is_same_or_subpath_bytes(m.path.as_bytes(), mp))
}

fn merge_loop_sources(entries: &[MountEntry], init_loop_sources: &[String]) -> Vec<String> {
    let mut effective_loop_sources = find_adb_loop_sources(entries);
    for src in init_loop_sources {
        if !effective_loop_sources.iter().any(|existing| existing == src) {
            effective_loop_sources.push(src.clone());
        }
    }
    effective_loop_sources
}

fn merge_staging_dirs(
    entries: &[MountEntry],
    effective_loop_sources: &[String],
    init_staging_dirs: &[String],
) -> Vec<String> {
    let mut effective_staging_dirs = find_root_staging_dirs(entries, effective_loop_sources);
    for dir in init_staging_dirs {
        if !is_excluded_staging_dir(dir)
            && !effective_staging_dirs.iter().any(|existing| existing == dir)
        {
            effective_staging_dirs.push(dir.clone());
        }
    }
    effective_staging_dirs
}

fn collect_unmount_targets_from_entries_inner(
    entries: &[MountEntry],
    init_loop_sources: &[String],
    init_staging_dirs: &[String],
    zygote_maps: &[ZygoteMappedFile],
    defer_block_bind_mounts: bool,
) -> Vec<(i32, CString)> {
    let effective_loop_sources = merge_loop_sources(entries, init_loop_sources);
    let effective_staging_dirs =
        merge_staging_dirs(entries, &effective_loop_sources, init_staging_dirs);

    let mut unmount_targets: Vec<&MountEntry> = entries
        .iter()
        .filter(|info| {
            if !is_root_mount(info, &effective_loop_sources, &effective_staging_dirs) {
                return false;
            }
            if defer_block_bind_mounts && is_preservable_bind_mount(info) {
                debug!(
                    "Deferring block-device bind mount {} ({}:{}, mnt_id: {}) until live zygote maps are scanned",
                    info.mount_point, info.dev.0, info.dev.1, info.mnt_id
                );
                return false;
            }
            if is_preserved_zygote_mount(info, zygote_maps) {
                debug!(
                    "Preserving zygote-mapped mount {} ({}:{}, mnt_id: {})",
                    info.mount_point, info.dev.0, info.dev.1, info.mnt_id
                );
                return false;
            }
            true
        })
        .collect();

    // Unmount deepest paths first, breaking ties by reverse mnt_id so nested mounts
    // still unmount children before parents even after kernel mnt_id reuse.
    unmount_targets.sort_by_key(|a| {
        (
            std::cmp::Reverse(mount_component_depth(&a.mount_point)),
            std::cmp::Reverse(a.mnt_id),
        )
    });

    let mut targets = Vec::with_capacity(unmount_targets.len());
    for target in unmount_targets {
        debug!(
            "Queued unmount {} (mnt_id: {})",
            target.mount_point, target.mnt_id
        );
        if let Ok(cstr) = CString::new(target.mount_point.as_str()) {
            targets.push((target.mnt_id, cstr));
        }
    }
    targets
}

fn collect_unmount_targets_from_entries(
    entries: &[MountEntry],
    init_loop_sources: &[String],
    init_staging_dirs: &[String],
    zygote_maps: &[ZygoteMappedFile],
) -> Vec<(i32, CString)> {
    collect_unmount_targets_from_entries_inner(
        entries,
        init_loop_sources,
        init_staging_dirs,
        zygote_maps,
        false,
    )
}

fn is_strict_ancestor_bytes(path: &[u8], ancestor: &[u8]) -> bool {
    path != ancestor && is_same_or_subpath_bytes(path, ancestor)
}

fn find_missing_preserved_mounts<'a>(
    source_entries: &'a [MountEntry],
    clean_entries: &[MountEntry],
    init_loop_sources: &[String],
    init_staging_dirs: &[String],
    zygote_maps: &[ZygoteMappedFile],
) -> Vec<&'a MountEntry> {
    let effective_loop_sources = merge_loop_sources(source_entries, init_loop_sources);
    let effective_staging_dirs =
        merge_staging_dirs(source_entries, &effective_loop_sources, init_staging_dirs);
    let unmount_targets = collect_unmount_targets_from_entries(
        source_entries,
        init_loop_sources,
        init_staging_dirs,
        zygote_maps,
    );
    source_entries
        .iter()
        .filter(|entry| {
            is_root_mount(entry, &effective_loop_sources, &effective_staging_dirs)
                && is_preserved_zygote_mount(entry, zygote_maps)
                && !unmount_targets.iter().any(|(_, target)| {
                    is_strict_ancestor_bytes(entry.mount_point.as_bytes(), target.as_bytes())
                })
                && !clean_entries
                    .iter()
                    .any(|c| c.mount_point == entry.mount_point && c.dev == entry.dev)
        })
        .collect()
}

fn clean_ns_missing_preserved_mounts(clean_daemon_pid: libc::pid_t, source_pid: i32) -> bool {
    let Some(zygote_maps) = collect_live_zygote_mapped_files() else {
        return false;
    };
    if zygote_maps.is_empty() {
        return false;
    }
    let (init_loop_sources, init_staging_dirs) = match read_init_root_hints() {
        Ok(hints) => hints,
        Err(e) => {
            debug!(
                "post-preload CleanNs recheck skipped: failed to read init mountinfo: {}",
                e
            );
            return false;
        }
    };
    let source_entries = match read_process_mount_entries(source_pid) {
        Ok(entries) => entries,
        Err(e) => {
            debug!(
                "post-preload CleanNs recheck skipped: failed to read pid {} mountinfo: {}",
                source_pid, e
            );
            return false;
        }
    };
    let effective_loop_sources = merge_loop_sources(&source_entries, &init_loop_sources);
    let effective_staging_dirs =
        merge_staging_dirs(&source_entries, &effective_loop_sources, &init_staging_dirs);
    let has_any_preserved = source_entries.iter().any(|entry| {
        is_root_mount(entry, &effective_loop_sources, &effective_staging_dirs)
            && is_preserved_zygote_mount(entry, &zygote_maps)
    });
    if !has_any_preserved {
        return false;
    }
    let clean_entries = match read_process_mount_entries(clean_daemon_pid) {
        Ok(entries) => entries,
        Err(e) => {
            debug!(
                "post-preload CleanNs recheck skipped: failed to read nsdaemon {} mountinfo: {}",
                clean_daemon_pid, e
            );
            return false;
        }
    };
    let missing = find_missing_preserved_mounts(
        &source_entries,
        &clean_entries,
        &init_loop_sources,
        &init_staging_dirs,
        &zygote_maps,
    );
    if !missing.is_empty() {
        debug!(
            "post-preload CleanNs recheck found {} missing preserved zygote mount(s)",
            missing.len()
        );
        return true;
    }
    false
}

fn is_same_or_subpath_bytes(path: &[u8], root: &[u8]) -> bool {
    if root.is_empty() {
        return false;
    }
    if path == root {
        return true;
    }
    if root == b"/" {
        return path.starts_with(b"/");
    }
    path.len() > root.len() && path.starts_with(root) && path[root.len()] == b'/'
}

#[cfg(test)]
fn is_same_or_subpath(path: &str, root: &str) -> bool {
    is_same_or_subpath_bytes(path.as_bytes(), root.as_bytes())
}

fn fd_targets_conflict_with_mounts<'a>(
    fd_paths: &'a [Vec<u8>],
    mount_targets: &'a [Vec<u8>],
) -> Option<(&'a [u8], &'a [u8])> {
    let has_dev_mount = mount_targets
        .iter()
        .any(|target| is_same_or_subpath_bytes(target.as_slice(), b"/dev"));
    for fd_path in fd_paths {
        let fd_bytes = fd_path.as_slice();
        if !fd_bytes.starts_with(b"/") {
            continue;
        }
        if !has_dev_mount && is_same_or_subpath_bytes(fd_bytes, b"/dev") {
            continue;
        }
        if fd_bytes.ends_with(b" (deleted)") {
            continue;
        }
        for target in mount_targets {
            if is_same_or_subpath_bytes(fd_bytes, target.as_slice()) {
                return Some((fd_bytes, target.as_slice()));
            }
        }
    }
    None
}

fn collect_conflicting_mount_targets(
    entries: &[MountEntry],
    clean_entries: Option<&[MountEntry]>,
    init_loop_sources: &[String],
    init_staging_dirs: &[String],
    zygote_maps: &[ZygoteMappedFile],
) -> Vec<Vec<u8>> {
    let mut mount_targets: Vec<Vec<u8>> = collect_unmount_targets_from_entries(
        entries,
        init_loop_sources,
        init_staging_dirs,
        zygote_maps,
    )
    .into_iter()
    .map(|(_, cstr)| cstr.into_bytes())
    .collect();

    if let Some(clean) = clean_entries {
        let effective_loop_sources = merge_loop_sources(entries, init_loop_sources);
        let effective_staging_dirs =
            merge_staging_dirs(entries, &effective_loop_sources, init_staging_dirs);
        for entry in entries {
            if !is_root_mount(entry, &effective_loop_sources, &effective_staging_dirs) {
                continue;
            }
            let still_in_clean = clean
                .iter()
                .any(|c| c.mount_point == entry.mount_point && c.dev == entry.dev);
            if !still_in_clean {
                let bytes = entry.mount_point.as_bytes();
                if !mount_targets
                    .iter()
                    .any(|existing| existing.as_slice() == bytes)
                {
                    mount_targets.push(bytes.to_vec());
                }
            }
        }
    }

    mount_targets
}

fn process_has_conflicting_fd_with_clean(pid: i32, clean_entries: Option<&[MountEntry]>) -> bool {
    if pid <= 0 {
        return false;
    }
    let (init_loop_sources, init_staging_dirs) = match read_init_root_hints() {
        Ok(hints) => hints,
        Err(e) => {
            warn!(
                "skip Clean unmount for child zygote pid {}: failed to read init mountinfo: {}",
                pid, e
            );
            return true;
        }
    };
    let entries = match read_process_mount_entries(pid) {
        Ok(entries) => entries,
        Err(e) if is_process_gone_error(&e) => return false,
        Err(e) => {
            warn!(
                "skip Clean unmount for child zygote pid {}: failed to read mountinfo: {}",
                pid, e
            );
            return true;
        }
    };
    let zygote_maps = collect_live_zygote_mapped_files().unwrap_or_default();
    let mount_targets = collect_conflicting_mount_targets(
        &entries,
        clean_entries,
        &init_loop_sources,
        &init_staging_dirs,
        &zygote_maps,
    );
    if mount_targets.is_empty() {
        return false;
    }

    let fd_dir = match fs::read_dir(format!("/proc/{}/fd", pid)) {
        Ok(dir) => dir,
        Err(e) if is_process_gone_error(&e) => return false,
        Err(e) => {
            warn!(
                "skip Clean unmount for child zygote pid {}: failed to read /proc/{}/fd: {}",
                pid, pid, e
            );
            return true;
        }
    };
    let mut fd_paths = Vec::new();
    for entry_res in fd_dir {
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(e) if is_process_gone_error(&e) => continue,
            Err(e) => {
                warn!(
                    "skip Clean unmount for child zygote pid {}: failed to iterate /proc/{}/fd: {}",
                    pid, pid, e
                );
                return true;
            }
        };
        let name = entry.file_name();
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || !name_bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        match fs::read_link(entry.path()) {
            Ok(target) => fd_paths.push(target.as_os_str().as_bytes().to_vec()),
            Err(e) if is_process_gone_error(&e) => continue,
            Err(e) => {
                warn!(
                    "skip Clean unmount for child zygote pid {}: failed to readlink {:?}: {}",
                    pid,
                    entry.path(),
                    e
                );
                return true;
            }
        }
    }

    if let Some((fd_path, mount_target)) = fd_targets_conflict_with_mounts(&fd_paths, &mount_targets)
    {
        warn!(
            "skip Clean unmount for child zygote pid {}: open fd ({}) resides under {}",
            pid,
            String::from_utf8_lossy(fd_path),
            String::from_utf8_lossy(mount_target)
        );
        return true;
    }
    false
}

/// Checks whether a child zygote (`webview_zygote`, `app_zygote`) holds any open
/// descriptor under a mount that switching into the `Clean` namespace would detach.
///
/// Unlike leaf app processes, child zygotes call `ForkCommon()` ->
/// `FileDescriptorTable::ReopenOrDetach()` on every future fork, so detaching a mount
/// backing an inherited open FD causes every child they fork to abort with `ENOENT`.
#[allow(dead_code)]
pub fn process_has_conflicting_fd(pid: i32) -> bool {
    process_has_conflicting_fd_with_clean(pid, None)
}

fn remaining_timeout_ms(deadline: Instant, context: &str) -> Result<i32> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!("timed out ({}) before deadline elapsed", context);
    }
    Ok(remaining.as_millis().clamp(1, i32::MAX as u128) as i32)
}

fn poll_fd_until(fd: RawFd, events: i16, deadline: Instant, context: &str) -> Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        let timeout_ms = remaining_timeout_ms(deadline, context)?;
        let pret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if pret < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            bail!("poll ({}) failed: {}", context, Error::last_os_error());
        }
        if pret == 0 {
            bail!("poll ({}) timed out before deadline elapsed", context);
        }
        return Ok(());
    }
}

fn write_all_with_deadline(
    fd: RawFd,
    data: &[u8],
    deadline: Instant,
    context: &str,
) -> Result<()> {
    let mut written = 0usize;
    while written < data.len() {
        poll_fd_until(fd, libc::POLLOUT, deadline, context)?;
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

fn read_exact_with_deadline(
    fd: RawFd,
    buf: &mut [u8],
    deadline: Instant,
    context: &str,
) -> Result<()> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        poll_fd_until(fd, libc::POLLIN, deadline, context)?;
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
            bail!("read ({}) failed: {}", context, Error::last_os_error());
        }
        if n == 0 {
            bail!("read ({}) hit unexpected EOF", context);
        }
        read_total += n as usize;
    }
    Ok(())
}

fn set_cloexec(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

fn open_self_mountinfo() -> Option<OwnedFd> {
    let raw = unsafe { libc::open(c"/proc/self/mountinfo".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        warn!("nsdaemon: open /proc/self/mountinfo failed: {}", Error::last_os_error());
        None
    } else {
        Some(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn select_pending_unmount_targets(
    entries: &[MountEntry],
    init_loop_sources: &[String],
    init_staging_dirs: &[String],
    last_zygote_maps: Option<&[ZygoteMappedFile]>,
    failed_mnt_ids: &mut HashSet<i32>,
    mode: NsDaemonMode,
) -> Vec<(i32, CString)> {
    let live_mnt_ids: HashSet<i32> = entries.iter().map(|e| e.mnt_id).collect();
    failed_mnt_ids.retain(|id| live_mnt_ids.contains(id));

    let defer_block_bind_mounts = mode == NsDaemonMode::Respawn && last_zygote_maps.is_none();
    let zygote_maps = last_zygote_maps.unwrap_or(&[]);
    collect_unmount_targets_from_entries_inner(
        entries,
        init_loop_sources,
        init_staging_dirs,
        zygote_maps,
        defer_block_bind_mounts,
    )
    .into_iter()
    .filter(|(mnt_id, _)| !failed_mnt_ids.contains(mnt_id))
    .collect()
}

fn clean_current_namespace(
    last_zygote_maps: &mut Option<Vec<ZygoteMappedFile>>,
    failed_mnt_ids: &mut HashSet<i32>,
    mode: NsDaemonMode,
) {
    let (init_loop_sources, init_staging_dirs) = match read_init_root_hints() {
        Ok(hints) => hints,
        Err(err) => {
            warn!("nsdaemon: failed to read init mountinfo: {}", err);
            (Vec::new(), Vec::new())
        }
    };
    let entries = match read_self_mount_entries() {
        Ok(e) => e,
        Err(err) => {
            warn!("nsdaemon: failed to read /proc/self/mountinfo: {}", err);
            return;
        }
    };
    if let Some(fresh) = collect_live_zygote_mapped_files() {
        *last_zygote_maps = Some(fresh);
    }
    let targets = select_pending_unmount_targets(
        &entries,
        &init_loop_sources,
        &init_staging_dirs,
        last_zygote_maps.as_deref(),
        failed_mnt_ids,
        mode,
    );
    if targets.is_empty() {
        return;
    }

    // Re-assert slave propagation on `/` before detaching anything so an unmount in
    // `Clean` can never propagate back out to `init` or `zygote`.
    let slave_ret = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_SLAVE | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if slave_ret != 0 {
        warn!(
            "nsdaemon: mount(/, MS_SLAVE|MS_REC) failed ({}); skipping unmount",
            Error::last_os_error()
        );
        return;
    }

    let mut detached = 0usize;
    for (mnt_id, target) in &targets {
        let ret = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        if ret == 0 {
            detached += 1;
        } else {
            let err = Error::last_os_error();
            if failed_mnt_ids.insert(*mnt_id) {
                warn!(
                    "nsdaemon: umount2({}, mnt_id={}) failed ({}); suppressing retries until mount table changes",
                    target.to_string_lossy(),
                    mnt_id,
                    err
                );
            }
        }
    }
    if detached > 0 {
        failed_mnt_ids.clear();
    }
    debug!("nsdaemon: detached {}/{} root/module mount(s)", detached, targets.len());
}

fn read_clean_mounts_snapshot() -> Vec<u8> {
    let Ok(file) = fs::File::open("/proc/self/mounts") else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_CLEAN_MOUNTS_BYTES as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Vec::new();
    }
    if buf.len() == MAX_CLEAN_MOUNTS_BYTES {
        match buf.iter().rposition(|&b| b == b'\n') {
            Some(pos) => buf.truncate(pos + 1),
            None => buf.clear(),
        }
    }
    buf
}

/// Startup mode for the persistent `nsdaemon` child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsDaemonMode {
    /// Initial `Clean` namespace creation: after detaching initial root/module mounts,
    /// performs a one-time `unshare(CLONE_NEWNS)` + `mount("/", MS_SLAVE | MS_REC)` so
    /// the pinned `Clean` namespace has fresh contiguous `mnt_id`s before `zygiskd`
    /// opens `/proc/<pid>/ns/mnt`.
    Init,
    /// Respawn into an already-pinned `Clean` namespace FD: must never call
    /// `unshare(CLONE_NEWNS)` so `nsdaemon` continues watching the exact pinned namespace.
    Respawn,
}

impl NsDaemonMode {
    const fn as_arg(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Respawn => "respawn",
        }
    }

    /// Parses an optional CLI mode argument (`init` or `respawn`).
    ///
    /// Defaults to [`Self::Respawn`] when omitted or unrecognized so legacy callers or
    /// hot-install version skew can never accidentally split away from a pinned namespace.
    pub fn from_arg(arg: Option<&str>) -> Self {
        match arg {
            Some("init") => Self::Init,
            Some("respawn") | None => Self::Respawn,
            Some(other) => {
                warn!(
                    "nsdaemon: unknown mode '{}'; defaulting to respawn (no reclone)",
                    other
                );
                Self::Respawn
            }
        }
    }

    const fn should_reclone_once(self) -> bool {
        matches!(self, Self::Init)
    }
}

fn reclone_clean_namespace_once() {
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        warn!(
            "nsdaemon: post-clean unshare(CLONE_NEWNS) failed ({}); continuing in initial Clean namespace",
            Error::last_os_error()
        );
        return;
    }
    let slave_ret = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_SLAVE | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if slave_ret != 0 {
        warn!(
            "nsdaemon: post-reclone mount(/, MS_SLAVE|MS_REC) failed: {}",
            Error::last_os_error()
        );
    }
}

/// Entrypoint for the persistent `nsdaemon` child process running inside the private
/// `Clean` mount namespace. Never returns.
pub fn run_nsdaemon(ctrl_fd: RawFd, mode: NsDaemonMode) -> ! {
    set_cloexec(ctrl_fd);
    let ctrl = unsafe { OwnedFd::from_raw_fd(ctrl_fd) };
    let mut last_zygote_maps: Option<Vec<ZygoteMappedFile>> = None;
    let mut failed_mnt_ids: HashSet<i32> = HashSet::new();

    if mode.should_reclone_once() {
        // Detach root/module mounts first, then perform a one-time re-unshare so the
        // pinned Clean namespace starts with fresh contiguous `mnt_id`s.
        clean_current_namespace(&mut last_zygote_maps, &mut failed_mnt_ids, mode);
        reclone_clean_namespace_once();
        failed_mnt_ids.clear();
    }

    // Open mountinfo in the final Clean namespace before the clean/snapshot pass so any
    // mount arriving during startup advances the kernel poll event counter and wakes poll().
    let mut mountinfo_fd = open_self_mountinfo();
    clean_current_namespace(&mut last_zygote_maps, &mut failed_mnt_ids, mode);
    let clean_mounts = read_clean_mounts_snapshot();

    let len_u32 = u32::try_from(clean_mounts.len()).unwrap_or(0);
    let deadline = Instant::now() + HELPER_HANDSHAKE_TIMEOUT;
    let send_res = (|| -> Result<()> {
        write_all_with_deadline(ctrl.as_raw_fd(), &[1u8], deadline, "nsdaemon status")?;
        write_all_with_deadline(
            ctrl.as_raw_fd(),
            &len_u32.to_le_bytes(),
            deadline,
            "nsdaemon mounts len",
        )?;
        if len_u32 > 0 {
            write_all_with_deadline(
                ctrl.as_raw_fd(),
                &clean_mounts[..len_u32 as usize],
                deadline,
                "nsdaemon mounts data",
            )?;
        }
        Ok(())
    })();
    if let Err(e) = send_res {
        warn!("nsdaemon: failed to send initial ready frame: {}", e);
        std::process::exit(1);
    }

    loop {
        let (mi_raw, poll_timeout_ms) = match mountinfo_fd.as_ref() {
            Some(fd) => (fd.as_raw_fd(), -1),
            None => (-1, MOUNTINFO_REOPEN_BACKOFF_MS),
        };
        let mut pfds = [
            libc::pollfd {
                fd: mi_raw,
                events: libc::POLLERR | libc::POLLPRI,
                revents: 0,
            },
            libc::pollfd {
                fd: ctrl.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR,
                revents: 0,
            },
        ];
        let pret = unsafe {
            libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, poll_timeout_ms)
        };
        if pret < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            warn!("nsdaemon: poll failed: {}", Error::last_os_error());
            std::process::exit(1);
        }
        if pret == 0 {
            mountinfo_fd = open_self_mountinfo();
            if mountinfo_fd.is_some() {
                clean_current_namespace(&mut last_zygote_maps, &mut failed_mnt_ids, mode);
            }
            continue;
        }
        if (pfds[1].revents
            & (libc::POLLIN | libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL))
            != 0
        {
            debug!("nsdaemon: parent closed control socket, exiting");
            std::process::exit(0);
        }
        if (pfds[0].revents & libc::POLLNVAL) != 0 {
            mountinfo_fd = open_self_mountinfo();
            if mountinfo_fd.is_some() {
                clean_current_namespace(&mut last_zygote_maps, &mut failed_mnt_ids, mode);
            }
        } else if (pfds[0].revents & (libc::POLLERR | libc::POLLPRI)) != 0 {
            // Linux `mounts_poll()` tracks `m->poll_event` across `open()`/`poll()`, not `read()`.
            clean_current_namespace(&mut last_zygote_maps, &mut failed_mnt_ids, mode);
        }
    }
}

struct CleanDaemon {
    // Field declaration order matters: Rust drops fields top-to-bottom, so `ctrl_sock`
    // closes before `_reap_guard` sends `SIGKILL` and calls `waitpid`.
    ns_fd: Arc<OwnedFd>,
    ctrl_sock: OwnedFd,
    _reap_guard: ChildReapGuard,
    clean_mounts: Vec<u8>,
    generation: u64,
    dead_warned: AtomicBool,
}

impl CleanDaemon {
    fn child_pid(&self) -> libc::pid_t {
        self._reap_guard.pid
    }

    fn is_alive(&self) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.ctrl_sock.as_raw_fd(),
            events: libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR,
            revents: 0,
        };
        loop {
            let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ret < 0 {
                if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return false;
            }
            return (pfd.revents
                & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL))
                == 0;
        }
    }
}

/// Coordinates single-flight, cooldown-throttled background `nsdaemon` respawn attempts.
///
/// This is a leaf lock: no other lock in `MountNamespaceManager` is ever acquired while
/// holding `last_attempt`, and `try_begin`/`finish` are never called while holding
/// `clean_daemon` or `ops_lock`.
struct RespawnGate {
    in_flight: AtomicBool,
    last_attempt: Mutex<Option<Instant>>,
}

impl RespawnGate {
    fn new() -> Self {
        Self {
            in_flight: AtomicBool::new(false),
            last_attempt: Mutex::new(None),
        }
    }

    fn try_begin_for_generation(
        &self,
        now: Instant,
        cooldown: Duration,
        generation: &AtomicU64,
        expected_generation: u64,
    ) -> bool {
        if self.in_flight.load(Ordering::Acquire) {
            return false;
        }
        if generation.load(Ordering::Acquire) != expected_generation {
            return false;
        }
        let mut last = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
        if self.in_flight.load(Ordering::Relaxed) {
            return false;
        }
        if generation.load(Ordering::Acquire) != expected_generation {
            return false;
        }
        if let Some(prev) = *last {
            if now.saturating_duration_since(prev) < cooldown {
                return false;
            }
        }
        *last = Some(now);
        self.in_flight.store(true, Ordering::Release);
        true
    }

    fn finish_for_generation(
        &self,
        now: Instant,
        update_cooldown: bool,
        generation: &AtomicU64,
        expected_generation: u64,
    ) {
        let mut last = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
        if update_cooldown && generation.load(Ordering::Acquire) == expected_generation {
            *last = Some(now);
        }
        self.in_flight.store(false, Ordering::Release);
    }

    fn reset_cooldown(&self) {
        let mut last = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
        *last = None;
    }

    #[cfg(test)]
    fn is_in_flight(&self) -> bool {
        self.in_flight.load(Ordering::Acquire)
    }
}

/// RAII guard guaranteeing `RespawnGate::in_flight` is always cleared on every exit path
/// (including `thread::Builder::spawn` failure, early return, error, or unwind).
struct RespawnInFlightGuard {
    inner: Arc<MountNamespaceInner>,
    expected_generation: u64,
    succeeded_or_obsolete: bool,
}

impl RespawnInFlightGuard {
    fn new(inner: Arc<MountNamespaceInner>, expected_generation: u64) -> Self {
        Self {
            inner,
            expected_generation,
            succeeded_or_obsolete: false,
        }
    }

    fn mark_succeeded_or_obsolete(&mut self) {
        self.succeeded_or_obsolete = true;
    }
}

impl Drop for RespawnInFlightGuard {
    fn drop(&mut self) {
        self.inner.respawn_gate.finish_for_generation(
            Instant::now(),
            !self.succeeded_or_obsolete,
            &self.inner.generation,
            self.expected_generation,
        );
    }
}

enum NsSeed<'a> {
    /// Enter `/proc/{pid}/ns/mnt` and `unshare(CLONE_NEWNS)` to create a fresh `Clean` namespace.
    Pid(i32),
    /// Re-enter an already-pinned `Clean` namespace FD directly without unsharing.
    ExistingFd(&'a Arc<OwnedFd>),
}

impl NsSeed<'_> {
    const fn daemon_mode(&self) -> NsDaemonMode {
        match self {
            Self::Pid(_) => NsDaemonMode::Init,
            Self::ExistingFd(_) => NsDaemonMode::Respawn,
        }
    }
}

struct SpawnedDaemon {
    child_pid: libc::pid_t,
    // Keep `ctrl_sock` before `reap_guard` so dropping an uninstalled `SpawnedDaemon`
    // closes the control socket before sending `SIGKILL` and calling `waitpid`.
    ns_fd: Arc<OwnedFd>,
    ctrl_sock: OwnedFd,
    reap_guard: ChildReapGuard,
    clean_mounts: Vec<u8>,
}

impl SpawnedDaemon {
    fn into_clean_daemon(self, generation: u64) -> CleanDaemon {
        CleanDaemon {
            ns_fd: self.ns_fd,
            ctrl_sock: self.ctrl_sock,
            _reap_guard: self.reap_guard,
            clean_mounts: self.clean_mounts,
            generation,
            dead_warned: AtomicBool::new(false),
        }
    }
}

fn open_self_exe_fd(exe_cstr: &CString) -> Option<OwnedFd> {
    let raw = unsafe { libc::open(exe_cstr.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw >= 0 {
        return Some(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    let fallback =
        unsafe { libc::open(c"/proc/self/exe".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fallback >= 0 {
        Some(unsafe { OwnedFd::from_raw_fd(fallback) })
    } else {
        None
    }
}

fn spawn_nsdaemon(self_exe: &Path, seed: NsSeed<'_>) -> Result<SpawnedDaemon> {
    let mut sv = [-1 as RawFd; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        bail!("socketpair for nsdaemon failed: {}", Error::last_os_error());
    }
    let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    // Prepare every heap allocation and pre-opened FD BEFORE fork() so the child in a
    // multi-threaded daemon calls only async-signal-safe libc syscalls before exec.
    let parent_pid = unsafe { libc::getpid() };
    let pid_ns_path = match seed {
        NsSeed::Pid(pid) => Some(CString::new(format!("/proc/{}/ns/mnt", pid))?),
        NsSeed::ExistingFd(_) => None,
    };
    let pid_ns_ptr = pid_ns_path
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr());
    let existing_ns_raw_fd = match seed {
        NsSeed::Pid(_) => -1,
        NsSeed::ExistingFd(fd) => fd.as_raw_fd(),
    };

    let exe_cstr = CString::new(self_exe.as_os_str().as_bytes())?;
    let exe_fd = open_self_exe_fd(&exe_cstr);
    let exe_raw_fd = exe_fd.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    let proc_exe_fd_path = if exe_raw_fd >= 0 {
        Some(CString::new(format!("/proc/self/fd/{}", exe_raw_fd))?)
    } else {
        None
    };
    let proc_exe_fd_ptr = proc_exe_fd_path
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr());

    let argv0 = CString::new("nsdaemon")?;
    let arg_subcmd = CString::new("nsdaemon")?;
    let arg_fd = CString::new(child_sock.as_raw_fd().to_string())?;
    let arg_mode = CString::new(seed.daemon_mode().as_arg())?;
    let argv_ptrs: [*const libc::c_char; 5] = [
        argv0.as_ptr(),
        arg_subcmd.as_ptr(),
        arg_fd.as_ptr(),
        arg_mode.as_ptr(),
        std::ptr::null(),
    ];
    let empty_envp: [*const libc::c_char; 1] = [std::ptr::null()];
    let raw_envp = unsafe { environ };
    let envp = if raw_envp.is_null() {
        empty_envp.as_ptr()
    } else {
        raw_envp
    };

    match unsafe { libc::fork() } {
        0 => {
            // --- Child Process (async-signal-safe syscalls only) ---
            unsafe {
                // Do not set PR_SET_PDEATHSIG here: on Linux it binds to the spawning
                // thread (`task_struct`), so background respawn threads exiting would
                // immediately SIGKILL the freshly respawned nsdaemon. Parent exit is
                // handled by `getppid() != parent_pid` below and by the SOCK_CLOEXEC
                // `ctrl_sock` socketpair closing (`POLLHUP|POLLRDHUP`).
                if libc::getppid() != parent_pid {
                    libc::_exit(5);
                }
                libc::close(parent_sock.as_raw_fd());

                if existing_ns_raw_fd >= 0 {
                    // Re-enter the already-pinned Clean mount namespace without unsharing
                    // so the respawned nsdaemon watches the exact same namespace.
                    if libc::setns(existing_ns_raw_fd, libc::CLONE_NEWNS) != 0 {
                        libc::close(existing_ns_raw_fd);
                        libc::_exit(2);
                    }
                    libc::close(existing_ns_raw_fd);
                } else {
                    let ns_fd = libc::open(pid_ns_ptr, libc::O_RDONLY | libc::O_CLOEXEC);
                    if ns_fd < 0 {
                        libc::_exit(1);
                    }
                    if libc::setns(ns_fd, libc::CLONE_NEWNS) != 0 {
                        libc::close(ns_fd);
                        libc::_exit(2);
                    }
                    libc::close(ns_fd);

                    if libc::unshare(libc::CLONE_NEWNS) != 0 {
                        libc::_exit(3);
                    }
                }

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

                let child_fd = child_sock.as_raw_fd();
                let flags = libc::fcntl(child_fd, libc::F_GETFD);
                if flags < 0
                    || libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0
                {
                    libc::_exit(6);
                }

                // When re-entering an already-cleaned namespace, `/data/adb/modules/...`
                // (where `self_exe` lives) may already be detached. Executing the
                // pre-opened `O_CLOEXEC` executable FD via `execveat(AT_EMPTY_PATH)`
                // (with `/proc/self/fd/<fd>` fallback for pre-3.19 kernels) succeeds
                // regardless of whether the module mount still exists inside Clean ns.
                if exe_raw_fd >= 0 {
                    libc::syscall(
                        libc::SYS_execveat,
                        exe_raw_fd as libc::c_long,
                        c"".as_ptr(),
                        argv_ptrs.as_ptr(),
                        envp,
                        libc::AT_EMPTY_PATH as libc::c_long,
                    );
                    if !proc_exe_fd_ptr.is_null() {
                        libc::execv(proc_exe_fd_ptr, argv_ptrs.as_ptr());
                    }
                }
                libc::execv(exe_cstr.as_ptr(), argv_ptrs.as_ptr());
                libc::_exit(127);
            }
        }
        child_pid if child_pid > 0 => {
            // --- Parent Process ---
            let mut reap_guard = ChildReapGuard::new(child_pid);
            drop(child_sock);
            drop(exe_fd);

            let handshake_res = (|| -> Result<Vec<u8>> {
                let deadline = Instant::now() + HELPER_HANDSHAKE_TIMEOUT;
                let mut status = [0u8; 1];
                read_exact_with_deadline(
                    parent_sock.as_raw_fd(),
                    &mut status,
                    deadline,
                    "nsdaemon status",
                )?;
                if status[0] != 1 {
                    bail!("nsdaemon {} reported failure status {}", child_pid, status[0]);
                }

                let mut len_bytes = [0u8; 4];
                read_exact_with_deadline(
                    parent_sock.as_raw_fd(),
                    &mut len_bytes,
                    deadline,
                    "nsdaemon mounts len",
                )?;
                let len = u32::from_le_bytes(len_bytes) as usize;
                if len > MAX_CLEAN_MOUNTS_BYTES {
                    bail!(
                        "nsdaemon mounts snapshot too large ({} > {})",
                        len,
                        MAX_CLEAN_MOUNTS_BYTES
                    );
                }
                let mut clean_mounts = vec![0u8; len];
                if len > 0 {
                    read_exact_with_deadline(
                        parent_sock.as_raw_fd(),
                        &mut clean_mounts,
                        deadline,
                        "nsdaemon mounts data",
                    )?;
                }
                Ok(clean_mounts)
            })();
            let clean_mounts = match handshake_res {
                Ok(mounts) => mounts,
                Err(e) => {
                    if let Some(exit_status) = reap_guard.reap_exit_status() {
                        bail!(
                            "{} (nsdaemon pid {} exited with {})",
                            e,
                            child_pid,
                            exit_status
                        );
                    }
                    return Err(e);
                }
            };

            let ns_fd = match seed {
                NsSeed::Pid(_) => {
                    let ns_file = fs::File::open(format!("/proc/{}/ns/mnt", child_pid))?;
                    Arc::new(OwnedFd::from(ns_file))
                }
                NsSeed::ExistingFd(existing) => Arc::clone(existing),
            };

            Ok(SpawnedDaemon {
                child_pid,
                ns_fd,
                ctrl_sock: parent_sock,
                reap_guard,
                clean_mounts,
            })
        }
        _ => bail!(Error::last_os_error()),
    }
}

struct MountNamespaceInner {
    self_exe: PathBuf,
    clean_daemon: RwLock<Option<CleanDaemon>>,
    /// Serializes `nsdaemon` spawning without blocking concurrent fast-path readers.
    ops_lock: Mutex<()>,
    generation: AtomicU64,
    respawn_gate: RespawnGate,
}

impl MountNamespaceInner {
    fn maybe_trigger_respawn(self: &Arc<Self>, expected_generation: u64) {
        if !self.respawn_gate.try_begin_for_generation(
            Instant::now(),
            RESPAWN_COOLDOWN,
            &self.generation,
            expected_generation,
        ) {
            return;
        }
        let inner = Arc::clone(self);
        let mut guard = RespawnInFlightGuard::new(Arc::clone(self), expected_generation);
        // Leave thread unnamed to avoid exposing a fingerprinting thread comm in /proc.
        let spawn_res = std::thread::Builder::new()
            .stack_size(RESPAWN_THREAD_STACK_SIZE)
            .spawn(move || {
                respawn_into_pinned_namespace(&inner, expected_generation, &mut guard);
            });
        if let Err(err) = spawn_res {
            warn!(
                "failed to spawn background nsdaemon respawn thread: {}",
                err
            );
        }
    }
}

fn respawn_into_pinned_namespace(
    inner: &Arc<MountNamespaceInner>,
    expected_generation: u64,
    guard: &mut RespawnInFlightGuard,
) {
    enum SwapOutcome {
        Swapped {
            child_pid: libc::pid_t,
            mounts_len: usize,
            old_daemon: Option<CleanDaemon>,
        },
        Discarded(CleanDaemon),
        Skipped,
    }

    let res: Result<SwapOutcome> = (|| {
        let _ops = inner
            .ops_lock
            .lock()
            .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;

        if inner.generation.load(Ordering::Acquire) != expected_generation {
            return Ok(SwapOutcome::Skipped);
        }

        let pinned_ns_fd = {
            let read_guard = inner
                .clean_daemon
                .read()
                .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
            let Some(daemon) = read_guard.as_ref() else {
                return Ok(SwapOutcome::Skipped);
            };
            if daemon.generation != expected_generation || daemon.is_alive() {
                return Ok(SwapOutcome::Skipped);
            }
            Arc::clone(&daemon.ns_fd)
        };

        let spawned = spawn_nsdaemon(&inner.self_exe, NsSeed::ExistingFd(&pinned_ns_fd))?;
        let child_pid = spawned.child_pid;
        let mounts_len = spawned.clean_mounts.len();
        let new_daemon = spawned.into_clean_daemon(expected_generation);

        if inner.generation.load(Ordering::Acquire) != expected_generation {
            return Ok(SwapOutcome::Discarded(new_daemon));
        }

        let swap_outcome = {
            let mut write_guard = inner
                .clean_daemon
                .write()
                .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
            let still_same_dead = inner.generation.load(Ordering::Acquire) == expected_generation
                && write_guard.as_ref().is_some_and(|d| {
                    d.generation == expected_generation
                        && Arc::ptr_eq(&d.ns_fd, &pinned_ns_fd)
                        && !d.is_alive()
                });
            if still_same_dead {
                let old_daemon = write_guard.replace(new_daemon);
                SwapOutcome::Swapped {
                    child_pid,
                    mounts_len,
                    old_daemon,
                }
            } else {
                SwapOutcome::Discarded(new_daemon)
            }
        };
        Ok(swap_outcome)
    })();

    // Both `clean_daemon.write()` and `ops_lock` are released before dropping any
    // `CleanDaemon` (and its `ChildReapGuard`).
    match res {
        Ok(SwapOutcome::Swapped {
            child_pid,
            mounts_len,
            old_daemon,
        }) => {
            drop(old_daemon);
            guard.mark_succeeded_or_obsolete();
            info!(
                "nsdaemon respawned (pid {}) into pinned Clean namespace ({} bytes clean mounts)",
                child_pid, mounts_len
            );
        }
        Ok(SwapOutcome::Discarded(new_daemon)) => {
            drop(new_daemon);
            guard.mark_succeeded_or_obsolete();
            debug!(
                "MountNamespaceManager was reset or updated while respawning nsdaemon; discarded respawned child"
            );
        }
        Ok(SwapOutcome::Skipped) => {
            guard.mark_succeeded_or_obsolete();
        }
        Err(err) => {
            warn!(
                "failed to respawn nsdaemon into pinned Clean namespace: {:#}",
                err
            );
        }
    }
}

/// Manages the lifecycle of the persistent `nsdaemon` and its cached `Clean` mount namespace FD.
pub struct MountNamespaceManager {
    inner: Arc<MountNamespaceInner>,
}

impl MountNamespaceManager {
    pub fn new(self_exe: PathBuf) -> Self {
        Self {
            inner: Arc::new(MountNamespaceInner {
                self_exe,
                clean_daemon: RwLock::new(None),
                ops_lock: Mutex::new(()),
                generation: AtomicU64::new(0),
                respawn_gate: RespawnGate::new(),
            }),
        }
    }

    /// Returns a cloned handle to the cached `Clean` mount namespace FD, if ready.
    ///
    /// Never blocks on respawn: if `nsdaemon` has exited, hands out the already-pinned
    /// `ns_fd` immediately and triggers a cooldown-throttled, single-flight background
    /// respawn directly into that same pinned `Clean` namespace.
    pub fn get_clean_namespace_fd(&self) -> Option<Arc<OwnedFd>> {
        let (ns_fd, dead_generation) = {
            let guard = self.inner.clean_daemon.read().ok()?;
            let daemon = guard.as_ref()?;
            let ns_fd = Arc::clone(&daemon.ns_fd);
            let dead_gen = if !daemon.is_alive() {
                if !daemon.dead_warned.swap(true, Ordering::AcqRel) {
                    warn!(
                        "nsdaemon control socket closed; scheduling background respawn while serving pinned Clean namespace FD"
                    );
                }
                Some(daemon.generation)
            } else {
                None
            };
            (ns_fd, dead_gen)
        };
        if let Some(expected_generation) = dead_generation {
            self.inner.maybe_trigger_respawn(expected_generation);
        }
        Some(ns_fd)
    }

    /// Checks whether a child zygote (`webview_zygote`, `app_zygote`) holds any open
    /// descriptor under a mount that switching into the live `Clean` namespace would detach.
    ///
    /// Compares `pid`'s root mounts against the live `Clean` namespace mount table unioned
    /// with simulated unmount targets, falling back to simulation if `Clean` is unreadable.
    pub fn process_has_conflicting_fd(&self, pid: i32) -> bool {
        let clean_pid = self
            .inner
            .clean_daemon
            .read()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .filter(|d| d.is_alive())
                    .map(CleanDaemon::child_pid)
            });
        let clean_entries = clean_pid.and_then(|cpid| match read_process_mount_entries(cpid) {
            Ok(entries) => Some(entries),
            Err(e) => {
                debug!(
                    "process_has_conflicting_fd(pid {}): failed to read nsdaemon {} mountinfo ({}); falling back to simulation",
                    pid, cpid, e
                );
                None
            }
        });
        process_has_conflicting_fd_with_clean(pid, clean_entries.as_deref())
    }

    /// Ensures the `Clean` mount namespace and its persistent `nsdaemon` are running,
    /// returning the sanitized `/proc/self/mounts` snapshot for scrubbing bionic's `mntbuf`.
    ///
    /// When `recheck_preserved` is true (used once post-preload by `zygote`), rebuilds
    /// `CleanNs` only if a zygote-mapped block-device root mount is missing from the
    /// existing `Clean` namespace.
    pub fn ensure_clean_namespace(&self, pid: i32, recheck_preserved: bool) -> Result<Vec<u8>> {
        let fast_snapshot = {
            let guard = self
                .inner
                .clean_daemon
                .read()
                .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
            guard
                .as_ref()
                .filter(|d| d.is_alive())
                .map(|d| (d.generation, d.child_pid(), d.clean_mounts.clone()))
        };
        if let Some((cur_gen, child_pid, clean_mounts)) = fast_snapshot
            && (!recheck_preserved || !clean_ns_missing_preserved_mounts(child_pid, pid))
            && self.inner.generation.load(Ordering::Acquire) == cur_gen
        {
            return Ok(clean_mounts);
        }

        enum InstallOutcome {
            AlreadyAlive(Vec<u8>),
            Installed {
                ret_mounts: Vec<u8>,
                old_daemon: Option<CleanDaemon>,
                child_pid: libc::pid_t,
                rebuilt_post_preload: bool,
            },
            ResetDuringStart(CleanDaemon),
        }

        let outcome = (|| -> Result<InstallOutcome> {
            let _ops = self
                .inner
                .ops_lock
                .lock()
                .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;

            let existing = {
                let guard = self
                    .inner
                    .clean_daemon
                    .read()
                    .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
                guard
                    .as_ref()
                    .filter(|d| d.is_alive())
                    .map(|d| (d.generation, d.child_pid(), d.clean_mounts.clone()))
            };

            let (expected_gen, rebuilt_post_preload) = match existing {
                Some((cur_gen, child_pid, clean_mounts)) => {
                    if !recheck_preserved || !clean_ns_missing_preserved_mounts(child_pid, pid) {
                        if self.inner.generation.load(Ordering::Acquire) != cur_gen {
                            bail!("MountNamespaceManager was reset while checking Clean namespace");
                        }
                        return Ok(InstallOutcome::AlreadyAlive(clean_mounts));
                    }
                    (cur_gen, true)
                }
                None => (self.inner.generation.load(Ordering::Acquire), false),
            };

            let spawned = spawn_nsdaemon(&self.inner.self_exe, NsSeed::Pid(pid))?;
            let child_pid = spawned.child_pid;
            let ret_mounts = spawned.clean_mounts.clone();
            let mut new_daemon = spawned.into_clean_daemon(expected_gen);

            if self.inner.generation.load(Ordering::Acquire) != expected_gen {
                return Ok(InstallOutcome::ResetDuringStart(new_daemon));
            }

            let mut guard = self
                .inner
                .clean_daemon
                .write()
                .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
            if rebuilt_post_preload {
                let next_gen = expected_gen.wrapping_add(1);
                if self
                    .inner
                    .generation
                    .compare_exchange(expected_gen, next_gen, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    drop(guard);
                    return Ok(InstallOutcome::ResetDuringStart(new_daemon));
                }
                new_daemon.generation = next_gen;
            } else if self.inner.generation.load(Ordering::Acquire) != expected_gen {
                drop(guard);
                return Ok(InstallOutcome::ResetDuringStart(new_daemon));
            }
            let old_daemon = guard.replace(new_daemon);
            Ok(InstallOutcome::Installed {
                ret_mounts,
                old_daemon,
                child_pid,
                rebuilt_post_preload,
            })
        })()?;

        match outcome {
            InstallOutcome::AlreadyAlive(mounts) => Ok(mounts),
            InstallOutcome::Installed {
                ret_mounts,
                old_daemon,
                child_pid,
                rebuilt_post_preload,
            } => {
                drop(old_daemon);
                self.inner.respawn_gate.reset_cooldown();
                if rebuilt_post_preload {
                    info!(
                        "Rebuilt Clean namespace post-preload to preserve newly mapped zygote bind mount(s)"
                    );
                }
                trace!(
                    "Clean namespace maintained by nsdaemon pid {} ({} bytes clean mounts)",
                    child_pid,
                    ret_mounts.len()
                );
                Ok(ret_mounts)
            }
            InstallOutcome::ResetDuringStart(new_daemon) => {
                drop(new_daemon);
                bail!("MountNamespaceManager was reset while starting nsdaemon");
            }
        }
    }

    /// Stops `nsdaemon` and drops the cached `Clean` mount namespace FD (e.g. on zygote restart).
    pub fn reset(&self) {
        self.inner.generation.fetch_add(1, Ordering::AcqRel);
        self.inner.respawn_gate.reset_cooldown();
        let old = match self.inner.clean_daemon.write() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        drop(old);
        debug!("MountNamespaceManager: reset Clean namespace and stopped nsdaemon");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse_fixture(text: &str) -> Vec<MountEntry> {
        parse_mountinfo_reader(Cursor::new(text)).expect("fixture should parse")
    }

    fn target_paths(targets: &[(i32, CString)]) -> Vec<&str> {
        targets
            .iter()
            .map(|(_, c)| c.to_str().unwrap())
            .collect()
    }

    #[test]
    fn detects_late_loop_bind_mount_after_modules_dir_unmounted() {
        let init_mountinfo = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro,seclabel
112 48 7:38 / /data/adb/modules rw,relatime shared:45 - ext4 /dev/block/loop38 rw,seclabel
389 92 7:38 /zygisk_lsposed/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro,relatime shared:88 - ext4 /dev/block/loop38 ro,seclabel
";
        let init_entries = parse_fixture(init_mountinfo);
        let init_loop_sources = find_adb_loop_sources(&init_entries);
        assert_eq!(init_loop_sources, vec!["/dev/block/loop38"]);

        let clean_mountinfo = "\
35 1 254:0 / / ro,relatime master:1 - erofs /dev/block/dm-0 ro,seclabel
389 92 7:38 /zygisk_lsposed/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro,relatime master:88 - ext4 /dev/block/loop38 ro,seclabel
";
        let clean_entries = parse_fixture(clean_mountinfo);

        assert!(collect_unmount_targets_from_entries(&clean_entries, &[], &[], &[]).is_empty());

        let targets =
            collect_unmount_targets_from_entries(&clean_entries, &init_loop_sources, &[], &[]);
        assert_eq!(
            targets,
            vec![(389, CString::new("/apex/com.android.art/bin/dex2oat64").unwrap())]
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
        let init_loop_sources = find_adb_loop_sources(&init_entries);
        assert_eq!(
            init_loop_sources,
            vec!["/dev/block/loop42", "/dev/block/loop43"]
        );

        let targets = collect_unmount_targets_from_entries(&init_entries, &[], &[], &[]);
        assert_eq!(
            target_paths(&targets),
            vec![
                "/apex/com.android.art/bin/dex2oat64",
                "/data/adb/hybrid-mount/mnt",
                "/data/adb/metamodule/mnt",
                "/data/adb/ksu/tmp",
                "/vendor/bin/bar",
                "/system/bin/foo",
            ]
        );

        let clean_mountinfo = "\
35 1 254:0 / / ro,relatime master:1 - erofs /dev/block/dm-0 ro,seclabel
95 35 7:5 / /apex/com.android.art ro,relatime master:10 - erofs /dev/block/loop5 ro,seclabel
96 48 7:5 / /data/adblock/cache rw,relatime master:20 - ext4 /dev/block/loop5 rw,seclabel
310 95 7:42 /mod/bin/a /apex/com.android.art/bin/a ro,relatime master:88 - ext4 /dev/block/loop42 ro,seclabel
311 35 7:43 /mod/bin/b /vendor/bin/b ro,relatime master:89 - ext4 /dev/block/loop43 ro,seclabel
";
        let clean_entries = parse_fixture(clean_mountinfo);
        let late_targets =
            collect_unmount_targets_from_entries(&clean_entries, &init_loop_sources, &[], &[]);
        assert_eq!(
            target_paths(&late_targets),
            vec!["/apex/com.android.art/bin/a", "/vendor/bin/b"]
        );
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
        let targets = collect_unmount_targets_from_entries(&entries, &[], &[], &[]);

        assert_eq!(
            target_paths(&targets),
            vec![
                "/vendor/bin",
                "/system_ext/app",
                "/system/etc",
                "/product/overlay",
            ]
        );
    }

    #[test]
    fn unescapes_octal_paths_and_sorts_stacked_mounts_descending() {
        let mountinfo = "\
50 35 254:55 /data/adb/modules/a /system/etc/My\\040Dir ro,relatime - f2fs /dev/block/dm-55 ro
75 50 254:55 /adb/modules/b /system/etc/My\\040Dir ro,relatime - f2fs /dev/block/dm-55 ro
80 75 254:55 /adb/modules/c /system/etc/My\\040Dir/sub ro,relatime - f2fs /dev/block/dm-55 ro
";
        let entries = parse_fixture(mountinfo);
        let targets = collect_unmount_targets_from_entries(&entries, &[], &[], &[]);

        assert_eq!(
            target_paths(&targets),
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
        assert!(collect_unmount_targets_from_entries(&entries, &[], &[], &[]).is_empty());
    }

    #[test]
    fn handles_datadir_plus_and_escaped_overlay_options() {
        let mountinfo = "\
200 35 0:82 / /vendor/app ro,relatime - overlay overlay ro,datadir+=/data/adb/modules/m1/vendor/app,datadir+=/vendor/app
201 35 0:83 / /system/fonts ro,relatime - overlay overlay ro,lowerdir=/data/adb/modules/m\\:2/fonts:/system/fonts
202 35 0:84 / /system/media ro,relatime - overlay overlay ro,lowerdir=/system/foo\\:bar:/system/media
";
        let entries = parse_fixture(mountinfo);
        let targets = collect_unmount_targets_from_entries(&entries, &[], &[], &[]);

        assert_eq!(target_paths(&targets), vec!["/system/fonts", "/vendor/app"]);
    }

    #[test]
    fn sorts_nested_child_before_parent_even_with_reused_lower_mnt_id() {
        let mountinfo = "\
500 35 254:55 /data/adb/modules/a /system/etc/pkg ro,relatime - f2fs /dev/block/dm-55 ro
42 500 254:55 /adb/modules/b /system/etc/pkg/sub ro,relatime - f2fs /dev/block/dm-55 ro
410 35 254:55 /adb/modules/c /system/etc/pkg ro,relatime - f2fs /dev/block/dm-55 ro
";
        let entries = parse_fixture(mountinfo);
        let targets = collect_unmount_targets_from_entries(&entries, &[], &[], &[]);
        assert_eq!(
            target_paths(&targets),
            vec!["/system/etc/pkg/sub", "/system/etc/pkg", "/system/etc/pkg"]
        );
    }

    #[test]
    fn subpath_and_fd_conflict_checks_respect_boundaries_and_skips() {
        assert!(is_same_or_subpath("/product", "/product"));
        assert!(is_same_or_subpath("/product/overlay/a.apk", "/product"));
        assert!(!is_same_or_subpath("/product_extra/a.apk", "/product"));
        assert!(!is_same_or_subpath("/prod", "/product"));
        assert!(is_same_or_subpath("/product", "/"));
        assert!(is_same_or_subpath("/", "/"));
        assert!(!is_same_or_subpath("relative/path", "/"));
        assert!(!is_same_or_subpath("/product", ""));

        let mounts: Vec<Vec<u8>> = vec![
            b"/product/overlay".to_vec(),
            b"/system/fonts".to_vec(),
        ];

        assert!(fd_targets_conflict_with_mounts(
            &[
                b"pipe:[1234]".to_vec(),
                b"/dev/null".to_vec(),
                b"/dev/binder".to_vec(),
                b"/product/overlay/foo.apk (deleted)".to_vec(),
                b"/product/overlay_other/foo.apk".to_vec(),
            ],
            &mounts
        )
        .is_none());

        assert_eq!(
            fd_targets_conflict_with_mounts(
                &[b"/product/overlay/bar.apk".to_vec()],
                &mounts
            ),
            Some((
                b"/product/overlay/bar.apk".as_slice(),
                b"/product/overlay".as_slice()
            ))
        );

        let non_utf8_fd = vec![b"/product/overlay/\xff.apk".to_vec()];
        assert_eq!(
            fd_targets_conflict_with_mounts(&non_utf8_fd, &mounts),
            Some((
                b"/product/overlay/\xff.apk".as_slice(),
                b"/product/overlay".as_slice()
            ))
        );

        let dev_mounts: Vec<Vec<u8>> = vec![b"/dev/pts".to_vec()];
        assert!(fd_targets_conflict_with_mounts(&[b"/dev/null".to_vec()], &dev_mounts).is_none());
        assert_eq!(
            fd_targets_conflict_with_mounts(&[b"/dev/pts/0".to_vec()], &dev_mounts),
            Some((b"/dev/pts/0".as_slice(), b"/dev/pts".as_slice()))
        );
    }

    #[test]
    fn finds_adb_loop_sources_for_both_dev_block_loop_and_dev_loop() {
        let init_mountinfo = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro,seclabel
95 35 7:5 / /apex/com.android.art ro,relatime shared:10 - erofs /dev/loop5 ro,seclabel
112 48 7:7 / /data/adb/modules rw,relatime shared:45 - ext4 /dev/loop7 rw,seclabel
113 48 7:12 / /data/adb/hybrid/mnt rw,relatime shared:46 - ext4 /dev/loop12p1 rw,seclabel
114 48 7:42 / /data/adb/metamodule/mnt rw,relatime shared:47 - ext4 /dev/block/loop42 rw,seclabel
115 48 7:7 / /data/adb/modules/dup rw,relatime shared:45 - ext4 /dev/loop7 rw,seclabel
116 48 0:60 / /data/adb/fake1 rw,relatime shared:48 - tmpfs /dev/loop-control rw
117 48 0:61 / /data/adb/fake2 rw,relatime shared:49 - tmpfs /dev/loop rw
118 48 0:62 / /data/adb/fake3 rw,relatime shared:50 - tmpfs /dev/loopback0 rw
";
        let init_entries = parse_fixture(init_mountinfo);
        let init_loop_sources = find_adb_loop_sources(&init_entries);
        assert_eq!(
            init_loop_sources,
            vec!["/dev/block/loop42", "/dev/loop12p1", "/dev/loop7"]
        );

        let clean_mountinfo = "\
35 1 254:0 / / ro,relatime master:1 - erofs /dev/block/dm-0 ro,seclabel
95 35 7:5 / /apex/com.android.art ro,relatime master:10 - erofs /dev/loop5 ro,seclabel
310 95 7:7 /mod/bin/dex2oat /apex/com.android.art/bin/dex2oat ro,relatime master:88 - ext4 /dev/loop7 ro,seclabel
311 35 7:12 /mod/bin/bar /vendor/bin/bar ro,relatime master:89 - ext4 /dev/loop12p1 ro,seclabel
";
        let clean_entries = parse_fixture(clean_mountinfo);
        let late_targets =
            collect_unmount_targets_from_entries(&clean_entries, &init_loop_sources, &[], &[]);
        assert_eq!(
            target_paths(&late_targets),
            vec!["/apex/com.android.art/bin/dex2oat", "/vendor/bin/bar"]
        );
    }

    #[test]
    fn respawn_gate_enforces_single_flight_cooldown_and_generation_reset() {
        let gate = RespawnGate::new();
        let generation = AtomicU64::new(0);
        let t0 = Instant::now();
        let cooldown = Duration::from_secs(5);

        // Stale generation is rejected immediately without marking in-flight.
        assert!(!gate.try_begin_for_generation(t0, cooldown, &generation, 1));
        assert!(!gate.is_in_flight());

        // First attempt succeeds and blocks concurrent attempts regardless of elapsed time.
        assert!(gate.try_begin_for_generation(t0, cooldown, &generation, 0));
        assert!(gate.is_in_flight());
        assert!(!gate.try_begin_for_generation(
            t0 + Duration::from_secs(30),
            cooldown,
            &generation,
            0
        ));

        // Completing without cooldown refresh (success/obsolete) clears in-flight but keeps
        // the initial attempt timestamp so rapid crash loops stay throttled.
        gate.finish_for_generation(t0 + Duration::from_secs(1), false, &generation, 0);
        assert!(!gate.is_in_flight());
        assert!(!gate.try_begin_for_generation(
            t0 + Duration::from_secs(4),
            cooldown,
            &generation,
            0
        ));

        // Once cooldown elapses, a new respawn attempt is allowed.
        let t1 = t0 + Duration::from_secs(5);
        assert!(gate.try_begin_for_generation(t1, cooldown, &generation, 0));

        // A failed attempt that lasted 6s refreshes the cooldown timestamp on finish so
        // timeouts do not trigger back-to-back retries with zero gap.
        let t_fail = t1 + Duration::from_secs(6);
        gate.finish_for_generation(t_fail, true, &generation, 0);
        assert!(!gate.is_in_flight());
        assert!(!gate.try_begin_for_generation(
            t_fail + Duration::from_secs(4),
            cooldown,
            &generation,
            0
        ));
        assert!(gate.try_begin_for_generation(
            t_fail + Duration::from_secs(5),
            cooldown,
            &generation,
            0
        ));

        // Generation bump + reset_cooldown while an older respawn is still in flight:
        // new generation still waits for in-flight completion, and when the stale worker
        // finishes with `update_cooldown = true`, it does not clobber the cleared cooldown.
        generation.fetch_add(1, Ordering::AcqRel);
        gate.reset_cooldown();
        assert!(!gate.try_begin_for_generation(
            t_fail + Duration::from_secs(5),
            cooldown,
            &generation,
            1
        ));
        gate.finish_for_generation(t_fail + Duration::from_secs(6), true, &generation, 0);
        assert!(!gate.is_in_flight());
        assert!(gate.try_begin_for_generation(
            t_fail + Duration::from_secs(6),
            cooldown,
            &generation,
            1
        ));
        gate.finish_for_generation(t_fail + Duration::from_secs(6), false, &generation, 1);
    }

    #[test]
    fn respawn_in_flight_guard_clears_state_on_drop_and_respects_reset() {
        let mgr = MountNamespaceManager::new(PathBuf::from("/proc/self/exe"));
        let now = Instant::now();

        assert!(mgr.inner.respawn_gate.try_begin_for_generation(
            now,
            RESPAWN_COOLDOWN,
            &mgr.inner.generation,
            0
        ));
        {
            let _guard = RespawnInFlightGuard::new(Arc::clone(&mgr.inner), 0);
            assert!(mgr.inner.respawn_gate.is_in_flight());
        }
        // Unmarked drop simulates failure: in-flight cleared and cooldown enforced.
        assert!(!mgr.inner.respawn_gate.is_in_flight());
        assert!(!mgr.inner.respawn_gate.try_begin_for_generation(
            Instant::now(),
            RESPAWN_COOLDOWN,
            &mgr.inner.generation,
            0
        ));

        // Reset clears cooldown and bumps generation so new generation can begin immediately.
        mgr.reset();
        assert_eq!(mgr.inner.generation.load(Ordering::Acquire), 1);
        assert!(mgr.inner.respawn_gate.try_begin_for_generation(
            Instant::now(),
            RESPAWN_COOLDOWN,
            &mgr.inner.generation,
            1
        ));
        {
            let _stale_guard = RespawnInFlightGuard::new(Arc::clone(&mgr.inner), 1);
            // Reset while guard is live bumps generation to 2 and clears cooldown.
            mgr.reset();
        }
        // Stale guard drop must clear in-flight without re-arming cooldown for generation 2.
        assert!(!mgr.inner.respawn_gate.is_in_flight());
        assert!(mgr.inner.respawn_gate.try_begin_for_generation(
            Instant::now(),
            RESPAWN_COOLDOWN,
            &mgr.inner.generation,
            2
        ));
        let mut ok_guard = RespawnInFlightGuard::new(Arc::clone(&mgr.inner), 2);
        ok_guard.mark_succeeded_or_obsolete();
        drop(ok_guard);
        assert!(!mgr.inner.respawn_gate.is_in_flight());
    }

    #[test]
    fn nsdaemon_mode_parsing_and_seed_mapping_protect_pinned_respawn() {
        assert_eq!(NsDaemonMode::from_arg(Some("init")), NsDaemonMode::Init);
        assert_eq!(
            NsDaemonMode::from_arg(Some("respawn")),
            NsDaemonMode::Respawn
        );
        // Omitted or unknown mode must default safely to Respawn (never re-unshare).
        assert_eq!(NsDaemonMode::from_arg(None), NsDaemonMode::Respawn);
        assert_eq!(NsDaemonMode::from_arg(Some("")), NsDaemonMode::Respawn);
        assert_eq!(
            NsDaemonMode::from_arg(Some("unexpected")),
            NsDaemonMode::Respawn
        );

        assert!(NsDaemonMode::Init.should_reclone_once());
        assert!(!NsDaemonMode::Respawn.should_reclone_once());

        assert_eq!(
            NsDaemonMode::from_arg(Some(NsDaemonMode::Init.as_arg())),
            NsDaemonMode::Init
        );
        assert_eq!(
            NsDaemonMode::from_arg(Some(NsDaemonMode::Respawn.as_arg())),
            NsDaemonMode::Respawn
        );

        assert_eq!(NsSeed::Pid(1).daemon_mode(), NsDaemonMode::Init);
        let devnull = Arc::new(OwnedFd::from(
            fs::File::open("/dev/null").expect("open /dev/null"),
        ));
        assert_eq!(
            NsSeed::ExistingFd(&devnull).daemon_mode(),
            NsDaemonMode::Respawn
        );
    }

    #[test]
    fn parses_live_self_mountinfo_and_handles_empty_manager() {
        let entries = read_self_mount_entries().expect("read self mountinfo");
        assert!(entries.iter().any(|e| e.mount_point == "/"));

        let mgr = MountNamespaceManager::new(PathBuf::from("/proc/self/exe"));
        assert!(mgr.get_clean_namespace_fd().is_none());
        mgr.reset();
        assert_eq!(mgr.inner.generation.load(Ordering::Acquire), 1);
    }

    #[test]
    fn parses_decimal_mountinfo_dev_and_hex_proc_maps_with_spaces_and_wide_minor() {
        let entry = parse_mountinfo_line(
            "179 2 254:62 /adb/modules/aaudio_samefile_test/libaaudio_internal_builder.so /system/lib64/libaaudio_internal_builder.so rw,nosuid,nodev,noatime - f2fs /dev/block/dm-62 rw",
        )
        .expect("mountinfo line should parse");
        assert_eq!(entry.dev, (254, 62));

        let maps = "\
7123400000-7123410000 r-xp 00000000 fe:3e 712056 /system/lib64/libaaudio_internal_builder.so
7123420000-7123430000 r--p 00000000 fe:10a 12345 /system/lib64/My Lib.so
7123440000-7123450000 r--p 00000000 00:00 0 [anon:libc_malloc]
7123460000-7123470000 r--p 00000000 fe:3e 0 /system/lib64/zero_inode.so
7123480000-7123490000 r--p 00000000 fe:3e 999 /system/lib64/gone.so (deleted)
71234a0000-71234b0000 r--p 00000000 fe:3e 777 [vdso]
71234c0000-71234d0000 r--p 00000000 fe:3e 712056 /system/lib64/libaaudio_internal_builder.so
";
        let parsed = parse_proc_maps_reader(Cursor::new(maps)).expect("maps should parse");
        assert_eq!(
            parsed,
            vec![
                ZygoteMappedFile {
                    dev: (254, 62),
                    path: "/system/lib64/libaaudio_internal_builder.so".to_owned(),
                },
                ZygoteMappedFile {
                    dev: (254, 0x10a),
                    path: "/system/lib64/My Lib.so".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn preserves_zygote_mapped_bind_mount_while_unmounting_other_adb_mounts() {
        let mountinfo = "\
1 0 254:10 / / ro,relatime - erofs /dev/block/dm-10 ro
179 2 254:62 /adb/modules/aaudio_samefile_test/libaaudio_internal_builder.so /system/lib64/libaaudio_internal_builder.so rw,nosuid,nodev,noatime - f2fs /dev/block/dm-62 rw
180 2 254:62 /adb/modules/mi17audio/audio_effects.xml /vendor/etc/audio/audio_effects.xml ro,noatime - f2fs /dev/block/dm-62 ro
181 2 254:62 /adb/modules/other/libfoo.so /system/lib64/libfoo.so ro,noatime - f2fs /dev/block/dm-62 ro
182 2 0:60 / /system/lib64/tmpfs_dir rw,relatime - tmpfs KSU rw
183 2 0:78 / /system/lib64/ovl_dir ro,relatime - overlay overlay ro,lowerdir=/data/adb/modules/m/system/lib64/ovl_dir:/system/lib64/ovl_dir
184 2 254:62 /adb/modules/m/secret.so /data/adb/modules/m/secret.so ro,relatime - f2fs /dev/block/dm-62 ro
";
        let entries = parse_fixture(mountinfo);
        let zygote_maps = vec![
            // Matches issue #114 bind mount (254:62 == 0xfe:0x3e).
            ZygoteMappedFile {
                dev: (254, 62),
                path: "/system/lib64/libaaudio_internal_builder.so".to_owned(),
            },
            // Same path as libfoo.so, but underlying erofs dev (fe:0a != fe:3e) -> must NOT preserve.
            ZygoteMappedFile {
                dev: (254, 10),
                path: "/system/lib64/libfoo.so".to_owned(),
            },
            // Anonymous major=0 tmpfs/overlay and /data/adb/* must NEVER be preserved.
            ZygoteMappedFile {
                dev: (0, 60),
                path: "/system/lib64/tmpfs_dir/a.so".to_owned(),
            },
            ZygoteMappedFile {
                dev: (0, 78),
                path: "/system/lib64/ovl_dir/b.so".to_owned(),
            },
            ZygoteMappedFile {
                dev: (254, 62),
                path: "/data/adb/modules/m/secret.so".to_owned(),
            },
        ];

        let targets = collect_unmount_targets_from_entries(&entries, &[], &[], &zygote_maps);
        assert_eq!(
            target_paths(&targets),
            vec![
                "/data/adb/modules/m/secret.so",
                "/vendor/etc/audio/audio_effects.xml",
                "/system/lib64/ovl_dir",
                "/system/lib64/tmpfs_dir",
                "/system/lib64/libfoo.so",
            ]
        );
    }

    #[test]
    fn detects_missing_preserved_mounts_after_preload() {
        let source_mountinfo = "\
179 2 254:62 /adb/modules/aaudio/libaaudio_internal_builder.so /system/lib64/libaaudio_internal_builder.so ro - f2fs /dev/block/dm-62 ro
180 2 254:62 /adb/modules/preload/libpreload.so /system/lib64/libpreload.so ro - f2fs /dev/block/dm-62 ro
181 2 254:62 /adb/modules/cfg/audio.xml /vendor/etc/audio.xml ro - f2fs /dev/block/dm-62 ro
";
        let clean_mountinfo_missing = "\
179 2 254:62 /adb/modules/aaudio/libaaudio_internal_builder.so /system/lib64/libaaudio_internal_builder.so ro - f2fs /dev/block/dm-62 ro
";
        let clean_mountinfo_complete = "\
179 2 254:62 /adb/modules/aaudio/libaaudio_internal_builder.so /system/lib64/libaaudio_internal_builder.so ro - f2fs /dev/block/dm-62 ro
180 2 254:62 /adb/modules/preload/libpreload.so /system/lib64/libpreload.so ro - f2fs /dev/block/dm-62 ro
";
        let source = parse_fixture(source_mountinfo);
        let clean_missing = parse_fixture(clean_mountinfo_missing);
        let clean_complete = parse_fixture(clean_mountinfo_complete);
        let maps = vec![
            ZygoteMappedFile {
                dev: (254, 62),
                path: "/system/lib64/libaaudio_internal_builder.so".to_owned(),
            },
            ZygoteMappedFile {
                dev: (254, 62),
                path: "/system/lib64/libpreload.so".to_owned(),
            },
        ];

        let missing = find_missing_preserved_mounts(&source, &clean_missing, &[], &[], &maps);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].mount_point, "/system/lib64/libpreload.so");

        assert!(find_missing_preserved_mounts(&source, &clean_complete, &[], &[], &maps).is_empty());
    }

    #[test]
    fn forked_child_from_short_lived_thread_survives_until_ctrl_sock_closes() {
        // Verifies the spawn_nsdaemon contract: without PR_SET_PDEATHSIG(SIGKILL),
        // a child forked from a short-lived background thread stays alive after the
        // spawning thread exits and terminates cleanly when the parent closes ctrl_sock.
        let (child_pid, parent_sock) = std::thread::spawn(|| {
            let mut sv = [-1 as RawFd; 2];
            assert_eq!(
                unsafe {
                    libc::socketpair(
                        libc::AF_UNIX,
                        libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                        0,
                        sv.as_mut_ptr(),
                    )
                },
                0
            );
            let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
            let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };
            let parent_pid = unsafe { libc::getpid() };

            match unsafe { libc::fork() } {
                0 => unsafe {
                    if libc::getppid() != parent_pid {
                        libc::_exit(5);
                    }
                    libc::close(parent_sock.as_raw_fd());
                    let mut pfd = libc::pollfd {
                        fd: child_sock.as_raw_fd(),
                        events: libc::POLLIN | libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR,
                        revents: 0,
                    };
                    loop {
                        let pret = libc::poll(&mut pfd, 1, 5000);
                        if pret < 0 {
                            continue;
                        }
                        if pret == 0 {
                            libc::_exit(2);
                        }
                        libc::_exit(0);
                    }
                },
                pid if pid > 0 => {
                    drop(child_sock);
                    (pid, parent_sock)
                }
                _ => panic!("fork failed: {}", Error::last_os_error()),
            }
        })
        .join()
        .expect("spawner thread should join");

        let mut guard = ChildReapGuard::new(child_pid);

        // Give the kernel time to reap the exited spawner thread; with PR_SET_PDEATHSIG
        // the child would be SIGKILL'd immediately here.
        std::thread::sleep(Duration::from_millis(60));
        let mut status: libc::c_int = 0;
        let poll_wait = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
        assert_eq!(
            poll_wait, 0,
            "child forked from short-lived thread must survive thread exit"
        );

        // Closing parent ctrl_sock wakes child's poll() with POLLHUP|POLLRDHUP -> clean exit 0.
        drop(parent_sock);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut exited = None;
        while Instant::now() < deadline {
            let w = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
            if w == child_pid {
                guard.reaped = true;
                exited = Some(status);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let status = exited.expect("child should exit promptly after ctrl_sock closes");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "expected clean exit code 0, got {}",
            format_wait_status(status)
        );
    }

    #[test]
    fn failed_mnt_ids_suppress_spin_and_prune_stale_ids() {
        let mountinfo = "\
100 35 0:60 / /system/bin/stuck_ksu rw - tmpfs KSU rw
101 35 0:61 / /vendor/bin/ok_ksu rw - tmpfs KSU rw
";
        let entries = parse_fixture(mountinfo);
        let mut failed_mnt_ids = HashSet::new();

        let first = select_pending_unmount_targets(
            &entries,
            &[],
            &[],
            None,
            &mut failed_mnt_ids,
            NsDaemonMode::Init,
        );
        assert_eq!(first.len(), 2);

        // Simulate mnt_id 100 failing umount2() and mnt_id 101 also failing (detached == 0):
        failed_mnt_ids.insert(100);
        failed_mnt_ids.insert(101);
        let second = select_pending_unmount_targets(
            &entries,
            &[],
            &[],
            None,
            &mut failed_mnt_ids,
            NsDaemonMode::Init,
        );
        assert!(
            second.is_empty(),
            "failed mnt_ids must be suppressed to avoid 100% CPU MS_SLAVE/poll spin"
        );

        // When a genuinely new mount arrives (mnt_id 102) and old mnt_id 101 disappears,
        // 101 is pruned from failed_mnt_ids while 100 stays suppressed and 102 is returned.
        let updated_mountinfo = "\
100 35 0:60 / /system/bin/stuck_ksu rw - tmpfs KSU rw
102 35 0:62 / /vendor/bin/new_ksu rw - tmpfs KSU rw
";
        let updated_entries = parse_fixture(updated_mountinfo);
        let third = select_pending_unmount_targets(
            &updated_entries,
            &[],
            &[],
            None,
            &mut failed_mnt_ids,
            NsDaemonMode::Init,
        );
        assert_eq!(target_paths(&third), vec!["/vendor/bin/new_ksu"]);
        assert!(failed_mnt_ids.contains(&100));
        assert!(!failed_mnt_ids.contains(&101));
    }

    #[test]
    fn respawn_mode_defers_block_bind_mounts_until_zygote_maps_scanned() {
        let mountinfo = "\
1 0 254:10 / / ro - erofs /dev/block/dm-10 ro
179 2 254:62 /adb/modules/aaudio/libaaudio.so /system/lib64/libaaudio.so ro - f2fs /dev/block/dm-62 ro
180 2 254:62 /adb/modules/other/libunused.so /system/lib64/libunused.so ro - f2fs /dev/block/dm-62 ro
181 2 254:62 /adb/modules/m/secret.so /data/adb/modules/m/secret.so ro - f2fs /dev/block/dm-62 ro
182 2 0:60 / /system/lib64/tmpfs_dir rw - tmpfs KSU rw
183 2 0:78 / /system/lib64/ovl_dir ro - overlay overlay ro,lowerdir=/data/adb/modules/m/ovl:/system/lib64/ovl_dir
";
        let entries = parse_fixture(mountinfo);
        let mut failed_mnt_ids = HashSet::new();

        // Respawn with no zygote map scan yet: defer non-/data/adb block-device bind mounts,
        // while still detaching /data/adb/*, tmpfs, and overlay root mounts.
        let deferred = select_pending_unmount_targets(
            &entries,
            &[],
            &[],
            None,
            &mut failed_mnt_ids,
            NsDaemonMode::Respawn,
        );
        assert_eq!(
            target_paths(&deferred),
            vec![
                "/data/adb/modules/m/secret.so",
                "/system/lib64/ovl_dir",
                "/system/lib64/tmpfs_dir",
            ]
        );

        // Once a live zygote map scan succeeds, unmapped block-device bind mounts are detached
        // while mapped ones stay preserved.
        let maps = vec![ZygoteMappedFile {
            dev: (254, 62),
            path: "/system/lib64/libaaudio.so".to_owned(),
        }];
        let after_scan = select_pending_unmount_targets(
            &entries,
            &[],
            &[],
            Some(&maps),
            &mut failed_mnt_ids,
            NsDaemonMode::Respawn,
        );
        assert_eq!(
            target_paths(&after_scan),
            vec![
                "/data/adb/modules/m/secret.so",
                "/system/lib64/ovl_dir",
                "/system/lib64/tmpfs_dir",
                "/system/lib64/libunused.so",
            ]
        );
    }

    #[test]
    fn find_missing_preserved_mounts_ignores_entries_under_detached_magic_mount_parent() {
        let source_mountinfo = "\
170 2 0:60 / /system/lib64 rw - tmpfs KSU rw
179 170 254:62 /adb/modules/magic/libfoo.so /system/lib64/libfoo.so ro - f2fs /dev/block/dm-62 ro
180 2 254:62 /adb/modules/direct/libpreload.so /vendor/lib64/libpreload.so ro - f2fs /dev/block/dm-62 ro
";
        let source = parse_fixture(source_mountinfo);
        let clean: Vec<MountEntry> = Vec::new();
        let maps = vec![
            ZygoteMappedFile {
                dev: (254, 62),
                path: "/system/lib64/libfoo.so".to_owned(),
            },
            ZygoteMappedFile {
                dev: (254, 62),
                path: "/vendor/lib64/libpreload.so".to_owned(),
            },
        ];

        // /system/lib64/libfoo.so has detached strict ancestor /system/lib64 -> ignored;
        // /vendor/lib64/libpreload.so has no detached ancestor -> flagged as missing.
        let missing = find_missing_preserved_mounts(&source, &clean, &[], &[], &maps);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].mount_point, "/vendor/lib64/libpreload.so");
    }

    #[test]
    fn conflicting_mount_targets_catches_mounts_absent_from_live_clean_ns() {
        let child_mountinfo = "\
1 0 254:10 / / ro - erofs /dev/block/dm-10 ro
179 2 254:62 /adb/modules/aaudio/libaaudio.so /system/lib64/libaaudio.so ro - f2fs /dev/block/dm-62 ro
";
        let child_entries = parse_fixture(child_mountinfo);
        let clean_entries = parse_fixture("1 0 254:10 / / ro - erofs /dev/block/dm-10 ro\n");
        let maps = vec![ZygoteMappedFile {
            dev: (254, 62),
            path: "/system/lib64/libaaudio.so".to_owned(),
        }];

        // Simulation alone thinks libaaudio.so is preserved -> empty targets.
        let simulated =
            collect_conflicting_mount_targets(&child_entries, None, &[], &[], &maps);
        assert!(simulated.is_empty());

        // Comparing against live clean_entries detects that libaaudio.so is actually absent in Clean!
        let live_checked = collect_conflicting_mount_targets(
            &child_entries,
            Some(&clean_entries),
            &[],
            &[],
            &maps,
        );
        assert_eq!(live_checked, vec![b"/system/lib64/libaaudio.so".to_vec()]);
    }

    #[test]
    fn hardened_root_sources_paths_and_staging_overlays_preserve_stock_oem_overlays() {
        let init_mountinfo = "\
35 1 254:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro
48 35 254:40 / /data rw,relatime shared:20 - f2fs /dev/block/dm-40 rw
50 35 0:50 / /sbin rw,relatime shared:1 - tmpfs tmpfs rw
51 35 0:51 / /debug_ramdisk rw,relatime shared:1 - tmpfs tmpfs rw
90 35 0:42 / /odm/etc ro,relatime shared:1 - overlay overlay ro,seclabel,lowerdir=/my_company/etc:/odm/etc
91 35 0:43 / /vendor/etc ro,relatime shared:1 - overlay overlay ro,seclabel,lowerdir=/odm/etc:/vendor/etc
100 35 0:60 / /odm/etc rw,relatime shared:1 - tmpfs KSU rw
101 35 0:61 / /vendor/etc rw,relatime shared:1 - tmpfs magic_mount rw
102 35 0:62 / /my_company/etc rw,relatime shared:1 - tmpfs kernelsu rw
110 35 0:63 / /mnt/ksu_stage rw,relatime shared:1 - tmpfs meta-hybrid rw
111 35 0:64 / /dev/meta_hybird_mnt rw,relatime shared:1 - tmpfs tmpfs rw
112 35 0:65 / /.magisk rw,relatime shared:1 - tmpfs tmpfs rw
113 35 0:66 / /debug_ramdisk/.magisk rw,relatime shared:1 - tmpfs tmpfs rw
114 35 0:67 / /.magic_mount rw,relatime shared:1 - tmpfs tmpfs rw
115 35 0:68 / /patch_hw rw,relatime shared:1 - tmpfs tmpfs rw
116 35 0:69 / /system/bin/apatch_case rw,relatime shared:1 - tmpfs APATCH rw
117 35 0:70 / /system/bin/hybird_case rw,relatime shared:1 - tmpfs META_HYBIRD rw
";
        let init_entries = parse_fixture(init_mountinfo);
        let init_loop_sources = find_adb_loop_sources(&init_entries);
        let init_staging_dirs = find_root_staging_dirs(&init_entries, &init_loop_sources);

        // /odm/etc, /vendor/etc, /my_company/etc MUST be excluded from root_staging_dirs!
        assert_eq!(init_staging_dirs, vec!["/mnt/ksu_stage"]);

        // Verify stock OEM overlays and stock /sbin, /debug_ramdisk are NOT targeted!
        let init_targets = collect_unmount_targets_from_entries(
            &init_entries,
            &init_loop_sources,
            &init_staging_dirs,
            &[],
        );
        let init_target_ids: HashSet<i32> = init_targets.iter().map(|(id, _)| *id).collect();
        assert!(!init_target_ids.contains(&50), "stock /sbin must not be unmounted");
        assert!(
            !init_target_ids.contains(&51),
            "stock /debug_ramdisk must not be unmounted"
        );
        assert!(
            !init_target_ids.contains(&90),
            "stock OEM /odm/etc overlay must not be falsely unmounted by magic-mount KSU"
        );
        assert!(
            !init_target_ids.contains(&91),
            "stock OEM /vendor/etc overlay must not be falsely unmounted"
        );
        for expected_id in [100, 101, 102, 110, 111, 112, 113, 114, 115, 116, 117] {
            assert!(
                init_target_ids.contains(&expected_id),
                "expected root mount mnt_id {} to be targeted",
                expected_id
            );
        }

        // Phase 2 (after /mnt/ksu_stage was already detached from Clean): merged
        // init_staging_dirs still catches overlays referencing /mnt/ksu_stage, as well as
        // /adb/... and /debug_ramdisk/.magisk, while respecting path boundaries and keeping
        // stock OEM overlays untouched.
        let clean_late_mountinfo = "\
35 1 254:0 / / ro,relatime master:1 - erofs /dev/block/dm-0 ro
90 35 0:42 / /odm/etc ro,relatime master:1 - overlay overlay ro,lowerdir=/my_company/etc:/odm/etc
201 35 0:71 / /vendor/app ro,relatime master:1 - overlay overlay ro,lowerdir=/mnt/ksu_stage/vendor/app:/vendor/app
202 35 0:72 / /vendor/priv-app ro,relatime master:1 - overlay overlay ro,lowerdir=/mnt/ksu_stage_other/vendor/priv-app:/vendor/priv-app
203 35 0:73 / /product/etc ro,relatime master:1 - overlay overlay ro,lowerdir=/adb/modules/m/product/etc:/product/etc
204 35 0:74 / /system_ext/etc ro,relatime master:1 - overlay overlay ro,lowerdir=/debug_ramdisk/.magisk/modules/m/etc:/system_ext/etc
205 35 0:75 / /system/fonts ro,relatime master:1 - overlay overlay ro,lowerdir=/debug_ramdisk/.magisk_other/fonts:/system/fonts
";
        let clean_late_entries = parse_fixture(clean_late_mountinfo);
        let late_targets = collect_unmount_targets_from_entries(
            &clean_late_entries,
            &init_loop_sources,
            &init_staging_dirs,
            &[],
        );
        let late_ids: Vec<i32> = late_targets.iter().map(|(id, _)| *id).collect();
        assert_eq!(late_ids, vec![204, 203, 201]);
    }

    #[test]
    fn parsers_handle_non_utf8_bytes_lossily_without_aborting() {
        let mut raw_maps = Vec::new();
        raw_maps.extend_from_slice(
            b"7123400000-7123410000 r-xp 00000000 fe:3e 100 /system/lib64/before.so\n",
        );
        raw_maps.extend_from_slice(
            b"7123420000-7123430000 r--p 00000000 fe:3e 101 /data/weird_\xff\xfe.so\n",
        );
        raw_maps.extend_from_slice(
            b"7123440000-7123450000 r-xp 00000000 fe:3e 102 /system/lib64/after.so\n",
        );
        let parsed_maps = parse_proc_maps_reader(Cursor::new(raw_maps))
            .expect("non-UTF-8 maps must parse lossily");
        assert_eq!(parsed_maps.len(), 3);
        assert!(parsed_maps.iter().any(|m| m.path == "/system/lib64/before.so"));
        assert!(parsed_maps.iter().any(|m| m.path == "/system/lib64/after.so"));

        let mut raw_mi = Vec::new();
        raw_mi.extend_from_slice(
            b"35 1 254:0 / / ro,relatime - erofs /dev/block/dm-0 ro\n",
        );
        raw_mi.extend_from_slice(
            b"99 35 0:60 / /mnt/bad_\xff\xfe_name rw - tmpfs KSU rw\n",
        );
        raw_mi.extend_from_slice(
            b"100 35 0:61 / /vendor/bin/after rw - tmpfs KSU rw\n",
        );
        let parsed_mi = parse_mountinfo_reader(Cursor::new(raw_mi))
            .expect("non-UTF-8 mountinfo must parse lossily");
        assert_eq!(parsed_mi.len(), 3);
        assert_eq!(parsed_mi[2].mount_point, "/vendor/bin/after");
        assert_eq!(parsed_mi[2].super_options, "rw");
    }

    #[test]
    fn child_reap_guard_marks_reaped_on_echild() {
        let child_pid = match unsafe { libc::fork() } {
            0 => unsafe { libc::_exit(0) },
            pid if pid > 0 => pid,
            _ => panic!("fork failed: {}", Error::last_os_error()),
        };
        // Reap the child externally so subsequent waitpid returns ECHILD.
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        assert_eq!(waited, child_pid);

        let mut guard = ChildReapGuard::new(child_pid);
        assert!(guard.reap_exit_status().is_none());
        assert!(
            guard.reaped,
            "ChildReapGuard must set reaped=true on ECHILD so Drop never kills a reused PID"
        );
    }
}
