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
//! root/module mount propagates in, `nsdaemon` wakes up, detaches it immediately, and
//! drains the notification.

use anyhow::{Result, bail};
use log::{debug, trace, warn};
use rustix::thread as rustix_thread;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Error, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicU64, Ordering},
};

const ROOT_SOURCES: &[&str] = &["magisk", "KSU", "APatch", "kpatch"];
const HELPER_POLL_TIMEOUT_MS: i32 = 5000;
pub const MAX_CLEAN_MOUNTS_BYTES: usize = 256 * 1024;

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

fn read_self_mount_entries() -> Result<Vec<MountEntry>> {
    let file = fs::File::open("/proc/self/mountinfo")?;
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

fn is_same_or_subpath(path: &str, root: &str) -> bool {
    if path == root {
        return true;
    }
    if root == "/" {
        return path.starts_with('/');
    }
    path.len() > root.len()
        && path.starts_with(root)
        && path.as_bytes()[root.len()] == b'/'
}

fn fd_targets_conflict_with_mounts(
    fd_paths: &[String],
    mount_targets: &[String],
) -> Option<(String, String)> {
    for fd_path in fd_paths {
        if !fd_path.starts_with('/') {
            continue;
        }
        if is_same_or_subpath(fd_path, "/dev") {
            continue;
        }
        if fd_path.ends_with(" (deleted)") {
            continue;
        }
        for target in mount_targets {
            if is_same_or_subpath(fd_path, target) {
                return Some((fd_path.clone(), target.clone()));
            }
        }
    }
    None
}

/// Checks whether a child zygote (`webview_zygote`, `app_zygote`) holds any open
/// descriptor under a mount that switching into the `Clean` namespace would detach.
///
/// Unlike leaf app processes, child zygotes call `ForkCommon()` ->
/// `FileDescriptorTable::ReopenOrDetach()` on every future fork, so detaching a mount
/// backing an inherited open FD causes every child they fork to abort with `ENOENT`.
pub fn process_has_conflicting_fd(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let init_loop_sources = read_mount_entries(1)
        .map(|entries| find_adb_loop_sources(&entries))
        .unwrap_or_default();
    let Ok(entries) = read_mount_entries(pid) else {
        return false;
    };
    let mount_targets: Vec<String> =
        collect_unmount_targets_from_entries(&entries, &init_loop_sources)
            .into_iter()
            .filter_map(|cstr| cstr.into_string().ok())
            .collect();
    if mount_targets.is_empty() {
        return false;
    }

    let Ok(fd_dir) = fs::read_dir(format!("/proc/{}/fd", pid)) else {
        return false;
    };
    let mut fd_paths = Vec::new();
    for entry in fd_dir.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(target) = fs::read_link(entry.path()) {
            if let Some(target_str) = target.to_str() {
                fd_paths.push(target_str.to_owned());
            }
        }
    }

    if let Some((fd_path, mount_target)) = fd_targets_conflict_with_mounts(&fd_paths, &mount_targets)
    {
        warn!(
            "skip Clean unmount for child zygote pid {}: open fd ({}) resides under {}",
            pid, fd_path, mount_target
        );
        return true;
    }
    false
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

fn read_exact_with_timeout(
    fd: RawFd,
    buf: &mut [u8],
    timeout_ms: i32,
    context: &str,
) -> Result<()> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        poll_fd(fd, libc::POLLIN, timeout_ms, context)?;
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

fn drain_mountinfo(fd_opt: &mut Option<OwnedFd>) {
    let Some(fd) = fd_opt.as_ref() else {
        *fd_opt = open_self_mountinfo();
        return;
    };
    let raw_fd = fd.as_raw_fd();
    let seek_res = unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) };
    if seek_res < 0 {
        *fd_opt = open_self_mountinfo();
        return;
    }
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            continue;
        }
        if n == 0 {
            break;
        }
        if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        *fd_opt = open_self_mountinfo();
        break;
    }
}

fn clean_current_namespace() {
    let init_loop_sources = read_mount_entries(1)
        .map(|entries| find_adb_loop_sources(&entries))
        .unwrap_or_default();
    let entries = match read_self_mount_entries() {
        Ok(e) => e,
        Err(err) => {
            warn!("nsdaemon: failed to read /proc/self/mountinfo: {}", err);
            return;
        }
    };
    let targets = collect_unmount_targets_from_entries(&entries, &init_loop_sources);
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
    for target in &targets {
        let ret = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        if ret == 0 {
            detached += 1;
        }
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
        if let Some(pos) = buf.iter().rposition(|&b| b == b'\n') {
            buf.truncate(pos + 1);
        }
    }
    buf
}

/// Entrypoint for the persistent `nsdaemon` child process running inside the private
/// `Clean` mount namespace. Never returns.
pub fn run_nsdaemon(ctrl_fd: RawFd) -> ! {
    set_cloexec(ctrl_fd);
    let ctrl = unsafe { OwnedFd::from_raw_fd(ctrl_fd) };
    // Best-effort death signal so an abrupt `SIGKILL` of `zygiskd` never orphans us.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
    }

    clean_current_namespace();
    let clean_mounts = read_clean_mounts_snapshot();

    let len_u32 = u32::try_from(clean_mounts.len()).unwrap_or(0);
    let send_res = (|| -> Result<()> {
        write_all_with_timeout(ctrl.as_raw_fd(), &[1u8], HELPER_POLL_TIMEOUT_MS, "nsdaemon status")?;
        write_all_with_timeout(
            ctrl.as_raw_fd(),
            &len_u32.to_le_bytes(),
            HELPER_POLL_TIMEOUT_MS,
            "nsdaemon mounts len",
        )?;
        if len_u32 > 0 {
            write_all_with_timeout(
                ctrl.as_raw_fd(),
                &clean_mounts[..len_u32 as usize],
                HELPER_POLL_TIMEOUT_MS,
                "nsdaemon mounts data",
            )?;
        }
        Ok(())
    })();
    if let Err(e) = send_res {
        warn!("nsdaemon: failed to send initial ready frame: {}", e);
        std::process::exit(1);
    }

    let mut mountinfo_fd = open_self_mountinfo();
    drain_mountinfo(&mut mountinfo_fd);

    loop {
        let mi_raw = mountinfo_fd.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        let mut pfds = [
            libc::pollfd {
                fd: mi_raw,
                events: libc::POLLERR | libc::POLLPRI,
                revents: 0,
            },
            libc::pollfd {
                fd: ctrl.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            },
        ];
        let pret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if pret < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            warn!("nsdaemon: poll failed: {}", Error::last_os_error());
            std::process::exit(1);
        }
        if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            debug!("nsdaemon: parent closed control socket, exiting");
            std::process::exit(0);
        }
        if (pfds[0].revents & (libc::POLLERR | libc::POLLPRI)) != 0 {
            drain_mountinfo(&mut mountinfo_fd);
            clean_current_namespace();
            // Drain notifications generated by our own umount2() calls to avoid spinning.
            drain_mountinfo(&mut mountinfo_fd);
        } else if (pfds[0].revents & libc::POLLNVAL) != 0 {
            mountinfo_fd = open_self_mountinfo();
            drain_mountinfo(&mut mountinfo_fd);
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
}

impl CleanDaemon {
    fn is_alive(&self) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.ctrl_sock.as_raw_fd(),
            events: libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ret < 0 {
            return true;
        }
        (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) == 0
    }
}

/// Manages the lifecycle of the persistent `nsdaemon` and its cached `Clean` mount namespace FD.
pub struct MountNamespaceManager {
    self_exe: PathBuf,
    clean_daemon: RwLock<Option<CleanDaemon>>,
    /// Serializes `nsdaemon` spawning without blocking concurrent fast-path readers.
    ops_lock: Mutex<()>,
    generation: AtomicU64,
}

impl MountNamespaceManager {
    pub fn new(self_exe: PathBuf) -> Self {
        Self {
            self_exe,
            clean_daemon: RwLock::new(None),
            ops_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
        }
    }

    /// Returns a cloned handle to the cached `Clean` mount namespace FD, if ready.
    pub fn get_clean_namespace_fd(&self) -> Option<Arc<OwnedFd>> {
        let guard = self.clean_daemon.read().ok()?;
        let daemon = guard.as_ref()?;
        if !daemon.is_alive() {
            warn!("nsdaemon control socket closed; continuing with pinned Clean namespace FD");
        }
        Some(Arc::clone(&daemon.ns_fd))
    }

    /// Ensures the `Clean` mount namespace and its persistent `nsdaemon` are running,
    /// returning the sanitized `/proc/self/mounts` snapshot for scrubbing bionic's `mntbuf`.
    pub fn ensure_clean_namespace(&self, pid: i32) -> Result<Vec<u8>> {
        {
            let guard = self
                .clean_daemon
                .read()
                .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
            if let Some(daemon) = guard.as_ref() {
                if daemon.is_alive() {
                    return Ok(daemon.clean_mounts.clone());
                }
            }
        }

        let _ops = self
            .ops_lock
            .lock()
            .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;

        {
            let guard = self
                .clean_daemon
                .read()
                .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
            if let Some(daemon) = guard.as_ref() {
                if daemon.is_alive() {
                    return Ok(daemon.clean_mounts.clone());
                }
            }
        }

        let generation = self.generation.load(Ordering::Acquire);

        let mut sv = [-1 as RawFd; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
            bail!("socketpair for nsdaemon failed: {}", Error::last_os_error());
        }
        let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        set_cloexec(parent_sock.as_raw_fd());

        // Prepare every heap allocation BEFORE fork() so the child in a multi-threaded
        // daemon calls only async-signal-safe libc syscalls before execv().
        let pid_ns_path = CString::new(format!("/proc/{}/ns/mnt", pid))?;
        let exe_cstr = CString::new(self.self_exe.to_string_lossy().as_bytes())?;
        let argv0 = CString::new("nsdaemon")?;
        let arg_subcmd = CString::new("nsdaemon")?;
        let arg_fd = CString::new(child_sock.as_raw_fd().to_string())?;
        let argv_ptrs: [*const libc::c_char; 4] = [
            argv0.as_ptr(),
            arg_subcmd.as_ptr(),
            arg_fd.as_ptr(),
            std::ptr::null(),
        ];

        match unsafe { libc::fork() } {
            0 => {
                // --- Child Process (async-signal-safe syscalls only) ---
                unsafe {
                    libc::close(parent_sock.as_raw_fd());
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

                    if libc::unshare(libc::CLONE_NEWNS) != 0 {
                        libc::_exit(3);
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

                    libc::execv(exe_cstr.as_ptr(), argv_ptrs.as_ptr());
                    libc::_exit(127);
                }
            }
            child_pid if child_pid > 0 => {
                // --- Parent Process ---
                let reap_guard = ChildReapGuard(child_pid);
                drop(child_sock);

                let mut status = [0u8; 1];
                read_exact_with_timeout(
                    parent_sock.as_raw_fd(),
                    &mut status,
                    HELPER_POLL_TIMEOUT_MS,
                    "nsdaemon status",
                )?;
                if status[0] != 1 {
                    bail!("nsdaemon {} reported failure status {}", child_pid, status[0]);
                }

                let mut len_bytes = [0u8; 4];
                read_exact_with_timeout(
                    parent_sock.as_raw_fd(),
                    &mut len_bytes,
                    HELPER_POLL_TIMEOUT_MS,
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
                    read_exact_with_timeout(
                        parent_sock.as_raw_fd(),
                        &mut clean_mounts,
                        HELPER_POLL_TIMEOUT_MS,
                        "nsdaemon mounts data",
                    )?;
                }

                let ns_file = fs::File::open(format!("/proc/{}/ns/mnt", child_pid))?;
                let ns_fd = Arc::new(OwnedFd::from(ns_file));

                if self.generation.load(Ordering::Acquire) != generation {
                    bail!("MountNamespaceManager was reset while starting nsdaemon");
                }

                let ret_mounts = clean_mounts.clone();
                let mut guard = self
                    .clean_daemon
                    .write()
                    .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
                if self.generation.load(Ordering::Acquire) != generation {
                    bail!("MountNamespaceManager was reset while starting nsdaemon");
                }
                *guard = Some(CleanDaemon {
                    ns_fd,
                    ctrl_sock: parent_sock,
                    _reap_guard: reap_guard,
                    clean_mounts,
                });

                trace!(
                    "Clean namespace maintained by nsdaemon pid {} ({} bytes clean mounts)",
                    child_pid,
                    ret_mounts.len()
                );
                Ok(ret_mounts)
            }
            _ => bail!(Error::last_os_error()),
        }
    }

    /// Stops `nsdaemon` and drops the cached `Clean` mount namespace FD (e.g. on zygote restart).
    pub fn reset(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.clean_daemon.write() {
            *guard = None;
        }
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

        assert!(collect_unmount_targets_from_entries(&clean_entries, &[]).is_empty());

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
        let init_loop_sources = find_adb_loop_sources(&init_entries);
        assert_eq!(
            init_loop_sources,
            vec!["/dev/block/loop42", "/dev/block/loop43"]
        );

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
    fn subpath_and_fd_conflict_checks_respect_boundaries_and_skips() {
        assert!(is_same_or_subpath("/product", "/product"));
        assert!(is_same_or_subpath("/product/overlay/a.apk", "/product"));
        assert!(!is_same_or_subpath("/product_extra/a.apk", "/product"));
        assert!(!is_same_or_subpath("/prod", "/product"));

        let mounts = vec!["/product/overlay".to_owned(), "/system/fonts".to_owned()];

        assert!(fd_targets_conflict_with_mounts(
            &[
                "pipe:[1234]".to_owned(),
                "/dev/null".to_owned(),
                "/dev/binder".to_owned(),
                "/product/overlay/foo.apk (deleted)".to_owned(),
                "/product/overlay_other/foo.apk".to_owned(),
            ],
            &mounts
        )
        .is_none());

        assert_eq!(
            fd_targets_conflict_with_mounts(
                &["/product/overlay/bar.apk".to_owned()],
                &mounts
            ),
            Some((
                "/product/overlay/bar.apk".to_owned(),
                "/product/overlay".to_owned()
            ))
        );
    }

    #[test]
    fn parses_live_self_mountinfo_and_handles_empty_manager() {
        let entries = read_self_mount_entries().expect("read self mountinfo");
        assert!(entries.iter().any(|e| e.mount_point == "/"));

        let mgr = MountNamespaceManager::new(PathBuf::from("/proc/self/exe"));
        assert!(mgr.get_clean_namespace_fd().is_none());
        mgr.reset();
        assert_eq!(mgr.generation.load(Ordering::Acquire), 1);
    }
}
