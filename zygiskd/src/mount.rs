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
use log::{debug, trace, warn};
use rustix::thread as rustix_thread;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Error, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

const ROOT_SOURCES: &[&str] = &["magisk", "KSU", "APatch", "kpatch"];
const HELPER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const MOUNTINFO_REOPEN_BACKOFF_MS: i32 = 1000;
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
                if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return None;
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

fn parse_mountinfo_reader<R: BufRead>(reader: R) -> std::io::Result<Vec<MountEntry>> {
    let mut entries = Vec::with_capacity(160);
    for line in reader.lines() {
        let line = line?;
        if let Some(entry) = parse_mountinfo_line(&line) {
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

fn is_process_gone_error(err: &Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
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

fn mount_component_depth(path: &str) -> usize {
    path.split('/').filter(|seg| !seg.is_empty()).count()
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

    // Unmount deepest paths first, breaking ties by reverse mnt_id so nested mounts
    // still unmount children before parents even after kernel mnt_id reuse.
    unmount_targets.sort_by_key(|a| {
        (
            std::cmp::Reverse(mount_component_depth(&a.mount_point)),
            std::cmp::Reverse(a.mnt_id),
        )
    });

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
    let init_loop_sources = match read_process_mount_entries(1) {
        Ok(entries) => find_adb_loop_sources(&entries),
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
    let mount_targets: Vec<Vec<u8>> =
        collect_unmount_targets_from_entries(&entries, &init_loop_sources)
            .into_iter()
            .map(CString::into_bytes)
            .collect();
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

fn clean_current_namespace() {
    let init_loop_sources = match read_process_mount_entries(1) {
        Ok(entries) => find_adb_loop_sources(&entries),
        Err(err) => {
            warn!("nsdaemon: failed to read init mountinfo: {}", err);
            Vec::new()
        }
    };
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
        match buf.iter().rposition(|&b| b == b'\n') {
            Some(pos) => buf.truncate(pos + 1),
            None => buf.clear(),
        }
    }
    buf
}

/// Entrypoint for the persistent `nsdaemon` child process running inside the private
/// `Clean` mount namespace. Never returns.
pub fn run_nsdaemon(ctrl_fd: RawFd) -> ! {
    set_cloexec(ctrl_fd);
    let ctrl = unsafe { OwnedFd::from_raw_fd(ctrl_fd) };

    // Open mountinfo before initial clean/snapshot so mounts arriving during startup
    // advance the kernel poll event counter and trigger the first poll immediately.
    let mut mountinfo_fd = open_self_mountinfo();
    clean_current_namespace();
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
                clean_current_namespace();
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
                clean_current_namespace();
            }
        } else if (pfds[0].revents & (libc::POLLERR | libc::POLLPRI)) != 0 {
            // Linux `mounts_poll()` tracks `m->poll_event` across `open()`/`poll()`, not `read()`.
            clean_current_namespace();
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
    dead_warned: AtomicBool,
}

impl CleanDaemon {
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
        if !daemon.is_alive() && !daemon.dead_warned.swap(true, Ordering::AcqRel) {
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

        // Prepare every heap allocation BEFORE fork() so the child in a multi-threaded
        // daemon calls only async-signal-safe libc syscalls before execv().
        let parent_pid = unsafe { libc::getpid() };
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
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                        libc::_exit(5);
                    }
                    if libc::getppid() != parent_pid {
                        libc::_exit(5);
                    }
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

                    let child_fd = child_sock.as_raw_fd();
                    let flags = libc::fcntl(child_fd, libc::F_GETFD);
                    if flags < 0
                        || libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0
                    {
                        libc::_exit(6);
                    }

                    libc::execv(exe_cstr.as_ptr(), argv_ptrs.as_ptr());
                    libc::_exit(127);
                }
            }
            child_pid if child_pid > 0 => {
                // --- Parent Process ---
                let mut reap_guard = ChildReapGuard::new(child_pid);
                drop(child_sock);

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
                            bail!("{} (nsdaemon pid {} exited with {})", e, child_pid, exit_status);
                        }
                        return Err(e);
                    }
                };

                let ns_file = fs::File::open(format!("/proc/{}/ns/mnt", child_pid))?;
                let ns_fd = Arc::new(OwnedFd::from(ns_file));

                if self.generation.load(Ordering::Acquire) != generation {
                    bail!("MountNamespaceManager was reset while starting nsdaemon");
                }

                let ret_mounts = clean_mounts.clone();
                let old_daemon = {
                    let mut guard = self
                        .clean_daemon
                        .write()
                        .map_err(|e| anyhow::anyhow!("poisoned lock: {}", e))?;
                    if self.generation.load(Ordering::Acquire) != generation {
                        drop(guard);
                        bail!("MountNamespaceManager was reset while starting nsdaemon");
                    }
                    guard.replace(CleanDaemon {
                        ns_fd,
                        ctrl_sock: parent_sock,
                        _reap_guard: reap_guard,
                        clean_mounts,
                        dead_warned: AtomicBool::new(false),
                    })
                };
                drop(old_daemon);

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
        let old = match self.clean_daemon.write() {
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
        let late_targets = collect_unmount_targets_from_entries(&clean_entries, &init_loop_sources);
        let late_paths: Vec<&str> = late_targets.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(late_paths, vec!["/apex/com.android.art/bin/a", "/vendor/bin/b"]);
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
    fn sorts_nested_child_before_parent_even_with_reused_lower_mnt_id() {
        let mountinfo = "\
500 35 254:55 /data/adb/modules/a /system/etc/pkg ro,relatime - f2fs /dev/block/dm-55 ro
42 500 254:55 /adb/modules/b /system/etc/pkg/sub ro,relatime - f2fs /dev/block/dm-55 ro
410 35 254:55 /adb/modules/c /system/etc/pkg ro,relatime - f2fs /dev/block/dm-55 ro
";
        let entries = parse_fixture(mountinfo);
        let targets = collect_unmount_targets_from_entries(&entries, &[]);
        let paths: Vec<&str> = targets.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(
            paths,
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
    fn parses_live_self_mountinfo_and_handles_empty_manager() {
        let entries = read_self_mount_entries().expect("read self mountinfo");
        assert!(entries.iter().any(|e| e.mount_point == "/"));

        let mgr = MountNamespaceManager::new(PathBuf::from("/proc/self/exe"));
        assert!(mgr.get_clean_namespace_fd().is_none());
        mgr.reset();
        assert_eq!(mgr.generation.load(Ordering::Acquire), 1);
    }
}
