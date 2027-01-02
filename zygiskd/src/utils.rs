// src/utils.rs

//! A collection of utility functions for platform-specific operations.
//!
//! This module provides helpers for:
//! - Interacting with Android properties and SELinux contexts.
//! - Low-level Unix socket and pipe I/O.
//! - A trait (`UnixStreamExt`) for simplified socket communication.

use anyhow::Result;
use rustix::net::{
    AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen,
    send, socket_with,
};
use rustix::thread as rustix_thread;
use std::ffi::CString;
#[cfg(target_os = "android")]
use std::ffi::c_char;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    fs,
    io::{Read, Write},
};

// --- Platform-specific Macros ---

/// Selects an expression based on the target pointer width (32-bit vs 64-bit).
#[cfg(target_pointer_width = "64")]
#[macro_export]
macro_rules! lp_select {
    ($lp32:expr, $lp64:expr) => {
        $lp64
    };
}
#[cfg(target_pointer_width = "32")]
#[macro_export]
macro_rules! lp_select {
    ($lp32:expr, $lp64:expr) => {
        $lp32
    };
}

/// Selects an expression based on the build profile (debug vs release).
#[cfg(debug_assertions)]
#[macro_export]
macro_rules! debug_select {
    ($debug:expr, $release:expr) => {
        $debug
    };
}
#[cfg(not(debug_assertions))]
#[macro_export]
macro_rules! debug_select {
    ($debug:expr, $release:expr) => {
        $release
    };
}

// --- SELinux and Android Property Utilities ---

fn write_sockcreate_to(primary: &Path, fallback: &Path, context: &str) -> std::io::Result<()> {
    // Clearing `/proc/*/attr/sockcreate` requires a non-zero-length write (`"\n"`): `fs::write(p, "")`
    // issues zero `write(2)` syscalls on procfs and silently leaves the previous label sticky!
    let payload: &[u8] = if context.is_empty() {
        b"\n"
    } else {
        context.as_bytes()
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(primary)
        .or_else(|_| fs::OpenOptions::new().write(true).open(fallback))?;
    file.write_all(payload)
}

fn thread_sockcreate_paths() -> (PathBuf, PathBuf) {
    let tid = rustix_thread::gettid().as_raw_nonzero();
    (
        PathBuf::from("/proc/thread-self/attr/sockcreate"),
        PathBuf::from(format!("/proc/self/task/{tid}/attr/sockcreate")),
    )
}

/// Sets the SELinux context for socket creation for the current thread.
/// Passing `""` writes `b"\n"` so the kernel actually clears `sockcreate_sid`.
pub fn set_socket_create_context(context: &str) -> Result<()> {
    let (primary, fallback) = thread_sockcreate_paths();
    write_sockcreate_to(&primary, &fallback, context)?;
    Ok(())
}

/// RAII guard that resets `/proc/thread-self/attr/sockcreate` on every exit path (including `?`).
struct SockcreateResetGuard {
    primary: PathBuf,
    fallback: PathBuf,
    armed: bool,
}

impl SockcreateResetGuard {
    fn try_set_to(primary: PathBuf, fallback: PathBuf, context: &str) -> Option<Self> {
        if context.is_empty() {
            return None;
        }
        write_sockcreate_to(&primary, &fallback, context).ok()?;
        Some(Self {
            primary,
            fallback,
            armed: true,
        })
    }

    fn try_set(context: &str) -> Option<Self> {
        let (primary, fallback) = thread_sockcreate_paths();
        Self::try_set_to(primary, fallback, context)
    }
}

impl Drop for SockcreateResetGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let _ = write_sockcreate_to(&self.primary, &self.fallback, "");
        }
    }
}

/// Gets the current SELinux context of the process.
pub fn get_current_attr() -> Result<String> {
    let s = fs::read_to_string("/proc/self/attr/current")?;
    Ok(s.trim().to_string())
}

/// Retrieves an Android system property value.
#[cfg(target_os = "android")]
pub fn get_property(name: &str) -> Result<String> {
    let name = CString::new(name)?;
    let mut buf = vec![0u8; 92]; // PROP_VALUE_MAX
    let len = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
    if len > 0 {
        let len = (len as usize).min(buf.len() - 1);
        Ok(String::from_utf8_lossy(&buf[..len]).to_string())
    } else {
        Ok(String::new())
    }
}

/// Non-Android host stub so `cargo build` / integration tests link cleanly on Linux hosts.
#[cfg(not(target_os = "android"))]
pub fn get_property(_name: &str) -> Result<String> {
    Ok(String::new())
}

/// Atomically writes `data` to `path` via a sibling temporary file and `rename`.
pub fn atomic_write_file(path: &std::path::Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{}.tmp.{}", file_name, std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp_path)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

// --- Unix Socket and IPC Extensions ---

/// Maximum string length accepted over the daemon IPC socket (64 KiB).
const MAX_IPC_STRING_LEN: usize = 64 * 1024;

/// An extension trait for `UnixStream` to simplify reading and writing common data types.
pub trait UnixStreamExt {
    fn read_u8(&mut self) -> Result<u8>;
    fn read_u32(&mut self) -> Result<u32>;
    fn read_u64(&mut self) -> Result<u64>;
    fn read_usize(&mut self) -> Result<usize>;
    fn read_string(&mut self) -> Result<String>;
    fn write_u8(&mut self, value: u8) -> Result<()>;
    fn write_u32(&mut self, value: u32) -> Result<()>;
    fn write_usize(&mut self, value: usize) -> Result<()>;
    fn write_string(&mut self, value: &str) -> Result<()>;
}

impl UnixStreamExt for UnixStream {
    fn read_u8(&mut self) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.read_exact(&mut buf)?;
        Ok(buf[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.read_exact(&mut buf)?;
        Ok(u32::from_ne_bytes(buf))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let mut buf = [0u8; 8];
        self.read_exact(&mut buf)?;
        Ok(u64::from_ne_bytes(buf))
    }

    fn read_usize(&mut self) -> Result<usize> {
        let mut buf = [0u8; std::mem::size_of::<usize>()];
        self.read_exact(&mut buf)?;
        Ok(usize::from_ne_bytes(buf))
    }

    fn read_string(&mut self) -> Result<String> {
        let len = self.read_usize()?;
        if len > MAX_IPC_STRING_LEN {
            anyhow::bail!("IPC string length {} exceeds limit {}", len, MAX_IPC_STRING_LEN);
        }
        let mut buf = vec![0u8; len];
        self.read_exact(&mut buf)?;
        Ok(String::from_utf8(buf)?)
    }

    fn write_u8(&mut self, value: u8) -> Result<()> {
        self.write_all(&[value])?;
        Ok(())
    }

    fn write_u32(&mut self, value: u32) -> Result<()> {
        self.write_all(&value.to_ne_bytes())?;
        Ok(())
    }

    fn write_usize(&mut self, value: usize) -> Result<()> {
        self.write_all(&value.to_ne_bytes())?;
        Ok(())
    }

    fn write_string(&mut self, value: &str) -> Result<()> {
        self.write_usize(value.len())?;
        self.write_all(value.as_bytes())?;
        Ok(())
    }
}

/// Returns the kernel-verified peer credentials (`SO_PEERCRED`) of a connected Unix socket.
pub fn peer_cred(stream: &UnixStream) -> Option<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (ret == 0).then_some(cred)
}

/// Returns the real uid of the process on the other end of a connected Unix domain
/// socket, as reported by the kernel (`SO_PEERCRED`), or `None` if it could not be
/// determined. Unlike any uid a client sends as part of its request payload, this
/// cannot be spoofed by the client.
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    peer_cred(stream).map(|cred| cred.uid)
}

fn is_system_server_selinux_context(ctx: &str) -> bool {
    let trimmed = ctx.trim_end_matches('\0').trim();
    let mut parts = trimmed.split(':');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(user), Some(role), Some("system_server")) if !user.is_empty() && !role.is_empty()
    )
}

fn peer_sec_errno_allows_fallback(raw_errno: Option<i32>) -> bool {
    matches!(
        raw_errno,
        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::ENOSYS)
    )
}

/// Verifies via `SO_PEERSEC` that a `uid == AID_SYSTEM` peer has SELinux context type
/// `system_server` (works in both enforcing and permissive modes).
///
/// Falls back to `true` ONLY when the kernel does not support `SO_PEERSEC`
/// (`ENOPROTOOPT | EOPNOTSUPP | ENOSYS`). Retries on `ERANGE` with the kernel-reported
/// length and fails closed (`false`) on all other errors or non-matching contexts.
pub fn peer_is_trusted_system_server(stream: &UnixStream) -> bool {
    const MAX_PEERSEC_LEN: usize = 4096;
    let mut buf = vec![0u8; 256];
    for attempt in 0..2 {
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERSEC,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc == 0 {
            let actual = (len as usize).min(buf.len());
            let Ok(ctx) = std::str::from_utf8(&buf[..actual]) else {
                return false;
            };
            return is_system_server_selinux_context(ctx);
        }
        let raw_err = std::io::Error::last_os_error().raw_os_error();
        if raw_err == Some(libc::ERANGE) && attempt == 0 {
            let needed = len as usize;
            if needed == 0 || needed > MAX_PEERSEC_LEN {
                return false;
            }
            buf.resize(needed, 0);
            continue;
        }
        return peer_sec_errno_allows_fallback(raw_err);
    }
    false
}

const SYSTEM_FILE_SELINUX_CONTEXT: &[u8] = b"u:object_r:system_file:s0\0";
static SECURE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn relabel_system_file(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: `c_path`, `"security.selinux"`, and `SYSTEM_FILE_SELINUX_CONTEXT` are NUL-terminated.
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            c"security.selinux".as_ptr(),
            SYSTEM_FILE_SELINUX_CONTEXT.as_ptr().cast::<libc::c_void>(),
            SYSTEM_FILE_SELINUX_CONTEXT.len(),
            0,
        )
    };
    if rc == -1 {
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM | libc::EACCES)
        ) {
            log::warn!("lsetxattr {} -> system_file failed: {}", path.display(), err);
        }
    }
}

fn lchown_root(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; `lchown` never follows symlinks.
    let rc = unsafe { libc::lchown(c_path.as_ptr(), 0, 0) };
    if rc == -1 {
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::EPERM | libc::EINVAL | libc::ENOSYS)
        ) {
            log::warn!("lchown 0:0 {} failed: {}", path.display(), err);
        }
    }
}

fn sync_parent_dir(path: &Path) {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(dir) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY)
        .open(parent)
    {
        let _ = dir.sync_all();
    }
}

pub(crate) fn atomic_write_secure_file(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");

    let mut tmp_path = None;
    let mut created_file = None;
    for _ in 0..8 {
        let seq = SECURE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{}.tmp.{}.{}",
            file_name,
            std::process::id(),
            seq
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(file) => {
                tmp_path = Some(candidate);
                created_file = Some(file);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (Some(tmp_path), Some(mut file)) = (tmp_path, created_file) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to create unique temporary file",
        ));
    };

    let write_res = (|| -> std::io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    relabel_system_file(&tmp_path);
    lchown_root(&tmp_path);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    sync_parent_dir(path);
    Ok(())
}

pub(crate) fn remove_file_if_exists_sync(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            sync_parent_dir(path);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn read_small_file_nofollow(path: &Path) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut buf = Vec::new();
    file.take(256).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// Reads and trims the current kernel boot UUID from `/proc/sys/kernel/random/boot_id`.
pub fn read_current_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Returns `true` iff `s` is exactly 32 lowercase hexadecimal ASCII characters.
pub fn is_valid_salt_hex(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses `<boot_id>:<32-lowercase-hex>\n` from a `.salt` file.
pub fn parse_salt_content(content: &str) -> Option<(&str, &str)> {
    let line = content.lines().next()?.trim_end_matches('\r');
    let (boot_id, salt) = line.split_once(':')?;
    if !is_valid_salt_hex(salt) {
        return None;
    }
    Some((boot_id, salt))
}

pub(crate) fn fill_random_bytes(buf: &mut [u8]) -> std::io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        // SAFETY: Direct Linux `SYS_getrandom` syscall into valid writable slice `buf[filled..]`.
        // Uses `libc::syscall` rather than `libc::getrandom` so binaries link on Android API < 28.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - filled,
                0 as libc::c_uint,
            )
        };
        if rc > 0 {
            filled += rc as usize;
            continue;
        }
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
    if filled == buf.len() {
        return Ok(());
    }
    let mut file = fs::File::open("/dev/urandom")?;
    file.read_exact(&mut buf[filled..])
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn generate_salt_hex(boot_id: &str) -> String {
    let mut bytes = [0u8; 16];
    if let Err(e) = fill_random_bytes(&mut bytes) {
        log::warn!("failed to read OS randomness for socket salt ({}); using fallback mix", e);
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let hi = fnv1a64_domain(b"s0", boot_id, &format!("{}:{}", std::process::id(), now_ns));
        let lo = fnv1a64_domain(b"s1", boot_id, &format!("{}:{}", now_ns, std::process::id()));
        return format!("{hi:016x}{lo:016x}");
    }
    encode_hex_lower(&bytes)
}

fn ensure_boot_salt_for_boot(work_dir: &Path, current_boot_id: &str) -> String {
    let salt_path = work_dir.join(crate::constants::SOCKET_SALT_NAME);
    if let Some(content) = read_small_file_nofollow(&salt_path)
        && let Some((stored_boot_id, stored_salt)) = parse_salt_content(&content)
        && !current_boot_id.is_empty()
        && stored_boot_id == current_boot_id
    {
        return stored_salt.to_owned();
    }

    let salt = generate_salt_hex(current_boot_id);
    let payload = format!("{current_boot_id}:{salt}\n");
    if let Err(e) = atomic_write_secure_file(&salt_path, payload.as_bytes(), 0o600) {
        log::warn!(
            "failed to write per-boot socket salt {}: {}",
            salt_path.display(),
            e
        );
        // Fall back to empty salt so monitor and clients reading `.salt` agree on names.
        return String::new();
    }
    salt
}

/// Ensures `<work_dir>/.salt` contains a valid 32-hex per-boot random salt for the current
/// kernel boot, reusing an existing same-boot salt across `hotinstall`/`soft-reboot`.
///
/// Must be called while holding `init_monitor.lock` (`AppMonitor::prepare`).
pub fn ensure_boot_salt(work_dir: &str) -> String {
    ensure_boot_salt_for_boot(Path::new(work_dir), &read_current_boot_id())
}

/// Pure reader for `<work_dir>/.salt` (`O_NOFOLLOW`), returning the verified 32-hex salt
/// or `""` if absent or malformed.
pub fn read_boot_salt(work_dir: &str) -> String {
    let salt_path = Path::new(work_dir).join(crate::constants::SOCKET_SALT_NAME);
    let Some(content) = read_small_file_nofollow(&salt_path) else {
        return String::new();
    };
    parse_salt_content(&content)
        .map(|(_, salt)| salt.to_owned())
        .unwrap_or_default()
}

fn write_bridge_v2_marker_for_boot(work_dir: &Path, boot_id: &str) -> std::io::Result<()> {
    let path = work_dir.join(crate::constants::BRIDGE_V2_MARKER_NAME);
    let data = format!("{boot_id}\n");
    atomic_write_secure_file(&path, data.as_bytes(), 0o600)
}

fn has_bridge_v2_marker_for_boot(work_dir: &Path, current_boot_id: &str) -> bool {
    if current_boot_id.is_empty() {
        return false;
    }
    let path = work_dir.join(crate::constants::BRIDGE_V2_MARKER_NAME);
    let Some(content) = read_small_file_nofollow(&path) else {
        return false;
    };
    content
        .lines()
        .next()
        .map(|l| l.trim_end_matches('\r'))
        == Some(current_boot_id)
}

/// Records `<work_dir>/.bridge_v2` tagged with the current kernel `boot_id` (`0600`, atomic).
pub fn write_bridge_v2_marker(work_dir: &Path) -> std::io::Result<()> {
    write_bridge_v2_marker_for_boot(work_dir, &read_current_boot_id())
}

/// Returns `true` if `<work_dir>/.bridge_v2` exists and matches the current kernel `boot_id`.
pub fn has_current_boot_bridge_v2_marker(work_dir: &Path) -> bool {
    has_bridge_v2_marker_for_boot(work_dir, &read_current_boot_id())
}

fn fnv1a64_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 64-bit FNV-1a hash used to derive abstract socket names shared with the C++ loader.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    fnv1a64_update(0xcbf2_9ce4_8422_2325, bytes)
}

/// Domain-separated 64-bit FNV-1a hash over `domain || \0 || workdir || \0 || salt`.
/// Must stay bit-for-bit identical to C++ `Fnv1a64Domain` in `loader/src/`.
pub fn fnv1a64_domain(domain: &[u8], workdir: &str, salt: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    hash = fnv1a64_update(hash, domain);
    hash = fnv1a64_update(hash, b"\0");
    hash = fnv1a64_update(hash, workdir.as_bytes());
    hash = fnv1a64_update(hash, b"\0");
    fnv1a64_update(hash, salt.as_bytes())
}

fn format_salted_socket_name(dom_hi: &[u8], dom_lo: &[u8], workdir: &str, salt: &str) -> String {
    format!(
        "{:016x}{:016x}",
        fnv1a64_domain(dom_hi, workdir, salt),
        fnv1a64_domain(dom_lo, workdir, salt),
    )
}

/// Prefix-free 32-hex abstract name of a daemon control stream socket for `workdir`,
/// explicit `salt`, and ABI (`d64a`/`d64b` for 64-bit, `d32a`/`d32b` for 32-bit).
pub fn daemon_socket_name_for_abi_with_salt(workdir: &str, salt: &str, is_64bit: bool) -> String {
    if is_64bit {
        format_salted_socket_name(b"d64a", b"d64b", workdir, salt)
    } else {
        format_salted_socket_name(b"d32a", b"d32b", workdir, salt)
    }
}

/// Prefix-free 32-hex abstract name of the daemon control stream socket matching this
/// process's ABI using an explicit `salt`.
pub fn daemon_socket_name_with_salt(workdir: &str, salt: &str) -> String {
    daemon_socket_name_for_abi_with_salt(workdir, salt, cfg!(target_pointer_width = "64"))
}

/// Connects to an abstract stream socket by name (without the leading NUL).
pub fn connect_abstract_stream(name: &str) -> Result<UnixStream> {
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&sock, &addr)?;
    Ok(UnixStream::from(sock))
}

/// Prefix-free 32-hex abstract name of the monitor control datagram socket using an explicit `salt`.
pub fn monitor_socket_name_with_salt(workdir: &str, salt: &str) -> String {
    format_salted_socket_name(b"mo0a", b"mo0b", workdir, salt)
}

/// Prefix-free 32-hex abstract name of the monitor control datagram socket, reading `.salt` from `workdir`.
pub fn monitor_socket_name(workdir: &str) -> String {
    let salt = read_boot_salt(workdir);
    monitor_socket_name_with_salt(workdir, &salt)
}

/// Prefix-free 32-hex abstract name of the v2.7.1+ init-bridge event datagram socket (`ev0a`/`ev0b`).
pub fn init_bridge_socket_name_with_salt(workdir: &str, salt: &str) -> String {
    format_salted_socket_name(b"ev0a", b"ev0b", workdir, salt)
}

/// Legacy v2.7.0 init-bridge event datagram socket name (`sb_ev_<16 lowercase hex>`), retained
/// for same-boot hot-install compatibility while a pre-v2.7.1 `libsys_bridge.so` stays resident in PID 1.
pub fn legacy_init_bridge_socket_name(workdir: &str) -> String {
    format!("sb_ev_{:016x}", fnv1a64(workdir.as_bytes()))
}

/// Creates a `UnixListener` bound to an abstract UNIX socket name (no filesystem entry).
pub fn unix_listener_abstract(name: &str) -> Result<UnixListener> {
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    bind(&socket, &addr)?;
    listen(&socket, 128)?;
    Ok(UnixListener::from(socket))
}

/// Sends a datagram packet to an abstract Unix socket by name (without the leading NUL).
pub fn unix_datagram_sendto(name: &str, buf: &[u8]) -> Result<()> {
    let _sockcreate_guard = get_current_attr()
        .ok()
        .filter(|attr| !attr.is_empty())
        .and_then(|attr| SockcreateResetGuard::try_set(&attr));
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let _ = set_socket_sndtimeo(socket.as_raw_fd(), std::time::Duration::from_secs(2));
    loop {
        match connect(&socket, &addr) {
            Ok(()) => break,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    loop {
        match send(&socket, buf, SendFlags::NOSIGNAL) {
            Ok(_) => break,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Hides the process command line from `/proc/<pid>/cmdline` by collapsing the kernel's
/// argv range to its end (the same ZN-style argv hiding). The kernel keeps serving the
/// original `comm`, so process names stay intact while `--workdir ...` arguments vanish.
pub fn hide_cmdline() {
    const PR_SET_MM: libc::c_int = 35;
    const PR_SET_MM_ARG_START: libc::c_ulong = 8;
    const PR_SET_MM_ARG_END: libc::c_ulong = 9;
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return;
    };
    let Some((_, tail)) = stat.rsplit_once(')') else {
        return;
    };
    let fields: Vec<&str> = tail.split_whitespace().collect();
    // Field 3 (state) is index 0; field 49 (arg_end) is index 46.
    let Some(arg_end) = fields
        .get(46)
        .and_then(|s| s.parse::<libc::c_ulong>().ok())
    else {
        return;
    };
    // SAFETY: plain prctl(2) calls with all 5 c_ulong arguments; failures are harmless.
    unsafe {
        let _ = libc::prctl(
            PR_SET_MM,
            PR_SET_MM_ARG_START,
            arg_end,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
        let _ = libc::prctl(
            PR_SET_MM,
            PR_SET_MM_ARG_END,
            arg_end,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
}

/// Checks if a Unix socket is still alive and connected using `poll`.
pub fn is_socket_alive(stream: &UnixStream) -> bool {
    let pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut pfds = [pfd];
    loop {
        // A timeout of 0 makes poll return immediately.
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 1, 0) };
        if ret < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        // If `revents` has any flag other than POLLIN (e.g., POLLHUP, POLLERR), the socket is dead.
        return pfds[0].revents & !libc::POLLIN == 0;
    }
}

/// Sends a single file descriptor accompanied by a 4-byte `c_int` dummy payload via `SCM_RIGHTS`.
///
/// Matches C++ `socket_utils::send_fd`/`recv_fds` and [`recv_fd_cloexec`] framing without pulling
/// in the external `passfd` crate.
pub fn send_fd(sockfd: RawFd, fd: RawFd) -> std::io::Result<()> {
    if fd < 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EBADF));
    }
    let mut dummy: libc::c_int = 1;
    let mut iov = libc::iovec {
        iov_base: (&raw mut dummy) as *mut libc::c_void,
        iov_len: std::mem::size_of::<libc::c_int>(),
    };
    #[repr(C)]
    union ControlBuf {
        _align: libc::cmsghdr,
        buf: [u8; 64],
    }
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
    assert!(cmsg_space <= 64);
    let mut control = ControlBuf { buf: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { control.buf.as_mut_ptr() as *mut libc::c_void };
    msg.msg_controllen = cmsg_space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&raw const fd) as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
        msg.msg_controllen = (*cmsg).cmsg_len;
    }
    let sent = loop {
        let ret = unsafe { libc::sendmsg(sockfd, &msg, libc::MSG_NOSIGNAL) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        break ret;
    };
    if sent != std::mem::size_of::<libc::c_int>() as isize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short sendmsg while passing fd",
        ));
    }
    Ok(())
}

/// Receives a single file descriptor accompanied by a 1..=4 byte payload via `SCM_RIGHTS`,
/// setting `FD_CLOEXEC` atomically. Works on both `SOCK_STREAM` and `SOCK_DGRAM` Unix sockets,
/// consuming C++ `socket_utils::send_fd`'s 4-byte `int` frame without leftover bytes while
/// staying compatible with legacy 1-byte senders.
pub fn recv_fd_cloexec(sockfd: RawFd) -> std::io::Result<OwnedFd> {
    let mut dummy = [0u8; std::mem::size_of::<libc::c_int>()];
    let mut iov = libc::iovec {
        iov_base: dummy.as_mut_ptr() as *mut libc::c_void,
        iov_len: dummy.len(),
    };
    #[repr(C)]
    union ControlBuf {
        _align: libc::cmsghdr,
        buf: [u8; 64],
    }
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
    assert!(cmsg_space <= 64);
    let mut control = ControlBuf { buf: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { control.buf.as_mut_ptr() as *mut libc::c_void };
    msg.msg_controllen = cmsg_space as _;

    let n = loop {
        let ret = unsafe { libc::recvmsg(sockfd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        break ret;
    };

    let mut received: Option<OwnedFd> = None;
    let mut overflow = false;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len >= hdr_len {
                    let nfds = (total_len - hdr_len) / std::mem::size_of::<RawFd>();
                    let data = libc::CMSG_DATA(cmsg);
                    for i in 0..nfds {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data.add(i * std::mem::size_of::<RawFd>()),
                            &mut fd as *mut RawFd as *mut u8,
                            std::mem::size_of::<RawFd>(),
                        );
                        if fd >= 0 {
                            if received.is_none() {
                                received = Some(OwnedFd::from_raw_fd(fd));
                            } else {
                                overflow = true;
                                libc::close(fd);
                            }
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if n == 0 {
        // Any FD attached to a 0-byte SOCK_DGRAM was wrapped in `received` (or closed on
        // overflow) above and is dropped & closed here rather than leaked.
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed socket while receiving fd",
        ));
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || overflow {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control message truncated or contained extra fds",
        ));
    }

    received.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no SCM_RIGHTS file descriptor attached",
        )
    })
}

/// Sets `FD_CLOEXEC` on an inherited file descriptor (e.g. a control socket whose
/// close-on-exec flag was cleared in `pre_exec` before `exec`).
pub fn set_fd_cloexec(fd: RawFd) {
    if fd < 0 {
        return;
    }
    // SAFETY: `fcntl(F_GETFD / F_SETFD)` on a valid descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

fn set_socket_sndtimeo(fd: RawFd, timeout: std::time::Duration) -> std::io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `tv` is a valid `libc::timeval` passed by pointer with its exact byte length.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Sends a single byte over a connected socket with `MSG_NOSIGNAL` under a temporary
/// `SO_SNDTIMEO` deadline, restoring `SO_SNDTIMEO` to `0` (blocking) before returning.
pub fn send_byte_with_timeout(
    fd: RawFd,
    byte: u8,
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    let _ = set_socket_sndtimeo(fd, timeout);
    let send_res = loop {
        // SAFETY: `byte` is a valid 1-byte buffer; `MSG_NOSIGNAL` prevents `SIGPIPE`.
        let n = unsafe {
            libc::send(
                fd,
                (&raw const byte).cast::<libc::c_void>(),
                1,
                libc::MSG_NOSIGNAL,
            )
        };
        if n == 1 {
            break Ok(());
        }
        if n == 0 {
            break Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "peer closed socket while sending ack byte",
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break Err(err);
    };
    let _ = set_socket_sndtimeo(fd, std::time::Duration::ZERO);
    send_res
}

// --- FFI for Android System APIs ---
#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> libc::c_int;
    // Other __system_property functions could be declared here if needed.
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    fn make_socketpair(sock_type: libc::c_int) -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, sock_type | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed: {}", std::io::Error::last_os_error());
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn send_fd_with_payload(sockfd: RawFd, fd: RawFd, payload: &[u8]) {
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        #[repr(C)]
        union ControlBuf {
            _align: libc::cmsghdr,
            buf: [u8; 64],
        }
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
        let mut control = ControlBuf { buf: [0u8; 64] };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { control.buf.as_mut_ptr() as *mut libc::c_void };
        msg.msg_controllen = cmsg_space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &fd as *const RawFd as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<RawFd>(),
            );
            msg.msg_controllen = (*cmsg).cmsg_len;
            let sent = libc::sendmsg(sockfd, &msg, libc::MSG_NOSIGNAL);
            assert_eq!(sent, payload.len() as isize);
        }
    }

    fn assert_cloexec(fd: RawFd) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "received fd must have FD_CLOEXEC");
    }

    fn make_pipe_with_byte(b: u8) -> OwnedFd {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let (r, mut w) = unsafe {
            (
                OwnedFd::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        };
        w.write_all(&[b]).unwrap();
        r
    }

    #[test]
    fn recv_fd_cloexec_stream_4byte_no_desync() {
        let (tx, rx) = make_socketpair(libc::SOCK_STREAM);
        let p1 = make_pipe_with_byte(0xA1);
        let p2 = make_pipe_with_byte(0xB2);

        let dummy4 = 1i32.to_ne_bytes();
        send_fd_with_payload(tx.as_raw_fd(), p1.as_raw_fd(), &dummy4);
        let marker = [0x5Au8];
        assert_eq!(
            unsafe { libc::write(tx.as_raw_fd(), marker.as_ptr() as *const _, marker.len()) },
            1
        );
        send_fd_with_payload(tx.as_raw_fd(), p2.as_raw_fd(), &dummy4);

        let r1 = recv_fd_cloexec(rx.as_raw_fd()).expect("receive first 4-byte fd");
        assert_cloexec(r1.as_raw_fd());
        let mut tag = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(rx.as_raw_fd(), tag.as_mut_ptr() as *mut _, 1) },
            1
        );
        assert_eq!(tag[0], 0x5A, "4-byte send_fd must leave no leftover framing bytes");

        let r2 = recv_fd_cloexec(rx.as_raw_fd()).expect("receive second 4-byte fd");
        assert_cloexec(r2.as_raw_fd());

        let mut b1 = [0u8; 1];
        let mut b2 = [0u8; 1];
        std::fs::File::from(r1).read_exact(&mut b1).unwrap();
        std::fs::File::from(r2).read_exact(&mut b2).unwrap();
        assert_eq!(b1[0], 0xA1);
        assert_eq!(b2[0], 0xB2);
    }

    #[test]
    fn recv_fd_cloexec_stream_legacy_1byte() {
        let (tx, rx) = make_socketpair(libc::SOCK_STREAM);
        let p = make_pipe_with_byte(0xC3);
        send_fd_with_payload(tx.as_raw_fd(), p.as_raw_fd(), &[1u8]);

        let got = recv_fd_cloexec(rx.as_raw_fd()).expect("receive legacy 1-byte fd");
        assert_cloexec(got.as_raw_fd());
        let mut b = [0u8; 1];
        std::fs::File::from(got).read_exact(&mut b).unwrap();
        assert_eq!(b[0], 0xC3);
    }

    #[test]
    fn recv_fd_cloexec_dgram_1byte_and_4byte() {
        let (tx, rx) = make_socketpair(libc::SOCK_DGRAM);
        let p1 = make_pipe_with_byte(0x11);
        let p2 = make_pipe_with_byte(0x22);

        send_fd_with_payload(tx.as_raw_fd(), p1.as_raw_fd(), &1i32.to_ne_bytes());
        send_fd_with_payload(tx.as_raw_fd(), p2.as_raw_fd(), &[1u8]);

        let r1 = recv_fd_cloexec(rx.as_raw_fd()).expect("dgram 4-byte fd");
        let r2 = recv_fd_cloexec(rx.as_raw_fd()).expect("dgram 1-byte fd");
        assert_cloexec(r1.as_raw_fd());
        assert_cloexec(r2.as_raw_fd());

        let mut b1 = [0u8; 1];
        let mut b2 = [0u8; 1];
        std::fs::File::from(r1).read_exact(&mut b1).unwrap();
        std::fs::File::from(r2).read_exact(&mut b2).unwrap();
        assert_eq!(b1[0], 0x11);
        assert_eq!(b2[0], 0x22);
    }

    #[test]
    fn send_fd_roundtrips_with_recv_fd_cloexec_stream_and_dgram() {
        for sock_type in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
            let (tx, rx) = make_socketpair(sock_type);
            let p1 = make_pipe_with_byte(0x42);
            let p2 = make_pipe_with_byte(0x7E);

            assert!(send_fd(tx.as_raw_fd(), -1).is_err());
            send_fd(tx.as_raw_fd(), p1.as_raw_fd()).expect("send_fd p1");
            if sock_type == libc::SOCK_STREAM {
                let marker = [0x99u8];
                assert_eq!(
                    unsafe { libc::write(tx.as_raw_fd(), marker.as_ptr() as *const _, 1) },
                    1
                );
            }
            send_fd(tx.as_raw_fd(), p2.as_raw_fd()).expect("send_fd p2");

            let r1 = recv_fd_cloexec(rx.as_raw_fd()).expect("recv r1");
            assert_cloexec(r1.as_raw_fd());
            if sock_type == libc::SOCK_STREAM {
                let mut tag = [0u8; 1];
                assert_eq!(
                    unsafe { libc::read(rx.as_raw_fd(), tag.as_mut_ptr() as *mut _, 1) },
                    1
                );
                assert_eq!(tag[0], 0x99);
            }
            let r2 = recv_fd_cloexec(rx.as_raw_fd()).expect("recv r2");
            assert_cloexec(r2.as_raw_fd());

            let mut b1 = [0u8; 1];
            let mut b2 = [0u8; 1];
            std::fs::File::from(r1).read_exact(&mut b1).unwrap();
            std::fs::File::from(r2).read_exact(&mut b2).unwrap();
            assert_eq!(b1[0], 0x42);
            assert_eq!(b2[0], 0x7E);
        }
    }

    #[test]
    fn salted_abstract_socket_name_vectors_match_cpp_contract() {
        let workdir = "/data/system_de/0/.nz";
        let salt = "0123456789abcdef0123456789abcdef";

        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);

        let d64 = daemon_socket_name_for_abi_with_salt(workdir, salt, true);
        let d32 = daemon_socket_name_for_abi_with_salt(workdir, salt, false);
        let mo0 = monitor_socket_name_with_salt(workdir, salt);
        let ev0 = init_bridge_socket_name_with_salt(workdir, salt);
        let ev0_legacy = legacy_init_bridge_socket_name(workdir);
        let d64_empty = daemon_socket_name_for_abi_with_salt(workdir, "", true);

        assert_eq!(d64, "199b72ba5b762043aa9d7005b65cf098");
        assert_eq!(d32, "f90f72d06b5e0e2cf7fc6301916437d7");
        assert_eq!(mo0, "c030c72c45d32ae92525e2e257edba62");
        assert_eq!(ev0, "5fc64b7f5a92fdac5eb33bb080992757");
        assert_eq!(ev0_legacy, "sb_ev_2c60faf3474c6f76");
        assert_eq!(d64_empty, "56cbd2bc42f80953686b301904ae1288");

        for name in [&d64, &d32, &mo0, &ev0, &d64_empty] {
            assert_eq!(name.len(), 32);
            assert!(is_valid_salt_hex(name));
            assert!(!name.contains("nz_"));
            assert!(!name.contains("sb_ev_"));
        }
    }

    #[test]
    fn salt_parsing_validation_and_per_boot_lifecycle() {
        assert_eq!(
            parse_salt_content("boot-uuid-1:0123456789abcdef0123456789abcdef\n"),
            Some(("boot-uuid-1", "0123456789abcdef0123456789abcdef"))
        );
        assert_eq!(
            parse_salt_content(":0123456789abcdef0123456789abcdef\r\n"),
            Some(("", "0123456789abcdef0123456789abcdef"))
        );
        assert_eq!(parse_salt_content("boot-uuid-1:0123456789ABCDEF0123456789abcdef\n"), None);
        assert_eq!(parse_salt_content("boot-uuid-1:0123456789abcdef\n"), None);
        assert_eq!(parse_salt_content("boot-uuid-1:0123456789abcdef0123456789abcdef00\n"), None);
        assert_eq!(parse_salt_content("missing-colon\n"), None);
        assert_eq!(parse_salt_content(""), None);

        let dir = std::env::temp_dir().join(format!("nyazygisk_salt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert_eq!(read_boot_salt(&dir.to_string_lossy()), "");

        // First call creates valid 32-hex salt and 0600 file.
        let s1 = ensure_boot_salt_for_boot(&dir, "boot-a");
        assert!(is_valid_salt_hex(&s1));
        assert_eq!(read_boot_salt(&dir.to_string_lossy()), s1);
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &fs::metadata(dir.join(crate::constants::SOCKET_SALT_NAME))
                .unwrap()
                .permissions(),
        ) & 0o777;
        assert_eq!(mode, 0o600);

        // Same boot_id reuses the exact same salt (hotinstall / soft-reboot stability).
        let s2 = ensure_boot_salt_for_boot(&dir, "boot-a");
        assert_eq!(s2, s1);

        // New boot_id rotates to a fresh 32-hex salt.
        let s3 = ensure_boot_salt_for_boot(&dir, "boot-b");
        assert!(is_valid_salt_hex(&s3));
        assert_ne!(s3, s1);
        assert_eq!(read_boot_salt(&dir.to_string_lossy()), s3);

        // Corrupted .salt is regenerated cleanly.
        fs::write(dir.join(crate::constants::SOCKET_SALT_NAME), "boot-b:not-hex\n").unwrap();
        assert_eq!(read_boot_salt(&dir.to_string_lossy()), "");
        let s4 = ensure_boot_salt_for_boot(&dir, "boot-b");
        assert!(is_valid_salt_hex(&s4));
        assert_eq!(read_boot_salt(&dir.to_string_lossy()), s4);

        // Bridge v2 marker tracks current boot_id.
        assert!(!has_bridge_v2_marker_for_boot(&dir, "boot-b"));
        write_bridge_v2_marker_for_boot(&dir, "boot-b").unwrap();
        assert!(has_bridge_v2_marker_for_boot(&dir, "boot-b"));
        assert!(!has_bridge_v2_marker_for_boot(&dir, "boot-c"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sockcreate_clear_writes_newline_and_guard_resets_on_early_exit() {
        let dir = std::env::temp_dir().join(format!(
            "nyazygisk_utils_sockcreate_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let missing_primary = dir.join("missing_thread_self");
        let fallback_attr = dir.join("sockcreate");
        fs::write(&fallback_attr, b"u:r:zygote:s0").unwrap();

        // Direct empty context write must actually emit `b"\n"` (not a 0-byte no-op).
        write_sockcreate_to(&missing_primary, &fallback_attr, "").unwrap();
        assert_eq!(fs::read(&fallback_attr).unwrap()[0], b'\n');

        // Guard sets context and resets it via `b"\n"` even on early `?` error exit.
        let early_err = (|| -> Result<()> {
            let _guard = SockcreateResetGuard::try_set_to(
                missing_primary.clone(),
                fallback_attr.clone(),
                "u:r:su:s0",
            )
            .expect("guard should arm");
            assert_eq!(&fs::read(&fallback_attr).unwrap()[..9], b"u:r:su:s0");
            anyhow::bail!("simulated early send error");
        })();
        assert!(early_err.is_err());
        assert_eq!(fs::read(&fallback_attr).unwrap()[0], b'\n');

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recv_fd_cloexec_zero_byte_dgram_closes_attached_fd() {
        let (tx, rx) = make_socketpair(libc::SOCK_DGRAM);
        let mut pipe_fds = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        let read_end = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let write_end = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };

        // Send a 0-byte datagram with the pipe's write end attached via SCM_RIGHTS.
        send_fd_with_payload(tx.as_raw_fd(), write_end.as_raw_fd(), &[]);
        // Drop our local copy of the write end; only the in-flight SCM_RIGHTS copy remains.
        drop(write_end);

        let err = recv_fd_cloexec(rx.as_raw_fd()).expect_err("0-byte dgram must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        // If recv_fd_cloexec closed the kernel-installed FD, reading from read_end returns 0 (EOF).
        // If it leaked the FD, non-blocking read returns EAGAIN instead of 0.
        let mut byte = [0u8; 1];
        let n = unsafe {
            libc::read(
                read_end.as_raw_fd(),
                byte.as_mut_ptr().cast::<libc::c_void>(),
                1,
            )
        };
        assert_eq!(
            n, 0,
            "attached pipe write-end FD must be closed on 0-byte SOCK_DGRAM (rc={}, err={})",
            n,
            std::io::Error::last_os_error()
        );
    }

    #[test]
    fn peer_sec_system_server_context_and_errno_classification() {
        assert!(is_system_server_selinux_context("u:r:system_server:s0"));
        assert!(is_system_server_selinux_context("u:r:system_server:s0\0"));
        assert!(is_system_server_selinux_context("u:r:system_server:s0:c512,c768"));
        assert!(!is_system_server_selinux_context("u:r:system_app:s0"));
        assert!(!is_system_server_selinux_context("u:r:untrusted_app:s0:c100,c256"));
        assert!(!is_system_server_selinux_context("u:r:platform_app:s0"));
        assert!(!is_system_server_selinux_context("u:r:system_server_extra:s0"));
        assert!(!is_system_server_selinux_context("unconfined"));
        assert!(!is_system_server_selinux_context("::system_server:s0"));
        assert!(!is_system_server_selinux_context(""));

        assert!(peer_sec_errno_allows_fallback(Some(libc::ENOPROTOOPT)));
        assert!(peer_sec_errno_allows_fallback(Some(libc::EOPNOTSUPP)));
        assert!(peer_sec_errno_allows_fallback(Some(libc::ENOSYS)));
        assert!(!peer_sec_errno_allows_fallback(Some(libc::ERANGE)));
        assert!(!peer_sec_errno_allows_fallback(Some(libc::EACCES)));
        assert!(!peer_sec_errno_allows_fallback(Some(libc::EINVAL)));
        assert!(!peer_sec_errno_allows_fallback(None));
    }
}
