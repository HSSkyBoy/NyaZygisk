#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Boot-stage (`post-fs-data`, `post-mount`, `service`), `hotinstall`, `late-load`, and
//! `soft-reboot` orchestration (`zygiskd stage <name>`).

use crate::constants::{
    BRIDGE_LIB_NAME, BRIDGE_V2_MARKER_NAME, DEFAULT_WORK_DIR, MONITOR_LOCK_NAME, MonitorCommand,
    RearmResult,
};
use crate::ctl;
use crate::monitor::proc_utils::{
    clear_sigmask_in_child, find_zygotes, get_tracer_pid, has_library_mapped, iter_proc_pids,
    process_start_ticks, read_cmdline_opt, resolve_module_dir, resolve_self_exe,
    strip_deleted_suffix,
};
use rustix::fd::{AsRawFd, FromRawFd, OwnedFd};
use rustix::fs::{Access, FlockOperation, Mode, OFlags, access, flock, open};
use std::env;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const AID_ROOT: libc::uid_t = 0;
const GID_ROOT: libc::gid_t = 0;
const GID_SYSTEM: libc::gid_t = 1000;
/// Bounded timeout for synchronous module scripts (e.g. Magisk `post-fs-data.sh` fan-out).
const SYNC_SCRIPT_TIMEOUT: Duration = Duration::from_secs(25);
/// SELinux label of the work directory and its private files.
const SYSTEM_FILE_CONTEXT: &[u8] = b"u:object_r:system_file:s0\0";
/// SELinux label for shared libraries loaded across domains (including Treble vendor HALs).
const SYSTEM_LIB_FILE_CONTEXT: &[u8] = b"u:object_r:system_lib_file:s0\0";

fn caller_fans_out() -> bool {
    env::var_os("KSU").is_some_and(|v| !v.is_empty())
        || env::var_os("APATCH").is_some_and(|v| !v.is_empty())
}

fn find_on_path(binary: &str) -> Option<PathBuf> {
    let path_env = env::var("PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/system/bin:/vendor/bin".to_string());
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let cand = Path::new(dir).join(binary);
        if access(&cand, Access::EXEC_OK).is_ok() {
            return Some(cand);
        }
    }
    None
}

fn on_path(binary: &str) -> bool {
    find_on_path(binary).is_some()
}

fn resolve_busybox() -> Option<PathBuf> {
    if env::var_os("KSU").is_some_and(|v| !v.is_empty()) {
        let ksu_bb = Path::new("/data/adb/ksu/bin/busybox");
        if access(ksu_bb, Access::EXEC_OK).is_ok() {
            return Some(ksu_bb.to_path_buf());
        }
    }
    if env::var_os("APATCH").is_some_and(|v| !v.is_empty()) {
        let ap_bb = Path::new("/data/adb/ap/bin/busybox");
        if access(ap_bb, Access::EXEC_OK).is_ok() {
            return Some(ap_bb.to_path_buf());
        }
    }
    for cand in [
        "/data/adb/magisk/busybox",
        "/data/adb/ksu/bin/busybox",
        "/data/adb/ap/bin/busybox",
    ] {
        let p = Path::new(cand);
        if access(p, Access::EXEC_OK).is_ok() {
            return Some(p.to_path_buf());
        }
    }
    find_on_path("busybox")
}

fn is_zygisk_enabled_value(val: Option<&OsStr>) -> bool {
    val.is_some_and(|v| !v.is_empty() && v != "0")
}

/// Stand down only for Magisk's built-in Zygisk (`ZYGISK_ENABLED` set and non-zero without `KSU`/`APATCH`).
fn should_stand_down() -> bool {
    is_zygisk_enabled_value(env::var_os("ZYGISK_ENABLED").as_deref())
        && !caller_fans_out()
        && on_path("magisk")
}

fn try_set_selinux_context(path: &Path, ctx: &[u8]) -> Result<(), io::Error> {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return Ok(());
    };
    let Ok(attr_name) = CString::new("security.selinux") else {
        return Ok(());
    };
    // SAFETY: `c_path`, `attr_name`, and `ctx` (NUL-terminated) are valid buffers.
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            attr_name.as_ptr(),
            ctx.as_ptr().cast::<libc::c_void>(),
            ctx.len(),
            0,
        )
    };
    if rc == -1 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

fn set_selinux_context(path: &Path) {
    if let Err(err) = try_set_selinux_context(path, SYSTEM_FILE_CONTEXT) {
        log::warn!(
            "stage: lsetxattr {} -> system_file failed: {}",
            path.display(),
            err
        );
    }
}

fn set_lib_selinux_context(path: &Path) {
    if let Err(err) = try_set_selinux_context(path, SYSTEM_LIB_FILE_CONTEXT) {
        if err.raw_os_error() == Some(libc::EINVAL) {
            // Pre-Android 10 policies may not define `system_lib_file`.
            set_selinux_context(path);
        } else {
            log::warn!(
                "stage: lsetxattr {} -> system_lib_file failed: {}",
                path.display(),
                err
            );
        }
    }
}

fn chown_path(path: &Path, uid: libc::uid_t, gid: libc::gid_t) {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; `lchown` never follows symlinks.
    if unsafe { libc::lchown(c_path.as_ptr(), uid, gid) } == -1 {
        let err = io::Error::last_os_error();
        // Inside unprivileged user namespaces on host tests `lchown(1000, 1000)` returns `EINVAL`.
        if err.raw_os_error() != Some(libc::EINVAL) {
            log::warn!(
                "stage: lchown {}:{} {} failed: {}",
                uid,
                gid,
                path.display(),
                err
            );
        }
    }
}

/// Let system_server traverse the library path without listing or writing the directories.
fn create_workdir_perm(dir: &Path) -> bool {
    if let Err(e) = fs::create_dir_all(dir) {
        log::error!("stage: mkdir {}: {}", dir.display(), e);
        return false;
    }
    if let Err(e) = fs::set_permissions(dir, fs::Permissions::from_mode(0o710)) {
        log::warn!("stage: chmod 0710 {} failed: {}", dir.display(), e);
    }
    set_selinux_context(dir);
    chown_path(dir, AID_ROOT, GID_SYSTEM);
    dir.is_dir()
}

fn copy_file_mode(src: &Path, dst: &Path, mode: u32) -> bool {
    if let Err(e) = fs::copy(src, dst) {
        log::error!(
            "stage: copy {} -> {} failed: {}",
            src.display(),
            dst.display(),
            e
        );
        let _ = fs::remove_file(dst);
        return false;
    }
    if let Err(e) = fs::set_permissions(dst, fs::Permissions::from_mode(mode)) {
        log::warn!("stage: chmod {:o} {} failed: {}", mode, dst.display(), e);
    }
    true
}

fn sync_parent_dir(parent: &Path) {
    if let Ok(dir_fd) = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let dir_file = fs::File::from(dir_fd);
        let _ = dir_file.sync_all();
    }
}

fn open_unique_stage_file(parent: &Path, dst_name: &str) -> io::Result<(PathBuf, fs::File)> {
    let pid = std::process::id();
    for attempt in 0u32..16 {
        let tmp_name = if attempt == 0 {
            format!(".{dst_name}.new.{pid}")
        } else {
            format!(".{dst_name}.new.{pid}.{attempt}")
        };
        let tmp = parent.join(tmp_name);
        match open(
            &tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => return Ok((tmp, fs::File::from(fd))),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted unique staging filenames",
    ))
}

/// Atomically installs `src` over `dst` via a unique `.{name}.new.{pid}` staging file
/// opened with `O_CREAT | O_EXCL | O_NOFOLLOW`, fsynced before rename, and synced on parent dir.
fn install_lib(src: &Path, dst: &Path) -> bool {
    if !src.is_file() {
        return true;
    }
    let Some(parent) = dst.parent() else {
        return false;
    };
    let Some(dst_name) = dst.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if !create_workdir_perm(parent) {
        return false;
    }

    // During late load, system_server opens libzygisk.so with its own credentials,
    // and Treble vendor HALs receive it as an FD requiring `system_lib_file`.
    let is_zygisk_lib = dst.ends_with("libzygisk.so");
    let (mode, gid) = if is_zygisk_lib {
        (0o640, GID_SYSTEM)
    } else {
        (0o600, GID_ROOT)
    };

    let mut src_file = match fs::File::open(src) {
        Ok(f) => f,
        Err(e) => {
            log::error!("stage: open {} failed: {}", src.display(), e);
            return false;
        }
    };
    let (tmp, mut dst_file) = match open_unique_stage_file(parent, dst_name) {
        Ok(pair) => pair,
        Err(e) => {
            log::error!(
                "stage: create staging file in {} for {} failed: {}",
                parent.display(),
                dst_name,
                e
            );
            return false;
        }
    };

    if let Err(e) = io::copy(&mut src_file, &mut dst_file)
        .and_then(|_| dst_file.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|_| dst_file.sync_all())
    {
        log::error!(
            "stage: stage copy {} -> {} failed: {}",
            src.display(),
            tmp.display(),
            e
        );
        drop(dst_file);
        let _ = fs::remove_file(&tmp);
        return false;
    }
    drop(dst_file);

    if is_zygisk_lib {
        set_lib_selinux_context(&tmp);
    } else {
        set_selinux_context(&tmp);
    }
    chown_path(&tmp, AID_ROOT, gid);

    if let Err(e) = fs::rename(&tmp, dst) {
        log::error!(
            "stage: rename {} -> {} failed: {}",
            tmp.display(),
            dst.display(),
            e
        );
        let _ = fs::remove_file(&tmp);
        return false;
    }
    sync_parent_dir(parent);
    if is_zygisk_lib {
        // Re-apply context after rename for filesystems evaluating parent rules on rename.
        set_lib_selinux_context(dst);
    }
    true
}

fn detach_stdio_in_child() {
    // SAFETY: Called only inside forked grandchild before `exec`.
    unsafe {
        let Ok(devnull) = CString::new("/dev/null") else {
            return;
        };
        let fd = libc::open(devnull.as_ptr(), libc::O_RDWR);
        if fd >= 0 {
            libc::dup2(fd, libc::STDIN_FILENO);
            libc::dup2(fd, libc::STDOUT_FILENO);
            libc::dup2(fd, libc::STDERR_FILENO);
            if fd > libc::STDERR_FILENO {
                libc::close(fd);
            }
        }
    }
}

/// Double-forks a detached background child, reaping the intermediate process immediately.
fn spawn_detached<F>(f: F) -> bool
where
    F: FnOnce() -> !,
{
    // SAFETY: `stage` is single-threaded; intermediate child exits immediately via `_exit`.
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            log::error!("stage: fork failed: {}", io::Error::last_os_error());
            return false;
        }
        if pid > 0 {
            let mut st: libc::c_int = 0;
            while libc::waitpid(pid, &raw mut st, libc::__WALL) == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
            {}
            return libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0;
        }
        let grand = libc::fork();
        if grand < 0 {
            libc::_exit(1);
        }
        if grand > 0 {
            libc::_exit(0);
        }
        clear_sigmask_in_child();
        let _ = libc::setsid();
        f()
    }
}

fn build_busybox_env_path(bb_path: &Path) -> Option<String> {
    let bb_dir = bb_path.parent()?.to_str().filter(|s| !s.is_empty())?;
    let cur_path = env::var("PATH").unwrap_or_default();
    if cur_path.is_empty() {
        Some(format!("{bb_dir}:/system/bin:/vendor/bin"))
    } else {
        Some(format!("{bb_dir}:{cur_path}"))
    }
}

fn configure_shell_command(
    shell_bin: &Path,
    is_busybox: bool,
    cwd: &Path,
    script: &Path,
    arg: Option<&str>,
    isolate_pgrp: bool,
) -> Command {
    let mut cmd = Command::new(shell_bin);
    cmd.arg0("sh").arg(script);
    if let Some(a) = arg {
        cmd.arg(a);
    }
    if !cwd.as_os_str().is_empty() {
        cmd.current_dir(cwd);
    }
    if is_busybox {
        cmd.env("ASH_STANDALONE", "1");
        if let Some(new_path) = build_busybox_env_path(shell_bin) {
            cmd.env("PATH", new_path);
        }
    } else {
        cmd.env_remove("ASH_STANDALONE");
    }
    if isolate_pgrp {
        cmd.stdin(Stdio::null());
    }
    // SAFETY: Async-signal-safe sigmask reset (and optional process-group isolation).
    unsafe {
        cmd.pre_exec(move || {
            clear_sigmask_in_child();
            if isolate_pgrp {
                let _ = libc::setpgid(0, 0);
            }
            Ok(())
        });
    }
    cmd
}

/// Runs `cmd` synchronously up to `timeout`, terminating its entire process group
/// (`SIGTERM` -> grace wait -> `SIGKILL`) and reaping it on timeout.
/// Returns `Ok(Some(status))` on normal exit, `Ok(None)` on timeout, or `Err` on spawn/wait error.
fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    script: &Path,
) -> io::Result<Option<ExitStatus>> {
    let mut child = cmd.spawn()?;
    let pgid = child.id() as libc::pid_t;
    let deadline = Instant::now() + timeout;

    loop {
        match child.try_wait()? {
            Some(status) => return Ok(Some(status)),
            None => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    log::warn!(
                        "stage: script {} timed out after {:?}, terminating process group {}",
                        script.display(),
                        timeout,
                        pgid
                    );
                    if pgid > 1 {
                        // SAFETY: `pgid` is the isolated process group created via `setpgid(0, 0)`.
                        unsafe {
                            let _ = libc::kill(-pgid, libc::SIGTERM);
                        }
                    }
                    // SAFETY: Fallback direct signal in case `setpgid` did not complete.
                    unsafe {
                        let _ = libc::kill(pgid, libc::SIGTERM);
                    }

                    let term_deadline = Instant::now() + Duration::from_millis(500);
                    let mut reaped = false;
                    while Instant::now() < term_deadline {
                        if matches!(child.try_wait(), Ok(Some(_))) {
                            reaped = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    if !reaped {
                        if pgid > 1 {
                            // SAFETY: Force-kill remaining members of the timed-out script process group.
                            unsafe {
                                let _ = libc::kill(-pgid, libc::SIGKILL);
                            }
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    return Ok(None);
                }
                thread::sleep(remaining.min(Duration::from_millis(20)));
            }
        }
    }
}

fn run_shell_script(cwd: &Path, script: &Path, arg: Option<&str>, async_exec: bool) {
    let bb_opt = resolve_busybox();

    if async_exec {
        let cwd_buf = cwd.to_path_buf();
        let script_buf = script.to_path_buf();
        let arg_owned = arg.map(str::to_string);
        let _ = spawn_detached(move || {
            detach_stdio_in_child();
            if let Some(ref bb) = bb_opt {
                let mut cmd = configure_shell_command(
                    bb,
                    true,
                    &cwd_buf,
                    &script_buf,
                    arg_owned.as_deref(),
                    false,
                );
                let _ = cmd.exec();
            }
            let mut fallback = configure_shell_command(
                Path::new("/system/bin/sh"),
                false,
                &cwd_buf,
                &script_buf,
                arg_owned.as_deref(),
                false,
            );
            let _ = fallback.exec();
            let mut host_sh = configure_shell_command(
                Path::new("/bin/sh"),
                false,
                &cwd_buf,
                &script_buf,
                arg_owned.as_deref(),
                false,
            );
            let _ = host_sh.exec();
            // SAFETY: Exit grandchild immediately on exec failure.
            unsafe { libc::_exit(127) }
        });
        return;
    }

    if let Some(ref bb) = bb_opt {
        let mut cmd = configure_shell_command(bb, true, cwd, script, arg, true);
        match run_command_with_timeout(&mut cmd, SYNC_SCRIPT_TIMEOUT, script) {
            Ok(Some(status)) => {
                if !status.success() {
                    log::warn!("stage: script {} exited with {}", script.display(), status);
                }
                return;
            }
            Ok(None) => return,
            Err(e) => {
                log::warn!(
                    "stage: busybox sh {} ({}) failed: {}, falling back to /system/bin/sh",
                    bb.display(),
                    script.display(),
                    e
                );
            }
        }
    }

    let sh_path = if Path::new("/system/bin/sh").exists() {
        Path::new("/system/bin/sh")
    } else {
        Path::new("/bin/sh")
    };
    let mut fallback = configure_shell_command(sh_path, false, cwd, script, arg, true);
    match run_command_with_timeout(&mut fallback, SYNC_SCRIPT_TIMEOUT, script) {
        Ok(Some(status)) => {
            if !status.success() {
                log::warn!("stage: script {} exited with {}", script.display(), status);
            }
        }
        Ok(None) => {}
        Err(e) => log::error!("stage: exec sh {} failed: {}", script.display(), e),
    }
}

fn run_spoof_props(moddir: &Path, stage_arg: &str, async_exec: bool) {
    let script = moddir.join("spoof-props.sh");
    if !script.is_file() {
        return;
    }
    run_shell_script(moddir, &script, Some(stage_arg), async_exec);
}

fn fan_out_modules(moddir: &Path, script_name: &str, async_exec: bool) {
    let Some(modules_dir) = moddir.parent() else {
        return;
    };
    let Some(self_name) = moddir.file_name() else {
        return;
    };
    let Ok(entries) = fs::read_dir(modules_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_lossy = name.to_string_lossy();
        if name_lossy.starts_with('.') || name == self_name {
            continue;
        }
        let mod_path = entry.path();
        if !mod_path.is_dir() || !mod_path.join("zygisk").is_dir() {
            continue;
        }
        if mod_path.join("disable").exists() || mod_path.join("remove").exists() {
            continue;
        }
        let script_path = mod_path.join(script_name);
        if !script_path.is_file() {
            continue;
        }
        log::info!(
            "Manually trigger {} for {}",
            script_name,
            mod_path.display()
        );
        run_shell_script(&mod_path, &script_path, None, async_exec);
    }
}

fn bootstrap_monitor(moddir: &Path, work_dir: &Path) -> bool {
    if !crate::integrity::verify_companion_binaries(moddir) {
        return false;
    }
    let first_init = !work_dir.is_dir();
    if !create_workdir_perm(work_dir) {
        return false;
    }

    let dst_spoof = work_dir.join("spoof.prop");
    let src_spoof = moddir.join("spoof.prop");
    if first_init && !dst_spoof.is_file() && src_spoof.is_file() {
        let _ = copy_file_mode(&src_spoof, &dst_spoof, 0o600);
    }
    if dst_spoof.is_file() {
        let _ = fs::set_permissions(&dst_spoof, fs::Permissions::from_mode(0o600));
        set_selinux_context(&dst_spoof);
        chown_path(&dst_spoof, AID_ROOT, GID_ROOT);
    }

    if !install_lib(
        &moddir.join("lib64/libzygisk.so"),
        &work_dir.join("lib64/libzygisk.so"),
    ) {
        return false;
    }
    if !install_lib(
        &moddir.join("lib/libzygisk.so"),
        &work_dir.join("lib/libzygisk.so"),
    ) {
        return false;
    }

    if !has_library_mapped(1, BRIDGE_LIB_NAME) {
        let mut installed_bridge = false;
        for sub in ["lib64", "lib"] {
            let src = moddir.join(sub).join(BRIDGE_LIB_NAME);
            let dst = work_dir.join(sub).join(BRIDGE_LIB_NAME);
            if src.exists() {
                if install_lib(&src, &dst) {
                    installed_bridge = true;
                }
            } else {
                let _ = fs::remove_file(&dst);
            }
        }
        if installed_bridge
            && let Err(e) = crate::utils::write_bridge_v2_marker(work_dir)
        {
            log::warn!("stage: failed to write {}: {}", BRIDGE_V2_MARKER_NAME, e);
        }
    }

    let Some(raw_self_exe) = resolve_self_exe() else {
        log::error!("stage: failed to read /proc/self/exe");
        return false;
    };
    let clean_self_str = strip_deleted_suffix(&raw_self_str_owned(&raw_self_exe)).to_string();
    let self_exe = PathBuf::from(clean_self_str);
    let work_dir_buf = work_dir.to_path_buf();

    let spawned = spawn_detached(move || {
        detach_stdio_in_child();
        let mut cmd = Command::new(&self_exe);
        #[cfg(debug_assertions)]
        cmd.env("RUST_BACKTRACE", "1");
        if work_dir_buf != Path::new(DEFAULT_WORK_DIR) {
            cmd.arg("--workdir").arg(&work_dir_buf);
        }
        cmd.arg("monitor");
        let _ = cmd.exec();
        // SAFETY: Exit grandchild immediately if `exec` fails.
        unsafe { libc::_exit(1) }
    });
    if !spawned {
        return false;
    }

    if !ctl::wait_for_monitor(work_dir) {
        log::warn!("stage: timed out waiting for monitor control socket");
    }
    true
}

fn raw_self_str_owned(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Checks whether a stripped `/proc/<pid>/exe` path belongs to our module's `bin/` directory
/// or a KernelSU `/hot_install_trash/` copy (`zygiskd*` or legacy `zygisk-ptrace*`).
pub fn matches_our_binary_path(clean_exe: &str, moddir: &Path) -> bool {
    let mod_bin_prefix = format!("{}/bin/", moddir.to_string_lossy());
    if let Some(rest) = clean_exe.strip_prefix(&mod_bin_prefix) {
        return rest.starts_with("zygiskd") || rest.starts_with("zygisk-ptrace");
    }
    clean_exe.contains("/hot_install_trash/")
        && (clean_exe.contains("/bin/zygiskd") || clean_exe.contains("/bin/zygisk-ptrace"))
}

/// Checks whether a parsed `/proc/<pid>/cmdline` argv corresponds to a `monitor` process
/// (and NOT `zygiskd` daemon, `companion`, `zn-companion`, `trace`, or `stage`).
pub fn is_monitor_argv(argv: &[String]) -> bool {
    if argv.get(1).map(String::as_str) == Some("monitor") {
        return true;
    }
    argv.get(1).map(String::as_str) == Some("--workdir")
        && argv.get(3).map(String::as_str) == Some("monitor")
}

const MAX_MONITOR_LOCK_BYTES: u64 = 128;

fn parse_monitor_lock_identity(content: &str) -> Option<(i32, u64)> {
    let mut parts = content.split_whitespace();
    let pid: i32 = parts.next()?.parse().ok()?;
    let start_ticks: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || pid <= 1 {
        return None;
    }
    Some((pid, start_ticks))
}

/// Reads `<pid> <start_ticks>` recorded by the active monitor in `init_monitor.lock`.
fn read_monitor_lock_identity(work_dir: &Path) -> Option<(i32, u64)> {
    let lock_path = work_dir.join(MONITOR_LOCK_NAME);
    let fd = open(
        &lock_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .ok()?;
    let file = fs::File::from(fd);
    let mut content = String::new();
    file.take(MAX_MONITOR_LOCK_BYTES)
        .read_to_string(&mut content)
        .ok()?;
    parse_monitor_lock_identity(&content)
}

fn is_our_binary_pid(pid: i32, moddir: &Path) -> bool {
    let Ok(exe_link) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let raw_exe = exe_link.to_string_lossy();
    let clean_exe = strip_deleted_suffix(&raw_exe);
    matches_our_binary_path(clean_exe, moddir)
}

fn is_our_monitor_by_lock_identity(pid: i32, expected_ticks: u64, moddir: &Path) -> bool {
    pid > 1 && is_our_binary_pid(pid, moddir) && process_start_ticks(pid) == Some(expected_ticks)
}

fn is_our_monitor_process(pid: i32, moddir: &Path) -> bool {
    if !is_our_binary_pid(pid, moddir) {
        return false;
    }
    // Unreadable or empty cmdline is treated conservatively as NOT ours.
    let Some(argv) = read_cmdline_opt(pid) else {
        return false;
    };
    is_monitor_argv(&argv)
}

fn is_verified_monitor_pid(pid: i32, moddir: &Path, work_dir: &Path) -> bool {
    if let Some((lock_pid, recorded_ticks)) = read_monitor_lock_identity(work_dir)
        && lock_pid == pid
        && is_our_monitor_by_lock_identity(pid, recorded_ticks, moddir)
    {
        return true;
    }
    is_our_monitor_process(pid, moddir)
}

/// Finds all live `monitor` processes belonging to `moddir` or `/hot_install_trash/`.
///
/// Checks `init_monitor.lock` (`<pid> <start_ticks>`) first so `hide_cmdline()` does not blind
/// monitor discovery, then falls back to scanning `/proc` cmdlines for older monitor binaries.
pub fn find_other_monitors(moddir: &Path, work_dir: &Path) -> Vec<i32> {
    let self_pid = unsafe { libc::getpid() };
    let mut found = Vec::new();
    if let Some((lock_pid, recorded_ticks)) = read_monitor_lock_identity(work_dir)
        && lock_pid != self_pid
        && is_our_monitor_by_lock_identity(lock_pid, recorded_ticks, moddir)
    {
        found.push(lock_pid);
    }
    for pid in iter_proc_pids() {
        if pid <= 1 || pid == self_pid || found.contains(&pid) {
            continue;
        }
        if is_our_monitor_process(pid, moddir) {
            found.push(pid);
        }
    }
    found
}

/// Sends `raw_sig` to `pid` via `SYS_pidfd_open` + `SYS_pidfd_send_signal` after re-verifying
/// identity so PID reuse can never kill an unrelated process.
fn signal_monitor_pid_safely(pid: i32, moddir: &Path, work_dir: &Path, raw_sig: i32) {
    if pid <= 1 {
        return;
    }
    // SAFETY: Direct Linux/Android syscall (`SYS_pidfd_open` = 434); returns a new CLOEXEC fd.
    let raw_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if raw_fd >= 0 {
        // SAFETY: `raw_fd` is a freshly opened pidfd owned exclusively here.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
        if is_verified_monitor_pid(pid, moddir, work_dir) {
            // SAFETY: Valid `pidfd` + null `siginfo_t*` + flags = 0.
            let _ = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    raw_sig,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
        }
        return;
    }

    if io::Error::last_os_error().raw_os_error() == Some(libc::ENOSYS)
        && is_verified_monitor_pid(pid, moddir, work_dir)
    {
        // SAFETY: Fallback for pre-5.3 kernels after re-verifying process identity.
        unsafe {
            libc::kill(pid, raw_sig);
        }
    }
}

fn monitor_lock_is_free(work_dir: &Path) -> bool {
    let lock_path = work_dir.join(MONITOR_LOCK_NAME);
    let fd = match open(
        &lock_path,
        OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    ) {
        Ok(f) => f,
        Err(err) => return err == rustix::io::Errno::NOENT,
    };
    flock(&fd, FlockOperation::NonBlockingLockExclusive).is_ok()
}

fn monitor_fully_stopped(moddir: &Path, work_dir: &Path) -> bool {
    !ctl::monitor_is_running(work_dir)
        && monitor_lock_is_free(work_dir)
        && find_other_monitors(moddir, work_dir).is_empty()
        && get_tracer_pid(1) <= 0
}

/// Stops any previous monitor cleanly (`EXIT` -> `SIGTERM` -> `SIGKILL` via `pidfd`).
pub fn stop_monitor(moddir: &Path, work_dir: &Path, max_wait_ms: u64) {
    if monitor_fully_stopped(moddir, work_dir) {
        return;
    }

    const POLL_STEP_MS: u64 = 20;
    if ctl::monitor_is_running(work_dir) {
        let _ = ctl::send_control_command(work_dir, MonitorCommand::Exit, true);

        let mut waited = 0u64;
        while waited < max_wait_ms {
            if monitor_fully_stopped(moddir, work_dir) {
                return;
            }
            thread::sleep(Duration::from_millis(POLL_STEP_MS));
            waited = waited.saturating_add(POLL_STEP_MS);
        }
    }

    let remaining = find_other_monitors(moddir, work_dir);
    if remaining.is_empty() && monitor_lock_is_free(work_dir) && !ctl::monitor_is_running(work_dir)
    {
        return;
    }

    for pid in remaining {
        signal_monitor_pid_safely(pid, moddir, work_dir, libc::SIGTERM);
    }

    let mut term_waited = 0u64;
    while term_waited < 500 {
        if monitor_fully_stopped(moddir, work_dir) {
            return;
        }
        thread::sleep(Duration::from_millis(POLL_STEP_MS));
        term_waited = term_waited.saturating_add(POLL_STEP_MS);
    }

    for pid in find_other_monitors(moddir, work_dir) {
        signal_monitor_pid_safely(pid, moddir, work_dir, libc::SIGKILL);
    }

    let mut kill_waited = 0u64;
    while kill_waited < 200 {
        if monitor_fully_stopped(moddir, work_dir) {
            break;
        }
        thread::sleep(Duration::from_millis(POLL_STEP_MS));
        kill_waited = kill_waited.saturating_add(POLL_STEP_MS);
    }
}

fn stage_post_fs_data(moddir: &Path, work_dir: &Path) -> i32 {
    if !bootstrap_monitor(moddir, work_dir) {
        return 1;
    }
    if !caller_fans_out() && on_path("magisk") {
        fan_out_modules(moddir, "post-fs-data.sh", false);
    }
    0
}

fn stage_post_mount(work_dir: &Path) -> i32 {
    if find_zygotes().is_empty() {
        return 0;
    }
    log::info!("post-mount: system already running, arming NyaZygisk");
    let Some(result) = ctl::send_rearm_command(work_dir, true) else {
        log::error!("post-mount: no monitor answered, injection not armed");
        return 1;
    };
    log::info!("post-mount: rearm result = {}", result.as_str());
    if result == RearmResult::Failed {
        1
    } else {
        0
    }
}

fn stage_service(moddir: &Path, work_dir: &Path, allow_rearm: bool) -> i32 {
    run_spoof_props(moddir, "late", true);

    if !caller_fans_out() {
        fan_out_modules(moddir, "service.sh", true);
    }

    // Skip duplicate rearm when `caller_fans_out()` (KSU/APatch already run `post-mount`).
    if allow_rearm && !caller_fans_out() && !find_zygotes().is_empty() {
        match ctl::send_rearm_command(work_dir, true) {
            Some(result) => log::info!("service: rearm result = {}", result.as_str()),
            None => log::warn!("service: no monitor answered rearm"),
        }
    }
    0
}

fn stage_hotinstall(moddir: &Path, work_dir: &Path) -> i32 {
    if moddir.join("disable").exists() {
        return 0;
    }

    if ctl::monitor_is_running(work_dir) || get_tracer_pid(1) > 0 {
        println!("- Stopping the previous monitor");
        let _ = io::stdout().flush();
    }
    stop_monitor(moddir, work_dir, 4000);

    println!("- Starting the new monitor");
    let _ = io::stdout().flush();
    if !bootstrap_monitor(moddir, work_dir) {
        println!("! Failed to start the new monitor, NyaZygisk will start on the next boot");
        return 1;
    }

    match ctl::send_rearm_command(work_dir, true) {
        Some(res) if res != RearmResult::Failed => {
            println!(
                "- The new monitor is armed; zygote keeps the running injector until it restarts"
            );
            0
        }
        _ => {
            println!("! The new monitor did not answer, NyaZygisk will start on the next boot");
            1
        }
    }
}

fn stage_late_load(moddir: &Path, work_dir: &Path) -> i32 {
    if ctl::monitor_is_running(work_dir) {
        log::info!("late-load: monitor already running, skipping bootstrap");
    } else {
        log::info!("late-load: bootstrapping NyaZygisk on a running system");
        if !bootstrap_monitor(moddir, work_dir) {
            return 1;
        }
    }
    let rc = stage_post_mount(work_dir);
    if !caller_fans_out() {
        log::info!("late-load: no root framework, running the service stage");
        let _ = stage_service(moddir, work_dir, false);
    }
    rc
}

fn stage_soft_reboot(moddir: &Path, work_dir: &Path) -> i32 {
    stop_monitor(moddir, work_dir, 4000);
    0
}

/// Entry point for `zygiskd [--workdir <dir>] stage <name>`.
pub fn handle_stage(work_dir: &Path, stage_name: Option<&str>) -> i32 {
    let Some(stage) = stage_name else {
        eprintln!(
            "error: stage command requires a stage name (post-fs-data|post-mount|service|hotinstall|late-load|soft-reboot)"
        );
        return 1;
    };

    let moddir = resolve_module_dir();

    if stage == "soft-reboot" {
        return stage_soft_reboot(&moddir, work_dir);
    }

    if should_stand_down() {
        return 0;
    }

    match stage {
        "post-fs-data" => stage_post_fs_data(&moddir, work_dir),
        "post-mount" => stage_post_mount(work_dir),
        "service" => stage_service(&moddir, work_dir, true),
        "hotinstall" => stage_hotinstall(&moddir, work_dir),
        "late-load" => stage_late_load(&moddir, work_dir),
        _ => {
            eprintln!("error: unknown stage '{stage}'");
            1
        }
    }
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
    fn matches_monitor_binary_paths_and_excludes_non_monitor_argv() {
        let moddir = Path::new("/data/adb/modules/zygisksu");
        assert!(matches_our_binary_path(
            "/data/adb/modules/zygisksu/bin/zygiskd64",
            moddir
        ));
        assert!(matches_our_binary_path(
            "/data/adb/modules/zygisksu/bin/zygisk-ptrace64",
            moddir
        ));
        assert!(matches_our_binary_path(
            "/data/adb/ksu/hot_install_trash/1/bin/zygiskd64",
            moddir
        ));
        assert!(matches_our_binary_path(
            "/data/adb/ksu/hot_install_trash/1/bin/zygisk-ptrace32",
            moddir
        ));
        assert!(!matches_our_binary_path(
            "/data/adb/modules/other_mod/bin/zygiskd64",
            moddir
        ));

        let s = |xs: &[&str]| -> Vec<String> { xs.iter().map(|v| (*v).to_string()).collect() };
        assert!(is_monitor_argv(&s(&["zygiskd64", "monitor"])));
        assert!(is_monitor_argv(&s(&["zygisk-ptrace64", "monitor"])));
        assert!(is_monitor_argv(&s(&[
            "zygiskd64",
            "--workdir",
            "/tmp/w",
            "monitor"
        ])));
        // Must NEVER match daemon, companion, zn-companion, trace, or stage!
        assert!(!is_monitor_argv(&s(&[
            "zygiskd64",
            "--workdir",
            "/data/system_de/0/.nz"
        ])));
        assert!(!is_monitor_argv(&s(&["zygiskd64-lsposed", "companion", "7"])));
        assert!(!is_monitor_argv(&s(&[
            "zygiskd64",
            "zn-companion",
            "/data/adb/modules/m/lib.so",
            "8"
        ])));
        assert!(!is_monitor_argv(&s(&[
            "zygisk-ptrace64",
            "trace",
            "1234",
            "--spawn"
        ])));
        assert!(!is_monitor_argv(&s(&["zygiskd64", "stage", "hotinstall"])));
    }

    #[test]
    fn parse_monitor_lock_identity_validates_format_and_pid() {
        assert_eq!(parse_monitor_lock_identity("1234 567890"), Some((1234, 567890)));
        assert_eq!(
            parse_monitor_lock_identity("1234 567890\n"),
            Some((1234, 567890))
        );
        assert_eq!(parse_monitor_lock_identity("  42   0 \n"), Some((42, 0)));
        assert_eq!(parse_monitor_lock_identity(""), None);
        assert_eq!(parse_monitor_lock_identity("   \n"), None);
        assert_eq!(parse_monitor_lock_identity("-5 100"), None);
        assert_eq!(parse_monitor_lock_identity("0 100"), None);
        assert_eq!(parse_monitor_lock_identity("1 100"), None);
        assert_eq!(parse_monitor_lock_identity("1234"), None);
        assert_eq!(parse_monitor_lock_identity("abc 100"), None);
        assert_eq!(parse_monitor_lock_identity("1234 -1"), None);
        assert_eq!(parse_monitor_lock_identity("1234 567 extra"), None);
    }

    #[test]
    fn read_monitor_lock_identity_reads_file_and_rejects_symlink() {
        let dir = env::temp_dir().join(format!(
            "nyazygisk_monitor_lock_id_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert_eq!(read_monitor_lock_identity(&dir), None);

        let lock_path = dir.join(MONITOR_LOCK_NAME);
        fs::write(&lock_path, "4321 987654321\n").unwrap();
        assert_eq!(read_monitor_lock_identity(&dir), Some((4321, 987654321)));

        fs::write(&lock_path, "").unwrap();
        assert_eq!(read_monitor_lock_identity(&dir), None);

        fs::write(&lock_path, "malformed\n").unwrap();
        assert_eq!(read_monitor_lock_identity(&dir), None);

        let target = dir.join("real_lock");
        fs::write(&target, "4321 987654321\n").unwrap();
        fs::remove_file(&lock_path).unwrap();
        std::os::unix::fs::symlink(&target, &lock_path).unwrap();
        assert_eq!(read_monitor_lock_identity(&dir), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zygisk_enabled_value_rejects_empty_and_zero() {
        assert!(!is_zygisk_enabled_value(None));
        assert!(!is_zygisk_enabled_value(Some(OsStr::new(""))));
        assert!(!is_zygisk_enabled_value(Some(OsStr::new("0"))));
        assert!(is_zygisk_enabled_value(Some(OsStr::new("1"))));
        assert!(is_zygisk_enabled_value(Some(OsStr::new("true"))));
    }

    #[test]
    fn install_lib_sets_expected_modes_and_stages_atomically() {
        let base = env::temp_dir().join(format!("nyazygisk_install_lib_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let dst_dir = base.join("dst/lib64");
        fs::create_dir_all(&src_dir).unwrap();

        let src_zygisk = src_dir.join("libzygisk.so");
        let dst_zygisk = dst_dir.join("libzygisk.so");
        fs::write(&src_zygisk, b"zygisk-v1").unwrap();
        assert!(install_lib(&src_zygisk, &dst_zygisk));
        let zygisk_mode = fs::metadata(&dst_zygisk).unwrap().permissions().mode() & 0o777;
        assert_eq!(zygisk_mode, 0o640);
        assert_eq!(fs::read(&dst_zygisk).unwrap(), b"zygisk-v1");

        // Overwriting an existing file replaces contents atomically with no lingering staging files.
        fs::write(&src_zygisk, b"zygisk-v2").unwrap();
        assert!(install_lib(&src_zygisk, &dst_zygisk));
        assert_eq!(fs::read(&dst_zygisk).unwrap(), b"zygisk-v2");
        let entries: Vec<String> = fs::read_dir(&dst_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["libzygisk.so"]);

        let src_bridge = src_dir.join(BRIDGE_LIB_NAME);
        let dst_bridge = dst_dir.join(BRIDGE_LIB_NAME);
        fs::write(&src_bridge, b"bridge").unwrap();
        assert!(install_lib(&src_bridge, &dst_bridge));
        let bridge_mode = fs::metadata(&dst_bridge).unwrap().permissions().mode() & 0o777;
        assert_eq!(bridge_mode, 0o600);

        // Missing optional source library returns true (no-op).
        assert!(install_lib(&src_dir.join("absent.so"), &dst_dir.join("absent.so")));

        // Failing rename (destination is a directory) returns false and cleans up staging file.
        let dir_collision = dst_dir.join("occupied.so");
        fs::create_dir_all(&dir_collision).unwrap();
        assert!(!install_lib(&src_zygisk, &dir_collision));
        let leftover = fs::read_dir(&dst_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".new."));
        assert!(!leftover);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn run_command_with_timeout_enforces_deadline_on_sync_scripts() {
        let base = env::temp_dir().join(format!(
            "nyazygisk_sync_script_timeout_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let fast_script = base.join("fast.sh");
        fs::write(&fast_script, "#!/bin/sh\nexit 0\n").unwrap();
        let mut fast_cmd = configure_shell_command(
            Path::new("/bin/sh"),
            false,
            &base,
            &fast_script,
            None,
            true,
        );
        let fast_status = run_command_with_timeout(&mut fast_cmd, Duration::from_secs(2), &fast_script)
            .unwrap()
            .expect("fast script should exit normally");
        assert!(fast_status.success());

        let hung_script = base.join("hung.sh");
        fs::write(&hung_script, "#!/bin/sh\nsleep 10\n").unwrap();
        let mut hung_cmd = configure_shell_command(
            Path::new("/bin/sh"),
            false,
            &base,
            &hung_script,
            None,
            true,
        );
        let start = Instant::now();
        let hung_outcome =
            run_command_with_timeout(&mut hung_cmd, Duration::from_millis(150), &hung_script)
                .unwrap();
        assert!(hung_outcome.is_none());
        assert!(start.elapsed() < Duration::from_secs(2));

        let _ = fs::remove_dir_all(&base);
    }
}
