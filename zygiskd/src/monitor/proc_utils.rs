#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! `/proc` inspection, ELF/syscall checks, and signal-safe child process spawning helpers.

use crate::zn_config::{self, ZnTargetRule};
use std::fs;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Strips the kernel's `" (deleted)"` suffix from a `/proc/<pid>/exe` target string.
pub fn strip_deleted_suffix(raw: &str) -> &str {
    raw.strip_suffix(" (deleted)").unwrap_or(raw)
}

/// Resolves the module directory (`$MODDIR`) from `/proc/self/exe` (`$MODDIR/bin/zygiskd{64,32}`).
pub fn resolve_module_dir() -> PathBuf {
    let Ok(exe) = fs::read_link("/proc/self/exe") else {
        log::error!("failed to readlink /proc/self/exe");
        return PathBuf::from(".");
    };
    let raw = exe.to_string_lossy();
    let clean = strip_deleted_suffix(&raw);
    Path::new(clean)
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Resolves `/proc/self/exe` raw link target.
pub fn resolve_self_exe() -> Option<PathBuf> {
    fs::read_link("/proc/self/exe").ok()
}

/// Reads `/proc/<pid>/exe` raw link target, returning an empty string on failure.
pub fn get_program(pid: i32) -> String {
    if pid <= 0 {
        return String::new();
    }
    fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Reads `/proc/<pid>/exe` with any trailing `" (deleted)"` suffix removed.
pub fn get_clean_program(pid: i32) -> String {
    let raw = get_program(pid);
    strip_deleted_suffix(&raw).to_string()
}

/// Reads `/proc/<pid>/comm` without trailing newlines or NULs.
pub fn get_comm(pid: i32) -> String {
    if pid <= 0 {
        return String::new();
    }
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim_end_matches(['\n', '\r', '\0']).to_string())
        .unwrap_or_default()
}

/// Reads `/proc/<pid>/cmdline` as an argument vector, returning `None` if unreadable or empty.
pub fn read_cmdline_opt(pid: i32) -> Option<Vec<String>> {
    if pid <= 0 {
        return None;
    }
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let argv: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|seg| !seg.is_empty())
        .map(|seg| String::from_utf8_lossy(seg).into_owned())
        .collect();
    if argv.is_empty() {
        None
    } else {
        Some(argv)
    }
}

/// Checks whether `/proc/<pid>/cmdline` identifies an Android Zygote process.
pub fn is_zygote_cmdline(pid: i32) -> bool {
    let Some(argv) = read_cmdline_opt(pid) else {
        return false;
    };
    if let Some(first) = argv.first() {
        let base = first.rsplit('/').next().unwrap_or(first.as_str());
        if base.starts_with("zygote") {
            return true;
        }
    }
    argv.iter().any(|arg| arg == "--zygote")
}

/// Parsed `(ppid, tracer_pid, state)` snapshot from `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStatusSummary {
    pub ppid: i32,
    pub tracer_pid: i32,
    pub state: char,
}

/// Reads `PPid`, `TracerPid`, and `State` from `/proc/<pid>/status` in a single file read.
pub fn read_proc_status(pid: i32) -> Option<ProcStatusSummary> {
    if pid <= 0 {
        return None;
    }
    let content = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut ppid = -1;
    let mut tracer_pid = -1;
    let mut state = '\0';

    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            if let Some(ch) = rest.trim_start().chars().next() {
                state = ch;
            }
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            if let Ok(v) = rest.trim().parse::<i32>() {
                ppid = v;
            }
        } else if let Some(rest) = line.strip_prefix("TracerPid:")
            && let Ok(v) = rest.trim().parse::<i32>()
        {
            tracer_pid = v;
        }
        if ppid >= 0 && tracer_pid >= 0 && state != '\0' {
            break;
        }
    }

    Some(ProcStatusSummary {
        ppid,
        tracer_pid,
        state,
    })
}

pub fn get_ppid(pid: i32) -> i32 {
    read_proc_status(pid).map_or(-1, |s| s.ppid)
}

pub fn get_tracer_pid(pid: i32) -> i32 {
    read_proc_status(pid).map_or(-1, |s| s.tracer_pid)
}

pub fn get_process_state(pid: i32) -> char {
    read_proc_status(pid).map_or('\0', |s| s.state)
}

/// Reads a process start time in clock ticks since boot (`/proc/<pid>/stat` field 22).
///
/// Used to tell a Zygote that already existed before this monitor started (hot install, late
/// load: only a live attach can reach it) from one that `init` spawned while the monitor was
/// bootstrapping (a missed pre-exec event that must keep the ptrace fallback available).
pub fn process_start_ticks(pid: i32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `comm` may contain spaces and parentheses, so count fields from the last ')'.
    let tail = stat.rsplit_once(')')?.1;
    // Field 3 (`state`) is the first token after `comm`, which makes field 22 index 19.
    tail.split_whitespace().nth(19)?.parse().ok()
}

/// Iterates numeric PIDs currently visible in `/proc`.
pub fn iter_proc_pids() -> Vec<i32> {
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in dir.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && let Ok(pid) = name.parse::<i32>()
            && pid > 0
        {
            pids.push(pid);
        }
    }
    pids
}

/// Finds every live process whose `/proc/<pid>/exe` resolves to `expected_exe`.
pub fn find_processes_by_exe(expected_exe: &str) -> Vec<i32> {
    let mut found = Vec::new();
    for pid in iter_proc_pids() {
        let Ok(link) = fs::read_link(format!("/proc/{pid}/exe")) else {
            continue;
        };
        let raw = link.to_string_lossy();
        if raw == expected_exe || strip_deleted_suffix(&raw) == expected_exe {
            found.push(pid);
        }
    }
    found
}

/// Finds all running Android Zygote processes (64-bit and 32-bit) spawned by `init` (`ppid == 1`).
pub fn find_zygotes() -> Vec<i32> {
    let mut zygotes = Vec::new();
    for exe in ["/system/bin/app_process64", "/system/bin/app_process32"] {
        for pid in find_processes_by_exe(exe) {
            if get_ppid(pid) == 1 && is_zygote_cmdline(pid) {
                zygotes.push(pid);
            }
        }
    }
    zygotes
}

/// Tests whether a library whose pathname contains `needle` is mapped into `pid`.
pub fn has_library_mapped(pid: i32, needle: &str) -> bool {
    if pid <= 0 || needle.is_empty() {
        return false;
    }
    let Ok(content) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return false;
    };
    for line in content.lines() {
        // `/proc/<pid>/maps`: addr perms offset dev inode [pathname]
        let mut fields = line.split_whitespace();
        let _addr = fields.next();
        let _perms = fields.next();
        let _offset = fields.next();
        let _dev = fields.next();
        let _inode = fields.next();
        for token in fields {
            if token.contains(needle) {
                return true;
            }
        }
    }
    false
}

/// Checks whether `/proc/<pid>/exe`'s ELF class (`ELFCLASS64` vs `ELFCLASS32`) matches this binary.
pub fn matches_elf_bitness(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let Ok(mut file) = fs::File::open(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let mut ident = [0u8; 5];
    if file.read_exact(&mut ident).is_err() {
        return false;
    }
    if ident.get(0..4) != Some(b"\x7fELF") {
        return false;
    }
    #[cfg(target_pointer_width = "64")]
    const EXPECTED_CLASS: u8 = 2; // ELFCLASS64
    #[cfg(target_pointer_width = "32")]
    const EXPECTED_CLASS: u8 = 1; // ELFCLASS32

    ident.get(4).copied() == Some(EXPECTED_CLASS)
}

/// Architecture-aware check for `poll` / `ppoll` / `epoll_wait` / `epoll_pwait` / `epoll_pwait2`.
pub const fn is_poll_syscall(nr: i64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // __NR_epoll_pwait = 22, __NR_ppoll = 73, __NR_epoll_pwait2 = 441
        matches!(nr, 22 | 73 | 441)
    }
    #[cfg(target_arch = "riscv64")]
    {
        // Generic Linux UAPI: __NR_epoll_pwait = 22, __NR_ppoll = 73, __NR_epoll_pwait2 = 441
        matches!(nr, 22 | 73 | 441)
    }
    #[cfg(target_arch = "x86_64")]
    {
        // __NR_poll = 7, __NR_epoll_wait = 232, __NR_ppoll = 271, __NR_epoll_pwait = 281, __NR_epoll_pwait2 = 441
        matches!(nr, 7 | 232 | 271 | 281 | 441)
    }
    #[cfg(target_arch = "arm")]
    {
        // __NR_poll = 168, __NR_epoll_wait = 252, __NR_ppoll = 336, __NR_epoll_pwait = 346,
        // __NR_ppoll_time64 = 414, __NR_epoll_pwait2 = 441
        matches!(nr, 168 | 252 | 336 | 346 | 414 | 441)
    }
    #[cfg(target_arch = "x86")]
    {
        // __NR_poll = 168, __NR_epoll_wait = 256, __NR_ppoll = 309, __NR_epoll_pwait = 319,
        // __NR_ppoll_time64 = 414, __NR_epoll_pwait2 = 441
        matches!(nr, 168 | 256 | 309 | 319 | 414 | 441)
    }
}

/// Checks whether a bare Zygote has finished startup and settled into its idle socket poll loop.
pub fn is_zygote_idle(pid: i32) -> bool {
    let Some(st) = read_proc_status(pid) else {
        return false;
    };
    if st.ppid != 1
        || !is_zygote_cmdline(pid)
        || st.tracer_pid != 0
        || st.state != 'S'
        || !has_library_mapped(pid, "/libart.so")
    {
        return false;
    }

    let mut in_poll = false;
    if let Ok(sys_txt) = fs::read_to_string(format!("/proc/{pid}/syscall"))
        && let Some(first_tok) = sys_txt.split_whitespace().next()
        && let Ok(nr) = first_tok.parse::<i64>()
        && is_poll_syscall(nr)
    {
        in_poll = true;
    }
    if !in_poll {
        let Ok(wchan_txt) = fs::read_to_string(format!("/proc/{pid}/wchan")) else {
            return false;
        };
        let wchan = wchan_txt.trim_end_matches(['\n', '\r', '\0']);
        in_poll = matches!(
            wchan,
            "do_sys_poll" | "do_poll" | "poll_schedule_timeout" | "ep_poll" | "do_epoll_wait"
        );
    }
    if !in_poll {
        return false;
    }

    let self_prog = get_clean_program(pid);
    for exe in ["/system/bin/app_process64", "/system/bin/app_process32"] {
        for server in find_processes_by_exe(exe) {
            if get_comm(server) != "system_server" {
                continue;
            }
            let parent = get_ppid(server);
            if parent == pid
                || (parent > 1
                    && get_ppid(parent) == 1
                    && is_zygote_cmdline(parent)
                    && get_clean_program(parent) != self_prog)
            {
                return true;
            }
        }
    }
    false
}

/// Reads `<work_dir>/config.prop` to determine whether the resident `init_agent` backend is enabled.
pub fn is_init_agent_enabled(work_dir: &Path) -> bool {
    let cfg_path = work_dir.join("config.prop");
    let Ok(content) = fs::read_to_string(cfg_path) else {
        return true;
    };
    let mut enabled = true;
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n', ' ', '\t']);
        if line.starts_with("init_agent=") {
            enabled = line != "init_agent=0";
        }
    }
    enabled
}

/// Sweeps `/proc` on monitor startup to resume any untraced `init`-spawned Zygote, `hyos_spawner`,
/// or `zn_modules.txt` target left stranded in `SIGSTOP` (`State == 'T'`) by a crashed monitor.
/// Returns `true` if a Zygote matching `abi_program_path` was resumed so recovery can be armed.
pub fn sweep_orphaned_stopped_targets(abi_program_path: &str, zn_rules: &[ZnTargetRule]) -> bool {
    let mut resumed_own_zygote = false;
    for pid in iter_proc_pids() {
        if pid <= 1 {
            continue;
        }
        let Some(st) = read_proc_status(pid) else {
            continue;
        };
        if st.ppid != 1 || st.tracer_pid != 0 || st.state != 'T' {
            continue;
        }
        let clean_prog = get_clean_program(pid);
        if clean_prog.is_empty() {
            continue;
        }
        let is_zygote = matches!(
            clean_prog.as_str(),
            "/system/bin/app_process64" | "/system/bin/app_process32"
        ) && is_zygote_cmdline(pid);
        let is_hyos =
            clean_prog == "/system_ext/bin/hyos_spawner" || clean_prog.ends_with("/hyos_spawner");
        let is_zn = zn_config::matches_zn_target(zn_rules, &clean_prog);

        if !(is_zygote || is_hyos || is_zn) {
            continue;
        }
        // Re-verify `tracer_pid == 0` immediately before sending SIGCONT so we never race a tracer.
        if get_tracer_pid(pid) == 0 && get_process_state(pid) == 'T' {
            log::warn!(
                "resuming orphaned SIGSTOPped target pid {} ({})",
                pid,
                clean_prog
            );
            // SAFETY: `pid > 1`, `ppid == 1`, `tracer_pid == 0`, and `state == 'T'`.
            unsafe {
                libc::kill(pid, libc::SIGCONT);
            }
            if is_zygote && clean_prog == abi_program_path {
                resumed_own_zygote = true;
            }
        }
    }
    resumed_own_zygote
}

/// Formats a raw `waitpid` status word for logging (`exited`, `signaled`, or `stopped`).
pub fn parse_wait_status(status: i32) -> String {
    if libc::WIFEXITED(status) {
        format!("0x{:x} exited with {}", status, libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        format!("0x{:x} signaled with {}({})", status, sig_name(sig), sig)
    } else if libc::WIFSTOPPED(status) {
        let sig = libc::WSTOPSIG(status);
        let event = (status >> 16) & 0xffff;
        format!(
            "0x{:x} stopped by signal={}({}),event={}",
            status,
            sig_name(sig),
            sig,
            ptrace_event_name(event)
        )
    } else {
        format!("0x{:x} unknown", status)
    }
}

pub const fn sig_name(sig: i32) -> &'static str {
    match sig {
        libc::SIGHUP => "HUP",
        libc::SIGINT => "INT",
        libc::SIGQUIT => "QUIT",
        libc::SIGILL => "ILL",
        libc::SIGTRAP => "TRAP",
        libc::SIGABRT => "ABRT",
        libc::SIGBUS => "BUS",
        libc::SIGFPE => "FPE",
        libc::SIGKILL => "KILL",
        libc::SIGUSR1 => "USR1",
        libc::SIGSEGV => "SEGV",
        libc::SIGUSR2 => "USR2",
        libc::SIGPIPE => "PIPE",
        libc::SIGALRM => "ALRM",
        libc::SIGTERM => "TERM",
        libc::SIGCHLD => "CHLD",
        libc::SIGCONT => "CONT",
        libc::SIGSTOP => "STOP",
        libc::SIGTSTP => "TSTP",
        libc::SIGTTIN => "TTIN",
        libc::SIGTTOU => "TTOU",
        _ => "SIG?",
    }
}

const fn ptrace_event_name(event: i32) -> &'static str {
    match event {
        0 => "none",
        1 => "FORK",
        2 => "VFORK",
        3 => "CLONE",
        4 => "EXEC",
        6 => "EXIT",
        7 => "SECCOMP",
        128 => "STOP",
        _ => "OTHER",
    }
}

/// Clears the process signal mask in a forked child before `exec` so blocked `SIGCHLD`
/// from `monitor`'s `signalfd` never leaks into `zygiskd`, companions, or tracers.
///
/// # Safety
/// Async-signal-safe; intended to be called inside `CommandExt::pre_exec` or post-`fork` child.
pub unsafe fn clear_sigmask_in_child() {
    // SAFETY: `sigset_t` is plain POD; `sigemptyset` + `pthread_sigmask` are async-signal-safe.
    unsafe {
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
    }
}

/// Spawns `zygiskd{64,32} --workdir <work_dir>` as a direct child of `monitor`, clearing its
/// signal mask and binding `PR_SET_PDEATHSIG(SIGKILL)` with a race-free `getppid() != monitor_pid`
/// check. Does NOT wait on the child; central `waitpid(-1, __WALL)` owns reaping.
pub fn spawn_daemon_process(daemon_path: &Path, work_dir: &Path) -> io::Result<i32> {
    let monitor_pid = unsafe { libc::getpid() };
    let mut cmd = Command::new(daemon_path);
    cmd.arg("--workdir").arg(work_dir);
    // SAFETY: Only async-signal-safe libc functions are called in `pre_exec`.
    unsafe {
        cmd.pre_exec(move || {
            clear_sigmask_in_child();
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
            if libc::getppid() != monitor_pid {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    let pid = i32::try_from(child.id())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "child pid overflow"))?;
    Ok(pid)
}

/// Spawns single-shot `zygisk-ptrace{64,32} --workdir <work_dir> trace <pid> [mode_flag]` as a
/// direct child of `monitor`. Clears the inherited signal mask, and deliberately does NOT set
/// `PDEATHSIG` so a dying monitor never kills an active injector while its tracee is parked in
/// `SIGSTOP`.
pub fn spawn_tracer_process(
    tracer_path: &Path,
    work_dir: &Path,
    target_pid: i32,
    mode_flag: Option<&str>,
    quiet_stdio: bool,
) -> io::Result<i32> {
    let arg0 = tracer_path
        .file_name()
        .unwrap_or(tracer_path.as_os_str());
    let mut cmd = Command::new(tracer_path);
    cmd.arg0(arg0)
        .arg("--workdir")
        .arg(work_dir)
        .arg("trace")
        .arg(target_pid.to_string());
    if let Some(flag) = mode_flag {
        cmd.arg(flag);
    }
    if quiet_stdio {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    }
    // SAFETY: `clear_sigmask_in_child` uses only async-signal-safe libc routines.
    unsafe {
        cmd.pre_exec(|| {
            clear_sigmask_in_child();
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    let pid = i32::try_from(child.id())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "child pid overflow"))?;
    Ok(pid)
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
    fn reads_self_proc_metadata_and_elf_bitness() {
        let me = std::process::id() as i32;
        let st = read_proc_status(me).expect("status for self");
        assert!(st.ppid > 0);
        assert_eq!(st.tracer_pid, 0);
        assert!(matches!(st.state, 'R' | 'S'));
        assert!(matches_elf_bitness(me));
        assert!(!get_clean_program(me).is_empty());
        assert!(read_cmdline_opt(me).is_some());
        assert_eq!(
            strip_deleted_suffix("/data/adb/modules/zygisksu/bin/zygiskd64 (deleted)"),
            "/data/adb/modules/zygisksu/bin/zygiskd64"
        );
    }

    #[test]
    fn config_prop_init_agent_toggle_parsing() {
        let dir = std::env::temp_dir().join(format!("nya_proc_cfg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Default when missing is true.
        assert!(is_init_agent_enabled(&dir));

        fs::write(dir.join("config.prop"), "exclude_unmount=1\ninit_agent=0\r\n").unwrap();
        assert!(!is_init_agent_enabled(&dir));

        fs::write(dir.join("config.prop"), "init_agent=0\ninit_agent=1\n").unwrap();
        assert!(is_init_agent_enabled(&dir));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawn_tracer_process_passes_workdir_before_trace() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("nya_tracer_args_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let out_file = dir.join("args.txt");
        let script_path = dir.join("fake-ptrace");
        let script = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n", out_file.display());
        fs::write(&script_path, script).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

        let custom_work = dir.join("custom_work");
        let child_pid =
            spawn_tracer_process(&script_path, &custom_work, 4321, Some("--spawn"), true).unwrap();

        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(child_pid, &raw mut status, 0) };
        assert_eq!(rc, child_pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

        let lines: Vec<String> = fs::read_to_string(&out_file)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            lines,
            vec![
                "--workdir".to_string(),
                custom_work.to_string_lossy().into_owned(),
                "trace".to_string(),
                "4321".to_string(),
                "--spawn".to_string(),
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
