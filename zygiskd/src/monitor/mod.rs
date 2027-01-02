#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Single-threaded `init` lifecycle monitor (`zygiskd monitor`).

pub mod abi;
pub mod init_bridge;
pub mod proc_utils;
pub mod ptrace_bus;
pub mod recovery;
pub mod status;

use crate::constants::{
    BRIDGE_LIB_NAME, BRIDGE_V2_MARKER_NAME, INIT_ABORT_MSG, INIT_INJECTING_SENTINEL,
    INIT_TARGETS_FILE_NAME, MONITOR_LOCK_NAME, MONITOR_SOCKET_NAME, MonitorCommand,
    PATH_MODULES_DIR, RearmResult, TRACE_MAPPED_ONLY, TRACE_OK, TRACE_ROLLBACK_FAILED,
    ZKSU_VERSION,
};
use crate::ctl;
use crate::monitor::abi::{PollStepOutcome, ZygoteAbiManager};
use crate::monitor::init_bridge::{
    RecvPoll, VerifiedInitEvent, ack_proceed, bind_abstract_event_socket, recv_verified_event,
};
use crate::monitor::proc_utils::{
    get_ppid, get_tracer_pid, has_library_mapped, is_init_agent_enabled, is_zygote_idle,
    parse_wait_status, process_start_ticks, read_proc_status, resolve_module_dir,
    spawn_tracer_process, sweep_orphaned_stopped_targets,
};
use crate::monitor::ptrace_bus::{
    PtraceBus, block_sigchld_and_open_signalfd, drain_signalfd, seize_init_for_ptrace,
};
use crate::monitor::recovery::{
    MissedZygoteWatch, WatchAction, ZygoteRecovery, classify_bootstrap_zygotes,
};
use crate::monitor::status::{MonitorBackendKind, MonitorTracingState, StatusTracker};
use crate::utils::atomic_write_file;
use crate::zn_config::{self, ZnTargetRule};
use rustix::cmsg_space;
use rustix::event::epoll::{self, CreateFlags, EventData, EventFlags};
use rustix::fd::{AsFd, FromRawFd, OwnedFd};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags,
    SocketAddrUnix, SocketFlags, SocketType, bind, recvmsg, sendto, socket_with, sockopt,
};
use rustix::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, IoSliceMut, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const TOKEN_SIGNAL: u64 = 1;
const TOKEN_TIMER: u64 = 2;
const TOKEN_INIT_EVENT: u64 = 3;
const TOKEN_CTL_SOCK: u64 = 4;
const TOKEN_PIDFD_BASE: u64 = 1u64 << 32;

/// Budget for the init lifecycle bridge to finish arming before PID 1 is traced instead.
///
/// `post-fs-data` keeps init blocked until this monitor publishes its control socket, and
/// `zygote-start` runs right after that trigger, so a bridge that arms while init is still blocked
/// can still catch the zygote at its exec. The stage only waits 5s for the control socket and then
/// lets init continue: a bridge still resolving remote symbols at that point would arm *after*
/// zygote-start, lose the pre-exec event, and leave every Zygote on that boot uninjected
/// (`[Monitor: OK, NyaZygisk ...: NO]`, as reported on slower ROMs). 3s keeps the decision and
/// `seize_init_for_ptrace()` fallback comfortably inside `wait_for_monitor`'s 5s window, so a slow
/// bridge is replaced by the ptrace backend — i.e. the v2.6 behaviour — instead of arming too late.
const BOOTSTRAP_DEADLINE: Duration = Duration::from_secs(3);
const INIT_RECONFIG_DEADLINE: Duration = Duration::from_secs(5);
const SHUTDOWN_INIT_INJECTOR_TIMEOUT: Duration = Duration::from_millis(1500);
const TOKEN_PIDFD_MASK: u64 = 0xffff_ffff_0000_0000;

// Unified Linux UAPI `__NR_pidfd_open = 434` across aarch64, arm, x86_64, x86, and riscv64.
const SYS_PIDFD_OPEN: libc::c_long = 434;

const MAX_CTL_PAYLOAD_LEN: usize = 65536;
const CTL_HEADER_LEN: usize = 8;
const MAX_CTL_DATAGRAMS_PER_TICK: usize = 64;
const MAX_INIT_EVENTS_PER_TICK: usize = 64;

fn open_pidfd(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_open(pid, 0)` returns a new CLOEXEC fd (Linux 5.3+) or `-1` with errno.
    let fd = unsafe { libc::syscall(SYS_PIDFD_OPEN, pid as libc::pid_t, 0 as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Kernel returned a fresh valid non-negative file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

const fn pidfd_token(pid: i32) -> u64 {
    TOKEN_PIDFD_BASE | (pid as u32 as u64)
}

const fn token_to_pidfd_pid(token: u64) -> Option<i32> {
    if (token & TOKEN_PIDFD_MASK) == TOKEN_PIDFD_BASE {
        let pid = (token & 0xffff_ffff) as i32;
        if pid > 0 { Some(pid) } else { None }
    } else {
        None
    }
}

/// Entry point for `zygiskd [--workdir <dir>] monitor`.
/// Must run on the main thread with zero background threads spawned.
pub fn run_monitor(work_dir: &Path) -> i32 {
    println!("starting monitor mode...");
    log::info!("NyaZygisk {}", ZKSU_VERSION);

    // Fast non-destructive pre-check before touching `module.prop`, while `init_monitor.lock`
    // serializes concurrent monitor startups.
    if ctl::monitor_is_running(work_dir) {
        log::info!("another monitor already owns the control socket, exiting");
        return 0;
    }

    // Pin `$MODDIR` from `/proc/self/exe` before releasing any inherited working directory.
    let module_dir = resolve_module_dir();
    let _ = std::env::set_current_dir("/");

    let mut app = match AppMonitor::prepare(work_dir, &module_dir) {
        Ok(m) => m,
        Err(e) => {
            log::error!("failed to prepare monitor environment: {}", e);
            return 1;
        }
    };

    app.run();
    log::info!("exit");
    0
}

struct AppMonitor {
    work_dir: PathBuf,
    boot_salt: String,
    use_legacy_bridge: bool,
    epoll_fd: OwnedFd,
    signal_fd: OwnedFd,
    timer_fd: OwnedFd,
    init_event_fd: Option<OwnedFd>,
    ctl_sock_fd: Option<OwnedFd>,
    zygote_pidfds: BTreeMap<i32, OwnedFd>,
    pidfd_supported: bool,
    ctl_buf: Vec<u8>,
    ptrace_bus: PtraceBus,
    abi: ZygoteAbiManager,
    recovery: ZygoteRecovery,
    missed_watch: MissedZygoteWatch,
    allow_ptrace_recovery: bool,
    bootstrap_started: Option<Instant>,
    bootstrap_abort_sent: bool,
    injecting_sentinel_active: bool,
    init_reconfig_injector: Option<i32>,
    init_reconfig_started: Option<Instant>,
    init_reconfig_abort_sent: bool,
    resumed_orphan_zygote: bool,
    status_tracker: StatusTracker,
    zn_targets: Vec<ZnTargetRule>,
    last_targets_blob: String,
    targets_synced_once: bool,
    tracing_state: MonitorTracingState,
    backend: MonitorBackendKind,
    stop_reason: String,
    should_exit: bool,
    exit_teardown_done: bool,
    // Declared last so Rust drops `ownership_lock` after closing every socket and handler fd.
    _ownership_lock: OwnedFd,
}

impl Drop for AppMonitor {
    fn drop(&mut self) {
        // Close the abstract event receiver and pidfds before `_ownership_lock` is released.
        if let Some(ref ev_fd) = self.init_event_fd {
            let _ = epoll::delete(&self.epoll_fd, ev_fd);
        }
        self.init_event_fd = None;
        for (_, pfd) in std::mem::take(&mut self.zygote_pidfds) {
            let _ = epoll::delete(&self.epoll_fd, &pfd);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InjectingSentinelState {
    Absent,
    SameBoot,
    PreviousBootCrash,
}

fn classify_injecting_sentinel(
    sentinel_content: Option<&str>,
    current_boot_id: &str,
) -> InjectingSentinelState {
    let Some(raw) = sentinel_content else {
        return InjectingSentinelState::Absent;
    };
    let recorded = raw.trim();
    if !recorded.is_empty() && !current_boot_id.is_empty() && recorded == current_boot_id {
        InjectingSentinelState::SameBoot
    } else {
        InjectingSentinelState::PreviousBootCrash
    }
}

fn inspect_injecting_sentinel(
    work_dir: &Path,
    current_boot_id: &str,
) -> (InjectingSentinelState, String) {
    let sentinel_path = work_dir.join(INIT_INJECTING_SENTINEL);
    if fs::symlink_metadata(&sentinel_path).is_err() {
        return (InjectingSentinelState::Absent, String::new());
    }
    let raw = crate::utils::read_small_file_nofollow(&sentinel_path).unwrap_or_default();
    let state = classify_injecting_sentinel(Some(&raw), current_boot_id);
    (state, raw.trim().to_string())
}

fn acquire_monitor_lock(work_dir: &Path) -> io::Result<OwnedFd> {
    let lock_path = work_dir.join(MONITOR_LOCK_NAME);
    let fd = open(
        &lock_path,
        OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(io::Error::from)?;
    flock(&fd, FlockOperation::NonBlockingLockExclusive).map_err(io::Error::from)?;

    let mut file = fs::File::from(fd);
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    let pid = std::process::id() as i32;
    if let Some(start_ticks) = process_start_ticks(pid) {
        writeln!(file, "{pid} {start_ticks}")?;
        file.flush()?;
    } else {
        log::warn!("failed to read process start_ticks for monitor pid {pid}");
    }
    Ok(OwnedFd::from(file))
}

fn create_sweep_timer() -> io::Result<OwnedFd> {
    let tfd = timerfd_create(
        TimerfdClockId::Monotonic,
        TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
    )
    .map_err(io::Error::from)?;
    let period = Timespec {
        tv_sec: 0,
        tv_nsec: 200_000_000,
    };
    let spec = Itimerspec {
        it_interval: period,
        it_value: period,
    };
    timerfd_settime(&tfd, TimerfdTimerFlags::empty(), &spec).map_err(io::Error::from)?;
    Ok(tfd)
}

fn bind_control_socket(work_dir: &Path, boot_salt: &str) -> io::Result<OwnedFd> {
    let name = crate::utils::monitor_socket_name_with_salt(&work_dir.to_string_lossy(), boot_salt);
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes()).map_err(io::Error::from)?;
    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(io::Error::from)?;
    // Authenticate every control datagram via kernel SCM_CREDENTIALS (root uid == 0 only).
    sockopt::set_socket_passcred(&sock, true).map_err(io::Error::from)?;
    bind(&sock, &addr).map_err(io::Error::from)?;
    Ok(sock)
}

impl AppMonitor {
    fn prepare(work_dir: &Path, module_dir: &Path) -> io::Result<Self> {
        let ownership_lock = acquire_monitor_lock(work_dir)?;
        // Publish or reuse the per-boot socket salt under `init_monitor.lock` before
        // deriving any daemon, monitor, or init-bridge abstract socket names.
        let boot_salt = crate::utils::ensure_boot_salt(&work_dir.to_string_lossy());

        #[cfg(target_pointer_width = "64")]
        const IS_64BIT: bool = true;
        #[cfg(target_pointer_width = "32")]
        const IS_64BIT: bool = false;

        let mut status_tracker = StatusTracker::load(work_dir, module_dir, IS_64BIT)?;
        let abi = ZygoteAbiManager::new(module_dir, work_dir, &boot_salt, IS_64BIT);
        status_tracker.update(
            MonitorTracingState::Tracing,
            MonitorBackendKind::Bootstrapping,
            "",
            abi.status(),
        );

        let signal_fd = block_sigchld_and_open_signalfd()?;
        let epoll_fd = epoll::create(CreateFlags::CLOEXEC).map_err(io::Error::from)?;
        let timer_fd = create_sweep_timer()?;

        epoll::add(
            &epoll_fd,
            &signal_fd,
            EventData::new_u64(TOKEN_SIGNAL),
            EventFlags::IN,
        )
        .map_err(io::Error::from)?;
        epoll::add(
            &epoll_fd,
            &timer_fd,
            EventData::new_u64(TOKEN_TIMER),
            EventFlags::IN,
        )
        .map_err(io::Error::from)?;

        Ok(Self {
            work_dir: work_dir.to_path_buf(),
            boot_salt,
            use_legacy_bridge: false,
            epoll_fd,
            signal_fd,
            timer_fd,
            init_event_fd: None,
            ctl_sock_fd: None,
            zygote_pidfds: BTreeMap::new(),
            pidfd_supported: true,
            ctl_buf: vec![0u8; CTL_HEADER_LEN + MAX_CTL_PAYLOAD_LEN],
            ptrace_bus: PtraceBus::new(work_dir),
            abi,
            recovery: ZygoteRecovery::new(),
            missed_watch: MissedZygoteWatch::new(),
            allow_ptrace_recovery: false,
            bootstrap_started: None,
            bootstrap_abort_sent: false,
            injecting_sentinel_active: false,
            init_reconfig_injector: None,
            init_reconfig_started: None,
            init_reconfig_abort_sent: false,
            resumed_orphan_zygote: false,
            status_tracker,
            zn_targets: Vec::new(),
            last_targets_blob: String::new(),
            targets_synced_once: false,
            tracing_state: MonitorTracingState::Tracing,
            backend: MonitorBackendKind::Bootstrapping,
            stop_reason: String::new(),
            should_exit: false,
            exit_teardown_done: false,
            _ownership_lock: ownership_lock,
        })
    }

    fn sync_zygote_watchers(&mut self) {
        let stale: Vec<i32> = self
            .zygote_pidfds
            .keys()
            .copied()
            .filter(|pid| !self.abi.tracked_zygote_pids().contains(pid))
            .collect();
        for pid in stale {
            if let Some(pfd) = self.zygote_pidfds.remove(&pid) {
                let _ = epoll::delete(&self.epoll_fd, &pfd);
            }
        }

        if !self.pidfd_supported {
            return;
        }

        let to_watch: Vec<i32> = self
            .abi
            .tracked_zygote_pids()
            .iter()
            .copied()
            .filter(|pid| !self.zygote_pidfds.contains_key(pid))
            .collect();
        let mut already_dead = Vec::new();

        for pid in to_watch {
            match open_pidfd(pid) {
                Ok(pfd) => {
                    match epoll::add(
                        &self.epoll_fd,
                        &pfd,
                        EventData::new_u64(pidfd_token(pid)),
                        EventFlags::IN,
                    ) {
                        Ok(()) => {
                            self.zygote_pidfds.insert(pid, pfd);
                        }
                        Err(e) => {
                            log::warn!(
                                "register pidfd for zygote {} in epoll failed: {}",
                                pid,
                                io::Error::from(e)
                            );
                        }
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                    log::info!(
                        "pidfd_open unsupported by kernel (ENOSYS); using timer-based zygote liveness polling"
                    );
                    self.pidfd_supported = false;
                    break;
                }
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                    already_dead.push(pid);
                }
                Err(e) => {
                    log::warn!(
                        "pidfd_open({}) failed: {}; falling back to timer liveness polling",
                        pid,
                        e
                    );
                }
            }
        }

        for pid in already_dead {
            log::info!("tracked zygote pid {} already exited before pidfd attach", pid);
            let _ = self.abi.notify_reaped(pid);
        }
    }

    fn sync_status(&mut self) {
        self.sync_zygote_watchers();
        self.status_tracker.update(
            self.tracing_state,
            self.backend,
            &self.stop_reason,
            self.abi.status(),
        );
    }

    fn sync_zn_targets(&mut self) -> bool {
        let (rules, targets_blob) = zn_config::collect_init_targets_in(Path::new(PATH_MODULES_DIR));
        self.zn_targets = rules;
        let changed_since_first =
            self.targets_synced_once && (targets_blob != self.last_targets_blob);
        if !self.targets_synced_once || targets_blob != self.last_targets_blob {
            let targets_path = self.work_dir.join(INIT_TARGETS_FILE_NAME);
            if let Err(e) = atomic_write_file(&targets_path, targets_blob.as_bytes(), 0o644) {
                log::warn!("failed to write {}: {}", targets_path.display(), e);
            } else {
                self.last_targets_blob = targets_blob;
                self.targets_synced_once = true;
            }
        }
        changed_since_first
    }

    fn publish_ready(&mut self) -> bool {
        if self.ctl_sock_fd.is_some() {
            self.sync_status();
            return true;
        }
        let sock = match bind_control_socket(&self.work_dir, &self.boot_salt) {
            Ok(s) => s,
            Err(e) => {
                log::error!("bind control socket failed: {}", e);
                return false;
            }
        };
        if let Err(e) = epoll::add(
            &self.epoll_fd,
            &sock,
            EventData::new_u64(TOKEN_CTL_SOCK),
            EventFlags::IN,
        ) {
            log::error!(
                "register control socket in epoll failed: {}",
                io::Error::from(e)
            );
            return false;
        }
        self.ctl_sock_fd = Some(sock);
        self.sync_status();
        true
    }

    fn close_init_event_receiver(&mut self) {
        if let Some(ref fd) = self.init_event_fd {
            let _ = epoll::delete(&self.epoll_fd, fd);
        }
        self.init_event_fd = None;
    }

    fn mark_stopped_on_failure(&mut self, reason: &str) {
        self.tracing_state = MonitorTracingState::Stopped;
        if self.stop_reason.is_empty() {
            self.stop_reason = reason.to_string();
        }
        self.sync_status();
    }

    fn arm_injecting_sentinel(&mut self) {
        let boot_id = crate::utils::read_current_boot_id();
        let payload = format!("{boot_id}\n");
        let sentinel_path = self.work_dir.join(INIT_INJECTING_SENTINEL);
        if let Err(e) =
            crate::utils::atomic_write_secure_file(&sentinel_path, payload.as_bytes(), 0o600)
        {
            log::warn!(
                "failed to write init-agent bootloop sentinel {}: {}",
                sentinel_path.display(),
                e
            );
        } else {
            self.injecting_sentinel_active = true;
        }
    }

    fn clear_injecting_sentinel(&mut self, reason: &str) {
        if !self.injecting_sentinel_active {
            return;
        }
        self.injecting_sentinel_active = false;
        let sentinel_path = self.work_dir.join(INIT_INJECTING_SENTINEL);
        if let Err(e) = crate::utils::remove_file_if_exists_sync(&sentinel_path) {
            log::warn!(
                "failed to remove init-agent sentinel {} ({}): {}",
                sentinel_path.display(),
                reason,
                e
            );
        } else {
            log::info!("cleared init-agent bootloop sentinel ({})", reason);
        }
    }

    fn enter_ptrace_fallback(
        &mut self,
        reason: &str,
        attempted_agent: bool,
        allow_mapped_fallback: bool,
    ) -> bool {
        // Leaving `--init-agent` mode safely: clear any armed `.injecting` sentinel so a later
        // normal reboot will not mistake a ptrace-fallback session for an init crash.
        self.clear_injecting_sentinel("entered ptrace fallback");
        // Closing `init_event_fd` makes any resident `libsys_bridge.so` in PID 1 immediately hit
        // `ECONNREFUSED` on `sendto(MSG_DONTWAIT)` and act as a non-blocking pass-through, so we
        // can safely fall back to `PTRACE_SEIZE` on PID 1 instead of leaving NyaZygisk dead.
        self.close_init_event_receiver();
        if !allow_mapped_fallback && has_library_mapped(1, BRIDGE_LIB_NAME) {
            log::warn!(
                "init bridge remains mapped in PID 1 ({}); event receiver closed, proceeding with ptrace fallback",
                reason
            );
        }
        if !seize_init_for_ptrace() {
            log::error!("cannot enter init ptrace backend after: {}", reason);
            self.mark_stopped_on_failure(&format!("ptrace fallback failed ({reason})"));
            return false;
        }
        self.backend = MonitorBackendKind::Ptrace;
        if attempted_agent {
            log::warn!("init bridge fallback to ptrace: {}", reason);
        } else {
            log::info!("using init ptrace backend: {}", reason);
        }
        if !self.publish_ready() {
            self.mark_stopped_on_failure("control socket unavailable");
            return false;
        }
        // A Zygote that is already running when the ptrace backend takes over will never pass
        // through the fork/exec path, so without this it stays bare for the whole boot and the
        // status keeps reading `Monitor: tracing, NyaZygisk: NO`. Enable the bounded live-attach
        // recovery for it (or for any orphan Zygote resumed from SIGSTOP on startup) instead of
        // relying on the (Agent-only) missed-spawn watch.
        if self.resumed_orphan_zygote
            || (attempted_agent && !self.abi.recovery_candidates().is_empty())
        {
            self.schedule_fallback_recovery();
        }
        true
    }

    fn run(&mut self) {
        self.sync_zn_targets();
        self.resumed_orphan_zygote =
            sweep_orphaned_stopped_targets(self.abi.program_path, &self.zn_targets);

        #[cfg(target_pointer_width = "64")]
        let bridge_sub = "lib64";
        #[cfg(target_pointer_width = "32")]
        let bridge_sub = "lib";

        let bridge_path = self.work_dir.join(bridge_sub).join(BRIDGE_LIB_NAME);
        let bridge_mapped_in_init = has_library_mapped(1, BRIDGE_LIB_NAME);

        if !is_init_agent_enabled(&self.work_dir) && !bridge_mapped_in_init {
            if self.enter_ptrace_fallback("init_agent=0 in config.prop", false, false) {
                self.event_loop();
            }
            self.ensure_exit_status_recorded();
            return;
        }
        if !bridge_path.is_file() {
            if self.enter_ptrace_fallback("bridge library unavailable", false, false) {
                self.event_loop();
            }
            self.ensure_exit_status_recorded();
            return;
        }

        if !bridge_mapped_in_init {
            let current_boot_id = crate::utils::read_current_boot_id();
            let (sentinel_state, prev_boot_id) =
                inspect_injecting_sentinel(&self.work_dir, &current_boot_id);
            if sentinel_state == InjectingSentinelState::PreviousBootCrash {
                let recorded_display = if prev_boot_id.is_empty() {
                    "<empty>"
                } else {
                    prev_boot_id.as_str()
                };
                let current_display = if current_boot_id.is_empty() {
                    "<unknown>"
                } else {
                    current_boot_id.as_str()
                };
                let abort_msg = format!(
                    "previous init-agent PID 1 injection did not complete before reboot (recorded_boot_id={recorded_display}, current_boot_id={current_display}); falling back to ptrace\n"
                );
                let abort_path = self.work_dir.join(INIT_ABORT_MSG);
                if let Err(e) = crate::utils::atomic_write_secure_file(
                    &abort_path,
                    abort_msg.as_bytes(),
                    0o600,
                ) {
                    log::warn!("failed to write {}: {}", abort_path.display(), e);
                }
                let sentinel_path = self.work_dir.join(INIT_INJECTING_SENTINEL);
                if let Err(e) = crate::utils::remove_file_if_exists_sync(&sentinel_path) {
                    log::warn!("failed to remove stale {}: {}", sentinel_path.display(), e);
                }
                log::error!(
                    "detected stale {} from previous boot ({}); skipping --init-agent and falling back to ptrace",
                    INIT_INJECTING_SENTINEL,
                    recorded_display
                );
                if self.enter_ptrace_fallback(
                    "previous init-agent boot failure detected",
                    false,
                    false,
                ) {
                    self.event_loop();
                }
                self.ensure_exit_status_recorded();
                return;
            }
        }

        let work_dir_str = self.work_dir.to_string_lossy();
        let use_legacy_bridge = bridge_mapped_in_init
            && !crate::utils::has_current_boot_bridge_v2_marker(&self.work_dir);
        self.use_legacy_bridge = use_legacy_bridge;
        if use_legacy_bridge {
            log::info!(
                "resident pre-v2.7.1 init bridge detected in PID 1; binding legacy event socket until reboot"
            );
        }
        match bind_abstract_event_socket(&work_dir_str, &self.boot_salt, use_legacy_bridge) {
            Ok(ev_sock) => {
                if let Err(e) = epoll::add(
                    &self.epoll_fd,
                    &ev_sock,
                    EventData::new_u64(TOKEN_INIT_EVENT),
                    EventFlags::IN,
                ) {
                    log::error!("register init event socket: {}", io::Error::from(e));
                    if self.enter_ptrace_fallback("init event epoll registration failed", true, false)
                    {
                        self.event_loop();
                    }
                    self.ensure_exit_status_recorded();
                    return;
                }
                log::info!("init event receiver listening");
                self.init_event_fd = Some(ev_sock);
            }
            Err(e) => {
                log::error!("bind init event socket: {}", e);
                if self.enter_ptrace_fallback("init event receiver unavailable", true, false) {
                    self.event_loop();
                }
                self.ensure_exit_status_recorded();
                return;
            }
        }

        self.arm_injecting_sentinel();
        match spawn_tracer_process(
            self.abi.tracer_path(),
            &self.work_dir,
            1,
            Some("--init-agent"),
            false,
        ) {
            Ok(child_pid) => {
                self.bootstrap_started = Some(Instant::now());
                self.ptrace_bus.init_injector = Some(child_pid);
                self.event_loop();
            }
            Err(e) => {
                log::error!("spawn init lifecycle injector: {}", e);
                if self.enter_ptrace_fallback("spawn init injector failed", true, false) {
                    self.event_loop();
                }
            }
        }
        self.ensure_exit_status_recorded();
    }

    fn ensure_exit_status_recorded(&mut self) {
        self.perform_exit_teardown();
        if self.tracing_state == MonitorTracingState::Tracing {
            self.mark_stopped_on_failure("monitor exited unexpectedly");
        }
    }

    fn event_loop(&mut self) {
        let mut events = [MaybeUninit::<epoll::Event>::uninit(); 8];
        while !self.should_exit {
            let ready_tokens: Vec<u64> = match epoll::wait(&self.epoll_fd, &mut events, None) {
                Ok((init_slice, _)) => init_slice.iter().map(|ev| ev.data.u64()).collect(),
                Err(err) if err == rustix::io::Errno::INTR => continue,
                Err(err) => {
                    let io_err = io::Error::from(err);
                    log::error!("epoll_wait failed: {}", io_err);
                    self.mark_stopped_on_failure("epoll_wait error");
                    break;
                }
            };

            for token in ready_tokens {
                if self.should_exit {
                    break;
                }
                match token {
                    TOKEN_SIGNAL => self.on_signal_ready(),
                    TOKEN_TIMER => self.on_timer_ready(),
                    TOKEN_INIT_EVENT => self.drain_init_events(),
                    TOKEN_CTL_SOCK => self.drain_control_socket(),
                    other => {
                        if let Some(pid) = token_to_pidfd_pid(other) {
                            self.on_pidfd_ready(pid);
                        }
                    }
                }
            }
        }
    }

    fn on_pidfd_ready(&mut self, pid: i32) {
        if let Some(pfd) = self.zygote_pidfds.remove(&pid) {
            let _ = epoll::delete(&self.epoll_fd, &pfd);
        }
        self.on_zygote_exited(pid);
    }

    fn on_zygote_exited(&mut self, pid: i32) {
        let was_injected = self.abi.status().zygote_injected;
        if self.abi.notify_reaped(pid) {
            log::info!("tracked zygote pid {} exited", pid);
            if was_injected
                && !self.abi.status().zygote_injected
                && !self.abi.recovery_candidates().is_empty()
            {
                self.schedule_recovery();
            }
            self.sync_status();
        }
    }

    fn poll_unwatched_zygote_liveness(&mut self) {
        let unwatched: Vec<i32> = self
            .abi
            .tracked_zygote_pids()
            .iter()
            .copied()
            .filter(|pid| !self.zygote_pidfds.contains_key(pid))
            .collect();
        if unwatched.is_empty() {
            return;
        }
        let mut dead = Vec::new();
        for pid in unwatched {
            // SAFETY: `kill(pid, 0)` probes liveness without delivering any signal.
            let probe = unsafe { libc::kill(pid, 0) };
            if probe == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                dead.push(pid);
            }
        }
        for pid in dead {
            self.on_zygote_exited(pid);
        }
    }

    fn on_signal_ready(&mut self) {
        let sigs = match drain_signalfd(self.signal_fd.as_fd()) {
            Ok(s) => s,
            Err(e) => {
                log::error!("read signalfd: {}", e);
                return;
            }
        };
        if sigs.saw_sigchld {
            self.drain_waited_children();
        }
        if sigs.saw_term {
            log::info!("received termination signal (SIGTERM/SIGINT)");
            self.request_exit();
        }
    }

    fn drain_waited_children(&mut self) {
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: Single-threaded monitor central child/tracee reaper.
            let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::__WALL | libc::WNOHANG) };
            if pid > 0 {
                self.handle_waited_pid(pid, status);
            } else {
                if pid == -1 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.raw_os_error() != Some(libc::ECHILD)
                        && self.tracing_state != MonitorTracingState::Stopped
                    {
                        log::error!("waitpid(-1): {}", err);
                    }
                }
                break;
            }
        }
    }

    fn resume_if_stopped_untraced(
        target_pid: i32,
        injector_pid: i32,
        wait_status: Option<i32>,
        role: &str,
    ) {
        if target_pid <= 1 {
            return;
        }
        if let Some(status) = wait_status
            && libc::WIFEXITED(status)
            && libc::WEXITSTATUS(status) == TRACE_OK
        {
            return;
        }
        if let Some(st) = read_proc_status(target_pid)
            && st.tracer_pid == 0
            && st.state == 'T'
        {
            let detail = wait_status
                .map(parse_wait_status)
                .unwrap_or_else(|| "ECHILD".to_string());
            log::warn!(
                "{} injector {} exited abnormally ({}); resuming SIGSTOP-parked target {}",
                role,
                injector_pid,
                detail,
                target_pid
            );
            // SAFETY: `target_pid > 1` is untraced (`tracer_pid == 0`) and stopped (`state == 'T'`).
            unsafe {
                libc::kill(target_pid, libc::SIGCONT);
            }
        }
    }

    fn reap_finished_injectors(&mut self) {
        if let Some(reconfig_pid) = self.init_reconfig_injector {
            let mut status: libc::c_int = 0;
            let done = loop {
                // SAFETY: Non-blocking reap check on tracked PID 1 reconfigure child.
                let r = unsafe {
                    libc::waitpid(reconfig_pid, &raw mut status, libc::WNOHANG | libc::__WALL)
                };
                if r == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break r;
            };
            if done == reconfig_pid {
                self.handle_waited_pid(reconfig_pid, status);
            } else if done == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
            {
                self.init_reconfig_injector = None;
                self.init_reconfig_started = None;
                self.init_reconfig_abort_sent = false;
            }
        }

        let tracked_zygote: Vec<i32> = self.ptrace_bus.zygote_injectors.keys().copied().collect();
        for injector in tracked_zygote {
            let mut status: libc::c_int = 0;
            let done = loop {
                // SAFETY: Non-blocking reap check on known injector child.
                let r = unsafe {
                    libc::waitpid(injector, &raw mut status, libc::WNOHANG | libc::__WALL)
                };
                if r == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break r;
            };
            if done == injector {
                self.handle_waited_pid(injector, status);
            } else if done == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
                && let Some(target_pid) = self.ptrace_bus.zygote_injectors.remove(&injector)
            {
                Self::resume_if_stopped_untraced(target_pid, injector, None, "zygote");
                self.abi.finish_injection(target_pid, 1 << 8);
                if !self.abi.status().zygote_injected {
                    self.schedule_recovery();
                }
                self.sync_status();
            }
        }

        let tracked_aux: Vec<i32> = self.ptrace_bus.aux_injectors.keys().copied().collect();
        for injector in tracked_aux {
            let mut status: libc::c_int = 0;
            let done = loop {
                // SAFETY: Non-blocking reap check on tracked aux injector child.
                let r = unsafe {
                    libc::waitpid(injector, &raw mut status, libc::WNOHANG | libc::__WALL)
                };
                if r == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break r;
            };
            if done == injector {
                self.handle_waited_pid(injector, status);
            } else if done == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
                && let Some(Some(target_pid)) = self.ptrace_bus.aux_injectors.remove(&injector)
            {
                Self::resume_if_stopped_untraced(target_pid, injector, None, "aux");
            }
        }
    }

    fn handle_waited_pid(&mut self, pid: i32, status: i32) {
        // Role 1: Bootstrap, PID 1 reconfigure, and Zygote/Aux injector children.
        if self.ptrace_bus.init_injector == Some(pid) {
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                self.ptrace_bus.init_injector = None;
                self.finish_bootstrap(status);
            }
            return;
        }
        if self.init_reconfig_injector == Some(pid) {
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                self.init_reconfig_injector = None;
                self.init_reconfig_started = None;
                self.init_reconfig_abort_sent = false;
                log::info!(
                    "init bridge reconfigure injector {} finished ({})",
                    pid,
                    parse_wait_status(status)
                );
            }
            return;
        }
        if self.ptrace_bus.zygote_injectors.contains_key(&pid) {
            if (libc::WIFEXITED(status) || libc::WIFSIGNALED(status))
                && let Some(target_pid) = self.ptrace_bus.zygote_injectors.remove(&pid)
            {
                Self::resume_if_stopped_untraced(target_pid, pid, Some(status), "zygote");
                self.abi.finish_injection(target_pid, status);
                if !self.abi.status().zygote_injected {
                    self.schedule_recovery();
                }
                self.sync_status();
            }
            return;
        }
        if self.ptrace_bus.aux_injectors.contains_key(&pid) {
            if (libc::WIFEXITED(status) || libc::WIFSIGNALED(status))
                && let Some(target_opt) = self.ptrace_bus.aux_injectors.remove(&pid)
                && let Some(target_pid) = target_opt
            {
                Self::resume_if_stopped_untraced(target_pid, pid, Some(status), "aux");
            }
            return;
        }

        // Role 2: Process factories (PID 1 in Ptrace mode, or stub_zygote).
        if (pid == 1 && self.backend == MonitorBackendKind::Ptrace)
            || self.ptrace_bus.stub_processes.contains(&pid)
        {
            if self
                .ptrace_bus
                .handle_parent_event(pid, status, self.tracing_state)
            {
                self.notify_init_detached();
            }
            return;
        }

        // Role 3: ABI `zygiskd` daemon exit.
        if self.abi.handle_daemon_exit_if_match(pid, status) {
            self.sync_status();
            return;
        }

        // Role 4 & 5: Traced pre-exec candidates and newly discovered forked children.
        if self.ptrace_bus.candidates.contains(&pid) {
            let effects = self.ptrace_bus.handle_traced_process(
                pid,
                status,
                self.tracing_state,
                &mut self.abi,
                &self.zn_targets,
            );
            if let Some(zpid) = effects.intercepted_zygote {
                self.missed_watch.record_reported_zygote(zpid);
            }
            if let Some(reason) = effects.request_stop {
                self.request_stop(reason);
            }
            if effects.schedule_recovery {
                self.schedule_recovery();
            }
            if effects.status_changed {
                self.sync_status();
            }
        } else if libc::WIFSTOPPED(status) {
            self.ptrace_bus
                .handle_new_process(pid, status, self.tracing_state);
        } else {
            log::trace!(
                "ignoring terminal event for untracked process {} ({})",
                pid,
                parse_wait_status(status)
            );
        }
    }

    fn finish_bootstrap(&mut self, status: i32) {
        self.bootstrap_abort_sent = false;
        let elapsed_ms = self
            .bootstrap_started
            .take()
            .map_or(0, |t| t.elapsed().as_millis());
        let exited_ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == TRACE_OK;
        if !exited_ok {
            let rollback_failed =
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == TRACE_ROLLBACK_FAILED;
            if rollback_failed {
                log::error!(
                    "init bridge bootstrap reported TRACE_ROLLBACK_FAILED ({}ms); refusing further --init-agent retries and falling back to ptrace",
                    elapsed_ms
                );
            }
            let allow_mapped_fallback = rollback_failed
                || (libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == TRACE_MAPPED_ONLY);
            let reason = format!("bootstrap {} ({}ms)", parse_wait_status(status), elapsed_ms);
            if !self.enter_ptrace_fallback(&reason, true, allow_mapped_fallback) {
                self.should_exit = true;
            }
            return;
        }
        if get_tracer_pid(1) > 0 {
            log::error!("bootstrap exited but PID 1 is still traced; refusing readiness");
            self.mark_stopped_on_failure("PID 1 remained traced after bootstrap");
            self.should_exit = true;
            return;
        }
        self.backend = MonitorBackendKind::Agent;
        if !self.use_legacy_bridge
            && let Err(e) = crate::utils::write_bridge_v2_marker(&self.work_dir)
        {
            log::warn!("failed to write {}: {}", BRIDGE_V2_MARKER_NAME, e);
        }
        if !self.publish_ready() {
            self.clear_injecting_sentinel("bootstrap succeeded; control socket unavailable");
            self.mark_stopped_on_failure("control socket unavailable");
            self.should_exit = true;
            return;
        }
        let existing_zygotes = self.abi.live_zygote_pids();
        if !existing_zygotes.is_empty() {
            // On late-load/hotinstall where Zygote is already running, PID 1 may never emit a
            // BeforeExec event before the next normal reboot, so clear the sentinel once PID 1
            // bootstrap has cleanly completed. Cold boot keeps it armed until the first event.
            self.clear_injecting_sentinel("bootstrap succeeded with existing zygote");
        }
        let (preexisting_zygotes, spawned_during_bootstrap) = classify_bootstrap_zygotes(
            &existing_zygotes,
            process_start_ticks(std::process::id() as i32),
            process_start_ticks,
        );
        log::info!(
            "init lifecycle bridge installed and PID 1 detached in {}ms (pre-existing zygotes={:?}, spawned-during-bootstrap={:?}, resumed_orphan={})",
            elapsed_ms,
            preexisting_zygotes,
            spawned_during_bootstrap,
            self.resumed_orphan_zygote
        );
        if !spawned_during_bootstrap.is_empty() {
            log::warn!(
                "zygote {:?} spawned while init bridge was arming; attempting bounded live-attach recovery while keeping init bridge active for subsequent spawns",
                spawned_during_bootstrap
            );
        }
        let need_initial_recovery = !existing_zygotes.is_empty()
            || self.resumed_orphan_zygote
            || self.abi.has_pending_injections();
        self.missed_watch
            .record_bootstrap_existing(existing_zygotes);
        if need_initial_recovery {
            self.schedule_recovery();
        }
    }

    fn schedule_recovery(&mut self) {
        if self.backend == MonitorBackendKind::Agent
            && self.tracing_state == MonitorTracingState::Tracing
            && self.recovery.schedule(Instant::now())
        {
            self.missed_watch.reset_observation();
            log::info!("watching for a missed zygote in a bounded recovery window");
        }
    }

    /// Requests a cooperative abort if `init_injector` exceeds `BOOTSTRAP_DEADLINE`.
    ///
    /// Sends `SIGTERM` rather than `SIGKILL` so `ptracer` never dies while mutating PID 1's
    /// registers, stack, or signal mask: if `ptracer` has not started remote mutation yet it
    /// detaches cleanly and exits so `finish_bootstrap()` falls back to `ptrace`; if remote
    /// mutation is already underway it finishes restoring PID 1 cleanly and completes.
    fn enforce_bootstrap_deadline(&mut self) {
        if self.backend != MonitorBackendKind::Bootstrapping || self.bootstrap_abort_sent {
            return;
        }
        let Some(started) = self.bootstrap_started else {
            return;
        };
        if started.elapsed() < BOOTSTRAP_DEADLINE {
            return;
        }
        let Some(injector) = self.ptrace_bus.init_injector else {
            return;
        };
        self.bootstrap_abort_sent = true;
        log::warn!(
            "init bridge bootstrap exceeded {}ms; requesting cooperative SIGTERM abort of injector {}",
            BOOTSTRAP_DEADLINE.as_millis(),
            injector
        );
        // SAFETY: `injector` is the tracked child created by `spawn_tracer_process` and not yet reaped.
        unsafe {
            libc::kill(injector, libc::SIGTERM);
        }
    }

    /// Requests a cooperative `SIGTERM` abort if a PID 1 reconfigure injector exceeds
    /// `INIT_RECONFIG_DEADLINE` so `request_rearm()` and `sweep_missed_zygote_watch()` cannot stay
    /// permanently blocked.
    fn enforce_init_reconfig_deadline(&mut self) {
        if self.init_reconfig_abort_sent {
            return;
        }
        let (Some(injector), Some(started)) =
            (self.init_reconfig_injector, self.init_reconfig_started)
        else {
            return;
        };
        if started.elapsed() < INIT_RECONFIG_DEADLINE {
            return;
        }
        self.init_reconfig_abort_sent = true;
        log::warn!(
            "init bridge reconfigure injector {} exceeded {}ms; requesting cooperative SIGTERM abort",
            injector,
            INIT_RECONFIG_DEADLINE.as_millis()
        );
        // SAFETY: `injector` is the tracked child created by `spawn_tracer_process` and not yet reaped.
        unsafe {
            libc::kill(injector, libc::SIGTERM);
        }
    }

    fn schedule_fallback_recovery(&mut self) {
        if self.backend == MonitorBackendKind::Ptrace
            && self.tracing_state == MonitorTracingState::Tracing
        {
            self.allow_ptrace_recovery = true;
            if self.recovery.schedule(Instant::now()) {
                self.missed_watch.reset_observation();
                log::info!(
                    "watching for missed zygote in a bounded recovery window after bridge fallback"
                );
            }
        }
    }

    fn on_timer_ready(&mut self) {
        let mut buf = [0u8; 8];
        while rustix::io::read(&self.timer_fd, &mut buf).is_ok() {}
        self.enforce_bootstrap_deadline();
        self.enforce_init_reconfig_deadline();
        let now = Instant::now();
        self.ptrace_bus.sweep_candidates(now);
        self.poll_unwatched_zygote_liveness();
        self.abi.check_system_server_stability(now);
        self.sweep_recovery();
        self.sweep_missed_zygote_watch();
    }

    fn sweep_missed_zygote_watch(&mut self) {
        if self.backend != MonitorBackendKind::Agent
            || self.tracing_state != MonitorTracingState::Tracing
        {
            return;
        }
        let now = Instant::now();
        if self.recovery.active(now)
            || self.abi.has_pending_injections()
            || !self.missed_watch.should_poll(now)
        {
            return;
        }
        self.reap_finished_injectors();
        if self.abi.has_pending_injections() || self.init_reconfig_injector.is_some() {
            return;
        }
        let live_zygotes = self.abi.live_zygote_pids();
        self.missed_watch.prune_dead(&live_zygotes);
        let bare_pids: BTreeSet<i32> = self.abi.recovery_candidates().into_iter().collect();
        match self.missed_watch.poll(now, bare_pids) {
            WatchAction::None => {}
            WatchAction::ScheduleRecovery { pids } => {
                log::warn!(
                    "known bare zygote {:?} still uninjected in agent mode; opening recovery window",
                    pids
                );
                self.schedule_recovery();
            }
            WatchAction::GiveUp { pids } => {
                log::error!(
                    "bare zygote {:?} recovery retries exhausted in agent mode; keeping init bridge active (set init_agent=0 if bridge mode is incompatible)",
                    pids
                );
            }
            WatchAction::FallbackToPtrace { pids } => {
                log::warn!(
                    "init bridge missed live zygote spawn {:?} (never reported by bridge); falling back to ptrace",
                    pids
                );
                self.recovery.cancel();
                self.allow_ptrace_recovery = false;
                if self.enter_ptrace_fallback("init bridge missed live zygote", true, true) {
                    self.schedule_fallback_recovery();
                } else {
                    self.should_exit = true;
                }
            }
        }
    }

    fn run_rearm(&mut self, recovery_only: bool) -> (RearmResult, bool) {
        let mut temp_aux = BTreeSet::new();
        let init_ev_fd_raw = self
            .init_event_fd
            .as_ref()
            .map(rustix::fd::AsRawFd::as_raw_fd);
        let sig_fd_raw = rustix::fd::AsRawFd::as_raw_fd(&self.signal_fd);
        let backend = self.backend;
        let tracing_state = self.tracing_state;
        let init_reconfig_injector = self.init_reconfig_injector;
        let ptrace_bus = &mut self.ptrace_bus;
        let zn_targets = &self.zn_targets;

        let mut reaped_during_wait = Vec::new();
        let mut deferred_waits: Vec<(i32, i32)> = Vec::new();
        let mut intercepted_zygotes: Vec<i32> = Vec::new();
        let mut deferred_stop: Option<&'static str> = None;
        let mut deferred_schedule_recovery = false;
        let mut init_detached = false;
        let mut saw_verified_init_event = false;
        let mut saw_sigchld = false;
        let mut saw_term = false;

        let result = {
            let mut poll_step = |abi: &mut ZygoteAbiManager,
                                 waiting_child: Option<i32>|
             -> PollStepOutcome {
                let mut outcome = PollStepOutcome::default();
                // SAFETY: `sig_fd_raw` belongs to `self.signal_fd`, which lives across `rearm`.
                let sig_borrowed = unsafe { rustix::fd::BorrowedFd::borrow_raw(sig_fd_raw) };
                if let Ok(sigs) = drain_signalfd(sig_borrowed) {
                    if sigs.saw_sigchld {
                        saw_sigchld = true;
                    }
                    if sigs.saw_term {
                        saw_term = true;
                    }
                }
                if let Some(raw_fd) = init_ev_fd_raw {
                    // SAFETY: `raw_fd` belongs to `self.init_event_fd`, which lives across `rearm`.
                    let borrowed = unsafe { rustix::fd::BorrowedFd::borrow_raw(raw_fd) };
                    for _ in 0..MAX_INIT_EVENTS_PER_TICK {
                        match recv_verified_event(borrowed, get_ppid) {
                            Ok(RecvPoll::Empty) | Err(_) => break,
                            Ok(RecvPoll::Ignored) => continue,
                            Ok(RecvPoll::Event(VerifiedInitEvent::BeforeExec {
                                pid,
                                path,
                                peer,
                            })) => {
                                saw_verified_init_event = true;
                                if tracing_state == MonitorTracingState::Tracing {
                                    let attached = ptrace_bus.adopt_exec_child(pid, tracing_state);
                                    log::info!(
                                        "init bridge reported pre-exec pid {} ({}), attach={}",
                                        pid,
                                        path,
                                        attached
                                    );
                                }
                                if let Some(ref p) = peer {
                                    ack_proceed(borrowed, p);
                                }
                            }
                            Ok(RecvPoll::Event(VerifiedInitEvent::ChildReaped { pid, .. })) => {
                                saw_verified_init_event = true;
                                reaped_during_wait.push(pid);
                            }
                        }
                    }
                }

                // Service waitpid(-1) during synchronous rearm waits so PID 1 (Ptrace mode),
                // stub_zygote parents, and adopted BeforeExec candidates never stall.
                loop {
                    let mut status: libc::c_int = 0;
                    // SAFETY: Single-threaded monitor non-blocking waitpid drain.
                    let pid =
                        unsafe { libc::waitpid(-1, &raw mut status, libc::__WALL | libc::WNOHANG) };
                    if pid > 0 {
                        if waiting_child == Some(pid) {
                            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                                outcome.waited_child_status = Some(status);
                            }
                            continue;
                        }
                        if (pid == 1 && backend == MonitorBackendKind::Ptrace)
                            || ptrace_bus.stub_processes.contains(&pid)
                        {
                            if ptrace_bus.handle_parent_event(pid, status, tracing_state) {
                                init_detached = true;
                            }
                            continue;
                        }
                        if ptrace_bus.candidates.contains(&pid) {
                            let eff = ptrace_bus.handle_traced_process(
                                pid,
                                status,
                                tracing_state,
                                abi,
                                zn_targets,
                            );
                            if let Some(zpid) = eff.intercepted_zygote {
                                intercepted_zygotes.push(zpid);
                            }
                            if let Some(reason) = eff.request_stop {
                                deferred_stop.get_or_insert(reason);
                            }
                            if eff.schedule_recovery {
                                deferred_schedule_recovery = true;
                            }
                            continue;
                        }
                        let is_managed_child = ptrace_bus.init_injector == Some(pid)
                            || init_reconfig_injector == Some(pid)
                            || ptrace_bus.zygote_injectors.contains_key(&pid)
                            || ptrace_bus.aux_injectors.contains_key(&pid)
                            || (abi.status().supported && pid == abi.status().daemon_pid);
                        if is_managed_child {
                            deferred_waits.push((pid, status));
                            continue;
                        }
                        if libc::WIFSTOPPED(status) {
                            ptrace_bus.handle_new_process(pid, status, tracing_state);
                        } else {
                            deferred_waits.push((pid, status));
                        }
                    } else {
                        if pid == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                        {
                            continue;
                        }
                        break;
                    }
                }

                ptrace_bus.sweep_candidates(Instant::now());
                outcome.abort_wait = saw_term;
                outcome
            };
            self.abi.rearm(recovery_only, &mut temp_aux, &mut poll_step)
        };

        if saw_verified_init_event {
            self.clear_injecting_sentinel("verified init_bridge event received");
        }
        let timed_out_zygote_injector = self.track_timed_out_rearm_injectors(temp_aux);
        for zpid in intercepted_zygotes {
            self.missed_watch.record_reported_zygote(zpid);
        }
        for reaped_pid in reaped_during_wait {
            let _ = self.abi.notify_reaped(reaped_pid);
        }
        if init_detached {
            self.notify_init_detached();
        }
        for (pid, status) in deferred_waits {
            self.handle_waited_pid(pid, status);
        }
        if saw_sigchld {
            self.drain_waited_children();
        }
        if let Some(reason) = deferred_stop {
            self.request_stop(reason);
        }
        if deferred_schedule_recovery {
            self.schedule_recovery();
        }
        if saw_term {
            log::info!("received termination signal (SIGTERM/SIGINT) during rearm");
            self.request_exit();
        }
        (result, timed_out_zygote_injector)
    }

    fn sweep_recovery(&mut self) {
        let recovery_allowed = self.backend == MonitorBackendKind::Agent
            || (self.backend == MonitorBackendKind::Ptrace && self.allow_ptrace_recovery);
        if !recovery_allowed || self.tracing_state != MonitorTracingState::Tracing {
            self.recovery.cancel();
            self.allow_ptrace_recovery = false;
            return;
        }
        let now = Instant::now();
        if !self.recovery.active(now) {
            self.allow_ptrace_recovery = false;
            return;
        }
        self.reap_finished_injectors();
        let candidates = self.abi.recovery_candidates();
        if candidates.is_empty() {
            if !self.abi.has_pending_injections() {
                self.recovery.cancel();
                self.allow_ptrace_recovery = false;
            }
            return;
        }
        let mut idle = BTreeSet::new();
        for pid in candidates {
            if is_zygote_idle(pid) {
                idle.insert(pid);
            }
        }
        let Some(attempt) = self.recovery.observe(now, idle) else {
            return;
        };

        log::info!("bare idle zygote observed twice; attempting recovery attach");
        let (result, _) = self.run_rearm(true);
        if self.should_exit {
            return;
        }

        self.sync_status();
        self.reap_finished_injectors();
        let still_pending =
            !self.abi.recovery_candidates().is_empty() || self.abi.has_pending_injections();
        let now_after = Instant::now();
        self.recovery
            .complete(attempt, result, still_pending, now_after);
        if !self.recovery.active(now_after) {
            self.allow_ptrace_recovery = false;
        }
    }

    fn track_timed_out_rearm_injectors(&mut self, timed_out: BTreeSet<i32>) -> bool {
        if timed_out.is_empty() {
            return false;
        }
        let live_zygotes = self.abi.live_zygote_pids();
        let mut tracked_zygote_injector = false;
        for child_pid in timed_out {
            if let Some(&target_zpid) = live_zygotes
                .iter()
                .find(|&&zpid| get_tracer_pid(zpid) == child_pid)
            {
                log::warn!(
                    "rearm: keeping timed-out zygote injector {} (target pid {}) tracked in zygote_injectors",
                    child_pid,
                    target_zpid
                );
                self.ptrace_bus
                    .zygote_injectors
                    .insert(child_pid, target_zpid);
                self.abi.begin_injection(target_zpid);
                tracked_zygote_injector = true;
            } else {
                self.ptrace_bus.aux_injectors.insert(child_pid, None);
            }
        }
        tracked_zygote_injector
    }

    fn drain_init_events(&mut self) {
        for _ in 0..MAX_INIT_EVENTS_PER_TICK {
            let Some(ref ev_sock) = self.init_event_fd else {
                break;
            };
            let polled = recv_verified_event(ev_sock.as_fd(), get_ppid);
            match polled {
                Ok(RecvPoll::Empty) => break,
                Ok(RecvPoll::Ignored) => continue,
                Ok(RecvPoll::Event(VerifiedInitEvent::BeforeExec { pid, path, peer })) => {
                    self.clear_injecting_sentinel("verified init_bridge event received");
                    if self.tracing_state == MonitorTracingState::Tracing {
                        let attached = self.ptrace_bus.adopt_exec_child(pid, self.tracing_state);
                        log::info!(
                            "init bridge reported pre-exec pid {} ({}), attach={}",
                            pid,
                            path,
                            attached
                        );
                    }
                    if let (Some(sock), Some(peer_addr)) = (&self.init_event_fd, &peer) {
                        ack_proceed(sock, peer_addr);
                    }
                }
                Ok(RecvPoll::Event(VerifiedInitEvent::ChildReaped { pid, status })) => {
                    self.clear_injecting_sentinel("verified init_bridge event received");
                    self.on_zygote_exited(pid);
                    log::trace!("init bridge reaped pid {} status {}", pid, status);
                }
                Err(e) => {
                    log::error!("receive init event: {}", e);
                    break;
                }
            }
        }
    }

    fn drain_and_close_init_event_receiver(&mut self) {
        if let Some(ref ev_sock) = self.init_event_fd {
            for _ in 0..MAX_INIT_EVENTS_PER_TICK {
                match recv_verified_event(ev_sock.as_fd(), get_ppid) {
                    Ok(RecvPoll::Empty) | Err(_) => break,
                    Ok(RecvPoll::Ignored) => continue,
                    Ok(RecvPoll::Event(VerifiedInitEvent::BeforeExec { peer, .. })) => {
                        if let Some(ref peer_addr) = peer {
                            ack_proceed(ev_sock, peer_addr);
                        }
                    }
                    Ok(RecvPoll::Event(VerifiedInitEvent::ChildReaped { .. })) => {}
                }
            }
        }
        self.close_init_event_receiver();
    }

    fn shutdown_init_injectors(&mut self) {
        let mut active = Vec::new();
        if let Some(pid) = self.ptrace_bus.init_injector {
            active.push(("init_injector", pid));
        }
        if let Some(pid) = self.init_reconfig_injector {
            active.push(("init_reconfig_injector", pid));
        }
        if active.is_empty() {
            return;
        }
        for &(label, pid) in &active {
            log::info!(
                "requesting cooperative SIGTERM stop for {} (pid {}) before monitor exit",
                label,
                pid
            );
            // SAFETY: `pid` is a tracked child injector not yet reaped.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + SHUTDOWN_INIT_INJECTOR_TIMEOUT;
        while !active.is_empty() && Instant::now() < deadline {
            let mut still_running = Vec::new();
            for (label, pid) in active {
                let mut status: libc::c_int = 0;
                let done = loop {
                    // SAFETY: Non-blocking reap check on tracked init injector child.
                    let rc = unsafe {
                        libc::waitpid(pid, &raw mut status, libc::WNOHANG | libc::__WALL)
                    };
                    if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break rc;
                };
                if done == pid {
                    if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                        log::info!(
                            "{} (pid {}) exited during monitor shutdown ({})",
                            label,
                            pid,
                            parse_wait_status(status)
                        );
                        if self.ptrace_bus.init_injector == Some(pid) {
                            self.ptrace_bus.init_injector = None;
                            self.bootstrap_started = None;
                            self.bootstrap_abort_sent = false;
                        }
                        if self.init_reconfig_injector == Some(pid) {
                            self.init_reconfig_injector = None;
                            self.init_reconfig_started = None;
                            self.init_reconfig_abort_sent = false;
                        }
                        continue;
                    }
                    still_running.push((label, pid));
                } else if done == -1
                    && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
                {
                    if self.ptrace_bus.init_injector == Some(pid) {
                        self.ptrace_bus.init_injector = None;
                        self.bootstrap_started = None;
                        self.bootstrap_abort_sent = false;
                    }
                    if self.init_reconfig_injector == Some(pid) {
                        self.init_reconfig_injector = None;
                        self.init_reconfig_started = None;
                        self.init_reconfig_abort_sent = false;
                    }
                } else {
                    still_running.push((label, pid));
                }
            }
            active = still_running;
            if !active.is_empty() {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        for (label, pid) in active {
            log::warn!(
                "{} (pid {}) did not exit within {}ms shutdown budget; leaving alive to restore PID 1",
                label,
                pid,
                SHUTDOWN_INIT_INJECTOR_TIMEOUT.as_millis()
            );
        }
    }

    fn perform_exit_teardown(&mut self) {
        if self.exit_teardown_done {
            return;
        }
        self.exit_teardown_done = true;
        self.drain_and_close_init_event_receiver();
        self.shutdown_init_injectors();
        if self.backend != MonitorBackendKind::Bootstrapping
            || (self.ptrace_bus.init_injector.is_none() && get_tracer_pid(1) <= 0)
        {
            self.clear_injecting_sentinel("clean monitor exit");
        }
        self.ptrace_bus
            .detach_all_on_exit(self.backend == MonitorBackendKind::Ptrace);
        self.abi.terminate_daemon_on_exit();
    }

    fn request_start(&mut self) {
        if self.tracing_state == MonitorTracingState::Stopping {
            self.tracing_state = MonitorTracingState::Tracing;
            self.stop_reason.clear();
        } else if self.tracing_state == MonitorTracingState::Stopped {
            if self.backend == MonitorBackendKind::Ptrace && !seize_init_for_ptrace() {
                log::error!("seize init failed on start");
                return;
            }
            log::info!("start monitoring init");
            self.tracing_state = MonitorTracingState::Tracing;
            self.stop_reason.clear();
        }
        self.sync_status();
    }

    fn request_stop(&mut self, reason: &str) {
        self.recovery.cancel();
        self.allow_ptrace_recovery = false;
        if self.tracing_state == MonitorTracingState::Tracing {
            log::info!("stop tracing requested ({})", reason);
            self.tracing_state = MonitorTracingState::Stopping;
            self.stop_reason = reason.to_string();
            if self.backend == MonitorBackendKind::Ptrace {
                self.ptrace_bus.interrupt_all();
            } else {
                self.ptrace_bus.interrupt_candidates_and_stubs();
                self.tracing_state = MonitorTracingState::Stopped;
            }
            self.sync_status();
        }
    }

    fn request_exit(&mut self) {
        log::info!("prepare for exit ...");
        self.recovery.cancel();
        self.allow_ptrace_recovery = false;
        self.perform_exit_teardown();
        // Remove a stale file socket left by pre-abstract releases.
        let _ = fs::remove_file(self.work_dir.join(MONITOR_SOCKET_NAME));
        self.tracing_state = MonitorTracingState::Exiting;
        self.stop_reason = "user requested".to_string();
        self.sync_status();
        self.should_exit = true;
    }

    fn request_rearm(&mut self) -> RearmResult {
        log::info!("rearm requested");

        self.reap_finished_injectors();
        if let Some(reconfig_pid) = self.init_reconfig_injector {
            log::info!(
                "rearm deferred while PID 1 reconfigure injector {} is still running",
                reconfig_pid
            );
            return RearmResult::Deferred;
        }

        let targets_changed = self.sync_zn_targets();
        if targets_changed
            && self.backend == MonitorBackendKind::Agent
            && self.ptrace_bus.init_injector.is_none()
            && self.init_reconfig_injector.is_none()
            && get_tracer_pid(1) <= 0
            && has_library_mapped(1, BRIDGE_LIB_NAME)
            && let Ok(child_pid) = spawn_tracer_process(
                self.abi.tracer_path(),
                &self.work_dir,
                1,
                Some("--init-agent"),
                true,
            )
        {
            self.init_reconfig_injector = Some(child_pid);
            self.init_reconfig_started = Some(Instant::now());
            self.init_reconfig_abort_sent = false;
        }

        if self.tracing_state != MonitorTracingState::Tracing {
            self.request_start();
        }

        let (result, timed_out_zygote_injector) = self.run_rearm(false);
        if self.should_exit {
            return result;
        }

        if result == RearmResult::Failed {
            if timed_out_zygote_injector {
                log::warn!(
                    "rearm: zygote injector still in flight after attach timeout; keeping monitor active"
                );
                self.sync_status();
                return RearmResult::Injecting;
            }
            self.request_stop("rearm failed");
            return result;
        }

        if result == RearmResult::Deferred {
            if self.backend == MonitorBackendKind::Agent {
                self.schedule_recovery();
            } else if self.backend == MonitorBackendKind::Ptrace {
                self.schedule_fallback_recovery();
            }
        }

        self.sync_status();
        result
    }

    fn notify_init_detached(&mut self) {
        self.tracing_state = MonitorTracingState::Stopped;
        log::info!("stop tracing init");
        self.sync_status();
    }

    fn drain_control_socket(&mut self) {
        let mut cmsg_buf = [MaybeUninit::uninit(); cmsg_space!(ScmCredentials(1))];
        for _ in 0..MAX_CTL_DATAGRAMS_PER_TICK {
            let recv_outcome = {
                let Some(ref sock) = self.ctl_sock_fd else {
                    break;
                };
                let mut iov = [IoSliceMut::new(&mut self.ctl_buf)];
                let mut anc = RecvAncillaryBuffer::new(&mut cmsg_buf);
                match recvmsg(
                    sock,
                    &mut iov,
                    &mut anc,
                    RecvFlags::DONTWAIT | RecvFlags::TRUNC | RecvFlags::CMSG_CLOEXEC,
                ) {
                    Ok(m) => {
                        let mut cred_opt = None;
                        for item in anc.drain() {
                            match item {
                                RecvAncillaryMessage::ScmCredentials(cred) => {
                                    cred_opt = Some(cred);
                                }
                                RecvAncillaryMessage::ScmRights(fds) => {
                                    for _fd in fds {}
                                }
                                _ => {}
                            }
                        }
                        Ok((m, cred_opt))
                    }
                    Err(err) => Err(err),
                }
            };

            let (msg, cred_opt) = match recv_outcome {
                Ok(pair) => pair,
                Err(err) if err == rustix::io::Errno::INTR => continue,
                Err(err) if err == rustix::io::Errno::AGAIN => break,
                Err(err) => {
                    log::error!("control socket recvmsg: {}", io::Error::from(err));
                    break;
                }
            };

            if msg.flags.contains(ReturnFlags::TRUNC)
                || msg.flags.contains(ReturnFlags::CTRUNC)
                || msg.bytes < 4
            {
                log::error!(
                    "SocketHandler: invalid or truncated datagram (bytes={}, flags={:?})",
                    msg.bytes,
                    msg.flags
                );
                continue;
            }

            let Some(cred) = cred_opt else {
                log::warn!("SocketHandler: rejected control datagram without SCM_CREDENTIALS");
                continue;
            };
            if cred.uid.as_raw() != 0 {
                log::warn!(
                    "SocketHandler: rejected control datagram from non-root uid {} (pid {})",
                    cred.uid.as_raw(),
                    cred.pid.as_raw_nonzero().get()
                );
                continue;
            }

            let Some(cmd_slice) = self.ctl_buf.get(0..4) else {
                continue;
            };
            let cmd_bytes: [u8; 4] = match cmd_slice.try_into() {
                Ok(arr) => arr,
                Err(_) => continue,
            };
            let raw_cmd = i32::from_ne_bytes(cmd_bytes);
            let Ok(cmd) = MonitorCommand::try_from(raw_cmd) else {
                log::error!("SocketHandler: unknown command code {}", raw_cmd);
                continue;
            };

            match cmd {
                MonitorCommand::DaemonSetInfo | MonitorCommand::DaemonSetErrorInfo => {
                    if msg.bytes < CTL_HEADER_LEN {
                        log::error!(
                            "SocketHandler: short header for {:?} ({} bytes)",
                            cmd,
                            msg.bytes
                        );
                        continue;
                    }
                    let Some(len_slice) = self.ctl_buf.get(4..8) else {
                        continue;
                    };
                    let Ok(len_arr) = <[u8; 4]>::try_from(len_slice) else {
                        continue;
                    };
                    let declared_len = i32::from_ne_bytes(len_arr);
                    if declared_len < 0
                        || declared_len as usize > MAX_CTL_PAYLOAD_LEN
                        || CTL_HEADER_LEN + (declared_len as usize) != msg.bytes
                    {
                        log::error!(
                            "SocketHandler: length mismatch for {:?} (declared={}, total={})",
                            cmd,
                            declared_len,
                            msg.bytes
                        );
                        continue;
                    }
                    let payload = self
                        .ctl_buf
                        .get(CTL_HEADER_LEN..msg.bytes)
                        .unwrap_or(&[]);
                    let text = String::from_utf8_lossy(payload).into_owned();
                    if cmd == MonitorCommand::DaemonSetInfo {
                        self.abi.set_daemon_info(&text);
                    } else {
                        self.abi.set_daemon_crashed(&text);
                    }
                    self.sync_status();
                }
                _ => {
                    if msg.bytes != 4 {
                        log::error!(
                            "SocketHandler: expected 4 bytes for {:?}, got {}",
                            cmd,
                            msg.bytes
                        );
                        continue;
                    }
                    match cmd {
                        MonitorCommand::Start => self.request_start(),
                        MonitorCommand::Stop => self.request_stop("user requested"),
                        MonitorCommand::Exit => {
                            self.request_exit();
                            break;
                        }
                        MonitorCommand::Rearm => {
                            let res = self.request_rearm();
                            if let (Some(sock), Some(peer)) = (&self.ctl_sock_fd, &msg.address)
                                && let Err(e) =
                                    sendto(sock, &[res as u8], SendFlags::DONTWAIT, peer)
                            {
                                log::warn!(
                                    "SocketHandler: sendto rearm reply failed: {}",
                                    io::Error::from(e)
                                );
                            }
                            if self.should_exit {
                                break;
                            }
                        }
                        MonitorCommand::ZygoteInjected => {
                            self.abi.notify_injected();
                            self.sync_status();
                        }
                        MonitorCommand::SystemServerStarted => {
                            self.abi.notify_system_server_started();
                            log::trace!("system server started, arming crash-loop stability dwell");
                        }
                        MonitorCommand::DaemonSetInfo | MonitorCommand::DaemonSetErrorInfo => {}
                    }
                }
            }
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
    use std::process::Command;

    #[test]
    fn pidfd_open_and_epoll_detect_child_exit() {
        assert_eq!(token_to_pidfd_pid(TOKEN_SIGNAL), None);
        assert_eq!(token_to_pidfd_pid(TOKEN_CTL_SOCK), None);
        assert_eq!(token_to_pidfd_pid(pidfd_token(1349)), Some(1349));

        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;

        let pfd = match open_pidfd(pid) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            Err(e) => panic!("pidfd_open failed unexpectedly: {e}"),
        };

        let ep = epoll::create(CreateFlags::CLOEXEC).unwrap();
        epoll::add(
            &ep,
            &pfd,
            EventData::new_u64(pidfd_token(pid)),
            EventFlags::IN,
        )
        .unwrap();

        // While child is still running, epoll_wait with 0ms timeout must return 0 events.
        let mut events = [MaybeUninit::<epoll::Event>::uninit(); 4];
        let zero_timeout = rustix::time::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let (ready_before, _) = epoll::wait(&ep, &mut events, Some(&zero_timeout)).unwrap();
        assert!(ready_before.is_empty());

        // Terminate child and wait for pidfd readability via epoll.
        child.kill().unwrap();
        let wait_timeout = rustix::time::Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        let (ready_after, _) = epoll::wait(&ep, &mut events, Some(&wait_timeout)).unwrap();
        assert_eq!(ready_after.len(), 1);
        assert_eq!(token_to_pidfd_pid(ready_after[0].data.u64()), Some(pid));

        let _ = epoll::delete(&ep, &pfd);
        let _ = child.wait();
    }

    #[test]
    fn control_socket_receives_scm_credentials_via_passcred() {
        let work_dir = PathBuf::from(format!("/tmp/nya_ctl_cred_test_{}", std::process::id()));
        let salt = "0123456789abcdef0123456789abcdef";
        let rx = bind_control_socket(&work_dir, salt).unwrap();

        let name = crate::utils::monitor_socket_name_with_salt(&work_dir.to_string_lossy(), salt);
        let dst = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
        let tx = socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let payload = (MonitorCommand::Start as i32).to_ne_bytes();
        sendto(&tx, &payload, SendFlags::empty(), &dst).unwrap();

        let mut buf = [0u8; 16];
        let mut iov = [IoSliceMut::new(&mut buf)];
        let mut cmsg_buf = [MaybeUninit::uninit(); cmsg_space!(ScmCredentials(1))];
        let mut anc = RecvAncillaryBuffer::new(&mut cmsg_buf);
        let msg = recvmsg(&rx, &mut iov, &mut anc, RecvFlags::DONTWAIT | RecvFlags::TRUNC).unwrap();
        assert_eq!(msg.bytes, 4);
        let mut got_cred = None;
        for item in anc.drain() {
            if let RecvAncillaryMessage::ScmCredentials(cred) = item {
                got_cred = Some(cred);
                break;
            }
        }
        let cred = got_cred.expect("SO_PASSCRED must attach SCM_CREDENTIALS");
        assert_eq!(cred.pid.as_raw_nonzero().get(), std::process::id() as i32);
        assert_eq!(cred.uid.as_raw(), unsafe { libc::geteuid() });
    }

    #[test]
    fn injecting_sentinel_distinguishes_same_boot_from_previous_boot_crash() {
        let cur = "11111111-2222-3333-4444-555555555555";
        let old = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

        assert_eq!(
            classify_injecting_sentinel(None, cur),
            InjectingSentinelState::Absent
        );
        assert_eq!(
            classify_injecting_sentinel(Some(&format!("{cur}\n")), cur),
            InjectingSentinelState::SameBoot
        );
        assert_eq!(
            classify_injecting_sentinel(Some(&format!("{old}\n")), cur),
            InjectingSentinelState::PreviousBootCrash
        );
        // Truncated/empty sentinel or unknown current boot_id fails safe to PreviousBootCrash.
        assert_eq!(
            classify_injecting_sentinel(Some(""), cur),
            InjectingSentinelState::PreviousBootCrash
        );
        assert_eq!(
            classify_injecting_sentinel(Some(&format!("{cur}\n")), ""),
            InjectingSentinelState::PreviousBootCrash
        );

        let dir = std::env::temp_dir().join(format!(
            "nyazygisk_injecting_sentinel_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert_eq!(
            inspect_injecting_sentinel(&dir, cur),
            (InjectingSentinelState::Absent, String::new())
        );

        let sentinel = dir.join(INIT_INJECTING_SENTINEL);
        crate::utils::atomic_write_secure_file(&sentinel, format!("{cur}\n").as_bytes(), 0o600)
            .unwrap();
        assert_eq!(
            inspect_injecting_sentinel(&dir, cur),
            (InjectingSentinelState::SameBoot, cur.to_string())
        );

        crate::utils::atomic_write_secure_file(&sentinel, format!("{old}\n").as_bytes(), 0o600)
            .unwrap();
        assert_eq!(
            inspect_injecting_sentinel(&dir, cur),
            (InjectingSentinelState::PreviousBootCrash, old.to_string())
        );

        crate::utils::remove_file_if_exists_sync(&sentinel).unwrap();
        assert_eq!(
            inspect_injecting_sentinel(&dir, cur),
            (InjectingSentinelState::Absent, String::new())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_if_stopped_untraced_wakes_sigstopped_child_on_abnormal_injector_exit() {
        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;

        assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(st) = read_proc_status(pid)
                && st.state == 'T'
                && st.tracer_pid == 0
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let stopped = read_proc_status(pid).unwrap();
        assert_eq!(stopped.state, 'T');
        assert_eq!(stopped.tracer_pid, 0);

        // Normal TRACE_OK exit must not touch the target.
        AppMonitor::resume_if_stopped_untraced(pid, 9999, Some(TRACE_OK << 8), "aux");
        assert_eq!(read_proc_status(pid).unwrap().state, 'T');

        // Abnormal signaled exit (SIGKILL) must send SIGCONT to wake the parked target.
        AppMonitor::resume_if_stopped_untraced(pid, 9999, Some(libc::SIGKILL), "aux");
        let resume_deadline = Instant::now() + Duration::from_secs(2);
        let mut resumed = false;
        while Instant::now() < resume_deadline {
            if let Some(st) = read_proc_status(pid)
                && st.state != 'T'
            {
                resumed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(resumed, "SIGSTOP-parked target must be resumed on abnormal injector exit");

        let _ = child.kill();
        let _ = child.wait();
    }
}
