#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Single-threaded `signalfd` + `ptrace` state machine for `init`, `stub_zygote`, pre-exec
//! candidates, and child injector reaping.

use crate::monitor::abi::ZygoteAbiManager;
use crate::monitor::proc_utils::{
    get_clean_program, get_program, get_tracer_pid, is_zygote_cmdline, matches_elf_bitness,
    parse_wait_status, sig_name, spawn_tracer_process,
};
use crate::monitor::status::MonitorTracingState;
use crate::zn_config::{self, ZnTargetRule};
use rustix::fd::{BorrowedFd, FromRawFd, OwnedFd};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

// Linux/Android ptrace request numbers (`libc` on Android omits SEIZE/INTERRUPT/LISTEN).
pub const PTRACE_CONT: i32 = 7;
pub const PTRACE_DETACH: i32 = 17;
pub const PTRACE_SETOPTIONS: i32 = 0x4200;
pub const PTRACE_GETEVENTMSG: i32 = 0x4201;
pub const PTRACE_SEIZE: i32 = 0x4206;
pub const PTRACE_INTERRUPT: i32 = 0x4207;
#[allow(dead_code)]
pub const PTRACE_LISTEN: i32 = 0x4208;

pub const PTRACE_O_TRACEFORK: usize = 1 << 1;
pub const PTRACE_O_TRACEEXEC: usize = 1 << 4;

pub const PTRACE_EVENT_FORK: i32 = 1;
pub const PTRACE_EVENT_EXEC: i32 = 4;
pub const PTRACE_EVENT_STOP: i32 = 128;

#[inline]
pub fn sys_ptrace(req: i32, pid: i32, addr: usize, data: usize) -> io::Result<libc::c_long> {
    // SAFETY: `req as _` adapts to `c_int` (Android bionic) and `c_uint` (`linux-gnu`);
    // variadic arguments are passed with explicit `pid_t` and pointer width.
    let ret = unsafe {
        libc::ptrace(
            req as _,
            pid as libc::pid_t,
            addr as *mut libc::c_void,
            data as *mut libc::c_void,
        )
    };
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

#[inline]
pub fn wptevent(status: i32) -> i32 {
    (status >> 16) & 0xffff
}

#[inline]
pub fn stopped_with(status: i32, sig: i32, event: i32) -> bool {
    libc::WIFSTOPPED(status) && ((status >> 8) == (sig | (event << 8)))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SignalPoll {
    pub saw_sigchld: bool,
    pub saw_term: bool,
}

/// Blocks `SIGCHLD`, `SIGTERM`, and `SIGINT` on the current (only) monitor thread via
/// `pthread_sigmask` and opens a non-blocking `signalfd` to receive child, ptrace, and graceful
/// shutdown notifications in `epoll`.
pub fn block_sigchld_and_open_signalfd() -> io::Result<OwnedFd> {
    // SAFETY: Single-threaded monitor setup; `sigset_t` initialized via `sigemptyset`.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut mask) == -1
            || libc::sigaddset(&mut mask, libc::SIGCHLD) == -1
            || libc::sigaddset(&mut mask, libc::SIGTERM) == -1
            || libc::sigaddset(&mut mask, libc::SIGINT) == -1
        {
            return Err(io::Error::last_os_error());
        }
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let fd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Drains all queued `signalfd_siginfo` records from `signal_fd`, reporting whether `SIGCHLD`
/// and/or termination (`SIGTERM`/`SIGINT`) notifications were observed.
pub fn drain_signalfd(signal_fd: BorrowedFd<'_>) -> io::Result<SignalPoll> {
    let mut poll = SignalPoll::default();
    let raw_fd = rustix::fd::AsRawFd::as_raw_fd(&signal_fd);
    loop {
        let mut fdsi: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        // SAFETY: Reading exact `signalfd_siginfo` struct from valid `signalfd`.
        let n = unsafe {
            libc::read(
                raw_fd,
                (&raw mut fdsi).cast::<libc::c_void>(),
                size_of::<libc::signalfd_siginfo>(),
            )
        };
        if n == -1 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => break,
                _ => return Err(err),
            }
        }
        if n as usize == size_of::<libc::signalfd_siginfo>() {
            if fdsi.ssi_signo == libc::SIGCHLD as u32 {
                poll.saw_sigchld = true;
            } else if fdsi.ssi_signo == libc::SIGTERM as u32
                || fdsi.ssi_signo == libc::SIGINT as u32
            {
                poll.saw_term = true;
            }
        }
    }
    Ok(poll)
}

/// Seizes PID 1 with `PTRACE_O_TRACEFORK`, retrying briefly on `EPERM` in case a previous
/// monitor's ptrace detachment is still tearing down in the kernel.
pub fn seize_init_for_ptrace() -> bool {
    if get_tracer_pid(1) > 0 {
        return false;
    }
    for _attempt in 0..20 {
        match sys_ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) {
            Ok(_) => return true,
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }
    false
}

const AUX_CIRCUIT_WINDOW: Duration = Duration::from_secs(30);
const AUX_CIRCUIT_MAX_EVENTS: usize = 10;
const HALT_STOP_TIMEOUT: Duration = Duration::from_millis(500);
const HALT_STOP_POLL_STEP: Duration = Duration::from_millis(2);

#[derive(Default)]
struct AuxCircuitBreaker {
    history: BTreeMap<String, VecDeque<Instant>>,
    tripped_logged: BTreeSet<String>,
}

impl AuxCircuitBreaker {
    /// Records an injection attempt for `program` at `now`.
    /// Returns `(allowed, first_trip_in_cooldown)`.
    fn check_and_record(&mut self, program: &str, now: Instant) -> (bool, bool) {
        let queue = self.history.entry(program.to_string()).or_default();
        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= AUX_CIRCUIT_WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= AUX_CIRCUIT_MAX_EVENTS {
            let first_trip = self.tripped_logged.insert(program.to_string());
            return (false, first_trip);
        }
        self.tripped_logged.remove(program);
        queue.push_back(now);
        (true, false)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CandidateStepEffects {
    pub request_stop: Option<&'static str>,
    pub schedule_recovery: bool,
    pub status_changed: bool,
    pub intercepted_zygote: Option<i32>,
}

pub struct PtraceBus {
    work_dir: PathBuf,
    pub init_injector: Option<i32>,
    pub zygote_injectors: BTreeMap<i32, i32>,
    pub aux_injectors: BTreeMap<i32, Option<i32>>,
    pub candidates: BTreeSet<i32>,
    pub stub_processes: BTreeSet<i32>,
    deadlines: BTreeMap<i32, Instant>,
    detaching: BTreeSet<i32>,
    pending_sigcont_after_detach: BTreeSet<i32>,
    aux_circuit: AuxCircuitBreaker,
}

impl PtraceBus {
    pub fn new(work_dir: &Path) -> Self {
        Self {
            work_dir: work_dir.to_path_buf(),
            init_injector: None,
            zygote_injectors: BTreeMap::new(),
            aux_injectors: BTreeMap::new(),
            candidates: BTreeSet::new(),
            stub_processes: BTreeSet::new(),
            deadlines: BTreeMap::new(),
            detaching: BTreeSet::new(),
            pending_sigcont_after_detach: BTreeSet::new(),
            aux_circuit: AuxCircuitBreaker::default(),
        }
    }

    pub fn interrupt_all(&self) {
        let _ = sys_ptrace(PTRACE_INTERRUPT, 1, 0, 0);
        self.interrupt_candidates_and_stubs();
    }

    pub fn interrupt_candidates_and_stubs(&self) {
        for &stub_pid in &self.stub_processes {
            let _ = sys_ptrace(PTRACE_INTERRUPT, stub_pid, 0, 0);
        }
        for &cand_pid in &self.candidates {
            let _ = sys_ptrace(PTRACE_INTERRUPT, cand_pid, 0, 0);
        }
    }

    /// Explicitly interrupts, bounded-waits, and detaches PID 1 (when `detach_init` is true and
    /// PID 1 is currently traced by this monitor), `stub_processes`, and `candidates` during
    /// monitor teardown so no tracee is left stopped or attached when `monitor` exits.
    pub fn detach_all_on_exit(&mut self, detach_init: bool) {
        // SAFETY: `getpid()` is always safe.
        let my_pid = unsafe { libc::getpid() };
        let init_attached = detach_init && get_tracer_pid(1) == my_pid;
        let mut pending = BTreeSet::new();
        if init_attached {
            pending.insert(1);
        }
        for &pid in &self.stub_processes {
            pending.insert(pid);
        }
        for &pid in &self.candidates {
            pending.insert(pid);
        }
        if pending.is_empty() {
            return;
        }

        for &pid in &pending {
            let _ = sys_ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        }

        let deadline = Instant::now() + Duration::from_millis(500);
        while !pending.is_empty() && Instant::now() < deadline {
            let mut progressed = false;
            let snapshot: Vec<i32> = pending.iter().copied().collect();
            for pid in snapshot {
                let mut status: libc::c_int = 0;
                let waited = loop {
                    // SAFETY: Non-blocking wait on a tracked tracee during shutdown detach.
                    let rc = unsafe {
                        libc::waitpid(pid, &raw mut status, libc::__WALL | libc::WNOHANG)
                    };
                    if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break rc;
                };
                if waited == pid {
                    progressed = true;
                    if libc::WIFSTOPPED(status) {
                        let is_parent = pid == 1 || self.stub_processes.contains(&pid);
                        let mut forward_sig = 0usize;
                        if wptevent(status) == 0 {
                            let sig = libc::WSTOPSIG(status);
                            if is_parent {
                                if !matches!(
                                    sig,
                                    libc::SIGSTOP
                                        | libc::SIGTSTP
                                        | libc::SIGTTIN
                                        | libc::SIGTTOU
                                ) && !(pid != 1 && sig == libc::SIGCHLD)
                                {
                                    forward_sig = sig as usize;
                                }
                            } else if sig != libc::SIGSTOP && sig != libc::SIGTRAP {
                                forward_sig = sig as usize;
                            }
                        }
                        let detached_ok = sys_ptrace(PTRACE_DETACH, pid, 0, forward_sig).is_ok();
                        if detached_ok && self.pending_sigcont_after_detach.remove(&pid) {
                            // SAFETY: Target was cleanly detached; cancel any queued SIGSTOP.
                            unsafe {
                                libc::kill(pid, libc::SIGCONT);
                            }
                        }
                    } else {
                        self.pending_sigcont_after_detach.remove(&pid);
                    }
                    pending.remove(&pid);
                    self.stub_processes.remove(&pid);
                    self.candidates.remove(&pid);
                    self.deadlines.remove(&pid);
                    self.detaching.remove(&pid);
                } else if waited == -1
                    && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
                {
                    progressed = true;
                    pending.remove(&pid);
                    self.stub_processes.remove(&pid);
                    self.candidates.remove(&pid);
                    self.deadlines.remove(&pid);
                    self.detaching.remove(&pid);
                    self.pending_sigcont_after_detach.remove(&pid);
                }
            }
            if !pending.is_empty() && !progressed {
                thread::sleep(Duration::from_millis(10));
            }
        }

        for pid in pending {
            if sys_ptrace(PTRACE_DETACH, pid, 0, 0).is_ok()
                && self.pending_sigcont_after_detach.remove(&pid)
            {
                // SAFETY: Best-effort resume of a timed-out halt target after detach.
                unsafe {
                    libc::kill(pid, libc::SIGCONT);
                }
            }
        }
        self.stub_processes.clear();
        self.candidates.clear();
        self.deadlines.clear();
        self.detaching.clear();
        self.pending_sigcont_after_detach.clear();
    }

    pub fn adopt_exec_child(&mut self, pid: i32, tracing_state: MonitorTracingState) -> bool {
        if pid <= 1 || tracing_state != MonitorTracingState::Tracing {
            return false;
        }
        if self.candidates.contains(&pid) || self.stub_processes.contains(&pid) {
            return true;
        }
        if let Err(e) = sys_ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_TRACEEXEC) {
            log::error!("init event seize pid {}: {}", pid, e);
            return false;
        }
        self.candidates.insert(pid);
        self.deadlines
            .insert(pid, Instant::now() + Duration::from_secs(2));
        let child_prog = get_clean_program(pid);
        let init_prog = get_clean_program(1);
        if !child_prog.is_empty()
            && !init_prog.is_empty()
            && child_prog != init_prog
            && sys_ptrace(PTRACE_INTERRUPT, pid, 0, 0).is_ok()
        {
            self.detaching.insert(pid);
        }
        true
    }

    pub fn sweep_candidates(&mut self, now: Instant) {
        let expired: Vec<i32> = self
            .deadlines
            .iter()
            .filter_map(|(&pid, &dl)| (now >= dl).then_some(pid))
            .collect();
        for pid in expired {
            match sys_ptrace(PTRACE_INTERRUPT, pid, 0, 0) {
                Ok(_) => {
                    self.detaching.insert(pid);
                    self.deadlines.remove(&pid);
                }
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                    self.candidates.remove(&pid);
                    self.deadlines.remove(&pid);
                    self.detaching.remove(&pid);
                    self.pending_sigcont_after_detach.remove(&pid);
                }
                Err(_) => {
                    // Keep deadline so the next 200ms sweep retries.
                }
            }
        }
    }

    /// Handles events from PID 1 (in `Ptrace` mode) or promoted `stub_zygote` parents.
    /// Returns `true` if PID 1 was detached during a stop transition.
    pub fn handle_parent_event(
        &mut self,
        pid: i32,
        status: i32,
        tracing_state: MonitorTracingState,
    ) -> bool {
        if stopped_with(status, libc::SIGTRAP, PTRACE_EVENT_FORK) {
            let mut child_pid: libc::c_ulong = 0;
            if sys_ptrace(
                PTRACE_GETEVENTMSG,
                pid,
                0,
                (&raw mut child_pid) as usize,
            )
            .is_ok()
            {
                log::trace!("parent {} forked {}", pid, child_pid);
            } else {
                log::error!("geteventmsg failed on parent {}", pid);
            }
        } else if libc::WIFSTOPPED(status)
            && wptevent(status) == PTRACE_EVENT_STOP
            && tracing_state != MonitorTracingState::Tracing
        {
            if pid == 1 {
                log::info!("init process safely paused, detaching");
                if let Err(e) = sys_ptrace(PTRACE_DETACH, 1, 0, 0) {
                    log::error!("detach init failed: {}", e);
                }
                return true;
            }
            log::info!("detaching stub process {} on monitor stop", pid);
            if let Err(e) = sys_ptrace(PTRACE_DETACH, pid, 0, 0) {
                log::error!("detach stub {} failed: {}", pid, e);
            }
            self.stub_processes.remove(&pid);
            return false;
        } else if pid != 1 && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) {
            log::info!("stub process {} exited (status: {})", pid, status);
            self.stub_processes.remove(&pid);
            return false;
        }

        if libc::WIFSTOPPED(status) {
            let mut forward_sig = 0usize;
            if wptevent(status) == 0 {
                let sig = libc::WSTOPSIG(status);
                if matches!(
                    sig,
                    libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
                ) {
                    log::warn!(
                        "suppressing stop signal {} ({}) sent to parent {}",
                        sig_name(sig),
                        sig,
                        pid
                    );
                } else if pid != 1 && sig == libc::SIGCHLD {
                    log::trace!(
                        "shielding stub process {} from SIGCHLD to prevent native crash",
                        pid
                    );
                } else {
                    log::warn!(
                        "passing signal {} ({}) through to parent {}",
                        sig_name(sig),
                        sig,
                        pid
                    );
                    forward_sig = sig as usize;
                }
            }

            if tracing_state != MonitorTracingState::Tracing {
                if pid == 1 {
                    log::info!("detaching init on stop");
                    if let Err(e) = sys_ptrace(PTRACE_DETACH, 1, 0, forward_sig) {
                        log::error!("detach init failed: {}", e);
                    }
                    return true;
                }
                log::info!("detaching stub process {} on stop", pid);
                if let Err(e) = sys_ptrace(PTRACE_DETACH, pid, 0, forward_sig) {
                    log::error!("detach stub {} failed: {}", pid, e);
                }
                self.stub_processes.remove(&pid);
                return false;
            }

            let _ = sys_ptrace(PTRACE_CONT, pid, 0, forward_sig);
        }
        false
    }

    pub fn handle_new_process(
        &mut self,
        pid: i32,
        status: i32,
        tracing_state: MonitorTracingState,
    ) {
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            log::trace!(
                "ignoring already-exited unknown process {} ({})",
                pid,
                parse_wait_status(status)
            );
            return;
        }

        let mut resume_sig = 0usize;
        if libc::WIFSTOPPED(status) && wptevent(status) == 0 {
            let sig = libc::WSTOPSIG(status);
            if sig != libc::SIGSTOP && sig != libc::SIGTRAP {
                resume_sig = sig as usize;
            }
        }

        if tracing_state != MonitorTracingState::Tracing {
            if libc::WIFSTOPPED(status) {
                let _ = sys_ptrace(PTRACE_DETACH, pid, 0, resume_sig);
            }
            return;
        }

        log::trace!("new process {} discovered and attached", pid);
        self.candidates.insert(pid);
        self.deadlines
            .insert(pid, Instant::now() + Duration::from_secs(2));

        if let Err(e) = sys_ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) {
            log::error!("set PTRACE_O_TRACEEXEC on new process {}: {}", pid, e);
        }
        let _ = sys_ptrace(PTRACE_CONT, pid, 0, resume_sig);
    }

    fn handle_late_exec(
        &mut self,
        pid: i32,
        status: i32,
        abi_program_path: &str,
    ) -> (bool, bool) {
        if !libc::WIFSTOPPED(status) {
            return (false, false);
        }
        let clean_prog = get_clean_program(pid);
        if clean_prog.contains("stub_zygote") {
            self.stub_processes.insert(pid);
            if sys_ptrace(
                PTRACE_SETOPTIONS,
                pid,
                0,
                PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC,
            )
            .is_ok()
                && sys_ptrace(PTRACE_CONT, pid, 0, 0).is_ok()
            {
                return (true, false);
            }
            self.stub_processes.remove(&pid);
        } else if clean_prog == abi_program_path && is_zygote_cmdline(pid) {
            log::warn!(
                "candidate pid {} ({}) already exec'd into zygote before PTRACE_EVENT_EXEC; scheduling recovery",
                pid,
                clean_prog
            );
            return (false, true);
        }
        (false, false)
    }

    pub fn handle_traced_process(
        &mut self,
        pid: i32,
        status: i32,
        tracing_state: MonitorTracingState,
        abi: &mut ZygoteAbiManager,
        zn_rules: &[ZnTargetRule],
    ) -> CandidateStepEffects {
        let mut effects = CandidateStepEffects::default();

        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.candidates.remove(&pid);
            self.deadlines.remove(&pid);
            self.detaching.remove(&pid);
            self.pending_sigcont_after_detach.remove(&pid);
            return effects;
        }

        let exec_event = stopped_with(status, libc::SIGTRAP, PTRACE_EVENT_EXEC);
        if tracing_state != MonitorTracingState::Tracing
            || (self.detaching.remove(&pid) && !exec_event)
        {
            let (promoted, missed_zygote) = if tracing_state == MonitorTracingState::Tracing {
                self.handle_late_exec(pid, status, abi.program_path)
            } else {
                (false, false)
            };
            if missed_zygote {
                effects.schedule_recovery = true;
                effects.intercepted_zygote = Some(pid);
            }
            self.candidates.remove(&pid);
            self.deadlines.remove(&pid);
            self.detaching.remove(&pid);
            let needs_sigcont = self.pending_sigcont_after_detach.remove(&pid);
            if !promoted && libc::WIFSTOPPED(status) {
                let mut resume_sig = 0usize;
                if wptevent(status) == 0 {
                    let sig = libc::WSTOPSIG(status);
                    if sig != libc::SIGSTOP && sig != libc::SIGTRAP {
                        resume_sig = sig as usize;
                    }
                }
                if sys_ptrace(PTRACE_DETACH, pid, 0, resume_sig).is_ok() && needs_sigcont {
                    // SAFETY: Cleanly detached after halt timeout; cancel any queued SIGSTOP.
                    unsafe {
                        libc::kill(pid, libc::SIGCONT);
                    }
                }
            }
            return effects;
        }

        let mut keep_attached = false;

        if exec_event {
            self.deadlines.remove(&pid);
            self.detaching.remove(&pid);
            keep_attached =
                self.handle_exec_event(pid, tracing_state, abi, zn_rules, &mut effects);
        } else if libc::WIFSTOPPED(status) && wptevent(status) == PTRACE_EVENT_STOP {
            log::trace!(
                "process {} acknowledged auto-attach trap, configuring execve tracking",
                pid
            );
            if let Err(e) = sys_ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) {
                log::error!("set PTRACE_O_TRACEEXEC on process {}: {}", pid, e);
            }
            let _ = sys_ptrace(PTRACE_CONT, pid, 0, 0);
            keep_attached = true;
        } else if libc::WIFSTOPPED(status) && wptevent(status) == 0 {
            let sig = libc::WSTOPSIG(status);
            let forward_sig = if sig == libc::SIGSTOP || sig == libc::SIGTRAP {
                0usize
            } else {
                sig as usize
            };
            log::trace!(
                "forwarding pre-exec signal {} ({}) to traced process {}",
                sig_name(sig),
                sig,
                pid
            );
            let _ = sys_ptrace(PTRACE_CONT, pid, 0, forward_sig);
            keep_attached = true;
        } else {
            log::warn!(
                "traced process {} stopped with unexpected status: {}",
                pid,
                parse_wait_status(status)
            );
        }

        if keep_attached {
            if exec_event && !self.detaching.contains(&pid) {
                self.candidates.remove(&pid);
                self.deadlines.remove(&pid);
            }
            return effects;
        }

        self.candidates.remove(&pid);
        self.deadlines.remove(&pid);
        self.pending_sigcont_after_detach.remove(&pid);
        if libc::WIFSTOPPED(status) {
            log::trace!("detaching irrelevant process {}", pid);
            let _ = sys_ptrace(PTRACE_DETACH, pid, 0, 0);
        }
        effects
    }

    fn handle_exec_event(
        &mut self,
        pid: i32,
        tracing_state: MonitorTracingState,
        abi: &mut ZygoteAbiManager,
        zn_rules: &[ZnTargetRule],
        effects: &mut CandidateStepEffects,
    ) -> bool {
        let program = get_program(pid);
        log::trace!("process {} executed program: {}", pid, program);
        effects.status_changed = true;

        if program.contains("stub_zygote") {
            log::info!("detected stub zygote at {}, promoting to parent monitor", pid);
            self.stub_processes.insert(pid);
            let _ = sys_ptrace(
                PTRACE_SETOPTIONS,
                pid,
                0,
                PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC,
            );
            let _ = sys_ptrace(PTRACE_CONT, pid, 0, 0);
            return true;
        }

        if tracing_state != MonitorTracingState::Tracing {
            log::warn!(
                "ignoring potential target {} because tracing state is not TRACING",
                pid
            );
            return false;
        }

        let clean_prog = get_clean_program(pid);
        let is_zygote = clean_prog == abi.program_path && is_zygote_cmdline(pid);
        #[cfg(target_pointer_width = "64")]
        let is_hyos_spawner = clean_prog == "/system_ext/bin/hyos_spawner"
            || clean_prog.ends_with("/hyos_spawner");
        #[cfg(target_pointer_width = "32")]
        let is_hyos_spawner = false;

        let is_zn_other = !is_zygote
            && !is_hyos_spawner
            && zn_config::matches_zn_target(zn_rules, &clean_prog)
            && matches_elf_bitness(pid);

        if !(is_zygote || is_hyos_spawner || is_zn_other) {
            return false;
        }
        if is_zygote {
            effects.intercepted_zygote = Some(pid);
        }

        let tracer_path: PathBuf = if is_hyos_spawner || is_zn_other {
            let (allowed, first_trip) = self
                .aux_circuit
                .check_and_record(&clean_prog, Instant::now());
            if !allowed {
                if first_trip {
                    log::warn!(
                        "circuit breaker tripped for {} ({} attempts in {}s); skipping injection until cooldown",
                        clean_prog,
                        AUX_CIRCUIT_MAX_EVENTS,
                        AUX_CIRCUIT_WINDOW.as_secs()
                    );
                }
                return false;
            }
            let Some(p) = abi.prepare_aux_injection() else {
                log::error!(
                    "daemon unavailable, skipping {} {}",
                    if is_hyos_spawner {
                        "hyos_spawner"
                    } else {
                        "native target"
                    },
                    pid
                );
                return false;
            };
            p.to_path_buf()
        } else {
            match abi.check_and_prepare_injection() {
                Ok(p) => p.to_path_buf(),
                Err(stop_reason) => {
                    log::error!(
                        "failed to prepare injector for zygote {} ({})",
                        pid,
                        stop_reason
                    );
                    effects.request_stop = Some(stop_reason);
                    return false;
                }
            }
        };

        let target_label = if is_hyos_spawner {
            "hyos_spawner"
        } else if is_zn_other {
            "zn_target"
        } else {
            "zygote"
        };
        log::info!(
            "intercepted {} {} ({}), halting for injector hand-off",
            target_label,
            pid,
            clean_prog
        );

        // SAFETY: `pid` is currently stopped at `PTRACE_EVENT_EXEC` under our trace.
        unsafe {
            libc::kill(pid, libc::SIGSTOP);
        }
        let _ = sys_ptrace(PTRACE_CONT, pid, 0, 0);

        let mut halt_status: libc::c_int = 0;
        let mut halted = false;
        let mut exited = false;
        let halt_deadline = Instant::now() + HALT_STOP_TIMEOUT;
        loop {
            // SAFETY: Non-blocking bounded wait on the specific tracee `pid` for the `SIGSTOP` we sent.
            let waited =
                unsafe { libc::waitpid(pid, &mut halt_status, libc::__WALL | libc::WNOHANG) };
            if waited == 0 {
                if Instant::now() >= halt_deadline {
                    log::error!(
                        "target {} did not enter SIGSTOP within {}ms; aborting halt to avoid blocking monitor",
                        pid,
                        HALT_STOP_TIMEOUT.as_millis()
                    );
                    break;
                }
                thread::sleep(HALT_STOP_POLL_STEP);
                continue;
            }
            if waited == -1 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if stopped_with(halt_status, libc::SIGSTOP, 0) {
                halted = true;
                break;
            }
            if libc::WIFEXITED(halt_status) || libc::WIFSIGNALED(halt_status) {
                exited = true;
                break;
            }
            if libc::WIFSTOPPED(halt_status) {
                let mut sig = if wptevent(halt_status) == 0 {
                    libc::WSTOPSIG(halt_status)
                } else {
                    0
                };
                if sig == libc::SIGSTOP || sig == libc::SIGTRAP {
                    sig = 0;
                }
                log::trace!(
                    "forwarding intermediate stop {} while halting target {}",
                    parse_wait_status(halt_status),
                    pid
                );
                let _ = sys_ptrace(PTRACE_CONT, pid, 0, sig as usize);
                continue;
            }
            break;
        }

        if halted {
            log::trace!(
                "target {} halted, detaching monitor to allow injector seize",
                pid
            );
            if let Err(e) = sys_ptrace(PTRACE_DETACH, pid, 0, libc::SIGSTOP as usize) {
                log::error!(
                    "detach target {} with SIGSTOP failed: {}; skipping injector spawn",
                    pid,
                    e
                );
                // SAFETY: Best-effort resume so a still-stopped target does not hang boot.
                unsafe {
                    libc::kill(pid, libc::SIGCONT);
                }
                if is_zygote {
                    effects.schedule_recovery = true;
                }
                return false;
            }

            if is_hyos_spawner || is_zn_other {
                let mode = is_zn_other.then_some("--zn-other");
                match spawn_tracer_process(&tracer_path, &self.work_dir, pid, mode, false) {
                    Ok(child_pid) => {
                        self.aux_injectors.insert(child_pid, Some(pid));
                    }
                    Err(e) => {
                        log::error!("spawn aux injector for {}: {}", pid, e);
                        // SAFETY: Target was parked in `SIGSTOP` by us; resume so boot never hangs.
                        unsafe {
                            libc::kill(pid, libc::SIGCONT);
                        }
                    }
                }
            } else {
                match spawn_tracer_process(
                    &tracer_path,
                    &self.work_dir,
                    pid,
                    Some("--spawn"),
                    false,
                ) {
                    Ok(child_pid) => {
                        self.zygote_injectors.insert(child_pid, pid);
                        abi.begin_injection(pid);
                    }
                    Err(e) => {
                        log::error!("spawn zygote injector for {}: {}", pid, e);
                        // SAFETY: Resume Zygote uninjected rather than hanging boot.
                        unsafe {
                            libc::kill(pid, libc::SIGCONT);
                        }
                        effects.schedule_recovery = true;
                    }
                }
            }
            true
        } else {
            log::error!(
                "target {} failed to enter SIGSTOP, status: {}; requesting PTRACE_INTERRUPT for clean detach",
                pid,
                parse_wait_status(halt_status)
            );
            if is_zygote {
                effects.schedule_recovery = true;
            }
            if !exited {
                match sys_ptrace(PTRACE_INTERRUPT, pid, 0, 0) {
                    Ok(_) => {
                        self.detaching.insert(pid);
                        self.pending_sigcont_after_detach.insert(pid);
                        return true;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(e) => {
                        log::warn!(
                            "PTRACE_INTERRUPT failed for timed-out target {}: {}; keeping in detaching",
                            pid,
                            e
                        );
                        self.detaching.insert(pid);
                        self.pending_sigcont_after_detach.insert(pid);
                        return true;
                    }
                }
            }
            false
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
    fn aux_circuit_breaker_trips_at_threshold_and_recovers_after_window() {
        let mut cb = AuxCircuitBreaker::default();
        let t0 = Instant::now();
        let svc = "/vendor/bin/sample_daemon";

        for i in 0..AUX_CIRCUIT_MAX_EVENTS {
            let t = t0 + Duration::from_secs(i as u64);
            assert_eq!(cb.check_and_record(svc, t), (true, false));
        }

        // 11th event within 30s trips the breaker and triggers a one-shot warning.
        assert_eq!(
            cb.check_and_record(svc, t0 + Duration::from_secs(10)),
            (false, true)
        );
        // Subsequent events during cooldown remain blocked without spamming warnings.
        assert_eq!(
            cb.check_and_record(svc, t0 + Duration::from_secs(15)),
            (false, false)
        );
        // Other services stay unaffected.
        assert_eq!(
            cb.check_and_record("/system_ext/bin/hyos_spawner", t0 + Duration::from_secs(15)),
            (true, false)
        );

        // Once the oldest timestamp ages past 30s, the breaker allows one new attempt.
        let after_window = t0 + AUX_CIRCUIT_WINDOW;
        assert_eq!(cb.check_and_record(svc, after_window), (true, false));
        // If another burst immediately exceeds the threshold again, it re-trips cleanly.
        assert_eq!(
            cb.check_and_record(svc, after_window + Duration::from_millis(10)),
            (false, true)
        );
    }

    #[test]
    fn signalfd_reports_both_sigchld_and_sigterm_without_dropping_either() {
        use rustix::fd::AsFd;

        let handle = thread::spawn(|| {
            let sfd = block_sigchld_and_open_signalfd().unwrap();
            let tid = unsafe { libc::pthread_self() };
            assert_eq!(unsafe { libc::pthread_kill(tid, libc::SIGCHLD) }, 0);
            assert_eq!(unsafe { libc::pthread_kill(tid, libc::SIGTERM) }, 0);
            let poll = drain_signalfd(sfd.as_fd()).unwrap();
            assert!(poll.saw_sigchld);
            assert!(poll.saw_term);
            // Second drain on empty signalfd must report both false.
            assert_eq!(drain_signalfd(sfd.as_fd()).unwrap(), SignalPoll::default());
        });
        handle.join().unwrap();
    }

    #[test]
    fn ptrace_event_stop_matches_both_sigtrap_and_sigstop() {
        let trap_stop = 0x7f | (libc::SIGTRAP << 8) | (PTRACE_EVENT_STOP << 16);
        let sigstop_event = 0x7f | (libc::SIGSTOP << 8) | (PTRACE_EVENT_STOP << 16);
        assert!(libc::WIFSTOPPED(trap_stop) && wptevent(trap_stop) == PTRACE_EVENT_STOP);
        assert!(libc::WIFSTOPPED(sigstop_event) && wptevent(sigstop_event) == PTRACE_EVENT_STOP);
    }
}
