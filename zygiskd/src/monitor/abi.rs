#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Per-ABI Zygote & `zygiskd` lifecycle manager, crash-loop guard, and live `rearm` coordinator.

use crate::constants::{
    DaemonSocketAction, RearmResult, TRACE_DEFERRED, TRACE_MAPPED_ONLY, TRACE_OK,
};
use crate::monitor::proc_utils::{
    find_processes_by_exe, get_clean_program, get_comm, get_ppid, get_process_state,
    get_tracer_pid, has_library_mapped, is_zygote_cmdline, is_zygote_idle, parse_wait_status,
    spawn_daemon_process, spawn_tracer_process,
};
use crate::monitor::status::AbiStatus;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const CRASH_LOOP_RETRY_COUNT: u32 = 5;
const CRASH_LOOP_WINDOW: Duration = Duration::from_secs(60);
const ATTACH_TIMEOUT_MS: u64 = 5000;
const ATTACH_STEP_MS: u64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttachResult {
    Injected,
    Deferred,
    Failed,
}

pub struct ZygoteAbiManager {
    pub abi_name: &'static str,
    pub program_path: &'static str,
    tracer_path: PathBuf,
    daemon_path: PathBuf,
    work_dir: PathBuf,
    cp_sock_name: String,
    status: AbiStatus,
    crash_count: u32,
    last_start_time: Option<Instant>,
    zygote_pids: BTreeSet<i32>,
    pending_injections: BTreeMap<i32, i32>,
}

impl ZygoteAbiManager {
    pub fn new(module_dir: &Path, work_dir: &Path, boot_salt: &str, is_64bit: bool) -> Self {
        let abi_name = if is_64bit { "64" } else { "32" };
        let program_path = if is_64bit {
            "/system/bin/app_process64"
        } else {
            "/system/bin/app_process32"
        };
        let tracer_path = module_dir.join(if is_64bit {
            "bin/zygisk-ptrace64"
        } else {
            "bin/zygisk-ptrace32"
        });
        let daemon_path = module_dir.join(if is_64bit {
            "bin/zygiskd64"
        } else {
            "bin/zygiskd32"
        });
        let cp_sock_name = crate::utils::daemon_socket_name_for_abi_with_salt(
            &work_dir.to_string_lossy(),
            boot_salt,
            is_64bit,
        );

        Self {
            abi_name,
            program_path,
            tracer_path,
            daemon_path,
            work_dir: work_dir.to_path_buf(),
            cp_sock_name,
            status: AbiStatus::new(),
            crash_count: 0,
            last_start_time: None,
            zygote_pids: BTreeSet::new(),
            pending_injections: BTreeMap::new(),
        }
    }

    pub fn tracer_path(&self) -> &Path {
        &self.tracer_path
    }

    pub fn status(&self) -> &AbiStatus {
        &self.status
    }

    fn can_accept_confirmation(&self) -> bool {
        self.status.supported && self.status.daemon_running && self.status.daemon_pid > 0
    }

    pub fn notify_injected(&mut self) {
        if self.can_accept_confirmation() {
            self.status.zygote_injected = true;
        }
    }

    pub fn notify_system_server_started(&mut self) {
        self.crash_count = 0;
        self.last_start_time = None;
    }

    pub fn set_daemon_info(&mut self, info: &str) {
        self.status.daemon_info = info.trim_end_matches('\0').to_string();
    }

    pub fn set_daemon_crashed(&mut self, error: &str) {
        self.status.daemon_running = false;
        self.status.daemon_error_info = error.trim_end_matches('\0').to_string();
        self.zygote_pids.clear();
        self.pending_injections.clear();
    }

    pub fn begin_injection(&mut self, pid: i32) {
        self.pending_injections.insert(pid, self.status.daemon_pid);
    }

    pub fn is_pending_injection(&self, pid: i32) -> bool {
        self.can_accept_confirmation()
            && self
                .pending_injections
                .get(&pid)
                .is_some_and(|&session| session == self.status.daemon_pid)
    }

    pub fn has_pending_injections(&self) -> bool {
        if !self.can_accept_confirmation() {
            return false;
        }
        self.pending_injections
            .values()
            .any(|&session| session == self.status.daemon_pid)
    }

    pub fn finish_injection(&mut self, pid: i32, wait_status: i32) {
        let Some(session) = self.pending_injections.remove(&pid) else {
            return;
        };
        let exited_ok =
            libc::WIFEXITED(wait_status) && libc::WEXITSTATUS(wait_status) == TRACE_OK;
        if self.can_accept_confirmation()
            && session == self.status.daemon_pid
            && exited_ok
            && get_clean_program(pid) == self.program_path
        {
            self.zygote_pids.insert(pid);
            self.status.zygote_injected = true;
        } else {
            log::warn!(
                "zygote {} injection not confirmed: {}",
                pid,
                parse_wait_status(wait_status)
            );
            if self.zygote_pids.is_empty() {
                self.status.zygote_injected = false;
            }
        }
    }

    pub fn notify_reaped(&mut self, pid: i32) -> bool {
        let pending = self.pending_injections.remove(&pid).is_some();
        let confirmed = self.zygote_pids.remove(&pid);
        if (pending || confirmed) && self.zygote_pids.is_empty() {
            self.status.zygote_injected = false;
        }
        pending || confirmed
    }

    pub fn tracked_zygote_pids(&self) -> &BTreeSet<i32> {
        &self.zygote_pids
    }

    pub fn live_zygote_pids(&self) -> BTreeSet<i32> {
        let mut live = BTreeSet::new();
        for pid in find_processes_by_exe(self.program_path) {
            if get_ppid(pid) == 1 && is_zygote_cmdline(pid) {
                live.insert(pid);
            }
        }
        live
    }

    pub fn recovery_candidates(&self) -> Vec<i32> {
        let mut candidates = Vec::new();
        for pid in find_processes_by_exe(self.program_path) {
            if get_ppid(pid) != 1
                || !is_zygote_cmdline(pid)
                || self.zygote_pids.contains(&pid)
                || self.is_pending_injection(pid)
                || get_tracer_pid(pid) != 0
                || has_library_mapped(pid, "libzygisk.so")
            {
                continue;
            }
            candidates.push(pid);
        }
        candidates
    }

    fn is_in_crash_loop(&mut self) -> bool {
        let now = Instant::now();
        if let Some(prev) = self.last_start_time
            && now.saturating_duration_since(prev) < CRASH_LOOP_WINDOW
        {
            self.crash_count = self.crash_count.saturating_add(1);
        } else {
            self.crash_count = 1;
        }
        self.last_start_time = Some(now);
        self.crash_count >= CRASH_LOOP_RETRY_COUNT
    }

    /// Ensures `zygiskd{64,32}` is alive, returning `(daemon_running, newly_started)`.
    pub fn ensure_daemon_created(&mut self) -> (bool, bool) {
        let mut started = false;
        if self.status.daemon_pid != -1 {
            // SAFETY: `kill(pid, 0)` only probes process existence without sending a signal.
            let probe = unsafe { libc::kill(self.status.daemon_pid, 0) };
            let probe_esrch =
                probe == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            let is_zombie = !probe_esrch && get_process_state(self.status.daemon_pid) == 'Z';
            if is_zombie {
                // SAFETY: Reap zombie child if it belongs to this monitor; harmless ECHILD otherwise.
                unsafe {
                    libc::waitpid(self.status.daemon_pid, std::ptr::null_mut(), libc::WNOHANG);
                }
            }
            if probe_esrch || is_zombie {
                self.status.daemon_pid = -1;
                self.status.daemon_running = false;
                self.zygote_pids.clear();
                self.pending_injections.clear();
            }
        }
        if self.status.daemon_pid == -1 {
            self.zygote_pids.clear();
            self.pending_injections.clear();
            match spawn_daemon_process(&self.daemon_path, &self.work_dir) {
                Ok(pid) => {
                    self.status.supported = true;
                    self.status.daemon_pid = pid;
                    self.status.daemon_running = true;
                    started = true;
                }
                Err(e) => {
                    log::error!("create daemon (abi={}): {}", self.abi_name, e);
                    return (false, false);
                }
            }
        }
        (self.status.daemon_running, started)
    }

    /// Prepares for Zygote `--spawn` injection, returning `Err(stop_reason)` on crash loop or daemon failure.
    pub fn check_and_prepare_injection(&mut self) -> Result<&Path, &'static str> {
        if self.is_in_crash_loop() {
            return Err("zygote crashed");
        }
        self.status.zygote_injected = false;
        let (running, _) = self.ensure_daemon_created();
        if !running {
            return Err("daemon not running");
        }
        Ok(&self.tracer_path)
    }

    /// Ensures the daemon exists for non-Zygote targets (`hyos_spawner`, `zn_modules.txt` services)
    /// without touching the Zygote crash-loop counter or `zygote_injected`.
    pub fn prepare_aux_injection(&mut self) -> Option<&Path> {
        let (running, _) = self.ensure_daemon_created();
        running.then_some(self.tracer_path.as_path())
    }

    pub fn handle_daemon_exit_if_match(&mut self, pid: i32, process_status: i32) -> bool {
        if self.status.supported && pid == self.status.daemon_pid {
            let status_str = parse_wait_status(process_status);
            log::warn!(
                "ZygoteAbiManager: daemon{} (pid {}) exited: {}",
                self.abi_name,
                pid,
                status_str
            );
            self.status.daemon_running = false;
            self.status.daemon_pid = -1;
            self.zygote_pids.clear();
            self.pending_injections.clear();
            if self.status.daemon_error_info.is_empty() {
                self.status.daemon_error_info = status_str;
            }
            return true;
        }
        false
    }

    fn refresh_daemon_modules(&self) -> bool {
        let mut last_err = None;
        for attempt in 0..5u8 {
            if attempt > 0 {
                log::warn!("retrying to connect to zygiskd for RefreshModules, sleep 1s");
                thread::sleep(Duration::from_secs(1));
            }
            match crate::utils::connect_abstract_stream(&self.cp_sock_name) {
                Ok(mut stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                    if stream
                        .write_all(&[DaemonSocketAction::RefreshModules as u8])
                        .is_err()
                    {
                        return false;
                    }
                    let mut ack = [0u8; 1];
                    return stream.read_exact(&mut ack).is_ok() && ack[0] == 1;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if let Some(e) = last_err {
            log::error!("request RefreshModules failed: {}", e);
        }
        false
    }

    fn attach_running(
        &self,
        pid: i32,
        mode_flag: &str,
        what: &str,
        aux_injectors: &mut BTreeSet<i32>,
        on_poll_step: &mut dyn FnMut(),
    ) -> AttachResult {
        log::info!("rearm: attaching to running {} (pid {})", what, pid);
        let child_pid = match spawn_tracer_process(&self.tracer_path, pid, Some(mode_flag), false) {
            Ok(c) => c,
            Err(e) => {
                log::error!("spawn injector for {} (pid {}): {}", what, pid, e);
                return AttachResult::Failed;
            }
        };

        let mut waited_ms = 0u64;
        let mut raw_status: libc::c_int = 0;
        let mut completed = false;

        while waited_ms < ATTACH_TIMEOUT_MS {
            on_poll_step();
            // SAFETY: Polling our own direct child `child_pid` non-blockingly.
            let done = unsafe {
                libc::waitpid(child_pid, &mut raw_status, libc::WNOHANG | libc::__WALL)
            };
            if done == child_pid {
                completed = true;
                break;
            }
            if done == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                log::error!("waitpid on injector {}: {}", child_pid, err);
                return AttachResult::Failed;
            }
            thread::sleep(Duration::from_millis(ATTACH_STEP_MS));
            waited_ms = waited_ms.saturating_add(ATTACH_STEP_MS);
        }

        if !completed {
            log::warn!(
                "the injector for pid {} (child {}) has not finished after {}ms, leaving it to run",
                pid,
                child_pid,
                ATTACH_TIMEOUT_MS
            );
            aux_injectors.insert(child_pid);
            return AttachResult::Failed;
        }

        if !libc::WIFEXITED(raw_status) {
            log::error!(
                "rearm: the injector for {} (pid {}) died: {}",
                what,
                pid,
                parse_wait_status(raw_status)
            );
            return AttachResult::Failed;
        }

        match libc::WEXITSTATUS(raw_status) {
            TRACE_OK => AttachResult::Injected,
            TRACE_DEFERRED if mode_flag == "--recover" => AttachResult::Deferred,
            TRACE_MAPPED_ONLY => {
                log::error!(
                    "rearm: {} (pid {}) took our library but got no hooks",
                    what,
                    pid
                );
                AttachResult::Failed
            }
            _ => {
                log::error!("rearm: the injector for {} (pid {}) failed", what, pid);
                AttachResult::Failed
            }
        }
    }

    /// Live-attaches to bare, untraced Zygotes (and `system_server` when newly armed).
    pub fn rearm(
        &mut self,
        recovery_only: bool,
        aux_injectors: &mut BTreeSet<i32>,
        on_poll_step: &mut dyn FnMut(),
    ) -> RearmResult {
        let (running, daemon_started) = self.ensure_daemon_created();
        if !running {
            log::error!("rearm: daemon{} is not running", self.abi_name);
            return RearmResult::Failed;
        }

        let mut system_server_pid = -1;
        let mut live_zygotes = Vec::new();
        for pid in find_processes_by_exe(self.program_path) {
            if get_ppid(pid) == 1 {
                if is_zygote_cmdline(pid) {
                    live_zygotes.push(pid);
                } else {
                    log::info!(
                        "rearm: {} (pid {}) is not a zygote, skipping",
                        self.program_path,
                        pid
                    );
                }
            } else if get_comm(pid) == "system_server" {
                system_server_pid = pid;
            }
        }

        if live_zygotes.is_empty() {
            log::info!(
                "rearm: no running zygote for {}, nothing to attach",
                self.program_path
            );
            return RearmResult::NoZygote;
        }

        self.status.supported = true;
        self.zygote_pids.retain(|pid| live_zygotes.contains(pid));

        let mut bare_targets = Vec::new();
        let mut any_zygote_was_bare = false;
        let mut armed_any = false;
        let mut hooked_any = false;
        let mut injecting_any = false;
        let mut deferred_any = false;
        let mut any_failed = false;

        for pid in live_zygotes {
            if self.zygote_pids.contains(&pid) || has_library_mapped(pid, "libzygisk.so") {
                log::info!("rearm: zygote (pid {}) is already injected, skipping", pid);
                self.zygote_pids.insert(pid);
                hooked_any = true;
                continue;
            }
            if self.is_pending_injection(pid) {
                log::info!(
                    "rearm: zygote (pid {}) has an injector in flight, leaving it alone",
                    pid
                );
                injecting_any = true;
                continue;
            }
            let tracer = get_tracer_pid(pid);
            let state = get_process_state(pid);
            if tracer < 0 || state == '\0' {
                continue;
            }
            if tracer > 0 || state == 'T' || state == 't' {
                log::info!(
                    "rearm: zygote (pid {}) is traced or stopped (tracer={}, state={}), leaving it alone",
                    pid,
                    tracer,
                    state
                );
                if recovery_only {
                    deferred_any = true;
                } else {
                    injecting_any = true;
                }
                continue;
            }
            any_zygote_was_bare = true;
            if recovery_only && !is_zygote_idle(pid) {
                deferred_any = true;
                continue;
            }
            bare_targets.push(pid);
        }

        if !bare_targets.is_empty() {
            if hooked_any || injecting_any {
                log::info!(
                    "rearm: keeping live module snapshot; changes require a zygote restart"
                );
            } else if !daemon_started && !self.refresh_daemon_modules() {
                log::warn!(
                    "rearm: daemon{} could not refresh its module snapshot",
                    self.abi_name
                );
            }

            let flag = if recovery_only {
                "--recover"
            } else {
                "--standalone"
            };
            for pid in bare_targets {
                let tracer = get_tracer_pid(pid);
                if tracer != 0 {
                    log::info!(
                        "rearm: zygote (pid {}) became traced/gone (tracer={}), skipping attach",
                        pid,
                        tracer
                    );
                    if recovery_only {
                        deferred_any = true;
                    } else if tracer > 0 {
                        injecting_any = true;
                    }
                    continue;
                }
                match self.attach_running(pid, flag, "zygote", aux_injectors, on_poll_step) {
                    AttachResult::Injected => {
                        armed_any = true;
                        self.zygote_pids.insert(pid);
                    }
                    AttachResult::Deferred => {
                        deferred_any = true;
                    }
                    AttachResult::Failed => {
                        any_failed = true;
                    }
                }
            }
        }

        if armed_any || hooked_any {
            self.status.zygote_injected = true;
        } else if !injecting_any {
            self.status.zygote_injected = false;
        }

        if !recovery_only {
            if system_server_pid == -1 {
                log::info!("rearm: no running system_server");
            } else if !armed_any {
                log::info!(
                    "rearm: no bare zygote was newly armed, leaving system_server (pid {}) alone",
                    system_server_pid
                );
            } else if get_tracer_pid(system_server_pid) != 0 {
                log::info!(
                    "rearm: system_server (pid {}) is already traced or gone, skipping",
                    system_server_pid
                );
            } else if self.attach_running(
                system_server_pid,
                "--system_server",
                "system_server",
                aux_injectors,
                on_poll_step,
            ) != AttachResult::Injected
            {
                any_failed = true;
            }
        }

        if any_failed && !armed_any {
            RearmResult::Failed
        } else if deferred_any && !armed_any {
            RearmResult::Deferred
        } else if armed_any || (!any_zygote_was_bare && injecting_any) {
            RearmResult::Injecting
        } else {
            RearmResult::AlreadyHooked
        }
    }
}
