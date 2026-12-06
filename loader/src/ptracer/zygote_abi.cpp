#include "zygote_abi.hpp"

#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <cstring>
#include <vector>

#include "daemon.hpp"
#include "logging.hpp"
#include "monitor.hpp"
#include "utils.hpp"

namespace {

constexpr int kAttachTimeoutMs = 5000;

std::string_view without_trailing_nuls(std::string_view text) {
    while (!text.empty() && text.back() == '\0') text.remove_suffix(1);
    return text;
}

const char* path_basename(const char* path) {
    const char* slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

int wait_bounded(pid_t pid, int timeout_ms, AppMonitor& monitor) {
    constexpr int kStepMs = 20;
    for (int waited = 0; waited < timeout_ms; waited += kStepMs) {
        monitor.drain_init_events();
        int status = 0;
        const pid_t done = waitpid(pid, &status, WNOHANG | __WALL);
        if (done == pid) return status;
        if (done == -1) {
            if (errno == EINTR) continue;
            PLOGE("waitpid on injector %d", pid);
            return -1;
        }
        usleep(kStepMs * 1000);
    }
    LOGW("the injector for pid %d has not finished after %dms, leaving it to run", pid, timeout_ms);
    return -1;
}

}  // namespace

ZygoteAbiManager::ZygoteAbiManager(AppMonitor& monitor, bool is_64bit)
    : abi_name_(is_64bit ? "64" : "32"),
      program_path_(is_64bit ? "/system/bin/app_process64" : "/system/bin/app_process32"),
      monitor_(monitor) {
    const auto& module_dir = get_module_dir();
    tracer_path_ = module_dir + (is_64bit ? "/bin/zygisk-ptrace64" : "/bin/zygisk-ptrace32");
    daemon_path_ = module_dir + (is_64bit ? "/bin/zygiskd64" : "/bin/zygiskd32");
}

const Status& ZygoteAbiManager::get_status() const { return status_; }

bool ZygoteAbiManager::can_accept_confirmation() const {
    return status_.supported && status_.daemon_running && status_.daemon_pid > 0;
}

void ZygoteAbiManager::notify_injected() {
    if (can_accept_confirmation()) {
        status_.zygote_injected = true;
    }
}

void ZygoteAbiManager::notify_system_server_started() {
    counter.count = 0;
}

void ZygoteAbiManager::set_daemon_info(std::string_view info) {
    status_.daemon_info = without_trailing_nuls(info);
}

void ZygoteAbiManager::set_daemon_crashed(std::string_view error) {
    status_.daemon_running = false;
    status_.daemon_error_info = without_trailing_nuls(error);
    zygote_pids_.clear();
    pending_injections_.clear();
}

void ZygoteAbiManager::begin_injection(pid_t pid) {
    pending_injections_[pid] = status_.daemon_pid;
}

bool ZygoteAbiManager::is_pending_injection(pid_t pid) const {
    const auto it = pending_injections_.find(pid);
    return it != pending_injections_.end() && can_accept_confirmation() &&
           it->second == status_.daemon_pid;
}

bool ZygoteAbiManager::has_pending_injections() const {
    if (!can_accept_confirmation()) return false;
    for (const auto& [pid, session] : pending_injections_) {
        (void) pid;
        if (session == status_.daemon_pid) return true;
    }
    return false;
}

void ZygoteAbiManager::finish_injection(pid_t pid, int result) {
    auto it = pending_injections_.find(pid);
    if (it == pending_injections_.end()) return;
    const pid_t session = it->second;
    pending_injections_.erase(it);
    if (can_accept_confirmation() && session == status_.daemon_pid && WIFEXITED(result) &&
        WEXITSTATUS(result) == TRACE_OK && get_program(pid) == program_path_) {
        zygote_pids_.insert(pid);
        status_.zygote_injected = true;
    } else {
        LOGW("zygote %d injection not confirmed: %s", pid, parse_status(result).c_str());
        if (zygote_pids_.empty()) status_.zygote_injected = false;
    }
}

bool ZygoteAbiManager::notify_reaped(pid_t pid) {
    const bool pending = pending_injections_.erase(pid) != 0;
    const bool confirmed = zygote_pids_.erase(pid) != 0;
    if ((pending || confirmed) && zygote_pids_.empty()) {
        status_.zygote_injected = false;
    }
    return pending || confirmed;
}

std::vector<pid_t> ZygoteAbiManager::recovery_candidates() {
    monitor_.reap_finished_injectors();
    std::vector<pid_t> candidates;
    for (auto pid : find_processes_by_exe(program_path_)) {
        if (get_ppid(pid) != 1 || !is_zygote_cmdline(pid) || zygote_pids_.count(pid) ||
            is_pending_injection(pid) || get_tracer_pid(pid) > 0 ||
            has_library_mapped(pid, "libzygisk.so")) {
            continue;
        }
        candidates.push_back(pid);
    }
    return candidates;
}

bool ZygoteAbiManager::is_in_crash_loop() {
    struct timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec - counter.last_start_time.tv_sec < ZygoteAbiManager::CRASH_LOOP_WINDOW_SECONDS) {
        counter.count++;
    } else {
        counter.count = 1;
    }
    counter.last_start_time = now;
    return counter.count >= ZygoteAbiManager::CRASH_LOOP_RETRY_COUNT;
}

bool ZygoteAbiManager::ensure_daemon_created(bool* started) {
    if (started) *started = false;
    if (status_.daemon_pid != -1 && kill(status_.daemon_pid, 0) == -1 && errno == ESRCH) {
        status_.daemon_pid = -1;
        status_.daemon_running = false;
        zygote_pids_.clear();
        pending_injections_.clear();
    }
    if (status_.daemon_pid == -1) {
        zygote_pids_.clear();
        pending_injections_.clear();
        auto pid = fork();
        if (pid < 0) {
            PLOGE("create daemon (abi=%s)", abi_name_);
            return false;
        }
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() == 1) _exit(1);

            execl(daemon_path_.c_str(), daemon_path_.c_str(), "--workdir",
                  zygiskd::GetTmpPath().c_str(), nullptr);
            PLOGE("exec daemon %s", daemon_path_.c_str());
            _exit(1);
        }
        status_.supported = true;
        status_.daemon_pid = pid;
        status_.daemon_running = true;
        if (started) *started = true;
    }
    return status_.daemon_running;
}

const char* ZygoteAbiManager::check_and_prepare_injection() {
    if (is_in_crash_loop()) {
        monitor_.request_stop("zygote crashed");
        return nullptr;
    }
    status_.zygote_injected = false;
    if (!ensure_daemon_created()) {
        monitor_.request_stop("daemon not running");
        return nullptr;
    }
    return tracer_path_.c_str();
}

const char* ZygoteAbiManager::prepare_aux_injection() {
    return ensure_daemon_created() ? tracer_path_.c_str() : nullptr;
}

bool ZygoteAbiManager::handle_daemon_exit_if_match(int pid, int process_status) {
    if (status_.supported && pid == status_.daemon_pid) {
        auto status_str = parse_status(process_status);
        LOGW("ZygoteAbiManager: daemon%s (pid %d) exited: %s", abi_name_, pid, status_str.c_str());
        status_.daemon_running = false;
        status_.daemon_pid = -1;
        zygote_pids_.clear();
        pending_injections_.clear();
        if (status_.daemon_error_info.empty()) {
            status_.daemon_error_info = status_str;
        }
        monitor_.update_status();
        return true;
    }
    return false;
}

ZygoteAbiManager::AttachResult ZygoteAbiManager::attach_running(pid_t pid, const char* mode_flag,
                                                                const char* what) {
    LOGI("rearm: attaching to running %s (pid %d)", what, pid);
    auto child = fork();
    if (child == -1) {
        PLOGE("fork injector for %s", what);
        return AttachResult::Failed;
    }
    if (child == 0) {
        execl(tracer_path_.c_str(), path_basename(tracer_path_.c_str()), "trace",
              std::to_string(pid).c_str(), mode_flag, nullptr);
        PLOGE("exec injector for %s", what);
        _exit(TRACE_FAILED);
    }

    const int status = wait_bounded(child, kAttachTimeoutMs, monitor_);
    if (status == -1) return AttachResult::Failed;
    if (!WIFEXITED(status)) {
        LOGE("rearm: the injector for %s (pid %d) died: %s", what, pid,
             parse_status(status).c_str());
        return AttachResult::Failed;
    }
    switch (WEXITSTATUS(status)) {
    case TRACE_OK:
        return AttachResult::Injected;
    case TRACE_DEFERRED:
        return strcmp(mode_flag, "--recover") == 0 ? AttachResult::Deferred : AttachResult::Failed;
    case TRACE_MAPPED_ONLY:
        LOGE("rearm: %s (pid %d) took our library but got no hooks", what, pid);
        return AttachResult::Failed;
    default:
        LOGE("rearm: the injector for %s (pid %d) failed", what, pid);
        return AttachResult::Failed;
    }
}

RearmResult ZygoteAbiManager::rearm(bool* system_server_running, bool recovery_only) {
    monitor_.reap_finished_injectors();
    if (system_server_running) *system_server_running = false;
    bool daemon_started = false;
    if (!ensure_daemon_created(&daemon_started)) {
        LOGE("rearm: daemon%s is not running", abi_name_);
        return RearmResult::Failed;
    }

    pid_t system_server_pid = -1;
    std::vector<pid_t> zygote_pids;
    for (auto pid : find_processes_by_exe(program_path_)) {
        if (get_ppid(pid) == 1) {
            if (is_zygote_cmdline(pid)) {
                zygote_pids.push_back(pid);
            } else {
                LOGI("rearm: %s (pid %d) is not a zygote, skipping", program_path_.c_str(), pid);
            }
        } else if (get_comm(pid) == "system_server") {
            system_server_pid = pid;
        }
    }
    if (system_server_running) *system_server_running = (system_server_pid != -1);

    if (zygote_pids.empty()) {
        LOGI("rearm: no running zygote for %s, nothing to attach", program_path_.c_str());
        return RearmResult::NoZygote;
    }

    status_.supported = true;

    for (auto it = zygote_pids_.begin(); it != zygote_pids_.end();) {
        const bool live = std::find(zygote_pids.begin(), zygote_pids.end(), *it) != zygote_pids.end();
        it = live ? std::next(it) : zygote_pids_.erase(it);
    }

    std::vector<pid_t> bare_targets;
    bool any_zygote_was_bare = false;
    bool armed_any = false;
    bool hooked_any = false;
    bool injecting_any = false;
    bool deferred_any = false;
    bool any_failed = false;

    for (auto pid : zygote_pids) {
        if (zygote_pids_.count(pid) != 0 || has_library_mapped(pid, "libzygisk.so")) {
            LOGI("rearm: zygote (pid %d) is already injected, skipping", pid);
            zygote_pids_.insert(pid);
            hooked_any = true;
            continue;
        }
        if (is_pending_injection(pid)) {
            LOGI("rearm: zygote (pid %d) has an injector in flight, leaving it alone", pid);
            injecting_any = true;
            continue;
        }
        const pid_t tracer = get_tracer_pid(pid);
        const char state = get_process_state(pid);
        if (tracer < 0 || state == '\0') {
            continue;
        }
        if (tracer > 0 || state == 'T' || state == 't') {
            LOGI("rearm: zygote (pid %d) is traced or stopped (tracer=%d, state=%c), leaving it alone",
                 pid, tracer, state);
            if (recovery_only) {
                deferred_any = true;
            } else {
                injecting_any = true;
            }
            continue;
        }
        any_zygote_was_bare = true;
        if (recovery_only && !is_zygote_idle(pid)) {
            deferred_any = true;
            continue;
        }
        bare_targets.push_back(pid);
    }

    if (!bare_targets.empty()) {
        if (hooked_any || injecting_any) {
            LOGI("rearm: keeping live module snapshot; changes require a zygote restart");
        } else if (!daemon_started && !zygiskd::RefreshModules()) {
            LOGW("rearm: daemon%s could not refresh its module snapshot", abi_name_);
        }

        for (auto pid : bare_targets) {
            const pid_t tracer = get_tracer_pid(pid);
            if (tracer != 0) {
                LOGI("rearm: zygote (pid %d) became traced/gone (tracer=%d), skipping attach", pid,
                     tracer);
                if (recovery_only) {
                    deferred_any = true;
                } else if (tracer > 0) {
                    injecting_any = true;
                }
                continue;
            }
            const auto result =
                attach_running(pid, recovery_only ? "--recover" : "--standalone", "zygote");
            if (result == AttachResult::Injected) {
                armed_any = true;
                zygote_pids_.insert(pid);
            } else if (result == AttachResult::Deferred) {
                deferred_any = true;
            } else {
                any_failed = true;
            }
        }
    }

    if (armed_any || hooked_any) {
        status_.zygote_injected = true;
    } else if (!injecting_any) {
        status_.zygote_injected = false;
    }

    if (!recovery_only) {
        if (system_server_pid == -1) {
            LOGI("rearm: no running system_server");
        } else if (!armed_any) {
            LOGI("rearm: no bare zygote was newly armed, leaving system_server (pid %d) alone",
                 system_server_pid);
        } else if (get_tracer_pid(system_server_pid) != 0) {
            LOGI("rearm: system_server (pid %d) is already traced or gone, skipping",
                 system_server_pid);
        } else if (attach_running(system_server_pid, "--system_server", "system_server") !=
                   AttachResult::Injected) {
            any_failed = true;
        }
    }

    monitor_.update_status();
    if (any_failed && !armed_any) return RearmResult::Failed;
    if (deferred_any && !armed_any) return RearmResult::Deferred;
    if (armed_any) return RearmResult::Injecting;
    if (!any_zygote_was_bare && injecting_any) return RearmResult::Injecting;
    return RearmResult::AlreadyHooked;
}
