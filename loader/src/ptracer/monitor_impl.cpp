#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>

#include "daemon.hpp"
#include "files.hpp"
#include "init_bridge_protocol.hpp"
#include "logging.hpp"
#include "monitor.hpp"
#include "utils.hpp"

namespace {

const char *path_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

bool matches_elf_bitness(pid_t pid) {
    const std::string exe_path = "/proc/" + std::to_string(pid) + "/exe";
    const int fd = open(exe_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    unsigned char ident[EI_NIDENT] = {};
    const ssize_t n = read(fd, ident, sizeof(ident));
    close(fd);
    if (n < 5 || memcmp(ident, ELFMAG, SELFMAG) != 0) return false;
    constexpr unsigned char kExpectedClass = (sizeof(void *) == 8) ? ELFCLASS64 : ELFCLASS32;
    return ident[EI_CLASS] == kExpectedClass;
}

bool is_init_agent_enabled() {
    const auto cfg_path = zygiskd::GetTmpPath() + "/config.prop";
    auto cfg_file = xopen_file(cfg_path.c_str(), "r");
    if (cfg_file == nullptr) return true;
    bool enabled = true;
    file_readline(false, cfg_file.get(), [&](std::string_view line_view) -> bool {
        while (!line_view.empty() &&
               (line_view.back() == '\r' || line_view.back() == '\n' || line_view.back() == ' ' ||
                line_view.back() == '\t')) {
            line_view.remove_suffix(1);
        }
        if (line_view.starts_with("init_agent=")) {
            enabled = (line_view != "init_agent=0");
        }
        return true;
    });
    return enabled;
}

}  // namespace

// --- AppMonitor Method Implementations ---

AppMonitor::AppMonitor()
    : event_loop_(),
      socket_handler_(*this),
      ptrace_handler_(*this),
      init_event_handler_(*this),
      init_event_sweep_handler_(*this),
#if defined(__LP64__)
      zygote_(*this, true),
#else
      zygote_(*this, false),
#endif
      tracing_state_(TRACING) {
}

AppMonitor::~AppMonitor() {
    // Closing the receiver cannot release monitor ownership while fallback may still run.
    init_event_handler_.Close();
}

AppMonitor::MonitorLock::~MonitorLock() {
    if (fd >= 0) close(fd);
}

ZygoteAbiManager &AppMonitor::get_abi_manager() { return zygote_; }

TracingState AppMonitor::get_tracing_state() const { return tracing_state_; }

void AppMonitor::set_tracing_state(TracingState state) { tracing_state_ = state; }

bool AppMonitor::acquire_lock() {
    const std::string path = zygiskd::GetTmpPath() + init_bridge::kLockName;
    ownership_.fd = open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (ownership_.fd < 0 || flock(ownership_.fd, LOCK_EX | LOCK_NB) == -1) {
        PLOGE("acquire monitor ownership");
        return false;
    }
    return true;
}

bool AppMonitor::publish_ready() {
    // Publish the control socket only after the selected init backend is ready so
    // `wait_for_monitor()` / `ctl` never observes a blind monitor.
    if (!socket_handler_.Init() || !event_loop_.RegisterHandler(socket_handler_, EPOLLIN | EPOLLET)) {
        return false;
    }
    update_status();
    return true;
}

bool AppMonitor::enter_ptrace_fallback(std::string reason, bool attempted_agent,
                                       bool allow_mapped_fallback) {
    if (init_event_handler_.GetFd() >= 0) event_loop_.UnregisterHandler(init_event_handler_);
    init_event_handler_.Close();
    if (!allow_mapped_fallback && has_library_mapped(1, init_bridge::kBridgeLibName)) {
        LOGE("cannot fall back to ptrace while init bridge remains mapped");
        return false;
    }
    // Retry briefly on EPERM in case a previous monitor just exited and the kernel
    // is still tearing down its ptrace attachment on PID 1.
    bool seized = false;
    if (get_tracer_pid(1) <= 0) {
        for (int attempt = 0; attempt < 20; ++attempt) {
            if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == 0) {
                seized = true;
                break;
            }
            if (errno != EPERM) break;
            usleep(25 * 1000);
        }
    }
    if (!seized) {
        LOGE("cannot enter init ptrace backend after: %s", reason.c_str());
        return false;
    }
    init_backend_ = InitBackend::Ptrace;
    ptrace_fallback_ = attempted_agent;
    if (attempted_agent) {
        LOGW("init bridge fallback to ptrace: %s", reason.c_str());
    } else {
        LOGI("using init ptrace backend: %s", reason.c_str());
    }
    return publish_ready();
}

void AppMonitor::write_abi_status_section(std::string &status_text, const Status &daemon_status) {
    auto abi_name = this->zygote_.abi_name_;
    if (daemon_status.supported) {
        status_text += "zygote_";
        status_text += abi_name;
        status_text += "_status=";
        if (tracing_state_ != TRACING)
            status_text += "unknown";
        else if (daemon_status.zygote_injected)
            status_text += "injected";
        else
            status_text += "not_injected";
        status_text += "\ndaemon_";
        status_text += abi_name;
        status_text += "_status=";
        if (tracing_state_ == EXITING) {
            status_text += "exited";
        } else if (daemon_status.daemon_running) {
            status_text += "running";
            if (!daemon_status.daemon_info.empty()) {
                status_text += "\n";
                status_text += daemon_status.daemon_info;
            }
        } else {
            status_text += "crashed";
            if (!daemon_status.daemon_error_info.empty()) {
                status_text += "\ndaemon_";
                status_text += abi_name;
                status_text += "_error=";
                status_text += daemon_status.daemon_error_info;
            }
        }
    }
}

void AppMonitor::update_status() {
    const auto &d_status = zygote_.get_status();

    const char *monitor_icon = (tracing_state_ == TRACING) ? "OK" : "NO";
    bool abi_ok = d_status.supported && d_status.daemon_running && d_status.zygote_injected;
    const char *abi_icon = abi_ok ? "OK" : "NO";

    const char *abi_pretty;
    if (strcmp(zygote_.abi_name_, "64") == 0) {
        abi_pretty = "64-bit";
    } else if (strcmp(zygote_.abi_name_, "32") == 0) {
        abi_pretty = "32-bit";
    } else {
        abi_pretty = zygote_.abi_name_;
    }

    std::string runtime_status;
    runtime_status.reserve(256);
    runtime_status += pre_section_;
    if (!pre_section_.empty() && pre_section_.back() != '\n') {
        runtime_status += '\n';
    }
    runtime_status += "description=[Monitor: ";
    runtime_status += monitor_icon;
    runtime_status += ", NyaZygisk ";
    runtime_status += abi_pretty;
    runtime_status += ": ";
    runtime_status += abi_icon;
    runtime_status += "] ";
    runtime_status += post_section_;
    if (!post_section_.empty() && post_section_.back() != '\n') {
        runtime_status += '\n';
    } else if (post_section_.empty()) {
        runtime_status += '\n';
    }

    std::string installed_status = runtime_status;
    installed_status.reserve(512);
    installed_status += "monitor_status=";
    switch (tracing_state_) {
    case TRACING:
        installed_status += (init_backend_ == InitBackend::Agent) ? "agent" : "tracing";
        break;
    case STOPPING:
        [[fallthrough]];
    case STOPPED:
        installed_status += "stopped";
        break;
    case EXITING:
        installed_status += "exited";
        break;
    }
    if (tracing_state_ != TRACING && !monitor_stop_reason_.empty()) {
        installed_status += "\nmonitor_stop_reason=";
        installed_status += monitor_stop_reason_;
    }
    installed_status += '\n';
    write_abi_status_section(installed_status, d_status);
    installed_status += '\n';

    if (installed_status == last_written_status_) {
        return;
    }
    last_written_status_ = installed_status;

    if (!atomic_write_file(prop_path_, installed_status)) {
        LOGE("Failed to write runtime module.prop: %s", prop_path_.c_str());
    }

    const auto module_prop = get_module_dir() + "/module.prop";
    bool should_write_installed_prop = true;
    if (initial_version_code_ >= 0) {
        auto cur_file = xopen_file(module_prop.c_str(), "r");
        if (cur_file != nullptr) {
            file_readline(false, cur_file.get(), [&](std::string_view line_view) -> bool {
                if (line_view.starts_with("versionCode=")) {
                    std::string code_str(line_view.substr(12));
                    while (!code_str.empty() && (code_str.back() == '\r' || code_str.back() == '\n' ||
                                                 code_str.back() == ' ' || code_str.back() == '\t')) {
                        code_str.pop_back();
                    }
                    char *end_ptr = nullptr;
                    long disk_code = strtol(code_str.c_str(), &end_ptr, 10);
                    if (end_ptr != code_str.c_str() && disk_code > initial_version_code_) {
                        LOGI("module.prop updated by external installer (disk: %ld > memory: %ld); skip overwriting",
                             disk_code, initial_version_code_);
                        should_write_installed_prop = false;
                        return false;
                    }
                }
                return true;
            });
        }
    }

    if (should_write_installed_prop) {
        if (!atomic_write_file(module_prop, runtime_status)) {
            LOGE("Failed to write installed module.prop: %s", module_prop.c_str());
        }
    }
}

bool AppMonitor::load_status_metadata() {
    prop_path_ = zygiskd::GetTmpPath() + "/module.prop";
    int fd = open(prop_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        close(fd);
    } else {
        PLOGE("create runtime module.prop");
    }
    const auto module_prop = get_module_dir() + "/module.prop";
    auto orig_prop = xopen_file(module_prop.c_str(), "r");
    if (orig_prop == nullptr) {
        PLOGE("open %s", module_prop.c_str());
        return false;
    }
    pre_section_ = "";
    post_section_ = "";
    initial_version_code_ = -1;
    bool post = false;
    auto is_generated_key = [](std::string_view line) {
        return line.starts_with("monitor_status=") || line.starts_with("monitor_stop_reason=") ||
               line.starts_with("zygote_") || line.starts_with("daemon_");
    };
    file_readline(false, orig_prop.get(), [&](std::string_view line_view) -> bool {
        std::string line(line_view);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (line.find_first_not_of(" \t") == std::string::npos) return true;
        if (is_generated_key(line)) return true;
        if (line.starts_with("versionCode=")) {
            std::string code_str = line.substr(12);
            char *end_ptr = nullptr;
            long val = strtol(code_str.c_str(), &end_ptr, 10);
            if (end_ptr != code_str.c_str()) {
                initial_version_code_ = val;
            }
        }
        if (line.starts_with("description=")) {
            if (post) return true;
            post = true;
            std::string desc_val = line.substr(12);
            bool cleaning = true;
            while (cleaning) {
                cleaning = false;
                if (desc_val.starts_with("[Monitor:")) {
                    auto closing_bracket = desc_val.find(']');
                    if (closing_bracket != std::string::npos) {
                        desc_val = desc_val.substr(closing_bracket + 1);
                        cleaning = true;
                    }
                }
                if (!desc_val.empty()) {
                    size_t first_valid = desc_val.find_first_not_of("= \t");
                    if (first_valid == std::string::npos) {
                        desc_val = "";
                    } else if (first_valid > 0) {
                        desc_val = desc_val.substr(first_valid);
                        cleaning = true;
                    }
                }
            }
            post_section_ += desc_val;
        } else {
            if (post) {
                if (!post_section_.empty()) post_section_ += "\n";
                post_section_ += line;
            } else {
                if (!pre_section_.empty()) pre_section_ += "\n";
                pre_section_ += line;
            }
        }
        return true;
    });
    update_status();
    return true;
}

bool AppMonitor::sync_zn_targets() {
    std::vector<ZnTargetRule> rules;
    std::string targets_blob;
    std::vector<std::string> seen_lines;

    auto append_target_line = [&](const std::string &line) {
        for (const auto &existing : seen_lines) {
            if (existing == line) return;
        }
        seen_lines.push_back(line);
        targets_blob += line;
        targets_blob.push_back('\n');
    };

    DIR *modules_dir = opendir("/data/adb/modules");
    if (modules_dir != nullptr) {
        struct dirent *entry = nullptr;
        while ((entry = readdir(modules_dir)) != nullptr) {
            if (entry->d_name[0] == '.') continue;
            const std::string mod_dir = std::string("/data/adb/modules/") + entry->d_name;
            struct stat st{};
            if (stat((mod_dir + "/disable").c_str(), &st) == 0 ||
                stat((mod_dir + "/remove").c_str(), &st) == 0) {
                continue;
            }
            const std::string cfg_path = mod_dir + "/zn_modules.txt";
            int fd = open(cfg_path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0) continue;
            std::string content;
            char buf[4096];
            ssize_t n = 0;
            while ((n = read(fd, buf, sizeof(buf))) > 0) {
                content.append(buf, static_cast<size_t>(n));
            }
            close(fd);

            size_t pos = 0;
            while (pos < content.size()) {
                size_t end = content.find('\n', pos);
                if (end == std::string::npos) end = content.size();
                std::string_view line(content.data() + pos, end - pos);
                pos = end + 1;
                if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

                std::vector<std::string_view> tokens;
                size_t i = 0;
                while (i < line.size()) {
                    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
                    if (i >= line.size() || line[i] == '#') break;
                    size_t tok_start = i;
                    while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
                    tokens.push_back(line.substr(tok_start, i - tok_start));
                }
                if (tokens.size() < 2) continue;

                for (std::string_view tok : tokens) {
                    bool is_path = false;
                    std::string_view val;
                    if (tok.starts_with("name=")) {
                        val = tok.substr(5);
                    } else if (tok.starts_with("path=")) {
                        is_path = true;
                        val = tok.substr(5);
                    } else {
                        continue;
                    }
                    if (val.empty()) continue;
                    if (val == "zygote" || val == "zygote64" || val == "zygote32" ||
                        val == "init" || val == "/system/bin/init" || val == "/init") {
                        continue;
                    }

                    ZnTargetRule rule;
                    rule.is_path = is_path;
                    rule.raw.assign(val.data(), val.size());
                    if (is_path) {
                        char resolved[PATH_MAX];
                        if (realpath(rule.raw.c_str(), resolved) != nullptr) {
                            rule.canonical = resolved;
                        }
                        append_target_line("path=" + rule.raw);
                        if (!rule.canonical.empty() && rule.canonical != rule.raw) {
                            append_target_line("path=" + rule.canonical);
                        }
                    } else {
                        append_target_line("name=" + rule.raw);
                    }
                    rules.push_back(std::move(rule));
                }
            }
        }
        closedir(modules_dir);
    }

    zn_targets_ = std::move(rules);
    const bool changed_since_first = targets_synced_once_ && (targets_blob != last_targets_blob_);
    if (!targets_synced_once_ || targets_blob != last_targets_blob_) {
        const std::string targets_path = zygiskd::GetTmpPath() + init_bridge::kTargetsFileName;
        if (!atomic_write_file(targets_path, targets_blob)) {
            LOGW("failed to write %s", targets_path.c_str());
        } else {
            last_targets_blob_ = std::move(targets_blob);
            targets_synced_once_ = true;
        }
    }
    return changed_since_first;
}

bool AppMonitor::matches_zn_target(std::string_view clean_prog) const {
    if (clean_prog.empty() || zn_targets_.empty()) return false;
    const size_t slash = clean_prog.rfind('/');
    const std::string_view base =
        (slash == std::string_view::npos) ? clean_prog : clean_prog.substr(slash + 1);

    std::string prog_canonical;
    bool prog_canonical_checked = false;
    auto get_prog_canonical = [&]() -> const std::string & {
        if (!prog_canonical_checked) {
            prog_canonical_checked = true;
            char resolved[PATH_MAX];
            std::string prog_str(clean_prog);
            if (realpath(prog_str.c_str(), resolved) != nullptr) {
                prog_canonical = resolved;
            }
        }
        return prog_canonical;
    };

    for (const auto &rule : zn_targets_) {
        if (!rule.is_path) {
            if (base == rule.raw) return true;
            continue;
        }
        if (clean_prog == rule.raw) return true;
        if (!rule.canonical.empty() && clean_prog == rule.canonical) return true;
        std::string lazy_canonical;
        if (rule.canonical.empty()) {
            char resolved[PATH_MAX];
            if (realpath(rule.raw.c_str(), resolved) != nullptr) {
                lazy_canonical = resolved;
                if (clean_prog == lazy_canonical) return true;
            }
        }
        const std::string &prog_res = get_prog_canonical();
        if (!prog_res.empty()) {
            if (prog_res == rule.raw) return true;
            if (!rule.canonical.empty() && prog_res == rule.canonical) return true;
            if (!lazy_canonical.empty() && prog_res == lazy_canonical) return true;
        }
    }
    return false;
}

bool AppMonitor::prepare_environment() { return acquire_lock() && load_status_metadata(); }

void AppMonitor::run() {
    if (!event_loop_.Init()) return;
    if (!ptrace_handler_.Init()) {
        LOGE("failed to initialise the child-process signal handler, exiting...");
        return;
    }
    if (!event_loop_.RegisterHandler(ptrace_handler_, EPOLLIN | EPOLLET)) return;
    if (!init_event_sweep_handler_.Init() ||
        !event_loop_.RegisterHandler(init_event_sweep_handler_, EPOLLIN | EPOLLET)) {
        return;
    }

    sync_zn_targets();

    const std::string bridge =
        zygiskd::GetTmpPath() + (sizeof(void *) == 8 ? "/lib64/" : "/lib/") +
        init_bridge::kBridgeLibName;
    const bool bridge_mapped_in_init = has_library_mapped(1, init_bridge::kBridgeLibName);

    if (!is_init_agent_enabled() && !bridge_mapped_in_init) {
        if (enter_ptrace_fallback("init_agent=0 in config.prop", false)) event_loop_.Loop();
        return;
    }
    if (access(bridge.c_str(), R_OK) != 0) {
        if (enter_ptrace_fallback("bridge library unavailable", false)) event_loop_.Loop();
        return;
    }
    if (!init_event_handler_.Init() ||
        !event_loop_.RegisterHandler(init_event_handler_, EPOLLIN | EPOLLET)) {
        if (enter_ptrace_fallback("init event receiver unavailable", true)) event_loop_.Loop();
        return;
    }

    const std::string tracer =
        get_module_dir() + (sizeof(void *) == 8 ? "/bin/zygisk-ptrace64" : "/bin/zygisk-ptrace32");
    init_injector_ = fork();
    if (init_injector_ == 0) {
        execl(tracer.c_str(), path_basename(tracer.c_str()), "trace", "1", "--init-agent", nullptr);
        PLOGE("execute init lifecycle injector %s", tracer.c_str());
        _exit(127);
    }
    if (init_injector_ < 0) {
        PLOGE("fork init lifecycle injector");
        if (enter_ptrace_fallback("fork init injector failed", true)) event_loop_.Loop();
        return;
    }
    event_loop_.Loop();
}

void AppMonitor::finish_bootstrap(int status) {
    init_injector_ = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != TRACE_OK) {
        const bool allow_mapped_fallback =
            WIFEXITED(status) && WEXITSTATUS(status) == TRACE_MAPPED_ONLY;
        if (!enter_ptrace_fallback("bootstrap " + parse_status(status), true,
                                   allow_mapped_fallback)) {
            event_loop_.Stop();
        }
        return;
    }
    if (get_tracer_pid(1) > 0) {
        LOGE("bootstrap exited but PID 1 is still traced; refusing readiness");
        event_loop_.Stop();
        return;
    }
    init_backend_ = InitBackend::Agent;
    if (!publish_ready()) {
        event_loop_.Stop();
        return;
    }
    LOGI("init lifecycle bridge installed and PID 1 detached");
    schedule_recovery();
}

void AppMonitor::schedule_recovery() {
    if (init_backend_ == InitBackend::Agent && tracing_state_ == TRACING && recovery_.schedule()) {
        LOGI("watching for a missed zygote in a bounded recovery window");
    }
}

void AppMonitor::sweep_recovery() {
    if (init_backend_ != InitBackend::Agent || tracing_state_ != TRACING) {
        recovery_.cancel();
        return;
    }
    recovery_.tick(zygote_);
}

void AppMonitor::request_start() {
    if (tracing_state_ == STOPPING) {
        tracing_state_ = TRACING;
        monitor_stop_reason_.clear();
    } else if (tracing_state_ == STOPPED) {
        if (init_backend_ == InitBackend::Ptrace &&
            ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
            PLOGE("seize init");
            return;
        }
        LOGI("start monitoring init");
        tracing_state_ = TRACING;
        monitor_stop_reason_.clear();
    }
    update_status();
}

void AppMonitor::request_stop(std::string reason) {
    recovery_.cancel();
    if (tracing_state_ == TRACING) {
        LOGI("stop tracing requested");
        tracing_state_ = STOPPING;
        monitor_stop_reason_ = std::move(reason);
        if (init_backend_ == InitBackend::Ptrace) {
            ptrace_handler_.InterruptAll();
        } else {
            ptrace_handler_.InterruptCandidatesAndStubs();
            tracing_state_ = STOPPED;
        }
        update_status();
    }
}

void AppMonitor::request_exit() {
    LOGI("prepare for exit ...");
    recovery_.cancel();
    std::string sock_path = zygiskd::GetTmpPath() + "/" + AppMonitor::SOCKET_NAME;
    unlink(sock_path.c_str());
    tracing_state_ = EXITING;
    monitor_stop_reason_ = "user requested";
    update_status();
    event_loop_.Stop();
}

RearmResult AppMonitor::request_rearm() {
    LOGI("rearm requested");

    const bool targets_changed = sync_zn_targets();
    if (targets_changed && init_backend_ == InitBackend::Agent && init_injector_ <= 0 &&
        get_tracer_pid(1) <= 0 && has_library_mapped(1, init_bridge::kBridgeLibName)) {
        const std::string tracer = get_module_dir() +
                                   (sizeof(void *) == 8 ? "/bin/zygisk-ptrace64"
                                                        : "/bin/zygisk-ptrace32");
        if (fork_dont_care() == 0) {
            execl(tracer.c_str(), path_basename(tracer.c_str()), "trace", "1", "--init-agent",
                  nullptr);
            _exit(127);
        }
    }

    if (tracing_state_ != TRACING) {
        request_start();
    }

    auto result = zygote_.rearm();
    if (result == RearmResult::Failed) {
        request_stop("rearm failed");
        return result;
    }

    update_status();
    return result;
}

void AppMonitor::notify_init_detached() {
    tracing_state_ = STOPPED;
    LOGI("stop tracing init");
    update_status();
}

void AppMonitor::drain_init_events() {
    if (init_event_handler_.GetFd() >= 0) init_event_handler_.HandleEvent(event_loop_, EPOLLIN);
}

void AppMonitor::reap_finished_injectors() { ptrace_handler_.ReapFinishedInjectors(); }

// --- SocketHandler Method Implementations ---

int AppMonitor::SocketHandler::GetFd() { return sock_fd_; }
AppMonitor::SocketHandler::~SocketHandler() {
    if (sock_fd_ >= 0) close(sock_fd_);
}

bool AppMonitor::SocketHandler::Init() {
    sock_fd_ = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sock_fd_ == -1) {
        PLOGE("socket create");
        return false;
    }
    struct sockaddr_un addr{
        .sun_family = AF_UNIX,
        .sun_path = {0},
    };
    int path_len = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s",
                            zygiskd::GetTmpPath().c_str(), AppMonitor::SOCKET_NAME);
    if (path_len < 0 || static_cast<size_t>(path_len) >= sizeof(addr.sun_path)) {
        LOGE("control socket path too long");
        return false;
    }
    socklen_t socklen = sizeof(sa_family_t) + strlen(addr.sun_path);
    if (unlink(addr.sun_path) == -1 && errno != ENOENT) {
        PLOGE("unlink stale control socket %s", addr.sun_path);
    }
    if (bind(sock_fd_, (struct sockaddr *) &addr, socklen) == -1) {
        PLOGE("bind socket");
        return false;
    }
    if (chmod(addr.sun_path, 0600) == -1) {
        PLOGE("chmod control socket %s", addr.sun_path);
    }
    return true;
}

void AppMonitor::SocketHandler::HandleEvent([[maybe_unused]] EventLoop &loop, uint32_t) {
    constexpr int kMaxPayloadLen = 65536;
    for (;;) {
        buf_.resize(sizeof(MsgHead));
        MsgHead &msg_header = *reinterpret_cast<MsgHead *>(buf_.data());
        ssize_t nread = recv(sock_fd_, &msg_header, sizeof(MsgHead), MSG_PEEK | MSG_TRUNC);
        if (nread == -1) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            PLOGE("SocketHandler: recv(peek)");
            break;
        }
        size_t real_size = 0;
        if (msg_header.cmd == Command::DAEMON_SET_INFO ||
            msg_header.cmd == Command::DAEMON_SET_ERROR_INFO) {
            if (static_cast<size_t>(nread) < sizeof(MsgHead) ||
                msg_header.length < 0 || msg_header.length > kMaxPayloadLen) {
                LOGE("SocketHandler: invalid header for cmd %d, size %zd, length %d",
                     msg_header.cmd, nread, msg_header.length);
                recv(sock_fd_, buf_.data(), buf_.size(), 0);
                continue;
            }
            real_size = sizeof(MsgHead) + static_cast<size_t>(msg_header.length);
        } else {
            if (static_cast<size_t>(nread) != sizeof(Command)) {
                LOGE("SocketHandler: received invalid size for cmd %d, size %zd", msg_header.cmd,
                     nread);
                recv(sock_fd_, buf_.data(), buf_.size(), 0);
                continue;
            }
            real_size = sizeof(Command);
        }
        buf_.resize(real_size);
        MsgHead &full_msg = *reinterpret_cast<MsgHead *>(buf_.data());
        struct sockaddr_un peer{};
        socklen_t peer_len = sizeof(peer);
        nread = recvfrom(sock_fd_, &full_msg, real_size, 0,
                         reinterpret_cast<struct sockaddr *>(&peer), &peer_len);
        if (nread == -1) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            PLOGE("recvfrom(read)");
            break;
        }
        if (static_cast<size_t>(nread) != real_size) {
            LOGE("SocketHandler: expected %zu bytes, but received %zd", real_size, nread);
            continue;
        }

        switch (full_msg.cmd) {
        case START:
            monitor_.request_start();
            break;
        case STOP:
            monitor_.request_stop("user requested");
            break;
        case EXIT:
            monitor_.request_exit();
            break;
        case REARM: {
            auto res = monitor_.request_rearm();
            if (peer_len > static_cast<socklen_t>(sizeof(sa_family_t))) {
                auto reply = static_cast<uint8_t>(res);
                if (sendto(sock_fd_, &reply, sizeof(reply), MSG_DONTWAIT,
                           reinterpret_cast<const struct sockaddr *>(&peer), peer_len) == -1) {
                    LOGW("SocketHandler: sendto rearm reply failed: %s (%d)", strerror(errno),
                         errno);
                }
            }
            break;
        }
        case ZYGOTE_INJECTED:
            monitor_.get_abi_manager().notify_injected();
            monitor_.update_status();
            break;
        case DAEMON_SET_INFO: {
            size_t info_len = static_cast<size_t>(full_msg.length);
            while (info_len > 0 && full_msg.data[info_len - 1] == '\0') info_len--;
            monitor_.get_abi_manager().set_daemon_info({full_msg.data, info_len});
            monitor_.update_status();
            break;
        }
        case DAEMON_SET_ERROR_INFO: {
            size_t error_len = static_cast<size_t>(full_msg.length);
            while (error_len > 0 && full_msg.data[error_len - 1] == '\0') error_len--;
            monitor_.get_abi_manager().set_daemon_crashed({full_msg.data, error_len});
            monitor_.update_status();
            break;
        }
        case SYSTEM_SERVER_STARTED:
            monitor_.get_abi_manager().notify_system_server_started();
            LOGV("system server started, crash-loop counter cleared");
            break;
        }
    }
}

// --- InitEventSweepHandler Method Implementations ---

AppMonitor::InitEventSweepHandler::~InitEventSweepHandler() {
    if (timer_fd_ >= 0) close(timer_fd_);
}

bool AppMonitor::InitEventSweepHandler::Init() {
    timer_fd_ = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timer_fd_ == -1) {
        PLOGE("create init candidate expiry timer");
        return false;
    }
    itimerspec timer{};
    timer.it_interval.tv_nsec = 200 * 1000 * 1000L;
    timer.it_value = timer.it_interval;
    if (timerfd_settime(timer_fd_, 0, &timer, nullptr) == -1) {
        PLOGE("arm init candidate expiry timer");
        return false;
    }
    return true;
}

int AppMonitor::InitEventSweepHandler::GetFd() { return timer_fd_; }

void AppMonitor::InitEventSweepHandler::HandleEvent(EventLoop &, uint32_t) {
    uint64_t expirations = 0;
    while (read(timer_fd_, &expirations, sizeof(expirations)) == sizeof(expirations)) {
    }
    monitor_.ptrace_handler_.SweepCandidates();
    monitor_.sweep_recovery();
}

// --- InitEventHandler Method Implementations ---

int AppMonitor::InitEventHandler::GetFd() { return sock_fd_; }
AppMonitor::InitEventHandler::~InitEventHandler() { Close(); }

void AppMonitor::InitEventHandler::Close() {
    if (sock_fd_ >= 0) close(sock_fd_);
    sock_fd_ = -1;
}

bool AppMonitor::InitEventHandler::Init() {
    const bool selinux_enabled = access("/sys/fs/selinux/enforce", F_OK) == 0;
    int attr = -1;
    if (selinux_enabled) {
        attr = open("/proc/thread-self/attr/sockcreate", O_WRONLY | O_CLOEXEC);
        if (attr < 0) {
            const std::string fallback =
                "/proc/self/task/" + std::to_string(gettid()) + "/attr/sockcreate";
            attr = open(fallback.c_str(), O_WRONLY | O_CLOEXEC);
        }
        if (attr < 0) {
            PLOGE("open sockcreate for init event socket");
            return false;
        }
        constexpr char context[] = "u:r:init:s0";
        if (write(attr, context, sizeof(context) - 1) != sizeof(context) - 1) {
            PLOGE("write sockcreate %s", context);
            close(attr);
            return false;
        }
    }

    sock_fd_ = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    const int socket_errno = errno;
    if (attr >= 0) {
        const bool restored = write(attr, "\n", 1) == 1;
        close(attr);
        if (!restored) {
            PLOGE("restore sockcreate");
            if (sock_fd_ >= 0) {
                close(sock_fd_);
                sock_fd_ = -1;
            }
            return false;
        }
    }
    errno = socket_errno;
    if (sock_fd_ == -1) {
        PLOGE("create init event socket");
        return false;
    }
    int passcred = 1;
    if (setsockopt(sock_fd_, SOL_SOCKET, SO_PASSCRED, &passcred, sizeof(passcred)) == -1) {
        PLOGE("setsockopt SO_PASSCRED on init event socket");
        Close();
        return false;
    }
    char name_buf[32]{};
    init_bridge::format_abstract_socket_name(zygiskd::GetTmpPath(), name_buf);
    sockaddr_un local{};
    local.sun_family = AF_UNIX;
    memcpy(local.sun_path, name_buf, init_bridge::kAbstractSocketNameLen);
    const auto len =
        static_cast<socklen_t>(sizeof(sa_family_t) + init_bridge::kAbstractSocketNameLen);
    if (bind(sock_fd_, reinterpret_cast<sockaddr *>(&local), len) == -1) {
        PLOGE("bind abstract init event socket");
        Close();
        return false;
    }
    LOGI("init event receiver listening");
    return true;
}

void AppMonitor::InitEventHandler::HandleEvent(EventLoop &, uint32_t) {
    if (sock_fd_ < 0) return;
    for (;;) {
        init_bridge::Event event{};
        sockaddr_un peer{};
        char ancillary[CMSG_SPACE(sizeof(ucred))] = {};
        iovec iov{.iov_base = &event, .iov_len = sizeof(event)};
        msghdr message{};
        message.msg_name = &peer;
        message.msg_namelen = sizeof(peer);
        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = ancillary;
        message.msg_controllen = sizeof(ancillary);
        const ssize_t received = recvmsg(sock_fd_, &message, MSG_DONTWAIT);
        if (received == -1) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) PLOGE("receive init event");
            break;
        }
        if (received != sizeof(init_bridge::Event) || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
            continue;
        ucred credentials{};
        bool authenticated = false;
        for (cmsghdr *cmsg = CMSG_FIRSTHDR(&message); cmsg; cmsg = CMSG_NXTHDR(&message, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_CREDENTIALS &&
                cmsg->cmsg_len >= CMSG_LEN(sizeof(ucred))) {
                memcpy(&credentials, CMSG_DATA(cmsg), sizeof(credentials));
                authenticated = true;
                break;
            }
        }
        if (!authenticated) continue;
        if (event.magic != init_bridge::kMagic || event.version != init_bridge::kVersion) continue;
        event.path[sizeof(event.path) - 1] = '\0';
        if (event.kind == init_bridge::BeforeExec && credentials.pid > 1 &&
            event.pid == credentials.pid && get_ppid(credentials.pid) == 1) {
            if (monitor_.tracing_state_ == TRACING) {
                const bool attached = monitor_.ptrace_handler_.adopt_exec_child(event.pid);
                LOGI("init bridge reported pre-exec pid %d (%s), attach=%d", event.pid, event.path,
                     attached);
            }
            if (message.msg_namelen > static_cast<socklen_t>(sizeof(sa_family_t))) {
                const uint8_t control = init_bridge::Proceed;
                (void) sendto(sock_fd_, &control, sizeof(control), MSG_DONTWAIT,
                              reinterpret_cast<sockaddr *>(&peer), message.msg_namelen);
            }
        } else if (event.kind == init_bridge::ChildReaped && credentials.pid == 1 &&
                   credentials.uid == 0) {
            const bool was_injected = monitor_.zygote_.get_status().zygote_injected;
            if (monitor_.zygote_.notify_reaped(event.pid)) {
                if (was_injected && !monitor_.zygote_.get_status().zygote_injected) {
                    monitor_.schedule_recovery();
                }
                monitor_.update_status();
            }
            LOGV("init bridge reaped pid %d status %d", event.pid, event.status);
        }
    }
}

// --- SigChldHandler Method Implementations ---

int AppMonitor::SigChldHandler::GetFd() { return signal_fd_; }
AppMonitor::SigChldHandler::~SigChldHandler() {
    if (signal_fd_ >= 0) close(signal_fd_);
}

void AppMonitor::SigChldHandler::InterruptAll() {
    ptrace(PTRACE_INTERRUPT, 1, 0, 0);
    InterruptCandidatesAndStubs();
}

void AppMonitor::SigChldHandler::InterruptCandidatesAndStubs() {
    for (pid_t stub_pid : stub_processes_) {
        ptrace(PTRACE_INTERRUPT, stub_pid, 0, 0);
    }
    for (pid_t cand_pid : process_) {
        ptrace(PTRACE_INTERRUPT, cand_pid, 0, 0);
    }
}

bool AppMonitor::SigChldHandler::Init() {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) == -1) {
        PLOGE("set sigprocmask");
        return false;
    }
    signal_fd_ = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (signal_fd_ == -1) {
        PLOGE("create signalfd");
        return false;
    }
    return true;
}

bool AppMonitor::SigChldHandler::adopt_exec_child(pid_t pid) {
    if (pid <= 1 || monitor_.tracing_state_ != TRACING) return false;
    if (process_.count(pid) || stub_processes_.count(pid)) return true;
    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_TRACEEXEC) == -1) {
        PLOGE("init event seize pid %d", pid);
        return false;
    }
    process_.insert(pid);
    deadlines_[pid] = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    if (get_program(pid) != get_program(1) && ptrace(PTRACE_INTERRUPT, pid, 0, 0) == 0) {
        detaching_.insert(pid);
    }
    return true;
}

void AppMonitor::SigChldHandler::ReapFinishedInjectors() {
    for (auto it = injectors_.begin(); it != injectors_.end();) {
        const pid_t injector = it->first;
        ++it;
        int status = 0;
        pid_t result;
        do {
            result = waitpid(injector, &status, WNOHANG | __WALL);
        } while (result < 0 && errno == EINTR);
        if (result == injector) handleChildEvent(injector, status);
    }
}

bool AppMonitor::SigChldHandler::handleLateExec(int pid, int &status) {
    if (!WIFSTOPPED(status)) return false;
    std::string clean_prog = get_program(pid);
    if (clean_prog.ends_with(" (deleted)")) {
        clean_prog.resize(clean_prog.size() - 10);
    }
    if (clean_prog.find("stub_zygote") != std::string::npos) {
        stub_processes_.insert(pid);
        if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC) == 0 &&
            ptrace(PTRACE_CONT, pid, 0, 0) == 0) {
            return true;
        }
        stub_processes_.erase(pid);
    } else if (clean_prog == monitor_.zygote_.program_path_ && is_zygote_cmdline(pid)) {
        monitor_.schedule_recovery();
    }
    return false;
}

void AppMonitor::SigChldHandler::SweepCandidates() {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = deadlines_.begin(); it != deadlines_.end();) {
        if (now < it->second) {
            ++it;
            continue;
        }
        const pid_t pid = it->first;
        if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) == 0) {
            detaching_.insert(pid);
        } else if (errno == ESRCH) {
            process_.erase(pid);
        } else {
            ++it;
            continue;
        }
        it = deadlines_.erase(it);
    }
}

void AppMonitor::SigChldHandler::HandleEvent(EventLoop &, uint32_t) {
    for (;;) {
        struct signalfd_siginfo fdsi;
        ssize_t s = read(signal_fd_, &fdsi, sizeof(fdsi));
        if (s == -1) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            PLOGE("read signalfd");
            break;
        }
        if (s != sizeof(fdsi) || fdsi.ssi_signo != SIGCHLD) {
            continue;
        }

        int pid;
        while ((pid = waitpid(-1, &status_, __WALL | WNOHANG)) > 0) {
            handleChildEvent(pid, status_);
        }
        if (pid == -1 && errno != ECHILD && monitor_.get_tracing_state() != STOPPED) {
            PLOGE("waitpid");
        }
    }
}

void AppMonitor::SigChldHandler::handleChildEvent(int pid, int &status) {
    // Role 1: Completion Events (init bootstrap & Zygote spawn injectors)
    if (pid == monitor_.init_injector_) {
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            monitor_.finish_bootstrap(status);
        }
        return;
    }
    if (auto it = injectors_.find(pid); it != injectors_.end()) {
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            const pid_t target = it->second;
            injectors_.erase(it);
            monitor_.zygote_.finish_injection(target, status);
            if (!monitor_.zygote_.get_status().zygote_injected) {
                monitor_.schedule_recovery();
            }
            monitor_.update_status();
        }
        return;
    }

    // Role 2: Process Factories (Init in ptrace backend and Stub Zygotes)
    if ((pid == 1 && monitor_.init_backend_ == AppMonitor::InitBackend::Ptrace) ||
        stub_processes_.count(pid)) {
        handleParentEvent(pid, status);
        return;
    }

    // Role 3: Helper Daemons
    if (monitor_.get_abi_manager().handle_daemon_exit_if_match(pid, status)) {
        return;
    }

    // Role 4 & 5: Transitioning Candidates and New Discoveries
    if (process_.count(pid)) {
        handleTracedProcess(pid, status);
    } else if (WIFSTOPPED(status)) {
        handleNewProcess(pid, status);
    } else {
        LOGV("ignoring terminal event for untracked process %d (%s)", pid,
             parse_status(status).c_str());
    }
}

void AppMonitor::SigChldHandler::handleParentEvent(int pid, int &status) {
    if (stopped_with(status, SIGTRAP, PTRACE_EVENT_FORK)) {
        long child_pid;
        if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid) != -1) {
            LOGV("parent %d forked %ld", pid, child_pid);
        } else {
            PLOGE("geteventmsg on parent %d", pid);
        }
    } else if (stopped_with(status, SIGTRAP, PTRACE_EVENT_STOP) &&
               monitor_.get_tracing_state() != TRACING) {
        if (pid == 1) {
            LOGI("init process safely paused, detaching");
            if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) PLOGE("detach init failed");
            monitor_.notify_init_detached();
        } else {
            LOGI("detaching stub process %d on monitor stop", pid);
            if (ptrace(PTRACE_DETACH, pid, 0, 0) == -1) PLOGE("detach stub %d failed", pid);
            stub_processes_.erase(pid);
        }
        return;
    } else if (pid != 1 && (WIFEXITED(status) || WIFSIGNALED(status))) {
        LOGI("stub process %d exited (status: %d)", pid, status);
        stub_processes_.erase(pid);
        return;
    }

    if (WIFSTOPPED(status)) {
        int forward_sig = 0;
        if (WPTEVENT(status) == 0) {
            int sig = WSTOPSIG(status);
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
                LOGW("suppressing stop signal %s (%d) sent to parent %d", sigabbrev_np(sig), sig,
                     pid);
            } else if (pid != 1 && sig == SIGCHLD) {
                LOGV("shielding stub process %d from SIGCHLD to prevent native crash", pid);
            } else {
                LOGW("passing signal %s (%d) through to parent %d", sigabbrev_np(sig), sig, pid);
                forward_sig = sig;
            }
        }

        if (monitor_.get_tracing_state() != TRACING) {
            if (pid == 1) {
                LOGI("detaching init on stop");
                if (ptrace(PTRACE_DETACH, 1, 0, forward_sig) == -1) PLOGE("detach init failed");
                monitor_.notify_init_detached();
            } else {
                LOGI("detaching stub process %d on stop", pid);
                if (ptrace(PTRACE_DETACH, pid, 0, forward_sig) == -1) {
                    PLOGE("detach stub %d failed", pid);
                }
                stub_processes_.erase(pid);
            }
            return;
        }

        ptrace(PTRACE_CONT, pid, 0, forward_sig);
    }
}

void AppMonitor::SigChldHandler::handleNewProcess(int pid, int status) {
    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        LOGV("ignoring already-exited unknown process %d (%s)", pid, parse_status(status).c_str());
        return;
    }

    int resume_sig = 0;
    if (WIFSTOPPED(status) && WPTEVENT(status) == 0) {
        int sig = WSTOPSIG(status);
        if (sig != SIGSTOP && sig != SIGTRAP) {
            resume_sig = sig;
        }
    }

    if (monitor_.get_tracing_state() != TRACING) {
        if (WIFSTOPPED(status)) {
            ptrace(PTRACE_DETACH, pid, 0, resume_sig);
        }
        return;
    }

    LOGV("new process %d discovered and attached", pid);
    process_.emplace(pid);
    deadlines_[pid] = std::chrono::steady_clock::now() + std::chrono::seconds(2);

    if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) == -1) {
        PLOGE("set PTRACE_O_TRACEEXEC on new process %d", pid);
    }

    ptrace(PTRACE_CONT, pid, 0, resume_sig);
}

void AppMonitor::SigChldHandler::handleTracedProcess(int pid, int &status) {
    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        process_.erase(pid);
        deadlines_.erase(pid);
        detaching_.erase(pid);
        return;
    }

    const bool exec_event = stopped_with(status, SIGTRAP, PTRACE_EVENT_EXEC);
    if (monitor_.get_tracing_state() != TRACING || (detaching_.erase(pid) > 0 && !exec_event)) {
        const bool promoted =
            monitor_.get_tracing_state() == TRACING && handleLateExec(pid, status);
        process_.erase(pid);
        deadlines_.erase(pid);
        detaching_.erase(pid);
        if (!promoted && WIFSTOPPED(status)) {
            int resume_sig = 0;
            if (WPTEVENT(status) == 0) {
                int sig = WSTOPSIG(status);
                if (sig != SIGSTOP && sig != SIGTRAP) resume_sig = sig;
            }
            ptrace(PTRACE_DETACH, pid, 0, resume_sig);
        }
        return;
    }

    bool keep_attached = false;

    if (exec_event) {
        deadlines_.erase(pid);
        detaching_.erase(pid);
        keep_attached = handleExecEvent(pid, status);
    } else if (stopped_with(status, SIGTRAP, PTRACE_EVENT_STOP)) {
        LOGV("process %d acknowledged auto-attach trap, configuring execve tracking", pid);
        if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) == -1) {
            PLOGE("set PTRACE_O_TRACEEXEC on process %d", pid);
        }
        ptrace(PTRACE_CONT, pid, 0, 0);
        keep_attached = true;
    } else if (WIFSTOPPED(status) && WPTEVENT(status) == 0) {
        int sig = WSTOPSIG(status);
        int forward_sig = (sig == SIGSTOP || sig == SIGTRAP) ? 0 : sig;
        LOGV("forwarding pre-exec signal %s (%d) to traced process %d", sigabbrev_np(sig), sig, pid);
        ptrace(PTRACE_CONT, pid, 0, forward_sig);
        keep_attached = true;
    } else {
        LOGW("traced process %d stopped with unexpected status: %s", pid,
             parse_status(status).c_str());
    }

    if (keep_attached) {
        if (exec_event) {
            process_.erase(pid);
            deadlines_.erase(pid);
        }
        return;
    }

    process_.erase(pid);
    deadlines_.erase(pid);
    if (WIFSTOPPED(status)) {
        LOGV("detaching irrelevant process %d", pid);
        ptrace(PTRACE_DETACH, pid, 0, 0);
    }
}

bool AppMonitor::SigChldHandler::handleExecEvent(int pid, int &status) {
    auto program = get_program(pid);
    LOGV("process %d executed program: %s", pid, program.c_str());

    bool handled = false;

    do {
        if (program.find("stub_zygote") != std::string::npos) {
            LOGI("detected stub zygote at %d, promoting to parent monitor", pid);
            stub_processes_.insert(pid);

            ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC);
            ptrace(PTRACE_CONT, pid, 0, 0);

            handled = true;
            break;
        }

        if (monitor_.get_tracing_state() != TRACING) {
            LOGW("ignoring potential target %d because tracing state is not TRACING", pid);
            break;
        }

        std::string clean_prog = program;
        if (clean_prog.ends_with(" (deleted)")) {
            clean_prog.resize(clean_prog.size() - 10);
        }

        bool is_zygote =
            (clean_prog == monitor_.get_abi_manager().program_path_) && is_zygote_cmdline(pid);
#if defined(__LP64__)
        bool is_hyos_spawner = (clean_prog == "/system_ext/bin/hyos_spawner" ||
                                clean_prog.ends_with("/hyos_spawner"));
#else
        bool is_hyos_spawner = false;
#endif
        bool is_zn_other = !is_zygote && !is_hyos_spawner &&
                           monitor_.matches_zn_target(clean_prog) && matches_elf_bitness(pid);

        if (!is_zygote && !is_hyos_spawner && !is_zn_other) {
            break;
        }

        const char *tracer;
        if (is_hyos_spawner || is_zn_other) {
            tracer = monitor_.get_abi_manager().prepare_aux_injection();
            if (!tracer) {
                LOGE("daemon unavailable, skipping %s %d",
                     is_hyos_spawner ? "hyos_spawner" : "native target", pid);
                break;
            }
        } else {
            tracer = monitor_.get_abi_manager().check_and_prepare_injection();
            if (tracer == nullptr) {
                LOGE("failed to prepare injector for zygote %d", pid);
                break;
            }
        }

        const char *target_label =
            is_hyos_spawner ? "hyos_spawner" : (is_zn_other ? "zn_target" : "zygote");
        LOGI("intercepted %s %d (%s), halting for injector hand-off", target_label, pid,
             clean_prog.c_str());

        kill(pid, SIGSTOP);
        ptrace(PTRACE_CONT, pid, 0, 0);
        for (;;) {
            while (waitpid(pid, &status, __WALL) == -1 && errno == EINTR) {}
            if (stopped_with(status, SIGSTOP, 0)) {
                break;
            }
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                break;
            }
            if (WIFSTOPPED(status)) {
                int sig = (WPTEVENT(status) == 0) ? WSTOPSIG(status) : 0;
                if (sig == SIGSTOP || sig == SIGTRAP) sig = 0;
                LOGV("forwarding intermediate stop %s while halting target %d",
                     parse_status(status).c_str(), pid);
                ptrace(PTRACE_CONT, pid, 0, sig);
                continue;
            }
            break;
        }

        if (stopped_with(status, SIGSTOP, 0)) {
            LOGV("target %d halted, detaching monitor to allow injector seize", pid);

            if (ptrace(PTRACE_DETACH, pid, 0, SIGSTOP) == -1) {
                PLOGE("detach target %d", pid);
            }

            if (is_hyos_spawner || is_zn_other) {
                auto p = fork_dont_care();
                if (p == 0) {
                    if (is_zn_other) {
                        execl(tracer, path_basename(tracer), "trace",
                              std::to_string(pid).c_str(), "--zn-other", nullptr);
                    } else {
                        execl(tracer, path_basename(tracer), "trace",
                              std::to_string(pid).c_str(), nullptr);
                    }
                    PLOGE("execute injector daemon");
                    kill(pid, SIGCONT);
                    _exit(1);
                } else if (p == -1) {
                    PLOGE("fork injector daemon");
                    kill(pid, SIGCONT);
                }
            } else {
                auto p = fork();
                if (p == 0) {
                    execl(tracer, path_basename(tracer), "trace", std::to_string(pid).c_str(),
                          "--spawn", nullptr);
                    PLOGE("execute injector daemon");
                    kill(pid, SIGCONT);
                    _exit(TRACE_FAILED);
                } else if (p == -1) {
                    PLOGE("fork injector daemon");
                    kill(pid, SIGCONT);
                    monitor_.schedule_recovery();
                } else {
                    injectors_[p] = pid;
                    monitor_.zygote_.begin_injection(pid);
                }
            }
            handled = true;
        } else {
            LOGE("target %d failed to enter SIGSTOP, status: %s; detaching to avoid hang", pid,
                 parse_status(status).c_str());
            ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
            if (is_zygote) monitor_.schedule_recovery();
        }

    } while (false);

    monitor_.update_status();
    return handled;
}
