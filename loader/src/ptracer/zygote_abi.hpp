#pragma once

#include <sys/types.h>

#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "main.hpp"
#include "types.hpp"

// Forward declaration to break circular dependency
class AppMonitor;

/**
 * @brief Manages all state and logic for a single target architecture (ABI).
 */
class ZygoteAbiManager {
public:
    static constexpr int CRASH_LOOP_RETRY_COUNT = 5;
    static constexpr int CRASH_LOOP_WINDOW_SECONDS = 60;

    ZygoteAbiManager(AppMonitor& monitor, bool is_64bit);

    // Public Interface for event handling
    bool handle_daemon_exit_if_match(int pid, int process_status);
    const char* check_and_prepare_injection();

    // For non-Zygote targets such as hyos_spawner: makes sure the daemon exists (the
    // target may exec before Zygote does) without touching the Zygote crash-loop
    // counter or the zygote_injected flag. Returns nullptr if the daemon is unavailable.
    const char* prepare_aux_injection();

    // Ownership tracking for asynchronous spawn and bounded recovery.
    void begin_injection(pid_t pid);
    bool is_pending_injection(pid_t pid) const;
    bool has_pending_injections() const;
    void finish_injection(pid_t pid, int result);
    bool notify_reaped(pid_t pid);
    std::vector<pid_t> recovery_candidates();

    /// Live-attach to this ABI's zygote and to system_server if they are already running
    /// and not yet injected. When recovery_only is true, uses --recover on bare idle zygotes
    /// without re-attaching system_server.
    RearmResult rearm(bool* system_server_running = nullptr, bool recovery_only = false);

    // Public methods for state modification
    const Status& get_status() const;
    void notify_injected();
    void notify_system_server_started();
    void set_daemon_info(std::string_view info);
    void set_daemon_crashed(std::string_view error);

    const char* const abi_name_;
    const std::string program_path_;

private:
    enum class AttachResult { Injected, Deferred, Failed };

    bool can_accept_confirmation() const;
    bool is_in_crash_loop();
    bool ensure_daemon_created(bool* started = nullptr);
    AttachResult attach_running(pid_t pid, const char* mode_flag, const char* what);

    Status status_;
    StartCounter counter;

    std::set<pid_t> zygote_pids_;
    std::map<pid_t, pid_t> pending_injections_;

    std::string tracer_path_;
    std::string daemon_path_;
    AppMonitor& monitor_;
};
