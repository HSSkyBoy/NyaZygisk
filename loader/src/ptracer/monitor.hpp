#pragma once

#include <chrono>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "event_loop.hpp"
#include "main.hpp"
#include "types.hpp"
#include "zygote_abi.hpp"
#include "zygote_recovery.hpp"

// Helper to check ptrace status.
static inline bool stopped_with(int status, int sig, int event) {
    return WIFSTOPPED(status) && (status >> 8 == (sig | (event << 8)));
}

/**
 * @brief Main application coordinator for NyaZygisk's init lifecycle monitor.
 *
 * Uses a resident init lifecycle bridge (hooking execve/execveat and wait4 in PID 1
 * and communicating over a credential-authenticated UNIX datagram socket) as the
 * primary backend, with automatic fallback to persistent ptrace monitoring when the
 * bridge is disabled or cannot be installed.
 */
class AppMonitor {
public:
    static constexpr char SOCKET_NAME[] = "init_monitor";

    AppMonitor();
    ~AppMonitor();

    // Public Lifecycle Methods
    bool prepare_environment();
    void run();

    // Public Interface for state changes and notifications
    void update_status();
    void request_start();
    void request_stop(std::string reason);
    void request_exit();
    RearmResult request_rearm();
    void notify_init_detached();
    void drain_init_events();
    void reap_finished_injectors();

    // Public Accessors for owned components
    ZygoteAbiManager &get_abi_manager();
    TracingState get_tracing_state() const;

private:
    class SocketHandler : public EventHandler {
    public:
        explicit SocketHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &loop, uint32_t) override;
        ~SocketHandler() override;

    private:
        struct [[gnu::packed]] MsgHead {
            Command cmd;
            int length;
            char data[0];
        };
        AppMonitor &monitor_;
        std::vector<uint8_t> buf_;
        int sock_fd_ = -1;
    };

    class SigChldHandler : public EventHandler {
    public:
        explicit SigChldHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        void InterruptAll();
        void InterruptCandidatesAndStubs();
        bool adopt_exec_child(pid_t pid);
        void ReapFinishedInjectors();
        void SweepCandidates();
        ~SigChldHandler() override;

    private:
        void handleChildEvent(int pid, int &status);
        void handleParentEvent(int pid, int &status);
        void handleNewProcess(int pid, int status);
        void handleTracedProcess(int pid, int &status);
        bool handleLateExec(int pid, int &status);

        // returns true if process was promoted/injected, false if it should be detached
        bool handleExecEvent(int pid, int &status);

        AppMonitor &monitor_;
        int signal_fd_ = -1;
        int status_ = 0;
        std::set<pid_t> process_;
        std::set<pid_t> stub_processes_;
        std::map<pid_t, std::chrono::steady_clock::time_point> deadlines_;
        std::set<pid_t> detaching_;
        std::map<pid_t, pid_t> injectors_;
    };

    // Credential-authenticated datagram receiver from the resident init lifecycle bridge.
    class InitEventHandler : public EventHandler {
    public:
        explicit InitEventHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        void Close();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        ~InitEventHandler() override;

    private:
        AppMonitor &monitor_;
        int sock_fd_ = -1;
    };

    class InitEventSweepHandler : public EventHandler {
    public:
        explicit InitEventSweepHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        ~InitEventSweepHandler() override;

    private:
        AppMonitor &monitor_;
        int timer_fd_ = -1;
    };

    struct MonitorLock {
        int fd = -1;
        ~MonitorLock();
    };

    struct ZnTargetRule {
        bool is_path = false;
        std::string raw;
        std::string canonical;
    };

    bool acquire_lock();
    bool load_status_metadata();
    bool sync_zn_targets();
    bool matches_zn_target(std::string_view clean_prog) const;
    bool publish_ready();
    void finish_bootstrap(int status);
    bool enter_ptrace_fallback(std::string reason, bool attempted_agent,
                               bool allow_mapped_fallback = false);
    void schedule_recovery();
    void sweep_recovery();
    void set_tracing_state(TracingState state);
    void write_abi_status_section(std::string &status_text, const Status &daemon_status);

    // First declared, last released: holds ownership lock across handler teardown.
    MonitorLock ownership_;

    // Owned Components (Declaration order must match initializer list)
    EventLoop event_loop_;
    SocketHandler socket_handler_;
    SigChldHandler ptrace_handler_;
    InitEventHandler init_event_handler_;
    InitEventSweepHandler init_event_sweep_handler_;
    ZygoteAbiManager zygote_;
    ZygoteRecovery recovery_;

    // Private State
    enum class InitBackend { Bootstrapping, Agent, Ptrace };
    TracingState tracing_state_;
    InitBackend init_backend_ = InitBackend::Bootstrapping;
    bool ptrace_fallback_ = false;
    pid_t init_injector_ = -1;
    std::string monitor_stop_reason_;
    std::vector<ZnTargetRule> zn_targets_;
    std::string last_targets_blob_;
    bool targets_synced_once_ = false;
    std::string prop_path_;
    std::string pre_section_;
    std::string post_section_;
    std::string last_written_status_;
    long initial_version_code_ = -1;
};
