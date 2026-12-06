#include "main.hpp"

#include <err.h>
#include <poll.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

#include "daemon.hpp"  // For GetTmpPath
#include "logging.hpp"
#include "monitor.hpp"
#include "stage.hpp"
#include "utils.hpp"

// Use string_view literals for efficient, allocation-free string comparisons.
using namespace std::string_view_literals;

#define _STRINGIFY(x) #x
#define STRINGIFY(x) _STRINGIFY(x)

#ifdef WORK_DIRECTORY
const char *const kWorkDirectory = STRINGIFY(WORK_DIRECTORY);
#else
const char *const kWorkDirectory = "/data/system_de/nyazygisk";
#endif

const char *rearm_result_name(RearmResult result) {
    switch (result) {
    case RearmResult::Injecting:
        return "Injecting";
    case RearmResult::AlreadyHooked:
        return "AlreadyHooked";
    case RearmResult::NoZygote:
        return "NoZygote";
    case RearmResult::Failed:
        return "Failed";
    case RearmResult::Deferred:
        return "Deferred";
    }
    return "Unknown";
}

// Fills in the address of the monitor's control socket.
static void control_socket_addr(struct sockaddr_un &addr, socklen_t &socklen) {
    addr.sun_family = AF_UNIX;
    memset(addr.sun_path, 0, sizeof(addr.sun_path));
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", zygiskd::GetTmpPath().c_str(),
             AppMonitor::SOCKET_NAME);
    socklen = sizeof(sa_family_t) + strlen(addr.sun_path);
}

/**
 * @brief Reports whether a monitor is currently bound to the control socket.
 */
bool monitor_is_running() {
    int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sockfd == -1) return false;

    struct sockaddr_un addr{};
    socklen_t socklen;
    control_socket_addr(addr, socklen);

    bool alive = connect(sockfd, (sockaddr *) &addr, socklen) == 0;
    close(sockfd);
    return alive;
}

// The main entry point for the monitoring process.
void init_monitor() {
    LOGI("NyaZygisk %s", ZKSU_VERSION);

    // Two monitors would race over init, the socket, and the status file.
    // Checking before prepare_environment() keeps a redundant instance from
    // overwriting status, while the ownership lock serializes concurrent startups.
    if (monitor_is_running()) {
        LOGI("another monitor already owns the control socket, exiting");
        return;
    }

    AppMonitor monitor;
    if (!monitor.prepare_environment()) {
        exit(1);
    }
    monitor.run();

    LOGI("exit");
}

// The entry point for the command-line control utility.
bool send_control_command(Command cmd, bool quiet) {
    constexpr int kRetries = 10;
    constexpr useconds_t kRetryDelayUs = 200 * 1000;

    struct sockaddr_un addr{};
    socklen_t socklen;
    control_socket_addr(addr, socklen);

    for (int attempt = 0; attempt < kRetries; ++attempt) {
        if (attempt > 0) usleep(kRetryDelayUs);

        int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (sockfd == -1) {
            if (!quiet) warn("socket");
            continue;
        }

        auto nsend = sendto(sockfd, (void *) &cmd, sizeof(cmd), 0, (sockaddr *) &addr, socklen);
        int saved_errno = errno;
        close(sockfd);

        if (nsend == static_cast<ssize_t>(sizeof(cmd))) {
            if (!quiet) printf("command sent\n");
            return true;
        }
        if (nsend != -1) {
            if (!quiet) fprintf(stderr, "send %zd != %zu\n", nsend, sizeof(cmd));
            return false;
        }
        if (saved_errno != ENOENT && saved_errno != ECONNREFUSED) {
            errno = saved_errno;
            if (!quiet) warn("send");
            return false;
        }
    }

    if (!quiet) fprintf(stderr, "error: no monitor is listening on the control socket\n");
    return false;
}

bool send_rearm_command(RearmResult &result, bool quiet) {
    constexpr int kRetries = 10;
    constexpr useconds_t kRetryDelayUs = 200 * 1000;
    constexpr int kReplyTimeoutMs = 3000;

    struct sockaddr_un addr{};
    socklen_t socklen;
    control_socket_addr(addr, socklen);

    Command cmd = REARM;
    for (int attempt = 0; attempt < kRetries; ++attempt) {
        if (attempt > 0) usleep(kRetryDelayUs);

        int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (sockfd == -1) {
            if (!quiet) warn("socket");
            continue;
        }

        struct sockaddr_un local{};
        local.sun_family = AF_UNIX;
        int name_len = snprintf(local.sun_path + 1, sizeof(local.sun_path) - 1,
                                "nyazygisk_ctl_%d_%d", getpid(), attempt);
        if (name_len <= 0 || static_cast<size_t>(name_len) >= sizeof(local.sun_path) - 1) {
            close(sockfd);
            return false;
        }
        socklen_t local_len =
            static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + name_len);
        if (bind(sockfd, reinterpret_cast<struct sockaddr *>(&local), local_len) == -1) {
            if (!quiet) warn("bind");
            close(sockfd);
            continue;
        }

        auto nsend = sendto(sockfd, &cmd, sizeof(cmd), 0, reinterpret_cast<struct sockaddr *>(&addr),
                            socklen);
        int saved_errno = errno;
        if (nsend != static_cast<ssize_t>(sizeof(cmd))) {
            close(sockfd);
            if (nsend != -1) {
                if (!quiet) fprintf(stderr, "send %zd != %zu\n", nsend, sizeof(cmd));
                return false;
            }
            if (saved_errno != ENOENT && saved_errno != ECONNREFUSED) {
                errno = saved_errno;
                if (!quiet) warn("send");
                return false;
            }
            continue;
        }

        struct pollfd pfd{.fd = sockfd, .events = POLLIN, .revents = 0};
        int ready = -1;
        do {
            ready = poll(&pfd, 1, kReplyTimeoutMs);
        } while (ready == -1 && errno == EINTR);

        if (ready > 0 && (pfd.revents & POLLIN)) {
            uint8_t reply = static_cast<uint8_t>(RearmResult::Failed);
            ssize_t nread = recv(sockfd, &reply, sizeof(reply), 0);
            close(sockfd);
            if (nread == static_cast<ssize_t>(sizeof(reply)) &&
                reply <= static_cast<uint8_t>(RearmResult::Deferred)) {
                result = static_cast<RearmResult>(reply);
                if (!quiet) printf("rearm: %s\n", rearm_result_name(result));
                return true;
            }
            if (!quiet) fprintf(stderr, "error: invalid rearm reply from monitor\n");
            return false;
        }

        close(sockfd);
        if (!quiet) fprintf(stderr, "error: timed out waiting for rearm reply\n");
        return false;
    }

    if (!quiet) fprintf(stderr, "error: no monitor is listening on the control socket\n");
    return false;
}

// --- Command Handler Declarations ---

static void print_usage(const char *tool_name);
static int handle_monitor();
static int handle_trace(int argc, char **argv);
static int handle_ctl(int argc, char **argv);
static int handle_version();

static volatile sig_atomic_t g_traced_pid = 0;
static volatile sig_atomic_t g_traced_running_mode = 0;

static void handle_interrupt(int /*sig*/) {
    if (g_traced_pid > 0) {
        static constexpr char msg[] =
            "\n[!] received interrupt signal, detaching from tracee to prevent crash...\n";
        (void) write(STDERR_FILENO, msg, sizeof(msg) - 1);

        ptrace(PTRACE_DETACH, (pid_t) g_traced_pid, 0, g_traced_running_mode ? 0 : SIGCONT);
    }
    _exit(EXIT_FAILURE);
}

int main(int argc, char **argv) {
    zygiskd::Init(kWorkDirectory);

    if (argc < 2) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const auto command = std::string_view(argv[1]);
    if (command == "monitor"sv) {
        return handle_monitor();
    } else if (command == "trace"sv) {
        return handle_trace(argc, argv);
    } else if (command == "ctl"sv) {
        return handle_ctl(argc, argv);
    } else if (command == "stage"sv) {
        return handle_stage(argc, argv);
    } else if (command == "status"sv) {
        return handle_status();
    } else if (command == "version"sv) {
        return handle_version();
    } else {
        fprintf(stderr, "error: unknown command '%s'\n", argv[1]);
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
}

/**
 * @brief Polls until the monitor has bound its control socket.
 */
bool wait_for_monitor() {
    constexpr int kRetries = 250;
    constexpr useconds_t kRetryDelayUs = 20 * 1000;
    for (int attempt = 0; attempt < kRetries; ++attempt) {
        if (monitor_is_running()) {
            return true;
        }
        usleep(kRetryDelayUs);
    }
    return false;
}

static void print_usage(const char *tool_name) {
    fprintf(stderr, "NyaZygisk Tracer %s\n", ZKSU_VERSION);
    fprintf(stderr,
            "usage: %s monitor | trace <pid> [--spawn | --standalone | --recover | --system_server | "
            "--init-agent | --zn-other] | ctl <start|stop|exit|rearm|wait> | stage "
            "<post-fs-data|post-mount|service|hotinstall|late-load|soft-reboot> | status | "
            "version\n",
            tool_name);
}

static int handle_monitor() {
    printf("starting monitor mode...\n");
    init_monitor();
    return EXIT_SUCCESS;
}

static int handle_trace(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "error: trace command requires a PID\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    char *end_ptr;
    errno = 0;
    long pid_val = strtol(argv[2], &end_ptr, 10);

    if (*end_ptr != '\0' || errno != 0 || pid_val <= 0) {
        fprintf(stderr, "error: invalid PID specified: '%s'\n", argv[2]);
        return EXIT_FAILURE;
    }
    pid_t pid = static_cast<pid_t>(pid_val);
    printf("preparing to trace PID: %d\n", pid);

    TraceMode mode = TraceMode::UNKNOWN;
    bool require_idle = false;

    if (argc >= 4) {
        const auto flag = std::string_view(argv[3]);
        if (flag == "--spawn"sv) {
            mode = TraceMode::SPAWN;
        } else if (flag == "--standalone"sv) {
            mode = TraceMode::STANDALONE;
        } else if (flag == "--recover"sv) {
            mode = TraceMode::STANDALONE;
            require_idle = true;
        } else if (flag == "--system_server"sv) {
            mode = TraceMode::SYSTEM_SERVER;
        } else if (flag == "--init-agent"sv) {
            mode = TraceMode::INIT_AGENT;
        } else if (flag == "--zn-other"sv) {
            mode = TraceMode::ZN_OTHER;
        } else {
            fprintf(stderr, "error: unknown flag: '%s'\n", argv[3]);
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    const pid_t existing_tracer = get_tracer_pid(pid);
    if (existing_tracer > 0 && existing_tracer != getpid()) {
        LOGW("pid %d is already traced by %d, refusing to interfere", pid, existing_tracer);
        fprintf(stderr, "error: pid %d is already traced by %d\n", pid, existing_tracer);
        return TRACE_FAILED;
    }

    const bool is_running_target =
        (mode == TraceMode::STANDALONE || mode == TraceMode::SYSTEM_SERVER ||
         mode == TraceMode::INIT_AGENT);
    g_traced_running_mode = is_running_target ? 1 : 0;
    g_traced_pid = pid;
    signal(SIGINT, handle_interrupt);
    signal(SIGTERM, handle_interrupt);

    const char *target = mode == TraceMode::UNKNOWN ? "process" : "zygote";
    if (mode == TraceMode::SPAWN) {
        printf("reporting zygote restart...\n");
        zygiskd::ZygoteRestart();
    } else if (mode == TraceMode::STANDALONE) {
        printf("standalone mode: injecting into the running zygote...\n");
    } else if (mode == TraceMode::SYSTEM_SERVER) {
        target = "system_server";
        printf("injecting into system_server\n");
    } else if (mode == TraceMode::INIT_AGENT) {
        target = "init agent";
        printf("injecting init lifecycle bridge into pid %d\n", pid);
    } else if (mode == TraceMode::ZN_OTHER) {
        target = "native service";
        printf("injecting ZN modules into pid %d\n", pid);
    }

    bool hooked = false;
    bool deferred = false;
    if (!trace_target(pid, mode, &hooked, require_idle, &deferred)) {
        g_traced_pid = 0;
        if (deferred) {
            fprintf(stderr, "recovery deferred for pid %d: target is no longer idle\n", pid);
            return TRACE_DEFERRED;
        }
        fprintf(stderr, "error: failed to trace %s, leaving/resuming process %d uninjected\n",
                target, pid);
        const pid_t cur_tracer = get_tracer_pid(pid);
        if (cur_tracer == getpid()) {
            ptrace(PTRACE_DETACH, pid, 0, (require_idle || is_running_target) ? 0 : SIGCONT);
        } else if (!require_idle && !is_running_target && cur_tracer == 0) {
            kill(pid, SIGCONT);
        }
        return TRACE_FAILED;
    }

    g_traced_pid = 0;
    if (!hooked) {
        fprintf(stderr, "warning: %s pid %d took our library but got no hooks\n", target, pid);
        return TRACE_MAPPED_ONLY;
    }
    printf("successfully attached and injected into PID: %d\n", pid);
    return TRACE_OK;
}

static int handle_ctl(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr,
                "error: ctl command requires an action (start|stop|exit|rearm|wait)\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const auto action = std::string_view(argv[2]);
    if (action == "wait"sv) {
        return wait_for_monitor() ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    printf("sending control command: '%s'\n", argv[2]);

    if (action == "rearm"sv) {
        RearmResult result = RearmResult::Failed;
        if (!send_rearm_command(result)) return EXIT_FAILURE;
        return result == RearmResult::Failed ? EXIT_FAILURE : EXIT_SUCCESS;
    }

    Command cmd;
    if (action == "start"sv) {
        cmd = START;
    } else if (action == "stop"sv) {
        cmd = STOP;
    } else if (action == "exit"sv) {
        cmd = EXIT;
    } else {
        fprintf(stderr, "error: unknown ctl action: '%s'\n", argv[2]);
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    return send_control_command(cmd) ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int handle_version() {
    printf("NyaZygisk Tracer %s\n", ZKSU_VERSION);
    return EXIT_SUCCESS;
}
