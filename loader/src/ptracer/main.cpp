#include "main.hpp"

#include <signal.h>
#include <sys/ptrace.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "daemon.hpp"
#include "init_bridge_protocol.hpp"
#include "logging.hpp"
#include "obfuscated_string.hpp"
#include "utils.hpp"

using namespace std::string_view_literals;

#define _STRINGIFY(x) #x
#define STRINGIFY(x) _STRINGIFY(x)

#ifdef WORK_DIRECTORY
const char *const kWorkDirectory = STRINGIFY(WORK_DIRECTORY);
#else
const char *const kWorkDirectory = "/data/system_de/0/.nz";
#endif

namespace {

volatile sig_atomic_t g_traced_pid = 0;
volatile sig_atomic_t g_traced_running_mode = 0;
volatile sig_atomic_t g_traced_init_agent = 0;

void handle_interrupt(int /*sig*/) {
    request_ptrace_abort();
    // Never PTRACE_DETACH or _exit() directly from a signal handler while targeting PID 1
    // (INIT_AGENT) or while remote stack/register/sigmask mutation is active; let the main
    // path reach a safe checkpoint or finish restoring tracee state before detaching cleanly.
    if (g_traced_init_agent != 0 || is_remote_mutation_active()) {
        return;
    }
    if (g_traced_pid > 0) {
        static constexpr char msg[] =
            "\n[!] received interrupt signal, detaching from tracee to prevent crash...\n";
        (void) write(STDERR_FILENO, msg, sizeof(msg) - 1);

        ptrace(PTRACE_DETACH, static_cast<pid_t>(g_traced_pid), 0,
               g_traced_running_mode ? 0 : SIGCONT);
    }
    _exit(EXIT_FAILURE);
}

void print_usage(const char *tool_name) {
    fprintf(stderr, "NyaZygisk Tracer %s\n", ZKSU_VERSION);
    fprintf(stderr,
            "usage: %s trace <pid> [--spawn | --standalone | --recover | --system_server | "
            "--init-agent | --zn-other] | version\n",
            tool_name);
}

int handle_trace(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "error: trace command requires a PID\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    char *end_ptr = nullptr;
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
    g_traced_init_agent = (mode == TraceMode::INIT_AGENT) ? 1 : 0;
    g_traced_pid = pid;

    signal(SIGPIPE, SIG_IGN);

    struct sigaction sa{};
    sa.sa_handler = handle_interrupt;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;  // Do not set SA_RESTART so waitpid wakes immediately with EINTR.
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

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
    bool rollback_failed = false;
    if (!trace_target(pid, mode, &hooked, require_idle, &deferred, &rollback_failed)) {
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
        if (rollback_failed) {
            return TRACE_ROLLBACK_FAILED;
        }
        return TRACE_FAILED;
    }

    g_traced_pid = 0;
    if (rollback_failed) {
        fprintf(stderr,
                "error: %s pid %d PLT rollback failed; leaving bridge resident in passthrough\n",
                target, pid);
        return TRACE_ROLLBACK_FAILED;
    }
    if (!hooked) {
        fprintf(stderr, "warning: %s pid %d took our library but got no hooks\n", target, pid);
        return TRACE_MAPPED_ONLY;
    }
    printf("successfully attached and injected into PID: %d\n", pid);
    return TRACE_OK;
}

}  // namespace

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const char *work_dir = kWorkDirectory;
    int sub_idx = 1;
    if (std::string_view(argv[1]) == "--workdir"sv) {
        if (argc < 4) {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
        work_dir = argv[2];
        sub_idx = 3;
    }

    const auto command = std::string_view(argv[sub_idx]);
    if (command == "trace"sv) {
        std::string init_arg(work_dir);
        ScopedWipe wipe_init(init_arg);
        std::array<char, init_bridge::kSaltHexLen + 1> salt{};
        ScopedWipe wipe_salt(salt);
        if (read_boot_salt(work_dir, salt.data(), salt.size()) == init_bridge::kSaltHexLen) {
            init_arg.push_back('\x1f');
            init_arg.append(salt.data(), init_bridge::kSaltHexLen);
        }
        zygiskd::Init(init_arg.c_str());
        std::vector<char *> trace_argv;
        trace_argv.reserve(static_cast<size_t>(argc - sub_idx + 1));
        trace_argv.push_back(argv[0]);
        for (int i = sub_idx; i < argc; ++i) {
            trace_argv.push_back(argv[i]);
        }
        return handle_trace(static_cast<int>(trace_argv.size()), trace_argv.data());
    }
    if (command == "version"sv) {
        printf("NyaZygisk Tracer %s\n", ZKSU_VERSION);
        return EXIT_SUCCESS;
    }

    fprintf(stderr, "error: unknown command '%s'\n", argv[sub_idx]);
    print_usage(argv[0]);
    return EXIT_FAILURE;
}
