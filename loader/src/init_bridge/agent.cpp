#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>

#include "helper.hpp"
#include "plt_hook.hpp"

// Resident for init's lifetime. Intercepts exec* and wait* across PID 1's
// dynamic modules via ELF GOT/PLT slots without modifying libc.so code pages.
namespace {

int installation = 0;

void *g_orig_execve = nullptr;
void *g_orig_execv = nullptr;
void *g_orig_execvp = nullptr;
void *g_orig_execvpe = nullptr;
void *g_orig_execveat = nullptr;
void *g_orig_wait4 = nullptr;
void *g_orig_waitpid = nullptr;
void *g_orig_waitid = nullptr;

using ExecveFn = int (*)(const char *, char *const[], char *const[]);
using ExecvFn = int (*)(const char *, char *const[]);
using ExecvpFn = int (*)(const char *, char *const[]);
using ExecvpeFn = int (*)(const char *, char *const[], char *const[]);
using ExecveatFn = int (*)(int, const char *, char *const[], char *const[], int);
using Wait4Fn = pid_t (*)(pid_t, int *, int, struct rusage *);
using WaitpidFn = pid_t (*)(pid_t, int *, int);
using WaitidFn = int (*)(idtype_t, id_t, siginfo_t *, int);

int sb_execve(const char *file, char *const argv[], char *const envp[]) {
    if (sb_helper_is_interesting_exec(file)) sb_helper_before_exec(file);
    if (g_orig_execve) return reinterpret_cast<ExecveFn>(g_orig_execve)(file, argv, envp);
    return static_cast<int>(syscall(SYS_execve, file, argv, envp));
}

int sb_execv(const char *file, char *const argv[]) {
    if (sb_helper_is_interesting_exec(file)) sb_helper_before_exec(file);
    if (g_orig_execv) return reinterpret_cast<ExecvFn>(g_orig_execv)(file, argv);
    return static_cast<int>(syscall(SYS_execve, file, argv, nullptr));
}

int sb_execvp(const char *file, char *const argv[]) {
    if (sb_helper_is_interesting_exec(file)) sb_helper_before_exec(file);
    if (g_orig_execvp) return reinterpret_cast<ExecvpFn>(g_orig_execvp)(file, argv);
    return static_cast<int>(syscall(SYS_execve, file, argv, nullptr));
}

int sb_execvpe(const char *file, char *const argv[], char *const envp[]) {
    if (sb_helper_is_interesting_exec(file)) sb_helper_before_exec(file);
    if (g_orig_execvpe) return reinterpret_cast<ExecvpeFn>(g_orig_execvpe)(file, argv, envp);
    return static_cast<int>(syscall(SYS_execve, file, argv, envp));
}

int sb_execveat(int dirfd, const char *file, char *const argv[], char *const envp[], int flags) {
    if (sb_helper_is_interesting_exec(file) && (dirfd == AT_FDCWD || (file && file[0] == '/')) &&
        flags == 0) {
        sb_helper_before_exec(file);
    }
    if (g_orig_execveat) {
        return reinterpret_cast<ExecveatFn>(g_orig_execveat)(dirfd, file, argv, envp, flags);
    }
    return static_cast<int>(syscall(SYS_execveat, dirfd, file, argv, envp, flags));
}

pid_t sb_wait4(pid_t pid, int *status, int options, struct rusage *ru) {
    int discarded_status = 0;
    int *observed_status = status ? status : &discarded_status;
    const pid_t child =
        g_orig_wait4
            ? reinterpret_cast<Wait4Fn>(g_orig_wait4)(pid, observed_status, options, ru)
            : static_cast<pid_t>(syscall(SYS_wait4, pid, observed_status, options, ru));
    const int saved_errno = errno;
    if (child > 0 && !(options & WNOWAIT) &&
        (WIFEXITED(*observed_status) || WIFSIGNALED(*observed_status))) {
        sb_helper_child_reaped(child, *observed_status);
    }
    errno = saved_errno;
    return child;
}

pid_t sb_waitpid(pid_t pid, int *status, int options) {
    int discarded_status = 0;
    int *observed_status = status ? status : &discarded_status;
    const pid_t child =
        g_orig_waitpid
            ? reinterpret_cast<WaitpidFn>(g_orig_waitpid)(pid, observed_status, options)
            : static_cast<pid_t>(syscall(SYS_wait4, pid, observed_status, options, nullptr));
    const int saved_errno = errno;
    if (child > 0 && !(options & WNOWAIT) &&
        (WIFEXITED(*observed_status) || WIFSIGNALED(*observed_status))) {
        sb_helper_child_reaped(child, *observed_status);
    }
    errno = saved_errno;
    return child;
}

int sb_waitid(idtype_t idtype, id_t id, siginfo_t *infop, int options) {
    siginfo_t local_info{};
    siginfo_t *observed = infop ? infop : &local_info;
    observed->si_pid = 0;
    const int rc =
        g_orig_waitid
            ? reinterpret_cast<WaitidFn>(g_orig_waitid)(idtype, id, observed, options)
            : static_cast<int>(syscall(SYS_waitid, idtype, id, observed, options, nullptr));
    const int saved_errno = errno;
    if (rc == 0 && !(options & WNOWAIT) && observed->si_pid > 0) {
        if (observed->si_code == CLD_EXITED) {
            sb_helper_child_reaped(observed->si_pid, (observed->si_status & 0xff) << 8);
        } else if (observed->si_code == CLD_KILLED && (observed->si_status & 0x7f) != 0) {
            sb_helper_child_reaped(observed->si_pid, observed->si_status & 0x7f);
        } else if (observed->si_code == CLD_DUMPED && (observed->si_status & 0x7f) != 0) {
            sb_helper_child_reaped(observed->si_pid, (observed->si_status & 0x7f) | 0x80);
        }
    }
    errno = saved_errno;
    return rc;
}

}  // namespace

extern "C" int __cxa_atexit(void (*)(void *), void *, void *) { return 0; }

extern "C" __attribute__((visibility("default"))) int entry(void *start_addr, size_t block_size,
                                                            const char *workdir, int) {
    // Always reconfigure first so monitor restarts/rearms pick up updated workdir/init_targets.
    if (!sb_helper_configure(workdir)) {
        return 0;
    }
    if (installation > 0) return 1;
    if (installation < 0) return 0;
    installation = -1;

    init_bridge::HookSpec specs[] = {
        {"execve", reinterpret_cast<void *>(&sb_execve), &g_orig_execve, 0},
        {"execv", reinterpret_cast<void *>(&sb_execv), &g_orig_execv, 0},
        {"execvp", reinterpret_cast<void *>(&sb_execvp), &g_orig_execvp, 0},
        {"execvpe", reinterpret_cast<void *>(&sb_execvpe), &g_orig_execvpe, 0},
        {"execveat", reinterpret_cast<void *>(&sb_execveat), &g_orig_execveat, 0},
        {"wait4", reinterpret_cast<void *>(&sb_wait4), &g_orig_wait4, 0},
        {"waitpid", reinterpret_cast<void *>(&sb_waitpid), &g_orig_waitpid, 0},
        {"waitid", reinterpret_cast<void *>(&sb_waitid), &g_orig_waitid, 0},
    };
    const size_t spec_count = sizeof(specs) / sizeof(specs[0]);
    if (!init_bridge::install_plt_hooks(reinterpret_cast<uintptr_t>(start_addr), block_size, specs,
                                        spec_count)) {
        init_bridge::rollback_plt_hooks();
        return 0;
    }

    size_t exec_patched = 0;
    size_t wait_patched = 0;
    for (size_t i = 0; i < 5; ++i) exec_patched += specs[i].patched_count;
    for (size_t i = 5; i < spec_count; ++i) wait_patched += specs[i].patched_count;
    if (exec_patched == 0 || wait_patched == 0) {
        init_bridge::rollback_plt_hooks();
        return 0;
    }

    installation = 1;
    return 1;
}
