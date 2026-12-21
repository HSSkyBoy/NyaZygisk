#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>

#include "helper.hpp"
#include "plt_hook.hpp"

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

// Resident for init's lifetime. Intercepts exec* across PID 1's dynamic modules
// via ELF GOT/PLT relocation slots without modifying libc.so code pages.
// Zygote exits are tracked out-of-band by the monitor via pidfd_open, so wait*
// is deliberately not hooked in PID 1.
namespace {

constexpr int kEntryFailed = 0;
constexpr int kEntryOk = 1;
constexpr int kEntryRollbackFailed = 2;

int installation = 0;
int g_notify_enabled = 1;

void *g_orig_execve = nullptr;
void *g_orig_execv = nullptr;
void *g_orig_execvp = nullptr;
void *g_orig_execvpe = nullptr;
void *g_orig_execvP = nullptr;
void *g_orig_execveat = nullptr;
void *g_orig_fexecve = nullptr;
void *g_orig_execl = nullptr;
void *g_orig_execle = nullptr;
void *g_orig_execlp = nullptr;

using ExecveFn = int (*)(const char *, char *const[], char *const[]);
using ExecvFn = int (*)(const char *, char *const[]);
using ExecvpFn = int (*)(const char *, char *const[]);
using ExecvpeFn = int (*)(const char *, char *const[], char *const[]);
using ExecvPFn = int (*)(const char *, const char *, char *const[]);
using ExecveatFn = int (*)(int, const char *, char *const[], char *const[], int);
using FexecveFn = int (*)(int, char *const[], char *const[]);

void reset_orig_ptrs() {
    g_orig_execve = nullptr;
    g_orig_execv = nullptr;
    g_orig_execvp = nullptr;
    g_orig_execvpe = nullptr;
    g_orig_execvP = nullptr;
    g_orig_execveat = nullptr;
    g_orig_fexecve = nullptr;
    g_orig_execl = nullptr;
    g_orig_execle = nullptr;
    g_orig_execlp = nullptr;
}

void notify_exec_if_interesting(const char *file, char *const argv[]) {
    if (__atomic_load_n(&g_notify_enabled, __ATOMIC_ACQUIRE) == 0) return;
    const int saved_errno = errno;
    if (sb_helper_is_interesting_exec(file, argv)) {
        sb_helper_before_exec(file);
    }
    errno = saved_errno;
}

bool resolve_fd_path(int fd, char (&out)[512]) {
    if (fd < 0) return false;
    char proc_path[32];
    constexpr char kPrefix[] = "/proc/self/fd/";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
    memcpy(proc_path, kPrefix, kPrefixLen);

    char digits[16];
    size_t dlen = 0;
    unsigned int val = static_cast<unsigned int>(fd);
    do {
        digits[dlen++] = static_cast<char>('0' + (val % 10U));
        val /= 10U;
    } while (val > 0 && dlen < sizeof(digits));
    for (size_t i = 0; i < dlen; ++i) {
        proc_path[kPrefixLen + i] = digits[dlen - 1 - i];
    }
    proc_path[kPrefixLen + dlen] = '\0';

    const long n = syscall(SYS_readlinkat, AT_FDCWD, proc_path, out, sizeof(out) - 1);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(out)) {
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    return true;
}

int call_execve_fallback(const char *file, char *const argv[], char *const envp[]) {
    if (g_orig_execve) return reinterpret_cast<ExecveFn>(g_orig_execve)(file, argv, envp);
    return static_cast<int>(syscall(SYS_execve, file, argv, envp));
}

int sb_execve(const char *file, char *const argv[], char *const envp[]) {
    notify_exec_if_interesting(file, argv);
    return call_execve_fallback(file, argv, envp);
}

int sb_execv(const char *file, char *const argv[]) {
    notify_exec_if_interesting(file, argv);
    if (g_orig_execv) return reinterpret_cast<ExecvFn>(g_orig_execv)(file, argv);
    return call_execve_fallback(file, argv, environ);
}

int sb_execvp(const char *file, char *const argv[]) {
    notify_exec_if_interesting(file, argv);
    if (g_orig_execvp) return reinterpret_cast<ExecvpFn>(g_orig_execvp)(file, argv);
    if (g_orig_execvpe) return reinterpret_cast<ExecvpeFn>(g_orig_execvpe)(file, argv, environ);
    return call_execve_fallback(file, argv, environ);
}

int sb_execvpe(const char *file, char *const argv[], char *const envp[]) {
    notify_exec_if_interesting(file, argv);
    if (g_orig_execvpe) return reinterpret_cast<ExecvpeFn>(g_orig_execvpe)(file, argv, envp);
    return call_execve_fallback(file, argv, envp);
}

int sb_execvP(const char *file, const char *search_path, char *const argv[]) {
    notify_exec_if_interesting(file, argv);
    if (g_orig_execvP) return reinterpret_cast<ExecvPFn>(g_orig_execvP)(file, search_path, argv);
    if (g_orig_execvp) return reinterpret_cast<ExecvpFn>(g_orig_execvp)(file, argv);
    return call_execve_fallback(file, argv, environ);
}

int sb_execveat(int dirfd, const char *file, char *const argv[], char *const envp[], int flags) {
    {
        const int saved_errno = errno;
        char path_buf[512] = {};
        const char *effective = file;

        if ((flags & AT_EMPTY_PATH) != 0 && (!file || file[0] == '\0')) {
            effective = resolve_fd_path(dirfd, path_buf) ? path_buf : "";
        } else if (file && file[0] != '\0' && file[0] != '/' && dirfd != AT_FDCWD) {
            char dir_buf[512] = {};
            if (resolve_fd_path(dirfd, dir_buf)) {
                const size_t dlen = strnlen(dir_buf, sizeof(dir_buf));
                const size_t flen = strnlen(file, sizeof(path_buf));
                if (dlen > 0 && dlen + 1 + flen < sizeof(path_buf)) {
                    memcpy(path_buf, dir_buf, dlen);
                    path_buf[dlen] = '/';
                    memcpy(path_buf + dlen + 1, file, flen + 1);
                    effective = path_buf;
                }
            }
        }
        errno = saved_errno;
        notify_exec_if_interesting(effective, argv);
    }

    if (g_orig_execveat) {
        return reinterpret_cast<ExecveatFn>(g_orig_execveat)(dirfd, file, argv, envp, flags);
    }
    return static_cast<int>(syscall(SYS_execveat, dirfd, file, argv, envp, flags));
}

int sb_fexecve(int fd, char *const argv[], char *const envp[]) {
    {
        const int saved_errno = errno;
        char path_buf[512] = {};
        const char *effective = resolve_fd_path(fd, path_buf) ? path_buf : "";
        errno = saved_errno;
        notify_exec_if_interesting(effective, argv);
    }
    if (g_orig_fexecve) return reinterpret_cast<FexecveFn>(g_orig_fexecve)(fd, argv, envp);
    if (g_orig_execveat) {
        return reinterpret_cast<ExecveatFn>(g_orig_execveat)(fd, "", argv, envp, AT_EMPTY_PATH);
    }
    return static_cast<int>(syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH));
}

int sb_execl(const char *file, const char *arg, ...) {
    char *args[512];
    size_t argc = 0;
    args[argc++] = const_cast<char *>(arg);
    if (arg != nullptr) {
        va_list ap;
        va_start(ap, arg);
        while (argc < (sizeof(args) / sizeof(args[0]))) {
            char *next = va_arg(ap, char *);
            args[argc++] = next;
            if (next == nullptr) break;
        }
        va_end(ap);
        if (args[argc - 1] != nullptr) {
            errno = E2BIG;
            return -1;
        }
    }
    return sb_execv(file, args);
}

int sb_execle(const char *file, const char *arg, ...) {
    char *args[512];
    size_t argc = 0;
    args[argc++] = const_cast<char *>(arg);
    va_list ap;
    va_start(ap, arg);
    if (arg != nullptr) {
        while (argc < (sizeof(args) / sizeof(args[0]))) {
            char *next = va_arg(ap, char *);
            args[argc++] = next;
            if (next == nullptr) break;
        }
        if (args[argc - 1] != nullptr) {
            va_end(ap);
            errno = E2BIG;
            return -1;
        }
    }
    char *const *envp = va_arg(ap, char *const *);
    va_end(ap);
    return sb_execve(file, args, envp);
}

int sb_execlp(const char *file, const char *arg, ...) {
    char *args[512];
    size_t argc = 0;
    args[argc++] = const_cast<char *>(arg);
    if (arg != nullptr) {
        va_list ap;
        va_start(ap, arg);
        while (argc < (sizeof(args) / sizeof(args[0]))) {
            char *next = va_arg(ap, char *);
            args[argc++] = next;
            if (next == nullptr) break;
        }
        va_end(ap);
        if (args[argc - 1] != nullptr) {
            errno = E2BIG;
            return -1;
        }
    }
    return sb_execvp(file, args);
}

}  // namespace

extern "C" int __cxa_atexit(void (*)(void *), void *, void *) { return 0; }

extern "C" __attribute__((visibility("default"))) int entry(void *start_addr, size_t block_size,
                                                            const char *workdir, int) {
    if (installation == kEntryRollbackFailed) {
        return kEntryRollbackFailed;
    }
    // Always reconfigure first so monitor restarts/rearms pick up updated workdir/init_targets.
    if (!sb_helper_configure(workdir)) {
        return kEntryFailed;
    }
    if (installation == kEntryOk) return kEntryOk;

    __atomic_store_n(&g_notify_enabled, 1, __ATOMIC_RELEASE);

    init_bridge::HookSpec specs[] = {
        {"execve", reinterpret_cast<void *>(&sb_execve), &g_orig_execve, 0, 0},
        {"execv", reinterpret_cast<void *>(&sb_execv), &g_orig_execv, 0, 0},
        {"execvp", reinterpret_cast<void *>(&sb_execvp), &g_orig_execvp, 0, 0},
        {"execvpe", reinterpret_cast<void *>(&sb_execvpe), &g_orig_execvpe, 0, 0},
        {"execvP", reinterpret_cast<void *>(&sb_execvP), &g_orig_execvP, 0, 0},
        {"execveat", reinterpret_cast<void *>(&sb_execveat), &g_orig_execveat, 0, 0},
        {"fexecve", reinterpret_cast<void *>(&sb_fexecve), &g_orig_fexecve, 0, 0},
        {"execl", reinterpret_cast<void *>(&sb_execl), &g_orig_execl, 0, 0},
        {"execle", reinterpret_cast<void *>(&sb_execle), &g_orig_execle, 0, 0},
        {"execlp", reinterpret_cast<void *>(&sb_execlp), &g_orig_execlp, 0, 0},
    };
    const size_t spec_count = sizeof(specs) / sizeof(specs[0]);
    init_bridge::InstallSummary summary{};
    const bool installed = init_bridge::install_plt_hooks(
        reinterpret_cast<uintptr_t>(start_addr), block_size, specs, spec_count, &summary);
    const bool patched_ok = installed && summary.libc_found && !summary.slot_table_overflow &&
                            (summary.main_patched_slots + summary.shared_patched_slots) > 0;
    if (!patched_ok) {
        if (!init_bridge::rollback_plt_hooks()) {
            // Keep orig function pointers intact so any un-restored GOT slot passes
            // through safely; disable notifications and instruct tracer not to dlclose.
            __atomic_store_n(&g_notify_enabled, 0, __ATOMIC_RELEASE);
            installation = kEntryRollbackFailed;
            return kEntryRollbackFailed;
        }
        reset_orig_ptrs();
        installation = kEntryFailed;
        return kEntryFailed;
    }

    installation = kEntryOk;
    return kEntryOk;
}
