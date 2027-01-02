#include <android/dlext.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <linux/elf.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "daemon.hpp"
#include "init_bridge_protocol.hpp"
#include "logging.hpp"
#include "main.hpp"
#include "misc.hpp"
#include "obfuscated_string.hpp"
#include "socket_utils.hpp"
#include "utils.hpp"

namespace {

bool read_local_config_value(const char *key, std::string &out) {
    out.clear();
    char tmp_path[256];
    size_t tmp_len = zygiskd::GetTmpPath(tmp_path, sizeof(tmp_path));
    std::string path;
    if (tmp_len > 0) {
        path.assign(tmp_path, tmp_len);
        path += "/config.prop";
    }
    memset(tmp_path, 0, sizeof(tmp_path));
    FILE *fp = path.empty() ? nullptr : fopen(path.c_str(), "re");
    if (!fp) return false;
    const size_t key_len = strlen(key);
    char line[256];
    bool found = false;
    while (fgets(line, sizeof(line), fp) != nullptr) {
        char *end = line + strlen(line);
        while (end > line &&
               (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) {
            *--end = '\0';
        }
        if (strncmp(line, key, key_len) == 0 && line[key_len] == '=') {
            out = line + key_len + 1;
            found = true;
        }
    }
    fclose(fp);
    return found;
}

struct EntryConfig {
    uint8_t anon_mem = 0;
    uint8_t custom_linker = 0;
    uint8_t plt_engine = kPltEngineYuki;
};

// Reads the runtime config once as root; the result is forwarded to libzygisk's entry()
// as a bitmask so the injected process never opens config.prop itself.
EntryConfig read_entry_config() {
    EntryConfig cfg;
    std::string value;
    if (read_local_config_value("anonymous_memory", value) && value == "1") {
        cfg.anon_mem = 1;
    }
    if (read_local_config_value("custom_linker", value) && value == "1") {
        cfg.custom_linker = 1;
    }
    if (read_local_config_value("plt_engine", value)) {
        if (value == "lsplt") {
            cfg.plt_engine = kPltEngineLsplt;
        } else if (value == "bytehook") {
            cfg.plt_engine = kPltEngineByteHook;
        }
    }
    return cfg;
}

std::string read_proc_selinux_ctx(pid_t pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/attr/current";
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    char buf[256] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return {};
    while (n > 0 && (buf[n - 1] == '\0' || buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        --n;
    }
    return std::string(buf, static_cast<size_t>(n));
}

bool set_thread_sockcreate(const char *ctx) {
    const char *val = (ctx && ctx[0] != '\0') ? ctx : "\n";
    const size_t len = (ctx && ctx[0] != '\0') ? strlen(ctx) : 1;
    int fd = open("/proc/thread-self/attr/sockcreate", O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        const std::string fallback =
            "/proc/self/task/" + std::to_string(gettid()) + "/attr/sockcreate";
        fd = open(fallback.c_str(), O_WRONLY | O_CLOEXEC);
    }
    if (fd < 0) return false;
    ssize_t wrote = write(fd, val, len);
    close(fd);
    return wrote == static_cast<ssize_t>(len);
}

bool fill_random_bytes(uint8_t *buf, size_t len) {
    size_t filled = 0;
#if defined(SYS_getrandom)
    while (filled < len) {
        const long n = syscall(SYS_getrandom, buf + filled, len - filled, 0);
        if (n > 0) {
            filled += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == ENOSYS && filled == 0) break;
        return false;
    }
    if (filled == len) return true;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (filled < len) {
        const ssize_t n = read(fd, buf + filled, len - filled);
        if (n > 0) {
            filled += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

class ScopedRemoteFd {
public:
    ScopedRemoteFd() = default;
    ScopedRemoteFd(int pid, const user_regs_struct &clean_regs, const uintptr_t *lowest_sp,
                   const bool *remote_healthy, uintptr_t close_fn, uintptr_t ret_addr, int fd)
        : pid_(pid),
          clean_regs_(clean_regs),
          has_regs_(true),
          lowest_sp_(lowest_sp),
          remote_healthy_(remote_healthy),
          close_fn_(close_fn),
          ret_addr_(ret_addr),
          fd_(fd) {}
    ~ScopedRemoteFd() { reset(); }

    ScopedRemoteFd(const ScopedRemoteFd &) = delete;
    ScopedRemoteFd &operator=(const ScopedRemoteFd &) = delete;
    ScopedRemoteFd(ScopedRemoteFd &&o) noexcept
        : pid_(o.pid_),
          clean_regs_(o.clean_regs_),
          has_regs_(o.has_regs_),
          lowest_sp_(o.lowest_sp_),
          remote_healthy_(o.remote_healthy_),
          close_fn_(o.close_fn_),
          ret_addr_(o.ret_addr_),
          fd_(std::exchange(o.fd_, -1)) {}
    ScopedRemoteFd &operator=(ScopedRemoteFd &&o) noexcept {
        if (this != &o) {
            reset();
            pid_ = o.pid_;
            clean_regs_ = o.clean_regs_;
            has_regs_ = o.has_regs_;
            lowest_sp_ = o.lowest_sp_;
            remote_healthy_ = o.remote_healthy_;
            close_fn_ = o.close_fn_;
            ret_addr_ = o.ret_addr_;
            fd_ = std::exchange(o.fd_, -1);
        }
        return *this;
    }

    int get() const noexcept { return fd_; }
    int release() noexcept { return std::exchange(fd_, -1); }
    void reset(int new_fd = -1) {
        if (fd_ >= 0 && has_regs_ && close_fn_ != 0 &&
            (remote_healthy_ == nullptr || *remote_healthy_)) {
            user_regs_struct call_regs = clean_regs_;
            if (lowest_sp_ != nullptr && *lowest_sp_ != 0 && *lowest_sp_ < call_regs.REG_SP) {
                call_regs.REG_SP = *lowest_sp_;
            }
            align_stack(call_regs, 64);
            std::vector<long> cargs{fd_};
            (void) remote_call(pid_, call_regs, close_fn_, ret_addr_, cargs, nullptr,
                               std::chrono::milliseconds{500});
        }
        fd_ = new_fd;
    }

private:
    int pid_ = -1;
    user_regs_struct clean_regs_{};
    bool has_regs_ = false;
    const uintptr_t *lowest_sp_ = nullptr;
    const bool *remote_healthy_ = nullptr;
    uintptr_t close_fn_ = 0;
    uintptr_t ret_addr_ = 0;
    int fd_ = -1;
};

bool create_socketpair_in_ctx(int domain, int type, int sv[2], const std::string &ctx) {
    const bool selinux_on = !ctx.empty() && access("/sys/fs/selinux/enforce", F_OK) == 0;
    bool set_ctx = false;
    if (selinux_on) {
        set_ctx = set_thread_sockcreate(ctx.c_str());
        if (!set_ctx) {
            LOGW("ZN_OTHER: failed to set sockcreate to '%s' (errno=%d), falling back to tracer ctx",
                 ctx.c_str(), errno);
        }
    }
    int rc = socketpair(domain, type, 0, sv);
    int saved = errno;
    if (set_ctx) (void) set_thread_sockcreate(nullptr);
    errno = saved;
    if (rc == 0) return true;
    if (set_ctx) {
        LOGW("ZN_OTHER: socketpair in ctx '%s' failed (errno=%d), falling back to tracer ctx",
             ctx.c_str(), saved);
        return socketpair(domain, type, 0, sv) == 0;
    }
    return false;
}

#ifndef ANDROID_DLEXT_USE_NAMESPACE
#define ANDROID_DLEXT_USE_NAMESPACE 0x200
#endif
constexpr uint64_t kAndroidNamespaceTypeShared = 0x2;

// Builds the argument vector for bionic's:
//   android_namespace_t *__loader_android_create_namespace(
//       const char *name,
//       const char *ld_library_path,
//       const char *default_library_path,
//       uint64_t type,
//       const char *permitted_when_isolated_path,
//       android_namespace_t *parent_namespace,
//       const void *caller_addr);
std::vector<long> build_create_namespace_args(uintptr_t remote_name, uint64_t ns_type,
                                              uintptr_t caller_addr) {
#if defined(__aarch64__) || defined(__x86_64__) || (defined(__riscv) && __riscv_xlen == 64)
    return {
        static_cast<long>(remote_name),
        0,
        0,
        static_cast<long>(ns_type),
        0,
        0,
        static_cast<long>(caller_addr),
    };
#elif defined(__arm__)
    // 32-bit AAPCS aligns the 64-bit `type` parameter on an 8-byte boundary (skipping r3).
    const auto lo = static_cast<long>(static_cast<uint32_t>(ns_type & 0xffffffffu));
    const auto hi = static_cast<long>(static_cast<uint32_t>(ns_type >> 32));
    return {
        static_cast<long>(remote_name),
        0,
        0,
        0,
        lo,
        hi,
        0,
        0,
        static_cast<long>(caller_addr),
    };
#elif defined(__i386__)
    // 32-bit System V passes all arguments on the stack with 4-byte alignment.
    const auto lo = static_cast<long>(static_cast<uint32_t>(ns_type & 0xffffffffu));
    const auto hi = static_cast<long>(static_cast<uint32_t>(ns_type >> 32));
    return {
        static_cast<long>(remote_name),
        0,
        0,
        lo,
        hi,
        0,
        0,
        static_cast<long>(caller_addr),
    };
#else
#error "Unsupported architecture for __loader_android_create_namespace"
#endif
}

class ScopedThreadQuiesce {
public:
    explicit ScopedThreadQuiesce(pid_t leader) : leader_(leader) {
        constexpr auto kPerThreadTimeout = std::chrono::milliseconds{150};
        constexpr auto kTotalTimeout = std::chrono::milliseconds{500};
        const auto total_deadline = std::chrono::steady_clock::now() + kTotalTimeout;

        const std::string task_dir = "/proc/" + std::to_string(leader) + "/task";
        DIR *dir = opendir(task_dir.c_str());
        if (!dir) {
            ok_ = false;
            return;
        }
        struct dirent *de = nullptr;
        while ((de = readdir(dir)) != nullptr) {
            if (is_ptrace_abort_requested() ||
                std::chrono::steady_clock::now() >= total_deadline) {
                LOGW("ScopedThreadQuiesce: total budget exhausted or abort requested for pid %d",
                     leader_);
                ok_ = false;
                break;
            }
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            char *end = nullptr;
            long val = strtol(de->d_name, &end, 10);
            if (!end || *end != '\0' || val <= 0) continue;
            const pid_t tid = static_cast<pid_t>(val);
            if (tid == leader_) continue;
            if (ptrace(PTRACE_SEIZE, tid, 0, 0) != 0) {
                if (errno == ESRCH) continue;
                LOGW("ScopedThreadQuiesce: PTRACE_SEIZE failed on tid %d of pid %d: %s", tid,
                     leader_, strerror(errno));
                ok_ = false;
                break;
            }
            if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) != 0) {
                const int err = errno;
                if (err == ESRCH) continue;
                LOGW("ScopedThreadQuiesce: PTRACE_INTERRUPT failed on tid %d of pid %d: %s", tid,
                     leader_, strerror(err));
                ptrace(PTRACE_DETACH, tid, 0, 0);
                ok_ = false;
                break;
            }

            const auto thread_deadline =
                std::min(std::chrono::steady_clock::now() + kPerThreadTimeout, total_deadline);
            bool stopped = false;
            bool timed_out_or_aborted = false;
            int st = 0;
            long sleep_ms = 1;
            for (;;) {
                if (is_ptrace_abort_requested() ||
                    std::chrono::steady_clock::now() >= thread_deadline) {
                    timed_out_or_aborted = true;
                    break;
                }
                const pid_t w = waitpid(tid, &st, __WALL | WNOHANG);
                if (w == -1) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (w == 0) {
                    const auto now = std::chrono::steady_clock::now();
                    if (now >= thread_deadline) {
                        timed_out_or_aborted = true;
                        break;
                    }
                    long wait_ms = sleep_ms;
                    const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                            thread_deadline - now)
                                            .count();
                    if (rem_ms > 0 && rem_ms < wait_ms) wait_ms = static_cast<long>(rem_ms);
                    struct timespec ts{.tv_sec = 0, .tv_nsec = wait_ms * 1000000L};
                    nanosleep(&ts, nullptr);
                    sleep_ms = std::min<long>(sleep_ms * 2, 5);
                    continue;
                }
                if (WIFEXITED(st) || WIFSIGNALED(st)) break;
                if (WIFSTOPPED(st)) {
                    if ((st >> 16) == PTRACE_EVENT_STOP || WSTOPSIG(st) == SIGSTOP) {
                        stopped = true;
                        break;
                    }
                    int sig = (st >> 16) == 0 ? WSTOPSIG(st) : 0;
                    if (sig == SIGSTOP || sig == SIGTRAP) sig = 0;
                    if (ptrace(PTRACE_CONT, tid, 0, sig) != 0) break;
                    sleep_ms = 1;
                }
            }
            if (stopped) {
                paused_.push_back(tid);
            } else {
                ptrace(PTRACE_DETACH, tid, 0, 0);
                if (timed_out_or_aborted) {
                    LOGW("ScopedThreadQuiesce: tid %d of pid %d did not quiesce in time "
                         "(abort=%d)",
                         tid, leader_, is_ptrace_abort_requested() ? 1 : 0);
                    ok_ = false;
                    break;
                }
            }
        }
        closedir(dir);
        if (!ok_) {
            detach_all();
        }
    }

    ~ScopedThreadQuiesce() { detach_all(); }

    [[nodiscard]] bool ok() const noexcept { return ok_; }

    ScopedThreadQuiesce(const ScopedThreadQuiesce &) = delete;
    ScopedThreadQuiesce &operator=(const ScopedThreadQuiesce &) = delete;

private:
    void detach_all() noexcept {
        for (pid_t tid : paused_) {
            ptrace(PTRACE_DETACH, tid, 0, 0);
        }
        paused_.clear();
    }

    pid_t leader_;
    std::vector<pid_t> paused_;
    bool ok_ = true;
};

struct RemoteMutationGuard {
    RemoteMutationGuard() { set_remote_mutation_active(true); }
    ~RemoteMutationGuard() { set_remote_mutation_active(false); }

    RemoteMutationGuard(const RemoteMutationGuard &) = delete;
    RemoteMutationGuard &operator=(const RemoteMutationGuard &) = delete;
};

// Defer async signals while executing remote calls so SIGCHLD or ART RT signals
// do not interrupt dlopen() while holding bionic's g_dl_mutex.
struct AsyncSigMaskGuard {
    int pid;
    uint64_t old_mask = 0;
    bool active = false;

    explicit AsyncSigMaskGuard(int p) : pid(p) {
        if (ptrace(PTRACE_GETSIGMASK, pid, sizeof(old_mask), &old_mask) == 0) {
            uint64_t new_mask = ~uint64_t{0};
            constexpr int kSyncSigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE,
                                         SIGTRAP, SIGABRT, SIGSYS};
            for (int sig : kSyncSigs) {
                if (sig > 0 && sig <= 64) {
                    new_mask &= ~(uint64_t{1} << (sig - 1));
                }
            }
            if (ptrace(PTRACE_SETSIGMASK, pid, sizeof(new_mask), &new_mask) == 0) {
                active = true;
            }
        }
    }

    ~AsyncSigMaskGuard() {
        if (active) {
            ptrace(PTRACE_SETSIGMASK, pid, sizeof(old_mask), &old_mask);
        }
    }

    AsyncSigMaskGuard(const AsyncSigMaskGuard &) = delete;
    AsyncSigMaskGuard &operator=(const AsyncSigMaskGuard &) = delete;
};

bool has_dynamic_interpreter(int pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    ElfW(Ehdr) ehdr{};
    if (pread(fd, &ehdr, sizeof(ehdr), 0) != static_cast<ssize_t>(sizeof(ehdr))) {
        close(fd);
        return false;
    }
    constexpr unsigned char kExpectedClass = (sizeof(void *) == 8) ? ELFCLASS64 : ELFCLASS32;
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != kExpectedClass ||
        ehdr.e_phentsize < sizeof(ElfW(Phdr)) || ehdr.e_phnum == 0 || ehdr.e_phnum > 256) {
        close(fd);
        return false;
    }

    const uint64_t max_off = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
    const uint64_t phoff = static_cast<uint64_t>(ehdr.e_phoff);
    if (phoff > max_off) {
        close(fd);
        return false;
    }

    bool found_interp = false;
    for (ElfW(Half) i = 0; i < ehdr.e_phnum; ++i) {
        const uint64_t delta =
            static_cast<uint64_t>(i) * static_cast<uint64_t>(ehdr.e_phentsize);
        if (delta > max_off - phoff) break;
        ElfW(Phdr) ph{};
        if (pread(fd, &ph, sizeof(ph), static_cast<off_t>(phoff + delta)) !=
            static_cast<ssize_t>(sizeof(ph))) {
            break;
        }
        if (ph.p_type == PT_INTERP) {
            found_interp = true;
            break;
        }
    }
    close(fd);
    return found_interp;
}

#if defined(__LP64__)

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

// ELF64 PT_LOAD span that ANDROID_DLEXT_RESERVED_ADDRESS has to cover.
struct Elf64LoadSpan {
    uintptr_t start_vaddr = 0;
    size_t load_size = 0;
};

bool compute_elf64_load_span(const char *lib_path, Elf64LoadSpan &out) {
    if (lib_path == nullptr) return false;
    const long page_size_l = sysconf(_SC_PAGESIZE);
    if (page_size_l <= 0) return false;
    const uintptr_t pg = static_cast<uintptr_t>(page_size_l);
    if ((pg & (pg - 1)) != 0) return false;
    const uintptr_t window_size = pg << 17;  // 512 MiB (4K) / 2 GiB (16K)

    const int fd = open(lib_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    Elf64_Ehdr ehdr{};
    const ssize_t hdr_n = pread(fd, &ehdr, sizeof(ehdr), 0);
    if (hdr_n != static_cast<ssize_t>(sizeof(ehdr)) ||
        memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB || ehdr.e_phentsize != sizeof(Elf64_Phdr) ||
        ehdr.e_phnum == 0 || ehdr.e_phnum > 64 ||
        ehdr.e_phoff > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
        close(fd);
        return false;
    }
    std::vector<Elf64_Phdr> phdrs(ehdr.e_phnum);
    const size_t ph_bytes = phdrs.size() * sizeof(Elf64_Phdr);
    const ssize_t ph_n = pread(fd, phdrs.data(), ph_bytes, static_cast<off_t>(ehdr.e_phoff));
    close(fd);
    if (ph_n != static_cast<ssize_t>(ph_bytes)) return false;

    // Match bionic phdr_table_get_load_size(): raw PT_LOAD extremes, aligned to the
    // runtime page size only. The window is 512 MiB / 2 GiB aligned, so p_align is satisfied by
    // construction; rounding max_vaddr up to p_align would leave a PROT_NONE tail.
    uintptr_t min_vaddr = UINTPTR_MAX;
    uintptr_t max_vaddr = 0;
    for (const auto &ph : phdrs) {
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
        if (ph.p_memsz > UINTPTR_MAX - ph.p_vaddr) return false;
        if (ph.p_vaddr < min_vaddr) min_vaddr = ph.p_vaddr;
        const uintptr_t seg_end = ph.p_vaddr + ph.p_memsz;
        if (seg_end > max_vaddr) max_vaddr = seg_end;
    }
    if (min_vaddr >= max_vaddr) return false;
    if (max_vaddr > UINTPTR_MAX - (pg - 1)) return false;
    const uintptr_t aligned_min = min_vaddr & ~(pg - 1);
    const uintptr_t aligned_max = (max_vaddr + pg - 1) & ~(pg - 1);
    if (aligned_min != 0 || aligned_min >= aligned_max) return false;
    const size_t load_size = static_cast<size_t>(aligned_max - aligned_min);
    if (load_size == 0 || load_size >= window_size) return false;
    out.start_vaddr = aligned_min;
    out.load_size = load_size;
    return true;
}

// Bionic keeps one CFI shadow page (pg bytes) per (pg << 17) VA window (2 bytes per 256 KiB
// granule: 512 MiB on 4 KiB pages, 2 GiB on 16 KiB pages). A shadow page that is still
// PROT_NONE has never been written, so its window belongs to no loaded image. Walk outward
// from the middle of the largest contiguous "[anon:cfi shadow]" run.
bool find_private_cfi_window(const std::vector<MapInfo> &maps, size_t skip,
                             uintptr_t &out_window, bool *has_cfi_shadow = nullptr) {
    if (has_cfi_shadow) *has_cfi_shadow = false;
    const long page_size_l = sysconf(_SC_PAGESIZE);
    if (page_size_l <= 0) return false;
    const uintptr_t pg = static_cast<uintptr_t>(page_size_l);
    if ((pg & (pg - 1)) != 0) return false;
    const uintptr_t window_size = pg << 17;

    uintptr_t run_start = 0;
    uintptr_t run_end = 0;
    uintptr_t shadow_base = 0;
    uintptr_t shadow_end = 0;
    for (const auto &m : maps) {
        if (m.end <= m.start) continue;
        if (m.path == "[anon:cfi shadow]") {
            if (run_end != 0 && run_end == m.start) {
                run_end = m.end;
            } else {
                run_start = m.start;
                run_end = m.end;
            }
            if (run_end - run_start > shadow_end - shadow_base) {
                shadow_base = run_start;
                shadow_end = run_end;
            }
        } else {
            run_start = 0;
            run_end = 0;
        }
    }
    if (shadow_base >= shadow_end) return false;
    if (has_cfi_shadow) *has_cfi_shadow = true;

    const size_t shadow_pages = static_cast<size_t>(shadow_end - shadow_base) / pg;
    uintptr_t max_mapped_end = 0;
    for (const auto &m : maps) {
        if (m.end <= m.start) continue;
        if (m.path == "[vsyscall]" || m.path == "[vectors]") continue;
#if defined(__x86_64__)
        constexpr uintptr_t kX86_64MaxUserVa = 0x7ffffffff000ULL;
        if (m.start >= kX86_64MaxUserVa) continue;
        const uintptr_t clamped_end = std::min(m.end, kX86_64MaxUserVa);
        if (clamped_end > max_mapped_end) max_mapped_end = clamped_end;
#else
        if (m.end > max_mapped_end) max_mapped_end = m.end;
#endif
    }
    const size_t max_usable_pages =
        std::min(shadow_pages, static_cast<size_t>(max_mapped_end / window_size));
    if (max_usable_pages <= 32) return false;

    const size_t first = std::max<size_t>(16, max_usable_pages / 4);
    const size_t last = max_usable_pages - 16;
    if (first >= last) return false;
    const size_t span = last - first;
    const size_t mid = first + span / 2;
    const size_t max_steps = span < 4096 ? span : 4096;
    size_t seen = 0;
    for (size_t step = 0; step < max_steps; ++step) {
        const size_t index = (step & 1U) ? (mid + (step + 1) / 2) : (mid - step / 2);
        if (index < first || index >= last) continue;
        const uintptr_t shadow_page = shadow_base + static_cast<uintptr_t>(index) * pg;
        const MapInfo *shadow_map = nullptr;
        for (const auto &m : maps) {
            if (m.start <= shadow_page && shadow_page < m.end && m.path == "[anon:cfi shadow]") {
                shadow_map = &m;
                break;
            }
        }
        if (shadow_map == nullptr || shadow_map->perms != 0) continue;
        const uintptr_t window = static_cast<uintptr_t>(index) * window_size;
        if (window == 0 || window > UINTPTR_MAX - window_size) continue;
        if (window + window_size > max_mapped_end) continue;
        bool overlap = false;
        for (const auto &m : maps) {
            if (m.start < window + window_size && window < m.end) {
                overlap = true;
                break;
            }
        }
        if (overlap) continue;
        if (seen++ < skip) continue;
        out_window = window;
        return true;
    }
    return false;
}

bool remote_munmap_quiet(int pid, struct user_regs_struct &regs, uintptr_t munmap_fn,
                         uintptr_t return_addr, uintptr_t addr, size_t size) {
    std::vector<long> args{static_cast<long>(addr), static_cast<long>(size)};
    bool ok = false;
    (void) remote_call(pid, regs, munmap_fn, return_addr, args, &ok,
                       std::chrono::milliseconds{500});
    return ok;
}

// A PROT_NONE reservation of libzygisk's load span inside an exclusive CFI shadow window in
// the tracee. It stays mapped after a successful load; the destructor releases it if the load
// fails while the tracee is still healthy.
struct RemoteWindowReservation {
    int pid = -1;
    user_regs_struct clean_regs{};
    bool has_regs = false;
    const uintptr_t *lowest_sp = nullptr;
    const bool *remote_healthy = nullptr;
    uintptr_t munmap_fn = 0;
    uintptr_t return_addr = 0;
    uintptr_t addr = 0;
    size_t size = 0;
    bool armed = false;

    RemoteWindowReservation() = default;
    RemoteWindowReservation(const RemoteWindowReservation &) = delete;
    RemoteWindowReservation &operator=(const RemoteWindowReservation &) = delete;

    void disarm() { armed = false; }

    void reset() {
        if (armed && pid > 0 && has_regs && munmap_fn != 0 && addr != 0 && size != 0 &&
            (remote_healthy == nullptr || *remote_healthy)) {
            user_regs_struct call_regs = clean_regs;
            if (lowest_sp != nullptr && *lowest_sp != 0 && *lowest_sp < call_regs.REG_SP) {
                call_regs.REG_SP = *lowest_sp;
            }
            align_stack(call_regs, 64);
            (void) remote_munmap_quiet(pid, call_regs, munmap_fn, return_addr, addr, size);
        }
        armed = false;
        addr = 0;
        size = 0;
    }

    ~RemoteWindowReservation() { reset(); }
};

int read_remote_errno(int pid, struct user_regs_struct &regs, uintptr_t errno_fn,
                      uintptr_t return_addr, bool *remote_healthy) {
    if (errno_fn == 0) return 0;
    std::vector<long> no_args;
    bool ok = false;
    const auto ptr = remote_call(pid, regs, errno_fn, return_addr, no_args, &ok);
    if (!ok) {
        if (remote_healthy) *remote_healthy = false;
        return 0;
    }
    if (ptr == 0) return 0;
    int value = 0;
    if (read_proc(pid, static_cast<uintptr_t>(ptr), &value, sizeof(value)) !=
        static_cast<ssize_t>(sizeof(value))) {
        return 0;
    }
    return value;
}

bool reserve_remote_cfi_window(int pid, struct user_regs_struct &regs,
                               const user_regs_struct &clean_regs, const uintptr_t *lowest_sp,
                               bool *remote_healthy, const std::vector<MapInfo> &maps,
                               uintptr_t return_addr, uintptr_t mmap_fn, uintptr_t munmap_fn,
                               uintptr_t errno_fn, size_t load_size,
                               RemoteWindowReservation &reservation, uintptr_t &out_window,
                               bool &has_cfi_shadow) {
    has_cfi_shadow = false;
    if (load_size == 0) return false;
    for (size_t attempt = 0; attempt < 4; ++attempt) {
        uintptr_t window = 0;
        bool found_shadow = false;
        if (!find_private_cfi_window(maps, attempt, window, &found_shadow)) {
            if (found_shadow) has_cfi_shadow = true;
            break;
        }
        has_cfi_shadow = true;
        // Reserve only the bytes the loader will actually map (load_size), never the
        // whole 512 MiB / 2 GiB window: after a successful load no PROT_NONE placeholder is left.
        std::vector<long> args{static_cast<long>(window),
                               static_cast<long>(load_size),
                               PROT_NONE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                               -1,
                               0};
        bool call_ok = false;
        auto ret = remote_call(pid, regs, mmap_fn, return_addr, args, &call_ok);
        if (!call_ok) {
            if (remote_healthy) *remote_healthy = false;
            LOGW("cfi window: remote mmap(PROT_NONE) did not return cleanly in pid %d", pid);
            return false;
        }
        bool reserved = (ret == window);
        if (!reserved && static_cast<long>(ret) == -1) {
            const int err = read_remote_errno(pid, regs, errno_fn, return_addr, remote_healthy);
            if (remote_healthy && !*remote_healthy) return false;
            if (err == EINVAL || err == EOPNOTSUPP) {
                // Kernels without MAP_FIXED_NOREPLACE: pass window as a plain hint.
                // Never fall back to MAP_FIXED (it would clobber an existing mapping).
                args[3] = MAP_PRIVATE | MAP_ANONYMOUS;
                bool retry_ok = false;
                auto retry = remote_call(pid, regs, mmap_fn, return_addr, args, &retry_ok);
                if (!retry_ok) {
                    if (remote_healthy) *remote_healthy = false;
                    LOGW("cfi window: remote hint mmap did not return cleanly in pid %d", pid);
                    return false;
                }
                if (retry == window) {
                    reserved = true;
                } else if (static_cast<long>(retry) != -1) {
                    if (!remote_munmap_quiet(pid, regs, munmap_fn, return_addr, retry, load_size)) {
                        if (remote_healthy) *remote_healthy = false;
                        return false;
                    }
                }
            }
        } else if (!reserved && static_cast<long>(ret) != -1) {
            if (!remote_munmap_quiet(pid, regs, munmap_fn, return_addr, ret, load_size)) {
                if (remote_healthy) *remote_healthy = false;
                return false;
            }
        }
        if (!reserved) continue;
        reservation.pid = pid;
        reservation.clean_regs = clean_regs;
        reservation.has_regs = true;
        reservation.lowest_sp = lowest_sp;
        reservation.remote_healthy = remote_healthy;
        reservation.munmap_fn = munmap_fn;
        reservation.return_addr = return_addr;
        reservation.addr = window;
        reservation.size = load_size;
        reservation.armed = true;
        out_window = window;
        return true;
    }
    return false;
}

struct PrivateCfiWindow {
    uintptr_t addr = 0;
    size_t load_size = 0;
    bool valid() const { return addr != 0 && load_size != 0; }
};

bool prepare_private_cfi_window(int pid, struct user_regs_struct &regs,
                                const user_regs_struct &clean_regs, const uintptr_t *lowest_sp,
                                bool *remote_healthy, const std::vector<MapInfo> &maps,
                                const std::vector<MapInfo> &local_map, uintptr_t return_addr,
                                const char *lib_path, RemoteWindowReservation &reservation,
                                PrivateCfiWindow &out) {
    Elf64LoadSpan span;
    if (!compute_elf64_load_span(lib_path, span)) {
        LOGW("cfi window: cannot read the ELF64 PT_LOAD span of %s", lib_path);
        return false;
    }
    const auto mmap_fn =
        reinterpret_cast<uintptr_t>(find_func_addr(pid, local_map, maps, "libc.so", "mmap"));
    const auto munmap_fn =
        reinterpret_cast<uintptr_t>(find_func_addr(pid, local_map, maps, "libc.so", "munmap"));
    const auto errno_fn =
        reinterpret_cast<uintptr_t>(find_func_addr(pid, local_map, maps, "libc.so", "__errno"));
    if (mmap_fn == 0 || munmap_fn == 0) {
        LOGW("cfi window: remote libc mmap/munmap unavailable in pid %d", pid);
        return false;
    }
    uintptr_t window = 0;
    bool has_cfi_shadow = false;
    if (!reserve_remote_cfi_window(pid, regs, clean_regs, lowest_sp, remote_healthy, maps,
                                   return_addr, mmap_fn, munmap_fn, errno_fn, span.load_size,
                                   reservation, window, has_cfi_shadow)) {
        if (!has_cfi_shadow) {
            LOGV("cfi window: no [anon:cfi shadow] in pid %d; skipping exclusive window", pid);
        } else {
            LOGW("cfi window: no free CFI window could be reserved in pid %d", pid);
        }
        return false;
    }
    out.addr = window;
    out.load_size = span.load_size;
    LOGI("cfi window: reserved exclusive CFI window 0x%" PRIxPTR " for %s (load_size 0x%zx)",
         window, lib_path, span.load_size);
    return true;
}

#endif  // defined(__LP64__)

}  // namespace

/**
 * @brief Shared logic to remotely load and initialize the injected library.
 */
static bool execute_remote_injection(int pid, struct user_regs_struct &regs, const char *lib_path,
                                     TraceMode mode, bool *hooked,
                                     bool *rollback_failed = nullptr,
                                     bool clear_ptrace_msg = false) {
    struct RemoteStackCleaner {
        int pid;
        std::vector<std::pair<uintptr_t, size_t>> regions;
        uintptr_t lowest_sp = 0;

        uintptr_t push(struct user_regs_struct &target_regs, const char *str) {
            const size_t len = strlen(str) + 1;
            const uintptr_t addr = push_string(pid, target_regs, str);
            if (addr != 0) {
                regions.emplace_back(addr, len);
                if (lowest_sp == 0 || addr < lowest_sp) lowest_sp = addr;
            }
            return addr;
        }

        uintptr_t push_raw(struct user_regs_struct &target_regs, const void *data, size_t len) {
            const uintptr_t addr = push_bytes(pid, target_regs, data, len);
            if (addr != 0) {
                regions.emplace_back(addr, len);
                if (lowest_sp == 0 || addr < lowest_sp) lowest_sp = addr;
            }
            return addr;
        }

        ~RemoteStackCleaner() {
            if (regions.empty()) return;
            size_t max_len = 0;
            for (const auto &[addr, len] : regions) {
                (void) addr;
                if (len > max_len) max_len = len;
            }
            std::vector<uint8_t> zeros(max_len, 0);
            for (const auto &[addr, len] : regions) {
                write_proc(pid, addr, zeros.data(), len);
            }
        }
    };

#if defined(__aarch64__)
    // Clear the BTYPE field (bits 10 and 11) in PSTATE.
    // Whatever indirect branch the tracee last took may have left BTYPE at 0b11.
    // If we jump into BTI-protected bionic libraries (like libdl.so) with BTYPE=0b11,
    // the CPU will throw a Branch Target Exception (SIGILL). The caller keeps the
    // original PSTATE in its backup, so the tracee still validates its own BTI pad
    // upon final resume.
    regs.pstate &= ~(3ULL << 10);
#endif

    auto map = MapInfo::Scan(std::to_string(pid));
    auto local_map = MapInfo::Scan();
    auto libc_return_addr = find_module_return_addr(map, "libc.so");
    if (libc_return_addr == nullptr) {
        libc_return_addr = reinterpret_cast<void *>(0xdead0000);
    }

    bool init_bridge_resident = false;
    std::string mapped_bridge_path;
    if (mode == TraceMode::INIT_AGENT) {
        if (find_module_base(map, "libc.so") == nullptr ||
            (find_module_base(map, "libdl.so") == nullptr &&
             find_func_addr(pid, local_map, map, "libdl.so", "dlopen") == nullptr)) {
            LOGW("PID %d lacks dynamic libc/libdl (static init?); cannot install PLT bridge", pid);
            return false;
        }
        const std::string bridge_suffix = std::string("/") + init_bridge::kBridgeLibName;
        const std::string deleted_suffix = bridge_suffix + " (deleted)";
        for (const auto &info : map) {
            if (info.path.ends_with(bridge_suffix)) {
                init_bridge_resident = true;
                mapped_bridge_path = info.path;
                break;
            }
            if (info.path.ends_with(deleted_suffix)) {
                init_bridge_resident = true;
                mapped_bridge_path =
                    info.path.substr(0, info.path.size() - strlen(" (deleted)"));
                break;
            }
        }
    }

    // State prepared upfront for TraceMode::ZN_OTHER before modifying target stack/regs.
    std::vector<zygiskd::ZnPlanEntry> zn_plan;
    std::vector<UniqueFd> zn_broker_fds;
    UniqueFd local_lib_fd;
    UniqueFd boot_host_fd;
    UniqueFd boot_remote_fd;
    std::string zn_proc_path;
    std::string zn_proc_name;

    if (mode == TraceMode::ZN_OTHER) {
        zn_proc_path = get_program(pid);
        constexpr std::string_view kDeleted = " (deleted)";
        if (zn_proc_path.size() > kDeleted.size() &&
            zn_proc_path.compare(zn_proc_path.size() - kDeleted.size(), kDeleted.size(), kDeleted) ==
                0) {
            zn_proc_path.resize(zn_proc_path.size() - kDeleted.size());
        }
        const auto slash = zn_proc_path.rfind('/');
        zn_proc_name =
            (slash == std::string::npos) ? zn_proc_path : zn_proc_path.substr(slash + 1);

        zn_plan = zygiskd::GetZnFilePlan(zn_proc_name, zn_proc_path, 5);
        if (zn_plan.empty()) {
            LOGI("ZN_OTHER: no matching ZN modules for pid %d (%s), skipping", pid,
                 zn_proc_path.c_str());
            if (hooked) *hooked = false;
            return true;
        }

        if (find_module_base(map, "libc.so") == nullptr ||
            find_func_addr(pid, local_map, map, "libdl.so", "android_dlopen_ext") == nullptr ||
            find_func_addr(pid, local_map, map, "libdl.so", "dlsym") == nullptr) {
            LOGE("ZN_OTHER: target pid %d lacks required libc/libdl symbols", pid);
            return false;
        }

        local_lib_fd = UniqueFd(open(lib_path, O_RDONLY | O_CLOEXEC));
        if (local_lib_fd.get() < 0) {
            PLOGE("ZN_OTHER: open %s", lib_path);
            return false;
        }

        const std::string target_ctx = read_proc_selinux_ctx(pid);
        int boot_sv[2] = {-1, -1};
        if (!create_socketpair_in_ctx(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, boot_sv, target_ctx)) {
            PLOGE("ZN_OTHER: socketpair bootstrap");
            return false;
        }
        boot_host_fd = UniqueFd(boot_sv[0]);
        boot_remote_fd = UniqueFd(boot_sv[1]);
        {
            struct timeval tv{.tv_sec = 5, .tv_usec = 0};
            setsockopt(boot_host_fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(boot_host_fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        }

        zn_broker_fds.reserve(zn_plan.size());
        for (const auto &entry : zn_plan) {
            int broker_client = -1;
            if (entry.companion) {
                int bsv[2] = {-1, -1};
                if (create_socketpair_in_ctx(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, bsv, target_ctx)) {
                    struct timeval tv{.tv_sec = 3, .tv_usec = 0};
                    setsockopt(bsv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                    if (zygiskd::RegisterZnCompanionBroker(entry.lib_path, bsv[1])) {
                        broker_client = bsv[0];
                    } else {
                        close(bsv[0]);
                    }
                    close(bsv[1]);
                }
            }
            zn_broker_fds.emplace_back(broker_client);
        }
    }

    // Reserve red-zone/scratch slack below the interrupted frame before pushing arguments.
    regs.REG_SP = (regs.REG_SP - 256) & ~uintptr_t{0xf};
    const user_regs_struct clean_regs = regs;
    bool remote_healthy = true;
    RemoteStackCleaner stack_cleaner{pid, {}, static_cast<uintptr_t>(regs.REG_SP)};

    uintptr_t remote_handle = 0;
    ScopedRemoteFd remote_boot_fd;
    const auto init_call_timeout =
        (mode == TraceMode::INIT_AGENT) ? std::chrono::milliseconds{5000}
                                        : std::chrono::milliseconds{0};
    // Never abort an already-in-flight remote_call() in INIT_AGENT; cooperative abort checks
    // are performed between calls instead.
    constexpr bool init_honor_abort = false;

#if defined(__LP64__)
    RemoteWindowReservation cfi_window;
    PrivateCfiWindow cfi_priv;
#endif

    if (mode == TraceMode::ZN_OTHER) {
        auto socket_fn = find_func_addr(pid, local_map, map, "libc.so", "socket");
        auto setsockopt_fn = find_func_addr(pid, local_map, map, "libc.so", "setsockopt");
        auto bind_fn = find_func_addr(pid, local_map, map, "libc.so", "bind");
        auto recvmsg_fn = find_func_addr(pid, local_map, map, "libc.so", "recvmsg");
        auto close_fn = find_func_addr(pid, local_map, map, "libc.so", "close");
        auto android_dlopen_ext_fn =
            find_func_addr(pid, local_map, map, "libdl.so", "android_dlopen_ext");
        if (!socket_fn || !setsockopt_fn || !bind_fn || !recvmsg_fn || !close_fn ||
            !android_dlopen_ext_fn) {
            LOGE("ZN_OTHER: missing required remote syscall/dl symbols");
            return false;
        }
        const auto close_fn_addr = reinterpret_cast<uintptr_t>(close_fn);
        const auto ret_addr = reinterpret_cast<uintptr_t>(libc_return_addr);

        std::vector<long> args{AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0};
        bool call_ok = false;
        auto rsock_ret =
            remote_call(pid, regs, reinterpret_cast<uintptr_t>(socket_fn), ret_addr, args, &call_ok);
        if (!call_ok || static_cast<int>(rsock_ret) < 0) {
            if (!call_ok) remote_healthy = false;
            LOGE("ZN_OTHER: remote socket() failed");
            return false;
        }
        ScopedRemoteFd rsock(pid, clean_regs, &stack_cleaner.lowest_sp, &remote_healthy,
                             close_fn_addr, ret_addr, static_cast<int>(rsock_ret));

        const int passcred = 1;
        auto remote_passcred = stack_cleaner.push_raw(regs, &passcred, sizeof(passcred));
        if (!remote_passcred) return false;
        args = {rsock.get(), SOL_SOCKET, SO_PASSCRED, static_cast<long>(remote_passcred),
                static_cast<long>(sizeof(passcred))};
        call_ok = false;
        auto opt_ret = remote_call(pid, regs, reinterpret_cast<uintptr_t>(setsockopt_fn), ret_addr,
                                   args, &call_ok);
        if (!call_ok || static_cast<int>(opt_ret) != 0) {
            if (!call_ok) remote_healthy = false;
            LOGE("ZN_OTHER: remote setsockopt(SO_PASSCRED) failed");
            return false;
        }

        std::array<uint8_t, 16> rand_bytes{};
        if (!fill_random_bytes(rand_bytes.data(), rand_bytes.size())) {
            PLOGE("ZN_OTHER: failed to generate random bootstrap socket name");
            return false;
        }
        static constexpr char kHex[] = "0123456789abcdef";
        char sock_name[33] = {};
        for (size_t i = 0; i < rand_bytes.size(); ++i) {
            sock_name[i * 2] = kHex[(rand_bytes[i] >> 4) & 0x0Fu];
            sock_name[i * 2 + 1] = kHex[rand_bytes[i] & 0x0Fu];
        }
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        const int nlen = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "%s", sock_name);
        if (nlen <= 0 || static_cast<size_t>(nlen) >= sizeof(addr.sun_path) - 1) {
            LOGE("ZN_OTHER: invalid abstract socket name length %d", nlen);
            return false;
        }
        const socklen_t addrlen = static_cast<socklen_t>(sizeof(sa_family_t) + 1 + nlen);
        auto remote_addr = stack_cleaner.push_raw(regs, &addr, sizeof(addr));
        if (!remote_addr) return false;

        args = {rsock.get(), static_cast<long>(remote_addr), static_cast<long>(addrlen)};
        call_ok = false;
        auto bind_ret =
            remote_call(pid, regs, reinterpret_cast<uintptr_t>(bind_fn), ret_addr, args, &call_ok);
        if (!call_ok || static_cast<int>(bind_ret) != 0) {
            if (!call_ok) remote_healthy = false;
            LOGE("ZN_OTHER: remote bind() failed");
            return false;
        }

        int lsock = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (lsock < 0) {
            PLOGE("ZN_OTHER: local socket");
            return false;
        }
        uint8_t send_byte = 1;
        struct iovec siov{.iov_base = &send_byte, .iov_len = sizeof(send_byte)};
        union {
            char buf[CMSG_SPACE(sizeof(int) * 2)];
            struct cmsghdr align;
        } sctrl{};
        struct msghdr smsg{};
        smsg.msg_name = &addr;
        smsg.msg_namelen = addrlen;
        smsg.msg_iov = &siov;
        smsg.msg_iovlen = 1;
        smsg.msg_control = sctrl.buf;
        smsg.msg_controllen = sizeof(sctrl.buf);
        auto *scmsg = CMSG_FIRSTHDR(&smsg);
        scmsg->cmsg_level = SOL_SOCKET;
        scmsg->cmsg_type = SCM_RIGHTS;
        scmsg->cmsg_len = CMSG_LEN(sizeof(int) * 2);
        const int fds_to_send[2] = {local_lib_fd.get(), boot_remote_fd.get()};
        memcpy(CMSG_DATA(scmsg), fds_to_send, sizeof(fds_to_send));
        smsg.msg_controllen = scmsg->cmsg_len;
        ssize_t sent = -1;
        do {
            sent = sendmsg(lsock, &smsg, 0);
        } while (sent < 0 && errno == EINTR);
        int send_errno = errno;
        close(lsock);
        local_lib_fd = UniqueFd();
        boot_remote_fd = UniqueFd();
        if (sent != static_cast<ssize_t>(sizeof(send_byte))) {
            errno = send_errno;
            PLOGE("ZN_OTHER: sendmsg SCM_RIGHTS");
            return false;
        }

        uint32_t dummy_rx = 0;
        auto remote_dummy = stack_cleaner.push_raw(regs, &dummy_rx, sizeof(dummy_rx));
        struct iovec riov{.iov_base = reinterpret_cast<void *>(remote_dummy), .iov_len = sizeof(dummy_rx)};
        auto remote_iov = stack_cleaner.push_raw(regs, &riov, sizeof(riov));
        alignas(struct cmsghdr)
            std::array<char, CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int) * 2)>
                rctrl{};
        auto remote_cmsg = stack_cleaner.push_raw(regs, rctrl.data(), rctrl.size());
        struct msghdr rmsg{};
        rmsg.msg_iov = reinterpret_cast<struct iovec *>(remote_iov);
        rmsg.msg_iovlen = 1;
        rmsg.msg_control = reinterpret_cast<void *>(remote_cmsg);
        rmsg.msg_controllen = rctrl.size();
        auto remote_rmsg = stack_cleaner.push_raw(regs, &rmsg, sizeof(rmsg));
        if (!remote_dummy || !remote_iov || !remote_cmsg || !remote_rmsg) return false;

        args = {rsock.get(), static_cast<long>(remote_rmsg), MSG_DONTWAIT | MSG_CMSG_CLOEXEC};
        call_ok = false;
        auto recvd = remote_call(pid, regs, reinterpret_cast<uintptr_t>(recvmsg_fn), ret_addr,
                                 args, &call_ok);
        if (!call_ok) {
            remote_healthy = false;
            LOGE("ZN_OTHER: remote recvmsg() did not return cleanly");
            return false;
        }
        rsock.reset();
        if (static_cast<ssize_t>(recvd) != 1) {
            LOGE("ZN_OTHER: remote recvmsg() failed (ret=%zd)", static_cast<ssize_t>(recvd));
            return false;
        }

        struct msghdr out_msg{};
        if (read_proc(pid, remote_rmsg, &out_msg, sizeof(out_msg)) !=
                static_cast<ssize_t>(sizeof(out_msg)) ||
            read_proc(pid, remote_cmsg, rctrl.data(), rctrl.size()) !=
                static_cast<ssize_t>(rctrl.size())) {
            return false;
        }
        out_msg.msg_control = rctrl.data();
        out_msg.msg_controllen =
            std::min(static_cast<size_t>(out_msg.msg_controllen), rctrl.size());

        std::vector<int> received_fds;
        struct ucred peer_cred{};
        bool has_cred = false;
        for (auto *cmsg = CMSG_FIRSTHDR(&out_msg); cmsg != nullptr;
             cmsg = CMSG_NXTHDR(&out_msg, cmsg)) {
            if (cmsg->cmsg_level != SOL_SOCKET) continue;
            if (cmsg->cmsg_type == SCM_CREDENTIALS &&
                cmsg->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
                memcpy(&peer_cred, CMSG_DATA(cmsg), sizeof(peer_cred));
                has_cred = true;
            } else if (cmsg->cmsg_type == SCM_RIGHTS && cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
                const size_t data_bytes = cmsg->cmsg_len - CMSG_LEN(0);
                const size_t fd_count = data_bytes / sizeof(int);
                const auto *fd_ptr = CMSG_DATA(cmsg);
                for (size_t i = 0; i < fd_count; ++i) {
                    int rfd = -1;
                    memcpy(&rfd, fd_ptr + i * sizeof(int), sizeof(int));
                    received_fds.push_back(rfd);
                }
            }
        }

        auto close_all_received = [&]() {
            for (int rfd : received_fds) {
                ScopedRemoteFd guard(pid, clean_regs, &stack_cleaner.lowest_sp, &remote_healthy,
                                     close_fn_addr, ret_addr, rfd);
            }
        };

        if ((out_msg.msg_flags & MSG_CTRUNC) != 0) {
            LOGE("ZN_OTHER: target recvmsg cmsg truncated (flags=0x%x)", out_msg.msg_flags);
            close_all_received();
            return false;
        }
        if (!has_cred || peer_cred.pid != getpid() || peer_cred.uid != 0) {
            LOGE("ZN_OTHER: peer credential mismatch (has_cred=%d pid=%d expected=%d uid=%u)",
                 has_cred ? 1 : 0, peer_cred.pid, getpid(), peer_cred.uid);
            close_all_received();
            return false;
        }
        if (received_fds.size() != 2 || received_fds[0] < 0 || received_fds[1] < 0) {
            LOGE("ZN_OTHER: unexpected SCM_RIGHTS fd count=%zu (flags=0x%x)", received_fds.size(),
                 out_msg.msg_flags);
            close_all_received();
            return false;
        }

        ScopedRemoteFd remote_lib_fd(pid, clean_regs, &stack_cleaner.lowest_sp, &remote_healthy,
                                     close_fn_addr, ret_addr, received_fds[0]);
        remote_boot_fd = ScopedRemoteFd(pid, clean_regs, &stack_cleaner.lowest_sp, &remote_healthy,
                                        close_fn_addr, ret_addr, received_fds[1]);

        auto remote_lib_name = stack_cleaner.push(regs, "libzygisk.so");
        android_dlextinfo dlext{};
        dlext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
        dlext.library_fd = remote_lib_fd.get();
#if defined(__LP64__)
        // Also load the fd-backed ZN copy into an exclusive CFI shadow window.
        if (prepare_private_cfi_window(pid, regs, clean_regs, &stack_cleaner.lowest_sp,
                                       &remote_healthy, map, local_map, ret_addr, lib_path,
                                       cfi_window, cfi_priv)) {
            dlext.flags |= ANDROID_DLEXT_RESERVED_ADDRESS;
            dlext.reserved_addr = reinterpret_cast<void *>(cfi_priv.addr);
            dlext.reserved_size = cfi_priv.load_size;
        } else if (!remote_healthy) {
            cfi_window.disarm();
            return false;
        }
#endif
        auto remote_dlext = stack_cleaner.push_raw(regs, &dlext, sizeof(dlext));
        if (!remote_lib_name || !remote_dlext) return false;
        // Use a non-executable address inside the target main executable as the
        // return address so bionic resolves the caller to somain's default linker
        // namespace rather than libc.so's com_android_runtime namespace.
        void *dlopen_return_addr = find_module_return_addr(map, zn_proc_path);
        if (dlopen_return_addr == nullptr && !zn_proc_name.empty()) {
            dlopen_return_addr = find_module_return_addr(map, zn_proc_name);
        }
        if (dlopen_return_addr == nullptr) {
            LOGW("ZN_OTHER: failed to locate return addr in %s, falling back to libc",
                 zn_proc_path.c_str());
            dlopen_return_addr = libc_return_addr;
        } else {
            LOGV("ZN_OTHER: using target executable return addr %p (%s) for android_dlopen_ext",
                 dlopen_return_addr, zn_proc_path.c_str());
        }
        args = {static_cast<long>(remote_lib_name), RTLD_NOW, static_cast<long>(remote_dlext)};
        bool dlopen_ext_ok = false;
        remote_handle =
            remote_call(pid, regs, reinterpret_cast<uintptr_t>(android_dlopen_ext_fn),
                        reinterpret_cast<uintptr_t>(dlopen_return_addr), args, &dlopen_ext_ok);
        if (!dlopen_ext_ok) {
            remote_healthy = false;
#if defined(__LP64__)
            cfi_window.disarm();
#endif
            LOGE("ZN_OTHER: android_dlopen_ext did not return cleanly in pid %d", pid);
            return false;
        }
#if defined(__LP64__)
        if (cfi_priv.valid() && remote_handle == 0) {
            // Release the reserved PROT_NONE window and retry plain ANDROID_DLEXT_USE_LIBRARY_FD
            // before falling back to __loader_android_create_namespace.
            LOGW("ZN_OTHER: reserved-address load rejected in pid %d; retrying plain USE_LIBRARY_FD",
                 pid);
            cfi_window.reset();
            cfi_priv = PrivateCfiWindow{};
            android_dlextinfo plain_dlext{};
            plain_dlext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
            plain_dlext.library_fd = remote_lib_fd.get();
            auto remote_plain_dlext =
                stack_cleaner.push_raw(regs, &plain_dlext, sizeof(plain_dlext));
            if (!remote_plain_dlext) return false;
            std::vector<long> plain_args{static_cast<long>(remote_lib_name), RTLD_NOW,
                                         static_cast<long>(remote_plain_dlext)};
            bool plain_ok = false;
            remote_handle =
                remote_call(pid, regs, reinterpret_cast<uintptr_t>(android_dlopen_ext_fn),
                            reinterpret_cast<uintptr_t>(dlopen_return_addr), plain_args, &plain_ok);
            if (!plain_ok) {
                remote_healthy = false;
                LOGE("ZN_OTHER: plain android_dlopen_ext retry did not return cleanly in pid %d",
                     pid);
                return false;
            }
        }
#endif
        if (remote_handle == 0) {
            // Isolated Treble/APEX namespaces (e.g. [vendor] default) reject FD-backed loads
            // whose realpath lives under /data. Retry in a non-isolated SHARED clone of somain's
            // default namespace so DT_NEEDED lookup and vendor links stay intact, and subsequent
            // DlopenMem calls from libzygisk.so inherit the same namespace.
            if (auto create_ns_fn =
                    find_linker_func_addr(pid, map, "__loader_android_create_namespace")) {
                auto remote_ns_name = stack_cleaner.push(regs, "default");
                if (remote_ns_name != 0) {
                    auto ns_args = build_create_namespace_args(
                        remote_ns_name, kAndroidNamespaceTypeShared,
                        reinterpret_cast<uintptr_t>(dlopen_return_addr));
                    bool create_ns_ok = false;
                    auto remote_ns =
                        remote_call(pid, regs, reinterpret_cast<uintptr_t>(create_ns_fn), ret_addr,
                                    ns_args, &create_ns_ok);
                    if (!create_ns_ok) {
                        remote_healthy = false;
                        LOGE("ZN_OTHER: __loader_android_create_namespace did not return cleanly "
                             "in pid %d",
                             pid);
                        return false;
                    }
                    if (remote_ns != 0) {
                        LOGI("ZN_OTHER: retrying android_dlopen_ext in shared non-isolated "
                             "namespace 0x%" PRIxPTR " for pid %d",
                             remote_ns, pid);
                        android_dlextinfo ns_dlext{};
                        ns_dlext.flags = ANDROID_DLEXT_USE_LIBRARY_FD | ANDROID_DLEXT_USE_NAMESPACE;
                        ns_dlext.library_fd = remote_lib_fd.get();
                        ns_dlext.library_namespace =
                            reinterpret_cast<android_namespace_t *>(remote_ns);
                        auto remote_ns_dlext =
                            stack_cleaner.push_raw(regs, &ns_dlext, sizeof(ns_dlext));
                        if (!remote_ns_dlext) return false;
                        std::vector<long> retry_args{static_cast<long>(remote_lib_name), RTLD_NOW,
                                                     static_cast<long>(remote_ns_dlext)};
                        bool retry_ok = false;
                        remote_handle = remote_call(
                            pid, regs, reinterpret_cast<uintptr_t>(android_dlopen_ext_fn),
                            reinterpret_cast<uintptr_t>(dlopen_return_addr), retry_args, &retry_ok);
                        if (!retry_ok) {
                            remote_healthy = false;
                            LOGE("ZN_OTHER: retry android_dlopen_ext did not return cleanly in pid "
                                 "%d",
                                 pid);
                            return false;
                        }
                    } else {
                        LOGW("ZN_OTHER: __loader_android_create_namespace returned null in pid %d",
                             pid);
                    }
                }
            } else {
                LOGW("ZN_OTHER: __loader_android_create_namespace not found for pid %d", pid);
            }
        }
        remote_lib_fd.reset();
#if defined(__LP64__)
        if (remote_handle != 0) cfi_window.disarm();
#endif
        if (remote_handle == 0) {
            remote_boot_fd.reset();
        }
    } else {
        auto dlopen_addr = find_func_addr(pid, local_map, map, "libdl.so", "dlopen");
        if (dlopen_addr == nullptr) {
            LOGE("could not find address of dlopen in the target process");
            return false;
        }
        if (mode == TraceMode::INIT_AGENT && is_ptrace_abort_requested()) {
            LOGW("abort requested for PID %d before remote dlopen", pid);
            return false;
        }
        if (init_bridge_resident && !mapped_bridge_path.empty()) {
            auto remote_resident_path = stack_cleaner.push(regs, mapped_bridge_path.c_str());
            if (remote_resident_path != 0) {
                std::vector<long> noload_args{static_cast<long>(remote_resident_path),
                                              RTLD_NOLOAD | RTLD_NOW};
                bool noload_ok = false;
                remote_handle =
                    remote_call(pid, regs, reinterpret_cast<uintptr_t>(dlopen_addr),
                                reinterpret_cast<uintptr_t>(libc_return_addr), noload_args,
                                &noload_ok, init_call_timeout, init_honor_abort);
                if (!noload_ok) {
                    remote_healthy = false;
                    LOGE("remote call to dlopen(RTLD_NOLOAD) did not return cleanly in pid %d",
                         pid);
                    return false;
                }
            }
        }
#if defined(__LP64__)
        // Load libzygisk.so into an exclusive CFI shadow window: its shadow page then holds
        // no system library's granules, so a post-fork slot clear zeroes the whole page and
        // lets every unmapped child drop/fold the shadow page with zero /proc/self/maps scans.
        if (remote_handle == 0 && mode != TraceMode::INIT_AGENT &&
            strstr(lib_path, "libzygisk.so") != nullptr) {
            if (prepare_private_cfi_window(pid, regs, clean_regs, &stack_cleaner.lowest_sp,
                                           &remote_healthy, map, local_map,
                                           reinterpret_cast<uintptr_t>(libc_return_addr), lib_path,
                                           cfi_window, cfi_priv)) {
                auto android_dlopen_ext_fn =
                    find_func_addr(pid, local_map, map, "libdl.so", "android_dlopen_ext");
                auto remote_lib_path = stack_cleaner.push(regs, lib_path);
                android_dlextinfo dlext{};
                dlext.flags = ANDROID_DLEXT_RESERVED_ADDRESS;
                dlext.reserved_addr = reinterpret_cast<void *>(cfi_priv.addr);
                dlext.reserved_size = cfi_priv.load_size;
                auto remote_dlext = stack_cleaner.push_raw(regs, &dlext, sizeof(dlext));
                if (android_dlopen_ext_fn == nullptr || remote_lib_path == 0 ||
                    remote_dlext == 0) {
                    LOGW("cfi window: android_dlopen_ext unavailable in pid %d; using dlopen",
                         pid);
                    cfi_window.reset();
                } else {
                    std::vector<long> ext_args{static_cast<long>(remote_lib_path), RTLD_NOW,
                                               static_cast<long>(remote_dlext)};
                    bool dlopen_ext_ok = false;
                    remote_handle = remote_call(
                        pid, regs, reinterpret_cast<uintptr_t>(android_dlopen_ext_fn),
                        reinterpret_cast<uintptr_t>(libc_return_addr), ext_args, &dlopen_ext_ok,
                        init_call_timeout, init_honor_abort);
                    if (!dlopen_ext_ok) {
                        remote_healthy = false;
                        cfi_window.disarm();
                        LOGE("cfi window: android_dlopen_ext did not return cleanly in pid %d",
                             pid);
                        return false;
                    }
                    if (remote_handle != 0) {
                        cfi_window.disarm();
                        LOGI("cfi window: libzygisk.so loaded in exclusive window 0x%" PRIxPTR,
                             cfi_priv.addr);
                    } else {
                        LOGW("cfi window: reserved-address load rejected in pid %d; using dlopen",
                             pid);
                        cfi_window.reset();
                    }
                }
            } else if (!remote_healthy) {
                cfi_window.disarm();
                return false;
            }
        }
#endif
        if (remote_handle == 0) {
            LOGV("executing remote call to dlopen(\"%s\")", lib_path);
            auto remote_lib_path = stack_cleaner.push(regs, lib_path);
            if (remote_lib_path == 0) return false;
            std::vector<long> args{static_cast<long>(remote_lib_path), RTLD_NOW};
            bool dlopen_ok = false;
            remote_handle =
                remote_call(pid, regs, reinterpret_cast<uintptr_t>(dlopen_addr),
                            reinterpret_cast<uintptr_t>(libc_return_addr), args, &dlopen_ok,
                            init_call_timeout, init_honor_abort);
            if (!dlopen_ok) {
                remote_healthy = false;
                LOGE("remote call to dlopen did not return cleanly in pid %d", pid);
                return false;
            }
        }
    }

    std::vector<long> args;
    if (remote_handle == 0) {
        LOGE("remote call to dlopen returned null, retrieving error message with dlerror");

        auto dlerror_addr = find_func_addr(pid, local_map, map, "libdl.so", "dlerror");
        if (dlerror_addr == nullptr) {
            LOGE("could not find address of dlerror; cannot retrieve error string");
            return false;
        }

        // Remotely call dlerror() (takes no arguments)
        args.clear();
        bool dlerror_ok = false;
        auto dlerror_str_addr =
            remote_call(pid, regs, reinterpret_cast<uintptr_t>(dlerror_addr),
                        reinterpret_cast<uintptr_t>(libc_return_addr), args, &dlerror_ok,
                        init_call_timeout, init_honor_abort);

        if (!dlerror_ok || dlerror_str_addr == 0) {
            if (!dlerror_ok) remote_healthy = false;
            LOGE("remote call to dlerror returned null");
            return false;
        }

        // Read the NUL-terminated error string directly via process_vm_readv without calling
        // remote libc.so!strlen (which is an STT_GNU_IFUNC on AArch64 Bionic).
        std::string err = read_remote_cstring(pid, static_cast<uintptr_t>(dlerror_str_addr), 1024);
        if (err.empty()) {
            LOGE("dlerror string was empty or unreadable at 0x%" PRIxPTR,
                 static_cast<uintptr_t>(dlerror_str_addr));
            return false;
        }

        LOGE("dlopen error: %s", err.c_str());
        return false;
    }

    LOGI("successfully loaded library via remote dlopen, handle: 0x%" PRIxPTR, remote_handle);

    // Remotely call dlsym(handle, "entry")
    LOGV("executing remote call to dlsym to find the 'entry' symbol");
    auto dlsym_addr = find_func_addr(pid, local_map, map, "libdl.so", "dlsym");
    if (dlsym_addr == nullptr) {
        LOGE("could not find address of dlsym in the target process");
        return false;
    }
    args.clear();
    auto remote_entry_str = stack_cleaner.push(regs, "entry");
    if (remote_entry_str == 0) return false;
    args.push_back(remote_handle);
    args.push_back((long) remote_entry_str);
    bool dlsym_ok = false;
    auto injector_entry =
        remote_call(pid, regs, (uintptr_t) dlsym_addr, (uintptr_t) libc_return_addr, args,
                    &dlsym_ok, init_call_timeout, init_honor_abort);

    if (!dlsym_ok || injector_entry == 0) {
        if (!dlsym_ok) remote_healthy = false;
        LOGE("dlsym failed to find the 'entry' symbol in the injected library");
        return false;
    }
    LOGI("found injector entry point at address 0x%" PRIxPTR, injector_entry);

    // Find the address range of the injected library to pass to its entry function.
    map = MapInfo::Scan(std::to_string(pid));
    void *start_addr = nullptr;
    size_t block_size = 0;
    dev_t lib_dev = 0;
    uint64_t lib_inode = 0;
    const char *lib_basename = strrchr(lib_path, '/');
    lib_basename = lib_basename ? lib_basename + 1 : lib_path;
    for (const auto &info : map) {
        if (info.inode != 0 && info.path.find(lib_basename) != std::string::npos) {
            lib_dev = info.dev;
            lib_inode = info.inode;
            break;
        }
    }
    if (lib_inode != 0) {
        uintptr_t min_start = UINTPTR_MAX;
        uintptr_t max_end = 0;
        for (const auto &info : map) {
            if (info.dev != lib_dev || info.inode != lib_inode) continue;
            if (info.start < min_start) min_start = info.start;
            if (info.end > max_end) max_end = info.end;
        }
        if (min_start < max_end) {
            start_addr = reinterpret_cast<void *>(min_start);
            block_size = max_end - min_start;
        }
    }
    LOGV("found injected library mapped from %p with total size %zu [dev %u:%u inode %" PRIu64 "]",
         start_addr, block_size, major(lib_dev), minor(lib_dev), lib_inode);

    if (mode == TraceMode::ZN_OTHER) {
        const EntryConfig cfg = read_entry_config();
        const uint8_t anon_mem = cfg.anon_mem;
        const uint8_t custom_linker = cfg.custom_linker;
        const uint8_t plt_engine = cfg.plt_engine;

        std::thread boot_thread([&]() {
            const int bfd = boot_host_fd.get();
            const uint8_t hdr[3] = {anon_mem, custom_linker, plt_engine};
            if (socket_utils::xwrite(bfd, hdr, sizeof(hdr)) != sizeof(hdr) ||
                !socket_utils::write_usize(bfd, zn_plan.size())) {
                return;
            }
            for (size_t i = 0; i < zn_plan.size(); ++i) {
                const auto &item = zn_plan[i];
                if (!socket_utils::write_string(bfd, item.lib_path) ||
                    !socket_utils::write_u8(bfd, item.companion ? 1 : 0) ||
                    !socket_utils::send_fd(bfd, item.lib_fd.get())) {
                    return;
                }
                if (item.companion) {
                    const bool has_broker = zn_broker_fds[i].get() >= 0;
                    if (!socket_utils::write_u8(bfd, has_broker ? 1 : 0)) return;
                    if (has_broker && !socket_utils::send_fd(bfd, zn_broker_fds[i].get())) return;
                }
            }
            for (size_t i = 0; i < zn_plan.size(); ++i) {
                std::string reported_path = socket_utils::read_string(bfd);
                if (reported_path.empty()) break;
                uint8_t loaded = socket_utils::read_u8(bfd);
                zygiskd::ReportZnModule(reported_path, loaded != 0);
            }
        });

        // Hand ownership of remote_boot_fd to injector entry() before invoking it.
        const int handed_boot_fd = remote_boot_fd.release();
        args.clear();
        args.push_back(reinterpret_cast<uintptr_t>(start_addr));
        args.push_back(block_size);
        args.push_back(static_cast<long>(static_cast<uintptr_t>(handed_boot_fd)));
        args.push_back(mode);
        // Config arrives in the bootstrap header for this mode; keep the 5th slot defined.
        args.push_back(0);
        bool entry_returned = false;
        auto reported = remote_call(pid, regs, injector_entry,
                                    reinterpret_cast<uintptr_t>(libc_return_addr), args,
                                    &entry_returned);
        if (!entry_returned) {
            remote_healthy = false;
            shutdown(boot_host_fd.get(), SHUT_RDWR);
            boot_thread.join();
            LOGE("ZN_OTHER: injector entry did not return cleanly in pid %d", pid);
            return false;
        }
        boot_thread.join();
        // The non-resident ZN_OTHER path tail-calls munmap(); a failed munmap returns -1,
        // which must not be mistaken for a successful hook report.
        if (static_cast<int32_t>(reported) < 0) {
            LOGE("ZN_OTHER: self-munmap failed in pid %d; library left mapped", pid);
            if (hooked != nullptr) *hooked = false;
            return true;
        }
        if (hooked != nullptr) {
            *hooked = static_cast<uint32_t>(reported) != 0;
        }
        return true;
    }

    // Remotely call our entry(start_addr, block_size, path, mode) function
    LOGI("calling the injector's entry function to initialize NyaZygisk");
    args.clear();
    args.push_back((uintptr_t) start_addr);
    args.push_back(block_size);
    std::array<char, 256> tmp_path{};
    ScopedWipe wipe_tmp(tmp_path);
    const size_t tmp_len = zygiskd::GetTmpPath(tmp_path.data(), tmp_path.size());
    uintptr_t remote_tmp_path = 0;
    if (tmp_len > 0) {
        if (mode == TraceMode::INIT_AGENT) {
            // sb_helper_configure() expects the plain work directory path (it reads
            // <workdir>/.salt and <workdir>/init_targets directly via syscalls).
            remote_tmp_path = stack_cleaner.push(regs, tmp_path.data());
        } else {
            std::string entry_path(tmp_path.data(), tmp_len);
            ScopedWipe wipe_entry(entry_path);
            std::array<char, init_bridge::kSaltHexLen + 1> salt{};
            ScopedWipe wipe_salt(salt);
            if (read_boot_salt(std::string_view(tmp_path.data(), tmp_len), salt.data(),
                               salt.size()) == init_bridge::kSaltHexLen) {
                entry_path.push_back('\x1f');
                entry_path.append(salt.data(), init_bridge::kSaltHexLen);
            }
            remote_tmp_path = stack_cleaner.push(regs, entry_path.c_str());
        }
    }
    if (remote_tmp_path == 0) return false;
    args.push_back((long) remote_tmp_path);
    args.push_back(mode);
    uint32_t config_bits = 0;
    if (mode != TraceMode::INIT_AGENT) {
        const EntryConfig cfg = read_entry_config();
        config_bits = kEntryConfigValid |
                      (cfg.anon_mem ? kEntryConfigAnonMem : 0u) |
                      (cfg.custom_linker ? kEntryConfigCustomLinker : 0u) |
                      (static_cast<uint32_t>(cfg.plt_engine) << kEntryConfigPltShift) |
                      (clear_ptrace_msg ? kEntryConfigClearPtraceMsg : 0u);
    }
    args.push_back(static_cast<long>(config_bits));

    uintptr_t reported = 0;
    bool entry_returned = false;
    if (mode == TraceMode::INIT_AGENT) {
        ScopedThreadQuiesce quiesce(pid);
        if (!quiesce.ok()) {
            LOGW("INIT_AGENT: thread quiesce failed or timed out for pid %d; skipping entry call",
                 pid);
            return false;
        }
        reported =
            remote_call(pid, regs, injector_entry, (uintptr_t) libc_return_addr, args,
                        &entry_returned, init_call_timeout, init_honor_abort);
    } else {
        reported =
            remote_call(pid, regs, injector_entry, (uintptr_t) libc_return_addr, args,
                        &entry_returned);
    }
    if (!entry_returned) {
        LOGE("the injector's entry function did not return cleanly in process %d", pid);
        return false;
    }

    constexpr uint32_t kInitAgentEntryRollbackFailed = 2;
    if (mode == TraceMode::INIT_AGENT &&
        static_cast<uint32_t>(reported) == kInitAgentEntryRollbackFailed) {
        LOGE("INIT_AGENT: PLT rollback failed in pid %d; skipping dlclose to keep passthrough live",
             pid);
        if (hooked != nullptr) *hooked = false;
        if (rollback_failed != nullptr) *rollback_failed = true;
        return true;
    }

    if (mode == TraceMode::INIT_AGENT && static_cast<uint32_t>(reported) == 0 &&
        !init_bridge_resident) {
        if (auto dlclose_addr = find_func_addr(pid, local_map, map, "libdl.so", "dlclose")) {
            args = {static_cast<long>(remote_handle)};
            (void) remote_call(pid, regs, reinterpret_cast<uintptr_t>(dlclose_addr),
                               reinterpret_cast<uintptr_t>(libc_return_addr), args, nullptr,
                               init_call_timeout, init_honor_abort);
        }
        if (hooked != nullptr) *hooked = false;
        return true;
    }

    if (hooked != nullptr) {
        *hooked = static_cast<uint32_t>(reported) != 0;
        if (!*hooked) LOGW("pid %d has our library mapped but got no hooks", pid);
    }
    return true;
}

bool inject_before_start(int pid, const char *lib_path, TraceMode mode, bool *hooked,
                         bool clear_ptrace_msg = false) {
    LOGI("starting early library injection for PID: %d, library: %s", pid, lib_path);

    if (!has_dynamic_interpreter(pid)) {
        LOGW("PID %d is not a dynamically linked ELF (no PT_INTERP); skipping early injection", pid);
        return false;
    }

    struct user_regs_struct regs{}, backup{};
#if defined(__arm__)
    auto map = MapInfo::Scan(std::to_string(pid));
#endif
    if (!get_regs(pid, regs)) {
        LOGE("failed to get registers for PID %d, injection aborted", pid);
        return false;
    }

    LOGV("reading kernel argument block from stack pointer: 0x%lx", (unsigned long) regs.REG_SP);
    auto sp = static_cast<uintptr_t>(regs.REG_SP);

    uintptr_t raw_argc = 0;
    if (read_proc(pid, sp, &raw_argc, sizeof(raw_argc)) != static_cast<ssize_t>(sizeof(raw_argc)) ||
        raw_argc > 4096) {
        LOGE("failed to read valid argc from PID %d stack", pid);
        return false;
    }
    int argc = static_cast<int>(raw_argc);

    auto argv = reinterpret_cast<char **>(sp + sizeof(uintptr_t));
    auto envp = argv + argc + 1;

    auto p = envp;
    bool found_env_end = false;
    for (size_t i = 0; i < 4096; ++i) {
        uintptr_t val = 0;
        if (read_proc(pid, (uintptr_t) p, &val, sizeof(val)) != static_cast<ssize_t>(sizeof(val))) {
            LOGE("failed to read envp entry for PID %d", pid);
            return false;
        }
        if (val != 0) {
            p++;
        } else {
            found_env_end = true;
            break;
        }
    }
    if (!found_env_end) {
        LOGE("envp terminator not found within limit for PID %d", pid);
        return false;
    }
    p++;
    auto auxv = reinterpret_cast<ElfW(auxv_t) *>(p);
    LOGV("parsed process startup info: argc=%d, argv=%p, envp=%p, auxv=%p", argc, argv, envp, auxv);

    uintptr_t entry_addr = 0;
    uintptr_t addr_of_entry_addr = 0;
    uintptr_t at_base = 0;
    bool has_at_base = false;
    auto v = auxv;
    for (size_t i = 0; i < 4096; ++i) {
        ElfW(auxv_t) buf{};
        if (read_proc(pid, (uintptr_t) v, &buf, sizeof(buf)) != static_cast<ssize_t>(sizeof(buf))) {
            LOGE("failed to read auxv entry for PID %d", pid);
            return false;
        }
        if (buf.a_type == AT_NULL) {
            break;
        }
        if (buf.a_type == AT_ENTRY) {
            entry_addr = (uintptr_t) buf.a_un.a_val;
            addr_of_entry_addr = (uintptr_t) v + offsetof(ElfW(auxv_t), a_un);
        } else if (buf.a_type == AT_BASE) {
            at_base = (uintptr_t) buf.a_un.a_val;
            has_at_base = true;
        }
        v++;
    }

    if (entry_addr == 0) {
        LOGE("failed to find AT_ENTRY in auxiliary vector for PID %d, cannot determine entry point",
             pid);
        return false;
    }
    if (has_at_base && at_base == 0) {
        LOGW("PID %d has AT_BASE == 0 (no dynamic linker mapped); skipping early injection", pid);
        return false;
    }
    LOGI("found program entry point at 0x%" PRIxPTR, entry_addr);

    LOGV("setting entry point breakpoint to intercept execution");
    uintptr_t break_addr = (-0x05ec1cff & ~1) | (entry_addr & 1);
#if defined(__arm__)
    {
        const uintptr_t break_base = break_addr & ~uintptr_t{1};
        for (const auto &m : map) {
            if (m.start <= break_base && break_base < m.end) {
                break_addr = uintptr_t{0x10} | (entry_addr & uintptr_t{1});
                LOGW("arm32 break_addr 0x%" PRIxPTR " collides with %s; using fallback 0x%" PRIxPTR,
                     break_base, m.path.c_str(), break_addr);
                break;
            }
        }
    }
#endif

    RemoteMutationGuard mutation_guard;

    if (write_proc(pid, addr_of_entry_addr, &break_addr, sizeof(break_addr)) !=
        static_cast<ssize_t>(sizeof(break_addr))) {
        LOGE("failed to write entry breakpoint to PID %d, injection aborted", pid);
        return false;
    }

    struct EntryRestoreGuard {
        int pid;
        uintptr_t addr;
        uintptr_t orig;
        bool active = true;
        ~EntryRestoreGuard() {
            if (active) {
                write_proc(pid, addr, &orig, sizeof(orig));
            }
        }
    } entry_guard{pid, addr_of_entry_addr, entry_addr};

    int status = 0;
    int forward_sig = 0;
    while (true) {
        if (ptrace(PTRACE_CONT, pid, 0, forward_sig) == -1) {
            PLOGE("ptrace(PTRACE_CONT) failed");
            return false;
        }
        forward_sig = 0;

        if (!wait_for_trace(pid, &status, __WALL)) {
            return false;
        }

        if (WIFSTOPPED(status)) {
            const int event = status >> 16;
            const int sig = WSTOPSIG(status);
            if (event == 0 && sig == SIGSEGV) {
                break;
            }
            if (event != 0 || sig == SIGSTOP || sig == SIGTRAP) {
                continue;
            }
            LOGV("forwarding pre-entry signal %d to PID %d", sig, pid);
            forward_sig = sig;
            continue;
        }
    }

    if (!get_regs(pid, regs)) {
        LOGE("failed to get registers after SIGSEGV for PID %d", pid);
        return false;
    }
    if (static_cast<uintptr_t>(regs.REG_IP & ~1) != (break_addr & ~1)) {
        LOGE("process stopped at unexpected address 0x%lx, expected ~0x%" PRIxPTR,
             (unsigned long) regs.REG_IP, break_addr);
        return false;
    }

    LOGI("successfully intercepted process %d at its entry point", pid);

    entry_guard.active = false;
    if (write_proc(pid, addr_of_entry_addr, &entry_addr, sizeof(entry_addr)) !=
        static_cast<ssize_t>(sizeof(entry_addr))) {
        LOGE("FATAL: failed to restore original entry point, process %d will not recover", pid);
        return false;
    }

    memcpy(&backup, &regs, sizeof(regs));

    AsyncSigMaskGuard sig_guard(pid);

    bool ok = execute_remote_injection(pid, regs, lib_path, mode, hooked, nullptr, clear_ptrace_msg);

#if defined(__arm__)
    // Clear Thumb bit 0 from PC and synchronize CPSR T-bit before resuming.
    constexpr unsigned long kCpsrTMask = 1lu << 5;
    if ((entry_addr & 1u) != 0) {
        backup.REG_IP = static_cast<long>(entry_addr & ~uintptr_t{1});
        backup.uregs[16] |= kCpsrTMask;
    } else {
        backup.REG_IP = static_cast<long>(entry_addr);
        backup.uregs[16] &= ~kCpsrTMask;
    }
#else
    backup.REG_IP = static_cast<long>(entry_addr);
#endif
    LOGI("restoring registers before resuming normal execution");
    if (!set_regs(pid, backup)) {
        LOGE("failed to restore original registers for PID %d", pid);
        return false;
    }

    return ok;
}

#if defined(__aarch64__) && !defined(NT_ARM_SYSTEM_CALL)
#define NT_ARM_SYSTEM_CALL 0x404
#endif

#if defined(__arm__) || defined(__aarch64__)
static void cancel_syscall_restart(int pid) {
#if defined(__arm__)
#ifndef PTRACE_SET_SYSCALL
#define PTRACE_SET_SYSCALL 23
#endif
    if (ptrace(PTRACE_SET_SYSCALL, pid, nullptr, reinterpret_cast<void *>(static_cast<intptr_t>(-1))) !=
        0) {
        PLOGE("ptrace(PTRACE_SET_SYSCALL, -1) for PID %d", pid);
    }
#elif defined(__aarch64__)
    int sysno = -1;
    struct iovec iov{&sysno, sizeof(sysno)};
    if (ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void *>(NT_ARM_SYSTEM_CALL), &iov) != 0) {
        PLOGE("ptrace(PTRACE_SETREGSET, NT_ARM_SYSTEM_CALL) for PID %d", pid);
    }
#endif
}
#endif

bool inject_after_start(int pid, const char *lib_path, TraceMode mode, bool *hooked,
                        bool *rollback_failed = nullptr, bool clear_ptrace_msg = false) {
    LOGI("starting late library injection for PID: %d, library: %s", pid, lib_path);

    struct user_regs_struct regs{}, backup{};
    if (!get_regs(pid, regs)) {
        LOGE("failed to get registers for PID %d, injection aborted", pid);
        return false;
    }

    memcpy(&backup, &regs, sizeof(regs));

    // Before mutating target registers or signal mask, honor any pending cooperative abort.
    if (mode == TraceMode::INIT_AGENT && is_ptrace_abort_requested()) {
        LOGW("abort requested before mutating PID %d", pid);
        return false;
    }

    // Record whether the tracee was stopped inside a syscall before cancelling syscall restart,
    // so the -512..-516 -> -EINTR rewrite below never clobbers a userspace return value.
    bool was_in_syscall = true;
#if defined(__x86_64__)
    was_in_syscall = static_cast<long>(backup.orig_rax) >= 0;
#elif defined(__i386__)
    was_in_syscall = static_cast<long>(backup.orig_eax) >= 0;
#elif defined(__aarch64__)
    {
        int orig_sysno = -1;
        struct iovec iov{&orig_sysno, sizeof(orig_sysno)};
        if (ptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void *>(NT_ARM_SYSTEM_CALL), &iov) == 0 &&
            iov.iov_len >= sizeof(orig_sysno)) {
            was_in_syscall = (orig_sysno >= 0);
        } else {
            // Fail-open if NT_ARM_SYSTEM_CALL is unsupported on older kernels.
            was_in_syscall = true;
        }
    }
#endif

#if defined(__x86_64__)
    regs.orig_rax = -1;
    regs.rax = 0;
#elif defined(__i386__)
    regs.orig_eax = -1;
    regs.eax = 0;
#elif defined(__arm__)
    cancel_syscall_restart(pid);
    regs.uregs[0] = 0;
#elif defined(__aarch64__)
    cancel_syscall_restart(pid);
    regs.regs[0] = 0;  // Clear x0 to prevent -ERESTARTSYS match in kernel
#elif defined(__riscv) && __riscv_xlen == 64
    regs.a0 = 0;
#endif

    RemoteMutationGuard mutation_guard;

    // Best-effort RAII guard to preserve FP/SIMD state across late-mode remote calls
    // (dlopen/dlsym/entry may clobber caller-saved SIMD/FP registers in a running thread).
    struct ScopedFpRegsGuard {
        int pid;
        unsigned long regset = 0;
        alignas(16) std::array<uint8_t, 1024> buf{};
        size_t len = 0;
        bool active = false;

        explicit ScopedFpRegsGuard(int p) : pid(p) {
#if defined(__arm__)
#ifndef NT_ARM_VFP
#define NT_ARM_VFP 0x400
#endif
            constexpr unsigned long kCandidates[] = {NT_ARM_VFP, NT_PRFPREG};
#else
            constexpr unsigned long kCandidates[] = {NT_PRFPREG};
#endif
            for (unsigned long candidate : kCandidates) {
                struct iovec iov{buf.data(), buf.size()};
                if (ptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void *>(candidate), &iov) == 0 &&
                    iov.iov_len > 0) {
                    regset = candidate;
                    len = iov.iov_len;
                    active = true;
                    break;
                }
            }
            if (!active) {
                LOGV("FP/SIMD save unavailable for PID %d (errno=%d); continuing best-effort", pid,
                     errno);
            }
        }

        ~ScopedFpRegsGuard() {
            if (active) {
                struct iovec iov{buf.data(), len};
                if (ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void *>(regset), &iov) == -1) {
                    LOGW("ptrace(PTRACE_SETREGSET, 0x%lx) FP/SIMD restore failed for PID %d: %s",
                         regset, pid, strerror(errno));
                }
            }
        }

        ScopedFpRegsGuard(const ScopedFpRegsGuard &) = delete;
        ScopedFpRegsGuard &operator=(const ScopedFpRegsGuard &) = delete;
    } fp_guard(pid);

    AsyncSigMaskGuard sig_guard(pid);

    bool success = execute_remote_injection(pid, regs, lib_path, mode, hooked, rollback_failed,
                                            clear_ptrace_msg);

    // After remote_call() triggers a userspace SIGSEGV at libc_return_addr, the kernel
    // clears in_syscall state. Rewrite -ERESTART* (-512..-516) to -EINTR (-4) so a
    // tracee interrupted in ppoll/epoll_pwait (including PID 1) never leaks errno 512..516.
    long ret_val = static_cast<long>(backup.REG_RET);
    if (was_in_syscall &&
        (ret_val == -512 || ret_val == -513 || ret_val == -514 || ret_val == -516)) {
        LOGV("rewriting kernel restart code %ld to -EINTR for PID %d", ret_val, pid);
        backup.REG_RET = static_cast<std::remove_reference_t<decltype(backup.REG_RET)>>(-EINTR);
#if defined(__x86_64__)
        backup.orig_rax = -1;
#elif defined(__i386__)
        backup.orig_eax = -1;
#elif defined(__arm__) || defined(__aarch64__)
        cancel_syscall_restart(pid);
#endif
    }

    LOGI("restoring registers before resuming normal execution");
    if (!set_regs(pid, backup)) {
        LOGE("failed to restore original registers for PID %d", pid);
        return false;
    }

    return success;
}

#define STOPPED_WITH(sig, event)                                                                   \
    (WIFSTOPPED(status) && WSTOPSIG(status) == (sig) && (status >> 16) == (event))

static bool wait_for_process(int pid, int *status, bool honor_abort = false) {
    while (waitpid(pid, status, __WALL) < 0) {
        if (errno == EINTR) {
            if (honor_abort && is_ptrace_abort_requested()) {
                LOGW("abort requested while waiting for PID %d", pid);
                return false;
            }
            continue;
        }
        PLOGE("waitpid on PID %d", pid);
        return false;
    }
    return true;
}

static bool perform_injection(int pid, TraceMode mode, bool *hooked,
                              bool *rollback_failed = nullptr, bool clear_ptrace_msg = false) {
    char tmp_path[256];
    size_t tmp_len = zygiskd::GetTmpPath(tmp_path, sizeof(tmp_path));
    std::string lib_path;
    if (tmp_len > 0) lib_path.assign(tmp_path, tmp_len);
    memset(tmp_path, 0, sizeof(tmp_path));
    lib_path += "/lib" LP_SELECT("", "64") "/";
    lib_path += (mode == TraceMode::INIT_AGENT) ? init_bridge::kBridgeLibName : "libzygisk.so";
    bool process_started = mode == TraceMode::STANDALONE || mode == TraceMode::SYSTEM_SERVER ||
                           mode == TraceMode::INIT_AGENT;

    if (process_started) {
        return inject_after_start(pid, lib_path.c_str(), mode, hooked, rollback_failed,
                                  clear_ptrace_msg);
    }
    return inject_before_start(pid, lib_path.c_str(), mode, hooked, clear_ptrace_msg);
}

static bool should_clear_ptrace_message(int pid, TraceMode mode) {
    if (!kernel_keeps_ptrace_message()) return false;
    if (mode != TraceMode::SPAWN && mode != TraceMode::STANDALONE) return false;
    unsigned long ptrace_msg = 0;
    const bool need_clear =
        (ptrace(PTRACE_GETEVENTMSG, pid, 0, &ptrace_msg) == -1) || (ptrace_msg != 0);
    return need_clear;
}

static void arm_seccomp_events(int pid, int options) {
    if (!kernel_keeps_ptrace_message()) return;
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, options | PTRACE_O_TRACESECCOMP) == -1) {
        if (errno == EINVAL) {
            LOGV("kernel does not support PTRACE_O_TRACESECCOMP (Linux < 3.5); skipping");
        } else {
            PLOGE("set PTRACE_O_TRACESECCOMP on pid %d", pid);
        }
    }
}

static bool detach_with_gki_workaround(int pid, int detach_signal) {
    int status = 0;
    LOGV("applying GKI 2.0 workaround (step syscall) before detach");

    int forward_sig = 0;
    constexpr int kMaxIters = 32;
    for (int iter = 0; iter < kMaxIters; ++iter) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, forward_sig) == -1) {
            PLOGE("ptrace(PTRACE_SYSCALL) on PID %d", pid);
            ptrace(PTRACE_DETACH, pid, 0, detach_signal);
            return false;
        }
        forward_sig = 0;

        if (!wait_for_process(pid, &status)) {
            ptrace(PTRACE_DETACH, pid, 0, detach_signal);
            return false;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            LOGW("PID %d terminated during GKI detach workaround: %s", pid,
                 parse_status(status).c_str());
            return false;
        }

        if (WIFSTOPPED(status)) {
            const int event = status >> 16;
            const int sig = WSTOPSIG(status);
            if (event == 0 && sig != SIGTRAP && sig != (SIGTRAP | 0x80) && sig != SIGSTOP &&
                sig != SIGCONT) {
                LOGV("GKI detach workaround: forwarding signal %s(%d) to PID %d",
                     sigabbrev_np(sig), sig, pid);
                forward_sig = sig;
                continue;
            }
            break;
        }
    }

    if (forward_sig != 0) {
        LOGW("GKI detach workaround exceeded %d signal stops on PID %d; pending sig %d",
             kMaxIters, pid, forward_sig);
        if (detach_signal == 0) {
            detach_signal = forward_sig;
        }
    }

    if (ptrace(PTRACE_DETACH, pid, 0, detach_signal) == -1) {
        PLOGE("ptrace(PTRACE_DETACH) on PID %d", pid);
        return false;
    }
    return true;
}

// --- Strategy 1: PTRACE_SEIZE (Preferred) ---

static bool trace_with_seize(int pid, TraceMode mode, int *seize_errno, bool *hooked,
                             bool require_idle, bool *deferred, bool *rollback_failed) {
    LOGI("attempting trace_seize on PID %d", pid);
    if (seize_errno) *seize_errno = 0;

    bool process_started = mode == TraceMode::STANDALONE || mode == TraceMode::SYSTEM_SERVER ||
                           mode == TraceMode::INIT_AGENT;

    int options = process_started ? 0 : PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SEIZE, pid, 0, options) == -1) {
        if (options != 0 && errno == EINVAL) {
            LOGW("PTRACE_SEIZE rejected PTRACE_O_EXITKILL (EINVAL, Linux < 3.8); retrying without it");
            options = 0;
            if (ptrace(PTRACE_SEIZE, pid, 0, 0) == -1) {
                if (seize_errno) *seize_errno = errno;
                return false;
            }
        } else {
            if (seize_errno) *seize_errno = errno;
            return false;
        }
    }

    if (process_started) {
        LOGV("late mode: sending PTRACE_INTERRUPT to pause the running process");
        if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) == -1) {
            PLOGE("ptrace(PTRACE_INTERRUPT) on PID %d", pid);
            ptrace(PTRACE_DETACH, pid, 0, 0);
            return false;
        }
    }

    int status;
#define BAIL_AND_DETACH                                                                            \
    ptrace(PTRACE_DETACH, pid, 0, 0);                                                              \
    return false;

    bool valid_stop = false;
    for (;;) {
        if (!wait_for_process(pid, &status, mode == TraceMode::INIT_AGENT)) {
            BAIL_AND_DETACH
        }
        valid_stop = process_started
                         ? STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP)
                         : (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP &&
                            ((status >> 16) == PTRACE_EVENT_STOP || (status >> 16) == 0));
        if (valid_stop) {
            break;
        }
        if (WIFSTOPPED(status)) {
            int sig = ((status >> 16) == 0) ? WSTOPSIG(status) : 0;
            if (sig == SIGSTOP || sig == SIGTRAP) sig = 0;
            LOGV("seize: forwarding intermediate stop %s on PID %d", parse_status(status).c_str(),
                 pid);
            if (ptrace(PTRACE_CONT, pid, 0, sig) == -1) {
                PLOGE("ptrace(PTRACE_CONT) while waiting for initial stop on PID %d", pid);
                BAIL_AND_DETACH
            }
            continue;
        }
        break;
    }

    if (valid_stop) {
        if (require_idle) {
            user_regs_struct stopped{};
            if (!get_regs(pid, stopped)) {
                BAIL_AND_DETACH
            }
            const long ret = static_cast<long>(stopped.REG_RET);
            bool in_interruptible_poll =
                is_poll_syscall(stopped.REG_SYSNR) &&
                (ret == -EINTR || ret == -512 || ret == -513 || ret == -514 || ret == -516);
#if defined(__aarch64__)
            if (!in_interruptible_poll && is_poll_syscall(stopped.REG_SYSNR)) {
                uint32_t insn = 0;
                if (read_proc(pid, static_cast<uintptr_t>(stopped.REG_IP), &insn, sizeof(insn)) ==
                        static_cast<ssize_t>(sizeof(insn)) &&
                    insn == 0xd4000001u) {
                    in_interruptible_poll = true;
                }
            }
#endif
            if (!in_interruptible_poll) {
                LOGW("recovery target %d left its interruptible poll; skipping injection", pid);
                if (ptrace(PTRACE_DETACH, pid, 0, 0) == 0 && deferred) *deferred = true;
                return false;
            }
        }
        if (mode == TraceMode::INIT_AGENT && is_ptrace_abort_requested()) {
            LOGW("abort requested before injecting PID %d; detaching cleanly", pid);
            BAIL_AND_DETACH
        }
        const bool need_clear_ptrace_msg = should_clear_ptrace_message(pid, mode);
        if (need_clear_ptrace_msg) {
            arm_seccomp_events(pid, options);
        }

        if (!perform_injection(pid, mode, hooked, rollback_failed, need_clear_ptrace_msg)) {
            BAIL_AND_DETACH
        }

        if (process_started) {
            LOGV("late injection complete, detaching from PID %d", pid);
            if (ptrace(PTRACE_DETACH, pid, 0, 0) == -1) {
                PLOGE("ptrace(PTRACE_DETACH) on PID %d", pid);
                return false;
            }
            return true;
        } else {
            LOGV("injection complete, starting signal continuation sequence");

            if (kill(pid, SIGCONT) == -1) {
                PLOGE("kill(SIGCONT) on PID %d", pid);
                BAIL_AND_DETACH
            }

            int forward_sig = 0;
            for (;;) {
                if (ptrace(PTRACE_CONT, pid, 0, forward_sig) == -1) {
                    PLOGE("ptrace(PTRACE_CONT) failed");
                    BAIL_AND_DETACH
                }
                forward_sig = 0;
                if (!wait_for_process(pid, &status)) {
                    BAIL_AND_DETACH
                }
                if (STOPPED_WITH(SIGCONT, 0)) {
                    LOGV("received expected SIGCONT");
                    return detach_with_gki_workaround(pid, SIGCONT);
                }
                if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP)) {
                    continue;
                }
                if (WIFSTOPPED(status)) {
                    int sig = ((status >> 16) == 0) ? WSTOPSIG(status) : 0;
                    if (sig == SIGSTOP || sig == SIGTRAP) sig = 0;
                    LOGV("seize: forwarding signal %d (%s) while waiting for SIGCONT on PID %d",
                         sig, parse_status(status).c_str(), pid);
                    forward_sig = sig;
                    continue;
                }
                LOGE("unexpected state while waiting for SIGCONT: %s",
                     parse_status(status).c_str());
                BAIL_AND_DETACH
            }
        }
    } else {
        LOGE("seize attached, but unexpected initial state: %s", parse_status(status).c_str());
        BAIL_AND_DETACH
    }

#undef BAIL_AND_DETACH
    return true;
}

// --- Strategy 2: PTRACE_ATTACH (Fallback) ---

static bool trace_with_attach(int pid, TraceMode mode, bool *hooked) {
    LOGI("falling back to trace_attach on PID %d", pid);

    bool process_started = mode == TraceMode::STANDALONE || mode == TraceMode::SYSTEM_SERVER ||
                           mode == TraceMode::INIT_AGENT;

    if (ptrace(PTRACE_ATTACH, pid, 0, 0) == -1) {
        PLOGE("ptrace(PTRACE_ATTACH) on PID %d", pid);
        return false;
    }

    int status = 0;
    for (;;) {
        if (!wait_for_process(pid, &status)) {
            ptrace(PTRACE_DETACH, pid, 0, 0);
            return false;
        }
        if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP) {
            break;
        }
        if (WIFSTOPPED(status)) {
            int sig = ((status >> 16) == 0) ? WSTOPSIG(status) : 0;
            if (sig == SIGSTOP || sig == SIGTRAP) sig = 0;
            LOGV("attach: forwarding signal %d (%s) while waiting for SIGSTOP on PID %d", sig,
                 parse_status(status).c_str(), pid);
            if (ptrace(PTRACE_CONT, pid, 0, sig) == -1) {
                PLOGE("ptrace(PTRACE_CONT) while waiting for SIGSTOP on PID %d", pid);
                ptrace(PTRACE_DETACH, pid, 0, 0);
                return false;
            }
            continue;
        }
        LOGE("attach succeeded but process state unexpected: %s", parse_status(status).c_str());
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return false;
    }

    int options = mode == TraceMode::SPAWN ? PTRACE_O_EXITKILL : 0;
    if (options != 0 && ptrace(PTRACE_SETOPTIONS, pid, 0, options) == -1) {
        if (errno == EINVAL) {
            LOGW("PTRACE_SETOPTIONS rejected PTRACE_O_EXITKILL (EINVAL, Linux < 3.8); continuing without it");
            options = 0;
        } else {
            PLOGE("set PTRACE_O_EXITKILL on pid %d", pid);
        }
    }
    const bool need_clear_ptrace_msg = should_clear_ptrace_message(pid, mode);
    if (need_clear_ptrace_msg) {
        arm_seccomp_events(pid, options);
    }

    if (!perform_injection(pid, mode, hooked, nullptr, need_clear_ptrace_msg)) {
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return false;
    }

    return detach_with_gki_workaround(pid, process_started ? 0 : SIGCONT);
}

bool trace_target(int pid, TraceMode mode, bool *hooked, bool require_idle, bool *deferred,
                  bool *rollback_failed) {
    LOGI("attaching to pid %d in %s mode", pid, name_of(mode));
    if (hooked != nullptr) *hooked = false;
    if (deferred != nullptr) *deferred = false;
    if (rollback_failed != nullptr) *rollback_failed = false;
    if (require_idle && !is_zygote_idle(pid)) {
        if (deferred != nullptr) *deferred = true;
        return false;
    }

    int seize_errno = 0;
    if (trace_with_seize(pid, mode, &seize_errno, hooked, require_idle, deferred,
                         rollback_failed)) {
        LOGI("injected pid %d and detached, via PTRACE_SEIZE", pid);
        return true;
    }

    if (!require_idle && mode != TraceMode::INIT_AGENT && seize_errno == EIO) {
        LOGW("PTRACE_SEIZE failed with EIO, attempting fallback to PTRACE_ATTACH");

        if (trace_with_attach(pid, mode, hooked)) {
            LOGI("injected pid %d and detached, via PTRACE_ATTACH", pid);
            return true;
        }
    } else if (seize_errno != 0 && (!deferred || !*deferred)) {
        errno = seize_errno;
        PLOGE("PTRACE_SEIZE failed (errno: %d)", seize_errno);
    }

    return false;
}
