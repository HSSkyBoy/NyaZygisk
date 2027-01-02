#include "helper.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string_view>

#include "init_bridge_protocol.hpp"

// Linked into the resident init lifecycle bridge; keep IPC and target matching
// completely syscall-only and allocation-free. Hooks also execute in init's forked
// children before execve, potentially after dropping privileges or before stdio/heap
// locks settle.
//
// Wire protocol and socket transport based on XiaoTong6666/NeoZygisk.
namespace {

constexpr size_t kMaxTargetBuf = 8192;
constexpr size_t kMaxTargetRules = 128;
constexpr size_t kMaxWorkdirLen = 448;
constexpr size_t kMaxArgvScan = 32;
constexpr size_t kMaxSymlinkHops = 2;

struct TargetRule {
    bool is_path;
    const char *value;
};

struct TargetTable {
    char buf[kMaxTargetBuf];
    TargetRule rules[kMaxTargetRules];
    size_t count;
};

struct ErrnoGuard {
    int saved;
    ErrnoGuard() : saved(errno) {}
    ~ErrnoGuard() { errno = saved; }
};

char socket_name_buf[init_bridge::kSocketNameCap] = {};
char configured_workdir[kMaxWorkdirLen] = {};
size_t configured_workdir_len = 0;
bool salt_loaded = false;
bool socket_configured = false;
bool targets_configured = false;

void wipe_stack_bytes(void *buf, size_t len) noexcept {
    volatile unsigned char *p = static_cast<volatile unsigned char *>(buf);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

constexpr bool is_lower_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// Allocation-free syscall-only reader for <workdir>/.salt ("<boot_id>:<32-hex>\n").
size_t read_boot_salt(const char *workdir, size_t workdir_len,
                      char (&out)[init_bridge::kSaltHexLen + 1]) noexcept {
    out[0] = '\0';
    constexpr size_t kSuffixLen = sizeof(init_bridge::kSaltFileName) - 1;
    char salt_path[512] = {};
    if (workdir_len == 0 || workdir_len + kSuffixLen >= sizeof(salt_path)) {
        return 0;
    }
    memcpy(salt_path, workdir, workdir_len);
    memcpy(salt_path + workdir_len, init_bridge::kSaltFileName, kSuffixLen + 1);

    const int fd = static_cast<int>(
        syscall(SYS_openat, AT_FDCWD, salt_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0));
    wipe_stack_bytes(salt_path, sizeof(salt_path));
    if (fd < 0) return 0;

    char raw[128] = {};
    size_t total = 0;
    while (total < sizeof(raw) - 1) {
        const long n = syscall(SYS_read, fd, raw + total, sizeof(raw) - 1 - total);
        if (n > 0) {
            total += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    syscall(SYS_close, fd);

    while (total > 0 &&
           (raw[total - 1] == '\n' || raw[total - 1] == '\r' || raw[total - 1] == ' ' ||
            raw[total - 1] == '\t')) {
        --total;
    }

    size_t out_len = 0;
    const void *colon_ptr = memchr(raw, ':', total);
    if (colon_ptr != nullptr) {
        const char *salt = static_cast<const char *>(colon_ptr) + 1;
        const size_t salt_len = static_cast<size_t>((raw + total) - salt);
        if (salt_len == init_bridge::kSaltHexLen) {
            bool ok = true;
            for (size_t i = 0; i < init_bridge::kSaltHexLen; ++i) {
                if (!is_lower_hex(salt[i])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                memcpy(out, salt, init_bridge::kSaltHexLen);
                out[init_bridge::kSaltHexLen] = '\0';
                out_len = init_bridge::kSaltHexLen;
            }
        }
    }

    wipe_stack_bytes(raw, sizeof(raw));
    return out_len;
}

char host_init_pid_ns[64] = {};
bool host_init_pid_ns_known = false;

TargetTable target_tables[2] = {};
unsigned active_table_idx = 0;

const char *path_basename(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

bool read_self_pid_ns(char (&out)[64]) {
    const long n =
        syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/ns/pid", out, sizeof(out) - 1);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(out)) {
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    return true;
}

void reload_targets(const char *workdir, size_t workdir_len) {
    const unsigned next_idx = __atomic_load_n(&active_table_idx, __ATOMIC_RELAXED) ^ 1U;
    TargetTable &dst = target_tables[next_idx];
    dst.count = 0;

    char targets_path[512] = {};
    const size_t suffix_len = sizeof(init_bridge::kTargetsFileName) - 1;
    if (workdir_len > 0 && workdir_len + suffix_len < sizeof(targets_path)) {
        memcpy(targets_path, workdir, workdir_len);
        memcpy(targets_path + workdir_len, init_bridge::kTargetsFileName, suffix_len + 1);

        const int fd = static_cast<int>(syscall(
            SYS_openat, AT_FDCWD, targets_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0));
        const int open_err = errno;
        wipe_stack_bytes(targets_path, sizeof(targets_path));
        if (fd < 0) {
            if (open_err != ENOENT && __atomic_load_n(&targets_configured, __ATOMIC_ACQUIRE)) {
                return;
            }
        } else {
            size_t total = 0;
            bool read_err = false;
            while (total < sizeof(dst.buf) - 1) {
                const long n =
                    syscall(SYS_read, fd, dst.buf + total, sizeof(dst.buf) - 1 - total);
                if (n > 0) {
                    total += static_cast<size_t>(n);
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) read_err = true;
                break;
            }
            syscall(SYS_close, fd);
            if (read_err && __atomic_load_n(&targets_configured, __ATOMIC_ACQUIRE)) {
                return;
            }
            dst.buf[total] = '\0';

            size_t count = 0;
            char *cur = dst.buf;
            char *const end = dst.buf + total;
            while (cur < end && count < kMaxTargetRules) {
                char *nl =
                    static_cast<char *>(memchr(cur, '\n', static_cast<size_t>(end - cur)));
                char *line_end = nl ? nl : end;
                *line_end = '\0';
                while (line_end > cur &&
                       (line_end[-1] == '\r' || line_end[-1] == ' ' || line_end[-1] == '\t')) {
                    *--line_end = '\0';
                }
                while (*cur == ' ' || *cur == '\t') ++cur;
                if (strncmp(cur, "name=", 5) == 0 && cur[5] != '\0') {
                    dst.rules[count++] = TargetRule{false, cur + 5};
                } else if (strncmp(cur, "path=", 5) == 0 && cur[5] != '\0') {
                    dst.rules[count++] = TargetRule{true, cur + 5};
                }
                if (!nl) break;
                cur = nl + 1;
            }
            dst.count = count;
        }
    }

    __atomic_store_n(&active_table_idx, next_idx, __ATOMIC_RELEASE);
    __atomic_store_n(&targets_configured, true, __ATOMIC_RELEASE);
}

bool matches_path_rules(const char *path, const TargetTable &tbl) {
    if (!path || path[0] == '\0') return false;
    const char *base = path_basename(path);
    if (strcmp(base, "app_process") == 0 || strcmp(base, "app_process32") == 0 ||
        strcmp(base, "app_process64") == 0 || strcmp(base, "hyos_spawner") == 0 ||
        strstr(base, "stub_zygote") != nullptr) {
        return true;
    }
    for (size_t i = 0; i < tbl.count; ++i) {
        const auto &rule = tbl.rules[i];
        if (rule.is_path) {
            if (strcmp(path, rule.value) == 0) return true;
        } else {
            if (strcmp(base, rule.value) == 0) return true;
        }
    }
    return false;
}

bool is_exact_zygote_arg0(const char *base) {
    return strcmp(base, "zygote") == 0 || strcmp(base, "zygote64") == 0 ||
           strcmp(base, "zygote32") == 0 || strcmp(base, "zygote_secondary") == 0;
}

bool matches_argv(char *const argv[], const TargetTable &tbl) {
    if (!argv) return false;
    for (size_t i = 0; i < kMaxArgvScan && argv[i] != nullptr; ++i) {
        const char *arg = argv[i];
        if (i == 0 && arg[0] != '\0') {
            const char *base = path_basename(arg);
            if (is_exact_zygote_arg0(base) || matches_path_rules(arg, tbl)) {
                return true;
            }
        }
        if (strcmp(arg, "--zygote") == 0) {
            return true;
        }
    }
    return false;
}

bool join_relative_symlink(const char *base_path, const char *target, char (&out)[512]) {
    const size_t tlen = strnlen(target, sizeof(out));
    if (tlen == 0 || tlen >= sizeof(out)) return false;
    if (target[0] == '/') {
        memcpy(out, target, tlen + 1);
        return true;
    }
    const char *slash = strrchr(base_path, '/');
    if (!slash) {
        memcpy(out, target, tlen + 1);
        return true;
    }
    const size_t dir_len = static_cast<size_t>(slash - base_path) + 1;  // includes '/'
    if (dir_len + tlen >= sizeof(out)) return false;
    memcpy(out, base_path, dir_len);
    memcpy(out + dir_len, target, tlen + 1);
    return true;
}

int event_socket() {
    if (!__atomic_load_n(&socket_configured, __ATOMIC_ACQUIRE)) return -1;
    const int fd = static_cast<int>(
        syscall(SYS_socket, AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (fd < 0) return -1;
    sockaddr_un local{};
    local.sun_family = AF_UNIX;
    // Autobind assigns an abstract reply address without filesystem writes in the child.
    if (syscall(SYS_bind, fd, &local, sizeof(sa_family_t)) != 0) {
        syscall(SYS_close, fd);
        return -1;
    }
    return fd;
}

bool send_frame(int fd, const void *data, size_t size, bool retry = false) {
    sockaddr_un remote{};
    remote.sun_family = AF_UNIX;
    memcpy(remote.sun_path, socket_name_buf, init_bridge::kAbstractSocketNameLen);
    const socklen_t len =
        static_cast<socklen_t>(sizeof(sa_family_t) + init_bridge::kAbstractSocketNameLen);
    for (int attempt = 0;; ++attempt) {
        if (syscall(SYS_sendto, fd, data, size, MSG_DONTWAIT, &remote, len) ==
            static_cast<long>(size)) {
            return true;
        }
        // Missing/dead monitors and permission errors never stall init.
        if (!retry || attempt == 3 || (errno != EAGAIN && errno != ENOBUFS && errno != EINTR)) {
            return false;
        }
        timespec backoff{.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000L};
        (void) syscall(SYS_nanosleep, &backoff, nullptr);
    }
}

bool receive_control(int fd, uint8_t &control, int milliseconds) {
    timespec now{};
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &now) != 0) return false;
    const int64_t deadline =
        static_cast<int64_t>(now.tv_sec) * 1000000000LL + now.tv_nsec +
        static_cast<int64_t>(milliseconds) * 1000000LL;
    for (;;) {
        if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &now) != 0) return false;
        const int64_t left =
            deadline - (static_cast<int64_t>(now.tv_sec) * 1000000000LL + now.tv_nsec);
        if (left <= 0) return false;
        timespec timeout{.tv_sec = static_cast<time_t>(left / 1000000000LL),
                         .tv_nsec = static_cast<long>(left % 1000000000LL)};
        pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
        const long ready = syscall(SYS_ppoll, &pfd, 1, &timeout, nullptr, sizeof(uint64_t));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(pfd.revents & POLLIN)) return false;
        if (syscall(SYS_recvfrom, fd, &control, sizeof(control), MSG_DONTWAIT, nullptr, nullptr) ==
            1) {
            return true;
        }
        if (errno != EINTR && errno != EAGAIN) return false;
    }
}

}  // namespace

extern "C" int sb_helper_configure(const char *workdir) {
    ErrnoGuard guard;
    if (!workdir || workdir[0] == '\0') return 0;
    const size_t len = strnlen(workdir, kMaxWorkdirLen);
    if (len >= kMaxWorkdirLen) return 0;
    char salt_buf[init_bridge::kSaltHexLen + 1] = {};
    const size_t salt_len = read_boot_salt(workdir, len, salt_buf);

    const bool already_configured = __atomic_load_n(&socket_configured, __ATOMIC_ACQUIRE);
    const bool same_workdir =
        already_configured && configured_workdir_len == len &&
        memcmp(configured_workdir, workdir, len) == 0;
    if (!(same_workdir && salt_loaded && salt_len == 0)) {
        init_bridge::format_abstract_socket_name(
            std::string_view(workdir, len), std::string_view(salt_buf, salt_len), socket_name_buf);
        memcpy(configured_workdir, workdir, len);
        configured_workdir[len] = '\0';
        configured_workdir_len = len;
        salt_loaded = (salt_len == init_bridge::kSaltHexLen);
    }
    wipe_stack_bytes(salt_buf, sizeof(salt_buf));

    if (!host_init_pid_ns_known && syscall(SYS_getpid) == 1 && syscall(SYS_getppid) == 0) {
        if (read_self_pid_ns(host_init_pid_ns)) {
            __atomic_store_n(&host_init_pid_ns_known, true, __ATOMIC_RELEASE);
        }
    }
    __atomic_store_n(&socket_configured, true, __ATOMIC_RELEASE);
    reload_targets(workdir, len);
    return 1;
}

extern "C" bool sb_helper_is_interesting_exec(const char *file, char *const argv[]) {
    ErrnoGuard guard;
    const unsigned idx = __atomic_load_n(&active_table_idx, __ATOMIC_ACQUIRE);
    const TargetTable &tbl = target_tables[idx];

    if (matches_path_rules(file, tbl)) return true;
    if (matches_argv(argv, tbl)) return true;

    if (!file || file[0] == '\0') return false;
    const size_t flen = strnlen(file, 512);
    if (flen == 0 || flen >= 512) return false;

    char cur_path[512];
    memcpy(cur_path, file, flen + 1);
    for (size_t hop = 0; hop < kMaxSymlinkHops; ++hop) {
        char link_buf[512];
        const long n =
            syscall(SYS_readlinkat, AT_FDCWD, cur_path, link_buf, sizeof(link_buf) - 1);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(link_buf)) break;
        link_buf[n] = '\0';

        char next_path[512];
        if (!join_relative_symlink(cur_path, link_buf, next_path)) {
            if (matches_path_rules(link_buf, tbl)) return true;
            break;
        }
        if (matches_path_rules(next_path, tbl)) return true;
        memcpy(cur_path, next_path, sizeof(cur_path));
    }
    return false;
}

extern "C" void sb_helper_before_exec(const char *file) {
    ErrnoGuard guard;
    const int32_t pid = static_cast<int32_t>(syscall(SYS_getpid));
    const int32_t ppid = static_cast<int32_t>(syscall(SYS_getppid));
    if (pid <= 1 && ppid == 0) {
        if (!__atomic_load_n(&host_init_pid_ns_known, __ATOMIC_ACQUIRE)) {
            return;
        }
        char cur_ns[64] = {};
        if (!read_self_pid_ns(cur_ns) || strcmp(cur_ns, host_init_pid_ns) == 0) {
            // Never stall host PID 1 itself on self-exec.
            return;
        }
    }

    const int fd = event_socket();
    if (fd < 0) return;

    init_bridge::Event event{};
    event.magic = init_bridge::kMagic;
    event.version = init_bridge::kVersion;
    event.kind = init_bridge::BeforeExec;
    event.pid = pid;
    if (file) {
        const size_t len = strnlen(file, sizeof(event.path) - 1);
        memcpy(event.path, file, len);
    }
    uint8_t control = init_bridge::Proceed;
    if (send_frame(fd, &event, sizeof(event), true)) {
        (void) receive_control(fd, control, 1000);
    }
    syscall(SYS_close, fd);
}
