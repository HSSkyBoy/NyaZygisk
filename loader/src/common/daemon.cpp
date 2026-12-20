#include "daemon.hpp"

#include <linux/un.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <array>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>

#include "logging.hpp"
#include "socket_utils.hpp"

// Forward declaration of the shared memory layout since we cannot include the
// Rust-side constants header directly here.
namespace constants {
constexpr size_t SHM_HASH_MAP_SIZE = 8192;

struct ShmEntry {
    std::atomic<uint32_t> uid;
    std::atomic<uint32_t> flags;
};

struct ShmLayout {
    std::atomic<uint32_t> version;
    ShmEntry entries[SHM_HASH_MAP_SIZE];
};

static_assert(std::atomic<uint32_t>::is_always_lock_free);
static_assert(alignof(std::atomic<uint32_t>) == alignof(uint32_t));
static_assert(sizeof(ShmEntry) == sizeof(uint32_t) * 2);
static_assert(sizeof(ShmLayout) == sizeof(uint32_t) * (1 + SHM_HASH_MAP_SIZE * 2));
}  // namespace constants

namespace zygiskd {
namespace {
constexpr size_t kMaxTmpPath = 255;
constexpr unsigned char kTmpPathKey = 0x6d;
std::array<unsigned char, kMaxTmpPath + 1> g_tmp_path_enc{};
std::atomic<size_t> g_tmp_path_len{0};

inline unsigned char tmp_path_mask(size_t i) {
    return static_cast<unsigned char>(kTmpPathKey + static_cast<unsigned char>(i * 0x9dU));
}

// 64-bit FNV-1a over the work directory; zygiskd derives the same value to bind the
// daemon socket under an abstract name (see utils::daemon_socket_name in Rust).
uint64_t Fnv1a64(const char *data, size_t len) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        hash ^= static_cast<unsigned char>(data[i]);
        hash *= 1099511628211ULL;
    }
    return hash;
}
}  // namespace

static constants::ShmLayout *g_shm_base = nullptr;
static bool g_shm_init_attempted = false;

void Init(const char *path) {
    if (path == nullptr) {
        g_tmp_path_enc.fill(0);
        g_tmp_path_len.store(0, std::memory_order_release);
        return;
    }
    size_t len = strnlen(path, kMaxTmpPath);
    for (size_t i = 0; i <= len; ++i) {
        g_tmp_path_enc[i] = static_cast<unsigned char>(path[i]) ^ tmp_path_mask(i);
    }
    g_tmp_path_len.store(len, std::memory_order_release);
}

void UnmapSharedMemory() {
    if (g_shm_base) {
        munmap(g_shm_base, sizeof(constants::ShmLayout));
        g_shm_base = nullptr;
    }
}

size_t GetTmpPath(char *out, size_t out_cap) {
    size_t len = g_tmp_path_len.load(std::memory_order_acquire);
    if (out == nullptr || out_cap == 0 || len > kMaxTmpPath || len + 1 > out_cap) {
        if (out != nullptr && out_cap > 0) out[0] = '\0';
        return 0;
    }
    for (size_t i = 0; i <= len; ++i) {
        out[i] = static_cast<char>(g_tmp_path_enc[i] ^ tmp_path_mask(i));
    }
    return len;
}

// Bounds how long a request can block on the daemon once connected. Without this,
// a stalled or overloaded daemon leaves the caller (potentially a zygote/app
// process mid-specialize) hung forever on read()/recvmsg(), since plain blocking
// sockets have no deadline of their own.
constexpr int kDaemonIoTimeoutMs = 3000;

static void SetSocketTimeout(int fd, int timeout_ms) {
    struct timeval tv{
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

int Connect(uint8_t retry) {
    // The daemon listens on an abstract AF_UNIX socket named
    // "nz_cp{32|64}_<fnv1a64(workdir)>". An abstract name has no filesystem path, so
    // it never shows up in /proc/net/unix and uid-1000 system_server can connect
    // without traversing the root-only /data/adb work directory.
    char tmp_path[kMaxTmpPath + 1];
    const size_t tmp_len = GetTmpPath(tmp_path, sizeof(tmp_path));
    if (tmp_len == 0) {
        memset(tmp_path, 0, sizeof(tmp_path));
        LOGE("work directory is not initialized");
        errno = ENOENT;
        return -1;
    }
    const uint64_t hash = Fnv1a64(tmp_path, tmp_len);
    memset(tmp_path, 0, sizeof(tmp_path));

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    // sun_path[0] remains '\0' (abstract namespace); the name starts at sun_path + 1.
    const int name_len =
        snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "nz_cp" LP_SELECT("32", "64") "_%016llx",
                 static_cast<unsigned long long>(hash));
    if (name_len <= 0 || static_cast<size_t>(name_len) >= sizeof(addr.sun_path) - 1) {
        LOGE("daemon socket name invalid");
        errno = ENAMETOOLONG;
        return -1;
    }
    const socklen_t socklen = static_cast<socklen_t>(
        offsetof(struct sockaddr_un, sun_path) + 1 + static_cast<size_t>(name_len));

    while (retry--) {
        int fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -1;
        }
        int r = connect(fd, reinterpret_cast<struct sockaddr *>(&addr), socklen);
        if (r == 0) {
            SetSocketTimeout(fd, kDaemonIoTimeoutMs);
            return fd;
        }
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        if (retry) {
            LOGW("retrying to connect to zygiskd, sleep 1s");
            sleep(1);
        }
    }

    return -1;
}

bool PingHeartbeat() {
    UniqueFd fd = Connect(5);
    if (fd == -1) {
        PLOGE("connecting to zygiskd");
        return false;
    }
    socket_utils::write_u8(fd, (uint8_t) SocketAction::PingHeartbeat);
    return true;
}

uint32_t GetProcessFlags(uid_t uid) {
    if (!g_shm_init_attempted) {
        g_shm_init_attempted = true;
        UniqueFd shm_fd = UniqueFd(GetSharedMemoryFd());
        if (shm_fd >= 0) {
            void *mapped = mmap(nullptr, sizeof(constants::ShmLayout), PROT_READ, MAP_SHARED,
                                shm_fd, 0);
            if (mapped != MAP_FAILED) {
                g_shm_base = static_cast<constants::ShmLayout *>(mapped);
                LOGV("zygiskd: mapped shared memory cache for ProcessFlags");
            } else {
                PLOGE("mmap shared memory cache");
            }
        }
    }

    if (g_shm_base) {
        uint32_t version_before = g_shm_base->version.load(std::memory_order_acquire);
        if ((version_before & 1U) == 0) {
            const size_t mask = constants::SHM_HASH_MAP_SIZE - 1;
            size_t index = static_cast<size_t>(uid) & mask;
            const size_t start = index;
            bool found = false;
            uint32_t cached_flags = 0;

            do {
                const uint32_t current_uid =
                    g_shm_base->entries[index].uid.load(std::memory_order_relaxed);
                if (current_uid == static_cast<uint32_t>(uid)) {
                    cached_flags =
                        g_shm_base->entries[index].flags.load(std::memory_order_relaxed);
                    found = true;
                    break;
                }
                if (current_uid == UINT32_MAX) {
                    break;
                }
                index = (index + 1) & mask;
            } while (index != start);

            if (found) {
                // Keep entry reads ahead of the validation load on weakly ordered CPUs.
                std::atomic_thread_fence(std::memory_order_acquire);
                uint32_t version_after =
                    g_shm_base->version.load(std::memory_order_relaxed);
                if (version_before == version_after) {
                    return cached_flags;
                }
            }
        }
    }

    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("GetProcessFlags");
        return 0;
    }
    socket_utils::write_u8(fd, (uint8_t) SocketAction::GetProcessFlags);
    socket_utils::write_u32(fd, uid);
    return socket_utils::read_u32(fd);
}

bool CacheMountNamespace(pid_t pid, std::string* out_clean_mounts) {
    constexpr uint32_t kMaxCleanMountsBytes = 256u * 1024u;
    if (out_clean_mounts != nullptr) out_clean_mounts->clear();
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("CacheMountNamespace");
        return false;
    }
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::CacheMountNamespace) ||
        !socket_utils::write_u32(fd, (uint32_t) pid)) {
        PLOGE("CacheMountNamespace: write request");
        return false;
    }
    if (socket_utils::read_u8(fd) != 1) {
        LOGW("CacheMountNamespace: daemon failed to cache mount namespaces for pid %d", pid);
        return false;
    }
    const uint32_t len = socket_utils::read_u32(fd);
    if (len > kMaxCleanMountsBytes) {
        LOGW("CacheMountNamespace: clean mounts snapshot too large (%u bytes)", len);
        return false;
    }
    if (len == 0) {
        return true;
    }
    if (out_clean_mounts != nullptr) {
        out_clean_mounts->resize(len);
        if (socket_utils::xread(fd, out_clean_mounts->data(), len) !=
            static_cast<ssize_t>(len)) {
            LOGW("CacheMountNamespace: short read for clean mounts (%u bytes)", len);
            out_clean_mounts->clear();
            return false;
        }
    } else {
        char discard[4096];
        uint32_t remaining = len;
        while (remaining > 0) {
            const size_t chunk = remaining < sizeof(discard) ? remaining : sizeof(discard);
            if (socket_utils::xread(fd, discard, chunk) != static_cast<ssize_t>(chunk)) {
                LOGW("CacheMountNamespace: short read while draining clean mounts");
                return false;
            }
            remaining -= static_cast<uint32_t>(chunk);
        }
    }
    return true;
}

// Returns the Clean mount namespace file descriptor >= 0 on success, or -1 on failure.
int GetCleanMountNamespace(bool is_child_zygote) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("GetCleanMountNamespace");
        return -1;
    }
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::UpdateMountNamespace) ||
        !socket_utils::write_u8(fd, is_child_zygote ? 1 : 0)) {
        PLOGE("GetCleanMountNamespace: write request");
        return -1;
    }

    // Read Status Byte
    uint8_t status = socket_utils::read_u8(fd);
    if (status == 0) {
        return -1;
    }
    int namespace_fd = socket_utils::recv_fd(fd);
    if (namespace_fd < 0) {
        PLOGE("GetCleanMountNamespace: failed to receive fd");
        return -1;
    }

    return namespace_fd;
}

int AcquireUnshareLock() {
    constexpr int kAcquireLockTimeoutMs = 10000;
    int fd = Connect(1);
    if (fd == -1) {
        PLOGE("AcquireUnshareLock");
        return -1;
    }
    SetSocketTimeout(fd, kAcquireLockTimeoutMs);
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::AcquireUnshareLock)) {
        PLOGE("AcquireUnshareLock: write request");
        close(fd);
        return -1;
    }
    if (socket_utils::read_u8(fd) != 1) {
        close(fd);
        return -1;
    }
    return fd;
}

std::vector<Module> ReadModules() {
    std::vector<Module> modules;
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("ReadModules");
        return modules;
    }
    socket_utils::write_u8(fd, (uint8_t) SocketAction::ReadModules);
    size_t len = socket_utils::read_usize(fd);
    if (len > 4096) return modules;
    for (size_t i = 0; i < len; i++) {
        std::string name = socket_utils::read_string(fd);
        int module_fd = socket_utils::recv_fd(fd);
        if (module_fd < 0) {
            LOGE("ReadModules: failed to receive fd for module '%s'", name.c_str());
            break;
        }
        modules.emplace_back(std::move(name), module_fd);
    }
    return modules;
}

int ConnectCompanion(size_t index) {
    int fd = Connect(1);
    if (fd == -1) {
        PLOGE("ConnectCompanion");
        return -1;
    }
    socket_utils::write_u8(fd, (uint8_t) SocketAction::RequestCompanionSocket);
    socket_utils::write_usize(fd, index);
    if (socket_utils::read_u8(fd) == 1) {
        // Past this point the fd is handed to the module's own companion protocol,
        // which may legitimately block far longer than our daemon handshake timeout.
        SetSocketTimeout(fd, 0);
        return fd;
    } else {
        close(fd);
        return -1;
    }
}

int ConnectZnCompanion(const std::string& lib_path) {
    int fd = Connect(1);
    if (fd == -1) {
        PLOGE("ConnectZnCompanion");
        return -1;
    }
    socket_utils::write_u8(fd, (uint8_t) SocketAction::RequestZnCompanionSocket);
    socket_utils::write_string(fd, lib_path);
    if (socket_utils::read_u8(fd) == 1) {
        // Same as ConnectCompanion: hand the fd back to the ZN module's own
        // companion protocol unconstrained by our handshake timeout.
        SetSocketTimeout(fd, 0);
        return fd;
    } else {
        close(fd);
        return -1;
    }
}

bool RegisterZnCompanionBroker(const std::string& lib_path, int broker_fd) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("RegisterZnCompanionBroker");
        return false;
    }
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::RegisterZnCompanionBroker) ||
        !socket_utils::write_string(fd, lib_path) ||
        !socket_utils::send_fd(fd, broker_fd)) {
        PLOGE("RegisterZnCompanionBroker: write request");
        return false;
    }
    return socket_utils::read_u8(fd) == 1;
}

int ConnectZnCompanionViaBroker(int broker_fd) {
    if (broker_fd < 0) return -1;

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        PLOGE("ConnectZnCompanionViaBroker: socketpair");
        return -1;
    }

    // Only sendmsg() is permitted on the inherited zygote-owned SOCK_DGRAM broker
    // socket under stock AOSP appdomain SEPolicy (fd:use + unix_dgram_socket:write).
    if (!socket_utils::send_fd(broker_fd, sv[1])) {
        PLOGE("ConnectZnCompanionViaBroker: send_fd");
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    close(sv[1]);

    // Wait for the companion process to write its 1-byte readiness ack before
    // handing the stream to the module unconstrained by our handshake timeout.
    constexpr int kBrokerAckTimeoutMs = 5000;
    SetSocketTimeout(sv[0], kBrokerAckTimeoutMs);
    if (socket_utils::read_u8(sv[0]) == 1) {
        SetSocketTimeout(sv[0], 0);
        return sv[0];
    }
    close(sv[0]);
    return -1;
}

static std::vector<ZnPlanEntry> request_zn_plan(SocketAction action,
                                                const std::string& process_name,
                                                const std::string& process_path, uint8_t retry) {
    std::vector<ZnPlanEntry> entries;
    UniqueFd fd = Connect(retry);
    if (fd == -1) {
        PLOGE("GetZnPlan: Connect");
        return entries;
    }
    if (!socket_utils::write_u8(fd, static_cast<uint8_t>(action)) ||
        !socket_utils::write_string(fd, process_name) ||
        !socket_utils::write_string(fd, process_path)) {
        PLOGE("GetZnPlan: write request");
        return entries;
    }

    size_t count = socket_utils::read_usize(fd);
    for (size_t i = 0; i < count; ++i) {
        std::string lib_path = socket_utils::read_string(fd);
        uint8_t companion = socket_utils::read_u8(fd);
        int lib_fd = socket_utils::recv_fd(fd);
        if (lib_fd < 0) {
            LOGE("GetZnPlan: failed to receive FD for module %s", lib_path.c_str());
            continue;
        }
        entries.emplace_back(std::move(lib_path), companion != 0, lib_fd);
    }
    return entries;
}

std::vector<ZnPlanEntry> GetZnPlan(const std::string& process_name, const std::string& process_path,
                                   uint8_t retry) {
    return request_zn_plan(SocketAction::GetZnPlan, process_name, process_path, retry);
}

std::vector<ZnPlanEntry> GetZnFilePlan(const std::string& process_name,
                                       const std::string& process_path, uint8_t retry) {
    return request_zn_plan(SocketAction::GetZnFilePlan, process_name, process_path, retry);
}

void ReportZnModule(const std::string& lib_path, bool injected) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("ReportZnModule");
        return;
    }
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::ReportZnModule) ||
        !socket_utils::write_string(fd, lib_path) ||
        !socket_utils::write_u8(fd, injected ? 1 : 0)) {
        PLOGE("ReportZnModule: write request");
        return;
    }
    // Wait for the ack so the report is recorded before the process moves on (and possibly forks).
    socket_utils::read_u8(fd);
}

int GetModuleDir(size_t index) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("GetModuleDir");
        return -1;
    }
    socket_utils::write_u8(fd, (uint8_t) SocketAction::GetModuleDir);
    socket_utils::write_usize(fd, index);
    return socket_utils::recv_fd(fd);
}

void ZygoteRestart() {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        if (errno == ENOENT) {
            LOGD("could not notify ZygoteRestart (maybe it hasn't been created)");
        } else {
            PLOGE("notify ZygoteRestart");
        }
        return;
    }
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::ZygoteRestart)) {
        PLOGE("request ZygoteRestart");
    }
}

void SystemServerStarted() {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("report system server started");
    } else {
        if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::SystemServerStarted)) {
            PLOGE("report system server started");
        }
    }
}

int GetSharedMemoryFd() {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("GetSharedMemoryFd");
        return -1;
    }
    socket_utils::write_u8(fd, (uint8_t) SocketAction::GetSharedMemoryFd);

    const uint8_t status = socket_utils::read_u8(fd);
    if (status == 0) {
        return -1;
    }

    const int shm_fd = socket_utils::recv_fd(fd);
    if (shm_fd < 0) {
        PLOGE("GetSharedMemoryFd: recv_fd");
        return -1;
    }
    return shm_fd;
}

bool RefreshModules() {
    // Same retry budget as PingHeartbeat: a rearm can reach here immediately after the
    // monitor forked the daemon, before it has bound its socket, and the whole point of
    // this call is that nothing is injected until the snapshot is known to be current.
    UniqueFd fd = Connect(5);
    if (fd == -1) {
        PLOGE("request RefreshModules");
        return false;
    }
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::RefreshModules)) {
        PLOGE("request RefreshModules");
        return false;
    }
    return socket_utils::read_u8(fd) == 1;
}
}  // namespace zygiskd
