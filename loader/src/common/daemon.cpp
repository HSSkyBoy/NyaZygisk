#include "daemon.hpp"

#include <linux/un.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <utility>

#include "logging.hpp"
#include "obfuscated_string.hpp"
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
constexpr size_t kSockSaltLen = 32;
constexpr unsigned char kTmpPathKey = 0x6d;
constexpr unsigned char kSockSaltKey = 0xa5;
constexpr char kInitSaltSeparator = '\x1f';

std::array<unsigned char, kMaxTmpPath + 1> g_tmp_path_enc{};
std::atomic<size_t> g_tmp_path_len{0};
std::array<unsigned char, kSockSaltLen + 1> g_sock_salt_enc{};
std::atomic<size_t> g_sock_salt_len{0};

constexpr unsigned char tmp_path_mask(size_t i) noexcept {
    return static_cast<unsigned char>(kTmpPathKey + static_cast<unsigned char>(i * 0x9dU));
}

constexpr unsigned char sock_salt_mask(size_t i) noexcept {
    return static_cast<unsigned char>(kSockSaltKey + static_cast<unsigned char>(i * 0xb3U));
}

constexpr bool is_lower_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// 64-bit domain-separated FNV-1a: hashes domain || '\0' || workdir || '\0' || salt.
// Must match utils::fnv1a64_domain in zygiskd/src/utils.rs bit-for-bit.
constexpr uint64_t Fnv1a64Domain(std::string_view domain, std::string_view workdir,
                                 std::string_view salt) noexcept {
    uint64_t hash = 14695981039346656037ULL;
    auto feed = [&](std::string_view part) {
        for (const char c : part) {
            hash ^= static_cast<unsigned char>(c);
            hash *= 1099511628211ULL;
        }
    };
    auto feed_nul = [&]() {
        hash ^= 0U;
        hash *= 1099511628211ULL;
    };
    feed(domain);
    feed_nul();
    feed(workdir);
    feed_nul();
    feed(salt);
    return hash;
}

size_t GetSockSalt(char *out, size_t out_cap) noexcept {
    const size_t len = g_sock_salt_len.load(std::memory_order_acquire);
    if (out == nullptr || out_cap == 0 || len == 0 || len > kSockSaltLen || len + 1 > out_cap) {
        if (out != nullptr && out_cap > 0) out[0] = '\0';
        return 0;
    }
    for (size_t i = 0; i <= len; ++i) {
        out[i] = static_cast<char>(g_sock_salt_enc[i] ^ sock_salt_mask(i));
    }
    return len;
}

// Heap-allocated SHM state so anonymous_memory mremap of libzygisk.so's .bss
// never tears a live FUTEX_PRIVATE word and concurrent GetProcessFlags /
// UnmapSharedMemory calls stay serialized.
struct ShmState {
    std::mutex lock;
    constants::ShmLayout *base = nullptr;
    bool init_attempted = false;
    bool unmapped = false;
};

std::atomic<ShmState *> g_shm_state_ptr{nullptr};
std::atomic<bool> g_shm_mapped{false};

ShmState &GetShmState() {
    ShmState *s = g_shm_state_ptr.load(std::memory_order_acquire);
    if (s != nullptr) return *s;
    auto *fresh = new ShmState();
    ShmState *expected = nullptr;
    if (g_shm_state_ptr.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                                std::memory_order_acquire)) {
        return *fresh;
    }
    delete fresh;
    return *expected;
}
}  // namespace

void Init(const char *path) {
    g_sock_salt_enc.fill(0);
    g_sock_salt_len.store(0, std::memory_order_release);
    if (path == nullptr) {
        g_tmp_path_enc.fill(0);
        g_tmp_path_len.store(0, std::memory_order_release);
        return;
    }

    // Optional "\x1f<32-hex-salt>" suffix carries the per-boot socket salt from ptracer
    // without changing entry()'s ABI or making libzygisk.so open files on disk.
    const size_t total_len = strnlen(path, kMaxTmpPath + 1 + kSockSaltLen);
    const std::string_view full(path, total_len);
    const size_t sep = full.find(kInitSaltSeparator);
    const std::string_view workdir =
        (sep == std::string_view::npos) ? full.substr(0, std::min(full.size(), kMaxTmpPath))
                                        : full.substr(0, std::min(sep, kMaxTmpPath));

    for (size_t i = 0; i < workdir.size(); ++i) {
        g_tmp_path_enc[i] = static_cast<unsigned char>(workdir[i]) ^ tmp_path_mask(i);
    }
    g_tmp_path_enc[workdir.size()] = tmp_path_mask(workdir.size());
    g_tmp_path_len.store(workdir.size(), std::memory_order_release);

    if (sep != std::string_view::npos) {
        const std::string_view salt = full.substr(sep + 1);
        bool valid_salt = salt.size() == kSockSaltLen;
        for (size_t i = 0; valid_salt && i < salt.size(); ++i) {
            if (!is_lower_hex(salt[i])) valid_salt = false;
        }
        if (valid_salt) {
            for (size_t i = 0; i < kSockSaltLen; ++i) {
                g_sock_salt_enc[i] = static_cast<unsigned char>(salt[i]) ^ sock_salt_mask(i);
            }
            g_sock_salt_enc[kSockSaltLen] = sock_salt_mask(kSockSaltLen);
            g_sock_salt_len.store(kSockSaltLen, std::memory_order_release);
        }
    }
}

void UnmapSharedMemory() {
    ShmState *state = g_shm_state_ptr.load(std::memory_order_acquire);
    if (state == nullptr) return;
    std::lock_guard<std::mutex> lk(state->lock);
    if (state->base != nullptr) {
        munmap(state->base, sizeof(constants::ShmLayout));
        state->base = nullptr;
    }
    state->init_attempted = true;
    state->unmapped = true;
    g_shm_mapped.store(false, std::memory_order_release);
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
    // The daemon listens on a prefix-free 32-hex abstract AF_UNIX socket derived
    // from the work directory and per-boot random salt (domains d64a/d64b on LP64,
    // d32a/d32b on LP32). Abstract sockets DO appear in /proc/net/unix with an '@'
    // prefix; hiding relies on the unguessable per-boot salt stored in root-only
    // 0600 <workdir>/.salt, while letting uid-1000 system_server connect without
    // traversing the root-only work directory.
    std::array<char, kMaxTmpPath + 1> tmp_path{};
    ScopedWipe wipe_tmp(tmp_path);
    const size_t tmp_len = GetTmpPath(tmp_path.data(), tmp_path.size());
    if (tmp_len == 0) {
        LOGE("work directory is not initialized");
        errno = ENOENT;
        return -1;
    }

    std::array<char, kSockSaltLen + 1> sock_salt{};
    ScopedWipe wipe_salt(sock_salt);
    const size_t salt_len = GetSockSalt(sock_salt.data(), sock_salt.size());

#if defined(__LP64__)
    constexpr std::array<char, 4> kDomHi{'d', '6', '4', 'a'};
    constexpr std::array<char, 4> kDomLo{'d', '6', '4', 'b'};
#else
    constexpr std::array<char, 4> kDomHi{'d', '3', '2', 'a'};
    constexpr std::array<char, 4> kDomLo{'d', '3', '2', 'b'};
#endif
    const std::string_view workdir_sv(tmp_path.data(), tmp_len);
    const std::string_view salt_sv(sock_salt.data(), salt_len);
    const uint64_t hash_hi =
        Fnv1a64Domain(std::string_view(kDomHi.data(), kDomHi.size()), workdir_sv, salt_sv);
    const uint64_t hash_lo =
        Fnv1a64Domain(std::string_view(kDomLo.data(), kDomLo.size()), workdir_sv, salt_sv);

    struct sockaddr_un addr{};
    ScopedWipe wipe_addr(addr.sun_path);
    addr.sun_family = AF_UNIX;
    // sun_path[0] remains '\0' (abstract namespace); the 32-hex name starts at sun_path + 1.
    const int name_len = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "%016llx%016llx",
                                  static_cast<unsigned long long>(hash_hi),
                                  static_cast<unsigned long long>(hash_lo));
    if (name_len <= 0 || static_cast<size_t>(name_len) >= sizeof(addr.sun_path) - 1) {
        LOGE("daemon socket name invalid");
        errno = ENAMETOOLONG;
        return -1;
    }
    const socklen_t socklen = static_cast<socklen_t>(
        offsetof(struct sockaddr_un, sun_path) + 1 + static_cast<size_t>(name_len));

    while (retry--) {
        int eintr_retries = 0;
        constexpr int kMaxConnectEintrRetries = 5;
        for (;;) {
            UniqueFd fd{socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
            if (!fd) {
                return -1;
            }
            int r = connect(fd.get(), reinterpret_cast<struct sockaddr *>(&addr), socklen);
            if (r == 0) {
                SetSocketTimeout(fd.get(), kDaemonIoTimeoutMs);
                return fd.release();
            }
            const int saved_errno = errno;
            fd.reset();
            if (saved_errno == EINTR && eintr_retries < kMaxConnectEintrRetries) {
                ++eintr_retries;
                continue;
            }
            errno = saved_errno;
            break;
        }
        if (retry) {
            LOGW("retrying to connect to zygiskd, sleep 1s");
            sleep(1);
        }
    }

    return -1;
}

bool PingHeartbeat(uint64_t build_id) {
    UniqueFd fd{Connect(5)};
    if (!fd) {
        PLOGE("connecting to zygiskd");
        return false;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::PingHeartbeat)) ||
        !socket_utils::write_u64(fd.get(), build_id)) {
        PLOGE("PingHeartbeat: write");
        return false;
    }
    return socket_utils::read_u8(fd.get()) == 1;
}

bool InitSharedMemory() {
    ShmState &state = GetShmState();
    {
        std::lock_guard<std::mutex> lk(state.lock);
        if (state.base != nullptr) return true;
        if (state.init_attempted || state.unmapped) return false;
        state.init_attempted = true;
    }
    UniqueFd shm_fd{GetSharedMemoryFd()};
    if (!shm_fd) return false;
    struct stat st{};
    if (fstat(shm_fd.get(), &st) != 0 ||
        st.st_size < static_cast<off_t>(sizeof(constants::ShmLayout))) {
        LOGE("zygiskd: shared memory cache too small or fstat failed (size=%lld)",
             static_cast<long long>(st.st_size));
        return false;
    }
    void *mapped = mmap(nullptr, sizeof(constants::ShmLayout), PROT_READ, MAP_SHARED,
                        shm_fd.get(), 0);
    if (mapped == MAP_FAILED) {
        PLOGE("mmap shared memory cache");
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(state.lock);
        if (state.unmapped) {
            munmap(mapped, sizeof(constants::ShmLayout));
            return false;
        }
        if (state.base != nullptr) {
            munmap(mapped, sizeof(constants::ShmLayout));
            return true;
        }
        state.base = static_cast<constants::ShmLayout *>(mapped);
        g_shm_mapped.store(true, std::memory_order_release);
    }
    LOGV("zygiskd: mapped shared memory cache for ProcessFlags");
    return true;
}

uint32_t GetProcessFlags(uid_t uid) {
    ShmState &state = GetShmState();
    bool need_init = false;
    {
        std::lock_guard<std::mutex> lk(state.lock);
        need_init = !state.init_attempted && !state.unmapped && state.base == nullptr;
    }
    if (need_init) {
        static_cast<void>(InitSharedMemory());
    }

    if (g_shm_mapped.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(state.lock);
        if (state.base != nullptr) {
            uint32_t version_before = state.base->version.load(std::memory_order_acquire);
            if ((version_before & 1U) == 0) {
                const size_t mask = constants::SHM_HASH_MAP_SIZE - 1;
                size_t index = static_cast<size_t>(uid) & mask;
                const size_t start = index;
                bool found = false;
                uint32_t cached_flags = 0;

                do {
                    const uint32_t current_uid =
                        state.base->entries[index].uid.load(std::memory_order_relaxed);
                    if (current_uid == static_cast<uint32_t>(uid)) {
                        cached_flags =
                            state.base->entries[index].flags.load(std::memory_order_relaxed);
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
                        state.base->version.load(std::memory_order_relaxed);
                    if (version_before == version_after) {
                        return cached_flags;
                    }
                }
            }
        }
    }

    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("GetProcessFlags");
        return 0;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::GetProcessFlags)) ||
        !socket_utils::write_u32(fd.get(), uid)) {
        PLOGE("GetProcessFlags: write request");
        return 0;
    }
    return socket_utils::read_u32(fd.get());
}

std::optional<std::string> CacheMountNamespace(pid_t pid, bool capture_snapshot) {
    constexpr int kCacheMountNsTimeoutMs = 10000;
    constexpr uint32_t kMaxCleanMountsBytes = 256u * 1024u;
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("CacheMountNamespace");
        return std::nullopt;
    }
    SetSocketTimeout(fd.get(), kCacheMountNsTimeoutMs);
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::CacheMountNamespace)) ||
        !socket_utils::write_u32(fd.get(), static_cast<uint32_t>(pid))) {
        PLOGE("CacheMountNamespace: write request");
        return std::nullopt;
    }
    if (socket_utils::read_u8(fd.get()) != 1) {
        LOGW("CacheMountNamespace: daemon failed to cache mount namespaces for pid %d", pid);
        return std::nullopt;
    }
    uint32_t len = 0;
    if (socket_utils::xread(fd.get(), &len, sizeof(len)) != static_cast<ssize_t>(sizeof(len))) {
        LOGW("CacheMountNamespace: failed to read clean mounts length");
        return std::nullopt;
    }
    if (len > kMaxCleanMountsBytes) {
        LOGW("CacheMountNamespace: clean mounts snapshot too large (%u bytes)", len);
        return std::nullopt;
    }
    if (len == 0) {
        return std::string{};
    }
    if (capture_snapshot) {
        std::string clean_mounts(len, '\0');
        if (socket_utils::xread(fd.get(), clean_mounts.data(), len) !=
            static_cast<ssize_t>(len)) {
            LOGW("CacheMountNamespace: short read for clean mounts (%u bytes)", len);
            wipe_buffer(clean_mounts);
            return std::nullopt;
        }
        return clean_mounts;
    }
    std::array<char, 4096> discard{};
    ScopedWipe wipe_discard(discard);
    uint32_t remaining = len;
    while (remaining > 0) {
        const size_t chunk = std::min<size_t>(remaining, discard.size());
        if (socket_utils::xread(fd.get(), discard.data(), chunk) != static_cast<ssize_t>(chunk)) {
            LOGW("CacheMountNamespace: short read while draining clean mounts");
            return std::nullopt;
        }
        remaining -= static_cast<uint32_t>(chunk);
    }
    return std::string{};
}

// Returns the Clean mount namespace file descriptor on success, or an empty UniqueFd on failure.
UniqueFd GetCleanMountNamespace(bool is_child_zygote) {
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("GetCleanMountNamespace");
        return UniqueFd{};
    }
    SetSocketTimeout(fd.get(), 8000);
    if (!socket_utils::write_u8(fd.get(),
                                static_cast<uint8_t>(SocketAction::UpdateMountNamespace)) ||
        !socket_utils::write_u8(fd.get(), is_child_zygote ? 1 : 0)) {
        PLOGE("GetCleanMountNamespace: write request");
        return UniqueFd{};
    }

    // Read Status Byte
    const uint8_t status = socket_utils::read_u8(fd.get());
    if (status == 0) {
        return UniqueFd{};
    }
    UniqueFd namespace_fd{socket_utils::recv_fd(fd.get())};
    if (!namespace_fd) {
        PLOGE("GetCleanMountNamespace: failed to receive fd");
        return UniqueFd{};
    }

    return namespace_fd;
}

UniqueFd AcquireUnshareLock() {
    // Above the daemon's 10s wait timeout and 12s hold ceiling so waiters receive the reply.
    constexpr int kAcquireLockTimeoutMs = 16000;
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("AcquireUnshareLock");
        return UniqueFd{};
    }
    SetSocketTimeout(fd.get(), kAcquireLockTimeoutMs);
    if (!socket_utils::write_u8(fd.get(),
                                static_cast<uint8_t>(SocketAction::AcquireUnshareLock))) {
        PLOGE("AcquireUnshareLock: write request");
        return UniqueFd{};
    }
    if (socket_utils::read_u8(fd.get()) != 1) {
        return UniqueFd{};
    }
    return fd;
}

std::vector<Module> ReadModules() {
    std::vector<Module> modules;
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("ReadModules");
        return modules;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::ReadModules))) {
        PLOGE("ReadModules: write request");
        return modules;
    }
    size_t len = socket_utils::read_usize(fd.get());
    if (len > 4096) return modules;
    for (size_t i = 0; i < len; i++) {
        std::string name = socket_utils::read_string(fd.get());
        int module_fd = socket_utils::recv_fd(fd.get());
        if (module_fd < 0) {
            LOGE("ReadModules: failed to receive fd for module '%s'", name.c_str());
            break;
        }
        modules.emplace_back(std::move(name), module_fd);
    }
    return modules;
}

constexpr int kCompanionAckTimeoutMs = 7000;

// Heap-allocated registry (via lock-free atomic CAS) so anonymous_memory mremap
// of libzygisk.so's .data/.bss VMA never tears a live FUTEX_PRIVATE word.
struct ZnConnIdRegistry {
    std::mutex lock;
    std::unordered_map<std::string, std::string> lib_to_conn_id;
};

ZnConnIdRegistry& GetZnConnIdRegistry() {
    static std::atomic<ZnConnIdRegistry*> slot{nullptr};
    ZnConnIdRegistry* reg = slot.load(std::memory_order_acquire);
    if (reg != nullptr) return *reg;
    auto* fresh = new ZnConnIdRegistry();
    ZnConnIdRegistry* expected = nullptr;
    if (slot.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                     std::memory_order_acquire)) {
        return *fresh;
    }
    delete fresh;
    return *expected;
}

int ConnectCompanion(size_t index) {
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("ConnectCompanion");
        return -1;
    }
    SetSocketTimeout(fd.get(), kCompanionAckTimeoutMs);
    if (!socket_utils::write_u8(fd.get(),
                                static_cast<uint8_t>(SocketAction::RequestCompanionSocket)) ||
        !socket_utils::write_usize(fd.get(), index)) {
        PLOGE("ConnectCompanion: write request");
        return -1;
    }
    if (socket_utils::read_u8(fd.get()) == 1) {
        // Past this point the fd is handed to the module's own companion protocol,
        // which may legitimately block far longer than our daemon handshake timeout.
        SetSocketTimeout(fd.get(), 0);
        return fd.release();
    }
    return -1;
}

int ConnectZnCompanion(const std::string& lib_path) {
    std::string conn_id;
    {
        auto& reg = GetZnConnIdRegistry();
        std::lock_guard<std::mutex> lk(reg.lock);
        auto it = reg.lib_to_conn_id.find(lib_path);
        if (it == reg.lib_to_conn_id.end() || it->second.empty()) {
            LOGW("ConnectZnCompanion: no session conn_id cached for %s", lib_path.c_str());
            return -1;
        }
        conn_id = it->second;
    }
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("ConnectZnCompanion");
        return -1;
    }
    SetSocketTimeout(fd.get(), kCompanionAckTimeoutMs);
    if (!socket_utils::write_u8(fd.get(),
                                static_cast<uint8_t>(SocketAction::RequestZnCompanionSocket)) ||
        !socket_utils::write_string(fd.get(), conn_id) ||
        !socket_utils::write_string(fd.get(), lib_path)) {
        PLOGE("ConnectZnCompanion: write request");
        return -1;
    }
    if (socket_utils::read_u8(fd.get()) == 1) {
        // Same as ConnectCompanion: hand the fd back to the ZN module's own
        // companion protocol unconstrained by our handshake timeout.
        SetSocketTimeout(fd.get(), 0);
        return fd.release();
    }
    return -1;
}

bool RegisterZnCompanionBroker(const std::string& lib_path, int broker_fd) {
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("RegisterZnCompanionBroker");
        return false;
    }
    if (!socket_utils::write_u8(fd.get(),
                                static_cast<uint8_t>(SocketAction::RegisterZnCompanionBroker)) ||
        !socket_utils::write_string(fd.get(), lib_path) ||
        !socket_utils::send_fd(fd.get(), broker_fd)) {
        PLOGE("RegisterZnCompanionBroker: write request");
        return false;
    }
    return socket_utils::read_u8(fd.get()) == 1;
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
    SetSocketTimeout(sv[0], kCompanionAckTimeoutMs);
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
    UniqueFd fd{Connect(retry)};
    if (!fd) {
        PLOGE("GetZnPlan: Connect");
        return entries;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(action)) ||
        !socket_utils::write_string(fd.get(), process_name) ||
        !socket_utils::write_string(fd.get(), process_path)) {
        PLOGE("GetZnPlan: write request");
        return entries;
    }

    std::string conn_id = socket_utils::read_string(fd.get());
    size_t count = socket_utils::read_usize(fd.get());
    if (count > 256) {
        LOGE("GetZnPlan: excessive module count %zu", count);
        return entries;
    }
    for (size_t i = 0; i < count; ++i) {
        std::string lib_path = socket_utils::read_string(fd.get());
        uint8_t companion = socket_utils::read_u8(fd.get());
        int lib_fd = socket_utils::recv_fd(fd.get());
        if (lib_fd < 0) {
            LOGE("GetZnPlan: failed to receive FD for module %s", lib_path.c_str());
            break;
        }
        if (!conn_id.empty() && companion != 0) {
            auto& reg = GetZnConnIdRegistry();
            std::lock_guard<std::mutex> lk(reg.lock);
            reg.lib_to_conn_id[lib_path] = conn_id;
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
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("ReportZnModule");
        return;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::ReportZnModule)) ||
        !socket_utils::write_string(fd.get(), lib_path) ||
        !socket_utils::write_u8(fd.get(), injected ? 1 : 0)) {
        PLOGE("ReportZnModule: write request");
        return;
    }
    // Wait for the ack so the report is recorded before the process moves on (and possibly forks).
    socket_utils::read_u8(fd.get());
}

int GetModuleDir(size_t index) {
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("GetModuleDir");
        return -1;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::GetModuleDir)) ||
        !socket_utils::write_usize(fd.get(), index)) {
        PLOGE("GetModuleDir: write request");
        return -1;
    }
    return socket_utils::recv_fd(fd.get());
}

void ZygoteRestart() {
    UniqueFd fd{Connect(1)};
    if (!fd) {
        if (errno == ENOENT || errno == ECONNREFUSED) {
            LOGD("could not notify ZygoteRestart (maybe it hasn't been created)");
        } else {
            PLOGE("notify ZygoteRestart");
        }
        return;
    }
    SetSocketTimeout(fd.get(), 8000);
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::ZygoteRestart))) {
        PLOGE("request ZygoteRestart");
        return;
    }
    // Wait for the daemon's synchronous 1-byte ack so trace_target() only proceeds
    // after refresh_lock, zn_states reset, and broker pruning finish.
    errno = 0;
    const uint8_t ack = socket_utils::read_u8(fd.get());
    if (ack != 1) {
        const int err = errno;
        if (err != 0) {
            LOGW("ZygoteRestart ack failed/timed out (ack=%u, errno=%d: %s)",
                 static_cast<unsigned>(ack), err, strerror(err));
        } else {
            LOGW("ZygoteRestart rejected or incomplete (ack=%u)", static_cast<unsigned>(ack));
        }
    }
}

void SystemServerStarted() {
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("report system server started");
    } else {
        if (!socket_utils::write_u8(fd.get(),
                                    static_cast<uint8_t>(SocketAction::SystemServerStarted))) {
            PLOGE("report system server started");
        }
    }
}

int GetSharedMemoryFd() {
    UniqueFd fd{Connect(1)};
    if (!fd) {
        PLOGE("GetSharedMemoryFd");
        return -1;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::GetSharedMemoryFd))) {
        PLOGE("GetSharedMemoryFd: write request");
        return -1;
    }

    const uint8_t status = socket_utils::read_u8(fd.get());
    if (status == 0) {
        return -1;
    }

    const int shm_fd = socket_utils::recv_fd(fd.get());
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
    UniqueFd fd{Connect(5)};
    if (!fd) {
        PLOGE("request RefreshModules");
        return false;
    }
    if (!socket_utils::write_u8(fd.get(), static_cast<uint8_t>(SocketAction::RefreshModules))) {
        PLOGE("request RefreshModules");
        return false;
    }
    return socket_utils::read_u8(fd.get()) == 1;
}
}  // namespace zygiskd
