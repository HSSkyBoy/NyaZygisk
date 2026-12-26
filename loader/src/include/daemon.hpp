#pragma once

#include <unistd.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(__LP64__)
#define LP_SELECT(lp32, lp64) lp64
#else
#define LP_SELECT(lp32, lp64) lp32
#endif

class UniqueFd {
    using Fd = int;

public:
    constexpr explicit UniqueFd(Fd fd = -1) noexcept : fd_(fd) {}

    ~UniqueFd() noexcept { reset(); }

    // Disallow copy
    UniqueFd(const UniqueFd&) = delete;

    UniqueFd& operator=(const UniqueFd&) = delete;

    // Allow move
    UniqueFd(UniqueFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    void reset(Fd new_fd = -1) noexcept {
        const Fd old_fd = std::exchange(fd_, new_fd);
        if (old_fd >= 0 && old_fd != new_fd) {
            close(old_fd);
        }
    }

    [[nodiscard]] Fd release() noexcept { return std::exchange(fd_, -1); }

    [[nodiscard]] Fd get() const noexcept { return fd_; }

    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

    explicit operator bool() const noexcept { return valid(); }

private:
    Fd fd_ = -1;
};

namespace zygiskd {

struct Module {
    std::string name;
    UniqueFd memfd;

    inline explicit Module(std::string name, int memfd) : name(std::move(name)), memfd(memfd) {}
};

struct ZnPlanEntry {
    std::string lib_path;
    bool companion = false;
    UniqueFd lib_fd;

    ZnPlanEntry() = default;
    inline ZnPlanEntry(std::string path, bool comp, int fd)
        : lib_path(std::move(path)), companion(comp), lib_fd(fd) {}
};

enum class SocketAction : uint8_t {
    PingHeartbeat,
    GetProcessFlags,
    CacheMountNamespace,
    UpdateMountNamespace,
    ReadModules,
    RequestCompanionSocket,
    GetModuleDir,
    ZygoteRestart,
    SystemServerStarted,
    GetSharedMemoryFd,
    RequestZnCompanionSocket,
    GetZnPlan,
    ReportZnModule,
    RefreshModules,
    RegisterZnCompanionBroker,
    GetZnFilePlan,
    AcquireUnshareLock,
};

void Init(const char* path);

size_t GetTmpPath(char* out, size_t out_cap);

int Connect(uint8_t retry);

// 64-bit domain-separated FNV-1a build ID: hashes "nyabld" || '\0' || version.
// Must match constants::fnv1a64_build_id in zygiskd/src/constants.rs bit-for-bit.
constexpr uint64_t Fnv1a64BuildId(std::string_view version) noexcept {
    uint64_t hash = 0xcbf29ce484222325ULL;
    constexpr std::string_view kDomain = "nyabld";
    for (const char c : kDomain) {
        hash ^= static_cast<unsigned char>(c);
        hash *= 0x100000001b3ULL;
    }
    hash ^= 0U;
    hash *= 0x100000001b3ULL;
    for (const char c : version) {
        hash ^= static_cast<unsigned char>(c);
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

bool PingHeartbeat(uint64_t build_id);

std::vector<Module> ReadModules();

uint32_t GetProcessFlags(uid_t uid);

[[nodiscard]] std::optional<std::string> CacheMountNamespace(pid_t pid,
                                                             bool capture_snapshot = true);

[[nodiscard]] UniqueFd GetCleanMountNamespace(bool is_child_zygote);

[[nodiscard]] UniqueFd AcquireUnshareLock();

int ConnectCompanion(size_t index);

int ConnectZnCompanion(const std::string& lib_path);

bool RegisterZnCompanionBroker(const std::string& lib_path, int broker_fd);

int ConnectZnCompanionViaBroker(int broker_fd);

std::vector<ZnPlanEntry> GetZnPlan(const std::string& process_name, const std::string& process_path,
                                   uint8_t retry = 1);

std::vector<ZnPlanEntry> GetZnFilePlan(const std::string& process_name,
                                       const std::string& process_path, uint8_t retry = 1);

// Tells the daemon whether a ZN module's onModuleLoaded ran in this process.
void ReportZnModule(const std::string& lib_path, bool injected);

int GetModuleDir(size_t index);

void ZygoteRestart();

void SystemServerStarted();

int GetSharedMemoryFd();

bool InitSharedMemory();

void UnmapSharedMemory();

/// Asks the daemon to rebuild its module snapshot from disk, and waits for the result.
/// Synchronous on purpose: the rearm path must not inject against a stale snapshot.
bool RefreshModules();
}  // namespace zygiskd
