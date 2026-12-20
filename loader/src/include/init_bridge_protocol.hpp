#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

// Versioned datagram protocol between the resident init lifecycle bridge and monitor.
// Wire layout based on XiaoTong6666/NeoZygisk; frozen for hot-install compatibility.
namespace init_bridge {

constexpr uint32_t kMagic = 0x53424556U;  // SBEV
constexpr uint16_t kVersion = 1;
constexpr char kLockName[] = "/init_monitor.lock";
constexpr char kTargetsFileName[] = "/init_targets";
constexpr char kSaltFileName[] = "/.salt";
constexpr char kBridgeLibName[] = "libsys_bridge.so";
constexpr size_t kSaltHexLen = 32;
constexpr size_t kAbstractSocketNameLen = 33;  // '\0' + 32 lowercase hex digits
constexpr size_t kSocketNameCap = 40;

// 64-bit domain-separated FNV-1a: hashes domain || '\0' || workdir || '\0' || salt.
// Must match utils::fnv1a64_domain in zygiskd/src/utils.rs bit-for-bit.
constexpr uint64_t fnv1a64_domain(std::string_view domain, std::string_view workdir,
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

// Computes a prefix-free 33-byte abstract AF_UNIX socket name from `workdir` and `salt`:
// '\0' + 32 lowercase hex chars (domains "ev0a"/"ev0b", followed by '\0' at out[33]).
inline void format_abstract_socket_name(std::string_view workdir, std::string_view salt,
                                        char (&out)[kSocketNameCap]) noexcept {
    constexpr char kDomHi[] = {'e', 'v', '0', 'a'};
    constexpr char kDomLo[] = {'e', 'v', '0', 'b'};
    constexpr char kHex[] = "0123456789abcdef";
    const uint64_t hi = fnv1a64_domain(std::string_view(kDomHi, sizeof(kDomHi)), workdir, salt);
    const uint64_t lo = fnv1a64_domain(std::string_view(kDomLo, sizeof(kDomLo)), workdir, salt);
    out[0] = '\0';
    for (size_t i = 0; i < 16; ++i) {
        out[1 + i] = kHex[(hi >> ((15 - i) * 4)) & 0xfU];
        out[17 + i] = kHex[(lo >> ((15 - i) * 4)) & 0xfU];
    }
    for (size_t i = kAbstractSocketNameLen; i < kSocketNameCap; ++i) {
        out[i] = '\0';
    }
}

enum EventKind : uint16_t {
    BeforeExec = 1,
    // Retained on the receiver for hot-install compatibility with earlier resident bridges;
    // current bridges no longer hook wait* in PID 1 (monitor tracks Zygote exits via pidfd).
    ChildReaped = 2,
};

enum Control : uint8_t {
    Proceed = 0,
};

struct Event {
    uint32_t magic;
    uint16_t version;
    uint16_t kind;
    int32_t pid;
    int32_t status;
    char path[128];
};
static_assert(sizeof(Event) == 144);

}  // namespace init_bridge
