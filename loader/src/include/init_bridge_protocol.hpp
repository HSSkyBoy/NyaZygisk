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
constexpr char kBridgeLibName[] = "libsys_bridge.so";
constexpr size_t kAbstractSocketNameLen = 23;  // '\0' + "sb_ev_" (6) + 16 hex digits

// Computes a deterministic 23-byte abstract AF_UNIX socket name from `workdir`:
// "\0sb_ev_" + 16 lowercase hex chars (followed by '\0' at out[23]).
inline void format_abstract_socket_name(std::string_view workdir, char (&out)[32]) {
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char c : workdir) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    constexpr char kPrefix[] = "sb_ev_";
    constexpr char kHex[] = "0123456789abcdef";
    out[0] = '\0';
    for (size_t i = 0; i < 6; ++i) {
        out[1 + i] = kPrefix[i];
    }
    for (size_t i = 0; i < 16; ++i) {
        out[7 + i] = kHex[(hash >> ((15 - i) * 4)) & 0xfU];
    }
    for (size_t i = 23; i < sizeof(out); ++i) {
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
