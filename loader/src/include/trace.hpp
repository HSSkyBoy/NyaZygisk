#pragma once

#include <cstdint>

enum TraceMode {
    UNKNOWN = 0,
    SPAWN = 1,
    STANDALONE = 2,
    SYSTEM_SERVER = 3,
    INIT_AGENT = 4,
    ZN_OTHER = 5,
};

// Config bits passed as the 5th argument of libzygisk's entry(). The root ptracer reads
// config.prop from the root-only work directory and forwards the result so the injected
// library (zygote / system_server) never needs filesystem access to the work directory.
constexpr uint32_t kEntryConfigValid = 0x80000000u;
constexpr uint32_t kEntryConfigAnonMem = 1u << 0;
constexpr uint32_t kEntryConfigCustomLinker = 1u << 1;
constexpr uint32_t kEntryConfigPltShift = 2;
constexpr uint32_t kEntryConfigPltMask = 0x3u;
constexpr uint32_t kEntryConfigClearPtraceMsg = 1u << 4;
// Shared with the ZN_OTHER bootstrap header and zn::hook::PltEngine's declaration order.
constexpr uint32_t kPltEngineYuki = 0;
constexpr uint32_t kPltEngineByteHook = 1;
constexpr uint32_t kPltEngineLsplt = 2;

inline const char *name_of(TraceMode mode) {
    switch (mode) {
    case TraceMode::SPAWN:
        return "spawn";
    case TraceMode::STANDALONE:
        return "standalone";
    case TraceMode::SYSTEM_SERVER:
        return "system_server";
    case TraceMode::INIT_AGENT:
        return "init_agent";
    case TraceMode::ZN_OTHER:
        return "zn_other";
    default:
        return "unknown";
    }
}
