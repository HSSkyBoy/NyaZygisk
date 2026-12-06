#pragma once

enum TraceMode {
    UNKNOWN = 0,
    SPAWN = 1,
    STANDALONE = 2,
    SYSTEM_SERVER = 3,
    INIT_AGENT = 4,
    ZN_OTHER = 5,
};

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
