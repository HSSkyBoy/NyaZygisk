#pragma once

#include "trace.hpp"

bool trace_target(int pid, TraceMode mode, bool *hooked = nullptr, bool require_idle = false,
                  bool *deferred = nullptr, bool *rollback_failed = nullptr);

inline constexpr int TRACE_OK = 0;
inline constexpr int TRACE_FAILED = 1;
inline constexpr int TRACE_MAPPED_ONLY = 2;
inline constexpr int TRACE_DEFERRED = 3;
inline constexpr int TRACE_ROLLBACK_FAILED = 4;
