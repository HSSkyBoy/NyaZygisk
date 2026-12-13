#pragma once

#include <dlfcn.h>

inline constexpr const char kZygiskModuleMemfdName[] = "runtime-ext";
inline constexpr const char kZnModuleMemfdName[] = "native-ext";
inline constexpr const char kZygiskModuleMapsPrefix[] = "/memfd:runtime-ext";
inline constexpr const char kZnModuleMapsPrefix[] = "/memfd:native-ext";
inline constexpr const char kZygiskModuleFallbackMapsPrefix[] = "/runtime-ext.";
inline constexpr const char kZnModuleFallbackMapsPrefix[] = "/native-ext.";

void *DlopenMem(int memfd, int flags, const char* name = nullptr);
