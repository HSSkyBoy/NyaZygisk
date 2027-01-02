#pragma once

#include <jni.h>
#include <sys/types.h>

#include <cstdint>
#include <string>
#include <vector>

bool hook_entry(void *start_addr, size_t block_size);

void hookJniNativeMethods(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods);

void clean_libc_trace();

bool clean_linker_trace(const char *path, size_t loaded_modules, size_t unloaded_modules,
                        bool unload_soinfo, uintptr_t *out_base = nullptr,
                        size_t *out_size = nullptr);

bool clean_self_linker_trace(size_t loaded_modules, size_t unloaded_modules, bool unload_soinfo,
                             uintptr_t *out_base = nullptr, size_t *out_size = nullptr);

bool read_config_value(const char *key, char *out, size_t out_len);
// plt_engine uses the encoding shared with trace.hpp / the ZN bootstrap header:
// 0 = yukiplt, 1 = bytehook, 2 = lsplt.
void set_config_overrides(bool anon_mem, bool custom_linker, int plt_engine);
// Returns true and writes the overridden PLT engine code when overrides are active.
bool get_plt_engine_override(int *plt_engine);
bool is_anonymous_memory_enabled();
bool is_custom_linker_enabled();
bool is_lsplt_engine_configured();

struct SavedCfiShadow {
    uintptr_t dst_addr = 0;
    std::vector<uint8_t> shadow_data;
};

SavedCfiShadow backup_cfi_shadow(uintptr_t base, size_t size);
bool restore_cfi_shadow(const SavedCfiShadow &saved);

// Mark [base, base+size) as kUncheckedShadow in the CFI shadow, so cross-DSO CFI
// checks that land in a module we mapped ourselves (which bionic never
// registered) are allowed instead of aborting. No-op when no CFI shadow exists.
void register_cfi_unchecked(uintptr_t base, size_t size);

// Symmetric cleanup for a range registered via register_cfi_unchecked(): decrements
// per-granule refcounts and clears any 256 KiB granule back to kCfiInvalidShadow (0)
// once its refcount reaches 0 and no other executable mapping shares that granule.
void unregister_cfi_unchecked(uintptr_t base, size_t size);

// Snapshot parent-zygote CFI shadow layout (post-preload) so single-threaded forked
// children can clear/fold an exclusive shadow page (or skip on non-CFI builds) with
// zero /proc/self/maps reads.
void cache_cfi_shadow_for_unmap();

// Clear orphaned kCfiUncheckedShadow slots covering [base, base+size) right before
// unmapping libzygisk.so, skipping any 256 KiB granule shared with another live
// executable VMA or still refcounted in the CFI granule table. `allow_page_fold` must
// only be true on the single-threaded child unmap path (never in multi-threaded callers).
void clear_cfi_shadow_for_unmap(uintptr_t base, size_t size, bool allow_page_fold = false);

int spoof_virtual_maps(const char *path_substr, bool private_only = true,
                       bool clear_write_permission = false);
int spoof_fd_maps(int fd, bool private_only = true);
int spoof_loaded_object_maps(uintptr_t address, bool private_only = true);

void spoof_module_maps(bool clear_write_permission);

void spoof_self_library_maps(bool clear_write_permission);

void spoof_zygote_fossil(char *search_from, char *search_to, const char *anchor);

void send_seccomp_event_if_needed();

bool trigger_zygote_hooks();
