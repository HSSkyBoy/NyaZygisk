#pragma once

#include <cstddef>
#include <cstdint>

namespace init_bridge {

struct HookSpec {
    const char *name;
    void *replacement;
    void **orig_out;
    size_t patched_main_count;
    size_t patched_shared_count;
};

struct InstallSummary {
    bool libc_found;
    bool main_exe_found;
    size_t main_patched_slots;
    size_t shared_patched_slots;
    bool slot_table_overflow;
};

struct DecodedReloc {
    uintptr_t r_offset;
    uint64_t r_info;
    int64_t r_addend;
    bool has_addend;
};

using RelocCallback = void (*)(const DecodedReloc &reloc, void *ctx);

// Decodes an Android APS2 packed relocation stream (`DT_ANDROID_REL` / `DT_ANDROID_RELA`).
// Returns false if the header or SLEB128 stream is malformed.
bool decode_aps2_relocs(const uint8_t *data, size_t size, bool is_rela, RelocCallback cb,
                        void *ctx);

bool install_plt_hooks(uintptr_t self_base, size_t self_size, HookSpec *specs, size_t spec_count,
                       InstallSummary *summary_out = nullptr);
[[nodiscard]] bool rollback_plt_hooks();

}  // namespace init_bridge
