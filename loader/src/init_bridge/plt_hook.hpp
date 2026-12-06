#pragma once

#include <cstddef>
#include <cstdint>

namespace init_bridge {

struct HookSpec {
    const char *name;
    void *replacement;
    void **orig_out;
    size_t patched_count;
};

bool install_plt_hooks(uintptr_t self_base, size_t self_size, HookSpec *specs, size_t spec_count);
void rollback_plt_hooks();

}  // namespace init_bridge
