#include "cfi.hpp"

namespace linker {

int CfiMarkUncheckedRange(uintptr_t shadow_start, uintptr_t shadow_end, uintptr_t base,
                          size_t size, std::vector<uintptr_t> *out_flipped_granules) {
    if (size == 0 || shadow_end <= shadow_start) return 0;
    if (size - 1 > UINTPTR_MAX - base) return 0;

    const uintptr_t end = base + size - 1;
    const uintptr_t start_off = CfiShadowByteOffset(base);
    const uintptr_t end_off = CfiShadowByteOffset(end);
    const uintptr_t shadow_bytes = shadow_end - shadow_start;
    if (start_off > shadow_bytes || end_off > shadow_bytes ||
        shadow_bytes - end_off < sizeof(uint16_t) || end_off < start_off) {
        return 0;
    }

    const uintptr_t dst = shadow_start + start_off;
    const uintptr_t dst_end = shadow_start + end_off + sizeof(uint16_t);
    int changed = 0;
    for (uintptr_t p = dst; p < dst_end; p += sizeof(uint16_t)) {
        auto *slot = reinterpret_cast<uint16_t *>(p);
        if (*slot == kCfiInvalidShadow) {
            *slot = kCfiUncheckedShadow;
            ++changed;
            if (out_flipped_granules != nullptr) {
                out_flipped_granules->push_back((p - shadow_start) >> 1);
            }
        }
    }
    return changed;
}

int CfiClearUncheckedRange(uintptr_t shadow_start, uintptr_t shadow_end,
                           std::span<const uintptr_t> safe_granules) noexcept {
    if (shadow_end <= shadow_start || safe_granules.empty()) return 0;

    const uintptr_t shadow_bytes = shadow_end - shadow_start;
    int cleared = 0;
    for (const uintptr_t granule : safe_granules) {
        if (granule > (UINTPTR_MAX >> 1)) continue;
        const uintptr_t byte_off = granule << 1;
        if (byte_off > shadow_bytes || shadow_bytes - byte_off < sizeof(uint16_t)) continue;
        auto *slot = reinterpret_cast<uint16_t *>(shadow_start + byte_off);
        if (*slot == kCfiUncheckedShadow) {
            *slot = kCfiInvalidShadow;
            ++cleared;
        }
    }
    return cleared;
}

}  // namespace linker
